use std::net::{Ipv4Addr, Ipv6Addr};

use junos_core::{
    execute_cli_line, load_from_string, recompute_control_plane, save_to_string, CliSession,
    DeviceId, DeviceKind, SimEngine, Topology,
};

fn cfg_commit(topo: &mut Topology, engine: &mut SimEngine, id: DeviceId, cmds: &[&str]) {
    let mut sess = CliSession::default();
    let enter = execute_cli_line(topo, engine, id, &mut sess, "configure");
    assert!(!enter.is_error, "configure failed: {}", enter.text);
    for cmd in cmds {
        let out = execute_cli_line(topo, engine, id, &mut sess, cmd);
        assert!(
            !out.is_error,
            "CLI command failed on {}: `{cmd}` -> {}",
            topo.devices[&id].name, out.text
        );
    }
    let commit = execute_cli_line(topo, engine, id, &mut sess, "commit");
    assert!(
        !commit.is_error,
        "commit failed on {}: {}",
        topo.devices[&id].name, commit.text
    );
}

fn show_cmd(topo: &mut Topology, engine: &mut SimEngine, id: DeviceId, cmd: &str) -> String {
    let mut sess = CliSession::default();
    let out = execute_cli_line(topo, engine, id, &mut sess, cmd);
    assert!(
        !out.is_error,
        "show command failed on {}: `{cmd}` -> {}",
        topo.devices[&id].name, out.text
    );
    out.text
}

// ============================================================================
// 1. Aggregate Routes: policy filtering, Discard/Reject, `show route detail`
//    Contributing Routes, BGP export, disconnect withdrawal & recovery
// ============================================================================

#[test]
fn test_track1b_aggregate_discard_reject_policy_detail_and_bgp_failover() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();

    let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    let r2 = topo.add_device(DeviceKind::Router, [200.0, 0.0]);
    let r3 = topo.add_device(DeviceKind::Router, [400.0, 0.0]);

    let link_12 = topo.connect(r1, "ge-0/0/0", r2, "ge-0/0/0").unwrap();
    topo.connect(r2, "ge-0/0/1", r3, "ge-0/0/0").unwrap();

    // R1 originates two /24s inside 10.50.0.0/16 via OSPF to R2
    cfg_commit(
        &mut topo,
        &mut engine,
        r1,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.12.1/30",
            "set interfaces lo0 unit 0 family inet address 10.50.1.1/24",
            "set interfaces lo0 unit 1 family inet address 10.50.2.1/24",
            "set routing-options router-id 1.1.1.1",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/0.0",
            "set protocols ospf area 0.0.0.0 interface lo0.0 passive",
            "set protocols ospf area 0.0.0.0 interface lo0.1 passive",
            "set routing-options static route 0.0.0.0/0 next-hop 10.0.12.2",
        ],
    );

    // R2 runs OSPF with R1, aggregates 10.50.0.0/16 (policy matching only 10.50.1.0/24) with reject,
    // configures an inactive aggregate 10.99.0.0/16 (zero contributors), and exports aggregates via eBGP to R3
    cfg_commit(
        &mut topo,
        &mut engine,
        r2,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.12.2/30",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.0.23.1/30",
            "set routing-options router-id 2.2.2.2",
            "set routing-options autonomous-system 65002",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/0.0",
            "set policy-options policy-statement ONLY-50-1 term t1 from route-filter 10.50.1.0/24 exact",
            "set policy-options policy-statement ONLY-50-1 term t1 then accept",
            "set policy-options policy-statement ONLY-50-1 term t2 then reject",
            "set policy-options policy-statement EXP-AGG term t1 from protocol aggregate",
            "set policy-options policy-statement EXP-AGG term t1 then accept",
            "set routing-options aggregate defaults preference 130",
            "set routing-options aggregate route 10.50.0.0/16 policy ONLY-50-1 reject",
            "set routing-options aggregate route 10.99.0.0/16 policy ONLY-50-1 discard",
            "set protocols bgp group EBGP type external",
            "set protocols bgp group EBGP export EXP-AGG",
            "set protocols bgp group EBGP neighbor 10.0.23.2 peer-as 65003",
        ],
    );

    cfg_commit(
        &mut topo,
        &mut engine,
        r3,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.23.2/30",
            "set routing-options router-id 3.3.3.3",
            "set routing-options autonomous-system 65003",
            "set protocols bgp group EBGP type external",
            "set protocols bgp group EBGP neighbor 10.0.23.1 peer-as 65002",
        ],
    );

    // 1. Observability: R2 shows 10.50.0.0/16 as active Aggregate/130 Reject, 10.99.0.0/16 hidden
    let r2_agg = show_cmd(&mut topo, &mut engine, r2, "show route protocol aggregate");
    assert!(
        r2_agg.contains("10.50.0.0/16")
            && r2_agg.contains("*[Aggregate/130]")
            && r2_agg.contains("Reject"),
        "Expected active Aggregate/130 Reject on R2:\n{r2_agg}"
    );
    assert!(
        !r2_agg.contains("10.99.0.0/16"),
        "Aggregate with zero contributors must stay hidden:\n{r2_agg}"
    );

    // `show route detail` lists Contributing Routes filtered strictly by policy ONLY-50-1
    let r2_detail = show_cmd(
        &mut topo,
        &mut engine,
        r2,
        "show route protocol aggregate 10.50.0.0/16 detail",
    );
    assert!(
        r2_detail.contains("Contributing Routes: (1)"),
        "show route detail must display Contributing Routes (1):\n{r2_detail}"
    );
    assert!(
        r2_detail.contains("10.50.1.0/24"),
        "Contributing Routes must include policy-matched 10.50.1.0/24:\n{r2_detail}"
    );
    assert!(
        !r2_detail.contains("10.50.2.0/24"),
        "Policy-rejected 10.50.2.0/24 must NOT contribute:\n{r2_detail}"
    );

    // 2. BGP propagation: R3 learns 10.50.0.0/16 via BGP (and NOT 10.99.0.0/16)
    let r3_bgp = show_cmd(&mut topo, &mut engine, r3, "show route protocol bgp");
    assert!(
        r3_bgp.contains("10.50.0.0/16") && r3_bgp.contains("*[BGP/170]"),
        "R3 must learn active aggregate 10.50.0.0/16 via eBGP:\n{r3_bgp}"
    );
    assert!(
        !r3_bgp.contains("10.99.0.0/16"),
        "Hidden aggregate 10.99.0.0/16 must NOT be advertised to R3:\n{r3_bgp}"
    );

    // 3. Data plane: R3 reaches real contributor 10.50.1.1, while uncovered IP 10.50.250.1 hits Reject on R2
    let ping_ok = engine.run_ping(&mut topo, r3, Ipv4Addr::new(10, 50, 1, 1), 2);
    assert_eq!(
        ping_ok.received, 2,
        "R3 -> 10.50.1.1 via aggregate + more-specific OSPF must succeed"
    );
    let ping_reject = engine.run_ping(&mut topo, r3, Ipv4Addr::new(10, 50, 250, 1), 2);
    assert_eq!(
        ping_reject.received, 0,
        "Uncovered IP in reject aggregate must be rejected on R2"
    );
    assert!(
        ping_reject
            .lines
            .iter()
            .any(|l| l.contains("Unreachable") || l.contains("unreachable")),
        "Reject aggregate must produce ICMP Dest Unreachable (not silent discard):\n{:?}",
        ping_reject.lines
    );

    // 4. Failover: disconnect R1-R2 -> contributor disappears -> aggregate withdraws on R2 AND BGP withdraws on R3
    topo.disconnect(link_12);
    recompute_control_plane(&mut topo);

    let r2_agg_down = show_cmd(&mut topo, &mut engine, r2, "show route protocol aggregate");
    assert!(
        !r2_agg_down.contains("10.50.0.0/16"),
        "Aggregate must withdraw when all contributors disappear:\n{r2_agg_down}"
    );
    let r3_bgp_down = show_cmd(&mut topo, &mut engine, r3, "show route protocol bgp");
    assert!(
        !r3_bgp_down.contains("10.50.0.0/16"),
        "BGP neighbor R3 must lose aggregate when contributors disappear:\n{r3_bgp_down}"
    );

    // 5. Recovery: reconnect R1-R2 -> aggregate reactivates and BGP re-advertises to R3
    topo.connect(r1, "ge-0/0/0", r2, "ge-0/0/0").unwrap();
    recompute_control_plane(&mut topo);

    let r2_agg_up = show_cmd(&mut topo, &mut engine, r2, "show route protocol aggregate");
    assert!(
        r2_agg_up.contains("10.50.0.0/16"),
        "Aggregate must recover after reconnect:\n{r2_agg_up}"
    );
    let r3_bgp_up = show_cmd(&mut topo, &mut engine, r3, "show route protocol bgp");
    assert!(
        r3_bgp_up.contains("10.50.0.0/16"),
        "BGP neighbor R3 must re-learn aggregate after reconnect:\n{r3_bgp_up}"
    );
    let ping_recovered = engine.run_ping(&mut topo, r3, Ipv4Addr::new(10, 50, 1, 1), 2);
    assert_eq!(ping_recovered.received, 2);
}

// ============================================================================
// 2. Generate Routes: inherits primary contributor next-hop & forwards traffic,
//    policy filtering, failover & recovery
// ============================================================================

#[test]
fn test_track1b_generate_primary_nexthop_forwarding_and_policy_filter() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();

    let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    let r2 = topo.add_device(DeviceKind::Router, [200.0, 0.0]);
    let r3 = topo.add_device(DeviceKind::Router, [400.0, 0.0]);

    topo.connect(r1, "ge-0/0/0", r2, "ge-0/0/0").unwrap();
    let link_23 = topo.connect(r2, "ge-0/0/1", r3, "ge-0/0/0").unwrap();

    // R1 has default route to R2
    cfg_commit(
        &mut topo,
        &mut engine,
        r1,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.12.1/30",
            "set routing-options static route 0.0.0.0/0 next-hop 10.0.12.2",
        ],
    );

    // R3 advertises 198.51.100.1/32 via OSPF, and also hosts unadvertised destination 203.0.113.1/24
    cfg_commit(
        &mut topo,
        &mut engine,
        r3,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.23.2/30",
            "set interfaces lo0 unit 0 family inet address 198.51.100.1/32",
            "set interfaces lo0 unit 1 family inet address 203.0.113.1/24",
            "set routing-options router-id 3.3.3.3",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/0.0",
            "set protocols ospf area 0.0.0.0 interface lo0.0 passive",
            "set routing-options static route 10.0.12.0/30 next-hop 10.0.23.1",
        ],
    );

    // R2 generates 0.0.0.0/0 conditioned on upstream OSPF contributor 198.51.100.1/32
    cfg_commit(
        &mut topo,
        &mut engine,
        r2,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.12.2/30",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.0.23.1/30",
            "set routing-options router-id 2.2.2.2",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/1.0",
            "set policy-options policy-statement UPSTREAM term t1 from route-filter 198.51.100.1/32 exact",
            "set policy-options policy-statement UPSTREAM term t1 then accept",
            "set policy-options policy-statement UPSTREAM term t2 then reject",
            "set routing-options generate route 0.0.0.0/0 policy UPSTREAM",
        ],
    );

    // 1. Observability: 0.0.0.0/0 active as Aggregate/130 with R3's next-hop 10.0.23.2 via ge-0/0/1
    let r2_gen = show_cmd(&mut topo, &mut engine, r2, "show route 0.0.0.0/0 detail");
    assert!(
        r2_gen.contains("*[Aggregate/130]")
            && r2_gen.contains("to 10.0.23.2 via ge-0/0/1")
            && r2_gen.contains("Contributing Routes:")
            && r2_gen.contains("198.51.100.1/32"),
        "Expected generated default route inheriting primary contributor next-hop:\n{r2_gen}"
    );

    // 2. Positive data plane: R1 pings unadvertised 203.0.113.1 on R3 purely via R2's generated 0.0.0.0/0!
    let ping_gen = engine.run_ping(&mut topo, r1, Ipv4Addr::new(203, 0, 113, 1), 2);
    assert_eq!(
        ping_gen.received, 2,
        "Generate route must forward traffic via primary contributor next-hop 10.0.23.2"
    );

    // 3. Negative: update policy so no contributor matches -> 0.0.0.0/0 becomes hidden & ping fails
    cfg_commit(
        &mut topo,
        &mut engine,
        r2,
        &[
            "delete policy-options policy-statement UPSTREAM term t1 from route-filter 198.51.100.1/32",
            "set policy-options policy-statement UPSTREAM term t1 from route-filter 198.51.200.1/32 exact",
        ],
    );
    let r2_hidden = show_cmd(&mut topo, &mut engine, r2, "show route protocol generate");
    assert!(
        !r2_hidden.contains("0.0.0.0/0"),
        "Generated route with no policy-matching contributor must be hidden:\n{r2_hidden}"
    );
    let ping_blocked = engine.run_ping(&mut topo, r1, Ipv4Addr::new(203, 0, 113, 1), 2);
    assert_eq!(ping_blocked.received, 0);

    // 4. Restore policy, then disconnect R2-R3 -> generated route withdraws -> reconnect -> recovers!
    cfg_commit(
        &mut topo,
        &mut engine,
        r2,
        &[
            "delete policy-options policy-statement UPSTREAM term t1 from route-filter 198.51.200.1/32",
            "set policy-options policy-statement UPSTREAM term t1 from route-filter 198.51.100.1/32 exact",
        ],
    );
    assert_eq!(
        engine.run_ping(&mut topo, r1, Ipv4Addr::new(203, 0, 113, 1), 2).received,
        2
    );

    topo.disconnect(link_23);
    recompute_control_plane(&mut topo);
    assert!(
        !show_cmd(&mut topo, &mut engine, r2, "show route protocol generate").contains("0.0.0.0/0")
    );
    assert_eq!(
        engine.run_ping(&mut topo, r1, Ipv4Addr::new(203, 0, 113, 1), 2).received,
        0
    );

    topo.connect(r2, "ge-0/0/1", r3, "ge-0/0/0").unwrap();
    recompute_control_plane(&mut topo);
    assert_eq!(
        engine.run_ping(&mut topo, r1, Ipv4Addr::new(203, 0, 113, 1), 2).received,
        2
    );
}

// ============================================================================
// 3. rib-groups & instance-import / instance-export across VRs & master + .jlab
// ============================================================================

#[test]
fn test_track1b_rib_groups_and_instance_import_export_e2e_and_jlab() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();

    // Hub router R1 has:
    //   ge-0/0/0 -> VR-A -> R_A (10.1.0.2/30, OSPF loopbacks 10.11.0.1/24 & 10.12.0.1/24)
    //   ge-0/0/1 -> VR-B -> R_B (10.2.0.2/30)
    //   ge-0/0/2 -> master -> R_M (10.3.0.2/30)
    let r1 = topo.add_device(DeviceKind::Router, [200.0, 100.0]);
    let r_a = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    let r_b = topo.add_device(DeviceKind::Router, [0.0, 200.0]);
    let r_m = topo.add_device(DeviceKind::Router, [400.0, 100.0]);

    topo.connect(r1, "ge-0/0/0", r_a, "ge-0/0/0").unwrap();
    topo.connect(r1, "ge-0/0/1", r_b, "ge-0/0/0").unwrap();
    topo.connect(r1, "ge-0/0/2", r_m, "ge-0/0/0").unwrap();

    cfg_commit(
        &mut topo,
        &mut engine,
        r_a,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.1.0.2/30",
            "set interfaces lo0 unit 0 family inet address 10.11.0.1/24",
            "set interfaces lo0 unit 1 family inet address 10.12.0.1/24",
            "set routing-options router-id 10.1.0.2",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/0.0",
            "set protocols ospf area 0.0.0.0 interface lo0.0 passive",
            "set protocols ospf area 0.0.0.0 interface lo0.1 passive",
            "set routing-options static route 0.0.0.0/0 next-hop 10.1.0.1",
        ],
    );

    cfg_commit(
        &mut topo,
        &mut engine,
        r_b,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.2.0.2/30",
            "set routing-options static route 0.0.0.0/0 next-hop 10.2.0.1",
        ],
    );

    cfg_commit(
        &mut topo,
        &mut engine,
        r_m,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.3.0.2/30",
            "set routing-options static route 0.0.0.0/0 next-hop 10.3.0.1",
        ],
    );

    // On R1:
    // 1) rib-groups RG-OSPF leaks ONLY 10.11.0.0/24 (policy ALLOW-10-11) from VR-A.inet.0 -> VR-B.inet.0 (rejecting 10.12.0.0/24!)
    // 2) rib-groups RG-IF leaks VR-B interface-routes (10.2.0.0/30) into VR-A.inet.0 so return traffic reaches R_B!
    // 3) instance-import / instance-export leaks 10.3.0.0/30 (master) <-> 10.2.0.0/30 (VR-B) using `from instance`!
    cfg_commit(
        &mut topo,
        &mut engine,
        r1,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.1.0.1/30",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.2.0.1/30",
            "set interfaces ge-0/0/2 unit 0 family inet address 10.3.0.1/30",
            "set routing-options router-id 1.1.1.1",
            // Policies
            "set policy-options policy-statement ALLOW-10-11 term t1 from route-filter 10.11.0.0/24 exact",
            "set policy-options policy-statement ALLOW-10-11 term t1 then accept",
            "set policy-options policy-statement ALLOW-10-11 term t2 then reject",
            "set policy-options policy-statement IMP-MASTER term t1 from instance master",
            "set policy-options policy-statement IMP-MASTER term t1 from route-filter 10.3.0.0/30 exact",
            "set policy-options policy-statement IMP-MASTER term t1 then accept",
            "set policy-options policy-statement IMP-MASTER term t2 then reject",
            "set policy-options policy-statement IMP-VRB term t1 from instance VR-B",
            "set policy-options policy-statement IMP-VRB term t1 from route-filter 10.2.0.0/30 exact",
            "set policy-options policy-statement IMP-VRB term t1 then accept",
            "set policy-options policy-statement IMP-VRB term t2 then reject",
            "set policy-options policy-statement EXP-MASTER term t1 from route-filter 10.3.0.0/30 exact",
            "set policy-options policy-statement EXP-MASTER term t1 then accept",
            "set policy-options policy-statement EXP-MASTER term t2 then reject",
            // RIB groups
            "set routing-options rib-groups RG-OSPF import-rib [ VR-A.inet.0 VR-B.inet.0 ]",
            "set routing-options rib-groups RG-OSPF import-policy ALLOW-10-11",
            "set routing-options rib-groups RG-IF import-rib [ VR-B.inet.0 VR-A.inet.0 ]",
            // Global master instance-import / instance-export
            "set routing-options instance-import [ IMP-VRB ]",
            "set routing-options instance-export [ EXP-MASTER ]",
            // VR-A
            "set routing-instances VR-A instance-type virtual-router",
            "set routing-instances VR-A interface ge-0/0/0.0",
            "set routing-instances VR-A routing-options router-id 10.1.0.1",
            "set routing-instances VR-A protocols ospf rib-group RG-OSPF",
            "set routing-instances VR-A protocols ospf area 0.0.0.0 interface ge-0/0/0.0",
            // VR-B
            "set routing-instances VR-B instance-type virtual-router",
            "set routing-instances VR-B interface ge-0/0/1.0",
            "set routing-instances VR-B routing-options interface-routes rib-group inet RG-IF",
            "set routing-instances VR-B routing-options instance-import [ IMP-MASTER ]",
        ],
    );

    // 1. Observability: VR-B.inet.0 has leaked 10.11.0.0/24 (OSPF via rib-group) and 10.3.0.0/30 (master via instance-import),
    //    and MUST NOT have policy-rejected 10.12.0.0/24!
    let vrb_tbl = show_cmd(&mut topo, &mut engine, r1, "show route table VR-B.inet.0");
    assert!(
        vrb_tbl.contains("10.11.0.0/24") && vrb_tbl.contains("*[OSPF/10]"),
        "VR-B must have leaked OSPF route 10.11.0.0/24 via rib-group:\n{vrb_tbl}"
    );
    assert!(
        vrb_tbl.contains("10.3.0.0/30") && vrb_tbl.contains("*[Direct/0]"),
        "VR-B must have leaked master route 10.3.0.0/30 via instance-import:\n{vrb_tbl}"
    );
    assert!(
        !vrb_tbl.contains("10.12.0.0/24"),
        "Policy-rejected 10.12.0.0/24 must NOT leak into VR-B:\n{vrb_tbl}"
    );

    let master_tbl = show_cmd(&mut topo, &mut engine, r1, "show route table inet.0");
    assert!(
        master_tbl.contains("10.2.0.0/30") && master_tbl.contains("*[Direct/0]"),
        "master inet.0 must have leaked VR-B route 10.2.0.0/30 via instance-import:\n{master_tbl}"
    );

    // 2. Positive data plane: R_B pings 10.11.0.1 (across VR-B <-> VR-A) AND 10.3.0.2 (across VR-B <-> master)!
    let ping_vrb_to_vra = engine.run_ping(&mut topo, r_b, Ipv4Addr::new(10, 11, 0, 1), 2);
    assert_eq!(
        ping_vrb_to_vra.received, 2,
        "Cross-VR ping via rib-groups (R_B -> 10.11.0.1 in VR-A) must succeed"
    );
    let ping_vrb_to_master = engine.run_ping(&mut topo, r_b, Ipv4Addr::new(10, 3, 0, 2), 2);
    assert_eq!(
        ping_vrb_to_master.received, 2,
        "Cross-instance ping via instance-import/export (R_B -> R_M in master) must succeed"
    );

    // 3. Negative data plane: policy-rejected 10.12.0.1 is unreachable from R_B!
    let ping_rejected = engine.run_ping(&mut topo, r_b, Ipv4Addr::new(10, 12, 0, 1), 2);
    assert_eq!(
        ping_rejected.received, 0,
        "Policy-rejected prefix 10.12.0.1 must NOT be reachable from VR-B"
    );

    // 4. `.jlab` JSON save/load roundtrip preserves config, leaked routes, and data-plane connectivity!
    let json = save_to_string("Track 1B PIR Lab", &topo).expect("save_to_string failed");
    let proj = load_from_string(&json).expect("load_from_string failed");
    let mut loaded = proj.topology;
    let mut engine2 = SimEngine::new();
    assert_eq!(
        engine2
            .run_ping(&mut loaded, r_b, Ipv4Addr::new(10, 11, 0, 1), 2)
            .received,
        2,
        "Cross-VR rib-group connectivity must survive .jlab save/load roundtrip"
    );
    assert_eq!(
        engine2
            .run_ping(&mut loaded, r_b, Ipv4Addr::new(10, 3, 0, 2), 2)
            .received,
        2,
        "instance-import/export connectivity must survive .jlab save/load roundtrip"
    );
    assert_eq!(
        engine2
            .run_ping(&mut loaded, r_b, Ipv4Addr::new(10, 12, 0, 1), 2)
            .received,
        0,
        "Policy-rejected prefix must remain blocked after .jlab roundtrip"
    );
}

// ============================================================================
// 4. Static `resolve` (IGP recursion + failover) & `next-table` (cross-VR + loop guard)
// ============================================================================

#[test]
fn test_track1b_static_resolve_igp_failover_and_next_table_loop_guard() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();

    // --- Part A: Recursive static `resolve` over OSPF ---
    let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    let r2 = topo.add_device(DeviceKind::Router, [200.0, 0.0]);
    let r3 = topo.add_device(DeviceKind::Router, [400.0, 0.0]);

    topo.connect(r1, "ge-0/0/0", r2, "ge-0/0/0").unwrap();
    let link_23 = topo.connect(r2, "ge-0/0/1", r3, "ge-0/0/0").unwrap();

    cfg_commit(
        &mut topo,
        &mut engine,
        r1,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.12.1/30",
            "set routing-options router-id 1.1.1.1",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/0.0",
            // Indirect next-hop 3.3.3.3 WITH resolve -> should resolve via OSPF!
            "set routing-options static route 10.77.0.0/24 next-hop 3.3.3.3 resolve",
            // Indirect next-hop 3.3.3.3 WITHOUT resolve -> must stay inactive!
            "set routing-options static route 10.78.0.0/24 next-hop 3.3.3.3",
        ],
    );

    cfg_commit(
        &mut topo,
        &mut engine,
        r2,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.12.2/30",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.0.23.1/30",
            "set routing-options router-id 2.2.2.2",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/0.0",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/1.0",
            "set routing-options static route 10.77.0.0/24 next-hop 10.0.23.2",
        ],
    );

    cfg_commit(
        &mut topo,
        &mut engine,
        r3,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.23.2/30",
            "set interfaces lo0 unit 0 family inet address 3.3.3.3/32",
            "set interfaces lo0 unit 1 family inet address 10.77.0.1/24",
            "set routing-options router-id 3.3.3.3",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/0.0",
            "set protocols ospf area 0.0.0.0 interface lo0.0 passive",
        ],
    );

    let r1_fib = show_cmd(&mut topo, &mut engine, r1, "show route forwarding-table");
    assert!(
        r1_fib.contains("10.77.0.0/24") && r1_fib.contains("to 10.0.12.2 via ge-0/0/0"),
        "Recursive static route with `resolve` must be active in FIB:\n{r1_fib}"
    );
    assert!(
        !r1_fib.contains("10.78.0.0/24"),
        "Indirect static route WITHOUT `resolve` must remain inactive (not in FIB):\n{r1_fib}"
    );

    // Positive ping via recursively resolved static route
    let ping_res = engine.run_ping(&mut topo, r1, Ipv4Addr::new(10, 77, 0, 1), 2);
    assert_eq!(
        ping_res.received, 2,
        "Ping via recursively resolved static route must succeed"
    );

    // Disconnect R2-R3 -> OSPF route to 3.3.3.3 disappears -> static `resolve` route becomes inactive!
    topo.disconnect(link_23);
    recompute_control_plane(&mut topo);
    let r1_fib_down = show_cmd(&mut topo, &mut engine, r1, "show route forwarding-table");
    assert!(
        !r1_fib_down.contains("10.77.0.0/24"),
        "Recursive static route must become inactive when IGP route to 3.3.3.3 vanishes:\n{r1_fib_down}"
    );
    assert_eq!(
        engine.run_ping(&mut topo, r1, Ipv4Addr::new(10, 77, 0, 1), 2).received,
        0
    );

    // Reconnect -> OSPF recovers -> recursive static route & ping recover!
    topo.connect(r2, "ge-0/0/1", r3, "ge-0/0/0").unwrap();
    recompute_control_plane(&mut topo);
    assert_eq!(
        engine.run_ping(&mut topo, r1, Ipv4Addr::new(10, 77, 0, 1), 2).received,
        2
    );

    // --- Part B: Static `next-table` cross-VR forwarding + mutual loop guard ---
    let mut nt_topo = Topology::new();
    let mut nt_eng = SimEngine::new();
    let hub = nt_topo.add_device(DeviceKind::Router, [200.0, 0.0]);
    let peer_a = nt_topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    let peer_b = nt_topo.add_device(DeviceKind::Router, [400.0, 0.0]);

    nt_topo.connect(hub, "ge-0/0/0", peer_a, "ge-0/0/0").unwrap();
    nt_topo.connect(hub, "ge-0/0/1", peer_b, "ge-0/0/0").unwrap();

    cfg_commit(
        &mut nt_topo,
        &mut nt_eng,
        peer_a,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.10.0.2/24",
            "set routing-options static route 0.0.0.0/0 next-hop 10.10.0.1",
        ],
    );
    cfg_commit(
        &mut nt_topo,
        &mut nt_eng,
        peer_b,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.20.0.2/24",
            "set routing-options static route 0.0.0.0/0 next-hop 10.20.0.1",
        ],
    );
    cfg_commit(
        &mut nt_topo,
        &mut nt_eng,
        hub,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.10.0.1/24",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.20.0.1/24",
            "set routing-instances VR-A instance-type virtual-router",
            "set routing-instances VR-A interface ge-0/0/0.0",
            "set routing-instances VR-A routing-options static route 10.20.0.0/24 next-table VR-B.inet.0",
            "set routing-instances VR-B instance-type virtual-router",
            "set routing-instances VR-B interface ge-0/0/1.0",
            "set routing-instances VR-B routing-options static route 10.10.0.0/24 next-table VR-A.inet.0",
        ],
    );

    // Verify `show route` renders `to table <name>` cleanly
    let vra_rt = show_cmd(&mut nt_topo, &mut nt_eng, hub, "show route table VR-A.inet.0");
    assert!(
        vra_rt.contains("10.20.0.0/24") && vra_rt.contains("to table VR-B.inet.0"),
        "show route must render `to table VR-B.inet.0`:\n{vra_rt}"
    );

    // Positive cross-VR ping via `next-table`
    let ping_nt = nt_eng.run_ping(&mut nt_topo, peer_a, Ipv4Addr::new(10, 20, 0, 2), 2);
    assert_eq!(
        ping_nt.received, 2,
        "Cross-VR ping via `next-table` must succeed"
    );

    // Negative loop guard: mutual `next-table` loop (VR-A <-> VR-B for 10.99.99.0/24)
    // is either rejected at commit (`error: Next-table may loop`) or safely dropped at forwarding time.
    let mut loop_sess = CliSession::default();
    let _ = execute_cli_line(&mut nt_topo, &mut nt_eng, hub, &mut loop_sess, "configure");
    let _ = execute_cli_line(
        &mut nt_topo,
        &mut nt_eng,
        hub,
        &mut loop_sess,
        "set routing-instances VR-A routing-options static route 10.99.99.0/24 next-table VR-B.inet.0",
    );
    let _ = execute_cli_line(
        &mut nt_topo,
        &mut nt_eng,
        hub,
        &mut loop_sess,
        "set routing-instances VR-B routing-options static route 10.99.99.0/24 next-table VR-A.inet.0",
    );
    let loop_commit = execute_cli_line(&mut nt_topo, &mut nt_eng, hub, &mut loop_sess, "commit");
    if loop_commit.is_error {
        assert!(
            loop_commit.text.to_ascii_lowercase().contains("loop"),
            "Expected Next-table loop rejection error, got: {}",
            loop_commit.text
        );
    } else {
        let ping_loop = nt_eng.run_ping(&mut nt_topo, peer_a, Ipv4Addr::new(10, 99, 99, 1), 2);
        assert_eq!(
            ping_loop.received, 0,
            "Mutual next-table loop must safely drop without panicking"
        );
    }
}

// ============================================================================
// 5. IPv6 Protocol-Independent Routing: `rib inet6.0 aggregate`, `rib-groups`,
//    and `rib inet6.0 static ... next-table`
// ============================================================================

#[test]
fn test_track1b_ipv6_aggregate_rib_group_and_static_next_table() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();

    let r1 = topo.add_device(DeviceKind::Router, [200.0, 100.0]);
    let r2 = topo.add_device(DeviceKind::Router, [0.0, 100.0]);
    let r3 = topo.add_device(DeviceKind::Router, [400.0, 0.0]);
    let r4 = topo.add_device(DeviceKind::Router, [400.0, 200.0]);

    topo.connect(r1, "ge-0/0/0", r2, "ge-0/0/0").unwrap();
    topo.connect(r1, "ge-0/0/1", r3, "ge-0/0/0").unwrap();
    topo.connect(r1, "ge-0/0/2", r4, "ge-0/0/0").unwrap();

    cfg_commit(
        &mut topo,
        &mut engine,
        r2,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:12::2/64",
            "set routing-options rib inet6.0 static route ::/0 next-hop 2001:db8:12::1",
        ],
    );
    cfg_commit(
        &mut topo,
        &mut engine,
        r3,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:60::2/64",
            "set routing-options rib inet6.0 static route ::/0 next-hop 2001:db8:60::1",
        ],
    );
    cfg_commit(
        &mut topo,
        &mut engine,
        r4,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:70::2/64",
            "set routing-options rib inet6.0 static route ::/0 next-hop 2001:db8:70::1",
        ],
    );

    cfg_commit(
        &mut topo,
        &mut engine,
        r1,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:12::1/64",
            "set interfaces ge-0/0/1 unit 0 family inet6 address 2001:db8:60::1/64",
            "set interfaces ge-0/0/2 unit 0 family inet6 address 2001:db8:70::1/64",
            "set interfaces lo0 unit 0 family inet6 address 2001:db8:10:1::1/64",
            "set interfaces lo0 unit 1 family inet6 address 2001:db8:11:1::1/64",
            // H-01: bare IPv6 aggregate defaults to Reject; explicit `discard` silently drops
            "set routing-options rib inet6.0 aggregate route 2001:db8:10::/48",
            "set routing-options rib inet6.0 aggregate route 2001:db8:11::/48 discard",
            "set routing-options rib inet6.0 aggregate route 2001:db8:99::/48 discard",
            // VR6 <-> master via IPv6 rib-groups; VR6 <-> VR6_B via IPv6 next-table (+ mutual loop guard)
            "set routing-instances VR6 instance-type virtual-router",
            "set routing-instances VR6 interface ge-0/0/1.0",
            "set routing-instances VR6_B instance-type virtual-router",
            "set routing-instances VR6_B interface ge-0/0/2.0",
            "set routing-options rib-groups RG-V6 import-rib [ inet6.0 VR6.inet6.0 ]",
            "set routing-options rib-groups RG-VR6-TO-M import-rib [ VR6.inet6.0 inet6.0 ]",
            "set routing-options interface-routes rib-group inet6 RG-V6",
            "set routing-instances VR6 routing-options interface-routes rib-group inet6 RG-VR6-TO-M",
            "set routing-instances VR6 routing-options rib VR6.inet6.0 static route 2001:db8:70::/64 next-table VR6_B.inet6.0",
            "set routing-instances VR6_B routing-options rib VR6_B.inet6.0 static route 2001:db8:60::/64 next-table VR6.inet6.0",
        ],
    );

    // 1. Bare IPv6 aggregate is active as Reject; explicit discard aggregate is active as Discard; empty is hidden
    let r1_v6_reject_detail = show_cmd(
        &mut topo,
        &mut engine,
        r1,
        "show route table inet6.0 2001:db8:10::/48 detail",
    );
    assert!(
        r1_v6_reject_detail.contains("*[Aggregate/130]")
            && r1_v6_reject_detail.contains("Reject")
            && r1_v6_reject_detail.contains("Contributing Routes:")
            && r1_v6_reject_detail.contains("2001:db8:10:1::/64"),
        "Bare IPv6 aggregate must default to Reject with Contributing Routes:\n{r1_v6_reject_detail}"
    );
    let r1_v6_discard_detail = show_cmd(
        &mut topo,
        &mut engine,
        r1,
        "show route table inet6.0 2001:db8:11::/48 detail",
    );
    assert!(
        r1_v6_discard_detail.contains("*[Aggregate/130]")
            && r1_v6_discard_detail.contains("Discard"),
        "Explicit discard IPv6 aggregate must be Discard:\n{r1_v6_discard_detail}"
    );
    let r1_v6_all = show_cmd(&mut topo, &mut engine, r1, "show route table inet6.0");
    assert!(
        !r1_v6_all.contains("2001:db8:99::/48"),
        "IPv6 aggregate with no contributors must remain hidden:\n{r1_v6_all}"
    );

    // 2. Real SimEngine::run_ping_v6 E2E: bare IPv6 aggregate returns ICMPv6 Unreachable; explicit discard drops silently
    let ping_v6_reject = engine.run_ping_v6(
        &mut topo,
        r2,
        "2001:db8:10:ff::1".parse::<Ipv6Addr>().unwrap(),
        2,
    );
    assert_eq!(ping_v6_reject.received, 0);
    assert!(
        ping_v6_reject
            .lines
            .iter()
            .any(|l| l.contains("Unreachable") || l.contains("unreachable")),
        "Bare IPv6 aggregate (default Reject) must return ICMPv6 Destination Unreachable:\n{:?}",
        ping_v6_reject.lines
    );

    let ping_v6_discard = engine.run_ping_v6(
        &mut topo,
        r2,
        "2001:db8:11:ff::1".parse::<Ipv6Addr>().unwrap(),
        2,
    );
    assert_eq!(ping_v6_discard.received, 0);
    assert!(
        !ping_v6_discard
            .lines
            .iter()
            .any(|l| l.contains("Unreachable") || l.contains("unreachable")),
        "Explicit discard IPv6 aggregate must silently drop without ICMPv6 Unreachable:\n{:?}",
        ping_v6_discard.lines
    );

    // 3. Real SimEngine::run_ping_v6 E2E: IPv6 rib-groups cross-VR ping (R3 in VR6 <-> R2 in master)
    let vr6_tbl = show_cmd(&mut topo, &mut engine, r1, "show route table VR6.inet6.0");
    assert!(
        vr6_tbl.contains("2001:db8:12::/64") && vr6_tbl.contains("*[Direct/0]"),
        "IPv6 interface-routes rib-group must leak 2001:db8:12::/64 into VR6.inet6.0:\n{vr6_tbl}"
    );
    assert!(
        vr6_tbl.contains("2001:db8:70::/64") && vr6_tbl.contains("to table VR6_B.inet6.0"),
        "IPv6 static next-table must render cleanly:\n{vr6_tbl}"
    );
    let ping_rg_v6 = engine.run_ping_v6(
        &mut topo,
        r3,
        "2001:db8:12::2".parse::<Ipv6Addr>().unwrap(),
        2,
    );
    assert_eq!(
        ping_rg_v6.received, 2,
        "IPv6 rib-groups cross-VR ping (R3 -> R2) must succeed:\n{:?}",
        ping_rg_v6.lines
    );

    // 4. Real SimEngine::run_ping_v6 E2E: IPv6 next-table cross-VR ping (R3 in VR6 <-> R4 in VR6_B) + loop guard
    let ping_nt_v6 = engine.run_ping_v6(
        &mut topo,
        r3,
        "2001:db8:70::2".parse::<Ipv6Addr>().unwrap(),
        2,
    );
    assert_eq!(
        ping_nt_v6.received, 2,
        "IPv6 next-table cross-VR ping (R3 -> R4) must succeed:\n{:?}",
        ping_nt_v6.lines
    );
    let mut v6_loop_sess = CliSession::default();
    let _ = execute_cli_line(&mut topo, &mut engine, r1, &mut v6_loop_sess, "configure");
    let _ = execute_cli_line(
        &mut topo,
        &mut engine,
        r1,
        &mut v6_loop_sess,
        "set routing-instances VR6 routing-options rib VR6.inet6.0 static route 2001:db8:dead::/48 next-table VR6_B.inet6.0",
    );
    let _ = execute_cli_line(
        &mut topo,
        &mut engine,
        r1,
        &mut v6_loop_sess,
        "set routing-instances VR6_B routing-options rib VR6_B.inet6.0 static route 2001:db8:dead::/48 next-table VR6.inet6.0",
    );
    let v6_loop_commit = execute_cli_line(&mut topo, &mut engine, r1, &mut v6_loop_sess, "commit");
    if v6_loop_commit.is_error {
        assert!(
            v6_loop_commit.text.to_ascii_lowercase().contains("loop"),
            "Expected IPv6 Next-table loop rejection error, got: {}",
            v6_loop_commit.text
        );
    } else {
        let ping_loop_v6 = engine.run_ping_v6(
            &mut topo,
            r3,
            "2001:db8:dead::1".parse::<Ipv6Addr>().unwrap(),
            2,
        );
        assert_eq!(
            ping_loop_v6.received, 0,
            "Mutual IPv6 next-table loop must safely terminate with 0 received"
        );
    }
}

// ============================================================================
// 6. Audit Regressions: IPv6-only policy fail-closed on IPv4, `rib inet.0 static`
//    + compound `aggregate defaults`, OSPF aggregate export/withdraw, and
//    `generate` backed by a leaked contributor
// ============================================================================

#[test]
fn test_track1b_audit_regressions_v6_policy_fail_closed_ospf_agg_and_leaked_generate() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();

    // Topology: R_SRC --(OSPF)-- R_HUB --(OSPF)-- R_PEER
    // Plus R_HUB has VR-LEAK with an interface connected to R_VR.
    let r_src = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    let r_hub = topo.add_device(DeviceKind::Router, [200.0, 0.0]);
    let r_peer = topo.add_device(DeviceKind::Router, [400.0, 0.0]);
    let r_vr = topo.add_device(DeviceKind::Router, [200.0, 200.0]);

    let link_src_hub = topo.connect(r_src, "ge-0/0/0", r_hub, "ge-0/0/0").unwrap();
    topo.connect(r_hub, "ge-0/0/1", r_peer, "ge-0/0/0").unwrap();
    topo.connect(r_hub, "ge-0/0/2", r_vr, "ge-0/0/0").unwrap();

    cfg_commit(
        &mut topo,
        &mut engine,
        r_src,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.60.12.1/30",
            "set interfaces lo0 unit 0 family inet address 10.66.1.1/24",
            "set interfaces lo0 unit 1 family inet address 10.66.200.1/24",
            "set routing-options router-id 60.0.0.1",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/0.0",
            "set protocols ospf area 0.0.0.0 interface lo0.0 passive",
            "set routing-options static route 0.0.0.0/0 next-hop 10.60.12.2",
        ],
    );

    cfg_commit(
        &mut topo,
        &mut engine,
        r_peer,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.60.23.2/30",
            "set routing-options router-id 60.0.0.3",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/0.0",
        ],
    );

    cfg_commit(
        &mut topo,
        &mut engine,
        r_vr,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.60.99.2/30",
            "set routing-options static route 0.0.0.0/0 next-hop 10.60.99.1",
        ],
    );

    cfg_commit(
        &mut topo,
        &mut engine,
        r_hub,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.60.12.2/30",
            "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:60:1::1/64",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.60.23.1/30",
            "set interfaces ge-0/0/2 unit 0 family inet address 10.60.99.1/30",
            "set routing-options router-id 60.0.0.2",
            // Compound `aggregate defaults` + `rib inet.0 static`
            "set routing-options aggregate defaults preference 135 reject",
            "set routing-options aggregate route 10.66.0.0/16",
            "set routing-options rib inet.0 static route 10.88.0.0/24 discard",
            // OSPF exports active aggregate routes to R_PEER
            "set policy-options policy-statement OSPF-EXP-AGG term t1 from protocol aggregate",
            "set policy-options policy-statement OSPF-EXP-AGG term t1 then accept",
            "set protocols ospf export OSPF-EXP-AGG",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/0.0",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/1.0",
            // Bug #1 regression: IPv6-only `from route-filter` policy in VR-V6ONLY MUST NOT leak IPv4 routes!
            "set policy-options policy-statement V6-ONLY-IMP term t1 from instance master",
            "set policy-options policy-statement V6-ONLY-IMP term t1 from route-filter 2001:db8:60::/48 orlonger",
            "set policy-options policy-statement V6-ONLY-IMP term t1 then accept",
            "set routing-instances VR-V6ONLY instance-type virtual-router",
            "set routing-instances VR-V6ONLY routing-options instance-import [ V6-ONLY-IMP ]",
            // Bug #4 regression: leak 10.66.1.0/24 from master into VR-GEN, then `generate 0.0.0.0/0` in VR-GEN
            // backed by that leaked OSPF contributor -> R_VR can ping unadvertised 10.66.200.1 on R_SRC!
            "set policy-options policy-statement IMP-66-1 term t1 from instance master",
            "set policy-options policy-statement IMP-66-1 term t1 from route-filter 10.66.1.0/24 exact",
            "set policy-options policy-statement IMP-66-1 term t1 then accept",
            "set policy-options policy-statement IMP-VR99 term t1 from instance VR-GEN",
            "set policy-options policy-statement IMP-VR99 term t1 from route-filter 10.60.99.0/30 exact",
            "set policy-options policy-statement IMP-VR99 term t1 then accept",
            "set routing-options instance-import [ IMP-VR99 ]",
            "set routing-instances VR-GEN instance-type virtual-router",
            "set routing-instances VR-GEN interface ge-0/0/2.0",
            "set routing-instances VR-GEN routing-options instance-import [ IMP-66-1 ]",
            "set routing-instances VR-GEN routing-options generate route 0.0.0.0/0",
        ],
    );

    // 1. Compound `aggregate defaults preference 135 reject` + `rib inet.0 static` both took effect
    let hub_rt = show_cmd(&mut topo, &mut engine, r_hub, "show route table inet.0");
    assert!(
        hub_rt.contains("10.66.0.0/16")
            && hub_rt.contains("*[Aggregate/135]")
            && hub_rt.contains("Reject"),
        "Compound `aggregate defaults preference 135 reject` must apply:\n{hub_rt}"
    );
    assert!(
        hub_rt.contains("10.88.0.0/24") && hub_rt.contains("*[Static/5]"),
        "`routing-options rib inet.0 static route` must be parsed and installed:\n{hub_rt}"
    );

    // 2. Bug #1 regression: VR-V6ONLY.inet.0 MUST stay empty (0 IPv4 routes leaked), while VR-V6ONLY.inet6.0 gets 2001:db8:60:1::/64
    let v6only_v4 = show_cmd(&mut topo, &mut engine, r_hub, "show route table VR-V6ONLY.inet.0");
    assert!(
        v6only_v4.contains("0 destinations, 0 routes"),
        "IPv6-only route-filter policy must fail closed on IPv4 routes:\n{v6only_v4}"
    );
    let v6only_v6 = show_cmd(&mut topo, &mut engine, r_hub, "show route table VR-V6ONLY.inet6.0");
    assert!(
        v6only_v6.contains("2001:db8:60:1::/64"),
        "IPv6-only route-filter policy must still leak matching IPv6 route:\n{v6only_v6}"
    );

    // 3. Bug #4 regression: VR-GEN's `generate 0.0.0.0/0` (backed by leaked master OSPF route) is active & forwards R_VR -> 10.66.200.1!
    let vrgen_rt = show_cmd(&mut topo, &mut engine, r_hub, "show route table VR-GEN.inet.0");
    assert!(
        vrgen_rt.contains("0.0.0.0/0")
            && vrgen_rt.contains("*[Aggregate/130]")
            && vrgen_rt.contains("to 10.60.12.1 via ge-0/0/0"),
        "Generate route backed by leaked contributor must be active in VR-GEN:\n{vrgen_rt}"
    );
    assert_eq!(
        engine
            .run_ping(&mut topo, r_vr, Ipv4Addr::new(10, 66, 200, 1), 2)
            .received,
        2,
        "Generate route backed by leaked contributor must forward data-plane traffic via origin VRF"
    );

    // 4. OSPF export of active aggregate 10.66.0.0/16 to R_PEER + withdrawal on contributor disconnect
    let peer_ospf = show_cmd(&mut topo, &mut engine, r_peer, "show route protocol ospf");
    assert!(
        peer_ospf.contains("10.66.0.0/16"),
        "R_PEER must learn active aggregate 10.66.0.0/16 exported via OSPF:\n{peer_ospf}"
    );
    topo.disconnect(link_src_hub);
    recompute_control_plane(&mut topo);
    let peer_ospf_down = show_cmd(&mut topo, &mut engine, r_peer, "show route protocol ospf");
    assert!(
        !peer_ospf_down.contains("10.66.0.0/16"),
        "R_PEER must lose OSPF-exported aggregate when contributors disappear:\n{peer_ospf_down}"
    );
}

// ============================================================================
// 7. Sprint 4.1c H-01 & H-10: Bare IPv4 aggregate default Reject vs explicit
//    Discard, plus IPv6 aggregate community population & MP-BGPv6 propagation
// ============================================================================

#[test]
fn test_s41c_h01_bare_aggregate_default_reject_and_h10_v6_aggregate_community() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();

    let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    let r2 = topo.add_device(DeviceKind::Router, [200.0, 0.0]);
    topo.connect(r1, "ge-0/0/0", r2, "ge-0/0/0").unwrap();

    cfg_commit(
        &mut topo,
        &mut engine,
        r1,
        &[
            "set system host-name R1",
            "set routing-options router-id 1.1.1.1",
            "set routing-options autonomous-system 65001",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.12.1/30",
            "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:12::1/64",
            "set interfaces lo0 unit 0 family inet address 10.40.1.1/24",
            "set interfaces lo0 unit 1 family inet address 10.41.1.1/24",
            "set interfaces lo0 unit 0 family inet6 address 2001:db8:40:1::1/64",
            // H-01: bare IPv4 aggregate (no discard/reject) MUST default to Reject
            "set routing-options aggregate route 10.40.0.0/16",
            // Explicit discard IPv4 aggregate MUST be Discard
            "set routing-options aggregate route 10.41.0.0/16 discard",
            // H-10: IPv6 aggregate with community + P2 origin/atomic-aggregate/tag
            "set policy-options community AGG_COMM members 65001:400",
            "set routing-options rib inet6.0 aggregate route 2001:db8:40::/48 community AGG_COMM",
            "set routing-options rib inet6.0 aggregate route 2001:db8:40::/48 tag 400",
            "set policy-options policy-statement EXP_AGG6 term t1 from protocol aggregate",
            "set policy-options policy-statement EXP_AGG6 term t1 from community AGG_COMM",
            "set policy-options policy-statement EXP_AGG6 term t1 then accept",
            "set policy-options policy-statement EXP_AGG6 term t2 then reject",
            "set protocols bgp group EBGP6 type external",
            "set protocols bgp group EBGP6 family inet6 unicast",
            "set protocols bgp group EBGP6 export EXP_AGG6",
            "set protocols bgp group EBGP6 neighbor 2001:db8:12::2 peer-as 65002",
        ],
    );

    cfg_commit(
        &mut topo,
        &mut engine,
        r2,
        &[
            "set system host-name R2",
            "set routing-options router-id 2.2.2.2",
            "set routing-options autonomous-system 65002",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.12.2/30",
            "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:12::2/64",
            "set routing-options static route 0.0.0.0/0 next-hop 10.0.12.1",
            "set policy-options community AGG_COMM members 65001:400",
            "set policy-options policy-statement IMP_COMM term t1 from community AGG_COMM",
            "set policy-options policy-statement IMP_COMM term t1 then local-preference 250",
            "set policy-options policy-statement IMP_COMM term t1 then accept",
            "set protocols bgp group EBGP6 type external",
            "set protocols bgp group EBGP6 family inet6 unicast",
            "set protocols bgp group EBGP6 import IMP_COMM",
            "set protocols bgp group EBGP6 neighbor 2001:db8:12::1 peer-as 65001",
        ],
    );

    // H-01 IPv4: bare aggregate defaults to Reject -> ICMP Unreachable
    let r1_agg4 = show_cmd(&mut topo, &mut engine, r1, "show route protocol aggregate");
    assert!(
        r1_agg4.contains("10.40.0.0/16") && r1_agg4.contains("Reject"),
        "Bare IPv4 aggregate must default to Reject:\n{r1_agg4}"
    );
    let ping_rej = engine.run_ping(&mut topo, r2, Ipv4Addr::new(10, 40, 200, 1), 2);
    assert_eq!(ping_rej.received, 0);
    assert!(
        ping_rej
            .lines
            .iter()
            .any(|l| l.contains("Unreachable") || l.contains("unreachable")),
        "Bare IPv4 aggregate must return ICMP Unreachable:\n{:?}",
        ping_rej.lines
    );
    let ping_disc = engine.run_ping(&mut topo, r2, Ipv4Addr::new(10, 41, 200, 1), 2);
    assert_eq!(ping_disc.received, 0);
    assert!(
        !ping_disc
            .lines
            .iter()
            .any(|l| l.contains("Unreachable") || l.contains("unreachable")),
        "Explicit discard IPv4 aggregate must drop silently:\n{:?}",
        ping_disc.lines
    );

    // H-10 IPv6: aggregate_communities populated, exported via MP-BGPv6, and matched on R2 with LP=250
    let comms = topo.devices[&r1]
        .aggregate_communities
        .get(&(None, "2001:db8:40::/48".to_string()))
        .expect("R1 must populate aggregate_communities for IPv6 aggregate 2001:db8:40::/48");
    assert!(
        comms.iter().any(|c| c == "65001:400"),
        "Expected 65001:400 in IPv6 aggregate_communities, got: {comms:?}"
    );
    let r2_bgp6 = topo.devices[&r2]
        .dynamic_routes_v6
        .iter()
        .find(|r| r.prefix == "2001:db8:40::/48".parse().unwrap())
        .expect("R2 must receive IPv6 aggregate 2001:db8:40::/48 with matching community");
    assert_eq!(
        r2_bgp6.local_pref, 250,
        "R2 import policy matching community 65001:400 must set local-preference 250"
    );
    let meta = junos_core::protocols::pir::lookup_aggregate_meta(
        &topo.devices[&r1],
        None,
        "2001:db8:40::/48",
        true,
    );
    assert_eq!(meta.tag, Some(400));
}

// ============================================================================
// 8. Sprint 4.1c H-02: Multi-term IPv6 routing policy attribute accumulation,
//    IPv6 `prefix-list-filter` (> /32), and OSPFv3 / IS-IS IPv6 real as_path & communities
// ============================================================================

#[test]
fn test_s41c_h02_ipv6_multi_term_policy_prefix_list_filter_and_igp_attrs() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();

    // CE (AS 65100) --eBGP6-- PE1 (AS 65000) --+-- iBGP6  --> PE_BGP
    //                                          +-- OSPFv3 --> PE_OSPF3
    //                                          +-- IS-IS6 --> PE_ISIS6
    let ce = topo.add_device(DeviceKind::Router, [0.0, 100.0]);
    let pe1 = topo.add_device(DeviceKind::Router, [200.0, 100.0]);
    let pe_bgp = topo.add_device(DeviceKind::Router, [400.0, 0.0]);
    let pe_ospf3 = topo.add_device(DeviceKind::Router, [400.0, 100.0]);
    let pe_isis6 = topo.add_device(DeviceKind::Router, [400.0, 200.0]);

    topo.connect(ce, "ge-0/0/0", pe1, "ge-0/0/0").unwrap();
    topo.connect(pe1, "ge-0/0/1", pe_bgp, "ge-0/0/0").unwrap();
    topo.connect(pe1, "ge-0/0/2", pe_ospf3, "ge-0/0/0").unwrap();
    topo.connect(pe1, "ge-0/0/3", pe_isis6, "ge-0/0/0").unwrap();

    cfg_commit(
        &mut topo,
        &mut engine,
        ce,
        &[
            "set system host-name CE",
            "set routing-options router-id 10.0.0.1",
            "set routing-options autonomous-system 65100",
            "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:c1::1/64",
            "set interfaces lo0 unit 0 family inet6 address 2001:db8:a0:1::1/64",
            "set interfaces lo0 unit 1 family inet6 address 2001:db8:a0:2::1/128",
            // Multi-term export policy + route-filter with mask > /32 (upto /64)!
            "set policy-options community GOLD members 65100:777",
            "set policy-options policy-statement CE_EXP term T1 from route-filter 2001:db8:a0::/48 upto /64",
            "set policy-options policy-statement CE_EXP term T1 then metric 45",
            "set policy-options policy-statement CE_EXP term T1 then as-path-prepend \"65100 65100\"",
            "set policy-options policy-statement CE_EXP term T1 then community add GOLD",
            "set policy-options policy-statement CE_EXP term T2 from route-filter 2001:db8:a0::/48 upto /64",
            "set policy-options policy-statement CE_EXP term T2 then accept",
            "set policy-options policy-statement CE_EXP term T3 then reject",
            "set protocols bgp group EBGP6 type external",
            "set protocols bgp group EBGP6 family inet6 unicast",
            "set protocols bgp group EBGP6 export CE_EXP",
            "set protocols bgp group EBGP6 neighbor 2001:db8:c1::2 peer-as 65000",
        ],
    );

    cfg_commit(
        &mut topo,
        &mut engine,
        pe1,
        &[
            "set system host-name PE1",
            "set routing-options router-id 1.1.1.1",
            "set routing-options autonomous-system 65000",
            "set interfaces lo0 unit 0 family iso address 49.0001.0000.0000.0001.00",
            "set interfaces lo0 unit 0 family inet6 address 2001:db8:f::1/128",
            "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:c1::2/64",
            "set interfaces ge-0/0/1 unit 0 family inet6 address 2001:db8:12::1/64",
            "set interfaces ge-0/0/2 unit 0 family inet6 address 2001:db8:13::1/64",
            "set interfaces ge-0/0/3 unit 0 family iso",
            "set interfaces ge-0/0/3 unit 0 family inet6 address 2001:db8:14::1/64",
            "set policy-options as-path FROM_65100 \"65100+\"",
            "set policy-options community GOLD members 65100:777",
            // Multi-term iBGP export policy: T1 sets LP 220 & next-hop self; T2 accepts
            "set policy-options policy-statement IBGP_EXP term T1 from protocol bgp",
            "set policy-options policy-statement IBGP_EXP term T1 from community GOLD",
            "set policy-options policy-statement IBGP_EXP term T1 then local-preference 220",
            "set policy-options policy-statement IBGP_EXP term T1 then next-hop self",
            "set policy-options policy-statement IBGP_EXP term T2 from protocol bgp",
            "set policy-options policy-statement IBGP_EXP term T2 then accept",
            // Multi-term OSPFv3 export matching real BGP `as-path` and setting external type 1 + metric 25
            "set policy-options policy-statement OSPF3_EXP term T1 from protocol bgp",
            "set policy-options policy-statement OSPF3_EXP term T1 from as-path FROM_65100",
            "set policy-options policy-statement OSPF3_EXP term T1 then external type 1",
            "set policy-options policy-statement OSPF3_EXP term T1 then metric 25",
            "set policy-options policy-statement OSPF3_EXP term T2 from protocol bgp",
            "set policy-options policy-statement OSPF3_EXP term T2 then accept",
            "set policy-options policy-statement OSPF3_EXP term T3 then reject",
            // IS-IS IPv6 export matching real BGP `as-path`
            "set policy-options policy-statement ISIS6_EXP term T1 from protocol bgp",
            "set policy-options policy-statement ISIS6_EXP term T1 from as-path FROM_65100",
            "set policy-options policy-statement ISIS6_EXP term T1 then metric 33",
            "set policy-options policy-statement ISIS6_EXP term T2 from protocol bgp",
            "set policy-options policy-statement ISIS6_EXP term T2 then accept",
            "set policy-options policy-statement ISIS6_EXP term T3 then reject",
            "set protocols bgp group EBGP6 type external",
            "set protocols bgp group EBGP6 family inet6 unicast",
            "set protocols bgp group EBGP6 neighbor 2001:db8:c1::1 peer-as 65100",
            "set protocols bgp group IBGP6 type internal",
            "set protocols bgp group IBGP6 local-address 2001:db8:12::1",
            "set protocols bgp group IBGP6 family inet6 unicast",
            "set protocols bgp group IBGP6 export IBGP_EXP",
            "set protocols bgp group IBGP6 neighbor 2001:db8:12::2",
            "set protocols ospf3 export OSPF3_EXP",
            "set protocols ospf3 area 0.0.0.0 interface ge-0/0/2.0 interface-type p2p",
            "set protocols ospf3 area 0.0.0.0 interface lo0.0 passive",
            "set protocols isis export ISIS6_EXP",
            "set protocols isis interface ge-0/0/3.0",
            "set protocols isis interface lo0.0 passive",
        ],
    );

    cfg_commit(
        &mut topo,
        &mut engine,
        pe_bgp,
        &[
            "set system host-name PE_BGP",
            "set routing-options router-id 2.2.2.2",
            "set routing-options autonomous-system 65000",
            "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:12::2/64",
            "set protocols bgp group IBGP6 type internal",
            "set protocols bgp group IBGP6 local-address 2001:db8:12::2",
            "set protocols bgp group IBGP6 family inet6 unicast",
            "set protocols bgp group IBGP6 neighbor 2001:db8:12::1",
        ],
    );

    // P2 OSPFv3 check: `reference-bandwidth 10g` (1G ge-0/0/0 -> cost 10), `preference 12`, `external-preference 155`
    cfg_commit(
        &mut topo,
        &mut engine,
        pe_ospf3,
        &[
            "set system host-name PE_OSPF3",
            "set routing-options router-id 3.3.3.3",
            "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:13::2/64",
            "set protocols ospf3 reference-bandwidth 10g",
            "set protocols ospf3 preference 12",
            "set protocols ospf3 external-preference 155",
            "set protocols ospf3 area 0.0.0.0 interface ge-0/0/0.0 interface-type p2p",
        ],
    );

    cfg_commit(
        &mut topo,
        &mut engine,
        pe_isis6,
        &[
            "set system host-name PE_ISIS6",
            "set interfaces lo0 unit 0 family iso address 49.0001.0000.0000.0004.00",
            "set interfaces ge-0/0/0 unit 0 family iso",
            "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:14::2/64",
            "set protocols isis interface ge-0/0/0.0",
            "set protocols isis interface lo0.0 passive",
        ],
    );

    let pfx64: junos_core::Ipv6Cidr = "2001:db8:a0:1::/64".parse().unwrap();
    let pfx128: junos_core::Ipv6Cidr = "2001:db8:a0:2::1/128".parse().unwrap();

    // 1. `route-filter ... upto /64` allowed /64 and rejected /128
    assert!(
        !topo.devices[&pe1]
            .dynamic_routes_v6
            .iter()
            .any(|r| r.prefix == pfx128),
        "route-filter upto /64 must reject /128"
    );

    // 2. Multi-term eBGP + iBGP preserved MED=45, AS-path prepend [65100, 65100, 65100], LP=220, next-hop self!
    let pe_bgp_rt = topo.devices[&pe_bgp]
        .dynamic_routes_v6
        .iter()
        .find(|r| r.prefix == pfx64 && r.protocol == junos_core::RoutingProtocol::Bgp)
        .expect("PE_BGP must learn 2001:db8:a0:1::/64 via iBGP6");
    assert_eq!(pe_bgp_rt.local_pref, 220, "T1 local-preference 220 must survive T2 accept");
    assert_eq!(pe_bgp_rt.med, 45, "CE T1 metric 45 must survive T2 accept");
    assert_eq!(
        pe_bgp_rt.as_path,
        vec![65100, 65100, 65100],
        "CE T1 as-path-prepend must survive T2 accept"
    );
    assert_eq!(
        pe_bgp_rt.next_hop_ip,
        "2001:db8:12::1".parse::<Ipv6Addr>().unwrap(),
        "PE1 T1 next-hop self must survive T2 accept"
    );

    // 3. OSPFv3 multi-term export matched real `as-path`, preserved E1 + metric 25, and honored
    //    PE_OSPF3's `reference-bandwidth 10g` (cost 10 + 25 = 35) & `external-preference 155`!
    let pe_ospf3_rt = topo.devices[&pe_ospf3]
        .dynamic_routes_v6
        .iter()
        .find(|r| r.prefix == pfx64 && r.protocol == junos_core::RoutingProtocol::Ospf)
        .expect("PE_OSPF3 must learn 2001:db8:a0:1::/64 via OSPFv3 matching `from as-path`");
    assert_eq!(
        pe_ospf3_rt.metric, 35,
        "OSPFv3 T1 E1 metric 25 + ref-bw 10g cost 10 must equal 35"
    );
    assert_eq!(
        pe_ospf3_rt.preference, 155,
        "OSPFv3 `external-preference 155` must apply to external routes"
    );
    let pe_ospf3_intra = topo.devices[&pe_ospf3]
        .dynamic_routes_v6
        .iter()
        .find(|r| r.prefix == "2001:db8:f::1/128".parse().unwrap())
        .expect("PE_OSPF3 must learn PE1 loopback via OSPFv3");
    assert_eq!(
        pe_ospf3_intra.preference, 12,
        "OSPFv3 `preference 12` must apply to internal routes"
    );
    // P2: ASBR PE1 self-originates External Type 5 LSA in its own LSDB!
    let pe1_lsdb = show_cmd(&mut topo, &mut engine, pe1, "show ospf3 database");
    assert!(
        pe1_lsdb.contains("Extern"),
        "ASBR PE1 must self-originate OSPFv3 External LSA:\n{pe1_lsdb}"
    );

    // 4. IS-IS IPv6 export matched real `as-path` and preserved T1 metric 33 (10 + 33 = 43)
    let pe_isis6_rt = topo.devices[&pe_isis6]
        .dynamic_routes_v6
        .iter()
        .find(|r| r.prefix == pfx64 && r.protocol == junos_core::RoutingProtocol::Isis)
        .expect("PE_ISIS6 must learn 2001:db8:a0:1::/64 via IS-IS IPv6 matching `from as-path`");
    assert_eq!(
        pe_isis6_rt.metric, 43,
        "IS-IS IPv6 T1 metric 33 must survive T2 accept (cost 10 + 33 = 43)"
    );

    // 5. H-02: Verify `prefix-list-filter` parses IPv6 masks > /32 (`upto /64` & `prefix-length-range /48-/64`)
    //    and breaks equal-length inline match-mode ties cleanly via `parse_policy_options` + `evaluate_export_policy_v6_with_context`.
    let mut cfg_node = junos_core::ConfigNode::new();
    cfg_node.set(&[
        "policy-options".into(),
        "prefix-list".into(),
        "PL_V6".into(),
        "2001:db8:a0::/48".into(),
    ]);
    cfg_node.set(&[
        "policy-options".into(),
        "policy-statement".into(),
        "PLF_V6".into(),
        "term".into(),
        "T1".into(),
        "from".into(),
        "prefix-list-filter".into(),
        "PL_V6".into(),
        "upto".into(),
        "/64".into(),
    ]);
    cfg_node.set(&[
        "policy-options".into(),
        "policy-statement".into(),
        "PLF_V6".into(),
        "term".into(),
        "T1".into(),
        "then".into(),
        "local-preference".into(),
        "240".into(),
    ]);
    cfg_node.set(&[
        "policy-options".into(),
        "policy-statement".into(),
        "PLF_V6".into(),
        "term".into(),
        "T2".into(),
        "from".into(),
        "prefix-list-filter".into(),
        "PL_V6".into(),
        "prefix-length-range".into(),
        "/48-/64".into(),
        "accept".into(),
    ]);
    let popts = junos_core::protocols::firewall_policy::parse_policy_options(&cfg_node);
    let ctx = junos_core::protocols::firewall_policy::PolicyRouteContext::default();
    let ev64 = junos_core::protocols::firewall_policy::evaluate_export_policy_v6_with_context(
        &popts,
        "PLF_V6",
        pfx64,
        &ctx,
    );
    assert_eq!(
        ev64.decision,
        junos_core::protocols::firewall_policy::PolicyEvalDecision::Accept,
        "prefix-list-filter upto /64 + range /48-/64 must match /64"
    );
    assert_eq!(
        ev64.local_pref,
        Some(240),
        "inline prefix-list-filter accept in T2 must preserve T1 local-preference 240"
    );
    let ev128 = junos_core::protocols::firewall_policy::evaluate_export_policy_v6_with_context(
        &popts,
        "PLF_V6",
        pfx128,
        &ctx,
    );
    assert_ne!(
        ev128.decision,
        junos_core::protocols::firewall_policy::PolicyEvalDecision::Accept,
        "prefix-list-filter upto /64 must NOT match /128"
    );
}

// ============================================================================
// 9. Sprint 4.1c H-04: `rib-groups` strict `(binding_vrf, binding_family)` match
// ============================================================================

#[test]
fn test_s41c_h04_rib_groups_strict_instance_and_family_isolation() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();

    let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    let r2 = topo.add_device(DeviceKind::Router, [200.0, 0.0]);
    topo.connect(r1, "ge-0/0/0", r2, "ge-0/0/0").unwrap();

    cfg_commit(
        &mut topo,
        &mut engine,
        r1,
        &[
            "set system host-name R1",
            "set routing-options router-id 1.1.1.1",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.12.1/30",
            "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:12::1/64",
            "set interfaces lo0 unit 0 family inet address 10.55.1.1/24",
            "set interfaces lo0 unit 0 family inet6 address 2001:db8:55:1::1/64",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/0.0",
            "set protocols ospf area 0.0.0.0 interface lo0.0 passive",
            "set protocols ospf3 area 0.0.0.0 interface ge-0/0/0.0 interface-type p2p",
            "set protocols ospf3 area 0.0.0.0 interface lo0.0 passive",
        ],
    );

    cfg_commit(
        &mut topo,
        &mut engine,
        r2,
        &[
            "set system host-name R2",
            "set routing-options router-id 2.2.2.2",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.12.2/30",
            "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:12::2/64",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.91.0.1/24",
            "set routing-instances VR-A instance-type virtual-router",
            "set routing-instances VR-A interface ge-0/0/1.0",
            "set routing-instances VR-B instance-type virtual-router",
            "set routing-instances VR-C instance-type virtual-router",
            // Negative #1: VR-C binds RG_AB whose primary table is VR-A.inet.0 -> MUST NOT leak VR-A -> VR-B!
            "set routing-options rib-groups RG_AB import-rib [ VR-A.inet.0 VR-B.inet.0 ]",
            "set routing-instances VR-C routing-options interface-routes rib-group inet RG_AB",
            // Negative #2: `protocols ospf` (IPv4) binds RG_V6 ([ inet6.0 VR-B.inet6.0 ]) -> MUST NOT leak OSPFv3!
            "set routing-options rib-groups RG_V6 import-rib [ inet6.0 VR-B.inet6.0 ]",
            "set protocols ospf rib-group RG_V6",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/0.0",
            // Negative #3: `protocols ospf3` (IPv6) binds RG_V4 ([ inet.0 VR-B.inet.0 ]) -> MUST NOT leak OSPFv2!
            "set routing-options rib-groups RG_V4 import-rib [ inet.0 VR-B.inet.0 ]",
            "set protocols ospf3 rib-group RG_V4",
            "set protocols ospf3 area 0.0.0.0 interface ge-0/0/0.0 interface-type p2p",
        ],
    );

    let vrb_v4 = show_cmd(&mut topo, &mut engine, r2, "show route table VR-B.inet.0");
    assert!(
        !vrb_v4.contains("10.91.0.0/24"),
        "Misbound rib-group on VR-C must NEVER leak VR-A.inet.0 into VR-B.inet.0:\n{vrb_v4}"
    );
    assert!(
        !vrb_v4.contains("10.55.1.0/24"),
        "protocols ospf3 rib-group must NEVER leak IPv4 OSPF routes:\n{vrb_v4}"
    );

    let vrb_v6 = show_cmd(&mut topo, &mut engine, r2, "show route table VR-B.inet6.0");
    assert!(
        !vrb_v6.contains("2001:db8:55:1::/64"),
        "protocols ospf (v4) rib-group must NEVER leak IPv6 OSPFv3 routes:\n{vrb_v6}"
    );
}

// ============================================================================
// 10. Sprint 4.1c H-05: Inactive static routes NEVER exported by any protocol
//     + 2-hop `static(resolve) -> static(resolve) -> OSPF` across PIR & BGP
// ============================================================================

#[test]
fn test_s41c_h05_inactive_static_blocked_and_2hop_static_resolve_e2e() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();

    // R0 --(OSPF+OSPFv3+BGP)-- R1 --(OSPF+OSPFv3)-- R2 --(OSPF+OSPFv3)-- R3
    let r0 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    let r1 = topo.add_device(DeviceKind::Router, [200.0, 0.0]);
    let r2 = topo.add_device(DeviceKind::Router, [400.0, 0.0]);
    let r3 = topo.add_device(DeviceKind::Router, [600.0, 0.0]);

    topo.connect(r0, "ge-0/0/0", r1, "ge-0/0/0").unwrap();
    topo.connect(r1, "ge-0/0/1", r2, "ge-0/0/0").unwrap();
    let link_23 = topo.connect(r2, "ge-0/0/1", r3, "ge-0/0/0").unwrap();

    cfg_commit(
        &mut topo,
        &mut engine,
        r0,
        &[
            "set system host-name R0",
            "set routing-options router-id 10.0.0.10",
            "set routing-options autonomous-system 65010",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/30",
            "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:0::1/64",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/0.0",
            "set protocols ospf3 area 0.0.0.0 interface ge-0/0/0.0 interface-type p2p",
            "set protocols bgp group EBGP type external",
            "set protocols bgp group EBGP family inet unicast",
            "set protocols bgp group EBGP neighbor 10.0.0.2 peer-as 65001",
            "set protocols bgp group EBGP6 type external",
            "set protocols bgp group EBGP6 family inet6 unicast",
            "set protocols bgp group EBGP6 neighbor 2001:db8:0::2 peer-as 65001",
        ],
    );

    cfg_commit(
        &mut topo,
        &mut engine,
        r1,
        &[
            "set system host-name R1",
            "set routing-options router-id 1.1.1.1",
            "set routing-options autonomous-system 65001",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.2/30",
            "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:0::2/64",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.0.12.1/30",
            "set interfaces ge-0/0/1 unit 0 family inet6 address 2001:db8:12::1/64",
            // 2-hop IPv4 static: 10.80.1.0/24 -> 10.79.0.1 (resolve) -> 3.3.3.3 (resolve) -> OSPF
            "set routing-options static route 10.79.0.0/24 next-hop 3.3.3.3 resolve",
            "set routing-options static route 10.80.1.0/24 next-hop 10.79.0.1 resolve",
            // Inactive IPv4 static (indirect, NO resolve) -> MUST NOT be exported!
            "set routing-options static route 10.88.0.0/24 next-hop 3.3.3.3",
            // 2-hop IPv6 static: 2001:db8:80:1::/64 -> 2001:db8:79::1 (resolve) -> 2001:db8:3::3 (resolve) -> OSPFv3
            "set routing-options rib inet6.0 static route 2001:db8:79::/64 next-hop 2001:db8:3::3 resolve",
            "set routing-options rib inet6.0 static route 2001:db8:80:1::/64 next-hop 2001:db8:79::1 resolve",
            // Inactive IPv6 static (indirect, NO resolve) -> MUST NOT be exported!
            "set routing-options rib inet6.0 static route 2001:db8:88::/64 next-hop 2001:db8:3::3",
            // Aggregate routes conditioned on the 2-hop resolved static routes
            "set routing-options aggregate route 10.80.0.0/16",
            "set routing-options rib inet6.0 aggregate route 2001:db8:80::/48",
            "set policy-options policy-statement EXP_STAT term t1 from protocol static",
            "set policy-options policy-statement EXP_STAT term t1 then accept",
            "set policy-options policy-statement EXP_STAT term t2 then reject",
            "set protocols ospf export EXP_STAT",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/0.0",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/1.0",
            "set protocols ospf3 export EXP_STAT",
            "set protocols ospf3 area 0.0.0.0 interface ge-0/0/0.0 interface-type p2p",
            "set protocols ospf3 area 0.0.0.0 interface ge-0/0/1.0 interface-type p2p",
            "set protocols bgp group EBGP type external",
            "set protocols bgp group EBGP family inet unicast",
            "set protocols bgp group EBGP export EXP_STAT",
            "set protocols bgp group EBGP neighbor 10.0.0.1 peer-as 65010",
            "set protocols bgp group EBGP6 type external",
            "set protocols bgp group EBGP6 family inet6 unicast",
            "set protocols bgp group EBGP6 export EXP_STAT",
            "set protocols bgp group EBGP6 neighbor 2001:db8:0::1 peer-as 65010",
        ],
    );

    cfg_commit(
        &mut topo,
        &mut engine,
        r2,
        &[
            "set system host-name R2",
            "set routing-options router-id 2.2.2.2",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.12.2/30",
            "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:12::2/64",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.0.23.1/30",
            "set interfaces ge-0/0/1 unit 0 family inet6 address 2001:db8:23::1/64",
            "set routing-options static route 10.80.1.0/24 next-hop 10.0.23.2",
            "set routing-options rib inet6.0 static route 2001:db8:80:1::/64 next-hop 2001:db8:23::2",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/0.0",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/1.0",
            "set protocols ospf3 area 0.0.0.0 interface ge-0/0/0.0 interface-type p2p",
            "set protocols ospf3 area 0.0.0.0 interface ge-0/0/1.0 interface-type p2p",
        ],
    );

    cfg_commit(
        &mut topo,
        &mut engine,
        r3,
        &[
            "set system host-name R3",
            "set routing-options router-id 3.3.3.3",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.23.2/30",
            "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:23::2/64",
            "set interfaces lo0 unit 0 family inet address 3.3.3.3/32",
            "set interfaces lo0 unit 1 family inet address 10.80.1.1/24",
            "set interfaces lo0 unit 0 family inet6 address 2001:db8:3::3/128",
            "set interfaces lo0 unit 1 family inet6 address 2001:db8:80:1::1/64",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/0.0",
            "set protocols ospf area 0.0.0.0 interface lo0.0 passive",
            "set protocols ospf3 area 0.0.0.0 interface ge-0/0/0.0 interface-type p2p",
            "set protocols ospf3 area 0.0.0.0 interface lo0.0 passive",
        ],
    );

    // 1. 2-hop static(resolve) -> static(resolve) -> OSPF activates aggregate routes & exports to R0!
    let r1_agg4 = show_cmd(&mut topo, &mut engine, r1, "show route protocol aggregate");
    assert!(
        r1_agg4.contains("10.80.0.0/16"),
        "2-hop resolved IPv4 static must activate aggregate 10.80.0.0/16:\n{r1_agg4}"
    );
    let r1_agg6 = show_cmd(
        &mut topo,
        &mut engine,
        r1,
        "show route table inet6.0 protocol aggregate",
    );
    assert!(
        r1_agg6.contains("2001:db8:80::/48"),
        "2-hop resolved IPv6 static must activate aggregate 2001:db8:80::/48:\n{r1_agg6}"
    );

    let r0_v4 = show_cmd(&mut topo, &mut engine, r0, "show route table inet.0");
    assert!(
        r0_v4.contains("10.80.1.0/24"),
        "R0 must learn 2-hop resolved static 10.80.1.0/24 via OSPF/BGP:\n{r0_v4}"
    );
    assert!(
        !r0_v4.contains("10.88.0.0/24"),
        "Inactive indirect static 10.88.0.0/24 (no resolve) must NEVER be exported to R0:\n{r0_v4}"
    );

    let r0_v6 = show_cmd(&mut topo, &mut engine, r0, "show route table inet6.0");
    assert!(
        r0_v6.contains("2001:db8:80:1::/64"),
        "R0 must learn 2-hop resolved IPv6 static 2001:db8:80:1::/64 via OSPFv3/BGP6:\n{r0_v6}"
    );
    assert!(
        !r0_v6.contains("2001:db8:88::/64"),
        "Inactive indirect IPv6 static 2001:db8:88::/64 must NEVER be exported to R0:\n{r0_v6}"
    );

    // 2. End-to-end data plane through 2-hop resolved static (v4 & v6)
    assert_eq!(
        engine.run_ping(&mut topo, r0, Ipv4Addr::new(10, 80, 1, 1), 2).received,
        2
    );
    assert_eq!(
        engine
            .run_ping_v6(&mut topo, r0, "2001:db8:80:1::1".parse().unwrap(), 2)
            .received,
        2
    );

    // 3. Disconnect R2-R3 -> 2-hop static becomes inactive -> aggregate & exported routes withdraw!
    topo.disconnect(link_23);
    recompute_control_plane(&mut topo);
    let r0_v4_down = show_cmd(&mut topo, &mut engine, r0, "show route table inet.0");
    assert!(
        !r0_v4_down.contains("10.80.1.0/24"),
        "2-hop static must withdraw from OSPF/BGP when underlying OSPF route disappears:\n{r0_v4_down}"
    );
    let r0_v6_down = show_cmd(&mut topo, &mut engine, r0, "show route table inet6.0");
    assert!(
        !r0_v6_down.contains("2001:db8:80:1::/64"),
        "2-hop IPv6 static must withdraw from OSPFv3/BGP6 when underlying OSPFv3 route disappears:\n{r0_v6_down}"
    );
}

// ============================================================================
// 11. Sprint 4.1c H-06 (IS-IS no false v4 adj + MT-ISIS), H-07 (6VPE gating,
//     multi-PE best-path, floating static), H-09 (VRF IPv6 QNH), & P2 OSPFv3/6PE
// ============================================================================

#[test]
fn test_s41c_h06_isis_v4_guard_mt_and_h07_6vpe_gating_bestpath_and_h09_qnh() {
    // --- Part A: H-06 IS-IS pure-IPv6+ISO link must NOT install false IPv4 IS-IS routes ---
    {
        let mut topo = Topology::new();
        let mut engine = SimEngine::new();
        let r_v6only = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
        let r_dual = topo.add_device(DeviceKind::Router, [200.0, 0.0]);
        topo.connect(r_v6only, "ge-0/0/0", r_dual, "ge-0/0/0").unwrap();

        cfg_commit(
            &mut topo,
            &mut engine,
            r_v6only,
            &[
                "set system host-name R_V6",
                "set interfaces lo0 unit 0 family iso address 49.0001.0000.0000.0001.00",
                "set interfaces lo0 unit 0 family inet6 address 2001:db8:1::1/128",
                "set interfaces ge-0/0/0 unit 0 family iso",
                "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:12::1/64",
                "set protocols isis interface ge-0/0/0.0",
                "set protocols isis interface lo0.0 passive",
            ],
        );
        cfg_commit(
            &mut topo,
            &mut engine,
            r_dual,
            &[
                "set system host-name R_DUAL",
                "set interfaces lo0 unit 0 family iso address 49.0001.0000.0000.0002.00",
                "set interfaces lo0 unit 0 family inet address 2.2.2.2/32",
                "set interfaces lo0 unit 0 family inet6 address 2001:db8:2::2/128",
                "set interfaces ge-0/0/0 unit 0 family iso",
                "set interfaces ge-0/0/0 unit 0 family inet address 10.0.12.2/30",
                "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:12::2/64",
                "set protocols isis interface ge-0/0/0.0",
                "set protocols isis interface lo0.0 passive",
            ],
        );

        assert!(
            topo.devices[&r_v6only].dynamic_routes.is_empty(),
            "Pure-IPv6 IS-IS router must NOT form false unidirectional IPv4 adjacency or install IPv4 routes: {:?}",
            topo.devices[&r_v6only].dynamic_routes
        );
        assert!(
            topo.devices[&r_v6only]
                .dynamic_routes_v6
                .iter()
                .any(|r| r.prefix == "2001:db8:2::2/128".parse().unwrap()),
            "Pure-IPv6 IS-IS router must still learn IPv6 loopback from dual-stack neighbor"
        );
    }

    // --- Part B: H-07 6VPE `ipv6-tunneling` gating + multi-PE best-path + floating static ---
    {
        let mut topo = Topology::new();
        let mut engine = SimEngine::new();
        let pe1 = topo.add_device(DeviceKind::Router, [0.0, 100.0]);
        let p = topo.add_device(DeviceKind::Router, [200.0, 100.0]);
        let pe2 = topo.add_device(DeviceKind::Router, [400.0, 0.0]);
        let pe3 = topo.add_device(DeviceKind::Router, [400.0, 200.0]);
        let ce2 = topo.add_device(DeviceKind::Router, [600.0, 0.0]);
        let ce3 = topo.add_device(DeviceKind::Router, [600.0, 200.0]);

        topo.connect(pe1, "ge-0/0/0", p, "ge-0/0/0").unwrap();
        topo.connect(p, "ge-0/0/1", pe2, "ge-0/0/0").unwrap();
        topo.connect(p, "ge-0/0/2", pe3, "ge-0/0/0").unwrap();
        topo.connect(pe2, "ge-0/0/1", ce2, "ge-0/0/0").unwrap();
        topo.connect(pe3, "ge-0/0/1", ce3, "ge-0/0/0").unwrap();

        cfg_commit(
            &mut topo,
            &mut engine,
            p,
            &[
                "set system host-name P",
                "set routing-options router-id 9.9.9.9",
                "set interfaces lo0 unit 0 family inet address 9.9.9.9/32",
                "set interfaces ge-0/0/0 unit 0 family inet address 10.0.19.2/30",
                "set interfaces ge-0/0/0 unit 0 family mpls",
                "set interfaces ge-0/0/1 unit 0 family inet address 10.0.29.1/30",
                "set interfaces ge-0/0/1 unit 0 family mpls",
                "set interfaces ge-0/0/2 unit 0 family inet address 10.0.39.1/30",
                "set interfaces ge-0/0/2 unit 0 family mpls",
                "set protocols ospf area 0.0.0.0 interface all",
                "set protocols mpls interface all",
                "set protocols ldp interface all",
            ],
        );

        // CE2 & CE3 both advertise 2001:db8:cafe::/48; PE3 applies LP=250 (beats PE2's default LP=100),
        // AND PE3 has a floating static (pref 200) for the same prefix that must NOT overwrite eBGP LP=250!
        cfg_commit(
            &mut topo,
            &mut engine,
            ce2,
            &[
                "set system host-name CE2",
                "set routing-options router-id 22.22.22.22",
                "set routing-options autonomous-system 65200",
                "set interfaces lo0 unit 0 family inet6 address 2001:db8:cafe::1/48",
                "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:c2::2/64",
                "set policy-options policy-statement EXP_CAFE term t1 from route-filter 2001:db8:cafe::/48 exact",
                "set policy-options policy-statement EXP_CAFE term t1 then accept",
                "set protocols bgp group EBGP6 type external",
                "set protocols bgp group EBGP6 family inet6 unicast",
                "set protocols bgp group EBGP6 export EXP_CAFE",
                "set protocols bgp group EBGP6 neighbor 2001:db8:c2::1 peer-as 65000",
            ],
        );
        cfg_commit(
            &mut topo,
            &mut engine,
            ce3,
            &[
                "set system host-name CE3",
                "set routing-options router-id 33.33.33.33",
                "set routing-options autonomous-system 65300",
                "set interfaces lo0 unit 0 family inet6 address 2001:db8:cafe::1/48",
                "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:c3::2/64",
                "set policy-options policy-statement EXP_CAFE term t1 from route-filter 2001:db8:cafe::/48 exact",
                "set policy-options policy-statement EXP_CAFE term t1 then accept",
                "set protocols bgp group EBGP6 type external",
                "set protocols bgp group EBGP6 family inet6 unicast",
                "set protocols bgp group EBGP6 export EXP_CAFE",
                "set protocols bgp group EBGP6 neighbor 2001:db8:c3::1 peer-as 65000",
            ],
        );

        // Configure PE1 WITHOUT `protocols mpls ipv6-tunneling` first -> 6VPE must be blocked!
        cfg_commit(
            &mut topo,
            &mut engine,
            pe1,
            &[
                "set system host-name PE1",
                "set routing-options router-id 1.1.1.1",
                "set routing-options autonomous-system 65000",
                "set interfaces lo0 unit 0 family inet address 1.1.1.1/32",
                "set interfaces ge-0/0/0 unit 0 family inet address 10.0.19.1/30",
                "set interfaces ge-0/0/0 unit 0 family mpls",
                "set protocols ospf area 0.0.0.0 interface ge-0/0/0.0",
                "set protocols ospf area 0.0.0.0 interface lo0.0 passive",
                "set protocols mpls interface ge-0/0/0.0",
                "set protocols ldp interface ge-0/0/0.0",
                "set protocols bgp group CORE type internal",
                "set protocols bgp group CORE local-address 1.1.1.1",
                "set protocols bgp group CORE family inet6-vpn unicast",
                "set protocols bgp group CORE neighbor 2.2.2.2",
                "set protocols bgp group CORE neighbor 3.3.3.3",
                "set routing-instances CUST instance-type vrf",
                "set routing-instances CUST route-distinguisher 65000:1",
                "set routing-instances CUST vrf-target target:65000:100",
            ],
        );
        cfg_commit(
            &mut topo,
            &mut engine,
            pe2,
            &[
                "set system host-name PE2",
                "set routing-options router-id 2.2.2.2",
                "set routing-options autonomous-system 65000",
                "set interfaces lo0 unit 0 family inet address 2.2.2.2/32",
                "set interfaces ge-0/0/0 unit 0 family inet address 10.0.29.2/30",
                "set interfaces ge-0/0/0 unit 0 family mpls",
                "set interfaces ge-0/0/1 unit 0 family inet6 address 2001:db8:c2::1/64",
                "set protocols ospf area 0.0.0.0 interface ge-0/0/0.0",
                "set protocols ospf area 0.0.0.0 interface lo0.0 passive",
                "set protocols mpls ipv6-tunneling",
                "set protocols mpls interface ge-0/0/0.0",
                "set protocols ldp interface ge-0/0/0.0",
                "set protocols bgp group CORE type internal",
                "set protocols bgp group CORE local-address 2.2.2.2",
                "set protocols bgp group CORE family inet6-vpn unicast",
                "set protocols bgp group CORE neighbor 1.1.1.1",
                "set routing-instances CUST instance-type vrf",
                "set routing-instances CUST interface ge-0/0/1.0",
                "set routing-instances CUST route-distinguisher 65000:2",
                "set routing-instances CUST vrf-target target:65000:100",
                "set routing-instances CUST protocols bgp group CE2 type external",
                "set routing-instances CUST protocols bgp group CE2 family inet6 unicast",
                "set routing-instances CUST protocols bgp group CE2 neighbor 2001:db8:c2::2 peer-as 65200",
            ],
        );
        cfg_commit(
            &mut topo,
            &mut engine,
            pe3,
            &[
                "set system host-name PE3",
                "set routing-options router-id 3.3.3.3",
                "set routing-options autonomous-system 65000",
                "set interfaces lo0 unit 0 family inet address 3.3.3.3/32",
                "set interfaces ge-0/0/0 unit 0 family inet address 10.0.39.2/30",
                "set interfaces ge-0/0/0 unit 0 family mpls",
                "set interfaces ge-0/0/1 unit 0 family inet6 address 2001:db8:c3::1/64",
                "set protocols ospf area 0.0.0.0 interface ge-0/0/0.0",
                "set protocols ospf area 0.0.0.0 interface lo0.0 passive",
                "set protocols mpls ipv6-tunneling",
                "set protocols mpls interface ge-0/0/0.0",
                "set protocols ldp interface ge-0/0/0.0",
                "set protocols bgp group CORE type internal",
                "set protocols bgp group CORE local-address 3.3.3.3",
                "set protocols bgp group CORE family inet6-vpn unicast",
                "set protocols bgp group CORE neighbor 1.1.1.1",
                "set policy-options policy-statement PREF_PE3 term t1 then local-preference 250",
                "set policy-options policy-statement PREF_PE3 term t1 then accept",
                "set routing-instances CUST instance-type vrf",
                "set routing-instances CUST interface ge-0/0/1.0",
                "set routing-instances CUST route-distinguisher 65000:3",
                "set routing-instances CUST vrf-target target:65000:100",
                // Floating static (pref 200) MUST NOT overwrite active eBGPv6 (pref 170, LP=250)!
                "set routing-instances CUST routing-options rib CUST.inet6.0 static route 2001:db8:cafe::/48 next-hop 2001:db8:c3::2 preference 200",
                // Inactive indirect static (no resolve) MUST NOT be exported via 6VPE!
                "set routing-instances CUST routing-options rib CUST.inet6.0 static route 2001:db8:bad::/48 next-hop 2001:db8:9999::1",
                // H-09: VRF IPv6 qualified-next-hop parsed cleanly and exported when active!
                "set routing-instances CUST routing-options rib CUST.inet6.0 static route 2001:db8:7777::/48 qualified-next-hop 2001:db8:c3::2 preference 15",
                "set routing-instances CUST protocols bgp group CE3 type external",
                "set routing-instances CUST protocols bgp group CE3 family inet6 unicast",
                "set routing-instances CUST protocols bgp group CE3 import PREF_PE3",
                "set routing-instances CUST protocols bgp group CE3 neighbor 2001:db8:c3::2 peer-as 65300",
            ],
        );

        let cafe: junos_core::Ipv6Cidr = "2001:db8:cafe::/48".parse().unwrap();
        // Negative check: without `protocols mpls ipv6-tunneling` on PE1, ZERO 6VPE routes installed!
        assert!(
            !topo.devices[&pe1]
                .dynamic_routes_v6
                .iter()
                .any(|r| r.vrf.as_deref() == Some("CUST") && r.prefix == cafe),
            "PE1 must NOT install 6VPE routes without `protocols mpls ipv6-tunneling`"
        );

        // Enable `protocols mpls ipv6-tunneling` on PE1
        cfg_commit(
            &mut topo,
            &mut engine,
            pe1,
            &["set protocols mpls ipv6-tunneling"],
        );

        // Exactly ONE winning 6VPE route for 2001:db8:cafe::/48, chosen from PE3 (LP=250, AS 65300)!
        let cafe_routes: Vec<_> = topo.devices[&pe1]
            .dynamic_routes_v6
            .iter()
            .filter(|r| r.vrf.as_deref() == Some("CUST") && r.prefix == cafe)
            .collect();
        assert_eq!(
            cafe_routes.len(),
            1,
            "Multi-PE 6VPE must select a single best path per (in_pe, in_vrf, prefix): {cafe_routes:?}"
        );
        assert_eq!(
            cafe_routes[0].local_pref, 250,
            "PE3 LP=250 must win over PE2 LP=100 (and not be overwritten by PE3 floating static pref 200)"
        );
        assert_eq!(cafe_routes[0].as_path, vec![65300]);

        // Inactive indirect VRF IPv6 static must NOT be exported; active VRF IPv6 QNH MUST be exported!
        assert!(
            !topo.devices[&pe1]
                .dynamic_routes_v6
                .iter()
                .any(|r| r.prefix == "2001:db8:bad::/48".parse().unwrap()),
            "Inactive VRF IPv6 static must NOT be exported into 6VPE"
        );
        assert!(
            topo.devices[&pe1]
                .dynamic_routes_v6
                .iter()
                .any(|r| r.prefix == "2001:db8:7777::/48".parse().unwrap()),
            "Active VRF IPv6 qualified-next-hop (H-09) must be parsed and exported into 6VPE"
        );
    }
}
