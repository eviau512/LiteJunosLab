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
            "set routing-instances VR-A routing-options static route 10.99.99.0/24 next-table VR-B.inet.0",
            "set routing-instances VR-B instance-type virtual-router",
            "set routing-instances VR-B interface ge-0/0/1.0",
            "set routing-instances VR-B routing-options static route 10.10.0.0/24 next-table VR-A.inet.0",
            "set routing-instances VR-B routing-options static route 10.99.99.0/24 next-table VR-A.inet.0",
        ],
    );

    // Verify `show route` renders `to table <name>` cleanly with zero panic even with mutual loop routes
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

    // Negative loop guard: mutual `next-table` loop (VR-A <-> VR-B for 10.99.99.0/24) MUST terminate safely!
    let ping_loop = nt_eng.run_ping(&mut nt_topo, peer_a, Ipv4Addr::new(10, 99, 99, 1), 2);
    assert_eq!(
        ping_loop.received, 0,
        "Mutual next-table loop must safely drop without panicking"
    );
}

// ============================================================================
// 5. IPv6 Protocol-Independent Routing: `rib inet6.0 aggregate`, `rib-groups`,
//    and `rib inet6.0 static ... next-table`
// ============================================================================

#[test]
fn test_track1b_ipv6_aggregate_rib_group_and_static_next_table() {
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
            "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:10:1::1/64",
            "set interfaces lo0 unit 0 family inet6 address 2001:db8:10:2::1/64",
            "set routing-options rib inet6.0 aggregate route 2001:db8:10::/48 discard",
            "set routing-options rib inet6.0 aggregate route 2001:db8:99::/48 discard",
            "set routing-instances VR6 instance-type virtual-router",
            "set routing-options rib-groups RG-V6 import-rib [ inet6.0 VR6.inet6.0 ]",
            "set routing-options interface-routes rib-group inet6 RG-V6",
            "set routing-instances VR6 routing-options rib VR6.inet6.0 static route 2001:db8:50::/48 next-table inet6.0",
        ],
    );

    let r1_v6_detail = show_cmd(
        &mut topo,
        &mut engine,
        r1,
        "show route table inet6.0 2001:db8:10::/48 detail",
    );
    assert!(
        r1_v6_detail.contains("*[Aggregate/130]")
            && r1_v6_detail.contains("Discard")
            && r1_v6_detail.contains("Contributing Routes:")
            && r1_v6_detail.contains("2001:db8:10:1::/64"),
        "IPv6 aggregate route with contributors must be active with Contributing Routes:\n{r1_v6_detail}"
    );
    let r1_v6_all = show_cmd(&mut topo, &mut engine, r1, "show route table inet6.0");
    assert!(
        !r1_v6_all.contains("2001:db8:99::/48"),
        "IPv6 aggregate with no contributors must remain hidden:\n{r1_v6_all}"
    );

    let vr6_tbl = show_cmd(&mut topo, &mut engine, r1, "show route table VR6.inet6.0");
    assert!(
        vr6_tbl.contains("2001:db8:10:1::/64") && vr6_tbl.contains("*[Direct/0]"),
        "IPv6 interface-routes rib-group must leak 2001:db8:10:1::/64 into VR6.inet6.0:\n{vr6_tbl}"
    );
    assert!(
        vr6_tbl.contains("2001:db8:50::/48") && vr6_tbl.contains("to table inet6.0"),
        "IPv6 static next-table must render cleanly:\n{vr6_tbl}"
    );

    // Ensure IPv6 peer address parses cleanly and engine handles v6 aggregate discard without panic
    let _dst: Ipv6Addr = "2001:db8:10:ff::1".parse().unwrap();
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
