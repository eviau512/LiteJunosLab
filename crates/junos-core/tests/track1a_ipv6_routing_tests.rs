use std::net::Ipv6Addr;

use junos_core::packet::{IcmpPacket, L2Payload, L3Payload};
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

fn op_ok(topo: &mut Topology, engine: &mut SimEngine, id: DeviceId, cmd: &str) -> String {
    let mut sess = CliSession::default();
    let out = execute_cli_line(topo, engine, id, &mut sess, cmd);
    assert!(
        !out.is_error,
        "op command failed on {}: `{cmd}` -> {}",
        topo.devices[&id].name, out.text
    );
    out.text
}

fn op_raw(topo: &mut Topology, engine: &mut SimEngine, id: DeviceId, cmd: &str) -> (bool, String) {
    let mut sess = CliSession::default();
    let out = execute_cli_line(topo, engine, id, &mut sess, cmd);
    (out.is_error, out.text)
}

// ============================================================================
// 1. OSPFv3 multi-area + link-down failover + SRX host-inbound-traffic ospf3
//    + `show ospf3 neighbor|interface|database|route|overview`
// ============================================================================

#[test]
fn test_track1a_ospfv3_multi_area_failover_srx_host_inbound_and_show() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();

    let r1 = topo.add_device(DeviceKind::Router, [0.0, 100.0]);
    let r2 = topo.add_device(DeviceKind::Router, [200.0, 0.0]);
    let r3 = topo.add_device(DeviceKind::Router, [200.0, 200.0]);
    let r4 = topo.add_device(DeviceKind::Router, [400.0, 100.0]);
    let srx5 = topo.add_device(DeviceKind::Srx, [600.0, 100.0]);

    let link_r1_r2 = topo.connect(r1, "ge-0/0/0", r2, "ge-0/0/0").unwrap();
    topo.connect(r1, "ge-0/0/1", r3, "ge-0/0/0").unwrap();
    topo.connect(r2, "ge-0/0/1", r4, "ge-0/0/0").unwrap();
    topo.connect(r3, "ge-0/0/1", r4, "ge-0/0/1").unwrap();
    topo.connect(r4, "ge-0/0/2", srx5, "ge-0/0/0").unwrap();

    // R1: Area 0 backbone router
    cfg_commit(
        &mut topo,
        &mut engine,
        r1,
        &[
            "set system host-name R1",
            "set routing-options router-id 1.1.1.1",
            "set interfaces lo0 unit 0 family inet6 address 2001:db8:1::1/128",
            "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:12::1/64",
            "set interfaces ge-0/0/1 unit 0 family inet6 address 2001:db8:13::1/64",
            "set protocols ospf3 area 0.0.0.0 interface ge-0/0/0.0 interface-type p2p",
            "set protocols ospf3 area 0.0.0.0 interface ge-0/0/1.0 interface-type p2p",
            "set protocols ospf3 area 0.0.0.0 interface ge-0/0/1.0 metric 50",
            "set protocols ospf3 area 0.0.0.0 interface lo0.0 passive",
        ],
    );

    // R2: Primary ABR (Area 0 <-> Area 1)
    cfg_commit(
        &mut topo,
        &mut engine,
        r2,
        &[
            "set system host-name R2",
            "set routing-options router-id 2.2.2.2",
            "set interfaces lo0 unit 0 family inet6 address 2001:db8:2::2/128",
            "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:12::2/64",
            "set interfaces ge-0/0/1 unit 0 family inet6 address 2001:db8:24::1/64",
            "set protocols ospf3 area 0.0.0.0 interface ge-0/0/0.0 interface-type p2p",
            "set protocols ospf3 area 0.0.0.0 interface lo0.0 passive",
            "set protocols ospf3 area 0.0.0.1 interface ge-0/0/1.0 interface-type p2p",
        ],
    );

    // R3: Backup ABR (Area 0 <-> Area 1, higher metric)
    cfg_commit(
        &mut topo,
        &mut engine,
        r3,
        &[
            "set system host-name R3",
            "set routing-options router-id 3.3.3.3",
            "set interfaces lo0 unit 0 family inet6 address 2001:db8:3::3/128",
            "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:13::2/64",
            "set interfaces ge-0/0/1 unit 0 family inet6 address 2001:db8:34::1/64",
            "set protocols ospf3 area 0.0.0.0 interface ge-0/0/0.0 interface-type p2p",
            "set protocols ospf3 area 0.0.0.0 interface ge-0/0/0.0 metric 50",
            "set protocols ospf3 area 0.0.0.0 interface lo0.0 passive",
            "set protocols ospf3 area 0.0.0.1 interface ge-0/0/1.0 interface-type p2p",
            "set protocols ospf3 area 0.0.0.1 interface ge-0/0/1.0 metric 50",
        ],
    );

    // R4: Area 1 internal router
    cfg_commit(
        &mut topo,
        &mut engine,
        r4,
        &[
            "set system host-name R4",
            "set routing-options router-id 4.4.4.4",
            "set interfaces lo0 unit 0 family inet6 address 2001:db8:4::4/128",
            "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:24::2/64",
            "set interfaces ge-0/0/1 unit 0 family inet6 address 2001:db8:34::2/64",
            "set interfaces ge-0/0/2 unit 0 family inet6 address 2001:db8:45::1/64",
            "set protocols ospf3 area 0.0.0.1 interface ge-0/0/0.0 interface-type p2p",
            "set protocols ospf3 area 0.0.0.1 interface ge-0/0/1.0 interface-type p2p",
            "set protocols ospf3 area 0.0.0.1 interface ge-0/0/1.0 metric 50",
            "set protocols ospf3 area 0.0.0.1 interface ge-0/0/2.0",
            "set protocols ospf3 area 0.0.0.1 interface lo0.0 passive",
        ],
    );

    // SRX5: Area 1 security device WITHOUT host-inbound-traffic protocols ospf3 initially
    cfg_commit(
        &mut topo,
        &mut engine,
        srx5,
        &[
            "set system host-name SRX5",
            "set routing-options router-id 5.5.5.5",
            "set interfaces lo0 unit 0 family inet6 address 2001:db8:5::5/128",
            "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:45::2/64",
            "set security zones security-zone trust interfaces ge-0/0/0.0",
            "set security zones security-zone trust host-inbound-traffic system-services ping",
            "set protocols ospf3 area 0.0.0.1 interface ge-0/0/0.0",
            "set protocols ospf3 area 0.0.0.1 interface lo0.0 passive",
        ],
    );

    // 1. Verify all 5 `show ospf3` subcommands on R1
    let nbr_out = op_ok(&mut topo, &mut engine, r1, "show ospf3 neighbor");
    assert!(
        nbr_out.contains("2.2.2.2") && nbr_out.contains("3.3.3.3") && nbr_out.contains("Full"),
        "expected R1 OSPFv3 Full neighbors 2.2.2.2 & 3.3.3.3, got:\n{nbr_out}"
    );
    assert!(
        nbr_out.contains("Neighbor-address fe80::"),
        "expected link-local Neighbor-address in show ospf3 neighbor, got:\n{nbr_out}"
    );

    let if_out = op_ok(&mut topo, &mut engine, r1, "show ospf3 interface");
    assert!(
        if_out.contains("ge-0/0/0.0") && if_out.contains("PtToPt") && if_out.contains("0.0.0.0"),
        "expected show ospf3 interface PtToPt entries, got:\n{if_out}"
    );

    let db_out = op_ok(&mut topo, &mut engine, r1, "show ospf3 database");
    assert!(
        db_out.contains("OSPF3 link state database, Area 0.0.0.0")
            && db_out.contains("Router")
            && db_out.contains("Summary"),
        "expected Area 0 Router & Summary LSAs in show ospf3 database, got:\n{db_out}"
    );

    let rt_out = op_ok(&mut topo, &mut engine, r1, "show ospf3 route");
    assert!(
        rt_out.contains("2001:db8:4::4/128") && rt_out.contains("Inter"),
        "expected Inter-area route 2001:db8:4::4/128 in show ospf3 route, got:\n{rt_out}"
    );
    assert!(
        rt_out.contains("2001:db8:2::2/128") && rt_out.contains("Intra"),
        "expected Intra-area route 2001:db8:2::2/128 in show ospf3 route, got:\n{rt_out}"
    );

    let ov_out = op_ok(&mut topo, &mut engine, r1, "show ospf3 overview");
    assert!(
        ov_out.contains("Router ID: 1.1.1.1") && ov_out.contains("Neighbors: 2"),
        "expected overview with Router ID 1.1.1.1 & Neighbors: 2, got:\n{ov_out}"
    );

    let rib_out = op_ok(&mut topo, &mut engine, r1, "show route protocol ospf3");
    assert!(
        rib_out.contains("2001:db8:4::4/128"),
        "expected 2001:db8:4::4/128 in show route protocol ospf3, got:\n{rib_out}"
    );

    // 2. Multi-hop IPv6 ping & traceroute via primary path (R2)
    let ping1 = op_ok(
        &mut topo,
        &mut engine,
        r1,
        "ping 2001:db8:4::4 source 2001:db8:1::1 count 2",
    );
    assert!(
        ping1.contains("Received = 2"),
        "R1 -> R4 primary IPv6 ping failed:\n{ping1}"
    );
    let tr1 = op_ok(
        &mut topo,
        &mut engine,
        r1,
        "traceroute 2001:db8:4::4 source 2001:db8:1::1",
    );
    assert!(
        tr1.contains("2001:db8:12::2") && tr1.contains("2001:db8:4::4"),
        "expected primary traceroute via R2 (2001:db8:12::2), got:\n{tr1}"
    );

    // 3. Link-down failover (R1-R2 down) -> traffic shifts to backup ABR R3
    topo.disconnect(link_r1_r2);
    recompute_control_plane(&mut topo);
    let ping2 = op_ok(
        &mut topo,
        &mut engine,
        r1,
        "ping 2001:db8:4::4 source 2001:db8:1::1 count 2",
    );
    assert!(
        ping2.contains("Received = 2"),
        "R1 -> R4 failover IPv6 ping via R3 failed:\n{ping2}"
    );
    let tr2 = op_ok(
        &mut topo,
        &mut engine,
        r1,
        "traceroute 2001:db8:4::4 source 2001:db8:1::1",
    );
    assert!(
        tr2.contains("2001:db8:13::2") && !tr2.contains("2001:db8:12::2"),
        "expected failover traceroute via R3 (2001:db8:13::2), got:\n{tr2}"
    );

    // 4. Reconnect R1-R2 -> traffic recovers back to primary ABR R2
    topo.connect(r1, "ge-0/0/0", r2, "ge-0/0/0").unwrap();
    recompute_control_plane(&mut topo);
    let tr3 = op_ok(
        &mut topo,
        &mut engine,
        r1,
        "traceroute 2001:db8:4::4 source 2001:db8:1::1",
    );
    assert!(
        tr3.contains("2001:db8:12::2"),
        "expected recovery traceroute back to R2 (2001:db8:12::2), got:\n{tr3}"
    );

    // 5. SRX host-inbound-traffic protocols ospf3 gating
    let srx_nbr_blocked = op_ok(&mut topo, &mut engine, srx5, "show ospf3 neighbor");
    assert!(
        !srx_nbr_blocked.contains("4.4.4.4"),
        "SRX5 must block OSPFv3 adjacency without host-inbound-traffic protocols ospf3:\n{srx_nbr_blocked}"
    );
    assert!(
        !topo.devices[&srx5]
            .dynamic_routes_v6
            .iter()
            .any(|r| r.prefix == "2001:db8:1::1/128".parse().unwrap()),
        "SRX5 must not learn R1 loopback while OSPFv3 is blocked"
    );

    // Enable `host-inbound-traffic protocols ospf3` -> adjacency forms & routes learned
    cfg_commit(
        &mut topo,
        &mut engine,
        srx5,
        &["set security zones security-zone trust host-inbound-traffic protocols ospf3"],
    );
    let srx_nbr_ok = op_ok(&mut topo, &mut engine, srx5, "show ospf3 neighbor");
    assert!(
        srx_nbr_ok.contains("4.4.4.4") && srx_nbr_ok.contains("Full"),
        "SRX5 should establish Full OSPFv3 neighbor after allowing protocols ospf3:\n{srx_nbr_ok}"
    );
    let srx_rt = op_ok(&mut topo, &mut engine, srx5, "show ospf3 route");
    assert!(
        srx_rt.contains("2001:db8:1::1/128") && srx_rt.contains("Inter"),
        "SRX5 should learn R1 loopback via OSPFv3:\n{srx_rt}"
    );

    // Alternative: remove host-inbound-traffic protocols ospf3 and enable IPv6 packet-based mode
    cfg_commit(
        &mut topo,
        &mut engine,
        srx5,
        &[
            "delete security zones security-zone trust host-inbound-traffic protocols ospf3",
            "set security forwarding-options family inet6 mode packet-based",
        ],
    );
    let srx_nbr_pkt = op_ok(&mut topo, &mut engine, srx5, "show ospf3 neighbor");
    assert!(
        srx_nbr_pkt.contains("4.4.4.4") && srx_nbr_pkt.contains("Full"),
        "SRX5 in family inet6 packet-based mode should maintain OSPFv3 adjacency:\n{srx_nbr_pkt}"
    );
    let srx_ping = op_ok(
        &mut topo,
        &mut engine,
        srx5,
        "ping 2001:db8:1::1 source 2001:db8:5::5 count 2",
    );
    assert!(
        srx_ping.contains("Received = 2"),
        "SRX5 -> R1 IPv6 ping failed in packet-based mode:\n{srx_ping}"
    );
}

// ============================================================================
// 2. MP-BGP `family inet6 unicast` (eBGP + iBGP + RR + export policy +
//    negative non-inet6 gating + `show bgp summary|neighbor` + `clear bgp`)
// ============================================================================

#[test]
fn test_track1a_mp_bgp_ipv6_ebgp_ibgp_rr_policy_and_negative_gating() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();

    let ce1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    let pe1 = topo.add_device(DeviceKind::Router, [150.0, 0.0]);
    let rr = topo.add_device(DeviceKind::Router, [300.0, 0.0]);
    let pe2 = topo.add_device(DeviceKind::Router, [450.0, 0.0]);
    let ce2 = topo.add_device(DeviceKind::Router, [600.0, 0.0]);
    let r_v4only = topo.add_device(DeviceKind::Router, [450.0, 180.0]);

    topo.connect(ce1, "ge-0/0/0", pe1, "ge-0/0/0").unwrap();
    topo.connect(pe1, "ge-0/0/1", rr, "ge-0/0/0").unwrap();
    topo.connect(rr, "ge-0/0/1", pe2, "ge-0/0/0").unwrap();
    topo.connect(pe2, "ge-0/0/1", ce2, "ge-0/0/0").unwrap();
    topo.connect(pe2, "ge-0/0/2", r_v4only, "ge-0/0/0").unwrap();

    // CE1 (AS 65001): advertises 2001:db8:100::/48 (allowed) and rejects 2001:db8:199::/48 via export policy
    cfg_commit(
        &mut topo,
        &mut engine,
        ce1,
        &[
            "set system host-name CE1",
            "set routing-options router-id 11.11.11.11",
            "set routing-options autonomous-system 65001",
            "set interfaces lo0 unit 0 family inet6 address 2001:db8:100::1/48",
            "set interfaces lo0 unit 1 family inet6 address 2001:db8:199::1/48",
            "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:c1::1/64",
            "set policy-options policy-statement CE1-EXP term ALLOW from route-filter 2001:db8:100::/48 exact",
            "set policy-options policy-statement CE1-EXP term ALLOW then accept",
            "set policy-options policy-statement CE1-EXP term DENY then reject",
            "set protocols bgp group EBGP6 type external",
            "set protocols bgp group EBGP6 family inet6 unicast",
            "set protocols bgp group EBGP6 export CE1-EXP",
            "set protocols bgp group EBGP6 neighbor 2001:db8:c1::2 peer-as 65000",
        ],
    );

    // PE1 (AS 65000): OSPFv3 underlay + IPv6 eBGP to CE1 + IPv6 iBGP to RR with next-hop self
    cfg_commit(
        &mut topo,
        &mut engine,
        pe1,
        &[
            "set system host-name PE1",
            "set routing-options router-id 1.1.1.1",
            "set routing-options autonomous-system 65000",
            "set interfaces lo0 unit 0 family inet6 address 2001:db8:f::1/128",
            "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:c1::2/64",
            "set interfaces ge-0/0/1 unit 0 family inet6 address 2001:db8:12::1/64",
            "set protocols ospf3 area 0.0.0.0 interface ge-0/0/1.0 interface-type p2p",
            "set protocols ospf3 area 0.0.0.0 interface lo0.0 passive",
            "set policy-options policy-statement NHS term T1 then next-hop self",
            "set protocols bgp group EBGP6 type external",
            "set protocols bgp group EBGP6 family inet6 unicast",
            "set protocols bgp group EBGP6 neighbor 2001:db8:c1::1 peer-as 65001",
            "set protocols bgp group IBGP6 type internal",
            "set protocols bgp group IBGP6 local-address 2001:db8:f::1",
            "set protocols bgp group IBGP6 family inet6 unicast",
            "set protocols bgp group IBGP6 export NHS",
            "set protocols bgp group IBGP6 neighbor 2001:db8:f::2",
        ],
    );

    // RR (AS 65000): Route Reflector (`cluster 10.0.0.10`) for PE1 & PE2
    cfg_commit(
        &mut topo,
        &mut engine,
        rr,
        &[
            "set system host-name RR",
            "set routing-options router-id 2.2.2.2",
            "set routing-options autonomous-system 65000",
            "set interfaces lo0 unit 0 family inet6 address 2001:db8:f::2/128",
            "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:12::2/64",
            "set interfaces ge-0/0/1 unit 0 family inet6 address 2001:db8:23::1/64",
            "set protocols ospf3 area 0.0.0.0 interface ge-0/0/0.0 interface-type p2p",
            "set protocols ospf3 area 0.0.0.0 interface ge-0/0/1.0 interface-type p2p",
            "set protocols ospf3 area 0.0.0.0 interface lo0.0 passive",
            "set protocols bgp group RR-CLIENTS type internal",
            "set protocols bgp group RR-CLIENTS local-address 2001:db8:f::2",
            "set protocols bgp group RR-CLIENTS cluster 10.0.0.10",
            "set protocols bgp group RR-CLIENTS family inet6 unicast",
            "set protocols bgp group RR-CLIENTS neighbor 2001:db8:f::1",
            "set protocols bgp group RR-CLIENTS neighbor 2001:db8:f::3",
        ],
    );

    // PE2 (AS 65000): IPv6 iBGP to RR + IPv6 eBGP to CE2 + IPv4-only eBGP to R_V4ONLY (NO family inet6)
    cfg_commit(
        &mut topo,
        &mut engine,
        pe2,
        &[
            "set system host-name PE2",
            "set routing-options router-id 3.3.3.3",
            "set routing-options autonomous-system 65000",
            "set interfaces lo0 unit 0 family inet6 address 2001:db8:f::3/128",
            "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:23::2/64",
            "set interfaces ge-0/0/1 unit 0 family inet6 address 2001:db8:c2::1/64",
            "set interfaces ge-0/0/2 unit 0 family inet address 10.99.0.1/30",
            "set interfaces ge-0/0/2 unit 0 family inet6 address 2001:db8:99::1/64",
            "set protocols ospf3 area 0.0.0.0 interface ge-0/0/0.0 interface-type p2p",
            "set protocols ospf3 area 0.0.0.0 interface lo0.0 passive",
            "set policy-options policy-statement NHS term T1 then next-hop self",
            "set protocols bgp group IBGP6 type internal",
            "set protocols bgp group IBGP6 local-address 2001:db8:f::3",
            "set protocols bgp group IBGP6 family inet6 unicast",
            "set protocols bgp group IBGP6 export NHS",
            "set protocols bgp group IBGP6 neighbor 2001:db8:f::2",
            "set protocols bgp group EBGP6 type external",
            "set protocols bgp group EBGP6 family inet6 unicast",
            "set protocols bgp group EBGP6 neighbor 2001:db8:c2::2 peer-as 65002",
            "set protocols bgp group V4ONLY type external",
            "set protocols bgp group V4ONLY family inet unicast",
            "set protocols bgp group V4ONLY neighbor 10.99.0.2 peer-as 65003",
        ],
    );

    // CE2 (AS 65002)
    cfg_commit(
        &mut topo,
        &mut engine,
        ce2,
        &[
            "set system host-name CE2",
            "set routing-options router-id 22.22.22.22",
            "set routing-options autonomous-system 65002",
            "set interfaces lo0 unit 0 family inet6 address 2001:db8:200::1/48",
            "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:c2::2/64",
            "set policy-options policy-statement CE2-EXP term T1 from route-filter 2001:db8:200::/48 exact",
            "set policy-options policy-statement CE2-EXP term T1 then accept",
            "set protocols bgp group EBGP6 type external",
            "set protocols bgp group EBGP6 family inet6 unicast",
            "set protocols bgp group EBGP6 export CE2-EXP",
            "set protocols bgp group EBGP6 neighbor 2001:db8:c2::1 peer-as 65000",
        ],
    );

    // R_V4ONLY (AS 65003): IPv4-only BGP peer (no `family inet6 unicast`)
    cfg_commit(
        &mut topo,
        &mut engine,
        r_v4only,
        &[
            "set system host-name R_V4ONLY",
            "set routing-options router-id 33.33.33.33",
            "set routing-options autonomous-system 65003",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.99.0.2/30",
            "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:99::2/64",
            "set protocols bgp group V4ONLY type external",
            "set protocols bgp group V4ONLY family inet unicast",
            "set protocols bgp group V4ONLY neighbor 10.99.0.1 peer-as 65000",
        ],
    );

    // 1. Verify CE2 RIB has 2001:db8:100::/48 (allowed) and NOT 2001:db8:199::/48 (filtered)
    let ce2_rt = op_ok(
        &mut topo,
        &mut engine,
        ce2,
        "show route table inet6.0 protocol bgp",
    );
    assert!(
        ce2_rt.contains("2001:db8:100::/48"),
        "CE2 must learn 2001:db8:100::/48 via MP-BGP RR:\n{ce2_rt}"
    );
    assert!(
        !ce2_rt.contains("2001:db8:199::/48"),
        "CE2 must NOT receive filtered 2001:db8:199::/48:\n{ce2_rt}"
    );

    // 2. Verify end-to-end IPv6 ping across CE1 -> PE1 -> RR -> PE2 -> CE2
    let ping_e2e = op_ok(
        &mut topo,
        &mut engine,
        ce1,
        "ping 2001:db8:200::1 source 2001:db8:100::1 count 2",
    );
    assert!(
        ping_e2e.contains("Received = 2"),
        "CE1 -> CE2 MP-BGP IPv6 ping failed:\n{ping_e2e}"
    );

    // 3. Negative check: R_V4ONLY (no `family inet6 unicast`) MUST NOT receive IPv6 BGP routes
    let v4only_rt = op_ok(
        &mut topo,
        &mut engine,
        r_v4only,
        "show route table inet6.0 protocol bgp",
    );
    assert!(
        !v4only_rt.contains("2001:db8:100::/48") && !v4only_rt.contains("2001:db8:200::/48"),
        "IPv4-only BGP peer must NOT receive IPv6 routes without family inet6 unicast:\n{v4only_rt}"
    );

    // 4. Verify `show bgp summary`, `show bgp neighbor <v6>`, and `clear bgp neighbor <v6>`
    let pe1_sum = op_ok(&mut topo, &mut engine, pe1, "show bgp summary");
    assert!(
        pe1_sum.contains("2001:db8:f::2")
            && pe1_sum.contains("2001:db8:c1::1")
            && pe1_sum.contains("Establ")
            && pe1_sum.contains("inet6.0:"),
        "expected IPv6 peers & inet6.0 counts in PE1 show bgp summary:\n{pe1_sum}"
    );
    let pe1_nbr = op_ok(&mut topo, &mut engine, pe1, "show bgp neighbor 2001:db8:f::2");
    assert!(
        pe1_nbr.contains("Peer: 2001:db8:f::2") && pe1_nbr.contains("Established"),
        "expected PE1 show bgp neighbor 2001:db8:f::2 details:\n{pe1_nbr}"
    );
    let clr = op_ok(&mut topo, &mut engine, pe1, "clear bgp neighbor 2001:db8:f::2");
    assert!(
        clr.contains("Cleared BGP neighbor 2001:db8:f::2"),
        "expected clear bgp neighbor <ipv6> to succeed:\n{clr}"
    );
}

// ============================================================================
// 3. IS-IS IPv6 (L1/L2 + ATT `::/0` + L1->L2 leaking + multi-hop IPv6 ping)
// ============================================================================

#[test]
fn test_track1a_isis_ipv6_l1_l2_att_default_and_multihop_ping() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();

    let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    let r2 = topo.add_device(DeviceKind::Router, [200.0, 0.0]);
    let r3 = topo.add_device(DeviceKind::Router, [400.0, 0.0]);

    topo.connect(r1, "ge-0/0/0", r2, "ge-0/0/0").unwrap();
    topo.connect(r2, "ge-0/0/1", r3, "ge-0/0/0").unwrap();

    // R1: L1-only in Area 49.0001
    cfg_commit(
        &mut topo,
        &mut engine,
        r1,
        &[
            "set system host-name R1",
            "set interfaces lo0 unit 0 family iso address 49.0001.0000.0000.0001.00",
            "set interfaces lo0 unit 0 family inet6 address 2001:db8:a1::1/128",
            "set interfaces ge-0/0/0 unit 0 family iso",
            "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:12::1/64",
            "set protocols isis level 2 disable",
            "set protocols isis interface ge-0/0/0.0",
            "set protocols isis interface lo0.0 passive",
        ],
    );

    // R2: L1/L2 ABR in Area 49.0001 (sets ATT bit toward L1 area, leaks L1 into L2)
    cfg_commit(
        &mut topo,
        &mut engine,
        r2,
        &[
            "set system host-name R2",
            "set interfaces lo0 unit 0 family iso address 49.0001.0000.0000.0002.00",
            "set interfaces lo0 unit 0 family inet6 address 2001:db8:a2::2/128",
            "set interfaces ge-0/0/0 unit 0 family iso",
            "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:12::2/64",
            "set interfaces ge-0/0/1 unit 0 family iso",
            "set interfaces ge-0/0/1 unit 0 family inet6 address 2001:db8:23::1/64",
            "set protocols isis interface ge-0/0/0.0",
            "set protocols isis interface ge-0/0/1.0",
            "set protocols isis interface lo0.0 passive",
        ],
    );

    // R3: L2-only in Area 49.0002
    cfg_commit(
        &mut topo,
        &mut engine,
        r3,
        &[
            "set system host-name R3",
            "set interfaces lo0 unit 0 family iso address 49.0002.0000.0000.0003.00",
            "set interfaces lo0 unit 0 family inet6 address 2001:db8:a3::3/128",
            "set interfaces ge-0/0/0 unit 0 family iso",
            "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:23::2/64",
            "set protocols isis level 1 disable",
            "set protocols isis interface ge-0/0/0.0",
            "set protocols isis interface lo0.0 passive",
        ],
    );

    // R1 (L1-only) must install ATT-bit `::/0` via R2
    let r1_rt = op_ok(
        &mut topo,
        &mut engine,
        r1,
        "show route table inet6.0 protocol isis",
    );
    assert!(
        r1_rt.contains("::/0"),
        "L1-only R1 must install IS-IS ATT-bit default ::/0:\n{r1_rt}"
    );

    // R3 (L2-only in Area 49.0002) must learn R1's leaked L1 loopback
    let r3_rt = op_ok(
        &mut topo,
        &mut engine,
        r3,
        "show route table inet6.0 protocol isis",
    );
    assert!(
        r3_rt.contains("2001:db8:a1::1/128"),
        "L2-only R3 must learn R1 loopback 2001:db8:a1::1/128 via IS-IS IPv6:\n{r3_rt}"
    );

    // End-to-end multi-hop IPv6 ping across L1 -> L1/L2 -> L2
    let ping_res = op_ok(
        &mut topo,
        &mut engine,
        r1,
        "ping 2001:db8:a3::3 source 2001:db8:a1::1 count 2",
    );
    assert!(
        ping_res.contains("Received = 2"),
        "IS-IS IPv6 multi-hop ping R1 -> R3 failed:\n{ping_res}"
    );
}

// ============================================================================
// 4a. 6PE over IPv4-only MPLS LDP Core (`CE1 -- PE1 -- P1 -- P2 -- PE2 -- CE2`)
//     + MPLS Swap & Label 2 Pop verification + `.jlab` roundtrip + negative check
// ============================================================================

#[test]
fn test_track1a_6pe_over_ipv4_mpls_ldp_core_and_roundtrip() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();

    let ce1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    let pe1 = topo.add_device(DeviceKind::Router, [150.0, 0.0]);
    let p1 = topo.add_device(DeviceKind::Router, [300.0, 0.0]);
    let p2 = topo.add_device(DeviceKind::Router, [450.0, 0.0]);
    let pe2 = topo.add_device(DeviceKind::Router, [600.0, 0.0]);
    let ce2 = topo.add_device(DeviceKind::Router, [750.0, 0.0]);

    topo.connect(ce1, "ge-0/0/0", pe1, "ge-0/0/1").unwrap();
    topo.connect(pe1, "ge-0/0/0", p1, "ge-0/0/0").unwrap();
    topo.connect(p1, "ge-0/0/1", p2, "ge-0/0/0").unwrap();
    topo.connect(p2, "ge-0/0/1", pe2, "ge-0/0/0").unwrap();
    topo.connect(pe2, "ge-0/0/1", ce2, "ge-0/0/0").unwrap();

    // P1 & P2: STRICTLY IPv4-only MPLS LDP core (ZERO IPv6 config!)
    cfg_commit(
        &mut topo,
        &mut engine,
        p1,
        &[
            "set system host-name P1",
            "set routing-options router-id 2.2.2.2",
            "set interfaces lo0 unit 0 family inet address 2.2.2.2/32",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.12.2/30",
            "set interfaces ge-0/0/0 unit 0 family mpls",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.0.23.1/30",
            "set interfaces ge-0/0/1 unit 0 family mpls",
            "set protocols ospf area 0.0.0.0 interface all",
            "set protocols mpls interface all",
            "set protocols ldp interface all",
        ],
    );
    cfg_commit(
        &mut topo,
        &mut engine,
        p2,
        &[
            "set system host-name P2",
            "set routing-options router-id 3.3.3.3",
            "set interfaces lo0 unit 0 family inet address 3.3.3.3/32",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.23.2/30",
            "set interfaces ge-0/0/0 unit 0 family mpls",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.0.34.1/30",
            "set interfaces ge-0/0/1 unit 0 family mpls",
            "set protocols ospf area 0.0.0.0 interface all",
            "set protocols mpls interface all",
            "set protocols ldp interface all",
        ],
    );

    // CE1 & CE2: Pure IPv6 customers with static default to their PE
    cfg_commit(
        &mut topo,
        &mut engine,
        ce1,
        &[
            "set system host-name CE1",
            "set interfaces lo0 unit 0 family inet6 address 2001:db8:111::1/128",
            "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:ce1::2/64",
            "set routing-options rib inet6.0 static route ::/0 next-hop 2001:db8:ce1::1",
        ],
    );
    cfg_commit(
        &mut topo,
        &mut engine,
        ce2,
        &[
            "set system host-name CE2",
            "set interfaces lo0 unit 0 family inet6 address 2001:db8:222::2/128",
            "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:ce2::2/64",
            "set routing-options rib inet6.0 static route ::/0 next-hop 2001:db8:ce2::1",
        ],
    );

    // PE1 & PE2: Configure WITHOUT `protocols mpls ipv6-tunneling` first for negative check
    cfg_commit(
        &mut topo,
        &mut engine,
        pe1,
        &[
            "set system host-name PE1",
            "set routing-options router-id 1.1.1.1",
            "set routing-options autonomous-system 65000",
            "set interfaces lo0 unit 0 family inet address 1.1.1.1/32",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.12.1/30",
            "set interfaces ge-0/0/0 unit 0 family mpls",
            "set interfaces ge-0/0/1 unit 0 family inet6 address 2001:db8:ce1::1/64",
            "set routing-options rib inet6.0 static route 2001:db8:111::1/128 next-hop 2001:db8:ce1::2",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/0.0",
            "set protocols ospf area 0.0.0.0 interface lo0.0 passive",
            "set protocols mpls interface ge-0/0/0.0",
            "set protocols ldp interface ge-0/0/0.0",
            "set policy-options policy-statement EXP6 term T1 from protocol direct",
            "set policy-options policy-statement EXP6 term T1 then accept",
            "set policy-options policy-statement EXP6 term T2 from protocol static",
            "set policy-options policy-statement EXP6 term T2 then accept",
            "set protocols bgp group CORE type internal",
            "set protocols bgp group CORE local-address 1.1.1.1",
            "set protocols bgp group CORE family inet6 labeled-unicast explicit-null",
            "set protocols bgp group CORE export EXP6",
            "set protocols bgp group CORE neighbor 4.4.4.4",
        ],
    );
    cfg_commit(
        &mut topo,
        &mut engine,
        pe2,
        &[
            "set system host-name PE2",
            "set routing-options router-id 4.4.4.4",
            "set routing-options autonomous-system 65000",
            "set interfaces lo0 unit 0 family inet address 4.4.4.4/32",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.34.2/30",
            "set interfaces ge-0/0/0 unit 0 family mpls",
            "set interfaces ge-0/0/1 unit 0 family inet6 address 2001:db8:ce2::1/64",
            "set routing-options rib inet6.0 static route 2001:db8:222::2/128 next-hop 2001:db8:ce2::2",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/0.0",
            "set protocols ospf area 0.0.0.0 interface lo0.0 passive",
            "set protocols mpls interface ge-0/0/0.0",
            "set protocols ldp interface ge-0/0/0.0",
            "set policy-options policy-statement EXP6 term T1 from protocol direct",
            "set policy-options policy-statement EXP6 term T1 then accept",
            "set policy-options policy-statement EXP6 term T2 from protocol static",
            "set policy-options policy-statement EXP6 term T2 then accept",
            "set protocols bgp group CORE type internal",
            "set protocols bgp group CORE local-address 4.4.4.4",
            "set protocols bgp group CORE family inet6 labeled-unicast explicit-null",
            "set protocols bgp group CORE export EXP6",
            "set protocols bgp group CORE neighbor 1.1.1.1",
        ],
    );

    // Confirm P1 & P2 truly have ZERO IPv6 addresses
    assert!(topo.devices[&p1].interfaces.values().all(|i| i.ipv6.is_empty()));
    assert!(topo.devices[&p2].interfaces.values().all(|i| i.ipv6.is_empty()));

    // Negative check: without `protocols mpls ipv6-tunneling`, CE1 -> CE2 MUST fail
    let neg_ping = op_ok(
        &mut topo,
        &mut engine,
        ce1,
        "ping 2001:db8:222::2 source 2001:db8:111::1 count 1",
    );
    assert!(
        neg_ping.contains("Received = 0") || neg_ping.contains("100% packet loss"),
        "6PE ping must fail cleanly without `protocols mpls ipv6-tunneling`:\n{neg_ping}"
    );

    // Enable `protocols mpls ipv6-tunneling` on PE1 and PE2
    cfg_commit(&mut topo, &mut engine, pe1, &["set protocols mpls ipv6-tunneling"]);
    cfg_commit(&mut topo, &mut engine, pe2, &["set protocols mpls ipv6-tunneling"]);

    // Verify `show route table inet6.0` on PE1 displays `::ffff:` and `Push` labels
    let pe1_rib6 = op_ok(&mut topo, &mut engine, pe1, "show route table inet6.0");
    assert!(
        pe1_rib6.contains("2001:db8:222::2/128")
            && pe1_rib6.contains("::ffff:")
            && pe1_rib6.contains("Push"),
        "PE1 inet6.0 must show 6PE route with ::ffff: next-hop & Push labels:\n{pe1_rib6}"
    );

    // Run CE1 -> CE2 IPv6 ping across IPv4-only P1 -- P2 MPLS core
    engine.trace_log.clear();
    let ok_ping = op_ok(
        &mut topo,
        &mut engine,
        ce1,
        "ping 2001:db8:222::2 source 2001:db8:111::1 count 2",
    );
    assert!(
        ok_ping.contains("Received = 2"),
        "6PE CE1 -> CE2 IPv6 ping failed:\n{ok_ping}"
    );

    // Verify P1 performed MPLS `Swap` on `L2Payload::Ipv6`
    let p1_swapped_v6 = engine.trace_log.iter().any(|rec| {
        rec.device_id == p1
            && matches!(rec.inbound_frame.payload, L2Payload::Ipv6(_))
            && rec.inbound_frame.mpls_labels.len() >= 2
            && rec.decisions.iter().any(|d| d.starts_with("MPLS Swap"))
            && rec.outputs.iter().any(|(_, out_f)| {
                matches!(out_f.payload, L2Payload::Ipv6(_))
                    && out_f.mpls_labels.len() == rec.inbound_frame.mpls_labels.len()
                    && out_f.mpls_labels[0].ttl + 1 == rec.inbound_frame.mpls_labels[0].ttl
            })
    });
    assert!(
        p1_swapped_v6,
        "expected P1 to perform MPLS Swap on L2Payload::Ipv6 during 6PE transit"
    );

    // Verify PE2 popped Explicit Null Label `2` on `L2Payload::Ipv6` and delivered unlabeled IPv6 to CE2
    let pe2_popped_label2 = engine.trace_log.iter().any(|rec| {
        rec.device_id == pe2
            && matches!(rec.inbound_frame.payload, L2Payload::Ipv6(_))
            && rec.inbound_frame.mpls_labels.first().map(|l| l.label) == Some(2)
            && rec
                .outputs
                .iter()
                .any(|(_, out_f)| matches!(out_f.payload, L2Payload::Ipv6(_)) && out_f.mpls_labels.is_empty())
    });
    assert!(
        pe2_popped_label2,
        "expected PE2 to pop Explicit Null Label 2 on L2Payload::Ipv6 and forward unlabeled to CE2"
    );

    // `.jlab` save/load roundtrip preserves 6PE connectivity
    let saved = save_to_string("track1a-6pe", &topo).expect("save_to_string failed");
    let mut loaded = load_from_string(&saved)
        .expect("load_from_string failed")
        .topology;
    recompute_control_plane(&mut loaded);
    let mut engine2 = SimEngine::new();
    let rt_ping = op_ok(
        &mut loaded,
        &mut engine2,
        ce1,
        "ping 2001:db8:222::2 source 2001:db8:111::1 count 2",
    );
    assert!(
        rt_ping.contains("Received = 2"),
        "6PE connectivity must survive .jlab save/load roundtrip:\n{rt_ping}"
    );
}

// ============================================================================
// 4b. 6VPE over IPv4-only MPLS LDP Core (`CE1 -- PE1 -- P1 -- P2 -- PE2 -- CE2`)
//     + MPLS Swap & PopVrf verification + `.jlab` roundtrip + negative check
// ============================================================================

#[test]
fn test_track1a_6vpe_over_ipv4_mpls_ldp_core_and_roundtrip() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();

    let ce1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    let pe1 = topo.add_device(DeviceKind::Router, [150.0, 0.0]);
    let p1 = topo.add_device(DeviceKind::Router, [300.0, 0.0]);
    let p2 = topo.add_device(DeviceKind::Router, [450.0, 0.0]);
    let pe2 = topo.add_device(DeviceKind::Router, [600.0, 0.0]);
    let ce2 = topo.add_device(DeviceKind::Router, [750.0, 0.0]);

    topo.connect(ce1, "ge-0/0/0", pe1, "ge-0/0/1").unwrap();
    topo.connect(pe1, "ge-0/0/0", p1, "ge-0/0/0").unwrap();
    topo.connect(p1, "ge-0/0/1", p2, "ge-0/0/0").unwrap();
    topo.connect(p2, "ge-0/0/1", pe2, "ge-0/0/0").unwrap();
    topo.connect(pe2, "ge-0/0/1", ce2, "ge-0/0/0").unwrap();

    // P1 & P2: STRICTLY IPv4-only MPLS LDP core
    cfg_commit(
        &mut topo,
        &mut engine,
        p1,
        &[
            "set system host-name P1",
            "set routing-options router-id 2.2.2.2",
            "set interfaces lo0 unit 0 family inet address 2.2.2.2/32",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.12.2/30",
            "set interfaces ge-0/0/0 unit 0 family mpls",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.0.23.1/30",
            "set interfaces ge-0/0/1 unit 0 family mpls",
            "set protocols ospf area 0.0.0.0 interface all",
            "set protocols mpls interface all",
            "set protocols ldp interface all",
        ],
    );
    cfg_commit(
        &mut topo,
        &mut engine,
        p2,
        &[
            "set system host-name P2",
            "set routing-options router-id 3.3.3.3",
            "set interfaces lo0 unit 0 family inet address 3.3.3.3/32",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.23.2/30",
            "set interfaces ge-0/0/0 unit 0 family mpls",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.0.34.1/30",
            "set interfaces ge-0/0/1 unit 0 family mpls",
            "set protocols ospf area 0.0.0.0 interface all",
            "set protocols mpls interface all",
            "set protocols ldp interface all",
        ],
    );

    // CE1 & CE2: VRF CUST_A IPv6 customer sites
    cfg_commit(
        &mut topo,
        &mut engine,
        ce1,
        &[
            "set system host-name CE1",
            "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:a1::2/64",
            "set routing-options rib inet6.0 static route ::/0 next-hop 2001:db8:a1::1",
        ],
    );
    cfg_commit(
        &mut topo,
        &mut engine,
        ce2,
        &[
            "set system host-name CE2",
            "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:a2::2/64",
            "set routing-options rib inet6.0 static route ::/0 next-hop 2001:db8:a2::1",
        ],
    );

    // PE1 & PE2: Configure VRF CUST_A WITHOUT `family inet6-vpn unicast` first (negative check)
    cfg_commit(
        &mut topo,
        &mut engine,
        pe1,
        &[
            "set system host-name PE1",
            "set routing-options router-id 1.1.1.1",
            "set routing-options autonomous-system 65000",
            "set interfaces lo0 unit 0 family inet address 1.1.1.1/32",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.12.1/30",
            "set interfaces ge-0/0/0 unit 0 family mpls",
            "set interfaces ge-0/0/1 unit 0 family inet6 address 2001:db8:a1::1/64",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/0.0",
            "set protocols ospf area 0.0.0.0 interface lo0.0 passive",
            "set protocols mpls interface ge-0/0/0.0",
            "set protocols ldp interface ge-0/0/0.0",
            "set protocols bgp group CORE type internal",
            "set protocols bgp group CORE local-address 1.1.1.1",
            "set protocols bgp group CORE family inet-vpn unicast",
            "set protocols bgp group CORE neighbor 4.4.4.4",
            "set routing-instances CUST_A instance-type vrf",
            "set routing-instances CUST_A interface ge-0/0/1.0",
            "set routing-instances CUST_A route-distinguisher 65000:100",
            "set routing-instances CUST_A vrf-target target:65000:100",
        ],
    );
    cfg_commit(
        &mut topo,
        &mut engine,
        pe2,
        &[
            "set system host-name PE2",
            "set routing-options router-id 4.4.4.4",
            "set routing-options autonomous-system 65000",
            "set interfaces lo0 unit 0 family inet address 4.4.4.4/32",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.34.2/30",
            "set interfaces ge-0/0/0 unit 0 family mpls",
            "set interfaces ge-0/0/1 unit 0 family inet6 address 2001:db8:a2::1/64",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/0.0",
            "set protocols ospf area 0.0.0.0 interface lo0.0 passive",
            "set protocols mpls interface ge-0/0/0.0",
            "set protocols ldp interface ge-0/0/0.0",
            "set protocols bgp group CORE type internal",
            "set protocols bgp group CORE local-address 4.4.4.4",
            "set protocols bgp group CORE family inet-vpn unicast",
            "set protocols bgp group CORE neighbor 1.1.1.1",
            "set routing-instances CUST_A instance-type vrf",
            "set routing-instances CUST_A interface ge-0/0/1.0",
            "set routing-instances CUST_A route-distinguisher 65000:200",
            "set routing-instances CUST_A vrf-target target:65000:100",
        ],
    );

    // Negative check: without `family inet6-vpn unicast`, CUST_A.inet6.0 has no remote prefix and ping fails
    let neg_vrf_rt = op_ok(&mut topo, &mut engine, pe1, "show route table CUST_A.inet6.0");
    assert!(
        !neg_vrf_rt.contains("2001:db8:a2::/64"),
        "PE1 CUST_A.inet6.0 must NOT import 6VPE route without family inet6-vpn unicast:\n{neg_vrf_rt}"
    );
    let neg_ping = op_ok(&mut topo, &mut engine, ce1, "ping 2001:db8:a2::2 count 1");
    assert!(
        neg_ping.contains("Received = 0") || neg_ping.contains("100% packet loss"),
        "6VPE ping must fail cleanly without family inet6-vpn unicast:\n{neg_ping}"
    );

    // Enable `family inet6-vpn unicast` WITHOUT `protocols mpls ipv6-tunneling` (H-07 negative check)
    cfg_commit(
        &mut topo,
        &mut engine,
        pe1,
        &["set protocols bgp group CORE family inet6-vpn unicast"],
    );
    cfg_commit(
        &mut topo,
        &mut engine,
        pe2,
        &["set protocols bgp group CORE family inet6-vpn unicast"],
    );

    let neg_no_tun_rt = op_ok(&mut topo, &mut engine, pe1, "show route table CUST_A.inet6.0");
    assert!(
        !neg_no_tun_rt.contains("2001:db8:a2::/64"),
        "H-07: PE1 CUST_A.inet6.0 must NOT import 6VPE route without `protocols mpls ipv6-tunneling`:\n{neg_no_tun_rt}"
    );
    let neg_no_tun_ping = op_ok(&mut topo, &mut engine, ce1, "ping 2001:db8:a2::2 count 1");
    assert!(
        neg_no_tun_ping.contains("Received = 0") || neg_no_tun_ping.contains("100% packet loss"),
        "H-07: 6VPE ping must fail cleanly without `protocols mpls ipv6-tunneling`:\n{neg_no_tun_ping}"
    );

    // Enable `protocols mpls ipv6-tunneling` on PE1 & PE2 for positive 6VPE operation
    cfg_commit(
        &mut topo,
        &mut engine,
        pe1,
        &["set protocols mpls ipv6-tunneling"],
    );
    cfg_commit(
        &mut topo,
        &mut engine,
        pe2,
        &["set protocols mpls ipv6-tunneling"],
    );

    // Verify `show route table CUST_A.inet6.0` displays `::ffff:` and `Push` labels
    let pe1_vrf_rt = op_ok(&mut topo, &mut engine, pe1, "show route table CUST_A.inet6.0");
    assert!(
        pe1_vrf_rt.contains("2001:db8:a2::/64")
            && pe1_vrf_rt.contains("::ffff:")
            && pe1_vrf_rt.contains("Push"),
        "PE1 CUST_A.inet6.0 must display 6VPE route with ::ffff: & Push labels:\n{pe1_vrf_rt}"
    );

    // H-07: Verify `show route table mpls.0` renders the real IPv6 VRF prefix (NOT 0.0.0.0/0)
    let pe2_mpls = op_ok(&mut topo, &mut engine, pe2, "show route table mpls.0");
    assert!(
        pe2_mpls.contains("Pop -> VRF CUST_A (2001:db8:a2::/64)")
            && !pe2_mpls.contains("Pop -> VRF CUST_A (0.0.0.0/0)"),
        "H-07: PE2 mpls.0 must render 6VPE PopVrf with IPv6 prefix (not 0.0.0.0/0):\n{pe2_mpls}"
    );
    let pe1_mpls = op_ok(&mut topo, &mut engine, pe1, "show route table mpls.0");
    assert!(
        pe1_mpls.contains("Pop -> VRF CUST_A (2001:db8:a1::/64)")
            && !pe1_mpls.contains("Pop -> VRF CUST_A (0.0.0.0/0)"),
        "H-07: PE1 mpls.0 must render 6VPE PopVrf with IPv6 prefix (not 0.0.0.0/0):\n{pe1_mpls}"
    );

    // Run CE1 -> CE2 IPv6 ping across IPv4-only P1 -- P2 MPLS core
    engine.trace_log.clear();
    let ok_ping = op_ok(&mut topo, &mut engine, ce1, "ping 2001:db8:a2::2 count 2");
    assert!(
        ok_ping.contains("Received = 2"),
        "6VPE CE1 -> CE2 IPv6 ping failed:\n{ok_ping}"
    );

    // Verify P1 performed MPLS `Swap` on `L2Payload::Ipv6`
    let p1_swapped_v6 = engine.trace_log.iter().any(|rec| {
        rec.device_id == p1
            && matches!(rec.inbound_frame.payload, L2Payload::Ipv6(_))
            && rec.inbound_frame.mpls_labels.len() >= 2
            && rec.decisions.iter().any(|d| d.starts_with("MPLS Swap"))
            && rec.outputs.iter().any(|(_, out_f)| {
                matches!(out_f.payload, L2Payload::Ipv6(_))
                    && out_f.mpls_labels.len() == rec.inbound_frame.mpls_labels.len()
                    && out_f.mpls_labels[0].ttl + 1 == rec.inbound_frame.mpls_labels[0].ttl
            })
    });
    assert!(
        p1_swapped_v6,
        "expected P1 to perform MPLS Swap on L2Payload::Ipv6 during 6VPE transit"
    );

    // Verify PE2 performed `PopVrf` (received 6VPE service label >= 16 on L2Payload::Ipv6, forwarded unlabeled into CUST_A)
    let pe2_popped_vrf = engine.trace_log.iter().any(|rec| {
        rec.device_id == pe2
            && matches!(rec.inbound_frame.payload, L2Payload::Ipv6(_))
            && rec.inbound_frame.mpls_labels.first().is_some_and(|l| l.label >= 16)
            && rec
                .outputs
                .iter()
                .any(|(_, out_f)| matches!(out_f.payload, L2Payload::Ipv6(_)) && out_f.mpls_labels.is_empty())
    });
    assert!(
        pe2_popped_vrf,
        "expected PE2 to perform PopVrf on L2Payload::Ipv6 and deliver unlabeled IPv6 to CE2"
    );

    // `.jlab` save/load roundtrip preserves 6VPE connectivity
    let saved = save_to_string("track1a-6vpe", &topo).expect("save_to_string failed");
    let mut loaded = load_from_string(&saved)
        .expect("load_from_string failed")
        .topology;
    recompute_control_plane(&mut loaded);
    let mut engine2 = SimEngine::new();
    let rt_ping = op_ok(&mut loaded, &mut engine2, ce1, "ping 2001:db8:a2::2 count 2");
    assert!(
        rt_ping.contains("Received = 2"),
        "6VPE connectivity must survive .jlab save/load roundtrip:\n{rt_ping}"
    );
}

// ============================================================================
// 5. IPv6 Operational CLI Parity E2E:
//    - `ping <v6> size 1400 do-not-fragment` -> ICMPv6 Packet Too Big (Type 2 Code 0)
//    - `ping <v6> tos 184` -> hits `from dscp ef` firewall filter
//    - `ping`/`traceroute <v6> bypass-routing`
//    - `ssh`/`telnet <v6> routing-instance <vrf> source <v6>` (succeeds in VRF, fails global)
//    - `show ipv6 neighbors no-resolve`
// ============================================================================

#[test]
fn test_track1a_ipv6_operational_cli_parity_e2e() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();

    let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    let r2 = topo.add_device(DeviceKind::Router, [200.0, 0.0]);
    let r3 = topo.add_device(DeviceKind::Router, [400.0, 0.0]);
    let r4 = topo.add_device(DeviceKind::Router, [0.0, 200.0]);

    topo.connect(r1, "ge-0/0/0", r2, "ge-0/0/0").unwrap();
    topo.connect(r2, "ge-0/0/1", r3, "ge-0/0/0").unwrap();
    topo.connect(r1, "ge-0/0/1", r4, "ge-0/0/0").unwrap();

    // R1: global transit to R2 + virtual-router MGMT to R4
    cfg_commit(
        &mut topo,
        &mut engine,
        r1,
        &[
            "set system host-name R1",
            "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:12::1/64",
            "set interfaces ge-0/0/1 unit 0 family inet6 address 2001:db8:99::1/64",
            "set routing-options rib inet6.0 static route 2001:db8:23::/64 next-hop 2001:db8:12::2",
            "set routing-instances MGMT instance-type virtual-router",
            "set routing-instances MGMT interface ge-0/0/1.0",
        ],
    );

    // R2: low-MTU (1300) egress toward R3
    cfg_commit(
        &mut topo,
        &mut engine,
        r2,
        &[
            "set system host-name R2",
            "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:12::2/64",
            "set interfaces ge-0/0/1 mtu 1300",
            "set interfaces ge-0/0/1 unit 0 family inet6 address 2001:db8:23::1/64",
        ],
    );

    // R3: stateless IPv6 firewall filter counting `from dscp ef` (TOS 184 >> 2 == 46 == EF)
    cfg_commit(
        &mut topo,
        &mut engine,
        r3,
        &[
            "set system host-name R3",
            "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:23::2/64",
            "set interfaces ge-0/0/0 unit 0 family inet6 filter input V6_DSCP",
            "set routing-options rib inet6.0 static route 2001:db8:12::/64 next-hop 2001:db8:23::1",
            "set firewall family inet6 filter V6_DSCP term T_EF from dscp ef",
            "set firewall family inet6 filter V6_DSCP term T_EF then count CNT_EF",
            "set firewall family inet6 filter V6_DSCP term T_EF then accept",
            "set firewall family inet6 filter V6_DSCP term REST then accept",
        ],
    );

    // R4: management host reachable ONLY in VRF MGMT with SSH & Telnet enabled
    cfg_commit(
        &mut topo,
        &mut engine,
        r4,
        &[
            "set system host-name R4",
            "set system services ssh",
            "set system services telnet",
            "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:99::2/64",
        ],
    );

    // 1. PMTUD: `ping <v6> size 1400 do-not-fragment` hits R2 low-MTU (1300) -> ICMPv6 Packet Too Big (Type 2 Code 0)
    engine.trace_log.clear();
    let ptb_out = op_ok(
        &mut topo,
        &mut engine,
        r1,
        "ping 2001:db8:23::2 size 1400 do-not-fragment count 1",
    );
    assert!(
        ptb_out.contains("Packet too big")
            || ptb_out.contains("MTU")
            || ptb_out.contains("too big"),
        "expected ICMPv6 Packet Too Big diagnostic in ping output, got:\n{ptb_out}"
    );
    let saw_ptb_packet = engine.trace_log.iter().any(|rec| {
        rec.outputs.iter().any(|(_, f)| {
            matches!(
                &f.payload,
                L2Payload::Ipv6(v6)
                    if matches!(v6.payload, L3Payload::Icmp(IcmpPacket::PacketTooBig { mtu: 1300 }))
            )
        })
    });
    assert!(
        saw_ptb_packet,
        "expected real ICMPv6 PacketTooBig {{ mtu: 1300 }} packet in SimEngine trace_log"
    );

    // Smaller packet (size 1200) with do-not-fragment succeeds
    let small_ok = op_ok(
        &mut topo,
        &mut engine,
        r1,
        "ping 2001:db8:23::2 size 1200 do-not-fragment count 1",
    );
    assert!(
        small_ok.contains("Received = 1"),
        "size 1200 DF ping should fit within 1300 MTU:\n{small_ok}"
    );

    // 2. DSCP / TOS: `ping <v6> tos 184` hits `from dscp ef` filter on R3
    let tos_ok = op_ok(
        &mut topo,
        &mut engine,
        r1,
        "ping 2001:db8:23::2 tos 184 count 2",
    );
    assert!(
        tos_ok.contains("Received = 2"),
        "ping with tos 184 failed:\n{tos_ok}"
    );
    let fw_out = op_ok(&mut topo, &mut engine, r3, "show firewall filter V6_DSCP");
    let cnt_ef = topo.devices[&r3]
        .firewall_counters
        .get("CNT_EF")
        .copied()
        .unwrap_or(0);
    assert!(
        cnt_ef >= 2 && fw_out.contains("CNT_EF"),
        "expected R3 firewall counter CNT_EF >= 2 after tos 184 ping (got {cnt_ef}):\n{fw_out}"
    );

    // 3. `ping`/`traceroute <v6> bypass-routing`
    let bypass_ping = op_ok(
        &mut topo,
        &mut engine,
        r1,
        "ping 2001:db8:12::2 bypass-routing interface ge-0/0/0.0 count 1",
    );
    assert!(
        bypass_ping.contains("Received = 1"),
        "bypass-routing IPv6 ping failed:\n{bypass_ping}"
    );
    let bypass_tr = op_ok(
        &mut topo,
        &mut engine,
        r1,
        "traceroute 2001:db8:12::2 bypass-routing interface ge-0/0/0.0",
    );
    assert!(
        bypass_tr.contains("2001:db8:12::2"),
        "bypass-routing IPv6 traceroute failed:\n{bypass_tr}"
    );

    // 4. `ssh`/`telnet <v6> routing-instance <vrf> source <v6>`: fails global, succeeds in VRF MGMT
    let (ssh_global_err, ssh_global_txt) = op_raw(&mut topo, &mut engine, r1, "ssh 2001:db8:99::2");
    assert!(
        ssh_global_err || ssh_global_txt.contains("No route") || ssh_global_txt.contains("failed"),
        "global ssh to VRF-only IPv6 target must fail, got err={ssh_global_err}:\n{ssh_global_txt}"
    );
    let (telnet_global_err, telnet_global_txt) =
        op_raw(&mut topo, &mut engine, r1, "telnet 2001:db8:99::2");
    assert!(
        telnet_global_err
            || telnet_global_txt.contains("No route")
            || telnet_global_txt.contains("failed"),
        "global telnet to VRF-only IPv6 target must fail, got err={telnet_global_err}:\n{telnet_global_txt}"
    );

    let ssh_vrf_ok = op_ok(
        &mut topo,
        &mut engine,
        r1,
        "ssh 2001:db8:99::2 routing-instance MGMT source 2001:db8:99::1",
    );
    assert!(
        ssh_vrf_ok.contains("Connected to R4"),
        "VRF MGMT IPv6 ssh should connect to R4:\n{ssh_vrf_ok}"
    );
    let telnet_vrf_ok = op_ok(
        &mut topo,
        &mut engine,
        r1,
        "telnet 2001:db8:99::2 routing-instance MGMT source 2001:db8:99::1",
    );
    assert!(
        telnet_vrf_ok.contains("Connected to R4"),
        "VRF MGMT IPv6 telnet should connect to R4:\n{telnet_vrf_ok}"
    );

    // 5. `show ipv6 neighbors` & `show ipv6 neighbors no-resolve`
    let target_nbr: Ipv6Addr = "2001:db8:12::2".parse().unwrap();
    let ndp_out = op_ok(&mut topo, &mut engine, r1, "show ipv6 neighbors no-resolve");
    assert!(
        ndp_out.contains(&target_nbr.to_string()) && ndp_out.contains("ge-0/0/0"),
        "expected resolved IPv6 neighbor {target_nbr} in show ipv6 neighbors no-resolve:\n{ndp_out}"
    );

    // 6. `ping <v6> rapid` (success `!`, unroutable/timeout `.`, unowned source bind error)
    let rapid_ok = op_ok(
        &mut topo,
        &mut engine,
        r1,
        "ping 2001:db8:23::2 rapid count 3",
    );
    assert!(
        rapid_ok.contains("!!!"),
        "expected `!!!` in rapid IPv6 ping success, got:\n{rapid_ok}"
    );
    let rapid_miss = op_ok(
        &mut topo,
        &mut engine,
        r1,
        "ping 2001:db8:dead::99 rapid count 2",
    );
    assert!(
        rapid_miss.contains(".."),
        "expected `..` in rapid IPv6 ping failure/timeout, got:\n{rapid_miss}"
    );
    let rapid_bind = op_ok(
        &mut topo,
        &mut engine,
        r1,
        "ping 2001:db8:23::2 source 2001:db8:beef::9 rapid count 2",
    );
    assert!(
        rapid_bind.contains("PING: bind:") && rapid_bind.contains("Can't assign requested address"),
        "expected bind error surfaced in rapid IPv6 ping, got:\n{rapid_bind}"
    );

    // 7. `traceroute <v6> source <unowned-v6>` must reject unowned source cleanly
    let (tr_bad_err, tr_bad_txt) = op_raw(
        &mut topo,
        &mut engine,
        r1,
        "traceroute 2001:db8:23::2 source 2001:db8:beef::9",
    );
    assert!(
        tr_bad_err && tr_bad_txt.contains("bind: Can't assign requested address"),
        "traceroute6 with unowned source must fail with bind error, got err={tr_bad_err}:\n{tr_bad_txt}"
    );
}

// ============================================================================
// 6. Audit Regressions:
//    - Asymmetric 6PE `ipv6-tunneling` gating (no eBGP re-advertisement leak)
//      + `show route table mpls.0` clean Explicit Null Label 2 rendering
//    - `protocols ospf3 rib-group` + `from protocol ospf3` IPv6 PIR policy
// ============================================================================

#[test]
fn test_track1a_asymmetric_6pe_no_ebgp_leak_and_mpls0_explicit_null_display() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();

    let ce1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    let pe1 = topo.add_device(DeviceKind::Router, [150.0, 0.0]);
    let p1 = topo.add_device(DeviceKind::Router, [300.0, 0.0]);
    let pe2 = topo.add_device(DeviceKind::Router, [450.0, 0.0]);

    topo.connect(ce1, "ge-0/0/0", pe1, "ge-0/0/1").unwrap();
    topo.connect(pe1, "ge-0/0/0", p1, "ge-0/0/0").unwrap();
    topo.connect(p1, "ge-0/0/1", pe2, "ge-0/0/0").unwrap();

    cfg_commit(
        &mut topo,
        &mut engine,
        p1,
        &[
            "set system host-name P1",
            "set routing-options router-id 2.2.2.2",
            "set interfaces lo0 unit 0 family inet address 2.2.2.2/32",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.12.2/30",
            "set interfaces ge-0/0/0 unit 0 family mpls",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.0.23.1/30",
            "set interfaces ge-0/0/1 unit 0 family mpls",
            "set protocols ospf area 0.0.0.0 interface all",
            "set protocols mpls interface all",
            "set protocols ldp interface all",
        ],
    );

    cfg_commit(
        &mut topo,
        &mut engine,
        ce1,
        &[
            "set system host-name CE1",
            "set routing-options router-id 11.11.11.11",
            "set routing-options autonomous-system 65001",
            "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:ce1::2/64",
            "set protocols bgp group EBGP6 type external",
            "set protocols bgp group EBGP6 family inet6 unicast",
            "set protocols bgp group EBGP6 neighbor 2001:db8:ce1::1 peer-as 65000",
        ],
    );

    // PE1 intentionally LACKS `protocols mpls ipv6-tunneling`, while PE2 HAS it!
    cfg_commit(
        &mut topo,
        &mut engine,
        pe1,
        &[
            "set system host-name PE1",
            "set routing-options router-id 1.1.1.1",
            "set routing-options autonomous-system 65000",
            "set interfaces lo0 unit 0 family inet address 1.1.1.1/32",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.12.1/30",
            "set interfaces ge-0/0/0 unit 0 family mpls",
            "set interfaces ge-0/0/1 unit 0 family inet6 address 2001:db8:ce1::1/64",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/0.0",
            "set protocols ospf area 0.0.0.0 interface lo0.0 passive",
            "set protocols mpls interface ge-0/0/0.0",
            "set protocols ldp interface ge-0/0/0.0",
            "set protocols bgp group CORE type internal",
            "set protocols bgp group CORE local-address 1.1.1.1",
            "set protocols bgp group CORE family inet6 labeled-unicast explicit-null",
            "set protocols bgp group CORE neighbor 3.3.3.3",
            "set protocols bgp group TO-CE1 type external",
            "set protocols bgp group TO-CE1 family inet6 unicast",
            "set protocols bgp group TO-CE1 neighbor 2001:db8:ce1::2 peer-as 65001",
        ],
    );
    cfg_commit(
        &mut topo,
        &mut engine,
        pe2,
        &[
            "set system host-name PE2",
            "set routing-options router-id 3.3.3.3",
            "set routing-options autonomous-system 65000",
            "set interfaces lo0 unit 0 family inet address 3.3.3.3/32",
            "set interfaces lo0 unit 0 family inet6 address 2001:db8:222::3/128",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.23.2/30",
            "set interfaces ge-0/0/0 unit 0 family mpls",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/0.0",
            "set protocols ospf area 0.0.0.0 interface lo0.0 passive",
            "set protocols mpls ipv6-tunneling",
            "set protocols mpls interface ge-0/0/0.0",
            "set protocols ldp interface ge-0/0/0.0",
            "set policy-options policy-statement EXP6 term T1 from protocol direct",
            "set policy-options policy-statement EXP6 term T1 then accept",
            "set protocols bgp group CORE type internal",
            "set protocols bgp group CORE local-address 3.3.3.3",
            "set protocols bgp group CORE family inet6 labeled-unicast explicit-null",
            "set protocols bgp group CORE export EXP6",
            "set protocols bgp group CORE neighbor 1.1.1.1",
        ],
    );

    // PE1 (without `ipv6-tunneling`) must NEITHER install 2001:db8:222::3/128 NOR re-advertise it to CE1!
    let pe1_rib6 = op_ok(&mut topo, &mut engine, pe1, "show route table inet6.0");
    assert!(
        !pe1_rib6.contains("2001:db8:222::3/128"),
        "PE1 without ipv6-tunneling must not install 6PE route:\n{pe1_rib6}"
    );
    let ce1_rib6 = op_ok(&mut topo, &mut engine, ce1, "show route table inet6.0 protocol bgp");
    assert!(
        !ce1_rib6.contains("2001:db8:222::3/128"),
        "PE1 without ipv6-tunneling must NOT leak/re-advertise blackholed 6PE route to eBGP CE1:\n{ce1_rib6}"
    );

    // PE2 `show route table mpls.0` must format Label 2 cleanly as `Pop (IPv6 Explicit Null)`
    let pe2_mpls0 = op_ok(&mut topo, &mut engine, pe2, "show route table mpls.0");
    assert!(
        pe2_mpls0.contains("Pop (IPv6 Explicit Null)") && !pe2_mpls0.contains("to 0.0.0.0 via , Pop"),
        "PE2 mpls.0 must format Label 2 cleanly as Pop (IPv6 Explicit Null):\n{pe2_mpls0}"
    );

    // Once PE1 enables `protocols mpls ipv6-tunneling`, BOTH PE1 and CE1 learn 2001:db8:222::3/128!
    cfg_commit(&mut topo, &mut engine, pe1, &["set protocols mpls ipv6-tunneling"]);
    let ce1_rib6_ok = op_ok(&mut topo, &mut engine, ce1, "show route table inet6.0 protocol bgp");
    assert!(
        ce1_rib6_ok.contains("2001:db8:222::3/128"),
        "CE1 must receive 2001:db8:222::3/128 once PE1 enables ipv6-tunneling:\n{ce1_rib6_ok}"
    );
}

#[test]
fn test_track1a_ospf3_rib_group_and_from_protocol_ospf3_pir_policy() {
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
            "set interfaces lo0 unit 0 family inet6 address 2001:db8:50:1::1/64",
            "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:12::1/64",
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
            "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:12::2/64",
            "set interfaces ge-0/0/1 unit 0 family inet6 address 2001:db8:99::1/64",
            "set routing-instances VR_LEAK instance-type virtual-router",
            "set routing-instances VR_LEAK interface ge-0/0/1.0",
            "set policy-options policy-statement MATCH_OSPF3 term T1 from protocol ospf3",
            "set policy-options policy-statement MATCH_OSPF3 term T1 then accept",
            "set policy-options policy-statement MATCH_OSPF3 term T2 then reject",
            "set routing-options rib-groups RG_OSPF3 import-rib [ inet6.0 VR_LEAK.inet6.0 ]",
            "set routing-options rib-groups RG_OSPF3 import-policy MATCH_OSPF3",
            "set protocols ospf3 rib-group RG_OSPF3",
            "set protocols ospf3 area 0.0.0.0 interface ge-0/0/0.0 interface-type p2p",
            "set routing-options rib inet6.0 aggregate route 2001:db8:50::/48 policy MATCH_OSPF3",
        ],
    );

    // 1. `protocols ospf3 rib-group RG_OSPF3` with `from protocol ospf3` policy leaks into VR_LEAK.inet6.0
    let vr_rt = op_ok(&mut topo, &mut engine, r2, "show route table VR_LEAK.inet6.0");
    assert!(
        vr_rt.contains("2001:db8:50:1::/64"),
        "expected OSPFv3 route leaked into VR_LEAK.inet6.0 via rib-group + from protocol ospf3:\n{vr_rt}"
    );

    // 2. IPv6 `aggregate` policy with `from protocol ospf3` activates 2001:db8:50::/48 in inet6.0
    let agg_rt = op_ok(
        &mut topo,
        &mut engine,
        r2,
        "show route table inet6.0 protocol aggregate",
    );
    assert!(
        agg_rt.contains("2001:db8:50::/48"),
        "expected IPv6 aggregate 2001:db8:50::/48 activated by `from protocol ospf3` policy:\n{agg_rt}"
    );
}

// ============================================================================
// 7. Sprint 4.1c Glue Verification E2E:
//    - H-02 CLI: `from prefix-list-filter <pl> upto /64` & `prefix-length-range /56-/64`
//    - P2 ECMP v6: IPv4-only ECMP policy does NOT enable IPv6 ECMP; IPv6 prefix-list policy DOES
//    - P2 Unnumbered link-local `ping`/`traceroute <fe80::...> interface <if>` with ZERO global IPv6
// ============================================================================

#[test]
fn test_s41c_glue_prefix_list_filter_v6_ecmp_policy_and_unnumbered_link_local() {
    // Part A: H-02 real-CLI `from prefix-list-filter <pl> upto /64` & `prefix-length-range`
    {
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
                "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:12::1/64",
                "set routing-options rib inet6.0 static route 2001:db8:10:1::/64 discard",
                "set routing-options rib inet6.0 static route 2001:db8:10:2::/80 discard",
                "set routing-options rib inet6.0 static route 2001:db8:20:10::/60 discard",
                "set policy-options prefix-list PL_UPTO 2001:db8:10::/48",
                "set policy-options prefix-list PL_RANGE 2001:db8:20::/48",
                "set policy-options policy-statement EXP_PLF term T1 from protocol static",
                "set policy-options policy-statement EXP_PLF term T1 from prefix-list-filter PL_UPTO upto /64",
                "set policy-options policy-statement EXP_PLF term T1 then accept",
                "set policy-options policy-statement EXP_PLF term T2 from protocol static",
                "set policy-options policy-statement EXP_PLF term T2 from prefix-list-filter PL_RANGE prefix-length-range /56-/64",
                "set policy-options policy-statement EXP_PLF term T2 then accept",
                "set policy-options policy-statement EXP_PLF term T3 then reject",
                "set protocols bgp group EBGP type external",
                "set protocols bgp group EBGP family inet6 unicast",
                "set protocols bgp group EBGP export EXP_PLF",
                "set protocols bgp group EBGP neighbor 2001:db8:12::2 peer-as 65002",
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
                "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:12::2/64",
                "set protocols bgp group EBGP type external",
                "set protocols bgp group EBGP family inet6 unicast",
                "set protocols bgp group EBGP neighbor 2001:db8:12::1 peer-as 65001",
            ],
        );

        let r2_rt = op_ok(&mut topo, &mut engine, r2, "show route table inet6.0 protocol bgp");
        assert!(
            r2_rt.contains("2001:db8:10:1::/64"),
            "H-02: prefix-list-filter upto /64 must accept /64 inside /48:\n{r2_rt}"
        );
        assert!(
            !r2_rt.contains("2001:db8:10:2::/80"),
            "H-02: prefix-list-filter upto /64 must reject /80 longer than /64:\n{r2_rt}"
        );
        assert!(
            r2_rt.contains("2001:db8:20:10::/60"),
            "H-02: prefix-list-filter prefix-length-range /56-/64 must accept /60:\n{r2_rt}"
        );
    }

    // Part B: P2 ECMP v6 (`route_allows_ecmp_v6` wired to `forwarding_table_allows_ecmp_for_route_v6`)
    {
        let mut topo = Topology::new();
        let mut engine = SimEngine::new();
        let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
        let r2 = topo.add_device(DeviceKind::Router, [200.0, 0.0]);
        topo.connect(r1, "ge-0/0/0", r2, "ge-0/0/0").unwrap();
        topo.connect(r1, "ge-0/0/1", r2, "ge-0/0/1").unwrap();

        cfg_commit(
            &mut topo,
            &mut engine,
            r1,
            &[
                "set system host-name R1",
                "set routing-options router-id 1.1.1.1",
                "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:1::1/64",
                "set interfaces ge-0/0/1 unit 0 family inet6 address 2001:db8:2::1/64",
                "set protocols ospf3 area 0.0.0.0 interface ge-0/0/0.0 interface-type p2p",
                "set protocols ospf3 area 0.0.0.0 interface ge-0/0/1.0 interface-type p2p",
                // IPv4-only ECMP policy: must NOT enable IPv6 ECMP!
                "set policy-options prefix-list PL_V4_ONLY 10.99.0.0/24",
                "set policy-options policy-statement LB_V4_ONLY term T1 from prefix-list PL_V4_ONLY",
                "set policy-options policy-statement LB_V4_ONLY term T1 then load-balance per-packet",
                "set routing-options forwarding-table export LB_V4_ONLY",
            ],
        );
        cfg_commit(
            &mut topo,
            &mut engine,
            r2,
            &[
                "set system host-name R2",
                "set routing-options router-id 2.2.2.2",
                "set interfaces lo0 unit 0 family inet6 address 2001:db8:99::2/64",
                "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:1::2/64",
                "set interfaces ge-0/0/1 unit 0 family inet6 address 2001:db8:2::2/64",
                "set protocols ospf3 area 0.0.0.0 interface ge-0/0/0.0 interface-type p2p",
                "set protocols ospf3 area 0.0.0.0 interface ge-0/0/1.0 interface-type p2p",
                "set protocols ospf3 area 0.0.0.0 interface lo0.0 passive",
            ],
        );

        let rt_v4_only = op_ok(&mut topo, &mut engine, r1, "show route table inet6.0 2001:db8:99::/64");
        let selected_v4_only = rt_v4_only
            .lines()
            .filter(|l| l.trim_start().starts_with("> to "))
            .count();
        assert_eq!(
            selected_v4_only, 1,
            "P2 ECMP v6: IPv4-only forwarding-table export policy must NOT enable IPv6 ECMP (expected 1 '>' next-hop):\n{rt_v4_only}"
        );

        // Now switch to an IPv6 prefix-list ECMP policy -> MUST enable IPv6 ECMP (both '>' next-hops)!
        cfg_commit(
            &mut topo,
            &mut engine,
            r1,
            &[
                "delete routing-options forwarding-table export LB_V4_ONLY",
                "set policy-options prefix-list PL_V6_ECMP 2001:db8:99::/64",
                "set policy-options policy-statement LB_V6 term T1 from prefix-list PL_V6_ECMP",
                "set policy-options policy-statement LB_V6 term T1 then load-balance per-packet",
                "set routing-options forwarding-table export LB_V6",
            ],
        );
        let rt_v6_ecmp = op_ok(&mut topo, &mut engine, r1, "show route table inet6.0 2001:db8:99::/64");
        let selected_v6_ecmp = rt_v6_ecmp
            .lines()
            .filter(|l| l.trim_start().starts_with("> to "))
            .count();
        assert!(
            selected_v6_ecmp == 2
                && rt_v6_ecmp.contains("via ge-0/0/0")
                && rt_v6_ecmp.contains("via ge-0/0/1"),
            "P2 ECMP v6: IPv6 prefix-list forwarding-table export policy MUST enable IPv6 ECMP (expected 2 '>' next-hops):\n{rt_v6_ecmp}"
        );
    }

    // Part C: P2 pure-link-local unnumbered `ping`/`traceroute <fe80::...> interface <if>` with ZERO global IPv6
    {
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
                "set interfaces ge-0/0/0 unit 0 family inet6",
            ],
        );
        cfg_commit(
            &mut topo,
            &mut engine,
            r2,
            &[
                "set system host-name R2",
                "set interfaces ge-0/0/0 unit 0 family inet6",
            ],
        );

        assert!(
            topo.devices[&r1].global_l3_ipv6s().is_empty()
                && topo.devices[&r2].global_l3_ipv6s().is_empty(),
            "Precondition: neither router has any global IPv6 address"
        );
        let r2_ll = topo.devices[&r2].interfaces["ge-0/0/0"]
            .mac
            .link_local_ipv6()
            .addr;

        let ll_ping = op_ok(
            &mut topo,
            &mut engine,
            r1,
            &format!("ping {r2_ll} interface ge-0/0/0.0 count 2"),
        );
        assert!(
            ll_ping.contains("Received = 2"),
            "P2 unnumbered link-local ping failed:\n{ll_ping}"
        );

        let ll_tr = op_ok(
            &mut topo,
            &mut engine,
            r1,
            &format!("traceroute {r2_ll} interface ge-0/0/0.0"),
        );
        assert!(
            ll_tr.contains(&r2_ll.to_string()),
            "P2 unnumbered link-local traceroute failed:\n{ll_tr}"
        );
    }
}
