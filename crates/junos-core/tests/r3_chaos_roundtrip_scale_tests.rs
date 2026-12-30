use std::collections::BTreeSet;
use std::net::Ipv4Addr;

use junos_core::engine::MAX_TRACE_LOG_ENTRIES;
use junos_core::host::{browser_fetch, BrowserFetchResult, Ipv4ConfigMode};
use junos_core::labs::{all_labs, build_lab, verify_lab};
use junos_core::packet::{L2Payload, L3Payload};
use junos_core::protocols::stp_lag::vstp_port_key;
use junos_core::protocols::types::{MplsAction, RoutingProtocol, StpState};
use junos_core::{
    execute_cli_line, load_from_string, recompute_control_plane, save_to_string, CliSession,
    DeviceId, DeviceKind, HostState, SimEngine, Topology,
};

fn cfg_commit(topo: &mut Topology, engine: &mut SimEngine, dev: DeviceId, cmds: &[&str]) {
    let mut sess = CliSession::default();
    let enter = execute_cli_line(topo, engine, dev, &mut sess, "configure");
    assert!(!enter.is_error, "configure failed: {}", enter.text);
    for cmd in cmds {
        let out = execute_cli_line(topo, engine, dev, &mut sess, cmd);
        assert!(!out.is_error, "cmd '{cmd}' failed: {}", out.text);
    }
    let commit = execute_cli_line(topo, engine, dev, &mut sess, "commit");
    assert!(!commit.is_error, "commit failed: {}", commit.text);
}

fn op(topo: &mut Topology, engine: &mut SimEngine, dev: DeviceId, cmd: &str) -> String {
    let mut sess = CliSession::default();
    let out = execute_cli_line(topo, engine, dev, &mut sess, cmd);
    assert!(!out.is_error, "op '{cmd}' failed: {}", out.text);
    out.text
}

fn setup_pc_v4(topo: &mut Topology, id: DeviceId, name: &str, cidr: &str, gw: Option<&str>) {
    if let Some(d) = topo.devices.get_mut(&id) {
        d.name = name.into();
        if let Some(h) = &mut d.host {
            h.eth0_ip = cidr.parse().ok();
            h.gateway = gw.and_then(|s| s.parse().ok());
        }
        HostState::apply_to_device_interfaces(d);
    }
}

fn setup_pc_v6(topo: &mut Topology, id: DeviceId, name: &str, cidr: &str, gw: Option<&str>) {
    if let Some(d) = topo.devices.get_mut(&id) {
        d.name = name.into();
        if let Some(h) = &mut d.host {
            h.eth0_ipv6 = cidr.parse().ok();
            h.ipv6_gateway = gw.and_then(|s| s.parse().ok());
        }
        HostState::apply_to_device_interfaces(d);
    }
}

// ============================================================================
// P1 Chaos / Failover Matrix
// Steady -> disconnect/admin-disable -> Verify Failover -> reconnect -> Recovery
// ============================================================================

#[test]
fn p1_chaos_ospf_dual_path_abr_failover_and_recovery() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();

    let pc_a = topo.add_device(DeviceKind::Pc, [0.0, 100.0]);
    let r1 = topo.add_device(DeviceKind::Router, [100.0, 100.0]);
    let abr1 = topo.add_device(DeviceKind::Router, [220.0, 0.0]);
    let abr2 = topo.add_device(DeviceKind::Router, [220.0, 200.0]);
    let r2 = topo.add_device(DeviceKind::Router, [340.0, 100.0]);
    let pc_b = topo.add_device(DeviceKind::Pc, [440.0, 100.0]);

    topo.connect(pc_a, "eth0", r1, "ge-0/0/2").unwrap();
    let link_primary = topo.connect(r1, "ge-0/0/0", abr1, "ge-0/0/0").unwrap();
    topo.connect(r1, "ge-0/0/1", abr2, "ge-0/0/0").unwrap();
    topo.connect(abr1, "ge-0/0/1", r2, "ge-0/0/0").unwrap();
    topo.connect(abr2, "ge-0/0/1", r2, "ge-0/0/1").unwrap();
    topo.connect(r2, "ge-0/0/2", pc_b, "eth0").unwrap();

    setup_pc_v4(&mut topo, pc_a, "PC-A", "10.1.0.10/24", Some("10.1.0.1"));
    setup_pc_v4(&mut topo, pc_b, "PC-B", "10.2.0.10/24", Some("10.2.0.1"));

    cfg_commit(
        &mut topo,
        &mut engine,
        r1,
        &[
            "set routing-options router-id 1.1.1.1",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.11.1/30",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.0.12.1/30",
            "set interfaces ge-0/0/2 unit 0 family inet address 10.1.0.1/24",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/0.0 interface-type p2p",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/0.0 metric 1",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/1.0 interface-type p2p",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/1.0 metric 20",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/2.0 passive",
        ],
    );
    cfg_commit(
        &mut topo,
        &mut engine,
        abr1,
        &[
            "set routing-options router-id 2.2.2.1",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.11.2/30",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.0.21.1/30",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/0.0 interface-type p2p",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/0.0 metric 1",
            "set protocols ospf area 0.0.0.1 interface ge-0/0/1.0 interface-type p2p",
            "set protocols ospf area 0.0.0.1 interface ge-0/0/1.0 metric 1",
        ],
    );
    cfg_commit(
        &mut topo,
        &mut engine,
        abr2,
        &[
            "set routing-options router-id 2.2.2.2",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.12.2/30",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.0.22.1/30",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/0.0 interface-type p2p",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/0.0 metric 20",
            "set protocols ospf area 0.0.0.1 interface ge-0/0/1.0 interface-type p2p",
            "set protocols ospf area 0.0.0.1 interface ge-0/0/1.0 metric 20",
        ],
    );
    cfg_commit(
        &mut topo,
        &mut engine,
        r2,
        &[
            "set routing-options router-id 3.3.3.3",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.21.2/30",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.0.22.2/30",
            "set interfaces ge-0/0/2 unit 0 family inet address 10.2.0.1/24",
            "set protocols ospf area 0.0.0.1 interface ge-0/0/0.0 interface-type p2p",
            "set protocols ospf area 0.0.0.1 interface ge-0/0/0.0 metric 1",
            "set protocols ospf area 0.0.0.1 interface ge-0/0/1.0 interface-type p2p",
            "set protocols ospf area 0.0.0.1 interface ge-0/0/1.0 metric 20",
            "set protocols ospf area 0.0.0.1 interface ge-0/0/2.0 passive",
        ],
    );

    // 1. Steady state: prefers ABR-1 (metric 1+1)
    engine.trace_log.clear();
    let p_steady = engine.run_ping(&mut topo, pc_a, "10.2.0.10".parse().unwrap(), 1);
    assert_eq!(p_steady.received, 1, "Steady OSPF ping failed: {:?}", p_steady.lines);
    assert!(
        engine.trace_log.iter().any(|r| r.device_id == abr1),
        "Steady traffic must traverse preferred ABR-1"
    );
    assert!(
        !engine.trace_log.iter().any(|r| r.device_id == abr2),
        "Steady traffic should not traverse higher-metric ABR-2"
    );

    // 2. Failover: disconnect R1 <-> ABR-1 -> traffic cuts over cleanly to ABR-2
    topo.disconnect(link_primary);
    recompute_control_plane(&mut topo);
    engine.trace_log.clear();
    let p_fail = engine.run_ping(&mut topo, pc_a, "10.2.0.10".parse().unwrap(), 1);
    assert_eq!(p_fail.received, 1, "Failover OSPF ping via ABR-2 failed: {:?}", p_fail.lines);
    assert!(
        engine.trace_log.iter().any(|r| r.device_id == abr2),
        "Failover traffic must cut over to backup ABR-2"
    );
    assert!(
        !engine.trace_log.iter().any(|r| r.device_id == abr1),
        "Disconnected ABR-1 must not receive traffic"
    );

    // 3. Recovery: reconnect R1 <-> ABR-1 -> traffic returns to primary ABR-1
    topo.connect(r1, "ge-0/0/0", abr1, "ge-0/0/0").unwrap();
    recompute_control_plane(&mut topo);
    engine.trace_log.clear();
    let p_rec = engine.run_ping(&mut topo, pc_a, "10.2.0.10".parse().unwrap(), 1);
    assert_eq!(p_rec.received, 1, "Recovered OSPF ping failed: {:?}", p_rec.lines);
    assert!(
        engine.trace_log.iter().any(|r| r.device_id == abr1),
        "Recovered traffic must return to preferred ABR-1"
    );
}

#[test]
fn p1_chaos_bgp_rr_dual_exit_primary_withdrawal_and_recovery() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();

    let pc_a = topo.add_device(DeviceKind::Pc, [0.0, 100.0]);
    let pe1 = topo.add_device(DeviceKind::Router, [100.0, 100.0]);
    let rr = topo.add_device(DeviceKind::Router, [220.0, 100.0]);
    let pe2 = topo.add_device(DeviceKind::Router, [340.0, 0.0]);
    let pe3 = topo.add_device(DeviceKind::Router, [340.0, 200.0]);
    let ext1 = topo.add_device(DeviceKind::Router, [460.0, 0.0]);
    let ext2 = topo.add_device(DeviceKind::Router, [460.0, 200.0]);

    topo.connect(pc_a, "eth0", pe1, "ge-0/0/1").unwrap();
    topo.connect(pe1, "ge-0/0/0", rr, "ge-0/0/0").unwrap();
    topo.connect(rr, "ge-0/0/1", pe2, "ge-0/0/0").unwrap();
    topo.connect(rr, "ge-0/0/2", pe3, "ge-0/0/0").unwrap();
    let link_pe2_ext1 = topo.connect(pe2, "ge-0/0/1", ext1, "ge-0/0/0").unwrap();
    topo.connect(pe3, "ge-0/0/1", ext2, "ge-0/0/0").unwrap();

    setup_pc_v4(&mut topo, pc_a, "PC-A", "10.10.1.10/24", Some("10.10.1.1"));

    // Core OSPF underlay in AS 65000 + iBGP RR
    cfg_commit(
        &mut topo,
        &mut engine,
        pe1,
        &[
            "set routing-options router-id 10.255.0.1",
            "set routing-options autonomous-system 65000",
            "set interfaces lo0 unit 0 family inet address 10.255.0.1/32",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.1.1/30",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.10.1.1/24",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/0.0 interface-type p2p",
            "set protocols ospf area 0.0.0.0 interface lo0.0 passive",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/1.0 passive",
            "set protocols bgp group IBGP type internal",
            "set protocols bgp group IBGP local-address 10.255.0.1",
            "set protocols bgp group IBGP neighbor 10.255.0.2",
        ],
    );
    cfg_commit(
        &mut topo,
        &mut engine,
        rr,
        &[
            "set routing-options router-id 10.255.0.2",
            "set routing-options autonomous-system 65000",
            "set interfaces lo0 unit 0 family inet address 10.255.0.2/32",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.1.2/30",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.0.2.1/30",
            "set interfaces ge-0/0/2 unit 0 family inet address 10.0.3.1/30",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/0.0 interface-type p2p",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/1.0 interface-type p2p",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/1.0 metric 1",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/2.0 interface-type p2p",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/2.0 metric 20",
            "set protocols ospf area 0.0.0.0 interface lo0.0 passive",
            "set protocols bgp group RR-CLIENTS type internal",
            "set protocols bgp group RR-CLIENTS local-address 10.255.0.2",
            "set protocols bgp group RR-CLIENTS cluster 10.255.0.2",
            "set protocols bgp group RR-CLIENTS neighbor 10.255.0.1",
            "set protocols bgp group RR-CLIENTS neighbor 10.255.0.3",
            "set protocols bgp group RR-CLIENTS neighbor 10.255.0.4",
        ],
    );
    // PE2: primary exit (equal LP=100 so both PE2 & PE3 prefer own eBGP per RFC 4271 and advertise to RR;
    // RR & PE1 prefer PE2 over PE3 via lower OSPF IGP metric 1 vs 20 & lower RID!)
    cfg_commit(
        &mut topo,
        &mut engine,
        pe2,
        &[
            "set routing-options router-id 10.255.0.3",
            "set routing-options autonomous-system 65000",
            "set interfaces lo0 unit 0 family inet address 10.255.0.3/32",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.2.2/30",
            "set interfaces ge-0/0/1 unit 0 family inet address 172.16.1.1/30",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/0.0 interface-type p2p",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/0.0 metric 1",
            "set protocols ospf area 0.0.0.0 interface lo0.0 passive",
            "set policy-options policy-statement IBGP-OUT term t1 from protocol bgp",
            "set policy-options policy-statement IBGP-OUT term t1 then next-hop self",
            "set policy-options policy-statement IBGP-OUT term t1 then accept",
            "set policy-options policy-statement TO-EXT term t1 from route-filter 10.10.1.0/24 exact",
            "set policy-options policy-statement TO-EXT term t1 then accept",
            "set protocols bgp group IBGP type internal",
            "set protocols bgp group IBGP local-address 10.255.0.3",
            "set protocols bgp group IBGP export IBGP-OUT",
            "set protocols bgp group IBGP neighbor 10.255.0.2",
            "set protocols bgp group EBGP type external",
            "set protocols bgp group EBGP peer-as 65101",
            "set protocols bgp group EBGP export TO-EXT",
            "set protocols bgp group EBGP neighbor 172.16.1.2",
        ],
    );
    // PE3: backup exit (higher OSPF IGP metric 20)
    cfg_commit(
        &mut topo,
        &mut engine,
        pe3,
        &[
            "set routing-options router-id 10.255.0.4",
            "set routing-options autonomous-system 65000",
            "set interfaces lo0 unit 0 family inet address 10.255.0.4/32",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.3.2/30",
            "set interfaces ge-0/0/1 unit 0 family inet address 172.16.2.1/30",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/0.0 interface-type p2p",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/0.0 metric 20",
            "set protocols ospf area 0.0.0.0 interface lo0.0 passive",
            "set policy-options policy-statement IBGP-OUT term t1 from protocol bgp",
            "set policy-options policy-statement IBGP-OUT term t1 then next-hop self",
            "set policy-options policy-statement IBGP-OUT term t1 then accept",
            "set policy-options policy-statement TO-EXT term t1 from route-filter 10.10.1.0/24 exact",
            "set policy-options policy-statement TO-EXT term t1 then accept",
            "set protocols bgp group IBGP type internal",
            "set protocols bgp group IBGP local-address 10.255.0.4",
            "set protocols bgp group IBGP export IBGP-OUT",
            "set protocols bgp group IBGP neighbor 10.255.0.2",
            "set protocols bgp group EBGP type external",
            "set protocols bgp group EBGP peer-as 65102",
            "set protocols bgp group EBGP export TO-EXT",
            "set protocols bgp group EBGP neighbor 172.16.2.2",
        ],
    );
    // EXT1 & EXT2 both advertise 198.51.100.0/24 (hosting 198.51.100.10/24 on lo0)
    cfg_commit(
        &mut topo,
        &mut engine,
        ext1,
        &[
            "set routing-options router-id 198.51.100.1",
            "set routing-options autonomous-system 65101",
            "set interfaces ge-0/0/0 unit 0 family inet address 172.16.1.2/30",
            "set interfaces lo0 unit 0 family inet address 198.51.100.10/24",
            "set policy-options policy-statement ADV term t1 from route-filter 198.51.100.0/24 exact",
            "set policy-options policy-statement ADV term t1 then accept",
            "set protocols bgp group EBGP type external",
            "set protocols bgp group EBGP peer-as 65000",
            "set protocols bgp group EBGP export ADV",
            "set protocols bgp group EBGP neighbor 172.16.1.1",
        ],
    );
    cfg_commit(
        &mut topo,
        &mut engine,
        ext2,
        &[
            "set routing-options router-id 198.51.100.2",
            "set routing-options autonomous-system 65102",
            "set interfaces ge-0/0/0 unit 0 family inet address 172.16.2.2/30",
            "set interfaces lo0 unit 0 family inet address 198.51.100.10/24",
            "set policy-options policy-statement ADV term t1 from route-filter 198.51.100.0/24 exact",
            "set policy-options policy-statement ADV term t1 then accept",
            "set protocols bgp group EBGP type external",
            "set protocols bgp group EBGP peer-as 65000",
            "set protocols bgp group EBGP export ADV",
            "set protocols bgp group EBGP neighbor 172.16.2.1",
        ],
    );

    let rr_rx_from = |topo: &Topology, peer_ip: &str| -> usize {
        let ip: Ipv4Addr = peer_ip.parse().unwrap();
        topo.devices[&rr]
            .bgp_peers
            .iter()
            .find(|p| p.peer_ip == ip)
            .map(|p| p.received_prefixes)
            .unwrap_or(0)
    };

    // 1. Steady state: RR receives prefix from BOTH PE2 and PE3; traffic takes primary PE2 -> EXT1
    assert!(rr_rx_from(&topo, "10.255.0.3") >= 1, "RR must receive prefix from primary PE2");
    assert!(rr_rx_from(&topo, "10.255.0.4") >= 1, "RR must receive prefix from backup PE3");
    engine.trace_log.clear();
    let p_steady = engine.run_ping(&mut topo, pc_a, "198.51.100.10".parse().unwrap(), 1);
    assert_eq!(p_steady.received, 1, "Steady BGP ping failed: {:?}", p_steady.lines);
    assert!(
        engine.trace_log.iter().any(|r| r.device_id == pe2)
            && !engine.trace_log.iter().any(|r| r.device_id == pe3),
        "Steady BGP traffic must prefer higher-LP primary exit PE2"
    );

    // 2. Failover: disconnect PE2 <-> EXT1 -> PE2 withdraws prefix -> RR rx_prefixes == 0 for PE2 -> traffic cuts over to PE3!
    topo.disconnect(link_pe2_ext1);
    recompute_control_plane(&mut topo);
    assert_eq!(
        rr_rx_from(&topo, "10.255.0.3"),
        0,
        "RR must record received_prefixes == 0 for PE2 after primary eBGP link-down withdrawal"
    );
    assert!(
        rr_rx_from(&topo, "10.255.0.4") >= 1,
        "RR must retain backup PE3 prefix"
    );
    engine.trace_log.clear();
    let p_fail = engine.run_ping(&mut topo, pc_a, "198.51.100.10".parse().unwrap(), 1);
    assert_eq!(p_fail.received, 1, "Failover BGP ping via PE3 failed: {:?}", p_fail.lines);
    assert!(
        engine.trace_log.iter().any(|r| r.device_id == pe3)
            && !engine.trace_log.iter().any(|r| r.device_id == pe2),
        "Failover traffic must cut over to backup exit PE3"
    );

    // 3. Recovery: reconnect PE2 <-> EXT1 -> PE2 re-advertises -> traffic cuts back to PE2 (LP 200)!
    topo.connect(pe2, "ge-0/0/1", ext1, "ge-0/0/0").unwrap();
    recompute_control_plane(&mut topo);
    assert!(
        rr_rx_from(&topo, "10.255.0.3") >= 1,
        "RR must receive re-advertised prefix from PE2 on recovery"
    );
    engine.trace_log.clear();
    let p_rec = engine.run_ping(&mut topo, pc_a, "198.51.100.10".parse().unwrap(), 1);
    assert_eq!(p_rec.received, 1, "Recovered BGP ping via PE2 failed: {:?}", p_rec.lines);
    assert!(
        engine.trace_log.iter().any(|r| r.device_id == pe2),
        "Recovered traffic must return to primary exit PE2"
    );
}

#[test]
fn p1_chaos_vstp_root_bridge_link_down_failover_and_reconvergence() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();

    let sw1 = topo.add_device(DeviceKind::L2Switch, [0.0, 0.0]);
    let sw2 = topo.add_device(DeviceKind::L2Switch, [200.0, 0.0]);
    let sw3 = topo.add_device(DeviceKind::L2Switch, [100.0, 150.0]);
    let pc10_a = topo.add_device(DeviceKind::Pc, [-100.0, 0.0]);
    let pc10_b = topo.add_device(DeviceKind::Pc, [100.0, 260.0]);
    let pc20_a = topo.add_device(DeviceKind::Pc, [300.0, 0.0]);
    let pc20_b = topo.add_device(DeviceKind::Pc, [200.0, 260.0]);

    topo.connect(sw1, "ge-0/0/0", sw2, "ge-0/0/0").unwrap();
    let link_sw1_sw3 = topo.connect(sw1, "ge-0/0/1", sw3, "ge-0/0/0").unwrap();
    topo.connect(sw2, "ge-0/0/1", sw3, "ge-0/0/1").unwrap();
    topo.connect(pc10_a, "eth0", sw1, "ge-0/0/2").unwrap();
    topo.connect(pc10_b, "eth0", sw3, "ge-0/0/2").unwrap();
    topo.connect(pc20_a, "eth0", sw2, "ge-0/0/2").unwrap();
    topo.connect(pc20_b, "eth0", sw3, "ge-0/0/3").unwrap();

    setup_pc_v4(&mut topo, pc10_a, "PC10-A", "10.10.0.10/24", None);
    setup_pc_v4(&mut topo, pc10_b, "PC10-B", "10.10.0.20/24", None);
    setup_pc_v4(&mut topo, pc20_a, "PC20-A", "10.20.0.10/24", None);
    setup_pc_v4(&mut topo, pc20_b, "PC20-B", "10.20.0.20/24", None);

    // SW1 is VLAN 10 Root (4k); SW2 is VLAN 20 Root (4k); SW3 is 32k for both
    for (sw, p10, p20, access_cmds) in [
        (
            sw1,
            "4k",
            "16k",
            vec![
                "set interfaces ge-0/0/2 unit 0 family ethernet-switching interface-mode access",
                "set interfaces ge-0/0/2 unit 0 family ethernet-switching vlan members V10",
            ],
        ),
        (
            sw2,
            "16k",
            "4k",
            vec![
                "set interfaces ge-0/0/2 unit 0 family ethernet-switching interface-mode access",
                "set interfaces ge-0/0/2 unit 0 family ethernet-switching vlan members V20",
            ],
        ),
        (
            sw3,
            "32k",
            "32k",
            vec![
                "set interfaces ge-0/0/2 unit 0 family ethernet-switching interface-mode access",
                "set interfaces ge-0/0/2 unit 0 family ethernet-switching vlan members V10",
                "set interfaces ge-0/0/3 unit 0 family ethernet-switching interface-mode access",
                "set interfaces ge-0/0/3 unit 0 family ethernet-switching vlan members V20",
            ],
        ),
    ] {
        let mut cmds: Vec<String> = vec![
            "set vlans V10 vlan-id 10".into(),
            "set vlans V20 vlan-id 20".into(),
            "set interfaces ge-0/0/0 unit 0 family ethernet-switching interface-mode trunk".into(),
            "set interfaces ge-0/0/0 unit 0 family ethernet-switching vlan members [ V10 V20 ]".into(),
            "set interfaces ge-0/0/1 unit 0 family ethernet-switching interface-mode trunk".into(),
            "set interfaces ge-0/0/1 unit 0 family ethernet-switching vlan members [ V10 V20 ]".into(),
            "set protocols rstp disable".into(),
            format!("set protocols vstp vlan 10 bridge-priority {p10}"),
            format!("set protocols vstp vlan 20 bridge-priority {p20}"),
        ];
        cmds.extend(access_cmds.into_iter().map(String::from));
        let refs: Vec<&str> = cmds.iter().map(String::as_str).collect();
        cfg_commit(&mut topo, &mut engine, sw, &refs);
    }

    // 1. Steady state: SW3 blocks ge-0/0/1 on VLAN 10 and ge-0/0/0 on VLAN 20!
    let k10_1 = vstp_port_key(10, "ge-0/0/1");
    let k20_0 = vstp_port_key(20, "ge-0/0/0");
    assert_eq!(
        topo.devices[&sw3].stp_ports.get(&k10_1).map(|s| s.state),
        Some(StpState::Blocking),
        "Steady VSTP VLAN 10 must block SW3->SW2 link"
    );
    assert_eq!(
        topo.devices[&sw3].stp_ports.get(&k20_0).map(|s| s.state),
        Some(StpState::Blocking),
        "Steady VSTP VLAN 20 must block SW3->SW1 link"
    );
    assert_eq!(
        engine.run_ping(&mut topo, pc10_a, "10.10.0.20".parse().unwrap(), 1).received,
        1
    );
    assert_eq!(
        engine.run_ping(&mut topo, pc20_a, "10.20.0.20".parse().unwrap(), 1).received,
        1
    );

    // 2. Failover: disconnect VLAN 10 direct root link SW1 <-> SW3 -> SW3 ge-0/0/1 unblocks to Forwarding!
    topo.disconnect(link_sw1_sw3);
    recompute_control_plane(&mut topo);
    assert_eq!(
        topo.devices[&sw3].stp_ports.get(&k10_1).map(|s| s.state),
        Some(StpState::Forwarding),
        "VSTP VLAN 10 must unblock SW3->SW2 link on root link failure"
    );
    assert_eq!(
        engine.run_ping(&mut topo, pc10_a, "10.10.0.20".parse().unwrap(), 1).received,
        1,
        "VLAN 10 data plane must converge over SW1-SW2-SW3"
    );
    assert_eq!(
        engine.run_ping(&mut topo, pc20_a, "10.20.0.20".parse().unwrap(), 1).received,
        1
    );

    // 3. Recovery: reconnect SW1 <-> SW3 -> loop-free blocking re-established & both VLANs forward cleanly
    topo.connect(sw1, "ge-0/0/1", sw3, "ge-0/0/0").unwrap();
    recompute_control_plane(&mut topo);
    assert_eq!(
        topo.devices[&sw3].stp_ports.get(&k10_1).map(|s| s.state),
        Some(StpState::Blocking),
        "VSTP VLAN 10 must reconverge and re-block redundant link SW3->SW2 on recovery"
    );
    assert_eq!(
        engine.run_ping(&mut topo, pc10_a, "10.10.0.20".parse().unwrap(), 1).received,
        1
    );
    assert_eq!(
        engine.run_ping(&mut topo, pc20_a, "10.20.0.20".parse().unwrap(), 1).received,
        1
    );
}

#[test]
fn p1_chaos_vrrp_master_failure_preempt_and_no_preempt_with_accept_data() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();

    let pc = topo.add_device(DeviceKind::Pc, [0.0, 100.0]);
    let sw = topo.add_device(DeviceKind::L2Switch, [100.0, 100.0]);
    let r1 = topo.add_device(DeviceKind::Router, [220.0, 0.0]);
    let r2 = topo.add_device(DeviceKind::Router, [220.0, 200.0]);
    let core = topo.add_device(DeviceKind::Router, [340.0, 100.0]);

    topo.connect(pc, "eth0", sw, "ge-0/0/0").unwrap();
    let link_sw_r1 = topo.connect(sw, "ge-0/0/1", r1, "ge-0/0/0").unwrap();
    topo.connect(sw, "ge-0/0/2", r2, "ge-0/0/0").unwrap();
    topo.connect(r1, "ge-0/0/1", core, "ge-0/0/0").unwrap();
    topo.connect(r2, "ge-0/0/1", core, "ge-0/0/1").unwrap();

    setup_pc_v4(&mut topo, pc, "PC-LAN", "10.10.0.10/24", Some("10.10.0.1"));

    // Start with `no-preempt` + `accept-data` on R1 (prio 150) and `accept-data` on R2 (prio 100)
    cfg_commit(
        &mut topo,
        &mut engine,
        r1,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.10.0.2/24 vrrp-group 10 virtual-address 10.10.0.1",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.10.0.2/24 vrrp-group 10 priority 150",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.10.0.2/24 vrrp-group 10 no-preempt",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.10.0.2/24 vrrp-group 10 accept-data",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.0.1.1/30",
            "set routing-options static route 198.18.0.0/24 next-hop 10.0.1.2",
        ],
    );
    cfg_commit(
        &mut topo,
        &mut engine,
        r2,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.10.0.3/24 vrrp-group 10 virtual-address 10.10.0.1",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.10.0.3/24 vrrp-group 10 priority 100",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.10.0.3/24 vrrp-group 10 accept-data",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.0.2.1/30",
            "set routing-options static route 198.18.0.0/24 next-hop 10.0.2.2",
        ],
    );
    cfg_commit(
        &mut topo,
        &mut engine,
        core,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.1.2/30",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.0.2.2/30",
            "set interfaces lo0 unit 0 family inet address 198.18.0.10/24",
            "set routing-options static route 10.10.0.0/24 next-hop 10.0.1.1",
            "set routing-options static route 10.10.0.0/24 qualified-next-hop 10.0.2.1 preference 20",
        ],
    );

    let is_master = |topo: &Topology, id: DeviceId| -> bool {
        topo.devices[&id]
            .vrrp_groups
            .iter()
            .any(|v| v.group_id == 10 && v.is_master)
    };

    // 1. Steady state: R1 is Master; VIP accept-data ping & transit ping succeed via R1
    assert!(is_master(&topo, r1) && !is_master(&topo, r2));
    assert_eq!(
        engine.run_ping(&mut topo, pc, "10.10.0.1".parse().unwrap(), 1).received,
        1,
        "VIP ping with accept-data must succeed on R1 Master"
    );
    engine.trace_log.clear();
    assert_eq!(
        engine.run_ping(&mut topo, pc, "198.18.0.10".parse().unwrap(), 1).received,
        1
    );
    assert!(engine.trace_log.iter().any(|r| r.device_id == r1));

    // 2. Failover: disconnect R1 LAN link -> R2 becomes Master (clear PC ARP to simulate GARP update)
    topo.disconnect(link_sw_r1);
    // Also bring R1->core link down or let return use R2 when R1 LAN is down
    let link_r1_core = topo
        .links
        .iter()
        .find(|(_, l)| {
            (l.a_dev == r1 && l.b_dev == core) || (l.a_dev == core && l.b_dev == r1)
        })
        .map(|(id, _)| *id)
        .unwrap();
    topo.disconnect(link_r1_core);
    recompute_control_plane(&mut topo);
    assert!(!is_master(&topo, r1) && is_master(&topo, r2), "R2 must take over VRRP Master");
    assert_eq!(
        engine.run_ping(&mut topo, pc, "10.10.0.1".parse().unwrap(), 1).received,
        1,
        "VIP ping with accept-data must succeed on R2 Master"
    );
    engine.trace_log.clear();
    assert_eq!(
        engine.run_ping(&mut topo, pc, "198.18.0.10".parse().unwrap(), 1).received,
        1,
        "Transit ping must succeed via R2 Master"
    );
    assert!(engine.trace_log.iter().any(|r| r.device_id == r2));

    // 3. Reconnect with `no-preempt` on R1 -> incumbent Master R2 MUST stay Master!
    let link_sw_r1_2 = topo.connect(sw, "ge-0/0/1", r1, "ge-0/0/0").unwrap();
    topo.connect(r1, "ge-0/0/1", core, "ge-0/0/0").unwrap();
    recompute_control_plane(&mut topo);
    assert!(
        !is_master(&topo, r1) && is_master(&topo, r2),
        "no-preempt on R1 must keep incumbent Master R2 after reconnect"
    );

    // 4. Enable `preempt` (delete `no-preempt`) on R1 -> R1 immediately reclaims Master!
    cfg_commit(
        &mut topo,
        &mut engine,
        r1,
        &["delete interfaces ge-0/0/0 unit 0 family inet address 10.10.0.2/24 vrrp-group 10 no-preempt"],
    );
    assert!(
        is_master(&topo, r1) && !is_master(&topo, r2),
        "Enabling preempt on R1 (prio 150 > 100) must reclaim VRRP Master"
    );

    // 5. Second failover + reconnect WITH `preempt`: R2 takes over, then R1 reclaims Master automatically!
    topo.disconnect(link_sw_r1_2);
    recompute_control_plane(&mut topo);
    assert!(!is_master(&topo, r1) && is_master(&topo, r2));
    topo.connect(sw, "ge-0/0/1", r1, "ge-0/0/0").unwrap();
    recompute_control_plane(&mut topo);
    assert!(
        is_master(&topo, r1) && !is_master(&topo, r2),
        "With preempt active, R1 must reclaim Master upon reconnect"
    );
    assert_eq!(
        engine.run_ping(&mut topo, pc, "10.10.0.1".parse().unwrap(), 1).received,
        1
    );
    assert_eq!(
        engine.run_ping(&mut topo, pc, "198.18.0.10".parse().unwrap(), 1).received,
        1
    );
}

#[test]
fn p1_chaos_lacp_minimum_links_withdrawal_and_recovery() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();

    let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    let r2 = topo.add_device(DeviceKind::Router, [200.0, 0.0]);
    topo.connect(r1, "ge-0/0/1", r2, "ge-0/0/1").unwrap();
    let link2 = topo.connect(r1, "ge-0/0/2", r2, "ge-0/0/2").unwrap();

    cfg_commit(
        &mut topo,
        &mut engine,
        r1,
        &[
            "set chassis aggregated-devices ethernet device-count 1",
            "set interfaces ge-0/0/1 gigether-options 802.3ad ae0",
            "set interfaces ge-0/0/2 gigether-options 802.3ad ae0",
            "set interfaces ae0 aggregated-ether-options lacp active",
            "set interfaces ae0 aggregated-ether-options minimum-links 2",
            "set interfaces ae0 unit 0 family inet address 10.99.0.1/30",
        ],
    );
    cfg_commit(
        &mut topo,
        &mut engine,
        r2,
        &[
            "set chassis aggregated-devices ethernet device-count 1",
            "set interfaces ge-0/0/1 gigether-options 802.3ad ae0",
            "set interfaces ge-0/0/2 gigether-options 802.3ad ae0",
            "set interfaces ae0 aggregated-ether-options lacp passive",
            "set interfaces ae0 aggregated-ether-options minimum-links 2",
            "set interfaces ae0 unit 0 family inet address 10.99.0.2/30",
        ],
    );

    // 1. Steady: 2/2 active links satisfies minimum-links 2 -> ae0 UP & ping succeeds
    assert!(topo.devices[&r1].interfaces["ae0"].is_up());
    assert!(topo.devices[&r2].interfaces["ae0"].is_up());
    assert_eq!(
        engine.run_ping(&mut topo, r1, "10.99.0.2".parse().unwrap(), 1).received,
        1
    );

    // 2. Disconnect 1 member -> 1 < minimum-links 2 -> bundle withdrawn (ae0 DOWN) & ping fails
    topo.disconnect(link2);
    recompute_control_plane(&mut topo);
    assert!(
        !topo.devices[&r1].interfaces["ae0"].is_up(),
        "R1 ae0 must go down when active links < minimum-links 2"
    );
    assert!(
        !topo.devices[&r2].interfaces["ae0"].is_up(),
        "R2 ae0 must go down when active links < minimum-links 2"
    );
    assert_eq!(
        engine.run_ping(&mut topo, r1, "10.99.0.2".parse().unwrap(), 1).received,
        0
    );

    // 3. Reconnect member -> 2 >= minimum-links 2 -> ae0 recovers & ping succeeds
    topo.connect(r1, "ge-0/0/2", r2, "ge-0/0/2").unwrap();
    recompute_control_plane(&mut topo);
    assert!(topo.devices[&r1].interfaces["ae0"].is_up());
    assert!(topo.devices[&r2].interfaces["ae0"].is_up());
    assert_eq!(
        engine.run_ping(&mut topo, r1, "10.99.0.2".parse().unwrap(), 1).received,
        1
    );
}

#[test]
fn p1_chaos_multihop_ipsec_on_traffic_wan_failover_reset_and_retrigger() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();

    let pc_a = topo.add_device(DeviceKind::Pc, [0.0, 0.0]);
    let srx_a = topo.add_device(DeviceKind::Srx, [120.0, 0.0]);
    let r_isp = topo.add_device(DeviceKind::Router, [240.0, 0.0]);
    let srx_b = topo.add_device(DeviceKind::Srx, [360.0, 0.0]);
    let pc_b = topo.add_device(DeviceKind::Pc, [480.0, 0.0]);

    topo.connect(pc_a, "eth0", srx_a, "ge-0/0/1").unwrap();
    let link_wan_a = topo.connect(srx_a, "ge-0/0/0", r_isp, "ge-0/0/0").unwrap();
    topo.connect(r_isp, "ge-0/0/1", srx_b, "ge-0/0/0").unwrap();
    topo.connect(srx_b, "ge-0/0/1", pc_b, "eth0").unwrap();

    setup_pc_v4(&mut topo, pc_a, "PC-A", "10.1.0.10/24", Some("10.1.0.1"));
    setup_pc_v4(&mut topo, pc_b, "PC-B", "10.2.0.10/24", Some("10.2.0.1"));

    cfg_commit(
        &mut topo,
        &mut engine,
        r_isp,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 203.0.113.2/30",
            "set interfaces ge-0/0/1 unit 0 family inet address 198.51.100.1/30",
        ],
    );
    cfg_commit(
        &mut topo,
        &mut engine,
        srx_a,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 203.0.113.1/30",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.1.0.1/24",
            "set interfaces st0 unit 0 family inet address 169.254.1.1/30",
            "set routing-options static route 198.51.100.0/30 next-hop 203.0.113.2",
            "set routing-options static route 10.2.0.0/24 next-hop st0.0",
            "set security ike policy ike-p mode main",
            "set security ike policy ike-p proposal-set standard",
            "set security ike policy ike-p pre-shared-key ascii-text ontraffic-psk",
            "set security ike gateway gw-b ike-policy ike-p",
            "set security ike gateway gw-b address 198.51.100.2",
            "set security ike gateway gw-b external-interface ge-0/0/0.0",
            "set security ipsec policy ipsec-p proposal-set standard",
            "set security ipsec vpn vpn-b bind-interface st0.0",
            "set security ipsec vpn vpn-b ike gateway gw-b",
            "set security ipsec vpn vpn-b ike ipsec-policy ipsec-p",
            "set security ipsec vpn vpn-b establish-tunnels on-traffic",
            "set security zones security-zone trust interfaces ge-0/0/1.0 host-inbound-traffic system-services ping",
            "set security zones security-zone untrust interfaces ge-0/0/0.0 host-inbound-traffic system-services ike",
            "set security zones security-zone vpn interfaces st0.0",
            "set security policies from-zone trust to-zone vpn policy p1 match source-address any destination-address any application any",
            "set security policies from-zone trust to-zone vpn policy p1 then permit",
            "set security policies from-zone vpn to-zone trust policy p2 match source-address any destination-address any application any",
            "set security policies from-zone vpn to-zone trust policy p2 then permit",
        ],
    );
    cfg_commit(
        &mut topo,
        &mut engine,
        srx_b,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 198.51.100.2/30",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.2.0.1/24",
            "set interfaces st0 unit 0 family inet address 169.254.1.2/30",
            "set routing-options static route 203.0.113.0/30 next-hop 198.51.100.1",
            "set routing-options static route 10.1.0.0/24 next-hop st0.0",
            "set security ike policy ike-p mode main",
            "set security ike policy ike-p proposal-set standard",
            "set security ike policy ike-p pre-shared-key ascii-text ontraffic-psk",
            "set security ike gateway gw-a ike-policy ike-p",
            "set security ike gateway gw-a address 203.0.113.1",
            "set security ike gateway gw-a external-interface ge-0/0/0.0",
            "set security ipsec policy ipsec-p proposal-set standard",
            "set security ipsec vpn vpn-a bind-interface st0.0",
            "set security ipsec vpn vpn-a ike gateway gw-a",
            "set security ipsec vpn vpn-a ike ipsec-policy ipsec-p",
            "set security ipsec vpn vpn-a establish-tunnels on-traffic",
            "set security zones security-zone trust interfaces ge-0/0/1.0 host-inbound-traffic system-services ping",
            "set security zones security-zone untrust interfaces ge-0/0/0.0 host-inbound-traffic system-services ike",
            "set security zones security-zone vpn interfaces st0.0",
            "set security policies from-zone trust to-zone vpn policy p1 match source-address any destination-address any application any",
            "set security policies from-zone trust to-zone vpn policy p1 then permit",
            "set security policies from-zone vpn to-zone trust policy p2 match source-address any destination-address any application any",
            "set security policies from-zone vpn to-zone trust policy p2 then permit",
        ],
    );

    // 1. Initial idle state: on-traffic SA stays DOWN until traffic arrives
    assert!(!topo.devices[&srx_a].security.ipsec_vpns["vpn-b"].established);
    assert!(!topo.devices[&srx_b].security.ipsec_vpns["vpn-a"].established);

    // 2. First interesting ping triggers SA UP across multi-hop R-ISP
    let p1 = engine.run_ping(&mut topo, pc_a, "10.2.0.10".parse().unwrap(), 1);
    assert_eq!(p1.received, 1, "Initial on-traffic ping must negotiate SA and succeed: {:?}", p1.lines);
    assert!(topo.devices[&srx_a].security.ipsec_vpns["vpn-b"].established);
    assert!(topo.devices[&srx_b].security.ipsec_vpns["vpn-a"].established);
    assert!(topo.devices[&srx_a].security.ipsec_vpns["vpn-b"].traffic_triggered);

    // 3. Peer WAN link-down: SA drops AND `traffic_triggered` resets to false!
    topo.disconnect(link_wan_a);
    recompute_control_plane(&mut topo);
    assert!(!topo.devices[&srx_a].security.ipsec_vpns["vpn-b"].established);
    assert!(!topo.devices[&srx_b].security.ipsec_vpns["vpn-a"].established);
    assert!(
        !topo.devices[&srx_a].security.ipsec_vpns["vpn-b"].traffic_triggered,
        "WAN link-down must reset traffic_triggered"
    );
    assert!(
        !topo.devices[&srx_b].security.ipsec_vpns["vpn-a"].traffic_triggered,
        "Peer WAN link-down must reset peer traffic_triggered"
    );
    assert_eq!(
        engine.run_ping(&mut topo, pc_a, "10.2.0.10".parse().unwrap(), 1).received,
        0
    );

    // 4. Reconnect WAN link: on-traffic SA MUST STAY DOWN until fresh traffic arrives!
    topo.connect(srx_a, "ge-0/0/0", r_isp, "ge-0/0/0").unwrap();
    recompute_control_plane(&mut topo);
    assert!(
        !topo.devices[&srx_a].security.ipsec_vpns["vpn-b"].established,
        "Reconnected on-traffic SA must remain DOWN until fresh traffic arrives"
    );
    assert!(
        !topo.devices[&srx_b].security.ipsec_vpns["vpn-a"].established,
        "Peer on-traffic SA must remain DOWN until fresh traffic arrives"
    );

    // 5. Fresh ping re-triggers SA UP and succeeds end-to-end!
    let p2 = engine.run_ping(&mut topo, pc_a, "10.2.0.10".parse().unwrap(), 1);
    assert_eq!(p2.received, 1, "Fresh ping after WAN recovery must re-trigger SA and succeed: {:?}", p2.lines);
    assert!(topo.devices[&srx_a].security.ipsec_vpns["vpn-b"].established);
    assert!(topo.devices[&srx_b].security.ipsec_vpns["vpn-a"].established);
}

// ============================================================================
// P4 All-10-Labs `.jlab` Save/Load Roundtrip + Stateful Custom Topology Roundtrip
// ============================================================================

#[test]
fn p4_all_10_labs_jlab_save_load_roundtrip_and_verify() {
    let labs = all_labs();
    assert_eq!(labs.len(), 10, "Expected all 10 curated labs");

    for lab in &labs {
        let topo = build_lab(lab.id)
            .unwrap_or_else(|| panic!("build_lab('{}') returned None", lab.id));
        let json = save_to_string(lab.id, &topo)
            .unwrap_or_else(|e| panic!("save_to_string('{}') failed: {e}", lab.id));
        assert!(
            !json.contains("\"dynamic_routes_v6\""),
            "Lab '{}' .jlab JSON must skip transient `dynamic_routes_v6`",
            lab.id
        );

        let mut loaded = load_from_string(&json)
            .unwrap_or_else(|e| panic!("load_from_string('{}') failed: {e}", lab.id))
            .topology;
        recompute_control_plane(&mut loaded);

        let mut engine = SimEngine::new();
        let report = verify_lab(lab.id, &mut loaded, &mut engine);
        assert!(
            report.all_passed(),
            "Lab '{}' failed verify_lab after .jlab roundtrip: {:?}",
            lab.id,
            report
                .checks
                .iter()
                .filter(|c| !c.passed)
                .collect::<Vec<_>>()
        );
    }
}

#[test]
fn p4_stateful_custom_topology_jlab_roundtrip_vrf_arp_dhcp_dot1x_vstp() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();

    // 1. Overlapping multi-VRF ARP + Junos DHCP server + 802.1X + VSTP triangle
    let r_vrf = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    let pc_vrf_a = topo.add_device(DeviceKind::Pc, [-100.0, -50.0]);
    let pc_vrf_b = topo.add_device(DeviceKind::Pc, [-100.0, 50.0]);
    let pc_dhcp = topo.add_device(DeviceKind::Pc, [100.0, -50.0]);
    let sw_dot1x = topo.add_device(DeviceKind::L2Switch, [100.0, 50.0]);
    let pc_dot1x = topo.add_device(DeviceKind::Pc, [200.0, 50.0]);
    let sw_v1 = topo.add_device(DeviceKind::L2Switch, [0.0, 200.0]);
    let sw_v2 = topo.add_device(DeviceKind::L2Switch, [150.0, 200.0]);
    let sw_v3 = topo.add_device(DeviceKind::L2Switch, [75.0, 300.0]);

    topo.connect(pc_vrf_a, "eth0", r_vrf, "ge-0/0/0").unwrap();
    topo.connect(pc_vrf_b, "eth0", r_vrf, "ge-0/0/1").unwrap();
    topo.connect(pc_dhcp, "eth0", r_vrf, "ge-0/0/2").unwrap();
    topo.connect(r_vrf, "ge-0/0/3", sw_dot1x, "ge-0/0/1").unwrap();
    topo.connect(pc_dot1x, "eth0", sw_dot1x, "ge-0/0/0").unwrap();
    topo.connect(sw_v1, "ge-0/0/0", sw_v2, "ge-0/0/0").unwrap();
    topo.connect(sw_v1, "ge-0/0/1", sw_v3, "ge-0/0/0").unwrap();
    topo.connect(sw_v2, "ge-0/0/1", sw_v3, "ge-0/0/1").unwrap();

    // Overlapping IP 10.50.0.10 in BOTH VRF-A and VRF-B with distinct PC MACs!
    setup_pc_v4(&mut topo, pc_vrf_a, "PC-VRF-A", "10.50.0.10/24", Some("10.50.0.1"));
    setup_pc_v4(&mut topo, pc_vrf_b, "PC-VRF-B", "10.50.0.10/24", Some("10.50.0.1"));
    if let Some(d) = topo.devices.get_mut(&pc_dhcp) {
        d.name = "PC-DHCP".into();
        if let Some(h) = &mut d.host {
            h.ipv4_mode = Ipv4ConfigMode::Dhcp;
        }
    }
    setup_pc_v4(&mut topo, pc_dot1x, "PC-DOT1X", "10.70.0.10/24", Some("10.70.0.1"));
    if let Some(d) = topo.devices.get_mut(&pc_dot1x) {
        if let Some(h) = &mut d.host {
            h.dot1x_enabled = true;
            h.dot1x_user = "alice".into();
            h.dot1x_password = "Password123".into();
        }
    }

    cfg_commit(
        &mut topo,
        &mut engine,
        r_vrf,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.50.0.1/24",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.50.0.1/24",
            "set interfaces ge-0/0/2 unit 0 family inet address 10.60.0.1/24",
            "set interfaces ge-0/0/3 unit 0 family inet address 10.70.0.1/24",
            "set routing-instances VRF-A instance-type virtual-router",
            "set routing-instances VRF-A interface ge-0/0/0.0",
            "set routing-instances VRF-B instance-type virtual-router",
            "set routing-instances VRF-B interface ge-0/0/1.0",
            "set system services dhcp-local-server group G1 interface ge-0/0/2.0",
            "set access address-assignment pool P60 family inet network 10.60.0.0/24",
            "set access address-assignment pool P60 family inet range R1 low 10.60.0.50",
            "set access address-assignment pool P60 family inet range R1 high 10.60.0.60",
            "set access address-assignment pool P60 family inet dhcp-attributes router 10.60.0.1",
        ],
    );
    cfg_commit(
        &mut topo,
        &mut engine,
        sw_dot1x,
        &["set protocols dot1x authenticator interface ge-0/0/0"],
    );
    for (sw, p10, p20) in [(sw_v1, "4k", "16k"), (sw_v2, "16k", "4k"), (sw_v3, "32k", "32k")] {
        cfg_commit(
            &mut topo,
            &mut engine,
            sw,
            &[
                "set vlans V10 vlan-id 10",
                "set vlans V20 vlan-id 20",
                "set interfaces ge-0/0/0 unit 0 family ethernet-switching interface-mode trunk",
                "set interfaces ge-0/0/0 unit 0 family ethernet-switching vlan members [ V10 V20 ]",
                "set interfaces ge-0/0/1 unit 0 family ethernet-switching interface-mode trunk",
                "set interfaces ge-0/0/1 unit 0 family ethernet-switching vlan members [ V10 V20 ]",
                "set protocols rstp disable",
                &format!("set protocols vstp vlan 10 bridge-priority {p10}"),
                &format!("set protocols vstp vlan 20 bridge-priority {p20}"),
            ],
        );
    }

    // Populate live runtime state: overlapping VRF ARP, DHCP lease, 802.1X auth
    assert_eq!(
        engine.run_ping(&mut topo, pc_vrf_a, "10.50.0.1".parse().unwrap(), 1).received,
        1
    );
    assert_eq!(
        engine.run_ping(&mut topo, pc_vrf_b, "10.50.0.1".parse().unwrap(), 1).received,
        1
    );
    let mac_a = topo.devices[&pc_vrf_a].interfaces["eth0"].mac;
    let mac_b = topo.devices[&pc_vrf_b].interfaces["eth0"].mac;
    assert_ne!(mac_a, mac_b);
    let overlap_ip: Ipv4Addr = "10.50.0.10".parse().unwrap();
    assert_eq!(
        topo.devices[&r_vrf].arp_cache_by_if.get(&("ge-0/0/0".into(), overlap_ip)),
        Some(&mac_a)
    );
    assert_eq!(
        topo.devices[&r_vrf].arp_cache_by_if.get(&("ge-0/0/1".into(), overlap_ip)),
        Some(&mac_b)
    );

    let dhcp_out = junos_core::execute_pc_command(&mut topo, &mut engine, pc_dhcp, "ipconfig /renew");
    assert!(
        dhcp_out.contains("10.60.0."),
        "PC DHCP renew must obtain lease from Junos DHCP server: {dhcp_out}"
    );
    assert!(
        !topo.devices[&r_vrf].junos_dhcp_leases.is_empty(),
        "Junos DHCP server must record active lease"
    );

    let auth_res = engine.authenticate_dot1x(&mut topo, pc_dot1x);
    assert!(auth_res.is_ok(), "802.1X auth failed: {:?}", auth_res);
    let mac_dot1x = topo.devices[&pc_dot1x].interfaces["eth0"].mac;
    assert!(
        topo.devices[&sw_dot1x]
            .dot1x_ports
            .get("ge-0/0/0")
            .is_some_and(|p| p.authenticated_macs.contains_key(&mac_dot1x)),
        "802.1X port must record authenticated MAC"
    );

    // Save & load `.jlab` roundtrip
    let json = save_to_string("custom-stateful", &topo).expect("save_to_string failed");
    assert!(!json.contains("\"dynamic_routes_v6\""));
    assert!(json.contains("\"arp_cache_by_if\""));
    assert!(json.contains("\"junos_dhcp_leases\""));
    assert!(json.contains("\"dot1x_ports\""));

    let mut loaded = load_from_string(&json)
        .expect("load_from_string failed")
        .topology;
    recompute_control_plane(&mut loaded);
    let mut engine2 = SimEngine::new();

    // Verify overlapping multi-VRF `arp_cache_by_if` survived roundtrip intact
    assert_eq!(
        loaded.devices[&r_vrf].arp_cache_by_if.get(&("ge-0/0/0".into(), overlap_ip)),
        Some(&mac_a),
        "VRF-A ARP cache entry must survive .jlab roundtrip"
    );
    assert_eq!(
        loaded.devices[&r_vrf].arp_cache_by_if.get(&("ge-0/0/1".into(), overlap_ip)),
        Some(&mac_b),
        "VRF-B ARP cache entry must survive .jlab roundtrip"
    );
    let arp_show = op(&mut loaded, &mut engine2, r_vrf, "show arp");
    assert!(
        arp_show.contains(&mac_a.to_string()) && arp_show.contains(&mac_b.to_string()),
        "show arp after roundtrip must display both overlapping VRF MACs:\n{arp_show}"
    );

    // Verify DHCP lease survived roundtrip
    assert!(
        !loaded.devices[&r_vrf].junos_dhcp_leases.is_empty(),
        "junos_dhcp_leases must survive .jlab roundtrip"
    );

    // Verify 802.1X authenticated MAC survived roundtrip and port still forwards
    assert!(
        loaded.devices[&sw_dot1x]
            .dot1x_ports
            .get("ge-0/0/0")
            .is_some_and(|p| p.authenticated_macs.contains_key(&mac_dot1x)),
        "dot1x_ports authenticated MAC must survive .jlab roundtrip"
    );
    assert_eq!(
        engine2.run_ping(&mut loaded, pc_dot1x, "10.70.0.1".parse().unwrap(), 1).received,
        1,
        "Authenticated 802.1X PC must continue forwarding after .jlab roundtrip"
    );

    // Verify VSTP per-VLAN blocking roles reconstructed accurately
    assert_eq!(
        loaded.devices[&sw_v3]
            .stp_ports
            .get(&vstp_port_key(10, "ge-0/0/1"))
            .map(|s| s.state),
        Some(StpState::Blocking)
    );
    assert_eq!(
        loaded.devices[&sw_v3]
            .stp_ports
            .get(&vstp_port_key(20, "ge-0/0/0"))
            .map(|s| s.state),
        Some(StpState::Blocking)
    );
}

// ============================================================================
// P5 Scale & Boundary Stress
// ============================================================================

#[test]
fn p5_scale_24_devices_high_device_ids_ospf_ldp_l3vpn_unique_labels() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();

    // Build a 24-device MPLS L3VPN topology:
    //   2 P core routers (P1, P2) + 6 PE routers (including explicit DeviceId(105) & DeviceId(120))
    //   + 8 CE routers (6 connected to PEs + 2 dual-homed CEs) + 8 PCs = 24 devices!
    let p1 = topo.add_device(DeviceKind::Router, [200.0, 100.0]);
    let p2 = topo.add_device(DeviceKind::Router, [400.0, 100.0]);
    topo.connect(p1, "ge-0/0/0", p2, "ge-0/0/0").unwrap();

    // Create 6 PEs, deliberately assigning DeviceId(105) and DeviceId(120) (`DeviceId >= 100`)
    let mut pes = Vec::new();
    for idx in 0..6usize {
        if idx == 2 {
            topo.next_device_id = 105;
        } else if idx == 5 {
            topo.next_device_id = 120;
        }
        let pe = topo.add_device(DeviceKind::Router, [idx as f32 * 100.0, 250.0]);
        pes.push(pe);
    }
    assert!(topo.devices.contains_key(&DeviceId(105)));
    assert!(topo.devices.contains_key(&DeviceId(120)));

    // Attach first 3 PEs to P1 (ge-0/0/1..3) and next 3 PEs to P2 (ge-0/0/1..3)
    for (idx, &pe) in pes.iter().enumerate() {
        if idx < 3 {
            let p_if = format!("ge-0/0/{}", idx + 1);
            topo.connect(p1, &p_if, pe, "ge-0/0/0").unwrap();
        } else {
            let p_if = format!("ge-0/0/{}", idx - 2);
            topo.connect(p2, &p_if, pe, "ge-0/0/0").unwrap();
        }
    }

    // Attach 1 CE + 1 PC per PE (6 CEs + 6 PCs), plus 2 extra branch CE+PC pairs behind PE0/PE5 -> 2 + 6 + 8 + 8 = 24 devices
    let mut ces = Vec::new();
    let mut pcs = Vec::new();
    for (idx, &pe) in pes.iter().enumerate() {
        let ce = topo.add_device(DeviceKind::Router, [idx as f32 * 100.0, 380.0]);
        let pc = topo.add_device(DeviceKind::Pc, [idx as f32 * 100.0, 500.0]);
        topo.connect(pe, "ge-0/0/1", ce, "ge-0/0/0").unwrap();
        topo.connect(ce, "ge-0/0/1", pc, "eth0").unwrap();
        ces.push(ce);
        pcs.push(pc);
    }
    for extra in 0..2usize {
        let parent_pe = if extra == 0 { pes[0] } else { pes[5] };
        let ce = topo.add_device(DeviceKind::Router, [700.0 + extra as f32 * 80.0, 380.0]);
        let pc = topo.add_device(DeviceKind::Pc, [700.0 + extra as f32 * 80.0, 500.0]);
        topo.connect(parent_pe, "ge-0/0/2", ce, "ge-0/0/0").unwrap();
        topo.connect(ce, "ge-0/0/1", pc, "eth0").unwrap();
        ces.push(ce);
        pcs.push(pc);
    }
    assert_eq!(topo.devices.len(), 24, "Scale topology must contain 24 devices");

    // Configure P1 & P2 (OSPF + MPLS + LDP + iBGP RR on P1 for family inet-vpn unicast)
    cfg_commit(
        &mut topo,
        &mut engine,
        p1,
        &[
            "set routing-options router-id 10.255.0.1",
            "set routing-options autonomous-system 65000",
            "set interfaces lo0 unit 0 family inet address 10.255.0.1/32",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/30",
            "set interfaces ge-0/0/0 unit 0 family mpls",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.0.1.1/30",
            "set interfaces ge-0/0/1 unit 0 family mpls",
            "set interfaces ge-0/0/2 unit 0 family inet address 10.0.2.1/30",
            "set interfaces ge-0/0/2 unit 0 family mpls",
            "set interfaces ge-0/0/3 unit 0 family inet address 10.0.3.1/30",
            "set interfaces ge-0/0/3 unit 0 family mpls",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/0.0 interface-type p2p",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/1.0 interface-type p2p",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/2.0 interface-type p2p",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/3.0 interface-type p2p",
            "set protocols ospf area 0.0.0.0 interface lo0.0 passive",
            "set protocols mpls interface all",
            "set protocols ldp interface all",
            "set protocols bgp group VPN-RR type internal",
            "set protocols bgp group VPN-RR local-address 10.255.0.1",
            "set protocols bgp group VPN-RR cluster 10.255.0.1",
            "set protocols bgp group VPN-RR family inet-vpn unicast",
            "set protocols bgp group VPN-RR neighbor 10.255.1.1",
            "set protocols bgp group VPN-RR neighbor 10.255.1.2",
            "set protocols bgp group VPN-RR neighbor 10.255.1.3",
            "set protocols bgp group VPN-RR neighbor 10.255.1.4",
            "set protocols bgp group VPN-RR neighbor 10.255.1.5",
            "set protocols bgp group VPN-RR neighbor 10.255.1.6",
        ],
    );
    cfg_commit(
        &mut topo,
        &mut engine,
        p2,
        &[
            "set routing-options router-id 10.255.0.2",
            "set interfaces lo0 unit 0 family inet address 10.255.0.2/32",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.2/30",
            "set interfaces ge-0/0/0 unit 0 family mpls",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.0.4.1/30",
            "set interfaces ge-0/0/1 unit 0 family mpls",
            "set interfaces ge-0/0/2 unit 0 family inet address 10.0.5.1/30",
            "set interfaces ge-0/0/2 unit 0 family mpls",
            "set interfaces ge-0/0/3 unit 0 family inet address 10.0.6.1/30",
            "set interfaces ge-0/0/3 unit 0 family mpls",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/0.0 interface-type p2p",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/1.0 interface-type p2p",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/2.0 interface-type p2p",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/3.0 interface-type p2p",
            "set protocols ospf area 0.0.0.0 interface lo0.0 passive",
            "set protocols mpls interface all",
            "set protocols ldp interface all",
        ],
    );

    // Configure all 6 PEs (OSPF + MPLS + LDP + MP-BGP inet-vpn + VRF CUST-SCALE + PE-CE OSPF)
    for (idx, &pe) in pes.iter().enumerate() {
        let n = idx + 1;
        let lo = format!("10.255.1.{n}");
        let core_ip = format!("10.0.{n}.2/30");
        let ce_pe_ip = format!("172.20.{n}.1/30");
        let mut cmds = vec![
            format!("set routing-options router-id {lo}"),
            "set routing-options autonomous-system 65000".into(),
            format!("set interfaces lo0 unit 0 family inet address {lo}/32"),
            format!("set interfaces ge-0/0/0 unit 0 family inet address {core_ip}"),
            "set interfaces ge-0/0/0 unit 0 family mpls".into(),
            format!("set interfaces ge-0/0/1 unit 0 family inet address {ce_pe_ip}"),
            "set protocols ospf area 0.0.0.0 interface ge-0/0/0.0 interface-type p2p".into(),
            "set protocols ospf area 0.0.0.0 interface lo0.0 passive".into(),
            "set protocols mpls interface ge-0/0/0.0".into(),
            "set protocols ldp interface ge-0/0/0.0".into(),
            "set protocols bgp group VPN-RR type internal".into(),
            format!("set protocols bgp group VPN-RR local-address {lo}"),
            "set protocols bgp group VPN-RR family inet-vpn unicast".into(),
            "set protocols bgp group VPN-RR neighbor 10.255.0.1".into(),
            "set policy-options policy-statement BGP-TO-OSPF term t1 from protocol bgp".into(),
            "set policy-options policy-statement BGP-TO-OSPF term t1 then accept".into(),
            "set routing-instances CUST-SCALE instance-type vrf".into(),
            "set routing-instances CUST-SCALE interface ge-0/0/1.0".into(),
            format!("set routing-instances CUST-SCALE route-distinguisher 65000:{n}"),
            "set routing-instances CUST-SCALE vrf-target target:65000:99".into(),
            "set routing-instances CUST-SCALE protocols ospf export BGP-TO-OSPF".into(),
            "set routing-instances CUST-SCALE protocols ospf area 0.0.0.0 interface ge-0/0/1.0 interface-type p2p".into(),
        ];
        if idx == 0 || idx == 5 {
            let ex_n = if idx == 0 { 7 } else { 8 };
            cmds.push(format!("set interfaces ge-0/0/2 unit 0 family inet address 172.20.{ex_n}.1/30"));
            cmds.push("set routing-instances CUST-SCALE interface ge-0/0/2.0".into());
            cmds.push("set routing-instances CUST-SCALE protocols ospf area 0.0.0.0 interface ge-0/0/2.0 interface-type p2p".into());
        }
        let refs: Vec<&str> = cmds.iter().map(String::as_str).collect();
        cfg_commit(&mut topo, &mut engine, pe, &refs);
    }

    // Configure all 8 CEs + 8 PCs
    for idx in 0..8usize {
        let n = idx + 1;
        let ce = ces[idx];
        let pc = pcs[idx];
        setup_pc_v4(
            &mut topo,
            pc,
            &format!("PC-{n}"),
            &format!("192.168.{n}.10/24"),
            Some(&format!("192.168.{n}.1")),
        );
        cfg_commit(
            &mut topo,
            &mut engine,
            ce,
            &[
                &format!("set routing-options router-id 192.168.{n}.1"),
                &format!("set interfaces ge-0/0/0 unit 0 family inet address 172.20.{n}.2/30"),
                &format!("set interfaces ge-0/0/1 unit 0 family inet address 192.168.{n}.1/24"),
                "set protocols ospf area 0.0.0.0 interface ge-0/0/0.0 interface-type p2p",
                "set protocols ospf area 0.0.0.0 interface ge-0/0/1.0 passive",
            ],
        );
    }

    // Verify collision-free MPLS labels across all 8 LDP/L3VPN routers (P1, P2, and all 6 PEs including
    // explicit DeviceId(105) and DeviceId(120)!):
    // - On P1 & P2, every one of the 7 remote LSRs (including DeviceId(105) & DeviceId(120)) has a
    //   distinct transport LFIB in-label (zero DeviceId >= 100 arithmetic collision!).
    // - On every PE, transport labels and PopVrf service labels are mutually disjoint and valid (>= 16).
    for &p_core in &[p1, p2] {
        let pdev = &topo.devices[&p_core];
        let transport_fecs: BTreeSet<_> = pdev
            .mpls_lfib
            .values()
            .filter(|e| matches!(e.action, MplsAction::Swap { .. } | MplsAction::Pop { .. }))
            .map(|e| e.prefix)
            .collect();
        let transport_labels: BTreeSet<u32> = pdev
            .mpls_lfib
            .values()
            .filter(|e| matches!(e.action, MplsAction::Swap { .. } | MplsAction::Pop { .. }))
            .map(|e| e.in_label)
            .collect();
        assert_eq!(
            transport_fecs.len(),
            7,
            "Core LSR {:?} must bind distinct transport LFIB entries for all 7 remote LSRs (got {:?})",
            p_core,
            transport_fecs
        );
        assert_eq!(
            transport_labels.len(),
            transport_fecs.len(),
            "Core LSR {:?} transport in-labels must have zero collisions across DeviceId >= 100",
            p_core
        );
    }

    for &pe in &pes {
        let dev = &topo.devices[&pe];
        assert!(
            !dev.mpls_lfib.is_empty(),
            "PE {:?} must have non-empty MPLS LFIB",
            pe
        );
        let transport_labels: BTreeSet<u32> = dev
            .mpls_lfib
            .values()
            .filter(|e| matches!(e.action, MplsAction::Swap { .. } | MplsAction::Pop { .. }))
            .map(|e| e.in_label)
            .collect();
        let pop_vrf_entries: Vec<_> = dev
            .mpls_lfib
            .values()
            .filter(|e| matches!(e.action, MplsAction::PopVrf { .. }))
            .collect();
        assert!(
            !pop_vrf_entries.is_empty(),
            "PE {:?} must allocate PopVrf service label(s)",
            pe
        );
        let pop_vrf_labels: BTreeSet<u32> = pop_vrf_entries.iter().map(|e| e.in_label).collect();
        assert_eq!(
            pop_vrf_labels.len(),
            pop_vrf_entries.len(),
            "PE {:?} PopVrf service labels must be unique per VRF prefix",
            pe
        );
        assert!(
            transport_labels.is_disjoint(&pop_vrf_labels),
            "PE {:?} transport labels and PopVrf service labels must never collide",
            pe
        );
        for &lbl in transport_labels.iter().chain(pop_vrf_labels.iter()) {
            assert!(
                lbl >= 16,
                "PE {:?} MPLS label {lbl} must not collide with reserved labels < 16",
                pe
            );
        }
        // Verify each PE learned L3VPN routes from all other sites (with 2-label push stacks for remote PEs)
        let l3vpn_routes: Vec<_> = dev
            .dynamic_routes
            .iter()
            .filter(|r| r.protocol == RoutingProtocol::L3Vpn && r.vrf.as_deref() == Some("CUST-SCALE"))
            .collect();
        assert!(
            l3vpn_routes.len() >= 5,
            "PE {:?} expected >=5 L3VPN routes, got {}",
            pe,
            l3vpn_routes.len()
        );
        assert!(
            l3vpn_routes.iter().all(|r| !r.mpls_push_labels.is_empty()),
            "All L3VPN routes on PE {:?} must carry MPLS label stack",
            pe
        );
    }

    // Verify E2E L3VPN ping across DeviceId(105) (PE index 2 -> PC-3 192.168.3.10)
    // and DeviceId(120) (PE index 5 -> PC-6 192.168.6.10 & PC-8 192.168.8.10)!
    let p_105_to_120 = engine.run_ping(&mut topo, pcs[2], "192.168.6.10".parse().unwrap(), 1);
    assert_eq!(
        p_105_to_120.received, 1,
        "L3VPN E2E ping between DeviceId(105) site and DeviceId(120) site failed: {:?}",
        p_105_to_120.lines
    );
    let p_120_to_pe0 = engine.run_ping(&mut topo, pcs[7], "192.168.1.10".parse().unwrap(), 1);
    assert_eq!(
        p_120_to_pe0.received, 1,
        "L3VPN E2E ping from extra branch behind DeviceId(120) to PE0 failed: {:?}",
        p_120_to_pe0.lines
    );
}

#[test]
fn p5_stress_over_2050_mixed_v4_and_push_v6_trace_eviction_and_monotonic_ids() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();

    let pc = topo.add_device(DeviceKind::Pc, [0.0, 0.0]);
    let r1 = topo.add_device(DeviceKind::Router, [150.0, 0.0]);
    let srv = topo.add_device(DeviceKind::Pc, [300.0, 0.0]);

    topo.connect(pc, "eth0", r1, "ge-0/0/0").unwrap();
    topo.connect(r1, "ge-0/0/1", srv, "eth0").unwrap();

    setup_pc_v4(&mut topo, pc, "PC-CLIENT", "10.1.0.10/24", Some("10.1.0.1"));
    setup_pc_v4(&mut topo, srv, "PC-SRV", "10.2.0.10/24", Some("10.2.0.1"));
    setup_pc_v6(&mut topo, pc, "PC-CLIENT", "2001:db8:1::10/64", Some("2001:db8:1::1"));
    setup_pc_v6(&mut topo, srv, "PC-SRV", "2001:db8:2::10/64", Some("2001:db8:2::1"));
    if let Some(d) = topo.devices.get_mut(&srv) {
        if let Some(h) = &mut d.host {
            h.services.http_enabled = true;
            h.services.http_title = "Scale OK".into();
        }
    }

    cfg_commit(
        &mut topo,
        &mut engine,
        r1,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.1.0.1/24",
            "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:1::1/64",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.2.0.1/24",
            "set interfaces ge-0/0/1 unit 0 family inet6 address 2001:db8:2::1/64",
        ],
    );

    engine.clear_traces();

    // Alternate IPv4 pings (SimEngine core) and IPv6 HTTP browser_fetch (`push_v6_trace`)
    // until >2,050 traced events have been recorded!
    let mut rounds = 0usize;
    while engine.trace_log.last().map(|r| r.id).unwrap_or(0) <= 2060 {
        let p = engine.run_ping(&mut topo, pc, "10.2.0.10".parse().unwrap(), 1);
        assert_eq!(p.received, 1);
        let http = browser_fetch(&mut topo, &mut engine, pc, "http://[2001:db8:2::10]/");
        assert!(
            matches!(http, BrowserFetchResult::WebPage { .. }),
            "IPv6 HTTP probe failed at round {rounds}: {http:?}"
        );
        rounds += 1;
        assert!(rounds < 500, "Stress loop failed to reach >2060 trace IDs");
    }

    // 1. Cap strictly enforced at MAX_TRACE_LOG_ENTRIES (2000)
    assert_eq!(
        engine.trace_log.len(),
        MAX_TRACE_LOG_ENTRIES,
        "trace_log must cap cleanly at MAX_TRACE_LOG_ENTRIES ({MAX_TRACE_LOG_ENTRIES})"
    );
    let last_id = engine.trace_log.last().unwrap().id;
    assert!(
        last_id > 2050,
        "Must have generated >2050 total trace events (last_id={last_id})"
    );

    // 2. Strictly monotonic, collision-free trace IDs across mixed IPv4 + push_v6_trace!
    let mut unique_ids = BTreeSet::new();
    for w in engine.trace_log.windows(2) {
        assert!(
            w[0].id < w[1].id,
            "trace_id must be strictly monotonically increasing: {} !< {}",
            w[0].id,
            w[1].id
        );
        unique_ids.insert(w[0].id);
    }
    unique_ids.insert(last_id);
    assert_eq!(unique_ids.len(), engine.trace_log.len());

    // 3. Both IPv4 ICMP and IPv6 HTTP traces present in retained window
    let has_v4 = engine
        .trace_log
        .iter()
        .any(|r| matches!(r.inbound_frame.payload, L2Payload::Ipv4(_)));
    let has_v6_http = engine.trace_log.iter().any(|r| {
        matches!(
            &r.inbound_frame.payload,
            L2Payload::Ipv6(p) if matches!(p.payload, L3Payload::HttpProbe { .. })
        )
    });
    assert!(has_v4 && has_v6_http, "Retained trace window must contain both IPv4 and IPv6 HTTP traces");
}
