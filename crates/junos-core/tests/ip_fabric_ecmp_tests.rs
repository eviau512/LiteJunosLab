use junos_core::protocols::recompute_control_plane;
use junos_core::{
    execute_cli_line, CliSession, DeviceId, DeviceKind, HostState, Ipv4ConfigMode, SimEngine,
    SwitchPortMode, Topology,
};

fn cfg(topo: &mut Topology, engine: &mut SimEngine, id: DeviceId, name: &str, cmds: &[&str]) {
    if let Some(d) = topo.devices.get_mut(&id) {
        d.name = name.into();
    }
    let mut sess = CliSession::default();
    assert!(!execute_cli_line(topo, engine, id, &mut sess, "configure").is_error);
    let hn = format!("set system host-name {name}");
    assert!(!execute_cli_line(topo, engine, id, &mut sess, &hn).is_error);
    for cmd in cmds {
        let res = execute_cli_line(topo, engine, id, &mut sess, cmd);
        assert!(!res.is_error, "[{name}] '{cmd}' failed: {}", res.text);
    }
    let cm = execute_cli_line(topo, engine, id, &mut sess, "commit and-quit");
    assert!(!cm.is_error, "[{name}] commit failed: {}", cm.text);
}

fn cli_op(topo: &mut Topology, engine: &mut SimEngine, id: DeviceId, cmd: &str) -> String {
    let mut sess = CliSession::default();
    let res = execute_cli_line(topo, engine, id, &mut sess, cmd);
    assert!(!res.is_error, "op '{cmd}' failed: {}", res.text);
    res.text
}

fn set_pc(topo: &mut Topology, pc: DeviceId, name: &str, cidr: &str, gw: &str) {
    if let Some(d) = topo.devices.get_mut(&pc) {
        d.name = name.into();
        if let Some(h) = &mut d.host {
            h.ipv4_mode = Ipv4ConfigMode::Static;
            h.eth0_ip = Some(cidr.parse().unwrap());
            h.gateway = Some(gw.parse().unwrap());
        }
        HostState::apply_to_device_interfaces(d);
    }
}

/// Builds a 2-Spine + 2-Leaf L3Switch IP Fabric using pure eBGP Underlay.
fn build_clos_fabric() -> (
    Topology,
    SimEngine,
    DeviceId,
    DeviceId,
    DeviceId,
    DeviceId,
    DeviceId,
    DeviceId,
) {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let sp1 = topo.add_device(DeviceKind::L3Switch, [100.0, 0.0]);
    let sp2 = topo.add_device(DeviceKind::L3Switch, [300.0, 0.0]);
    let lf1 = topo.add_device(DeviceKind::L3Switch, [100.0, 150.0]);
    let lf2 = topo.add_device(DeviceKind::L3Switch, [300.0, 150.0]);
    let pc1 = topo.add_device(DeviceKind::Pc, [100.0, 260.0]);
    let pc2 = topo.add_device(DeviceKind::Pc, [300.0, 260.0]);

    let _ = topo.connect(lf1, "ge-0/0/0", sp1, "ge-0/0/0");
    let _ = topo.connect(lf1, "ge-0/0/1", sp2, "ge-0/0/0");
    let _ = topo.connect(lf2, "ge-0/0/0", sp1, "ge-0/0/1");
    let _ = topo.connect(lf2, "ge-0/0/1", sp2, "ge-0/0/1");
    let _ = topo.connect(lf1, "ge-0/0/2", pc1, "eth0");
    let _ = topo.connect(lf2, "ge-0/0/2", pc2, "eth0");

    set_pc(&mut topo, pc1, "SRV-1", "10.10.1.10/24", "10.10.1.1");
    set_pc(&mut topo, pc2, "SRV-2", "10.20.1.10/24", "10.20.1.1");

    cfg(
        &mut topo,
        &mut engine,
        sp1,
        "SPINE-1",
        &[
            "set interfaces lo0 unit 0 family inet address 10.255.1.1/32",
            "set interfaces ge-0/0/0 unit 0 family inet address 172.16.1.0/31",
            "set interfaces ge-0/0/1 unit 0 family inet address 172.16.2.0/31",
            "set routing-options autonomous-system 65000",
            "set policy-options policy-statement EXP-UNDERLAY term lo0 from interface lo0.0",
            "set policy-options policy-statement EXP-UNDERLAY term lo0 then accept",
            "set policy-options policy-statement EXP-UNDERLAY term bgp from protocol bgp",
            "set policy-options policy-statement EXP-UNDERLAY term bgp then accept",
            "set protocols bgp group UNDERLAY type external",
            "set protocols bgp group UNDERLAY export EXP-UNDERLAY",
            "set protocols bgp group UNDERLAY multipath multiple-as",
            "set protocols bgp group UNDERLAY neighbor 172.16.1.1 peer-as 65101",
            "set protocols bgp group UNDERLAY neighbor 172.16.2.1 peer-as 65102",
        ],
    );
    cfg(
        &mut topo,
        &mut engine,
        sp2,
        "SPINE-2",
        &[
            "set interfaces lo0 unit 0 family inet address 10.255.1.2/32",
            "set interfaces ge-0/0/0 unit 0 family inet address 172.16.1.2/31",
            "set interfaces ge-0/0/1 unit 0 family inet address 172.16.2.2/31",
            "set routing-options autonomous-system 65000",
            "set policy-options policy-statement EXP-UNDERLAY term lo0 from interface lo0.0",
            "set policy-options policy-statement EXP-UNDERLAY term lo0 then accept",
            "set policy-options policy-statement EXP-UNDERLAY term bgp from protocol bgp",
            "set policy-options policy-statement EXP-UNDERLAY term bgp then accept",
            "set protocols bgp group UNDERLAY type external",
            "set protocols bgp group UNDERLAY export EXP-UNDERLAY",
            "set protocols bgp group UNDERLAY multipath multiple-as",
            "set protocols bgp group UNDERLAY neighbor 172.16.1.3 peer-as 65101",
            "set protocols bgp group UNDERLAY neighbor 172.16.2.3 peer-as 65102",
        ],
    );
    cfg(
        &mut topo,
        &mut engine,
        lf1,
        "LEAF-1",
        &[
            "set interfaces lo0 unit 0 family inet address 10.255.0.1/32",
            "set interfaces ge-0/0/0 unit 0 family inet address 172.16.1.1/31",
            "set interfaces ge-0/0/1 unit 0 family inet address 172.16.1.3/31",
            "set interfaces ge-0/0/2 unit 0 family inet address 10.10.1.1/24",
            "set routing-options autonomous-system 65101",
            "set policy-options policy-statement EXP-UNDERLAY term lo0 from interface lo0.0",
            "set policy-options policy-statement EXP-UNDERLAY term lo0 then accept",
            "set policy-options policy-statement EXP-UNDERLAY term bgp from protocol bgp",
            "set policy-options policy-statement EXP-UNDERLAY term bgp then accept",
            "set policy-options policy-statement EXP-UNDERLAY term srv from route-filter 10.10.0.0/16 orlonger",
            "set policy-options policy-statement EXP-UNDERLAY term srv then accept",
            "set protocols bgp group UNDERLAY type external",
            "set protocols bgp group UNDERLAY export EXP-UNDERLAY",
            "set protocols bgp group UNDERLAY multipath multiple-as",
            "set protocols bgp group UNDERLAY neighbor 172.16.1.0 peer-as 65000",
            "set protocols bgp group UNDERLAY neighbor 172.16.1.2 peer-as 65000",
        ],
    );
    cfg(
        &mut topo,
        &mut engine,
        lf2,
        "LEAF-2",
        &[
            "set interfaces lo0 unit 0 family inet address 10.255.0.2/32",
            "set interfaces ge-0/0/0 unit 0 family inet address 172.16.2.1/31",
            "set interfaces ge-0/0/1 unit 0 family inet address 172.16.2.3/31",
            "set interfaces ge-0/0/2 unit 0 family inet address 10.20.1.1/24",
            "set interfaces ge-0/0/3 unit 0 family inet address 10.20.2.1/24",
            "set routing-options autonomous-system 65102",
            "set policy-options policy-statement EXP-UNDERLAY term lo0 from interface lo0.0",
            "set policy-options policy-statement EXP-UNDERLAY term lo0 then accept",
            "set policy-options policy-statement EXP-UNDERLAY term bgp from protocol bgp",
            "set policy-options policy-statement EXP-UNDERLAY term bgp then accept",
            "set policy-options policy-statement EXP-UNDERLAY term srv from route-filter 10.20.0.0/16 orlonger",
            "set policy-options policy-statement EXP-UNDERLAY term srv then accept",
            "set protocols bgp group UNDERLAY type external",
            "set protocols bgp group UNDERLAY export EXP-UNDERLAY",
            "set protocols bgp group UNDERLAY multipath multiple-as",
            "set protocols bgp group UNDERLAY neighbor 172.16.2.0 peer-as 65000",
            "set protocols bgp group UNDERLAY neighbor 172.16.2.2 peer-as 65000",
        ],
    );

    recompute_control_plane(&mut topo);
    (topo, engine, sp1, sp2, lf1, lf2, pc1, pc2)
}

#[test]
fn test_phase1_ebgp_underlay_multipath_ecmp_routes() {
    let (mut topo, mut engine, _sp1, _sp2, lf1, _lf2, pc1, _pc2) = build_clos_fabric();

    let rt = cli_op(&mut topo, &mut engine, lf1, "show route 10.255.0.2");
    assert!(
        rt.contains("to 172.16.1.0 via ge-0/0/0") && rt.contains("to 172.16.1.2 via ge-0/0/1"),
        "Leaf-1 must learn ECMP paths to Leaf-2 loopback via Spine-1 and Spine-2:\n{rt}"
    );
    assert_eq!(
        engine.run_ping(&mut topo, pc1, "10.20.1.10".parse().unwrap(), 1).received,
        1
    );
}

#[test]
fn test_phase1_ebgp_ttl1_enforcement_and_loopback_overlay_multihop_evpn() {
    let (mut topo, mut engine, sp1, _sp2, lf1, lf2, _pc1, _pc2) = build_clos_fabric();

    // 1. Add Loopback Overlay peers WITHOUT `multihop` -> eBGP TTL=1 rule keeps Overlay Active
    cfg(
        &mut topo,
        &mut engine,
        sp1,
        "SPINE-1",
        &[
            "set protocols bgp group OVERLAY type external",
            "set protocols bgp group OVERLAY local-address 10.255.1.1",
            "set protocols bgp group OVERLAY family evpn signaling",
            "set protocols bgp group OVERLAY neighbor 10.255.0.1 peer-as 65101",
            "set protocols bgp group OVERLAY neighbor 10.255.0.2 peer-as 65102",
        ],
    );
    cfg(
        &mut topo,
        &mut engine,
        lf1,
        "LEAF-1",
        &[
            "set protocols bgp group OVERLAY type external",
            "set protocols bgp group OVERLAY local-address 10.255.0.1",
            "set protocols bgp group OVERLAY family evpn signaling",
            "set protocols bgp group OVERLAY neighbor 10.255.1.1 peer-as 65000",
        ],
    );
    cfg(
        &mut topo,
        &mut engine,
        lf2,
        "LEAF-2",
        &[
            "set protocols bgp group OVERLAY type external",
            "set protocols bgp group OVERLAY local-address 10.255.0.2",
            "set protocols bgp group OVERLAY family evpn signaling",
            "set protocols bgp group OVERLAY neighbor 10.255.1.1 peer-as 65000",
        ],
    );
    recompute_control_plane(&mut topo);

    let nb_no_mh = cli_op(&mut topo, &mut engine, lf1, "show bgp neighbor 10.255.1.1");
    assert!(
        nb_no_mh.contains("State: Active"),
        "eBGP loopback session without multihop must remain Active:\n{nb_no_mh}"
    );

    // 2. Enable `multihop ttl 4` + `no-nexthop-change` on Overlay group -> Phase B establishes over Underlay eBGP!
    for (id, name) in [(sp1, "SPINE-1"), (lf1, "LEAF-1"), (lf2, "LEAF-2")] {
        cfg(
            &mut topo,
            &mut engine,
            id,
            name,
            &[
                "set protocols bgp group OVERLAY multihop ttl 4",
                "set protocols bgp group OVERLAY multihop no-nexthop-change",
            ],
        );
    }
    recompute_control_plane(&mut topo);

    let nb_mh = cli_op(&mut topo, &mut engine, lf1, "show bgp neighbor 10.255.1.1");
    assert!(
        nb_mh.contains("State: Established")
            && nb_mh.contains("NLRI: evpn")
            && nb_mh.contains("Multihop TTL: 4"),
        "Loopback EVPN eBGP multihop session must Establish over Underlay eBGP:\n{nb_mh}"
    );
}

#[test]
fn test_phase1_ecmp_forwarding_table_load_balance_distributes_flows() {
    let (mut topo, mut engine, _sp1, _sp2, lf1, lf2, pc1, _pc2) = build_clos_fabric();
    let mut pcs = Vec::new();
    for idx in 0..6u8 {
        let port = format!("ge-0/0/{}", idx + 2);
        let pfx = format!("10.20.{}.1/24", idx + 1);
        let ip = format!("10.20.{}.10/24", idx + 1);
        let gw = format!("10.20.{}.1", idx + 1);
        if idx >= 2 {
            cfg(
                &mut topo,
                &mut engine,
                lf2,
                "LEAF-2",
                &[&format!("set interfaces {port} unit 0 family inet address {pfx}")],
            );
        }
        if idx >= 1 {
            let p = topo.add_device(DeviceKind::Pc, [380.0, 260.0 + (idx as f32) * 30.0]);
            let _ = topo.connect(lf2, &port, p, "eth0");
            set_pc(&mut topo, p, &format!("DST-{idx}"), &ip, &gw);
        }
        pcs.push(format!("10.20.{}.10", idx + 1));
    }
    recompute_control_plane(&mut topo);

    // Without forwarding-table load-balance export, all flows use only primary next-hop 172.16.1.0 (Spine-1)
    let mut spines_before = std::collections::BTreeSet::new();
    for dst in &pcs {
        let tr = engine.run_traceroute(&mut topo, pc1, dst.parse().unwrap(), 6);
        assert!(tr.reached, "expected reachability to {dst}: {:?}", tr.hops);
        for h in tr.hops {
            if let Some(r) = h.responder {
                if r.to_string() == "172.16.1.0" || r.to_string() == "172.16.1.2" {
                    spines_before.insert(r.to_string());
                }
            }
        }
    }
    assert_eq!(spines_before.len(), 1, "without load-balance policy only primary Spine should be used: {spines_before:?}");

    // Enable per-packet/per-flow ECMP load-balancing on LEAF-1
    cfg(
        &mut topo,
        &mut engine,
        lf1,
        "LEAF-1",
        &[
            "set policy-options policy-statement ECMP-LB then load-balance per-packet",
            "set routing-options forwarding-table export ECMP-LB",
        ],
    );
    let rt_lb = cli_op(&mut topo, &mut engine, lf1, "show route 10.20.1.0/24");
    assert!(
        rt_lb.contains("> to 172.16.1.0 via ge-0/0/0")
            && rt_lb.contains("> to 172.16.1.2 via ge-0/0/1"),
        "forwarding-table load-balance must mark both ECMP next-hops active (`>`):\n{rt_lb}"
    );

    let mut spines_after = std::collections::BTreeSet::new();
    for dst in &pcs {
        let tr = engine.run_traceroute(&mut topo, pc1, dst.parse().unwrap(), 6);
        assert!(tr.reached);
        for h in tr.hops {
            if let Some(r) = h.responder {
                if r.to_string() == "172.16.1.0" || r.to_string() == "172.16.1.2" {
                    spines_after.insert(r.to_string());
                }
            }
        }
    }
    assert_eq!(
        spines_after.len(),
        2,
        "ECMP load-balance must distribute flows across BOTH Spine-1 and Spine-2: {spines_after:?}"
    );
}

#[test]
fn test_phase1_routed_lag_not_blocked_by_stp_and_lo0_unit_non0_stays_routed() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let s1 = topo.add_device(DeviceKind::L3Switch, [0.0, 0.0]);
    let s2 = topo.add_device(DeviceKind::L3Switch, [150.0, 0.0]);

    let _ = topo.connect(s1, "ge-0/0/0", s2, "ge-0/0/0");
    let _ = topo.connect(s1, "ge-0/0/1", s2, "ge-0/0/1");

    cfg(
        &mut topo,
        &mut engine,
        s1,
        "SW-A",
        &[
            "set chassis aggregated-devices ethernet device-count 1",
            "set interfaces ge-0/0/0 ether-options 802.3ad ae0",
            "set interfaces ge-0/0/1 ether-options 802.3ad ae0",
            "set interfaces ae0 unit 0 family inet address 10.99.0.1/30",
            "set interfaces lo0 unit 1 family inet address 10.254.0.1/32",
            "set protocols rstp bridge-priority 4k",
        ],
    );
    cfg(
        &mut topo,
        &mut engine,
        s2,
        "SW-B",
        &[
            "set chassis aggregated-devices ethernet device-count 1",
            "set interfaces ge-0/0/0 ether-options 802.3ad ae0",
            "set interfaces ge-0/0/1 ether-options 802.3ad ae0",
            "set interfaces ae0 unit 0 family inet address 10.99.0.2/30",
            "set protocols rstp bridge-priority 8k",
        ],
    );
    recompute_control_plane(&mut topo);

    assert!(
        matches!(topo.devices[&s1].interfaces["lo0.1"].port_mode, SwitchPortMode::Routed),
        "lo0.1 must stay Routed, got: {:?}",
        topo.devices[&s1].interfaces["lo0.1"].port_mode
    );
    assert!(
        !topo.devices[&s1].stp_ports.contains_key("ge-0/0/0")
            && !topo.devices[&s1].stp_ports.contains_key("ge-0/0/1"),
        "Members of routed L3 LAG ae0 must not enter STP: {:?}",
        topo.devices[&s1].stp_ports
    );
    let p = engine.run_ping(&mut topo, s1, "10.99.0.2".parse().unwrap(), 2);
    assert_eq!(p.received, 2);
}
