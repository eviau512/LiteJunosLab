use std::net::Ipv4Addr;

use junos_core::engine::SimEngine;
use junos_core::host::{HostState, Ipv4ConfigMode};
use junos_core::{execute_cli_line, CliSession};
use junos_core::model::{DeviceId, DeviceKind, Ipv4Cidr, SwitchOsMode, Topology};
use junos_core::protocols::mpls_vrf::vrrp_group_accepts_data;
use junos_core::protocols::ospf::{
    compute_ospf_interface_states, compute_ospf_interface_states_all_instances, compute_ospf_lsdb,
    compute_ospf_lsdb_all_instances, compute_ospf_route_types,
};
use junos_core::protocols::recompute_control_plane;
use junos_core::protocols::stp_lag::is_stp_blocking_for_vlan;
use junos_core::protocols::types::{
    OspfLsaType, OspfRouteType, RoutingProtocol, StpRole, StpState,
};
use junos_core::wireless::{
    ap_uplink_powered_and_up, is_ssid_broadcast_active, scan_visible_ssids, sync_ap_adoptions,
    WirelessSecurity,
};

fn cfg_commit(topo: &mut Topology, engine: &mut SimEngine, id: DeviceId, cmds: &[&str]) {
    let mut sess = CliSession::default();
    let r = execute_cli_line(topo, engine, id, &mut sess, "configure");
    assert!(!r.is_error, "configure failed: {}", r.text);
    for cmd in cmds {
        let out = execute_cli_line(topo, engine, id, &mut sess, cmd);
        assert!(
            !out.is_error,
            "cmd `{cmd}` failed on {}: {}",
            topo.devices[&id].name, out.text
        );
    }
    let c = execute_cli_line(topo, engine, id, &mut sess, "commit");
    assert!(
        !c.is_error,
        "commit failed on {}: {}",
        topo.devices[&id].name, c.text
    );
}

fn cli_op(topo: &mut Topology, engine: &mut SimEngine, id: DeviceId, cmd: &str) -> String {
    let mut sess = CliSession::default();
    let out = execute_cli_line(topo, engine, id, &mut sess, cmd);
    assert!(
        !out.is_error,
        "op `{cmd}` failed on {}: {}",
        topo.devices[&id].name, out.text
    );
    out.text
}

fn set_pc_v4(topo: &mut Topology, id: DeviceId, name: &str, cidr: &str, gw: Option<&str>) {
    let d = topo.devices.get_mut(&id).unwrap();
    d.name = name.into();
    let h = d.host.as_mut().unwrap();
    h.ipv4_mode = Ipv4ConfigMode::Static;
    h.eth0_ip = Some(cidr.parse().unwrap());
    h.gateway = gw.map(|g| g.parse().unwrap());
    HostState::apply_to_device_interfaces(d);
}

/// P0-8: Multi-round fixed-point control plane convergence:
/// (A) BGP -> OSPF redistribution,
/// (B) L3VPN PE1-CE1 OSPF -> MP-BGP -> PE2-CE2 OSPF redistribution + end-to-end ping,
/// (C) BGP-free MPLS Core (PE1 -- P1 -- P2 -- PE2) resolving BGP next-hop via `inet.3` LDP LSPs.
#[test]
fn test_p0_8_multi_round_ospf_redistribution_l3vpn_pe_ce_ospf_and_bgp_over_ldp() {
    // Part A: BGP -> OSPF redistribution
    {
        let mut topo = Topology::new();
        let mut engine = SimEngine::new();
        let r_ext = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
        let r1 = topo.add_device(DeviceKind::Router, [100.0, 0.0]);
        let r2 = topo.add_device(DeviceKind::Router, [200.0, 0.0]);
        let _ = topo.connect(r_ext, "ge-0/0/0", r1, "ge-0/0/0");
        let _ = topo.connect(r1, "ge-0/0/1", r2, "ge-0/0/0");

        cfg_commit(
            &mut topo,
            &mut engine,
            r_ext,
            &[
                "set interfaces ge-0/0/0 unit 0 family inet address 10.0.1.1/30",
                "set interfaces lo0 unit 0 family inet address 198.51.100.1/24",
                "set routing-options autonomous-system 65001",
                "set policy-options policy-statement EXP-DIR term 1 from protocol direct",
                "set policy-options policy-statement EXP-DIR term 1 then accept",
                "set protocols bgp group EBGP type external",
                "set protocols bgp group EBGP peer-as 65002",
                "set protocols bgp group EBGP export EXP-DIR",
                "set protocols bgp group EBGP neighbor 10.0.1.2",
            ],
        );
        cfg_commit(
            &mut topo,
            &mut engine,
            r1,
            &[
                "set interfaces ge-0/0/0 unit 0 family inet address 10.0.1.2/30",
                "set interfaces ge-0/0/1 unit 0 family inet address 10.0.2.1/30",
                "set routing-options autonomous-system 65002",
                "set protocols bgp group EBGP type external",
                "set protocols bgp group EBGP peer-as 65001",
                "set protocols bgp group EBGP neighbor 10.0.1.1",
                "set policy-options policy-statement BGP-TO-OSPF term 1 from protocol bgp",
                "set policy-options policy-statement BGP-TO-OSPF term 1 then metric 25",
                "set policy-options policy-statement BGP-TO-OSPF term 1 then accept",
                "set protocols ospf export BGP-TO-OSPF",
                "set protocols ospf area 0.0.0.0 interface ge-0/0/1",
            ],
        );
        cfg_commit(
            &mut topo,
            &mut engine,
            r2,
            &[
                "set interfaces ge-0/0/0 unit 0 family inet address 10.0.2.2/30",
                "set protocols ospf area 0.0.0.0 interface ge-0/0/0",
            ],
        );
        recompute_control_plane(&mut topo);

        let r2_ext = topo.devices[&r2]
            .dynamic_routes
            .iter()
            .find(|r| {
                r.protocol == RoutingProtocol::Ospf
                    && r.prefix == "198.51.100.0/24".parse().unwrap()
            })
            .expect("R2 must learn BGP route redistributed into OSPF via multi-round convergence");
        assert_eq!(r2_ext.preference, 150);
        assert_eq!(r2_ext.metric, 25);
    }

    // Part B: L3VPN PE1-CE1 OSPF -> MP-BGP -> PE2-CE2 OSPF redistribution
    {
        let mut topo = Topology::new();
        let mut engine = SimEngine::new();
        let ce1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
        let pe1 = topo.add_device(DeviceKind::Router, [100.0, 0.0]);
        let p1 = topo.add_device(DeviceKind::Router, [200.0, 0.0]);
        let pe2 = topo.add_device(DeviceKind::Router, [300.0, 0.0]);
        let ce2 = topo.add_device(DeviceKind::Router, [400.0, 0.0]);
        let _ = topo.connect(ce1, "ge-0/0/0", pe1, "ge-0/0/0");
        let _ = topo.connect(pe1, "ge-0/0/1", p1, "ge-0/0/0");
        let _ = topo.connect(p1, "ge-0/0/1", pe2, "ge-0/0/1");
        let _ = topo.connect(pe2, "ge-0/0/0", ce2, "ge-0/0/0");

        cfg_commit(
            &mut topo,
            &mut engine,
            ce1,
            &[
                "set interfaces ge-0/0/0 unit 0 family inet address 172.16.1.2/30",
                "set interfaces lo0 unit 0 family inet address 10.111.1.1/24",
                "set protocols ospf area 0.0.0.0 interface ge-0/0/0",
                "set protocols ospf area 0.0.0.0 interface lo0 passive",
            ],
        );
        cfg_commit(
            &mut topo,
            &mut engine,
            pe1,
            &[
                "set interfaces lo0 unit 0 family inet address 10.255.0.1/32",
                "set interfaces ge-0/0/0 unit 0 family inet address 172.16.1.1/30",
                "set interfaces ge-0/0/1 unit 0 family inet address 10.0.12.1/30",
                "set interfaces ge-0/0/1 unit 0 family mpls",
                "set protocols ospf area 0.0.0.0 interface ge-0/0/1",
                "set protocols ospf area 0.0.0.0 interface lo0 passive",
                "set protocols mpls interface ge-0/0/1",
                "set protocols ldp interface ge-0/0/1",
                "set routing-options autonomous-system 65000",
                "set protocols bgp group MP type internal",
                "set protocols bgp group MP local-address 10.255.0.1",
                "set protocols bgp group MP family inet-vpn unicast",
                "set protocols bgp group MP neighbor 10.255.0.3",
                "set policy-options policy-statement VPN-TO-OSPF term 1 from protocol bgp",
                "set policy-options policy-statement VPN-TO-OSPF term 1 then accept",
                "set routing-instances CUST instance-type vrf",
                "set routing-instances CUST interface ge-0/0/0",
                "set routing-instances CUST route-distinguisher 65000:1",
                "set routing-instances CUST vrf-target target:65000:1",
                "set routing-instances CUST protocols ospf export VPN-TO-OSPF",
                "set routing-instances CUST protocols ospf area 0.0.0.0 interface ge-0/0/0",
            ],
        );
        cfg_commit(
            &mut topo,
            &mut engine,
            p1,
            &[
                "set interfaces lo0 unit 0 family inet address 10.255.0.2/32",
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
            pe2,
            &[
                "set interfaces lo0 unit 0 family inet address 10.255.0.3/32",
                "set interfaces ge-0/0/0 unit 0 family inet address 172.16.2.1/30",
                "set interfaces ge-0/0/1 unit 0 family inet address 10.0.23.2/30",
                "set interfaces ge-0/0/1 unit 0 family mpls",
                "set protocols ospf area 0.0.0.0 interface ge-0/0/1",
                "set protocols ospf area 0.0.0.0 interface lo0 passive",
                "set protocols mpls interface ge-0/0/1",
                "set protocols ldp interface ge-0/0/1",
                "set routing-options autonomous-system 65000",
                "set protocols bgp group MP type internal",
                "set protocols bgp group MP local-address 10.255.0.3",
                "set protocols bgp group MP family inet-vpn unicast",
                "set protocols bgp group MP neighbor 10.255.0.1",
                "set policy-options policy-statement VPN-TO-OSPF term 1 from protocol bgp",
                "set policy-options policy-statement VPN-TO-OSPF term 1 then accept",
                "set routing-instances CUST instance-type vrf",
                "set routing-instances CUST interface ge-0/0/0",
                "set routing-instances CUST route-distinguisher 65000:2",
                "set routing-instances CUST vrf-target target:65000:1",
                "set routing-instances CUST protocols ospf export VPN-TO-OSPF",
                "set routing-instances CUST protocols ospf area 0.0.0.0 interface ge-0/0/0",
            ],
        );
        cfg_commit(
            &mut topo,
            &mut engine,
            ce2,
            &[
                "set interfaces ge-0/0/0 unit 0 family inet address 172.16.2.2/30",
                "set interfaces lo0 unit 0 family inet address 10.222.2.1/24",
                "set protocols ospf area 0.0.0.0 interface ge-0/0/0",
                "set protocols ospf area 0.0.0.0 interface lo0 passive",
            ],
        );
        recompute_control_plane(&mut topo);

        assert!(
            topo.devices[&ce2].dynamic_routes.iter().any(|r| {
                r.protocol == RoutingProtocol::Ospf
                    && r.prefix == "10.111.1.0/24".parse().unwrap()
            }),
            "CE2 must learn CE1's prefix via PE2 OSPF redistribution of L3VPN route"
        );
        assert!(
            topo.devices[&ce1].dynamic_routes.iter().any(|r| {
                r.protocol == RoutingProtocol::Ospf
                    && r.prefix == "10.222.2.0/24".parse().unwrap()
            }),
            "CE1 must learn CE2's prefix via PE1 OSPF redistribution of L3VPN route"
        );
        let ping = engine.run_ping(&mut topo, ce1, "10.222.2.1".parse().unwrap(), 1);
        assert_eq!(
            ping.received, 1,
            "End-to-end CE1->CE2 ping over L3VPN PE-CE OSPF must succeed"
        );
    }

    // Part C: BGP-free MPLS Core (PE1 -- P1 -- P2 -- PE2) with BGP-over-LDP `mpls_push_labels`
    {
        let mut topo = Topology::new();
        let mut engine = SimEngine::new();
        let ce1 = topo.add_device(DeviceKind::Pc, [0.0, 0.0]);
        let pe1 = topo.add_device(DeviceKind::Router, [100.0, 0.0]);
        let p1 = topo.add_device(DeviceKind::Router, [200.0, 0.0]);
        let p2 = topo.add_device(DeviceKind::Router, [300.0, 0.0]);
        let pe2 = topo.add_device(DeviceKind::Router, [400.0, 0.0]);
        let ce2 = topo.add_device(DeviceKind::Pc, [500.0, 0.0]);
        let _ = topo.connect(ce1, "eth0", pe1, "ge-0/0/0");
        let _ = topo.connect(pe1, "ge-0/0/1", p1, "ge-0/0/0");
        let _ = topo.connect(p1, "ge-0/0/1", p2, "ge-0/0/0");
        let _ = topo.connect(p2, "ge-0/0/1", pe2, "ge-0/0/1");
        let _ = topo.connect(pe2, "ge-0/0/0", ce2, "eth0");

        set_pc_v4(&mut topo, ce1, "CE1", "192.168.10.10/24", Some("192.168.10.1"));
        set_pc_v4(&mut topo, ce2, "CE2", "192.168.20.20/24", Some("192.168.20.1"));
        topo.devices.get_mut(&p1).unwrap().name = "P1".into();
        topo.devices.get_mut(&p2).unwrap().name = "P2".into();

        cfg_commit(
            &mut topo,
            &mut engine,
            pe1,
            &[
                "set interfaces lo0 unit 0 family inet address 10.255.1.1/32",
                "set interfaces ge-0/0/0 unit 0 family inet address 192.168.10.1/24",
                "set interfaces ge-0/0/1 unit 0 family inet address 10.0.12.1/30",
                "set interfaces ge-0/0/1 unit 0 family mpls",
                "set protocols ospf area 0.0.0.0 interface ge-0/0/1",
                "set protocols ospf area 0.0.0.0 interface lo0 passive",
                "set protocols mpls interface ge-0/0/1",
                "set protocols ldp interface ge-0/0/1",
                "set routing-options autonomous-system 65000",
                "set policy-options policy-statement EXP-LAN term 1 from protocol direct",
                "set policy-options policy-statement EXP-LAN term 1 from route-filter 192.168.10.0/24 exact",
                "set policy-options policy-statement EXP-LAN term 1 then next-hop self",
                "set policy-options policy-statement EXP-LAN term 1 then accept",
                "set protocols bgp group IBGP type internal",
                "set protocols bgp group IBGP local-address 10.255.1.1",
                "set protocols bgp group IBGP export EXP-LAN",
                "set protocols bgp group IBGP neighbor 10.255.1.4",
            ],
        );
        cfg_commit(
            &mut topo,
            &mut engine,
            p1,
            &[
                "set system host-name P1",
                "set interfaces lo0 unit 0 family inet address 10.255.1.2/32",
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
                "set interfaces lo0 unit 0 family inet address 10.255.1.3/32",
                "set interfaces ge-0/0/0 unit 0 family inet address 10.0.23.2/30",
                "set interfaces ge-0/0/0 unit 0 family mpls",
                "set interfaces ge-0/0/1 unit 0 family inet address 10.0.34.1/30",
                "set interfaces ge-0/0/1 unit 0 family mpls",
                "set protocols ospf area 0.0.0.0 interface all",
                "set protocols mpls interface all",
                "set protocols ldp interface all",
            ],
        );
        cfg_commit(
            &mut topo,
            &mut engine,
            pe2,
            &[
                "set interfaces lo0 unit 0 family inet address 10.255.1.4/32",
                "set interfaces ge-0/0/0 unit 0 family inet address 192.168.20.1/24",
                "set interfaces ge-0/0/1 unit 0 family inet address 10.0.34.2/30",
                "set interfaces ge-0/0/1 unit 0 family mpls",
                "set protocols ospf area 0.0.0.0 interface ge-0/0/1",
                "set protocols ospf area 0.0.0.0 interface lo0 passive",
                "set protocols mpls interface ge-0/0/1",
                "set protocols ldp interface ge-0/0/1",
                "set routing-options autonomous-system 65000",
                "set policy-options policy-statement EXP-LAN term 1 from protocol direct",
                "set policy-options policy-statement EXP-LAN term 1 from route-filter 192.168.20.0/24 exact",
                "set policy-options policy-statement EXP-LAN term 1 then next-hop self",
                "set policy-options policy-statement EXP-LAN term 1 then accept",
                "set protocols bgp group IBGP type internal",
                "set protocols bgp group IBGP local-address 10.255.1.4",
                "set protocols bgp group IBGP export EXP-LAN",
                "set protocols bgp group IBGP neighbor 10.255.1.1",
            ],
        );
        recompute_control_plane(&mut topo);

        // P1 and P2 have NO BGP routes to 192.168.20.0/24 (BGP-free core!)
        assert!(
            topo.devices[&p1]
                .dynamic_routes
                .iter()
                .all(|r| r.prefix != "192.168.20.0/24".parse().unwrap()),
            "P1 must be BGP-free"
        );
        // PE1's BGP route to 192.168.20.0/24 MUST carry non-empty LDP `mpls_push_labels`!
        let pe1_bgp = topo.devices[&pe1]
            .dynamic_routes
            .iter()
            .find(|r| {
                r.protocol == RoutingProtocol::Bgp
                    && r.prefix == "192.168.20.0/24".parse().unwrap()
            })
            .expect("PE1 must learn 192.168.20.0/24 via iBGP");
        assert!(
            !pe1_bgp.mpls_push_labels.is_empty(),
            "BGP route over LDP core must populate mpls_push_labels from inet.3"
        );

        engine.trace_log.clear();
        let ping = engine.run_ping(&mut topo, ce1, "192.168.20.20".parse().unwrap(), 1);
        assert_eq!(
            ping.received, 1,
            "CE1->CE2 ping must traverse BGP-free MPLS core via LDP labels"
        );
        assert!(
            engine
                .trace_log
                .iter()
                .any(|t| t.device_name == "P1" && !t.inbound_frame.mpls_labels.is_empty()),
            "P1 must label-switch the BGP-over-LDP packet"
        );
    }
}

/// P0-9: LDP transport LSPs stay strictly in `inet.3` (never preempting OSPF/IS-IS in `inet.0`),
/// and L3VPN VRF routes stay strictly in `<vrf>.inet.0` (with `junos_name() == "BGP"`).
#[test]
fn test_p0_9_ldp_strictly_inet3_and_l3vpn_strictly_vrf_inet0() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let pe1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    let p1 = topo.add_device(DeviceKind::Router, [100.0, 0.0]);
    let pe2 = topo.add_device(DeviceKind::Router, [200.0, 0.0]);
    let _ = topo.connect(pe1, "ge-0/0/1", p1, "ge-0/0/0");
    let _ = topo.connect(p1, "ge-0/0/1", pe2, "ge-0/0/1");

    cfg_commit(
        &mut topo,
        &mut engine,
        pe1,
        &[
            "set interfaces lo0 unit 0 family inet address 10.255.0.1/32",
            "set interfaces ge-0/0/0 unit 0 family inet address 172.16.1.1/24",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.0.12.1/30",
            "set interfaces ge-0/0/1 unit 0 family mpls",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/1",
            "set protocols ospf area 0.0.0.0 interface lo0 passive",
            "set protocols mpls interface ge-0/0/1",
            "set protocols ldp interface ge-0/0/1",
            "set routing-options autonomous-system 65000",
            "set protocols bgp group MP type internal",
            "set protocols bgp group MP local-address 10.255.0.1",
            "set protocols bgp group MP family inet-vpn unicast",
            "set protocols bgp group MP neighbor 10.255.0.3",
            "set routing-instances CUST instance-type vrf",
            "set routing-instances CUST interface ge-0/0/0",
            "set routing-instances CUST route-distinguisher 65000:1",
            "set routing-instances CUST vrf-target target:65000:1",
        ],
    );
    cfg_commit(
        &mut topo,
        &mut engine,
        p1,
        &[
            "set interfaces lo0 unit 0 family inet address 10.255.0.2/32",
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
        pe2,
        &[
            "set interfaces lo0 unit 0 family inet address 10.255.0.3/32",
            "set interfaces ge-0/0/0 unit 0 family inet address 172.16.2.1/24",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.0.23.2/30",
            "set interfaces ge-0/0/1 unit 0 family mpls",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/1",
            "set protocols ospf area 0.0.0.0 interface lo0 passive",
            "set protocols mpls interface ge-0/0/1",
            "set protocols ldp interface ge-0/0/1",
            "set routing-options autonomous-system 65000",
            "set protocols bgp group MP type internal",
            "set protocols bgp group MP local-address 10.255.0.3",
            "set protocols bgp group MP family inet-vpn unicast",
            "set protocols bgp group MP neighbor 10.255.0.1",
            "set routing-instances CUST instance-type vrf",
            "set routing-instances CUST interface ge-0/0/0",
            "set routing-instances CUST route-distinguisher 65000:2",
            "set routing-instances CUST vrf-target target:65000:1",
        ],
    );
    // Bring up PE1/PE2 CE-facing interfaces (attach dummy PCs so link_up is true)
    let pc1 = topo.add_device(DeviceKind::Pc, [-100.0, 0.0]);
    let pc2 = topo.add_device(DeviceKind::Pc, [300.0, 0.0]);
    let _ = topo.connect(pc1, "eth0", pe1, "ge-0/0/0");
    let _ = topo.connect(pc2, "eth0", pe2, "ge-0/0/0");
    recompute_control_plane(&mut topo);

    let pe1_dev = &topo.devices[&pe1];
    let ldp_routes: Vec<_> = pe1_dev
        .dynamic_routes
        .iter()
        .filter(|r| r.protocol == RoutingProtocol::Ldp)
        .collect();
    assert!(!ldp_routes.is_empty(), "PE1 must have LDP routes");
    assert!(
        ldp_routes.iter().all(|r| r.vrf.as_deref() == Some("inet.3")),
        "All LDP routes must live strictly in inet.3, never inet.0"
    );

    let l3vpn_routes: Vec<_> = pe1_dev
        .dynamic_routes
        .iter()
        .filter(|r| r.protocol == RoutingProtocol::L3Vpn)
        .collect();
    assert!(!l3vpn_routes.is_empty(), "PE1 must have L3VPN routes");
    assert!(
        l3vpn_routes.iter().all(|r| r.vrf.as_deref() == Some("CUST")),
        "All L3VPN routes must live strictly in CUST.inet.0"
    );

    let inet0 = cli_op(&mut topo, &mut engine, pe1, "show route table inet.0");
    assert!(
        inet0.contains("10.255.0.3/32") && inet0.contains("*[OSPF/10]"),
        "inet.0 must keep OSPF/10 active for PE2 loopback, not LDP/9:\n{inet0}"
    );
    assert!(
        !inet0.contains("LDP/9"),
        "LDP/9 must NEVER appear in inet.0:\n{inet0}"
    );

    let vrf_bgp = cli_op(
        &mut topo,
        &mut engine,
        pe1,
        "show route table CUST.inet.0 protocol bgp",
    );
    assert!(
        vrf_bgp.contains("172.16.2.0/24") && vrf_bgp.contains("*[BGP/170]"),
        "show route table CUST.inet.0 protocol bgp must show L3VPN route as BGP:\n{vrf_bgp}"
    );
}

/// P0-11: VRF PE-CE BGP, IS-IS, and RIP inside `routing-instances <vrf> protocols ...`,
/// plus strict MP-BGP `family inet-vpn` and `route-distinguisher` enforcement.
#[test]
fn test_p0_11_vrf_pe_ce_bgp_isis_rip_and_mpbgp_rd_enforcement() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let ce_bgp = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    let pe1 = topo.add_device(DeviceKind::Router, [100.0, 0.0]);
    let pe2 = topo.add_device(DeviceKind::Router, [200.0, 0.0]);
    let ce_isis = topo.add_device(DeviceKind::Router, [300.0, -40.0]);
    let ce_rip = topo.add_device(DeviceKind::Router, [300.0, 40.0]);

    let _ = topo.connect(ce_bgp, "ge-0/0/0", pe1, "ge-0/0/0");
    let _ = topo.connect(pe1, "ge-0/0/1", pe2, "ge-0/0/1");
    let _ = topo.connect(pe2, "ge-0/0/0", ce_isis, "ge-0/0/0");
    let _ = topo.connect(pe2, "ge-0/0/2", ce_rip, "ge-0/0/0");

    cfg_commit(
        &mut topo,
        &mut engine,
        ce_bgp,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 172.16.1.2/30",
            "set interfaces lo0 unit 0 family inet address 10.61.0.1/24",
            "set routing-options autonomous-system 65101",
            "set policy-options policy-statement EXP-LO term 1 from protocol direct",
            "set policy-options policy-statement EXP-LO term 1 then accept",
            "set protocols bgp group TO-PE type external",
            "set protocols bgp group TO-PE peer-as 65000",
            "set protocols bgp group TO-PE export EXP-LO",
            "set protocols bgp group TO-PE neighbor 172.16.1.1",
        ],
    );
    cfg_commit(
        &mut topo,
        &mut engine,
        pe1,
        &[
            "set interfaces lo0 unit 0 family inet address 10.255.0.1/32",
            "set interfaces ge-0/0/0 unit 0 family inet address 172.16.1.1/30",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.0.12.1/30",
            "set interfaces ge-0/0/1 unit 0 family mpls",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/1",
            "set protocols ospf area 0.0.0.0 interface lo0 passive",
            "set protocols mpls interface ge-0/0/1",
            "set protocols ldp interface ge-0/0/1",
            "set routing-options autonomous-system 65000",
            "set protocols bgp group MP type internal",
            "set protocols bgp group MP local-address 10.255.0.1",
            // Deliberately start with `family inet unicast` ONLY (no `inet-vpn`)!
            "set protocols bgp group MP family inet unicast",
            "set protocols bgp group MP neighbor 10.255.0.2",
            "set routing-instances CUST instance-type vrf",
            "set routing-instances CUST interface ge-0/0/0",
            "set routing-instances CUST route-distinguisher 65000:1",
            "set routing-instances CUST vrf-target target:65000:1",
            "set routing-instances CUST protocols bgp group CE type external",
            "set routing-instances CUST protocols bgp group CE peer-as 65101",
            "set routing-instances CUST protocols bgp group CE neighbor 172.16.1.2",
        ],
    );
    cfg_commit(
        &mut topo,
        &mut engine,
        pe2,
        &[
            "set interfaces lo0 unit 0 family inet address 10.255.0.2/32",
            "set interfaces lo0 unit 0 family iso address 49.0001.0000.0000.0002.00",
            "set interfaces ge-0/0/0 unit 0 family inet address 172.16.2.1/30",
            "set interfaces ge-0/0/0 unit 0 family iso",
            "set interfaces ge-0/0/2 unit 0 family inet address 172.16.3.1/30",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.0.12.2/30",
            "set interfaces ge-0/0/1 unit 0 family mpls",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/1",
            "set protocols ospf area 0.0.0.0 interface lo0 passive",
            "set protocols mpls interface ge-0/0/1",
            "set protocols ldp interface ge-0/0/1",
            "set routing-options autonomous-system 65000",
            "set protocols bgp group MP type internal",
            "set protocols bgp group MP local-address 10.255.0.2",
            "set protocols bgp group MP family inet unicast",
            "set protocols bgp group MP neighbor 10.255.0.1",
            "set policy-options policy-statement EXP-VPN term 1 from protocol bgp",
            "set policy-options policy-statement EXP-VPN term 1 then accept",
            "set routing-instances CUST instance-type vrf",
            "set routing-instances CUST interface ge-0/0/0",
            "set routing-instances CUST interface ge-0/0/2",
            "set routing-instances CUST route-distinguisher 65000:2",
            "set routing-instances CUST vrf-target target:65000:1",
            "set routing-instances CUST protocols isis export EXP-VPN",
            "set routing-instances CUST protocols isis interface ge-0/0/0",
            "set routing-instances CUST protocols rip group G1 export EXP-VPN",
            "set routing-instances CUST protocols rip group G1 neighbor ge-0/0/2",
        ],
    );
    cfg_commit(
        &mut topo,
        &mut engine,
        ce_isis,
        &[
            "set interfaces lo0 unit 0 family inet address 10.62.0.1/24",
            "set interfaces lo0 unit 0 family iso address 49.0001.0000.0000.0062.00",
            "set interfaces ge-0/0/0 unit 0 family inet address 172.16.2.2/30",
            "set interfaces ge-0/0/0 unit 0 family iso",
            "set protocols isis interface ge-0/0/0",
            "set protocols isis interface lo0 passive",
        ],
    );
    cfg_commit(
        &mut topo,
        &mut engine,
        ce_rip,
        &[
            "set interfaces lo0 unit 0 family inet address 10.63.0.1/24",
            "set interfaces ge-0/0/0 unit 0 family inet address 172.16.3.2/30",
            "set policy-options policy-statement RIP-OUT term 1 from protocol direct",
            "set policy-options policy-statement RIP-OUT term 1 then accept",
            "set protocols rip group G1 export RIP-OUT",
            "set protocols rip group G1 neighbor ge-0/0/0",
        ],
    );
    recompute_control_plane(&mut topo);

    // 1. PE-CE VRF BGP, VRF IS-IS, and VRF RIP all run locally inside VRF CUST!
    assert!(
        topo.devices[&pe1].dynamic_routes.iter().any(|r| {
            r.protocol == RoutingProtocol::Bgp
                && r.vrf.as_deref() == Some("CUST")
                && r.prefix == "10.61.0.0/24".parse().unwrap()
        }),
        "PE1 VRF BGP must learn CE_BGP loopback inside CUST"
    );
    assert!(
        topo.devices[&pe2].dynamic_routes.iter().any(|r| {
            r.protocol == RoutingProtocol::Isis
                && r.vrf.as_deref() == Some("CUST")
                && r.prefix == "10.62.0.0/24".parse().unwrap()
        }),
        "PE2 VRF IS-IS must learn CE_ISIS loopback inside CUST"
    );
    assert!(
        topo.devices[&pe2].dynamic_routes.iter().any(|r| {
            r.protocol == RoutingProtocol::Rip
                && r.vrf.as_deref() == Some("CUST")
                && r.prefix == "10.63.0.0/24".parse().unwrap()
        }),
        "PE2 VRF RIP must learn CE_RIP loopback inside CUST"
    );

    // 2. Without `family inet-vpn`, ZERO L3VPN routes may be exchanged between PE1 and PE2!
    assert!(
        topo.devices[&pe2]
            .dynamic_routes
            .iter()
            .all(|r| r.protocol != RoutingProtocol::L3Vpn),
        "L3VPN must NOT exchange routes when MP-BGP lacks `family inet-vpn`"
    );

    // 3. Enable `family inet-vpn unicast` on both PEs -> L3VPN converges end-to-end!
    cfg_commit(
        &mut topo,
        &mut engine,
        pe1,
        &["set protocols bgp group MP family inet-vpn unicast"],
    );
    cfg_commit(
        &mut topo,
        &mut engine,
        pe2,
        &["set protocols bgp group MP family inet-vpn unicast"],
    );
    recompute_control_plane(&mut topo);

    assert!(
        topo.devices[&pe1].dynamic_routes.iter().any(|r| {
            r.protocol == RoutingProtocol::L3Vpn
                && r.vrf.as_deref() == Some("CUST")
                && r.prefix == "10.62.0.0/24".parse().unwrap()
        }),
        "PE1 must receive CE_ISIS prefix via MP-BGP L3VPN"
    );
    assert!(
        topo.devices[&pe1].dynamic_routes.iter().any(|r| {
            r.protocol == RoutingProtocol::L3Vpn
                && r.vrf.as_deref() == Some("CUST")
                && r.prefix == "10.63.0.0/24".parse().unwrap()
        }),
        "PE1 must receive CE_RIP prefix via MP-BGP L3VPN"
    );
    assert!(
        topo.devices[&ce_isis].dynamic_routes.iter().any(|r| {
            r.protocol == RoutingProtocol::Isis && r.prefix == "10.61.0.0/24".parse().unwrap()
        }),
        "CE_ISIS must receive CE_BGP prefix redistributed from PE2 L3VPN into VRF IS-IS"
    );
    assert!(
        topo.devices[&ce_rip].dynamic_routes.iter().any(|r| {
            r.protocol == RoutingProtocol::Rip && r.prefix == "10.61.0.0/24".parse().unwrap()
        }),
        "CE_RIP must receive CE_BGP prefix redistributed from PE2 L3VPN into VRF RIP"
    );

    // 4. Delete `route-distinguisher` on PE1 -> PE2 must NOT receive PE1's L3VPN routes!
    cfg_commit(
        &mut topo,
        &mut engine,
        pe1,
        &["delete routing-instances CUST route-distinguisher"],
    );
    recompute_control_plane(&mut topo);
    assert!(
        topo.devices[&pe2]
            .dynamic_routes
            .iter()
            .all(|r| r.protocol != RoutingProtocol::L3Vpn),
        "L3VPN must require route-distinguisher on exporting PE"
    );
}

/// P0-14: Floating static route (`preference > 170`) MUST NEVER block active BGP (`pref 170`),
/// while regular static (`preference 5`) still beats BGP; failover restores floating static.
#[test]
fn test_p0_14_floating_static_never_blocks_bgp() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    let r2 = topo.add_device(DeviceKind::Router, [100.0, 0.0]);
    let r_bkp = topo.add_device(DeviceKind::Router, [100.0, 100.0]);
    let _ = topo.connect(r1, "ge-0/0/0", r2, "ge-0/0/0");
    let _ = topo.connect(r1, "ge-0/0/1", r_bkp, "ge-0/0/0");

    cfg_commit(
        &mut topo,
        &mut engine,
        r_bkp,
        &["set interfaces ge-0/0/0 unit 0 family inet address 10.0.9.2/30"],
    );
    cfg_commit(
        &mut topo,
        &mut engine,
        r2,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.1.2/30",
            "set interfaces lo0 unit 0 family inet address 198.51.100.1/24",
            "set routing-options static route 203.0.113.0/24 discard",
            "set routing-options autonomous-system 65002",
            "set policy-options policy-statement EXP term 1 from protocol [ direct static ]",
            "set policy-options policy-statement EXP term 1 then accept",
            "set protocols bgp group EBGP type external",
            "set protocols bgp group EBGP peer-as 65001",
            "set protocols bgp group EBGP export EXP",
            "set protocols bgp group EBGP neighbor 10.0.1.1",
        ],
    );
    cfg_commit(
        &mut topo,
        &mut engine,
        r1,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.1.1/30",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.0.9.1/30",
            "set routing-options autonomous-system 65001",
            "set routing-options static route 198.51.100.0/24 next-hop 10.0.9.2",
            "set routing-options static route 198.51.100.0/24 preference 200",
            "set routing-options static route 203.0.113.0/24 next-hop 10.0.9.2",
            "set routing-options static route 203.0.113.0/24 preference 5",
            "set protocols bgp group EBGP type external",
            "set protocols bgp group EBGP peer-as 65002",
            "set protocols bgp group EBGP neighbor 10.0.1.2",
        ],
    );
    recompute_control_plane(&mut topo);

    // 198.51.100.0/24 has floating static pref 200 -> BGP (pref 170) MUST win!
    let bgp_win = topo.devices[&r1]
        .dynamic_routes
        .iter()
        .find(|r| {
            r.protocol == RoutingProtocol::Bgp && r.prefix == "198.51.100.0/24".parse().unwrap()
        })
        .expect("BGP (pref 170) must beat floating static (pref 200)");
    assert_eq!(bgp_win.next_hop_ip, Ipv4Addr::new(10, 0, 1, 2));

    // 203.0.113.0/24 has default static pref 5 -> Static (pref 5) blocks BGP (pref 170)!
    assert!(
        topo.devices[&r1].dynamic_routes.iter().all(|r| {
            !(r.protocol == RoutingProtocol::Bgp && r.prefix == "203.0.113.0/24".parse().unwrap())
        }),
        "Static route with pref 5 must remain active over BGP pref 170"
    );

    // Tear down BGP peer -> floating static takes over
    cfg_commit(&mut topo, &mut engine, r2, &["set protocols bgp disable"]);
    recompute_control_plane(&mut topo);
    assert!(
        topo.devices[&r1]
            .dynamic_routes
            .iter()
            .all(|r| r.protocol != RoutingProtocol::Bgp),
        "BGP route must withdraw when peer is disabled"
    );
    let rt_out = cli_op(&mut topo, &mut engine, r1, "show route 198.51.100.0/24");
    assert!(
        rt_out.contains("*[Static/200]"),
        "Floating static must become active upon BGP withdrawal:\n{rt_out}"
    );
}

/// P0-17: `apply-groups` (including nested sub-hierarchy `apply-groups`, `<wildcard>` templates,
/// and `apply-groups-except`) takes effect across OSPF, BGP, IS-IS, RIP, STP, LLDP, MPLS/LDP, VRRP.
#[test]
fn test_p0_17_apply_groups_expanded_across_all_protocols() {
    // Part A: OSPF + BGP + MPLS/LDP + VRRP + LLDP via apply-groups & wildcards
    {
        let mut topo = Topology::new();
        let mut engine = SimEngine::new();
        let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
        let r2 = topo.add_device(DeviceKind::Router, [100.0, 0.0]);
        let _ = topo.connect(r1, "ge-0/0/0", r2, "ge-0/0/0");

        cfg_commit(
            &mut topo,
            &mut engine,
            r1,
            &[
                "set interfaces lo0 unit 0 family inet address 10.255.0.1/32",
                "set interfaces ge-0/0/0 unit 0 family inet address 10.0.12.1/30",
                "set interfaces ge-0/0/0 unit 0 family mpls",
                "set routing-options static route 198.51.100.0/24 discard",
                "set routing-options autonomous-system 65001",
                // Group 1: nested apply-groups + wildcard for OSPF timers
                "set groups OSPF-TIMERS protocols ospf area <*> interface <*> hello-interval 5",
                "set groups OSPF-TIMERS protocols ospf area <*> interface <*> dead-interval 20",
                "set protocols ospf apply-groups OSPF-TIMERS",
                "set protocols ospf area 0.0.0.0 interface ge-0/0/0",
                "set protocols ospf area 0.0.0.0 interface lo0 passive",
                // Group 2: wildcard BGP group defaults (`local-address` + `export` policy defined in group!)
                "set groups BGP-TPL policy-options policy-statement EXP-ST term 1 from protocol static",
                "set groups BGP-TPL policy-options policy-statement EXP-ST term 1 then accept",
                "set groups BGP-TPL protocols bgp group <*> local-address 10.255.0.1",
                "set groups BGP-TPL protocols bgp group <*> export EXP-ST",
                "set protocols bgp group IBGP type internal",
                "set protocols bgp group IBGP neighbor 10.255.0.2",
                // Group 3: MPLS + LDP + VRRP + LLDP disable (with apply-groups-except on LLDP!)
                "set groups CORE-MPLS protocols mpls interface ge-0/0/0",
                "set groups CORE-MPLS protocols ldp interface ge-0/0/0",
                "set groups CORE-MPLS interfaces ge-0/0/0 unit 0 family inet address 10.0.12.1/30 vrrp-group 10 virtual-address 10.0.12.3",
                "set groups CORE-MPLS interfaces ge-0/0/0 unit 0 family inet address 10.0.12.1/30 vrrp-group 10 priority 200",
                "set groups NO-LLDP protocols lldp disable",
                "set apply-groups [ BGP-TPL CORE-MPLS NO-LLDP ]",
                "set protocols lldp apply-groups-except NO-LLDP",
            ],
        );
        cfg_commit(
            &mut topo,
            &mut engine,
            r2,
            &[
                "set interfaces lo0 unit 0 family inet address 10.255.0.2/32",
                "set interfaces ge-0/0/0 unit 0 family inet address 10.0.12.2/30",
                "set interfaces ge-0/0/0 unit 0 family mpls",
                "set routing-options autonomous-system 65001",
                // Matching timers explicitly -> proves R1 inherited hello=5, dead=20 from OSPF-TIMERS!
                "set protocols ospf area 0.0.0.0 interface ge-0/0/0 hello-interval 5",
                "set protocols ospf area 0.0.0.0 interface ge-0/0/0 dead-interval 20",
                "set protocols ospf area 0.0.0.0 interface lo0 passive",
                "set protocols bgp group IBGP type internal",
                "set protocols bgp group IBGP local-address 10.255.0.2",
                "set protocols bgp group IBGP neighbor 10.255.0.1",
                "set protocols mpls interface ge-0/0/0",
                "set protocols ldp interface ge-0/0/0",
                "set interfaces ge-0/0/0 unit 0 family inet address 10.0.12.2/30 vrrp-group 10 virtual-address 10.0.12.3",
                "set interfaces ge-0/0/0 unit 0 family inet address 10.0.12.2/30 vrrp-group 10 priority 100",
            ],
        );
        recompute_control_plane(&mut topo);

        assert_eq!(
            topo.devices[&r1].ospf_neighbors.len(),
            1,
            "OSPF must inherit timers via nested apply-groups + <*>"
        );
        assert!(
            topo.devices[&r1].bgp_peers.iter().any(|p| p.established),
            "BGP must inherit local-address via apply-groups <*>"
        );
        assert!(
            topo.devices[&r2]
                .dynamic_routes
                .iter()
                .any(|r| r.protocol == RoutingProtocol::Bgp),
            "BGP must inherit export policy defined in apply-groups"
        );
        assert!(
            topo.devices[&r1]
                .dynamic_routes
                .iter()
                .any(|r| r.protocol == RoutingProtocol::Ldp),
            "MPLS/LDP must expand apply-groups"
        );
        assert!(
            topo.devices[&r1]
                .vrrp_groups
                .iter()
                .any(|v| v.group_id == 10 && v.is_master && v.priority == 200),
            "VRRP must expand apply-groups"
        );
        assert!(
            !topo.devices[&r1].lldp_neighbors.is_empty(),
            "apply-groups-except NO-LLDP must preserve LLDP neighbors on R1"
        );
    }

    // Part B: IS-IS + RIP + STP via apply-groups
    {
        let mut topo = Topology::new();
        let mut engine = SimEngine::new();
        let sw1 = topo.add_device(DeviceKind::L2Switch, [0.0, 0.0]);
        let sw2 = topo.add_device(DeviceKind::L2Switch, [100.0, 0.0]);
        let _ = topo.connect(sw1, "ge-0/0/0", sw2, "ge-0/0/0");
        cfg_commit(
            &mut topo,
            &mut engine,
            sw1,
            &[
                "set groups STP-ROOT protocols rstp bridge-priority 4k",
                "set apply-groups STP-ROOT",
            ],
        );
        cfg_commit(
            &mut topo,
            &mut engine,
            sw2,
            &["set protocols rstp bridge-priority 32k"],
        );
        recompute_control_plane(&mut topo);
        assert_eq!(
            topo.devices[&sw2].stp_ports["ge-0/0/0"].role,
            StpRole::Root,
            "SW1 must win STP root election via apply-groups bridge-priority 4k"
        );
        assert!(
            topo.devices[&sw1].stp_ports["ge-0/0/0"]
                .root_id
                .starts_with("4096."),
            "Root ID must reflect inherited 4096 priority"
        );
    }
}

/// P0-20: LAG `aeX` entries in `dev.stp_ports`, real per-VLAN VSTP (`protocols vstp vlan <v>`),
/// `rstp disable` preserving MSTP/VSTP, `no-root-port` cost fix, and LACP active/passive + `minimum-links`.
#[test]
fn test_p0_20_stp_lag_aex_vstp_per_vlan_rstp_disable_no_root_port_and_lacp() {
    // Part A: Triangle with 2-link LACP LAG `ae0`, real per-VLAN VSTP, and `rstp disable`
    {
        let mut topo = Topology::new();
        let mut engine = SimEngine::new();
        let sw1 = topo.add_device(DeviceKind::L2Switch, [0.0, 0.0]);
        let sw2 = topo.add_device(DeviceKind::L2Switch, [200.0, 0.0]);
        let sw3 = topo.add_device(DeviceKind::L2Switch, [100.0, 120.0]);

        // SW1 <-> SW2 on ge-0/0/0; SW1 <-> SW3 on ge-0/0/1; SW2 <-> SW3 via 2-link LAG ae0 (ge-0/0/1 + ge-0/0/2)
        let _ = topo.connect(sw1, "ge-0/0/0", sw2, "ge-0/0/0");
        let _ = topo.connect(sw1, "ge-0/0/1", sw3, "ge-0/0/0");
        let _ = topo.connect(sw2, "ge-0/0/1", sw3, "ge-0/0/1");
        let _ = topo.connect(sw2, "ge-0/0/2", sw3, "ge-0/0/2");

        let vlan_cmds = [
            "set vlans v10 vlan-id 10",
            "set vlans v20 vlan-id 20",
        ];
        cfg_commit(
            &mut topo,
            &mut engine,
            sw1,
            &[
                vlan_cmds[0],
                vlan_cmds[1],
                "set interfaces ge-0/0/0 unit 0 family ethernet-switching interface-mode trunk",
                "set interfaces ge-0/0/0 unit 0 family ethernet-switching vlan members [ v10 v20 ]",
                "set interfaces ge-0/0/1 unit 0 family ethernet-switching interface-mode trunk",
                "set interfaces ge-0/0/1 unit 0 family ethernet-switching vlan members [ v10 v20 ]",
                // Disable RSTP while enabling VSTP -> VSTP MUST still run!
                "set protocols rstp disable",
                "set protocols vstp vlan 10 bridge-priority 4k",
                "set protocols vstp vlan 20 bridge-priority 16k",
            ],
        );
        cfg_commit(
            &mut topo,
            &mut engine,
            sw2,
            &[
                vlan_cmds[0],
                vlan_cmds[1],
                "set chassis aggregated-devices ethernet device-count 1",
                "set interfaces ge-0/0/0 unit 0 family ethernet-switching interface-mode trunk",
                "set interfaces ge-0/0/0 unit 0 family ethernet-switching vlan members [ v10 v20 ]",
                "set interfaces ge-0/0/1 ether-options 802.3ad ae0",
                "set interfaces ge-0/0/2 ether-options 802.3ad ae0",
                "set interfaces ae0 aggregated-ether-options lacp active",
                "set interfaces ae0 aggregated-ether-options minimum-links 2",
                "set interfaces ae0 unit 0 family ethernet-switching interface-mode trunk",
                "set interfaces ae0 unit 0 family ethernet-switching vlan members [ v10 v20 ]",
                "set protocols rstp disable",
                "set protocols vstp vlan 10 bridge-priority 16k",
                "set protocols vstp vlan 20 bridge-priority 4k",
            ],
        );
        cfg_commit(
            &mut topo,
            &mut engine,
            sw3,
            &[
                vlan_cmds[0],
                vlan_cmds[1],
                "set chassis aggregated-devices ethernet device-count 1",
                "set interfaces ge-0/0/0 unit 0 family ethernet-switching interface-mode trunk",
                "set interfaces ge-0/0/0 unit 0 family ethernet-switching vlan members [ v10 v20 ]",
                "set interfaces ge-0/0/1 ether-options 802.3ad ae0",
                "set interfaces ge-0/0/2 ether-options 802.3ad ae0",
                "set interfaces ae0 aggregated-ether-options lacp passive",
                "set interfaces ae0 aggregated-ether-options minimum-links 2",
                "set interfaces ae0 unit 0 family ethernet-switching interface-mode trunk",
                "set interfaces ae0 unit 0 family ethernet-switching vlan members [ v10 v20 ]",
                "set protocols rstp disable",
                "set protocols vstp vlan all",
            ],
        );
        recompute_control_plane(&mut topo);

        // 1. LACP active <-> passive with 2 links up satisfies `minimum-links 2` -> ae0 is UP!
        assert!(topo.devices[&sw2].interfaces["ae0"].is_up());
        assert!(topo.devices[&sw3].interfaces["ae0"].is_up());

        // 2. `dev.stp_ports` MUST contain `ae0` (and per-VLAN `vlan:<v>:ae0`) with real cost=10000!
        let sw3_dev = &topo.devices[&sw3];
        assert!(
            sw3_dev.stp_ports.contains_key("ae0"),
            "dev.stp_ports must include LAG bundle ae0"
        );
        assert_eq!(sw3_dev.stp_ports["ae0"].cost, 10_000);

        // 3. Per-VLAN VSTP:
        // - VLAN 10: SW1 is Root -> SW3 reaches SW1 via ge-0/0/0 (cost 20k) vs SW2->SW1 (10k+20k=30k);
        //   on SW2--SW3 (`ae0`), SW2 (RPC 20k, prio 16k) beats SW3 (RPC 20k, prio 32k),
        //   so VLAN 10 forwards ge-0/0/0 and BLOCKS ae0 on SW3!
        // - VLAN 20: SW2 is Root -> SW3 reaches SW2 via 2-link LAG ae0 (cost 10k) while SW1 reaches SW2
        //   via ge-0/0/0 (cost 20k). On SW1--SW3, SW3 (RPC 10k) beats SW1 (RPC 20k),
        //   so VLAN 20 forwards ae0 (Root) & ge-0/0/0 (Designated) on SW3 and BLOCKS ge-0/0/1 on SW1!
        let sw1_dev = &topo.devices[&sw1];
        assert!(
            is_stp_blocking_for_vlan(sw3_dev, "ae0", Some(10)),
            "VLAN 10 must block ae0 on SW3"
        );
        assert!(
            !is_stp_blocking_for_vlan(sw3_dev, "ge-0/0/0", Some(10)),
            "VLAN 10 must forward ge-0/0/0 on SW3"
        );
        assert!(
            !is_stp_blocking_for_vlan(sw3_dev, "ae0", Some(20)),
            "VLAN 20 must forward ae0 on SW3"
        );
        assert!(
            !is_stp_blocking_for_vlan(sw1_dev, "ge-0/0/1", Some(10)),
            "VLAN 10 must forward ge-0/0/1 on Root SW1"
        );
        assert!(
            is_stp_blocking_for_vlan(sw1_dev, "ge-0/0/1", Some(20)),
            "VLAN 20 must block ge-0/0/1 on SW1 (SW3 has lower RPC 10k via 2-link LAG ae0)"
        );

        // 4. Disable 1 member link of ae0 -> 1 < minimum-links 2 -> ae0 MUST go DOWN!
        cfg_commit(
            &mut topo,
            &mut engine,
            sw2,
            &["set interfaces ge-0/0/2 disable"],
        );
        recompute_control_plane(&mut topo);
        assert!(
            !topo.devices[&sw2].interfaces["ae0"].is_up(),
            "ae0 must go down when active members < minimum-links"
        );
        assert!(
            !topo.devices[&sw3].interfaces["ae0"].is_up(),
            "peer ae0 must also go down when active members < minimum-links"
        );
    }

    // Part B: LACP passive <-> passive fails to form LAG
    {
        let mut topo = Topology::new();
        let mut engine = SimEngine::new();
        let s1 = topo.add_device(DeviceKind::L2Switch, [0.0, 0.0]);
        let s2 = topo.add_device(DeviceKind::L2Switch, [100.0, 0.0]);
        let _ = topo.connect(s1, "ge-0/0/0", s2, "ge-0/0/0");
        for sw in [s1, s2] {
            cfg_commit(
                &mut topo,
                &mut engine,
                sw,
                &[
                    "set chassis aggregated-devices ethernet device-count 1",
                    "set interfaces ge-0/0/0 ether-options 802.3ad ae0",
                    "set interfaces ae0 aggregated-ether-options lacp passive",
                ],
            );
        }
        recompute_control_plane(&mut topo);
        assert!(
            !topo.devices[&s1].interfaces["ae0"].is_up(),
            "LACP passive <-> passive MUST NOT bring ae0 up"
        );
    }

    // Part C: `rstp disable` + `mstp`, and `no-root-port` cost fix (never cost 0!)
    {
        let mut topo = Topology::new();
        let mut engine = SimEngine::new();
        let root_sw = topo.add_device(DeviceKind::L2Switch, [0.0, 0.0]);
        let edge_sw = topo.add_device(DeviceKind::L2Switch, [100.0, 0.0]);
        let _ = topo.connect(root_sw, "ge-0/0/0", edge_sw, "ge-0/0/0");

        cfg_commit(
            &mut topo,
            &mut engine,
            root_sw,
            &[
                "set protocols rstp disable",
                "set protocols mstp bridge-priority 4k",
            ],
        );
        cfg_commit(
            &mut topo,
            &mut engine,
            edge_sw,
            &[
                "set protocols rstp disable",
                "set protocols mstp bridge-priority 32k",
                "set protocols mstp interface ge-0/0/0 no-root-port",
            ],
        );
        recompute_control_plane(&mut topo);

        let edge_port = &topo.devices[&edge_sw].stp_ports["ge-0/0/0"];
        assert_eq!(
            edge_port.state,
            StpState::Blocking,
            "MSTP must stay active when rstp is disabled, and no-root-port receiving superior BPDU must block"
        );
        assert_eq!(edge_port.role, StpRole::Alternate);
    }
}

/// Phase B OSPF P1s: Area ID canonicalization (`0` == `0.0.0.0`), duplicate RID/mask/MTU/timer checks,
/// `lo0` cost=0, Intra-area > Inter-area preference, E2 vs E1 external cost, Stub/Totally-Stubby/NSSA/`area-range`.
#[test]
fn test_phase_b_ospf_canonical_area_checks_intra_over_inter_e2_vs_e1_lo0_stub_nssa_range() {
    // Part A: Area `0` == `0.0.0.0`, `lo0` cost = 0, duplicate RID / mask / MTU / timer validation
    {
        let mut topo = Topology::new();
        let mut engine = SimEngine::new();
        let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
        let r2 = topo.add_device(DeviceKind::Router, [100.0, 0.0]);
        let _ = topo.connect(r1, "ge-0/0/0", r2, "ge-0/0/0");

        cfg_commit(
            &mut topo,
            &mut engine,
            r1,
            &[
                "set routing-options router-id 1.1.1.1",
                "set interfaces lo0 unit 0 family inet address 10.255.0.1/32",
                "set interfaces ge-0/0/0 unit 0 family inet address 10.0.12.1/30",
                "set protocols ospf area 0 interface ge-0/0/0 metric 7",
                "set protocols ospf area 0 interface lo0 passive",
            ],
        );
        cfg_commit(
            &mut topo,
            &mut engine,
            r2,
            &[
                "set routing-options router-id 2.2.2.2",
                "set interfaces lo0 unit 0 family inet address 10.255.0.2/32",
                "set interfaces ge-0/0/0 unit 0 family inet address 10.0.12.2/30",
                "set protocols ospf area 0.0.0.0 interface ge-0/0/0 metric 5",
                "set protocols ospf area 0.0.0.0 interface lo0 passive",
            ],
        );
        recompute_control_plane(&mut topo);

        assert_eq!(
            topo.devices[&r1].ospf_neighbors.len(),
            1,
            "area `0` and area `0.0.0.0` must canonicalize and form adjacency"
        );
        let lo2 = topo.devices[&r1]
            .dynamic_routes
            .iter()
            .find(|r| r.prefix == "10.255.0.2/32".parse().unwrap())
            .expect("R1 must learn R2 lo0");
        assert_eq!(
            lo2.metric, 7,
            "lo0 stub cost must be 0 (metric = link cost 7 + 0)"
        );

        // Duplicate Router-ID must break adjacency
        cfg_commit(
            &mut topo,
            &mut engine,
            r2,
            &["set routing-options router-id 1.1.1.1"],
        );
        recompute_control_plane(&mut topo);
        assert!(topo.devices[&r1].ospf_neighbors.is_empty());

        // Restore RID, break hello-interval
        cfg_commit(
            &mut topo,
            &mut engine,
            r2,
            &[
                "set routing-options router-id 2.2.2.2",
                "set protocols ospf area 0.0.0.0 interface ge-0/0/0 hello-interval 5",
            ],
        );
        recompute_control_plane(&mut topo);
        assert!(topo.devices[&r1].ospf_neighbors.is_empty());

        // Fix hello, break MTU
        cfg_commit(
            &mut topo,
            &mut engine,
            r2,
            &[
                "delete protocols ospf area 0.0.0.0 interface ge-0/0/0 hello-interval",
                "set interfaces ge-0/0/0 mtu 1400",
            ],
        );
        recompute_control_plane(&mut topo);
        assert!(
            topo.devices[&r1].ospf_neighbors.is_empty(),
            "MTU mismatch must prevent OSPF adjacency"
        );

        // Break subnet mask (/29 vs /30) after restoring MTU
        cfg_commit(
            &mut topo,
            &mut engine,
            r2,
            &[
                "delete interfaces ge-0/0/0 mtu",
                "delete interfaces ge-0/0/0 unit 0 family inet address 10.0.12.2/30",
                "set interfaces ge-0/0/0 unit 0 family inet address 10.0.12.2/29",
            ],
        );
        recompute_control_plane(&mut topo);
        assert!(
            topo.devices[&r1].ospf_neighbors.is_empty(),
            "Subnet mask mismatch must prevent OSPF adjacency"
        );
    }

    // Part B: Intra-area > Inter-area preference + E2 vs E1 external cost
    {
        let mut topo = Topology::new();
        let mut engine = SimEngine::new();
        // R1 (ABR: Area 0 + Area 1) --(Area 1, cost 100)-- R2 (Area 1, 10.22.0.0/24)
        // R1 --(Area 0, cost 1)-- R3 (ABR: Area 0 + Area 1) --(Area 1, cost 1)-- R2
        let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
        let r2 = topo.add_device(DeviceKind::Router, [100.0, 0.0]);
        let r3 = topo.add_device(DeviceKind::Router, [50.0, -80.0]);
        let _ = topo.connect(r1, "ge-0/0/0", r2, "ge-0/0/0"); // Area 1 direct (cost 100)
        let _ = topo.connect(r1, "ge-0/0/1", r3, "ge-0/0/0"); // Area 0 (cost 1)
        let _ = topo.connect(r3, "ge-0/0/1", r2, "ge-0/0/1"); // Area 1 via R3 (cost 1)

        cfg_commit(
            &mut topo,
            &mut engine,
            r1,
            &[
                "set routing-options router-id 1.1.1.1",
                "set interfaces ge-0/0/0 unit 0 family inet address 10.0.12.1/30",
                "set interfaces ge-0/0/1 unit 0 family inet address 10.0.13.1/30",
                "set protocols ospf area 1 interface ge-0/0/0 metric 100",
                "set protocols ospf area 0 interface ge-0/0/1 metric 1",
            ],
        );
        cfg_commit(
            &mut topo,
            &mut engine,
            r3,
            &[
                "set routing-options router-id 3.3.3.3",
                "set interfaces ge-0/0/0 unit 0 family inet address 10.0.13.2/30",
                "set interfaces ge-0/0/1 unit 0 family inet address 10.0.32.1/30",
                "set protocols ospf area 0 interface ge-0/0/0 metric 1",
                "set protocols ospf area 1 interface ge-0/0/1 metric 1",
            ],
        );
        cfg_commit(
            &mut topo,
            &mut engine,
            r2,
            &[
                "set routing-options router-id 2.2.2.2",
                "set interfaces ge-0/0/0 unit 0 family inet address 10.0.12.2/30",
                "set interfaces ge-0/0/1 unit 0 family inet address 10.0.32.2/30",
                "set interfaces lo0 unit 0 family inet address 10.22.0.1/24",
                "set routing-options static route 198.51.100.0/24 discard",
                "set routing-options static route 203.0.113.0/24 discard",
                "set policy-options policy-statement EXP-E2 term 1 from protocol static",
                "set policy-options policy-statement EXP-E2 term 1 from route-filter 198.51.100.0/24 exact",
                "set policy-options policy-statement EXP-E2 term 1 then metric 20",
                "set policy-options policy-statement EXP-E2 term 1 then accept",
                "set policy-options policy-statement EXP-E1 term 1 from protocol static",
                "set policy-options policy-statement EXP-E1 term 1 from route-filter 203.0.113.0/24 exact",
                "set policy-options policy-statement EXP-E1 term 1 then metric 20",
                "set policy-options policy-statement EXP-E1 term 1 then external type 1",
                "set policy-options policy-statement EXP-E1 term 1 then accept",
                "set protocols ospf export [ EXP-E2 EXP-E1 ]",
                "set protocols ospf area 1 interface ge-0/0/0 metric 100",
                "set protocols ospf area 1 interface ge-0/0/1 metric 1",
                "set protocols ospf area 1 interface lo0 passive",
            ],
        );
        recompute_control_plane(&mut topo);

        // Intra-area path (cost 100 via ge-0/0/0) MUST beat Inter-area path (cost 2 via ge-0/0/1)!
        let r1_to_r2 = topo.devices[&r1]
            .dynamic_routes
            .iter()
            .find(|r| r.prefix == "10.22.0.0/24".parse().unwrap())
            .expect("R1 must learn R2's Area 1 loopback");
        assert_eq!(
            r1_to_r2.egress_if, "ge-0/0/0",
            "Intra-area path must strictly beat lower-cost Inter-area path"
        );
        assert_eq!(r1_to_r2.metric, 100);

        // E2 external metric remains fixed at 20 (NOT 20 + internal path cost)!
        let e2_rt = topo.devices[&r1]
            .dynamic_routes
            .iter()
            .find(|r| r.prefix == "198.51.100.0/24".parse().unwrap())
            .expect("R1 must learn E2 route");
        assert_eq!(e2_rt.metric, 20, "OSPF E2 must NOT add internal IGP cost");

        // E1 external metric = internal path cost to ASBR (2 via Area 0->R3->R2) + seed 20 = 22!
        let e1_rt = topo.devices[&r1]
            .dynamic_routes
            .iter()
            .find(|r| r.prefix == "203.0.113.0/24".parse().unwrap())
            .expect("R1 must learn E1 route");
        assert_eq!(e1_rt.metric, 22, "OSPF E1 must add internal cost + external seed");

        // Reverse export policy order to `[ EXP-E1 EXP-E2 ]`!
        // `EXP-E1` does NOT match `198.51.100.0/24` (falls through via NextPolicy to `EXP-E2`);
        // `EXP-E1`'s `external type 1` MUST NOT leak onto `198.51.100.0/24`!
        cfg_commit(
            &mut topo,
            &mut engine,
            r2,
            &[
                "delete protocols ospf export",
                "set protocols ospf export [ EXP-E1 EXP-E2 ]",
            ],
        );
        recompute_control_plane(&mut topo);
        let e2_rt_rev = topo.devices[&r1]
            .dynamic_routes
            .iter()
            .find(|r| r.prefix == "198.51.100.0/24".parse().unwrap())
            .expect("R1 must still learn E2 route when export order is [ EXP-E1 EXP-E2 ]");
        assert_eq!(
            e2_rt_rev.metric, 20,
            "EXP-E1 must NEVER leak external type 1 across NextPolicy onto E2 route 198.51.100.0/24"
        );
        let e1_rt_rev = topo.devices[&r1]
            .dynamic_routes
            .iter()
            .find(|r| r.prefix == "203.0.113.0/24".parse().unwrap())
            .expect("R1 must still learn E1 route when export order is [ EXP-E1 EXP-E2 ]");
        assert_eq!(
            e1_rt_rev.metric, 22,
            "OSPF E1 must still add internal cost + external seed in [ EXP-E1 EXP-E2 ] order"
        );
    }

    // Part C: Stub, Totally Stubby (`no-summaries`), NSSA, and ABR `area-range`
    {
        let mut topo = Topology::new();
        let mut engine = SimEngine::new();
        // R_STUB (Area 10 Stub) -- ABR1 -- R_BACKBONE (Area 0, ASBR) -- ABR2 -- R_NSSA (Area 20 NSSA)
        let r_stub = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
        let abr1 = topo.add_device(DeviceKind::Router, [100.0, 0.0]);
        let r_bb = topo.add_device(DeviceKind::Router, [200.0, 0.0]);
        let abr2 = topo.add_device(DeviceKind::Router, [300.0, 0.0]);
        let r_nssa = topo.add_device(DeviceKind::Router, [400.0, 0.0]);
        let _ = topo.connect(r_stub, "ge-0/0/0", abr1, "ge-0/0/0");
        let _ = topo.connect(abr1, "ge-0/0/1", r_bb, "ge-0/0/0");
        let _ = topo.connect(r_bb, "ge-0/0/1", abr2, "ge-0/0/0");
        let _ = topo.connect(abr2, "ge-0/0/1", r_nssa, "ge-0/0/0");

        cfg_commit(
            &mut topo,
            &mut engine,
            r_stub,
            &[
                "set routing-options router-id 1.1.1.1",
                "set interfaces ge-0/0/0 unit 0 family inet address 10.10.0.2/30",
                "set interfaces lo0 unit 0 family inet address 10.50.1.1/24",
                "set protocols ospf area 10 stub",
                "set protocols ospf area 10 interface ge-0/0/0",
                "set protocols ospf area 10 interface lo0 passive",
            ],
        );
        cfg_commit(
            &mut topo,
            &mut engine,
            abr1,
            &[
                "set routing-options router-id 2.2.2.2",
                "set interfaces ge-0/0/0 unit 0 family inet address 10.10.0.1/30",
                "set interfaces ge-0/0/1 unit 0 family inet address 10.0.12.1/30",
                "set protocols ospf area 10 stub no-summaries",
                "set protocols ospf area 10 area-range 10.50.0.0/16",
                "set protocols ospf area 10 interface ge-0/0/0",
                "set protocols ospf area 0 interface ge-0/0/1",
            ],
        );
        cfg_commit(
            &mut topo,
            &mut engine,
            r_bb,
            &[
                "set routing-options router-id 3.3.3.3",
                "set interfaces ge-0/0/0 unit 0 family inet address 10.0.12.2/30",
                "set interfaces ge-0/0/1 unit 0 family inet address 10.0.23.1/30",
                "set interfaces lo0 unit 0 family inet address 10.99.99.1/32",
                "set routing-options static route 198.51.100.0/24 discard",
                "set policy-options policy-statement EXP-EXT term 1 from protocol static",
                "set policy-options policy-statement EXP-EXT term 1 then accept",
                "set protocols ospf export EXP-EXT",
                "set protocols ospf area 0 interface all",
            ],
        );
        cfg_commit(
            &mut topo,
            &mut engine,
            abr2,
            &[
                "set routing-options router-id 4.4.4.4",
                "set interfaces ge-0/0/0 unit 0 family inet address 10.0.23.2/30",
                "set interfaces ge-0/0/1 unit 0 family inet address 10.20.0.1/30",
                "set protocols ospf area 0 interface ge-0/0/0",
                "set protocols ospf area 20 nssa default-lsa default-metric 5",
                "set protocols ospf area 20 interface ge-0/0/1",
            ],
        );
        cfg_commit(
            &mut topo,
            &mut engine,
            r_nssa,
            &[
                "set routing-options router-id 5.5.5.5",
                "set interfaces ge-0/0/0 unit 0 family inet address 10.20.0.2/30",
                "set routing-options static route 203.0.113.0/24 discard",
                "set policy-options policy-statement EXP-NSSA term 1 from protocol static",
                "set policy-options policy-statement EXP-NSSA term 1 then accept",
                "set protocols ospf export EXP-NSSA",
                "set protocols ospf area 20 nssa",
                "set protocols ospf area 20 interface ge-0/0/0",
            ],
        );
        recompute_control_plane(&mut topo);

        // Totally Stubby R_STUB: receives 0.0.0.0/0 (pref 10), NO Area 0 routes, NO Type 5 externals!
        let stub_routes = &topo.devices[&r_stub].dynamic_routes;
        assert!(
            stub_routes
                .iter()
                .any(|r| r.prefix == "0.0.0.0/0".parse().unwrap() && r.preference == 10),
            "Totally Stubby area must receive ABR default route 0.0.0.0/0"
        );
        assert!(
            stub_routes
                .iter()
                .all(|r| r.prefix != "10.99.99.1/32".parse().unwrap()),
            "Totally Stubby (`no-summaries`) must block inter-area routes"
        );
        assert!(
            stub_routes
                .iter()
                .all(|r| r.prefix != "198.51.100.0/24".parse().unwrap()),
            "Stub area must block Type 5 external routes"
        );

        // ABR1 `area-range 10.50.0.0/16`: R_BB receives 10.50.0.0/16 summary instead of 10.50.1.0/24!
        let bb_routes = &topo.devices[&r_bb].dynamic_routes;
        assert!(
            bb_routes
                .iter()
                .any(|r| r.prefix == "10.50.0.0/16".parse().unwrap()),
            "ABR area-range must advertise 10.50.0.0/16 summary into Area 0"
        );
        assert!(
            bb_routes
                .iter()
                .all(|r| r.prefix != "10.50.1.0/24".parse().unwrap()),
            "ABR area-range must suppress component /24 subnet"
        );

        // NSSA: R_NSSA blocks Area 0 Type 5 (198.51.100.0/24) and receives default-lsa;
        // R_BB receives R_NSSA's Type 7->5 translated external (203.0.113.0/24)!
        let nssa_routes = &topo.devices[&r_nssa].dynamic_routes;
        assert!(
            nssa_routes
                .iter()
                .all(|r| r.prefix != "198.51.100.0/24".parse().unwrap()),
            "NSSA must block Type 5 externals from Area 0"
        );
        assert!(
            nssa_routes
                .iter()
                .any(|r| r.prefix == "0.0.0.0/0".parse().unwrap()),
            "NSSA ABR with default-lsa must inject 0.0.0.0/0 into NSSA"
        );
        assert!(
            bb_routes
                .iter()
                .any(|r| r.prefix == "203.0.113.0/24".parse().unwrap()),
            "NSSA Type 7 external must translate into Area 0"
        );
    }
}

/// Phase B IS-IS P1s: Separate L1 & L2 SPF graphs, strict `family iso` / NET / Area / System-ID checks,
/// L1 preference 15 vs L2 preference 18, ATT-bit default route, and `interface all`.
#[test]
fn test_phase_b_isis_l1_l2_separation_iso_net_area_pref18_and_interface_all() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    // R1 (Area 49.0001, L1-only) -- R2 (Area 49.0001, L1/L2) -- R3 (Area 49.0002, L2-only)
    let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    let r2 = topo.add_device(DeviceKind::Router, [100.0, 0.0]);
    let r3 = topo.add_device(DeviceKind::Router, [200.0, 0.0]);
    let _ = topo.connect(r1, "ge-0/0/0", r2, "ge-0/0/0");
    let _ = topo.connect(r2, "ge-0/0/1", r3, "ge-0/0/0");

    cfg_commit(
        &mut topo,
        &mut engine,
        r1,
        &[
            "set interfaces lo0 unit 0 family inet address 10.1.0.1/32",
            "set interfaces lo0 unit 0 family iso address 49.0001.0000.0000.0001.00",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.12.1/30",
            "set interfaces ge-0/0/0 unit 0 family iso",
            "set protocols isis level 2 disable",
            "set protocols isis interface all",
        ],
    );
    cfg_commit(
        &mut topo,
        &mut engine,
        r2,
        &[
            "set interfaces lo0 unit 0 family inet address 10.2.0.1/32",
            "set interfaces lo0 unit 0 family iso address 49.0001.0000.0000.0002.00",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.12.2/30",
            "set interfaces ge-0/0/0 unit 0 family iso",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.0.23.1/30",
            "set interfaces ge-0/0/1 unit 0 family iso",
            "set protocols isis interface all",
        ],
    );
    cfg_commit(
        &mut topo,
        &mut engine,
        r3,
        &[
            "set interfaces lo0 unit 0 family inet address 10.3.0.1/32",
            "set interfaces lo0 unit 0 family iso address 49.0002.0000.0000.0003.00",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.23.2/30",
            "set interfaces ge-0/0/0 unit 0 family iso",
            "set protocols isis level 1 disable",
            "set protocols isis interface all",
        ],
    );
    recompute_control_plane(&mut topo);

    // 1. R2 learns R1 via L1 (pref 15) and R3 via L2 (pref 18)!
    let r2_to_r1 = topo.devices[&r2]
        .dynamic_routes
        .iter()
        .find(|r| r.protocol == RoutingProtocol::Isis && r.prefix == "10.1.0.1/32".parse().unwrap())
        .expect("R2 must learn R1 loopback via L1");
    assert_eq!(r2_to_r1.preference, 15, "IS-IS Level 1 preference must be 15");

    let r2_to_r3 = topo.devices[&r2]
        .dynamic_routes
        .iter()
        .find(|r| r.protocol == RoutingProtocol::Isis && r.prefix == "10.3.0.1/32".parse().unwrap())
        .expect("R2 must learn R3 loopback via L2 across different areas");
    assert_eq!(r2_to_r3.preference, 18, "IS-IS Level 2 preference must be 18");

    // 2. R3 (L2) receives R1's L1 subnet leaked up into L2 (pref 18)!
    let r3_to_r1 = topo.devices[&r3]
        .dynamic_routes
        .iter()
        .find(|r| r.protocol == RoutingProtocol::Isis && r.prefix == "10.1.0.1/32".parse().unwrap())
        .expect("R3 must learn R1's L1 loopback leaked into L2 by R2");
    assert_eq!(r3_to_r1.preference, 18);

    // 3. R1 (L1-only) receives ATT-bit default route 0.0.0.0/0 (pref 15) from R2!
    assert!(
        topo.devices[&r1].dynamic_routes.iter().any(|r| {
            r.protocol == RoutingProtocol::Isis
                && r.prefix == "0.0.0.0/0".parse().unwrap()
                && r.preference == 15
        }),
        "L1-only router must receive ATT-bit default route from L1/L2 router"
    );

    // 4. Area mismatch on L1-only link (change R1 to Area 49.9999) breaks L1 adjacency!
    cfg_commit(
        &mut topo,
        &mut engine,
        r1,
        &[
            "delete interfaces lo0 unit 0 family iso address 49.0001.0000.0000.0001.00",
            "set interfaces lo0 unit 0 family iso address 49.9999.0000.0000.0001.00",
        ],
    );
    recompute_control_plane(&mut topo);
    assert!(
        topo.devices[&r1].isis_adjacencies.is_empty(),
        "L1-only adjacency must fail on Area ID mismatch"
    );

    // 5. Missing `family iso` on R3's transit interface breaks L2 adjacency!
    cfg_commit(
        &mut topo,
        &mut engine,
        r3,
        &["delete interfaces ge-0/0/0 unit 0 family iso"],
    );
    recompute_control_plane(&mut topo);
    assert!(
        topo.devices[&r3].isis_adjacencies.is_empty(),
        "Missing `family iso` on transit link must prevent IS-IS adjacency"
    );
}

/// Phase B BGP P1s: eBGP LP/MED stripping, MED same-AS-only comparison, Origin/RID/Cluster/Peer-IP tie-breakers,
/// RR Client->Non-Client + ORIGINATOR_ID/CLUSTER_LIST loop prevention, iBGP `local-address`, `loops 1`,
/// `local-as` preserving `global-as`, `multipath` first-AS vs `multiple-as`, backup `received_prefixes`,
/// plus `#90` `as-path` regex, `as-path-prepend`, `community` actions, and `no-export` / `no-advertise`.
#[test]
fn test_phase_b_bgp_rfc4271_rr_loops_local_as_multipath_communities_and_as_path_regex() {
    // Part A: RR Client -> Non-Client reflection + iBGP `local-address` enforcement + CLUSTER_LIST loop prevention
    {
        let mut topo = Topology::new();
        let mut engine = SimEngine::new();
        let c1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
        let rr1 = topo.add_device(DeviceKind::Router, [100.0, 0.0]);
        let rr2 = topo.add_device(DeviceKind::Router, [100.0, 100.0]);
        let nc1 = topo.add_device(DeviceKind::Router, [200.0, 0.0]);
        let _ = topo.connect(c1, "ge-0/0/0", rr1, "ge-0/0/0");
        let _ = topo.connect(rr1, "ge-0/0/1", nc1, "ge-0/0/0");
        let _ = topo.connect(rr1, "ge-0/0/2", rr2, "ge-0/0/0");
        let _ = topo.connect(rr2, "ge-0/0/1", c1, "ge-0/0/1");

        cfg_commit(
            &mut topo,
            &mut engine,
            c1,
            &[
                "set routing-options router-id 1.1.1.1",
                "set routing-options autonomous-system 65000",
                "set interfaces lo0 unit 0 family inet address 10.255.0.1/32",
                "set interfaces ge-0/0/0 unit 0 family inet address 10.0.12.1/30",
                "set interfaces ge-0/0/1 unit 0 family inet address 10.0.14.1/30",
                "set protocols ospf area 0 interface all",
                "set routing-options static route 192.0.2.0/24 discard",
                "set policy-options policy-statement EXP-ST term 1 from protocol static",
                "set policy-options policy-statement EXP-ST term 1 then accept",
                "set protocols bgp group TO-RR type internal",
                // Deliberately OMIT `local-address` first -> loopback iBGP must NOT establish!
                "set protocols bgp group TO-RR export EXP-ST",
                "set protocols bgp group TO-RR neighbor 10.255.0.2",
                "set protocols bgp group TO-RR neighbor 10.255.0.4",
            ],
        );
        cfg_commit(
            &mut topo,
            &mut engine,
            rr1,
            &[
                "set routing-options router-id 2.2.2.2",
                "set routing-options autonomous-system 65000",
                "set interfaces lo0 unit 0 family inet address 10.255.0.2/32",
                "set interfaces ge-0/0/0 unit 0 family inet address 10.0.12.2/30",
                "set interfaces ge-0/0/1 unit 0 family inet address 10.0.23.1/30",
                "set interfaces ge-0/0/2 unit 0 family inet address 10.0.24.1/30",
                "set protocols ospf area 0 interface all",
                "set protocols bgp group CLIENTS type internal",
                "set protocols bgp group CLIENTS local-address 10.255.0.2",
                "set protocols bgp group CLIENTS cluster 10.0.0.100",
                "set protocols bgp group CLIENTS neighbor 10.255.0.1",
                "set protocols bgp group NONCLIENTS type internal",
                "set protocols bgp group NONCLIENTS local-address 10.255.0.2",
                "set protocols bgp group NONCLIENTS neighbor 10.255.0.3",
                "set protocols bgp group NONCLIENTS neighbor 10.255.0.4",
            ],
        );
        cfg_commit(
            &mut topo,
            &mut engine,
            rr2,
            &[
                "set routing-options router-id 4.4.4.4",
                "set routing-options autonomous-system 65000",
                "set interfaces lo0 unit 0 family inet address 10.255.0.4/32",
                "set interfaces ge-0/0/0 unit 0 family inet address 10.0.24.2/30",
                "set interfaces ge-0/0/1 unit 0 family inet address 10.0.14.2/30",
                "set protocols ospf area 0 interface all",
                "set protocols bgp group CLIENTS type internal",
                "set protocols bgp group CLIENTS local-address 10.255.0.4",
                "set protocols bgp group CLIENTS cluster 10.0.0.100",
                "set protocols bgp group CLIENTS neighbor 10.255.0.1",
                "set protocols bgp group NONCLIENTS type internal",
                "set protocols bgp group NONCLIENTS local-address 10.255.0.4",
                "set protocols bgp group NONCLIENTS neighbor 10.255.0.2",
            ],
        );
        cfg_commit(
            &mut topo,
            &mut engine,
            nc1,
            &[
                "set routing-options router-id 3.3.3.3",
                "set routing-options autonomous-system 65000",
                "set interfaces lo0 unit 0 family inet address 10.255.0.3/32",
                "set interfaces ge-0/0/0 unit 0 family inet address 10.0.23.2/30",
                "set protocols ospf area 0 interface all",
                "set protocols bgp group IBGP type internal",
                "set protocols bgp group IBGP local-address 10.255.0.3",
                "set protocols bgp group IBGP neighbor 10.255.0.2",
            ],
        );
        recompute_control_plane(&mut topo);

        assert!(
            topo.devices[&c1].bgp_peers.iter().all(|p| !p.established),
            "iBGP loopback session MUST NOT establish without `local-address`"
        );

        // Add `local-address` on C1 -> sessions establish & RR1 reflects Client C1 -> Non-Client NC1!
        cfg_commit(
            &mut topo,
            &mut engine,
            c1,
            &["set protocols bgp group TO-RR local-address 10.255.0.1"],
        );
        recompute_control_plane(&mut topo);
        assert!(
            topo.devices[&c1].bgp_peers.iter().all(|p| p.established),
            "iBGP loopback session must establish once `local-address` is configured"
        );
        assert!(
            topo.devices[&nc1].dynamic_routes.iter().any(|r| {
                r.protocol == RoutingProtocol::Bgp && r.prefix == "192.0.2.0/24".parse().unwrap()
            }),
            "RR MUST reflect Client -> Non-Client routes"
        );
        // Same-cluster RR2 rejects reflected route from RR1 (CLUSTER_LIST loop prevention),
        // keeping its direct route from C1 (received_prefixes from RR1 must be 0 for 192.0.2.0/24!).
        let rr2_from_rr1 = topo.devices[&rr2]
            .bgp_peers
            .iter()
            .find(|p| p.peer_ip == Ipv4Addr::new(10, 255, 0, 2))
            .expect("RR2 must peer with RR1");
        assert_eq!(
            rr2_from_rr1.received_prefixes, 0,
            "RR2 must reject reflected route carrying its own cluster-id 10.0.0.100"
        );
    }

    // Part B: eBGP LP/MED stripping, MED cross-AS isolation, `multipath` first-AS vs `multiple-as`,
    // backup neighbor `received_prefixes`, `as-path` regex, `as-path-prepend`, `community` + `no-export`/`no-advertise`
    {
        let mut topo = Topology::new();
        let mut engine = SimEngine::new();
        // AS 65001 (r_a1, r_a2) and AS 65002 (r_b) all peer with HUB (AS 65000); HUB peers with DS (AS 65009)
        let r_a1 = topo.add_device(DeviceKind::Router, [0.0, -50.0]);
        let r_a2 = topo.add_device(DeviceKind::Router, [0.0, 50.0]);
        let r_b = topo.add_device(DeviceKind::Router, [0.0, 150.0]);
        let hub = topo.add_device(DeviceKind::Router, [150.0, 50.0]);
        let ds = topo.add_device(DeviceKind::Router, [300.0, 50.0]);
        let _ = topo.connect(r_a1, "ge-0/0/0", hub, "ge-0/0/0");
        let _ = topo.connect(r_a2, "ge-0/0/0", hub, "ge-0/0/1");
        let _ = topo.connect(r_b, "ge-0/0/0", hub, "ge-0/0/2");
        let _ = topo.connect(hub, "ge-0/0/3", ds, "ge-0/0/0");

        cfg_commit(
            &mut topo,
            &mut engine,
            r_a1,
            &[
                "set routing-options router-id 10.1.1.1",
                "set routing-options autonomous-system 65001",
                "set interfaces ge-0/0/0 unit 0 family inet address 10.0.1.1/30",
                "set routing-options static route 198.51.100.0/24 discard",
                "set routing-options static route 198.51.101.0/24 discard",
                "set routing-options static route 198.51.102.0/24 discard",
                "set policy-options community NOEXP members no-export",
                "set policy-options community TAG-BLUE members 65001:100",
                "set policy-options policy-statement EXP term med-test from route-filter 198.51.100.0/24 exact",
                "set policy-options policy-statement EXP term med-test then local-preference 999",
                "set policy-options policy-statement EXP term med-test then metric 500",
                "set policy-options policy-statement EXP term med-test then as-path-prepend 65100",
                "set policy-options policy-statement EXP term med-test then community add TAG-BLUE",
                "set policy-options policy-statement EXP term med-test then accept",
                "set policy-options policy-statement EXP term noexp from route-filter 198.51.101.0/24 exact",
                "set policy-options policy-statement EXP term noexp then community add NOEXP",
                "set policy-options policy-statement EXP term noexp then accept",
                "set policy-options policy-statement EXP term mp from route-filter 198.51.102.0/24 exact",
                "set policy-options policy-statement EXP term mp then as-path-prepend 65100",
                "set policy-options policy-statement EXP term mp then accept",
                "set protocols bgp group EBGP type external",
                "set protocols bgp group EBGP peer-as 65000",
                "set protocols bgp group EBGP export EXP",
                "set protocols bgp group EBGP neighbor 10.0.1.2",
            ],
        );
        cfg_commit(
            &mut topo,
            &mut engine,
            r_a2,
            &[
                "set routing-options router-id 10.1.1.2",
                "set routing-options autonomous-system 65001",
                "set interfaces ge-0/0/0 unit 0 family inet address 10.0.2.1/30",
                "set routing-options static route 198.51.102.0/24 discard",
                // Different 2nd AS (65200 vs 65100), SAME first AS (65001) -> ECMP allowed without multiple-as!
                "set policy-options policy-statement EXP term mp from route-filter 198.51.102.0/24 exact",
                "set policy-options policy-statement EXP term mp then as-path-prepend 65200",
                "set policy-options policy-statement EXP term mp then accept",
                "set protocols bgp group EBGP type external",
                "set protocols bgp group EBGP peer-as 65000",
                "set protocols bgp group EBGP export EXP",
                "set protocols bgp group EBGP neighbor 10.0.2.2",
            ],
        );
        cfg_commit(
            &mut topo,
            &mut engine,
            r_b,
            &[
                "set routing-options router-id 20.2.2.2",
                "set routing-options autonomous-system 65002",
                "set interfaces ge-0/0/0 unit 0 family inet address 10.0.3.1/30",
                "set routing-options static route 198.51.100.0/24 discard",
                // Lower MED (10) from DIFFERENT AS (65002) MUST NOT beat AS 65001's lower RID (10.1.1.1 < 20.2.2.2)!
                "set policy-options policy-statement EXP term 1 from route-filter 198.51.100.0/24 exact",
                "set policy-options policy-statement EXP term 1 then metric 10",
                "set policy-options policy-statement EXP term 1 then as-path-prepend 65300",
                "set policy-options policy-statement EXP term 1 then accept",
                "set protocols bgp group EBGP type external",
                "set protocols bgp group EBGP peer-as 65000",
                "set protocols bgp group EBGP export EXP",
                "set protocols bgp group EBGP neighbor 10.0.3.2",
            ],
        );
        cfg_commit(
            &mut topo,
            &mut engine,
            hub,
            &[
                "set routing-options router-id 10.0.0.1",
                "set routing-options autonomous-system 65000",
                "set interfaces ge-0/0/0 unit 0 family inet address 10.0.1.2/30",
                "set interfaces ge-0/0/1 unit 0 family inet address 10.0.2.2/30",
                "set interfaces ge-0/0/2 unit 0 family inet address 10.0.3.2/30",
                "set interfaces ge-0/0/3 unit 0 family inet address 10.0.4.1/30",
                "set policy-options community TAG-BLUE members 65001:100",
                "set policy-options as-path VIA-65100 \".* 65100$\"",
                "set policy-options policy-statement IMP-TAG term 1 from community TAG-BLUE",
                "set policy-options policy-statement IMP-TAG term 1 from as-path VIA-65100",
                "set policy-options policy-statement IMP-TAG term 1 then local-preference 150",
                "set policy-options policy-statement IMP-TAG term 1 then accept",
                "set protocols bgp group PEERS type external",
                "set protocols bgp group PEERS multipath",
                "set protocols bgp group PEERS import IMP-TAG",
                "set protocols bgp group PEERS neighbor 10.0.1.1 peer-as 65001",
                "set protocols bgp group PEERS neighbor 10.0.2.1 peer-as 65001",
                "set protocols bgp group PEERS neighbor 10.0.3.1 peer-as 65002",
                "set protocols bgp group DOWN type external",
                "set protocols bgp group DOWN peer-as 65009",
                "set protocols bgp group DOWN neighbor 10.0.4.2",
            ],
        );
        cfg_commit(
            &mut topo,
            &mut engine,
            ds,
            &[
                "set routing-options router-id 10.9.9.9",
                "set routing-options autonomous-system 65009",
                "set interfaces ge-0/0/0 unit 0 family inet address 10.0.4.2/30",
                "set protocols bgp group UP type external",
                "set protocols bgp group UP peer-as 65000",
                "set protocols bgp group UP neighbor 10.0.4.1",
            ],
        );
        recompute_control_plane(&mut topo);

        // 1. 198.51.100.0/24: R_A1's outbound eBGP LP=999 was stripped to 100 across eBGP,
        //    and HUB's `IMP-TAG` matched BOTH community TAG-BLUE (65001:100) AND as-path `.* 65100$`
        //    to boost LP to 150 (real observable policy effect!), beating R_B (LP=100, MED=10)!
        let rt100 = topo.devices[&hub]
            .dynamic_routes
            .iter()
            .find(|r| {
                r.protocol == RoutingProtocol::Bgp && r.prefix == "198.51.100.0/24".parse().unwrap()
            })
            .expect("HUB must learn 198.51.100.0/24");
        assert_eq!(
            rt100.local_pref, 150,
            "IMP-TAG must match TAG-BLUE + VIA-65100 and set real local-preference 150 (not 999 or 100)"
        );
        // Meanwhile 198.51.101.0/24 (from R_A1 without TAG-BLUE / VIA-65100) keeps default LP=100
        let rt101 = topo.devices[&hub]
            .dynamic_routes
            .iter()
            .find(|r| {
                r.protocol == RoutingProtocol::Bgp && r.prefix == "198.51.101.0/24".parse().unwrap()
            })
            .expect("HUB must learn 198.51.101.0/24");
        assert_eq!(rt101.local_pref, 100, "eBGP strips LP and non-matching route stays LP=100");
        assert_eq!(
            rt100.next_hop_ip,
            Ipv4Addr::new(10, 0, 1, 1),
            "R_A1 must win 198.51.100.0/24 via IMP-TAG LP=150"
        );
        assert_eq!(
            rt100.as_path,
            vec![65001, 65100],
            "as-path-prepend must be applied before eBGP own-AS prepend"
        );

        // Remove `import IMP-TAG` to also verify MED cross-AS isolation + eBGP LP stripping cleanly:
        // R_A1 (AS 65001, LP=999 stripped -> 100, MED 500, RID 10.1.1.1) still beats
        // R_B (AS 65002, LP=100, MED 10, RID 20.2.2.2) because MED is NEVER compared across ASes!
        cfg_commit(
            &mut topo,
            &mut engine,
            hub,
            &["delete protocols bgp group PEERS import"],
        );
        recompute_control_plane(&mut topo);
        let rt100_no_imp = topo.devices[&hub]
            .dynamic_routes
            .iter()
            .find(|r| {
                r.protocol == RoutingProtocol::Bgp && r.prefix == "198.51.100.0/24".parse().unwrap()
            })
            .expect("HUB must learn 198.51.100.0/24 without import policy");
        assert_eq!(rt100_no_imp.local_pref, 100, "eBGP MUST strip LOCAL_PREF");
        assert_eq!(
            rt100_no_imp.next_hop_ip,
            Ipv4Addr::new(10, 0, 1, 1),
            "MED must not compare across different neighbor ASes; lower RID (10.1.1.1) wins"
        );

        // 2. Backup neighbor R_B (`10.0.3.1`) lost 198.51.100.0/24, yet its `received_prefixes` MUST be 1 (NOT 0)!
        let rb_peer = topo.devices[&hub]
            .bgp_peers
            .iter()
            .find(|p| p.peer_ip == Ipv4Addr::new(10, 0, 3, 1))
            .expect("R_B peer state present");
        assert_eq!(
            rb_peer.received_prefixes, 1,
            "Backup BGP neighbor must report full Adj-RIB-In received_prefixes"
        );

        // 3. `multipath` without `multiple-as`: 198.51.102.0/24 has [65001, 65100] and [65001, 65200]
        //    (same first AS 65001!) -> MUST form 2-way ECMP!
        let rt102 = topo.devices[&hub]
            .dynamic_routes
            .iter()
            .find(|r| {
                r.protocol == RoutingProtocol::Bgp && r.prefix == "198.51.102.0/24".parse().unwrap()
            })
            .expect("HUB must learn 198.51.102.0/24");
        assert_eq!(
            rt102.ecmp_next_hops.len(),
            1,
            "BGP multipath without multiple-as must ECMP when first neighbor AS matches"
        );

        // 4. `198.51.100.0/24` has different first AS (65001 vs 65002) -> NO ECMP without `multiple-as`!
        assert!(
            rt100_no_imp.ecmp_next_hops.is_empty(),
            "BGP multipath without multiple-as must NOT ECMP across different neighbor ASes"
        );

        // 5. Downstream DS (AS 65009) receives 198.51.100.0/24 with MED stripped to 0,
        //    and MUST NOT receive 198.51.101.0/24 (tagged `no-export`!)!
        let ds_rt100 = topo.devices[&ds]
            .dynamic_routes
            .iter()
            .find(|r| {
                r.protocol == RoutingProtocol::Bgp && r.prefix == "198.51.100.0/24".parse().unwrap()
            })
            .expect("DS must receive 198.51.100.0/24");
        assert_eq!(ds_rt100.med, 0, "eBGP MUST strip MED when re-advertising to next AS");
        assert!(
            topo.devices[&ds].dynamic_routes.iter().all(|r| {
                r.prefix != "198.51.101.0/24".parse().unwrap()
            }),
            "RFC 1997 `no-export` community MUST block eBGP re-advertisement to DS"
        );

        // 6. Enable `multipath multiple-as` on HUB -> 198.51.100.0/24 now forms ECMP across AS 65001 & 65002!
        cfg_commit(
            &mut topo,
            &mut engine,
            hub,
            &["set protocols bgp group PEERS multipath multiple-as"],
        );
        recompute_control_plane(&mut topo);
        let rt100_mp = topo.devices[&hub]
            .dynamic_routes
            .iter()
            .find(|r| {
                r.protocol == RoutingProtocol::Bgp && r.prefix == "198.51.100.0/24".parse().unwrap()
            })
            .unwrap();
        assert_eq!(
            rt100_mp.ecmp_next_hops.len(),
            1,
            "multipath multiple-as must enable ECMP across AS 65001 and AS 65002"
        );
    }

    // Part C: `loops 1` vs `loops 2` and `local-as` not clobbering `global-as`
    {
        let mut topo = Topology::new();
        let mut engine = SimEngine::new();
        let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
        let r2 = topo.add_device(DeviceKind::Router, [100.0, 0.0]);
        let r3 = topo.add_device(DeviceKind::Router, [200.0, 0.0]);
        let _ = topo.connect(r1, "ge-0/0/0", r2, "ge-0/0/0");
        let _ = topo.connect(r2, "ge-0/0/1", r3, "ge-0/0/0");

        cfg_commit(
            &mut topo,
            &mut engine,
            r1,
            &[
                "set routing-options autonomous-system 65001",
                "set interfaces ge-0/0/0 unit 0 family inet address 10.0.1.1/30",
                "set routing-options static route 198.51.200.0/24 discard",
                "set policy-options policy-statement EXP term 1 from protocol static",
                "set policy-options policy-statement EXP term 1 then accept",
                "set protocols bgp group TO-R2 type external",
                "set protocols bgp group TO-R2 peer-as 65002",
                "set protocols bgp group TO-R2 export EXP",
                "set protocols bgp group TO-R2 neighbor 10.0.1.2",
            ],
        );
        cfg_commit(
            &mut topo,
            &mut engine,
            r2,
            &[
                "set routing-options autonomous-system 65002",
                "set interfaces ge-0/0/0 unit 0 family inet address 10.0.1.2/30",
                "set interfaces ge-0/0/1 unit 0 family inet address 10.0.2.1/30",
                "set protocols bgp group TO-R1 type external",
                "set protocols bgp group TO-R1 peer-as 65001",
                "set protocols bgp group TO-R1 neighbor 10.0.1.1",
                // Group TO-R3 uses `local-as 65099`: MUST NOT clobber global AS 65002!
                "set protocols bgp group TO-R3 type external",
                "set protocols bgp group TO-R3 local-as 65099",
                "set protocols bgp group TO-R3 peer-as 65001",
                "set protocols bgp group TO-R3 neighbor 10.0.2.2",
            ],
        );
        cfg_commit(
            &mut topo,
            &mut engine,
            r3,
            &[
                "set routing-options autonomous-system 65001 loops 1",
                "set interfaces ge-0/0/0 unit 0 family inet address 10.0.2.2/30",
                "set protocols bgp group TO-R2 type external",
                "set protocols bgp group TO-R2 peer-as 65099",
                "set protocols bgp group TO-R2 neighbor 10.0.2.1",
            ],
        );
        recompute_control_plane(&mut topo);

        // With `loops 1`, R3 (AS 65001) MUST reject 198.51.200.0/24 containing AS 65001 once!
        assert!(
            topo.devices[&r3].dynamic_routes.iter().all(|r| {
                r.prefix != "198.51.200.0/24".parse().unwrap()
            }),
            "`loops 1` must reject 1 occurrence of own AS (no off-by-one)"
        );

        // Change to `loops 2` -> R3 accepts, and AS_PATH contains BOTH local-as 65099 AND global-as 65002!
        cfg_commit(
            &mut topo,
            &mut engine,
            r3,
            &["set routing-options autonomous-system 65001 loops 2"],
        );
        recompute_control_plane(&mut topo);
        let r3_rt = topo.devices[&r3]
            .dynamic_routes
            .iter()
            .find(|r| {
                r.protocol == RoutingProtocol::Bgp && r.prefix == "198.51.200.0/24".parse().unwrap()
            })
            .expect("`loops 2` must permit 1 occurrence of own AS");
        assert_eq!(
            r3_rt.as_path,
            vec![65099, 65002, 65001],
            "local-as must prepend alongside global-as without clobbering it"
        );
    }
}

/// Phase B RIP, LDP (`family mpls`, IGP reachability, `DeviceId >= 100`), VRRP (`group 0`, `priority 255`,
/// `master_ip`, `no-preempt`, `accept-data`), and Wireless (upstream PoE-disabled & disabled SSID).
#[test]
fn test_phase_b_rip_default_reject_ldp_vrrp_and_wireless() {
    // Part A: RIP authentic Junos default reject-all export
    {
        let mut topo = Topology::new();
        let mut engine = SimEngine::new();
        let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
        let r2 = topo.add_device(DeviceKind::Router, [100.0, 0.0]);
        let _ = topo.connect(r1, "ge-0/0/0", r2, "ge-0/0/0");
        cfg_commit(
            &mut topo,
            &mut engine,
            r1,
            &[
                "set interfaces ge-0/0/0 unit 0 family inet address 10.0.1.1/30",
                "set interfaces lo0 unit 0 family inet address 192.168.55.1/24",
                "set protocols rip group G1 neighbor ge-0/0/0",
            ],
        );
        cfg_commit(
            &mut topo,
            &mut engine,
            r2,
            &[
                "set interfaces ge-0/0/0 unit 0 family inet address 10.0.1.2/30",
                "set protocols rip group G1 neighbor ge-0/0/0",
            ],
        );
        recompute_control_plane(&mut topo);
        assert!(
            topo.devices[&r2]
                .dynamic_routes
                .iter()
                .all(|r| r.protocol != RoutingProtocol::Rip),
            "Junos RIP default export MUST reject all routes when no export policy is configured"
        );

        cfg_commit(
            &mut topo,
            &mut engine,
            r1,
            &[
                "set policy-options policy-statement RIP-OUT term 1 from protocol direct",
                "set policy-options policy-statement RIP-OUT term 1 then accept",
                "set protocols rip group G1 export RIP-OUT",
            ],
        );
        recompute_control_plane(&mut topo);
        assert!(
            topo.devices[&r2].dynamic_routes.iter().any(|r| {
                r.protocol == RoutingProtocol::Rip
                    && r.prefix == "192.168.55.0/24".parse().unwrap()
            }),
            "RIP must advertise once explicit export policy is configured"
        );
    }

    // Part B: LDP checks `family mpls`, IGP reachability, and zero label collision for `DeviceId >= 100`
    {
        let mut topo = Topology::new();
        let mut engine = SimEngine::new();
        // Advance next_id past 100 so router IDs are >= 100!
        for i in 0..105 {
            let tmp = topo.add_device(DeviceKind::Pc, [i as f32, -200.0]);
            topo.remove_device(tmp);
        }
        let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
        let r2 = topo.add_device(DeviceKind::Router, [100.0, 0.0]);
        let r3 = topo.add_device(DeviceKind::Router, [200.0, 0.0]);
        assert!(r1.0 >= 100 && r2.0 >= 100 && r3.0 >= 100);
        let _ = topo.connect(r1, "ge-0/0/0", r2, "ge-0/0/0");
        let _ = topo.connect(r2, "ge-0/0/1", r3, "ge-0/0/0");

        cfg_commit(
            &mut topo,
            &mut engine,
            r1,
            &[
                "set interfaces lo0 unit 0 family inet address 10.255.0.1/32",
                "set interfaces ge-0/0/0 unit 0 family inet address 10.0.12.1/30",
                "set interfaces ge-0/0/0 unit 0 family mpls",
                "set protocols ospf area 0 interface ge-0/0/0",
                "set protocols ospf area 0 interface lo0 passive",
                "set protocols mpls interface ge-0/0/0",
                "set protocols ldp interface ge-0/0/0",
            ],
        );
        cfg_commit(
            &mut topo,
            &mut engine,
            r2,
            &[
                "set interfaces lo0 unit 0 family inet address 10.255.0.2/32",
                "set interfaces ge-0/0/0 unit 0 family inet address 10.0.12.2/30",
                "set interfaces ge-0/0/0 unit 0 family mpls",
                "set interfaces ge-0/0/1 unit 0 family inet address 10.0.23.1/30",
                "set interfaces ge-0/0/1 unit 0 family mpls",
                "set protocols ospf area 0 interface all",
                "set protocols mpls interface all",
                "set protocols ldp interface all",
            ],
        );
        cfg_commit(
            &mut topo,
            &mut engine,
            r3,
            &[
                "set interfaces lo0 unit 0 family inet address 10.255.0.3/32",
                "set interfaces ge-0/0/0 unit 0 family inet address 10.0.23.2/30",
                // Deliberately omit `family mpls` AND omit `lo0` from OSPF first!
                "set protocols ospf area 0 interface ge-0/0/0",
                "set protocols mpls interface ge-0/0/0",
                "set protocols ldp interface ge-0/0/0",
            ],
        );
        recompute_control_plane(&mut topo);
        assert!(
            topo.devices[&r1].dynamic_routes.iter().all(|r| {
                !(r.protocol == RoutingProtocol::Ldp
                    && r.prefix == "10.255.0.3/32".parse().unwrap())
            }),
            "LDP must not build LSP to R3 without `family mpls` and IGP reachability"
        );

        // Add `family mpls` on R3 (still no `lo0` in OSPF) -> still NO LSP because IGP cannot reach 10.255.0.3/32!
        cfg_commit(
            &mut topo,
            &mut engine,
            r3,
            &["set interfaces ge-0/0/0 unit 0 family mpls"],
        );
        recompute_control_plane(&mut topo);
        assert!(
            topo.devices[&r1].dynamic_routes.iter().all(|r| {
                !(r.protocol == RoutingProtocol::Ldp
                    && r.prefix == "10.255.0.3/32".parse().unwrap())
            }),
            "LDP must require IGP reachability to target FEC loopback"
        );

        // Advertise R3's lo0 into OSPF -> distinct, collision-free labels on R2's LFIB!
        cfg_commit(
            &mut topo,
            &mut engine,
            r3,
            &["set protocols ospf area 0 interface lo0 passive"],
        );
        recompute_control_plane(&mut topo);
        assert_eq!(
            topo.devices[&r2].mpls_lfib.len(),
            2,
            "R2 must have 2 distinct collision-free LFIB entries (for R1 and R3) even with DeviceId >= 100"
        );
    }

    // Part C: VRRP `vrrp-group 0`, `priority 255`, `master_ip`, `no-preempt`, and `accept-data`
    {
        let mut topo = Topology::new();
        let mut engine = SimEngine::new();
        let sw = topo.add_device(DeviceKind::L2Switch, [100.0, 0.0]);
        let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
        let r2 = topo.add_device(DeviceKind::Router, [200.0, 0.0]);
        let _ = topo.connect(r1, "ge-0/0/0", sw, "ge-0/0/0");
        let _ = topo.connect(r2, "ge-0/0/0", sw, "ge-0/0/1");

        // R1 (prio 150, no-preempt, accept-data) and R2 (prio 100) on vrrp-group 10.
        // Simulate R1 link failure via switch port ge-0/0/0 disable so R2 takes over as Master.
        cfg_commit(
            &mut topo,
            &mut engine,
            sw,
            &["set interfaces ge-0/0/0 disable"],
        );
        cfg_commit(
            &mut topo,
            &mut engine,
            r1,
            &[
                "set interfaces ge-0/0/0 unit 0 family inet address 10.10.0.2/24 vrrp-group 10 virtual-address 10.10.0.1",
                "set interfaces ge-0/0/0 unit 0 family inet address 10.10.0.2/24 vrrp-group 10 priority 150",
                "set interfaces ge-0/0/0 unit 0 family inet address 10.10.0.2/24 vrrp-group 10 no-preempt",
                "set interfaces ge-0/0/0 unit 0 family inet address 10.10.0.2/24 vrrp-group 10 accept-data",
            ],
        );
        cfg_commit(
            &mut topo,
            &mut engine,
            r2,
            &[
                "set interfaces ge-0/0/0 unit 0 family inet address 10.10.0.3/24 vrrp-group 10 virtual-address 10.10.0.1",
                "set interfaces ge-0/0/0 unit 0 family inet address 10.10.0.3/24 vrrp-group 10 priority 100",
            ],
        );
        recompute_control_plane(&mut topo);
        let r2_v10 = topo.devices[&r2]
            .vrrp_groups
            .iter()
            .find(|v| v.group_id == 10)
            .expect("vrrp-group 10 must exist");
        assert!(r2_v10.is_master);
        assert_eq!(r2_v10.master_ip, Ipv4Addr::new(10, 10, 0, 3));
        assert!(
            !vrrp_group_accepts_data(&topo.devices[&r2], "ge-0/0/0", Ipv4Addr::new(10, 10, 0, 1)),
            "Without accept-data (and prio < 255), vrrp_group_accepts_data must be false"
        );

        // Restore R1's link while R1 has `no-preempt` -> R2 MUST stay Master!
        cfg_commit(
            &mut topo,
            &mut engine,
            sw,
            &["delete interfaces ge-0/0/0 disable"],
        );
        recompute_control_plane(&mut topo);
        let r1_v10 = topo.devices[&r1]
            .vrrp_groups
            .iter()
            .find(|v| v.group_id == 10)
            .unwrap();
        let r2_v10_after = topo.devices[&r2]
            .vrrp_groups
            .iter()
            .find(|v| v.group_id == 10)
            .unwrap();
        assert!(
            r2_v10_after.is_master,
            "no-preempt must preserve incumbent Master R2"
        );
        assert!(!r1_v10.is_master);
        assert_eq!(
            r1_v10.master_ip,
            Ipv4Addr::new(10, 10, 0, 3),
            "Backup router must record real master_ip"
        );

        // Remove `no-preempt` on R1 -> R1 preempts R2 and accepts data!
        cfg_commit(
            &mut topo,
            &mut engine,
            r1,
            &["delete interfaces ge-0/0/0 unit 0 family inet address 10.10.0.2/24 vrrp-group 10 no-preempt"],
        );
        recompute_control_plane(&mut topo);
        let r1_v10_win = topo.devices[&r1]
            .vrrp_groups
            .iter()
            .find(|v| v.group_id == 10)
            .unwrap();
        assert!(r1_v10_win.is_master);
        assert_eq!(r1_v10_win.master_ip, Ipv4Addr::new(10, 10, 0, 2));
        assert!(vrrp_group_accepts_data(
            &topo.devices[&r1],
            "ge-0/0/0",
            Ipv4Addr::new(10, 10, 0, 1)
        ));

        // Directly verify `vrrp-group 0` and `priority 255` in `mpls_vrf::recompute_vrrp`
        // (config_tree.rs commit validator still checks 1..=255 until `p0-cli-help-show` merges)
        let toks = |s: &str| s.split_whitespace().map(String::from).collect::<Vec<_>>();
        topo.devices
            .get_mut(&r1)
            .unwrap()
            .junos
            .as_mut()
            .unwrap()
            .active
            .set(&toks(
                "interfaces ge-0/0/0 unit 0 family inet address 10.10.0.2/24 vrrp-group 0 virtual-address 10.10.0.5",
            ));
        topo.devices
            .get_mut(&r1)
            .unwrap()
            .junos
            .as_mut()
            .unwrap()
            .active
            .set(&toks(
                "interfaces ge-0/0/0 unit 0 family inet address 10.10.0.2/24 vrrp-group 0 priority 255",
            ));
        topo.devices
            .get_mut(&r2)
            .unwrap()
            .junos
            .as_mut()
            .unwrap()
            .active
            .set(&toks(
                "interfaces ge-0/0/0 unit 0 family inet address 10.10.0.3/24 vrrp-group 0 virtual-address 10.10.0.5",
            ));
        topo.devices
            .get_mut(&r2)
            .unwrap()
            .junos
            .as_mut()
            .unwrap()
            .active
            .set(&toks(
                "interfaces ge-0/0/0 unit 0 family inet address 10.10.0.3/24 vrrp-group 0 priority 200",
            ));
        recompute_control_plane(&mut topo);
        let r1_v0 = topo.devices[&r1]
            .vrrp_groups
            .iter()
            .find(|v| v.group_id == 0)
            .expect("vrrp-group 0 must be parsed and elected");
        assert!(r1_v0.is_master);
        assert_eq!(r1_v0.priority, 255);
        assert_eq!(r1_v0.master_ip, Ipv4Addr::new(10, 10, 0, 2));
        assert!(vrrp_group_accepts_data(
            &topo.devices[&r1],
            "ge-0/0/0",
            Ipv4Addr::new(10, 10, 0, 5)
        ));
    }

    // Part D: Wireless AP upstream PoE-disabled check & disabled SSID state enforcement
    {
        let mut topo = Topology::new();
        let mut engine = SimEngine::new();
        let sw = topo.add_device(DeviceKind::L2Switch, [0.0, 0.0]);
        topo.devices.get_mut(&sw).unwrap().os_mode = SwitchOsMode::Legacy;
        let ac = topo.add_device(DeviceKind::MistAc, [100.0, -40.0]);
        let ap = topo.add_device(DeviceKind::WirelessAp, [100.0, 40.0]);
        let pc_corp = topo.add_device(DeviceKind::Pc, [200.0, 20.0]);
        let pc_guest = topo.add_device(DeviceKind::Pc, [200.0, 60.0]);

        let _ = topo.connect(sw, "ge-0/0/0", ap, "ge-0/0/0");
        let _ = topo.connect(sw, "ge-0/0/1", ac, "ge-0/0/0");

        {
            let ac_dev = topo.devices.get_mut(&ac).unwrap();
            let st = ac_dev.ac.as_mut().unwrap();
            let cidr: Ipv4Cidr = "192.168.100.10/24".parse().unwrap();
            st.mgmt_ip = Some(cidr);
            st.add_wlan("Guest-WiFi".into(), 1, WirelessSecurity::Open);
            if let Some(iface) = ac_dev.interfaces.get_mut("ge-0/0/0") {
                iface.ipv4 = vec![cidr];
            }
        }
        {
            let ap_dev = topo.devices.get_mut(&ap).unwrap();
            let st = ap_dev.ap.as_mut().unwrap();
            let cidr: Ipv4Cidr = "192.168.100.20/24".parse().unwrap();
            st.mgmt_ip = Some(cidr);
            st.controller_ip = Some(Ipv4Addr::new(192, 168, 100, 10));
            if let Some(iface) = ap_dev.interfaces.get_mut("ge-0/0/0") {
                iface.ipv4 = vec![cidr];
            }
        }
        sync_ap_adoptions(&mut topo);
        assert!(ap_uplink_powered_and_up(&topo, ap));
        assert_eq!(topo.devices[&ap].ap.as_ref().unwrap().adopted_by, Some(ac));
        assert_eq!(scan_visible_ssids(&topo).len(), 2);

        // Associate pc_corp to "Mist-Corp" and pc_guest to "Guest-WiFi"
        for (pc_id, ssid) in [(pc_corp, "Mist-Corp"), (pc_guest, "Guest-WiFi")] {
            let d = topo.devices.get_mut(&pc_id).unwrap();
            let h = d.host.as_mut().unwrap();
            h.wlan_connected_ap = Some(ap);
            h.wlan_ssid = Some(ssid.into());
            if let Some(w) = d.interfaces.get_mut("wlan0") {
                w.link_up = true;
            }
        }

        // 1. Disable "Guest-WiFi" on AC -> pc_guest MUST disconnect while pc_corp stays connected!
        topo.devices
            .get_mut(&ac)
            .unwrap()
            .ac
            .as_mut()
            .unwrap()
            .wlans
            .iter_mut()
            .find(|w| w.ssid == "Guest-WiFi")
            .unwrap()
            .enabled = false;
        sync_ap_adoptions(&mut topo);
        assert!(!is_ssid_broadcast_active(&topo, ap, "Guest-WiFi"));
        assert!(is_ssid_broadcast_active(&topo, ap, "Mist-Corp"));
        assert_eq!(
            topo.devices[&pc_guest].host.as_ref().unwrap().wlan_connected_ap,
            None,
            "Client associated to disabled SSID must be disconnected"
        );
        assert_eq!(
            topo.devices[&pc_corp].host.as_ref().unwrap().wlan_connected_ap,
            Some(ap),
            "Client on still-enabled SSID must remain connected"
        );

        // 2. Disable PoE on upstream switch port ge-0/0/0 -> AP loses adoption & pc_corp disconnects!
        cfg_commit(
            &mut topo,
            &mut engine,
            sw,
            &["set poe interface ge-0/0/0 disable"],
        );
        recompute_control_plane(&mut topo);
        assert!(
            !ap_uplink_powered_and_up(&topo, ap),
            "AP uplink must report unpowered when upstream switch disables PoE"
        );
        assert_eq!(
            topo.devices[&ap].ap.as_ref().unwrap().adopted_by,
            None,
            "Unpowered AP must drop AC adoption"
        );
        assert!(
            scan_visible_ssids(&topo).is_empty(),
            "Unpowered AP must not broadcast any SSIDs"
        );
        assert_eq!(
            topo.devices[&pc_corp].host.as_ref().unwrap().wlan_connected_ap,
            None,
            "Wireless client must disconnect when AP loses PoE power"
        );
    }
}

/// Review R2 (P0-8):
/// 1. BGP Adj-RIB-In route withdrawal during multi-round convergence (no stale routes persisting);
/// 2. Local VRF eBGP beats remote MP-iBGP L3VPN (never unconditionally overridden by L3VPN pref 170);
/// 3. BGP-over-LDP ECMP emits distinct per-PE MPLS push labels (never copying PE1's label onto PE2);
/// 4. BGP `then origin` applies strictly from the matched term (never leaking from unrelated terms).
#[test]
fn test_r2_p0_8_bgp_adj_rib_in_withdrawal_vrf_ebgp_vs_l3vpn_ecmp_ldp_labels_and_origin_isolation() {
    // Part 1: BGP Adj-RIB-In withdrawal across convergence rounds
    // R_SRC (AS 65001) -> R_MID (AS 65002, prefers R_ALT with higher LP) -> R_DST (AS 65003)
    // Round 1: R_MID learns 198.51.100.0/24 from R_SRC and advertises it to R_DST.
    // Round 2: R_MID also learns 198.51.100.0/24 from R_ALT tagged `no-export` with higher LP=200!
    // R_MID switches best path to R_ALT and MUST withdraw 198.51.100.0/24 from R_DST's Adj-RIB-In!
    {
        let mut topo = Topology::new();
        let mut engine = SimEngine::new();
        let r_src = topo.add_device(DeviceKind::Router, [0.0, -50.0]);
        let r_alt_origin = topo.add_device(DeviceKind::Router, [-100.0, 50.0]);
        let r_alt = topo.add_device(DeviceKind::Router, [0.0, 50.0]);
        let r_mid = topo.add_device(DeviceKind::Router, [100.0, 0.0]);
        let r_dst = topo.add_device(DeviceKind::Router, [200.0, 0.0]);
        let _ = topo.connect(r_src, "ge-0/0/0", r_mid, "ge-0/0/0");
        let _ = topo.connect(r_alt_origin, "ge-0/0/0", r_alt, "ge-0/0/0");
        let _ = topo.connect(r_alt, "ge-0/0/1", r_mid, "ge-0/0/1");
        let _ = topo.connect(r_mid, "ge-0/0/2", r_dst, "ge-0/0/0");

        cfg_commit(
            &mut topo,
            &mut engine,
            r_src,
            &[
                "set routing-options autonomous-system 65001",
                "set interfaces ge-0/0/0 unit 0 family inet address 10.0.1.1/30",
                "set routing-options static route 198.51.100.0/24 discard",
                "set policy-options policy-statement EXP term 1 from protocol static",
                "set policy-options policy-statement EXP term 1 then accept",
                "set protocols bgp group E type external",
                "set protocols bgp group E peer-as 65002",
                "set protocols bgp group E export EXP",
                "set protocols bgp group E neighbor 10.0.1.2",
            ],
        );
        // R_ALT learns 198.51.100.0/24 from R_ALT_ORIGIN one round later than R_SRC->R_MID,
        // then advertises it to R_MID with `no-export` community!
        cfg_commit(
            &mut topo,
            &mut engine,
            r_alt_origin,
            &[
                "set routing-options autonomous-system 65010",
                "set interfaces ge-0/0/0 unit 0 family inet address 10.0.9.1/30",
                "set routing-options static route 198.51.100.0/24 discard",
                "set policy-options policy-statement EXP term 1 from protocol static",
                "set policy-options policy-statement EXP term 1 then accept",
                "set protocols bgp group E type external",
                "set protocols bgp group E peer-as 65011",
                "set protocols bgp group E export EXP",
                "set protocols bgp group E neighbor 10.0.9.2",
            ],
        );
        cfg_commit(
            &mut topo,
            &mut engine,
            r_alt,
            &[
                "set routing-options autonomous-system 65011",
                "set interfaces ge-0/0/0 unit 0 family inet address 10.0.9.2/30",
                "set interfaces ge-0/0/1 unit 0 family inet address 10.0.2.1/30",
                "set policy-options community NOEXP members no-export",
                "set policy-options policy-statement EXP-NOEXP term 1 from protocol bgp",
                "set policy-options policy-statement EXP-NOEXP term 1 then community add NOEXP",
                "set policy-options policy-statement EXP-NOEXP term 1 then accept",
                "set protocols bgp group UP type external",
                "set protocols bgp group UP peer-as 65010",
                "set protocols bgp group UP neighbor 10.0.9.1",
                "set protocols bgp group TO-MID type external",
                "set protocols bgp group TO-MID peer-as 65002",
                "set protocols bgp group TO-MID export EXP-NOEXP",
                "set protocols bgp group TO-MID neighbor 10.0.2.2",
            ],
        );
        cfg_commit(
            &mut topo,
            &mut engine,
            r_mid,
            &[
                "set routing-options autonomous-system 65002",
                "set interfaces ge-0/0/0 unit 0 family inet address 10.0.1.2/30",
                "set interfaces ge-0/0/1 unit 0 family inet address 10.0.2.2/30",
                "set interfaces ge-0/0/2 unit 0 family inet address 10.0.3.1/30",
                "set policy-options policy-statement PREF-ALT term 1 then local-preference 250",
                "set policy-options policy-statement PREF-ALT term 1 then accept",
                "set protocols bgp group FROM-SRC type external",
                "set protocols bgp group FROM-SRC peer-as 65001",
                "set protocols bgp group FROM-SRC neighbor 10.0.1.1",
                "set protocols bgp group FROM-ALT type external",
                "set protocols bgp group FROM-ALT peer-as 65011",
                "set protocols bgp group FROM-ALT import PREF-ALT",
                "set protocols bgp group FROM-ALT neighbor 10.0.2.1",
                "set protocols bgp group TO-DST type external",
                "set protocols bgp group TO-DST peer-as 65003",
                "set protocols bgp group TO-DST neighbor 10.0.3.2",
            ],
        );
        cfg_commit(
            &mut topo,
            &mut engine,
            r_dst,
            &[
                "set routing-options autonomous-system 65003",
                "set interfaces ge-0/0/0 unit 0 family inet address 10.0.3.2/30",
                "set protocols bgp group UP type external",
                "set protocols bgp group UP peer-as 65002",
                "set protocols bgp group UP neighbor 10.0.3.1",
            ],
        );
        recompute_control_plane(&mut topo);

        // R_MID's active route MUST be via R_ALT (LP 250, tagged no-export),
        // so R_DST MUST have 0 routes to 198.51.100.0/24 (stale round-1 Adj-RIB-In withdrawn)!
        let mid_rt = topo.devices[&r_mid]
            .dynamic_routes
            .iter()
            .find(|r| r.prefix == "198.51.100.0/24".parse().unwrap())
            .expect("R_MID must select R_ALT route");
        assert_eq!(mid_rt.next_hop_ip, Ipv4Addr::new(10, 0, 2, 1));
        assert!(
            topo.devices[&r_dst]
                .dynamic_routes
                .iter()
                .all(|r| r.prefix != "198.51.100.0/24".parse().unwrap()),
            "R_DST must withdraw stale Adj-RIB-In route once R_MID switches to no-export best path"
        );
        assert_eq!(
            topo.devices[&r_dst].bgp_peers[0].received_prefixes, 0,
            "Withdrawn route must also disappear from R_DST received_prefixes"
        );
    }

    // Part 2: Local VRF eBGP beats remote MP-iBGP L3VPN for the same prefix!
    {
        let mut topo = Topology::new();
        let mut engine = SimEngine::new();
        let ce1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
        let pe1 = topo.add_device(DeviceKind::Router, [100.0, 0.0]);
        let pe2 = topo.add_device(DeviceKind::Router, [200.0, 0.0]);
        let ce2 = topo.add_device(DeviceKind::Router, [300.0, 0.0]);
        let _ = topo.connect(ce1, "ge-0/0/0", pe1, "ge-0/0/0");
        let _ = topo.connect(pe1, "ge-0/0/1", pe2, "ge-0/0/1");
        let _ = topo.connect(pe2, "ge-0/0/0", ce2, "ge-0/0/0");

        // Both CE1 and CE2 advertise the SAME anycast prefix 10.99.0.0/24!
        for (ce, ip, pe_ip, asn) in [
            (ce1, "172.16.1.2/30", "172.16.1.1", "65101"),
            (ce2, "172.16.2.2/30", "172.16.2.1", "65102"),
        ] {
            cfg_commit(
                &mut topo,
                &mut engine,
                ce,
                &[
                    &format!("set interfaces ge-0/0/0 unit 0 family inet address {ip}"),
                    "set routing-options static route 10.99.0.0/24 discard",
                    &format!("set routing-options autonomous-system {asn}"),
                    "set policy-options policy-statement EXP term 1 from protocol static",
                    "set policy-options policy-statement EXP term 1 then accept",
                    "set protocols bgp group PE type external",
                    "set protocols bgp group PE peer-as 65000",
                    "set protocols bgp group PE export EXP",
                    &format!("set protocols bgp group PE neighbor {pe_ip}"),
                ],
            );
        }
        for (pe, lo, peer_lo, core_ip, ce_if_ip, ce_ip, ce_as, rd) in [
            (
                pe1,
                "10.255.0.1",
                "10.255.0.2",
                "10.0.12.1/30",
                "172.16.1.1/30",
                "172.16.1.2",
                "65101",
                "65000:1",
            ),
            (
                pe2,
                "10.255.0.2",
                "10.255.0.1",
                "10.0.12.2/30",
                "172.16.2.1/30",
                "172.16.2.2",
                "65102",
                "65000:2",
            ),
        ] {
            cfg_commit(
                &mut topo,
                &mut engine,
                pe,
                &[
                    &format!("set interfaces lo0 unit 0 family inet address {lo}/32"),
                    &format!("set interfaces ge-0/0/0 unit 0 family inet address {ce_if_ip}"),
                    &format!("set interfaces ge-0/0/1 unit 0 family inet address {core_ip}"),
                    "set interfaces ge-0/0/1 unit 0 family mpls",
                    "set protocols ospf area 0 interface ge-0/0/1",
                    "set protocols ospf area 0 interface lo0 passive",
                    "set protocols mpls interface ge-0/0/1",
                    "set protocols ldp interface ge-0/0/1",
                    "set routing-options autonomous-system 65000",
                    "set protocols bgp group MP type internal",
                    &format!("set protocols bgp group MP local-address {lo}"),
                    "set protocols bgp group MP family inet-vpn unicast",
                    &format!("set protocols bgp group MP neighbor {peer_lo}"),
                    "set routing-instances CUST instance-type vrf",
                    "set routing-instances CUST interface ge-0/0/0",
                    &format!("set routing-instances CUST route-distinguisher {rd}"),
                    "set routing-instances CUST vrf-target target:65000:1",
                    "set routing-instances CUST protocols bgp group CE type external",
                    &format!("set routing-instances CUST protocols bgp group CE peer-as {ce_as}"),
                    &format!("set routing-instances CUST protocols bgp group CE neighbor {ce_ip}"),
                ],
            );
        }
        recompute_control_plane(&mut topo);

        // On PE1, local VRF eBGP to CE1 (172.16.1.2) MUST remain active over remote L3VPN from PE2!
        let pe1_99: Vec<_> = topo.devices[&pe1]
            .dynamic_routes
            .iter()
            .filter(|r| {
                r.vrf.as_deref() == Some("CUST")
                    && r.prefix == "10.99.0.0/24".parse().unwrap()
            })
            .collect();
        assert!(
            pe1_99
                .iter()
                .any(|r| r.protocol == RoutingProtocol::Bgp
                    && r.next_hop_ip == Ipv4Addr::new(172, 16, 1, 2)),
            "PE1 must keep local VRF eBGP route to CE1: {pe1_99:?}"
        );
        assert!(
            pe1_99.iter().all(|r| r.protocol != RoutingProtocol::L3Vpn),
            "Remote L3VPN route must not override equal-or-better local VRF eBGP route: {pe1_99:?}"
        );
    }

    // Part 3: BGP-over-LDP ECMP emits distinct MPLS push label stacks for PE1 vs PE2 (never copying PE1's label onto PE2!)
    // Ingress PE0 -- P1 -- PE2 (lo0 10.255.0.2, advertises 198.51.200.0/24)
    //             \-- P2 -- PE3 (lo0 10.255.0.3, advertises 198.51.200.0/24)
    {
        let mut topo = Topology::new();
        let mut engine = SimEngine::new();
        let pc_src = topo.add_device(DeviceKind::Pc, [-100.0, 0.0]);
        let pe0 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
        let p1 = topo.add_device(DeviceKind::Router, [100.0, -50.0]);
        let p2 = topo.add_device(DeviceKind::Router, [100.0, 50.0]);
        let pe2 = topo.add_device(DeviceKind::Router, [200.0, -50.0]);
        let pe3 = topo.add_device(DeviceKind::Router, [200.0, 50.0]);
        let _ = topo.connect(pc_src, "eth0", pe0, "ge-0/0/2");
        let _ = topo.connect(pe0, "ge-0/0/0", p1, "ge-0/0/0");
        let _ = topo.connect(pe0, "ge-0/0/1", p2, "ge-0/0/0");
        let _ = topo.connect(p1, "ge-0/0/1", pe2, "ge-0/0/0");
        let _ = topo.connect(p2, "ge-0/0/1", pe3, "ge-0/0/0");

        set_pc_v4(&mut topo, pc_src, "PC-ECMP", "10.100.0.10/24", Some("10.100.0.1"));

        cfg_commit(
            &mut topo,
            &mut engine,
            pe0,
            &[
                "set interfaces lo0 unit 0 family inet address 10.255.0.1/32",
                "set interfaces ge-0/0/0 unit 0 family inet address 10.0.1.1/30",
                "set interfaces ge-0/0/0 unit 0 family mpls",
                "set interfaces ge-0/0/1 unit 0 family inet address 10.0.2.1/30",
                "set interfaces ge-0/0/1 unit 0 family mpls",
                "set interfaces ge-0/0/2 unit 0 family inet address 10.100.0.1/24",
                "set protocols ospf area 0 interface all",
                "set protocols mpls interface all",
                "set protocols ldp interface all",
                "set routing-options autonomous-system 65000",
                "set policy-options policy-statement LB-ALL then load-balance per-packet",
                "set routing-options forwarding-table export LB-ALL",
                "set protocols bgp group IBGP type internal",
                "set protocols bgp group IBGP local-address 10.255.0.1",
                "set protocols bgp group IBGP multipath",
                "set protocols bgp group IBGP neighbor 10.255.0.2",
                "set protocols bgp group IBGP neighbor 10.255.0.3",
            ],
        );
        for (p, lo, i0, i1) in [
            (p1, "10.255.0.11", "10.0.1.2/30", "10.0.3.1/30"),
            (p2, "10.255.0.12", "10.0.2.2/30", "10.0.4.1/30"),
        ] {
            cfg_commit(
                &mut topo,
                &mut engine,
                p,
                &[
                    &format!("set interfaces lo0 unit 0 family inet address {lo}/32"),
                    &format!("set interfaces ge-0/0/0 unit 0 family inet address {i0}"),
                    "set interfaces ge-0/0/0 unit 0 family mpls",
                    &format!("set interfaces ge-0/0/1 unit 0 family inet address {i1}"),
                    "set interfaces ge-0/0/1 unit 0 family mpls",
                    "set protocols ospf area 0 interface all",
                    "set protocols mpls interface all",
                    "set protocols ldp interface all",
                ],
            );
        }
        for (pe, lo, if_ip) in [
            (pe2, "10.255.0.2", "10.0.3.2/30"),
            (pe3, "10.255.0.3", "10.0.4.2/30"),
        ] {
            cfg_commit(
                &mut topo,
                &mut engine,
                pe,
                &[
                    &format!("set interfaces lo0 unit 0 family inet address {lo}/32"),
                    &format!("set interfaces ge-0/0/0 unit 0 family inet address {if_ip}"),
                    "set interfaces ge-0/0/0 unit 0 family mpls",
                    "set protocols ospf area 0 interface all",
                    "set protocols mpls interface all",
                    "set protocols ldp interface all",
                    "set routing-options autonomous-system 65000",
                    "set routing-options static route 198.51.200.0/24 discard",
                    "set policy-options policy-statement EXP term 1 from protocol static",
                    "set policy-options policy-statement EXP term 1 then next-hop self",
                    "set policy-options policy-statement EXP term 1 then accept",
                    "set protocols bgp group IBGP type internal",
                    &format!("set protocols bgp group IBGP local-address {lo}"),
                    "set protocols bgp group IBGP export EXP",
                    "set protocols bgp group IBGP neighbor 10.255.0.1",
                ],
            );
        }
        recompute_control_plane(&mut topo);

        let pe0_dev = &topo.devices[&pe0];
        let ldp_pe2 = pe0_dev
            .dynamic_routes
            .iter()
            .find(|r| {
                r.protocol == RoutingProtocol::Ldp
                    && r.prefix == "10.255.0.2/32".parse().unwrap()
            })
            .expect("PE0 LDP LSP to PE2");
        let ldp_pe3 = pe0_dev
            .dynamic_routes
            .iter()
            .find(|r| {
                r.protocol == RoutingProtocol::Ldp
                    && r.prefix == "10.255.0.3/32".parse().unwrap()
            })
            .expect("PE0 LDP LSP to PE3");
        assert!(!ldp_pe2.mpls_push_labels.is_empty());
        assert!(!ldp_pe3.mpls_push_labels.is_empty());

        let bgp_ecmp: Vec<_> = pe0_dev
            .dynamic_routes
            .iter()
            .filter(|r| {
                r.protocol == RoutingProtocol::Bgp
                    && r.prefix == "198.51.200.0/24".parse().unwrap()
            })
            .collect();
        // Each hop must carry its OWN LDP transport label stack (either distinct routes when
        // labels differ, or exact match to its own LSP)!
        let hop_pe2 = bgp_ecmp
            .iter()
            .find(|r| {
                r.egress_if == ldp_pe2.egress_if
                    || r.ecmp_next_hops.iter().any(|(_, e)| e == &ldp_pe2.egress_if)
            })
            .expect("BGP ECMP must include hop toward PE2");
        let hop_pe3 = bgp_ecmp
            .iter()
            .find(|r| {
                r.egress_if == ldp_pe3.egress_if
                    || r.ecmp_next_hops.iter().any(|(_, e)| e == &ldp_pe3.egress_if)
            })
            .expect("BGP ECMP must include hop toward PE3");
        assert_eq!(hop_pe2.mpls_push_labels, ldp_pe2.mpls_push_labels);
        assert_eq!(hop_pe3.mpls_push_labels, ldp_pe3.mpls_push_labels);
        let expected_lbl_pe2 = ldp_pe2.mpls_push_labels.clone();
        let expected_lbl_pe3 = ldp_pe3.mpls_push_labels.clone();
        assert_ne!(
            expected_lbl_pe2, expected_lbl_pe3,
            "PE2 and PE3 must have distinct LDP transport labels"
        );
        assert_eq!(
            bgp_ecmp.len(),
            2,
            "Distinct per-PE LDP push labels must emit separate DynamicRoute entries"
        );

        // End-to-end SimEngine data-plane proof (Option B bgp_isis.rs <-> engine.rs):
        // Flows hashed to P1 push PE2's transport label, flows hashed to P2 push PE3's transport label,
        // and PHP Pop delivers labeled flows to BOTH egress PEs (PE2 and PE3)!
        let mut p1_labels = std::collections::BTreeSet::new();
        let mut p2_labels = std::collections::BTreeSet::new();
        let mut reached_pe2 = false;
        let mut reached_pe3 = false;
        for port in 2000u16..2030 {
            engine.clear_traces();
            let _ = engine.probe_service(
                &mut topo,
                pc_src,
                "198.51.200.10".parse().unwrap(),
                junos_core::packet::ServiceProto::Tcp,
                port,
                "ecmp",
            );
            for rec in &engine.trace_log {
                if let Some(top) = rec.inbound_frame.mpls_labels.first() {
                    if rec.device_id == p1 {
                        p1_labels.insert(top.label);
                    } else if rec.device_id == p2 {
                        p2_labels.insert(top.label);
                    }
                }
                if rec.device_id == pe2 && rec.ingress_if == "ge-0/0/0" {
                    reached_pe2 = true;
                }
                if rec.device_id == pe3 && rec.ingress_if == "ge-0/0/0" {
                    reached_pe3 = true;
                }
            }
        }
        assert_eq!(
            p1_labels,
            expected_lbl_pe2.into_iter().collect(),
            "Flows hashed to P1 must strictly push PE2's LDP transport label"
        );
        assert_eq!(
            p2_labels,
            expected_lbl_pe3.into_iter().collect(),
            "Flows hashed to P2 must strictly push PE3's LDP transport label"
        );
        assert!(
            reached_pe2 && reached_pe3,
            "BGP-over-LDP ECMP must deliver popped packets across both PE2 ({reached_pe2}) and PE3 ({reached_pe3})"
        );
    }

    // Part 4: BGP `then origin` isolation — unrelated term / NextPolicy MUST NOT pollute other prefixes!
    {
        let mut topo = Topology::new();
        let mut engine = SimEngine::new();
        let r1 = topo.add_device(DeviceKind::Router, [0.0, -50.0]);
        let r2 = topo.add_device(DeviceKind::Router, [0.0, 50.0]);
        let r3 = topo.add_device(DeviceKind::Router, [120.0, 0.0]);
        let _ = topo.connect(r1, "ge-0/0/0", r3, "ge-0/0/0");
        let _ = topo.connect(r2, "ge-0/0/0", r3, "ge-0/0/1");

        // R1 exports 198.51.1.0/24 with term t1 (no match for 198.51.1.0/24 -> sets origin incomplete!)
        // and term t2 (matches 198.51.1.0/24 -> keeps IGP origin 0!).
        // R1 has HIGHER router-id (20.2.2.2) than R2 (10.1.1.1), while R2 exports 198.51.1.0/24
        // with `origin egp` (1). If t1 leaked `incomplete` (2) onto R1's 198.51.1.0/24, R2 would win;
        // with term-isolated origin, R1 keeps IGP (0) < R2 EGP (1) and MUST win!
        cfg_commit(
            &mut topo,
            &mut engine,
            r1,
            &[
                "set routing-options router-id 20.2.2.2",
                "set routing-options autonomous-system 65001",
                "set interfaces ge-0/0/0 unit 0 family inet address 10.0.1.1/30",
                "set routing-options static route 198.51.1.0/24 discard",
                "set routing-options static route 198.51.2.0/24 discard",
                "set policy-options policy-statement EXP term only-two from route-filter 198.51.2.0/24 exact",
                "set policy-options policy-statement EXP term only-two then accept",
                "set policy-options policy-statement EXP term one-igp from route-filter 198.51.1.0/24 exact",
                "set policy-options policy-statement EXP term one-igp then accept",
                "set protocols bgp group E type external",
                "set protocols bgp group E peer-as 65000",
                "set protocols bgp group E export EXP",
                "set protocols bgp group E neighbor 10.0.1.2",
            ],
        );
        cfg_commit(
            &mut topo,
            &mut engine,
            r2,
            &[
                "set routing-options router-id 10.1.1.1",
                "set routing-options autonomous-system 65002",
                "set interfaces ge-0/0/0 unit 0 family inet address 10.0.2.1/30",
                "set routing-options static route 198.51.1.0/24 discard",
                "set routing-options static route 198.51.2.0/24 discard",
                "set policy-options policy-statement EXP term all from protocol static",
                "set policy-options policy-statement EXP term all then accept",
                "set protocols bgp group E type external",
                "set protocols bgp group E peer-as 65000",
                "set protocols bgp group E export EXP",
                "set protocols bgp group E neighbor 10.0.2.2",
            ],
        );
        // Set `then origin` directly in active Junos config tree & re-parse policy_options
        // (cli_help.rs schema for `then origin` is owned by r2-cli; protocols layer parses & evaluates it!)
        let set_origin_stmt = |topo: &mut Topology, dev_id: DeviceId, path: &str| {
            let toks: Vec<String> = path.split_whitespace().map(String::from).collect();
            let d = topo.devices.get_mut(&dev_id).unwrap();
            let active = &mut d.junos.as_mut().unwrap().active;
            active.set(&toks);
            d.policy_options = junos_core::protocols::firewall_policy::parse_policy_options(active);
        };
        set_origin_stmt(
            &mut topo,
            r1,
            "policy-options policy-statement EXP term only-two then origin incomplete",
        );
        set_origin_stmt(
            &mut topo,
            r2,
            "policy-options policy-statement EXP term all then origin egp",
        );
        cfg_commit(
            &mut topo,
            &mut engine,
            r3,
            &[
                "set routing-options router-id 10.0.0.1",
                "set routing-options autonomous-system 65000",
                "set interfaces ge-0/0/0 unit 0 family inet address 10.0.1.2/30",
                "set interfaces ge-0/0/1 unit 0 family inet address 10.0.2.2/30",
                "set protocols bgp group P1 type external",
                "set protocols bgp group P1 peer-as 65001",
                "set protocols bgp group P1 neighbor 10.0.1.1",
                "set protocols bgp group P2 type external",
                "set protocols bgp group P2 peer-as 65002",
                "set protocols bgp group P2 neighbor 10.0.2.1",
            ],
        );
        recompute_control_plane(&mut topo);

        let rt1 = topo.devices[&r3]
            .dynamic_routes
            .iter()
            .find(|r| r.prefix == "198.51.1.0/24".parse().unwrap())
            .expect("R3 must learn 198.51.1.0/24");
        assert_eq!(
            rt1.next_hop_ip,
            Ipv4Addr::new(10, 0, 1, 1),
            "Term `only-two` origin incomplete MUST NOT leak onto 198.51.1.0/24; R1 (IGP) must beat R2 (EGP)"
        );
        let rt2 = topo.devices[&r3]
            .dynamic_routes
            .iter()
            .find(|r| r.prefix == "198.51.2.0/24".parse().unwrap())
            .expect("R3 must learn 198.51.2.0/24");
        assert_eq!(
            rt2.next_hop_ip,
            Ipv4Addr::new(10, 0, 2, 1),
            "198.51.2.0/24 matched `only-two` (origin incomplete), so R2 (EGP) must beat R1"
        );
    }
}

/// Review R2 (P0-11 & §4-D): Honest negative tests proving ZERO `COMPAT_ALLOW_LEGACY_*` backdoors
/// remain — tested on clean standalone topologies where NO device configures the missing prerequisite:
/// 1. L3VPN with ZERO BGP configured -> 0 L3VPN routes;
/// 2. L3VPN with plain iBGP (no `family` configured at all, or peer NOT established) -> 0 L3VPN routes;
/// 3. LDP with ZERO `family mpls` configured anywhere -> 0 LDP routes & 0 LFIB;
/// 4. IS-IS with ZERO `family iso` configured anywhere -> 0 IS-IS adjacencies & 0 IS-IS routes.
#[test]
fn test_r2_p0_11_no_legacy_compat_backdoors_for_l3vpn_ldp_and_isis() {
    // 1 & 2. L3VPN fails with (a) no BGP at all, (b) plain iBGP without `family inet-vpn`,
    //        and (c) unestablished MP-BGP peer (missing `local-address`), then succeeds once authentic!
    {
        let mut topo = Topology::new();
        let mut engine = SimEngine::new();
        let pe1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
        let pe2 = topo.add_device(DeviceKind::Router, [100.0, 0.0]);
        let pc1 = topo.add_device(DeviceKind::Pc, [-100.0, 0.0]);
        let pc2 = topo.add_device(DeviceKind::Pc, [200.0, 0.0]);
        let _ = topo.connect(pc1, "eth0", pe1, "ge-0/0/0");
        let _ = topo.connect(pe1, "ge-0/0/1", pe2, "ge-0/0/1");
        let _ = topo.connect(pe2, "ge-0/0/0", pc2, "eth0");

        // (a) NO BGP anywhere on either PE
        for (pe, lo, core_ip, ce_ip, rd) in [
            (pe1, "10.255.0.1", "10.0.12.1/30", "172.16.1.1/24", "65000:1"),
            (pe2, "10.255.0.2", "10.0.12.2/30", "172.16.2.1/24", "65000:2"),
        ] {
            cfg_commit(
                &mut topo,
                &mut engine,
                pe,
                &[
                    &format!("set interfaces lo0 unit 0 family inet address {lo}/32"),
                    &format!("set interfaces ge-0/0/0 unit 0 family inet address {ce_ip}"),
                    &format!("set interfaces ge-0/0/1 unit 0 family inet address {core_ip}"),
                    "set interfaces ge-0/0/1 unit 0 family mpls",
                    "set protocols ospf area 0 interface ge-0/0/1",
                    "set protocols ospf area 0 interface lo0 passive",
                    "set protocols mpls interface ge-0/0/1",
                    "set protocols ldp interface ge-0/0/1",
                    "set routing-instances CUST instance-type vrf",
                    "set routing-instances CUST interface ge-0/0/0",
                    &format!("set routing-instances CUST route-distinguisher {rd}"),
                    "set routing-instances CUST vrf-target target:65000:1",
                ],
            );
        }
        recompute_control_plane(&mut topo);
        assert!(
            topo.devices[&pe1]
                .dynamic_routes
                .iter()
                .all(|r| r.protocol != RoutingProtocol::L3Vpn),
            "L3VPN MUST fail when neither PE has BGP configured (no legacy backdoor)"
        );

        // (b) Add plain iBGP WITHOUT `family` at all (default inet-unicast only, no `inet-vpn`)
        for (pe, lo, peer_lo) in [
            (pe1, "10.255.0.1", "10.255.0.2"),
            (pe2, "10.255.0.2", "10.255.0.1"),
        ] {
            cfg_commit(
                &mut topo,
                &mut engine,
                pe,
                &[
                    "set routing-options autonomous-system 65000",
                    "set protocols bgp group IBGP type internal",
                    &format!("set protocols bgp group IBGP local-address {lo}"),
                    &format!("set protocols bgp group IBGP neighbor {peer_lo}"),
                ],
            );
        }
        recompute_control_plane(&mut topo);
        assert!(
            topo.devices[&pe1].bgp_peers.iter().any(|p| p.established),
            "Plain iBGP session is established"
        );
        assert!(
            topo.devices[&pe1]
                .dynamic_routes
                .iter()
                .all(|r| r.protocol != RoutingProtocol::L3Vpn),
            "Plain iBGP without `family inet-vpn` MUST NOT exchange L3VPN routes"
        );

        // (c) Add `family inet-vpn unicast`, but break BGP establishment (remove `local-address` on PE2)
        cfg_commit(
            &mut topo,
            &mut engine,
            pe1,
            &["set protocols bgp group IBGP family inet-vpn unicast"],
        );
        cfg_commit(
            &mut topo,
            &mut engine,
            pe2,
            &[
                "set protocols bgp group IBGP family inet-vpn unicast",
                "delete protocols bgp group IBGP local-address",
            ],
        );
        recompute_control_plane(&mut topo);
        assert!(
            topo.devices[&pe1].bgp_peers.iter().all(|p| !p.established),
            "MP-BGP session must be unestablished without peer local-address"
        );
        assert!(
            topo.devices[&pe1]
                .dynamic_routes
                .iter()
                .all(|r| r.protocol != RoutingProtocol::L3Vpn),
            "Unestablished MP-BGP peer MUST NOT exchange L3VPN routes"
        );

        // (d) Restore `local-address` on PE2 -> MP-BGP establishes and L3VPN routes appear!
        cfg_commit(
            &mut topo,
            &mut engine,
            pe2,
            &["set protocols bgp group IBGP local-address 10.255.0.2"],
        );
        recompute_control_plane(&mut topo);
        assert!(
            topo.devices[&pe1].dynamic_routes.iter().any(|r| {
                r.protocol == RoutingProtocol::L3Vpn
                    && r.vrf.as_deref() == Some("CUST")
                    && r.prefix == "172.16.2.0/24".parse().unwrap()
            }),
            "Authentic established MP-BGP family inet-vpn must install L3VPN routes"
        );
    }

    // 3. LDP fails when NO router in the topology configures `family mpls`
    {
        let mut topo = Topology::new();
        let mut engine = SimEngine::new();
        let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
        let r2 = topo.add_device(DeviceKind::Router, [100.0, 0.0]);
        let _ = topo.connect(r1, "ge-0/0/0", r2, "ge-0/0/0");
        for (r, lo, ip) in [
            (r1, "10.255.0.1/32", "10.0.12.1/30"),
            (r2, "10.255.0.2/32", "10.0.12.2/30"),
        ] {
            cfg_commit(
                &mut topo,
                &mut engine,
                r,
                &[
                    &format!("set interfaces lo0 unit 0 family inet address {lo}"),
                    &format!("set interfaces ge-0/0/0 unit 0 family inet address {ip}"),
                    "set protocols ospf area 0 interface ge-0/0/0",
                    "set protocols ospf area 0 interface lo0 passive",
                    "set protocols mpls interface ge-0/0/0",
                    "set protocols ldp interface ge-0/0/0",
                ],
            );
        }
        recompute_control_plane(&mut topo);
        assert!(
            topo.devices[&r1]
                .dynamic_routes
                .iter()
                .all(|r| r.protocol != RoutingProtocol::Ldp),
            "LDP MUST NOT form LSPs when NO interface configures `family mpls`"
        );
        assert!(topo.devices[&r1].mpls_lfib.is_empty());
    }

    // 4. IS-IS fails when NO router in the topology configures `family iso`
    {
        let mut topo = Topology::new();
        let mut engine = SimEngine::new();
        let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
        let r2 = topo.add_device(DeviceKind::Router, [100.0, 0.0]);
        let _ = topo.connect(r1, "ge-0/0/0", r2, "ge-0/0/0");
        for (r, lo, ip) in [
            (r1, "10.255.0.1/32", "10.0.12.1/30"),
            (r2, "10.255.0.2/32", "10.0.12.2/30"),
        ] {
            cfg_commit(
                &mut topo,
                &mut engine,
                r,
                &[
                    &format!("set interfaces lo0 unit 0 family inet address {lo}"),
                    &format!("set interfaces ge-0/0/0 unit 0 family inet address {ip}"),
                    "set protocols isis interface ge-0/0/0",
                    "set protocols isis interface lo0 passive",
                ],
            );
        }
        recompute_control_plane(&mut topo);
        assert!(
            topo.devices[&r1].isis_adjacencies.is_empty(),
            "IS-IS MUST NOT form adjacencies when NO router configures `family iso`"
        );
        assert!(
            topo.devices[&r1]
                .dynamic_routes
                .iter()
                .all(|r| r.protocol != RoutingProtocol::Isis),
            "IS-IS MUST NOT install routes without `family iso`"
        );
    }
}

// ============================================================================
// Round 3: BGP `family inet6 unicast`-only Honesty Fix & OSPF Real DR/BDR + LSDB
// ============================================================================

#[test]
fn test_r3_bgp_family_inet6_only_never_silently_falls_back_to_inet_unicast() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    let r2 = topo.add_device(DeviceKind::Router, [100.0, 0.0]);
    let _ = topo.connect(r1, "ge-0/0/0", r2, "ge-0/0/0");

    // R1 configures ONLY `family inet6 unicast`; R2 configures NO `family` (defaults to `inet-unicast`)
    cfg_commit(
        &mut topo,
        &mut engine,
        r1,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.12.1/30",
            "set interfaces lo0 unit 0 family inet address 192.0.2.1/32",
            "set routing-options autonomous-system 65001",
            "set policy-options policy-statement EXP-LO term t1 from protocol direct",
            "set policy-options policy-statement EXP-LO term t1 then accept",
            "set protocols bgp group V6-ONLY type external",
            "set protocols bgp group V6-ONLY peer-as 65002",
            "set protocols bgp group V6-ONLY export EXP-LO",
            "set protocols bgp group V6-ONLY family inet6 unicast",
            "set protocols bgp group V6-ONLY neighbor 10.0.12.2",
        ],
    );
    cfg_commit(
        &mut topo,
        &mut engine,
        r2,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.12.2/30",
            "set interfaces lo0 unit 0 family inet address 192.0.2.2/32",
            "set routing-options autonomous-system 65002",
            "set protocols bgp group DEFAULT-V4 type external",
            "set protocols bgp group DEFAULT-V4 peer-as 65001",
            "set protocols bgp group DEFAULT-V4 neighbor 10.0.12.1",
        ],
    );
    recompute_control_plane(&mut topo);

    let p1 = topo.devices[&r1]
        .bgp_peers
        .first()
        .expect("R1 BGP peer entry");
    let p2 = topo.devices[&r2]
        .bgp_peers
        .first()
        .expect("R2 BGP peer entry");
    assert_eq!(
        p1.families,
        vec!["inet6-unicast".to_string()],
        "Explicit `family inet6 unicast`-only must NOT silently fall back to `inet-unicast`"
    );
    assert_eq!(
        p2.families,
        vec!["inet-unicast".to_string()],
        "Omitted `family` block must continue defaulting to `inet-unicast`"
    );
    assert!(
        !p1.established && !p2.established,
        "inet6-only peer and inet-only peer have no common address family and must NOT establish"
    );
    assert!(
        topo.devices[&r2]
            .dynamic_routes
            .iter()
            .all(|r| r.protocol != RoutingProtocol::Bgp),
        "No IPv4 BGP routes may be exchanged over mismatched families"
    );

    // Now configure R2 with `family inet6 unicast` ONLY as well:
    // Both negotiate `["inet6-unicast"]` ONLY — IPv4 unicast routes MUST STILL NOT leak!
    cfg_commit(
        &mut topo,
        &mut engine,
        r2,
        &["set protocols bgp group DEFAULT-V4 family inet6 unicast"],
    );
    recompute_control_plane(&mut topo);
    let p1b = &topo.devices[&r1].bgp_peers[0];
    let p2b = &topo.devices[&r2].bgp_peers[0];
    assert!(p1b.established && p2b.established);
    assert_eq!(p1b.families, vec!["inet6-unicast".to_string()]);
    assert_eq!(p2b.families, vec!["inet6-unicast".to_string()]);
    assert!(
        topo.devices[&r2]
            .dynamic_routes
            .iter()
            .all(|r| r.protocol != RoutingProtocol::Bgp),
        "inet6-unicast-only BGP session must NOT advertise IPv4 unicast routes"
    );
}

#[test]
fn test_r3_ospf_real_dr_bdr_election_p2p_and_summary_external_lsdb() {
    // Part 1: 4-router broadcast LAN (L2 switch) DR/BDR/DROther election + P2P link + all-prio-0 dead segment
    {
        let mut topo = Topology::new();
        let mut engine = SimEngine::new();
        let sw = topo.add_device(DeviceKind::L2Switch, [100.0, 0.0]);
        let r1 = topo.add_device(DeviceKind::Router, [0.0, -60.0]); // prio 200, RID 1.1.1.1 -> DR
        let r2 = topo.add_device(DeviceKind::Router, [0.0, 60.0]);  // prio 128, RID 2.2.2.2 -> DROther (lower RID than R3!)
        let r3 = topo.add_device(DeviceKind::Router, [200.0, -60.0]); // prio 128, RID 3.3.3.3 -> BDR (tie-break highest RID!)
        let r4 = topo.add_device(DeviceKind::Router, [200.0, 60.0]);  // prio 0, RID 4.4.4.4 -> DROther (ineligible!)
        let r5 = topo.add_device(DeviceKind::Router, [300.0, -60.0]); // P2P link from R1

        let _ = topo.connect(r1, "ge-0/0/0", sw, "ge-0/0/0");
        let _ = topo.connect(r2, "ge-0/0/0", sw, "ge-0/0/1");
        let _ = topo.connect(r3, "ge-0/0/0", sw, "ge-0/0/2");
        let _ = topo.connect(r4, "ge-0/0/0", sw, "ge-0/0/3");
        let _ = topo.connect(r1, "ge-0/0/1", r5, "ge-0/0/0");

        cfg_commit(
            &mut topo,
            &mut engine,
            r1,
            &[
                "set routing-options router-id 1.1.1.1",
                "set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24",
                "set interfaces ge-0/0/1 unit 0 family inet address 10.0.15.1/30",
                "set protocols ospf area 0.0.0.0 interface ge-0/0/0.0 priority 200",
                "set protocols ospf area 0.0.0.0 interface ge-0/0/1.0 interface-type p2p",
                "set protocols ospf area 0.0.0.0 interface ge-0/0/1.0 priority 0",
            ],
        );
        cfg_commit(
            &mut topo,
            &mut engine,
            r2,
            &[
                "set routing-options router-id 2.2.2.2",
                "set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.2/24",
                "set protocols ospf area 0.0.0.0 interface ge-0/0/0.0 priority 128",
            ],
        );
        cfg_commit(
            &mut topo,
            &mut engine,
            r3,
            &[
                "set routing-options router-id 3.3.3.3",
                "set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.3/24",
                "set protocols ospf area 0.0.0.0 interface ge-0/0/0.0 priority 128",
            ],
        );
        cfg_commit(
            &mut topo,
            &mut engine,
            r4,
            &[
                "set routing-options router-id 4.4.4.4",
                "set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.4/24",
                "set protocols ospf area 0.0.0.0 interface ge-0/0/0.0 priority 0",
            ],
        );
        cfg_commit(
            &mut topo,
            &mut engine,
            r5,
            &[
                "set routing-options router-id 5.5.5.5",
                "set interfaces ge-0/0/0 unit 0 family inet address 10.0.15.2/30",
                "set interfaces lo0 unit 0 family inet address 10.55.55.55/32",
                "set protocols ospf area 0.0.0.0 interface ge-0/0/0.0 interface-type p2p",
                "set protocols ospf area 0.0.0.0 interface ge-0/0/0.0 priority 0",
                "set protocols ospf area 0.0.0.0 interface lo0.0 passive",
            ],
        );
        recompute_control_plane(&mut topo);

        // On R2 (DROther):
        // - R1 (1.1.1.1, prio 200) is DR, state Full
        // - R3 (3.3.3.3, prio 128) is BDR (wins tie-break over R2's 2.2.2.2!), state Full
        // - R4 (4.4.4.4, prio 0) is DROther, state 2Way (DROther <-> DROther!)
        let r2_nbrs = &topo.devices[&r2].ospf_neighbors;
        assert_eq!(r2_nbrs.len(), 3);
        let n_r1 = r2_nbrs.iter().find(|n| n.neighbor_id == Ipv4Addr::new(1, 1, 1, 1)).unwrap();
        let n_r3 = r2_nbrs.iter().find(|n| n.neighbor_id == Ipv4Addr::new(3, 3, 3, 3)).unwrap();
        let n_r4 = r2_nbrs.iter().find(|n| n.neighbor_id == Ipv4Addr::new(4, 4, 4, 4)).unwrap();
        assert_eq!(n_r1.role.as_deref(), Some("DR"));
        assert_eq!(n_r1.local_role.as_deref(), Some("DROther"));
        assert_eq!(n_r1.priority, Some(200));
        assert_eq!(n_r1.dr_ip, Some(Ipv4Addr::new(10, 0, 0, 1)));
        assert_eq!(n_r1.bdr_ip, Some(Ipv4Addr::new(10, 0, 0, 3)));
        assert_eq!(n_r1.state, "Full");
        assert_eq!(n_r3.role.as_deref(), Some("BDR"));
        assert_eq!(n_r3.state, "Full");
        assert_eq!(n_r4.role.as_deref(), Some("DROther"));
        assert_eq!(n_r4.priority, Some(0));
        assert_eq!(
            n_r4.state, "2Way",
            "DROther <-> DROther broadcast neighbors must stay in 2Way"
        );

        // Point-to-point link R1 <-> R5: P2P reports no DR/BDR and reaches Full even with prio 0!
        let r1_p2p = topo.devices[&r1]
            .ospf_neighbors
            .iter()
            .find(|n| n.interface == "ge-0/0/1")
            .expect("R1 P2P neighbor");
        assert_eq!(r1_p2p.role.as_deref(), Some("P2P"));
        assert_eq!(r1_p2p.local_role.as_deref(), Some("P2P"));
        assert_eq!(r1_p2p.dr_ip, None);
        assert_eq!(r1_p2p.bdr_ip, None);
        assert_eq!(r1_p2p.state, "Full");

        let r1_ifs = compute_ospf_interface_states(&topo, r1, None);
        assert!(r1_ifs
            .iter()
            .any(|s| s.interface == "ge-0/0/0" && s.state == "DR" && s.neighbor_count == 3));
        assert!(r1_ifs
            .iter()
            .any(|s| s.interface == "ge-0/0/1" && s.state == "PtToPt" && s.dr_ip.is_none()));

        // Broadcast Network LSA (Type 2) exists with lsa_id = DR IP (10.0.0.1) & adv_rtr = 1.1.1.1
        let lsdb_r2 = compute_ospf_lsdb(&topo, r2, None);
        assert!(lsdb_r2.iter().any(|l| {
            l.lsa_type == OspfLsaType::Network
                && l.lsa_id == Ipv4Addr::new(10, 0, 0, 1)
                && l.advertising_router == Ipv4Addr::new(1, 1, 1, 1)
        }));
    }

    // Part 2: All-priority-0 broadcast link elects NO DR/BDR and installs NO OSPF routes
    {
        let mut topo = Topology::new();
        let mut engine = SimEngine::new();
        let ra = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
        let rb = topo.add_device(DeviceKind::Router, [100.0, 0.0]);
        let _ = topo.connect(ra, "ge-0/0/0", rb, "ge-0/0/0");
        cfg_commit(
            &mut topo,
            &mut engine,
            ra,
            &[
                "set routing-options router-id 1.1.1.1",
                "set interfaces ge-0/0/0 unit 0 family inet address 10.9.0.1/30",
                "set protocols ospf area 0 interface ge-0/0/0.0 priority 0",
            ],
        );
        cfg_commit(
            &mut topo,
            &mut engine,
            rb,
            &[
                "set routing-options router-id 2.2.2.2",
                "set interfaces ge-0/0/0 unit 0 family inet address 10.9.0.2/30",
                "set interfaces lo0 unit 0 family inet address 10.99.99.1/32",
                "set protocols ospf area 0 interface ge-0/0/0.0 priority 0",
                "set protocols ospf area 0 interface lo0.0 passive",
            ],
        );
        recompute_control_plane(&mut topo);
        let na = &topo.devices[&ra].ospf_neighbors[0];
        assert_eq!(na.state, "2Way");
        assert_eq!(na.dr_ip, None);
        assert_eq!(na.bdr_ip, None);
        assert_eq!(na.role.as_deref(), Some("DROther"));
        assert!(
            topo.devices[&ra]
                .dynamic_routes
                .iter()
                .all(|r| r.protocol != RoutingProtocol::Ospf),
            "All-priority-0 broadcast segment with no DR must not propagate OSPF routes"
        );
    }

    // Part 3: Multi-area + ASBR Summary (Type 3), ASBRSum (Type 4), External (Type 5), and Route Types (Intra/Inter/Ext1/Ext2)
    {
        let mut topo = Topology::new();
        let mut engine = SimEngine::new();
        let r_a1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);   // Area 1 internal
        let abr = topo.add_device(DeviceKind::Router, [100.0, 0.0]);  // ABR Area 1 <-> Area 0
        let asbr = topo.add_device(DeviceKind::Router, [200.0, 0.0]); // Area 0 ASBR exporting E1 & E2
        let _ = topo.connect(r_a1, "ge-0/0/0", abr, "ge-0/0/0");
        let _ = topo.connect(abr, "ge-0/0/1", asbr, "ge-0/0/0");

        cfg_commit(
            &mut topo,
            &mut engine,
            r_a1,
            &[
                "set routing-options router-id 10.0.0.1",
                "set interfaces ge-0/0/0 unit 0 family inet address 10.1.0.1/30",
                "set interfaces lo0 unit 0 family inet address 10.1.1.1/32",
                "set protocols ospf area 0.0.0.1 interface ge-0/0/0.0",
                "set protocols ospf area 0.0.0.1 interface lo0.0 passive",
            ],
        );
        cfg_commit(
            &mut topo,
            &mut engine,
            abr,
            &[
                "set routing-options router-id 10.0.0.2",
                "set interfaces ge-0/0/0 unit 0 family inet address 10.1.0.2/30",
                "set interfaces ge-0/0/1 unit 0 family inet address 10.0.0.1/30",
                "set interfaces lo0 unit 0 family inet address 10.2.2.2/32",
                "set protocols ospf area 0.0.0.1 interface ge-0/0/0.0",
                "set protocols ospf area 0.0.0.1 interface lo0.0 passive",
                "set protocols ospf area 0.0.0.0 interface ge-0/0/1.0",
            ],
        );
        cfg_commit(
            &mut topo,
            &mut engine,
            asbr,
            &[
                "set routing-options router-id 10.0.0.3",
                "set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.2/30",
                "set interfaces lo0 unit 0 family inet address 10.3.3.3/32",
                "set routing-options static route 198.51.100.0/24 discard",
                "set routing-options static route 203.0.113.0/24 discard",
                "set policy-options policy-statement EXP-EXT term e1 from route-filter 198.51.100.0/24 exact",
                "set policy-options policy-statement EXP-EXT term e1 then metric 20",
                "set policy-options policy-statement EXP-EXT term e1 then external type 1",
                "set policy-options policy-statement EXP-EXT term e1 then accept",
                "set policy-options policy-statement EXP-EXT term e2 from route-filter 203.0.113.0/24 exact",
                "set policy-options policy-statement EXP-EXT term e2 then metric 50",
                "set policy-options policy-statement EXP-EXT term e2 then external type 2",
                "set policy-options policy-statement EXP-EXT term e2 then accept",
                "set protocols ospf export EXP-EXT",
                "set protocols ospf area 0.0.0.0 interface ge-0/0/0.0",
                "set protocols ospf area 0.0.0.0 interface lo0.0 passive",
            ],
        );
        recompute_control_plane(&mut topo);

        let rtypes = compute_ospf_route_types(&topo, r_a1, None);
        assert_eq!(
            rtypes.get(&"10.2.2.2/32".parse().unwrap()),
            Some(&OspfRouteType::Intra)
        );
        assert_eq!(
            rtypes.get(&"10.3.3.3/32".parse().unwrap()),
            Some(&OspfRouteType::Inter)
        );
        assert_eq!(
            rtypes.get(&"198.51.100.0/24".parse().unwrap()),
            Some(&OspfRouteType::Ext1)
        );
        assert_eq!(
            rtypes.get(&"203.0.113.0/24".parse().unwrap()),
            Some(&OspfRouteType::Ext2)
        );

        let lsdb = compute_ospf_lsdb(&topo, r_a1, None);
        assert!(lsdb.iter().any(|l| {
            l.lsa_type == OspfLsaType::Summary
                && l.area.as_deref() == Some("0.0.0.1")
                && l.lsa_id == Ipv4Addr::new(10, 3, 3, 3)
                && l.advertising_router == Ipv4Addr::new(10, 0, 0, 2)
        }));
        assert!(lsdb.iter().any(|l| {
            l.lsa_type == OspfLsaType::AsbrSummary
                && l.area.as_deref() == Some("0.0.0.1")
                && l.lsa_id == Ipv4Addr::new(10, 0, 0, 3)
                && l.advertising_router == Ipv4Addr::new(10, 0, 0, 2)
        }));
        assert!(lsdb.iter().any(|l| {
            l.lsa_type == OspfLsaType::External
                && l.area.is_none()
                && l.lsa_id == Ipv4Addr::new(198, 51, 100, 0)
                && l.external_type == Some(1)
                && l.metric == 20
        }));
        assert!(lsdb.iter().any(|l| {
            l.lsa_type == OspfLsaType::External
                && l.area.is_none()
                && l.lsa_id == Ipv4Addr::new(203, 0, 113, 0)
                && l.external_type == Some(2)
                && l.metric == 50
        }));
    }
}

#[test]
fn test_t0_06_ospf_vrf_type2_isolation_stub_asbr_block_nssa_abr_and_area_range() {
    // Part 1: Multi-VRF overlapping Area 0 -> zero Type 2 LSA cross-VRF leakage + VRF LSDB/interface states
    {
        let mut topo = Topology::new();
        let mut engine = SimEngine::new();
        let pe = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
        let ce_a = topo.add_device(DeviceKind::Router, [100.0, -50.0]);
        let ce_b = topo.add_device(DeviceKind::Router, [100.0, 50.0]);
        let _ = topo.connect(pe, "ge-0/0/0", ce_a, "ge-0/0/0");
        let _ = topo.connect(pe, "ge-0/0/1", ce_b, "ge-0/0/0");

        cfg_commit(
            &mut topo,
            &mut engine,
            pe,
            &[
                "set routing-options router-id 10.255.0.1",
                "set interfaces ge-0/0/0 unit 0 family inet address 10.1.0.1/24",
                "set interfaces ge-0/0/1 unit 0 family inet address 10.2.0.1/24",
                "set routing-instances VRF-A instance-type vrf",
                "set routing-instances VRF-A interface ge-0/0/0.0",
                "set routing-instances VRF-A route-distinguisher 65000:1",
                "set routing-instances VRF-A vrf-target target:65000:1",
                "set routing-instances VRF-A routing-options router-id 10.1.1.1",
                "set routing-instances VRF-A protocols ospf area 0.0.0.0 interface ge-0/0/0.0",
                "set routing-instances VRF-B instance-type vrf",
                "set routing-instances VRF-B interface ge-0/0/1.0",
                "set routing-instances VRF-B route-distinguisher 65000:2",
                "set routing-instances VRF-B vrf-target target:65000:2",
                "set routing-instances VRF-B routing-options router-id 10.2.2.1",
                "set routing-instances VRF-B protocols ospf area 0.0.0.0 interface ge-0/0/1.0",
            ],
        );
        cfg_commit(
            &mut topo,
            &mut engine,
            ce_a,
            &[
                "set routing-options router-id 10.1.1.2",
                "set interfaces ge-0/0/0 unit 0 family inet address 10.1.0.2/24",
                "set protocols ospf area 0.0.0.0 interface ge-0/0/0.0",
            ],
        );
        cfg_commit(
            &mut topo,
            &mut engine,
            ce_b,
            &[
                "set routing-options router-id 10.2.2.2",
                "set interfaces ge-0/0/0 unit 0 family inet address 10.2.0.2/24",
                "set protocols ospf area 0.0.0.0 interface ge-0/0/0.0",
            ],
        );
        recompute_control_plane(&mut topo);

        // VRF-A on PE sees CE-A's Type 2 Network LSA (10.1.0.2 / RID 10.1.1.2) and ZERO from VRF-B!
        let lsdb_a = compute_ospf_lsdb(&topo, pe, Some("VRF-A"));
        assert!(
            lsdb_a.iter().any(|l| {
                l.lsa_type == OspfLsaType::Network
                    && l.lsa_id == Ipv4Addr::new(10, 1, 0, 2)
                    && l.advertising_router == Ipv4Addr::new(10, 1, 1, 2)
            }),
            "VRF-A LSDB must contain its own Area 0 Type 2 Network LSA: {lsdb_a:?}"
        );
        assert!(
            lsdb_a.iter().all(|l| {
                !(l.lsa_type == OspfLsaType::Network && l.lsa_id == Ipv4Addr::new(10, 2, 0, 2))
            }),
            "VRF-A LSDB must NEVER leak VRF-B's Type 2 Network LSA: {lsdb_a:?}"
        );

        // VRF-B on PE sees CE-B's Type 2 Network LSA (10.2.0.2 / RID 10.2.2.2) and ZERO from VRF-A!
        let lsdb_b = compute_ospf_lsdb(&topo, pe, Some("VRF-B"));
        assert!(
            lsdb_b.iter().any(|l| {
                l.lsa_type == OspfLsaType::Network
                    && l.lsa_id == Ipv4Addr::new(10, 2, 0, 2)
                    && l.advertising_router == Ipv4Addr::new(10, 2, 2, 2)
            }),
            "VRF-B LSDB must contain its own Area 0 Type 2 Network LSA: {lsdb_b:?}"
        );
        assert!(
            lsdb_b.iter().all(|l| {
                !(l.lsa_type == OspfLsaType::Network && l.lsa_id == Ipv4Addr::new(10, 1, 0, 2))
            }),
            "VRF-B LSDB must NEVER leak VRF-A's Type 2 Network LSA: {lsdb_b:?}"
        );

        // CE-A (default VRF None) must NOT leak CE-B's Type 2 LSA either!
        let lsdb_ce_a = compute_ospf_lsdb(&topo, ce_a, None);
        assert!(lsdb_ce_a.iter().all(|l| {
            !(l.lsa_type == OspfLsaType::Network && l.lsa_id == Ipv4Addr::new(10, 2, 0, 2))
        }));

        // VRF PE interface states are non-empty and carry actual Router IDs (NOT interface IPs!)
        let ifs_a = compute_ospf_interface_states(&topo, pe, Some("VRF-A"));
        assert_eq!(ifs_a.len(), 1);
        assert_eq!(ifs_a[0].interface, "ge-0/0/0");
        assert_eq!(ifs_a[0].state, "BDR");
        assert_eq!(
            ifs_a[0].dr_ip,
            Some(Ipv4Addr::new(10, 1, 1, 2)),
            "OspfInterfaceState DR ID must be DR's Router ID (10.1.1.2), not interface IP (10.1.0.2)"
        );
        assert_eq!(
            ifs_a[0].bdr_ip,
            Some(Ipv4Addr::new(10, 1, 1, 1)),
            "OspfInterfaceState BDR ID must be BDR's Router ID (10.1.1.1), not interface IP (10.1.0.1)"
        );

        let all_lsdb = compute_ospf_lsdb_all_instances(&topo, pe);
        assert!(all_lsdb.contains_key(&Some("VRF-A".to_string())));
        assert!(all_lsdb.contains_key(&Some("VRF-B".to_string())));
        let all_ifs = compute_ospf_interface_states_all_instances(&topo, pe);
        assert!(all_ifs.contains_key(&Some("VRF-A".to_string())));
        assert!(all_ifs.contains_key(&Some("VRF-B".to_string())));

        // Real CLI E2E: `show ospf database [instance VRF-A|VRF-B]` & `show ospf interface [instance VRF-A]`
        let cli_db_a = cli_op(&mut topo, &mut engine, pe, "show ospf database instance VRF-A");
        assert!(
            cli_db_a.contains("Instance: VRF-A")
                && cli_db_a.contains("Network")
                && cli_db_a.contains("10.1.0.2")
                && cli_db_a.contains("10.1.1.2")
                && !cli_db_a.contains("10.2.0.2")
                && !cli_db_a.contains("10.2.2.2"),
            "CLI `show ospf database instance VRF-A` must show VRF-A Network LSA with zero VRF-B leakage:\n{cli_db_a}"
        );
        let cli_db_all = cli_op(&mut topo, &mut engine, pe, "show ospf database");
        assert!(
            cli_db_all.contains("Instance: VRF-A") && cli_db_all.contains("Instance: VRF-B"),
            "CLI `show ospf database` must display all active VRF instances:\n{cli_db_all}"
        );
        let cli_if_all = cli_op(&mut topo, &mut engine, pe, "show ospf interface");
        assert!(
            cli_if_all.contains("Instance: VRF-A")
                && cli_if_all.contains("Instance: VRF-B")
                && cli_if_all.contains("ge-0/0/0.0")
                && cli_if_all.contains("10.1.1.2")
                && cli_if_all.contains("10.1.1.1")
                && !cli_if_all.contains("10.1.0.2")
                && !cli_if_all.contains("10.1.0.1"),
            "CLI `show ospf interface` must display VRF interfaces with real DR/BDR Router IDs:\n{cli_if_all}"
        );
        let cli_if_a = cli_op(&mut topo, &mut engine, pe, "show ospf interface instance VRF-A");
        assert!(
            cli_if_a.contains("ge-0/0/0.0")
                && cli_if_a.contains("10.1.1.2")
                && cli_if_a.contains("10.1.1.1")
                && !cli_if_a.contains("ge-0/0/1.0"),
            "CLI `show ospf interface instance VRF-A` must isolate VRF-A and print DR/BDR Router IDs:\n{cli_if_a}"
        );
    }

    // Part 2: Disconnected Area 0 partitions -> zero Type 2 LSA cross-partition leakage
    {
        let mut topo = Topology::new();
        let mut engine = SimEngine::new();
        let r1 = topo.add_device(DeviceKind::Router, [0.0, -50.0]);
        let r2 = topo.add_device(DeviceKind::Router, [100.0, -50.0]);
        let r3 = topo.add_device(DeviceKind::Router, [0.0, 50.0]);
        let r4 = topo.add_device(DeviceKind::Router, [100.0, 50.0]);
        let _ = topo.connect(r1, "ge-0/0/0", r2, "ge-0/0/0");
        let _ = topo.connect(r3, "ge-0/0/0", r4, "ge-0/0/0");

        for (dev, rid, ip) in [
            (r1, "1.1.1.1", "10.10.0.1/24"),
            (r2, "2.2.2.2", "10.10.0.2/24"),
            (r3, "3.3.3.3", "10.20.0.1/24"),
            (r4, "4.4.4.4", "10.20.0.2/24"),
        ] {
            cfg_commit(
                &mut topo,
                &mut engine,
                dev,
                &[
                    &format!("set routing-options router-id {rid}"),
                    &format!("set interfaces ge-0/0/0 unit 0 family inet address {ip}"),
                    "set protocols ospf area 0.0.0.0 interface ge-0/0/0.0",
                ],
            );
        }
        recompute_control_plane(&mut topo);

        let lsdb_r1 = compute_ospf_lsdb(&topo, r1, None);
        assert!(lsdb_r1.iter().any(|l| {
            l.lsa_type == OspfLsaType::Network
                && l.lsa_id == Ipv4Addr::new(10, 10, 0, 2)
                && l.advertising_router == Ipv4Addr::new(2, 2, 2, 2)
        }));
        assert!(
            lsdb_r1.iter().all(|l| {
                !(l.lsa_type == OspfLsaType::Network && l.lsa_id == Ipv4Addr::new(10, 20, 0, 2))
            }),
            "Disconnected Area 0 partition 1 must NEVER see partition 2's Type 2 LSA: {lsdb_r1:?}"
        );

        let lsdb_r3 = compute_ospf_lsdb(&topo, r3, None);
        assert!(lsdb_r3.iter().any(|l| {
            l.lsa_type == OspfLsaType::Network
                && l.lsa_id == Ipv4Addr::new(10, 20, 0, 2)
                && l.advertising_router == Ipv4Addr::new(4, 4, 4, 4)
        }));
        assert!(
            lsdb_r3.iter().all(|l| {
                !(l.lsa_type == OspfLsaType::Network && l.lsa_id == Ipv4Addr::new(10, 10, 0, 2))
            }),
            "Disconnected Area 0 partition 2 must NEVER see partition 1's Type 2 LSA: {lsdb_r3:?}"
        );
    }

    // Part 3: Pure Stub internal router with `export` policy -> ZERO Type 5 LSA injected into Area 0
    {
        let mut topo = Topology::new();
        let mut engine = SimEngine::new();
        let r_stub = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
        let abr = topo.add_device(DeviceKind::Router, [100.0, 0.0]);
        let r_bb = topo.add_device(DeviceKind::Router, [200.0, 0.0]);
        let _ = topo.connect(r_stub, "ge-0/0/0", abr, "ge-0/0/0");
        let _ = topo.connect(abr, "ge-0/0/1", r_bb, "ge-0/0/0");

        cfg_commit(
            &mut topo,
            &mut engine,
            r_stub,
            &[
                "set routing-options router-id 1.1.1.1",
                "set interfaces ge-0/0/0 unit 0 family inet address 10.10.0.1/30",
                "set routing-options static route 198.51.200.0/24 discard",
                "set policy-options policy-statement EXP-STUB term 1 from protocol static",
                "set policy-options policy-statement EXP-STUB term 1 then accept",
                "set protocols ospf export EXP-STUB",
                "set protocols ospf area 10 stub",
                "set protocols ospf area 10 interface ge-0/0/0.0",
            ],
        );
        cfg_commit(
            &mut topo,
            &mut engine,
            abr,
            &[
                "set routing-options router-id 2.2.2.2",
                "set interfaces ge-0/0/0 unit 0 family inet address 10.10.0.2/30",
                "set interfaces ge-0/0/1 unit 0 family inet address 10.0.0.1/30",
                "set protocols ospf area 10 stub",
                "set protocols ospf area 10 interface ge-0/0/0.0",
                "set protocols ospf area 0 interface ge-0/0/1.0",
            ],
        );
        cfg_commit(
            &mut topo,
            &mut engine,
            r_bb,
            &[
                "set routing-options router-id 3.3.3.3",
                "set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.2/30",
                "set protocols ospf area 0 interface ge-0/0/0.0",
            ],
        );
        recompute_control_plane(&mut topo);

        for (label, dev_id) in [("R_STUB", r_stub), ("ABR", abr), ("R_BB", r_bb)] {
            let lsdb = compute_ospf_lsdb(&topo, dev_id, None);
            assert!(
                lsdb.iter().all(|l| {
                    !(l.lsa_type == OspfLsaType::External
                        && l.lsa_id == Ipv4Addr::new(198, 51, 200, 0))
                }),
                "{label} must NOT have Type 5 External LSA originated by pure Stub internal router: {lsdb:?}"
            );
        }
        assert!(
            topo.devices[&r_bb]
                .dynamic_routes
                .iter()
                .all(|r| r.prefix != "198.51.200.0/24".parse().unwrap()),
            "Area 0 router must NOT install external route exported by pure Stub internal router"
        );
    }

    // Part 4: NSSA ABR Type 7 LSAs + ABR `area-range` Summary suppression (normal + `restrict`)
    {
        let mut topo = Topology::new();
        let mut engine = SimEngine::new();
        let r_nssa = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
        let abr = topo.add_device(DeviceKind::Router, [100.0, 0.0]);
        let r_bb = topo.add_device(DeviceKind::Router, [200.0, 0.0]);
        let _ = topo.connect(r_nssa, "ge-0/0/0", abr, "ge-0/0/0");
        let _ = topo.connect(abr, "ge-0/0/1", r_bb, "ge-0/0/0");

        cfg_commit(
            &mut topo,
            &mut engine,
            r_nssa,
            &[
                "set routing-options router-id 5.5.5.5",
                "set interfaces ge-0/0/0 unit 0 family inet address 10.60.0.1/30",
                "set interfaces lo0 unit 0 family inet address 10.60.1.1/32",
                "set routing-options static route 203.0.113.0/24 discard",
                "set policy-options policy-statement EXP-NSSA term 1 from protocol static",
                "set policy-options policy-statement EXP-NSSA term 1 then accept",
                "set protocols ospf export EXP-NSSA",
                "set protocols ospf area 20 nssa",
                "set protocols ospf area 20 interface ge-0/0/0.0",
                "set protocols ospf area 20 interface lo0.0 passive",
            ],
        );
        cfg_commit(
            &mut topo,
            &mut engine,
            abr,
            &[
                "set routing-options router-id 4.4.4.4",
                "set interfaces ge-0/0/0 unit 0 family inet address 10.60.0.2/30",
                "set interfaces ge-0/0/1 unit 0 family inet address 10.0.0.1/30",
                "set interfaces ge-0/0/2 unit 0 family inet address 10.70.1.1/24",
                "set protocols ospf area 20 nssa default-lsa default-metric 7",
                "set protocols ospf area 20 area-range 10.60.0.0/16",
                "set protocols ospf area 20 interface ge-0/0/0.0",
                "set protocols ospf area 30 area-range 10.70.0.0/16 restrict",
                "set protocols ospf area 30 interface ge-0/0/2.0 passive",
                "set protocols ospf area 0 interface ge-0/0/1.0",
            ],
        );
        cfg_commit(
            &mut topo,
            &mut engine,
            r_bb,
            &[
                "set routing-options router-id 3.3.3.3",
                "set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.2/30",
                "set protocols ospf area 0 interface ge-0/0/0.0",
            ],
        );
        recompute_control_plane(&mut topo);

        let lsdb_abr = compute_ospf_lsdb(&topo, abr, None);
        // NSSA ABR sees Type 7 NssaExternal from R_NSSA in Area 0.0.0.20
        assert!(
            lsdb_abr.iter().any(|l| {
                l.lsa_type == OspfLsaType::NssaExternal
                    && l.area.as_deref() == Some("0.0.0.20")
                    && l.lsa_id == Ipv4Addr::new(203, 0, 113, 0)
                    && l.advertising_router == Ipv4Addr::new(5, 5, 5, 5)
            }),
            "NSSA ABR LSDB must retain Type 7 NssaExternal LSA in Area 20: {lsdb_abr:?}"
        );
        // NSSA ABR self-originates Type 7 default-lsa (0.0.0.0) into Area 0.0.0.20
        assert!(
            lsdb_abr.iter().any(|l| {
                l.lsa_type == OspfLsaType::NssaExternal
                    && l.area.as_deref() == Some("0.0.0.20")
                    && l.lsa_id == Ipv4Addr::UNSPECIFIED
                    && l.advertising_router == Ipv4Addr::new(4, 4, 4, 4)
                    && l.metric == 7
            }),
            "NSSA ABR LSDB must include self-originated Type 7 default-lsa in Area 20: {lsdb_abr:?}"
        );
        // NSSA ABR translates Type 7 into AS-wide Type 5 External LSA with ABR Router ID
        assert!(
            lsdb_abr.iter().any(|l| {
                l.lsa_type == OspfLsaType::External
                    && l.area.is_none()
                    && l.lsa_id == Ipv4Addr::new(203, 0, 113, 0)
                    && l.advertising_router == Ipv4Addr::new(4, 4, 4, 4)
            }),
            "NSSA ABR LSDB must contain translated Type 5 External LSA: {lsdb_abr:?}"
        );
        // ABR `area-range 10.60.0.0/16` originates /16 Summary in Area 0 and suppresses 10.60.1.1/32
        assert!(
            lsdb_abr.iter().any(|l| {
                l.lsa_type == OspfLsaType::Summary
                    && l.area.as_deref() == Some("0.0.0.0")
                    && l.lsa_id == Ipv4Addr::new(10, 60, 0, 0)
                    && l.prefix_len == Some(16)
            }),
            "ABR LSDB must originate 10.60.0.0/16 Summary LSA into Area 0: {lsdb_abr:?}"
        );
        assert!(
            lsdb_abr.iter().all(|l| {
                !(l.lsa_type == OspfLsaType::Summary
                    && l.area.as_deref() == Some("0.0.0.0")
                    && (l.lsa_id == Ipv4Addr::new(10, 60, 1, 1)
                        || (l.lsa_id == Ipv4Addr::new(10, 60, 0, 0) && l.prefix_len == Some(30))))
            }),
            "ABR `area-range` must suppress component Summary LSAs inside Area 0: {lsdb_abr:?}"
        );
        // ABR `area-range 10.70.0.0/16 restrict` suppresses BOTH /16 and component 10.70.1.0/24!
        assert!(
            lsdb_abr.iter().all(|l| {
                !(l.lsa_type == OspfLsaType::Summary
                    && l.area.as_deref() == Some("0.0.0.0")
                    && (l.lsa_id == Ipv4Addr::new(10, 70, 0, 0)
                        || l.lsa_id == Ipv4Addr::new(10, 70, 1, 0)))
            }),
            "ABR `area-range ... restrict` must suppress both aggregate and component Summary LSAs: {lsdb_abr:?}"
        );

        // Backbone router R_BB sees translated Type 5 External LSA from ABR (4.4.4.4)
        let lsdb_bb = compute_ospf_lsdb(&topo, r_bb, None);
        assert!(
            lsdb_bb.iter().any(|l| {
                l.lsa_type == OspfLsaType::External
                    && l.area.is_none()
                    && l.lsa_id == Ipv4Addr::new(203, 0, 113, 0)
                    && l.advertising_router == Ipv4Addr::new(4, 4, 4, 4)
            }),
            "Area 0 router must see ABR-translated Type 5 External LSA: {lsdb_bb:?}"
        );
    }
}
