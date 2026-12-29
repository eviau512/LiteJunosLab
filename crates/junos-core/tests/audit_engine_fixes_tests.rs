use std::net::{Ipv4Addr, Ipv6Addr};

use junos_core::engine::{format_routing_table, format_routing_table_for};
use junos_core::labs::build_lab;
use junos_core::protocols::types::{DynamicRoute, MplsAction, MplsLfibEntry, RoutingProtocol};
use junos_core::{
    apply_junos_config, load_from_string, save_to_string, DeviceId, DeviceKind, HostState,
    HostStaticRoute, HttpProbeResult, IcmpPacket, Ipv4Cidr, Ipv6Cidr, L2Payload, L3Payload,
    ServiceProto, SimEngine, SimMode, SwitchOsMode, Topology, WirelessSecurity, WlanProfile,
};

fn cfg(topo: &mut Topology, id: DeviceId, cmds: &[&str]) {
    let dev = topo.devices.get_mut(&id).unwrap();
    let is_sw = dev.kind.supports_ethernet_switching();
    let mode = dev.os_mode;
    let kind = dev.kind;
    let name = dev.name.clone();
    let j = dev.junos.as_mut().unwrap();
    for cmd in cmds {
        let tokens: Vec<String> = cmd.split_whitespace().skip(1).map(String::from).collect();
        j.candidate.set(&tokens);
    }
    junos_core::JunosConfigState::validate_node_for_kind(&j.candidate, mode, kind)
        .unwrap_or_else(|e| panic!("validate_node_for_kind failed on {name} ({kind:?}): {e}"));
    j.commit(mode, is_sw, "test", None)
        .unwrap_or_else(|e| panic!("commit failed on {name} ({kind:?}): {e}"));
    apply_junos_config(dev);
}

fn setup_pc_v4(topo: &mut Topology, id: DeviceId, name: &str, ip: &str, gw: &str) {
    let d = topo.devices.get_mut(&id).unwrap();
    d.name = name.into();
    if let Some(h) = &mut d.host {
        h.eth0_ip = ip.parse().ok();
        h.gateway = gw.parse().ok();
    }
    HostState::apply_to_device_interfaces(d);
}

fn setup_pc_v6(topo: &mut Topology, id: DeviceId, name: &str, ip6: &str, gw6: &str) {
    let d = topo.devices.get_mut(&id).unwrap();
    d.name = name.into();
    if let Some(h) = &mut d.host {
        h.eth0_ipv6 = ip6.parse().ok();
        h.ipv6_gateway = gw6.parse().ok();
    }
    HostState::apply_to_device_interfaces(d);
}

/// P0 #1: Interface Source NAT `nat_sessions` must NOT hijack Router/SRX's own return traffic
/// and must NOT collide across concurrent LAN clients (even with identical ICMP IDs / ports).
#[test]
fn test_p0_1_snat_no_self_hijack_and_no_concurrent_client_collision() {
    let mut topo = Topology::new();
    let pc1 = topo.add_device(DeviceKind::Pc, [0.0, 0.0]);
    let pc2 = topo.add_device(DeviceKind::Pc, [0.0, 100.0]);
    let sw = topo.add_device(DeviceKind::L2Switch, [100.0, 50.0]);
    let srx = topo.add_device(DeviceKind::Srx, [200.0, 50.0]);
    let isp = topo.add_device(DeviceKind::Pc, [300.0, 50.0]);

    topo.connect(pc1, "eth0", sw, "ge-0/0/0").unwrap();
    topo.connect(pc2, "eth0", sw, "ge-0/0/1").unwrap();
    topo.connect(sw, "ge-0/0/2", srx, "ge-0/0/0").unwrap();
    topo.connect(srx, "ge-0/0/1", isp, "eth0").unwrap();

    setup_pc_v4(&mut topo, pc1, "PC1", "192.168.10.10/24", "192.168.10.1");
    setup_pc_v4(&mut topo, pc2, "PC2", "192.168.10.20/24", "192.168.10.1");
    setup_pc_v4(&mut topo, isp, "ISP-Srv", "203.0.113.2/24", "203.0.113.1");
    topo.devices
        .get_mut(&isp)
        .unwrap()
        .host
        .as_mut()
        .unwrap()
        .services
        .http_enabled = true;

    cfg(
        &mut topo,
        srx,
        &[
            "set system host-name SRX1",
            "set interfaces ge-0/0/0 unit 0 family inet address 192.168.10.1/24",
            "set interfaces ge-0/0/1 unit 0 family inet address 203.0.113.1/24",
            "set security zones security-zone trust interfaces ge-0/0/0.0",
            "set security zones security-zone trust host-inbound-traffic system-services all",
            "set security zones security-zone untrust interfaces ge-0/0/1.0",
            "set security zones security-zone untrust host-inbound-traffic system-services all",
            "set security policies from-zone trust to-zone untrust policy allow-out match source-address any",
            "set security policies from-zone trust to-zone untrust policy allow-out match destination-address any",
            "set security policies from-zone trust to-zone untrust policy allow-out match application any",
            "set security policies from-zone trust to-zone untrust policy allow-out then permit",
            "set security nat source rule-set rs1 from zone trust",
            "set security nat source rule-set rs1 to zone untrust",
            "set security nat source rule-set rs1 rule r1 match source-address 192.168.10.0/24",
            "set security nat source rule-set rs1 rule r1 then source-nat interface",
        ],
    );
    topo.recompute_link_states();

    let mut engine = SimEngine::new();
    let isp_ip: Ipv4Addr = "203.0.113.2".parse().unwrap();

    // 1. PC1 pings ISP-Srv -> creates SNAT session on SRX1
    assert_eq!(engine.run_ping(&mut topo, pc1, isp_ip, 2).received, 2);
    assert!(!topo.devices[&srx].nat_sessions.is_empty());

    // 2. SRX1 itself pings ISP-Srv & probes HTTP -> MUST NOT be hijacked to PC1!
    assert_eq!(
        engine.run_ping(&mut topo, srx, isp_ip, 2).received,
        2,
        "SRX1 own ping must not be hijacked by PC1 SNAT session"
    );
    assert!(
        matches!(
            engine.probe_http(&mut topo, srx, isp_ip, 80, "/"),
            HttpProbeResult::Reachable { .. }
        ),
        "SRX1 own HTTP probe must succeed after PC1 SNAT"
    );

    // 3. PC1 and PC2 concurrently contact ISP-Srv with the SAME ICMP ID (0x1000) in Simulation Mode
    // First warm ARP on PC1, PC2, SRX, ISP
    assert_eq!(engine.run_ping(&mut topo, pc2, isp_ip, 1).received, 1);

    engine.clear_traces();
    engine.mode = SimMode::Simulation;
    let _ = engine.run_ping(&mut topo, pc1, isp_ip, 1);
    let _ = engine.run_ping(&mut topo, pc2, isp_ip, 1);
    engine.run_to_completion(&mut topo);

    let pc1_got_reply = engine.trace_log.iter().any(|r| {
        r.device_id == pc1
            && matches!(
                &r.inbound_frame.payload,
                L2Payload::Ipv4(ip) if matches!(ip.payload, L3Payload::Icmp(IcmpPacket::EchoReply { id: 0x1000, .. }))
            )
    });
    let pc2_got_reply = engine.trace_log.iter().any(|r| {
        r.device_id == pc2
            && matches!(
                &r.inbound_frame.payload,
                L2Payload::Ipv4(ip) if matches!(ip.payload, L3Payload::Icmp(IcmpPacket::EchoReply { id: 0x1000, .. }))
            )
    });
    assert!(pc1_got_reply, "PC1 must receive its own EchoReply");
    assert!(pc2_got_reply, "PC2 must receive its own EchoReply");
    assert!(
        topo.devices[&srx].nat_sessions.len() >= 2,
        "Concurrent clients must occupy distinct 5-tuple NAT sessions"
    );

    // 4. .jlab v1 save/load backwards compatibility
    let saved = save_to_string("snat-test", &topo).unwrap();
    let loaded = load_from_string(&saved).unwrap();
    assert_eq!(loaded.topology.devices.len(), topo.devices.len());
}

/// P0 #2: 802.1Q ROAS (`vlan-tagging`) ingress on L3Switch, SRX, and Router:
/// (a) L3Switch standard ROAS (`unit 10 vlan-id 10`),
/// (b) `unit 0 vlan-id 10` on Router, Srx, and L3Switch,
/// (c) `unit 10 vlan-id 20` rejects VID=10 and accepts VID=20.
#[test]
fn test_p0_2_roas_vlan_tagging_l3switch_srx_and_router() {
    // (a) L3Switch standard ROAS (unit 10 vlan-id 10 without unit 0 family inet)
    {
        let mut topo = Topology::new();
        let pc = topo.add_device(DeviceKind::Pc, [0.0, 0.0]);
        let sw = topo.add_device(DeviceKind::L2Switch, [100.0, 0.0]);
        let l3sw = topo.add_device(DeviceKind::L3Switch, [200.0, 0.0]);

        topo.connect(pc, "eth0", sw, "ge-0/0/0").unwrap();
        topo.connect(sw, "ge-0/0/1", l3sw, "ge-0/0/0").unwrap();
        setup_pc_v4(&mut topo, pc, "PC1", "10.0.10.10/24", "10.0.10.1");
        cfg(
            &mut topo,
            sw,
            &[
                "set vlans V10 vlan-id 10",
                "set interfaces ge-0/0/0 unit 0 family ethernet-switching interface-mode access",
                "set interfaces ge-0/0/0 unit 0 family ethernet-switching vlan members V10",
                "set interfaces ge-0/0/1 unit 0 family ethernet-switching interface-mode trunk",
                "set interfaces ge-0/0/1 unit 0 family ethernet-switching vlan members V10",
            ],
        );
        cfg(
            &mut topo,
            l3sw,
            &[
                "set interfaces ge-0/0/0 vlan-tagging",
                "set interfaces ge-0/0/0 unit 10 vlan-id 10",
                "set interfaces ge-0/0/0 unit 10 family inet address 10.0.10.1/24",
            ],
        );
        topo.recompute_link_states();

        let mut engine = SimEngine::new();
        assert_eq!(
            engine
                .run_ping(&mut topo, pc, "10.0.10.1".parse().unwrap(), 2)
                .received,
            2,
            "L3Switch standard ROAS ge-0/0/0.10 must accept VID=10"
        );
    }

    // (b) `unit 0 vlan-id 10` on Router, Srx, and L3Switch
    for kind in [DeviceKind::Router, DeviceKind::Srx, DeviceKind::L3Switch] {
        let mut topo = Topology::new();
        let pc = topo.add_device(DeviceKind::Pc, [0.0, 0.0]);
        let sw = topo.add_device(DeviceKind::L2Switch, [100.0, 0.0]);
        let gw = topo.add_device(kind, [200.0, 0.0]);

        topo.connect(pc, "eth0", sw, "ge-0/0/0").unwrap();
        topo.connect(sw, "ge-0/0/1", gw, "ge-0/0/0").unwrap();
        setup_pc_v4(&mut topo, pc, "PC1", "10.0.10.10/24", "10.0.10.1");
        cfg(
            &mut topo,
            sw,
            &[
                "set vlans V10 vlan-id 10",
                "set interfaces ge-0/0/0 unit 0 family ethernet-switching interface-mode access",
                "set interfaces ge-0/0/0 unit 0 family ethernet-switching vlan members V10",
                "set interfaces ge-0/0/1 unit 0 family ethernet-switching interface-mode trunk",
                "set interfaces ge-0/0/1 unit 0 family ethernet-switching vlan members V10",
            ],
        );
        let mut gw_cmds = vec![
            "set interfaces ge-0/0/0 vlan-tagging",
            "set interfaces ge-0/0/0 unit 0 vlan-id 10",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.10.1/24",
        ];
        if kind == DeviceKind::Srx {
            gw_cmds.push(
                "set security zones security-zone trust interfaces ge-0/0/0.0 host-inbound-traffic system-services ping",
            );
        }
        cfg(&mut topo, gw, &gw_cmds);
        topo.recompute_link_states();

        let mut engine = SimEngine::new();
        assert_eq!(
            engine
                .run_ping(&mut topo, pc, "10.0.10.1".parse().unwrap(), 2)
                .received,
            2,
            "{kind:?} unit 0 vlan-id 10 must accept tagged VID=10"
        );
    }

    // (c) `unit 10 vlan-id 20` must reject VID=10 and accept VID=20
    {
        let mut topo = Topology::new();
        let pc10 = topo.add_device(DeviceKind::Pc, [0.0, 0.0]);
        let pc20 = topo.add_device(DeviceKind::Pc, [0.0, 100.0]);
        let sw = topo.add_device(DeviceKind::L2Switch, [100.0, 50.0]);
        let r1 = topo.add_device(DeviceKind::Router, [200.0, 50.0]);

        topo.connect(pc10, "eth0", sw, "ge-0/0/0").unwrap();
        topo.connect(pc20, "eth0", sw, "ge-0/0/1").unwrap();
        topo.connect(sw, "ge-0/0/2", r1, "ge-0/0/0").unwrap();

        setup_pc_v4(&mut topo, pc10, "PC-V10", "10.0.20.10/24", "10.0.20.1");
        setup_pc_v4(&mut topo, pc20, "PC-V20", "10.0.20.20/24", "10.0.20.1");
        cfg(
            &mut topo,
            sw,
            &[
                "set vlans V10 vlan-id 10",
                "set vlans V20 vlan-id 20",
                "set interfaces ge-0/0/0 unit 0 family ethernet-switching interface-mode access",
                "set interfaces ge-0/0/0 unit 0 family ethernet-switching vlan members V10",
                "set interfaces ge-0/0/1 unit 0 family ethernet-switching interface-mode access",
                "set interfaces ge-0/0/1 unit 0 family ethernet-switching vlan members V20",
                "set interfaces ge-0/0/2 unit 0 family ethernet-switching interface-mode trunk",
                "set interfaces ge-0/0/2 unit 0 family ethernet-switching vlan members [ V10 V20 ]",
            ],
        );
        cfg(
            &mut topo,
            r1,
            &[
                "set interfaces ge-0/0/0 vlan-tagging",
                "set interfaces ge-0/0/0 unit 10 vlan-id 20",
                "set interfaces ge-0/0/0 unit 10 family inet address 10.0.20.1/24",
            ],
        );
        topo.recompute_link_states();

        let mut engine = SimEngine::new();
        assert_eq!(
            engine
                .run_ping(&mut topo, pc10, "10.0.20.1".parse().unwrap(), 2)
                .received,
            0,
            "VID=10 must NOT wrongly match unit 10 vlan-id 20"
        );
        assert_eq!(
            engine
                .run_ping(&mut topo, pc20, "10.0.20.1".parse().unwrap(), 2)
                .received,
            2,
            "VID=20 must match unit 10 vlan-id 20"
        );
    }
}

/// P1 #3: `l3_data_bytes` preserved across ARP miss (`PendingIpPacket`) and SVI egress (IPv4 & IPv6)
/// so SRX `icmp large` & `icmp ping-death` screens cannot be bypassed on first packet or via SVI.
#[test]
fn test_p1_3_l3_data_bytes_preserved_on_arp_miss_and_svi_egress() {
    let mut topo = Topology::new();
    let pc = topo.add_device(DeviceKind::Pc, [0.0, 0.0]);
    let l3sw = topo.add_device(DeviceKind::L3Switch, [100.0, 0.0]);
    let srx = topo.add_device(DeviceKind::Srx, [200.0, 0.0]);
    let srv = topo.add_device(DeviceKind::Pc, [300.0, 0.0]);

    topo.connect(pc, "eth0", l3sw, "ge-0/0/0").unwrap();
    topo.connect(l3sw, "ge-0/0/1", srx, "ge-0/0/0").unwrap();
    topo.connect(srx, "ge-0/0/1", srv, "eth0").unwrap();

    setup_pc_v4(&mut topo, pc, "PC1", "10.0.10.10/24", "10.0.10.1");
    setup_pc_v4(&mut topo, srv, "Srv", "10.0.30.10/24", "10.0.30.1");
    if let Some(d) = topo.devices.get_mut(&pc) {
        if let Some(h) = &mut d.host {
            h.eth0_ipv6 = "2001:db8:10::10/64".parse().ok();
            h.ipv6_gateway = "2001:db8:10::1".parse().ok();
        }
        HostState::apply_to_device_interfaces(d);
    }
    if let Some(d) = topo.devices.get_mut(&srv) {
        if let Some(h) = &mut d.host {
            h.eth0_ipv6 = "2001:db8:30::10/64".parse().ok();
            h.ipv6_gateway = "2001:db8:30::1".parse().ok();
        }
        HostState::apply_to_device_interfaces(d);
    }

    cfg(
        &mut topo,
        l3sw,
        &[
            "set vlans V10 vlan-id 10",
            "set vlans V10 l3-interface irb.10",
            "set vlans V20 vlan-id 20",
            "set vlans V20 l3-interface irb.20",
            "set interfaces irb unit 10 family inet address 10.0.10.1/24",
            "set interfaces irb unit 10 family inet6 address 2001:db8:10::1/64",
            "set interfaces irb unit 20 family inet address 10.0.20.1/24",
            "set interfaces irb unit 20 family inet6 address 2001:db8:20::1/64",
            "set interfaces ge-0/0/0 unit 0 family ethernet-switching interface-mode access",
            "set interfaces ge-0/0/0 unit 0 family ethernet-switching vlan members V10",
            "set interfaces ge-0/0/1 unit 0 family ethernet-switching interface-mode access",
            "set interfaces ge-0/0/1 unit 0 family ethernet-switching vlan members V20",
            "set routing-options static route 10.0.30.0/24 next-hop 10.0.20.2",
            "set routing-options rib inet6.0 static route 2001:db8:30::/64 next-hop 2001:db8:20::2",
        ],
    );
    cfg(
        &mut topo,
        srx,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.20.2/24",
            "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:20::2/64",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.0.30.1/24",
            "set interfaces ge-0/0/1 unit 0 family inet6 address 2001:db8:30::1/64",
            "set routing-options static route 10.0.10.0/24 next-hop 10.0.20.1",
            "set routing-options rib inet6.0 static route 2001:db8:10::/64 next-hop 2001:db8:20::1",
            "set security screen ids-option untrust-scr icmp large",
            "set security screen ids-option untrust-scr icmp ping-death",
            "set security zones security-zone untrust screen untrust-scr",
            "set security zones security-zone untrust interfaces ge-0/0/0.0",
            "set security zones security-zone trust interfaces ge-0/0/1.0",
            "set security policies from-zone untrust to-zone trust policy allow-all match source-address any",
            "set security policies from-zone untrust to-zone trust policy allow-all match destination-address any",
            "set security policies from-zone untrust to-zone trust policy allow-all match application any",
            "set security policies from-zone untrust to-zone trust policy allow-all then permit",
        ],
    );
    topo.recompute_link_states();

    let mut engine = SimEngine::new();
    // Cold ARP + SVI egress: first ping with size=2000 MUST be blocked by `icmp large`!
    let res_large = engine.run_ping_in_vrf_with_options(
        &mut topo,
        pc,
        "10.0.30.10".parse().unwrap(),
        1,
        64,
        None,
        None,
        Some(2000),
    );
    assert_eq!(res_large.received, 0, "Large ICMP must be dropped on cold ARP + SVI");
    let stats = topo.devices[&srx].security.screen_stats.get("untrust").unwrap();
    assert_eq!(stats.by_option.get("icmp large").copied().unwrap_or(0), 1);

    // Ping of death (size=65520) via SVI with warm ARP MUST trigger `icmp ping-death`
    let res_pod = engine.run_ping_in_vrf_with_options(
        &mut topo,
        pc,
        "10.0.30.10".parse().unwrap(),
        1,
        64,
        None,
        None,
        Some(65520),
    );
    assert_eq!(res_pod.received, 0);
    let stats = topo.devices[&srx].security.screen_stats.get("untrust").unwrap();
    assert_eq!(stats.by_option.get("icmp ping-death").copied().unwrap_or(0), 1);

    // IPv6 SVI egress with size=2000 MUST also trigger `icmp large`
    let res_v6_large = engine.run_ping_v6_with_all_options(
        &mut topo,
        pc,
        "2001:db8:30::10".parse().unwrap(),
        1,
        64,
        None,
        Some(2000),
    );
    assert_eq!(res_v6_large.received, 0, "Large ICMPv6 via SVI must be dropped");
    let stats = topo.devices[&srx].security.screen_stats.get("untrust").unwrap();
    assert_eq!(stats.by_option.get("icmp large").copied().unwrap_or(0), 2);
}

/// P1 #4: SRX security policy, interface SNAT, flow session, and ECMP forwarding must all use the same pre-SNAT flow hash.
#[test]
fn test_p1_4_srx_ecmp_consistent_flow_hash() {
    let mut topo = Topology::new();
    let sw = topo.add_device(DeviceKind::L2Switch, [50.0, 50.0]);
    let srx = topo.add_device(DeviceKind::Srx, [150.0, 50.0]);
    let isp_a = topo.add_device(DeviceKind::Router, [250.0, 0.0]);
    let isp_b = topo.add_device(DeviceKind::Router, [250.0, 100.0]);
    let dst = topo.add_device(DeviceKind::Router, [350.0, 50.0]);

    let mut pcs = Vec::new();
    for i in 0..6u8 {
        let p = topo.add_device(DeviceKind::Pc, [0.0, i as f32 * 30.0]);
        topo.connect(p, "eth0", sw, &format!("ge-0/0/{i}")).unwrap();
        setup_pc_v4(
            &mut topo,
            p,
            &format!("PC{}", i + 1),
            &format!("10.0.10.{}/24", 10 + i),
            "10.0.10.1",
        );
        pcs.push(p);
    }

    topo.connect(sw, "ge-0/0/7", srx, "ge-0/0/0").unwrap();
    topo.connect(srx, "ge-0/0/1", isp_a, "ge-0/0/0").unwrap();
    topo.connect(srx, "ge-0/0/2", isp_b, "ge-0/0/0").unwrap();
    topo.connect(isp_a, "ge-0/0/1", dst, "ge-0/0/0").unwrap();
    topo.connect(isp_b, "ge-0/0/1", dst, "ge-0/0/1").unwrap();

    cfg(
        &mut topo,
        srx,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.10.1/24",
            "set interfaces ge-0/0/1 unit 0 family inet address 198.51.100.1/30",
            "set interfaces ge-0/0/2 unit 0 family inet address 203.0.113.1/30",
            "set policy-options policy-statement lb then load-balance per-packet",
            "set routing-options forwarding-table export lb",
            "set security zones security-zone trust interfaces ge-0/0/0.0",
            "set security zones security-zone isp-a interfaces ge-0/0/1.0",
            "set security zones security-zone isp-b interfaces ge-0/0/2.0",
            "set security policies from-zone trust to-zone isp-a policy allow-a match source-address any",
            "set security policies from-zone trust to-zone isp-a policy allow-a match destination-address any",
            "set security policies from-zone trust to-zone isp-a policy allow-a match application any",
            "set security policies from-zone trust to-zone isp-a policy allow-a then permit",
            "set security policies from-zone trust to-zone isp-b policy deny-b match source-address any",
            "set security policies from-zone trust to-zone isp-b policy deny-b match destination-address any",
            "set security policies from-zone trust to-zone isp-b policy deny-b match application any",
            "set security policies from-zone trust to-zone isp-b policy deny-b then deny",
            "set security nat source rule-set rs-a from zone trust",
            "set security nat source rule-set rs-a to zone isp-a",
            "set security nat source rule-set rs-a rule r1 match source-address 10.0.10.0/24",
            "set security nat source rule-set rs-a rule r1 then source-nat interface",
        ],
    );
    cfg(
        &mut topo,
        isp_a,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 198.51.100.2/30",
            "set interfaces ge-0/0/1 unit 0 family inet address 172.16.1.1/30",
            "set routing-options static route 192.0.2.0/24 next-hop 172.16.1.2",
        ],
    );
    cfg(
        &mut topo,
        isp_b,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 203.0.113.2/30",
            "set interfaces ge-0/0/1 unit 0 family inet address 172.16.2.1/30",
            "set routing-options static route 192.0.2.0/24 next-hop 172.16.2.2",
        ],
    );
    cfg(
        &mut topo,
        dst,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 172.16.1.2/30",
            "set interfaces ge-0/0/1 unit 0 family inet address 172.16.2.2/30",
            "set interfaces lo0 unit 0 family inet address 192.0.2.1/32",
            "set routing-options static route 198.51.100.0/30 next-hop 172.16.1.1",
            "set routing-options static route 203.0.113.0/30 next-hop 172.16.2.1",
        ],
    );
    topo.recompute_link_states();

    // Inject ECMP dynamic route on SRX pointing to both isp-a (ge-0/0/1) and isp-b (ge-0/0/2)
    topo.devices.get_mut(&srx).unwrap().dynamic_routes.push(DynamicRoute {
        protocol: RoutingProtocol::Ospf,
        prefix: "192.0.2.0/24".parse().unwrap(),
        next_hop_ip: "198.51.100.2".parse().unwrap(),
        egress_if: "ge-0/0/1".into(),
        preference: 10,
        metric: 10,
        as_path: Vec::new(),
        local_pref: 100,
        med: 0,
        vrf: None,
        mpls_push_labels: Vec::new(),
        ecmp_next_hops: vec![("203.0.113.2".parse().unwrap(), "ge-0/0/2".into())],
    });

    let mut engine = SimEngine::new();
    let mut allowed_count = 0usize;
    let mut denied_count = 0usize;

    for &pc in &pcs {
        engine.clear_traces();
        let res = engine.run_ping(&mut topo, pc, "192.0.2.1".parse().unwrap(), 1);
        let exited_isp_b = engine
            .trace_log
            .iter()
            .any(|r| r.device_id == srx && r.outputs.iter().any(|(oif, _)| oif == "ge-0/0/2"));
        assert!(
            !exited_isp_b,
            "No flow may ever bypass deny-b and exit ge-0/0/2!"
        );
        if res.received == 1 {
            allowed_count += 1;
            // Verify packet exiting ge-0/0/1 used ge-0/0/1's SNAT IP 198.51.100.1
            let used_isp_a_snat = engine.trace_log.iter().any(|r| {
                r.device_id == srx
                    && r.outputs.iter().any(|(oif, f)| {
                        oif == "ge-0/0/1"
                            && matches!(&f.payload, L2Payload::Ipv4(ip) if ip.src_ip == "198.51.100.1".parse::<Ipv4Addr>().unwrap())
                    })
            });
            assert!(used_isp_a_snat, "Permitted isp-a flow must be SNAT'd to ge-0/0/1 IP");
        } else {
            denied_count += 1;
        }
    }

    assert!(allowed_count > 0, "Expected at least one ECMP flow hashed to isp-a");
    assert!(denied_count > 0, "Expected at least one ECMP flow hashed to isp-b and denied");
}

/// P1 #5: `ServiceProbe` reply resolves DNAT & Static 1:1 NAT VIPs to the internal server's DeviceId.
#[test]
fn test_p1_5_service_probe_resolves_dnat_and_static_nat_responder_id() {
    let mut topo = Topology::new();
    let client = topo.add_device(DeviceKind::Pc, [0.0, 0.0]);
    let srx = topo.add_device(DeviceKind::Srx, [100.0, 0.0]);
    let srv = topo.add_device(DeviceKind::Pc, [200.0, 0.0]);

    topo.connect(client, "eth0", srx, "ge-0/0/0").unwrap();
    topo.connect(srx, "ge-0/0/1", srv, "eth0").unwrap();

    setup_pc_v4(&mut topo, client, "Client", "203.0.113.10/24", "203.0.113.1");
    setup_pc_v4(&mut topo, srv, "IntSrv", "10.0.10.20/24", "10.0.10.1");
    if let Some(h) = topo.devices.get_mut(&srv).unwrap().host.as_mut() {
        h.services.ftp_enabled = true;
    }

    cfg(
        &mut topo,
        srx,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 203.0.113.1/24",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.0.10.1/24",
            "set security zones security-zone untrust interfaces ge-0/0/0.0",
            "set security zones security-zone trust interfaces ge-0/0/1.0",
            "set security policies from-zone untrust to-zone trust policy allow-srv match source-address any",
            "set security policies from-zone untrust to-zone trust policy allow-srv match destination-address any",
            "set security policies from-zone untrust to-zone trust policy allow-srv match application any",
            "set security policies from-zone untrust to-zone trust policy allow-srv then permit",
            // Floating Static 1:1 VIP 203.0.113.50 <-> 10.0.10.20
            "set security nat proxy-arp interface ge-0/0/0.0 address 203.0.113.50/32",
            "set security nat static rule-set rs-st from zone untrust",
            "set security nat static rule-set rs-st rule r1 match destination-address 203.0.113.50/32",
            "set security nat static rule-set rs-st rule r1 then static-nat prefix 10.0.10.20/32",
            // Interface-IP DNAT port-forward 203.0.113.1:21 -> 10.0.10.20:21
            "set security nat destination pool ftp-pool address 10.0.10.20/32 port 21",
            "set security nat destination rule-set rs-dn from zone untrust",
            "set security nat destination rule-set rs-dn rule r-ftp match destination-address 203.0.113.1/32",
            "set security nat destination rule-set rs-dn rule r-ftp match destination-port 21",
            "set security nat destination rule-set rs-dn rule r-ftp then destination-nat pool ftp-pool",
        ],
    );
    topo.recompute_link_states();

    let mut engine = SimEngine::new();
    // (a) Floating Static 1:1 VIP must return `srv`, NOT `client`
    let (resp_static, _) = engine
        .probe_service(
            &mut topo,
            client,
            "203.0.113.50".parse().unwrap(),
            ServiceProto::Ftp,
            21,
            "LIST",
        )
        .unwrap();
    assert_eq!(resp_static, srv, "Static 1:1 NAT VIP must resolve to internal server");

    // (b) Interface-IP DNAT port-forward must return `srv`, NOT `srx`
    let (resp_dnat, _) = engine
        .probe_service(
            &mut topo,
            client,
            "203.0.113.1".parse().unwrap(),
            ServiceProto::Ftp,
            21,
            "LIST",
        )
        .unwrap();
    assert_eq!(resp_dnat, srv, "Interface-IP DNAT port-forward must resolve to internal server");
}

/// P1 #6: DHCP transit router forwarding, Junos DHCP release lease cleanup, collision-free pool allocation,
/// and ROAS relay 802.1Q tagging.
#[test]
fn test_p1_6_dhcp_transit_roas_relay_pool_uniqueness_and_junos_release() {
    let mut topo = Topology::new();
    let pc1 = topo.add_device(DeviceKind::Pc, [0.0, 0.0]);
    let pc2 = topo.add_device(DeviceKind::Pc, [0.0, 80.0]);
    let pc3 = topo.add_device(DeviceKind::Pc, [0.0, 160.0]);
    let sw = topo.add_device(DeviceKind::L2Switch, [80.0, 80.0]);
    let r_relay = topo.add_device(DeviceKind::Router, [160.0, 80.0]);
    let r_transit = topo.add_device(DeviceKind::Router, [240.0, 80.0]);
    let r_dhcp = topo.add_device(DeviceKind::Router, [320.0, 80.0]);

    topo.connect(pc1, "eth0", sw, "ge-0/0/0").unwrap();
    topo.connect(pc2, "eth0", sw, "ge-0/0/1").unwrap();
    topo.connect(pc3, "eth0", sw, "ge-0/0/2").unwrap();
    topo.connect(sw, "ge-0/0/3", r_relay, "ge-0/0/0").unwrap();
    topo.connect(r_relay, "ge-0/0/1", r_transit, "ge-0/0/0").unwrap();
    topo.connect(r_transit, "ge-0/0/1", r_dhcp, "ge-0/0/0").unwrap();

    cfg(
        &mut topo,
        sw,
        &[
            "set vlans V10 vlan-id 10",
            "set interfaces ge-0/0/0 unit 0 family ethernet-switching interface-mode access",
            "set interfaces ge-0/0/0 unit 0 family ethernet-switching vlan members V10",
            "set interfaces ge-0/0/1 unit 0 family ethernet-switching interface-mode access",
            "set interfaces ge-0/0/1 unit 0 family ethernet-switching vlan members V10",
            "set interfaces ge-0/0/2 unit 0 family ethernet-switching interface-mode access",
            "set interfaces ge-0/0/2 unit 0 family ethernet-switching vlan members V10",
            "set interfaces ge-0/0/3 unit 0 family ethernet-switching interface-mode trunk",
            "set interfaces ge-0/0/3 unit 0 family ethernet-switching vlan members V10",
        ],
    );
    // R-Relay: ROAS sub-interface ge-0/0/0.10 + DHCP relay to R-DHCP across R-Transit
    cfg(
        &mut topo,
        r_relay,
        &[
            "set interfaces ge-0/0/0 vlan-tagging",
            "set interfaces ge-0/0/0 unit 10 vlan-id 10",
            "set interfaces ge-0/0/0 unit 10 family inet address 10.0.10.1/24",
            "set interfaces ge-0/0/1 unit 0 family inet address 172.16.1.1/30",
            "set routing-options static route 172.16.2.0/30 next-hop 172.16.1.2",
            "set forwarding-options dhcp-relay server-group SG 172.16.2.2",
            "set forwarding-options dhcp-relay group G1 active-server-group SG",
            "set forwarding-options dhcp-relay group G1 interface ge-0/0/0.10",
        ],
    );
    // R-Transit: pure transit router (no DHCP server, no DHCP relay)
    cfg(
        &mut topo,
        r_transit,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 172.16.1.2/30",
            "set interfaces ge-0/0/1 unit 0 family inet address 172.16.2.1/30",
            "set routing-options static route 10.0.10.0/24 next-hop 172.16.1.1",
        ],
    );
    // R-DHCP: Junos DHCP server with a 2-IP pool (.10 - .11)
    cfg(
        &mut topo,
        r_dhcp,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 172.16.2.2/30",
            "set routing-options static route 10.0.10.0/24 next-hop 172.16.2.1",
            "set system services dhcp-local-server group g1 interface ge-0/0/0.0",
            "set access address-assignment pool P1 family inet network 10.0.10.0/24",
            "set access address-assignment pool P1 family inet range R1 low 10.0.10.10",
            "set access address-assignment pool P1 family inet range R1 high 10.0.10.11",
            "set access address-assignment pool P1 family inet dhcp-attributes router 10.0.10.1",
        ],
    );
    topo.recompute_link_states();

    let mut engine = SimEngine::new();
    // (a)+(d) Relayed DHCP through R-Transit and back onto ROAS ge-0/0/0.10 succeeds!
    let lease1 = engine
        .run_dhcp_renew(&mut topo, pc1)
        .expect("PC1 DHCP renew through transit router + ROAS relay must succeed");
    let lease2 = engine
        .run_dhcp_renew(&mut topo, pc2)
        .expect("PC2 DHCP renew must succeed");
    // (c) No duplicate IP allocation in small pool
    assert_ne!(
        lease1.addr, lease2.addr,
        "Junos DHCP pool must never hand out duplicate IPs"
    );
    // 3rd PC must fail because 2-IP pool is exhausted
    assert!(
        engine.run_dhcp_renew(&mut topo, pc3).is_err(),
        "Exhausted 2-IP pool must not overwrite existing leases"
    );

    // (b) Routed DHCP Release traverses R-Relay & R-Transit and removes Junos lease on R-DHCP!
    let _ = engine.run_dhcp_release(&mut topo, pc1);
    let pc1_mac = topo.devices[&pc1].interfaces["eth0"].mac;
    assert!(
        !topo.devices[&r_dhcp].junos_dhcp_leases.contains_key(&pc1_mac),
        "Junos DHCP server must remove released lease after routed Release"
    );
    // Now PC3 can obtain the freed IP!
    let lease3 = engine
        .run_dhcp_renew(&mut topo, pc3)
        .expect("PC3 should get freed IP after PC1 release");
    assert_eq!(lease3.addr, lease1.addr);
}

/// P1 #7: `RouteNextHop::Interface` handles `.0` interface names, ARPs for `dst_ip` on Ethernet,
/// and enforces `.0` + VRF scoping in `format_routing_table_for`.
#[test]
fn test_p1_7_route_next_hop_interface_dot_zero_and_arp_dst_ip() {
    let mut topo = Topology::new();
    let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    let host = topo.add_device(DeviceKind::Pc, [100.0, 0.0]);

    topo.connect(r1, "ge-0/0/1", host, "eth0").unwrap();
    setup_pc_v4(&mut topo, host, "Host", "10.99.0.10/24", "10.99.0.1");

    cfg(
        &mut topo,
        r1,
        &[
            "set interfaces ge-0/0/1 unit 0 family inet address 10.99.0.1/30",
            "set routing-options static route 10.99.0.0/24 next-hop ge-0/0/1.0",
        ],
    );
    topo.recompute_link_states();

    let table = format_routing_table(&topo.devices[&r1]);
    assert!(
        table.contains("*[Static/5]"),
        "Static route with next-hop ge-0/0/1.0 must be active in inet.0: {table}"
    );

    let mut engine = SimEngine::new();
    let res = engine.run_ping(&mut topo, r1, "10.99.0.10".parse().unwrap(), 2);
    assert_eq!(
        res.received, 2,
        "RouteNextHop::Interface ge-0/0/1.0 must ARP for dst_ip (10.99.0.10) instead of 0.0.0.0"
    );
}

/// P1 #8: `resolve_next_hop_mac_v6` handles SRX L2 LAG, routed `aeX`, and trunk `native_vlan`.
#[test]
fn test_p1_8_ipv6_over_srx_l2_lag_routed_ae_and_native_vlan() {
    // (a) SRX L2 LAG ae0 -> irb.10 IPv6
    {
        let mut topo = Topology::new();
        let pc = topo.add_device(DeviceKind::Pc, [0.0, 0.0]);
        let sw = topo.add_device(DeviceKind::L2Switch, [100.0, 0.0]);
        let srx = topo.add_device(DeviceKind::Srx, [200.0, 0.0]);

        topo.connect(pc, "eth0", sw, "ge-0/0/0").unwrap();
        topo.connect(sw, "ge-0/0/1", srx, "ge-0/0/1").unwrap();
        topo.connect(sw, "ge-0/0/2", srx, "ge-0/0/2").unwrap();

        setup_pc_v6(&mut topo, pc, "PC1", "2001:db8:10::10/64", "2001:db8:10::1");
        cfg(
            &mut topo,
            sw,
            &[
                "set chassis aggregated-devices ethernet device-count 1",
                "set vlans V10 vlan-id 10",
                "set interfaces ge-0/0/0 unit 0 family ethernet-switching interface-mode access",
                "set interfaces ge-0/0/0 unit 0 family ethernet-switching vlan members V10",
                "set interfaces ge-0/0/1 ether-options 802.3ad ae0",
                "set interfaces ge-0/0/2 ether-options 802.3ad ae0",
                "set interfaces ae0 native-vlan-id 10",
                "set interfaces ae0 unit 0 family ethernet-switching interface-mode trunk",
                "set interfaces ae0 unit 0 family ethernet-switching vlan members V10",
            ],
        );
        cfg(
            &mut topo,
            srx,
            &[
                "set chassis aggregated-devices ethernet device-count 1",
                "set vlans V10 vlan-id 10",
                "set vlans V10 l3-interface irb.10",
                "set interfaces irb unit 10 family inet6 address 2001:db8:10::1/64",
                "set interfaces ge-0/0/1 ether-options 802.3ad ae0",
                "set interfaces ge-0/0/2 ether-options 802.3ad ae0",
                "set interfaces ae0 native-vlan-id 10",
                "set interfaces ae0 unit 0 family ethernet-switching interface-mode trunk",
                "set interfaces ae0 unit 0 family ethernet-switching vlan members V10",
                "set security zones security-zone trust interfaces irb.10 host-inbound-traffic system-services ping",
            ],
        );
        topo.recompute_link_states();

        let mut engine = SimEngine::new();
        assert_eq!(
            engine
                .run_ping_v6(&mut topo, pc, "2001:db8:10::1".parse().unwrap(), 2)
                .received,
            2,
            "IPv6 ping from PC behind SRX L2 LAG + native VLAN to irb.10 must succeed"
        );
        assert_eq!(
            engine
                .run_ping_v6(&mut topo, srx, "2001:db8:10::10".parse().unwrap(), 2)
                .received,
            2,
            "IPv6 ping from SRX irb.10 over L2 LAG + native VLAN to PC must succeed"
        );
    }

    // (b) Routed LAG ae0 (family inet6) between two routers resolves peer ae0 MAC (not broadcast)
    {
        let mut topo = Topology::new();
        let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
        let r2 = topo.add_device(DeviceKind::Router, [100.0, 0.0]);

        topo.connect(r1, "ge-0/0/0", r2, "ge-0/0/0").unwrap();
        topo.connect(r1, "ge-0/0/1", r2, "ge-0/0/1").unwrap();

        cfg(
            &mut topo,
            r1,
            &[
                "set chassis aggregated-devices ethernet device-count 1",
                "set interfaces ge-0/0/0 ether-options 802.3ad ae0",
                "set interfaces ge-0/0/1 ether-options 802.3ad ae0",
                "set interfaces ae0 unit 0 family inet6 address 2001:db8:ae::1/64",
            ],
        );
        cfg(
            &mut topo,
            r2,
            &[
                "set chassis aggregated-devices ethernet device-count 1",
                "set interfaces ge-0/0/0 ether-options 802.3ad ae0",
                "set interfaces ge-0/0/1 ether-options 802.3ad ae0",
                "set interfaces ae0 unit 0 family inet6 address 2001:db8:ae::2/64",
            ],
        );
        topo.recompute_link_states();

        let mut engine = SimEngine::new();
        let res = engine.run_ping_v6(&mut topo, r1, "2001:db8:ae::2".parse().unwrap(), 2);
        assert_eq!(res.received, 2, "IPv6 over routed ae0 must succeed");
        let r2_ae0_mac = topo.devices[&r2].interfaces["ae0"].mac;
        let resolved_unicast = engine
            .trace_log
            .iter()
            .any(|r| r.device_id == r2 && r.inbound_frame.dst_mac == r2_ae0_mac);
        assert!(
            resolved_unicast,
            "Routed ae0 IPv6 must resolve peer ae0 unicast MAC instead of broadcast"
        );
    }
}

/// P1 #9: `recompute_link_states` propagates `aeX` link state down to `aeX.<unit>` sub-interfaces.
#[test]
fn test_p1_9_recompute_link_states_updates_lag_subinterfaces() {
    let mut topo = Topology::new();
    let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    let r2 = topo.add_device(DeviceKind::Router, [100.0, 0.0]);
    let lid = topo.connect(r1, "ge-0/0/0", r2, "ge-0/0/0").unwrap();

    cfg(
        &mut topo,
        r1,
        &[
            "set chassis aggregated-devices ethernet device-count 1",
            "set interfaces ge-0/0/0 ether-options 802.3ad ae0",
            "set interfaces ae0 vlan-tagging",
            "set interfaces ae0 unit 10 vlan-id 10",
            "set interfaces ae0 unit 10 family inet address 10.0.10.1/24",
        ],
    );
    topo.recompute_link_states();

    assert!(topo.devices[&r1].interfaces["ae0"].is_up());
    assert!(topo.devices[&r1].interfaces["ae0.10"].is_up());

    // Disconnect only member -> both ae0 and ae0.10 must go down and Direct route must disappear
    topo.disconnect(lid);
    assert!(!topo.devices[&r1].interfaces["ae0"].is_up());
    assert!(
        !topo.devices[&r1].interfaces["ae0.10"].is_up(),
        "ae0.10 must go down when ae0 has 0 up members"
    );
    let rt = format_routing_table(&topo.devices[&r1]);
    assert!(
        !rt.contains("10.0.10.0/24"),
        "Dead Direct route on ae0.10 must not stay active: {rt}"
    );
}

/// P1 #10: Wireless AP bridges intra-BSS client-to-client L2 traffic and isolates broadcasts across SSID VLANs.
#[test]
fn test_p1_10_wireless_ap_intra_bss_and_vlan_broadcast_isolation() {
    let mut topo = Topology::new();
    let l3sw = topo.add_device(DeviceKind::L3Switch, [100.0, 0.0]);
    let ac = topo.add_device(DeviceKind::MistAc, [100.0, 100.0]);
    let ap = topo.add_device(DeviceKind::WirelessAp, [200.0, 0.0]);
    let lap1 = topo.add_device(DeviceKind::Pc, [300.0, 0.0]);
    let lap2 = topo.add_device(DeviceKind::Pc, [300.0, 80.0]);
    let guest = topo.add_device(DeviceKind::Pc, [300.0, 160.0]);

    topo.connect(l3sw, "ge-0/0/0", ap, "ge-0/0/0").unwrap();
    topo.connect(l3sw, "ge-0/0/1", ac, "ge-0/0/0").unwrap();

    cfg(
        &mut topo,
        l3sw,
        &[
            "set vlans CORP vlan-id 100",
            "set vlans CORP l3-interface irb.100",
            "set vlans GUEST vlan-id 200",
            "set vlans GUEST l3-interface irb.200",
            "set interfaces irb unit 100 family inet address 10.100.0.1/24",
            "set interfaces irb unit 200 family inet address 10.200.0.1/24",
            "set interfaces ge-0/0/0 unit 0 family ethernet-switching interface-mode trunk",
            "set interfaces ge-0/0/0 unit 0 family ethernet-switching vlan members [ CORP GUEST ]",
        ],
    );

    if let Some(d) = topo.devices.get_mut(&ac) {
        if let Some(a) = &mut d.ac {
            a.wlans = vec![
                WlanProfile {
                    id: 1,
                    ssid: "Corp-WiFi".into(),
                    vlan_id: 100,
                    security: WirelessSecurity::Open,
                    enabled: true,
                },
                WlanProfile {
                    id: 2,
                    ssid: "Guest-WiFi".into(),
                    vlan_id: 200,
                    security: WirelessSecurity::Open,
                    enabled: true,
                },
            ];
        }
    }
    topo.devices.get_mut(&ap).unwrap().ap.as_mut().unwrap().adopted_by = Some(ac);

    for (id, name, ssid, ip, gw) in [
        (lap1, "Lap1", "Corp-WiFi", "10.100.0.11/24", "10.100.0.1"),
        (lap2, "Lap2", "Corp-WiFi", "10.100.0.12/24", "10.100.0.1"),
        (guest, "Guest1", "Guest-WiFi", "10.200.0.21/24", "10.200.0.1"),
    ] {
        let d = topo.devices.get_mut(&id).unwrap();
        d.name = name.into();
        if let Some(h) = &mut d.host {
            h.wlan_connected_ap = Some(ap);
            h.wlan_ssid = Some(ssid.into());
            h.wlan_ip = ip.parse().ok();
            h.gateway = gw.parse().ok();
        }
        HostState::apply_to_device_interfaces(d);
    }
    topo.recompute_link_states();

    let mut engine = SimEngine::new();
    // (a) Intra-BSS client-to-client ping on same AP & SSID VLAN 100 must succeed!
    assert_eq!(
        engine
            .run_ping(&mut topo, lap1, "10.100.0.12".parse().unwrap(), 2)
            .received,
        2,
        "Two wireless clients on the same AP/SSID must be able to ping/ARP each other"
    );

    // (b) Broadcast on Corp VLAN 100 (e.g. ARP from L3SW irb.100) must NOT leak to Guest VLAN 200!
    engine.clear_traces();
    let _ = engine.send_custom_pdu(
        &mut topo,
        l3sw,
        "ARP",
        "10.100.0.99".parse().unwrap(),
        0,
        0,
        64,
        1,
    );
    let lap1_saw_corp_arp = engine.trace_log.iter().any(|r| r.device_id == lap1);
    let guest_saw_corp_arp = engine.trace_log.iter().any(|r| r.device_id == guest);
    assert!(lap1_saw_corp_arp, "Corp client should receive VLAN 100 broadcast");
    assert!(
        !guest_saw_corp_arp,
        "Guest client on VLAN 200 must NOT receive VLAN 100 broadcasts"
    );
}

/// P1 #11: `run_ipv6_slaac_or_dhcpv6`, `adopt_ap_capwap`, and `authenticate_dot1x` must respect `SimMode::Simulation`.
#[test]
fn test_p1_11_simulation_mode_does_not_flush_queue() {
    let mut topo = build_lab("jncia-ipv6-fw-sec").unwrap();
    let pc1 = topo
        .devices
        .values()
        .find(|d| d.name == "PC1")
        .unwrap()
        .id;

    let mut engine = SimEngine::new();
    engine.mode = SimMode::Simulation;

    let dot1x_res = engine.authenticate_dot1x(&mut topo, pc1);
    assert!(dot1x_res.is_err());
    assert!(
        dot1x_res.unwrap_err().contains("[Simulation Mode]"),
        "authenticate_dot1x must report Simulation Mode"
    );
    assert_eq!(engine.pending_count(), 1, "EAPoL frame must stay queued");

    let slaac_res = engine.run_ipv6_slaac_or_dhcpv6(&mut topo, pc1);
    assert!(slaac_res.is_err());
    assert!(slaac_res.unwrap_err().contains("[Simulation Mode]"));
    assert_eq!(
        engine.pending_count(),
        2,
        "RS frame must be queued without flushing earlier EAPoL frame"
    );

    // Also test adopt_ap_capwap in Simulation Mode
    let mut wtopo = Topology::starter_wireless_ac_lab();
    let ap_id = wtopo
        .devices
        .values()
        .find(|d| d.kind == DeviceKind::WirelessAp)
        .unwrap()
        .id;
    let before = engine.pending_count();
    let capwap_res = engine.adopt_ap_capwap(&mut wtopo, ap_id);
    assert!(capwap_res.is_err());
    assert!(capwap_res.unwrap_err().contains("[Simulation Mode]"));
    assert!(
        engine.pending_count() > before,
        "CAPWAP Join-Request must stay queued without flushing earlier events"
    );
}

/// P2 #12–#19 regressions.
#[test]
fn test_p2_12_to_19_regressions() {
    // #12: Disabled L2 LAG `ae0` drops ingress frames on up member
    {
        let mut topo = Topology::new();
        let pc1 = topo.add_device(DeviceKind::Pc, [0.0, 0.0]);
        let pc2 = topo.add_device(DeviceKind::Pc, [200.0, 0.0]);
        let sw = topo.add_device(DeviceKind::L2Switch, [100.0, 0.0]);
        topo.connect(pc1, "eth0", sw, "ge-0/0/0").unwrap();
        topo.connect(pc2, "eth0", sw, "ge-0/0/1").unwrap();
        setup_pc_v4(&mut topo, pc1, "PC1", "10.0.0.1/24", "10.0.0.254");
        setup_pc_v4(&mut topo, pc2, "PC2", "10.0.0.2/24", "10.0.0.254");
        cfg(
            &mut topo,
            sw,
            &[
                "set chassis aggregated-devices ethernet device-count 1",
                "set interfaces ge-0/0/0 ether-options 802.3ad ae0",
                "set interfaces ae0 disable",
            ],
        );
        topo.recompute_link_states();
        let mut engine = SimEngine::new();
        assert_eq!(
            engine
                .run_ping(&mut topo, pc1, "10.0.0.2".parse().unwrap(), 1)
                .received,
            0,
            "Disabled ae0 must drop ingress frames"
        );
        assert!(topo.devices[&sw].mac_table.is_empty());
    }

    // #13: SVI broadcast denial does NOT set `dropped_reason` on L2-flooded frame
    {
        let mut topo = Topology::new();
        let pc = topo.add_device(DeviceKind::Pc, [0.0, 0.0]);
        let srx = topo.add_device(DeviceKind::Srx, [100.0, 0.0]);
        let srv = topo.add_device(DeviceKind::Pc, [200.0, 0.0]);
        topo.connect(pc, "eth0", srx, "ge-0/0/0").unwrap();
        topo.connect(srv, "eth0", srx, "ge-0/0/1").unwrap();
        setup_pc_v4(&mut topo, srv, "DhcpSrv", "10.0.10.2/24", "10.0.10.1");
        topo.devices.get_mut(&srv).unwrap().host.as_mut().unwrap().services.dhcp.enabled = true;
        cfg(
            &mut topo,
            srx,
            &[
                "set vlans V10 vlan-id 10",
                "set vlans V10 l3-interface irb.10",
                "set interfaces irb unit 10 family inet address 10.0.10.1/24",
                "set interfaces ge-0/0/0 unit 0 family ethernet-switching interface-mode access",
                "set interfaces ge-0/0/0 unit 0 family ethernet-switching vlan members V10",
                "set interfaces ge-0/0/1 unit 0 family ethernet-switching interface-mode access",
                "set interfaces ge-0/0/1 unit 0 family ethernet-switching vlan members V10",
                // Zone allows only ping (NOT dhcp) on irb.10
                "set security zones security-zone lan interfaces irb.10",
                "set security zones security-zone lan host-inbound-traffic system-services ping",
            ],
        );
        topo.recompute_link_states();
        let mut engine = SimEngine::new();
        let _ = engine.run_dhcp_renew(&mut topo, pc);
        let flooded_discover = engine
            .trace_log
            .iter()
            .find(|r| r.device_id == srx && r.ingress_if == "ge-0/0/0" && !r.outputs.is_empty())
            .expect("SRX must flood broadcast DHCP Discover across VLAN 10");
        assert!(
            flooded_discover.dropped_reason.is_none(),
            "L2-flooded broadcast frame must not have dropped_reason set when SVI denies local DHCP"
        );
    }

    // #14: VRF dynamic route does NOT leak into global inet.0 on overlapping subnets
    {
        let mut topo = Topology::new();
        let ce1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
        let pe = topo.add_device(DeviceKind::Router, [100.0, 0.0]);
        let vrf_nh = topo.add_device(DeviceKind::Router, [200.0, 0.0]);
        let global_nh = topo.add_device(DeviceKind::Router, [200.0, 100.0]);

        topo.connect(ce1, "ge-0/0/0", pe, "ge-0/0/0").unwrap();
        topo.connect(pe, "ge-0/0/1", vrf_nh, "ge-0/0/0").unwrap();
        topo.connect(pe, "ge-0/0/2", global_nh, "ge-0/0/0").unwrap();

        cfg(
            &mut topo,
            ce1,
            &[
                "set interfaces ge-0/0/0 unit 0 family inet address 10.1.0.2/24",
                "set routing-options static route 10.50.0.0/24 next-hop 10.1.0.1",
            ],
        );
        cfg(
            &mut topo,
            pe,
            &[
                "set interfaces ge-0/0/0 unit 0 family inet address 10.1.0.1/24",
                "set interfaces ge-0/0/1 unit 0 family inet address 192.168.1.1/24",
                "set interfaces ge-0/0/2 unit 0 family inet address 192.168.1.1/24",
                "set routing-instances CUST instance-type virtual-router",
                "set routing-instances CUST interface ge-0/0/0.0",
                "set routing-instances CUST interface ge-0/0/1.0",
            ],
        );
        cfg(
            &mut topo,
            vrf_nh,
            &[
                "set interfaces ge-0/0/0 unit 0 family inet address 192.168.1.2/24",
                "set interfaces lo0 unit 0 family inet address 10.50.0.1/32",
                "set routing-options static route 10.1.0.0/24 next-hop 192.168.1.1",
            ],
        );
        cfg(
            &mut topo,
            global_nh,
            &[
                "set interfaces ge-0/0/0 unit 0 family inet address 192.168.1.2/24",
            ],
        );
        topo.recompute_link_states();

        // Inject non-MPLS dynamic route in VRF CUST pointing to 192.168.1.2 via ge-0/0/1
        topo.devices.get_mut(&pe).unwrap().dynamic_routes.push(DynamicRoute {
            protocol: RoutingProtocol::Ospf,
            prefix: "10.50.0.0/24".parse().unwrap(),
            next_hop_ip: "192.168.1.2".parse().unwrap(),
            egress_if: "ge-0/0/1".into(),
            preference: 10,
            metric: 10,
            as_path: Vec::new(),
            local_pref: 100,
            med: 0,
            vrf: Some("CUST".into()),
            mpls_push_labels: Vec::new(),
            ecmp_next_hops: Vec::new(),
        });

        let mut engine = SimEngine::new();
        let res = engine.run_ping(&mut topo, ce1, "10.50.0.1".parse().unwrap(), 1);
        assert_eq!(res.received, 1, "VRF transit traffic must stay in VRF CUST");
        let leaked_to_global = engine
            .trace_log
            .iter()
            .any(|r| r.device_id == global_nh);
        assert!(
            !leaked_to_global,
            "Non-MPLS VRF dynamic route must never leak to global inet.0 interface"
        );
    }

    // #15: Locally originated IPv4 & IPv6 packets evaluate interface `filter_output` / `filter_output_v6`
    {
        let mut topo = Topology::new();
        let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
        let r2 = topo.add_device(DeviceKind::Router, [100.0, 0.0]);
        topo.connect(r1, "ge-0/0/0", r2, "ge-0/0/0").unwrap();
        cfg(
            &mut topo,
            r1,
            &[
                "set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/30",
                "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8::1/64",
                "set firewall family inet filter block-out term t1 from protocol icmp",
                "set firewall family inet filter block-out term t1 then discard",
                "set firewall family inet6 filter block-out-v6 term t1 from protocol icmpv6",
                "set firewall family inet6 filter block-out-v6 then discard",
                "set firewall family inet6 filter block-out-v6 term t1 then discard",
                "set interfaces ge-0/0/0 unit 0 family inet filter output block-out",
                "set interfaces ge-0/0/0 unit 0 family inet6 filter output block-out-v6",
            ],
        );
        cfg(
            &mut topo,
            r2,
            &[
                "set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.2/30",
                "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8::2/64",
            ],
        );
        topo.recompute_link_states();

        let mut engine = SimEngine::new();
        assert_eq!(
            engine
                .run_ping(&mut topo, r1, "10.0.0.2".parse().unwrap(), 1)
                .received,
            0,
            "Locally originated IPv4 must be blocked by egress filter_output"
        );
        assert_eq!(
            engine
                .run_ping_v6(&mut topo, r1, "2001:db8::2".parse().unwrap(), 1)
                .received,
            0,
            "Locally originated IPv6 must be blocked by egress filter_output_v6"
        );
    }

    // #16: `send_custom_pdu("ARP", ...)` picks matching subnet, works on SVI, rejects lo0-only
    {
        let mut topo = Topology::new();
        let l3sw = topo.add_device(DeviceKind::L3Switch, [0.0, 0.0]);
        let pc = topo.add_device(DeviceKind::Pc, [100.0, 0.0]);
        topo.connect(l3sw, "ge-0/0/0", pc, "eth0").unwrap();
        setup_pc_v4(&mut topo, pc, "PC1", "10.0.10.10/24", "10.0.10.1");
        cfg(
            &mut topo,
            l3sw,
            &[
                "set interfaces lo0 unit 0 family inet address 1.1.1.1/32",
                "set vlans V10 vlan-id 10",
                "set vlans V10 l3-interface irb.10",
                "set interfaces irb unit 10 family inet address 10.0.10.1/24",
                "set interfaces ge-0/0/0 unit 0 family ethernet-switching interface-mode access",
                "set interfaces ge-0/0/0 unit 0 family ethernet-switching vlan members V10",
            ],
        );
        topo.recompute_link_states();

        let mut engine = SimEngine::new();
        engine
            .send_custom_pdu(&mut topo, l3sw, "ARP", "10.0.10.10".parse().unwrap(), 0, 0, 64, 1)
            .expect("ARP custom PDU via SVI irb.10 should succeed");
        assert!(
            topo.devices[&l3sw]
                .arp_table
                .contains_key(&"10.0.10.10".parse::<Ipv4Addr>().unwrap()),
            "L3Switch must receive ARP reply from PC1 via SVI custom ARP PDU"
        );

        // Router with ONLY lo0 must return Err instead of silent drop
        let lo_only = topo.add_device(DeviceKind::Router, [200.0, 0.0]);
        cfg(
            &mut topo,
            lo_only,
            &["set interfaces lo0 unit 0 family inet address 9.9.9.9/32"],
        );
        topo.recompute_link_states();
        assert!(
            engine
                .send_custom_pdu(&mut topo, lo_only, "ARP", "10.0.10.10".parse().unwrap(), 0, 0, 64, 1)
                .is_err(),
            "send_custom_pdu(ARP) on lo0-only router must return Err"
        );
    }

    // #17: Built-in lab `jncia-ipv6-fw-sec` evaluates IPv6 lo0 filter `re-protect` and increments `icmp-cnt`
    {
        let mut topo = build_lab("jncia-ipv6-fw-sec").unwrap();
        let pc1 = topo.devices.values().find(|d| d.name == "PC1").unwrap().id;
        let r1 = topo.devices.values().find(|d| d.name == "R1").unwrap().id;
        let mut engine = SimEngine::new();
        engine.authenticate_dot1x(&mut topo, pc1).unwrap();
        engine.run_ipv6_slaac_or_dhcpv6(&mut topo, pc1).unwrap();
        assert_eq!(
            engine
                .run_ping_v6(&mut topo, pc1, "2001:db8:10::1".parse().unwrap(), 2)
                .received,
            2
        );
        let cnt = topo.devices[&r1]
            .firewall_counters
            .get("icmp-cnt")
            .copied()
            .unwrap_or(0);
        assert!(
            cnt >= 2,
            "jncia-ipv6-fw-sec lo0 IPv6 filter must increment icmp-cnt (got {cnt})"
        );
    }

    // #18: MPLS Swap with TTL=1 must expire and drop instead of clamping TTL to 1
    {
        let mut topo = Topology::new();
        let pe1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
        let p1 = topo.add_device(DeviceKind::Router, [100.0, 0.0]);
        let pe2 = topo.add_device(DeviceKind::Router, [200.0, 0.0]);
        topo.connect(pe1, "ge-0/0/0", p1, "ge-0/0/0").unwrap();
        topo.connect(p1, "ge-0/0/1", pe2, "ge-0/0/0").unwrap();
        cfg(
            &mut topo,
            pe1,
            &["set interfaces ge-0/0/0 unit 0 family inet address 10.0.12.1/30"],
        );
        cfg(
            &mut topo,
            p1,
            &[
                "set interfaces ge-0/0/0 unit 0 family inet address 10.0.12.2/30",
                "set interfaces ge-0/0/1 unit 0 family inet address 10.0.23.1/30",
            ],
        );
        cfg(
            &mut topo,
            pe2,
            &["set interfaces ge-0/0/0 unit 0 family inet address 10.0.23.2/30"],
        );
        topo.recompute_link_states();

        // Install 2-hop MPLS Swap loop (PE1 <-> P1): before the fix, TTL clamped to 1 and never expired;
        // with the fix, MPLS TTL decrements to 1 and drops with "MPLS TTL expired".
        let pfx: Ipv4Cidr = "10.99.99.0/24".parse().unwrap();
        topo.devices.get_mut(&pe1).unwrap().mpls_lfib.insert(
            400,
            MplsLfibEntry {
                in_label: 400,
                prefix: pfx,
                action: MplsAction::Swap {
                    out_label: 300,
                    next_hop_ip: "10.0.12.2".parse().unwrap(),
                    egress_if: "ge-0/0/0".into(),
                },
            },
        );
        topo.devices.get_mut(&p1).unwrap().mpls_lfib.insert(
            300,
            MplsLfibEntry {
                in_label: 300,
                prefix: pfx,
                action: MplsAction::Swap {
                    out_label: 400,
                    next_hop_ip: "10.0.12.1".parse().unwrap(),
                    egress_if: "ge-0/0/0".into(),
                },
            },
        );
        // P0-9: LDP lives in `inet.3` and BGP resolves its transport label from `inet.3`
        let pe2_lo: Ipv4Cidr = "10.255.0.2/32".parse().unwrap();
        topo.devices.get_mut(&pe1).unwrap().dynamic_routes.push(DynamicRoute {
            protocol: RoutingProtocol::Ldp,
            prefix: pe2_lo,
            next_hop_ip: "10.0.12.2".parse().unwrap(),
            egress_if: "ge-0/0/0".into(),
            preference: 9,
            metric: 1,
            as_path: Vec::new(),
            local_pref: 100,
            med: 0,
            vrf: None,
            mpls_push_labels: vec![300],
            ecmp_next_hops: Vec::new(),
        });
        topo.devices.get_mut(&pe1).unwrap().dynamic_routes.push(DynamicRoute {
            protocol: RoutingProtocol::Bgp,
            prefix: pfx,
            next_hop_ip: "10.255.0.2".parse().unwrap(),
            egress_if: "ge-0/0/0".into(),
            preference: 170,
            metric: 1,
            as_path: vec![65002],
            local_pref: 100,
            med: 0,
            vrf: None,
            mpls_push_labels: Vec::new(),
            ecmp_next_hops: Vec::new(),
        });
        let mut engine = SimEngine::new();
        let _ = engine.run_ping(&mut topo, pe1, "10.99.99.1".parse().unwrap(), 1);
        let expired = engine.trace_log.iter().any(|r| {
            r.dropped_reason
                .as_deref()
                .is_some_and(|s| s.contains("MPLS TTL expired"))
        });
        assert!(
            expired,
            "MPLS Swap loop must expire when MPLS TTL reaches 1 instead of clamping to 1"
        );
    }

    // #19: `Topology::connect` rejects logical interfaces (`lo0`, `irb.10`, `st0.0`, `ae0`, `ge-0/0/0.10`)
    {
        let mut topo = Topology::new();
        let r1 = topo.add_device(DeviceKind::Srx, [0.0, 0.0]);
        let r2 = topo.add_device(DeviceKind::L3Switch, [100.0, 0.0]);
        cfg(
            &mut topo,
            r1,
            &[
                "set chassis aggregated-devices ethernet device-count 1",
                "set interfaces ge-0/0/0 vlan-tagging",
                "set interfaces ge-0/0/0 unit 10 vlan-id 10",
                "set interfaces ge-0/0/0 unit 10 family inet address 10.0.10.1/24",
                "set interfaces st0 unit 0 family inet address 10.255.0.1/30",
            ],
        );
        cfg(
            &mut topo,
            r2,
            &[
                "set vlans V10 vlan-id 10",
                "set vlans V10 l3-interface irb.10",
                "set interfaces irb unit 10 family inet address 10.0.10.2/24",
            ],
        );
        for bad_if in ["lo0", "st0.0", "ae0", "ge-0/0/0.10"] {
            assert!(
                topo.connect(r1, bad_if, r2, "ge-0/0/0").is_err(),
                "Topology::connect must reject logical source interface {bad_if}"
            );
        }
        assert!(
            topo.connect(r1, "ge-0/0/1", r2, "irb.10").is_err(),
            "Topology::connect must reject logical target interface irb.10"
        );
        let _ = format_routing_table_for(&topo.devices[&r1], None);
    }
}

/// #45 #2 (engine side): `run_dhcp_renew`, `run_dhcp_release`, and `run_ipv6_slaac_or_dhcpv6`
/// operate on `wlan0` when `eth0` is down and `wlan0` is up.
#[test]
fn test_host_45_2_wlan0_dhcp_and_ipv6_slaac() {
    let mut topo = Topology::starter_wireless_ac_lab();
    let l3sw = topo
        .devices
        .values()
        .find(|d| d.kind == DeviceKind::L3Switch)
        .unwrap()
        .id;
    let laptop = topo
        .devices
        .values()
        .find(|d| d.name == "Laptop-WiFi")
        .unwrap()
        .id;

    // Clear Laptop-WiFi static IP and configure Junos DHCP server + IPv6 RA on Core-L3SW irb.200
    if let Some(d) = topo.devices.get_mut(&laptop) {
        if let Some(h) = &mut d.host {
            h.wlan_ip = None;
            h.wlan_ipv6 = None;
            h.gateway = None;
            h.ipv6_gateway = None;
        }
        HostState::apply_to_device_interfaces(d);
    }
    cfg(
        &mut topo,
        l3sw,
        &[
            "set interfaces irb unit 200 family inet6 address 2001:db8:200::1/64",
            "set system services dhcp-local-server group g200 interface irb.200",
            "set access address-assignment pool WIFI200 family inet network 192.168.200.0/24",
            "set access address-assignment pool WIFI200 family inet range R200 low 192.168.200.60",
            "set access address-assignment pool WIFI200 family inet range R200 high 192.168.200.90",
            "set access address-assignment pool WIFI200 family inet dhcp-attributes router 192.168.200.1",
        ],
    );
    topo.recompute_link_states();

    assert!(!topo.devices[&laptop].interfaces["eth0"].is_up());
    assert!(topo.devices[&laptop].interfaces["wlan0"].is_up());

    let mut engine = SimEngine::new();
    // 1. DHCP renew over wlan0
    let leased = engine
        .run_dhcp_renew(&mut topo, laptop)
        .expect("DHCP renew over wlan0 must succeed when eth0 is down");
    assert!(Ipv4Cidr::new("192.168.200.0".parse().unwrap(), 24)
        .unwrap()
        .contains(leased.addr));
    assert_eq!(topo.devices[&laptop].host.as_ref().unwrap().wlan_ip, Some(leased));
    assert_eq!(topo.devices[&laptop].interfaces["wlan0"].ipv4, vec![leased]);

    // 2. IPv6 SLAAC over wlan0
    let v6 = engine
        .run_ipv6_slaac_or_dhcpv6(&mut topo, laptop)
        .expect("IPv6 SLAAC over wlan0 must succeed when eth0 is down");
    assert_eq!(v6.addr.segments()[0..4], [0x2001, 0x0db8, 0x0200, 0x0000]);
    assert_eq!(topo.devices[&laptop].host.as_ref().unwrap().wlan_ipv6, Some(v6));
    assert_eq!(
        engine
            .run_ping_v6(&mut topo, laptop, "2001:db8:200::1".parse::<Ipv6Addr>().unwrap(), 2)
            .received,
        2,
        "Wireless PC must be able to ping its SLAAC IPv6 gateway over wlan0"
    );

    // 3. DHCP release over wlan0
    let rel_out = engine.run_dhcp_release(&mut topo, laptop);
    assert!(rel_out.contains("wlan0"));
    assert!(topo.devices[&laptop].host.as_ref().unwrap().wlan_ip.is_none());
    assert!(topo.devices[&laptop].interfaces["wlan0"].ipv4.is_empty());
    let wlan_mac = topo.devices[&laptop].interfaces["wlan0"].mac;
    assert!(
        !topo.devices[&l3sw].junos_dhcp_leases.contains_key(&wlan_mac),
        "DHCP release over wlan0 must clear Junos DHCP server lease"
    );
}

/// #45 #4: `storage::load_from_string` calls `HostState::apply_to_device_interfaces` for PC devices.
#[test]
fn test_host_45_4_storage_load_resyncs_host_state_interfaces() {
    let mut topo = Topology::new();
    let pc = topo.add_device(DeviceKind::Pc, [0.0, 0.0]);
    setup_pc_v4(&mut topo, pc, "PC-Sync", "10.1.1.10/24", "10.1.1.1");

    // Deliberately create drift between HostState and dev.interfaces / dev.static_routes before saving
    {
        let dev = topo.devices.get_mut(&pc).unwrap();
        let h = dev.host.as_mut().unwrap();
        h.eth0_ip = "10.2.2.20/24".parse().ok();
        h.eth0_ipv6 = "2001:db8:2::20/64".parse().ok();
        h.host_routes.push(HostStaticRoute {
            dest: "10.99.0.0/24".parse().unwrap(),
            gateway: "10.2.2.1".parse().unwrap(),
            metric: 10,
        });
        // Leave dev.interfaces["eth0"] and dev.static_routes STALE!
        assert_eq!(
            dev.interfaces["eth0"].ipv4,
            vec!["10.1.1.10/24".parse::<Ipv4Cidr>().unwrap()]
        );
        assert!(dev.static_routes.is_empty());
    }

    let json = save_to_string("sync-test", &topo).unwrap();
    let loaded = load_from_string(&json).unwrap();
    let ldev = &loaded.topology.devices[&pc];
    assert_eq!(
        ldev.interfaces["eth0"].ipv4,
        vec!["10.2.2.20/24".parse::<Ipv4Cidr>().unwrap()],
        "load_from_string must resync dev.interfaces from HostState"
    );
    assert!(
        ldev.interfaces["eth0"]
            .ipv6
            .contains(&"2001:db8:2::20/64".parse::<Ipv6Cidr>().unwrap()),
        "load_from_string must resync eth0 IPv6 from HostState"
    );
    assert_eq!(
        ldev.static_routes.len(),
        1,
        "load_from_string must resync dev.static_routes from HostState::host_routes"
    );
    let _ = SwitchOsMode::Els;
}

/// Integrator Glue 1 (#46 #3): Zone-checked flow session matching in `engine.rs` prevents a
/// reply arriving on `dmz` from hijacking a `trust -> untrust` flow session (both IPv4 & IPv6),
/// while allowing legitimate return traffic on `untrust`.
#[test]
fn test_glue_1_cross_zone_spoofed_reply_blocked_v4_and_v6() {
    let mut topo = Topology::new();
    let pc_trust = topo.add_device(DeviceKind::Pc, [0.0, 0.0]);
    let srx = topo.add_device(DeviceKind::Srx, [100.0, 0.0]);
    let r_ext = topo.add_device(DeviceKind::Router, [200.0, 0.0]);

    topo.connect(pc_trust, "eth0", srx, "ge-0/0/0").unwrap();
    topo.connect(srx, "ge-0/0/1", r_ext, "ge-0/0/0").unwrap();
    topo.connect(srx, "ge-0/0/2", r_ext, "ge-0/0/1").unwrap();

    setup_pc_v4(&mut topo, pc_trust, "PC-Trust", "10.1.0.10/24", "10.1.0.1");
    setup_pc_v6(
        &mut topo,
        pc_trust,
        "PC-Trust",
        "2001:db8:1::10/64",
        "2001:db8:1::1",
    );

    cfg(
        &mut topo,
        srx,
        &[
            "set system host-name SRX-ZoneCheck",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.1.0.1/24",
            "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:1::1/64",
            "set interfaces ge-0/0/1 unit 0 family inet address 203.0.113.1/24",
            "set interfaces ge-0/0/1 unit 0 family inet6 address 2001:db8:2::1/64",
            "set interfaces ge-0/0/2 unit 0 family inet address 172.16.0.1/24",
            "set interfaces ge-0/0/2 unit 0 family inet6 address 2001:db8:3::1/64",
            "set security zones security-zone trust interfaces ge-0/0/0.0",
            "set security zones security-zone trust host-inbound-traffic system-services all",
            "set security zones security-zone untrust interfaces ge-0/0/1.0",
            "set security zones security-zone untrust host-inbound-traffic system-services all",
            "set security zones security-zone dmz interfaces ge-0/0/2.0",
            "set security zones security-zone dmz host-inbound-traffic system-services all",
            "set security policies from-zone trust to-zone untrust policy allow-out match source-address any",
            "set security policies from-zone trust to-zone untrust policy allow-out match destination-address any",
            "set security policies from-zone trust to-zone untrust policy allow-out match application any",
            "set security policies from-zone trust to-zone untrust policy allow-out then permit",
        ],
    );

    // R-Ext routes return traffic to 10.1.0.0/24 and 2001:db8:1::/64 asymmetrically via SRX's DMZ interface!
    cfg(
        &mut topo,
        r_ext,
        &[
            "set system host-name R-Ext",
            "set interfaces ge-0/0/0 unit 0 family inet address 203.0.113.2/24",
            "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:2::2/64",
            "set interfaces ge-0/0/1 unit 0 family inet address 172.16.0.2/24",
            "set interfaces ge-0/0/1 unit 0 family inet6 address 2001:db8:3::2/64",
            "set routing-options static route 10.1.0.0/24 next-hop 172.16.0.1",
            "set routing-options rib inet6.0 static route 2001:db8:1::/64 next-hop 2001:db8:3::1",
        ],
    );
    topo.recompute_link_states();

    let mut engine = SimEngine::new();
    // IPv4: forward trust->untrust creates session, but reply entering via dmz MUST be denied!
    let v4_asym = engine.run_ping(&mut topo, pc_trust, "203.0.113.2".parse().unwrap(), 1);
    assert_eq!(
        v4_asym.received, 0,
        "IPv4 reply arriving on dmz must NOT match trust->untrust flow session"
    );
    let dmz_denied_v4 = engine.trace_log.iter().any(|r| {
        r.device_id == srx
            && r.ingress_if == "ge-0/0/2"
            && r.dropped_reason
                .as_deref()
                .is_some_and(|d| d.contains("dmz -> trust"))
    });
    assert!(
        dmz_denied_v4,
        "SRX must explicitly deny cross-zone IPv4 reply (dmz -> trust)"
    );

    // IPv6: same cross-zone spoofed-reply check
    engine.clear_traces();
    let v6_asym = engine.run_ping_v6(
        &mut topo,
        pc_trust,
        "2001:db8:2::2".parse().unwrap(),
        1,
    );
    assert_eq!(
        v6_asym.received, 0,
        "IPv6 reply arriving on dmz must NOT match trust->untrust flow session"
    );
    let dmz_denied_v6 = engine.trace_log.iter().any(|r| {
        r.device_id == srx
            && r.ingress_if == "ge-0/0/2"
            && r.dropped_reason
                .as_deref()
                .is_some_and(|d| d.contains("dmz -> trust"))
    });
    assert!(
        dmz_denied_v6,
        "SRX must explicitly deny cross-zone IPv6 reply (dmz -> trust)"
    );

    // Switch R-Ext return routes back to untrust (203.0.113.1 / 2001:db8:2::1) -> symmetric return succeeds!
    {
        let dev = topo.devices.get_mut(&r_ext).unwrap();
        let is_sw = dev.kind.supports_ethernet_switching();
        let mode = dev.os_mode;
        let j = dev.junos.as_mut().unwrap();
        j.candidate
            .delete(&["routing-options", "static", "route", "10.1.0.0/24"].map(String::from));
        j.candidate.delete(
            &[
                "routing-options",
                "rib",
                "inet6.0",
                "static",
                "route",
                "2001:db8:1::/64",
            ]
            .map(String::from),
        );
        j.candidate.set(
            &[
                "routing-options",
                "static",
                "route",
                "10.1.0.0/24",
                "next-hop",
                "203.0.113.1",
            ]
            .map(String::from),
        );
        j.candidate.set(
            &[
                "routing-options",
                "rib",
                "inet6.0",
                "static",
                "route",
                "2001:db8:1::/64",
                "next-hop",
                "2001:db8:2::1",
            ]
            .map(String::from),
        );
        let _ = j.commit(mode, is_sw, "test", None);
        apply_junos_config(dev);
    }
    topo.recompute_link_states();

    assert_eq!(
        engine
            .run_ping(&mut topo, pc_trust, "203.0.113.2".parse().unwrap(), 2)
            .received,
        2,
        "Symmetric IPv4 return on untrust must match trust->untrust session"
    );
    assert_eq!(
        engine
            .run_ping_v6(&mut topo, pc_trust, "2001:db8:2::2".parse().unwrap(), 2)
            .received,
        2,
        "Symmetric IPv6 return on untrust must match trust->untrust session"
    );
}

/// Integrator Glue 2 (#46 #19): Protocol-scoped `dnat_reverse_proto` is populated by engine DNAT,
/// isolates TCP vs UDP on the same port, survives `apply_junos_config`, and is cleared by
/// `clear security nat destination`.
#[test]
fn test_glue_2_protocol_scoped_dnat_reverse_preserve_and_clear() {
    use junos_core::{execute_cli_line, CliSession};

    let mut topo = Topology::new();
    let srv = topo.add_device(DeviceKind::Pc, [0.0, 0.0]);
    let srx = topo.add_device(DeviceKind::Srx, [100.0, 0.0]);
    let client = topo.add_device(DeviceKind::Pc, [200.0, 0.0]);

    topo.connect(srv, "eth0", srx, "ge-0/0/0").unwrap();
    topo.connect(srx, "ge-0/0/1", client, "eth0").unwrap();

    setup_pc_v4(&mut topo, srv, "WebSrv", "10.1.0.10/24", "10.1.0.1");
    setup_pc_v4(&mut topo, client, "Client", "203.0.113.2/24", "203.0.113.1");
    topo.devices
        .get_mut(&srv)
        .unwrap()
        .host
        .as_mut()
        .unwrap()
        .services
        .http_enabled = true;

    cfg(
        &mut topo,
        srx,
        &[
            "set system host-name SRX-DNAT",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.1.0.1/24",
            "set interfaces ge-0/0/1 unit 0 family inet address 203.0.113.1/24",
            "set security zones security-zone trust interfaces ge-0/0/0.0",
            "set security zones security-zone untrust interfaces ge-0/0/1.0",
            "set security policies from-zone untrust to-zone trust policy allow-web match source-address any",
            "set security policies from-zone untrust to-zone trust policy allow-web match destination-address any",
            "set security policies from-zone untrust to-zone trust policy allow-web match application any",
            "set security policies from-zone untrust to-zone trust policy allow-web then permit",
            "set security nat proxy-arp interface ge-0/0/1.0 address 203.0.113.10/32",
            "set security nat destination pool web-pool address 10.1.0.10/32 port 80",
            "set security nat destination rule-set dnat-in from zone untrust",
            "set security nat destination rule-set dnat-in rule r-web match destination-address 203.0.113.10/32",
            "set security nat destination rule-set dnat-in rule r-web match destination-port 80",
            "set security nat destination rule-set dnat-in rule r-web then destination-nat pool web-pool",
        ],
    );
    topo.recompute_link_states();

    let mut engine = SimEngine::new();
    let vip: Ipv4Addr = "203.0.113.10".parse().unwrap();
    let inside_ip: Ipv4Addr = "10.1.0.10".parse().unwrap();
    let client_ip: Ipv4Addr = "203.0.113.2".parse().unwrap();

    assert!(
        matches!(
            engine.probe_http(&mut topo, client, vip, 80, "/"),
            HttpProbeResult::Reachable { .. }
        ),
        "HTTP probe through DNAT VIP must succeed"
    );

    // TCP (6) entry recorded; UDP (17) lookup on same tuple must NOT falsely match
    assert_eq!(
        topo.devices[&srx]
            .security
            .lookup_dnat_reverse(6, inside_ip, 80, client_ip),
        Some((vip, 80))
    );
    assert_eq!(
        topo.devices[&srx]
            .security
            .lookup_dnat_reverse(17, inside_ip, 80, client_ip),
        None,
        "UDP lookup must not collide with TCP dnat_reverse_proto entry"
    );

    // Re-applying Junos config must preserve dnat_reverse_proto
    apply_junos_config(topo.devices.get_mut(&srx).unwrap());
    assert_eq!(
        topo.devices[&srx]
            .security
            .lookup_dnat_reverse(6, inside_ip, 80, client_ip),
        Some((vip, 80)),
        "apply_junos_config must preserve dnat_reverse_proto"
    );

    // `clear security nat destination` must clear both dnat_reverse and dnat_reverse_proto
    let mut sess = CliSession::default();
    let out = execute_cli_line(
        &mut topo,
        &mut engine,
        srx,
        &mut sess,
        "clear security nat destination",
    );
    assert!(!out.is_error, "clear security nat destination must succeed: {}", out.text);
    assert!(topo.devices[&srx].security.dnat_reverse.is_empty());
    assert!(topo.devices[&srx].security.dnat_reverse_proto.is_empty());
}
