use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use junos_core::protocols::firewall_policy::{
    evaluate_junos_firewall_v4, evaluate_junos_firewall_v6,
};
use junos_core::protocols::recompute_control_plane;
use junos_core::protocols::security::SecurityPolicyAction;
use junos_core::protocols::services::{
    apply_destination_nat, apply_destination_static_nat, apply_source_nat_with_zones,
};
use junos_core::protocols::types::{FirewallActionKind, FirewallMatchProto, RoutingProtocol, StpRole};
use junos_core::{
    advance_commit_confirmed_timers, execute_cli_line, scan_visible_ssids, sync_ap_adoptions,
    CliSession, DeviceId, DeviceKind, HostState, SimEngine, SwitchPortMode, Topology,
    WirelessSecurity,
};

fn cfg_commit(topo: &mut Topology, engine: &mut SimEngine, dev: DeviceId, cmds: &[&str]) {
    let mut sess = CliSession::default();
    let r = execute_cli_line(topo, engine, dev, &mut sess, "configure");
    assert!(!r.is_error, "configure failed: {}", r.text);
    for cmd in cmds {
        let r = execute_cli_line(topo, engine, dev, &mut sess, cmd);
        assert!(!r.is_error, "cmd '{cmd}' failed: {}", r.text);
    }
    let c = execute_cli_line(topo, engine, dev, &mut sess, "commit");
    assert!(!c.is_error, "commit failed: {}", c.text);
}

fn setup_pc(topo: &mut Topology, pc: DeviceId, name: &str, ip: &str, gw: &str) {
    if let Some(d) = topo.devices.get_mut(&pc) {
        d.name = name.into();
        if let Some(h) = &mut d.host {
            h.eth0_ip = ip.parse().ok();
            h.gateway = gw.parse().ok();
        }
        HostState::apply_to_device_interfaces(d);
    }
}

#[test]
fn test_p0_1_nat_zone_matches_rejects_unbound_interface() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let srx = topo.add_device(DeviceKind::Srx, [0.0, 0.0]);

    cfg_commit(
        &mut topo,
        &mut engine,
        srx,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.1.1/24",
            "set interfaces ge-0/0/1 unit 0 family inet address 203.0.113.1/24",
            "set interfaces ge-0/0/2 unit 0 family inet address 192.168.99.1/24",
            "set security zones security-zone trust interfaces ge-0/0/0.0",
            "set security zones security-zone untrust interfaces ge-0/0/1.0",
            "set security nat source pool SP1 address 203.0.113.200/32",
            "set security nat source rule-set RS1 from zone trust",
            "set security nat source rule-set RS1 to zone untrust",
            "set security nat source rule-set RS1 rule R1 match source-address 0.0.0.0/0",
            "set security nat source rule-set RS1 rule R1 then source-nat pool SP1",
            "set security nat destination pool DP1 address 10.0.1.50/32 port 80",
            "set security nat destination rule-set RS-D from zone untrust",
            "set security nat destination rule-set RS-D rule RD1 match destination-address 203.0.113.50/32",
            "set security nat destination rule-set RS-D rule RD1 then destination-nat pool DP1",
            "set security nat static rule-set RS-S from zone untrust",
            "set security nat static rule-set RS-S rule RS1 match destination-address 203.0.113.60/32",
            "set security nat static rule-set RS-S rule RS1 then static-nat prefix 10.0.1.60/32",
        ],
    );

    let rules = &topo.devices[&srx].nat_rules;
    // Unbound ge-0/0/2 (zone = None) MUST NOT match `from zone trust` / `to zone untrust` / `from zone untrust`
    assert_eq!(
        apply_source_nat_with_zones(
            rules,
            Ipv4Addr::new(192, 168, 99, 10),
            Some(Ipv4Addr::new(8, 8, 8, 8)),
            Some(Ipv4Addr::new(192, 168, 99, 1)),
            Some("ge-0/0/2"),
            Some("ge-0/0/1"),
            None,
            Some("untrust"),
        ),
        None
    );
    assert_eq!(
        apply_source_nat_with_zones(
            rules,
            Ipv4Addr::new(10, 0, 1, 10),
            Some(Ipv4Addr::new(192, 168, 99, 10)),
            Some(Ipv4Addr::new(192, 168, 99, 1)),
            Some("ge-0/0/0"),
            Some("ge-0/0/2"),
            Some("trust"),
            None,
        ),
        None
    );
    assert_eq!(
        apply_destination_nat(
            rules,
            Some(Ipv4Addr::new(192, 168, 99, 10)),
            Ipv4Addr::new(203, 0, 113, 50),
            Some(80),
            Some("ge-0/0/2"),
            None,
        ),
        None
    );
    assert_eq!(
        apply_destination_static_nat(
            rules,
            Ipv4Addr::new(203, 0, 113, 60),
            Some("ge-0/0/2"),
            None,
        ),
        None
    );

    // Bound trust -> untrust and untrust inbound STILL match properly
    assert_eq!(
        apply_source_nat_with_zones(
            rules,
            Ipv4Addr::new(10, 0, 1, 10),
            Some(Ipv4Addr::new(8, 8, 8, 8)),
            Some(Ipv4Addr::new(203, 0, 113, 1)),
            Some("ge-0/0/0"),
            Some("ge-0/0/1"),
            Some("trust"),
            Some("untrust"),
        )
        .map(|(ip, _)| ip),
        Some(Ipv4Addr::new(203, 0, 113, 200))
    );
    assert_eq!(
        apply_destination_nat(
            rules,
            Some(Ipv4Addr::new(198, 51, 100, 5)),
            Ipv4Addr::new(203, 0, 113, 50),
            Some(80),
            Some("ge-0/0/1"),
            Some("untrust"),
        )
        .map(|(ip, p, _)| (ip, p)),
        Some((Ipv4Addr::new(10, 0, 1, 50), Some(80)))
    );
}

#[test]
fn test_p0_2_empty_host_inbound_traffic_defaults_to_deny_all() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let srx = topo.add_device(DeviceKind::Srx, [0.0, 0.0]);
    let pc = topo.add_device(DeviceKind::Pc, [100.0, 0.0]);
    let _ = topo.connect(srx, "ge-0/0/0", pc, "eth0");
    setup_pc(&mut topo, pc, "EXT", "203.0.113.10/24", "203.0.113.1");

    cfg_commit(
        &mut topo,
        &mut engine,
        srx,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 203.0.113.1/24",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.0.0.1/24",
            // Bind ge-0/0/0 to untrust with NO host-inbound-traffic configured
            "set security zones security-zone untrust interfaces ge-0/0/0.0",
        ],
    );

    let sec = &topo.devices[&srx].security;
    assert!(!sec.allows_host_inbound_service("ge-0/0/0", "ping"));
    assert!(!sec.allows_host_inbound_service("ge-0/0/0", "ssh"));
    assert!(!sec.allows_host_inbound_protocol("ge-0/0/0", "ospf"));
    assert!(!sec.allows_host_inbound_protocol("ge-0/0/0", "bgp"));
    // Unbound interface ge-0/0/1 is NOT in any zone -> allowed
    assert!(sec.allows_host_inbound_service("ge-0/0/1", "ping"));
    assert!(sec.allows_host_inbound_protocol("ge-0/0/1", "ospf"));

    // End-to-end ping to SRX untrust IP must be blocked!
    let ping_blocked = engine.run_ping(&mut topo, pc, Ipv4Addr::new(203, 0, 113, 1), 1);
    assert_eq!(ping_blocked.received, 0);

    // Explicitly permitting ping enables ping while ssh/ospf remain denied
    cfg_commit(
        &mut topo,
        &mut engine,
        srx,
        &["set security zones security-zone untrust host-inbound-traffic system-services ping"],
    );
    assert!(topo.devices[&srx]
        .security
        .allows_host_inbound_service("ge-0/0/0", "ping"));
    assert!(!topo.devices[&srx]
        .security
        .allows_host_inbound_service("ge-0/0/0", "ssh"));
    let ping_ok = engine.run_ping(&mut topo, pc, Ipv4Addr::new(203, 0, 113, 1), 1);
    assert_eq!(ping_ok.received, 1);
}

#[test]
fn test_p0_3_and_p1_19_zone_checked_flow_sessions_icmp_id_and_proto_dnat_reverse() {
    let mut topo = Topology::new();
    let srx = topo.add_device(DeviceKind::Srx, [0.0, 0.0]);
    let sec = &mut topo.devices.get_mut(&srx).unwrap().security;

    // Record trust -> untrust TCP session with twice-NAT (SNAT + DNAT)
    let id1 = sec.record_flow_session_with_log(
        "ge-0/0/0",
        "ge-0/0/1",
        "trust",
        "untrust",
        Ipv4Addr::new(10, 0, 1, 10),
        Ipv4Addr::new(203, 0, 113, 50),
        50000,
        8080,
        Some(Ipv4Addr::new(198, 51, 100, 1)),
        Some(Ipv4Addr::new(172, 16, 1, 50)),
        Some(80),
        6,
        "allow-web",
        false,
    );

    // Valid reverse packet from untrust -> trust matches
    assert!(sec
        .find_matching_flow_session_in_zones(
            "untrust",
            "trust",
            Ipv4Addr::new(172, 16, 1, 50),
            Ipv4Addr::new(198, 51, 100, 1),
            6,
            80,
            50000,
        )
        .is_some());

    // Spoofed reply arriving from third zone `dmz` -> `trust` MUST NOT match!
    assert!(sec
        .find_matching_flow_session_in_zones(
            "dmz",
            "trust",
            Ipv4Addr::new(172, 16, 1, 50),
            Ipv4Addr::new(198, 51, 100, 1),
            6,
            80,
            50000,
        )
        .is_none());

    // Forward packet using translated tuple deduplicates into the existing session (#19)
    let id2 = sec.record_flow_session_with_log(
        "ge-0/0/0",
        "ge-0/0/1",
        "trust",
        "untrust",
        Ipv4Addr::new(198, 51, 100, 1),
        Ipv4Addr::new(172, 16, 1, 50),
        50000,
        80,
        None,
        None,
        None,
        6,
        "allow-web",
        false,
    );
    assert_eq!(id1, id2);
    assert_eq!(sec.flow_sessions.len(), 1);

    // ICMP session with non-zero ICMP identifier/sequence rejects spoofed ID
    sec.record_flow_session_with_log(
        "ge-0/0/0",
        "ge-0/0/1",
        "trust",
        "untrust",
        Ipv4Addr::new(10, 0, 1, 10),
        Ipv4Addr::new(8, 8, 8, 8),
        1234,
        1,
        None,
        None,
        None,
        1,
        "allow-icmp",
        false,
    );
    assert!(sec
        .find_matching_flow_session_in_zones(
            "untrust",
            "trust",
            Ipv4Addr::new(8, 8, 8, 8),
            Ipv4Addr::new(10, 0, 1, 10),
            1,
            1234,
            1,
        )
        .is_some());
    assert!(sec
        .find_matching_flow_session_in_zones(
            "untrust",
            "trust",
            Ipv4Addr::new(8, 8, 8, 8),
            Ipv4Addr::new(10, 0, 1, 10),
            1,
            9999,
            1,
        )
        .is_none());

    // IPv6 zone-checked flow session rejects cross-zone reply spoofing
    let v6_src: Ipv6Addr = "2001:db8:1::10".parse().unwrap();
    let v6_dst: Ipv6Addr = "2001:db8:2::20".parse().unwrap();
    sec.record_flow_session_v6(
        "ge-0/0/0",
        "ge-0/0/1",
        "trust",
        "untrust",
        v6_src,
        v6_dst,
        42,
        1,
        58,
        "allow-v6",
        false,
    );
    assert!(sec
        .find_matching_flow_session_v6_in_zones("untrust", "trust", v6_dst, v6_src, 58, 42, 1)
        .is_some());
    assert!(sec
        .find_matching_flow_session_v6_in_zones("dmz", "trust", v6_dst, v6_src, 58, 42, 1)
        .is_none());
    assert!(sec
        .find_matching_flow_session_v6_in_zones("untrust", "trust", v6_dst, v6_src, 58, 777, 1)
        .is_none());

    // Protocol-scoped dnat_reverse keeps TCP:53 and UDP:53 separate (#19)
    let inside = Ipv4Addr::new(10, 0, 2, 53);
    let client = Ipv4Addr::new(198, 51, 100, 25);
    sec.insert_dnat_reverse(6, inside, 53, client, Ipv4Addr::new(203, 0, 113, 10), 5301);
    sec.insert_dnat_reverse(17, inside, 53, client, Ipv4Addr::new(203, 0, 113, 11), 5302);
    assert_eq!(
        sec.lookup_dnat_reverse(6, inside, 53, client),
        Some((Ipv4Addr::new(203, 0, 113, 10), 5301))
    );
    assert_eq!(
        sec.lookup_dnat_reverse(17, inside, 53, client),
        Some((Ipv4Addr::new(203, 0, 113, 11), 5302))
    );
    assert_eq!(sec.lookup_dnat_reverse(1, inside, 53, client), None);
}

#[test]
fn test_p0_4_ipsec_strict_proposal_version_pfs_and_reachability_validation() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let srx1 = topo.add_device(DeviceKind::Srx, [0.0, 0.0]);
    let srx2 = topo.add_device(DeviceKind::Srx, [100.0, 0.0]);
    let link = topo.connect(srx1, "ge-0/0/0", srx2, "ge-0/0/0").unwrap();

    // 1. Mismatched IKE version, encryption, and PFS must keep SAs DOWN even with same PSK
    cfg_commit(
        &mut topo,
        &mut engine,
        srx1,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 192.0.2.1/30",
            "set interfaces st0 unit 0 family inet address 10.255.0.1/30",
            "set security zones security-zone untrust interfaces ge-0/0/0.0",
            "set security zones security-zone untrust host-inbound-traffic system-services ike",
            "set security ike proposal p1 authentication-method pre-shared-keys",
            "set security ike proposal p1 dh-group group2",
            "set security ike proposal p1 authentication-algorithm sha1",
            "set security ike proposal p1 encryption-algorithm aes-128-cbc",
            "set security ike policy pol1 mode main",
            "set security ike policy pol1 proposals p1",
            "set security ike policy pol1 pre-shared-key ascii-text samepsk",
            "set security ike gateway gw1 ike-policy pol1",
            "set security ike gateway gw1 address 192.0.2.2",
            "set security ike gateway gw1 external-interface ge-0/0/0.0",
            "set security ike gateway gw1 version v1-only",
            "set security ipsec proposal ip1 protocol esp",
            "set security ipsec proposal ip1 encryption-algorithm aes-128-cbc",
            "set security ipsec proposal ip1 authentication-algorithm hmac-sha1-96",
            "set security ipsec policy ipol1 perfect-forward-secrecy keys group2",
            "set security ipsec policy ipol1 proposals ip1",
            "set security ipsec vpn v1 bind-interface st0.0",
            "set security ipsec vpn v1 ike gateway gw1",
            "set security ipsec vpn v1 ike ipsec-policy ipol1",
        ],
    );
    cfg_commit(
        &mut topo,
        &mut engine,
        srx2,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 192.0.2.2/30",
            "set interfaces st0 unit 0 family inet address 10.255.0.2/30",
            "set security zones security-zone untrust interfaces ge-0/0/0.0",
            "set security zones security-zone untrust host-inbound-traffic system-services ike",
            "set security ike proposal p1 authentication-method pre-shared-keys",
            "set security ike proposal p1 dh-group group14",
            "set security ike proposal p1 authentication-algorithm sha-256",
            "set security ike proposal p1 encryption-algorithm aes-256-cbc",
            "set security ike policy pol1 mode main",
            "set security ike policy pol1 proposals p1",
            "set security ike policy pol1 pre-shared-key ascii-text samepsk",
            "set security ike gateway gw1 ike-policy pol1",
            "set security ike gateway gw1 address 192.0.2.1",
            "set security ike gateway gw1 external-interface ge-0/0/0.0",
            "set security ike gateway gw1 version v2-only",
            "set security ipsec proposal ip1 protocol esp",
            "set security ipsec proposal ip1 encryption-algorithm aes-256-cbc",
            "set security ipsec proposal ip1 authentication-algorithm hmac-sha-256-128",
            "set security ipsec policy ipol1 perfect-forward-secrecy keys group14",
            "set security ipsec policy ipol1 proposals ip1",
            "set security ipsec vpn v1 bind-interface st0.0",
            "set security ipsec vpn v1 ike gateway gw1",
            "set security ipsec vpn v1 ike ipsec-policy ipol1",
        ],
    );
    recompute_control_plane(&mut topo);
    assert!(!topo.devices[&srx1].security.ike_gateways["gw1"].established);
    assert!(!topo.devices[&srx1].security.ipsec_vpns["v1"].established);
    assert!(!topo.devices[&srx1].interfaces["st0.0"].is_up());

    // 2. Align IKE version & proposals -> IKE comes UP, but IPsec still DOWN due to mismatched IPsec/PFS
    cfg_commit(
        &mut topo,
        &mut engine,
        srx2,
        &[
            "delete security ike proposal p1 dh-group",
            "delete security ike proposal p1 authentication-algorithm",
            "delete security ike proposal p1 encryption-algorithm",
            "delete security ike gateway gw1 version",
            "set security ike proposal p1 dh-group group2",
            "set security ike proposal p1 authentication-algorithm sha1",
            "set security ike proposal p1 encryption-algorithm aes-128-cbc",
            "set security ike gateway gw1 version v1-only",
        ],
    );
    recompute_control_plane(&mut topo);
    assert!(topo.devices[&srx1].security.ike_gateways["gw1"].established);
    assert!(!topo.devices[&srx1].security.ipsec_vpns["v1"].established);

    // 3. Align IPsec proposal & PFS -> both IKE & IPsec SAs + st0.0 come UP
    cfg_commit(
        &mut topo,
        &mut engine,
        srx2,
        &[
            "delete security ipsec proposal ip1 encryption-algorithm",
            "delete security ipsec proposal ip1 authentication-algorithm",
            "delete security ipsec policy ipol1 perfect-forward-secrecy keys",
            "set security ipsec proposal ip1 encryption-algorithm aes-128-cbc",
            "set security ipsec proposal ip1 authentication-algorithm hmac-sha1-96",
            "set security ipsec policy ipol1 perfect-forward-secrecy keys group2",
        ],
    );
    recompute_control_plane(&mut topo);
    assert!(topo.devices[&srx1].security.ipsec_vpns["v1"].established);
    assert!(topo.devices[&srx1].interfaces["st0.0"].is_up());

    // 4. Disconnect SRX1 <-> SRX2 and attach each to isolated PCs so ext-ifs stay UP, but NO L3 route exists
    topo.disconnect(link);
    let iso1 = topo.add_device(DeviceKind::Pc, [0.0, 100.0]);
    let iso2 = topo.add_device(DeviceKind::Pc, [100.0, 100.0]);
    let _ = topo.connect(srx1, "ge-0/0/0", iso1, "eth0");
    let _ = topo.connect(srx2, "ge-0/0/0", iso2, "eth0");
    recompute_control_plane(&mut topo);
    assert!(
        !topo.devices[&srx1].security.ike_gateways["gw1"].established,
        "isolated peers with no L3 path must not establish IKE SA"
    );
    assert!(!topo.devices[&srx1].interfaces["st0.0"].is_up());
}

#[test]
fn test_p0_5_bgp_as_override_runs_before_loop_check() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let ce1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    let pe = topo.add_device(DeviceKind::Router, [100.0, 0.0]);
    let ce2 = topo.add_device(DeviceKind::Router, [200.0, 0.0]);
    let _ = topo.connect(ce1, "ge-0/0/0", pe, "ge-0/0/0");
    let _ = topo.connect(pe, "ge-0/0/1", ce2, "ge-0/0/0");

    cfg_commit(
        &mut topo,
        &mut engine,
        ce1,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.1.1/30",
            "set interfaces lo0 unit 0 family inet address 192.168.10.1/24",
            "set routing-options autonomous-system 65001",
            "set policy-options policy-statement EXP-LO term 1 from interface lo0.0",
            "set policy-options policy-statement EXP-LO term 1 then accept",
            "set protocols bgp group to-pe type external",
            "set protocols bgp group to-pe peer-as 65000",
            "set protocols bgp group to-pe export EXP-LO",
            "set protocols bgp group to-pe neighbor 10.0.1.2",
        ],
    );
    cfg_commit(
        &mut topo,
        &mut engine,
        pe,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.1.2/30",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.0.2.1/30",
            "set routing-options autonomous-system 65000",
            "set protocols bgp group to-ce1 type external",
            "set protocols bgp group to-ce1 peer-as 65001",
            "set protocols bgp group to-ce1 neighbor 10.0.1.1",
            "set protocols bgp group to-ce2 type external",
            "set protocols bgp group to-ce2 peer-as 65001",
            "set protocols bgp group to-ce2 as-override",
            "set protocols bgp group to-ce2 neighbor 10.0.2.2",
        ],
    );
    cfg_commit(
        &mut topo,
        &mut engine,
        ce2,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.2.2/30",
            "set routing-options autonomous-system 65001",
            "set protocols bgp group to-pe type external",
            "set protocols bgp group to-pe peer-as 65000",
            "set protocols bgp group to-pe neighbor 10.0.2.1",
        ],
    );

    recompute_control_plane(&mut topo);
    let route = topo.devices[&ce2]
        .dynamic_routes
        .iter()
        .find(|r| r.protocol == RoutingProtocol::Bgp && r.prefix == "192.168.10.0/24".parse().unwrap())
        .expect("CE2 must receive CE1's prefix via PE as-override");
    assert_eq!(route.as_path, vec![65000, 65000]);
}

#[test]
fn test_p0_6_bgp_parallel_sessions_same_peer_ecmp() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    let r2 = topo.add_device(DeviceKind::Router, [100.0, 0.0]);
    let _ = topo.connect(r1, "ge-0/0/0", r2, "ge-0/0/0");
    let _ = topo.connect(r1, "ge-0/0/1", r2, "ge-0/0/1");

    cfg_commit(
        &mut topo,
        &mut engine,
        r1,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.1.1/30",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.0.2.1/30",
            "set interfaces lo0 unit 0 family inet address 172.16.10.1/24",
            "set routing-options autonomous-system 65001",
            "set policy-options policy-statement EXP term 1 from interface lo0.0",
            "set policy-options policy-statement EXP term 1 then accept",
            "set protocols bgp group eb type external",
            "set protocols bgp group eb peer-as 65002",
            "set protocols bgp group eb export EXP",
            "set protocols bgp group eb neighbor 10.0.1.2",
            "set protocols bgp group eb neighbor 10.0.2.2",
        ],
    );
    cfg_commit(
        &mut topo,
        &mut engine,
        r2,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.1.2/30",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.0.2.2/30",
            "set routing-options autonomous-system 65002",
            "set protocols bgp group eb type external",
            "set protocols bgp group eb peer-as 65001",
            "set protocols bgp group eb multipath",
            "set protocols bgp group eb neighbor 10.0.1.1",
            "set protocols bgp group eb neighbor 10.0.2.1",
        ],
    );

    recompute_control_plane(&mut topo);
    let r2_dev = &topo.devices[&r2];
    let rt = r2_dev
        .dynamic_routes
        .iter()
        .find(|r| r.protocol == RoutingProtocol::Bgp && r.prefix == "172.16.10.0/24".parse().unwrap())
        .expect("R2 must learn 172.16.10.0/24");
    assert_eq!(
        rt.ecmp_next_hops.len(),
        1,
        "Parallel eBGP sessions with multipath must install 2 ECMP next-hops: primary={:?}, ecmp={:?}",
        (rt.next_hop_ip, &rt.egress_if),
        rt.ecmp_next_hops
    );
    assert_eq!(r2_dev.bgp_peers.iter().filter(|p| p.established && p.received_prefixes >= 1).count(), 2);
}

#[test]
fn test_p0_7_bgp_policy_reject_isolation_and_default_accept_for_bgp_routes() {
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
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.12.1/30",
            "set interfaces lo0 unit 0 family inet address 192.0.2.1/24",
            "set interfaces ge-0/0/2 unit 0 family inet address 198.51.100.1/24",
            "set routing-options autonomous-system 65001",
            "set policy-options policy-statement EXP-ALL term 1 from protocol direct",
            "set policy-options policy-statement EXP-ALL term 1 then accept",
            "set protocols bgp group e1 type external",
            "set protocols bgp group e1 peer-as 65002",
            "set protocols bgp group e1 export EXP-ALL",
            "set protocols bgp group e1 neighbor 10.0.12.2",
        ],
    );
    // R2 attaches `export EXP-DIRECT` (only matches direct, no explicit reject) AND `export [ REJ-BAD, SET-LP ]`
    cfg_commit(
        &mut topo,
        &mut engine,
        r2,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.12.2/30",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.0.23.1/30",
            "set interfaces lo0 unit 0 family inet address 10.200.0.1/24",
            "set routing-options autonomous-system 65002",
            "set routing-options static route 172.30.0.0/24 discard",
            "set policy-options policy-statement REJ-BAD term t1 from route-filter 198.51.100.0/24 exact",
            "set policy-options policy-statement REJ-BAD term t1 then local-preference 250",
            "set policy-options policy-statement REJ-BAD term t1 then reject",
            "set policy-options policy-statement EXP-DIRECT term t1 from protocol direct",
            "set policy-options policy-statement EXP-DIRECT term t1 from interface lo0.0",
            "set policy-options policy-statement EXP-DIRECT term t1 then accept",
            "set policy-options policy-statement NHS then next-hop self",
            "set protocols bgp group to-r1 type external",
            "set protocols bgp group to-r1 peer-as 65001",
            "set protocols bgp group to-r1 neighbor 10.0.12.1",
            "set protocols bgp group to-r3 type internal",
            "set protocols bgp group to-r3 export [ REJ-BAD EXP-DIRECT NHS ]",
            "set protocols bgp group to-r3 neighbor 10.0.23.2",
        ],
    );
    cfg_commit(
        &mut topo,
        &mut engine,
        r3,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.23.2/30",
            "set routing-options autonomous-system 65002",
            "set protocols bgp group to-r2 type internal",
            "set protocols bgp group to-r2 neighbor 10.0.23.1",
        ],
    );

    recompute_control_plane(&mut topo);
    let r3_bgp: Vec<_> = topo.devices[&r3]
        .dynamic_routes
        .iter()
        .filter(|r| r.protocol == RoutingProtocol::Bgp)
        .collect();
    // 1. Transit BGP route 192.0.2.0/24 is STILL advertised via Junos BGP default-accept after non-matching EXP-DIRECT
    let transit = r3_bgp
        .iter()
        .find(|r| r.prefix == "192.0.2.0/24".parse().unwrap())
        .expect("Transit eBGP route must still be advertised under Junos default BGP export policy");
    assert_eq!(transit.local_pref, 100);
    // 2. Direct lo0 route matched EXP-DIRECT -> advertised
    assert!(r3_bgp.iter().any(|r| r.prefix == "10.200.0.0/24".parse().unwrap()));
    // 3. Explicitly rejected 198.51.100.0/24 is NOT advertised
    assert!(!r3_bgp.iter().any(|r| r.prefix == "198.51.100.0/24".parse().unwrap()));
    // 4. Unmatched Static route 172.30.0.0/24 is NOT advertised (default reject for non-BGP)
    assert!(!r3_bgp.iter().any(|r| r.prefix == "172.30.0.0/24".parse().unwrap()));
}

#[test]
fn test_p1_8_tagged_ae_subinterface_link_state_and_ospf_discovery() {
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
            "set chassis aggregated-devices ethernet device-count 1",
            "set interfaces ge-0/0/0 gigether-options 802.3ad ae0",
            "set interfaces ae0 vlan-tagging",
            "set interfaces ae0 unit 10 vlan-id 10",
            "set interfaces ae0 unit 10 family inet address 10.10.10.1/30",
            "set interfaces lo0 unit 0 family inet address 10.1.1.1/32",
            "set protocols ospf area 0.0.0.0 interface ae0.10",
            "set protocols ospf area 0.0.0.0 interface lo0 passive",
        ],
    );
    cfg_commit(
        &mut topo,
        &mut engine,
        r2,
        &[
            "set chassis aggregated-devices ethernet device-count 1",
            "set interfaces ge-0/0/0 gigether-options 802.3ad ae0",
            "set interfaces ae0 vlan-tagging",
            "set interfaces ae0 unit 10 vlan-id 10",
            "set interfaces ae0 unit 10 family inet address 10.10.10.2/30",
            "set interfaces lo0 unit 0 family inet address 10.2.2.2/32",
            "set protocols ospf area 0.0.0.0 interface ae0.10",
            "set protocols ospf area 0.0.0.0 interface lo0 passive",
        ],
    );

    recompute_control_plane(&mut topo);
    assert!(topo.devices[&r1].interfaces["ae0.10"].is_up());
    assert!(
        topo.devices[&r1]
            .ospf_neighbors
            .iter()
            .any(|n| n.interface == "ae0.10" && n.neighbor_ip == Ipv4Addr::new(10, 10, 10, 2)),
        "OSPF neighbor must form over tagged ae0.10: {:?}",
        topo.devices[&r1].ospf_neighbors
    );

    // Disable physical member ge-0/0/0 -> ae0.10 MUST go operationally DOWN
    cfg_commit(&mut topo, &mut engine, r1, &["set interfaces ge-0/0/0 disable"]);
    recompute_control_plane(&mut topo);
    assert!(
        !topo.devices[&r1].interfaces["ae0.10"].is_up(),
        "ae0.10 must go down when all physical members of ae0 are down"
    );
    assert!(topo.devices[&r1].ospf_neighbors.is_empty());
}

#[test]
fn test_p1_9_and_p1_10_stp_srx_routed_isolation_priority_and_lag_no_root_port() {
    // 1. #9: L2Switch connected to SRX's routed ge-0/0/0 must NOT elect SRX as Root Bridge
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let srx = topo.add_device(DeviceKind::Srx, [0.0, 0.0]); // lower DeviceId!
    let sw1 = topo.add_device(DeviceKind::L2Switch, [100.0, 0.0]);
    let _ = topo.connect(srx, "ge-0/0/0", sw1, "ge-0/0/0");
    cfg_commit(
        &mut topo,
        &mut engine,
        srx,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24",
            "set protocols rstp bridge-priority 4k",
        ],
    );
    recompute_control_plane(&mut topo);
    assert!(topo.devices[&srx].stp_ports.is_empty());
    let sw_port = topo.devices[&sw1].stp_ports.get("ge-0/0/0").expect("SW1 STP port");
    assert_eq!(sw_port.role, StpRole::Designated);
    assert!(
        !sw_port.root_id.starts_with("4096."),
        "SRX routed port must not become STP root bridge: {}",
        sw_port.root_id
    );

    // 2. #10: Parallel links honor port priority & natural port ordering (`ge-0/0/2` < `ge-0/0/10`)
    let mut topo2 = Topology::new();
    let mut eng2 = SimEngine::new();
    let root_sw = topo2.add_device(DeviceKind::L2Switch, [0.0, 0.0]);
    let leaf_sw = topo2.add_device(DeviceKind::L2Switch, [100.0, 0.0]);
    let _ = topo2.connect(root_sw, "ge-0/0/0", leaf_sw, "ge-0/0/0");
    let _ = topo2.connect(root_sw, "ge-0/0/1", leaf_sw, "ge-0/0/1");
    cfg_commit(
        &mut topo2,
        &mut eng2,
        root_sw,
        &[
            "set protocols rstp bridge-priority 4k",
            "set protocols rstp interface ge-0/0/1 priority 16",
        ],
    );
    recompute_control_plane(&mut topo2);
    assert_eq!(topo2.devices[&leaf_sw].stp_ports["ge-0/0/1"].role, StpRole::Root);
    assert_eq!(topo2.devices[&leaf_sw].stp_ports["ge-0/0/0"].role, StpRole::Alternate);

    // 3. #10: `no-root-port` on physical LAG member prevents `ae0` from becoming Root Port
    let mut topo3 = Topology::new();
    let mut eng3 = SimEngine::new();
    let s1 = topo3.add_device(DeviceKind::L2Switch, [0.0, 0.0]);
    let s2 = topo3.add_device(DeviceKind::L2Switch, [100.0, 0.0]);
    let _ = topo3.connect(s1, "ge-0/0/0", s2, "ge-0/0/0");
    let _ = topo3.connect(s1, "ge-0/0/1", s2, "ge-0/0/1");
    cfg_commit(
        &mut topo3,
        &mut eng3,
        s1,
        &[
            "set chassis aggregated-devices ethernet device-count 1",
            "set interfaces ge-0/0/0 ether-options 802.3ad ae0",
            "set interfaces ae0 unit 0 family ethernet-switching interface-mode trunk",
            "set protocols rstp bridge-priority 4k",
        ],
    );
    cfg_commit(
        &mut topo3,
        &mut eng3,
        s2,
        &[
            "set chassis aggregated-devices ethernet device-count 1",
            "set interfaces ge-0/0/0 ether-options 802.3ad ae0",
            "set interfaces ae0 unit 0 family ethernet-switching interface-mode trunk",
            "set protocols rstp interface ge-0/0/0 no-root-port",
        ],
    );
    recompute_control_plane(&mut topo3);
    assert_eq!(topo3.devices[&s2].stp_ports["ge-0/0/1"].role, StpRole::Root);
    assert_ne!(topo3.devices[&s2].stp_ports["ge-0/0/0"].role, StpRole::Root);
}

#[test]
fn test_p1_11_p1_12_p2_26_ospf_abr_hierarchy_ecmp_asbr_metric_direct_export_and_auth() {
    // 1. Non-backbone R1--(area 1)--R2--(area 2)--R3 MUST NOT transit routes without Area 0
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
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.1.1/30",
            "set protocols ospf area 0.0.0.1 interface ge-0/0/0",
        ],
    );
    cfg_commit(
        &mut topo,
        &mut engine,
        r2,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.1.2/30",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.0.2.1/30",
            "set protocols ospf area 0.0.0.1 interface ge-0/0/0",
            "set protocols ospf area 0.0.0.2 interface ge-0/0/1",
        ],
    );
    cfg_commit(
        &mut topo,
        &mut engine,
        r3,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.2.2/30",
            "set interfaces lo0 unit 0 family inet address 10.33.33.1/24",
            "set protocols ospf area 0.0.0.2 interface ge-0/0/0",
            "set protocols ospf area 0.0.0.2 interface lo0 passive",
        ],
    );
    recompute_control_plane(&mut topo);
    assert!(
        !topo.devices[&r1]
            .dynamic_routes
            .iter()
            .any(|r| r.prefix == "10.33.33.0/24".parse().unwrap()),
        "Routes must not transit between area 1 and area 2 without an Area 0 ABR"
    );

    // 2. Diamond ECMP (#12), ASBR lower external metric beats lower DeviceId (#11b), Direct export (#11c),
    //    saturating_add overflow safety (#26), and authentication mismatch (#26)
    let mut t2 = Topology::new();
    let mut e2 = SimEngine::new();
    let a = t2.add_device(DeviceKind::Router, [0.0, 0.0]);
    let b = t2.add_device(DeviceKind::Router, [100.0, -50.0]);
    let c = t2.add_device(DeviceKind::Router, [100.0, 50.0]);
    let d = t2.add_device(DeviceKind::Router, [200.0, 0.0]);
    let _ = t2.connect(a, "ge-0/0/0", b, "ge-0/0/0");
    let _ = t2.connect(a, "ge-0/0/1", c, "ge-0/0/0");
    let _ = t2.connect(b, "ge-0/0/1", d, "ge-0/0/0");
    let _ = t2.connect(c, "ge-0/0/1", d, "ge-0/0/1");

    cfg_commit(
        &mut t2,
        &mut e2,
        a,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.1.1/30",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.0.2.1/30",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/0 metric 10",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/1 metric 10",
        ],
    );
    cfg_commit(
        &mut t2,
        &mut e2,
        b,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.1.2/30",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.0.3.1/30",
            "set routing-options static route 10.99.0.0/24 discard",
            "set policy-options policy-statement EXP-HI term t1 from protocol static",
            "set policy-options policy-statement EXP-HI term t1 then metric 100",
            "set policy-options policy-statement EXP-HI term t1 then accept",
            "set protocols ospf export EXP-HI",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/0 metric 10",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/1 metric 10",
        ],
    );
    cfg_commit(
        &mut t2,
        &mut e2,
        c,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.2.2/30",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.0.4.1/30",
            "set interfaces lo0 unit 0 family inet address 172.22.22.1/24",
            "set routing-options static route 10.99.0.0/24 discard",
            "set policy-options policy-statement EXP-LO term t1 from protocol static",
            "set policy-options policy-statement EXP-LO term t1 then metric 5",
            "set policy-options policy-statement EXP-LO term t1 then accept",
            "set policy-options policy-statement EXP-LO term t2 from protocol direct",
            "set policy-options policy-statement EXP-LO term t2 from interface lo0.0",
            "set policy-options policy-statement EXP-LO term t2 then accept",
            "set protocols ospf export EXP-LO",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/0 metric 10",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/1 metric 10",
        ],
    );
    cfg_commit(
        &mut t2,
        &mut e2,
        d,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.3.2/30",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.0.4.2/30",
            "set interfaces lo0 unit 0 family inet address 10.44.44.1/24",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/0 metric 10",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/1 metric 10",
            "set protocols ospf area 0.0.0.0 interface lo0 passive",
        ],
    );
    recompute_control_plane(&mut t2);

    let rt_d = t2.devices[&a]
        .dynamic_routes
        .iter()
        .find(|r| r.prefix == "10.44.44.0/24".parse().unwrap())
        .expect("A must reach D");
    assert_eq!(rt_d.ecmp_next_hops.len(), 1, "OSPF diamond must populate ECMP next-hops");

    let rt_ext = t2.devices[&a]
        .dynamic_routes
        .iter()
        .find(|r| r.prefix == "10.99.0.0/24".parse().unwrap())
        .expect("A must learn external 10.99.0.0/24");
    assert_eq!(rt_ext.metric, 5, "Lower external metric ASBR (C) must beat lower-ID ASBR (B)");
    assert_eq!(rt_ext.next_hop_ip, Ipv4Addr::new(10, 0, 2, 2));

    // Direct interface lo0 on C exported via `from protocol direct`!
    assert!(t2.devices[&a]
        .dynamic_routes
        .iter()
        .any(|r| r.prefix == "172.22.22.0/24".parse().unwrap() && r.preference == 150));

    // Saturating_add on u32::MAX metric must not overflow/panic
    cfg_commit(
        &mut t2,
        &mut e2,
        a,
        &["set protocols ospf area 0.0.0.0 interface ge-0/0/0 metric 4294967295"],
    );
    cfg_commit(
        &mut t2,
        &mut e2,
        b,
        &["set protocols ospf area 0.0.0.0 interface ge-0/0/1 metric 4294967295"],
    );
    recompute_control_plane(&mut t2);

    // OSPF authentication mismatch prevents adjacency
    cfg_commit(
        &mut t2,
        &mut e2,
        a,
        &["set protocols ospf area 0.0.0.0 interface ge-0/0/0 authentication simple-password passA"],
    );
    cfg_commit(
        &mut t2,
        &mut e2,
        b,
        &["set protocols ospf area 0.0.0.0 interface ge-0/0/0 authentication simple-password passB"],
    );
    recompute_control_plane(&mut t2);
    assert!(!t2.devices[&a]
        .ospf_neighbors
        .iter()
        .any(|n| n.interface == "ge-0/0/0"));
}

#[test]
fn test_p1_13_isis_level_disable_and_metric_saturation() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    let r2 = topo.add_device(DeviceKind::Router, [100.0, 0.0]);
    let _ = topo.connect(r1, "ge-0/0/0", r2, "ge-0/0/0");

    // R1: level 1 disable (L2-only); R2: level 2 disable (L1-only) -> NO adjacency!
    cfg_commit(
        &mut topo,
        &mut engine,
        r1,
        &[
            "set interfaces lo0 unit 0 family iso address 49.0001.0000.0000.0001.00",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.1.0.1/30",
            "set interfaces ge-0/0/0 unit 0 family iso",
            "set protocols isis interface ge-0/0/0.0 level 1 disable",
        ],
    );
    cfg_commit(
        &mut topo,
        &mut engine,
        r2,
        &[
            "set interfaces lo0 unit 0 family iso address 49.0001.0000.0000.0002.00",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.1.0.2/30",
            "set interfaces ge-0/0/0 unit 0 family iso",
            "set protocols isis interface ge-0/0/0.0 level 2 disable",
        ],
    );
    recompute_control_plane(&mut topo);
    assert!(
        topo.devices[&r1].isis_adjacencies.is_empty(),
        "L2-only R1 and L1-only R2 must NOT form an IS-IS adjacency"
    );

    // Switch R2 to level 1 disable (L2-only) with u32::MAX metric -> adjacency forms without overflow!
    cfg_commit(
        &mut topo,
        &mut engine,
        r2,
        &[
            "delete protocols isis interface ge-0/0/0.0 level 2 disable",
            "set protocols isis interface ge-0/0/0.0 level 1 disable",
            "set protocols isis interface ge-0/0/0.0 level 2 metric 4294967295",
        ],
    );
    recompute_control_plane(&mut topo);
    assert_eq!(topo.devices[&r1].isis_adjacencies.len(), 1);
}

#[test]
fn test_p1_14_rip_disable_host_inbound_export_policy_and_long_chain() {
    // 1. 11-router chain (10 hops > 8) converges end-to-end
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let mut routers = Vec::new();
    for i in 0..11u8 {
        routers.push(topo.add_device(DeviceKind::Router, [i as f32 * 50.0, 0.0]));
    }
    for i in 0..10usize {
        let _ = topo.connect(routers[i], "ge-0/0/1", routers[i + 1], "ge-0/0/0");
    }
    for (i, &r) in routers.iter().enumerate() {
        let mut cmds = Vec::new();
        if i > 0 {
            cmds.push(format!(
                "set interfaces ge-0/0/0 unit 0 family inet address 10.0.{i}.2/30"
            ));
            cmds.push("set protocols rip group g1 neighbor ge-0/0/0".to_string());
        }
        if i < 10 {
            let n = i + 1;
            cmds.push(format!(
                "set interfaces ge-0/0/1 unit 0 family inet address 10.0.{n}.1/30"
            ));
            cmds.push("set protocols rip group g1 neighbor ge-0/0/1".to_string());
        }
        if i == 10 {
            cmds.push("set interfaces lo0 unit 0 family inet address 192.168.99.1/24".to_string());
        }
        cmds.push("set policy-options policy-statement RIP-EXP term direct from protocol direct".to_string());
        cmds.push("set policy-options policy-statement RIP-EXP term direct then accept".to_string());
        cmds.push("set policy-options policy-statement RIP-EXP term rip from protocol rip".to_string());
        cmds.push("set policy-options policy-statement RIP-EXP term rip then accept".to_string());
        cmds.push("set protocols rip group g1 export RIP-EXP".to_string());
        let refs: Vec<&str> = cmds.iter().map(String::as_str).collect();
        cfg_commit(&mut topo, &mut engine, r, &refs);
    }
    recompute_control_plane(&mut topo);
    let r0_rt = topo.devices[&routers[0]]
        .dynamic_routes
        .iter()
        .find(|r| r.protocol == RoutingProtocol::Rip && r.prefix == "192.168.99.0/24".parse().unwrap())
        .expect("10-hop RIP route must converge");
    assert_eq!(r0_rt.metric, 10);

    // 2. `protocols rip disable`, SRX `host-inbound-traffic protocols rip`, and RIP `export` policy
    let mut t2 = Topology::new();
    let mut e2 = SimEngine::new();
    let srx = t2.add_device(DeviceKind::Srx, [0.0, 0.0]);
    let r = t2.add_device(DeviceKind::Router, [100.0, 0.0]);
    let _ = t2.connect(srx, "ge-0/0/0", r, "ge-0/0/0");
    cfg_commit(
        &mut t2,
        &mut e2,
        srx,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.1.1.1/30",
            "set security zones security-zone trust interfaces ge-0/0/0.0",
            "set security zones security-zone trust host-inbound-traffic system-services ping",
            "set protocols rip group g1 neighbor ge-0/0/0",
        ],
    );
    cfg_commit(
        &mut t2,
        &mut e2,
        r,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.1.1.2/30",
            "set interfaces lo0 unit 0 family inet address 10.88.0.1/24",
            "set routing-options static route 172.16.77.0/24 discard",
            "set policy-options policy-statement RIP-EXP term 1 from protocol static",
            "set policy-options policy-statement RIP-EXP term 1 then accept",
            "set protocols rip group g1 export RIP-EXP",
            "set protocols rip group g1 neighbor ge-0/0/0",
        ],
    );
    recompute_control_plane(&mut t2);
    assert!(
        t2.devices[&srx].rip_neighbors.is_empty(),
        "SRX zone without `protocols rip` must block RIP neighbor"
    );

    // Allow `protocols rip` on SRX zone -> neighbor forms and ONLY static route exported by RIP-EXP arrives (not lo0)
    cfg_commit(
        &mut t2,
        &mut e2,
        srx,
        &["set security zones security-zone trust host-inbound-traffic protocols rip"],
    );
    recompute_control_plane(&mut t2);
    assert_eq!(t2.devices[&srx].rip_neighbors.len(), 1);
    assert!(t2.devices[&srx]
        .dynamic_routes
        .iter()
        .any(|dr| dr.protocol == RoutingProtocol::Rip && dr.prefix == "172.16.77.0/24".parse().unwrap()));
    assert!(!t2.devices[&srx]
        .dynamic_routes
        .iter()
        .any(|dr| dr.protocol == RoutingProtocol::Rip && dr.prefix == "10.88.0.0/24".parse().unwrap()));

    // `protocols rip disable` clears RIP neighbors & routes
    cfg_commit(&mut t2, &mut e2, r, &["set protocols rip disable"]);
    recompute_control_plane(&mut t2);
    assert!(t2.devices[&r].rip_neighbors.is_empty());
    assert!(t2.devices[&srx].rip_neighbors.is_empty());
}

#[test]
fn test_p1_15_mpls_ldp_over_ae_vrf_ospf_export_and_require_lsp() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let ce1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    let pe1 = topo.add_device(DeviceKind::Router, [100.0, 0.0]);
    let p = topo.add_device(DeviceKind::Router, [200.0, 0.0]);
    let pe2 = topo.add_device(DeviceKind::Router, [300.0, 0.0]);
    let _ = topo.connect(ce1, "ge-0/0/0", pe1, "ge-0/0/0");
    let _ = topo.connect(pe1, "ge-0/0/1", p, "ge-0/0/0");
    let _ = topo.connect(p, "ge-0/0/1", pe2, "ge-0/0/1");

    cfg_commit(
        &mut topo,
        &mut engine,
        ce1,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 172.16.1.2/30",
            "set interfaces lo0 unit 0 family inet address 10.111.0.1/24",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/0",
            "set protocols ospf area 0.0.0.0 interface lo0 passive",
        ],
    );
    // PE1 <-> P uses ae0 for OSPF + MPLS + LDP + MP-BGP `family inet-vpn`!
    cfg_commit(
        &mut topo,
        &mut engine,
        pe1,
        &[
            "set chassis aggregated-devices ethernet device-count 1",
            "set interfaces ge-0/0/0 unit 0 family inet address 172.16.1.1/30",
            "set interfaces ge-0/0/1 gigether-options 802.3ad ae0",
            "set interfaces ae0 unit 0 family inet address 10.0.12.1/30",
            "set interfaces ae0 unit 0 family mpls",
            "set interfaces lo0 unit 0 family inet address 10.255.0.1/32",
            "set routing-options autonomous-system 65000",
            "set protocols ospf area 0.0.0.0 interface ae0",
            "set protocols ospf area 0.0.0.0 interface lo0 passive",
            "set protocols mpls interface ae0",
            "set protocols ldp interface ae0",
            "set protocols bgp group MP type internal",
            "set protocols bgp group MP local-address 10.255.0.1",
            "set protocols bgp group MP family inet-vpn unicast",
            "set protocols bgp group MP neighbor 10.255.0.3",
            "set routing-instances CUST instance-type vrf",
            "set routing-instances CUST interface ge-0/0/0",
            "set routing-instances CUST route-distinguisher 65000:1",
            "set routing-instances CUST vrf-target target:65000:1",
            "set routing-instances CUST protocols ospf area 0.0.0.0 interface ge-0/0/0",
        ],
    );
    cfg_commit(
        &mut topo,
        &mut engine,
        p,
        &[
            "set chassis aggregated-devices ethernet device-count 1",
            "set interfaces ge-0/0/0 gigether-options 802.3ad ae0",
            "set interfaces ae0 unit 0 family inet address 10.0.12.2/30",
            "set interfaces ae0 unit 0 family mpls",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.0.23.1/30",
            "set interfaces ge-0/0/1 unit 0 family mpls",
            "set interfaces lo0 unit 0 family inet address 10.255.0.2/32",
            "set protocols ospf area 0.0.0.0 interface ae0",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/1",
            "set protocols ospf area 0.0.0.0 interface lo0 passive",
            "set protocols mpls interface ae0",
            "set protocols mpls interface ge-0/0/1",
            "set protocols ldp interface ae0",
            "set protocols ldp interface ge-0/0/1",
        ],
    );
    cfg_commit(
        &mut topo,
        &mut engine,
        pe2,
        &[
            "set interfaces ge-0/0/1 unit 0 family inet address 10.0.23.2/30",
            "set interfaces ge-0/0/1 unit 0 family mpls",
            "set interfaces lo0 unit 0 family inet address 10.255.0.3/32",
            "set routing-options autonomous-system 65000",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/1",
            "set protocols ospf area 0.0.0.0 interface lo0 passive",
            "set protocols mpls interface ge-0/0/1",
            "set protocols ldp interface ge-0/0/1",
            "set protocols bgp group MP type internal",
            "set protocols bgp group MP local-address 10.255.0.3",
            "set protocols bgp group MP family inet-vpn unicast",
            "set protocols bgp group MP neighbor 10.255.0.1",
            "set routing-instances CUST instance-type vrf",
            "set routing-instances CUST route-distinguisher 65000:1",
            "set routing-instances CUST vrf-target target:65000:1",
        ],
    );

    recompute_control_plane(&mut topo);
    // 1. LDP over ae0 formed LSPs -> P has LFIB entries
    assert!(!topo.devices[&p].mpls_lfib.is_empty(), "LDP over ae0 must populate LFIB");
    // 2. CE1's loopback (learned by PE1 via VRF OSPF) is exported into PE2's CUST VRF!
    assert!(
        topo.devices[&pe2].dynamic_routes.iter().any(|r| {
            r.protocol == RoutingProtocol::L3Vpn
                && r.vrf.as_deref() == Some("CUST")
                && r.prefix == "10.111.0.0/24".parse().unwrap()
        }),
        "PE-CE VRF OSPF route must be exported into remote PE's VRF"
    );

    // 3. Disable LDP on P router (OSPF still reaches PE1's lo0, but NO LDP LSP exists) -> PE2 must NOT install L3VPN routes!
    cfg_commit(&mut topo, &mut engine, p, &["set protocols ldp disable"]);
    recompute_control_plane(&mut topo);
    assert!(
        !topo.devices[&pe2]
            .dynamic_routes
            .iter()
            .any(|r| r.protocol == RoutingProtocol::L3Vpn),
        "L3VPN routes must not be installed without an LDP transport LSP"
    );
}

#[test]
fn test_p1_16_vrrp_host_inbound_secondary_ip_and_subnet_validation() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let srx = topo.add_device(DeviceKind::Srx, [0.0, 0.0]);
    let r2 = topo.add_device(DeviceKind::Router, [100.0, 0.0]);
    let _ = topo.connect(srx, "ge-0/0/0", r2, "ge-0/0/0");

    // SRX in trust zone without `protocols vrrp` -> VRRP inactive on SRX, R2 is Master
    cfg_commit(
        &mut topo,
        &mut engine,
        srx,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.10.2/24 vrrp-group 10 virtual-address 10.0.10.1",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.10.2/24 vrrp-group 10 priority 200",
            "set security zones security-zone trust interfaces ge-0/0/0.0",
            "set security zones security-zone trust host-inbound-traffic system-services ping",
        ],
    );
    cfg_commit(
        &mut topo,
        &mut engine,
        r2,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.10.3/24 vrrp-group 10 virtual-address 10.0.10.1",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.10.3/24 vrrp-group 10 priority 100",
        ],
    );
    recompute_control_plane(&mut topo);
    assert!(!topo.devices[&srx].vrrp_groups[0].is_master);
    assert!(topo.devices[&r2].vrrp_groups[0].is_master);

    // Enable `protocols vrrp` -> SRX (priority 200) takes over as Master
    cfg_commit(
        &mut topo,
        &mut engine,
        srx,
        &["set security zones security-zone trust host-inbound-traffic protocols vrrp"],
    );
    recompute_control_plane(&mut topo);
    assert!(topo.devices[&srx].vrrp_groups[0].is_master);
    assert!(!topo.devices[&r2].vrrp_groups[0].is_master);

    // Secondary IPv4 address tie-breaking + out-of-subnet VIP rejection
    let mut t2 = Topology::new();
    let mut e2 = SimEngine::new();
    let ra = t2.add_device(DeviceKind::Router, [0.0, 0.0]);
    let rb = t2.add_device(DeviceKind::Router, [100.0, 0.0]);
    let _ = t2.connect(ra, "ge-0/0/0", rb, "ge-0/0/0");
    cfg_commit(
        &mut t2,
        &mut e2,
        ra,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.1.0.2/24",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.2.0.20/24 vrrp-group 20 virtual-address 10.2.0.1",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.2.0.20/24 vrrp-group 20 priority 100",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.1.0.2/24 vrrp-group 99 virtual-address 192.168.99.1",
        ],
    );
    cfg_commit(
        &mut t2,
        &mut e2,
        rb,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.1.0.50/24",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.2.0.10/24 vrrp-group 20 virtual-address 10.2.0.1",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.2.0.10/24 vrrp-group 20 priority 100",
        ],
    );
    recompute_control_plane(&mut t2);
    // RA owns 10.2.0.20 > RB's 10.2.0.10 (even though RA's primary 10.1.0.2 < RB's primary 10.1.0.50!)
    let ra_g20 = t2.devices[&ra].vrrp_groups.iter().find(|g| g.group_id == 20).unwrap();
    assert!(ra_g20.is_master && ra_g20.master_ip == Ipv4Addr::new(10, 2, 0, 20));
    // Group 99 has out-of-subnet VIP 192.168.99.1 -> NOT active
    let ra_g99 = t2.devices[&ra].vrrp_groups.iter().find(|g| g.group_id == 99).unwrap();
    assert!(!ra_g99.is_master);
}

#[test]
fn test_p1_17_and_p1_18_nat_from_interface_port_keywords_and_multi_address() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let srx = topo.add_device(DeviceKind::Srx, [0.0, 0.0]);

    cfg_commit(
        &mut topo,
        &mut engine,
        srx,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 203.0.113.1/24",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.0.1.1/24",
            "set security nat source pool SP1 address 203.0.113.200/32",
            "set security nat source rule-set S1 from interface ge-0/0/1.0",
            "set security nat source rule-set S1 to interface ge-0/0/0.0",
            "set security nat source rule-set S1 rule R1 match source-address [ 10.0.1.0/24 10.0.2.0/24 ]",
            "set security nat source rule-set S1 rule R1 then source-nat pool SP1",
            "set security nat destination pool WEB address 10.0.1.50/32 port http",
            "set security nat destination rule-set D1 from interface ge-0/0/0.0",
            "set security nat destination rule-set D1 rule RD1 match destination-address [ 203.0.113.50/32 203.0.113.51/32 ]",
            "set security nat destination rule-set D1 rule RD1 match destination-port http",
            "set security nat destination rule-set D1 rule RD1 then destination-nat pool WEB",
            "set security nat static rule-set ST1 from interface ge-0/0/0.0",
            "set security nat static rule-set ST1 rule RST1 match destination-address 203.0.113.99/32",
            "set security nat static rule-set ST1 rule RST1 then static-nat prefix 10.0.1.99/32",
        ],
    );

    let rules = &topo.devices[&srx].nat_rules;
    // #18: Source NAT matches BOTH 10.0.1.0/24 and 10.0.2.0/24
    assert!(apply_source_nat_with_zones(
        rules,
        Ipv4Addr::new(10, 0, 2, 25),
        None,
        None,
        Some("ge-0/0/1"),
        Some("ge-0/0/0"),
        None,
        None,
    )
    .is_some());

    // #17 & #18: DNAT `from interface ge-0/0/0.0` + `destination-port http` (80) + 2nd destination-address
    assert_eq!(
        apply_destination_nat(
            rules,
            None,
            Ipv4Addr::new(203, 0, 113, 51),
            Some(80),
            Some("ge-0/0/0"),
            None,
        )
        .map(|(ip, p, _)| (ip, p)),
        Some((Ipv4Addr::new(10, 0, 1, 50), Some(80)))
    );
    // Must NOT match traffic entering ge-0/0/1!
    assert_eq!(
        apply_destination_nat(
            rules,
            None,
            Ipv4Addr::new(203, 0, 113, 51),
            Some(80),
            Some("ge-0/0/1"),
            None,
        ),
        None
    );

    // #17: Static NAT `from interface ge-0/0/0.0` matches ge-0/0/0 ONLY, not ge-0/0/1
    assert_eq!(
        apply_destination_static_nat(
            rules,
            Ipv4Addr::new(203, 0, 113, 99),
            Some("ge-0/0/0"),
            None,
        )
        .map(|(ip, _)| ip),
        Some(Ipv4Addr::new(10, 0, 1, 99))
    );
    assert_eq!(
        apply_destination_static_nat(
            rules,
            Ipv4Addr::new(203, 0, 113, 99),
            Some("ge-0/0/1"),
            None,
        ),
        None
    );
}

#[test]
fn test_p1_20_firewall_multi_from_ipv6_next_header_port_and_next_term() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let r = topo.add_device(DeviceKind::Router, [0.0, 0.0]);

    cfg_commit(
        &mut topo,
        &mut engine,
        r,
        &[
            "set firewall family inet filter F4 term cnt then count all-pkts",
            "set firewall family inet filter F4 term cnt then next term",
            "set firewall family inet filter F4 term web from source-address [ 10.0.1.0/24 10.0.2.0/24 ]",
            "set firewall family inet filter F4 term web from protocol tcp",
            "set firewall family inet filter F4 term web from destination-port [ ssh http https ]",
            "set firewall family inet filter F4 term web then accept",
            "set firewall family inet filter F4 term dns-any from port 53",
            "set firewall family inet filter F4 term dns-any then accept",
            "set firewall family inet filter F4 term drop-rest then discard",
            "set firewall family inet6 filter V6-IN term block-tcp from next-header tcp",
            "set firewall family inet6 filter V6-IN term block-tcp then discard",
            "set firewall family inet6 filter V6-IN term allow-all then accept",
        ],
    );

    let f4 = &topo.devices[&r].firewall_filters["F4"];
    let mut c = BTreeMap::new();
    // 2nd source-address (10.0.2.5) + 3rd destination-port (https=443) + next term counter!
    assert_eq!(
        evaluate_junos_firewall_v4(
            f4,
            &mut c,
            Ipv4Addr::new(10, 0, 2, 5),
            Ipv4Addr::new(1, 1, 1, 1),
            FirewallMatchProto::Tcp,
            Some(50000),
            Some(443),
        ),
        FirewallActionKind::Accept
    );
    assert_eq!(c.get("all-pkts").copied(), Some(1));
    // `from port 53` matches either src_port=53 or dst_port=53
    assert_eq!(
        evaluate_junos_firewall_v4(
            f4,
            &mut c,
            Ipv4Addr::new(192, 168, 1, 1),
            Ipv4Addr::new(1, 1, 1, 1),
            FirewallMatchProto::Udp,
            Some(53),
            Some(40000),
        ),
        FirewallActionKind::Accept
    );
    assert_eq!(c.get("all-pkts").copied(), Some(2));
    // Unmatched port falls through `next term` to `drop-rest`
    assert_eq!(
        evaluate_junos_firewall_v4(
            f4,
            &mut c,
            Ipv4Addr::new(10, 0, 2, 5),
            Ipv4Addr::new(1, 1, 1, 1),
            FirewallMatchProto::Tcp,
            Some(50000),
            Some(9999),
        ),
        FirewallActionKind::Discard
    );
    assert_eq!(c.get("all-pkts").copied(), Some(3));

    // IPv6 `from next-header tcp` blocks TCPv6 while permitting ICMPv6!
    let f6 = &topo.devices[&r].firewall_filters_v6["V6-IN"];
    let s6: Ipv6Addr = "2001:db8:1::1".parse().unwrap();
    let d6: Ipv6Addr = "2001:db8:2::2".parse().unwrap();
    assert_eq!(
        evaluate_junos_firewall_v6(f6, &mut c, s6, d6, FirewallMatchProto::Tcp, Some(1234), Some(80)),
        FirewallActionKind::Discard
    );
    assert_eq!(
        evaluate_junos_firewall_v6(f6, &mut c, s6, d6, FirewallMatchProto::Icmp, None, None),
        FirewallActionKind::Accept
    );
}

#[test]
fn test_p1_21_wireless_ap_adoption_and_ssid_visibility_require_reachability_and_poe() {
    let mut topo = Topology::new();
    let ac = topo.add_device(DeviceKind::MistAc, [0.0, 0.0]);
    let ap = topo.add_device(DeviceKind::WirelessAp, [100.0, 0.0]);
    if let Some(d) = topo.devices.get_mut(&ac) {
        if let Some(a) = &mut d.ac {
            a.mgmt_ip = "10.0.100.10/24".parse().ok();
            a.add_wlan("Corp-Test".into(), 10, WirelessSecurity::Open);
        }
        d.interfaces.get_mut("ge-0/0/0").unwrap().ipv4 = vec!["10.0.100.10/24".parse().unwrap()];
    }
    if let Some(d) = topo.devices.get_mut(&ap) {
        if let Some(a) = &mut d.ap {
            a.mgmt_ip = "10.0.100.20/24".parse().ok();
            a.controller_ip = Some(Ipv4Addr::new(10, 0, 100, 10));
        }
        d.interfaces.get_mut("ge-0/0/0").unwrap().ipv4 = vec!["10.0.100.20/24".parse().unwrap()];
    }

    // 1. Completely unplugged AP MUST NOT adopt AC or broadcast SSIDs
    sync_ap_adoptions(&mut topo);
    assert_eq!(topo.devices[&ap].ap.as_ref().unwrap().adopted_by, None);
    assert!(scan_visible_ssids(&topo).is_empty());

    // 2. Connect via L2 switch in the same VLAN -> adopts & broadcasts SSIDs
    let sw = topo.add_device(DeviceKind::L2Switch, [50.0, 50.0]);
    let _ = topo.connect(ac, "ge-0/0/0", sw, "ge-0/0/0");
    let _ = topo.connect(ap, "ge-0/0/0", sw, "ge-0/0/1");
    sync_ap_adoptions(&mut topo);
    assert_eq!(topo.devices[&ap].ap.as_ref().unwrap().adopted_by, Some(ac));
    assert!(scan_visible_ssids(&topo)
        .iter()
        .any(|s| s.ssid == "Corp-Test"));

    // 3. Disable PoE on the switch port feeding AP -> SSID broadcast stops & re-sync unadopts
    topo.devices
        .get_mut(&sw)
        .unwrap()
        .interfaces
        .get_mut("ge-0/0/1")
        .unwrap()
        .poe_disabled = true;
    assert!(scan_visible_ssids(&topo).is_empty());
    sync_ap_adoptions(&mut topo);
    assert_eq!(topo.devices[&ap].ap.as_ref().unwrap().adopted_by, None);

    // 4. Re-enable PoE but put AP on an isolated VLAN (VLAN 99 vs AC on VLAN 1) -> NOT adopted
    {
        let sw_if = topo
            .devices
            .get_mut(&sw)
            .unwrap()
            .interfaces
            .get_mut("ge-0/0/1")
            .unwrap();
        sw_if.poe_disabled = false;
        sw_if.port_mode = SwitchPortMode::Access { vlan_id: 99 };
    }
    sync_ap_adoptions(&mut topo);
    assert_eq!(topo.devices[&ap].ap.as_ref().unwrap().adopted_by, None);
}

#[test]
fn test_p2_22_subsecond_commit_confirmed_timer_accumulation() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let r = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    cfg_commit(&mut topo, &mut engine, r, &["set system host-name ORIG"]);

    let mut sess = CliSession::default();
    let _ = execute_cli_line(&mut topo, &mut engine, r, &mut sess, "configure");
    let _ = execute_cli_line(&mut topo, &mut engine, r, &mut sess, "set system host-name TEMP");
    let cc = execute_cli_line(&mut topo, &mut engine, r, &mut sess, "commit confirmed 1");
    assert!(!cc.is_error, "{}", cc.text);
    assert_eq!(topo.devices[&r].name, "TEMP");

    // Tick 0.25s * 40 = 10s -> remaining drops from 60 to 50
    for _ in 0..40 {
        let notices = advance_commit_confirmed_timers(&mut topo, 0.25);
        assert!(notices.is_empty());
    }
    assert_eq!(
        topo.devices[&r]
            .junos
            .as_ref()
            .unwrap()
            .commit_confirmed_remaining,
        Some(50)
    );

    // Tick another 0.5s * 100 = 50s -> timer expires and automatically rolls back to ORIG!
    let mut rolled = Vec::new();
    for _ in 0..100 {
        rolled.extend(advance_commit_confirmed_timers(&mut topo, 0.5));
    }
    assert_eq!(rolled.len(), 1);
    assert_eq!(topo.devices[&r].name, "ORIG");
}

#[test]
fn test_p2_23_unattached_named_address_book_is_inactive() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let srx = topo.add_device(DeviceKind::Srx, [0.0, 0.0]);
    cfg_commit(
        &mut topo,
        &mut engine,
        srx,
        &[
            "set security zones security-zone trust interfaces ge-0/0/0.0",
            "set security zones security-zone untrust interfaces ge-0/0/1.0",
            "set security address-book BOOK-DMZ address SRV 10.0.50.10/32",
            "set security policies from-zone trust to-zone untrust policy P1 match source-address any destination-address SRV application any",
            "set security policies from-zone trust to-zone untrust policy P1 then permit",
        ],
    );

    // BOOK-DMZ has no `attach zone` -> must NOT match SRV in untrust!
    let eval = topo.devices.get_mut(&srx).unwrap().security.evaluate_policies_ip(
        "trust",
        "untrust",
        IpAddr::V4(Ipv4Addr::new(10, 0, 1, 5)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 50, 10)),
        6,
        50000,
        80,
        false,
    );
    assert_eq!(eval.map(|(_, a, _, _)| a), Some(SecurityPolicyAction::Deny));

    // Attach BOOK-DMZ to `untrust` -> now matches!
    cfg_commit(
        &mut topo,
        &mut engine,
        srx,
        &["set security address-book BOOK-DMZ attach zone untrust"],
    );
    let eval2 = topo.devices.get_mut(&srx).unwrap().security.evaluate_policies_ip(
        "trust",
        "untrust",
        IpAddr::V4(Ipv4Addr::new(10, 0, 1, 5)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 50, 10)),
        6,
        50000,
        80,
        false,
    );
    assert_eq!(eval2.map(|(_, a, _, _)| a), Some(SecurityPolicyAction::Permit));
}

#[test]
fn test_p2_24_lldp_unit0_all_and_peer_interface_disable() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let sw1 = topo.add_device(DeviceKind::L2Switch, [0.0, 0.0]);
    let sw2 = topo.add_device(DeviceKind::L2Switch, [100.0, 0.0]);
    let _ = topo.connect(sw1, "ge-0/0/0", sw2, "ge-0/0/0");
    recompute_control_plane(&mut topo);
    assert!(topo.devices[&sw1].lldp_neighbors.contains_key("ge-0/0/0"));
    assert!(topo.devices[&sw2].lldp_neighbors.contains_key("ge-0/0/0"));

    // 1. `interface ge-0/0/0.0 disable` disables LLDP on both SW1 and peer SW2
    cfg_commit(
        &mut topo,
        &mut engine,
        sw1,
        &["set protocols lldp interface ge-0/0/0.0 disable"],
    );
    recompute_control_plane(&mut topo);
    assert!(!topo.devices[&sw1].lldp_neighbors.contains_key("ge-0/0/0"));
    assert!(!topo.devices[&sw2].lldp_neighbors.contains_key("ge-0/0/0"));

    // 2. `interface all disable` disables LLDP across all interfaces
    cfg_commit(
        &mut topo,
        &mut engine,
        sw1,
        &[
            "delete protocols lldp interface ge-0/0/0.0 disable",
            "set protocols lldp interface all disable",
        ],
    );
    recompute_control_plane(&mut topo);
    assert!(!topo.devices[&sw1].lldp_neighbors.contains_key("ge-0/0/0"));
    assert!(!topo.devices[&sw2].lldp_neighbors.contains_key("ge-0/0/0"));
}

#[test]
fn test_p2_25_bgp_global_cluster_and_ebgp_preferred_over_ibgp() {
    // 1. Global `protocols bgp cluster` reflects iBGP routes
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let c1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    let rr = topo.add_device(DeviceKind::Router, [100.0, 0.0]);
    let c2 = topo.add_device(DeviceKind::Router, [200.0, 0.0]);
    let _ = topo.connect(c1, "ge-0/0/0", rr, "ge-0/0/0");
    let _ = topo.connect(rr, "ge-0/0/1", c2, "ge-0/0/0");

    cfg_commit(
        &mut topo,
        &mut engine,
        c1,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.1.1/30",
            "set interfaces lo0 unit 0 family inet address 10.10.10.1/24",
            "set routing-options autonomous-system 65001",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/0",
            "set policy-options policy-statement EXP term 1 from interface lo0.0",
            "set policy-options policy-statement EXP term 1 then accept",
            "set protocols bgp group ibgp type internal",
            "set protocols bgp group ibgp export EXP",
            "set protocols bgp group ibgp neighbor 10.0.1.2",
        ],
    );
    cfg_commit(
        &mut topo,
        &mut engine,
        rr,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.1.2/30",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.0.2.1/30",
            "set routing-options autonomous-system 65001",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/0",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/1",
            "set protocols bgp cluster 2.2.2.2",
            "set protocols bgp group ibgp type internal",
            "set protocols bgp group ibgp neighbor 10.0.1.1",
            "set protocols bgp group ibgp neighbor 10.0.2.2",
        ],
    );
    cfg_commit(
        &mut topo,
        &mut engine,
        c2,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.2.2/30",
            "set routing-options autonomous-system 65001",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/0",
            "set protocols bgp group ibgp type internal",
            "set protocols bgp group ibgp neighbor 10.0.2.1",
        ],
    );
    recompute_control_plane(&mut topo);
    assert!(
        topo.devices[&c2]
            .dynamic_routes
            .iter()
            .any(|r| r.protocol == RoutingProtocol::Bgp && r.prefix == "10.10.10.0/24".parse().unwrap()),
        "Global `protocols bgp cluster` must enable route reflection"
    );

    // 2. eBGP preferred over iBGP on equal LP / AS_PATH length / MED (even when iBGP peer has lower DeviceId)
    let mut t2 = Topology::new();
    let mut e2 = SimEngine::new();
    let ibgp_peer = t2.add_device(DeviceKind::Router, [0.0, 0.0]); // lower DeviceId
    let target = t2.add_device(DeviceKind::Router, [100.0, 0.0]);
    let ebgp_peer = t2.add_device(DeviceKind::Router, [200.0, 0.0]); // higher DeviceId
    let origin = t2.add_device(DeviceKind::Router, [-100.0, 0.0]);
    let _ = t2.connect(origin, "ge-0/0/0", ibgp_peer, "ge-0/0/1");
    let _ = t2.connect(ibgp_peer, "ge-0/0/0", target, "ge-0/0/0");
    let _ = t2.connect(target, "ge-0/0/1", ebgp_peer, "ge-0/0/0");

    // origin (AS 65900) advertises 198.51.100.0/24 to ibgp_peer (AS 65001) -> iBGP to target (AS_PATH=[65900], len 1)
    // ebgp_peer (AS 65900) advertises 198.51.100.0/24 directly to target -> eBGP to target (AS_PATH=[65900], len 1)
    cfg_commit(
        &mut t2,
        &mut e2,
        origin,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.9.1/30",
            "set interfaces lo0 unit 0 family inet address 198.51.100.1/24",
            "set routing-options autonomous-system 65900",
            "set policy-options policy-statement EXP term 1 from interface lo0.0",
            "set policy-options policy-statement EXP term 1 then accept",
            "set protocols bgp group e1 type external",
            "set protocols bgp group e1 peer-as 65001",
            "set protocols bgp group e1 export EXP",
            "set protocols bgp group e1 neighbor 10.0.9.2",
        ],
    );
    cfg_commit(
        &mut t2,
        &mut e2,
        ibgp_peer,
        &[
            "set interfaces ge-0/0/1 unit 0 family inet address 10.0.9.2/30",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.1.1/30",
            "set routing-options autonomous-system 65001",
            "set policy-options policy-statement NHS then next-hop self",
            "set protocols bgp group e1 type external",
            "set protocols bgp group e1 peer-as 65900",
            "set protocols bgp group e1 neighbor 10.0.9.1",
            "set protocols bgp group i1 type internal",
            "set protocols bgp group i1 export NHS",
            "set protocols bgp group i1 neighbor 10.0.1.2",
        ],
    );
    cfg_commit(
        &mut t2,
        &mut e2,
        ebgp_peer,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.2.2/30",
            "set interfaces lo0 unit 0 family inet address 198.51.100.1/24",
            "set routing-options autonomous-system 65900",
            "set policy-options policy-statement EXP term 1 from interface lo0.0",
            "set policy-options policy-statement EXP term 1 then accept",
            "set protocols bgp group e1 type external",
            "set protocols bgp group e1 peer-as 65001",
            "set protocols bgp group e1 export EXP",
            "set protocols bgp group e1 neighbor 10.0.2.1",
        ],
    );
    cfg_commit(
        &mut t2,
        &mut e2,
        target,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.1.2/30",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.0.2.1/30",
            "set routing-options autonomous-system 65001",
            "set protocols bgp group i1 type internal",
            "set protocols bgp group i1 neighbor 10.0.1.1",
            "set protocols bgp group e2 type external",
            "set protocols bgp group e2 peer-as 65900",
            "set protocols bgp group e2 neighbor 10.0.2.2",
        ],
    );
    recompute_control_plane(&mut t2);
    let chosen = t2.devices[&target]
        .dynamic_routes
        .iter()
        .find(|r| r.protocol == RoutingProtocol::Bgp && r.prefix == "198.51.100.0/24".parse().unwrap())
        .expect("target must learn 198.51.100.0/24");
    assert_eq!(
        chosen.next_hop_ip,
        Ipv4Addr::new(10, 0, 2, 2),
        "eBGP path must be preferred over iBGP path when LP, AS_PATH len, and MED tie"
    );
}
