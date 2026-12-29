use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use junos_core::protocols::firewall_policy::{
    apply_community_actions, evaluate_export_policy, evaluate_export_policy_with_context,
    evaluate_junos_firewall_v4, evaluate_junos_firewall_v4_detailed,
    evaluate_junos_firewall_v6_detailed, match_as_path_regex, FirewallEvalContext,
    PolicyEvalDecision, PolicyRouteContext,
};
use junos_core::protocols::security::{
    recompute_ipsec_sas, trigger_ipsec_on_traffic, SecurityPolicyAction,
};
use junos_core::protocols::services::{
    apply_destination_nat, apply_destination_static_nat, apply_destination_static_nat_in_ri,
    apply_source_nat_with_zones, evaluate_destination_nat_detailed, evaluate_source_nat_detailed,
    NatLookupResult,
};
use junos_core::protocols::types::{
    BfdSessionState, DynamicRouteV6, FirewallActionKind, FirewallMatchProto, NatMatchScope,
    RouteFilterMatchExt, RoutingProtocol, RsvpLspState,
};
use junos_core::{
    advance_commit_confirmed_timers, execute_cli_line, load_from_string, recompute_control_plane,
    save_to_string, CliSession, DeviceId, DeviceKind, Ipv4Cidr, SimEngine, Topology,
};

fn cfg_commit(topo: &mut Topology, engine: &mut SimEngine, dev: DeviceId, cmds: &[&str]) {
    let mut sess = CliSession::default();
    let out = execute_cli_line(topo, engine, dev, &mut sess, "configure");
    assert!(!out.is_error, "configure failed: {}", out.text);
    for cmd in cmds {
        let out = execute_cli_line(topo, engine, dev, &mut sess, cmd);
        assert!(!out.is_error, "cmd '{cmd}' failed: {}", out.text);
    }
    let c = execute_cli_line(topo, engine, dev, &mut sess, "commit");
    assert!(!c.is_error, "commit failed: {}", c.text);
}

// ============================================================================
// P0-1: Zones without policies -> Default Deny; SRX unbound host-inbound deny
// ============================================================================

#[test]
fn test_p0_1_zones_without_policies_enforce_default_deny_and_srx_unbound_host_inbound() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let srx = topo.add_device(DeviceKind::Srx, [0.0, 0.0]);
    let rtr = topo.add_device(DeviceKind::Router, [100.0, 0.0]);

    // Before configuring any zones or policies: no enforcement
    assert!(!topo.devices[&srx].security.has_security_enforcement());
    assert!(topo.devices[&rtr]
        .security
        .allows_host_inbound_service_for_kind(DeviceKind::Router, "ge-0/0/0", "ping"));
    // On SRX, an interface not bound to any zone is denied by default!
    assert!(!topo.devices[&srx]
        .security
        .allows_host_inbound_service_for_kind(DeviceKind::Srx, "ge-0/0/0", "ping"));
    assert!(!topo.devices[&srx]
        .security
        .allows_host_inbound_protocol_for_kind(DeviceKind::Srx, "ge-0/0/0", "ospf"));

    // Configure ONLY zones (NO policies at all)
    cfg_commit(
        &mut topo,
        &mut engine,
        srx,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.1.1/24",
            "set interfaces ge-0/0/1 unit 0 family inet address 203.0.113.1/24",
            "set interfaces ge-0/0/2 unit 0 family inet address 192.168.50.1/24",
            "set security zones security-zone trust interfaces ge-0/0/0.0",
            "set security zones security-zone trust host-inbound-traffic system-services all",
            "set security zones security-zone trust host-inbound-traffic system-services telnet except",
            "set security zones security-zone trust host-inbound-traffic protocols all",
            "set security zones security-zone trust host-inbound-traffic protocols rip except",
            "set security zones security-zone untrust interfaces ge-0/0/1.0",
        ],
    );

    let sec = &mut topo.devices.get_mut(&srx).unwrap().security;
    assert!(
        sec.has_security_enforcement(),
        "Configuring security zones without policies must activate Default Deny enforcement"
    );

    // evaluate_policies_ip MUST return Deny ("default-policy"), NOT None (Fail-Open)!
    let eval = sec.evaluate_policies_ip(
        "trust",
        "untrust",
        IpAddr::V4(Ipv4Addr::new(10, 0, 1, 10)),
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)),
        1,
        1234,
        0,
        false,
    );
    assert_eq!(
        eval,
        Some((
            "default-policy".to_string(),
            SecurityPolicyAction::Deny,
            false,
            false
        ))
    );

    // P1: host-inbound-traffic `except` negates telnet & rip while keeping ping/ssh/ospf permitted
    assert!(sec.allows_host_inbound_service_for_kind(DeviceKind::Srx, "ge-0/0/0", "ping"));
    assert!(sec.allows_host_inbound_service_for_kind(DeviceKind::Srx, "ge-0/0/0", "ssh"));
    assert!(!sec.allows_host_inbound_service_for_kind(DeviceKind::Srx, "ge-0/0/0", "telnet"));
    assert!(sec.allows_host_inbound_protocol_for_kind(DeviceKind::Srx, "ge-0/0/0", "ospf"));
    assert!(!sec.allows_host_inbound_protocol_for_kind(DeviceKind::Srx, "ge-0/0/0", "rip"));

    // Unbound ge-0/0/2 on SRX is denied by `*_for_kind`, while backwards-compatible `allows_host_inbound_*` stays true
    assert!(!sec.allows_host_inbound_service_for_kind(DeviceKind::Srx, "ge-0/0/2", "ping"));
    assert!(!sec.allows_host_inbound_protocol_for_kind(DeviceKind::Srx, "ge-0/0/2", "bgp"));
    assert!(sec.allows_host_inbound_service("ge-0/0/2", "ping"));
}

#[test]
fn test_p1_address_book_description_before_cidr_and_no_global_fallback() {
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
            "set security address-book global address GLOBAL-HOST 198.51.100.10/32",
            // Description configured BEFORE CIDR in zone address-book!
            "set security zones security-zone trust address-book address WEB-SRV description \"Primary web server\"",
            "set security zones security-zone trust address-book address WEB-SRV 10.0.1.50/32",
        ],
    );

    let sec = &topo.devices[&srx].security;
    // WEB-SRV must be parsed even though `description` came before the CIDR
    assert!(sec.resolve_address_match("trust", "WEB-SRV", Ipv4Addr::new(10, 0, 1, 50)));
    assert!(!sec.resolve_address_match("trust", "WEB-SRV", Ipv4Addr::new(10, 0, 1, 51)));

    // Because `trust` has its own zone address-book, it MUST NOT fall back to `global`!
    assert!(
        !sec.resolve_address_match("trust", "GLOBAL-HOST", Ipv4Addr::new(198, 51, 100, 10)),
        "Zone with a non-empty zone address-book must not fall back to global address-book"
    );

    // `untrust` has NO zone address-book, so it DOES resolve from `global`
    assert!(
        sec.resolve_address_match("untrust", "GLOBAL-HOST", Ipv4Addr::new(198, 51, 100, 10)),
        "Zone without a zone address-book should fall back to global address-book"
    );
}

// ============================================================================
// P0-2: IPsec peer-down / wrong-IP / IKE host-inbound / proposal-set / TS / DPD / NAT-T
// ============================================================================

#[test]
fn test_p0_2_ipsec_no_fake_up_ike_inbound_proposal_set_and_selectors() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let srx1 = topo.add_device(DeviceKind::Srx, [0.0, 0.0]);
    let srx2 = topo.add_device(DeviceKind::Srx, [100.0, 0.0]);
    let _ = topo.connect(srx1, "ge-0/0/0", srx2, "ge-0/0/0");

    // 1. Configure SRX1 with WRONG peer IP (192.0.2.99 — owned by nobody in 2-device topology)
    //    and `proposal-set standard`, DPD, NAT-T, identities, traffic-selector, establish-tunnels
    cfg_commit(
        &mut topo,
        &mut engine,
        srx1,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 192.0.2.1/30",
            "set interfaces st0 unit 0 family inet address 10.255.0.1/30",
            "set security zones security-zone untrust interfaces ge-0/0/0.0",
            "set security zones security-zone untrust host-inbound-traffic system-services ping",
            "set security ike policy pol1 mode main",
            "set security ike policy pol1 proposal-set standard",
            "set security ike policy pol1 pre-shared-key ascii-text labkey",
            "set security ike gateway gw1 ike-policy pol1",
            "set security ike gateway gw1 address 192.0.2.99",
            "set security ike gateway gw1 external-interface ge-0/0/0.0",
            "set security ike gateway gw1 version v2-only",
            "set security ike gateway gw1 local-identity inet 192.0.2.1",
            "set security ike gateway gw1 remote-identity inet 192.0.2.2",
            "set security ike gateway gw1 dead-peer-detection optimized",
            "set security ike gateway gw1 dead-peer-detection interval 10",
            "set security ike gateway gw1 dead-peer-detection threshold 5",
            "set security ike gateway gw1 nat-keepalive 20",
            "set security ipsec policy ipol1 proposal-set standard",
            "set security ipsec vpn v1 bind-interface st0.0",
            "set security ipsec vpn v1 establish-tunnels immediately",
            "set security ipsec vpn v1 ike gateway gw1",
            "set security ipsec vpn v1 ike ipsec-policy ipol1",
            "set security ipsec vpn v1 traffic-selector ts1 local-ip 10.10.0.0/24",
            "set security ipsec vpn v1 traffic-selector ts1 remote-ip 10.20.0.0/24",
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
            "set security ike policy pol1 mode main",
            "set security ike policy pol1 proposal-set compatible",
            "set security ike policy pol1 pre-shared-key ascii-text labkey",
            "set security ike gateway gw1 ike-policy pol1",
            "set security ike gateway gw1 address 192.0.2.1",
            "set security ike gateway gw1 external-interface ge-0/0/0.0",
            "set security ike gateway gw1 version v2-only",
            "set security ike gateway gw1 local-identity inet 192.0.2.2",
            "set security ike gateway gw1 remote-identity inet 192.0.2.1",
            "set security ipsec policy ipol1 proposal-set compatible",
            "set security ipsec vpn v1 bind-interface st0.0",
            "set security ipsec vpn v1 ike gateway gw1",
            "set security ipsec vpn v1 ike ipsec-policy ipol1",
            "set security ipsec vpn v1 traffic-selector ts1 local-ip 10.20.0.0/24",
            "set security ipsec vpn v1 traffic-selector ts1 remote-ip 10.10.0.0/24",
        ],
    );

    // Verify parsed metadata
    let gw1 = &topo.devices[&srx1].security.ike_gateways["gw1"];
    assert_eq!(gw1.local_identity.as_deref(), Some("inet:192.0.2.1"));
    assert_eq!(gw1.remote_identity.as_deref(), Some("inet:192.0.2.2"));
    assert_eq!(gw1.nat_keepalive, Some(20));
    let dpd = gw1.dead_peer_detection.as_ref().expect("DPD parsed");
    assert_eq!(dpd.mode.as_deref(), Some("optimized"));
    assert_eq!(dpd.interval, Some(10));
    assert_eq!(dpd.threshold, Some(5));
    let v1 = &topo.devices[&srx1].security.ipsec_vpns["v1"];
    assert_eq!(v1.establish_tunnels.as_deref(), Some("immediately"));
    assert_eq!(v1.traffic_selectors.len(), 1);

    recompute_ipsec_sas(&mut topo);
    // Wrong peer IP MUST NOT fake UP!
    assert!(!topo.devices[&srx1].security.ike_gateways["gw1"].established);
    assert!(!topo.devices[&srx1].security.ipsec_vpns["v1"].established);

    // 2. Fix peer IP on SRX1, but SRX1 untrust still only allows `ping` (NO `ike`) -> MUST STAY DOWN!
    cfg_commit(
        &mut topo,
        &mut engine,
        srx1,
        &[
            "delete security ike gateway gw1 address",
            "set security ike gateway gw1 address 192.0.2.2",
        ],
    );
    recompute_ipsec_sas(&mut topo);
    assert!(
        !topo.devices[&srx1].security.ike_gateways["gw1"].established,
        "IKE SA must stay DOWN when external-interface zone denies host-inbound `ike`"
    );

    // 3. Permit `ike` on SRX1 untrust -> `standard` <-> `compatible` proposal-set + mirrored TS come UP!
    cfg_commit(
        &mut topo,
        &mut engine,
        srx1,
        &["set security zones security-zone untrust host-inbound-traffic system-services ike"],
    );
    recompute_ipsec_sas(&mut topo);
    assert!(topo.devices[&srx1].security.ike_gateways["gw1"].established);
    assert!(topo.devices[&srx1].security.ipsec_vpns["v1"].established);
    assert!(topo.devices[&srx1].interfaces["st0.0"].is_up());

    // 4. Shut down SRX2 WAN interface -> SRX1 SA MUST go DOWN (no single-device fake-UP!)
    cfg_commit(
        &mut topo,
        &mut engine,
        srx2,
        &["set interfaces ge-0/0/0 disable"],
    );
    recompute_ipsec_sas(&mut topo);
    assert!(
        !topo.devices[&srx1].security.ike_gateways["gw1"].established,
        "Peer WAN down must tear down IKE SA, never fall back to single-device fake-UP"
    );
    assert!(!topo.devices[&srx1].security.ipsec_vpns["v1"].established);
    assert!(!topo.devices[&srx1].interfaces["st0.0"].is_up());
}

// ============================================================================
// P0-3 & P0-4: Forward Fast-Path, PAT nat_src_port matching, ICMP error 5-tuple
// ============================================================================

#[test]
fn test_p0_3_and_p0_4_fast_path_pat_src_port_and_icmp_error_session_matching() {
    let mut topo = Topology::new();
    let srx = topo.add_device(DeviceKind::Srx, [0.0, 0.0]);
    let sec = &mut topo.devices.get_mut(&srx).unwrap().security;

    // Two internal clients using the SAME original src_port (50000) to the SAME server (80),
    // disambiguated by PAT nat_src_port (50000 vs 40001).
    let sid1 = sec.record_flow_session_full(
        "ge-0/0/0",
        "ge-0/0/1",
        "trust",
        "untrust",
        Ipv4Addr::new(10, 0, 1, 10),
        Ipv4Addr::new(198, 51, 100, 80),
        50000,
        80,
        Some(Ipv4Addr::new(203, 0, 113, 1)),
        Some(50000),
        None,
        None,
        6,
        "allow-web",
        2,
        false,
    );
    let sid2 = sec.record_flow_session_full(
        "ge-0/0/0",
        "ge-0/0/1",
        "trust",
        "untrust",
        Ipv4Addr::new(10, 0, 1, 11),
        Ipv4Addr::new(198, 51, 100, 80),
        50000,
        80,
        Some(Ipv4Addr::new(203, 0, 113, 1)),
        Some(40001),
        None,
        None,
        6,
        "allow-web",
        2,
        false,
    );
    assert_ne!(sid1, sid2);
    assert_eq!(sec.flow_sessions[0].policy_index, 2);
    assert_eq!(sec.flow_sessions[1].nat_src_port, Some(40001));

    // Forward Fast-Path lookup finds exact client session
    let f1 = sec.find_forward_flow_session(
        "trust",
        "untrust",
        Ipv4Addr::new(10, 0, 1, 10),
        Ipv4Addr::new(198, 51, 100, 80),
        6,
        50000,
        80,
    );
    let f2 = sec.find_forward_flow_session(
        "trust",
        "untrust",
        Ipv4Addr::new(10, 0, 1, 11),
        Ipv4Addr::new(198, 51, 100, 80),
        6,
        50000,
        80,
    );
    assert_eq!(f1, Some(0));
    assert_eq!(f2, Some(1));

    // Return reply to PAT port 40001 matches session 1 ONLY (not session 0!)
    let rev2 = sec.find_matching_flow_session_in_zones(
        "untrust",
        "trust",
        Ipv4Addr::new(198, 51, 100, 80),
        Ipv4Addr::new(203, 0, 113, 1),
        6,
        80,
        40001,
    );
    assert_eq!(rev2, Some(1));

    // Return reply to PAT port 50000 matches session 0 ONLY
    let rev1 = sec.find_matching_flow_session_in_zones(
        "untrust",
        "trust",
        Ipv4Addr::new(198, 51, 100, 80),
        Ipv4Addr::new(203, 0, 113, 1),
        6,
        80,
        50000,
    );
    assert_eq!(rev1, Some(0));

    // P0-3: ICMP TimeExceeded from an intermediate hop (outer_src != server) with embedded 5-tuple
    // matches the exact PAT session 1!
    let icmp_err_idx = sec.find_session_for_icmp_error(
        Some("untrust"),
        Ipv4Addr::new(203, 0, 113, 1),
        Some((
            Ipv4Addr::new(203, 0, 113, 1),
            Ipv4Addr::new(198, 51, 100, 80),
            6,
            40001,
            80,
        )),
    );
    assert_eq!(icmp_err_idx, Some(1));

    // Wrong arrival zone ("dmz") must NOT match!
    assert_eq!(
        sec.find_session_for_icmp_error(
            Some("dmz"),
            Ipv4Addr::new(203, 0, 113, 1),
            Some((
                Ipv4Addr::new(203, 0, 113, 1),
                Ipv4Addr::new(198, 51, 100, 80),
                6,
                40001,
                80,
            )),
        ),
        None
    );
}

// ============================================================================
// P0-5 & P0-6: Proxy-ARP ranges, NAT priority, multi-zone, routing-instance,
//              Static NAT prefix offset translation, pool ranges, port no-translation, off hit_count
// ============================================================================

#[test]
fn test_p0_5_and_p0_6_nat_priority_multi_zone_static_prefix_pool_range_and_proxy_arp() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let srx = topo.add_device(DeviceKind::Srx, [0.0, 0.0]);

    cfg_commit(
        &mut topo,
        &mut engine,
        srx,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.1.1/24",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.0.2.1/24",
            "set interfaces ge-0/0/2 unit 0 family inet address 203.0.113.1/24",
            "set security zones security-zone trust interfaces ge-0/0/0.0",
            "set security zones security-zone dmz interfaces ge-0/0/1.0",
            "set security zones security-zone untrust interfaces ge-0/0/2.0",
            // Proxy-ARP prefix & range
            "set security nat proxy-arp interface ge-0/0/2.0 address 203.0.113.64/28",
            "set security nat proxy-arp interface ge-0/0/2.0 address 203.0.113.200/32 to 203.0.113.205/32",
            // Source NAT pools: range `to <end>` + `port no-translation` + `/29` prefix pool
            "set security nat source pool P-RANGE address 203.0.113.200/32 to 203.0.113.203/32",
            "set security nat source pool P-RANGE port no-translation",
            "set security nat source pool P-ZONE address 203.0.113.210/32",
            "set security nat source pool P-IF address 203.0.113.220/32",
            "set security nat source pool P-RI address 203.0.113.230/32",
            // Configure `from routing-instance` FIRST, `from zone` SECOND, `from interface` THIRD
            // Priority MUST still evaluate: interface > zone > routing-instance!
            "set security nat source rule-set RS-RI from routing-instance VR-CUST",
            "set security nat source rule-set RS-RI to zone untrust",
            "set security nat source rule-set RS-RI rule R-RI match source-address 10.0.0.0/8",
            "set security nat source rule-set RS-RI rule R-RI then source-nat pool P-RI",
            "set security nat source rule-set RS-ZONE from zone [ trust dmz ]",
            "set security nat source rule-set RS-ZONE to zone untrust",
            "set security nat source rule-set RS-ZONE rule R-OFF match source-address 10.0.2.99/32",
            "set security nat source rule-set RS-ZONE rule R-OFF then source-nat off",
            "set security nat source rule-set RS-ZONE rule R-Z match source-address 10.0.0.0/8",
            "set security nat source rule-set RS-ZONE rule R-Z then source-nat pool P-RANGE",
            "set security nat source rule-set RS-IF from interface ge-0/0/0.0",
            "set security nat source rule-set RS-IF to zone untrust",
            "set security nat source rule-set RS-IF rule R-IF match source-address 10.0.1.0/24",
            "set security nat source rule-set RS-IF rule R-IF then source-nat pool P-IF",
            // Subnet-to-subnet Static NAT (/28 -> /28 preserves host offset!)
            "set security nat static rule-set RS-STAT from zone untrust",
            "set security nat static rule-set RS-STAT rule R-NET match destination-address 203.0.113.64/28",
            "set security nat static rule-set RS-STAT rule R-NET then static-nat prefix 10.10.10.0/28",
        ],
    );

    let dev = &topo.devices[&srx];
    // 1. Proxy-ARP ranges populated & matching
    assert!(dev.security.proxy_arp_ranges.contains_key("ge-0/0/2"));
    assert!(dev
        .security
        .proxy_arp_matches("ge-0/0/2.0", Ipv4Addr::new(203, 0, 113, 70)));
    assert!(dev
        .security
        .proxy_arp_matches("ge-0/0/2", Ipv4Addr::new(203, 0, 113, 203)));
    assert!(!dev
        .security
        .proxy_arp_matches("ge-0/0/2", Ipv4Addr::new(203, 0, 113, 210)));

    // 2. NAT rule-set priority: ge-0/0/0 in zone trust hits RS-IF (203.0.113.220) even though RS-ZONE appeared earlier!
    let res_if = evaluate_source_nat_detailed(
        &dev.nat_rules,
        Ipv4Addr::new(10, 0, 1, 50),
        None,
        None,
        Some("ge-0/0/0"),
        Some("ge-0/0/2"),
        Some("trust"),
        Some("untrust"),
        None,
        None,
    );
    assert!(matches!(
        res_if,
        Some(NatLookupResult::Translated { ip, .. }) if ip == Ipv4Addr::new(203, 0, 113, 220)
    ));

    // 3. Multi-zone `[ trust dmz ]`: ge-0/0/1 in zone `dmz` matches RS-ZONE (2nd zone in bracket list!),
    //    selects IP inside P-RANGE (203.0.113.200..=203.0.113.203), and reports `port_no_translation: true`.
    let res_dmz = evaluate_source_nat_detailed(
        &dev.nat_rules,
        Ipv4Addr::new(10, 0, 2, 13),
        None,
        None,
        Some("ge-0/0/1"),
        Some("ge-0/0/2"),
        Some("dmz"),
        Some("untrust"),
        None,
        None,
    );
    match res_dmz {
        Some(NatLookupResult::Translated {
            ip,
            port_no_translation,
            ..
        }) => {
            assert!(
                (u32::from(Ipv4Addr::new(203, 0, 113, 200))
                    ..=u32::from(Ipv4Addr::new(203, 0, 113, 203)))
                    .contains(&u32::from(ip)),
                "Expected IP in pool range, got {ip}"
            );
            assert!(port_no_translation, "Pool `port no-translation` must be honored");
        }
        other => panic!("Expected Translated from P-RANGE, got {other:?}"),
    }

    // 4. `source-nat off` returns `NatLookupResult::Off { rule_idx }` so callers can bump hit_count
    let res_off = evaluate_source_nat_detailed(
        &dev.nat_rules,
        Ipv4Addr::new(10, 0, 2, 99),
        None,
        None,
        Some("ge-0/0/1"),
        Some("ge-0/0/2"),
        Some("dmz"),
        Some("untrust"),
        None,
        None,
    );
    assert!(matches!(res_off, Some(NatLookupResult::Off { .. })));

    // 5. `from routing-instance VR-CUST` matches when zone doesn't match RS-ZONE/RS-IF
    let res_ri = evaluate_source_nat_detailed(
        &dev.nat_rules,
        Ipv4Addr::new(10, 5, 5, 5),
        None,
        None,
        Some("ge-0/0/3"),
        Some("ge-0/0/2"),
        Some("other"),
        Some("untrust"),
        Some("VR-CUST"),
        None,
    );
    assert!(matches!(
        res_ri,
        Some(NatLookupResult::Translated { ip, .. }) if ip == Ipv4Addr::new(203, 0, 113, 230)
    ));
    let ri_rule = dev.nat_rules.iter().find(|r| r.name == "R-RI").unwrap();
    assert_eq!(ri_rule.from_scope, NatMatchScope::RoutingInstance);

    // 6. Static NAT /28 -> /28 offset translation in BOTH directions!
    // Inbound: 203.0.113.64 + 5 = 203.0.113.69 -> 10.10.10.0 + 5 = 10.10.10.5
    let dnat_st = apply_destination_static_nat(
        &dev.nat_rules,
        Ipv4Addr::new(203, 0, 113, 69),
        Some("ge-0/0/2"),
        Some("untrust"),
    );
    assert_eq!(dnat_st.map(|(ip, _)| ip), Some(Ipv4Addr::new(10, 10, 10, 5)));
    // Outbound reverse static NAT: 10.10.10.11 -> 203.0.113.75 (64 + 11)
    let snat_st = apply_source_nat_with_zones(
        &dev.nat_rules,
        Ipv4Addr::new(10, 10, 10, 11),
        None,
        None,
        Some("ge-0/0/0"),
        Some("ge-0/0/2"),
        Some("trust"),
        Some("untrust"),
    );
    assert_eq!(snat_st.map(|(ip, _)| ip), Some(Ipv4Addr::new(203, 0, 113, 75)));
    // Out-of-subnet address 203.0.113.80 must NOT match /28
    assert_eq!(
        apply_destination_static_nat_in_ri(
            &dev.nat_rules,
            Ipv4Addr::new(203, 0, 113, 80),
            Some("ge-0/0/2"),
            Some("untrust"),
            None,
        ),
        None
    );
    let _ = (apply_destination_nat, evaluate_destination_nat_detailed);
}

// ============================================================================
// P0-7 & P0-15: Firewall & Routing Policy Fail-Closed, Ranges, Except,
//               Route-Filter Modes, Shorthand Filter, AS-Path Regex, Communities, FBF
// ============================================================================

#[test]
fn test_p0_7_firewall_fail_closed_protocols_ranges_except_prefix_list_and_actions() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let r = topo.add_device(DeviceKind::Router, [0.0, 0.0]);

    cfg_commit(
        &mut topo,
        &mut engine,
        r,
        &[
            "set policy-options prefix-list MGMT 10.99.0.0/24",
            "set firewall policer LIMIT-10M if-exceeding bandwidth-limit 10m",
            "set firewall policer LIMIT-10M if-exceeding burst-size-limit 100k",
            "set firewall policer LIMIT-10M then discard",
            // Shorthand `set firewall filter` (without `family inet`)
            "set firewall filter SHORT-F term t-ospf from protocol ospf",
            "set firewall filter SHORT-F term t-ospf then accept",
            "set firewall filter SHORT-F term t-unrec from dscp ef",
            "set firewall filter SHORT-F term t-unrec then accept",
            "set firewall filter SHORT-F term t-drop then discard",
            // Full family inet filter with ranges, prefix-list, except, icmp-type, tcp-established, FBF, packet-mode, log
            "set firewall family inet filter EDGE term allow-mgmt from source-prefix-list MGMT",
            "set firewall family inet filter EDGE term allow-mgmt from destination-port 8080-8090",
            "set firewall family inet filter EDGE term allow-mgmt then policer LIMIT-10M",
            "set firewall family inet filter EDGE term allow-mgmt then log",
            "set firewall family inet filter EDGE term allow-mgmt then accept",
            "set firewall family inet filter EDGE term deny-except from source-address 10.1.0.0/16",
            "set firewall family inet filter EDGE term deny-except from source-address 10.1.1.0/24 except",
            "set firewall family inet filter EDGE term deny-except then discard",
            "set firewall family inet filter EDGE term icmp-echo from protocol icmp",
            "set firewall family inet filter EDGE term icmp-echo from icmp-type echo-request",
            "set firewall family inet filter EDGE term icmp-echo then packet-mode",
            "set firewall family inet filter EDGE term icmp-echo then accept",
            "set firewall family inet filter EDGE term tcp-est from protocol tcp",
            "set firewall family inet filter EDGE term tcp-est from tcp-established",
            "set firewall family inet filter EDGE term tcp-est then routing-instance FBF-ISP2",
            "set firewall family inet filter EDGE term tcp-est then syslog",
            "set firewall family inet filter EDGE term tcp-est then accept",
            "set firewall family inet filter EDGE term drop-all then discard",
        ],
    );

    let dev = &topo.devices[&r];
    let short_f = dev
        .firewall_filters
        .get("SHORT-F")
        .expect("shorthand `set firewall filter` must be parsed");
    assert!(short_f.terms.iter().any(|t| t.name == "t-unrec" && t.has_unrecognized_match));

    let mut counters = BTreeMap::new();
    // OSPF matches `t-ospf` -> Accept
    assert_eq!(
        evaluate_junos_firewall_v4(
            short_f,
            &mut counters,
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(224, 0, 0, 5),
            FirewallMatchProto::Ospf,
            None,
            None,
        ),
        FirewallActionKind::Accept
    );
    // TCP MUST NOT match `t-ospf` and MUST NOT match `t-unrec` (Fail-Closed!) -> falls to `t-drop` (Discard)
    assert_eq!(
        evaluate_junos_firewall_v4(
            short_f,
            &mut counters,
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(10, 0, 0, 2),
            FirewallMatchProto::Tcp,
            Some(12345),
            Some(22),
        ),
        FirewallActionKind::Discard
    );

    let edge = &dev.firewall_filters["EDGE"];
    assert!(edge.policers.contains_key("LIMIT-10M"));
    assert_eq!(edge.policers["LIMIT-10M"].bandwidth_limit_bps, Some(10_000_000));

    let ctx_mgmt = FirewallEvalContext {
        policy_options: Some(&dev.policy_options),
        icmp_type: None,
        tcp_is_established: None,
        tcp_is_initial: None,
    };
    // MGMT prefix + port 8085 inside 8080-8090 -> Accept + policer + log
    let res_mgmt = evaluate_junos_firewall_v4_detailed(
        edge,
        &mut counters,
        Ipv4Addr::new(10, 99, 0, 5),
        Ipv4Addr::new(192, 0, 2, 1),
        FirewallMatchProto::Tcp,
        Some(50000),
        Some(8085),
        &ctx_mgmt,
    );
    assert_eq!(res_mgmt.action, FirewallActionKind::Accept);
    assert_eq!(res_mgmt.policer.as_deref(), Some("LIMIT-10M"));
    assert!(res_mgmt.log);

    // Port 8091 outside 8080-8090 -> falls through to drop-all
    let res_bad_port = evaluate_junos_firewall_v4_detailed(
        edge,
        &mut counters,
        Ipv4Addr::new(10, 99, 0, 5),
        Ipv4Addr::new(192, 0, 2, 1),
        FirewallMatchProto::Tcp,
        Some(50000),
        Some(8091),
        &ctx_mgmt,
    );
    assert_eq!(res_bad_port.action, FirewallActionKind::Discard);

    // `deny-except`: 10.1.2.5 is in 10.1.0.0/16 and NOT in 10.1.1.0/24 -> Discard at `deny-except`
    let res_denied = evaluate_junos_firewall_v4_detailed(
        edge,
        &mut counters,
        Ipv4Addr::new(10, 1, 2, 5),
        Ipv4Addr::new(192, 0, 2, 1),
        FirewallMatchProto::Icmp,
        None,
        None,
        &FirewallEvalContext {
            policy_options: Some(&dev.policy_options),
            icmp_type: Some(8),
            ..Default::default()
        },
    );
    assert_eq!(res_denied.action, FirewallActionKind::Discard);
    assert_eq!(res_denied.matched_term.as_deref(), Some("deny-except"));

    // 10.1.1.5 is EXCLUDED by `10.1.1.0/24 except` -> skips `deny-except`, hits `icmp-echo` -> Accept + packet_mode!
    let res_except = evaluate_junos_firewall_v4_detailed(
        edge,
        &mut counters,
        Ipv4Addr::new(10, 1, 1, 5),
        Ipv4Addr::new(192, 0, 2, 1),
        FirewallMatchProto::Icmp,
        None,
        None,
        &FirewallEvalContext {
            policy_options: Some(&dev.policy_options),
            icmp_type: Some(8),
            ..Default::default()
        },
    );
    assert_eq!(res_except.action, FirewallActionKind::Accept);
    assert!(res_except.packet_mode);
    assert_eq!(res_except.matched_term.as_deref(), Some("icmp-echo"));

    // ICMP echo-reply (type 0) must NOT match `icmp-type echo-request` (type 8)
    let res_wrong_icmp = evaluate_junos_firewall_v4_detailed(
        edge,
        &mut counters,
        Ipv4Addr::new(10, 1, 1, 5),
        Ipv4Addr::new(192, 0, 2, 1),
        FirewallMatchProto::Icmp,
        None,
        None,
        &FirewallEvalContext {
            policy_options: Some(&dev.policy_options),
            icmp_type: Some(0),
            ..Default::default()
        },
    );
    assert_eq!(res_wrong_icmp.action, FirewallActionKind::Discard);

    // TCP established -> matches `tcp-est`, returns FBF routing-instance & syslog
    let res_fbf = evaluate_junos_firewall_v4_detailed(
        edge,
        &mut counters,
        Ipv4Addr::new(10, 1, 1, 5),
        Ipv4Addr::new(192, 0, 2, 1),
        FirewallMatchProto::Tcp,
        Some(55555),
        Some(443),
        &FirewallEvalContext {
            policy_options: Some(&dev.policy_options),
            tcp_is_established: Some(true),
            ..Default::default()
        },
    );
    assert_eq!(res_fbf.action, FirewallActionKind::Accept);
    assert_eq!(res_fbf.routing_instance.as_deref(), Some("FBF-ISP2"));
    assert!(res_fbf.syslog);

    // TCP non-established -> does NOT match `tcp-est` (Fail-Closed!) -> Discard
    let res_syn = evaluate_junos_firewall_v4_detailed(
        edge,
        &mut counters,
        Ipv4Addr::new(10, 1, 1, 5),
        Ipv4Addr::new(192, 0, 2, 1),
        FirewallMatchProto::Tcp,
        Some(55555),
        Some(443),
        &FirewallEvalContext {
            policy_options: Some(&dev.policy_options),
            tcp_is_established: Some(false),
            ..Default::default()
        },
    );
    assert_eq!(res_syn.action, FirewallActionKind::Discard);

    // Silence unused import check for v6 detailed helper with a basic v6 call
    let _ = evaluate_junos_firewall_v6_detailed;
}

#[test]
fn test_p0_15_routing_policy_brackets_route_filters_as_path_community_and_fail_closed() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let r = topo.add_device(DeviceKind::Router, [0.0, 0.0]);

    cfg_commit(
        &mut topo,
        &mut engine,
        r,
        &[
            "set policy-options prefix-list P1 10.1.0.0/24",
            "set policy-options prefix-list P2 10.2.0.0/24",
            "set policy-options as-path ORIGIN-65100 \".* 65100$\"",
            "set policy-options community GOLD members 65000:100",
            "set policy-options community NOEXP members no-export",
            // Bracket lists for protocol and prefix-list
            "set policy-options policy-statement BRACKET term t1 from protocol [ static ospf ]",
            "set policy-options policy-statement BRACKET term t1 from prefix-list [ P1 P2 ]",
            "set policy-options policy-statement BRACKET term t1 then accept",
            "set policy-options policy-statement BRACKET term t2 then reject",
            // Accurate route-filter qualifiers: upto, prefix-length-range, through
            "set policy-options policy-statement RF-MODES term t-upto from route-filter 172.16.0.0/16 upto /20",
            "set policy-options policy-statement RF-MODES term t-upto then accept",
            "set policy-options policy-statement RF-MODES term t-range from route-filter 192.168.0.0/16 prefix-length-range /22-/24",
            "set policy-options policy-statement RF-MODES term t-range then accept",
            "set policy-options policy-statement RF-MODES term t-thru from route-filter 10.0.0.0/8 through 10.10.10.0/24",
            "set policy-options policy-statement RF-MODES term t-thru then accept",
            "set policy-options policy-statement RF-MODES term t-end then reject",
            // Fail-closed unrecognized `from` + `from protocol local` + `then next policy` + as-path/community
            "set policy-options policy-statement BGP-POL term t-unrec from tag 999",
            "set policy-options policy-statement BGP-POL term t-unrec then accept",
            "set policy-options policy-statement BGP-POL term t-local from protocol local",
            "set policy-options policy-statement BGP-POL term t-local then accept",
            "set policy-options policy-statement BGP-POL term t-as from as-path ORIGIN-65100",
            "set policy-options policy-statement BGP-POL term t-as from community GOLD",
            "set policy-options policy-statement BGP-POL term t-as then as-path-prepend \"65000 65000\"",
            "set policy-options policy-statement BGP-POL term t-as then community add NOEXP",
            "set policy-options policy-statement BGP-POL term t-as then next policy",
            "set policy-options policy-statement BGP-POL term t-reject then reject",
        ],
    );

    let opts = &topo.devices[&r].policy_options;

    // 1. Bracket list matches 2nd element (`ospf` and `P2`), rejects non-matching protocol (`bgp`)
    assert!(
        evaluate_export_policy(
            opts,
            "BRACKET",
            "10.2.0.0/24".parse().unwrap(),
            Some(RoutingProtocol::Ospf),
        )
        .accepted
    );
    assert!(
        !evaluate_export_policy(
            opts,
            "BRACKET",
            "10.2.0.0/24".parse().unwrap(),
            Some(RoutingProtocol::Bgp),
        )
        .accepted
    );

    // 2. `route-filter ... upto /20` accepts /16../20 and rejects /24!
    assert!(evaluate_export_policy(opts, "RF-MODES", "172.16.16.0/20".parse().unwrap(), None).accepted);
    assert!(!evaluate_export_policy(opts, "RF-MODES", "172.16.16.0/24".parse().unwrap(), None).accepted);

    // 3. `prefix-length-range /22-/24` rejects /20 and /25, accepts /22 and /24
    assert!(!evaluate_export_policy(opts, "RF-MODES", "192.168.0.0/20".parse().unwrap(), None).accepted);
    assert!(evaluate_export_policy(opts, "RF-MODES", "192.168.4.0/22".parse().unwrap(), None).accepted);
    assert!(evaluate_export_policy(opts, "RF-MODES", "192.168.4.0/24".parse().unwrap(), None).accepted);
    assert!(!evaluate_export_policy(opts, "RF-MODES", "192.168.4.0/25".parse().unwrap(), None).accepted);

    // 4. `through 10.10.10.0/24`: matches 10.10.0.0/16 (contains 10.10.10.0) & 10.10.10.0/24, rejects 10.20.0.0/16
    assert!(evaluate_export_policy(opts, "RF-MODES", "10.10.0.0/16".parse().unwrap(), None).accepted);
    assert!(evaluate_export_policy(opts, "RF-MODES", "10.10.10.0/24".parse().unwrap(), None).accepted);
    assert!(!evaluate_export_policy(opts, "RF-MODES", "10.20.0.0/16".parse().unwrap(), None).accepted);
    assert_eq!(
        opts.statements["RF-MODES"].terms[0].from_route_filters_ext[0].1,
        RouteFilterMatchExt::Upto(20)
    );

    // 5. Fail-Closed on `from tag 999` + `from protocol local` does NOT match `static`!
    let static_eval = evaluate_export_policy(
        opts,
        "BGP-POL",
        "198.51.100.0/24".parse().unwrap(),
        Some(RoutingProtocol::Static),
    );
    assert_eq!(static_eval.decision, PolicyEvalDecision::Reject);

    // `local` matches `t-local`!
    let local_eval = evaluate_export_policy_with_context(
        opts,
        "BGP-POL",
        "198.51.100.1/32".parse().unwrap(),
        &PolicyRouteContext {
            source_proto: None,
            source_proto_name: Some("local"),
            ..Default::default()
        },
    );
    assert_eq!(local_eval.decision, PolicyEvalDecision::Accept);

    // 6. AS-Path regex + Community matching + `as-path-prepend` + `community add` + `then next policy`
    assert!(match_as_path_regex(".* 65100$", &[65001, 65100]));
    assert!(!match_as_path_regex(".* 65100$", &[65100, 65001]));
    assert!(match_as_path_regex("^$", &[]));
    assert!(match_as_path_regex("^65001 (65002|65003)+$", &[65001, 65003, 65002]));

    let comms = vec!["65000:100".to_string()];
    let bgp_eval = evaluate_export_policy_with_context(
        opts,
        "BGP-POL",
        "198.51.100.0/24".parse().unwrap(),
        &PolicyRouteContext {
            source_proto: Some(RoutingProtocol::Bgp),
            as_path: &[65002, 65100],
            communities: &comms,
            ..Default::default()
        },
    );
    assert_eq!(bgp_eval.decision, PolicyEvalDecision::NextPolicy);
    assert_eq!(bgp_eval.as_path_prepend, vec![65000, 65000]);
    let mut mutated_comms = comms.clone();
    apply_community_actions(opts, &mut mutated_comms, &bgp_eval.community_actions);
    assert!(mutated_comms.contains(&"65000:100".to_string()));
    assert!(mutated_comms.contains(&"no-export".to_string()));
}

// ============================================================================
// P0-11 & P0-13: L3Vpn junos_name == "BGP" + Wave 2 serde types
// ============================================================================

#[test]
fn test_p0_11_and_p0_13_l3vpn_junos_name_and_wave2_types_serde() {
    assert_eq!(RoutingProtocol::L3Vpn.junos_name(), "BGP");

    // Verify DynamicRouteV6, RsvpLspState, BfdSessionState serialize/deserialize with #[serde(default)]
    let dr6: DynamicRouteV6 = serde_json::from_str(
        r#"{"prefix":{"addr":"2001:db8::","prefix_len":32},"next_hop_ip":"fe80::1"}"#,
    )
    .expect("DynamicRouteV6 default deserialization");
    assert_eq!(dr6.protocol, RoutingProtocol::Ospf);
    assert_eq!(dr6.prefix.prefix_len, 32);

    let lsp: RsvpLspState = serde_json::from_str("{}").expect("RsvpLspState default");
    assert_eq!(lsp.from, Ipv4Addr::UNSPECIFIED);
    assert!(!lsp.up);

    let bfd: BfdSessionState = serde_json::from_str("{}").expect("BfdSessionState default");
    assert_eq!(bfd.neighbor_ip, Ipv4Addr::UNSPECIFIED);
    assert!(!bfd.up);
    let _ = (Ipv4Cidr {
        addr: Ipv4Addr::LOCALHOST,
        prefix_len: 32,
    }, Ipv6Addr::LOCALHOST);
}

// ============================================================================
// P0-22: commit confirmed auto-rollback preserves rollback history & notices
// ============================================================================

#[test]
fn test_p0_22_commit_confirmed_preserves_rollback_history_and_v1_jlab_roundtrip() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let r = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    cfg_commit(&mut topo, &mut engine, r, &["set system host-name R-STABLE"]);

    let rollbacks_before = topo.devices[&r].junos.as_ref().unwrap().rollbacks.len();

    let mut sess = CliSession::default();
    let _ = execute_cli_line(&mut topo, &mut engine, r, &mut sess, "configure");
    let _ = execute_cli_line(&mut topo, &mut engine, r, &mut sess, "set system host-name R-TRIAL");
    let cc = execute_cli_line(
        &mut topo,
        &mut engine,
        r,
        &mut sess,
        "commit confirmed 1 comment \"risky change\"",
    );
    assert!(!cc.is_error, "{}", cc.text);
    assert_eq!(topo.devices[&r].name, "R-TRIAL");
    let rollbacks_after_cc = topo.devices[&r].junos.as_ref().unwrap().rollbacks.len();
    assert_eq!(rollbacks_after_cc, rollbacks_before + 1);

    // Expire timer -> auto-rollback restores R-STABLE AND preserves unconfirmed config in rollback 1!
    let notices = advance_commit_confirmed_timers(&mut topo, 61.0);
    assert_eq!(notices.len(), 1);
    assert!(
        notices[0].contains("R-TRIAL")
            && notices[0].contains("R-STABLE")
            && notices[0].contains("rollback 1"),
        "Notice should report expired & restored device + preserved rollback 1: {}",
        notices[0]
    );
    assert_eq!(topo.devices[&r].name, "R-STABLE");

    let j = topo.devices[&r].junos.as_ref().unwrap();
    assert_eq!(
        j.rollbacks.len(),
        rollbacks_after_cc + 1,
        "Auto-rollback must preserve history (inserting unconfirmed config at rollback 1) instead of erasing a slot"
    );
    assert_eq!(j.rollbacks[0].comment.as_deref(), Some("risky change"));

    // Verify .jlab save/load roundtrip still succeeds cleanly with all new #[serde(default)] fields
    recompute_control_plane(&mut topo);
    let saved = save_to_string("phase-a-sec", &topo).expect("save .jlab");
    let loaded = load_from_string(&saved).expect("load .jlab");
    assert_eq!(loaded.topology.devices[&r].name, "R-STABLE");
}

// ============================================================================
// Review R2 Regression Tests: P0-1, P0-2, P0-3, P0-6, P0-7, P0-15
// ============================================================================

#[test]
fn test_r2_p0_1_zero_zone_srx_denies_all_control_plane_protocols_while_router_allows() {
    // 1. 0-zone SRX <-> Router running OSPF, BGP, IS-IS, RIP, VRRP, LDP MUST block all of them!
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let srx = topo.add_device(DeviceKind::Srx, [0.0, 0.0]);
    let rtr = topo.add_device(DeviceKind::Router, [100.0, 0.0]);
    let _ = topo.connect(srx, "ge-0/0/0", rtr, "ge-0/0/0");

    let common_cmds = |lo_ip: &str, iso_net: &str, if_ip: &str, peer_ip: &str, prio: &str| {
        vec![
            format!("set interfaces lo0 unit 0 family inet address {lo_ip}/32"),
            format!("set interfaces lo0 unit 0 family iso address {iso_net}"),
            format!("set interfaces ge-0/0/0 unit 0 family inet address {if_ip}/30"),
            "set interfaces ge-0/0/0 unit 0 family iso".to_string(),
            "set interfaces ge-0/0/0 unit 0 family mpls".to_string(),
            format!(
                "set interfaces ge-0/0/0 unit 0 family inet address {if_ip}/30 vrrp-group 10 virtual-address 10.0.12.3"
            ),
            format!(
                "set interfaces ge-0/0/0 unit 0 family inet address {if_ip}/30 vrrp-group 10 priority {prio}"
            ),
            "set routing-options autonomous-system 65001".to_string(),
            "set protocols ospf area 0.0.0.0 interface ge-0/0/0".to_string(),
            "set protocols ospf area 0.0.0.0 interface lo0 passive".to_string(),
            "set protocols isis interface ge-0/0/0".to_string(),
            "set protocols isis interface lo0 passive".to_string(),
            "set protocols rip group G1 neighbor ge-0/0/0".to_string(),
            "set protocols bgp group IBGP type internal".to_string(),
            format!("set protocols bgp group IBGP neighbor {peer_ip}"),
            "set protocols mpls interface ge-0/0/0".to_string(),
            "set protocols ldp interface ge-0/0/0".to_string(),
        ]
    };

    let srx_cmds = common_cmds(
        "10.255.0.1",
        "49.0001.0000.0000.0001.00",
        "10.0.12.1",
        "10.0.12.2",
        "200",
    );
    let rtr_cmds = common_cmds(
        "10.255.0.2",
        "49.0001.0000.0000.0002.00",
        "10.0.12.2",
        "10.0.12.1",
        "100",
    );
    let srx_refs: Vec<&str> = srx_cmds.iter().map(String::as_str).collect();
    let rtr_refs: Vec<&str> = rtr_cmds.iter().map(String::as_str).collect();
    cfg_commit(&mut topo, &mut engine, srx, &srx_refs);
    cfg_commit(&mut topo, &mut engine, rtr, &rtr_refs);
    recompute_control_plane(&mut topo);

    let s = &topo.devices[&srx];
    assert!(s.ospf_neighbors.is_empty(), "0-zone SRX must deny OSPF");
    assert!(s.isis_adjacencies.is_empty(), "0-zone SRX must deny IS-IS");
    assert!(s.rip_neighbors.is_empty(), "0-zone SRX must deny RIP");
    assert!(
        s.bgp_peers.iter().all(|p| !p.established),
        "0-zone SRX must deny BGP"
    );
    assert!(
        s.dynamic_routes
            .iter()
            .all(|r| r.protocol != RoutingProtocol::Ldp),
        "0-zone SRX must deny LDP"
    );
    assert!(
        s.vrrp_groups.iter().all(|v| !v.is_master),
        "0-zone SRX must deny VRRP on unbound interface"
    );

    // 2. Bind ge-0/0/0 on SRX to zone `trust` and allow all protocols -> all 6 control planes come UP!
    cfg_commit(
        &mut topo,
        &mut engine,
        srx,
        &[
            "set security zones security-zone trust interfaces ge-0/0/0.0",
            "set security zones security-zone trust host-inbound-traffic protocols all",
        ],
    );
    recompute_control_plane(&mut topo);

    let s = &topo.devices[&srx];
    assert_eq!(s.ospf_neighbors.len(), 1, "SRX zone with protocols all allows OSPF");
    assert_eq!(s.isis_adjacencies.len(), 1, "SRX zone with protocols all allows IS-IS");
    assert_eq!(s.rip_neighbors.len(), 1, "SRX zone with protocols all allows RIP");
    assert!(
        s.bgp_peers.iter().any(|p| p.established),
        "SRX zone with protocols all allows BGP"
    );
    assert!(
        s.dynamic_routes
            .iter()
            .any(|r| r.protocol == RoutingProtocol::Ldp),
        "SRX zone with protocols all allows LDP"
    );
    assert!(
        s.vrrp_groups.iter().any(|v| v.is_master),
        "SRX zone with protocols all allows VRRP"
    );
}

#[test]
fn test_r2_p0_2_ipsec_no_single_device_fake_up_external_if_required_on_traffic_ts_and_proposal_set() {
    // 1. Single-device topology MUST stay DOWN (no fake-UP!)
    {
        let mut topo = Topology::new();
        let mut engine = SimEngine::new();
        let srx = topo.add_device(DeviceKind::Srx, [0.0, 0.0]);
        cfg_commit(
            &mut topo,
            &mut engine,
            srx,
            &[
                "set interfaces ge-0/0/0 unit 0 family inet address 192.0.2.1/30",
                "set interfaces st0 unit 0 family inet address 10.255.0.1/30",
                "set security zones security-zone untrust interfaces ge-0/0/0.0",
                "set security zones security-zone untrust host-inbound-traffic system-services ike",
                "set security ike policy pol1 mode main",
                "set security ike policy pol1 proposal-set standard",
                "set security ike policy pol1 pre-shared-key ascii-text labkey",
                "set security ike gateway gw1 ike-policy pol1",
                "set security ike gateway gw1 address 192.0.2.2",
                "set security ike gateway gw1 external-interface ge-0/0/0.0",
                "set security ipsec policy ipol1 proposal-set standard",
                "set security ipsec vpn v1 bind-interface st0.0",
                "set security ipsec vpn v1 ike gateway gw1",
                "set security ipsec vpn v1 ike ipsec-policy ipol1",
            ],
        );
        recompute_ipsec_sas(&mut topo);
        assert!(
            !topo.devices[&srx].security.ike_gateways["gw1"].established,
            "Single-device topology with no peer must stay DOWN (never fake-UP)"
        );
        assert!(
            !topo.devices[&srx].security.ipsec_vpns["v1"].established,
            "Single-device IPsec VPN with no peer must stay DOWN"
        );
    }

    // 2. Missing `external-interface` -> DOWN; `establish-tunnels on-traffic`, `traffic-selector`, `proposal-set`
    {
        let mut topo = Topology::new();
        let mut engine = SimEngine::new();
        let srx1 = topo.add_device(DeviceKind::Srx, [0.0, 0.0]);
        let srx2 = topo.add_device(DeviceKind::Srx, [100.0, 0.0]);
        let _ = topo.connect(srx1, "ge-0/0/0", srx2, "ge-0/0/0");

        cfg_commit(
            &mut topo,
            &mut engine,
            srx1,
            &[
                "set interfaces ge-0/0/0 unit 0 family inet address 192.0.2.1/30",
                "set interfaces st0 unit 0 family inet address 10.255.0.1/30",
                "set security zones security-zone untrust interfaces ge-0/0/0.0",
                "set security zones security-zone untrust host-inbound-traffic system-services ike",
                "set security ike policy pol1 mode main",
                "set security ike policy pol1 proposal-set basic",
                "set security ike policy pol1 pre-shared-key ascii-text labkey",
                "set security ike gateway gw1 ike-policy pol1",
                "set security ike gateway gw1 address 192.0.2.2",
                // Deliberately omit `external-interface` first!
                "set security ipsec policy ipol1 proposal-set basic",
                "set security ipsec vpn v1 bind-interface st0.0",
                "set security ipsec vpn v1 establish-tunnels on-traffic",
                "set security ipsec vpn v1 ike gateway gw1",
                "set security ipsec vpn v1 ike ipsec-policy ipol1",
                "set security ipsec vpn v1 traffic-selector ts1 local-ip 10.10.0.0/24",
                "set security ipsec vpn v1 traffic-selector ts1 remote-ip 10.20.0.0/24",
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
                "set security ike policy pol1 mode main",
                "set security ike policy pol1 proposal-set compatible",
                "set security ike policy pol1 pre-shared-key ascii-text labkey",
                "set security ike gateway gw1 ike-policy pol1",
                "set security ike gateway gw1 address 192.0.2.1",
                "set security ike gateway gw1 external-interface ge-0/0/0.0",
                "set security ipsec policy ipol1 proposal-set compatible",
                "set security ipsec vpn v1 bind-interface st0.0",
                "set security ipsec vpn v1 establish-tunnels on-traffic",
                "set security ipsec vpn v1 ike gateway gw1",
                "set security ipsec vpn v1 ike ipsec-policy ipol1",
                "set security ipsec vpn v1 traffic-selector ts1 local-ip 10.20.0.0/24",
                "set security ipsec vpn v1 traffic-selector ts1 remote-ip 10.10.0.0/24",
            ],
        );
        recompute_ipsec_sas(&mut topo);
        assert!(
            !topo.devices[&srx1].security.ike_gateways["gw1"].established,
            "IKE gateway missing external-interface must stay DOWN"
        );
        assert!(
            !trigger_ipsec_on_traffic(
                &mut topo,
                srx1,
                "st0.0",
                Ipv4Addr::new(10, 10, 0, 10),
                Ipv4Addr::new(10, 20, 0, 10)
            ),
            "on-traffic trigger cannot establish gateway missing external-interface"
        );

        // Configure external-interface: both sides are `on-traffic` -> stays idle DOWN until traffic arrives!
        cfg_commit(
            &mut topo,
            &mut engine,
            srx1,
            &["set security ike gateway gw1 external-interface ge-0/0/0.0"],
        );
        recompute_ipsec_sas(&mut topo);
        assert!(
            !topo.devices[&srx1].security.ipsec_vpns["v1"].established,
            "establish-tunnels on-traffic must remain idle before matching traffic arrives"
        );

        // Helper `ipsec_traffic_selector_allows` enforces local/remote CIDRs strictly
        let sec1 = &topo.devices[&srx1].security;
        assert!(sec1.ipsec_traffic_selector_allows(
            "v1",
            Ipv4Addr::new(10, 10, 0, 10),
            Ipv4Addr::new(10, 20, 0, 20)
        ));
        assert!(!sec1.ipsec_traffic_selector_allows(
            "v1",
            Ipv4Addr::new(10, 99, 0, 10),
            Ipv4Addr::new(10, 20, 0, 20)
        ));

        // Non-matching traffic MUST NOT bring up the on-traffic SA!
        assert!(!trigger_ipsec_on_traffic(
            &mut topo,
            srx1,
            "st0.0",
            Ipv4Addr::new(10, 99, 0, 10),
            Ipv4Addr::new(10, 20, 0, 20)
        ));
        assert!(!topo.devices[&srx1].security.ipsec_vpns["v1"].established);

        // Matching traffic brings up BOTH sides & negotiates real `proposal-set basic` (`3des-cbc` / `hmac-sha1-96`)!
        assert!(trigger_ipsec_on_traffic(
            &mut topo,
            srx1,
            "st0.0",
            Ipv4Addr::new(10, 10, 0, 10),
            Ipv4Addr::new(10, 20, 0, 20)
        ));
        assert!(topo.devices[&srx1].security.ipsec_vpns["v1"].established);
        assert!(topo.devices[&srx2].security.ipsec_vpns["v1"].established);
        assert_eq!(
            topo.devices[&srx1]
                .security
                .effective_proposal_algorithms("v1"),
            ("3des-cbc".to_string(), "hmac-sha1-96".to_string())
        );
        assert_eq!(
            topo.devices[&srx2]
                .security
                .effective_proposal_algorithms("v1"),
            ("3des-cbc".to_string(), "hmac-sha1-96".to_string())
        );

        // Auditor R2 regression (#127 #1): link bounce / failed trigger MUST reset `traffic_triggered` latch!
        // Admin-disable external interface -> commit recomputes SAs, tears down SA & clears `traffic_triggered`.
        cfg_commit(
            &mut topo,
            &mut engine,
            srx1,
            &["set interfaces ge-0/0/0 disable"],
        );
        assert!(!topo.devices[&srx1].security.ipsec_vpns["v1"].established);
        assert!(!topo.devices[&srx2].security.ipsec_vpns["v1"].established);

        // Trigger while link is down fails AND must NOT leave `traffic_triggered = true` latched!
        assert!(!trigger_ipsec_on_traffic(
            &mut topo,
            srx1,
            "st0.0",
            Ipv4Addr::new(10, 10, 0, 10),
            Ipv4Addr::new(10, 20, 0, 20)
        ));
        assert!(!topo.devices[&srx1].security.ipsec_vpns["v1"].traffic_triggered);

        // Re-enabling external interface + recomputing MUST keep BOTH `on-traffic` SAs DOWN until fresh traffic arrives!
        cfg_commit(
            &mut topo,
            &mut engine,
            srx1,
            &["delete interfaces ge-0/0/0 disable"],
        );
        assert!(
            !topo.devices[&srx1].security.ipsec_vpns["v1"].established
                && !topo.devices[&srx2].security.ipsec_vpns["v1"].established,
            "After link bounce or failed trigger, on-traffic SAs must stay DOWN until fresh traffic arrives"
        );

        // Fresh matching traffic establishes BOTH sides cleanly again
        assert!(trigger_ipsec_on_traffic(
            &mut topo,
            srx1,
            "st0.0",
            Ipv4Addr::new(10, 10, 0, 10),
            Ipv4Addr::new(10, 20, 0, 20)
        ));
        assert!(topo.devices[&srx1].security.ipsec_vpns["v1"].established);
        assert!(topo.devices[&srx2].security.ipsec_vpns["v1"].established);
    }
}

#[test]
fn test_r2_p0_3_icmp_error_rejects_spoofed_and_cross_zone_without_wildcard_fallback() {
    let mut topo = Topology::new();
    let srx = topo.add_device(DeviceKind::Srx, [0.0, 0.0]);
    let sec = &mut topo.devices.get_mut(&srx).unwrap().security;

    // Two concurrent SNAT ICMP sessions from DIFFERENT zones sharing the same external IP 203.0.113.1,
    // disambiguated by real ICMP Echo ID (0x1111 vs 0x2222) and `from_zone` ("trust" vs "dmz").
    sec.record_flow_session_full(
        "ge-0/0/0",
        "ge-0/0/2",
        "trust",
        "untrust",
        Ipv4Addr::new(10, 0, 1, 10),
        Ipv4Addr::new(198, 51, 100, 10),
        0x1111,
        0,
        Some(Ipv4Addr::new(203, 0, 113, 1)),
        Some(0x1111),
        None,
        None,
        1,
        "allow-trust",
        0,
        false,
    );
    sec.record_flow_session_full(
        "ge-0/0/1",
        "ge-0/0/2",
        "dmz",
        "untrust",
        Ipv4Addr::new(10, 0, 2, 20),
        Ipv4Addr::new(198, 51, 100, 10),
        0x2222,
        0,
        Some(Ipv4Addr::new(203, 0, 113, 1)),
        Some(0x2222),
        None,
        None,
        1,
        "allow-dmz",
        1,
        false,
    );

    // 1. Exact embedded ICMP tuple for ID 0x1111 matches session 0 (trust), NOT session 1 (dmz)!
    assert_eq!(
        sec.find_session_for_icmp_error(
            Some("untrust"),
            Ipv4Addr::new(203, 0, 113, 1),
            Some((
                Ipv4Addr::new(203, 0, 113, 1),
                Ipv4Addr::new(198, 51, 100, 10),
                1,
                0x1111,
                0,
            )),
        ),
        Some(0)
    );
    // 2. Spoofed ICMP error with wrong ICMP ID (0x9999) MUST return None (no wildcard fallback!)
    assert_eq!(
        sec.find_session_for_icmp_error(
            Some("untrust"),
            Ipv4Addr::new(203, 0, 113, 1),
            Some((
                Ipv4Addr::new(203, 0, 113, 1),
                Ipv4Addr::new(198, 51, 100, 10),
                1,
                0x9999,
                0,
            )),
        ),
        None
    );
    // 3. Spoofed ICMP error with missing embedded header (`None`) MUST return None!
    assert_eq!(
        sec.find_session_for_icmp_error(Some("untrust"), Ipv4Addr::new(203, 0, 113, 1), None),
        None
    );
    // 4. Spoofed ICMP error with mismatched embedded dst IP MUST return None!
    assert_eq!(
        sec.find_session_for_icmp_error(
            Some("untrust"),
            Ipv4Addr::new(203, 0, 113, 1),
            Some((
                Ipv4Addr::new(203, 0, 113, 1),
                Ipv4Addr::new(192, 0, 2, 99),
                1,
                0x1111,
                0,
            )),
        ),
        None
    );
}

#[test]
fn test_r2_p0_6_dnat_pool_range_and_prefix_translation() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let srx = topo.add_device(DeviceKind::Srx, [0.0, 0.0]);

    cfg_commit(
        &mut topo,
        &mut engine,
        srx,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 203.0.113.1/24",
            "set security zones security-zone untrust interfaces ge-0/0/0.0",
            // Pool 1: explicit `to <end>` range (10.10.1.10..=10.10.1.13)
            "set security nat destination pool DP-RANGE address 10.10.1.10/32 to 10.10.1.13/32",
            "set security nat destination rule-set RS-D from zone untrust",
            "set security nat destination rule-set RS-D rule R-VIP match destination-address 203.0.113.50/32",
            "set security nat destination rule-set RS-D rule R-VIP then destination-nat pool DP-RANGE",
            // Pool 2: `/30` prefix pool mapped from `/30` destination match
            "set security nat destination pool DP-NET address 10.20.2.0/30",
            "set security nat destination rule-set RS-D rule R-NET match destination-address 203.0.113.64/30",
            "set security nat destination rule-set RS-D rule R-NET then destination-nat pool DP-NET",
        ],
    );

    let rules = &topo.devices[&srx].nat_rules;
    // Different clients hitting the single VIP 203.0.113.50 distribute across 10.10.1.10..=10.10.1.13
    let d1 = apply_destination_nat(
        rules,
        Some(Ipv4Addr::new(198, 51, 100, 10)),
        Ipv4Addr::new(203, 0, 113, 50),
        Some(80),
        Some("ge-0/0/0"),
        Some("untrust"),
    )
    .expect("DNAT range rule 1");
    let d2 = apply_destination_nat(
        rules,
        Some(Ipv4Addr::new(198, 51, 100, 11)),
        Ipv4Addr::new(203, 0, 113, 50),
        Some(80),
        Some("ge-0/0/0"),
        Some("untrust"),
    )
    .expect("DNAT range rule 2");
    assert_ne!(
        d1.0, d2.0,
        "DNAT pool `to <end>` range must not collapse every flow onto the first IP"
    );
    for ip in [d1.0, d2.0] {
        assert!(
            (u32::from(Ipv4Addr::new(10, 10, 1, 10))..=u32::from(Ipv4Addr::new(10, 10, 1, 13)))
                .contains(&u32::from(ip)),
            "Expected IP inside 10.10.1.10..=10.10.1.13, got {ip}"
        );
    }

    // Prefix pool preserves host offset: 203.0.113.64 + 2 = 203.0.113.66 -> 10.20.2.2
    let p_res = apply_destination_nat(
        rules,
        Some(Ipv4Addr::new(198, 51, 100, 10)),
        Ipv4Addr::new(203, 0, 113, 66),
        Some(443),
        Some("ge-0/0/0"),
        Some("untrust"),
    )
    .expect("DNAT prefix pool match");
    assert_eq!(p_res.0, Ipv4Addr::new(10, 20, 2, 2));
}

#[test]
fn test_r2_p0_7_ipv6_firewall_icmp_type_codes_and_p0_15_inline_route_filter_actions() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let r = topo.add_device(DeviceKind::Router, [0.0, 0.0]);

    cfg_commit(
        &mut topo,
        &mut engine,
        r,
        &[
            // P0-7: IPv6 `from icmp-type` MUST resolve to ICMPv6 type numbers (128, 129, 1, 2, 3, 133..136)!
            "set firewall family inet6 filter V6-ICMP term allow-rs from next-header icmpv6",
            "set firewall family inet6 filter V6-ICMP term allow-rs from icmp-type router-solicitation",
            "set firewall family inet6 filter V6-ICMP term allow-rs then accept",
            "set firewall family inet6 filter V6-ICMP term allow-ra from next-header icmpv6",
            "set firewall family inet6 filter V6-ICMP term allow-ra from icmp-type router-advertisement",
            "set firewall family inet6 filter V6-ICMP term allow-ra then accept",
            "set firewall family inet6 filter V6-ICMP term allow-ns from next-header icmpv6",
            "set firewall family inet6 filter V6-ICMP term allow-ns from icmp-type neighbor-solicitation",
            "set firewall family inet6 filter V6-ICMP term allow-ns then accept",
            "set firewall family inet6 filter V6-ICMP term allow-na from next-header icmpv6",
            "set firewall family inet6 filter V6-ICMP term allow-na from icmp-type neighbor-advertisement",
            "set firewall family inet6 filter V6-ICMP term allow-na then accept",
            "set firewall family inet6 filter V6-ICMP term allow-unreach from next-header icmpv6",
            "set firewall family inet6 filter V6-ICMP term allow-unreach from icmp-type destination-unreachable",
            "set firewall family inet6 filter V6-ICMP term allow-unreach then accept",
            "set firewall family inet6 filter V6-ICMP term allow-ptb from next-header icmpv6",
            "set firewall family inet6 filter V6-ICMP term allow-ptb from icmp-type packet-too-big",
            "set firewall family inet6 filter V6-ICMP term allow-ptb then accept",
            "set firewall family inet6 filter V6-ICMP term allow-te from next-header icmpv6",
            "set firewall family inet6 filter V6-ICMP term allow-te from icmp-type time-exceeded",
            "set firewall family inet6 filter V6-ICMP term allow-te then accept",
            "set firewall family inet6 filter V6-ICMP term drop-echo-req from next-header icmpv6",
            "set firewall family inet6 filter V6-ICMP term drop-echo-req from icmp-type echo-request",
            "set firewall family inet6 filter V6-ICMP term drop-echo-req then discard",
            "set firewall family inet6 filter V6-ICMP term drop-echo-rep from next-header icmpv6",
            "set firewall family inet6 filter V6-ICMP term drop-echo-rep from icmp-type echo-reply",
            "set firewall family inet6 filter V6-ICMP term drop-echo-rep then discard",
            "set firewall family inet6 filter V6-ICMP term default-accept then accept",
            // P0-15: Inline `route-filter <prefix> <match> accept|reject` actions (longest match wins!)
            "set policy-options policy-statement INLINE-RF term t1 from route-filter 10.0.0.0/8 orlonger accept",
            "set policy-options policy-statement INLINE-RF term t1 from route-filter 10.10.0.0/16 exact reject",
            "set policy-options policy-statement INLINE-RF term t1 from route-filter 10.20.0.0/16 upto /24 reject",
            "set policy-options policy-statement INLINE-RF term t1 then reject",
        ],
    );

    let dev = &topo.devices[&r];
    let f6 = &dev.firewall_filters_v6["V6-ICMP"];
    assert_eq!(f6.terms[0].icmp_types, vec![133]); // router-solicitation
    assert_eq!(f6.terms[1].icmp_types, vec![134]); // router-advertisement
    assert_eq!(f6.terms[2].icmp_types, vec![135]); // neighbor-solicitation
    assert_eq!(f6.terms[3].icmp_types, vec![136]); // neighbor-advertisement
    assert_eq!(f6.terms[4].icmp_types, vec![1]);   // destination-unreachable
    assert_eq!(f6.terms[5].icmp_types, vec![2]);   // packet-too-big
    assert_eq!(f6.terms[6].icmp_types, vec![3]);   // time-exceeded
    assert_eq!(f6.terms[7].icmp_types, vec![128]); // echo-request
    assert_eq!(f6.terms[8].icmp_types, vec![129]); // echo-reply

    let mut counters = BTreeMap::new();
    let eval_v6_icmp = |counters: &mut BTreeMap<String, u64>, icmp_type: u8| {
        evaluate_junos_firewall_v6_detailed(
            f6,
            counters,
            Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 10),
            Ipv6Addr::new(0x2001, 0xdb8, 2, 0, 0, 0, 0, 20),
            FirewallMatchProto::Icmp,
            None,
            None,
            &FirewallEvalContext {
                policy_options: Some(&dev.policy_options),
                icmp_type: Some(icmp_type),
                ..Default::default()
            },
        )
    };
    // ICMPv6 echo-request (128) & echo-reply (129) MUST hit `drop-echo-*` -> Discard!
    let r128 = eval_v6_icmp(&mut counters, 128);
    assert_eq!(r128.action, FirewallActionKind::Discard);
    assert_eq!(r128.matched_term.as_deref(), Some("drop-echo-req"));
    let r129 = eval_v6_icmp(&mut counters, 129);
    assert_eq!(r129.action, FirewallActionKind::Discard);
    assert_eq!(r129.matched_term.as_deref(), Some("drop-echo-rep"));
    // ICMPv4 echo-request (8) MUST NOT falsely match ICMPv6 `echo-request`!
    let r8 = eval_v6_icmp(&mut counters, 8);
    assert_eq!(r8.action, FirewallActionKind::Accept);
    assert_eq!(r8.matched_term.as_deref(), Some("default-accept"));
    // ICMPv6 NS (135) & Packet Too Big (2) MUST hit `allow-ns` and `allow-ptb`!
    assert_eq!(
        eval_v6_icmp(&mut counters, 135).matched_term.as_deref(),
        Some("allow-ns")
    );
    assert_eq!(
        eval_v6_icmp(&mut counters, 2).matched_term.as_deref(),
        Some("allow-ptb")
    );

    // Inline route-filter actions:
    let opts = &dev.policy_options;
    // 10.1.0.0/24 matches `10.0.0.0/8 orlonger accept` (overrides term's `then reject`!)
    assert_eq!(
        evaluate_export_policy(opts, "INLINE-RF", "10.1.0.0/24".parse().unwrap(), None).decision,
        PolicyEvalDecision::Accept
    );
    // 10.10.0.0/16 matches more-specific `10.10.0.0/16 exact reject` -> Reject!
    assert_eq!(
        evaluate_export_policy(opts, "INLINE-RF", "10.10.0.0/16".parse().unwrap(), None).decision,
        PolicyEvalDecision::Reject
    );
    // 10.10.1.0/24 does NOT match `10.10.0.0/16 exact`, falls back to `10.0.0.0/8 orlonger accept` -> Accept!
    assert_eq!(
        evaluate_export_policy(opts, "INLINE-RF", "10.10.1.0/24".parse().unwrap(), None).decision,
        PolicyEvalDecision::Accept
    );
    // 10.20.5.0/24 matches `10.20.0.0/16 upto /24 reject` -> Reject!
    assert_eq!(
        evaluate_export_policy(opts, "INLINE-RF", "10.20.5.0/24".parse().unwrap(), None).decision,
        PolicyEvalDecision::Reject
    );
    // 10.20.5.0/25 exceeds `upto /24`, falls back to `10.0.0.0/8 orlonger accept` -> Accept!
    assert_eq!(
        evaluate_export_policy(opts, "INLINE-RF", "10.20.5.0/25".parse().unwrap(), None).decision,
        PolicyEvalDecision::Accept
    );
}
