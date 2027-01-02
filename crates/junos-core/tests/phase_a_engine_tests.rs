use std::net::{Ipv4Addr, Ipv6Addr};

use junos_core::engine::{
    format_forwarding_table_with_options, format_routing_table_with_options, PingOptionsV6,
    MAX_TRACE_LOG_ENTRIES,
};
use junos_core::host::{browser_fetch, BrowserFetchResult};
use junos_core::packet::{IcmpPacket, L2Payload, L3Payload, ServiceProto};
use junos_core::protocols::types::{
    DynamicRoute, DynamicRouteV6, MplsAction, MplsLfibEntry, RoutingProtocol,
};
use junos_core::labs::{build_lab, verify_lab};
use junos_core::wireless::{WirelessSecurity, WlanProfile};
use junos_core::{
    execute_cli_line, load_from_string, recompute_control_plane, save_to_string, CliSession,
    DeviceId, DeviceKind, HostState, HttpProbeResult, Ipv4Cidr, Ipv6Cidr, MacAddr, SimEngine,
    Topology,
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
// P0-1: SRX Default Deny with zones (no policies), unbound host-inbound deny,
//       and explicit packet-mode override
// ============================================================================

#[test]
fn test_p0_1_srx_default_deny_unbound_host_inbound_and_packet_mode() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let pc_t = topo.add_device(DeviceKind::Pc, [0.0, 0.0]);
    let srx = topo.add_device(DeviceKind::Srx, [100.0, 0.0]);
    let pc_u = topo.add_device(DeviceKind::Pc, [200.0, 0.0]);
    let pc_unb = topo.add_device(DeviceKind::Pc, [100.0, 120.0]);

    topo.connect(pc_t, "eth0", srx, "ge-0/0/0").unwrap();
    topo.connect(srx, "ge-0/0/1", pc_u, "eth0").unwrap();
    topo.connect(srx, "ge-0/0/2", pc_unb, "eth0").unwrap();

    setup_pc_v4(&mut topo, pc_t, "PC-T", "10.0.1.10/24", Some("10.0.1.1"));
    setup_pc_v6(&mut topo, pc_t, "PC-T", "2001:db8:1::10/64", Some("2001:db8:1::1"));
    setup_pc_v4(&mut topo, pc_u, "PC-U", "203.0.113.10/24", Some("203.0.113.1"));
    setup_pc_v6(&mut topo, pc_u, "PC-U", "2001:db8:2::10/64", Some("2001:db8:2::1"));
    setup_pc_v4(&mut topo, pc_unb, "PC-Unbound", "10.0.99.10/24", Some("10.0.99.1"));

    // Configure trust & untrust zones WITHOUT any security policies; leave ge-0/0/2 unbound
    cfg_commit(
        &mut topo,
        &mut engine,
        srx,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.1.1/24",
            "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:1::1/64",
            "set interfaces ge-0/0/1 unit 0 family inet address 203.0.113.1/24",
            "set interfaces ge-0/0/1 unit 0 family inet6 address 2001:db8:2::1/64",
            "set interfaces ge-0/0/2 unit 0 family inet address 10.0.99.1/24",
            "set security zones security-zone trust interfaces ge-0/0/0.0 host-inbound-traffic system-services ping",
            "set security zones security-zone untrust interfaces ge-0/0/1.0",
        ],
    );

    // 1. Transit IPv4 & IPv6 MUST be denied (Default Deny even with empty policies!)
    assert_eq!(
        engine.run_ping(&mut topo, pc_t, "203.0.113.10".parse().unwrap(), 1).received,
        0,
        "SRX with zones and empty policies must enforce IPv4 Default Deny"
    );
    assert_eq!(
        engine.run_ping_v6(&mut topo, pc_t, "2001:db8:2::10".parse().unwrap(), 1).received,
        0,
        "SRX with zones and empty policies must enforce IPv6 Default Deny"
    );

    // 2. Host-inbound ping on trust (allowed) succeeds, while unbound ge-0/0/2 on SRX is DENIED
    assert_eq!(
        engine.run_ping(&mut topo, pc_t, "10.0.1.1".parse().unwrap(), 1).received,
        1
    );
    assert_eq!(
        engine.run_ping(&mut topo, pc_unb, "10.0.99.1".parse().unwrap(), 1).received,
        0,
        "Unbound SRX interface must deny host-inbound ping when zones are configured"
    );

    // 3. Explicit `packet-mode` bypasses stateful policies cleanly
    cfg_commit(
        &mut topo,
        &mut engine,
        srx,
        &[
            "set security forwarding-options family inet mode packet-based",
            "set security forwarding-options family inet6 mode packet-based",
        ],
    );
    assert_eq!(
        engine.run_ping(&mut topo, pc_t, "203.0.113.10".parse().unwrap(), 1).received,
        1,
        "Explicit inet packet-based mode must permit IPv4 transit"
    );
    assert_eq!(
        engine.run_ping_v6(&mut topo, pc_t, "2001:db8:2::10".parse().unwrap(), 1).received,
        1,
        "Explicit inet6 packet-based mode must permit IPv6 transit"
    );
}

// ============================================================================
// P0-2: Multi-tunnel `st0.<unit>` strict dispatch + ESP header metadata
// ============================================================================

#[test]
fn test_p0_2_multi_tunnel_st0_unit_isolation_and_esp_metadata() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let pc_hq = topo.add_device(DeviceKind::Pc, [0.0, 0.0]);
    let srx_hq = topo.add_device(DeviceKind::Srx, [100.0, 0.0]);
    let srx_peer = topo.add_device(DeviceKind::Srx, [250.0, 0.0]);
    let pc_a = topo.add_device(DeviceKind::Pc, [380.0, -50.0]);
    let pc_b = topo.add_device(DeviceKind::Pc, [380.0, 50.0]);

    topo.connect(pc_hq, "eth0", srx_hq, "ge-0/0/0").unwrap();
    topo.connect(srx_hq, "ge-0/0/1", srx_peer, "ge-0/0/1").unwrap();
    topo.connect(srx_peer, "ge-0/0/0", pc_a, "eth0").unwrap();
    topo.connect(srx_peer, "ge-0/0/2", pc_b, "eth0").unwrap();

    setup_pc_v4(&mut topo, pc_hq, "PC-HQ", "10.0.0.10/24", Some("10.0.0.1"));
    setup_pc_v4(&mut topo, pc_a, "PC-SiteA", "10.1.0.10/24", Some("10.1.0.1"));
    setup_pc_v4(&mut topo, pc_b, "PC-SiteB", "10.2.0.10/24", Some("10.2.0.1"));

    // Two distinct tunnels (st0.0 and st0.1) between the SAME two SRX peers!
    // Put st0.0 in zone vpn-a and st0.1 in zone vpn-b so bleeding st0.1 into st0.0 would violate policy & trace!
    cfg_commit(
        &mut topo,
        &mut engine,
        srx_hq,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24",
            "set interfaces ge-0/0/1 unit 0 family inet address 198.51.100.1/30",
            "set interfaces st0 unit 0 family inet address 169.254.10.1/30",
            "set interfaces st0 unit 1 family inet address 169.254.20.1/30",
            "set routing-options static route 10.1.0.0/24 next-hop st0.0",
            "set routing-options static route 10.2.0.0/24 next-hop st0.1",
            "set security zones security-zone trust interfaces ge-0/0/0.0",
            "set security zones security-zone untrust interfaces ge-0/0/1.0 host-inbound-traffic system-services ike",
            "set security zones security-zone vpn-a interfaces st0.0",
            "set security zones security-zone vpn-b interfaces st0.1",
            "set security policies from-zone trust to-zone vpn-a policy p-a match source-address any destination-address any application any",
            "set security policies from-zone trust to-zone vpn-a policy p-a then permit",
            "set security policies from-zone trust to-zone vpn-b policy p-b match source-address any destination-address any application any",
            "set security policies from-zone trust to-zone vpn-b policy p-b then permit",
            "set security ike proposal p1 authentication-method pre-shared-keys",
            "set security ike policy pol-a proposals p1",
            "set security ike policy pol-a pre-shared-key ascii-text secretA",
            "set security ike policy pol-b proposals p1",
            "set security ike policy pol-b pre-shared-key ascii-text secretB",
            "set security ike gateway gw-a ike-policy pol-a",
            "set security ike gateway gw-a address 198.51.100.2",
            "set security ike gateway gw-a external-interface ge-0/0/1.0",
            "set security ike gateway gw-b ike-policy pol-b",
            "set security ike gateway gw-b address 198.51.100.2",
            "set security ike gateway gw-b external-interface ge-0/0/1.0",
            "set security ipsec proposal p2",
            "set security ipsec policy ipol proposals p2",
            "set security ipsec vpn vpn-a bind-interface st0.0",
            "set security ipsec vpn vpn-a ike gateway gw-a",
            "set security ipsec vpn vpn-a ike ipsec-policy ipol",
            "set security ipsec vpn vpn-b bind-interface st0.1",
            "set security ipsec vpn vpn-b ike gateway gw-b",
            "set security ipsec vpn vpn-b ike ipsec-policy ipol",
        ],
    );
    cfg_commit(
        &mut topo,
        &mut engine,
        srx_peer,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.1.0.1/24",
            "set interfaces ge-0/0/2 unit 0 family inet address 10.2.0.1/24",
            "set interfaces ge-0/0/1 unit 0 family inet address 198.51.100.2/30",
            "set interfaces st0 unit 0 family inet address 169.254.10.2/30",
            "set interfaces st0 unit 1 family inet address 169.254.20.2/30",
            "set routing-options static route 10.0.0.0/24 next-hop st0.1",
            "set security zones security-zone site-a interfaces ge-0/0/0.0",
            "set security zones security-zone site-b interfaces ge-0/0/2.0",
            "set security zones security-zone untrust interfaces ge-0/0/1.0 host-inbound-traffic system-services ike",
            "set security zones security-zone vpn-a interfaces st0.0",
            "set security zones security-zone vpn-b interfaces st0.1",
            // Strictly allow ONLY vpn-b -> site-b (so if st0.1 bled into st0.0/vpn-a it would be DENIED!)
            "set security policies from-zone vpn-b to-zone site-b policy allow-b match source-address any destination-address any application any",
            "set security policies from-zone vpn-b to-zone site-b policy allow-b then permit",
            "set security ike proposal p1 authentication-method pre-shared-keys",
            "set security ike policy pol-a proposals p1",
            "set security ike policy pol-a pre-shared-key ascii-text secretA",
            "set security ike policy pol-b proposals p1",
            "set security ike policy pol-b pre-shared-key ascii-text secretB",
            "set security ike gateway gw-a ike-policy pol-a",
            "set security ike gateway gw-a address 198.51.100.1",
            "set security ike gateway gw-a external-interface ge-0/0/1.0",
            "set security ike gateway gw-b ike-policy pol-b",
            "set security ike gateway gw-b address 198.51.100.1",
            "set security ike gateway gw-b external-interface ge-0/0/1.0",
            "set security ipsec proposal p2",
            "set security ipsec policy ipol proposals p2",
            "set security ipsec vpn vpn-a bind-interface st0.0",
            "set security ipsec vpn vpn-a ike gateway gw-a",
            "set security ipsec vpn vpn-a ike ipsec-policy ipol",
            "set security ipsec vpn vpn-b bind-interface st0.1",
            "set security ipsec vpn vpn-b ike gateway gw-b",
            "set security ipsec vpn vpn-b ike ipsec-policy ipol",
        ],
    );

    engine.clear_traces();
    let ping_b = engine.run_ping(&mut topo, pc_hq, "10.2.0.10".parse().unwrap(), 2);
    assert_eq!(
        ping_b.received, 2,
        "Traffic over st0.1 must land strictly on peer st0.1 (not bleed into st0.0)"
    );
    let landed_on_st0_1_with_esp = engine.trace_log.iter().any(|r| {
        r.device_id == srx_peer && r.ingress_if == "st0.1" && r.inbound_frame.esp.is_some()
    });
    let bled_into_st0_0 = engine
        .trace_log
        .iter()
        .any(|r| r.device_id == srx_peer && r.ingress_if == "st0.0");
    assert!(
        landed_on_st0_1_with_esp,
        "st0.1 ingress on peer must carry ESP header metadata"
    );
    assert!(!bled_into_st0_0, "st0.1 frames must NEVER bleed into st0.0");
}

// ============================================================================
// P0-3: Transit traceroute & upstream ICMP errors through SRX (with & without SNAT)
//       + run_traceroute stops immediately on DestUnreachable
// ============================================================================

#[test]
fn test_p0_3_srx_transit_traceroute_with_and_without_snat_and_stop_on_unreach() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let pc = topo.add_device(DeviceKind::Pc, [0.0, 0.0]);
    let srx = topo.add_device(DeviceKind::Srx, [100.0, 0.0]);
    let r_mid = topo.add_device(DeviceKind::Router, [200.0, 0.0]);
    let srv = topo.add_device(DeviceKind::Pc, [300.0, 0.0]);

    topo.connect(pc, "eth0", srx, "ge-0/0/0").unwrap();
    topo.connect(srx, "ge-0/0/1", r_mid, "ge-0/0/0").unwrap();
    topo.connect(r_mid, "ge-0/0/1", srv, "eth0").unwrap();

    setup_pc_v4(&mut topo, pc, "PC1", "10.1.0.10/24", Some("10.1.0.1"));
    setup_pc_v4(&mut topo, srv, "Srv", "198.51.100.10/24", Some("198.51.100.1"));

    cfg_commit(
        &mut topo,
        &mut engine,
        srx,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.1.0.1/24",
            "set interfaces ge-0/0/1 unit 0 family inet address 203.0.113.1/30",
            "set routing-options static route 198.51.100.0/24 next-hop 203.0.113.2",
            "set routing-options static route 192.0.2.0/24 reject",
            "set security zones security-zone trust interfaces ge-0/0/0.0",
            "set security zones security-zone untrust interfaces ge-0/0/1.0",
            "set security policies from-zone trust to-zone untrust policy allow-out match source-address any destination-address any application any",
            "set security policies from-zone trust to-zone untrust policy allow-out then permit",
        ],
    );
    cfg_commit(
        &mut topo,
        &mut engine,
        r_mid,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 203.0.113.2/30",
            "set interfaces ge-0/0/1 unit 0 family inet address 198.51.100.1/24",
            "set routing-options static route 10.1.0.0/24 next-hop 203.0.113.1",
        ],
    );

    // 1. Without SNAT: traceroute sees SRX (10.1.0.1), R-Mid (203.0.113.2), and Srv (198.51.100.10)
    let tr_plain = engine.run_traceroute(&mut topo, pc, "198.51.100.10".parse().unwrap(), 10);
    assert!(tr_plain.reached, "Traceroute through SRX without SNAT must reach destination: {:?}", tr_plain.hops);
    let responders_plain: Vec<Option<Ipv4Addr>> = tr_plain.hops.iter().map(|h| h.responder).collect();
    assert_eq!(
        responders_plain,
        vec![
            Some("10.1.0.1".parse().unwrap()),
            Some("203.0.113.2".parse().unwrap()),
            Some("198.51.100.10".parse().unwrap()),
        ],
        "Upstream R-Mid ICMP TimeExceeded must traverse SRX back to PC1"
    );

    // 2. Enable Source NAT interface PAT on SRX (and remove 10.1.0.0/24 return route on R-Mid so SNAT is genuinely required!)
    cfg_commit(
        &mut topo,
        &mut engine,
        r_mid,
        &["delete routing-options static route 10.1.0.0/24"],
    );
    cfg_commit(
        &mut topo,
        &mut engine,
        srx,
        &[
            "set security nat source rule-set rs-out from zone trust",
            "set security nat source rule-set rs-out to zone untrust",
            "set security nat source rule-set rs-out rule pat match source-address 10.1.0.0/24",
            "set security nat source rule-set rs-out rule pat then source-nat interface",
        ],
    );
    let _ = op(&mut topo, &mut engine, srx, "clear security flow session");

    let tr_snat = engine.run_traceroute(&mut topo, pc, "198.51.100.10".parse().unwrap(), 10);
    assert!(
        tr_snat.reached,
        "Traceroute through SRX WITH SNAT must reach destination: {:?}",
        tr_snat.hops
    );
    let responders_snat: Vec<Option<Ipv4Addr>> = tr_snat.hops.iter().map(|h| h.responder).collect();
    assert_eq!(
        responders_snat,
        vec![
            Some("10.1.0.1".parse().unwrap()),
            Some("203.0.113.2".parse().unwrap()),
            Some("198.51.100.10".parse().unwrap()),
        ],
        "Upstream ICMP TimeExceeded must reverse-SNAT and traverse SRX back to PC1"
    );

    // 3. Traceroute to static `reject` route stops immediately on DestUnreachable (does NOT loop to max_hops=15!)
    let tr_rej = engine.run_traceroute(&mut topo, pc, "192.0.2.55".parse().unwrap(), 15);
    assert!(!tr_rej.reached);
    assert!(
        tr_rej.hops.len() <= 2,
        "Traceroute must stop immediately upon DestUnreachable, got {} hops: {:?}",
        tr_rej.hops.len(),
        tr_rej.hops
    );
}

// ============================================================================
// P0-4 & #90 glue: Forward session Fast-Path + PAT `nat_src_port` + `policy_index`
// ============================================================================

#[test]
fn test_p0_4_srx_forward_fast_path_policy_index_and_pat_port() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let pc1 = topo.add_device(DeviceKind::Pc, [0.0, 0.0]);
    let pc2 = topo.add_device(DeviceKind::Pc, [0.0, 80.0]);
    let sw = topo.add_device(DeviceKind::L2Switch, [100.0, 40.0]);
    let srx = topo.add_device(DeviceKind::Srx, [200.0, 40.0]);
    let srv = topo.add_device(DeviceKind::Pc, [320.0, 40.0]);

    topo.connect(pc1, "eth0", sw, "ge-0/0/0").unwrap();
    topo.connect(pc2, "eth0", sw, "ge-0/0/1").unwrap();
    topo.connect(sw, "ge-0/0/2", srx, "ge-0/0/0").unwrap();
    topo.connect(srx, "ge-0/0/1", srv, "eth0").unwrap();

    setup_pc_v4(&mut topo, pc1, "PC1", "10.0.1.10/24", Some("10.0.1.1"));
    setup_pc_v4(&mut topo, pc2, "PC2", "10.0.1.20/24", Some("10.0.1.1"));
    setup_pc_v4(&mut topo, srv, "Srv", "203.0.113.10/24", Some("203.0.113.1"));
    topo.devices.get_mut(&srv).unwrap().host.as_mut().unwrap().services.http_enabled = true;

    cfg_commit(
        &mut topo,
        &mut engine,
        srx,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.1.1/24",
            "set interfaces ge-0/0/1 unit 0 family inet address 203.0.113.1/24",
            "set security zones security-zone trust interfaces ge-0/0/0.0",
            "set security zones security-zone untrust interfaces ge-0/0/1.0",
            "set security policies from-zone trust to-zone untrust policy allow-all match source-address any destination-address any application any",
            "set security policies from-zone trust to-zone untrust policy allow-all then permit",
            "set security policies from-zone trust to-zone untrust policy allow-all then log session-init",
            "set security policies from-zone trust to-zone untrust policy allow-all then count",
            "set security nat source rule-set rs1 from zone trust",
            "set security nat source rule-set rs1 to zone untrust",
            "set security nat source rule-set rs1 rule r-pat match source-address 10.0.1.0/24",
            "set security nat source rule-set rs1 rule r-pat then source-nat interface",
        ],
    );

    // Send 4 pings from PC1 -> same flow should hit Fast-Path on packets 2..4!
    let p = engine.run_ping(&mut topo, pc1, "203.0.113.10".parse().unwrap(), 4);
    assert_eq!(p.received, 4);
    let srx_dev = &topo.devices[&srx];
    assert_eq!(
        srx_dev.security.policies[0].hit_count, 1,
        "Forward Fast-Path must evaluate policy & increment hit_count ONLY on first packet"
    );
    let create_logs = srx_dev
        .security
        .security_logs
        .iter()
        .filter(|l| l.contains("RT_FLOW_SESSION_CREATE"))
        .count();
    assert_eq!(
        create_logs, 1,
        "Forward Fast-Path must emit RT_FLOW_SESSION_CREATE only once per flow"
    );
    assert!(
        srx_dev.security.flow_sessions[0].policy_index > 0,
        "record_flow_session_full must populate policy_index"
    );
    assert!(
        srx_dev.security.flow_sessions[0].packets >= 8,
        "Fast-path forward + return packets must be counted on session: {}",
        srx_dev.security.flow_sessions[0].packets
    );

    // PC1 and PC2 both probe HTTP from identical source port 54321 -> PC2 gets distinct `nat_src_port`
    assert!(matches!(
        engine.probe_http(&mut topo, pc1, "203.0.113.10".parse().unwrap(), 80, "/"),
        HttpProbeResult::Reachable { status_code: 200, .. }
    ));
    assert!(matches!(
        engine.probe_http(&mut topo, pc2, "203.0.113.10".parse().unwrap(), 80, "/"),
        HttpProbeResult::Reachable { status_code: 200, .. }
    ));
    let tcp_sessions: Vec<_> = topo.devices[&srx]
        .security
        .flow_sessions
        .iter()
        .filter(|s| s.protocol == 6)
        .collect();
    assert_eq!(tcp_sessions.len(), 2);
    assert_ne!(
        tcp_sessions[0].nat_src_port, tcp_sessions[1].nat_src_port,
        "Colliding PAT clients must have distinct recorded SecurityFlowSession.nat_src_port values"
    );
}

// ============================================================================
// P0-5 & #90 glue: No silent auto Proxy-ARP + NAT `off` hit counts + `port no-translation`
// ============================================================================

#[test]
fn test_p0_5_no_auto_proxy_arp_and_nat_off_hit_count_and_port_no_translation() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let ext = topo.add_device(DeviceKind::Pc, [0.0, 0.0]);
    let srx = topo.add_device(DeviceKind::Srx, [100.0, 0.0]);
    let srv = topo.add_device(DeviceKind::Pc, [200.0, 0.0]);

    topo.connect(ext, "eth0", srx, "ge-0/0/0").unwrap();
    topo.connect(srx, "ge-0/0/1", srv, "eth0").unwrap();

    setup_pc_v4(&mut topo, ext, "Ext", "203.0.113.10/24", Some("203.0.113.1"));
    setup_pc_v4(&mut topo, srv, "Srv", "10.0.1.10/24", Some("10.0.1.1"));

    // Static NAT VIP 203.0.113.99 WITHOUT proxy-arp -> MUST FAIL ARP!
    cfg_commit(
        &mut topo,
        &mut engine,
        srx,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 203.0.113.1/24",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.0.1.1/24",
            "set security zones security-zone untrust interfaces ge-0/0/0.0",
            "set security zones security-zone trust interfaces ge-0/0/1.0",
            "set security policies from-zone untrust to-zone trust policy p1 match source-address any destination-address any application any",
            "set security policies from-zone untrust to-zone trust policy p1 then permit",
            "set security policies from-zone trust to-zone untrust policy p2 match source-address any destination-address any application any",
            "set security policies from-zone trust to-zone untrust policy p2 then permit",
            "set security nat static rule-set srs from zone untrust",
            "set security nat static rule-set srs rule sr1 match destination-address 203.0.113.99/32",
            "set security nat static rule-set srs rule sr1 then static-nat prefix 10.0.1.10/32",
            "set security nat source rule-set sn-off from zone trust",
            "set security nat source rule-set sn-off to zone untrust",
            "set security nat source rule-set sn-off rule r-off match source-address 10.0.1.10/32",
            "set security nat source rule-set sn-off rule r-off then source-nat off",
        ],
    );

    assert_eq!(
        engine.run_ping(&mut topo, ext, "203.0.113.99".parse().unwrap(), 1).received,
        0,
        "Without explicit security nat proxy-arp, SRX must NOT silently answer Proxy-ARP"
    );

    // Add explicit proxy-arp -> now succeeds!
    cfg_commit(
        &mut topo,
        &mut engine,
        srx,
        &["set security nat proxy-arp interface ge-0/0/0.0 address 203.0.113.99/32"],
    );
    assert_eq!(
        engine.run_ping(&mut topo, ext, "203.0.113.99".parse().unwrap(), 1).received,
        1,
        "With explicit security nat proxy-arp, Static NAT VIP must succeed"
    );

    // Remove static NAT so `source-nat off` rule matches and increments hit_count
    cfg_commit(
        &mut topo,
        &mut engine,
        srx,
        &["delete security nat static rule-set srs"],
    );
    let _ = op(&mut topo, &mut engine, srx, "clear security flow session");
    let _ = engine.run_ping(&mut topo, srv, "203.0.113.10".parse().unwrap(), 1);
    let off_hits = topo.devices[&srx]
        .nat_rules
        .iter()
        .find(|r| r.name == "r-off")
        .map(|r| r.hit_count)
        .unwrap_or(0);
    assert!(
        off_hits >= 1,
        "NatLookupResult::Off must increment hit_count on source-nat off rule, got {off_hits}"
    );

    // Real end-to-end verification of `port no-translation`:
    // Two internal clients behind a single-IP `port no-translation` pool both send HTTP from port 54321.
    // Client 1 succeeds preserving port 54321 (NOT remapped); colliding Client 2 MUST be dropped (NOT overwrite Client 1!).
    let mut nt_topo = Topology::new();
    let mut nt_eng = SimEngine::new();
    let c1 = nt_topo.add_device(DeviceKind::Pc, [0.0, 0.0]);
    let c2 = nt_topo.add_device(DeviceKind::Pc, [0.0, 80.0]);
    let sw = nt_topo.add_device(DeviceKind::L2Switch, [100.0, 40.0]);
    let fw = nt_topo.add_device(DeviceKind::Srx, [200.0, 40.0]);
    let web = nt_topo.add_device(DeviceKind::Pc, [300.0, 40.0]);

    nt_topo.connect(c1, "eth0", sw, "ge-0/0/0").unwrap();
    nt_topo.connect(c2, "eth0", sw, "ge-0/0/1").unwrap();
    nt_topo.connect(sw, "ge-0/0/2", fw, "ge-0/0/0").unwrap();
    nt_topo.connect(fw, "ge-0/0/1", web, "eth0").unwrap();

    setup_pc_v4(&mut nt_topo, c1, "C1", "10.0.1.10/24", Some("10.0.1.1"));
    setup_pc_v4(&mut nt_topo, c2, "C2", "10.0.1.20/24", Some("10.0.1.1"));
    setup_pc_v4(&mut nt_topo, web, "Web", "203.0.113.10/24", Some("203.0.113.1"));
    nt_topo.devices.get_mut(&web).unwrap().host.as_mut().unwrap().services.http_enabled = true;

    cfg_commit(
        &mut nt_topo,
        &mut nt_eng,
        fw,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.1.1/24",
            "set interfaces ge-0/0/1 unit 0 family inet address 203.0.113.1/24",
            "set security zones security-zone trust interfaces ge-0/0/0.0",
            "set security zones security-zone untrust interfaces ge-0/0/1.0",
            "set security policies from-zone trust to-zone untrust policy allow-all match source-address any destination-address any application any",
            "set security policies from-zone trust to-zone untrust policy allow-all then permit",
            "set security nat source pool P-NOPORT address 203.0.113.50/32",
            "set security nat source pool P-NOPORT port no-translation",
            "set security nat proxy-arp interface ge-0/0/1.0 address 203.0.113.50/32",
            "set security nat source rule-set rs-noport from zone trust",
            "set security nat source rule-set rs-noport to zone untrust",
            "set security nat source rule-set rs-noport rule r1 match source-address 10.0.1.0/24",
            "set security nat source rule-set rs-noport rule r1 then source-nat pool P-NOPORT",
        ],
    );

    assert!(
        matches!(
            nt_eng.probe_http(&mut nt_topo, c1, "203.0.113.10".parse().unwrap(), 80, "/"),
            HttpProbeResult::Reachable { status_code: 200, .. }
        ),
        "First client behind port no-translation pool must succeed preserving source port 54321"
    );
    let active_nat_key = (
        "203.0.113.50".parse::<Ipv4Addr>().unwrap(),
        "203.0.113.10".parse::<Ipv4Addr>().unwrap(),
        6u8,
        54321u16,
        80u16,
    );
    assert_eq!(
        nt_topo.devices[&fw].nat_sessions.get(&active_nat_key).copied(),
        Some("10.0.1.10".parse().unwrap()),
        "Client 1 mapping must be recorded on 203.0.113.50:54321"
    );
    assert!(
        matches!(
            nt_eng.probe_http(&mut nt_topo, c2, "203.0.113.10".parse().unwrap(), 80, "/"),
            HttpProbeResult::Unreachable { .. }
        ),
        "Colliding second client on same 1-IP port no-translation pool must be dropped (not remap or clobber)"
    );
    assert_eq!(
        nt_topo.devices[&fw].nat_sessions.get(&active_nat_key).copied(),
        Some("10.0.1.10".parse().unwrap()),
        "Colliding port no-translation flow must NOT overwrite Client 1's active NAT session"
    );
}

// ============================================================================
// P0-9 & P0-10: inet.0 vs inet.3 strict separation, forwarding-table active-only,
//               MPLS TTL propagation / no-propagate-ttl, PopVrf local IP, SVI MPLS
// ============================================================================

#[test]
fn test_p0_9_and_p0_10_inet0_inet3_separation_ttl_propagation_popvrf_local_and_svi_mpls() {
    let mut topo = build_lab("jncis-mpls-l3vpn").expect("build mpls l3vpn lab");
    let mut engine = SimEngine::new();

    let pe1 = topo.devices.values().find(|d| d.name == "PE1").unwrap().id;
    let p1 = topo.devices.values().find(|d| d.name == "P1").unwrap().id;
    let pe2 = topo.devices.values().find(|d| d.name == "PE2").unwrap().id;
    let ce1 = topo.devices.values().find(|d| d.name == "CE1").unwrap().id;

    // 1. P0-9: LDP MUST NEVER appear in `inet.0`, and L3VPN VRF routes MUST NEVER appear in `inet.3`
    let inet0 = format_routing_table_with_options(&topo.devices[&pe1], Some("inet.0"), None, None);
    let inet3 = format_routing_table_with_options(&topo.devices[&pe1], Some("inet.3"), None, None);
    let vrf_tbl =
        format_routing_table_with_options(&topo.devices[&pe1], Some("cust-a.inet.0"), None, None);
    assert!(!inet0.contains("[LDP/"), "LDP leaked into inet.0:\n{inet0}");
    assert!(inet3.contains("[LDP/9]"), "inet.3 missing LDP tunnel:\n{inet3}");
    assert!(
        !inet3.contains("172.16.2.0/30"),
        "L3VPN customer prefix leaked into inet.3:\n{inet3}"
    );
    assert!(
        vrf_tbl.contains("[BGP/170]") && vrf_tbl.contains("172.16.2.0/30"),
        "cust-a.inet.0 should show [BGP/170] L3VPN route:\n{vrf_tbl}"
    );

    // 2. P0-9: `format_forwarding_table_with_options` shows ONLY active routes (hides inactive floating static)
    cfg_commit(
        &mut topo,
        &mut engine,
        ce1,
        &[
            "set routing-options static route 172.16.2.0/30 next-hop 172.16.1.1 preference 5",
            "set routing-options static route 10.99.0.0/24 next-hop 172.16.1.1 preference 5",
            "set routing-options static route 10.99.0.0/24 discard preference 200",
        ],
    );
    // Add a second backup route with higher preference to verify active-only filtering
    topo.devices.get_mut(&ce1).unwrap().static_routes.push(
        junos_core::StaticRoute {
            prefix: "10.88.0.0/24".parse().unwrap(),
            next_hop: junos_core::RouteNextHop::Ip("172.16.1.1".parse().unwrap()),
            preference: 5,
            resolve: false,
        },
    );
    topo.devices.get_mut(&ce1).unwrap().static_routes.push(
        junos_core::StaticRoute {
            prefix: "10.88.0.0/24".parse().unwrap(),
            next_hop: junos_core::RouteNextHop::Discard,
            preference: 200,
            resolve: false,
        },
    );
    let rib = format_routing_table_with_options(&topo.devices[&ce1], Some("inet.0"), Some("10.88.0.0/24"), None);
    let fib = format_forwarding_table_with_options(&topo.devices[&ce1], Some("inet.0"), Some("10.88.0.0/24"), None);
    assert!(rib.contains("[Static/200]"), "RIB must include backup route:\n{rib}");
    assert!(!fib.contains("[Static/200]"), "Forwarding table must show ONLY active route:\n{fib}");

    // 3. P0-10: PopVrf checks `is_local_ip` BEFORE forwarding -> remote CE1 can ping PE2's VRF interface IP (172.16.2.1)!
    let ping_pe2_vrf = engine.run_ping(&mut topo, ce1, "172.16.2.1".parse().unwrap(), 2);
    assert_eq!(
        ping_pe2_vrf.received, 2,
        "Remote CE1 must be able to ping PE2 VRF interface IP 172.16.2.1 via PopVrf local check"
    );

    // 4. P0-10: MPLS TTL propagation (default copies IP TTL into MPLS label; `no-propagate-ttl` pushes TTL=255)
    engine.clear_traces();
    let _ = engine.run_ping_with_ttl(&mut topo, ce1, "172.16.2.2".parse().unwrap(), 1, 20);
    let propagated_ttl = engine
        .trace_log
        .iter()
        .find(|r| r.device_id == p1 && !r.inbound_frame.mpls_labels.is_empty())
        .map(|r| r.inbound_frame.mpls_labels[0].ttl);
    assert_eq!(
        propagated_ttl,
        Some(19),
        "Default MPLS Push must propagate decremented IP TTL (20 -> 19) to MPLS label"
    );

    cfg_commit(&mut topo, &mut engine, pe1, &["set protocols mpls no-propagate-ttl"]);
    engine.clear_traces();
    let _ = engine.run_ping_with_ttl(&mut topo, ce1, "172.16.2.2".parse().unwrap(), 1, 20);
    let no_prop_ttl = engine
        .trace_log
        .iter()
        .find(|r| r.device_id == p1 && !r.inbound_frame.mpls_labels.is_empty())
        .map(|r| r.inbound_frame.mpls_labels[0].ttl);
    assert_eq!(
        no_prop_ttl,
        Some(255),
        "`protocols mpls no-propagate-ttl` must push MPLS label with TTL=255"
    );

    // 5. P0-10: MPLS frames traverse SVI (`irb.10`) ports cleanly
    let mut svi_topo = Topology::new();
    let mut svi_eng = SimEngine::new();
    let sw_pe = svi_topo.add_device(DeviceKind::L3Switch, [0.0, 0.0]);
    let sw_p = svi_topo.add_device(DeviceKind::L3Switch, [150.0, 0.0]);
    let dst_pc = svi_topo.add_device(DeviceKind::Pc, [300.0, 0.0]);
    svi_topo.connect(sw_pe, "ge-0/0/0", sw_p, "ge-0/0/0").unwrap();
    svi_topo.connect(sw_p, "ge-0/0/1", dst_pc, "eth0").unwrap();
    setup_pc_v4(&mut svi_topo, dst_pc, "DstPC", "10.77.0.10/24", Some("10.77.0.1"));
    cfg_commit(
        &mut svi_topo,
        &mut svi_eng,
        sw_pe,
        &[
            "set vlans core vlan-id 10",
            "set vlans core l3-interface irb.10",
            "set interfaces irb unit 10 family inet address 10.10.0.1/30",
            "set interfaces ge-0/0/0 unit 0 family ethernet-switching interface-mode trunk",
            "set interfaces ge-0/0/0 unit 0 family ethernet-switching vlan members core",
        ],
    );
    cfg_commit(
        &mut svi_topo,
        &mut svi_eng,
        sw_p,
        &[
            "set vlans core vlan-id 10",
            "set vlans core l3-interface irb.10",
            "set interfaces irb unit 10 family inet address 10.10.0.2/30",
            "set interfaces ge-0/0/0 unit 0 family ethernet-switching interface-mode trunk",
            "set interfaces ge-0/0/0 unit 0 family ethernet-switching vlan members core",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.77.0.1/24",
        ],
    );
    // Inject MPLS push route on sw_pe via irb.10 and Pop on sw_p
    svi_topo.devices.get_mut(&sw_pe).unwrap().dynamic_routes.push(DynamicRoute {
        protocol: RoutingProtocol::Bgp,
        prefix: "10.77.0.0/24".parse().unwrap(),
        next_hop_ip: "10.10.0.2".parse().unwrap(),
        egress_if: "irb.10".into(),
        preference: 170,
        metric: 1,
        vrf: None,
        mpls_push_labels: vec![300100],
        as_path: Vec::new(),
        local_pref: 100,
        med: 0,
        ecmp_next_hops: Vec::new(),
    });
    svi_topo.devices.get_mut(&sw_p).unwrap().mpls_lfib.insert(
        300100,
        MplsLfibEntry {
            in_label: 300100,
            prefix: "10.77.0.0/24".parse().unwrap(),
            action: MplsAction::Pop {
                next_hop_ip: "10.77.0.10".parse().unwrap(),
                egress_if: "ge-0/0/1".into(),
            },
        },
    );
    let svi_mpls_ping = svi_eng.run_ping(&mut svi_topo, sw_pe, "10.77.0.10".parse().unwrap(), 2);
    assert_eq!(
        svi_mpls_ping.received, 2,
        "MPLS frames over tagged/SVI irb.10 ports must be accepted and switched cleanly"
    );
    let _ = pe2;
}

// ============================================================================
// P0-12: VRF isolation (no global fallback, <vrf>.inet6.0, global inet6.0 clean)
// ============================================================================

#[test]
fn test_p0_12_vrf_isolation_v4_no_global_fallback_and_vrf_inet6() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let ce_a = topo.add_device(DeviceKind::Pc, [0.0, 0.0]);
    let pe = topo.add_device(DeviceKind::Router, [150.0, 0.0]);
    let ce_b = topo.add_device(DeviceKind::Pc, [300.0, 0.0]);
    let global_srv = topo.add_device(DeviceKind::Pc, [150.0, 140.0]);

    topo.connect(ce_a, "eth0", pe, "ge-0/0/0").unwrap();
    topo.connect(pe, "ge-0/0/1", ce_b, "eth0").unwrap();
    topo.connect(pe, "ge-0/0/2", global_srv, "eth0").unwrap();

    setup_pc_v4(&mut topo, ce_a, "CE-A", "10.1.0.10/24", Some("10.1.0.1"));
    setup_pc_v6(&mut topo, ce_a, "CE-A", "2001:db8:a1::10/64", Some("2001:db8:a1::1"));
    setup_pc_v4(&mut topo, ce_b, "CE-B", "10.2.0.10/24", Some("10.2.0.1"));
    setup_pc_v6(&mut topo, ce_b, "CE-B", "2001:db8:a2::10/64", Some("2001:db8:a2::1"));
    setup_pc_v4(&mut topo, global_srv, "GlobalSrv", "192.168.50.10/24", Some("192.168.50.1"));
    setup_pc_v6(&mut topo, global_srv, "GlobalSrv", "2001:db8:ff::10/64", Some("2001:db8:ff::1"));

    cfg_commit(
        &mut topo,
        &mut engine,
        pe,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.1.0.1/24",
            "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:a1::1/64",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.2.0.1/24",
            "set interfaces ge-0/0/1 unit 0 family inet6 address 2001:db8:a2::1/64",
            "set interfaces ge-0/0/2 unit 0 family inet address 192.168.50.1/24",
            "set interfaces ge-0/0/2 unit 0 family inet6 address 2001:db8:ff::1/64",
            "set routing-instances VR-A instance-type virtual-router",
            "set routing-instances VR-A interface ge-0/0/0.0",
            "set routing-instances VR-A interface ge-0/0/1.0",
            // Deliberately point a VR-A static route at a GLOBAL inet.0 next-hop (must NOT resolve!)
            "set routing-instances VR-A routing-options static route 192.168.99.0/24 next-hop 192.168.50.10",
            // Valid VR-A IPv6 static route in VR-A.inet6.0
            "set routing-instances VR-A routing-options rib VR-A.inet6.0 static route 2001:db8:beef::/64 next-hop 2001:db8:a2::10",
        ],
    );

    // 1. VRF static route next-hop NEVER falls back to global inet.0
    assert_eq!(
        engine.run_ping(&mut topo, ce_a, "192.168.99.5".parse().unwrap(), 1).received,
        0,
        "VR-A static route next-hop in global inet.0 must NEVER fall back to global table"
    );

    // 2. Global `inet6.0` excludes VR-A IPv6 interfaces, while `VR-A.inet6.0` contains them & VR-A IPv6 forwarding works!
    let global_v6 = format_routing_table_with_options(&topo.devices[&pe], Some("inet6.0"), None, None);
    let vrf_v6 =
        format_routing_table_with_options(&topo.devices[&pe], Some("VR-A.inet6.0"), None, None);
    assert!(
        global_v6.contains("2001:db8:ff::/64") && !global_v6.contains("2001:db8:a1::/64"),
        "Global inet6.0 must exclude VR-A interfaces:\n{global_v6}"
    );
    assert!(
        vrf_v6.contains("2001:db8:a1::/64")
            && vrf_v6.contains("2001:db8:a2::/64")
            && vrf_v6.contains("2001:db8:beef::/64"),
        "VR-A.inet6.0 must include VRF IPv6 direct + static routes:\n{vrf_v6}"
    );
    assert_eq!(
        engine.run_ping_v6(&mut topo, ce_a, "2001:db8:a2::10".parse().unwrap(), 2).received,
        2,
        "Intra-VRF IPv6 forwarding inside VR-A must succeed"
    );
    assert_eq!(
        engine.run_ping_v6(&mut topo, ce_a, "2001:db8:ff::10".parse().unwrap(), 1).received,
        0,
        "VR-A IPv6 must remain isolated from global inet6.0"
    );
}

// ============================================================================
// P0-13: Real IPv6 NDP NS/NA populating `ndp_table`, enforcing L2 security,
//        and `Device.dynamic_routes_v6` lookup/display
// ============================================================================

#[test]
fn test_p0_13_real_ipv6_ndp_ns_na_l2_security_and_dynamic_routes_v6() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let pc = topo.add_device(DeviceKind::Pc, [0.0, 0.0]);
    let sw = topo.add_device(DeviceKind::L2Switch, [100.0, 0.0]);
    let r1 = topo.add_device(DeviceKind::Router, [200.0, 0.0]);
    let srv = topo.add_device(DeviceKind::Pc, [300.0, 0.0]);

    topo.connect(pc, "eth0", sw, "ge-0/0/0").unwrap();
    topo.connect(sw, "ge-0/0/1", r1, "ge-0/0/0").unwrap();
    topo.connect(r1, "ge-0/0/1", srv, "eth0").unwrap();

    setup_pc_v6(&mut topo, pc, "PC1", "2001:db8:1::10/64", Some("2001:db8:1::1"));
    setup_pc_v6(&mut topo, srv, "Srv", "2001:db8:2::10/64", Some("2001:db8:2::1"));
    topo.devices.get_mut(&pc).unwrap().host.as_mut().unwrap().dot1x_enabled = true;
    topo.devices.get_mut(&pc).unwrap().host.as_mut().unwrap().dot1x_user = "bob".into();

    cfg_commit(
        &mut topo,
        &mut engine,
        sw,
        &["set protocols dot1x authenticator interface ge-0/0/0"],
    );
    cfg_commit(
        &mut topo,
        &mut engine,
        r1,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:1::1/64",
            "set interfaces ge-0/0/1 unit 0 family inet6 address 2001:db8:2::1/64",
        ],
    );

    // 1. Before 802.1X auth: IPv6 NDP NS is blocked by SW 802.1X (no god-mode BFS bypass!)
    assert_eq!(
        engine.run_ping_v6(&mut topo, pc, "2001:db8:2::10".parse().unwrap(), 1).received,
        0,
        "Unauthorized 802.1X port must block IPv6 NDP NS and traffic"
    );
    assert!(topo.devices[&r1].ndp_table.is_empty());

    // 2. Authenticate 802.1X -> real NDP NS/NA exchange populates `ndp_table` and ping succeeds!
    engine.authenticate_dot1x(&mut topo, pc).unwrap();
    engine.clear_traces();
    assert_eq!(
        engine.run_ping_v6(&mut topo, pc, "2001:db8:2::10".parse().unwrap(), 2).received,
        2
    );
    let saw_ns = engine.trace_log.iter().any(|r| {
        matches!(
            &r.inbound_frame.payload,
            L2Payload::Ipv6(p) if matches!(p.payload, L3Payload::Ndp { is_ns: true, .. })
        )
    });
    let saw_na = engine.trace_log.iter().any(|r| {
        matches!(
            &r.inbound_frame.payload,
            L2Payload::Ipv6(p) if matches!(p.payload, L3Payload::Ndp { is_na: true, .. })
        )
    });
    assert!(saw_ns && saw_na, "IPv6 forwarding must perform real NDP NS/NA exchange");
    assert!(
        topo.devices[&r1]
            .ndp_table
            .contains_key(&"2001:db8:1::10".parse::<Ipv6Addr>().unwrap()),
        "R1 ndp_table must contain PC1 after NDP NS/NA"
    );
    let nbr_out = op(&mut topo, &mut engine, r1, "show ipv6 neighbors");
    assert!(nbr_out.contains("2001:db8:1::10"), "show ipv6 neighbors:\n{nbr_out}");

    // 3. `dynamic_routes_v6` lookup and `inet6.0` rendering
    topo.devices.get_mut(&r1).unwrap().dynamic_routes_v6.push(DynamicRouteV6 {
        protocol: RoutingProtocol::Ospf,
        prefix: "2001:db8:99::/64".parse::<Ipv6Cidr>().unwrap(),
        next_hop_ip: "2001:db8:2::10".parse().unwrap(),
        egress_if: "ge-0/0/1".into(),
        preference: 10,
        metric: 5,
        vrf: None,
        mpls_push_labels: Vec::new(),
        as_path: Vec::new(),
        local_pref: 100,
        med: 0,
        ecmp_next_hops: Vec::new(),
    });
    let v6_rt = format_routing_table_with_options(&topo.devices[&r1], Some("inet6.0"), None, None);
    assert!(
        v6_rt.contains("2001:db8:99::/64") && v6_rt.contains("[OSPF/10]"),
        "inet6.0 must display dynamic_routes_v6:\n{v6_rt}"
    );
}

// ============================================================================
// Phase B P1s + #90/#91 glue: lo0 output filter, MTU, Port Security, FBF,
// Policer, Screen decay & ECMP spoofing, TTL-after-policy, .jlab persistence,
// trace cap, PC DHCP server exclusion, and Junos service enabled check
// ============================================================================

#[test]
fn test_phase_b_lo0_mtu_port_sec_fbf_policer_screen_jlab_and_host_glue() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let pc = topo.add_device(DeviceKind::Pc, [0.0, 0.0]);
    let srx = topo.add_device(DeviceKind::Srx, [100.0, 0.0]);
    let r_alt = topo.add_device(DeviceKind::Router, [200.0, 80.0]);
    let srv = topo.add_device(DeviceKind::Pc, [200.0, -40.0]);

    topo.connect(pc, "eth0", srx, "ge-0/0/0").unwrap();
    topo.connect(srx, "ge-0/0/1", srv, "eth0").unwrap();
    topo.connect(srx, "ge-0/0/2", r_alt, "ge-0/0/0").unwrap();

    setup_pc_v4(&mut topo, pc, "PC1", "10.0.1.10/24", Some("10.0.1.1"));
    setup_pc_v4(&mut topo, srv, "Srv", "203.0.113.10/24", Some("203.0.113.1"));

    cfg_commit(
        &mut topo,
        &mut engine,
        r_alt,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.99.0.2/30",
            "set interfaces lo0 unit 0 family inet address 198.51.100.55/32",
            "set routing-options static route 10.0.1.0/24 next-hop 10.99.0.1",
        ],
    );
    cfg_commit(
        &mut topo,
        &mut engine,
        srx,
        &[
            "set system services ssh",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.1.1/24",
            "set interfaces ge-0/0/1 unit 0 family inet address 203.0.113.1/24",
            "set interfaces ge-0/0/2 unit 0 family inet address 10.99.0.1/30",
            "set security zones security-zone trust interfaces ge-0/0/0.0 host-inbound-traffic system-services all",
            "set security zones security-zone untrust interfaces ge-0/0/1.0 host-inbound-traffic system-services all",
            "set security zones security-zone alt interfaces ge-0/0/2.0 host-inbound-traffic system-services all",
            "set security screen ids-option sc1 icmp flood threshold 2",
            "set security zones security-zone trust screen sc1",
            "set security policies from-zone trust to-zone untrust policy p-allow match source-address any destination-address any application junos-http",
            "set security policies from-zone trust to-zone untrust policy p-allow then permit",
            "set security policies from-zone trust to-zone alt policy p-alt match source-address any destination-address any application any",
            "set security policies from-zone trust to-zone alt policy p-alt then permit",
            // FBF via virtual-router routing-instance redirecting 198.51.100.55/32 out ge-0/0/2
            "set routing-instances fbf-alt instance-type virtual-router",
            "set routing-instances fbf-alt interface ge-0/0/2.0",
            "set routing-instances fbf-alt routing-options static route 198.51.100.55/32 next-hop 10.99.0.2",
            "set firewall family inet filter fbf-in term t-alt from destination-address 198.51.100.55/32",
            "set firewall family inet filter fbf-in term t-alt then routing-instance fbf-alt",
            "set firewall family inet filter fbf-in term t-alt then accept",
            "set firewall family inet filter fbf-in term t-all then accept",
            "set interfaces ge-0/0/0 unit 0 family inet filter input fbf-in",
            "set firewall family inet filter fbf-ret term t-back from destination-address 10.0.1.0/24",
            "set firewall family inet filter fbf-ret term t-back then routing-instance master",
            "set firewall family inet filter fbf-ret term t-back then accept",
            "set firewall family inet filter fbf-ret term t-all then accept",
            "set interfaces ge-0/0/2 unit 0 family inet filter input fbf-ret",
        ],
    );

    // 1. #91 glue: `evaluate_service_port` respects `junos_service_enabled` (ssh enabled, telnet disabled!)
    let ssh_probe = engine.probe_service(
        &mut topo,
        pc,
        "10.0.1.1".parse().unwrap(),
        ServiceProto::Ssh,
        22,
        "SSH check",
    );
    assert!(ssh_probe.is_ok(), "Enabled SSH service should respond OK: {ssh_probe:?}");
    let telnet_probe = engine.probe_service(
        &mut topo,
        pc,
        "10.0.1.1".parse().unwrap(),
        ServiceProto::Telnet,
        23,
        "Telnet check",
    );
    assert!(
        telnet_probe.is_err(),
        "Disabled Telnet service (only ssh under system services) must be refused: {telnet_probe:?}"
    );

    // 2. Phase B P1: TTL=1 packet denied by SRX policy MUST NOT leak ICMP TimeExceeded!
    engine.clear_traces();
    let denied_ttl1 = engine.run_ping_with_ttl(&mut topo, pc, "203.0.113.10".parse().unwrap(), 1, 1);
    assert_eq!(denied_ttl1.received, 0);
    let leaked_te = engine.trace_log.iter().any(|r| {
        r.device_id == pc
            && matches!(
                &r.inbound_frame.payload,
                L2Payload::Ipv4(ip) if matches!(ip.payload, L3Payload::Icmp(IcmpPacket::TimeExceeded))
            )
    });
    assert!(!leaked_te, "SRX must evaluate security policy BEFORE TTL expiry check");

    // 3. #90 glue: FBF (`then routing-instance fbf-alt`) redirects 198.51.100.55 out ge-0/0/2 even with no global route!
    let fbf_ping = engine.run_ping(&mut topo, pc, "198.51.100.55".parse().unwrap(), 1);
    assert_eq!(
        fbf_ping.received, 1,
        "FBF filter `then routing-instance` must steer packet into fbf-alt"
    );

    // 4. Phase B P1: Screen per-second flood decay via `tick_screen_counters`
    engine.tick_screen_counters(&mut topo, 1.5);
    assert_eq!(engine.run_ping(&mut topo, pc, "10.0.1.1".parse().unwrap(), 1).received, 1);
    assert_eq!(engine.run_ping(&mut topo, pc, "10.0.1.1".parse().unwrap(), 1).received, 1);
    // 3rd ICMP in same 1-second window trips threshold=2!
    assert_eq!(engine.run_ping(&mut topo, pc, "10.0.1.1".parse().unwrap(), 1).received, 0);
    // Advance 1.1 seconds -> flood window decays and ping succeeds again!
    engine.tick_screen_counters(&mut topo, 1.1);
    assert_eq!(
        engine.run_ping(&mut topo, pc, "10.0.1.1".parse().unwrap(), 1).received,
        1,
        "Screen flood counter must decay after 1 second"
    );

    // 5. Phase B P1: Interface MTU enforcement & actual ping payload size
    topo.devices.get_mut(&srx).unwrap().interfaces.get_mut("ge-0/0/0").unwrap().mtu = Some(500);
    let big_ping = engine.run_ping_in_vrf_with_options(
        &mut topo,
        pc,
        "10.0.1.1".parse().unwrap(),
        1,
        64,
        None,
        None,
        Some(1000),
    );
    assert_eq!(big_ping.received, 0, "Oversized packet must be dropped by interface MTU=500");
    assert!(
        big_ping.lines[0].contains("1000 data bytes"),
        "run_ping must report actual payload size: {:?}",
        big_ping.lines
    );
    topo.devices.get_mut(&srx).unwrap().interfaces.get_mut("ge-0/0/0").unwrap().mtu = None;

    // 6. Phase B P1: `lo0` output filter blocks router replies
    cfg_commit(
        &mut topo,
        &mut engine,
        srx,
        &[
            "set firewall family inet filter lo0-out term deny-icmp from protocol icmp",
            "set firewall family inet filter lo0-out term deny-icmp then discard",
            "set firewall family inet filter lo0-out term allow-rest then accept",
            "set interfaces lo0 unit 0 family inet filter output lo0-out",
        ],
    );
    engine.tick_screen_counters(&mut topo, 1.1);
    assert_eq!(
        engine.run_ping(&mut topo, pc, "10.0.1.1".parse().unwrap(), 1).received,
        0,
        "lo0 output filter must block ICMP Echo Reply from router RE"
    );

    // 7. Phase B P1: `.jlab` persistence of `junos_dhcp_leases` and `dot1x_ports` authenticated MACs
    let mac = MacAddr([0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee]);
    let mut p_topo = build_lab("jncia-ipv6-fw-sec").unwrap();
    let r1_id = p_topo.devices.values().find(|d| d.name == "R1").unwrap().id;
    let sw1_id = p_topo.devices.values().find(|d| d.name == "SW1").unwrap().id;
    p_topo
        .devices
        .get_mut(&r1_id)
        .unwrap()
        .junos_dhcp_leases
        .insert(
            mac,
            junos_core::protocols::types::JunosDhcpLease {
                ip: "10.0.5.50".parse().unwrap(),
                mac,
                pool_name: "p1".into(),
                interface: "ge-0/0/0".into(),
                state: "bound".into(),
            },
        );
    let json = save_to_string("persist-test", &p_topo).unwrap();
    let loaded = load_from_string(&json).unwrap();
    assert!(
        loaded.topology.devices[&r1_id].junos_dhcp_leases.contains_key(&mac),
        "junos_dhcp_leases must survive .jlab save/load roundtrip"
    );
    assert!(
        !loaded.topology.devices[&sw1_id].dot1x_ports["ge-0/0/0"]
            .authenticated_macs
            .is_empty(),
        "802.1X authenticated MACs must survive .jlab save/load roundtrip"
    );

    // 8. Phase B P1: `trace_log` bounded at MAX_TRACE_LOG_ENTRIES
    let mut t_topo = Topology::new();
    let mut t_eng = SimEngine::new();
    let a = t_topo.add_device(DeviceKind::Pc, [0.0, 0.0]);
    let b = t_topo.add_device(DeviceKind::Pc, [100.0, 0.0]);
    t_topo.connect(a, "eth0", b, "eth0").unwrap();
    setup_pc_v4(&mut t_topo, a, "A", "10.0.0.1/24", None);
    setup_pc_v4(&mut t_topo, b, "B", "10.0.0.2/24", None);
    let _ = t_eng.run_ping(&mut t_topo, a, "10.0.0.2".parse().unwrap(), 1100);
    assert!(
        t_eng.trace_log.len() <= MAX_TRACE_LOG_ENTRIES,
        "trace_log must stay bounded at {MAX_TRACE_LOG_ENTRIES}, got {}",
        t_eng.trace_log.len()
    );

    // 9. #91 glue: live engine PC DHCP server enforces server-IP & gateway exclusion via `allocate_dhcp_for_device`
    let mut d_topo = Topology::new();
    let mut d_eng = SimEngine::new();
    let dhcp_cli = d_topo.add_device(DeviceKind::Pc, [0.0, 0.0]);
    let dhcp_srv = d_topo.add_device(DeviceKind::Pc, [100.0, 0.0]);
    d_topo.connect(dhcp_cli, "eth0", dhcp_srv, "eth0").unwrap();
    setup_pc_v4(&mut d_topo, dhcp_srv, "DhcpSrv", "192.168.50.1/24", None);
    if let Some(h) = d_topo.devices.get_mut(&dhcp_srv).unwrap().host.as_mut() {
        h.services.dhcp.enabled = true;
        // Start pool directly on server IP (.1) and gateway (.2) -> server MUST skip both and assign .3!
        h.services.dhcp.start_ip = "192.168.50.1".parse().unwrap();
        h.services.dhcp.prefix_len = 24;
        h.services.dhcp.gateway = Some("192.168.50.2".parse().unwrap());
        h.services.dhcp.max_users = 10;
    }
    let lease_cidr = d_eng
        .run_dhcp_renew(&mut d_topo, dhcp_cli)
        .expect("DHCP DORA with Ack must succeed");
    assert_eq!(
        lease_cidr,
        "192.168.50.3/24".parse::<Ipv4Cidr>().unwrap(),
        "PC DHCP server in engine.rs must skip server IP (.1) and gateway (.2)"
    );
}

#[test]
fn test_phase_b_port_sec_all_ecmp_spoofing_policer_and_lo0_dhcp_ndp() {
    // 1. Port security `all` mac-limit + cannot be bypassed by MAC already learned on another port
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let pc1 = topo.add_device(DeviceKind::Pc, [0.0, 0.0]);
    let pc2 = topo.add_device(DeviceKind::Pc, [0.0, 80.0]);
    let sw = topo.add_device(DeviceKind::L2Switch, [100.0, 40.0]);
    let dst = topo.add_device(DeviceKind::Pc, [200.0, 40.0]);

    topo.connect(pc1, "eth0", sw, "ge-0/0/0").unwrap();
    topo.connect(pc2, "eth0", sw, "ge-0/0/1").unwrap();
    topo.connect(sw, "ge-0/0/2", dst, "eth0").unwrap();
    setup_pc_v4(&mut topo, pc1, "PC1", "10.0.10.1/24", None);
    setup_pc_v4(&mut topo, pc2, "PC2", "10.0.10.2/24", None);
    setup_pc_v4(&mut topo, dst, "Dst", "10.0.10.99/24", None);

    topo.devices.get_mut(&sw).unwrap().port_security.insert(
        "all".into(),
        junos_core::PortSecurityConfig {
            mac_limit: 1,
            allowed_macs: std::collections::BTreeSet::new(),
            static_macs: std::collections::BTreeMap::new(),
            shutdown_on_violation: false,
        },
    );
    // Pre-populate ge-0/0/0 with another MAC (occupying its limit=1) AND pre-populate PC1's MAC on ge-0/0/1
    let pc1_mac = topo.devices[&pc1].interfaces["eth0"].mac;
    let fake_mac = MacAddr([0x02, 0x99, 0x99, 0x99, 0x99, 0x01]);
    topo.devices.get_mut(&sw).unwrap().mac_table.insert(
        (1, fake_mac),
        junos_core::MacTableEntry {
            vlan_id: 1,
            mac: fake_mac,
            interface: "ge-0/0/0".into(),
            dynamic: true,
        },
    );
    topo.devices.get_mut(&sw).unwrap().mac_table.insert(
        (1, pc1_mac),
        junos_core::MacTableEntry {
            vlan_id: 1,
            mac: pc1_mac,
            interface: "ge-0/0/1".into(),
            dynamic: true,
        },
    );
    // Even though PC1's MAC exists in mac_table on ge-0/0/1, arriving on ge-0/0/0 (which already has 1 MAC) MUST trip mac-limit=1!
    assert_eq!(
        engine.run_ping(&mut topo, pc1, "10.0.10.99".parse().unwrap(), 1).received,
        0,
        "Port-security 'all' mac-limit must not be bypassed by MAC learned on another port"
    );

    // 2. ECMP-aware Screen `ip spoofing`: permits traffic on secondary ECMP ingress & drops unreachable src IP
    let mut e_topo = Topology::new();
    let mut e_eng = SimEngine::new();
    let r_src = e_topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    let srx = e_topo.add_device(DeviceKind::Srx, [150.0, 0.0]);
    let dst_u = e_topo.add_device(DeviceKind::Pc, [300.0, 0.0]);
    e_topo.connect(r_src, "ge-0/0/0", srx, "ge-0/0/0").unwrap();
    e_topo.connect(r_src, "ge-0/0/1", srx, "ge-0/0/1").unwrap();
    e_topo.connect(srx, "ge-0/0/2", dst_u, "eth0").unwrap();
    setup_pc_v4(&mut e_topo, dst_u, "DstU", "203.0.113.10/24", Some("203.0.113.1"));

    cfg_commit(
        &mut e_topo,
        &mut e_eng,
        r_src,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.1.1/30",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.0.2.1/30",
            "set interfaces lo0 unit 0 family inet address 10.55.55.1/32",
            "set routing-options static route 203.0.113.0/24 next-hop 10.0.2.2",
        ],
    );
    cfg_commit(
        &mut e_topo,
        &mut e_eng,
        srx,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.1.2/30",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.0.2.2/30",
            "set interfaces ge-0/0/2 unit 0 family inet address 203.0.113.1/24",
            "set security screen ids-option anti-spoof ip spoofing",
            "set security zones security-zone trust interfaces ge-0/0/0.0",
            "set security zones security-zone trust interfaces ge-0/0/1.0",
            "set security zones security-zone trust screen anti-spoof",
            "set security zones security-zone untrust interfaces ge-0/0/2.0",
            "set security policies from-zone trust to-zone untrust policy p1 match source-address any destination-address any application any",
            "set security policies from-zone trust to-zone untrust policy p1 then permit",
        ],
    );
    // Inject ECMP route on SRX for 10.55.55.1/32 via BOTH ge-0/0/0 (primary) and ge-0/0/1 (ECMP peer)
    e_topo.devices.get_mut(&srx).unwrap().dynamic_routes.push(DynamicRoute {
        protocol: RoutingProtocol::Ospf,
        prefix: "10.55.55.1/32".parse().unwrap(),
        next_hop_ip: "10.0.1.1".parse().unwrap(),
        egress_if: "ge-0/0/0".into(),
        preference: 10,
        metric: 1,
        vrf: None,
        mpls_push_labels: Vec::new(),
        as_path: Vec::new(),
        local_pref: 100,
        med: 0,
        ecmp_next_hops: vec![("10.0.2.1".parse().unwrap(), "ge-0/0/1".into())],
    });
    // Traffic sourced from 10.55.55.1 arriving on secondary ECMP port ge-0/0/1 MUST NOT be falsely dropped by ip spoofing!
    let ecmp_ping = e_eng.run_ping_in_vrf_with_source(
        &mut e_topo,
        r_src,
        "203.0.113.10".parse().unwrap(),
        1,
        64,
        None,
        Some("10.55.55.1".parse().unwrap()),
    );
    assert_eq!(
        ecmp_ping.received, 1,
        "ECMP-aware ip spoofing screen must allow traffic arriving on secondary ECMP egress interface"
    );

    // Unreachable source IP (remove route on SRX) MUST be dropped by ip spoofing!
    e_topo.devices.get_mut(&srx).unwrap().dynamic_routes.clear();
    let unreach_spoof = e_eng.run_ping_in_vrf_with_source(
        &mut e_topo,
        r_src,
        "203.0.113.10".parse().unwrap(),
        1,
        64,
        None,
        Some("10.55.55.1".parse().unwrap()),
    );
    assert_eq!(
        unreach_spoof.received, 0,
        "ip spoofing screen must drop packets with unreachable source IP"
    );

    // 3. Firewall `policer` discard enforcement + `lo0` input filter blocking NDP
    let mut p_topo = Topology::new();
    let mut p_eng = SimEngine::new();
    let pc_a = p_topo.add_device(DeviceKind::Pc, [0.0, 0.0]);
    let r_pol = p_topo.add_device(DeviceKind::Router, [100.0, 0.0]);
    let pc_b = p_topo.add_device(DeviceKind::Pc, [200.0, 0.0]);
    p_topo.connect(pc_a, "eth0", r_pol, "ge-0/0/0").unwrap();
    p_topo.connect(r_pol, "ge-0/0/1", pc_b, "eth0").unwrap();
    setup_pc_v4(&mut p_topo, pc_a, "PCA", "10.0.1.10/24", Some("10.0.1.1"));
    setup_pc_v4(&mut p_topo, pc_b, "PCB", "10.0.2.10/24", Some("10.0.2.1"));
    setup_pc_v6(&mut p_topo, pc_a, "PCA", "2001:db8:1::10/64", Some("2001:db8:1::1"));
    cfg_commit(
        &mut p_topo,
        &mut p_eng,
        r_pol,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.1.1/24",
            "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:1::1/64",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.0.2.1/24",
            "set firewall policer tiny if-exceeding bandwidth-limit 800",
            "set firewall policer tiny if-exceeding burst-size-limit 100",
            "set firewall policer tiny then discard",
            "set firewall family inet filter rate-lim term t1 then policer tiny",
            "set firewall family inet filter rate-lim term t1 then accept",
            "set interfaces ge-0/0/0 unit 0 family inet filter input rate-lim",
            "set firewall family inet6 filter block-ndp term deny-icmp6 from next-header icmpv6",
            "set firewall family inet6 filter block-ndp term deny-icmp6 then discard",
            "set interfaces lo0 unit 0 family inet6 filter input block-ndp",
        ],
    );
    // 200-byte ping exceeds 100B burst/rate -> discarded by firewall policer!
    let policed = p_eng.run_ping_in_vrf_with_options(
        &mut p_topo,
        pc_a,
        "10.0.2.10".parse().unwrap(),
        1,
        64,
        None,
        None,
        Some(200),
    );
    assert_eq!(policed.received, 0, "Firewall policer `then discard` must drop packets exceeding limit");
    // lo0 IPv6 input filter blocking icmpv6 drops NDP NS -> ping6 fails and ndp_table stays empty!
    assert_eq!(
        p_eng.run_ping_v6(&mut p_topo, pc_a, "2001:db8:1::1".parse().unwrap(), 1).received,
        0,
        "lo0 IPv6 input filter must enforce on NDP messages"
    );
    assert!(p_topo.devices[&r_pol].ndp_table.is_empty());
}

#[test]
fn test_all_three_new_labs_verify_cleanly() {
    for lab_id in [
        "jncia-sec-srx-zones-nat",
        "jncis-sec-ipsec-vpn",
        "jncia-mist-wireless",
    ] {
        let mut topo = build_lab(lab_id).expect("new lab must build without CLI/commit errors");
        let mut engine = SimEngine::new();
        let report = verify_lab(lab_id, &mut topo, &mut engine);
        assert!(
            report.all_passed(),
            "New lab '{lab_id}' failed checks: {:?}",
            report.checks
        );
    }
}

// ============================================================================
// Review R2 Honest End-to-End Tests (every data-plane P0 + 3 unwired checks + WLAN)
// ============================================================================

#[test]
fn test_r2_p0_1_zero_zone_srx_default_deny_and_packet_mode_family_isolation() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let pc_a = topo.add_device(DeviceKind::Pc, [0.0, 0.0]);
    let srx = topo.add_device(DeviceKind::Srx, [100.0, 0.0]);
    let pc_b = topo.add_device(DeviceKind::Pc, [200.0, 0.0]);

    topo.connect(pc_a, "eth0", srx, "ge-0/0/0").unwrap();
    topo.connect(srx, "ge-0/0/1", pc_b, "eth0").unwrap();

    setup_pc_v4(&mut topo, pc_a, "PC-A", "10.1.0.10/24", Some("10.1.0.1"));
    setup_pc_v6(&mut topo, pc_a, "PC-A", "2001:db8:1::10/64", Some("2001:db8:1::1"));
    setup_pc_v4(&mut topo, pc_b, "PC-B", "10.2.0.10/24", Some("10.2.0.1"));
    setup_pc_v6(&mut topo, pc_b, "PC-B", "2001:db8:2::10/64", Some("2001:db8:2::1"));

    // 0-zone SRX: interfaces configured, NO security zones, NO packet-mode -> MUST deny BOTH host-inbound & transit!
    cfg_commit(
        &mut topo,
        &mut engine,
        srx,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.1.0.1/24",
            "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:1::1/64",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.2.0.1/24",
            "set interfaces ge-0/0/1 unit 0 family inet6 address 2001:db8:2::1/64",
        ],
    );
    assert_eq!(
        engine.run_ping(&mut topo, pc_a, "10.1.0.1".parse().unwrap(), 1).received,
        0,
        "0-zone SRX must deny host-inbound IPv4 ping on unbound interface"
    );
    assert_eq!(
        engine.run_ping(&mut topo, pc_a, "10.2.0.10".parse().unwrap(), 1).received,
        0,
        "0-zone SRX must deny IPv4 transit traffic on unbound interfaces"
    );
    assert_eq!(
        engine.run_ping_v6(&mut topo, pc_a, "2001:db8:1::1".parse().unwrap(), 1).received,
        0,
        "0-zone SRX must deny host-inbound IPv6 ping on unbound interface"
    );
    assert_eq!(
        engine.run_ping_v6(&mut topo, pc_a, "2001:db8:2::10".parse().unwrap(), 1).received,
        0,
        "0-zone SRX must deny IPv6 transit traffic on unbound interfaces"
    );

    // `family mpls mode packet-based` MUST NOT bypass IPv4 or IPv6 security enforcement!
    cfg_commit(
        &mut topo,
        &mut engine,
        srx,
        &["set security forwarding-options family mpls mode packet-based"],
    );
    assert_eq!(
        engine.run_ping(&mut topo, pc_a, "10.2.0.10".parse().unwrap(), 1).received,
        0,
        "family mpls packet-based must NOT bypass IPv4 security"
    );
    assert_eq!(
        engine.run_ping_v6(&mut topo, pc_a, "2001:db8:2::10".parse().unwrap(), 1).received,
        0,
        "family mpls packet-based must NOT bypass IPv6 security"
    );

    // Explicit `family inet mode packet-based` allows IPv4 ONLY (IPv6 stays denied!)
    cfg_commit(
        &mut topo,
        &mut engine,
        srx,
        &["set security forwarding-options family inet mode packet-based"],
    );
    assert_eq!(
        engine.run_ping(&mut topo, pc_a, "10.2.0.10".parse().unwrap(), 1).received,
        1,
        "family inet packet-based must permit IPv4 transit"
    );
    assert_eq!(
        engine.run_ping(&mut topo, pc_a, "10.1.0.1".parse().unwrap(), 1).received,
        1,
        "family inet packet-based must permit IPv4 host-inbound"
    );
    assert_eq!(
        engine.run_ping_v6(&mut topo, pc_a, "2001:db8:2::10".parse().unwrap(), 1).received,
        0,
        "family inet packet-based must NOT permit IPv6 transit"
    );

    // Pure Router with 0 zones remains completely normal!
    let mut r_topo = Topology::new();
    let mut r_eng = SimEngine::new();
    let rp1 = r_topo.add_device(DeviceKind::Pc, [0.0, 0.0]);
    let r1 = r_topo.add_device(DeviceKind::Router, [100.0, 0.0]);
    let rp2 = r_topo.add_device(DeviceKind::Pc, [200.0, 0.0]);
    r_topo.connect(rp1, "eth0", r1, "ge-0/0/0").unwrap();
    r_topo.connect(r1, "ge-0/0/1", rp2, "eth0").unwrap();
    setup_pc_v4(&mut r_topo, rp1, "RP1", "10.1.0.10/24", Some("10.1.0.1"));
    setup_pc_v4(&mut r_topo, rp2, "RP2", "10.2.0.10/24", Some("10.2.0.1"));
    cfg_commit(
        &mut r_topo,
        &mut r_eng,
        r1,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.1.0.1/24",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.2.0.1/24",
        ],
    );
    assert_eq!(
        r_eng.run_ping(&mut r_topo, rp1, "10.2.0.10".parse().unwrap(), 1).received,
        1,
        "0-zone Router must still forward freely"
    );
}

#[test]
fn test_r2_p0_2_ipsec_proposal_set_esp_traffic_selector_and_on_traffic() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let pc_ok = topo.add_device(DeviceKind::Pc, [0.0, 0.0]);
    let pc_bad = topo.add_device(DeviceKind::Pc, [0.0, 80.0]);
    let sw_l = topo.add_device(DeviceKind::L2Switch, [80.0, 40.0]);
    let srx1 = topo.add_device(DeviceKind::Srx, [180.0, 40.0]);
    let srx2 = topo.add_device(DeviceKind::Srx, [300.0, 40.0]);
    let pc_rem = topo.add_device(DeviceKind::Pc, [420.0, 40.0]);

    topo.connect(pc_ok, "eth0", sw_l, "ge-0/0/0").unwrap();
    topo.connect(pc_bad, "eth0", sw_l, "ge-0/0/1").unwrap();
    topo.connect(sw_l, "ge-0/0/2", srx1, "ge-0/0/0").unwrap();
    topo.connect(srx1, "ge-0/0/1", srx2, "ge-0/0/1").unwrap();
    topo.connect(srx2, "ge-0/0/0", pc_rem, "eth0").unwrap();

    setup_pc_v4(&mut topo, pc_ok, "PC-OK", "10.10.0.10/24", Some("10.10.0.1"));
    setup_pc_v4(&mut topo, pc_bad, "PC-Bad", "10.99.0.10/24", Some("10.99.0.1"));
    setup_pc_v4(&mut topo, pc_rem, "PC-Rem", "10.20.0.10/24", Some("10.20.0.1"));

    cfg_commit(
        &mut topo,
        &mut engine,
        srx1,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.10.0.1/24",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.99.0.1/24",
            "set interfaces ge-0/0/1 unit 0 family inet address 198.51.100.1/30",
            "set interfaces st0 unit 0 family inet address 169.254.1.1/30",
            "set routing-options static route 10.20.0.0/24 next-hop st0.0",
            "set security zones security-zone trust interfaces ge-0/0/0.0",
            "set security zones security-zone untrust interfaces ge-0/0/1.0 host-inbound-traffic system-services ike",
            "set security zones security-zone vpn interfaces st0.0",
            "set security policies from-zone trust to-zone vpn policy p-out match source-address any destination-address any application any",
            "set security policies from-zone trust to-zone vpn policy p-out then permit",
            "set security policies from-zone vpn to-zone trust policy p-in match source-address any destination-address any application any",
            "set security policies from-zone vpn to-zone trust policy p-in then permit",
            "set security ike policy ike-p proposal-set standard",
            "set security ike policy ike-p pre-shared-key ascii-text SecretKey123",
            "set security ike gateway gw-2 ike-policy ike-p",
            "set security ike gateway gw-2 address 198.51.100.2",
            "set security ike gateway gw-2 external-interface ge-0/0/1.0",
            "set security ipsec policy ipsec-p proposal-set standard",
            "set security ipsec vpn v1 bind-interface st0.0",
            "set security ipsec vpn v1 establish-tunnels on-traffic",
            "set security ipsec vpn v1 ike gateway gw-2",
            "set security ipsec vpn v1 ike ipsec-policy ipsec-p",
            "set security ipsec vpn v1 traffic-selector ts1 local-ip 10.10.0.0/24",
            "set security ipsec vpn v1 traffic-selector ts1 remote-ip 10.20.0.0/24",
        ],
    );
    cfg_commit(
        &mut topo,
        &mut engine,
        srx2,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.20.0.1/24",
            "set interfaces ge-0/0/1 unit 0 family inet address 198.51.100.2/30",
            "set interfaces st0 unit 0 family inet address 169.254.1.2/30",
            "set routing-options static route 10.10.0.0/24 next-hop st0.0",
            "set routing-options static route 10.99.0.0/24 next-hop st0.0",
            "set security zones security-zone trust interfaces ge-0/0/0.0",
            "set security zones security-zone untrust interfaces ge-0/0/1.0 host-inbound-traffic system-services ike",
            "set security zones security-zone vpn interfaces st0.0",
            "set security policies from-zone trust to-zone vpn policy p-out match source-address any destination-address any application any",
            "set security policies from-zone trust to-zone vpn policy p-out then permit",
            "set security policies from-zone vpn to-zone trust policy p-in match source-address any destination-address any application any",
            "set security policies from-zone vpn to-zone trust policy p-in then permit",
            "set security ike policy ike-p proposal-set standard",
            "set security ike policy ike-p pre-shared-key ascii-text SecretKey123",
            "set security ike gateway gw-1 ike-policy ike-p",
            "set security ike gateway gw-1 address 198.51.100.1",
            "set security ike gateway gw-1 external-interface ge-0/0/1.0",
            "set security ipsec policy ipsec-p proposal-set standard",
            "set security ipsec vpn v1 bind-interface st0.0",
            "set security ipsec vpn v1 establish-tunnels on-traffic",
            "set security ipsec vpn v1 ike gateway gw-1",
            "set security ipsec vpn v1 ike ipsec-policy ipsec-p",
            "set security ipsec vpn v1 traffic-selector ts1 local-ip 10.20.0.0/24",
            "set security ipsec vpn v1 traffic-selector ts1 remote-ip 10.10.0.0/24",
        ],
    );

    // Genuine E2E check: `recompute_ipsec_sas` (run during `cfg_commit`) MUST keep both peers'
    // `establish-tunnels on-traffic` SAs DOWN prior to interesting traffic (zero manual overrides!),
    // while keeping `st0.0` standby `link_up` so static routes via `st0.0` can trigger negotiation.
    assert!(
        !topo.devices[&srx1].security.ike_gateways["gw-2"].established
            && !topo.devices[&srx1].security.ipsec_vpns["v1"].established
            && !topo.devices[&srx2].security.ike_gateways["gw-1"].established
            && !topo.devices[&srx2].security.ipsec_vpns["v1"].established,
        "establish-tunnels on-traffic SAs must remain DOWN after commit before interesting traffic arrives"
    );
    assert!(
        topo.devices[&srx1].interfaces["st0.0"].is_up(),
        "compatible on-traffic st0.0 must stay standby link_up for route resolution"
    );

    // 1. Non-matching source (10.99.0.10) is dropped by traffic-selector AND does NOT bring up the on-traffic SA!
    assert_eq!(
        engine.run_ping(&mut topo, pc_bad, "10.20.0.10".parse().unwrap(), 1).received,
        0,
        "Traffic outside configured traffic-selector must be dropped on st0.0"
    );
    assert!(
        !topo.devices[&srx1].security.ipsec_vpns["v1"].established,
        "Non-matching traffic must not establish on-traffic SA"
    );

    // 2. Matching traffic (10.10.0.10 -> 10.20.0.10) brings up on-traffic SA & stamps proposal-set `standard` algos!
    engine.clear_traces();
    assert_eq!(
        engine.run_ping(&mut topo, pc_ok, "10.20.0.10".parse().unwrap(), 2).received,
        2,
        "Interesting traffic matching traffic-selector must establish on-traffic SA and pass"
    );
    assert!(topo.devices[&srx1].security.ipsec_vpns["v1"].established);
    assert!(topo.devices[&srx2].security.ipsec_vpns["v1"].established);
    // Subsequent control-plane recompute MUST keep the traffic-triggered SA UP!
    junos_core::protocols::security::recompute_ipsec_sas(&mut topo);
    assert!(
        topo.devices[&srx1].security.ipsec_vpns["v1"].established
            && topo.devices[&srx2].security.ipsec_vpns["v1"].established,
        "traffic-triggered on-traffic SA must persist across recompute_ipsec_sas until cleared"
    );
    let esp = engine
        .trace_log
        .iter()
        .find_map(|r| {
            (r.device_id == srx2 && r.ingress_if == "st0.0")
                .then(|| r.inbound_frame.esp.clone())
                .flatten()
        })
        .expect("ESP metadata must be stamped on st0.0 frame");
    assert_eq!(
        esp.encryption, "aes-256-cbc",
        "proposal-set standard must stamp aes-256-cbc (not fallback aes-128-cbc): {esp:?}"
    );
    assert_eq!(
        esp.authentication, "hmac-sha-256-128",
        "proposal-set standard must stamp hmac-sha-256-128: {esp:?}"
    );

    // 3. Negotiated `proposal-set` (`compatible` vs `basic`) stamps common `3des-cbc` / `hmac-sha1-96`
    cfg_commit(
        &mut topo,
        &mut engine,
        srx1,
        &[
            "set security ike policy ike-p proposal-set compatible",
            "set security ipsec policy ipsec-p proposal-set compatible",
        ],
    );
    cfg_commit(
        &mut topo,
        &mut engine,
        srx2,
        &[
            "set security ike policy ike-p proposal-set basic",
            "set security ipsec policy ipsec-p proposal-set basic",
        ],
    );
    engine.clear_traces();
    assert_eq!(
        engine.run_ping(&mut topo, pc_ok, "10.20.0.10".parse().unwrap(), 1).received,
        1
    );
    let esp_basic = engine
        .trace_log
        .iter()
        .find_map(|r| {
            (r.device_id == srx2 && r.ingress_if == "st0.0")
                .then(|| r.inbound_frame.esp.clone())
                .flatten()
        })
        .expect("ESP metadata must be stamped after compatible/basic renegotiation");
    assert_eq!(esp_basic.encryption, "3des-cbc");
    assert_eq!(esp_basic.authentication, "hmac-sha1-96");
}

#[test]
fn test_r2_p0_3_and_p0_4_real_icmp_id_session_and_deactivated_policy_invalidates_fast_path() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let pc = topo.add_device(DeviceKind::Pc, [0.0, 0.0]);
    let srx = topo.add_device(DeviceKind::Srx, [100.0, 0.0]);
    let srv = topo.add_device(DeviceKind::Pc, [200.0, 0.0]);

    topo.connect(pc, "eth0", srx, "ge-0/0/0").unwrap();
    topo.connect(srx, "ge-0/0/1", srv, "eth0").unwrap();

    setup_pc_v4(&mut topo, pc, "PC", "10.1.0.10/24", Some("10.1.0.1"));
    setup_pc_v4(&mut topo, srv, "Srv", "203.0.113.10/24", Some("203.0.113.1"));

    cfg_commit(
        &mut topo,
        &mut engine,
        srx,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.1.0.1/24",
            "set interfaces ge-0/0/1 unit 0 family inet address 203.0.113.1/24",
            "set security zones security-zone trust interfaces ge-0/0/0.0",
            "set security zones security-zone untrust interfaces ge-0/0/1.0",
            "set security policies from-zone trust to-zone untrust policy allow-icmp match source-address any destination-address any application any",
            "set security policies from-zone trust to-zone untrust policy allow-icmp then permit",
        ],
    );

    assert_eq!(
        engine.run_ping(&mut topo, pc, "203.0.113.10".parse().unwrap(), 1).received,
        1
    );
    let sess = topo.devices[&srx]
        .security
        .flow_sessions
        .iter()
        .find(|s| s.protocol == 1)
        .expect("ICMP flow session recorded");
    assert_eq!(
        sess.src_port, 0x1000,
        "ICMP flow session must store real ICMP Echo ID (0x1000), not 0!"
    );

    // Deactivating the permitting policy MUST immediately invalidate cached fast-path session!
    cfg_commit(
        &mut topo,
        &mut engine,
        srx,
        &["deactivate security policies from-zone trust to-zone untrust policy allow-icmp"],
    );
    assert_eq!(
        engine.run_ping(&mut topo, pc, "203.0.113.10".parse().unwrap(), 1).received,
        0,
        "Deactivating policy must immediately invalidate cached fast-path session (p.enabled check)"
    );
}

#[test]
fn test_r2_p0_6_static_nat_subnet_non_first_ip_http_and_service_probe() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let ext = topo.add_device(DeviceKind::Pc, [0.0, 0.0]);
    let srx = topo.add_device(DeviceKind::Srx, [100.0, 0.0]);
    let srv = topo.add_device(DeviceKind::Pc, [200.0, 0.0]);

    topo.connect(ext, "eth0", srx, "ge-0/0/0").unwrap();
    topo.connect(srx, "ge-0/0/1", srv, "eth0").unwrap();

    setup_pc_v4(&mut topo, ext, "Ext", "203.0.113.10/24", Some("203.0.113.1"));
    // Non-first IP in 10.1.0.0/28 -> offset +5 maps to 203.0.113.21 in 203.0.113.16/28!
    setup_pc_v4(&mut topo, srv, "Srv5", "10.1.0.5/24", Some("10.1.0.1"));
    {
        let h = topo.devices.get_mut(&srv).unwrap().host.as_mut().unwrap();
        h.services.http_enabled = true;
        h.services.ftp_enabled = true;
    }

    cfg_commit(
        &mut topo,
        &mut engine,
        srx,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 203.0.113.1/24",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.1.0.1/24",
            "set security zones security-zone untrust interfaces ge-0/0/0.0",
            "set security zones security-zone trust interfaces ge-0/0/1.0",
            "set security policies from-zone untrust to-zone trust policy allow-in match source-address any destination-address any application any",
            "set security policies from-zone untrust to-zone trust policy allow-in then permit",
            "set security nat static rule-set rs-sub from zone untrust",
            "set security nat static rule-set rs-sub rule r28 match destination-address 203.0.113.16/28",
            "set security nat static rule-set rs-sub rule r28 then static-nat prefix 10.1.0.0/28",
            "set security nat proxy-arp interface ge-0/0/0.0 address 203.0.113.16/28",
        ],
    );

    let http = engine.probe_http(&mut topo, ext, "203.0.113.21".parse().unwrap(), 80, "/");
    assert!(
        matches!(http, HttpProbeResult::Reachable { ac_device_id, status_code: 200, .. } if ac_device_id == srv),
        "probe_http must resolve Static NAT /28 non-first IP (203.0.113.21 -> 10.1.0.5): {http:?}"
    );
    let ftp = engine.probe_service(
        &mut topo,
        ext,
        "203.0.113.21".parse().unwrap(),
        ServiceProto::Ftp,
        21,
        "LIST",
    );
    assert!(
        matches!(ftp, Ok((rid, _)) if rid == srv),
        "ServiceProbe must resolve Static NAT /28 non-first IP responder to Srv5: {ftp:?}"
    );
}

#[test]
fn test_r2_p0_7_egress_and_lo0_filters_receive_actual_tcp_flags() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let pc = topo.add_device(DeviceKind::Pc, [0.0, 0.0]);
    let r1 = topo.add_device(DeviceKind::Router, [100.0, 0.0]);
    let web = topo.add_device(DeviceKind::Pc, [200.0, 0.0]);

    topo.connect(pc, "eth0", r1, "ge-0/0/0").unwrap();
    topo.connect(r1, "ge-0/0/1", web, "eth0").unwrap();

    setup_pc_v4(&mut topo, pc, "PC", "10.1.0.10/24", Some("10.1.0.1"));
    setup_pc_v4(&mut topo, web, "Web", "10.2.0.10/24", Some("10.2.0.1"));
    topo.devices.get_mut(&web).unwrap().host.as_mut().unwrap().services.http_enabled = true;

    // Egress filter on ge-0/0/1 permits ONLY `tcp-established` (blocks initial SYN!)
    cfg_commit(
        &mut topo,
        &mut engine,
        r1,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.1.0.1/24",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.2.0.1/24",
            "set firewall family inet filter OUT-EST term allow-est from protocol tcp",
            "set firewall family inet filter OUT-EST term allow-est from tcp-established",
            "set firewall family inet filter OUT-EST term allow-est then accept",
            "set firewall family inet filter OUT-EST term deny-init from protocol tcp",
            "set firewall family inet filter OUT-EST term deny-init then discard",
            "set firewall family inet filter OUT-EST term allow-other then accept",
            "set interfaces ge-0/0/1 unit 0 family inet filter output OUT-EST",
        ],
    );
    // Initial HTTP GET carries SYN (not ACK/RST), so egress `tcp-established` must NOT match -> dropped!
    assert!(
        matches!(
            engine.probe_http(&mut topo, pc, "10.2.0.10".parse().unwrap(), 80, "/"),
            HttpProbeResult::Unreachable { .. }
        ),
        "Egress filter with tcp-established must receive real SYN tcp_flags and drop initial HTTP GET"
    );

    // Now place `tcp-established` filter on ge-0/0/0 output (where HTTP reply SYN-ACK exits toward PC)
    // and remove from ge-0/0/1 -> HTTP request passes out ge-0/0/1 and SYN-ACK reply matches `tcp-established` on ge-0/0/0!
    cfg_commit(
        &mut topo,
        &mut engine,
        r1,
        &[
            "delete interfaces ge-0/0/1 unit 0 family inet filter output",
            "set interfaces ge-0/0/0 unit 0 family inet filter output OUT-EST",
        ],
    );
    assert!(
        matches!(
            engine.probe_http(&mut topo, pc, "10.2.0.10".parse().unwrap(), 80, "/"),
            HttpProbeResult::Reachable { status_code: 200, .. }
        ),
        "Egress filter with tcp-established must allow HTTP reply carrying SYN-ACK tcp_flags"
    );

    // Verify `lo0` output filter also receives real TCP flags (SSH reply carries SYN-ACK -> matches `tcp-established`)
    cfg_commit(
        &mut topo,
        &mut engine,
        r1,
        &[
            "set system services ssh",
            "set firewall family inet filter LO0-OUT term drop-est from protocol tcp",
            "set firewall family inet filter LO0-OUT term drop-est from tcp-established",
            "set firewall family inet filter LO0-OUT term drop-est then discard",
            "set firewall family inet filter LO0-OUT term allow-all then accept",
            "set interfaces lo0 unit 0 family inet filter output LO0-OUT",
        ],
    );
    assert!(
        engine
            .probe_service(&mut topo, pc, "10.1.0.1".parse().unwrap(), ServiceProto::Ssh, 22, "SSH")
            .is_err(),
        "lo0 output filter matching tcp-established must drop SSH reply carrying SYN-ACK"
    );
}

#[test]
fn test_r2_p0_10_mpls_no_propagate_ttl_no_inflation_and_popvrf_ttl1_local_delivery() {
    let mut topo = build_lab("jncis-mpls-l3vpn").expect("build mpls l3vpn lab");
    let mut engine = SimEngine::new();
    let pe1 = topo.devices.values().find(|d| d.name == "PE1").unwrap().id;
    let pe2 = topo.devices.values().find(|d| d.name == "PE2").unwrap().id;
    let ce1 = topo.devices.values().find(|d| d.name == "CE1").unwrap().id;
    let ce2 = topo.devices.values().find(|d| d.name == "CE2").unwrap().id;

    // 1. Enable `no-propagate-ttl` on PE1 ONLY (PE2 still propagates on PopVrf):
    // CE1 sends TTL=20 -> PE1 decrements IP TTL to 19 and pushes MPLS TTL=255.
    // On PE2 PopVrf, RFC 3443 min(inner=19, mpls=253) keeps inner IP TTL <= 19 (NEVER inflated to 253!).
    cfg_commit(&mut topo, &mut engine, pe1, &["set protocols mpls no-propagate-ttl"]);
    engine.clear_traces();
    let ping_res = engine.run_ping_with_ttl(&mut topo, ce1, "172.16.2.2".parse().unwrap(), 1, 20);
    assert_eq!(ping_res.received, 1);
    let ce2_in_ttl = engine
        .trace_log
        .iter()
        .find_map(|r| {
            if r.device_id == ce2 {
                if let L2Payload::Ipv4(ip) = &r.inbound_frame.payload {
                    if matches!(ip.payload, L3Payload::Icmp(IcmpPacket::EchoRequest { .. })) {
                        return Some(ip.ttl);
                    }
                }
            }
            None
        })
        .expect("CE2 must receive EchoRequest");
    assert!(
        ce2_in_ttl <= 19,
        "RFC 3443: MPLS Pop/PopVrf must NEVER inflate inner IP TTL above 19 under no-propagate-ttl, got {ce2_in_ttl}"
    );

    // 2. PopVrf TTL=1 addressed to PE2's OWN VRF interface IP (172.16.2.1):
    // Remove `no-propagate-ttl` on PE1 so TTL propagates hop-by-hop:
    // CE1 -> PE1 (TTL 4 -> 3, pushes MPLS TTL=3) -> P1 (3 -> 2) -> P2 (2 -> 1, PHP pops transport, VPN label arrives at PE2 with MPLS TTL=1!)
    cfg_commit(&mut topo, &mut engine, pe1, &["delete protocols mpls no-propagate-ttl"]);
    engine.clear_traces();
    let ping_pe2_ttl4 = engine.run_ping_with_ttl(&mut topo, ce1, "172.16.2.1".parse().unwrap(), 1, 4);
    assert_eq!(
        ping_pe2_ttl4.received, 1,
        "PopVrf packet arriving at PE2 with MPLS TTL=1 addressed to PE2's own VRF IP must deliver locally!"
    );
    let saw_ttl1_at_pe2 = engine.trace_log.iter().any(|r| {
        r.device_id == pe2
            && !r.inbound_frame.mpls_labels.is_empty()
            && r.inbound_frame.mpls_labels[0].ttl == 1
    });
    assert!(
        saw_ttl1_at_pe2,
        "Test must genuinely exercise MPLS TTL=1 arriving at PE2 PopVrf"
    );
}

#[test]
fn test_r2_p0_12_p0_13_roas_vrf_arp_isolation_storage_and_dynamic_routes_v6_skip() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let sw = topo.add_device(DeviceKind::L2Switch, [100.0, 0.0]);
    let r1 = topo.add_device(DeviceKind::Router, [200.0, 0.0]);
    let pc_a = topo.add_device(DeviceKind::Pc, [0.0, -50.0]);
    let pc_b = topo.add_device(DeviceKind::Pc, [0.0, 50.0]);

    topo.connect(pc_a, "eth0", sw, "ge-0/0/0").unwrap();
    topo.connect(pc_b, "eth0", sw, "ge-0/0/1").unwrap();
    topo.connect(sw, "ge-0/0/2", r1, "ge-0/0/0").unwrap();

    // Overlapping IP 10.10.0.10 in TWO distinct VRFs on ROAS sub-interfaces ge-0/0/0.10 & ge-0/0/0.20!
    setup_pc_v4(&mut topo, pc_a, "PC-VRF-A", "10.10.0.10/24", Some("10.10.0.1"));
    setup_pc_v4(&mut topo, pc_b, "PC-VRF-B", "10.10.0.10/24", Some("10.10.0.1"));

    cfg_commit(
        &mut topo,
        &mut engine,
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
    cfg_commit(
        &mut topo,
        &mut engine,
        r1,
        &[
            "set interfaces ge-0/0/0 vlan-tagging",
            "set interfaces ge-0/0/0 unit 10 vlan-id 10",
            "set interfaces ge-0/0/0 unit 10 family inet address 10.10.0.1/24",
            "set interfaces ge-0/0/0 unit 20 vlan-id 20",
            "set interfaces ge-0/0/0 unit 20 family inet address 10.10.0.1/24",
            "set routing-instances VRF-A instance-type virtual-router",
            "set routing-instances VRF-A interface ge-0/0/0.10",
            "set routing-instances VRF-B instance-type virtual-router",
            "set routing-instances VRF-B interface ge-0/0/0.20",
        ],
    );

    assert_eq!(
        engine.run_ping_in_vrf(&mut topo, r1, "10.10.0.10".parse().unwrap(), 1, 64, Some("VRF-A")).received,
        1
    );
    assert_eq!(
        engine.run_ping_in_vrf(&mut topo, r1, "10.10.0.10".parse().unwrap(), 1, 64, Some("VRF-B")).received,
        1
    );
    let mac_a = topo.devices[&pc_a].interfaces["eth0"].mac;
    let mac_b = topo.devices[&pc_b].interfaces["eth0"].mac;
    assert_ne!(mac_a, mac_b);
    assert_eq!(
        topo.devices[&r1].arp_cache_by_if.get(&("ge-0/0/0.10".into(), "10.10.0.10".parse().unwrap())).copied(),
        Some(mac_a)
    );
    assert_eq!(
        topo.devices[&r1].arp_cache_by_if.get(&("ge-0/0/0.20".into(), "10.10.0.10".parse().unwrap())).copied(),
        Some(mac_b)
    );

    // P0-13: `dynamic_routes_v6` must NOT serialize into `.jlab`, while overlapping VRF ARP MUST survive reload!
    topo.devices.get_mut(&r1).unwrap().dynamic_routes_v6.push(DynamicRouteV6 {
        protocol: RoutingProtocol::Ospf,
        prefix: "2001:db8:77::/64".parse().unwrap(),
        next_hop_ip: "2001:db8:1::2".parse().unwrap(),
        egress_if: "ge-0/0/0.10".into(),
        preference: 10,
        metric: 1,
        vrf: None,
        mpls_push_labels: Vec::new(),
        as_path: Vec::new(),
        local_pref: 100,
        med: 0,
        ecmp_next_hops: Vec::new(),
    });
    let json = save_to_string("vrf-arp-and-v6-skip", &topo).unwrap();
    assert!(
        !json.contains("dynamic_routes_v6") && !json.contains("2001:db8:77::"),
        "Runtime dynamic_routes_v6 must be #[serde(skip)] and never serialized into .jlab"
    );
    let loaded = load_from_string(&json).unwrap();
    let r1_loaded = &loaded.topology.devices[&r1];
    assert!(r1_loaded.dynamic_routes_v6.is_empty());
    assert_eq!(
        r1_loaded.arp_cache_by_if.get(&("ge-0/0/0.10".into(), "10.10.0.10".parse().unwrap())).copied(),
        Some(mac_a),
        "Overlapping VRF-A ARP entry must survive .jlab reload"
    );
    assert_eq!(
        r1_loaded.arp_cache_by_if.get(&("ge-0/0/0.20".into(), "10.10.0.10".parse().unwrap())).copied(),
        Some(mac_b),
        "Overlapping VRF-B ARP entry must survive .jlab reload"
    );

    // Verify no cross-subinterface ARP bleed if ge-0/0/0.20 cache is cleared (must NOT reuse ge-0/0/0.10's MAC!)
    let mut loaded_topo = loaded.topology;
    loaded_topo
        .devices
        .get_mut(&r1)
        .unwrap()
        .arp_cache_by_if
        .remove(&("ge-0/0/0.20".into(), "10.10.0.10".parse().unwrap()));
    engine.clear_traces();
    assert_eq!(
        engine
            .run_ping_in_vrf(&mut loaded_topo, r1, "10.10.0.10".parse().unwrap(), 1, 64, Some("VRF-B"))
            .received,
        1
    );
    let bled_mac_a_on_v20 = engine.trace_log.iter().any(|r| {
        r.device_id == sw
            && r.inbound_frame.vlan_tag.is_some_and(|t| t.vid == 20)
            && r.inbound_frame.dst_mac == mac_a
    });
    assert!(
        !bled_mac_a_on_v20,
        "lookup_arp_for_egress must NEVER bleed ge-0/0/0.10 MAC onto ge-0/0/0.20"
    );
}

#[test]
fn test_r2_unwired_1_vstp_per_vlan_blocking_e2e() {
    // Ring of 2 switches connected by TWO trunk links (ge-0/0/0 and ge-0/0/1).
    // SW1 is VSTP Root for VLAN 10 (prio 4k), SW2 is VSTP Root for VLAN 20 (prio 4k).
    // Verify per-VLAN VSTP actually blocks the ALTN link in the data plane per VLAN while forwarding on the other!
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let sw1 = topo.add_device(DeviceKind::L2Switch, [100.0, 0.0]);
    let sw2 = topo.add_device(DeviceKind::L2Switch, [250.0, 0.0]);
    let pc10_a = topo.add_device(DeviceKind::Pc, [0.0, -40.0]);
    let pc10_b = topo.add_device(DeviceKind::Pc, [350.0, -40.0]);
    let pc20_a = topo.add_device(DeviceKind::Pc, [0.0, 40.0]);
    let pc20_b = topo.add_device(DeviceKind::Pc, [350.0, 40.0]);

    topo.connect(sw1, "ge-0/0/0", sw2, "ge-0/0/0").unwrap();
    topo.connect(sw1, "ge-0/0/1", sw2, "ge-0/0/1").unwrap();
    topo.connect(pc10_a, "eth0", sw1, "ge-0/0/2").unwrap();
    topo.connect(pc20_a, "eth0", sw1, "ge-0/0/3").unwrap();
    topo.connect(pc10_b, "eth0", sw2, "ge-0/0/2").unwrap();
    topo.connect(pc20_b, "eth0", sw2, "ge-0/0/3").unwrap();

    setup_pc_v4(&mut topo, pc10_a, "PC10-A", "10.10.0.1/24", None);
    setup_pc_v4(&mut topo, pc10_b, "PC10-B", "10.10.0.2/24", None);
    setup_pc_v4(&mut topo, pc20_a, "PC20-A", "10.20.0.1/24", None);
    setup_pc_v4(&mut topo, pc20_b, "PC20-B", "10.20.0.2/24", None);

    cfg_commit(
        &mut topo,
        &mut engine,
        sw1,
        &[
            "set vlans V10 vlan-id 10",
            "set vlans V20 vlan-id 20",
            "set interfaces ge-0/0/0 unit 0 family ethernet-switching interface-mode trunk",
            "set interfaces ge-0/0/0 unit 0 family ethernet-switching vlan members [ V10 V20 ]",
            "set interfaces ge-0/0/1 unit 0 family ethernet-switching interface-mode trunk",
            "set interfaces ge-0/0/1 unit 0 family ethernet-switching vlan members [ V10 V20 ]",
            "set interfaces ge-0/0/2 unit 0 family ethernet-switching interface-mode access",
            "set interfaces ge-0/0/2 unit 0 family ethernet-switching vlan members V10",
            "set interfaces ge-0/0/3 unit 0 family ethernet-switching interface-mode access",
            "set interfaces ge-0/0/3 unit 0 family ethernet-switching vlan members V20",
            "set protocols rstp disable",
            "set protocols vstp vlan 10 bridge-priority 4k",
            "set protocols vstp vlan 20 bridge-priority 32k",
            // Prefer ge-0/0/1 for VLAN 20 by raising cost on ge-0/0/0!
            "set protocols vstp vlan 20 interface ge-0/0/0 cost 200000",
        ],
    );
    cfg_commit(
        &mut topo,
        &mut engine,
        sw2,
        &[
            "set vlans V10 vlan-id 10",
            "set vlans V20 vlan-id 20",
            "set interfaces ge-0/0/0 unit 0 family ethernet-switching interface-mode trunk",
            "set interfaces ge-0/0/0 unit 0 family ethernet-switching vlan members [ V10 V20 ]",
            "set interfaces ge-0/0/1 unit 0 family ethernet-switching interface-mode trunk",
            "set interfaces ge-0/0/1 unit 0 family ethernet-switching vlan members [ V10 V20 ]",
            "set interfaces ge-0/0/2 unit 0 family ethernet-switching interface-mode access",
            "set interfaces ge-0/0/2 unit 0 family ethernet-switching vlan members V10",
            "set interfaces ge-0/0/3 unit 0 family ethernet-switching interface-mode access",
            "set interfaces ge-0/0/3 unit 0 family ethernet-switching vlan members V20",
            "set protocols rstp disable",
            "set protocols vstp vlan 10 bridge-priority 32k",
            "set protocols vstp vlan 20 bridge-priority 4k",
            // Prefer ge-0/0/0 for VLAN 10 by raising cost on ge-0/0/1!
            "set protocols vstp vlan 10 interface ge-0/0/1 cost 200000",
        ],
    );
    recompute_control_plane(&mut topo);

    // VLAN 10: ge-0/0/1 blocked on SW2, traffic flows strictly over ge-0/0/0
    engine.clear_traces();
    assert_eq!(
        engine.run_ping(&mut topo, pc10_a, "10.10.0.2".parse().unwrap(), 1).received,
        1
    );
    let v10_used_ge0 = engine
        .trace_log
        .iter()
        .any(|r| r.device_id == sw2 && r.ingress_if == "ge-0/0/0" && r.dropped_reason.is_none());
    let v10_blocked_ge1 = engine
        .trace_log
        .iter()
        .filter(|r| r.device_id == sw2 && r.ingress_if == "ge-0/0/1")
        .all(|r| r.dropped_reason.is_some());
    assert!(v10_used_ge0, "VLAN 10 must forward over ge-0/0/0");
    assert!(v10_blocked_ge1, "VLAN 10 must block ge-0/0/1 on SW2 via VSTP");

    // VLAN 20: ge-0/0/0 blocked on SW1, traffic flows strictly over ge-0/0/1
    engine.clear_traces();
    assert_eq!(
        engine.run_ping(&mut topo, pc20_a, "10.20.0.2".parse().unwrap(), 1).received,
        1
    );
    let v20_used_ge1 = engine
        .trace_log
        .iter()
        .any(|r| r.device_id == sw2 && r.ingress_if == "ge-0/0/1" && r.dropped_reason.is_none());
    let v20_never_egressed_ge0 = !engine.trace_log.iter().any(|r| {
        r.device_id == sw1
            && r.outputs
                .iter()
                .any(|(oif, f)| oif == "ge-0/0/0" && f.vlan_tag.is_some_and(|t| t.vid == 20))
    });
    assert!(v20_used_ge1, "VLAN 20 must forward over ge-0/0/1");
    assert!(
        v20_never_egressed_ge0,
        "SW1 must NOT egress VLAN 20 frames on VSTP-blocked ge-0/0/0"
    );
}

#[test]
fn test_r2_unwired_2_vrrp_accept_data_e2e() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let pc = topo.add_device(DeviceKind::Pc, [0.0, 0.0]);
    let sw = topo.add_device(DeviceKind::L2Switch, [100.0, 0.0]);
    let r1 = topo.add_device(DeviceKind::Router, [200.0, -40.0]);
    let r2 = topo.add_device(DeviceKind::Router, [200.0, 40.0]);
    let dst = topo.add_device(DeviceKind::Pc, [320.0, -40.0]);

    topo.connect(pc, "eth0", sw, "ge-0/0/0").unwrap();
    topo.connect(sw, "ge-0/0/1", r1, "ge-0/0/0").unwrap();
    topo.connect(sw, "ge-0/0/2", r2, "ge-0/0/0").unwrap();
    topo.connect(r1, "ge-0/0/1", dst, "eth0").unwrap();

    setup_pc_v4(&mut topo, pc, "PC", "10.10.0.50/24", Some("10.10.0.1"));
    setup_pc_v4(&mut topo, dst, "Dst", "10.20.0.10/24", Some("10.20.0.1"));

    cfg_commit(
        &mut topo,
        &mut engine,
        r1,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.10.0.2/24 vrrp-group 10 virtual-address 10.10.0.1",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.10.0.2/24 vrrp-group 10 priority 200",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.20.0.1/24",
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

    // 1. Transit traffic through VIP gateway ALWAYS works even without `accept-data`!
    assert_eq!(
        engine.run_ping(&mut topo, pc, "10.20.0.10".parse().unwrap(), 1).received,
        1,
        "Transit routing via VRRP VIP must work without accept-data"
    );
    // 2. Local ping to non-owner VIP (prio 200) WITHOUT `accept-data` MUST be dropped!
    assert_eq!(
        engine.run_ping(&mut topo, pc, "10.10.0.1".parse().unwrap(), 1).received,
        0,
        "Non-owner VRRP VIP without accept-data must drop local ping"
    );
    // 3. Configure `accept-data` -> local ping to VIP now succeeds!
    cfg_commit(
        &mut topo,
        &mut engine,
        r1,
        &["set interfaces ge-0/0/0 unit 0 family inet address 10.10.0.2/24 vrrp-group 10 accept-data"],
    );
    assert_eq!(
        engine.run_ping(&mut topo, pc, "10.10.0.1".parse().unwrap(), 2).received,
        2,
        "VRRP VIP with accept-data configured must respond to local ping"
    );
}

#[test]
fn test_r2_unwired_3_per_route_ecmp_policy_and_fbf_active_route_display() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let src = topo.add_device(DeviceKind::Pc, [0.0, 0.0]);
    let r1 = topo.add_device(DeviceKind::Router, [100.0, 0.0]);
    let r2 = topo.add_device(DeviceKind::Router, [220.0, -60.0]);
    let r3 = topo.add_device(DeviceKind::Router, [220.0, 60.0]);

    topo.connect(src, "eth0", r1, "ge-0/0/0").unwrap();
    topo.connect(r1, "ge-0/0/1", r2, "ge-0/0/0").unwrap();
    topo.connect(r1, "ge-0/0/2", r3, "ge-0/0/0").unwrap();

    setup_pc_v4(&mut topo, src, "Src", "10.0.0.10/24", Some("10.0.0.1"));

    // Forwarding-table export policy enables ECMP ONLY for 192.168.10.0/24, NOT for 192.168.20.0/24!
    // Also configure an `instance-type forwarding` (FBF) table to verify active (`*`) display.
    cfg_commit(
        &mut topo,
        &mut engine,
        r1,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.0.12.1/30",
            "set interfaces ge-0/0/2 unit 0 family inet address 10.0.13.1/30",
            "set policy-options policy-statement LB-PARTIAL term t-lb from route-filter 192.168.10.0/24 exact",
            "set policy-options policy-statement LB-PARTIAL term t-lb then load-balance per-packet",
            "set policy-options policy-statement LB-PARTIAL term t-rest then accept",
            "set routing-options forwarding-table export LB-PARTIAL",
            "set routing-instances FBF-ISP2 instance-type forwarding",
            "set routing-instances FBF-ISP2 routing-options static route 0.0.0.0/0 next-hop 10.0.13.2",
        ],
    );
    cfg_commit(
        &mut topo,
        &mut engine,
        r2,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.12.2/30",
            "set interfaces lo0 unit 0 family inet address 192.168.10.1/32",
            "set interfaces lo0 unit 0 family inet address 192.168.20.1/32",
            "set routing-options static route 10.0.0.0/24 next-hop 10.0.12.1",
        ],
    );
    cfg_commit(
        &mut topo,
        &mut engine,
        r3,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.13.2/30",
            "set interfaces lo0 unit 0 family inet address 192.168.10.1/32",
            "set interfaces lo0 unit 0 family inet address 192.168.20.1/32",
            "set routing-options static route 10.0.0.0/24 next-hop 10.0.13.1",
        ],
    );

    // Inject two 2-way ECMP routes on R1: 192.168.10.0/24 (allowed ECMP) and 192.168.20.0/24 (denied ECMP)
    for prefix_s in ["192.168.10.0/24", "192.168.20.0/24"] {
        topo.devices.get_mut(&r1).unwrap().dynamic_routes.push(DynamicRoute {
            protocol: RoutingProtocol::Ospf,
            prefix: prefix_s.parse().unwrap(),
            next_hop_ip: "10.0.12.2".parse().unwrap(),
            egress_if: "ge-0/0/1".into(),
            preference: 10,
            metric: 10,
            vrf: None,
            mpls_push_labels: Vec::new(),
            as_path: Vec::new(),
            local_pref: 100,
            med: 0,
            ecmp_next_hops: vec![("10.0.13.2".parse().unwrap(), "ge-0/0/2".into())],
        });
    }

    // 1. `show route` marks BOTH next-hops active (`>`) for 192.168.10.0/24, and ONLY primary (`>`) for 192.168.20.0/24!
    let rt_10 = format_routing_table_with_options(&topo.devices[&r1], Some("inet.0"), Some("192.168.10.0/24"), None);
    let rt_20 = format_routing_table_with_options(&topo.devices[&r1], Some("inet.0"), Some("192.168.20.0/24"), None);
    assert!(
        rt_10.contains("> to 10.0.12.2") && rt_10.contains("> to 10.0.13.2"),
        "ECMP-permitted prefix 192.168.10.0/24 must mark both next-hops active:\n{rt_10}"
    );
    assert!(
        rt_20.contains("> to 10.0.12.2") && !rt_20.contains("> to 10.0.13.2"),
        "Non-ECMP prefix 192.168.20.0/24 must NOT mark secondary next-hop active:\n{rt_20}"
    );

    // 2. Data-plane probe with varied TCP dst_ports: 192.168.10.1 fans out across BOTH R2 & R3, while 192.168.20.1 hits ONLY R2!
    let mut hit_10 = std::collections::BTreeSet::new();
    let mut hit_20 = std::collections::BTreeSet::new();
    for port in 1000u16..1016 {
        engine.clear_traces();
        let _ = engine.probe_service(&mut topo, src, "192.168.10.1".parse().unwrap(), ServiceProto::Tcp, port, "t");
        for r in &engine.trace_log {
            if r.device_id == r2 || r.device_id == r3 {
                hit_10.insert(r.device_id);
            }
        }
        engine.clear_traces();
        let _ = engine.probe_service(&mut topo, src, "192.168.20.1".parse().unwrap(), ServiceProto::Tcp, port, "t");
        for r in &engine.trace_log {
            if r.device_id == r2 || r.device_id == r3 {
                hit_20.insert(r.device_id);
            }
        }
    }
    assert_eq!(hit_10.len(), 2, "192.168.10.0/24 must load-balance across BOTH R2 and R3: {hit_10:?}");
    assert_eq!(hit_20, [r2].into_iter().collect(), "192.168.20.0/24 must use ONLY primary R2: {hit_20:?}");

    // 3. FBF `instance-type forwarding` static route must display as ACTIVE (`*`) in `FBF-ISP2.inet.0`!
    let fbf_tbl = format_routing_table_with_options(&topo.devices[&r1], Some("FBF-ISP2.inet.0"), None, None);
    assert!(
        fbf_tbl.contains("*[Static/5]") && fbf_tbl.contains("10.0.13.2"),
        "FBF instance-type forwarding route must be shown as active (`*`):\n{fbf_tbl}"
    );
}

#[test]
fn test_r2_wireless_ap_deleted_or_disabled_wlan_drops_frames() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let l3sw = topo.add_device(DeviceKind::L3Switch, [100.0, 0.0]);
    let ac = topo.add_device(DeviceKind::MistAc, [100.0, 100.0]);
    let ap = topo.add_device(DeviceKind::WirelessAp, [200.0, 0.0]);
    let client = topo.add_device(DeviceKind::Pc, [300.0, 0.0]);

    topo.connect(l3sw, "ge-0/0/0", ap, "ge-0/0/0").unwrap();
    topo.connect(l3sw, "ge-0/0/1", ac, "ge-0/0/0").unwrap();

    cfg_commit(
        &mut topo,
        &mut engine,
        l3sw,
        &[
            "set vlans default l3-interface irb.1",
            "set vlans CORP vlan-id 100",
            "set vlans CORP l3-interface irb.100",
            "set interfaces irb unit 1 family inet address 10.1.0.1/24",
            "set interfaces irb unit 100 family inet address 10.100.0.1/24",
            "set interfaces ge-0/0/0 unit 0 family ethernet-switching interface-mode trunk",
            "set interfaces ge-0/0/0 unit 0 family ethernet-switching vlan members [ default CORP ]",
        ],
    );
    topo.devices.get_mut(&ac).unwrap().ac.as_mut().unwrap().wlans = vec![WlanProfile {
        id: 1,
        ssid: "Corp-WiFi".into(),
        vlan_id: 100,
        security: WirelessSecurity::Open,
        enabled: true,
    }];
    topo.devices.get_mut(&ap).unwrap().ap.as_mut().unwrap().adopted_by = Some(ac);

    {
        let d = topo.devices.get_mut(&client).unwrap();
        d.name = "Laptop".into();
        let h = d.host.as_mut().unwrap();
        h.wlan_connected_ap = Some(ap);
        h.wlan_ssid = Some("Corp-WiFi".into());
        h.wlan_ip = "10.100.0.10/24".parse().ok();
        h.gateway = "10.100.0.1".parse().ok();
        HostState::apply_to_device_interfaces(d);
    }
    topo.recompute_link_states();

    // Baseline: enabled Corp-WiFi bridges to VLAN 100
    assert_eq!(
        engine.run_ping(&mut topo, client, "10.100.0.1".parse().unwrap(), 1).received,
        1
    );

    // Delete the WLAN on AC WITHOUT disconnecting the stale client -> frames MUST BE DROPPED (NEVER bridge onto VLAN 1!)
    topo.devices.get_mut(&ac).unwrap().ac.as_mut().unwrap().remove_wlan(1);
    {
        let d = topo.devices.get_mut(&client).unwrap();
        let h = d.host.as_mut().unwrap();
        h.wlan_ip = "10.1.0.10/24".parse().ok();
        h.gateway = "10.1.0.1".parse().ok();
        HostState::apply_to_device_interfaces(d);
    }
    engine.clear_traces();
    assert_eq!(
        engine.run_ping(&mut topo, client, "10.1.0.1".parse().unwrap(), 1).received,
        0,
        "Deleted WLAN frame MUST be dropped by AP and NEVER fall back to VLAN 1!"
    );
    let dropped_on_ap = engine.trace_log.iter().any(|r| {
        r.device_id == ap
            && r.ingress_if == "wlan0"
            && r.dropped_reason.as_deref().is_some_and(|s| s.contains("deleted"))
    });
    assert!(dropped_on_ap, "AP must explicitly drop deleted-WLAN frame");
}

#[test]
fn test_r2_ipv6_fbf_preserves_ingress_vrf_and_mpls_preserves_icmp_embedded_and_ecmp_mpls_labels() {
    // 1. IPv6 FBF preserves `ingress_vrf` for local IP & screen checks while routing transit via `lookup_vrf`
    {
        let mut topo = Topology::new();
        let mut engine = SimEngine::new();
        let pc = topo.add_device(DeviceKind::Pc, [0.0, 0.0]);
        let r1 = topo.add_device(DeviceKind::Router, [100.0, 0.0]);
        let r_alt = topo.add_device(DeviceKind::Router, [220.0, 0.0]);

        topo.connect(pc, "eth0", r1, "ge-0/0/0").unwrap();
        topo.connect(r1, "ge-0/0/1", r_alt, "ge-0/0/0").unwrap();

        setup_pc_v6(&mut topo, pc, "PC6", "2001:db8:1::10/64", Some("2001:db8:1::1"));
        cfg_commit(
            &mut topo,
            &mut engine,
            r_alt,
            &[
                "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:99::2/64",
                "set interfaces lo0 unit 0 family inet6 address 2001:db8:cafe::1/128",
                "set routing-options rib inet6.0 static route 2001:db8:1::/64 next-hop 2001:db8:99::1",
            ],
        );
        cfg_commit(
            &mut topo,
            &mut engine,
            r1,
            &[
                "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:1::1/64",
                "set interfaces ge-0/0/1 unit 0 family inet6 address 2001:db8:99::1/64",
                "set routing-instances FBF6 instance-type forwarding",
                "set routing-instances FBF6 routing-options rib FBF6.inet6.0 static route 2001:db8:cafe::/64 next-hop 2001:db8:99::2",
                "set firewall family inet6 filter FBF6-IN term t1 from destination-address 2001:db8:cafe::/64",
                "set firewall family inet6 filter FBF6-IN term t1 then routing-instance FBF6",
                "set firewall family inet6 filter FBF6-IN term t1 then accept",
                "set firewall family inet6 filter FBF6-IN term t-all then accept",
                "set interfaces ge-0/0/0 unit 0 family inet6 filter input FBF6-IN",
            ],
        );
        // Local IPv6 ping to R1's ge-0/0/0 (2001:db8:1::1) still works AND FBF6-redirected ping to 2001:db8:cafe::1 works!
        assert_eq!(
            engine.run_ping_v6(&mut topo, pc, "2001:db8:1::1".parse().unwrap(), 1).received,
            1
        );
        assert_eq!(
            engine.run_ping_v6(&mut topo, pc, "2001:db8:cafe::1".parse().unwrap(), 1).received,
            1,
            "IPv6 FBF must route transit via lookup_vrf FBF6 without corrupting ingress_vrf"
        );
        let fbf6_tbl = format_routing_table_with_options(&topo.devices[&r1], Some("FBF6.inet6.0"), None, None);
        assert!(
            fbf6_tbl.contains("*[Static/5]"),
            "FBF6 instance-type forwarding IPv6 route must show active (`*`):\n{fbf6_tbl}"
        );
    }

    // 2. Option B per-next-hop distinct MPLS labels across tied `DynamicRoute` ECMP entries
    {
        let mut topo = Topology::new();
        let mut engine = SimEngine::new();
        let src = topo.add_device(DeviceKind::Pc, [0.0, 0.0]);
        let pe = topo.add_device(DeviceKind::Router, [100.0, 0.0]);
        let p1 = topo.add_device(DeviceKind::Router, [220.0, -50.0]);
        let p2 = topo.add_device(DeviceKind::Router, [220.0, 50.0]);

        topo.connect(src, "eth0", pe, "ge-0/0/0").unwrap();
        topo.connect(pe, "ge-0/0/1", p1, "ge-0/0/0").unwrap();
        topo.connect(pe, "ge-0/0/2", p2, "ge-0/0/0").unwrap();
        setup_pc_v4(&mut topo, src, "Src", "10.0.0.10/24", Some("10.0.0.1"));

        cfg_commit(
            &mut topo,
            &mut engine,
            pe,
            &[
                "set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24",
                "set interfaces ge-0/0/1 unit 0 family inet address 10.0.1.1/30",
                "set interfaces ge-0/0/2 unit 0 family inet address 10.0.2.1/30",
                "set policy-options policy-statement LB-ALL then load-balance per-packet",
                "set routing-options forwarding-table export LB-ALL",
            ],
        );
        cfg_commit(
            &mut topo,
            &mut engine,
            p1,
            &["set interfaces ge-0/0/0 unit 0 family inet address 10.0.1.2/30"],
        );
        cfg_commit(
            &mut topo,
            &mut engine,
            p2,
            &["set interfaces ge-0/0/0 unit 0 family inet address 10.0.2.2/30"],
        );

        // Two separate tied BGP DynamicRoute entries with DISTINCT MPLS label stacks (Option B contract!)
        let pe_dev = topo.devices.get_mut(&pe).unwrap();
        pe_dev.dynamic_routes.push(DynamicRoute {
            protocol: RoutingProtocol::Bgp,
            prefix: "198.51.100.0/24".parse().unwrap(),
            next_hop_ip: "10.0.1.2".parse().unwrap(),
            egress_if: "ge-0/0/1".into(),
            preference: 170,
            metric: 0,
            vrf: None,
            mpls_push_labels: vec![300111],
            as_path: vec![65002],
            local_pref: 100,
            med: 0,
            ecmp_next_hops: Vec::new(),
        });
        pe_dev.dynamic_routes.push(DynamicRoute {
            protocol: RoutingProtocol::Bgp,
            prefix: "198.51.100.0/24".parse().unwrap(),
            next_hop_ip: "10.0.2.2".parse().unwrap(),
            egress_if: "ge-0/0/2".into(),
            preference: 170,
            metric: 0,
            vrf: None,
            mpls_push_labels: vec![300222],
            as_path: vec![65002],
            local_pref: 100,
            med: 0,
            ecmp_next_hops: Vec::new(),
        });

        let mut p1_labels = std::collections::BTreeSet::new();
        let mut p2_labels = std::collections::BTreeSet::new();
        for port in 2000u16..2020 {
            engine.clear_traces();
            let _ = engine.probe_service(
                &mut topo,
                src,
                "198.51.100.10".parse().unwrap(),
                ServiceProto::Tcp,
                port,
                "x",
            );
            for r in &engine.trace_log {
                if let Some(top) = r.inbound_frame.mpls_labels.first() {
                    if r.device_id == p1 {
                        p1_labels.insert(top.label);
                    } else if r.device_id == p2 {
                        p2_labels.insert(top.label);
                    }
                }
            }
        }
        assert_eq!(
            p1_labels,
            [300111].into_iter().collect(),
            "ECMP hop P1 must receive strictly its own label 300111: {p1_labels:?}"
        );
        assert_eq!(
            p2_labels,
            [300222].into_iter().collect(),
            "ECMP hop P2 must receive strictly its own label 300222: {p2_labels:?}"
        );
    }

    // 3. MPLS Swap/Pop preserves `icmp_embedded_v4` across label-switched core (P0-3)
    {
        let mut topo = build_lab("jncis-mpls-l3vpn").expect("build mpls l3vpn lab");
        let mut engine = SimEngine::new();
        let ce1 = topo.devices.values().find(|d| d.name == "CE1").unwrap().id;
        let pe1 = topo.devices.values().find(|d| d.name == "PE1").unwrap().id;
        let p2 = topo.devices.values().find(|d| d.name == "P2").unwrap().id;
        let pe2 = topo.devices.values().find(|d| d.name == "PE2").unwrap().id;

        // Add static reject route on CE2 (or TTL expiry at PE2) so ICMP error returns across MPLS Swap/Pop!
        // With TTL=5 from CE1 -> PE1 (5->4) -> P1 (4->3) -> P2 (3->2, PHP Pop) -> PE2 (PopVrf 2->1 -> expires? Wait: 172.16.2.2 is CE2, TTL=5 -> arrives CE2? Let's trace TTL=1..6!)
        engine.clear_traces();
        let tr = engine.run_traceroute(&mut topo, ce1, "172.16.2.2".parse().unwrap(), 8);
        assert!(tr.reached, "L3VPN traceroute must reach CE2: {:?}", tr.hops);
        let saw_embedded_across_mpls = engine.trace_log.iter().any(|r| {
            (r.device_id == p2 || r.device_id == pe1 || r.device_id == pe2)
                && !r.inbound_frame.mpls_labels.is_empty()
                && r.inbound_frame.icmp_embedded_v4.is_some()
        });
        assert!(
            saw_embedded_across_mpls,
            "ICMP TimeExceeded returning over MPLS Swap/Pop must preserve icmp_embedded_v4 metadata"
        );
    }
}

#[test]
fn test_r2_audit_probe_http_dnat_pool_range_multi_client_isolation() {
    // Auditor R2 regression (#127 #4): `probe_http` must match `client_ip` in `dnat_reverse_proto`
    // so two clients hitting a DNAT pool range VIP (`to <end>`) that hash to different backend HTTP
    // servers resolve strictly to their own backend server (not always Client 1's backend!).
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let sw_ext = topo.add_device(DeviceKind::L2Switch, [0.0, 0.0]);
    let srx = topo.add_device(DeviceKind::Srx, [120.0, 0.0]);
    let sw_srv = topo.add_device(DeviceKind::L2Switch, [240.0, 0.0]);
    let srv_a = topo.add_device(DeviceKind::Pc, [360.0, -40.0]);
    let srv_b = topo.add_device(DeviceKind::Pc, [360.0, 40.0]);

    topo.connect(sw_ext, "ge-0/0/0", srx, "ge-0/0/0").unwrap();
    topo.connect(srx, "ge-0/0/1", sw_srv, "ge-0/0/0").unwrap();
    topo.connect(sw_srv, "ge-0/0/1", srv_a, "eth0").unwrap();
    topo.connect(sw_srv, "ge-0/0/2", srv_b, "eth0").unwrap();

    for (srv, name, ip) in [
        (srv_a, "WEB-A", "10.0.10.10/24"),
        (srv_b, "WEB-B", "10.0.10.11/24"),
    ] {
        setup_pc_v4(&mut topo, srv, name, ip, Some("10.0.10.1"));
        topo.devices
            .get_mut(&srv)
            .unwrap()
            .host
            .as_mut()
            .unwrap()
            .services
            .http_enabled = true;
    }

    // Create several external clients until we have two clients whose DNAT range hash selects
    // distinct backends (10.0.10.10 vs 10.0.10.11).
    let mut clients = Vec::new();
    for i in 1u8..=6 {
        let c = topo.add_device(DeviceKind::Pc, [-100.0, f32::from(i) * 20.0]);
        topo.connect(c, "eth0", sw_ext, &format!("ge-0/0/{i}")).unwrap();
        setup_pc_v4(
            &mut topo,
            c,
            &format!("Client-{i}"),
            &format!("198.51.100.{}/24", 10 + i),
            Some("198.51.100.1"),
        );
        clients.push(c);
    }

    cfg_commit(
        &mut topo,
        &mut engine,
        srx,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 198.51.100.1/24",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.0.10.1/24",
            "set security zones security-zone untrust interfaces ge-0/0/0.0",
            "set security zones security-zone dmz interfaces ge-0/0/1.0",
            "set security policies from-zone untrust to-zone dmz policy allow-web match source-address any destination-address any application any",
            "set security policies from-zone untrust to-zone dmz policy allow-web then permit",
            "set security nat destination pool web-pool address 10.0.10.10/32 to 10.0.10.11/32",
            "set security nat destination rule-set rs1 from zone untrust",
            "set security nat destination rule-set rs1 rule r1 match destination-address 198.51.100.100/32",
            "set security nat destination rule-set rs1 rule r1 then destination-nat pool web-pool",
            "set security nat proxy-arp interface ge-0/0/0.0 address 198.51.100.100/32",
        ],
    );

    let vip: Ipv4Addr = "198.51.100.100".parse().unwrap();
    let mut resolved_servers = std::collections::BTreeSet::new();
    for &c in &clients {
        match engine.probe_http(&mut topo, c, vip, 80, "/") {
            junos_core::engine::HttpProbeResult::Reachable { ac_device_id, .. } => {
                resolved_servers.insert(ac_device_id);
            }
            other => panic!("Client {c:?} HTTP probe via DNAT pool range failed: {other:?}"),
        }
    }
    assert!(
        resolved_servers.contains(&srv_a) && resolved_servers.contains(&srv_b),
        "probe_http across DNAT pool range must resolve BOTH WEB-A and WEB-B per client (not collapse to Client 1's server): {resolved_servers:?}"
    );
}

// ============================================================================
// Round 3 (`r3-engine`): live_05 LAG Flow-Hash Load Balancing + Disconnect Failover
// ============================================================================

#[test]
fn test_r3_live_05_lag_multi_member_flow_hash_and_disconnect_failover() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let pc_a = topo.add_device(DeviceKind::Pc, [0.0, 0.0]);
    let sw_els = topo.add_device(DeviceKind::L2Switch, [120.0, 0.0]);
    let sw_leg = topo.add_device(DeviceKind::L2Switch, [260.0, 0.0]);
    let pc_b = topo.add_device(DeviceKind::Pc, [380.0, 0.0]);

    topo.devices.get_mut(&sw_els).unwrap().name = "SW-ELS".into();
    topo.devices.get_mut(&sw_leg).unwrap().name = "SW-LEG".into();

    topo.connect(pc_a, "eth0", sw_els, "ge-0/0/0").unwrap();
    let link_lag_1 = topo.connect(sw_els, "ge-0/0/1", sw_leg, "ge-0/0/1").unwrap();
    let link_lag_2 = topo.connect(sw_els, "ge-0/0/2", sw_leg, "ge-0/0/2").unwrap();
    topo.connect(sw_leg, "ge-0/0/0", pc_b, "eth0").unwrap();
    let _ = link_lag_1;

    setup_pc_v4(&mut topo, pc_a, "PC-A", "10.10.10.10/24", None);
    setup_pc_v4(&mut topo, pc_b, "PC-B", "10.10.10.20/24", None);

    for sw in [sw_els, sw_leg] {
        cfg_commit(
            &mut topo,
            &mut engine,
            sw,
            &[
                "set chassis aggregated-devices ethernet device-count 2",
                "set vlans v10 vlan-id 10",
                "set interfaces ge-0/0/0 unit 0 family ethernet-switching interface-mode access",
                "set interfaces ge-0/0/0 unit 0 family ethernet-switching vlan members v10",
                "set interfaces ge-0/0/1 ether-options 802.3ad ae0",
                "set interfaces ge-0/0/2 ether-options 802.3ad ae0",
                "set interfaces ae0 aggregated-ether-options lacp active",
                "set interfaces ae0 unit 0 family ethernet-switching interface-mode trunk",
                "set interfaces ae0 unit 0 family ethernet-switching vlan members v10",
            ],
        );
    }
    recompute_control_plane(&mut topo);

    // Seed ARP + MAC table via initial ping
    assert_eq!(
        engine.run_ping(&mut topo, pc_a, "10.10.10.20".parse().unwrap(), 1).received,
        1
    );

    // Send 20 varied TCP/UDP flows over the 2-link LACP `ae0`
    engine.clear_traces();
    let dst_ip: Ipv4Addr = "10.10.10.20".parse().unwrap();
    for i in 0u16..20 {
        let proto = if i % 2 == 0 {
            junos_core::ServiceProto::Tcp
        } else {
            junos_core::ServiceProto::Udp
        };
        let dst_port = 5000 + i * 7;
        let res = engine.probe_service(&mut topo, pc_a, dst_ip, proto, dst_port, "lag-hash");
        assert!(
            res.is_ok(),
            "Flow {i} ({proto:?} port {dst_port}) over ae0 must succeed: {res:?}"
        );
    }

    let mut sw_els_egress_counts: std::collections::BTreeMap<String, usize> =
        std::collections::BTreeMap::new();
    for rec in &engine.trace_log {
        if rec.device_id == sw_els && rec.ingress_if == "ge-0/0/0" {
            for (oif, _) in &rec.outputs {
                *sw_els_egress_counts.entry(oif.clone()).or_insert(0) += 1;
            }
        }
    }
    let cnt1 = sw_els_egress_counts.get("ge-0/0/1").copied().unwrap_or(0);
    let cnt2 = sw_els_egress_counts.get("ge-0/0/2").copied().unwrap_or(0);
    assert!(
        cnt1 > 0 && cnt2 > 0,
        "2-link LACP ae0 must flow-hash across BOTH ge-0/0/1 ({cnt1}) and ge-0/0/2 ({cnt2}): {sw_els_egress_counts:?}"
    );

    // Disconnect 1 member (`link_lag_2` = ge-0/0/2) and verify 0-loss failover onto ge-0/0/1!
    topo.disconnect(link_lag_2);
    engine.clear_traces();
    let failover_ping = engine.run_ping(&mut topo, pc_a, dst_ip, 4);
    assert_eq!(
        failover_ping.received, 4,
        "Disconnecting 1 LAG member must fail over cleanly with 0 packet loss: {:?}",
        failover_ping.lines
    );
    for i in 0u16..8 {
        assert!(
            engine
                .probe_service(
                    &mut topo,
                    pc_a,
                    dst_ip,
                    junos_core::ServiceProto::Tcp,
                    6000 + i,
                    "failover"
                )
                .is_ok(),
            "TCP flow {i} must succeed with 0 loss after 1 LAG link disconnect"
        );
    }
    let used_after_disconnect: std::collections::BTreeSet<String> = engine
        .trace_log
        .iter()
        .filter(|r| r.device_id == sw_els && r.ingress_if == "ge-0/0/0")
        .flat_map(|r| r.outputs.iter().map(|(oif, _)| oif.clone()))
        .collect();
    assert_eq!(
        used_after_disconnect,
        std::collections::BTreeSet::from(["ge-0/0/1".to_string()]),
        "After disconnecting ge-0/0/2, all LAG egress must use ge-0/0/1 only"
    );
}

// ============================================================================
// Round 3 (`r3-engine`): live_23 & live_25 Multi-Hop WAN IPsec ESP Transit,
// Intermediate ESP Filter Block & Encryption-Side Outbound EspHeader Trace
// ============================================================================

#[test]
fn test_r3_live_23_and_25_multihop_wan_ipsec_esp_routing_filter_and_outbound_trace() {
    // Part A: Built-in `jncis-sec-ipsec-vpn` lab (direct-connected) passes 100% AND
    // encrypting gateway SRX-HQ's own outbound trace visibly carries EspHeader + protocol == 50!
    {
        let mut lab_topo = junos_core::labs::build_lab("jncis-sec-ipsec-vpn").unwrap();
        let mut lab_engine = SimEngine::new();
        let report = junos_core::labs::verify_lab("jncis-sec-ipsec-vpn", &mut lab_topo, &mut lab_engine);
        assert!(
            report.checks.iter().all(|c| c.passed),
            "jncis-sec-ipsec-vpn lab checks must all pass: {report:?}"
        );
        let srx_hq = lab_topo
            .devices
            .values()
            .find(|d| d.name == "SRX-HQ")
            .unwrap()
            .id;
        let expected_spi = junos_core::engine::compute_esp_spi("vpn-branch", true);
        let hq_out_esp = lab_engine.trace_log.iter().find_map(|r| {
            if r.device_id != srx_hq {
                return None;
            }
            r.outputs.iter().find_map(|(_, f)| {
                let is_proto_50 = matches!(&f.payload, L2Payload::Ipv4(ip) if ip.protocol == 50);
                if is_proto_50 {
                    f.esp.clone()
                } else {
                    None
                }
            })
        });
        let esp = hq_out_esp.expect(
            "live_25: SRX-HQ's own outbound PacketTraceRecord.outputs MUST carry EspHeader & ip.protocol == 50",
        );
        assert_eq!(
            esp.spi, expected_spi,
            "Outbound ESP SPI must match deterministic FNV-1a SPI"
        );
        // Finding #5 regression: `show security ipsec statistics` must report non-zero encrypted & decrypted counts on st0.x
        let stats_hq = op(
            &mut lab_topo,
            &mut lab_engine,
            srx_hq,
            "show security ipsec statistics",
        );
        let parse_stat = |out: &str, prefix: &str| -> u64 {
            out.lines()
                .find_map(|l| l.trim().strip_prefix(prefix))
                .and_then(|v| v.trim().parse::<u64>().ok())
                .unwrap_or(0)
        };
        assert!(
            parse_stat(&stats_hq, "ESP packets encrypted:") >= 1
                && parse_stat(&stats_hq, "ESP packets decrypted:") >= 1,
            "show security ipsec statistics on SRX-HQ must report non-zero encrypted and decrypted packets:\n{stats_hq}"
        );
    }

    // Part B: Multi-hop WAN IPsec (`PC-A -- SRX-A -- R-ISP -- SRX-B -- PC-B`)
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let pc_a = topo.add_device(DeviceKind::Pc, [0.0, 0.0]);
    let srx_a = topo.add_device(DeviceKind::Srx, [120.0, 0.0]);
    let r_isp = topo.add_device(DeviceKind::Router, [240.0, 0.0]);
    let srx_b = topo.add_device(DeviceKind::Srx, [360.0, 0.0]);
    let pc_b = topo.add_device(DeviceKind::Pc, [480.0, 0.0]);

    topo.devices.get_mut(&srx_a).unwrap().name = "SRX-A".into();
    topo.devices.get_mut(&r_isp).unwrap().name = "R-ISP".into();
    topo.devices.get_mut(&srx_b).unwrap().name = "SRX-B".into();

    topo.connect(pc_a, "eth0", srx_a, "ge-0/0/0").unwrap();
    topo.connect(srx_a, "ge-0/0/1", r_isp, "ge-0/0/0").unwrap();
    topo.connect(r_isp, "ge-0/0/1", srx_b, "ge-0/0/1").unwrap();
    topo.connect(srx_b, "ge-0/0/0", pc_b, "eth0").unwrap();

    setup_pc_v4(&mut topo, pc_a, "PC-A", "10.10.0.10/24", Some("10.10.0.1"));
    setup_pc_v4(&mut topo, pc_b, "PC-B", "10.20.0.10/24", Some("10.20.0.1"));

    // R-ISP ONLY knows public WAN subnets (ZERO knowledge of 10.10.0.0/24 or 10.20.0.0/24!)
    cfg_commit(
        &mut topo,
        &mut engine,
        r_isp,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 203.0.113.2/30",
            "set interfaces ge-0/0/1 unit 0 family inet address 198.51.100.2/30",
        ],
    );
    cfg_commit(
        &mut topo,
        &mut engine,
        srx_a,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.10.0.1/24",
            "set interfaces ge-0/0/1 unit 0 family inet address 203.0.113.1/30",
            "set interfaces st0 unit 0 family inet",
            "set routing-options static route 0.0.0.0/0 next-hop 203.0.113.2",
            "set routing-options static route 10.20.0.0/24 next-hop st0.0",
            "set security zones security-zone trust interfaces ge-0/0/0.0",
            "set security zones security-zone untrust interfaces ge-0/0/1.0 host-inbound-traffic system-services ike",
            "set security zones security-zone vpn interfaces st0.0",
            "set security policies from-zone trust to-zone vpn policy p-out match source-address any destination-address any application any",
            "set security policies from-zone trust to-zone vpn policy p-out then permit",
            "set security policies from-zone vpn to-zone trust policy p-in match source-address any destination-address any application any",
            "set security policies from-zone vpn to-zone trust policy p-in then permit",
            "set security ike policy ike-p proposal-set standard",
            "set security ike policy ike-p pre-shared-key ascii-text MultiHopKey!",
            "set security ike gateway gw-b ike-policy ike-p",
            "set security ike gateway gw-b address 198.51.100.1",
            "set security ike gateway gw-b external-interface ge-0/0/1.0",
            "set security ipsec policy ipsec-p proposal-set standard",
            "set security ipsec vpn vpn-to-b bind-interface st0.0",
            "set security ipsec vpn vpn-to-b ike gateway gw-b",
            "set security ipsec vpn vpn-to-b ike ipsec-policy ipsec-p",
        ],
    );
    cfg_commit(
        &mut topo,
        &mut engine,
        srx_b,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.20.0.1/24",
            "set interfaces ge-0/0/1 unit 0 family inet address 198.51.100.1/30",
            "set interfaces st0 unit 0 family inet",
            "set routing-options static route 0.0.0.0/0 next-hop 198.51.100.2",
            "set routing-options static route 10.10.0.0/24 next-hop st0.0",
            "set security zones security-zone trust interfaces ge-0/0/0.0",
            "set security zones security-zone untrust interfaces ge-0/0/1.0 host-inbound-traffic system-services ike",
            "set security zones security-zone vpn interfaces st0.0",
            "set security policies from-zone trust to-zone vpn policy p-out match source-address any destination-address any application any",
            "set security policies from-zone trust to-zone vpn policy p-out then permit",
            "set security policies from-zone vpn to-zone trust policy p-in match source-address any destination-address any application any",
            "set security policies from-zone vpn to-zone trust policy p-in then permit",
            "set security ike policy ike-p proposal-set standard",
            "set security ike policy ike-p pre-shared-key ascii-text MultiHopKey!",
            "set security ike gateway gw-a ike-policy ike-p",
            "set security ike gateway gw-a address 203.0.113.1",
            "set security ike gateway gw-a external-interface ge-0/0/1.0",
            "set security ipsec policy ipsec-p proposal-set standard",
            "set security ipsec vpn vpn-to-a bind-interface st0.0",
            "set security ipsec vpn vpn-to-a ike gateway gw-a",
            "set security ipsec vpn vpn-to-a ike ipsec-policy ipsec-p",
        ],
    );

    engine.clear_traces();
    let ping = engine.run_ping(&mut topo, pc_a, "10.20.0.10".parse().unwrap(), 2);
    assert_eq!(
        ping.received, 2,
        "Multi-hop IPsec VPN across R-ISP must pass 2/2 pings: {:?}",
        ping.lines
    );

    // 1. Verify R-ISP actually received, traced, decremented TTL 64->63 on, and forwarded real ESP (proto 50)!
    // (Packet 1 triggers real WAN ARP on R-ISP; once resolved, Packet 2 has both inbound ESP ttl=64 and outbound ESP ttl=63 on the same hop record.)
    let isp_forwarded_esp = engine.trace_log.iter().any(|r| {
        r.device_id == r_isp
            && r.inbound_frame.esp.is_some()
            && matches!(
                &r.inbound_frame.payload,
                L2Payload::Ipv4(ip)
                    if ip.protocol == 50
                        && ip.ttl == 64
                        && ip.src_ip == "203.0.113.1".parse::<Ipv4Addr>().unwrap()
                        && ip.dst_ip == "198.51.100.1".parse::<Ipv4Addr>().unwrap()
            )
            && r.outputs.iter().any(|(oif, f)| {
                oif == "ge-0/0/1"
                    && f.esp.is_some()
                    && matches!(&f.payload, L2Payload::Ipv4(ip) if ip.protocol == 50 && ip.ttl == 63)
            })
    });
    assert!(
        isp_forwarded_esp,
        "live_23: R-ISP MUST appear in trace_log routing real outer IPv4 ESP (proto=50, TTL 64->63) out ge-0/0/1!"
    );

    // 2. Verify SRX-A's own outbound trace carries EspHeader + protocol == 50 + deterministic FNV-1a SPI
    // directly alongside the plaintext inbound frame on the encrypting hop!
    let srx_a_expected_spi = junos_core::engine::compute_esp_spi("vpn-to-b", true);
    let srx_a_out_esp = engine.trace_log.iter().find_map(|r| {
        if r.device_id != srx_a || r.ingress_if != "ge-0/0/0" {
            return None;
        }
        r.outputs.iter().find_map(|(oif, f)| {
            if oif == "ge-0/0/1"
                && matches!(&f.payload, L2Payload::Ipv4(ip) if ip.protocol == 50)
            {
                f.esp.clone()
            } else {
                None
            }
        })
    });
    let esp_a = srx_a_out_esp.expect("live_25: SRX-A encrypting hop outbound trace must carry EspHeader");
    assert_eq!(esp_a.spi, srx_a_expected_spi);
    assert_eq!(esp_a.encryption, "aes-256-cbc");
    assert_eq!(esp_a.authentication, "hmac-sha-256-128");

    // 3. Verify SRX-B recorded ESP decryption on ge-0/0/1 and injected decrypted packet into st0.0!
    assert!(
        engine.trace_log.iter().any(|r| {
            r.device_id == srx_b
                && r.ingress_if == "ge-0/0/1"
                && r.decisions.iter().any(|d| d.contains("IPsec ESP decrypt"))
        }),
        "SRX-B must log IPsec ESP decrypt on WAN ingress ge-0/0/1"
    );
    assert!(
        engine
            .trace_log
            .iter()
            .any(|r| r.device_id == srx_b && r.ingress_if == "st0.0"),
        "SRX-B must inject decrypted inner packet into st0.0"
    );
    let stats_a = op(&mut topo, &mut engine, srx_a, "show security ipsec statistics");
    let enc_a = stats_a
        .lines()
        .find_map(|l| l.trim().strip_prefix("ESP packets encrypted:"))
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(0);
    let dec_a = stats_a
        .lines()
        .find_map(|l| l.trim().strip_prefix("ESP packets decrypted:"))
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(0);
    assert!(
        enc_a >= 2 && dec_a >= 2,
        "Multi-hop st0.0 IPsec statistics on SRX-A must count >=2 encrypted & decrypted packets:\n{stats_a}"
    );

    // 4. Configure `from protocol esp then discard` on R-ISP -> MUST genuinely block the tunnel!
    cfg_commit(
        &mut topo,
        &mut engine,
        r_isp,
        &[
            "set firewall family inet filter BLOCK-ESP term drop-esp from protocol esp",
            "set firewall family inet filter BLOCK-ESP term drop-esp then log",
            "set firewall family inet filter BLOCK-ESP term drop-esp then discard",
            "set firewall family inet filter BLOCK-ESP term allow-rest then accept",
            "set interfaces ge-0/0/0 unit 0 family inet filter input BLOCK-ESP",
        ],
    );
    engine.clear_traces();
    let blocked = engine.run_ping(&mut topo, pc_a, "10.20.0.10".parse().unwrap(), 2);
    assert_eq!(
        blocked.received, 0,
        "R-ISP `from protocol esp then discard` MUST block multi-hop IPsec tunnel: {:?}",
        blocked.lines
    );
    assert!(
        engine.trace_log.iter().any(|r| {
            r.device_id == r_isp
                && r.dropped_reason
                    .as_deref()
                    .is_some_and(|d| d.contains("BLOCK-ESP") && d.contains("Discard"))
        }),
        "R-ISP trace_log must record BLOCK-ESP Discard drop"
    );
    assert!(
        topo.devices[&r_isp]
            .security
            .security_logs
            .iter()
            .any(|l| l.contains("FW_LOG") && l.contains("BLOCK-ESP") && l.contains("proto=esp")),
        "Firewall `then log` must write clean FW_LOG entry with proto=esp: {:?}",
        topo.devices[&r_isp].security.security_logs
    );

    // 5. Remove BLOCK-ESP filter -> tunnel recovers immediately!
    cfg_commit(
        &mut topo,
        &mut engine,
        r_isp,
        &["delete interfaces ge-0/0/0 unit 0 family inet filter input"],
    );
    assert_eq!(
        engine.run_ping(&mut topo, pc_a, "10.20.0.10".parse().unwrap(), 1).received,
        1,
        "Removing R-ISP ESP discard filter must restore multi-hop IPsec"
    );
}

// ============================================================================
// Round 3 (`r3-engine`): P0-8 ECMP BGP-over-LDP `show route` & `forwarding-table`
// ============================================================================

#[test]
fn test_r3_p0_8_ecmp_bgp_over_ldp_show_route_and_forwarding_table_multipath() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let pe0 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    let p1 = topo.add_device(DeviceKind::Router, [120.0, -60.0]);
    let p2 = topo.add_device(DeviceKind::Router, [120.0, 60.0]);
    let pe2 = topo.add_device(DeviceKind::Router, [240.0, -60.0]);
    let pe3 = topo.add_device(DeviceKind::Router, [240.0, 60.0]);

    topo.connect(pe0, "ge-0/0/0", p1, "ge-0/0/0").unwrap();
    topo.connect(pe0, "ge-0/0/1", p2, "ge-0/0/0").unwrap();
    topo.connect(p1, "ge-0/0/1", pe2, "ge-0/0/0").unwrap();
    topo.connect(p2, "ge-0/0/1", pe3, "ge-0/0/0").unwrap();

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
    let bgp_routes: Vec<_> = pe0_dev
        .dynamic_routes
        .iter()
        .filter(|r| {
            r.protocol == RoutingProtocol::Bgp
                && r.prefix == "198.51.200.0/24".parse().unwrap()
        })
        .collect();
    assert_eq!(
        bgp_routes.len(),
        2,
        "Expected 2 distinct BGP-over-LDP DynamicRoute entries with separate Push stacks: {bgp_routes:?}"
    );
    let lbl_0 = bgp_routes[0].mpls_push_labels[0];
    let lbl_1 = bgp_routes[1].mpls_push_labels[0];
    assert_ne!(lbl_0, lbl_1, "PE2 and PE3 LDP transport labels must differ");

    let rt = format_routing_table_with_options(pe0_dev, Some("inet.0"), Some("198.51.200.0/24"), None);
    let fib =
        format_forwarding_table_with_options(pe0_dev, Some("inet.0"), Some("198.51.200.0/24"), None);

    for (label, text) in [("show route", &rt), ("show route forwarding-table", &fib)] {
        assert!(
            text.contains(&format!("Push {lbl_0}")) && text.contains(&format!("Push {lbl_1}")),
            "{label} MUST display BOTH tied ECMP BGP-over-LDP Push labels ({lbl_0} and {lbl_1}):\n{text}"
        );
        assert!(
            text.contains("> to 10.0.1.2 via ge-0/0/0") && text.contains("> to 10.0.2.2 via ge-0/0/1"),
            "{label} MUST mark BOTH tied ECMP paths active (`>`):\n{text}"
        );
    }

    // Without forwarding-table load-balance export, only 1 path is active in forwarding-table
    cfg_commit(
        &mut topo,
        &mut engine,
        pe0,
        &["delete routing-options forwarding-table export LB-ALL"],
    );
    let fib_no_ecmp = format_forwarding_table_with_options(
        &topo.devices[&pe0],
        Some("inet.0"),
        Some("198.51.200.0/24"),
        None,
    );
    let active_hop_lines = fib_no_ecmp
        .lines()
        .filter(|l| l.trim_start().starts_with("> to "))
        .count();
    assert_eq!(
        active_hop_lines, 1,
        "Without forwarding-table ECMP policy, forwarding-table must show only 1 active path:\n{fib_no_ecmp}"
    );
}

// ============================================================================
// Round 3 (`r3-engine`): Advanced `ping` Options (`do-not-fragment`/MTU,
// `interface`, `tos`/`dscp`, `bypass-routing`)
// ============================================================================

#[test]
fn test_r3_ping_advanced_options_df_mtu_tos_interface_and_bypass_routing() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let pc_a = topo.add_device(DeviceKind::Pc, [0.0, 0.0]);
    let r1 = topo.add_device(DeviceKind::Router, [120.0, 0.0]);
    let r2 = topo.add_device(DeviceKind::Router, [240.0, 0.0]);
    let pc_b = topo.add_device(DeviceKind::Pc, [360.0, 0.0]);

    topo.connect(pc_a, "eth0", r1, "ge-0/0/0").unwrap();
    topo.connect(r1, "ge-0/0/1", r2, "ge-0/0/0").unwrap();
    topo.connect(r2, "ge-0/0/1", pc_b, "eth0").unwrap();

    setup_pc_v4(&mut topo, pc_a, "PC-A", "10.0.1.10/24", Some("10.0.1.1"));
    setup_pc_v4(&mut topo, pc_b, "PC-B", "10.0.2.10/24", Some("10.0.2.1"));

    cfg_commit(
        &mut topo,
        &mut engine,
        r1,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.1.1/24",
            "set interfaces ge-0/0/1 mtu 1400",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.0.12.1/30",
            "set routing-options static route 10.0.2.0/24 next-hop 10.0.12.2",
        ],
    );
    cfg_commit(
        &mut topo,
        &mut engine,
        r2,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.12.2/30",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.0.2.1/24",
            "set routing-options static route 10.0.1.0/24 next-hop 10.0.12.1",
        ],
    );

    // 1. DF ping exceeding transit router R1 ge-0/0/1 MTU (1400): 1380 + 28 = 1408 > 1400 -> ICMP type 3 code 4!
    engine.clear_traces();
    let df_opts = junos_core::engine::PingOptions {
        count: 1,
        ttl: 64,
        data_bytes: Some(1380),
        do_not_fragment: true,
        ..Default::default()
    };
    let df_fail =
        engine.run_ping_with_options(&mut topo, pc_a, "10.0.2.10".parse().unwrap(), &df_opts);
    assert_eq!(df_fail.received, 0, "DF ping exceeding MTU 1400 must fail");
    assert!(
        df_fail
            .lines
            .iter()
            .any(|l| l.contains("Frag needed and DF set (ICMP type 3, code 4)")),
        "DF MTU failure must report ICMP type 3 code 4: {:?}",
        df_fail.lines
    );
    assert!(
        engine.trace_log.iter().any(|r| {
            r.device_id == r1
                && r.outputs.iter().any(|(_, f)| {
                    f.icmp_code == Some(4)
                        && f.icmp_embedded_v4.is_some()
                        && matches!(
                            &f.payload,
                            L2Payload::Ipv4(ip)
                                if matches!(ip.payload, L3Payload::Icmp(IcmpPacket::DestUnreachable))
                        )
                })
        }),
        "R1 must emit ICMPv4 DestUnreachable with icmp_code=Some(4) and icmp_embedded_v4"
    );

    // 2. DF ping fitting within MTU 1400 (1372 + 28 = 1400) with ToS=0xb8 (DSCP=46 EF) succeeds & preserves DSCP!
    engine.clear_traces();
    let ok_opts = junos_core::engine::PingOptions {
        count: 1,
        ttl: 64,
        data_bytes: Some(1372),
        do_not_fragment: true,
        tos: Some(0xb8),
        ..Default::default()
    };
    let df_ok =
        engine.run_ping_with_options(&mut topo, pc_a, "10.0.2.10".parse().unwrap(), &ok_opts);
    assert_eq!(
        df_ok.received, 1,
        "DF ping fitting MTU 1400 (1372+28=1400) must succeed: {:?}",
        df_ok.lines
    );
    assert!(
        engine
            .trace_log
            .iter()
            .any(|r| r.device_id == pc_b && r.inbound_frame.df && r.inbound_frame.dscp == 46),
        "PC-B must receive frame with df=true and dscp=46 (ToS 0xb8 >> 2)"
    );

    // 3. Default 1500 MTU enforcement with DF=true on unconfigured-MTU interface (1480 + 28 = 1508 > 1500)
    let df_default_fail = engine.run_ping_with_options(
        &mut topo,
        pc_a,
        "10.0.1.1".parse().unwrap(),
        &junos_core::engine::PingOptions {
            count: 1,
            ttl: 64,
            data_bytes: Some(1480),
            do_not_fragment: true,
            ..Default::default()
        },
    );
    assert_eq!(df_default_fail.received, 0);
    assert!(
        df_default_fail
            .lines
            .iter()
            .any(|l| l.contains("exceeds MTU (1500)")),
        "DF ping > 1500B on default-MTU interface must fail locally: {:?}",
        df_default_fail.lines
    );

    // 4. `bypass_routing: true` succeeds for direct subnet and rejects remote routed subnet
    let bypass_direct = engine.run_ping_with_options(
        &mut topo,
        pc_a,
        "10.0.1.1".parse().unwrap(),
        &junos_core::engine::PingOptions {
            count: 1,
            ttl: 64,
            bypass_routing: true,
            ..Default::default()
        },
    );
    assert_eq!(bypass_direct.received, 1);
    let bypass_remote = engine.run_ping_with_options(
        &mut topo,
        pc_a,
        "10.0.2.10".parse().unwrap(),
        &junos_core::engine::PingOptions {
            count: 1,
            ttl: 64,
            bypass_routing: true,
            ..Default::default()
        },
    );
    assert_eq!(bypass_remote.received, 0);
    assert!(
        bypass_remote
            .lines
            .iter()
            .any(|l| l.contains("bypass-routing")),
        "bypass-routing to non-direct subnet must fail cleanly: {:?}",
        bypass_remote.lines
    );

    // 5. `egress_interface` option forces egress interface on R1
    let if_ping = engine.run_ping_with_options(
        &mut topo,
        r1,
        "10.0.1.10".parse().unwrap(),
        &junos_core::engine::PingOptions {
            count: 1,
            ttl: 64,
            egress_interface: Some("ge-0/0/0".into()),
            ..Default::default()
        },
    );
    assert_eq!(if_ping.received, 1);

    // 6. PC command `ping -f -l 1380 -n 1 10.0.2.10` triggers Fragmentation Needed
    let pc_cmd_out =
        junos_core::execute_pc_command(&mut topo, &mut engine, pc_a, "ping -f -l 1380 -n 1 10.0.2.10");
    assert!(
        pc_cmd_out.contains("Frag needed and DF set"),
        "PC ping -f exceeding transit MTU must report Frag needed: {pc_cmd_out}"
    );
}

// ============================================================================
// Round 3 Integration Glue Tests (`integrator-5`)
// ============================================================================

#[test]
fn test_r3_glue_cli_ping_transit_mtu_df_and_dscp_icmp_code_firewall_e2e() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    let r2 = topo.add_device(DeviceKind::Router, [150.0, 0.0]);
    let r3 = topo.add_device(DeviceKind::Router, [300.0, 0.0]);
    topo.connect(r1, "ge-0/0/0", r2, "ge-0/0/0").unwrap();
    topo.connect(r2, "ge-0/0/1", r3, "ge-0/0/0").unwrap();

    // R1 has standard 1500B MTU; R2->R3 egress link has smaller MTU 1200B.
    cfg_commit(
        &mut topo,
        &mut engine,
        r1,
        &[
            "set system host-name R1",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.12.1/30",
            "set routing-options static route 10.0.23.0/30 next-hop 10.0.12.2",
        ],
    );
    cfg_commit(
        &mut topo,
        &mut engine,
        r2,
        &[
            "set system host-name R2",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.12.2/30",
            "set interfaces ge-0/0/1 mtu 1200",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.0.23.1/30",
        ],
    );
    cfg_commit(
        &mut topo,
        &mut engine,
        r3,
        &[
            "set system host-name R3",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.23.2/30",
            "set routing-options static route 10.0.12.0/30 next-hop 10.0.23.1",
        ],
    );

    // 1. Glue #2: Junos CLI `ping ... do-not-fragment` hitting smaller MTU on transit hop R2
    // must return ICMP Type 3 Code 4 ("Frag needed and DF set") end-to-end to the CLI!
    let df_transit = op(
        &mut topo,
        &mut engine,
        r1,
        "ping 10.0.23.2 count 1 size 1300 do-not-fragment",
    );
    assert!(
        df_transit.contains("Frag needed and DF set (ICMP type 3, code 4)")
            && df_transit.contains("100% packet loss"),
        "CLI ping do-not-fragment exceeding transit R2 MTU 1200 must return ICMP Type 3 Code 4:\n{df_transit}"
    );
    let df_fits = op(
        &mut topo,
        &mut engine,
        r1,
        "ping 10.0.23.2 count 1 size 1100 do-not-fragment",
    );
    assert!(
        df_fits.contains("1 packets received"),
        "CLI ping do-not-fragment within transit MTU 1200 must succeed:\n{df_fits}"
    );

    // `bypass-routing` fails for multi-hop target, succeeds for direct neighbor
    let bypass_far = op(
        &mut topo,
        &mut engine,
        r1,
        "ping 10.0.23.2 count 1 bypass-routing",
    );
    assert!(
        bypass_far.contains("bypass-routing") && bypass_far.contains("100% packet loss"),
        "CLI ping bypass-routing to non-direct target must fail:\n{bypass_far}"
    );
    let bypass_direct = op(
        &mut topo,
        &mut engine,
        r1,
        "ping 10.0.12.2 count 1 bypass-routing",
    );
    assert!(
        bypass_direct.contains("1 packets received"),
        "CLI ping bypass-routing to direct neighbor must succeed:\n{bypass_direct}"
    );

    // 2. Glue #3: Firewall `from dscp ef` on transit R2 drops `ping ... tos 184` (DSCP 46 = EF)
    // while allowing `ping ... tos 0` (DSCP 0 = BE).
    cfg_commit(
        &mut topo,
        &mut engine,
        r2,
        &[
            "set firewall family inet filter DSCP-GUARD term drop-ef from dscp ef",
            "set firewall family inet filter DSCP-GUARD term drop-ef then count DROP-EF",
            "set firewall family inet filter DSCP-GUARD term drop-ef then discard",
            "set firewall family inet filter DSCP-GUARD term allow-rest then accept",
            "set interfaces ge-0/0/0 unit 0 family inet filter input DSCP-GUARD",
        ],
    );
    let ef_drop = op(&mut topo, &mut engine, r1, "ping 10.0.23.2 count 1 tos 184");
    assert!(
        ef_drop.contains("0 packets received") && ef_drop.contains("100% packet loss"),
        "ping tos 184 (DSCP EF) must be discarded by R2 `from dscp ef` filter:\n{ef_drop}"
    );
    let r2_cnt = topo.devices[&r2]
        .firewall_counters
        .get("DROP-EF")
        .copied()
        .unwrap_or(0);
    assert_eq!(r2_cnt, 1, "DROP-EF counter must record exactly 1 discarded EF packet");

    let be_pass = op(&mut topo, &mut engine, r1, "ping 10.0.23.2 count 1 tos 0");
    assert!(
        be_pass.contains("1 packets received"),
        "ping tos 0 (DSCP BE) must pass R2 `from dscp ef` filter:\n{be_pass}"
    );

    // 3. Glue #3: Firewall `from icmp-code fragmentation-needed` (code 4) on R1 ingress
    // catches the ICMP Type 3 Code 4 error returned by transit R2!
    cfg_commit(
        &mut topo,
        &mut engine,
        r1,
        &[
            "set firewall family inet filter ICMP-CODE-FLT term drop-frag from protocol icmp",
            "set firewall family inet filter ICMP-CODE-FLT term drop-frag from icmp-code fragmentation-needed",
            "set firewall family inet filter ICMP-CODE-FLT term drop-frag then count DROP-FRAG",
            "set firewall family inet filter ICMP-CODE-FLT term drop-frag then discard",
            "set firewall family inet filter ICMP-CODE-FLT term allow-rest then accept",
            "set interfaces ge-0/0/0 unit 0 family inet filter input ICMP-CODE-FLT",
        ],
    );
    let blocked_frag = op(
        &mut topo,
        &mut engine,
        r1,
        "ping 10.0.23.2 count 1 size 1300 do-not-fragment",
    );
    assert!(
        !blocked_frag.contains("Frag needed and DF set") && blocked_frag.contains("Request timeout"),
        "R1 `from icmp-code fragmentation-needed` must block ICMP Type 3 Code 4 reply:\n{blocked_frag}"
    );
    let frag_cnt = topo.devices[&r1]
        .firewall_counters
        .get("DROP-FRAG")
        .copied()
        .unwrap_or(0);
    assert_eq!(frag_cnt, 1, "DROP-FRAG counter must match ICMP code 4 packet");
    // Normal Echo Reply (ICMP code 0) must still pass!
    let normal_ok = op(&mut topo, &mut engine, r1, "ping 10.0.23.2 count 1");
    assert!(
        normal_ok.contains("1 packets received"),
        "Normal ICMP Echo Reply (code 0) must pass `from icmp-code fragmentation-needed`:\n{normal_ok}"
    );
}

#[test]
fn test_r3_glue_policy_based_ipsec_multihop_esp_spi_and_junos_host_e2e() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let pc_a = topo.add_device(DeviceKind::Pc, [0.0, 0.0]);
    let srx_a = topo.add_device(DeviceKind::Srx, [120.0, 0.0]);
    let r_isp = topo.add_device(DeviceKind::Router, [240.0, 0.0]);
    let srx_b = topo.add_device(DeviceKind::Srx, [360.0, 0.0]);
    let pc_b = topo.add_device(DeviceKind::Pc, [480.0, 0.0]);
    let pc_guest = topo.add_device(DeviceKind::Pc, [0.0, 120.0]);
    let sw_lan = topo.add_device(DeviceKind::L2Switch, [60.0, 60.0]);

    // Topology: PC-A & PC-GUEST -- SW-LAN -- SRX-A -- R-ISP -- SRX-B -- PC-B (NO st0 interfaces!)
    topo.connect(pc_a, "eth0", sw_lan, "ge-0/0/1").unwrap();
    topo.connect(pc_guest, "eth0", sw_lan, "ge-0/0/2").unwrap();
    topo.connect(sw_lan, "ge-0/0/0", srx_a, "ge-0/0/1").unwrap();
    topo.connect(srx_a, "ge-0/0/0", r_isp, "ge-0/0/0").unwrap();
    topo.connect(r_isp, "ge-0/0/1", srx_b, "ge-0/0/0").unwrap();
    topo.connect(srx_b, "ge-0/0/1", pc_b, "eth0").unwrap();

    setup_pc_v4(&mut topo, pc_a, "PC-A", "10.1.0.10/24", Some("10.1.0.1"));
    setup_pc_v4(&mut topo, pc_guest, "PC-GUEST", "10.1.0.20/24", Some("10.1.0.1"));
    setup_pc_v4(&mut topo, pc_b, "PC-B", "10.2.0.10/24", Some("10.2.0.1"));
    setup_pc_v6(&mut topo, pc_a, "PC-A", "2001:db8:1::10/64", Some("2001:db8:1::1"));
    setup_pc_v6(&mut topo, pc_guest, "PC-GUEST", "2001:db8:1::20/64", Some("2001:db8:1::1"));

    // R-ISP knows ONLY the WAN subnets (203.0.113.0/30 & 198.51.100.0/30) — ZERO routes to 10.1/10.2 LANs!
    cfg_commit(
        &mut topo,
        &mut engine,
        r_isp,
        &[
            "set system host-name R-ISP",
            "set interfaces ge-0/0/0 unit 0 family inet address 203.0.113.2/30",
            "set interfaces ge-0/0/1 unit 0 family inet address 198.51.100.1/30",
        ],
    );

    // SRX-A: Policy-based IPsec VPN `vpn-to-b` (NO `st0.x`!) + `junos-host` management policy
    cfg_commit(
        &mut topo,
        &mut engine,
        srx_a,
        &[
            "set system host-name SRX-A",
            "set system services ssh",
            "set interfaces ge-0/0/0 unit 0 family inet address 203.0.113.1/30",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.1.0.1/24",
            "set interfaces ge-0/0/1 unit 0 family inet6 address 2001:db8:1::1/64",
            "set routing-options static route 0.0.0.0/0 next-hop 203.0.113.2",
            "set security ike policy ike-pol mode main",
            "set security ike policy ike-pol proposal-set standard",
            "set security ike policy ike-pol pre-shared-key ascii-text srx-policy-psk",
            "set security ike gateway gw-b ike-policy ike-pol",
            "set security ike gateway gw-b address 198.51.100.2",
            "set security ike gateway gw-b external-interface ge-0/0/0.0",
            "set security ipsec policy ipsec-pol proposal-set standard",
            "set security ipsec vpn vpn-to-b ike gateway gw-b",
            "set security ipsec vpn vpn-to-b ike ipsec-policy ipsec-pol",
            "set security address-book global address net-a 10.1.0.0/24",
            "set security address-book global address net-b 10.2.0.0/24",
            "set security address-book global address admin-v4 10.1.0.10/32",
            "set security address-book global address admin-v6 2001:db8:1::10/128",
            "set security zones security-zone trust interfaces ge-0/0/1.0 host-inbound-traffic system-services ping",
            "set security zones security-zone trust interfaces ge-0/0/1.0 host-inbound-traffic system-services ssh",
            "set security zones security-zone untrust interfaces ge-0/0/0.0 host-inbound-traffic system-services ike",
            "set security policies from-zone trust to-zone untrust policy allow-vpn-out match source-address net-a destination-address net-b application any",
            "set security policies from-zone trust to-zone untrust policy allow-vpn-out then permit tunnel ipsec-vpn vpn-to-b pair-policy allow-vpn-in",
            "set security policies from-zone untrust to-zone trust policy allow-vpn-in match source-address net-b destination-address net-a application any",
            "set security policies from-zone untrust to-zone trust policy allow-vpn-in then permit tunnel ipsec-vpn vpn-to-b pair-policy allow-vpn-out",
            "set security policies from-zone trust to-zone junos-host policy allow-admin-v4 match source-address admin-v4 destination-address any application [ junos-ping junos-ssh ]",
            "set security policies from-zone trust to-zone junos-host policy allow-admin-v4 then permit",
            "set security policies from-zone trust to-zone junos-host policy allow-admin-v6 match source-address admin-v6 destination-address any application junos-icmp6-ping",
            "set security policies from-zone trust to-zone junos-host policy allow-admin-v6 then permit",
        ],
    );

    // SRX-B: Symmetric Policy-based IPsec VPN `vpn-to-a` (NO `st0.x`!)
    cfg_commit(
        &mut topo,
        &mut engine,
        srx_b,
        &[
            "set system host-name SRX-B",
            "set interfaces ge-0/0/0 unit 0 family inet address 198.51.100.2/30",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.2.0.1/24",
            "set routing-options static route 0.0.0.0/0 next-hop 198.51.100.1",
            "set security ike policy ike-pol mode main",
            "set security ike policy ike-pol proposal-set standard",
            "set security ike policy ike-pol pre-shared-key ascii-text srx-policy-psk",
            "set security ike gateway gw-a ike-policy ike-pol",
            "set security ike gateway gw-a address 203.0.113.1",
            "set security ike gateway gw-a external-interface ge-0/0/0.0",
            "set security ipsec policy ipsec-pol proposal-set standard",
            "set security ipsec vpn vpn-to-a ike gateway gw-a",
            "set security ipsec vpn vpn-to-a ike ipsec-policy ipsec-pol",
            "set security address-book global address net-a 10.1.0.0/24",
            "set security address-book global address net-b 10.2.0.0/24",
            "set security zones security-zone trust interfaces ge-0/0/1.0 host-inbound-traffic system-services ping",
            "set security zones security-zone untrust interfaces ge-0/0/0.0 host-inbound-traffic system-services ike",
            "set security policies from-zone trust to-zone untrust policy allow-vpn-out match source-address net-b destination-address net-a application any",
            "set security policies from-zone trust to-zone untrust policy allow-vpn-out then permit tunnel ipsec-vpn vpn-to-a pair-policy allow-vpn-in",
            "set security policies from-zone untrust to-zone trust policy allow-vpn-in match source-address net-a destination-address net-b application any",
            "set security policies from-zone untrust to-zone trust policy allow-vpn-in then permit tunnel ipsec-vpn vpn-to-a pair-policy allow-vpn-out",
        ],
    );

    // 1. Glue #1: Single ESP SPI source of truth across security.rs, engine.rs, and `show security ipsec sa`
    let expected_spi_a = junos_core::protocols::security::compute_esp_spi("vpn-to-b", true);
    assert_eq!(
        expected_spi_a,
        junos_core::engine::compute_esp_spi("vpn-to-b", true)
    );
    let sa_a = op(
        &mut topo,
        &mut engine,
        srx_a,
        "show security ipsec security-associations",
    );
    let spi_hex = format!("0x{:08x}", expected_spi_a);
    assert!(
        sa_a.contains(&spi_hex) && sa_a.contains("vpn-to-b") && sa_a.contains("-, UP"),
        "show security ipsec sa must display exact shared SPI {spi_hex} and policy-based UP state:\n{sa_a}"
    );

    // 2. Glue #4A: Real multi-hop policy-based IPsec ping (count=2 covers slow-path, fast-path, and return-session ESP!)
    engine.trace_log.clear();
    let ping_res = engine.run_ping(&mut topo, pc_a, "10.2.0.10".parse().unwrap(), 2);
    assert_eq!(
        ping_res.received, 2,
        "Policy-based IPsec ping PC-A -> PC-B across R-ISP (no st0!) must succeed (both slow & fast path): {:?}",
        ping_res.lines
    );

    // Verify SRX-A outbound trace carries EspHeader with exact SPI matching `show security ipsec sa`
    let srx_a_esp = engine.trace_log.iter().find_map(|rec| {
        if rec.device_id != srx_a {
            return None;
        }
        rec.outputs.iter().find_map(|(_, f)| {
            if let L2Payload::Ipv4(ip) = &f.payload {
                if ip.protocol == 50 {
                    return f.esp.clone();
                }
            }
            None
        })
    });
    let srx_a_esp = srx_a_esp.expect("SRX-A policy-based outbound output must carry EspHeader");
    assert_eq!(
        srx_a_esp.spi, expected_spi_a,
        "Data-plane EspHeader.spi must equal show security ipsec sa SPI"
    );

    // Verify R-ISP routed outer ESP in BOTH directions (SRX-A->SRX-B AND return SRX-B->SRX-A!)
    let isp_fwd_esp = engine.trace_log.iter().any(|rec| {
        rec.device_id == r_isp
            && matches!(
                &rec.inbound_frame.payload,
                L2Payload::Ipv4(ip)
                    if ip.protocol == 50
                        && ip.src_ip == Ipv4Addr::new(203, 0, 113, 1)
                        && ip.dst_ip == Ipv4Addr::new(198, 51, 100, 2)
            )
            && rec.outputs.iter().any(|(_, f)| {
                matches!(&f.payload, L2Payload::Ipv4(op) if op.protocol == 50 && op.ttl == 63)
            })
    });
    let isp_rev_esp = engine.trace_log.iter().any(|rec| {
        rec.device_id == r_isp
            && matches!(
                &rec.inbound_frame.payload,
                L2Payload::Ipv4(ip)
                    if ip.protocol == 50
                        && ip.src_ip == Ipv4Addr::new(198, 51, 100, 2)
                        && ip.dst_ip == Ipv4Addr::new(203, 0, 113, 1)
            )
            && rec.outputs.iter().any(|(_, f)| {
                matches!(&f.payload, L2Payload::Ipv4(op) if op.protocol == 50 && op.ttl == 63)
            })
    });
    assert!(isp_fwd_esp, "R-ISP must route forward ESP 203.0.113.1 -> 198.51.100.2 with TTL 64->63");
    assert!(isp_rev_esp, "R-ISP must route return ESP 198.51.100.2 -> 203.0.113.1 with TTL 64->63");

    // Verify PC-B received clean decrypted plaintext (no stale EspHeader)
    let pcb_rx_clean = engine.trace_log.iter().any(|rec| {
        rec.device_id == pc_b
            && rec.inbound_frame.esp.is_none()
            && matches!(
                &rec.inbound_frame.payload,
                L2Payload::Ipv4(ip)
                    if ip.src_ip == Ipv4Addr::new(10, 1, 0, 10)
                        && ip.dst_ip == Ipv4Addr::new(10, 2, 0, 10)
                        && matches!(ip.payload, L3Payload::Icmp(IcmpPacket::EchoRequest { .. }))
            )
    });
    assert!(pcb_rx_clean, "PC-B must receive decrypted plaintext ICMP EchoRequest without stale EspHeader");

    // Verify R-ISP `from protocol esp then discard` blocks policy-based IPsec and removing it recovers
    cfg_commit(
        &mut topo,
        &mut engine,
        r_isp,
        &[
            "set firewall family inet filter BLOCK-ESP term t1 from protocol esp",
            "set firewall family inet filter BLOCK-ESP term t1 then discard",
            "set firewall family inet filter BLOCK-ESP term t2 then accept",
            "set interfaces ge-0/0/0 unit 0 family inet filter input BLOCK-ESP",
        ],
    );
    let blocked_vpn = engine.run_ping(&mut topo, pc_a, "10.2.0.10".parse().unwrap(), 1);
    assert_eq!(
        blocked_vpn.received, 0,
        "R-ISP ESP discard filter must block policy-based IPsec transit"
    );
    cfg_commit(
        &mut topo,
        &mut engine,
        r_isp,
        &["delete interfaces ge-0/0/0 unit 0 family inet filter input"],
    );
    let recovered_vpn = engine.run_ping(&mut topo, pc_a, "10.2.0.10".parse().unwrap(), 1);
    assert_eq!(
        recovered_vpn.received, 1,
        "Policy-based IPsec must recover cleanly after removing R-ISP ESP block"
    );

    // Negative security check: unencrypted plaintext arriving on SRX-B's WAN interface matching
    // the inbound tunnel policy `allow-vpn-in` MUST be dropped (requires ESP tunnel!).
    cfg_commit(
        &mut topo,
        &mut engine,
        r_isp,
        &[
            "set interfaces lo0 unit 0 family inet address 10.1.0.99/32",
            "set routing-options static route 10.2.0.0/24 next-hop 198.51.100.2",
        ],
    );
    let spoof_plain = engine.run_ping_with_options(
        &mut topo,
        r_isp,
        "10.2.0.10".parse().unwrap(),
        &junos_core::engine::PingOptions {
            count: 1,
            ttl: 64,
            source_ip: Some("10.1.0.99".parse().unwrap()),
            ..Default::default()
        },
    );
    assert_eq!(
        spoof_plain.received, 0,
        "Unencrypted plaintext arriving on WAN matching inbound tunnel policy must be dropped: {:?}",
        spoof_plain.lines
    );

    // 3. Glue #4B: `from-zone trust to-zone junos-host` policy data-plane enforcement (IPv4 + IPv6)
    // PC-A (10.1.0.10) matches `allow-admin-v4` -> ping & SSH to SRX-A succeed!
    let admin_ping = engine.run_ping(&mut topo, pc_a, "10.1.0.1".parse().unwrap(), 1);
    assert_eq!(admin_ping.received, 1, "PC-A must be permitted by junos-host policy");
    let admin_ssh = engine.probe_service(
        &mut topo,
        pc_a,
        "10.1.0.1".parse().unwrap(),
        ServiceProto::Ssh,
        22,
        "SSH connect",
    );
    assert!(
        admin_ssh.is_ok(),
        "PC-A SSH to SRX-A must be permitted by junos-host policy: {:?}",
        admin_ssh
    );

    // PC-GUEST (10.1.0.20) is allowed by zone host-inbound-traffic, BUT denied by `junos-host` implicit deny!
    let guest_ping = engine.run_ping(&mut topo, pc_guest, "10.1.0.1".parse().unwrap(), 1);
    assert_eq!(
        guest_ping.received, 0,
        "PC-GUEST ping to SRX-A must be denied by junos-host policy"
    );
    let guest_ssh = engine.probe_service(
        &mut topo,
        pc_guest,
        "10.1.0.1".parse().unwrap(),
        ServiceProto::Ssh,
        22,
        "SSH connect",
    );
    assert!(
        guest_ssh.is_err(),
        "PC-GUEST SSH to SRX-A must be denied by junos-host policy: {:?}",
        guest_ssh
    );
    assert!(
        topo.devices[&srx_a]
            .security
            .policies
            .iter()
            .find(|p| p.name == "allow-admin-v4")
            .is_some_and(|p| p.hit_count >= 2),
        "allow-admin-v4 junos-host policy hit_count must increment"
    );

    // IPv6 junos-host policy: PC-A (2001:db8:1::10) permitted, PC-GUEST (2001:db8:1::20) denied
    let admin_v6 = engine.run_ping_v6(&mut topo, pc_a, "2001:db8:1::1".parse().unwrap(), 1);
    assert_eq!(admin_v6.received, 1, "PC-A IPv6 ping must be permitted by junos-host policy");
    let guest_v6 = engine.run_ping_v6(&mut topo, pc_guest, "2001:db8:1::1".parse().unwrap(), 1);
    assert_eq!(
        guest_v6.received, 0,
        "PC-GUEST IPv6 ping must be denied by junos-host policy"
    );
}

#[test]
fn test_r3_glue_show_ospf_alg_applications_and_packet_mode_single_source() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let srx = topo.add_device(DeviceKind::Srx, [0.0, 0.0]);
    let r2 = topo.add_device(DeviceKind::Router, [150.0, 0.0]);
    topo.connect(srx, "ge-0/0/0", r2, "ge-0/0/0").unwrap();

    // SRX in explicit `family inet mode packet-based` forms OSPF without security zones (Glue #6)
    cfg_commit(
        &mut topo,
        &mut engine,
        srx,
        &[
            "set routing-options router-id 1.1.1.1",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.12.1/30",
            "set security forwarding-options family inet mode packet-based",
            "set security alg all disable",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/0.0 priority 200",
        ],
    );
    cfg_commit(
        &mut topo,
        &mut engine,
        r2,
        &[
            "set routing-options router-id 2.2.2.2",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.12.2/30",
            "set interfaces lo0 unit 0 family inet address 2.2.2.2/32",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/0.0 priority 50",
            "set protocols ospf area 0.0.0.0 interface lo0.0 passive",
        ],
    );

    // Glue #6: packet-mode single source agrees across security.rs, engine.rs, and show security flow status
    assert!(junos_core::protocols::security::is_explicit_packet_mode_v4(
        &topo.devices[&srx]
    ));
    assert!(!junos_core::protocols::security::is_explicit_packet_mode_v6(
        &topo.devices[&srx]
    ));
    let flow_st = op(&mut topo, &mut engine, srx, "show security flow status");
    assert!(
        flow_st.contains("Inet forwarding mode: Packet based")
            && flow_st.contains("Inet6 forwarding mode: Flow based"),
        "show security flow status must agree with security::is_explicit_packet_mode_v4/_v6:\n{flow_st}"
    );

    // Glue #5: `show security alg status` backed by SecurityState::alg_enabled & STANDARD_JUNOS_ALGS
    assert!(!topo.devices[&srx].security.alg_enabled("dns"));
    assert!(!topo.devices[&srx].security.alg_enabled("ike-esp-nat"));
    let alg_st = op(&mut topo, &mut engine, srx, "show security alg status");
    assert!(
        alg_st.contains("DNS        : Disabled")
            && alg_st.contains("IKE-ESP    : Disabled")
            && !alg_st.contains(": Enabled"),
        "show security alg status must reflect `security alg all disable` via SecurityState::alg_enabled:\n{alg_st}"
    );

    // Glue #5: `show applications` backed by BUILTIN_JUNOS_APPLICATIONS
    let apps_out = op(&mut topo, &mut engine, srx, "show applications");
    for &(name, _) in junos_core::protocols::security::BUILTIN_JUNOS_APPLICATIONS {
        assert!(
            apps_out.contains(name),
            "show applications missing built-in app '{name}':\n{apps_out}"
        );
    }

    // Glue #5: `show ospf neighbor|interface|database|route` backed by OspfNeighbor & compute_ospf_*
    assert_eq!(topo.devices[&srx].ospf_neighbors.len(), 1);
    assert_eq!(topo.devices[&srx].ospf_neighbors[0].priority, Some(50));
    let ospf_nbr = op(&mut topo, &mut engine, srx, "show ospf neighbor");
    let ospf_if = op(&mut topo, &mut engine, srx, "show ospf interface");
    let ospf_db = op(&mut topo, &mut engine, srx, "show ospf database");
    let ospf_rt = op(&mut topo, &mut engine, srx, "show ospf route");
    assert!(ospf_nbr.contains("2.2.2.2") && ospf_nbr.contains(" 50 "), "{ospf_nbr}");
    assert!(ospf_if.contains("ge-0/0/0.0") && ospf_if.contains("DR"), "{ospf_if}");
    assert!(ospf_db.contains("Router") && ospf_db.contains("Network"), "{ospf_db}");
    assert!(ospf_rt.contains("2.2.2.2/32") && ospf_rt.contains("Intra"), "{ospf_rt}");
}

#[test]
fn test_r3_audit_srx_transit_custom_icmp_type_code_v4_v6_dscp_except_and_lo0_mtu_filter() {
    // Part A (Finding #2): Transit SRX IPv4 & IPv6 policies enforce custom `icmp-type` / `icmp-code`
    {
        let mut topo = Topology::new();
        let mut engine = SimEngine::new();
        let pc_t = topo.add_device(DeviceKind::Pc, [0.0, 0.0]);
        let srx = topo.add_device(DeviceKind::Srx, [150.0, 0.0]);
        let pc_u = topo.add_device(DeviceKind::Pc, [300.0, 0.0]);
        topo.connect(pc_t, "eth0", srx, "ge-0/0/0").unwrap();
        topo.connect(srx, "ge-0/0/1", pc_u, "eth0").unwrap();

        setup_pc_v4(&mut topo, pc_t, "PC-T", "10.1.0.10/24", Some("10.1.0.1"));
        setup_pc_v4(&mut topo, pc_u, "PC-U", "10.2.0.10/24", Some("10.2.0.1"));
        setup_pc_v6(&mut topo, pc_t, "PC-T", "2001:db8:1::10/64", Some("2001:db8:1::1"));
        setup_pc_v6(&mut topo, pc_u, "PC-U", "2001:db8:2::10/64", Some("2001:db8:2::1"));

        cfg_commit(
            &mut topo,
            &mut engine,
            srx,
            &[
                "set interfaces ge-0/0/0 unit 0 family inet address 10.1.0.1/24",
                "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:1::1/64",
                "set interfaces ge-0/0/1 unit 0 family inet address 10.2.0.1/24",
                "set interfaces ge-0/0/1 unit 0 family inet6 address 2001:db8:2::1/64",
                "set security zones security-zone trust interfaces ge-0/0/0.0 host-inbound-traffic system-services all",
                "set security zones security-zone untrust interfaces ge-0/0/1.0 host-inbound-traffic system-services all",
                "set applications application ICMP4-WRONG protocol icmp",
                "set applications application ICMP4-WRONG icmp-type 8",
                "set applications application ICMP4-WRONG icmp-code 1",
                "set applications application ICMP4-OK protocol icmp",
                "set applications application ICMP4-OK icmp-type 8",
                "set applications application ICMP4-OK icmp-code 0",
                "set applications application ICMP6-WRONG protocol 58",
                "set applications application ICMP6-WRONG icmp-type 128",
                "set applications application ICMP6-WRONG icmp-code 1",
                "set applications application ICMP6-OK protocol 58",
                "set applications application ICMP6-OK icmp-type 128",
                "set applications application ICMP6-OK icmp-code 0",
                "set security policies from-zone trust to-zone untrust policy p-icmp match source-address any destination-address any application [ ICMP4-WRONG ICMP6-WRONG ]",
                "set security policies from-zone trust to-zone untrust policy p-icmp then permit",
            ],
        );

        // Wrong icmp-code (1 != 0) MUST deny both IPv4 and IPv6 transit Echo Requests!
        let v4_deny = engine.run_ping(&mut topo, pc_t, "10.2.0.10".parse().unwrap(), 1);
        assert_eq!(
            v4_deny.received, 0,
            "Transit SRX policy with icmp-code 1 must NOT permit IPv4 Echo Request (code 0)"
        );
        let v6_deny = engine.run_ping_v6(&mut topo, pc_t, "2001:db8:2::10".parse().unwrap(), 1);
        assert_eq!(
            v6_deny.received, 0,
            "Transit SRX policy with icmp-code 1 must NOT permit IPv6 Echo Request (code 0)"
        );

        // Matching icmp-type & icmp-code (8/0 and 128/0) MUST permit both IPv4 and IPv6 transit Echo Requests!
        cfg_commit(
            &mut topo,
            &mut engine,
            srx,
            &[
                "delete security policies from-zone trust to-zone untrust policy p-icmp match application",
                "set security policies from-zone trust to-zone untrust policy p-icmp match application [ ICMP4-OK ICMP6-OK ]",
            ],
        );
        let v4_ok = engine.run_ping(&mut topo, pc_t, "10.2.0.10".parse().unwrap(), 1);
        assert_eq!(
            v4_ok.received, 1,
            "Transit SRX policy with custom icmp-type 8 icmp-code 0 must permit IPv4 Echo Request: {:?}",
            v4_ok.lines
        );
        let v6_ok = engine.run_ping_v6(&mut topo, pc_t, "2001:db8:2::10".parse().unwrap(), 1);
        assert_eq!(
            v6_ok.received, 1,
            "Transit SRX policy with custom icmp-type 128 icmp-code 0 must permit IPv6 Echo Request: {:?}",
            v6_ok.lines
        );
    }

    // Part B & C (Finding #3 E2E `except` + Finding #6a `lo0` output filter on ICMP Type 3 Code 4 MTU errors)
    {
        let mut topo = Topology::new();
        let mut engine = SimEngine::new();
        let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
        let r2 = topo.add_device(DeviceKind::Router, [150.0, 0.0]);
        let r3 = topo.add_device(DeviceKind::Router, [300.0, 0.0]);
        topo.connect(r1, "ge-0/0/0", r2, "ge-0/0/0").unwrap();
        topo.connect(r2, "ge-0/0/1", r3, "ge-0/0/0").unwrap();

        cfg_commit(
            &mut topo,
            &mut engine,
            r1,
            &[
                "set interfaces ge-0/0/0 unit 0 family inet address 10.0.12.1/30",
                "set routing-options static route 10.0.23.0/30 next-hop 10.0.12.2",
            ],
        );
        cfg_commit(
            &mut topo,
            &mut engine,
            r2,
            &[
                "set interfaces ge-0/0/0 unit 0 family inet address 10.0.12.2/30",
                "set interfaces ge-0/0/1 mtu 1400",
                "set interfaces ge-0/0/1 unit 0 family inet address 10.0.23.1/30",
                "set firewall family inet filter ONLY-EF term drop-non-ef from dscp ef except",
                "set firewall family inet filter ONLY-EF term drop-non-ef then discard",
                "set firewall family inet filter ONLY-EF term allow-ef then accept",
                "set interfaces ge-0/0/0 unit 0 family inet filter input ONLY-EF",
            ],
        );
        cfg_commit(
            &mut topo,
            &mut engine,
            r3,
            &[
                "set interfaces ge-0/0/0 unit 0 family inet address 10.0.23.2/30",
                "set routing-options static route 10.0.12.0/30 next-hop 10.0.23.1",
            ],
        );

        // 1. Finding #3 E2E: `from dscp ef except then discard` drops BE (tos 0) and permits EF (tos 184)
        let be_drop = op(&mut topo, &mut engine, r1, "ping 10.0.23.2 count 1");
        assert!(
            be_drop.contains("0 packets received"),
            "BE (DSCP 0) must be dropped by `from dscp ef except then discard`:\n{be_drop}"
        );
        let ef_pass = op(&mut topo, &mut engine, r1, "ping 10.0.23.2 count 1 tos 184");
        assert!(
            ef_pass.contains("1 packets received"),
            "EF (DSCP 46, tos 184) must pass `from dscp ef except then discard`:\n{ef_pass}"
        );

        // 2. Finding #3 E2E: `from icmp-code fragmentation-needed except then discard` on R1 input
        //    drops normal Echo Reply (code 0) while permitting ICMP Type 3 Code 4 ("Message too long")!
        cfg_commit(
            &mut topo,
            &mut engine,
            r2,
            &["delete interfaces ge-0/0/0 unit 0 family inet filter input"],
        );
        cfg_commit(
            &mut topo,
            &mut engine,
            r1,
            &[
                "set firewall family inet filter ONLY-FRAG term drop-others from protocol icmp",
                "set firewall family inet filter ONLY-FRAG term drop-others from icmp-code fragmentation-needed except",
                "set firewall family inet filter ONLY-FRAG term drop-others then discard",
                "set firewall family inet filter ONLY-FRAG term allow-rest then accept",
                "set interfaces ge-0/0/0 unit 0 family inet filter input ONLY-FRAG",
            ],
        );
        let reply_dropped = op(&mut topo, &mut engine, r1, "ping 10.0.23.2 count 1");
        assert!(
            reply_dropped.contains("0 packets received"),
            "Normal Echo Reply (code 0) must be dropped by `from icmp-code fragmentation-needed except`:\n{reply_dropped}"
        );
        let frag_passed = op(
            &mut topo,
            &mut engine,
            r1,
            "ping 10.0.23.2 count 1 size 1450 do-not-fragment",
        );
        assert!(
            frag_passed.contains("Frag needed and DF set"),
            "ICMP Type 3 Code 4 must pass `from icmp-code fragmentation-needed except`:\n{frag_passed}"
        );

        // 3. Finding #6a: `lo0` output filter with `from icmp-code fragmentation-needed then discard`
        //    suppresses R2's locally-originated ICMP Type 3 Code 4 MTU error!
        cfg_commit(
            &mut topo,
            &mut engine,
            r1,
            &["delete interfaces ge-0/0/0 unit 0 family inet filter input"],
        );
        cfg_commit(
            &mut topo,
            &mut engine,
            r2,
            &[
                "set interfaces lo0 unit 0 family inet address 2.2.2.2/32",
                "set firewall family inet filter LO0-OUT term drop-mtu from protocol icmp",
                "set firewall family inet filter LO0-OUT term drop-mtu from icmp-code fragmentation-needed",
                "set firewall family inet filter LO0-OUT term drop-mtu then count LO0-MTU-DROP",
                "set firewall family inet filter LO0-OUT term drop-mtu then discard",
                "set firewall family inet filter LO0-OUT term accept-all then accept",
                "set interfaces lo0 unit 0 family inet filter output LO0-OUT",
            ],
        );
        let suppressed = op(
            &mut topo,
            &mut engine,
            r1,
            "ping 10.0.23.2 count 1 size 1450 do-not-fragment",
        );
        assert!(
            !suppressed.contains("Frag needed and DF set")
                && suppressed.contains("0 packets received"),
            "R2 lo0 output filter `from icmp-code fragmentation-needed then discard` must suppress MTU ICMP error:\n{suppressed}"
        );
        let lo0_cnt = topo.devices[&r2]
            .firewall_counters
            .get("LO0-OUT:LO0-MTU-DROP")
            .or_else(|| topo.devices[&r2].firewall_counters.get("LO0-MTU-DROP"))
            .copied()
            .unwrap_or(0);
        assert_eq!(
            lo0_cnt, 1,
            "R2 LO0-MTU-DROP counter must equal 1, counters={:?}",
            topo.devices[&r2].firewall_counters
        );
        // Normal ICMP Echo Reply from R2 (code 0) is NOT suppressed by `from icmp-code fragmentation-needed`
        let r2_ping = op(&mut topo, &mut engine, r1, "ping 10.0.12.2 count 1");
        assert!(
            r2_ping.contains("1 packets received"),
            "Normal Echo Reply from R2 must still pass lo0 output filter:\n{r2_ping}"
        );
    }
}

// ============================================================================
// T0-01 (r3_adv_1): IPsec ESP preserves InnerEspMeta (icmp_embedded_v4/v6,
//                   icmp_code, tcp_flags, df, dscp, l3_data_bytes)
// ============================================================================

#[test]
fn test_r3_adv_1_ipsec_preserves_inner_esp_meta_traceroute_and_pmtud() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();

    let pc_a = topo.add_device(DeviceKind::Pc, [0.0, 0.0]);
    let srx_a = topo.add_device(DeviceKind::Srx, [100.0, 0.0]);
    let srx_b = topo.add_device(DeviceKind::Srx, [200.0, 0.0]);
    let r_rem = topo.add_device(DeviceKind::Router, [300.0, 0.0]);
    let pc_b = topo.add_device(DeviceKind::Pc, [400.0, 0.0]);

    topo.connect(pc_a, "eth0", srx_a, "ge-0/0/1").unwrap();
    topo.connect(srx_a, "ge-0/0/0", srx_b, "ge-0/0/0").unwrap();
    topo.connect(srx_b, "ge-0/0/1", r_rem, "ge-0/0/0").unwrap();
    topo.connect(r_rem, "ge-0/0/1", pc_b, "eth0").unwrap();

    setup_pc_v4(&mut topo, pc_a, "PC-A", "10.1.0.10/24", Some("10.1.0.1"));
    setup_pc_v4(&mut topo, pc_b, "PC-B", "10.2.0.10/24", Some("10.2.0.1"));

    // SRX-A: Route-based IPsec (`st0.0`) with OUTBOUND-ONLY security policy (`trust -> vpn`, NO `vpn -> trust`!)
    cfg_commit(
        &mut topo,
        &mut engine,
        srx_a,
        &[
            "set system host-name SRX-A",
            "set interfaces ge-0/0/0 unit 0 family inet address 203.0.113.1/30",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.1.0.1/24",
            "set interfaces st0 unit 0 family inet address 169.254.0.1/30",
            "set routing-options static route 10.20.0.0/24 next-hop st0.0",
            "set routing-options static route 10.2.0.0/24 next-hop st0.0",
            "set security ike policy ike-p mode main",
            "set security ike policy ike-p proposal-set standard",
            "set security ike policy ike-p pre-shared-key ascii-text adv1-psk",
            "set security ike gateway gw-b ike-policy ike-p",
            "set security ike gateway gw-b address 203.0.113.2",
            "set security ike gateway gw-b external-interface ge-0/0/0.0",
            "set security ipsec policy ipsec-p proposal-set standard",
            "set security ipsec vpn vpn-b bind-interface st0.0",
            "set security ipsec vpn vpn-b ike gateway gw-b",
            "set security ipsec vpn vpn-b ike ipsec-policy ipsec-p",
            "set security zones security-zone trust interfaces ge-0/0/1.0 host-inbound-traffic system-services ping",
            "set security zones security-zone vpn interfaces st0.0",
            "set security zones security-zone untrust interfaces ge-0/0/0.0 host-inbound-traffic system-services ike",
            "set security policies from-zone trust to-zone vpn policy allow-out match source-address any destination-address any application any",
            "set security policies from-zone trust to-zone vpn policy allow-out then permit",
        ],
    );

    // SRX-B: Peer route-based IPsec (`st0.0`) with one-way `vpn -> trust` policy (return ICMP errors match stateful session)
    cfg_commit(
        &mut topo,
        &mut engine,
        srx_b,
        &[
            "set system host-name SRX-B",
            "set interfaces ge-0/0/0 unit 0 family inet address 203.0.113.2/30",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.20.0.1/24",
            "set interfaces st0 unit 0 family inet address 169.254.0.2/30",
            "set routing-options static route 10.1.0.0/24 next-hop st0.0",
            "set routing-options static route 10.2.0.0/24 next-hop 10.20.0.2",
            "set security ike policy ike-p mode main",
            "set security ike policy ike-p proposal-set standard",
            "set security ike policy ike-p pre-shared-key ascii-text adv1-psk",
            "set security ike gateway gw-a ike-policy ike-p",
            "set security ike gateway gw-a address 203.0.113.1",
            "set security ike gateway gw-a external-interface ge-0/0/0.0",
            "set security ipsec policy ipsec-p proposal-set standard",
            "set security ipsec vpn vpn-a bind-interface st0.0",
            "set security ipsec vpn vpn-a ike gateway gw-a",
            "set security ipsec vpn vpn-a ike ipsec-policy ipsec-p",
            "set security zones security-zone trust interfaces ge-0/0/1.0 host-inbound-traffic system-services ping",
            "set security zones security-zone vpn interfaces st0.0",
            "set security zones security-zone untrust interfaces ge-0/0/0.0 host-inbound-traffic system-services ike",
            "set security policies from-zone vpn to-zone trust policy allow-from-vpn match source-address any destination-address any application any",
            "set security policies from-zone vpn to-zone trust policy allow-from-vpn then permit",
        ],
    );

    // R-Remote: Remote router with low-MTU (1200) LAN interface toward PC-B
    cfg_commit(
        &mut topo,
        &mut engine,
        r_rem,
        &[
            "set system host-name R-Remote",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.20.0.2/24",
            "set interfaces ge-0/0/1 mtu 1200",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.2.0.1/24",
            "set routing-options static route 0.0.0.0/0 next-hop 10.20.0.1",
        ],
    );

    // 1. Multi-hop traceroute across outbound-only IPsec tunnel: 0 timeouts, every hop returns exact responder IP!
    let tr = engine.run_traceroute(&mut topo, pc_a, "10.2.0.10".parse().unwrap(), 10);
    assert!(
        tr.reached,
        "Traceroute across outbound-only IPsec tunnel must reach PC-B: {:?}",
        tr.hops
    );
    let responders: Vec<Option<Ipv4Addr>> = tr.hops.iter().map(|h| h.responder).collect();
    assert!(
        responders.iter().all(|r| r.is_some()),
        "Traceroute across IPsec must have 0 timeouts, got: {responders:?}"
    );
    let expected: Vec<Option<Ipv4Addr>> = vec![
        Some("10.1.0.1".parse().unwrap()),
        Some("169.254.0.2".parse().unwrap()),
        Some("10.20.0.2".parse().unwrap()),
        Some("10.2.0.10".parse().unwrap()),
    ];
    assert_eq!(
        responders, expected,
        "Every hop across IPsec must return its exact responder IP"
    );

    // 2. PMTUD: `ping size 1400 do-not-fragment` crosses IPsec tunnel, hits R-Remote's MTU 1200,
    //    and returns ICMP Type 3 Code 4 (`Frag needed and DF set`) back across the tunnel to PC-A!
    let df_opts = junos_core::engine::PingOptions {
        count: 1,
        data_bytes: Some(1400),
        do_not_fragment: true,
        ..junos_core::engine::PingOptions::default()
    };
    let pmtud_res = engine.run_ping_with_options(
        &mut topo,
        pc_a,
        "10.2.0.10".parse().unwrap(),
        &df_opts,
    );
    assert_eq!(pmtud_res.received, 0);
    assert!(
        pmtud_res
            .lines
            .iter()
            .any(|l| l.contains("Frag needed and DF set") && l.contains("10.2.0.1")),
        "ping size 1400 do-not-fragment across IPsec must return ICMP Type 3 Code 4 from 10.2.0.1: {:?}",
        pmtud_res.lines
    );

    // 3. Smaller DF ping (size 1000 <= MTU 1200) succeeds across the exact same IPsec tunnel
    let small_df_opts = junos_core::engine::PingOptions {
        count: 1,
        data_bytes: Some(1000),
        do_not_fragment: true,
        ..junos_core::engine::PingOptions::default()
    };
    let ok_res = engine.run_ping_with_options(
        &mut topo,
        pc_a,
        "10.2.0.10".parse().unwrap(),
        &small_df_opts,
    );
    assert_eq!(
        ok_res.received, 1,
        "Smaller DF ping (1000B) across IPsec must succeed: {:?}",
        ok_res.lines
    );

    // 4. Verify outer ESP frames carried `inner_esp_meta` and decrypted `st0.0` frames cleared it
    let saw_outer_meta = engine.trace_log.iter().any(|rec| {
        rec.outputs.iter().any(|(_, f)| {
            matches!(&f.payload, L2Payload::Ipv4(ip) if ip.protocol == 50)
                && f.inner_esp_meta.is_some()
                && !f.df
                && f.icmp_code.is_none()
        })
    });
    assert!(
        saw_outer_meta,
        "Outer ESP frames must store inner metadata in inner_esp_meta and clear outer DF/icmp_code"
    );
    let decrypted_still_has_meta = engine.trace_log.iter().any(|rec| {
        rec.ingress_if.starts_with("st0.") && rec.inbound_frame.inner_esp_meta.is_some()
    });
    assert!(
        !decrypted_still_has_meta,
        "Decrypted inner frames on st0.0 must clear inner_esp_meta = None"
    );
}

// ============================================================================
// T0-02 (r3_adv_2): Policy-based IPsec decapsulation skips WAN ingress filter
//                   and WAN anti-spoof screen while blocking spoofed plaintext
// ============================================================================

#[test]
fn test_r3_adv_2_policy_ipsec_decap_skips_wan_filter_and_screen_but_blocks_plaintext() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();

    let pc_a = topo.add_device(DeviceKind::Pc, [0.0, 0.0]);
    let srx_a = topo.add_device(DeviceKind::Srx, [100.0, 0.0]);
    let r_isp = topo.add_device(DeviceKind::Router, [200.0, 0.0]);
    let pc_spoof = topo.add_device(DeviceKind::Pc, [200.0, 120.0]);
    let srx_b = topo.add_device(DeviceKind::Srx, [300.0, 0.0]);
    let pc_b = topo.add_device(DeviceKind::Pc, [400.0, 0.0]);

    topo.connect(pc_a, "eth0", srx_a, "ge-0/0/1").unwrap();
    topo.connect(srx_a, "ge-0/0/0", r_isp, "ge-0/0/0").unwrap();
    topo.connect(r_isp, "ge-0/0/1", srx_b, "ge-0/0/0").unwrap();
    topo.connect(r_isp, "ge-0/0/2", pc_spoof, "eth0").unwrap();
    topo.connect(srx_b, "ge-0/0/1", pc_b, "eth0").unwrap();

    setup_pc_v4(&mut topo, pc_a, "PC-A", "10.1.0.10/24", Some("10.1.0.1"));
    setup_pc_v4(&mut topo, pc_b, "PC-B", "10.2.0.10/24", Some("10.2.0.1"));
    setup_pc_v4(&mut topo, pc_spoof, "PC-Spoof", "10.1.0.10/24", Some("10.1.0.1"));

    // R-ISP connects SRX-A, SRX-B, and a spoofed WAN attacker using 10.1.0.10
    cfg_commit(
        &mut topo,
        &mut engine,
        r_isp,
        &[
            "set system host-name R-ISP",
            "set interfaces ge-0/0/0 unit 0 family inet address 203.0.113.2/30",
            "set interfaces ge-0/0/1 unit 0 family inet address 198.51.100.1/30",
            "set interfaces ge-0/0/2 unit 0 family inet address 10.1.0.1/24",
            "set routing-options static route 10.2.0.0/24 next-hop 198.51.100.2",
        ],
    );

    // SRX-A: Policy-based IPsec VPN `vpn-to-b` (NO `st0.x`)
    cfg_commit(
        &mut topo,
        &mut engine,
        srx_a,
        &[
            "set system host-name SRX-A",
            "set interfaces ge-0/0/0 unit 0 family inet address 203.0.113.1/30",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.1.0.1/24",
            "set routing-options static route 0.0.0.0/0 next-hop 203.0.113.2",
            "set security ike policy ike-pol mode main",
            "set security ike policy ike-pol proposal-set standard",
            "set security ike policy ike-pol pre-shared-key ascii-text adv2-psk",
            "set security ike gateway gw-b ike-policy ike-pol",
            "set security ike gateway gw-b address 198.51.100.2",
            "set security ike gateway gw-b external-interface ge-0/0/0.0",
            "set security ipsec policy ipsec-pol proposal-set standard",
            "set security ipsec vpn vpn-to-b ike gateway gw-b",
            "set security ipsec vpn vpn-to-b ike ipsec-policy ipsec-pol",
            "set security address-book global address net-a 10.1.0.0/24",
            "set security address-book global address net-b 10.2.0.0/24",
            "set security zones security-zone trust interfaces ge-0/0/1.0 host-inbound-traffic system-services ping",
            "set security zones security-zone untrust interfaces ge-0/0/0.0 host-inbound-traffic system-services ike",
            "set security policies from-zone trust to-zone untrust policy vpn-out match source-address net-a destination-address net-b application any",
            "set security policies from-zone trust to-zone untrust policy vpn-out then permit tunnel ipsec-vpn vpn-to-b pair-policy vpn-in",
            "set security policies from-zone untrust to-zone trust policy vpn-in match source-address net-b destination-address net-a application any",
            "set security policies from-zone untrust to-zone trust policy vpn-in then permit tunnel ipsec-vpn vpn-to-b pair-policy vpn-out",
        ],
    );

    // SRX-B: Policy-based IPsec VPN `vpn-to-a` WITH strict WAN ingress filter (`allow esp`, `discard 10.0.0.0/8`)
    //        AND `ip spoofing` screen on untrust zone!
    cfg_commit(
        &mut topo,
        &mut engine,
        srx_b,
        &[
            "set system host-name SRX-B",
            "set interfaces ge-0/0/0 unit 0 family inet address 198.51.100.2/30",
            "set interfaces ge-0/0/0 unit 0 family inet filter input WAN-IN",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.2.0.1/24",
            "set routing-options static route 0.0.0.0/0 next-hop 198.51.100.1",
            "set firewall family inet filter WAN-IN term allow-esp from protocol esp",
            "set firewall family inet filter WAN-IN term allow-esp then accept",
            "set firewall family inet filter WAN-IN term drop-rfc1918 from source-address 10.0.0.0/8",
            "set firewall family inet filter WAN-IN term drop-rfc1918 then count WAN-SPOOF-DROP",
            "set firewall family inet filter WAN-IN term drop-rfc1918 then discard",
            "set firewall family inet filter WAN-IN term allow-rest then accept",
            "set security screen ids-option WAN-SCREEN ip spoofing",
            "set security ike policy ike-pol mode main",
            "set security ike policy ike-pol proposal-set standard",
            "set security ike policy ike-pol pre-shared-key ascii-text adv2-psk",
            "set security ike gateway gw-a ike-policy ike-pol",
            "set security ike gateway gw-a address 203.0.113.1",
            "set security ike gateway gw-a external-interface ge-0/0/0.0",
            "set security ipsec policy ipsec-pol proposal-set standard",
            "set security ipsec vpn vpn-to-a ike gateway gw-a",
            "set security ipsec vpn vpn-to-a ike ipsec-policy ipsec-pol",
            "set security address-book global address net-a 10.1.0.0/24",
            "set security address-book global address net-b 10.2.0.0/24",
            "set security zones security-zone trust interfaces ge-0/0/1.0 host-inbound-traffic system-services ping",
            "set security zones security-zone untrust screen WAN-SCREEN",
            "set security zones security-zone untrust interfaces ge-0/0/0.0 host-inbound-traffic system-services ike",
            "set security policies from-zone trust to-zone untrust policy vpn-out match source-address net-b destination-address net-a application any",
            "set security policies from-zone trust to-zone untrust policy vpn-out then permit tunnel ipsec-vpn vpn-to-a pair-policy vpn-in",
            "set security policies from-zone untrust to-zone trust policy vpn-in match source-address net-a destination-address net-b application any",
            "set security policies from-zone untrust to-zone trust policy vpn-in then permit tunnel ipsec-vpn vpn-to-a pair-policy vpn-out",
        ],
    );

    // 1. Encrypted ESP ping from LAN PC-A (10.1.0.10) -> PC-B (10.2.0.10) MUST succeed!
    //    (Policy-based decap skips WAN-IN `discard 10.0.0.0/8` & WAN-SCREEN re-check.)
    let esp_ping = engine.run_ping(&mut topo, pc_a, "10.2.0.10".parse().unwrap(), 2);
    assert_eq!(
        esp_ping.received, 2,
        "Encrypted policy-based IPsec ping from 10.1.0.10 must bypass WAN-IN discard 10.0.0.0/8: {:?}",
        esp_ping.lines
    );

    // 2. Unencrypted plaintext ping from PC-Spoof (10.1.0.10) arriving directly on SRX-B's WAN MUST be dropped by WAN-IN!
    engine.trace_log.clear();
    let spoof_ping = engine.run_ping(&mut topo, pc_spoof, "10.2.0.10".parse().unwrap(), 1);
    assert_eq!(
        spoof_ping.received, 0,
        "Unencrypted WAN plaintext from 10.1.0.10 must be strictly dropped: {:?}",
        spoof_ping.lines
    );
    let dropped_by_wan_in = engine.trace_log.iter().any(|r| {
        r.device_id == srx_b
            && r.dropped_reason
                .as_deref()
                .is_some_and(|d| d.contains("WAN-IN") && d.contains("Discard"))
    });
    assert!(
        dropped_by_wan_in,
        "SRX-B must drop spoofed WAN plaintext via WAN-IN filter"
    );
    let drop_cnt = topo.devices[&srx_b]
        .firewall_counters
        .get("WAN-IN:WAN-SPOOF-DROP")
        .or_else(|| topo.devices[&srx_b].firewall_counters.get("WAN-SPOOF-DROP"))
        .copied()
        .unwrap_or(0);
    assert!(
        drop_cnt >= 1,
        "WAN-SPOOF-DROP counter must increment on spoofed plaintext, got {drop_cnt}"
    );

    // 3. Even if WAN-IN is removed, WAN `ip spoofing` screen still drops unencrypted WAN plaintext
    //    with a spoofed LAN source IP (10.2.0.253/30, whose RPF on SRX-B points to ge-0/0/1.0, not ge-0/0/0.0)!
    cfg_commit(
        &mut topo,
        &mut engine,
        srx_b,
        &["delete interfaces ge-0/0/0 unit 0 family inet filter input"],
    );
    setup_pc_v4(&mut topo, pc_spoof, "PC-Spoof", "10.2.0.253/30", Some("10.2.0.254"));
    cfg_commit(
        &mut topo,
        &mut engine,
        r_isp,
        &[
            "delete interfaces ge-0/0/2 unit 0 family inet address 10.1.0.1/24",
            "set interfaces ge-0/0/2 unit 0 family inet address 10.2.0.254/30",
        ],
    );
    engine.trace_log.clear();
    let rpf_spoof = engine.run_ping(&mut topo, pc_spoof, "10.2.0.10".parse().unwrap(), 1);
    assert_eq!(
        rpf_spoof.received, 0,
        "Spoofed LAN-IP plaintext on WAN must be blocked by ip spoofing screen"
    );
    let dropped_by_screen = engine.trace_log.iter().any(|r| {
        r.device_id == srx_b
            && r.dropped_reason
                .as_deref()
                .is_some_and(|d| d.contains("ip spoofing"))
    });
    assert!(
        dropped_by_screen,
        "SRX-B WAN-SCREEN must drop spoofed plaintext with `ip spoofing`, traces={:?}",
        engine
            .trace_log
            .iter()
            .filter(|r| r.device_id == srx_b)
            .map(|r| (&r.ingress_if, &r.dropped_reason, &r.decisions))
            .collect::<Vec<_>>()
    );
}

// ============================================================================
// T0-05 (Engine Half): `probe_service_with_options` honors `routing_instance`
//                      and `source_ip`
// ============================================================================

#[test]
fn test_t0_05_probe_service_with_options_vrf_and_source_ip() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();

    let pe = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    let ce = topo.add_device(DeviceKind::Router, [120.0, 0.0]);
    topo.connect(pe, "ge-0/0/0", ce, "ge-0/0/0").unwrap();

    cfg_commit(
        &mut topo,
        &mut engine,
        pe,
        &[
            "set system host-name PE1",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.50.0.1/30",
            "set interfaces lo0 unit 0 family inet address 1.1.1.1/32",
            "set interfaces lo0 unit 1 family inet address 10.50.1.1/32",
            "set routing-instances VRF-A instance-type virtual-router",
            "set routing-instances VRF-A interface ge-0/0/0.0",
            "set routing-instances VRF-A interface lo0.1",
            "set routing-instances VRF-A routing-options static route 10.50.2.2/32 next-hop 10.50.0.2",
        ],
    );
    cfg_commit(
        &mut topo,
        &mut engine,
        ce,
        &[
            "set system host-name CE-A",
            "set system services ssh",
            "set system services telnet",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.50.0.2/30",
            "set interfaces lo0 unit 0 family inet address 10.50.2.2/32",
            "set routing-options static route 10.50.1.1/32 next-hop 10.50.0.1",
        ],
    );

    let dst: Ipv4Addr = "10.50.2.2".parse().unwrap();
    let vrf_src: Ipv4Addr = "10.50.1.1".parse().unwrap();
    let global_src: Ipv4Addr = "1.1.1.1".parse().unwrap();

    // 1. Global table (`routing_instance: None`) MUST fail because 10.50.2.2 is only in VRF-A
    let global_err = engine.probe_service_with_options(
        &mut topo,
        pe,
        dst,
        ServiceProto::Ssh,
        22,
        "ssh admin@10.50.2.2",
        None,
        None,
    );
    assert!(
        global_err.is_err(),
        "Global table SSH probe to VRF-only target must fail: {global_err:?}"
    );

    // 2. Non-existent routing-instance returns clear error
    let bad_vrf = engine.probe_service_with_options(
        &mut topo,
        pe,
        dst,
        ServiceProto::Ssh,
        22,
        "ssh admin@10.50.2.2",
        None,
        Some("NO-SUCH-VRF"),
    );
    assert!(
        bad_vrf.as_ref().is_err_and(|e| e.contains("not found")),
        "Unknown routing-instance must fail cleanly: {bad_vrf:?}"
    );

    // 3. Global source IP (`1.1.1.1`) is NOT owned in VRF-A -> bind error
    let bad_src = engine.probe_service_with_options(
        &mut topo,
        pe,
        dst,
        ServiceProto::Ssh,
        22,
        "ssh admin@10.50.2.2",
        Some(global_src),
        Some("VRF-A"),
    );
    assert!(
        bad_src
            .as_ref()
            .is_err_and(|e| e.contains("Can't assign requested address")),
        "Source IP outside VRF-A must fail bind validation: {bad_src:?}"
    );

    // 4. VRF-A + valid VRF source IP (`10.50.1.1`) succeeds for BOTH SSH (22) and Telnet (23)!
    engine.trace_log.clear();
    let (ssh_resp, _) = engine
        .probe_service_with_options(
            &mut topo,
            pe,
            dst,
            ServiceProto::Ssh,
            22,
            "ssh admin@10.50.2.2",
            Some(vrf_src),
            Some("VRF-A"),
        )
        .expect("VRF-A SSH probe with source 10.50.1.1 must succeed");
    assert_eq!(ssh_resp, ce);
    let used_vrf_src = engine.trace_log.iter().any(|r| {
        r.device_id == ce
            && matches!(
                &r.inbound_frame.payload,
                L2Payload::Ipv4(ip) if ip.src_ip == vrf_src && ip.dst_ip == dst
            )
    });
    assert!(
        used_vrf_src,
        "CE must observe the explicitly requested VRF source IP 10.50.1.1"
    );

    let (telnet_resp, _) = engine
        .probe_service_with_options(
            &mut topo,
            pe,
            dst,
            ServiceProto::Telnet,
            23,
            "telnet 10.50.2.2:23",
            Some(vrf_src),
            Some("VRF-A"),
        )
        .expect("VRF-A Telnet probe with source 10.50.1.1 must succeed");
    assert_eq!(telnet_resp, ce);
}

#[test]
fn s41a_ipv6_ping_options_mtu_ptb_tos_bypass_routing_and_traceroute() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    let r2 = topo.add_device(DeviceKind::Router, [150.0, 0.0]);
    let r3 = topo.add_device(DeviceKind::Router, [300.0, 0.0]);
    topo.connect(r1, "ge-0/0/0", r2, "ge-0/0/0").unwrap();
    topo.connect(r2, "ge-0/0/1", r3, "ge-0/0/0").unwrap();

    cfg_commit(
        &mut topo,
        &mut engine,
        r1,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:12::1/64",
            "set routing-options rib inet6.0 static route 2001:db8:23::/64 next-hop 2001:db8:12::2",
        ],
    );
    cfg_commit(
        &mut topo,
        &mut engine,
        r2,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:12::2/64",
            "set interfaces ge-0/0/1 mtu 1400",
            "set interfaces ge-0/0/1 unit 0 family inet6 address 2001:db8:23::1/64",
        ],
    );
    cfg_commit(
        &mut topo,
        &mut engine,
        r3,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:23::2/64",
            "set routing-options rib inet6.0 static route 2001:db8:12::/64 next-hop 2001:db8:23::1",
        ],
    );

    let r2_ip: Ipv6Addr = "2001:db8:12::2".parse().unwrap();
    let r3_ip: Ipv6Addr = "2001:db8:23::2".parse().unwrap();

    // 1. Path MTU / Do-Not-Fragment: payload_size=1450 + 48 = 1498 > 1400 on R2 ge-0/0/1
    //    MUST drop at R2 and return ICMPv6 Packet Too Big Type 2 Code 0 (MTU=1400) to R1!
    engine.trace_log.clear();
    let ptb_res = engine.run_ping_v6_with_options(
        &mut topo,
        r1,
        r3_ip,
        &PingOptionsV6 {
            count: 1,
            payload_size: Some(1450),
            do_not_fragment: true,
            ..PingOptionsV6::default()
        },
    );
    assert_eq!(ptb_res.received, 0);
    let ptb_joined = ptb_res.lines.join("\n");
    assert!(
        ptb_joined.contains("Packet too big (ICMPv6 type 2, code 0, MTU=1400)"),
        "Expected ICMPv6 Packet Too Big Type 2 Code 0 (MTU=1400):\n{ptb_joined}"
    );
    let saw_ptb_trace = engine.trace_log.iter().any(|r| {
        r.device_id == r1
            && matches!(
                &r.inbound_frame.payload,
                L2Payload::Ipv6(ip6)
                    if matches!(ip6.payload, L3Payload::Icmp(IcmpPacket::PacketTooBig { mtu: 1400 }))
            )
            && r.inbound_frame.icmp_embedded_v6.is_some()
    });
    assert!(
        saw_ptb_trace,
        "R1 must receive real ICMPv6 PacketTooBig {{ mtu: 1400 }} frame with embedded original IPv6 flow"
    );

    // 2. `tos` (DSCP = tos >> 2): stamp DSCP=46 (EF, tos=184) and enforce via Junos family inet6 filter
    cfg_commit(
        &mut topo,
        &mut engine,
        r2,
        &[
            "set firewall family inet6 filter ONLY-EF-V6 term drop-non-ef from dscp ef except",
            "set firewall family inet6 filter ONLY-EF-V6 term drop-non-ef then discard",
            "set firewall family inet6 filter ONLY-EF-V6 term allow-ef then accept",
            "set interfaces ge-0/0/0 unit 0 family inet6 filter input ONLY-EF-V6",
        ],
    );
    let be_drop = engine.run_ping_v6_with_options(
        &mut topo,
        r1,
        r3_ip,
        &PingOptionsV6 {
            count: 1,
            ..PingOptionsV6::default()
        },
    );
    assert_eq!(
        be_drop.received, 0,
        "BE IPv6 ping (tos=None) must be dropped by `from dscp ef except`"
    );

    engine.trace_log.clear();
    let ef_ok = engine.run_ping_v6_with_options(
        &mut topo,
        r1,
        r3_ip,
        &PingOptionsV6 {
            count: 1,
            tos: Some(184),
            egress_interface: Some("ge-0/0/0.0".into()),
            ..PingOptionsV6::default()
        },
    );
    assert_eq!(
        ef_ok.received, 1,
        "EF IPv6 ping (tos=184 -> dscp=46) must pass: {:?}",
        ef_ok.lines
    );
    assert!(
        engine
            .trace_log
            .iter()
            .any(|r| r.device_id == r3 && r.inbound_frame.dscp == 46),
        "R3 must receive IPv6 frame stamped with dscp=46"
    );

    // 3. `bypass_routing`: succeeds to directly connected R2, fails to routed R3
    let bypass_direct = engine.run_ping_v6_with_options(
        &mut topo,
        r1,
        r2_ip,
        &PingOptionsV6 {
            count: 1,
            tos: Some(184),
            bypass_routing: true,
            ..PingOptionsV6::default()
        },
    );
    assert_eq!(
        bypass_direct.received, 1,
        "bypass_routing to directly connected R2 must succeed: {:?}",
        bypass_direct.lines
    );
    let bypass_routed = engine.run_ping_v6_with_options(
        &mut topo,
        r1,
        r3_ip,
        &PingOptionsV6 {
            count: 1,
            tos: Some(184),
            bypass_routing: true,
            ..PingOptionsV6::default()
        },
    );
    assert_eq!(bypass_routed.received, 0);
    assert!(
        bypass_routed
            .lines
            .iter()
            .any(|l| l.contains("bypass-routing")),
        "bypass_routing to non-direct R3 must fail with bypass-routing error: {:?}",
        bypass_routed.lines
    );

    // 4. `run_traceroute_v6_with_options`: honors `tos` (passes EF-only filter) & `bypass_routing`
    let tr_ef = engine.run_traceroute_v6_with_options(
        &mut topo,
        r1,
        r3_ip,
        8,
        None,
        None,
        Some(184),
        Some("ge-0/0/0.0"),
        false,
    );
    assert!(tr_ef.reached, "IPv6 traceroute with tos=184 must reach R3: {tr_ef:?}");
    assert_eq!(tr_ef.hops.len(), 2);
    assert_eq!(tr_ef.hops[0].responder, Some(r2_ip));
    assert_eq!(tr_ef.hops[1].responder, Some(r3_ip));

    let tr_bypass = engine.run_traceroute_v6_with_options(
        &mut topo,
        r1,
        r3_ip,
        8,
        None,
        None,
        Some(184),
        None,
        true,
    );
    assert!(
        !tr_bypass.reached,
        "IPv6 traceroute with bypass_routing=true to non-direct R3 must fail"
    );
}

#[test]
fn s41a_probe_service_v6_with_options_vrf_srx_host_inbound_junos_host_and_lo0() {
    // Part A: VRF-scoped IPv6 SSH & Telnet with explicit source IPv6 validation
    {
        let mut topo = Topology::new();
        let mut engine = SimEngine::new();
        let pe = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
        let ce = topo.add_device(DeviceKind::Router, [200.0, 0.0]);
        topo.connect(pe, "ge-0/0/0", ce, "ge-0/0/0").unwrap();

        cfg_commit(
            &mut topo,
            &mut engine,
            pe,
            &[
                "set interfaces lo0 unit 0 family inet6 address 2001:db8:ff::1/128",
                "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:50::1/64",
                "set routing-instances VRF-V6 instance-type virtual-router",
                "set routing-instances VRF-V6 interface ge-0/0/0.0",
            ],
        );
        cfg_commit(
            &mut topo,
            &mut engine,
            ce,
            &[
                "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:50::2/64",
                "set system services ssh",
                "set system services telnet",
            ],
        );

        let dst: Ipv6Addr = "2001:db8:50::2".parse().unwrap();
        let global_src: Ipv6Addr = "2001:db8:ff::1".parse().unwrap();
        let vrf_src: Ipv6Addr = "2001:db8:50::1".parse().unwrap();

        assert!(
            engine
                .probe_service_v6_with_options(
                    &mut topo,
                    pe,
                    dst,
                    ServiceProto::Ssh,
                    22,
                    "ssh admin@2001:db8:50::2",
                    None,
                    None,
                )
                .is_err(),
            "Global table IPv6 SSH probe to VRF-only target must fail"
        );
        assert!(
            engine
                .probe_service_v6_with_options(
                    &mut topo,
                    pe,
                    dst,
                    ServiceProto::Ssh,
                    22,
                    "ssh admin@2001:db8:50::2",
                    None,
                    Some("NO-SUCH-VRF"),
                )
                .is_err_and(|e| e.contains("not found")),
            "Unknown routing-instance must error"
        );
        assert!(
            engine
                .probe_service_v6_with_options(
                    &mut topo,
                    pe,
                    dst,
                    ServiceProto::Ssh,
                    22,
                    "ssh admin@2001:db8:50::2",
                    Some(global_src),
                    Some("VRF-V6"),
                )
                .is_err_and(|e| e.contains("Can't assign requested address")),
            "Source IPv6 outside VRF must fail bind check"
        );

        engine.trace_log.clear();
        let (ssh_resp, _) = engine
            .probe_service_v6_with_options(
                &mut topo,
                pe,
                dst,
                ServiceProto::Ssh,
                22,
                "ssh admin@2001:db8:50::2",
                Some(vrf_src),
                Some("VRF-V6"),
            )
            .expect("VRF-V6 IPv6 SSH probe with source must succeed");
        assert_eq!(ssh_resp, ce);
        assert!(
            engine.trace_log.iter().any(|r| {
                r.device_id == ce
                    && matches!(
                        &r.inbound_frame.payload,
                        L2Payload::Ipv6(ip6) if ip6.src_ip == vrf_src && ip6.dst_ip == dst
                    )
            }),
            "CE must observe explicit VRF source IPv6 2001:db8:50::1"
        );

        let (telnet_resp, _) = engine
            .probe_service_v6_with_options(
                &mut topo,
                pe,
                dst,
                ServiceProto::Telnet,
                23,
                "telnet 2001:db8:50::2",
                Some(vrf_src),
                Some("VRF-V6"),
            )
            .expect("VRF-V6 IPv6 Telnet probe must succeed");
        assert_eq!(telnet_resp, ce);
    }

    // Part B: SRX host-inbound-traffic, junos-host policy, and lo0 IPv6 filter enforcement
    {
        let mut topo = Topology::new();
        let mut engine = SimEngine::new();
        let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
        let srx = topo.add_device(DeviceKind::Srx, [200.0, 0.0]);
        topo.connect(r1, "ge-0/0/0", srx, "ge-0/0/0").unwrap();

        cfg_commit(
            &mut topo,
            &mut engine,
            r1,
            &["set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:1::10/64"],
        );
        cfg_commit(
            &mut topo,
            &mut engine,
            srx,
            &[
                "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:1::1/64",
                "set system services ssh",
                "set system services telnet",
                "set security zones security-zone trust interfaces ge-0/0/0.0 host-inbound-traffic system-services ssh",
            ],
        );

        let srx_ip: Ipv6Addr = "2001:db8:1::1".parse().unwrap();

        // host-inbound-traffic permits ssh, denies telnet
        assert!(
            engine
                .probe_service_v6_with_options(
                    &mut topo,
                    r1,
                    srx_ip,
                    ServiceProto::Ssh,
                    22,
                    "ssh",
                    None,
                    None,
                )
                .is_ok(),
            "SRX host-inbound-traffic allows IPv6 SSH"
        );
        assert!(
            engine
                .probe_service_v6_with_options(
                    &mut topo,
                    r1,
                    srx_ip,
                    ServiceProto::Telnet,
                    23,
                    "telnet",
                    None,
                    None,
                )
                .is_err(),
            "SRX host-inbound-traffic must deny IPv6 Telnet when only ssh is configured"
        );

        // junos-host policy denies IPv6 SSH
        cfg_commit(
            &mut topo,
            &mut engine,
            srx,
            &[
                "set security policies from-zone trust to-zone junos-host policy deny-ssh match source-address any destination-address any application junos-ssh",
                "set security policies from-zone trust to-zone junos-host policy deny-ssh then deny",
            ],
        );
        assert!(
            engine
                .probe_service_v6_with_options(
                    &mut topo,
                    r1,
                    srx_ip,
                    ServiceProto::Ssh,
                    22,
                    "ssh",
                    None,
                    None,
                )
                .is_err(),
            "SRX junos-host deny policy must block IPv6 SSH"
        );

        // Flip junos-host to permit, then block via lo0 IPv6 input filter
        cfg_commit(
            &mut topo,
            &mut engine,
            srx,
            &[
                "delete security policies from-zone trust to-zone junos-host policy deny-ssh then deny",
                "set security policies from-zone trust to-zone junos-host policy deny-ssh then permit",
                "set firewall family inet6 filter LO0-V6 term block-ssh from next-header tcp",
                "set firewall family inet6 filter LO0-V6 term block-ssh from destination-port 22",
                "set firewall family inet6 filter LO0-V6 term block-ssh then discard",
                "set firewall family inet6 filter LO0-V6 term allow-rest then accept",
                "set interfaces lo0 unit 0 family inet6 filter input LO0-V6",
            ],
        );
        assert!(
            engine
                .probe_service_v6_with_options(
                    &mut topo,
                    r1,
                    srx_ip,
                    ServiceProto::Ssh,
                    22,
                    "ssh",
                    None,
                    None,
                )
                .is_err(),
            "SRX lo0 IPv6 input filter must block IPv6 SSH"
        );

        // Remove lo0 filter -> IPv6 SSH succeeds again
        cfg_commit(
            &mut topo,
            &mut engine,
            srx,
            &["delete interfaces lo0 unit 0 family inet6 filter input"],
        );
        assert!(
            engine
                .probe_service_v6_with_options(
                    &mut topo,
                    r1,
                    srx_ip,
                    ServiceProto::Ssh,
                    22,
                    "ssh",
                    None,
                    None,
                )
                .is_ok(),
            "IPv6 SSH must succeed once lo0 filter is removed"
        );
    }
}

#[test]
fn s41a_ipv6_over_mpls_6pe_and_6vpe_push_swap_php_popvrf_ecmp_and_link_local() {
    // Part A: 6PE (Global IPv6 over IPv4-only MPLS core: Push [100, 2] -> PHP [2] -> Explicit Null Label 2,
    // and reverse Push [200, 2] -> Swap 200->201 -> Pop 201 + Label 2)
    {
        let mut topo = Topology::new();
        let mut engine = SimEngine::new();
        let ce1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
        let pe1 = topo.add_device(DeviceKind::Router, [150.0, 0.0]);
        let p1 = topo.add_device(DeviceKind::Router, [300.0, 0.0]);
        let pe2 = topo.add_device(DeviceKind::Router, [450.0, 0.0]);
        let ce2 = topo.add_device(DeviceKind::Router, [600.0, 0.0]);

        topo.connect(ce1, "ge-0/0/0", pe1, "ge-0/0/0").unwrap();
        topo.connect(pe1, "ge-0/0/1", p1, "ge-0/0/0").unwrap();
        topo.connect(p1, "ge-0/0/1", pe2, "ge-0/0/0").unwrap();
        topo.connect(pe2, "ge-0/0/1", ce2, "ge-0/0/0").unwrap();

        cfg_commit(
            &mut topo,
            &mut engine,
            ce1,
            &[
                "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:1::2/64",
                "set routing-options rib inet6.0 static route 2001:db8:2::/64 next-hop 2001:db8:1::1",
            ],
        );
        cfg_commit(
            &mut topo,
            &mut engine,
            pe1,
            &[
                "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:1::1/64",
                "set interfaces ge-0/0/1 unit 0 family inet address 10.0.12.1/30",
                "set interfaces ge-0/0/1 unit 0 family mpls",
            ],
        );
        // P1 is IPv4 + MPLS ONLY (zero IPv6 addresses!)
        cfg_commit(
            &mut topo,
            &mut engine,
            p1,
            &[
                "set interfaces ge-0/0/0 unit 0 family inet address 10.0.12.2/30",
                "set interfaces ge-0/0/0 unit 0 family mpls",
                "set interfaces ge-0/0/1 unit 0 family inet address 10.0.23.1/30",
                "set interfaces ge-0/0/1 unit 0 family mpls",
            ],
        );
        cfg_commit(
            &mut topo,
            &mut engine,
            pe2,
            &[
                "set interfaces ge-0/0/0 unit 0 family inet address 10.0.23.2/30",
                "set interfaces ge-0/0/0 unit 0 family mpls",
                "set interfaces ge-0/0/1 unit 0 family inet6 address 2001:db8:2::1/64",
            ],
        );
        cfg_commit(
            &mut topo,
            &mut engine,
            ce2,
            &[
                "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:2::2/64",
                "set routing-options rib inet6.0 static route 2001:db8:1::/64 next-hop 2001:db8:2::1",
            ],
        );

        // Install 6PE DynamicRouteV6 + MPLS LFIB (forward uses PHP leaving Label 2; return uses Swap + Pop)
        let nh_pe1_to_p1 = Ipv4Addr::new(10, 0, 12, 2).to_ipv6_mapped();
        let nh_pe2_to_p1 = Ipv4Addr::new(10, 0, 23, 1).to_ipv6_mapped();

        topo.devices.get_mut(&pe1).unwrap().dynamic_routes_v6.push(DynamicRouteV6 {
            protocol: RoutingProtocol::Bgp,
            prefix: "2001:db8:2::/64".parse::<Ipv6Cidr>().unwrap(),
            next_hop_ip: nh_pe1_to_p1,
            egress_if: "ge-0/0/1".into(),
            preference: 170,
            metric: 0,
            vrf: None,
            mpls_push_labels: vec![100, 2],
            as_path: vec![65002],
            local_pref: 100,
            med: 0,
            ecmp_next_hops: Vec::new(),
        });
        // P1 PHP for label 100 -> leaves Label 2 (IPv6 Explicit Null) for PE2
        topo.devices.get_mut(&p1).unwrap().mpls_lfib.insert(
            100,
            MplsLfibEntry {
                in_label: 100,
                prefix: "10.0.23.2/32".parse::<Ipv4Cidr>().unwrap(),
                action: MplsAction::Pop {
                    next_hop_ip: Ipv4Addr::new(10, 0, 23, 2),
                    egress_if: "ge-0/0/1".into(),
                },
            },
        );
        // Return path: PE2 pushes [200, 2] -> P1 Swaps 200 -> 201 -> PE1 Pops 201 (and then handles Label 2)
        topo.devices.get_mut(&pe2).unwrap().dynamic_routes_v6.push(DynamicRouteV6 {
            protocol: RoutingProtocol::Bgp,
            prefix: "2001:db8:1::/64".parse::<Ipv6Cidr>().unwrap(),
            next_hop_ip: nh_pe2_to_p1,
            egress_if: "ge-0/0/0".into(),
            preference: 170,
            metric: 0,
            vrf: None,
            mpls_push_labels: vec![200, 2],
            as_path: vec![65001],
            local_pref: 100,
            med: 0,
            ecmp_next_hops: Vec::new(),
        });
        topo.devices.get_mut(&p1).unwrap().mpls_lfib.insert(
            200,
            MplsLfibEntry {
                in_label: 200,
                prefix: "10.0.12.1/32".parse::<Ipv4Cidr>().unwrap(),
                action: MplsAction::Swap {
                    out_label: 201,
                    next_hop_ip: Ipv4Addr::new(10, 0, 12, 1),
                    egress_if: "ge-0/0/0".into(),
                },
            },
        );
        // PE1 pops 201 (leaving Label 2) via local delivery — wait: on PE1, 201 is swapped at P1, so PE1
        // receives [201, 2] and pops 201 with PopVrf or let's make P1 PHP 200->Pop for return too, OR test Swap on a 2-hop P1->P2!
        // Here on PE1, test Pop of 201 only if PE1 forwards, or even better: set P1 Swap 200->201 and PE1 PopVrf? No, 6PE is global!
        // Let's make PE1 have Swap? No, let's test Swap explicitly in Part B (2-P core) and PHP on both directions here!
        topo.devices.get_mut(&p1).unwrap().mpls_lfib.insert(
            200,
            MplsLfibEntry {
                in_label: 200,
                prefix: "10.0.12.1/32".parse::<Ipv4Cidr>().unwrap(),
                action: MplsAction::Pop {
                    next_hop_ip: Ipv4Addr::new(10, 0, 12, 1),
                    egress_if: "ge-0/0/0".into(),
                },
            },
        );

        // Clear all ARP/NDP caches to prove real IPv4 ARP queueing of MPLS-labeled IPv6 frames!
        for d in topo.devices.values_mut() {
            d.arp_table.clear();
            d.arp_cache_by_if.clear();
            d.ndp_table.clear();
            d.ndp_cache_by_if.clear();
        }

        // Verify routing table & forwarding-table formatting on PE1
        let rt6 = format_routing_table_with_options(&topo.devices[&pe1], Some("inet6.0"), None, Some("bgp"));
        assert!(
            rt6.contains("2001:db8:2::/64") && rt6.contains("::ffff:10.0.12.2") && rt6.contains("Push 100 2"),
            "inet6.0 must show 6PE route with IPv4-mapped next-hop and Push 100 2:\n{rt6}"
        );
        let ft6 = format_forwarding_table_with_options(&topo.devices[&pe1], Some("inet6.0"), None, None);
        assert!(
            ft6.contains("Push 100 2"),
            "forwarding-table family inet6 must include active 6PE Push 100 2 route:\n{ft6}"
        );

        // CE1 -> CE2 IPv6 ping across IPv4-only MPLS core!
        engine.trace_log.clear();
        let res = engine.run_ping_v6(&mut topo, ce1, "2001:db8:2::2".parse().unwrap(), 2);
        assert_eq!(
            res.received, 2,
            "6PE CE1 -> CE2 IPv6 ping across IPv4-only MPLS core must succeed: {:?}",
            res.lines
        );

        // Verify PE1 triggered IPv4 ARP for 10.0.12.2, pushed [100, 2], P1 PHP'd to [2], and PE2 delivered unwrapped IPv6!
        assert!(
            engine.trace_log.iter().any(|r| {
                r.device_id == p1
                    && matches!(&r.inbound_frame.payload, L2Payload::Arp(a) if a.target_ip == Ipv4Addr::new(10, 0, 12, 2))
            }),
            "PE1 must resolve IPv4-mapped 6PE next-hop via real IPv4 ARP Request"
        );
        assert!(
            engine.trace_log.iter().any(|r| {
                r.device_id == p1
                    && r.inbound_frame.ethertype == 0x8847
                    && r.inbound_frame.mpls_labels.len() == 2
                    && r.inbound_frame.mpls_labels[0].label == 100
                    && r.inbound_frame.mpls_labels[1].label == 2
                    && matches!(&r.inbound_frame.payload, L2Payload::Ipv6(_))
            }),
            "P1 must receive IPv6-over-MPLS frame with EtherType 0x8847 and dual stack [100, 2]"
        );
        assert!(
            engine.trace_log.iter().any(|r| {
                r.device_id == pe2
                    && r.inbound_frame.ethertype == 0x8847
                    && r.inbound_frame.mpls_labels.len() == 1
                    && r.inbound_frame.mpls_labels[0].label == 2
                    && r.inbound_frame.mpls_labels[0].bos
                    && matches!(&r.inbound_frame.payload, L2Payload::Ipv6(_))
            }),
            "PE2 must receive PHP'd IPv6-over-MPLS frame with Explicit Null Label 2 (BoS=1)"
        );
        assert!(
            engine.trace_log.iter().any(|r| {
                r.device_id == ce2
                    && r.inbound_frame.ethertype == 0x86dd
                    && r.inbound_frame.mpls_labels.is_empty()
                    && matches!(&r.inbound_frame.payload, L2Payload::Ipv6(_))
            }),
            "CE2 must receive clean unwrapped IPv6 frame (EtherType 0x86dd)"
        );

        // Local PE2 IPv6 delivery via Explicit Null Label 2 BEFORE `top.ttl <= 1`
        let pe2_local = engine.run_ping_v6_with_options(
            &mut topo,
            ce1,
            "2001:db8:2::1".parse().unwrap(),
            &PingOptionsV6 {
                count: 1,
                ttl: Some(3), // CE1(3) -> PE1 dec->2 (MPLS TTL=2) -> P1 PHP dec->1 -> PE2 receives top.ttl==1!
                ..PingOptionsV6::default()
            },
        );
        assert_eq!(
            pe2_local.received, 1,
            "PE2 local IPv6 delivery via Explicit Null Label 2 must succeed even when top.ttl == 1: {:?}",
            pe2_local.lines
        );
    }

    // Part B: 6VPE (VRF IPv6 over 2-P IPv4 MPLS core: Push [300, 16] -> P1 Swap 300->301 -> P2 PHP [16] -> PE2 PopVrf CUST-V6)
    {
        let mut topo = Topology::new();
        let mut engine = SimEngine::new();
        let ce1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
        let pe1 = topo.add_device(DeviceKind::Router, [150.0, 0.0]);
        let p1 = topo.add_device(DeviceKind::Router, [300.0, 0.0]);
        let p2 = topo.add_device(DeviceKind::Router, [450.0, 0.0]);
        let pe2 = topo.add_device(DeviceKind::Router, [600.0, 0.0]);
        let ce2 = topo.add_device(DeviceKind::Router, [750.0, 0.0]);

        topo.connect(ce1, "ge-0/0/0", pe1, "ge-0/0/0").unwrap();
        topo.connect(pe1, "ge-0/0/1", p1, "ge-0/0/0").unwrap();
        topo.connect(p1, "ge-0/0/1", p2, "ge-0/0/0").unwrap();
        topo.connect(p2, "ge-0/0/1", pe2, "ge-0/0/0").unwrap();
        topo.connect(pe2, "ge-0/0/1", ce2, "ge-0/0/0").unwrap();

        cfg_commit(
            &mut topo,
            &mut engine,
            ce1,
            &[
                "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:a1::2/64",
                "set routing-options rib inet6.0 static route 2001:db8:a2::/64 next-hop 2001:db8:a1::1",
            ],
        );
        cfg_commit(
            &mut topo,
            &mut engine,
            pe1,
            &[
                "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:a1::1/64",
                "set interfaces ge-0/0/1 unit 0 family inet address 10.1.12.1/30",
                "set interfaces ge-0/0/1 unit 0 family mpls",
                "set routing-instances CUST-V6 instance-type vrf",
                "set routing-instances CUST-V6 interface ge-0/0/0.0",
                "set routing-instances CUST-V6 route-distinguisher 65000:6",
                "set routing-instances CUST-V6 vrf-target target:65000:6",
            ],
        );
        cfg_commit(
            &mut topo,
            &mut engine,
            p1,
            &[
                "set interfaces ge-0/0/0 unit 0 family inet address 10.1.12.2/30",
                "set interfaces ge-0/0/0 unit 0 family mpls",
                "set interfaces ge-0/0/1 unit 0 family inet address 10.1.23.1/30",
                "set interfaces ge-0/0/1 unit 0 family mpls",
            ],
        );
        cfg_commit(
            &mut topo,
            &mut engine,
            p2,
            &[
                "set interfaces ge-0/0/0 unit 0 family inet address 10.1.23.2/30",
                "set interfaces ge-0/0/0 unit 0 family mpls",
                "set interfaces ge-0/0/1 unit 0 family inet address 10.1.34.1/30",
                "set interfaces ge-0/0/1 unit 0 family mpls",
            ],
        );
        cfg_commit(
            &mut topo,
            &mut engine,
            pe2,
            &[
                "set interfaces ge-0/0/0 unit 0 family inet address 10.1.34.2/30",
                "set interfaces ge-0/0/0 unit 0 family mpls",
                "set interfaces ge-0/0/1 unit 0 family inet6 address 2001:db8:a2::1/64",
                "set routing-instances CUST-V6 instance-type vrf",
                "set routing-instances CUST-V6 interface ge-0/0/1.0",
                "set routing-instances CUST-V6 route-distinguisher 65000:6",
                "set routing-instances CUST-V6 vrf-target target:65000:6",
            ],
        );
        cfg_commit(
            &mut topo,
            &mut engine,
            ce2,
            &[
                "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:a2::2/64",
                "set routing-options rib inet6.0 static route 2001:db8:a1::/64 next-hop 2001:db8:a2::1",
            ],
        );

        // Forward 6VPE: PE1 pushes [300, 16] -> P1 Swaps 300->301 -> P2 PHP 301 -> PE2 PopVrf(16, CUST-V6)
        topo.devices.get_mut(&pe1).unwrap().dynamic_routes_v6.push(DynamicRouteV6 {
            protocol: RoutingProtocol::L3Vpn,
            prefix: "2001:db8:a2::/64".parse::<Ipv6Cidr>().unwrap(),
            next_hop_ip: Ipv4Addr::new(10, 1, 12, 2).to_ipv6_mapped(),
            egress_if: "ge-0/0/1".into(),
            preference: 170,
            metric: 0,
            vrf: Some("CUST-V6".into()),
            mpls_push_labels: vec![300, 16],
            as_path: Vec::new(),
            local_pref: 100,
            med: 0,
            ecmp_next_hops: Vec::new(),
        });
        topo.devices.get_mut(&p1).unwrap().mpls_lfib.insert(
            300,
            MplsLfibEntry {
                in_label: 300,
                prefix: "10.1.34.2/32".parse::<Ipv4Cidr>().unwrap(),
                action: MplsAction::Swap {
                    out_label: 301,
                    next_hop_ip: Ipv4Addr::new(10, 1, 23, 2),
                    egress_if: "ge-0/0/1".into(),
                },
            },
        );
        topo.devices.get_mut(&p2).unwrap().mpls_lfib.insert(
            301,
            MplsLfibEntry {
                in_label: 301,
                prefix: "10.1.34.2/32".parse::<Ipv4Cidr>().unwrap(),
                action: MplsAction::Pop {
                    next_hop_ip: Ipv4Addr::new(10, 1, 34, 2),
                    egress_if: "ge-0/0/1".into(),
                },
            },
        );
        topo.devices.get_mut(&pe2).unwrap().mpls_lfib.insert(
            16,
            MplsLfibEntry {
                in_label: 16,
                prefix: "0.0.0.0/0".parse::<Ipv4Cidr>().unwrap(),
                action: MplsAction::PopVrf {
                    vrf_name: "CUST-V6".into(),
                    dst_prefix: "0.0.0.0/0".parse::<Ipv4Cidr>().unwrap(),
                    v6_prefix: Some("2001:db8:a2::/64".parse::<Ipv6Cidr>().unwrap()),
                },
            },
        );

        // Return 6VPE: PE2 pushes [400, 17] -> P2 Swaps 400->401 -> P1 PHP 401 -> PE1 PopVrf(17, CUST-V6)
        topo.devices.get_mut(&pe2).unwrap().dynamic_routes_v6.push(DynamicRouteV6 {
            protocol: RoutingProtocol::L3Vpn,
            prefix: "2001:db8:a1::/64".parse::<Ipv6Cidr>().unwrap(),
            next_hop_ip: Ipv4Addr::new(10, 1, 34, 1).to_ipv6_mapped(),
            egress_if: "ge-0/0/0".into(),
            preference: 170,
            metric: 0,
            vrf: Some("CUST-V6".into()),
            mpls_push_labels: vec![400, 17],
            as_path: Vec::new(),
            local_pref: 100,
            med: 0,
            ecmp_next_hops: Vec::new(),
        });
        topo.devices.get_mut(&p2).unwrap().mpls_lfib.insert(
            400,
            MplsLfibEntry {
                in_label: 400,
                prefix: "10.1.12.1/32".parse::<Ipv4Cidr>().unwrap(),
                action: MplsAction::Swap {
                    out_label: 401,
                    next_hop_ip: Ipv4Addr::new(10, 1, 23, 1),
                    egress_if: "ge-0/0/0".into(),
                },
            },
        );
        topo.devices.get_mut(&p1).unwrap().mpls_lfib.insert(
            401,
            MplsLfibEntry {
                in_label: 401,
                prefix: "10.1.12.1/32".parse::<Ipv4Cidr>().unwrap(),
                action: MplsAction::Pop {
                    next_hop_ip: Ipv4Addr::new(10, 1, 12, 1),
                    egress_if: "ge-0/0/0".into(),
                },
            },
        );
        topo.devices.get_mut(&pe1).unwrap().mpls_lfib.insert(
            17,
            MplsLfibEntry {
                in_label: 17,
                prefix: "0.0.0.0/0".parse::<Ipv4Cidr>().unwrap(),
                action: MplsAction::PopVrf {
                    vrf_name: "CUST-V6".into(),
                    dst_prefix: "0.0.0.0/0".parse::<Ipv4Cidr>().unwrap(),
                    v6_prefix: Some("2001:db8:a1::/64".parse::<Ipv6Cidr>().unwrap()),
                },
            },
        );

        let vrf_rt6 = format_routing_table_with_options(
            &topo.devices[&pe1],
            Some("CUST-V6.inet6.0"),
            None,
            Some("bgp"),
        );
        assert!(
            vrf_rt6.contains("2001:db8:a2::/64")
                && vrf_rt6.contains("Push 300 16")
                && vrf_rt6.contains("::ffff:10.1.12.2"),
            "CUST-V6.inet6.0 must show active 6VPE L3VPN route:\n{vrf_rt6}"
        );

        let res = engine.run_ping_v6(&mut topo, ce1, "2001:db8:a2::2".parse().unwrap(), 2);
        assert_eq!(
            res.received, 2,
            "6VPE CE1 -> CE2 IPv6 ping across Swap + PHP + PopVrf core must succeed: {:?}",
            res.lines
        );

        // PE2 local VRF IPv6 delivery via PopVrf BEFORE `top.ttl <= 1`
        let pe2_vrf_local = engine.run_ping_v6_with_options(
            &mut topo,
            ce1,
            "2001:db8:a2::1".parse().unwrap(),
            &PingOptionsV6 {
                count: 1,
                ttl: Some(4), // CE1(4)->PE1(3)->P1(2)->P2(1)->PE2 receives top.ttl==1!
                ..PingOptionsV6::default()
            },
        );
        assert_eq!(
            pe2_vrf_local.received, 1,
            "PE2 local VRF IPv6 delivery via PopVrf must succeed when top.ttl == 1: {:?}",
            pe2_vrf_local.lines
        );
    }

    // Part C: DynamicRouteV6 link-local `fe80::` next-hop + PC IPv6 HTTP over `dynamic_routes_v6`
    {
        let mut topo = Topology::new();
        let mut engine = SimEngine::new();
        let pc = topo.add_device(DeviceKind::Pc, [0.0, 0.0]);
        let r1 = topo.add_device(DeviceKind::Router, [150.0, 0.0]);
        let r2 = topo.add_device(DeviceKind::Router, [300.0, 0.0]);
        let srv = topo.add_device(DeviceKind::Pc, [450.0, 0.0]);

        topo.connect(pc, "eth0", r1, "ge-0/0/0").unwrap();
        topo.connect(r1, "ge-0/0/1", r2, "ge-0/0/0").unwrap();
        topo.connect(r2, "ge-0/0/1", srv, "eth0").unwrap();

        setup_pc_v6(&mut topo, pc, "PC-V6", "2001:db8:10::10/64", Some("2001:db8:10::1"));
        setup_pc_v6(&mut topo, srv, "SRV-V6", "2001:db8:20::10/64", Some("2001:db8:20::1"));
        if let Some(h) = topo.devices.get_mut(&srv).and_then(|d| d.host.as_mut()) {
            h.services.http_enabled = true;
            h.services.http_title = "IPv6 Dynamic OK".into();
        }

        cfg_commit(
            &mut topo,
            &mut engine,
            r1,
            &[
                "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:10::1/64",
                "set interfaces ge-0/0/1 unit 0 family inet6 address 2001:db8:12::1/64",
            ],
        );
        cfg_commit(
            &mut topo,
            &mut engine,
            r2,
            &[
                "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:12::2/64",
                "set interfaces ge-0/0/1 unit 0 family inet6 address 2001:db8:20::1/64",
            ],
        );

        let ll_from_mac = |mac: MacAddr| -> Ipv6Addr {
            let m = mac.0;
            Ipv6Addr::new(
                0xfe80,
                0,
                0,
                0,
                u16::from_be_bytes([m[0] ^ 0x02, m[1]]),
                u16::from_be_bytes([m[2], 0xff]),
                u16::from_be_bytes([0xfe, m[3]]),
                u16::from_be_bytes([m[4], m[5]]),
            )
        };
        let r2_ll = ll_from_mac(topo.devices[&r2].interfaces["ge-0/0/0"].mac);
        let r1_ll = ll_from_mac(topo.devices[&r1].interfaces["ge-0/0/1"].mac);

        topo.devices.get_mut(&r1).unwrap().dynamic_routes_v6.push(DynamicRouteV6 {
            protocol: RoutingProtocol::Ospf,
            prefix: "2001:db8:20::/64".parse::<Ipv6Cidr>().unwrap(),
            next_hop_ip: r2_ll,
            egress_if: "ge-0/0/1".into(),
            preference: 10,
            metric: 1,
            vrf: None,
            mpls_push_labels: Vec::new(),
            as_path: Vec::new(),
            local_pref: 0,
            med: 0,
            ecmp_next_hops: Vec::new(),
        });
        topo.devices.get_mut(&r2).unwrap().dynamic_routes_v6.push(DynamicRouteV6 {
            protocol: RoutingProtocol::Ospf,
            prefix: "2001:db8:10::/64".parse::<Ipv6Cidr>().unwrap(),
            next_hop_ip: r1_ll,
            egress_if: "ge-0/0/0".into(),
            preference: 10,
            metric: 1,
            vrf: None,
            mpls_push_labels: Vec::new(),
            as_path: Vec::new(),
            local_pref: 0,
            med: 0,
            ecmp_next_hops: Vec::new(),
        });

        // 1. Ping over OSPFv3-style link-local fe80:: next-hop
        let p = engine.run_ping_v6(&mut topo, pc, "2001:db8:20::10".parse().unwrap(), 1);
        assert_eq!(
            p.received, 1,
            "IPv6 ping over link-local fe80:: DynamicRouteV6 next-hop must succeed: {:?}",
            p.lines
        );

        // 2. PC IPv6 HTTP `browser_fetch` over `dynamic_routes_v6` with link-local next-hop!
        let http = browser_fetch(&mut topo, &mut engine, pc, "http://[2001:db8:20::10]/");
        assert!(
            matches!(http, BrowserFetchResult::WebPage { status_code: 200, .. }),
            "PC IPv6 HTTP probe must route via dynamic_routes_v6 with link-local next-hop: {http:?}"
        );
    }

    // Part D: ECMP across tied `DynamicRouteV6` entries (both routing-table formatting & flow-hashed data plane)
    {
        let mut topo = Topology::new();
        let mut engine = SimEngine::new();
        let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
        let r2 = topo.add_device(DeviceKind::Router, [150.0, -60.0]);
        let r3 = topo.add_device(DeviceKind::Router, [150.0, 60.0]);
        let r4 = topo.add_device(DeviceKind::Router, [300.0, 0.0]);

        topo.connect(r1, "ge-0/0/0", r2, "ge-0/0/0").unwrap();
        topo.connect(r1, "ge-0/0/1", r3, "ge-0/0/0").unwrap();
        topo.connect(r2, "ge-0/0/1", r4, "ge-0/0/0").unwrap();
        topo.connect(r3, "ge-0/0/1", r4, "ge-0/0/1").unwrap();

        cfg_commit(
            &mut topo,
            &mut engine,
            r1,
            &[
                "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:12::1/64",
                "set interfaces ge-0/0/1 unit 0 family inet6 address 2001:db8:13::1/64",
                "set policy-options policy-statement LB then load-balance per-packet",
                "set routing-options forwarding-table export LB",
            ],
        );
        cfg_commit(
            &mut topo,
            &mut engine,
            r2,
            &[
                "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:12::2/64",
                "set interfaces ge-0/0/1 unit 0 family inet6 address 2001:db8:24::1/64",
                "set routing-options rib inet6.0 static route 2001:db8:4::/64 next-hop 2001:db8:24::2",
                "set routing-options rib inet6.0 static route 2001:db8:13::/64 next-hop 2001:db8:12::1",
            ],
        );
        cfg_commit(
            &mut topo,
            &mut engine,
            r3,
            &[
                "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:13::2/64",
                "set interfaces ge-0/0/1 unit 0 family inet6 address 2001:db8:34::1/64",
                "set routing-options rib inet6.0 static route 2001:db8:4::/64 next-hop 2001:db8:34::2",
                "set routing-options rib inet6.0 static route 2001:db8:12::/64 next-hop 2001:db8:13::1",
            ],
        );
        cfg_commit(
            &mut topo,
            &mut engine,
            r4,
            &[
                "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:24::2/64",
                "set interfaces ge-0/0/1 unit 0 family inet6 address 2001:db8:34::2/64",
                "set interfaces lo0 unit 0 family inet6 address 2001:db8:4::1/64",
                "set interfaces lo0 unit 0 family inet6 address 2001:db8:4::2/64",
                "set interfaces lo0 unit 0 family inet6 address 2001:db8:4::3/64",
                "set interfaces lo0 unit 0 family inet6 address 2001:db8:4::4/64",
                "set interfaces lo0 unit 0 family inet6 address 2001:db8:4::5/64",
                "set interfaces lo0 unit 0 family inet6 address 2001:db8:4::6/64",
                "set interfaces lo0 unit 0 family inet6 address 2001:db8:4::7/64",
                "set interfaces lo0 unit 0 family inet6 address 2001:db8:4::8/64",
                "set interfaces lo0 unit 0 family inet6 address 2001:db8:4::9/64",
                "set interfaces lo0 unit 0 family inet6 address 2001:db8:4::a/64",
                "set interfaces lo0 unit 0 family inet6 address 2001:db8:4::b/64",
                "set interfaces lo0 unit 0 family inet6 address 2001:db8:4::c/64",
                "set routing-options rib inet6.0 static route 2001:db8:12::/64 next-hop 2001:db8:24::1",
                "set routing-options rib inet6.0 static route 2001:db8:13::/64 next-hop 2001:db8:34::1",
            ],
        );

        let r1_dev = topo.devices.get_mut(&r1).unwrap();
        r1_dev.dynamic_routes_v6.push(DynamicRouteV6 {
            protocol: RoutingProtocol::Isis,
            prefix: "2001:db8:4::/64".parse::<Ipv6Cidr>().unwrap(),
            next_hop_ip: "2001:db8:12::2".parse().unwrap(),
            egress_if: "ge-0/0/0".into(),
            preference: 18,
            metric: 10,
            vrf: None,
            mpls_push_labels: Vec::new(),
            as_path: Vec::new(),
            local_pref: 0,
            med: 0,
            ecmp_next_hops: Vec::new(),
        });
        r1_dev.dynamic_routes_v6.push(DynamicRouteV6 {
            protocol: RoutingProtocol::Isis,
            prefix: "2001:db8:4::/64".parse::<Ipv6Cidr>().unwrap(),
            next_hop_ip: "2001:db8:13::2".parse().unwrap(),
            egress_if: "ge-0/0/1".into(),
            preference: 18,
            metric: 10,
            vrf: None,
            mpls_push_labels: Vec::new(),
            as_path: Vec::new(),
            local_pref: 0,
            med: 0,
            ecmp_next_hops: Vec::new(),
        });

        let rt6_ecmp = format_routing_table_with_options(
            &topo.devices[&r1],
            Some("inet6.0"),
            None,
            Some("is-is"),
        );
        assert!(
            rt6_ecmp.contains("> to 2001:db8:12::2 via ge-0/0/0")
                && rt6_ecmp.contains("> to 2001:db8:13::2 via ge-0/0/1"),
            "inet6.0 must coalesce both tied IS-ISv6 ECMP next-hops:\n{rt6_ecmp}"
        );

        let mut hit_r2 = false;
        let mut hit_r3 = false;
        for host_idx in 1u16..=12 {
            let dst: Ipv6Addr = format!("2001:db8:4::{host_idx:x}").parse().unwrap();
            engine.trace_log.clear();
            let ping = engine.run_ping_v6(&mut topo, r1, dst, 1);
            assert_eq!(ping.received, 1, "ECMP IPv6 ping to {dst} must succeed");
            if engine.trace_log.iter().any(|r| {
                r.device_id == r2
                    && matches!(
                        &r.inbound_frame.payload,
                        L2Payload::Ipv6(ip6) if ip6.dst_ip == dst
                    )
            }) {
                hit_r2 = true;
            }
            if engine.trace_log.iter().any(|r| {
                r.device_id == r3
                    && matches!(
                        &r.inbound_frame.payload,
                        L2Payload::Ipv6(ip6) if ip6.dst_ip == dst
                    )
            }) {
                hit_r3 = true;
            }
        }
        assert!(
            hit_r2 && hit_r3,
            "ECMP across tied DynamicRouteV6 entries must load-balance across both R2 ({hit_r2}) and R3 ({hit_r3})"
        );
    }
}

#[test]
fn s41c_h03_leaked_static_discard_reject_and_bare_show_route_v6_real_cli() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();

    let host = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    let r1 = topo.add_device(DeviceKind::Router, [150.0, 0.0]);
    topo.connect(host, "ge-0/0/0", r1, "ge-0/0/0").unwrap();

    cfg_commit(
        &mut topo,
        &mut engine,
        host,
        &[
            "set system host-name HOST",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.10.0.2/30",
            "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:10::2/64",
            "set routing-options static route 0.0.0.0/0 next-hop 10.10.0.1",
            "set routing-options rib inet6.0 static route ::/0 next-hop 2001:db8:10::1",
        ],
    );

    // On R1:
    // - VR-SRC defines Static Discard and Static Reject routes (IPv4 & IPv6)
    // - VR-DST imports them via real CLI `instance-import` policy!
    // - Master also has an IPv6 route so we verify bare `show route` includes `inet6.0`.
    cfg_commit(
        &mut topo,
        &mut engine,
        r1,
        &[
            "set system host-name R1",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.10.0.1/30",
            "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:10::1/64",
            "set interfaces lo0 unit 0 family inet address 1.1.1.1/32",
            "set interfaces lo0 unit 0 family inet6 address 2001:db8:1::1/128",
            "set policy-options policy-statement IMP-SRC term t1 from instance VR-SRC",
            "set policy-options policy-statement IMP-SRC term t1 from protocol static",
            "set policy-options policy-statement IMP-SRC term t1 then accept",
            "set policy-options policy-statement IMP-SRC term t2 then reject",
            "set routing-instances VR-SRC instance-type virtual-router",
            "set routing-instances VR-SRC routing-options static route 198.51.100.0/24 discard",
            "set routing-instances VR-SRC routing-options static route 203.0.113.0/24 reject",
            "set routing-instances VR-SRC routing-options rib VR-SRC.inet6.0 static route 2001:db8:dead::/48 discard",
            "set routing-instances VR-SRC routing-options rib VR-SRC.inet6.0 static route 2001:db8:beef::/48 reject",
            "set routing-instances VR-DST instance-type virtual-router",
            "set routing-instances VR-DST interface ge-0/0/0.0",
            "set routing-instances VR-DST routing-options instance-import [ IMP-SRC ]",
        ],
    );

    // 1. RIB verification: leaked Static Discard & Reject routes MUST be active (`*[Static/5]`)
    let vrdst_v4 = op(&mut topo, &mut engine, r1, "show route table VR-DST.inet.0");
    assert!(
        vrdst_v4.contains("198.51.100.0/24")
            && vrdst_v4.contains("*[Static/5]")
            && vrdst_v4.contains("> Discard"),
        "VR-DST.inet.0 must show leaked Static Discard route as active:\n{vrdst_v4}"
    );
    assert!(
        vrdst_v4.contains("203.0.113.0/24") && vrdst_v4.contains("> Reject"),
        "VR-DST.inet.0 must show leaked Static Reject route as active:\n{vrdst_v4}"
    );

    let vrdst_v6 = op(&mut topo, &mut engine, r1, "show route table VR-DST.inet6.0");
    assert!(
        vrdst_v6.contains("2001:db8:dead::/48")
            && vrdst_v6.contains("*[Static/5]")
            && vrdst_v6.contains("> Discard"),
        "VR-DST.inet6.0 must show leaked IPv6 Static Discard route as active:\n{vrdst_v6}"
    );
    assert!(
        vrdst_v6.contains("2001:db8:beef::/48") && vrdst_v6.contains("> Reject"),
        "VR-DST.inet6.0 must show leaked IPv6 Static Reject route as active:\n{vrdst_v6}"
    );

    // 2. Data-plane IPv4: Discard drops silently, Reject returns real ICMP Destination Unreachable!
    let v4_disc = engine.run_ping(&mut topo, host, Ipv4Addr::new(198, 51, 100, 5), 1);
    assert_eq!(v4_disc.received, 0);
    assert!(
        !v4_disc
            .lines
            .iter()
            .any(|l| l.to_ascii_lowercase().contains("unreachable")),
        "Leaked Static Discard v4 must drop silently without Unreachable: {:?}",
        v4_disc.lines
    );

    let v4_rej = engine.run_ping(&mut topo, host, Ipv4Addr::new(203, 0, 113, 5), 1);
    assert_eq!(v4_rej.received, 0);
    assert!(
        v4_rej
            .lines
            .iter()
            .any(|l| l.to_ascii_lowercase().contains("unreachable")),
        "Leaked Static Reject v4 must return real ICMP Destination Unreachable: {:?}",
        v4_rej.lines
    );

    // 3. Data-plane IPv6: Discard drops silently, Reject returns real ICMPv6 Destination Unreachable!
    let v6_disc = engine.run_ping_v6(&mut topo, host, "2001:db8:dead::5".parse().unwrap(), 1);
    assert_eq!(v6_disc.received, 0);
    assert!(
        !v6_disc
            .lines
            .iter()
            .any(|l| l.to_ascii_lowercase().contains("unreachable")),
        "Leaked Static Discard v6 must drop silently without Unreachable: {:?}",
        v6_disc.lines
    );

    let v6_rej = engine.run_ping_v6(&mut topo, host, "2001:db8:beef::5".parse().unwrap(), 1);
    assert_eq!(v6_rej.received, 0);
    assert!(
        v6_rej
            .lines
            .iter()
            .any(|l| l.to_ascii_lowercase().contains("unreachable")),
        "Leaked Static Reject v6 must return real ICMPv6 Destination Unreachable: {:?}",
        v6_rej.lines
    );

    // 4. Bare `show route` on dual-stack R1 MUST include BOTH `inet.0` and `inet6.0`!
    let bare_rt = op(&mut topo, &mut engine, r1, "show route");
    assert!(
        bare_rt.contains("inet.0:")
            && bare_rt.contains("1.1.1.1/32")
            && bare_rt.contains("inet6.0:")
            && bare_rt.contains("2001:db8:1::1/128"),
        "Bare `show route` on dual-stack router must show both inet.0 and inet6.0:\n{bare_rt}"
    );
}

#[test]
fn s41c_h09_next_table_miss_no_source_fallback_and_vrf_v6_qnh_failover() {
    // Part A: `next-table` miss MUST return unreachable instead of falling back to a shorter
    // source-table default route (both IPv4 and IPv6)!
    {
        let mut topo = Topology::new();
        let mut engine = SimEngine::new();

        let src = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
        let hub = topo.add_device(DeviceKind::Router, [150.0, 0.0]);
        let r_target = topo.add_device(DeviceKind::Router, [300.0, -80.0]);
        let r_fallback = topo.add_device(DeviceKind::Router, [300.0, 80.0]);

        topo.connect(src, "ge-0/0/0", hub, "ge-0/0/0").unwrap();
        topo.connect(hub, "ge-0/0/1", r_target, "ge-0/0/0").unwrap();
        topo.connect(hub, "ge-0/0/2", r_fallback, "ge-0/0/0").unwrap();

        cfg_commit(
            &mut topo,
            &mut engine,
            src,
            &[
                "set system host-name SRC",
                "set interfaces ge-0/0/0 unit 0 family inet address 10.1.0.2/30",
                "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:1::2/64",
                "set routing-options static route 0.0.0.0/0 next-hop 10.1.0.1",
                "set routing-options rib inet6.0 static route ::/0 next-hop 2001:db8:1::1",
            ],
        );
        cfg_commit(
            &mut topo,
            &mut engine,
            r_target,
            &[
                "set system host-name TARGET",
                "set interfaces ge-0/0/0 unit 0 family inet address 192.168.1.2/24",
                "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:bb:1::2/64",
                "set routing-options static route 0.0.0.0/0 next-hop 192.168.1.1",
                "set routing-options rib inet6.0 static route ::/0 next-hop 2001:db8:bb:1::1",
            ],
        );
        // R_FALLBACK owns the missing destination IPs (192.168.99.1 and 2001:db8:bb:99::1) on lo0
        // so if `next-table` wrongly fell back to VR-A's default route, pings WOULD wrongly succeed!
        cfg_commit(
            &mut topo,
            &mut engine,
            r_fallback,
            &[
                "set system host-name FALLBACK",
                "set interfaces ge-0/0/0 unit 0 family inet address 10.2.0.2/30",
                "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:2::2/64",
                "set interfaces lo0 unit 0 family inet address 192.168.99.1/32",
                "set interfaces lo0 unit 0 family inet6 address 2001:db8:bb:99::1/128",
                "set routing-options static route 0.0.0.0/0 next-hop 10.2.0.1",
                "set routing-options rib inet6.0 static route ::/0 next-hop 2001:db8:2::1",
            ],
        );
        cfg_commit(
            &mut topo,
            &mut engine,
            hub,
            &[
                "set system host-name HUB",
                "set interfaces ge-0/0/0 unit 0 family inet address 10.1.0.1/30",
                "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:1::1/64",
                "set interfaces ge-0/0/1 unit 0 family inet address 192.168.1.1/24",
                "set interfaces ge-0/0/1 unit 0 family inet6 address 2001:db8:bb:1::1/64",
                "set interfaces ge-0/0/2 unit 0 family inet address 10.2.0.1/30",
                "set interfaces ge-0/0/2 unit 0 family inet6 address 2001:db8:2::1/64",
                "set routing-instances VR-A instance-type virtual-router",
                "set routing-instances VR-A interface ge-0/0/0.0",
                "set routing-instances VR-A interface ge-0/0/2.0",
                "set routing-instances VR-A routing-options static route 0.0.0.0/0 next-hop 10.2.0.2",
                "set routing-instances VR-A routing-options static route 192.168.0.0/16 next-table VR-B.inet.0",
                "set routing-instances VR-A routing-options rib VR-A.inet6.0 static route ::/0 next-hop 2001:db8:2::2",
                "set routing-instances VR-A routing-options rib VR-A.inet6.0 static route 2001:db8:bb::/48 next-table VR-B.inet6.0",
                "set routing-instances VR-B instance-type virtual-router",
                "set routing-instances VR-B interface ge-0/0/1.0",
                "set routing-instances VR-B routing-options static route 10.1.0.0/30 next-table VR-A.inet.0",
                "set routing-instances VR-B routing-options rib VR-B.inet6.0 static route 2001:db8:1::/64 next-table VR-A.inet6.0",
            ],
        );

        // Positive: prefixes present in VR-B succeed via next-table
        assert_eq!(
            engine.run_ping(&mut topo, src, Ipv4Addr::new(192, 168, 1, 2), 1).received,
            1
        );
        assert_eq!(
            engine
                .run_ping_v6(&mut topo, src, "2001:db8:bb:1::2".parse().unwrap(), 1)
                .received,
            1
        );

        // Negative (H-09): prefix matched by `next-table` in VR-A, MISSING in VR-B, MUST return
        // unreachable and MUST NOT fall back to VR-A's shorter `0.0.0.0/0` / `::/0` to R_FALLBACK!
        let miss_v4 = engine.run_ping(&mut topo, src, Ipv4Addr::new(192, 168, 99, 1), 1);
        assert_eq!(
            miss_v4.received, 0,
            "IPv4 next-table miss MUST NOT fall back to source table default route: {:?}",
            miss_v4.lines
        );
        assert!(
            miss_v4
                .lines
                .iter()
                .any(|l| l.to_ascii_lowercase().contains("unreachable")),
            "IPv4 next-table miss should report unreachable: {:?}",
            miss_v4.lines
        );

        let miss_v6 = engine.run_ping_v6(&mut topo, src, "2001:db8:bb:99::1".parse().unwrap(), 1);
        assert_eq!(
            miss_v6.received, 0,
            "IPv6 next-table miss MUST NOT fall back to source table default route: {:?}",
            miss_v6.lines
        );
        assert!(
            miss_v6
                .lines
                .iter()
                .any(|l| l.to_ascii_lowercase().contains("unreachable")),
            "IPv6 next-table miss should report unreachable: {:?}",
            miss_v6.lines
        );
    }

    // Part B: VRF IPv6 `qualified-next-hop` primary -> backup failover
    {
        let mut topo = Topology::new();
        let mut engine = SimEngine::new();

        let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
        let r2 = topo.add_device(DeviceKind::Router, [150.0, -80.0]);
        let r3 = topo.add_device(DeviceKind::Router, [150.0, 80.0]);
        let dst = topo.add_device(DeviceKind::Router, [300.0, 0.0]);

        let link_primary = topo.connect(r1, "ge-0/0/0", r2, "ge-0/0/0").unwrap();
        topo.connect(r1, "ge-0/0/1", r3, "ge-0/0/0").unwrap();
        topo.connect(r2, "ge-0/0/1", dst, "ge-0/0/0").unwrap();
        topo.connect(r3, "ge-0/0/1", dst, "ge-0/0/1").unwrap();

        cfg_commit(
            &mut topo,
            &mut engine,
            r1,
            &[
                "set system host-name R1",
                "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:12::1/64",
                "set interfaces ge-0/0/1 unit 0 family inet6 address 2001:db8:13::1/64",
                "set routing-instances VR-QNH instance-type virtual-router",
                "set routing-instances VR-QNH interface ge-0/0/0.0",
                "set routing-instances VR-QNH interface ge-0/0/1.0",
                "set routing-instances VR-QNH routing-options rib VR-QNH.inet6.0 static route 2001:db8:99::1/128 next-hop 2001:db8:12::2",
                "set routing-instances VR-QNH routing-options rib VR-QNH.inet6.0 static route 2001:db8:99::1/128 qualified-next-hop 2001:db8:13::2 preference 20",
            ],
        );
        cfg_commit(
            &mut topo,
            &mut engine,
            r2,
            &[
                "set system host-name R2",
                "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:12::2/64",
                "set interfaces ge-0/0/1 unit 0 family inet6 address 2001:db8:24::1/64",
                "set routing-options rib inet6.0 static route 2001:db8:99::1/128 next-hop 2001:db8:24::2",
            ],
        );
        cfg_commit(
            &mut topo,
            &mut engine,
            r3,
            &[
                "set system host-name R3",
                "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:13::2/64",
                "set interfaces ge-0/0/1 unit 0 family inet6 address 2001:db8:34::1/64",
                "set routing-options rib inet6.0 static route 2001:db8:99::1/128 next-hop 2001:db8:34::2",
            ],
        );
        cfg_commit(
            &mut topo,
            &mut engine,
            dst,
            &[
                "set system host-name DST",
                "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:24::2/64",
                "set interfaces ge-0/0/1 unit 0 family inet6 address 2001:db8:34::2/64",
                "set interfaces lo0 unit 0 family inet6 address 2001:db8:99::1/128",
                "set routing-options rib inet6.0 static route 2001:db8:12::/64 next-hop 2001:db8:24::1",
                "set routing-options rib inet6.0 static route 2001:db8:13::/64 next-hop 2001:db8:34::1",
            ],
        );

        let rt_before = op(&mut topo, &mut engine, r1, "show route table VR-QNH.inet6.0");
        assert!(
            rt_before.contains("2001:db8:12::2") && rt_before.contains("2001:db8:13::2"),
            "VR-QNH.inet6.0 must show both primary next-hop and qualified-next-hop:\n{rt_before}"
        );

        // Primary path via R2 works
        engine.trace_log.clear();
        let p_pri = op(
            &mut topo,
            &mut engine,
            r1,
            "ping 2001:db8:99::1 routing-instance VR-QNH count 1",
        );
        assert!(p_pri.contains("Received = 1"), "Primary ping failed:\n{p_pri}");
        assert!(
            engine.trace_log.iter().any(|r| r.device_id == r2),
            "Primary VRF IPv6 traffic must traverse R2"
        );

        // Cut primary link R1--R2 via real Junos CLI `set interfaces ge-0/0/0 disable` -> must fail over to qualified-next-hop via R3!
        let _ = link_primary;
        cfg_commit(&mut topo, &mut engine, r1, &["set interfaces ge-0/0/0 disable"]);

        engine.trace_log.clear();
        let p_bak = op(
            &mut topo,
            &mut engine,
            r1,
            "ping 2001:db8:99::1 routing-instance VR-QNH count 1",
        );
        assert!(
            p_bak.contains("Received = 1"),
            "VRF IPv6 qualified-next-hop failover ping via R3 failed:\n{p_bak}"
        );
        assert!(
            engine.trace_log.iter().any(|r| r.device_id == r3),
            "Failover VRF IPv6 traffic must traverse R3 via qualified-next-hop"
        );
    }
}

#[test]
fn s41c_p2_protocol_label_decrypted_st0_shows_inner_protocol() {
    use junos_core::packet::{EspHeader, EthernetFrame, Ipv4Packet, Ipv6Packet, ETHERTYPE_IPV4, ETHERTYPE_IPV6};

    let esp_meta = EspHeader {
        spi: 0x1234_5678,
        seq: 1,
        outer_src: Some(Ipv4Addr::new(203, 0, 113, 1)),
        outer_dst: Some(Ipv4Addr::new(198, 51, 100, 1)),
        encryption: "aes-256-cbc".into(),
        authentication: "hmac-sha-256-128".into(),
    };

    // 1. Outer ESP frame (`ip.protocol == 50`) MUST return "ESP"
    let mut outer_v4 = EthernetFrame::new(
        1,
        MacAddr::ZERO,
        MacAddr::ZERO,
        None,
        ETHERTYPE_IPV4,
        L2Payload::Ipv4(Ipv4Packet::new(
            Ipv4Addr::new(203, 0, 113, 1),
            Ipv4Addr::new(198, 51, 100, 1),
            64,
            50,
            L3Payload::Icmp(IcmpPacket::EchoRequest { id: 1, seq: 1 }),
        )),
    );
    outer_v4.esp = Some(esp_meta.clone());
    assert_eq!(outer_v4.protocol_label(), "ESP");

    // 2. Decrypted `st0.0` ICMPv4 frame (`ip.protocol == 1`, residual `esp: Some(...)`) MUST return "ICMP"
    let mut dec_icmp = EthernetFrame::new(
        2,
        MacAddr::ZERO,
        MacAddr::ZERO,
        None,
        ETHERTYPE_IPV4,
        L2Payload::Ipv4(Ipv4Packet::new(
            Ipv4Addr::new(10, 10, 0, 10),
            Ipv4Addr::new(10, 20, 0, 10),
            63,
            1,
            L3Payload::Icmp(IcmpPacket::EchoRequest { id: 1, seq: 1 }),
        )),
    );
    dec_icmp.esp = Some(esp_meta.clone());
    assert_eq!(dec_icmp.protocol_label(), "ICMP");

    // 3. Decrypted `st0.0` HTTP/TCP frame MUST return "HTTP" (not "ESP")
    let mut dec_http = EthernetFrame::new(
        3,
        MacAddr::ZERO,
        MacAddr::ZERO,
        None,
        ETHERTYPE_IPV4,
        L2Payload::Ipv4(Ipv4Packet::new(
            Ipv4Addr::new(10, 10, 0, 10),
            Ipv4Addr::new(10, 20, 0, 10),
            63,
            6,
            L3Payload::HttpProbe {
                src_port: 50000,
                dst_port: 80,
                path: "/".into(),
                is_reply: false,
                status_code: 0,
            },
        )),
    );
    dec_http.esp = Some(esp_meta.clone());
    assert_eq!(dec_http.protocol_label(), "HTTP");

    // 4. Decrypted `st0.0` IPv6 ICMPv6 frame (`next_header == 58`) MUST return "ICMPv6",
    //    while outer IPv6 ESP (`next_header == 50`) returns "ESP"
    let mut dec_v6 = EthernetFrame::new(
        4,
        MacAddr::ZERO,
        MacAddr::ZERO,
        None,
        ETHERTYPE_IPV6,
        L2Payload::Ipv6(Ipv6Packet::new(
            "2001:db8:1::10".parse().unwrap(),
            "2001:db8:2::10".parse().unwrap(),
            63,
            58,
            L3Payload::Icmp(IcmpPacket::EchoRequest { id: 1, seq: 1 }),
        )),
    );
    dec_v6.esp = Some(esp_meta);
    assert_eq!(dec_v6.protocol_label(), "ICMPv6");
    if let L2Payload::Ipv6(ref mut ip6) = dec_v6.payload {
        ip6.next_header = 50;
    }
    assert_eq!(dec_v6.protocol_label(), "ESP");
}
