use std::net::{Ipv4Addr, Ipv6Addr};

use junos_core::engine::{
    format_forwarding_table_with_options, format_routing_table_with_options, MAX_TRACE_LOG_ENTRIES,
};
use junos_core::packet::{IcmpPacket, L2Payload, L3Payload, ServiceProto};
use junos_core::protocols::types::{
    DynamicRoute, DynamicRouteV6, MplsAction, MplsLfibEntry, RoutingProtocol,
};
use junos_core::labs::{build_lab, verify_lab};
use junos_core::{
    execute_cli_line, load_from_string, save_to_string, CliSession, DeviceId, DeviceKind,
    HostState, HttpProbeResult, Ipv4Cidr, Ipv6Cidr, MacAddr, SimEngine, Topology,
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
        },
    );
    topo.devices.get_mut(&ce1).unwrap().static_routes.push(
        junos_core::StaticRoute {
            prefix: "10.88.0.0/24".parse().unwrap(),
            next_hop: junos_core::RouteNextHop::Discard,
            preference: 200,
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
