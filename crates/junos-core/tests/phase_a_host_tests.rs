use std::net::{Ipv4Addr, Ipv6Addr};

use junos_core::{
    browser_fetch, evaluate_ipv6_firewall, execute_cli_line, execute_pc_command,
    execute_pc_command_full, load_from_string, resolve_hostname_v6, save_to_string,
    snmp_mib_query, BrowserFetchResult, CliSession, DeviceKind, DhcpServerConfig, DnsRecord,
    FirewallAction, FirewallProto, FirewallRule, HostState, Ipv4Cidr, L2Payload, L3Payload,
    MacAddr, SimEngine, Topology,
};

fn run_junos_cmds(topo: &mut Topology, engine: &mut SimEngine, dev_id: junos_core::DeviceId, cmds: &[&str]) {
    let mut sess = CliSession::default();
    for cmd in cmds {
        let out = execute_cli_line(topo, engine, dev_id, &mut sess, cmd);
        assert!(
            !out.is_error,
            "Junos CLI cmd '{cmd}' failed unexpectedly: {}",
            out.text
        );
    }
}

fn build_ipv6_srx_topology() -> (Topology, junos_core::DeviceId, junos_core::DeviceId, junos_core::DeviceId) {
    let mut topo = Topology::new();
    let pc = topo.add_device(DeviceKind::Pc, [-150.0, 0.0]);
    let srx = topo.add_device(DeviceKind::Srx, [0.0, 0.0]);
    let srv = topo.add_device(DeviceKind::Pc, [150.0, 0.0]);

    topo.connect(pc, "eth0", srx, "ge-0/0/0").unwrap();
    topo.connect(srx, "ge-0/0/1", srv, "eth0").unwrap();

    if let Some(d) = topo.devices.get_mut(&pc) {
        d.name = "PC-V6".into();
        if let Some(h) = &mut d.host {
            h.eth0_ipv6 = "2001:db8:1::10/64".parse().ok();
            h.ipv6_gateway = "2001:db8:1::1".parse().ok();
            h.ipv6_dns = "2001:db8:2::100".parse().ok();
        }
        HostState::apply_to_device_interfaces(d);
    }
    if let Some(d) = topo.devices.get_mut(&srv) {
        d.name = "SRV-V6".into();
        if let Some(h) = &mut d.host {
            h.eth0_ipv6 = "2001:db8:2::100/64".parse().ok();
            h.ipv6_gateway = "2001:db8:2::1".parse().ok();
            h.services.http_enabled = true;
            h.services.http_title = "IPv6 Portal".into();
            h.services.dns_enabled = true;
            h.services.dns_records = vec![DnsRecord {
                hostname: "www.v6.lab".into(),
                ipv4: None,
                ipv6: "2001:db8:2::100".parse().ok(),
            }];
        }
        HostState::apply_to_device_interfaces(d);
    }

    (topo, pc, srx, srv)
}

#[test]
fn test_ipv6_http_and_dns_enforce_srx_l4_policies_without_icmpv6() {
    let (mut topo, pc, srx, _srv) = build_ipv6_srx_topology();
    let mut engine = SimEngine::new();

    // Case A: SRX permits ONLY ICMPv6 (junos-icmp6-ping), NOT HTTP (TCP 80) or DNS (UDP 53)
    run_junos_cmds(
        &mut topo,
        &mut engine,
        srx,
        &[
            "configure",
            "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:1::1/64",
            "set interfaces ge-0/0/1 unit 0 family inet6 address 2001:db8:2::1/64",
            "set security zones security-zone trust interfaces ge-0/0/0.0",
            "set security zones security-zone untrust interfaces ge-0/0/1.0",
            "set security policies from-zone trust to-zone untrust policy allow-ping match source-address any destination-address any application junos-icmp6-ping",
            "set security policies from-zone trust to-zone untrust policy allow-ping then permit",
            "commit",
        ],
    );

    // ICMPv6 ping works
    let ping_ok = execute_pc_command(&mut topo, &mut engine, pc, "ping -6 -n 1 2001:db8:2::100");
    assert!(ping_ok.contains("Received = 1"), "ping_ok: {ping_ok}");

    // HTTP over IPv6 MUST be blocked by SRX (must NOT bypass via ICMPv6!)
    let trace_before = engine.trace_log.len();
    let web_blocked = browser_fetch(&mut topo, &mut engine, pc, "http://[2001:db8:2::100]/");
    assert!(
        matches!(web_blocked, BrowserFetchResult::Error(ref e) if e.contains("Security policy")),
        "expected SRX policy deny for IPv6 HTTP, got: {web_blocked:?}"
    );
    assert!(
        engine.trace_log[trace_before..].iter().all(|r| !matches!(
            r.inbound_frame.payload,
            L2Payload::Ipv6(ref p) if matches!(p.payload, L3Payload::Icmp(_))
        )),
        "IPv6 HTTP probe must NOT emit ICMPv6 frames"
    );

    // DNS over IPv6 MUST also be blocked by SRX (UDP 53 denied!)
    let trace_before_dns = engine.trace_log.len();
    let dns_blocked = resolve_hostname_v6(&mut topo, &mut engine, pc, "www.v6.lab");
    assert!(
        dns_blocked.is_err(),
        "expected SRX policy deny for IPv6 DNS, got: {dns_blocked:?}"
    );
    assert!(
        engine.trace_log[trace_before_dns..].iter().all(|r| !matches!(
            r.inbound_frame.payload,
            L2Payload::Ipv6(ref p) if matches!(p.payload, L3Payload::Icmp(_))
        )),
        "IPv6 DNS probe must NOT emit ICMPv6 frames"
    );

    // Case B: Replace policy to DENY ICMPv6 and PERMIT ONLY HTTP (TCP 80) & DNS (UDP 53)
    run_junos_cmds(
        &mut topo,
        &mut engine,
        srx,
        &[
            "configure",
            "delete security policies from-zone trust to-zone untrust policy allow-ping",
            "set security policies from-zone trust to-zone untrust policy allow-web-dns match source-address any destination-address any application [ junos-http junos-dns-udp ]",
            "set security policies from-zone trust to-zone untrust policy allow-web-dns then permit",
            "commit",
        ],
    );

    // ICMPv6 ping is now blocked
    let ping_denied = execute_pc_command(&mut topo, &mut engine, pc, "ping -6 -n 1 2001:db8:2::100");
    assert!(ping_denied.contains("Received = 0"), "ping should fail: {ping_denied}");

    // IPv6 DNS (UDP 53) MUST succeed even though ICMPv6 is blocked!
    let trace_dns_ok = engine.trace_log.len();
    let resolved = resolve_hostname_v6(&mut topo, &mut engine, pc, "www.v6.lab")
        .expect("IPv6 DNS should succeed when UDP/53 is permitted");
    assert_eq!(resolved, "2001:db8:2::100".parse::<Ipv6Addr>().unwrap());
    assert!(
        engine.trace_log[trace_dns_ok..].iter().any(|r| matches!(
            r.inbound_frame.payload,
            L2Payload::Ipv6(ref p) if p.next_header == 17 && matches!(p.payload, L3Payload::Dns(_))
        )),
        "IPv6 DNS trace must contain UDP/53 Dns frame"
    );

    // IPv6 HTTP (TCP 80) MUST succeed even though ICMPv6 is blocked!
    let trace_http_ok = engine.trace_log.len();
    match browser_fetch(&mut topo, &mut engine, pc, "http://www.v6.lab/") {
        BrowserFetchResult::WebPage {
            server_name,
            status_code,
            ..
        } => {
            assert_eq!(server_name, "SRV-V6");
            assert_eq!(status_code, 200);
        }
        other => panic!("expected IPv6-only hostname HTTP 200, got {other:?}"),
    }
    assert!(
        engine.trace_log[trace_http_ok..].iter().any(|r| matches!(
            r.inbound_frame.payload,
            L2Payload::Ipv6(ref p) if p.next_header == 6 && matches!(p.payload, L3Payload::HttpProbe { dst_port: 80, .. })
        )),
        "IPv6 HTTP trace must contain TCP/80 HttpProbe frame"
    );

    // IPv6 HTTPS (TCP 443) is NOT permitted by junos-http -> MUST be blocked!
    let https_denied = browser_fetch(&mut topo, &mut engine, pc, "https://[2001:db8:2::100]/");
    assert!(
        matches!(https_denied, BrowserFetchResult::Error(ref e) if e.contains("Security policy")),
        "expected HTTPS/443 blocked by SRX, got: {https_denied:?}"
    );

    // Verify SRX recorded real L4 IPv6 flow sessions (TCP 80 and UDP 53)
    let sessions = &topo.devices[&srx].security.flow_sessions;
    assert!(
        sessions.iter().any(|s| s.is_ipv6 && s.protocol == 6 && s.dst_port == 80),
        "expected IPv6 TCP/80 flow session on SRX: {sessions:?}"
    );
    assert!(
        sessions.iter().any(|s| s.is_ipv6 && s.protocol == 17 && s.dst_port == 53),
        "expected IPv6 UDP/53 flow session on SRX: {sessions:?}"
    );
}

#[test]
fn test_ipv6_http_and_dns_enforce_junos_inet6_firewall_filter() {
    let mut topo = Topology::starter_pc_services_lab();
    let mut engine = SimEngine::new();
    let ws1 = topo.devices.values().find(|d| d.name == "Workstation-1").unwrap().id;
    let r1 = topo.devices.values().find(|d| d.name == "R1").unwrap().id;

    // Configure Workstation-1 to use IPv6 DNS server on Lab-Server
    if let Some(h) = topo.devices.get_mut(&ws1).and_then(|d| d.host.as_mut()) {
        h.dns = None;
        h.ipv6_dns = "2001:db8:2::100".parse().ok();
    }

    // Apply Junos `family inet6` ingress filter on R1 blocking TCP/80 and UDP/53 while allowing everything else
    run_junos_cmds(
        &mut topo,
        &mut engine,
        r1,
        &[
            "configure",
            "set firewall family inet6 filter V6-EDGE term block-http from next-header tcp",
            "set firewall family inet6 filter V6-EDGE term block-http from destination-port 80",
            "set firewall family inet6 filter V6-EDGE term block-http then count blocked-http",
            "set firewall family inet6 filter V6-EDGE term block-http then discard",
            "set firewall family inet6 filter V6-EDGE term block-dns from next-header udp",
            "set firewall family inet6 filter V6-EDGE term block-dns from destination-port 53",
            "set firewall family inet6 filter V6-EDGE term block-dns then count blocked-dns",
            "set firewall family inet6 filter V6-EDGE term block-dns then discard",
            "set firewall family inet6 filter V6-EDGE term allow-rest then accept",
            "set interfaces ge-0/0/0 unit 0 family inet6 filter input V6-EDGE",
            "commit",
        ],
    );

    // ICMPv6 ping still succeeds
    let ping6 = execute_pc_command(&mut topo, &mut engine, ws1, "ping -6 -n 1 2001:db8:2::100");
    assert!(ping6.contains("Received = 1"), "ping6 should succeed: {ping6}");

    // IPv6 HTTP port 80 is blocked by V6-EDGE filter & increments counter
    let web = browser_fetch(&mut topo, &mut engine, ws1, "http://[2001:db8:2::100]/");
    assert!(
        matches!(web, BrowserFetchResult::Error(ref e) if e.contains("V6-EDGE")),
        "expected V6-EDGE discard on TCP/80, got: {web:?}"
    );
    assert_eq!(topo.devices[&r1].firewall_counters.get("blocked-http"), Some(&1));

    // IPv6 DNS port 53 is blocked by V6-EDGE filter & increments counter
    let dns = resolve_hostname_v6(&mut topo, &mut engine, ws1, "www.lab.local");
    assert!(dns.is_err(), "expected V6-EDGE discard on UDP/53, got: {dns:?}");
    assert_eq!(topo.devices[&r1].firewall_counters.get("blocked-dns"), Some(&1));

    // IPv6 HTTPS port 443 is NOT blocked by V6-EDGE -> succeeds
    let https = browser_fetch(&mut topo, &mut engine, ws1, "https://[2001:db8:2::100]/");
    assert!(
        matches!(https, BrowserFetchResult::WebPage { status_code: 200, .. }),
        "expected HTTPS/443 permitted by V6-EDGE, got: {https:?}"
    );
}

#[test]
fn test_pc_dhcp_server_excludes_server_ip_gateway_and_validates_subnet_giaddr() {
    let mut cfg = DhcpServerConfig {
        enabled: true,
        pool_name: "lan".into(),
        start_ip: Ipv4Addr::new(192, 168, 50, 1),
        prefix_len: 24,
        gateway: Some(Ipv4Addr::new(192, 168, 50, 1)),
        dns: Some(Ipv4Addr::new(192, 168, 50, 2)),
        max_users: 10,
        leases: Default::default(),
    };

    let mac1 = MacAddr([0x02, 0x10, 0x00, 0x00, 0x00, 0x01]);
    let mac2 = MacAddr([0x02, 0x10, 0x00, 0x00, 0x00, 0x02]);
    let srv_ip = Ipv4Addr::new(192, 168, 50, 2);
    let srv_cidr = Ipv4Cidr::new(srv_ip, 24).unwrap();

    // Direct allocate_for excludes configured gateway (.1)
    let direct_ip = cfg.allocate_for(mac1).unwrap();
    assert_ne!(direct_ip, Ipv4Addr::new(192, 168, 50, 1), "must never lease gateway IP");
    cfg.release_mac(mac1);

    // allocate_for_with_context excludes BOTH gateway (.1) AND server's own IP (.2)
    let first = cfg
        .allocate_for_with_context(mac1, Some(srv_ip), Some(srv_cidr), None)
        .unwrap();
    assert_eq!(first, Ipv4Addr::new(192, 168, 50, 3));

    // Stale lease matching server IP or gateway is evicted and reallocated cleanly
    cfg.leases.insert(mac2.to_string(), srv_ip);
    let fixed = cfg
        .allocate_for_with_context(mac2, Some(srv_ip), Some(srv_cidr), None)
        .unwrap();
    assert_eq!(fixed, Ipv4Addr::new(192, 168, 50, 4));

    // Client subnet mismatch on direct broadcast (server on 10.0.0.1/24, pool on 192.168.50.0/24)
    let wrong_subnet = Ipv4Cidr::new(Ipv4Addr::new(10, 0, 0, 1), 24).unwrap();
    assert!(
        cfg.allocate_for_with_context(
            MacAddr([0x02, 0x10, 0x00, 0x00, 0x00, 0x03]),
            Some(Ipv4Addr::new(10, 0, 0, 1)),
            Some(wrong_subnet),
            None,
        )
        .is_none(),
        "direct DHCP broadcast on non-matching server subnet must be rejected"
    );

    // Relayed request with matching giaddr succeeds even from a remote server subnet,
    // and never leases the relay's giaddr IP itself
    let relayed_ok = cfg.allocate_for_with_context(
        MacAddr([0x02, 0x10, 0x00, 0x00, 0x00, 0x03]),
        Some(Ipv4Addr::new(10, 0, 0, 1)),
        Some(wrong_subnet),
        Some(Ipv4Addr::new(192, 168, 50, 2)),
    );
    assert_eq!(
        relayed_ok,
        Some(Ipv4Addr::new(192, 168, 50, 5)),
        "must skip gateway (.1), relay giaddr (.2), and active leases (.3, .4)"
    );

    // Relayed request with mismatched giaddr is rejected
    let relayed_mismatch = cfg.allocate_for_with_context(
        MacAddr([0x02, 0x10, 0x00, 0x00, 0x00, 0x04]),
        Some(Ipv4Addr::new(10, 0, 0, 1)),
        Some(wrong_subnet),
        Some(Ipv4Addr::new(172, 16, 1, 1)),
    );
    assert!(relayed_mismatch.is_none());

    // HostState::allocate_dhcp_for_device integration helper
    let mut topo = Topology::new();
    let srv_id = topo.add_device(DeviceKind::Pc, [0.0, 0.0]);
    if let Some(d) = topo.devices.get_mut(&srv_id) {
        if let Some(h) = &mut d.host {
            h.eth0_ip = Some(Ipv4Cidr::new(Ipv4Addr::new(192, 168, 50, 2), 24).unwrap());
            h.services.dhcp = DhcpServerConfig {
                enabled: true,
                pool_name: "lan".into(),
                start_ip: Ipv4Addr::new(192, 168, 50, 1),
                prefix_len: 24,
                gateway: Some(Ipv4Addr::new(192, 168, 50, 1)),
                dns: None,
                max_users: 5,
                leases: Default::default(),
            };
        }
        HostState::apply_to_device_interfaces(d);
    }
    let dev = topo.devices.get_mut(&srv_id).unwrap();
    let (offered, plen, gw, _) =
        HostState::allocate_dhcp_for_device(dev, mac1, "eth0", None).unwrap();
    assert_eq!(offered, Ipv4Addr::new(192, 168, 50, 3));
    assert_eq!(plen, 24);
    assert_eq!(gw, Some(Ipv4Addr::new(192, 168, 50, 1)));
}

#[test]
fn test_pc_ipv6_firewall_decoupled_from_ipv4_wildcard_field() {
    // IPv6 CIDR rule with leftover IPv4 wildcard ("0.0.0.255") must NOT become a dead rule
    let cidr_with_v4_wild = vec![FirewallRule {
        id: 10,
        action: FirewallAction::Deny,
        proto: FirewallProto::Tcp,
        remote_ip: "2001:db8:1::/64".into(),
        wildcard: "0.0.0.255".into(),
        remote_port: None,
        local_port: Some(80),
        enabled: true,
    }];
    assert_eq!(
        evaluate_ipv6_firewall(
            &cidr_with_v4_wild,
            "2001:db8:1::42".parse().unwrap(),
            FirewallProto::Tcp,
            Some(50000),
            Some(80),
        ),
        Some((10, FirewallAction::Deny))
    );
    assert_eq!(
        evaluate_ipv6_firewall(
            &cidr_with_v4_wild,
            "2001:db8:2::42".parse().unwrap(),
            FirewallProto::Tcp,
            Some(50000),
            Some(80),
        ),
        None
    );

    // Exact IPv6 host rule with leftover IPv4 wildcard matches exact host
    let host_with_v4_wild = vec![FirewallRule {
        id: 11,
        action: FirewallAction::Deny,
        proto: FirewallProto::Icmp,
        remote_ip: "2001:db8:1::10".into(),
        wildcard: "0.0.0.255".into(),
        remote_port: None,
        local_port: None,
        enabled: true,
    }];
    assert_eq!(
        evaluate_ipv6_firewall(
            &host_with_v4_wild,
            "2001:db8:1::10".parse().unwrap(),
            FirewallProto::Icmp,
            None,
            None,
        ),
        Some((11, FirewallAction::Deny))
    );
    assert_eq!(
        evaluate_ipv6_firewall(
            &host_with_v4_wild,
            "2001:db8:1::11".parse().unwrap(),
            FirewallProto::Icmp,
            None,
            None,
        ),
        None
    );

    // Bare IPv6 address + numeric prefix length ("64" or "/64") in wildcard field
    let bare_with_plen = vec![FirewallRule {
        id: 12,
        action: FirewallAction::Deny,
        proto: FirewallProto::Udp,
        remote_ip: "2001:db8:9::".into(),
        wildcard: "/64".into(),
        remote_port: None,
        local_port: Some(53),
        enabled: true,
    }];
    assert_eq!(
        evaluate_ipv6_firewall(
            &bare_with_plen,
            "2001:db8:9::abcd".parse().unwrap(),
            FirewallProto::Udp,
            Some(40000),
            Some(53),
        ),
        Some((12, FirewallAction::Deny))
    );
}

#[test]
fn test_junos_system_services_login_and_snmp_enforcement() {
    let mut topo = Topology::starter_pc_services_lab();
    let mut engine = SimEngine::new();
    let ws1 = topo.devices.values().find(|d| d.name == "Workstation-1").unwrap().id;
    let r1 = topo.devices.values().find(|d| d.name == "R1").unwrap().id;

    // 1. Default untouched R1 keeps SSH, Telnet, and SNMP "public" open
    assert!(execute_pc_command_full(&mut topo, &mut engine, ws1, "ssh -l lab 10.10.1.1")
        .remote_session
        .is_some());
    assert!(execute_pc_command_full(&mut topo, &mut engine, ws1, "telnet 10.10.1.1")
        .remote_session
        .is_some());
    assert!(snmp_mib_query(&mut topo, &mut engine, ws1, "10.10.1.1", "public", "sysName.0").is_ok());

    // 2. Enable ONLY `system services ssh` -> SSH works, Telnet refused
    run_junos_cmds(
        &mut topo,
        &mut engine,
        r1,
        &["configure", "set system services ssh", "commit"],
    );
    assert!(execute_pc_command_full(&mut topo, &mut engine, ws1, "ssh -l lab 10.10.1.1")
        .remote_session
        .is_some());
    let tel_refused = execute_pc_command_full(&mut topo, &mut engine, ws1, "telnet 10.10.1.1");
    assert!(tel_refused.remote_session.is_none());
    assert!(
        tel_refused.output.contains("not enabled"),
        "expected telnet refused message, got: {}",
        tel_refused.output
    );

    // 3. Deactivate SSH -> SSH refused too
    run_junos_cmds(
        &mut topo,
        &mut engine,
        r1,
        &["configure", "deactivate system services ssh", "commit"],
    );
    let ssh_disabled = execute_pc_command_full(&mut topo, &mut engine, ws1, "ssh -l lab 10.10.1.1");
    assert!(ssh_disabled.remote_session.is_none());
    assert!(
        ssh_disabled.output.contains("disabled"),
        "expected ssh disabled message, got: {}",
        ssh_disabled.output
    );

    // 4. Reactivate SSH + root-login deny + explicit `system login` users + telnet
    run_junos_cmds(
        &mut topo,
        &mut engine,
        r1,
        &[
            "configure",
            "activate system services ssh",
            "set system services ssh root-login deny",
            "set system services telnet",
            "set system login user netops class super-user",
            "set system login user blocked class unauthorized",
            "commit",
        ],
    );

    // Root denied by root-login deny
    let root_ssh = execute_pc_command_full(&mut topo, &mut engine, ws1, "ssh root@10.10.1.1");
    assert!(root_ssh.remote_session.is_none());
    assert!(root_ssh.output.contains("root-login is denied"), "{}", root_ssh.output);

    // Configured user `netops` allowed via SSH and Telnet -l
    let netops_ssh = execute_pc_command_full(&mut topo, &mut engine, ws1, "ssh netops@10.10.1.1");
    assert!(netops_ssh.remote_session.is_some());
    let netops_tel = execute_pc_command_full(&mut topo, &mut engine, ws1, "telnet -l netops 10.10.1.1");
    assert!(netops_tel.remote_session.is_some());

    // Unconfigured user `intruder` and unauthorized user `blocked` denied
    let intruder = execute_pc_command_full(&mut topo, &mut engine, ws1, "ssh intruder@10.10.1.1");
    assert!(intruder.remote_session.is_none());
    assert!(intruder.output.contains("not configured"), "{}", intruder.output);

    let blocked = execute_pc_command_full(&mut topo, &mut engine, ws1, "ssh blocked@10.10.1.1");
    assert!(blocked.remote_session.is_none());
    assert!(blocked.output.contains("unauthorized"), "{}", blocked.output);

    // Default telnet user `lab` is not in configured `system login` -> denied
    let lab_tel = execute_pc_command_full(&mut topo, &mut engine, ws1, "telnet 10.10.1.1");
    assert!(lab_tel.remote_session.is_none());

    // 5. SNMP community deactivation must NOT reopen "public", and clients ACL is honored
    run_junos_cmds(
        &mut topo,
        &mut engine,
        r1,
        &[
            "configure",
            "set snmp community ops123 authorization read-only",
            "set snmp community ops123 clients 10.10.1.0/24",
            "commit",
        ],
    );
    assert!(snmp_mib_query(&mut topo, &mut engine, ws1, "10.10.1.1", "ops123", "sysName.0").is_ok());
    assert!(snmp_mib_query(&mut topo, &mut engine, ws1, "10.10.1.1", "public", "sysName.0").is_err());

    // Restrict clients to another subnet -> ws1 (10.10.1.10) denied
    run_junos_cmds(
        &mut topo,
        &mut engine,
        r1,
        &[
            "configure",
            "delete snmp community ops123 clients 10.10.1.0/24",
            "set snmp community ops123 clients 10.99.0.0/24",
            "commit",
        ],
    );
    assert!(snmp_mib_query(&mut topo, &mut engine, ws1, "10.10.1.1", "ops123", "sysName.0").is_err());

    // Deactivating snmp community or snmp must NEVER fall back to "public"
    run_junos_cmds(
        &mut topo,
        &mut engine,
        r1,
        &["configure", "deactivate snmp community ops123", "commit"],
    );
    assert!(snmp_mib_query(&mut topo, &mut engine, ws1, "10.10.1.1", "public", "sysName.0").is_err());
    assert!(snmp_mib_query(&mut topo, &mut engine, ws1, "10.10.1.1", "ops123", "sysName.0").is_err());

    run_junos_cmds(
        &mut topo,
        &mut engine,
        r1,
        &["configure", "activate snmp community ops123", "deactivate snmp", "commit"],
    );
    assert!(snmp_mib_query(&mut topo, &mut engine, ws1, "10.10.1.1", "public", "sysName.0").is_err());
    assert!(snmp_mib_query(&mut topo, &mut engine, ws1, "10.10.1.1", "ops123", "sysName.0").is_err());

    // 6. .jlab v1 serde save/load roundtrip compatibility
    let json = save_to_string("Phase A Host", &topo).unwrap();
    let loaded = load_from_string(&json).unwrap();
    assert_eq!(loaded.topology.devices.len(), topo.devices.len());
}
