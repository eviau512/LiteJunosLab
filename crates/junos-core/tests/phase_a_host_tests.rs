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

#[test]
fn test_ipv6_l2_port_accepts_vlan_access_rejects_tagged_and_trunk_requires_native_vlan() {
    // End-to-end L2 VLAN filtering via `browser_fetch` over IPv6 (`apps.rs::port_accepts_vlan`):
    // 1. Router sub-interface `ge-0/0/0.10` emits 802.1Q tagged VID=10 frames.
    //    When Switch port `ge-0/0/0` is configured as ACCESS VLAN 10, tagged frames MUST be rejected!
    //    Once switched to TRUNK allowing VLAN 10, tagged frames succeed.
    let mut topo = Topology::new();
    let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    let sw = topo.add_device(DeviceKind::L2Switch, [150.0, 0.0]);
    let srv = topo.add_device(DeviceKind::Pc, [300.0, 0.0]);
    let mut engine = SimEngine::new();

    topo.connect(r1, "ge-0/0/0", sw, "ge-0/0/0").unwrap();
    topo.connect(sw, "ge-0/0/1", srv, "eth0").unwrap();

    if let Some(d) = topo.devices.get_mut(&srv) {
        d.name = "SRV-VLAN10".into();
        if let Some(h) = &mut d.host {
            h.eth0_ipv6 = "2001:db8:10::100/64".parse().ok();
            h.ipv6_gateway = "2001:db8:10::1".parse().ok();
            h.services.http_enabled = true;
            h.services.http_title = "VLAN10 Web".into();
        }
        HostState::apply_to_device_interfaces(d);
    }

    run_junos_cmds(
        &mut topo,
        &mut engine,
        r1,
        &[
            "configure",
            "set interfaces ge-0/0/0 vlan-tagging",
            "set interfaces ge-0/0/0 unit 10 vlan-id 10",
            "set interfaces ge-0/0/0 unit 10 family inet6 address 2001:db8:10::1/64",
            "commit",
        ],
    );

    // Switch port toward router is misconfigured as ACCESS VLAN 10 (must REJECT 802.1Q tagged VID=10!)
    run_junos_cmds(
        &mut topo,
        &mut engine,
        sw,
        &[
            "configure",
            "set vlans V10 vlan-id 10",
            "set interfaces ge-0/0/0 unit 0 family ethernet-switching interface-mode access",
            "set interfaces ge-0/0/0 unit 0 family ethernet-switching vlan members V10",
            "set interfaces ge-0/0/1 unit 0 family ethernet-switching interface-mode access",
            "set interfaces ge-0/0/1 unit 0 family ethernet-switching vlan members V10",
            "commit",
        ],
    );

    let tagged_on_access = browser_fetch(&mut topo, &mut engine, r1, "http://[2001:db8:10::100]/");
    assert!(
        matches!(tagged_on_access, BrowserFetchResult::Error(_)),
        "Access port MUST reject 802.1Q tagged frames, got: {tagged_on_access:?}"
    );

    // Fix switch port toward router to TRUNK allowing V10 -> now succeeds!
    run_junos_cmds(
        &mut topo,
        &mut engine,
        sw,
        &[
            "configure",
            "set interfaces ge-0/0/0 unit 0 family ethernet-switching interface-mode trunk",
            "commit",
        ],
    );
    let tagged_on_trunk = browser_fetch(&mut topo, &mut engine, r1, "http://[2001:db8:10::100]/");
    assert!(
        matches!(tagged_on_trunk, BrowserFetchResult::WebPage { status_code: 200, .. }),
        "Trunk port allowing VLAN 10 must forward tagged frames, got: {tagged_on_trunk:?}"
    );

    // 2. Trunk port with NO `native-vlan-id` MUST reject untagged frames (even when VLAN 1 is allowed!),
    //    and MUST forward them ONLY after `native-vlan-id` is explicitly configured!
    let mut topo2 = Topology::new();
    let pc_a = topo2.add_device(DeviceKind::Pc, [0.0, 0.0]);
    let sw2 = topo2.add_device(DeviceKind::L2Switch, [150.0, 0.0]);
    let pc_b = topo2.add_device(DeviceKind::Pc, [300.0, 0.0]);
    let mut engine2 = SimEngine::new();

    topo2.connect(pc_a, "eth0", sw2, "ge-0/0/0").unwrap();
    topo2.connect(sw2, "ge-0/0/1", pc_b, "eth0").unwrap();

    if let Some(d) = topo2.devices.get_mut(&pc_a) {
        if let Some(h) = &mut d.host {
            h.eth0_ipv6 = "2001:db8:99::10/64".parse().ok();
        }
        HostState::apply_to_device_interfaces(d);
    }
    if let Some(d) = topo2.devices.get_mut(&pc_b) {
        if let Some(h) = &mut d.host {
            h.eth0_ipv6 = "2001:db8:99::20/64".parse().ok();
            h.services.http_enabled = true;
            h.services.http_title = "Native VLAN Web".into();
        }
        HostState::apply_to_device_interfaces(d);
    }

    // Put ge-0/0/0 into TRUNK allowing default (VLAN 1) & V99 with NO native-vlan-id, ge-0/0/1 in ACCESS default
    run_junos_cmds(
        &mut topo2,
        &mut engine2,
        sw2,
        &[
            "configure",
            "set vlans V99 vlan-id 99",
            "set interfaces ge-0/0/0 unit 0 family ethernet-switching interface-mode trunk",
            "set interfaces ge-0/0/0 unit 0 family ethernet-switching vlan members [ default V99 ]",
            "set interfaces ge-0/0/1 unit 0 family ethernet-switching interface-mode access",
            "set interfaces ge-0/0/1 unit 0 family ethernet-switching vlan members default",
            "commit",
        ],
    );

    // Untagged frame from PC-A MUST be rejected on ge-0/0/0 (no native-vlan-id -> NEVER default to VLAN 1!)
    let untagged_no_native =
        browser_fetch(&mut topo2, &mut engine2, pc_a, "http://[2001:db8:99::20]/");
    assert!(
        matches!(untagged_no_native, BrowserFetchResult::Error(_)),
        "Trunk without native-vlan-id MUST reject untagged frames (never default to VLAN 1), got: {untagged_no_native:?}"
    );

    // Configure explicit `native-vlan-id 99` on ge-0/0/0 and move ge-0/0/1 to access V99 -> now succeeds!
    run_junos_cmds(
        &mut topo2,
        &mut engine2,
        sw2,
        &[
            "configure",
            "set interfaces ge-0/0/0 native-vlan-id 99",
            "delete interfaces ge-0/0/1 unit 0 family ethernet-switching vlan members default",
            "set interfaces ge-0/0/1 unit 0 family ethernet-switching vlan members V99",
            "commit",
        ],
    );
    let untagged_with_native =
        browser_fetch(&mut topo2, &mut engine2, pc_a, "http://[2001:db8:99::20]/");
    assert!(
        matches!(untagged_with_native, BrowserFetchResult::WebPage { status_code: 200, .. }),
        "Trunk with explicit native-vlan-id 99 must accept untagged frames into VLAN 99, got: {untagged_with_native:?}"
    );
}

#[test]
fn test_p0_17_apply_groups_and_except_for_snmp_and_ssh_remote_access() {
    let mut topo = Topology::starter_pc_services_lab();
    let mut engine = SimEngine::new();
    let ws1 = topo
        .devices
        .values()
        .find(|d| d.name == "Workstation-1")
        .unwrap()
        .id;
    let r1 = topo.devices.values().find(|d| d.name == "R1").unwrap().id;

    // 1. Configure SSH, login user, and SNMP community via container-level `apply-groups`
    //    AND wildcard `<*>` SNMP client ACL (previously missed by raw `junos.active` reads!).
    run_junos_cmds(
        &mut topo,
        &mut engine,
        r1,
        &[
            "configure",
            "set groups MGMT-GRP system services ssh root-login deny",
            "set groups MGMT-GRP system login user secops class super-user",
            "set groups MGMT-GRP snmp community grp-ro authorization read-only",
            "set groups SNMP-ACL snmp community <*> clients 10.10.1.0/24",
            "set system services netconf",
            "set system apply-groups MGMT-GRP",
            "set snmp apply-groups [ MGMT-GRP SNMP-ACL ]",
            "commit",
        ],
    );

    // SSH inherited from `system apply-groups MGMT-GRP` works for `secops`, denies `root`,
    // and rejects `telnet` (since `system services` has explicit mgmt services without telnet).
    assert!(
        execute_pc_command_full(&mut topo, &mut engine, ws1, "ssh secops@10.10.1.1")
            .remote_session
            .is_some(),
        "SSH for inherited user `secops` should succeed via container-level apply-groups"
    );
    let root_denied = execute_pc_command_full(&mut topo, &mut engine, ws1, "ssh root@10.10.1.1");
    assert!(
        root_denied.remote_session.is_none() && root_denied.output.contains("root-login is denied"),
        "inherited root-login deny must be enforced: {}",
        root_denied.output
    );
    let telnet_denied = execute_pc_command_full(&mut topo, &mut engine, ws1, "telnet 10.10.1.1");
    assert!(
        telnet_denied.remote_session.is_none(),
        "telnet must be refused when only ssh/netconf are configured"
    );

    // SNMP community `grp-ro` inherited via `snmp apply-groups MGMT-GRP` + `<*>` ACL from `SNMP-ACL`
    assert!(
        snmp_mib_query(&mut topo, &mut engine, ws1, "10.10.1.1", "grp-ro", "sysName.0").is_ok(),
        "SNMP community `grp-ro` inherited via container apply-groups should succeed"
    );
    assert!(
        snmp_mib_query(&mut topo, &mut engine, ws1, "10.10.1.1", "public", "sysName.0").is_err(),
        "default `public` must be rejected once snmp community is inherited"
    );

    // Restrict `<*>` ACL to another subnet -> `ws1` (10.10.1.10) is now denied by wildcard group ACL!
    run_junos_cmds(
        &mut topo,
        &mut engine,
        r1,
        &[
            "configure",
            "delete groups SNMP-ACL snmp community <*> clients 10.10.1.0/24",
            "set groups SNMP-ACL snmp community <*> clients 10.99.0.0/24",
            "commit",
        ],
    );
    assert!(
        snmp_mib_query(&mut topo, &mut engine, ws1, "10.10.1.1", "grp-ro", "sysName.0").is_err(),
        "wildcard `<*>` SNMP client ACL from apply-groups must block non-matching client"
    );

    // `apply-groups-except SNMP-ACL` exempts `snmp` from the restrictive ACL -> succeeds again!
    run_junos_cmds(
        &mut topo,
        &mut engine,
        r1,
        &[
            "configure",
            "set snmp apply-groups-except SNMP-ACL",
            "commit",
        ],
    );
    assert!(
        snmp_mib_query(&mut topo, &mut engine, ws1, "10.10.1.1", "grp-ro", "sysName.0").is_ok(),
        "apply-groups-except must exclude SNMP-ACL and allow `grp-ro` again"
    );
}

#[test]
fn test_pc_arp_delete_and_static_sync_arp_cache_by_if() {
    let mut topo = Topology::starter_pc_services_lab();
    let mut engine = SimEngine::new();
    let ws1 = topo
        .devices
        .values()
        .find(|d| d.name == "Workstation-1")
        .unwrap()
        .id;

    // Ping populates ARP cache (both legacy arp_table and per-interface arp_cache_by_if)
    let ping = execute_pc_command(&mut topo, &mut engine, ws1, "ping -n 1 10.10.1.1");
    assert!(
        ping.contains("1 packets received") || ping.contains("Received = 1"),
        "ping: {ping}"
    );
    assert!(!topo.devices[&ws1].arp_table.is_empty());

    // `arp -d *` must clear BOTH arp_table AND arp_cache_by_if
    let del_all = execute_pc_command(&mut topo, &mut engine, ws1, "arp -d *");
    assert!(del_all.contains("cleared"), "del_all: {del_all}");
    assert!(topo.devices[&ws1].arp_table.is_empty());
    assert!(topo.devices[&ws1].arp_cache_by_if.is_empty());

    // `arp -s` must populate BOTH arp_table AND arp_cache_by_if, and `arp -d <ip>` clears both
    let add = execute_pc_command(&mut topo, &mut engine, ws1, "arp -s 10.10.1.99 02:aa:bb:cc:dd:ee");
    assert!(add.contains("Added"), "add: {add}");
    assert!(topo.devices[&ws1]
        .arp_cache_by_if
        .contains_key(&("eth0".to_string(), Ipv4Addr::new(10, 10, 1, 99))));
    let del_one = execute_pc_command(&mut topo, &mut engine, ws1, "arp -d 10.10.1.99");
    assert!(del_one.contains("Deleted"), "del_one: {del_one}");
    assert!(!topo.devices[&ws1]
        .arp_cache_by_if
        .contains_key(&("eth0".to_string(), Ipv4Addr::new(10, 10, 1, 99))));
}

#[test]
fn test_r2_audit_ipv6_l4_probe_srx_zero_zone_packet_mode_and_vstp_blocking() {
    // 1. IPv6 L4 probe (`browser_fetch`) across 0-zone SRX MUST fail closed (Default Deny),
    //    and succeed once `family inet6 mode packet-based` is configured!
    {
        let mut topo = Topology::new();
        let mut engine = SimEngine::new();
        let client = topo.add_device(DeviceKind::Pc, [0.0, 0.0]);
        let srx = topo.add_device(DeviceKind::Srx, [120.0, 0.0]);
        let server = topo.add_device(DeviceKind::Pc, [240.0, 0.0]);

        topo.connect(client, "eth0", srx, "ge-0/0/0").unwrap();
        topo.connect(srx, "ge-0/0/1", server, "eth0").unwrap();

        for (id, name, ip6, gw6, http) in [
            (client, "C6", "2001:db8:1::10/64", "2001:db8:1::1", false),
            (server, "S6", "2001:db8:2::10/64", "2001:db8:2::1", true),
        ] {
            let d = topo.devices.get_mut(&id).unwrap();
            d.name = name.into();
            let h = d.host.as_mut().unwrap();
            h.eth0_ipv6 = Some(ip6.parse().unwrap());
            h.ipv6_gateway = Some(gw6.parse().unwrap());
            h.services.http_enabled = http;
            h.services.http_title = "IPv6 SRX Server".into();
            HostState::apply_to_device_interfaces(d);
        }

        // 0-zone SRX (no zones, no packet-mode)
        run_junos_cmds(
            &mut topo,
            &mut engine,
            srx,
            &[
                "configure",
                "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:1::1/64",
                "set interfaces ge-0/0/1 unit 0 family inet6 address 2001:db8:2::1/64",
                "commit",
            ],
        );

        let transit_denied = browser_fetch(&mut topo, &mut engine, client, "http://[2001:db8:2::10]/");
        assert!(
            matches!(transit_denied, BrowserFetchResult::Error(ref e) if e.contains("Security policy")),
            "0-zone SRX must DENY transit IPv6 HTTP probe by default: {transit_denied:?}"
        );

        // Local host-inbound to 0-zone SRX IPv6 HTTP must also be denied by default
        let local_denied = browser_fetch(&mut topo, &mut engine, client, "http://[2001:db8:1::1]/");
        assert!(
            matches!(local_denied, BrowserFetchResult::Error(ref e) if e.contains("host-inbound-traffic")),
            "0-zone SRX must DENY local IPv6 host-inbound probe by default: {local_denied:?}"
        );

        // `family inet mode packet-based` (IPv4 only!) must NOT open IPv6!
        run_junos_cmds(
            &mut topo,
            &mut engine,
            srx,
            &[
                "configure",
                "set security forwarding-options family inet mode packet-based",
                "commit",
            ],
        );
        let still_denied = browser_fetch(&mut topo, &mut engine, client, "http://[2001:db8:2::10]/");
        assert!(
            matches!(still_denied, BrowserFetchResult::Error(ref e) if e.contains("Security policy")),
            "IPv4 packet-based mode must NOT allow IPv6 transit on 0-zone SRX: {still_denied:?}"
        );

        // `family inet6 mode packet-based` allows IPv6 transit!
        run_junos_cmds(
            &mut topo,
            &mut engine,
            srx,
            &[
                "configure",
                "set security forwarding-options family inet6 mode packet-based",
                "commit",
            ],
        );
        let ok = browser_fetch(&mut topo, &mut engine, client, "http://[2001:db8:2::10]/");
        assert!(
            matches!(ok, BrowserFetchResult::WebPage { status_code: 200, .. }),
            "family inet6 mode packet-based must permit IPv6 HTTP transit on 0-zone SRX: {ok:?}"
        );
    }

    // 2. Per-VLAN VSTP blocking in `find_l2_peer_v6` blocks VLAN 20 while keeping VLAN 10 forwarding!
    {
        let mut topo = Topology::new();
        let mut engine = SimEngine::new();
        let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
        let sw = topo.add_device(DeviceKind::L2Switch, [120.0, 0.0]);
        let srv10 = topo.add_device(DeviceKind::Pc, [240.0, -40.0]);
        let srv20 = topo.add_device(DeviceKind::Pc, [240.0, 40.0]);

        topo.connect(r1, "ge-0/0/0", sw, "ge-0/0/0").unwrap();
        topo.connect(sw, "ge-0/0/1", srv10, "eth0").unwrap();
        topo.connect(sw, "ge-0/0/2", srv20, "eth0").unwrap();

        for (id, name, ip6, gw6) in [
            (srv10, "SRV10", "2001:db8:10::10/64", "2001:db8:10::1"),
            (srv20, "SRV20", "2001:db8:20::10/64", "2001:db8:20::1"),
        ] {
            let d = topo.devices.get_mut(&id).unwrap();
            d.name = name.into();
            let h = d.host.as_mut().unwrap();
            h.eth0_ipv6 = Some(ip6.parse().unwrap());
            h.ipv6_gateway = Some(gw6.parse().unwrap());
            h.services.http_enabled = true;
            h.services.http_title = name.into();
            HostState::apply_to_device_interfaces(d);
        }

        run_junos_cmds(
            &mut topo,
            &mut engine,
            r1,
            &[
                "configure",
                "set interfaces ge-0/0/0 vlan-tagging",
                "set interfaces ge-0/0/0 unit 10 vlan-id 10",
                "set interfaces ge-0/0/0 unit 10 family inet6 address 2001:db8:10::1/64",
                "set interfaces ge-0/0/0 unit 20 vlan-id 20",
                "set interfaces ge-0/0/0 unit 20 family inet6 address 2001:db8:20::1/64",
                "commit",
            ],
        );
        run_junos_cmds(
            &mut topo,
            &mut engine,
            sw,
            &[
                "configure",
                "set vlans v10 vlan-id 10",
                "set vlans v20 vlan-id 20",
                "set interfaces ge-0/0/0 unit 0 family ethernet-switching interface-mode trunk",
                "set interfaces ge-0/0/0 unit 0 family ethernet-switching vlan members [ v10 v20 ]",
                "set interfaces ge-0/0/1 unit 0 family ethernet-switching interface-mode access",
                "set interfaces ge-0/0/1 unit 0 family ethernet-switching vlan members v10",
                "set interfaces ge-0/0/2 unit 0 family ethernet-switching interface-mode access",
                "set interfaces ge-0/0/2 unit 0 family ethernet-switching vlan members v20",
                "commit",
            ],
        );

        // Simulate per-VLAN VSTP blocking ONLY VLAN 20 on trunk `ge-0/0/0` (while base stp_ports is Forwarding!)
        {
            let sw_dev = topo.devices.get_mut(&sw).unwrap();
            let mk_stp = |role, state| junos_core::protocols::types::StpPortState {
                role,
                state,
                cost: 20000,
                root_id: "32768.00:00:00:00:00:01".into(),
                designated_bridge_id: "32768.00:00:00:00:00:01".into(),
            };
            sw_dev.stp_ports.insert(
                "ge-0/0/0".into(),
                mk_stp(
                    junos_core::protocols::types::StpRole::Designated,
                    junos_core::protocols::types::StpState::Forwarding,
                ),
            );
            sw_dev.stp_ports.insert(
                junos_core::protocols::stp_lag::vstp_port_key(10, "ge-0/0/0"),
                mk_stp(
                    junos_core::protocols::types::StpRole::Designated,
                    junos_core::protocols::types::StpState::Forwarding,
                ),
            );
            sw_dev.stp_ports.insert(
                junos_core::protocols::stp_lag::vstp_port_key(20, "ge-0/0/0"),
                mk_stp(
                    junos_core::protocols::types::StpRole::Alternate,
                    junos_core::protocols::types::StpState::Blocking,
                ),
            );
        }

        let res10 = browser_fetch(&mut topo, &mut engine, r1, "http://[2001:db8:10::10]/");
        assert!(
            matches!(res10, BrowserFetchResult::WebPage { status_code: 200, .. }),
            "VLAN 10 (VSTP Forwarding) must succeed: {res10:?}"
        );
        let res20 = browser_fetch(&mut topo, &mut engine, r1, "http://[2001:db8:20::10]/");
        assert!(
            matches!(res20, BrowserFetchResult::Error(_)),
            "VLAN 20 (VSTP Blocking on trunk ge-0/0/0) must be blocked in IPv6 L4 probe: {res20:?}"
        );
    }
}

#[test]
fn test_r3_push_v6_trace_unique_ids_eviction_outputs_sim_mode_and_full_filter_context() {
    let (mut topo, pc, srx, _srv) = build_ipv6_srx_topology();
    let mut engine = SimEngine::new();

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
            "set security policies from-zone trust to-zone untrust policy allow-all match source-address any destination-address any application any",
            "set security policies from-zone trust to-zone untrust policy allow-all then permit",
            "commit",
        ],
    );

    // 1. Interleave native SimEngine IPv6 ping + host/apps IPv6 browser_fetch + IPv6 ping:
    // ALL trace_log IDs MUST be strictly monotonically increasing & unique (zero collisions!),
    // AND forwarded transit hops on SRX MUST populate `outputs`!
    engine.clear_traces();
    let p1 = engine.run_ping_v6(&mut topo, pc, "2001:db8:2::100".parse().unwrap(), 1);
    assert_eq!(p1.received, 1);
    let web1 = browser_fetch(&mut topo, &mut engine, pc, "http://[2001:db8:2::100]/");
    assert!(
        matches!(web1, BrowserFetchResult::WebPage { status_code: 200, .. }),
        "Expected 200 OK: {web1:?}"
    );
    let p2 = engine.run_ping_v6(&mut topo, pc, "2001:db8:2::100".parse().unwrap(), 1);
    assert_eq!(p2.received, 1);

    let ids: Vec<u64> = engine.trace_log.iter().map(|r| r.id).collect();
    for pair in ids.windows(2) {
        assert!(
            pair[1] > pair[0],
            "trace_log IDs must be strictly monotonically increasing with zero collisions: {ids:?}"
        );
    }
    let srx_v6_http_fwd_has_outputs = engine.trace_log.iter().any(|r| {
        r.device_id == srx
            && matches!(
                &r.inbound_frame.payload,
                L2Payload::Ipv6(p) if p.next_header == 6 && matches!(p.payload, L3Payload::HttpProbe { dst_port: 80, .. })
            )
            && !r.outputs.is_empty()
    });
    assert!(
        srx_v6_http_fwd_has_outputs,
        "Forwarded IPv6 HTTP hop on SRX MUST populate `outputs` in PacketTraceRecord"
    );

    // 2. Enforce MAX_TRACE_LOG_ENTRIES cap in `push_v6_trace` (never grow unbounded!)
    let cap = junos_core::engine::MAX_TRACE_LOG_ENTRIES;
    while engine.trace_log.len() < cap {
        let _ = browser_fetch(&mut topo, &mut engine, pc, "http://[2001:db8:2::100]/");
    }
    let max_id_before = engine.trace_log.last().unwrap().id;
    let _ = browser_fetch(&mut topo, &mut engine, pc, "http://[2001:db8:2::100]/");
    assert_eq!(
        engine.trace_log.len(),
        cap,
        "push_v6_trace MUST enforce MAX_TRACE_LOG_ENTRIES eviction cap ({cap})"
    );
    assert!(
        engine.trace_log.last().unwrap().id > max_id_before,
        "IDs must keep advancing monotonically after MAX_TRACE_LOG_ENTRIES eviction"
    );

    // 3. Respect `SimMode::Simulation`: queue packet into SimEngine rather than bypassing synchronously
    engine.mode = junos_core::SimMode::Simulation;
    engine.clear_traces();
    let sim_res = browser_fetch(&mut topo, &mut engine, pc, "http://[2001:db8:2::100]/");
    assert!(
        matches!(sim_res, BrowserFetchResult::Error(ref e) if e.contains("[Simulation Mode]")),
        "IPv6 browser_fetch must respect SimMode::Simulation: {sim_res:?}"
    );
    assert!(
        engine.pending_count() > 0,
        "SimMode::Simulation IPv6 probe must enqueue initial frame into SimEngine"
    );
    engine.mode = junos_core::SimMode::Realtime;
    engine.clear_traces();

    // 4. Full IPv6 filter context in `eval_junos_v6_filter`:
    // (a) `source-prefix-list` + `then log` + `then count` + `then discard`
    run_junos_cmds(
        &mut topo,
        &mut engine,
        srx,
        &[
            "configure",
            "set policy-options prefix-list BLOCKED-V6 2001:db8:1::/64",
            "set firewall family inet6 filter V6-CTX term t-pl from source-prefix-list BLOCKED-V6",
            "set firewall family inet6 filter V6-CTX term t-pl then count PL-V6-HIT",
            "set firewall family inet6 filter V6-CTX term t-pl then log",
            "set firewall family inet6 filter V6-CTX term t-pl then discard",
            "set firewall family inet6 filter V6-CTX term allow-rest then accept",
            "set interfaces ge-0/0/0 unit 0 family inet6 filter input V6-CTX",
            "commit",
        ],
    );
    let pl_blocked = browser_fetch(&mut topo, &mut engine, pc, "http://[2001:db8:2::100]/");
    assert!(
        matches!(pl_blocked, BrowserFetchResult::Error(ref e) if e.contains("V6-CTX")),
        "IPv6 filter with source-prefix-list must block HTTP probe: {pl_blocked:?}"
    );
    assert!(
        topo.devices[&srx]
            .firewall_counters
            .get("PL-V6-HIT")
            .copied()
            .unwrap_or(0)
            >= 1,
        "source-prefix-list term counter must increment"
    );
    assert!(
        topo.devices[&srx]
            .security
            .security_logs
            .iter()
            .any(|l| l.contains("FW_LOG") && l.contains("V6-CTX")),
        "IPv6 filter `then log` must write FW_LOG entry: {:?}",
        topo.devices[&srx].security.security_logs
    );

    // (b) `tcp-initial` + `then policer` + `then packet-mode` bypass over SRX deny-all policy
    run_junos_cmds(
        &mut topo,
        &mut engine,
        srx,
        &[
            "configure",
            "delete interfaces ge-0/0/0 unit 0 family inet6 filter input",
            "delete security policies from-zone trust to-zone untrust policy allow-all",
            "set firewall family inet6 filter V6-SYN-DROP term t-syn from next-header tcp",
            "set firewall family inet6 filter V6-SYN-DROP term t-syn from tcp-initial",
            "set firewall family inet6 filter V6-SYN-DROP term t-syn then discard",
            "set firewall family inet6 filter V6-SYN-DROP term rest then accept",
            "set interfaces ge-0/0/0 unit 0 family inet6 filter input V6-SYN-DROP",
            "commit",
        ],
    );
    let syn_blocked = browser_fetch(&mut topo, &mut engine, pc, "http://[2001:db8:2::100]/");
    assert!(
        matches!(syn_blocked, BrowserFetchResult::Error(ref e) if e.contains("V6-SYN-DROP")),
        "IPv6 filter `from tcp-initial` must block initial TCP SYN HTTP request: {syn_blocked:?}"
    );

    // Now replace filter with `then packet-mode` + `then accept` so it bypasses SRX deny-all!
    run_junos_cmds(
        &mut topo,
        &mut engine,
        srx,
        &[
            "configure",
            "set firewall family inet6 filter V6-PKTMODE term t1 then packet-mode",
            "set firewall family inet6 filter V6-PKTMODE term t1 then accept",
            "set interfaces ge-0/0/0 unit 0 family inet6 filter input V6-PKTMODE",
            "commit",
        ],
    );
    let pktmode_ok = browser_fetch(&mut topo, &mut engine, pc, "http://[2001:db8:2::100]/");
    assert!(
        matches!(pktmode_ok, BrowserFetchResult::WebPage { status_code: 200, .. }),
        "IPv6 filter `then packet-mode` must bypass SRX deny-all and return 200 OK: {pktmode_ok:?}"
    );
}

// ============================================================================
// T0-03 (r3_adv_3): PC IPv6 `probe_ipv6_l4` enforces SRX `to-zone junos-host`
// ============================================================================

#[test]
fn test_r3_adv_3_ipv6_probe_l4_enforces_junos_host_policy() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();

    let pc = topo.add_device(DeviceKind::Pc, [-150.0, 0.0]);
    let srx = topo.add_device(DeviceKind::Srx, [0.0, 0.0]);
    topo.connect(pc, "eth0", srx, "ge-0/0/0").unwrap();

    if let Some(d) = topo.devices.get_mut(&pc) {
        d.name = "PC-V6".into();
        if let Some(h) = &mut d.host {
            h.eth0_ipv6 = "2001:db8:1::10/64".parse().ok();
            h.ipv6_gateway = "2001:db8:1::1".parse().ok();
            h.ipv6_dns = "2001:db8:1::1".parse().ok();
        }
        HostState::apply_to_device_interfaces(d);
    }

    // Configure SRX via real CLI: allow host-inbound `http` & `dns` on `trust`,
    // then explicitly DENY `junos-http` and `junos-dns-udp` in `from-zone trust to-zone junos-host`!
    run_junos_cmds(
        &mut topo,
        &mut engine,
        srx,
        &[
            "configure",
            "set system host-name SRX-V6",
            "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:1::1/64",
            "set security zones security-zone trust interfaces ge-0/0/0.0 host-inbound-traffic system-services http",
            "set security zones security-zone trust interfaces ge-0/0/0.0 host-inbound-traffic system-services dns",
            "set security zones security-zone trust interfaces ge-0/0/0.0 host-inbound-traffic system-services ping",
            "set security policies from-zone trust to-zone junos-host policy deny-web-dns match source-address any destination-address any application [ junos-http junos-dns-udp ]",
            "set security policies from-zone trust to-zone junos-host policy deny-web-dns then deny",
            "set security policies from-zone trust to-zone junos-host policy deny-web-dns then log session-init",
            "commit",
        ],
    );

    // 1. IPv6 HTTP to SRX [2001:db8:1::1] MUST be denied by `to-zone junos-host` policy!
    let trace_http_deny = engine.trace_log.len();
    let http_denied = browser_fetch(&mut topo, &mut engine, pc, "http://[2001:db8:1::1]/");
    assert!(
        matches!(http_denied, BrowserFetchResult::Error(ref e) if e.contains("junos-host") && e.contains("deny-web-dns")),
        "IPv6 browser_fetch to SRX must be denied by `to-zone junos-host`: {http_denied:?}"
    );
    assert!(
        engine.trace_log[trace_http_deny..].iter().any(|r| {
            r.device_id == srx
                && r.dropped_reason
                    .as_deref()
                    .is_some_and(|d| d.contains("junos-host") && d.contains("deny-web-dns"))
        }),
        "Trace must record drop decision for denied IPv6 HTTP junos-host policy"
    );

    // 2. IPv6 DNS query to SRX [2001:db8:1::1] MUST also be denied by `to-zone junos-host` policy!
    let trace_dns_deny = engine.trace_log.len();
    let dns_denied = resolve_hostname_v6(&mut topo, &mut engine, pc, "srx.lab");
    assert!(
        dns_denied
            .as_ref()
            .is_err_and(|e| e.contains("junos-host") && e.contains("deny-web-dns")),
        "IPv6 DNS query to SRX must be denied by `to-zone junos-host`: {dns_denied:?}"
    );
    assert!(
        engine.trace_log[trace_dns_deny..].iter().any(|r| {
            r.device_id == srx
                && r.dropped_reason
                    .as_deref()
                    .is_some_and(|d| d.contains("junos-host") && d.contains("deny-web-dns"))
        }),
        "Trace must record drop decision for denied IPv6 DNS junos-host policy"
    );
    assert!(
        topo.devices[&srx]
            .security
            .security_logs
            .iter()
            .any(|l| l.contains("RT_FLOW_SESSION_DENY") && l.contains("junos-host")),
        "SRX security_logs must record RT_FLOW_SESSION_DENY for junos-host deny"
    );

    // 3. Switch `to-zone junos-host` policy from `deny` to `permit` via real CLI!
    run_junos_cmds(
        &mut topo,
        &mut engine,
        srx,
        &[
            "configure",
            "delete security policies from-zone trust to-zone junos-host policy deny-web-dns then deny",
            "set security policies from-zone trust to-zone junos-host policy deny-web-dns then permit",
            "commit",
        ],
    );

    // 4. Both IPv6 HTTP and IPv6 DNS now PASS the `junos-host` policy and are delivered to SRX!
    let trace_http_ok = engine.trace_log.len();
    let http_after = browser_fetch(&mut topo, &mut engine, pc, "http://[2001:db8:1::1]/");
    assert!(
        matches!(http_after, BrowserFetchResult::Error(ref e) if !e.contains("junos-host") && !e.contains("Security")),
        "After permitting junos-host, IPv6 HTTP must not be blocked by policy: {http_after:?}"
    );
    assert!(
        engine.trace_log[trace_http_ok..].iter().any(|r| {
            r.device_id == srx
                && r.dropped_reason.is_none()
                && r.decisions
                    .iter()
                    .any(|d| d.contains("Security junos-host policy 'deny-web-dns' permit"))
                && r.decisions
                    .iter()
                    .any(|d| d.contains("Delivered IPv6 TCP packet to [2001:db8:1::1]:80"))
        }),
        "Trace must show junos-host permit and local delivery for IPv6 HTTP"
    );

    let trace_dns_ok = engine.trace_log.len();
    let dns_after = resolve_hostname_v6(&mut topo, &mut engine, pc, "srx.lab");
    assert!(
        dns_after
            .as_ref()
            .is_err_and(|e| !e.contains("junos-host") && !e.contains("Security")),
        "After permitting junos-host, IPv6 DNS must not be blocked by policy: {dns_after:?}"
    );
    assert!(
        engine.trace_log[trace_dns_ok..].iter().any(|r| {
            r.device_id == srx
                && r.dropped_reason.is_none()
                && r.decisions
                    .iter()
                    .any(|d| d.contains("Security junos-host policy 'deny-web-dns' permit"))
                && r.decisions
                    .iter()
                    .any(|d| d.contains("Delivered IPv6 UDP packet to [2001:db8:1::1]:53"))
        }),
        "Trace must show junos-host permit and local delivery for IPv6 DNS"
    );
    assert!(
        topo.devices[&srx]
            .security
            .security_logs
            .iter()
            .any(|l| l.contains("RT_FLOW_SESSION_CREATE") && l.contains("junos-host")),
        "SRX security_logs must record RT_FLOW_SESSION_CREATE for junos-host permit"
    );
}

#[test]
fn s41c_h08_pc_ipv6_http_and_dns_over_6pe_and_6vpe_mpls_core_and_srx_junos_host() {
    // Part A: PC1 IPv6 HTTP `browser_fetch` & IPv6 DNS `resolve_hostname_v6` over pure-IPv4 LDP 6PE core
    // Topology: PC1 -- PE1 -- P1 -- P2 -- PE2 -- SRV1 (P1 & P2 have ZERO IPv6!)
    {
        let mut topo = Topology::new();
        let mut engine = SimEngine::new();

        let pc1 = topo.add_device(DeviceKind::Pc, [0.0, 0.0]);
        let pe1 = topo.add_device(DeviceKind::Router, [150.0, 0.0]);
        let p1 = topo.add_device(DeviceKind::Router, [300.0, 0.0]);
        let p2 = topo.add_device(DeviceKind::Router, [450.0, 0.0]);
        let pe2 = topo.add_device(DeviceKind::Router, [600.0, 0.0]);
        let srv1 = topo.add_device(DeviceKind::Pc, [750.0, 0.0]);

        topo.connect(pc1, "eth0", pe1, "ge-0/0/1").unwrap();
        topo.connect(pe1, "ge-0/0/0", p1, "ge-0/0/0").unwrap();
        topo.connect(p1, "ge-0/0/1", p2, "ge-0/0/0").unwrap();
        topo.connect(p2, "ge-0/0/1", pe2, "ge-0/0/0").unwrap();
        topo.connect(pe2, "ge-0/0/1", srv1, "eth0").unwrap();

        if let Some(d) = topo.devices.get_mut(&pc1) {
            d.name = "PC-6PE".into();
            if let Some(h) = &mut d.host {
                h.eth0_ipv6 = "2001:db8:1::10/64".parse().ok();
                h.ipv6_gateway = "2001:db8:1::1".parse().ok();
                h.ipv6_dns = "2001:db8:2::10".parse().ok();
            }
            HostState::apply_to_device_interfaces(d);
        }
        if let Some(d) = topo.devices.get_mut(&srv1) {
            d.name = "SRV-6PE".into();
            if let Some(h) = &mut d.host {
                h.eth0_ipv6 = "2001:db8:2::10/64".parse().ok();
                h.ipv6_gateway = "2001:db8:2::1".parse().ok();
                h.services.http_enabled = true;
                h.services.http_title = "6PE Web Portal".into();
                h.services.dns_enabled = true;
                h.services.dns_records = vec![DnsRecord {
                    hostname: "web.6pe.lab".into(),
                    ipv4: None,
                    ipv6: "2001:db8:2::10".parse().ok(),
                }];
            }
            HostState::apply_to_device_interfaces(d);
        }

        run_junos_cmds(
            &mut topo,
            &mut engine,
            p1,
            &[
                "configure",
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
                "commit",
            ],
        );
        run_junos_cmds(
            &mut topo,
            &mut engine,
            p2,
            &[
                "configure",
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
                "commit",
            ],
        );
        run_junos_cmds(
            &mut topo,
            &mut engine,
            pe1,
            &[
                "configure",
                "set system host-name PE1",
                "set routing-options router-id 1.1.1.1",
                "set routing-options autonomous-system 65000",
                "set interfaces lo0 unit 0 family inet address 1.1.1.1/32",
                "set interfaces ge-0/0/0 unit 0 family inet address 10.0.12.1/30",
                "set interfaces ge-0/0/0 unit 0 family mpls",
                "set interfaces ge-0/0/1 unit 0 family inet6 address 2001:db8:1::1/64",
                "set protocols ospf area 0.0.0.0 interface ge-0/0/0.0",
                "set protocols ospf area 0.0.0.0 interface lo0.0 passive",
                "set protocols mpls interface ge-0/0/0.0",
                "set protocols mpls ipv6-tunneling",
                "set protocols ldp interface ge-0/0/0.0",
                "set policy-options policy-statement EXP6 term T1 from protocol direct",
                "set policy-options policy-statement EXP6 term T1 then accept",
                "set protocols bgp group CORE type internal",
                "set protocols bgp group CORE local-address 1.1.1.1",
                "set protocols bgp group CORE family inet6 labeled-unicast explicit-null",
                "set protocols bgp group CORE export EXP6",
                "set protocols bgp group CORE neighbor 4.4.4.4",
                "commit",
            ],
        );
        run_junos_cmds(
            &mut topo,
            &mut engine,
            pe2,
            &[
                "configure",
                "set system host-name PE2",
                "set routing-options router-id 4.4.4.4",
                "set routing-options autonomous-system 65000",
                "set interfaces lo0 unit 0 family inet address 4.4.4.4/32",
                "set interfaces ge-0/0/0 unit 0 family inet address 10.0.34.2/30",
                "set interfaces ge-0/0/0 unit 0 family mpls",
                "set interfaces ge-0/0/1 unit 0 family inet6 address 2001:db8:2::1/64",
                "set protocols ospf area 0.0.0.0 interface ge-0/0/0.0",
                "set protocols ospf area 0.0.0.0 interface lo0.0 passive",
                "set protocols mpls interface ge-0/0/0.0",
                "set protocols mpls ipv6-tunneling",
                "set protocols ldp interface ge-0/0/0.0",
                "set policy-options policy-statement EXP6 term T1 from protocol direct",
                "set policy-options policy-statement EXP6 term T1 then accept",
                "set protocols bgp group CORE type internal",
                "set protocols bgp group CORE local-address 4.4.4.4",
                "set protocols bgp group CORE family inet6 labeled-unicast explicit-null",
                "set protocols bgp group CORE export EXP6",
                "set protocols bgp group CORE neighbor 1.1.1.1",
                "commit",
            ],
        );

        assert!(topo.devices[&p1].interfaces.values().all(|i| i.ipv6.is_empty()));
        assert!(topo.devices[&p2].interfaces.values().all(|i| i.ipv6.is_empty()));

        engine.trace_log.clear();
        let web = browser_fetch(&mut topo, &mut engine, pc1, "http://[2001:db8:2::10]/");
        assert!(
            matches!(web, BrowserFetchResult::WebPage { status_code: 200, ref title, .. } if title == "6PE Web Portal"),
            "PC IPv6 browser_fetch over 6PE MPLS core must return HTTP 200: {web:?}"
        );
        assert!(
            engine
                .trace_log
                .iter()
                .any(|r| r.device_id == p1 && r.decisions.iter().any(|d| d.contains("MPLS Swap"))),
            "6PE HTTP probe must traverse P1 via MPLS Swap"
        );
        assert!(
            engine
                .trace_log
                .iter()
                .any(|r| r.device_id == p2 && r.decisions.iter().any(|d| d.contains("MPLS Pop/PHP"))),
            "6PE HTTP probe must traverse P2 via MPLS PHP"
        );

        let dns = resolve_hostname_v6(&mut topo, &mut engine, pc1, "web.6pe.lab");
        assert_eq!(
            dns,
            Ok("2001:db8:2::10".parse::<Ipv6Addr>().unwrap()),
            "PC IPv6 DNS query over 6PE MPLS core must resolve AAAA record"
        );
    }

    // Part B: PC1 IPv6 HTTP & DNS over pure-IPv4 LDP 6VPE core + SRX `to-zone junos-host` deny/permit!
    // Topology: PC1 -- PE1(VRF CUST_A) -- P1 -- P2 -- PE2(VRF CUST_A) -- SRX(junos-host) -- SRV2
    {
        let mut topo = Topology::new();
        let mut engine = SimEngine::new();

        let pc1 = topo.add_device(DeviceKind::Pc, [0.0, 0.0]);
        let pe1 = topo.add_device(DeviceKind::Router, [150.0, 0.0]);
        let p1 = topo.add_device(DeviceKind::Router, [300.0, 0.0]);
        let p2 = topo.add_device(DeviceKind::Router, [450.0, 0.0]);
        let pe2 = topo.add_device(DeviceKind::Router, [600.0, 0.0]);
        let srx = topo.add_device(DeviceKind::Srx, [750.0, 0.0]);
        let srv2 = topo.add_device(DeviceKind::Pc, [900.0, 0.0]);

        topo.connect(pc1, "eth0", pe1, "ge-0/0/1").unwrap();
        topo.connect(pe1, "ge-0/0/0", p1, "ge-0/0/0").unwrap();
        topo.connect(p1, "ge-0/0/1", p2, "ge-0/0/0").unwrap();
        topo.connect(p2, "ge-0/0/1", pe2, "ge-0/0/0").unwrap();
        topo.connect(pe2, "ge-0/0/1", srx, "ge-0/0/0").unwrap();
        topo.connect(srx, "ge-0/0/1", srv2, "eth0").unwrap();

        if let Some(d) = topo.devices.get_mut(&pc1) {
            d.name = "PC-6VPE".into();
            if let Some(h) = &mut d.host {
                h.eth0_ipv6 = "2001:db8:a1::10/64".parse().ok();
                h.ipv6_gateway = "2001:db8:a1::1".parse().ok();
                h.ipv6_dns = "2001:db8:a3::10".parse().ok();
            }
            HostState::apply_to_device_interfaces(d);
        }
        if let Some(d) = topo.devices.get_mut(&srv2) {
            d.name = "SRV-6VPE".into();
            if let Some(h) = &mut d.host {
                h.eth0_ipv6 = "2001:db8:a3::10/64".parse().ok();
                h.ipv6_gateway = "2001:db8:a3::1".parse().ok();
                h.services.http_enabled = true;
                h.services.http_title = "6VPE Tenant Portal".into();
                h.services.dns_enabled = true;
                h.services.dns_records = vec![DnsRecord {
                    hostname: "app.6vpe.lab".into(),
                    ipv4: None,
                    ipv6: "2001:db8:a3::10".parse().ok(),
                }];
            }
            HostState::apply_to_device_interfaces(d);
        }

        run_junos_cmds(
            &mut topo,
            &mut engine,
            p1,
            &[
                "configure",
                "set system host-name P1",
                "set routing-options router-id 2.2.2.2",
                "set interfaces lo0 unit 0 family inet address 2.2.2.2/32",
                "set interfaces ge-0/0/0 unit 0 family inet address 10.1.12.2/30",
                "set interfaces ge-0/0/0 unit 0 family mpls",
                "set interfaces ge-0/0/1 unit 0 family inet address 10.1.23.1/30",
                "set interfaces ge-0/0/1 unit 0 family mpls",
                "set protocols ospf area 0.0.0.0 interface all",
                "set protocols mpls interface all",
                "set protocols ldp interface all",
                "commit",
            ],
        );
        run_junos_cmds(
            &mut topo,
            &mut engine,
            p2,
            &[
                "configure",
                "set system host-name P2",
                "set routing-options router-id 3.3.3.3",
                "set interfaces lo0 unit 0 family inet address 3.3.3.3/32",
                "set interfaces ge-0/0/0 unit 0 family inet address 10.1.23.2/30",
                "set interfaces ge-0/0/0 unit 0 family mpls",
                "set interfaces ge-0/0/1 unit 0 family inet address 10.1.34.1/30",
                "set interfaces ge-0/0/1 unit 0 family mpls",
                "set protocols ospf area 0.0.0.0 interface all",
                "set protocols mpls interface all",
                "set protocols ldp interface all",
                "commit",
            ],
        );
        run_junos_cmds(
            &mut topo,
            &mut engine,
            pe1,
            &[
                "configure",
                "set system host-name PE1",
                "set routing-options router-id 1.1.1.1",
                "set routing-options autonomous-system 65000",
                "set interfaces lo0 unit 0 family inet address 1.1.1.1/32",
                "set interfaces ge-0/0/0 unit 0 family inet address 10.1.12.1/30",
                "set interfaces ge-0/0/0 unit 0 family mpls",
                "set interfaces ge-0/0/1 unit 0 family inet6 address 2001:db8:a1::1/64",
                "set protocols ospf area 0.0.0.0 interface ge-0/0/0.0",
                "set protocols ospf area 0.0.0.0 interface lo0.0 passive",
                "set protocols mpls interface ge-0/0/0.0",
                "set protocols mpls ipv6-tunneling",
                "set protocols ldp interface ge-0/0/0.0",
                "set protocols bgp group CORE type internal",
                "set protocols bgp group CORE local-address 1.1.1.1",
                "set protocols bgp group CORE family inet6-vpn unicast",
                "set protocols bgp group CORE neighbor 4.4.4.4",
                "set routing-instances CUST_A instance-type vrf",
                "set routing-instances CUST_A interface ge-0/0/1.0",
                "set routing-instances CUST_A route-distinguisher 65000:100",
                "set routing-instances CUST_A vrf-target target:65000:100",
                "commit",
            ],
        );
        run_junos_cmds(
            &mut topo,
            &mut engine,
            pe2,
            &[
                "configure",
                "set system host-name PE2",
                "set routing-options router-id 4.4.4.4",
                "set routing-options autonomous-system 65000",
                "set interfaces lo0 unit 0 family inet address 4.4.4.4/32",
                "set interfaces ge-0/0/0 unit 0 family inet address 10.1.34.2/30",
                "set interfaces ge-0/0/0 unit 0 family mpls",
                "set interfaces ge-0/0/1 unit 0 family inet6 address 2001:db8:a2::1/64",
                "set protocols ospf area 0.0.0.0 interface ge-0/0/0.0",
                "set protocols ospf area 0.0.0.0 interface lo0.0 passive",
                "set protocols mpls interface ge-0/0/0.0",
                "set protocols mpls ipv6-tunneling",
                "set protocols ldp interface ge-0/0/0.0",
                "set protocols bgp group CORE type internal",
                "set protocols bgp group CORE local-address 4.4.4.4",
                "set protocols bgp group CORE family inet6-vpn unicast",
                "set protocols bgp group CORE neighbor 1.1.1.1",
                "set routing-instances CUST_A instance-type vrf",
                "set routing-instances CUST_A interface ge-0/0/1.0",
                "set routing-instances CUST_A route-distinguisher 65000:200",
                "set routing-instances CUST_A vrf-target target:65000:100",
                "set routing-instances CUST_A routing-options rib CUST_A.inet6.0 static route 2001:db8:a3::/64 next-hop 2001:db8:a2::2",
                "commit",
            ],
        );
        run_junos_cmds(
            &mut topo,
            &mut engine,
            srx,
            &[
                "configure",
                "set system host-name SRX-CE2",
                "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:a2::2/64",
                "set interfaces ge-0/0/1 unit 0 family inet6 address 2001:db8:a3::1/64",
                "set routing-options rib inet6.0 static route ::/0 next-hop 2001:db8:a2::1",
                "set security zones security-zone wan interfaces ge-0/0/0.0 host-inbound-traffic system-services http",
                "set security zones security-zone wan interfaces ge-0/0/0.0 host-inbound-traffic system-services dns",
                "set security zones security-zone dmz interfaces ge-0/0/1.0",
                "set security policies from-zone wan to-zone dmz policy allow-web-dns match source-address any destination-address any application junos-http",
                "set security policies from-zone wan to-zone dmz policy allow-web-dns match application junos-dns-udp",
                "set security policies from-zone wan to-zone dmz policy allow-web-dns then permit",
                "set security policies from-zone wan to-zone junos-host policy guard-re match source-address any destination-address any application junos-http",
                "set security policies from-zone wan to-zone junos-host policy guard-re then deny",
                "commit",
            ],
        );

        // 1. Transit HTTP & DNS across 6VPE + SRX wan->dmz permit succeed!
        let web_6vpe = browser_fetch(&mut topo, &mut engine, pc1, "http://[2001:db8:a3::10]/");
        assert!(
            matches!(web_6vpe, BrowserFetchResult::WebPage { status_code: 200, ref title, .. } if title == "6VPE Tenant Portal"),
            "PC IPv6 HTTP across 6VPE + SRX must return HTTP 200: {web_6vpe:?}"
        );
        let dns_6vpe = resolve_hostname_v6(&mut topo, &mut engine, pc1, "app.6vpe.lab");
        assert_eq!(
            dns_6vpe,
            Ok("2001:db8:a3::10".parse::<Ipv6Addr>().unwrap()),
            "PC IPv6 DNS across 6VPE + SRX must resolve AAAA record"
        );

        // 2. Targeting SRX's own IPv6 [2001:db8:a2::2] across 6VPE MUST obey `to-zone junos-host` deny!
        let jh_denied = browser_fetch(&mut topo, &mut engine, pc1, "http://[2001:db8:a2::2]/");
        assert!(
            matches!(jh_denied, BrowserFetchResult::Error(ref e) if e.contains("junos-host") && e.contains("guard-re")),
            "PC IPv6 HTTP to SRX across 6VPE must be denied by `to-zone junos-host`: {jh_denied:?}"
        );

        // 3. Permit `to-zone junos-host` via real CLI -> now reaches SRX cleanly!
        run_junos_cmds(
            &mut topo,
            &mut engine,
            srx,
            &[
                "configure",
                "delete security policies from-zone wan to-zone junos-host policy guard-re then deny",
                "set security policies from-zone wan to-zone junos-host policy guard-re then permit",
                "commit",
            ],
        );
        let trace_mark = engine.trace_log.len();
        let jh_permitted = browser_fetch(&mut topo, &mut engine, pc1, "http://[2001:db8:a2::2]/");
        assert!(
            matches!(jh_permitted, BrowserFetchResult::Error(ref e) if !e.contains("junos-host") && !e.contains("Security")),
            "After permitting junos-host across 6VPE, HTTP must not be blocked by security policy: {jh_permitted:?}"
        );
        assert!(
            engine.trace_log[trace_mark..].iter().any(|r| {
                r.device_id == srx
                    && r.dropped_reason.is_none()
                    && r.decisions
                        .iter()
                        .any(|d| d.contains("Security junos-host policy 'guard-re' permit"))
                    && r.decisions
                        .iter()
                        .any(|d| d.contains("Delivered IPv6 TCP packet to [2001:db8:a2::2]:80"))
            }),
            "Trace must show 6VPE traffic delivered to SRX after junos-host permit"
        );
    }
}
