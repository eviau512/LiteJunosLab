use std::net::{Ipv4Addr, Ipv6Addr};

use junos_core::{
    browser_fetch, evaluate_ipv4_firewall, evaluate_ipv6_firewall, execute_cli_line,
    execute_pc_command, execute_pc_command_full, list_remote_files, receive_emails,
    resolve_hostname, resolve_hostname_v6, send_email, snmp_mib_query, transfer_file,
    BrowserFetchResult, CliSession, DeviceKind, DhcpServerConfig, DynamicRoute, FirewallAction,
    FirewallProto, FirewallRule, HostState, Ipv4Cidr, Ipv6ConfigMode, MacAddr, RoutingProtocol,
    ServiceProto, SimEngine, Topology,
};

// =========================================================================
// P0 #1: DhcpServerConfig::allocate_for overflow, subnet bounds, net/bcast
// =========================================================================

#[test]
fn test_p0_1_dhcp_allocate_for_no_overflow_and_subnet_bounds() {
    // Overflow near 255.255.255.255 must not panic or wrap to 0.0.0.0
    let mut cfg = DhcpServerConfig {
        enabled: true,
        pool_name: "edge".into(),
        start_ip: Ipv4Addr::new(255, 255, 255, 250),
        prefix_len: 24,
        gateway: None,
        dns: None,
        max_users: 10,
        leases: Default::default(),
    };
    let mut allocated = Vec::new();
    for i in 1u8..=10 {
        let mac = MacAddr([0x02, 0x00, 0x00, 0x00, 0x00, i]);
        if let Some(ip) = cfg.allocate_for(mac) {
            assert_ne!(ip, Ipv4Addr::UNSPECIFIED, "must never wrap to 0.0.0.0");
            assert_ne!(
                ip,
                Ipv4Addr::BROADCAST,
                "must never lease 255.255.255.255 broadcast"
            );
            allocated.push(ip);
        }
    }
    assert_eq!(
        allocated,
        vec![
            Ipv4Addr::new(255, 255, 255, 250),
            Ipv4Addr::new(255, 255, 255, 251),
            Ipv4Addr::new(255, 255, 255, 252),
            Ipv4Addr::new(255, 255, 255, 253),
            Ipv4Addr::new(255, 255, 255, 254),
        ]
    );

    // Subnet boundary & broadcast exclusion on /24
    let mut cfg2 = DhcpServerConfig {
        enabled: true,
        pool_name: "lan".into(),
        start_ip: Ipv4Addr::new(192, 168, 1, 250),
        prefix_len: 24,
        gateway: None,
        dns: None,
        max_users: 20,
        leases: Default::default(),
    };
    let mut ips = Vec::new();
    for i in 1u8..=12 {
        let mac = MacAddr([0x02, 0x01, 0x00, 0x00, 0x00, i]);
        if let Some(ip) = cfg2.allocate_for(mac) {
            ips.push(ip);
        }
    }
    assert_eq!(ips.len(), 5);
    assert!(!ips.contains(&Ipv4Addr::new(192, 168, 1, 255)));
    assert!(!ips.contains(&Ipv4Addr::new(192, 168, 2, 0)));

    // Network address exclusion when start_ip == network address
    let mut cfg3 = DhcpServerConfig {
        enabled: true,
        pool_name: "netstart".into(),
        start_ip: Ipv4Addr::new(10, 0, 0, 0),
        prefix_len: 24,
        gateway: None,
        dns: None,
        max_users: 3,
        leases: Default::default(),
    };
    let first = cfg3.allocate_for(MacAddr([0x02, 0x02, 0, 0, 0, 1])).unwrap();
    assert_eq!(first, Ipv4Addr::new(10, 0, 0, 1));
}

// =========================================================================
// P0 #2 (host side): Active interface selection (wlan0 when eth0 is down)
// =========================================================================

#[test]
fn test_p0_2_wifi_active_interface_commands() {
    let mut topo = Topology::starter_wireless_ac_lab();
    let mut engine = SimEngine::new();
    let laptop = topo
        .devices
        .values()
        .find(|d| d.name == "Laptop-WiFi")
        .unwrap()
        .id;

    // Confirm eth0 is down and wlan0 is up on Laptop-WiFi
    assert!(!topo.devices[&laptop].interfaces["eth0"].is_up());
    assert!(topo.devices[&laptop].interfaces["wlan0"].is_up());

    // ipconfig /setip must configure wlan0, NOT disconnected eth0
    let out = execute_pc_command(
        &mut topo,
        &mut engine,
        laptop,
        "ipconfig /setip 192.168.200.60/24 192.168.200.1",
    );
    assert!(out.contains("192.168.200.60"));
    let h = topo.devices[&laptop].host.as_ref().unwrap();
    assert_eq!(h.wlan_ip, "192.168.200.60/24".parse().ok());
    assert!(h.eth0_ip.is_none());

    // ipv6config /setip & /release must configure/clear wlan_ipv6
    let v6_out = execute_pc_command(
        &mut topo,
        &mut engine,
        laptop,
        "ipv6config /setip 2001:db8:200::60/64 2001:db8:200::1",
    );
    assert!(v6_out.contains("2001:db8:200::60/64"));
    let h = topo.devices[&laptop].host.as_ref().unwrap();
    assert_eq!(h.wlan_ipv6, "2001:db8:200::60/64".parse().ok());
    assert!(h.eth0_ipv6.is_none());

    execute_pc_command(&mut topo, &mut engine, laptop, "ipv6config /release");
    let h = topo.devices[&laptop].host.as_ref().unwrap();
    assert!(h.wlan_ipv6.is_none());
    assert!(h.ipv6_gateway.is_none());

    // arp -s must tag entry with active interface "wlan0"
    execute_pc_command(
        &mut topo,
        &mut engine,
        laptop,
        "arp -s 192.168.200.1 02:aa:bb:cc:dd:ee",
    );
    let arp_entry = topo.devices[&laptop]
        .arp_table
        .get(&Ipv4Addr::new(192, 168, 200, 1))
        .unwrap();
    assert_eq!(arp_entry.interface, "wlan0");
}

// =========================================================================
// P0 #3 & P2 #20: Quote-aware echo redirection (>, >>), exact token,
// whitespace preservation, and quoted filenames with spaces
// =========================================================================

#[test]
fn test_p0_3_and_p2_20_echo_redirection_and_quoted_filenames() {
    let mut topo = Topology::starter_pc_services_lab();
    let mut engine = SimEngine::new();
    let ws1 = topo
        .devices
        .values()
        .find(|d| d.name == "Workstation-1")
        .unwrap()
        .id;

    // HTML tags with '>' inside quotes must NOT split the redirection
    execute_pc_command(
        &mut topo,
        &mut engine,
        ws1,
        r#"echo "<h1>Hi</h1>" > index.html"#,
    );
    let html = execute_pc_command(&mut topo, &mut engine, ws1, "type index.html");
    assert_eq!(html, "<h1>Hi</h1>\n");

    // Quoted '>' inside content
    execute_pc_command(
        &mut topo,
        &mut engine,
        ws1,
        r#"echo "a > b" > out.txt"#,
    );
    assert_eq!(
        execute_pc_command(&mut topo, &mut engine, ws1, "type out.txt"),
        "a > b\n"
    );

    // Append with >> must append rather than creating a file named "> out.txt"
    execute_pc_command(&mut topo, &mut engine, ws1, r#"echo "line2" >> out.txt"#);
    assert_eq!(
        execute_pc_command(&mut topo, &mut engine, ws1, "type out.txt"),
        "a > b\nline2\n"
    );
    assert!(!topo.devices[&ws1]
        .host
        .as_ref()
        .unwrap()
        .files
        .contains_key("> out.txt"));

    // Command prefix "echoed > f.txt" must NOT be hijacked by echo
    let bad = execute_pc_command(&mut topo, &mut engine, ws1, "echoed > f.txt");
    assert!(bad.contains("not recognized"), "unexpected: {bad}");
    assert!(!topo.devices[&ws1]
        .host
        .as_ref()
        .unwrap()
        .files
        .contains_key("f.txt"));

    // Plain echo without redirection preserves internal whitespace
    let echoed = execute_pc_command(&mut topo, &mut engine, ws1, "echo hello   world");
    assert_eq!(echoed, "hello   world");

    // Quoted filenames with spaces work across echo, dir, type, and del
    execute_pc_command(
        &mut topo,
        &mut engine,
        ws1,
        r#"echo "spaced content" > "my file.txt""#,
    );
    let dir_out = execute_pc_command(&mut topo, &mut engine, ws1, "dir");
    assert!(dir_out.contains("my file.txt"), "dir: {dir_out}");
    let cat_out = execute_pc_command(&mut topo, &mut engine, ws1, r#"type "my file.txt""#);
    assert_eq!(cat_out, "spaced content\n");
    let del_out = execute_pc_command(&mut topo, &mut engine, ws1, r#"del "my file.txt""#);
    assert!(del_out.contains("Deleted 'my file.txt'"), "del: {del_out}");
    assert!(!topo.devices[&ws1]
        .host
        .as_ref()
        .unwrap()
        .files
        .contains_key("my file.txt"));
}

// =========================================================================
// P1 #5: ping -l <size>, IPv6 -i <ttl>, and flag validation
// =========================================================================

#[test]
fn test_p1_5_ping_size_ipv6_ttl_and_flag_validation() {
    let mut topo = Topology::starter_pc_services_lab();
    let mut engine = SimEngine::new();
    let ws1 = topo
        .devices
        .values()
        .find(|d| d.name == "Workstation-1")
        .unwrap()
        .id;

    // IPv6 hop-limit (-i 1) expires at R1 before reaching 2001:db8:2::100 (2 hops away)
    let v6_ttl1 = execute_pc_command(&mut topo, &mut engine, ws1, "ping -6 -n 1 -i 1 2001:db8:2::100");
    assert!(
        v6_ttl1.contains("Received = 0"),
        "expected hop limit 1 to fail across router, got: {v6_ttl1}"
    );
    let v6_ttl2 = execute_pc_command(&mut topo, &mut engine, ws1, "ping -6 -n 1 -i 2 2001:db8:2::100");
    assert!(
        v6_ttl2.contains("Received = 1"),
        "expected hop limit 2 to succeed, got: {v6_ttl2}"
    );

    // Invalid flag values & unknown options must return clear errors
    assert!(execute_pc_command(&mut topo, &mut engine, ws1, "ping -n abc 10.10.2.100")
        .contains("Bad value"));
    assert!(execute_pc_command(&mut topo, &mut engine, ws1, "ping -n 0 10.10.2.100")
        .contains("Bad value"));
    assert!(execute_pc_command(&mut topo, &mut engine, ws1, "ping -i 0 10.10.2.100")
        .contains("Bad value"));
    assert!(execute_pc_command(&mut topo, &mut engine, ws1, "ping -l abc 10.10.2.100")
        .contains("Bad value"));
    assert!(execute_pc_command(&mut topo, &mut engine, ws1, "ping -z 10.10.2.100")
        .contains("Bad option"));
    assert!(execute_pc_command(&mut topo, &mut engine, ws1, "ping -n")
        .contains("Value must be supplied"));

    // Verify -l <size> is actually forwarded into simulated frames (triggers SRX icmp large screen)
    let mut srx_topo = Topology::new();
    let srx = srx_topo.add_device(DeviceKind::Srx, [0.0, 0.0]);
    let pc_a = srx_topo.add_device(DeviceKind::Pc, [-100.0, 0.0]);
    let pc_b = srx_topo.add_device(DeviceKind::Pc, [100.0, 0.0]);
    srx_topo.connect(pc_a, "eth0", srx, "ge-0/0/0").unwrap();
    srx_topo.connect(pc_b, "eth0", srx, "ge-0/0/1").unwrap();

    if let Some(d) = srx_topo.devices.get_mut(&pc_a) {
        if let Some(h) = &mut d.host {
            h.eth0_ip = "10.0.1.10/24".parse().ok();
            h.gateway = "10.0.1.1".parse().ok();
        }
        HostState::apply_to_device_interfaces(d);
    }
    if let Some(d) = srx_topo.devices.get_mut(&pc_b) {
        if let Some(h) = &mut d.host {
            h.eth0_ip = "10.0.2.10/24".parse().ok();
            h.gateway = "10.0.2.1".parse().ok();
        }
        HostState::apply_to_device_interfaces(d);
    }
    let mut sess = CliSession::default();
    for cmd in [
        "configure",
        "set interfaces ge-0/0/0 unit 0 family inet address 10.0.1.1/24",
        "set interfaces ge-0/0/1 unit 0 family inet address 10.0.2.1/24",
        "set security screen ids-option scr1 icmp large",
        "set security zones security-zone trust interfaces ge-0/0/0.0",
        "set security zones security-zone trust screen scr1",
        "set security zones security-zone untrust interfaces ge-0/0/1.0",
        "set security policies from-zone trust to-zone untrust policy allow-all match source-address any destination-address any application any",
        "set security policies from-zone trust to-zone untrust policy allow-all then permit",
        "commit",
    ] {
        execute_cli_line(&mut srx_topo, &mut engine, srx, &mut sess, cmd);
    }
    let small = execute_pc_command(&mut srx_topo, &mut engine, pc_a, "ping -n 1 -l 64 10.0.2.10");
    assert!(small.contains("1 packets received"), "small ping: {small}");
    let large = execute_pc_command(&mut srx_topo, &mut engine, pc_a, "ping -n 1 -l 2000 10.0.2.10");
    assert!(
        large.contains("0 packets received"),
        "large ping (-l 2000) should trigger SRX icmp large screen, got: {large}"
    );
}

// =========================================================================
// P1 #6: tracert -4/-6 and IPv6 "Trace complete."
// =========================================================================

#[test]
fn test_p1_6_tracert_v4_v6_flags_and_trace_complete() {
    let mut topo = Topology::starter_pc_services_lab();
    let mut engine = SimEngine::new();
    let ws1 = topo
        .devices
        .values()
        .find(|d| d.name == "Workstation-1")
        .unwrap()
        .id;

    let tr6_host = execute_pc_command(&mut topo, &mut engine, ws1, "tracert -6 www.lab.local");
    assert!(tr6_host.contains("2001:db8:2::100"), "tr6_host: {tr6_host}");
    assert!(tr6_host.contains("Trace complete."), "tr6_host: {tr6_host}");

    let tr4_host = execute_pc_command(&mut topo, &mut engine, ws1, "tracert -4 www.lab.local");
    assert!(tr4_host.contains("10.10.2.100"), "tr4_host: {tr4_host}");
    assert!(tr4_host.contains("Trace complete."), "tr4_host: {tr4_host}");

    assert!(execute_pc_command(&mut topo, &mut engine, ws1, "tracert -z 10.10.2.100")
        .contains("Bad option"));
    assert!(execute_pc_command(&mut topo, &mut engine, ws1, "tracert -h 0 10.10.2.100")
        .contains("Bad value"));
}

// =========================================================================
// P1 #7: Case-insensitive DNS cache, ipv6_dns, localhost & own hostname
// =========================================================================

#[test]
fn test_p1_7_dns_case_insensitive_ipv6_dns_and_local_names() {
    let mut topo = Topology::starter_pc_services_lab();
    let mut engine = SimEngine::new();
    let ws1 = topo
        .devices
        .values()
        .find(|d| d.name == "Workstation-1")
        .unwrap()
        .id;

    // Case-insensitive DNS cache: querying upper + lower should not duplicate entries
    execute_pc_command(&mut topo, &mut engine, ws1, "nslookup WWW.LAB.LOCAL");
    execute_pc_command(&mut topo, &mut engine, ws1, "nslookup www.lab.local");
    let h = topo.devices[&ws1].host.as_ref().unwrap();
    assert_eq!(h.dns_cache.len(), 1);
    assert_eq!(h.ipv6_dns_cache.len(), 1);

    // Localhost & own hostname resolution without any DNS server configured
    if let Some(h) = topo.devices.get_mut(&ws1).and_then(|d| d.host.as_mut()) {
        h.dns = None;
        h.ipv6_dns = None;
        h.dns_cache.clear();
        h.ipv6_dns_cache.clear();
    }
    assert_eq!(
        resolve_hostname(&mut topo, &mut engine, ws1, "localhost").unwrap(),
        Ipv4Addr::LOCALHOST
    );
    assert_eq!(
        resolve_hostname_v6(&mut topo, &mut engine, ws1, "LOCALHOST").unwrap(),
        Ipv6Addr::LOCALHOST
    );
    assert_eq!(
        resolve_hostname(&mut topo, &mut engine, ws1, "workstation-1").unwrap(),
        Ipv4Addr::new(10, 10, 1, 10)
    );
    assert_eq!(
        resolve_hostname_v6(&mut topo, &mut engine, ws1, "WORKSTATION-1").unwrap(),
        "2001:db8:1::10".parse::<Ipv6Addr>().unwrap()
    );

    // IPv6-only DNS server (`ipv6_dns`, with `dns = None`) resolves AAAA records
    if let Some(h) = topo.devices.get_mut(&ws1).and_then(|d| d.host.as_mut()) {
        h.ipv6_dns = "2001:db8:2::100".parse().ok();
    }
    let v6_ip = resolve_hostname_v6(&mut topo, &mut engine, ws1, "www.lab.local").unwrap();
    assert_eq!(v6_ip, "2001:db8:2::100".parse::<Ipv6Addr>().unwrap());

    let ns6 = execute_pc_command(&mut topo, &mut engine, ws1, "nslookup www.lab.local");
    assert!(ns6.contains("2001:db8:2::100"), "ns6: {ns6}");
}

// =========================================================================
// P1 #8: ipconfig /registerdns wlan0 + error reporting
// =========================================================================

#[test]
fn test_p1_8_registerdns_error_reporting_and_wlan0() {
    let mut topo = Topology::starter_pc_services_lab();
    let mut engine = SimEngine::new();
    let ws1 = topo
        .devices
        .values()
        .find(|d| d.name == "Workstation-1")
        .unwrap()
        .id;
    let srv = topo
        .devices
        .values()
        .find(|d| d.name == "Lab-Server")
        .unwrap()
        .id;

    // Missing DNS server must report failure
    let saved_dns = topo.devices[&ws1].host.as_ref().unwrap().dns;
    topo.devices.get_mut(&ws1).unwrap().host.as_mut().unwrap().dns = None;
    let no_dns = execute_pc_command(&mut topo, &mut engine, ws1, "ipconfig /registerdns");
    assert!(
        no_dns.to_ascii_lowercase().contains("failed"),
        "expected failure when no DNS server, got: {no_dns}"
    );
    topo.devices.get_mut(&ws1).unwrap().host.as_mut().unwrap().dns = saved_dns;

    // Missing IP on active adapter must report failure and NOT wipe existing records
    let saved_ip = topo.devices[&ws1].host.as_ref().unwrap().eth0_ip;
    let saved_ip6 = topo.devices[&ws1].host.as_ref().unwrap().eth0_ipv6;
    if let Some(d) = topo.devices.get_mut(&ws1) {
        if let Some(h) = &mut d.host {
            h.eth0_ip = None;
            h.eth0_ipv6 = None;
        }
        HostState::apply_to_device_interfaces(d);
    }
    let no_ip = execute_pc_command(&mut topo, &mut engine, ws1, "ipconfig /registerdns");
    assert!(
        no_ip.to_ascii_lowercase().contains("failed"),
        "expected failure when no IP, got: {no_ip}"
    );
    if let Some(d) = topo.devices.get_mut(&ws1) {
        if let Some(h) = &mut d.host {
            h.eth0_ip = saved_ip;
            h.eth0_ipv6 = saved_ip6;
        }
        HostState::apply_to_device_interfaces(d);
    }

    // Valid registration registers the PC on Lab-Server
    let ok = execute_pc_command(&mut topo, &mut engine, ws1, "ipconfig /registerdns");
    assert!(ok.contains("Registered Workstation-1"), "ok: {ok}");
    assert!(topo.devices[&srv]
        .host
        .as_ref()
        .unwrap()
        .services
        .dns_records
        .iter()
        .any(|r| r.hostname == "Workstation-1" && r.ipv4 == Some(Ipv4Addr::new(10, 10, 1, 10))));

    // On a Wi-Fi PC (eth0 down, wlan0 up), /registerdns uses wlan0 IP instead of eth0's None
    let mut w_topo = Topology::starter_wireless_ac_lab();
    let laptop = w_topo
        .devices
        .values()
        .find(|d| d.name == "Laptop-WiFi")
        .unwrap()
        .id;
    let sw = w_topo
        .devices
        .values()
        .find(|d| d.kind == DeviceKind::L2Switch || d.kind == DeviceKind::L3Switch)
        .unwrap()
        .id;
    // Add a DNS server on the Wi-Fi subnet via the core switch
    let dns_pc = w_topo.add_device(DeviceKind::Pc, [400.0, 400.0]);
    if let Some(port) = w_topo.devices[&sw]
        .interfaces
        .values()
        .find(|i| i.name.starts_with("ge-") && !i.link_up)
        .map(|i| i.name.clone())
    {
        w_topo.connect(dns_pc, "eth0", sw, &port).unwrap();
    }
    if let Some(d) = w_topo.devices.get_mut(&dns_pc) {
        if let Some(h) = &mut d.host {
            h.eth0_ip = "192.168.200.250/24".parse().ok();
            h.services.dns_enabled = true;
        }
        HostState::apply_to_device_interfaces(d);
    }
    if let Some(d) = w_topo.devices.get_mut(&laptop) {
        if let Some(h) = &mut d.host {
            h.eth0_ip = None;
            h.wlan_ip = "192.168.200.66/24".parse().ok();
            h.dns = "192.168.200.250".parse().ok();
        }
        HostState::apply_to_device_interfaces(d);
    }
    let reg_wifi = execute_pc_command(&mut w_topo, &mut engine, laptop, "ipconfig /registerdns");
    assert!(
        reg_wifi.contains("Registered Laptop-WiFi"),
        "wifi registerdns: {reg_wifi}"
    );
}

// =========================================================================
// P1 #9: browser_fetch URL parsing (scheme case, https:443, IPv6, query, bad port)
// =========================================================================

#[test]
fn test_p1_9_browser_fetch_url_edge_cases() {
    let mut topo = Topology::starter_pc_services_lab();
    let mut engine = SimEngine::new();
    let ws1 = topo
        .devices
        .values()
        .find(|d| d.name == "Workstation-1")
        .unwrap()
        .id;
    let srv = topo
        .devices
        .values()
        .find(|d| d.name == "Lab-Server")
        .unwrap()
        .id;

    // Uppercase scheme + query string + fragment must return 200 (not 404)
    match browser_fetch(
        &mut topo,
        &mut engine,
        ws1,
        "HTTP://www.lab.local/index.html?v=1#top",
    ) {
        BrowserFetchResult::WebPage { status_code, .. } => assert_eq!(status_code, 200),
        other => panic!("Expected 200 WebPage, got {other:?}"),
    }

    // IPv6 bracketed literal + query string
    match browser_fetch(
        &mut topo,
        &mut engine,
        ws1,
        "http://[2001:db8:2::100]/index.html?x=1",
    ) {
        BrowserFetchResult::WebPage {
            server_name,
            status_code,
            ..
        } => {
            assert_eq!(server_name, "Lab-Server");
            assert_eq!(status_code, 200);
        }
        other => panic!("Expected IPv6 WebPage, got {other:?}"),
    }

    // Invalid ports must return Error instead of silently defaulting to 80
    assert!(matches!(
        browser_fetch(&mut topo, &mut engine, ws1, "http://10.10.2.100:abc"),
        BrowserFetchResult::Error(msg) if msg.contains("Invalid port")
    ));
    assert!(matches!(
        browser_fetch(&mut topo, &mut engine, ws1, "http://10.10.2.100:0"),
        BrowserFetchResult::Error(msg) if msg.contains("Invalid port")
    ));
    assert!(matches!(
        browser_fetch(&mut topo, &mut engine, ws1, "http://[2001:db8:2::100]:bad"),
        BrowserFetchResult::Error(msg) if msg.contains("Invalid port")
    ));

    // HTTPS defaults to port 443: deny local_port 443 on Lab-Server -> https blocked, http still allowed
    if let Some(h) = topo.devices.get_mut(&srv).and_then(|d| d.host.as_mut()) {
        h.ipv4_firewall_enabled = true;
        h.ipv4_firewall_rules.push(FirewallRule {
            id: 1,
            action: FirewallAction::Deny,
            proto: FirewallProto::Tcp,
            remote_ip: "any".into(),
            wildcard: String::new(),
            remote_port: None,
            local_port: Some(443),
            enabled: true,
        });
    }
    assert!(matches!(
        browser_fetch(&mut topo, &mut engine, ws1, "HTTPS://www.lab.local"),
        BrowserFetchResult::Error(_)
    ));
    assert!(matches!(
        browser_fetch(&mut topo, &mut engine, ws1, "HTTP://www.lab.local"),
        BrowserFetchResult::WebPage { status_code: 200, .. }
    ));
}

// =========================================================================
// P1 #10: Host firewall invalid wildcard non-match & ::/0 normalization
// =========================================================================

#[test]
fn test_p1_10_host_firewall_wildcard_and_ipv6_zero_prefix() {
    let invalid_wild_rule = vec![FirewallRule {
        id: 1,
        action: FirewallAction::Deny,
        proto: FirewallProto::Any,
        remote_ip: "10.0.0.1".into(),
        wildcard: "not-a-wildcard".into(),
        remote_port: None,
        local_port: None,
        enabled: true,
    }];
    assert_eq!(
        evaluate_ipv4_firewall(
            &invalid_wild_rule,
            Ipv4Addr::new(10, 0, 0, 1),
            FirewallProto::Icmp,
            None,
            None,
        ),
        None,
        "invalid wildcard must NOT match exact IP"
    );

    let zero_empty_wild = vec![FirewallRule {
        id: 2,
        action: FirewallAction::Deny,
        proto: FirewallProto::Any,
        remote_ip: "0.0.0.0".into(),
        wildcard: String::new(),
        remote_port: None,
        local_port: None,
        enabled: true,
    }];
    assert_eq!(
        evaluate_ipv4_firewall(
            &zero_empty_wild,
            Ipv4Addr::new(192, 0, 2, 5),
            FirewallProto::Tcp,
            None,
            Some(80),
        ),
        Some((2, FirewallAction::Deny))
    );

    // IPv6 ::/0 variants (0::/0, whitespace around '/', full form)
    for variant in ["0::/0", ":: / 0", "0:0:0:0:0:0:0:0/0"] {
        let rules = vec![FirewallRule {
            id: 3,
            action: FirewallAction::Deny,
            proto: FirewallProto::Icmp,
            remote_ip: variant.into(),
            wildcard: String::new(),
            remote_port: None,
            local_port: None,
            enabled: true,
        }];
        assert_eq!(
            evaluate_ipv6_firewall(
                &rules,
                "2001:db8::42".parse().unwrap(),
                FirewallProto::Icmp,
                None,
                None,
            ),
            Some((3, FirewallAction::Deny)),
            "variant {variant} should match any IPv6"
        );
    }

    // IPv6 invalid wildcard must not match
    let bad_v6_wild = vec![FirewallRule {
        id: 4,
        action: FirewallAction::Deny,
        proto: FirewallProto::Icmp,
        remote_ip: "2001:db8::1".into(),
        wildcard: "bogus".into(),
        remote_port: None,
        local_port: None,
        enabled: true,
    }];
    assert_eq!(
        evaluate_ipv6_firewall(
            &bad_v6_wild,
            "2001:db8::1".parse().unwrap(),
            FirewallProto::Icmp,
            None,
            None,
        ),
        None
    );
}

// =========================================================================
// P1 #11: Email case-insensitive mailbox, non-empty recipient, server domain
// =========================================================================

#[test]
fn test_p1_11_email_validation_case_insensitive_and_domain_fallback() {
    let mut topo = Topology::starter_pc_services_lab();
    let mut engine = SimEngine::new();
    let ws1 = topo
        .devices
        .values()
        .find(|d| d.name == "Workstation-1")
        .unwrap()
        .id;
    let srv = topo
        .devices
        .values()
        .find(|d| d.name == "Lab-Server")
        .unwrap()
        .id;

    // Empty / invalid recipient rejected
    assert!(send_email(&mut topo, &mut engine, ws1, "", "s", "b").is_err());
    assert!(send_email(&mut topo, &mut engine, ws1, "   ", "s", "b").is_err());
    assert!(send_email(&mut topo, &mut engine, ws1, "notanemail", "s", "b").is_err());
    assert!(send_email(&mut topo, &mut engine, ws1, "@lab.local", "s", "b").is_err());

    // Custom server mail_domain fallback when sender email_address is empty
    topo.devices
        .get_mut(&srv)
        .unwrap()
        .host
        .as_mut()
        .unwrap()
        .services
        .mail_domain = "corp.example".into();
    if let Some(h) = topo.devices.get_mut(&ws1).and_then(|d| d.host.as_mut()) {
        h.email_config.email_address.clear();
        h.email_config.username = "alice".into();
    }

    // Case-insensitive delivery: send to "Alice@CORP.EXAMPLE" -> received by username "alice"
    send_email(
        &mut topo,
        &mut engine,
        ws1,
        "Alice@CORP.EXAMPLE",
        "Case Test",
        "Hello",
    )
    .unwrap();
    let sent_from = topo.devices[&ws1].host.as_ref().unwrap().sent[0].from.clone();
    assert_eq!(sent_from, "alice@corp.example");

    let count = receive_emails(&mut topo, &mut engine, ws1).unwrap();
    assert_eq!(count, 1);

    // receive_emails fails if both email_address and username are empty
    if let Some(h) = topo.devices.get_mut(&ws1).and_then(|d| d.host.as_mut()) {
        h.email_config.email_address.clear();
        h.email_config.username.clear();
    }
    assert!(receive_emails(&mut topo, &mut engine, ws1).is_err());
}

// =========================================================================
// P1 #12: TFTP/FTP local-file check before probe & target host validation
// =========================================================================

#[test]
fn test_p1_12_tftp_ftp_local_check_before_probe_and_validation() {
    let mut topo = Topology::starter_pc_services_lab();
    let mut engine = SimEngine::new();
    let ws1 = topo
        .devices
        .values()
        .find(|d| d.name == "Workstation-1")
        .unwrap()
        .id;

    // Missing local file on PUT must fail BEFORE sending any network frames
    let trace_before = engine.trace_log.len();
    let res = transfer_file(
        &mut topo,
        &mut engine,
        ws1,
        "10.10.2.100",
        ServiceProto::Tftp,
        true,
        "does-not-exist.txt",
    );
    assert!(res.is_err());
    assert_eq!(
        engine.trace_log.len(),
        trace_before,
        "must not emit network frames for nonexistent local file on PUT"
    );

    // Empty host / filename rejected
    assert!(transfer_file(&mut topo, &mut engine, ws1, "", ServiceProto::Tftp, false, "a.txt").is_err());
    assert!(transfer_file(&mut topo, &mut engine, ws1, "10.10.2.100", ServiceProto::Tftp, false, "   ").is_err());
    assert!(list_remote_files(&mut topo, &mut engine, ws1, " ").is_err());
}

// =========================================================================
// P1 #13: route add host-bit masking + dedup + route delete mask & not-found
// =========================================================================

#[test]
fn test_p1_13_route_masking_dedup_and_delete_feedback() {
    let mut topo = Topology::starter_pc_services_lab();
    let mut engine = SimEngine::new();
    let ws1 = topo
        .devices
        .values()
        .find(|d| d.name == "Workstation-1")
        .unwrap()
        .id;

    // Host bits in destination are masked to network address
    let add1 = execute_pc_command(
        &mut topo,
        &mut engine,
        ws1,
        "route add 172.16.1.5 mask 255.255.0.0 10.10.1.1",
    );
    assert_eq!(add1, " OK!");
    assert_eq!(
        topo.devices[&ws1].host.as_ref().unwrap().host_routes[0].dest,
        Ipv4Cidr::new(Ipv4Addr::new(172, 16, 0, 0), 16).unwrap()
    );

    // Adding the same prefix again deduplicates instead of creating a duplicate
    execute_pc_command(
        &mut topo,
        &mut engine,
        ws1,
        "route add 172.16.99.9 mask 255.255.0.0 10.10.1.1 metric 5",
    );
    assert_eq!(topo.devices[&ws1].host.as_ref().unwrap().host_routes.len(), 1);
    assert_eq!(topo.devices[&ws1].host.as_ref().unwrap().host_routes[0].metric, 5);

    // Add two overlapping prefixes with same network IP but different masks
    execute_pc_command(
        &mut topo,
        &mut engine,
        ws1,
        "route add 10.0.0.0 mask 255.0.0.0 10.10.1.1",
    );
    execute_pc_command(
        &mut topo,
        &mut engine,
        ws1,
        "route add 10.0.0.0 mask 255.255.0.0 10.10.1.1",
    );
    // Delete only /16 via optional mask
    let del16 = execute_pc_command(
        &mut topo,
        &mut engine,
        ws1,
        "route delete 10.0.0.0 mask 255.255.0.0",
    );
    assert_eq!(del16, " OK!");
    let routes = &topo.devices[&ws1].host.as_ref().unwrap().host_routes;
    assert!(routes.iter().any(|r| r.dest.prefix_len == 8));
    assert!(!routes.iter().any(|r| r.dest.prefix_len == 16 && r.dest.addr == Ipv4Addr::new(10, 0, 0, 0)));

    // Deleting the masked route by its displayed network address works
    let del_masked = execute_pc_command(&mut topo, &mut engine, ws1, "route delete 172.16.0.0");
    assert_eq!(del_masked, " OK!");

    // Deleting a non-existent route reports not-found (not " OK!")
    let missing = execute_pc_command(&mut topo, &mut engine, ws1, "route delete 192.0.2.0");
    assert!(missing.contains("not found"), "missing: {missing}");
}

// =========================================================================
// P1 #14: ssh user@host / -p / -l validation & telnet invalid port
// =========================================================================

#[test]
fn test_p1_14_ssh_and_telnet_argument_parsing() {
    let mut topo = Topology::starter_pc_services_lab();
    let mut engine = SimEngine::new();
    let ws1 = topo
        .devices
        .values()
        .find(|d| d.name == "Workstation-1")
        .unwrap()
        .id;

    // ssh user@host sets username and connects
    let res = execute_pc_command_full(&mut topo, &mut engine, ws1, "ssh admin@10.10.1.1");
    let session = res.remote_session.expect("expected SSH remote session");
    assert_eq!(session.username, "admin");

    // ssh -p 2222 targets port 2222 (closed on R1 -> reports port 2222)
    let p2222 = execute_pc_command_full(&mut topo, &mut engine, ws1, "ssh -p 2222 10.10.1.1");
    assert!(p2222.remote_session.is_none());
    assert!(p2222.output.contains("port 2222"), "out: {}", p2222.output);

    // ssh invalid options / missing args
    assert!(execute_pc_command(&mut topo, &mut engine, ws1, "ssh -l").contains("requires a username"));
    assert!(execute_pc_command(&mut topo, &mut engine, ws1, "ssh -p bad 10.10.1.1").contains("invalid port"));
    assert!(execute_pc_command(&mut topo, &mut engine, ws1, "ssh -z 10.10.1.1").contains("unknown option"));

    // telnet invalid port must fail instead of falling back to port 23
    let tel_bad = execute_pc_command_full(&mut topo, &mut engine, ws1, "telnet 10.10.1.1 notaport");
    assert!(tel_bad.remote_session.is_none());
    assert!(tel_bad.output.contains("invalid port"), "out: {}", tel_bad.output);
    let tel_zero = execute_pc_command_full(&mut topo, &mut engine, ws1, "telnet 10.10.1.1 0");
    assert!(tel_zero.remote_session.is_none());
    assert!(tel_zero.output.contains("invalid port"), "out: {}", tel_zero.output);
}

// =========================================================================
// P1 #15: ipv6config /setip invalid gateway & /renew preserving mode
// =========================================================================

#[test]
fn test_p1_15_ipv6config_invalid_gateway_and_renew_mode_preservation() {
    let mut topo = Topology::starter_pc_services_lab();
    let mut engine = SimEngine::new();
    let ws1 = topo
        .devices
        .values()
        .find(|d| d.name == "Workstation-1")
        .unwrap()
        .id;

    // Invalid gateway argument returns error and preserves old config
    let err = execute_pc_command(
        &mut topo,
        &mut engine,
        ws1,
        "ipv6config /setip 2001:db8:1::99/64 2001:db8::zzz",
    );
    assert!(err.contains("Invalid IPv6 gateway"), "err: {err}");
    assert_eq!(
        topo.devices[&ws1].host.as_ref().unwrap().eth0_ipv6,
        "2001:db8:1::10/64".parse().ok()
    );

    // When configured as Dhcpv6, /renew keeps Dhcpv6 mode even when RA succeeds
    topo.devices.get_mut(&ws1).unwrap().host.as_mut().unwrap().ipv6_mode = Ipv6ConfigMode::Dhcpv6;
    let renew_dhcpv6 = execute_pc_command(&mut topo, &mut engine, ws1, "ipv6config /renew");
    assert!(renew_dhcpv6.contains("2001:db8:1:"), "renew_dhcpv6: {renew_dhcpv6}");
    assert_eq!(
        topo.devices[&ws1].host.as_ref().unwrap().ipv6_mode,
        Ipv6ConfigMode::Dhcpv6
    );

    // When RS/RA fails (no IPv6 router on segment), /renew restores previous Static / Dhcpv6 mode
    let mut iso_topo = Topology::new();
    let sw = iso_topo.add_device(DeviceKind::L2Switch, [0.0, 0.0]);
    let pc = iso_topo.add_device(DeviceKind::Pc, [100.0, 0.0]);
    iso_topo.connect(pc, "eth0", sw, "ge-0/0/0").unwrap();
    iso_topo.devices.get_mut(&pc).unwrap().host.as_mut().unwrap().ipv6_mode =
        Ipv6ConfigMode::Static;
    let renew_fail = execute_pc_command(&mut iso_topo, &mut engine, pc, "ipv6config /renew");
    assert!(renew_fail.contains("failed"), "renew_fail: {renew_fail}");
    assert_eq!(
        iso_topo.devices[&pc].host.as_ref().unwrap().ipv6_mode,
        Ipv6ConfigMode::Static
    );

    iso_topo.devices.get_mut(&pc).unwrap().host.as_mut().unwrap().ipv6_mode =
        Ipv6ConfigMode::Dhcpv6;
    let renew_fail_d6 = execute_pc_command(&mut iso_topo, &mut engine, pc, "ipv6config /renew");
    assert!(renew_fail_d6.contains("failed"), "renew_fail_d6: {renew_fail_d6}");
    assert_eq!(
        iso_topo.devices[&pc].host.as_ref().unwrap().ipv6_mode,
        Ipv6ConfigMode::Dhcpv6
    );
}

// =========================================================================
// P1 #16: snmp_mib_query .0 scalars, dynamic_routes, community validation
// =========================================================================

#[test]
fn test_p1_16_snmp_scalars_dynamic_routes_and_community_validation() {
    let mut topo = Topology::starter_pc_services_lab();
    let mut engine = SimEngine::new();
    let ws1 = topo
        .devices
        .values()
        .find(|d| d.name == "Workstation-1")
        .unwrap()
        .id;
    let r1 = topo
        .devices
        .values()
        .find(|d| d.name == "R1")
        .unwrap()
        .id;

    // Scalar .0 OIDs match sysDescr and sysName directly (not fallback!)
    let name0 = snmp_mib_query(&mut topo, &mut engine, ws1, "10.10.1.1", "public", ".1.3.6.1.2.1.1.5.0")
        .unwrap();
    assert_eq!(name0[0].1, "R1");
    let descr0 = snmp_mib_query(&mut topo, &mut engine, ws1, "10.10.1.1", "public", ".1.3.6.1.2.1.1.1.0")
        .unwrap();
    assert!(descr0[0].1.contains("LiteJunosLab"), "descr0: {:?}", descr0);

    // Default "public" works when no explicit SNMP communities are configured, while wrong community fails
    assert!(snmp_mib_query(&mut topo, &mut engine, ws1, "10.10.1.1", "wrong", "sysName").is_err());

    // ipRouteTable includes dynamic_routes (e.g. OSPF)
    topo.devices.get_mut(&r1).unwrap().dynamic_routes.push(DynamicRoute {
        protocol: RoutingProtocol::Ospf,
        prefix: "192.168.99.0/24".parse().unwrap(),
        next_hop_ip: Ipv4Addr::new(10, 10, 2, 254),
        egress_if: "ge-0/0/1".into(),
        preference: 10,
        metric: 2,
        vrf: None,
        mpls_push_labels: Vec::new(),
        as_path: Vec::new(),
        local_pref: 100,
        med: 0,
        ecmp_next_hops: Vec::new(),
    });
    let routes = snmp_mib_query(&mut topo, &mut engine, ws1, "10.10.1.1", "public", ".1.3.6.1.2.1.4.21")
        .unwrap();
    assert!(
        routes.iter().any(|(_, v)| v.contains("192.168.99.0/24") && v.contains("Ospf")),
        "expected OSPF dynamic route in ipRouteTable: {routes:?}"
    );

    // Explicit Junos SNMP community restricts access to configured community
    let mut sess = CliSession::default();
    for cmd in [
        "configure",
        "set snmp community secret123 authorization read-only",
        "commit",
    ] {
        execute_cli_line(&mut topo, &mut engine, r1, &mut sess, cmd);
    }
    assert!(snmp_mib_query(&mut topo, &mut engine, ws1, "10.10.1.1", "public", "sysName").is_err());
    let ok = snmp_mib_query(&mut topo, &mut engine, ws1, "10.10.1.1", "secret123", "sysName.0").unwrap();
    assert_eq!(ok[0].1, "R1");
}

// =========================================================================
// P2 #17, #18, #19, #21: ipconfig /all, stale gw, netstat, wlan0 link-local
// =========================================================================

#[test]
fn test_p2_17_18_19_21_ipconfig_netstat_and_wlan0_link_local() {
    let mut topo = Topology::starter_pc_services_lab();
    let mut engine = SimEngine::new();
    let ws1 = topo
        .devices
        .values()
        .find(|d| d.name == "Workstation-1")
        .unwrap()
        .id;

    // P2 #17: ipconfig /all displays ipv6_dns, hides DNS/gw on disconnected wlan0,
    // and keeps per-interface gateway/DNS scoped when dual-homed
    if let Some(h) = topo.devices.get_mut(&ws1).and_then(|d| d.host.as_mut()) {
        h.ipv6_dns = "2001:db8:2::100".parse().ok();
    }
    let all = execute_pc_command(&mut topo, &mut engine, ws1, "ipconfig /all");
    assert!(all.contains("2001:db8:2::100"), "ipv6_dns missing: {all}");
    let wlan_section = all
        .split("Wireless LAN adapter wlan0:")
        .nth(1)
        .expect("wlan0 section");
    assert!(
        !wlan_section.contains("DNS Servers"),
        "disconnected wlan0 must not print DNS Servers: {wlan_section}"
    );
    assert!(
        !wlan_section.contains("Default Gateway"),
        "disconnected wlan0 must not print Default Gateway: {wlan_section}"
    );

    // Dual-homed: wlan0 also up on a different subnet -> eth0's gateway must NOT appear under wlan0
    if let Some(d) = topo.devices.get_mut(&ws1) {
        if let Some(h) = &mut d.host {
            h.wlan_connected_ap = Some(ws1);
            h.wlan_ip = "192.168.200.50/24".parse().ok();
        }
        HostState::apply_to_device_interfaces(d);
    }
    let dual_all = execute_pc_command(&mut topo, &mut engine, ws1, "ipconfig /all");
    let dual_eth = dual_all
        .split("Wireless LAN adapter wlan0:")
        .next()
        .expect("eth0 section");
    let dual_wlan = dual_all
        .split("Wireless LAN adapter wlan0:")
        .nth(1)
        .expect("wlan0 section");
    assert!(dual_eth.contains("10.10.1.1"), "eth0 should show gw: {dual_eth}");
    assert!(
        !dual_wlan.contains("10.10.1.1"),
        "wlan0 on 192.168.200.0/24 must not show eth0 gw 10.10.1.1: {dual_wlan}"
    );
    if let Some(d) = topo.devices.get_mut(&ws1) {
        if let Some(h) = &mut d.host {
            h.wlan_connected_ap = None;
            h.wlan_ip = None;
        }
        HostState::apply_to_device_interfaces(d);
    }

    // P2 #18: Extra trailing arguments rejected; /setip without gw clears stale cross-subnet gw
    assert!(execute_pc_command(&mut topo, &mut engine, ws1, "ipconfig /all extra")
        .contains("unrecognized"));
    execute_pc_command(&mut topo, &mut engine, ws1, "ipconfig /setip 10.20.30.40/24");
    assert!(
        topo.devices[&ws1].host.as_ref().unwrap().gateway.is_none(),
        "stale gateway 10.10.1.1 should be cleared on cross-subnet /setip"
    );

    // P2 #19: netstat combined flags, invalid flags, and UDP :161
    let ns_an = execute_pc_command(&mut topo, &mut engine, ws1, "netstat -an");
    assert!(ns_an.contains(":161"), "expected UDP 161 in netstat: {ns_an}");
    let ns_bad = execute_pc_command(&mut topo, &mut engine, ws1, "netstat -invalid");
    assert!(ns_bad.contains("Invalid netstat option"), "ns_bad: {ns_bad}");

    // P2 #21: wlan0 link-local IPv6 parity when ipv6_mode != Static, and no synthetic LL when empty
    let mut pc_topo = Topology::new();
    let pc = pc_topo.add_device(DeviceKind::Pc, [0.0, 0.0]);
    if let Some(d) = pc_topo.devices.get_mut(&pc) {
        if let Some(h) = &mut d.host {
            h.ipv6_mode = Ipv6ConfigMode::Static;
            h.eth0_ipv6 = None;
            h.wlan_ipv6 = None;
        }
        HostState::apply_to_device_interfaces(d);
    }
    let v6_empty = execute_pc_command(&mut pc_topo, &mut engine, pc, "ipv6config");
    assert!(
        !v6_empty.contains("fe80::"),
        "ipv6config must not fabricate synthetic link-local when iface.ipv6 is empty: {v6_empty}"
    );
    if let Some(d) = pc_topo.devices.get_mut(&pc) {
        if let Some(h) = &mut d.host {
            h.ipv6_mode = Ipv6ConfigMode::AutoSlaac;
        }
        HostState::apply_to_device_interfaces(d);
    }
    assert!(pc_topo.devices[&pc].interfaces["eth0"]
        .ipv6
        .iter()
        .any(|c| c.addr.is_unicast_link_local()));
    assert!(pc_topo.devices[&pc].interfaces["wlan0"]
        .ipv6
        .iter()
        .any(|c| c.addr.is_unicast_link_local()));
}
