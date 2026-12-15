use junos_core::{
    browser_fetch, execute_pc_command, execute_pc_command_full, list_remote_files,
    load_from_string, receive_emails, save_to_string, send_email, snmp_mib_query, transfer_file,
    BrowserFetchResult, DeviceKind, FirewallAction, FirewallProto, FirewallRule, HostState,
    Ipv4ConfigMode, ServiceProto, SimEngine, Topology,
};

#[test]
fn test_pc_ipconfig_all_flags_and_real_dhcp_dora() {
    let mut topo = Topology::new();
    let sw = topo.add_device(DeviceKind::L2Switch, [0.0, 0.0]);
    let srv = topo.add_device(DeviceKind::Pc, [100.0, 0.0]);
    let cli = topo.add_device(DeviceKind::Pc, [200.0, 0.0]);

    topo.connect(srv, "eth0", sw, "ge-0/0/0").unwrap();
    topo.connect(cli, "eth0", sw, "ge-0/0/1").unwrap();

    if let Some(d) = topo.devices.get_mut(&srv) {
        d.name = "DHCP-SRV".into();
        if let Some(h) = &mut d.host {
            h.eth0_ip = "192.168.50.1/24".parse().ok();
            h.services.dhcp.enabled = true;
            h.services.dhcp.start_ip = "192.168.50.100".parse().unwrap();
            h.services.dhcp.prefix_len = 24;
            h.services.dhcp.gateway = "192.168.50.1".parse().ok();
            h.services.dhcp.dns = "192.168.50.1".parse().ok();
        }
        HostState::apply_to_device_interfaces(d);
    }

    let mut engine = SimEngine::new();

    // Test /?
    let help = execute_pc_command(&mut topo, &mut engine, cli, "ipconfig /?");
    assert!(help.contains("/flushdns"));
    assert!(help.contains("/renew"));

    // Test invalid flag
    let bad = execute_pc_command(&mut topo, &mut engine, cli, "ipconfig /bogus");
    assert!(bad.contains("unrecognized"));

    // Switch client to DHCP and run ipconfig /renew (real Discover -> Offer -> Request -> Ack)
    topo.devices
        .get_mut(&cli)
        .unwrap()
        .host
        .as_mut()
        .unwrap()
        .ipv4_mode = Ipv4ConfigMode::Dhcp;
    let renew = execute_pc_command(&mut topo, &mut engine, cli, "ipconfig /renew");
    assert!(renew.contains("192.168.50.100"), "renew out: {renew}");

    // Test /all
    let all = execute_pc_command(&mut topo, &mut engine, cli, "ipconfig /all");
    assert!(all.contains("DHCP Enabled. . . . . . . . . . . : Yes"));
    assert!(all.contains("255.255.255.0"));
    assert!(all.contains("Physical Address"));
    assert!(all.contains("192.168.50.1"));

    // Test /release
    let rel = execute_pc_command(&mut topo, &mut engine, cli, "ipconfig /release");
    assert!(rel.contains("released"));
    assert!(topo.devices[&cli].host.as_ref().unwrap().eth0_ip.is_none());

    // Test /setip and /dns
    let setip = execute_pc_command(
        &mut topo,
        &mut engine,
        cli,
        "ipconfig /setip 192.168.50.77/24 192.168.50.1",
    );
    assert!(setip.contains("192.168.50.77"));
    let ping = execute_pc_command(&mut topo, &mut engine, cli, "ping -n 2 192.168.50.1");
    assert!(ping.contains("2 packets received"), "ping out: {ping}");
}

#[test]
fn test_pc_dns_nslookup_flushdns_displaydns_and_web_browser() {
    let mut topo = Topology::starter_pc_services_lab();
    let mut engine = SimEngine::new();
    let ws1 = topo
        .devices
        .values()
        .find(|d| d.name == "Workstation-1")
        .unwrap()
        .id;

    let ns = execute_pc_command(&mut topo, &mut engine, ws1, "nslookup www.lab.local");
    assert!(ns.contains("10.10.2.100"), "nslookup: {ns}");

    let disp = execute_pc_command(&mut topo, &mut engine, ws1, "ipconfig /displaydns");
    assert!(disp.contains("www.lab.local"));
    assert!(disp.contains("10.10.2.100"));

    // Ping by hostname using DNS resolution
    let ping_host = execute_pc_command(&mut topo, &mut engine, ws1, "ping -n 2 www.lab.local");
    assert!(ping_host.contains("2 packets received"));

    // Browser fetches PC HTTP Server via hostname
    match browser_fetch(&mut topo, &mut engine, ws1, "http://www.lab.local") {
        BrowserFetchResult::WebPage {
            server_name,
            title,
            body,
            status_code,
        } => {
            assert_eq!(server_name, "Lab-Server");
            assert_eq!(status_code, 200);
            assert!(title.contains("Enterprise Portal"));
            assert!(body.contains("Welcome"));
        }
        other => panic!("Expected WebPage, got {other:?}"),
    }

    // Flush DNS
    let flush = execute_pc_command(&mut topo, &mut engine, ws1, "ipconfig /flushdns");
    assert!(flush.contains("Successfully flushed the DNS Resolver Cache"));
    let disp_after = execute_pc_command(&mut topo, &mut engine, ws1, "ipconfig /displaydns");
    assert!(disp_after.contains("empty"));
}

#[test]
fn test_pc_ipv6_ping_and_tracert() {
    let mut topo = Topology::starter_pc_services_lab();
    let mut engine = SimEngine::new();
    let ws1 = topo
        .devices
        .values()
        .find(|d| d.name == "Workstation-1")
        .unwrap()
        .id;

    let v6cfg = execute_pc_command(&mut topo, &mut engine, ws1, "ipv6config");
    assert!(v6cfg.contains("2001:db8:1::10/64"));
    assert!(v6cfg.contains("fe80::"));

    let ping6 = execute_pc_command(&mut topo, &mut engine, ws1, "ping -n 2 2001:db8:2::100");
    assert!(ping6.contains("Received = 2"), "ping6: {ping6}");

    let tr6 = execute_pc_command(&mut topo, &mut engine, ws1, "tracert 2001:db8:2::100");
    assert!(tr6.contains("2001:db8:1::1"));
    assert!(tr6.contains("2001:db8:2::100"));
}

#[test]
fn test_pc_ipv4_and_ipv6_firewall_enforcement() {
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

    // Enable IPv4 & IPv6 Deny ICMP on Lab-Server
    if let Some(h) = topo.devices.get_mut(&srv).and_then(|d| d.host.as_mut()) {
        h.ipv4_firewall_enabled = true;
        h.ipv4_firewall_rules.push(FirewallRule {
            id: 1,
            action: FirewallAction::Deny,
            proto: FirewallProto::Icmp,
            remote_ip: "any".into(),
            wildcard: "0.0.0.0".into(),
            remote_port: None,
            local_port: None,
            enabled: true,
        });
        h.ipv6_firewall_enabled = true;
        h.ipv6_firewall_rules.push(FirewallRule {
            id: 1,
            action: FirewallAction::Deny,
            proto: FirewallProto::Icmp,
            remote_ip: "any".into(),
            wildcard: String::new(),
            remote_port: None,
            local_port: None,
            enabled: true,
        });
    }

    let ping4 = execute_pc_command(&mut topo, &mut engine, ws1, "ping -n 2 10.10.2.100");
    assert!(ping4.contains("0 packets received"), "ping4 should fail: {ping4}");
    assert!(engine
        .trace_log
        .iter()
        .any(|r| r.dropped_reason.as_deref().is_some_and(|s| s.contains("Firewall"))));

    let ping6 = execute_pc_command(&mut topo, &mut engine, ws1, "ping -n 2 2001:db8:2::100");
    assert!(ping6.contains("Received = 0"), "ping6 should fail: {ping6}");
}

#[test]
fn test_pc_email_tftp_ftp_fs_ssh_snmp_route_arp_and_traffic_gen() {
    let mut topo = Topology::starter_pc_services_lab();
    let mut engine = SimEngine::new();
    let ws1 = topo
        .devices
        .values()
        .find(|d| d.name == "Workstation-1")
        .unwrap()
        .id;

    // Email Send (SMTP) & Receive (POP3)
    let sent_res = send_email(
        &mut topo,
        &mut engine,
        ws1,
        "alice@lab.local",
        "JNCIA Practice",
        "Testing SMTP + POP3",
    )
    .unwrap();
    assert!(sent_res.contains("delivered"));
    let recv_cnt = receive_emails(&mut topo, &mut engine, ws1).unwrap();
    assert_eq!(recv_cnt, 1);
    assert_eq!(topo.devices[&ws1].host.as_ref().unwrap().inbox[0].subject, "JNCIA Practice");

    // FTP ls + TFTP get + Virtual FS commands
    let remote_files = list_remote_files(&mut topo, &mut engine, ws1, "10.10.2.100").unwrap();
    assert!(remote_files.contains(&"junos-baseline.cfg".to_string()));
    let dl = transfer_file(
        &mut topo,
        &mut engine,
        ws1,
        "10.10.2.100",
        ServiceProto::Tftp,
        false,
        "junos-baseline.cfg",
    )
    .unwrap();
    assert!(dl.contains("downloaded"));

    execute_pc_command(&mut topo, &mut engine, ws1, "echo \"hello\" > note.txt");
    let cat = execute_pc_command(&mut topo, &mut engine, ws1, "type note.txt");
    assert!(cat.contains("hello"));
    let dir = execute_pc_command(&mut topo, &mut engine, ws1, "dir");
    assert!(dir.contains("junos-baseline.cfg"));
    execute_pc_command(&mut topo, &mut engine, ws1, "del note.txt");

    // SSH & Telnet reachability to R1 -> returns remote_session
    let ssh_out = execute_pc_command_full(&mut topo, &mut engine, ws1, "ssh -l lab r1.lab.local");
    assert!(ssh_out.remote_session.is_some());
    let tel_out = execute_pc_command_full(&mut topo, &mut engine, ws1, "telnet 10.10.1.1");
    assert!(tel_out.remote_session.is_some());

    // SNMP MIB Browser on R1
    let mib = snmp_mib_query(&mut topo, &mut engine, ws1, "10.10.1.1", "public", ".1.3.6.1.2.1.1.5")
        .unwrap();
    assert_eq!(mib[0].1, "R1");

    // Route & ARP & Netstat & Traffic Generator
    execute_pc_command(
        &mut topo,
        &mut engine,
        ws1,
        "route add 172.16.0.0 mask 255.255.0.0 10.10.1.1",
    );
    let rprint = execute_pc_command(&mut topo, &mut engine, ws1, "route print");
    assert!(rprint.contains("172.16.0.0"));
    execute_pc_command(&mut topo, &mut engine, ws1, "route delete 172.16.0.0");

    execute_pc_command(&mut topo, &mut engine, ws1, "arp -s 10.10.1.99 02:00:00:00:00:99");
    let arp_a = execute_pc_command(&mut topo, &mut engine, ws1, "arp -a");
    assert!(arp_a.contains("10.10.1.99"));
    execute_pc_command(&mut topo, &mut engine, ws1, "arp -d 10.10.1.99");

    let tg = engine
        .send_custom_pdu(
            &mut topo,
            ws1,
            "UDP",
            "10.10.2.100".parse().unwrap(),
            40000,
            5000,
            64,
            1,
        )
        .unwrap();
    assert!(tg.contains("Dispatched 1 UDP"));

    // Save/load roundtrip preserves all new PC state
    let json = save_to_string("PC Services", &topo).unwrap();
    let loaded = load_from_string(&json).unwrap();
    let loaded_ws1 = loaded
        .topology
        .devices
        .values()
        .find(|d| d.name == "Workstation-1")
        .unwrap();
    assert_eq!(loaded_ws1.host.as_ref().unwrap().inbox.len(), 1);
    assert!(loaded_ws1
        .host
        .as_ref()
        .unwrap()
        .files
        .contains_key("junos-baseline.cfg"));
}
