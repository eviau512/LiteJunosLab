use junos_core::{
    browser_fetch, execute_cli_line, execute_pc_command, load_from_string, scan_visible_ssids,
    sync_ap_adoptions, BrowserFetchResult, CliSession, DeviceId, DeviceKind, FirewallAction,
    FirewallProto, FirewallRule, HostState, Ipv4ConfigMode, ServiceProto, SimEngine, SimMode,
    SwitchOsMode, SwitchPortMode, Topology, WirelessSecurity,
};

fn find_id(topo: &Topology, name: &str) -> DeviceId {
    topo.devices
        .values()
        .find(|d| d.name == name)
        .unwrap_or_else(|| panic!("Device '{name}' not found in topology"))
        .id
}

fn configure_pc_v4(topo: &mut Topology, id: DeviceId, name: &str, cidr: &str, gw: Option<&str>) {
    let dev = topo.devices.get_mut(&id).expect("PC missing");
    dev.name = name.to_string();
    if let Some(h) = &mut dev.host {
        h.ipv4_mode = Ipv4ConfigMode::Static;
        h.eth0_ip = Some(cidr.parse().expect("valid IPv4 CIDR"));
        h.gateway = gw.map(|g| g.parse().expect("valid gateway IP"));
    }
    HostState::apply_to_device_interfaces(dev);
}

fn run_junos_cmds(topo: &mut Topology, engine: &mut SimEngine, id: DeviceId, cmds: &[&str]) {
    let mut sess = CliSession::default();
    let out = execute_cli_line(topo, engine, id, &mut sess, "configure");
    assert!(!out.is_error, "configure failed: {}", out.text);
    for cmd in cmds {
        let res = execute_cli_line(topo, engine, id, &mut sess, cmd);
        assert!(!res.is_error, "CLI command '{cmd}' failed: {}", res.text);
    }
}

#[test]
fn test_junos_bracket_vlan_members_and_wireless_end_to_end() {
    let mut topo = Topology::starter_wireless_ac_lab();
    let mut engine = SimEngine::new();

    let l3sw = find_id(&topo, "Core-L3SW");
    let admin_pc = find_id(&topo, "Admin-PC");
    let laptop = find_id(&topo, "Laptop-WiFi");

    // Verify bracket list `[ MGMT CORP_WIFI ]` parsed BOTH VLANs cleanly
    match &topo.devices[&l3sw].interfaces["ge-0/0/3"].port_mode {
        SwitchPortMode::Trunk {
            allowed_vlans,
            native_vlan,
        } => {
            assert!(
                allowed_vlans.contains(&100) && allowed_vlans.contains(&200),
                "expected VLAN 100 and 200 in allowed_vlans, got {allowed_vlans:?}"
            );
            assert_eq!(*native_vlan, Some(100));
        }
        other => panic!("expected ge-0/0/3 Trunk, got {other:?}"),
    }

    // Laptop-WiFi (VLAN 200) -> Core-L3SW irb.200, Admin-PC, Mist-AC1, AP-Lobby
    for target in [
        "192.168.200.1",
        "192.168.100.50",
        "192.168.100.20",
        "192.168.100.31",
    ] {
        let ping = engine.run_ping(&mut topo, laptop, target.parse().unwrap(), 2);
        assert_eq!(
            ping.received, 2,
            "Laptop-WiFi ping to {target} failed: {:?}",
            ping.lines
        );
    }

    // Laptop-WiFi opens Mist-AC1 dashboard over wireless + trunk + SVI routing
    match browser_fetch(&mut topo, &mut engine, laptop, "http://192.168.100.20") {
        BrowserFetchResult::AcDashboard { ac_name, .. } => assert_eq!(ac_name, "Mist-AC1"),
        other => panic!("Expected AcDashboard for Mist-AC1, got {other:?}"),
    }

    // Admin-PC (VLAN 100) -> AP-Lobby management IP & Laptop-WiFi
    for target in ["192.168.100.31", "192.168.200.55"] {
        let ping = engine.run_ping(&mut topo, admin_pc, target.parse().unwrap(), 2);
        assert_eq!(
            ping.received, 2,
            "Admin-PC ping to {target} failed: {:?}",
            ping.lines
        );
    }
}

#[test]
fn test_l3switch_originates_ping_via_svi_and_multiport_arp() {
    let mut topo = Topology::starter_wireless_ac_lab();
    let mut engine = SimEngine::new();
    let l3sw = find_id(&topo, "Core-L3SW");

    for target in [
        "192.168.100.50",
        "192.168.100.10",
        "192.168.100.20",
        "192.168.200.55",
    ] {
        let ping = engine.run_ping(&mut topo, l3sw, target.parse().unwrap(), 2);
        assert_eq!(
            ping.received, 2,
            "Core-L3SW SVI ping to {target} failed: {:?}",
            ping.lines
        );
    }
}

#[test]
fn test_l2_vlan_isolation_without_router() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();

    let sw = topo.add_device(DeviceKind::L2Switch, [100.0, 0.0]);
    let pc1 = topo.add_device(DeviceKind::Pc, [0.0, 0.0]);
    let pc2 = topo.add_device(DeviceKind::Pc, [200.0, 0.0]);
    let pc3 = topo.add_device(DeviceKind::Pc, [200.0, 100.0]);

    topo.connect(pc1, "eth0", sw, "ge-0/0/0").unwrap();
    topo.connect(pc2, "eth0", sw, "ge-0/0/1").unwrap();
    topo.connect(pc3, "eth0", sw, "ge-0/0/2").unwrap();

    configure_pc_v4(&mut topo, pc1, "PC1", "10.1.1.10/24", None);
    configure_pc_v4(&mut topo, pc2, "PC2", "10.1.1.20/24", None);
    configure_pc_v4(&mut topo, pc3, "PC3", "10.1.1.30/24", None);

    run_junos_cmds(
        &mut topo,
        &mut engine,
        sw,
        &[
            "set vlans V10 vlan-id 10",
            "set vlans V20 vlan-id 20",
            "set interfaces ge-0/0/0 unit 0 family ethernet-switching interface-mode access",
            "set interfaces ge-0/0/0 unit 0 family ethernet-switching vlan members V10",
            "set interfaces ge-0/0/1 unit 0 family ethernet-switching interface-mode access",
            "set interfaces ge-0/0/1 unit 0 family ethernet-switching vlan members V10",
            "set interfaces ge-0/0/2 unit 0 family ethernet-switching interface-mode access",
            "set interfaces ge-0/0/2 unit 0 family ethernet-switching vlan members V20",
            "commit",
        ],
    );

    let ok_ping = engine.run_ping(&mut topo, pc1, "10.1.1.20".parse().unwrap(), 2);
    assert_eq!(ok_ping.received, 2);

    let isolated_ping = engine.run_ping(&mut topo, pc1, "10.1.1.30".parse().unwrap(), 2);
    assert_eq!(isolated_ping.received, 0);
}

#[test]
fn test_multi_switch_trunk_tagged_and_native_vlan() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();

    let sw1 = topo.add_device(DeviceKind::L2Switch, [100.0, 0.0]);
    let sw2 = topo.add_device(DeviceKind::L2Switch, [300.0, 0.0]);
    let a1 = topo.add_device(DeviceKind::Pc, [0.0, 0.0]);
    let a2 = topo.add_device(DeviceKind::Pc, [400.0, 0.0]);
    let n1 = topo.add_device(DeviceKind::Pc, [0.0, 100.0]);
    let n2 = topo.add_device(DeviceKind::Pc, [400.0, 100.0]);

    topo.connect(sw1, "ge-0/0/7", sw2, "ge-0/0/7").unwrap();
    topo.connect(a1, "eth0", sw1, "ge-0/0/0").unwrap();
    topo.connect(n1, "eth0", sw1, "ge-0/0/1").unwrap();
    topo.connect(a2, "eth0", sw2, "ge-0/0/0").unwrap();
    topo.connect(n2, "eth0", sw2, "ge-0/0/1").unwrap();

    configure_pc_v4(&mut topo, a1, "A1", "10.10.0.1/24", None);
    configure_pc_v4(&mut topo, a2, "A2", "10.10.0.2/24", None);
    configure_pc_v4(&mut topo, n1, "N1", "10.99.0.1/24", None);
    configure_pc_v4(&mut topo, n2, "N2", "10.99.0.2/24", None);

    for (sw, name) in [(sw1, "SW1"), (sw2, "SW2")] {
        let host_cmd = format!("set system host-name {name}");
        run_junos_cmds(
            &mut topo,
            &mut engine,
            sw,
            &[
                &host_cmd,
                "set vlans DATA vlan-id 10",
                "set vlans NATIVE vlan-id 99",
                "set interfaces ge-0/0/0 unit 0 family ethernet-switching interface-mode access",
                "set interfaces ge-0/0/0 unit 0 family ethernet-switching vlan members DATA",
                "set interfaces ge-0/0/1 unit 0 family ethernet-switching interface-mode access",
                "set interfaces ge-0/0/1 unit 0 family ethernet-switching vlan members NATIVE",
                "set interfaces ge-0/0/7 native-vlan-id 99",
                "set interfaces ge-0/0/7 unit 0 family ethernet-switching interface-mode trunk",
                "set interfaces ge-0/0/7 unit 0 family ethernet-switching vlan members [ DATA NATIVE ]",
                "commit",
            ],
        );
    }

    // VLAN 10 traffic must arrive at SW2 ge-0/0/7 WITH 802.1Q VID=10
    engine.clear_traces();
    let ping_v10 = engine.run_ping(&mut topo, a1, "10.10.0.2".parse().unwrap(), 2);
    assert_eq!(ping_v10.received, 2);
    assert!(engine.trace_log.iter().any(|r| {
        r.device_name == "SW2"
            && r.ingress_if == "ge-0/0/7"
            && r.inbound_frame.vlan_tag.is_some_and(|t| t.vid == 10)
    }));

    // Native VLAN 99 traffic must arrive at SW2 ge-0/0/7 UNTAGGED (vlan_tag == None)
    engine.clear_traces();
    let ping_v99 = engine.run_ping(&mut topo, n1, "10.99.0.2".parse().unwrap(), 2);
    assert_eq!(ping_v99.received, 2);
    assert!(engine.trace_log.iter().any(|r| {
        r.device_name == "SW2"
            && r.ingress_if == "ge-0/0/7"
            && r.inbound_frame.vlan_tag.is_none()
    }));
}

#[test]
fn test_els_irb_and_legacy_vlan_svi_intervlan_routing() {
    for mode in [SwitchOsMode::Els, SwitchOsMode::Legacy] {
        let mut topo = Topology::new();
        let mut engine = SimEngine::new();

        let l3 = topo.add_device_with_mode(DeviceKind::L3Switch, mode, [100.0, 0.0]);
        let pc1 = topo.add_device(DeviceKind::Pc, [0.0, 0.0]);
        let pc2 = topo.add_device(DeviceKind::Pc, [200.0, 0.0]);

        topo.connect(pc1, "eth0", l3, "ge-0/0/0").unwrap();
        topo.connect(pc2, "eth0", l3, "ge-0/0/1").unwrap();

        configure_pc_v4(&mut topo, pc1, "PC1", "10.10.0.10/24", Some("10.10.0.1"));
        configure_pc_v4(&mut topo, pc2, "PC2", "10.20.0.20/24", Some("10.20.0.1"));

        match mode {
            SwitchOsMode::Els => run_junos_cmds(
                &mut topo,
                &mut engine,
                l3,
                &[
                    "set vlans V10 vlan-id 10",
                    "set vlans V10 l3-interface irb.10",
                    "set vlans V20 vlan-id 20",
                    "set vlans V20 l3-interface irb.20",
                    "set interfaces irb unit 10 family inet address 10.10.0.1/24",
                    "set interfaces irb unit 20 family inet address 10.20.0.1/24",
                    "set interfaces ge-0/0/0 unit 0 family ethernet-switching interface-mode access",
                    "set interfaces ge-0/0/0 unit 0 family ethernet-switching vlan members V10",
                    "set interfaces ge-0/0/1 unit 0 family ethernet-switching interface-mode access",
                    "set interfaces ge-0/0/1 unit 0 family ethernet-switching vlan members V20",
                    "commit",
                ],
            ),
            SwitchOsMode::Legacy => run_junos_cmds(
                &mut topo,
                &mut engine,
                l3,
                &[
                    "set vlans V10 vlan-id 10",
                    "set vlans V10 l3-interface vlan.10",
                    "set vlans V20 vlan-id 20",
                    "set vlans V20 l3-interface vlan.20",
                    "set interfaces vlan unit 10 family inet address 10.10.0.1/24",
                    "set interfaces vlan unit 20 family inet address 10.20.0.1/24",
                    "set interfaces ge-0/0/0 unit 0 family ethernet-switching port-mode access",
                    "set interfaces ge-0/0/0 unit 0 family ethernet-switching vlan members V10",
                    "set interfaces ge-0/0/1 unit 0 family ethernet-switching port-mode access",
                    "set interfaces ge-0/0/1 unit 0 family ethernet-switching vlan members V20",
                    "commit",
                ],
            ),
        }

        let ping = engine.run_ping(&mut topo, pc1, "10.20.0.20".parse().unwrap(), 2);
        assert_eq!(
            ping.received, 2,
            "{mode:?} SVI inter-VLAN routing failed: {:?}",
            ping.lines
        );
    }
}

#[test]
fn test_static_routing_lpm_floating_preference_discard_and_reject() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();

    // PC1 -- R1 ==(two links)== R2 -- PC2
    let pc1 = topo.add_device(DeviceKind::Pc, [0.0, 0.0]);
    let r1 = topo.add_device(DeviceKind::Router, [100.0, 0.0]);
    let r2 = topo.add_device(DeviceKind::Router, [200.0, 0.0]);
    let pc2 = topo.add_device(DeviceKind::Pc, [300.0, 0.0]);

    topo.connect(pc1, "eth0", r1, "ge-0/0/0").unwrap();
    topo.connect(r1, "ge-0/0/1", r2, "ge-0/0/1").unwrap(); // Primary WAN 172.16.1.0/30
    topo.connect(r1, "ge-0/0/2", r2, "ge-0/0/2").unwrap(); // Backup WAN 172.16.2.0/30
    topo.connect(r2, "ge-0/0/0", pc2, "eth0").unwrap();

    configure_pc_v4(&mut topo, pc1, "PC1", "10.1.0.10/24", Some("10.1.0.1"));
    configure_pc_v4(&mut topo, pc2, "PC2", "192.168.50.10/24", Some("192.168.50.1"));

    run_junos_cmds(
        &mut topo,
        &mut engine,
        r2,
        &[
            "set system host-name R2",
            "set interfaces ge-0/0/0 unit 0 family inet address 192.168.50.1/24",
            "set interfaces ge-0/0/1 unit 0 family inet address 172.16.1.2/30",
            "set interfaces ge-0/0/2 unit 0 family inet address 172.16.2.2/30",
            "set routing-options static route 10.1.0.0/24 next-hop 172.16.1.1",
            "commit",
        ],
    );

    // 1. LPM + floating static preference: /24 beats /16, pref 5 beats qualified-next-hop pref 20
    run_junos_cmds(
        &mut topo,
        &mut engine,
        r1,
        &[
            "set system host-name R1",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.1.0.1/24",
            "set interfaces ge-0/0/1 unit 0 family inet address 172.16.1.1/30",
            "set interfaces ge-0/0/2 unit 0 family inet address 172.16.2.1/30",
            "set routing-options static route 192.168.0.0/16 next-hop 172.16.2.2",
            "set routing-options static route 192.168.50.0/24 next-hop 172.16.1.2",
            "set routing-options static route 192.168.50.0/24 qualified-next-hop 172.16.2.2 preference 20",
            "commit",
        ],
    );

    let tr = engine.run_traceroute(&mut topo, pc1, "192.168.50.10".parse().unwrap(), 8);
    assert!(tr.reached);
    assert_eq!(
        tr.hops[1].responder,
        Some("172.16.1.2".parse().unwrap()),
        "Expected /24 + lower-pref primary path via 172.16.1.2, got {:?}",
        tr.hops
    );

    // 2. More-specific /32 discard route silently drops without ICMP Unreachable
    run_junos_cmds(
        &mut topo,
        &mut engine,
        r1,
        &[
            "set routing-options static route 192.168.50.10/32 discard",
            "commit",
        ],
    );
    let disc = engine.run_ping(&mut topo, pc1, "192.168.50.10".parse().unwrap(), 2);
    assert_eq!(disc.received, 0);
    assert!(
        disc.lines.iter().any(|l| l.contains("Request timeout")),
        "discard should time out silently: {:?}",
        disc.lines
    );

    // 3. Replace discard with reject -> must report Destination Host Unreachable
    run_junos_cmds(
        &mut topo,
        &mut engine,
        r1,
        &[
            "delete routing-options static route 192.168.50.10/32 discard",
            "set routing-options static route 192.168.50.10/32 reject",
            "commit",
        ],
    );
    let rej = engine.run_ping(&mut topo, pc1, "192.168.50.10".parse().unwrap(), 2);
    assert_eq!(rej.received, 0);
    assert!(
        rej.lines
            .iter()
            .any(|l| l.contains("Destination Host Unreachable")),
        "reject should return ICMP Dest Unreachable: {:?}",
        rej.lines
    );
}

#[test]
fn test_junos_cli_hierarchy_deactivate_delete_rescue_and_pipes() {
    let mut topo = Topology::starter_els_legacy_lab();
    let mut engine = SimEngine::new();
    let r1 = find_id(&topo, "R1");
    let pc1 = find_id(&topo, "PC1");
    let pc2_ip = "10.0.20.20".parse().unwrap();

    // Save baseline rescue config first
    let mut sess = CliSession::default();
    let rsave = execute_cli_line(
        &mut topo,
        &mut engine,
        r1,
        &mut sess,
        "request system configuration rescue save",
    );
    assert!(!rsave.is_error);

    // edit / up / top / commit check / run / pipe filters
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "configure").is_error);
    let e = execute_cli_line(
        &mut topo,
        &mut engine,
        r1,
        &mut sess,
        "edit interfaces lo0 unit 0 family inet",
    );
    assert_eq!(e.text, "[edit interfaces lo0 unit 0 family inet]");
    execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "set address 9.9.9.9/32");
    assert_eq!(
        execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "up").text,
        "[edit interfaces lo0 unit 0 family]"
    );
    assert_eq!(
        execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "top").text,
        "[edit]"
    );

    // commit check validates candidate without modifying active config
    let chk = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "commit check");
    assert!(!chk.is_error);
    assert!(
        !topo.devices[&r1].interfaces["lo0"]
            .ipv4
            .iter()
            .any(|c| c.addr.to_string() == "9.9.9.9"),
        "commit check must NOT mutate active interfaces"
    );

    // exit at [edit] warns of uncommitted changes, exit again returns to >
    let warn_exit = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "exit");
    assert!(warn_exit.text.contains("uncommitted"));

    // run show route from configuration mode + pipes (| match, | except, | find, | count)
    execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "configure");
    let m = execute_cli_line(
        &mut topo,
        &mut engine,
        r1,
        &mut sess,
        "run show route | match 10.0.20.0/24",
    );
    assert!(m.text.contains("10.0.20.0/24"));
    let ex = execute_cli_line(
        &mut topo,
        &mut engine,
        r1,
        &mut sess,
        "run show route | except Direct",
    );
    assert!(!ex.text.contains("Direct"));
    let fn_out = execute_cli_line(
        &mut topo,
        &mut engine,
        r1,
        &mut sess,
        "run show route | find 172.16.12.0",
    );
    assert!(fn_out.text.starts_with("172.16.12.0"));
    let cnt = execute_cli_line(
        &mut topo,
        &mut engine,
        r1,
        &mut sess,
        "show | display set | count",
    );
    assert!(cnt.text.starts_with("Count:"));

    // Syntax error produces '^' caret
    let bad = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "boguscmd");
    assert!(bad.is_error && bad.text.contains('^'));

    // Deactivate static route -> ping fails -> Activate -> ping recovers
    execute_cli_line(
        &mut topo,
        &mut engine,
        r1,
        &mut sess,
        "deactivate routing-options static route 10.0.20.0/24",
    );
    execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "commit confirmed");
    assert_eq!(engine.run_ping(&mut topo, pc1, pc2_ip, 2).received, 0);

    execute_cli_line(
        &mut topo,
        &mut engine,
        r1,
        &mut sess,
        "activate routing-options static route 10.0.20.0/24",
    );
    execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "commit");
    assert_eq!(engine.run_ping(&mut topo, pc1, pc2_ip, 2).received, 2);

    // rollback rescue discards extra lo0 IP 9.9.9.9/32
    execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "rollback rescue");
    execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "commit");
    assert!(!topo.devices[&r1].interfaces["lo0"]
        .ipv4
        .iter()
        .any(|c| c.addr.to_string() == "9.9.9.9"));
}

#[test]
fn test_junos_family_inet6_persists_across_commit() {
    let mut topo = Topology::starter_pc_services_lab();
    let mut engine = SimEngine::new();
    let r1 = find_id(&topo, "R1");
    let ws1 = find_id(&topo, "Workstation-1");

    // Mutate hostname via Junos CLI & commit -> family inet6 addresses must remain intact!
    run_junos_cmds(&mut topo, &mut engine, r1, &["set system host-name Edge-R1", "commit"]);
    assert_eq!(topo.devices[&r1].name, "Edge-R1");

    let mut sess = CliSession::default();
    let cfg = execute_cli_line(
        &mut topo,
        &mut engine,
        r1,
        &mut sess,
        "show configuration | display set",
    );
    assert!(cfg
        .text
        .contains("set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:1::1/64"));

    let terse = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "show interfaces terse");
    assert!(terse.text.contains("ge-0/0/0"));

    let ping6 = engine.run_ping_v6(&mut topo, ws1, "2001:db8:2::100".parse().unwrap(), 2);
    assert_eq!(ping6.received, 2, "IPv6 ping after R1 commit failed: {:?}", ping6.lines);
}

#[test]
fn test_simulation_mode_queues_all_protocol_operations() {
    let mut topo = Topology::starter_pc_services_lab();
    let mut engine = SimEngine::new();
    engine.mode = SimMode::Simulation;

    let ws1 = find_id(&topo, "Workstation-1");

    let check_queued = |eng: &mut SimEngine, topo_ref: &mut Topology, label: &str| {
        assert!(eng.pending_count() > 0, "{label} did not queue events in Simulation mode");
        assert!(eng.trace_log.is_empty(), "{label} prematurely executed hops in Simulation mode");
        eng.run_to_completion(topo_ref);
        assert_eq!(eng.pending_count(), 0, "{label} did not drain on run_to_completion");
        eng.clear_traces();
    };

    let _ = engine.run_ping(&mut topo, ws1, "10.10.2.100".parse().unwrap(), 2);
    check_queued(&mut engine, &mut topo, "run_ping");

    let _ = engine.run_ping_v6(&mut topo, ws1, "2001:db8:2::100".parse().unwrap(), 2);
    check_queued(&mut engine, &mut topo, "run_ping_v6");

    let _ = engine.run_traceroute(&mut topo, ws1, "10.10.2.100".parse().unwrap(), 10);
    check_queued(&mut engine, &mut topo, "run_traceroute");

    let _ = engine.run_traceroute_v6(&mut topo, ws1, "2001:db8:2::100".parse().unwrap(), 10);
    check_queued(&mut engine, &mut topo, "run_traceroute_v6");

    let _ = engine.probe_http(&mut topo, ws1, "10.10.2.100".parse().unwrap(), 80, "/");
    check_queued(&mut engine, &mut topo, "probe_http");

    let _ = engine.run_dhcp_renew(&mut topo, ws1);
    check_queued(&mut engine, &mut topo, "run_dhcp_renew");

    let _ = engine.run_dns_query(&mut topo, ws1, "10.10.2.100".parse().unwrap(), "www.lab.local");
    check_queued(&mut engine, &mut topo, "run_dns_query");

    let _ = engine.probe_service(
        &mut topo,
        ws1,
        "10.10.1.1".parse().unwrap(),
        ServiceProto::Ssh,
        22,
        "auth",
    );
    check_queued(&mut engine, &mut topo, "probe_service");

    for proto in ["ARP", "TCP", "UDP", "HTTP", "ICMP"] {
        engine
            .send_custom_pdu(
                &mut topo,
                ws1,
                proto,
                "10.10.2.100".parse().unwrap(),
                50000,
                80,
                64,
                1,
            )
            .unwrap();
        check_queued(&mut engine, &mut topo, proto);
    }
}

#[test]
fn test_pc_firewall_port_wildcard_order_and_invalid_ipv6_rule() {
    let mut topo = Topology::starter_pc_services_lab();
    let mut engine = SimEngine::new();
    let ws1 = find_id(&topo, "Workstation-1");
    let srv = find_id(&topo, "Lab-Server");

    // Rule #1: DENY TCP port 80 from 10.10.1.0 wildcard 0.0.0.255 -> blocks HTTP, allows ICMP
    {
        let h = topo.devices.get_mut(&srv).unwrap().host.as_mut().unwrap();
        h.ipv4_firewall_enabled = true;
        h.ipv4_firewall_rules = vec![FirewallRule {
            id: 1,
            action: FirewallAction::Deny,
            proto: FirewallProto::Tcp,
            remote_ip: "10.10.1.0".into(),
            wildcard: "0.0.0.255".into(),
            remote_port: None,
            local_port: Some(80),
            enabled: true,
        }];
    }
    assert!(matches!(
        browser_fetch(&mut topo, &mut engine, ws1, "http://10.10.2.100"),
        BrowserFetchResult::Error(_)
    ));
    assert_eq!(
        engine
            .run_ping(&mut topo, ws1, "10.10.2.100".parse().unwrap(), 2)
            .received,
        2
    );

    // Allow rule placed BEFORE Deny rule wins (first-match semantics)
    {
        let h = topo.devices.get_mut(&srv).unwrap().host.as_mut().unwrap();
        h.ipv4_firewall_rules.insert(
            0,
            FirewallRule {
                id: 0,
                action: FirewallAction::Allow,
                proto: FirewallProto::Tcp,
                remote_ip: "10.10.1.10".into(),
                wildcard: "0.0.0.0".into(),
                remote_port: None,
                local_port: Some(80),
                enabled: true,
            },
        );
    }
    assert!(matches!(
        browser_fetch(&mut topo, &mut engine, ws1, "http://10.10.2.100"),
        BrowserFetchResult::WebPage { .. }
    ));

    // Remove Allow rule and disable Deny rule -> HTTP works
    {
        let h = topo.devices.get_mut(&srv).unwrap().host.as_mut().unwrap();
        h.ipv4_firewall_rules.remove(0);
        h.ipv4_firewall_rules[0].enabled = false;
    }
    assert!(matches!(
        browser_fetch(&mut topo, &mut engine, ws1, "http://10.10.2.100"),
        BrowserFetchResult::WebPage { .. }
    ));

    // Malformed IPv6 remote_ip must NOT act as wildcard allow/deny match!
    {
        let h = topo.devices.get_mut(&srv).unwrap().host.as_mut().unwrap();
        h.ipv6_firewall_enabled = true;
        h.ipv6_firewall_rules = vec![FirewallRule {
            id: 1,
            action: FirewallAction::Deny,
            proto: FirewallProto::Icmp,
            remote_ip: "not-an-ipv6".into(),
            wildcard: String::new(),
            remote_port: None,
            local_port: None,
            enabled: true,
        }];
    }
    assert_eq!(
        engine
            .run_ping_v6(&mut topo, ws1, "2001:db8:2::100".parse().unwrap(), 2)
            .received,
        2
    );
}

#[test]
fn test_interface_admin_disable_and_link_disconnect_recovery() {
    let mut topo = Topology::starter_els_legacy_lab();
    let mut engine = SimEngine::new();
    let r1 = find_id(&topo, "R1");
    let pc1 = find_id(&topo, "PC1");
    let pc2_ip = "10.0.20.20".parse().unwrap();

    // Admin disable R1 ge-0/0/0 -> breaks PC1->PC2
    run_junos_cmds(
        &mut topo,
        &mut engine,
        r1,
        &["set interfaces ge-0/0/0 disable", "commit"],
    );
    assert_eq!(engine.run_ping(&mut topo, pc1, pc2_ip, 2).received, 0);

    // Delete disable -> restores PC1->PC2
    run_junos_cmds(
        &mut topo,
        &mut engine,
        r1,
        &["delete interfaces ge-0/0/0 disable", "commit"],
    );
    assert_eq!(engine.run_ping(&mut topo, pc1, pc2_ip, 2).received, 2);

    // Physical link disconnect/reconnect between SW1 and R1
    let (link_id, peer_dev, peer_if) = topo.peer_of(r1, "ge-0/0/0").unwrap();
    topo.disconnect(link_id);
    assert_eq!(engine.run_ping(&mut topo, pc1, pc2_ip, 2).received, 0);

    topo.connect(peer_dev, &peer_if, r1, "ge-0/0/0").unwrap();
    assert_eq!(engine.run_ping(&mut topo, pc1, pc2_ip, 2).received, 2);
}

#[test]
fn test_legacy_v1_jlab_json_backwards_compatibility() {
    // Minimal v1 schema fixture omitting `Interface::ipv6` and all newly added `HostState` fields
    let legacy_json = r#"{
      "schema_version": 1,
      "name": "Legacy Minimal V1",
      "topology": {
        "next_device_id": 2,
        "next_link_id": 1,
        "links": {},
        "devices": {
          "1": {
            "id": 1,
            "name": "PC-Old",
            "kind": "Pc",
            "pos": [100.0, 100.0],
            "os_mode": "Els",
            "interfaces": {
              "eth0": {
                "name": "eth0",
                "mac": [2, 74, 0, 0, 1, 0],
                "admin_up": true,
                "link_up": true,
                "description": "",
                "ipv4": [{ "addr": "10.0.0.5", "prefix_len": 24 }],
                "port_mode": "Routed",
                "rx_frames": 0,
                "tx_frames": 0,
                "is_logical": false
              }
            },
            "vlans": {},
            "static_routes": [],
            "arp_table": {},
            "junos": null,
            "ac": null,
            "ap": null,
            "host": {
              "eth0_ip": { "addr": "10.0.0.5", "prefix_len": 24 },
              "gateway": "10.0.0.1",
              "dns": null,
              "wlan_connected_ap": null,
              "wlan_ssid": null,
              "wlan_ip": null
            }
          }
        }
      }
    }"#;

    let loaded = load_from_string(legacy_json).expect("legacy v1 .jlab should deserialize cleanly");
    assert_eq!(loaded.name, "Legacy Minimal V1");
    let pc = loaded.topology.devices.values().next().unwrap();
    assert!(pc.interfaces["eth0"].ipv6.is_empty());
    let host = pc.host.as_ref().unwrap();
    assert!(host.files.contains_key("readme.txt"));
    assert_eq!(host.ipv4_mode, Ipv4ConfigMode::Static);
}

#[test]
fn test_pc_host_static_route_and_wireless_ac_wlan_management() {
    let mut topo = Topology::starter_pc_services_lab();
    let mut engine = SimEngine::new();
    let ws1 = find_id(&topo, "Workstation-1");

    // Clear default gateway -> 10.10.2.100 unreachable
    topo.devices
        .get_mut(&ws1)
        .unwrap()
        .host
        .as_mut()
        .unwrap()
        .gateway = None;
    let fail = engine.run_ping(&mut topo, ws1, "10.10.2.100".parse().unwrap(), 1);
    assert_eq!(fail.received, 0);

    // Add host route via CLI -> reachable
    let add_out = execute_pc_command(
        &mut topo,
        &mut engine,
        ws1,
        "route add 10.10.2.0 mask 255.255.255.0 10.10.1.1",
    );
    assert!(add_out.contains("OK"));
    let ok = engine.run_ping(&mut topo, ws1, "10.10.2.100".parse().unwrap(), 2);
    assert_eq!(ok.received, 2);

    // Delete host route -> unreachable again
    execute_pc_command(&mut topo, &mut engine, ws1, "route delete 10.10.2.0");
    let fail2 = engine.run_ping(&mut topo, ws1, "10.10.2.100".parse().unwrap(), 1);
    assert_eq!(fail2.received, 0);

    // Wireless AC WLAN lifecycle + AP adoption sync
    let mut wtopo = Topology::starter_wireless_ac_lab();
    let mist = find_id(&wtopo, "Mist-AC1");
    {
        let ac = wtopo.devices.get_mut(&mist).unwrap().ac.as_mut().unwrap();
        ac.add_wlan("Guest-WiFi".into(), 300, WirelessSecurity::Open);
    }
    sync_ap_adoptions(&mut wtopo);
    let ssids = scan_visible_ssids(&wtopo);
    assert!(ssids.iter().any(|s| s.ssid == "Guest-WiFi" && s.vlan_id == 300));

    let guest_id = wtopo.devices[&mist]
        .ac
        .as_ref()
        .unwrap()
        .wlans
        .iter()
        .find(|w| w.ssid == "Guest-WiFi")
        .unwrap()
        .id;
    wtopo
        .devices
        .get_mut(&mist)
        .unwrap()
        .ac
        .as_mut()
        .unwrap()
        .remove_wlan(guest_id);
    let ssids_after = scan_visible_ssids(&wtopo);
    assert!(!ssids_after.iter().any(|s| s.ssid == "Guest-WiFi"));
}

#[test]
fn test_ttl_exceeded_ping_and_ap_vlan_isolation() {
    let mut topo = Topology::starter_els_legacy_lab();
    let mut engine = SimEngine::new();
    let pc1 = find_id(&topo, "PC1");

    // TTL=1 across R1 -> ICMP Time Exceeded reported
    let ttl_out = execute_pc_command(&mut topo, &mut engine, pc1, "ping -n 1 -i 1 10.0.20.20");
    assert!(
        ttl_out.contains("Time to live exceeded"),
        "expected Time to live exceeded output, got: {ttl_out}"
    );
    assert!(ttl_out.contains("0 packets received"));

    // AP VLAN isolation: Admin-PC (VLAN 100) pinging WLC-Classic1 (VLAN 100) must NOT leak to Laptop-WiFi (VLAN 200)
    let mut wtopo = Topology::starter_wireless_ac_lab();
    let mut weng = SimEngine::new();
    let admin_pc = find_id(&wtopo, "Admin-PC");

    let ping = weng.run_ping(&mut wtopo, admin_pc, "192.168.100.10".parse().unwrap(), 2);
    assert_eq!(ping.received, 2);
    assert!(
        !weng
            .trace_log
            .iter()
            .any(|rec| rec.device_name == "Laptop-WiFi"),
        "VLAN 100 traffic leaked to Laptop-WiFi on VLAN 200!"
    );
}
