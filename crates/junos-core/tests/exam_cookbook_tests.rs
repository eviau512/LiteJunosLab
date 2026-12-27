use junos_core::protocols::recompute_control_plane;
use junos_core::{
    advance_commit_confirmed_timers, browser_fetch, execute_cli_line, execute_pc_command,
    execute_pc_command_full, scan_visible_ssids, sync_ap_adoptions, BrowserFetchResult, CliSession,
    DeviceId, DeviceKind, DnsRecord, HostState, Ipv4ConfigMode, Ipv6ConfigMode, SimEngine,
    SwitchOsMode, Topology, WirelessSecurity,
};

fn rename(topo: &mut Topology, id: DeviceId, name: &str) {
    if let Some(d) = topo.devices.get_mut(&id) {
        d.name = name.into();
    }
}

fn cfg(topo: &mut Topology, engine: &mut SimEngine, id: DeviceId, name: &str, cmds: &[&str]) {
    rename(topo, id, name);
    let mut sess = CliSession::default();
    let enter = execute_cli_line(topo, engine, id, &mut sess, "configure");
    assert!(!enter.is_error, "[{name}] configure failed: {}", enter.text);
    let hn = execute_cli_line(
        topo,
        engine,
        id,
        &mut sess,
        &format!("set system host-name {name}"),
    );
    assert!(!hn.is_error, "[{name}] host-name failed: {}", hn.text);
    for cmd in cmds {
        let out = execute_cli_line(topo, engine, id, &mut sess, cmd);
        assert!(!out.is_error, "[{name}] cmd '{cmd}' failed: {}", out.text);
    }
    let cm = execute_cli_line(topo, engine, id, &mut sess, "commit and-quit");
    assert!(!cm.is_error, "[{name}] commit failed: {}", cm.text);
}

fn cli_op(topo: &mut Topology, engine: &mut SimEngine, id: DeviceId, cmd: &str) -> String {
    let mut sess = CliSession::default();
    let out = execute_cli_line(topo, engine, id, &mut sess, cmd);
    assert!(!out.is_error, "op cmd '{cmd}' failed: {}", out.text);
    out.text
}

fn set_pc_v4(topo: &mut Topology, pc: DeviceId, name: &str, cidr: &str, gw: Option<&str>) {
    rename(topo, pc, name);
    if let Some(d) = topo.devices.get_mut(&pc) {
        if let Some(h) = &mut d.host {
            h.ipv4_mode = Ipv4ConfigMode::Static;
            h.eth0_ip = Some(cidr.parse().expect("valid pc cidr"));
            h.gateway = gw.map(|g| g.parse().expect("valid pc gw"));
        }
        HostState::apply_to_device_interfaces(d);
    }
}

#[test]
fn case_01_jncia_day0_config_lifecycle() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    rename(&mut topo, r1, "R1-DAY0");

    let mut admin_a = CliSession {
        user: "adminA".into(),
        ..Default::default()
    };
    let mut admin_b = CliSession {
        user: "adminB".into(),
        ..Default::default()
    };

    // Baseline config with protect + comment + rescue save
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut admin_a, "configure").is_error);
    for cmd in [
        "set system host-name R1-CORE",
        "set system domain-name lab.local",
        "set interfaces lo0 unit 0 family inet address 1.1.1.1/32",
        "annotate system domain-name \"Primary corporate DNS domain\"",
        "edit system",
        "protect domain-name",
        "top",
    ] {
        let out = execute_cli_line(&mut topo, &mut engine, r1, &mut admin_a, cmd);
        assert!(!out.is_error, "cmd '{cmd}' failed: {}", out.text);
    }
    let cc = execute_cli_line(
        &mut topo,
        &mut engine,
        r1,
        &mut admin_a,
        "commit comment \"Day0 baseline\"",
    );
    assert!(!cc.is_error, "{}", cc.text);
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut admin_a, "save baseline.cfg").is_error);
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut admin_a, "exit").is_error);

    let rescue_save = cli_op(
        &mut topo,
        &mut engine,
        r1,
        "request system configuration rescue save",
    );
    assert!(rescue_save.contains("Rescue configuration saved"), "{rescue_save}");

    // Protect guard prevents modification until unprotect
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut admin_a, "configure exclusive").is_error);
    let blocked_prot = execute_cli_line(
        &mut topo,
        &mut engine,
        r1,
        &mut admin_a,
        "set system domain-name hacked.local",
    );
    assert!(blocked_prot.is_error && blocked_prot.text.contains("protected"));
    // Exclusive lock blocks adminB across all configure modes
    let blocked_b = execute_cli_line(&mut topo, &mut engine, r1, &mut admin_b, "configure private");
    assert!(blocked_b.is_error && blocked_b.text.contains("locked by user 'adminA'"));

    // Exit exclusive without commit discards transient changes & unlocks
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut admin_a, "set system host-name TEMP").is_error);
    let exit_excl = execute_cli_line(&mut topo, &mut engine, r1, &mut admin_a, "exit");
    assert!(exit_excl.text.contains("uncommitted changes discarded"));
    assert_eq!(topo.devices[&r1].name, "R1-CORE");

    // Private mode isolates changes and forbids commit confirmed / rollback 1
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut admin_b, "configure private").is_error);
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut admin_b, "set interfaces ge-0/0/0 unit 0 family inet address 10.9.9.1/30").is_error);
    assert!(execute_cli_line(&mut topo, &mut engine, r1, &mut admin_b, "commit confirmed 2").is_error);
    assert!(execute_cli_line(&mut topo, &mut engine, r1, &mut admin_b, "rollback 1").is_error);
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut admin_b, "exit").is_error);

    // commit confirmed auto-rollback timer verification
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut admin_a, "configure").is_error);
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut admin_a, "set system host-name R1-TEMP-CONFIRM").is_error);
    let conf_out = execute_cli_line(&mut topo, &mut engine, r1, &mut admin_a, "commit confirmed 1");
    assert!(!conf_out.is_error && conf_out.text.contains("1 minutes"), "{}", conf_out.text);
    assert_eq!(topo.devices[&r1].name, "R1-TEMP-CONFIRM");
    let rb_events = advance_commit_confirmed_timers(&mut topo, 61.0);
    assert!(!rb_events.is_empty(), "commit confirmed should auto-rollback after 60s");
    assert_eq!(topo.devices[&r1].name, "R1-CORE");

    // Deactivate/activate inside edit_path + XML/set/compare + rollback rescue + file commands
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut admin_a, "edit system").is_error);
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut admin_a, "unprotect domain-name").is_error);
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut admin_a, "deactivate domain-name").is_error);
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut admin_a, "top").is_error);
    let set_view = execute_cli_line(&mut topo, &mut engine, r1, &mut admin_a, "show | display set");
    assert!(set_view.text.contains("deactivate system domain-name"), "{}", set_view.text);
    let xml_view = execute_cli_line(&mut topo, &mut engine, r1, &mut admin_a, "show system | display xml");
    assert!(xml_view.text.contains("<configuration>") && xml_view.text.contains("<system>"), "{}", xml_view.text);
    let cmp = execute_cli_line(&mut topo, &mut engine, r1, &mut admin_a, "show | compare rollback 1");
    assert!(!cmp.text.is_empty(), "compare rollback 1 should show diff");
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut admin_a, "rollback rescue").is_error);
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut admin_a, "commit and-quit").is_error);

    let files = cli_op(&mut topo, &mut engine, r1, "file list");
    assert!(files.contains("baseline.cfg"), "{files}");
}

#[test]
fn case_02_jncia_roas_floating_static_and_lo0_filter() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let pc1 = topo.add_device(DeviceKind::Pc, [0.0, 0.0]);
    let sw = topo.add_device(DeviceKind::L2Switch, [100.0, 0.0]);
    let r1 = topo.add_device(DeviceKind::Router, [200.0, 0.0]);
    let r2 = topo.add_device(DeviceKind::Router, [320.0, 0.0]);
    let srv = topo.add_device(DeviceKind::Pc, [420.0, 0.0]);

    let _ = topo.connect(pc1, "eth0", sw, "ge-0/0/0");
    let _ = topo.connect(sw, "ge-0/0/1", r1, "ge-0/0/0");
    let link_pri = topo.connect(r1, "ge-0/0/1", r2, "ge-0/0/0").unwrap();
    let _ = topo.connect(r1, "ge-0/0/2", r2, "ge-0/0/1");
    let _ = topo.connect(r2, "ge-0/0/2", srv, "eth0");

    set_pc_v4(&mut topo, pc1, "PC1-V10", "10.10.0.10/24", Some("10.10.0.1"));
    set_pc_v4(&mut topo, srv, "SRV", "172.16.50.10/24", Some("172.16.50.1"));

    cfg(
        &mut topo,
        &mut engine,
        sw,
        "SW-ROAS",
        &[
            "set vlans v10 vlan-id 10",
            "set vlans v20 vlan-id 20",
            "set interfaces ge-0/0/0 unit 0 family ethernet-switching interface-mode access",
            "set interfaces ge-0/0/0 unit 0 family ethernet-switching vlan members v10",
            "set interfaces ge-0/0/1 unit 0 family ethernet-switching interface-mode trunk",
            "set interfaces ge-0/0/1 unit 0 family ethernet-switching vlan members [ v10 v20 ]",
        ],
    );
    cfg(
        &mut topo,
        &mut engine,
        r1,
        "R1-ROAS",
        &[
            "set interfaces lo0 unit 0 family inet address 10.255.0.1/32",
            "set interfaces ge-0/0/0 vlan-tagging",
            "set interfaces ge-0/0/0 unit 10 vlan-id 10",
            "set interfaces ge-0/0/0 unit 10 family inet address 10.10.0.1/24",
            "set interfaces ge-0/0/0 unit 20 vlan-id 20",
            "set interfaces ge-0/0/0 unit 20 family inet address 10.20.0.1/24",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.0.12.1/30",
            "set interfaces ge-0/0/2 unit 0 family inet address 10.0.21.1/30",
            "set routing-options static route 172.16.50.0/24 next-hop 10.0.12.2",
            "set routing-options static route 172.16.50.0/24 qualified-next-hop 10.0.21.2 preference 25",
            "set routing-options static route 198.51.100.0/24 discard",
            "set firewall family inet filter PROTECT-RE term allow-icmp from protocol icmp",
            "set firewall family inet filter PROTECT-RE term allow-icmp then count cnt-icmp",
            "set firewall family inet filter PROTECT-RE term allow-icmp then accept",
            "set firewall family inet filter PROTECT-RE term allow-ssh from protocol tcp",
            "set firewall family inet filter PROTECT-RE term allow-ssh from destination-port ssh",
            "set firewall family inet filter PROTECT-RE term allow-ssh then accept",
            "set firewall family inet filter PROTECT-RE term block-rest then count cnt-drop",
            "set firewall family inet filter PROTECT-RE term block-rest then reject",
            "set interfaces lo0 unit 0 family inet filter input PROTECT-RE",
            "set policy-options policy-statement EXPORT-STATIC term t1 from protocol static",
            "set policy-options policy-statement EXPORT-STATIC term t1 from route-filter 172.16.50.0/24 exact",
            "set policy-options policy-statement EXPORT-STATIC term t1 then accept",
        ],
    );
    cfg(
        &mut topo,
        &mut engine,
        r2,
        "R2-CORE",
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.12.2/30",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.0.21.2/30",
            "set interfaces ge-0/0/2 unit 0 family inet address 172.16.50.1/24",
            "set routing-options static route 10.10.0.0/24 next-hop 10.0.12.1",
            "set routing-options static route 10.10.0.0/24 qualified-next-hop 10.0.21.1 preference 25",
        ],
    );

    // 1. Floating static primary active via 10.0.12.2
    let p_ok = engine.run_ping(&mut topo, pc1, "172.16.50.10".parse().unwrap(), 2);
    assert_eq!(p_ok.received, 2);
    let tr_pri = engine.run_traceroute(&mut topo, pc1, "172.16.50.10".parse().unwrap(), 5);
    assert!(
        tr_pri.hops.iter().any(|h| h.responder.map(|ip| ip.to_string()) == Some("10.0.12.2".into())),
        "expected primary path via 10.0.12.2: {:?}",
        tr_pri.hops
    );

    // 2. Disconnect primary link -> floating static preference 25 takes over
    topo.disconnect(link_pri);
    let tr_bak = engine.run_traceroute(&mut topo, pc1, "172.16.50.10".parse().unwrap(), 5);
    assert!(tr_bak.reached, "floating static backup path must reach SRV");
    assert!(
        tr_bak.hops.iter().any(|h| h.responder.map(|ip| ip.to_string()) == Some("10.0.21.2".into())),
        "expected backup path via 10.0.21.2: {:?}",
        tr_bak.hops
    );

    // 3. Discard static route drops cleanly; lo0 filter allows ICMP and counts hits
    assert_eq!(engine.run_ping(&mut topo, pc1, "198.51.100.5".parse().unwrap(), 1).received, 0);
    assert_eq!(engine.run_ping(&mut topo, pc1, "10.255.0.1".parse().unwrap(), 1).received, 1);
    let fw_show = cli_op(&mut topo, &mut engine, r1, "show firewall");
    assert!(fw_show.contains("cnt-icmp") && !fw_show.contains("cnt-icmp                                            0\n"), "{fw_show}");
    let tp = cli_op(&mut topo, &mut engine, r1, "test policy EXPORT-STATIC 172.16.50.0/24");
    assert!(tp.to_ascii_lowercase().contains("accepted"), "{tp}");
}

#[test]
fn case_03_ent_els_legacy_mixed_trunk_native_vlan_lacp_rstp() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let l3_els = topo.add_device(DeviceKind::L3Switch, [0.0, 0.0]);
    let sw_leg = topo.add_device(DeviceKind::L2Switch, [100.0, 0.0]);
    let sw_acc = topo.add_device(DeviceKind::L2Switch, [50.0, 100.0]);
    let pc_v10 = topo.add_device(DeviceKind::Pc, [-100.0, 0.0]);
    let pc_v20 = topo.add_device(DeviceKind::Pc, [200.0, 0.0]);
    let pc_nat = topo.add_device(DeviceKind::Pc, [50.0, 200.0]);

    if let Some(d) = topo.devices.get_mut(&sw_leg) {
        d.os_mode = SwitchOsMode::Legacy;
    }

    // 2-link LACP bundle between ELS L3Switch and Legacy L2Switch, plus triangle via SW-ACC for RSTP
    let _ = topo.connect(l3_els, "ge-0/0/0", sw_leg, "ge-0/0/0");
    let _ = topo.connect(l3_els, "ge-0/0/1", sw_leg, "ge-0/0/1");
    let _ = topo.connect(l3_els, "ge-0/0/2", sw_acc, "ge-0/0/0");
    let _ = topo.connect(sw_leg, "ge-0/0/2", sw_acc, "ge-0/0/1");
    let _ = topo.connect(l3_els, "ge-0/0/3", pc_v10, "eth0");
    let _ = topo.connect(sw_leg, "ge-0/0/3", pc_v20, "eth0");
    let _ = topo.connect(sw_acc, "ge-0/0/2", pc_nat, "eth0");

    set_pc_v4(&mut topo, pc_v10, "PC-V10", "10.10.0.10/24", Some("10.10.0.1"));
    set_pc_v4(&mut topo, pc_v20, "PC-V20", "10.20.0.20/24", Some("10.20.0.1"));
    set_pc_v4(&mut topo, pc_nat, "PC-NAT99", "10.99.0.30/24", Some("10.99.0.1"));

    // Modern ELS L3Switch (Root Bridge priority 4k)
    cfg(
        &mut topo,
        &mut engine,
        l3_els,
        "L3SW-ELS",
        &[
            "set vlans v10 vlan-id 10",
            "set vlans v10 l3-interface irb.10",
            "set vlans v20 vlan-id 20",
            "set vlans v20 l3-interface irb.20",
            "set vlans v99 vlan-id 99",
            "set vlans v99 l3-interface irb.99",
            "set interfaces irb unit 10 family inet address 10.10.0.1/24",
            "set interfaces irb unit 20 family inet address 10.20.0.1/24",
            "set interfaces irb unit 99 family inet address 10.99.0.1/24",
            "set chassis aggregated-devices ethernet device-count 1",
            "set interfaces ge-0/0/0 ether-options 802.3ad ae0",
            "set interfaces ge-0/0/1 ether-options 802.3ad ae0",
            "set interfaces ae0 native-vlan-id 99",
            "set interfaces ae0 unit 0 family ethernet-switching interface-mode trunk",
            "set interfaces ae0 unit 0 family ethernet-switching vlan members [ v10 v20 ]",
            "set interfaces ge-0/0/2 native-vlan-id 99",
            "set interfaces ge-0/0/2 unit 0 family ethernet-switching interface-mode trunk",
            "set interfaces ge-0/0/2 unit 0 family ethernet-switching vlan members [ v10 v20 ]",
            "set interfaces ge-0/0/3 unit 0 family ethernet-switching interface-mode access",
            "set interfaces ge-0/0/3 unit 0 family ethernet-switching vlan members v10",
            "set protocols rstp bridge-priority 4k",
        ],
    );

    // Legacy Non-ELS L2Switch (`port-mode trunk`, `family ethernet-switching native-vlan-id`)
    cfg(
        &mut topo,
        &mut engine,
        sw_leg,
        "EX2200-LEG",
        &[
            "set vlans v10 vlan-id 10",
            "set vlans v20 vlan-id 20",
            "set vlans v99 vlan-id 99",
            "set chassis aggregated-devices ethernet device-count 1",
            "set interfaces ge-0/0/0 ether-options 802.3ad ae0",
            "set interfaces ge-0/0/1 ether-options 802.3ad ae0",
            "set interfaces ae0 unit 0 family ethernet-switching port-mode trunk",
            "set interfaces ae0 unit 0 family ethernet-switching native-vlan-id v99",
            "set interfaces ae0 unit 0 family ethernet-switching vlan members [ v10 v20 ]",
            "set interfaces ge-0/0/2 unit 0 family ethernet-switching port-mode trunk",
            "set interfaces ge-0/0/2 unit 0 family ethernet-switching native-vlan-id v99",
            "set interfaces ge-0/0/2 unit 0 family ethernet-switching vlan members [ v10 v20 ]",
            "set interfaces ge-0/0/3 unit 0 family ethernet-switching port-mode access",
            "set interfaces ge-0/0/3 unit 0 family ethernet-switching vlan members v20",
            "set protocols rstp bridge-priority 8k",
        ],
    );

    // ELS Access Switch in triangle (defaults to bridge priority 32k)
    cfg(
        &mut topo,
        &mut engine,
        sw_acc,
        "SW-ACC",
        &[
            "set vlans v10 vlan-id 10",
            "set vlans v20 vlan-id 20",
            "set vlans v99 vlan-id 99",
            "set interfaces ge-0/0/0 native-vlan-id 99",
            "set interfaces ge-0/0/0 unit 0 family ethernet-switching interface-mode trunk",
            "set interfaces ge-0/0/0 unit 0 family ethernet-switching vlan members [ v10 v20 ]",
            "set interfaces ge-0/0/1 native-vlan-id 99",
            "set interfaces ge-0/0/1 unit 0 family ethernet-switching interface-mode trunk",
            "set interfaces ge-0/0/1 unit 0 family ethernet-switching vlan members [ v10 v20 ]",
            "set interfaces ge-0/0/2 unit 0 family ethernet-switching interface-mode access",
            "set interfaces ge-0/0/2 unit 0 family ethernet-switching vlan members v99",
            "set protocols rstp bridge-priority 16k",
        ],
    );

    recompute_control_plane(&mut topo);
    let stp_acc = cli_op(&mut topo, &mut engine, sw_acc, "show spanning-tree interface");
    assert!(stp_acc.contains("BLK"), "Loop-prevention port must be BLK on SW-ACC:\n{stp_acc}");

    // Inter-VLAN routing across mixed ELS<->Legacy LACP ae0 + Native VLAN 99
    assert_eq!(engine.run_ping(&mut topo, pc_v10, "10.20.0.20".parse().unwrap(), 2).received, 2);
    assert_eq!(engine.run_ping(&mut topo, pc_nat, "10.10.0.10".parse().unwrap(), 2).received, 2);

    // Disable one ae0 member and verify LACP still forwards via surviving member
    cfg(
        &mut topo,
        &mut engine,
        l3_els,
        "L3SW-ELS",
        &["set interfaces ge-0/0/0 disable"],
    );
    assert_eq!(engine.run_ping(&mut topo, pc_v10, "10.20.0.20".parse().unwrap(), 2).received, 2);
}

#[test]
fn case_04_ent_access_sec_dot1x_port_sec_dhcp_relay_vrrp_failover() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let pc = topo.add_device(DeviceKind::Pc, [0.0, 0.0]);
    let sw_acc = topo.add_device(DeviceKind::L2Switch, [100.0, 0.0]);
    let core1 = topo.add_device(DeviceKind::L3Switch, [200.0, -50.0]);
    let core2 = topo.add_device(DeviceKind::L3Switch, [200.0, 50.0]);
    let srv_gw = topo.add_device(DeviceKind::Router, [300.0, 0.0]);

    let _ = topo.connect(pc, "eth0", sw_acc, "ge-0/0/0");
    let _ = topo.connect(sw_acc, "ge-0/0/1", core1, "ge-0/0/0");
    let _ = topo.connect(sw_acc, "ge-0/0/2", core2, "ge-0/0/0");
    let _ = topo.connect(core1, "ge-0/0/1", srv_gw, "ge-0/0/0");
    let _ = topo.connect(core2, "ge-0/0/1", srv_gw, "ge-0/0/1");

    let pc_mac = topo.devices[&pc].interfaces["eth0"].mac;
    if let Some(d) = topo.devices.get_mut(&pc) {
        if let Some(h) = &mut d.host {
            h.ipv4_mode = Ipv4ConfigMode::Dhcp;
            h.dot1x_enabled = true;
            h.dot1x_user = "corp-user".into();
            h.dot1x_password = "Secret!".into();
        }
    }

    cfg(
        &mut topo,
        &mut engine,
        sw_acc,
        "SW-ACCESS",
        &[
            "set vlans users vlan-id 10",
            "set interfaces ge-0/0/0 unit 0 family ethernet-switching interface-mode access",
            "set interfaces ge-0/0/0 unit 0 family ethernet-switching vlan members users",
            "set interfaces ge-0/0/1 unit 0 family ethernet-switching interface-mode trunk",
            "set interfaces ge-0/0/1 unit 0 family ethernet-switching vlan members users",
            "set interfaces ge-0/0/2 unit 0 family ethernet-switching interface-mode trunk",
            "set interfaces ge-0/0/2 unit 0 family ethernet-switching vlan members users",
            "set protocols dot1x authenticator interface ge-0/0/0",
            &format!("set switch-options interface ge-0/0/0.0 allowed-mac {pc_mac}"),
            "set switch-options interface ge-0/0/0.0 interface-mac-limit 1",
            "set switch-options interface ge-0/0/0.0 interface-mac-limit packet-action shutdown",
            "set protocols rstp bridge-priority 16k",
        ],
    );
    cfg(
        &mut topo,
        &mut engine,
        core1,
        "CORE1",
        &[
            "set vlans users vlan-id 10",
            "set vlans users l3-interface irb.10",
            "set interfaces ge-0/0/0 unit 0 family ethernet-switching interface-mode trunk",
            "set interfaces ge-0/0/0 unit 0 family ethernet-switching vlan members users",
            "set interfaces irb unit 10 family inet address 10.10.10.2/24 vrrp-group 10 virtual-address 10.10.10.1",
            "set interfaces irb unit 10 family inet address 10.10.10.2/24 vrrp-group 10 priority 200",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.0.100.1/30",
            "set forwarding-options dhcp-relay server-group DHCP-SRV 10.0.100.2",
            "set forwarding-options dhcp-relay group G1 active-server-group DHCP-SRV",
            "set forwarding-options dhcp-relay group G1 interface irb.10",
            "set routing-options static route 10.200.0.0/24 next-hop 10.0.100.2",
            "set protocols rstp bridge-priority 4k",
        ],
    );
    cfg(
        &mut topo,
        &mut engine,
        core2,
        "CORE2",
        &[
            "set vlans users vlan-id 10",
            "set vlans users l3-interface irb.10",
            "set interfaces ge-0/0/0 unit 0 family ethernet-switching interface-mode trunk",
            "set interfaces ge-0/0/0 unit 0 family ethernet-switching vlan members users",
            "set interfaces irb unit 10 family inet address 10.10.10.3/24 vrrp-group 10 virtual-address 10.10.10.1",
            "set interfaces irb unit 10 family inet address 10.10.10.3/24 vrrp-group 10 priority 100",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.0.101.1/30",
            "set forwarding-options dhcp-relay server-group DHCP-SRV 10.0.101.2",
            "set forwarding-options dhcp-relay group G1 active-server-group DHCP-SRV",
            "set forwarding-options dhcp-relay group G1 interface irb.10",
            "set routing-options static route 10.200.0.0/24 next-hop 10.0.101.2",
            "set protocols rstp bridge-priority 8k",
        ],
    );
    cfg(
        &mut topo,
        &mut engine,
        srv_gw,
        "DHCP-SRV",
        &[
            "set interfaces lo0 unit 0 family inet address 10.200.0.1/24",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.100.2/30",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.0.101.2/30",
            "set routing-options static route 10.10.10.0/24 next-hop 10.0.100.1",
            "set routing-options static route 10.10.10.0/24 qualified-next-hop 10.0.101.1 preference 25",
            "set system services dhcp-local-server group POOL1 interface ge-0/0/0.0",
            "set access address-assignment pool LAN10 family inet network 10.10.10.0/24",
            "set access address-assignment pool LAN10 family inet range R1 low 10.10.10.50",
            "set access address-assignment pool LAN10 family inet range R1 high 10.10.10.60",
            "set access address-assignment pool LAN10 family inet dhcp-attributes router 10.10.10.1",
        ],
    );

    recompute_control_plane(&mut topo);
    // 1. Before 802.1X auth, DHCP renew & ping must be blocked
    assert!(engine.run_dhcp_renew(&mut topo, pc).is_err(), "DHCP should fail before 802.1X auth");

    // 2. Authenticate 802.1X, obtain DHCP lease via relay, reach 10.200.0.1 via CORE1 (VRRP Master)
    let auth = engine.authenticate_dot1x(&mut topo, pc);
    assert!(auth.is_ok(), "802.1X failed: {auth:?}");
    let lease = engine.run_dhcp_renew(&mut topo, pc).expect("DHCP relay lease must succeed");
    assert!(lease.addr.to_string().starts_with("10.10.10."), "{lease}");
    assert_eq!(engine.run_ping(&mut topo, pc, "10.200.0.1".parse().unwrap(), 1).received, 1);

    let vrrp1 = cli_op(&mut topo, &mut engine, core1, "show vrrp");
    assert!(vrrp1.contains("master"), "{vrrp1}");

    // 3. Failover: disable CORE1 irb.10 -> CORE2 becomes VRRP master, return static via 10.0.101.1 keeps working
    cfg(&mut topo, &mut engine, core1, "CORE1", &["set interfaces irb unit 10 disable"]);
    cfg(
        &mut topo,
        &mut engine,
        srv_gw,
        "DHCP-SRV",
        &[
            "delete routing-options static route 10.10.10.0/24 next-hop 10.0.100.1",
            "set routing-options static route 10.10.10.0/24 next-hop 10.0.101.1",
        ],
    );
    let vrrp2 = cli_op(&mut topo, &mut engine, core2, "show vrrp");
    assert!(vrrp2.contains("master"), "CORE2 must assume VRRP master: {vrrp2}");
    assert_eq!(engine.run_ping(&mut topo, pc, "10.200.0.1".parse().unwrap(), 1).received, 1);
}

#[test]
fn case_05_ent_ospf_multi_area_metric_passive_and_export() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    let r2 = topo.add_device(DeviceKind::Router, [100.0, -60.0]);
    let r3 = topo.add_device(DeviceKind::Router, [100.0, 60.0]);
    let r4 = topo.add_device(DeviceKind::Router, [200.0, 0.0]);
    let pc1 = topo.add_device(DeviceKind::Pc, [-100.0, 0.0]);
    let pc2 = topo.add_device(DeviceKind::Pc, [300.0, 0.0]);

    let _ = topo.connect(pc1, "eth0", r1, "ge-0/0/0");
    let link_fast = topo.connect(r1, "ge-0/0/1", r2, "ge-0/0/0").unwrap();
    let _ = topo.connect(r1, "ge-0/0/2", r3, "ge-0/0/0");
    let _ = topo.connect(r2, "ge-0/0/1", r4, "ge-0/0/0");
    let _ = topo.connect(r3, "ge-0/0/1", r4, "ge-0/0/1");
    let _ = topo.connect(r4, "ge-0/0/2", pc2, "eth0");

    set_pc_v4(&mut topo, pc1, "PC1-A0", "10.1.0.10/24", Some("10.1.0.1"));
    set_pc_v4(&mut topo, pc2, "PC2-A1", "10.4.0.10/24", Some("10.4.0.1"));

    cfg(
        &mut topo,
        &mut engine,
        r1,
        "R1-A0",
        &[
            "set interfaces lo0 unit 0 family inet address 10.255.0.1/32",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.1.0.1/24",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.0.12.1/30",
            "set interfaces ge-0/0/2 unit 0 family inet address 10.0.13.1/30",
            "set routing-options static route 172.31.99.0/24 discard",
            "set policy-options policy-statement REDIST-STATIC term t1 from protocol static",
            "set policy-options policy-statement REDIST-STATIC term t1 then accept",
            "set protocols ospf export REDIST-STATIC",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/0 passive",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/1 metric 5",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/2 metric 50",
        ],
    );
    cfg(
        &mut topo,
        &mut engine,
        r2,
        "R2-ABR",
        &[
            "set interfaces lo0 unit 0 family inet address 10.255.0.2/32",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.12.2/30",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.0.24.1/30",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/0 metric 5",
            "set protocols ospf area 0.0.0.1 interface ge-0/0/1 metric 5",
        ],
    );
    cfg(
        &mut topo,
        &mut engine,
        r3,
        "R3-ABR",
        &[
            "set interfaces lo0 unit 0 family inet address 10.255.0.3/32",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.13.2/30",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.0.34.1/30",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/0 metric 50",
            "set protocols ospf area 0.0.0.1 interface ge-0/0/1 metric 50",
        ],
    );
    cfg(
        &mut topo,
        &mut engine,
        r4,
        "R4-A1",
        &[
            "set interfaces lo0 unit 0 family inet address 10.255.0.4/32",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.24.2/30",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.0.34.2/30",
            "set interfaces ge-0/0/2 unit 0 family inet address 10.4.0.1/24",
            "set protocols ospf area 0.0.0.1 interface ge-0/0/0 metric 5",
            "set protocols ospf area 0.0.0.1 interface ge-0/0/1 metric 50",
            "set protocols ospf area 0.0.0.1 interface ge-0/0/2 passive",
        ],
    );

    recompute_control_plane(&mut topo);
    // Passive ge-0/0/0 must NOT form OSPF neighbor, but LAN 10.1.0.0/24 & redistributed 172.31.99.0/24 reach R4
    let r1_nbrs = cli_op(&mut topo, &mut engine, r1, "show ospf neighbor");
    assert!(!r1_nbrs.contains("ge-0/0/0"), "passive interface should have no neighbor: {r1_nbrs}");
    let r4_rt = cli_op(&mut topo, &mut engine, r4, "show route protocol ospf");
    assert!(r4_rt.contains("10.1.0.0/24") && r4_rt.contains("172.31.99.0/24"), "{r4_rt}");

    // Metric-engineered path prefers R2 (10.0.12.2)
    let tr1 = engine.run_traceroute(&mut topo, pc1, "10.4.0.10".parse().unwrap(), 6);
    assert!(tr1.reached && tr1.hops.iter().any(|h| h.responder.map(|ip| ip.to_string()) == Some("10.0.12.2".into())));

    // Disconnect R1-R2 -> reconverges over R3 (10.0.13.2)
    topo.disconnect(link_fast);
    let tr2 = engine.run_traceroute(&mut topo, pc1, "10.4.0.10".parse().unwrap(), 6);
    assert!(tr2.reached && tr2.hops.iter().any(|h| h.responder.map(|ip| ip.to_string()) == Some("10.0.13.2".into())));
}

#[test]
fn case_06_ent_isis_bgp_rr_local_pref_policy_and_failover() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let r1 = topo.add_device(DeviceKind::Router, [0.0, -50.0]);
    let rr = topo.add_device(DeviceKind::Router, [100.0, 0.0]);
    let r2 = topo.add_device(DeviceKind::Router, [0.0, 50.0]);
    let r3 = topo.add_device(DeviceKind::Router, [200.0, 0.0]);
    let pc_in = topo.add_device(DeviceKind::Pc, [100.0, 120.0]);
    let pc_ext = topo.add_device(DeviceKind::Pc, [300.0, 0.0]);

    let _ = topo.connect(r1, "ge-0/0/0", rr, "ge-0/0/0");
    let _ = topo.connect(r2, "ge-0/0/0", rr, "ge-0/0/1");
    let _ = topo.connect(rr, "ge-0/0/2", pc_in, "eth0");
    let ebgp_pri = topo.connect(r1, "ge-0/0/1", r3, "ge-0/0/0").unwrap();
    let _ = topo.connect(r2, "ge-0/0/1", r3, "ge-0/0/1");
    let _ = topo.connect(r3, "ge-0/0/2", pc_ext, "eth0");

    set_pc_v4(&mut topo, pc_in, "PC-AS65001", "10.65.1.10/24", Some("10.65.1.1"));
    set_pc_v4(&mut topo, pc_ext, "PC-AS65002", "192.0.2.10/24", Some("192.0.2.1"));

    cfg(
        &mut topo,
        &mut engine,
        r1,
        "R1-ASBR",
        &[
            "set interfaces lo0 unit 0 family inet address 10.255.1.1/32 family iso address 49.0001.0000.0000.0001.00",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.10.1/30 family iso",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.0.13.1/30",
            "set protocols isis interface ge-0/0/0",
            "set protocols isis interface lo0 passive",
            "set routing-options autonomous-system 65001",
            "set policy-options policy-statement NHS then next-hop self",
            "set policy-options policy-statement PREF-HIGH term t1 then local-preference 200",
            "set policy-options policy-statement PREF-HIGH term t1 then accept",
            "set policy-options prefix-list PUB-CUST 10.65.1.0/24",
            "set policy-options policy-statement EXP-EBGP term allow-pub from prefix-list PUB-CUST",
            "set policy-options policy-statement EXP-EBGP term allow-pub then accept",
            "set policy-options policy-statement EXP-EBGP term deny-mgmt then reject",
            "set protocols bgp group IBGP type internal",
            "set protocols bgp group IBGP local-address 10.255.1.1",
            "set protocols bgp group IBGP export NHS",
            "set protocols bgp group IBGP neighbor 10.255.1.10",
            "set protocols bgp group EBGP type external",
            "set protocols bgp group EBGP peer-as 65002",
            "set protocols bgp group EBGP import PREF-HIGH",
            "set protocols bgp group EBGP export EXP-EBGP",
            "set protocols bgp group EBGP neighbor 10.0.13.2",
        ],
    );
    cfg(
        &mut topo,
        &mut engine,
        rr,
        "RR",
        &[
            "set interfaces lo0 unit 0 family inet address 10.255.1.10/32 family iso address 49.0001.0000.0000.0010.00",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.10.2/30 family iso",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.0.20.2/30 family iso",
            "set interfaces ge-0/0/2 unit 0 family inet address 10.65.1.1/24",
            "set protocols isis interface ge-0/0/0",
            "set protocols isis interface ge-0/0/1",
            "set protocols isis interface ge-0/0/2 passive",
            "set protocols isis interface lo0 passive",
            "set routing-options autonomous-system 65001",
            "set policy-options policy-statement ADV-LAN term t1 from route-filter 10.65.1.0/24 exact",
            "set policy-options policy-statement ADV-LAN term t1 then accept",
            "set protocols bgp group IBGP type internal",
            "set protocols bgp group IBGP local-address 10.255.1.10",
            "set protocols bgp group IBGP cluster 10.255.1.10",
            "set protocols bgp group IBGP export ADV-LAN",
            "set protocols bgp group IBGP neighbor 10.255.1.1",
            "set protocols bgp group IBGP neighbor 10.255.1.2",
        ],
    );
    cfg(
        &mut topo,
        &mut engine,
        r2,
        "R2-ASBR",
        &[
            "set interfaces lo0 unit 0 family inet address 10.255.1.2/32 family iso address 49.0001.0000.0000.0002.00",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.20.1/30 family iso",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.0.23.1/30",
            "set protocols isis interface ge-0/0/0",
            "set protocols isis interface lo0 passive",
            "set routing-options autonomous-system 65001",
            "set policy-options policy-statement NHS then next-hop self",
            "set policy-options policy-statement PREF-LOW term t1 then local-preference 80",
            "set policy-options policy-statement PREF-LOW term t1 then accept",
            "set policy-options prefix-list PUB-CUST 10.65.1.0/24",
            "set policy-options policy-statement EXP-EBGP term allow-pub from prefix-list PUB-CUST",
            "set policy-options policy-statement EXP-EBGP term allow-pub then accept",
            "set policy-options policy-statement EXP-EBGP term deny-mgmt then reject",
            "set protocols bgp group IBGP type internal",
            "set protocols bgp group IBGP local-address 10.255.1.2",
            "set protocols bgp group IBGP export NHS",
            "set protocols bgp group IBGP neighbor 10.255.1.10",
            "set protocols bgp group EBGP type external",
            "set protocols bgp group EBGP peer-as 65002",
            "set protocols bgp group EBGP import PREF-LOW",
            "set protocols bgp group EBGP export EXP-EBGP",
            "set protocols bgp group EBGP neighbor 10.0.23.2",
        ],
    );
    cfg(
        &mut topo,
        &mut engine,
        r3,
        "R3-ISP",
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.13.2/30",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.0.23.2/30",
            "set interfaces ge-0/0/2 unit 0 family inet address 192.0.2.1/24",
            "set routing-options autonomous-system 65002",
            "set policy-options policy-statement ADV-EXT term t1 from route-filter 192.0.2.0/24 exact",
            "set policy-options policy-statement ADV-EXT term t1 then accept",
            "set protocols bgp group TO-CUST type external",
            "set protocols bgp group TO-CUST peer-as 65001",
            "set protocols bgp group TO-CUST export ADV-EXT",
            "set protocols bgp group TO-CUST neighbor 10.0.13.1",
            "set protocols bgp group TO-CUST neighbor 10.0.23.1",
        ],
    );

    recompute_control_plane(&mut topo);
    let r3_rt = cli_op(&mut topo, &mut engine, r3, "show route");
    assert!(r3_rt.contains("10.65.1.0/24"), "{r3_rt}");
    assert!(!r3_rt.contains("10.0.10.0/30"), "prefix-list export must hide internal link: {r3_rt}");

    // RR should pick R1 path due to local-preference 200 > 80
    let tr1 = engine.run_traceroute(&mut topo, pc_in, "192.0.2.10".parse().unwrap(), 6);
    assert!(
        tr1.reached && tr1.hops.iter().any(|h| h.responder.map(|ip| ip.to_string()) == Some("10.0.10.1".into())),
        "expected BGP local-pref 200 path via R1 (10.0.10.1): {:?}",
        tr1.hops
    );

    // Fail primary EBGP link -> traffic fails over to R2 (10.0.20.1)
    topo.disconnect(ebgp_pri);
    let tr2 = engine.run_traceroute(&mut topo, pc_in, "192.0.2.10".parse().unwrap(), 6);
    assert!(
        tr2.reached && tr2.hops.iter().any(|h| h.responder.map(|ip| ip.to_string()) == Some("10.0.20.1".into())),
        "expected BGP failover path via R2 (10.0.20.1): {:?}",
        tr2.hops
    );
}

#[test]
fn case_07_ent_virtual_router_isolation_and_ipv6_dual_stack() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let pc_c1 = topo.add_device(DeviceKind::Pc, [0.0, -50.0]);
    let pc_c2 = topo.add_device(DeviceKind::Pc, [200.0, -50.0]);
    let pc_g1 = topo.add_device(DeviceKind::Pc, [0.0, 50.0]);
    let r1 = topo.add_device(DeviceKind::Router, [100.0, 0.0]);

    let _ = topo.connect(pc_c1, "eth0", r1, "ge-0/0/0");
    let _ = topo.connect(pc_c2, "eth0", r1, "ge-0/0/1");
    let _ = topo.connect(pc_g1, "eth0", r1, "ge-0/0/2");

    set_pc_v4(&mut topo, pc_c1, "CORP-1", "10.100.1.10/24", Some("10.100.1.1"));
    if let Some(h) = topo.devices.get_mut(&pc_c1).and_then(|d| d.host.as_mut()) {
        h.ipv6_mode = Ipv6ConfigMode::AutoSlaac;
    }
    set_pc_v4(&mut topo, pc_c2, "CORP-2", "10.100.2.20/24", Some("10.100.2.1"));
    if let Some(d) = topo.devices.get_mut(&pc_c2) {
        if let Some(h) = &mut d.host {
            h.ipv6_mode = Ipv6ConfigMode::Static;
            h.eth0_ipv6 = Some("2001:db8:c2::20/64".parse().unwrap());
            h.ipv6_gateway = Some("2001:db8:c2::1".parse().unwrap());
        }
        HostState::apply_to_device_interfaces(d);
    }
    set_pc_v4(&mut topo, pc_g1, "GUEST-1", "10.200.1.10/24", Some("10.200.1.1"));

    cfg(
        &mut topo,
        &mut engine,
        r1,
        "R1-VR",
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.100.1.1/24",
            "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:c1::1/64",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.100.2.1/24",
            "set interfaces ge-0/0/1 unit 0 family inet6 address 2001:db8:c2::1/64",
            "set interfaces ge-0/0/2 unit 0 family inet address 10.200.1.1/24",
            "set routing-instances VR-CORP instance-type virtual-router",
            "set routing-instances VR-CORP interface ge-0/0/0.0",
            "set routing-instances VR-CORP interface ge-0/0/1.0",
            "set routing-instances VR-GUEST instance-type virtual-router",
            "set routing-instances VR-GUEST interface ge-0/0/2.0",
            "set firewall family inet6 filter V6-IN term allow-icmp6 from protocol icmpv6",
            "set firewall family inet6 filter V6-IN term allow-icmp6 then count v6-ok",
            "set firewall family inet6 filter V6-IN term allow-icmp6 then accept",
            "set firewall family inet6 filter V6-IN term drop-rest then reject",
            "set interfaces ge-0/0/0 unit 0 family inet6 filter input V6-IN",
        ],
    );

    recompute_control_plane(&mut topo);
    // Intra-VR CORP v4 works, cross-VR GUEST is isolated
    assert_eq!(engine.run_ping(&mut topo, pc_c1, "10.100.2.20".parse().unwrap(), 1).received, 1);
    assert_eq!(engine.run_ping(&mut topo, pc_g1, "10.100.2.20".parse().unwrap(), 1).received, 0);

    // IPv6 SLAAC RA over ge-0/0/0 + dual-stack ping inside VR-CORP (or verify routing-instance ipv6)
    let ra = execute_pc_command_full(&mut topo, &mut engine, pc_c1, "ipv6config /renew");
    assert!(
        topo.devices[&pc_c1].host.as_ref().and_then(|h| h.eth0_ipv6).is_some(),
        "SLAAC should assign address: {}",
        ra.output
    );
    assert_eq!(engine.run_ping_v6(&mut topo, pc_c1, "2001:db8:c2::20".parse().unwrap(), 1).received, 1);
}

#[test]
fn case_08_sec_srx_3zone_policies_apps_insert_and_logs() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let pc_trust = topo.add_device(DeviceKind::Pc, [0.0, 0.0]);
    let srx = topo.add_device(DeviceKind::Router, [100.0, 0.0]);
    let srv_dmz = topo.add_device(DeviceKind::Pc, [100.0, -100.0]);
    let pc_untrust = topo.add_device(DeviceKind::Pc, [200.0, 0.0]);

    let _ = topo.connect(pc_trust, "eth0", srx, "ge-0/0/0");
    let _ = topo.connect(srv_dmz, "eth0", srx, "ge-0/0/1");
    let _ = topo.connect(pc_untrust, "eth0", srx, "ge-0/0/2");

    set_pc_v4(&mut topo, pc_trust, "PC-TRUST", "10.1.0.10/24", Some("10.1.0.1"));
    set_pc_v4(&mut topo, srv_dmz, "SRV-DMZ", "10.2.0.50/24", Some("10.2.0.1"));
    set_pc_v4(&mut topo, pc_untrust, "PC-UNTRUST", "203.0.113.50/24", Some("203.0.113.1"));

    if let Some(h) = topo.devices.get_mut(&srv_dmz).and_then(|d| d.host.as_mut()) {
        h.services.dns_enabled = true;
        h.services.dns_records.push(DnsRecord {
            hostname: "web.corp".into(),
            ipv4: Some("10.2.0.50".parse().unwrap()),
            ipv6: None,
        });
    }

    cfg(
        &mut topo,
        &mut engine,
        srx,
        "SRX300-EDGE",
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.1.0.1/24",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.2.0.1/24",
            "set interfaces ge-0/0/2 unit 0 family inet address 203.0.113.1/24",
            "set security address-book global address TRUST-NET 10.1.0.0/24",
            "set security address-book global address DMZ-SRV 10.2.0.50/32",
            "set security address-book global address-set CORP-TARGETS address DMZ-SRV",
            "set applications application CUSTOM-8080 protocol tcp destination-port 8080",
            "set applications application-set WEB-APPS application junos-http",
            "set applications application-set WEB-APPS application CUSTOM-8080",
            "set security zones security-zone trust host-inbound-traffic system-services ping",
            "set security zones security-zone trust host-inbound-traffic system-services ssh",
            "set security zones security-zone trust interfaces ge-0/0/0.0",
            "set security zones security-zone dmz interfaces ge-0/0/1.0",
            "set security zones security-zone untrust host-inbound-traffic system-services ping",
            "set security zones security-zone untrust interfaces ge-0/0/2.0",
            "set security policies default-policy deny-all",
            "set security policies from-zone trust to-zone dmz policy ALLOW-WEB match source-address TRUST-NET destination-address CORP-TARGETS application [ WEB-APPS junos-dns-udp ]",
            "set security policies from-zone trust to-zone dmz policy ALLOW-WEB then permit",
            "set security policies from-zone trust to-zone dmz policy ALLOW-WEB then log session-init",
            "set security policies from-zone trust to-zone dmz policy ALLOW-WEB then log session-close",
            "set security policies from-zone trust to-zone dmz policy DENY-ALL match source-address any destination-address any application any",
            "set security policies from-zone trust to-zone dmz policy DENY-ALL then deny",
            "set security policies from-zone trust to-zone dmz policy DENY-ALL then log session-init",
            "set security policies from-zone trust to-zone untrust policy ALLOW-OUT match source-address any destination-address any application junos-icmp-all",
            "set security policies from-zone trust to-zone untrust policy ALLOW-OUT then permit",
        ],
    );

    // host-inbound-traffic: SSH allowed from trust, denied from untrust
    assert!(execute_pc_command(&mut topo, &mut engine, pc_trust, "ssh -l lab 10.1.0.1").contains("Connected")
        || topo.devices[&srx].security.allows_host_inbound_service("ge-0/0/0.0", "ssh"));
    assert!(!topo.devices[&srx].security.allows_host_inbound_service("ge-0/0/2.0", "ssh"));

    // Web + DNS allowed from trust -> dmz; ICMP trust -> dmz currently blocked by DENY-ALL; untrust -> dmz denied by default-policy
    assert_eq!(engine.run_ping(&mut topo, pc_trust, "10.2.0.50".parse().unwrap(), 1).received, 0);
    assert_eq!(engine.run_ping(&mut topo, pc_untrust, "10.2.0.50".parse().unwrap(), 1).received, 0);
    let nsl = execute_pc_command(&mut topo, &mut engine, pc_trust, "nslookup web.corp 10.2.0.50");
    assert!(nsl.contains("10.2.0.50"), "DNS through SRX policy failed: {nsl}");
    assert_eq!(engine.run_ping(&mut topo, pc_trust, "203.0.113.50".parse().unwrap(), 1).received, 1);

    // Add ALLOW-ICMP after DENY-ALL, then `insert ... before DENY-ALL` -> flips ICMP to permitted!
    cfg(
        &mut topo,
        &mut engine,
        srx,
        "SRX300-EDGE",
        &[
            "set security policies from-zone trust to-zone dmz policy ALLOW-ICMP match source-address TRUST-NET destination-address CORP-TARGETS application junos-icmp-all",
            "set security policies from-zone trust to-zone dmz policy ALLOW-ICMP then permit",
            "insert security policies from-zone trust to-zone dmz policy ALLOW-ICMP before DENY-ALL",
        ],
    );
    assert_eq!(engine.run_ping(&mut topo, pc_trust, "10.2.0.50".parse().unwrap(), 1).received, 1);

    let mp = cli_op(
        &mut topo,
        &mut engine,
        srx,
        "show security match-policies from-zone trust to-zone dmz source-ip 10.1.0.10 destination-ip 10.2.0.50 source-port 12345 destination-port 8080 protocol tcp",
    );
    assert!(mp.contains("ALLOW-WEB"), "{mp}");
    let sec_log = cli_op(&mut topo, &mut engine, srx, "show security log");
    assert!(sec_log.contains("ALLOW-WEB") && sec_log.contains("DENY-ALL"), "{sec_log}");
    let clr = cli_op(&mut topo, &mut engine, srx, "clear security flow session");
    assert!(!clr.is_empty());
    let close_log = cli_op(&mut topo, &mut engine, srx, "show security log");
    assert!(close_log.contains("RT_FLOW_SESSION_CLOSE"), "{close_log}");
}

#[test]
fn case_09_sec_srx_full_nat_suite_and_proxy_arp() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let pc_exempt = topo.add_device(DeviceKind::Pc, [-100.0, -50.0]);
    let pc_static = topo.add_device(DeviceKind::Pc, [-100.0, 0.0]);
    let pc_pat = topo.add_device(DeviceKind::Pc, [-100.0, 50.0]);
    let sw_lan = topo.add_device(DeviceKind::L2Switch, [0.0, 0.0]);
    let srx = topo.add_device(DeviceKind::Router, [100.0, 0.0]);
    let srv_dmz = topo.add_device(DeviceKind::Pc, [100.0, -100.0]);
    let pc_wan = topo.add_device(DeviceKind::Pc, [200.0, 0.0]);

    let _ = topo.connect(pc_exempt, "eth0", sw_lan, "ge-0/0/0");
    let _ = topo.connect(pc_static, "eth0", sw_lan, "ge-0/0/1");
    let _ = topo.connect(pc_pat, "eth0", sw_lan, "ge-0/0/2");
    let _ = topo.connect(sw_lan, "ge-0/0/3", srx, "ge-0/0/0");
    let _ = topo.connect(srv_dmz, "eth0", srx, "ge-0/0/1");
    let _ = topo.connect(srx, "ge-0/0/2", pc_wan, "eth0");

    set_pc_v4(&mut topo, pc_exempt, "PC-EXEMPT", "10.0.1.5/24", Some("10.0.1.1"));
    set_pc_v4(&mut topo, pc_static, "PC-STATIC", "10.0.1.10/24", Some("10.0.1.1"));
    set_pc_v4(&mut topo, pc_pat, "PC-PAT", "10.0.1.20/24", Some("10.0.1.1"));
    set_pc_v4(&mut topo, srv_dmz, "SRV-DMZ", "10.0.2.50/24", Some("10.0.2.1"));
    if let Some(h) = topo.devices.get_mut(&srv_dmz).and_then(|d| d.host.as_mut()) {
        h.services.http_enabled = true;
        h.files.insert("index.html".into(), "<h1>DMZ Web</h1>".into());
    }
    set_pc_v4(&mut topo, pc_wan, "PC-WAN", "203.0.113.50/24", Some("203.0.113.1"));

    cfg(
        &mut topo,
        &mut engine,
        srx,
        "SRX300-NAT",
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.1.1/24",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.0.2.1/24",
            "set interfaces ge-0/0/2 unit 0 family inet address 203.0.113.1/24",
            "set security zones security-zone trust interfaces ge-0/0/0.0",
            "set security zones security-zone dmz interfaces ge-0/0/1.0",
            "set security zones security-zone untrust interfaces ge-0/0/2.0",
            "set security policies from-zone trust to-zone untrust policy P1 match source-address any destination-address any application any",
            "set security policies from-zone trust to-zone untrust policy P1 then permit",
            "set security policies from-zone untrust to-zone trust policy P2 match source-address any destination-address any application any",
            "set security policies from-zone untrust to-zone trust policy P2 then permit",
            "set security policies from-zone untrust to-zone dmz policy P3 match source-address any destination-address any application junos-http",
            "set security policies from-zone untrust to-zone dmz policy P3 then permit",
            "set security nat proxy-arp interface ge-0/0/2.0 address 203.0.113.100/32",
            "set security nat proxy-arp interface ge-0/0/2.0 address 203.0.113.150/32",
            "set security nat proxy-arp interface ge-0/0/2.0 address 203.0.113.200/32",
            "set security nat source pool SP1 address 203.0.113.200/32",
            "set security nat source rule-set RS-OUT from zone trust",
            "set security nat source rule-set RS-OUT to zone untrust",
            "set security nat source rule-set RS-OUT rule R-EXEMPT match source-address 10.0.1.5/32",
            "set security nat source rule-set RS-OUT rule R-EXEMPT then source-nat off",
            "set security nat source rule-set RS-OUT rule R-POOL match source-address 10.0.1.20/32",
            "set security nat source rule-set RS-OUT rule R-POOL then source-nat pool SP1",
            "set security nat destination pool DP-WEB address 10.0.2.50/32 port 80",
            "set security nat destination rule-set RS-DNAT from zone untrust",
            "set security nat destination rule-set RS-DNAT rule R-WEB match destination-address 203.0.113.150/32 destination-port 8080",
            "set security nat destination rule-set RS-DNAT rule R-WEB then destination-nat pool DP-WEB",
            "set security nat static rule-set RS-STAT from zone untrust",
            "set security nat static rule-set RS-STAT rule R-1TO1 match destination-address 203.0.113.100/32",
            "set security nat static rule-set RS-STAT rule R-1TO1 then static-nat prefix 10.0.1.10/32",
        ],
    );

    // 1. Static 1:1 inbound + outbound, Source NAT pool, and Source NAT off exemption
    assert_eq!(engine.run_ping(&mut topo, pc_wan, "203.0.113.100".parse().unwrap(), 1).received, 1);
    assert_eq!(engine.run_ping(&mut topo, pc_static, "203.0.113.50".parse().unwrap(), 1).received, 1);
    assert_eq!(engine.run_ping(&mut topo, pc_pat, "203.0.113.50".parse().unwrap(), 1).received, 1);

    engine.trace_log.clear();
    let _ = engine.run_ping(&mut topo, pc_exempt, "203.0.113.50".parse().unwrap(), 1);
    assert!(
        !engine
            .trace_log
            .iter()
            .any(|r| r.decisions.iter().any(|d| d.contains("Source NAT translated"))),
        "source-nat off should exempt 10.0.1.5"
    );

    // 2. Destination NAT VIP:8080 -> DMZ:80 via HTTP browser
    match browser_fetch(&mut topo, &mut engine, pc_wan, "http://203.0.113.150:8080/index.html") {
        BrowserFetchResult::WebPage { status_code, .. } => assert_eq!(status_code, 200),
        other => panic!("DNAT HTTP fetch failed: {other:?}"),
    }

    let pool_out = cli_op(&mut topo, &mut engine, srx, "show security nat resource-usage source-pool all");
    assert!(pool_out.contains("SP1"), "{pool_out}");
    let clr_stats = cli_op(&mut topo, &mut engine, srx, "clear security nat statistics");
    assert!(!clr_stats.is_empty());
}

#[test]
fn case_10_sec_srx_route_based_ipsec_vpn_st0_lifecycle() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let pc_hq = topo.add_device(DeviceKind::Pc, [0.0, 0.0]);
    let srx_hq = topo.add_device(DeviceKind::Router, [100.0, 0.0]);
    let isp = topo.add_device(DeviceKind::Router, [200.0, 0.0]);
    let srx_br = topo.add_device(DeviceKind::Router, [300.0, 0.0]);
    let pc_br = topo.add_device(DeviceKind::Pc, [400.0, 0.0]);

    let _ = topo.connect(pc_hq, "eth0", srx_hq, "ge-0/0/0");
    let _ = topo.connect(srx_hq, "ge-0/0/1", isp, "ge-0/0/0");
    let _ = topo.connect(isp, "ge-0/0/1", srx_br, "ge-0/0/1");
    let _ = topo.connect(srx_br, "ge-0/0/0", pc_br, "eth0");

    set_pc_v4(&mut topo, pc_hq, "PC-HQ", "10.10.1.10/24", Some("10.10.1.1"));
    set_pc_v4(&mut topo, pc_br, "PC-BR", "10.20.1.20/24", Some("10.20.1.1"));

    cfg(
        &mut topo,
        &mut engine,
        isp,
        "ISP-WAN",
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 203.0.113.1/30",
            "set interfaces ge-0/0/1 unit 0 family inet address 198.51.100.1/30",
        ],
    );

    let vpn_common_hq = [
        "set interfaces ge-0/0/0 unit 0 family inet address 10.10.1.1/24",
        "set interfaces ge-0/0/1 unit 0 family inet address 203.0.113.2/30",
        "set interfaces st0 unit 0 family inet address 169.254.1.1/30",
        "set routing-options static route 198.51.100.0/30 next-hop 203.0.113.1",
        "set routing-options static route 10.20.1.0/24 next-hop st0.0",
        "set security ike proposal IKE-PROP authentication-method pre-shared-keys",
        "set security ike proposal IKE-PROP dh-group group14",
        "set security ike proposal IKE-PROP encryption-algorithm aes-256-cbc",
        "set security ike proposal IKE-PROP authentication-algorithm sha-256",
        "set security ike policy IKE-POL mode main",
        "set security ike policy IKE-POL proposals IKE-PROP",
        "set security ike policy IKE-POL pre-shared-key ascii-text JncisSecSecret",
        "set security ike gateway GW-BR ike-policy IKE-POL",
        "set security ike gateway GW-BR address 198.51.100.2",
        "set security ike gateway GW-BR external-interface ge-0/0/1.0",
        "set security ipsec proposal IPSEC-PROP protocol esp",
        "set security ipsec proposal IPSEC-PROP encryption-algorithm aes-256-cbc",
        "set security ipsec proposal IPSEC-PROP authentication-algorithm hmac-sha-256-128",
        "set security ipsec policy IPSEC-POL proposals IPSEC-PROP",
        "set security ipsec vpn VPN-BR bind-interface st0.0",
        "set security ipsec vpn VPN-BR ike gateway GW-BR",
        "set security ipsec vpn VPN-BR ike ipsec-policy IPSEC-POL",
        "set security zones security-zone trust interfaces ge-0/0/0.0",
        "set security zones security-zone untrust interfaces ge-0/0/1.0",
        "set security zones security-zone untrust host-inbound-traffic system-services ike",
        "set security zones security-zone vpn interfaces st0.0",
        "set security policies from-zone trust to-zone vpn policy ALLOW-VPN match source-address any destination-address any application any",
        "set security policies from-zone trust to-zone vpn policy ALLOW-VPN then permit",
        "set security policies from-zone vpn to-zone trust policy ALLOW-RET match source-address any destination-address any application any",
        "set security policies from-zone vpn to-zone trust policy ALLOW-RET then permit",
    ];
    let vpn_common_br = [
        "set interfaces ge-0/0/0 unit 0 family inet address 10.20.1.1/24",
        "set interfaces ge-0/0/1 unit 0 family inet address 198.51.100.2/30",
        "set interfaces st0 unit 0 family inet address 169.254.1.2/30",
        "set routing-options static route 203.0.113.0/30 next-hop 198.51.100.1",
        "set routing-options static route 10.10.1.0/24 next-hop st0.0",
        "set security ike proposal IKE-PROP authentication-method pre-shared-keys",
        "set security ike proposal IKE-PROP dh-group group14",
        "set security ike proposal IKE-PROP encryption-algorithm aes-256-cbc",
        "set security ike proposal IKE-PROP authentication-algorithm sha-256",
        "set security ike policy IKE-POL mode main",
        "set security ike policy IKE-POL proposals IKE-PROP",
        "set security ike policy IKE-POL pre-shared-key ascii-text JncisSecSecret",
        "set security ike gateway GW-HQ ike-policy IKE-POL",
        "set security ike gateway GW-HQ address 203.0.113.2",
        "set security ike gateway GW-HQ external-interface ge-0/0/1.0",
        "set security ipsec proposal IPSEC-PROP protocol esp",
        "set security ipsec proposal IPSEC-PROP encryption-algorithm aes-256-cbc",
        "set security ipsec proposal IPSEC-PROP authentication-algorithm hmac-sha-256-128",
        "set security ipsec policy IPSEC-POL proposals IPSEC-PROP",
        "set security ipsec vpn VPN-HQ bind-interface st0.0",
        "set security ipsec vpn VPN-HQ ike gateway GW-HQ",
        "set security ipsec vpn VPN-HQ ike ipsec-policy IPSEC-POL",
        "set security zones security-zone trust interfaces ge-0/0/0.0",
        "set security zones security-zone untrust interfaces ge-0/0/1.0",
        "set security zones security-zone untrust host-inbound-traffic system-services ike",
        "set security zones security-zone vpn interfaces st0.0",
        "set security policies from-zone trust to-zone vpn policy ALLOW-VPN match source-address any destination-address any application any",
        "set security policies from-zone trust to-zone vpn policy ALLOW-VPN then permit",
        "set security policies from-zone vpn to-zone trust policy ALLOW-RET match source-address any destination-address any application any",
        "set security policies from-zone vpn to-zone trust policy ALLOW-RET then permit",
    ];
    cfg(&mut topo, &mut engine, srx_hq, "SRX-HQ", &vpn_common_hq);
    cfg(&mut topo, &mut engine, srx_br, "SRX-BR", &vpn_common_br);
    recompute_control_plane(&mut topo);

    assert_eq!(engine.run_ping(&mut topo, pc_hq, "10.20.1.20".parse().unwrap(), 2).received, 2);
    let ike_sa = cli_op(&mut topo, &mut engine, srx_hq, "show security ike security-associations");
    assert!(ike_sa.contains("UP"), "{ike_sa}");
    let ipsec_sa = cli_op(&mut topo, &mut engine, srx_hq, "show security ipsec security-associations");
    assert!(ipsec_sa.contains("UP") && ipsec_sa.contains("st0.0"), "{ipsec_sa}");

    // Clear IKE SA -> brings st0.0 down -> tunnel fails; re-initiate -> restores tunnel
    let _ = cli_op(&mut topo, &mut engine, srx_hq, "clear security ike security-associations");
    assert!(!topo.devices[&srx_hq].interfaces["st0.0"].is_up());
    assert_eq!(engine.run_ping(&mut topo, pc_hq, "10.20.1.20".parse().unwrap(), 1).received, 0);
    let _ = cli_op(&mut topo, &mut engine, srx_hq, "request security ike re-initiate");
    assert!(topo.devices[&srx_hq].interfaces["st0.0"].is_up());
    assert_eq!(engine.run_ping(&mut topo, pc_hq, "10.20.1.20".parse().unwrap(), 1).received, 1);
}

#[test]
fn case_11_sec_srx_screen_ids_and_ipv6_stateful_policies() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let pc_in = topo.add_device(DeviceKind::Pc, [0.0, 0.0]);
    let srx = topo.add_device(DeviceKind::Router, [100.0, 0.0]);
    let pc_out = topo.add_device(DeviceKind::Pc, [200.0, 0.0]);

    let _ = topo.connect(pc_in, "eth0", srx, "ge-0/0/0");
    let _ = topo.connect(srx, "ge-0/0/1", pc_out, "eth0");

    for (id, name, v4, gw4, v6, gw6) in [
        (pc_in, "PC-IN", "10.1.0.10/24", "10.1.0.1", "2001:db8:1::10/64", "2001:db8:1::1"),
        (pc_out, "PC-OUT", "203.0.113.10/24", "203.0.113.1", "2001:db8:2::10/64", "2001:db8:2::1"),
    ] {
        set_pc_v4(&mut topo, id, name, v4, Some(gw4));
        if let Some(d) = topo.devices.get_mut(&id) {
            if let Some(h) = &mut d.host {
                h.ipv6_mode = Ipv6ConfigMode::Static;
                h.eth0_ipv6 = Some(v6.parse().unwrap());
                h.ipv6_gateway = Some(gw6.parse().unwrap());
            }
            HostState::apply_to_device_interfaces(d);
        }
    }

    cfg(
        &mut topo,
        &mut engine,
        srx,
        "SRX300-SEC6",
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.1.0.1/24",
            "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:1::1/64",
            "set interfaces ge-0/0/1 unit 0 family inet address 203.0.113.1/24",
            "set interfaces ge-0/0/1 unit 0 family inet6 address 2001:db8:2::1/64",
            "set security screen ids-option SCR-UNTRUST icmp ping-death",
            "set security screen ids-option SCR-UNTRUST icmp flood threshold 2",
            "set security screen ids-option SCR-UNTRUST ip tear-drop",
            "set security zones security-zone trust host-inbound-traffic system-services ping",
            "set security zones security-zone trust interfaces ge-0/0/0.0",
            "set security zones security-zone untrust screen SCR-UNTRUST",
            "set security zones security-zone untrust host-inbound-traffic system-services ping",
            "set security zones security-zone untrust interfaces ge-0/0/1.0",
            "set security address-book global address V6-IN 2001:db8:1::0/64",
            "set security policies default-policy deny-all",
            "set security policies from-zone trust to-zone untrust policy ALLOW-V6 match source-address V6-IN destination-address any-ipv6 application any",
            "set security policies from-zone trust to-zone untrust policy ALLOW-V6 then permit",
            "set security policies from-zone untrust to-zone trust policy ALLOW-OUT-ICMP match source-address any destination-address any application junos-icmp-all",
            "set security policies from-zone untrust to-zone trust policy ALLOW-OUT-ICMP then permit",
        ],
    );

    // IPv6 stateful policy: trust -> untrust allowed + return permitted; untrust -> trust rejected by deny-all
    assert_eq!(engine.run_ping_v6(&mut topo, pc_in, "2001:db8:2::10".parse().unwrap(), 1).received, 1);
    assert_eq!(engine.run_ping_v6(&mut topo, pc_out, "2001:db8:1::10".parse().unwrap(), 1).received, 0);

    // Screen IDS: >2 ICMP packets from untrust exceeds icmp flood threshold 2 -> dropped & counted
    let flood = execute_pc_command(&mut topo, &mut engine, pc_out, "ping -n 4 10.1.0.10");
    assert!(!flood.is_empty());
    let scr_stats = cli_op(&mut topo, &mut engine, srx, "show security screen statistics");
    assert!(!scr_stats.contains("Total dropped packets: 0"), "screen should count drops:\n{scr_stats}");
    let _ = cli_op(&mut topo, &mut engine, srx, "clear security screen statistics");
    let scr_zero = cli_op(&mut topo, &mut engine, srx, "show security screen statistics");
    assert!(scr_zero.contains("Total dropped packets: 0"), "{scr_zero}");
}

#[test]
fn case_12_sp_mpls_ldp_dual_tenant_l3vpn_vrf() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let ce_a1 = topo.add_device(DeviceKind::Pc, [0.0, -50.0]);
    let ce_b1 = topo.add_device(DeviceKind::Pc, [0.0, 50.0]);
    let pe1 = topo.add_device(DeviceKind::Router, [100.0, 0.0]);
    let p1 = topo.add_device(DeviceKind::Router, [200.0, 0.0]);
    let pe2 = topo.add_device(DeviceKind::Router, [300.0, 0.0]);
    let ce_a2 = topo.add_device(DeviceKind::Pc, [400.0, -50.0]);
    let ce_b2 = topo.add_device(DeviceKind::Pc, [400.0, 50.0]);

    let _ = topo.connect(ce_a1, "eth0", pe1, "ge-0/0/0");
    let _ = topo.connect(ce_b1, "eth0", pe1, "ge-0/0/1");
    let _ = topo.connect(pe1, "ge-0/0/2", p1, "ge-0/0/0");
    let _ = topo.connect(p1, "ge-0/0/1", pe2, "ge-0/0/2");
    let _ = topo.connect(pe2, "ge-0/0/0", ce_a2, "eth0");
    let _ = topo.connect(pe2, "ge-0/0/1", ce_b2, "eth0");

    set_pc_v4(&mut topo, ce_a1, "CE-A1", "172.16.1.10/24", Some("172.16.1.1"));
    set_pc_v4(&mut topo, ce_b1, "CE-B1", "172.17.1.10/24", Some("172.17.1.1"));
    set_pc_v4(&mut topo, ce_a2, "CE-A2", "172.16.2.20/24", Some("172.16.2.1"));
    set_pc_v4(&mut topo, ce_b2, "CE-B2", "172.17.2.20/24", Some("172.17.2.1"));

    cfg(
        &mut topo,
        &mut engine,
        pe1,
        "PE1",
        &[
            "set interfaces lo0 unit 0 family inet address 10.255.10.1/32",
            "set interfaces ge-0/0/0 unit 0 family inet address 172.16.1.1/24",
            "set interfaces ge-0/0/1 unit 0 family inet address 172.17.1.1/24",
            "set interfaces ge-0/0/2 unit 0 family inet address 10.0.12.1/30",
            "set interfaces ge-0/0/2 unit 0 family mpls",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/2",
            "set protocols ospf area 0.0.0.0 interface lo0 passive",
            "set protocols mpls interface ge-0/0/2",
            "set protocols ldp interface ge-0/0/2",
            "set routing-options autonomous-system 65000",
            "set protocols bgp group MP-IBGP type internal",
            "set protocols bgp group MP-IBGP local-address 10.255.10.1",
            "set protocols bgp group MP-IBGP family inet-vpn unicast",
            "set protocols bgp group MP-IBGP neighbor 10.255.10.2",
            "set routing-instances CUST-A instance-type vrf",
            "set routing-instances CUST-A interface ge-0/0/0.0",
            "set routing-instances CUST-A route-distinguisher 65000:100",
            "set routing-instances CUST-A vrf-target target:65000:100",
            "set routing-instances CUST-B instance-type vrf",
            "set routing-instances CUST-B interface ge-0/0/1.0",
            "set routing-instances CUST-B route-distinguisher 65000:200",
            "set routing-instances CUST-B vrf-target target:65000:200",
        ],
    );
    cfg(
        &mut topo,
        &mut engine,
        p1,
        "P1-CORE",
        &[
            "set interfaces lo0 unit 0 family inet address 10.255.10.10/32",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.12.2/30",
            "set interfaces ge-0/0/0 unit 0 family mpls",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.0.23.1/30",
            "set interfaces ge-0/0/1 unit 0 family mpls",
            "set protocols ospf area 0.0.0.0 interface all",
            "set protocols mpls interface all",
            "set protocols ldp interface all",
        ],
    );
    cfg(
        &mut topo,
        &mut engine,
        pe2,
        "PE2",
        &[
            "set interfaces lo0 unit 0 family inet address 10.255.10.2/32",
            "set interfaces ge-0/0/0 unit 0 family inet address 172.16.2.1/24",
            "set interfaces ge-0/0/1 unit 0 family inet address 172.17.2.1/24",
            "set interfaces ge-0/0/2 unit 0 family inet address 10.0.23.2/30",
            "set interfaces ge-0/0/2 unit 0 family mpls",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/2",
            "set protocols ospf area 0.0.0.0 interface lo0 passive",
            "set protocols mpls interface ge-0/0/2",
            "set protocols ldp interface ge-0/0/2",
            "set routing-options autonomous-system 65000",
            "set protocols bgp group MP-IBGP type internal",
            "set protocols bgp group MP-IBGP local-address 10.255.10.2",
            "set protocols bgp group MP-IBGP family inet-vpn unicast",
            "set protocols bgp group MP-IBGP neighbor 10.255.10.1",
            "set routing-instances CUST-A instance-type vrf",
            "set routing-instances CUST-A interface ge-0/0/0.0",
            "set routing-instances CUST-A route-distinguisher 65000:100",
            "set routing-instances CUST-A vrf-target target:65000:100",
            "set routing-instances CUST-B instance-type vrf",
            "set routing-instances CUST-B interface ge-0/0/1.0",
            "set routing-instances CUST-B route-distinguisher 65000:200",
            "set routing-instances CUST-B vrf-target target:65000:200",
        ],
    );

    recompute_control_plane(&mut topo);
    let mpls_tbl = cli_op(&mut topo, &mut engine, p1, "show route table mpls.0");
    assert!(mpls_tbl.contains("Swap") || mpls_tbl.contains("Pop"), "{mpls_tbl}");

    // Tenant A <-> A succeeds with MPLS labels; Tenant B <-> B succeeds; Tenant A -> B is strictly isolated!
    engine.trace_log.clear();
    assert_eq!(engine.run_ping(&mut topo, ce_a1, "172.16.2.20".parse().unwrap(), 1).received, 1);
    assert!(engine.trace_log.iter().any(|r| r.device_name == "P1-CORE" && !r.inbound_frame.mpls_labels.is_empty()));
    assert_eq!(engine.run_ping(&mut topo, ce_b1, "172.17.2.20".parse().unwrap(), 1).received, 1);
    assert_eq!(engine.run_ping(&mut topo, ce_a1, "172.17.2.20".parse().unwrap(), 1).received, 0);
}

#[test]
fn case_13_mistai_routed_capwap_wlc_multi_ssid_vlan_isolation() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let r_campus = topo.add_device(DeviceKind::Router, [100.0, 0.0]);
    let mist_ac = topo.add_device(DeviceKind::MistAc, [200.0, -50.0]);
    let ap = topo.add_device(DeviceKind::WirelessAp, [0.0, 0.0]);
    let srv_corp = topo.add_device(DeviceKind::Pc, [200.0, 50.0]);
    let wifi_corp = topo.add_device(DeviceKind::Pc, [-100.0, -40.0]);
    let wifi_guest = topo.add_device(DeviceKind::Pc, [-100.0, 40.0]);

    let _ = topo.connect(ap, "ge-0/0/0", r_campus, "ge-0/0/0");
    let _ = topo.connect(r_campus, "ge-0/0/1", mist_ac, "ge-0/0/0");
    let _ = topo.connect(r_campus, "ge-0/0/2", srv_corp, "eth0");

    rename(&mut topo, mist_ac, "MIST-AC");
    if let Some(d) = topo.devices.get_mut(&mist_ac) {
        if let Some(ac) = &mut d.ac {
            ac.gateway = Some("10.50.0.1".parse().unwrap());
            ac.add_wlan(
                "Corp-WiFi".into(),
                10,
                WirelessSecurity::Wpa2Psk {
                    passphrase: "MistZeroTrust!".into(),
                },
            );
            ac.add_wlan("Guest-WiFi".into(), 20, WirelessSecurity::Open);
        }
        if let Some(ifc) = d.interfaces.get_mut("ge-0/0/0") {
            ifc.ipv4 = vec!["10.50.0.10/24".parse().unwrap()];
        }
    }
    rename(&mut topo, ap, "AP-BLDG1");
    if let Some(d) = topo.devices.get_mut(&ap) {
        if let Some(a) = &mut d.ap {
            a.gateway = Some("10.40.0.1".parse().unwrap());
            a.controller_ip = Some("10.50.0.10".parse().unwrap());
        }
        if let Some(ifc) = d.interfaces.get_mut("ge-0/0/0") {
            ifc.ipv4 = vec!["10.40.0.2/24".parse().unwrap()];
        }
    }
    set_pc_v4(&mut topo, srv_corp, "CORP-WEB", "10.10.0.10/24", Some("10.10.0.1"));
    set_pc_v4(&mut topo, wifi_corp, "LAPTOP-CORP", "10.40.10.50/24", Some("10.40.10.1"));
    set_pc_v4(&mut topo, wifi_guest, "GUEST-PHONE", "10.40.20.60/24", Some("10.40.20.1"));

    cfg(
        &mut topo,
        &mut engine,
        r_campus,
        "CAMPUS-GW",
        &[
            "set interfaces ge-0/0/0 vlan-tagging",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.40.0.1/24",
            "set interfaces ge-0/0/0 unit 10 vlan-id 10",
            "set interfaces ge-0/0/0 unit 10 family inet address 10.40.10.1/24",
            "set interfaces ge-0/0/0 unit 20 vlan-id 20",
            "set interfaces ge-0/0/0 unit 20 family inet address 10.40.20.1/24",
            "set firewall family inet filter GUEST-ISOLATE term block-corp-wifi from destination-address 10.40.10.0/24",
            "set firewall family inet filter GUEST-ISOLATE term block-corp-wifi then discard",
            "set firewall family inet filter GUEST-ISOLATE term block-corp-srv from destination-address 10.10.0.0/24",
            "set firewall family inet filter GUEST-ISOLATE term block-corp-srv then discard",
            "set firewall family inet filter GUEST-ISOLATE term allow-else then accept",
            "set interfaces ge-0/0/0 unit 20 family inet filter input GUEST-ISOLATE",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.50.0.1/24",
            "set interfaces ge-0/0/2 unit 0 family inet address 10.10.0.1/24",
        ],
    );

    // CAPWAP adoption across routed L3 subnets + WLAN SSID broadcast
    let adopted = engine.adopt_ap_capwap(&mut topo, ap).expect("CAPWAP adoption should succeed");
    assert_eq!(adopted, mist_ac);
    sync_ap_adoptions(&mut topo);
    let ssids = scan_visible_ssids(&topo);
    assert!(ssids.iter().any(|s| s.ssid == "Corp-WiFi" && s.vlan_id == 10));
    assert!(ssids.iter().any(|s| s.ssid == "Guest-WiFi" && s.vlan_id == 20));

    // Associate Corp laptop to Corp-WiFi (VLAN 10) and Guest phone to Guest-WiFi (VLAN 20)
    if let Some(h) = topo.devices.get_mut(&wifi_corp).and_then(|d| d.host.as_mut()) {
        h.wlan_connected_ap = Some(ap);
        h.wlan_ssid = Some("Corp-WiFi".into());
        h.wlan_ip = h.eth0_ip.take();
        HostState::apply_to_device_interfaces(topo.devices.get_mut(&wifi_corp).unwrap());
    }
    if let Some(h) = topo.devices.get_mut(&wifi_guest).and_then(|d| d.host.as_mut()) {
        h.wlan_connected_ap = Some(ap);
        h.wlan_ssid = Some("Guest-WiFi".into());
        h.wlan_ip = h.eth0_ip.take();
        HostState::apply_to_device_interfaces(topo.devices.get_mut(&wifi_guest).unwrap());
    }

    assert_eq!(engine.run_ping(&mut topo, wifi_corp, "10.10.0.10".parse().unwrap(), 1).received, 1);
    // Mist AC Web dashboard reachable over routed L3 network from wireless client
    match browser_fetch(&mut topo, &mut engine, wifi_corp, "http://10.50.0.10") {
        BrowserFetchResult::AcDashboard { ac_id, .. } => assert_eq!(ac_id, mist_ac),
        other => panic!("expected Mist AC dashboard, got: {other:?}"),
    }
    // Same AP on different VLANs + filter: Guest VLAN 20 cannot reach Corp VLAN 10 or Corp server
    engine.trace_log.clear();
    assert_eq!(engine.run_ping(&mut topo, wifi_guest, "10.40.10.50".parse().unwrap(), 1).received, 0);
    assert_eq!(engine.run_ping(&mut topo, wifi_guest, "10.10.0.10".parse().unwrap(), 1).received, 0);
}
