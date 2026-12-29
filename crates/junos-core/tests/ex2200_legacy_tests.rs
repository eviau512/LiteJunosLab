use junos_core::{
    complete_cli_with_trigger, execute_cli_line, help_cli, CliSession, CompletionTrigger, DeviceId,
    DeviceKind, HostState, Ipv4ConfigMode, SimEngine, SwitchOsMode, SwitchPortMode, Topology,
};

fn configure_pc(topo: &mut Topology, id: DeviceId, name: &str, cidr: &str, gw: Option<&str>) {
    let dev = topo.devices.get_mut(&id).expect("pc exists");
    dev.name = name.to_string();
    if let Some(h) = &mut dev.host {
        h.ipv4_mode = Ipv4ConfigMode::Static;
        h.eth0_ip = Some(cidr.parse().unwrap());
        h.gateway = gw.map(|g| g.parse().unwrap());
    }
    HostState::apply_to_device_interfaces(dev);
}

fn run_cfg(topo: &mut Topology, engine: &mut SimEngine, id: DeviceId, cmds: &[&str]) {
    let mut sess = CliSession::default();
    assert!(!execute_cli_line(topo, engine, id, &mut sess, "configure").is_error);
    for cmd in cmds {
        let out = execute_cli_line(topo, engine, id, &mut sess, cmd);
        assert!(!out.is_error, "command '{cmd}' failed: {}", out.text);
    }
}

#[test]
fn test_ex2200_legacy_operational_shows_and_lldp_neighbors() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();

    let sw1 = topo.add_device_with_mode(DeviceKind::L3Switch, SwitchOsMode::Legacy, [100.0, 0.0]);
    let sw2 = topo.add_device_with_mode(DeviceKind::L2Switch, SwitchOsMode::Legacy, [300.0, 0.0]);
    let pc1 = topo.add_device(DeviceKind::Pc, [0.0, 0.0]);
    let pc2 = topo.add_device(DeviceKind::Pc, [400.0, 0.0]);

    topo.connect(pc1, "eth0", sw1, "ge-0/0/0").unwrap();
    topo.connect(sw1, "ge-0/0/7", sw2, "ge-0/0/7").unwrap();
    topo.connect(pc2, "eth0", sw2, "ge-0/0/0").unwrap();

    configure_pc(&mut topo, pc1, "PC1", "10.10.0.10/24", Some("10.10.0.1"));
    configure_pc(&mut topo, pc2, "PC2", "10.10.0.20/24", Some("10.10.0.1"));

    run_cfg(
        &mut topo,
        &mut engine,
        sw1,
        &[
            "set system host-name EX2200-CORE",
            "set vlans DATA vlan-id 10",
            "set vlans DATA description \"Corporate Data VLAN\"",
            "set vlans DATA l3-interface vlan.10",
            "set vlans MGMT vlan-id 99",
            "set interfaces vlan unit 10 description \"DATA SVI\"",
            "set interfaces vlan unit 10 family inet address 10.10.0.1/24",
            "set interfaces ge-0/0/0 unit 0 description \"PC1 Access\"",
            "set interfaces ge-0/0/0 unit 0 family ethernet-switching port-mode access",
            "set interfaces ge-0/0/0 unit 0 family ethernet-switching vlan members DATA",
            "set interfaces ge-0/0/7 description \"Trunk to EX2200-EDGE\"",
            "set interfaces ge-0/0/7 unit 0 family ethernet-switching port-mode trunk",
            "set interfaces ge-0/0/7 unit 0 family ethernet-switching native-vlan-id MGMT",
            "set interfaces ge-0/0/7 unit 0 family ethernet-switching vlan members [ DATA MGMT ]",
            "set protocols rstp bridge-priority 4k",
            "commit comment \"Initial EX2200 config\"",
        ],
    );

    run_cfg(
        &mut topo,
        &mut engine,
        sw2,
        &[
            "set system host-name EX2200-EDGE",
            "set vlans DATA vlan-id 10",
            "set vlans MGMT vlan-id 99",
            "set vlans DATA interface ge-0/0/0.0",
            "set interfaces ge-0/0/7 unit 0 family ethernet-switching port-mode trunk",
            "set interfaces ge-0/0/7 unit 0 family ethernet-switching native-vlan-id 99",
            "set interfaces ge-0/0/7 unit 0 family ethernet-switching vlan members [ DATA MGMT ]",
            "commit",
        ],
    );

    // Trigger real L2 forwarding + MAC learning across EX2200-CORE and EX2200-EDGE
    let ping = engine.run_ping(&mut topo, pc1, "10.10.0.20".parse().unwrap(), 2);
    assert_eq!(ping.received, 2, "ping failed: {:?}", ping.lines);

    let mut sess = CliSession::default();

    // show version
    let ver = execute_cli_line(&mut topo, &mut engine, sw1, &mut sess, "show version");
    assert!(!ver.is_error);
    assert!(ver.text.contains("12.3R6.6"));
    assert!(ver.text.contains("EX2200-CORE"));

    // show ethernet-switching interfaces (brief, detail, single interface)
    let es_if = execute_cli_line(
        &mut topo,
        &mut engine,
        sw1,
        &mut sess,
        "show ethernet-switching interfaces",
    );
    assert!(es_if.text.contains("ge-0/0/0.0"));
    assert!(es_if.text.contains("ge-0/0/7.0"));
    assert!(es_if.text.contains("untagged"));
    assert!(es_if.text.contains("tagged"));
    assert!(es_if.text.contains("unblocked"));
    assert!(es_if.text.contains("blocked by STP"));

    let es_det = execute_cli_line(
        &mut topo,
        &mut engine,
        sw1,
        &mut sess,
        "show ethernet-switching interfaces detail ge-0/0/7.0",
    );
    assert!(es_det.text.contains("Port mode: Trunk"));
    assert!(es_det.text.contains("Ether type for the interface: 0x8100"));
    assert!(es_det.text.contains("DATA, tagged"));
    assert!(es_det.text.contains("MGMT, untagged"));

    // show ethernet-switching table + filters + mac-learning-log
    let mac_tbl = execute_cli_line(
        &mut topo,
        &mut engine,
        sw1,
        &mut sess,
        "show ethernet-switching table vlan DATA",
    );
    assert!(mac_tbl.text.contains("DATA"));
    assert!(mac_tbl.text.contains("Learn"));
    let mac_if = execute_cli_line(
        &mut topo,
        &mut engine,
        sw1,
        &mut sess,
        "show ethernet-switching table interface ge-0/0/0.0",
    );
    assert!(mac_if.text.contains("ge-0/0/0.0"));
    let mac_log = execute_cli_line(
        &mut topo,
        &mut engine,
        sw1,
        &mut sess,
        "show ethernet-switching mac-learning-log",
    );
    assert!(mac_log.text.contains("was learned on"));

    // show vlans brief / detail / <name>
    let vl_brief = execute_cli_line(&mut topo, &mut engine, sw1, &mut sess, "show vlans");
    assert!(vl_brief.text.contains("DATA"));
    assert!(vl_brief.text.contains("vlan.10"));
    assert!(vl_brief.text.contains("ge-0/0/0.0*"));
    let vl_det = execute_cli_line(&mut topo, &mut engine, sw1, &mut sess, "show vlans DATA");
    assert!(vl_det.text.contains("Corporate Data VLAN"));
    assert!(vl_det.text.contains("Primary IP: 10.10.0.1/24"));
    assert!(vl_det.text.contains("Untagged interfaces: ge-0/0/0.0*"));
    assert!(vl_det.text.contains("Tagged interfaces: ge-0/0/7.0*"));

    // show interfaces terse / descriptions / detail / media
    let terse = execute_cli_line(&mut topo, &mut engine, sw1, &mut sess, "show interfaces terse");
    assert!(terse.text.contains("ge-0/0/0.0"));
    assert!(terse.text.contains("eth-switch"));
    assert!(terse.text.contains("vlan.10"));
    let descs = execute_cli_line(
        &mut topo,
        &mut engine,
        sw1,
        &mut sess,
        "show interfaces descriptions",
    );
    assert!(descs.text.contains("PC1 Access"));
    assert!(descs.text.contains("Trunk to EX2200-EDGE"));
    let media = execute_cli_line(
        &mut topo,
        &mut engine,
        sw1,
        &mut sess,
        "show interfaces media ge-0/0/7",
    );
    assert!(media.text.contains("Autonegotiation information"));

    // show spanning-tree
    let stp_br = execute_cli_line(
        &mut topo,
        &mut engine,
        sw1,
        &mut sess,
        "show spanning-tree bridge",
    );
    assert!(stp_br.text.contains("Enabled protocol                    : RSTP"));
    assert!(stp_br.text.contains("4096."));
    let stp_if = execute_cli_line(
        &mut topo,
        &mut engine,
        sw1,
        &mut sess,
        "show spanning-tree interface",
    );
    assert!(stp_if.text.contains("ge-0/0/0.0"));
    assert!(stp_if.text.contains("FWD"));

    // show lldp
    let lldp = execute_cli_line(&mut topo, &mut engine, sw1, &mut sess, "show lldp");
    assert!(lldp.text.contains("LLDP                   : Enabled"));
    let lldp_nb = execute_cli_line(
        &mut topo,
        &mut engine,
        sw1,
        &mut sess,
        "show lldp neighbors",
    );
    assert!(lldp_nb.text.contains("EX2200-EDGE"));
    assert!(lldp_nb.text.contains("ge-0/0/7"));
    let lldp_loc = execute_cli_line(
        &mut topo,
        &mut engine,
        sw1,
        &mut sess,
        "show lldp local-information",
    );
    assert!(lldp_loc.text.contains("EX2200-CORE"));

    // show system & show chassis & show poe
    for (cmd, needle) in [
        ("show system uptime", "fpc0:"),
        ("show system users", "lab"),
        ("show system storage", "/config"),
        ("show system commit", "Initial EX2200 config"),
        ("show system alarms", "No alarms currently active"),
        ("show system configuration | display set", "set vlans DATA vlan-id 10"),
        ("show chassis hardware", "EX2200-C-12T-2G"),
        ("show chassis environment", "Power Supply 0"),
        ("show chassis alarms", "No alarms currently active"),
        ("show chassis mac-addresses", "Public base address"),
        ("show chassis fpc", "Online"),
        ("show poe controller", "AT_MODE"),
    ] {
        let out = execute_cli_line(&mut topo, &mut engine, sw1, &mut sess, cmd);
        assert!(!out.is_error, "'{cmd}' errored: {}", out.text);
        assert!(out.text.contains(needle), "'{cmd}' missing '{needle}': {}", out.text);
    }

    // Pipe filters: display inheritance, last, trim, count, no-more
    let inh = execute_cli_line(
        &mut topo,
        &mut engine,
        sw1,
        &mut sess,
        "show configuration | display inheritance | no-more",
    );
    assert!(inh.text.contains("version 12.3R6.6;"));
    let last2 = execute_cli_line(
        &mut topo,
        &mut engine,
        sw1,
        &mut sess,
        "show configuration | display set | last 2",
    );
    assert_eq!(last2.text.lines().count(), 2);
    let trimmed = execute_cli_line(
        &mut topo,
        &mut engine,
        sw1,
        &mut sess,
        "show configuration | display set | trim 4 | last 1",
    );
    assert!(!trimmed.text.starts_with("set "));

    // Ping flags (rapid, count, size, source, ttl) & traceroute from SVI
    let rping = execute_cli_line(
        &mut topo,
        &mut engine,
        sw1,
        &mut sess,
        "ping 10.10.0.20 rapid count 3 size 64 source 10.10.0.1 ttl 64",
    );
    assert!(!rping.is_error);
    assert!(rping.text.contains("!!!"));
    let tr = execute_cli_line(&mut topo, &mut engine, sw1, &mut sess, "traceroute 10.10.0.20");
    assert!(!tr.is_error);
    assert!(tr.text.contains("10.10.0.20"));

    // clear commands & rescue delete
    assert!(!execute_cli_line(
        &mut topo,
        &mut engine,
        sw1,
        &mut sess,
        "clear ethernet-switching table vlan DATA",
    )
    .is_error);
    assert!(topo.devices[&sw1].mac_table.is_empty());

    assert!(!execute_cli_line(
        &mut topo,
        &mut engine,
        sw1,
        &mut sess,
        "clear interfaces statistics ge-0/0/0",
    )
    .is_error);
    assert_eq!(topo.devices[&sw1].interfaces["ge-0/0/0"].rx_frames, 0);

    assert!(!execute_cli_line(
        &mut topo,
        &mut engine,
        sw1,
        &mut sess,
        "clear lldp neighbors",
    )
    .is_error);
    assert!(!execute_cli_line(
        &mut topo,
        &mut engine,
        sw1,
        &mut sess,
        "request system configuration rescue save",
    )
    .is_error);
    assert!(topo.devices[&sw1].junos.as_ref().unwrap().rescue.is_some());
    assert!(!execute_cli_line(
        &mut topo,
        &mut engine,
        sw1,
        &mut sess,
        "request system configuration rescue delete",
    )
    .is_error);
    assert!(topo.devices[&sw1].junos.as_ref().unwrap().rescue.is_none());
}

#[test]
fn test_ex2200_legacy_config_commands_copy_rename_status_load_and_compare_rollback() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let sw = topo.add_device_with_mode(DeviceKind::L2Switch, SwitchOsMode::Legacy, [0.0, 0.0]);
    let mut sess = CliSession::default();

    execute_cli_line(&mut topo, &mut engine, sw, &mut sess, "configure");

    // status
    let st = execute_cli_line(&mut topo, &mut engine, sw, &mut sess, "status");
    assert!(!st.is_error);
    assert!(st.text.contains("Users currently editing"));

    // load set terminal (interactive flow + ^D)
    let load_start = execute_cli_line(&mut topo, &mut engine, sw, &mut sess, "load set terminal");
    assert!(!load_start.is_error);
    assert!(sess.loading_set);
    execute_cli_line(
        &mut topo,
        &mut engine,
        sw,
        &mut sess,
        "set vlans V10 vlan-id 10\nset vlans V10 description \"Old\"\n^D",
    );
    assert!(!sess.loading_set);

    // copy & rename & annotate
    assert!(!execute_cli_line(&mut topo, &mut engine, sw, &mut sess, "copy vlans V10 to V20").is_error);
    execute_cli_line(&mut topo, &mut engine, sw, &mut sess, "set vlans V20 vlan-id 20");
    assert!(!execute_cli_line(&mut topo, &mut engine, sw, &mut sess, "rename vlans V20 to V200").is_error);
    assert!(!execute_cli_line(
        &mut topo,
        &mut engine,
        sw,
        &mut sess,
        "annotate vlans V200 \"Renamed VLAN\"",
    )
    .is_error);

    let shown = execute_cli_line(&mut topo, &mut engine, sw, &mut sess, "show vlans");
    assert!(shown.text.contains("V10"));
    assert!(shown.text.contains("V200"));
    assert!(!shown.text.contains("V20 {"));
    assert!(shown.text.contains("/* Renamed VLAN */"));

    // commit #1, then modify, then show | compare rollback 1
    assert!(!execute_cli_line(&mut topo, &mut engine, sw, &mut sess, "commit").is_error);
    execute_cli_line(&mut topo, &mut engine, sw, &mut sess, "set vlans V30 vlan-id 30");
    let cmp_rb = execute_cli_line(
        &mut topo,
        &mut engine,
        sw,
        &mut sess,
        "show | compare rollback 1",
    );
    assert!(!cmp_rb.is_error);
    assert!(cmp_rb.text.contains("+ set vlans V30 vlan-id 30"));

    let conf5 = execute_cli_line(
        &mut topo,
        &mut engine,
        sw,
        &mut sess,
        "commit confirmed 5",
    );
    assert!(!conf5.is_error);
    assert!(conf5.text.contains("5 minutes"));
}

#[test]
fn test_ex2200_legacy_vs_els_help_completion_and_validation_separation() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let sw_leg = topo.add_device_with_mode(DeviceKind::L3Switch, SwitchOsMode::Legacy, [0.0, 0.0]);
    let sw_els = topo.add_device_with_mode(DeviceKind::L3Switch, SwitchOsMode::Els, [200.0, 0.0]);

    let mut sess_leg = CliSession::default();
    let mut sess_els = CliSession::default();
    execute_cli_line(&mut topo, &mut engine, sw_leg, &mut sess_leg, "configure");
    execute_cli_line(&mut topo, &mut engine, sw_els, &mut sess_els, "configure");

    // 1. Legacy ? help exposes Legacy hierarchies and excludes ELS ones
    {
        let dev_leg = &topo.devices[&sw_leg];
        let top_leg = help_cli(dev_leg, &sess_leg, "set ");
        assert!(top_leg.iter().any(|(k, _)| k == "ethernet-switching-options"));
        assert!(top_leg.iter().any(|(k, _)| k == "poe"));
        assert!(top_leg.iter().any(|(k, _)| k == "protocols"));
        assert!(!top_leg.iter().any(|(k, _)| k == "switch-options"));

        let ifs_leg = help_cli(dev_leg, &sess_leg, "set interfaces ");
        assert!(ifs_leg.iter().any(|(k, _)| k == "vlan"));
        assert!(!ifs_leg.iter().any(|(k, _)| k == "irb"));

        let eth_leg = help_cli(
            dev_leg,
            &sess_leg,
            "set interfaces ge-0/0/0 unit 0 family ethernet-switching ",
        );
        assert!(eth_leg.iter().any(|(k, _)| k == "port-mode"));
        assert!(eth_leg.iter().any(|(k, _)| k == "native-vlan-id"));
        assert!(!eth_leg.iter().any(|(k, _)| k == "interface-mode"));

        let vlan_leg = help_cli(dev_leg, &sess_leg, "set vlans default ");
        assert!(vlan_leg.iter().any(|(k, _)| k == "interface"));
        assert!(vlan_leg.iter().any(|(k, _)| k == "l3-interface"));

        let eso = help_cli(dev_leg, &sess_leg, "set ethernet-switching-options ");
        assert!(eso.iter().any(|(k, _)| k == "storm-control"));
        assert!(eso.iter().any(|(k, _)| k == "secure-access-port"));
        assert!(eso.iter().any(|(k, _)| k == "voip"));
        assert!(eso.iter().any(|(k, _)| k == "bpdu-block"));

        // Space completion on unique Legacy prefix
        let sp = complete_cli_with_trigger(
            dev_leg,
            &sess_leg,
            "set ethernet-switching-options storm",
            CompletionTrigger::Space,
        );
        assert!(!sp.ambiguous);
        assert_eq!(sp.completed, "set ethernet-switching-options storm-control ");

        // Tab completion on protocols rstp
        let tb = complete_cli_with_trigger(
            dev_leg,
            &sess_leg,
            "set protocols rstp br",
            CompletionTrigger::Tab,
        );
        assert_eq!(tb.completed, "set protocols rstp bridge-priority ");
    }

    // 2. ELS ? help exposes ELS hierarchies (plus switch PoE) and excludes Legacy ones
    {
        let dev_els = &topo.devices[&sw_els];
        let top_els = help_cli(dev_els, &sess_els, "set ");
        assert!(top_els.iter().any(|(k, _)| k == "switch-options"));
        assert!(top_els.iter().any(|(k, _)| k == "poe"));
        assert!(!top_els.iter().any(|(k, _)| k == "ethernet-switching-options"));

        let ifs_els = help_cli(dev_els, &sess_els, "set interfaces ");
        assert!(ifs_els.iter().any(|(k, _)| k == "irb"));
        assert!(!ifs_els.iter().any(|(k, _)| k == "vlan"));

        let eth_els = help_cli(
            dev_els,
            &sess_els,
            "set interfaces ge-0/0/0 unit 0 family ethernet-switching ",
        );
        assert!(eth_els.iter().any(|(k, _)| k == "interface-mode"));
        assert!(!eth_els.iter().any(|(k, _)| k == "port-mode"));
    }

    // 3. Strict validation rejects cross-mode syntax in both directions
    for bad_leg in [
        "set interfaces ge-0/0/0 unit 0 family ethernet-switching interface-mode access",
        "set interfaces irb unit 10 family inet address 10.0.10.1/24",
        "set interfaces ge-0/0/0 native-vlan-id 10",
        "set switch-options voip interface all",
    ] {
        execute_cli_line(&mut topo, &mut engine, sw_leg, &mut sess_leg, bad_leg);
        let c = execute_cli_line(&mut topo, &mut engine, sw_leg, &mut sess_leg, "commit");
        assert!(c.is_error, "Legacy should reject '{bad_leg}'");
        execute_cli_line(&mut topo, &mut engine, sw_leg, &mut sess_leg, "rollback 0");
    }

    for bad_els in [
        "set interfaces ge-0/0/0 unit 0 family ethernet-switching port-mode access",
        "set interfaces vlan unit 10 family inet address 10.0.10.1/24",
        "set ethernet-switching-options storm-control interface all",
        "set vlans V10 interface ge-0/0/0.0",
    ] {
        execute_cli_line(&mut topo, &mut engine, sw_els, &mut sess_els, bad_els);
        let c = execute_cli_line(&mut topo, &mut engine, sw_els, &mut sess_els, "commit");
        assert!(c.is_error, "ELS should reject '{bad_els}'");
        execute_cli_line(&mut topo, &mut engine, sw_els, &mut sess_els, "rollback 0");
    }
}

#[test]
fn test_legacy_apply_config_vlans_interface_binding_and_native_vlan_by_name() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();

    let sw1 = topo.add_device_with_mode(DeviceKind::L2Switch, SwitchOsMode::Legacy, [100.0, 0.0]);
    let sw2 = topo.add_device_with_mode(DeviceKind::L2Switch, SwitchOsMode::Legacy, [300.0, 0.0]);
    let pc1 = topo.add_device(DeviceKind::Pc, [0.0, 0.0]);
    let pc2 = topo.add_device(DeviceKind::Pc, [400.0, 0.0]);

    topo.connect(pc1, "eth0", sw1, "ge-0/0/0").unwrap();
    topo.connect(sw1, "ge-0/0/7", sw2, "ge-0/0/7").unwrap();
    topo.connect(pc2, "eth0", sw2, "ge-0/0/0").unwrap();

    configure_pc(&mut topo, pc1, "PC1", "10.50.0.1/24", None);
    configure_pc(&mut topo, pc2, "PC2", "10.50.0.2/24", None);

    for sw in [sw1, sw2] {
        run_cfg(
            &mut topo,
            &mut engine,
            sw,
            &[
                "set vlans NATIVE_NET vlan-id 50",
                "set vlans NATIVE_NET description \"Native Traffic\"",
                "set vlans NATIVE_NET interface ge-0/0/0.0",
                "set interfaces ge-0/0/7 unit 0 family ethernet-switching port-mode trunk",
                "set interfaces ge-0/0/7 unit 0 family ethernet-switching native-vlan-id NATIVE_NET",
                "set interfaces ge-0/0/7 unit 0 family ethernet-switching vlan members NATIVE_NET",
                "commit",
            ],
        );
    }

    assert_eq!(
        topo.devices[&sw1].interfaces["ge-0/0/0"].port_mode,
        SwitchPortMode::Access { vlan_id: 50 }
    );
    assert_eq!(
        topo.devices[&sw1].interfaces["ge-0/0/7"].port_mode,
        SwitchPortMode::Trunk {
            allowed_vlans: vec![50],
            native_vlan: Some(50),
        }
    );
    assert_eq!(topo.devices[&sw1].vlans[&50].description, "Native Traffic");

    // Ping succeeds and trunk sends untagged frames for native-vlan-id NATIVE_NET
    let ping = engine.run_ping(&mut topo, pc1, "10.50.0.2".parse().unwrap(), 2);
    assert_eq!(ping.received, 2);

    // Update trunk -> access mode cleanly
    run_cfg(
        &mut topo,
        &mut engine,
        sw1,
        &[
            "set interfaces ge-0/0/7 unit 0 family ethernet-switching port-mode access",
            "delete interfaces ge-0/0/7 unit 0 family ethernet-switching native-vlan-id",
            "commit",
        ],
    );
    assert_eq!(
        topo.devices[&sw1].interfaces["ge-0/0/7"].port_mode,
        SwitchPortMode::Access { vlan_id: 50 }
    );
}
