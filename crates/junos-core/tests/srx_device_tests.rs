use junos_core::{
    execute_cli_line, execute_pc_command, help_cli, load_from_string, save_to_string, CliSession,
    DeviceId, DeviceKind, HostState, SimEngine, SwitchOsMode, SwitchPortMode, Topology,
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

fn op(topo: &mut Topology, engine: &mut SimEngine, dev: DeviceId, cmd: &str) -> String {
    let mut sess = CliSession::default();
    let out = execute_cli_line(topo, engine, dev, &mut sess, cmd);
    assert!(!out.is_error, "op '{cmd}' failed: {}", out.text);
    out.text
}

fn setup_pc(topo: &mut Topology, id: DeviceId, name: &str, ip: &str, gw: &str) {
    if let Some(d) = topo.devices.get_mut(&id) {
        d.name = name.into();
        if let Some(h) = &mut d.host {
            h.eth0_ip = ip.parse().ok();
            h.gateway = gw.parse().ok();
        }
        HostState::apply_to_device_interfaces(d);
    }
}

#[test]
fn test_srx_defaults_and_identity() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let srx = topo.add_device_with_mode(DeviceKind::Srx, SwitchOsMode::Legacy, [0.0, 0.0]);

    let dev = &topo.devices[&srx];
    assert_eq!(dev.name, "SRX1");
    assert_eq!(dev.kind.sku_name(), "SRX300");
    assert_eq!(dev.kind.display_name(), "SRX Firewall");
    assert!(dev.kind.is_junos());
    assert!(!dev.kind.is_switch());
    assert!(dev.kind.supports_ethernet_switching());
    assert!(dev.kind.can_forward_ip());
    assert!(dev.kind.is_l3_capable());
    assert_eq!(dev.os_mode, SwitchOsMode::Els);

    for p in 0..8 {
        let iface = dev
            .interfaces
            .get(&format!("ge-0/0/{p}"))
            .expect("SRX300 should have ge-0/0/0..7");
        assert!(matches!(iface.port_mode, SwitchPortMode::Routed));
    }
    assert!(dev.interfaces.contains_key("lo0"));
    assert!(dev.vlans.contains_key(&1));
    assert_eq!(dev.vlans[&1].name, "default");

    let ver = op(&mut topo, &mut engine, srx, "show version");
    assert!(ver.contains("Model: SRX300"), "{ver}");
    assert!(ver.contains("SRX Firewall"), "{ver}");

    let hw = op(&mut topo, &mut engine, srx, "show chassis hardware");
    assert!(hw.contains("SRX300"), "{hw}");
    assert!(hw.contains("8x 10/100/1000 Base-T"), "{hw}");

    let procs = op(&mut topo, &mut engine, srx, "show system processes");
    assert!(procs.contains("flowd_srx"), "{procs}");
    assert!(procs.contains("iked"), "{procs}");
}

fn help_keys(topo: &Topology, dev: DeviceId, sess: &CliSession, input: &str) -> Vec<String> {
    help_cli(&topo.devices[&dev], sess, input)
        .into_iter()
        .map(|(k, _)| k)
        .collect()
}

#[test]
fn test_srx_cli_completions_and_router_regression_guard() {
    let mut topo = Topology::new();
    let srx = topo.add_device(DeviceKind::Srx, [0.0, 0.0]);
    let r1 = topo.add_device(DeviceKind::Router, [100.0, 0.0]);

    let op_sess = CliSession::default();
    let mut cfg_sess = CliSession::default();
    let mut engine = SimEngine::new();
    let _ = execute_cli_line(&mut topo, &mut engine, srx, &mut cfg_sess, "configure");

    // Operational show ? on SRX
    let srx_show = help_keys(&topo, srx, &op_sess, "show ");
    assert!(srx_show.iter().any(|k| k == "ethernet-switching"), "{srx_show:?}");
    assert!(srx_show.iter().any(|k| k == "vlans"), "{srx_show:?}");
    assert!(srx_show.iter().any(|k| k == "spanning-tree"), "{srx_show:?}");
    assert!(srx_show.iter().any(|k| k == "security"), "{srx_show:?}");
    assert!(!srx_show.iter().any(|k| k == "poe"), "{srx_show:?}");

    // Config interfaces ? on SRX includes BOTH irb and st0 (and ge-0/0/0..7), NOT vlan
    let srx_ifs = help_keys(&topo, srx, &cfg_sess, "set interfaces ");
    assert!(srx_ifs.iter().any(|k| k == "irb"), "{srx_ifs:?}");
    assert!(srx_ifs.iter().any(|k| k == "st0"), "{srx_ifs:?}");
    assert!(srx_ifs.iter().any(|k| k == "ge-0/0/7"), "{srx_ifs:?}");
    assert!(!srx_ifs.iter().any(|k| k == "vlan"), "{srx_ifs:?}");

    // ge-0/0/1 unit 0 family ? has BOTH inet and ethernet-switching
    let ge_fam = help_keys(
        &topo,
        srx,
        &cfg_sess,
        "set interfaces ge-0/0/1 unit 0 family ",
    );
    assert!(ge_fam.iter().any(|k| k == "inet"), "{ge_fam:?}");
    assert!(ge_fam.iter().any(|k| k == "ethernet-switching"), "{ge_fam:?}");

    // st0 unit 0 family ? has inet and does NOT have ethernet-switching
    let st0_fam = help_keys(&topo, srx, &cfg_sess, "set interfaces st0 unit 0 family ");
    assert!(st0_fam.iter().any(|k| k == "inet"), "{st0_fam:?}");
    assert!(!st0_fam.iter().any(|k| k == "ethernet-switching"), "{st0_fam:?}");
    let st0_opts = help_keys(&topo, srx, &cfg_sess, "set interfaces st0 ");
    assert!(!st0_opts.iter().any(|k| k == "native-vlan-id"), "{st0_opts:?}");

    // Router regression guard: Router still rejects show ethernet-switching and hides family ethernet-switching
    let mut r_op_sess = CliSession::default();
    let r_err = execute_cli_line(&mut topo, &mut engine, r1, &mut r_op_sess, "show ethernet-switching interfaces");
    assert!(r_err.is_error, "Router should reject show ethernet-switching");
    let mut r_cfg_sess = CliSession::default();
    let _ = execute_cli_line(&mut topo, &mut engine, r1, &mut r_cfg_sess, "configure");
    let r_fam = help_keys(
        &topo,
        r1,
        &r_cfg_sess,
        "set interfaces ge-0/0/1 unit 0 family ",
    );
    assert!(!r_fam.iter().any(|k| k == "ethernet-switching"), "{r_fam:?}");
}

#[test]
fn test_srx_hybrid_config_copy_and_legacy_rejection() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let srx = topo.add_device(DeviceKind::Srx, [0.0, 0.0]);

    // Mirror JR1 02-10 workflow: routed ge-0/0/0 + L2 ge-0/0/1 + copy to ge-0/0/2 + irb.10
    let mut sess = CliSession::default();
    assert!(!execute_cli_line(&mut topo, &mut engine, srx, &mut sess, "configure").is_error);
    for cmd in [
        "set vlans OFFICE_F1 vlan-id 10",
        "set vlans OFFICE_F1 l3-interface irb.10",
        "set interfaces irb unit 10 family inet address 10.10.10.1/24",
        "set interfaces ge-0/0/0 unit 0 family inet address 10.10.0.101/24",
        "set interfaces ge-0/0/1 unit 0 family ethernet-switching vlan members OFFICE_F1",
        "edit interfaces",
        "copy ge-0/0/1 to ge-0/0/2",
        "top",
        "commit",
    ] {
        let out = execute_cli_line(&mut topo, &mut engine, srx, &mut sess, cmd);
        assert!(!out.is_error, "cmd '{cmd}' failed: {}", out.text);
    }

    let dev = &topo.devices[&srx];
    assert!(matches!(
        dev.interfaces["ge-0/0/0"].port_mode,
        SwitchPortMode::Routed
    ));
    assert!(matches!(
        dev.interfaces["ge-0/0/1"].port_mode,
        SwitchPortMode::Access { vlan_id: 10 }
    ));
    assert!(matches!(
        dev.interfaces["ge-0/0/2"].port_mode,
        SwitchPortMode::Access { vlan_id: 10 }
    ));

    // Legacy Non-ELS syntax rejected on SRX
    for bad in [
        "set interfaces ge-0/0/3 unit 0 family ethernet-switching port-mode access",
        "set interfaces vlan unit 20 family inet address 10.20.20.1/24",
        "set poe interface all",
    ] {
        let mut s = CliSession::default();
        let _ = execute_cli_line(&mut topo, &mut engine, srx, &mut s, "configure");
        let _ = execute_cli_line(&mut topo, &mut engine, srx, &mut s, bad);
        let c = execute_cli_line(&mut topo, &mut engine, srx, &mut s, "commit");
        assert!(c.is_error, "Legacy syntax '{bad}' should fail commit on SRX");
    }
}

#[test]
fn test_srx_l2_switching_and_l3_security_forwarding_and_jlab_roundtrip() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let srx = topo.add_device(DeviceKind::Srx, [100.0, 0.0]);
    let pc1 = topo.add_device(DeviceKind::Pc, [0.0, 0.0]);
    let pc2 = topo.add_device(DeviceKind::Pc, [0.0, 100.0]);
    let pc3 = topo.add_device(DeviceKind::Pc, [200.0, 0.0]);

    topo.connect(pc1, "eth0", srx, "ge-0/0/1").unwrap();
    topo.connect(pc2, "eth0", srx, "ge-0/0/2").unwrap();
    topo.connect(pc3, "eth0", srx, "ge-0/0/0").unwrap();

    setup_pc(&mut topo, pc1, "PC1", "10.10.10.11/24", "10.10.10.1");
    setup_pc(&mut topo, pc2, "PC2", "10.10.10.12/24", "10.10.10.1");
    setup_pc(&mut topo, pc3, "PC3", "203.0.113.10/24", "203.0.113.1");

    // Configure hybrid switching + irb.10 (trust) + routed ge-0/0/0 (untrust), NO policy yet
    cfg_commit(
        &mut topo,
        &mut engine,
        srx,
        &[
            "set vlans OFFICE_F1 vlan-id 10",
            "set vlans OFFICE_F1 l3-interface irb.10",
            "set interfaces irb unit 10 family inet address 10.10.10.1/24",
            "set interfaces ge-0/0/0 unit 0 family inet address 203.0.113.1/24",
            "set interfaces ge-0/0/1 unit 0 family ethernet-switching interface-mode access",
            "set interfaces ge-0/0/1 unit 0 family ethernet-switching vlan members OFFICE_F1",
            "set interfaces ge-0/0/2 unit 0 family ethernet-switching interface-mode access",
            "set interfaces ge-0/0/2 unit 0 family ethernet-switching vlan members OFFICE_F1",
            "set security zones security-zone trust interfaces irb.10 host-inbound-traffic system-services ping",
            "set security zones security-zone untrust interfaces ge-0/0/0.0 host-inbound-traffic system-services ping",
        ],
    );

    // 1. L2 switching between PC1 and PC2 in VLAN 10
    let ping_l2 = execute_pc_command(&mut topo, &mut engine, pc1, "ping 10.10.10.12 -n 2");
    assert!(
        ping_l2.contains(" 0% packet loss"),
        "L2 ping should succeed: {ping_l2}"
    );

    let mac_tbl = op(&mut topo, &mut engine, srx, "show ethernet-switching table");
    assert!(mac_tbl.contains("Routing instance : default-switch"), "{mac_tbl}");
    assert!(mac_tbl.contains("OFFICE_F1"), "{mac_tbl}");
    assert!(mac_tbl.contains("ge-0/0/1.0"), "{mac_tbl}");
    assert!(mac_tbl.contains("ge-0/0/2.0"), "{mac_tbl}");

    let es_ifs = op(&mut topo, &mut engine, srx, "show ethernet-switching interfaces");
    assert!(es_ifs.contains("ge-0/0/1.0"), "{es_ifs}");
    assert!(es_ifs.contains("ge-0/0/2.0"), "{es_ifs}");
    assert!(!es_ifs.contains("ge-0/0/0"), "Routed port excluded from ES list: {es_ifs}");

    // 2. L3 routed + security zone forwarding:
    // Adding an explicit deny-all policy (or enabling security policies without a trust->untrust permit) blocks transit traffic.
    cfg_commit(
        &mut topo,
        &mut engine,
        srx,
        &[
            "set security policies from-zone trust to-zone untrust policy deny-all match source-address any",
            "set security policies from-zone trust to-zone untrust policy deny-all match destination-address any",
            "set security policies from-zone trust to-zone untrust policy deny-all match application any",
            "set security policies from-zone trust to-zone untrust policy deny-all then deny",
        ],
    );
    let ping_denied = execute_pc_command(&mut topo, &mut engine, pc1, "ping 203.0.113.10 -n 1");
    assert!(
        ping_denied.contains("100% packet loss"),
        "Should be denied by deny-all policy: {ping_denied}"
    );

    // Replace with trust -> untrust permit policy
    cfg_commit(
        &mut topo,
        &mut engine,
        srx,
        &[
            "delete security policies from-zone trust to-zone untrust policy deny-all",
            "set security policies from-zone trust to-zone untrust policy allow-out match source-address any",
            "set security policies from-zone trust to-zone untrust policy allow-out match destination-address any",
            "set security policies from-zone trust to-zone untrust policy allow-out match application any",
            "set security policies from-zone trust to-zone untrust policy allow-out then permit",
        ],
    );

    let ping_ok = execute_pc_command(&mut topo, &mut engine, pc1, "ping 203.0.113.10 -n 2");
    assert!(
        ping_ok.contains(" 0% packet loss"),
        "Should pass with policy: {ping_ok}"
    );

    // 3. .jlab save/load round-trip preserves SRX hybrid config
    let json = save_to_string("srx-hybrid", &topo).expect("save .jlab");
    let loaded = load_from_string(&json).expect("load .jlab");
    let srx_loaded = &loaded.topology.devices[&srx];
    assert_eq!(srx_loaded.kind, DeviceKind::Srx);
    assert!(matches!(
        srx_loaded.interfaces["ge-0/0/0"].port_mode,
        SwitchPortMode::Routed
    ));
    assert!(matches!(
        srx_loaded.interfaces["ge-0/0/1"].port_mode,
        SwitchPortMode::Access { vlan_id: 10 }
    ));
    assert!(srx_loaded.vlans.contains_key(&10));
    assert!(srx_loaded.security.has_security_policies);
}
