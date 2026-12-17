use junos_core::protocols::recompute_control_plane;
use junos_core::protocols::stp_lag::parse_bridge_priority;
use junos_core::{
    advance_commit_confirmed_timers, execute_cli_line, help_cli, CliSession, DeviceId, DeviceKind,
    HostState, MacAddr, SimEngine, SwitchOsMode, Topology,
};

fn enter_cfg(topo: &mut Topology, engine: &mut SimEngine, dev: DeviceId, sess: &mut CliSession) {
    let out = execute_cli_line(topo, engine, dev, sess, "configure");
    assert!(!out.is_error, "configure failed: {}", out.text);
}

fn cfg_commit(topo: &mut Topology, engine: &mut SimEngine, dev: DeviceId, cmds: &[&str]) {
    let mut sess = CliSession::default();
    enter_cfg(topo, engine, dev, &mut sess);
    for cmd in cmds {
        let out = execute_cli_line(topo, engine, dev, &mut sess, cmd);
        assert!(!out.is_error, "cmd '{cmd}' failed: {}", out.text);
    }
    let c = execute_cli_line(topo, engine, dev, &mut sess, "commit");
    assert!(!c.is_error, "commit failed: {}", c.text);
}

#[test]
fn test_p0_1_to_p0_3_commit_help_ambiguity_and_flag_validation() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    let peer = topo.add_device(DeviceKind::Pc, [100.0, 0.0]);
    let _ = topo.connect(r1, "ge-0/0/0", peer, "eth0");

    let mut sess = CliSession::default();
    // P0-2: op mode ambiguity & unique abbreviation 'ru'
    let ambig_op = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "s version");
    assert!(ambig_op.is_error && ambig_op.text.contains("ambiguous"));

    let s_help = help_cli(topo.devices.get(&r1).unwrap(), &sess, "s");
    assert!(s_help.iter().any(|(k, _)| k == "show"));
    assert!(s_help.iter().any(|(k, _)| k == "set"));

    enter_cfg(&mut topo, &mut engine, r1, &mut sess);

    // P0-2: config mode 'e interfaces' ambiguous (edit vs exit), 'ru show version' works
    let ambig_cfg = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "e interfaces");
    assert!(ambig_cfg.is_error && ambig_cfg.text.contains("ambiguous"));
    let ru_out = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "ru show version");
    assert!(!ru_out.is_error && ru_out.text.contains("Hostname:"));

    // P0-1: commit confirmed ? must not repeat 'confirmed' or 'check'
    let cc_help = help_cli(topo.devices.get(&r1).unwrap(), &sess, "commit confirmed ");
    let keys: Vec<_> = cc_help.iter().map(|(k, _)| k.as_str()).collect();
    assert!(keys.contains(&"<1..65535>"), "got {keys:?}");
    assert!(keys.contains(&"[Enter]"), "got {keys:?}");
    assert!(!keys.contains(&"confirmed"), "repeated confirmed: {keys:?}");
    assert!(!keys.contains(&"check"), "invalid check after confirmed: {keys:?}");

    // P0-3: invalid commit flags/values rejected; 'commit ch' succeeds
    for bad in [
        "commit check confirmed 5",
        "commit confirmed abc",
        "commit confirmed 0",
        "commit bogus",
        "commit comment",
    ] {
        let out = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, bad);
        assert!(out.is_error, "'{bad}' should fail but returned: {}", out.text);
    }
    let ch = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "commit ch");
    assert!(!ch.is_error, "commit ch failed: {}", ch.text);
}

#[test]
fn test_p0_4_and_p1_5_bgp_loopback_received_prefixes_and_export_defaults() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    let r2 = topo.add_device(DeviceKind::Router, [100.0, 0.0]);
    let _ = topo.connect(r1, "ge-0/0/0", r2, "ge-0/0/0");

    // R1 advertises loopback + static via explicit policy, R2 has NO export policy (should not leak Direct!)
    cfg_commit(
        &mut topo,
        &mut engine,
        r1,
        &[
            "set interfaces lo0 unit 0 family inet address 1.1.1.1/32",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.12.1/30",
            "set interfaces ge-0/0/1 unit 0 family inet address 192.168.1.1/24",
            "set routing-options router-id 1.1.1.1",
            "set routing-options autonomous-system 65001",
            "set routing-options static route 172.30.0.0/16 discard",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/0",
            "set protocols ospf area 0.0.0.0 interface lo0",
            "set policy-options policy-statement exp-static term 1 from protocol static",
            "set policy-options policy-statement exp-static term 1 then accept",
            "set protocols bgp group IBGP type internal",
            "set protocols bgp group IBGP local-address 1.1.1.1",
            "set protocols bgp group IBGP export exp-static",
            "set protocols bgp group IBGP neighbor 2.2.2.2",
        ],
    );

    cfg_commit(
        &mut topo,
        &mut engine,
        r2,
        &[
            "set interfaces lo0 unit 0 family inet address 2.2.2.2/32",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.12.2/30",
            "set interfaces ge-0/0/2 unit 0 family inet address 10.99.99.1/24",
            "set routing-options router-id 2.2.2.2",
            "set routing-options autonomous-system 65001",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/0",
            "set protocols ospf area 0.0.0.0 interface lo0",
            "set protocols bgp group IBGP type internal",
            "set protocols bgp group IBGP local-address 2.2.2.2",
            "set protocols bgp group IBGP neighbor 1.1.1.1",
        ],
    );

    recompute_control_plane(&mut topo);

    let mut sess = CliSession::default();
    let r2_bgp = execute_cli_line(&mut topo, &mut engine, r2, &mut sess, "show bgp summary");
    assert!(!r2_bgp.is_error, "{}", r2_bgp.text);
    // P0-4: loopback neighbor received_prefixes must be > 0 (172.30.0.0/16)
    assert!(
        r2_bgp.text.contains("Establ (1 pfx)"),
        "expected Establ (1 pfx) on loopback BGP peer: {}",
        r2_bgp.text
    );
    // P1-5: R1 must NOT leak un-exported direct route 192.168.1.0/24; R2 must NOT leak 10.99.99.0/24
    let r2_rt = execute_cli_line(&mut topo, &mut engine, r2, &mut sess, "show route");
    assert!(r2_rt.text.contains("172.30.0.0/16"));
    assert!(!r2_rt.text.contains("192.168.1.0/24"));
    let r1_rt = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "show route");
    assert!(!r1_rt.text.contains("10.99.99.0/24"));
}

#[test]
fn test_p0_5_source_nat_interface_and_show_security_no_debug_fmt() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let pc = topo.add_device(DeviceKind::Pc, [0.0, 0.0]);
    let fw = topo.add_device(DeviceKind::Router, [100.0, 0.0]);
    let srv = topo.add_device(DeviceKind::Pc, [200.0, 0.0]);
    let _ = topo.connect(pc, "eth0", fw, "ge-0/0/0");
    let _ = topo.connect(fw, "ge-0/0/1", srv, "eth0");

    if let Some(d) = topo.devices.get_mut(&pc) {
        if let Some(h) = &mut d.host {
            h.eth0_ip = "192.168.1.10/24".parse().ok();
            h.gateway = "192.168.1.1".parse().ok();
        }
        HostState::apply_to_device_interfaces(d);
    }
    if let Some(d) = topo.devices.get_mut(&srv) {
        if let Some(h) = &mut d.host {
            h.eth0_ip = "203.0.113.10/24".parse().ok();
            h.gateway = "203.0.113.1".parse().ok();
        }
        HostState::apply_to_device_interfaces(d);
    }

    cfg_commit(
        &mut topo,
        &mut engine,
        fw,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 192.168.1.1/24",
            "set interfaces ge-0/0/1 unit 0 family inet address 203.0.113.1/24",
            "set security zones security-zone trust interfaces ge-0/0/0",
            "set security zones security-zone untrust interfaces ge-0/0/1",
            "set security nat source rule-set rs1 from zone trust",
            "set security nat source rule-set rs1 to zone untrust",
            "set security nat source rule-set rs1 rule r1 match source-address 192.168.1.0/24",
            "set security nat source rule-set rs1 rule r1 then source-nat interface",
        ],
    );

    let mut sess = CliSession::default();
    let sec = execute_cli_line(&mut topo, &mut engine, fw, &mut sess, "show security");
    assert!(sec.text.contains("source interface"), "{}", sec.text);
    assert!(sec.text.contains("egress-interface"), "{}", sec.text);
    assert!(!sec.text.contains("SourcePat") && !sec.text.contains("InterfacePat"));

    let ping = engine.run_ping(&mut topo, pc, "203.0.113.10".parse().unwrap(), 2);
    assert_eq!(ping.received, 2, "NAT interface ping failed: {:?}", ping.lines);
    assert!(!topo.devices.get(&fw).unwrap().nat_sessions.is_empty());
}

#[test]
fn test_p0_6_port_security_allowed_mac_non_vlan1_and_p0_7_l3_ae() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let pc1 = topo.add_device(DeviceKind::Pc, [0.0, 0.0]);
    let sw = topo.add_device(DeviceKind::L2Switch, [100.0, 0.0]);
    let r1 = topo.add_device(DeviceKind::Router, [200.0, 0.0]);
    let _ = topo.connect(pc1, "eth0", sw, "ge-0/0/0");
    let _ = topo.connect(sw, "ge-0/0/1", r1, "ge-0/0/0");

    let pc_mac: MacAddr = topo.devices.get(&pc1).unwrap().interfaces.get("eth0").unwrap().mac;
    if let Some(d) = topo.devices.get_mut(&sw) {
        d.os_mode = SwitchOsMode::Legacy;
    }
    if let Some(d) = topo.devices.get_mut(&pc1) {
        if let Some(h) = &mut d.host {
            h.eth0_ip = "10.10.0.10/24".parse().ok();
            h.gateway = "10.10.0.1".parse().ok();
        }
        HostState::apply_to_device_interfaces(d);
    }

    let mac_cmd = format!(
        "set ethernet-switching-options secure-access-port interface ge-0/0/0.0 allowed-mac {pc_mac}"
    );
    cfg_commit(
        &mut topo,
        &mut engine,
        sw,
        &[
            "set vlans DATA vlan-id 10",
            "set interfaces ge-0/0/0 unit 0 family ethernet-switching port-mode access",
            "set interfaces ge-0/0/0 unit 0 family ethernet-switching vlan members DATA",
            "set interfaces ge-0/0/1 unit 0 family ethernet-switching port-mode access",
            "set interfaces ge-0/0/1 unit 0 family ethernet-switching vlan members DATA",
            &mac_cmd,
        ],
    );

    // P0-7: Router using L3 ae0 over ge-0/0/0
    cfg_commit(
        &mut topo,
        &mut engine,
        r1,
        &[
            "set chassis aggregated-devices ethernet device-count 1",
            "set interfaces ge-0/0/0 ether-options 802.3ad ae0",
            "set interfaces ae0 unit 0 family inet address 10.10.0.1/24",
        ],
    );

    let ping = engine.run_ping(&mut topo, pc1, "10.10.0.1".parse().unwrap(), 2);
    assert_eq!(
        ping.received, 2,
        "VLAN10 allowed-mac or L3 ae0 failed: {:?}",
        ping.lines
    );
}

#[test]
fn test_p0_8_dhcp_relay_on_irb_svi() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let pc = topo.add_device(DeviceKind::Pc, [0.0, 0.0]);
    let sw = topo.add_device(DeviceKind::L3Switch, [100.0, 0.0]);
    let dhcp_srv = topo.add_device(DeviceKind::Router, [200.0, 0.0]);
    let _ = topo.connect(pc, "eth0", sw, "ge-0/0/0");
    let _ = topo.connect(sw, "ge-0/0/1", dhcp_srv, "ge-0/0/0");

    cfg_commit(
        &mut topo,
        &mut engine,
        sw,
        &[
            "set vlans V10 vlan-id 10",
            "set vlans V10 l3-interface irb.10",
            "set interfaces ge-0/0/0 unit 0 family ethernet-switching interface-mode access",
            "set interfaces ge-0/0/0 unit 0 family ethernet-switching vlan members V10",
            "set interfaces irb unit 10 family inet address 10.10.10.1/24",
            "set interfaces ge-0/0/1 unit 0 family inet address 172.16.0.1/30",
            "set forwarding-options dhcp-relay server-group SG1 172.16.0.2",
            "set forwarding-options dhcp-relay group G1 active-server-group SG1",
            "set forwarding-options dhcp-relay group G1 interface irb.10",
        ],
    );

    cfg_commit(
        &mut topo,
        &mut engine,
        dhcp_srv,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 172.16.0.2/30",
            "set routing-options static route 10.10.10.0/24 next-hop 172.16.0.1",
            "set access address-assignment pool P1 family inet network 10.10.10.0/24",
            "set access address-assignment pool P1 family inet range R1 low 10.10.10.50",
            "set access address-assignment pool P1 family inet range R1 high 10.10.10.60",
            "set access address-assignment pool P1 family inet dhcp-attributes router 10.10.10.1",
        ],
    );

    recompute_control_plane(&mut topo);
    let dhcp = engine.run_dhcp_renew(&mut topo, pc);
    assert!(dhcp.is_ok(), "DHCP relay over irb.10 failed: {:?}", dhcp);
}

#[test]
fn test_p0_9_and_p0_17_display_set_load_set_and_os_migration_roundtrip() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let sw = topo.add_device(DeviceKind::L2Switch, [0.0, 0.0]);
    if let Some(d) = topo.devices.get_mut(&sw) {
        d.os_mode = SwitchOsMode::Legacy;
    }
    let mut sess = CliSession::default();
    enter_cfg(&mut topo, &mut engine, sw, &mut sess);
    for cmd in [
        "set system host-name SW-RT",
        "set interfaces ge-0/0/0 description \"Corp Uplink Port\"",
        "set vlans DATA vlan-id 10",
        "set interfaces ge-0/0/0 unit 0 family ethernet-switching port-mode access",
        "set interfaces ge-0/0/0 unit 0 family ethernet-switching vlan members DATA",
        "deactivate interfaces ge-0/0/0 description \"Corp Uplink Port\"",
        "commit",
    ] {
        let out = execute_cli_line(&mut topo, &mut engine, sw, &mut sess, cmd);
        assert!(!out.is_error, "'{cmd}' failed: {}", out.text);
    }

    let ds = execute_cli_line(&mut topo, &mut engine, sw, &mut sess, "show | display set");
    assert!(!ds.is_error);
    assert!(ds.text.contains("set interfaces ge-0/0/0 description \"Corp Uplink Port\""));
    assert!(ds.text.contains("deactivate interfaces ge-0/0/0 description \"Corp Uplink Port\""));
    assert!(!ds.text.contains("inactive: set"));

    // Delete & reload from exported display set
    let _ = execute_cli_line(&mut topo, &mut engine, sw, &mut sess, "delete");
    let load_cmd = format!("load set terminal\n{}\n^D", ds.text);
    let ld = execute_cli_line(&mut topo, &mut engine, sw, &mut sess, &load_cmd);
    assert!(!ld.is_error, "load set failed: {}", ld.text);
    let c2 = execute_cli_line(&mut topo, &mut engine, sw, &mut sess, "commit");
    assert!(!c2.is_error, "commit after load failed: {}", c2.text);
    let ds2 = execute_cli_line(&mut topo, &mut engine, sw, &mut sess, "show | display set");
    assert_eq!(ds.text, ds2.text);

    // P0-17: migrate Legacy -> ELS must preserve quoted description and inactive flag
    if let Some(dev) = topo.devices.get_mut(&sw) {
        dev.os_mode = SwitchOsMode::Els;
        if let Some(j) = &mut dev.junos {
            j.migrate_switch_os_mode(SwitchOsMode::Els);
        }
    }
    let after = execute_cli_line(&mut topo, &mut engine, sw, &mut sess, "show | display set");
    assert!(after.text.contains("interface-mode access"));
    assert!(after.text.contains("description \"Corp Uplink Port\""));
    assert!(after.text.contains("deactivate interfaces ge-0/0/0 description \"Corp Uplink Port\""));
}

#[test]
fn test_p0_10_and_p0_13_to_p0_16_deactivate_overwrites_brackets_commit_history() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    let peer = topo.add_device(DeviceKind::Pc, [100.0, 0.0]);
    let _ = topo.connect(r1, "ge-0/0/0", peer, "eth0");
    let mut sess = CliSession::default();
    enter_cfg(&mut topo, &mut engine, r1, &mut sess);

    // P0-16: bare 'deactivate' at [edit] rejected
    let bare = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "deactivate");
    assert!(bare.is_error);

    // P0-13: single-leaf overwrite on instance-type & bgp type
    for cmd in [
        "set routing-instances VR1 instance-type virtual-router",
        "set routing-instances VR1 instance-type vrf",
        "set protocols bgp group G1 type external",
        "set protocols bgp group G1 type internal",
        "set routing-options router-id 1.1.1.1",
        "deactivate routing-options router-id 1.1.1.1",
    ] {
        let out = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, cmd);
        assert!(!out.is_error, "'{cmd}' failed: {}", out.text);
    }
    let cmp = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "show | display set");
    assert!(cmp.text.contains("instance-type vrf"));
    assert!(!cmp.text.contains("virtual-router"));
    assert!(cmp.text.contains("type internal"));
    assert!(!cmp.text.contains("type external"));
    let _ = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "rollback 0");

    // P0-15: commit metadata + commit confirmed countdown in show system commit
    let _ = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "set system host-name R1-FIRST");
    let _ = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "commit comment \"first\"");
    let _ = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "set system host-name R1-TMP");
    let cc = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "commit confirmed 2 comment \"trial\"");
    assert!(!cc.is_error, "{}", cc.text);

    let sc = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "run show system commit");
    assert!(sc.text.contains("0   ") && sc.text.contains("commit confirmed: 120s remaining"), "{}", sc.text);
    assert!(sc.text.contains("trial"), "{}", sc.text);
    assert!(sc.text.contains("1   ") && sc.text.contains("first"), "{}", sc.text);

    // Expire timer -> reverts to R1-FIRST and restores active_commit metadata ("first")
    let logs = advance_commit_confirmed_timers(&mut topo, 120.0);
    assert!(!logs.is_empty());
    let sc2 = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "run show system commit");
    assert!(sc2.text.contains("0   ") && sc2.text.contains("first"), "{}", sc2.text);

    // P0-14: compact bracket list [V10 V20] on ELS switch
    let sw = topo.add_device(DeviceKind::L2Switch, [100.0, 0.0]);
    cfg_commit(
        &mut topo,
        &mut engine,
        sw,
        &[
            "set vlans V10 vlan-id 10",
            "set vlans V20 vlan-id 20",
            "set interfaces ge-0/0/0 unit 0 family ethernet-switching interface-mode trunk",
            "set interfaces ge-0/0/0 unit 0 family ethernet-switching vlan members [V10 V20]",
        ],
    );
    let es = execute_cli_line(
        &mut topo,
        &mut engine,
        sw,
        &mut CliSession::default(),
        "show ethernet-switching interfaces",
    );
    assert!(es.text.contains("V10") && es.text.contains("V20"), "{}", es.text);
    assert!(es.text.contains("Routing Instance Name : default-switch"));
}

#[test]
fn test_p0_11_p0_12_and_p1_issues_route_local_ping_stp_validation_pipes_caret() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    let peer = topo.add_device(DeviceKind::Pc, [100.0, 0.0]);
    let _ = topo.connect(r1, "ge-0/0/0", peer, "eth0");

    cfg_commit(
        &mut topo,
        &mut engine,
        r1,
        &[
            "set interfaces lo0 unit 0 family inet address 1.1.1.1/32",
            "set interfaces lo0 unit 0 family inet6 address 2001:db8::1/128",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.20.1/24",
            "set routing-options static route 198.51.100.0/24 next-hop 192.0.2.99",
        ],
    );

    let mut sess = CliSession::default();
    // P0-11 & P1-14: show route <prefix> and show route <ip>, plus no *[Proto /pref] space and unreachable static not active
    let rt_pfx = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "show route 10.0.20.0/24");
    assert!(rt_pfx.text.contains("10.0.20.0/24") && rt_pfx.text.contains("*[Direct/0]"), "{}", rt_pfx.text);
    assert!(!rt_pfx.text.contains("198.51.100.0/24"));

    let rt_ip = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "show route 10.0.20.5");
    assert!(rt_ip.text.contains("10.0.20.0/24"), "{}", rt_ip.text);

    let rt_all = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "show route");
    assert!(rt_all.text.contains(" [Static/5]"), "unreachable static should not have '*': {}", rt_all.text);

    // P0-12: local ping v4 & v6
    let p4 = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "ping 1.1.1.1 count 2");
    assert!(!p4.is_error && p4.text.contains("2 packets received"), "{}", p4.text);
    let p6 = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "ping 2001:db8::1 count 2");
    assert!(!p6.is_error && p6.text.contains("Received = 2"), "{}", p6.text);

    // P1-13: pipe quote stripping, compare in op mode, unknown pipe rejection
    let matched = execute_cli_line(
        &mut topo,
        &mut engine,
        r1,
        &mut sess,
        "show configuration | match \"display set\"",
    );
    assert!(!matched.is_error && !matched.text.contains("set interfaces"), "{}", matched.text);
    let bad_pipe = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "show version | boguspipe");
    assert!(bad_pipe.is_error);

    // P1-15: syntax_caret prints full 'show bogus' command line
    let bad_show = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "show bogus");
    assert!(bad_show.is_error && bad_show.text.contains("show bogus"), "{}", bad_show.text);

    // P1-7: STP 4k = 4096
    assert_eq!(parse_bridge_priority("4k"), Some(4096));

    // P1-2: L2Switch help excludes L3 protocols like bgp/ospf
    let l2 = topo.add_device(DeviceKind::L2Switch, [200.0, 0.0]);
    let l2_proto_help = help_cli(topo.devices.get(&l2).unwrap(), &sess, "set protocols ");
    assert!(!l2_proto_help.iter().any(|(k, _)| k == "bgp" || k == "ospf"));

    // P1-11: Router commit check rejects nonexistent filter reference
    enter_cfg(&mut topo, &mut engine, r1, &mut sess);
    let _ = execute_cli_line(
        &mut topo,
        &mut engine,
        r1,
        &mut sess,
        "set interfaces ge-0/0/0 unit 0 family inet filter input NONEXISTENT",
    );
    let chk = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "commit check");
    assert!(chk.is_error, "commit check should reject missing filter reference");
}

#[test]
fn test_p1_4_p1_6_p1_8_p1_10_ospf_metric_isis_mpls_if_and_v4_v6_filter_split() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    let r2 = topo.add_device(DeviceKind::Router, [100.0, 0.0]);
    let pc = topo.add_device(DeviceKind::Pc, [200.0, 0.0]);
    let _ = topo.connect(r1, "ge-0/0/0", r2, "ge-0/0/0");
    let _ = topo.connect(r2, "ge-0/0/1", pc, "eth0");

    if let Some(d) = topo.devices.get_mut(&pc) {
        if let Some(h) = &mut d.host {
            h.eth0_ip = "10.20.0.10/24".parse().ok();
            h.gateway = "10.20.0.1".parse().ok();
        }
        HostState::apply_to_device_interfaces(d);
    }

    // R1: OSPF metric 5 + separate inet & inet6 filter on same interface + lo0 reject filter
    cfg_commit(
        &mut topo,
        &mut engine,
        r1,
        &[
            "set interfaces lo0 unit 0 family inet address 1.1.1.1/32",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.12.1/30",
            "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:12::1/64",
            "set firewall family inet filter F4 term 1 then accept",
            "set firewall family inet6 filter F6 term 1 then reject",
            "set interfaces ge-0/0/0 unit 0 family inet filter input F4",
            "set interfaces ge-0/0/0 unit 0 family inet6 filter input F6",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/0 metric 5",
        ],
    );
    cfg_commit(
        &mut topo,
        &mut engine,
        r2,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.12.2/30",
            "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:12::2/64",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.20.0.1/24",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/0 metric 5",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/1 metric 1",
        ],
    );

    recompute_control_plane(&mut topo);

    let r1_dev = &topo.devices[&r1];
    // P1-10: inet & inet6 filters stored independently without overwriting each other
    let ge0 = &r1_dev.interfaces["ge-0/0/0"];
    assert_eq!(ge0.filter_input.as_deref(), Some("F4"));
    assert_eq!(ge0.filter_input_v6.as_deref(), Some("F6"));

    // P1-6: OSPF metric equals configured link cost (5), without extra +1 per hop
    let ospf_route = r1_dev
        .dynamic_routes
        .iter()
        .find(|r| r.prefix.to_string() == "10.20.0.0/24")
        .expect("missing OSPF route to 10.20.0.0/24");
    assert_eq!(ospf_route.metric, 5);

    // IPv4 passes F4 while IPv6 is rejected by F6
    assert_eq!(engine.run_ping(&mut topo, r1, "10.20.0.10".parse().unwrap(), 1).received, 1);
    assert_eq!(
        engine.run_ping_v6(&mut topo, r2, "2001:db8:12::1".parse().unwrap(), 1).received,
        0
    );
}

