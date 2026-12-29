use junos_core::labs::{all_labs, build_lab, verify_lab};
use junos_core::{
    advance_commit_confirmed_timers, execute_cli_line, execute_pc_command_full, CliSession,
    DeviceKind, HostState, Ipv4Cidr, Ipv6Cidr, SimEngine, SwitchOsMode, Topology,
};

fn cfg(topo: &mut Topology, engine: &mut SimEngine, dev: junos_core::DeviceId, cmds: &[&str]) {
    let mut sess = CliSession::default();
    let r = execute_cli_line(topo, engine, dev, &mut sess, "configure");
    assert!(!r.is_error, "configure failed: {}", r.text);
    for cmd in cmds {
        let r = execute_cli_line(topo, engine, dev, &mut sess, cmd);
        assert!(!r.is_error, "cmd '{cmd}' failed: {}", r.text);
    }
    let c = execute_cli_line(topo, engine, dev, &mut sess, "commit");
    assert!(!c.is_error, "commit failed: {}", c.text);
}

#[test]
fn test_p0_svi_non_matching_vlan_id_and_ipv6_static_cli() {
    // Test SVI named irb.100 mapped to VLAN 10 (svi_vlan_id lookup!)
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let pc1 = topo.add_device(DeviceKind::Pc, [0.0, 0.0]);
    let sw = topo.add_device(DeviceKind::L3Switch, [100.0, 0.0]);
    let pc2 = topo.add_device(DeviceKind::Pc, [200.0, 0.0]);
    let _ = topo.connect(pc1, "eth0", sw, "ge-0/0/0");
    let _ = topo.connect(pc2, "eth0", sw, "ge-0/0/1");

    if let Some(d) = topo.devices.get_mut(&pc1) {
        if let Some(h) = &mut d.host {
            h.eth0_ip = "10.0.10.10/24".parse().ok();
            h.gateway = "10.0.10.1".parse().ok();
            h.eth0_ipv6 = "2001:db8:10::10/64".parse::<Ipv6Cidr>().ok();
            h.ipv6_gateway = "2001:db8:10::1".parse().ok();
        }
        HostState::apply_to_device_interfaces(d);
    }
    if let Some(d) = topo.devices.get_mut(&pc2) {
        if let Some(h) = &mut d.host {
            h.eth0_ip = "10.0.20.20/24".parse().ok();
            h.gateway = "10.0.20.1".parse().ok();
            h.eth0_ipv6 = "2001:db8:20::20/64".parse::<Ipv6Cidr>().ok();
            h.ipv6_gateway = "2001:db8:20::1".parse().ok();
        }
        HostState::apply_to_device_interfaces(d);
    }

    cfg(
        &mut topo,
        &mut engine,
        sw,
        &[
            "set vlans alpha vlan-id 10",
            "set vlans alpha l3-interface irb.100",
            "set vlans beta vlan-id 20",
            "set vlans beta l3-interface irb.200",
            "set interfaces irb unit 100 family inet address 10.0.10.1/24",
            "set interfaces irb unit 200 family inet address 10.0.20.1/24",
            "set interfaces irb unit 100 family inet6 address 2001:db8:10::1/64",
            "set interfaces irb unit 200 family inet6 address 2001:db8:20::1/64",
            "set interfaces ge-0/0/0 unit 0 family ethernet-switching interface-mode access",
            "set interfaces ge-0/0/0 unit 0 family ethernet-switching vlan members alpha",
            "set interfaces ge-0/0/1 unit 0 family ethernet-switching interface-mode access",
            "set interfaces ge-0/0/1 unit 0 family ethernet-switching vlan members beta",
        ],
    );

    let p4 = engine.run_ping(&mut topo, pc1, "10.0.20.20".parse().unwrap(), 2);
    assert_eq!(p4.received, 2, "SVI irb.100->irb.200 ping failed: {:?}", p4.lines);

    // IPv6 static route + inet6.0 show route + Junos CLI ping v6
    let r1 = topo.add_device(DeviceKind::Router, [0.0, 100.0]);
    let r2 = topo.add_device(DeviceKind::Router, [100.0, 100.0]);
    let _ = topo.connect(r1, "ge-0/0/0", r2, "ge-0/0/0");
    cfg(
        &mut topo,
        &mut engine,
        r1,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:12::1/64",
            "set routing-options rib inet6.0 static route 2001:db8:99::/64 next-hop 2001:db8:12::2",
        ],
    );
    cfg(
        &mut topo,
        &mut engine,
        r2,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:12::2/64",
            "set interfaces lo0 unit 0 family inet6 address 2001:db8:99::1/64",
            "set routing-options rib inet6.0 static route 2001:db8:12::/64 next-hop 2001:db8:12::1",
        ],
    );

    let mut sess = CliSession::default();
    let rt6 = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "show route table inet6.0");
    assert!(rt6.text.contains("2001:db8:99::/64"), "{}", rt6.text);
    let ping6 = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "ping 2001:db8:99::1 count 2");
    assert!(ping6.text.contains("Received = 2"), "{}", ping6.text);
}

#[test]
fn test_p0_commit_confirmed_auto_rollback_and_firewall() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    let r2 = topo.add_device(DeviceKind::Router, [100.0, 0.0]);
    let _ = topo.connect(r1, "ge-0/0/0", r2, "ge-0/0/0");

    cfg(&mut topo, &mut engine, r1, &["set system host-name BEFORE", "set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/30"]);
    cfg(&mut topo, &mut engine, r2, &["set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.2/30"]);

    let mut sess = CliSession::default();
    let _ = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "configure");
    let _ = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "set system host-name AFTER");
    let _ = execute_cli_line(
        &mut topo,
        &mut engine,
        r1,
        &mut sess,
        "set firewall family inet filter block-icmp term t1 from protocol icmp",
    );
    let _ = execute_cli_line(
        &mut topo,
        &mut engine,
        r1,
        &mut sess,
        "set firewall family inet filter block-icmp term t1 then count drops",
    );
    let _ = execute_cli_line(
        &mut topo,
        &mut engine,
        r1,
        &mut sess,
        "set firewall family inet filter block-icmp term t1 then discard",
    );
    let _ = execute_cli_line(
        &mut topo,
        &mut engine,
        r1,
        &mut sess,
        "set firewall family inet filter block-icmp term t2 then accept",
    );
    let _ = execute_cli_line(
        &mut topo,
        &mut engine,
        r1,
        &mut sess,
        "set interfaces ge-0/0/0 unit 0 family inet filter input block-icmp",
    );
    let cc = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "commit confirmed 1");
    assert!(!cc.is_error, "{}", cc.text);
    assert_eq!(topo.devices[&r1].name, "AFTER");

    // While firewall filter is active, ICMP from R2 -> R1 is discarded and counted
    let blocked = engine.run_ping(&mut topo, r2, "10.0.0.1".parse().unwrap(), 1);
    assert_eq!(blocked.received, 0);
    assert_eq!(topo.devices[&r1].firewall_counters.get("drops").copied(), Some(1));

    // Expire commit confirmed timer (60s) -> automatically rolls back to BEFORE and unblocks ICMP!
    let notices = advance_commit_confirmed_timers(&mut topo, 65.0);
    assert_eq!(notices.len(), 1);
    assert_eq!(topo.devices[&r1].name, "BEFORE");
    let unblocked = engine.run_ping(&mut topo, r2, "10.0.0.1".parse().unwrap(), 1);
    assert_eq!(unblocked.received, 1);
}

#[test]
fn test_p0_real_lldp_and_port_security() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let sw = topo.add_device(DeviceKind::L2Switch, [0.0, 0.0]);
    let pc = topo.add_device(DeviceKind::Pc, [100.0, 0.0]);
    let _ = topo.connect(sw, "ge-0/0/0", pc, "eth0");

    if let Some(d) = topo.devices.get_mut(&sw) {
        d.set_switch_os_mode(SwitchOsMode::Legacy);
    }
    if let Some(d) = topo.devices.get_mut(&pc) {
        if let Some(h) = &mut d.host {
            h.eth0_ip = "192.168.1.10/24".parse().ok();
        }
        HostState::apply_to_device_interfaces(d);
    }

    // Inject real LLDP frame exchange across topology
    engine.send_lldp_discovery(&mut topo);
    let mut sess = CliSession::default();
    let lldp = execute_cli_line(&mut topo, &mut engine, sw, &mut sess, "show lldp neighbors");
    assert!(lldp.text.contains("PC"), "LLDP output missing PC: {}", lldp.text);

    // Enable Port Security requiring specific wrong static MAC with shutdown action
    cfg(
        &mut topo,
        &mut engine,
        sw,
        &[
            "set ethernet-switching-options secure-access-port interface ge-0/0/0 mac-limit 1",
            "set ethernet-switching-options secure-access-port interface ge-0/0/0 mac-limit action shutdown",
            "set ethernet-switching-options secure-access-port interface ge-0/0/0 allowed-mac 02:99:99:99:99:99 vlan default",
        ],
    );

    // Attempt ARP/Ping from PC -> SW rejects unauthorized MAC and shuts down port
    let _ = engine.run_ping(&mut topo, pc, "192.168.1.1".parse().unwrap(), 1);
    assert!(!topo.devices[&sw].interfaces["ge-0/0/0"].admin_up);
}

#[test]
fn test_p1_isis_rip_and_dhcp_relay() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    let r2 = topo.add_device(DeviceKind::Router, [100.0, 0.0]);
    let r3 = topo.add_device(DeviceKind::Router, [200.0, 0.0]);
    let _ = topo.connect(r1, "ge-0/0/0", r2, "ge-0/0/0");
    let _ = topo.connect(r2, "ge-0/0/1", r3, "ge-0/0/0");

    // R1 <-> R2 IS-IS (with authentic `family iso` + lo0 ISO NET), R2 <-> R3 RIP
    cfg(
        &mut topo,
        &mut engine,
        r1,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.1.0.1/30",
            "set interfaces ge-0/0/0 unit 0 family iso",
            "set interfaces lo0 unit 0 family inet address 10.11.11.1/24",
            "set interfaces lo0 unit 0 family iso address 49.0001.0000.0000.0001.00",
            "set protocols isis interface ge-0/0/0",
            "set protocols isis interface lo0",
        ],
    );
    cfg(
        &mut topo,
        &mut engine,
        r2,
        &[
            "set interfaces lo0 unit 0 family iso address 49.0001.0000.0000.0002.00",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.1.0.2/30",
            "set interfaces ge-0/0/0 unit 0 family iso",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.2.0.1/30",
            "set interfaces ge-0/0/1 unit 0 family iso",
            "set protocols isis interface ge-0/0/0",
            "set protocols isis interface ge-0/0/1",
            "set protocols rip group rip-grp neighbor ge-0/0/1",
        ],
    );
    cfg(
        &mut topo,
        &mut engine,
        r3,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.2.0.2/30",
            "set interfaces lo0 unit 0 family inet address 10.33.33.1/24",
            "set protocols rip group rip-grp neighbor ge-0/0/0",
        ],
    );

    assert!(topo.devices[&r1].isis_adjacencies.iter().any(|a| a.state == "Up"));
    assert!(topo.devices[&r2].rip_neighbors.iter().any(|r| r.interface == "ge-0/0/1"));
    assert_eq!(engine.run_ping(&mut topo, r1, "10.2.0.1".parse().unwrap(), 1).received, 1);

    // Also test Junos DHCP Server Pool on Router + DHCP Renew from PC
    let mut dhcp_topo = Topology::new();
    let mut dhcp_eng = SimEngine::new();
    let dr = dhcp_topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    let pc = dhcp_topo.add_device(DeviceKind::Pc, [100.0, 0.0]);
    let _ = dhcp_topo.connect(pc, "eth0", dr, "ge-0/0/0");
    if let Some(d) = dhcp_topo.devices.get_mut(&pc) {
        if let Some(h) = &mut d.host {
            h.ipv4_mode = junos_core::Ipv4ConfigMode::Dhcp;
            h.eth0_ip = None;
        }
        HostState::apply_to_device_interfaces(d);
    }
    cfg(
        &mut dhcp_topo,
        &mut dhcp_eng,
        dr,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 192.168.50.1/24",
            "set access address-assignment pool lan-pool family inet network 192.168.50.0/24",
            "set access address-assignment pool lan-pool family inet range r1 low 192.168.50.100",
            "set access address-assignment pool lan-pool family inet range r1 high 192.168.50.200",
            "set access address-assignment pool lan-pool family inet dhcp-attributes router 192.168.50.1",
        ],
    );
    let out = execute_pc_command_full(&mut dhcp_topo, &mut dhcp_eng, pc, "ipconfig /renew");
    assert!(
        dhcp_topo.devices[&pc]
            .host
            .as_ref()
            .and_then(|h| h.eth0_ip)
            .is_some_and(|c: Ipv4Cidr| c.addr.octets()[0] == 192),
        "DHCP renew failed: {}",
        out.output
    );
}

#[test]
fn test_p1_capwap_routed_ap_adoption() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let ap = topo.add_device(DeviceKind::WirelessAp, [0.0, 0.0]);
    let r1 = topo.add_device(DeviceKind::Router, [100.0, 0.0]);
    let ac = topo.add_device(DeviceKind::WlcClassic, [200.0, 0.0]);
    let _ = topo.connect(ap, "ge-0/0/0", r1, "ge-0/0/0");
    let _ = topo.connect(r1, "ge-0/0/1", ac, "ge-0/0/0");

    if let Some(d) = topo.devices.get_mut(&ap) {
        if let Some(a) = &mut d.ap {
            a.gateway = Some("10.10.0.1".parse().unwrap());
            a.controller_ip = Some("10.20.0.2".parse().unwrap());
        }
        if let Some(iface) = d.interfaces.get_mut("ge-0/0/0") {
            iface.ipv4 = vec!["10.10.0.10/24".parse().unwrap()];
        }
    }
    if let Some(d) = topo.devices.get_mut(&ac) {
        if let Some(a) = &mut d.ac {
            a.gateway = Some("10.20.0.1".parse().unwrap());
        }
        if let Some(iface) = d.interfaces.get_mut("ge-0/0/0") {
            iface.ipv4 = vec!["10.20.0.2/24".parse().unwrap()];
        }
    }
    cfg(
        &mut topo,
        &mut engine,
        r1,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.10.0.1/24",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.20.0.1/24",
        ],
    );

    let adopted = engine.adopt_ap_capwap(&mut topo, ap).expect("CAPWAP adoption should succeed");
    assert_eq!(adopted, ac);
    assert_eq!(topo.devices[&ap].ap.as_ref().unwrap().adopted_by, Some(ac));
}

#[test]
fn test_p1_all_curated_labs_build_and_verify() {
    let specs = all_labs();
    assert_eq!(specs.len(), 10, "Expected 10 curated labs");
    for spec in specs {
        let mut topo = build_lab(spec.id).expect("lab must build");
        let mut engine = SimEngine::new();
        let report = verify_lab(spec.id, &mut topo, &mut engine);
        for chk in &report.checks {
            assert!(
                chk.passed,
                "Lab '{}' check '{}' failed: {}",
                spec.id, chk.name, chk.detail
            );
        }
        assert!(report.all_passed(), "Lab '{}' did not pass all checks", spec.id);
    }
}
