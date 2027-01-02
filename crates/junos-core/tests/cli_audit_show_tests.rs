use junos_core::{
    execute_cli_line, CliSession, DeviceId, DeviceKind, SimEngine, SwitchOsMode, Topology,
};
use std::net::Ipv4Addr;

fn op(topo: &mut Topology, engine: &mut SimEngine, id: DeviceId, cmd: &str) -> (bool, String) {
    let mut sess = CliSession::default();
    let out = execute_cli_line(topo, engine, id, &mut sess, cmd);
    (out.is_error, out.text)
}

fn cfg_commit(topo: &mut Topology, engine: &mut SimEngine, id: DeviceId, cmds: &[&str]) {
    let mut sess = CliSession::default();
    assert!(!execute_cli_line(topo, engine, id, &mut sess, "configure").is_error);
    for cmd in cmds {
        let out = execute_cli_line(topo, engine, id, &mut sess, cmd);
        assert!(!out.is_error, "config cmd '{cmd}' failed: {}", out.text);
    }
    let c = execute_cli_line(topo, engine, id, &mut sess, "commit");
    assert!(!c.is_error, "commit failed: {}", c.text);
}

#[test]
fn test_show_platform_and_os_mode_gating() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let r = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    let l2 = topo.add_device_with_mode(DeviceKind::L2Switch, SwitchOsMode::Els, [100.0, 0.0]);
    let l2_leg = topo.add_device_with_mode(DeviceKind::L2Switch, SwitchOsMode::Legacy, [200.0, 0.0]);

    // L3-only rejected on L2Switch
    for cmd in [
        "show bgp summary",
        "show ospf neighbor",
        "show security zones",
        "show mpls lsp",
        "show dhcp server",
        "show system services dhcp binding",
    ] {
        let (err, msg) = op(&mut topo, &mut engine, l2, cmd);
        assert!(err, "L2Switch should reject '{cmd}', got ok: {msg}");
    }

    // Switch-only rejected on Router
    for cmd in [
        "show ethernet-switching table",
        "show vlans",
        "show spanning-tree bridge",
        "show poe controller",
    ] {
        let (err, msg) = op(&mut topo, &mut engine, r, cmd);
        assert!(err, "Router should reject '{cmd}', got ok: {msg}");
    }

    // Legacy-only rejected on ELS switch, allowed on Legacy switch (PoE is supported on both ELS and Legacy switches)
    let (poe_err_els, poe_msg_els) = op(&mut topo, &mut engine, l2, "show poe controller");
    assert!(!poe_err_els, "ELS switch should accept 'show poe controller', got err: {poe_msg_els}");
    let (poe_err_leg, poe_msg_leg) = op(&mut topo, &mut engine, l2_leg, "show poe controller");
    assert!(!poe_err_leg, "Legacy switch should accept 'show poe controller', got err: {poe_msg_leg}");

    for cmd in [
        "show ethernet-switching mac-learning-log",
        "show ethernet-switching statistics",
    ] {
        let (err_els, msg_els) = op(&mut topo, &mut engine, l2, cmd);
        assert!(err_els, "ELS switch should reject '{cmd}', got ok: {msg_els}");
        let (err_leg, msg_leg) = op(&mut topo, &mut engine, l2_leg, cmd);
        assert!(!err_leg, "Legacy switch should accept '{cmd}', got err: {msg_leg}");
    }
}

#[test]
fn test_show_system_rollback_pipe_compare() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let r = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    cfg_commit(&mut topo, &mut engine, r, &["set system host-name R-OLD"]);
    cfg_commit(&mut topo, &mut engine, r, &["set system host-name R-NEW"]);

    let (err, txt) = op(&mut topo, &mut engine, r, "show system rollback 1 | compare");
    assert!(!err, "rollback | compare errored: {txt}");
    assert!(txt.contains("R-OLD") && txt.contains("R-NEW"), "expected diff, got:\n{txt}");
}

#[test]
fn test_show_version_model_consistency_and_router_no_els() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let r = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    let l3_leg = topo.add_device_with_mode(DeviceKind::L3Switch, SwitchOsMode::Legacy, [100.0, 0.0]);

    let (_, r_ver) = op(&mut topo, &mut engine, r, "show version");
    assert!(!r_ver.contains("(ELS)"), "Router version must not show (ELS): {r_ver}");
    let (_, r_lldp) = op(&mut topo, &mut engine, r, "show lldp local-information");
    assert!(!r_lldp.contains("(ELS)"), "Router lldp local-info must not show (ELS): {r_lldp}");
    assert!(r_lldp.contains("vMX-Lite"), "{r_lldp}");

    let (_, sw_ver) = op(&mut topo, &mut engine, l3_leg, "show version");
    let (_, sw_hw) = op(&mut topo, &mut engine, l3_leg, "show chassis hardware");
    let (_, sw_lldp) = op(&mut topo, &mut engine, l3_leg, "show lldp local-information");
    assert!(sw_ver.contains("12.3R6.6") && sw_lldp.contains("12.3R6.6"));
    assert!(sw_ver.to_ascii_lowercase().contains("ex2200-c-12t-2g"), "{sw_ver}");
    assert!(sw_hw.contains("EX2200-C-12T-2G"), "{sw_hw}");
    assert!(sw_lldp.contains("EX2200-C-12T-2G"), "{sw_lldp}");
}

#[test]
fn test_show_vlans_and_ethernet_switching_table_validation() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let sw = topo.add_device_with_mode(DeviceKind::L2Switch, SwitchOsMode::Legacy, [0.0, 0.0]);

    // Empty VLAN list still errors for bogus target name
    let (err, _) = op(&mut topo, &mut engine, sw, "show vlans bogus");
    assert!(err, "expected error for 'show vlans bogus' when empty");

    cfg_commit(
        &mut topo,
        &mut engine,
        sw,
        &[
            "set vlans br vlan-id 20",
            "set vlans TAGGED vlan-id 30",
            "set interfaces ge-0/0/0 unit 0 family ethernet-switching port-mode access",
            "set interfaces ge-0/0/0 unit 0 family ethernet-switching vlan members br",
            "set interfaces ge-0/0/1 unit 0 family ethernet-switching port-mode trunk",
            "set interfaces ge-0/0/1 unit 0 family ethernet-switching vlan members TAGGED",
        ],
    );

    // Exact VLAN name 'br' must not be hijacked as 'brief'
    let (err, txt) = op(&mut topo, &mut engine, sw, "show vlans br");
    assert!(!err && txt.contains("802.1Q Tag: 20"), "got: {txt}");

    // Extra arg rejected
    let (err, _) = op(&mut topo, &mut engine, sw, "show vlans brief br extra");
    assert!(err, "expected error for extra arg to show vlans");

    // Summary reflects real tagged/untagged counts
    let (err, sum) = op(&mut topo, &mut engine, sw, "show vlans summary");
    assert!(!err, "{sum}");
    assert!(sum.contains("Tagged VLANs: 1, Untagged VLANs: 2"), "got: {sum}");

    // Ethernet-switching table validates numeric VLAN ID & interface existence
    assert!(op(&mut topo, &mut engine, sw, "show ethernet-switching table vlan 999").0);
    assert!(op(&mut topo, &mut engine, sw, "show ethernet-switching table interface ge-0/0/99").0);
    let (err, es_sum) = op(&mut topo, &mut engine, sw, "show ethernet-switching table summary vlan 20");
    assert!(!err, "{es_sum}");
    assert!(es_sum.contains("Static entries"), "{es_sum}");
    assert!(es_sum.contains("Flood entries                       : 1"), "{es_sum}");
}

#[test]
fn test_show_lldp_respects_disabled_peer() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let sw1 = topo.add_device_with_mode(DeviceKind::L2Switch, SwitchOsMode::Els, [0.0, 0.0]);
    let sw2 = topo.add_device_with_mode(DeviceKind::L2Switch, SwitchOsMode::Els, [100.0, 0.0]);
    topo.connect(sw1, "ge-0/0/0", sw2, "ge-0/0/0").unwrap();

    cfg_commit(&mut topo, &mut engine, sw2, &["set system host-name PEER-NO-LLDP", "set protocols lldp disable"]);
    let (err, txt) = op(&mut topo, &mut engine, sw1, "show lldp neighbors");
    assert!(!err);
    assert!(!txt.contains("PEER-NO-LLDP"), "must not fabricate neighbor when peer disabled LLDP: {txt}");
}

#[test]
fn test_show_route_summary_forwarding_table_terse_and_v6_vrf() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let r = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    cfg_commit(
        &mut topo,
        &mut engine,
        r,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24",
            "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8::1/64",
            "set routing-options static route 192.0.2.0/24 next-hop 10.99.99.99",
            "set routing-instances CUST instance-type vrf",
            "set routing-instances CUST route-distinguisher 65000:1",
            "set routing-instances CUST interface ge-0/0/1.0",
        ],
    );
    // Mark ge-0/0/0 up so Direct/Local/inet6 routes appear
    topo.devices.get_mut(&r).unwrap().interfaces.get_mut("ge-0/0/0").unwrap().link_up = true;

    let (err, sum_static) = op(&mut topo, &mut engine, r, "show route summary protocol static");
    assert!(!err, "{sum_static}");
    assert!(sum_static.contains("Static:") && !sum_static.contains("Direct:"), "{sum_static}");
    assert!(sum_static.contains("0 active"), "unreachable static should be 0 active: {sum_static}");

    let (err, ft) = op(&mut topo, &mut engine, r, "show route forwarding-table");
    assert!(!err && ft.contains("inet.0") && ft.contains("inet6.0"), "{ft}");

    let (err, vrf6) = op(&mut topo, &mut engine, r, "show route table CUST.inet6.0");
    assert!(!err, "CUST.inet6.0 should be accepted: {vrf6}");
}

#[test]
fn test_show_firewall_security_log_poe_and_alarms() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let r = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    let srx = topo.add_device(DeviceKind::Srx, [50.0, 0.0]);
    let sw = topo.add_device_with_mode(DeviceKind::L2Switch, SwitchOsMode::Legacy, [100.0, 0.0]);

    // Missing firewall counter errors instead of fabricating 0
    let (err, _) = op(&mut topo, &mut engine, r, "show firewall counter nonexistent");
    assert!(err);

    // Router rejects `show security`; SRX defaults to Flow based even with 0 zones
    assert!(op(&mut topo, &mut engine, r, "show security flow status").0);
    let (_, fs) = op(&mut topo, &mut engine, srx, "show security flow status");
    assert!(fs.contains("Flow based"), "{fs}");

    // show security zones unknown returns error; terse includes junos-host
    assert!(op(&mut topo, &mut engine, srx, "show security zones does-not-exist").0);
    let (_, zt) = op(&mut topo, &mut engine, srx, "show security zones terse");
    assert!(zt.contains("junos-host"), "{zt}");

    // show security nat missing named pool/rule errors
    assert!(op(&mut topo, &mut engine, srx, "show security nat source pool missing-pool").0);
    assert!(op(&mut topo, &mut engine, srx, "show security nat static rule missing-rule").0);

    // show log <file> produces distinct file-specific output
    let (_, l_msg) = op(&mut topo, &mut engine, r, "show log messages");
    let (_, l_kmd) = op(&mut topo, &mut engine, r, "show log kmd");
    let (_, l_dcd) = op(&mut topo, &mut engine, r, "show log dcd");
    assert_ne!(l_msg, l_kmd);
    assert_ne!(l_msg, l_dcd);
    assert!(l_kmd.contains("kmd"), "{l_kmd}");
    assert!(l_dcd.contains("dcd"), "{l_dcd}");

    // show poe interface excludes lo0
    let (_, poe) = op(&mut topo, &mut engine, sw, "show poe interface");
    assert!(!poe.contains("lo0"), "{poe}");

    // Alarms reflect dev.security.alarms
    topo.devices.get_mut(&r).unwrap().security.alarms.push("TEST_ALARM".into());
    assert!(op(&mut topo, &mut engine, r, "show system alarms").1.contains("TEST_ALARM"));
    assert!(op(&mut topo, &mut engine, r, "show chassis alarms").1.contains("TEST_ALARM"));

    // BGP Active peer shows 0/0 packets and neighbor <bad-ip> fails even when no peers exist
    let (err_bad_nb, _) = op(&mut topo, &mut engine, r, "show bgp neighbor 192.0.2.1");
    assert!(err_bad_nb);
    topo.devices.get_mut(&r).unwrap().bgp_peers.push(junos_core::protocols::types::BgpPeerState {
        group: "TEST".into(),
        peer_ip: Ipv4Addr::new(192, 0, 2, 2),
        peer_as: 65002,
        local_as: 65001,
        is_ibgp: false,
        established: false,
        received_prefixes: 0,
        export_policy: None,
        cluster_id: None,
        families: vec![],
        multihop_ttl: None,
        peer_ip_v6: None,
        local_ip_v6: None,
        active_prefixes_v6: 0,
        received_prefixes_v6: 0,
    });
    let (_, bgp_sum) = op(&mut topo, &mut engine, r, "show bgp summary");
    assert!(bgp_sum.contains("0       0"), "Active peer should have 0/0 pkts:\n{bgp_sum}");

    // Router non-SRX processes do not include flowd_srx on switches
    let (_, sw_procs) = op(&mut topo, &mut engine, sw, "show system processes");
    assert!(!sw_procs.contains("flowd_srx"), "{sw_procs}");
}
