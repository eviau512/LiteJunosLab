use junos_core::{
    complete_cli_with_trigger, execute_cli_line, help_cli, load_from_string, save_to_string,
    CliSession, CompletionTrigger, DeviceKind, HttpProbeResult, SimEngine, SimMode, SwitchOsMode,
    Topology,
};

#[test]
fn test_junos_ast_commit_rollback_and_pipes() {
    let mut topo = Topology::new();
    let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    let mut engine = SimEngine::new();
    let mut sess = CliSession::default();

    let out = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "configure");
    assert!(!out.is_error);
    assert!(out.text.contains("[edit]"));

    execute_cli_line(
        &mut topo,
        &mut engine,
        r1,
        &mut sess,
        "set system host-name Core-R1",
    );
    execute_cli_line(
        &mut topo,
        &mut engine,
        r1,
        &mut sess,
        "set interfaces lo0 unit 0 family inet address 10.255.0.1/32",
    );

    let cmp = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "show | compare");
    assert!(cmp.text.contains("+ set system host-name Core-R1"));
    assert!(cmp
        .text
        .contains("+ set interfaces lo0 unit 0 family inet address 10.255.0.1/32"));

    let check = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "commit check");
    assert!(!check.is_error);
    assert!(check.text.contains("configuration check succeeds"));

    let commit = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "commit and-quit");
    assert!(!commit.is_error);
    assert!(commit.text.contains("commit complete"));
    assert_eq!(topo.devices[&r1].name, "Core-R1");

    // Verify display set & rollback
    let disp = execute_cli_line(
        &mut topo,
        &mut engine,
        r1,
        &mut sess,
        "show configuration | display set",
    );
    assert!(disp
        .text
        .contains("set interfaces lo0 unit 0 family inet address 10.255.0.1/32"));

    execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "configure");
    execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "rollback 1");
    execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "commit");
    assert_eq!(topo.devices[&r1].name, "R1");
}

#[test]
fn test_els_vs_legacy_validation() {
    let mut topo = Topology::new();
    let sw = topo.add_device(DeviceKind::L2Switch, [0.0, 0.0]);
    let mut engine = SimEngine::new();
    let mut sess = CliSession::default();

    execute_cli_line(&mut topo, &mut engine, sw, &mut sess, "configure");
    // Try Legacy syntax on ELS switch -> should fail commit
    execute_cli_line(
        &mut topo,
        &mut engine,
        sw,
        &mut sess,
        "set interfaces ge-0/0/0 unit 0 family ethernet-switching port-mode access",
    );
    let res = execute_cli_line(&mut topo, &mut engine, sw, &mut sess, "commit");
    assert!(res.is_error);
    assert!(res.text.contains("Legacy Non-ELS"));

    // Switch OS mode to Legacy -> commit should succeed!
    topo.devices
        .get_mut(&sw)
        .unwrap()
        .set_switch_os_mode(SwitchOsMode::Legacy);
    let res2 = execute_cli_line(&mut topo, &mut engine, sw, &mut sess, "commit");
    assert!(!res2.is_error);
}

#[test]
fn test_starter_els_legacy_lab_ping_traceroute_and_l2_traces() {
    let mut topo = Topology::starter_els_legacy_lab();
    let mut engine = SimEngine::new();

    let pc1_id = topo
        .devices
        .values()
        .find(|d| d.name == "PC1")
        .unwrap()
        .id;
    let pc2_ip = "10.0.20.20".parse().unwrap();

    let ping = engine.run_ping(&mut topo, pc1_id, pc2_ip, 3);
    assert_eq!(ping.received, 3, "ping lines: {:?}", ping.lines);

    // Verify PacketTraceRecord captured 802.1Q tag transitions on trunk/router-on-a-stick
    let has_8021q = engine
        .trace_log
        .iter()
        .any(|rec| rec.inbound_frame.vlan_tag.is_some_and(|t| t.vid == 10));
    assert!(has_8021q, "Expected 802.1Q VID=10 frame in trace_log");

    let tr = engine.run_traceroute(&mut topo, pc1_id, pc2_ip, 10);
    assert!(tr.reached);
    assert!(tr.hops.len() >= 2);
}

#[test]
fn test_wireless_ac_http_probe_and_failure() {
    let mut topo = Topology::starter_wireless_ac_lab();
    let mut engine = SimEngine::new();

    let admin_pc = topo
        .devices
        .values()
        .find(|d| d.name == "Admin-PC")
        .unwrap()
        .id;

    let res_wlc = engine.probe_http(&mut topo, admin_pc, "192.168.100.10".parse().unwrap(), 80, "/");
    assert!(
        matches!(res_wlc, HttpProbeResult::Reachable { status_code: 200, .. }),
        "WLC-Classic should be reachable: {res_wlc:?}"
    );

    let res_mist = engine.probe_http(&mut topo, admin_pc, "192.168.100.20".parse().unwrap(), 80, "/");
    assert!(
        matches!(res_mist, HttpProbeResult::Reachable { status_code: 200, .. }),
        "Mist-AC should be reachable: {res_mist:?}"
    );

    // Unreachable IP should fail
    let res_bad = engine.probe_http(&mut topo, admin_pc, "192.168.100.99".parse().unwrap(), 80, "/");
    assert!(matches!(res_bad, HttpProbeResult::Unreachable { .. }));
}

#[test]
fn test_jlab_save_load_roundtrip() {
    let topo = Topology::starter_els_legacy_lab();
    let json = save_to_string("ELS vs Legacy Lab", &topo).unwrap();
    let loaded = load_from_string(&json).unwrap();
    assert_eq!(loaded.name, "ELS vs Legacy Lab");
    assert_eq!(loaded.topology.devices.len(), topo.devices.len());
    assert_eq!(loaded.topology.links.len(), topo.links.len());
}

#[test]
fn test_cli_space_and_tab_completion() {
    let mut topo = Topology::new();
    let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    let mut engine = SimEngine::new();
    let mut sess = CliSession::default();

    let dev = &topo.devices[&r1];

    // Operational Space completion
    let res = complete_cli_with_trigger(dev, &sess, "sh", CompletionTrigger::Space);
    assert!(!res.ambiguous);
    assert_eq!(res.completed, "show ");

    let res = complete_cli_with_trigger(dev, &sess, "show int", CompletionTrigger::Space);
    assert!(!res.ambiguous);
    assert_eq!(res.completed, "show interfaces ");

    let res = complete_cli_with_trigger(dev, &sess, "show interfaces ter", CompletionTrigger::Space);
    assert!(!res.ambiguous);
    assert_eq!(res.completed, "show interfaces terse ");

    let res = complete_cli_with_trigger(dev, &sess, "conf", CompletionTrigger::Space);
    assert!(!res.ambiguous);
    assert_eq!(res.completed, "configure ");

    // Pipe Space completion
    let res = complete_cli_with_trigger(
        dev,
        &sess,
        "show configuration | disp",
        CompletionTrigger::Space,
    );
    assert!(!res.ambiguous);
    assert_eq!(res.completed, "show configuration | display ");

    // Tab LCP completion on interfaces
    let res = complete_cli_with_trigger(dev, &sess, "show interfaces ge", CompletionTrigger::Tab);
    assert!(res.ambiguous);
    assert_eq!(res.completed, "show interfaces ge-0/0/");

    // Configuration mode: ambiguous Space & freeform argument Space
    execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "configure");
    let dev = &topo.devices[&r1];

    let res = complete_cli_with_trigger(dev, &sess, "s", CompletionTrigger::Space);
    assert!(res.ambiguous);
    assert_eq!(res.completed, "s");
    assert!(res.matches.iter().any(|(k, _)| k == "set"));
    assert!(res.matches.iter().any(|(k, _)| k == "show"));

    let res = complete_cli_with_trigger(
        dev,
        &sess,
        "set system host-name MyRouter",
        CompletionTrigger::Space,
    );
    assert!(!res.ambiguous);
    assert_eq!(res.completed, "set system host-name MyRouter ");
}

#[test]
fn test_unit_help_subinterface_filter_and_legacy_palette_mode() {
    let mut topo = Topology::starter_els_legacy_lab();
    let r1 = topo
        .devices
        .values()
        .find(|d| d.name == "R1")
        .unwrap()
        .id;
    let mut engine = SimEngine::new();
    let mut sess = CliSession::default();
    execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "configure");

    let dev = &topo.devices[&r1];

    // 'set interfaces ?' should NOT expose logical sub-interfaces like ge-0/0/0.10
    let if_help = help_cli(dev, &sess, "set interfaces ");
    assert!(if_help.iter().any(|(k, _)| k == "ge-0/0/0"));
    assert!(!if_help.iter().any(|(k, _)| k == "ge-0/0/0.10"));

    // 'set interfaces ge-0/0/0 unit ?' should list configured unit 10 and <0..16385>
    let unit_help = help_cli(dev, &sess, "set interfaces ge-0/0/0 unit ");
    assert!(unit_help.iter().any(|(k, _)| k == "10"));
    assert!(unit_help.iter().any(|(k, _)| k == "<0..16385>"));

    // Space after typing unit number should NOT insert literal '<0..16385>'
    let unit_space = complete_cli_with_trigger(
        dev,
        &sess,
        "set interfaces ge-0/0/0 unit 0",
        CompletionTrigger::Space,
    );
    assert!(!unit_space.ambiguous);
    assert_eq!(unit_space.completed, "set interfaces ge-0/0/0 unit 0 ");

    // 'add_device_with_mode' creates Legacy L2Switch directly
    let sw_leg = topo.add_device_with_mode(DeviceKind::L2Switch, SwitchOsMode::Legacy, [0.0, 0.0]);
    assert_eq!(topo.devices[&sw_leg].os_mode, SwitchOsMode::Legacy);
}

#[test]
fn test_simulation_mode_step_by_step_hop_tracing() {
    let mut topo = Topology::starter_els_legacy_lab();
    let mut engine = SimEngine::new();
    engine.mode = SimMode::Simulation;

    let pc1_id = topo.devices.values().find(|d| d.name == "PC1").unwrap().id;
    let pc2_id = topo.devices.values().find(|d| d.name == "PC2").unwrap().id;
    let pc2_ip = "10.0.20.20".parse().unwrap();

    // Calling run_ping in Simulation mode must queue Hop 1 without draining
    let res = engine.run_ping(&mut topo, pc1_id, pc2_ip, 1);
    assert!(res.lines.iter().any(|l| l.contains("Simulation Mode")));
    assert!(engine.has_pending_events());
    assert!(engine.trace_log.is_empty());

    let mut steps = 0usize;
    while engine.has_pending_events() && steps < 40 {
        let prev_len = engine.trace_log.len();
        let produced = engine.step_simulation(&mut topo);
        assert!(!produced.is_empty());
        assert!(engine.trace_log.len() > prev_len);
        steps += 1;
    }

    assert!(!engine.has_pending_events());
    assert!(steps >= 4, "expected multi-hop stepping, got {steps}");
    assert!(engine.trace_log.iter().any(|r| r.device_name == "SW1-ELS"));
    assert!(engine.trace_log.iter().any(|r| r.device_name == "R1"));
    assert!(engine.trace_log.iter().any(|r| r.device_name == "SW2-Legacy"));
    assert!(engine.trace_log.iter().any(|r| r.device_name == "PC2"));

    // Test start_quick_ping_pdu in Simulation mode
    engine.clear_traces();
    let msg = engine
        .start_quick_ping_pdu(&mut topo, pc1_id, pc2_id)
        .unwrap();
    assert!(msg.contains("Queued ICMP Ping PDU"));
    assert!(engine.has_pending_events());
    assert!(!engine.active_animations.is_empty());
}
