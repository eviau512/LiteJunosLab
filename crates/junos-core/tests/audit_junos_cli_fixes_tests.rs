use junos_core::junos::cli::{execute_cli_line, help_cli, CliSession};
use junos_core::junos::config_tree::{apply_junos_config, ConfigNode, JunosConfigState};
use junos_core::model::{Device, DeviceId, DeviceKind, MacAddr, SwitchOsMode, SwitchPortMode, Topology};
use junos_core::SimEngine;

fn toks(s: &str) -> Vec<String> {
    s.split_whitespace().map(str::to_string).collect()
}

fn op(topo: &mut Topology, engine: &mut SimEngine, id: DeviceId, cmd: &str) -> (bool, String) {
    let mut sess = CliSession::default();
    let out = execute_cli_line(topo, engine, id, &mut sess, cmd);
    (out.is_error, out.text)
}

fn enter_cfg(topo: &mut Topology, engine: &mut SimEngine, id: DeviceId) -> CliSession {
    let mut sess = CliSession::default();
    let out = execute_cli_line(topo, engine, id, &mut sess, "configure");
    assert!(!out.is_error, "configure failed: {}", out.text);
    sess
}

fn cfg_commit(topo: &mut Topology, engine: &mut SimEngine, id: DeviceId, cmds: &[&str]) {
    let mut sess = enter_cfg(topo, engine, id);
    for cmd in cmds {
        let out = execute_cli_line(topo, engine, id, &mut sess, cmd);
        assert!(!out.is_error, "cmd '{cmd}' failed: {}", out.text);
    }
    let c = execute_cli_line(topo, engine, id, &mut sess, "commit");
    assert!(!c.is_error, "commit failed: {}", c.text);
}

fn help_keys(dev: &Device, sess: &CliSession, line: &str) -> Vec<String> {
    help_cli(dev, sess, line)
        .into_iter()
        .map(|(k, _)| k)
        .collect()
}

fn six_profiles() -> Vec<(&'static str, Topology, DeviceId)> {
    let specs = [
        ("Router", DeviceKind::Router, SwitchOsMode::Els),
        ("Srx", DeviceKind::Srx, SwitchOsMode::Els),
        ("L2SW-ELS", DeviceKind::L2Switch, SwitchOsMode::Els),
        ("L2SW-Legacy", DeviceKind::L2Switch, SwitchOsMode::Legacy),
        ("L3SW-ELS", DeviceKind::L3Switch, SwitchOsMode::Els),
        ("L3SW-Legacy", DeviceKind::L3Switch, SwitchOsMode::Legacy),
    ];
    specs
        .into_iter()
        .map(|(label, kind, mode)| {
            let mut topo = Topology::new();
            let id = topo.add_device_with_mode(kind, mode, [0.0, 0.0]);
            (label, topo, id)
        })
        .collect()
}

#[test]
fn test_p0_1_and_p2_16_compound_set_splitting_and_bracket_ops() {
    // 1. Compound vlans set command: vlan-id + l3-interface + description
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let l3 = topo.add_device_with_mode(DeviceKind::L3Switch, SwitchOsMode::Els, [0.0, 0.0]);
    cfg_commit(
        &mut topo,
        &mut engine,
        l3,
        &[
            "set interfaces irb unit 10 family inet address 10.10.0.1/24",
            "set vlans OFFICE vlan-id 10 l3-interface irb.10 description \"Main Office\"",
        ],
    );
    let dev = &topo.devices[&l3];
    let v10 = dev.vlans.get(&10).expect("VLAN 10 must exist");
    assert_eq!(v10.name, "OFFICE");
    assert_eq!(v10.l3_interface.as_deref(), Some("irb.10"));
    assert_eq!(v10.description, "Main Office");

    // Legacy compound vlans with no-mac-learning + vlan-range
    let l2_leg = topo.add_device_with_mode(DeviceKind::L2Switch, SwitchOsMode::Legacy, [100.0, 0.0]);
    cfg_commit(
        &mut topo,
        &mut engine,
        l2_leg,
        &["set vlans ISOL vlan-id 20 no-mac-learning description Isolated"],
    );
    let v20 = topo.devices[&l2_leg].vlans.get(&20).expect("VLAN 20 must exist");
    assert!(v20.no_mac_learning);
    assert_eq!(v20.description, "Isolated");

    // 2. Compound firewall from/then and policy-options from/then
    let mut c = ConfigNode::new();
    c.set(&toks(
        "firewall family inet filter F1 term T1 from protocol tcp destination-port 80",
    ));
    c.set(&toks(
        "firewall family inet filter F1 term T1 then count WEB_HITS accept",
    ));
    c.set(&toks(
        "policy-options policy-statement P1 term T1 from protocol bgp neighbor 10.0.0.2",
    ));
    c.set(&toks(
        "policy-options policy-statement P1 term T1 then local-preference 200 accept",
    ));
    c.set(&toks(
        "policy-options policy-statement P2 from protocol direct interface ge-0/0/0.0",
    ));
    assert!(c.get_path(&toks("firewall family inet filter F1 term T1 from protocol tcp")).is_some());
    assert!(c.get_path(&toks("firewall family inet filter F1 term T1 from destination-port 80")).is_some());
    assert!(c.get_path(&toks("firewall family inet filter F1 term T1 then count WEB_HITS")).is_some());
    assert!(c.get_path(&toks("firewall family inet filter F1 term T1 then accept")).is_some());
    assert!(c.get_path(&toks("policy-options policy-statement P1 term T1 from protocol bgp")).is_some());
    assert!(c.get_path(&toks("policy-options policy-statement P1 term T1 from neighbor 10.0.0.2")).is_some());
    assert!(c.get_path(&toks("policy-options policy-statement P1 term T1 then local-preference 200")).is_some());
    assert!(c.get_path(&toks("policy-options policy-statement P1 term T1 then accept")).is_some());
    assert!(c.get_path(&toks("policy-options policy-statement P2 from protocol direct")).is_some());
    assert!(c.get_path(&toks("policy-options policy-statement P2 from interface ge-0/0/0.0")).is_some());

    // 3. P2 #16: Attribute keyword used as a value must NOT be mis-split
    let mut kw_val = ConfigNode::new();
    kw_val.set(&toks(
        "security policies from-zone trust to-zone untrust policy p1 match application protocol",
    ));
    assert!(
        kw_val
            .get_path(&toks(
                "security policies from-zone trust to-zone untrust policy p1 match application protocol"
            ))
            .is_some(),
        "application named 'protocol' must not be split"
    );
    assert!(
        kw_val
            .get_path(&toks(
                "security policies from-zone trust to-zone untrust policy p1 match protocol"
            ))
            .is_none()
    );

    kw_val.set(&toks("applications application web description protocol"));
    assert!(kw_val.get_path(&toks("applications application web description protocol")).is_some());
    assert!(kw_val.get_path(&toks("applications application web protocol")).is_none());

    // Mixed compound where one value is itself an attribute keyword
    kw_val.set(&toks(
        "security policies from-zone trust to-zone untrust policy p2 match source-address any application protocol",
    ));
    assert!(kw_val.get_path(&toks("security policies from-zone trust to-zone untrust policy p2 match source-address any")).is_some());
    assert!(kw_val.get_path(&toks("security policies from-zone trust to-zone untrust policy p2 match application protocol")).is_some());

    // 4. P2 #16: Bracket expansion in delete / deactivate / activate (with protection safety)
    let mut b = ConfigNode::new();
    b.set(&toks(
        "firewall family inet filter F term T from protocol [ tcp udp icmp ]",
    ));
    assert!(b.set_active(
        &toks("firewall family inet filter F term T from protocol [ tcp udp ]"),
        false
    ));
    assert!(!b.get_path(&toks("firewall family inet filter F term T from protocol tcp")).unwrap().active);
    assert!(!b.get_path(&toks("firewall family inet filter F term T from protocol udp")).unwrap().active);
    assert!(b.get_path(&toks("firewall family inet filter F term T from protocol icmp")).unwrap().active);

    assert!(b.set_active(
        &toks("firewall family inet filter F term T from protocol [ tcp udp ]"),
        true
    ));
    assert!(b.get_path(&toks("firewall family inet filter F term T from protocol tcp")).unwrap().active);

    // Protect `tcp` -> bracket delete `[ tcp udp ]` must fail atomically without deleting `udp`
    b.set_protected(&toks("firewall family inet filter F term T from protocol tcp"), true);
    assert!(!b.delete(&toks("firewall family inet filter F term T from protocol [ tcp udp ]")));
    assert!(b.get_path(&toks("firewall family inet filter F term T from protocol udp")).is_some());

    // Unprotect and delete `[ tcp udp ]` -> both removed, `icmp` remains
    b.set_protected(&toks("firewall family inet filter F term T from protocol tcp"), false);
    assert!(b.delete(&toks("firewall family inet filter F term T from protocol [ tcp udp ]")));
    assert!(b.get_path(&toks("firewall family inet filter F term T from protocol tcp")).is_none());
    assert!(b.get_path(&toks("firewall family inet filter F term T from protocol udp")).is_none());
    assert!(b.get_path(&toks("firewall family inet filter F term T from protocol icmp")).is_some());
}

#[test]
fn test_p0_2_and_p2_24_platform_commit_validation_all_six_profiles() {
    // Router rejects switching, SVI, st0, poe, switch-options, ethernet-switching-options, stp/dot1x
    for cmd in [
        "interfaces ge-0/0/0 unit 0 family ethernet-switching interface-mode access",
        "interfaces irb unit 10 family inet address 10.0.0.1/24",
        "interfaces vlan unit 10 family inet address 10.0.0.1/24",
        "interfaces st0 unit 0 family inet address 10.255.0.1/30",
        "vlans V1 vlan-id 10",
        "poe interface all disable",
        "switch-options interface ge-0/0/0 interface-mac-limit 5",
        "ethernet-switching-options secure-access-port interface ge-0/0/0 mac-limit 5",
        "protocols rstp bridge-priority 4k",
        "protocols dot1x authenticator interface ge-0/0/0",
        "interfaces ge-0/0/6 description out-of-range",
    ] {
        let mut c = ConfigNode::new();
        c.set(&toks(cmd));
        assert!(
            JunosConfigState::validate_node_for_kind(&c, SwitchOsMode::Els, DeviceKind::Router)
                .is_err(),
            "Router must reject '{cmd}'"
        );
    }

    // Router allows lacp (st0 is SRX-only)
    let mut r_ok = ConfigNode::new();
    r_ok.set(&toks("protocols lacp interface ge-0/0/0 periodic fast"));
    assert!(JunosConfigState::validate_node_for_kind(&r_ok, SwitchOsMode::Els, DeviceKind::Router).is_ok());

    // L2Switch (ELS & Legacy) rejects st0, irb, vlan, l3-interface, security, routing-instances, L3 protocols
    for mode in [SwitchOsMode::Els, SwitchOsMode::Legacy] {
        for cmd in [
            "interfaces st0 unit 0 family inet address 10.0.0.1/30",
            "interfaces irb unit 10 family inet address 10.0.10.1/24",
            "interfaces vlan unit 10 family inet address 10.0.10.1/24",
            "vlans V10 l3-interface irb.10",
            "security zones security-zone trust interfaces ge-0/0/0.0",
            "routing-instances VR1 instance-type virtual-router",
            "protocols bgp group G1 peer-as 65001",
            "protocols ospf area 0.0.0.0 interface ge-0/0/0.0",
            "protocols isis interface ge-0/0/0.0",
            "protocols rip group G1 neighbor ge-0/0/0.0",
            "protocols ldp interface ge-0/0/0.0",
            "protocols mpls interface ge-0/0/0.0",
            "firewall family inet filter F term T then accept",
            "policy-options policy-statement P term T then accept",
        ] {
            let mut c = ConfigNode::new();
            c.set(&toks(cmd));
            assert!(
                JunosConfigState::validate_node_for_kind(&c, mode, DeviceKind::L2Switch).is_err(),
                "L2Switch ({mode:?}) must reject '{cmd}'"
            );
        }
    }

    // L3Switch (ELS & Legacy) rejects st0, allows SVI
    for mode in [SwitchOsMode::Els, SwitchOsMode::Legacy] {
        let mut st0 = ConfigNode::new();
        st0.set(&toks("interfaces st0 unit 0 family inet address 10.0.0.1/30"));
        assert!(
            JunosConfigState::validate_node_for_kind(&st0, mode, DeviceKind::L3Switch).is_err(),
            "L3Switch ({mode:?}) must reject st0"
        );
    }

    // Srx allows st0, irb, vlans, ge-0/0/7; rejects Legacy vlan/poe
    let mut srx_ok = ConfigNode::new();
    srx_ok.set(&toks("interfaces ge-0/0/7 unit 0 family ethernet-switching interface-mode access"));
    srx_ok.set(&toks("interfaces st0 unit 0 family inet address 10.255.0.1/30"));
    srx_ok.set(&toks("interfaces irb unit 10 family inet address 10.10.0.1/24"));
    srx_ok.set(&toks("vlans V10 vlan-id 10 l3-interface irb.10"));
    assert!(JunosConfigState::validate_node_for_kind(&srx_ok, SwitchOsMode::Els, DeviceKind::Srx).is_ok());

    // apply_junos_config defense-in-depth: never creates st0 on L2/L3Switch or irb on Router
    let mut l2_dev = Device::new(DeviceId(1), "L2".into(), DeviceKind::L2Switch, [0.0, 0.0]);
    l2_dev
        .junos
        .as_mut()
        .unwrap()
        .active
        .set(&toks("interfaces st0 unit 0 family inet address 10.0.0.1/30"));
    apply_junos_config(&mut l2_dev);
    assert!(!l2_dev.interfaces.contains_key("st0.0"));

    // P2 #24: validate_active_semantics checks interface existence in routing-instances, security zones, vlans
    let mut bad_ri = ConfigNode::new();
    bad_ri.set(&toks("routing-instances VR1 instance-type virtual-router"));
    bad_ri.set(&toks("routing-instances VR1 interface ge-0/0/99.0"));
    assert!(JunosConfigState::validate_node_for_kind(&bad_ri, SwitchOsMode::Els, DeviceKind::Router).is_err());

    let mut bad_zone = ConfigNode::new();
    bad_zone.set(&toks("security zones security-zone trust interfaces ge-0/0/99.0"));
    assert!(JunosConfigState::validate_node_for_kind(&bad_zone, SwitchOsMode::Els, DeviceKind::Srx).is_err());

    let mut bad_vlan_if = ConfigNode::new();
    bad_vlan_if.set(&toks("vlans V10 vlan-id 10"));
    bad_vlan_if.set(&toks("vlans V10 interface ge-0/0/99.0"));
    assert!(JunosConfigState::validate_node_for_kind(&bad_vlan_if, SwitchOsMode::Legacy, DeviceKind::L2Switch).is_err());
}

#[test]
fn test_p0_3_hierarchical_load_inactive_protect_and_inline_blocks() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    let mut sess = enter_cfg(&mut topo, &mut engine, r1);

    // 1. Leaf `inactive: address 10.0.0.1/24;` must only deactivate 10.0.0.1/24, not sibling 10.0.0.2/24
    let res = execute_cli_line(
        &mut topo,
        &mut engine,
        r1,
        &mut sess,
        "load merge terminal\ninterfaces {\n    ge-0/0/0 {\n        unit 0 {\n            family inet {\n                inactive: address 10.0.0.1/24;\n                address 10.0.0.2/24;\n            }\n        }\n    }\n}\n^D",
    );
    assert!(!res.is_error, "{}", res.text);
    let cand = &topo.devices[&r1].junos.as_ref().unwrap().candidate;
    assert!(cand.get_path(&toks("interfaces ge-0/0/0 unit 0 family inet address")).unwrap().active);
    assert!(!cand.get_path(&toks("interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24")).unwrap().active);
    assert!(cand.get_path(&toks("interfaces ge-0/0/0 unit 0 family inet address 10.0.0.2/24")).unwrap().active);

    // 2. Block `protect: ge-0/0/0 { ... }` save -> unprotect -> load override preserves ALL children AND protection
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "protect interfaces ge-0/0/0").is_error);
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "save backup.conf").is_error);
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "unprotect interfaces ge-0/0/0").is_error);
    let ld = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "load override backup.conf");
    assert!(!ld.is_error, "{}", ld.text);

    let cand2 = &topo.devices[&r1].junos.as_ref().unwrap().candidate;
    assert!(cand2.is_path_protected(&toks("interfaces ge-0/0/0")));
    assert!(
        cand2
            .get_path(&toks("interfaces ge-0/0/0 unit 0 family inet address 10.0.0.2/24"))
            .is_some(),
        "children inside protect: block must NOT be dropped on load override"
    );

    // 3. Inline single-line `{ ... }` and multi-statement lines
    let inline = execute_cli_line(
        &mut topo,
        &mut engine,
        r1,
        &mut sess,
        "load merge terminal\nsystem { host-name INLINE-R1; domain-name lab.local; }\ninterfaces { ge-0/0/1 { disable; } }\n^D",
    );
    assert!(!inline.is_error, "{}", inline.text);
    let cand3 = &topo.devices[&r1].junos.as_ref().unwrap().candidate;
    assert!(cand3.get_path(&toks("system host-name INLINE-R1")).is_some());
    assert!(cand3.get_path(&toks("system domain-name lab.local")).is_some());
    assert!(cand3.get_path(&toks("interfaces ge-0/0/1 disable")).is_some());
}

#[test]
fn test_p0_4_hierarchy_aware_single_value_parent() {
    let mut c = ConfigNode::new();

    // Firewall bracket lists must preserve all elements
    c.set(&toks("firewall family inet filter F term T from protocol [ tcp udp ]"));
    c.set(&toks("firewall family inet filter F term T from destination-port [ 80 443 ]"));
    let fw_protos = c.get_path(&toks("firewall family inet filter F term T from protocol")).unwrap();
    assert!(fw_protos.children.contains_key("tcp") && fw_protos.children.contains_key("udp"));
    let fw_ports = c.get_path(&toks("firewall family inet filter F term T from destination-port")).unwrap();
    assert!(fw_ports.children.contains_key("80") && fw_ports.children.contains_key("443"));

    // Policy-statement from protocol [ direct static ] preserves both
    c.set(&toks("policy-options policy-statement P term T from protocol [ direct static ]"));
    let ps_protos = c.get_path(&toks("policy-options policy-statement P term T from protocol")).unwrap();
    assert!(ps_protos.children.contains_key("direct") && ps_protos.children.contains_key("static"));

    // Multiple system login classes preserved; user class still single-value
    c.set(&toks("system login class ops permissions view"));
    c.set(&toks("system login class noc permissions configure"));
    let classes = c.get_path(&toks("system login class")).unwrap();
    assert!(classes.children.contains_key("ops") && classes.children.contains_key("noc"));

    c.set(&toks("system login user alice class read-only"));
    c.set(&toks("system login user alice class super-user"));
    let uclass = c.get_path(&toks("system login user alice class")).unwrap();
    assert_eq!(uclass.children.len(), 1);
    assert!(uclass.children.contains_key("super-user"));

    // Application protocol remains single-value
    c.set(&toks("applications application web protocol tcp"));
    c.set(&toks("applications application web protocol udp"));
    let app_p = c.get_path(&toks("applications application web protocol")).unwrap();
    assert_eq!(app_p.children.len(), 1);
    assert!(app_p.children.contains_key("udp"));
}

#[test]
fn test_p1_5_6_7_platform_gating_clear_request_show_all_six_profiles() {
    let mut engine = SimEngine::new();
    for (label, mut topo, id) in six_profiles() {
        let kind = topo.devices[&id].kind;
        let mode = topo.devices[&id].os_mode;

        // P1 #5: execute_clear gating
        let (es_err, _) = op(&mut topo, &mut engine, id, "clear ethernet-switching table");
        assert_eq!(es_err, !kind.supports_ethernet_switching(), "{label}: clear ethernet-switching table");

        let (es_stat_err, _) = op(&mut topo, &mut engine, id, "clear ethernet-switching statistics");
        let expect_legacy = kind.is_switch() && mode == SwitchOsMode::Legacy;
        assert_eq!(es_stat_err, !expect_legacy, "{label}: clear ethernet-switching statistics");

        let (d1x_err, _) = op(&mut topo, &mut engine, id, "clear dot1x interface all");
        assert_eq!(d1x_err, !kind.supports_ethernet_switching(), "{label}: clear dot1x");

        for l3_clear in [
            "clear bgp table",
            "clear ospf database",
            "clear firewall all",
            "clear dhcp server binding",
        ] {
            let (err, txt) = op(&mut topo, &mut engine, id, l3_clear);
            assert_eq!(err, !kind.is_l3_capable(), "{label}: '{l3_clear}' -> {txt}");
        }
        for srx_clear in [
            "clear security flow session",
            "clear security nat all",
            "clear security alarms",
            "clear security log",
        ] {
            let (err, txt) = op(&mut topo, &mut engine, id, srx_clear);
            assert_eq!(err, kind != DeviceKind::Srx, "{label}: '{srx_clear}' -> {txt}");
        }

        // P1 #6: execute_request gating (security only on SRX)
        for req_sec in [
            "request security ike re-initiate",
            "request security internal-security-association",
        ] {
            let (err, txt) = op(&mut topo, &mut engine, id, req_sec);
            assert_eq!(err, kind != DeviceKind::Srx, "{label}: '{req_sec}' -> {txt}");
        }

        // P1 #7: show dot1x gating (execution & help)
        let (show_d1x_err, _) = op(&mut topo, &mut engine, id, "show dot1x interface");
        assert_eq!(show_d1x_err, !kind.supports_ethernet_switching(), "{label}: show dot1x");
        let op_sess = CliSession::default();
        let show_top = help_keys(&topo.devices[&id], &op_sess, "show ");
        assert_eq!(
            show_top.contains(&"dot1x".into()),
            kind.supports_ethernet_switching(),
            "{label}: show ? dot1x visibility"
        );
    }

    // P1 #7: Srx with deserialized Legacy os_mode still rejects legacy-only ethernet-switching show
    let mut topo = Topology::new();
    let srx = topo.add_device_with_mode(DeviceKind::Srx, SwitchOsMode::Legacy, [0.0, 0.0]);
    assert!(op(&mut topo, &mut engine, srx, "show ethernet-switching mac-learning-log").0);
    assert!(op(&mut topo, &mut engine, srx, "show ethernet-switching statistics").0);
}

#[test]
fn test_p1_8_9_10_11_12_13_help_and_execution_consistency() {
    let mut engine = SimEngine::new();
    let op_sess = CliSession::default();

    for (label, mut topo, id) in six_profiles() {
        let cfg_sess = enter_cfg(&mut topo, &mut engine, id);
        let dev = &topo.devices[&id];
        let kind = dev.kind;

        // P1 #8: L2Switch hides irb/vlan/l3-interface
        let if_top = help_keys(dev, &cfg_sess, "set interfaces ");
        if kind == DeviceKind::L2Switch {
            assert!(!if_top.contains(&"irb".into()), "{label}: {if_top:?}");
            assert!(!if_top.contains(&"vlan".into()), "{label}: {if_top:?}");
            assert!(!if_top.contains(&"st0".into()), "{label}: {if_top:?}");
            assert!(!help_keys(dev, &cfg_sess, "set vlans default ").contains(&"l3-interface".into()), "{label}");
        }

        // P1 #9: show route protocol ? and routing-options gating on L2Switch
        let rp = help_keys(dev, &op_sess, "show route protocol ");
        assert_eq!(rp.contains(&"bgp".into()), kind.is_l3_capable(), "{label}: {rp:?}");
        assert!(rp.contains(&"static".into()) && rp.contains(&"direct".into()), "{label}");

        let ro = help_keys(dev, &cfg_sess, "set routing-options ");
        assert_eq!(ro.contains(&"autonomous-system".into()), kind.is_l3_capable(), "{label}: {ro:?}");
        assert_eq!(ro.contains(&"forwarding-table".into()), kind.is_l3_capable(), "{label}: {ro:?}");

        let rib = help_keys(dev, &cfg_sess, "set routing-options rib ");
        assert_eq!(rib.contains(&"inet.3".into()), kind.is_l3_capable(), "{label}: {rib:?}");
        assert_eq!(rib.contains(&"mpls.0".into()), kind.is_l3_capable(), "{label}: {rib:?}");

        let nh = help_keys(dev, &cfg_sess, "set routing-options static route 10.0.0.0/24 next-hop ");
        assert_eq!(
            nh.contains(&"st0.0".into()),
            kind == DeviceKind::Srx,
            "{label}: {nh:?}"
        );

        // T0-07 / P1 #10: st0 is SRX-only; on SRX st0 hides ether-options, arp-resp, proxy-arp
        assert_eq!(if_top.contains(&"st0".into()), kind == DeviceKind::Srx, "{label}: {if_top:?}");
        if kind == DeviceKind::Srx {
            let st0_opts = help_keys(dev, &cfg_sess, "set interfaces st0 ");
            assert!(!st0_opts.contains(&"ether-options".into()), "{label}: {st0_opts:?}");
            assert!(help_keys(dev, &cfg_sess, "set interfaces st0 ether-options ").is_empty(), "{label}");
            let st0_u0 = help_keys(dev, &cfg_sess, "set interfaces st0 unit 0 ");
            assert!(!st0_u0.contains(&"arp-resp".into()), "{label}: {st0_u0:?}");
            assert!(!st0_u0.contains(&"proxy-arp".into()), "{label}: {st0_u0:?}");
        }

        // P1 #11: protocols lacp enabled on ALL profiles including Router
        assert!(help_keys(dev, &cfg_sess, "set protocols ").contains(&"lacp".into()), "{label}");
        assert!(!help_keys(dev, &cfg_sess, "set protocols lacp ").is_empty(), "{label}");
        let mut s_edit = enter_cfg(&mut topo, &mut engine, id);
        let ed = execute_cli_line(&mut topo, &mut engine, id, &mut s_edit, "edit protocols lacp");
        assert!(!ed.is_error, "{label}: edit protocols lacp failed: {}", ed.text);

        // P1 #12: configure exclusive ? / configure private ? only offer [Enter]
        let dev = &topo.devices[&id];
        assert_eq!(help_keys(dev, &op_sess, "configure exclusive "), vec!["[Enter]"], "{label}");
        assert_eq!(help_keys(dev, &op_sess, "configure private "), vec!["[Enter]"], "{label}");

        // P1 #13: show vrrp interface ? and clear security ipsec ?
        if kind.is_l3_capable() {
            assert!(!help_keys(dev, &op_sess, "show vrrp interface ").is_empty(), "{label}");
            let c_ipsec = help_keys(dev, &op_sess, "clear security ipsec ");
            assert!(!c_ipsec.contains(&"[Enter]".into()), "{label}: {c_ipsec:?}");
        }
    }

    // P1 #13 execution checks: help subcommands, show spanning-tree interface <if>, show poe interface <if>, clear dot1x .0, clear interfaces statistics .0
    let mut topo = Topology::new();
    let sw = topo.add_device_with_mode(DeviceKind::L3Switch, SwitchOsMode::Legacy, [0.0, 0.0]);
    cfg_commit(&mut topo, &mut engine, sw, &["set protocols dot1x authenticator interface ge-0/0/0"]);
    topo.devices.get_mut(&sw).unwrap().interfaces.get_mut("ge-0/0/0").unwrap().link_up = true;
    topo.devices.get_mut(&sw).unwrap().interfaces.get_mut("ge-0/0/0").unwrap().rx_frames = 42;
    topo.devices
        .get_mut(&sw)
        .unwrap()
        .dot1x_ports
        .get_mut("ge-0/0/0")
        .unwrap()
        .authenticated_macs
        .insert("02:aa:bb:cc:dd:01".parse::<MacAddr>().unwrap(), "bob".into());

    assert!(!op(&mut topo, &mut engine, sw, "help apropos show").0);
    assert!(!op(&mut topo, &mut engine, sw, "help tip").0);
    assert!(!op(&mut topo, &mut engine, sw, "help topic interfaces").0);
    assert!(!op(&mut topo, &mut engine, sw, "help reference bgp").0);
    assert!(!op(&mut topo, &mut engine, sw, "help syslog").0);
    assert!(op(&mut topo, &mut engine, sw, "help bogus").0);

    let (stp_err, stp_txt) = op(&mut topo, &mut engine, sw, "show spanning-tree interface ge-0/0/0.0");
    assert!(!stp_err && stp_txt.contains("ge-0/0/0.0"), "{stp_txt}");
    assert!(op(&mut topo, &mut engine, sw, "show spanning-tree interface ge-9/9/9").0);

    let (poe_err, poe_txt) = op(&mut topo, &mut engine, sw, "show poe interface ge-0/0/0");
    assert!(!poe_err && poe_txt.contains("ge-0/0/0") && !poe_txt.contains("ge-0/0/1"), "{poe_txt}");
    assert!(!op(&mut topo, &mut engine, sw, "show poe interface all").0);
    assert!(op(&mut topo, &mut engine, sw, "show poe interface ge-9/9/9").0);

    let (d1x_clr_err, _) = op(&mut topo, &mut engine, sw, "clear dot1x interface ge-0/0/0.0");
    assert!(!d1x_clr_err);
    assert!(topo.devices[&sw].dot1x_ports["ge-0/0/0"].authenticated_macs.is_empty());

    let (if_clr_err, _) = op(&mut topo, &mut engine, sw, "clear interfaces statistics ge-0/0/0.0");
    assert!(!if_clr_err);
    assert_eq!(topo.devices[&sw].interfaces["ge-0/0/0"].rx_frames, 0);
}

#[test]
fn test_p1_14_and_15_load_comment_relative_and_ping_error_line() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    let mut sess = enter_cfg(&mut topo, &mut engine, r1);

    // P1 #14: `# comment {` in set file must NOT trigger hierarchical mode
    topo.devices
        .get_mut(&r1)
        .unwrap()
        .junos
        .as_mut()
        .unwrap()
        .saved_files
        .insert(
            "set_with_brace_comment.txt".into(),
            "# header note {\nset system host-name FROM-SET-FILE\n".into(),
        );
    let ld = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "load set set_with_brace_comment.txt");
    assert!(!ld.is_error, "{}", ld.text);
    assert!(topo.devices[&r1]
        .junos
        .as_ref()
        .unwrap()
        .candidate
        .get_path(&toks("system host-name FROM-SET-FILE"))
        .is_some());

    // P1 #14: `load merge relative` applies hierarchical block under edit_path
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "edit system").is_error);
    let lr = execute_cli_line(
        &mut topo,
        &mut engine,
        r1,
        &mut sess,
        "load merge relative\nhost-name REL-HIER;\n^D",
    );
    assert!(!lr.is_error, "{}", lr.text);
    assert!(topo.devices[&r1]
        .junos
        .as_ref()
        .unwrap()
        .candidate
        .get_path(&toks("system host-name REL-HIER"))
        .is_some());

    // P1 #15: ping with non-default size preserves bind/route error on line 0
    let (p_err, p_txt) = op(&mut topo, &mut engine, r1, "ping 10.0.0.2 size 100 source 192.0.2.99");
    assert!(!p_err);
    assert!(
        p_txt.contains("Can't assign requested address") || p_txt.starts_with("ping:"),
        "ping error line 0 was overwritten: {p_txt}"
    );
    let (_, pr_txt) = op(&mut topo, &mut engine, r1, "ping 10.0.0.2 rapid size 100 source 192.0.2.99");
    assert!(
        pr_txt.contains("Can't assign requested address") || pr_txt.starts_with("ping:"),
        "rapid ping error was swallowed: {pr_txt}"
    );
}

#[test]
fn test_p2_17_18_19_20_21_22_23_25_edge_cases() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    let l2 = topo.add_device_with_mode(DeviceKind::L2Switch, SwitchOsMode::Els, [100.0, 0.0]);
    let l3 = topo.add_device_with_mode(DeviceKind::L3Switch, SwitchOsMode::Els, [200.0, 0.0]);

    // P2 #17 & #19: ge-0/0/0 with both unit 0 and unit 10 + unit 0 description no duplication
    cfg_commit(
        &mut topo,
        &mut engine,
        r1,
        &[
            "set interfaces ge-0/0/0 vlan-tagging",
            "set interfaces ge-0/0/0 unit 0 vlan-id 5",
            "set interfaces ge-0/0/0 unit 0 description UNIT0-ONLY",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.5.1/24",
            "set interfaces ge-0/0/0 unit 10 vlan-id 10",
            "set interfaces ge-0/0/0 unit 10 family inet address 10.0.10.1/24",
            "set interfaces ge-0/0/1 description PHYS-DESC",
            "set interfaces ge-0/0/1 unit 0 description UNIT-DESC",
        ],
    );
    let (u0_err, u0_txt) = op(&mut topo, &mut engine, r1, "show interfaces ge-0/0/0.0");
    assert!(!u0_err && u0_txt.contains("10.0.5.1/24"), "{u0_txt}");
    let (_, terse_txt) = op(&mut topo, &mut engine, r1, "show interfaces terse");
    assert!(terse_txt.contains("ge-0/0/0.0") && terse_txt.contains("ge-0/0/0.10"), "{terse_txt}");

    let (_, brief_lo0) = op(&mut topo, &mut engine, r1, "show interfaces brief lo0");
    assert!(!brief_lo0.contains("Physical interface: lo0"), "{brief_lo0}");
    assert!(brief_lo0.contains("Logical interface lo0"), "{brief_lo0}");

    // P2 #19: unit 0 description alone must NOT duplicate onto ge-0/0/0 row
    let (_, desc_txt) = op(&mut topo, &mut engine, r1, "show interfaces descriptions");
    let u0_matches = desc_txt.matches("UNIT0-ONLY").count();
    assert_eq!(u0_matches, 1, "unit 0 description duplicated:\n{desc_txt}");
    assert!(desc_txt.contains("ge-0/0/0.0"), "{desc_txt}");
    assert!(desc_txt.contains("PHYS-DESC") && desc_txt.contains("UNIT-DESC"), "{desc_txt}");

    // P2 #18: L2Switch show route rejects table/instance/L3 protocols
    assert!(op(&mut topo, &mut engine, l2, "show route table inet.0").0);
    assert!(op(&mut topo, &mut engine, l2, "show route instance").0);
    assert!(op(&mut topo, &mut engine, l2, "show route protocol bgp").0);
    assert!(!op(&mut topo, &mut engine, l2, "show route protocol static").0);

    // P2 #20: show system rollback conflicting pipe checks
    cfg_commit(&mut topo, &mut engine, r1, &["set system host-name R1-V2"]);
    assert!(op(&mut topo, &mut engine, r1, "show system rollback 1 | display set | display xml").0);
    assert!(op(&mut topo, &mut engine, r1, "show system rollback 1 | compare | display set").0);
    assert!(op(&mut topo, &mut engine, r1, "show system rollback compare 1 0 | display set").0);
    assert!(!op(&mut topo, &mut engine, r1, "show system rollback 1 | display set").0);

    // P2 #21: lo0 stays Routed on switches (not Access VLAN 1)
    assert_eq!(topo.devices[&l3].interfaces["lo0"].port_mode, SwitchPortMode::Routed);
    let (_, l3_lo0) = op(&mut topo, &mut engine, l3, "show interfaces lo0");
    assert!(!l3_lo0.contains("Access (VLAN 1)"), "{l3_lo0}");
    let (_, l3_terse) = op(&mut topo, &mut engine, l3, "show interfaces terse lo0");
    assert!(!l3_terse.contains("eth-switch"), "{l3_terse}");
    // Also verify brief irb.10 does not print Physical interface: irb.10
    cfg_commit(
        &mut topo,
        &mut engine,
        l3,
        &["set interfaces irb unit 10 family inet address 10.10.0.1/24"],
    );
    let (_, brief_irb) = op(&mut topo, &mut engine, l3, "show interfaces brief irb.10");
    assert!(!brief_irb.contains("Physical interface: irb.10"), "{brief_irb}");
    assert!(brief_irb.contains("Logical interface irb.10"), "{brief_irb}");

    // P2 #22 & #23: run test configuration & run show configuration | compare respect configure private
    let mut priv_sess = CliSession::default();
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut priv_sess, "configure private").is_error);
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut priv_sess, "set system host-name PRIV-HOST").is_error);
    let cmp = execute_cli_line(&mut topo, &mut engine, r1, &mut priv_sess, "run show configuration | compare");
    assert!(!cmp.is_error && cmp.text.contains("PRIV-HOST"), "private compare failed: {}", cmp.text);

    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut priv_sess, "set interfaces ge-0/0/99 description BAD").is_error);
    let tc = execute_cli_line(&mut topo, &mut engine, r1, &mut priv_sess, "run test configuration");
    assert!(tc.is_error, "run test configuration must validate private candidate, got ok: {}", tc.text);

    // P2 #25: replace pattern rejects empty structural key while allowing description leaf ""
    let mut s_rep = enter_cfg(&mut topo, &mut engine, l3);
    assert!(!execute_cli_line(&mut topo, &mut engine, l3, &mut s_rep, "set vlans FOO vlan-id 55").is_error);
    let bad_rep = execute_cli_line(&mut topo, &mut engine, l3, &mut s_rep, "replace pattern FOO with \"\"");
    assert!(bad_rep.is_error, "replace pattern creating empty key must fail: {}", bad_rep.text);
    assert!(topo.devices[&l3]
        .junos
        .as_ref()
        .unwrap()
        .candidate
        .get_path(&toks("vlans FOO vlan-id 55"))
        .is_some());
}
