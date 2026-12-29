use junos_core::junos::config_tree::{apply_junos_config, ConfigNode, JunosConfigState};
use junos_core::{Device, DeviceId, DeviceKind, MacAddr, SwitchOsMode, SwitchPortMode};

fn toks(s: &str) -> Vec<String> {
    s.split_whitespace().map(str::to_string).collect()
}

fn new_junos_device(kind: DeviceKind, os_mode: SwitchOsMode) -> Device {
    let mut dev = Device::new(DeviceId(1), "DUT".into(), kind, [0.0, 0.0]);
    dev.os_mode = os_mode;
    dev
}

#[test]
fn test_unit_vlan_id_and_tagging_validation() {
    // 1. unit 0 vlan-id requires vlan-tagging / flexible-vlan-tagging
    let mut cfg = ConfigNode::new();
    cfg.set(&toks("interfaces ge-0/0/0 unit 0 vlan-id 100"));
    assert!(JunosConfigState::validate_node(&cfg, SwitchOsMode::Els, false).is_err());

    // 2. With vlan-tagging, unit 0 vlan-id 100 passes and applies to iface.port_mode
    let mut dev = new_junos_device(DeviceKind::Router, SwitchOsMode::Els);
    {
        let j = dev.junos.as_mut().unwrap();
        j.candidate.set(&toks("interfaces ge-0/0/0 vlan-tagging"));
        j.candidate.set(&toks("interfaces ge-0/0/0 unit 0 vlan-id 100"));
        j.candidate.set(&toks("interfaces ge-0/0/0 unit 0 family inet address 10.0.100.1/24"));
        j.commit(SwitchOsMode::Els, false, "admin", None).unwrap();
    }
    apply_junos_config(&mut dev);
    assert_eq!(
        dev.interfaces["ge-0/0/0"].port_mode,
        SwitchPortMode::Access { vlan_id: 100 }
    );

    // 3. With flexible-vlan-tagging, unit 0 vlan-id 200 (no family) also applies
    let mut dev_flex = new_junos_device(DeviceKind::Router, SwitchOsMode::Els);
    {
        let j = dev_flex.junos.as_mut().unwrap();
        j.candidate.set(&toks("interfaces ge-0/0/0 flexible-vlan-tagging"));
        j.candidate.set(&toks("interfaces ge-0/0/0 unit 0 vlan-id 200"));
        j.commit(SwitchOsMode::Els, false, "admin", None).unwrap();
    }
    apply_junos_config(&mut dev_flex);
    assert_eq!(
        dev_flex.interfaces["ge-0/0/0"].port_mode,
        SwitchPortMode::Access { vlan_id: 200 }
    );

    // 4. Non-zero unit on physical interface without tagging fails commit_check
    let mut no_tag = ConfigNode::new();
    no_tag.set(&toks("interfaces ge-0/0/0 unit 10 description desc_only"));
    assert!(JunosConfigState::validate_node(&no_tag, SwitchOsMode::Els, false).is_err());

    // 5. Out-of-range vlan-id on unit fails
    for bad in ["0", "4095", "abc"] {
        let mut c = ConfigNode::new();
        c.set(&toks("interfaces ge-0/0/0 vlan-tagging"));
        c.set(&toks(&format!("interfaces ge-0/0/0 unit 10 vlan-id {bad}")));
        assert!(
            JunosConfigState::validate_node(&c, SwitchOsMode::Els, false).is_err(),
            "vlan-id {bad} should fail"
        );
    }

    // 6. unit 10000 without explicit vlan-id is kept as logical sub-if without invalid vlan_id fallback
    //    and non-zero unit with only description (no inet/inet6) is preserved
    let mut dev_sub = new_junos_device(DeviceKind::Router, SwitchOsMode::Els);
    {
        let j = dev_sub.junos.as_mut().unwrap();
        j.candidate.set(&toks("interfaces ge-0/0/0 vlan-tagging"));
        j.candidate.set(&toks("interfaces ge-0/0/0 unit 10000 family inet address 10.10.0.1/30"));
        j.candidate.set(&toks("interfaces ge-0/0/0 unit 20 description mpls_only"));
        j.candidate.set(&toks("interfaces ge-0/0/0 unit 20 family mpls"));
        j.candidate.set(&toks("interfaces lo0 unit 1 family inet address 192.0.2.1/32"));
        j.commit(SwitchOsMode::Els, false, "admin", None).unwrap();
    }
    apply_junos_config(&mut dev_sub);
    let u10000 = dev_sub.interfaces.get("ge-0/0/0.10000").expect("unit 10000 kept");
    assert_eq!(u10000.port_mode, SwitchPortMode::Routed);
    let u20 = dev_sub.interfaces.get("ge-0/0/0.20").expect("unit 20 kept without inet");
    assert_eq!(u20.description, "mpls_only");
    assert_eq!(u20.port_mode, SwitchPortMode::Access { vlan_id: 20 });
    assert!(dev_sub.interfaces.contains_key("lo0.1"));

    // 7. Non-zero unit with family ethernet-switching rejected
    let mut bad_unit_sw = ConfigNode::new();
    bad_unit_sw.set(&toks("interfaces ge-0/0/0 vlan-tagging"));
    bad_unit_sw.set(&toks("interfaces ge-0/0/0 unit 10 family ethernet-switching interface-mode access"));
    assert!(JunosConfigState::validate_node(&bad_unit_sw, SwitchOsMode::Els, true).is_err());
}

#[test]
fn test_validate_node_ast_els_legacy_and_quoted_names() {
    // Descriptions containing foreign keywords must NOT falsely fail
    let mut els_desc = ConfigNode::new();
    els_desc.set(&[
        "interfaces".into(),
        "ge-0/0/0".into(),
        "description".into(),
        "l3-interface vlan.10 family ethernet-switching port-mode access".into(),
    ]);
    assert!(JunosConfigState::validate_node(&els_desc, SwitchOsMode::Els, true).is_ok());

    let mut leg_desc = ConfigNode::new();
    leg_desc.set(&[
        "interfaces".into(),
        "ge-0/0/0".into(),
        "description".into(),
        "l3-interface irb.10 family ethernet-switching interface-mode trunk".into(),
    ]);
    assert!(JunosConfigState::validate_node(&leg_desc, SwitchOsMode::Legacy, true).is_ok());

    // Quoted VLAN name with spaces MUST still be caught in ELS
    let mut quoted_vlan = ConfigNode::new();
    quoted_vlan.set(&[
        "vlans".into(),
        "my vlan".into(),
        "interface".into(),
        "ge-0/0/1.0".into(),
    ]);
    assert!(JunosConfigState::validate_node(&quoted_vlan, SwitchOsMode::Els, true).is_err());

    // Legacy-only no-mac-learning, vlan-range rejected in ELS, allowed in Legacy
    // (ELS switches also support `[edit poe]`, while Router/SRX reject it)
    for cmd in [
        "vlans V10 no-mac-learning",
        "vlans VR vlan-range 10-12",
    ] {
        let mut c = ConfigNode::new();
        c.set(&toks(cmd));
        assert!(
            JunosConfigState::validate_node(&c, SwitchOsMode::Els, true).is_err(),
            "ELS should reject '{cmd}'"
        );
        assert!(
            JunosConfigState::validate_node(&c, SwitchOsMode::Legacy, true).is_ok(),
            "Legacy should allow '{cmd}'"
        );
    }
    let mut poe_cfg = ConfigNode::new();
    poe_cfg.set(&toks("poe interface ge-0/0/0 disable"));
    assert!(JunosConfigState::validate_node_for_kind(&poe_cfg, SwitchOsMode::Els, DeviceKind::L2Switch).is_ok());
    assert!(JunosConfigState::validate_node_for_kind(&poe_cfg, SwitchOsMode::Els, DeviceKind::L3Switch).is_ok());
    assert!(JunosConfigState::validate_node_for_kind(&poe_cfg, SwitchOsMode::Legacy, DeviceKind::L3Switch).is_ok());
    assert!(JunosConfigState::validate_node_for_kind(&poe_cfg, SwitchOsMode::Els, DeviceKind::Router).is_err());
    assert!(JunosConfigState::validate_node_for_kind(&poe_cfg, SwitchOsMode::Els, DeviceKind::Srx).is_err());

    // L2Switch rejects SVIs via validate_node_for_kind and skips creating them in apply_junos_config
    let mut svi_cfg = ConfigNode::new();
    svi_cfg.set(&toks("vlans V10 vlan-id 10"));
    svi_cfg.set(&toks("vlans V10 l3-interface irb.10"));
    svi_cfg.set(&toks("interfaces irb unit 10 family inet address 10.0.10.1/24"));
    assert!(JunosConfigState::validate_node_for_kind(
        &svi_cfg,
        SwitchOsMode::Els,
        DeviceKind::L2Switch
    )
    .is_err());
    assert!(JunosConfigState::validate_node_for_kind(
        &svi_cfg,
        SwitchOsMode::Els,
        DeviceKind::L3Switch
    )
    .is_ok());

    let mut l2 = new_junos_device(DeviceKind::L2Switch, SwitchOsMode::Els);
    l2.junos.as_mut().unwrap().active = svi_cfg;
    apply_junos_config(&mut l2);
    assert!(!l2.interfaces.contains_key("irb.10"));
}

#[test]
fn test_migrate_config_tree_full_matrix() {
    let mut dev = new_junos_device(DeviceKind::L3Switch, SwitchOsMode::Legacy);
    {
        let j = dev.junos.as_mut().unwrap();
        j.candidate.set(&toks("system host-name vlan.core"));
        j.candidate.set(&toks("interfaces ge-0/0/0 description vlan.10-uplink"));
        j.candidate.set(&toks("vlans DATA vlan-id 10"));
        j.candidate.set(&toks("vlans DATA interface ge-0/0/0.0"));
        j.candidate.set(&toks("vlans DATA l3-interface vlan.10"));
        j.candidate.set(&toks("vlans vlan.mgmt vlan-id 99"));
        j.candidate.set(&toks("vlans VR vlan-range 20-21"));
        j.candidate.set(&toks("interfaces vlan unit 10 family inet address 10.10.0.1/24"));
        j.candidate.set(&toks("policy-options policy-statement irb.export term t1 then accept"));
        j.candidate.set(&toks("protocols ospf area 0.0.0.0 interface vlan.10"));
        j.candidate.set(&toks("ethernet-switching-options secure-access-port interface ge-0/0/0.0 mac-limit 2"));
        j.candidate.set(&toks("ethernet-switching-options secure-access-port interface ge-0/0/0.0 mac-limit action shutdown"));
        j.candidate.set(&toks("ethernet-switching-options secure-access-port interface ge-0/0/0.0 allowed-mac 02:11:22:33:44:55"));
        j.candidate.set(&toks("interfaces ge-0/0/2 native-vlan-id 99"));
        j.commit(SwitchOsMode::Legacy, true, "admin", None).ok();
    }
    // Migrate Legacy -> ELS
    let j = dev.junos.as_mut().unwrap();
    j.migrate_switch_os_mode(SwitchOsMode::Els);
    let c = &j.candidate;

    // Non-SVI tokens untouched
    assert!(c.get_path(&toks("system host-name vlan.core")).is_some());
    assert!(c.get_path(&toks("interfaces ge-0/0/0 description vlan.10-uplink")).is_some());
    assert!(c.get_path(&toks("vlans vlan.mgmt vlan-id 99")).is_some());
    assert!(c.get_path(&toks("policy-options policy-statement irb.export")).is_some());

    // SVI-referencing paths translated
    assert!(c.get_path(&toks("vlans DATA l3-interface irb.10")).is_some());
    assert!(c.get_path(&toks("interfaces irb unit 10")).is_some());
    assert!(c.get_path(&toks("protocols ospf area 0.0.0.0 interface irb.10")).is_some());

    // VLAN interface binding migrated to family ethernet-switching vlan members
    assert!(c.get_path(&toks("vlans DATA interface")).is_none());
    assert!(c.get_path(&toks("interfaces ge-0/0/0 unit 0 family ethernet-switching vlan members DATA")).is_some());

    // Port-security migrated to switch-options interface
    assert!(c.get_path(&toks("switch-options interface ge-0/0/0.0 interface-mac-limit 2")).is_some());
    assert!(c.get_path(&toks("switch-options interface ge-0/0/0.0 interface-mac-limit packet-action shutdown")).is_some());
    assert!(c.get_path(&toks("switch-options interface ge-0/0/0.0 allowed-mac 02:11:22:33:44:55")).is_some());

    // vlan-range migrated to vlan-id-list
    assert!(c.get_path(&toks("vlans VR vlan-id-list 20-21")).is_some());

    // ELS commit succeeds cleanly
    assert!(JunosConfigState::validate_node(c, SwitchOsMode::Els, true).is_ok());

    // Migrate back ELS -> Legacy: ge-0/0/2 has NO unit 0 family ethernet-switching, must NOT fabricate it
    j.migrate_switch_os_mode(SwitchOsMode::Legacy);
    let back = &j.candidate;
    assert!(back.get_path(&toks("interfaces ge-0/0/2 unit 0 family ethernet-switching")).is_none());
    assert!(back.get_path(&toks("vlans DATA interface ge-0/0/0.0")).is_some());
    assert!(back.get_path(&toks("ethernet-switching-options secure-access-port interface ge-0/0/0.0 mac-limit 2")).is_some());
    assert!(back.get_path(&toks("ethernet-switching-options secure-access-port interface ge-0/0/0.0 mac-limit action shutdown")).is_some());
    assert!(back.get_path(&toks("vlans DATA l3-interface vlan.10")).is_some());
    assert!(back.get_path(&toks("interfaces vlan unit 10")).is_some());
    assert!(back.get_path(&toks("policy-options policy-statement irb.export")).is_some());

    // Key collision merges instead of overwriting (preserves protected/annotation)
    let mut coll = ConfigNode::new();
    coll.set(&toks("interfaces vlan unit 10 description leg"));
    coll.set(&toks("interfaces irb unit 10 family inet address 10.1.1.1/24"));
    coll.set_protected(&toks("interfaces vlan unit 10"), true);
    coll.annotate(&toks("interfaces irb unit 10"), "note".into());
    let mut state = JunosConfigState::new_default("SW", DeviceKind::L3Switch, SwitchOsMode::Legacy);
    state.candidate = coll;
    state.migrate_switch_os_mode(SwitchOsMode::Els);
    let merged = state.candidate.get_path(&toks("interfaces irb unit 10")).unwrap();
    assert!(merged.children.contains_key("description"));
    assert!(merged.children.contains_key("family"));
    assert!(merged.protected);
    assert_eq!(merged.annotation.as_deref(), Some("note"));
}

#[test]
fn test_split_compound_set_tokens_structural_match_and_nested_brackets() {
    // Zone named "match" must not split at index 3
    let mut c = ConfigNode::new();
    c.set(&toks("security policies from-zone match to-zone untrust policy p1 match source-address any destination-address any"));
    assert!(c.get_path(&toks("security policies from-zone match to-zone untrust policy p1 match source-address any")).is_some());
    assert!(c.get_path(&toks("security policies from-zone match to-zone untrust policy p1 match destination-address any")).is_some());

    // Policy named "match" must not split at index 7
    c.set(&toks("security policies from-zone trust to-zone untrust policy match match source-address s1 application http"));
    assert!(c.get_path(&toks("security policies from-zone trust to-zone untrust policy match match source-address s1")).is_some());
    assert!(c.get_path(&toks("security policies from-zone trust to-zone untrust policy match match application http")).is_some());

    // NAT rule named "match" must not split at rule name
    c.set(&toks("security nat source rule-set rs1 rule match match source-address 10.0.0.0/24 destination-address 0.0.0.0/0"));
    assert!(c.get_path(&toks("security nat source rule-set rs1 rule match match source-address 10.0.0.0/24")).is_some());
    assert!(c.get_path(&toks("security nat source rule-set rs1 rule match match destination-address 0.0.0.0/0")).is_some());

    // Nested brackets must not prematurely split on keywords inside brackets
    let mut nb = ConfigNode::new();
    nb.set(&toks("security policies from-zone trust to-zone untrust policy p2 match source-address [ [ a1 application ] a2 ] destination-address d1"));
    assert!(nb.get_path(&toks("security policies from-zone trust to-zone untrust policy p2 match source-address application")).is_some());
    assert!(nb.get_path(&toks("security policies from-zone trust to-zone untrust policy p2 match source-address a2")).is_some());
    assert!(nb.get_path(&toks("security policies from-zone trust to-zone untrust policy p2 match destination-address d1")).is_some());
}

#[test]
fn test_ast_protect_and_mutation_safety() {
    // rename_path into descendant returns Err and leaves tree intact
    let mut c = ConfigNode::new();
    c.set(&toks("interfaces ge-0/0/0 description uplink"));
    assert!(c
        .rename_path(
            &toks("interfaces ge-0/0/0"),
            &toks("interfaces ge-0/0/0 sub")
        )
        .is_err());
    assert!(c.get_path(&toks("interfaces ge-0/0/0 description uplink")).is_some());

    // would_clobber_protected checks bracket items and set enforces single-value parent
    let mut p = ConfigNode::new();
    p.set(&toks("vlans V1 vlan-id 10"));
    p.set_protected(&toks("vlans V1"), true);
    assert!(p.would_clobber_protected(&toks("vlans [ V1 V2 ] vlan-id 20")));
    p.set(&toks("vlans [ V1 V2 ] vlan-id 20"));
    assert!(p.get_path(&toks("vlans V2")).is_none(), "entire command rejected when bracket hits protected node");

    p.set(&toks("system host-name [ hostA hostB ]"));
    let hn = p.get_path(&toks("system host-name")).unwrap();
    assert_eq!(hn.children.len(), 1, "single-value parent enforces one value in brackets");

    // replace_pattern rejects collision with non-matching protected key atomically
    let mut rp = ConfigNode::new();
    rp.set(&toks("vlans old_v vlan-id 10"));
    rp.set(&toks("vlans new_v vlan-id 20"));
    rp.set_protected(&toks("vlans new_v"), true);
    assert!(rp.replace_pattern(&toks("vlans"), "old", "new").is_err());
    assert!(rp.get_path(&toks("vlans old_v vlan-id 10")).is_some());
    assert!(rp.get_path(&toks("vlans new_v vlan-id 20")).is_some());

    // annotate checks is_path_protected
    assert!(!rp.annotate(&toks("vlans new_v"), "should fail".into()));
    assert!(rp.annotate(&toks("vlans old_v"), "ok".into()));
}

#[test]
fn test_single_multi_value_and_runtime_apply_fixes() {
    let mut dev = new_junos_device(DeviceKind::L3Switch, SwitchOsMode::Legacy);
    {
        let j = dev.junos.as_mut().unwrap();
        // Multiple vlan-range statements preserved + combined with vlan-id-list
        j.candidate.set(&toks("vlans VR vlan-range 10-11"));
        j.candidate.set(&toks("vlans VR vlan-range 20-21"));
        j.candidate.set(&toks("vlans VR vlan-id-list 30"));

        // vrf-target order & multi import/export
        j.candidate.set(&toks("routing-instances VRF1 instance-type vrf"));
        j.candidate.set(&toks("routing-instances VRF1 vrf-target import target:65000:1"));
        j.candidate.set(&toks("routing-instances VRF1 vrf-target import target:65000:2"));
        j.candidate.set(&toks("routing-instances VRF1 vrf-target target:65000:99"));

        // port-security static-mac does not drop allowed-mac; missing numeric mac-limit defaults to 0
        j.candidate.set(&toks("ethernet-switching-options secure-access-port interface ge-0/0/0 static-mac 02:00:00:00:00:01"));
        j.candidate.set(&toks("ethernet-switching-options secure-access-port interface ge-0/0/0 allowed-mac 02:00:00:00:00:02"));

        // DHCP pools with small/high subnets (no overflow, inside subnet)
        j.candidate.set(&toks("access address-assignment pool P25 family inet network 10.0.0.0/25"));
        j.candidate.set(&toks("access address-assignment pool P30 family inet network 255.255.255.252/30"));
        j.candidate.set(&toks("access address-assignment pool P32 family inet network 255.255.255.255/32"));

        // DHCP relay respects active-server-group
        j.candidate.set(&toks("forwarding-options dhcp-relay server-group SG1 10.1.1.10"));
        j.candidate.set(&toks("forwarding-options dhcp-relay server-group SG2 10.2.2.20"));
        j.candidate.set(&toks("forwarding-options dhcp-relay group G1 active-server-group SG2"));
        j.candidate.set(&toks("forwarding-options dhcp-relay group G1 interface ge-0/0/1.0"));

        // interfaces <if> mac <mac>
        j.candidate.set(&toks("interfaces ge-0/0/1 mac 02:aa:bb:cc:dd:ee"));

        // dot1x
        j.candidate.set(&toks("protocols dot1x authenticator interface ge-0/0/2"));

        // apply-groups
        j.candidate.set(&toks("groups G_MTU interfaces ge-0/0/3 mtu 9000"));
        j.candidate.set(&toks("apply-groups G_MTU"));

        // VLAN member referencing {vname}_{vid}
        j.candidate.set(&toks("interfaces ge-0/0/4 unit 0 family ethernet-switching port-mode access"));
        j.candidate.set(&toks("interfaces ge-0/0/4 unit 0 family ethernet-switching vlan members VR_10"));

        j.commit(SwitchOsMode::Legacy, true, "admin", None).unwrap();
    }
    apply_junos_config(&mut dev);

    for vid in [10, 11, 20, 21, 30] {
        assert!(dev.vlans.contains_key(&vid), "missing VLAN {vid}");
    }

    let vrf = &dev.routing_instances["VRF1"];
    assert_eq!(vrf.vrf_import_targets, vec!["target:65000:1", "target:65000:2"]);
    assert_eq!(vrf.vrf_export_targets, vec!["target:65000:99"]);

    let ps = &dev.port_security["ge-0/0/0"];
    assert_eq!(ps.mac_limit, 0);
    assert!(ps.allowed_macs.contains(&"02:00:00:00:00:01".parse::<MacAddr>().unwrap()));
    assert!(ps.allowed_macs.contains(&"02:00:00:00:00:02".parse::<MacAddr>().unwrap()));

    let p25 = dev.junos_dhcp_pools.iter().find(|p| p.name == "P25").unwrap();
    assert!(p25.network.contains(p25.low) && p25.network.contains(p25.high));
    let p30 = dev.junos_dhcp_pools.iter().find(|p| p.name == "P30").unwrap();
    assert!(p30.network.contains(p30.low) && p30.network.contains(p30.high));
    let p32 = dev.junos_dhcp_pools.iter().find(|p| p.name == "P32").unwrap();
    assert!(p32.network.contains(p32.low) && p32.network.contains(p32.high));

    let relay = dev.dhcp_relay.as_ref().unwrap();
    assert_eq!(
        relay.server_ips,
        vec!["10.2.2.20".parse::<std::net::Ipv4Addr>().unwrap()]
    );
    assert_eq!(relay.interfaces, vec!["ge-0/0/1"]);

    assert_eq!(
        dev.interfaces["ge-0/0/1"].mac,
        "02:aa:bb:cc:dd:ee".parse::<MacAddr>().unwrap()
    );
    assert_eq!(dev.interfaces["ge-0/0/3"].mtu, Some(9000));

    // Preserve dot1x authenticated_macs across commit/apply
    let client_mac: MacAddr = "02:55:66:77:88:99".parse().unwrap();
    dev.dot1x_ports
        .get_mut("ge-0/0/2")
        .unwrap()
        .authenticated_macs
        .insert(client_mac, "alice".into());
    apply_junos_config(&mut dev);
    assert_eq!(
        dev.dot1x_ports["ge-0/0/2"].authenticated_macs.get(&client_mac).map(String::as_str),
        Some("alice")
    );

    // apply-groups invalid config fails validate_node
    let mut bad_grp = ConfigNode::new();
    bad_grp.set(&toks("groups BAD interfaces ge-0/0/99 mtu 1500"));
    bad_grp.set(&toks("apply-groups BAD"));
    assert!(JunosConfigState::validate_node(&bad_grp, SwitchOsMode::Els, true).is_err());

    // first_active_key uses insertion order (ordered_children), not BTreeMap order
    let mut ord = ConfigNode::new();
    ord.children.insert("z_first".into(), ConfigNode::new());
    ord.children.insert("a_second".into(), ConfigNode::new());
    ord.child_order = vec!["z_first".into(), "a_second".into()];
    let mut dev_ord = new_junos_device(DeviceKind::Router, SwitchOsMode::Els);
    dev_ord
        .junos
        .as_mut()
        .unwrap()
        .active
        .children
        .entry("system".into())
        .or_default()
        .children
        .insert("host-name".into(), ord);
    apply_junos_config(&mut dev_ord);
    assert_eq!(dev_ord.name, "z_first");
}

#[test]
fn test_validate_active_semantics_comprehensive() {
    let cases_err = [
        // Interface existence
        ("interfaces ge-0/0/99 description bad", true),
        ("interfaces ge-0/0/8 description bad", true),
        ("interfaces ge-0/0/6 description bad", false),
        ("interfaces xe-0/0/0 description bad", false),
        ("interfaces aeXYZ description bad", false),
        // MTU bounds
        ("interfaces ge-0/0/0 mtu 255", false),
        ("interfaces ge-0/0/0 mtu 9217", false),
        ("interfaces ge-0/0/0 mtu abc", false),
        // MAC validation
        ("interfaces ge-0/0/0 mac not-a-mac", false),
        // VLAN range / list bounds
        ("vlans V vlan-id-list 0", true),
        ("vlans V vlan-id-list 4095", true),
        ("vlans V vlan-range 20-10", false),
        // Duplicate VLAN IDs
        ("vlans A vlan-id 10\nvlans B vlan-id 10", true),
        ("vlans default vlan-id 1\nvlans A vlan-id 1", true),
        // ethernet-switching + inet conflict
        ("interfaces ge-0/0/0 unit 0 family ethernet-switching interface-mode access\ninterfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24", true),
        // l3-interface missing SVI unit
        ("vlans V10 vlan-id 10\nvlans V10 l3-interface irb.10", true),
        // native-vlan-id range / undefined name
        ("interfaces ge-0/0/0 native-vlan-id 0", true),
        ("interfaces ge-0/0/0 native-vlan-id NOPE", true),
        // Static route qualified-next-hop & preference
        ("routing-options static route 10.0.0.0/24 qualified-next-hop bogus_nh", false),
        ("routing-options static route 10.0.0.0/24 preference 300", false),
        ("routing-options static route 10.0.0.0/24 qualified-next-hop 1.1.1.1 preference 300", false),
        ("routing-options rib inet6.0 static route 2001:db8::/32 qualified-next-hop bogus_v6", false),
        // VRRP gid / priority / virtual-address (Junos allows vrrp-group 0..=255, priority 1..=255)
        ("interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24 vrrp-group 256 virtual-address 10.0.0.254", false),
        ("interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24 vrrp-group 1 priority 0", false),
        ("interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24 vrrp-group 1 priority 256", false),
        ("interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24 vrrp-group 1 virtual-address not_an_ip", false),
        // device-count & ae bounds & 802.3ad
        ("chassis aggregated-devices ethernet device-count 0", true),
        ("chassis aggregated-devices ethernet device-count 17", true),
        ("chassis aggregated-devices ethernet device-count 1\ninterfaces ae1 description bad", true),
        ("interfaces ge-0/0/0 ether-options 802.3ad bogus", true),
        // routing-instances
        ("routing-instances RI instance-type bogus", false),
        ("routing-instances RI route-distinguisher bad_rd", false),
        ("routing-instances RI routing-options static route 10.1.0.0/24 preference 999", false),
    ];

    for (script, is_switch) in cases_err {
        let mut c = ConfigNode::new();
        for line in script.lines() {
            c.set(&toks(line));
        }
        let mode = if script.contains("vlan-range") {
            SwitchOsMode::Legacy
        } else {
            SwitchOsMode::Els
        };
        assert!(
            JunosConfigState::validate_node(&c, mode, is_switch).is_err(),
            "expected error for '{script}' (is_switch={is_switch})"
        );
    }

    // Valid MTU and VRRP boundary values (vrrp-group 0, priority 255)
    let mut ok = ConfigNode::new();
    ok.set(&toks("interfaces ge-0/0/0 mtu 256"));
    ok.set(&toks("interfaces ge-0/0/1 mtu 9216"));
    ok.set(&toks(
        "interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24 vrrp-group 0 virtual-address 10.0.0.254",
    ));
    ok.set(&toks(
        "interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24 vrrp-group 0 priority 255",
    ));
    assert!(JunosConfigState::validate_node(&ok, SwitchOsMode::Els, false).is_ok());
}
