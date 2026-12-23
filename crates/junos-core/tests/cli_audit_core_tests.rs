use std::net::Ipv4Addr;

use junos_core::{
    complete_cli_with_trigger, execute_cli_line, help_cli, junos::cli::CliMode,
    junos::ConfigEditMode, ArpEntry, CliSession, CompletionTrigger, DeviceId, DeviceKind, MacAddr,
    MacTableEntry, SimEngine, Topology,
};

fn enter_cfg(topo: &mut Topology, engine: &mut SimEngine, dev: DeviceId, sess: &mut CliSession) {
    let out = execute_cli_line(topo, engine, dev, sess, "configure");
    assert!(!out.is_error, "configure failed: {}", out.text);
}

#[test]
fn test_edit_rejects_leaves_and_expands_prefixes() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let sw = topo.add_device(DeviceKind::L2Switch, [0.0, 0.0]);
    let mut sess = CliSession::default();
    enter_cfg(&mut topo, &mut engine, sw, &mut sess);

    // Reported bug: leaf statements must be rejected by `edit`
    for leaf_cmd in [
        "edit interfaces ge-0/0/2 unit 0 vlan-id",
        "edit interfaces ge-0/0/2 unit 0 vlan-id 10",
        "edit interfaces ge-0/0/2 unit 0 description",
        "edit interfaces ge-0/0/2 disable",
        "edit interfaces ge-0/0/2 mtu",
        "edit system host-name",
        "edit interfaces ge-0/0/2 vlan-tagging",
        "edit interfaces ge-0/0/2 flexible-vlan-tagging",
        "edit interfaces ge-0/0/2 native-vlan-id",
        "edit interfaces ge-0/0/2 unit 0 proxy-arp",
        "edit interfaces ge-0/0/2 unit 0 arp-resp",
        "edit interfaces ge-0/0/2 mac",
    ] {
        let out = execute_cli_line(&mut topo, &mut engine, sw, &mut sess, leaf_cmd);
        assert!(out.is_error, "'{leaf_cmd}' must be rejected: {}", out.text);
        assert!(
            out.text.contains("leaf") && out.text.contains("set"),
            "'{leaf_cmd}' should direct user to set: {}",
            out.text
        );
        assert_eq!(
            sess.edit_banner().as_deref(),
            Some("[edit]"),
            "failed edit '{leaf_cmd}' must not mutate edit_path"
        );
    }

    // Unambiguous prefix expands on Enter without Space
    let out = execute_cli_line(&mut topo, &mut engine, sw, &mut sess, "edit inter");
    assert!(!out.is_error, "edit inter failed: {}", out.text);
    assert_eq!(sess.edit_banner().as_deref(), Some("[edit interfaces]"));

    let _ = execute_cli_line(&mut topo, &mut engine, sw, &mut sess, "top");

    // Ambiguous prefix errors clearly
    let amb = execute_cli_line(&mut topo, &mut engine, sw, &mut sess, "edit s");
    assert!(amb.is_error && amb.text.contains("ambiguous"), "{}", amb.text);

    // Invalid root keyword rejected
    let bad = execute_cli_line(&mut topo, &mut engine, sw, &mut sess, "edit nonexistent-root");
    assert!(bad.is_error, "{}", bad.text);
}

#[test]
fn test_set_syntax_and_bracket_validation() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    let mut sess = CliSession::default();
    enter_cfg(&mut topo, &mut engine, r1, &mut sess);

    for bad in [
        "set interfaces ge-0/0/0 description [ unclosed",
        "set interfaces ge-0/0/0 description unmatched ]",
        "set vlans V10 interface [ ]",
        "set \"\"",
        "set interfaces ge-0/0/0 description \"unclosed",
    ] {
        let out = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, bad);
        assert!(out.is_error, "'{bad}' must error: {}", out.text);
    }

    // Balanced bracket list works
    let ok = execute_cli_line(
        &mut topo,
        &mut engine,
        r1,
        &mut sess,
        "set vlans V10 vlan-id 10",
    );
    assert!(!ok.is_error, "{}", ok.text);
}

#[test]
fn test_up_large_count_does_not_hang() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    let mut sess = CliSession::default();
    enter_cfg(&mut topo, &mut engine, r1, &mut sess);
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "edit interfaces ge-0/0/0").is_error);

    let out = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "up 1000000000");
    assert!(!out.is_error, "{}", out.text);
    assert_eq!(out.text, "[edit]");
    assert!(execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "up 1 2").is_error);
}

#[test]
fn test_load_override_terminal_set_format_and_relative_vs_root() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    let mut sess = CliSession::default();
    enter_cfg(&mut topo, &mut engine, r1, &mut sess);

    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "set system domain-name old.local").is_error);
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "edit system").is_error);

    // `load override terminal` with set-format input must clear candidate and apply from root
    let res = execute_cli_line(
        &mut topo,
        &mut engine,
        r1,
        &mut sess,
        "load override terminal\nset system host-name OVERRIDDEN\n^D",
    );
    assert!(!res.is_error, "{}", res.text);
    let _ = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "top");
    let ds = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "show | display set");
    assert!(ds.text.contains("set system host-name OVERRIDDEN"), "{}", ds.text);
    assert!(
        !ds.text.contains("old.local"),
        "load override terminal (set format) must clear prior config: {}",
        ds.text
    );
    assert!(
        !ds.text.contains("system system"),
        "load override terminal must apply from root, not edit_path: {}",
        ds.text
    );

    // `load set terminal` at [edit system] must apply from root
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "edit system").is_error);
    let lt = execute_cli_line(
        &mut topo,
        &mut engine,
        r1,
        &mut sess,
        "load set terminal\nset system time-zone UTC\n^D",
    );
    assert!(!lt.is_error, "{}", lt.text);

    // `load set relative` at [edit system] must prepend edit_path
    let lr = execute_cli_line(
        &mut topo,
        &mut engine,
        r1,
        &mut sess,
        "load set relative\nset domain-name rel.local\n^D",
    );
    assert!(!lr.is_error, "{}", lr.text);

    let _ = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "top");
    let ds2 = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "show | display set");
    assert!(ds2.text.contains("set system time-zone UTC"), "{}", ds2.text);
    assert!(ds2.text.contains("set system domain-name rel.local"), "{}", ds2.text);
    assert!(!ds2.text.contains("system system"), "{}", ds2.text);
}

#[test]
fn test_load_and_save_do_not_hijack_prefix_filenames() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    let mut sess = CliSession::default();
    enter_cfg(&mut topo, &mut engine, r1, &mut sess);

    for fname in ["t", "te", "term", "r", "re"] {
        let s = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, &format!("save {fname}"));
        assert!(!s.is_error && s.text.contains(&format!("'{fname}'")), "save {fname}: {}", s.text);
        let l = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, &format!("load merge {fname}"));
        assert!(!l.is_error && l.text.contains("load complete") && !sess.loading_set, "load {fname}: {}", l.text);
    }

    // Exact unknown file "term2" errors rather than entering terminal mode
    let missing = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "load set rel");
    assert!(missing.is_error && missing.text.contains("not found"), "{}", missing.text);
}

#[test]
fn test_load_file_reports_unknown_ops_and_protection() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    let mut sess = CliSession::default();
    enter_cfg(&mut topo, &mut engine, r1, &mut sess);

    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "set system host-name KEEP").is_error);
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "protect system host-name").is_error);

    if let Some(j) = topo.devices.get_mut(&r1).and_then(|d| d.junos.as_mut()) {
        j.saved_files.insert("badop.cfg".into(), "bogus foo bar\n".into());
        j.saved_files.insert("prot.cfg".into(), "set system host-name HACK\n".into());
    }
    let bad = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "load merge badop.cfg");
    assert!(bad.is_error, "{}", bad.text);
    let prot = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "load merge prot.cfg");
    assert!(prot.is_error && prot.text.contains("protected"), "{}", prot.text);
}

#[test]
fn test_hierarchical_load_comments_buffering_trailing_and_flag_path() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    let mut sess = CliSession::default();
    enter_cfg(&mut topo, &mut engine, r1, &mut sess);

    // 1. Set command with trailing `;` inside quotes must NOT switch to hierarchical mode
    let qs = execute_cli_line(
        &mut topo,
        &mut engine,
        r1,
        &mut sess,
        "load set terminal\nset interfaces ge-0/0/0 description \"hello;\"\n^D",
    );
    assert!(!qs.is_error, "{}", qs.text);
    let ds = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "show interfaces ge-0/0/0 | display set");
    assert!(ds.text.contains("hello;"), "{}", ds.text);

    // 2. Partial hierarchical paste without ^D keeps buffering instead of failing
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "load merge terminal").is_error);
    let part1 = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "system {\n/* multi\nline comment */");
    assert!(!part1.is_error && sess.loading_hierarchical, "{}", part1.text);
    let part2 = execute_cli_line(
        &mut topo,
        &mut engine,
        r1,
        &mut sess,
        "domain-name cmnt.local; /* inline */\n}\n^D\nshow system domain-name",
    );
    assert!(!part2.is_error, "{}", part2.text);
    assert!(
        part2.text.contains("cmnt.local"),
        "lines after ^D must be executed: {}",
        part2.text
    );

    // 3. `inactive: vlan-id [ 10 20 ];` flags `vlan-id`, not `vlan-id [ 10 20`
    let flag_res = execute_cli_line(
        &mut topo,
        &mut engine,
        r1,
        &mut sess,
        "load merge terminal\nvlans {\n  VMIX {\n    inactive: vlan-id [ 10 20 ];\n  }\n}\n^D",
    );
    assert!(!flag_res.is_error, "{}", flag_res.text);
    let sh_v = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "show vlans VMIX");
    assert!(sh_v.text.contains("inactive: vlan-id"), "{}", sh_v.text);

    // 4. Lone `.`, `eof`, `end` do NOT terminate load session
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "load set terminal").is_error);
    for fake_eof in [".", "eof", "end"] {
        let _ = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, fake_eof);
        assert!(sess.loading_set, "'{fake_eof}' must not end load session");
    }
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "^D").is_error);
    assert!(!sess.loading_set);
}

#[test]
fn test_wildcard_delete_protects_descendants() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    let mut sess = CliSession::default();
    enter_cfg(&mut topo, &mut engine, r1, &mut sess);

    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "set interfaces ge-0/0/1 unit 0 description keep").is_error);
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "protect interfaces ge-0/0/1 unit 0").is_error);

    let wd = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "wildcard delete interfaces ge-0/0/*");
    assert!(wd.is_error && wd.text.contains("protected"), "{}", wd.text);

    let sh = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "show interfaces ge-0/0/1");
    assert!(sh.text.contains("keep"), "protected descendant must survive: {}", sh.text);
}

#[test]
fn test_warning_statement_not_found_is_not_error() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    let mut sess = CliSession::default();
    enter_cfg(&mut topo, &mut engine, r1, &mut sess);

    let batch = execute_cli_line(
        &mut topo,
        &mut engine,
        r1,
        &mut sess,
        "delete system ntp\nset system domain-name after-warn.local",
    );
    assert!(!batch.is_error, "{}", batch.text);
    let ds = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "show system domain-name | display set");
    assert!(ds.text.contains("after-warn.local"), "{}", ds.text);
}

#[test]
fn test_insert_multi_token_target_and_case_insensitive_to() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    let mut sess = CliSession::default();
    enter_cfg(&mut topo, &mut engine, r1, &mut sess);

    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "set policy-options policy-statement P1 term t1 then accept").is_error);
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "set policy-options policy-statement P1 term t2 then reject").is_error);
    let ins = execute_cli_line(
        &mut topo,
        &mut engine,
        r1,
        &mut sess,
        "insert policy-options policy-statement P1 term t2 before term t1",
    );
    assert!(!ins.is_error, "insert multi-token failed: {}", ins.text);
    let sh = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "show policy-options policy-statement P1");
    let pos_t2 = sh.text.find("t2").unwrap_or_else(|| panic!("t2 not found in:\n{}", sh.text));
    let pos_t1 = sh.text.find("t1").unwrap_or_else(|| panic!("t1 not found in:\n{}", sh.text));
    assert!(pos_t2 < pos_t1, "t2 should be ordered before t1:\n{}", sh.text);

    // Case-insensitive `TO` in copy/rename
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "set vlans V1 vlan-id 1").is_error);
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "copy vlans V1 TO V2").is_error);
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "rename vlans V2 To V3").is_error);
    let sv = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "show vlans");
    assert!(sv.text.contains("V3") && !sv.text.contains("V2"), "{}", sv.text);
}

#[test]
fn test_annotate_protection_and_single_arg_form() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    let mut sess = CliSession::default();
    enter_cfg(&mut topo, &mut engine, r1, &mut sess);

    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "set interfaces ge-0/0/0 description upl").is_error);
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "edit interfaces ge-0/0/0").is_error);

    // Single-arg form at edit depth
    let a1 = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "annotate \"my comment\"");
    assert!(!a1.is_error, "{}", a1.text);
    let _ = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "top");
    assert!(execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "show interfaces").text.contains("my comment"));

    // Protection check on annotate
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "protect interfaces ge-0/0/0").is_error);
    let a_prot = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "annotate interfaces ge-0/0/0 \"blocked\"");
    assert!(a_prot.is_error && a_prot.text.contains("protected"), "{}", a_prot.text);
}

#[test]
fn test_replace_and_set_preserve_empty_quoted_strings() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    let mut sess = CliSession::default();
    enter_cfg(&mut topo, &mut engine, r1, &mut sess);

    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "set interfaces ge-0/0/0 description OLDVAL").is_error);
    let rp = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "replace pattern OLDVAL with \"\"");
    assert!(!rp.is_error && rp.text.contains("replaced"), "{}", rp.text);

    // Trailing args on replace rejected
    let rp_bad = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "replace pattern a with b extra");
    assert!(rp_bad.is_error, "{}", rp_bad.text);

    // `set ... description ""` preserves empty quoted token
    let se = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "set interfaces ge-0/0/1 description \"\"");
    assert!(!se.is_error, "{}", se.text);
}

#[test]
fn test_commit_confirmed_ambiguity_and_duplicate_flags() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    let mut sess = CliSession::default();
    enter_cfg(&mut topo, &mut engine, r1, &mut sess);

    let amb = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "commit confirmed c");
    assert!(amb.is_error && amb.text.contains("ambiguous"), "{}", amb.text);

    let dup = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "commit check check");
    assert!(dup.is_error && dup.text.contains("duplicate"), "{}", dup.text);
}

#[test]
fn test_rollback_protection_and_trailing_args() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    let mut sess = CliSession::default();
    enter_cfg(&mut topo, &mut engine, r1, &mut sess);

    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "set system host-name RBPROT").is_error);
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "commit").is_error);
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "run request system configuration rescue save").is_error);
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "protect system host-name").is_error);

    let rb0 = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "rollback 0");
    assert!(rb0.is_error && rb0.text.contains("protected"), "{}", rb0.text);
    let rbr = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "rollback rescue");
    assert!(rbr.is_error && rbr.text.contains("protected"), "{}", rbr.text);
    let extra = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "rollback 0 extra");
    assert!(extra.is_error, "{}", extra.text);
}

#[test]
fn test_reboot_resets_caller_session() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    let mut sess = CliSession::default();
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "configure private").is_error);
    assert_eq!(sess.config_mode, ConfigEditMode::Private);

    let reb = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "run request system reboot");
    assert!(!reb.is_error, "{}", reb.text);
    assert_eq!(sess.mode, CliMode::Operational);
    assert_eq!(sess.config_mode, ConfigEditMode::Shared);
    assert!(sess.private_candidate.is_none());
}

#[test]
fn test_ping_and_traceroute_ambiguity_zero_and_ipv6_vrf() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    let mut sess = CliSession::default();

    let p_amb = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "ping 1.1.1.1 r");
    assert!(p_amb.is_error && p_amb.text.contains("ambiguous"), "{}", p_amb.text);
    let p_zero = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "ping 1.1.1.1 count 0");
    assert!(p_zero.is_error, "{}", p_zero.text);
    let p_ttl0 = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "ping 1.1.1.1 ttl 0");
    assert!(p_ttl0.is_error, "{}", p_ttl0.text);
    let p_bad_n = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "ping 1.1.1.1 count abc");
    assert!(p_bad_n.is_error && p_bad_n.text.contains("invalid numeric"), "{}", p_bad_n.text);
    let p_v6_vrf = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "ping 2001:db8::1 routing-instance V1");
    assert!(p_v6_vrf.is_error, "{}", p_v6_vrf.text);

    let t_zero = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "traceroute 1.1.1.1 ttl 0");
    assert!(t_zero.is_error, "{}", t_zero.text);
    let t_v6_vrf = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "traceroute 2001:db8::1 routing-instance V1");
    assert!(t_v6_vrf.is_error, "{}", t_v6_vrf.text);
}

#[test]
fn test_execute_clear_no_destructive_ignores_and_honest_stubs() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let sw = topo.add_device(DeviceKind::L3Switch, [0.0, 0.0]);
    let mut sess = CliSession::default();

    let ip: Ipv4Addr = "10.0.0.2".parse().unwrap();
    let mac = MacAddr([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
    {
        let dev = topo.devices.get_mut(&sw).unwrap();
        dev.arp_table.insert(ip, ArpEntry { ip, mac, interface: "ge-0/0/0".into() });
        dev.mac_table.insert(
            (1, mac),
            MacTableEntry { mac, vlan_id: 1, interface: "ge-0/0/0".into(), dynamic: true },
        );
    }

    // clear arp hostname|vpn|logical-system must NOT wipe ARP table
    for cmd in [
        "clear arp hostname hostA",
        "clear arp vpn V1",
        "clear arp logical-system LS1",
        "clear arp interface ge-9/9/9",
    ] {
        let out = execute_cli_line(&mut topo, &mut engine, sw, &mut sess, cmd);
        assert!(out.is_error, "'{cmd}' must error: {}", out.text);
        assert!(topo.devices[&sw].arp_table.contains_key(&ip), "ARP table must remain intact after '{cmd}'");
    }

    // clear ethernet-switching mac-learning-log must NOT wipe MAC table
    let mll = execute_cli_line(&mut topo, &mut engine, sw, &mut sess, "clear ethernet-switching mac-learning-log");
    assert!(mll.is_error, "{}", mll.text);
    assert!(!topo.devices[&sw].mac_table.is_empty(), "MAC table must remain intact");

    // clear ethernet-switching table interface checks existence
    let bad_mac_if = execute_cli_line(&mut topo, &mut engine, sw, &mut sess, "clear ethernet-switching table interface ge-9/9/9");
    assert!(bad_mac_if.is_error, "{}", bad_mac_if.text);

    // clear interfaces statistics ge-0/0/0.99 must NOT fall back to physical ge-0/0/0
    let bad_unit = execute_cli_line(&mut topo, &mut engine, sw, &mut sess, "clear interfaces statistics ge-0/0/0.99");
    assert!(bad_unit.is_error, "{}", bad_unit.text);

    // clear bgp damping extra arg rejected
    let bgp_extra = execute_cli_line(&mut topo, &mut engine, sw, &mut sess, "clear bgp damping extra");
    assert!(bgp_extra.is_error, "{}", bgp_extra.text);

    // Stubs report honest error instead of fake success
    for stub in [
        "clear interfaces interval",
        "clear ipv6 router-advertisement",
        "clear lldp statistics",
        "clear security flow ip-action",
        "clear security flow statistics",
        "clear security ike respond-bad-spi-count",
        "clear security ipsec statistics",
    ] {
        let out = execute_cli_line(&mut topo, &mut engine, sw, &mut sess, stub);
        assert!(out.is_error, "stub '{stub}' should return honest error: {}", out.text);
    }
}

#[test]
fn test_configure_batch_and_dynamic_cannot_combine() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    let mut sess = CliSession::default();

    for combo in [
        "configure batch private",
        "configure batch exclusive",
        "configure batch dynamic",
    ] {
        let out = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, combo);
        assert!(out.is_error && out.text.contains("cannot be combined"), "'{combo}': {}", out.text);
    }
}

#[test]
fn test_pipe_escaping_regex_brackets_and_config_pipe_chaining() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    let mut sess = CliSession::default();
    enter_cfg(&mut topo, &mut engine, r1, &mut sess);

    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "set system host-name REGEX-R1").is_error);
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "set system domain-name lab.local").is_error);
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "commit").is_error);

    // Regex alternation & character class brackets
    let m1 = execute_cli_line(
        &mut topo,
        &mut engine,
        r1,
        &mut sess,
        "show | display set | match \"host-name|domain-name\"",
    );
    assert!(!m1.is_error && m1.text.contains("REGEX-R1") && m1.text.contains("lab.local"), "{}", m1.text);

    let m2 = execute_cli_line(
        &mut topo,
        &mut engine,
        r1,
        &mut sess,
        "show | display set | match REGEX-R[0-9]",
    );
    assert!(!m2.is_error && m2.text.contains("REGEX-R1"), "{}", m2.text);

    // Chained config-only pipes rejected
    let chained = execute_cli_line(
        &mut topo,
        &mut engine,
        r1,
        &mut sess,
        "show | display set | display xml",
    );
    assert!(chained.is_error, "{}", chained.text);

    // compare rollback 1 label when identical
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "set system time-zone UTC").is_error);
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "commit").is_error);
    let _ = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "rollback 1");
    let cmp1 = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "show | compare rollback 1");
    assert!(!cmp1.is_error && cmp1.text.contains("rollback 1"), "{}", cmp1.text);
}

#[test]
fn test_completion_case_insensitive_quote_preservation_and_space_idempotence() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    let mut sess = CliSession::default();

    let dev = &topo.devices[&r1];

    // Case-insensitive completion and help
    let comp = complete_cli_with_trigger(dev, &sess, "SH", CompletionTrigger::Tab);
    assert_eq!(comp.completed, "show ");
    let h = help_cli(dev, &sess, "SH");
    assert!(h.iter().any(|(k, _)| k == "show"), "{h:?}");

    // Space when already ending with space must NOT append extra spaces
    let sp = complete_cli_with_trigger(dev, &sess, "show ", CompletionTrigger::Space);
    assert_eq!(sp.completed, "show ");

    // Escaped quote before pipe does NOT break pipe detection
    let ph = help_cli(dev, &sess, "show \"a\\\"|b\" | ma");
    assert!(ph.iter().any(|(k, _)| k == "match"), "{ph:?}");

    // Completion preserves earlier multi-word quoted token (and gates config-only pipes)
    enter_cfg(&mut topo, &mut engine, r1, &mut sess);
    let dev = &topo.devices[&r1];
    let q = complete_cli_with_trigger(
        dev,
        &sess,
        "set interfaces ge-0/0/0 description \"my uplink\" | ma",
        CompletionTrigger::Tab,
    );
    assert!(q.completed.contains("\"my uplink\""), "quotes stripped: {}", q.completed);
    assert!(q.completed.ends_with("match "), "{}", q.completed);
    let q_no_cfg = complete_cli_with_trigger(
        dev,
        &sess,
        "set interfaces ge-0/0/0 description \"my uplink\" | di",
        CompletionTrigger::Tab,
    );
    assert!(!q_no_cfg.completed.ends_with("display "), "{}", q_no_cfg.completed);
    let q_show = complete_cli_with_trigger(dev, &sess, "show | di", CompletionTrigger::Tab);
    assert!(q_show.completed.ends_with("display "), "{}", q_show.completed);
}

#[test]
fn test_trailing_args_set_cli_unclosed_quote_and_help_refresh() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    let mut sess = CliSession::default();

    // `set cli` UX
    assert!(execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "set").text.contains("incomplete"));
    assert!(execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "set cli").text.contains("incomplete"));
    assert!(execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "set cli timestamp").is_error);
    assert!(execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "set cli complete-on-space").is_error);
    let pr = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "set cli prompt lab core");
    assert!(!pr.is_error && sess.custom_prompt.as_deref() == Some("lab core"), "{}", pr.text);

    // Operational help lists file, test, set cli, request system reboot
    let op_help = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "help");
    for kw in ["file", "test", "set cli", "reboot", "request security"] {
        assert!(op_help.text.contains(kw), "op help missing '{kw}': {}", op_help.text);
    }

    // Unclosed quote rejected
    let uq = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "show \"unclosed");
    assert!(uq.is_error && uq.text.contains("unclosed quote"), "{}", uq.text);

    // request security stub returns honest error
    let rs = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "request security ssh");
    assert!(rs.is_error, "{}", rs.text);

    // Configuration help lists insert/replace/protect/save/quit/load merge/override/factory-default
    enter_cfg(&mut topo, &mut engine, r1, &mut sess);
    let cfg_help = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "help");
    for kw in ["insert", "replace", "protect", "save", "quit", "factory-default"] {
        assert!(cfg_help.text.contains(kw), "cfg help missing '{kw}': {}", cfg_help.text);
    }
    assert!(execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "top extra").is_error);
    assert!(execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "status extra").is_error);
    assert!(execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "load factory-default extra").is_error);
}
