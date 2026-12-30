use junos_core::junos::cli::{execute_cli_line, help_cli, CliSession};
use junos_core::junos::cli_help::{matches_prefix, pipe_candidates, pipe_candidates_for_mode, validate_edit_path};
use junos_core::model::{Device, DeviceKind, SwitchOsMode, Topology};
use junos_core::SimEngine;

fn five_profiles() -> Vec<(&'static str, Topology, junos_core::model::DeviceId)> {
    let specs = [
        ("Router", DeviceKind::Router, SwitchOsMode::Els),
        ("L2SW-ELS", DeviceKind::L2Switch, SwitchOsMode::Els),
        ("L2SW-Legacy", DeviceKind::L2Switch, SwitchOsMode::Legacy),
        ("L3SW-ELS", DeviceKind::L3Switch, SwitchOsMode::Els),
        ("L3SW-Legacy", DeviceKind::L3Switch, SwitchOsMode::Legacy),
        ("SRX", DeviceKind::Srx, SwitchOsMode::Els),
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

fn enter_cfg(
    topo: &mut Topology,
    engine: &mut SimEngine,
    id: junos_core::model::DeviceId,
) -> CliSession {
    let mut sess = CliSession::default();
    let out = execute_cli_line(topo, engine, id, &mut sess, "configure");
    assert!(!out.is_error, "configure failed: {}", out.text);
    sess
}

fn keys(dev: &Device, sess: &CliSession, line: &str) -> Vec<String> {
    help_cli(dev, sess, line)
        .into_iter()
        .map(|(k, _)| k)
        .collect()
}

fn sample_for_placeholder(ph: &str) -> &'static str {
    match ph {
        "<0..16385>" => "0",
        "<0..255>" => "10",
        "<1..4094>" => "100",
        "<1..131071>" => "10",
        "<1..65535>" => "100",
        "<1..255>" => "10",
        "<1..16>" => "4",
        "<0..61440>" => "4k",
        "<0..4294967295>" => "65000",
        "<0..49>" => "1",
        "<1..20>" => "3",
        "<1..30>" => "5",
        "<0..65468>" => "64",
        "<256..9216>" => "1500",
        "<100..64000>" => "1000",
        "<4..30>" => "15",
        "<1..10>" => "2",
        "<6..40>" => "20",
        "<5..32768>" => "30",
        "<1..15>" => "5",
        "<10..300>" => "30",
        "<1..200000000>" => "20000",
        "<0..240>" => "128",
        "<1..16777215>" => "10",
        "<4..86400>" => "300",
        "<180..86400>" => "3600",
        "<60..999999>" => "120",
        "<0..10>" => "5",
        "<ip/prefix>" | "<cidr>" => "10.0.10.1/24",
        "<ipv6/prefix>" | "<ipv6-prefix/len>" => "2001:db8::1/64",
        "<prefix/len>" => "10.0.20.0/24",
        "<ip-address>" | "<ip>" | "<peer-ip>" | "<address>" => "10.0.0.1",
        "<ipv6-address>" => "2001:db8::2",
        "<iso-net>" => "49.0001.0000.0000.0001.00",
        "<mac-address>" => "00:11:22:33:44:55",
        "<area-id>" => "0.0.0.0",
        "<low>-<high>" => "100-110",
        "<rd>" => "65000:1",
        "<target:AS:VAL>" => "target:65000:1",
        "<asn>" => "65000",
        "<port>" | "<port-or-range>" => "80",
        "<bps>" => "10g",
        "<kbps>" => "1000",
        "<64K..1M>" => "64K",
        "<seconds>" => "30",
        "<lines>" => "10",
        "<columns>" => "5",
        "<number>" => "10",
        "<vlan.unit>" => "vlan.10",
        "<irb.unit>" => "irb.10",
        "<aeX>" => "ae0",
        "<regex>" => "\".*65000.*\"",
        "<community>" => "65000:100",
        "<interface-name>" => "ge-0/0/0.0",
        _ => "sample1",
    }
}

#[test]
fn test_validate_edit_path_unit_and_leaf_rejection() {
    for (label, topo, id) in five_profiles() {
        let dev = &topo.devices[&id];

        // Leaf `vlan-id` on `interfaces ge-0/0/2 unit 0` must be rejected
        let err = validate_edit_path(
            dev,
            &[],
            &[
                "interfaces".into(),
                "ge-0/0/2".into(),
                "unit".into(),
                "0".into(),
                "vlan-id".into(),
            ],
        )
        .unwrap_err();
        assert_eq!(
            err,
            "error: 'vlan-id' is a leaf statement; use 'set vlan-id ...' instead of 'edit'",
            "{label}: unexpected error: {err}"
        );

        // Other common leaves rejected
        for leaf_path in [
            vec!["system", "host-name"],
            vec!["system", "domain-name"],
            vec!["system", "time-zone"],
            vec!["interfaces", "ge-0/0/0", "description"],
            vec!["interfaces", "ge-0/0/0", "disable"],
            vec!["interfaces", "ge-0/0/0", "mtu"],
            vec!["interfaces", "ge-0/0/0", "mac"],
            vec!["interfaces", "ge-0/0/0", "vlan-tagging"],
            vec!["interfaces", "ge-0/0/0", "flexible-vlan-tagging"],
            vec!["interfaces", "ge-0/0/0", "unit", "0", "description"],
            vec!["interfaces", "ge-0/0/0", "unit", "0", "disable"],
            vec!["interfaces", "ge-0/0/0", "unit", "0", "proxy-arp"],
            vec!["interfaces", "ge-0/0/0", "unit", "0", "arp-resp"],
        ] {
            let extra: Vec<String> = leaf_path.iter().map(|s| (*s).to_string()).collect();
            let res = validate_edit_path(dev, &[], &extra);
            assert!(
                res.as_ref().is_err_and(|e| e.contains("is a leaf statement")),
                "{label}: {leaf_path:?} should be rejected as leaf, got {res:?}"
            );
        }

        // Case-insensitive unambiguous prefix resolution
        let ok = validate_edit_path(dev, &[], &["INT".into(), "ge-0/0/2".into(), "UN".into(), "0".into()])
            .unwrap();
        assert_eq!(ok, vec!["interfaces", "ge-0/0/2", "unit", "0"], "{label}");

        // Valid relative traversal from base_edit_path
        let rel = validate_edit_path(dev, &["interfaces".into()], &["ae0".into(), "unit".into(), "10".into()])
            .unwrap();
        assert_eq!(rel, vec!["interfaces", "ae0", "unit", "10"], "{label}");

        // Invalid container keyword rejected
        assert!(validate_edit_path(dev, &[], &["bogus-section".into()]).is_err(), "{label}");

        // Invalid unit number rejected
        assert!(
            validate_edit_path(
                dev,
                &[],
                &["interfaces".into(), "ge-0/0/0".into(), "unit".into(), "99999".into()]
            )
            .is_err(),
            "{label}"
        );
        assert!(
            validate_edit_path(
                dev,
                &[],
                &["interfaces".into(), "ge-0/0/0".into(), "unit".into(), "abc".into()]
            )
            .is_err(),
            "{label}"
        );

        // `set interfaces ge-0/0/2 unit 0 vlan-id ?` must offer `<1..4094>`, NOT `[Enter]`
        let mut t = topo.clone();
        let mut engine = SimEngine::new();
        let sess = enter_cfg(&mut t, &mut engine, id);
        let d = &t.devices[&id];
        let vlan_id_opts = keys(d, &sess, "set interfaces ge-0/0/2 unit 0 vlan-id ");
        assert!(
            vlan_id_opts.contains(&"<1..4094>".to_string()),
            "{label}: expected <1..4094>, got {vlan_id_opts:?}"
        );
        assert!(
            !vlan_id_opts.contains(&"[Enter]".to_string()),
            "{label}: vlan-id without value must not offer [Enter]: {vlan_id_opts:?}"
        );

        // `edit interfaces ge-0/0/2 unit 0 vlan-id ?` must NOT offer `[Enter]` or any completion
        let edit_leaf_opts = keys(d, &sess, "edit interfaces ge-0/0/2 unit 0 vlan-id ");
        assert!(
            edit_leaf_opts.is_empty(),
            "{label}: edit on leaf must return empty, got {edit_leaf_opts:?}"
        );

        // `edit interfaces ge-0/0/2 unit ?` must NOT offer `[Enter]` (incomplete dynamic key)
        let edit_unit_opts = keys(d, &sess, "edit interfaces ge-0/0/2 unit ");
        assert!(
            !edit_unit_opts.contains(&"[Enter]".to_string()),
            "{label}: edit incomplete unit must not offer [Enter]: {edit_unit_opts:?}"
        );

        // `edit interfaces ge-0/0/2 unit 0 ?` must NOT expose leaf statements
        let edit_u0_opts = keys(d, &sess, "edit interfaces ge-0/0/2 unit 0 ");
        for forbidden in ["description", "disable", "vlan-id", "arp-resp", "proxy-arp"] {
            assert!(
                !edit_u0_opts.contains(&forbidden.to_string()),
                "{label}: edit unit 0 must not expose leaf '{forbidden}': {edit_u0_opts:?}"
            );
        }
        assert!(edit_u0_opts.contains(&"[Enter]".to_string()), "{label}");
        assert!(edit_u0_opts.contains(&"family".to_string()), "{label}");
    }

    // Ambiguous prefix rejected on Router
    let (_, topo, id) = five_profiles().into_iter().next().unwrap();
    let dev = &topo.devices[&id];
    let ambig = validate_edit_path(dev, &[], &["p".into()]).unwrap_err();
    assert!(ambig.contains("ambiguous"), "expected ambiguous, got: {ambig}");

    // `groups` traversal valid on Router
    let g = validate_edit_path(dev, &[], &["groups".into(), "G1".into(), "system".into()]).unwrap();
    assert_eq!(g, vec!["groups", "G1", "system"]);
}

#[test]
fn test_crawler_no_dead_ends_and_edit_container_purity_all_profiles() {
    for (label, mut topo, id) in five_profiles() {
        let mut engine = SimEngine::new();
        let sess = enter_cfg(&mut topo, &mut engine, id);
        let dev = &topo.devices[&id];

        // 1. Crawl `edit` tree: every non-[Enter], non-placeholder option must pass validate_edit_path!
        let mut edit_dead = Vec::new();
        let mut edit_visited = 0usize;
        let mut stack: Vec<(Vec<String>, usize)> = vec![(Vec::new(), 0)];
        while let Some((path, depth)) = stack.pop() {
            if depth > 4 || edit_visited > 2500 {
                continue;
            }
            edit_visited += 1;
            let line = if path.is_empty() {
                "edit ".to_string()
            } else {
                format!("edit {} ", path.join(" "))
            };
            let opts = keys(dev, &sess, &line);
            for opt in opts {
                if opt == "[Enter]" || opt == "[" || opt == "]" {
                    continue;
                }
                let tok = if opt.starts_with('<') {
                    sample_for_placeholder(&opt).to_string()
                } else {
                    opt.clone()
                };
                // Avoid infinite recursion into `groups <g> groups <g>`
                if path.first().is_some_and(|s| s == "groups") && depth >= 2 {
                    continue;
                }
                // Avoid exploring every single physical interface port identically
                if path == vec!["interfaces"]
                    && tok.starts_with("ge-0/0/")
                    && tok != "ge-0/0/0"
                {
                    continue;
                }
                let mut next = path.clone();
                next.push(tok.clone());
                if let Err(e) = validate_edit_path(dev, &[], &next) {
                    edit_dead.push(format!("{label}: '{line}{opt}' failed validate_edit_path: {e}"));
                    continue;
                }
                stack.push((next, depth + 1));
            }
        }
        assert!(
            edit_dead.is_empty(),
            "{label} edit crawler errors ({}):\n{}",
            edit_dead.len(),
            edit_dead.into_iter().take(20).collect::<Vec<_>>().join("\n")
        );

        // 2. Crawl `set` tree up to depth 5: every keyword offered at N must produce >=1 option at N+1
        let mut set_dead = Vec::new();
        let mut set_visited = 0usize;
        let mut sstack: Vec<(Vec<String>, usize)> = vec![(Vec::new(), 0)];
        while let Some((path, depth)) = sstack.pop() {
            if depth >= 5 || set_visited > 3500 {
                continue;
            }
            set_visited += 1;
            let line = if path.is_empty() {
                "set ".to_string()
            } else {
                format!("set {} ", path.join(" "))
            };
            let opts = keys(dev, &sess, &line);
            for opt in opts {
                if opt == "[Enter]" || opt.starts_with('<') || opt == "[" || opt == "]" {
                    continue;
                }
                // Avoid duplicate port fan-out and infinite group recursion
                if path.last().is_some_and(|s| s == "interfaces" || s == "interface")
                    && (opt.starts_with("ge-0/0/") && opt != "ge-0/0/0"
                        && opt != "ge-0/0/0.0")
                {
                    continue;
                }
                if path.first().is_some_and(|s| s == "groups") && depth >= 2 {
                    continue;
                }
                if path.contains(&"protocols".to_string()) && path.first().is_some_and(|s| s == "routing-instances") {
                    continue;
                }
                let mut next = path.clone();
                next.push(opt.clone());
                let next_line = format!("set {} ", next.join(" "));
                let next_opts = keys(dev, &sess, &next_line);
                if next_opts.is_empty() {
                    set_dead.push(format!("{label}: dead-end '{next_line}'"));
                } else if next_opts.len() == 1 && next_opts[0].starts_with('<') {
                    // Single placeholder is a valid value leaf — no need to recurse deeper unless it's a container key
                    let sample = sample_for_placeholder(&next_opts[0]).to_string();
                    let mut n2 = next.clone();
                    n2.push(sample);
                    sstack.push((n2, depth + 2));
                } else if !next_opts.iter().all(|k| k == "[Enter]") {
                    sstack.push((next, depth + 1));
                }
            }
        }
        assert!(
            set_dead.is_empty(),
            "{label} set crawler dead-ends ({}):\n{}",
            set_dead.len(),
            set_dead.into_iter().take(25).collect::<Vec<_>>().join("\n")
        );
    }
}

#[test]
fn test_audit_p0_p1_p2_targeted_regressions() {
    let profiles = five_profiles();
    let mut engine = SimEngine::new();

    // --- Router ---
    let (_, mut r_topo, r_id) = profiles[0].clone();
    let r_cfg = enter_cfg(&mut r_topo, &mut engine, r_id);
    let r_op = CliSession::default();

    // Configure IPv4 & IPv6 firewall filters with counters to test show firewall counter/filter
    execute_cli_line(
        &mut r_topo,
        &mut engine,
        r_id,
        &mut r_cfg.clone(),
        "set firewall family inet filter F4 term t1 then count CNT4",
    );
    execute_cli_line(
        &mut r_topo,
        &mut engine,
        r_id,
        &mut r_cfg.clone(),
        "set firewall family inet6 filter F6 term t1 then count CNT6",
    );
    execute_cli_line(&mut r_topo, &mut engine, r_id, &mut r_cfg.clone(), "commit");
    let r_dev = &r_topo.devices[&r_id];

    // P0: policy-statement default-term from|then ? not shadowed
    let ps_from = keys(r_dev, &r_cfg, "set policy-options policy-statement P1 from ");
    assert!(ps_from.contains(&"protocol".into()) && !ps_from.contains(&"from".into()), "{ps_from:?}");
    let ps_then = keys(r_dev, &r_cfg, "set policy-options policy-statement P1 then ");
    assert!(ps_then.contains(&"accept".into()) && !ps_then.contains(&"then".into()), "{ps_then:?}");

    // P0: groups & apply-groups on Router; security is SRX-only
    assert!(!keys(r_dev, &r_cfg, "set groups ").is_empty());
    assert!(keys(r_dev, &r_cfg, "set groups G1 ").contains(&"system".into()));
    assert!(!keys(r_dev, &r_cfg, "set apply-groups ").is_empty());
    assert!(keys(r_dev, &r_cfg, "set security alarms ").is_empty());

    let mut srx_topo = Topology::new();
    let srx_id = srx_topo.add_device(DeviceKind::Srx, [0.0, 0.0]);
    let srx_cfg = enter_cfg(&mut srx_topo, &mut engine, srx_id);
    let srx_dev = &srx_topo.devices[&srx_id];
    assert!(!keys(srx_dev, &srx_cfg, "set security alarms ").is_empty());

    // P1: gigether-options & rib & routing-instances & firewall & protocols
    assert!(keys(r_dev, &r_cfg, "set interfaces ge-0/0/0 gigether-options ").contains(&"802.3ad".into()));
    assert!(keys(r_dev, &r_cfg, "set routing-options rib ").contains(&"inet6.0".into()));
    assert!(keys(r_dev, &r_cfg, "set routing-options rib inet6.0 static route ::/0 next-hop ").contains(&"<ipv6-address>".into()));
    assert!(keys(r_dev, &r_cfg, "set routing-instances VR1 protocols ").contains(&"ospf".into()));
    assert!(keys(r_dev, &r_cfg, "set routing-instances VR1 routing-options ").contains(&"static".into()));
    assert!(keys(r_dev, &r_cfg, "set routing-instances VR1 vrf-target ").contains(&"import".into()));
    assert!(keys(r_dev, &r_cfg, "set firewall family inet filter F1 term t1 from protocol ").contains(&"tcp".into()));
    assert!(keys(r_dev, &r_cfg, "set protocols bgp group G1 family inet-vpn ").contains(&"unicast".into()));
    assert!(keys(r_dev, &r_cfg, "set protocols bgp group G1 multihop ttl ").contains(&"<1..255>".into()));
    assert!(keys(r_dev, &r_cfg, "set protocols ospf area 0.0.0.0 interface ").contains(&"lo0".into()));
    assert!(keys(srx_dev, &srx_cfg, "set security nat natv6v4 ").iter().all(|k| k != "pool" && k != "rule-set"));
    assert!(keys(srx_dev, &srx_cfg, "set security nat traceoptions ").iter().all(|k| k != "pool" && k != "rule-set"));
    assert!(keys(srx_dev, &srx_cfg, "set security policies global bogus ").is_empty());
    assert!(keys(srx_dev, &srx_cfg, "set security policies global policy P1 match source-address [ ").contains(&"]".into()));
    assert!(keys(r_dev, &r_cfg, "set applications bogus ").is_empty());

    // P1: show firewall counter real counter names + v6 filters
    let f_cands = keys(r_dev, &r_op, "show firewall filter ");
    assert!(f_cands.contains(&"F4".into()) && f_cands.contains(&"F6".into()), "{f_cands:?}");
    let c_cands = keys(r_dev, &r_op, "show firewall counter ");
    assert!(c_cands.contains(&"CNT4".into()) && c_cands.contains(&"CNT6".into()), "{c_cands:?}");
    assert!(!c_cands.contains(&"F4".into()), "counter must list counters, not filter names: {c_cands:?}");

    // P1: show route protocol mpls & clear security ike sa (SRX) & [Enter]
    assert!(keys(r_dev, &r_op, "show route protocol ").contains(&"mpls".into()));
    assert!(keys(r_dev, &r_op, "show interfaces ge-0/0/0 ").contains(&"descriptions".into()));
    assert!(keys(srx_dev, &r_op, "clear security ike security-associations ").contains(&"[Enter]".into()));
    assert!(keys(r_dev, &r_op, "clear security ").is_empty());
    assert!(keys(r_dev, &r_cfg, "set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24 ").contains(&"[Enter]".into()));
    assert!(keys(r_dev, &r_cfg, "set interfaces ge-0/0/0 unit 0 family mpls ").contains(&"[Enter]".into()));

    // P2: anchored interfaces_candidates (`unit 0 description family ?` must NOT treat `family` as keyword)
    let desc_fam = keys(r_dev, &r_cfg, "set interfaces ge-0/0/0 unit 0 description family ");
    assert!(
        !desc_fam.contains(&"inet".into()) && !desc_fam.contains(&"inet6".into()),
        "description value 'family' must not trigger family completions: {desc_fam:?}"
    );
    // P2: case-insensitive matches_prefix
    assert!(matches_prefix("SH", "show"));
    assert!(matches_prefix("InT", "interfaces"));
    // P2: scan_flags ignores flag values (`ping 1.1.1.1 source t` must still offer `ttl`)
    let ping_opts = keys(r_dev, &r_op, "ping 1.1.1.1 source t ");
    assert!(ping_opts.contains(&"ttl".into()), "flag value falsely masked ttl: {ping_opts:?}");
    // P2: pipe_candidates_for_mode gates config-only pipes on op mode & adds [Enter] on compare
    let op_pipes: Vec<_> = pipe_candidates_for_mode(&[], true, false).into_iter().map(|(k, _)| k).collect();
    assert!(!op_pipes.contains(&"display".into()) && !op_pipes.contains(&"compare".into()));
    let cmp_opts: Vec<_> = pipe_candidates(&["compare".into()], true).into_iter().map(|(k, _)| k).collect();
    assert!(cmp_opts.contains(&"[Enter]".into()) && cmp_opts.contains(&"rollback".into()));
    // P2: copy/rename suggest `to` and `[Enter]`
    assert!(keys(r_dev, &r_cfg, "rename interfaces ge-0/0/0 ").contains(&"to".into()));
    assert!(keys(r_dev, &r_cfg, "rename interfaces ge-0/0/0 to ge-0/0/1 ").contains(&"[Enter]".into()));
    // P2: inet6 filter input uses firewall_filters_v6
    let v6_in = keys(r_dev, &r_cfg, "set interfaces ge-0/0/0 unit 0 family inet6 filter input ");
    assert!(v6_in.contains(&"F6".into()) && !v6_in.contains(&"F4".into()), "{v6_in:?}");

    // --- L2Switch ELS ---
    let (_, mut l2e_topo, l2e_id) = profiles[1].clone();
    let l2e_cfg = enter_cfg(&mut l2e_topo, &mut engine, l2e_id);
    let l2e_dev = &l2e_topo.devices[&l2e_id];
    assert!(keys(l2e_dev, &l2e_cfg, "set interfaces ge-0/0/0 ").contains(&"vlan-tagging".into()));
    assert!(!keys(l2e_dev, &l2e_cfg, "set vlans default ").contains(&"l3-interface".into()));
    assert!(keys(l2e_dev, &l2e_cfg, "set vlans default ").contains(&"vlan-id-list".into()));
    assert!(keys(l2e_dev, &l2e_cfg, "set interfaces vlan ").is_empty());
    assert!(keys(l2e_dev, &l2e_cfg, "set interfaces irb unit 10 family ").is_empty());
    assert!(keys(l2e_dev, &l2e_cfg, "set interfaces lo0 unit 0 family ").contains(&"inet".into()));
    let me0_fam = keys(l2e_dev, &l2e_cfg, "set interfaces me0 unit 0 family ");
    assert!(me0_fam.contains(&"inet".into()) && !me0_fam.contains(&"ethernet-switching".into()), "{me0_fam:?}");
    let me0_opts = keys(l2e_dev, &l2e_cfg, "set interfaces me0 ");
    for bad in ["ether-options", "gigether-options", "vlan-tagging", "flexible-vlan-tagging", "mac", "native-vlan-id"] {
        assert!(!me0_opts.contains(&bad.into()), "me0 must not offer {bad}: {me0_opts:?}");
    }
    assert!(keys(l2e_dev, &l2e_cfg, "set switch-options interface ge-0/0/0 interface-mac-limit 5 ").contains(&"packet-action".into()));
    assert!(keys(l2e_dev, &l2e_cfg, "set interfaces ge-0/0/0 unit 0 family ethernet-switching vlan members ").contains(&"[".into()));
    assert!(keys(l2e_dev, &l2e_cfg, "set interfaces ge-0/0/0 unit 0 family ethernet-switching vlan members [ default ").contains(&"]".into()));
    // L2Switch depth >= 2 op gating
    assert!(keys(l2e_dev, &r_op, "clear security ").is_empty());
    assert!(keys(l2e_dev, &r_op, "clear bgp ").is_empty());
    assert!(keys(l2e_dev, &r_op, "clear ospf ").is_empty());
    assert!(keys(l2e_dev, &r_op, "clear firewall ").is_empty());
    assert!(keys(l2e_dev, &r_op, "request security ").is_empty());
    assert!(keys(l2e_dev, &r_op, "show route instance ").is_empty());
    assert!(keys(l2e_dev, &r_op, "show route table ").is_empty());
    assert!(keys(l2e_dev, &r_op, "show vlans ").contains(&"extensive".into()));

    // --- L2Switch Legacy ---
    let (_, mut l2l_topo, l2l_id) = profiles[2].clone();
    let l2l_cfg = enter_cfg(&mut l2l_topo, &mut engine, l2l_id);
    let l2l_dev = &l2l_topo.devices[&l2l_id];
    assert!(!keys(l2l_dev, &l2l_cfg, "set vlans default ").contains(&"vlan-id-list".into()));
    assert!(keys(l2l_dev, &l2l_cfg, "set vlans default ").contains(&"vlan-range".into()));
    assert!(keys(l2l_dev, &l2l_cfg, "set interfaces irb ").is_empty());
    assert!(keys(l2l_dev, &l2l_cfg, "set interfaces vlan unit 10 family ").is_empty());

    // --- L3Switch ELS ---
    let (_, mut l3e_topo, l3e_id) = profiles[3].clone();
    let l3e_cfg = enter_cfg(&mut l3e_topo, &mut engine, l3e_id);
    let l3e_dev = &l3e_topo.devices[&l3e_id];
    assert!(keys(l3e_dev, &l3e_cfg, "set interfaces ge-0/0/0 ").contains(&"vlan-tagging".into()));
    assert!(keys(l3e_dev, &l3e_cfg, "set interfaces vlan ").is_empty());
    assert!(keys(l3e_dev, &l3e_cfg, "set vlans default ").contains(&"l3-interface".into()));
    assert!(keys(l3e_dev, &l3e_cfg, "set interfaces irb unit 10 family ").contains(&"inet".into()));

    // --- L3Switch Legacy ---
    let (_, mut l3l_topo, l3l_id) = profiles[4].clone();
    let l3l_cfg = enter_cfg(&mut l3l_topo, &mut engine, l3l_id);
    let l3l_dev = &l3l_topo.devices[&l3l_id];
    assert!(keys(l3l_dev, &l3l_cfg, "set vlans default ").contains(&"l3-interface".into()));
    assert!(keys(l3l_dev, &l3l_cfg, "set interfaces vlan unit 10 family ").contains(&"inet".into()));
}
