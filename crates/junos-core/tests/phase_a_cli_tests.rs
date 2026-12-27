use junos_core::engine::SimEngine;
use junos_core::junos::{
    complete_cli_with_trigger, effective_active_config, execute_cli_line,
    forwarding_table_allows_ecmp_for_route, help_cli, CliSession, CompletionTrigger,
};
use junos_core::model::{DeviceId, DeviceKind, SwitchOsMode, Topology};
use junos_core::protocols::security::SecurityFlowSession;
use junos_core::protocols::types::{RoutingProtocol, StpPortState, StpRole, StpState};
use std::net::Ipv4Addr;

fn cfg_commit(topo: &mut Topology, engine: &mut SimEngine, dev: DeviceId, cmds: &[&str]) {
    let mut sess = CliSession::default();
    let r = execute_cli_line(topo, engine, dev, &mut sess, "configure");
    assert!(!r.is_error, "configure failed: {}", r.text);
    for c in cmds {
        let out = execute_cli_line(topo, engine, dev, &mut sess, c);
        assert!(!out.is_error, "cmd '{c}' failed: {}", out.text);
    }
    let cm = execute_cli_line(topo, engine, dev, &mut sess, "commit");
    assert!(!cm.is_error, "commit failed: {}", cm.text);
}

fn op(topo: &mut Topology, engine: &mut SimEngine, dev: DeviceId, cmd: &str) -> (bool, String) {
    let mut sess = CliSession::default();
    let out = execute_cli_line(topo, engine, dev, &mut sess, cmd);
    (out.is_error, out.text)
}

fn help_keys(topo: &Topology, dev: DeviceId, sess: &CliSession, input: &str) -> Vec<String> {
    help_cli(&topo.devices[&dev], sess, input)
        .into_iter()
        .map(|(k, _)| k)
        .collect()
}

// =========================================================================
// 1. P0-16: Unambiguous abbreviation expansion & misspelled keyword rejection
// =========================================================================

#[test]
fn test_p0_16_abbreviation_expansion_and_typo_rejection() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    let mut sess = CliSession::default();
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "configure").is_error);

    // Unambiguous abbreviations expand to canonical Junos schema keywords
    let r_sys = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "set sys ho CORE-R1");
    assert!(!r_sys.is_error, "set sys ho failed: {}", r_sys.text);
    let r_if = execute_cli_line(
        &mut topo,
        &mut engine,
        r1,
        &mut sess,
        "set int ge-0/0/0 u 0 fam inet addr 10.10.10.1/24",
    );
    assert!(!r_if.is_error, "set int abbrev failed: {}", r_if.text);
    let r_ospf = execute_cli_line(
        &mut topo,
        &mut engine,
        r1,
        &mut sess,
        "set proto ospf area 0.0.0.0 int ge-0/0/0.0 passiv",
    );
    assert!(!r_ospf.is_error, "set proto ospf abbrev failed: {}", r_ospf.text);

    // Misspelled/unknown schema keywords MUST be rejected immediately
    let bad_addr = execute_cli_line(
        &mut topo,
        &mut engine,
        r1,
        &mut sess,
        "set interfaces ge-0/0/0 unit 0 family inet adress 10.20.20.1/24",
    );
    assert!(bad_addr.is_error, "typo 'adress' must be rejected");

    let bad_top = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "set sysem host-name BAD");
    assert!(bad_top.is_error, "typo 'sysem' must be rejected");

    // Ambiguous abbreviation (`in` matches `inet` and `inet6`) MUST be rejected
    let ambig = execute_cli_line(
        &mut topo,
        &mut engine,
        r1,
        &mut sess,
        "set interfaces ge-0/0/0 unit 0 family in address 10.30.30.1/24",
    );
    assert!(
        ambig.is_error && ambig.text.contains("ambiguous"),
        "ambiguous 'in' must fail: {}",
        ambig.text
    );

    let cm = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "commit");
    assert!(!cm.is_error, "commit failed: {}", cm.text);
    assert_eq!(topo.devices[&r1].name, "CORE-R1");
    assert!(
        topo.devices[&r1].interfaces["ge-0/0/0"]
            .ipv4
            .iter()
            .any(|c| c.to_string() == "10.10.10.1/24"),
        "canonicalized IP must apply cleanly"
    );

    // Abbreviations also work in show, deactivate, activate, delete
    let sh_sys = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "show sys");
    assert!(!sh_sys.is_error && sh_sys.text.contains("host-name CORE-R1"), "{}", sh_sys.text);

    let deact = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "deactivate proto ospf");
    assert!(!deact.is_error && !deact.text.contains("not found"), "{}", deact.text);
    let act = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "activate proto ospf");
    assert!(!act.is_error && !act.text.contains("not found"), "{}", act.text);
    let del = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "delete proto ospf");
    assert!(!del.is_error && !del.text.contains("not found"), "{}", del.text);

    // Op-mode `show configuration sys` resolves abbreviation too
    let (err_op, txt_op) = op(&mut topo, &mut engine, r1, "show configuration sys");
    assert!(!err_op && txt_op.contains("host-name CORE-R1"), "{txt_op}");
}

// =========================================================================
// 2. P0-17: apply-groups nested + <wildcard> + apply-groups-except + effective_active_config
// =========================================================================

#[test]
fn test_p0_17_apply_groups_nested_wildcards_except_and_effective_active_config() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);

    cfg_commit(
        &mut topo,
        &mut engine,
        r1,
        &[
            // Group with `<wildcard>` interface match + protocol OSPF template
            "set groups BASE interfaces <ge-*> mtu 1600",
            "set groups BASE protocols ospf area 0.0.0.0 interface lo0.0 passive",
            // Group applied at nested sub-hierarchy `interfaces ge-0/0/1`
            "set groups EDGE-IF interfaces <ge-0/0/[1-2]> description EDGE-TEMPLATE",
            // Actual interfaces
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.0.1.1/24",
            "set interfaces ge-0/0/2 unit 0 family inet address 10.0.2.1/24",
            // Explicit MTU on ge-0/0/2 overrides BASE group default
            "set interfaces ge-0/0/2 mtu 1500",
            // Exclude BASE from ge-0/0/1 via apply-groups-except
            "set interfaces ge-0/0/1 apply-groups-except BASE",
            // Nested sub-hierarchy apply-groups on ge-0/0/1
            "set interfaces ge-0/0/1 apply-groups EDGE-IF",
            // Root apply-groups
            "set apply-groups BASE",
        ],
    );

    let dev = &topo.devices[&r1];
    // ge-0/0/0 inherits MTU 1600 from BASE
    assert_eq!(dev.interfaces["ge-0/0/0"].mtu, Some(1600));
    // ge-0/0/1 excluded BASE via apply-groups-except (so no 1600 MTU), AND inherited nested EDGE-IF description
    assert_ne!(dev.interfaces["ge-0/0/1"].mtu, Some(1600));
    assert_eq!(dev.interfaces["ge-0/0/1"].description, "EDGE-TEMPLATE");
    // ge-0/0/2 explicit MTU 1500 wins over inherited 1600
    assert_eq!(dev.interfaces["ge-0/0/2"].mtu, Some(1500));

    // `effective_active_config` exposes expanded protocol and nested group configs without leaking root under child
    let eff = effective_active_config(dev);
    assert!(
        eff.get_path(&[
            "protocols".into(),
            "ospf".into(),
            "area".into(),
            "0.0.0.0".into(),
            "interface".into(),
            "lo0.0".into(),
            "passive".into(),
        ])
        .is_some_and(|n| n.active),
        "effective_active_config must expose group-inherited OSPF config"
    );
    assert!(
        eff.get_path(&["interfaces".into(), "ge-0/0/1".into(), "interfaces".into()])
            .is_none(),
        "nested apply-groups must not paste root 'interfaces' under ge-0/0/1"
    );
}

// =========================================================================
// 3. P0-18: ELS & Legacy port-security help / splitter / parser alignment
// =========================================================================

#[test]
fn test_p0_18_els_and_legacy_port_security_alignment() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let sw_els = topo.add_device_with_mode(DeviceKind::L2Switch, SwitchOsMode::Els, [0.0, 0.0]);
    let sw_leg =
        topo.add_device_with_mode(DeviceKind::L2Switch, SwitchOsMode::Legacy, [100.0, 0.0]);

    // Verify `?` help suggests `packet-action` -> `shutdown` directly after `<N>`
    let mut cfg_sess = CliSession::default();
    execute_cli_line(&mut topo, &mut engine, sw_els, &mut cfg_sess, "configure");
    let h1 = help_keys(
        &topo,
        sw_els,
        &cfg_sess,
        "set switch-options interface ge-0/0/0 interface-mac-limit 2 ",
    );
    assert!(h1.contains(&"packet-action".to_string()), "{h1:?}");
    let h2 = help_keys(
        &topo,
        sw_els,
        &cfg_sess,
        "set switch-options interface ge-0/0/0 interface-mac-limit 2 packet-action ",
    );
    assert!(h2.contains(&"shutdown".to_string()), "{h2:?}");

    // Follow exact `?` suggestion -> must enable both mac_limit AND shutdown_on_violation
    cfg_commit(
        &mut topo,
        &mut engine,
        sw_els,
        &["set switch-options interface ge-0/0/0 interface-mac-limit 2 packet-action shutdown"],
    );
    let ps_els = topo.devices[&sw_els]
        .port_security
        .get("ge-0/0/0")
        .expect("ELS port_security must be parsed");
    assert_eq!(ps_els.mac_limit, 2);
    assert!(ps_els.shutdown_on_violation);

    // Same alignment on Legacy switch single-line compound
    cfg_commit(
        &mut topo,
        &mut engine,
        sw_leg,
        &["set ethernet-switching-options secure-access-port interface ge-0/0/0 mac-limit 3 action shutdown"],
    );
    let ps_leg = topo.devices[&sw_leg]
        .port_security
        .get("ge-0/0/0")
        .expect("Legacy port_security must be parsed");
    assert_eq!(ps_leg.mac_limit, 3);
    assert!(ps_leg.shutdown_on_violation);
}

// =========================================================================
// 4. P0-19: Ambiguous prefix help & Tab completion preserving `[`
// =========================================================================

#[test]
fn test_p0_19_ambiguous_prefix_help_and_bracket_completion() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let srx = topo.add_device(DeviceKind::Srx, [0.0, 0.0]);
    let op_sess = CliSession::default();

    let show_i = help_keys(&topo, srx, &op_sess, "show i ");
    assert!(
        show_i.contains(&"interfaces".into())
            && show_i.contains(&"ipv6".into())
            && show_i.contains(&"isis".into())
            && !show_i.contains(&"terse".into()),
        "show i ? must list ambiguous commands instead of descending into interfaces: {show_i:?}"
    );

    let show_c = help_keys(&topo, srx, &op_sess, "show c ");
    assert!(
        show_c.contains(&"chassis".into())
            && show_c.contains(&"cli".into())
            && show_c.contains(&"configuration".into()),
        "show c ? must list chassis/cli/configuration: {show_c:?}"
    );

    let show_s = help_keys(&topo, srx, &op_sess, "show s ");
    assert!(
        show_s.contains(&"security".into())
            && show_s.contains(&"spanning-tree".into())
            && show_s.contains(&"system".into()),
        "show s ? must list security/spanning-tree/system: {show_s:?}"
    );

    let clear_i = help_keys(&topo, srx, &op_sess, "clear i ");
    assert!(
        clear_i.contains(&"interfaces".into()) && clear_i.contains(&"ipv6".into()),
        "clear i ? must list interfaces/ipv6: {clear_i:?}"
    );

    let mut cfg_sess = CliSession::default();
    execute_cli_line(&mut topo, &mut engine, srx, &mut cfg_sess, "configure");
    let commit_c = help_keys(&topo, srx, &cfg_sess, "commit c ");
    assert!(
        commit_c.contains(&"check".into())
            && commit_c.contains(&"comment".into())
            && commit_c.contains(&"confirmed".into()),
        "commit c ? must list check/comment/confirmed: {commit_c:?}"
    );

    let set_s = help_keys(&topo, srx, &cfg_sess, "set s ");
    assert!(
        set_s.contains(&"security".into()) && set_s.contains(&"system".into()),
        "set s ? must list ambiguous top-level hierarchies: {set_s:?}"
    );

    // Tab completion immediately after `[` must NOT eat `[`
    let comp = complete_cli_with_trigger(
        &topo.devices[&srx],
        &cfg_sess,
        "set security zones security-zone trust host-inbound-traffic system-services [pi",
        CompletionTrigger::Tab,
    );
    assert!(
        comp.completed.ends_with("[ping "),
        "completion must preserve '[' bracket, got: '{}'",
        comp.completed
    );
}

// =========================================================================
// 5. P0-20: show spanning-tree interface & eth-sw for LAG aeX
// =========================================================================

#[test]
fn test_p0_20_show_spanning_tree_and_eth_sw_for_lag_ae() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let sw1 = topo.add_device_with_mode(DeviceKind::L2Switch, SwitchOsMode::Els, [0.0, 0.0]);
    let sw2 = topo.add_device_with_mode(DeviceKind::L2Switch, SwitchOsMode::Els, [100.0, 0.0]);
    topo.connect(sw1, "ge-0/0/0", sw2, "ge-0/0/0").unwrap();
    topo.connect(sw1, "ge-0/0/1", sw2, "ge-0/0/1").unwrap();

    cfg_commit(
        &mut topo,
        &mut engine,
        sw1,
        &[
            "set chassis aggregated-devices ethernet device-count 1",
            "set interfaces ge-0/0/0 ether-options 802.3ad ae0",
            "set interfaces ge-0/0/1 ether-options 802.3ad ae0",
            "set interfaces ae0 unit 0 family ethernet-switching interface-mode trunk",
            "set interfaces ae0 unit 0 family ethernet-switching vlan members all",
        ],
    );
    cfg_commit(
        &mut topo,
        &mut engine,
        sw2,
        &[
            "set chassis aggregated-devices ethernet device-count 1",
            "set interfaces ge-0/0/0 ether-options 802.3ad ae0",
            "set interfaces ge-0/0/1 ether-options 802.3ad ae0",
            "set interfaces ae0 unit 0 family ethernet-switching interface-mode trunk",
            "set interfaces ae0 unit 0 family ethernet-switching vlan members all",
        ],
    );

    // Force member STP state to Blocking/Alternate on sw1 (no direct `ae0` key in stp_ports)
    if let Some(d) = topo.devices.get_mut(&sw1) {
        d.stp_ports.clear();
        let blk = StpPortState {
            role: StpRole::Alternate,
            state: StpState::Blocking,
            cost: 10_000,
            root_id: "4096.02:4a:00:00:00:02".into(),
            designated_bridge_id: "4096.02:4a:00:00:00:02".into(),
        };
        d.stp_ports.insert("ge-0/0/0".into(), blk.clone());
        d.stp_ports.insert("ge-0/0/1".into(), blk);
    }

    let (err_stp, txt_stp) = op(&mut topo, &mut engine, sw1, "show spanning-tree interface ae0.0");
    assert!(!err_stp, "{txt_stp}");
    assert!(
        txt_stp.contains("ae0.0") && txt_stp.contains("BLK") && txt_stp.contains("ALTN"),
        "LAG ae0 must show real member BLK ALTN state, never fake FWD DESG:\n{txt_stp}"
    );
    assert!(!txt_stp.contains("FWD"), "blocked LAG must not print FWD:\n{txt_stp}");

    let (err_es, txt_es) = op(&mut topo, &mut engine, sw1, "show ethernet-switching interfaces");
    assert!(!err_es && txt_es.contains("ae0.0") && txt_es.contains("blocked by STP"), "{txt_es}");

    // When STP state is completely missing for ae0, must NOT fabricate FWD DESG
    if let Some(d) = topo.devices.get_mut(&sw1) {
        d.stp_ports.clear();
    }
    let (_, txt_missing) = op(&mut topo, &mut engine, sw1, "show spanning-tree interface ae0.0");
    assert!(
        !txt_missing.contains("FWD") && !txt_missing.contains("DESG"),
        "missing LAG STP state must never fabricate FWD DESG:\n{txt_missing}"
    );
}

// =========================================================================
// 6. P0-21: show interfaces ae0.0, terse lo0.0/ae0.0/aenet, vlan-tagging, inet6
// =========================================================================

#[test]
fn test_p0_21_show_interfaces_ae0_lo0_terse_vlan_tagging_and_ipv6() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);

    cfg_commit(
        &mut topo,
        &mut engine,
        r1,
        &[
            "set chassis aggregated-devices ethernet device-count 1",
            "set interfaces ge-0/0/0 ether-options 802.3ad ae0",
            "set interfaces ae0 unit 0 family inet address 10.1.1.1/30",
            "set interfaces lo0 unit 0 family inet address 1.1.1.1/32",
            "set interfaces ge-0/0/1 vlan-tagging",
            "set interfaces ge-0/0/1 unit 10 vlan-id 10",
            "set interfaces ge-0/0/1 unit 10 family inet address 10.10.0.1/24",
            "set interfaces ge-0/0/2 unit 0 family inet address 10.2.2.1/24",
            "set interfaces ge-0/0/2 unit 0 family inet6 address 2001:db8:2::1/64",
        ],
    );

    // 1. `show interfaces ae0.0` must succeed
    let (err_ae, txt_ae) = op(&mut topo, &mut engine, r1, "show interfaces ae0.0");
    assert!(!err_ae && txt_ae.contains("10.1.1.1/30"), "ae0.0 failed: {txt_ae}");

    // 2. `show interfaces terse` shows lo0.0, ae0.0, and LAG member `aenet --> ae0.0`
    let (err_t, txt_t) = op(&mut topo, &mut engine, r1, "show interfaces terse");
    assert!(!err_t, "{txt_t}");
    assert!(txt_t.contains("lo0.0"), "terse missing lo0.0:\n{txt_t}");
    assert!(txt_t.contains("ae0.0"), "terse missing ae0.0:\n{txt_t}");
    assert!(
        txt_t.contains("aenet") && txt_t.contains("--> ae0.0"),
        "LAG member must show aenet --> ae0.0:\n{txt_t}"
    );

    // 3. `vlan-tagging` without `unit 0` must NOT invent fake `ge-0/0/1.0`
    assert!(
        !txt_t.contains("ge-0/0/1.0") && txt_t.contains("ge-0/0/1.10"),
        "vlan-tagging without unit 0 must not fabricate ge-0/0/1.0:\n{txt_t}"
    );
    let (err_u0, _) = op(&mut topo, &mut engine, r1, "show interfaces ge-0/0/1.0");
    assert!(err_u0, "show interfaces ge-0/0/1.0 must fail when unit 0 not configured");
    let (_, txt_b) = op(&mut topo, &mut engine, r1, "show interfaces brief ge-0/0/1");
    assert!(
        !txt_b.contains("Logical interface ge-0/0/1.0"),
        "brief must not fabricate Logical interface ge-0/0/1.0:\n{txt_b}"
    );

    // 4. Dual-stack interface prints IPv6 under `Protocol inet6`, NOT `Protocol inet`
    let (err_ds, txt_ds) = op(&mut topo, &mut engine, r1, "show interfaces brief ge-0/0/2");
    assert!(!err_ds, "{txt_ds}");
    let inet_pos = txt_ds.find("Protocol inet,").expect("missing Protocol inet");
    let v4_pos = txt_ds.find("10.2.2.1/24").expect("missing IPv4");
    let inet6_pos = txt_ds.find("Protocol inet6,").expect("missing Protocol inet6");
    let v6_pos = txt_ds.find("2001:db8:2::1/64").expect("missing IPv6");
    assert!(
        inet_pos < v4_pos && v4_pos < inet6_pos && inet6_pos < v6_pos,
        "IPv6 must appear under Protocol inet6 (after Protocol inet):\n{txt_ds}"
    );
}

// =========================================================================
// 7. P0-6 & #90 glue: Static NAT, IKEv2/IPsec SA, flow session, policy show
// =========================================================================

#[test]
fn test_p0_6_and_90_glue_security_nat_ike_ipsec_flow_and_policy_show() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let srx = topo.add_device(DeviceKind::Srx, [0.0, 0.0]);

    cfg_commit(
        &mut topo,
        &mut engine,
        srx,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.10.10.1/24",
            "set interfaces ge-0/0/1 unit 0 family inet address 203.0.113.1/24",
            "set interfaces st0 unit 0 family inet address 10.255.0.1/30",
            "set security zones security-zone trust interfaces ge-0/0/0.0",
            "set security zones security-zone untrust interfaces ge-0/0/1.0",
            "set security zones security-zone untrust host-inbound-traffic system-services ike",
            "set security policies from-zone trust to-zone untrust policy ALLOW-WEB match source-address any destination-address any application any",
            "set security policies from-zone trust to-zone untrust policy ALLOW-WEB then permit",
            // Static NAT (external 203.0.113.64/28 -> internal 10.10.10.0/28)
            "set security nat static rule-set RS-STAT from zone untrust",
            "set security nat static rule-set RS-STAT rule R-NET match destination-address 203.0.113.64/28",
            "set security nat static rule-set RS-STAT rule R-NET then static-nat prefix 10.10.10.0/28",
            // IKEv2 + custom IPsec proposal (aes-256-cbc, hmac-sha-256-128, lifetime 7200, nat-keepalive 20)
            "set security ike proposal P1-PROP encryption-algorithm aes-256-cbc",
            "set security ike proposal P1-PROP authentication-algorithm sha-256",
            "set security ike proposal P1-PROP dh-group group14",
            "set security ike policy P1-POL mode main",
            "set security ike policy P1-POL proposals P1-PROP",
            "set security ike policy P1-POL pre-shared-key ascii-text labsecret",
            "set security ike gateway GW-V2 ike-policy P1-POL",
            "set security ike gateway GW-V2 address 198.51.100.2",
            "set security ike gateway GW-V2 external-interface ge-0/0/1.0",
            "set security ike gateway GW-V2 version v2-only",
            "set security ike gateway GW-V2 nat-keepalive 20",
            "set security ipsec proposal P2-PROP protocol esp",
            "set security ipsec proposal P2-PROP encryption-algorithm aes-256-cbc",
            "set security ipsec proposal P2-PROP authentication-algorithm hmac-sha-256-128",
            "set security ipsec proposal P2-PROP lifetime-seconds 7200",
            "set security ipsec policy P2-POL proposals P2-PROP",
            "set security ipsec vpn VPN-1 bind-interface st0.0",
            "set security ipsec vpn VPN-1 ike gateway GW-V2",
            "set security ipsec vpn VPN-1 ike ipsec-policy P2-POL",
            "set security ipsec vpn VPN-1 traffic-selector TS1 local-ip 10.10.10.0/24",
            "set security ipsec vpn VPN-1 traffic-selector TS1 remote-ip 10.20.20.0/24",
            // Extended route-filter policy
            "set policy-options policy-statement RF-EXT term t1 from protocol [ static ospf ]",
            "set policy-options policy-statement RF-EXT term t1 from route-filter 172.16.0.0/16 upto /20",
            "set policy-options policy-statement RF-EXT term t1 from route-filter 192.168.0.0/16 prefix-length-range /22-/24",
            "set policy-options policy-statement RF-EXT term t1 from route-filter 10.0.0.0/8 through 10.10.10.0/24",
            "set policy-options policy-statement RF-EXT term t1 then accept",
        ],
    );

    // Static NAT rule: Match external -> Action internal prefix (NOT reversed!)
    let (err_sr, txt_sr) = op(&mut topo, &mut engine, srx, "show security nat static rule R-NET");
    assert!(!err_sr, "{txt_sr}");
    assert!(
        txt_sr.contains("Match: destination-address 203.0.113.64/28")
            && txt_sr.contains("Action: prefix 10.10.10.0/28"),
        "static NAT rule output reversed or truncated:\n{txt_sr}"
    );
    // Static NAT summary is now reachable!
    let (err_ss, txt_ss) = op(&mut topo, &mut engine, srx, "show security nat static summary");
    assert!(
        !err_ss && txt_ss.contains("Total static NAT rules: 1") && txt_ss.contains("10.10.10.0/28"),
        "static NAT summary failed:\n{txt_ss}"
    );

    // IKE SA: v2-only prints `IKEv2` (not `main`), deterministic non-hardcoded cookies
    let (err_ike, txt_ike) =
        op(&mut topo, &mut engine, srx, "show security ike security-associations");
    assert!(!err_ike, "{txt_ike}");
    assert!(txt_ike.contains("IKEv2") && !txt_ike.contains("main"), "{txt_ike}");
    assert!(!txt_ike.contains("a1b2c3d4e5f60001"), "must not use hardcoded cookie: {txt_ike}");

    // IPsec SA: real algorithm aes-256/sha256, lifetime 7200, NAT-T port 4500, traffic-selector, real counters
    if let Some(d) = topo.devices.get_mut(&srx) {
        if let Some(st0) = d.interfaces.get_mut("st0.0") {
            st0.tx_frames = 17;
            st0.rx_frames = 13;
        }
    }
    let (err_ipsec, txt_ipsec) =
        op(&mut topo, &mut engine, srx, "show security ipsec security-associations");
    assert!(!err_ipsec, "{txt_ipsec}");
    assert!(
        txt_ipsec.contains("ESP:aes-256/sha256")
            && txt_ipsec.contains("7200/unlim")
            && txt_ipsec.contains("4500"),
        "IPsec SA must show real proposal/lifetime/NAT-T port:\n{txt_ipsec}"
    );
    let (_, txt_stats) = op(&mut topo, &mut engine, srx, "show security ipsec statistics");
    assert!(
        txt_stats.contains("ESP packets encrypted: 17")
            && txt_stats.contains("ESP packets decrypted: 13"),
        "{txt_stats}"
    );
    let (_, txt_ts) = op(&mut topo, &mut engine, srx, "show security ipsec traffic-selector");
    assert!(
        txt_ts.contains("TS1") && txt_ts.contains("10.10.10.0/24") && txt_ts.contains("10.20.20.0/24"),
        "{txt_ts}"
    );

    // Flow session: prints real `policy_index` and `nat_src_port`
    if let Some(d) = topo.devices.get_mut(&srx) {
        d.security.flow_sessions.push(SecurityFlowSession {
            id: 99,
            in_if: "ge-0/0/0.0".into(),
            out_if: "ge-0/0/1.0".into(),
            from_zone: "trust".into(),
            to_zone: "untrust".into(),
            src_ip: Ipv4Addr::new(10, 10, 10, 5),
            dst_ip: Ipv4Addr::new(198, 51, 100, 10),
            src_port: 54321,
            dst_port: 443,
            nat_src_ip: Some(Ipv4Addr::new(203, 0, 113, 1)),
            nat_src_port: Some(41234),
            nat_dst_ip: None,
            nat_dst_port: None,
            protocol: 6,
            policy_name: "ALLOW-WEB".into(),
            policy_index: 7,
            packets: 4,
            bytes: 512,
            timeout: 1800,
            is_ipv6: false,
            src_ipv6: None,
            dst_ipv6: None,
            log_session_close: false,
        });
    }
    let (err_fl, txt_fl) = op(&mut topo, &mut engine, srx, "show security flow session");
    assert!(!err_fl, "{txt_fl}");
    assert!(
        txt_fl.contains("Policy name: ALLOW-WEB/7"),
        "must print policy_index 7, not session id 99:\n{txt_fl}"
    );
    assert!(
        txt_fl.contains("203.0.113.1/41234"),
        "must print PAT nat_src_port 41234:\n{txt_fl}"
    );

    // Policy show prints `RouteFilterMatchExt` & multi-protocol list
    let (err_pol, txt_pol) = op(&mut topo, &mut engine, srx, "show policy RF-EXT");
    assert!(!err_pol, "{txt_pol}");
    assert!(
        txt_pol.contains("upto /20")
            && txt_pol.contains("prefix-length-range /22-/24")
            && txt_pol.contains("through 10.10.10.0/24")
            && txt_pol.contains("Static OSPF"),
        "show policy must print RouteFilterMatchExt & protocols:\n{txt_pol}"
    );
}

// =========================================================================
// 8. Phase B: protect/rollback, annotate/compare, rename/copy, replace, compound set, load, ECMP, FBF
// =========================================================================

#[test]
fn test_phase_b_protect_rollback_annotate_rename_replace_load_and_ecmp() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    let mut sess = CliSession::default();
    execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "configure");

    // Committed protect must NOT block `rollback 0` for unrelated edits
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "set system host-name PROT-R1").is_error);
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "annotate system host-name \"primary name\"").is_error);
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "protect system host-name").is_error);
    // Protected statement refuses annotate until unprotected
    assert!(execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "annotate system host-name \"blocked\"").is_error);

    // `show | display set` and `show | compare` include protect & annotate
    let ds = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "show | display set");
    assert!(ds.text.contains("protect system host-name"), "{}", ds.text);
    assert!(ds.text.contains("annotate system host-name \"primary name\""), "{}", ds.text);
    let cmp = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "show | compare");
    assert!(cmp.text.contains("+ protect system host-name") && cmp.text.contains("+ annotate system host-name"), "{}", cmp.text);

    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "commit").is_error);

    // Unrelated edit + `rollback 0` succeeds while protected node stays intact
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "set interfaces ge-0/0/0 description TEMP").is_error);
    let rb0 = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "rollback 0");
    assert!(!rb0.is_error, "rollback 0 must succeed when protected subtree is unchanged: {}", rb0.text);

    // `annotate <path> ""` clears annotation (after unprotecting)
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "unprotect system host-name").is_error);
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "annotate system host-name \"\"").is_error);
    let ds2 = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "show | display set");
    assert!(!ds2.text.contains("primary name"), "empty annotate must clear comment: {}", ds2.text);

    // `rename` preserves order in-place & rejects overwriting existing target; `copy` rejects existing target
    for cmd in [
        "set firewall family inet filter F1 term T1 then accept",
        "set firewall family inet filter F1 term T2 then discard",
        "set firewall family inet filter F1 term T3 then reject",
    ] {
        assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, cmd).is_error);
    }
    let dup_ren = execute_cli_line(
        &mut topo,
        &mut engine,
        r1,
        &mut sess,
        "rename firewall family inet filter F1 term T1 to term T2",
    );
    assert!(dup_ren.is_error, "rename must not silently overwrite existing T2");
    let dup_cpy = execute_cli_line(
        &mut topo,
        &mut engine,
        r1,
        &mut sess,
        "copy firewall family inet filter F1 term T1 to term T3",
    );
    assert!(dup_cpy.is_error, "copy must not silently overwrite existing T3");
    let ok_ren = execute_cli_line(
        &mut topo,
        &mut engine,
        r1,
        &mut sess,
        "rename firewall family inet filter F1 term T1 to term T1-REN",
    );
    assert!(!ok_ren.is_error, "{}", ok_ren.text);
    let sh_fw = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "show firewall");
    let p1 = sh_fw.text.find("T1-REN").unwrap();
    let p2 = sh_fw.text.find("T2").unwrap();
    let p3 = sh_fw.text.find("T3").unwrap();
    assert!(p1 < p2 && p2 < p3, "rename must preserve sibling order:\n{}", sh_fw.text);

    // `replace pattern in with out` must NOT mutate schema keyword `inet` -> `outet`
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "set interfaces ge-0/0/0 description inside-lan").is_error);
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24").is_error);
    let rep = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "replace pattern in with out");
    assert!(!rep.is_error, "{}", rep.text);
    let sh_if = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "show interfaces ge-0/0/0");
    assert!(sh_if.text.contains("outside-lan") && sh_if.text.contains("inet") && !sh_if.text.contains("outet"), "{}", sh_if.text);

    // Single-line compound static route `next-hop ... preference ...` + FBF `instance-type forwarding`
    assert!(
        !execute_cli_line(
            &mut topo,
            &mut engine,
            r1,
            &mut sess,
            "set routing-options static route 10.9.0.0/24 next-hop 10.0.0.2 preference 200"
        )
        .is_error
    );
    assert!(
        !execute_cli_line(
            &mut topo,
            &mut engine,
            r1,
            &mut sess,
            "set routing-instances FBF-ISP2 instance-type forwarding"
        )
        .is_error
    );
    assert!(
        !execute_cli_line(
            &mut topo,
            &mut engine,
            r1,
            &mut sess,
            "set routing-instances FBF-ISP2 routing-options static route 0.0.0.0/0 next-hop 10.0.0.254"
        )
        .is_error
    );
    // Forwarding-table export policy honoring `from protocol`
    for cmd in [
        "set policy-options policy-statement LB-OSPF term t1 from protocol ospf",
        "set policy-options policy-statement LB-OSPF term t1 then load-balance per-packet",
        "set routing-options forwarding-table export LB-OSPF",
    ] {
        assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, cmd).is_error);
    }
    let cm = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "commit");
    assert!(!cm.is_error, "commit failed: {}", cm.text);
    let dev = &topo.devices[&r1];
    assert!(
        dev.static_routes
            .iter()
            .any(|sr| sr.prefix.to_string() == "10.9.0.0/24" && sr.preference == 200),
        "compound static route preference lost"
    );
    assert!(dev.routing_instances.contains_key("FBF-ISP2"));
    assert!(
        !dev.ecmp_load_balance,
        "ECMP must stay false when LB-OSPF requires ospf and OSPF is not configured"
    );
    let pfx: junos_core::model::Ipv4Cidr = "10.50.0.0/24".parse().unwrap();
    assert!(forwarding_table_allows_ecmp_for_route(dev, pfx, Some(RoutingProtocol::Ospf), None));
    assert!(!forwarding_table_allows_ecmp_for_route(dev, pfx, Some(RoutingProtocol::Static), None));

    // `load set relative terminal`, `load replace terminal`, `load patch terminal`
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "edit interfaces ge-0/0/1").is_error);
    let lr = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "load set relative terminal");
    assert!(!lr.is_error, "{}", lr.text);
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "set description REL-LOADED\n^D").is_error);
    let sh_rel = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "show");
    assert!(sh_rel.text.contains("REL-LOADED"), "{}", sh_rel.text);

    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "top").is_error);
    let lrep = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "load replace terminal");
    assert!(!lrep.is_error, "{}", lrep.text);
    assert!(
        !execute_cli_line(
            &mut topo,
            &mut engine,
            r1,
            &mut sess,
            "interfaces {\n    replace: ge-0/0/1 {\n        description REPLACED-DESC;\n    }\n}\n^D"
        )
        .is_error
    );
    let sh_if1 = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "show interfaces ge-0/0/1");
    assert!(sh_if1.text.contains("REPLACED-DESC") && !sh_if1.text.contains("REL-LOADED"), "{}", sh_if1.text);

    let lpat = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "load patch terminal");
    assert!(!lpat.is_error, "{}", lpat.text);
    assert!(
        !execute_cli_line(
            &mut topo,
            &mut engine,
            r1,
            &mut sess,
            "- set interfaces ge-0/0/1 description REPLACED-DESC\n+ set interfaces ge-0/0/1 description PATCHED-DESC\n^D"
        )
        .is_error
    );
    let sh_if1p = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "show interfaces ge-0/0/1");
    assert!(sh_if1p.text.contains("PATCHED-DESC") && !sh_if1p.text.contains("REPLACED-DESC"), "{}", sh_if1p.text);
}

// =========================================================================
// 9. Phase B show fidelity: firewall 0-hit counters, LLDP clear, LACP, LDP, MPLS, OSPF
// =========================================================================

#[test]
fn test_phase_b_show_firewall_lldp_lacp_ldp_mpls_ospf_fidelity() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    let r2 = topo.add_device(DeviceKind::Router, [100.0, 0.0]);
    topo.connect(r1, "ge-0/0/0", r2, "ge-0/0/0").unwrap();
    topo.connect(r1, "ge-0/0/1", r2, "ge-0/0/1").unwrap();

    cfg_commit(
        &mut topo,
        &mut engine,
        r1,
        &[
            "set routing-options router-id 1.1.1.1",
            "set chassis aggregated-devices ethernet device-count 1",
            "set interfaces ge-0/0/1 ether-options 802.3ad ae0",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/30",
            "set interfaces ge-0/0/0 unit 0 family mpls",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/0.0 interface-type p2p",
            "set protocols ospf area 0.0.0.0 interface lo0.0 passive",
            "set protocols mpls interface ge-0/0/0.0",
            "set protocols ldp interface ge-0/0/0.0",
            "set firewall family inet filter ZERO-FLT term t1 then count ZERO-CNT",
            "set firewall family inet filter ZERO-FLT term t1 then accept",
        ],
    );

    // 1. `show firewall` prints 0-hit counters
    let (_, fw_txt) = op(&mut topo, &mut engine, r1, "show firewall");
    assert!(fw_txt.contains("ZERO-CNT") && fw_txt.contains("0"), "0-hit counter hidden:\n{fw_txt}");
    let (err_cnt, cnt_txt) = op(&mut topo, &mut engine, r1, "show firewall counter ZERO-CNT");
    assert!(!err_cnt && cnt_txt.contains("Packets: 0"), "{cnt_txt}");

    // 2. `show lldp neighbors` never resurrects cleared neighbors
    let (_, lldp_before) = op(&mut topo, &mut engine, r1, "show lldp neighbors");
    assert!(lldp_before.contains("R2"), "expected peer before clear:\n{lldp_before}");
    let (clr_err, _) = op(&mut topo, &mut engine, r1, "clear lldp neighbors");
    assert!(!clr_err);
    let (_, lldp_after) = op(&mut topo, &mut engine, r1, "show lldp neighbors");
    assert!(lldp_after.trim().is_empty(), "cleared LLDP neighbors must not resurrect:\n{lldp_after}");

    // 3. `show lacp` reports unconfigured LACP accurately vs configured `lacp active`
    let (_, lacp_no) = op(&mut topo, &mut engine, r1, "show lacp interfaces");
    assert!(
        lacp_no.contains("Detached (LACP not configured)") && !lacp_no.contains("Collecting distributing"),
        "must not fake Collecting distributing without lacp config:\n{lacp_no}"
    );
    cfg_commit(
        &mut topo,
        &mut engine,
        r1,
        &["set interfaces ae0 aggregated-ether-options lacp active"],
    );
    let (_, lacp_yes) = op(&mut topo, &mut engine, r1, "show lacp interfaces");
    assert!(lacp_yes.contains("Collecting distributing"), "{lacp_yes}");

    // 4. `show ldp interface`, `show mpls interface|lsp`, `show ospf overview|interface` print real state
    let (_, ldp_if) = op(&mut topo, &mut engine, r1, "show ldp interface");
    assert!(ldp_if.contains("ge-0/0/0.0"), "{ldp_if}");
    let (_, mpls_if) = op(&mut topo, &mut engine, r1, "show mpls interface");
    assert!(mpls_if.contains("ge-0/0/0.0") && mpls_if.contains("Up"), "{mpls_if}");
    let (_, mpls_lsp) = op(&mut topo, &mut engine, r1, "show mpls lsp");
    assert!(mpls_lsp.contains("Ingress LSP: 0 sessions"), "{mpls_lsp}");
    let (_, ospf_ov) = op(&mut topo, &mut engine, r1, "show ospf overview");
    assert!(ospf_ov.contains("Router ID: 1.1.1.1"), "{ospf_ov}");
    let (_, ospf_if) = op(&mut topo, &mut engine, r1, "show ospf interface");
    assert!(ospf_if.contains("PtToPt") && ospf_if.contains("Passive"), "{ospf_if}");
}

// =========================================================================
// 10. Phase C: JNCIA CLI commands & display/save/pagination/timestamp pipes
// =========================================================================

#[test]
fn test_phase_c_jncia_cli_commands_and_pipes() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    let mut sess = CliSession::default();

    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "configure").is_error);
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "edit interfaces ge-0/0/0 unit 0").is_error);

    // `top <cmd>` executes from top level
    let top_set = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "top set system host-name JNCIA-R1");
    assert!(!top_set.is_error, "{}", top_set.text);
    assert_eq!(sess.edit_banner().as_deref(), Some("[edit]"));

    // `wildcard range set` & `wildcard range delete`
    let wr_set = execute_cli_line(
        &mut topo,
        &mut engine,
        r1,
        &mut sess,
        "wildcard range set interfaces ge-0/0/[0-2] description RANGE-PORT",
    );
    assert!(!wr_set.is_error && wr_set.text.contains("applied 3"), "{}", wr_set.text);
    let wr_del = execute_cli_line(
        &mut topo,
        &mut engine,
        r1,
        &mut sess,
        "wildcard range delete interfaces ge-0/0/[0-1] description",
    );
    assert!(!wr_del.is_error && wr_del.text.contains("deleted 2"), "{}", wr_del.text);
    let sh_if = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "show interfaces");
    assert!(sh_if.text.contains("ge-0/0/2") && !sh_if.text.contains("ge-0/0/0"), "{}", sh_if.text);

    // `| display detail|omit|json|set relative` and `| save`
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "set system root-authentication encrypted-password secret").is_error);
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "edit interfaces ge-0/0/2").is_error);
    let d_rel = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "show | display set relative");
    assert!(!d_rel.is_error && d_rel.text.contains("set description RANGE-PORT") && !d_rel.text.contains("interfaces ge-0/0/2"), "{}", d_rel.text);
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "top").is_error);
    let d_det = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "show | display detail");
    assert!(!d_det.is_error && d_det.text.contains("## active"), "{}", d_det.text);
    let d_omit = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "show | display omit");
    assert!(!d_omit.is_error && d_omit.text.contains("OMITTED"), "{}", d_omit.text);
    let d_json = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "show | display json");
    assert!(!d_json.is_error && d_json.text.contains("\"configuration\"") && d_json.text.contains("\"JNCIA-R1\""), "{}", d_json.text);
    let d_save = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "show | display set | save cfg.set");
    assert!(!d_save.is_error && d_save.text.contains("cfg.set"), "{}", d_save.text);

    // Config-mode `help apropos|topic|reference`
    let h_ap = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "help apropos wildcard");
    assert!(!h_ap.is_error && h_ap.text.contains("wildcard"), "{}", h_ap.text);
    let h_top = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "help topic interfaces");
    assert!(!h_top.is_error, "{}", h_top.text);
    let h_ref = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "help reference bgp");
    assert!(!h_ref.is_error, "{}", h_ref.text);

    // `commit at`, `show system commit`, `clear system commit`, `commit synchronize`, `commit full`
    let c_at = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "commit at 23:30");
    assert!(!c_at.is_error && c_at.text.contains("23:30"), "{}", c_at.text);
    let sc_at = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "run show system commit");
    assert!(!sc_at.is_error && sc_at.text.contains("23:30"), "{}", sc_at.text);
    let clr_c = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "run clear system commit");
    assert!(!clr_c.is_error && clr_c.text.contains("cleared"), "{}", clr_c.text);

    let c_sync = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "commit synchronize");
    assert!(!c_sync.is_error && c_sync.text.contains("re1:") && c_sync.text.contains("commit complete"), "{}", c_sync.text);
    let c_full = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "commit full");
    assert!(!c_full.is_error && c_full.text.contains("commit complete"), "{}", c_full.text);

    // `exit configuration-mode` directly exits from deep hierarchy
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "edit interfaces ge-0/0/2").is_error);
    let ex_cfg = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "exit configuration-mode");
    assert!(!ex_cfg.is_error && ex_cfg.text.contains("Exiting configuration mode"), "{}", ex_cfg.text);
    assert!(sess.edit_banner().is_none());

    // Operational: `file show cfg.set`, `restart`, `monitor`, `set cli timestamp|screen-length`, `| no-more`, `request system snapshot|halt|zeroize`
    let f_show = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "file show cfg.set");
    assert!(!f_show.is_error && f_show.text.contains("JNCIA-R1"), "{}", f_show.text);

    let rst = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "restart routing");
    assert!(!rst.is_error && rst.text.contains("started"), "{}", rst.text);

    let mon_if = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "monitor interface");
    assert!(!mon_if.is_error && mon_if.text.contains("ge-0/0/0"), "{}", mon_if.text);
    let mon_tr = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "monitor traffic interface ge-0/0/0");
    assert!(!mon_tr.is_error && mon_tr.text.contains("Listening on ge-0/0/0"), "{}", mon_tr.text);
    let mon_st = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "monitor start messages");
    assert!(!mon_st.is_error, "{}", mon_st.text);
    let mon_ls = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "monitor list");
    assert!(!mon_ls.is_error && mon_ls.text.contains("messages"), "{}", mon_ls.text);

    // `set cli timestamp on` & `set cli screen-length 3` vs `| no-more`
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "set cli timestamp on").is_error);
    let ts_out = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "show version");
    assert!(ts_out.text.starts_with("2026-12-04 00:00:00 UTC\n"), "{}", ts_out.text);
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "set cli timestamp off").is_error);

    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "set cli screen-length 3").is_error);
    let paged = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "show interfaces terse");
    assert!(paged.text.contains("---(more"), "expected pagination marker:\n{}", paged.text);
    let full = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "show interfaces terse | no-more");
    assert!(!full.text.contains("---(more"), "no-more must bypass pagination:\n{}", full.text);
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "set cli screen-length 0").is_error);

    let snap = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "request system snapshot");
    assert!(!snap.is_error && snap.text.contains("Snapshot"), "{}", snap.text);
    let halt = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "request system halt");
    assert!(!halt.is_error && halt.text.contains("halted"), "{}", halt.text);
    let zero = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "request system zeroize");
    assert!(!zero.is_error && zero.text.contains("zeroized"), "{}", zero.text);
}
