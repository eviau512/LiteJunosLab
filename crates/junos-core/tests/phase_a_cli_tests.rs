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

    // 3. `show lacp` reports unconfigured LACP, unpaired active LACP, and peer-negotiated LACP accurately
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
    let (_, lacp_unpaired) = op(&mut topo, &mut engine, r1, "show lacp interfaces");
    assert!(
        lacp_unpaired.contains("Detached (no LACP peer)")
            && !lacp_unpaired.contains("Collecting distributing"),
        "must not fake Collecting distributing when peer has no LACP:\n{lacp_unpaired}"
    );
    cfg_commit(
        &mut topo,
        &mut engine,
        r2,
        &[
            "set chassis aggregated-devices ethernet device-count 1",
            "set interfaces ge-0/0/1 ether-options 802.3ad ae0",
            "set interfaces ae0 aggregated-ether-options lacp passive",
        ],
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

    // `top <cmd>` executes from top level while preserving the caller's edit hierarchy!
    let top_set = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "top set system host-name JNCIA-R1");
    assert!(!top_set.is_error, "{}", top_set.text);
    assert_eq!(
        sess.edit_banner().as_deref(),
        Some("[edit interfaces ge-0/0/0 unit 0]"),
        "top set ... must restore previous edit_path per real Junos OS"
    );
    let top_show = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "top show system");
    assert!(!top_show.is_error && top_show.text.contains("JNCIA-R1"), "{}", top_show.text);
    assert_eq!(sess.edit_banner().as_deref(), Some("[edit interfaces ge-0/0/0 unit 0]"));
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "top").is_error);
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

    // `set cli timestamp on` emits real wall-clock UTC timestamp (not hardcoded 2026-12-04 00:00:00 UTC)
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "set cli timestamp on").is_error);
    let ts_out = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "show version");
    let first_line = ts_out.text.lines().next().unwrap_or("");
    assert!(
        first_line.ends_with(" UTC")
            && first_line.len() == "YYYY-MM-DD HH:MM:SS UTC".len()
            && first_line != "2026-12-04 00:00:00 UTC",
        "expected real wall-clock UTC timestamp line, got: {}",
        ts_out.text
    );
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

// =========================================================================
// 11. Review R2 Regressions: Cache clears, Shorthand filter, Container apply-groups,
//     Inheritance comments, ELS PoE, Schema coverage, Load update relative,
//     scan_flags ambiguity, STP detect, Top restore, Interactive Pager, LDP/IS-IS/LACP
// =========================================================================

#[test]
fn test_r2_p0_4_p0_12_clear_and_lifecycle_flush_all_caches() {
    use junos_core::model::{ArpEntry, MacAddr};
    use std::net::Ipv6Addr;

    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let srx = topo.add_device(DeviceKind::Srx, [0.0, 0.0]);
    let ip1 = Ipv4Addr::new(10, 0, 0, 2);
    let ip2 = Ipv4Addr::new(10, 0, 1, 2);
    let ip6: Ipv6Addr = "2001:db8::2".parse().unwrap();
    let mac = MacAddr([0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01]);
    let nat_key = (ip1, ip2, 6u8, 12345u16, 443u16);

    let seed_all = |topo: &mut Topology| {
        let dev = topo.devices.get_mut(&srx).unwrap();
        dev.arp_table.insert(
            ip1,
            ArpEntry {
                ip: ip1,
                mac,
                interface: "ge-0/0/0".into(),
            },
        );
        dev.arp_table.insert(
            ip2,
            ArpEntry {
                ip: ip2,
                mac,
                interface: "ge-0/0/1".into(),
            },
        );
        dev.arp_cache_by_if.insert(("ge-0/0/0".into(), ip1), mac);
        dev.arp_cache_by_if.insert(("ge-0/0/1".into(), ip2), mac);
        dev.ndp_table.insert(ip6, mac);
        dev.ndp_cache_by_if.insert(("ge-0/0/0".into(), ip6), mac);
        dev.nat_sessions.insert(nat_key, Ipv4Addr::new(203, 0, 113, 1));
        dev.nat_port_map.insert(nat_key, 40001);
        dev.security.flow_sessions.push(SecurityFlowSession {
            id: 1,
            in_if: "ge-0/0/0.0".into(),
            out_if: "ge-0/0/1.0".into(),
            from_zone: "trust".into(),
            to_zone: "untrust".into(),
            src_ip: ip1,
            dst_ip: ip2,
            src_port: 12345,
            dst_port: 443,
            nat_src_ip: Some(Ipv4Addr::new(203, 0, 113, 1)),
            nat_src_port: Some(40001),
            nat_dst_ip: None,
            nat_dst_port: None,
            protocol: 6,
            policy_name: "p1".into(),
            policy_index: 1,
            packets: 2,
            bytes: 128,
            timeout: 1800,
            is_ipv6: false,
            src_ipv6: None,
            dst_ipv6: None,
            log_session_close: false,
        });
    };

    // 1. `clear arp interface ge-0/0/0` clears ONLY ge-0/0/0 in both arp_table & arp_cache_by_if
    seed_all(&mut topo);
    assert!(!op(&mut topo, &mut engine, srx, "clear arp interface ge-0/0/0").0);
    assert!(!topo.devices[&srx].arp_cache_by_if.contains_key(&("ge-0/0/0".into(), ip1)));
    assert!(topo.devices[&srx].arp_cache_by_if.contains_key(&("ge-0/0/1".into(), ip2)));

    // 2. `clear arp` & `clear ipv6 neighbors` flush both legacy & per-interface caches
    assert!(!op(&mut topo, &mut engine, srx, "clear arp").0);
    assert!(topo.devices[&srx].arp_table.is_empty());
    assert!(topo.devices[&srx].arp_cache_by_if.is_empty());
    assert!(!op(&mut topo, &mut engine, srx, "clear ipv6 neighbors").0);
    assert!(topo.devices[&srx].ndp_table.is_empty());
    assert!(topo.devices[&srx].ndp_cache_by_if.is_empty());

    // 3. `clear security flow session` clears flow_sessions + nat_sessions + nat_port_map
    seed_all(&mut topo);
    assert!(!op(&mut topo, &mut engine, srx, "clear security flow session").0);
    assert!(topo.devices[&srx].security.flow_sessions.is_empty());
    assert!(topo.devices[&srx].nat_sessions.is_empty());
    assert!(topo.devices[&srx].nat_port_map.is_empty());

    // 4. `clear security nat source` & `clear security nat all` clear nat_sessions + nat_port_map
    seed_all(&mut topo);
    assert!(!op(&mut topo, &mut engine, srx, "clear security nat source").0);
    assert!(topo.devices[&srx].nat_sessions.is_empty());
    assert!(topo.devices[&srx].nat_port_map.is_empty());

    seed_all(&mut topo);
    assert!(!op(&mut topo, &mut engine, srx, "clear security nat all").0);
    assert!(topo.devices[&srx].nat_sessions.is_empty());
    assert!(topo.devices[&srx].nat_port_map.is_empty());

    // 5. `restart all`, `request system halt`, `request system reboot`, `request system zeroize` flush ALL caches
    for cmd in [
        "restart all",
        "request system halt",
        "request system reboot",
        "request system zeroize",
    ] {
        seed_all(&mut topo);
        let (is_err, txt) = op(&mut topo, &mut engine, srx, cmd);
        assert!(!is_err, "'{cmd}' failed: {txt}");
        let dev = &topo.devices[&srx];
        assert!(dev.arp_table.is_empty(), "{cmd}: arp_table not cleared");
        assert!(dev.arp_cache_by_if.is_empty(), "{cmd}: arp_cache_by_if not cleared");
        assert!(dev.ndp_table.is_empty(), "{cmd}: ndp_table not cleared");
        assert!(dev.ndp_cache_by_if.is_empty(), "{cmd}: ndp_cache_by_if not cleared");
        assert!(dev.nat_sessions.is_empty(), "{cmd}: nat_sessions not cleared");
        assert!(dev.nat_port_map.is_empty(), "{cmd}: nat_port_map not cleared");
    }
}

#[test]
fn test_r2_p0_7_p0_17_shorthand_filter_apply_groups_inheritance_comments_and_els_poe() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    let sw_els = topo.add_device_with_mode(DeviceKind::L3Switch, SwitchOsMode::Els, [100.0, 0.0]);
    let srx = topo.add_device(DeviceKind::Srx, [200.0, 0.0]);

    // 1. Shorthand `set firewall filter <F>` binds cleanly to `family inet filter input` and passes commit
    // 2. Container-level `set interfaces apply-groups G` passes commit (skips `apply-groups` meta keys)
    // 3. `show | display inheritance` emits `## inherited from group '<name>'` comments
    // 4. `show lldp detail` and `show system services` honor group-inherited config via `effective_active_config`
    cfg_commit(
        &mut topo,
        &mut engine,
        r1,
        &[
            "set firewall filter SHORT-V4 term allow-all then accept",
            "set groups IF-MTU interfaces <ge-*> mtu 1600",
            "set groups SYS-BASE system services netconf",
            "set groups SYS-BASE protocols lldp advertisement-interval 45",
            "set groups SYS-BASE protocols ospf area 0.0.0.0 interface lo0.0 passive",
            "set interfaces apply-groups IF-MTU",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/30",
            "set interfaces ge-0/0/0 unit 0 family inet filter input SHORT-V4",
            "set apply-groups SYS-BASE",
        ],
    );
    assert_eq!(topo.devices[&r1].interfaces["ge-0/0/0"].mtu, Some(1600));
    assert_eq!(
        topo.devices[&r1].interfaces["ge-0/0/0"].filter_input.as_deref(),
        Some("SHORT-V4")
    );

    let (inh_err, inh_txt) = op(&mut topo, &mut engine, r1, "show configuration | display inheritance");
    assert!(!inh_err, "{inh_txt}");
    assert!(
        inh_txt.contains("## inherited from group 'IF-MTU'")
            && inh_txt.contains("## inherited from group 'SYS-BASE'"),
        "display inheritance must emit group provenance comments:\n{inh_txt}"
    );
    // Inherited-only subtree path works under `show configuration <path> | display inheritance`
    let (inh_ospf_err, inh_ospf_txt) = op(
        &mut topo,
        &mut engine,
        r1,
        "show configuration protocols ospf | display inheritance",
    );
    assert!(
        !inh_ospf_err && inh_ospf_txt.contains("## inherited from group 'SYS-BASE'"),
        "inherited subtree display inheritance failed:\n{inh_ospf_txt}"
    );

    let (_, lldp_det) = op(&mut topo, &mut engine, r1, "show lldp detail");
    assert!(
        lldp_det.contains("45 seconds"),
        "show lldp detail must read effective_active_config:\n{lldp_det}"
    );
    let (_, sys_svc) = op(&mut topo, &mut engine, r1, "show system services");
    assert!(
        sys_svc.contains("netconf"),
        "show system services must read effective_active_config:\n{sys_svc}"
    );

    // 5. ELS switch allows `[edit poe]` & `show poe`, and per-interface PoE overrides `all disable`!
    cfg_commit(
        &mut topo,
        &mut engine,
        sw_els,
        &[
            "set poe interface all disable",
            "set poe interface ge-0/0/0",
        ],
    );
    assert!(
        !topo.devices[&sw_els].interfaces["ge-0/0/0"].poe_disabled,
        "explicit `set poe interface ge-0/0/0` must override `all disable`"
    );
    assert!(
        topo.devices[&sw_els].interfaces["ge-0/0/1"].poe_disabled,
        "other ports must remain disabled under `all disable`"
    );
    let (poe_err, poe_out) = op(&mut topo, &mut engine, sw_els, "show poe interface");
    assert!(
        !poe_err && poe_out.contains("ge-0/0/0") && poe_out.contains("Enabled") && poe_out.contains("Disabled"),
        "ELS show poe interface must succeed:\n{poe_out}"
    );

    // Router & SRX still reject `[edit poe]`
    for dev in [r1, srx] {
        let mut s = CliSession::default();
        execute_cli_line(&mut topo, &mut engine, dev, &mut s, "configure");
        execute_cli_line(&mut topo, &mut engine, dev, &mut s, "set poe interface all disable");
        let c = execute_cli_line(&mut topo, &mut engine, dev, &mut s, "commit");
        assert!(c.is_error, "Router/SRX must reject poe at commit");
    }
}

#[test]
fn test_r2_p0_16_schema_fixes_mixed_abbrev_wildcard_copy_rename_and_block_load() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let srx = topo.add_device(DeviceKind::Srx, [0.0, 0.0]);
    let sw = topo.add_device_with_mode(DeviceKind::L2Switch, SwitchOsMode::Els, [100.0, 0.0]);

    // 1. ALL previously rejected legit Junos `set` commands must now succeed & commit cleanly
    cfg_commit(
        &mut topo,
        &mut engine,
        srx,
        &[
            "set routing-options autonomous-system 65000",
            "set protocols mpls label-switched-path LSP1 to 10.255.0.2",
            "set protocols mpls path P1 10.0.0.2 strict",
            "set protocols ldp interface ge-0/0/0.0 disable",
            "set protocols mpls interface ge-0/0/0.0 disable",
            "set security ipsec vpn VPN1 ike proxy-identity local 10.1.0.0/24",
            "set security ipsec vpn VPN1 ike proxy-identity remote 10.2.0.0/24",
            "set security ipsec vpn VPN1 ike proxy-identity service any",
            "set protocols bgp group EXT local-as 65001 private",
            "set protocols bgp group EXT local-as 65001 no-prepend-global-as",
            "set protocols bgp group EXT local-as 65001 loops 2",
            "set protocols bgp group EXT disable",
            "set protocols bgp group EXT family inet6 unicast",
            "set protocols bgp group EXT neighbor 10.0.0.2 multihop ttl 3",
            "set protocols bgp group EXT neighbor 10.0.0.2 local-as 65002 private",
            "set protocols bgp group EXT neighbor 10.0.0.2 family inet6 unicast",
            "set protocols bgp group EXT neighbor 10.0.0.2 disable",
            "set protocols isis level 1 wide-metrics-only",
            "set protocols isis interface ge-0/0/0.0 point-to-point",
            "set security flow tcp-mss all-tcp mss 1350",
            "set policy-options policy-statement P-ORIG term t1 then origin igp",
            "set firewall family inet6 filter F6-MULTI term t1 from icmp-type [ echo-request echo-reply ]",
            "set firewall family inet6 filter F6-MULTI term t1 then accept",
        ],
    );
    let f6_node = effective_active_config(&topo.devices[&srx]);
    let icmp_types = f6_node
        .get_path(&[
            "firewall".into(),
            "family".into(),
            "inet6".into(),
            "filter".into(),
            "F6-MULTI".into(),
            "term".into(),
            "t1".into(),
            "from".into(),
            "icmp-type".into(),
        ])
        .expect("icmp-type node must exist");
    assert!(
        icmp_types.children.contains_key("echo-request")
            && icmp_types.children.contains_key("echo-reply"),
        "firewall `from icmp-type [ ... ]` must preserve multiple values"
    );

    // 2. Mixed literal + dynamic placeholder expands unambiguous keyword abbreviations
    let mut sess = CliSession::default();
    execute_cli_line(&mut topo, &mut engine, srx, &mut sess, "configure");
    assert!(
        !execute_cli_line(
            &mut topo,
            &mut engine,
            srx,
            &mut sess,
            "set protocols ldp transport-address rou"
        )
        .is_error
    );
    let sh_ldp = execute_cli_line(&mut topo, &mut engine, srx, &mut sess, "show protocols ldp");
    assert!(
        sh_ldp.text.contains("transport-address router-id;"),
        "expected 'rou' -> 'router-id' expansion beside <ip-address>:\n{}",
        sh_ldp.text
    );
    assert!(
        !execute_cli_line(
            &mut topo,
            &mut engine,
            srx,
            &mut sess,
            "set firewall family inet filter MIX term t1 from icmp-type echo-req"
        )
        .is_error
    );
    let sh_fw = execute_cli_line(&mut topo, &mut engine, srx, &mut sess, "show firewall");
    assert!(
        sh_fw.text.contains("icmp-type echo-request;"),
        "expected 'echo-req' -> 'echo-request' expansion beside <type>:\n{}",
        sh_fw.text
    );

    // 3. `wildcard delete`, `copy`/`rename` target paths, and hierarchical block `load` validate schema
    assert!(
        execute_cli_line(&mut topo, &mut engine, srx, &mut sess, "wildcard delete bogus-root *").is_error,
        "wildcard delete must reject invalid root hierarchy"
    );
    assert!(
        !execute_cli_line(&mut topo, &mut engine, srx, &mut sess, "set interfaces ge-0/0/0 description SRC").is_error
    );
    assert!(
        execute_cli_line(
            &mut topo,
            &mut engine,
            srx,
            &mut sess,
            "copy interfaces ge-0/0/0 description to bogus-leaf"
        )
        .is_error,
        "copy must reject invalid destination schema keyword"
    );
    assert!(
        execute_cli_line(
            &mut topo,
            &mut engine,
            srx,
            &mut sess,
            "rename interfaces ge-0/0/0 description to bogus-leaf"
        )
        .is_error,
        "rename must reject invalid destination schema keyword"
    );

    assert!(
        !execute_cli_line(&mut topo, &mut engine, srx, &mut sess, "load merge terminal").is_error
    );
    let bad_load = execute_cli_line(
        &mut topo,
        &mut engine,
        srx,
        &mut sess,
        "system {\n    hst-name TYPO-BOX;\n}\n^D",
    );
    assert!(bad_load.is_error, "hierarchical block load must reject unknown keyword 'hst-name'");

    assert!(
        !execute_cli_line(&mut topo, &mut engine, srx, &mut sess, "load merge terminal").is_error
    );
    let ok_load = execute_cli_line(
        &mut topo,
        &mut engine,
        srx,
        &mut sess,
        "system {\n    host-n CANON-BOX;\n}\n^D",
    );
    assert!(!ok_load.is_error, "valid abbreviated block load failed: {}", ok_load.text);
    let sh_sys = execute_cli_line(&mut topo, &mut engine, srx, &mut sess, "show system");
    assert!(sh_sys.text.contains("host-name CANON-BOX;"), "{}", sh_sys.text);

    // 4. `wildcard range` with Junos `[ ... ]` value list must NOT fail with `unclosed '['`
    let mut sw_sess = CliSession::default();
    execute_cli_line(&mut topo, &mut engine, sw, &mut sw_sess, "configure");
    execute_cli_line(&mut topo, &mut engine, sw, &mut sw_sess, "set vlans V10 vlan-id 10");
    execute_cli_line(&mut topo, &mut engine, sw, &mut sw_sess, "set vlans V20 vlan-id 20");
    let wr = execute_cli_line(
        &mut topo,
        &mut engine,
        sw,
        &mut sw_sess,
        "wildcard range set interfaces ge-0/0/[0-1] unit 0 family ethernet-switching vlan members [ V10 V20 ]",
    );
    assert!(!wr.is_error, "wildcard range with [ V10 V20 ] failed: {}", wr.text);
    let sh_sw = execute_cli_line(&mut topo, &mut engine, sw, &mut sw_sess, "show interfaces");
    assert!(
        sh_sw.text.contains("ge-0/0/0")
            && sh_sw.text.contains("ge-0/0/1")
            && sh_sw.text.contains("V10")
            && sh_sw.text.contains("V20"),
        "{}",
        sh_sw.text
    );
}

#[test]
fn test_r2_load_update_relative_preserves_siblings() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    let mut sess = CliSession::default();

    execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "configure");
    for c in [
        "set system host-name KEEP-HOST",
        "set interfaces ge-0/0/0 description KEEP-IF0",
        "set interfaces ge-0/0/1 description OLD-IF1",
        "set interfaces ge-0/0/1 mtu 1600",
    ] {
        assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, c).is_error);
    }

    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "edit interfaces ge-0/0/1").is_error);
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "load update relative terminal").is_error);
    let upd = execute_cli_line(
        &mut topo,
        &mut engine,
        r1,
        &mut sess,
        "description NEW-IF1;\n^D",
    );
    assert!(!upd.is_error, "load update relative failed: {}", upd.text);

    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "top").is_error);
    let sh = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "show");
    assert!(sh.text.contains("host-name KEEP-HOST"), "load update relative wiped system:\n{}", sh.text);
    assert!(sh.text.contains("KEEP-IF0"), "load update relative wiped sibling ge-0/0/0:\n{}", sh.text);
    assert!(
        sh.text.contains("NEW-IF1") && !sh.text.contains("OLD-IF1") && !sh.text.contains("1600"),
        "load update relative must replace only the subtree under edit_path:\n{}",
        sh.text
    );

    // Auditor R2 regression (#127 #5): interactive `load update relative terminal` with `set`-format lines
    // must ALSO replace ONLY `edit_path` (wiping old leaves inside `edit_path` while preserving outside config)
    // and reject altering protected statements!
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "set interfaces ge-0/0/1 mtu 1700").is_error);
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "edit interfaces ge-0/0/1").is_error);
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "load update relative terminal").is_error);
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "set description SET-UPDATED").is_error);
    let set_upd = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "^D");
    assert!(!set_upd.is_error, "interactive set-format load update relative failed: {}", set_upd.text);

    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "top").is_error);
    let sh2 = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "show");
    assert!(sh2.text.contains("KEEP-HOST") && sh2.text.contains("KEEP-IF0"), "siblings wiped:\n{}", sh2.text);
    assert!(
        sh2.text.contains("SET-UPDATED") && !sh2.text.contains("NEW-IF1") && !sh2.text.contains("1700"),
        "set-format load update relative must replace old leaves under edit_path:\n{}",
        sh2.text
    );

    // Multi-line paste path (`execute_cli_line` with embedded `\n^D`) must ALSO buffer `loading_update` set lines!
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "set interfaces ge-0/0/1 mtu 1750").is_error);
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "edit interfaces ge-0/0/1").is_error);
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "load update relative terminal").is_error);
    let paste_upd = execute_cli_line(
        &mut topo,
        &mut engine,
        r1,
        &mut sess,
        "set description PASTE-IF1\n^D",
    );
    assert!(!paste_upd.is_error, "multi-line paste set-format load update relative failed: {}", paste_upd.text);
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "top").is_error);
    let sh_paste = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "show");
    assert!(
        sh_paste.text.contains("KEEP-HOST") && sh_paste.text.contains("KEEP-IF0"),
        "multi-line paste load update relative wiped siblings:\n{}",
        sh_paste.text
    );
    assert!(
        sh_paste.text.contains("PASTE-IF1") && !sh_paste.text.contains("SET-UPDATED") && !sh_paste.text.contains("1750"),
        "multi-line paste set-format load update relative must keep PASTE-IF1 and drop old leaves:\n{}",
        sh_paste.text
    );

    // Protected leaf under edit_path must block interactive set-format `load update relative terminal`
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "protect interfaces ge-0/0/1 description").is_error);
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "edit interfaces ge-0/0/1").is_error);
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "load update relative terminal").is_error);
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "set mtu 1800").is_error);
    let prot_err = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "^D");
    assert!(
        prot_err.is_error && prot_err.text.contains("protected"),
        "protected subtree must reject set-format load update relative: {}",
        prot_err.text
    );
    let sh3 = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "top show");
    assert!(
        sh3.text.contains("PASTE-IF1") && !sh3.text.contains("1800"),
        "rejected protected load update must leave candidate untouched:\n{}",
        sh3.text
    );
}

#[test]
fn test_r2_p0_19_ambiguous_scan_flags_and_nat_static_summary() {
    let mut topo = Topology::new();
    let srx = topo.add_device(DeviceKind::Srx, [0.0, 0.0]);
    let op_sess = CliSession::default();

    // `show route t ?` must list `table` and `terse` (not silently pick `table`!)
    let route_t = help_keys(&topo, srx, &op_sess, "show route t ");
    assert_eq!(
        route_t,
        vec!["table".to_string(), "terse".to_string()],
        "show route t ? must report ambiguous table/terse: {route_t:?}"
    );

    // `ping 10.0.0.1 s ?` must list `size` and `source`
    let ping_s = help_keys(&topo, srx, &op_sess, "ping 10.0.0.1 s ");
    assert_eq!(
        ping_s,
        vec!["size".to_string(), "source".to_string()],
        "ping <host> s ? must report ambiguous size/source: {ping_s:?}"
    );

    // `show security nat static ?` must list both `rule` and `summary`
    let nat_st = help_keys(&topo, srx, &op_sess, "show security nat static ");
    assert!(
        nat_st.contains(&"rule".to_string()) && nat_st.contains(&"summary".to_string()),
        "show security nat static ? must include summary: {nat_st:?}"
    );
}

#[test]
fn test_r2_p0_20_stp_rstp_disable_does_not_hide_mstp_or_vstp() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let sw1 = topo.add_device_with_mode(DeviceKind::L2Switch, SwitchOsMode::Els, [0.0, 0.0]);
    let sw2 = topo.add_device_with_mode(DeviceKind::L2Switch, SwitchOsMode::Els, [100.0, 0.0]);
    topo.connect(sw1, "ge-0/0/0", sw2, "ge-0/0/0").unwrap();

    // 1. `rstp disable` + active `mstp` -> show spanning-tree MUST report MSTP (NOT disabled)
    cfg_commit(
        &mut topo,
        &mut engine,
        sw1,
        &[
            "set protocols rstp disable",
            "set protocols mstp configuration-name CORP",
            "set protocols mstp bridge-priority 8k",
        ],
    );
    let (_, br_mstp) = op(&mut topo, &mut engine, sw1, "show spanning-tree bridge");
    assert!(
        br_mstp.contains("Enabled protocol                    : MSTP") && br_mstp.contains("8192"),
        "expected active MSTP:\n{br_mstp}"
    );
    let (_, if_mstp) = op(&mut topo, &mut engine, sw1, "show spanning-tree interface");
    assert!(
        !if_mstp.contains("disabled") && if_mstp.contains("ge-0/0/0.0"),
        "MSTP interface table must not report disabled:\n{if_mstp}"
    );

    // 2. `rstp disable` + active `vstp` -> show spanning-tree MUST report VSTP & per-VLAN table
    cfg_commit(
        &mut topo,
        &mut engine,
        sw1,
        &[
            "delete protocols mstp",
            "set vlans V10 vlan-id 10",
            "set interfaces ge-0/0/0 unit 0 family ethernet-switching interface-mode trunk",
            "set interfaces ge-0/0/0 unit 0 family ethernet-switching vlan members [ V10 ]",
            "set protocols vstp vlan 10 bridge-priority 4k",
        ],
    );
    cfg_commit(
        &mut topo,
        &mut engine,
        sw2,
        &[
            "set protocols rstp disable",
            "set vlans V10 vlan-id 10",
            "set interfaces ge-0/0/0 unit 0 family ethernet-switching interface-mode trunk",
            "set interfaces ge-0/0/0 unit 0 family ethernet-switching vlan members [ V10 ]",
            "set protocols vstp vlan 10 bridge-priority 32k",
        ],
    );
    let (_, br_vstp) = op(&mut topo, &mut engine, sw1, "show spanning-tree bridge");
    assert!(
        br_vstp.contains("Enabled protocol                    : VSTP") && br_vstp.contains("4096"),
        "expected active VSTP:\n{br_vstp}"
    );
    let (_, if_vstp) = op(&mut topo, &mut engine, sw1, "show spanning-tree interface");
    assert!(
        !if_vstp.contains("disabled") && if_vstp.contains("VLAN 10") && if_vstp.contains("ge-0/0/0.0"),
        "VSTP interface table must show VLAN 10:\n{if_vstp}"
    );
}

#[test]
fn test_r2_phase_c_top_restore_interactive_pager_and_ldp_isis_lacp_show() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    let r2 = topo.add_device(DeviceKind::Router, [100.0, 0.0]);
    topo.connect(r1, "ge-0/0/0", r2, "ge-0/0/0").unwrap();
    topo.connect(r1, "ge-0/0/1", r2, "ge-0/0/1").unwrap();

    // 1. Real Junos `top <cmd>` restores edit_path; bare `top`, `top edit`, `top exit` change it
    let mut sess = CliSession::default();
    execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "configure");
    execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "edit interfaces ge-0/0/0 unit 0");
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "top set system host-name TOP-R1").is_error);
    assert_eq!(sess.edit_banner().as_deref(), Some("[edit interfaces ge-0/0/0 unit 0]"));
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "top delete system host-name").is_error);
    assert_eq!(sess.edit_banner().as_deref(), Some("[edit interfaces ge-0/0/0 unit 0]"));
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "top edit system").is_error);
    assert_eq!(sess.edit_banner().as_deref(), Some("[edit system]"));
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "top exit").is_error);
    assert!(sess.edit_banner().is_none(), "top exit must exit configuration mode");

    // Auditor R2 regression (#127 #6): `top commit and-quit` MUST exit to Operational mode (not trap back in config mode!)
    execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "configure");
    execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "edit interfaces ge-0/0/0 unit 0");
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "top set system host-name TOP-COMMIT-R1").is_error);
    let cq = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "top commit and-quit");
    assert!(!cq.is_error, "top commit and-quit failed: {}", cq.text);
    assert!(
        sess.edit_banner().is_none(),
        "top commit and-quit must leave session in Operational mode, got {:?}",
        sess.edit_banner()
    );
    assert_eq!(topo.devices[&r1].name, "TOP-COMMIT-R1");

    // 2. Full interactive multi-page pager traversal (`" "`, `""`, `"f"`, `"q"`, normal command)
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "set cli screen-length 3").is_error);
    let full_text = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "show interfaces terse | no-more").text;
    let expected_lines: Vec<&str> = full_text.lines().collect();
    assert!(expected_lines.len() > 6, "expected >6 lines for multi-page test, got {}", expected_lines.len());

    let mut collected: Vec<String> = Vec::new();
    let mut cur = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "show interfaces terse");
    assert!(sess.is_paging(), "pager must be active after page 1");
    let advance_inputs = [" ", "", "f"];
    let mut step = 0usize;
    loop {
        let mut page_lines: Vec<String> = cur.text.lines().map(String::from).collect();
        let has_more = page_lines.last().is_some_and(|l| l.starts_with("---(more "));
        if has_more {
            page_lines.pop();
        }
        collected.extend(page_lines);
        if !has_more {
            break;
        }
        assert!(sess.is_paging());
        let inp = advance_inputs[step % advance_inputs.len()];
        step += 1;
        cur = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, inp);
        assert!(!cur.is_error);
        assert!(step < 20, "pager failed to terminate");
    }
    assert!(!sess.is_paging(), "pager must clear after final page");
    assert_eq!(
        collected,
        expected_lines.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
        "interactive pager must deliver every line cleanly across pages"
    );

    // Quit pager via `"q"`
    let p1 = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "show interfaces terse");
    assert!(p1.text.contains("---(more ") && sess.is_paging());
    let quit_out = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "q");
    assert!(!quit_out.is_error && quit_out.text.is_empty() && !sess.is_paging());

    // Normal command clears pager and executes immediately
    let p2 = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "show interfaces terse");
    assert!(p2.text.contains("---(more ") && sess.is_paging());
    let normal_out = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "show cli | no-more");
    assert!(
        !normal_out.is_error && normal_out.text.contains("screen-length set to 3") && !sess.is_paging(),
        "normal command must interrupt pager and run:\n{}",
        normal_out.text
    );
    execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "set cli screen-length 0");

    // 3. `show ldp` works over IS-IS (zero OSPF!) & `show isis` shows real L1/L2 state & `show lacp` checks peer
    cfg_commit(
        &mut topo,
        &mut engine,
        r1,
        &[
            "set system host-name PE1",
            "set chassis aggregated-devices ethernet device-count 1",
            "set interfaces ge-0/0/1 ether-options 802.3ad ae0",
            "set interfaces ae0 aggregated-ether-options lacp passive",
            "set interfaces lo0 unit 0 family inet address 10.255.0.1/32",
            "set interfaces lo0 unit 0 family iso address 49.0001.0102.5500.0001.00",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/30",
            "set interfaces ge-0/0/0 unit 0 family iso",
            "set interfaces ge-0/0/0 unit 0 family mpls",
            "set protocols isis level 2 disable",
            "set protocols isis interface ge-0/0/0.0",
            "set protocols isis interface lo0.0 passive",
            "set protocols mpls interface ge-0/0/0.0",
            "set protocols ldp interface ge-0/0/0.0",
        ],
    );
    cfg_commit(
        &mut topo,
        &mut engine,
        r2,
        &[
            "set system host-name PE2",
            "set chassis aggregated-devices ethernet device-count 1",
            "set interfaces ge-0/0/1 ether-options 802.3ad ae0",
            "set interfaces ae0 aggregated-ether-options lacp passive",
            "set interfaces lo0 unit 0 family inet address 10.255.0.2/32",
            "set interfaces lo0 unit 0 family iso address 49.0001.0102.5500.0002.00",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.2/30",
            "set interfaces ge-0/0/0 unit 0 family iso",
            "set interfaces ge-0/0/0 unit 0 family mpls",
            "set protocols isis level 2 disable",
            "set protocols isis interface ge-0/0/0.0",
            "set protocols isis interface lo0.0 passive",
            "set protocols mpls interface ge-0/0/0.0",
            "set protocols ldp interface ge-0/0/0.0",
        ],
    );

    // Zero OSPF neighbors, yet LDP over IS-IS MUST show real neighbor + Operational session!
    assert!(topo.devices[&r1].ospf_neighbors.is_empty());
    let (_, ldp_nbr) = op(&mut topo, &mut engine, r1, "show ldp neighbor");
    assert!(
        ldp_nbr.contains("10.0.0.2") && ldp_nbr.contains("10.255.0.2:0"),
        "show ldp neighbor must work under IS-IS:\n{ldp_nbr}"
    );
    let (_, ldp_sess) = op(&mut topo, &mut engine, r1, "show ldp session");
    assert!(
        ldp_sess.contains("10.255.0.2") && ldp_sess.contains("Operational"),
        "show ldp session must work under IS-IS:\n{ldp_sess}"
    );
    let (_, ldp_ov) = op(&mut topo, &mut engine, r1, "show ldp overview");
    assert!(ldp_ov.contains("Sessions: 1"), "{ldp_ov}");

    // `show isis` reflects L1-only state accurately (not hardcoded `L = 2`!)
    let (_, isis_adj) = op(&mut topo, &mut engine, r1, "show isis adjacency");
    assert!(
        isis_adj.contains("PE2") && isis_adj.contains(" 1 Up"),
        "show isis adjacency must display L1 (1), not hardcoded 2:\n{isis_adj}"
    );
    let (_, isis_db) = op(&mut topo, &mut engine, r1, "show isis database");
    assert!(
        isis_db.contains("IS-IS level 1 link-state database")
            && !isis_db.contains("IS-IS level 2 link-state database"),
        "L1-only router must show level 1 database:\n{isis_db}"
    );
    let (_, isis_ov) = op(&mut topo, &mut engine, r1, "show isis overview");
    assert!(
        isis_ov.contains("Enabled levels: Level 1") && isis_ov.contains("L1: 1, L2: 0"),
        "show isis overview must show real L1/L2 state:\n{isis_ov}"
    );

    // `show lacp`: passive-passive reports mismatch; switching r2 to active brings up Collecting distributing
    let (_, lacp_pp) = op(&mut topo, &mut engine, r1, "show lacp interfaces");
    assert!(
        lacp_pp.contains("Detached (passive-passive mismatch)"),
        "passive-passive must report mismatch:\n{lacp_pp}"
    );
    cfg_commit(
        &mut topo,
        &mut engine,
        r2,
        &[
            "delete interfaces ae0 aggregated-ether-options lacp passive",
            "set interfaces ae0 aggregated-ether-options lacp active",
        ],
    );
    let (_, lacp_up) = op(&mut topo, &mut engine, r1, "show lacp interfaces");
    assert!(
        lacp_up.contains("Collecting distributing"),
        "active-passive LACP must report Collecting distributing:\n{lacp_up}"
    );
}

// =========================================================================
// 17. Round 3 — P0/P1 Prefix Expansion Regression Guard (cli_help.rs)
// =========================================================================

#[test]
fn test_r3_p0_prefix_expansion_never_rewrites_short_user_names() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let sw = topo.add_device(DeviceKind::L3Switch, [0.0, 0.0]);
    let srx = topo.add_device(DeviceKind::Srx, [100.0, 0.0]);

    // 1. Existing VLAN `sales` (id 10): `set vlans s vlan-id 20` MUST create distinct VLAN `s`
    //    and leave `sales` untouched at id 10! And `vlan members a` MUST stay `a` (NOT `all`)!
    cfg_commit(
        &mut topo,
        &mut engine,
        sw,
        &[
            "set vlans sales vlan-id 10",
            "set vlans a vlan-id 30",
        ],
    );
    cfg_commit(
        &mut topo,
        &mut engine,
        sw,
        &[
            "set vlans s vlan-id 20",
            "set interfaces ge-0/0/0 unit 0 family ethernet-switching interface-mode access",
            "set interfaces ge-0/0/0 unit 0 family ethernet-switching vlan members a",
            // Genuine schema keyword abbreviations still expand cleanly
            "set int ge-0/0/1 desc UPLINK-ABBREV",
        ],
    );
    let sw_dev = &topo.devices[&sw];
    assert_eq!(
        sw_dev.vlans.get(&10).map(|v| v.name.as_str()),
        Some("sales"),
        "existing VLAN 'sales' at id 10 must remain untouched: {:?}",
        sw_dev.vlans
    );
    assert_eq!(
        sw_dev.vlans.get(&20).map(|v| v.name.as_str()),
        Some("s"),
        "short VLAN name 's' must be created distinctly at id 20: {:?}",
        sw_dev.vlans
    );
    let (_, cfg_set) = op(&mut topo, &mut engine, sw, "show configuration | display set");
    assert!(
        cfg_set.contains("set interfaces ge-0/0/0 unit 0 family ethernet-switching vlan members a"),
        "vlan members 'a' must NOT be rewritten to 'all':\n{cfg_set}"
    );
    assert!(
        !cfg_set.contains("vlan members all"),
        "must not silently rewrite 'a' to 'all':\n{cfg_set}"
    );
    assert!(
        cfg_set.contains("set interfaces ge-0/0/1 description UPLINK-ABBREV"),
        "genuine keyword abbreviation 'int ... desc' must still expand:\n{cfg_set}"
    );

    // 2. SRX: short application/address/address-set names MUST NOT rewrite to `any` or existing entities!
    cfg_commit(
        &mut topo,
        &mut engine,
        srx,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.0.1.1/24",
            "set security address-book global address a 10.0.0.10/32",
            "set security address-book global address-set servers address a",
            "set security address-book global address-set s address a",
            "set applications application a protocol tcp destination-port 8080",
            "set security zones security-zone trust interfaces ge-0/0/0.0",
            "set security zones security-zone untrust interfaces ge-0/0/1.0",
            "set security policies from-zone trust to-zone untrust policy p1 match source-address a destination-address any application a",
            "set security policies from-zone trust to-zone untrust policy p1 then permit",
            // Genuine abbreviated OSPF path still expands cleanly (`os` is now ambiguous with `ospf3`)
            "set prot ospf ar 0 int ge-0/0/0.0",
        ],
    );
    let (_, srx_set) = op(&mut topo, &mut engine, srx, "show configuration | display set");
    assert!(
        srx_set.contains("policy p1 match application a"),
        "short application 'a' must stay 'a' (NOT 'any'):\n{srx_set}"
    );
    assert!(
        srx_set.contains("policy p1 match source-address a"),
        "short source-address 'a' must stay 'a' (NOT 'any'):\n{srx_set}"
    );
    assert!(
        srx_set.contains("address-set s address a") && srx_set.contains("address-set servers address a"),
        "short address-set 's' must stay distinct from 'servers':\n{srx_set}"
    );
    assert!(
        srx_set.contains("set protocols ospf area 0 interface ge-0/0/0.0"),
        "genuine abbreviated 'prot os ar 0 int' must still expand:\n{srx_set}"
    );
}

// =========================================================================
// 18. Round 3 — live_14b Schema Gaps, Stage 2 SRX Schema & ConfigTree Polish
// =========================================================================

#[test]
fn test_r3_live14b_schema_and_config_tree_polish() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let sw = topo.add_device(DeviceKind::L3Switch, [0.0, 0.0]);
    let r1 = topo.add_device(DeviceKind::Router, [100.0, 0.0]);
    let srx = topo.add_device(DeviceKind::Srx, [200.0, 0.0]);

    // 1. PoE maximum-power / priority / telemetries + irb unit apply-groups skip
    cfg_commit(
        &mut topo,
        &mut engine,
        sw,
        &[
            "set groups IRB-DESC interfaces irb unit <*> description GROUP-SVI",
            "set vlans V10 vlan-id 10 l3-interface irb.10",
            "set interfaces irb unit apply-groups IRB-DESC",
            "set interfaces irb unit 10 family inet address 10.10.10.1/24",
            "set poe interface ge-0/0/0 maximum-power 30.0",
            "set poe interface ge-0/0/0 priority high",
            "set poe interface ge-0/0/0 telemetries",
        ],
    );
    assert!(
        !topo.devices[&sw].interfaces.contains_key("irb.apply-groups"),
        "irb unit parser must skip apply-groups metadata key: {:?}",
        topo.devices[&sw].interfaces.keys().collect::<Vec<_>>()
    );
    assert!(topo.devices[&sw].interfaces.contains_key("irb.10"));

    // 2. Single-line compound OSPF stub in BOTH orders + render_omit inactive + display json @inactive
    cfg_commit(
        &mut topo,
        &mut engine,
        r1,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.1.1/24",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.0.2.1/24",
            "set interfaces ge-0/0/2 description SECRET-INACTIVE-DESC",
            "set protocols ospf area 1 stub no-summaries default-metric 5",
            "set protocols ospf area 1 interface ge-0/0/0.0",
            "set protocols ospf area 2 stub default-metric 7 no-summaries",
            "set protocols ospf area 2 interface ge-0/0/1.0",
            "deactivate interfaces ge-0/0/2",
        ],
    );
    let (_, r1_set) = op(&mut topo, &mut engine, r1, "show configuration | display set");
    assert!(
        r1_set.contains("set protocols ospf area 1 stub no-summaries")
            && r1_set.contains("set protocols ospf area 1 stub default-metric 5")
            && r1_set.contains("set protocols ospf area 2 stub no-summaries")
            && r1_set.contains("set protocols ospf area 2 stub default-metric 7"),
        "both orders of compound ospf stub must split cleanly:\n{r1_set}"
    );
    let (_, r1_omit) = op(&mut topo, &mut engine, r1, "show configuration | display omit");
    assert!(
        r1_omit.contains("inactive: ge-0/0/2 { /* OMITTED */ }")
            && !r1_omit.contains("SECRET-INACTIVE-DESC"),
        "display omit must omit inactive: subtree body:\n{r1_omit}"
    );
    let (_, r1_json) = op(&mut topo, &mut engine, r1, "show configuration | display json");
    assert!(
        r1_json.contains("\"@inactive\": true") && r1_json.contains("\"ge-0/0/2\""),
        "display json must preserve container @inactive:\n{r1_json}"
    );

    // 3. Stage 2 SRX schema: alg, functional-zone management, junos-host, permit tunnel, range/wildcard address-book
    cfg_commit(
        &mut topo,
        &mut engine,
        srx,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.1.0.1/24",
            "set interfaces ge-0/0/1 unit 0 family inet address 203.0.113.1/30",
            "set interfaces ge-0/0/7 unit 0 family inet address 192.168.100.1/24",
            "set security alg ftp disable",
            "set security zones functional-zone management interfaces ge-0/0/7.0 host-inbound-traffic system-services ssh",
            "set security zones security-zone trust interfaces ge-0/0/0.0",
            "set security zones security-zone untrust interfaces ge-0/0/1.0",
            "set security address-book global address RNG1 range-address 10.1.0.10 to 10.1.0.20",
            "set security address-book global address WC1 wildcard-address 10.1.0.0/255.255.0.255",
            "set security policies from-zone trust to-zone junos-host policy P-HOST match source-address any destination-address any application junos-ssh",
            "set security policies from-zone trust to-zone junos-host policy P-HOST then permit",
            "set security policies from-zone trust to-zone untrust policy P-VPN-OUT match source-address any destination-address any application any",
            "set security policies from-zone trust to-zone untrust policy P-VPN-OUT then permit tunnel ipsec-vpn VPN1 pair-policy P-VPN-IN",
        ],
    );
    let (_, srx_set) = op(&mut topo, &mut engine, srx, "show configuration | display set");
    assert!(srx_set.contains("set security alg ftp disable"), "{srx_set}");
    assert!(
        srx_set.contains("set security zones functional-zone management interfaces ge-0/0/7.0"),
        "{srx_set}"
    );
    assert!(
        srx_set.contains("to-zone junos-host policy P-HOST"),
        "{srx_set}"
    );
    assert!(
        srx_set.contains("then permit tunnel ipsec-vpn VPN1")
            && srx_set.contains("then permit tunnel pair-policy P-VPN-IN"),
        "{srx_set}"
    );
    assert!(
        srx_set.contains("range-address 10.1.0.10 to 10.1.0.20")
            && srx_set.contains("wildcard-address 10.1.0.0/255.255.0.255"),
        "{srx_set}"
    );
}

// =========================================================================
// 19. Round 3 — Restrict [edit security] to SRX & Stop Router SRX300 Masquerade
// =========================================================================

#[test]
fn test_r3_restrict_security_to_srx_only_and_stop_router_masquerade() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let rtr = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    let l2 = topo.add_device(DeviceKind::L2Switch, [100.0, 0.0]);
    let l3 = topo.add_device(DeviceKind::L3Switch, [200.0, 0.0]);
    let srx = topo.add_device(DeviceKind::Srx, [300.0, 0.0]);

    for (label, dev_id) in [("Router", rtr), ("L2Switch", l2), ("L3Switch", l3)] {
        let mut sess = CliSession::default();
        assert!(!execute_cli_line(&mut topo, &mut engine, dev_id, &mut sess, "configure").is_error);
        let edit_err = execute_cli_line(&mut topo, &mut engine, dev_id, &mut sess, "edit security");
        assert!(
            edit_err.is_error,
            "{label} must reject 'edit security': {}",
            edit_err.text
        );
        let _ = execute_cli_line(
            &mut topo,
            &mut engine,
            dev_id,
            &mut sess,
            "set security zones security-zone trust interfaces ge-0/0/0.0",
        );
        let commit_err = execute_cli_line(&mut topo, &mut engine, dev_id, &mut sess, "commit");
        assert!(
            commit_err.is_error && commit_err.text.contains("not supported"),
            "{label} must reject committing [edit security]: {}",
            commit_err.text
        );
        let _ = execute_cli_line(&mut topo, &mut engine, dev_id, &mut sess, "rollback 0");
        let _ = execute_cli_line(&mut topo, &mut engine, dev_id, &mut sess, "exit");

        assert!(op(&mut topo, &mut engine, dev_id, "show security zones").0, "{label} must reject show security");
        assert!(op(&mut topo, &mut engine, dev_id, "clear security flow session").0, "{label} must reject clear security");
        assert!(op(&mut topo, &mut engine, dev_id, "request security ike re-initiate").0, "{label} must reject request security");
    }

    // Router never masquerades as SRX300 in show version / hardware
    let (_, rtr_ver) = op(&mut topo, &mut engine, rtr, "show version");
    assert!(
        rtr_ver.contains("vMX-Lite") && !rtr_ver.contains("SRX300"),
        "Router must never masquerade as SRX300:\n{rtr_ver}"
    );
    // SRX allows [edit security] and reports SRX300
    let (_, srx_ver) = op(&mut topo, &mut engine, srx, "show version");
    assert!(srx_ver.contains("SRX300"), "{srx_ver}");
    cfg_commit(
        &mut topo,
        &mut engine,
        srx,
        &["set security zones security-zone trust interfaces ge-0/0/0.0"],
    );
    assert!(!op(&mut topo, &mut engine, srx, "show security zones").0);
}

// =========================================================================
// 20. Round 3 — Fixed show Outputs: flow status, mpls lsp, ipsec sa, nat, firewall log
// =========================================================================

#[test]
fn test_r3_show_security_flow_nat_ipsec_firewall_log_and_mpls_lsp() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();

    // A. `show security flow status` & `show security policies` on 0-zone & explicit packet-mode SRX
    let srx = topo.add_device(DeviceKind::Srx, [0.0, 0.0]);
    let (_, fs0) = op(&mut topo, &mut engine, srx, "show security flow status");
    assert!(
        fs0.contains("Inet forwarding mode: Flow based")
            && fs0.contains("Inet6 forwarding mode: Flow based"),
        "0-zone SRX must report Flow based for both Inet and Inet6:\n{fs0}"
    );
    let (_, sp0) = op(&mut topo, &mut engine, srx, "show security policies");
    assert!(
        sp0.contains("Flow based") && !sp0.contains("packet-mode"),
        "0-zone SRX show security policies must not claim packet-mode:\n{sp0}"
    );
    cfg_commit(
        &mut topo,
        &mut engine,
        srx,
        &["set security forwarding-options family inet mode packet-based"],
    );
    let (_, fs_v4pkt) = op(&mut topo, &mut engine, srx, "show security flow status");
    assert!(
        fs_v4pkt.contains("Inet forwarding mode: Packet based")
            && fs_v4pkt.contains("Inet6 forwarding mode: Flow based"),
        "explicit inet packet-based must report Packet based for Inet and Flow based for Inet6:\n{fs_v4pkt}"
    );

    // B. `show mpls lsp` NEVER fakes Up when no active RSVP-TE LSP exists
    let r1 = topo.add_device(DeviceKind::Router, [100.0, 0.0]);
    cfg_commit(
        &mut topo,
        &mut engine,
        r1,
        &[
            "set routing-options router-id 10.255.0.1",
            "set protocols mpls label-switched-path R1-TO-R2 to 10.255.0.2",
        ],
    );
    let (_, mpls_lsp) = op(&mut topo, &mut engine, r1, "show mpls lsp");
    assert!(
        mpls_lsp.contains("Dn")
            && mpls_lsp.contains("0 Up, 1 Down")
            && !mpls_lsp.contains("Up        R1-TO-R2"),
        "show mpls lsp must show Dn and 0 Up, 1 Down without RSVP signaling:\n{mpls_lsp}"
    );

    // C. `show security ipsec security-associations`: real proposal-set algorithms & deterministic FNV-1a SPI
    let srx_a = topo.add_device(DeviceKind::Srx, [200.0, 0.0]);
    let srx_b = topo.add_device(DeviceKind::Srx, [300.0, 0.0]);
    let _ = topo.connect(srx_a, "ge-0/0/0", srx_b, "ge-0/0/0");
    for (dev_id, my_ip, peer_ip, vpn_name) in [
        (srx_a, "203.0.113.1/30", "203.0.113.2", "VPN-STD"),
        (srx_b, "203.0.113.2/30", "203.0.113.1", "VPN-STD"),
    ] {
        cfg_commit(
            &mut topo,
            &mut engine,
            dev_id,
            &[
                &format!("set interfaces ge-0/0/0 unit 0 family inet address {my_ip}"),
                "set interfaces st0 unit 0 family inet address 169.254.1.1/30",
                "set security zones security-zone untrust interfaces ge-0/0/0.0 host-inbound-traffic system-services ike",
                "set security zones security-zone vpn interfaces st0.0",
                "set security ike policy P1-POL mode main",
                "set security ike policy P1-POL proposal-set standard",
                "set security ike policy P1-POL pre-shared-key ascii-text secret",
                "set security ike gateway GW1 ike-policy P1-POL",
                &format!("set security ike gateway GW1 address {peer_ip}"),
                "set security ike gateway GW1 external-interface ge-0/0/0.0",
                "set security ipsec policy P2-POL proposal-set standard",
                &format!("set security ipsec vpn {vpn_name} bind-interface st0.0"),
                &format!("set security ipsec vpn {vpn_name} ike gateway GW1"),
                &format!("set security ipsec vpn {vpn_name} ike ipsec-policy P2-POL"),
            ],
        );
    }
    let (_, sa_out) = op(
        &mut topo,
        &mut engine,
        srx_a,
        "show security ipsec security-associations",
    );
    // Compute expected FNV-1a SPI for "VPN-STD"
    let mut h: u32 = 0x811c_9dc5;
    for &b in b"VPN-STD" {
        h ^= u32::from(b);
        h = h.wrapping_mul(0x0100_0193);
    }
    let exp_out_spi = format!("0x{:08x}", 0x8000_0000 | (h & 0x7fff_ffff));
    let exp_in_spi = format!("0x{:08x}", 0x4000_0000 | (h & 0x3fff_ffff));
    assert!(
        sa_out.contains("ESP:aes-256/sha256")
            && !sa_out.contains("ESP:aes-128/sha256")
            && sa_out.contains(&exp_out_spi)
            && sa_out.contains(&exp_in_spi),
        "IPsec SA must show negotiated standard aes-256/sha256 and deterministic FNV-1a out/in SPIs:\n{sa_out}"
    );

    // D. `show security nat` pool usage + `show firewall log` real entries
    let pc_in = topo.add_device(DeviceKind::Pc, [0.0, 200.0]);
    let srx_nat = topo.add_device(DeviceKind::Srx, [100.0, 200.0]);
    let pc_out = topo.add_device(DeviceKind::Pc, [200.0, 200.0]);
    let _ = topo.connect(pc_in, "eth0", srx_nat, "ge-0/0/0");
    let _ = topo.connect(srx_nat, "ge-0/0/1", pc_out, "eth0");
    if let Some(h) = topo.devices.get_mut(&pc_in).and_then(|d| d.host.as_mut()) {
        h.eth0_ip = "10.0.1.10/24".parse().ok();
        h.gateway = "10.0.1.1".parse().ok();
    }
    junos_core::HostState::apply_to_device_interfaces(topo.devices.get_mut(&pc_in).unwrap());
    if let Some(h) = topo.devices.get_mut(&pc_out).and_then(|d| d.host.as_mut()) {
        h.eth0_ip = "203.0.113.50/24".parse().ok();
        h.gateway = "203.0.113.1".parse().ok();
    }
    junos_core::HostState::apply_to_device_interfaces(topo.devices.get_mut(&pc_out).unwrap());
    cfg_commit(
        &mut topo,
        &mut engine,
        srx_nat,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.1.1/24",
            "set interfaces ge-0/0/0 unit 0 family inet filter input LOG-IN",
            "set interfaces ge-0/0/1 unit 0 family inet address 203.0.113.1/24",
            "set firewall family inet filter LOG-IN term t1 then log",
            "set firewall family inet filter LOG-IN term t1 then accept",
            "set security zones security-zone trust interfaces ge-0/0/0.0",
            "set security zones security-zone untrust interfaces ge-0/0/1.0",
            "set security policies from-zone trust to-zone untrust policy allow-all match source-address any destination-address any application any",
            "set security policies from-zone trust to-zone untrust policy allow-all then permit",
            // Range pool: 203.0.113.200/32 to 203.0.113.205/32 + explicit proxy-arp for pool IPs
            "set security nat proxy-arp interface ge-0/0/1.0 address 203.0.113.200/32 to 203.0.113.205/32",
            "set security nat source pool RANGE-POOL address 203.0.113.200/32 to 203.0.113.205/32",
            "set security nat source rule-set rs1 from zone trust",
            "set security nat source rule-set rs1 to zone untrust",
            "set security nat source rule-set rs1 rule r1 match source-address 10.0.1.0/24",
            "set security nat source rule-set rs1 rule r1 then source-nat pool RANGE-POOL",
        ],
    );
    let ping_res = engine.run_ping(&mut topo, pc_in, "203.0.113.50".parse().unwrap(), 1);
    assert_eq!(ping_res.received, 1, "NAT ping must succeed: {:?}", ping_res.lines);

    let (_, ru) = op(
        &mut topo,
        &mut engine,
        srx_nat,
        "show security nat resource-usage source-pool RANGE-POOL",
    );
    assert!(
        ru.contains("Active NAT sessions: 1") && ru.contains("203.0.113.200/32 to 203.0.113.205"),
        "source-pool resource-usage must report 1 active session in range pool:\n{ru}"
    );
    let (_, sum) = op(&mut topo, &mut engine, srx_nat, "show security nat source summary");
    assert!(
        sum.contains("Total port number usage for port translation pool: 1"),
        "source summary must report non-zero pool usage:\n{sum}"
    );
    let (_, if_ports) = op(
        &mut topo,
        &mut engine,
        srx_nat,
        "show security nat interface-nat-ports",
    );
    assert!(
        if_ports.contains("Active translated sessions: 0"),
        "pool-translated session must NOT be miscounted as interface PAT:\n{if_ports}"
    );
    let (_, fw_log) = op(&mut topo, &mut engine, srx_nat, "show firewall log");
    assert!(
        fw_log.contains("LOG-IN") && fw_log.contains("10.0.1.10"),
        "show firewall log must display real logged filter entries:\n{fw_log}"
    );
}

// =========================================================================
// 21. Round 3 — Fixed show Outputs: arp/ndp multi-VRF, ospf DR/BDR/LSA/route, poe, bgp, vstp
// =========================================================================

#[test]
fn test_r3_show_arp_ndp_ospf_poe_bgp_and_vstp_fidelity() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();

    // A. `show arp` / `show arp no-resolve` & `show ipv6 neighbors` read per-interface caches
    let r_vrf = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    {
        let d = topo.devices.get_mut(&r_vrf).unwrap();
        let ip_overlap: std::net::Ipv4Addr = "10.99.0.10".parse().unwrap();
        d.arp_cache_by_if.insert(
            ("ge-0/0/0.10".into(), ip_overlap),
            junos_core::MacAddr([0x02, 0x00, 0x00, 0x00, 0x00, 0x10]),
        );
        d.arp_cache_by_if.insert(
            ("ge-0/0/0.20".into(), ip_overlap),
            junos_core::MacAddr([0x02, 0x00, 0x00, 0x00, 0x00, 0x20]),
        );
        let ip6_overlap: std::net::Ipv6Addr = "fe80::10".parse().unwrap();
        d.ndp_cache_by_if.insert(
            ("ge-0/0/0.10".into(), ip6_overlap),
            junos_core::MacAddr([0x02, 0x00, 0x00, 0x00, 0x00, 0x10]),
        );
        d.ndp_cache_by_if.insert(
            ("ge-0/0/0.20".into(), ip6_overlap),
            junos_core::MacAddr([0x02, 0x00, 0x00, 0x00, 0x00, 0x20]),
        );
    }
    let (arp_err, arp_out) = op(&mut topo, &mut engine, r_vrf, "show arp no-resolve");
    assert!(!arp_err, "{arp_out}");
    assert!(
        arp_out.contains("ge-0/0/0.10")
            && arp_out.contains("ge-0/0/0.20")
            && arp_out.contains("02:00:00:00:00:10")
            && arp_out.contains("02:00:00:00:00:20"),
        "show arp no-resolve must render overlapping multi-VRF IPs from arp_cache_by_if:\n{arp_out}"
    );
    let (_, ndp_out) = op(&mut topo, &mut engine, r_vrf, "show ipv6 neighbors");
    assert!(
        ndp_out.contains("ge-0/0/0.10") && ndp_out.contains("ge-0/0/0.20"),
        "show ipv6 neighbors must render per-interface entries from ndp_cache_by_if:\n{ndp_out}"
    );

    // B. OSPF real DR/BDR/PtToPt, real neighbor priority, Intra/Inter/Ext1/Ext2 routes & Summary/Extern LSAs
    let r1 = topo.add_device(DeviceKind::Router, [100.0, 0.0]);
    let r2 = topo.add_device(DeviceKind::Router, [200.0, 0.0]);
    let r3 = topo.add_device(DeviceKind::Router, [300.0, 0.0]);
    let _ = topo.connect(r1, "ge-0/0/0", r2, "ge-0/0/0"); // Area 0 broadcast: R1 prio 200 (DR) vs R2 prio 50 (BDR)
    let _ = topo.connect(r2, "ge-0/0/1", r3, "ge-0/0/0"); // Area 1 P2P
    cfg_commit(
        &mut topo,
        &mut engine,
        r1,
        &[
            "set routing-options router-id 1.1.1.1",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.12.1/24",
            "set interfaces lo0 unit 0 family inet address 1.1.1.1/32",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/0.0 priority 200",
            "set protocols ospf area 0.0.0.0 interface lo0.0 passive",
        ],
    );
    cfg_commit(
        &mut topo,
        &mut engine,
        r2,
        &[
            "set routing-options router-id 2.2.2.2",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.12.2/24",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.0.23.1/30",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/0.0 priority 50",
            "set protocols ospf area 0.0.0.1 interface ge-0/0/1.0 interface-type p2p",
        ],
    );
    cfg_commit(
        &mut topo,
        &mut engine,
        r3,
        &[
            "set routing-options router-id 3.3.3.3",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.23.2/30",
            "set interfaces lo0 unit 0 family inet address 3.3.3.3/32",
            "set routing-options static route 172.16.1.0/24 discard",
            "set routing-options static route 172.16.2.0/24 discard",
            "set policy-options policy-statement EXP-EXT term t1 from route-filter 172.16.1.0/24 exact",
            "set policy-options policy-statement EXP-EXT term t1 then external type 1",
            "set policy-options policy-statement EXP-EXT term t1 then accept",
            "set policy-options policy-statement EXP-EXT term t2 from route-filter 172.16.2.0/24 exact",
            "set policy-options policy-statement EXP-EXT term t2 then external type 2",
            "set policy-options policy-statement EXP-EXT term t2 then accept",
            "set protocols ospf export EXP-EXT",
            "set protocols ospf area 0.0.0.1 interface ge-0/0/0.0 interface-type p2p",
            "set protocols ospf area 0.0.0.1 interface lo0.0 passive",
        ],
    );
    let (_, r1_oif) = op(&mut topo, &mut engine, r1, "show ospf interface");
    let (_, r2_oif) = op(&mut topo, &mut engine, r2, "show ospf interface");
    assert!(r1_oif.contains("ge-0/0/0.0") && r1_oif.contains("DR"), "{r1_oif}");
    assert!(
        r2_oif.contains("ge-0/0/0.0") && r2_oif.contains("BDR") && r2_oif.contains("PtToPt"),
        "R2 (prio 50) must be BDR on broadcast link and PtToPt on p2p link:\n{r2_oif}"
    );
    let (_, r1_onbr) = op(&mut topo, &mut engine, r1, "show ospf neighbor");
    assert!(
        r1_onbr.contains("2.2.2.2") && r1_onbr.contains(" 50 "),
        "R1 show ospf neighbor must report R2's actual priority 50 (not local 200):\n{r1_onbr}"
    );
    let (_, r1_ort) = op(&mut topo, &mut engine, r1, "show ospf route");
    assert!(
        r1_ort.contains("3.3.3.3/32")
            && r1_ort.contains("Inter")
            && r1_ort.contains("172.16.1.0/24")
            && r1_ort.contains("Ext1")
            && r1_ort.contains("172.16.2.0/24")
            && r1_ort.contains("Ext2"),
        "show ospf route must accurately show Inter, Ext1, and Ext2:\n{r1_ort}"
    );
    let (_, r1_odb) = op(&mut topo, &mut engine, r1, "show ospf database");
    assert!(
        r1_odb.contains("Router")
            && r1_odb.contains("Network")
            && r1_odb.contains("Summary")
            && r1_odb.contains("Extern"),
        "show ospf database must include Router, Network, Summary, and Extern LSAs:\n{r1_odb}"
    );

    // C. `show poe interface` & `show poe controller` reflect real connected AP + disabled + searching
    let sw_poe = topo.add_device(DeviceKind::L2Switch, [0.0, 200.0]);
    let ap = topo.add_device(DeviceKind::WirelessAp, [100.0, 200.0]);
    topo.connect(sw_poe, "ge-0/0/0", ap, "ge-0/0/0").unwrap();
    cfg_commit(
        &mut topo,
        &mut engine,
        sw_poe,
        &[
            "set poe interface ge-0/0/0 maximum-power 30.0",
            "set poe interface ge-0/0/0 priority high",
            "set poe interface ge-0/0/1 disable",
        ],
    );
    let (_, poe_if) = op(&mut topo, &mut engine, sw_poe, "show poe interface");
    assert!(
        poe_if.contains("ge-0/0/0")
            && poe_if.contains("ON")
            && poe_if.contains("30.0W")
            && poe_if.contains("High")
            && poe_if.contains("15.4W")
            && poe_if.contains("Disabled")
            && poe_if.contains("Searching"),
        "show poe interface must show ON/15.4W for connected AP, Disabled, and Searching:\n{poe_if}"
    );
    let (_, poe_ctl) = op(&mut topo, &mut engine, sw_poe, "show poe controller");
    assert!(
        poe_ctl.contains("15.40W"),
        "show poe controller must sum real power draw:\n{poe_ctl}"
    );

    // D. `show bgp summary`: real received/active counts, no hardcoded `00:05:00` or dummy `10/10`
    let b1 = topo.add_device(DeviceKind::Router, [200.0, 200.0]);
    let b2 = topo.add_device(DeviceKind::Router, [300.0, 200.0]);
    let _ = topo.connect(b1, "ge-0/0/0", b2, "ge-0/0/0");
    cfg_commit(
        &mut topo,
        &mut engine,
        b1,
        &[
            "set routing-options autonomous-system 65001",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.1.1.1/30",
            "set protocols bgp group EBGP type external",
            "set protocols bgp group EBGP peer-as 65002",
            "set protocols bgp group EBGP neighbor 10.1.1.2",
        ],
    );
    cfg_commit(
        &mut topo,
        &mut engine,
        b2,
        &[
            "set routing-options autonomous-system 65002",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.1.1.2/30",
            "set routing-options static route 198.18.1.0/24 discard",
            "set policy-options policy-statement ADV term 1 from protocol static",
            "set policy-options policy-statement ADV term 1 then accept",
            "set protocols bgp group EBGP type external",
            "set protocols bgp group EBGP export ADV",
            "set protocols bgp group EBGP peer-as 65001",
            "set protocols bgp group EBGP neighbor 10.1.1.1",
        ],
    );
    let (_, bgp_sum) = op(&mut topo, &mut engine, b1, "show bgp summary");
    assert!(
        bgp_sum.contains("Establ (1 pfx)")
            && bgp_sum.contains("act:1/rcv:1")
            && !bgp_sum.contains("00:05:00")
            && !bgp_sum.contains("10      10"),
        "show bgp summary must show real active/received prefixes without dummy 10/10 or 00:05:00:\n{bgp_sum}"
    );

    // E. `show spanning-tree bridge` & `statistics` for per-VLAN VSTP
    let v1 = topo.add_device(DeviceKind::L2Switch, [0.0, 350.0]);
    let v2 = topo.add_device(DeviceKind::L2Switch, [100.0, 350.0]);
    let _ = topo.connect(v1, "ge-0/0/0", v2, "ge-0/0/0");
    for (sw_id, p10, p20) in [(v1, "4k", "32k"), (v2, "32k", "4k")] {
        cfg_commit(
            &mut topo,
            &mut engine,
            sw_id,
            &[
                "set vlans V10 vlan-id 10",
                "set vlans V20 vlan-id 20",
                "set interfaces ge-0/0/0 unit 0 family ethernet-switching interface-mode trunk",
                "set interfaces ge-0/0/0 unit 0 family ethernet-switching vlan members [ V10 V20 ]",
                "set protocols rstp disable",
                &format!("set protocols vstp vlan 10 bridge-priority {p10}"),
                &format!("set protocols vstp vlan 20 bridge-priority {p20}"),
            ],
        );
    }
    let (_, stp_br) = op(&mut topo, &mut engine, v1, "show spanning-tree bridge");
    assert!(
        stp_br.contains("STP bridge parameters for VLAN 10")
            && stp_br.contains("STP bridge parameters for VLAN 20"),
        "VSTP show spanning-tree bridge must show per-VLAN bridge sections:\n{stp_br}"
    );
    let (_, stp_st) = op(&mut topo, &mut engine, v1, "show spanning-tree statistics");
    assert!(
        stp_st.contains("ge-0/0/0.0") && !stp_st.contains(" 12 "),
        "show spanning-tree statistics must reflect real BPDU role counts, not hardcoded 12:\n{stp_st}"
    );
}

// =========================================================================
// 22. Round 3 — Stage 2 CLI: ssh/telnet, ping/traceroute options, chained pipes, apropos, 4 new shows
// =========================================================================

#[test]
fn test_r3_stage2_ssh_telnet_ping_traceroute_pipes_apropos_and_4_show_commands() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    let r2 = topo.add_device(DeviceKind::Router, [100.0, 0.0]);
    let srx = topo.add_device(DeviceKind::Srx, [200.0, 0.0]);
    let _ = topo.connect(r1, "ge-0/0/0", r2, "ge-0/0/0");
    let _ = topo.connect(r2, "ge-0/0/1", srx, "ge-0/0/0");

    cfg_commit(
        &mut topo,
        &mut engine,
        r1,
        &[
            "set system host-name R1-CLI",
            "set routing-options autonomous-system 65001",
            "set groups COMMON interfaces <*> description GROUP-INHERITED",
            "set interfaces apply-groups COMMON",
            "set interfaces ge-0/0/0 mtu 1400",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.12.1/30",
            "set routing-options static route 10.0.23.0/30 next-hop 10.0.12.2",
        ],
    );
    cfg_commit(
        &mut topo,
        &mut engine,
        r2,
        &[
            "set system host-name R2-REMOTE",
            "set routing-options autonomous-system 65002",
            "set system services ssh root-login deny",
            "set system services telnet",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.12.2/30",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.0.23.1/30",
        ],
    );
    cfg_commit(
        &mut topo,
        &mut engine,
        srx,
        &[
            "set system host-name SRX-STAGE2",
            "set system services ssh",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.23.2/30",
            "set routing-options static route 10.0.12.0/30 next-hop 10.0.23.1",
            "set security zones security-zone untrust interfaces ge-0/0/0.0 host-inbound-traffic system-services ping",
            "set security address-book global address WEB-SRV 10.10.10.10/32",
            "set security address-book global address RNG-SRV range-address 10.10.20.1 to 10.10.20.5",
            "set security address-book global address-set ALL-WEB address WEB-SRV",
            "set security alg ftp disable",
            "set security nat proxy-arp interface ge-0/0/0.0 address 203.0.113.10/32 to 203.0.113.15/32",
            "set applications application CUSTOM-8443 protocol tcp destination-port 8443",
            "set applications application-set WEB-APPS application CUSTOM-8443",
        ],
    );

    // 1. Operational `ssh` & `telnet`: connect check, remote one-shot cmd, root-login deny, SRX host-inbound denial
    let (ssh_err, ssh_ok) = op(&mut topo, &mut engine, r1, "ssh admin@10.0.12.2");
    assert!(!ssh_err && ssh_ok.contains("R2-REMOTE"), "ssh must connect:\n{ssh_ok}");
    let (ssh_cmd_err, ssh_cmd_out) = op(&mut topo, &mut engine, r1, "ssh admin@10.0.12.2 \"show version\"");
    assert!(
        !ssh_cmd_err && ssh_cmd_out.contains("Hostname: R2-REMOTE"),
        "one-shot remote ssh command must execute on target:\n{ssh_cmd_out}"
    );
    let (ssh_root_err, ssh_root_out) = op(&mut topo, &mut engine, r1, "ssh root@10.0.12.2");
    assert!(
        ssh_root_err && ssh_root_out.contains("root-login"),
        "ssh root@ must fail when root-login deny is configured:\n{ssh_root_out}"
    );
    let (tel_err, tel_ok) = op(&mut topo, &mut engine, r1, "telnet 10.0.12.2");
    assert!(!tel_err && tel_ok.contains("Connected to R2-REMOTE"), "{tel_ok}");
    // SRX untrust zone only allows `ping`, NOT `ssh` -> SSH to SRX must be refused/timed out
    let (srx_ssh_err, srx_ssh_out) = op(&mut topo, &mut engine, r1, "ssh admin@10.0.23.2");
    assert!(
        srx_ssh_err,
        "SRX without host-inbound-traffic ssh must block ssh:\n{srx_ssh_out}"
    );

    // 2. Advanced `ping` & `traceroute` options
    let (df_err, df_out) = op(
        &mut topo,
        &mut engine,
        r1,
        "ping 10.0.12.2 count 1 size 1400 do-not-fragment",
    );
    assert!(
        !df_err && df_out.contains("Message too long") && df_out.contains("100% packet loss"),
        "ping do-not-fragment exceeding ge-0/0/0 MTU 1400 must fail:\n{df_out}"
    );
    let (p_opts_err, p_opts_out) = op(
        &mut topo,
        &mut engine,
        r1,
        "ping 10.0.12.2 count 1 size 100 do-not-fragment interface ge-0/0/0 tos 46 wait 2 bypass-routing",
    );
    assert!(
        !p_opts_err && p_opts_out.contains("1 packets received"),
        "ping with valid advanced options must succeed:\n{p_opts_out}"
    );
    let (tr_err, tr_out) = op(
        &mut topo,
        &mut engine,
        r1,
        "traceroute 10.0.23.2 as-number-lookup interface ge-0/0/0 tos 16 wait 2",
    );
    assert!(
        !tr_err && tr_out.contains("[AS 65002]"),
        "traceroute as-number-lookup must annotate AS 65002:\n{tr_out}"
    );
    let (tr_byp_ok_err, tr_byp_ok_out) = op(
        &mut topo,
        &mut engine,
        r1,
        "traceroute 10.0.12.2 interface ge-0/0/0 bypass-routing",
    );
    assert!(
        !tr_byp_ok_err && tr_byp_ok_out.contains("10.0.12.2"),
        "traceroute bypass-routing to directly connected neighbor must succeed:\n{tr_byp_ok_out}"
    );
    let (tr_byp_fail_err, tr_byp_fail_out) = op(
        &mut topo,
        &mut engine,
        r1,
        "traceroute 10.0.23.2 interface ge-0/0/0 bypass-routing",
    );
    assert!(
        !tr_byp_fail_err
            && !tr_byp_fail_out.contains("10.0.12.2")
            && tr_byp_fail_out
                .lines()
                .skip(1)
                .filter(|l| !l.trim().is_empty())
                .all(|l| l.contains("* * *")),
        "traceroute bypass-routing to non-direct 2-hop target must NOT follow routing table:\n{tr_byp_fail_out}"
    );

    // 3. Chained pipes (`| display inheritance | display set`, `| display inheritance no-comments`, `| refresh`) & `help apropos`
    let (inh_set_err, inh_set_out) = op(
        &mut topo,
        &mut engine,
        r1,
        "show configuration | display inheritance | display set",
    );
    assert!(
        !inh_set_err
            && inh_set_out.contains("set interfaces ge-0/0/0 description GROUP-INHERITED"),
        "chained | display inheritance | display set must emit inherited set lines:\n{inh_set_out}"
    );
    let (inh_nc_err, inh_nc_out) = op(
        &mut topo,
        &mut engine,
        r1,
        "show configuration | display inheritance no-comments",
    );
    assert!(
        !inh_nc_err
            && inh_nc_out.contains("GROUP-INHERITED")
            && !inh_nc_out.contains("## inherited from group"),
        "| display inheritance no-comments must expand without inheritance comments:\n{inh_nc_out}"
    );
    let (ref_err, ref_out) = op(&mut topo, &mut engine, r1, "show interfaces terse | refresh 5");
    assert!(
        !ref_err && ref_out.contains("refreshed at") && ref_out.contains("interval 5s") && ref_out.contains("ge-0/0/0"),
        "| refresh 5 must render snapshot refresh header + output:\n{ref_out}"
    );
    let (ap_err, ap_out) = op(&mut topo, &mut engine, srx, "help apropos proxy-arp");
    assert!(
        !ap_err && ap_out.contains("show security nat proxy-arp"),
        "help apropos must scan live CLI help tables:\n{ap_out}"
    );
    let (_, ap_alg) = op(&mut topo, &mut engine, srx, "help apropos alg");
    assert!(ap_alg.contains("show security alg"), "{ap_alg}");

    // 4. 4 new `show security` / `show applications` commands
    let (ab_err, ab_out) = op(&mut topo, &mut engine, srx, "show security address-book");
    assert!(
        !ab_err
            && ab_out.contains("WEB-SRV")
            && ab_out.contains("10.10.10.10/32")
            && ab_out.contains("RNG-SRV")
            && ab_out.contains("ALL-WEB"),
        "show security address-book output:\n{ab_out}"
    );
    let (alg_err, alg_out) = op(&mut topo, &mut engine, srx, "show security alg status");
    assert!(
        !alg_err && alg_out.contains("FTP") && alg_out.contains("Disabled") && alg_out.contains("DNS") && alg_out.contains("Enabled"),
        "show security alg status output:\n{alg_out}"
    );
    let (pa_err, pa_out) = op(&mut topo, &mut engine, srx, "show security nat proxy-arp");
    assert!(
        !pa_err && pa_out.contains("ge-0/0/0.0") && pa_out.contains("203.0.113.10/32 to 203.0.113.15/32"),
        "show security nat proxy-arp output:\n{pa_out}"
    );
    let (app_err, app_out) = op(&mut topo, &mut engine, srx, "show applications");
    assert!(
        !app_err
            && app_out.contains("junos-bgp")
            && app_out.contains("junos-ike")
            && app_out.contains("junos-http")
            && app_out.contains("CUSTOM-8443")
            && app_out.contains("WEB-APPS"),
        "show applications output:\n{app_out}"
    );
}

#[test]
fn test_r3_audit_cli_firewall_from_dscp_and_icmp_code_except() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    cfg_commit(
        &mut topo,
        &mut engine,
        r1,
        &[
            "set firewall family inet filter F-EXC term t1 from dscp ef except",
            "set firewall family inet filter F-EXC term t1 then discard",
            "set firewall family inet filter F-EXC term t2 from icmp-code fragmentation-needed except",
            "set firewall family inet filter F-EXC term t2 then accept",
        ],
    );
    let (err, cfg) = op(
        &mut topo,
        &mut engine,
        r1,
        "show configuration firewall | display set",
    );
    assert!(
        !err
            && cfg.contains("from dscp ef except")
            && cfg.contains("from icmp-code fragmentation-needed except"),
        "CLI must accept and persist `from dscp <v> except` and `from icmp-code <v> except`:\n{cfg}"
    );
    let f = topo.devices[&r1]
        .firewall_filters
        .get("F-EXC")
        .expect("F-EXC filter must be compiled");
    assert!(f.terms[0].dscp_except, "term t1 must set dscp_except");
    assert!(
        f.terms[1].icmp_code_except,
        "term t2 must set icmp_code_except"
    );
}

#[test]
fn test_t0_04_cli_applications_icmp6_type_and_code_schema() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let srx = topo.add_device(DeviceKind::Srx, [0.0, 0.0]);

    let mut cfg_sess = CliSession::default();
    let _ = execute_cli_line(&mut topo, &mut engine, srx, &mut cfg_sess, "configure");

    let dev = &topo.devices[&srx];
    let app_opts: Vec<String> =
        junos_core::junos::cli::help_cli(dev, &cfg_sess, "set applications application V6-PING ")
            .into_iter()
            .map(|(k, _)| k)
            .collect();
    assert!(
        app_opts.contains(&"icmp6-type".into()) && app_opts.contains(&"icmp6-code".into()),
        "application help must include icmp6-type and icmp6-code: {app_opts:?}"
    );

    let term_opts: Vec<String> = junos_core::junos::cli::help_cli(
        dev,
        &cfg_sess,
        "set applications application V6-PING term t1 ",
    )
    .into_iter()
    .map(|(k, _)| k)
    .collect();
    assert!(
        term_opts.contains(&"icmp6-type".into()) && term_opts.contains(&"icmp6-code".into()),
        "application term help must include icmp6-type and icmp6-code: {term_opts:?}"
    );

    let icmp6_types: Vec<String> = junos_core::junos::cli::help_cli(
        dev,
        &cfg_sess,
        "set applications application V6-PING icmp6-type ",
    )
    .into_iter()
    .map(|(k, _)| k)
    .collect();
    for expected in [
        "echo-request",
        "echo-reply",
        "destination-unreachable",
        "packet-too-big",
        "time-exceeded",
        "parameter-problem",
        "router-solicitation",
        "router-advertisement",
        "neighbor-solicitation",
        "neighbor-advertisement",
        "redirect",
    ] {
        assert!(
            icmp6_types.contains(&expected.into()),
            "icmp6-type help missing '{expected}': {icmp6_types:?}"
        );
    }

    cfg_commit(
        &mut topo,
        &mut engine,
        srx,
        &[
            "set applications application V6-PING icmp6-type echo-request",
            "set applications application V6-ERR icmp6-type destination-unreachable icmp6-code 0",
            "set applications application V6-MULTI term t1 icmp6-type packet-too-big icmp6-code 0",
            "set applications application V6-MULTI term t2 protocol icmp6 icmp6-type neighbor-solicitation",
        ],
    );
    let (err, cfg) = op(
        &mut topo,
        &mut engine,
        srx,
        "show configuration applications | display set",
    );
    assert!(
        !err
            && cfg.contains("set applications application V6-PING icmp6-type echo-request")
            && cfg.contains("set applications application V6-ERR icmp6-type destination-unreachable")
            && cfg.contains("set applications application V6-ERR icmp6-code 0")
            && cfg.contains("set applications application V6-MULTI term t1 icmp6-type packet-too-big")
            && cfg.contains("set applications application V6-MULTI term t1 icmp6-code 0")
            && cfg.contains("set applications application V6-MULTI term t2 icmp6-type neighbor-solicitation"),
        "ICMPv6 application statements must commit and display cleanly:\n{cfg}"
    );
}

#[test]
fn test_t0_05_cli_ssh_and_telnet_source_and_routing_instance_validation() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    let r2 = topo.add_device(DeviceKind::Router, [100.0, 0.0]);
    topo.connect(r1, "ge-0/0/0", r2, "ge-0/0/0").unwrap();

    cfg_commit(
        &mut topo,
        &mut engine,
        r1,
        &[
            "set system host-name R1-SRC",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.12.1/30",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.99.0.1/30",
            "set routing-instances VRF-A instance-type virtual-router",
            "set routing-instances VRF-A interface ge-0/0/1.0",
        ],
    );
    cfg_commit(
        &mut topo,
        &mut engine,
        r2,
        &[
            "set system host-name R2-DST",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.12.2/30",
            "set system services ssh",
            "set system services telnet",
            "set system login user admin class super-user",
            "set system login user lab class super-user",
        ],
    );

    // 1. Missing or invalid `source` / `routing-instance` must return syntax errors (never fall into remote cmd!)
    for bad_cmd in [
        "ssh 10.0.12.2 source not-an-ip",
        "ssh 10.0.12.2 source",
        "ssh 10.0.12.2 routing-instance",
        "telnet 10.0.12.2 source bad-ip",
        "telnet 10.0.12.2 source",
        "telnet 10.0.12.2 routing-instance",
    ] {
        let (is_err, out) = op(&mut topo, &mut engine, r1, bad_cmd);
        assert!(
            is_err && out.contains("syntax error"),
            "'{bad_cmd}' must return syntax error, got:\n{out}"
        );
    }

    // 2. Unknown routing-instance must return explicit error
    let (ri_err, ri_out) = op(
        &mut topo,
        &mut engine,
        r1,
        "ssh admin@10.0.12.2 routing-instance NO-SUCH-VRF",
    );
    assert!(
        ri_err && ri_out.contains("NO-SUCH-VRF"),
        "unknown routing-instance on ssh must fail:\n{ri_out}"
    );
    let (tri_err, tri_out) = op(
        &mut topo,
        &mut engine,
        r1,
        "telnet 10.0.12.2 routing-instance NO-SUCH-VRF",
    );
    assert!(
        tri_err && tri_out.contains("NO-SUCH-VRF"),
        "unknown routing-instance on telnet must fail:\n{tri_out}"
    );

    // 3. Non-local source IP must fail bind validation
    let (bind_err, bind_out) = op(
        &mut topo,
        &mut engine,
        r1,
        "ssh admin@10.0.12.2 source 192.0.2.99",
    );
    assert!(
        bind_err && bind_out.contains("Can't assign requested address"),
        "non-local source IP on ssh must fail:\n{bind_out}"
    );
    let (tbind_err, tbind_out) = op(
        &mut topo,
        &mut engine,
        r1,
        "telnet 10.0.12.2 source 192.0.2.99",
    );
    assert!(
        tbind_err && tbind_out.contains("Can't assign requested address"),
        "non-local source IP on telnet must fail:\n{tbind_out}"
    );

    // 4. Valid local source IP succeeds for ssh, ssh remote exec, and telnet
    let (ok_err, ok_out) = op(
        &mut topo,
        &mut engine,
        r1,
        "ssh admin@10.0.12.2 source 10.0.12.1",
    );
    assert!(
        !ok_err && ok_out.contains("R2-DST"),
        "ssh with valid source IP must succeed:\n{ok_out}"
    );
    let (cmd_err, cmd_out) = op(
        &mut topo,
        &mut engine,
        r1,
        "ssh admin@10.0.12.2 source 10.0.12.1 \"show version\"",
    );
    assert!(
        !cmd_err && cmd_out.contains("R2-DST"),
        "ssh with valid source IP + remote command must execute:\n{cmd_out}"
    );
    let (tel_err, tel_out) = op(
        &mut topo,
        &mut engine,
        r1,
        "telnet 10.0.12.2 source 10.0.12.1",
    );
    assert!(
        !tel_err && tel_out.contains("Connected to R2-DST"),
        "telnet with valid source IP must succeed:\n{tel_out}"
    );

    // 5. CLI help offers VRF names after `routing-instance` and `<ip-address>` after `source`
    let op_sess = CliSession::default();
    let dev = &topo.devices[&r1];
    let ssh_ri_help: Vec<String> =
        junos_core::junos::cli::help_cli(dev, &op_sess, "ssh 10.0.12.2 routing-instance ")
            .into_iter()
            .map(|(k, _)| k)
            .collect();
    assert!(
        ssh_ri_help.contains(&"VRF-A".into()),
        "ssh routing-instance help must list configured VRF-A: {ssh_ri_help:?}"
    );
    let tel_src_help: Vec<String> =
        junos_core::junos::cli::help_cli(dev, &op_sess, "telnet 10.0.12.2 source ")
            .into_iter()
            .map(|(k, _)| k)
            .collect();
    assert!(
        tel_src_help.contains(&"<ip-address>".into()),
        "telnet source help must offer <ip-address>: {tel_src_help:?}"
    );
}

#[test]
fn test_t0_06_cli_show_ospf_vrf_database_interface_and_dr_bdr_router_id() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let pe1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    let ce1 = topo.add_device(DeviceKind::Router, [100.0, 0.0]);
    topo.connect(pe1, "ge-0/0/0", ce1, "ge-0/0/0").unwrap();

    cfg_commit(
        &mut topo,
        &mut engine,
        pe1,
        &[
            "set system host-name PE1",
            "set routing-options router-id 1.1.1.1",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.10.1.1/24",
            "set routing-instances CUST-A instance-type vrf",
            "set routing-instances CUST-A interface ge-0/0/0.0",
            "set routing-instances CUST-A route-distinguisher 65000:1",
            "set routing-instances CUST-A vrf-target target:65000:1",
            "set routing-instances CUST-A protocols ospf area 0.0.0.0 interface ge-0/0/0.0 priority 200",
            "set routing-instances CUST-A protocols ospf area 0.0.0.0 interface ge-0/0/0.0 dead-interval 60",
        ],
    );
    cfg_commit(
        &mut topo,
        &mut engine,
        ce1,
        &[
            "set system host-name CE1",
            "set routing-options router-id 2.2.2.2",
            "set interfaces lo0 unit 0 family inet address 2.2.2.2/32",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.10.1.2/24",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/0.0 priority 50",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/0.0 dead-interval 60",
            "set protocols ospf area 0.0.0.0 interface lo0.0 passive",
        ],
    );

    // 1. VRF PE `show ospf interface` (default AND explicit `instance CUST-A`) must be non-empty
    //    AND print actual Router IDs (1.1.1.1 / 2.2.2.2), NOT interface IPs (10.10.1.1 / 10.10.1.2)!
    let (if_err, pe_if) = op(&mut topo, &mut engine, pe1, "show ospf interface");
    assert!(
        !if_err
            && pe_if.contains("CUST-A")
            && pe_if.contains("ge-0/0/0.0")
            && pe_if.contains("DR")
            && pe_if.contains("1.1.1.1")
            && pe_if.contains("2.2.2.2")
            && !pe_if.contains("10.10.1.1")
            && !pe_if.contains("10.10.1.2"),
        "VRF PE show ospf interface must show VRF interface with DR/BDR Router IDs (not interface IPs):\n{pe_if}"
    );
    let (if_inst_err, pe_if_inst) = op(
        &mut topo,
        &mut engine,
        pe1,
        "show ospf interface instance CUST-A",
    );
    assert!(
        !if_inst_err
            && pe_if_inst.contains("ge-0/0/0.0")
            && pe_if_inst.contains("1.1.1.1")
            && pe_if_inst.contains("2.2.2.2"),
        "show ospf interface instance CUST-A must show VRF interface:\n{pe_if_inst}"
    );

    // Also verify CE1 (global OSPF) prints DR ID = 1.1.1.1 and BDR ID = 2.2.2.2 (not interface IPs)
    let (ce_if_err, ce_if) = op(&mut topo, &mut engine, ce1, "show ospf interface");
    assert!(
        !ce_if_err
            && ce_if.contains("BDR")
            && ce_if.contains("1.1.1.1")
            && ce_if.contains("2.2.2.2")
            && !ce_if.contains("10.10.1.1")
            && !ce_if.contains("10.10.1.2"),
        "CE1 show ospf interface must print DR/BDR Router IDs (not interface IPs):\n{ce_if}"
    );

    // 2. VRF PE `show ospf database` (default AND explicit `instance CUST-A`) must be non-empty
    let (db_err, pe_db) = op(&mut topo, &mut engine, pe1, "show ospf database");
    assert!(
        !db_err
            && pe_db.contains("CUST-A")
            && pe_db.contains("Router")
            && pe_db.contains("1.1.1.1")
            && pe_db.contains("2.2.2.2"),
        "VRF PE show ospf database must include CUST-A LSAs:\n{pe_db}"
    );
    let (db_inst_err, pe_db_inst) = op(
        &mut topo,
        &mut engine,
        pe1,
        "show ospf database instance CUST-A",
    );
    assert!(
        !db_inst_err
            && pe_db_inst.contains("Router")
            && pe_db_inst.contains("1.1.1.1")
            && pe_db_inst.contains("2.2.2.2"),
        "show ospf database instance CUST-A must show VRF LSDB:\n{pe_db_inst}"
    );

    // 3. VRF `ospf_if_node_for` resolves VRF dead-interval (60, not default 40) in `show ospf neighbor`
    let (nbr_err, pe_nbr) = op(
        &mut topo,
        &mut engine,
        pe1,
        "show ospf neighbor instance CUST-A",
    );
    assert!(
        !nbr_err && pe_nbr.contains("2.2.2.2") && pe_nbr.contains("60"),
        "VRF PE show ospf neighbor instance CUST-A must read VRF dead-interval 60:\n{pe_nbr}"
    );

    // 4. Unknown instance & bogus argument errors
    let (bad_inst_err, bad_inst_out) = op(
        &mut topo,
        &mut engine,
        pe1,
        "show ospf database instance NO-SUCH",
    );
    assert!(
        bad_inst_err && bad_inst_out.contains("NO-SUCH"),
        "unknown instance must fail:\n{bad_inst_out}"
    );
    let (bogus_err, _) = op(&mut topo, &mut engine, pe1, "show ospf neighbor bogus");
    assert!(bogus_err, "show ospf neighbor bogus must remain an error");

    // 5. CLI help offers `instance` and configured VRF name
    let op_sess = CliSession::default();
    let dev = &topo.devices[&pe1];
    let db_help: Vec<String> =
        junos_core::junos::cli::help_cli(dev, &op_sess, "show ospf database ")
            .into_iter()
            .map(|(k, _)| k)
            .collect();
    assert!(
        db_help.contains(&"instance".into()),
        "show ospf database help must offer instance: {db_help:?}"
    );
    let db_inst_help: Vec<String> =
        junos_core::junos::cli::help_cli(dev, &op_sess, "show ospf database instance ")
            .into_iter()
            .map(|(k, _)| k)
            .collect();
    assert!(
        db_inst_help.contains(&"CUST-A".into()),
        "show ospf database instance help must offer CUST-A: {db_inst_help:?}"
    );
}

#[test]
fn test_t0_07_cli_ipsec_sa_arrows_and_router_rejects_st0() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let srx1 = topo.add_device(DeviceKind::Srx, [0.0, 0.0]);
    let srx2 = topo.add_device(DeviceKind::Srx, [100.0, 0.0]);
    let r1 = topo.add_device(DeviceKind::Router, [200.0, 0.0]);
    topo.connect(srx1, "ge-0/0/0", srx2, "ge-0/0/0").unwrap();

    // 1. IPsec SA `<` MUST display Inbound SPI (outbound=false), `>` MUST display Outbound SPI (outbound=true)
    for (dev_id, my_ip, peer_ip, st_ip) in [
        (srx1, "203.0.113.1/30", "203.0.113.2", "169.254.10.1/30"),
        (srx2, "203.0.113.2/30", "203.0.113.1", "169.254.10.2/30"),
    ] {
        cfg_commit(
            &mut topo,
            &mut engine,
            dev_id,
            &[
                &format!("set interfaces ge-0/0/0 unit 0 family inet address {my_ip}"),
                &format!("set interfaces st0 unit 0 family inet address {st_ip}"),
                "set security zones security-zone untrust interfaces ge-0/0/0.0 host-inbound-traffic system-services ike",
                "set security zones security-zone vpn interfaces st0.0",
                "set security ike policy P1 mode main",
                "set security ike policy P1 proposal-set standard",
                "set security ike policy P1 pre-shared-key ascii-text arrow-secret",
                "set security ike gateway GW1 ike-policy P1",
                &format!("set security ike gateway GW1 address {peer_ip}"),
                "set security ike gateway GW1 external-interface ge-0/0/0.0",
                "set security ipsec policy P2 proposal-set standard",
                "set security ipsec vpn VPN-ARROW bind-interface st0.0",
                "set security ipsec vpn VPN-ARROW ike gateway GW1",
                "set security ipsec vpn VPN-ARROW ike ipsec-policy P2",
            ],
        );
    }

    let (sa_err, sa_out) = op(
        &mut topo,
        &mut engine,
        srx1,
        "show security ipsec security-associations",
    );
    assert!(!sa_err, "show security ipsec sa failed:\n{sa_out}");
    let in_spi = junos_core::protocols::security::compute_esp_spi("VPN-ARROW", false);
    let out_spi = junos_core::protocols::security::compute_esp_spi("VPN-ARROW", true);
    assert_ne!(in_spi, out_spi);
    let in_hex = format!("0x{:08x}", in_spi);
    let out_hex = format!("0x{:08x}", out_spi);

    let inbound_line = sa_out
        .lines()
        .find(|l| l.trim_start().starts_with('<'))
        .unwrap_or_else(|| panic!("missing inbound '<' SA line:\n{sa_out}"));
    let outbound_line = sa_out
        .lines()
        .find(|l| l.trim_start().starts_with('>'))
        .unwrap_or_else(|| panic!("missing outbound '>' SA line:\n{sa_out}"));
    assert!(
        inbound_line.contains(&in_hex) && !inbound_line.contains(&out_hex),
        "Junos '<' (Inbound) SA line MUST show in_spi ({in_hex}), NOT out_spi ({out_hex}):\n{inbound_line}"
    );
    assert!(
        outbound_line.contains(&out_hex) && !outbound_line.contains(&in_hex),
        "Junos '>' (Outbound) SA line MUST show out_spi ({out_hex}), NOT in_spi ({in_hex}):\n{outbound_line}"
    );

    // 2. Router MUST NOT offer `st0` in help completions, MUST reject `edit interfaces st0`,
    //    and MUST reject committing `set interfaces st0 unit 0 ...`!
    let mut r_sess = CliSession::default();
    let _ = execute_cli_line(&mut topo, &mut engine, r1, &mut r_sess, "configure");
    let r_if_help: Vec<String> =
        junos_core::junos::cli::help_cli(&topo.devices[&r1], &r_sess, "set interfaces ")
            .into_iter()
            .map(|(k, _)| k)
            .collect();
    assert!(
        !r_if_help.contains(&"st0".into()),
        "Router must not offer 'st0' in `set interfaces ?`: {r_if_help:?}"
    );
    assert!(
        junos_core::junos::cli::help_cli(&topo.devices[&r1], &r_sess, "set interfaces st0 ")
            .is_empty(),
        "Router must not offer sub-options under `set interfaces st0 ?`"
    );
    let edit_st0 = execute_cli_line(&mut topo, &mut engine, r1, &mut r_sess, "edit interfaces st0");
    assert!(
        edit_st0.is_error,
        "Router must reject `edit interfaces st0`, got: {}",
        edit_st0.text
    );
    let _ = execute_cli_line(
        &mut topo,
        &mut engine,
        r1,
        &mut r_sess,
        "set interfaces st0 unit 0 family inet address 169.254.99.1/30",
    );
    let st0_commit = execute_cli_line(&mut topo, &mut engine, r1, &mut r_sess, "commit");
    assert!(
        st0_commit.is_error && st0_commit.text.contains("st0") && st0_commit.text.contains("not supported"),
        "Router must reject committing `set interfaces st0 unit 0`, got: {}",
        st0_commit.text
    );
}

#[test]
fn test_t0_05_e2e_cli_ssh_and_telnet_vrf_routing_instance_and_source() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let pe = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    let ce_vrf = topo.add_device(DeviceKind::Router, [100.0, 0.0]);
    topo.connect(pe, "ge-0/0/1", ce_vrf, "ge-0/0/0").unwrap();

    cfg_commit(
        &mut topo,
        &mut engine,
        pe,
        &[
            "set system host-name PE-VRF",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.12.1/30",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.99.0.1/30",
            "set routing-instances VRF-A instance-type virtual-router",
            "set routing-instances VRF-A interface ge-0/0/1.0",
        ],
    );
    cfg_commit(
        &mut topo,
        &mut engine,
        ce_vrf,
        &[
            "set system host-name CE-VRF-A",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.99.0.2/30",
            "set system services ssh",
            "set system services telnet",
            "set system login user admin class super-user",
            "set system login user lab class super-user",
        ],
    );

    // 1. Global table MUST fail to reach VRF-only target 10.99.0.2
    let (g_ssh_err, g_ssh_out) = op(&mut topo, &mut engine, pe, "ssh admin@10.99.0.2");
    assert!(
        g_ssh_err,
        "ssh to VRF-A host from global table must fail, got:\n{g_ssh_out}"
    );
    let (g_tel_err, g_tel_out) = op(&mut topo, &mut engine, pe, "telnet 10.99.0.2");
    assert!(
        g_tel_err,
        "telnet to VRF-A host from global table must fail, got:\n{g_tel_out}"
    );

    // 2. Explicit `routing-instance VRF-A source <vrf-src>` MUST succeed for both SSH & Telnet
    let (v_ssh_err, v_ssh_out) = op(
        &mut topo,
        &mut engine,
        pe,
        "ssh admin@10.99.0.2 routing-instance VRF-A source 10.99.0.1",
    );
    assert!(
        !v_ssh_err && v_ssh_out.contains("CE-VRF-A"),
        "ssh via routing-instance VRF-A with VRF source IP must succeed:\n{v_ssh_out}"
    );
    let (v_cmd_err, v_cmd_out) = op(
        &mut topo,
        &mut engine,
        pe,
        "ssh admin@10.99.0.2 routing-instance VRF-A source 10.99.0.1 \"show version\"",
    );
    assert!(
        !v_cmd_err && v_cmd_out.contains("CE-VRF-A"),
        "ssh remote command via routing-instance VRF-A must execute on CE-VRF-A:\n{v_cmd_out}"
    );
    let (v_tel_err, v_tel_out) = op(
        &mut topo,
        &mut engine,
        pe,
        "telnet 10.99.0.2 routing-instance VRF-A source 10.99.0.1",
    );
    assert!(
        !v_tel_err && v_tel_out.contains("Connected to CE-VRF-A"),
        "telnet via routing-instance VRF-A with VRF source IP must succeed:\n{v_tel_out}"
    );

    // 3. Global source IP in VRF-A must fail bind validation, and invalid source IP must be a syntax error
    let (xsrc_err, xsrc_out) = op(
        &mut topo,
        &mut engine,
        pe,
        "ssh admin@10.99.0.2 routing-instance VRF-A source 10.0.12.1",
    );
    assert!(
        xsrc_err && xsrc_out.contains("Can't assign requested address"),
        "global source IP inside VRF-A must fail bind validation:\n{xsrc_out}"
    );
    let (syn_err, syn_out) = op(&mut topo, &mut engine, pe, "ssh 10.99.0.2 source not-an-ip");
    assert!(
        syn_err && syn_out.contains("syntax error"),
        "`ssh <dst> source not-an-ip` must return a syntax error:\n{syn_out}"
    );
}

#[test]
fn test_track1a_ospfv3_cli_schema_commit_and_show_commands() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    let srx = topo.add_device(DeviceKind::Srx, [100.0, 0.0]);
    let sw = topo.add_device(DeviceKind::L2Switch, [200.0, 0.0]);

    // 1. Global + routing-instance OSPFv3 full schema (including both stub option orders, nssa, area-range, export/import, ref-bw)
    cfg_commit(
        &mut topo,
        &mut engine,
        r1,
        &[
            "set system host-name R1-OSPF3",
            "set routing-options router-id 10.0.0.1",
            "set interfaces lo0 unit 0 family inet6 address 2001:db8:ff::1/128",
            "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:1::1/64",
            "set interfaces ge-0/0/1 unit 0 family inet6 address 2001:db8:2::1/64",
            "set interfaces ge-0/0/2 unit 0 family inet6 address 2001:db8:99::1/64",
            "set policy-options policy-statement EXP1 term t1 from protocol ospf3",
            "set policy-options policy-statement EXP1 term t1 then accept",
            "set policy-options policy-statement IMP1 term t1 from protocol ospf3",
            "set policy-options policy-statement IMP1 term t1 then accept",
            "set protocols ospf3 reference-bandwidth 10g",
            "set protocols ospf3 export [ EXP1 ]",
            "set protocols ospf3 import [ IMP1 ]",
            "set protocols ospf3 area 0.0.0.0 interface lo0.0 passive",
            "set protocols ospf3 area 0.0.0.0 interface ge-0/0/0.0 interface-type p2p",
            "set protocols ospf3 area 0.0.0.0 interface ge-0/0/0.0 metric 20",
            "set protocols ospf3 area 0.0.0.0 interface ge-0/0/0.0 priority 200",
            "set protocols ospf3 area 0.0.0.0 interface ge-0/0/0.0 hello-interval 5",
            "set protocols ospf3 area 0.0.0.0 interface ge-0/0/0.0 dead-interval 20",
            "set protocols ospf3 area 0.0.0.1 stub no-summaries default-metric 5",
            "set protocols ospf3 area 0.0.0.1 area-range 2001:db8:10::/48 restrict",
            "set protocols ospf3 area 0.0.0.1 interface ge-0/0/1.0 disable",
            "set protocols ospf3 area 0.0.0.2 stub default-metric 15 no-summaries",
            "set protocols ospf3 area 0.0.0.3 nssa",
            "set routing-instances VRF-6 instance-type virtual-router",
            "set routing-instances VRF-6 interface ge-0/0/2.0",
            "set routing-instances VRF-6 protocols ospf3 area 0.0.0.0 interface ge-0/0/2.0 interface-type p2p",
            "set routing-instances VRF-6 protocols ospf3 area 0.0.0.4 stub default-metric 7 no-summaries",
        ],
    );

    // 2. SRX host-inbound-traffic protocols ospf3 (both zone-level and interface-level)
    cfg_commit(
        &mut topo,
        &mut engine,
        srx,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:1::2/64",
            "set security zones security-zone trust host-inbound-traffic protocols ospf3",
            "set security zones security-zone trust interfaces ge-0/0/0.0 host-inbound-traffic protocols ospf3",
            "set protocols ospf3 area 0.0.0.0 interface ge-0/0/0.0",
        ],
    );

    // 3. Operational `?` help for `show ospf3`
    let op_sess = CliSession::default();
    let show_top: Vec<String> = junos_core::junos::cli::help_cli(&topo.devices[&r1], &op_sess, "show ")
        .into_iter()
        .map(|(k, _)| k)
        .collect();
    assert!(show_top.contains(&"ospf3".into()), "show ? must include ospf3: {show_top:?}");

    let ospf3_subs: Vec<String> =
        junos_core::junos::cli::help_cli(&topo.devices[&r1], &op_sess, "show ospf3 ")
            .into_iter()
            .map(|(k, _)| k)
            .collect();
    for expected in ["database", "interface", "neighbor", "overview", "route"] {
        assert!(
            ospf3_subs.contains(&expected.into()),
            "show ospf3 ? missing '{expected}': {ospf3_subs:?}"
        );
    }
    let ospf3_inst: Vec<String> =
        junos_core::junos::cli::help_cli(&topo.devices[&r1], &op_sess, "show ospf3 interface instance ")
            .into_iter()
            .map(|(k, _)| k)
            .collect();
    assert!(
        ospf3_inst.contains(&"VRF-6".into()) && ospf3_inst.contains(&"master".into()),
        "show ospf3 interface instance ? must list VRF-6 and master: {ospf3_inst:?}"
    );

    // 4. `show ospf3` operational commands (global, VRF, and invalid instance rejection)
    let (if_err, if_out) = op(&mut topo, &mut engine, r1, "show ospf3 interface");
    assert!(
        !if_err && if_out.contains("ge-0/0/0.0") && if_out.contains("VRF-6") && if_out.contains("ge-0/0/2.0"),
        "show ospf3 interface must render configured master + VRF-6 interfaces:\n{if_out}"
    );
    let (vrf_if_err, vrf_if_out) = op(&mut topo, &mut engine, r1, "show ospf3 interface instance VRF-6");
    assert!(
        !vrf_if_err && vrf_if_out.contains("ge-0/0/2.0") && !vrf_if_out.contains("ge-0/0/0.0"),
        "show ospf3 interface instance VRF-6 must isolate VRF-6:\n{vrf_if_out}"
    );
    let (db_err, db_out) = op(&mut topo, &mut engine, r1, "show ospf3 database");
    assert!(
        !db_err && db_out.contains("OSPF3 link state database") && db_out.contains("10.0.0.1"),
        "show ospf3 database must display OSPFv3 LSDB header:\n{db_out}"
    );
    let (ov_err, ov_out) = op(&mut topo, &mut engine, r1, "show ospf3 overview");
    assert!(
        !ov_err && ov_out.contains("Router ID: 10.0.0.1") && ov_out.contains("OSPF3 routes:"),
        "show ospf3 overview failed:\n{ov_out}"
    );
    let (nbr_err, nbr_out) = op(&mut topo, &mut engine, r1, "show ospf3 neighbor");
    assert!(!nbr_err && nbr_out.contains("Interface"), "show ospf3 neighbor failed:\n{nbr_out}");
    let (rt_err, rt_out) = op(&mut topo, &mut engine, r1, "show ospf3 route");
    assert!(!rt_err && rt_out.contains("Route Table"), "show ospf3 route failed:\n{rt_out}");
    let (bad_ri_err, bad_ri_out) = op(&mut topo, &mut engine, r1, "show ospf3 neighbor instance NO-SUCH");
    assert!(
        bad_ri_err && bad_ri_out.contains("not found"),
        "unknown instance must error:\n{bad_ri_out}"
    );

    // 5. L2Switch must reject `protocols ospf3` at commit and `show ospf3` at op mode
    let mut sw_sess = CliSession::default();
    let _ = execute_cli_line(&mut topo, &mut engine, sw, &mut sw_sess, "configure");
    let _ = execute_cli_line(
        &mut topo,
        &mut engine,
        sw,
        &mut sw_sess,
        "set protocols ospf3 area 0.0.0.0 interface ge-0/0/0.0",
    );
    let sw_commit = execute_cli_line(&mut topo, &mut engine, sw, &mut sw_sess, "commit");
    assert!(
        sw_commit.is_error && sw_commit.text.contains("ospf3"),
        "L2Switch must reject committing protocols ospf3, got: {}",
        sw_commit.text
    );
    let (sw_show_err, _) = op(&mut topo, &mut engine, sw, "show ospf3 neighbor");
    assert!(sw_show_err, "L2Switch must reject `show ospf3 neighbor`");
}

#[test]
fn test_track1a_bgp_ipv6_6pe_6vpe_mpls_isis_cli_schema() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);

    cfg_commit(
        &mut topo,
        &mut engine,
        r1,
        &[
            "set system host-name PE1-V6",
            "set routing-options autonomous-system 65001",
            "set routing-options router-id 10.255.0.1",
            "set interfaces lo0 unit 0 family inet address 10.255.0.1/32",
            "set interfaces lo0 unit 0 family inet6 address 2001:db8:ff::1/128",
            "set interfaces lo0 unit 0 family iso address 49.0001.0000.0000.0001.00",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.12.1/30",
            "set interfaces ge-0/0/0 unit 0 family inet6 family iso",
            "set interfaces ge-0/0/0 unit 0 family mpls",
            "set interfaces ge-0/0/1 unit 0 family inet6 address 2001:db8:100::1/64",
            // IS-IS IPv6 multi-topology knob
            "set protocols isis topologies ipv6-unicast",
            "set protocols isis interface ge-0/0/0.0 point-to-point",
            "set protocols isis interface lo0.0 passive",
            // MPLS IPv6 tunneling (6PE/6VPE)
            "set protocols mpls ipv6-tunneling",
            "set protocols mpls interface ge-0/0/0.0",
            "set protocols ldp interface ge-0/0/0.0",
            // MP-BGP IPv6 top-level, group-level, and neighbor-level families
            "set protocols bgp family inet6 unicast",
            "set protocols bgp family inet6 labeled-unicast explicit-null",
            "set protocols bgp family inet6-vpn unicast",
            "set protocols bgp group IBGP-V6 type internal",
            "set protocols bgp group IBGP-V6 local-address 2001:db8:ff::1",
            "set protocols bgp group IBGP-V6 family inet6 unicast",
            "set protocols bgp group IBGP-V6 family inet6 labeled-unicast explicit-null",
            "set protocols bgp group IBGP-V6 family inet6-vpn unicast",
            "set protocols bgp group IBGP-V6 neighbor 2001:db8:ff::2 family inet6 unicast",
            "set protocols bgp group IBGP-V6 neighbor 2001:db8:ff::2 family inet6 labeled-unicast explicit-null",
            "set protocols bgp group IBGP-V6 neighbor 2001:db8:ff::2 family inet6-vpn unicast",
            "set protocols bgp group IBGP-6PE type internal",
            "set protocols bgp group IBGP-6PE local-address 10.255.0.1",
            "set protocols bgp group IBGP-6PE family inet6 labeled-unicast explicit-null",
            "set protocols bgp group IBGP-6PE family inet6-vpn unicast",
            "set protocols bgp group IBGP-6PE neighbor 10.255.0.2",
            // VRF PE-CE IPv6 BGP
            "set routing-instances CUST-V6 instance-type vrf",
            "set routing-instances CUST-V6 interface ge-0/0/1.0",
            "set routing-instances CUST-V6 route-distinguisher 65001:6",
            "set routing-instances CUST-V6 vrf-target target:65001:6",
            "set routing-instances CUST-V6 protocols bgp group CE-V6 type external",
            "set routing-instances CUST-V6 protocols bgp group CE-V6 peer-as 65100",
            "set routing-instances CUST-V6 protocols bgp group CE-V6 local-address 2001:db8:100::1",
            "set routing-instances CUST-V6 protocols bgp group CE-V6 family inet6 unicast",
            "set routing-instances CUST-V6 protocols bgp group CE-V6 neighbor 2001:db8:100::2",
        ],
    );

    // `protocols mpls ipv6-tunneling` is a FlagLeaf (rejected by `edit`)
    let mut cfg_sess = CliSession::default();
    let _ = execute_cli_line(&mut topo, &mut engine, r1, &mut cfg_sess, "configure");
    let edit_leaf = execute_cli_line(
        &mut topo,
        &mut engine,
        r1,
        &mut cfg_sess,
        "edit protocols mpls ipv6-tunneling",
    );
    assert!(
        edit_leaf.is_error && edit_leaf.text.contains("leaf"),
        "`edit protocols mpls ipv6-tunneling` must be rejected as a leaf: {}",
        edit_leaf.text
    );

    // `show route table ?` lists `CUST-V6.inet6.0` and `show route protocol ?` lists `ospf3`
    let op_sess = CliSession::default();
    let tbl_opts: Vec<String> =
        junos_core::junos::cli::help_cli(&topo.devices[&r1], &op_sess, "show route table ")
            .into_iter()
            .map(|(k, _)| k)
            .collect();
    assert!(
        tbl_opts.contains(&"CUST-V6.inet6.0".into()),
        "show route table ? missing CUST-V6.inet6.0: {tbl_opts:?}"
    );
    let proto_opts: Vec<String> =
        junos_core::junos::cli::help_cli(&topo.devices[&r1], &op_sess, "show route protocol ")
            .into_iter()
            .map(|(k, _)| k)
            .collect();
    assert!(
        proto_opts.contains(&"ospf3".into()),
        "show route protocol ? missing ospf3: {proto_opts:?}"
    );

    // `show bgp neighbor <ipv6>` matches configured IPv6 peer, returns not found for unknown valid IPv6, and rejects garbage IP with syntax error
    let (v6_nbr_err, v6_nbr_out) = op(&mut topo, &mut engine, r1, "show bgp neighbor 2001:db8:ff::2");
    assert!(
        !v6_nbr_err
            && v6_nbr_out.contains("Peer: 2001:db8:ff::2")
            && v6_nbr_out.contains("inet6-labeled-unicast")
            && v6_nbr_out.contains("inet6-vpn"),
        "show bgp neighbor <configured-ipv6> must display IPv6 peer details, got:\n{v6_nbr_out}"
    );
    let (v6_miss_err, v6_miss_out) =
        op(&mut topo, &mut engine, r1, "show bgp neighbor 2001:db8:dead::9");
    assert!(
        v6_miss_err && !v6_miss_out.contains("syntax error") && v6_miss_out.contains("not found"),
        "show bgp neighbor <unknown-ipv6> must parse as valid IPv6 peer filter and report not found, got:\n{v6_miss_out}"
    );
    let (bad_nbr_err, bad_nbr_out) = op(&mut topo, &mut engine, r1, "show bgp neighbor not-an-ip");
    assert!(
        bad_nbr_err && bad_nbr_out.contains("syntax error"),
        "show bgp neighbor <bad-ip> must return syntax error:\n{bad_nbr_out}"
    );
}

#[test]
fn test_track1a_ipv6_neighbors_no_resolve_and_ping_traceroute_ssh_telnet_parity() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    let r2 = topo.add_device(DeviceKind::Router, [100.0, 0.0]);
    topo.connect(r1, "ge-0/0/0", r2, "ge-0/0/0").unwrap();

    cfg_commit(
        &mut topo,
        &mut engine,
        r1,
        &[
            "set system host-name R1-V6",
            "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:1::1/64",
            "set interfaces ge-0/0/1 unit 0 family inet6 address 2001:db8:99::1/64",
            "set routing-instances VRF-6 instance-type virtual-router",
            "set routing-instances VRF-6 interface ge-0/0/1.0",
        ],
    );
    cfg_commit(
        &mut topo,
        &mut engine,
        r2,
        &[
            "set system host-name R2-V6",
            "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:1::2/64",
            "set system services ssh",
            "set system services telnet",
            "set system login user admin class super-user",
            "set system login user lab class super-user",
        ],
    );

    // 1. Operational `?` help for `show ipv6 neighbors no-resolve`, `ping`, `traceroute`, `ssh`, `telnet`
    let op_sess = CliSession::default();
    let v6_nbr_help: Vec<String> =
        junos_core::junos::cli::help_cli(&topo.devices[&r1], &op_sess, "show ipv6 neighbors ")
            .into_iter()
            .map(|(k, _)| k)
            .collect();
    assert!(
        v6_nbr_help.contains(&"no-resolve".into()) && v6_nbr_help.contains(&"[Enter]".into()),
        "show ipv6 neighbors ? must offer no-resolve and [Enter]: {v6_nbr_help:?}"
    );
    let ping6_help: Vec<String> =
        junos_core::junos::cli::help_cli(&topo.devices[&r1], &op_sess, "ping 2001:db8:1::2 ")
            .into_iter()
            .map(|(k, _)| k)
            .collect();
    for flag in [
        "tos",
        "bypass-routing",
        "do-not-fragment",
        "interface",
        "source",
        "routing-instance",
        "size",
        "count",
        "ttl",
        "rapid",
        "wait",
    ] {
        assert!(
            ping6_help.contains(&flag.into()),
            "ping <ipv6> ? missing '{flag}': {ping6_help:?}"
        );
    }
    let trace6_help: Vec<String> =
        junos_core::junos::cli::help_cli(&topo.devices[&r1], &op_sess, "traceroute 2001:db8:1::2 ")
            .into_iter()
            .map(|(k, _)| k)
            .collect();
    for flag in [
        "tos",
        "bypass-routing",
        "interface",
        "source",
        "routing-instance",
        "as-number-lookup",
        "no-resolve",
        "ttl",
        "wait",
    ] {
        assert!(
            trace6_help.contains(&flag.into()),
            "traceroute <ipv6> ? missing '{flag}': {trace6_help:?}"
        );
    }
    let ssh6_help: Vec<String> =
        junos_core::junos::cli::help_cli(&topo.devices[&r1], &op_sess, "ssh admin@2001:db8:1::2 ")
            .into_iter()
            .map(|(k, _)| k)
            .collect();
    assert!(
        ssh6_help.contains(&"source".into()) && ssh6_help.contains(&"routing-instance".into()),
        "ssh <user@ipv6> ? missing source/routing-instance: {ssh6_help:?}"
    );
    let tel6_help: Vec<String> =
        junos_core::junos::cli::help_cli(&topo.devices[&r1], &op_sess, "telnet 2001:db8:1::2 ")
            .into_iter()
            .map(|(k, _)| k)
            .collect();
    assert!(
        tel6_help.contains(&"source".into()) && tel6_help.contains(&"routing-instance".into()),
        "telnet <ipv6> ? missing source/routing-instance: {tel6_help:?}"
    );

    // 2. IPv6 `ping` with full advanced flags + `show ipv6 neighbors no-resolve`
    let (p_err, p_out) = op(
        &mut topo,
        &mut engine,
        r1,
        "ping 2001:db8:1::2 count 2 rapid size 120 ttl 10 tos 40 wait 1 bypass-routing do-not-fragment interface ge-0/0/0.0 source 2001:db8:1::1",
    );
    assert!(
        !p_err && p_out.contains("!!"),
        "IPv6 ping with all advanced flags must succeed:\n{p_out}"
    );

    let (nr_err, nr_out) = op(&mut topo, &mut engine, r1, "show ipv6 neighbors no-resolve");
    assert!(
        !nr_err && nr_out.contains("2001:db8:1::2") && nr_out.contains("ge-0/0/0"),
        "show ipv6 neighbors no-resolve must render learned NDP entry from ndp_cache_by_if:\n{nr_out}"
    );
    let (bad_nr_err, bad_nr_out) = op(&mut topo, &mut engine, r1, "show ipv6 neighbors bogus");
    assert!(
        bad_nr_err && bad_nr_out.contains("syntax error"),
        "show ipv6 neighbors bogus must return syntax error:\n{bad_nr_out}"
    );

    // 3. IPv6 `ping` negative syntax & validation checks
    for bad_cmd in [
        "ping 2001:db8:1::2 tos 300",
        "ping 2001:db8:1::2 count 0",
        "ping 2001:db8:1::2 ttl 0",
        "ping 2001:db8:1::2 wait 0",
        "ping 2001:db8:1::2 size 65500",
        "ping 2001:db8:1::2 source not-an-ip",
        "ping 2001:db8:1::2 bogus-flag",
    ] {
        let (err, out) = op(&mut topo, &mut engine, r1, bad_cmd);
        assert!(
            err && out.contains("syntax error"),
            "`{bad_cmd}` must fail with syntax_caret error, got:\n{out}"
        );
    }
    let (vrf_err, vrf_out) = op(&mut topo, &mut engine, r1, "ping 2001:db8:1::2 routing-instance NO-VRF");
    assert!(
        vrf_err && vrf_out.contains("not found"),
        "ping6 with unknown routing-instance must fail:\n{vrf_out}"
    );
    let (fam_err, fam_out) = op(&mut topo, &mut engine, r1, "ping 2001:db8:1::2 source 10.0.0.1");
    assert!(
        fam_err && fam_out.contains("IPv4 source"),
        "ping6 with IPv4 source must fail:\n{fam_out}"
    );

    // 4. IPv6 `traceroute` full flags & negative checks
    let (tr_err, tr_out) = op(
        &mut topo,
        &mut engine,
        r1,
        "traceroute 2001:db8:1::2 ttl 8 tos 32 wait 1 bypass-routing no-resolve as-number-lookup interface ge-0/0/0.0 source 2001:db8:1::1",
    );
    assert!(
        !tr_err && tr_out.contains("traceroute6 to 2001:db8:1::2") && tr_out.contains("2001:db8:1::2"),
        "IPv6 traceroute with all flags must succeed:\n{tr_out}"
    );
    for bad_cmd in [
        "traceroute 2001:db8:1::2 tos 999",
        "traceroute 2001:db8:1::2 ttl 0",
        "traceroute 2001:db8:1::2 wait 0",
        "traceroute 2001:db8:1::2 source not-an-ip",
        "traceroute 2001:db8:1::2 bogus-flag",
    ] {
        let (err, out) = op(&mut topo, &mut engine, r1, bad_cmd);
        assert!(
            err && out.contains("syntax error"),
            "`{bad_cmd}` must fail with syntax_caret error, got:\n{out}"
        );
    }
    let (tr_vrf_err, tr_vrf_out) =
        op(&mut topo, &mut engine, r1, "traceroute 2001:db8:1::2 routing-instance NO-VRF");
    assert!(
        tr_vrf_err && tr_vrf_out.contains("not found"),
        "traceroute6 with unknown routing-instance must fail:\n{tr_vrf_out}"
    );

    // 5. IPv6 `ssh` & `telnet` parity (positive + negative validation)
    let (ssh6_err, ssh6_out) = op(
        &mut topo,
        &mut engine,
        r1,
        "ssh admin@2001:db8:1::2 source 2001:db8:1::1",
    );
    assert!(
        !ssh6_err && ssh6_out.contains("Connected to R2-V6 (2001:db8:1::2)"),
        "IPv6 ssh with source must succeed:\n{ssh6_out}"
    );
    let (ssh6_cmd_err, ssh6_cmd_out) = op(
        &mut topo,
        &mut engine,
        r1,
        "ssh admin@2001:db8:1::2 \"show version\"",
    );
    assert!(
        !ssh6_cmd_err && ssh6_cmd_out.contains("R2-V6"),
        "IPv6 ssh remote command must execute on R2-V6:\n{ssh6_cmd_out}"
    );
    let (tel6_err, tel6_out) = op(
        &mut topo,
        &mut engine,
        r1,
        "telnet 2001:db8:1::2 source 2001:db8:1::1",
    );
    assert!(
        !tel6_err && tel6_out.contains("Connected to R2-V6"),
        "IPv6 telnet with source must succeed:\n{tel6_out}"
    );

    for bad_cmd in [
        "ssh admin@2001:db8:1::2 source 10.0.0.1",
        "ssh admin@2001:db8:1::2 source not-an-ip",
        "telnet 2001:db8:1::2 source 10.0.0.1",
        "telnet 2001:db8:1::2 source not-an-ip",
        "telnet 2001:db8:1::2 port 0",
    ] {
        let (err, out) = op(&mut topo, &mut engine, r1, bad_cmd);
        assert!(
            err && out.contains("syntax error"),
            "`{bad_cmd}` must fail with syntax_caret error, got:\n{out}"
        );
    }
    let (ssh_bind_err, ssh_bind_out) = op(
        &mut topo,
        &mut engine,
        r1,
        "ssh admin@2001:db8:1::2 routing-instance VRF-6 source 2001:db8:1::1",
    );
    assert!(
        ssh_bind_err && ssh_bind_out.contains("Can't assign requested address"),
        "global IPv6 source inside VRF-6 must fail bind validation:\n{ssh_bind_out}"
    );
    let (tel_ri_err, tel_ri_out) = op(
        &mut topo,
        &mut engine,
        r1,
        "telnet 2001:db8:1::2 routing-instance NO-VRF",
    );
    assert!(
        tel_ri_err && tel_ri_out.contains("not found"),
        "telnet6 with unknown routing-instance must fail:\n{tel_ri_out}"
    );
}

// =========================================================================
// Sprint 4.1c Hotfix Regressions: H-06 (IS-IS IPv6 CLI & Show), H-09 (ConfigTree
// sticky overwrite, interface QNH & pref inheritance, PIR commit validation),
// H-11 (Router rejects static st0 next-hop), and P2 CLI/Show/ECMP polish.
// =========================================================================

#[test]
fn test_s41c_h06_isis_ipv6_disable_cli_and_show_isis_ipv6() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    let r2 = topo.add_device(DeviceKind::Router, [200.0, 0.0]);
    topo.connect(r1, "ge-0/0/0", r2, "ge-0/0/0").unwrap();

    // Pure IPv6 + ISO IS-IS (no IPv4 on transit link!) with `interface all`
    cfg_commit(
        &mut topo,
        &mut engine,
        r1,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:12::1/64",
            "set interfaces ge-0/0/0 unit 0 family iso",
            "set interfaces lo0 unit 0 family inet6 address 2001:db8:1::1/128",
            "set interfaces lo0 unit 0 family iso address 49.0001.0000.0000.0001.00",
            "set protocols isis interface all",
            "set protocols isis interface lo0.0 passive",
        ],
    );
    cfg_commit(
        &mut topo,
        &mut engine,
        r2,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:12::2/64",
            "set interfaces ge-0/0/0 unit 0 family iso",
            "set interfaces lo0 unit 0 family inet6 address 2001:db8:2::1/128",
            "set interfaces lo0 unit 0 family iso address 49.0001.0000.0000.0002.00",
            "set protocols isis interface all",
            "set protocols isis interface lo0.0 passive",
        ],
    );

    // 1. `show isis interface` must NOT hide pure-IPv6 interface configured via `interface all`
    let (if_err, if_out) = op(&mut topo, &mut engine, r1, "show isis interface");
    assert!(
        !if_err && if_out.contains("ge-0/0/0.0"),
        "pure-IPv6 interface must appear in show isis interface:\n{if_out}"
    );

    // 2. `show isis route` & `show isis overview` must include IPv6 IS-IS routes & counts
    let (rt_err, rt_out) = op(&mut topo, &mut engine, r1, "show isis route");
    assert!(
        !rt_err && rt_out.contains("2001:db8:2::1/128") && !rt_out.contains("(no IS-IS routes)"),
        "show isis route must display IPv6 IS-IS routes:\n{rt_out}"
    );
    let (ov_err, ov_out) = op(&mut topo, &mut engine, r1, "show isis overview");
    assert!(
        !ov_err && ov_out.contains("IPv6: 1") && !ov_out.contains("IS-IS routes: 0"),
        "show isis overview must count IPv6 IS-IS routes:\n{ov_out}"
    );

    // 3. `r4_16`: `set protocols isis no-ipv6-unicast` must parse, commit, and disable IPv6 IS-IS
    cfg_commit(
        &mut topo,
        &mut engine,
        r1,
        &["set protocols isis no-ipv6-unicast"],
    );
    let (_, rt_no_v6) = op(&mut topo, &mut engine, r1, "show isis route");
    assert!(
        !rt_no_v6.contains("2001:db8:2::1/128"),
        "no-ipv6-unicast must suppress IPv6 IS-IS routes:\n{rt_no_v6}"
    );

    // 4. `r4_16`: `set protocols isis topologies ipv6-unicast` (RFC 5120 MT requires both peers) & `disable`
    cfg_commit(
        &mut topo,
        &mut engine,
        r1,
        &[
            "delete protocols isis no-ipv6-unicast",
            "set protocols isis topologies ipv6-unicast",
        ],
    );
    cfg_commit(
        &mut topo,
        &mut engine,
        r2,
        &["set protocols isis topologies ipv6-unicast"],
    );
    let (_, rt_re_enabled) = op(&mut topo, &mut engine, r1, "show isis route");
    assert!(
        rt_re_enabled.contains("2001:db8:2::1/128"),
        "topologies ipv6-unicast on both peers must allow IPv6 IS-IS routes:\n{rt_re_enabled}"
    );

    cfg_commit(
        &mut topo,
        &mut engine,
        r1,
        &["set protocols isis topologies ipv6-unicast disable"],
    );
    let (_, rt_top_dis) = op(&mut topo, &mut engine, r1, "show isis route");
    assert!(
        !rt_top_dis.contains("2001:db8:2::1/128"),
        "topologies ipv6-unicast disable must suppress IPv6 IS-IS routes:\n{rt_top_dis}"
    );

    // Help completion checks for both syntaxes
    let mut sess = CliSession::default();
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "configure").is_error);
    assert!(
        help_keys(&topo, r1, &sess, "set protocols isis ").contains(&"no-ipv6-unicast".into())
    );
    let topo_opts = help_keys(&topo, r1, &sess, "set protocols isis topologies ipv6-unicast ");
    assert!(
        topo_opts.contains(&"[Enter]".into()) && topo_opts.contains(&"disable".into()),
        "expected [Enter] and disable under topologies ipv6-unicast, got: {topo_opts:?}"
    );
}

#[test]
fn test_s41c_h09_h11_config_tree_sticky_qnh_pir_validation_and_router_st0() {
    use junos_core::model::RouteNextHop;

    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    let srx = topo.add_device(DeviceKind::Srx, [200.0, 0.0]);

    // 1. H-11: Router MUST reject static `next-hop st0.0` & `qualified-next-hop st0.0` at commit
    {
        let mut sess = CliSession::default();
        assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "configure").is_error);
        let s = execute_cli_line(
            &mut topo,
            &mut engine,
            r1,
            &mut sess,
            "set routing-options static route 10.90.0.0/24 next-hop st0.0",
        );
        assert!(!s.is_error, "set should stage: {}", s.text);
        let cm = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "commit");
        assert!(
            cm.is_error && cm.text.contains("st0.0"),
            "Router must reject static next-hop st0.0 at commit, got:\n{}",
            cm.text
        );
        assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "rollback 0").is_error);
    }

    // 2. H-09 + H-11: SRX accepts interface-based QNH (`st0.0` & `ge-0/0/1.0`) and QNH inherits route-level preference!
    cfg_commit(
        &mut topo,
        &mut engine,
        srx,
        &[
            "set interfaces st0 unit 0 family inet address 169.254.1.1/30",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/30",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.0.1.1/30",
            "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:1::1/64",
            "set routing-options static route 10.60.0.0/24 preference 20 next-hop 10.0.0.2",
            "set routing-options static route 10.60.0.0/24 qualified-next-hop st0.0",
            "set routing-options static route 10.60.0.0/24 qualified-next-hop ge-0/0/1.0 preference 30",
            "set routing-options rib inet6.0 static route 2001:db8:60::/48 preference 25 next-hop 2001:db8:1::2",
            "set routing-options rib inet6.0 static route 2001:db8:60::/48 qualified-next-hop 2001:db8:1::3",
        ],
    );
    let srx_dev = &topo.devices[&srx];
    assert!(
        srx_dev.static_routes.iter().any(|r| {
            r.prefix.to_string() == "10.60.0.0/24"
                && r.next_hop == RouteNextHop::Interface("st0.0".into())
                && r.preference == 20
        }),
        "SRX interface QNH st0.0 must be parsed and inherit route preference 20: {:?}",
        srx_dev.static_routes
    );
    assert!(
        srx_dev.static_routes.iter().any(|r| {
            r.prefix.to_string() == "10.60.0.0/24"
                && r.next_hop == RouteNextHop::Interface("ge-0/0/1.0".into())
                && r.preference == 30
        }),
        "SRX interface QNH ge-0/0/1.0 must keep explicit preference 30: {:?}",
        srx_dev.static_routes
    );
    assert!(
        srx_dev.static_routes_v6.iter().any(|r| {
            r.prefix.to_string() == "2001:db8:60::/48"
                && r.next_hop.to_string() == "to 2001:db8:1::3"
                && r.preference == 25
        }),
        "IPv6 QNH without explicit preference must inherit route-level preference 25: {:?}",
        srx_dev.static_routes_v6
    );

    // 3. H-09: Sticky overwrite of `next-table`, `rib-group`, and `interface-routes rib-group inet|inet6`
    cfg_commit(
        &mut topo,
        &mut engine,
        r1,
        &[
            "set routing-instances VR-A instance-type virtual-router",
            "set routing-instances VR-B instance-type virtual-router",
            "set routing-options rib-groups RG1 import-rib [ inet.0 VR-A.inet.0 ]",
            "set routing-options rib-groups RG2 import-rib [ inet.0 VR-B.inet.0 ]",
            "set routing-options rib-groups RG6-1 import-rib [ inet6.0 VR-A.inet6.0 ]",
            "set routing-options rib-groups RG6-2 import-rib [ inet6.0 VR-B.inet6.0 ]",
            "set routing-instances VR-A routing-options static route 10.50.0.0/24 next-table VR-B.inet.0",
            "set protocols ospf rib-group RG1",
            "set routing-options interface-routes rib-group inet RG1",
            "set routing-options interface-routes rib-group inet6 RG6-1",
        ],
    );
    // Overwrite all four directly WITHOUT `delete` first!
    cfg_commit(
        &mut topo,
        &mut engine,
        r1,
        &[
            "set routing-instances VR-A routing-options static route 10.50.0.0/24 next-table inet.0",
            "set protocols ospf rib-group RG2",
            "set routing-options interface-routes rib-group inet RG2",
            "set routing-options interface-routes rib-group inet6 RG6-2",
        ],
    );
    let r1_dev = &topo.devices[&r1];
    let vra_rt = &r1_dev.routing_instances["VR-A"].static_routes;
    assert_eq!(
        vra_rt.len(),
        1,
        "next-table overwrite must replace old value cleanly: {vra_rt:?}"
    );
    assert_eq!(vra_rt[0].next_hop, RouteNextHop::NextTable("inet.0".into()));
    let active = effective_active_config(r1_dev);
    let ospf_rgs: Vec<_> = active
        .get_path(&["protocols".into(), "ospf".into(), "rib-group".into()])
        .unwrap()
        .ordered_children()
        .into_iter()
        .map(|(k, _)| k.as_str())
        .collect();
    assert_eq!(ospf_rgs, vec!["RG2"]);
    let if_inet_rgs: Vec<_> = active
        .get_path(&[
            "routing-options".into(),
            "interface-routes".into(),
            "rib-group".into(),
            "inet".into(),
        ])
        .unwrap()
        .ordered_children()
        .into_iter()
        .map(|(k, _)| k.as_str())
        .collect();
    let if_inet6_rgs: Vec<_> = active
        .get_path(&[
            "routing-options".into(),
            "interface-routes".into(),
            "rib-group".into(),
            "inet6".into(),
        ])
        .unwrap()
        .ordered_children()
        .into_iter()
        .map(|(k, _)| k.as_str())
        .collect();
    assert_eq!(if_inet_rgs, vec!["RG2"]);
    assert_eq!(if_inet6_rgs, vec!["RG6-2"]);

    // 4. H-09: PIR commit validation (undefined rib-group, bad next-table syntax/AF, next-table loops)
    let expect_commit_err = |topo: &mut Topology, engine: &mut SimEngine, cmds: &[&str], needle: &str| {
        let mut sess = CliSession::default();
        assert!(!execute_cli_line(topo, engine, r1, &mut sess, "configure").is_error);
        for c in cmds {
            let out = execute_cli_line(topo, engine, r1, &mut sess, c);
            assert!(!out.is_error, "stage '{c}' failed unexpectedly: {}", out.text);
        }
        let cm = execute_cli_line(topo, engine, r1, &mut sess, "commit");
        assert!(
            cm.is_error && cm.text.contains(needle),
            "expected commit error containing '{needle}' for {cmds:?}, got:\n{}",
            cm.text
        );
        assert!(!execute_cli_line(topo, engine, r1, &mut sess, "rollback 0").is_error);
    };

    expect_commit_err(
        &mut topo,
        &mut engine,
        &["set protocols ospf rib-group NO_SUCH_RG"],
        "not defined under 'routing-options rib-groups'",
    );
    expect_commit_err(
        &mut topo,
        &mut engine,
        &["set routing-options static route 10.70.0.0/24 next-table bogus.tbl"],
        "invalid next-table",
    );
    expect_commit_err(
        &mut topo,
        &mut engine,
        &["set routing-options static route 10.70.0.0/24 next-table inet6.0"],
        "address-family mismatch",
    );
    expect_commit_err(
        &mut topo,
        &mut engine,
        &["set routing-options rib inet6.0 static route 2001:db8:70::/48 next-table inet.0"],
        "address-family mismatch",
    );
    expect_commit_err(
        &mut topo,
        &mut engine,
        &["set routing-instances VR-A routing-options static route 10.71.0.0/24 next-table VR-A.inet.0"],
        "Next-table may loop",
    );
    expect_commit_err(
        &mut topo,
        &mut engine,
        &[
            "set routing-instances VR-A routing-options static route 10.99.0.0/24 next-table VR-B.inet.0",
            "set routing-instances VR-B routing-options static route 10.99.0.0/24 next-table VR-A.inet.0",
        ],
        "Next-table may loop",
    );
    expect_commit_err(
        &mut topo,
        &mut engine,
        &[
            "set routing-instances VR-A routing-options rib VR-A.inet6.0 static route 2001:db8:99::/48 next-table VR-B.inet6.0",
            "set routing-instances VR-B routing-options rib VR-B.inet6.0 static route 2001:db8:99::/48 next-table VR-A.inet6.0",
        ],
        "Next-table may loop",
    );

    // Disjoint-prefix bidirectional next-table MUST still commit cleanly!
    cfg_commit(
        &mut topo,
        &mut engine,
        r1,
        &[
            "set routing-instances VR-A routing-options static route 10.20.0.0/24 next-table VR-B.inet.0",
            "set routing-instances VR-B routing-options static route 10.10.0.0/24 next-table VR-A.inet.0",
        ],
    );

    // Compound `aggregate ... as-path origin igp full` & `as-path atomic-aggregate community`
    cfg_commit(
        &mut topo,
        &mut engine,
        r1,
        &[
            "set routing-options aggregate route 10.80.0.0/16 as-path origin igp full",
            "set routing-options aggregate route 10.81.0.0/16 as-path atomic-aggregate community 65000:100",
        ],
    );
    let act2 = effective_active_config(&topo.devices[&r1]);
    assert!(
        act2.get_path(&[
            "routing-options".into(),
            "aggregate".into(),
            "route".into(),
            "10.80.0.0/16".into(),
            "full".into()
        ])
        .is_some_and(|n| n.active),
        "compound `as-path origin igp full` must split cleanly into separate `full` leaf"
    );
    assert!(
        act2.get_path(&[
            "routing-options".into(),
            "aggregate".into(),
            "route".into(),
            "10.80.0.0/16".into(),
            "as-path".into(),
            "origin".into(),
            "igp".into()
        ])
        .is_some_and(|n| n.active)
    );
}

#[test]
fn test_s41c_p2_clear_ospf3_show_polish_unnumbered_ping6_and_ecmp_v6() {
    use junos_core::junos::config_tree::forwarding_table_allows_ecmp_for_route_v6;

    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    let r2 = topo.add_device(DeviceKind::Router, [200.0, 0.0]);
    let r3 = topo.add_device(DeviceKind::Router, [400.0, 0.0]);
    topo.connect(r1, "ge-0/0/0", r2, "ge-0/0/0").unwrap();
    topo.connect(r1, "ge-0/0/1", r2, "ge-0/0/1").unwrap();
    topo.connect(r2, "ge-0/0/2", r3, "ge-0/0/0").unwrap();

    // R1 <-> R2:
    // - ge-0/0/0: unnumbered `family inet6` in master OSPFv3 + lo0 global IPv6 (for unnumbered ping/traceroute!)
    // - ge-0/0/1: dual-stack VRF-A running OSPFv2 + OSPFv3 (for `show route instance`, per-instance OSPF/OSPF3 overview/route!)
    // - ge-0/0/2 (R2 <-> R3): pure IPv6 eBGP peer (for clean `show bgp summary` without bogus IPv4 act:0/rcv:0!)
    cfg_commit(
        &mut topo,
        &mut engine,
        r1,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.12.1/30",
            "set interfaces ge-0/0/0 unit 0 family inet6",
            "set interfaces lo0 unit 0 family inet address 1.1.1.1/32",
            "set interfaces lo0 unit 0 family inet6 address 2001:db8:1::1/128",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.100.0.1/30",
            "set interfaces ge-0/0/1 unit 0 family inet6 address 2001:db8:a0::1/64",
            "set interfaces ge-0/0/2 unit 0 family inet6 address 2001:db8:d00d::1/64",
            "set interfaces ge-0/0/2 disable",
            "set routing-options router-id 1.1.1.1",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/0.0",
            "set protocols ospf area 0.0.0.0 interface lo0.0 passive",
            "set protocols ospf3 area 0.0.0.0 interface ge-0/0/0.0",
            "set protocols ospf3 area 0.0.0.0 interface lo0.0 passive",
            "set routing-instances VRF-A instance-type virtual-router",
            "set routing-instances VRF-A interface ge-0/0/1.0",
            "set routing-instances VRF-A routing-options router-id 10.100.0.1",
            "set routing-instances VRF-A protocols ospf area 0.0.0.0 interface ge-0/0/1.0",
            "set routing-instances VRF-A protocols ospf3 area 0.0.0.0 interface ge-0/0/1.0",
            // IPv6 forwarding-table ECMP policy matching only PL-V6
            "set policy-options prefix-list PL-V6 2001:db8:2::1/128",
            "set policy-options prefix-list PL-V4 10.2.2.2/32",
            "set policy-options policy-statement ECMP-V6 term t1 from prefix-list PL-V6",
            "set policy-options policy-statement ECMP-V6 term t1 then load-balance per-packet",
            "set routing-options forwarding-table export ECMP-V6",
        ],
    );
    cfg_commit(
        &mut topo,
        &mut engine,
        r2,
        &[
            "set system services ssh",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.12.2/30",
            "set interfaces ge-0/0/0 unit 0 family inet6",
            "set interfaces lo0 unit 0 family inet address 2.2.2.2/32",
            "set interfaces lo0 unit 0 family inet6 address 2001:db8:2::1/128",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.100.0.2/30",
            "set interfaces ge-0/0/1 unit 0 family inet6 address 2001:db8:a0::2/64",
            "set interfaces ge-0/0/2 unit 0 family inet6 address 2001:db8:23::1/64",
            "set routing-options router-id 2.2.2.2",
            "set routing-options autonomous-system 65002",
            "set routing-options rib inet6.0 static route 2001:db8:200::/48 discard",
            "set routing-options rib inet6.0 static route 2001:db8:201::/48 discard",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/0.0",
            "set protocols ospf area 0.0.0.0 interface lo0.0 passive",
            "set protocols ospf3 area 0.0.0.0 interface ge-0/0/0.0",
            "set protocols ospf3 area 0.0.0.0 interface lo0.0 passive",
            "set routing-instances VRF-A instance-type virtual-router",
            "set routing-instances VRF-A interface ge-0/0/1.0",
            "set routing-instances VRF-A routing-options router-id 10.100.0.2",
            "set routing-instances VRF-A routing-options static route 10.101.0.0/24 discard",
            "set routing-instances VRF-A routing-options rib VRF-A.inet6.0 static route 2001:db8:a1::/48 discard",
            "set policy-options policy-statement EXP-ST term t1 from protocol static",
            "set policy-options policy-statement EXP-ST term t1 then accept",
            "set routing-instances VRF-A protocols ospf export EXP-ST",
            "set routing-instances VRF-A protocols ospf area 0.0.0.0 interface ge-0/0/1.0",
            "set routing-instances VRF-A protocols ospf3 export EXP-ST",
            "set routing-instances VRF-A protocols ospf3 area 0.0.0.0 interface ge-0/0/1.0",
            "set protocols bgp group EBGP6 type external",
            "set protocols bgp group EBGP6 family inet6 unicast",
            "set protocols bgp group EBGP6 peer-as 65003",
            "set protocols bgp group EBGP6 neighbor 2001:db8:23::2",
        ],
    );
    cfg_commit(
        &mut topo,
        &mut engine,
        r3,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:23::2/64",
            "set interfaces lo0 unit 0 family inet6 address 2001:db8:3::1/128",
            "set routing-options router-id 3.3.3.3",
            "set routing-options autonomous-system 65003",
            "set policy-options policy-statement ADV6 term t1 from protocol direct",
            "set policy-options policy-statement ADV6 term t1 then accept",
            "set protocols bgp group EBGP6 type external",
            "set protocols bgp group EBGP6 family inet6 unicast",
            "set protocols bgp group EBGP6 export ADV6",
            "set protocols bgp group EBGP6 peer-as 65002",
            "set protocols bgp group EBGP6 neighbor 2001:db8:23::1",
        ],
    );

    // 1. `clear ospf3` commands & completions
    let op_sess = CliSession::default();
    assert!(help_keys(&topo, r1, &op_sess, "clear ").contains(&"ospf3".into()));
    let c_o3_opts = help_keys(&topo, r1, &op_sess, "clear ospf3 ");
    assert!(
        c_o3_opts.contains(&"neighbor".into()) && c_o3_opts.contains(&"database".into()),
        "clear ospf3 completions missing neighbor/database: {c_o3_opts:?}"
    );
    for cmd in [
        "clear ospf3 neighbor",
        "clear ospf3 neighbor all",
        "clear ospf3 neighbor area 0.0.0.0",
        "clear ospf3 neighbor instance VRF-A",
        "clear ospf3 database",
    ] {
        let (err, out) = op(&mut topo, &mut engine, r1, cmd);
        assert!(!err && out.contains("Cleared OSPF3"), "`{cmd}` failed:\n{out}");
    }
    let (bad_o3, _) = op(&mut topo, &mut engine, r1, "clear ospf3 bogus");
    assert!(bad_o3, "clear ospf3 bogus must fail");

    // 2. `show route instance VRF-A` shows BOTH VRF-A.inet.0 and VRF-A.inet6.0
    let (inst_err, inst_out) = op(&mut topo, &mut engine, r1, "show route instance VRF-A");
    assert!(
        !inst_err
            && inst_out.contains("VRF-A.inet.0:")
            && inst_out.contains("10.101.0.0/24")
            && inst_out.contains("VRF-A.inet6.0:")
            && inst_out.contains("2001:db8:a1::/48"),
        "show route instance VRF-A must display both inet.0 and inet6.0:\n{inst_out}"
    );

    // 3. `show route table inet6.0 summary` counts all IPv6 destinations accurately (not 1!)
    let (sum6_err, sum6_out) = op(&mut topo, &mut engine, r2, "show route table inet6.0 summary");
    assert!(
        !sum6_err && !sum6_out.contains("inet6.0: 1 destinations"),
        "show route table inet6.0 summary must count all IPv6 destinations:\n{sum6_out}"
    );
    assert!(
        sum6_out.contains("inet6.0: ") && sum6_out.contains("Static:"),
        "expected inet6.0 summary breakdown:\n{sum6_out}"
    );

    // 4. `show bgp summary` for pure IPv6 peer omits bogus IPv4 `(act:0/rcv:0)` clutter
    let (bgp_err, bgp_out) = op(&mut topo, &mut engine, r2, "show bgp summary");
    assert!(
        !bgp_err
            && bgp_out.contains("2001:db8:23::2")
            && bgp_out.contains("inet6.0:")
            && !bgp_out.contains("(act:0/rcv:0)"),
        "pure IPv6 BGP peer must NOT display bogus IPv4 (act:0/rcv:0):\n{bgp_out}"
    );

    // 5. `show ospf` & `show ospf3` `overview` & `route` grouped cleanly per instance
    let (_, o_ov) = op(&mut topo, &mut engine, r1, "show ospf overview");
    assert!(
        o_ov.contains("Instance: master") && o_ov.contains("Instance: VRF-A"),
        "show ospf overview must group master and VRF-A separately:\n{o_ov}"
    );
    let (_, o_rt) = op(&mut topo, &mut engine, r1, "show ospf route");
    assert!(
        o_rt.contains("Topology default Route Table:")
            && o_rt.contains("Topology VRF-A Route Table:"),
        "show ospf route must group default and VRF-A separately:\n{o_rt}"
    );
    let (_, o3_ov) = op(&mut topo, &mut engine, r1, "show ospf3 overview");
    assert!(
        o3_ov.contains("Instance: master") && o3_ov.contains("Instance: VRF-A"),
        "show ospf3 overview must group master and VRF-A separately:\n{o3_ov}"
    );
    let (_, o3_rt) = op(&mut topo, &mut engine, r1, "show ospf3 route");
    assert!(
        o3_rt.contains("Topology default Route Table:")
            && o3_rt.contains("Topology VRF-A Route Table:"),
        "show ospf3 route must group default and VRF-A separately:\n{o3_rt}"
    );

    // 6. Unnumbered `family inet6` interface `ping`/`traceroute <v6> interface ge-0/0/0.0` succeeds!
    let (p6_err, p6_out) = op(
        &mut topo,
        &mut engine,
        r1,
        "ping 2001:db8:2::1 interface ge-0/0/0.0 count 2",
    );
    assert!(
        !p6_err && p6_out.contains("bytes from 2001:db8:2::1"),
        "ping <v6> interface on unnumbered family inet6 must succeed:\n{p6_out}"
    );
    let (t6_err, t6_out) = op(
        &mut topo,
        &mut engine,
        r1,
        "traceroute 2001:db8:2::1 interface ge-0/0/0.0",
    );
    assert!(
        !t6_err && t6_out.contains("2001:db8:2::1"),
        "traceroute <v6> interface on unnumbered family inet6 must succeed:\n{t6_out}"
    );

    // 7. IPv6 `ssh`/`telnet` source pre-check rejects down (`disable`) interface's IPv6 address
    let (ssh_down_err, ssh_down_out) = op(
        &mut topo,
        &mut engine,
        r1,
        "ssh admin@2001:db8:2::1 source 2001:db8:d00d::1",
    );
    assert!(
        ssh_down_err && ssh_down_out.contains("Can't assign requested address"),
        "IPv6 ssh with disabled interface source must fail bind check:\n{ssh_down_out}"
    );

    // 8. `compute_forwarding_table_ecmp` & `forwarding_table_allows_ecmp_for_route_v6`
    let r1_dev = &topo.devices[&r1];
    assert!(
        r1_dev.ecmp_load_balance,
        "IPv6 prefix-list ECMP policy must set dev.ecmp_load_balance = true"
    );
    assert!(
        forwarding_table_allows_ecmp_for_route_v6(
            r1_dev,
            "2001:db8:2::1/128".parse().unwrap(),
            Some(RoutingProtocol::Ospf),
            Some("ge-0/0/0")
        ),
        "matching IPv6 prefix in PL-V6 must allow ECMP"
    );
    assert!(
        !forwarding_table_allows_ecmp_for_route_v6(
            r1_dev,
            "2001:db8:99::/48".parse().unwrap(),
            Some(RoutingProtocol::Ospf),
            Some("ge-0/0/0")
        ),
        "non-matching IPv6 prefix must NOT allow ECMP"
    );
}
