use std::net::Ipv4Addr;

use junos_core::{
    browser_fetch, complete_cli, execute_cli_line, execute_pc_command, help_cli, load_from_string,
    save_to_string, BrowserFetchResult, CliSession, DeviceId, DeviceKind, DnsRecord, HostState,
    Ipv4ConfigMode, SimEngine, SimMode, Topology,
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

fn op(topo: &mut Topology, engine: &mut SimEngine, dev: DeviceId, cmd: &str) -> String {
    let mut sess = CliSession::default();
    let out = execute_cli_line(topo, engine, dev, &mut sess, cmd);
    assert!(!out.is_error, "op '{cmd}' failed: {}", out.text);
    out.text
}

fn setup_pc(topo: &mut Topology, id: DeviceId, name: &str, ip: &str, gw: &str) {
    if let Some(d) = topo.devices.get_mut(&id) {
        d.name = name.into();
        if let Some(h) = &mut d.host {
            h.eth0_ip = ip.parse().ok();
            h.gateway = gw.parse().ok();
        }
        HostState::apply_to_device_interfaces(d);
    }
}

#[test]
fn test_srx_zones_host_inbound_traffic_and_ospf_gating() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let pc_trust = topo.add_device(DeviceKind::Pc, [0.0, 0.0]);
    let srx = topo.add_device(DeviceKind::Router, [100.0, 0.0]);
    let pc_untrust = topo.add_device(DeviceKind::Pc, [200.0, 0.0]);
    let r2 = topo.add_device(DeviceKind::Router, [200.0, 100.0]);

    let _ = topo.connect(pc_trust, "eth0", srx, "ge-0/0/1");
    let _ = topo.connect(srx, "ge-0/0/0", pc_untrust, "eth0");
    let _ = topo.connect(srx, "ge-0/0/2", r2, "ge-0/0/0");

    setup_pc(&mut topo, pc_trust, "PC-Trust", "10.0.1.10/24", "10.0.1.1");
    setup_pc(&mut topo, pc_untrust, "PC-Untrust", "203.0.113.10/24", "203.0.113.1");

    // Configure SRX zones: untrust allows ONLY ssh (no ping!), trust allows ping, ospf-zone allows ping (no ospf yet!)
    cfg_commit(
        &mut topo,
        &mut engine,
        srx,
        &[
            "set system host-name SRX300",
            "set interfaces ge-0/0/0 unit 0 family inet address 203.0.113.1/24",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.0.1.1/24",
            "set interfaces ge-0/0/2 unit 0 family inet address 172.16.0.1/30",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/2.0",
            "set security zones security-zone trust interfaces ge-0/0/1.0",
            "set security zones security-zone trust host-inbound-traffic system-services ping",
            "set security zones security-zone untrust interfaces ge-0/0/0.0",
            "set security zones security-zone untrust host-inbound-traffic system-services ssh",
            "set security zones security-zone dmz interfaces ge-0/0/2.0",
            "set security zones security-zone dmz host-inbound-traffic system-services ping",
        ],
    );
    cfg_commit(
        &mut topo,
        &mut engine,
        r2,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 172.16.0.2/30",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/0.0",
        ],
    );

    // Untrust PC cannot ping SRX untrust IP (only ssh allowed), but CAN ssh!
    let ping_untrust = engine.run_ping(&mut topo, pc_untrust, "203.0.113.1".parse().unwrap(), 2);
    assert_eq!(ping_untrust.received, 0, "ping should be blocked by host-inbound-traffic");
    let ssh_untrust = execute_pc_command(&mut topo, &mut engine, pc_untrust, "ssh 203.0.113.1");
    assert!(ssh_untrust.contains("SSH"), "{ssh_untrust}");

    // Trust PC CAN ping SRX trust IP
    let ping_trust = engine.run_ping(&mut topo, pc_trust, "10.0.1.1".parse().unwrap(), 2);
    assert_eq!(ping_trust.received, 2);

    // OSPF must NOT form until `protocols ospf` is permitted on dmz zone
    assert!(topo.devices[&srx].ospf_neighbors.is_empty());

    // Now add interface-level host-inbound-traffic override `ping` on ge-0/0/0.0 and `protocols ospf` on dmz
    cfg_commit(
        &mut topo,
        &mut engine,
        srx,
        &[
            "set security zones security-zone untrust interfaces ge-0/0/0.0 host-inbound-traffic system-services all",
            "set security zones security-zone dmz host-inbound-traffic protocols ospf",
        ],
    );
    let ping_untrust_after =
        engine.run_ping(&mut topo, pc_untrust, "203.0.113.1".parse().unwrap(), 2);
    assert_eq!(ping_untrust_after.received, 2);
    assert_eq!(topo.devices[&srx].ospf_neighbors.len(), 1);

    // Verify show security zones formatting
    let z_out = op(&mut topo, &mut engine, srx, "show security zones");
    assert!(z_out.contains("Security zone: trust") && z_out.contains("ge-0/0/1.0"), "{z_out}");
    assert!(z_out.contains("Security zone: junos-host"), "{z_out}");
    let z_terse = op(&mut topo, &mut engine, srx, "show security zones terse");
    assert!(z_terse.contains("untrust") && z_terse.contains("ge-0/0/0.0"), "{z_terse}");
    let z_det = op(&mut topo, &mut engine, srx, "show security zones trust detail");
    assert!(z_det.contains("Host-inbound-traffic system-services: ping"), "{z_det}");
}

#[test]
fn test_srx_policies_address_book_apps_insert_and_flow_sessions() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let pc_trust = topo.add_device(DeviceKind::Pc, [0.0, 0.0]);
    let srx = topo.add_device(DeviceKind::Router, [100.0, 0.0]);
    let srv_untrust = topo.add_device(DeviceKind::Pc, [200.0, 0.0]);

    let _ = topo.connect(pc_trust, "eth0", srx, "ge-0/0/1");
    let _ = topo.connect(srx, "ge-0/0/0", srv_untrust, "eth0");

    setup_pc(&mut topo, pc_trust, "Client", "10.0.1.10/24", "10.0.1.1");
    setup_pc(&mut topo, srv_untrust, "WebSrv", "203.0.113.10/24", "203.0.113.1");
    if let Some(d) = topo.devices.get_mut(&srv_untrust) {
        if let Some(h) = &mut d.host {
            h.services.http_enabled = true;
        }
    }

    // Before policies are configured, packet-mode forwards normally
    cfg_commit(
        &mut topo,
        &mut engine,
        srx,
        &[
            "set interfaces ge-0/0/1 unit 0 family inet address 10.0.1.1/24",
            "set interfaces ge-0/0/0 unit 0 family inet address 203.0.113.1/24",
            "set security zones security-zone trust interfaces ge-0/0/1.0",
            "set security zones security-zone untrust interfaces ge-0/0/0.0",
        ],
    );
    assert_eq!(
        engine.run_ping(&mut topo, pc_trust, "203.0.113.10".parse().unwrap(), 1).received,
        1
    );

    // Configure address-book, custom app + term + application-set, and ordered security policies
    cfg_commit(
        &mut topo,
        &mut engine,
        srx,
        &[
            "set security address-book global address lan-client 10.0.1.10/32",
            "set security zones security-zone untrust address-book address web-vip 203.0.113.10/32",
            "set security zones security-zone untrust address-book address-set web-servers address web-vip",
            "set applications application custom-web term t1 protocol tcp destination-port 80",
            "set applications application-set corp-apps application custom-web",
            "set security policies default-policy deny-all",
            "set security policies from-zone trust to-zone untrust policy allow-web match source-address lan-client",
            "set security policies from-zone trust to-zone untrust policy allow-web match destination-address web-servers",
            "set security policies from-zone trust to-zone untrust policy allow-web match application corp-apps",
            "set security policies from-zone trust to-zone untrust policy allow-web then permit",
            "set security policies from-zone trust to-zone untrust policy allow-web then log session-init",
            "set security policies from-zone trust to-zone untrust policy allow-web then count",
            "set security policies from-zone trust to-zone untrust policy deny-icmp match source-address any destination-address any application junos-icmp-all",
            "set security policies from-zone trust to-zone untrust policy deny-icmp then deny",
            "set security policies from-zone trust to-zone untrust policy allow-icmp-late match source-address any destination-address any application junos-icmp-all",
            "set security policies from-zone trust to-zone untrust policy allow-icmp-late then permit",
        ],
    );

    // Clear any pre-policy flow sessions
    op(&mut topo, &mut engine, srx, "clear security flow session");

    // HTTP is permitted (even though no untrust->trust return policy exists -> stateful flow session!)
    let http_res = browser_fetch(&mut topo, &mut engine, pc_trust, "http://203.0.113.10/");
    assert!(
        matches!(http_res, BrowserFetchResult::WebPage { status_code: 200, .. }),
        "browser_fetch failed: {http_res:?}"
    );

    // ICMP hits `deny-icmp` BEFORE `allow-icmp-late`
    let blocked = engine.run_ping(&mut topo, pc_trust, "203.0.113.10".parse().unwrap(), 2);
    assert_eq!(blocked.received, 0);

    // Check show security policies, hit-count, match-policies, flow session
    let pols = op(&mut topo, &mut engine, srx, "show security policies");
    assert!(pols.contains("Default policy: deny-all") && pols.contains("allow-web"), "{pols}");
    let hits = op(&mut topo, &mut engine, srx, "show security policies hit-count");
    assert!(hits.contains("allow-web") && hits.contains("deny-icmp"), "{hits}");
    let sess_sum = op(&mut topo, &mut engine, srx, "show security flow session summary");
    assert!(sess_sum.contains("Unicast-sessions: 1"), "{sess_sum}");
    let sess_list = op(&mut topo, &mut engine, srx, "show security flow session protocol tcp");
    assert!(sess_list.contains("10.0.1.10") && sess_list.contains("203.0.113.10"), "{sess_list}");

    let match_out = op(
        &mut topo,
        &mut engine,
        srx,
        "show security match-policies from-zone trust to-zone untrust source-ip 10.0.1.10 destination-ip 203.0.113.10 source-port 50000 destination-port 80 protocol tcp",
    );
    assert!(match_out.contains("allow-web") && match_out.contains("permit"), "{match_out}");

    // Now reorder `allow-icmp-late` BEFORE `deny-icmp` using `insert`!
    cfg_commit(
        &mut topo,
        &mut engine,
        srx,
        &[
            "insert security policies from-zone trust to-zone untrust policy allow-icmp-late before deny-icmp",
        ],
    );
    let permitted = engine.run_ping(&mut topo, pc_trust, "203.0.113.10".parse().unwrap(), 2);
    assert_eq!(permitted.received, 2, "insert before should permit ICMP");

    // Verify clear hit-count & clear flow session
    op(&mut topo, &mut engine, srx, "clear security policies hit-count");
    op(&mut topo, &mut engine, srx, "clear security flow session");
    let sess_after = op(&mut topo, &mut engine, srx, "show security flow session summary");
    assert!(sess_after.contains("Unicast-sessions: 0"), "{sess_after}");
    let logs = op(&mut topo, &mut engine, srx, "show log messages");
    assert!(logs.contains("RT_FLOW_SESSION_CREATE"), "{logs}");
}

#[test]
fn test_srx_destination_nat_port_translation_and_nat_show_clear() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let client = topo.add_device(DeviceKind::Pc, [0.0, 0.0]);
    let srx = topo.add_device(DeviceKind::Router, [100.0, 0.0]);
    let server = topo.add_device(DeviceKind::Pc, [200.0, 0.0]);

    let _ = topo.connect(client, "eth0", srx, "ge-0/0/0");
    let _ = topo.connect(srx, "ge-0/0/1", server, "eth0");

    setup_pc(&mut topo, client, "ExtClient", "198.51.100.10/24", "198.51.100.1");
    setup_pc(&mut topo, server, "IntWeb", "10.0.1.50/24", "10.0.1.1");
    if let Some(d) = topo.devices.get_mut(&server) {
        if let Some(h) = &mut d.host {
            h.services.http_enabled = true;
        }
    }

    cfg_commit(
        &mut topo,
        &mut engine,
        srx,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 198.51.100.1/24",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.0.1.1/24",
            "set security zones security-zone untrust interfaces ge-0/0/0.0",
            "set security zones security-zone trust interfaces ge-0/0/1.0",
            "set security nat destination pool web-pool address 10.0.1.50/32 port 80",
            "set security nat destination rule-set dnat-rs from zone untrust",
            "set security nat destination rule-set dnat-rs rule web-dnat match destination-address 198.51.100.99/32",
            "set security nat destination rule-set dnat-rs rule web-dnat match destination-port 8080",
            "set security nat destination rule-set dnat-rs rule web-dnat then destination-nat pool web-pool",
            "set security policies from-zone untrust to-zone trust policy allow-dnat match source-address any destination-address 10.0.1.50/32 application junos-http",
            "set security policies from-zone untrust to-zone trust policy allow-dnat then permit",
        ],
    );

    // Client requests VIP 198.51.100.99:8080 -> translated to 10.0.1.50:80 -> reply reversed back to 198.51.100.99:8080!
    let http_res = browser_fetch(&mut topo, &mut engine, client, "http://198.51.100.99:8080/");
    assert!(
        matches!(http_res, BrowserFetchResult::WebPage { status_code: 200, .. }),
        "DNAT browser_fetch failed: {http_res:?}"
    );

    let dnat_sum = op(&mut topo, &mut engine, srx, "show security nat destination summary");
    assert!(dnat_sum.contains("Total pools: 1") && dnat_sum.contains("web-dnat"), "{dnat_sum}");
    let dnat_pool = op(&mut topo, &mut engine, srx, "show security nat destination pool all");
    assert!(dnat_pool.contains("web-pool") && dnat_pool.contains("Port: 80"), "{dnat_pool}");
    let dnat_rule = op(&mut topo, &mut engine, srx, "show security nat destination rule all");
    assert!(dnat_rule.contains("Translation hits: 1"), "{dnat_rule}");

    op(&mut topo, &mut engine, srx, "clear security nat destination");
    let dnat_after = op(&mut topo, &mut engine, srx, "show security nat destination rule all");
    assert!(dnat_after.contains("Translation hits: 0"), "{dnat_after}");
}

#[test]
fn test_srx_screen_ike_ipsec_st0_and_alarms() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let srx1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    let srx2 = topo.add_device(DeviceKind::Router, [100.0, 0.0]);
    let _ = topo.connect(srx1, "ge-0/0/0", srx2, "ge-0/0/0");

    let build_vpn_cmds = |local_ip: &str, peer_ip: &str, st_ip: &str| -> Vec<String> {
        vec![
            format!("set interfaces ge-0/0/0 unit 0 family inet address {local_ip}/30"),
            format!("set interfaces st0 unit 0 family inet address {st_ip}/30"),
            "set security screen ids-option untrust-screen icmp ping-death".into(),
            "set security screen ids-option untrust-screen tcp syn-flood".into(),
            "set security zones security-zone untrust interfaces ge-0/0/0.0".into(),
            "set security zones security-zone untrust screen untrust-screen".into(),
            "set security zones security-zone vpn interfaces st0.0".into(),
            "set security ike proposal p1 authentication-method pre-shared-keys".into(),
            "set security ike proposal p1 dh-group group14".into(),
            "set security ike proposal p1 authentication-algorithm sha-256".into(),
            "set security ike proposal p1 encryption-algorithm aes-128-cbc".into(),
            "set security ike policy ikepol mode main".into(),
            "set security ike policy ikepol proposals p1".into(),
            "set security ike policy ikepol pre-shared-key ascii-text secret123".into(),
            "set security ike gateway gw1 ike-policy ikepol".into(),
            format!("set security ike gateway gw1 address {peer_ip}"),
            "set security ike gateway gw1 external-interface ge-0/0/0.0".into(),
            "set security ipsec proposal ip1 protocol esp".into(),
            "set security ipsec proposal ip1 encryption-algorithm aes-128-cbc".into(),
            "set security ipsec policy ipsecpol proposals ip1".into(),
            "set security ipsec vpn site2site bind-interface st0.0".into(),
            "set security ipsec vpn site2site ike gateway gw1".into(),
            "set security ipsec vpn site2site ike ipsec-policy ipsecpol".into(),
        ]
    };

    let c1 = build_vpn_cmds("192.0.2.1", "192.0.2.2", "10.255.255.1");
    let c1_refs: Vec<&str> = c1.iter().map(String::as_str).collect();
    cfg_commit(&mut topo, &mut engine, srx1, &c1_refs);

    let c2 = build_vpn_cmds("192.0.2.2", "192.0.2.1", "10.255.255.2");
    let c2_refs: Vec<&str> = c2.iter().map(String::as_str).collect();
    cfg_commit(&mut topo, &mut engine, srx2, &c2_refs);

    let ike_sa = op(&mut topo, &mut engine, srx1, "show security ike security-associations");
    assert!(ike_sa.contains("UP") && ike_sa.contains("192.0.2.2"), "{ike_sa}");
    let ipsec_sa = op(&mut topo, &mut engine, srx1, "show security ipsec security-associations");
    assert!(ipsec_sa.contains("Total active tunnels: 1") && ipsec_sa.contains("st0.0"), "{ipsec_sa}");
    let st0_terse = op(&mut topo, &mut engine, srx1, "show interfaces terse st0.0");
    assert!(st0_terse.contains("st0.0") && st0_terse.contains("10.255.255.1/30"), "{st0_terse}");

    let scr = op(&mut topo, &mut engine, srx1, "show security screen ids-option untrust-screen");
    assert!(scr.contains("icmp ping-death") && scr.contains("tcp syn-flood"), "{scr}");
    let alarms = op(&mut topo, &mut engine, srx1, "show security alarms");
    assert!(alarms.contains("not enabled"), "{alarms}");

    op(&mut topo, &mut engine, srx1, "clear security ipsec security-associations");
    let ipsec_after = op(&mut topo, &mut engine, srx1, "show security ipsec security-associations");
    assert!(ipsec_after.contains("Total active tunnels: 0"), "{ipsec_after}");
}

#[test]
fn test_config_mode_protect_replace_save_load_file_and_display_xml() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    let mut sess = CliSession::default();
    enter_cfg(&mut topo, &mut engine, r1, &mut sess);

    for cmd in [
        "set system host-name SRX-EDGE",
        "set interfaces ge-0/0/0 description OLD_WAN",
        "set interfaces ge-0/0/0 unit 0 family inet address 10.1.1.1/24",
        "set interfaces ge-0/0/1 description OLD_LAN",
        "protect interfaces ge-0/0/0",
    ] {
        let out = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, cmd);
        assert!(!out.is_error, "'{cmd}' failed: {}", out.text);
    }

    // Protected node blocks mutations
    for blocked in [
        "delete interfaces ge-0/0/0",
        "set interfaces ge-0/0/0 mtu 1500",
        "deactivate interfaces ge-0/0/0",
        "rename interfaces ge-0/0/0 to ge-0/0/5",
        "wildcard delete interfaces ge-0/0/*",
        "load factory-default",
    ] {
        let out = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, blocked);
        assert!(out.is_error && out.text.contains("protected"), "'{blocked}' should be blocked: {}", out.text);
    }

    // `show` renders `protect:`
    let sh = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "show interfaces");
    assert!(sh.text.contains("protect: ge-0/0/0"), "{}", sh.text);

    // `replace pattern` scoped to ge-0/0/1 works, while protected ge-0/0/0 blocks replace inside interfaces
    let rep_blocked = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "replace pattern OLD with NEW");
    assert!(rep_blocked.is_error);

    execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "unprotect interfaces ge-0/0/0");
    let rep_ok = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "replace pattern OLD with NEW");
    assert!(!rep_ok.is_error && rep_ok.text.contains("replaced 2"), "{}", rep_ok.text);

    // `save <filename>`, `run file list/show`, `load override <filename>`, `run file delete`
    let sv = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "save backup.cfg");
    assert!(!sv.is_error && sv.text.contains("backup.cfg"), "{}", sv.text);
    let fl = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "run file list");
    assert!(!fl.is_error && fl.text.contains("backup.cfg"), "{}", fl.text);
    let fs = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "run file show backup.cfg");
    assert!(!fs.is_error && fs.text.contains("NEW_WAN"), "{}", fs.text);

    execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "set system host-name TEMP");
    let ld = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "load override backup.cfg");
    assert!(!ld.is_error, "{}", ld.text);
    let xml = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "show | display xml");
    assert!(xml.text.contains("<configuration>") && xml.text.contains("<host-name>SRX-EDGE</host-name>"), "{}", xml.text);

    let fd = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "run file delete backup.cfg");
    assert!(!fd.is_error);
}

#[test]
fn test_operational_commands_and_srx300_help_completions() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let pc = topo.add_device(DeviceKind::Pc, [0.0, 0.0]);
    let srx = topo.add_device(DeviceKind::Router, [100.0, 0.0]);
    let _ = topo.connect(pc, "eth0", srx, "ge-0/0/0");

    if let Some(d) = topo.devices.get_mut(&pc) {
        if let Some(h) = &mut d.host {
            h.ipv4_mode = Ipv4ConfigMode::Dhcp;
        }
    }

    cfg_commit(
        &mut topo,
        &mut engine,
        srx,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.20.0.1/24",
            "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:20::1/64",
            "set routing-options static route 192.168.50.0/24 discard",
            "set policy-options policy-statement EXP_TEST term 1 from route-filter 192.168.50.0/24",
            "set policy-options policy-statement EXP_TEST term 1 then accept",
            "set access address-assignment pool LAN family inet network 10.20.0.0/24",
            "set access address-assignment pool LAN family inet range r1 low 10.20.0.50",
            "set access address-assignment pool LAN family inet range r1 high 10.20.0.60",
            "set access address-assignment pool LAN family inet dhcp-attributes router 10.20.0.1",
        ],
    );

    // PC DHCP lease populates Junos DHCP binding table
    let dhcp_out = execute_pc_command(&mut topo, &mut engine, pc, "ipconfig /renew");
    assert!(dhcp_out.contains("10.20.0."), "{dhcp_out}");
    let bindings = op(&mut topo, &mut engine, srx, "show dhcp server binding");
    assert!(bindings.contains("10.20.0.") && bindings.contains("LAN"), "{bindings}");
    op(&mut topo, &mut engine, srx, "clear dhcp server binding");
    let bindings_after = op(&mut topo, &mut engine, srx, "show system services dhcp binding");
    assert!(bindings_after.contains("Total DHCP server bindings: 0"), "{bindings_after}");

    // Show route filters & test policy
    let r_sum = op(&mut topo, &mut engine, srx, "show route summary");
    assert!(r_sum.contains("Static:") && r_sum.contains("Direct:"), "{r_sum}");
    let r_proto = op(&mut topo, &mut engine, srx, "show route protocol static");
    assert!(r_proto.contains("192.168.50.0/24") && !r_proto.contains("10.20.0.0/24"), "{r_proto}");
    let r_terse = op(&mut topo, &mut engine, srx, "show route terse");
    assert!(r_terse.contains("Destination") && r_terse.contains("192.168.50.0/24"), "{r_terse}");
    let t_pol = op(&mut topo, &mut engine, srx, "test policy EXP_TEST 192.168.50.0/24");
    assert!(t_pol.contains("Accepted"), "{t_pol}");
    let s_pol = op(&mut topo, &mut engine, srx, "show policy EXP_TEST");
    assert!(s_pol.contains("Policy EXP_TEST"), "{s_pol}");

    // System, chassis, ipv6 neighbors, reboot
    assert!(op(&mut topo, &mut engine, srx, "show system processes").contains("flowd_srx"));
    assert!(op(&mut topo, &mut engine, srx, "show chassis routing-engine").contains("Master"));
    assert!(op(&mut topo, &mut engine, srx, "show ipv6 neighbors").contains("Total entries: 0"));
    op(&mut topo, &mut engine, srx, "clear ipv6 neighbors");
    op(&mut topo, &mut engine, srx, "clear firewall all");
    let rb = op(&mut topo, &mut engine, srx, "request system reboot");
    assert!(rb.contains("System rebooted cleanly"), "{rb}");
    assert_eq!(topo.devices[&srx].name, "R1");

    // Verify help & completions
    let dev = topo.devices.get(&srx).unwrap();
    let sess = CliSession::default();
    let sh_sec = help_cli(dev, &sess, "show security ");
    let sec_keys: Vec<_> = sh_sec.iter().map(|(k, _)| k.as_str()).collect();
    assert!(sec_keys.contains(&"zones") && sec_keys.contains(&"policies") && sec_keys.contains(&"match-policies"));

    let mut cfg_sess = CliSession::default();
    execute_cli_line(&mut topo, &mut engine, srx, &mut cfg_sess, "configure");
    let cfg_top = help_cli(topo.devices.get(&srx).unwrap(), &cfg_sess, "");
    let top_keys: Vec<_> = cfg_top.iter().map(|(k, _)| k.as_str()).collect();
    assert!(top_keys.contains(&"insert") && top_keys.contains(&"protect") && top_keys.contains(&"replace"));

    let (comp, _) = complete_cli(topo.devices.get(&srx).unwrap(), &cfg_sess, "set appl");
    assert_eq!(comp, "set applications ");
}

#[test]
fn test_jlab_v1_backwards_compat_with_srx_fields() {
    let mut topo = Topology::new();
    let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    let mut engine = SimEngine::new();
    cfg_commit(
        &mut topo,
        &mut engine,
        r1,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24",
            "set security zones security-zone trust interfaces ge-0/0/0.0",
        ],
    );
    let json = save_to_string("SRX-Compat", &topo).unwrap();
    let loaded = load_from_string(&json).unwrap();
    assert!(loaded.topology.devices[&r1]
        .security
        .zones
        .contains_key("trust"));

    // Simulate legacy v1 JSON without `protected` / `saved_files`
    let stripped = json.replace("\"saved_files\": {},", "");
    let loaded2 = load_from_string(&stripped).unwrap();
    assert_eq!(loaded2.topology.devices[&r1].name, "R1");
    let _ = Ipv4Addr::UNSPECIFIED;
}

#[test]
fn test_p0_1_return_nat_ttl_flow_counters_and_snat_dnat_combo() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let client = topo.add_device(DeviceKind::Pc, [0.0, 0.0]);
    let srx = topo.add_device(DeviceKind::Router, [100.0, 0.0]);
    let server = topo.add_device(DeviceKind::Pc, [200.0, 0.0]);

    let _ = topo.connect(client, "eth0", srx, "ge-0/0/1");
    let _ = topo.connect(srx, "ge-0/0/0", server, "eth0");

    setup_pc(&mut topo, client, "Client", "10.0.1.10/24", "10.0.1.1");
    setup_pc(&mut topo, server, "Srv", "172.16.0.10/24", "172.16.0.1");
    if let Some(d) = topo.devices.get_mut(&server) {
        if let Some(h) = &mut d.host {
            h.services.http_enabled = true;
        }
    }

    cfg_commit(
        &mut topo,
        &mut engine,
        srx,
        &[
            "set interfaces ge-0/0/1 unit 0 family inet address 10.0.1.1/24",
            "set interfaces ge-0/0/0 unit 0 family inet address 172.16.0.1/24",
            "set security zones security-zone trust interfaces ge-0/0/1.0",
            "set security zones security-zone dmz interfaces ge-0/0/0.0",
            "set security nat destination pool srv-pool address 172.16.0.10/32 port 80",
            "set security nat destination rule-set dnat-rs from zone trust",
            "set security nat destination rule-set dnat-rs rule r-dnat match destination-address 198.51.100.99/32",
            "set security nat destination rule-set dnat-rs rule r-dnat match destination-port 8080",
            "set security nat destination rule-set dnat-rs rule r-dnat then destination-nat pool srv-pool",
            "set security nat source rule-set snat-rs from zone trust",
            "set security nat source rule-set snat-rs to zone dmz",
            "set security nat source rule-set snat-rs rule r-snat match source-address 10.0.1.0/24",
            "set security nat source rule-set snat-rs rule r-snat then source-nat interface",
            "set security policies default-policy deny-all",
            "set security policies from-zone trust to-zone dmz policy allow-http match source-address any destination-address 172.16.0.10/32 application junos-http",
            "set security policies from-zone trust to-zone dmz policy allow-http then permit",
        ],
    );

    // SNAT + DNAT combo must succeed end-to-end and update return flow-session counters
    let http_res = browser_fetch(&mut topo, &mut engine, client, "http://198.51.100.99:8080/");
    assert!(
        matches!(http_res, BrowserFetchResult::WebPage { status_code: 200, .. }),
        "SNAT+DNAT combo failed: {http_res:?}"
    );
    let sess = &topo.devices[&srx].security.flow_sessions;
    assert_eq!(sess.len(), 1, "expected 1 flow session, got: {sess:?}");
    assert!(
        sess[0].packets >= 2 && sess[0].bytes >= 128,
        "return packet must update flow session counters: {:?}",
        sess[0]
    );

    // Verify return-path NAT decrements TTL on the return packet (simulation mode hop trace)
    engine.mode = SimMode::Simulation;
    let _ = engine.run_ping(&mut topo, client, "172.16.0.10".parse().unwrap(), 1);
    let mut saw_ttl_dec_return = false;
    let mut steps = 0usize;
    while engine.has_pending_events() && steps < 20 {
        for rec in engine.step_simulation(&mut topo) {
            if rec
                .decisions
                .iter()
                .any(|d| d.contains("Source NAT reverse translation"))
                && rec
                    .decisions
                    .iter()
                    .any(|d| d.contains("TTL decremented to 63"))
            {
                saw_ttl_dec_return = true;
            }
        }
        steps += 1;
    }
    engine.mode = SimMode::Realtime;
    assert!(
        saw_ttl_dec_return,
        "return-path NAT must decrement TTL through normal forwarding pipeline"
    );
}

#[test]
fn test_p0_2_dnat_not_recorded_when_security_policy_denies() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let client = topo.add_device(DeviceKind::Pc, [0.0, 0.0]);
    let srx = topo.add_device(DeviceKind::Router, [100.0, 0.0]);
    let server = topo.add_device(DeviceKind::Pc, [200.0, 0.0]);

    let _ = topo.connect(client, "eth0", srx, "ge-0/0/0");
    let _ = topo.connect(srx, "ge-0/0/1", server, "eth0");
    setup_pc(&mut topo, client, "Client", "198.51.100.10/24", "198.51.100.1");
    setup_pc(&mut topo, server, "Srv", "10.0.1.50/24", "10.0.1.1");
    if let Some(d) = topo.devices.get_mut(&server) {
        if let Some(h) = &mut d.host {
            h.services.http_enabled = true;
        }
    }

    cfg_commit(
        &mut topo,
        &mut engine,
        srx,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 198.51.100.1/24",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.0.1.1/24",
            "set security zones security-zone untrust interfaces ge-0/0/0.0",
            "set security zones security-zone trust interfaces ge-0/0/1.0",
            "set security nat destination pool web-pool address 10.0.1.50/32 port 80",
            "set security nat destination rule-set dnat-rs from zone untrust",
            "set security nat destination rule-set dnat-rs rule web-dnat match destination-address 198.51.100.99/32",
            "set security nat destination rule-set dnat-rs rule web-dnat match destination-port 8080",
            "set security nat destination rule-set dnat-rs rule web-dnat then destination-nat pool web-pool",
            "set security policies default-policy deny-all",
        ],
    );

    let res = browser_fetch(&mut topo, &mut engine, client, "http://198.51.100.99:8080/");
    assert!(!matches!(res, BrowserFetchResult::WebPage { .. }));
    let dnat_rule = op(&mut topo, &mut engine, srx, "show security nat destination rule all");
    assert!(
        dnat_rule.contains("Translation hits: 0"),
        "denied packet must not increment DNAT hit_count: {dnat_rule}"
    );
    assert!(
        topo.devices[&srx].security.dnat_reverse.is_empty(),
        "denied packet must not leave phantom dnat_reverse entry"
    );
}

#[test]
fn test_p0_3_unbound_interface_denied_when_security_policies_active() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let pc_trust = topo.add_device(DeviceKind::Pc, [0.0, 0.0]);
    let srx = topo.add_device(DeviceKind::Router, [100.0, 0.0]);
    let pc_unbound = topo.add_device(DeviceKind::Pc, [200.0, 0.0]);

    let _ = topo.connect(pc_trust, "eth0", srx, "ge-0/0/1");
    let _ = topo.connect(srx, "ge-0/0/0", pc_unbound, "eth0");
    setup_pc(&mut topo, pc_trust, "TrustPC", "10.0.1.10/24", "10.0.1.1");
    setup_pc(&mut topo, pc_unbound, "UnboundPC", "203.0.113.10/24", "203.0.113.1");

    // Only ge-0/0/1.0 is bound to a zone; ge-0/0/0.0 is unbound!
    cfg_commit(
        &mut topo,
        &mut engine,
        srx,
        &[
            "set interfaces ge-0/0/1 unit 0 family inet address 10.0.1.1/24",
            "set interfaces ge-0/0/0 unit 0 family inet address 203.0.113.1/24",
            "set security zones security-zone trust interfaces ge-0/0/1.0",
            "set security policies default-policy deny-all",
        ],
    );

    assert_eq!(
        engine.run_ping(&mut topo, pc_trust, "203.0.113.10".parse().unwrap(), 2).received,
        0,
        "transit traffic to unbound egress interface must be denied in flow mode"
    );
    assert_eq!(
        engine.run_ping(&mut topo, pc_unbound, "10.0.1.10".parse().unwrap(), 2).received,
        0,
        "transit traffic from unbound ingress interface must be denied in flow mode"
    );
}

#[test]
fn test_p0_4_dns_response_matches_stateful_flow_session_under_deny_all() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let pc = topo.add_device(DeviceKind::Pc, [0.0, 0.0]);
    let srx = topo.add_device(DeviceKind::Router, [100.0, 0.0]);
    let dns_srv = topo.add_device(DeviceKind::Pc, [200.0, 0.0]);

    let _ = topo.connect(pc, "eth0", srx, "ge-0/0/1");
    let _ = topo.connect(srx, "ge-0/0/0", dns_srv, "eth0");
    setup_pc(&mut topo, pc, "Client", "10.0.1.10/24", "10.0.1.1");
    setup_pc(&mut topo, dns_srv, "DnsSrv", "203.0.113.10/24", "203.0.113.1");
    if let Some(d) = topo.devices.get_mut(&pc) {
        if let Some(h) = &mut d.host {
            h.dns = Some("203.0.113.10".parse().unwrap());
        }
    }
    if let Some(d) = topo.devices.get_mut(&dns_srv) {
        if let Some(h) = &mut d.host {
            h.services.dns_enabled = true;
            h.services.dns_records.push(DnsRecord {
                hostname: "www.lab.local".into(),
                ipv4: Some("198.51.100.55".parse().unwrap()),
                ipv6: None,
            });
        }
    }

    cfg_commit(
        &mut topo,
        &mut engine,
        srx,
        &[
            "set interfaces ge-0/0/1 unit 0 family inet address 10.0.1.1/24",
            "set interfaces ge-0/0/0 unit 0 family inet address 203.0.113.1/24",
            "set security zones security-zone trust interfaces ge-0/0/1.0",
            "set security zones security-zone untrust interfaces ge-0/0/0.0",
            "set security policies default-policy deny-all",
            "set security policies from-zone trust to-zone untrust policy allow-dns match source-address any destination-address any application junos-dns-udp",
            "set security policies from-zone trust to-zone untrust policy allow-dns then permit",
        ],
    );

    let ns = execute_pc_command(&mut topo, &mut engine, pc, "nslookup www.lab.local");
    assert!(
        ns.contains("198.51.100.55"),
        "DNS response must return via stateful flow session under deny-all: {ns}"
    );
}

#[test]
fn test_p0_5_insert_updates_partial_eq_compare_exit_and_commit_confirmed() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let pc1 = topo.add_device(DeviceKind::Pc, [0.0, 0.0]);
    let srx = topo.add_device(DeviceKind::Router, [100.0, 0.0]);
    let pc2 = topo.add_device(DeviceKind::Pc, [200.0, 0.0]);
    let _ = topo.connect(pc1, "eth0", srx, "ge-0/0/1");
    let _ = topo.connect(srx, "ge-0/0/0", pc2, "eth0");
    setup_pc(&mut topo, pc1, "PC1", "10.0.1.10/24", "10.0.1.1");
    setup_pc(&mut topo, pc2, "PC2", "203.0.113.10/24", "203.0.113.1");

    cfg_commit(
        &mut topo,
        &mut engine,
        srx,
        &[
            "set interfaces ge-0/0/1 unit 0 family inet address 10.0.1.1/24",
            "set interfaces ge-0/0/0 unit 0 family inet address 203.0.113.1/24",
            "set security zones security-zone trust interfaces ge-0/0/1.0",
            "set security zones security-zone untrust interfaces ge-0/0/0.0",
            "set security policies from-zone trust to-zone untrust policy p_deny match source-address any destination-address any application any",
            "set security policies from-zone trust to-zone untrust policy p_deny then deny",
            "set security policies from-zone trust to-zone untrust policy p_allow match source-address any destination-address any application any",
            "set security policies from-zone trust to-zone untrust policy p_allow then permit",
        ],
    );
    assert_eq!(
        engine.run_ping(&mut topo, pc1, "203.0.113.10".parse().unwrap(), 1).received,
        0
    );

    let mut sess = CliSession::default();
    enter_cfg(&mut topo, &mut engine, srx, &mut sess);
    let cc = execute_cli_line(&mut topo, &mut engine, srx, &mut sess, "commit confirmed 5");
    assert!(!cc.is_error, "{}", cc.text);

    let ins = execute_cli_line(
        &mut topo,
        &mut engine,
        srx,
        &mut sess,
        "insert security policies from-zone trust to-zone untrust policy p_allow before p_deny",
    );
    assert!(!ins.is_error, "{}", ins.text);

    assert!(
        topo.devices[&srx].junos.as_ref().unwrap().has_uncommitted_changes(),
        "insert reordering must mark uncommitted changes"
    );
    let cmp = execute_cli_line(&mut topo, &mut engine, srx, &mut sess, "show | compare");
    assert!(
        !cmp.text.contains("No differences"),
        "show | compare must show insert reordering diff: {}",
        cmp.text
    );
    let ex = execute_cli_line(&mut topo, &mut engine, srx, &mut sess, "exit");
    assert!(
        ex.text.contains("uncommitted changes"),
        "exit must warn about uncommitted insert: {}",
        ex.text
    );
    enter_cfg(&mut topo, &mut engine, srx, &mut sess);

    // Committing while commit_confirmed is active must commit the reordered candidate
    let c2 = execute_cli_line(&mut topo, &mut engine, srx, &mut sess, "commit");
    assert!(!c2.is_error, "{}", c2.text);
    assert_eq!(
        engine.run_ping(&mut topo, pc1, "203.0.113.10".parse().unwrap(), 1).received,
        1,
        "commit after commit confirmed + insert must apply reordered policies"
    );
}

#[test]
fn test_p0_6_protect_leaf_pair_roundtrip_and_guards() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    let mut sess = CliSession::default();
    enter_cfg(&mut topo, &mut engine, r1, &mut sess);

    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "set system host-name SRX1").is_error);
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "protect system host-name").is_error);
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "save p.cfg").is_error);

    // Direct CLI overwrites/deletes/deactivates must be blocked
    for cmd in [
        "set system host-name SRX2",
        "deactivate system host-name",
        "delete system",
    ] {
        let out = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, cmd);
        assert!(out.is_error, "'{cmd}' must fail on protected leaf-pair: {}", out.text);
    }

    // Round-trip save -> unprotect -> load override -> must keep protection on ["system", "host-name"]
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "unprotect system host-name").is_error);
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "load override p.cfg").is_error);

    let after_reload = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "set system host-name SRX2");
    assert!(
        after_reload.is_error && after_reload.text.contains("protected"),
        "loaded protect: host-name SRX1; must protect host-name node: {}",
        after_reload.text
    );
    let ds = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "show | display set");
    assert!(ds.text.contains("set system host-name SRX1") && !ds.text.contains("SRX2"), "{}", ds.text);

    // load merge / load set with deactivate or overwrite must not mutate protected host-name
    execute_cli_line(
        &mut topo,
        &mut engine,
        r1,
        &mut sess,
        "load set terminal\nset system host-name SRX3\ndeactivate system host-name\n^D",
    );
    let ds2 = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "show | display set");
    assert!(ds2.text.contains("set system host-name SRX1") && !ds2.text.contains("SRX3") && !ds2.text.contains("deactivate system host-name"), "{}", ds2.text);
}

#[test]
fn test_p1_1_to_p1_6_commands_and_validation() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let pc = topo.add_device(DeviceKind::Pc, [0.0, 0.0]);
    let srx = topo.add_device(DeviceKind::Router, [100.0, 0.0]);
    let srv = topo.add_device(DeviceKind::Pc, [200.0, 0.0]);

    let _ = topo.connect(pc, "eth0", srx, "ge-0/0/1");
    let _ = topo.connect(srx, "ge-0/0/0", srv, "eth0");
    if let Some(d) = topo.devices.get_mut(&pc) {
        if let Some(h) = &mut d.host {
            h.ipv4_mode = Ipv4ConfigMode::Dhcp;
        }
    }
    setup_pc(&mut topo, srv, "Srv", "203.0.113.10/24", "203.0.113.1");

    // P1-5: DHCP server blocked when host-inbound-traffic allows only ping
    cfg_commit(
        &mut topo,
        &mut engine,
        srx,
        &[
            "set interfaces ge-0/0/1 unit 0 family inet address 10.20.0.1/24",
            "set interfaces ge-0/0/0 unit 0 family inet address 203.0.113.1/24",
            "set routing-options static route 192.168.77.0/24 discard",
            "set access address-assignment pool LAN family inet network 10.20.0.0/24",
            "set access address-assignment pool LAN family inet range r1 low 10.20.0.50",
            "set access address-assignment pool LAN family inet range r1 high 10.20.0.60",
            "set security zones security-zone trust interfaces ge-0/0/1.0",
            "set security zones security-zone trust host-inbound-traffic system-services ping",
            "set security zones security-zone untrust interfaces ge-0/0/0.0",
            "set security policies default-policy deny-all",
            "set security policies from-zone trust to-zone untrust policy p1 match source-address any destination-address any application any",
            "set security policies from-zone trust to-zone untrust policy p1 then permit",
            "set security policies from-zone trust to-zone untrust policy p1 then log session-init",
            "set security policies global policy g1 match source-address any destination-address any application any from-zone trust to-zone dmz",
            "set security policies global policy g1 then permit",
            "set security ike proposal p1 authentication-method pre-shared-keys",
            "set security ike proposal p1 dh-group group14",
            "set security ike proposal p1 authentication-algorithm sha-256",
            "set security ike proposal p1 encryption-algorithm aes-128-cbc",
            "set security ike policy ikepol mode main",
            "set security ike policy ikepol proposals p1",
            "set security ike policy ikepol pre-shared-key ascii-text secret123",
            "set security ike gateway gw1 ike-policy ikepol",
            "set security ike gateway gw1 address 192.0.2.2",
            "set security ike gateway gw1 external-interface ge-0/0/0.0",
        ],
    );
    let dhcp_blocked = execute_pc_command(&mut topo, &mut engine, pc, "ipconfig /renew");
    assert!(
        !dhcp_blocked.contains("10.20.0.5"),
        "DHCP must be blocked when host-inbound-traffic denies dhcp: {dhcp_blocked}"
    );
    cfg_commit(
        &mut topo,
        &mut engine,
        srx,
        &["set security zones security-zone trust host-inbound-traffic system-services dhcp"],
    );
    let dhcp_ok = execute_pc_command(&mut topo, &mut engine, pc, "ipconfig /renew");
    assert!(dhcp_ok.contains("10.20.0."), "DHCP should succeed after allowing dhcp: {dhcp_ok}");

    // P1-1: show security log + help completion
    assert_eq!(engine.run_ping(&mut topo, pc, "203.0.113.10".parse().unwrap(), 1).received, 1);
    let sec_log = op(&mut topo, &mut engine, srx, "show security log");
    assert!(sec_log.contains("RT_FLOW_SESSION_CREATE"), "{sec_log}");
    let sec_help = help_cli(&topo.devices[&srx], &CliSession::default(), "show security ");
    assert!(sec_help.iter().any(|(k, _)| k == "log"));

    // P1-2: standalone ike gateway shows UP, clear security ike security-associations clears it, invalid subcommands error
    let ike_up = op(&mut topo, &mut engine, srx, "show security ike security-associations");
    assert!(ike_up.contains("UP") && ike_up.contains("192.0.2.2"), "{ike_up}");
    op(&mut topo, &mut engine, srx, "clear security ike security-associations");
    let ike_down = op(&mut topo, &mut engine, srx, "show security ike security-associations");
    assert!(!ike_down.contains("UP") && ike_down.contains("DOWN"), "{ike_down}");

    // P1-3: show route protocol static summary counts + invalid table/proto rejection
    let r_static = op(&mut topo, &mut engine, srx, "show route protocol static");
    assert!(
        r_static.contains("1 destinations, 1 routes (1 active"),
        "show route protocol static header must reflect filtered count: {r_static}"
    );

    let mut sess = CliSession::default();
    for bad in [
        "show route bogus",
        "show route protocol invalid",
        "show security ike bogus",
        "show security ipsec bogus",
        "clear security ike bogus",
        "clear security ipsec bogus",
        "show security policies bogus",
        "show security match-policies from-zone trust to-zone untrust source-ip 10.20.0.50 destination-ip 203.0.113.10 protcol udp",
        "show security flow session foo",
        "clear dhcp foo",
        "clear dhcp server foo",
        "clear ospf neighbor bogus_target",
    ] {
        let out = execute_cli_line(&mut topo, &mut engine, srx, &mut sess, bad);
        assert!(out.is_error, "'{bad}' should be rejected, got: {}", out.text);
    }

    // P1-4: match-policies global to-zone check (g1 is trust -> dmz, must NOT match trust -> untrust!)
    let mp = op(
        &mut topo,
        &mut engine,
        srx,
        "show security match-policies from-zone trust to-zone untrust source-ip 10.20.0.50 destination-ip 203.0.113.10 protocol tcp",
    );
    assert!(mp.contains("p1"), "{mp}");
    let mp_dmz = op(
        &mut topo,
        &mut engine,
        srx,
        "show security match-policies from-zone trust to-zone dmz source-ip 10.20.0.50 destination-ip 203.0.113.10 protocol tcp",
    );
    assert!(mp_dmz.contains("g1"), "{mp_dmz}");
}

#[test]
fn test_p1_7_p1_8_live_srx300_completions() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let srx = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    cfg_commit(
        &mut topo,
        &mut engine,
        srx,
        &[
            "set security zones security-zone trust interfaces ge-0/0/1.0",
            "set security zones security-zone untrust interfaces ge-0/0/0.0",
            "set security policies from-zone trust to-zone untrust policy p1 match source-address any destination-address any application any",
            "set security policies from-zone trust to-zone untrust policy p1 then permit",
            "set security policies from-zone trust to-zone untrust policy p2 match source-address any destination-address any application any",
            "set security policies from-zone trust to-zone untrust policy p2 then deny",
        ],
    );

    let dev = &topo.devices[&srx];
    let op_sess = CliSession::default();
    let keys = |sess: &CliSession, line: &str| -> Vec<String> {
        help_cli(dev, sess, line).into_iter().map(|(k, _)| k).collect()
    };

    // P1-8 operational completions
    assert!(keys(&op_sess, "show route table inet.0 ").contains(&"protocol".into()));
    assert!(keys(&op_sess, "show security policies from-zone trust to-zone untrust ").contains(&"detail".into()));
    let mp_zone = keys(&op_sess, "show security match-policies from-zone ");
    assert!(mp_zone.contains(&"trust".into()) && !mp_zone.contains(&"from-zone".into()));
    let mp_proto = keys(&op_sess, "show security match-policies protocol ");
    assert!(mp_proto.contains(&"tcp".into()) && !mp_proto.contains(&"destination-ip".into()));
    let flow_proto = keys(&op_sess, "show security flow session protocol ");
    assert!(flow_proto.contains(&"tcp".into()) && flow_proto.contains(&"udp".into()));
    let ping_flags = keys(&op_sess, "ping 1.1.1.1 rapid ");
    assert!(!ping_flags.contains(&"rapid".into()) && ping_flags.contains(&"count".into()));
    let tr_flags = keys(&op_sess, "traceroute 1.1.1.1 ttl 5 ");
    assert!(!tr_flags.contains(&"ttl".into()) && tr_flags.contains(&"source".into()));

    // P1-7 & P1-8 config completions
    let mut cfg_sess = CliSession::default();
    enter_cfg(&mut topo, &mut engine, srx, &mut cfg_sess);
    let dev = &topo.devices[&srx];
    let ckeys = |line: &str| -> Vec<String> {
        help_cli(dev, &cfg_sess, line).into_iter().map(|(k, _)| k).collect()
    };
    let dpool = ckeys("set security nat destination pool p1 address 10.0.0.1/32 ");
    assert!(dpool.contains(&"port".into()) && dpool.contains(&"to".into()));
    let snat_from = ckeys("set security nat source rule-set rs1 from ");
    assert!(snat_from.contains(&"zone".into()) && snat_from.contains(&"interface".into()));
    assert!(ckeys("set security nat source rule-set rs1 rule r1 then source-nat ").contains(&"interface".into()));
    assert!(ckeys("set security nat destination rule-set rs1 rule r1 then destination-nat ").contains(&"pool".into()));
    assert!(ckeys("set security nat static rule-set rs1 rule r1 then static-nat ").contains(&"prefix".into()));
    assert_eq!(ckeys("set security address-book ab1 attach "), vec!["zone".to_string()]);
    assert!(ckeys("set security policies from-zone trust to-zone untrust policy p1 match source-address ").contains(&"any".into()));
    assert!(ckeys("set security zones security-zone trust interfaces ").contains(&"ge-0/0/2.0".into()));

    let ins_before = ckeys("insert security policies from-zone trust to-zone untrust policy p1 before ");
    assert!(ins_before.contains(&"p2".into()) && !ins_before.contains(&"p1".into()));
    let ins_done = ckeys("insert security policies from-zone trust to-zone untrust policy p1 before p2 ");
    assert!(!ins_done.contains(&"<target>".into()));
}

#[test]
fn test_p2_1_to_p2_3_model_ipv6_ping_size_and_xml_edit_path() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    let r2 = topo.add_device(DeviceKind::Router, [100.0, 0.0]);
    let _ = topo.connect(r1, "ge-0/0/0", r2, "ge-0/0/0");

    // P2-1: Plain router is consistent (vMX-Lite / RE-vMX-Lite)
    assert!(op(&mut topo, &mut engine, r1, "show version").contains("vMX-Lite"));
    assert!(op(&mut topo, &mut engine, r1, "show chassis hardware").contains("vMX-Lite"));
    assert!(op(&mut topo, &mut engine, r1, "show chassis routing-engine").contains("RE-vMX-Lite"));

    cfg_commit(
        &mut topo,
        &mut engine,
        r1,
        &[
            "set system host-name SRX-P2",
            "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:20::1/64",
            "set security zones security-zone trust interfaces ge-0/0/0.0",
        ],
    );
    cfg_commit(
        &mut topo,
        &mut engine,
        r2,
        &["set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:20::2/64"],
    );

    // P2-1: SRX-configured router is consistent (SRX300 / RE-SRX300)
    assert!(op(&mut topo, &mut engine, r1, "show version").contains("SRX300"));
    assert!(op(&mut topo, &mut engine, r1, "show chassis hardware").contains("SRX300"));
    assert!(op(&mut topo, &mut engine, r1, "show chassis routing-engine").contains("RE-SRX300"));

    // P2-2: IPv6 ping size updates byte count in reply
    let p6 = op(&mut topo, &mut engine, r1, "ping 2001:db8:20::2 count 1 size 200");
    assert!(p6.contains("208 bytes from 2001:db8:20::2"), "{p6}");

    // P2-3: display xml under [edit system] wraps tags in <system>
    let mut sess = CliSession::default();
    enter_cfg(&mut topo, &mut engine, r1, &mut sess);
    execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "edit system");
    let xml = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "show | display xml");
    assert!(
        xml.text.contains("<configuration>")
            && xml.text.contains("<system>")
            && xml.text.contains("<host-name>SRX-P2</host-name>")
            && xml.text.contains("</system>"),
        "{}",
        xml.text
    );
}
