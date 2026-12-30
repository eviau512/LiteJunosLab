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
    let srx = topo.add_device(DeviceKind::Srx, [100.0, 0.0]);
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
    let srx = topo.add_device(DeviceKind::Srx, [100.0, 0.0]);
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

    // P0-1: Once security zones are configured without policies, Default Deny blocks transit traffic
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
        0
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
    let srx = topo.add_device(DeviceKind::Srx, [100.0, 0.0]);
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
            "set security nat proxy-arp interface ge-0/0/0.0 address 198.51.100.99/32",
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
    let srx1 = topo.add_device(DeviceKind::Srx, [0.0, 0.0]);
    let srx2 = topo.add_device(DeviceKind::Srx, [100.0, 0.0]);
    let _ = topo.connect(srx1, "ge-0/0/0", srx2, "ge-0/0/0");

    let build_vpn_cmds = |local_ip: &str, peer_ip: &str, st_ip: &str| -> Vec<String> {
        vec![
            format!("set interfaces ge-0/0/0 unit 0 family inet address {local_ip}/30"),
            format!("set interfaces st0 unit 0 family inet address {st_ip}/30"),
            "set security screen ids-option untrust-screen icmp ping-death".into(),
            "set security screen ids-option untrust-screen tcp syn-flood".into(),
            "set security zones security-zone untrust interfaces ge-0/0/0.0".into(),
            "set security zones security-zone untrust host-inbound-traffic system-services ike".into(),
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
    let srx = topo.add_device(DeviceKind::Srx, [100.0, 0.0]);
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
            "set security zones security-zone trust interfaces ge-0/0/0.0 host-inbound-traffic system-services dhcp",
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
    assert_eq!(topo.devices[&srx].name, "SRX1");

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
    let r1 = topo.add_device(DeviceKind::Srx, [0.0, 0.0]);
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
    assert_eq!(loaded2.topology.devices[&r1].name, "SRX1");
    let _ = Ipv4Addr::UNSPECIFIED;
}

#[test]
fn test_p0_1_return_nat_ttl_flow_counters_and_snat_dnat_combo() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let client = topo.add_device(DeviceKind::Pc, [0.0, 0.0]);
    let srx = topo.add_device(DeviceKind::Srx, [100.0, 0.0]);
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
    let _ = engine.probe_http(&mut topo, client, "172.16.0.10".parse().unwrap(), 80, "/");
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
    let srx = topo.add_device(DeviceKind::Srx, [100.0, 0.0]);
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
            "set security nat proxy-arp interface ge-0/0/0.0 address 198.51.100.99/32",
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
    let srx = topo.add_device(DeviceKind::Srx, [100.0, 0.0]);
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
    let srx = topo.add_device(DeviceKind::Srx, [100.0, 0.0]);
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
    let srx = topo.add_device(DeviceKind::Srx, [100.0, 0.0]);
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
    let srx = topo.add_device(DeviceKind::Srx, [100.0, 0.0]);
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
            "set security zones security-zone untrust host-inbound-traffic system-services ike",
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

    // P1-2: unreachable peer IP in a multi-device topology stays DOWN (never fakes UP), and clear/invalid subcommands still work
    let ike_sa = op(&mut topo, &mut engine, srx, "show security ike security-associations");
    assert!(ike_sa.contains("DOWN") && ike_sa.contains("192.0.2.2"), "{ike_sa}");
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
    let srx = topo.add_device(DeviceKind::Srx, [0.0, 0.0]);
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
    let r_plain = topo.add_device(DeviceKind::Router, [-100.0, 0.0]);
    let r1 = topo.add_device(DeviceKind::Srx, [0.0, 0.0]);
    let r2 = topo.add_device(DeviceKind::Router, [100.0, 0.0]);
    let _ = topo.connect(r1, "ge-0/0/0", r2, "ge-0/0/0");

    // P2-1: Plain router is consistent (vMX-Lite / RE-vMX-Lite) and never masquerades as SRX300
    assert!(op(&mut topo, &mut engine, r_plain, "show version").contains("vMX-Lite"));
    assert!(op(&mut topo, &mut engine, r_plain, "show chassis hardware").contains("vMX-Lite"));
    assert!(op(&mut topo, &mut engine, r_plain, "show chassis routing-engine").contains("RE-vMX-Lite"));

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

    // P2-1: SRX device is consistent (SRX300 / RE-SRX300)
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

fn setup_pc_v6(topo: &mut Topology, id: DeviceId, name: &str, ipv6: &str, gw6: &str) {
    if let Some(d) = topo.devices.get_mut(&id) {
        d.name = name.into();
        if let Some(h) = &mut d.host {
            h.eth0_ipv6 = ipv6.parse().ok();
            h.ipv6_gateway = gw6.parse().ok();
        }
        HostState::apply_to_device_interfaces(d);
    }
}

#[test]
fn test_deep_p0_1_ipv6_zones_policies_host_inbound_and_flow_sessions() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let pc_trust = topo.add_device(DeviceKind::Pc, [0.0, 0.0]);
    let srx = topo.add_device(DeviceKind::Srx, [100.0, 0.0]);
    let pc_untrust = topo.add_device(DeviceKind::Pc, [200.0, 0.0]);
    let pc_unbound = topo.add_device(DeviceKind::Pc, [100.0, 100.0]);

    let _ = topo.connect(pc_trust, "eth0", srx, "ge-0/0/1");
    let _ = topo.connect(srx, "ge-0/0/0", pc_untrust, "eth0");
    let _ = topo.connect(srx, "ge-0/0/2", pc_unbound, "eth0");

    setup_pc_v6(&mut topo, pc_trust, "PC-Trust", "2001:db8:1::10/64", "2001:db8:1::1");
    setup_pc_v6(&mut topo, pc_untrust, "PC-Untrust", "2001:db8:2::10/64", "2001:db8:2::1");
    setup_pc_v6(&mut topo, pc_unbound, "PC-Unbound", "2001:db8:3::10/64", "2001:db8:3::1");

    // Explicit IPv6 packet-mode on SRX forwards IPv6 freely; removing it restores flow-based enforcement
    cfg_commit(
        &mut topo,
        &mut engine,
        srx,
        &[
            "set interfaces ge-0/0/1 unit 0 family inet6 address 2001:db8:1::1/64",
            "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:2::1/64",
            "set interfaces ge-0/0/2 unit 0 family inet6 address 2001:db8:3::1/64",
            "set security forwarding-options family inet6 mode packet-based",
        ],
    );
    assert_eq!(
        engine
            .run_ping_v6(&mut topo, pc_trust, "2001:db8:2::10".parse().unwrap(), 1)
            .received,
        1
    );

    // Disable packet-mode and enable SRX zones, host-inbound-traffic (ssh only on trust initially), and deny-all policy
    cfg_commit(
        &mut topo,
        &mut engine,
        srx,
        &[
            "delete security forwarding-options family inet6 mode packet-based",
            "set security address-book global address UNTRUST_V6 2001:db8:2::0/64",
            "set security zones security-zone trust interfaces ge-0/0/1.0",
            "set security zones security-zone trust host-inbound-traffic system-services ssh",
            "set security zones security-zone untrust interfaces ge-0/0/0.0",
            "set security zones security-zone untrust host-inbound-traffic system-services ping",
            "set security policies default-policy deny-all",
            "set security policies from-zone trust to-zone untrust policy allow-v6 match source-address any-ipv6 destination-address UNTRUST_V6 application any",
            "set security policies from-zone trust to-zone untrust policy allow-v6 then permit",
            "set security policies from-zone trust to-zone untrust policy allow-v6 then log session-init",
        ],
    );

    // 1) host-inbound-traffic blocks IPv6 ping to trust ge-0/0/1.0 until ping is allowed
    assert_eq!(
        engine
            .run_ping_v6(&mut topo, pc_trust, "2001:db8:1::1".parse().unwrap(), 1)
            .received,
        0
    );
    cfg_commit(
        &mut topo,
        &mut engine,
        srx,
        &["set security zones security-zone trust host-inbound-traffic system-services ping"],
    );
    assert_eq!(
        engine
            .run_ping_v6(&mut topo, pc_trust, "2001:db8:1::1".parse().unwrap(), 1)
            .received,
        1
    );

    // 2) untrust -> trust denied by default-policy deny-all
    assert_eq!(
        engine
            .run_ping_v6(&mut topo, pc_untrust, "2001:db8:1::10".parse().unwrap(), 1)
            .received,
        0
    );

    // 3) unbound interface ge-0/0/2.0 denied when security policies are active
    assert_eq!(
        engine
            .run_ping_v6(&mut topo, pc_trust, "2001:db8:3::10".parse().unwrap(), 1)
            .received,
        0
    );

    // 4) trust -> untrust permitted by explicit policy (`any-ipv6` + IPv6 address-book CIDR)
    //    and return ICMPv6 EchoReply succeeds via stateful IPv6 flow session!
    assert_eq!(
        engine
            .run_ping_v6(&mut topo, pc_trust, "2001:db8:2::10".parse().unwrap(), 1)
            .received,
        1
    );
    let sess_out = op(&mut topo, &mut engine, srx, "show security flow session protocol icmp6");
    assert!(sess_out.contains("2001:db8:1::10") && sess_out.contains("2001:db8:2::10"), "{sess_out}");
    let log_out = op(&mut topo, &mut engine, srx, "show security log protocol icmp6");
    assert!(log_out.contains("RT_FLOW_SESSION_CREATE") && log_out.contains("icmp6"), "{log_out}");
}

#[test]
fn test_deep_p0_2_security_screen_ids_enforcement_and_stats() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let pc_ext = topo.add_device(DeviceKind::Pc, [0.0, 0.0]);
    let srx = topo.add_device(DeviceKind::Srx, [100.0, 0.0]);
    let pc_int = topo.add_device(DeviceKind::Pc, [200.0, 0.0]);
    let _ = topo.connect(pc_ext, "eth0", srx, "ge-0/0/0");
    let _ = topo.connect(srx, "ge-0/0/1", pc_int, "eth0");

    setup_pc(&mut topo, pc_ext, "Ext", "203.0.113.10/24", "203.0.113.1");
    setup_pc(&mut topo, pc_int, "Int", "10.0.1.10/24", "10.0.1.1");

    cfg_commit(
        &mut topo,
        &mut engine,
        srx,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 203.0.113.1/24",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.0.1.1/24",
            "set security screen ids-option edge-scr icmp flood threshold 2",
            "set security screen ids-option edge-scr icmp large",
            "set security screen ids-option edge-scr icmp ping-death",
            "set security screen ids-option edge-scr ip spoofing",
            "set security alarms potential-violation",
            "set security zones security-zone untrust screen edge-scr",
            "set security zones security-zone untrust interfaces ge-0/0/0.0",
            "set security zones security-zone untrust host-inbound-traffic system-services ping",
            "set security zones security-zone trust interfaces ge-0/0/1.0",
            "set security policies from-zone untrust to-zone trust policy allow-all match source-address any destination-address any application any",
            "set security policies from-zone untrust to-zone trust policy allow-all then permit",
        ],
    );

    // First 2 pings succeed, 3rd triggers icmp flood threshold 2!
    let p_ok = engine.run_ping(&mut topo, pc_ext, "10.0.1.10".parse().unwrap(), 2);
    assert_eq!(p_ok.received, 2);
    let p_flood = engine.run_ping(&mut topo, pc_ext, "10.0.1.10".parse().unwrap(), 1);
    assert_eq!(p_flood.received, 0, "3rd ICMP packet must be dropped by icmp flood screen");

    // Large ICMP (>1024 data bytes) dropped by icmp large screen
    let p_large = engine.run_ping_in_vrf_with_options(
        &mut topo,
        pc_ext,
        "10.0.1.10".parse().unwrap(),
        1,
        64,
        None,
        None,
        Some(1500),
    );
    assert_eq!(p_large.received, 0, "oversize ICMP must be dropped by icmp large screen");

    let stats = op(&mut topo, &mut engine, srx, "show security screen statistics");
    assert!(!stats.contains("Total dropped packets: 0"), "screen stats must record drops: {stats}");
    assert!(stats.contains("icmp flood") && stats.contains("icmp large"), "{stats}");
    let alarms = op(&mut topo, &mut engine, srx, "show security alarms");
    assert!(alarms.contains("RT_SCREEN"), "{alarms}");

    // alarm-without-drop allows packet while logging alarm
    cfg_commit(
        &mut topo,
        &mut engine,
        srx,
        &["set security screen ids-option edge-scr alarm-without-drop"],
    );
    let p_awd = engine.run_ping_in_vrf_with_options(
        &mut topo,
        pc_ext,
        "10.0.1.10".parse().unwrap(),
        1,
        64,
        None,
        None,
        Some(1500),
    );
    assert_eq!(p_awd.received, 1, "alarm-without-drop must permit packet through");
}

#[test]
fn test_deep_p0_3_and_p0_4_st0_static_route_forwarding_and_clear_request_ike() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let pc1 = topo.add_device(DeviceKind::Pc, [0.0, 0.0]);
    let srx1 = topo.add_device(DeviceKind::Srx, [100.0, 0.0]);
    let srx2 = topo.add_device(DeviceKind::Srx, [200.0, 0.0]);
    let pc2 = topo.add_device(DeviceKind::Pc, [300.0, 0.0]);

    let _ = topo.connect(pc1, "eth0", srx1, "ge-0/0/1");
    let _ = topo.connect(srx1, "ge-0/0/0", srx2, "ge-0/0/0");
    let _ = topo.connect(srx2, "ge-0/0/1", pc2, "eth0");

    setup_pc(&mut topo, pc1, "PC1", "10.10.0.10/24", "10.10.0.1");
    setup_pc(&mut topo, pc2, "PC2", "10.20.0.10/24", "10.20.0.1");

    for (srx, lan_gw, wan_ip, peer_wan, st_ip, remote_lan) in [
        (srx1, "10.10.0.1/24", "198.51.100.1/30", "198.51.100.2", "10.255.255.1/30", "10.20.0.0/24"),
        (srx2, "10.20.0.1/24", "198.51.100.2/30", "198.51.100.1", "10.255.255.2/30", "10.10.0.0/24"),
    ] {
        cfg_commit(
            &mut topo,
            &mut engine,
            srx,
            &[
                &format!("set interfaces ge-0/0/1 unit 0 family inet address {lan_gw}"),
                &format!("set interfaces ge-0/0/0 unit 0 family inet address {wan_ip}"),
                &format!("set interfaces st0 unit 0 family inet address {st_ip}"),
                &format!("set routing-options static route {remote_lan} next-hop st0.0"),
                "set security zones security-zone trust interfaces ge-0/0/1.0",
                "set security zones security-zone untrust interfaces ge-0/0/0.0",
                "set security zones security-zone untrust host-inbound-traffic system-services ike",
                "set security zones security-zone vpn interfaces st0.0",
                "set security policies from-zone trust to-zone vpn policy p1 match source-address any destination-address any application any",
                "set security policies from-zone trust to-zone vpn policy p1 then permit",
                "set security policies from-zone vpn to-zone trust policy p2 match source-address any destination-address any application any",
                "set security policies from-zone vpn to-zone trust policy p2 then permit",
                "set security ike proposal ikep authentication-method pre-shared-keys",
                "set security ike proposal ikep dh-group group14",
                "set security ike proposal ikep authentication-algorithm sha-256",
                "set security ike proposal ikep encryption-algorithm aes-128-cbc",
                "set security ike policy ikepol mode main",
                "set security ike policy ikepol proposals ikep",
                "set security ike policy ikepol pre-shared-key ascii-text labsecret",
                "set security ike gateway gw ike-policy ikepol",
                &format!("set security ike gateway gw address {peer_wan}"),
                "set security ike gateway gw external-interface ge-0/0/0.0",
                "set security ipsec proposal ipsecp protocol esp",
                "set security ipsec proposal ipsecp encryption-algorithm aes-128-cbc",
                "set security ipsec proposal ipsecp authentication-algorithm hmac-sha-256-128",
                "set security ipsec policy ipsecpol proposals ipsecp",
                "set security ipsec vpn s2s bind-interface st0.0",
                "set security ipsec vpn s2s ike gateway gw",
                "set security ipsec vpn s2s ike ipsec-policy ipsecpol",
            ],
        );
    }

    // P0-3: static route next-hop st0.0 commits & forwards end-to-end!
    let rt1 = op(&mut topo, &mut engine, srx1, "show route 10.20.0.0/24");
    assert!(rt1.contains("st0.0"), "route must point to st0.0: {rt1}");
    assert_eq!(
        engine.run_ping(&mut topo, pc1, "10.20.0.10".parse().unwrap(), 2).received,
        2,
        "end-to-end route-based IPsec ping over st0.0 must succeed"
    );

    // P0-4: clear security ipsec security-associations drops st0.0 link state & stops traffic
    op(&mut topo, &mut engine, srx1, "clear security ipsec security-associations");
    let st0_down = op(&mut topo, &mut engine, srx1, "show interfaces terse st0.0");
    assert!(st0_down.contains("down"), "clearing IPsec SA must bring st0.0 down: {st0_down}");
    assert_eq!(
        engine.run_ping(&mut topo, pc1, "10.20.0.10".parse().unwrap(), 1).received,
        0,
        "traffic over cleared st0.0 must fail"
    );

    // P0-4: clear security ike security-associations also keeps st0.0 down,
    // and request security ike re-initiate clears sa_cleared and brings st0.0 back UP!
    op(&mut topo, &mut engine, srx1, "clear security ike security-associations");
    op(&mut topo, &mut engine, srx1, "request security ike re-initiate");
    let st0_up = op(&mut topo, &mut engine, srx1, "show interfaces terse st0.0");
    assert!(st0_up.contains("up    up"), "re-initiate must bring st0.0 back up: {st0_up}");
    let sa_up = op(&mut topo, &mut engine, srx1, "show security ipsec security-associations");
    assert!(sa_up.contains("UP"), "IPsec SA must recover after re-initiate: {sa_up}");
    assert_eq!(
        engine.run_ping(&mut topo, pc1, "10.20.0.10".parse().unwrap(), 2).received,
        2,
        "end-to-end ping must recover after request security ike re-initiate"
    );
}

#[test]
fn test_deep_p0_5_and_p0_6_nat_off_exemption_static_nat_zone_hits_and_bare_ip() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let pc_exempt = topo.add_device(DeviceKind::Pc, [0.0, 0.0]);
    let pc_dmz = topo.add_device(DeviceKind::Pc, [0.0, 100.0]);
    let srx = topo.add_device(DeviceKind::Srx, [100.0, 0.0]);
    let pc_ext = topo.add_device(DeviceKind::Pc, [200.0, 0.0]);

    let _ = topo.connect(pc_exempt, "eth0", srx, "ge-0/0/1");
    let _ = topo.connect(pc_dmz, "eth0", srx, "ge-0/0/2");
    let _ = topo.connect(srx, "ge-0/0/0", pc_ext, "eth0");

    setup_pc(&mut topo, pc_exempt, "ExemptPC", "10.0.1.5/24", "10.0.1.1");
    setup_pc(&mut topo, pc_dmz, "DmzPC", "172.16.0.10/24", "172.16.0.1");
    setup_pc(&mut topo, pc_ext, "ExtPC", "203.0.113.10/24", "203.0.113.1");

    cfg_commit(
        &mut topo,
        &mut engine,
        srx,
        &[
            "set interfaces ge-0/0/1 unit 0 family inet address 10.0.1.1/24",
            "set interfaces ge-0/0/2 unit 0 family inet address 172.16.0.1/24",
            "set interfaces ge-0/0/0 unit 0 family inet address 203.0.113.1/24",
            "set security zones security-zone trust interfaces ge-0/0/1.0",
            "set security zones security-zone dmz interfaces ge-0/0/2.0",
            "set security zones security-zone untrust interfaces ge-0/0/0.0",
            // P0-5 + P0-6: bare host IP `10.0.1.5` in match source-address + `then source-nat off`
            "set security nat source rule-set rs-src from zone trust",
            "set security nat source rule-set rs-src to zone untrust",
            "set security nat source rule-set rs-src rule no-nat match source-address 10.0.1.5",
            "set security nat source rule-set rs-src rule no-nat then source-nat off",
            "set security nat source rule-set rs-src rule snat-all match source-address 10.0.1.0/24",
            "set security nat source rule-set rs-src rule snat-all then source-nat interface",
            // P0-5: destination-nat off exemption before catch-all pool
            "set security nat destination pool dpool address 10.0.1.5/32",
            "set security nat destination rule-set rs-dst from zone untrust",
            "set security nat destination rule-set rs-dst rule no-dnat match destination-address 203.0.113.1/32",
            "set security nat destination rule-set rs-dst rule no-dnat then destination-nat off",
            // P0-6: static 1:1 NAT bound strictly to `from zone untrust`
            "set security nat proxy-arp interface ge-0/0/0.0 address 203.0.113.77/32",
            "set security nat static rule-set rs-stat from zone untrust",
            "set security nat static rule-set rs-stat rule r-stat match destination-address 203.0.113.77/32",
            "set security nat static rule-set rs-stat rule r-stat then static-nat prefix 10.0.1.8/32",
            "set security policies from-zone trust to-zone untrust policy p1 match source-address any destination-address any application any",
            "set security policies from-zone trust to-zone untrust policy p1 then permit",
            "set security policies from-zone untrust to-zone trust policy p2 match source-address any destination-address any application any",
            "set security policies from-zone untrust to-zone trust policy p2 then permit",
            "set security policies from-zone dmz to-zone trust policy p3 match source-address any destination-address any application any",
            "set security policies from-zone dmz to-zone trust policy p3 then permit",
        ],
    );

    // P0-5: 10.0.1.5 hits `source-nat off`, so it must NOT get translated to 203.0.113.1
    engine.mode = SimMode::Simulation;
    let _ = engine.run_ping(&mut topo, pc_exempt, "203.0.113.10".parse().unwrap(), 1);
    let mut saw_snat = false;
    let mut steps = 0usize;
    while engine.has_pending_events() && steps < 20 {
        for rec in engine.step_simulation(&mut topo) {
            if rec.decisions.iter().any(|d| d.contains("Source NAT translated")) {
                saw_snat = true;
            }
        }
        steps += 1;
    }
    engine.mode = SimMode::Realtime;
    assert!(!saw_snat, "then source-nat off rule with bare IP must exempt 10.0.1.5");

    // P0-6: Static 1:1 NAT from untrust translates 203.0.113.77 -> 10.0.1.8 AND increments hit_count
    setup_pc(&mut topo, pc_exempt, "StatPC", "10.0.1.8/24", "10.0.1.1");
    assert_eq!(
        engine.run_ping(&mut topo, pc_ext, "203.0.113.77".parse().unwrap(), 1).received,
        1
    );
    let stat_out = op(&mut topo, &mut engine, srx, "show security nat static rule r-stat");
    assert!(stat_out.contains("Translation hits: 1"), "static NAT DNAT must increment hits: {stat_out}");

    // P0-6: Packet from `dmz` zone to 203.0.113.77 must NOT trigger `from zone untrust` static NAT
    assert_eq!(
        engine.run_ping(&mut topo, pc_dmz, "203.0.113.77".parse().unwrap(), 1).received,
        0,
        "static NAT bound to untrust must not translate traffic arriving from dmz"
    );

    // R3-P2-1: Non-exempt trust host 10.0.1.6 MUST hit snat-all and log "Source NAT translated"
    setup_pc(&mut topo, pc_exempt, "NonExemptPC", "10.0.1.6/24", "10.0.1.1");
    engine.mode = SimMode::Simulation;
    let _ = engine.run_ping(&mut topo, pc_exempt, "203.0.113.10".parse().unwrap(), 1);
    let mut saw_snat_non_exempt = false;
    let mut steps2 = 0usize;
    while engine.has_pending_events() && steps2 < 20 {
        for rec in engine.step_simulation(&mut topo) {
            if rec.decisions.iter().any(|d| d.contains("Source NAT translated")) {
                saw_snat_non_exempt = true;
            }
        }
        steps2 += 1;
    }
    engine.mode = SimMode::Realtime;
    assert!(saw_snat_non_exempt, "10.0.1.6 must hit Source NAT translated");
}

#[test]
fn test_deep_p1_1_to_p1_3_protect_guards_lo0_zone_subif_units_and_sec_log_close() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let pc_trust = topo.add_device(DeviceKind::Pc, [0.0, 0.0]);
    let srx = topo.add_device(DeviceKind::Srx, [100.0, 0.0]);
    let pc_untrust = topo.add_device(DeviceKind::Pc, [200.0, 0.0]);

    let _ = topo.connect(pc_trust, "eth0", srx, "ge-0/0/1");
    let _ = topo.connect(srx, "ge-0/0/0", pc_untrust, "eth0");
    setup_pc(&mut topo, pc_trust, "TrustPC", "10.0.1.10/24", "10.0.1.1");
    setup_pc(&mut topo, pc_untrust, "UntrustPC", "203.0.113.10/24", "203.0.113.1");

    // P1-1: protect guards on load set terminal & copy/rename
    let mut sess = CliSession::default();
    enter_cfg(&mut topo, &mut engine, srx, &mut sess);
    assert!(!execute_cli_line(&mut topo, &mut engine, srx, &mut sess, "set system host-name PROTECTED").is_error);
    assert!(!execute_cli_line(&mut topo, &mut engine, srx, &mut sess, "protect system host-name").is_error);
    let ls_err = execute_cli_line(
        &mut topo,
        &mut engine,
        srx,
        &mut sess,
        "load set terminal\nset system host-name HACKED\n^D",
    );
    assert!(ls_err.is_error && ls_err.text.contains("protected"), "{}", ls_err.text);
    assert!(!execute_cli_line(&mut topo, &mut engine, srx, &mut sess, "set system domain-name lab.local").is_error);
    let cp_err = execute_cli_line(&mut topo, &mut engine, srx, &mut sess, "copy system domain-name to host-name");
    assert!(cp_err.is_error && cp_err.text.contains("protected"), "{}", cp_err.text);
    let rn_err = execute_cli_line(&mut topo, &mut engine, srx, &mut sess, "rename system domain-name to host-name");
    assert!(rn_err.is_error && rn_err.text.contains("protected"), "{}", rn_err.text);
    execute_cli_line(&mut topo, &mut engine, srx, &mut sess, "unprotect system host-name");

    // P1-2 (lo0.0 zone) + P1-3 (log session-close & protocol/CIDR filtering)
    cfg_commit(
        &mut topo,
        &mut engine,
        srx,
        &[
            "set interfaces ge-0/0/1 unit 0 family inet address 10.0.1.1/24",
            "set interfaces ge-0/0/0 unit 0 family inet address 203.0.113.1/24",
            "set interfaces lo0 unit 0 family inet address 192.0.2.1/32",
            "set security zones security-zone loop interfaces lo0.0",
            "set security zones security-zone loop host-inbound-traffic system-services ssh",
            "set security zones security-zone trust interfaces ge-0/0/1.0",
            "set security zones security-zone trust host-inbound-traffic system-services ping",
            "set security zones security-zone untrust interfaces ge-0/0/0.0",
            "set security policies from-zone trust to-zone untrust policy p-log match source-address any destination-address any application any",
            "set security policies from-zone trust to-zone untrust policy p-log then permit",
            "set security policies from-zone trust to-zone untrust policy p-log then log session-init",
            "set security policies from-zone trust to-zone untrust policy p-log then log session-close",
        ],
    );

    // P1-2: lo0.0 zone binding matches `lo0` and enforces host-inbound-traffic
    {
        let sec = &topo.devices[&srx].security;
        assert_eq!(sec.zone_name_for_interface("lo0"), Some("loop"));
        assert!(!sec.allows_host_inbound_service("lo0", "ping"));
        assert!(sec.allows_host_inbound_service("lo0", "ssh"));
    }
    cfg_commit(
        &mut topo,
        &mut engine,
        srx,
        &["set security zones security-zone loop host-inbound-traffic system-services ping"],
    );
    assert!(topo.devices[&srx].security.allows_host_inbound_service("lo0", "ping"));
    assert_eq!(
        engine.run_ping(&mut topo, pc_trust, "192.0.2.1".parse().unwrap(), 1).received,
        1
    );

    // P1-2: OSPF on non-`.0` sub-interface preserves unit `.10` (does not strip to physical name)
    let r_sub1 = topo.add_device(DeviceKind::Router, [300.0, 0.0]);
    let r_sub2 = topo.add_device(DeviceKind::Router, [400.0, 0.0]);
    let _ = topo.connect(r_sub1, "ge-0/0/0", r_sub2, "ge-0/0/0");
    cfg_commit(
        &mut topo,
        &mut engine,
        r_sub1,
        &[
            "set interfaces ge-0/0/0 vlan-tagging",
            "set interfaces ge-0/0/0 unit 10 vlan-id 10",
            "set interfaces ge-0/0/0 unit 10 family inet address 10.10.10.1/30",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/0.10",
        ],
    );
    cfg_commit(
        &mut topo,
        &mut engine,
        r_sub2,
        &[
            "set interfaces ge-0/0/0 vlan-tagging",
            "set interfaces ge-0/0/0 unit 10 vlan-id 10",
            "set interfaces ge-0/0/0 unit 10 family inet address 10.10.10.2/30",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/0.10",
        ],
    );
    let ospf_nei = op(&mut topo, &mut engine, r_sub1, "show ospf neighbor");
    assert!(ospf_nei.contains("ge-0/0/0.10") && ospf_nei.contains("Full"), "{ospf_nei}");

    // P1-3: trigger ICMP flow, clear sessions -> RT_FLOW_SESSION_CLOSE logged, protocol/CIDR filters work
    assert_eq!(
        engine.run_ping(&mut topo, pc_trust, "203.0.113.10".parse().unwrap(), 1).received,
        1
    );
    op(&mut topo, &mut engine, srx, "clear security flow session");

    let log_icmp = op(&mut topo, &mut engine, srx, "show security log protocol icmp");
    assert!(log_icmp.contains("RT_FLOW_SESSION_CREATE") && log_icmp.contains("RT_FLOW_SESSION_CLOSE"), "{log_icmp}");
    let log_tcp = op(&mut topo, &mut engine, srx, "show security log protocol tcp");
    assert!(log_tcp.contains("No security log entries"), "tcp filter must not match icmp: {log_tcp}");
    let log_cidr = op(&mut topo, &mut engine, srx, "show security log source-address 10.0.1.0/24");
    assert!(log_cidr.contains("10.0.1.10"), "CIDR filter must match 10.0.1.10: {log_cidr}");
    let log_exact = op(&mut topo, &mut engine, srx, "show security log source-address 10.0.1.1");
    assert!(log_exact.contains("No security log entries"), "10.0.1.1 must not substring-match 10.0.1.10: {log_exact}");
}

#[test]
fn test_deep_p1_4_to_p1_14_and_p2_cli_help_validation_and_pipes() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let pc = topo.add_device(DeviceKind::Pc, [0.0, 0.0]);
    let srx = topo.add_device(DeviceKind::Srx, [100.0, 0.0]);
    let _ = topo.connect(pc, "eth0", srx, "ge-0/0/0");
    setup_pc(&mut topo, pc, "PC", "203.0.113.10/24", "203.0.113.1");

    cfg_commit(
        &mut topo,
        &mut engine,
        srx,
        &[
            "set system host-name SRX-AUDIT",
            "set interfaces ge-0/0/0 unit 0 family inet address 203.0.113.1/24",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.0.1.1/24",
            "set security zones security-zone untrust interfaces ge-0/0/0.0",
            "set security zones security-zone trust interfaces ge-0/0/1.0",
            "set security nat proxy-arp interface ge-0/0/0.0 address 203.0.113.88/32",
            "set policy-options prefix-list PL1 10.0.0.0/8",
            "set policy-options policy-statement POL1 term 1 then accept",
        ],
    );
    // Second commit so rollback 1 differs in `system` and `interfaces`
    cfg_commit(&mut topo, &mut engine, srx, &["set system domain-name example.com"]);

    let op_sess = CliSession::default();
    let op_keys = |topo: &Topology, line: &str| -> Vec<String> {
        help_cli(&topo.devices[&srx], &op_sess, line)
            .into_iter()
            .map(|(k, _)| k)
            .collect()
    };

    // P1-4: clear security nat ?
    let cnat = op_keys(&topo, "clear security nat ");
    assert!(cnat.contains(&"incoming-table".into()) && cnat.contains(&"source".into()) && cnat.contains(&"statistics".into()));
    assert!(!cnat.contains(&"all".into()) && !cnat.contains(&"destination".into()) && !cnat.contains(&"static".into()));

    // P1-5: request security ? (no ipsec, has depth-3 ike/pki)
    let rsec = op_keys(&topo, "request security ");
    assert!(rsec.contains(&"ike".into()) && rsec.contains(&"pki".into()) && rsec.contains(&"internal-security-association".into()));
    assert!(!rsec.contains(&"ipsec".into()));
    assert!(op_keys(&topo, "request security ike ").contains(&"debug-enable".into()));
    assert!(op_keys(&topo, "request security pki ").contains(&"ca-certificate".into()));
    let mut sess = CliSession::default();
    assert!(execute_cli_line(&mut topo, &mut engine, srx, &mut sess, "request security ipsec").is_error);

    // P1-8: show rip/vrrp/firewall ? and execution
    assert!(op_keys(&topo, "show rip ").contains(&"neighbor".into()));
    assert!(op_keys(&topo, "show vrrp ").contains(&"brief".into()));
    assert!(op_keys(&topo, "show firewall ").contains(&"filter".into()));
    op(&mut topo, &mut engine, srx, "show rip neighbor");
    op(&mut topo, &mut engine, srx, "show rip statistics");
    op(&mut topo, &mut engine, srx, "show vrrp brief");
    op(&mut topo, &mut engine, srx, "show firewall terse");

    // P1-9 & P2-2: 14 protocols in match-policies & flow session
    let mp_p = op_keys(&topo, "show security match-policies protocol ");
    assert!(mp_p.contains(&"esp".into()) && mp_p.contains(&"sctp".into()) && mp_p.contains(&"icmp6".into()));
    op(
        &mut topo,
        &mut engine,
        srx,
        "show security match-policies from-zone trust to-zone untrust source-ip 10.0.1.5 destination-ip 203.0.113.10 protocol esp",
    );
    op(&mut topo, &mut engine, srx, "show security flow session protocol gre");

    // P1-10 & P2-1 & P2-6: operational ? completions
    assert!(!op_keys(&topo, "show mpls ").contains(&"database".into()));
    assert!(op_keys(&topo, "show mpls ").contains(&"lsp".into()));
    assert!(!op_keys(&topo, "show log ").contains(&"security".into()));
    assert!(op_keys(&topo, "show log ").contains(&"rtlogd".into()));
    assert!(op_keys(&topo, "show configuration ").contains(&"security".into()));
    assert!(op_keys(&topo, "show ospf ").contains(&"overview".into()));
    assert!(execute_cli_line(&mut topo, &mut engine, srx, &mut sess, "show ospf").is_error);
    assert!(op_keys(&topo, "show bgp ").contains(&"group".into()));
    assert!(op_keys(&topo, "show isis ").contains(&"overview".into()));
    assert!(op_keys(&topo, "show lacp ").contains(&"statistics".into()));
    op(&mut topo, &mut engine, srx, "show lacp statistics");
    assert!(op_keys(&topo, "show ldp ").contains(&"session".into()));
    assert!(op_keys(&topo, "show interfaces ").contains(&"ge-0/0/0.0".into()));
    assert!(op_keys(&topo, "show interfaces te ").contains(&"ge-0/0/0".into()));
    assert!(op_keys(&topo, "clear ospf ").contains(&"overload".into()));
    assert!(op_keys(&topo, "clear ospf neighbor ").contains(&"area".into()));
    assert!(op_keys(&topo, "clear bgp ").contains(&"damping".into()));
    assert!(op_keys(&topo, "clear arp ").contains(&"interface".into()));
    assert!(op_keys(&topo, "clear ipv6 ").contains(&"router-advertisement".into()));
    assert!(op_keys(&topo, "clear interfaces ").contains(&"mac-database".into()));
    assert!(op_keys(&topo, "clear security policies ").contains(&"statistics".into()));
    assert!(op_keys(&topo, "clear security flow ").contains(&"ip-action".into()));
    assert!(op_keys(&topo, "show security nat ").contains(&"interface-nat-ports".into()));
    assert!(op_keys(&topo, "show security nat ").contains(&"resource-usage".into()));
    op(&mut topo, &mut engine, srx, "show security nat interface-nat-ports");
    op(&mut topo, &mut engine, srx, "show security nat resource-usage source-pool all");
    assert!(op_keys(&topo, "show security zones ").contains(&"type".into()));
    op(&mut topo, &mut engine, srx, "show security zones type security");

    // P1-6, P1-7, P1-11: configuration ? completions
    let mut cfg_sess = CliSession::default();
    enter_cfg(&mut topo, &mut engine, srx, &mut cfg_sess);
    let dev = &topo.devices[&srx];
    let cfg_keys = |line: &str| -> Vec<String> {
        help_cli(dev, &cfg_sess, line).into_iter().map(|(k, _)| k).collect()
    };
    let svcs = cfg_keys("set system services ");
    assert!(svcs.contains(&"dhcp-local-server".into()) && svcs.contains(&"dns".into()));
    assert!(!svcs.contains(&"dhcp".into()));
    assert!(cfg_keys("set security nat ").contains(&"proxy-arp".into()));
    assert!(!cfg_keys("set interfaces st0 unit 0 ").contains(&"vlan-id".into()));
    assert!(cfg_keys("set interfaces ge-0/0/0 ").contains(&"gigether-options".into()));
    assert!(cfg_keys("set interfaces ge-0/0/0 unit 0 ").contains(&"proxy-arp".into()));
    assert!(cfg_keys("set routing-options static route 10.0.0.0/8 next-hop ").contains(&"st0.0".into()));
    assert!(cfg_keys("set protocols ospf ").contains(&"reference-bandwidth".into()));
    assert!(cfg_keys("set protocols bgp ").contains(&"local-as".into()));
    assert!(cfg_keys("set protocols isis ").contains(&"level".into()));
    assert!(cfg_keys("set protocols rip ").contains(&"update-interval".into()));
    assert!(cfg_keys("set security flow ").contains(&"allow-dns-reply".into()));
    assert!(cfg_keys("set security ike proposal p1 dh-group ").contains(&"group14".into()));
    assert!(cfg_keys("set security ipsec vpn v1 ike ").contains(&"gateway".into()));
    assert!(cfg_keys("set applications application-set s1 application ").contains(&"junos-ssh".into()));
    assert!(cfg_keys("set applications application a1 protocol ").contains(&"icmp6".into()));
    assert!(cfg_keys("set policy-options ").contains(&"community".into()));
    assert!(cfg_keys("set policy-options policy-statement ").contains(&"POL1".into()));

    // P1-7: proxy-arp answers ARP for 203.0.113.88 on ge-0/0/0.0
    let arp_ok = execute_pc_command(&mut topo, &mut engine, pc, "ping -n 1 203.0.113.88");
    assert!(arp_ok.contains("Sent = 1") || arp_ok.contains("Reply") || !topo.devices[&pc].arp_table.is_empty());
    assert!(topo.devices[&pc].arp_table.contains_key(&"203.0.113.88".parse().unwrap()));

    // P1-12: Ambiguity errors
    for ambig in [
        "show interfaces d",
        "show route t",
        "show security log p",
        "show security match-policies d",
        "show security flow s",
        "show security flow session s",
        "show security screen s",
        "clear security ipsec s",
    ] {
        let out = execute_cli_line(&mut topo, &mut engine, srx, &mut sess, ambig);
        assert!(out.is_error && out.text.contains("ambiguous"), "'{ambig}' must be ambiguous: {}", out.text);
    }

    // P1-13 & P2-3 & P2-4: unknown tokens & non-config pipe errors
    for bad in [
        "show system rollback bogus",
        "show ldp bogus",
        "show security bogus",
        "show security nat bogus",
        "show security screen bogus",
        "show arp bogus",
        "show ospf neighbor bogus",
        "show bgp summary bogus",
        "show isis bogus",
        "show chassis bogus",
        "show system uptime bogus",
        "show log bogus",
        "clear arp bogus",
        "clear firewall all bogus",
        "clear interfaces statistics all bogus",
        "clear lldp neighbors bogus",
        "show security nat source bogus",
        "show security nat static pool foo",
        "show security nat source summary extra",
        "show interfaces | display set",
        "show version | compare rollback 1",
    ] {
        let out = execute_cli_line(&mut topo, &mut engine, srx, &mut sess, bad);
        assert!(out.is_error, "'{bad}' must return error, got: {}", out.text);
    }

    // P1-14: scoped compare rollback & rollback display xml
    let scoped_cmp = op(&mut topo, &mut engine, srx, "show configuration system | compare rollback 1");
    assert!(scoped_cmp.contains("domain-name") && !scoped_cmp.contains("interfaces"), "{scoped_cmp}");
    let rb_xml = op(&mut topo, &mut engine, srx, "show system rollback 1 | display xml");
    assert!(rb_xml.contains("<configuration>") && rb_xml.contains("<host-name>SRX-AUDIT</host-name>"), "{rb_xml}");

    // P2-5: interactive line-by-line `load merge terminal` hierarchical { ... }
    assert!(!execute_cli_line(&mut topo, &mut engine, srx, &mut cfg_sess, "load merge terminal").is_error);
    assert!(!execute_cli_line(&mut topo, &mut engine, srx, &mut cfg_sess, "system {").is_error);
    assert!(!execute_cli_line(&mut topo, &mut engine, srx, &mut cfg_sess, "time-zone UTC;").is_error);
    assert!(!execute_cli_line(&mut topo, &mut engine, srx, &mut cfg_sess, "}").is_error);
    let done = execute_cli_line(&mut topo, &mut engine, srx, &mut cfg_sess, "^D");
    assert!(!done.is_error && done.text.contains("load complete"), "{}", done.text);
    let ds = execute_cli_line(&mut topo, &mut engine, srx, &mut cfg_sess, "show system | display set");
    assert!(ds.text.contains("set system time-zone UTC"), "{}", ds.text);
}

#[test]
fn test_round3_clean_sweep_r3_p0_1_p1_and_p2_fixes() {
    use junos_core::model::SwitchOsMode;
    use junos_core::packet::L2Payload;

    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let pc_ext = topo.add_device(DeviceKind::Pc, [0.0, 0.0]);
    let srx = topo.add_device(DeviceKind::Srx, [100.0, 0.0]);
    let pc_srv = topo.add_device(DeviceKind::Pc, [200.0, 0.0]);
    let sw = topo.add_device(DeviceKind::L2Switch, [300.0, 0.0]);

    let _ = topo.connect(pc_ext, "eth0", srx, "ge-0/0/0");
    let _ = topo.connect(srx, "ge-0/0/1", pc_srv, "eth0");
    setup_pc(&mut topo, pc_ext, "ExtPC", "203.0.113.10/24", "203.0.113.1");
    setup_pc(&mut topo, pc_srv, "SrvPC", "10.0.1.5/24", "10.0.1.1");
    if let Some(d) = topo.devices.get_mut(&pc_srv) {
        if let Some(h) = &mut d.host {
            h.services.http_enabled = true;
        }
    }
    if let Some(d) = topo.devices.get_mut(&sw) {
        d.os_mode = SwitchOsMode::Legacy;
    }

    cfg_commit(
        &mut topo,
        &mut engine,
        srx,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 203.0.113.1/24",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.0.1.1/24",
            "set security zones security-zone untrust interfaces ge-0/0/0.0",
            "set security zones security-zone trust interfaces ge-0/0/1.0",
            "set security nat proxy-arp interface ge-0/0/0.0 address 203.0.113.77/32",
            "set security nat static rule-set rs-stat from zone untrust",
            "set security nat static rule-set rs-stat rule r-stat match destination-address 203.0.113.77/32",
            "set security nat static rule-set rs-stat rule r-stat then static-nat prefix 10.0.1.5/32",
            "set security nat source rule-set rs-src from zone trust",
            "set security nat source rule-set rs-src to zone untrust",
            "set security nat source rule-set rs-src rule snat-all match source-address 10.0.1.0/24",
            "set security nat source rule-set rs-src rule snat-all then source-nat interface",
            "set security policies from-zone untrust to-zone trust policy allow-in match source-address any destination-address any application any",
            "set security policies from-zone untrust to-zone trust policy allow-in then permit",
            "set policy-options policy-statement P1 term t1 then accept",
        ],
    );

    // R3-P0-1: Inbound Static 1:1 NAT return traffic MUST reverse-SNAT private src_ip -> VIP (ICMP + TCP/HTTP)
    engine.mode = SimMode::Simulation;
    let _ = engine.run_ping(&mut topo, pc_ext, "203.0.113.77".parse().unwrap(), 1);
    let mut srx_icmp_out_src: Option<Ipv4Addr> = None;
    let mut srx_icmp_in_dst: Option<Ipv4Addr> = None;
    let mut steps = 0usize;
    while engine.has_pending_events() && steps < 20 {
        for rec in engine.step_simulation(&mut topo) {
            if rec.device_id == srx {
                for (out_if, frame) in &rec.outputs {
                    if let L2Payload::Ipv4(ip) = &frame.payload {
                        if out_if == "ge-0/0/1" && ip.src_ip == "203.0.113.10".parse::<Ipv4Addr>().unwrap() {
                            srx_icmp_in_dst = Some(ip.dst_ip);
                        }
                        if out_if == "ge-0/0/0" && ip.dst_ip == "203.0.113.10".parse::<Ipv4Addr>().unwrap() {
                            srx_icmp_out_src = Some(ip.src_ip);
                        }
                    }
                }
            }
        }
        steps += 1;
    }
    engine.mode = SimMode::Realtime;
    assert_eq!(
        srx_icmp_in_dst,
        Some("10.0.1.5".parse().unwrap()),
        "Inbound Static 1:1 NAT must DNAT VIP -> 10.0.1.5 on trust link"
    );
    assert_eq!(
        srx_icmp_out_src,
        Some("203.0.113.77".parse().unwrap()),
        "Inbound Static 1:1 NAT ICMP EchoReply must reverse-SNAT 10.0.1.5 -> 203.0.113.77 on untrust link"
    );

    // Also verify TCP/HTTP over Static 1:1 NAT translates return src_ip -> VIP
    engine.mode = SimMode::Simulation;
    engine
        .send_custom_pdu(
            &mut topo,
            pc_ext,
            "HTTP",
            "203.0.113.77".parse().unwrap(),
            54321,
            80,
            64,
            1,
        )
        .expect("send HTTP PDU");
    let mut srx_http_out_src: Option<Ipv4Addr> = None;
    let mut steps_http = 0usize;
    while engine.has_pending_events() && steps_http < 20 {
        for rec in engine.step_simulation(&mut topo) {
            if rec.device_id == srx {
                for (out_if, frame) in &rec.outputs {
                    if out_if == "ge-0/0/0" {
                        if let L2Payload::Ipv4(ip) = &frame.payload {
                            if ip.dst_ip == "203.0.113.10".parse::<Ipv4Addr>().unwrap() {
                                srx_http_out_src = Some(ip.src_ip);
                            }
                        }
                    }
                }
            }
        }
        steps_http += 1;
    }
    engine.mode = SimMode::Realtime;
    assert_eq!(
        srx_http_out_src,
        Some("203.0.113.77".parse().unwrap()),
        "Inbound Static 1:1 NAT HTTP reply must reverse-SNAT 10.0.1.5 -> 203.0.113.77 on untrust link"
    );
    let stat_out = op(&mut topo, &mut engine, srx, "show security nat static rule r-stat");
    assert!(stat_out.contains("Translation hits: 2"), "{stat_out}");

    // R3-P1-1: Bare `show security` must return an error
    let mut sess = CliSession::default();
    let bare_sec = execute_cli_line(&mut topo, &mut engine, srx, &mut sess, "show security");
    assert!(bare_sec.is_error, "bare 'show security' must fail, got: {}", bare_sec.text);

    // R3-P1-2: `clear security ?` includes `screen` and `clear security screen ?` includes `statistics`
    let op_keys = |line: &str| -> Vec<String> {
        help_cli(&topo.devices[&srx], &CliSession::default(), line)
            .into_iter()
            .map(|(k, _)| k)
            .collect()
    };
    assert!(op_keys("clear security ").contains(&"screen".into()));
    assert!(op_keys("clear security screen ").contains(&"statistics".into()));
    assert!(op_keys("clear security screen statistics ").contains(&"[Enter]".into()));

    // R3-P1-3: `clear ospf neighbor in ...` must return ambiguity error
    let ambig_ospf_in = execute_cli_line(&mut topo, &mut engine, srx, &mut sess, "clear ospf neighbor in ge-0/0/0");
    assert!(
        ambig_ospf_in.is_error && ambig_ospf_in.text.contains("ambiguous"),
        "expected ambiguity error for 'clear ospf neighbor in', got: {}",
        ambig_ospf_in.text
    );
    let ambig_ospf_a = execute_cli_line(&mut topo, &mut engine, srx, &mut sess, "clear ospf neighbor a");
    assert!(
        ambig_ospf_a.is_error && ambig_ospf_a.text.contains("ambiguous"),
        "expected ambiguity error for 'clear ospf neighbor a', got: {}",
        ambig_ospf_a.text
    );
    op(&mut topo, &mut engine, srx, "clear ospf neighbor int ge-0/0/0");
    op(&mut topo, &mut engine, srx, "clear ospf neighbor 1.1.1.1");

    // R3-P1-4: `routing-instances <name> interface st0.0` preserves `st0.0` & binds VRF + forwards end-to-end over VRF st0.0
    let srx_vrf = topo.add_device(DeviceKind::Srx, [400.0, 0.0]);
    let peer_vrf = topo.add_device(DeviceKind::Srx, [400.0, 100.0]);
    let pc_vrf = topo.add_device(DeviceKind::Pc, [500.0, 0.0]);
    let pc_vrf2 = topo.add_device(DeviceKind::Pc, [500.0, 100.0]);
    let _ = topo.connect(pc_vrf, "eth0", srx_vrf, "ge-0/0/1");
    let _ = topo.connect(srx_vrf, "ge-0/0/0", peer_vrf, "ge-0/0/0");
    let _ = topo.connect(peer_vrf, "ge-0/0/1", pc_vrf2, "eth0");
    setup_pc(&mut topo, pc_vrf, "VrfPC", "10.50.0.10/24", "10.50.0.1");
    setup_pc(&mut topo, pc_vrf2, "VrfPeerPC", "192.168.99.10/24", "192.168.99.1");
    cfg_commit(
        &mut topo,
        &mut engine,
        srx_vrf,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 198.51.100.1/30",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.50.0.1/24",
            "set interfaces st0 unit 0 family inet address 169.254.50.1/30",
            "set security zones security-zone trust interfaces ge-0/0/1.0",
            "set security zones security-zone untrust interfaces ge-0/0/0.0",
            "set security zones security-zone untrust host-inbound-traffic system-services ike",
            "set security zones security-zone vpn interfaces st0.0",
            "set security policies from-zone trust to-zone vpn policy p1 match source-address any destination-address any application any",
            "set security policies from-zone trust to-zone vpn policy p1 then permit",
            "set security policies from-zone vpn to-zone trust policy p2 match source-address any destination-address any application any",
            "set security policies from-zone vpn to-zone trust policy p2 then permit",
            "set security ike proposal p1 authentication-method pre-shared-keys",
            "set security ike policy pol1 proposals p1",
            "set security ike policy pol1 pre-shared-key ascii-text secret",
            "set security ike gateway gw1 ike-policy pol1",
            "set security ike gateway gw1 address 198.51.100.2",
            "set security ike gateway gw1 external-interface ge-0/0/0.0",
            "set security ipsec proposal p2",
            "set security ipsec policy ipol1 proposals p2",
            "set security ipsec vpn vpn1 bind-interface st0.0",
            "set security ipsec vpn vpn1 ike gateway gw1",
            "set security ipsec vpn vpn1 ike ipsec-policy ipol1",
            "set routing-instances VRF-A instance-type vrf",
            "set routing-instances VRF-A interface ge-0/0/1.0",
            "set routing-instances VRF-A interface st0.0",
            "set routing-instances VRF-A route-distinguisher 65000:50",
            "set routing-instances VRF-A vrf-target target:65000:50",
            "set routing-instances VRF-A routing-options static route 192.168.99.0/24 next-hop st0.0",
            "set protocols mpls interface st0.0",
            "set protocols ldp interface st0.0",
        ],
    );
    cfg_commit(
        &mut topo,
        &mut engine,
        peer_vrf,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 198.51.100.2/30",
            "set interfaces ge-0/0/1 unit 0 family inet address 192.168.99.1/24",
            "set interfaces st0 unit 0 family inet address 169.254.50.2/30",
            "set routing-options static route 10.50.0.0/24 next-hop st0.0",
            "set security ike proposal p1 authentication-method pre-shared-keys",
            "set security ike policy pol1 proposals p1",
            "set security ike policy pol1 pre-shared-key ascii-text secret",
            "set security ike gateway gw1 ike-policy pol1",
            "set security ike gateway gw1 address 198.51.100.1",
            "set security ike gateway gw1 external-interface ge-0/0/0.0",
            "set security ipsec proposal p2",
            "set security ipsec policy ipol1 proposals p2",
            "set security ipsec vpn vpn1 bind-interface st0.0",
            "set security ipsec vpn vpn1 ike gateway gw1",
            "set security ipsec vpn vpn1 ike ipsec-policy ipol1",
            "set security zones security-zone trust interfaces ge-0/0/1.0",
            "set security zones security-zone untrust interfaces ge-0/0/0.0",
            "set security zones security-zone untrust host-inbound-traffic system-services ike",
            "set security zones security-zone vpn interfaces st0.0",
            "set security policies from-zone trust to-zone vpn policy p1 match source-address any destination-address any application any",
            "set security policies from-zone trust to-zone vpn policy p1 then permit",
            "set security policies from-zone vpn to-zone trust policy p2 match source-address any destination-address any application any",
            "set security policies from-zone vpn to-zone trust policy p2 then permit",
        ],
    );
    let dev_vrf = &topo.devices[&srx_vrf];
    assert_eq!(
        dev_vrf.interfaces.get("st0.0").and_then(|i| i.routing_instance.as_deref()),
        Some("VRF-A"),
        "st0.0 must remain 'st0.0' and bind to VRF-A"
    );
    assert!(
        dev_vrf.routing_instances["VRF-A"].interfaces.contains(&"st0.0".to_string()),
        "VRF-A interface list must keep 'st0.0': {:?}",
        dev_vrf.routing_instances["VRF-A"].interfaces
    );
    assert_eq!(
        engine.run_ping(&mut topo, pc_vrf, "192.168.99.10".parse().unwrap(), 1).received,
        1,
        "end-to-end VRF ping over st0.0 must succeed"
    );

    // R3-P2-2: Secondary handler trailing-token rejections & all 14 protocols in `set applications ... protocol ?`
    let mut cfg_sess = CliSession::default();
    enter_cfg(&mut topo, &mut engine, srx, &mut cfg_sess);
    let proto_keys: Vec<String> = help_cli(
        &topo.devices[&srx],
        &cfg_sess,
        "set applications application a1 protocol ",
    )
    .into_iter()
    .map(|(k, _)| k)
    .collect();
    for expected in [
        "<0..255>", "ah", "egp", "esp", "gre", "icmp", "icmp6", "igmp", "ipip", "ospf", "pim",
        "rsvp", "sctp", "tcp", "udp",
    ] {
        assert!(
            proto_keys.contains(&expected.to_string()),
            "set applications ... protocol ? missing '{expected}': {proto_keys:?}"
        );
    }

    for bad_srx in [
        "show firewall log extra",
        "show firewall application extra",
        "show firewall prefix-action-stats extra",
        "show dot1x interface ge-0/0/0 extra",
        "show dot1x interface bogus",
        "show policy P1 extra",
        "show policy DOES_NOT_EXIST",
        "show dhcp relay extra",
        "show dhcp server bogus",
        "show dhcp server binding extra",
        "request s",
        "request system reboot extra",
        "request system configuration rescue save extra",
        "request security ike re-initiate extra",
        "request security pki ca-certificate extra",
        "request security ssh extra",
    ] {
        let out = execute_cli_line(&mut topo, &mut engine, srx, &mut sess, bad_srx);
        assert!(out.is_error, "'{bad_srx}' must return error, got: {}", out.text);
    }

    let mut sw_sess = CliSession::default();
    for bad_sw in [
        "show spanning-tree bridge extra",
        "show spanning-tree bogus",
        "show poe controller extra",
        "show poe bogus",
    ] {
        let out = execute_cli_line(&mut topo, &mut engine, sw, &mut sw_sess, bad_sw);
        assert!(out.is_error, "'{bad_sw}' must return error on switch, got: {}", out.text);
    }
}

#[test]
fn test_round4_static_nat_outbound_precedence_and_nat_help_parity() {
    use junos_core::L2Payload;

    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let pc_stat = topo.add_device(DeviceKind::Pc, [0.0, 0.0]);
    let pc_other = topo.add_device(DeviceKind::Pc, [0.0, 100.0]);
    let sw_trust = topo.add_device(DeviceKind::L2Switch, [100.0, 50.0]);
    let srx = topo.add_device(DeviceKind::Srx, [200.0, 50.0]);
    let pc_untrust = topo.add_device(DeviceKind::Pc, [300.0, 0.0]);
    let pc_dmz = topo.add_device(DeviceKind::Pc, [300.0, 100.0]);

    let _ = topo.connect(pc_stat, "eth0", sw_trust, "ge-0/0/0");
    let _ = topo.connect(pc_other, "eth0", sw_trust, "ge-0/0/1");
    let _ = topo.connect(sw_trust, "ge-0/0/2", srx, "ge-0/0/0");
    let _ = topo.connect(srx, "ge-0/0/1", pc_untrust, "eth0");
    let _ = topo.connect(srx, "ge-0/0/2", pc_dmz, "eth0");

    setup_pc(&mut topo, pc_stat, "PC-Stat", "10.0.1.10/24", "10.0.1.1");
    setup_pc(&mut topo, pc_other, "PC-Other", "10.0.1.20/24", "10.0.1.1");
    setup_pc(&mut topo, pc_untrust, "PC-Untrust", "203.0.113.50/24", "203.0.113.1");
    setup_pc(&mut topo, pc_dmz, "PC-DMZ", "172.16.1.10/24", "172.16.1.1");

    // Configure Static 1:1 NAT (from zone untrust) alongside a catch-all Source NAT interface rule
    // (trust -> untrust) and a source pool for `resource-usage source-pool` testing.
    cfg_commit(
        &mut topo,
        &mut engine,
        srx,
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.1.1/24",
            "set interfaces ge-0/0/1 unit 0 family inet address 203.0.113.1/24",
            "set interfaces ge-0/0/2 unit 0 family inet address 172.16.1.1/24",
            "set security zones security-zone trust interfaces ge-0/0/0.0",
            "set security zones security-zone untrust interfaces ge-0/0/1.0",
            "set security zones security-zone dmz interfaces ge-0/0/2.0",
            "set security zones security-zone trust host-inbound-traffic system-services all",
            "set security zones security-zone untrust host-inbound-traffic system-services all",
            "set security zones security-zone dmz host-inbound-traffic system-services all",
            "set security policies from-zone trust to-zone untrust policy p-tu match source-address any destination-address any application any",
            "set security policies from-zone trust to-zone untrust policy p-tu then permit",
            "set security policies from-zone untrust to-zone trust policy p-ut match source-address any destination-address any application any",
            "set security policies from-zone untrust to-zone trust policy p-ut then permit",
            "set security policies from-zone trust to-zone dmz policy p-td match source-address any destination-address any application any",
            "set security policies from-zone trust to-zone dmz policy p-td then permit",
            "set security nat source pool sp1 address 203.0.113.200/32",
            "set security nat source rule-set rs-src from zone trust",
            "set security nat source rule-set rs-src to zone untrust",
            "set security nat source rule-set rs-src rule r-if match source-address 0.0.0.0/0",
            "set security nat source rule-set rs-src rule r-if then source-nat interface",
            "set security nat proxy-arp interface ge-0/0/1.0 address 203.0.113.100/32",
            "set security nat static rule-set rs-stat from zone untrust",
            "set security nat static rule-set rs-stat rule r-stat match destination-address 203.0.113.100/32",
            "set security nat static rule-set rs-stat rule r-stat then static-nat prefix 10.0.1.10/32",
        ],
    );

    let capture_egress_src = |engine: &mut SimEngine, topo: &mut Topology, src_pc: DeviceId, dst_ip: &str, expected_out_if: &str| -> Option<Ipv4Addr> {
        let target: Ipv4Addr = dst_ip.parse().unwrap();
        engine.mode = SimMode::Simulation;
        let _ = engine.run_ping(topo, src_pc, target, 1);
        let mut wire_src = None;
        let mut steps = 0usize;
        while engine.has_pending_events() && steps < 25 {
            for rec in engine.step_simulation(topo) {
                if rec.device_id == srx {
                    for (out_if, frame) in &rec.outputs {
                        if out_if == expected_out_if {
                            if let L2Payload::Ipv4(ip) = &frame.payload {
                                if ip.dst_ip == target {
                                    wire_src = Some(ip.src_ip);
                                }
                            }
                        }
                    }
                }
            }
            steps += 1;
        }
        engine.mode = SimMode::Realtime;
        wire_src
    };

    // R4-P0-1 (a): Outbound from 10.0.1.10 to untrust MUST use Static 1:1 VIP 203.0.113.100,
    // taking precedence over catch-all `source-nat interface` (203.0.113.1) and not leaking 10.0.1.10.
    let ping_stat_out = engine.run_ping(&mut topo, pc_stat, "203.0.113.50".parse().unwrap(), 1);
    assert_eq!(ping_stat_out.received, 1, "Static NAT outbound ping must succeed");
    assert_eq!(
        capture_egress_src(&mut engine, &mut topo, pc_stat, "203.0.113.50", "ge-0/0/1"),
        Some("203.0.113.100".parse().unwrap()),
        "Static 1:1 NAT outbound must translate src_ip to 203.0.113.100 over catch-all interface NAT"
    );

    // Non-static host 10.0.1.20 going to untrust still hits catch-all `source-nat interface` (203.0.113.1)
    assert_eq!(
        capture_egress_src(&mut engine, &mut topo, pc_other, "203.0.113.50", "ge-0/0/1"),
        Some("203.0.113.1".parse().unwrap()),
        "Catch-all interface NAT must still translate non-static hosts to egress IP 203.0.113.1"
    );

    // R4-P0-1 (b): Outbound from 10.0.1.10 to dmz MUST NOT trigger Static 1:1 NAT (from zone untrust)
    assert_eq!(
        capture_egress_src(&mut engine, &mut topo, pc_stat, "172.16.1.10", "ge-0/0/2"),
        Some("10.0.1.10".parse().unwrap()),
        "Static 1:1 NAT bound to 'from zone untrust' must NOT translate traffic exiting to dmz"
    );

    // R4-P2-1: `show security nat ... ?` & `cli_show.rs` parity checks
    let op_keys = |line: &str| -> Vec<String> {
        help_cli(&topo.devices[&srx], &CliSession::default(), line)
            .into_iter()
            .map(|(k, _)| k)
            .collect()
    };
    assert_eq!(
        op_keys("show security nat interface-nat-ports "),
        vec!["[Enter]".to_string()],
        "interface-nat-ports ? must only offer [Enter]"
    );
    assert!(
        op_keys("show security nat interface-nat-ports extra").is_empty(),
        "interface-nat-ports must have no depth-5 completions"
    );
    assert_eq!(
        op_keys("show security nat resource-usage "),
        vec!["source-pool".to_string()],
        "resource-usage ? must only offer source-pool"
    );
    assert_eq!(
        op_keys("show security nat resource-usage source-pool "),
        vec!["<pool-name>".to_string(), "all".to_string()],
        "resource-usage source-pool ? must offer <pool-name> and all"
    );
    assert_eq!(
        op_keys("show security nat static "),
        vec!["rule".to_string(), "summary".to_string()],
        "static ? must offer rule and summary"
    );
    assert_eq!(
        op_keys("show security nat static rule "),
        vec!["<rule-name>".to_string(), "all".to_string()],
        "static rule ? must offer <rule-name> and all"
    );
    assert_eq!(
        op_keys("show security nat source summary "),
        vec!["[Enter]".to_string()],
        "source summary ? must only offer [Enter]"
    );

    // Execute `show security nat resource-usage source-pool` and `source|destination|static` parity checks
    let ru_all = op(&mut topo, &mut engine, srx, "show security nat resource-usage source-pool all");
    assert!(ru_all.contains("sp1") && ru_all.contains("203.0.113.200"), "{ru_all}");
    let ru_one = op(&mut topo, &mut engine, srx, "show security nat resource-usage source-pool sp1");
    assert!(ru_one.contains("sp1"), "{ru_one}");
    let src_sum = op(&mut topo, &mut engine, srx, "show security nat source summary");
    assert!(src_sum.contains("Total pools:"), "{src_sum}");
    let stat_all = op(&mut topo, &mut engine, srx, "show security nat static rule all");
    assert!(stat_all.contains("r-stat"), "{stat_all}");

    let mut sess = CliSession::default();
    let bad_ru = execute_cli_line(&mut topo, &mut engine, srx, &mut sess, "show security nat resource-usage bogus");
    assert!(bad_ru.is_error, "unknown resource-usage arg must fail: {}", bad_ru.text);
    let bad_ru_extra = execute_cli_line(&mut topo, &mut engine, srx, &mut sess, "show security nat resource-usage source-pool all extra");
    assert!(bad_ru_extra.is_error, "trailing resource-usage arg must fail: {}", bad_ru_extra.text);

    for (cmd, expected_err) in [
        ("show security nat resource-usage", "syntax error, expecting <command>."),
        ("show security nat source", "syntax error, expecting <command>."),
        ("show security nat destination", "syntax error, expecting <command>."),
        ("show security nat static", "syntax error, expecting <command>."),
        ("show security nat resource-usage source-pool", "missing argument."),
        ("show security nat source pool", "missing argument."),
        ("show security nat source rule", "missing argument."),
        ("show security nat destination pool", "missing argument."),
        ("show security nat destination rule", "missing argument."),
        ("show security nat static rule", "missing argument."),
    ] {
        let out = execute_cli_line(&mut topo, &mut engine, srx, &mut sess, cmd);
        assert!(
            out.is_error && out.text.contains(expected_err),
            "'{cmd}' must fail with '{expected_err}', got: {}",
            out.text
        );
    }
}

#[test]
fn test_configure_shared_exclusive_private_modes_and_op_help() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    let peer = topo.add_device(DeviceKind::Pc, [100.0, 0.0]);
    let _ = topo.connect(r1, "ge-0/0/0", peer, "eth0");

    let mut s1 = CliSession {
        user: "alice".into(),
        ..Default::default()
    };
    let mut s2 = CliSession {
        user: "bob".into(),
        ..Default::default()
    };

    // 1. Operational `?` trees match live SRX300 COM10 capture
    let keys_for = |q: &str, sess: &CliSession| -> Vec<String> {
        help_cli(topo.devices.get(&r1).unwrap(), sess, q)
            .into_iter()
            .map(|(k, _)| k)
            .collect()
    };
    let cfg_keys = keys_for("configure ", &s1);
    assert_eq!(
        cfg_keys,
        vec!["[Enter]", "batch", "dynamic", "exclusive", "private"]
    );
    assert_eq!(
        keys_for("configure exclusive ", &s1),
        vec!["[Enter]"]
    );
    assert_eq!(
        keys_for("configure private ", &s1),
        vec!["[Enter]"]
    );
    assert_eq!(
        keys_for("edit ", &s1),
        vec!["[Enter]", "batch", "dynamic", "exclusive", "private"]
    );
    assert_eq!(
        keys_for("help ", &s1),
        vec!["[Enter]", "apropos", "reference", "syslog", "tip", "topic"]
    );
    assert_eq!(keys_for("quit ", &s1), vec!["[Enter]"]);

    // 2. Reject invalid / conflicting configure flags
    let bad = execute_cli_line(&mut topo, &mut engine, r1, &mut s1, "configure bogus");
    assert!(bad.is_error, "{}", bad.text);
    let combo = execute_cli_line(&mut topo, &mut engine, r1, &mut s1, "configure exclusive private");
    assert!(combo.is_error && combo.text.contains("cannot be combined"), "{}", combo.text);

    // 3. Configure exclusive blocks when shared candidate has uncommitted changes
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut s2, "configure").is_error);
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut s2, "set system host-name UNCOMMITTED").is_error);
    let blk_dirty = execute_cli_line(&mut topo, &mut engine, r1, &mut s1, "configure exclusive");
    assert!(blk_dirty.is_error && blk_dirty.text.contains("Uncommitted changes"), "{}", blk_dirty.text);

    // Rollback & exit shared editor so exclusive can acquire lock cleanly
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut s2, "rollback 0").is_error);
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut s2, "exit").is_error);

    let excl_enter = execute_cli_line(&mut topo, &mut engine, r1, &mut s1, "configure exclusive");
    assert!(!excl_enter.is_error && excl_enter.text.contains("discarded on exit"), "{}", excl_enter.text);
    let st_excl = execute_cli_line(&mut topo, &mut engine, r1, &mut s1, "status");
    assert!(st_excl.text.contains("alice") && st_excl.text.contains("exclusive"), "{}", st_excl.text);

    // Lock blocks second session across all configure modes
    for mode_cmd in ["configure", "configure exclusive", "configure private"] {
        let blocked = execute_cli_line(&mut topo, &mut engine, r1, &mut s2, mode_cmd);
        assert!(blocked.is_error && blocked.text.contains("locked by user 'alice'"), "{}", blocked.text);
    }

    // Exclusive exit without commit discards uncommitted changes and releases lock
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut s1, "set system host-name TEMP_EXCL").is_error);
    let exit_excl = execute_cli_line(&mut topo, &mut engine, r1, &mut s1, "exit");
    assert!(
        !exit_excl.is_error && exit_excl.text.contains("uncommitted changes discarded"),
        "{}",
        exit_excl.text
    );
    assert!(!topo.devices[&r1]
        .junos
        .as_ref()
        .unwrap()
        .candidate
        .render_set(&[])
        .join("\n")
        .contains("TEMP_EXCL"));

    // Exclusive commit and-quit applies changes and releases lock
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut s1, "configure exclusive").is_error);
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut s1, "set system host-name EXCL_DONE").is_error);
    let caq = execute_cli_line(&mut topo, &mut engine, r1, &mut s1, "commit and-quit");
    assert!(!caq.is_error && caq.text.contains("Exiting configuration mode"), "{}", caq.text);
    assert_eq!(topo.devices[&r1].name, "EXCL_DONE");

    // 4. Configure private isolates edits from shared candidate & enforces private restrictions
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut s2, "configure").is_error);
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut s2, "set system domain-name shared.local").is_error);

    let priv_enter = execute_cli_line(&mut topo, &mut engine, r1, &mut s1, "configure private");
    assert!(!priv_enter.is_error && priv_enter.text.contains("discarded on exit"), "{}", priv_enter.text);
    let st_priv = execute_cli_line(&mut topo, &mut engine, r1, &mut s1, "status");
    assert!(st_priv.text.contains("private") && st_priv.text.contains("shared"), "{}", st_priv.text);

    // Private session does not see shared uncommitted changes, and shared does not see private edits
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut s1, "set interfaces ge-0/0/0 unit 0 family inet address 10.44.0.1/24").is_error);
    let priv_cmp = execute_cli_line(&mut topo, &mut engine, r1, &mut s1, "show | compare");
    assert!(priv_cmp.text.contains("10.44.0.1/24") && !priv_cmp.text.contains("shared.local"), "{}", priv_cmp.text);
    let shared_cmp = execute_cli_line(&mut topo, &mut engine, r1, &mut s2, "show | compare");
    assert!(shared_cmp.text.contains("shared.local") && !shared_cmp.text.contains("10.44.0.1/24"), "{}", shared_cmp.text);

    // Private mode forbids commit confirmed & rollback > 0, allows rollback 0
    let cc_priv = execute_cli_line(&mut topo, &mut engine, r1, &mut s1, "commit confirmed 5");
    assert!(cc_priv.is_error && cc_priv.text.contains("not allowed in 'configure private'"), "{}", cc_priv.text);
    let rb1_priv = execute_cli_line(&mut topo, &mut engine, r1, &mut s1, "rollback 1");
    assert!(rb1_priv.is_error && rb1_priv.text.contains("not allowed in 'configure private'"), "{}", rb1_priv.text);

    // Private exit discards uncommitted private edits cleanly
    let priv_exit = execute_cli_line(&mut topo, &mut engine, r1, &mut s1, "exit");
    assert!(
        !priv_exit.is_error && priv_exit.text.contains("uncommitted changes discarded"),
        "{}",
        priv_exit.text
    );
    assert!(topo.devices[&r1].interfaces["ge-0/0/0"].ipv4.is_empty());

    // Private commit applies ONLY private edits cleanly without committing shared session's uncommitted domain-name
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut s1, "configure private").is_error);
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut s1, "set interfaces ge-0/0/0 unit 0 family inet address 10.44.0.1/24").is_error);
    let priv_commit = execute_cli_line(&mut topo, &mut engine, r1, &mut s1, "commit and-quit");
    assert!(!priv_commit.is_error, "{}", priv_commit.text);
    assert_eq!(
        topo.devices[&r1].interfaces["ge-0/0/0"]
            .ipv4
            .first()
            .map(|c| c.to_string())
            .as_deref(),
        Some("10.44.0.1/24")
    );
    let active_set = topo.devices[&r1].junos.as_ref().unwrap().active.render_set(&[]).join("\n");
    assert!(!active_set.contains("shared.local"), "private commit must not commit shared edits");
}

#[test]
fn test_edit_context_bare_activate_deactivate_delete_protect_and_enter_help() {
    let mut topo = Topology::new();
    let mut engine = SimEngine::new();
    let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
    let mut sess = CliSession::default();

    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "configure").is_error);

    // At root `[edit]`, bare activate/deactivate/protect/unprotect/delete still error cleanly
    for cmd in ["activate", "deactivate", "protect", "unprotect", "delete"] {
        let out = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, cmd);
        assert!(out.is_error, "bare '{cmd}' at root must error: {}", out.text);
    }

    assert!(!execute_cli_line(
        &mut topo,
        &mut engine,
        r1,
        &mut sess,
        "set interfaces ge-0/0/0 description uplink"
    )
    .is_error);
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "edit interfaces ge-0/0/0").is_error);

    // Inside `[edit interfaces ge-0/0/0]`, `?` offers `[Enter]` and leaf `disable ?` offers `[Enter]`
    let keys = |q: &str| -> Vec<String> {
        help_cli(topo.devices.get(&r1).unwrap(), &sess, q)
            .into_iter()
            .map(|(k, _)| k)
            .collect()
    };
    for q in [
        "activate ",
        "deactivate ",
        "delete ",
        "protect ",
        "unprotect ",
        "show ",
    ] {
        let ks = keys(q);
        assert_eq!(ks.first().map(String::as_str), Some("[Enter]"), "for '{q}': {ks:?}");
    }
    assert_eq!(keys("activate disable "), vec!["[Enter]"]);
    assert_eq!(keys("set disable "), vec!["[Enter]"]);

    // Bare `deactivate` & `activate` operate on `edit_path`
    let deact = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "deactivate");
    assert!(!deact.is_error, "bare deactivate failed: {}", deact.text);
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "top").is_error);
    let root_show = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "show");
    assert!(root_show.text.contains("inactive: ge-0/0/0"), "{}", root_show.text);

    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "edit interfaces ge-0/0/0").is_error);
    let act = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "activate");
    assert!(!act.is_error, "bare activate failed: {}", act.text);
    let shown = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "show");
    assert!(!shown.text.contains("inactive:"), "{}", shown.text);

    // Bare `protect` / `unprotect` / `delete` operate on `edit_path`
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "protect").is_error);
    let del_prot = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "delete");
    assert!(del_prot.is_error && del_prot.text.contains("protected"), "{}", del_prot.text);
    assert!(!execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "unprotect").is_error);
    let del_ok = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "delete");
    assert!(!del_ok.is_error, "bare delete failed: {}", del_ok.text);
    let after_del = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "show");
    assert!(after_del.text.contains("Empty"), "{}", after_del.text);
}
