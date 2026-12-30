#![forbid(unsafe_code)]

use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

use egui::{Event, Key, Modifiers, PointerButton, Pos2, RawInput, Rect, Vec2};
use junos_core::labs::{all_labs, build_lab, verify_lab};
use junos_core::{
    execute_cli_line, recompute_control_plane, CliSession, DeviceId, DeviceKind, DnsOp, DnsPacket,
    EspHeader, EthernetFrame, HostState, IcmpPacket, Ipv4Cidr, Ipv4Packet, Ipv6Packet, L2Payload,
    L3Payload, MacAddr, PacketTraceRecord, SimEngine, SimMode, SwitchOsMode, Topology,
};
use junos_gui::app_state::{sim_auto_step_interval, LabApp, PendingDiscardAction};
use junos_gui::canvas::{
    compute_envelope_rect, draw_canvas, format_envelope_badge, format_envelope_endpoints,
    hit_test_envelope, EnvelopeVisual,
};
use junos_gui::theme::apply_theme;
use junos_gui::windows::cli_window::{show_cli_window, CliWindowState};
use junos_gui::windows::inspector::{
    build_osi_layer_comparison, draw_packet_inspector_panel, encode_ethernet_frame_bytes,
    export_traces_to_pcap, filter_trace_records, format_frame_details_lines,
    format_trace_summary_for_clipboard, navigate_trace_selection, OsiLayerRow, TraceFilterState,
};
use junos_gui::windows::lab_browser::show_lab_browser_window;
use junos_gui::windows::properties::{compute_srx_security_summary, draw_properties_panel};

fn find_dev(topo: &Topology, name: &str) -> DeviceId {
    topo.devices
        .values()
        .find(|d| d.name == name)
        .map(|d| d.id)
        .unwrap_or_else(|| panic!("device '{name}' not found"))
}

fn configure_junos_cli(topo: &mut Topology, dev: DeviceId, cmds: &[&str]) {
    let mut engine = SimEngine::new();
    let mut sess = CliSession::default();
    let enter = execute_cli_line(topo, &mut engine, dev, &mut sess, "configure");
    assert!(!enter.is_error, "configure failed: {}", enter.text);
    for cmd in cmds {
        let out = execute_cli_line(topo, &mut engine, dev, &mut sess, cmd);
        assert!(!out.is_error, "cmd '{cmd}' failed: {}", out.text);
    }
    let commit = execute_cli_line(topo, &mut engine, dev, &mut sess, "commit");
    assert!(!commit.is_error, "commit failed: {}", commit.text);
}

fn step_sim_to_completion(engine: &mut SimEngine, topo: &mut Topology, max_waves: usize) -> usize {
    let mut waves = 0;
    while engine.has_pending_events() && waves < max_waves {
        let _ = engine.step_simulation(topo);
        waves += 1;
    }
    assert!(
        !engine.has_pending_events(),
        "simulation still had {} pending events after {max_waves} waves",
        engine.pending_count()
    );
    waves
}

fn layer_row<'a>(rows: &'a [OsiLayerRow], needle: &str) -> &'a OsiLayerRow {
    rows.iter()
        .find(|r| r.layer.contains(needle))
        .unwrap_or_else(|| panic!("OSI layer matching '{needle}' missing in {rows:#?}"))
}

fn build_vlan_trunk_topology() -> (Topology, DeviceId, DeviceId, DeviceId, DeviceId) {
    let mut topo = Topology::new();
    let pc1 = topo.add_device(DeviceKind::Pc, [100.0, 200.0]);
    let sw1 = topo.add_device(DeviceKind::L2Switch, [300.0, 200.0]);
    let sw2 = topo.add_device(DeviceKind::L2Switch, [500.0, 200.0]);
    let pc2 = topo.add_device(DeviceKind::Pc, [700.0, 200.0]);

    topo.connect(pc1, "eth0", sw1, "ge-0/0/0").unwrap();
    topo.connect(sw1, "ge-0/0/1", sw2, "ge-0/0/1").unwrap();
    topo.connect(sw2, "ge-0/0/0", pc2, "eth0").unwrap();

    for (pid, name, cidr) in [(pc1, "PC1", "10.10.10.10/24"), (pc2, "PC2", "10.10.10.20/24")] {
        let d = topo.devices.get_mut(&pid).unwrap();
        d.name = name.into();
        d.host.as_mut().unwrap().eth0_ip = Some(cidr.parse::<Ipv4Cidr>().unwrap());
        HostState::apply_to_device_interfaces(d);
    }
    topo.devices.get_mut(&sw1).unwrap().name = "SW1".into();
    topo.devices.get_mut(&sw2).unwrap().name = "SW2".into();

    for (sw, name) in [(sw1, "SW1"), (sw2, "SW2")] {
        let host_cmd = format!("set system host-name {name}");
        configure_junos_cli(
            &mut topo,
            sw,
            &[
                &host_cmd,
                "set vlans prod vlan-id 10",
                "set interfaces ge-0/0/0 unit 0 family ethernet-switching interface-mode access",
                "set interfaces ge-0/0/0 unit 0 family ethernet-switching vlan members prod",
                "set interfaces ge-0/0/1 unit 0 family ethernet-switching interface-mode trunk",
                "set interfaces ge-0/0/1 unit 0 family ethernet-switching vlan members prod",
            ],
        );
    }
    topo.recompute_link_states();
    recompute_control_plane(&mut topo);
    (topo, pc1, sw1, sw2, pc2)
}

// ============================================================================
// P3: Real SimEngine -> Inspector E2E Contract Tests (zero fake EthernetFrames)
// ============================================================================

#[test]
fn p3_sim_engine_to_inspector_vlan_trunk_e2e() {
    let (mut topo, pc1, _sw1, _sw2, pc2) = build_vlan_trunk_topology();
    let mut engine = SimEngine::new();
    engine.mode = SimMode::Simulation;

    let msg = engine.start_quick_ping_pdu(&mut topo, pc1, pc2).unwrap();
    assert!(msg.contains("Queued"), "{msg}");
    let waves = step_sim_to_completion(&mut engine, &mut topo, 32);
    assert!(waves >= 4, "expected multi-hop ARP + ICMP waves, got {waves}");

    // Find REAL SW1 ICMP Echo Request trace: untagged access ingress -> 802.1Q VID=10 trunk egress
    let sw1_icmp = engine
        .trace_log
        .iter()
        .find(|r| {
            r.device_name == "SW1"
                && matches!(
                    &r.inbound_frame.payload,
                    L2Payload::Ipv4(ip) if matches!(ip.payload, L3Payload::Icmp(IcmpPacket::EchoRequest { .. }))
                )
        })
        .expect("SW1 must trace real ICMP Echo Request");

    let sw1_rows = build_osi_layer_comparison(sw1_icmp);
    let sw1_l1 = layer_row(&sw1_rows, "Layer 1");
    assert!(sw1_l1.inbound.contains("ge-0/0/0") && sw1_l1.inbound.contains("Link: UP"));
    assert!(sw1_l1.outbound.contains("ge-0/0/1") && sw1_l1.outbound.contains("VLAN 10"));

    let sw1_l2 = layer_row(&sw1_rows, "Layer 2 (Data Link)");
    assert!(sw1_l2.inbound.contains("Untagged"), "SW1 L2 in: {}", sw1_l2.inbound);
    assert!(
        sw1_l2.outbound.contains("802.1Q VID=10 PCP=0"),
        "SW1 L2 out: {}",
        sw1_l2.outbound
    );
    assert!(sw1_l2.changed);
    assert!(
        sw1_l2
            .change_note
            .as_deref()
            .is_some_and(|n| n.contains("802.1Q Tag Push (VID=10)")),
        "SW1 L2 change_note: {:?}",
        sw1_l2.change_note
    );

    let sw1_l3 = layer_row(&sw1_rows, "Layer 3");
    assert!(sw1_l3.inbound.contains("10.10.10.10 -> 10.10.10.20"));
    assert!(sw1_l3.inbound.contains("ICMPv4 Type=8 Code=0 (Echo Request"));

    // Find REAL SW2 ICMP Echo Request trace: 802.1Q VID=10 trunk ingress -> untagged access egress
    let sw2_icmp = engine
        .trace_log
        .iter()
        .find(|r| {
            r.device_name == "SW2"
                && matches!(
                    &r.inbound_frame.payload,
                    L2Payload::Ipv4(ip) if matches!(ip.payload, L3Payload::Icmp(IcmpPacket::EchoRequest { .. }))
                )
        })
        .expect("SW2 must trace real ICMP Echo Request");

    let sw2_rows = build_osi_layer_comparison(sw2_icmp);
    let sw2_l2 = layer_row(&sw2_rows, "Layer 2 (Data Link)");
    assert!(
        sw2_l2.inbound.contains("802.1Q VID=10 PCP=0"),
        "SW2 L2 in: {}",
        sw2_l2.inbound
    );
    assert!(
        sw2_l2.outbound.contains("Untagged"),
        "SW2 L2 out: {}",
        sw2_l2.outbound
    );
    assert!(sw2_l2.changed);
    assert!(
        sw2_l2
            .change_note
            .as_deref()
            .is_some_and(|n| n.contains("802.1Q Tag Pop (VID=10)")),
        "SW2 L2 change_note: {:?}",
        sw2_l2.change_note
    );

    // Raw format_frame_details_lines also decodes the real tagged frame cleanly
    let raw_lines = format_frame_details_lines(&sw2_icmp.inbound_frame).join("\n");
    assert!(raw_lines.contains("802.1Q VID=10 PCP=0"), "{raw_lines}");
    assert!(raw_lines.contains("10.10.10.10 -> 10.10.10.20"), "{raw_lines}");
}

#[test]
fn p3_sim_engine_to_inspector_mpls_l3vpn_e2e() {
    let mut topo = build_lab("jncis-mpls-l3vpn").expect("jncis-mpls-l3vpn lab must exist");
    recompute_control_plane(&mut topo);
    let ce1 = find_dev(&topo, "CE1");

    let mut engine = SimEngine::new();
    engine.mode = SimMode::Simulation;
    // Wave 1 resolves ARP along the MPLS core; Wave 2 traces pure IPv4 -> MPLS Push on PE1
    let _ = engine.run_ping(&mut topo, ce1, Ipv4Addr::new(172, 16, 2, 2), 1);
    step_sim_to_completion(&mut engine, &mut topo, 48);
    let _ = engine.run_ping(&mut topo, ce1, Ipv4Addr::new(172, 16, 2, 2), 1);
    step_sim_to_completion(&mut engine, &mut topo, 48);

    // 1. PE1: MPLS Push (IPv4 0x0800 with 0 labels -> MPLS 0x8847 with 2 labels: transport + VRF)
    let pe1_rec = engine
        .trace_log
        .iter()
        .find(|r| {
            r.device_name == "PE1"
                && r.inbound_frame.ethertype == 0x0800
                && r.inbound_frame.mpls_labels.is_empty()
                && r.outputs.iter().any(|(_, f)| f.mpls_labels.len() == 2)
        })
        .expect("PE1 must trace real IPv4 -> 2-label MPLS Push");
    let pe1_rows = build_osi_layer_comparison(pe1_rec);
    let pe1_mpls = layer_row(&pe1_rows, "Layer 2.5");
    assert_eq!(pe1_mpls.inbound, "—");
    assert!(pe1_mpls.outbound.contains("S=0") && pe1_mpls.outbound.contains("S=1"));
    assert!(pe1_mpls.outbound.contains("EXP=") && pe1_mpls.outbound.contains("TTL="));
    assert!(pe1_mpls.changed);
    assert!(
        pe1_mpls
            .change_note
            .as_deref()
            .is_some_and(|n| n.contains("MPLS Push")),
        "PE1 MPLS note: {:?}",
        pe1_mpls.change_note
    );
    let pe1_l2 = layer_row(&pe1_rows, "Layer 2 (Data Link)");
    assert!(
        pe1_l2
            .change_note
            .as_deref()
            .is_some_and(|n| n.contains("0x0800 -> 0x8847")),
        "PE1 L2 ethertype note: {:?}",
        pe1_l2.change_note
    );

    // 2. P1: MPLS Swap (2 labels -> 2 labels with swapped outer transport label)
    let p1_rec = engine
        .trace_log
        .iter()
        .find(|r| {
            r.device_name == "P1"
                && r.inbound_frame.mpls_labels.len() == 2
                && r.outputs.iter().any(|(_, f)| f.mpls_labels.len() == 2)
        })
        .expect("P1 must trace real MPLS Swap");
    let p1_rows = build_osi_layer_comparison(p1_rec);
    let p1_mpls = layer_row(&p1_rows, "Layer 2.5");
    assert!(p1_mpls.changed);
    assert!(
        p1_mpls
            .change_note
            .as_deref()
            .is_some_and(|n| n.contains("MPLS Swap")),
        "P1 MPLS note: {:?}",
        p1_mpls.change_note
    );
    let p1_lines = format_frame_details_lines(&p1_rec.inbound_frame).join("\n");
    assert!(p1_lines.contains("MPLS Label Stack:"), "{p1_lines}");

    // 3. P2: MPLS PHP (2 labels -> 1 inner VRF label)
    let p2_rec = engine
        .trace_log
        .iter()
        .find(|r| {
            r.device_name == "P2"
                && r.inbound_frame.mpls_labels.len() == 2
                && r.outputs.iter().any(|(_, f)| f.mpls_labels.len() == 1)
        })
        .expect("P2 must trace real MPLS PHP");
    let p2_rows = build_osi_layer_comparison(p2_rec);
    let p2_mpls = layer_row(&p2_rows, "Layer 2.5");
    assert!(p2_mpls.changed);
    assert!(
        p2_mpls
            .change_note
            .as_deref()
            .is_some_and(|n| n.contains("MPLS PHP") || n.contains("MPLS Pop")),
        "P2 MPLS note: {:?}",
        p2_mpls.change_note
    );

    // 4. PE2: MPLS PopVrf (1 VRF label -> 0 labels, EtherType 0x8847 -> 0x0800)
    let pe2_rec = engine
        .trace_log
        .iter()
        .find(|r| {
            r.device_name == "PE2"
                && r.inbound_frame.mpls_labels.len() == 1
                && r.outputs
                    .iter()
                    .any(|(_, f)| f.mpls_labels.is_empty() && f.ethertype == 0x0800)
        })
        .expect("PE2 must trace real MPLS PopVrf -> IPv4");
    let pe2_rows = build_osi_layer_comparison(pe2_rec);
    let pe2_mpls = layer_row(&pe2_rows, "Layer 2.5");
    assert!(pe2_mpls.inbound.contains("S=1"));
    assert_eq!(pe2_mpls.outbound, "—");
    assert!(pe2_mpls.changed);
    assert!(
        pe2_mpls
            .change_note
            .as_deref()
            .is_some_and(|n| n.contains("MPLS PopVrf")),
        "PE2 MPLS note: {:?}",
        pe2_mpls.change_note
    );
    let pe2_l2 = layer_row(&pe2_rows, "Layer 2 (Data Link)");
    assert!(
        pe2_l2
            .change_note
            .as_deref()
            .is_some_and(|n| n.contains("0x8847 -> 0x0800")),
        "PE2 L2 ethertype note: {:?}",
        pe2_l2.change_note
    );
}

#[test]
fn p3_sim_engine_to_inspector_srx_snat_dnat_http_tcp_e2e() {
    let mut topo = build_lab("jncia-sec-srx-zones-nat").expect("SRX zones+NAT lab must exist");
    recompute_control_plane(&mut topo);
    let pc_trust = find_dev(&topo, "PC-Trust");
    let pc_untrust = find_dev(&topo, "PC-Untrust");

    let mut engine = SimEngine::new();
    engine.mode = SimMode::Simulation;

    // (1) Source NAT: PC-Trust (10.10.1.10) -> PC-Untrust (203.0.113.50)
    // Wave 1 resolves ARP on SRX untrust interface; Wave 2 traces direct Inbound -> Outbound SNAT
    let _ = engine.run_ping(&mut topo, pc_trust, Ipv4Addr::new(203, 0, 113, 50), 1);
    step_sim_to_completion(&mut engine, &mut topo, 32);
    let _ = engine.run_ping(&mut topo, pc_trust, Ipv4Addr::new(203, 0, 113, 50), 1);
    step_sim_to_completion(&mut engine, &mut topo, 32);

    let srx_snat = engine
        .trace_log
        .iter()
        .find(|r| {
            r.device_name == "SRX-Edge"
                && matches!(
                    &r.inbound_frame.payload,
                    L2Payload::Ipv4(ip)
                        if ip.src_ip == Ipv4Addr::new(10, 10, 1, 10)
                            && ip.dst_ip == Ipv4Addr::new(203, 0, 113, 50)
                )
                && r.outputs
                    .iter()
                    .any(|(_, f)| matches!(&f.payload, L2Payload::Ipv4(_)))
        })
        .expect("SRX-Edge must trace real SNAT outbound IPv4 frame");
    let snat_rows = build_osi_layer_comparison(srx_snat);
    let snat_l3 = layer_row(&snat_rows, "Layer 3");
    assert!(snat_l3.inbound.contains("10.10.1.10 -> 203.0.113.50"));
    assert!(snat_l3.outbound.contains("203.0.113.1 -> 203.0.113.50"));
    assert!(snat_l3.changed);
    let snat_note = snat_l3.change_note.as_deref().unwrap_or("");
    assert!(snat_note.contains("SNAT 10.10.1.10 -> 203.0.113.1"), "note: {snat_note}");
    assert!(snat_note.contains("TTL 64 -> 63"), "note: {snat_note}");

    // (2) Destination NAT + HTTP/TCP: PC-Untrust (203.0.113.50) -> VIP 203.0.113.80:80 -> Web-DMZ 172.16.10.20:80
    engine.clear_traces();
    let _ = engine.probe_http(&mut topo, pc_untrust, Ipv4Addr::new(203, 0, 113, 80), 80, "/");
    step_sim_to_completion(&mut engine, &mut topo, 32);
    let _ = engine.probe_http(&mut topo, pc_untrust, Ipv4Addr::new(203, 0, 113, 80), 80, "/");
    step_sim_to_completion(&mut engine, &mut topo, 32);

    let srx_dnat_req = engine
        .trace_log
        .iter()
        .find(|r| {
            r.device_name == "SRX-Edge"
                && matches!(
                    &r.inbound_frame.payload,
                    L2Payload::Ipv4(ip)
                        if ip.src_ip == Ipv4Addr::new(203, 0, 113, 50)
                            && ip.dst_ip == Ipv4Addr::new(203, 0, 113, 80)
                )
                && r.outputs
                    .iter()
                    .any(|(_, f)| matches!(&f.payload, L2Payload::Ipv4(_)))
        })
        .expect("SRX-Edge must trace real DNAT HTTP GET request");
    let dnat_rows = build_osi_layer_comparison(srx_dnat_req);
    let dnat_l3 = layer_row(&dnat_rows, "Layer 3");
    assert!(dnat_l3.inbound.contains("203.0.113.50 -> 203.0.113.80"));
    assert!(dnat_l3.outbound.contains("203.0.113.50 -> 172.16.10.20"));
    assert!(
        dnat_l3
            .change_note
            .as_deref()
            .is_some_and(|n| n.contains("DNAT 203.0.113.80 -> 172.16.10.20")),
        "DNAT note: {:?}",
        dnat_l3.change_note
    );
    let dnat_l4 = layer_row(&dnat_rows, "Layer 4");
    assert!(dnat_l4.inbound.contains("TCP 54321 -> 80"), "{}", dnat_l4.inbound);
    assert!(dnat_l4.inbound.contains("[SYN]"), "{}", dnat_l4.inbound);
    let dnat_l7 = layer_row(&dnat_rows, "Layer 7");
    assert!(dnat_l7.inbound.contains("HTTP GET /"), "{}", dnat_l7.inbound);

    // Reply trace: Web-DMZ HTTP 200 back to PC-Untrust with [SYN,ACK] and reverse DNAT
    let srx_dnat_rep = engine
        .trace_log
        .iter()
        .find(|r| {
            r.device_name == "SRX-Edge"
                && matches!(
                    &r.inbound_frame.payload,
                    L2Payload::Ipv4(ip)
                        if ip.src_ip == Ipv4Addr::new(172, 16, 10, 20)
                            && matches!(ip.payload, L3Payload::HttpProbe { is_reply: true, status_code: 200, .. })
                )
        })
        .expect("SRX-Edge must trace real HTTP 200 reply");
    let rep_rows = build_osi_layer_comparison(srx_dnat_rep);
    let rep_l3 = layer_row(&rep_rows, "Layer 3");
    assert!(rep_l3.outbound.contains("203.0.113.80 -> 203.0.113.50"), "{}", rep_l3.outbound);
    let rep_l4 = layer_row(&rep_rows, "Layer 4");
    assert!(rep_l4.inbound.contains("[SYN,ACK]"), "{}", rep_l4.inbound);
    let rep_l7 = layer_row(&rep_rows, "Layer 7");
    assert!(rep_l7.inbound.contains("HTTP Response 200"), "{}", rep_l7.inbound);

    let raw_lines = format_frame_details_lines(&srx_dnat_req.inbound_frame).join("\n");
    assert!(raw_lines.contains("Proto=6 (TCP)"), "{raw_lines}");
    assert!(raw_lines.contains("HTTP GET /"), "{raw_lines}");
}

#[test]
fn p3_sim_engine_to_inspector_ipsec_esp_e2e() {
    let mut topo = build_lab("jncis-sec-ipsec-vpn").expect("IPsec VPN lab must exist");
    recompute_control_plane(&mut topo);
    let pc_hq = find_dev(&topo, "PC-HQ");

    let mut engine = SimEngine::new();
    engine.mode = SimMode::Simulation;
    let _ = engine.run_ping(&mut topo, pc_hq, Ipv4Addr::new(10, 200, 1, 10), 1);
    step_sim_to_completion(&mut engine, &mut topo, 32);

    // Works cleanly both on 675dc94 (SRX-Branch inbound carries EspHeader) and after r3-engine
    // (where SRX-HQ outbound & intermediate WAN hops also carry EspHeader).
    let esp_rec = engine
        .trace_log
        .iter()
        .find(|r| {
            r.inbound_frame.esp.is_some() || r.outputs.iter().any(|(_, f)| f.esp.is_some())
        })
        .expect("IPsec VPN trace must contain real EspHeader on tunnel traffic");

    let rows = build_osi_layer_comparison(esp_rec);
    let l3 = layer_row(&rows, "Layer 3");
    let combined_l3 = format!("{}\n{}", l3.inbound, l3.outbound);
    assert!(combined_l3.contains("ESP (IPsec Tunnel, Proto=50)"), "{combined_l3}");
    assert!(combined_l3.contains("SPI=0x"), "{combined_l3}");
    assert!(combined_l3.contains("198.51.100.1"), "{combined_l3}");
    assert!(combined_l3.contains("198.51.100.2"), "{combined_l3}");
    assert!(
        combined_l3.contains("aes-256-cbc/hmac-sha-256-128"),
        "{combined_l3}"
    );

    let esp_frame = if esp_rec.inbound_frame.esp.is_some() {
        &esp_rec.inbound_frame
    } else {
        &esp_rec
            .outputs
            .iter()
            .find(|(_, f)| f.esp.is_some())
            .unwrap()
            .1
    };
    let details = format_frame_details_lines(esp_frame).join("\n");
    assert!(details.contains("ESP (IPsec Tunnel, Proto=50)"), "{details}");
    assert!(details.contains("aes-256-cbc/hmac-sha-256-128"), "{details}");

    let esp_filter = TraceFilterState {
        esp: true,
        ..Default::default()
    };
    assert!(esp_filter.matches_record(esp_rec));
}

#[test]
fn p3_sim_engine_to_inspector_ipv6_slaac_and_ndp_e2e() {
    let mut topo = build_lab("jncia-ipv6-fw-sec").expect("IPv6 security lab must exist");
    recompute_control_plane(&mut topo);
    let pc1 = find_dev(&topo, "PC1");

    // Clear NDP neighbor caches so real NDP NS/NA packets cross the wire in Simulation mode
    for dev in topo.devices.values_mut() {
        dev.ndp_table.clear();
        dev.ndp_cache_by_if.clear();
    }

    let mut engine = SimEngine::new();
    engine.mode = SimMode::Simulation;
    // Wave 1 resolves NDP NS/NA across both links; Wave 2 traces direct R1 IPv6 Echo forwarding
    let _ = engine.run_ping_v6(
        &mut topo,
        pc1,
        "2001:db8:20::10".parse::<Ipv6Addr>().unwrap(),
        1,
    );
    step_sim_to_completion(&mut engine, &mut topo, 40);
    let _ = engine.run_ping_v6(
        &mut topo,
        pc1,
        "2001:db8:20::10".parse::<Ipv6Addr>().unwrap(),
        1,
    );
    step_sim_to_completion(&mut engine, &mut topo, 40);

    // 1. Real NDP Neighbor Solicitation (Type 135) & Advertisement (Type 136)
    let ndp_ns = engine
        .trace_log
        .iter()
        .find(|r| {
            matches!(
                &r.inbound_frame.payload,
                L2Payload::Ipv6(ip6) if matches!(ip6.payload, L3Payload::Ndp { is_ns: true, .. })
            )
        })
        .expect("must capture real NDP NS packet");
    let ns_rows = build_osi_layer_comparison(ndp_ns);
    let ns_l3 = layer_row(&ns_rows, "Layer 3");
    assert!(ns_l3.inbound.contains("HopLimit=255"), "{}", ns_l3.inbound);
    assert!(ns_l3.inbound.contains("NextHdr=58 (ICMPv6)"), "{}", ns_l3.inbound);
    assert!(ns_l3.inbound.contains("NDP Type=135 Code=0 (NS)"), "{}", ns_l3.inbound);

    let ndp_na = engine
        .trace_log
        .iter()
        .find(|r| {
            matches!(
                &r.inbound_frame.payload,
                L2Payload::Ipv6(ip6) if matches!(ip6.payload, L3Payload::Ndp { is_na: true, .. })
            )
        })
        .expect("must capture real NDP NA packet");
    let na_rows = build_osi_layer_comparison(ndp_na);
    let na_l3 = layer_row(&na_rows, "Layer 3");
    assert!(na_l3.inbound.contains("NDP Type=136 Code=0 (NA)"), "{}", na_l3.inbound);

    // 2. Real ICMPv6 Echo Request forwarded through R1 (HopLimit 64 -> 63)
    let r1_echo = engine
        .trace_log
        .iter()
        .find(|r| {
            r.device_name == "R1"
                && matches!(
                    &r.inbound_frame.payload,
                    L2Payload::Ipv6(ip6)
                        if matches!(ip6.payload, L3Payload::Icmp(IcmpPacket::EchoRequest { .. }))
                )
                && r.outputs.iter().any(|(_, f)| {
                    matches!(
                        &f.payload,
                        L2Payload::Ipv6(ip6)
                            if matches!(ip6.payload, L3Payload::Icmp(IcmpPacket::EchoRequest { .. }))
                    )
                })
        })
        .expect("R1 must forward real ICMPv6 Echo Request to Server1");
    let r1_rows = build_osi_layer_comparison(r1_echo);
    let r1_l3 = layer_row(&r1_rows, "Layer 3");
    assert!(r1_l3.inbound.contains("2001:db8:10:"));
    assert!(r1_l3.inbound.contains("2001:db8:20::10"));
    assert!(r1_l3.inbound.contains("ICMPv6 Type=128 Code=0 (Echo Request"));
    assert!(
        r1_l3
            .change_note
            .as_deref()
            .is_some_and(|n| n.contains("HopLimit 64 -> 63")),
        "IPv6 hop limit decrement note: {:?}",
        r1_l3.change_note
    );

    let ns_raw = format_frame_details_lines(&ndp_ns.inbound_frame).join("\n");
    assert!(ns_raw.contains("NDP NS (Type 135)"), "{ns_raw}");
}

#[test]
fn p3_sim_engine_to_inspector_icmp_error_embedded_v4_e2e() {
    let mut topo = build_lab("jncis-ospf").expect("jncis-ospf lab must exist");
    recompute_control_plane(&mut topo);
    let pc1 = find_dev(&topo, "PC1");

    let mut engine = SimEngine::new();
    engine.mode = SimMode::Simulation;
    // Send TTL=1 ping from PC1 (10.1.0.10) toward PC2 (10.3.0.20) so R1 emits real ICMPv4 Time Exceeded with icmp_embedded_v4!
    let _ = engine.run_ping_with_ttl(&mut topo, pc1, Ipv4Addr::new(10, 3, 0, 20), 1, 1);
    step_sim_to_completion(&mut engine, &mut topo, 32);

    let icmp_err_rec = engine
        .trace_log
        .iter()
        .find(|r| {
            r.inbound_frame.icmp_embedded_v4.is_some()
                && matches!(
                    &r.inbound_frame.payload,
                    L2Payload::Ipv4(ip) if matches!(ip.payload, L3Payload::Icmp(IcmpPacket::TimeExceeded))
                )
        })
        .expect("must capture real ICMPv4 Time Exceeded with icmp_embedded_v4");

    let emb = icmp_err_rec.inbound_frame.icmp_embedded_v4.unwrap();
    assert_eq!(emb.orig_src, Ipv4Addr::new(10, 1, 0, 10));
    assert_eq!(emb.orig_dst, Ipv4Addr::new(10, 3, 0, 20));
    assert_eq!(emb.orig_proto, 1);

    let rows = build_osi_layer_comparison(icmp_err_rec);
    let l3 = layer_row(&rows, "Layer 3");
    assert!(
        l3.inbound.contains("ICMPv4 Type=11 Code=0 (Time Exceeded)"),
        "L3 inbound missing Time Exceeded: {}",
        l3.inbound
    );
    assert!(
        l3.inbound.contains("Embedded Original IPv4: 10.1.0.10:")
            && l3.inbound.contains("-> 10.3.0.20:")
            && l3.inbound.contains("Proto=1 (ICMP)"),
        "L3 inbound missing embedded original flow: {}",
        l3.inbound
    );

    let raw_lines = format_frame_details_lines(&icmp_err_rec.inbound_frame).join("\n");
    assert!(
        raw_lines.contains("Embedded Original IPv4: 10.1.0.10:")
            && raw_lines.contains("-> 10.3.0.20:"),
        "format_frame_details_lines missing embedded IPv4 flow: {raw_lines}"
    );
}

#[test]
fn p3_sim_engine_to_inspector_srx_pat_port_rewrite_and_l7_dhcp_dns_e2e() {
    // 1. Real SRX PAT source-port rewrite when 2 trust hosts collide on src_port=54321
    let mut topo = Topology::new();
    let pc1 = topo.add_device(DeviceKind::Pc, [80.0, 120.0]);
    let pc2 = topo.add_device(DeviceKind::Pc, [80.0, 260.0]);
    let sw = topo.add_device(DeviceKind::L2Switch, [240.0, 190.0]);
    let srx = topo.add_device(DeviceKind::Srx, [420.0, 190.0]);
    let srv = topo.add_device(DeviceKind::Pc, [620.0, 190.0]);

    topo.connect(pc1, "eth0", sw, "ge-0/0/0").unwrap();
    topo.connect(pc2, "eth0", sw, "ge-0/0/1").unwrap();
    topo.connect(sw, "ge-0/0/2", srx, "ge-0/0/0").unwrap();
    topo.connect(srx, "ge-0/0/1", srv, "eth0").unwrap();

    for (pid, name, cidr, gw) in [
        (pc1, "PC-T1", "10.0.1.10/24", "10.0.1.1"),
        (pc2, "PC-T2", "10.0.1.11/24", "10.0.1.1"),
        (srv, "WEB-EXT", "203.0.113.10/24", "203.0.113.1"),
    ] {
        let d = topo.devices.get_mut(&pid).unwrap();
        d.name = name.into();
        let h = d.host.as_mut().unwrap();
        h.eth0_ip = Some(cidr.parse::<Ipv4Cidr>().unwrap());
        h.gateway = Some(gw.parse().unwrap());
        if pid == srv {
            h.services.http_enabled = true;
            h.services.dns_enabled = true;
            h.services.dns_records.push(junos_core::DnsRecord {
                hostname: "app.lab.local".into(),
                ipv4: Some(Ipv4Addr::new(203, 0, 113, 10)),
                ipv6: None,
            });
        }
        HostState::apply_to_device_interfaces(d);
    }
    topo.devices.get_mut(&srx).unwrap().name = "SRX-PAT".into();
    configure_junos_cli(
        &mut topo,
        srx,
        &[
            "set system host-name SRX-PAT",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.1.1/24",
            "set interfaces ge-0/0/1 unit 0 family inet address 203.0.113.1/24",
            "set security zones security-zone trust interfaces ge-0/0/0.0 host-inbound-traffic system-services all",
            "set security zones security-zone untrust interfaces ge-0/0/1.0 host-inbound-traffic system-services all",
            "set security policies from-zone trust to-zone untrust policy p-out match source-address any destination-address any application any",
            "set security policies from-zone trust to-zone untrust policy p-out then permit",
            "set security nat source rule-set rs1 from zone trust",
            "set security nat source rule-set rs1 to zone untrust",
            "set security nat source rule-set rs1 rule r1 match source-address 10.0.1.0/24",
            "set security nat source rule-set rs1 rule r1 then source-nat interface",
        ],
    );
    topo.recompute_link_states();
    recompute_control_plane(&mut topo);

    let mut engine = SimEngine::new();
    engine.mode = SimMode::Simulation;
    // Warm ARP + occupy src_port 54321 with PC-T1
    let _ = engine.probe_http(&mut topo, pc1, Ipv4Addr::new(203, 0, 113, 10), 80, "/first");
    step_sim_to_completion(&mut engine, &mut topo, 32);
    // PC-T2 uses same src_port 54321 -> SRX PAT rewrites src_port!
    let _ = engine.probe_http(&mut topo, pc2, Ipv4Addr::new(203, 0, 113, 10), 80, "/second");
    step_sim_to_completion(&mut engine, &mut topo, 32);
    let _ = engine.probe_http(&mut topo, pc2, Ipv4Addr::new(203, 0, 113, 10), 80, "/second");
    step_sim_to_completion(&mut engine, &mut topo, 32);

    let pat_rec = engine
        .trace_log
        .iter()
        .find(|r| {
            r.device_name == "SRX-PAT"
                && matches!(
                    &r.inbound_frame.payload,
                    L2Payload::Ipv4(ip) if ip.src_ip == Ipv4Addr::new(10, 0, 1, 11)
                )
                && r.outputs.iter().any(|(_, f)| {
                    matches!(
                        &f.payload,
                        L2Payload::Ipv4(ip)
                            if matches!(ip.payload, L3Payload::HttpProbe { src_port, .. } if src_port != 54321)
                    )
                })
        })
        .expect("SRX-PAT must rewrite colliding TCP src_port=54321 for PC-T2");
    let pat_rows = build_osi_layer_comparison(pat_rec);
    let l4 = layer_row(&pat_rows, "Layer 4");
    assert!(l4.changed, "Layer 4 PAT row must be marked changed");
    assert!(
        l4.change_note
            .as_deref()
            .is_some_and(|n| n.contains("PAT Src Port (54321 ->")),
        "Layer 4 PAT note missing: {:?}",
        l4.change_note
    );

    // 2. Real DNS Query/Response L7 trace via SimEngine
    let mut dns_engine = SimEngine::new();
    dns_engine.mode = SimMode::Realtime;
    let resolved = dns_engine.run_dns_query(
        &mut topo,
        pc1,
        Ipv4Addr::new(203, 0, 113, 10),
        "app.lab.local",
    );
    assert!(resolved.is_ok(), "DNS query failed: {resolved:?}");
    let dns_rec = dns_engine
        .trace_log
        .iter()
        .find(|r| {
            matches!(
                &r.inbound_frame.payload,
                L2Payload::Ipv4(ip) if matches!(ip.payload, L3Payload::Dns(_))
            )
        })
        .expect("must trace real DNS query/response");
    let dns_rows = build_osi_layer_comparison(dns_rec);
    let dns_l7 = layer_row(&dns_rows, "Layer 7");
    assert!(dns_l7.inbound.contains("DNS ") && dns_l7.inbound.contains("app.lab.local"));
    let dns_filter = TraceFilterState {
        dhcp_dns: true,
        ..Default::default()
    };
    assert!(dns_filter.matches_record(dns_rec));
}

// ============================================================================
// Pure-Rust `.pcap` Export Verification Test (libpcap v2.4 binary parser)
// ============================================================================

fn verify_ipv4_header_checksum(hdr: &[u8]) -> bool {
    let mut sum: u32 = 0;
    for c in hdr.chunks_exact(2) {
        sum += u32::from(u16::from_be_bytes([c[0], c[1]]));
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    (sum as u16) == 0xffff
}

#[test]
fn pcap_export_real_sim_engine_traces_roundtrip_wire_verification() {
    let mut all_records: Vec<PacketTraceRecord> = Vec::new();

    // 1. VLAN Trunk (ARP + 802.1Q + ICMPv4)
    {
        let (mut topo, pc1, _, _, pc2) = build_vlan_trunk_topology();
        let mut eng = SimEngine::new();
        eng.mode = SimMode::Simulation;
        eng.start_quick_ping_pdu(&mut topo, pc1, pc2).unwrap();
        step_sim_to_completion(&mut eng, &mut topo, 32);
        all_records.extend(eng.trace_log);
    }
    // 2. MPLS L3VPN
    {
        let mut topo = build_lab("jncis-mpls-l3vpn").unwrap();
        recompute_control_plane(&mut topo);
        let ce1 = find_dev(&topo, "CE1");
        let mut eng = SimEngine::new();
        eng.mode = SimMode::Simulation;
        let _ = eng.run_ping(&mut topo, ce1, Ipv4Addr::new(172, 16, 2, 2), 1);
        step_sim_to_completion(&mut eng, &mut topo, 48);
        all_records.extend(eng.trace_log);
    }
    // 3. SRX HTTP/TCP
    {
        let mut topo = build_lab("jncia-sec-srx-zones-nat").unwrap();
        recompute_control_plane(&mut topo);
        let pc_untrust = find_dev(&topo, "PC-Untrust");
        let mut eng = SimEngine::new();
        eng.mode = SimMode::Simulation;
        let _ = eng.probe_http(&mut topo, pc_untrust, Ipv4Addr::new(203, 0, 113, 80), 80, "/");
        step_sim_to_completion(&mut eng, &mut topo, 32);
        all_records.extend(eng.trace_log);
    }
    // 4. IPsec ESP
    {
        let mut topo = build_lab("jncis-sec-ipsec-vpn").unwrap();
        recompute_control_plane(&mut topo);
        let pc_hq = find_dev(&topo, "PC-HQ");
        let mut eng = SimEngine::new();
        eng.mode = SimMode::Simulation;
        let _ = eng.run_ping(&mut topo, pc_hq, Ipv4Addr::new(10, 200, 1, 10), 1);
        step_sim_to_completion(&mut eng, &mut topo, 32);
        all_records.extend(eng.trace_log);
    }
    // 5. IPv6 NDP + ICMPv6
    {
        let mut topo = build_lab("jncia-ipv6-fw-sec").unwrap();
        recompute_control_plane(&mut topo);
        let pc1 = find_dev(&topo, "PC1");
        for dev in topo.devices.values_mut() {
            dev.ndp_table.clear();
            dev.ndp_cache_by_if.clear();
        }
        let mut eng = SimEngine::new();
        eng.mode = SimMode::Simulation;
        let _ = eng.run_ping_v6(&mut topo, pc1, "2001:db8:20::10".parse().unwrap(), 1);
        step_sim_to_completion(&mut eng, &mut topo, 40);
        all_records.extend(eng.trace_log);
    }

    assert!(!all_records.is_empty());
    let pcap = export_traces_to_pcap(&all_records);

    // Parse & verify libpcap v2.4 global header (24 bytes)
    assert!(pcap.len() >= 24);
    let magic = u32::from_le_bytes(pcap[0..4].try_into().unwrap());
    let v_major = u16::from_le_bytes(pcap[4..6].try_into().unwrap());
    let v_minor = u16::from_le_bytes(pcap[6..8].try_into().unwrap());
    let snaplen = u32::from_le_bytes(pcap[16..20].try_into().unwrap());
    let linktype = u32::from_le_bytes(pcap[20..24].try_into().unwrap());
    assert_eq!(magic, 0xa1b2_c3d4, "invalid pcap magic");
    assert_eq!((v_major, v_minor), (2, 4), "invalid pcap version");
    assert_eq!(snaplen, 65535);
    assert_eq!(linktype, 1, "expected LINKTYPE_ETHERNET=1");

    // Walk every per-packet record and parse Ethernet/802.1Q/MPLS/ARP/IPv4/IPv6/ICMP/TCP/ESP bytes
    let mut off = 24usize;
    let mut pkt_count = 0usize;
    let mut saw_vlan = false;
    let mut saw_mpls = false;
    let mut saw_arp = false;
    let mut saw_ipv4_icmp = false;
    let mut saw_ipv4_tcp = false;
    let mut saw_ipv4_esp = false;
    let mut saw_ipv6_icmpv6 = false;

    while off < pcap.len() {
        assert!(off + 16 <= pcap.len(), "truncated pcap packet header at {off}");
        let incl_len = u32::from_le_bytes(pcap[off + 8..off + 12].try_into().unwrap()) as usize;
        let orig_len = u32::from_le_bytes(pcap[off + 12..off + 16].try_into().unwrap()) as usize;
        assert_eq!(incl_len, orig_len);
        assert!(incl_len >= 14, "Ethernet frame too short: {incl_len}");
        off += 16;
        assert!(off + incl_len <= pcap.len(), "truncated pcap packet body");
        let frame = &pcap[off..off + incl_len];
        off += incl_len;
        pkt_count += 1;

        let mut cursor = 12usize;
        let mut ethertype = u16::from_be_bytes([frame[cursor], frame[cursor + 1]]);
        cursor += 2;
        if ethertype == 0x8100 {
            let tci = u16::from_be_bytes([frame[cursor], frame[cursor + 1]]);
            let vid = tci & 0x0fff;
            assert_eq!(vid, 10, "expected VLAN 10 in 802.1Q header");
            saw_vlan = true;
            cursor += 2;
            ethertype = u16::from_be_bytes([frame[cursor], frame[cursor + 1]]);
            cursor += 2;
        }
        if ethertype == 0x8847 {
            let mut bos = false;
            let mut labels_read = 0usize;
            while !bos {
                assert!(cursor + 4 <= frame.len(), "truncated MPLS shim");
                let shim = u32::from_be_bytes(frame[cursor..cursor + 4].try_into().unwrap());
                let label = (shim >> 12) & 0x000f_ffff;
                assert!(label > 0, "MPLS label must be non-zero");
                bos = ((shim >> 8) & 1) == 1;
                cursor += 4;
                labels_read += 1;
            }
            assert!(labels_read >= 1);
            saw_mpls = true;
            // After MPLS BoS, IPv4 starts with version nibble 4
            assert_eq!(frame[cursor] >> 4, 4);
            ethertype = 0x0800;
        }

        match ethertype {
            0x0806 => {
                assert!(frame.len() - cursor >= 28, "truncated ARP payload");
                let htype = u16::from_be_bytes([frame[cursor], frame[cursor + 1]]);
                let ptype = u16::from_be_bytes([frame[cursor + 2], frame[cursor + 3]]);
                assert_eq!(htype, 1);
                assert_eq!(ptype, 0x0800);
                saw_arp = true;
            }
            0x0800 => {
                assert!(frame.len() - cursor >= 20, "truncated IPv4 header");
                let ip_hdr = &frame[cursor..cursor + 20];
                assert_eq!(ip_hdr[0], 0x45);
                assert!(
                    verify_ipv4_header_checksum(ip_hdr),
                    "IPv4 header checksum invalid on packet #{pkt_count}"
                );
                let total_len = u16::from_be_bytes([ip_hdr[2], ip_hdr[3]]) as usize;
                assert_eq!(total_len, frame.len() - cursor);
                let proto = ip_hdr[9];
                let l4 = &frame[cursor + 20..];
                match proto {
                    1 => {
                        assert!(l4.len() >= 8);
                        saw_ipv4_icmp = true;
                    }
                    6 => {
                        assert!(l4.len() >= 20);
                        saw_ipv4_tcp = true;
                    }
                    50 => {
                        assert!(l4.len() >= 8);
                        let spi = u32::from_be_bytes(l4[0..4].try_into().unwrap());
                        assert_ne!(spi, 0, "ESP SPI in pcap must be non-zero");
                        saw_ipv4_esp = true;
                    }
                    _ => {}
                }
            }
            0x86dd => {
                assert!(frame.len() - cursor >= 40, "truncated IPv6 header");
                assert_eq!(frame[cursor] >> 4, 6);
                let payload_len = u16::from_be_bytes([frame[cursor + 4], frame[cursor + 5]]) as usize;
                assert_eq!(payload_len, frame.len() - cursor - 40);
                let nh = frame[cursor + 6];
                if nh == 58 {
                    saw_ipv6_icmpv6 = true;
                }
            }
            _ => {}
        }
    }

    assert_eq!(off, pcap.len(), "pcap had unparsed trailing bytes");
    assert_eq!(pkt_count, all_records.len());
    assert!(saw_vlan, "pcap missing 802.1Q VLAN frame");
    assert!(saw_mpls, "pcap missing MPLS frame");
    assert!(saw_arp, "pcap missing ARP frame");
    assert!(saw_ipv4_icmp, "pcap missing IPv4 ICMP frame");
    assert!(saw_ipv4_tcp, "pcap missing IPv4 TCP/HTTP frame");
    assert!(saw_ipv4_esp, "pcap missing IPv4 ESP frame");
    assert!(saw_ipv6_icmpv6, "pcap missing IPv6 ICMPv6/NDP frame");
}

// ============================================================================
// P5: Headless `egui::Context::run` GUI Workflow Tests (zero OS windows)
// ============================================================================

fn make_headless_ctx_and_app() -> (egui::Context, LabApp) {
    let ctx = egui::Context::default();
    let app = LabApp::new(None, &ctx);
    apply_theme(&ctx, app.theme);
    (ctx, app)
}

#[test]
fn p5_headless_lab_browser_loads_and_verifies_all_10_built_in_labs() {
    let (ctx, mut app) = make_headless_ctx_and_app();
    let labs = all_labs();
    assert_eq!(labs.len(), 10, "expected 10 built-in labs");

    app.show_lab_browser = true;
    for spec in &labs {
        app.selected_lab_id = spec.id.to_string();
        app.perform_action(&ctx, PendingDiscardAction::LoadCuratedLab(spec.id.to_string()));
        assert!(!app.topology.devices.is_empty(), "lab {} loaded empty", spec.id);

        app.engine.mode = SimMode::Realtime;
        let report = verify_lab(spec.id, &mut app.topology, &mut app.engine);
        assert!(
            report.all_passed(),
            "lab '{}' failed verification: {:#?}",
            spec.id,
            report.checks
        );
        app.lab_report = Some(report);
        app.show_lab_browser = true;

        let raw = RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(1280.0, 800.0))),
            ..Default::default()
        };
        let _ = ctx.run(raw, |ctx| {
            show_lab_browser_window(ctx, &mut app);
        });
    }
}

#[test]
fn p5_headless_canvas_envelope_hit_test_and_click_focuses_inspector() {
    let (ctx, mut app) = make_headless_ctx_and_app();
    let (topo, pc1, _, _, pc2) = build_vlan_trunk_topology();
    app.reset_topology("Canvas Env Test".into(), topo, "Loaded".into());
    app.pan = Vec2::new(40.0, 40.0);
    app.zoom = 1.0;
    app.engine.mode = SimMode::Simulation;
    app.show_inspector = false;
    app.selected_trace_id = None;
    app.selected_inflight_frame = None;

    app.engine
        .start_quick_ping_pdu(&mut app.topology, pc1, pc2)
        .unwrap();
    assert!(!app.engine.active_animations.is_empty());

    // Frame 1: draw canvas in Simulation mode and measure exact envelope bounding box
    let mut canvas_rect = Rect::NOTHING;
    let mut env_rect = Rect::NOTHING;
    let screen = Rect::from_min_size(Pos2::ZERO, Vec2::new(1280.0, 800.0));
    let _ = ctx.run(
        RawInput {
            screen_rect: Some(screen),
            ..Default::default()
        },
        |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                canvas_rect = ui.available_rect_before_wrap();
                draw_canvas(ui, &mut app);
                let anim = &app.engine.active_animations[0];
                let tag = format_envelope_badge(&anim.frame);
                let galley = ui.fonts(|f| {
                    f.layout_no_wrap(tag, egui::FontId::monospace(9.5), egui::Color32::WHITE)
                });
                env_rect = compute_envelope_rect(
                    &app.topology,
                    anim,
                    canvas_rect,
                    app.pan,
                    app.zoom,
                    true,
                    galley.size(),
                    0,
                    1,
                )
                .expect("envelope rect must compute");
            });
        },
    );

    // Pure hit-test helper validation
    let anim0 = &app.engine.active_animations[0];
    let visual = EnvelopeVisual {
        anim_index: 0,
        frame_id: anim0.frame.id,
        from_dev: anim0.from_dev,
        to_dev: anim0.to_dev,
        center: env_rect.center(),
        rect: env_rect,
        label: format_envelope_badge(&anim0.frame),
        tooltip_endpoints: format_envelope_endpoints(&anim0.frame),
        color: egui::Color32::GREEN,
    };
    assert_eq!(
        hit_test_envelope(std::slice::from_ref(&visual), env_rect.center()),
        Some(0)
    );
    assert_eq!(
        hit_test_envelope(std::slice::from_ref(&visual), env_rect.max + Vec2::new(40.0, 40.0)),
        None
    );

    // Click the in-flight envelope on the canvas (press + release) -> opens Inspector & focuses PDU!
    let click_pos = env_rect.center();
    let _ = ctx.run(
        RawInput {
            screen_rect: Some(screen),
            events: vec![
                Event::PointerMoved(click_pos),
                Event::PointerButton {
                    pos: click_pos,
                    button: PointerButton::Primary,
                    pressed: true,
                    modifiers: Modifiers::NONE,
                },
            ],
            ..Default::default()
        },
        |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                draw_canvas(ui, &mut app);
            });
        },
    );
    let _ = ctx.run(
        RawInput {
            screen_rect: Some(screen),
            events: vec![Event::PointerButton {
                pos: click_pos,
                button: PointerButton::Primary,
                pressed: false,
                modifiers: Modifiers::NONE,
            }],
            ..Default::default()
        },
        |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                draw_canvas(ui, &mut app);
            });
        },
    );
    assert!(
        app.show_inspector,
        "clicking a canvas envelope must open the Packet Inspector drawer"
    );
    assert!(
        app.selected_inflight_frame.is_some() || app.selected_trace_id.is_some(),
        "clicking hop-0 envelope must focus its PDU in Packet Inspector"
    );

    // Step 1 hop so a trace_log record exists for the forwarded frame, then click the new envelope!
    let produced = app.engine.step_simulation(&mut app.topology);
    assert!(!produced.is_empty());
    assert!(!app.engine.active_animations.is_empty());
    app.show_inspector = false;
    app.selected_trace_id = None;
    app.selected_inflight_frame = None;

    // Layout new envelope rect after hop 1
    let mut env_rect2 = Rect::NOTHING;
    let _ = ctx.run(
        RawInput {
            screen_rect: Some(screen),
            ..Default::default()
        },
        |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                let crect = ui.available_rect_before_wrap();
                draw_canvas(ui, &mut app);
                let anim = &app.engine.active_animations[0];
                let tag = format_envelope_badge(&anim.frame);
                let galley = ui.fonts(|f| {
                    f.layout_no_wrap(tag, egui::FontId::monospace(9.5), egui::Color32::WHITE)
                });
                env_rect2 = compute_envelope_rect(
                    &app.topology,
                    anim,
                    crect,
                    app.pan,
                    app.zoom,
                    true,
                    galley.size(),
                    0,
                    1,
                )
                .unwrap();
            });
        },
    );
    let click2 = env_rect2.center();
    for pressed in [true, false] {
        let mut evs = Vec::new();
        if pressed {
            evs.push(Event::PointerMoved(click2));
        }
        evs.push(Event::PointerButton {
            pos: click2,
            button: PointerButton::Primary,
            pressed,
            modifiers: Modifiers::NONE,
        });
        let _ = ctx.run(
            RawInput {
                screen_rect: Some(screen),
                events: evs,
                ..Default::default()
            },
            |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    draw_canvas(ui, &mut app);
                });
            },
        );
    }
    assert!(app.show_inspector);
    assert_eq!(
        app.selected_trace_id,
        Some(produced[0].id),
        "clicking forwarded envelope must select its originating PacketTraceRecord ID"
    );
}

#[test]
fn p5_headless_inspector_filter_bar_osi_table_playback_and_2000_entries() {
    let (ctx, mut app) = make_headless_ctx_and_app();
    let (topo, pc1, _, _, pc2) = build_vlan_trunk_topology();
    app.reset_topology("Inspector 2000 Test".into(), topo, "Loaded".into());
    app.engine.mode = SimMode::Realtime;
    let _ = app.engine.start_quick_ping_pdu(&mut app.topology, pc1, pc2);
    assert!(!app.engine.trace_log.is_empty());

    // Expand real trace records to full 2,000-entry capacity (with dropped entries included)
    let seed = app.engine.trace_log.clone();
    app.engine.trace_log.clear();
    for i in 0..2000u64 {
        let mut rec = seed[(i as usize) % seed.len()].clone();
        rec.id = i + 1;
        rec.tick = i + 1;
        rec.frame_id = i + 1;
        if i % 25 == 0 {
            rec.dropped_reason = Some("Simulated ACL discard".into());
            rec.outputs.clear();
        }
        app.engine.trace_log.push(rec);
    }
    assert_eq!(app.engine.trace_log.len(), 2000);

    // Filter bar checks across all 2000 entries (zero 100-entry truncation!)
    let all_recs = filter_trace_records(&app.engine.trace_log, &TraceFilterState::default());
    assert_eq!(all_recs.len(), 2000, "Inspector must NOT truncate at 100 entries");

    let dropped_only = filter_trace_records(
        &app.engine.trace_log,
        &TraceFilterState {
            dropped_only: true,
            ..Default::default()
        },
    );
    assert_eq!(dropped_only.len(), 80); // 2000 / 25

    let vlan_only = filter_trace_records(
        &app.engine.trace_log,
        &TraceFilterState {
            vlan: true,
            ..Default::default()
        },
    );
    assert!(!vlan_only.is_empty());
    assert!(vlan_only.len() < 2000);

    let search_sw2 = filter_trace_records(
        &app.engine.trace_log,
        &TraceFilterState {
            search_query: "SW2".into(),
            ..Default::default()
        },
    );
    assert!(!search_sw2.is_empty());
    assert!(search_sw2.iter().all(|r| r.device_name == "SW2"));

    // Playback speed interval scaling (0.2x .. 3.0x)
    assert!((sim_auto_step_interval(1.0) - 0.85).abs() < 1e-4);
    assert!(sim_auto_step_interval(3.0) < sim_auto_step_interval(1.0));
    assert!(sim_auto_step_interval(0.2) > sim_auto_step_interval(1.0));

    // Prev / Next navigation spans the full 2,000-entry window (past #100!)
    let all_ids: Vec<u64> = all_recs.iter().map(|r| r.id).collect();
    assert_eq!(navigate_trace_selection(&all_ids, Some(2000), -1), Some(1999));
    assert_eq!(navigate_trace_selection(&all_ids, Some(101), -100), Some(1));
    assert_eq!(navigate_trace_selection(&all_ids, Some(1), 1), Some(2));

    // Copy Trace clipboard text includes OSI Layer 1-7 and Decisions
    let clip = format_trace_summary_for_clipboard(&app.engine.trace_log[1999]);
    assert!(clip.contains("Layer 1 (Physical)"));
    assert!(clip.contains("Layer 2 (Data Link)"));
    assert!(clip.contains("Layer 3 (Network)"));

    // Headless render of Inspector panel with 2,000 entries + active filter + selected OSI table
    app.engine.mode = SimMode::Simulation;
    app.selected_trace_id = Some(1500);
    let screen = Rect::from_min_size(Pos2::ZERO, Vec2::new(1280.0, 800.0));
    let _ = ctx.run(
        RawInput {
            screen_rect: Some(screen),
            ..Default::default()
        },
        |ctx| {
            egui::TopBottomPanel::bottom("packet_inspector")
                .default_height(300.0)
                .show(ctx, |ui| {
                    draw_packet_inspector_panel(ui, &mut app);
                });
        },
    );
}

#[test]
fn p5_headless_cli_window_pager_swallow_and_commit_confirmed_rollback() {
    let (ctx, mut app) = make_headless_ctx_and_app();
    app.reset_topology("CLI Headless Test".into(), Topology::new(), "Test".into());
    let r1 = app.topology.add_device(DeviceKind::Router, [100.0, 100.0]);
    app.open_device_console(r1);

    let mut sess = CliSession::default();
    let sl = execute_cli_line(
        &mut app.topology,
        &mut app.engine,
        r1,
        &mut sess,
        "set cli screen-length 3",
    );
    assert!(!sl.is_error);

    let mut win = CliWindowState::new("R1".into());
    let screen = Rect::from_min_size(Pos2::ZERO, Vec2::new(1280.0, 800.0));
    let _ = ctx.run(
        RawInput {
            screen_rect: Some(screen),
            ..Default::default()
        },
        |ctx| {
            show_cli_window(ctx, r1, &mut win, &mut sess, &mut app.topology, &mut app.engine);
        },
    );

    // Trigger pager
    win.input = "show interfaces".into();
    let _ = ctx.run(
        RawInput {
            screen_rect: Some(screen),
            events: vec![Event::Key {
                key: Key::Enter,
                physical_key: None,
                pressed: true,
                repeat: false,
                modifiers: Modifiers::NONE,
            }],
            ..Default::default()
        },
        |ctx| {
            show_cli_window(ctx, r1, &mut win, &mut sess, &mut app.topology, &mut app.engine);
        },
    );
    assert!(win.pager_active && sess.is_paging());

    // Type 'x' during active paging -> must NOT leak into win.input!
    let _ = ctx.run(
        RawInput {
            screen_rect: Some(screen),
            events: vec![
                Event::Key {
                    key: Key::X,
                    physical_key: None,
                    pressed: true,
                    repeat: false,
                    modifiers: Modifiers::NONE,
                },
                Event::Text("x".into()),
            ],
            ..Default::default()
        },
        |ctx| {
            show_cli_window(ctx, r1, &mut win, &mut sess, &mut app.topology, &mut app.engine);
        },
    );
    assert!(win.input.is_empty(), "pager leaked 'x' into input: {:?}", win.input);
    assert!(win.pager_active);

    // Quit pager with 'q'
    let _ = ctx.run(
        RawInput {
            screen_rect: Some(screen),
            events: vec![
                Event::Key {
                    key: Key::Q,
                    physical_key: None,
                    pressed: true,
                    repeat: false,
                    modifiers: Modifiers::NONE,
                },
                Event::Text("q".into()),
            ],
            ..Default::default()
        },
        |ctx| {
            show_cli_window(ctx, r1, &mut win, &mut sess, &mut app.topology, &mut app.engine);
        },
    );
    assert!(!win.pager_active && !sess.is_paging());

    // Now test `commit confirmed 1` + real wall-clock expiration rollback notice
    for cmd in [
        "configure",
        "set system host-name R1-STABLE",
        "commit",
        "set system host-name R1-RISKY",
        "commit confirmed 1",
    ] {
        let out = execute_cli_line(&mut app.topology, &mut app.engine, r1, &mut sess, cmd);
        assert!(!out.is_error, "{cmd}: {}", out.text);
    }
    assert_eq!(app.topology.devices[&r1].name, "R1-RISKY");

    // Store window in app.cli_windows so `tick_commit_confirmed_at` delivers notice into it
    app.cli_windows.insert(r1, win);
    let t0 = Instant::now();
    assert!(app.tick_commit_confirmed_at(t0).is_empty());
    let notices = app.tick_commit_confirmed_at(t0 + Duration::from_secs(60));
    assert_eq!(notices.len(), 1);
    assert_eq!(app.topology.devices[&r1].name, "R1-STABLE");

    let scroll = app.cli_windows[&r1]
        .scrollback
        .iter()
        .map(|(l, _)| l.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        scroll.contains("commit confirmed timer expired"),
        "missing rollback notice in CLI window: {scroll}"
    );

    let _ = ctx.run(
        RawInput {
            screen_rect: Some(screen),
            ..Default::default()
        },
        |ctx| {
            let w = app.cli_windows.get_mut(&r1).unwrap();
            show_cli_window(ctx, r1, w, &mut sess, &mut app.topology, &mut app.engine);
        },
    );
}

#[test]
fn p5_headless_properties_els_legacy_and_srx_summary() {
    let (ctx, mut app) = make_headless_ctx_and_app();
    let screen = Rect::from_min_size(Pos2::ZERO, Vec2::new(1280.0, 800.0));

    // 1. Switch ELS <-> Legacy migration + headless Properties render
    app.reset_topology("Props Switch".into(), Topology::new(), "Test".into());
    let sw = app.topology.add_device(DeviceKind::L3Switch, [100.0, 100.0]);
    configure_junos_cli(
        &mut app.topology,
        sw,
        &[
            "set vlans ops vlan-id 30",
            "set vlans ops l3-interface irb.30",
            "set interfaces irb unit 30 family inet address 10.30.0.1/24",
            "set interfaces ge-0/0/0 unit 0 family ethernet-switching interface-mode access",
            "set interfaces ge-0/0/0 unit 0 family ethernet-switching vlan members ops",
        ],
    );
    app.selected_device = Some(sw);
    app.toggle_switch_os_mode(sw, SwitchOsMode::Legacy);
    let legacy_set = app.topology.devices[&sw]
        .junos
        .as_ref()
        .unwrap()
        .active
        .render_set(&[])
        .join("\n");
    assert!(legacy_set.contains("port-mode access"), "{legacy_set}");
    assert!(legacy_set.contains("vlan.30"), "{legacy_set}");

    let _ = ctx.run(
        RawInput {
            screen_rect: Some(screen),
            ..Default::default()
        },
        |ctx| {
            egui::SidePanel::right("properties_panel").show(ctx, |ui| {
                draw_properties_panel(ui, &mut app);
            });
        },
    );

    // 2. SRX Security Summary + headless Properties render on curated SRX lab
    let mut srx_topo = build_lab("jncia-sec-srx-zones-nat").unwrap();
    recompute_control_plane(&mut srx_topo);
    let srx_id = find_dev(&srx_topo, "SRX-Edge");
    let pc_trust = find_dev(&srx_topo, "PC-Trust");
    let mut eng = SimEngine::new();
    let _ = eng.run_ping(&mut srx_topo, pc_trust, Ipv4Addr::new(203, 0, 113, 50), 1);

    let sum = compute_srx_security_summary(&srx_topo.devices[&srx_id]);
    assert_eq!(sum.zone_count, 3);
    assert!(sum.zone_policy_count >= 2);
    assert!(sum.nat_rule_count >= 2);
    assert!(sum.active_flow_sessions >= 1);

    app.reset_topology("Props SRX".into(), srx_topo, "Loaded SRX".into());
    app.selected_device = Some(srx_id);
    let _ = ctx.run(
        RawInput {
            screen_rect: Some(screen),
            ..Default::default()
        },
        |ctx| {
            egui::SidePanel::right("properties_panel").show(ctx, |ui| {
                draw_properties_panel(ui, &mut app);
            });
        },
    );
}

#[test]
fn p5_headless_undo_redo_and_dirty_guard_workflow() {
    let (ctx, mut app) = make_headless_ctx_and_app();
    app.reset_topology("Undo Workflow".into(), Topology::new(), "Empty".into());
    assert!(!app.dirty);

    // Add device with snapshot
    app.push_undo_snapshot_labeled("Add R1");
    let r1 = app.topology.add_device(DeviceKind::Router, [120.0, 120.0]);
    assert!(app.dirty);
    assert_eq!(app.topology.devices.len(), 1);

    // Move device with snapshot
    app.push_undo_snapshot_labeled("Move R1");
    app.topology.devices.get_mut(&r1).unwrap().pos = [320.0, 220.0];

    // Requesting destructive action while dirty triggers confirmation modal instead of discarding!
    app.request_action(&ctx, PendingDiscardAction::NewEmpty);
    assert_eq!(app.pending_confirm_action, Some(PendingDiscardAction::NewEmpty));
    assert_eq!(app.topology.devices.len(), 1);
    app.pending_confirm_action = None;

    // Undo move -> restores original position
    app.undo();
    assert_eq!(app.topology.devices[&r1].pos, [120.0, 120.0]);
    assert!(app.status_banner.contains("Undid: Move R1"));

    // Undo add -> restores empty topology
    app.undo();
    assert_eq!(app.topology.devices.len(), 0);

    // Redo add & move -> restores both cleanly
    app.redo();
    assert_eq!(app.topology.devices.len(), 1);
    app.redo();
    assert_eq!(app.topology.devices[&r1].pos, [320.0, 220.0]);

    // Headless render across canvas + properties + inspector stays clean after history transitions
    let screen = Rect::from_min_size(Pos2::ZERO, Vec2::new(1280.0, 800.0));
    let _ = ctx.run(
        RawInput {
            screen_rect: Some(screen),
            ..Default::default()
        },
        |ctx| {
            egui::SidePanel::right("properties_panel").show(ctx, |ui| {
                draw_properties_panel(ui, &mut app);
            });
            egui::TopBottomPanel::bottom("packet_inspector").show(ctx, |ui| {
                draw_packet_inspector_panel(ui, &mut app);
            });
            egui::CentralPanel::default().show(ctx, |ui| {
                draw_canvas(ui, &mut app);
            });
        },
    );
}

#[test]
fn r3_audit_pcap_dns_rr_icmp_code_dscp_df_and_outer_esp_masking() {
    let mac_a = MacAddr([0x02, 0x00, 0x00, 0x00, 0x00, 0x0a]);
    let mac_b = MacAddr([0x02, 0x00, 0x00, 0x00, 0x00, 0x0b]);

    // 4a. RFC 1035 DNS Response Answer RRs in `.pcap` (IPv4 A, IPv6 AAAA, and empty-IP ANCOUNT=0)
    {
        let dns_v4_frame = EthernetFrame::new(
            101,
            mac_a,
            mac_b,
            None,
            0x0800,
            L2Payload::Ipv4(Ipv4Packet::new(
                Ipv4Addr::new(8, 8, 8, 8),
                Ipv4Addr::new(10, 0, 1, 10),
                64,
                17,
                L3Payload::Dns(DnsPacket {
                    op: DnsOp::Response,
                    hostname: "app.lab.local".into(),
                    ipv4: Some(Ipv4Addr::new(203, 0, 113, 10)),
                    ipv6: None,
                }),
            )),
        );
        let wire = encode_ethernet_frame_bytes(&dns_v4_frame);
        let ip = &wire[14..34];
        assert!(verify_ipv4_header_checksum(ip));
        assert_eq!(ip[9], 17);
        let udp = &wire[34..];
        let udp_len = u16::from_be_bytes([udp[4], udp[5]]) as usize;
        assert_eq!(udp_len, udp.len());
        let dns = &udp[8..];
        assert_eq!(u16::from_be_bytes([dns[4], dns[5]]), 1); // QDCOUNT=1
        assert_eq!(u16::from_be_bytes([dns[6], dns[7]]), 1); // ANCOUNT=1
        // QNAME "\x03app\x03lab\x05local\x00" = 15 bytes -> Question ends at 12 + 15 + 4 = 31
        let q_end = 12 + 15;
        assert_eq!(u16::from_be_bytes([dns[q_end], dns[q_end + 1]]), 1); // QTYPE=A
        let ans = &dns[q_end + 4..];
        assert_eq!(ans.len(), 16, "IPv4 A Answer RR must be 16 bytes");
        assert_eq!(&ans[0..2], &[0xc0, 0x0c]); // compression ptr to QNAME
        assert_eq!(u16::from_be_bytes([ans[2], ans[3]]), 1); // TYPE=A
        assert_eq!(u16::from_be_bytes([ans[4], ans[5]]), 1); // CLASS=IN
        assert_eq!(u16::from_be_bytes([ans[10], ans[11]]), 4); // RDLENGTH=4
        assert_eq!(&ans[12..16], &[203, 0, 113, 10]);

        // IPv6 DNS AAAA response
        let target_v6: Ipv6Addr = "2001:db8::53".parse().unwrap();
        let dns_v6_frame = EthernetFrame::new(
            102,
            mac_a,
            mac_b,
            None,
            0x86dd,
            L2Payload::Ipv6(Ipv6Packet::new(
                "2001:db8::1".parse().unwrap(),
                "2001:db8::10".parse().unwrap(),
                64,
                17,
                L3Payload::Dns(DnsPacket {
                    op: DnsOp::Response,
                    hostname: "v6.lab".into(),
                    ipv4: None,
                    ipv6: Some(target_v6),
                }),
            )),
        );
        let wire6 = encode_ethernet_frame_bytes(&dns_v6_frame);
        assert_eq!(wire6[14 + 6], 17, "IPv6 DNS must use NextHdr=17 (UDP)");
        let udp6 = &wire6[14 + 40..];
        let udp6_len = u16::from_be_bytes([udp6[4], udp6[5]]) as usize;
        assert_eq!(udp6_len, udp6.len());
        assert_ne!(u16::from_be_bytes([udp6[6], udp6[7]]), 0, "IPv6 UDP checksum must be non-zero");
        let dns6 = &udp6[8..];
        assert_eq!(u16::from_be_bytes([dns6[6], dns6[7]]), 1); // ANCOUNT=1
        // "\x02v6\x03lab\x00" = 8 bytes -> QTYPE at 12 + 8 = 20
        assert_eq!(u16::from_be_bytes([dns6[20], dns6[21]]), 28); // QTYPE=AAAA
        let ans6 = &dns6[24..];
        assert_eq!(ans6.len(), 28, "IPv6 AAAA Answer RR must be 28 bytes");
        assert_eq!(&ans6[0..2], &[0xc0, 0x0c]);
        assert_eq!(u16::from_be_bytes([ans6[2], ans6[3]]), 28); // TYPE=AAAA
        assert_eq!(u16::from_be_bytes([ans6[10], ans6[11]]), 16); // RDLENGTH=16
        assert_eq!(&ans6[12..28], &target_v6.octets());

        // DNS Response with neither A nor AAAA must set ANCOUNT=0 and omit Answer RR
        let dns_empty = EthernetFrame::new(
            103,
            mac_a,
            mac_b,
            None,
            0x0800,
            L2Payload::Ipv4(Ipv4Packet::new(
                Ipv4Addr::new(8, 8, 8, 8),
                Ipv4Addr::new(10, 0, 1, 10),
                64,
                17,
                L3Payload::Dns(DnsPacket {
                    op: DnsOp::Response,
                    hostname: "nx.lab".into(),
                    ipv4: None,
                    ipv6: None,
                }),
            )),
        );
        let wire_e = encode_ethernet_frame_bytes(&dns_empty);
        let dns_e = &wire_e[14 + 20 + 8..];
        assert_eq!(u16::from_be_bytes([dns_e[6], dns_e[7]]), 0); // ANCOUNT=0
        assert_eq!(dns_e.len(), 12 + 8 + 4);
    }

    // 4b & 4c. Real `frame.icmp_code`, `frame.dscp`, and `frame.df` in OSI Inspector & `.pcap`
    {
        let mut frag_frame = EthernetFrame::new(
            201,
            mac_a,
            mac_b,
            None,
            0x0800,
            L2Payload::Ipv4(Ipv4Packet::new(
                Ipv4Addr::new(10, 0, 12, 2),
                Ipv4Addr::new(10, 0, 12, 1),
                64,
                1,
                L3Payload::Icmp(IcmpPacket::DestUnreachable),
            )),
        );
        frag_frame.icmp_code = Some(4);
        frag_frame.dscp = 46; // EF
        frag_frame.df = false;

        let rec = PacketTraceRecord {
            id: 1,
            tick: 10,
            frame_id: 201,
            device_id: DeviceId(1),
            device_name: "R2".into(),
            ingress_if: "ge-0/0/0".into(),
            inbound_frame: frag_frame.clone(),
            decisions: vec![],
            outputs: vec![],
            dropped_reason: None,
        };
        let rows = build_osi_layer_comparison(&rec);
        let l3 = layer_row(&rows, "Layer 3");
        assert!(
            l3.inbound
                .contains("ICMPv4 Type=3 Code=4 (Fragmentation Needed & DF Set)"),
            "L3 must render real icmp_code=4: {}",
            l3.inbound
        );
        let details = format_frame_details_lines(&frag_frame).join("\n");
        assert!(
            details.contains("ICMPv4 Type=3 Code=4 (Fragmentation Needed & DF Set)"),
            "details must render real icmp_code=4: {details}"
        );
        let wire = encode_ethernet_frame_bytes(&frag_frame);
        let ip = &wire[14..34];
        assert!(verify_ipv4_header_checksum(ip));
        assert_eq!(ip[1], 46 << 2, "IPv4 DSCP must encode frame.dscp << 2");
        assert_eq!(
            u16::from_be_bytes([ip[6], ip[7]]),
            0x0000,
            "IPv4 DF must be 0 when frame.df == false"
        );
        assert_eq!(wire[34], 3, "ICMPv4 Type must be 3");
        assert_eq!(wire[35], 4, "ICMPv4 Code must be 4");

        // Admin Prohibited (code 13) + DF=true
        frag_frame.icmp_code = Some(13);
        frag_frame.df = true;
        let wire_df = encode_ethernet_frame_bytes(&frag_frame);
        assert!(verify_ipv4_header_checksum(&wire_df[14..34]));
        assert_eq!(
            u16::from_be_bytes([wire_df[14 + 6], wire_df[14 + 7]]),
            0x4000,
            "IPv4 DF must be 0x4000 when frame.df == true"
        );
        assert_eq!(wire_df[35], 13, "ICMPv4 Code must be 13");
        assert!(
            format_frame_details_lines(&frag_frame)
                .join("\n")
                .contains("Code=13 (Admin Prohibited)")
        );

        // IPv6 DSCP Traffic Class + ICMPv6 DestUnreachable Code=1 (Admin Prohibited)
        let mut v6_frame = EthernetFrame::new(
            202,
            mac_a,
            mac_b,
            None,
            0x86dd,
            L2Payload::Ipv6(Ipv6Packet::new(
                "2001:db8::1".parse().unwrap(),
                "2001:db8::2".parse().unwrap(),
                64,
                58,
                L3Payload::Icmp(IcmpPacket::DestUnreachable),
            )),
        );
        v6_frame.dscp = 46;
        v6_frame.icmp_code = Some(1);
        let wire6 = encode_ethernet_frame_bytes(&v6_frame);
        let ver_tc = u32::from_be_bytes(wire6[14..18].try_into().unwrap());
        assert_eq!((ver_tc >> 20) & 0xff, u32::from(46u8 << 2));
        assert_eq!(wire6[14 + 40], 1); // ICMPv6 Type=1
        assert_eq!(wire6[14 + 41], 1); // ICMPv6 Code=1
        assert!(
            format_frame_details_lines(&v6_frame)
                .join("\n")
                .contains("ICMPv6 Type=1 Code=1 (Admin Prohibited)")
        );
    }

    // 4d. Outer ESP (`ip.protocol == 50`) masks placeholder inner L3/L4/L7 in filters & OSI Inspector
    {
        let mut outer_esp_icmp = EthernetFrame::new(
            301,
            mac_a,
            mac_b,
            None,
            0x0800,
            L2Payload::Ipv4(Ipv4Packet::new(
                Ipv4Addr::new(203, 0, 113, 1),
                Ipv4Addr::new(198, 51, 100, 1),
                64,
                50,
                L3Payload::Icmp(IcmpPacket::EchoRequest { id: 9, seq: 1 }),
            )),
        );
        outer_esp_icmp.esp = Some(EspHeader {
            spi: 0xdead_beef,
            seq: 1,
            outer_src: Some(Ipv4Addr::new(203, 0, 113, 1)),
            outer_dst: Some(Ipv4Addr::new(198, 51, 100, 1)),
            encryption: "aes-256-cbc".into(),
            authentication: "hmac-sha-256-128".into(),
        });
        let esp_rec = PacketTraceRecord {
            id: 2,
            tick: 20,
            frame_id: 301,
            device_id: DeviceId(2),
            device_name: "R-ISP".into(),
            ingress_if: "ge-0/0/0".into(),
            inbound_frame: outer_esp_icmp.clone(),
            decisions: vec![],
            outputs: vec![],
            dropped_reason: None,
        };
        assert!(
            TraceFilterState {
                esp: true,
                ..Default::default()
            }
            .matches_record(&esp_rec),
            "Outer ESP must match ESP chip"
        );
        assert!(
            !TraceFilterState {
                icmp: true,
                ..Default::default()
            }
            .matches_record(&esp_rec),
            "Outer ESP must NOT match ICMP chip via placeholder inner payload"
        );
        assert!(
            !TraceFilterState {
                tcp_udp: true,
                ..Default::default()
            }
            .matches_record(&esp_rec),
            "Outer ESP must NOT match TCP/UDP chip"
        );
        assert!(
            !TraceFilterState {
                dhcp_dns: true,
                ..Default::default()
            }
            .matches_record(&esp_rec),
            "Outer ESP must NOT match DHCP/DNS chip"
        );

        let rows = build_osi_layer_comparison(&esp_rec);
        let l3 = layer_row(&rows, "Layer 3");
        let l4 = layer_row(&rows, "Layer 4");
        let l7 = layer_row(&rows, "Layer 7");
        assert!(
            !l3.inbound.contains("Echo Request"),
            "Outer ESP L3 must omit placeholder inner ICMP: {}",
            l3.inbound
        );
        assert!(l3.inbound.contains("ESP (IPsec Tunnel, Proto=50)"), "{}", l3.inbound);
        assert_eq!(l4.inbound, "Encrypted (ESP)");
        assert_eq!(l7.inbound, "Encrypted (ESP)");
        let det = format_frame_details_lines(&outer_esp_icmp).join("\n");
        assert!(det.contains("ESP (IPsec Encrypted Payload, Proto=50)"), "{det}");
        assert!(
            !det.contains("[inner:") && !det.contains("Echo Request"),
            "Outer ESP details must not leak inner plaintext payload: {det}"
        );

        // Decrypted inner frame (`ip.protocol == 1`, `frame.esp = Some(...)`) still displays decrypted ICMP!
        let mut dec_inner = outer_esp_icmp;
        if let L2Payload::Ipv4(ref mut ip) = dec_inner.payload {
            ip.protocol = 1;
        }
        let dec_rec = PacketTraceRecord {
            inbound_frame: dec_inner,
            ..esp_rec
        };
        assert!(
            TraceFilterState {
                icmp: true,
                ..Default::default()
            }
            .matches_record(&dec_rec),
            "Decrypted inner ICMP frame (protocol=1) must still match ICMP chip"
        );
        let dec_rows = build_osi_layer_comparison(&dec_rec);
        assert!(layer_row(&dec_rows, "Layer 3").inbound.contains("Echo Request"));
    }
}
