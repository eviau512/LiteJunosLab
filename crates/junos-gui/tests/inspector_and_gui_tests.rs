#![forbid(unsafe_code)]

use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

use egui::{Event, Key, Modifiers, PointerButton, Pos2, RawInput, Rect, Vec2};
use junos_core::engine::PingOptionsV6;
use junos_core::labs::{all_labs, build_lab, verify_lab};
use junos_core::{
    execute_cli_line, recompute_control_plane, CliSession, DeviceId, DeviceKind, DhcpOp,
    DhcpPacket, DnsOp, DnsPacket, EmbeddedFlowV4, EmbeddedFlowV6, EspHeader, EthernetFrame,
    HostState, IcmpPacket, InFlightPacket, Ipv4Cidr, Ipv4Packet, Ipv6Cidr, Ipv6Packet, L2Payload,
    L3Payload, MacAddr, PacketTraceRecord, ServiceProto, SimEngine, SimMode, SwitchOsMode,
    Topology,
};
use junos_gui::app_state::{sim_auto_step_interval, LabApp, PendingDiscardAction};
use junos_gui::canvas::{
    compute_envelope_rect, draw_canvas, format_envelope_badge, format_envelope_endpoints,
    hit_test_envelope, is_envelope_focused, resolve_trace_id_for_inflight, EnvelopeVisual,
};
use junos_gui::theme::apply_theme;
use junos_gui::windows::cli_window::{show_cli_window, CliWindowState};
use junos_gui::windows::inspector::{
    build_osi_layer_comparison, build_osi_layer_comparison_for_output_with_device,
    draw_packet_inspector_panel, encode_ethernet_frame_bytes, export_traces_to_pcap,
    filter_trace_records, format_frame_details_lines, format_trace_summary_for_clipboard,
    format_trace_summary_for_clipboard_for_output, navigate_trace_selection, OsiLayerRow,
    TraceFilterState,
};
use junos_gui::windows::lab_browser::show_lab_browser_window;
use junos_gui::windows::pc::{show_pc_window, PcApp, PcWindowState};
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

// ============================================================================
// Sprint 4.0 Track 0 Regression Tests (T0-08 .. T0-12)
// ============================================================================

fn verify_rfc1071(data: &[u8]) -> bool {
    let mut sum: u32 = 0;
    let mut chunks = data.chunks_exact(2);
    for c in &mut chunks {
        sum += u32::from(u16::from_be_bytes([c[0], c[1]]));
    }
    if let Some(&rem) = chunks.remainder().first() {
        sum += u32::from(u16::from_be_bytes([rem, 0]));
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    (sum as u16) == 0xffff
}

fn verify_v4_pseudo_l4_checksum(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, l4: &[u8]) -> bool {
    let mut buf = Vec::with_capacity(12 + l4.len());
    buf.extend_from_slice(&src.octets());
    buf.extend_from_slice(&dst.octets());
    buf.push(0);
    buf.push(proto);
    buf.extend_from_slice(&(l4.len() as u16).to_be_bytes());
    buf.extend_from_slice(l4);
    verify_rfc1071(&buf)
}

fn verify_v6_pseudo_l4_checksum(src: Ipv6Addr, dst: Ipv6Addr, next_hdr: u8, l4: &[u8]) -> bool {
    let mut buf = Vec::with_capacity(40 + l4.len());
    buf.extend_from_slice(&src.octets());
    buf.extend_from_slice(&dst.octets());
    buf.extend_from_slice(&(l4.len() as u32).to_be_bytes());
    buf.extend_from_slice(&[0, 0, 0, next_hdr]);
    buf.extend_from_slice(l4);
    verify_rfc1071(&buf)
}

#[test]
fn t0_08_pcap_wire_format_fixes_and_rfc1071_l4_checksums() {
    let mac_a = MacAddr([0x02, 0x00, 0x00, 0x00, 0x01, 0x01]);
    let mac_b = MacAddr([0x02, 0x00, 0x00, 0x00, 0x01, 0x02]);

    // 1. ESP check: decrypted `st0.0` plaintext frame (protocol != 50, frame.esp = Some(...))
    //    must encode as its real inner L3/L4 protocol & inner IPs, NOT outer ESP!
    {
        let inner_src = Ipv4Addr::new(10, 100, 1, 10);
        let inner_dst = Ipv4Addr::new(10, 200, 1, 10);
        let mut st0_plain = EthernetFrame::new(
            401,
            mac_a,
            mac_b,
            None,
            0x0800,
            L2Payload::Ipv4(Ipv4Packet::new(
                inner_src,
                inner_dst,
                63,
                1,
                L3Payload::Icmp(IcmpPacket::EchoRequest { id: 0x1122, seq: 3 }),
            )),
        );
        st0_plain.esp = Some(EspHeader {
            spi: 0xdead_beef,
            seq: 9,
            outer_src: Some(Ipv4Addr::new(203, 0, 113, 1)),
            outer_dst: Some(Ipv4Addr::new(198, 51, 100, 2)),
            encryption: "aes-256-cbc".into(),
            authentication: "hmac-sha-256-128".into(),
        });
        let wire = encode_ethernet_frame_bytes(&st0_plain);
        let ip = &wire[14..34];
        assert!(verify_ipv4_header_checksum(ip));
        assert_eq!(ip[9], 1, "decrypted st0.0 frame must remain ICMP (proto=1), not ESP (50)");
        assert_eq!(&ip[12..16], &inner_src.octets(), "must keep inner src IP");
        assert_eq!(&ip[16..20], &inner_dst.octets(), "must keep inner dst IP");
        let icmp = &wire[34..];
        assert_eq!(icmp[0], 8); // Echo Request
        assert!(verify_rfc1071(icmp), "decrypted st0.0 ICMPv4 checksum invalid");

        // Decrypted IPv6 frame with residual `frame.esp = Some(...)` stays ICMPv6 (nh=58)
        let v6_src: Ipv6Addr = "2001:db8:1::10".parse().unwrap();
        let v6_dst: Ipv6Addr = "2001:db8:2::10".parse().unwrap();
        let mut st0_v6 = EthernetFrame::new(
            402,
            mac_a,
            mac_b,
            None,
            0x86dd,
            L2Payload::Ipv6(Ipv6Packet::new(
                v6_src,
                v6_dst,
                63,
                58,
                L3Payload::Icmp(IcmpPacket::EchoRequest { id: 7, seq: 1 }),
            )),
        );
        st0_v6.esp = st0_plain.esp.clone();
        let wire6 = encode_ethernet_frame_bytes(&st0_v6);
        assert_eq!(wire6[14 + 6], 58, "decrypted IPv6 must stay NextHdr=58");
        assert!(
            verify_v6_pseudo_l4_checksum(v6_src, v6_dst, 58, &wire6[14 + 40..]),
            "decrypted IPv6 ICMPv6 checksum invalid"
        );

        // Outer ESP (`protocol == 50`) still encodes outer tunnel IPs & SPI
        let mut outer_esp = st0_plain.clone();
        if let L2Payload::Ipv4(ref mut ip4) = outer_esp.payload {
            ip4.protocol = 50;
        }
        let wire_esp = encode_ethernet_frame_bytes(&outer_esp);
        assert!(verify_ipv4_header_checksum(&wire_esp[14..34]));
        assert_eq!(wire_esp[14 + 9], 50);
        assert_eq!(&wire_esp[14 + 12..14 + 16], &[203, 0, 113, 1]);
        assert_eq!(&wire_esp[14 + 16..14 + 20], &[198, 51, 100, 2]);
        assert_eq!(u32::from_be_bytes(wire_esp[34..38].try_into().unwrap()), 0xdead_beef);
    }

    // 2. ICMPv6 embedded header (40B IPv6 + 8B L4/ICMPv6 instead of b"LJLV6PNG")
    {
        let r_src: Ipv6Addr = "2001:db8:10::1".parse().unwrap();
        let h_dst: Ipv6Addr = "2001:db8:10::10".parse().unwrap();
        let orig_dst: Ipv6Addr = "2001:db8:20::20".parse().unwrap();
        let mut err6 = EthernetFrame::new(
            403,
            mac_a,
            mac_b,
            None,
            0x86dd,
            L2Payload::Ipv6(Ipv6Packet::new(
                r_src,
                h_dst,
                64,
                58,
                L3Payload::Icmp(IcmpPacket::TimeExceeded),
            )),
        );
        err6.icmp_embedded_v6 = Some(EmbeddedFlowV6 {
            orig_src: h_dst,
            orig_dst,
            orig_proto: 58,
            orig_src_port: 0x3344,
            orig_dst_port: 0x0009,
        });
        let wire = encode_ethernet_frame_bytes(&err6);
        let icmp6 = &wire[14 + 40..];
        assert_eq!(icmp6[0], 3); // Time Exceeded
        assert_eq!(icmp6.len(), 8 + 40 + 8, "ICMPv6 error must embed 40B IPv6 + 8B L4");
        assert!(verify_v6_pseudo_l4_checksum(r_src, h_dst, 58, icmp6));
        let inner_ip6 = &icmp6[8..48];
        assert_eq!(inner_ip6[0] >> 4, 6);
        assert_eq!(inner_ip6[6], 58);
        assert_eq!(&inner_ip6[8..24], &h_dst.octets());
        assert_eq!(&inner_ip6[24..40], &orig_dst.octets());
        let inner_l4 = &icmp6[48..56];
        assert_eq!(inner_l4[0], 128);
        assert_eq!(u16::from_be_bytes([inner_l4[4], inner_l4[5]]), 0x3344);
        assert_eq!(u16::from_be_bytes([inner_l4[6], inner_l4[7]]), 0x0009);

        // ICMPv6 error with `icmp_embedded_v6 == None` still writes valid 40B IPv6 + 8B payload
        err6.icmp_embedded_v6 = None;
        let wire_min = encode_ethernet_frame_bytes(&err6);
        let icmp6_min = &wire_min[14 + 40..];
        assert_eq!(icmp6_min.len(), 8 + 40 + 8);
        assert_ne!(&icmp6_min[8..16], b"LJLV6PNG");
        assert!(verify_v6_pseudo_l4_checksum(r_src, h_dst, 58, icmp6_min));
    }

    // 3. ICMPv4 embedded offset: orig_proto==1 writes ICMP ID at offset 4..6 (not 0..2);
    //    when icmp_embedded_v4 is None on error type, writes valid 20B IPv4 + 8B payload.
    {
        let r_src = Ipv4Addr::new(10, 0, 12, 1);
        let h_dst = Ipv4Addr::new(10, 1, 0, 10);
        let mut err4 = EthernetFrame::new(
            404,
            mac_a,
            mac_b,
            None,
            0x0800,
            L2Payload::Ipv4(Ipv4Packet::new(
                r_src,
                h_dst,
                64,
                1,
                L3Payload::Icmp(IcmpPacket::TimeExceeded),
            )),
        );
        err4.icmp_embedded_v4 = Some(EmbeddedFlowV4 {
            orig_src: h_dst,
            orig_dst: Ipv4Addr::new(10, 3, 0, 20),
            orig_proto: 1,
            orig_src_port: 0x5566,
            orig_dst_port: 0x0004,
        });
        let wire = encode_ethernet_frame_bytes(&err4);
        assert!(verify_ipv4_header_checksum(&wire[14..34]));
        let icmp4 = &wire[34..];
        assert_eq!(icmp4[0], 11); // Time Exceeded
        assert!(verify_rfc1071(icmp4), "outer ICMPv4 checksum invalid");
        let inner_ip = &icmp4[8..28];
        assert!(verify_ipv4_header_checksum(inner_ip), "inner IPv4 checksum invalid");
        assert_eq!(inner_ip[9], 1);
        let inner_icmp = &icmp4[28..36];
        assert_eq!(inner_icmp[0], 8, "inner ICMP Type must be 8 at offset 0");
        assert_eq!(inner_icmp[1], 0, "inner ICMP Code must be 0 at offset 1");
        assert_eq!(
            u16::from_be_bytes([inner_icmp[4], inner_icmp[5]]),
            0x5566,
            "inner ICMP ID must be at offset 4..6 (not 0..2)"
        );
        assert_eq!(u16::from_be_bytes([inner_icmp[6], inner_icmp[7]]), 0x0004);
        assert!(verify_rfc1071(inner_icmp), "inner ICMPv4 checksum invalid");

        // Error type with `icmp_embedded_v4 == None` writes valid 20B IPv4 + 8B payload (not LJLPING!)
        err4.icmp_embedded_v4 = None;
        let wire_none = encode_ethernet_frame_bytes(&err4);
        let icmp4_none = &wire_none[34..];
        assert_eq!(icmp4_none.len(), 8 + 20 + 8);
        assert_ne!(&icmp4_none[8..16], b"LJLPING!");
        assert!(verify_ipv4_header_checksum(&icmp4_none[8..28]));
        assert!(verify_rfc1071(icmp4_none));
    }

    // 4. BPDU 802.3 length is strictly 0x0027 (3B LLC + 36B RSTP BPDU) regardless of frame.ethertype
    {
        let bpdu = EthernetFrame::new(
            405,
            mac_a,
            MacAddr([0x01, 0x80, 0xc2, 0x00, 0x00, 0x00]),
            None,
            0x0800, // Even if a caller passes >= 0x0600, wire length must still be 0x0027!
            L2Payload::Bpdu {
                root_id: "32768.024a.0000.0001".into(),
                root_cost: 20000,
                bridge_id: "32768.024a.0000.0002".into(),
                port_id: 0x8001,
            },
        );
        let wire = encode_ethernet_frame_bytes(&bpdu);
        assert_eq!(u16::from_be_bytes([wire[12], wire[13]]), 0x0027);
        assert_eq!(wire.len() - 14, 0x0027);
        assert_eq!(&wire[14..17], &[0x42, 0x42, 0x03]); // LLC
        assert_eq!(wire.len() - 17, 36); // 36-byte RSTP BPDU
    }

    // 5. EAPoL RFC 3748 Type/Length + NDP RA Prefix Option (Type 3) + DHCP Options 1/3/6/54
    {
        let eap_resp = EthernetFrame::new(
            406,
            mac_a,
            MacAddr([0x01, 0x80, 0xc2, 0x00, 0x00, 0x03]),
            None,
            0x888e,
            L2Payload::Eapol {
                username: "alice".into(),
                password: "secret".into(),
                success: None,
            },
        );
        let w_resp = encode_ethernet_frame_bytes(&eap_resp);
        assert_eq!(u16::from_be_bytes([w_resp[12], w_resp[13]]), 0x888e);
        assert_eq!(w_resp[14], 2); // EAPOL v2
        assert_eq!(w_resp[15], 0); // EAP-Packet
        assert_eq!(u16::from_be_bytes([w_resp[16], w_resp[17]]), 10); // 4 + 1(Type) + 5("alice")
        assert_eq!(w_resp[18], 2); // EAP Response
        assert_eq!(u16::from_be_bytes([w_resp[20], w_resp[21]]), 10);
        assert_eq!(w_resp[22], 1, "EAP Response must include Type=1 (Identity)");
        assert_eq!(&w_resp[23..], b"alice");

        for (ok, expected_code) in [(true, 3u8), (false, 4u8)] {
            let eap_done = EthernetFrame::new(
                407,
                mac_b,
                mac_a,
                None,
                0x888e,
                L2Payload::Eapol {
                    username: "alice".into(),
                    password: String::new(),
                    success: Some(ok),
                },
            );
            let w_done = encode_ethernet_frame_bytes(&eap_done);
            assert_eq!(u16::from_be_bytes([w_done[16], w_done[17]]), 4);
            assert_eq!(w_done[18], expected_code);
            assert_eq!(u16::from_be_bytes([w_done[20], w_done[21]]), 4);
            assert_eq!(w_done.len(), 14 + 4 + 4, "EAP Success/Failure must have zero payload");
        }

        // NDP RA with Prefix Information Option (Type 3)
        let ra_src: Ipv6Addr = "fe80::1".parse().unwrap();
        let ra_dst: Ipv6Addr = "ff02::1".parse().unwrap();
        let ra_pfx: Ipv6Cidr = "2001:db8:42::/64".parse().unwrap();
        let ra_frame = EthernetFrame::new(
            408,
            mac_a,
            mac_b,
            None,
            0x86dd,
            L2Payload::Ipv6(Ipv6Packet::new(
                ra_src,
                ra_dst,
                255,
                58,
                L3Payload::Ndp {
                    is_ra: true,
                    is_rs: false,
                    is_ns: false,
                    is_na: false,
                    target: ra_src,
                    prefix: Some(ra_pfx),
                    mac: Some(mac_a),
                },
            )),
        );
        let w_ra = encode_ethernet_frame_bytes(&ra_frame);
        let icmp6_ra = &w_ra[14 + 40..];
        assert_eq!(icmp6_ra[0], 134); // RA
        assert!(verify_v6_pseudo_l4_checksum(ra_src, ra_dst, 58, icmp6_ra));
        // Header (16B) + SLLAO (8B) = offset 24 -> Prefix Information Option (32B)
        let pio = &icmp6_ra[24..];
        assert_eq!(pio.len(), 32);
        assert_eq!(pio[0], 3, "Option Type must be 3 (Prefix Information)");
        assert_eq!(pio[1], 4, "Option Length must be 4 (32 bytes)");
        assert_eq!(pio[2], 64, "Prefix Length must be 64");
        assert_eq!(&pio[16..32], &ra_pfx.addr.octets());

        // DHCP Offer with Options 1, 3, 6, 54
        let dhcp_src = Ipv4Addr::new(192, 168, 50, 1);
        let dhcp_dst = Ipv4Addr::new(192, 168, 50, 100);
        let dhcp_frame = EthernetFrame::new(
            409,
            mac_a,
            mac_b,
            None,
            0x0800,
            L2Payload::Ipv4(Ipv4Packet::new(
                dhcp_src,
                dhcp_dst,
                64,
                17,
                L3Payload::Dhcp(DhcpPacket {
                    op: DhcpOp::Offer,
                    client_mac: mac_b,
                    offered_ip: Some(dhcp_dst),
                    prefix_len: 24,
                    gateway: Some(dhcp_src),
                    dns: Some(Ipv4Addr::new(8, 8, 8, 8)),
                    server_ip: Some(dhcp_src),
                }),
            )),
        );
        let w_dhcp = encode_ethernet_frame_bytes(&dhcp_frame);
        assert!(verify_ipv4_header_checksum(&w_dhcp[14..34]));
        let udp = &w_dhcp[34..];
        assert!(verify_v4_pseudo_l4_checksum(dhcp_src, dhcp_dst, 17, udp));
        let opts = &udp[8 + 240..];
        assert!(opts.windows(3).any(|w| w == [53, 1, 2]), "missing DHCP Opt53");
        assert!(
            opts.windows(6).any(|w| w == [1, 4, 255, 255, 255, 0]),
            "missing DHCP Opt1 subnet mask"
        );
        assert!(
            opts.windows(6).any(|w| w == [3, 4, 192, 168, 50, 1]),
            "missing DHCP Opt3 router"
        );
        assert!(
            opts.windows(6).any(|w| w == [6, 4, 8, 8, 8, 8]),
            "missing DHCP Opt6 DNS"
        );
        assert!(
            opts.windows(6).any(|w| w == [54, 4, 192, 168, 50, 1]),
            "missing DHCP Opt54 server"
        );
        assert_eq!(*opts.last().unwrap(), 255);
    }

    // 6. Full RFC 1071 L4 checksum verification across IPv4/IPv6 TCP, UDP, ICMPv4, ICMPv6
    {
        let s4 = Ipv4Addr::new(10, 1, 2, 3);
        let d4 = Ipv4Addr::new(10, 4, 5, 6);
        let s6: Ipv6Addr = "2001:db8:a::1".parse().unwrap();
        let d6: Ipv6Addr = "2001:db8:b::2".parse().unwrap();

        let tcp4 = EthernetFrame::new(
            410,
            mac_a,
            mac_b,
            None,
            0x0800,
            L2Payload::Ipv4(Ipv4Packet::new(
                s4,
                d4,
                64,
                6,
                L3Payload::HttpProbe {
                    src_port: 50001,
                    dst_port: 80,
                    is_reply: false,
                    path: "/index.html".into(),
                    status_code: 0,
                },
            )),
        );
        let w_tcp4 = encode_ethernet_frame_bytes(&tcp4);
        assert!(verify_ipv4_header_checksum(&w_tcp4[14..34]));
        assert!(verify_v4_pseudo_l4_checksum(s4, d4, 6, &w_tcp4[34..]));

        let udp4 = EthernetFrame::new(
            411,
            mac_a,
            mac_b,
            None,
            0x0800,
            L2Payload::Ipv4(Ipv4Packet::new(
                s4,
                d4,
                64,
                17,
                L3Payload::ServiceProbe {
                    proto: ServiceProto::Udp,
                    src_port: 40000,
                    dst_port: 514,
                    is_reply: false,
                    detail: "syslog-msg".into(),
                    ok: true,
                },
            )),
        );
        let w_udp4 = encode_ethernet_frame_bytes(&udp4);
        assert!(verify_ipv4_header_checksum(&w_udp4[14..34]));
        assert!(verify_v4_pseudo_l4_checksum(s4, d4, 17, &w_udp4[34..]));

        let tcp6 = EthernetFrame::new(
            412,
            mac_a,
            mac_b,
            None,
            0x86dd,
            L2Payload::Ipv6(Ipv6Packet::new(
                s6,
                d6,
                64,
                6,
                L3Payload::HttpProbe {
                    src_port: 50002,
                    dst_port: 443,
                    is_reply: true,
                    path: "/api".into(),
                    status_code: 200,
                },
            )),
        );
        let w_tcp6 = encode_ethernet_frame_bytes(&tcp6);
        assert!(verify_v6_pseudo_l4_checksum(s6, d6, 6, &w_tcp6[14 + 40..]));

        let udp6 = EthernetFrame::new(
            413,
            mac_a,
            mac_b,
            None,
            0x86dd,
            L2Payload::Ipv6(Ipv6Packet::new(
                s6,
                d6,
                64,
                17,
                L3Payload::ServiceProbe {
                    proto: ServiceProto::Udp,
                    src_port: 41000,
                    dst_port: 161,
                    is_reply: false,
                    detail: "snmp-get".into(),
                    ok: true,
                },
            )),
        );
        let w_udp6 = encode_ethernet_frame_bytes(&udp6);
        assert!(verify_v6_pseudo_l4_checksum(s6, d6, 17, &w_udp6[14 + 40..]));
    }
}

#[test]
fn t0_09_inspector_osi_diff_no_false_nat_lag_member_dscp_df_and_copy_trace() {
    let mac_a = MacAddr([0x02, 0x00, 0x00, 0x00, 0x02, 0x01]);
    let mac_b = MacAddr([0x02, 0x00, 0x00, 0x00, 0x02, 0x02]);

    // 1. Real Ping reply (PC2 replying to PC1) -> Local Reply, ZERO SNAT/DNAT/PAT
    {
        let (mut topo, pc1, _, _, pc2) = build_vlan_trunk_topology();
        let mut eng = SimEngine::new();
        eng.mode = SimMode::Simulation;
        eng.start_quick_ping_pdu(&mut topo, pc1, pc2).unwrap();
        step_sim_to_completion(&mut eng, &mut topo, 32);

        let reply_rec = eng
            .trace_log
            .iter()
            .find(|r| {
                matches!(
                    &r.inbound_frame.payload,
                    L2Payload::Ipv4(ip) if matches!(ip.payload, L3Payload::Icmp(IcmpPacket::EchoRequest { .. }))
                ) && r.outputs.iter().any(|(_, f)| {
                    matches!(
                        &f.payload,
                        L2Payload::Ipv4(ip) if matches!(ip.payload, L3Payload::Icmp(IcmpPacket::EchoReply { .. }))
                    )
                })
            })
            .expect("must capture PC2 Ping Echo Request -> Echo Reply trace");

        let rows = build_osi_layer_comparison(reply_rec);
        let l3 = layer_row(&rows, "Layer 3");
        let l4 = layer_row(&rows, "Layer 4");
        let l3_note = l3.change_note.as_deref().unwrap_or("");
        let l4_note = l4.change_note.as_deref().unwrap_or("");
        assert!(l3_note.contains("Local Reply"), "Ping reply L3 note: {l3_note}");
        assert!(
            !l3_note.contains("SNAT") && !l3_note.contains("DNAT"),
            "Ping reply falsely tagged NAT: {l3_note}"
        );
        assert!(
            !l4_note.contains("PAT") && !l4_note.contains("DNAT"),
            "Ping reply L4 falsely tagged PAT/DNAT: {l4_note}"
        );
    }

    // 2. Real HTTP reply (Web-DMZ replying to HTTP GET) -> Local Reply, ZERO SNAT/DNAT/PAT
    {
        let mut topo = build_lab("jncia-sec-srx-zones-nat").unwrap();
        recompute_control_plane(&mut topo);
        let pc_untrust = find_dev(&topo, "PC-Untrust");
        let mut eng = SimEngine::new();
        eng.mode = SimMode::Simulation;
        let _ = eng.probe_http(&mut topo, pc_untrust, Ipv4Addr::new(203, 0, 113, 80), 80, "/");
        step_sim_to_completion(&mut eng, &mut topo, 32);

        let http_reply_rec = eng
            .trace_log
            .iter()
            .find(|r| {
                r.device_name == "Web-DMZ"
                    && matches!(
                        &r.inbound_frame.payload,
                        L2Payload::Ipv4(ip) if matches!(ip.payload, L3Payload::HttpProbe { is_reply: false, .. })
                    )
                    && r.outputs.iter().any(|(_, f)| {
                        matches!(
                            &f.payload,
                            L2Payload::Ipv4(ip) if matches!(ip.payload, L3Payload::HttpProbe { is_reply: true, .. })
                        )
                    })
            })
            .expect("must capture Web-DMZ HTTP GET -> 200 OK trace");

        let rows = build_osi_layer_comparison(http_reply_rec);
        let l3_note = layer_row(&rows, "Layer 3").change_note.as_deref().unwrap_or("");
        let l4_note = layer_row(&rows, "Layer 4").change_note.as_deref().unwrap_or("");
        assert!(l3_note.contains("Local Reply"), "HTTP reply L3 note: {l3_note}");
        assert!(!l3_note.contains("SNAT") && !l3_note.contains("DNAT"), "{l3_note}");
        assert!(l4_note.contains("Local Reply"), "HTTP reply L4 note: {l4_note}");
        assert!(!l4_note.contains("PAT") && !l4_note.contains("DNAT"), "{l4_note}");
    }

    // 3. Real IPsec ESP encap -> `IPsec ESP Encap`, ZERO SNAT/DNAT/PAT, ZERO false `LAG Member` from "aes-256-cbc"
    {
        let mut topo = build_lab("jncis-sec-ipsec-vpn").unwrap();
        recompute_control_plane(&mut topo);
        let pc_hq = find_dev(&topo, "PC-HQ");
        let mut eng = SimEngine::new();
        eng.mode = SimMode::Simulation;
        let _ = eng.run_ping(&mut topo, pc_hq, Ipv4Addr::new(10, 200, 1, 10), 1);
        step_sim_to_completion(&mut eng, &mut topo, 32);

        let esp_encap_rec = eng
            .trace_log
            .iter()
            .find(|r| {
                matches!(&r.inbound_frame.payload, L2Payload::Ipv4(ip) if ip.protocol != 50)
                    && r.outputs
                        .iter()
                        .any(|(_, f)| matches!(&f.payload, L2Payload::Ipv4(ip) if ip.protocol == 50))
            })
            .expect("must capture SRX ESP encapsulation trace");

        let dev = topo.devices.get(&esp_encap_rec.device_id);
        let rows = build_osi_layer_comparison_for_output_with_device(esp_encap_rec, 0, dev);
        let l1 = layer_row(&rows, "Layer 1");
        let l3 = layer_row(&rows, "Layer 3");
        let l4 = layer_row(&rows, "Layer 4");
        assert!(
            !l1.inbound.contains("LAG Member") && !l1.outbound.contains("LAG Member"),
            "aes-256-cbc must NOT trigger false LAG Member: in='{}' out='{}'",
            l1.inbound,
            l1.outbound
        );
        let l3_note = l3.change_note.as_deref().unwrap_or("");
        assert!(l3_note.contains("IPsec ESP Encap"), "ESP L3 note: {l3_note}");
        assert!(!l3_note.contains("SNAT") && !l3_note.contains("DNAT"), "{l3_note}");
        let l4_note = l4.change_note.as_deref().unwrap_or("");
        assert!(!l4_note.contains("PAT") && !l4_note.contains("DNAT"), "{l4_note}");
    }

    // 4. Real ICMP Error (Time Exceeded) -> `ICMP Error`, ZERO SNAT/DNAT/PAT
    {
        let mut topo = build_lab("jncis-ospf").unwrap();
        recompute_control_plane(&mut topo);
        let pc1 = find_dev(&topo, "PC1");
        let mut eng = SimEngine::new();
        eng.mode = SimMode::Simulation;
        let _ = eng.run_ping_with_ttl(&mut topo, pc1, Ipv4Addr::new(10, 3, 0, 20), 1, 1);
        step_sim_to_completion(&mut eng, &mut topo, 32);

        let err_gen = eng
            .trace_log
            .iter()
            .find(|r| {
                matches!(
                    &r.inbound_frame.payload,
                    L2Payload::Ipv4(ip) if matches!(ip.payload, L3Payload::Icmp(IcmpPacket::EchoRequest { .. }))
                ) && r.outputs.iter().any(|(_, f)| {
                    matches!(
                        &f.payload,
                        L2Payload::Ipv4(ip) if matches!(ip.payload, L3Payload::Icmp(IcmpPacket::TimeExceeded))
                    )
                })
            })
            .expect("must capture router generating ICMP Time Exceeded");

        let rows = build_osi_layer_comparison(err_gen);
        let l3_note = layer_row(&rows, "Layer 3").change_note.as_deref().unwrap_or("");
        let l4_note = layer_row(&rows, "Layer 4").change_note.as_deref().unwrap_or("");
        assert!(l3_note.contains("ICMP Error"), "ICMP error L3 note: {l3_note}");
        assert!(!l3_note.contains("SNAT") && !l3_note.contains("DNAT"), "{l3_note}");
        assert!(!l4_note.contains("PAT") && !l4_note.contains("DNAT"), "{l4_note}");
    }

    // 5. Independent ingress/egress LAG Member lookup, DSCP/DF rendering, & Copy Trace output_idx
    {
        let mut topo = Topology::new();
        let sw = topo.add_device(DeviceKind::L2Switch, [100.0, 100.0]);
        topo.devices
            .get_mut(&sw)
            .unwrap()
            .lag_members
            .insert("ge-0/0/1".into(), "ae0".into());

        let mut f_in = EthernetFrame::new(
            501,
            mac_a,
            mac_b,
            None,
            0x0800,
            L2Payload::Ipv4(Ipv4Packet::new(
                Ipv4Addr::new(10, 0, 1, 10),
                Ipv4Addr::new(10, 0, 2, 20),
                64,
                1,
                L3Payload::Icmp(IcmpPacket::EchoRequest { id: 1, seq: 1 }),
            )),
        );
        f_in.dscp = 46;
        f_in.df = true;

        let mut f_out2 = f_in.clone();
        f_out2.id = 502;
        let rec = PacketTraceRecord {
            id: 50,
            tick: 100,
            frame_id: 501,
            device_id: sw,
            device_name: "SW-LAG".into(),
            ingress_if: "ge-0/0/0".into(),
            inbound_frame: f_in.clone(),
            decisions: vec!["ESP algo aes-256-cbc unrelated text on ge-0/0/0".into()],
            outputs: vec![
                ("ge-0/0/1".into(), f_in.clone()),
                ("ge-0/0/2".into(), f_out2),
            ],
            dropped_reason: None,
        };

        let dev = topo.devices.get(&sw);
        let rows0 = build_osi_layer_comparison_for_output_with_device(&rec, 0, dev);
        let l1_0 = layer_row(&rows0, "Layer 1");
        assert!(
            !l1_0.inbound.contains("LAG Member"),
            "non-LAG ingress ge-0/0/0 must not be tagged LAG Member: {}",
            l1_0.inbound
        );
        assert!(
            l1_0.outbound.contains("LAG Member (ae0)"),
            "LAG egress ge-0/0/1 must be tagged LAG Member (ae0): {}",
            l1_0.outbound
        );

        let l3_0 = layer_row(&rows0, "Layer 3");
        assert!(l3_0.inbound.contains("DSCP=46"), "L3 missing DSCP: {}", l3_0.inbound);
        assert!(l3_0.inbound.contains("| DF"), "L3 missing DF: {}", l3_0.inbound);
        let det = format_frame_details_lines(&f_in).join("\n");
        assert!(det.contains("DSCP=46") && det.contains("| DF"), "details missing DSCP/DF: {det}");

        // Copy Trace honors selected output_idx == 1 (ge-0/0/2) rather than always output 0 (ge-0/0/1)
        let clip_out1 = format_trace_summary_for_clipboard_for_output(&rec, 1, dev);
        assert!(clip_out1.contains("Egress Port: ge-0/0/2"), "clipboard: {clip_out1}");
        assert!(
            !clip_out1.contains("Egress Port: ge-0/0/1"),
            "clipboard must honor output_idx=1: {clip_out1}"
        );
    }
}

#[test]
fn t0_10_canvas_forwarded_envelope_focus_and_parallel_lag_offset() {
    let (ctx, mut app) = make_headless_ctx_and_app();
    let screen = Rect::from_min_size(Pos2::ZERO, Vec2::new(1280.0, 800.0));

    // 1. Hop-2 forwarded envelope retains focus highlight when its originating trace record is selected
    {
        let (topo, pc1, _, _, pc2) = build_vlan_trunk_topology();
        app.reset_topology("T0-10 Focus".into(), topo, "Loaded".into());
        app.pan = Vec2::new(40.0, 40.0);
        app.zoom = 1.0;
        app.engine.mode = SimMode::Simulation;
        app.engine
            .start_quick_ping_pdu(&mut app.topology, pc1, pc2)
            .unwrap();
        let produced = app.engine.step_simulation(&mut app.topology);
        assert!(!produced.is_empty());
        assert!(!app.engine.active_animations.is_empty());

        // Simulate distinct forwarded frame ID in `outputs` (as happens on L3 routing / NAT / MPLS hops)
        let forwarded_id = 999_001u64;
        let orig_rec_id = produced[0].id;
        app.engine.trace_log[0].outputs[0].1.id = forwarded_id;
        app.engine.active_animations[0].frame.id = forwarded_id;
        assert_ne!(app.engine.trace_log[0].frame_id, forwarded_id);

        let anim_clone = app.engine.active_animations[0].clone();
        assert_eq!(
            resolve_trace_id_for_inflight(&app.engine.trace_log, &anim_clone),
            Some(orig_rec_id)
        );
        app.selected_trace_id = Some(orig_rec_id);
        app.selected_inflight_frame = None;
        assert!(
            is_envelope_focused(
                &anim_clone,
                app.selected_inflight_frame.as_ref(),
                app.selected_trace_id,
                &app.engine.trace_log
            ),
            "forwarded hop-2+ envelope must remain focused via trace.outputs frame_id match"
        );

        // Render canvas with focused hop-2 envelope (headless)
        let _ = ctx.run(
            RawInput {
                screen_rect: Some(screen),
                ..Default::default()
            },
            |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    draw_canvas(ui, &mut app);
                });
            },
        );
        assert_eq!(app.selected_trace_id, Some(orig_rec_id));
    }

    // 2. Parallel LAG links align envelopes with `slot * 14.0 * zoom` and stack along link normal
    {
        let mut topo = Topology::new();
        // Horizontal parallel LAG pair: SW1 (100, 200) <-> SW2 (400, 200)
        let sw1 = topo.add_device(DeviceKind::L2Switch, [100.0, 200.0]);
        let sw2 = topo.add_device(DeviceKind::L2Switch, [400.0, 200.0]);
        let lid1 = topo.connect(sw1, "ge-0/0/1", sw2, "ge-0/0/1").unwrap();
        let lid2 = topo.connect(sw1, "ge-0/0/2", sw2, "ge-0/0/2").unwrap();

        // Vertical parallel LAG pair: R1 (600, 100) <-> R2 (600, 400)
        let r1 = topo.add_device(DeviceKind::Router, [600.0, 100.0]);
        let r2 = topo.add_device(DeviceKind::Router, [600.0, 400.0]);
        let vlid1 = topo.connect(r1, "ge-0/0/0", r2, "ge-0/0/0").unwrap();
        let vlid2 = topo.connect(r1, "ge-0/0/1", r2, "ge-0/0/1").unwrap();

        let mk_anim = |fid: u64, lid, from_dev, to_dev| InFlightPacket {
            frame: EthernetFrame::new(
                fid,
                MacAddr([0x02, 0, 0, 0, 0, 1]),
                MacAddr([0x02, 0, 0, 0, 0, 2]),
                None,
                0x0800,
                L2Payload::Ipv4(Ipv4Packet::new(
                    Ipv4Addr::new(10, 0, 0, 1),
                    Ipv4Addr::new(10, 0, 0, 2),
                    64,
                    1,
                    L3Payload::Icmp(IcmpPacket::EchoRequest { id: 1, seq: 1 }),
                )),
            ),
            link_id: lid,
            from_dev,
            to_dev,
            to_if: "ge-0/0/1".into(),
            progress: 0.5,
        };

        let a1 = mk_anim(1, lid1, sw1, sw2);
        let a2 = mk_anim(2, lid2, sw1, sw2);
        let canvas_rect = Rect::from_min_size(Pos2::ZERO, Vec2::new(1000.0, 600.0));
        let pan = Vec2::ZERO;
        let zoom = 1.5;
        let badge = Vec2::new(36.0, 10.0);

        let r_h1 = compute_envelope_rect(&topo, &a1, canvas_rect, pan, zoom, true, badge, 0, 1)
            .unwrap();
        let r_h2 = compute_envelope_rect(&topo, &a2, canvas_rect, pan, zoom, true, badge, 0, 1)
            .unwrap();
        assert!((r_h1.center().x - r_h2.center().x).abs() < 1e-3);
        assert!(
            (r_h2.center().y - r_h1.center().y).abs() - 14.0 * zoom < 1e-2
                && (r_h2.center().y - r_h1.center().y).abs() > 13.9 * zoom,
            "horizontal parallel LAG envelopes must separate by 14.0*zoom along Y normal: {r_h1:?} vs {r_h2:?}"
        );
        assert!(
            !r_h1.intersects(r_h2),
            "parallel LAG envelopes at zoom=1.5 must not overlap: {r_h1:?} vs {r_h2:?}"
        );

        // Vertical parallel links separate along X normal (not Y!)
        let v1 = mk_anim(3, vlid1, r1, r2);
        let v2 = mk_anim(4, vlid2, r1, r2);
        let r_v1 = compute_envelope_rect(&topo, &v1, canvas_rect, pan, zoom, true, badge, 0, 1)
            .unwrap();
        let r_v2 = compute_envelope_rect(&topo, &v2, canvas_rect, pan, zoom, true, badge, 0, 1)
            .unwrap();
        assert!((r_v1.center().y - r_v2.center().y).abs() < 1e-3);
        assert!(
            ((r_v2.center().x - r_v1.center().x).abs() - 14.0 * zoom).abs() < 1e-2,
            "vertical parallel LAG envelopes must separate by 14.0*zoom along X normal: {r_v1:?} vs {r_v2:?}"
        );

        // Multiple envelopes on the SAME vertical link stack along X normal (not Y!)
        let s_v1 = compute_envelope_rect(&topo, &v1, canvas_rect, pan, 1.0, true, badge, 0, 2)
            .unwrap();
        let s_v2 = compute_envelope_rect(&topo, &v1, canvas_rect, pan, 1.0, true, badge, 1, 2)
            .unwrap();
        assert!((s_v1.center().y - s_v2.center().y).abs() < 1e-3);
        assert!(
            (s_v2.center().x - s_v1.center().x).abs() >= 19.9,
            "same-link stacked envelopes on vertical link must separate along X normal"
        );
    }
}

#[test]
fn t0_11_inspector_filtered_indices_cache_2000_entries_and_output_search() {
    let (ctx, mut app) = make_headless_ctx_and_app();
    let (topo, pc1, _, _, pc2) = build_vlan_trunk_topology();
    app.reset_topology("T0-11 Cache Test".into(), topo, "Loaded".into());
    app.engine.mode = SimMode::Realtime;
    let _ = app.engine.start_quick_ping_pdu(&mut app.topology, pc1, pc2);
    let seed = app.engine.trace_log.clone();
    assert!(!seed.is_empty());

    app.engine.trace_log.clear();
    for i in 0..2000u64 {
        let mut rec = seed[(i as usize) % seed.len()].clone();
        rec.id = i + 1;
        rec.tick = i + 1;
        rec.frame_id = i + 1;
        app.engine.trace_log.push(rec);
    }
    app.inspector_filter.search_query = "SW1".into();
    app.inspector_filter_cache.invalidate();
    app.inspector_filter_cache.rebuild_count = 0;

    let screen = Rect::from_min_size(Pos2::ZERO, Vec2::new(1280.0, 800.0));
    let render_once = |app: &mut LabApp| {
        let _ = ctx.run(
            RawInput {
                screen_rect: Some(screen),
                ..Default::default()
            },
            |ctx| {
                egui::TopBottomPanel::bottom("packet_inspector_t0_11")
                    .default_height(280.0)
                    .show(ctx, |ui| {
                        draw_packet_inspector_panel(ui, app);
                    });
            },
        );
    };

    // Frame 1 builds cache once; Frames 2..6 reuse cached `filtered_indices` with zero rebuilds!
    render_once(&mut app);
    assert_eq!(app.inspector_filter_cache.rebuild_count, 1);
    let first_count = app.inspector_filter_cache.filtered_indices.len();
    assert!(first_count > 0 && first_count < 2000);

    for _ in 0..5 {
        render_once(&mut app);
    }
    assert_eq!(
        app.inspector_filter_cache.rebuild_count, 1,
        "repeated frames with unchanged trace_log & filter must hit cache without rebuilding"
    );

    // Adding a new record invalidates immediately
    let mut extra = seed[0].clone();
    extra.id = 2001;
    extra.device_name = "SW1".into();
    app.engine.trace_log.push(extra);
    render_once(&mut app);
    assert_eq!(app.inspector_filter_cache.rebuild_count, 2);
    assert_eq!(app.inspector_filter_cache.filtered_indices.len(), first_count + 1);

    // Toggling a protocol chip invalidates immediately
    app.inspector_filter.vlan = true;
    render_once(&mut app);
    assert_eq!(app.inspector_filter_cache.rebuild_count, 3);

    // Changing search query invalidates immediately and matches fields in `rec.outputs`
    let mut out_rec = seed[0].clone();
    out_rec.id = 2002;
    out_rec.device_name = "SRX-OUT-SEARCH".into();
    out_rec.inbound_frame = EthernetFrame::new(
        7001,
        MacAddr([0x02, 0, 0, 0, 0, 1]),
        MacAddr([0x02, 0, 0, 0, 0, 2]),
        None,
        0x0800,
        L2Payload::Ipv4(Ipv4Packet::new(
            Ipv4Addr::new(10, 10, 1, 10),
            Ipv4Addr::new(198, 51, 100, 50),
            64,
            6,
            L3Payload::HttpProbe {
                src_port: 54321,
                dst_port: 80,
                is_reply: false,
                path: "/".into(),
                status_code: 0,
            },
        )),
    );
    let out_frame = EthernetFrame::new(
        7002,
        MacAddr([0x02, 0, 0, 0, 0, 3]),
        MacAddr([0x02, 0, 0, 0, 0, 4]),
        None,
        0x0800,
        L2Payload::Ipv4(Ipv4Packet::new(
            Ipv4Addr::new(203, 0, 113, 99),
            Ipv4Addr::new(198, 51, 100, 50),
            63,
            6,
            L3Payload::HttpProbe {
                src_port: 49152,
                dst_port: 80,
                is_reply: false,
                path: "/".into(),
                status_code: 0,
            },
        )),
    );
    out_rec.outputs = vec![("ge-0/0/1".into(), out_frame)];
    app.engine.trace_log.push(out_rec);

    app.inspector_filter.clear_chips();
    app.inspector_filter.search_query = "49152".into();
    render_once(&mut app);
    assert_eq!(app.inspector_filter_cache.rebuild_count, 4);
    assert_eq!(
        app.inspector_filter_cache.filtered_indices.len(),
        1,
        "search must match translated PAT port inside rec.outputs"
    );

    // Clearing trace_log invalidates immediately
    app.engine.clear_traces();
    render_once(&mut app);
    assert_eq!(app.inspector_filter_cache.rebuild_count, 5);
    assert!(app.inspector_filter_cache.filtered_indices.is_empty());
}

#[test]
fn t0_12_pc_ssh_and_serial_pager_swallows_non_pager_keys() {
    let ctx = egui::Context::default();
    let mut topo = Topology::new();
    let pc = topo.add_device(DeviceKind::Pc, [100.0, 100.0]);
    let r1 = topo.add_device(DeviceKind::Router, [300.0, 100.0]);
    let mut engine = SimEngine::new();
    let screen = Rect::from_min_size(Pos2::ZERO, Vec2::new(1280.0, 800.0));

    let mut pc_win = PcWindowState::new_for_device(&topo.devices[&pc]);
    pc_win.open = true;

    let run_pc = |pc_win: &mut PcWindowState,
                  topo: &mut Topology,
                  engine: &mut SimEngine,
                  events: Vec<Event>| {
        let _ = ctx.run(
            RawInput {
                screen_rect: Some(screen),
                events,
                ..Default::default()
            },
            |ctx| {
                let _ = show_pc_window(ctx, pc, pc_win, topo, engine);
            },
        );
    };

    // --- 1. PC SSH pager ---
    pc_win.active_app = PcApp::CommandPrompt;
    pc_win.remote_target = Some((r1, ServiceProto::Ssh, "lab".into()));
    pc_win.term_needs_focus = true;
    let sl = execute_cli_line(
        &mut topo,
        &mut engine,
        r1,
        &mut pc_win.remote_session,
        "set cli screen-length 3",
    );
    assert!(!sl.is_error);

    // Focus input, trigger `show interfaces` -> enters paging
    run_pc(&mut pc_win, &mut topo, &mut engine, vec![]);
    pc_win.term_input = "show interfaces".into();
    run_pc(
        &mut pc_win,
        &mut topo,
        &mut engine,
        vec![Event::Key {
            key: Key::Enter,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: Modifiers::NONE,
        }],
    );
    assert!(pc_win.remote_session.is_paging());
    assert_eq!(pc_win.remote_session.pager_offset, 3);

    // Press 'x' during active paging -> must NOT pollute term_input or lock paging!
    run_pc(
        &mut pc_win,
        &mut topo,
        &mut engine,
        vec![
            Event::Key {
                key: Key::X,
                physical_key: None,
                pressed: true,
                repeat: false,
                modifiers: Modifiers::NONE,
            },
            Event::Text("x".into()),
        ],
    );
    assert!(
        pc_win.term_input.is_empty(),
        "PC SSH pager leaked 'x' into term_input: {:?}",
        pc_win.term_input
    );
    assert!(pc_win.remote_session.is_paging());
    assert_eq!(pc_win.remote_session.pager_offset, 3);

    // Subsequent Space advances page cleanly
    run_pc(
        &mut pc_win,
        &mut topo,
        &mut engine,
        vec![
            Event::Key {
                key: Key::Space,
                physical_key: None,
                pressed: true,
                repeat: false,
                modifiers: Modifiers::NONE,
            },
            Event::Text(" ".into()),
        ],
    );
    assert_eq!(pc_win.remote_session.pager_offset, 6);
    assert!(pc_win.term_input.is_empty());

    // Subsequent 'q' exits paging cleanly
    run_pc(
        &mut pc_win,
        &mut topo,
        &mut engine,
        vec![
            Event::Key {
                key: Key::Q,
                physical_key: None,
                pressed: true,
                repeat: false,
                modifiers: Modifiers::NONE,
            },
            Event::Text("q".into()),
        ],
    );
    assert!(!pc_win.remote_session.is_paging());
    assert!(pc_win.term_input.is_empty());

    // --- 2. PC RS-232 Serial pager ---
    pc_win.active_app = PcApp::SerialTerminal;
    pc_win.serial_target_dev = Some(r1);
    pc_win.serial_connected = true;
    pc_win.serial_needs_focus = true;
    let sl2 = execute_cli_line(
        &mut topo,
        &mut engine,
        r1,
        &mut pc_win.serial_session,
        "set cli screen-length 3",
    );
    assert!(!sl2.is_error);

    run_pc(&mut pc_win, &mut topo, &mut engine, vec![]);
    pc_win.serial_input = "show interfaces".into();
    run_pc(
        &mut pc_win,
        &mut topo,
        &mut engine,
        vec![Event::Key {
            key: Key::Enter,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: Modifiers::NONE,
        }],
    );
    assert!(pc_win.serial_session.is_paging());
    assert_eq!(pc_win.serial_session.pager_offset, 3);

    // Press 'x' during active paging -> must NOT pollute serial_input or lock paging!
    run_pc(
        &mut pc_win,
        &mut topo,
        &mut engine,
        vec![
            Event::Key {
                key: Key::X,
                physical_key: None,
                pressed: true,
                repeat: false,
                modifiers: Modifiers::NONE,
            },
            Event::Text("x".into()),
        ],
    );
    assert!(
        pc_win.serial_input.is_empty(),
        "PC Serial pager leaked 'x' into serial_input: {:?}",
        pc_win.serial_input
    );
    assert!(pc_win.serial_session.is_paging());
    assert_eq!(pc_win.serial_session.pager_offset, 3);

    // Subsequent Space advances cleanly
    run_pc(
        &mut pc_win,
        &mut topo,
        &mut engine,
        vec![
            Event::Key {
                key: Key::Space,
                physical_key: None,
                pressed: true,
                repeat: false,
                modifiers: Modifiers::NONE,
            },
            Event::Text(" ".into()),
        ],
    );
    assert_eq!(pc_win.serial_session.pager_offset, 6);
    assert!(pc_win.serial_input.is_empty());

    // Subsequent 'q' exits paging cleanly
    run_pc(
        &mut pc_win,
        &mut topo,
        &mut engine,
        vec![
            Event::Key {
                key: Key::Q,
                physical_key: None,
                pressed: true,
                repeat: false,
                modifiers: Modifiers::NONE,
            },
            Event::Text("q".into()),
        ],
    );
    assert!(!pc_win.serial_session.is_paging());
    assert!(pc_win.serial_input.is_empty());
}

fn verify_ipv6_l4_checksum_bytes(src_ip: &[u8], dst_ip: &[u8], next_hdr: u8, l4: &[u8]) -> bool {
    let mut pseudo = Vec::with_capacity(40 + l4.len() + 1);
    pseudo.extend_from_slice(src_ip);
    pseudo.extend_from_slice(dst_ip);
    pseudo.extend_from_slice(&(l4.len() as u32).to_be_bytes());
    pseudo.extend_from_slice(&[0, 0, 0, next_hdr]);
    pseudo.extend_from_slice(l4);
    if pseudo.len() % 2 == 1 {
        pseudo.push(0);
    }
    let mut sum: u32 = 0;
    for c in pseudo.chunks_exact(2) {
        sum += u32::from(u16::from_be_bytes([c[0], c[1]]));
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    (sum as u16) == 0xffff
}

#[test]
fn e2e_ipv6_over_mpls_6pe_6vpe_inspector_osi_and_pcap_wire_verification() {
    let mut all_traces: Vec<PacketTraceRecord> = Vec::new();

    // 1. Genuine CLI-driven 6PE (`CE1 -- PE1 -- P1 -- P2 -- PE2 -- CE2`) over pure-IPv4 LDP core:
    //    PE1 Push [L_ldp, 2] -> P1 Swap -> P2 PHP [2] -> PE2 Pop Explicit Null (Label=2) -> CE2.
    //    ZERO manual `dynamic_routes_v6` or `mpls_lfib` injection!
    {
        let mut topo = Topology::new();
        let ce1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
        let pe1 = topo.add_device(DeviceKind::Router, [150.0, 0.0]);
        let p1 = topo.add_device(DeviceKind::Router, [300.0, 0.0]);
        let p2 = topo.add_device(DeviceKind::Router, [450.0, 0.0]);
        let pe2 = topo.add_device(DeviceKind::Router, [600.0, 0.0]);
        let ce2 = topo.add_device(DeviceKind::Router, [750.0, 0.0]);
        topo.connect(ce1, "ge-0/0/0", pe1, "ge-0/0/1").unwrap();
        topo.connect(pe1, "ge-0/0/0", p1, "ge-0/0/0").unwrap();
        topo.connect(p1, "ge-0/0/1", p2, "ge-0/0/0").unwrap();
        topo.connect(p2, "ge-0/0/1", pe2, "ge-0/0/0").unwrap();
        topo.connect(pe2, "ge-0/0/1", ce2, "ge-0/0/0").unwrap();

        configure_junos_cli(
            &mut topo,
            p1,
            &[
                "set system host-name P1",
                "set routing-options router-id 2.2.2.2",
                "set interfaces lo0 unit 0 family inet address 2.2.2.2/32",
                "set interfaces ge-0/0/0 unit 0 family inet address 10.0.12.2/30",
                "set interfaces ge-0/0/0 unit 0 family mpls",
                "set interfaces ge-0/0/1 unit 0 family inet address 10.0.23.1/30",
                "set interfaces ge-0/0/1 unit 0 family mpls",
                "set protocols ospf area 0.0.0.0 interface all",
                "set protocols mpls interface all",
                "set protocols ldp interface all",
            ],
        );
        configure_junos_cli(
            &mut topo,
            p2,
            &[
                "set system host-name P2",
                "set routing-options router-id 3.3.3.3",
                "set interfaces lo0 unit 0 family inet address 3.3.3.3/32",
                "set interfaces ge-0/0/0 unit 0 family inet address 10.0.23.2/30",
                "set interfaces ge-0/0/0 unit 0 family mpls",
                "set interfaces ge-0/0/1 unit 0 family inet address 10.0.34.1/30",
                "set interfaces ge-0/0/1 unit 0 family mpls",
                "set protocols ospf area 0.0.0.0 interface all",
                "set protocols mpls interface all",
                "set protocols ldp interface all",
            ],
        );
        configure_junos_cli(
            &mut topo,
            ce1,
            &[
                "set system host-name CE1",
                "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:1::2/64",
                "set routing-options rib inet6.0 static route ::/0 next-hop 2001:db8:1::1",
            ],
        );
        configure_junos_cli(
            &mut topo,
            ce2,
            &[
                "set system host-name CE2",
                "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:2::2/64",
                "set routing-options rib inet6.0 static route ::/0 next-hop 2001:db8:2::1",
            ],
        );
        configure_junos_cli(
            &mut topo,
            pe1,
            &[
                "set system host-name PE1",
                "set routing-options router-id 1.1.1.1",
                "set routing-options autonomous-system 65000",
                "set interfaces lo0 unit 0 family inet address 1.1.1.1/32",
                "set interfaces ge-0/0/0 unit 0 family inet address 10.0.12.1/30",
                "set interfaces ge-0/0/0 unit 0 family mpls",
                "set interfaces ge-0/0/1 unit 0 family inet6 address 2001:db8:1::1/64",
                "set protocols ospf area 0.0.0.0 interface ge-0/0/0.0",
                "set protocols ospf area 0.0.0.0 interface lo0.0 passive",
                "set protocols mpls interface ge-0/0/0.0",
                "set protocols mpls ipv6-tunneling",
                "set protocols ldp interface ge-0/0/0.0",
                "set policy-options policy-statement EXP6 term T1 from protocol direct",
                "set policy-options policy-statement EXP6 term T1 then accept",
                "set protocols bgp group CORE type internal",
                "set protocols bgp group CORE local-address 1.1.1.1",
                "set protocols bgp group CORE family inet6 labeled-unicast explicit-null",
                "set protocols bgp group CORE export EXP6",
                "set protocols bgp group CORE neighbor 4.4.4.4",
            ],
        );
        configure_junos_cli(
            &mut topo,
            pe2,
            &[
                "set system host-name PE2",
                "set routing-options router-id 4.4.4.4",
                "set routing-options autonomous-system 65000",
                "set interfaces lo0 unit 0 family inet address 4.4.4.4/32",
                "set interfaces ge-0/0/0 unit 0 family inet address 10.0.34.2/30",
                "set interfaces ge-0/0/0 unit 0 family mpls",
                "set interfaces ge-0/0/1 unit 0 family inet6 address 2001:db8:2::1/64",
                "set protocols ospf area 0.0.0.0 interface ge-0/0/0.0",
                "set protocols ospf area 0.0.0.0 interface lo0.0 passive",
                "set protocols mpls interface ge-0/0/0.0",
                "set protocols mpls ipv6-tunneling",
                "set protocols ldp interface ge-0/0/0.0",
                "set policy-options policy-statement EXP6 term T1 from protocol direct",
                "set policy-options policy-statement EXP6 term T1 then accept",
                "set protocols bgp group CORE type internal",
                "set protocols bgp group CORE local-address 4.4.4.4",
                "set protocols bgp group CORE family inet6 labeled-unicast explicit-null",
                "set protocols bgp group CORE export EXP6",
                "set protocols bgp group CORE neighbor 1.1.1.1",
            ],
        );
        recompute_control_plane(&mut topo);

        // Verify pure-IPv4 P core (zero IPv6 addresses on P1 & P2)
        assert!(topo.devices[&p1].interfaces.values().all(|i| i.ipv6.is_empty()));
        assert!(topo.devices[&p2].interfaces.values().all(|i| i.ipv6.is_empty()));

        let mut eng = SimEngine::new();
        eng.mode = SimMode::Realtime;
        // Warm ARP/NDP caches cleanly with first ping, then capture clean Simulation Mode trace
        let warm = eng.run_ping_v6(&mut topo, ce1, "2001:db8:2::2".parse().unwrap(), 1);
        assert_eq!(warm.received, 1, "6PE warm ping failed: {:?}", warm.lines);

        eng.trace_log.clear();
        eng.mode = SimMode::Simulation;
        let _ = eng.run_ping_v6(&mut topo, ce1, "2001:db8:2::2".parse().unwrap(), 1);
        step_sim_to_completion(&mut eng, &mut topo, 64);

        let mut saw_push_osi = false;
        let mut saw_p1_swap_osi = false;
        let mut saw_p2_php_osi = false;
        let mut saw_explicit_null_pop_osi = false;
        let mut saw_ipv6_l3_under_mpls = false;

        for rec in &eng.trace_log {
            let rows = build_osi_layer_comparison(rec);
            assert!(
                rows.len() == 6
                    && rows.iter().any(|r| r.layer.contains("Layer 1"))
                    && rows.iter().any(|r| r.layer.contains("Layer 2 ("))
                    && rows.iter().any(|r| r.layer.contains("Layer 2.5"))
                    && rows.iter().any(|r| r.layer.contains("Layer 3"))
                    && rows.iter().any(|r| r.layer.contains("Layer 4"))
                    && rows.iter().any(|r| r.layer.contains("Layer 7")),
                "Inspector must render full OSI Layers 1, 2, 2.5, 3, 4, 7 on every 6PE hop"
            );
            let l25 = rows.iter().find(|r| r.layer.contains("2.5")).unwrap();
            let l3 = rows.iter().find(|r| r.layer.contains("Layer 3")).unwrap();
            if rec.device_id == pe1
                && l25
                    .change_note
                    .as_deref()
                    .is_some_and(|n| n.contains("MPLS Push") && n.contains("Explicit Null"))
            {
                saw_push_osi = true;
                assert!(
                    l25.outbound.contains("Label=2 (Explicit Null)")
                        && l25.outbound.contains("S=0")
                        && l25.outbound.contains("S=1"),
                    "PE1 Layer 2.5 outbound must render full 6PE dual-label stack: {}",
                    l25.outbound
                );
                assert!(
                    l3.outbound.contains("IPv6: 2001:db8:1::2 -> 2001:db8:2::2")
                        && l3.outbound.contains("HopLimit="),
                    "PE1 Layer 3 must show inner IPv6 src->dst & HopLimit: {}",
                    l3.outbound
                );
                saw_ipv6_l3_under_mpls = true;
            }
            if rec.device_id == p1
                && l25
                    .change_note
                    .as_deref()
                    .is_some_and(|n| n.contains("MPLS Swap"))
                && l25.outbound.contains("Label=2 (Explicit Null)")
            {
                saw_p1_swap_osi = true;
                assert!(
                    l25.outbound.contains("S=0") && l25.outbound.contains("S=1"),
                    "P1 Swap outbound must preserve 2-label stack with Explicit Null BoS: {}",
                    l25.outbound
                );
            }
            if rec.device_id == p2
                && l25
                    .change_note
                    .as_deref()
                    .is_some_and(|n| n.contains("MPLS PHP"))
                && l25.outbound.contains("Label=2 (Explicit Null)")
            {
                saw_p2_php_osi = true;
                assert!(
                    l25.outbound.contains("S=1"),
                    "P2 PHP outbound must preserve Label 2 (Explicit Null) BoS: {}",
                    l25.outbound
                );
            }
            if rec.device_id == pe2
                && l25
                    .change_note
                    .as_deref()
                    .is_some_and(|n| n.contains("Explicit Null (2)"))
            {
                saw_explicit_null_pop_osi = true;
            }
        }
        assert!(saw_push_osi, "Inspector missed 6PE PE1 MPLS Push [L_ldp -> 2 (Explicit Null)]");
        assert!(saw_p1_swap_osi, "Inspector missed 6PE P1 MPLS Swap");
        assert!(saw_p2_php_osi, "Inspector missed 6PE P2 MPLS PHP");
        assert!(saw_explicit_null_pop_osi, "Inspector missed 6PE PE2 Pop Explicit Null (2)");
        assert!(saw_ipv6_l3_under_mpls, "Inspector missed inner IPv6 Layer 3 under MPLS");
        all_traces.extend(eng.trace_log);
    }

    // 2. Genuine CLI-driven 6VPE (`CE1 -- PE1 -- P1 -- P2 -- PE2 -- CE2`):
    //    PE1 Push [L_ldp, L_vrf] -> P1 Swap -> P2 PHP [L_vrf] -> PE2 PopVrf -> CE2
    //    plus an ICMPv6 Packet Too Big (Type 2 Code 0, MTU=1400) trace for `.pcap` verification!
    {
        let mut topo = Topology::new();
        let ce1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
        let pe1 = topo.add_device(DeviceKind::Router, [150.0, 0.0]);
        let p1 = topo.add_device(DeviceKind::Router, [300.0, 0.0]);
        let p2 = topo.add_device(DeviceKind::Router, [450.0, 0.0]);
        let pe2 = topo.add_device(DeviceKind::Router, [600.0, 0.0]);
        let ce2 = topo.add_device(DeviceKind::Router, [750.0, 0.0]);
        topo.connect(ce1, "ge-0/0/0", pe1, "ge-0/0/1").unwrap();
        topo.connect(pe1, "ge-0/0/0", p1, "ge-0/0/0").unwrap();
        topo.connect(p1, "ge-0/0/1", p2, "ge-0/0/0").unwrap();
        topo.connect(p2, "ge-0/0/1", pe2, "ge-0/0/0").unwrap();
        topo.connect(pe2, "ge-0/0/1", ce2, "ge-0/0/0").unwrap();

        configure_junos_cli(
            &mut topo,
            p1,
            &[
                "set system host-name P1",
                "set routing-options router-id 2.2.2.2",
                "set interfaces lo0 unit 0 family inet address 2.2.2.2/32",
                "set interfaces ge-0/0/0 unit 0 family inet address 10.2.12.2/30",
                "set interfaces ge-0/0/0 unit 0 family mpls",
                "set interfaces ge-0/0/1 unit 0 family inet address 10.2.23.1/30",
                "set interfaces ge-0/0/1 unit 0 family mpls",
                "set protocols ospf area 0.0.0.0 interface all",
                "set protocols mpls interface all",
                "set protocols ldp interface all",
            ],
        );
        configure_junos_cli(
            &mut topo,
            p2,
            &[
                "set system host-name P2",
                "set routing-options router-id 3.3.3.3",
                "set interfaces lo0 unit 0 family inet address 3.3.3.3/32",
                "set interfaces ge-0/0/0 unit 0 family inet address 10.2.23.2/30",
                "set interfaces ge-0/0/0 unit 0 family mpls",
                "set interfaces ge-0/0/1 unit 0 family inet address 10.2.34.1/30",
                "set interfaces ge-0/0/1 unit 0 family mpls",
                "set protocols ospf area 0.0.0.0 interface all",
                "set protocols mpls interface all",
                "set protocols ldp interface all",
            ],
        );
        configure_junos_cli(
            &mut topo,
            ce1,
            &[
                "set system host-name CE1",
                "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:b1::2/64",
                "set routing-options rib inet6.0 static route ::/0 next-hop 2001:db8:b1::1",
            ],
        );
        configure_junos_cli(
            &mut topo,
            ce2,
            &[
                "set system host-name CE2",
                "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:b2::2/64",
                "set routing-options rib inet6.0 static route ::/0 next-hop 2001:db8:b2::1",
            ],
        );
        configure_junos_cli(
            &mut topo,
            pe1,
            &[
                "set system host-name PE1",
                "set routing-options router-id 1.1.1.1",
                "set routing-options autonomous-system 65000",
                "set interfaces lo0 unit 0 family inet address 1.1.1.1/32",
                "set interfaces ge-0/0/0 unit 0 family inet address 10.2.12.1/30",
                "set interfaces ge-0/0/0 unit 0 family mpls",
                "set interfaces ge-0/0/1 unit 0 family inet6 address 2001:db8:b1::1/64",
                "set protocols ospf area 0.0.0.0 interface ge-0/0/0.0",
                "set protocols ospf area 0.0.0.0 interface lo0.0 passive",
                "set protocols mpls interface ge-0/0/0.0",
                "set protocols mpls ipv6-tunneling",
                "set protocols ldp interface ge-0/0/0.0",
                "set protocols bgp group CORE type internal",
                "set protocols bgp group CORE local-address 1.1.1.1",
                "set protocols bgp group CORE family inet6-vpn unicast",
                "set protocols bgp group CORE neighbor 4.4.4.4",
                "set routing-instances V6VPN instance-type vrf",
                "set routing-instances V6VPN interface ge-0/0/1.0",
                "set routing-instances V6VPN route-distinguisher 65000:66",
                "set routing-instances V6VPN vrf-target target:65000:66",
            ],
        );
        configure_junos_cli(
            &mut topo,
            pe2,
            &[
                "set system host-name PE2",
                "set routing-options router-id 4.4.4.4",
                "set routing-options autonomous-system 65000",
                "set interfaces lo0 unit 0 family inet address 4.4.4.4/32",
                "set interfaces ge-0/0/0 unit 0 family inet address 10.2.34.2/30",
                "set interfaces ge-0/0/0 unit 0 family mpls",
                "set interfaces ge-0/0/1 mtu 1400",
                "set interfaces ge-0/0/1 unit 0 family inet6 address 2001:db8:b2::1/64",
                "set protocols ospf area 0.0.0.0 interface ge-0/0/0.0",
                "set protocols ospf area 0.0.0.0 interface lo0.0 passive",
                "set protocols mpls interface ge-0/0/0.0",
                "set protocols mpls ipv6-tunneling",
                "set protocols ldp interface ge-0/0/0.0",
                "set protocols bgp group CORE type internal",
                "set protocols bgp group CORE local-address 4.4.4.4",
                "set protocols bgp group CORE family inet6-vpn unicast",
                "set protocols bgp group CORE neighbor 1.1.1.1",
                "set routing-instances V6VPN instance-type vrf",
                "set routing-instances V6VPN interface ge-0/0/1.0",
                "set routing-instances V6VPN route-distinguisher 65000:67",
                "set routing-instances V6VPN vrf-target target:65000:66",
            ],
        );
        recompute_control_plane(&mut topo);

        // Verify pure-IPv4 P core (zero IPv6 addresses on P1 & P2)
        assert!(topo.devices[&p1].interfaces.values().all(|i| i.ipv6.is_empty()));
        assert!(topo.devices[&p2].interfaces.values().all(|i| i.ipv6.is_empty()));

        let mut eng = SimEngine::new();
        eng.mode = SimMode::Realtime;
        // Warm ARP/NDP caches cleanly with first ping
        let warm = eng.run_ping_v6(&mut topo, ce1, "2001:db8:b2::2".parse().unwrap(), 1);
        assert_eq!(warm.received, 1, "6VPE warm ping failed: {:?}", warm.lines);

        // Capture full Simulation Mode 6VPE trace (Push -> Swap -> PHP -> PopVrf)
        eng.trace_log.clear();
        eng.mode = SimMode::Simulation;
        let _ = eng.run_ping_v6(&mut topo, ce1, "2001:db8:b2::2".parse().unwrap(), 1);
        step_sim_to_completion(&mut eng, &mut topo, 64);

        let mut saw_6vpe_push = false;
        let mut saw_6vpe_swap = false;
        let mut saw_6vpe_php = false;
        let mut saw_6vpe_popvrf = false;

        for rec in &eng.trace_log {
            let rows = build_osi_layer_comparison(rec);
            assert!(
                rows.len() == 6
                    && rows.iter().any(|r| r.layer.contains("Layer 1"))
                    && rows.iter().any(|r| r.layer.contains("Layer 2 ("))
                    && rows.iter().any(|r| r.layer.contains("Layer 2.5"))
                    && rows.iter().any(|r| r.layer.contains("Layer 3"))
                    && rows.iter().any(|r| r.layer.contains("Layer 4"))
                    && rows.iter().any(|r| r.layer.contains("Layer 7")),
                "Inspector must render full OSI Layers 1, 2, 2.5, 3, 4, 7 on every 6VPE hop"
            );
            let l25 = rows.iter().find(|r| r.layer.contains("2.5")).unwrap();
            if rec.device_id == pe1
                && l25
                    .change_note
                    .as_deref()
                    .is_some_and(|n| n.contains("MPLS Push") && !n.contains("Explicit Null"))
                && l25.outbound.contains("S=0")
                && l25.outbound.contains("S=1")
            {
                saw_6vpe_push = true;
            }
            if rec.device_id == p1
                && l25
                    .change_note
                    .as_deref()
                    .is_some_and(|n| n.contains("MPLS Swap"))
            {
                saw_6vpe_swap = true;
            }
            if rec.device_id == p2
                && l25
                    .change_note
                    .as_deref()
                    .is_some_and(|n| n.contains("MPLS PHP"))
            {
                saw_6vpe_php = true;
            }
            if rec.device_id == pe2
                && l25
                    .change_note
                    .as_deref()
                    .is_some_and(|n| n.contains("MPLS PopVrf (Label="))
            {
                saw_6vpe_popvrf = true;
            }
        }
        assert!(saw_6vpe_push, "Inspector missed 6VPE PE1 MPLS Push [L_ldp -> L_vrf]");
        assert!(saw_6vpe_swap, "Inspector missed 6VPE P1 MPLS Swap");
        assert!(saw_6vpe_php, "Inspector missed 6VPE P2 MPLS PHP");
        assert!(saw_6vpe_popvrf, "Inspector missed 6VPE PE2 MPLS PopVrf");
        all_traces.append(&mut eng.trace_log);

        // Capture oversized 6VPE ICMPv6 Packet Too Big (Type 2 Code 0, MTU=1400) trace
        eng.mode = SimMode::Realtime;
        let ptb_vrf = eng.run_ping_v6_with_options(
            &mut topo,
            ce1,
            "2001:db8:b2::2".parse().unwrap(),
            &PingOptionsV6 {
                count: 1,
                payload_size: Some(1440),
                do_not_fragment: true,
                ..PingOptionsV6::default()
            },
        );
        assert_eq!(ptb_vrf.received, 0);
        assert!(
            ptb_vrf
                .lines
                .iter()
                .any(|l| l.contains("Packet too big (ICMPv6 type 2, code 0, MTU=1400)")),
            "6VPE CE1 must receive ICMPv6 Packet Too Big back across MPLS core: {:?}",
            ptb_vrf.lines
        );
        all_traces.extend(eng.trace_log);
    }

    // 3. Export ALL traces to `.pcap` and verify wire-format Ethernet + 0x8847 MPLS shims
    //    + 40-byte IPv6 header + valid RFC 1071 IPv6 pseudo-header ICMPv6 checksum!
    let pcap = export_traces_to_pcap(&all_traces);
    assert!(pcap.len() > 24);
    let mut off = 24usize;
    let mut saw_mpls_6pe_dual = false;
    let mut saw_mpls_6pe_explicit_null_only = false;
    let mut saw_mpls_6vpe_dual = false;
    let mut saw_mpls_6vpe_vpn_label_only = false;
    let mut saw_icmpv6_ptb_type2 = false;

    while off < pcap.len() {
        let incl_len = u32::from_le_bytes(pcap[off + 8..off + 12].try_into().unwrap()) as usize;
        off += 16;
        let frame = &pcap[off..off + incl_len];
        off += incl_len;

        let mut cursor = 12usize;
        let mut ethertype = u16::from_be_bytes([frame[cursor], frame[cursor + 1]]);
        cursor += 2;
        if ethertype == 0x8100 {
            cursor += 2;
            ethertype = u16::from_be_bytes([frame[cursor], frame[cursor + 1]]);
            cursor += 2;
        }
        let mut labels = Vec::new();
        if ethertype == 0x8847 {
            let mut bos = false;
            while !bos {
                assert!(cursor + 4 <= frame.len(), "truncated MPLS shim");
                let shim = u32::from_be_bytes(frame[cursor..cursor + 4].try_into().unwrap());
                let label = (shim >> 12) & 0x000f_ffff;
                bos = ((shim >> 8) & 1) == 1;
                labels.push((label, bos));
                cursor += 4;
            }
            // Inner packet MUST be IPv6 (version nibble == 6)
            assert_eq!(
                frame[cursor] >> 4,
                6,
                "IPv6-over-MPLS frame must have IPv6 version nibble 6 immediately after MPLS stack"
            );
            if labels.len() == 2
                && labels[0].0 >= 16
                && !labels[0].1
                && labels[1] == (2, true)
            {
                saw_mpls_6pe_dual = true;
            }
            if labels == [(2, true)] {
                saw_mpls_6pe_explicit_null_only = true;
            }
            if labels.len() == 2
                && labels[0].0 >= 16
                && !labels[0].1
                && labels[1].0 >= 16
                && labels[1].1
            {
                saw_mpls_6vpe_dual = true;
            }
            if labels.len() == 1 && labels[0].0 >= 16 && labels[0].1 {
                saw_mpls_6vpe_vpn_label_only = true;
            }
            ethertype = 0x86dd;
        }

        if ethertype == 0x86dd {
            assert!(frame.len() - cursor >= 40, "truncated IPv6 header");
            assert_eq!(frame[cursor] >> 4, 6);
            let payload_len = u16::from_be_bytes([frame[cursor + 4], frame[cursor + 5]]) as usize;
            let nh = frame[cursor + 6];
            let src_ip = &frame[cursor + 8..cursor + 24];
            let dst_ip = &frame[cursor + 24..cursor + 40];
            let l4 = &frame[cursor + 40..];
            assert_eq!(payload_len, l4.len(), "IPv6 payload_len mismatch");
            if nh == 58 {
                assert!(
                    verify_ipv6_l4_checksum_bytes(src_ip, dst_ip, 58, l4),
                    "Invalid RFC 1071 IPv6 pseudo-header ICMPv6 checksum (labels={labels:?})"
                );
                if l4[0] == 2 && l4[1] == 0 {
                    let mtu = u32::from_be_bytes(l4[4..8].try_into().unwrap());
                    assert_eq!(mtu, 1400, "ICMPv6 Packet Too Big MTU field must be 1400");
                    saw_icmpv6_ptb_type2 = true;
                }
            }
        }
    }

    assert!(saw_mpls_6pe_dual, ".pcap missing 6PE dual-label [L_ldp(S=0), 2(S=1)] IPv6 frame");
    assert!(
        saw_mpls_6pe_explicit_null_only,
        ".pcap missing 6PE PHP'd [2(S=1)] Explicit Null IPv6 frame"
    );
    assert!(saw_mpls_6vpe_dual, ".pcap missing 6VPE dual-label [L_ldp(S=0), L_vrf(S=1)] IPv6 frame");
    assert!(
        saw_mpls_6vpe_vpn_label_only,
        ".pcap missing 6VPE PHP'd [L_vrf(S=1)] VPN service label IPv6 frame"
    );
    assert!(
        saw_icmpv6_ptb_type2,
        ".pcap missing valid ICMPv6 Packet Too Big (Type 2 Code 0, MTU=1400) frame"
    );
}
