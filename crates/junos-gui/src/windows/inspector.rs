use egui::{Color32, RichText};
use junos_core::{L2Payload, L3Payload, SimMode, TcpFlags};

use crate::app_state::LabApp;

pub fn draw_packet_inspector_panel(ui: &mut egui::Ui, app: &mut LabApp) {
    ui.horizontal(|ui| {
        ui.heading("L2 / L3 Packet Inspector");
        ui.separator();

        let prev_mode = app.engine.mode;
        let mut mode = prev_mode;
        ui.selectable_value(&mut mode, SimMode::Realtime, "Realtime");
        ui.selectable_value(&mut mode, SimMode::Simulation, "Simulation (Step)");
        if mode != prev_mode {
            app.engine.mode = mode;
            if mode == SimMode::Realtime {
                app.sim_auto_play = false;
                app.engine.run_to_completion(&mut app.topology);
                if let Some(last) = app.engine.trace_log.last() {
                    app.selected_trace_id = Some(last.id);
                }
            }
        }

        if app.engine.mode == SimMode::Simulation {
            let has_pending = app.engine.has_pending_events();
            if ui
                .add_enabled(has_pending, egui::Button::new("Step Hop"))
                .clicked()
            {
                let recs = app.engine.step_simulation(&mut app.topology);
                if let Some(last) = recs.last() {
                    app.selected_trace_id = Some(last.id);
                }
            }
            let play_lbl = if app.sim_auto_play { "Pause" } else { "Play" };
            if ui
                .add_enabled(has_pending || app.sim_auto_play, egui::Button::new(play_lbl))
                .clicked()
            {
                app.sim_auto_play = !app.sim_auto_play;
                app.sim_step_accum = 0.0;
            }
            if ui
                .add_enabled(has_pending, egui::Button::new("Step All"))
                .clicked()
            {
                app.sim_auto_play = false;
                app.engine.run_to_completion(&mut app.topology);
                if let Some(last) = app.engine.trace_log.last() {
                    app.selected_trace_id = Some(last.id);
                }
            }
            let pending = app.engine.pending_count();
            if pending > 0 {
                ui.colored_label(
                    Color32::from_rgb(245, 158, 11),
                    format!("Pending: {pending}"),
                );
            }
        }
        if ui.button("Clear Trace").clicked() {
            app.sim_auto_play = false;
            app.engine.clear_traces();
            app.selected_trace_id = None;
        }
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            ui.label(format!("{} events", app.engine.trace_log.len()));
        });
    });
    ui.separator();

    ui.columns(2, |cols| {
        // Left: Next Hop Queue + Event list
        egui::ScrollArea::vertical()
            .id_salt("trace_list_scroll")
            .auto_shrink([false, false])
            .show(&mut cols[0], |ui| {
                let pending_items = app.engine.pending_preview(&app.topology);
                if !pending_items.is_empty() {
                    ui.label(
                        RichText::new(format!("Next Hop Queue ({} pending):", pending_items.len()))
                            .small()
                            .strong()
                            .color(Color32::from_rgb(245, 158, 11)),
                    );
                    for (dev_name, in_if, summary) in pending_items {
                        ui.label(
                            RichText::new(format!("  ⏳ -> {dev_name} ({in_if}): {summary}"))
                                .monospace()
                                .small()
                                .color(Color32::from_rgb(251, 191, 36)),
                        );
                    }
                    ui.separator();
                }

                if app.engine.trace_log.is_empty() {
                    ui.label(
                        RichText::new("No processed hops yet. Use 'Send PDU (Ping)', 'ping', or 'Step Hop'.")
                            .color(Color32::GRAY),
                    );
                    return;
                }
                for rec in app.engine.trace_log.iter().rev().take(100) {
                    let selected = app.selected_trace_id == Some(rec.id);
                    let status_col = if rec.dropped_reason.is_some() {
                        Color32::from_rgb(248, 113, 113)
                    } else {
                        Color32::from_rgb(52, 211, 153)
                    };
                    let label = format!(
                        "#{} [{}] {} ({}) — {}",
                        rec.frame_id,
                        rec.inbound_frame.protocol_label(),
                        rec.device_name,
                        rec.ingress_if,
                        rec.inbound_frame.summary()
                    );
                    if ui
                        .selectable_label(selected, RichText::new(label).monospace().small().color(status_col))
                        .clicked()
                    {
                        app.selected_trace_id = Some(rec.id);
                    }
                }
            });

        // Right: Inbound vs Outbound frame & L2 decisions
        egui::ScrollArea::vertical()
            .id_salt("trace_detail_scroll")
            .auto_shrink([false, false])
            .show(&mut cols[1], |ui| {
                let Some(tid) = app.selected_trace_id else {
                    ui.label(RichText::new("Select a trace event to inspect L2/L3 headers.").color(Color32::GRAY));
                    return;
                };
                let Some(rec) = app.engine.trace_log.iter().find(|r| r.id == tid) else {
                    return;
                };

                ui.label(
                    RichText::new(format!(
                        "Device: {} | Ingress: {} | Tick: {}",
                        rec.device_name, rec.ingress_if, rec.tick
                    ))
                    .strong(),
                );
                ui.label(
                    RichText::new("Inbound Frame:")
                        .strong()
                        .color(crate::theme::accent_primary(ui.visuals().dark_mode)),
                );
                render_frame_details(ui, &rec.inbound_frame);

                if !rec.decisions.is_empty() {
                    ui.add_space(4.0);
                    ui.label(RichText::new("Processing Decisions:").strong().color(Color32::from_rgb(245, 158, 11)));
                    for d in &rec.decisions {
                        ui.label(RichText::new(format!("  • {d}")).monospace().small());
                    }
                }

                if !rec.outputs.is_empty() {
                    ui.add_space(4.0);
                    ui.label(RichText::new("Outbound Frames:").strong().color(Color32::from_rgb(16, 185, 129)));
                    for (out_if, out_f) in &rec.outputs {
                        ui.label(RichText::new(format!("  -> Egress {out_if}:")).monospace().small());
                        render_frame_details(ui, out_f);
                    }
                }

                if let Some(drop) = &rec.dropped_reason {
                    ui.colored_label(Color32::from_rgb(248, 113, 113), format!("DROPPED: {drop}"));
                }
            });
    });
}

fn render_frame_details(ui: &mut egui::Ui, frame: &junos_core::EthernetFrame) {
    for (line, color) in format_frame_details_styled(frame) {
        let mut rt = RichText::new(line).monospace().small();
        if let Some(col) = color {
            rt = rt.color(col);
        }
        ui.label(rt);
    }
}

#[cfg(test)]
pub fn format_frame_details_lines(frame: &junos_core::EthernetFrame) -> Vec<String> {
    format_frame_details_styled(frame)
        .into_iter()
        .map(|(line, _)| line)
        .collect()
}

pub fn ip_protocol_name(proto: u8) -> &'static str {
    match proto {
        1 => "ICMP",
        6 => "TCP",
        17 => "UDP",
        41 => "IPv6",
        47 => "GRE",
        50 => "ESP",
        51 => "AH",
        58 => "ICMPv6",
        89 => "OSPF",
        112 => "VRRP",
        _ => "Other",
    }
}

/// Formats standard TCP header flag bits (`FIN=0x01, SYN=0x02, RST=0x04, PSH=0x08, ACK=0x10, URG=0x20`).
pub fn format_tcp_flags(flags: u8) -> String {
    let mut names = Vec::new();
    if flags & 0x02 != 0 {
        names.push("SYN");
    }
    if flags & 0x10 != 0 {
        names.push("ACK");
    }
    if flags & 0x08 != 0 {
        names.push("PSH");
    }
    if flags & 0x01 != 0 {
        names.push("FIN");
    }
    if flags & 0x04 != 0 {
        names.push("RST");
    }
    if flags & 0x20 != 0 {
        names.push("URG");
    }
    if names.is_empty() {
        "NONE".to_string()
    } else {
        names.join(",")
    }
}

fn tcp_flags_to_bits(tf: TcpFlags) -> u8 {
    let mut bits = 0u8;
    if tf.fin {
        bits |= 0x01;
    }
    if tf.syn {
        bits |= 0x02;
    }
    if tf.rst {
        bits |= 0x04;
    }
    if tf.psh {
        bits |= 0x08;
    }
    if tf.ack {
        bits |= 0x10;
    }
    if tf.urg {
        bits |= 0x20;
    }
    bits
}

fn inferred_tcp_flags(is_reply: bool, ok: bool, detail: &str) -> u8 {
    let upper = detail.to_ascii_uppercase();
    let mut bits = 0u8;
    if upper.contains("SYN") {
        bits |= 0x02;
    }
    if upper.contains("ACK") {
        bits |= 0x10;
    }
    if upper.contains("PSH") {
        bits |= 0x08;
    }
    if upper.contains("FIN") {
        bits |= 0x01;
    }
    if upper.contains("RST") {
        bits |= 0x04;
    }
    if bits != 0 {
        return bits;
    }
    if !is_reply {
        0x02 | 0x08 // SYN,PSH
    } else if ok {
        0x10 | 0x08 // ACK,PSH
    } else {
        0x04 | 0x10 // RST,ACK
    }
}

fn format_frame_details_styled(frame: &junos_core::EthernetFrame) -> Vec<(String, Option<Color32>)> {
    let mut lines = Vec::new();
    let tag_str = frame
        .vlan_tag
        .map(|t| format!("802.1Q VID={} PCP={}", t.vid, t.pcp))
        .unwrap_or_else(|| "Untagged".into());
    lines.push((
        format!(
            "    L2 EthII: {} -> {} | {tag_str} | Type=0x{:04x}",
            frame.src_mac, frame.dst_mac, frame.ethertype
        ),
        None,
    ));
    if !frame.mpls_labels.is_empty() {
        let ls: Vec<String> = frame
            .mpls_labels
            .iter()
            .map(|l| format!("{} (EXP={} TTL={} BoS={})", l.label, l.exp, l.ttl, l.bos))
            .collect();
        lines.push((
            format!("    MPLS Label Stack: [{}]", ls.join(" -> ")),
            Some(Color32::from_rgb(192, 132, 252)),
        ));
    }
    if let Some(esp) = &frame.esp {
        let outer = match (esp.outer_src, esp.outer_dst) {
            (Some(s), Some(d)) => format!(" | Outer {s} -> {d}"),
            (Some(s), None) => format!(" | Outer src={s}"),
            (None, Some(d)) => format!(" | Outer dst={d}"),
            (None, None) => String::new(),
        };
        let mut algos = Vec::new();
        if !esp.encryption.is_empty() {
            algos.push(esp.encryption.as_str());
        }
        if !esp.authentication.is_empty() {
            algos.push(esp.authentication.as_str());
        }
        let algo_str = if algos.is_empty() {
            String::new()
        } else {
            format!(" | {}", algos.join("/"))
        };
        lines.push((
            format!(
                "    ESP (IPsec Tunnel, Proto=50): SPI=0x{:08x} Seq={}{}{}",
                esp.spi, esp.seq, outer, algo_str
            ),
            Some(Color32::from_rgb(251, 191, 36)),
        ));
    }
    let len_str = frame
        .l3_data_bytes
        .map(|sz| format!(" | Len={sz}B"))
        .unwrap_or_default();
    match &frame.payload {
        L2Payload::Arp(a) => {
            lines.push((
                format!(
                    "    ARP {:?}: {} ({}) -> {} ({})",
                    a.op, a.sender_ip, a.sender_mac, a.target_ip, a.target_mac
                ),
                None,
            ));
        }
        L2Payload::Ipv4(ip) => {
            let proto_name = ip_protocol_name(ip.protocol);
            let l4 = format_l3_payload(ip.protocol, &ip.payload, frame.tcp_flags);
            let col = (ip.protocol == 50).then_some(Color32::from_rgb(251, 191, 36));
            lines.push((
                format!(
                    "    L3 IPv4: {} -> {} | TTL={} | Proto={} ({proto_name}){len_str} | {l4}",
                    ip.src_ip, ip.dst_ip, ip.ttl, ip.protocol
                ),
                col,
            ));
        }
        L2Payload::Ipv6(ip6) => {
            let nh_name = ip_protocol_name(ip6.next_header);
            let l4 = format_l3_payload(ip6.next_header, &ip6.payload, frame.tcp_flags);
            let col = (ip6.next_header == 50).then_some(Color32::from_rgb(251, 191, 36));
            lines.push((
                format!(
                    "    L3 IPv6: {} -> {} | HopLimit={} | NextHdr={} ({nh_name}){len_str} | {l4}",
                    ip6.src_ip, ip6.dst_ip, ip6.hop_limit, ip6.next_header
                ),
                col,
            ));
        }
        L2Payload::Lldp {
            chassis_name,
            port_name,
        } => {
            lines.push((format!("    LLDP: {chassis_name} ({port_name})"), None));
        }
        L2Payload::Bpdu {
            root_id,
            root_cost,
            bridge_id,
            port_id,
        } => {
            lines.push((
                format!(
                    "    RSTP BPDU: Root={root_id} Cost={root_cost} Bridge={bridge_id} Port={port_id}"
                ),
                None,
            ));
        }
        L2Payload::Eapol {
            username, success, ..
        } => {
            lines.push((
                format!("    802.1X EAPoL: user='{username}' result={success:?}"),
                None,
            ));
        }
    }
    lines
}

fn format_l3_payload(ip_proto: u8, payload: &L3Payload, tcp_flags: Option<TcpFlags>) -> String {
    if ip_proto == 50 {
        let inner = format_l3_payload_inner(payload, tcp_flags);
        return format!("ESP (IPsec Encrypted Payload, Proto=50) [inner: {inner}]");
    }
    format_l3_payload_inner(payload, tcp_flags)
}

fn format_l3_payload_inner(payload: &L3Payload, tcp_flags: Option<TcpFlags>) -> String {
    match payload {
        L3Payload::Icmp(i) => match i {
            junos_core::IcmpPacket::EchoRequest { id, seq } => {
                format!("ICMP Echo Request (id={id} seq={seq})")
            }
            junos_core::IcmpPacket::EchoReply { id, seq } => {
                format!("ICMP Echo Reply (id={id} seq={seq})")
            }
            junos_core::IcmpPacket::TimeExceeded => "ICMP Time Exceeded".into(),
            junos_core::IcmpPacket::DestUnreachable => "ICMP Dest Unreachable".into(),
        },
        L3Payload::HttpProbe {
            src_port,
            dst_port,
            is_reply,
            path,
            status_code,
        } => {
            let bits = tcp_flags
                .map(tcp_flags_to_bits)
                .unwrap_or_else(|| inferred_tcp_flags(*is_reply, *status_code < 400, ""));
            let flags = format_tcp_flags(bits);
            let seq_part = match tcp_flags {
                Some(tf) if tf.seq != 0 || tf.ack_num != 0 => {
                    format!(" seq={} ack={}", tf.seq, tf.ack_num)
                }
                _ => String::new(),
            };
            if *is_reply {
                format!("TCP {src_port}->{dst_port} [{flags}]{seq_part} HTTP {status_code}")
            } else {
                format!("TCP {src_port}->{dst_port} [{flags}]{seq_part} HTTP GET {path}")
            }
        }
        L3Payload::Dhcp(d) => {
            let mut opts = vec![format!("chaddr={}", d.client_mac)];
            if let Some(ip) = d.offered_ip {
                let mask = junos_core::Ipv4Cidr {
                    addr: ip,
                    prefix_len: d.prefix_len,
                }
                .mask();
                opts.push(format!("yiaddr={ip}/{}", d.prefix_len));
                opts.push(format!("Opt1(mask)={}", std::net::Ipv4Addr::from(mask)));
            }
            if let Some(gw) = d.gateway {
                opts.push(format!("Opt3(router)={gw}"));
            }
            if let Some(dns) = d.dns {
                opts.push(format!("Opt6(dns)={dns}"));
            }
            if let Some(srv) = d.server_ip {
                opts.push(format!("Opt54(server)={srv}"));
            }
            format!("DHCP {:?} ({})", d.op, opts.join(", "))
        }
        L3Payload::Dns(dns) => format!(
            "DNS {:?} {} (A={:?} AAAA={:?})",
            dns.op, dns.hostname, dns.ipv4, dns.ipv6
        ),
        L3Payload::Ndp {
            is_ra,
            is_rs,
            is_ns,
            is_na,
            target,
            prefix,
            mac,
        } => {
            let mac_part = mac.map(|m| format!(" lladdr={m}")).unwrap_or_default();
            if *is_rs {
                format!("ICMPv6 NDP RS (Type 133){mac_part}")
            } else if *is_ra {
                let pfx = prefix
                    .map(|p| format!(" prefix={p}"))
                    .unwrap_or_default();
                format!("ICMPv6 NDP RA (Type 134) router={target}{pfx}{mac_part}")
            } else if *is_ns {
                format!("ICMPv6 NDP NS (Type 135) who-has {target}{mac_part}")
            } else if *is_na {
                format!("ICMPv6 NDP NA (Type 136) {target} is-at{mac_part}")
            } else {
                format!(
                    "ICMPv6 NDP (rs={is_rs} ra={is_ra} ns={is_ns} na={is_na} target={target} prefix={prefix:?}{mac_part})"
                )
            }
        }
        L3Payload::Capwap { op, ap_name, ok } => {
            format!("CAPWAP {op} (AP={ap_name} ok={ok})")
        }
        L3Payload::ServiceProbe {
            proto,
            src_port,
            dst_port,
            is_reply,
            detail,
            ok,
        } => {
            let status = if *is_reply {
                if *ok { "OK" } else { "ERR" }
            } else {
                "REQ"
            };
            if !proto.is_udp() {
                let bits = tcp_flags
                    .map(tcp_flags_to_bits)
                    .unwrap_or_else(|| inferred_tcp_flags(*is_reply, *ok, detail));
                let flags = format_tcp_flags(bits);
                let seq_part = match tcp_flags {
                    Some(tf) if tf.seq != 0 || tf.ack_num != 0 => {
                        format!(" seq={} ack={}", tf.seq, tf.ack_num)
                    }
                    _ => String::new(),
                };
                format!(
                    "{} TCP {src_port}->{dst_port} [{flags}]{seq_part} {status} ({detail})",
                    proto.label()
                )
            } else {
                format!(
                    "{} UDP {src_port}->{dst_port} {status} ({detail})",
                    proto.label()
                )
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use junos_core::{
        DhcpOp, DhcpPacket, EspHeader, EthernetFrame, Ipv4Cidr, Ipv4Packet, Ipv6Cidr, Ipv6Packet,
        MacAddr, MplsLabel, ServiceProto, TcpFlags,
    };
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn test_inspector_decodes_mpls_exp_esp_ndp_ns_na_tcp_flags_and_dhcp_options() {
        let mac_a = MacAddr([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
        let mac_b = MacAddr([0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);

        // 1. MPLS EXP/TTL + IPv4 Proto=50 (ESP)
        let mut esp_frame = EthernetFrame::new(
            1,
            mac_a,
            mac_b,
            None,
            0x8847,
            L2Payload::Ipv4(Ipv4Packet {
                src_ip: Ipv4Addr::new(203, 0, 113, 1),
                dst_ip: Ipv4Addr::new(203, 0, 113, 2),
                ttl: 63,
                protocol: 50,
                payload: L3Payload::ServiceProbe {
                    proto: ServiceProto::Udp,
                    src_port: 4500,
                    dst_port: 4500,
                    is_reply: false,
                    detail: "SPI=0x1001".into(),
                    ok: true,
                },
            }),
        );
        esp_frame.mpls_labels.push(MplsLabel {
            label: 299776,
            exp: 5,
            bos: true,
            ttl: 62,
        });
        esp_frame.esp = Some(EspHeader {
            spi: 0x1001_beef,
            seq: 7,
            outer_src: Some(Ipv4Addr::new(203, 0, 113, 1)),
            outer_dst: Some(Ipv4Addr::new(203, 0, 113, 2)),
            encryption: "aes-256-cbc".into(),
            authentication: "hmac-sha-256-128".into(),
        });
        let esp_lines = format_frame_details_lines(&esp_frame).join("\n");
        assert!(esp_lines.contains("EXP=5"), "missing MPLS EXP: {esp_lines}");
        assert!(esp_lines.contains("TTL=62"), "missing MPLS TTL: {esp_lines}");
        assert!(esp_lines.contains("Proto=50 (ESP)"), "missing IP proto 50: {esp_lines}");
        assert!(esp_lines.contains("SPI=0x1001beef"), "missing ESP SPI: {esp_lines}");
        assert!(esp_lines.contains("Seq=7"), "missing ESP Seq: {esp_lines}");
        assert!(
            esp_lines.contains("aes-256-cbc/hmac-sha-256-128"),
            "missing ESP algorithms: {esp_lines}"
        );
        assert!(esp_lines.contains("ESP (IPsec Encrypted Payload"), "missing ESP decode: {esp_lines}");

        // 2. NDP NS and NA
        let ns_frame = EthernetFrame::new(
            2,
            mac_a,
            mac_b,
            None,
            0x86dd,
            L2Payload::Ipv6(Ipv6Packet {
                src_ip: "2001:db8:1::10".parse::<Ipv6Addr>().unwrap(),
                dst_ip: "ff02::1:ff00:1".parse::<Ipv6Addr>().unwrap(),
                hop_limit: 255,
                next_header: 58,
                payload: L3Payload::Ndp {
                    is_ra: false,
                    is_rs: false,
                    is_ns: true,
                    is_na: false,
                    target: "2001:db8:1::1".parse::<Ipv6Addr>().unwrap(),
                    prefix: None,
                    mac: Some(mac_a),
                },
            }),
        );
        let ns_lines = format_frame_details_lines(&ns_frame).join("\n");
        assert!(ns_lines.contains("NextHdr=58 (ICMPv6)"), "{ns_lines}");
        assert!(ns_lines.contains("NDP NS (Type 135) who-has 2001:db8:1::1"), "{ns_lines}");
        assert!(ns_lines.contains(&mac_a.to_string()), "{ns_lines}");

        let na_frame = EthernetFrame::new(
            3,
            mac_b,
            mac_a,
            None,
            0x86dd,
            L2Payload::Ipv6(Ipv6Packet {
                src_ip: "2001:db8:1::1".parse::<Ipv6Addr>().unwrap(),
                dst_ip: "2001:db8:1::10".parse::<Ipv6Addr>().unwrap(),
                hop_limit: 255,
                next_header: 58,
                payload: L3Payload::Ndp {
                    is_ra: false,
                    is_rs: false,
                    is_ns: false,
                    is_na: true,
                    target: "2001:db8:1::1".parse::<Ipv6Addr>().unwrap(),
                    prefix: Some("2001:db8:1::/64".parse::<Ipv6Cidr>().unwrap()),
                    mac: Some(mac_b),
                },
            }),
        );
        let na_lines = format_frame_details_lines(&na_frame).join("\n");
        assert!(na_lines.contains("NDP NA (Type 136) 2001:db8:1::1 is-at"), "{na_lines}");
        assert!(na_lines.contains(&mac_b.to_string()), "{na_lines}");

        // 3. TCP flags decoding on HTTP & SSH (direct frame.tcp_flags + None fallback)
        assert_eq!(format_tcp_flags(0x02 | 0x10), "SYN,ACK");
        assert_eq!(format_tcp_flags(0x04 | 0x10), "ACK,RST");
        let mut http_frame = EthernetFrame::new(
            4,
            mac_a,
            mac_b,
            None,
            0x0800,
            L2Payload::Ipv4(Ipv4Packet {
                src_ip: Ipv4Addr::new(10, 0, 1, 10),
                dst_ip: Ipv4Addr::new(10, 0, 2, 100),
                ttl: 64,
                protocol: 6,
                payload: L3Payload::HttpProbe {
                    src_port: 54321,
                    dst_port: 443,
                    is_reply: false,
                    path: "/".into(),
                    status_code: 0,
                },
            }),
        );
        let http_lines = format_frame_details_lines(&http_frame).join("\n");
        assert!(http_lines.contains("Proto=6 (TCP)"), "{http_lines}");
        assert!(http_lines.contains("[SYN]"), "{http_lines}");
        http_frame.tcp_flags = Some(TcpFlags {
            syn: true,
            ack: true,
            psh: true,
            seq: 100,
            ack_num: 200,
            ..TcpFlags::default()
        });
        let http_explicit = format_frame_details_lines(&http_frame).join("\n");
        assert!(
            http_explicit.contains("[SYN,ACK,PSH] seq=100 ack=200"),
            "{http_explicit}"
        );
        http_frame.tcp_flags = None;
        let http_fallback = format_frame_details_lines(&http_frame).join("\n");
        assert!(http_fallback.contains("[SYN,PSH]"), "{http_fallback}");

        // 4. DHCP options (Opt1 mask, Opt3 router, Opt6 dns, Opt54 server)
        let dhcp_frame = EthernetFrame::new(
            5,
            mac_b,
            mac_a,
            None,
            0x0800,
            L2Payload::Ipv4(Ipv4Packet {
                src_ip: Ipv4Addr::new(192, 168, 50, 1),
                dst_ip: Ipv4Addr::new(192, 168, 50, 100),
                ttl: 64,
                protocol: 17,
                payload: L3Payload::Dhcp(DhcpPacket {
                    op: DhcpOp::Offer,
                    client_mac: mac_a,
                    offered_ip: Some(Ipv4Addr::new(192, 168, 50, 100)),
                    prefix_len: 24,
                    gateway: Some(Ipv4Addr::new(192, 168, 50, 1)),
                    dns: Some(Ipv4Addr::new(8, 8, 8, 8)),
                    server_ip: Some(Ipv4Addr::new(192, 168, 50, 1)),
                }),
            }),
        );
        let dhcp_lines = format_frame_details_lines(&dhcp_frame).join("\n");
        assert!(dhcp_lines.contains("Proto=17 (UDP)"), "{dhcp_lines}");
        assert!(dhcp_lines.contains("yiaddr=192.168.50.100/24"), "{dhcp_lines}");
        assert!(dhcp_lines.contains("Opt1(mask)=255.255.255.0"), "{dhcp_lines}");
        assert!(dhcp_lines.contains("Opt3(router)=192.168.50.1"), "{dhcp_lines}");
        assert!(dhcp_lines.contains("Opt6(dns)=8.8.8.8"), "{dhcp_lines}");
        assert!(dhcp_lines.contains("Opt54(server)=192.168.50.1"), "{dhcp_lines}");
        let _ = Ipv4Cidr::new(Ipv4Addr::new(192, 168, 50, 1), 24).unwrap();
    }
}
