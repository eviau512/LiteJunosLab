use egui::{Color32, RichText};
use junos_core::{L2Payload, L3Payload, SimMode};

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
    let tag_str = frame
        .vlan_tag
        .map(|t| format!("802.1Q VID={} PCP={}", t.vid, t.pcp))
        .unwrap_or_else(|| "Untagged".into());
    ui.label(
        RichText::new(format!(
            "    L2 EthII: {} -> {} | {tag_str} | Type=0x{:04x}",
            frame.src_mac, frame.dst_mac, frame.ethertype
        ))
        .monospace()
        .small(),
    );
    if !frame.mpls_labels.is_empty() {
        let ls: Vec<String> = frame
            .mpls_labels
            .iter()
            .map(|l| format!("{} (TTL={} BoS={})", l.label, l.ttl, l.bos))
            .collect();
        ui.label(
            RichText::new(format!("    MPLS Label Stack: [{}]", ls.join(" -> ")))
                .monospace()
                .small()
                .color(Color32::from_rgb(192, 132, 252)),
        );
    }
    match &frame.payload {
        L2Payload::Arp(a) => {
            ui.label(
                RichText::new(format!(
                    "    ARP {:?}: {} ({}) -> {} ({})",
                    a.op, a.sender_ip, a.sender_mac, a.target_ip, a.target_mac
                ))
                .monospace()
                .small(),
            );
        }
        L2Payload::Ipv4(ip) => {
            let l4 = format_l3_payload(&ip.payload);
            ui.label(
                RichText::new(format!(
                    "    L3 IPv4: {} -> {} | TTL={} | {l4}",
                    ip.src_ip, ip.dst_ip, ip.ttl
                ))
                .monospace()
                .small(),
            );
        }
        L2Payload::Ipv6(ip6) => {
            let l4 = format_l3_payload(&ip6.payload);
            ui.label(
                RichText::new(format!(
                    "    L3 IPv6: {} -> {} | HopLimit={} | {l4}",
                    ip6.src_ip, ip6.dst_ip, ip6.hop_limit
                ))
                .monospace()
                .small(),
            );
        }
        L2Payload::Lldp {
            chassis_name,
            port_name,
        } => {
            ui.label(
                RichText::new(format!("    LLDP: {chassis_name} ({port_name})"))
                    .monospace()
                    .small(),
            );
        }
        L2Payload::Bpdu {
            root_id,
            root_cost,
            bridge_id,
            port_id,
        } => {
            ui.label(
                RichText::new(format!(
                    "    RSTP BPDU: Root={root_id} Cost={root_cost} Bridge={bridge_id} Port={port_id}"
                ))
                .monospace()
                .small(),
            );
        }
        L2Payload::Eapol {
            username, success, ..
        } => {
            ui.label(
                RichText::new(format!(
                    "    802.1X EAPoL: user='{username}' result={success:?}"
                ))
                .monospace()
                .small(),
            );
        }
    }
}

fn format_l3_payload(payload: &L3Payload) -> String {
    match payload {
        L3Payload::Icmp(i) => format!("ICMP {i:?}"),
        L3Payload::HttpProbe {
            src_port,
            dst_port,
            is_reply,
            path,
            status_code,
        } => {
            if *is_reply {
                format!("TCP {src_port}->{dst_port} HTTP {status_code}")
            } else {
                format!("TCP {src_port}->{dst_port} HTTP GET {path}")
            }
        }
        L3Payload::Dhcp(d) => format!("DHCP {:?} (mac={} ip={:?})", d.op, d.client_mac, d.offered_ip),
        L3Payload::Dns(dns) => format!(
            "DNS {:?} {} (A={:?} AAAA={:?})",
            dns.op, dns.hostname, dns.ipv4, dns.ipv6
        ),
        L3Payload::Ndp {
            is_ra,
            is_rs,
            target,
            prefix,
            ..
        } => format!("ICMPv6 NDP (rs={is_rs} ra={is_ra} target={target} prefix={prefix:?})"),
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
        } => format!(
            "{} {src_port}->{dst_port} {} ({detail})",
            proto.label(),
            if *is_reply {
                if *ok { "OK" } else { "ERR" }
            } else {
                "REQ"
            }
        ),
    }
}
