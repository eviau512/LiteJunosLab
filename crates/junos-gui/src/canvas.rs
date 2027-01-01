use egui::{Color32, Pos2, Rect, RichText, Sense, Stroke, StrokeKind, Vec2};
use junos_core::{
    DeviceId, DeviceKind, EthernetFrame, InFlightPacket, L2Payload, LinkId, PacketTraceRecord,
    SimMode, StpState, SwitchOsMode, Topology,
};

use crate::app_state::{CanvasTool, LabApp, PaletteItem, PendingLinkStart, PortPickerState};

/// Screen-space geometry & metadata for an animated in-flight packet envelope badge.
#[derive(Debug, Clone)]
pub struct EnvelopeVisual {
    pub anim_index: usize,
    pub frame_id: u64,
    pub from_dev: DeviceId,
    pub to_dev: DeviceId,
    pub center: Pos2,
    pub rect: Rect,
    pub label: String,
    pub tooltip_endpoints: String,
    pub color: Color32,
}

pub fn format_envelope_badge(frame: &EthernetFrame) -> String {
    let mut tag = if let Some(v) = frame.vlan_tag {
        format!("{}·V{}", frame.protocol_label(), v.vid)
    } else {
        frame.protocol_label().to_string()
    };
    if !frame.mpls_labels.is_empty() {
        let ls: Vec<String> = frame
            .mpls_labels
            .iter()
            .map(|l| l.label.to_string())
            .collect();
        tag.push_str(&format!("·L={}", ls.join(",")));
    }
    if frame.esp.is_some() && !tag.starts_with("ESP") {
        tag.push_str("·ESP");
    }
    tag
}

pub fn format_envelope_endpoints(frame: &EthernetFrame) -> String {
    match &frame.payload {
        L2Payload::Ipv4(ip) => format!("{} -> {} (TTL={})", ip.src_ip, ip.dst_ip, ip.ttl),
        L2Payload::Ipv6(ip6) => format!("{} -> {} (HL={})", ip6.src_ip, ip6.dst_ip, ip6.hop_limit),
        L2Payload::Arp(arp) => format!("{} -> {} (ARP {:?})", arp.sender_ip, arp.target_ip, arp.op),
        L2Payload::Lldp {
            chassis_name,
            port_name,
        } => format!("LLDP {chassis_name} ({port_name})"),
        L2Payload::Bpdu { root_id, .. } => format!("RSTP BPDU Root={root_id}"),
        L2Payload::Eapol { username, .. } => format!("802.1X EAPoL ({username})"),
    }
}

pub fn envelope_badge_color(frame: &EthernetFrame) -> Color32 {
    if frame.esp.is_some() {
        return Color32::from_rgb(234, 179, 8);
    }
    match frame.protocol_label() {
        "ARP" | "NDP" => Color32::from_rgb(245, 158, 11),
        "ICMP" | "ICMPv6" => Color32::from_rgb(16, 185, 129),
        "HTTP" | "DNS" | "DHCP" => Color32::from_rgb(56, 189, 248),
        "ESP" => Color32::from_rgb(234, 179, 8),
        _ => Color32::from_rgb(168, 85, 247),
    }
}

/// Computes the unit normal vector perpendicular to the canonical link axis (`min_id -> max_id`)
/// and the screen-space parallel-link shift (`slot * 14.0 * zoom`) for `link_id`.
fn parallel_link_normal_and_shift(
    topo: &Topology,
    link_id: LinkId,
    raw_a: Pos2,
    raw_b: Pos2,
    a_id: DeviceId,
    b_id: DeviceId,
    zoom: f32,
) -> (Vec2, Vec2) {
    let (base_a, base_b) = if a_id.0 <= b_id.0 {
        (raw_a, raw_b)
    } else {
        (raw_b, raw_a)
    };
    let delta = base_b - base_a;
    let perp = if delta.length() > 1.0 {
        let dir_ab = delta.normalized();
        Vec2::new(-dir_ab.y, dir_ab.x)
    } else {
        Vec2::new(0.0, 1.0)
    };

    let key = (a_id.0.min(b_id.0), a_id.0.max(b_id.0));
    let mut total_parallel = 0usize;
    let mut idx_parallel: Option<usize> = None;
    for (&lid, link) in &topo.links {
        let lk = (link.a_dev.0.min(link.b_dev.0), link.a_dev.0.max(link.b_dev.0));
        if lk == key {
            if lid == link_id {
                idx_parallel = Some(total_parallel);
            }
            total_parallel += 1;
        }
    }

    let shift = if total_parallel > 1 && delta.length() > 1.0 {
        if let Some(idx) = idx_parallel {
            let slot = idx as f32 - (total_parallel as f32 - 1.0) * 0.5;
            perp * (slot * 14.0 * zoom)
        } else {
            Vec2::ZERO
        }
    } else {
        Vec2::ZERO
    };
    (perp, shift)
}

/// Computes the screen-space bounding box of an in-flight packet envelope using the exact
/// canvas projection, parallel-link normal offset, and simulation parking logic.
#[allow(clippy::too_many_arguments)]
pub fn compute_envelope_rect(
    topo: &Topology,
    anim: &InFlightPacket,
    canvas_rect: Rect,
    pan: Vec2,
    zoom: f32,
    is_sim: bool,
    badge_size: Vec2,
    stack_slot: usize,
    stack_total: usize,
) -> Option<Rect> {
    let a = topo.devices.get(&anim.from_dev)?;
    let b = topo.devices.get(&anim.to_dev)?;
    let to_screen = |world: [f32; 2]| -> Pos2 {
        Pos2::new(
            canvas_rect.left() + pan.x + world[0] * zoom,
            canvas_rect.top() + pan.y + world[1] * zoom,
        )
    };
    let raw_p1 = to_screen(a.pos);
    let raw_p2 = to_screen(b.pos);
    let (perp, link_shift) = parallel_link_normal_and_shift(
        topo,
        anim.link_id,
        raw_p1,
        raw_p2,
        anim.from_dev,
        anim.to_dev,
        zoom,
    );
    let p1 = raw_p1 + link_shift;
    let p2 = raw_p2 + link_shift;

    let t = if is_sim {
        // Park visibly just before destination node when progress == 1.0
        anim.progress.clamp(0.0, 1.0) * 0.78 + 0.11
    } else {
        anim.progress.clamp(0.0, 1.0)
    };
    let mut center = p1.lerp(p2, t);
    if stack_total > 1 {
        let step = (badge_size.y + 8.0).max(20.0);
        let offset = (stack_slot as f32 - (stack_total as f32 - 1.0) * 0.5) * step;
        center += perp * offset;
    }
    Some(
        egui::Align2::CENTER_CENTER
            .anchor_size(center, badge_size)
            .expand2(egui::vec2(6.0, 3.0)),
    )
}

/// Pure hit-test helper: returns the index of the topmost in-flight envelope containing `pointer_pos`.
pub fn hit_test_envelope(envelopes: &[EnvelopeVisual], pointer_pos: Pos2) -> Option<usize> {
    envelopes
        .iter()
        .rev()
        .find(|env| env.rect.contains(pointer_pos))
        .map(|env| env.anim_index)
}

/// Returns true when the given in-flight canvas envelope matches the currently focused
/// Packet Inspector selection (either hop-0 in-flight frame or a trace record's inbound/forwarded frame).
pub fn is_envelope_focused(
    anim: &InFlightPacket,
    selected_inflight: Option<&InFlightPacket>,
    selected_trace_id: Option<u64>,
    trace_log: &[PacketTraceRecord],
) -> bool {
    selected_inflight.is_some_and(|sel| sel.frame.id == anim.frame.id)
        || selected_trace_id.is_some_and(|tid| {
            trace_log.iter().any(|r| {
                r.id == tid
                    && (r.frame_id == anim.frame.id
                        || r.outputs.iter().any(|(_, f)| f.id == anim.frame.id))
            })
        })
}

/// Resolves the best matching `PacketTraceRecord::id` in `trace_log` for an in-flight packet.
pub fn resolve_trace_id_for_inflight(
    trace_log: &[PacketTraceRecord],
    anim: &InFlightPacket,
) -> Option<u64> {
    // 1. Prefer the trace record on `anim.from_dev` that emitted this exact frame_id
    if let Some(rec) = trace_log.iter().rev().find(|r| {
        r.device_id == anim.from_dev
            && (r.frame_id == anim.frame.id
                || r.outputs.iter().any(|(_, out_f)| out_f.id == anim.frame.id))
    }) {
        return Some(rec.id);
    }
    // 2. Fall back to the most recent trace record carrying this frame_id (inbound or forwarded output)
    trace_log
        .iter()
        .rev()
        .find(|r| {
            r.frame_id == anim.frame.id
                || r.outputs.iter().any(|(_, out_f)| out_f.id == anim.frame.id)
        })
        .map(|r| r.id)
}

pub fn draw_canvas(ui: &mut egui::Ui, app: &mut LabApp) {
    let available = ui.available_rect_before_wrap();
    let (response, painter) = ui.allocate_painter(available.size(), Sense::click_and_drag());
    let rect = response.rect;
    app.last_canvas_size = rect.size();

    let dark_mode = ui.visuals().dark_mode;
    let accent = crate::theme::accent_primary(dark_mode);
    let accent_soft = crate::theme::accent_fill(dark_mode);

    // Background & subtle dot grid
    painter.rect_filled(rect, 0.0, ui.visuals().extreme_bg_color);
    draw_dot_grid(&painter, rect, app.pan, app.zoom, dark_mode);

    // Handle pan (middle-drag or background drag in Select mode) & zoom
    if response.hovered() {
        let scroll = ui.input(|i| i.raw_scroll_delta.y);
        if scroll.abs() > 0.1 {
            let factor = (scroll * 0.0015).exp();
            app.zoom = (app.zoom * factor).clamp(0.4, 2.2);
        }
    }
    if response.dragged_by(egui::PointerButton::Middle)
        || (response.dragged_by(egui::PointerButton::Primary) && app.dragging_device.is_none())
    {
        app.pan += response.drag_delta();
    }

    let pan = app.pan;
    let zoom = app.zoom;
    let to_screen = |world: [f32; 2]| -> Pos2 {
        Pos2::new(
            rect.left() + pan.x + world[0] * zoom,
            rect.top() + pan.y + world[1] * zoom,
        )
    };
    let to_world = |screen: Pos2| -> [f32; 2] {
        [
            (screen.x - rect.left() - pan.x) / zoom,
            (screen.y - rect.top() - pan.y) / zoom,
        ]
    };

    // Draw wireless associations (dashed cyan arc between AP and wireless PCs)
    for dev in app.topology.devices.values() {
        if let Some(host) = &dev.host {
            if let Some(ap_id) = host.wlan_connected_ap {
                if let Some(ap_dev) = app.topology.devices.get(&ap_id) {
                    let p1 = to_screen(ap_dev.pos);
                    let p2 = to_screen(dev.pos);
                    painter.line_segment(
                        [p1, p2],
                        Stroke::new(1.5, Color32::from_rgba_unmultiplied(45, 212, 191, 140)),
                    );
                    let mid = p1.lerp(p2, 0.5);
                    if let Some(ssid) = &host.wlan_ssid {
                        painter.text(
                            mid - egui::vec2(0.0, 10.0),
                            egui::Align2::CENTER_CENTER,
                            format!("Wi-Fi: {ssid}"),
                            egui::FontId::proportional(10.0),
                            Color32::from_rgb(94, 234, 212),
                        );
                    }
                }
            }
        }
    }

    // Draw wired links (offsetting parallel links between the same pair of devices)
    let mut clicked_link: Option<LinkId> = None;
    let mut hovered_link: Option<LinkId> = None;
    let hover_pos = ui.input(|i| i.pointer.hover_pos());
    let mut port_labels: Vec<(Pos2, egui::Align2, String)> = Vec::new();
    let link_ids: Vec<LinkId> = app.topology.links.keys().copied().collect();
    let mut pair_totals: std::collections::BTreeMap<(u64, u64), usize> =
        std::collections::BTreeMap::new();
    for lid in &link_ids {
        let link = &app.topology.links[lid];
        let key = (link.a_dev.0.min(link.b_dev.0), link.a_dev.0.max(link.b_dev.0));
        *pair_totals.entry(key).or_insert(0) += 1;
    }
    let mut pair_seen: std::collections::BTreeMap<(u64, u64), usize> =
        std::collections::BTreeMap::new();

    for lid in link_ids {
        let link = &app.topology.links[&lid];
        let (Some(a), Some(b)) = (
            app.topology.devices.get(&link.a_dev),
            app.topology.devices.get(&link.b_dev),
        ) else {
            continue;
        };
        let raw_p1 = to_screen(a.pos);
        let raw_p2 = to_screen(b.pos);
        let key = (link.a_dev.0.min(link.b_dev.0), link.a_dev.0.max(link.b_dev.0));
        let total_parallel = pair_totals.get(&key).copied().unwrap_or(1);
        let idx_parallel = {
            let entry = pair_seen.entry(key).or_insert(0);
            let cur = *entry;
            *entry += 1;
            cur
        };
        let shift_vec = if total_parallel > 1 && (raw_p2 - raw_p1).length() > 1.0 {
            let (base_a, base_b) = if a.id.0 <= b.id.0 {
                (raw_p1, raw_p2)
            } else {
                (raw_p2, raw_p1)
            };
            let dir_ab = (base_b - base_a).normalized();
            let perp = Vec2::new(-dir_ab.y, dir_ab.x);
            let slot = idx_parallel as f32 - (total_parallel as f32 - 1.0) * 0.5;
            perp * (slot * 14.0 * app.zoom)
        } else {
            Vec2::ZERO
        };
        let p1 = raw_p1 + shift_vec;
        let p2 = raw_p2 + shift_vec;
        let is_selected = app.selected_link == Some(lid);

        let line_color = if is_selected {
            accent
        } else if link.up {
            if dark_mode {
                Color32::from_rgb(78, 118, 128)
            } else {
                Color32::from_rgb(96, 136, 144)
            }
        } else {
            Color32::from_rgb(239, 68, 68)
        };
        painter.line_segment([p1, p2], Stroke::new(if is_selected { 3.0 } else { 2.0 }, line_color));

        // Endpoint LEDs, STP FWD/BLK indicators & interface label positions
        let delta = p2 - p1;
        let dist = delta.length();
        if dist > 1.0 {
            let dir = delta / dist;
            let led_offset = (38.0 * app.zoom).min(dist * 0.28);
            let led_a = p1 + dir * led_offset;
            let led_b = p2 - dir * led_offset;
            let a_blk = a
                .stp_ports
                .get(&link.a_if)
                .is_some_and(|s| s.state == StpState::Blocking);
            let b_blk = b
                .stp_ports
                .get(&link.b_if)
                .is_some_and(|s| s.state == StpState::Blocking);
            let led_a_col = if !link.up {
                Color32::from_rgb(239, 68, 68)
            } else if a_blk {
                Color32::from_rgb(245, 158, 11)
            } else {
                Color32::from_rgb(16, 185, 129)
            };
            let led_b_col = if !link.up {
                Color32::from_rgb(239, 68, 68)
            } else if b_blk {
                Color32::from_rgb(245, 158, 11)
            } else {
                Color32::from_rgb(16, 185, 129)
            };
            painter.circle_filled(led_a, 4.0 * app.zoom, led_a_col);
            painter.circle_filled(led_b, 4.0 * app.zoom, led_b_col);

            if app.zoom >= 0.75 {
                let mut perp = Vec2::new(-dir.y, dir.x);
                if perp.y > 0.0 {
                    perp = -perp;
                }
                let label_offset = (52.0 * app.zoom).min(dist * 0.34);
                let perp_offset = perp * (12.0 * app.zoom);

                let align_a = if dir.x > 0.3 {
                    egui::Align2::LEFT_CENTER
                } else if dir.x < -0.3 {
                    egui::Align2::RIGHT_CENTER
                } else {
                    egui::Align2::CENTER_CENTER
                };
                let align_b = if -dir.x > 0.3 {
                    egui::Align2::LEFT_CENTER
                } else if -dir.x < -0.3 {
                    egui::Align2::RIGHT_CENTER
                } else {
                    egui::Align2::CENTER_CENTER
                };

                let a_stp_tag = a
                    .stp_ports
                    .get(&link.a_if)
                    .map(|s| format!(" [{}]", s.state.label()))
                    .unwrap_or_default();
                let b_stp_tag = b
                    .stp_ports
                    .get(&link.b_if)
                    .map(|s| format!(" [{}]", s.state.label()))
                    .unwrap_or_default();
                port_labels.push((
                    p1 + dir * label_offset + perp_offset,
                    align_a,
                    format!("{}{a_stp_tag}", link.a_if),
                ));
                port_labels.push((
                    p2 - dir * label_offset + perp_offset,
                    align_b,
                    format!("{}{b_stp_tag}", link.b_if),
                ));
            }
        }

        // Hit-test link click & hover
        if let Some(hp) = hover_pos {
            if rect.contains(hp) && dist_to_segment(hp, p1, p2) < 8.0 {
                hovered_link = Some(lid);
            }
        }
        if response.clicked() {
            if let Some(pointer) = response.interact_pointer_pos() {
                if dist_to_segment(pointer, p1, p2) < 7.0 {
                    clicked_link = Some(lid);
                }
            }
        }
    }

    if let Some(hlid) = hovered_link {
        if let Some(link) = app.topology.links.get(&hlid) {
            if let (Some(a), Some(b)) = (
                app.topology.devices.get(&link.a_dev),
                app.topology.devices.get(&link.b_dev),
            ) {
                let st = if link.up { "UP" } else { "DOWN" };
                let a_lag = a.lag_members.get(&link.a_if).map(|ae| format!(" ({ae})")).unwrap_or_default();
                let b_lag = b.lag_members.get(&link.b_if).map(|ae| format!(" ({ae})")).unwrap_or_default();
                let a_stp = a
                    .stp_ports
                    .get(&link.a_if)
                    .map(|s| format!(" {}/{}", s.role.label(), s.state.label()))
                    .unwrap_or_default();
                let b_stp = b
                    .stp_ports
                    .get(&link.b_if)
                    .map(|s| format!(" {}/{}", s.role.label(), s.state.label()))
                    .unwrap_or_default();
                egui::show_tooltip_at_pointer(
                    ui.ctx(),
                    ui.layer_id(),
                    egui::Id::new("link_hover_tip"),
                    |ui| {
                        ui.label(format!(
                            "{}: {}{a_lag}{a_stp} <-> {}: {}{b_lag}{b_stp}",
                            a.name, link.a_if, b.name, link.b_if
                        ));
                        ui.label(format!("Link Status: {st}"));
                    },
                );
            }
        }
    }

    if let Some(lid) = clicked_link {
        app.selected_link = Some(lid);
        app.selected_device = None;
    }

    // Draw pending cable preview line
    if let Some(pending) = &app.pending_link {
        if let Some(src_dev) = app.topology.devices.get(&pending.dev_id) {
            if let Some(pointer) = ui.ctx().pointer_latest_pos() {
                painter.line_segment(
                    [to_screen(src_dev.pos), pointer],
                    Stroke::new(2.0, accent),
                );
            }
        }
    }

    // Draw devices
    let dev_ids: Vec<DeviceId> = app.topology.devices.keys().copied().collect();
    let icon_size = 48.0 * app.zoom;

    for did in dev_ids {
        let dev = app.topology.devices[&did].clone();
        let center = to_screen(dev.pos);
        let node_rect = Rect::from_center_size(center, Vec2::splat(icon_size + 14.0));
        let dev_resp = ui.interact(
            node_rect,
            ui.id().with(("dev", did.0)),
            Sense::click_and_drag(),
        );

        let is_selected = app.selected_device == Some(did);
        if is_selected {
            painter.rect(
                node_rect.expand(4.0),
                12.0,
                accent_soft,
                Stroke::new(1.8, accent),
                StrokeKind::Outside,
            );
        } else if dev_resp.hovered() {
            painter.rect(
                node_rect.expand(3.0),
                12.0,
                Color32::from_rgba_unmultiplied(148, 163, 184, 20),
                Stroke::new(1.0, Color32::from_rgb(78, 118, 128)),
                StrokeKind::Outside,
            );
        }

        let img_rect = Rect::from_center_size(center, Vec2::splat(icon_size));
        let tex = app.icons.for_device_with_mode(dev.kind, dev.os_mode);
        painter.image(
            tex.id(),
            img_rect,
            Rect::from_min_max(Pos2::ZERO, Pos2::new(1.0, 1.0)),
            Color32::WHITE,
        );

        // Device label + SKU/OS badge
        let subtitle = if dev.kind.is_switch() {
            match dev.os_mode {
                SwitchOsMode::Els => "ELS",
                SwitchOsMode::Legacy => "Legacy",
            }
        } else {
            dev.kind.sku_name()
        };
        painter.text(
            Pos2::new(center.x, node_rect.bottom() + 9.0),
            egui::Align2::CENTER_CENTER,
            &dev.name,
            egui::FontId::proportional(12.5),
            ui.visuals().strong_text_color(),
        );
        painter.text(
            Pos2::new(center.x, node_rect.bottom() + 23.0),
            egui::Align2::CENTER_CENTER,
            subtitle,
            egui::FontId::proportional(10.0),
            if dark_mode {
                Color32::from_rgb(138, 174, 180)
            } else {
                Color32::from_rgb(71, 104, 110)
            },
        );

        // Dragging in Select mode
        if app.tool == CanvasTool::Select {
            if dev_resp.drag_started_by(egui::PointerButton::Primary) {
                app.push_undo_snapshot_labeled(format!("Move {}", dev.name));
                app.dragging_device = Some(did);
                app.selected_device = Some(did);
                app.selected_link = None;
            }
            if dev_resp.dragged_by(egui::PointerButton::Primary) && app.dragging_device == Some(did)
            {
                if let Some(dmut) = app.topology.devices.get_mut(&did) {
                    let delta = dev_resp.drag_delta() / app.zoom;
                    dmut.pos[0] += delta.x;
                    dmut.pos[1] += delta.y;
                }
            }
            if dev_resp.drag_stopped() && app.dragging_device == Some(did) {
                app.dragging_device = None;
            }
        }

        if dev_resp.clicked() {
            app.selected_device = Some(did);
            app.selected_link = None;
            if app.tool == CanvasTool::ConnectCable {
                let is_source = app.pending_link.is_none();
                app.port_picker = Some(PortPickerState {
                    dev_id: did,
                    screen_pos: center + egui::vec2(24.0, 0.0),
                    is_source,
                });
            } else if app.tool == CanvasTool::SendPdu {
                if let Some(src_id) = app.pdu_source.take() {
                    match app.engine.start_quick_ping_pdu(&mut app.topology, src_id, did) {
                        Ok(msg) => {
                            app.status_banner = msg;
                            if app.engine.mode == SimMode::Realtime {
                                if let Some(last) = app.engine.trace_log.last() {
                                    app.selected_trace_id = Some(last.id);
                                }
                            }
                        }
                        Err(e) => {
                            app.status_banner = format!("PDU error: {e}");
                        }
                    }
                } else {
                    app.pdu_source = Some(did);
                    app.status_banner = format!(
                        "PDU Source: {} — now click a destination device to send ICMP Ping PDU",
                        dev.name
                    );
                }
            }
        }

        if dev_resp.double_clicked() {
            app.open_device_console(did);
        }

        dev_resp.context_menu(|ui| {
            if dev.kind.is_junos() && ui.button("Open Junos CLI").clicked() {
                app.open_device_console(did);
                ui.close_menu();
            }
            if dev.kind == DeviceKind::Pc && ui.button("Open PC Desktop").clicked() {
                app.open_device_console(did);
                ui.close_menu();
            }
            if dev.kind.is_switch() {
                let next_mode = match dev.os_mode {
                    SwitchOsMode::Els => SwitchOsMode::Legacy,
                    SwitchOsMode::Legacy => SwitchOsMode::Els,
                };
                if ui
                    .button(format!("Switch OS to {}", next_mode.label()))
                    .clicked()
                {
                    app.toggle_switch_os_mode(did, next_mode);
                    ui.close_menu();
                }
            }
            ui.separator();
            if ui.button("Delete Device").clicked() {
                app.delete_device(did);
                ui.close_menu();
            }
        });
    }

    // Draw port labels AFTER all devices so device icons never obscure interface names
    let pill_bg = Color32::from_rgba_unmultiplied(
        ui.visuals().extreme_bg_color.r(),
        ui.visuals().extreme_bg_color.g(),
        ui.visuals().extreme_bg_color.b(),
        215,
    );
    let label_font = egui::FontId::monospace(10.0);
    let label_color = ui.visuals().text_color();
    for (pos, align, text) in port_labels {
        let galley = ui.fonts(|f| f.layout_no_wrap(text, label_font.clone(), label_color));
        let rect = align.anchor_size(pos, galley.size());
        painter.rect_filled(rect.expand2(egui::vec2(4.0, 1.5)), 4.0, pill_bg);
        painter.galley(rect.min, galley, label_color);
    }

    // Draw animated in-flight packet envelopes (clickable to inspect in Packet Inspector!)
    let mut clicked_envelope = false;
    if !app.engine.active_animations.is_empty() {
        let dt = ui.input(|i| i.unstable_dt).min(0.05);
        let speed = app.sim_speed.clamp(0.2, 3.0);
        let is_sim = app.engine.mode == SimMode::Simulation;
        let mut still_moving = false;
        let env_font = egui::FontId::monospace(9.5);

        // Count simultaneous envelopes per link_id so badges on the same cable stack cleanly
        // along the link normal while parallel LAG links already separate via `link_shift`.
        let mut env_link_totals: std::collections::BTreeMap<LinkId, usize> =
            std::collections::BTreeMap::new();
        for anim in &app.engine.active_animations {
            *env_link_totals.entry(anim.link_id).or_insert(0) += 1;
        }
        let mut env_link_seen: std::collections::BTreeMap<LinkId, usize> =
            std::collections::BTreeMap::new();

        // Advance progress & compute visual boxes
        let mut clicked_anim_idx: Option<usize> = None;
        for (idx, anim) in app.engine.active_animations.iter_mut().enumerate() {
            if anim.progress < 1.0 {
                anim.progress =
                    (anim.progress + dt * speed * if is_sim { 1.8 } else { 1.4 }).min(1.0);
                if anim.progress < 1.0 {
                    still_moving = true;
                }
            }
            let total_on_link = env_link_totals.get(&anim.link_id).copied().unwrap_or(1);
            let slot_idx = {
                let e = env_link_seen.entry(anim.link_id).or_insert(0);
                let cur = *e;
                *e += 1;
                cur
            };

            let tag = format_envelope_badge(&anim.frame);
            let badge_col = envelope_badge_color(&anim.frame);
            let galley = ui.fonts(|f| f.layout_no_wrap(tag, env_font.clone(), Color32::WHITE));
            let Some(box_rect) = compute_envelope_rect(
                &app.topology,
                anim,
                rect,
                pan,
                zoom,
                is_sim,
                galley.size(),
                slot_idx,
                total_on_link,
            ) else {
                continue;
            };

            let env_resp = ui.interact(
                box_rect,
                ui.id().with(("pkt_env", anim.frame.id, anim.link_id.0, anim.to_dev.0)),
                Sense::click(),
            );
            let is_hovered = env_resp.hovered();
            let is_focused = is_envelope_focused(
                anim,
                app.selected_inflight_frame.as_ref(),
                app.selected_trace_id,
                &app.engine.trace_log,
            );

            painter.rect_filled(box_rect, 5.0, badge_col);
            let border = if is_hovered {
                Stroke::new(2.0, Color32::from_rgb(254, 240, 138))
            } else if is_focused {
                Stroke::new(2.0, accent)
            } else {
                Stroke::new(1.2, Color32::WHITE)
            };
            painter.rect_stroke(box_rect, 5.0, border, StrokeKind::Outside);
            painter.galley(
                box_rect.min + egui::vec2(6.0, 3.0),
                galley,
                Color32::WHITE,
            );

            if is_hovered {
                ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
            }
            if env_resp.clicked() {
                clicked_anim_idx = Some(idx);
                clicked_envelope = true;
            }

            let from_name = app
                .topology
                .devices
                .get(&anim.from_dev)
                .map(|d| d.name.as_str())
                .unwrap_or("Src");
            let to_name = app
                .topology
                .devices
                .get(&anim.to_dev)
                .map(|d| d.name.as_str())
                .unwrap_or("Dst");
            let endpoints = format_envelope_endpoints(&anim.frame);
            let summary = anim.frame.summary();
            let proto_lbl = anim.frame.protocol_label();
            let fid = anim.frame.id;
            let to_if = anim.to_if.clone();
            env_resp.on_hover_ui(|ui| {
                ui.label(
                    RichText::new(format!("{proto_lbl} Packet Envelope (Frame #{fid})")).strong(),
                );
                ui.label(format!("{from_name} -> {to_name} ({to_if})"));
                ui.label(RichText::new(&endpoints).monospace().small());
                ui.label(RichText::new(&summary).small().color(Color32::GRAY));
                ui.label(
                    RichText::new("Click to open Packet Inspector")
                        .small()
                        .color(accent),
                );
            });
        }

        if let Some(idx) = clicked_anim_idx {
            if let Some(anim) = app.engine.active_animations.get(idx).cloned() {
                app.show_inspector = true;
                app.inspector_selected_output_idx = 0;
                if let Some(tid) = resolve_trace_id_for_inflight(&app.engine.trace_log, &anim) {
                    app.selected_trace_id = Some(tid);
                    app.selected_inflight_frame = None;
                } else {
                    app.selected_trace_id = None;
                    app.selected_inflight_frame = Some(anim.clone());
                }
                let from_name = app
                    .topology
                    .devices
                    .get(&anim.from_dev)
                    .map(|d| d.name.as_str())
                    .unwrap_or("Src");
                let to_name = app
                    .topology
                    .devices
                    .get(&anim.to_dev)
                    .map(|d| d.name.as_str())
                    .unwrap_or("Dst");
                app.status_banner = format!(
                    "Inspecting {} PDU (Frame #{}) : {from_name} -> {to_name}",
                    anim.frame.protocol_label(),
                    anim.frame.id
                );
            }
        }

        if !is_sim {
            app.engine.active_animations.retain(|a| a.progress < 1.0);
        }
        if still_moving || !is_sim {
            ui.ctx().request_repaint();
        }
    }

    // Background click clears selection / cancels cable or PDU
    if response.clicked() && clicked_link.is_none() && !clicked_envelope {
        app.selected_device = None;
        app.selected_link = None;
        app.pdu_source = None;
        if app.tool == CanvasTool::ConnectCable && app.port_picker.is_none() {
            app.pending_link = None;
        }
    }

    // Port picker popup for cabling
    if let Some(picker) = app.port_picker.clone() {
        let mut close_picker = false;
        egui::Area::new(egui::Id::new("port_picker_popup"))
            .fixed_pos(picker.screen_pos)
            .show(ui.ctx(), |ui| {
                egui::Frame::popup(ui.style()).show(ui, |ui| {
                    let dev_name = app
                        .topology
                        .devices
                        .get(&picker.dev_id)
                        .map(|d| d.name.as_str())
                        .unwrap_or("Device");
                    ui.label(egui::RichText::new(format!("{dev_name} — Select Port")).strong());
                    ui.separator();

                    let free_ports: Vec<String> = app
                        .topology
                        .devices
                        .get(&picker.dev_id)
                        .map(|d| {
                            d.physical_interfaces()
                                .into_iter()
                                .filter(|i| {
                                    i.name != "wlan0"
                                        && !app.topology.is_interface_connected(picker.dev_id, &i.name)
                                })
                                .map(|i| i.name.clone())
                                .collect()
                        })
                        .unwrap_or_default();

                    if free_ports.is_empty() {
                        ui.label("No free physical ports.");
                    } else {
                        for port in free_ports {
                            if ui.button(&port).clicked() {
                                if picker.is_source {
                                    app.pending_link = Some(PendingLinkStart {
                                        dev_id: picker.dev_id,
                                        if_name: port,
                                    });
                                } else if let Some(start) = app.pending_link.take() {
                                    let snap = app.topology.clone();
                                    match app.topology.connect(
                                        start.dev_id,
                                        &start.if_name,
                                        picker.dev_id,
                                        &port,
                                    ) {
                                        Ok(_) => {
                                            app.history.push_snapshot_labeled(
                                                &snap,
                                                format!("Connect {} -> {}", start.if_name, port),
                                                None,
                                            );
                                            app.dirty = true;
                                            app.status_banner = format!(
                                                "Connected {} -> {}",
                                                start.if_name, port
                                            );
                                        }
                                        Err(e) => {
                                            app.status_banner = format!("Cable error: {e}");
                                        }
                                    }
                                }
                                close_picker = true;
                            }
                        }
                    }
                    ui.separator();
                    if ui.button("Cancel").clicked() {
                        app.pending_link = None;
                        close_picker = true;
                    }
                });
            });
        if close_picker {
            app.port_picker = None;
        }
    }

    // Drag-and-drop from left palette onto canvas
    if let Some(payload) = egui::DragAndDrop::payload::<PaletteItem>(ui.ctx()) {
        if response.contains_pointer() && ui.input(|i| i.pointer.any_released()) {
            if let Some(pos) = ui
                .input(|i| i.pointer.interact_pos())
                .or_else(|| ui.ctx().pointer_latest_pos())
            {
                app.push_undo_snapshot_labeled(format!("Add {}", payload.kind.display_name()));
                let world = to_world(pos);
                let did = app
                    .topology
                    .add_device_with_mode(payload.kind, payload.os_mode, world);
                app.selected_device = Some(did);
                app.status_banner = format!("Added {}", payload.kind.display_name());
            }
            egui::DragAndDrop::clear_payload(ui.ctx());
        }
    }
}

fn draw_dot_grid(painter: &egui::Painter, rect: Rect, pan: Vec2, zoom: f32, dark_mode: bool) {
    let step = (28.0 * zoom).max(12.0);
    let ox = pan.x.rem_euclid(step);
    let oy = pan.y.rem_euclid(step);
    let col = if dark_mode {
        Color32::from_rgba_unmultiplied(45, 212, 191, 28)
    } else {
        Color32::from_rgba_unmultiplied(15, 118, 110, 34)
    };
    let mut x = rect.left() + ox;
    while x < rect.right() {
        let mut y = rect.top() + oy;
        while y < rect.bottom() {
            painter.circle_filled(Pos2::new(x, y), 1.1, col);
            y += step;
        }
        x += step;
    }
}

fn dist_to_segment(p: Pos2, a: Pos2, b: Pos2) -> f32 {
    let ab = b - a;
    let len_sq = ab.length_sq();
    if len_sq < 1e-3 {
        return p.distance(a);
    }
    let t = ((p - a).dot(ab) / len_sq).clamp(0.0, 1.0);
    let proj = a + ab * t;
    p.distance(proj)
}

pub fn compute_zoom_to_fit(topo: &Topology, canvas_size: Vec2) -> (Vec2, f32) {
    if topo.devices.is_empty() || canvas_size.x < 40.0 || canvas_size.y < 40.0 {
        return (Vec2::new(40.0, 40.0), 1.0);
    }
    let mut min_x = f32::MAX;
    let mut min_y = f32::MAX;
    let mut max_x = f32::MIN;
    let mut max_y = f32::MIN;
    for dev in topo.devices.values() {
        min_x = min_x.min(dev.pos[0]);
        min_y = min_y.min(dev.pos[1]);
        max_x = max_x.max(dev.pos[0]);
        max_y = max_y.max(dev.pos[1]);
    }
    let pad = 90.0;
    let world_w = (max_x - min_x + pad * 2.0).max(160.0);
    let world_h = (max_y - min_y + pad * 2.0).max(120.0);
    let zoom = (canvas_size.x / world_w)
        .min(canvas_size.y / world_h)
        .clamp(0.4, 1.6);
    let cx = (min_x + max_x) * 0.5;
    let cy = (min_y + max_y) * 0.5;
    let pan = Vec2::new(canvas_size.x * 0.5 - cx * zoom, canvas_size.y * 0.5 - cy * zoom);
    (pan, zoom)
}

#[cfg(test)]
mod tests {
    use super::compute_zoom_to_fit;
    use egui::Vec2;
    use junos_core::{DeviceKind, Topology};

    #[test]
    fn test_zoom_to_fit_centers_and_scales_devices() {
        let mut topo = Topology::new();
        topo.add_device(DeviceKind::Router, [100.0, 100.0]);
        topo.add_device(DeviceKind::Router, [900.0, 500.0]);
        let (pan, zoom) = compute_zoom_to_fit(&topo, Vec2::new(800.0, 600.0));
        assert!((0.4..=1.6).contains(&zoom));
        let center_x = pan.x + 500.0 * zoom;
        let center_y = pan.y + 300.0 * zoom;
        assert!((center_x - 400.0).abs() < 1e-3);
        assert!((center_y - 300.0).abs() < 1e-3);
    }
}
