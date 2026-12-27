use egui::{Color32, Pos2, Rect, Sense, Stroke, StrokeKind, Vec2};
use junos_core::{DeviceId, DeviceKind, LinkId, SimMode, StpState, SwitchOsMode, Topology};

use crate::app_state::{CanvasTool, LabApp, PaletteItem, PendingLinkStart, PortPickerState};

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

    // Draw animated in-flight packet envelopes
    if !app.engine.active_animations.is_empty() {
        let dt = ui.input(|i| i.unstable_dt).min(0.05);
        let is_sim = app.engine.mode == SimMode::Simulation;
        let mut still_moving = false;
        let env_font = egui::FontId::monospace(9.5);

        for anim in &mut app.engine.active_animations {
            if anim.progress < 1.0 {
                anim.progress = (anim.progress + dt * if is_sim { 1.8 } else { 1.4 }).min(1.0);
                if anim.progress < 1.0 {
                    still_moving = true;
                }
            }
            if let (Some(a), Some(b)) = (
                app.topology.devices.get(&anim.from_dev),
                app.topology.devices.get(&anim.to_dev),
            ) {
                let t = if is_sim {
                    // Park visibly just before destination node when progress == 1.0
                    anim.progress.clamp(0.0, 1.0) * 0.78 + 0.11
                } else {
                    anim.progress.clamp(0.0, 1.0)
                };
                let p = to_screen(a.pos).lerp(to_screen(b.pos), t);
                let badge_col = match anim.frame.protocol_label() {
                    "ARP" => Color32::from_rgb(245, 158, 11),
                    "ICMP" | "ICMPv6" => Color32::from_rgb(16, 185, 129),
                    "HTTP" | "DNS" | "DHCP" => Color32::from_rgb(56, 189, 248),
                    _ => Color32::from_rgb(168, 85, 247),
                };
                let mut tag = if let Some(v) = anim.frame.vlan_tag {
                    format!("{}·V{}", anim.frame.protocol_label(), v.vid)
                } else {
                    anim.frame.protocol_label().to_string()
                };
                if !anim.frame.mpls_labels.is_empty() {
                    let ls: Vec<String> = anim
                        .frame
                        .mpls_labels
                        .iter()
                        .map(|l| l.label.to_string())
                        .collect();
                    tag.push_str(&format!("·L={}", ls.join(",")));
                }
                let galley = ui.fonts(|f| f.layout_no_wrap(tag, env_font.clone(), Color32::WHITE));
                let box_rect = egui::Align2::CENTER_CENTER
                    .anchor_size(p, galley.size())
                    .expand2(egui::vec2(6.0, 3.0));
                painter.rect_filled(box_rect, 5.0, badge_col);
                painter.rect_stroke(
                    box_rect,
                    5.0,
                    Stroke::new(1.2, Color32::WHITE),
                    StrokeKind::Outside,
                );
                painter.galley(
                    box_rect.min + egui::vec2(6.0, 3.0),
                    galley,
                    Color32::WHITE,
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
    if response.clicked() && clicked_link.is_none() {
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
