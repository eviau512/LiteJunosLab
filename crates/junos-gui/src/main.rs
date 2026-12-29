#![forbid(unsafe_code)]
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app_state;
mod canvas;
mod icons;
mod theme;
mod windows;

use std::path::PathBuf;
use std::time::{Duration, Instant};

use eframe::egui;
use egui::{Color32, Key, Modifiers, RichText};
use junos_core::{DeviceKind, SimMode, SwitchOsMode};

use app_state::{CanvasTool, LabApp, PaletteItem, PendingDiscardAction};
use theme::{apply_theme, ThemeMode};
use windows::cli_window::show_cli_window;
use windows::inspector::draw_packet_inspector_panel;
use windows::lab_browser::show_lab_browser_window;
use windows::pc::show_pc_window;
use windows::properties::draw_properties_panel;

fn main() -> eframe::Result<()> {
    let initial_file = std::env::args().nth(1).map(PathBuf::from);
    let mut viewport = egui::ViewportBuilder::default()
        .with_title("LiteJunosLab — Junos Network Simulator")
        .with_inner_size([1360.0, 860.0])
        .with_min_inner_size([960.0, 620.0]);
    if let Some(icon) = icons::load_app_icon() {
        viewport = viewport.with_icon(std::sync::Arc::new(icon));
    }
    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };

    eframe::run_native(
        "LiteJunosLab",
        options,
        Box::new(move |cc| {
            let app = LabApp::new(initial_file, &cc.egui_ctx);
            apply_theme(&cc.egui_ctx, app.theme);
            Ok(Box::new(app))
        }),
    )
}

impl eframe::App for LabApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        let dt = ctx.input(|i| i.unstable_dt).min(0.1);

        // Live `commit confirmed` countdown auto-rollback ticker (real wall-clock Instant)
        self.tick_commit_confirmed_at(Instant::now());

        // Intercept OS window close if unsaved changes exist
        if ctx.input(|i| i.viewport().close_requested()) && self.dirty && !self.confirmed_quit {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            self.pending_confirm_action = Some(PendingDiscardAction::QuitApp);
        }

        // Global file & canvas keyboard shortcuts (never hijack Ctrl+N from CLI text inputs)
        if ctx.input(|i| i.modifiers.command && i.key_pressed(Key::S)) {
            self.save_current_or_prompt();
        } else if !ctx.wants_keyboard_input() && ctx.input(|i| i.modifiers.command && i.key_pressed(Key::O)) {
            self.request_action(ctx, PendingDiscardAction::OpenFile);
        } else if !ctx.wants_keyboard_input() && ctx.input(|i| i.modifiers.command && i.key_pressed(Key::N)) {
            self.request_action(ctx, PendingDiscardAction::NewEmpty);
        } else if !ctx.wants_keyboard_input() {
            let undo_hit = ctx.input(|i| i.modifiers == Modifiers::COMMAND && i.key_pressed(Key::Z));
            let redo_hit = ctx.input(|i| {
                (i.modifiers == (Modifiers::COMMAND | Modifiers::SHIFT) && i.key_pressed(Key::Z))
                    || (i.modifiers == Modifiers::COMMAND && i.key_pressed(Key::Y))
            });
            if undo_hit {
                self.undo();
            } else if redo_hit {
                self.redo();
            } else if ctx.input(|i| i.key_pressed(Key::Delete)) {
                if let Some(did) = self.selected_device {
                    self.delete_device(did);
                } else if let Some(lid) = self.selected_link.take() {
                    self.push_undo_snapshot_labeled("Disconnect link");
                    self.topology.disconnect(lid);
                }
            }
        }

        // Simulation Auto-Play timer
        if self.engine.mode == SimMode::Simulation && self.sim_auto_play {
            self.sim_step_accum += dt;
            if self.sim_step_accum >= 0.85 {
                self.sim_step_accum = 0.0;
                if self.engine.has_pending_events() {
                    let recs = self.engine.step_simulation(&mut self.topology);
                    if let Some(last) = recs.last() {
                        self.selected_trace_id = Some(last.id);
                    }
                }
                if !self.engine.has_pending_events() {
                    self.sim_auto_play = false;
                }
            }
            ctx.request_repaint();
        }

        // Top toolbar
        egui::TopBottomPanel::top("top_toolbar").show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.add(egui::Image::from_texture((
                    self.icons.logo().id(),
                    egui::vec2(22.0, 22.0),
                )));
                let dirty_mark = if self.dirty { " *" } else { "" };
                ui.label(
                    RichText::new(format!("LiteJunosLab{dirty_mark}"))
                        .strong()
                        .size(15.0),
                );
                ui.separator();

                ui.menu_button("File", |ui| {
                    if ui.button("New Empty Lab (Ctrl+N)").clicked() {
                        self.request_action(ctx, PendingDiscardAction::NewEmpty);
                        ui.close_menu();
                    }
                    if ui.button("Starter Lab: ELS vs Legacy").clicked() {
                        self.request_action(ctx, PendingDiscardAction::LoadStarterEls);
                        ui.close_menu();
                    }
                    if ui.button("Starter Lab: Wireless Dual-AC (WLC + Mist)").clicked() {
                        self.request_action(ctx, PendingDiscardAction::LoadStarterWireless);
                        ui.close_menu();
                    }
                    if ui.button("Starter Lab: PC Services & Firewall").clicked() {
                        self.request_action(ctx, PendingDiscardAction::LoadStarterPc);
                        ui.close_menu();
                    }
                    ui.separator();
                    if ui.button("Open .jlab... (Ctrl+O)").clicked() {
                        self.request_action(ctx, PendingDiscardAction::OpenFile);
                        ui.close_menu();
                    }
                    if ui.button("Save .jlab (Ctrl+S)").clicked() {
                        self.save_current_or_prompt();
                        ui.close_menu();
                    }
                    if ui.button("Save .jlab As...").clicked() {
                        if let Some(path) = rfd::FileDialog::new()
                            .add_filter("LiteJunosLab", &["jlab"])
                            .set_file_name("lab.jlab")
                            .save_file()
                        {
                            self.save_to_path(path);
                        }
                        ui.close_menu();
                    }
                });

                if ui.button("Lab Library").clicked() {
                    self.show_lab_browser = !self.show_lab_browser;
                }
                ui.separator();
                let undo_tip = self
                    .history
                    .next_undo_label()
                    .map(|l| format!("Undo: {l} (Ctrl+Z)"))
                    .unwrap_or_else(|| "Nothing to undo".into());
                if ui
                    .add_enabled(!self.history.undo_stack.is_empty(), egui::Button::new("Undo"))
                    .on_hover_text(undo_tip)
                    .clicked()
                {
                    self.undo();
                }
                let redo_tip = self
                    .history
                    .next_redo_label()
                    .map(|l| format!("Redo: {l} (Ctrl+Y)"))
                    .unwrap_or_else(|| "Nothing to redo".into());
                if ui
                    .add_enabled(!self.history.redo_stack.is_empty(), egui::Button::new("Redo"))
                    .on_hover_text(redo_tip)
                    .clicked()
                {
                    self.redo();
                }
                if ui.button("Fit View").clicked() {
                    self.zoom_to_fit();
                }

                ui.separator();
                if ui
                    .selectable_label(self.tool == CanvasTool::Select, "Select / Move")
                    .clicked()
                {
                    self.tool = CanvasTool::Select;
                    self.pending_link = None;
                    self.pdu_source = None;
                }
                if ui
                    .selectable_label(self.tool == CanvasTool::ConnectCable, "Connect Cable")
                    .clicked()
                {
                    self.tool = CanvasTool::ConnectCable;
                    self.pending_link = None;
                    self.pdu_source = None;
                }
                if ui
                    .selectable_label(self.tool == CanvasTool::SendPdu, "Send PDU (Ping)")
                    .clicked()
                {
                    self.tool = CanvasTool::SendPdu;
                    self.pending_link = None;
                    self.pdu_source = None;
                    self.status_banner =
                        "Send PDU tool: click Source device, then click Destination device.".into();
                }

                ui.separator();
                ui.toggle_value(&mut self.show_inspector, "Packet Inspector");

                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("About").clicked() {
                        self.show_about = true;
                    }
                    let theme_lbl = match self.theme {
                        ThemeMode::EmeraldDark => "Light Theme",
                        ThemeMode::CrispLight => "Emerald Dark",
                    };
                    if ui.button(theme_lbl).clicked() {
                        self.theme = match self.theme {
                            ThemeMode::EmeraldDark => ThemeMode::CrispLight,
                            ThemeMode::CrispLight => ThemeMode::EmeraldDark,
                        };
                        apply_theme(ctx, self.theme);
                    }
                });
            });
        });

        // Bottom status bar
        egui::TopBottomPanel::bottom("status_bar").show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new(&self.status_banner).small().color(Color32::GRAY));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(
                        RichText::new(format!(
                            "Devices: {} | Links: {} | Zoom: {:.0}%",
                            self.topology.devices.len(),
                            self.topology.links.len(),
                            self.zoom * 100.0
                        ))
                        .small()
                        .color(Color32::GRAY),
                    );
                });
            });
        });

        // Bottom packet inspector drawer
        if self.show_inspector {
            egui::TopBottomPanel::bottom("packet_inspector")
                .resizable(true)
                .default_height(225.0)
                .show(ctx, |ui| {
                    draw_packet_inspector_panel(ui, self);
                });
        }

        // Left streamlined SKU palette
        egui::SidePanel::left("sku_palette")
            .resizable(false)
            .exact_width(185.0)
            .show(ctx, |ui| {
                draw_sku_palette(ui, self);
            });

        // Right properties panel
        egui::SidePanel::right("properties_panel")
            .resizable(true)
            .default_width(250.0)
            .show(ctx, |ui| {
                draw_properties_panel(ui, self);
            });

        // Central logical topology canvas
        egui::CentralPanel::default().show(ctx, |ui| {
            canvas::draw_canvas(ui, self);
        });

        // Floating Junos CLI windows (persistent across close/reopen)
        let cli_ids: Vec<_> = self.cli_windows.keys().copied().collect();
        for did in cli_ids {
            let outcome = if let Some(win) = self.cli_windows.get_mut(&did) {
                let sess = self.cli_sessions.entry(did).or_default();
                Some(show_cli_window(
                    ctx,
                    did,
                    win,
                    sess,
                    &mut self.topology,
                    &mut self.engine,
                ))
            } else {
                None
            };
            if let Some(out) = outcome {
                if let Some((before, label)) = out.undo_before {
                    self.record_before_snapshot(before, label, None);
                } else if out.mutated {
                    self.dirty = true;
                }
            }
        }

        // Floating PC Desktop windows (persistent across close/reopen)
        let pc_ids: Vec<_> = self.pc_windows.keys().copied().collect();
        for did in pc_ids {
            let is_open = self.pc_windows.get(&did).is_some_and(|w| w.open);
            if !is_open {
                continue;
            }
            let outcome = if let Some(win) = self.pc_windows.get_mut(&did) {
                Some(show_pc_window(
                    ctx,
                    did,
                    win,
                    &mut self.topology,
                    &mut self.engine,
                ))
            } else {
                None
            };
            if let Some(out) = outcome {
                if let Some((before, label)) = out.undo_before {
                    self.record_before_snapshot(before, label, out.coalesce_key);
                } else if out.mutated {
                    self.dirty = true;
                }
            }
        }

        // Anchor wall-clock timer & schedule periodic repaint whenever `commit confirmed` is active
        if self.has_active_commit_confirmed() {
            if self.last_commit_timer_tick.is_none() {
                self.last_commit_timer_tick = Some(Instant::now());
            }
            ctx.request_repaint_after(Duration::from_millis(500));
        }

        // Curated Lab Browser modal
        show_lab_browser_window(ctx, self);

        // Unsaved-changes confirmation modal
        if let Some(action) = self.pending_confirm_action.clone() {
            egui::Window::new("Unsaved Changes")
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx, |ui| {
                    ui.label("You have unsaved lab changes. Save before continuing?");
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        if ui.button("Save & Continue").clicked() && self.save_current_or_prompt() {
                            self.pending_confirm_action = None;
                            self.perform_action(ctx, action.clone());
                        }
                        if ui.button("Discard Changes").clicked() {
                            self.pending_confirm_action = None;
                            self.perform_action(ctx, action.clone());
                        }
                        if ui.button("Cancel").clicked() {
                            self.pending_confirm_action = None;
                        }
                    });
                });
        }

        // About modal
        if self.show_about {
            let mut open = true;
            egui::Window::new("About LiteJunosLab")
                .open(&mut open)
                .collapsible(false)
                .resizable(false)
                .show(ctx, |ui| {
                    ui.horizontal(|ui| {
                        ui.add(egui::Image::from_texture((
                            self.icons.logo().id(),
                            egui::vec2(42.0, 42.0),
                        )));
                        ui.vertical(|ui| {
                            ui.heading(format!("LiteJunosLab v{}", env!("CARGO_PKG_VERSION")));
                            ui.label("Pure Safe Rust JNCIA/JNCIS Logical Network Simulator");
                        });
                    });
                    ui.separator();
                    ui.label("Disclaimer: LiteJunosLab is an unofficial educational study simulator and is not affiliated with, endorsed by, or sponsored by Juniper Networks or Hewlett Packard Enterprise.");
                    ui.add_space(6.0);
                    if ui.button("Close").clicked() {
                        self.show_about = false;
                    }
                });
            if !open {
                self.show_about = false;
            }
        }
    }
}

fn draw_sku_palette(ui: &mut egui::Ui, app: &mut LabApp) {
    ui.heading("Devices");
    ui.label(
        RichText::new("Drag onto canvas or click")
            .small()
            .color(Color32::GRAY),
    );
    ui.separator();

    type PaletteGroup = (&'static str, &'static [(&'static str, &'static str, PaletteItem)]);
    let groups: [PaletteGroup; 5] = [
        (
            "Routers",
            &[(
                "Router",
                "vMX-Lite",
                PaletteItem {
                    kind: DeviceKind::Router,
                    os_mode: SwitchOsMode::Els,
                },
            )],
        ),
        (
            "Security",
            &[(
                "SRX Firewall",
                "SRX300 · Sec + L2/L3",
                PaletteItem {
                    kind: DeviceKind::Srx,
                    os_mode: SwitchOsMode::Els,
                },
            )],
        ),
        (
            "Switches",
            &[
                (
                    "L2 Switch (ELS)",
                    "EX-L2 · Modern ELS",
                    PaletteItem {
                        kind: DeviceKind::L2Switch,
                        os_mode: SwitchOsMode::Els,
                    },
                ),
                (
                    "L2 Switch (Legacy)",
                    "EX-L2 · Non-ELS",
                    PaletteItem {
                        kind: DeviceKind::L2Switch,
                        os_mode: SwitchOsMode::Legacy,
                    },
                ),
                (
                    "L3 Switch (ELS)",
                    "EX-L3 · Modern ELS",
                    PaletteItem {
                        kind: DeviceKind::L3Switch,
                        os_mode: SwitchOsMode::Els,
                    },
                ),
                (
                    "L3 Switch (Legacy)",
                    "EX-L3 · Non-ELS",
                    PaletteItem {
                        kind: DeviceKind::L3Switch,
                        os_mode: SwitchOsMode::Legacy,
                    },
                ),
            ],
        ),
        (
            "Wireless",
            &[
                (
                    "WLC-Classic",
                    "Local Enterprise AC",
                    PaletteItem {
                        kind: DeviceKind::WlcClassic,
                        os_mode: SwitchOsMode::Els,
                    },
                ),
                (
                    "Mist-AC",
                    "Cloud-Style AC",
                    PaletteItem {
                        kind: DeviceKind::MistAc,
                        os_mode: SwitchOsMode::Els,
                    },
                ),
                (
                    "Wireless AP",
                    "AP-Lite",
                    PaletteItem {
                        kind: DeviceKind::WirelessAp,
                        os_mode: SwitchOsMode::Els,
                    },
                ),
            ],
        ),
        (
            "End Devices",
            &[(
                "PC / Host",
                "Wired + Wi-Fi",
                PaletteItem {
                    kind: DeviceKind::Pc,
                    os_mode: SwitchOsMode::Els,
                },
            )],
        ),
    ];

    egui::ScrollArea::vertical()
        .auto_shrink([false, false])
        .show(ui, |ui| {
            for (group_name, items) in groups {
                ui.add_space(4.0);
                ui.label(
                    RichText::new(group_name)
                        .small()
                        .strong()
                        .color(Color32::GRAY),
                );
                for &(title, subtitle, item) in items {
                    let resp = draw_palette_card(ui, app, title, subtitle, item);
                    if resp.clicked() {
                        app.push_undo_snapshot_labeled(format!("Add {}", item.kind.display_name()));
                        let offset = (app.topology.devices.len() as f32) * 28.0;
                        let did = app.topology.add_device_with_mode(
                            item.kind,
                            item.os_mode,
                            [180.0 + offset, 180.0 + (offset % 120.0)],
                        );
                        app.selected_device = Some(did);
                        app.status_banner = format!("Added {}", item.kind.display_name());
                    }
                }
            }
        });
}

fn draw_palette_card_body(
    ui: &mut egui::Ui,
    icons: &icons::IconSet,
    title: &str,
    subtitle: &str,
    item: PaletteItem,
    fill: Color32,
    stroke: egui::Stroke,
) -> egui::Response {
    ui.scope(|ui| {
        ui.style_mut().interaction.selectable_labels = false;
        egui::Frame::new()
            .fill(fill)
            .stroke(stroke)
            .corner_radius(6)
            .inner_margin(6.0)
            .show(ui, |ui| {
                ui.set_min_width(155.0);
                ui.horizontal(|ui| {
                    ui.add(egui::Image::from_texture((
                        icons.for_device_with_mode(item.kind, item.os_mode).id(),
                        egui::vec2(26.0, 26.0),
                    )));
                    ui.vertical(|ui| {
                        ui.label(RichText::new(title).strong());
                        ui.label(RichText::new(subtitle).small().color(Color32::GRAY));
                    });
                });
            })
            .response
    })
    .response
}

fn draw_palette_card(
    ui: &mut egui::Ui,
    app: &LabApp,
    title: &str,
    subtitle: &str,
    item: PaletteItem,
) -> egui::Response {
    let card_id = egui::Id::new(("palette_card", title));
    let is_being_dragged = ui.ctx().is_being_dragged(card_id);
    if is_being_dragged {
        ui.ctx().set_cursor_icon(egui::CursorIcon::Grabbing);
        egui::DragAndDrop::set_payload(ui.ctx(), item);

        // Paint dragged card into a tooltip layer and translate only its painted shapes so
        // no hit-test WidgetRect sits under the pointer to occlude canvas drop targets.
        let layer_id = egui::LayerId::new(egui::Order::Tooltip, card_id);
        let resp = ui
            .scope_builder(egui::UiBuilder::new().layer_id(layer_id), |ui| {
                draw_palette_card_body(
                    ui,
                    &app.icons,
                    title,
                    subtitle,
                    item,
                    ui.visuals().widgets.hovered.bg_fill,
                    ui.visuals().widgets.hovered.bg_stroke,
                )
            })
            .inner;
        if let Some(pointer_pos) = ui.ctx().pointer_interact_pos() {
            let delta = pointer_pos - resp.rect.center();
            ui.ctx().transform_layer_shapes(
                layer_id,
                egui::emath::TSTransform::from_translation(delta),
            );
        }
        resp
    } else {
        let fill = ui.visuals().widgets.inactive.bg_fill;
        let stroke = ui.visuals().widgets.inactive.bg_stroke;
        let body_resp =
            draw_palette_card_body(ui, &app.icons, title, subtitle, item, fill, stroke);
        let resp = ui.interact(body_resp.rect, card_id, egui::Sense::click_and_drag());
        if resp.hovered() {
            ui.ctx().set_cursor_icon(egui::CursorIcon::Grab);
            ui.painter().rect_stroke(
                body_resp.rect,
                6.0,
                ui.visuals().widgets.hovered.bg_stroke,
                egui::StrokeKind::Inside,
            );
        }
        resp
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use egui::{Event, Modifiers, PointerButton, Pos2, RawInput, Rect, Vec2};

    fn make_test_ctx_and_app() -> (egui::Context, LabApp) {
        let ctx = egui::Context::default();
        let mut app = LabApp::new(None, &ctx);
        apply_theme(&ctx, app.theme);
        app.reset_topology("Test".into(), junos_core::Topology::new(), "Test".into());
        (ctx, app)
    }

    fn run_palette_and_canvas_frame(
        ctx: &egui::Context,
        app: &mut LabApp,
        events: Vec<Event>,
    ) -> (Option<Rect>, Rect) {
        let mut srx_rect = None;
        let mut canvas_rect = Rect::NOTHING;
        let raw = RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(1280.0, 800.0))),
            events,
            ..Default::default()
        };
        let _ = ctx.run(raw, |ctx| {
            egui::SidePanel::left("sku_palette")
                .resizable(false)
                .exact_width(185.0)
                .show(ctx, |ui| {
                    draw_sku_palette(ui, app);
                    let srx_id = egui::Id::new(("palette_card", "SRX Firewall"));
                    if let Some(wrect) = ctx.read_response(srx_id) {
                        srx_rect = Some(wrect.rect);
                    }
                });
            egui::CentralPanel::default().show(ctx, |ui| {
                canvas_rect = ui.available_rect_before_wrap();
                canvas::draw_canvas(ui, app);
            });
        });
        (srx_rect, canvas_rect)
    }

    #[test]
    fn test_palette_click_adds_srx_from_card_center() {
        let (ctx, mut app) = make_test_ctx_and_app();
        // Frame 1: initial layout
        let (srx_rect, _) = run_palette_and_canvas_frame(&ctx, &mut app, vec![]);
        let card = srx_rect.expect("SRX Firewall palette card should be laid out");
        let center = card.center();
        assert_eq!(app.topology.devices.len(), 0);

        // Frame 2: press at exact vertical center (inter-label gap)
        run_palette_and_canvas_frame(
            &ctx,
            &mut app,
            vec![
                Event::PointerMoved(center),
                Event::PointerButton {
                    pos: center,
                    button: PointerButton::Primary,
                    pressed: true,
                    modifiers: Modifiers::NONE,
                },
            ],
        );

        // Frame 3: release at exact vertical center -> click adds SRX
        run_palette_and_canvas_frame(
            &ctx,
            &mut app,
            vec![Event::PointerButton {
                pos: center,
                button: PointerButton::Primary,
                pressed: false,
                modifiers: Modifiers::NONE,
            }],
        );

        assert_eq!(app.topology.devices.len(), 1);
        let added = app.topology.devices.values().next().unwrap();
        assert_eq!(added.kind, DeviceKind::Srx);
        assert_eq!(app.selected_device, Some(added.id));
    }

    #[test]
    fn test_palette_center_drag_sets_payload_and_drops_over_existing_canvas_node() {
        let (ctx, mut app) = make_test_ctx_and_app();
        // Place an existing Router node at world (300, 250)
        let existing_id = app.topology.add_device(DeviceKind::Router, [300.0, 250.0]);
        app.pan = Vec2::new(40.0, 40.0);
        app.zoom = 1.0;

        // Frame 1: initial layout
        let (srx_rect, canvas_rect) = run_palette_and_canvas_frame(&ctx, &mut app, vec![]);
        let card = srx_rect.expect("SRX Firewall palette card should be laid out");
        let center = card.center();
        let existing_node_screen = Pos2::new(
            canvas_rect.left() + app.pan.x + 300.0 * app.zoom,
            canvas_rect.top() + app.pan.y + 250.0 * app.zoom,
        );

        // Frame 2: press at card center (inter-label gap)
        run_palette_and_canvas_frame(
            &ctx,
            &mut app,
            vec![
                Event::PointerMoved(center),
                Event::PointerButton {
                    pos: center,
                    button: PointerButton::Primary,
                    pressed: true,
                    modifiers: Modifiers::NONE,
                },
            ],
        );

        // Frame 3: drag past threshold onto canvas (over the existing node!)
        run_palette_and_canvas_frame(
            &ctx,
            &mut app,
            vec![Event::PointerMoved(existing_node_screen)],
        );

        // Verify PaletteItem DnD payload is active (not hijacked by label text selection)
        let payload = egui::DragAndDrop::payload::<PaletteItem>(&ctx);
        assert_eq!(
            payload.as_deref().copied(),
            Some(PaletteItem {
                kind: DeviceKind::Srx,
                os_mode: SwitchOsMode::Els,
            })
        );

        // Frame 4: release directly on top of the existing canvas node
        run_palette_and_canvas_frame(
            &ctx,
            &mut app,
            vec![Event::PointerButton {
                pos: existing_node_screen,
                button: PointerButton::Primary,
                pressed: false,
                modifiers: Modifiers::NONE,
            }],
        );

        assert_eq!(
            app.topology.devices.len(),
            2,
            "Dropping dragged SRX over existing canvas node must add the device"
        );
        let new_dev = app
            .topology
            .devices
            .values()
            .find(|d| d.id != existing_id)
            .expect("new SRX device should exist");
        assert_eq!(new_dev.kind, DeviceKind::Srx);
        assert_eq!(app.selected_device, Some(new_dev.id));
        assert!(egui::DragAndDrop::payload::<PaletteItem>(&ctx).is_none());
    }

    #[test]
    fn test_p0_23_open_pc_window_idle_frames_do_not_clone_or_spam_undo() {
        let (ctx, mut app) = make_test_ctx_and_app();
        let pc1 = app.topology.add_device(DeviceKind::Pc, [200.0, 200.0]);
        app.open_device_console(pc1);
        assert_eq!(app.history.undo_stack.len(), 0);

        for _ in 0..10 {
            let raw = RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(1280.0, 800.0))),
                ..Default::default()
            };
            let _ = ctx.run(raw, |ctx| {
                let win = app.pc_windows.get_mut(&pc1).unwrap();
                let out = show_pc_window(ctx, pc1, win, &mut app.topology, &mut app.engine);
                assert!(!out.snapshotted, "idle frame must not clone Topology");
                assert!(!out.mutated);
                assert!(out.undo_before.is_none());
            });
        }
        assert_eq!(app.history.undo_stack.len(), 0);
        assert!(!app.dirty);
    }
}
