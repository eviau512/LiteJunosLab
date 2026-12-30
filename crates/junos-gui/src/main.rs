#![forbid(unsafe_code)]
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::path::PathBuf;
use std::time::{Duration, Instant};

use eframe::egui;
use egui::{Color32, Key, Modifiers, RichText};
use junos_core::{DeviceKind, SimMode, SwitchOsMode};
use junos_gui::{app_state, canvas, icons, theme, windows};

use app_state::{sim_auto_step_interval, CanvasTool, LabApp, PaletteItem, PendingDiscardAction};
use theme::{apply_theme, ThemeMode};
use windows::cli_window::show_cli_window;
use windows::inspector::draw_packet_inspector_panel;
use windows::lab_browser::show_lab_browser_window;
use windows::pc::show_pc_window;
use windows::properties::draw_properties_panel;

struct LiteJunosLabApp(LabApp);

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
            Ok(Box::new(LiteJunosLabApp(app)))
        }),
    )
}

impl eframe::App for LiteJunosLabApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        let app = &mut self.0;
        let dt = ctx.input(|i| i.unstable_dt).min(0.1);

        // Live `commit confirmed` countdown auto-rollback ticker (real wall-clock Instant)
        app.tick_commit_confirmed_at(Instant::now());

        // Intercept OS window close if unsaved changes exist
        if ctx.input(|i| i.viewport().close_requested()) && app.dirty && !app.confirmed_quit {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            app.pending_confirm_action = Some(PendingDiscardAction::QuitApp);
        }

        // Global file & canvas keyboard shortcuts (never hijack Ctrl+N from CLI text inputs)
        if ctx.input(|i| i.modifiers.command && i.key_pressed(Key::S)) {
            app.save_current_or_prompt();
        } else if !ctx.wants_keyboard_input() && ctx.input(|i| i.modifiers.command && i.key_pressed(Key::O)) {
            app.request_action(ctx, PendingDiscardAction::OpenFile);
        } else if !ctx.wants_keyboard_input() && ctx.input(|i| i.modifiers.command && i.key_pressed(Key::N)) {
            app.request_action(ctx, PendingDiscardAction::NewEmpty);
        } else if !ctx.wants_keyboard_input() {
            let undo_hit = ctx.input(|i| i.modifiers == Modifiers::COMMAND && i.key_pressed(Key::Z));
            let redo_hit = ctx.input(|i| {
                (i.modifiers == (Modifiers::COMMAND | Modifiers::SHIFT) && i.key_pressed(Key::Z))
                    || (i.modifiers == Modifiers::COMMAND && i.key_pressed(Key::Y))
            });
            if undo_hit {
                app.undo();
            } else if redo_hit {
                app.redo();
            } else if ctx.input(|i| i.key_pressed(Key::Delete)) {
                if let Some(did) = app.selected_device {
                    app.delete_device(did);
                } else if let Some(lid) = app.selected_link.take() {
                    app.push_undo_snapshot_labeled("Disconnect link");
                    app.topology.disconnect(lid);
                }
            }
        }

        // Simulation Auto-Play timer (respects adjustable `sim_speed` slider 0.2x..=3.0x)
        if app.engine.mode == SimMode::Simulation && app.sim_auto_play {
            app.sim_step_accum += dt;
            let interval = sim_auto_step_interval(app.sim_speed);
            if app.sim_step_accum >= interval {
                app.sim_step_accum = 0.0;
                if app.engine.has_pending_events() {
                    let recs = app.engine.step_simulation(&mut app.topology);
                    if let Some(last) = recs.last() {
                        app.selected_trace_id = Some(last.id);
                        app.selected_inflight_frame = None;
                        app.inspector_selected_output_idx = 0;
                    }
                }
                if !app.engine.has_pending_events() {
                    app.sim_auto_play = false;
                }
            }
            ctx.request_repaint();
        }

        // Top toolbar
        egui::TopBottomPanel::top("top_toolbar").show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.add(egui::Image::from_texture((
                    app.icons.logo().id(),
                    egui::vec2(22.0, 22.0),
                )));
                let dirty_mark = if app.dirty { " *" } else { "" };
                ui.label(
                    RichText::new(format!("LiteJunosLab{dirty_mark}"))
                        .strong()
                        .size(15.0),
                );
                ui.separator();

                ui.menu_button("File", |ui| {
                    if ui.button("New Empty Lab (Ctrl+N)").clicked() {
                        app.request_action(ctx, PendingDiscardAction::NewEmpty);
                        ui.close_menu();
                    }
                    if ui.button("Starter Lab: ELS vs Legacy").clicked() {
                        app.request_action(ctx, PendingDiscardAction::LoadStarterEls);
                        ui.close_menu();
                    }
                    if ui.button("Starter Lab: Wireless Dual-AC (WLC + Mist)").clicked() {
                        app.request_action(ctx, PendingDiscardAction::LoadStarterWireless);
                        ui.close_menu();
                    }
                    if ui.button("Starter Lab: PC Services & Firewall").clicked() {
                        app.request_action(ctx, PendingDiscardAction::LoadStarterPc);
                        ui.close_menu();
                    }
                    ui.separator();
                    if ui.button("Open .jlab... (Ctrl+O)").clicked() {
                        app.request_action(ctx, PendingDiscardAction::OpenFile);
                        ui.close_menu();
                    }
                    if ui.button("Save .jlab (Ctrl+S)").clicked() {
                        app.save_current_or_prompt();
                        ui.close_menu();
                    }
                    if ui.button("Save .jlab As...").clicked() {
                        if let Some(path) = rfd::FileDialog::new()
                            .add_filter("LiteJunosLab", &["jlab"])
                            .set_file_name("lab.jlab")
                            .save_file()
                        {
                            app.save_to_path(path);
                        }
                        ui.close_menu();
                    }
                });

                if ui.button("Lab Library").clicked() {
                    app.show_lab_browser = !app.show_lab_browser;
                }
                ui.separator();
                let undo_tip = app
                    .history
                    .next_undo_label()
                    .map(|l| format!("Undo: {l} (Ctrl+Z)"))
                    .unwrap_or_else(|| "Nothing to undo".into());
                if ui
                    .add_enabled(!app.history.undo_stack.is_empty(), egui::Button::new("Undo"))
                    .on_hover_text(undo_tip)
                    .clicked()
                {
                    app.undo();
                }
                let redo_tip = app
                    .history
                    .next_redo_label()
                    .map(|l| format!("Redo: {l} (Ctrl+Y)"))
                    .unwrap_or_else(|| "Nothing to redo".into());
                if ui
                    .add_enabled(!app.history.redo_stack.is_empty(), egui::Button::new("Redo"))
                    .on_hover_text(redo_tip)
                    .clicked()
                {
                    app.redo();
                }
                if ui.button("Fit View").clicked() {
                    app.zoom_to_fit();
                }

                ui.separator();
                if ui
                    .selectable_label(app.tool == CanvasTool::Select, "Select / Move")
                    .clicked()
                {
                    app.tool = CanvasTool::Select;
                    app.pending_link = None;
                    app.pdu_source = None;
                }
                if ui
                    .selectable_label(app.tool == CanvasTool::ConnectCable, "Connect Cable")
                    .clicked()
                {
                    app.tool = CanvasTool::ConnectCable;
                    app.pending_link = None;
                    app.pdu_source = None;
                }
                if ui
                    .selectable_label(app.tool == CanvasTool::SendPdu, "Send PDU (Ping)")
                    .clicked()
                {
                    app.tool = CanvasTool::SendPdu;
                    app.pending_link = None;
                    app.pdu_source = None;
                    app.status_banner =
                        "Send PDU tool: click Source device, then click Destination device.".into();
                }

                ui.separator();
                ui.toggle_value(&mut app.show_inspector, "Packet Inspector");

                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("About").clicked() {
                        app.show_about = true;
                    }
                    let theme_lbl = match app.theme {
                        ThemeMode::EmeraldDark => "Light Theme",
                        ThemeMode::CrispLight => "Emerald Dark",
                    };
                    if ui.button(theme_lbl).clicked() {
                        app.theme = match app.theme {
                            ThemeMode::EmeraldDark => ThemeMode::CrispLight,
                            ThemeMode::CrispLight => ThemeMode::EmeraldDark,
                        };
                        apply_theme(ctx, app.theme);
                    }
                });
            });
        });

        // Bottom status bar
        egui::TopBottomPanel::bottom("status_bar").show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new(&app.status_banner).small().color(Color32::GRAY));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(
                        RichText::new(format!(
                            "Devices: {} | Links: {} | Zoom: {:.0}%",
                            app.topology.devices.len(),
                            app.topology.links.len(),
                            app.zoom * 100.0
                        ))
                        .small()
                        .color(Color32::GRAY),
                    );
                });
            });
        });

        // Bottom packet inspector drawer
        if app.show_inspector {
            egui::TopBottomPanel::bottom("packet_inspector")
                .resizable(true)
                .default_height(265.0)
                .show(ctx, |ui| {
                    draw_packet_inspector_panel(ui, app);
                });
        }

        // Left streamlined SKU palette
        egui::SidePanel::left("sku_palette")
            .resizable(false)
            .exact_width(185.0)
            .show(ctx, |ui| {
                draw_sku_palette(ui, app);
            });

        // Right properties panel
        egui::SidePanel::right("properties_panel")
            .resizable(true)
            .default_width(250.0)
            .show(ctx, |ui| {
                draw_properties_panel(ui, app);
            });

        // Central logical topology canvas
        egui::CentralPanel::default().show(ctx, |ui| {
            canvas::draw_canvas(ui, app);
        });

        // Floating Junos CLI windows (persistent across close/reopen)
        let cli_ids: Vec<_> = app.cli_windows.keys().copied().collect();
        for did in cli_ids {
            let outcome = if let Some(win) = app.cli_windows.get_mut(&did) {
                let sess = app.cli_sessions.entry(did).or_default();
                Some(show_cli_window(
                    ctx,
                    did,
                    win,
                    sess,
                    &mut app.topology,
                    &mut app.engine,
                ))
            } else {
                None
            };
            if let Some(out) = outcome {
                if let Some((before, label)) = out.undo_before {
                    app.record_before_snapshot(before, label, None);
                } else if out.mutated {
                    app.dirty = true;
                }
            }
        }

        // Floating PC Desktop windows (persistent across close/reopen)
        let pc_ids: Vec<_> = app.pc_windows.keys().copied().collect();
        for did in pc_ids {
            let is_open = app.pc_windows.get(&did).is_some_and(|w| w.open);
            if !is_open {
                continue;
            }
            let outcome = if let Some(win) = app.pc_windows.get_mut(&did) {
                Some(show_pc_window(
                    ctx,
                    did,
                    win,
                    &mut app.topology,
                    &mut app.engine,
                ))
            } else {
                None
            };
            if let Some(out) = outcome {
                if let Some((before, label)) = out.undo_before {
                    app.record_before_snapshot(before, label, out.coalesce_key);
                } else if out.mutated {
                    app.dirty = true;
                }
            }
        }

        // Anchor wall-clock timer & schedule periodic repaint whenever `commit confirmed` is active
        if app.has_active_commit_confirmed() {
            if app.last_commit_timer_tick.is_none() {
                app.last_commit_timer_tick = Some(Instant::now());
            }
            ctx.request_repaint_after(Duration::from_millis(500));
        }

        // Curated Lab Browser modal
        show_lab_browser_window(ctx, app);

        // Unsaved-changes confirmation modal
        if let Some(action) = app.pending_confirm_action.clone() {
            egui::Window::new("Unsaved Changes")
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx, |ui| {
                    ui.label("You have unsaved lab changes. Save before continuing?");
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        if ui.button("Save & Continue").clicked() && app.save_current_or_prompt() {
                            app.pending_confirm_action = None;
                            app.perform_action(ctx, action.clone());
                        }
                        if ui.button("Discard Changes").clicked() {
                            app.pending_confirm_action = None;
                            app.perform_action(ctx, action.clone());
                        }
                        if ui.button("Cancel").clicked() {
                            app.pending_confirm_action = None;
                        }
                    });
                });
        }

        // About modal
        if app.show_about {
            let mut open = true;
            egui::Window::new("About LiteJunosLab")
                .open(&mut open)
                .collapsible(false)
                .resizable(false)
                .show(ctx, |ui| {
                    ui.horizontal(|ui| {
                        ui.add(egui::Image::from_texture((
                            app.icons.logo().id(),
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
                        app.show_about = false;
                    }
                });
            if !open {
                app.show_about = false;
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
}
