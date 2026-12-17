use egui::{Color32, FontId, Key, RichText, Stroke};
use junos_core::{
    complete_cli_with_trigger, execute_cli_line, help_cli, CliSession, CompletionTrigger,
    DeviceId, SimEngine, Topology,
};

use crate::windows::cli_shortcuts::{handle_terminal_shortcuts, set_cursor_pos};

pub struct CliWindowState {
    pub title: String,
    pub input: String,
    pub kill_buffer: String,
    pub scrollback: Vec<(String, bool)>,
    pub history: Vec<String>,
    pub history_idx: Option<usize>,
    pub open: bool,
    pub needs_focus: bool,
}

impl CliWindowState {
    pub fn new(device_name: String) -> Self {
        Self {
            title: device_name.clone(),
            input: String::new(),
            kill_buffer: String::new(),
            scrollback: vec![(
                format!(
                    "--- Junos OS Console: {device_name} (Space/Tab complete, '?' help, Alt+B/F & Ctrl+A/E/K/U/W/Y/P/N/C/L) ---"
                ),
                false,
            )],
            history: Vec::new(),
            history_idx: None,
            open: true,
            needs_focus: true,
        }
    }
}

pub fn show_cli_window(
    ctx: &egui::Context,
    dev_id: DeviceId,
    win: &mut CliWindowState,
    session: &mut CliSession,
    topo: &mut Topology,
    engine: &mut SimEngine,
) -> bool {
    if !win.open {
        return false;
    }
    let Some((dev_name, os_badge)) = topo.devices.get(&dev_id).map(|d| {
        let badge = if d.kind.is_switch() {
            format!(" [{}]", d.os_mode.label())
        } else {
            format!(" [{}]", d.kind.sku_name())
        };
        (d.name.clone(), badge)
    }) else {
        win.open = false;
        return false;
    };
    win.title = format!("{dev_name}{os_badge}");

    let mut mutated = false;
    let mut open = win.open;
    egui::Window::new(format!("CLI — {}", win.title))
        .id(egui::Id::new(("cli_win", dev_id.0)))
        .open(&mut open)
        .default_size([740.0, 480.0])
        .min_size([520.0, 320.0])
        .resizable(true)
        .show(ctx, |ui| {
            ui.horizontal(|ui| {
                if let Some(banner) = session.edit_banner() {
                    ui.label(
                        RichText::new(banner)
                            .monospace()
                            .color(crate::theme::accent_primary(ui.visuals().dark_mode)),
                    );
                } else {
                    ui.label(
                        RichText::new("[operational]")
                            .monospace()
                            .color(Color32::from_rgb(45, 212, 191)),
                    );
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.small_button("Clear").clicked() {
                        win.scrollback.clear();
                        win.needs_focus = true;
                    }
                    if ui.small_button("Copy All").clicked() {
                        let full_text: String = win
                            .scrollback
                            .iter()
                            .map(|(s, _)| s.as_str())
                            .collect::<Vec<_>>()
                            .join("\n");
                        ctx.copy_text(full_text);
                    }
                    if ui.small_button("Show Config").clicked() {
                        let cmd = if matches!(session.mode, junos_core::junos::cli::CliMode::Configuration { .. }) {
                            "run show configuration | display set"
                        } else {
                            "show configuration | display set"
                        };
                        let out = execute_cli_line(topo, engine, dev_id, session, cmd);
                        win.scrollback.push((
                            format!("{}{cmd}", session.prompt(&dev_name)),
                            false,
                        ));
                        win.scrollback.push((out.text, out.is_error));
                        win.needs_focus = true;
                    }
                });
            });
            ui.add_space(4.0);

            // Single unified black terminal box (Packet Tracer style)
            let term_frame = egui::Frame::new()
                .fill(Color32::from_rgb(5, 15, 19))
                .stroke(Stroke::new(1.0, Color32::from_rgb(27, 63, 74)))
                .corner_radius(6)
                .inner_margin(10.0)
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.set_height(ui.available_height());

                    let input_id = ui.id().with(("cli_input", dev_id.0));
                    let prompt = session.prompt(&dev_name);

                    egui::ScrollArea::vertical()
                        .id_salt(("cli_scroll", dev_id.0))
                        .auto_shrink([false, false])
                        .stick_to_bottom(true)
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            for (line, is_err) in &win.scrollback {
                                let color = if *is_err {
                                    Color32::from_rgb(248, 113, 113)
                                } else {
                                    Color32::from_rgb(226, 232, 240)
                                };
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(line)
                                            .font(FontId::monospace(13.0))
                                            .color(color),
                                    )
                                    .selectable(true)
                                    .wrap(),
                                );
                            }

                            // Active prompt + inline frameless TextEdit inside the same black box
                            ui.horizontal(|ui| {
                                ui.spacing_mut().item_spacing.x = 0.0;
                                ui.label(
                                    RichText::new(&prompt)
                                        .font(FontId::monospace(13.0))
                                        .color(Color32::from_rgb(52, 211, 153)),
                                );

                                let sc = handle_terminal_shortcuts(
                                    ctx,
                                    ui,
                                    input_id,
                                    &mut win.input,
                                    &mut win.kill_buffer,
                                    &win.history,
                                    &mut win.history_idx,
                                    session.loading_set,
                                );
                                if sc.clear_screen {
                                    win.scrollback.clear();
                                }
                                if let Some(old) = sc.cancel_line {
                                    win.scrollback.push((format!("{prompt}{old}^C"), false));
                                    session.loading_set = false;
                                }
                                if sc.redraw_line {
                                    win.scrollback
                                        .push((format!("{prompt}{}", win.input), false));
                                }
                                if sc.submit_eof {
                                    let out = execute_cli_line(topo, engine, dev_id, session, "^D");
                                    if !out.text.is_empty() {
                                        win.scrollback.push((out.text, out.is_error));
                                    }
                                }

                                let prev_input = win.input.clone();
                                let tab_pressed = ui.input_mut(|i| {
                                    i.consume_key(egui::Modifiers::NONE, Key::Tab)
                                });

                                let resp = ui.add(
                                    egui::TextEdit::singleline(&mut win.input)
                                        .id(input_id)
                                        .frame(false)
                                        .font(FontId::monospace(13.0))
                                        .text_color(Color32::from_rgb(241, 245, 249))
                                        .desired_width(ui.available_width())
                                        .lock_focus(true),
                                );

                                if win.needs_focus {
                                    resp.request_focus();
                                    win.needs_focus = false;
                                }

                                // Space-bar Junos auto-completion (respect `set cli complete-on-space`)
                                if session.complete_on_space
                                    && resp.changed()
                                    && win.input.len() == prev_input.len() + 1
                                    && win.input.ends_with(' ')
                                    && win.input.starts_with(&prev_input)
                                    && !prev_input.trim().is_empty()
                                    && !prev_input.ends_with(' ')
                                {
                                    if let Some(dev) = topo.devices.get(&dev_id) {
                                        let res = complete_cli_with_trigger(
                                            dev,
                                            session,
                                            &prev_input,
                                            CompletionTrigger::Space,
                                        );
                                        win.input = res.completed;
                                        if res.ambiguous && !res.matches.is_empty() {
                                            win.scrollback
                                                .push((format!("{prompt}{prev_input}"), false));
                                            win.scrollback.push(("ambiguous command".into(), true));
                                            win.scrollback
                                                .push((format_completions(&res.matches), false));
                                        }
                                        set_cursor_pos(ctx, input_id, win.input.chars().count());
                                    }
                                }

                                // Tab completion
                                if resp.has_focus() && tab_pressed {
                                    if let Some(dev) = topo.devices.get(&dev_id) {
                                        let res = complete_cli_with_trigger(
                                            dev,
                                            session,
                                            &win.input,
                                            CompletionTrigger::Tab,
                                        );
                                        if res.completed != win.input {
                                            win.input = res.completed;
                                            set_cursor_pos(
                                                ctx,
                                                input_id,
                                                win.input.chars().count(),
                                            );
                                        } else if !res.matches.is_empty() {
                                            win.scrollback
                                                .push((format!("{prompt}{}", win.input), false));
                                            win.scrollback
                                                .push((format_completions(&res.matches), false));
                                        }
                                    }
                                    resp.request_focus();
                                }

                                // '?' live context help
                                if resp.has_focus() && win.input.ends_with('?') {
                                    let query = win.input.trim_end_matches('?').to_string();
                                    win.input = query.clone();
                                    if let Some(dev) = topo.devices.get(&dev_id) {
                                        let items = help_cli(dev, session, &query);
                                        win.scrollback.push((format!("{prompt}{query}?"), false));
                                        if items.is_empty() {
                                            win.scrollback.push((
                                                "  No context completions available.".into(),
                                                false,
                                            ));
                                        } else {
                                            win.scrollback.push((format_completions(&items), false));
                                        }
                                    }
                                    set_cursor_pos(ctx, input_id, win.input.chars().count());
                                }

                                // Enter execution
                                let enter_pressed =
                                    resp.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
                                if enter_pressed {
                                    let line = std::mem::take(&mut win.input);
                                    let trimmed = line.trim().to_string();
                                    win.scrollback.push((format!("{prompt}{trimmed}"), false));
                                    if !trimmed.is_empty() {
                                        win.history.push(trimmed.clone());
                                        win.history_idx = None;
                                        let in_cfg = matches!(
                                            session.mode,
                                            junos_core::junos::cli::CliMode::Configuration { .. }
                                        );
                                        let out = execute_cli_line(
                                            topo,
                                            engine,
                                            dev_id,
                                            session,
                                            &trimmed,
                                        );
                                        if !out.text.is_empty() {
                                            win.scrollback.push((out.text, out.is_error));
                                        }
                                        let low = trimmed.to_ascii_lowercase();
                                        if !out.is_error
                                            && ((in_cfg && !low.starts_with("show") && !low.starts_with("run"))
                                                || low.starts_with("request ")
                                                || low.starts_with("clear "))
                                        {
                                            mutated = true;
                                        }
                                    }
                                    resp.request_focus();
                                }
                            });
                        });

                    input_id
                });

            // Click anywhere inside the black terminal box focuses the prompt
            let click_resp = ui.interact(
                term_frame.response.rect,
                ui.id().with(("cli_box_click", dev_id.0)),
                egui::Sense::click(),
            );
            if click_resp.clicked() {
                ctx.memory_mut(|m| m.request_focus(term_frame.inner));
            }
        });
    win.open = open;
    mutated
}

fn format_completions(items: &[(String, String)]) -> String {
    items
        .iter()
        .map(|(k, d)| format!("  {k:<22} {d}"))
        .collect::<Vec<_>>()
        .join("\n")
}
