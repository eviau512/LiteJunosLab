use egui::{Color32, FontId, Key, Modifiers, RichText, Stroke};
use junos_core::{
    complete_cli_with_trigger, execute_cli_line, help_cli, CliSession, CompletionTrigger,
    DeviceId, SimEngine, Topology,
};

use crate::windows::cli_shortcuts::{
    clear_text_edit_undoer, consume_key_exact, extract_help_query,
    handle_terminal_shortcuts_with_draft, set_cursor_pos, should_trigger_space_completion,
    should_trigger_tab_completion,
};

const MAX_SCROLLBACK_LINES: usize = 2000;
const MAX_HISTORY_ENTRIES: usize = 500;
const MAX_MULTI_LINE_HISTORY: usize = 10;

pub struct CliWindowState {
    pub title: String,
    pub input: String,
    pub kill_buffer: String,
    pub scrollback: Vec<(String, bool)>,
    pub history: Vec<String>,
    pub history_idx: Option<usize>,
    pub history_draft: Option<String>,
    pub scroll_to_bottom: bool,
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
            history_draft: None,
            scroll_to_bottom: true,
            open: true,
            needs_focus: true,
        }
    }
}

fn push_scrollback(win: &mut CliWindowState, text: impl AsRef<str>, is_error: bool) {
    for line in text.as_ref().split('\n') {
        win.scrollback.push((line.to_string(), is_error));
    }
    if win.scrollback.len() > MAX_SCROLLBACK_LINES {
        let excess = win.scrollback.len() - MAX_SCROLLBACK_LINES;
        win.scrollback.drain(0..excess);
    }
}

fn push_history(win: &mut CliWindowState, entry: String) {
    if win.history.last().map(String::as_str) != Some(entry.as_str()) {
        win.history.push(entry);
        if win.history.len() > MAX_HISTORY_ENTRIES {
            let excess = win.history.len() - MAX_HISTORY_ENTRIES;
            win.history.drain(0..excess);
        }
    }
}

fn reset_loading_state(session: &mut CliSession) {
    session.loading_set = false;
    session.loading_relative = false;
    session.loading_override = false;
    session.loading_hierarchical = false;
    session.loading_buffer.clear();
}

fn device_snapshot(topo: &Topology, dev_id: DeviceId) -> Option<Vec<u8>> {
    topo.devices
        .get(&dev_id)
        .and_then(|d| serde_json::to_vec(d).ok())
}

fn loading_banner_text(session: &CliSession) -> String {
    let mode = match (session.loading_override, session.loading_hierarchical) {
        (true, true) => "[loading override (hierarchical) — Ctrl+D to finish, Ctrl+C to abort]",
        (true, false) => "[loading override (set) — Ctrl+D to finish, Ctrl+C to abort]",
        (false, true) => "[loading merge (hierarchical) — Ctrl+D to finish, Ctrl+C to abort]",
        (false, false) => "[loading set/merge — Ctrl+D to finish, Ctrl+C to abort]",
    };
    if let Some(edit) = session.edit_banner() {
        format!("{edit} {mode}")
    } else {
        mode.to_string()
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
                if session.loading_set {
                    ui.label(
                        RichText::new(loading_banner_text(session))
                            .monospace()
                            .color(Color32::from_rgb(251, 191, 36)),
                    );
                } else if let Some(banner) = session.edit_banner() {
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
                        win.scroll_to_bottom = true;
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
                        win.needs_focus = true;
                    }
                    let show_cfg_btn = ui
                        .add_enabled(!session.loading_set, egui::Button::new("Show Config").small())
                        .on_disabled_hover_text("Disabled during active load terminal session");
                    if show_cfg_btn.clicked() && !session.loading_set {
                        let before_prompt = session.prompt(&dev_name);
                        let cmd = if matches!(
                            session.mode,
                            junos_core::junos::cli::CliMode::Configuration { .. }
                        ) {
                            "run show configuration | display set"
                        } else {
                            "show configuration | display set"
                        };
                        let out = execute_cli_line(topo, engine, dev_id, session, cmd);
                        push_scrollback(win, format!("{before_prompt}{cmd}"), false);
                        if !out.text.is_empty() {
                            push_scrollback(win, out.text, out.is_error);
                        }
                        win.scroll_to_bottom = true;
                        win.needs_focus = true;
                    }
                });
            });
            ui.add_space(4.0);

            // Single unified black terminal box (Packet Tracer style)
            egui::Frame::new()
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
                            let mut prompt_resp = None;
                            ui.horizontal(|ui| {
                                ui.spacing_mut().item_spacing.x = 0.0;
                                ui.label(
                                    RichText::new(&prompt)
                                        .font(FontId::monospace(13.0))
                                        .color(Color32::from_rgb(52, 211, 153)),
                                );

                                let prev_before_sc = win.input.clone();
                                let sc = handle_terminal_shortcuts_with_draft(
                                    ctx,
                                    ui,
                                    input_id,
                                    &mut win.input,
                                    &mut win.kill_buffer,
                                    &win.history,
                                    &mut win.history_idx,
                                    &mut win.history_draft,
                                    session.loading_set,
                                );
                                let shortcut_modified_input = win.input != prev_before_sc;
                                if sc.clear_screen {
                                    win.scrollback.clear();
                                    win.scroll_to_bottom = true;
                                }
                                if let Some(old) = sc.cancel_line {
                                    push_scrollback(win, format!("{prompt}{old}^C"), false);
                                    reset_loading_state(session);
                                    win.scroll_to_bottom = true;
                                }
                                if sc.redraw_line {
                                    push_scrollback(
                                        win,
                                        format!("{prompt}{}", win.input),
                                        false,
                                    );
                                    win.scroll_to_bottom = true;
                                }
                                if sc.submit_eof {
                                    let before_snap = device_snapshot(topo, dev_id);
                                    push_scrollback(win, format!("{prompt}^D"), false);
                                    let out = execute_cli_line(topo, engine, dev_id, session, "^D");
                                    if !out.text.is_empty() {
                                        push_scrollback(win, out.text, out.is_error);
                                    }
                                    if device_snapshot(topo, dev_id) != before_snap {
                                        mutated = true;
                                    }
                                    clear_text_edit_undoer(ctx, input_id);
                                    win.scroll_to_bottom = true;
                                }

                                let prev_input = win.input.clone();
                                let had_focus = ctx.memory(|m| m.has_focus(input_id));
                                let tab_pressed = had_focus
                                    && !session.loading_set
                                    && consume_key_exact(ui, Modifiers::NONE, Key::Tab);

                                let output = egui::TextEdit::singleline(&mut win.input)
                                    .id(input_id)
                                    .frame(false)
                                    .font(FontId::monospace(13.0))
                                    .text_color(Color32::from_rgb(241, 245, 249))
                                    .desired_width(ui.available_width())
                                    .lock_focus(true)
                                    .show(ui);
                                let resp = output.response;
                                let cursor_at_end = {
                                    let end = win.input.chars().count();
                                    output
                                        .cursor_range
                                        .map(|r| {
                                            r.primary.ccursor.index == end
                                                && r.secondary.ccursor.index == end
                                        })
                                        .unwrap_or(true)
                                };

                                if win.needs_focus {
                                    resp.request_focus();
                                    win.needs_focus = false;
                                }

                                // Editing a recalled history entry detaches from history_idx
                                if resp.changed()
                                    && !shortcut_modified_input
                                    && win.history_idx.is_some()
                                {
                                    win.history_idx = None;
                                    win.history_draft = None;
                                }

                                // Space-bar Junos auto-completion (respect `set cli complete-on-space`)
                                if should_trigger_space_completion(
                                    session.complete_on_space,
                                    session.loading_set,
                                    resp.changed(),
                                    &prev_input,
                                    &win.input,
                                    cursor_at_end,
                                ) {
                                    if let Some(dev) = topo.devices.get(&dev_id) {
                                        let res = complete_cli_with_trigger(
                                            dev,
                                            session,
                                            &prev_input,
                                            CompletionTrigger::Space,
                                        );
                                        win.input = res.completed;
                                        if res.ambiguous && !res.matches.is_empty() {
                                            push_scrollback(
                                                win,
                                                format!("{prompt}{prev_input}"),
                                                false,
                                            );
                                            push_scrollback(win, "ambiguous command", true);
                                            push_scrollback(
                                                win,
                                                format_completions(&res.matches),
                                                false,
                                            );
                                            win.scroll_to_bottom = true;
                                        }
                                        set_cursor_pos(ctx, input_id, win.input.chars().count());
                                        ctx.request_repaint();
                                    }
                                }

                                // Tab completion
                                if should_trigger_tab_completion(
                                    had_focus || resp.has_focus(),
                                    session.loading_set,
                                    tab_pressed,
                                    &win.input,
                                    cursor_at_end,
                                ) {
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
                                            ctx.request_repaint();
                                        } else if !res.matches.is_empty() {
                                            push_scrollback(
                                                win,
                                                format!("{prompt}{}", win.input),
                                                false,
                                            );
                                            push_scrollback(
                                                win,
                                                format_completions(&res.matches),
                                                false,
                                            );
                                            win.scroll_to_bottom = true;
                                        }
                                    }
                                    resp.request_focus();
                                } else if tab_pressed {
                                    resp.request_focus();
                                }

                                // '?' live context help
                                if let Some(query) = extract_help_query(
                                    session.loading_set,
                                    resp.has_focus(),
                                    resp.changed(),
                                    &prev_input,
                                    &win.input,
                                    cursor_at_end,
                                ) {
                                    win.input = query.clone();
                                    if let Some(dev) = topo.devices.get(&dev_id) {
                                        let items = help_cli(dev, session, &query);
                                        push_scrollback(win, format!("{prompt}{query}?"), false);
                                        if items.is_empty() {
                                            push_scrollback(
                                                win,
                                                "  No context completions available.",
                                                false,
                                            );
                                        } else {
                                            push_scrollback(
                                                win,
                                                format_completions(&items),
                                                false,
                                            );
                                        }
                                        win.scroll_to_bottom = true;
                                    }
                                    set_cursor_pos(ctx, input_id, win.input.chars().count());
                                    ctx.request_repaint();
                                }

                                // Enter execution
                                let enter_pressed =
                                    resp.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
                                if enter_pressed {
                                    let raw = std::mem::take(&mut win.input)
                                        .replace("\r\n", "\n")
                                        .replace('\r', "\n");
                                    let is_multiline = raw.contains('\n');
                                    let cmd = if is_multiline {
                                        raw.trim_matches('\n').to_string()
                                    } else {
                                        raw.trim().to_string()
                                    };

                                    for (idx, part) in cmd.split('\n').enumerate() {
                                        if idx == 0 {
                                            push_scrollback(win, format!("{prompt}{part}"), false);
                                        } else {
                                            push_scrollback(win, part, false);
                                        }
                                    }

                                    win.history_idx = None;
                                    win.history_draft = None;

                                    if !cmd.trim().is_empty() {
                                        if is_multiline {
                                            let lines: Vec<&str> = cmd
                                                .lines()
                                                .map(str::trim)
                                                .filter(|l| !l.is_empty())
                                                .collect();
                                            if lines.len() <= MAX_MULTI_LINE_HISTORY {
                                                for l in lines {
                                                    push_history(win, l.to_string());
                                                }
                                            }
                                        } else {
                                            push_history(win, cmd.clone());
                                        }

                                        let before_snap = device_snapshot(topo, dev_id);
                                        let out = execute_cli_line(
                                            topo, engine, dev_id, session, &cmd,
                                        );
                                        if !out.text.is_empty() {
                                            push_scrollback(win, out.text, out.is_error);
                                        }
                                        if device_snapshot(topo, dev_id) != before_snap {
                                            mutated = true;
                                        }
                                    }
                                    clear_text_edit_undoer(ctx, input_id);
                                    win.scroll_to_bottom = true;
                                    resp.request_focus();
                                }

                                if win.scroll_to_bottom {
                                    resp.scroll_to_me(Some(egui::Align::BOTTOM));
                                    win.scroll_to_bottom = false;
                                }
                                prompt_resp = Some(resp);
                            });

                            // Click empty area below the prompt (without overlapping labels/scrollbar)
                            let empty_size =
                                egui::vec2(ui.available_width(), ui.available_height().max(24.0));
                            let empty_resp = ui.allocate_response(empty_size, egui::Sense::click());
                            if empty_resp.clicked() {
                                if let Some(r) = prompt_resp {
                                    r.request_focus();
                                } else {
                                    ctx.memory_mut(|m| m.request_focus(input_id));
                                }
                            }
                        });
                });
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
