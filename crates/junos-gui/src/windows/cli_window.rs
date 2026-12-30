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

pub struct CliWindowOutcome {
    pub mutated: bool,
    pub undo_before: Option<(Topology, String)>,
}

pub fn format_commit_confirmed_badge(remaining_secs: u32) -> String {
    let mins = remaining_secs / 60;
    let secs = remaining_secs % 60;
    format!("COMMIT CONFIRMED: auto-rollback in {mins:02}:{secs:02}")
}

pub fn append_rollback_notice(win: &mut CliWindowState, notice: &str) {
    push_scrollback(win, format!("*** {notice} ***"), true);
    win.scroll_to_bottom = true;
}

pub fn append_history_resync_notice(win: &mut CliWindowState, action_desc: &str) {
    win.pager_active = false;
    push_scrollback(
        win,
        format!("--- [{action_desc}] Configuration state resynced ---"),
        false,
    );
    win.scroll_to_bottom = true;
}

pub(crate) fn is_more_prompt_line(line: &str) -> bool {
    let t = line.trim();
    t.starts_with("---(more") && t.ends_with("---")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PagerAction {
    NextPage,
    NextLine,
    Quit,
}

/// Consumes single-key pager interactions (`Space`, `f`/`F`, `Enter`, `q`/`Q`) before `TextEdit`
/// sees them so `---(more` pagination advances or exits cleanly without losing focus or
/// leaking characters into the input buffer.
pub(crate) fn consume_pager_action(ui: &mut egui::Ui) -> Option<PagerAction> {
    ui.input_mut(|i| {
        let mut action: Option<PagerAction> = None;
        for ev in &i.events {
            match ev {
                egui::Event::Key {
                    key: Key::Space,
                    pressed: true,
                    modifiers,
                    ..
                } if modifiers.matches_exact(Modifiers::NONE) => {
                    action = Some(PagerAction::NextPage);
                    break;
                }
                egui::Event::Text(t) if t == " " => {
                    action = Some(PagerAction::NextPage);
                    break;
                }
                egui::Event::Key {
                    key: Key::F,
                    pressed: true,
                    modifiers,
                    ..
                } if modifiers.matches_exact(Modifiers::NONE)
                    || modifiers.matches_exact(Modifiers::SHIFT) =>
                {
                    action = Some(PagerAction::NextPage);
                    break;
                }
                egui::Event::Text(t) if t.eq_ignore_ascii_case("f") => {
                    action = Some(PagerAction::NextPage);
                    break;
                }
                egui::Event::Key {
                    key: Key::Enter,
                    pressed: true,
                    modifiers,
                    ..
                } if modifiers.matches_exact(Modifiers::NONE) => {
                    action = Some(PagerAction::NextLine);
                    break;
                }
                egui::Event::Key {
                    key: Key::Q,
                    pressed: true,
                    modifiers,
                    ..
                } if modifiers.matches_exact(Modifiers::NONE)
                    || modifiers.matches_exact(Modifiers::SHIFT) =>
                {
                    action = Some(PagerAction::Quit);
                    break;
                }
                egui::Event::Text(t) if t.eq_ignore_ascii_case("q") => {
                    action = Some(PagerAction::Quit);
                    break;
                }
                _ => {}
            }
        }
        if let Some(act) = action {
            i.events.retain(|ev| match act {
                PagerAction::NextPage => !matches!(
                    ev,
                    egui::Event::Key {
                        key: Key::Space | Key::F,
                        pressed: true,
                        ..
                    }
                ) && !matches!(ev, egui::Event::Text(t) if t == " " || t.eq_ignore_ascii_case("f")),
                PagerAction::NextLine => !matches!(
                    ev,
                    egui::Event::Key {
                        key: Key::Enter,
                        pressed: true,
                        ..
                    }
                ),
                PagerAction::Quit => !matches!(
                    ev,
                    egui::Event::Key {
                        key: Key::Q,
                        pressed: true,
                        ..
                    }
                ) && !matches!(ev, egui::Event::Text(t) if t.eq_ignore_ascii_case("q")),
            });
        }
        action
    })
}

/// Swallows non-control printable/text/paste input events while `---(more)---` pagination
/// is active so stray keystrokes (e.g. `'x'`) never leak into `win.input`.
pub(crate) fn swallow_non_pager_text_events(ui: &mut egui::Ui) {
    ui.input_mut(|i| {
        i.events.retain(|ev| match ev {
            egui::Event::Text(_) | egui::Event::Paste(_) => false,
            egui::Event::Key {
                pressed: true,
                modifiers,
                key,
                ..
            } if !modifiers.ctrl && !modifiers.command && !modifiers.alt => {
                matches!(key, Key::Escape)
            }
            _ => true,
        });
    });
}

fn apply_pager_output(win: &mut CliWindowState, session: &CliSession, out: junos_core::CliOutput) {
    if win
        .scrollback
        .last()
        .is_some_and(|(line, _)| is_more_prompt_line(line))
    {
        win.scrollback.pop();
    }
    if !out.text.is_empty() {
        push_scrollback(win, &out.text, out.is_error);
    }
    win.pager_active = session.is_paging();
    win.scroll_to_bottom = true;
}

pub struct CliWindowState {
    pub title: String,
    pub input: String,
    pub kill_buffer: String,
    pub scrollback: Vec<(String, bool)>,
    pub history: Vec<String>,
    pub history_idx: Option<usize>,
    pub history_draft: Option<String>,
    pub pager_active: bool,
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
            pager_active: false,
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
    session.loading_replace = false;
    session.loading_patch = false;
    session.loading_update = false;
    session.loading_buffer.clear();
    session.clear_pager();
}

fn junos_config_snapshot(topo: &Topology, dev_id: DeviceId) -> Option<Vec<u8>> {
    topo.devices
        .get(&dev_id)
        .and_then(|d| serde_json::to_vec(&(&d.name, d.os_mode, &d.junos)).ok())
}

fn summarize_cli_cmd(cmd: &str) -> String {
    let first_line = cmd.lines().next().unwrap_or(cmd).trim();
    if first_line.chars().count() > 36 {
        let short: String = first_line.chars().take(36).collect();
        format!("{short}...")
    } else {
        first_line.to_string()
    }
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
) -> CliWindowOutcome {
    if !win.open {
        return CliWindowOutcome {
            mutated: false,
            undo_before: None,
        };
    }
    let Some((dev_name, os_badge, commit_confirmed_rem)) = topo.devices.get(&dev_id).map(|d| {
        let badge = if d.kind.is_switch() {
            format!(" [{}]", d.os_mode.label())
        } else {
            format!(" [{}]", d.kind.sku_name())
        };
        let rem = d.junos.as_ref().and_then(|j| j.commit_confirmed_remaining);
        (d.name.clone(), badge, rem)
    }) else {
        win.open = false;
        return CliWindowOutcome {
            mutated: false,
            undo_before: None,
        };
    };
    win.title = format!("{dev_name}{os_badge}");

    let mut mutated = false;
    let mut undo_before: Option<(Topology, String)> = None;
    let mut open = win.open;
    egui::Window::new(format!("CLI — {}", win.title))
        .id(egui::Id::new(("cli_win", dev_id.0)))
        .open(&mut open)
        .default_size([740.0, 480.0])
        .min_size([520.0, 320.0])
        .resizable(true)
        .show(ctx, |ui| {
            ui.horizontal(|ui| {
                if win.pager_active {
                    ui.label(
                        RichText::new("[pager: Space/f=page, Enter=line, q=quit]")
                            .monospace()
                            .color(Color32::from_rgb(251, 191, 36)),
                    );
                } else if session.loading_set {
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
                if let Some(rem) = commit_confirmed_rem {
                    egui::Frame::new()
                        .fill(Color32::from_rgba_unmultiplied(245, 158, 11, 40))
                        .stroke(Stroke::new(1.0, Color32::from_rgb(245, 158, 11)))
                        .corner_radius(4)
                        .inner_margin(egui::Margin::symmetric(6, 2))
                        .show(ui, |ui| {
                            ui.label(
                                RichText::new(format_commit_confirmed_badge(rem))
                                    .monospace()
                                    .small()
                                    .strong()
                                    .color(Color32::from_rgb(251, 191, 36)),
                            )
                            .on_hover_text("Run 'commit' to confirm before auto-rollback fires");
                        });
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.small_button("Clear").clicked() {
                        win.scrollback.clear();
                        session.clear_pager();
                        win.pager_active = false;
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
                            push_scrollback(win, &out.text, out.is_error);
                        }
                        win.pager_active = session.is_paging();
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
                    let prompt = if win.pager_active {
                        "---(more)--- ".to_string()
                    } else {
                        session.prompt(&dev_name)
                    };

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
                                let paging_at_start = win.pager_active || session.is_paging();
                                let sc = handle_terminal_shortcuts_with_draft(
                                    ctx,
                                    ui,
                                    input_id,
                                    &mut win.input,
                                    &mut win.kill_buffer,
                                    &win.history,
                                    &mut win.history_idx,
                                    &mut win.history_draft,
                                    session.loading_set || paging_at_start,
                                );
                                let shortcut_modified_input = win.input != prev_before_sc;
                                if sc.clear_screen {
                                    win.scrollback.clear();
                                    win.scroll_to_bottom = true;
                                }
                                if let Some(old) = sc.cancel_line {
                                    push_scrollback(win, format!("{prompt}{old}^C"), false);
                                    if win.pager_active || session.is_paging() {
                                        session.clear_pager();
                                        win.pager_active = false;
                                    }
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
                                    let before_topo = topo.clone();
                                    let before_snap = junos_config_snapshot(topo, dev_id);
                                    push_scrollback(win, format!("{prompt}^D"), false);
                                    let out = execute_cli_line(topo, engine, dev_id, session, "^D");
                                    if !out.text.is_empty() {
                                        push_scrollback(win, &out.text, out.is_error);
                                    }
                                    win.pager_active = session.is_paging();
                                    if junos_config_snapshot(topo, dev_id) != before_snap {
                                        mutated = true;
                                        if undo_before.is_none() {
                                            undo_before = Some((
                                                before_topo,
                                                format!("CLI load on {dev_name}"),
                                            ));
                                        }
                                    }
                                    clear_text_edit_undoer(ctx, input_id);
                                    win.scroll_to_bottom = true;
                                }

                                let had_focus = ctx.memory(|m| m.has_focus(input_id));
                                // When `---(more` pagination is active, handle Space/f/F (next page),
                                // Enter (next line), and q/Q (quit), and swallow all other printable
                                // keystrokes so non-control keys never leak into `win.input`.
                                if (win.pager_active || session.is_paging()) && had_focus {
                                    win.input.clear();
                                    if let Some(pager_act) = consume_pager_action(ui) {
                                        let pager_cmd = match pager_act {
                                            PagerAction::NextPage => " ",
                                            PagerAction::NextLine => "",
                                            PagerAction::Quit => "q",
                                        };
                                        let out = execute_cli_line(
                                            topo, engine, dev_id, session, pager_cmd,
                                        );
                                        if pager_act == PagerAction::Quit {
                                            if win
                                                .scrollback
                                                .last()
                                                .is_some_and(|(line, _)| is_more_prompt_line(line))
                                            {
                                                win.scrollback.pop();
                                            }
                                            if !out.text.is_empty() {
                                                push_scrollback(win, &out.text, out.is_error);
                                            }
                                            session.clear_pager();
                                            win.pager_active = false;
                                            win.scroll_to_bottom = true;
                                        } else {
                                            apply_pager_output(win, session, out);
                                        }
                                        ctx.request_repaint();
                                    }
                                    if win.pager_active || session.is_paging() {
                                        swallow_non_pager_text_events(ui);
                                    }
                                }

                                let prev_input = win.input.clone();
                                let suppress_completions = session.loading_set || win.pager_active;
                                let tab_pressed = had_focus
                                    && !suppress_completions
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
                                if win.pager_active || session.is_paging() {
                                    win.input.clear();
                                }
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
                                    suppress_completions,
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
                                    suppress_completions,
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
                                    suppress_completions,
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

                                    win.history_idx = None;
                                    win.history_draft = None;

                                    if (win.pager_active || session.is_paging())
                                        && !is_multiline
                                        && (cmd.is_empty()
                                            || cmd.eq_ignore_ascii_case("q")
                                            || cmd.eq_ignore_ascii_case("f"))
                                    {
                                        // Preserve Space (" "), 'f' (page), Enter (""), or quit ("q") for pager
                                        let pager_line = if cmd.eq_ignore_ascii_case("q") {
                                            "q"
                                        } else if cmd.eq_ignore_ascii_case("f") {
                                            "f"
                                        } else if raw.contains(' ') {
                                            " "
                                        } else {
                                            ""
                                        };
                                        let out = execute_cli_line(
                                            topo, engine, dev_id, session, pager_line,
                                        );
                                        if pager_line == "q" {
                                            if win
                                                .scrollback
                                                .last()
                                                .is_some_and(|(line, _)| is_more_prompt_line(line))
                                            {
                                                win.scrollback.pop();
                                            }
                                            if !out.text.is_empty() {
                                                push_scrollback(win, &out.text, out.is_error);
                                            }
                                            session.clear_pager();
                                            win.pager_active = false;
                                            win.scroll_to_bottom = true;
                                        } else {
                                            apply_pager_output(win, session, out);
                                        }
                                    } else {
                                        for (idx, part) in cmd.split('\n').enumerate() {
                                            if idx == 0 {
                                                push_scrollback(
                                                    win,
                                                    format!("{prompt}{part}"),
                                                    false,
                                                );
                                            } else {
                                                push_scrollback(win, part, false);
                                            }
                                        }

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

                                            let before_topo = topo.clone();
                                            let before_snap = junos_config_snapshot(topo, dev_id);
                                            let out = execute_cli_line(
                                                topo, engine, dev_id, session, &cmd,
                                            );
                                            if !out.text.is_empty() {
                                                push_scrollback(win, &out.text, out.is_error);
                                            }
                                            win.pager_active = session.is_paging();
                                            if junos_config_snapshot(topo, dev_id) != before_snap {
                                                mutated = true;
                                                if undo_before.is_none() {
                                                    undo_before = Some((
                                                        before_topo,
                                                        format!(
                                                            "CLI {dev_name}: {}",
                                                            summarize_cli_cmd(&cmd)
                                                        ),
                                                    ));
                                                }
                                            }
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
    CliWindowOutcome {
        mutated,
        undo_before,
    }
}

fn format_completions(items: &[(String, String)]) -> String {
    items
        .iter()
        .map(|(k, d)| format!("  {k:<22} {d}"))
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use junos_core::{DeviceKind, SimEngine, Topology};

    #[test]
    fn test_cli_window_commit_confirmed_badge_and_headless_render() {
        assert_eq!(
            format_commit_confirmed_badge(65),
            "COMMIT CONFIRMED: auto-rollback in 01:05"
        );
        assert_eq!(
            format_commit_confirmed_badge(5),
            "COMMIT CONFIRMED: auto-rollback in 00:05"
        );

        let ctx = egui::Context::default();
        let mut topo = Topology::new();
        let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
        let mut engine = SimEngine::new();
        let mut sess = CliSession::default();
        for cmd in [
            "configure",
            "set system host-name R1-CC",
            "commit confirmed 2",
        ] {
            execute_cli_line(&mut topo, &mut engine, r1, &mut sess, cmd);
        }
        let mut win = CliWindowState::new("R1-CC".into());

        let _ = ctx.run(egui::RawInput::default(), |ctx| {
            let out = show_cli_window(ctx, r1, &mut win, &mut sess, &mut topo, &mut engine);
            assert!(!out.mutated);
            assert!(out.undo_before.is_none());
        });

        append_rollback_notice(&mut win, "R1-CC: commit confirmed timer expired");
        assert!(win
            .scrollback
            .last()
            .is_some_and(|(line, is_err)| *is_err && line.contains("timer expired")));
    }

    #[test]
    fn test_cli_window_pager_enter_space_q_ergonomics() {
        assert!(is_more_prompt_line("---(more 40%)---"));
        assert!(is_more_prompt_line("---(more)---"));
        assert!(!is_more_prompt_line("line 2"));

        let ctx = egui::Context::default();
        let mut topo = Topology::new();
        let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
        let mut engine = SimEngine::new();
        let mut sess = CliSession::default();
        // Set a small explicit screen-length so `show interfaces` produces `---(more X%)---`
        let sl_out = execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "set cli screen-length 3");
        assert!(!sl_out.is_error, "{}", sl_out.text);

        let mut win = CliWindowState::new("R1".into());
        // Initial frame focuses input
        let _ = ctx.run(egui::RawInput::default(), |ctx| {
            show_cli_window(ctx, r1, &mut win, &mut sess, &mut topo, &mut engine);
        });

        // Submit `show interfaces` -> activates both `win.pager_active` and `sess.is_paging()`
        win.input = "show interfaces".into();
        let _ = ctx.run(
            egui::RawInput {
                events: vec![egui::Event::Key {
                    key: Key::Enter,
                    physical_key: None,
                    pressed: true,
                    repeat: false,
                    modifiers: Modifiers::NONE,
                }],
                ..Default::default()
            },
            |ctx| {
                show_cli_window(ctx, r1, &mut win, &mut sess, &mut topo, &mut engine);
            },
        );
        assert!(
            win.pager_active && sess.is_paging(),
            "paginated output ending in ---(more must activate pager_active & sess.is_paging(); scrollback: {:?}",
            win.scrollback
        );
        let offset_after_page1 = sess.pager_offset;
        assert_eq!(offset_after_page1, 3, "initial page must advance by screen-length (3)");
        let hist_len_before = win.history.len();

        // Pressing Space advances 1 full page (+3 lines) without leaking space into input or history
        let _ = ctx.run(
            egui::RawInput {
                events: vec![
                    egui::Event::Key {
                        key: Key::Space,
                        physical_key: None,
                        pressed: true,
                        repeat: false,
                        modifiers: Modifiers::NONE,
                    },
                    egui::Event::Text(" ".into()),
                ],
                ..Default::default()
            },
            |ctx| {
                show_cli_window(ctx, r1, &mut win, &mut sess, &mut topo, &mut engine);
            },
        );
        assert!(win.input.is_empty(), "Space in pager must not leak into input");
        assert_eq!(win.history.len(), hist_len_before);
        assert!(
            sess.is_paging() && sess.pager_offset == offset_after_page1 + 3,
            "Space must advance 1 full page (+3 lines), offset={}",
            sess.pager_offset
        );

        // Auditor R2 regression (#127 #7): pressing 'f' advances 1 full page (+3 lines) without leaking 'f' into input/history
        let offset_before_f = sess.pager_offset;
        let _ = ctx.run(
            egui::RawInput {
                events: vec![
                    egui::Event::Key {
                        key: Key::F,
                        physical_key: None,
                        pressed: true,
                        repeat: false,
                        modifiers: Modifiers::NONE,
                    },
                    egui::Event::Text("f".into()),
                ],
                ..Default::default()
            },
            |ctx| {
                show_cli_window(ctx, r1, &mut win, &mut sess, &mut topo, &mut engine);
            },
        );
        assert!(win.input.is_empty(), "'f' in pager must not leak into input");
        assert_eq!(win.history.len(), hist_len_before);
        assert!(
            sess.is_paging() && sess.pager_offset == offset_before_f + 3,
            "'f' must advance 1 full page (+3 lines), offset={}",
            sess.pager_offset
        );

        // Pressing Enter advances 1 single line (+1) without leaking into input or history
        let offset_before_enter = sess.pager_offset;
        let _ = ctx.run(
            egui::RawInput {
                events: vec![egui::Event::Key {
                    key: Key::Enter,
                    physical_key: None,
                    pressed: true,
                    repeat: false,
                    modifiers: Modifiers::NONE,
                }],
                ..Default::default()
            },
            |ctx| {
                show_cli_window(ctx, r1, &mut win, &mut sess, &mut topo, &mut engine);
            },
        );
        assert!(win.input.is_empty(), "Enter in pager must not leak into input");
        assert_eq!(win.history.len(), hist_len_before);
        assert_eq!(
            sess.pager_offset,
            offset_before_enter + 1,
            "Enter must advance exactly 1 line in Junos pager"
        );

        // Pressing 'q' while pager is active exits pager cleanly without polluting input or history
        let _ = ctx.run(
            egui::RawInput {
                events: vec![
                    egui::Event::Key {
                        key: Key::Q,
                        physical_key: None,
                        pressed: true,
                        repeat: false,
                        modifiers: Modifiers::NONE,
                    },
                    egui::Event::Text("q".into()),
                ],
                ..Default::default()
            },
            |ctx| {
                show_cli_window(ctx, r1, &mut win, &mut sess, &mut topo, &mut engine);
            },
        );
        assert!(
            !win.pager_active && !sess.is_paging(),
            "'q' must exit pager mode cleanly on both CliWindowState and CliSession"
        );
        assert!(win.input.is_empty(), "'q' must not leak into CLI input buffer");
        assert_eq!(
            win.history.len(),
            hist_len_before,
            "pager keypresses must not pollute CLI command history"
        );

        // Start paging again and verify Ctrl+C clears both `win.pager_active` and `sess.is_paging()`
        win.input = "show interfaces".into();
        let _ = ctx.run(
            egui::RawInput {
                events: vec![egui::Event::Key {
                    key: Key::Enter,
                    physical_key: None,
                    pressed: true,
                    repeat: false,
                    modifiers: Modifiers::NONE,
                }],
                ..Default::default()
            },
            |ctx| {
                show_cli_window(ctx, r1, &mut win, &mut sess, &mut topo, &mut engine);
            },
        );
        assert!(win.pager_active && sess.is_paging());
        let _ = ctx.run(
            egui::RawInput {
                events: vec![egui::Event::Key {
                    key: Key::C,
                    physical_key: None,
                    pressed: true,
                    repeat: false,
                    modifiers: Modifiers::CTRL,
                }],
                ..Default::default()
            },
            |ctx| {
                show_cli_window(ctx, r1, &mut win, &mut sess, &mut topo, &mut engine);
            },
        );
        assert!(
            !win.pager_active && !sess.is_paging(),
            "Ctrl+C must clear active pager state on both GUI window and CliSession"
        );
    }

    #[test]
    fn test_cli_window_pager_swallows_non_control_keys_without_polluting_input() {
        let ctx = egui::Context::default();
        let mut topo = Topology::new();
        let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
        let mut engine = SimEngine::new();
        let mut sess = CliSession::default();
        let sl_out =
            execute_cli_line(&mut topo, &mut engine, r1, &mut sess, "set cli screen-length 3");
        assert!(!sl_out.is_error, "{}", sl_out.text);

        let mut win = CliWindowState::new("R1".into());
        // Focus input
        let _ = ctx.run(egui::RawInput::default(), |ctx| {
            show_cli_window(ctx, r1, &mut win, &mut sess, &mut topo, &mut engine);
        });

        // Trigger pager via `show interfaces`
        win.input = "show interfaces".into();
        let _ = ctx.run(
            egui::RawInput {
                events: vec![egui::Event::Key {
                    key: Key::Enter,
                    physical_key: None,
                    pressed: true,
                    repeat: false,
                    modifiers: Modifiers::NONE,
                }],
                ..Default::default()
            },
            |ctx| {
                show_cli_window(ctx, r1, &mut win, &mut sess, &mut topo, &mut engine);
            },
        );
        assert!(win.pager_active && sess.is_paging());
        let offset_before_x = sess.pager_offset;

        // Typing 'x' (printable non-control key) must NOT leak into win.input or exit/advance pager
        let _ = ctx.run(
            egui::RawInput {
                events: vec![
                    egui::Event::Key {
                        key: Key::X,
                        physical_key: None,
                        pressed: true,
                        repeat: false,
                        modifiers: Modifiers::NONE,
                    },
                    egui::Event::Text("x".into()),
                ],
                ..Default::default()
            },
            |ctx| {
                show_cli_window(ctx, r1, &mut win, &mut sess, &mut topo, &mut engine);
            },
        );
        assert!(
            win.input.is_empty(),
            "typing 'x' during active pager must not leak into win.input, got {:?}",
            win.input
        );
        assert!(win.pager_active && sess.is_paging());
        assert_eq!(sess.pager_offset, offset_before_x);

        // Pasting arbitrary text during paging must also be swallowed
        let _ = ctx.run(
            egui::RawInput {
                events: vec![egui::Event::Paste("leaked-paste".into())],
                ..Default::default()
            },
            |ctx| {
                show_cli_window(ctx, r1, &mut win, &mut sess, &mut topo, &mut engine);
            },
        );
        assert!(win.input.is_empty());
        assert!(win.pager_active && sess.is_paging());

        // Subsequent Space & 'q' still work cleanly right after stray keys
        let _ = ctx.run(
            egui::RawInput {
                events: vec![
                    egui::Event::Key {
                        key: Key::Space,
                        physical_key: None,
                        pressed: true,
                        repeat: false,
                        modifiers: Modifiers::NONE,
                    },
                    egui::Event::Text(" ".into()),
                ],
                ..Default::default()
            },
            |ctx| {
                show_cli_window(ctx, r1, &mut win, &mut sess, &mut topo, &mut engine);
            },
        );
        assert_eq!(sess.pager_offset, offset_before_x + 3);
        assert!(win.input.is_empty());

        let _ = ctx.run(
            egui::RawInput {
                events: vec![
                    egui::Event::Key {
                        key: Key::Q,
                        physical_key: None,
                        pressed: true,
                        repeat: false,
                        modifiers: Modifiers::NONE,
                    },
                    egui::Event::Text("q".into()),
                ],
                ..Default::default()
            },
            |ctx| {
                show_cli_window(ctx, r1, &mut win, &mut sess, &mut topo, &mut engine);
            },
        );
        assert!(!win.pager_active && !sess.is_paging());
        assert!(win.input.is_empty());
    }
}
