use egui::{Color32, FontId, Key, Modifiers, RichText, Stroke};
use junos_core::host::validate_junos_remote_access;
use junos_core::junos::cli::{CliMode, ConfigEditMode};
use junos_core::{
    complete_cli_with_trigger, execute_cli_line, execute_pc_command_full, help_cli,
    resolve_hostname, CliSession, CompletionTrigger, DeviceId, ServiceProto, SimEngine, Topology,
};

use crate::windows::cli_shortcuts::{
    clear_text_edit_undoer, consume_key_exact, extract_help_query, handle_terminal_shortcuts,
    set_cursor_pos, should_trigger_space_completion, should_trigger_tab_completion,
    TerminalShortcutResult,
};
use crate::windows::cli_window::format_commit_confirmed_badge;
use crate::windows::pc::{PcApp, PcWindowState};

/// Releases any `exclusive_lock`, `active_editors` entry, and private/loading state held
/// by a PC SSH/Telnet or RS-232 Serial session on `target_id`.
pub fn release_remote_session_lock(
    topo: &mut Topology,
    target_id: DeviceId,
    session: &mut CliSession,
) {
    if let Some(junos) = topo
        .devices
        .get_mut(&target_id)
        .and_then(|d| d.junos.as_mut())
    {
        junos
            .active_editors
            .retain(|(sid, _, _)| *sid != session.session_id);
        if junos
            .exclusive_lock
            .as_ref()
            .is_some_and(|(sid, _)| *sid == session.session_id)
        {
            junos.exclusive_lock = None;
            if session.config_mode == ConfigEditMode::Exclusive && junos.has_uncommitted_changes() {
                junos.candidate = junos.active.clone();
            }
        }
    }
    reset_cli_session_ephemeral_state(session);
}

#[derive(Default)]
pub struct TerminalDrawOutcome {
    pub mutated: bool,
    pub undo_before: Option<(Topology, String)>,
    #[cfg(test)]
    pub snapshotted: bool,
}

pub fn reset_cli_session_ephemeral_state(session: &mut CliSession) {
    session.mode = CliMode::Operational;
    session.config_mode = ConfigEditMode::Shared;
    session.private_candidate = None;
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

fn pc_host_snapshot(topo: &Topology, dev_id: DeviceId) -> Option<Vec<u8>> {
    topo.devices
        .get(&dev_id)
        .and_then(|d| serde_json::to_vec(&d.host).ok())
}

fn junos_target_snapshot(topo: &Topology, target_id: DeviceId) -> Option<Vec<u8>> {
    topo.devices
        .get(&target_id)
        .and_then(|d| serde_json::to_vec(&(&d.name, d.os_mode, &d.junos)).ok())
}

fn remote_hosts_snapshot(topo: &Topology, self_id: DeviceId) -> Vec<(DeviceId, Option<Vec<u8>>)> {
    topo.devices
        .iter()
        .filter(|(&id, d)| id != self_id && d.host.is_some())
        .map(|(&id, d)| (id, serde_json::to_vec(&d.host).ok()))
        .collect()
}

pub fn draw_command_prompt(
    ctx: &egui::Context,
    ui: &mut egui::Ui,
    dev_id: DeviceId,
    win: &mut PcWindowState,
    topo: &mut Topology,
    engine: &mut SimEngine,
) -> TerminalDrawOutcome {
    let mut outcome = TerminalDrawOutcome::default();
    let dev_name = topo
        .devices
        .get(&dev_id)
        .map(|d| d.name.clone())
        .unwrap_or_else(|| "PC".into());

    // If an interactive SSH/Telnet session is active, render remote Junos CLI inside the same black box
    if let Some((target_id, proto, user)) = win.remote_target.clone() {
        let target_name = topo
            .devices
            .get(&target_id)
            .map(|d| d.name.clone())
            .unwrap_or_else(|| "Remote".into());
        win.remote_session.user = user.clone();

        let target_rem = topo
            .devices
            .get(&target_id)
            .and_then(|d| d.junos.as_ref())
            .and_then(|j| j.commit_confirmed_remaining);
        ui.horizontal(|ui| {
            ui.colored_label(
                Color32::from_rgb(34, 211, 238),
                format!(
                    "[{} Session -> {target_name} ({})]",
                    proto.label(),
                    win.remote_session.edit_banner().unwrap_or_else(|| "operational".into())
                ),
            );
            if let Some(rem) = target_rem {
                ui.colored_label(
                    Color32::from_rgb(251, 191, 36),
                    format!("[{}]", format_commit_confirmed_badge(rem)),
                );
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.small_button("Disconnect").clicked() {
                    release_remote_session_lock(topo, target_id, &mut win.remote_session);
                    win.remote_target = None;
                    win.term_output.push("Connection closed by local host.".into());
                    win.term_needs_focus = true;
                }
            });
        });

        let prompt = if win.remote_session.is_paging() {
            "---(more)--- ".to_string()
        } else {
            win.remote_session.prompt(&target_name)
        };
        let input_id = ui.id().with(("pc_cmd_prompt_ssh", dev_id.0));
        let mut disconnect = false;

        let frame = egui::Frame::new()
            .fill(Color32::from_rgb(5, 15, 19))
            .stroke(Stroke::new(1.0, Color32::from_rgb(27, 63, 74)))
            .corner_radius(6)
            .inner_margin(10.0)
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.set_height(ui.available_height());

                egui::ScrollArea::vertical()
                    .id_salt(("pc_ssh_scroll", dev_id.0))
                    .auto_shrink([false, false])
                    .stick_to_bottom(true)
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        for line in &win.term_output {
                            ui.add(
                                egui::Label::new(
                                    RichText::new(line)
                                        .font(FontId::monospace(13.0))
                                        .color(Color32::from_rgb(226, 232, 240)),
                                )
                                .wrap(),
                            );
                        }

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
                                &mut win.term_input,
                                &mut win.term_kill_buffer,
                                &win.term_history,
                                &mut win.term_history_idx,
                                win.remote_session.loading_set || win.remote_session.is_paging(),
                            );
                            if let Some(before_topo) = apply_junos_shortcut_outcome(
                                sc,
                                &prompt,
                                &win.term_input,
                                &mut win.term_output,
                                target_id,
                                &mut win.remote_session,
                                topo,
                                engine,
                            ) {
                                outcome.mutated = true;
                                #[cfg(test)]
                                {
                                    outcome.snapshotted = true;
                                }
                                if outcome.undo_before.is_none() {
                                    outcome.undo_before = Some((
                                        before_topo,
                                        format!("{dev_name} (Command Prompt)"),
                                    ));
                                }
                            }

                            let had_focus = ctx.memory(|m| m.has_focus(input_id));
                            if win.remote_session.is_paging() && had_focus {
                                win.term_input.clear();
                                if let Some(pager_act) =
                                    crate::windows::cli_window::consume_pager_action(ui)
                                {
                                    let pager_cmd = match pager_act {
                                        crate::windows::cli_window::PagerAction::NextPage => " ",
                                        crate::windows::cli_window::PagerAction::NextLine => "",
                                        crate::windows::cli_window::PagerAction::Quit => "q",
                                    };
                                    let out = execute_cli_line(
                                        topo,
                                        engine,
                                        target_id,
                                        &mut win.remote_session,
                                        pager_cmd,
                                    );
                                    apply_terminal_pager_output(&mut win.term_output, out);
                                    if pager_act == crate::windows::cli_window::PagerAction::Quit {
                                        win.remote_session.clear_pager();
                                    }
                                    ctx.request_repaint();
                                }
                                if win.remote_session.is_paging() {
                                    crate::windows::cli_window::swallow_non_pager_text_events(ui);
                                }
                            }

                            let prev_input = win.term_input.clone();
                            let suppress_completions =
                                win.remote_session.loading_set || win.remote_session.is_paging();
                            let tab_pressed = had_focus
                                && !suppress_completions
                                && consume_key_exact(ui, Modifiers::NONE, Key::Tab);
                            let output = egui::TextEdit::singleline(&mut win.term_input)
                                .id(input_id)
                                .frame(false)
                                .font(FontId::monospace(13.0))
                                .text_color(Color32::from_rgb(241, 245, 249))
                                .desired_width(ui.available_width())
                                .lock_focus(true)
                                .show(ui);
                            let resp = output.response;
                            if win.remote_session.is_paging() {
                                win.term_input.clear();
                            }
                            let cursor_at_end = {
                                let end = win.term_input.chars().count();
                                output
                                    .cursor_range
                                    .map(|r| {
                                        r.primary.ccursor.index == end
                                            && r.secondary.ccursor.index == end
                                    })
                                    .unwrap_or(true)
                            };

                            if win.term_needs_focus {
                                resp.request_focus();
                                win.term_needs_focus = false;
                            }

                            if should_trigger_space_completion(
                                win.remote_session.complete_on_space,
                                suppress_completions,
                                resp.changed(),
                                &prev_input,
                                &win.term_input,
                                cursor_at_end,
                            ) {
                                if let Some(tdev) = topo.devices.get(&target_id) {
                                    let res = complete_cli_with_trigger(
                                        tdev,
                                        &win.remote_session,
                                        &prev_input,
                                        CompletionTrigger::Space,
                                    );
                                    win.term_input = res.completed;
                                    if res.ambiguous && !res.matches.is_empty() {
                                        win.term_output.push(format!("{prompt}{prev_input}"));
                                        win.term_output.push("ambiguous command".into());
                                        win.term_output.push(format_help(&res.matches));
                                    }
                                    set_cursor_pos(ctx, input_id, win.term_input.chars().count());
                                }
                            }

                            if should_trigger_tab_completion(
                                had_focus || resp.has_focus(),
                                suppress_completions,
                                tab_pressed,
                                &win.term_input,
                                cursor_at_end,
                            ) {
                                if let Some(tdev) = topo.devices.get(&target_id) {
                                    let res = complete_cli_with_trigger(
                                        tdev,
                                        &win.remote_session,
                                        &win.term_input,
                                        CompletionTrigger::Tab,
                                    );
                                    if res.completed != win.term_input {
                                        win.term_input = res.completed;
                                        set_cursor_pos(
                                            ctx,
                                            input_id,
                                            win.term_input.chars().count(),
                                        );
                                    } else if !res.matches.is_empty() {
                                        win.term_output.push(format!("{prompt}{}", win.term_input));
                                        win.term_output.push(format_help(&res.matches));
                                    }
                                }
                                resp.request_focus();
                            } else if tab_pressed {
                                resp.request_focus();
                            }

                            if let Some(q) = extract_help_query(
                                suppress_completions,
                                resp.has_focus(),
                                resp.changed(),
                                &prev_input,
                                &win.term_input,
                                cursor_at_end,
                            ) {
                                win.term_input = q.clone();
                                if let Some(tdev) = topo.devices.get(&target_id) {
                                    let items = help_cli(tdev, &win.remote_session, &q);
                                    win.term_output.push(format!("{prompt}{q}?"));
                                    win.term_output.push(format_help(&items));
                                }
                                set_cursor_pos(ctx, input_id, win.term_input.chars().count());
                            }

                            let enter =
                                resp.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
                            if enter {
                                let line = std::mem::take(&mut win.term_input);
                                let trimmed = line.trim().to_string();
                                if win.remote_session.is_paging()
                                    && (trimmed.is_empty()
                                        || trimmed.eq_ignore_ascii_case("q")
                                        || trimmed.eq_ignore_ascii_case("f"))
                                {
                                    let pager_line = if trimmed.eq_ignore_ascii_case("q") {
                                        "q"
                                    } else if trimmed.eq_ignore_ascii_case("f") {
                                        "f"
                                    } else if line.contains(' ') {
                                        " "
                                    } else {
                                        ""
                                    };
                                    let out = execute_cli_line(
                                        topo,
                                        engine,
                                        target_id,
                                        &mut win.remote_session,
                                        pager_line,
                                    );
                                    apply_terminal_pager_output(&mut win.term_output, out);
                                } else {
                                    win.term_output.push(format!("{prompt}{trimmed}"));
                                    if !trimmed.is_empty() {
                                        win.term_history.push(trimmed.clone());
                                        win.term_history_idx = None;
                                        if trimmed.eq_ignore_ascii_case("exit")
                                            && matches!(
                                                win.remote_session.mode,
                                                junos_core::junos::cli::CliMode::Operational
                                            )
                                        {
                                            disconnect = true;
                                        } else {
                                            let was_loading = win.remote_session.loading_set;
                                            let was_config = !matches!(
                                                win.remote_session.mode,
                                                junos_core::junos::cli::CliMode::Operational
                                            ) || was_loading;
                                            let skip_snapshot = !was_loading
                                                && is_strictly_readonly_junos_cmd(
                                                    was_config, &trimmed,
                                                );
                                            let before_topo = if skip_snapshot {
                                                None
                                            } else {
                                                #[cfg(test)]
                                                {
                                                    outcome.snapshotted = true;
                                                }
                                                Some(topo.clone())
                                            };
                                            let before_snap = if skip_snapshot {
                                                None
                                            } else {
                                                junos_target_snapshot(topo, target_id)
                                            };
                                            let out = execute_cli_line(
                                                topo,
                                                engine,
                                                target_id,
                                                &mut win.remote_session,
                                                &trimmed,
                                            );
                                            let snap_changed = !skip_snapshot
                                                && junos_target_snapshot(topo, target_id)
                                                    != before_snap;
                                            let cmd_mutating = !was_loading
                                                && !win.remote_session.loading_set
                                                && is_junos_cmd_mutating(
                                                    was_config,
                                                    &trimmed,
                                                    out.is_error,
                                                );
                                            if snap_changed || cmd_mutating {
                                                outcome.mutated = true;
                                                if outcome.undo_before.is_none() {
                                                    if let Some(bt) = before_topo {
                                                        outcome.undo_before = Some((
                                                            bt,
                                                            format!("{dev_name} (Command Prompt)"),
                                                        ));
                                                    }
                                                }
                                            }
                                            if !out.text.is_empty() {
                                                win.term_output.push(out.text);
                                            }
                                        }
                                    }
                                }
                                clear_text_edit_undoer(ctx, input_id);
                                resp.request_focus();
                            }
                        });
                    });
                input_id
            });

        if disconnect {
            release_remote_session_lock(topo, target_id, &mut win.remote_session);
            win.remote_target = None;
            win.term_output.push(format!("Connection to {target_name} closed."));
        }
        let click_resp = ui.interact(
            frame.response.rect,
            ui.id().with(("pc_ssh_click", dev_id.0)),
            egui::Sense::click(),
        );
        if click_resp.clicked() {
            ctx.memory_mut(|m| m.request_focus(frame.inner));
        }
        return outcome;
    }

    // Standard PC Command Prompt black box
    let prompt = format!("{dev_name}> ");
    let input_id = ui.id().with(("pc_term_input", dev_id.0));
    let term_frame = egui::Frame::new()
        .fill(Color32::from_rgb(5, 15, 19))
        .stroke(Stroke::new(1.0, Color32::from_rgb(27, 63, 74)))
        .corner_radius(6)
        .inner_margin(10.0)
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.set_height(ui.available_height());

            egui::ScrollArea::vertical()
                .id_salt(("pc_term_scroll", dev_id.0))
                .auto_shrink([false, false])
                .stick_to_bottom(true)
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    for line in &win.term_output {
                        ui.add(
                            egui::Label::new(
                                RichText::new(line)
                                    .font(FontId::monospace(13.0))
                                    .color(Color32::from_rgb(226, 232, 240)),
                            )
                            .wrap(),
                        );
                    }

                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 0.0;
                        ui.label(
                            RichText::new(&prompt)
                                .font(FontId::monospace(13.0))
                                .color(Color32::from_rgb(56, 189, 248)),
                        );
                        let sc = handle_terminal_shortcuts(
                            ctx,
                            ui,
                            input_id,
                            &mut win.term_input,
                            &mut win.term_kill_buffer,
                            &win.term_history,
                            &mut win.term_history_idx,
                            false,
                        );
                        if sc.clear_screen {
                            win.term_output.clear();
                        }
                        if let Some(old) = sc.cancel_line {
                            win.term_output.push(format!("{prompt}{old}^C"));
                        }
                        if sc.redraw_line {
                            win.term_output.push(format!("{prompt}{}", win.term_input));
                        }

                        let resp = ui.add(
                            egui::TextEdit::singleline(&mut win.term_input)
                                .id(input_id)
                                .frame(false)
                                .font(FontId::monospace(13.0))
                                .text_color(Color32::from_rgb(241, 245, 249))
                                .desired_width(ui.available_width())
                                .lock_focus(true),
                        );

                        if win.term_needs_focus {
                            resp.request_focus();
                            win.term_needs_focus = false;
                        }

                        let enter = resp.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
                        if enter {
                            let cmd = std::mem::take(&mut win.term_input);
                            let trimmed = cmd.trim().to_string();
                            let before_topo = if trimmed.is_empty() {
                                None
                            } else {
                                #[cfg(test)]
                                {
                                    outcome.snapshotted = true;
                                }
                                Some(topo.clone())
                            };
                            let before_host = if trimmed.is_empty() {
                                None
                            } else {
                                pc_host_snapshot(topo, dev_id)
                            };
                            let before_remotes = if trimmed.is_empty() {
                                Vec::new()
                            } else {
                                remote_hosts_snapshot(topo, dev_id)
                            };
                            let pc_outcome =
                                execute_pc_command_full(topo, engine, dev_id, &trimmed);
                            if let Some(bt) = before_topo {
                                let local_changed = pc_host_snapshot(topo, dev_id) != before_host;
                                let remotes_changed =
                                    remote_hosts_snapshot(topo, dev_id) != before_remotes;
                                if local_changed || remotes_changed {
                                    outcome.mutated = true;
                                    if outcome.undo_before.is_none() {
                                        outcome.undo_before = Some((
                                            bt,
                                            format!("{dev_name} (Command Prompt)"),
                                        ));
                                    }
                                }
                            }
                            if pc_outcome.clear_screen {
                                win.term_output.clear();
                            } else {
                                win.term_output.push(format!("{prompt}{trimmed}"));
                                if !trimmed.is_empty() {
                                    win.term_history.push(trimmed);
                                    win.term_history_idx = None;
                                }
                                if !pc_outcome.output.is_empty() {
                                    win.term_output.push(pc_outcome.output);
                                }
                                if let Some(target) = pc_outcome.remote_session {
                                    if let Some((old_tid, _, _)) = win.remote_target.take() {
                                        release_remote_session_lock(
                                            topo,
                                            old_tid,
                                            &mut win.remote_session,
                                        );
                                    }
                                    win.remote_session = junos_core::CliSession {
                                        user: target.username.clone(),
                                        ..Default::default()
                                    };
                                    win.remote_target =
                                        Some((target.device_id, target.proto, target.username));
                                }
                                if let Some(dev) = topo.devices.get(&dev_id) {
                                    win.sync_ip_buffers_from_device(dev);
                                }
                            }
                            resp.request_focus();
                        }
                    });
                });

            input_id
        });

    let click_resp = ui.interact(
        term_frame.response.rect,
        ui.id().with(("pc_term_click", dev_id.0)),
        egui::Sense::click(),
    );
    if click_resp.clicked() {
        ctx.memory_mut(|m| m.request_focus(term_frame.inner));
    }
    outcome
}

pub fn draw_serial_terminal(
    ctx: &egui::Context,
    ui: &mut egui::Ui,
    dev_id: DeviceId,
    win: &mut PcWindowState,
    topo: &mut Topology,
    engine: &mut SimEngine,
) -> TerminalDrawOutcome {
    let dev_name = topo
        .devices
        .get(&dev_id)
        .map(|d| d.name.clone())
        .unwrap_or_else(|| "PC".into());
    let junos_devs: Vec<(DeviceId, String)> = topo
        .devices
        .values()
        .filter(|d| d.kind.is_junos())
        .map(|d| (d.id, d.name.clone()))
        .collect();

    if !win.serial_connected {
        ui.heading("RS-232 Serial Console Configuration");
        ui.label("Connect a console cable from this PC to any Junos device.");
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            ui.label("Port Settings:");
            ui.label(RichText::new(&win.serial_baud).monospace());
        });
        ui.horizontal(|ui| {
            ui.label("Target Device:");
            if junos_devs.is_empty() {
                ui.label("No Junos devices in topology.");
            } else {
                if win.serial_target_dev.is_none() {
                    win.serial_target_dev = Some(junos_devs[0].0);
                }
                for (jid, jname) in &junos_devs {
                    ui.selectable_value(&mut win.serial_target_dev, Some(*jid), jname);
                }
            }
        });
        ui.add_space(8.0);
        if ui
            .add_enabled(win.serial_target_dev.is_some(), egui::Button::new("OK / Connect"))
            .clicked()
        {
            win.serial_connected = true;
            win.serial_needs_focus = true;
            win.serial_output = vec!["Connected via RS-232 Console (9600-8-N-1).".into()];
        }
        return TerminalDrawOutcome::default();
    }

    let Some(target_id) = win.serial_target_dev else {
        reset_cli_session_ephemeral_state(&mut win.serial_session);
        win.serial_connected = false;
        return TerminalDrawOutcome::default();
    };
    let Some(target_name) = topo.devices.get(&target_id).map(|d| d.name.clone()) else {
        reset_cli_session_ephemeral_state(&mut win.serial_session);
        win.serial_connected = false;
        return TerminalDrawOutcome::default();
    };
    let target_rem = topo
        .devices
        .get(&target_id)
        .and_then(|d| d.junos.as_ref())
        .and_then(|j| j.commit_confirmed_remaining);

    ui.horizontal(|ui| {
        ui.colored_label(
            Color32::from_rgb(245, 158, 11),
            format!("RS-232 Console -> {target_name} ({})", win.serial_baud),
        );
        if let Some(rem) = target_rem {
            ui.colored_label(
                Color32::from_rgb(251, 191, 36),
                format!("[{}]", format_commit_confirmed_badge(rem)),
            );
        }
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if ui.small_button("Disconnect").clicked() {
                release_remote_session_lock(topo, target_id, &mut win.serial_session);
                win.serial_connected = false;
            }
        });
    });

    let mut outcome = TerminalDrawOutcome::default();
    let prompt = if win.serial_session.is_paging() {
        "---(more)--- ".to_string()
    } else {
        win.serial_session.prompt(&target_name)
    };
    let input_id = ui.id().with(("pc_serial_input", dev_id.0));
    let frame = egui::Frame::new()
        .fill(Color32::from_rgb(5, 15, 19))
        .stroke(Stroke::new(1.0, Color32::from_rgb(27, 63, 74)))
        .corner_radius(6)
        .inner_margin(10.0)
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.set_height(ui.available_height());

            egui::ScrollArea::vertical()
                .id_salt(("pc_serial_scroll", dev_id.0))
                .auto_shrink([false, false])
                .stick_to_bottom(true)
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    for line in &win.serial_output {
                        ui.add(
                            egui::Label::new(
                                RichText::new(line)
                                    .font(FontId::monospace(13.0))
                                    .color(Color32::from_rgb(226, 232, 240)),
                            )
                            .wrap(),
                        );
                    }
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
                            &mut win.serial_input,
                            &mut win.serial_kill_buffer,
                            &win.serial_history,
                            &mut win.serial_history_idx,
                            win.serial_session.loading_set || win.serial_session.is_paging(),
                        );
                        if let Some(before_topo) = apply_junos_shortcut_outcome(
                            sc,
                            &prompt,
                            &win.serial_input,
                            &mut win.serial_output,
                            target_id,
                            &mut win.serial_session,
                            topo,
                            engine,
                        ) {
                            outcome.mutated = true;
                            #[cfg(test)]
                            {
                                outcome.snapshotted = true;
                            }
                            if outcome.undo_before.is_none() {
                                outcome.undo_before = Some((
                                    before_topo,
                                    format!("{dev_name} (Terminal (RS-232))"),
                                ));
                            }
                        }

                        let had_focus = ctx.memory(|m| m.has_focus(input_id));
                        if win.serial_session.is_paging() && had_focus {
                            win.serial_input.clear();
                            if let Some(pager_act) =
                                crate::windows::cli_window::consume_pager_action(ui)
                            {
                                let pager_cmd = match pager_act {
                                    crate::windows::cli_window::PagerAction::NextPage => " ",
                                    crate::windows::cli_window::PagerAction::NextLine => "",
                                    crate::windows::cli_window::PagerAction::Quit => "q",
                                };
                                let out = execute_cli_line(
                                    topo,
                                    engine,
                                    target_id,
                                    &mut win.serial_session,
                                    pager_cmd,
                                );
                                apply_terminal_pager_output(&mut win.serial_output, out);
                                if pager_act == crate::windows::cli_window::PagerAction::Quit {
                                    win.serial_session.clear_pager();
                                }
                                ctx.request_repaint();
                            }
                            if win.serial_session.is_paging() {
                                crate::windows::cli_window::swallow_non_pager_text_events(ui);
                            }
                        }

                        let prev = win.serial_input.clone();
                        let suppress_completions =
                            win.serial_session.loading_set || win.serial_session.is_paging();
                        let tab = had_focus
                            && !suppress_completions
                            && consume_key_exact(ui, Modifiers::NONE, Key::Tab);
                        let output = egui::TextEdit::singleline(&mut win.serial_input)
                            .id(input_id)
                            .frame(false)
                            .font(FontId::monospace(13.0))
                            .text_color(Color32::from_rgb(241, 245, 249))
                            .desired_width(ui.available_width())
                            .lock_focus(true)
                            .show(ui);
                        let resp = output.response;
                        if win.serial_session.is_paging() {
                            win.serial_input.clear();
                        }
                        let cursor_at_end = {
                            let end = win.serial_input.chars().count();
                            output
                                .cursor_range
                                .map(|r| {
                                    r.primary.ccursor.index == end
                                        && r.secondary.ccursor.index == end
                                })
                                .unwrap_or(true)
                        };
                        if win.serial_needs_focus {
                            resp.request_focus();
                            win.serial_needs_focus = false;
                        }
                        if should_trigger_space_completion(
                            win.serial_session.complete_on_space,
                            suppress_completions,
                            resp.changed(),
                            &prev,
                            &win.serial_input,
                            cursor_at_end,
                        ) {
                            if let Some(tdev) = topo.devices.get(&target_id) {
                                let res = complete_cli_with_trigger(
                                    tdev,
                                    &win.serial_session,
                                    &prev,
                                    CompletionTrigger::Space,
                                );
                                win.serial_input = res.completed;
                                if res.ambiguous && !res.matches.is_empty() {
                                    win.serial_output.push(format!("{prompt}{prev}"));
                                    win.serial_output.push("ambiguous command".into());
                                    win.serial_output.push(format_help(&res.matches));
                                }
                                set_cursor_pos(ctx, input_id, win.serial_input.chars().count());
                            }
                        }
                        if should_trigger_tab_completion(
                            had_focus || resp.has_focus(),
                            suppress_completions,
                            tab,
                            &win.serial_input,
                            cursor_at_end,
                        ) {
                            if let Some(tdev) = topo.devices.get(&target_id) {
                                let res = complete_cli_with_trigger(
                                    tdev,
                                    &win.serial_session,
                                    &win.serial_input,
                                    CompletionTrigger::Tab,
                                );
                                if res.completed != win.serial_input {
                                    win.serial_input = res.completed;
                                    set_cursor_pos(
                                        ctx,
                                        input_id,
                                        win.serial_input.chars().count(),
                                    );
                                } else if !res.matches.is_empty() {
                                    win.serial_output
                                        .push(format!("{prompt}{}", win.serial_input));
                                    win.serial_output.push(format_help(&res.matches));
                                }
                            }
                            resp.request_focus();
                        } else if tab {
                            resp.request_focus();
                        }
                        if let Some(q) = extract_help_query(
                            suppress_completions,
                            resp.has_focus(),
                            resp.changed(),
                            &prev,
                            &win.serial_input,
                            cursor_at_end,
                        ) {
                            win.serial_input = q.clone();
                            if let Some(tdev) = topo.devices.get(&target_id) {
                                let items = help_cli(tdev, &win.serial_session, &q);
                                win.serial_output.push(format!("{prompt}{q}?"));
                                win.serial_output.push(format_help(&items));
                            }
                            set_cursor_pos(ctx, input_id, win.serial_input.chars().count());
                        }
                        let enter = resp.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
                        if enter {
                            let line = std::mem::take(&mut win.serial_input);
                            let trimmed = line.trim().to_string();
                            if win.serial_session.is_paging()
                                && (trimmed.is_empty()
                                    || trimmed.eq_ignore_ascii_case("q")
                                    || trimmed.eq_ignore_ascii_case("f"))
                            {
                                let pager_line = if trimmed.eq_ignore_ascii_case("q") {
                                    "q"
                                } else if trimmed.eq_ignore_ascii_case("f") {
                                    "f"
                                } else if line.contains(' ') {
                                    " "
                                } else {
                                    ""
                                };
                                let out = execute_cli_line(
                                    topo,
                                    engine,
                                    target_id,
                                    &mut win.serial_session,
                                    pager_line,
                                );
                                apply_terminal_pager_output(&mut win.serial_output, out);
                            } else {
                                win.serial_output.push(format!("{prompt}{trimmed}"));
                                if !trimmed.is_empty() {
                                    win.serial_history.push(trimmed.clone());
                                    win.serial_history_idx = None;
                                    let was_loading = win.serial_session.loading_set;
                                    let was_config = !matches!(
                                        win.serial_session.mode,
                                        junos_core::junos::cli::CliMode::Operational
                                    ) || was_loading;
                                    let skip_snapshot = !was_loading
                                        && is_strictly_readonly_junos_cmd(was_config, &trimmed);
                                    let before_topo = if skip_snapshot {
                                        None
                                    } else {
                                        #[cfg(test)]
                                        {
                                            outcome.snapshotted = true;
                                        }
                                        Some(topo.clone())
                                    };
                                    let before_snap = if skip_snapshot {
                                        None
                                    } else {
                                        junos_target_snapshot(topo, target_id)
                                    };
                                    let out = execute_cli_line(
                                        topo,
                                        engine,
                                        target_id,
                                        &mut win.serial_session,
                                        &trimmed,
                                    );
                                    let snap_changed = !skip_snapshot
                                        && junos_target_snapshot(topo, target_id) != before_snap;
                                    let cmd_mutating = !was_loading
                                        && !win.serial_session.loading_set
                                        && is_junos_cmd_mutating(
                                            was_config,
                                            &trimmed,
                                            out.is_error,
                                        );
                                    if snap_changed || cmd_mutating {
                                        outcome.mutated = true;
                                        if outcome.undo_before.is_none() {
                                            if let Some(bt) = before_topo {
                                                outcome.undo_before = Some((
                                                    bt,
                                                    format!("{dev_name} (Terminal (RS-232))"),
                                                ));
                                            }
                                        }
                                    }
                                    if !out.text.is_empty() {
                                        win.serial_output.push(out.text);
                                    }
                                }
                            }
                            clear_text_edit_undoer(ctx, input_id);
                            resp.request_focus();
                        }
                    });
                });
            input_id
        });
    let click_resp = ui.interact(
        frame.response.rect,
        ui.id().with(("pc_serial_click", dev_id.0)),
        egui::Sense::click(),
    );
    if click_resp.clicked() {
        ctx.memory_mut(|m| m.request_focus(frame.inner));
    }
    outcome
}

pub fn draw_telnet_ssh_client(
    ui: &mut egui::Ui,
    dev_id: DeviceId,
    win: &mut PcWindowState,
    topo: &mut Topology,
    engine: &mut SimEngine,
) {
    ui.heading("Telnet / SSH Remote Management Client");
    ui.add_space(6.0);
    ui.horizontal(|ui| {
        ui.label("Connection Type:");
        ui.radio_value(&mut win.client_proto, ServiceProto::Ssh, "SSH");
        ui.radio_value(&mut win.client_proto, ServiceProto::Telnet, "Telnet");
    });
    egui::Grid::new("telnet_ssh_grid")
        .num_columns(2)
        .spacing([12.0, 6.0])
        .show(ui, |ui| {
            ui.label("Host Name / IP Address:");
            ui.text_edit_singleline(&mut win.client_host_buf);
            ui.end_row();
            ui.label("Username:");
            ui.text_edit_singleline(&mut win.client_user_buf);
            ui.end_row();
        });
    ui.add_space(6.0);
    if ui.button("Connect").clicked() {
        match resolve_hostname(topo, engine, dev_id, &win.client_host_buf) {
            Ok(ip) => {
                let port = win.client_proto.default_port();
                match engine.probe_service(
                    topo,
                    dev_id,
                    ip,
                    win.client_proto,
                    port,
                    &format!("GUI {} connect", win.client_proto.label()),
                ) {
                    Ok((target_id, _)) => {
                        let user_trimmed = win.client_user_buf.trim().to_string();
                        let auth_res = topo.devices.get(&target_id).map_or(Ok(None), |tdev| {
                            validate_junos_remote_access(
                                tdev,
                                win.client_proto,
                                Some(&user_trimmed),
                            )
                        });
                        match auth_res {
                            Ok(banner) => {
                                if let Some((old_tid, _, _)) = win.remote_target.take() {
                                    release_remote_session_lock(
                                        topo,
                                        old_tid,
                                        &mut win.remote_session,
                                    );
                                }
                                win.remote_session = junos_core::CliSession {
                                    user: user_trimmed.clone(),
                                    ..Default::default()
                                };
                                win.remote_target =
                                    Some((target_id, win.client_proto, user_trimmed.clone()));
                                if let Some(b) = banner {
                                    win.term_output.push(b);
                                }
                                win.term_output.push(format!(
                                    "Connected via {} to {ip} as {}.",
                                    win.client_proto.label(),
                                    user_trimmed
                                ));
                                win.active_app = PcApp::CommandPrompt;
                                win.term_needs_focus = true;
                                win.client_status.clear();
                            }
                            Err(e) => win.client_status = e,
                        }
                    }
                    Err(e) => win.client_status = e,
                }
            }
            Err(e) => win.client_status = e,
        }
    }
    if !win.client_status.is_empty() {
        ui.add_space(6.0);
        ui.colored_label(Color32::from_rgb(248, 113, 113), &win.client_status);
    }
}

fn strip_trailing_more_prompt(output: &mut Vec<String>) {
    if let Some(last) = output.last_mut() {
        let mut lines: Vec<&str> = last.split('\n').collect();
        if lines
            .last()
            .is_some_and(|l| crate::windows::cli_window::is_more_prompt_line(l))
        {
            lines.pop();
            if lines.is_empty() {
                output.pop();
            } else {
                *last = lines.join("\n");
            }
        }
    }
}

fn apply_terminal_pager_output(output: &mut Vec<String>, out: junos_core::CliOutput) {
    strip_trailing_more_prompt(output);
    if !out.text.is_empty() {
        output.push(out.text);
    }
}

/// Detects any `| save` pipe stage outside quotes, including unspaced `cmd|save foo`
/// and unambiguous Junos prefix abbreviations (`| s`, `| sa`, `| sav`, `| save`).
fn has_pipe_save(cmd: &str) -> bool {
    let mut in_single = false;
    let mut in_double = false;
    let mut stages: Vec<&str> = Vec::new();
    let mut start = 0usize;
    for (idx, ch) in cmd.char_indices() {
        match ch {
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            '|' if !in_single && !in_double => {
                stages.push(&cmd[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }
    stages.push(&cmd[start..]);
    stages.iter().skip(1).any(|stage| {
        stage
            .split_whitespace()
            .next()
            .is_some_and(|tok| !tok.is_empty() && "save".starts_with(&tok.to_ascii_lowercase()))
    })
}

fn is_operational_tokens_mutating(cmd: &str, tokens: &[&str]) -> bool {
    if has_pipe_save(cmd) {
        return true;
    }
    let Some(first) = tokens.first() else {
        return false;
    };
    let low = first.to_ascii_lowercase();
    low == "clear" || low == "request" || low == "restart"
}

fn is_config_tokens_mutating(cmd: &str, mut tokens: &[&str]) -> bool {
    if has_pipe_save(cmd) {
        return true;
    }
    // Strip leading `top` prefix (`top` alone or `top show` is read-only; `top set ...` mutates).
    if let Some(first) = tokens.first() {
        if first.eq_ignore_ascii_case("top") {
            tokens = &tokens[1..];
            if tokens.is_empty() {
                return false;
            }
        }
    }
    let first = tokens[0].to_ascii_lowercase();
    if first == "run" {
        return tokens.len() > 1 && is_operational_tokens_mutating(cmd, &tokens[1..]);
    }
    // Explicitly read-only / navigation commands in configuration mode never push Undo snapshots
    // unless piped to `| save <file>`.
    if first == "?"
        || first == "show"
        || first == "sh"
        || first == "sho"
        || first == "status"
        || first == "help"
        || first == "edit"
        || first == "up"
        || first == "exit"
        || first == "quit"
    {
        return has_pipe_save(cmd);
    }
    if first == "commit" {
        if tokens
            .get(1)
            .is_some_and(|sub| "check".starts_with(&sub.to_ascii_lowercase()))
        {
            return false;
        }
        return true;
    }
    matches!(
        first.as_str(),
        "set"
            | "delete"
            | "activate"
            | "deactivate"
            | "rename"
            | "copy"
            | "insert"
            | "annotate"
            | "protect"
            | "unprotect"
            | "replace"
            | "rollback"
            | "load"
            | "wildcard"
            | "save"
    )
}

/// Returns `true` for unambiguous read-only Junos commands so we can avoid even a single
/// `Topology::clone()` when the user submits `show`, `status`, `help`, `commit check`, etc.
fn is_strictly_readonly_junos_cmd(was_config: bool, cmd: &str) -> bool {
    let tokens: Vec<&str> = cmd.split_whitespace().collect();
    if tokens.is_empty() || has_pipe_save(cmd) {
        return false;
    }
    if was_config {
        let slice = if tokens[0].eq_ignore_ascii_case("top") {
            if tokens.len() == 1 {
                return true;
            }
            &tokens[1..]
        } else {
            &tokens[..]
        };
        let first = slice[0].to_ascii_lowercase();
        if first == "run" {
            return slice.len() > 1 && is_strictly_readonly_junos_cmd(false, &slice[1..].join(" "));
        }
        if first == "commit" {
            return slice
                .get(1)
                .is_some_and(|sub| "check".starts_with(&sub.to_ascii_lowercase()));
        }
        matches!(
            first.as_str(),
            "?" | "show" | "sh" | "sho" | "status" | "help" | "edit" | "up" | "exit" | "quit"
        )
    } else {
        let first = tokens[0].to_ascii_lowercase();
        matches!(
            first.as_str(),
            "?" | "show" | "sh" | "sho" | "help" | "ping" | "traceroute" | "configure" | "exit"
        )
    }
}

pub(crate) fn is_junos_cmd_mutating(was_config: bool, cmd: &str, is_error: bool) -> bool {
    if is_error {
        return false;
    }
    let tokens: Vec<&str> = cmd.split_whitespace().collect();
    if tokens.is_empty() {
        return false;
    }
    if was_config {
        is_config_tokens_mutating(cmd, &tokens)
    } else {
        is_operational_tokens_mutating(cmd, &tokens)
    }
}

#[allow(clippy::too_many_arguments)]
fn apply_junos_shortcut_outcome(
    sc: TerminalShortcutResult,
    prompt: &str,
    input: &str,
    output: &mut Vec<String>,
    target_id: DeviceId,
    session: &mut junos_core::CliSession,
    topo: &mut Topology,
    engine: &mut SimEngine,
) -> Option<Topology> {
    let mut undo_before = None;
    if sc.clear_screen {
        output.clear();
    }
    if let Some(old) = sc.cancel_line {
        strip_trailing_more_prompt(output);
        output.push(format!("{prompt}{old}^C"));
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
    if sc.redraw_line {
        output.push(format!("{prompt}{input}"));
    }
    if sc.submit_eof {
        let before_topo = topo.clone();
        let before_snap = junos_target_snapshot(topo, target_id);
        let out = execute_cli_line(topo, engine, target_id, session, "^D");
        if junos_target_snapshot(topo, target_id) != before_snap {
            undo_before = Some(before_topo);
        }
        if !out.text.is_empty() {
            output.push(out.text);
        }
    }
    undo_before
}

fn format_help(items: &[(String, String)]) -> String {
    if items.is_empty() {
        return "  No context completions available.".into();
    }
    items
        .iter()
        .map(|(k, d)| format!("  {k:<22} {d}"))
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use junos_core::{CliSession, DeviceKind};

    #[test]
    fn test_ctrl_c_resets_all_loading_fields() {
        let mut topo = Topology::new();
        let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
        let mut engine = SimEngine::new();
        let mut session = CliSession {
            loading_set: true,
            loading_relative: true,
            loading_override: true,
            loading_hierarchical: true,
            loading_buffer: vec!["interfaces {".into()],
            ..Default::default()
        };
        let mut out = Vec::new();
        let sc = TerminalShortcutResult {
            cancel_line: Some("partial".into()),
            ..Default::default()
        };
        let undo_before = apply_junos_shortcut_outcome(
            sc,
            "lab@R1# ",
            "",
            &mut out,
            r1,
            &mut session,
            &mut topo,
            &mut engine,
        );
        assert!(undo_before.is_none());
        assert!(!session.loading_set);
        assert!(!session.loading_relative);
        assert!(!session.loading_override);
        assert!(!session.loading_hierarchical);
        assert!(!session.loading_replace);
        assert!(!session.loading_patch);
        assert!(!session.loading_update);
        assert!(session.loading_buffer.is_empty());
    }

    #[test]
    fn test_p0_23_readonly_config_mode_commands_never_trigger_undo() {
        // Read-only commands in config mode MUST return false
        for cmd in [
            "show",
            "sh",
            "show | compare",
            "show interfaces",
            "status",
            "help",
            "help topic interfaces",
            "?",
            "run show version",
            "run show interfaces terse",
            "run ping 10.0.0.1",
            "commit check",
            "commit ch",
            "edit interfaces ge-0/0/0",
            "up",
            "top",
            "top show",
            "top status",
            "exit",
            "quit",
        ] {
            assert!(
                !is_junos_cmd_mutating(true, cmd, false),
                "read-only config cmd '{cmd}' must NOT be treated as mutating"
            );
            assert!(
                is_strictly_readonly_junos_cmd(true, cmd),
                "read-only config cmd '{cmd}' should skip Topology::clone()"
            );
        }

        // Real mutating commands in config mode MUST return true
        for cmd in [
            "set system host-name R2",
            "delete interfaces ge-0/0/0",
            "deactivate system services telnet",
            "activate system services ssh",
            "commit",
            "commit confirmed 2",
            "rollback 1",
            "top set system host-name R2",
            "run clear arp",
            "run request system configuration rescue save",
            "show | save backup.cfg",
        ] {
            assert!(
                is_junos_cmd_mutating(true, cmd, false),
                "mutating config cmd '{cmd}' must be treated as mutating"
            );
        }

        // Failed commands never trigger Undo
        assert!(!is_junos_cmd_mutating(true, "set bogus", true));
    }

    #[test]
    fn test_disconnect_and_window_close_release_exclusive_lock_and_private_state() {
        let mut topo = Topology::new();
        let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
        let pc1 = topo.add_device(DeviceKind::Pc, [120.0, 0.0]);
        let mut engine = SimEngine::new();

        // 1. SSH session acquires `configure exclusive` + makes uncommitted change
        let mut pc_win = PcWindowState::new_for_device(&topo.devices[&pc1]);
        pc_win.remote_target = Some((r1, ServiceProto::Ssh, "admin".into()));
        pc_win.remote_session.user = "admin".into();
        for cmd in ["configure exclusive", "set system host-name UNCOMMITTED"] {
            let out = execute_cli_line(&mut topo, &mut engine, r1, &mut pc_win.remote_session, cmd);
            assert!(!out.is_error, "{cmd}: {}", out.text);
        }
        assert!(topo.devices[&r1].junos.as_ref().unwrap().exclusive_lock.is_some());

        // Second session is blocked while lock is held
        let mut other_sess = CliSession::default();
        let blocked = execute_cli_line(&mut topo, &mut engine, r1, &mut other_sess, "configure");
        assert!(blocked.is_error, "second session must be blocked by exclusive lock");

        // Disconnecting SSH releases lock, removes active editor, and discards uncommitted candidate
        release_remote_session_lock(&mut topo, r1, &mut pc_win.remote_session);
        let junos = topo.devices[&r1].junos.as_ref().unwrap();
        assert!(junos.exclusive_lock.is_none());
        assert!(junos.active_editors.is_empty());
        assert!(!junos.has_uncommitted_changes());
        assert!(pc_win.remote_session.private_candidate.is_none());

        // Second session can now enter `configure exclusive`
        let ok = execute_cli_line(&mut topo, &mut engine, r1, &mut other_sess, "configure exclusive");
        assert!(!ok.is_error, "second session should succeed after lock release: {}", ok.text);
        release_remote_session_lock(&mut topo, r1, &mut other_sess);

        // 2. RS-232 Serial session in `configure private` + window close releases editor & private candidate
        pc_win.serial_target_dev = Some(r1);
        pc_win.serial_connected = true;
        let p_out = execute_cli_line(
            &mut topo,
            &mut engine,
            r1,
            &mut pc_win.serial_session,
            "configure private",
        );
        assert!(!p_out.is_error);
        assert!(pc_win.serial_session.private_candidate.is_some());
        assert!(!topo.devices[&r1].junos.as_ref().unwrap().active_editors.is_empty());

        pc_win.release_all_remote_locks(&mut topo);
        assert!(!pc_win.serial_connected);
        assert!(pc_win.serial_session.private_candidate.is_none());
        assert!(topo.devices[&r1].junos.as_ref().unwrap().active_editors.is_empty());
    }

    #[test]
    fn test_r2_audit_pipe_save_detection_and_ssh_serial_interactive_paging() {
        // 1. `has_pipe_save` catches unspaced `|save` and abbreviated `| s` / `| sa`, ignoring quoted `|`
        for mutating_cmd in [
            "show version|save out.txt",
            "show version | sa out.txt",
            "show version | s out.txt",
            "show|save cfg.txt",
            "show configuration | match foo | sa out.txt",
        ] {
            assert!(
                !is_strictly_readonly_junos_cmd(false, mutating_cmd),
                "op cmd '{mutating_cmd}' must NOT skip Undo snapshot"
            );
            assert!(
                is_junos_cmd_mutating(false, mutating_cmd, false),
                "op cmd '{mutating_cmd}' must be treated as mutating"
            );
            assert!(
                !is_strictly_readonly_junos_cmd(true, mutating_cmd),
                "cfg cmd '{mutating_cmd}' must NOT skip Undo snapshot"
            );
            assert!(
                is_junos_cmd_mutating(true, mutating_cmd, false),
                "cfg cmd '{mutating_cmd}' must be treated as mutating"
            );
        }
        assert!(
            is_strictly_readonly_junos_cmd(false, "show version | match \"a|save\""),
            "pipe inside quotes must NOT trigger has_pipe_save"
        );
        assert!(!is_junos_cmd_mutating(
            false,
            "show version | match \"a|save\"",
            false
        ));

        // 2. Headless SSH & RS-232 Serial interactive paging (`Space`, `f`, `Enter`, `q`, `Ctrl+C`)
        let ctx = egui::Context::default();
        let mut topo = Topology::new();
        let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
        let pc = topo.add_device(DeviceKind::Pc, [120.0, 0.0]);
        let mut engine = SimEngine::new();
        let mut pc_win = PcWindowState::new_for_device(&topo.devices[&pc]);

        // --- SSH terminal ---
        pc_win.remote_target = Some((r1, ServiceProto::Ssh, "lab".into()));
        pc_win.remote_session.user = "lab".into();
        let sl = execute_cli_line(
            &mut topo,
            &mut engine,
            r1,
            &mut pc_win.remote_session,
            "set cli screen-length 3",
        );
        assert!(!sl.is_error);

        let run_ssh = |pc_win: &mut PcWindowState,
                       topo: &mut Topology,
                       engine: &mut SimEngine,
                       events: Vec<egui::Event>|
         -> TerminalDrawOutcome {
            let mut res = TerminalDrawOutcome::default();
            let _ = ctx.run(egui::RawInput { events, ..Default::default() }, |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    res = draw_command_prompt(ctx, ui, pc, pc_win, topo, engine);
                });
            });
            res
        };
        // Initial focus frame
        let _ = run_ssh(&mut pc_win, &mut topo, &mut engine, vec![]);
        pc_win.term_input = "show interfaces".into();
        let _ = run_ssh(
            &mut pc_win,
            &mut topo,
            &mut engine,
            vec![egui::Event::Key {
                key: Key::Enter,
                physical_key: None,
                pressed: true,
                repeat: false,
                modifiers: Modifiers::NONE,
            }],
        );
        assert!(pc_win.remote_session.is_paging());
        assert_eq!(pc_win.remote_session.pager_offset, 3);
        let hist_before = pc_win.term_history.len();

        // Space (+3)
        let o_sp = run_ssh(
            &mut pc_win,
            &mut topo,
            &mut engine,
            vec![
                egui::Event::Key {
                    key: Key::Space,
                    physical_key: None,
                    pressed: true,
                    repeat: false,
                    modifiers: Modifiers::NONE,
                },
                egui::Event::Text(" ".into()),
            ],
        );
        assert!(!o_sp.snapshotted && !o_sp.mutated);
        assert!(pc_win.term_input.is_empty());
        assert_eq!(pc_win.remote_session.pager_offset, 6);
        assert_eq!(pc_win.term_history.len(), hist_before);

        // 'f' (+3)
        let _ = run_ssh(
            &mut pc_win,
            &mut topo,
            &mut engine,
            vec![
                egui::Event::Key {
                    key: Key::F,
                    physical_key: None,
                    pressed: true,
                    repeat: false,
                    modifiers: Modifiers::NONE,
                },
                egui::Event::Text("f".into()),
            ],
        );
        assert!(pc_win.term_input.is_empty());
        assert_eq!(pc_win.remote_session.pager_offset, 9);

        // Enter (+1)
        let _ = run_ssh(
            &mut pc_win,
            &mut topo,
            &mut engine,
            vec![egui::Event::Key {
                key: Key::Enter,
                physical_key: None,
                pressed: true,
                repeat: false,
                modifiers: Modifiers::NONE,
            }],
        );
        assert_eq!(pc_win.remote_session.pager_offset, 10);

        // Ctrl+C clears pager cleanly
        let _ = run_ssh(
            &mut pc_win,
            &mut topo,
            &mut engine,
            vec![egui::Event::Key {
                key: Key::C,
                physical_key: None,
                pressed: true,
                repeat: false,
                modifiers: Modifiers::CTRL,
            }],
        );
        assert!(
            !pc_win.remote_session.is_paging(),
            "Ctrl+C in SSH terminal must clear active pager"
        );

        // --- RS-232 Serial terminal ---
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

        let run_serial = |pc_win: &mut PcWindowState,
                          topo: &mut Topology,
                          engine: &mut SimEngine,
                          events: Vec<egui::Event>|
         -> TerminalDrawOutcome {
            let mut res = TerminalDrawOutcome::default();
            let _ = ctx.run(egui::RawInput { events, ..Default::default() }, |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    res = draw_serial_terminal(ctx, ui, pc, pc_win, topo, engine);
                });
            });
            res
        };
        let _ = run_serial(&mut pc_win, &mut topo, &mut engine, vec![]);
        pc_win.serial_input = "show interfaces".into();
        let _ = run_serial(
            &mut pc_win,
            &mut topo,
            &mut engine,
            vec![egui::Event::Key {
                key: Key::Enter,
                physical_key: None,
                pressed: true,
                repeat: false,
                modifiers: Modifiers::NONE,
            }],
        );
        assert!(pc_win.serial_session.is_paging());
        assert_eq!(pc_win.serial_session.pager_offset, 3);
        let ser_hist_before = pc_win.serial_history.len();

        // Enter (+1) & 'f' (+3) & 'q' (quit)
        let o_ent = run_serial(
            &mut pc_win,
            &mut topo,
            &mut engine,
            vec![egui::Event::Key {
                key: Key::Enter,
                physical_key: None,
                pressed: true,
                repeat: false,
                modifiers: Modifiers::NONE,
            }],
        );
        assert!(!o_ent.snapshotted && !o_ent.mutated);
        assert_eq!(pc_win.serial_session.pager_offset, 4);

        let _ = run_serial(
            &mut pc_win,
            &mut topo,
            &mut engine,
            vec![
                egui::Event::Key {
                    key: Key::F,
                    physical_key: None,
                    pressed: true,
                    repeat: false,
                    modifiers: Modifiers::NONE,
                },
                egui::Event::Text("f".into()),
            ],
        );
        assert_eq!(pc_win.serial_session.pager_offset, 7);

        let _ = run_serial(
            &mut pc_win,
            &mut topo,
            &mut engine,
            vec![
                egui::Event::Key {
                    key: Key::Q,
                    physical_key: None,
                    pressed: true,
                    repeat: false,
                    modifiers: Modifiers::NONE,
                },
                egui::Event::Text("q".into()),
            ],
        );
        assert!(!pc_win.serial_session.is_paging(), "'q' in Serial terminal must exit pager");
        assert!(pc_win.serial_input.is_empty());
        assert_eq!(pc_win.serial_history.len(), ser_hist_before);
    }
}
