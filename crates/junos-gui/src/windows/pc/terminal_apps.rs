use egui::{Color32, FontId, Key, Modifiers, RichText, Stroke};
use junos_core::{
    complete_cli_with_trigger, execute_cli_line, execute_pc_command_full, help_cli,
    resolve_hostname, CompletionTrigger, DeviceId, ServiceProto, SimEngine, Topology,
};

use crate::windows::cli_shortcuts::{
    clear_text_edit_undoer, consume_key_exact, extract_help_query, handle_terminal_shortcuts,
    set_cursor_pos, should_trigger_space_completion, should_trigger_tab_completion,
    TerminalShortcutResult,
};
use crate::windows::pc::{PcApp, PcWindowState};

pub fn draw_command_prompt(
    ctx: &egui::Context,
    ui: &mut egui::Ui,
    dev_id: DeviceId,
    win: &mut PcWindowState,
    topo: &mut Topology,
    engine: &mut SimEngine,
) -> bool {
    let mut remote_mutated = false;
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

        ui.horizontal(|ui| {
            ui.colored_label(
                Color32::from_rgb(34, 211, 238),
                format!(
                    "[{} Session -> {target_name} ({})]",
                    proto.label(),
                    win.remote_session.edit_banner().unwrap_or_else(|| "operational".into())
                ),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.small_button("Disconnect").clicked() {
                    win.remote_target = None;
                    win.term_output.push("Connection closed by local host.".into());
                    win.term_needs_focus = true;
                }
            });
        });

        let prompt = win.remote_session.prompt(&target_name);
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
                                win.remote_session.loading_set,
                            );
                            if apply_junos_shortcut_outcome(
                                sc,
                                &prompt,
                                &win.term_input,
                                &mut win.term_output,
                                target_id,
                                &mut win.remote_session,
                                topo,
                                engine,
                            ) {
                                remote_mutated = true;
                            }

                            let prev_input = win.term_input.clone();
                            let had_focus = ctx.memory(|m| m.has_focus(input_id));
                            let tab_pressed = had_focus
                                && !win.remote_session.loading_set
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
                                win.remote_session.loading_set,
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
                                win.remote_session.loading_set,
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
                                win.remote_session.loading_set,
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
                                        let was_config = !matches!(
                                            win.remote_session.mode,
                                            junos_core::junos::cli::CliMode::Operational
                                        ) || win.remote_session.loading_set;
                                        let out = execute_cli_line(
                                            topo,
                                            engine,
                                            target_id,
                                            &mut win.remote_session,
                                            &trimmed,
                                        );
                                        if is_junos_cmd_mutating(was_config, &trimmed, out.is_error)
                                        {
                                            remote_mutated = true;
                                        }
                                        if !out.text.is_empty() {
                                            win.term_output.push(out.text);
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
        return remote_mutated;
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
                            let outcome = execute_pc_command_full(topo, engine, dev_id, &trimmed);
                            if outcome.clear_screen {
                                win.term_output.clear();
                            } else {
                                win.term_output.push(format!("{prompt}{trimmed}"));
                                if !trimmed.is_empty() {
                                    win.term_history.push(trimmed);
                                    win.term_history_idx = None;
                                }
                                if !outcome.output.is_empty() {
                                    win.term_output.push(outcome.output);
                                }
                                if let Some(target) = outcome.remote_session {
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
    remote_mutated
}

pub fn draw_serial_terminal(
    ctx: &egui::Context,
    ui: &mut egui::Ui,
    dev_id: DeviceId,
    win: &mut PcWindowState,
    topo: &mut Topology,
    engine: &mut SimEngine,
) -> bool {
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
        return false;
    }

    let Some(target_id) = win.serial_target_dev else {
        win.serial_connected = false;
        return false;
    };
    let Some(target_name) = topo.devices.get(&target_id).map(|d| d.name.clone()) else {
        win.serial_connected = false;
        return false;
    };

    ui.horizontal(|ui| {
        ui.colored_label(
            Color32::from_rgb(245, 158, 11),
            format!("RS-232 Console -> {target_name} ({})", win.serial_baud),
        );
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if ui.small_button("Disconnect").clicked() {
                win.serial_connected = false;
            }
        });
    });

    let mut remote_mutated = false;
    let prompt = win.serial_session.prompt(&target_name);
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
                            win.serial_session.loading_set,
                        );
                        if apply_junos_shortcut_outcome(
                            sc,
                            &prompt,
                            &win.serial_input,
                            &mut win.serial_output,
                            target_id,
                            &mut win.serial_session,
                            topo,
                            engine,
                        ) {
                            remote_mutated = true;
                        }

                        let prev = win.serial_input.clone();
                        let had_focus = ctx.memory(|m| m.has_focus(input_id));
                        let tab = had_focus
                            && !win.serial_session.loading_set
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
                            win.serial_session.loading_set,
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
                            win.serial_session.loading_set,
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
                            win.serial_session.loading_set,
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
                            win.serial_output.push(format!("{prompt}{trimmed}"));
                            if !trimmed.is_empty() {
                                win.serial_history.push(trimmed.clone());
                                win.serial_history_idx = None;
                                let was_config = !matches!(
                                    win.serial_session.mode,
                                    junos_core::junos::cli::CliMode::Operational
                                ) || win.serial_session.loading_set;
                                let out = execute_cli_line(
                                    topo,
                                    engine,
                                    target_id,
                                    &mut win.serial_session,
                                    &trimmed,
                                );
                                if is_junos_cmd_mutating(was_config, &trimmed, out.is_error) {
                                    remote_mutated = true;
                                }
                                if !out.text.is_empty() {
                                    win.serial_output.push(out.text);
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
    remote_mutated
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
                        win.remote_session = junos_core::CliSession {
                            user: win.client_user_buf.trim().to_string(),
                            ..Default::default()
                        };
                        win.remote_target = Some((
                            target_id,
                            win.client_proto,
                            win.client_user_buf.trim().to_string(),
                        ));
                        win.term_output.push(format!(
                            "Connected via {} to {ip} as {}.",
                            win.client_proto.label(),
                            win.client_user_buf.trim()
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
    if !win.client_status.is_empty() {
        ui.add_space(6.0);
        ui.colored_label(Color32::from_rgb(248, 113, 113), &win.client_status);
    }
}

fn is_junos_cmd_mutating(was_config: bool, cmd: &str, is_error: bool) -> bool {
    if is_error {
        return false;
    }
    let first = cmd.split_whitespace().next().unwrap_or("");
    was_config
        || first.eq_ignore_ascii_case("request")
        || first.eq_ignore_ascii_case("clear")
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
) -> bool {
    let mut mutated = false;
    if sc.clear_screen {
        output.clear();
    }
    if let Some(old) = sc.cancel_line {
        output.push(format!("{prompt}{old}^C"));
        session.loading_set = false;
        session.loading_relative = false;
        session.loading_override = false;
        session.loading_hierarchical = false;
        session.loading_buffer.clear();
    }
    if sc.redraw_line {
        output.push(format!("{prompt}{input}"));
    }
    if sc.submit_eof {
        let was_config = !matches!(session.mode, junos_core::junos::cli::CliMode::Operational)
            || session.loading_set;
        let out = execute_cli_line(topo, engine, target_id, session, "^D");
        if was_config && !out.is_error {
            mutated = true;
        }
        if !out.text.is_empty() {
            output.push(out.text);
        }
    }
    mutated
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
        let mutated = apply_junos_shortcut_outcome(
            sc,
            "lab@R1# ",
            "",
            &mut out,
            r1,
            &mut session,
            &mut topo,
            &mut engine,
        );
        assert!(!mutated);
        assert!(!session.loading_set);
        assert!(!session.loading_relative);
        assert!(!session.loading_override);
        assert!(!session.loading_hierarchical);
        assert!(session.loading_buffer.is_empty());
    }
}
