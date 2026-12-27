use egui::{Color32, FontId, Key, RichText};
use junos_core::{
    browser_fetch, receive_emails, send_email, snmp_mib_query, AcStyle, BrowserFetchResult,
    DeviceId, DnsRecord, SimEngine, Topology,
};
use std::net::{Ipv4Addr, Ipv6Addr};

use crate::windows::ac_web_classic::render_classic_wlc_web;
use crate::windows::ac_web_mist::render_mist_ac_web;
use crate::windows::pc::{BrowserView, EmailTab, PcWindowState, ServicesTab};

pub fn draw_web_browser(
    ui: &mut egui::Ui,
    dev_id: DeviceId,
    win: &mut PcWindowState,
    topo: &mut Topology,
    engine: &mut SimEngine,
) -> bool {
    let mut remote_mutated = false;
    ui.horizontal(|ui| {
        if ui
            .add_enabled(win.browser_hist_pos > 0, egui::Button::new("<"))
            .clicked()
        {
            win.browser_hist_pos -= 1;
            win.browser_url = win.browser_history[win.browser_hist_pos].clone();
            navigate_browser(dev_id, win, topo, engine, false);
        }
        if ui
            .add_enabled(
                win.browser_hist_pos + 1 < win.browser_history.len(),
                egui::Button::new(">"),
            )
            .clicked()
        {
            win.browser_hist_pos += 1;
            win.browser_url = win.browser_history[win.browser_hist_pos].clone();
            navigate_browser(dev_id, win, topo, engine, false);
        }
        ui.label("URL:");
        let resp = ui.add(
            egui::TextEdit::singleline(&mut win.browser_url)
                .desired_width(ui.available_width() - 75.0),
        );
        let go = ui.button("Go").clicked()
            || (resp.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)));
        if go {
            navigate_browser(dev_id, win, topo, engine, true);
        }
    });
    ui.separator();

    match win.browser_view.clone() {
        BrowserView::Home => {
            ui.label("Enter an AC or Web Server URL / IP (e.g. http://192.168.100.10, http://192.168.100.20, or http://www.lab.local).");
            ui.label(
                RichText::new("DNS lookup + L2/L3 HTTP frames are simulated in junos-core, then rendered natively at 60+ fps.")
                    .small()
                    .color(Color32::GRAY),
            );
        }
        BrowserView::Error(err) => {
            ui.colored_label(Color32::from_rgb(248, 113, 113), format!("✖ {err}"));
            ui.label(
                RichText::new("Tip: Check IP/Gateway/DNS, VLANs, Firewall rules, and target HTTP Service.")
                    .small()
                    .color(Color32::GRAY),
            );
        }
        BrowserView::Ac { ac_id } => {
            let style = topo
                .devices
                .get(&ac_id)
                .and_then(|d| d.ac.as_ref())
                .map(|a| a.style);
            egui::ScrollArea::vertical()
                .id_salt(("pc_browser_ac", dev_id.0))
                .show(ui, |ui| match style {
                    Some(AcStyle::ClassicWlc) => {
                        if render_classic_wlc_web(ui, ac_id, topo, &mut win.classic_ui) {
                            remote_mutated = true;
                        }
                    }
                    Some(AcStyle::MistCloud) => {
                        if render_mist_ac_web(ui, ac_id, topo, &mut win.mist_ui) {
                            remote_mutated = true;
                        }
                    }
                    None => {
                        ui.label("Controller offline.");
                    }
                });
        }
        BrowserView::WebPage {
            server_name,
            title,
            body,
            status_code,
        } => {
            egui::Frame::new()
                .fill(crate::theme::card_fill(ui.visuals().dark_mode))
                .corner_radius(6)
                .inner_margin(12.0)
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.heading(&title);
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            ui.label(
                                RichText::new(format!("HTTP {status_code} · {server_name}"))
                                    .small()
                                    .color(Color32::from_rgb(52, 211, 153)),
                            );
                        });
                    });
                    ui.separator();
                    egui::ScrollArea::vertical()
                        .id_salt(("pc_browser_page", dev_id.0))
                        .show(ui, |ui| {
                            ui.add(
                                egui::Label::new(RichText::new(&body).font(FontId::monospace(13.0)))
                                    .wrap(),
                            );
                        });
                });
        }
    }
    remote_mutated
}

fn navigate_browser(
    dev_id: DeviceId,
    win: &mut PcWindowState,
    topo: &mut Topology,
    engine: &mut SimEngine,
    push_hist: bool,
) {
    if push_hist {
        win.browser_history.truncate(win.browser_hist_pos + 1);
        win.browser_history.push(win.browser_url.clone());
        win.browser_hist_pos = win.browser_history.len().saturating_sub(1);
    }
    win.browser_view = match browser_fetch(topo, engine, dev_id, &win.browser_url) {
        BrowserFetchResult::AcDashboard { ac_id, .. } => BrowserView::Ac { ac_id },
        BrowserFetchResult::WebPage {
            server_name,
            title,
            body,
            status_code,
        } => BrowserView::WebPage {
            server_name,
            title,
            body,
            status_code,
        },
        BrowserFetchResult::Error(e) => BrowserView::Error(e),
    };
}

pub fn draw_text_editor(
    ui: &mut egui::Ui,
    dev_id: DeviceId,
    win: &mut PcWindowState,
    topo: &mut Topology,
) {
    ui.horizontal_top(|ui| {
        // Left file list
        egui::Frame::new()
            .fill(crate::theme::sidebar_fill(ui.visuals().dark_mode))
            .corner_radius(6)
            .inner_margin(8.0)
            .show(ui, |ui| {
                ui.set_min_width(175.0);
                ui.set_min_height(440.0);
                ui.label(RichText::new("Local Files").strong());
                ui.separator();
                let files: Vec<String> = topo
                    .devices
                    .get(&dev_id)
                    .and_then(|d| d.host.as_ref())
                    .map(|h| h.files.keys().cloned().collect())
                    .unwrap_or_default();
                for fname in files {
                    if ui
                        .selectable_label(win.editor_filename == fname, &fname)
                        .clicked()
                    {
                        win.editor_filename = fname.clone();
                        win.editor_content = topo
                            .devices
                            .get(&dev_id)
                            .and_then(|d| d.host.as_ref())
                            .and_then(|h| h.files.get(&fname).cloned())
                            .unwrap_or_default();
                        win.editor_status.clear();
                    }
                }
                ui.separator();
                ui.label("New File:");
                ui.add(egui::TextEdit::singleline(&mut win.editor_new_name).desired_width(150.0));
                if ui.button("Create").clicked() && !win.editor_new_name.trim().is_empty() {
                    let name = win.editor_new_name.trim().to_string();
                    if let Some(h) = topo.devices.get_mut(&dev_id).and_then(|d| d.host.as_mut()) {
                        if let Some(existing) = h.files.get(&name).cloned() {
                            win.editor_filename = name.clone();
                            win.editor_content = existing;
                            win.editor_status =
                                format!("File '{name}' already exists (opened existing).");
                        } else {
                            h.files.insert(name.clone(), String::new());
                            win.editor_filename = name.clone();
                            win.editor_content.clear();
                            win.editor_status = format!("Created '{name}'.");
                        }
                    }
                    win.editor_new_name.clear();
                }
            });

        ui.vertical(|ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new(format!("Editing: {}", win.editor_filename)).strong());
                if ui.button("Save").clicked() {
                    if let Some(h) = topo.devices.get_mut(&dev_id).and_then(|d| d.host.as_mut()) {
                        h.files
                            .insert(win.editor_filename.clone(), win.editor_content.clone());
                    }
                    win.editor_status = format!("Saved '{}'.", win.editor_filename);
                }
                if ui.button("Delete").clicked() {
                    if let Some(h) = topo.devices.get_mut(&dev_id).and_then(|d| d.host.as_mut()) {
                        h.files.remove(&win.editor_filename);
                    }
                    win.editor_content.clear();
                    win.editor_status = format!("Deleted '{}'.", win.editor_filename);
                }
                if !win.editor_status.is_empty() {
                    ui.colored_label(Color32::from_rgb(52, 211, 153), &win.editor_status);
                }
            });
            egui::ScrollArea::vertical().show(ui, |ui| {
                ui.add(
                    egui::TextEdit::multiline(&mut win.editor_content)
                        .font(FontId::monospace(13.0))
                        .desired_rows(22)
                        .desired_width(ui.available_width()),
                );
            });
        });
    });
}

pub fn draw_email_client(
    ui: &mut egui::Ui,
    dev_id: DeviceId,
    win: &mut PcWindowState,
    topo: &mut Topology,
    engine: &mut SimEngine,
) {
    ui.horizontal(|ui| {
        ui.selectable_value(&mut win.email_tab, EmailTab::Inbox, "Inbox");
        ui.selectable_value(&mut win.email_tab, EmailTab::Compose, "Compose");
        ui.selectable_value(&mut win.email_tab, EmailTab::Sent, "Sent");
        ui.selectable_value(&mut win.email_tab, EmailTab::Configure, "Configure Mail");
        if ui.button("Receive (POP3)").clicked() {
            match receive_emails(topo, engine, dev_id) {
                Ok(n) => win.mail_status = format!("Received {n} new message(s)."),
                Err(e) => win.mail_status = format!("Receive failed: {e}"),
            }
        }
    });
    ui.separator();

    match win.email_tab {
        EmailTab::Inbox => {
            let msgs = topo
                .devices
                .get(&dev_id)
                .and_then(|d| d.host.as_ref())
                .map(|h| h.inbox.clone())
                .unwrap_or_default();
            if msgs.is_empty() {
                ui.label("Inbox is empty. Click 'Receive (POP3)' to check mail.");
            } else {
                for (i, m) in msgs.iter().enumerate() {
                    if ui
                        .selectable_label(
                            win.selected_email_idx == Some(i),
                            format!("[{}] From: {} — {}", m.timestamp, m.from, m.subject),
                        )
                        .clicked()
                    {
                        win.selected_email_idx = Some(i);
                    }
                }
                if let Some(idx) = win.selected_email_idx {
                    if let Some(m) = msgs.get(idx) {
                        ui.separator();
                        ui.label(RichText::new(&m.subject).strong());
                        ui.label(format!("From: {} | To: {}", m.from, m.to));
                        ui.add_space(4.0);
                        ui.label(&m.body);
                    }
                }
            }
        }
        EmailTab::Compose => {
            egui::Grid::new("mail_compose_grid")
                .num_columns(2)
                .spacing([10.0, 6.0])
                .show(ui, |ui| {
                    ui.label("To:");
                    ui.text_edit_singleline(&mut win.mail_to_buf);
                    ui.end_row();
                    ui.label("Subject:");
                    ui.text_edit_singleline(&mut win.mail_subj_buf);
                    ui.end_row();
                });
            ui.add(
                egui::TextEdit::multiline(&mut win.mail_body_buf)
                    .desired_rows(12)
                    .desired_width(ui.available_width()),
            );
            if ui.button("Send (SMTP)").clicked() {
                match send_email(
                    topo,
                    engine,
                    dev_id,
                    &win.mail_to_buf,
                    &win.mail_subj_buf,
                    &win.mail_body_buf,
                ) {
                    Ok(msg) => {
                        win.mail_status = msg;
                        win.mail_body_buf.clear();
                    }
                    Err(e) => win.mail_status = format!("Send failed: {e}"),
                }
            }
        }
        EmailTab::Sent => {
            let msgs = topo
                .devices
                .get(&dev_id)
                .and_then(|d| d.host.as_ref())
                .map(|h| h.sent.clone())
                .unwrap_or_default();
            if msgs.is_empty() {
                ui.label("No sent messages.");
            } else {
                for m in msgs.iter().rev() {
                    ui.label(format!(
                        "[{}] To: {} | Subject: {}",
                        m.timestamp, m.to, m.subject
                    ));
                }
            }
        }
        EmailTab::Configure => {
            if let Some(h) = topo.devices.get_mut(&dev_id).and_then(|d| d.host.as_mut()) {
                egui::Grid::new("mail_cfg_grid")
                    .num_columns(2)
                    .spacing([12.0, 6.0])
                    .show(ui, |ui| {
                        ui.label("Your Name:");
                        ui.text_edit_singleline(&mut h.email_config.display_name);
                        ui.end_row();
                        ui.label("Email Address:");
                        ui.text_edit_singleline(&mut h.email_config.email_address);
                        ui.end_row();
                        ui.label("Incoming Mail Server (POP3):");
                        ui.text_edit_singleline(&mut h.email_config.incoming_server);
                        ui.end_row();
                        ui.label("Outgoing Mail Server (SMTP):");
                        ui.text_edit_singleline(&mut h.email_config.outgoing_server);
                        ui.end_row();
                        ui.label("Username:");
                        ui.text_edit_singleline(&mut h.email_config.username);
                        ui.end_row();
                        ui.label("Password:");
                        ui.add(
                            egui::TextEdit::singleline(&mut h.email_config.password).password(true),
                        );
                        ui.end_row();
                    });
            }
        }
    }

    if !win.mail_status.is_empty() {
        ui.add_space(6.0);
        ui.colored_label(Color32::from_rgb(56, 189, 248), &win.mail_status);
    }
}

pub fn draw_mib_browser(
    ui: &mut egui::Ui,
    dev_id: DeviceId,
    win: &mut PcWindowState,
    topo: &mut Topology,
    engine: &mut SimEngine,
) {
    ui.heading("SNMP MIB Browser");
    ui.horizontal(|ui| {
        ui.label("Target:");
        ui.add(egui::TextEdit::singleline(&mut win.mib_target).desired_width(130.0));
        ui.label("Community:");
        ui.add(egui::TextEdit::singleline(&mut win.mib_community).desired_width(80.0));
        ui.label("OID:");
        ui.add(egui::TextEdit::singleline(&mut win.mib_oid).desired_width(170.0));
        if ui.button("Go").clicked() {
            match snmp_mib_query(
                topo,
                engine,
                dev_id,
                &win.mib_target,
                &win.mib_community,
                &win.mib_oid,
            ) {
                Ok(rows) => {
                    win.mib_results = rows;
                    win.mib_error.clear();
                }
                Err(e) => {
                    win.mib_results.clear();
                    win.mib_error = e;
                }
            }
        }
    });
    ui.horizontal(|ui| {
        ui.label("Presets:");
        for (oid, lbl) in [
            (".1.3.6.1.2.1.1.1", "sysDescr"),
            (".1.3.6.1.2.1.1.5", "sysName"),
            (".1.3.6.1.2.1.2.2", "ifTable"),
            (".1.3.6.1.2.1.4.21", "ipRouteTable"),
            (".1.3.6.1.2.1.4.22", "arpTable"),
        ] {
            if ui.small_button(lbl).clicked() {
                win.mib_oid = oid.to_string();
            }
        }
    });
    ui.separator();

    if !win.mib_error.is_empty() {
        ui.colored_label(Color32::from_rgb(248, 113, 113), &win.mib_error);
    }
    egui::ScrollArea::vertical().show(ui, |ui| {
        egui::Grid::new("mib_res_grid")
            .striped(true)
            .min_col_width(180.0)
            .show(ui, |ui| {
                ui.strong("OID");
                ui.strong("Value");
                ui.end_row();
                for (k, v) in &win.mib_results {
                    ui.label(RichText::new(k).monospace().small());
                    ui.label(RichText::new(v).monospace().small());
                    ui.end_row();
                }
            });
    });
}

pub fn draw_local_services(
    ui: &mut egui::Ui,
    dev_id: DeviceId,
    win: &mut PcWindowState,
    topo: &mut Topology,
) {
    ui.horizontal(|ui| {
        ui.selectable_value(&mut win.services_tab, ServicesTab::Dhcp, "DHCP");
        ui.selectable_value(&mut win.services_tab, ServicesTab::Dns, "DNS");
        ui.selectable_value(&mut win.services_tab, ServicesTab::Http, "HTTP");
        ui.selectable_value(&mut win.services_tab, ServicesTab::Mail, "Email");
        ui.selectable_value(&mut win.services_tab, ServicesTab::Files, "TFTP / FTP");
    });
    ui.separator();

    let Some(host) = topo.devices.get_mut(&dev_id).and_then(|d| d.host.as_mut()) else {
        return;
    };

    match win.services_tab {
        ServicesTab::Dhcp => {
            ui.checkbox(&mut host.services.dhcp.enabled, "DHCP Service On");
            egui::Grid::new("dhcp_srv_grid")
                .num_columns(2)
                .spacing([10.0, 6.0])
                .show(ui, |ui| {
                    ui.label("Pool Name:");
                    ui.text_edit_singleline(&mut host.services.dhcp.pool_name);
                    ui.end_row();
                    ui.label("Start IP:");
                    ui.text_edit_singleline(&mut win.dhcp_start_buf);
                    ui.end_row();
                    ui.label("Prefix Length (1-30):");
                    ui.text_edit_singleline(&mut win.dhcp_prefix_buf);
                    ui.end_row();
                    ui.label("Default Gateway:");
                    ui.text_edit_singleline(&mut win.dhcp_gw_buf);
                    ui.end_row();
                    ui.label("DNS Server:");
                    ui.text_edit_singleline(&mut win.dhcp_dns_buf);
                    ui.end_row();
                    ui.label("Max Users:");
                    ui.text_edit_singleline(&mut win.dhcp_max_buf);
                    ui.end_row();
                });
            if ui.button("Save DHCP Pool").clicked() {
                let mut err: Option<&'static str> = None;
                match win.dhcp_start_buf.trim().parse::<Ipv4Addr>() {
                    Ok(ip) => host.services.dhcp.start_ip = ip,
                    Err(_) => err = Some("Invalid DHCP Start IP."),
                }
                match win.dhcp_prefix_buf.trim().parse::<u8>() {
                    Ok(plen) if (1..=30).contains(&plen) => {
                        host.services.dhcp.prefix_len = plen;
                    }
                    _ => err = Some("Prefix Length must be an integer between 1 and 30."),
                }
                let gw_str = win.dhcp_gw_buf.trim();
                if gw_str.is_empty() {
                    host.services.dhcp.gateway = None;
                } else if let Ok(gw) = gw_str.parse::<Ipv4Addr>() {
                    host.services.dhcp.gateway = Some(gw);
                } else {
                    err = Some("Invalid DHCP Default Gateway.");
                }
                let dns_str = win.dhcp_dns_buf.trim();
                if dns_str.is_empty() {
                    host.services.dhcp.dns = None;
                } else if let Ok(dns) = dns_str.parse::<Ipv4Addr>() {
                    host.services.dhcp.dns = Some(dns);
                } else {
                    err = Some("Invalid DHCP DNS Server.");
                }
                if let Ok(m) = win.dhcp_max_buf.trim().parse::<u16>() {
                    host.services.dhcp.max_users = m;
                } else {
                    err = Some("Invalid DHCP Max Users.");
                }
                win.svc_status = err.unwrap_or("Saved DHCP pool settings.").into();
            }
            ui.separator();
            ui.label(RichText::new("Active DHCP Leases").strong());
            for (mac, ip) in &host.services.dhcp.leases {
                ui.label(format!("{mac} -> {ip}"));
            }
        }
        ServicesTab::Dns => {
            ui.checkbox(&mut host.services.dns_enabled, "DNS Service On");
            ui.horizontal(|ui| {
                ui.label("Name:");
                ui.add(egui::TextEdit::singleline(&mut win.dns_new_host).desired_width(130.0));
                ui.label("IPv4:");
                ui.add(egui::TextEdit::singleline(&mut win.dns_new_v4).desired_width(110.0));
                ui.label("IPv6:");
                ui.add(egui::TextEdit::singleline(&mut win.dns_new_v6).desired_width(140.0));
                if ui.button("Add").clicked() && !win.dns_new_host.trim().is_empty() {
                    host.services.dns_records.push(DnsRecord {
                        hostname: win.dns_new_host.trim().to_string(),
                        ipv4: win.dns_new_v4.trim().parse::<Ipv4Addr>().ok(),
                        ipv6: win.dns_new_v6.trim().parse::<Ipv6Addr>().ok(),
                    });
                    win.dns_new_host.clear();
                    win.dns_new_v4.clear();
                    win.dns_new_v6.clear();
                }
            });
            ui.separator();
            let mut del_idx = None;
            for (idx, r) in host.services.dns_records.iter().enumerate() {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(&r.hostname).strong());
                    ui.label(format!(
                        "A={} | AAAA={}",
                        r.ipv4.map(|i| i.to_string()).unwrap_or("-".into()),
                        r.ipv6.map(|i| i.to_string()).unwrap_or("-".into())
                    ));
                    if ui.small_button("Delete").clicked() {
                        del_idx = Some(idx);
                    }
                });
            }
            if let Some(i) = del_idx {
                host.services.dns_records.remove(i);
            }
        }
        ServicesTab::Http => {
            ui.checkbox(&mut host.services.http_enabled, "HTTP Service On (Port 80)");
            ui.horizontal(|ui| {
                ui.label("Portal Title:");
                ui.text_edit_singleline(&mut host.services.http_title);
            });
            ui.label("index.html content:");
            let entry = host.files.entry("index.html".into()).or_default();
            ui.add(
                egui::TextEdit::multiline(entry)
                    .font(FontId::monospace(12.5))
                    .desired_rows(12)
                    .desired_width(ui.available_width()),
            );
        }
        ServicesTab::Mail => {
            ui.checkbox(
                &mut host.services.mail_enabled,
                "SMTP (25) & POP3 (110) Services On",
            );
            ui.horizontal(|ui| {
                ui.label("Mail Domain:");
                ui.text_edit_singleline(&mut host.services.mail_domain);
            });
            ui.separator();
            ui.label(RichText::new("Hosted Mailboxes").strong());
            for (acct, msgs) in &host.services.mail_boxes {
                ui.label(format!("{acct}: {} queued message(s)", msgs.len()));
            }
        }
        ServicesTab::Files => {
            ui.checkbox(&mut host.services.tftp_enabled, "TFTP Service On (UDP 69)");
            ui.checkbox(&mut host.services.ftp_enabled, "FTP Service On (TCP 21)");
            ui.separator();
            ui.label(RichText::new("Served Files (from local filesystem)").strong());
            for (name, body) in &host.files {
                ui.label(format!("  {name} ({} bytes)", body.len()));
            }
        }
    }
    if !win.svc_status.is_empty() {
        ui.add_space(4.0);
        ui.colored_label(Color32::from_rgb(52, 211, 153), &win.svc_status);
    }
}
