use egui::{Color32, RichText};
use junos_core::{DeviceId, Topology, WirelessSecurity};

use crate::windows::ac_web_classic::parse_wlan_vlan_id;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MistSection {
    Overview,
    AccessPoints,
    Wlans,
    Clients,
    Insights,
}

pub struct MistAcUiState {
    pub section: MistSection,
    pub new_ssid: String,
    pub new_vlan: String,
    pub new_psk: String,
    pub wlan_error: String,
}

impl Default for MistAcUiState {
    fn default() -> Self {
        Self {
            section: MistSection::Overview,
            new_ssid: String::new(),
            new_vlan: "200".into(),
            new_psk: "mist1234".into(),
            wlan_error: String::new(),
        }
    }
}

pub fn render_mist_ac_web(
    ui: &mut egui::Ui,
    ac_id: DeviceId,
    topo: &mut Topology,
    state: &mut MistAcUiState,
) -> bool {
    let Some(ac_name) = topo.devices.get(&ac_id).map(|d| d.name.clone()) else {
        ui.label("Mist Controller unreachable.");
        return false;
    };
    let mut mutated = false;

    ui.horizontal_top(|ui| {
        // Modern Mist-style left sidebar
        egui::Frame::new()
            .fill(crate::theme::sidebar_fill(ui.visuals().dark_mode))
            .corner_radius(8)
            .inner_margin(10.0)
            .show(ui, |ui| {
                ui.set_min_width(145.0);
                ui.label(
                    RichText::new("MIST CLOUD")
                        .size(14.0)
                        .strong()
                        .color(Color32::from_rgb(34, 211, 238)),
                );
                ui.label(RichText::new(&ac_name).small().color(Color32::GRAY));
                ui.separator();
                ui.selectable_value(&mut state.section, MistSection::Overview, "Site Overview");
                ui.selectable_value(&mut state.section, MistSection::AccessPoints, "Access Points");
                ui.selectable_value(&mut state.section, MistSection::Wlans, "WLANs");
                ui.selectable_value(&mut state.section, MistSection::Clients, "Wi-Fi Clients");
                ui.selectable_value(&mut state.section, MistSection::Insights, "Insights & Events");
            });

        ui.add_space(8.0);

        ui.vertical(|ui| {
            match state.section {
                MistSection::Overview => {
                    ui.heading("Site Wireless SLEs & Health");
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        sle_badge(ui, "Successful Connects", "100%", Color32::from_rgb(16, 185, 129));
                        sle_badge(ui, "Throughput", "99%", Color32::from_rgb(34, 211, 238));
                        sle_badge(ui, "AP Uptime", "100%", Color32::from_rgb(129, 140, 248));
                    });
                    ui.add_space(10.0);
                    let aps = topo
                        .devices
                        .values()
                        .filter(|d| d.ap.as_ref().is_some_and(|a| a.adopted_by == Some(ac_id)))
                        .count();
                    ui.label(format!("Managed APs Online: {aps}"));
                }
                MistSection::AccessPoints => {
                    ui.heading("Site Access Points");
                    egui::Grid::new("mist_aps_grid")
                        .striped(true)
                        .min_col_width(90.0)
                        .show(ui, |ui| {
                            ui.strong("AP");
                            ui.strong("Status");
                            ui.strong("IP");
                            ui.strong("Radio");
                            ui.end_row();
                            for d in topo.devices.values() {
                                if let Some(ap) = &d.ap {
                                    if ap.adopted_by == Some(ac_id) {
                                        ui.label(&d.name);
                                        ui.colored_label(Color32::from_rgb(16, 185, 129), "Connected");
                                        ui.label(
                                            ap.mgmt_ip
                                                .map(|c| c.to_string())
                                                .unwrap_or_else(|| "-".into()),
                                        );
                                        ui.label(format!("5GHz Ch {}", ap.channel));
                                        ui.end_row();
                                    }
                                }
                            }
                        });
                }
                MistSection::Wlans => {
                    ui.heading("Site WLAN Templates");
                    if let Some(ac) = topo.devices.get_mut(&ac_id).and_then(|d| d.ac.as_mut()) {
                        let mut del_id = None;
                        for w in &mut ac.wlans {
                            egui::Frame::new()
                                .fill(crate::theme::card_fill(ui.visuals().dark_mode))
                                .corner_radius(8)
                                .inner_margin(8.0)
                                .show(ui, |ui| {
                                    ui.horizontal(|ui| {
                                        ui.label(RichText::new(&w.ssid).strong());
                                        ui.label(format!("VLAN {}", w.vlan_id));
                                        ui.label(w.security.label());
                                        if ui.checkbox(&mut w.enabled, "Active").changed() {
                                            mutated = true;
                                        }
                                        if ui.small_button("Remove").clicked() {
                                            del_id = Some(w.id);
                                        }
                                    });
                                });
                        }
                        if let Some(id) = del_id {
                            ac.remove_wlan(id);
                            mutated = true;
                        }
                        ui.add_space(8.0);
                        ui.horizontal(|ui| {
                            ui.label("Add SSID:");
                            ui.add(egui::TextEdit::singleline(&mut state.new_ssid).desired_width(110.0));
                            ui.label("VLAN:");
                            ui.add(egui::TextEdit::singleline(&mut state.new_vlan).desired_width(45.0));
                            ui.label("PSK:");
                            ui.add(egui::TextEdit::singleline(&mut state.new_psk).desired_width(90.0));
                            if ui.button("Deploy WLAN").clicked() {
                                let ssid = state.new_ssid.trim();
                                if ssid.is_empty() {
                                    state.wlan_error = "SSID cannot be empty.".into();
                                } else {
                                    match parse_wlan_vlan_id(&state.new_vlan) {
                                        Ok(vid) => {
                                            let sec = if state.new_psk.trim().is_empty() {
                                                WirelessSecurity::Open
                                            } else {
                                                WirelessSecurity::Wpa2Psk {
                                                    passphrase: state.new_psk.trim().to_string(),
                                                }
                                            };
                                            ac.add_wlan(ssid.to_string(), vid, sec);
                                            state.new_ssid.clear();
                                            state.wlan_error.clear();
                                            mutated = true;
                                        }
                                        Err(e) => {
                                            state.wlan_error = e;
                                        }
                                    }
                                }
                            }
                        });
                        if !state.wlan_error.is_empty() {
                            ui.colored_label(Color32::from_rgb(248, 113, 113), &state.wlan_error);
                        }
                    }
                    if mutated {
                        junos_core::sync_ap_adoptions(topo);
                    }
                }
                MistSection::Clients => {
                    ui.heading("Connected Wi-Fi Clients");
                    for d in topo.devices.values() {
                        if let Some(h) = &d.host {
                            if let Some(ap_id) = h.wlan_connected_ap {
                                let ours = topo
                                    .devices
                                    .get(&ap_id)
                                    .and_then(|a| a.ap.as_ref())
                                    .is_some_and(|ap| ap.adopted_by == Some(ac_id));
                                if ours {
                                    ui.label(format!(
                                        "{} — SSID: {} | IP: {}",
                                        d.name,
                                        h.wlan_ssid.as_deref().unwrap_or("-"),
                                        h.wlan_ip.map(|c| c.to_string()).unwrap_or_else(|| "-".into())
                                    ));
                                }
                            }
                        }
                    }
                }
                MistSection::Insights => {
                    ui.heading("Mist Event Log");
                    if let Some(ac) = topo.devices.get(&ac_id).and_then(|d| d.ac.as_ref()) {
                        for ev in ac.event_log.iter().rev() {
                            ui.label(RichText::new(format!("• {ev}")).monospace().small());
                        }
                    }
                }
            }
        });
    });
    mutated
}

fn sle_badge(ui: &mut egui::Ui, title: &str, pct: &str, color: Color32) {
    egui::Frame::new()
        .fill(crate::theme::card_fill(ui.visuals().dark_mode))
        .corner_radius(8)
        .inner_margin(10.0)
        .show(ui, |ui| {
            ui.set_min_width(120.0);
            ui.label(RichText::new(pct).size(22.0).strong().color(color));
            ui.label(RichText::new(title).small().color(Color32::GRAY));
        });
}

#[cfg(test)]
mod tests {
    use super::{render_mist_ac_web, MistAcUiState, MistSection};
    use egui::{Event, Modifiers, PointerButton, Pos2, RawInput, Rect, Vec2};
    use junos_core::{sync_ap_adoptions, Topology};

    #[test]
    fn test_mist_ac_wlan_toggle_syncs_ap_adoption_and_disconnects_clients() {
        let mut topo = Topology::starter_wireless_ac_lab();
        sync_ap_adoptions(&mut topo);

        let ac_id = topo
            .devices
            .values()
            .find(|d| d.kind == junos_core::DeviceKind::MistAc)
            .expect("starter wireless lab has MistAc")
            .id;
        let ap_id = topo
            .devices
            .values()
            .find(|d| d.ap.as_ref().is_some_and(|a| a.adopted_by == Some(ac_id)))
            .expect("AP adopted by MistAc")
            .id;
        let ssid = topo.devices[&ac_id].ac.as_ref().unwrap().wlans[0]
            .ssid
            .clone();

        let pc_id = topo
            .devices
            .values()
            .find(|d| d.kind == junos_core::DeviceKind::Pc)
            .expect("starter wireless lab has PC")
            .id;
        if let Some(d) = topo.devices.get_mut(&pc_id) {
            if let Some(h) = &mut d.host {
                h.wlan_connected_ap = Some(ap_id);
                h.wlan_ssid = Some(ssid);
            }
            junos_core::HostState::apply_to_device_interfaces(d);
        }
        sync_ap_adoptions(&mut topo);
        assert_eq!(
            topo.devices[&pc_id].host.as_ref().unwrap().wlan_connected_ap,
            Some(ap_id)
        );
        assert!(topo.devices[&ap_id].interfaces["wlan0"].link_up);

        let ctx = egui::Context::default();
        let mut ui_state = MistAcUiState {
            section: MistSection::Wlans,
            ..Default::default()
        };

        let run_frame = |ctx: &egui::Context,
                         topo: &mut Topology,
                         ui_state: &mut MistAcUiState,
                         events: Vec<Event>|
         -> (bool, Option<Pos2>) {
            let mut mutated = false;
            let mut found = None;
            let raw = RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(900.0, 600.0))),
                events,
                ..Default::default()
            };
            let full = ctx.run(raw, |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    mutated = render_mist_ac_web(ui, ac_id, topo, ui_state);
                });
            });
            for clipped in &full.shapes {
                if let egui::epaint::Shape::Text(ts) = &clipped.shape {
                    if ts.galley.text() == "Active" {
                        found = Some(ts.pos + Vec2::new(-10.0, 6.0));
                    }
                }
            }
            (mutated, found)
        };

        let (m0, pos0) = run_frame(&ctx, &mut topo, &mut ui_state, vec![]);
        assert!(!m0);
        let click_pos = pos0.expect("should locate Active checkbox in Mist AC UI");

        let _ = run_frame(
            &ctx,
            &mut topo,
            &mut ui_state,
            vec![
                Event::PointerMoved(click_pos),
                Event::PointerButton {
                    pos: click_pos,
                    button: PointerButton::Primary,
                    pressed: true,
                    modifiers: Modifiers::NONE,
                },
            ],
        );
        let (m2, _) = run_frame(
            &ctx,
            &mut topo,
            &mut ui_state,
            vec![Event::PointerButton {
                pos: click_pos,
                button: PointerButton::Primary,
                pressed: false,
                modifiers: Modifiers::NONE,
            }],
        );
        assert!(m2, "toggling Active checkbox must report mutated=true");
        assert!(!topo.devices[&ac_id].ac.as_ref().unwrap().wlans[0].enabled);
        assert_eq!(
            topo.devices[&pc_id].host.as_ref().unwrap().wlan_connected_ap,
            None,
            "disabling WLAN via Mist AC UI must immediately disconnect associated client"
        );
        assert!(
            !topo.devices[&ap_id].interfaces["wlan0"].link_up,
            "disabling the only WLAN must immediately bring AP wlan0 down"
        );
    }
}
