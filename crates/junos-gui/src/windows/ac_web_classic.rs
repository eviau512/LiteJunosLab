use egui::{Color32, RichText};
use junos_core::{DeviceId, Topology, WirelessSecurity};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClassicWlcTab {
    Monitor,
    Wlans,
    Aps,
    Clients,
    Controller,
}

pub struct ClassicWlcUiState {
    pub tab: ClassicWlcTab,
    pub new_ssid: String,
    pub new_vlan: String,
    pub new_psk: String,
    pub wlan_error: String,
}

impl Default for ClassicWlcUiState {
    fn default() -> Self {
        Self {
            tab: ClassicWlcTab::Monitor,
            new_ssid: String::new(),
            new_vlan: "200".into(),
            new_psk: "junos123".into(),
            wlan_error: String::new(),
        }
    }
}

pub(crate) fn parse_wlan_vlan_id(raw: &str) -> Result<u16, String> {
    let trimmed = raw.trim();
    match trimmed.parse::<u16>() {
        Ok(vid) if (1..=4094).contains(&vid) => Ok(vid),
        _ => Err(format!(
            "Invalid VLAN ID '{trimmed}': must be an integer between 1 and 4094."
        )),
    }
}

pub fn render_classic_wlc_web(
    ui: &mut egui::Ui,
    ac_id: DeviceId,
    topo: &mut Topology,
    state: &mut ClassicWlcUiState,
) -> bool {
    let Some(ac_name) = topo.devices.get(&ac_id).map(|d| d.name.clone()) else {
        ui.label("Controller offline.");
        return false;
    };
    let mut mutated = false;

    // Classic enterprise WLC top header bar
    egui::Frame::new()
        .fill(crate::theme::sidebar_fill(ui.visuals().dark_mode))
        .inner_margin(10.0)
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(format!("Enterprise WLC — {ac_name}"))
                        .size(16.0)
                        .strong()
                        .color(Color32::from_rgb(245, 158, 11)),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(RichText::new("LOCAL CONTROLLER").small().color(Color32::GRAY));
                });
            });
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.selectable_value(&mut state.tab, ClassicWlcTab::Monitor, "MONITOR");
                ui.selectable_value(&mut state.tab, ClassicWlcTab::Wlans, "WLANs");
                ui.selectable_value(&mut state.tab, ClassicWlcTab::Aps, "WIRELESS APs");
                ui.selectable_value(&mut state.tab, ClassicWlcTab::Clients, "CLIENTS");
                ui.selectable_value(&mut state.tab, ClassicWlcTab::Controller, "CONTROLLER");
            });
        });

    ui.add_space(8.0);

    match state.tab {
        ClassicWlcTab::Monitor => {
            let adopted_aps = topo
                .devices
                .values()
                .filter(|d| d.ap.as_ref().is_some_and(|a| a.adopted_by == Some(ac_id)))
                .count();
            let wlan_count = topo
                .devices
                .get(&ac_id)
                .and_then(|d| d.ac.as_ref())
                .map(|a| a.wlans.len())
                .unwrap_or(0);
            let client_count = topo
                .devices
                .values()
                .filter(|d| {
                    d.host.as_ref().is_some_and(|h| {
                        h.wlan_connected_ap.is_some_and(|ap_id| {
                            topo.devices
                                .get(&ap_id)
                                .and_then(|a| a.ap.as_ref())
                                .is_some_and(|ap| ap.adopted_by == Some(ac_id))
                        })
                    })
                })
                .count();

            ui.heading("Controller Summary");
            ui.horizontal(|ui| {
                stat_card(ui, "Adopted APs", &adopted_aps.to_string(), Color32::from_rgb(45, 212, 191));
                stat_card(ui, "Active WLANs", &wlan_count.to_string(), Color32::from_rgb(245, 158, 11));
                stat_card(ui, "Wireless Clients", &client_count.to_string(), Color32::from_rgb(56, 189, 248));
            });
        }
        ClassicWlcTab::Wlans => {
            ui.heading("WLAN Profiles");
            if let Some(ac) = topo.devices.get_mut(&ac_id).and_then(|d| d.ac.as_mut()) {
                let mut remove_id = None;
                egui::Grid::new("classic_wlans_grid")
                    .striped(true)
                    .min_col_width(80.0)
                    .show(ui, |ui| {
                        ui.strong("ID");
                        ui.strong("SSID");
                        ui.strong("VLAN");
                        ui.strong("Security");
                        ui.strong("Status");
                        ui.strong("Action");
                        ui.end_row();
                        for w in &mut ac.wlans {
                            ui.label(w.id.to_string());
                            ui.label(&w.ssid);
                            ui.label(w.vlan_id.to_string());
                            ui.label(w.security.label());
                            if ui.checkbox(&mut w.enabled, "Enabled").changed() {
                                mutated = true;
                            }
                            if ui.small_button("Delete").clicked() {
                                remove_id = Some(w.id);
                            }
                            ui.end_row();
                        }
                    });
                if let Some(rid) = remove_id {
                    ac.remove_wlan(rid);
                    mutated = true;
                }

                ui.add_space(10.0);
                ui.separator();
                ui.label(RichText::new("Create New WLAN").strong());
                ui.horizontal(|ui| {
                    ui.label("SSID:");
                    ui.add(egui::TextEdit::singleline(&mut state.new_ssid).desired_width(120.0));
                    ui.label("VLAN:");
                    ui.add(egui::TextEdit::singleline(&mut state.new_vlan).desired_width(50.0));
                    ui.label("WPA2 PSK:");
                    ui.add(egui::TextEdit::singleline(&mut state.new_psk).desired_width(100.0));
                    if ui.button("Create").clicked() {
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
        ClassicWlcTab::Aps => {
            ui.heading("Joined Access Points");
            egui::Grid::new("classic_aps_grid")
                .striped(true)
                .min_col_width(90.0)
                .show(ui, |ui| {
                    ui.strong("AP Name");
                    ui.strong("IP Address");
                    ui.strong("Channel");
                    ui.strong("Tx Power");
                    ui.end_row();
                    for d in topo.devices.values() {
                        if let Some(ap) = &d.ap {
                            if ap.adopted_by == Some(ac_id) {
                                ui.label(&d.name);
                                ui.label(
                                    ap.mgmt_ip
                                        .map(|c| c.to_string())
                                        .unwrap_or_else(|| "-".into()),
                                );
                                ui.label(format!("ch {}", ap.channel));
                                ui.label(format!("{} dBm", ap.tx_power_dbm));
                                ui.end_row();
                            }
                        }
                    }
                });
        }
        ClassicWlcTab::Clients => {
            ui.heading("Associated Wireless Clients");
            egui::Grid::new("classic_clients_grid")
                .striped(true)
                .min_col_width(100.0)
                .show(ui, |ui| {
                    ui.strong("Client");
                    ui.strong("SSID");
                    ui.strong("IPv4");
                    ui.strong("MAC");
                    ui.end_row();
                    for d in topo.devices.values() {
                        if let Some(h) = &d.host {
                            if let Some(ap_id) = h.wlan_connected_ap {
                                let same_ac = topo
                                    .devices
                                    .get(&ap_id)
                                    .and_then(|a| a.ap.as_ref())
                                    .is_some_and(|ap| ap.adopted_by == Some(ac_id));
                                if same_ac {
                                    ui.label(&d.name);
                                    ui.label(h.wlan_ssid.as_deref().unwrap_or("-"));
                                    ui.label(
                                        h.wlan_ip
                                            .map(|c| c.to_string())
                                            .unwrap_or_else(|| "-".into()),
                                    );
                                    ui.label(
                                        d.interfaces
                                            .get("wlan0")
                                            .map(|i| i.mac.to_string())
                                            .unwrap_or_default(),
                                    );
                                    ui.end_row();
                                }
                            }
                        }
                    }
                });
        }
        ClassicWlcTab::Controller => {
            ui.heading("Controller Management Interface");
            if let Some(ac) = topo.devices.get(&ac_id).and_then(|d| d.ac.as_ref()) {
                ui.label(format!(
                    "Management IP: {}",
                    ac.mgmt_ip
                        .map(|c| c.to_string())
                        .unwrap_or_else(|| "Unassigned".into())
                ));
                ui.label(format!(
                    "Default Gateway: {}",
                    ac.gateway
                        .map(|g| g.to_string())
                        .unwrap_or_else(|| "Unassigned".into())
                ));
                ui.label(format!("Management VLAN: {}", ac.mgmt_vlan));
            }
        }
    }
    mutated
}

fn stat_card(ui: &mut egui::Ui, label: &str, value: &str, accent: Color32) {
    egui::Frame::new()
        .fill(crate::theme::card_fill(ui.visuals().dark_mode))
        .corner_radius(8)
        .inner_margin(12.0)
        .show(ui, |ui| {
            ui.set_min_width(130.0);
            ui.label(RichText::new(value).size(24.0).strong().color(accent));
            ui.label(RichText::new(label).small().color(Color32::GRAY));
        });
}

#[cfg(test)]
mod tests {
    use super::{parse_wlan_vlan_id, render_classic_wlc_web, ClassicWlcTab, ClassicWlcUiState};
    use egui::{Event, Modifiers, PointerButton, Pos2, RawInput, Rect, Vec2};
    use junos_core::{sync_ap_adoptions, Topology};

    #[test]
    fn test_parse_wlan_vlan_id_trims_and_bounds_checks() {
        assert_eq!(parse_wlan_vlan_id(" 200 "), Ok(200));
        assert_eq!(parse_wlan_vlan_id("1"), Ok(1));
        assert_eq!(parse_wlan_vlan_id("4094"), Ok(4094));
        assert!(parse_wlan_vlan_id("0").is_err());
        assert!(parse_wlan_vlan_id("4095").is_err());
        assert!(parse_wlan_vlan_id("abc").is_err());
        assert!(parse_wlan_vlan_id("").is_err());
    }

    #[test]
    fn test_classic_wlc_wlan_toggle_syncs_ap_adoption_and_disconnects_clients() {
        let mut topo = Topology::new();
        let sw = topo.add_device(junos_core::DeviceKind::L2Switch, [0.0, 0.0]);
        let ac_id = topo.add_device(junos_core::DeviceKind::WlcClassic, [-120.0, 0.0]);
        let ap_id = topo.add_device(junos_core::DeviceKind::WirelessAp, [120.0, 0.0]);
        let pc_id = topo.add_device(junos_core::DeviceKind::Pc, [240.0, 0.0]);

        topo.connect(ac_id, "ge-0/0/0", sw, "ge-0/0/0").unwrap();
        topo.connect(ap_id, "ge-0/0/0", sw, "ge-0/0/1").unwrap();

        if let Some(d) = topo.devices.get_mut(&ac_id) {
            let cidr: junos_core::Ipv4Cidr = "192.168.100.10/24".parse().unwrap();
            if let Some(ac) = &mut d.ac {
                ac.mgmt_ip = Some(cidr);
            }
            if let Some(eth) = d.interfaces.get_mut("ge-0/0/0") {
                eth.ipv4 = vec![cidr];
            }
        }
        if let Some(d) = topo.devices.get_mut(&ap_id) {
            let cidr: junos_core::Ipv4Cidr = "192.168.100.11/24".parse().unwrap();
            if let Some(ap) = &mut d.ap {
                ap.mgmt_ip = Some(cidr);
                ap.controller_ip = Some(std::net::Ipv4Addr::new(192, 168, 100, 10));
            }
            if let Some(eth) = d.interfaces.get_mut("ge-0/0/0") {
                eth.ipv4 = vec![cidr];
            }
        }
        topo.recompute_link_states();
        sync_ap_adoptions(&mut topo);
        assert_eq!(
            topo.devices[&ap_id].ap.as_ref().unwrap().adopted_by,
            Some(ac_id),
            "AP should be adopted by Classic WLC"
        );

        let ssid = topo.devices[&ac_id].ac.as_ref().unwrap().wlans[0]
            .ssid
            .clone();

        // Associate a PC client to the AP's SSID
        if let Some(d) = topo.devices.get_mut(&pc_id) {
            if let Some(h) = &mut d.host {
                h.wlan_connected_ap = Some(ap_id);
                h.wlan_ssid = Some(ssid.clone());
            }
            junos_core::HostState::apply_to_device_interfaces(d);
        }
        sync_ap_adoptions(&mut topo);
        assert_eq!(
            topo.devices[&pc_id].host.as_ref().unwrap().wlan_connected_ap,
            Some(ap_id),
            "client should be connected while WLAN is enabled"
        );
        assert!(
            topo.devices[&ap_id].interfaces["wlan0"].link_up,
            "AP radio should be up while WLAN is enabled"
        );

        let ctx = egui::Context::default();
        let mut ui_state = ClassicWlcUiState {
            tab: ClassicWlcTab::Wlans,
            ..Default::default()
        };

        // Frame 1: render WLANs tab and find the "Enabled" checkbox position
        let run_frame = |ctx: &egui::Context,
                         topo: &mut Topology,
                         ui_state: &mut ClassicWlcUiState,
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
                    mutated = render_classic_wlc_web(ui, ac_id, topo, ui_state);
                });
            });
            for clipped in &full.shapes {
                if let egui::epaint::Shape::Text(ts) = &clipped.shape {
                    if ts.galley.text() == "Enabled" {
                        found = Some(ts.pos + Vec2::new(-10.0, 6.0));
                    }
                }
            }
            (mutated, found)
        };

        let (m0, pos0) = run_frame(&ctx, &mut topo, &mut ui_state, vec![]);
        assert!(!m0);
        let click_pos = pos0.expect("should locate Enabled checkbox in Classic WLC UI");

        // Frame 2 + 3: click the Enabled checkbox to disable the WLAN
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
        assert!(m2, "toggling Enabled checkbox must report mutated=true");
        assert!(
            !topo.devices[&ac_id].ac.as_ref().unwrap().wlans[0].enabled,
            "WLAN must now be disabled"
        );
        // Immediate sync_ap_adoptions effect: client disconnected and AP radio brought down!
        assert_eq!(
            topo.devices[&pc_id].host.as_ref().unwrap().wlan_connected_ap,
            None,
            "disabling WLAN via Classic WLC UI must immediately disconnect associated client"
        );
        assert!(
            !topo.devices[&ap_id].interfaces["wlan0"].link_up,
            "disabling the only WLAN must immediately bring AP wlan0 down"
        );
    }
}
