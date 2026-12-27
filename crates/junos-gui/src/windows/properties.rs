use egui::{Color32, Key, RichText};
use junos_core::{
    sync_ap_adoptions, Device, DeviceKind, Ipv4Cidr, SwitchOsMode, SwitchPortMode,
};
use std::net::Ipv4Addr;

use crate::app_state::LabApp;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SrxSecuritySummary {
    pub zone_count: usize,
    pub zones_detail: Vec<(String, Vec<String>, Option<String>)>,
    pub zone_policy_count: usize,
    pub global_policy_count: usize,
    pub default_policy_permit: bool,
    pub active_flow_sessions: usize,
    pub established_ike_sas: usize,
    pub total_ike_gateways: usize,
    pub established_ipsec_sas: usize,
    pub total_ipsec_vpns: usize,
    pub nat_rule_count: usize,
}

pub fn compute_srx_security_summary(dev: &Device) -> SrxSecuritySummary {
    let sec = &dev.security;
    let zones_detail = sec
        .zones
        .values()
        .map(|z| (z.name.clone(), z.interfaces.clone(), z.screen.clone()))
        .collect();
    let established_ike_sas = sec.ike_gateways.values().filter(|g| g.established).count();
    let established_ipsec_sas = sec.ipsec_vpns.values().filter(|v| v.established).count();
    SrxSecuritySummary {
        zone_count: sec.zones.len(),
        zones_detail,
        zone_policy_count: sec.policies.len(),
        global_policy_count: sec.global_policies.len(),
        default_policy_permit: sec.default_policy_permit,
        active_flow_sessions: sec.flow_sessions.len(),
        established_ike_sas,
        total_ike_gateways: sec.ike_gateways.len(),
        established_ipsec_sas,
        total_ipsec_vpns: sec.ipsec_vpns.len(),
        nat_rule_count: dev.nat_rules.len(),
    }
}

pub fn draw_properties_panel(ui: &mut egui::Ui, app: &mut LabApp) {
    ui.heading("Inspector");
    ui.separator();

    if let Some(lid) = app.selected_link {
        if let Some(link) = app.topology.links.get(&lid).cloned() {
            let a_name = app
                .topology
                .devices
                .get(&link.a_dev)
                .map(|d| d.name.as_str())
                .unwrap_or("?");
            let b_name = app
                .topology
                .devices
                .get(&link.b_dev)
                .map(|d| d.name.as_str())
                .unwrap_or("?");
            ui.label(RichText::new("Selected Link").strong());
            ui.label(format!("{a_name} ({}) <-> {b_name} ({})", link.a_if, link.b_if));
            ui.label(format!("Status: {}", if link.up { "UP" } else { "DOWN" }));
            ui.add_space(8.0);
            if ui.button("Disconnect Cable").clicked() {
                app.push_undo_snapshot_labeled(format!("Disconnect {a_name} <-> {b_name}"));
                app.topology.disconnect(lid);
                app.selected_link = None;
            }
            return;
        }
    }

    let Some(did) = app.selected_device else {
        app.inspector_dev_id = None;
        app.inspector_msg = None;
        ui.label(
            RichText::new("Select a device or link on the canvas to inspect its ports and settings.")
                .color(Color32::GRAY),
        );
        return;
    };

    let Some(dev) = app.topology.devices.get(&did).cloned() else {
        app.inspector_dev_id = None;
        return;
    };

    // Sync persistent Inspector edit buffers only when the selected device changes
    if app.inspector_dev_id != Some(did) {
        app.inspector_dev_id = Some(did);
        app.inspector_msg = None;
        if let Some(ac) = &dev.ac {
            app.inspector_ac_ip = ac.mgmt_ip.map(|c| c.to_string()).unwrap_or_default();
            app.inspector_ac_gw = ac.gateway.map(|g| g.to_string()).unwrap_or_default();
        } else {
            app.inspector_ac_ip.clear();
            app.inspector_ac_gw.clear();
        }
        if let Some(ap) = &dev.ap {
            app.inspector_ap_ip = ap.mgmt_ip.map(|c| c.to_string()).unwrap_or_default();
            app.inspector_ap_gw = ap.gateway.map(|g| g.to_string()).unwrap_or_default();
            app.inspector_ap_ctrl = ap.controller_ip.map(|ip| ip.to_string()).unwrap_or_default();
        } else {
            app.inspector_ap_ip.clear();
            app.inspector_ap_gw.clear();
            app.inspector_ap_ctrl.clear();
        }
    }

    ui.horizontal(|ui| {
        ui.label(RichText::new(&dev.name).size(16.0).strong());
        ui.label(
            RichText::new(format!("({})", dev.kind.sku_name()))
                .color(crate::theme::accent_primary(ui.visuals().dark_mode)),
        );
    });

    ui.add_space(6.0);
    ui.horizontal(|ui| {
        if dev.kind.is_junos() && ui.button("Open CLI").clicked() {
            app.open_device_console(did);
        }
        if dev.kind == DeviceKind::Pc && ui.button("Open Desktop").clicked() {
            app.open_device_console(did);
        }
    });

    // ELS vs Legacy Switch OS toggle
    if dev.kind.is_switch() {
        ui.add_space(8.0);
        ui.label(RichText::new("Switch OS Mode").strong());
        let mut mode = dev.os_mode;
        ui.horizontal(|ui| {
            let els_clicked = ui
                .selectable_value(&mut mode, SwitchOsMode::Els, "Modern ELS")
                .clicked();
            let leg_clicked = ui
                .selectable_value(&mut mode, SwitchOsMode::Legacy, "Legacy Non-ELS")
                .clicked();
            if (els_clicked || leg_clicked) && mode != dev.os_mode {
                app.toggle_switch_os_mode(did, mode);
            }
        });
        ui.label(
            RichText::new(match mode {
                SwitchOsMode::Els => "Uses interface-mode & irb.<unit>",
                SwitchOsMode::Legacy => "Uses port-mode & vlan.<unit>",
            })
            .small()
            .color(Color32::GRAY),
        );
    }

    // AC quick management IP config (persistent buffers)
    if dev.kind.is_ac() {
        ui.add_space(8.0);
        ui.label(RichText::new("AC Management").strong());
        let mut commit_ac = false;
        ui.horizontal(|ui| {
            ui.label("IP/CIDR:");
            let r = ui.text_edit_singleline(&mut app.inspector_ac_ip);
            if r.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
                commit_ac = true;
            }
        });
        ui.horizontal(|ui| {
            ui.label("Gateway:");
            let r = ui.text_edit_singleline(&mut app.inspector_ac_gw);
            if r.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
                commit_ac = true;
            }
        });
        if ui.button("Apply AC Network").clicked() {
            commit_ac = true;
        }
        if commit_ac {
            let ip_s = app.inspector_ac_ip.trim();
            let gw_s = app.inspector_ac_gw.trim();
            let ip_res: Result<Option<Ipv4Cidr>, String> = if ip_s.is_empty() {
                Ok(None)
            } else {
                ip_s.parse::<Ipv4Cidr>()
                    .map(Some)
                    .map_err(|_| format!("Invalid IP/CIDR '{ip_s}'"))
            };
            let gw_res: Result<Option<Ipv4Addr>, String> = if gw_s.is_empty() {
                Ok(None)
            } else {
                gw_s.parse::<Ipv4Addr>()
                    .map(Some)
                    .map_err(|_| format!("Invalid Gateway '{gw_s}'"))
            };
            match (ip_res, gw_res) {
                (Ok(cidr), Ok(gw)) => {
                    app.push_undo_snapshot_labeled(format!("Update {} AC network", dev.name));
                    if let Some(dmut) = app.topology.devices.get_mut(&did) {
                        if let Some(ac) = &mut dmut.ac {
                            ac.mgmt_ip = cidr;
                            ac.gateway = gw;
                        }
                        if let Some(eth) = dmut.interfaces.get_mut("ge-0/0/0") {
                            eth.ipv4 = cidr.into_iter().collect();
                        }
                    }
                    sync_ap_adoptions(&mut app.topology);
                    app.inspector_msg = Some(("Updated AC management IP.".into(), false));
                }
                (Err(e), _) | (_, Err(e)) => {
                    app.inspector_msg = Some((e, true));
                }
            }
        }
    }

    // AP quick provisioning & CAPWAP adoption (persistent buffers)
    if dev.kind == DeviceKind::WirelessAp {
        ui.add_space(8.0);
        ui.label(RichText::new("AP Provisioning").strong());
        let mut commit_ap = false;
        ui.horizontal(|ui| {
            ui.label("IP/CIDR:");
            let r = ui.text_edit_singleline(&mut app.inspector_ap_ip);
            if r.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
                commit_ap = true;
            }
        });
        ui.horizontal(|ui| {
            ui.label("Gateway:");
            let r = ui.text_edit_singleline(&mut app.inspector_ap_gw);
            if r.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
                commit_ap = true;
            }
        });
        ui.horizontal(|ui| {
            ui.label("AC IP:");
            let r = ui.text_edit_singleline(&mut app.inspector_ap_ctrl);
            if r.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
                commit_ap = true;
            }
        });
        let adopt_clicked = ui
            .horizontal(|ui| {
                if ui.button("Apply").clicked() {
                    commit_ap = true;
                }
                ui.button("Adopt via CAPWAP").clicked()
            })
            .inner;

        if commit_ap || adopt_clicked {
            let ip_s = app.inspector_ap_ip.trim();
            let gw_s = app.inspector_ap_gw.trim();
            let ctrl_s = app.inspector_ap_ctrl.trim();
            let ip_res: Result<Option<Ipv4Cidr>, String> = if ip_s.is_empty() {
                Ok(None)
            } else {
                ip_s.parse::<Ipv4Cidr>()
                    .map(Some)
                    .map_err(|_| format!("Invalid AP IP/CIDR '{ip_s}'"))
            };
            let gw_res: Result<Option<Ipv4Addr>, String> = if gw_s.is_empty() {
                Ok(None)
            } else {
                gw_s.parse::<Ipv4Addr>()
                    .map(Some)
                    .map_err(|_| format!("Invalid AP Gateway '{gw_s}'"))
            };
            let ctrl_res: Result<Option<Ipv4Addr>, String> = if ctrl_s.is_empty() {
                Ok(None)
            } else {
                ctrl_s
                    .parse::<Ipv4Addr>()
                    .map(Some)
                    .map_err(|_| format!("Invalid AC IP '{ctrl_s}'"))
            };
            match (ip_res, gw_res, ctrl_res) {
                (Ok(cidr), Ok(gw), Ok(ctrl)) => {
                    app.push_undo_snapshot_labeled(format!("Update {} AP settings", dev.name));
                    if let Some(dmut) = app.topology.devices.get_mut(&did) {
                        if let Some(ap) = &mut dmut.ap {
                            ap.mgmt_ip = cidr;
                            ap.gateway = gw;
                            ap.controller_ip = ctrl;
                        }
                        if let Some(eth) = dmut.interfaces.get_mut("ge-0/0/0") {
                            eth.ipv4 = cidr.into_iter().collect();
                        }
                    }
                    if adopt_clicked {
                        match app.engine.adopt_ap_capwap(&mut app.topology, did) {
                            Ok(ac_id) => {
                                app.inspector_msg = Some((
                                    format!("AP adopted via CAPWAP by AC#{}.", ac_id.0),
                                    false,
                                ));
                            }
                            Err(e) => {
                                app.inspector_msg = Some((format!("CAPWAP failed: {e}"), true));
                            }
                        }
                    } else {
                        sync_ap_adoptions(&mut app.topology);
                        app.inspector_msg = Some(("Updated AP settings.".into(), false));
                    }
                }
                (Err(e), _, _) | (_, Err(e), _) | (_, _, Err(e)) => {
                    app.inspector_msg = Some((e, true));
                }
            }
        }
    }

    // SRX Security Summary (zones, policies, flow sessions, IKE/IPsec SAs, NAT)
    if dev.kind == DeviceKind::Srx {
        let sum = compute_srx_security_summary(&dev);
        ui.add_space(8.0);
        ui.label(RichText::new("SRX Security Summary").strong());
        egui::Frame::new()
            .fill(crate::theme::card_fill(ui.visuals().dark_mode))
            .corner_radius(6)
            .inner_margin(8.0)
            .show(ui, |ui| {
                let total_policies = sum.zone_policy_count + sum.global_policy_count;
                let default_lbl = if sum.default_policy_permit {
                    "permit-all"
                } else {
                    "deny-all"
                };
                ui.label(
                    RichText::new(format!("Zones: {}", sum.zone_count))
                        .small()
                        .strong(),
                );
                if sum.zones_detail.is_empty() {
                    ui.label(
                        RichText::new("  (no security zones configured)")
                            .small()
                            .color(Color32::GRAY),
                    );
                } else {
                    for (zname, ifs, screen) in &sum.zones_detail {
                        let if_list = if ifs.is_empty() {
                            "no interfaces".to_string()
                        } else {
                            ifs.join(", ")
                        };
                        let scr = screen
                            .as_deref()
                            .map(|s| format!(" · screen:{s}"))
                            .unwrap_or_default();
                        ui.label(
                            RichText::new(format!("  • {zname}: {if_list}{scr}"))
                                .monospace()
                                .small()
                                .color(Color32::GRAY),
                        );
                    }
                }
                ui.label(
                    RichText::new(format!(
                        "Policies: {total_policies} (zone: {}, global: {}, default: {default_lbl})",
                        sum.zone_policy_count, sum.global_policy_count
                    ))
                    .small(),
                );
                ui.label(
                    RichText::new(format!("Active Flow Sessions: {}", sum.active_flow_sessions))
                        .small()
                        .color(if sum.active_flow_sessions > 0 {
                            Color32::from_rgb(52, 211, 153)
                        } else {
                            Color32::GRAY
                        }),
                );
                ui.label(
                    RichText::new(format!(
                        "IKE SAs: {}/{} UP | IPsec SAs: {}/{} UP",
                        sum.established_ike_sas,
                        sum.total_ike_gateways,
                        sum.established_ipsec_sas,
                        sum.total_ipsec_vpns
                    ))
                    .small()
                    .color(if sum.established_ipsec_sas > 0 {
                        Color32::from_rgb(56, 189, 248)
                    } else {
                        Color32::GRAY
                    }),
                );
                if sum.nat_rule_count > 0 {
                    ui.label(
                        RichText::new(format!("NAT Rules: {}", sum.nat_rule_count))
                            .small()
                            .color(Color32::GRAY),
                    );
                }
            });
    }

    if let Some((msg, is_err)) = &app.inspector_msg {
        let col = if *is_err {
            Color32::from_rgb(248, 113, 113)
        } else {
            Color32::from_rgb(52, 211, 153)
        };
        ui.colored_label(col, msg);
    }

    ui.add_space(10.0);
    ui.label(RichText::new("Interfaces").strong());
    egui::ScrollArea::vertical()
        .id_salt("prop_if_scroll")
        .show(ui, |ui| {
            for iface in dev.interfaces.values() {
                let up = iface.is_up();
                let dot_color = if up {
                    Color32::from_rgb(16, 185, 129)
                } else {
                    Color32::from_rgb(239, 68, 68)
                };
                ui.horizontal(|ui| {
                    ui.colored_label(dot_color, "●");
                    ui.label(RichText::new(&iface.name).monospace().strong());
                });
                let detail = if !iface.ipv4.is_empty() || !iface.ipv6.is_empty() {
                    let mut parts: Vec<String> = iface.ipv4.iter().map(|c| c.to_string()).collect();
                    parts.extend(iface.ipv6.iter().map(|c| c.to_string()));
                    parts.join(", ")
                } else {
                    match &iface.port_mode {
                        SwitchPortMode::Access { vlan_id } => format!("Access VLAN {vlan_id}"),
                        SwitchPortMode::Trunk { allowed_vlans, .. } => {
                            let vs: Vec<String> =
                                allowed_vlans.iter().map(|v| v.to_string()).collect();
                            format!("Trunk [{}]", vs.join(", "))
                        }
                        SwitchPortMode::Routed => "Routed (unassigned)".into(),
                    }
                };
                ui.label(
                    RichText::new(format!("   {detail}"))
                        .small()
                        .color(Color32::GRAY),
                );
            }
        });
}

#[cfg(test)]
mod tests {
    use super::*;
    use junos_core::{execute_cli_line, CliSession, Topology};

    #[test]
    fn test_srx_properties_summary_reports_zones_policies_sessions_and_sas() {
        let ctx = egui::Context::default();
        let mut app = LabApp::new(None, &ctx);
        app.reset_topology("SRX Props".into(), Topology::new(), "Test".into());
        let srx = app.topology.add_device(DeviceKind::Srx, [100.0, 100.0]);
        let mut sess = CliSession::default();
        for cmd in [
            "configure",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.1.1/24",
            "set interfaces ge-0/0/1 unit 0 family inet address 203.0.113.1/24",
            "set security zones security-zone trust interfaces ge-0/0/0.0",
            "set security zones security-zone untrust interfaces ge-0/0/1.0",
            "set security policies from-zone trust to-zone untrust policy p1 match source-address any destination-address any application any",
            "set security policies from-zone trust to-zone untrust policy p1 then permit",
            "set security policies global policy g1 match source-address any destination-address any application any",
            "set security policies global policy g1 then deny",
            "commit",
        ] {
            let out = execute_cli_line(&mut app.topology, &mut app.engine, srx, &mut sess, cmd);
            assert!(!out.is_error, "{cmd}: {}", out.text);
        }

        // Seed 1 flow session and 1 established IKE/IPsec SA to verify summary counters
        {
            let sec = &mut app.topology.devices.get_mut(&srx).unwrap().security;
            sec.record_flow_session(
                "ge-0/0/0",
                "ge-0/0/1",
                "trust",
                "untrust",
                Ipv4Addr::new(10, 0, 1, 10),
                Ipv4Addr::new(198, 51, 100, 10),
                50000,
                443,
                None,
                None,
                None,
                6,
                "p1",
            );
            sec.ike_gateways.insert(
                "gw1".into(),
                junos_core::protocols::security::IkeGateway {
                    name: "gw1".into(),
                    established: true,
                    ..Default::default()
                },
            );
            sec.ipsec_vpns.insert(
                "vpn1".into(),
                junos_core::protocols::security::IpsecVpn {
                    name: "vpn1".into(),
                    established: true,
                    ..Default::default()
                },
            );
        }

        let summary = compute_srx_security_summary(&app.topology.devices[&srx]);
        assert_eq!(summary.zone_count, 2);
        assert_eq!(summary.zone_policy_count, 1);
        assert_eq!(summary.global_policy_count, 1);
        assert_eq!(summary.active_flow_sessions, 1);
        assert_eq!(summary.established_ike_sas, 1);
        assert_eq!(summary.total_ike_gateways, 1);
        assert_eq!(summary.established_ipsec_sas, 1);
        assert_eq!(summary.total_ipsec_vpns, 1);

        // Headless egui draw renders SRX summary cleanly without panicking
        app.selected_device = Some(srx);
        let _ = ctx.run(egui::RawInput::default(), |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                draw_properties_panel(ui, &mut app);
            });
        });
    }
}
