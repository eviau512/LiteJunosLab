use egui::{Color32, RichText};
use junos_core::{
    sync_ap_adoptions, DeviceKind, Ipv4Cidr, SwitchOsMode, SwitchPortMode,
};
use std::net::Ipv4Addr;

use crate::app_state::LabApp;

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
                app.topology.disconnect(lid);
                app.selected_link = None;
            }
            return;
        }
    }

    let Some(did) = app.selected_device else {
        ui.label(
            RichText::new("Select a device or link on the canvas to inspect its ports and settings.")
                .color(Color32::GRAY),
        );
        return;
    };

    let Some(dev) = app.topology.devices.get(&did).cloned() else {
        return;
    };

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
            if ui
                .selectable_value(&mut mode, SwitchOsMode::Els, "Modern ELS")
                .clicked()
                || ui
                    .selectable_value(&mut mode, SwitchOsMode::Legacy, "Legacy Non-ELS")
                    .clicked()
            {
                if let Some(dmut) = app.topology.devices.get_mut(&did) {
                    dmut.set_switch_os_mode(mode);
                }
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

    // AC quick management IP config
    if dev.kind.is_ac() {
        ui.add_space(8.0);
        ui.label(RichText::new("AC Management").strong());
        let mut need_sync = false;
        if let Some(dmut) = app.topology.devices.get_mut(&did) {
            if let Some(ac) = &mut dmut.ac {
                let mut ip_buf = ac
                    .mgmt_ip
                    .map(|c| c.to_string())
                    .unwrap_or_default();
                let mut gw_buf = ac
                    .gateway
                    .map(|g| g.to_string())
                    .unwrap_or_default();
                ui.horizontal(|ui| {
                    ui.label("IP/CIDR:");
                    if ui.text_edit_singleline(&mut ip_buf).lost_focus() {
                        if let Ok(cidr) = ip_buf.parse::<Ipv4Cidr>() {
                            ac.mgmt_ip = Some(cidr);
                            if let Some(eth) = dmut.interfaces.get_mut("ge-0/0/0") {
                                eth.ipv4 = vec![cidr];
                            }
                            need_sync = true;
                        }
                    }
                });
                ui.horizontal(|ui| {
                    ui.label("Gateway:");
                    if ui.text_edit_singleline(&mut gw_buf).lost_focus() {
                        if let Ok(gw) = gw_buf.parse::<Ipv4Addr>() {
                            ac.gateway = Some(gw);
                        }
                    }
                });
            }
        }
        if need_sync {
            sync_ap_adoptions(&mut app.topology);
        }
    }

    // AP quick controller IP config
    if dev.kind == DeviceKind::WirelessAp {
        ui.add_space(8.0);
        ui.label(RichText::new("AP Provisioning").strong());
        if let Some(dmut) = app.topology.devices.get_mut(&did) {
            if let Some(ap) = &mut dmut.ap {
                let mut ctrl_buf = ap
                    .controller_ip
                    .map(|ip| ip.to_string())
                    .unwrap_or_default();
                ui.horizontal(|ui| {
                    ui.label("AC IP:");
                    if ui.text_edit_singleline(&mut ctrl_buf).lost_focus() {
                        if let Ok(ip) = ctrl_buf.parse::<Ipv4Addr>() {
                            ap.controller_ip = Some(ip);
                        }
                    }
                });
            }
        }
        if ui.button("Sync / Adopt AP").clicked() {
            sync_ap_adoptions(&mut app.topology);
        }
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
                let detail = if !iface.ipv4.is_empty() {
                    iface.ipv4[0].to_string()
                } else {
                    match &iface.port_mode {
                        SwitchPortMode::Access { vlan_id } => format!("Access VLAN {vlan_id}"),
                        SwitchPortMode::Trunk { allowed_vlans, .. } => {
                            format!("Trunk {:?}", allowed_vlans)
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
