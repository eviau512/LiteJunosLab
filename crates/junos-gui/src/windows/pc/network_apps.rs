use egui::{Color32, RichText};
use junos_core::{
    scan_visible_ssids, DeviceId, FirewallAction, FirewallProto, FirewallRule, HostState,
    Ipv4Cidr, Ipv4ConfigMode, Ipv6Cidr, Ipv6ConfigMode, SimEngine, Topology, WirelessProfile,
    WirelessSecurity,
};
use std::net::{Ipv4Addr, Ipv6Addr};

use crate::windows::pc::{FirewallTab, PcWindowState, WirelessTab};

pub fn draw_ip_config(
    ui: &mut egui::Ui,
    dev_id: DeviceId,
    win: &mut PcWindowState,
    topo: &mut Topology,
    engine: &mut SimEngine,
) {
    ui.horizontal(|ui| {
        ui.label(RichText::new("Interface:").strong());
        ui.selectable_value(&mut win.ip_adapter_idx, 0, "eth0 (Wired)");
        ui.selectable_value(&mut win.ip_adapter_idx, 1, "wlan0 (Wireless)");
    });
    ui.separator();

    if win.ip_adapter_idx == 1 {
        ui.heading("Wireless Adapter (wlan0)");
        egui::Grid::new("wlan0_ip_grid")
            .num_columns(2)
            .spacing([10.0, 6.0])
            .show(ui, |ui| {
                ui.label("IPv4 / CIDR:");
                ui.text_edit_singleline(&mut win.wlan_ip_buf);
                ui.end_row();
                ui.label("IPv6 / Prefix:");
                ui.text_edit_singleline(&mut win.wlan_ipv6_buf);
                ui.end_row();
                ui.label("Default Gateway:");
                ui.text_edit_singleline(&mut win.gw_buf);
                ui.end_row();
                ui.label("DNS Server:");
                ui.text_edit_singleline(&mut win.dns_buf);
                ui.end_row();
            });
        ui.horizontal(|ui| {
            if ui.button("Apply wlan0").clicked() {
                let v4_raw = win.wlan_ip_buf.trim();
                let v6_raw = win.wlan_ipv6_buf.trim();
                let gw_raw = win.gw_buf.trim();
                let dns_raw = win.dns_buf.trim();

                let parsed_v4 = if v4_raw.is_empty() {
                    Ok(None)
                } else {
                    v4_raw.parse::<Ipv4Cidr>().map(Some)
                };
                let parsed_v6 = if v6_raw.is_empty() {
                    Ok(None)
                } else {
                    v6_raw.parse::<Ipv6Cidr>().map(Some)
                };
                let parsed_gw = if gw_raw.is_empty() {
                    Ok(None)
                } else {
                    gw_raw.parse::<Ipv4Addr>().map(Some)
                };
                let parsed_dns = if dns_raw.is_empty() {
                    Ok(None)
                } else {
                    dns_raw.parse::<Ipv4Addr>().map(Some)
                };

                match (parsed_v4, parsed_v6, parsed_gw, parsed_dns) {
                    (Ok(v4), Ok(v6), Ok(gw), Ok(dns)) => {
                        if let Some(d) = topo.devices.get_mut(&dev_id) {
                            if let Some(h) = &mut d.host {
                                h.wlan_ip = v4;
                                h.wlan_ipv6 = v6;
                                h.gateway = gw;
                                h.dns = dns;
                            }
                            HostState::apply_to_device_interfaces(d);
                        }
                        win.ip_status_msg = "Updated wlan0 configuration.".into();
                    }
                    (Err(_), _, _, _) => {
                        win.ip_status_msg =
                            "Invalid wlan0 IPv4 CIDR (expected e.g. 192.168.10.20/24).".into();
                    }
                    (_, Err(_), _, _) => {
                        win.ip_status_msg =
                            "Invalid wlan0 IPv6 CIDR (expected e.g. fd00:10::20/64).".into();
                    }
                    (_, _, Err(_), _) => {
                        win.ip_status_msg = "Invalid Default Gateway IPv4 address.".into();
                    }
                    (_, _, _, Err(_)) => {
                        win.ip_status_msg = "Invalid DNS Server IPv4 address.".into();
                    }
                }
            }
            if ui.button("Clear wlan0").clicked() {
                win.wlan_ip_buf.clear();
                win.wlan_ipv6_buf.clear();
                if let Some(d) = topo.devices.get_mut(&dev_id) {
                    if let Some(h) = &mut d.host {
                        h.wlan_ip = None;
                        h.wlan_ipv6 = None;
                    }
                    HostState::apply_to_device_interfaces(d);
                }
                win.ip_status_msg = "Cleared wlan0 addresses.".into();
            }
        });
        if !win.ip_status_msg.is_empty() {
            ui.add_space(6.0);
            let is_err = win.ip_status_msg.starts_with("Invalid");
            let col = if is_err {
                Color32::from_rgb(248, 113, 113)
            } else {
                Color32::from_rgb(52, 211, 153)
            };
            ui.colored_label(col, &win.ip_status_msg);
        }
        return;
    }

    let Some(mut mode_v4) = topo
        .devices
        .get(&dev_id)
        .and_then(|d| d.host.as_ref())
        .map(|h| h.ipv4_mode)
    else {
        return;
    };
    let mut mode_v6 = topo
        .devices
        .get(&dev_id)
        .and_then(|d| d.host.as_ref())
        .map(|h| h.ipv6_mode)
        .unwrap_or(Ipv6ConfigMode::Static);
    let mut dot1x_on = topo
        .devices
        .get(&dev_id)
        .and_then(|d| d.host.as_ref())
        .is_some_and(|h| h.dot1x_enabled);

    egui::ScrollArea::vertical().show(ui, |ui| {
        ui.heading("IPv4 Configuration (eth0)");
        ui.horizontal(|ui| {
            if ui
                .radio_value(&mut mode_v4, Ipv4ConfigMode::Dhcp, "DHCP")
                .clicked()
            {
                if let Some(h) = topo.devices.get_mut(&dev_id).and_then(|d| d.host.as_mut()) {
                    h.ipv4_mode = Ipv4ConfigMode::Dhcp;
                }
                match engine.run_dhcp_renew(topo, dev_id) {
                    Ok(cidr) => {
                        if let Some(dev) = topo.devices.get(&dev_id) {
                            win.sync_ip_buffers_from_device(dev);
                        }
                        win.ip_status_msg = format!("DHCP request successful: {cidr}");
                    }
                    Err(e) => {
                        win.ip_status_msg = format!("DHCP failed: {e}");
                    }
                }
            }
            if ui
                .radio_value(&mut mode_v4, Ipv4ConfigMode::Static, "Static")
                .clicked()
            {
                if let Some(h) = topo.devices.get_mut(&dev_id).and_then(|d| d.host.as_mut()) {
                    h.ipv4_mode = Ipv4ConfigMode::Static;
                }
            }
        });

        let static_edit = mode_v4 == Ipv4ConfigMode::Static;
        ui.add_enabled_ui(static_edit, |ui| {
            egui::Grid::new("ipv4_cfg_grid")
                .num_columns(2)
                .spacing([12.0, 6.0])
                .show(ui, |ui| {
                    ui.label("IPv4 Address:");
                    ui.text_edit_singleline(&mut win.eth0_ip_buf);
                    ui.end_row();
                    ui.label("Subnet Mask:");
                    ui.text_edit_singleline(&mut win.eth0_mask_buf);
                    ui.end_row();
                    ui.label("Default Gateway:");
                    ui.text_edit_singleline(&mut win.gw_buf);
                    ui.end_row();
                    ui.label("DNS Server:");
                    ui.text_edit_singleline(&mut win.dns_buf);
                    ui.end_row();
                });
            if ui.button("Apply IPv4 Static").clicked() {
                let cidr_res = parse_ip_and_mask(&win.eth0_ip_buf, &win.eth0_mask_buf);
                let gw_raw = win.gw_buf.trim();
                let gw_res: Result<Option<Ipv4Addr>, String> = if gw_raw.is_empty() {
                    Ok(None)
                } else {
                    gw_raw
                        .parse::<Ipv4Addr>()
                        .map(Some)
                        .map_err(|_| format!("Invalid Default Gateway IPv4 address '{gw_raw}'."))
                };
                let dns_raw = win.dns_buf.trim();
                let dns_res: Result<Option<Ipv4Addr>, String> = if dns_raw.is_empty() {
                    Ok(None)
                } else {
                    dns_raw
                        .parse::<Ipv4Addr>()
                        .map(Some)
                        .map_err(|_| format!("Invalid DNS Server IPv4 address '{dns_raw}'."))
                };
                match (cidr_res, gw_res, dns_res) {
                    (Ok(cidr), Ok(gw), Ok(dns)) => {
                        if let Some(d) = topo.devices.get_mut(&dev_id) {
                            if let Some(h) = &mut d.host {
                                h.ipv4_mode = Ipv4ConfigMode::Static;
                                h.eth0_ip = cidr;
                                h.gateway = gw;
                                h.dns = dns;
                                h.dhcp_server_ip = None;
                            }
                            HostState::apply_to_device_interfaces(d);
                        }
                        win.ip_status_msg = "Applied static IPv4 settings.".into();
                    }
                    (Err(e), _, _) | (_, Err(e), _) | (_, _, Err(e)) => {
                        win.ip_status_msg = e;
                    }
                }
            }
        });

        ui.add_space(10.0);
        ui.separator();
        ui.heading("IPv6 Configuration (eth0)");
        ui.horizontal(|ui| {
            if ui
                .radio_value(&mut mode_v6, Ipv6ConfigMode::AutoSlaac, "Automatic (SLAAC)")
                .clicked()
                || ui
                    .radio_value(&mut mode_v6, Ipv6ConfigMode::Dhcpv6, "DHCPv6")
                    .clicked()
                || ui
                    .radio_value(&mut mode_v6, Ipv6ConfigMode::Static, "Static")
                    .clicked()
            {
                if let Some(d) = topo.devices.get_mut(&dev_id) {
                    if let Some(h) = &mut d.host {
                        h.ipv6_mode = mode_v6;
                    }
                    HostState::apply_to_device_interfaces(d);
                }
            }
        });
        egui::Grid::new("ipv6_cfg_grid")
            .num_columns(2)
            .spacing([12.0, 6.0])
            .show(ui, |ui| {
                ui.label("IPv6 Address / Prefix:");
                ui.text_edit_singleline(&mut win.ipv6_buf);
                ui.end_row();
                ui.label("IPv6 Gateway:");
                ui.text_edit_singleline(&mut win.ipv6_gw_buf);
                ui.end_row();
                ui.label("IPv6 DNS Server:");
                ui.text_edit_singleline(&mut win.ipv6_dns_buf);
                ui.end_row();
                if let Some(ll) = topo
                    .devices
                    .get(&dev_id)
                    .and_then(|d| d.interfaces.get("eth0"))
                    .map(|i| i.mac.link_local_ipv6())
                {
                    ui.label("Link-Local Address:");
                    ui.label(RichText::new(ll.to_string()).monospace());
                    ui.end_row();
                }
            });
        ui.horizontal(|ui| {
            if ui.button("Apply IPv6").clicked() {
                let v6_raw = win.ipv6_buf.trim();
                let v6_res: Result<Option<Ipv6Cidr>, String> = if v6_raw.is_empty() {
                    Ok(None)
                } else {
                    v6_raw.parse::<Ipv6Cidr>().map(Some).map_err(|_| {
                        format!(
                            "Invalid IPv6 CIDR '{v6_raw}' (expected e.g. 2001:db8::10/64)."
                        )
                    })
                };
                let gw_raw = win.ipv6_gw_buf.trim();
                let gw_res: Result<Option<Ipv6Addr>, String> = if gw_raw.is_empty() {
                    Ok(None)
                } else {
                    gw_raw
                        .parse::<Ipv6Addr>()
                        .map(Some)
                        .map_err(|_| format!("Invalid IPv6 Gateway '{gw_raw}'."))
                };
                let dns_raw = win.ipv6_dns_buf.trim();
                let dns_res: Result<Option<Ipv6Addr>, String> = if dns_raw.is_empty() {
                    Ok(None)
                } else {
                    dns_raw
                        .parse::<Ipv6Addr>()
                        .map(Some)
                        .map_err(|_| format!("Invalid IPv6 DNS Server '{dns_raw}'."))
                };
                match (v6_res, gw_res, dns_res) {
                    (Ok(v6), Ok(gw), Ok(dns)) => {
                        if let Some(d) = topo.devices.get_mut(&dev_id) {
                            if let Some(h) = &mut d.host {
                                h.eth0_ipv6 = v6;
                                h.ipv6_gateway = gw;
                                h.ipv6_dns = dns;
                            }
                            HostState::apply_to_device_interfaces(d);
                        }
                        win.ip_status_msg = "Applied IPv6 settings.".into();
                    }
                    (Err(e), _, _) | (_, Err(e), _) | (_, _, Err(e)) => {
                        win.ip_status_msg = e;
                    }
                }
            }
            if ui.button("Renew IPv6 (RS/RA)").clicked() {
                match engine.run_ipv6_slaac_or_dhcpv6(topo, dev_id) {
                    Ok(cidr) => {
                        if let Some(dev) = topo.devices.get(&dev_id) {
                            win.sync_ip_buffers_from_device(dev);
                        }
                        win.ip_status_msg = format!("IPv6 SLAAC RA received: {cidr}");
                    }
                    Err(e) => {
                        win.ip_status_msg = format!("IPv6 RS/RA failed: {e}");
                    }
                }
            }
        });

        ui.add_space(10.0);
        ui.separator();
        ui.heading("802.1X Supplicant");
        if ui.checkbox(&mut dot1x_on, "Use 802.1X Security").changed() {
            if let Some(h) = topo.devices.get_mut(&dev_id).and_then(|d| d.host.as_mut()) {
                h.dot1x_enabled = dot1x_on;
            }
        }
        if dot1x_on {
            ui.horizontal(|ui| {
                ui.label("Username:");
                ui.text_edit_singleline(&mut win.dot1x_user_buf);
                ui.label("Password:");
                ui.add(egui::TextEdit::singleline(&mut win.dot1x_pass_buf).password(true));
                if ui.button("Save 802.1X").clicked() {
                    if let Some(h) = topo.devices.get_mut(&dev_id).and_then(|d| d.host.as_mut()) {
                        h.dot1x_user = win.dot1x_user_buf.clone();
                        h.dot1x_password = win.dot1x_pass_buf.clone();
                    }
                    win.ip_status_msg = "Saved 802.1X credentials.".into();
                }
                if ui.button("Authenticate 802.1X").clicked() {
                    if let Some(h) = topo.devices.get_mut(&dev_id).and_then(|d| d.host.as_mut()) {
                        h.dot1x_user = win.dot1x_user_buf.clone();
                        h.dot1x_password = win.dot1x_pass_buf.clone();
                    }
                    match engine.authenticate_dot1x(topo, dev_id) {
                        Ok(msg) => win.ip_status_msg = msg,
                        Err(e) => win.ip_status_msg = format!("802.1X error: {e}"),
                    }
                }
            });
        }

        if !win.ip_status_msg.is_empty() {
            ui.add_space(6.0);
            let is_err = win.ip_status_msg.starts_with("Invalid")
                || win.ip_status_msg.contains("failed")
                || win.ip_status_msg.contains("error");
            let col = if is_err {
                Color32::from_rgb(248, 113, 113)
            } else {
                Color32::from_rgb(56, 189, 248)
            };
            ui.colored_label(col, &win.ip_status_msg);
        }
    });
}

pub(crate) fn parse_ip_and_mask(ip_s: &str, mask_s: &str) -> Result<Option<Ipv4Cidr>, String> {
    let t = ip_s.trim();
    if t.is_empty() {
        return Ok(None);
    }
    if t.contains('/') {
        return t.parse::<Ipv4Cidr>().map(Some);
    }
    let ip: Ipv4Addr = t
        .parse()
        .map_err(|_| format!("Invalid IPv4 address '{t}'"))?;
    let mask_trimmed = mask_s.trim();
    let mask: Ipv4Addr = mask_trimmed
        .parse()
        .map_err(|_| format!("Invalid subnet mask '{mask_trimmed}'"))?;
    let bits = u32::from(mask);
    if bits.leading_ones() + bits.trailing_zeros() != 32 {
        return Err(format!("Invalid non-contiguous subnet mask '{mask_trimmed}'"));
    }
    let plen = bits.leading_ones() as u8;
    Ipv4Cidr::new(ip, plen).map(Some)
}

pub fn draw_wireless(
    ui: &mut egui::Ui,
    dev_id: DeviceId,
    win: &mut PcWindowState,
    topo: &mut Topology,
) {
    ui.horizontal(|ui| {
        ui.selectable_value(&mut win.wireless_tab, WirelessTab::Connect, "Connect");
        ui.selectable_value(&mut win.wireless_tab, WirelessTab::Profiles, "Profiles");
        ui.selectable_value(
            &mut win.wireless_tab,
            WirelessTab::LinkInfo,
            "Link Information",
        );
    });
    ui.separator();

    match win.wireless_tab {
        WirelessTab::Connect => {
            ui.horizontal(|ui| {
                ui.label("Wi-Fi IPv4/CIDR:");
                ui.add(egui::TextEdit::singleline(&mut win.wlan_ip_buf).desired_width(140.0));
                ui.label("WPA2 Passphrase:");
                ui.add(egui::TextEdit::singleline(&mut win.psk_buf).desired_width(140.0));
            });
            if let Some(cur_ssid) = topo
                .devices
                .get(&dev_id)
                .and_then(|d| d.host.as_ref())
                .and_then(|h| h.wlan_ssid.clone())
            {
                ui.horizontal(|ui| {
                    ui.colored_label(
                        Color32::from_rgb(45, 212, 191),
                        format!("Connected to SSID: {cur_ssid}"),
                    );
                    if ui.small_button("Disconnect").clicked() {
                        if let Some(d) = topo.devices.get_mut(&dev_id) {
                            if let Some(h) = &mut d.host {
                                h.wlan_connected_ap = None;
                                h.wlan_ssid = None;
                            }
                            HostState::apply_to_device_interfaces(d);
                        }
                        win.wireless_status = "Disconnected from wireless network.".into();
                    }
                });
            }
            ui.separator();
            ui.label(RichText::new("Available Wireless Networks").strong());
            let ssids = scan_visible_ssids(topo);
            if ssids.is_empty() {
                ui.label("No active SSIDs found. Ensure an AP is adopted by an AC.");
            } else {
                for item in ssids {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(&item.ssid).strong());
                        ui.label(format!(
                            "({} | Ch {} | VLAN {} | {})",
                            item.ap_name,
                            item.channel,
                            item.vlan_id,
                            item.security.label()
                        ));
                        if ui.button("Connect").clicked() {
                            let ok = match &item.security {
                                WirelessSecurity::Open => true,
                                WirelessSecurity::Wpa2Psk { passphrase } => {
                                    passphrase == win.psk_buf.trim()
                                }
                            };
                            if ok {
                                if let Some(d) = topo.devices.get_mut(&dev_id) {
                                    if let Some(h) = &mut d.host {
                                        h.wlan_connected_ap = Some(item.ap_id);
                                        h.wlan_ssid = Some(item.ssid.clone());
                                        if let Ok(c) = win.wlan_ip_buf.trim().parse::<Ipv4Cidr>() {
                                            h.wlan_ip = Some(c);
                                        }
                                    }
                                    HostState::apply_to_device_interfaces(d);
                                }
                                win.wireless_status = format!("Associated to '{}'", item.ssid);
                            } else {
                                win.wireless_status =
                                    "Authentication failed: invalid WPA2 passphrase.".into();
                            }
                        }
                    });
                }
            }
        }
        WirelessTab::Profiles => {
            ui.horizontal(|ui| {
                ui.label("Name:");
                ui.add(egui::TextEdit::singleline(&mut win.profile_name_buf).desired_width(110.0));
                ui.label("SSID:");
                ui.add(egui::TextEdit::singleline(&mut win.profile_ssid_buf).desired_width(110.0));
                ui.label("PSK:");
                ui.add(egui::TextEdit::singleline(&mut win.profile_psk_buf).desired_width(100.0));
                if ui.button("Save Profile").clicked() && !win.profile_ssid_buf.trim().is_empty() {
                    if let Some(h) = topo.devices.get_mut(&dev_id).and_then(|d| d.host.as_mut()) {
                        h.wlan_profiles.push(WirelessProfile {
                            name: win.profile_name_buf.trim().to_string(),
                            ssid: win.profile_ssid_buf.trim().to_string(),
                            passphrase: win.profile_psk_buf.trim().to_string(),
                        });
                    }
                    win.wireless_status = "Saved wireless profile.".into();
                }
            });
            ui.separator();
            let mut del_idx = None;
            let mut load_prof: Option<WirelessProfile> = None;
            if let Some(h) = topo.devices.get(&dev_id).and_then(|d| d.host.as_ref()) {
                for (idx, p) in h.wlan_profiles.iter().enumerate() {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(&p.name).strong());
                        ui.label(format!("SSID: {}", p.ssid));
                        if ui.small_button("Use").clicked() {
                            load_prof = Some(p.clone());
                        }
                        if ui.small_button("Delete").clicked() {
                            del_idx = Some(idx);
                        }
                    });
                }
            }
            if let Some(p) = load_prof {
                win.psk_buf = p.passphrase;
                win.wireless_tab = WirelessTab::Connect;
                win.wireless_status = format!("Loaded profile '{}' for SSID '{}'", p.name, p.ssid);
            }
            if let Some(i) = del_idx {
                if let Some(h) = topo.devices.get_mut(&dev_id).and_then(|d| d.host.as_mut()) {
                    h.wlan_profiles.remove(i);
                }
            }
        }
        WirelessTab::LinkInfo => {
            if let Some(dev) = topo.devices.get(&dev_id) {
                let wlan = dev.interfaces.get("wlan0");
                let host = dev.host.as_ref();
                ui.label(format!(
                    "Link State: {}",
                    if wlan.is_some_and(|w| w.is_up()) {
                        "Connected"
                    } else {
                        "Disconnected"
                    }
                ));
                ui.label(format!(
                    "SSID: {}",
                    host.and_then(|h| h.wlan_ssid.as_deref())
                        .unwrap_or("(none)")
                ));
                ui.label(format!(
                    "IPv4: {}",
                    host.and_then(|h| h.wlan_ip.map(|c| c.to_string()))
                        .unwrap_or_else(|| "unassigned".into())
                ));
                if let Some(w) = wlan {
                    ui.label(format!("MAC Address: {}", w.mac));
                    ui.label(format!(
                        "Frames: RX {} / TX {}",
                        w.rx_frames, w.tx_frames
                    ));
                }
            }
        }
    }
    if !win.wireless_status.is_empty() {
        ui.add_space(6.0);
        ui.colored_label(Color32::from_rgb(45, 212, 191), &win.wireless_status);
    }
}

pub fn draw_firewall(
    ui: &mut egui::Ui,
    dev_id: DeviceId,
    win: &mut PcWindowState,
    topo: &mut Topology,
) {
    ui.horizontal(|ui| {
        ui.selectable_value(&mut win.fw_tab, FirewallTab::Ipv4, "IPv4 Firewall");
        ui.selectable_value(&mut win.fw_tab, FirewallTab::Ipv6, "IPv6 Firewall");
    });
    ui.separator();

    let Some(host) = topo.devices.get_mut(&dev_id).and_then(|d| d.host.as_mut()) else {
        return;
    };
    let (enabled, rules) = match win.fw_tab {
        FirewallTab::Ipv4 => (&mut host.ipv4_firewall_enabled, &mut host.ipv4_firewall_rules),
        FirewallTab::Ipv6 => (&mut host.ipv6_firewall_enabled, &mut host.ipv6_firewall_rules),
    };

    ui.checkbox(enabled, "Service On (Enable Inbound Firewall Rules)");
    ui.separator();

    ui.horizontal(|ui| {
        ui.label("Action:");
        ui.selectable_value(&mut win.fw_action_deny, true, "Deny");
        ui.selectable_value(&mut win.fw_action_deny, false, "Allow");
        ui.label("Proto:");
        for (idx, lbl) in ["Any", "ICMP", "TCP", "UDP"].into_iter().enumerate() {
            ui.selectable_value(&mut win.fw_proto_idx, idx, lbl);
        }
    });
    ui.horizontal(|ui| {
        if win.fw_tab == FirewallTab::Ipv4 {
            ui.label("Remote IP:");
            ui.add(egui::TextEdit::singleline(&mut win.fw_remote_ip).desired_width(120.0));
            ui.label("Wildcard:");
            ui.add(egui::TextEdit::singleline(&mut win.fw_wildcard).desired_width(100.0));
        } else {
            ui.label("Remote IPv6:");
            ui.add(egui::TextEdit::singleline(&mut win.fw_v6_remote_ip).desired_width(150.0));
            ui.label("Prefix Len:");
            ui.add(egui::TextEdit::singleline(&mut win.fw_v6_prefix_len).desired_width(42.0));
        }
        ui.label("Remote Port:");
        ui.add(egui::TextEdit::singleline(&mut win.fw_remote_port).desired_width(50.0));
        ui.label("Local Port:");
        ui.add(egui::TextEdit::singleline(&mut win.fw_local_port).desired_width(50.0));
        if ui.button("Add").clicked() {
            let next_id = rules.iter().map(|r| r.id).max().unwrap_or(0) + 1;
            rules.push(build_firewall_rule_from_ui(win, next_id));
        }
    });

    ui.add_space(6.0);
    let mut del_id = None;
    egui::Grid::new("fw_rules_grid")
        .striped(true)
        .min_col_width(65.0)
        .show(ui, |ui| {
            ui.strong("#");
            ui.strong("Action");
            ui.strong("Protocol");
            ui.strong(if win.fw_tab == FirewallTab::Ipv4 {
                "Remote IP"
            } else {
                "Remote IPv6 / Prefix"
            });
            ui.strong(if win.fw_tab == FirewallTab::Ipv4 {
                "Wildcard"
            } else {
                "Mask"
            });
            ui.strong("Ports");
            ui.strong("On");
            ui.strong("Delete");
            ui.end_row();
            for r in rules.iter_mut() {
                ui.label(r.id.to_string());
                ui.colored_label(
                    if r.action == FirewallAction::Deny {
                        Color32::from_rgb(248, 113, 113)
                    } else {
                        Color32::from_rgb(52, 211, 153)
                    },
                    r.action.label(),
                );
                ui.label(r.proto.label());
                ui.label(&r.remote_ip);
                ui.label(if r.wildcard.trim().is_empty() {
                    "-"
                } else {
                    &r.wildcard
                });
                ui.label(format!(
                    "{}/{}",
                    r.remote_port.map(|p| p.to_string()).unwrap_or("*".into()),
                    r.local_port.map(|p| p.to_string()).unwrap_or("*".into())
                ));
                ui.checkbox(&mut r.enabled, "");
                if ui.small_button("Remove").clicked() {
                    del_id = Some(r.id);
                }
                ui.end_row();
            }
        });
    if let Some(id) = del_id {
        rules.retain(|r| r.id != id);
    }
}

pub(crate) fn build_firewall_rule_from_ui(win: &PcWindowState, next_id: u32) -> FirewallRule {
    let proto = match win.fw_proto_idx {
        1 => FirewallProto::Icmp,
        2 => FirewallProto::Tcp,
        3 => FirewallProto::Udp,
        _ => FirewallProto::Any,
    };
    let (remote_ip, wildcard) = if win.fw_tab == FirewallTab::Ipv4 {
        (
            win.fw_remote_ip.trim().to_string(),
            win.fw_wildcard.trim().to_string(),
        )
    } else {
        let raw_v6 = win.fw_v6_remote_ip.trim();
        let pfx = win.fw_v6_prefix_len.trim().trim_start_matches('/');
        let normalized_v6 = if !raw_v6.is_empty()
            && !raw_v6.eq_ignore_ascii_case("any")
            && !raw_v6.contains('/')
            && !pfx.is_empty()
        {
            format!("{raw_v6}/{pfx}")
        } else {
            raw_v6.to_string()
        };
        // Never copy IPv4 wildcard into IPv6 firewall rules
        (normalized_v6, String::new())
    };
    FirewallRule {
        id: next_id,
        action: if win.fw_action_deny {
            FirewallAction::Deny
        } else {
            FirewallAction::Allow
        },
        proto,
        remote_ip,
        wildcard,
        remote_port: win.fw_remote_port.trim().parse::<u16>().ok(),
        local_port: win.fw_local_port.trim().parse::<u16>().ok(),
        enabled: true,
    }
}

pub fn draw_traffic_generator(
    ui: &mut egui::Ui,
    dev_id: DeviceId,
    win: &mut PcWindowState,
    topo: &mut Topology,
    engine: &mut SimEngine,
) {
    ui.heading("Custom PDU Traffic Generator");
    ui.horizontal(|ui| {
        ui.label("Protocol:");
        for p in ["ICMP", "TCP", "UDP", "HTTP", "ARP"] {
            ui.selectable_value(&mut win.tg_proto, p.to_string(), p);
        }
    });
    egui::Grid::new("tg_grid")
        .num_columns(2)
        .spacing([12.0, 6.0])
        .show(ui, |ui| {
            ui.label("Destination IP:");
            ui.text_edit_singleline(&mut win.tg_dst_ip);
            ui.end_row();
            ui.label("Source Port:");
            ui.text_edit_singleline(&mut win.tg_src_port);
            ui.end_row();
            ui.label("Destination Port:");
            ui.text_edit_singleline(&mut win.tg_dst_port);
            ui.end_row();
            ui.label("TTL:");
            ui.text_edit_singleline(&mut win.tg_ttl);
            ui.end_row();
            ui.label("Packet Count:");
            ui.text_edit_singleline(&mut win.tg_count);
            ui.end_row();
        });

    if ui.button("Send PDU").clicked() {
        match win.tg_dst_ip.trim().parse::<Ipv4Addr>() {
            Ok(dst) => {
                let sp = win.tg_src_port.trim().parse::<u16>().unwrap_or(50000);
                let dp = win.tg_dst_port.trim().parse::<u16>().unwrap_or(80);
                let ttl = win.tg_ttl.trim().parse::<u8>().unwrap_or(64);
                let cnt = win.tg_count.trim().parse::<u16>().unwrap_or(1);
                match engine.send_custom_pdu(topo, dev_id, &win.tg_proto, dst, sp, dp, ttl, cnt) {
                    Ok(msg) | Err(msg) => win.tg_log = msg,
                }
            }
            Err(_) => {
                win.tg_log = format!("Invalid destination IP '{}'", win.tg_dst_ip);
            }
        }
    }
    if !win.tg_log.is_empty() {
        ui.add_space(6.0);
        ui.colored_label(Color32::from_rgb(168, 85, 247), &win.tg_log);
    }
}

#[cfg(test)]
mod tests {
    use super::parse_ip_and_mask;

    #[test]
    fn test_parse_ip_and_mask_validates_contiguous_subnet_masks() {
        let ok24 = parse_ip_and_mask("10.0.10.10", "255.255.255.0")
            .expect("valid /24 mask")
            .unwrap();
        assert_eq!(ok24.to_string(), "10.0.10.10/24");

        let ok30 = parse_ip_and_mask("10.0.10.1", "255.255.255.252")
            .expect("valid /30 mask")
            .unwrap();
        assert_eq!(ok30.to_string(), "10.0.10.1/30");

        let ok32 = parse_ip_and_mask("10.0.10.1", "255.255.255.255")
            .expect("valid /32 mask")
            .unwrap();
        assert_eq!(ok32.to_string(), "10.0.10.1/32");

        // Non-contiguous masks must be rejected instead of silently truncating via leading_ones()
        assert!(parse_ip_and_mask("10.0.10.10", "255.0.255.0").is_err());
        assert!(parse_ip_and_mask("10.0.10.10", "0.255.255.0").is_err());
        assert!(parse_ip_and_mask("10.0.10.10", "255.255.254.1").is_err());
        assert!(parse_ip_and_mask("10.0.10.10", "not-a-mask").is_err());
        assert!(parse_ip_and_mask("10.0.10.999", "255.255.255.0").is_err());
        assert_eq!(parse_ip_and_mask("   ", "255.255.255.0").unwrap(), None);
    }

    #[test]
    fn test_ipv6_firewall_ui_never_copies_ipv4_wildcard() {
        use super::{draw_firewall, FirewallTab, PcWindowState};
        use junos_core::{evaluate_ipv6_firewall, DeviceKind, FirewallAction, FirewallProto, Topology};

        let ctx = egui::Context::default();
        let mut topo = Topology::new();
        let pc = topo.add_device(DeviceKind::Pc, [0.0, 0.0]);
        let mut win = PcWindowState::new_for_device(&topo.devices[&pc]);
        // Simulate leftover IPv4 wildcard from IPv4 tab
        win.fw_wildcard = "0.0.0.255".into();
        win.fw_tab = FirewallTab::Ipv6;
        win.fw_action_deny = true;
        win.fw_proto_idx = 2; // TCP
        win.fw_v6_remote_ip = "2001:db8:1::".into();
        win.fw_v6_prefix_len = "64".into();
        win.fw_local_port = "80".into();

        // Render once to verify headless IPv6 firewall UI layout
        let mut add_rect = None;
        let _ = ctx.run(egui::RawInput::default(), |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                draw_firewall(ui, pc, &mut win, &mut topo);
            });
            // Locate Add button via text check? Easier: click via direct frame with pointer if needed,
            // or verify no panic and test rule evaluation directly:
            add_rect = Some(ctx.screen_rect());
        });
        assert!(add_rect.is_some());
        // Verify production builder produces normalized IPv6 CIDR with empty wildcard (never copies IPv4 wildcard)
        let rule = super::build_firewall_rule_from_ui(&win, 1);
        assert_eq!(rule.remote_ip, "2001:db8:1::/64");
        assert_eq!(rule.wildcard, "");
        assert_eq!(
            evaluate_ipv6_firewall(
                &[rule],
                "2001:db8:1::42".parse().unwrap(),
                FirewallProto::Tcp,
                Some(50000),
                Some(80),
            ),
            Some((1, FirewallAction::Deny))
        );
    }
}
