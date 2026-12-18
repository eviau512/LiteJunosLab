use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;

use crate::model::{DeviceId, Ipv4Cidr, Topology};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AcStyle {
    ClassicWlc,
    MistCloud,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum WirelessSecurity {
    Open,
    Wpa2Psk { passphrase: String },
}

impl WirelessSecurity {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Open => "Open",
            Self::Wpa2Psk { .. } => "WPA2-PSK",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WlanProfile {
    pub id: u32,
    pub ssid: String,
    pub vlan_id: u16,
    pub security: WirelessSecurity,
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AcControllerState {
    pub style: AcStyle,
    pub mgmt_ip: Option<Ipv4Cidr>,
    pub gateway: Option<Ipv4Addr>,
    pub mgmt_vlan: u16,
    pub wlans: Vec<WlanProfile>,
    pub event_log: Vec<String>,
}

impl AcControllerState {
    pub fn new_default(style: AcStyle) -> Self {
        let (ssid, psk) = match style {
            AcStyle::ClassicWlc => ("Corp-Wireless", "junos123"),
            AcStyle::MistCloud => ("Mist-Corp", "mist1234"),
        };
        Self {
            style,
            mgmt_ip: None,
            gateway: None,
            mgmt_vlan: 100,
            wlans: vec![WlanProfile {
                id: 1,
                ssid: ssid.to_string(),
                vlan_id: 1,
                security: WirelessSecurity::Wpa2Psk {
                    passphrase: psk.to_string(),
                },
                enabled: true,
            }],
            event_log: vec!["Controller initialized".to_string()],
        }
    }

    pub fn add_wlan(&mut self, ssid: String, vlan_id: u16, security: WirelessSecurity) {
        let next_id = self.wlans.iter().map(|w| w.id).max().unwrap_or(0) + 1;
        self.event_log
            .push(format!("Created WLAN '{ssid}' on VLAN {vlan_id}"));
        self.wlans.push(WlanProfile {
            id: next_id,
            ssid,
            vlan_id,
            security,
            enabled: true,
        });
    }

    pub fn remove_wlan(&mut self, id: u32) {
        if let Some(pos) = self.wlans.iter().position(|w| w.id == id) {
            let removed = self.wlans.remove(pos);
            self.event_log
                .push(format!("Deleted WLAN '{}'", removed.ssid));
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApState {
    pub mgmt_ip: Option<Ipv4Cidr>,
    pub gateway: Option<Ipv4Addr>,
    pub controller_ip: Option<Ipv4Addr>,
    pub adopted_by: Option<DeviceId>,
    pub channel: u8,
    pub tx_power_dbm: u8,
}

impl Default for ApState {
    fn default() -> Self {
        Self {
            mgmt_ip: None,
            gateway: None,
            controller_ip: None,
            adopted_by: None,
            channel: 36,
            tx_power_dbm: 18,
        }
    }
}

#[derive(Debug, Clone)]
pub struct DiscoveredSsid {
    pub ap_id: DeviceId,
    pub ap_name: String,
    pub ac_id: Option<DeviceId>,
    pub ssid: String,
    pub vlan_id: u16,
    pub security: WirelessSecurity,
    pub channel: u8,
}

/// Scans all APs in the topology and returns currently broadcasted SSIDs from adopted ACs.
pub fn scan_visible_ssids(topo: &Topology) -> Vec<DiscoveredSsid> {
    let mut out = Vec::new();
    for ap_dev in topo.devices.values() {
        let Some(ap) = &ap_dev.ap else {
            continue;
        };
        let Some(ac_id) = ap.adopted_by else {
            continue;
        };
        let Some(ac_dev) = topo.devices.get(&ac_id) else {
            continue;
        };
        let Some(ac) = &ac_dev.ac else {
            continue;
        };
        for wlan in &ac.wlans {
            if wlan.enabled {
                out.push(DiscoveredSsid {
                    ap_id: ap_dev.id,
                    ap_name: ap_dev.name.clone(),
                    ac_id: Some(ac_id),
                    ssid: wlan.ssid.clone(),
                    vlan_id: wlan.vlan_id,
                    security: wlan.security.clone(),
                    channel: ap.channel,
                });
            }
        }
    }
    out
}

/// Syncs AP adoption for an AP whose `controller_ip` matches an AC's `mgmt_ip`.
pub fn sync_ap_adoptions(topo: &mut Topology) {
    let mut ac_ips: Vec<(DeviceId, Ipv4Addr)> = Vec::new();
    for d in topo.devices.values().filter(|d| d.ac.is_some()) {
        if let Some(mgmt) = d.ac.as_ref().and_then(|ac| ac.mgmt_ip) {
            ac_ips.push((d.id, mgmt.addr));
        }
        for net in d.primary_l3_ips() {
            ac_ips.push((d.id, net.1.addr));
        }
    }

    for dev in topo.devices.values_mut() {
        if let Some(ap) = &mut dev.ap {
            if let Some(ctrl_ip) = ap.controller_ip {
                ap.adopted_by = ac_ips
                    .iter()
                    .find(|(_, ip)| *ip == ctrl_ip)
                    .map(|(id, _)| *id);
            } else {
                ap.adopted_by = None;
            }
        }
    }
}
