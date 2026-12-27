use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::net::Ipv4Addr;

use crate::model::{Device, DeviceId, Ipv4Cidr, RouteNextHop, Topology};
use crate::protocols::ospf::discover_l2_peers_v4;
use crate::protocols::types::RoutingProtocol;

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

fn ap_uplink_powered_and_up(topo: &Topology, ap_id: DeviceId) -> bool {
    let Some(ap_dev) = topo.devices.get(&ap_id) else {
        return false;
    };
    let Some(uplink) = ap_dev.interfaces.get("ge-0/0/0") else {
        return false;
    };
    if !uplink.is_up() || uplink.poe_disabled {
        return false;
    }
    if let Some((_, peer_id, peer_if)) = topo.peer_of(ap_id, "ge-0/0/0") {
        if let Some(peer_dev) = topo.devices.get(&peer_id) {
            if let Some(pif) = peer_dev.interfaces.get(&peer_if) {
                if !pif.is_up() || pif.poe_disabled {
                    return false;
                }
            }
        }
    } else {
        return false;
    }
    true
}

fn ac_uplink_up(topo: &Topology, ac_id: DeviceId) -> bool {
    let Some(ac_dev) = topo.devices.get(&ac_id) else {
        return false;
    };
    ac_dev
        .interfaces
        .values()
        .any(|i| !i.is_logical && i.is_up())
}

fn device_owns_ip_or_vrrp(dev: &Device, if_name: &str, ip: Ipv4Addr) -> bool {
    dev.interfaces
        .get(if_name)
        .is_some_and(|i| i.is_up() && i.ipv4.iter().any(|c| c.addr == ip))
        || dev
            .vrrp_groups
            .iter()
            .any(|v| v.interface == if_name && v.is_master && v.virtual_ip == ip)
}

fn router_next_hop_for_ip(dev: &Device, dst_ip: Ipv4Addr) -> Option<(String, Ipv4Addr)> {
    // 1. Directly connected subnet
    for (ifn, cidr) in dev.global_l3_ips() {
        if cidr.contains(dst_ip) {
            return Some((ifn, dst_ip));
        }
    }
    // 2. Longest-prefix match across static + dynamic routes
    let mut best: Option<(u8, u32, String, Ipv4Addr)> = None;
    for sr in &dev.static_routes {
        if sr.prefix.contains(dst_ip) {
            if let RouteNextHop::Ip(nh) = sr.next_hop {
                if let Some((ifn, _)) = dev.global_l3_ips().into_iter().find(|(_, c)| c.contains(nh))
                {
                    let better = best.as_ref().is_none_or(|(pl, pr, _, _)| {
                        sr.prefix.prefix_len > *pl
                            || (sr.prefix.prefix_len == *pl && sr.preference < *pr)
                    });
                    if better {
                        best = Some((sr.prefix.prefix_len, sr.preference, ifn, nh));
                    }
                }
            }
        }
    }
    for dr in &dev.dynamic_routes {
        if dr.vrf.is_none()
            && !matches!(dr.protocol, RoutingProtocol::Ldp | RoutingProtocol::L3Vpn)
            && dr.prefix.contains(dst_ip)
        {
            let better = best.as_ref().is_none_or(|(pl, pr, _, _)| {
                dr.prefix.prefix_len > *pl || (dr.prefix.prefix_len == *pl && dr.preference < *pr)
            });
            if better {
                best = Some((
                    dr.prefix.prefix_len,
                    dr.preference,
                    dr.egress_if.clone(),
                    dr.next_hop_ip,
                ));
            }
        }
    }
    best.map(|(_, _, ifn, nh)| (ifn, nh))
}

fn l3_can_reach_device(
    topo: &Topology,
    start_dev: DeviceId,
    target_dev: DeviceId,
    dst_ip: Ipv4Addr,
) -> bool {
    let mut cur = start_dev;
    let mut visited = BTreeSet::new();
    for _ in 0..16 {
        if cur == target_dev {
            return true;
        }
        if !visited.insert(cur) {
            return false;
        }
        let Some(dev) = topo.devices.get(&cur) else {
            return false;
        };
        let Some((out_if, nh_ip)) = router_next_hop_for_ip(dev, dst_ip) else {
            return false;
        };
        let peers = discover_l2_peers_v4(topo, cur, &out_if);
        if let Some((pid, _, _)) = peers.iter().find(|(pid, pif, _)| {
            *pid == target_dev
                && topo
                    .devices
                    .get(pid)
                    .is_some_and(|pd| device_owns_ip_or_vrrp(pd, pif, dst_ip))
        }) {
            return *pid == target_dev;
        }
        if let Some((pid, _, _)) = peers.iter().find(|(pid, pif, _)| {
            topo.devices
                .get(pid)
                .is_some_and(|pd| device_owns_ip_or_vrrp(pd, pif, nh_ip))
        }) {
            cur = *pid;
        } else {
            return false;
        }
    }
    false
}

fn can_ap_reach_ac(topo: &Topology, ap_id: DeviceId, ac_id: DeviceId, ctrl_ip: Ipv4Addr) -> bool {
    if !ap_uplink_powered_and_up(topo, ap_id) || !ac_uplink_up(topo, ac_id) {
        return false;
    }
    let Some(ap_dev) = topo.devices.get(&ap_id) else {
        return false;
    };
    let Some(ap) = &ap_dev.ap else {
        return false;
    };
    let ap_cidr = ap_dev
        .interfaces
        .get("ge-0/0/0")
        .and_then(|i| i.ipv4.first())
        .copied()
        .or(ap.mgmt_ip);

    let l2_peers = discover_l2_peers_v4(topo, ap_id, "ge-0/0/0");
    // 1. Same-L2 broadcast domain / VLAN reachability
    if l2_peers.iter().any(|(pid, pif, _)| {
        *pid == ac_id
            && topo
                .devices
                .get(pid)
                .is_some_and(|pd| device_owns_ip_or_vrrp(pd, pif, ctrl_ip))
            && ap_cidr.is_none_or(|c| c.contains(ctrl_ip))
    }) {
        return true;
    }

    // 2. Routed L3 reachability via AP's configured default gateway
    let Some(gw_ip) = ap.gateway else {
        return false;
    };
    if let Some(c) = ap_cidr {
        if !c.contains(gw_ip) {
            return false;
        }
    }
    let Some((gw_dev, _, _)) = l2_peers.iter().find(|(pid, pif, _)| {
        topo.devices
            .get(pid)
            .is_some_and(|pd| device_owns_ip_or_vrrp(pd, pif, gw_ip))
    }) else {
        return false;
    };
    l3_can_reach_device(topo, *gw_dev, ac_id, ctrl_ip)
}

/// Scans all APs in the topology and returns currently broadcasted SSIDs from adopted ACs.
/// Requires the AP uplink (`ge-0/0/0`) to be up & PoE-powered and the adopting AC to be up.
pub fn scan_visible_ssids(topo: &Topology) -> Vec<DiscoveredSsid> {
    let mut out = Vec::new();
    for ap_dev in topo.devices.values() {
        let Some(ap) = &ap_dev.ap else {
            continue;
        };
        let Some(ac_id) = ap.adopted_by else {
            continue;
        };
        if !ap_uplink_powered_and_up(topo, ap_dev.id) || !ac_uplink_up(topo, ac_id) {
            continue;
        }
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

/// Syncs AP adoption for APs whose `controller_ip` matches a reachable AC's IP
/// with both AP uplink (up + PoE-powered) and AC uplink operational.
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

    let ap_targets: Vec<(DeviceId, Option<DeviceId>)> = topo
        .devices
        .values()
        .filter_map(|dev| {
            let ap = dev.ap.as_ref()?;
            let adopted = ap.controller_ip.and_then(|ctrl_ip| {
                ac_ips
                    .iter()
                    .filter(|(_, ip)| *ip == ctrl_ip)
                    .map(|(id, _)| *id)
                    .find(|&ac_id| can_ap_reach_ac(topo, dev.id, ac_id, ctrl_ip))
            });
            Some((dev.id, adopted))
        })
        .collect();

    for (ap_id, adopted) in ap_targets {
        if let Some(ap) = topo.devices.get_mut(&ap_id).and_then(|d| d.ap.as_mut()) {
            ap.adopted_by = adopted;
        }
    }
}
