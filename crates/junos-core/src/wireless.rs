use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::net::Ipv4Addr;

use crate::model::{Device, DeviceId, Ipv4Cidr, RouteNextHop, Topology};
use crate::protocols::expanded_active;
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

/// Checks whether a Junos device has PoE disabled on `if_name` via either the
/// parsed `Interface.poe_disabled` flag or expanded `apply-groups` `poe` config.
fn upstream_port_poe_disabled(peer_dev: &Device, peer_if: &str) -> bool {
    if peer_dev
        .interfaces
        .get(peer_if)
        .is_some_and(|i| i.poe_disabled)
    {
        return true;
    }
    if let Some(ae) = peer_dev.lag_members.get(peer_if) {
        if peer_dev
            .interfaces
            .get(ae)
            .is_some_and(|a| !a.is_up() || a.poe_disabled)
        {
            return true;
        }
    }
    if let Some(active) = expanded_active(peer_dev) {
        if let Some(poe_ifs) = active
            .get_path(&["poe".into(), "interface".into()])
            .filter(|n| n.active)
        {
            let norm_target = crate::protocols::security::normalize_protocol_if_name(peer_if);
            let mut explicit_seen = false;
            for (k, node) in &poe_ifs.children {
                if !node.active || k == "all" {
                    continue;
                }
                if crate::protocols::security::normalize_protocol_if_name(k) == norm_target {
                    explicit_seen = true;
                    if node.children.get("disable").is_some_and(|d| d.active) {
                        return true;
                    }
                }
            }
            if !explicit_seen
                && poe_ifs
                    .children
                    .get("all")
                    .filter(|n| n.active)
                    .is_some_and(|n| n.children.get("disable").is_some_and(|d| d.active))
            {
                return true;
            }
        }
    }
    false
}

/// Returns true iff `ap_id`'s uplink (`ge-0/0/0`) is operationally up, connected
/// to an up peer port, and neither side has PoE disabled.
pub fn ap_uplink_powered_and_up(topo: &Topology, ap_id: DeviceId) -> bool {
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
        let Some(peer_dev) = topo.devices.get(&peer_id) else {
            return false;
        };
        let Some(pif) = peer_dev.interfaces.get(&peer_if) else {
            return false;
        };
        if !pif.is_up() || upstream_port_poe_disabled(peer_dev, &peer_if) {
            return false;
        }
    } else {
        return false;
    }
    true
}

/// Returns true iff `ap_id` is powered, adopted by an operational AC, and `ssid`
/// is currently present and enabled (`wlan.enabled == true`) on that AC.
pub fn is_ssid_broadcast_active(topo: &Topology, ap_id: DeviceId, ssid: &str) -> bool {
    if !ap_uplink_powered_and_up(topo, ap_id) {
        return false;
    }
    let Some(ac_id) = topo
        .devices
        .get(&ap_id)
        .and_then(|d| d.ap.as_ref())
        .and_then(|ap| ap.adopted_by)
    else {
        return false;
    };
    if !ac_uplink_up(topo, ac_id) {
        return false;
    }
    topo.devices
        .get(&ac_id)
        .and_then(|d| d.ac.as_ref())
        .is_some_and(|ac| ac.wlans.iter().any(|w| w.ssid == ssid && w.enabled))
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

/// Enforces runtime PoE power & disabled-SSID state on AP radios and associated
/// wireless clients without breaking manually-adopted test topologies that omit
/// `controller_ip` while powered and connected to an active AC.
pub(crate) fn enforce_wireless_runtime_state(topo: &mut Topology) {
    let ap_checks: Vec<(DeviceId, bool, bool)> = topo
        .devices
        .values()
        .filter_map(|dev| {
            let ap = dev.ap.as_ref()?;
            let powered = ap_uplink_powered_and_up(topo, dev.id);
            let ac_ok = powered
                && ap.adopted_by.is_some_and(|ac_id| {
                    ac_uplink_up(topo, ac_id)
                        && topo
                            .devices
                            .get(&ac_id)
                            .and_then(|d| d.ac.as_ref())
                            .is_some_and(|ac| ac.wlans.iter().any(|w| w.enabled))
                });
            Some((dev.id, powered, ac_ok))
        })
        .collect();

    for (ap_id, powered, radio_active) in ap_checks {
        if let Some(dev) = topo.devices.get_mut(&ap_id) {
            if !powered {
                if let Some(ap) = &mut dev.ap {
                    ap.adopted_by = None;
                }
            }
            if let Some(wlan) = dev.interfaces.get_mut("wlan0") {
                wlan.link_up = powered
                    && (radio_active
                        || dev
                            .ap
                            .as_ref()
                            .is_none_or(|a| a.adopted_by.is_none() && a.controller_ip.is_none()));
            }
        }
    }

    // Disconnect wireless PC clients whose AP lost PoE power, lost AC adoption,
    // or whose associated SSID was disabled or removed on the adopting AC.
    let drop_clients: Vec<DeviceId> = topo
        .devices
        .values()
        .filter_map(|dev| {
            let host = dev.host.as_ref()?;
            let ap_id = host.wlan_connected_ap?;
            // Only enforce against actual AP devices (ignore synthetic non-AP test placeholders)
            let ap_dev = topo.devices.get(&ap_id)?;
            ap_dev.ap.as_ref()?;
            let valid = if let Some(ssid) = &host.wlan_ssid {
                is_ssid_broadcast_active(topo, ap_id, ssid)
            } else {
                ap_uplink_powered_and_up(topo, ap_id)
                    && ap_dev
                        .ap
                        .as_ref()
                        .and_then(|a| a.adopted_by)
                        .is_some_and(|ac_id| ac_uplink_up(topo, ac_id))
            };
            (!valid).then_some(dev.id)
        })
        .collect();

    for cid in drop_clients {
        if let Some(dev) = topo.devices.get_mut(&cid) {
            if let Some(host) = &mut dev.host {
                host.wlan_connected_ap = None;
                host.wlan_ssid = None;
            }
            if let Some(wlan) = dev.interfaces.get_mut("wlan0") {
                wlan.link_up = false;
            }
        }
    }
}

/// Syncs AP adoption for APs whose `controller_ip` matches a reachable AC's IP
/// with both AP uplink (up + PoE-powered) and AC uplink operational, and enforces
/// AP radio and wireless client disconnection when PoE or SSIDs are disabled.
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
            let adopted = if let Some(ctrl_ip) = ap.controller_ip {
                ac_ips
                    .iter()
                    .filter(|(_, ip)| *ip == ctrl_ip)
                    .map(|(id, _)| *id)
                    .find(|&ac_id| can_ap_reach_ac(topo, dev.id, ac_id, ctrl_ip))
            } else {
                ap.adopted_by.filter(|&ac_id| {
                    ap_uplink_powered_and_up(topo, dev.id) && ac_uplink_up(topo, ac_id)
                })
            };
            Some((dev.id, adopted))
        })
        .collect();

    for (ap_id, adopted) in ap_targets {
        if let Some(ap) = topo.devices.get_mut(&ap_id).and_then(|d| d.ap.as_mut()) {
            ap.adopted_by = adopted;
        }
    }

    enforce_wireless_runtime_state(topo);
}
