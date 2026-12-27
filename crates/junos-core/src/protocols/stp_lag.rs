use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, VecDeque};

use crate::junos::config_tree::ConfigNode;
use crate::model::{Device, DeviceId, SwitchPortMode, Topology};
use crate::protocols::expanded_active;
use crate::protocols::types::{LldpNeighbor, StpPortState, StpRole, StpState};

fn first_active_key(node: &ConfigNode) -> Option<&String> {
    node.children
        .iter()
        .find(|(_, c)| c.active)
        .map(|(k, _)| k)
}

pub fn parse_bridge_priority(raw: &str) -> Option<u32> {
    let trimmed = raw.trim();
    if let Some(num_s) = trimmed.strip_suffix('k').or_else(|| trimmed.strip_suffix('K')) {
        num_s.parse::<u32>().ok().map(|n| n * 1024)
    } else {
        trimmed.parse::<u32>().ok()
    }
}

/// Composite key format used in `Device.stp_ports` for per-VLAN VSTP port states.
pub fn vstp_port_key(vlan_id: u16, if_name: &str) -> String {
    format!("vlan:{vlan_id}:{if_name}")
}

/// Looks up the effective STP port state for `if_name` on `dev`, checking per-VLAN
/// VSTP state first when `vlan_id` is provided, and falling back to single-instance
/// RSTP/MSTP state (and parent LAG `aeX` if `if_name` is a member).
pub fn stp_port_state_for_vlan<'a>(
    dev: &'a Device,
    if_name: &str,
    vlan_id: Option<u16>,
) -> Option<&'a StpPortState> {
    if let Some(vid) = vlan_id {
        let vk = vstp_port_key(vid, if_name);
        if let Some(st) = dev.stp_ports.get(&vk) {
            return Some(st);
        }
        if let Some(ae) = dev.lag_members.get(if_name) {
            let aek = vstp_port_key(vid, ae);
            if let Some(st) = dev.stp_ports.get(&aek) {
                return Some(st);
            }
        }
    }
    dev.stp_ports.get(if_name).or_else(|| {
        dev.lag_members
            .get(if_name)
            .and_then(|ae| dev.stp_ports.get(ae))
    })
}

/// Returns true iff STP/VSTP is blocking `if_name` (for `vlan_id` when specified).
pub fn is_stp_blocking_for_vlan(dev: &Device, if_name: &str, vlan_id: Option<u16>) -> bool {
    stp_port_state_for_vlan(dev, if_name, vlan_id)
        .is_some_and(|s| s.state == StpState::Blocking)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LacpMode {
    Static,
    Active,
    Passive,
}

#[derive(Debug, Clone)]
struct AeLagConfig {
    mode: LacpMode,
    minimum_links: usize,
    force_up_ifs: BTreeSet<String>,
}

fn parse_ae_lag_configs(dev: &Device) -> BTreeMap<String, AeLagConfig> {
    let mut out: BTreeMap<String, AeLagConfig> = BTreeMap::new();
    let Some(active) = expanded_active(dev) else {
        return out;
    };

    let mut force_up_all: BTreeSet<String> = BTreeSet::new();
    if let Some(lacp_ifs) = active
        .get_path(&["protocols".into(), "lacp".into(), "interface".into()])
        .filter(|n| n.active)
    {
        for (ifn, inode) in &lacp_ifs.children {
            if inode.active && inode.children.get("force-up").is_some_and(|n| n.active) {
                force_up_all.insert(crate::protocols::security::normalize_protocol_if_name(ifn));
            }
        }
    }

    if let Some(ifs) = active.children.get("interfaces").filter(|n| n.active) {
        for (if_name, if_node) in &ifs.children {
            if !if_node.active || !if_name.starts_with("ae") || if_name.contains('.') {
                continue;
            }
            let mut mode = LacpMode::Static;
            let mut minimum_links = 1usize;
            if let Some(aeo) = if_node
                .children
                .get("aggregated-ether-options")
                .filter(|n| n.active)
            {
                if let Some(ml) = aeo
                    .children
                    .get("minimum-links")
                    .filter(|n| n.active)
                    .and_then(first_active_key)
                    .and_then(|s| s.parse::<usize>().ok())
                {
                    minimum_links = ml.max(1);
                }
                if let Some(lacp) = aeo.children.get("lacp").filter(|n| n.active) {
                    if lacp.children.get("active").is_some_and(|n| n.active) {
                        mode = LacpMode::Active;
                    } else if lacp.children.get("passive").is_some_and(|n| n.active) {
                        mode = LacpMode::Passive;
                    }
                }
            }
            out.insert(
                if_name.clone(),
                AeLagConfig {
                    mode,
                    minimum_links,
                    force_up_ifs: force_up_all.clone(),
                },
            );
        }
    }
    out
}

pub fn recompute_lags(topo: &mut Topology) {
    let lag_cfgs: BTreeMap<DeviceId, BTreeMap<String, AeLagConfig>> = topo
        .devices
        .iter()
        .map(|(&did, dev)| (did, parse_ae_lag_configs(dev)))
        .collect();

    let updates: Vec<(DeviceId, Vec<(String, bool)>)> = topo
        .devices
        .iter()
        .map(|(&did, dev)| {
            let dev_ae_cfgs = &lag_cfgs[&did];
            let mut ae_active_counts: BTreeMap<String, usize> = BTreeMap::new();
            for (phys_if, ae_name) in &dev.lag_members {
                let member_phys_up = dev.interfaces.get(phys_if).is_some_and(|i| i.is_up());
                if !member_phys_up {
                    continue;
                }
                let local_cfg = dev_ae_cfgs.get(ae_name);
                let local_mode = local_cfg.map(|c| c.mode).unwrap_or(LacpMode::Static);
                let force_up = local_cfg.is_some_and(|c| {
                    c.force_up_ifs.contains(phys_if)
                        || c.force_up_ifs.contains(ae_name)
                        || c.force_up_ifs.contains("all")
                });
                let negotiated = match local_mode {
                    LacpMode::Static => true,
                    LacpMode::Active | LacpMode::Passive => {
                        if force_up {
                            true
                        } else if let Some((_, peer_id, peer_if)) = topo.peer_of(did, phys_if) {
                            let peer_dev = &topo.devices[&peer_id];
                            let peer_phys_up =
                                peer_dev.interfaces.get(&peer_if).is_some_and(|i| i.is_up());
                            let peer_ae_admin_up = peer_dev
                                .lag_members
                                .get(&peer_if)
                                .and_then(|pae| peer_dev.interfaces.get(pae))
                                .is_some_and(|a| a.admin_up);
                            let peer_mode = peer_dev
                                .lag_members
                                .get(&peer_if)
                                .and_then(|pae| lag_cfgs.get(&peer_id)?.get(pae))
                                .map(|c| c.mode)
                                .unwrap_or(LacpMode::Static);
                            if !peer_phys_up || !peer_ae_admin_up {
                                false
                            } else {
                                match local_mode {
                                    LacpMode::Active => {
                                        matches!(peer_mode, LacpMode::Active | LacpMode::Passive)
                                    }
                                    LacpMode::Passive => peer_mode == LacpMode::Active,
                                    LacpMode::Static => true,
                                }
                            }
                        } else {
                            false
                        }
                    }
                };
                if negotiated {
                    *ae_active_counts.entry(ae_name.clone()).or_insert(0) += 1;
                }
            }

            let base_up_map: BTreeMap<String, bool> = dev
                .interfaces
                .keys()
                .filter(|k| k.starts_with("ae") && !k.contains('.'))
                .map(|ae| {
                    let min_links = dev_ae_cfgs.get(ae).map(|c| c.minimum_links).unwrap_or(1);
                    let active_cnt = ae_active_counts.get(ae).copied().unwrap_or(0);
                    let up = active_cnt >= min_links
                        && dev.interfaces.get(ae).is_some_and(|i| i.admin_up);
                    (ae.clone(), up)
                })
                .collect();
            let mut list: Vec<(String, bool)> = base_up_map
                .iter()
                .map(|(k, &v)| (k.clone(), v))
                .collect();
            // Also propagate operational state to tagged LAG logical sub-interfaces (`aeX.Y`)
            for (if_name, iface) in &dev.interfaces {
                if if_name.starts_with("ae") && if_name.contains('.') {
                    let base = if_name.split('.').next().unwrap_or(if_name);
                    let parent_up = base_up_map.get(base).copied().unwrap_or(false);
                    list.push((if_name.clone(), parent_up && iface.admin_up));
                }
            }
            (did, list)
        })
        .collect();

    for (did, list) in updates {
        if let Some(dev) = topo.devices.get_mut(&did) {
            for (ae, up) in list {
                if let Some(iface) = dev.interfaces.get_mut(&ae) {
                    iface.link_up = up;
                }
            }
        }
    }
}

fn lldp_disabled_on_interface(dev: &Device, if_name: &str) -> bool {
    let Some(active) = expanded_active(dev) else {
        return false;
    };
    let Some(lldp) = active
        .get_path(&["protocols".into(), "lldp".into()])
        .filter(|n| n.active)
    else {
        return false;
    };
    if lldp.children.get("disable").is_some_and(|n| n.active) {
        return true;
    }
    let Some(if_root) = lldp.children.get("interface").filter(|n| n.active) else {
        return false;
    };
    let norm_target = crate::protocols::security::normalize_protocol_if_name(if_name);
    let mut explicit_seen = false;
    for (k, node) in &if_root.children {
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
        && if_root
            .children
            .get("all")
            .filter(|n| n.active)
            .is_some_and(|n| n.children.get("disable").is_some_and(|d| d.active))
    {
        return true;
    }
    false
}

pub fn sync_lldp_tables(topo: &mut Topology) {
    let mut snapshot: BTreeMap<DeviceId, BTreeMap<String, LldpNeighbor>> = BTreeMap::new();
    for (&did, dev) in &topo.devices {
        if !dev.kind.is_junos() {
            continue;
        }
        let lldp_disabled = expanded_active(dev)
            .and_then(|active| {
                active
                    .get_path(&["protocols".into(), "lldp".into(), "disable".into()])
                    .map(|n| n.active)
            })
            .unwrap_or(false);
        if lldp_disabled {
            snapshot.insert(did, BTreeMap::new());
            continue;
        }

        let mut neighs = BTreeMap::new();
        for iface in dev.interfaces.values().filter(|i| !i.is_logical && i.is_up()) {
            if lldp_disabled_on_interface(dev, &iface.name) {
                continue;
            }
            if let Some((_, peer_id, peer_if)) = topo.peer_of(did, &iface.name) {
                if let Some(peer) = topo.devices.get(&peer_id) {
                    if lldp_disabled_on_interface(peer, &peer_if) {
                        continue;
                    }
                    let peer_mac = peer
                        .interfaces
                        .get(&peer_if)
                        .or_else(|| peer.interfaces.values().next())
                        .map(|i| i.mac)
                        .unwrap_or(crate::model::MacAddr::ZERO);
                    neighs.insert(
                        iface.name.clone(),
                        LldpNeighbor {
                            local_if: iface.name.clone(),
                            chassis_mac: peer_mac,
                            port_id: peer_if,
                            system_name: peer.name.clone(),
                        },
                    );
                }
            }
        }
        snapshot.insert(did, neighs);
    }

    for (did, neighs) in snapshot {
        if let Some(dev) = topo.devices.get_mut(&did) {
            dev.lldp_neighbors = neighs;
        }
    }
}

#[derive(Clone)]
struct StpPortCfg {
    cost: Option<u32>,
    priority: u8,
    no_root_port: bool,
    disabled: bool,
}

impl Default for StpPortCfg {
    fn default() -> Self {
        Self {
            cost: None,
            priority: 128,
            no_root_port: false,
            disabled: false,
        }
    }
}

fn parse_stp_port_cfgs(node: &ConfigNode) -> BTreeMap<String, StpPortCfg> {
    let mut port_cfgs: BTreeMap<String, StpPortCfg> = BTreeMap::new();
    if let Some(ifs) = node.children.get("interface").filter(|n| n.active) {
        for (if_spec, inode) in &ifs.children {
            if !inode.active {
                continue;
            }
            let phys = if_spec.split('.').next().unwrap_or(if_spec).to_string();
            let cost = inode
                .children
                .get("cost")
                .filter(|n| n.active)
                .and_then(first_active_key)
                .and_then(|v| v.parse::<u32>().ok());
            let port_prio = inode
                .children
                .get("priority")
                .filter(|n| n.active)
                .and_then(first_active_key)
                .and_then(|v| v.parse::<u8>().ok())
                .unwrap_or(128);
            let no_root_port = inode.children.get("no-root-port").is_some_and(|n| n.active);
            let disabled = inode.children.get("disable").is_some_and(|n| n.active);
            port_cfgs.insert(
                phys,
                StpPortCfg {
                    cost,
                    priority: port_prio,
                    no_root_port,
                    disabled,
                },
            );
        }
    }
    port_cfgs
}

fn parse_stp_bridge_prio(node: &ConfigNode) -> Option<u32> {
    node.children
        .get("bridge-priority")
        .filter(|n| n.active)
        .and_then(first_active_key)
        .and_then(|p| parse_bridge_priority(p))
}

#[derive(Clone)]
struct VstpVlanCfg {
    disabled: bool,
    prio: Option<u32>,
    port_cfgs: BTreeMap<String, StpPortCfg>,
}

enum DeviceStpConfig {
    Disabled,
    Single {
        prio: u32,
        base_mac: String,
        port_cfgs: BTreeMap<String, StpPortCfg>,
    },
    Vstp {
        base_mac: String,
        all_vlan: Option<VstpVlanCfg>,
        per_vlan: BTreeMap<u16, VstpVlanCfg>,
    },
}

fn resolve_vlan_spec(dev: &Device, spec: &str) -> Option<u16> {
    if let Ok(vid) = spec.parse::<u16>() {
        return Some(vid);
    }
    dev.vlans
        .values()
        .find(|v| v.name == spec)
        .map(|v| v.vlan_id)
}

fn parse_device_stp_config(dev: &Device) -> DeviceStpConfig {
    let base_mac = dev
        .interfaces
        .values()
        .next()
        .map(|i| i.mac.to_string().replace(':', ""))
        .unwrap_or_else(|| format!("{:012x}", dev.id.0));

    let Some(active) = expanded_active(dev) else {
        return DeviceStpConfig::Single {
            prio: 32768,
            base_mac,
            port_cfgs: BTreeMap::new(),
        };
    };
    let Some(pnode) = active.children.get("protocols").filter(|n| n.active) else {
        return DeviceStpConfig::Single {
            prio: 32768,
            base_mac,
            port_cfgs: BTreeMap::new(),
        };
    };

    let active_proto = |key: &str| -> Option<&ConfigNode> {
        pnode
            .children
            .get(key)
            .filter(|n| n.active && !n.children.get("disable").is_some_and(|d| d.active))
    };
    let any_disabled = ["rstp", "stp", "mstp", "vstp"].iter().any(|k| {
        pnode
            .children
            .get(*k)
            .filter(|n| n.active)
            .is_some_and(|n| n.children.get("disable").is_some_and(|d| d.active))
    });

    // Prefer explicitly enabled protocols: VSTP > MSTP > RSTP > STP.
    // Crucially, `rstp disable` NEVER suppresses active `mstp` or `vstp`!
    if let Some(vstp) = active_proto("vstp") {
        let top_ports = parse_stp_port_cfgs(vstp);
        let mut all_vlan: Option<VstpVlanCfg> = if top_ports.is_empty() {
            None
        } else {
            Some(VstpVlanCfg {
                disabled: false,
                prio: None,
                port_cfgs: top_ports.clone(),
            })
        };
        let mut per_vlan: BTreeMap<u16, VstpVlanCfg> = BTreeMap::new();
        if let Some(vroot) = vstp.children.get("vlan").filter(|n| n.active) {
            for (vspec, vnode) in &vroot.children {
                if !vnode.active {
                    continue;
                }
                let mut port_cfgs = top_ports.clone();
                for (k, v) in parse_stp_port_cfgs(vnode) {
                    port_cfgs.insert(k, v);
                }
                let cfg = VstpVlanCfg {
                    disabled: vnode.children.get("disable").is_some_and(|n| n.active),
                    prio: parse_stp_bridge_prio(vnode),
                    port_cfgs,
                };
                if vspec == "all" {
                    all_vlan = Some(cfg);
                } else if let Some(vid) = resolve_vlan_spec(dev, vspec) {
                    per_vlan.insert(vid, cfg);
                }
            }
        }
        return DeviceStpConfig::Vstp {
            base_mac,
            all_vlan,
            per_vlan,
        };
    }

    for key in ["mstp", "rstp", "stp"] {
        if let Some(s) = active_proto(key) {
            let mut prio = parse_stp_bridge_prio(s).unwrap_or(32768);
            if key == "mstp" && parse_stp_bridge_prio(s).is_none() {
                if let Some(msti) = s.children.get("msti").filter(|n| n.active) {
                    if let Some(mp) = msti
                        .children
                        .values()
                        .filter(|n| n.active)
                        .find_map(parse_stp_bridge_prio)
                    {
                        prio = mp;
                    }
                }
            }
            return DeviceStpConfig::Single {
                prio,
                base_mac,
                port_cfgs: parse_stp_port_cfgs(s),
            };
        }
    }

    if any_disabled {
        return DeviceStpConfig::Disabled;
    }

    DeviceStpConfig::Single {
        prio: 32768,
        base_mac,
        port_cfgs: BTreeMap::new(),
    }
}

#[derive(Clone)]
struct BridgeInfo {
    id: DeviceId,
    prio: u32,
    bridge_id: String,
    port_cfgs: BTreeMap<String, StpPortCfg>,
}

impl BridgeInfo {
    fn port_cfg_for(&self, dev: &Device, if_name: &str) -> StpPortCfg {
        let mut cfg = self
            .port_cfgs
            .get(if_name)
            .cloned()
            .or_else(|| {
                if if_name.starts_with("ae") {
                    dev.lag_members
                        .iter()
                        .filter(|(_, ae)| ae.as_str() == if_name)
                        .find_map(|(phys, _)| self.port_cfgs.get(phys).cloned())
                } else {
                    dev.lag_members
                        .get(if_name)
                        .and_then(|ae| self.port_cfgs.get(ae).cloned())
                }
            })
            .or_else(|| self.port_cfgs.get("all").cloned())
            .unwrap_or_default();
        if if_name.starts_with("ae") {
            let member_no_root = dev
                .lag_members
                .iter()
                .filter(|(_, ae)| ae.as_str() == if_name)
                .any(|(phys, _)| self.port_cfgs.get(phys).is_some_and(|c| c.no_root_port));
            if member_no_root {
                cfg.no_root_port = true;
            }
            let member_disabled = dev
                .lag_members
                .iter()
                .filter(|(_, ae)| ae.as_str() == if_name)
                .any(|(phys, _)| self.port_cfgs.get(phys).is_some_and(|c| c.disabled));
            if member_disabled {
                cfg.disabled = true;
            }
        } else if let Some(ae) = dev.lag_members.get(if_name) {
            if self.port_cfgs.get(ae).is_some_and(|c| c.no_root_port) {
                cfg.no_root_port = true;
            }
            if self.port_cfgs.get(ae).is_some_and(|c| c.disabled) {
                cfg.disabled = true;
            }
        }
        cfg
    }

    fn effective_cost(&self, dev: &Device, if_name: &str, cfg: &StpPortCfg) -> u32 {
        if let Some(c) = cfg.cost {
            return c;
        }
        let logical = dev
            .lag_members
            .get(if_name)
            .map(String::as_str)
            .unwrap_or(if_name);
        if logical.starts_with("ae") {
            let active_members = dev
                .lag_members
                .iter()
                .filter(|(phys, ae)| {
                    ae.as_str() == logical && dev.interfaces.get(*phys).is_some_and(|i| i.is_up())
                })
                .count()
                .max(1) as u32;
            (20_000 / active_members).max(1)
        } else {
            20_000
        }
    }
}

fn port_sort_key(if_name: &str) -> (String, Vec<u32>) {
    let prefix: String = if_name
        .chars()
        .take_while(|c| !c.is_ascii_digit())
        .collect();
    let nums: Vec<u32> = if_name
        .split(|c: char| !c.is_ascii_digit())
        .filter(|s| !s.is_empty())
        .filter_map(|s| s.parse::<u32>().ok())
        .collect();
    (prefix, nums)
}

fn effective_port_mode<'a>(dev: &'a Device, if_name: &str) -> Option<&'a SwitchPortMode> {
    if let Some(ae) = dev.lag_members.get(if_name) {
        dev.interfaces.get(ae).map(|a| &a.port_mode)
    } else {
        dev.interfaces.get(if_name).map(|i| &i.port_mode)
    }
}

fn port_carries_vlan(mode: &SwitchPortMode, vid: u16) -> bool {
    match mode {
        SwitchPortMode::Access { vlan_id } => *vlan_id == vid,
        SwitchPortMode::Trunk {
            allowed_vlans,
            native_vlan,
        } => allowed_vlans.contains(&vid) || *native_vlan == Some(vid),
        SwitchPortMode::Routed => false,
    }
}

fn is_l2_switched_port(dev: &Device, if_name: &str) -> bool {
    let Some(iface) = dev.interfaces.get(if_name) else {
        return false;
    };
    if iface.is_logical || !iface.is_up() {
        return false;
    }
    if let Some(ae) = dev.lag_members.get(if_name) {
        dev.interfaces
            .get(ae)
            .is_some_and(|a| a.is_up() && !matches!(a.port_mode, SwitchPortMode::Routed))
    } else {
        !matches!(iface.port_mode, SwitchPortMode::Routed)
    }
}

fn is_l2_switched_port_for_vlan(dev: &Device, if_name: &str, vlan_filter: Option<u16>) -> bool {
    if !is_l2_switched_port(dev, if_name) {
        return false;
    }
    let Some(vid) = vlan_filter else {
        return true;
    };
    effective_port_mode(dev, if_name).is_some_and(|m| port_carries_vlan(m, vid))
}

/// Logical switch-to-switch edges deduplicated by LAG (`aeX`) when grouped.
fn switch_adjacencies(
    topo: &Topology,
    bridges: &BTreeMap<DeviceId, BridgeInfo>,
    enabled_set: &BTreeSet<DeviceId>,
    vlan_filter: Option<u16>,
) -> BTreeMap<DeviceId, Vec<(String, DeviceId, String)>> {
    let mut adj: BTreeMap<DeviceId, Vec<(String, DeviceId, String)>> = BTreeMap::new();
    for &did in enabled_set {
        let Some(dev) = topo.devices.get(&did) else {
            continue;
        };
        let mut seen_peers: BTreeSet<(DeviceId, String)> = BTreeSet::new();
        for iface in dev.interfaces.values() {
            if !is_l2_switched_port_for_vlan(dev, &iface.name, vlan_filter) {
                continue;
            }
            if bridges[&did].port_cfg_for(dev, &iface.name).disabled {
                continue;
            }
            let Some((_, peer_id, peer_if)) = topo.peer_of(did, &iface.name) else {
                continue;
            };
            if !enabled_set.contains(&peer_id) {
                continue;
            }
            let Some(peer_dev) = topo.devices.get(&peer_id) else {
                continue;
            };
            if !is_l2_switched_port_for_vlan(peer_dev, &peer_if, vlan_filter) {
                continue;
            }
            if bridges[&peer_id].port_cfg_for(peer_dev, &peer_if).disabled {
                continue;
            }
            let local_logical = dev
                .lag_members
                .get(&iface.name)
                .cloned()
                .unwrap_or_else(|| iface.name.clone());
            if !seen_peers.insert((peer_id, local_logical.clone())) {
                continue;
            }
            let peer_logical = peer_dev
                .lag_members
                .get(&peer_if)
                .cloned()
                .unwrap_or(peer_if);
            adj.entry(did)
                .or_default()
                .push((local_logical, peer_id, peer_logical));
        }
    }
    adj
}

fn solve_stp_instance(
    topo: &Topology,
    bridges: &BTreeMap<DeviceId, BridgeInfo>,
    vlan_filter: Option<u16>,
) -> BTreeMap<DeviceId, BTreeMap<String, StpPortState>> {
    let enabled_set: BTreeSet<DeviceId> = bridges.keys().copied().collect();
    if enabled_set.is_empty() {
        return BTreeMap::new();
    }

    let adj = switch_adjacencies(topo, bridges, &enabled_set, vlan_filter);
    let mut visited = BTreeSet::new();
    let mut result_ports: BTreeMap<DeviceId, BTreeMap<String, StpPortState>> = BTreeMap::new();

    for &start in &enabled_set {
        if !visited.insert(start) {
            continue;
        }
        let mut comp = vec![start];
        let mut q = VecDeque::from([start]);
        while let Some(u) = q.pop_front() {
            if let Some(edges) = adj.get(&u) {
                for (_, v, _) in edges {
                    if visited.insert(*v) {
                        comp.push(*v);
                        q.push_back(*v);
                    }
                }
            }
        }

        let root_id = comp
            .iter()
            .copied()
            .min_by(|a, b| {
                let ba = &bridges[a];
                let bb = &bridges[b];
                ba.prio
                    .cmp(&bb.prio)
                    .then_with(|| ba.bridge_id.cmp(&bb.bridge_id))
                    .then_with(|| ba.id.0.cmp(&bb.id.0))
            })
            .unwrap_or(start);
        let root_bridge_str = bridges[&root_id].bridge_id.clone();

        // Weighted Dijkstra from root_id using receiving port's effective STP cost
        let mut root_cost: BTreeMap<DeviceId, u32> = BTreeMap::new();
        let mut root_port: BTreeMap<DeviceId, String> = BTreeMap::new();
        let mut parent_bridge: BTreeMap<DeviceId, DeviceId> = BTreeMap::new();
        let mut parent_port: BTreeMap<DeviceId, String> = BTreeMap::new();
        let mut heap: BinaryHeap<(Reverse<u32>, u64)> = BinaryHeap::new();
        root_cost.insert(root_id, 0);
        heap.push((Reverse(0), root_id.0));

        while let Some((Reverse(u_cost), u_raw)) = heap.pop() {
            let u = DeviceId(u_raw);
            if u_cost > root_cost.get(&u).copied().unwrap_or(u32::MAX) {
                continue;
            }
            if let Some(edges) = adj.get(&u) {
                for (u_if, v, v_if) in edges {
                    let v_dev = &topo.devices[v];
                    let v_cfg = bridges[v].port_cfg_for(v_dev, v_if);
                    if v_cfg.no_root_port || v_cfg.disabled {
                        continue;
                    }
                    let u_dev = &topo.devices[&u];
                    let u_cfg = bridges[&u].port_cfg_for(u_dev, u_if);
                    let v_cost = bridges[v].effective_cost(v_dev, v_if, &v_cfg);
                    let cand_cost = u_cost.saturating_add(v_cost);
                    let better = match root_cost.get(v) {
                        None => true,
                        Some(&cur) if cand_cost < cur => true,
                        Some(&cur) if cand_cost == cur => {
                            let cur_p = parent_bridge[v];
                            let cur_u_if = &parent_port[v];
                            let cur_u_cfg =
                                bridges[&cur_p].port_cfg_for(&topo.devices[&cur_p], cur_u_if);
                            (
                                bridges[&u].prio,
                                &bridges[&u].bridge_id,
                                u_cfg.priority,
                                port_sort_key(u_if),
                            ) < (
                                bridges[&cur_p].prio,
                                &bridges[&cur_p].bridge_id,
                                cur_u_cfg.priority,
                                port_sort_key(cur_u_if),
                            )
                        }
                        _ => false,
                    };
                    if better {
                        root_cost.insert(*v, cand_cost);
                        root_port.insert(*v, v_if.clone());
                        parent_bridge.insert(*v, u);
                        parent_port.insert(*v, u_if.clone());
                        heap.push((Reverse(cand_cost), v.0));
                    }
                }
            }
        }

        // Assign port roles & states on all switches in component (both physical ports AND LAG `aeX`)
        for &u in &comp {
            let Some(dev) = topo.devices.get(&u) else {
                continue;
            };
            // Fix `no-root-port` cost bug: a non-root switch with no allowed root path has
            // infinite cost (`u32::MAX`), NEVER `0` (which falsely equaled the Root Bridge!).
            let my_cost = if u == root_id {
                0
            } else {
                root_cost.get(&u).copied().unwrap_or(u32::MAX)
            };
            let my_bridge = bridges[&u].bridge_id.clone();
            let mut port_states = BTreeMap::new();

            for iface in dev.interfaces.values() {
                if !is_l2_switched_port_for_vlan(dev, &iface.name, vlan_filter) {
                    continue;
                }
                let my_port_cfg = bridges[&u].port_cfg_for(dev, &iface.name);
                if my_port_cfg.disabled {
                    continue;
                }

                let logical_if = dev
                    .lag_members
                    .get(&iface.name)
                    .cloned()
                    .unwrap_or_else(|| iface.name.clone());
                let port_cost = bridges[&u].effective_cost(dev, &iface.name, &my_port_cfg);

                let Some((_, peer_id, peer_if)) = topo.peer_of(u, &iface.name) else {
                    continue;
                };
                let peer_is_stp_l2 = enabled_set.contains(&peer_id)
                    && topo.devices.get(&peer_id).is_some_and(|pd| {
                        is_l2_switched_port_for_vlan(pd, &peer_if, vlan_filter)
                            && !bridges[&peer_id].port_cfg_for(pd, &peer_if).disabled
                    });

                let computed_state = if !peer_is_stp_l2 {
                    StpPortState {
                        role: StpRole::Designated,
                        state: StpState::Forwarding,
                        cost: port_cost,
                        root_id: root_bridge_str.clone(),
                        designated_bridge_id: my_bridge.clone(),
                    }
                } else if root_port.get(&u) == Some(&logical_if) {
                    let p_bridge = parent_bridge
                        .get(&u)
                        .map(|pid| bridges[pid].bridge_id.clone())
                        .unwrap_or_else(|| root_bridge_str.clone());
                    StpPortState {
                        role: StpRole::Root,
                        state: StpState::Forwarding,
                        cost: port_cost,
                        root_id: root_bridge_str.clone(),
                        designated_bridge_id: p_bridge,
                    }
                } else {
                    let peer_dev = &topo.devices[&peer_id];
                    let peer_cost = if peer_id == root_id {
                        0
                    } else {
                        root_cost.get(&peer_id).copied().unwrap_or(u32::MAX)
                    };
                    let peer_logical = peer_dev
                        .lag_members
                        .get(&peer_if)
                        .cloned()
                        .unwrap_or_else(|| peer_if.clone());
                    let peer_port_cfg = bridges[&peer_id].port_cfg_for(peer_dev, &peer_if);
                    let peer_is_root_port_towards_me =
                        root_port.get(&peer_id) == Some(&peer_logical)
                            && parent_bridge.get(&peer_id) == Some(&u)
                            && parent_port.get(&peer_id) == Some(&logical_if);

                    let i_am_designated = if peer_is_root_port_towards_me {
                        true
                    } else if my_port_cfg.no_root_port && peer_cost < my_cost {
                        // Superior BPDU received on `no-root-port` -> Root-Inconsistent / Blocking
                        false
                    } else {
                        (
                            my_cost,
                            bridges[&u].prio,
                            &my_bridge,
                            my_port_cfg.priority,
                            port_sort_key(&logical_if),
                        ) < (
                            peer_cost,
                            bridges[&peer_id].prio,
                            &bridges[&peer_id].bridge_id,
                            peer_port_cfg.priority,
                            port_sort_key(&peer_logical),
                        )
                    };

                    if i_am_designated {
                        StpPortState {
                            role: StpRole::Designated,
                            state: StpState::Forwarding,
                            cost: port_cost,
                            root_id: root_bridge_str.clone(),
                            designated_bridge_id: my_bridge.clone(),
                        }
                    } else {
                        StpPortState {
                            role: StpRole::Alternate,
                            state: StpState::Blocking,
                            cost: port_cost,
                            root_id: root_bridge_str.clone(),
                            designated_bridge_id: bridges[&peer_id].bridge_id.clone(),
                        }
                    }
                };

                port_states.insert(iface.name.clone(), computed_state.clone());
                // Also record LAG bundle (`aeX`) in `stp_ports` so `show spanning-tree interface`
                // and `show ethernet-switching interfaces` see real LAG role/state/cost!
                if logical_if != iface.name {
                    port_states.entry(logical_if).or_insert(computed_state);
                }
            }

            result_ports.insert(u, port_states);
        }
    }

    result_ports
}

fn collect_topology_vlans(
    topo: &Topology,
    dev_cfgs: &BTreeMap<DeviceId, DeviceStpConfig>,
) -> BTreeSet<u16> {
    let mut vids = BTreeSet::new();
    for (&did, cfg) in dev_cfgs {
        if let Some(dev) = topo.devices.get(&did) {
            for &vid in dev.vlans.keys() {
                vids.insert(vid);
            }
            for iface in dev.interfaces.values() {
                match &iface.port_mode {
                    SwitchPortMode::Access { vlan_id } => {
                        vids.insert(*vlan_id);
                    }
                    SwitchPortMode::Trunk {
                        allowed_vlans,
                        native_vlan,
                    } => {
                        for &v in allowed_vlans {
                            vids.insert(v);
                        }
                        if let Some(nv) = native_vlan {
                            vids.insert(*nv);
                        }
                    }
                    SwitchPortMode::Routed => {}
                }
            }
        }
        if let DeviceStpConfig::Vstp { per_vlan, .. } = cfg {
            for &vid in per_vlan.keys() {
                vids.insert(vid);
            }
        }
    }
    if vids.is_empty() {
        vids.insert(1);
    }
    vids
}

pub fn recompute_stp(topo: &mut Topology) {
    let mut dev_cfgs: BTreeMap<DeviceId, DeviceStpConfig> = BTreeMap::new();
    let mut any_vstp = false;

    for (&did, dev) in &topo.devices {
        if !dev.kind.supports_ethernet_switching() {
            continue;
        }
        // SRX devices default to routed L3 interfaces; only participate in STP when at least one port is L2-switched.
        if dev.kind == crate::model::DeviceKind::Srx
            && !dev.interfaces.keys().any(|k| is_l2_switched_port(dev, k))
        {
            continue;
        }
        let cfg = parse_device_stp_config(dev);
        if matches!(cfg, DeviceStpConfig::Vstp { .. }) {
            any_vstp = true;
        }
        if !matches!(cfg, DeviceStpConfig::Disabled) {
            dev_cfgs.insert(did, cfg);
        }
    }
    if dev_cfgs.is_empty() {
        return;
    }

    if !any_vstp {
        let mut bridges = BTreeMap::new();
        for (&did, cfg) in &dev_cfgs {
            if let DeviceStpConfig::Single {
                prio,
                base_mac,
                port_cfgs,
            } = cfg
            {
                bridges.insert(
                    did,
                    BridgeInfo {
                        id: did,
                        prio: *prio,
                        bridge_id: format!("{prio}.{base_mac}"),
                        port_cfgs: port_cfgs.clone(),
                    },
                );
            }
        }
        let result_ports = solve_stp_instance(topo, &bridges, None);
        for (did, states) in result_ports {
            if let Some(dev) = topo.devices.get_mut(&did) {
                dev.stp_ports = states;
            }
        }
        return;
    }

    // Real per-VLAN VSTP mode: run an independent STP election & SPF per VLAN!
    let all_vlans = collect_topology_vlans(topo, &dev_cfgs);
    let mut combined: BTreeMap<DeviceId, BTreeMap<String, StpPortState>> = BTreeMap::new();
    let mut per_if_vlan_states: BTreeMap<(DeviceId, String), Vec<(u16, StpPortState)>> =
        BTreeMap::new();

    for vid in all_vlans {
        let mut vlan_bridges: BTreeMap<DeviceId, BridgeInfo> = BTreeMap::new();
        for (&did, cfg) in &dev_cfgs {
            match cfg {
                DeviceStpConfig::Disabled => {}
                DeviceStpConfig::Single {
                    prio,
                    base_mac,
                    port_cfgs,
                } => {
                    vlan_bridges.insert(
                        did,
                        BridgeInfo {
                            id: did,
                            prio: *prio,
                            bridge_id: format!("{prio}.{base_mac}"),
                            port_cfgs: port_cfgs.clone(),
                        },
                    );
                }
                DeviceStpConfig::Vstp {
                    base_mac,
                    all_vlan,
                    per_vlan,
                } => {
                    let specific = per_vlan.get(&vid);
                    if specific.is_some_and(|c| c.disabled) {
                        continue;
                    }
                    if specific.is_none() && all_vlan.as_ref().is_some_and(|c| c.disabled) {
                        continue;
                    }
                    let prio = specific
                        .and_then(|c| c.prio)
                        .or_else(|| all_vlan.as_ref().and_then(|c| c.prio))
                        .unwrap_or(32768);
                    let mut merged_ports = all_vlan
                        .as_ref()
                        .map(|c| c.port_cfgs.clone())
                        .unwrap_or_default();
                    if let Some(sc) = specific {
                        for (k, v) in &sc.port_cfgs {
                            merged_ports.insert(k.clone(), v.clone());
                        }
                    }
                    vlan_bridges.insert(
                        did,
                        BridgeInfo {
                            id: did,
                            prio,
                            bridge_id: format!("{prio}.{base_mac}"),
                            port_cfgs: merged_ports,
                        },
                    );
                }
            }
        }

        let inst_ports = solve_stp_instance(topo, &vlan_bridges, Some(vid));
        for (did, states) in inst_ports {
            let entry = combined.entry(did).or_default();
            for (if_name, st) in states {
                entry.insert(vstp_port_key(vid, &if_name), st.clone());
                per_if_vlan_states
                    .entry((did, if_name))
                    .or_default()
                    .push((vid, st));
            }
        }
    }

    // Populate unprefixed interface summary entries so single-instance callers
    // (`show spanning-tree interface`, access-port checks) see accurate state:
    // - Blocking if EVERY carried VLAN blocks the port;
    // - Otherwise the forwarding state (preferring Root if any VLAN elects Root).
    for ((did, if_name), mut vstates) in per_if_vlan_states {
        vstates.sort_by_key(|(vid, _)| *vid);
        let summary = vstates
            .iter()
            .find(|(_, s)| s.role == StpRole::Root)
            .or_else(|| vstates.iter().find(|(_, s)| s.state == StpState::Forwarding))
            .or_else(|| vstates.first())
            .map(|(_, s)| s.clone());
        if let Some(st) = summary {
            combined.entry(did).or_default().insert(if_name, st);
        }
    }

    for (did, states) in combined {
        if let Some(dev) = topo.devices.get_mut(&did) {
            dev.stp_ports = states;
        }
    }
}
