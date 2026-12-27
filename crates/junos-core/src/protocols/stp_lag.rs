use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, VecDeque};

use crate::junos::config_tree::ConfigNode;
use crate::model::{Device, DeviceId, SwitchPortMode, Topology};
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

pub fn recompute_lags(topo: &mut Topology) {
    let updates: Vec<(DeviceId, Vec<(String, bool)>)> = topo
        .devices
        .iter()
        .map(|(&did, dev)| {
            let mut ae_states: BTreeMap<String, bool> = BTreeMap::new();
            for (phys_if, ae_name) in &dev.lag_members {
                let member_up = dev.interfaces.get(phys_if).is_some_and(|i| i.is_up());
                let entry = ae_states.entry(ae_name.clone()).or_insert(false);
                if member_up {
                    *entry = true;
                }
            }
            let base_up_map: BTreeMap<String, bool> = dev
                .interfaces
                .keys()
                .filter(|k| k.starts_with("ae") && !k.contains('.'))
                .map(|ae| {
                    let up = ae_states.get(ae).copied().unwrap_or(false)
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
                    let parent_up = base_up_map
                        .get(base)
                        .copied()
                        .unwrap_or_else(|| ae_states.get(base).copied().unwrap_or(false));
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
    let Some(j) = &dev.junos else {
        return false;
    };
    let Some(lldp) = j
        .active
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
        let lldp_disabled = dev
            .junos
            .as_ref()
            .and_then(|j| {
                j.active
                    .get_path(&["protocols".into(), "lldp".into(), "disable".into()])
            })
            .is_some_and(|n| n.active);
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
    cost: u32,
    priority: u8,
    no_root_port: bool,
}

impl Default for StpPortCfg {
    fn default() -> Self {
        Self {
            cost: 20_000,
            priority: 128,
            no_root_port: false,
        }
    }
}

fn stp_enabled_and_bridge_id(dev: &Device) -> (bool, u32, String, BTreeMap<String, StpPortCfg>) {
    let base_mac = dev
        .interfaces
        .values()
        .next()
        .map(|i| i.mac.to_string().replace(':', ""))
        .unwrap_or_else(|| format!("{:012x}", dev.id.0));

    let mut enabled = true;
    let mut prio = 32768u32;
    let mut port_cfgs: BTreeMap<String, StpPortCfg> = BTreeMap::new();

    if let Some(j) = &dev.junos {
        if let Some(pnode) = j.active.children.get("protocols").filter(|n| n.active) {
            for key in ["rstp", "stp", "mstp", "vstp"] {
                if let Some(s) = pnode.children.get(key).filter(|n| n.active) {
                    if s.children.get("disable").is_some_and(|n| n.active) {
                        enabled = false;
                    }
                    if let Some(p) = s
                        .children
                        .get("bridge-priority")
                        .filter(|n| n.active)
                        .and_then(first_active_key)
                    {
                        if let Some(v) = parse_bridge_priority(p) {
                            prio = v;
                        }
                    }
                    if let Some(ifs) = s.children.get("interface").filter(|n| n.active) {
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
                                .and_then(|v| v.parse::<u32>().ok())
                                .unwrap_or(20_000);
                            let port_prio = inode
                                .children
                                .get("priority")
                                .filter(|n| n.active)
                                .and_then(first_active_key)
                                .and_then(|v| v.parse::<u8>().ok())
                                .unwrap_or(128);
                            let no_root_port =
                                inode.children.get("no-root-port").is_some_and(|n| n.active);
                            port_cfgs.insert(
                                phys,
                                StpPortCfg {
                                    cost,
                                    priority: port_prio,
                                    no_root_port,
                                },
                            );
                        }
                    }
                    break;
                }
            }
        }
    }

    let bridge_id = format!("{prio}.{base_mac}");
    (enabled, prio, bridge_id, port_cfgs)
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
        } else if let Some(ae) = dev.lag_members.get(if_name) {
            if self.port_cfgs.get(ae).is_some_and(|c| c.no_root_port) {
                cfg.no_root_port = true;
            }
        }
        cfg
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
            .is_some_and(|a| !matches!(a.port_mode, SwitchPortMode::Routed))
    } else {
        !matches!(iface.port_mode, SwitchPortMode::Routed)
    }
}

/// Logical switch-to-switch edges deduplicated by LAG (`aeX`) when grouped.
fn switch_adjacencies(
    topo: &Topology,
    enabled_set: &BTreeSet<DeviceId>,
) -> BTreeMap<DeviceId, Vec<(String, DeviceId, String)>> {
    let mut adj: BTreeMap<DeviceId, Vec<(String, DeviceId, String)>> = BTreeMap::new();
    for &did in enabled_set {
        let Some(dev) = topo.devices.get(&did) else {
            continue;
        };
        let mut seen_peers: BTreeSet<(DeviceId, String)> = BTreeSet::new();
        for iface in dev.interfaces.values() {
            if !is_l2_switched_port(dev, &iface.name) {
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
            if !is_l2_switched_port(peer_dev, &peer_if) {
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

pub fn recompute_stp(topo: &mut Topology) {
    let mut bridges: BTreeMap<DeviceId, BridgeInfo> = BTreeMap::new();
    let mut enabled_set = BTreeSet::new();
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
        let (enabled, prio, bridge_id, port_cfgs) = stp_enabled_and_bridge_id(dev);
        if enabled {
            enabled_set.insert(did);
            bridges.insert(
                did,
                BridgeInfo {
                    id: did,
                    prio,
                    bridge_id,
                    port_cfgs,
                },
            );
        }
    }
    if enabled_set.is_empty() {
        return;
    }

    let adj = switch_adjacencies(topo, &enabled_set);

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

        // Weighted Dijkstra from root_id using receiving port's configured STP cost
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
                    let v_cfg = bridges[v].port_cfg_for(&topo.devices[v], v_if);
                    if v_cfg.no_root_port {
                        continue;
                    }
                    let u_cfg = bridges[&u].port_cfg_for(&topo.devices[&u], u_if);
                    let cand_cost = u_cost.saturating_add(v_cfg.cost);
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

        // Assign port roles & states on all switches in component
        for &u in &comp {
            let Some(dev) = topo.devices.get(&u) else {
                continue;
            };
            let my_cost = root_cost.get(&u).copied().unwrap_or(0);
            let my_bridge = bridges[&u].bridge_id.clone();
            let mut port_states = BTreeMap::new();

            for iface in dev.interfaces.values() {
                if !is_l2_switched_port(dev, &iface.name) {
                    continue;
                }

                let logical_if = dev
                    .lag_members
                    .get(&iface.name)
                    .cloned()
                    .unwrap_or_else(|| iface.name.clone());
                let my_port_cfg = bridges[&u].port_cfg_for(dev, &iface.name);
                let port_cost = my_port_cfg.cost;

                let Some((_, peer_id, peer_if)) = topo.peer_of(u, &iface.name) else {
                    continue;
                };
                let peer_is_stp_l2 = enabled_set.contains(&peer_id)
                    && topo
                        .devices
                        .get(&peer_id)
                        .is_some_and(|pd| is_l2_switched_port(pd, &peer_if));
                if !peer_is_stp_l2 {
                    port_states.insert(
                        iface.name.clone(),
                        StpPortState {
                            role: StpRole::Designated,
                            state: StpState::Forwarding,
                            cost: port_cost,
                            root_id: root_bridge_str.clone(),
                            designated_bridge_id: my_bridge.clone(),
                        },
                    );
                    continue;
                }

                if root_port.get(&u) == Some(&logical_if) {
                    let p_bridge = parent_bridge
                        .get(&u)
                        .map(|pid| bridges[pid].bridge_id.clone())
                        .unwrap_or_else(|| root_bridge_str.clone());
                    port_states.insert(
                        iface.name.clone(),
                        StpPortState {
                            role: StpRole::Root,
                            state: StpState::Forwarding,
                            cost: port_cost,
                            root_id: root_bridge_str.clone(),
                            designated_bridge_id: p_bridge,
                        },
                    );
                    continue;
                }

                let peer_dev = &topo.devices[&peer_id];
                let peer_cost = root_cost.get(&peer_id).copied().unwrap_or(u32::MAX);
                let peer_logical = peer_dev
                    .lag_members
                    .get(&peer_if)
                    .cloned()
                    .unwrap_or_else(|| peer_if.clone());
                let peer_port_cfg = bridges[&peer_id].port_cfg_for(peer_dev, &peer_if);
                let peer_is_root_port_towards_me = root_port.get(&peer_id) == Some(&peer_logical)
                    && parent_bridge.get(&peer_id) == Some(&u)
                    && parent_port.get(&peer_id) == Some(&logical_if);

                let i_am_designated = if peer_is_root_port_towards_me {
                    true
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
                    port_states.insert(
                        iface.name.clone(),
                        StpPortState {
                            role: StpRole::Designated,
                            state: StpState::Forwarding,
                            cost: port_cost,
                            root_id: root_bridge_str.clone(),
                            designated_bridge_id: my_bridge.clone(),
                        },
                    );
                } else {
                    port_states.insert(
                        iface.name.clone(),
                        StpPortState {
                            role: StpRole::Alternate,
                            state: StpState::Blocking,
                            cost: port_cost,
                            root_id: root_bridge_str.clone(),
                            designated_bridge_id: bridges[&peer_id].bridge_id.clone(),
                        },
                    );
                }
            }

            result_ports.insert(u, port_states);
        }
    }

    for (did, states) in result_ports {
        if let Some(dev) = topo.devices.get_mut(&did) {
            dev.stp_ports = states;
        }
    }
}
