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
            let list: Vec<(String, bool)> = dev
                .interfaces
                .keys()
                .filter(|k| k.starts_with("ae") && !k.contains('.'))
                .map(|ae| {
                    let up = ae_states.get(ae).copied().unwrap_or(false)
                        && dev.interfaces.get(ae).is_some_and(|i| i.admin_up);
                    (ae.clone(), up)
                })
                .collect();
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
            let iface_lldp_disabled = dev
                .junos
                .as_ref()
                .and_then(|j| {
                    j.active.get_path(&[
                        "protocols".into(),
                        "lldp".into(),
                        "interface".into(),
                        iface.name.clone(),
                        "disable".into(),
                    ])
                })
                .is_some_and(|n| n.active);
            if iface_lldp_disabled {
                continue;
            }
            if let Some((_, peer_id, peer_if)) = topo.peer_of(did, &iface.name) {
                if let Some(peer) = topo.devices.get(&peer_id) {
                    let peer_disabled = peer
                        .junos
                        .as_ref()
                        .and_then(|j| {
                            j.active.get_path(&[
                                "protocols".into(),
                                "lldp".into(),
                                "disable".into(),
                            ])
                        })
                        .is_some_and(|n| n.active);
                    if peer_disabled {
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
    fn port_cfg(&self, if_name: &str) -> StpPortCfg {
        self.port_cfgs
            .get(if_name)
            .or_else(|| self.port_cfgs.get("all"))
            .cloned()
            .unwrap_or_default()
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
            if iface.is_logical || !iface.is_up() {
                continue;
            }
            if matches!(iface.port_mode, SwitchPortMode::Routed)
                && !dev.lag_members.contains_key(&iface.name)
                || dev
                    .lag_members
                    .get(&iface.name)
                    .and_then(|ae| dev.interfaces.get(ae))
                    .is_some_and(|a| matches!(a.port_mode, SwitchPortMode::Routed))
            {
                continue;
            }
            let Some((_, peer_id, peer_if)) = topo.peer_of(did, &iface.name) else {
                continue;
            };
            if !enabled_set.contains(&peer_id) {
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
            let peer_logical = topo.devices[&peer_id]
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
                    let v_cfg = bridges[v].port_cfg(v_if);
                    if v_cfg.no_root_port {
                        continue;
                    }
                    let u_cfg = bridges[&u].port_cfg(u_if);
                    let cand_cost = u_cost.saturating_add(v_cfg.cost);
                    let better = match root_cost.get(v) {
                        None => true,
                        Some(&cur) if cand_cost < cur => true,
                        Some(&cur) if cand_cost == cur => {
                            let cur_p = parent_bridge[v];
                            let cur_u_if = &parent_port[v];
                            let cur_u_cfg = bridges[&cur_p].port_cfg(cur_u_if);
                            (bridges[&u].prio, &bridges[&u].bridge_id, u_cfg.priority, u_if)
                                < (
                                    bridges[&cur_p].prio,
                                    &bridges[&cur_p].bridge_id,
                                    cur_u_cfg.priority,
                                    cur_u_if,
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
                if !iface.is_up() {
                    continue;
                }
                if iface.is_logical && !iface.name.starts_with("ae") {
                    continue;
                }
                if matches!(iface.port_mode, SwitchPortMode::Routed)
                    && !dev.lag_members.contains_key(&iface.name)
                    || dev
                        .lag_members
                        .get(&iface.name)
                        .and_then(|ae| dev.interfaces.get(ae))
                        .is_some_and(|a| matches!(a.port_mode, SwitchPortMode::Routed))
                {
                    continue;
                }

                let logical_if = dev
                    .lag_members
                    .get(&iface.name)
                    .cloned()
                    .unwrap_or_else(|| iface.name.clone());
                let port_cost = bridges[&u]
                    .port_cfgs
                    .get(&iface.name)
                    .or_else(|| bridges[&u].port_cfgs.get(&logical_if))
                    .or_else(|| bridges[&u].port_cfgs.get("all"))
                    .map(|c| c.cost)
                    .unwrap_or(20_000);

                let Some((_, peer_id, peer_if)) = topo.peer_of(u, &iface.name) else {
                    continue;
                };
                if !enabled_set.contains(&peer_id) {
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

                let peer_cost = root_cost.get(&peer_id).copied().unwrap_or(u32::MAX);
                let peer_logical = topo.devices[&peer_id]
                    .lag_members
                    .get(&peer_if)
                    .cloned()
                    .unwrap_or(peer_if);
                let peer_is_root_port_towards_me = root_port.get(&peer_id) == Some(&peer_logical);

                let i_am_designated = if peer_is_root_port_towards_me {
                    true
                } else {
                    (my_cost, bridges[&u].prio, &my_bridge, &logical_if)
                        < (
                            peer_cost,
                            bridges[&peer_id].prio,
                            &bridges[&peer_id].bridge_id,
                            &peer_logical,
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
