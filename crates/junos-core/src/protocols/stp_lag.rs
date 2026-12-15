use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::model::{Device, DeviceId, SwitchPortMode, Topology};
use crate::protocols::types::{LldpNeighbor, StpPortState, StpRole, StpState};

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

fn stp_enabled_and_bridge_id(dev: &Device) -> (bool, u32, String) {
    let base_mac = dev
        .interfaces
        .values()
        .next()
        .map(|i| i.mac.to_string().replace(':', ""))
        .unwrap_or_else(|| format!("{:012x}", dev.id.0));

    let mut enabled = true;
    let mut prio = 32768u32;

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
                        .and_then(|n| n.children.keys().next())
                    {
                        let normalized = p.replace('k', "000");
                        if let Ok(v) = normalized.parse::<u32>() {
                            prio = v;
                        }
                    }
                    break;
                }
            }
        }
    }

    let bridge_id = format!("{prio}.{base_mac}");
    (enabled, prio, bridge_id)
}

#[derive(Clone)]
struct BridgeInfo {
    id: DeviceId,
    prio: u32,
    bridge_id: String,
}

/// Logical switch-to-switch edges deduplicated by LAG (`aeX`) when grouped.
fn switch_adjacencies(topo: &Topology, enabled_set: &BTreeSet<DeviceId>) -> BTreeMap<DeviceId, Vec<(String, DeviceId, String)>> {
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
            if matches!(iface.port_mode, SwitchPortMode::Routed) && !dev.lag_members.contains_key(&iface.name) {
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
            // Collapse multiple physical links in same LAG bundle into one STP adjacency
            if !seen_peers.insert((peer_id, local_logical.clone())) {
                continue;
            }
            let peer_logical = topo.devices[&peer_id]
                .lag_members
                .get(&peer_if)
                .cloned()
                .unwrap_or(peer_if);
            adj.entry(did).or_default().push((local_logical, peer_id, peer_logical));
        }
    }
    adj
}

pub fn recompute_stp(topo: &mut Topology) {
    let mut bridges: BTreeMap<DeviceId, BridgeInfo> = BTreeMap::new();
    let mut enabled_set = BTreeSet::new();
    for (&did, dev) in &topo.devices {
        if !dev.kind.is_switch() {
            continue;
        }
        let (enabled, prio, bridge_id) = stp_enabled_and_bridge_id(dev);
        if enabled {
            enabled_set.insert(did);
            bridges.insert(
                did,
                BridgeInfo {
                    id: did,
                    prio,
                    bridge_id,
                },
            );
        }
    }
    if enabled_set.is_empty() {
        return;
    }

    let adj = switch_adjacencies(topo, &enabled_set);

    // Find connected components of STP switches; elect root per component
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

        // Elect lowest (prio, bridge_id, id) as Root Bridge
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

        // BFS from root_id (uniform 20000 port cost per hop) to find root cost & root port
        let mut root_cost: BTreeMap<DeviceId, u32> = BTreeMap::new();
        let mut root_port: BTreeMap<DeviceId, String> = BTreeMap::new();
        let mut parent_bridge: BTreeMap<DeviceId, DeviceId> = BTreeMap::new();
        root_cost.insert(root_id, 0);

        let mut bfs = VecDeque::from([root_id]);
        while let Some(u) = bfs.pop_front() {
            let u_cost = root_cost[&u];
            if let Some(edges) = adj.get(&u) {
                for (u_if, v, v_if) in edges {
                    let cand_cost = u_cost + 20_000;
                    let better = match root_cost.get(v) {
                        None => true,
                        Some(&cur) if cand_cost < cur => true,
                        Some(&cur) if cand_cost == cur => {
                            let cur_p = parent_bridge[v];
                            (bridges[&u].prio, &bridges[&u].bridge_id, u_if)
                                < (bridges[&cur_p].prio, &bridges[&cur_p].bridge_id, &root_port[v])
                        }
                        _ => false,
                    };
                    if better {
                        root_cost.insert(*v, cand_cost);
                        root_port.insert(*v, v_if.clone());
                        parent_bridge.insert(*v, u);
                        bfs.push_back(*v);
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
                {
                    continue;
                }

                let logical_if = dev
                    .lag_members
                    .get(&iface.name)
                    .cloned()
                    .unwrap_or_else(|| iface.name.clone());

                let Some((_, peer_id, peer_if)) = topo.peer_of(u, &iface.name) else {
                    continue;
                };
                if !enabled_set.contains(&peer_id) {
                    // Edge / host / router link -> Designated Forwarding
                    port_states.insert(
                        iface.name.clone(),
                        StpPortState {
                            role: StpRole::Designated,
                            state: StpState::Forwarding,
                            cost: 20_000,
                            root_id: root_bridge_str.clone(),
                            designated_bridge_id: my_bridge.clone(),
                        },
                    );
                    continue;
                }

                // Switch-to-switch port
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
                            cost: 20_000,
                            root_id: root_bridge_str.clone(),
                            designated_bridge_id: p_bridge,
                        },
                    );
                    continue;
                }

                // Compare my (my_cost, prio, bridge_id, logical_if) vs peer to elect Designated vs Alternate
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
                            cost: 20_000,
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
                            cost: 20_000,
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
