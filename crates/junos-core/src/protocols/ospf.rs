use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};
use std::net::Ipv4Addr;

use crate::junos::config_tree::ConfigNode;
use crate::model::{Device, DeviceId, Ipv4Cidr, RouteNextHop, Topology};
use crate::protocols::firewall_policy::evaluate_export_policy;
use crate::protocols::types::{DynamicRoute, OspfNeighbor, RoutingProtocol};

fn first_active_key(node: &ConfigNode) -> Option<&String> {
    node.children
        .iter()
        .find(|(_, c)| c.active)
        .map(|(k, _)| k)
}

struct OspfDeviceCfg {
    router_id: Ipv4Addr,
    /// area -> [(if_name, passive, cost)]
    areas: BTreeMap<String, Vec<(String, bool, u32)>>,
    export_policies: Vec<String>,
}

fn parse_ospf_cfg(dev: &Device, vrf: Option<&str>) -> Option<OspfDeviceCfg> {
    let junos = dev.junos.as_ref()?;
    let scope_node = if let Some(vrf_name) = vrf {
        junos
            .active
            .get_path(&["routing-instances".into(), vrf_name.into()])
            .filter(|n| n.active)?
    } else {
        &junos.active
    };

    let ospf_node = scope_node
        .get_path(&["protocols".into(), "ospf".into()])
        .filter(|n| n.active)?;
    if ospf_node.children.get("disable").is_some_and(|n| n.active) {
        return None;
    }

    let router_id = scope_node
        .get_path(&["routing-options".into(), "router-id".into()])
        .filter(|n| n.active)
        .and_then(first_active_key)
        .and_then(|s| s.parse::<Ipv4Addr>().ok())
        .or_else(|| {
            junos
                .active
                .get_path(&["routing-options".into(), "router-id".into()])
                .filter(|n| n.active)
                .and_then(first_active_key)
                .and_then(|s| s.parse::<Ipv4Addr>().ok())
        })
        .or_else(|| {
            dev.interfaces
                .get("lo0")
                .and_then(|i| i.ipv4.first())
                .map(|c| c.addr)
        })
        .or_else(|| dev.primary_l3_ips().first().map(|(_, c)| c.addr))
        .unwrap_or_else(|| Ipv4Addr::new(0, 0, 0, dev.id.0 as u8));

    let mut export_policies = Vec::new();
    if let Some(exp) = ospf_node.children.get("export").filter(|n| n.active) {
        for (pol, c) in &exp.children {
            if c.active {
                export_policies.push(pol.clone());
            }
        }
    }

    let mut areas = BTreeMap::new();
    if let Some(area_root) = ospf_node.children.get("area").filter(|n| n.active) {
        for (area_id, anode) in &area_root.children {
            if !anode.active {
                continue;
            }
            let mut ifs = Vec::new();
            if let Some(if_root) = anode.children.get("interface").filter(|n| n.active) {
                for (if_name, inode) in &if_root.children {
                    if !inode.active || inode.children.get("disable").is_some_and(|n| n.active) {
                        continue;
                    }
                    let phys = if if_name.starts_with("irb.") || if_name.starts_with("vlan.") {
                        if_name.clone()
                    } else {
                        if_name.split('.').next().unwrap_or(if_name.as_str()).to_string()
                    };
                    let passive = inode.children.get("passive").is_some_and(|n| n.active);
                    let cost = inode
                        .children
                        .get("metric")
                        .filter(|n| n.active)
                        .and_then(first_active_key)
                        .and_then(|s| s.parse::<u32>().ok())
                        .unwrap_or(1);
                    ifs.push((phys, passive, cost));
                }
            }
            areas.insert(area_id.clone(), ifs);
        }
    }
    if areas.is_empty() {
        return None;
    }
    Some(OspfDeviceCfg {
        router_id,
        areas,
        export_policies,
    })
}

type OspfEdge = (String, DeviceId, Ipv4Addr, String, u32);

pub fn recompute_ospf(topo: &mut Topology) {
    recompute_ospf_scope(topo, None);

    let vrf_names: BTreeSet<String> = topo
        .devices
        .values()
        .flat_map(|d| d.routing_instances.keys().cloned())
        .collect();
    for vrf in vrf_names {
        recompute_ospf_scope(topo, Some(&vrf));
    }
}

fn recompute_ospf_scope(topo: &mut Topology, vrf: Option<&str>) {
    let cfgs: BTreeMap<DeviceId, OspfDeviceCfg> = topo
        .devices
        .iter()
        .filter_map(|(&id, dev)| parse_ospf_cfg(dev, vrf).map(|c| (id, c)))
        .collect();

    if cfgs.is_empty() {
        return;
    }

    let mut adj: BTreeMap<DeviceId, Vec<OspfEdge>> = BTreeMap::new();
    let mut neigh_map: BTreeMap<DeviceId, Vec<OspfNeighbor>> = BTreeMap::new();

    for (&uid, ucfg) in &cfgs {
        let udev = &topo.devices[&uid];
        for (area, ifs) in &ucfg.areas {
            for (local_if, passive, cost) in ifs {
                if *passive {
                    continue;
                }
                let Some(uiface) = udev.interfaces.get(local_if) else {
                    continue;
                };
                if !uiface.is_up() {
                    continue;
                }
                if uiface.routing_instance.as_deref() != vrf {
                    continue;
                }
                let peers = discover_l2_peers_v4(topo, uid, local_if);
                for (vid, v_if, peer_ip) in peers {
                    let Some(vcfg) = cfgs.get(&vid) else {
                        continue;
                    };
                    if topo.devices[&vid]
                        .interfaces
                        .get(&v_if)
                        .and_then(|i| i.routing_instance.as_deref())
                        != vrf
                    {
                        continue;
                    }
                    let v_matches = vcfg
                        .areas
                        .get(area)
                        .is_some_and(|vifs| vifs.iter().any(|(vif, vp, _)| !vp && vif == &v_if));
                    if !v_matches {
                        continue;
                    }
                    adj.entry(uid).or_default().push((
                        local_if.clone(),
                        vid,
                        peer_ip,
                        area.clone(),
                        *cost,
                    ));
                    neigh_map.entry(uid).or_default().push(OspfNeighbor {
                        interface: local_if.clone(),
                        neighbor_id: vcfg.router_id,
                        neighbor_ip: peer_ip,
                        area: area.clone(),
                        state: "Full".into(),
                    });
                }
            }
        }
    }

    for &root in cfgs.keys() {
        let mut dist: BTreeMap<DeviceId, u32> = BTreeMap::new();
        let mut first_hop: BTreeMap<DeviceId, (String, Ipv4Addr)> = BTreeMap::new();
        let mut heap: BinaryHeap<(Reverse<u32>, u64)> = BinaryHeap::new();

        dist.insert(root, 0);
        heap.push((Reverse(0), root.0));

        while let Some((Reverse(d), uid_raw)) = heap.pop() {
            let uid = DeviceId(uid_raw);
            if d > dist.get(&uid).copied().unwrap_or(u32::MAX) {
                continue;
            }
            if let Some(edges) = adj.get(&uid) {
                for (u_if, vid, peer_ip, _, cost) in edges {
                    let nd = d + *cost;
                    if nd < dist.get(vid).copied().unwrap_or(u32::MAX) {
                        dist.insert(*vid, nd);
                        let fh = if uid == root {
                            (u_if.clone(), *peer_ip)
                        } else {
                            first_hop[&uid].clone()
                        };
                        first_hop.insert(*vid, fh);
                        heap.push((Reverse(nd), vid.0));
                    }
                }
            }
        }

        let Some(root_dev) = topo.devices.get(&root) else {
            continue;
        };
        let local_nets: Vec<Ipv4Cidr> = root_dev
            .interfaces
            .values()
            .filter(|i| i.is_up() && i.routing_instance.as_deref() == vrf)
            .flat_map(|i| i.ipv4.iter().map(|c| c.network_cidr()))
            .collect();

        let mut routes: BTreeMap<Ipv4Cidr, DynamicRoute> = BTreeMap::new();
        for (&dest_id, &total_cost) in &dist {
            if dest_id == root {
                continue;
            }
            let Some((egress_if, next_hop_ip)) = first_hop.get(&dest_id) else {
                continue;
            };
            let dest_dev = &topo.devices[&dest_id];
            let dest_cfg = &cfgs[&dest_id];
            for (ifn, iface) in &dest_dev.interfaces {
                if !iface.is_up() || iface.routing_instance.as_deref() != vrf {
                    continue;
                }
                let phys = if ifn.starts_with("irb.") || ifn.starts_with("vlan.") {
                    ifn.as_str()
                } else {
                    ifn.split('.').next().unwrap_or(ifn.as_str())
                };
                let iface_cost = dest_cfg.areas.values().find_map(|ifs| {
                    ifs.iter().find_map(|(oi, _, c)| (oi == phys).then_some(*c))
                });
                let Some(_stub_cost) = iface_cost else {
                    continue;
                };
                for cidr in &iface.ipv4 {
                    let net = cidr.network_cidr();
                    if local_nets.contains(&net) {
                        continue;
                    }
                    let metric = total_cost;
                    let replace = routes.get(&net).is_none_or(|cur| metric < cur.metric);
                    if replace {
                        routes.insert(
                            net,
                            DynamicRoute {
                                protocol: RoutingProtocol::Ospf,
                                prefix: net,
                                next_hop_ip: *next_hop_ip,
                                egress_if: egress_if.clone(),
                                preference: 10,
                                metric,
                                vrf: vrf.map(String::from),
                                mpls_push_labels: Vec::new(),
                                as_path: Vec::new(),
                                local_pref: 100,
                                med: 0,
                            },
                        );
                    }
                }
            }

            // OSPF External routes from `protocols ospf export <policy>` on dest_dev
            if !dest_cfg.export_policies.is_empty() {
                for sr in &dest_dev.static_routes {
                    let RouteNextHop::Ip(_) = sr.next_hop else {
                        continue;
                    };
                    if local_nets.contains(&sr.prefix) {
                        continue;
                    }
                    for pol in &dest_cfg.export_policies {
                        let ev = evaluate_export_policy(
                            &dest_dev.policy_options,
                            pol,
                            sr.prefix,
                            Some(RoutingProtocol::Static),
                        );
                        if ev.accepted {
                            let metric = ev.metric.unwrap_or(total_cost + 1);
                            routes.entry(sr.prefix).or_insert(DynamicRoute {
                                protocol: RoutingProtocol::Ospf,
                                prefix: sr.prefix,
                                next_hop_ip: *next_hop_ip,
                                egress_if: egress_if.clone(),
                                preference: 150,
                                metric,
                                vrf: vrf.map(String::from),
                                mpls_push_labels: Vec::new(),
                                as_path: Vec::new(),
                                local_pref: 100,
                                med: 0,
                            });
                            break;
                        }
                    }
                }
            }
        }

        if let Some(mdev) = topo.devices.get_mut(&root) {
            mdev.dynamic_routes.extend(routes.into_values());
            if vrf.is_none() {
                mdev.ospf_neighbors = neigh_map.remove(&root).unwrap_or_default();
            } else {
                mdev.ospf_neighbors
                    .extend(neigh_map.remove(&root).unwrap_or_default());
            }
        }
    }
}

/// Discovers L3 peers reachable across a point-to-point link OR across up L2 switches.
pub fn discover_l2_peers_v4(
    topo: &Topology,
    src_dev: DeviceId,
    src_if: &str,
) -> Vec<(DeviceId, String, Ipv4Addr)> {
    let mut out = Vec::new();
    let mut visited = BTreeSet::new();
    let mut q = std::collections::VecDeque::new();

    if let Some((_, pid, pif)) = topo.peer_of(src_dev, src_if) {
        q.push_back((pid, pif));
    }
    while let Some((did, ifn)) = q.pop_front() {
        if !visited.insert((did, ifn.clone())) {
            continue;
        }
        let Some(dev) = topo.devices.get(&did) else {
            continue;
        };
        if dev.kind.is_switch()
            && dev
                .interfaces
                .get(&ifn)
                .is_some_and(|i| !matches!(i.port_mode, crate::model::SwitchPortMode::Routed))
        {
            for cand in dev.interfaces.values() {
                if !cand.is_logical && cand.name != ifn && cand.is_up() {
                    if let Some((_, nd, nif)) = topo.peer_of(did, &cand.name) {
                        q.push_back((nd, nif));
                    }
                }
            }
            for svi in dev.interfaces.values().filter(|i| {
                i.is_logical && (i.name.starts_with("irb.") || i.name.starts_with("vlan.")) && i.is_up()
            }) {
                if let Some(cidr) = svi.ipv4.first() {
                    out.push((did, svi.name.clone(), cidr.addr));
                }
            }
        } else if let Some(iface) = dev.interfaces.get(&ifn) {
            if iface.is_up() {
                if let Some(cidr) = iface.ipv4.first() {
                    out.push((did, ifn, cidr.addr));
                }
            }
        }
    }
    out
}
