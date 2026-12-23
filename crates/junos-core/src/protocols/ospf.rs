use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};
use std::net::Ipv4Addr;

use crate::junos::config_tree::ConfigNode;
use crate::model::{Device, DeviceId, Ipv4Cidr, RouteNextHop, StaticRoute, SwitchPortMode, Topology};
use crate::protocols::firewall_policy::evaluate_export_policy;
use crate::protocols::types::{DynamicRoute, OspfNeighbor, RoutingProtocol, StpState};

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
            let mut explicit_ifs: BTreeMap<String, (bool, u32)> = BTreeMap::new();
            let mut disabled_ifs: BTreeSet<String> = BTreeSet::new();
            let mut all_cfg: Option<(bool, u32)> = None;
            if let Some(if_root) = anode.children.get("interface").filter(|n| n.active) {
                for (if_name, inode) in &if_root.children {
                    if !inode.active {
                        continue;
                    }
                    if inode.children.get("disable").is_some_and(|n| n.active) {
                        if if_name != "all" {
                            disabled_ifs
                                .insert(crate::protocols::security::normalize_protocol_if_name(if_name));
                        }
                        continue;
                    }
                    let passive = inode.children.get("passive").is_some_and(|n| n.active);
                    let cost = inode
                        .children
                        .get("metric")
                        .filter(|n| n.active)
                        .and_then(first_active_key)
                        .and_then(|s| s.parse::<u32>().ok())
                        .unwrap_or(1);
                    if if_name == "all" {
                        all_cfg = Some((passive, cost));
                    } else {
                        let phys = crate::protocols::security::normalize_protocol_if_name(if_name);
                        explicit_ifs.insert(phys, (passive, cost));
                    }
                }
            }
            let mut ifs: Vec<(String, bool, u32)> = explicit_ifs
                .iter()
                .map(|(phys, &(passive, cost))| (phys.clone(), passive, cost))
                .collect();
            if let Some((all_passive, all_cost)) = all_cfg {
                let mut seen: BTreeSet<String> = explicit_ifs.keys().cloned().collect();
                for (ifn, iface) in &dev.interfaces {
                    if iface.routing_instance.as_deref() != vrf || iface.ipv4.is_empty() {
                        continue;
                    }
                    let phys = crate::protocols::security::normalize_protocol_if_name(ifn);
                    if !disabled_ifs.contains(&phys) && seen.insert(phys.clone()) {
                        ifs.push((phys, all_passive, all_cost));
                    }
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
                if !udev.security.allows_host_inbound_protocol(local_if, "ospf") {
                    continue;
                }
                let peers = discover_l2_peers_v4(topo, uid, local_if);
                for (vid, v_if, peer_ip) in peers {
                    let Some(vcfg) = cfgs.get(&vid) else {
                        continue;
                    };
                    if !topo.devices[&vid]
                        .security
                        .allows_host_inbound_protocol(&v_if, "ospf")
                    {
                        continue;
                    }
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
                let phys = crate::protocols::security::normalize_protocol_if_name(ifn);
                let iface_cost = dest_cfg.areas.values().find_map(|ifs| {
                    ifs.iter().find_map(|(oi, _, c)| (oi == &phys).then_some(*c))
                });
                let Some(stub_cost) = iface_cost else {
                    continue;
                };
                for cidr in &iface.ipv4 {
                    let net = cidr.network_cidr();
                    if local_nets.contains(&net) {
                        continue;
                    }
                    let metric = total_cost + stub_cost;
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
                                ecmp_next_hops: Vec::new(),
                            },
                        );
                    }
                }
            }

            // OSPF External routes from `protocols ospf export <policy>` on dest_dev
            if !dest_cfg.export_policies.is_empty() {
                let dest_statics: &[StaticRoute] = if let Some(vname) = vrf {
                    dest_dev
                        .routing_instances
                        .get(vname)
                        .map(|ri| ri.static_routes.as_slice())
                        .unwrap_or(&[])
                } else {
                    dest_dev.static_routes.as_slice()
                };
                for sr in dest_statics {
                    let (RouteNextHop::Ip(_) | RouteNextHop::Discard | RouteNextHop::Reject) =
                        sr.next_hop
                    else {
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
                                ecmp_next_hops: Vec::new(),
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

fn effective_l2_port_mode<'a>(dev: &'a Device, ifn: &str) -> Option<&'a SwitchPortMode> {
    if let Some(ae) = dev.lag_members.get(ifn) {
        if let Some(ae_if) = dev.interfaces.get(ae) {
            return Some(&ae_if.port_mode);
        }
    }
    dev.interfaces.get(ifn).map(|i| &i.port_mode)
}

fn l2_ingress_vlan(mode: &SwitchPortMode, tag: Option<u16>) -> Option<u16> {
    match mode {
        SwitchPortMode::Access { vlan_id } if tag.is_none() => Some(*vlan_id),
        SwitchPortMode::Trunk {
            allowed_vlans,
            native_vlan,
        } => {
            if let Some(vid) = tag {
                allowed_vlans.contains(&vid).then_some(vid)
            } else {
                *native_vlan
            }
        }
        _ => None,
    }
}

fn l2_egress_tag(mode: &SwitchPortMode, vid: u16) -> Option<Option<u16>> {
    match mode {
        SwitchPortMode::Access { vlan_id } if *vlan_id == vid => Some(None),
        SwitchPortMode::Trunk {
            allowed_vlans,
            native_vlan,
        } if allowed_vlans.contains(&vid) => {
            if *native_vlan == Some(vid) {
                Some(None)
            } else {
                Some(Some(vid))
            }
        }
        _ => None,
    }
}

/// Discovers L3 peers reachable across a point-to-point link OR across up L2 switches,
/// honoring VLAN Access/Trunk/Native isolation, STP blocking, L2 LAG bundles, and L3 SVIs.
pub fn discover_l2_peers_v4(
    topo: &Topology,
    src_dev: DeviceId,
    src_if: &str,
) -> Vec<(DeviceId, String, Ipv4Addr)> {
    let mut out = Vec::new();
    let mut visited: BTreeSet<(DeviceId, String, Option<u16>)> = BTreeSet::new();
    let mut seen_peers: BTreeSet<(DeviceId, String)> = BTreeSet::new();
    let mut q: std::collections::VecDeque<(DeviceId, String, Option<u16>)> =
        std::collections::VecDeque::new();

    let Some(sdev) = topo.devices.get(&src_dev) else {
        return out;
    };

    if src_if.starts_with("irb.") || src_if.starts_with("vlan.") {
        if let Some(svi_vid) = sdev.svi_vlan_id(src_if) {
            let mut seen_lags = BTreeSet::new();
            for cand in sdev.interfaces.values() {
                if cand.is_logical || !cand.is_up() {
                    continue;
                }
                if sdev
                    .stp_ports
                    .get(&cand.name)
                    .is_some_and(|s| s.state == StpState::Blocking)
                {
                    continue;
                }
                if let Some(ae) = sdev.lag_members.get(&cand.name) {
                    if !seen_lags.insert(ae.clone()) {
                        continue;
                    }
                }
                if let Some(mode) = effective_l2_port_mode(sdev, &cand.name) {
                    if let Some(out_tag) = l2_egress_tag(mode, svi_vid) {
                        if let Some((_, pid, pif)) = topo.peer_of(src_dev, &cand.name) {
                            q.push_back((pid, pif, out_tag));
                        }
                    }
                }
            }
        }
    } else if sdev.interfaces.get(src_if).is_some_and(|i| i.is_logical) && src_if.contains('.') && !src_if.starts_with("ae") {
        let base = src_if.split('.').next().unwrap_or(src_if);
        let tag = match sdev.interfaces.get(src_if).map(|i| &i.port_mode) {
            Some(SwitchPortMode::Access { vlan_id }) => Some(*vlan_id),
            _ => None,
        };
        if let Some((_, pid, pif)) = topo.peer_of(src_dev, base) {
            q.push_back((pid, pif, tag));
        }
    } else if let Some((_, pid, pif)) = topo.peer_of(src_dev, src_if) {
        q.push_back((pid, pif, None));
    } else if src_if.starts_with("ae") {
        for (phys, ae) in &sdev.lag_members {
            if ae == src_if && sdev.interfaces.get(phys).is_some_and(|i| i.is_up()) {
                if let Some((_, pid, pif)) = topo.peer_of(src_dev, phys) {
                    q.push_back((pid, pif, None));
                    break;
                }
            }
        }
    }

    while let Some((did, ifn, tag)) = q.pop_front() {
        if !visited.insert((did, ifn.clone(), tag)) {
            continue;
        }
        let Some(dev) = topo.devices.get(&did) else {
            continue;
        };
        if !dev.interfaces.get(&ifn).is_some_and(|i| i.is_up()) {
            continue;
        }
        let eff_mode = effective_l2_port_mode(dev, &ifn);
        if dev.kind.supports_ethernet_switching()
            && eff_mode.is_some_and(|m| !matches!(m, SwitchPortMode::Routed))
        {
            if dev
                .stp_ports
                .get(&ifn)
                .is_some_and(|s| s.state == StpState::Blocking)
            {
                continue;
            }
            let Some(vid) = eff_mode.and_then(|m| l2_ingress_vlan(m, tag)) else {
                continue;
            };
            let in_lag = dev.lag_members.get(&ifn).cloned();
            let mut seen_lags = BTreeSet::new();
            for cand in dev.interfaces.values() {
                if cand.is_logical || cand.name == ifn || !cand.is_up() {
                    continue;
                }
                if dev
                    .stp_ports
                    .get(&cand.name)
                    .is_some_and(|s| s.state == StpState::Blocking)
                {
                    continue;
                }
                if let Some(ae) = dev.lag_members.get(&cand.name) {
                    if in_lag.as_ref() == Some(ae) || !seen_lags.insert(ae.clone()) {
                        continue;
                    }
                }
                if let Some(cmode) = effective_l2_port_mode(dev, &cand.name) {
                    if let Some(out_tag) = l2_egress_tag(cmode, vid) {
                        if let Some((_, nd, nif)) = topo.peer_of(did, &cand.name) {
                            q.push_back((nd, nif, out_tag));
                        }
                    }
                }
            }
            for svi in dev.interfaces.values().filter(|i| {
                i.is_logical && (i.name.starts_with("irb.") || i.name.starts_with("vlan.")) && i.is_up()
            }) {
                if dev.svi_vlan_id(&svi.name) == Some(vid) {
                    if let Some(cidr) = svi.ipv4.first() {
                        if seen_peers.insert((did, svi.name.clone())) {
                            out.push((did, svi.name.clone(), cidr.addr));
                        }
                    }
                }
            }
        } else {
            // L3 endpoint (Router, PC, L3Switch routed port/ae, or tagged sub-interface)
            let target_if = if let Some(vid) = tag {
                let direct_sub = format!("{ifn}.{vid}");
                if dev.interfaces.get(&direct_sub).is_some_and(|i| i.is_up()) {
                    Some(direct_sub)
                } else {
                    let prefix = format!("{ifn}.");
                    dev.interfaces
                        .values()
                        .find(|i| {
                            i.is_up()
                                && i.name.starts_with(&prefix)
                                && matches!(i.port_mode, SwitchPortMode::Access { vlan_id } if vlan_id == vid)
                        })
                        .map(|i| i.name.clone())
                }
            } else if let Some(ae) = dev.lag_members.get(&ifn) {
                dev.interfaces
                    .get(ae)
                    .filter(|i| i.is_up() && matches!(i.port_mode, SwitchPortMode::Routed))
                    .map(|i| i.name.clone())
                    .or_else(|| Some(ifn.clone()))
            } else {
                Some(ifn.clone())
            };
            if let Some(matched_if) = target_if {
                if let Some(iface) = dev.interfaces.get(&matched_if) {
                    if iface.is_up() {
                        if let Some(cidr) = iface.ipv4.first() {
                            if seen_peers.insert((did, matched_if.clone())) {
                                out.push((did, matched_if, cidr.addr));
                            }
                        }
                    }
                }
            }
        }
    }
    out
}
