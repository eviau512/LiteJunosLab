use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap};
use std::net::Ipv4Addr;

use crate::model::{Device, DeviceId, Ipv4Cidr, RouteNextHop, Topology};
use crate::protocols::firewall_policy::evaluate_export_policy;
use crate::protocols::ospf::discover_l2_peers_v4;
use crate::protocols::types::{BgpPeerState, DynamicRoute, IsisAdjacency, RipNeighbor, RoutingProtocol};

pub fn recompute_isis(topo: &mut Topology) {
    let mut isis_ifs: BTreeMap<DeviceId, Vec<String>> = BTreeMap::new();
    for (&did, dev) in &topo.devices {
        let Some(j) = &dev.junos else {
            continue;
        };
        let Some(inode) = j
            .active
            .get_path(&["protocols".into(), "isis".into()])
            .filter(|n| n.active)
        else {
            continue;
        };
        if inode.children.get("disable").is_some_and(|n| n.active) {
            continue;
        }
        let mut ifs = Vec::new();
        if let Some(if_root) = inode.children.get("interface").filter(|n| n.active) {
            for (name, c) in &if_root.children {
                if c.active && !c.children.get("disable").is_some_and(|n| n.active) {
                    ifs.push(name.split('.').next().unwrap_or(name).to_string());
                }
            }
        }
        if !ifs.is_empty() {
            isis_ifs.insert(did, ifs);
        }
    }
    if isis_ifs.is_empty() {
        return;
    }

    let mut adj: BTreeMap<DeviceId, Vec<(String, DeviceId, Ipv4Addr)>> = BTreeMap::new();
    let mut adjs_out: BTreeMap<DeviceId, Vec<IsisAdjacency>> = BTreeMap::new();
    for (&uid, ifs) in &isis_ifs {
        for local_if in ifs {
            if !topo.devices[&uid]
                .interfaces
                .get(local_if)
                .is_some_and(|i| i.is_up())
            {
                continue;
            }
            for (vid, v_if, peer_ip) in discover_l2_peers_v4(topo, uid, local_if) {
                let Some(vifs) = isis_ifs.get(&vid) else {
                    continue;
                };
                if !vifs.iter().any(|vi| vi == &v_if) {
                    continue;
                }
                adj.entry(uid).or_default().push((local_if.clone(), vid, peer_ip));
                adjs_out.entry(uid).or_default().push(IsisAdjacency {
                    interface: local_if.clone(),
                    system_name: topo.devices[&vid].name.clone(),
                    state: "Up".into(),
                    metric: 10,
                });
            }
        }
    }

    for &root in isis_ifs.keys() {
        let mut dist: BTreeMap<DeviceId, u32> = BTreeMap::new();
        let mut first_hop: BTreeMap<DeviceId, (String, Ipv4Addr)> = BTreeMap::new();
        let mut heap: BinaryHeap<(Reverse<u32>, u64)> = BinaryHeap::new();
        dist.insert(root, 0);
        heap.push((Reverse(0), root.0));

        while let Some((Reverse(d), u_raw)) = heap.pop() {
            let uid = DeviceId(u_raw);
            if d > dist.get(&uid).copied().unwrap_or(u32::MAX) {
                continue;
            }
            if let Some(edges) = adj.get(&uid) {
                for (u_if, vid, pip) in edges {
                    let nd = d + 10;
                    if nd < dist.get(vid).copied().unwrap_or(u32::MAX) {
                        dist.insert(*vid, nd);
                        let fh = if uid == root {
                            (u_if.clone(), *pip)
                        } else {
                            first_hop[&uid].clone()
                        };
                        first_hop.insert(*vid, fh);
                        heap.push((Reverse(nd), vid.0));
                    }
                }
            }
        }

        let local_nets: Vec<Ipv4Cidr> = topo.devices[&root]
            .primary_l3_ips()
            .into_iter()
            .map(|(_, c)| c.network_cidr())
            .collect();
        let mut routes: BTreeMap<Ipv4Cidr, DynamicRoute> = BTreeMap::new();

        for (&did, &cost) in &dist {
            if did == root {
                continue;
            }
            let Some((egress_if, next_hop_ip)) = first_hop.get(&did) else {
                continue;
            };
            let dest_dev = &topo.devices[&did];
            let dest_ifs = &isis_ifs[&did];
            for (ifn, cidr) in dest_dev.primary_l3_ips() {
                let phys = ifn.split('.').next().unwrap_or(&ifn);
                if !dest_ifs.iter().any(|di| di == phys) {
                    continue;
                }
                let net = cidr.network_cidr();
                if local_nets.contains(&net) {
                    continue;
                }
                routes.entry(net).or_insert(DynamicRoute {
                    protocol: RoutingProtocol::Isis,
                    prefix: net,
                    next_hop_ip: *next_hop_ip,
                    egress_if: egress_if.clone(),
                    preference: 15,
                    metric: cost,
                    vrf: None,
                    mpls_push_labels: Vec::new(),
                    as_path: Vec::new(),
                    local_pref: 100,
                    med: 0,
                });
            }
        }

        if let Some(mdev) = topo.devices.get_mut(&root) {
            mdev.dynamic_routes.extend(routes.into_values());
            mdev.isis_adjacencies = adjs_out.remove(&root).unwrap_or_default();
        }
    }
}

pub fn recompute_rip(topo: &mut Topology) {
    let mut rip_ifs: BTreeMap<DeviceId, Vec<String>> = BTreeMap::new();
    for (&did, dev) in &topo.devices {
        let Some(j) = &dev.junos else {
            continue;
        };
        let Some(rnode) = j
            .active
            .get_path(&["protocols".into(), "rip".into(), "group".into()])
            .filter(|n| n.active)
        else {
            continue;
        };
        let mut ifs = Vec::new();
        for gnode in rnode.children.values().filter(|n| n.active) {
            if let Some(nroot) = gnode.children.get("neighbor").filter(|n| n.active) {
                for nname in nroot.children.keys() {
                    ifs.push(nname.split('.').next().unwrap_or(nname).to_string());
                }
            }
        }
        if !ifs.is_empty() {
            rip_ifs.insert(did, ifs);
        }
    }
    if rip_ifs.is_empty() {
        return;
    }

    let mut neigh_map: BTreeMap<DeviceId, Vec<RipNeighbor>> = BTreeMap::new();
    let mut adj: BTreeMap<DeviceId, Vec<(String, DeviceId, Ipv4Addr)>> = BTreeMap::new();

    for (&uid, ifs) in &rip_ifs {
        for local_if in ifs {
            if !topo.devices[&uid]
                .interfaces
                .get(local_if)
                .is_some_and(|i| i.is_up())
            {
                continue;
            }
            for (vid, v_if, pip) in discover_l2_peers_v4(topo, uid, local_if) {
                if rip_ifs
                    .get(&vid)
                    .is_some_and(|vifs| vifs.iter().any(|vi| vi == &v_if))
                {
                    adj.entry(uid).or_default().push((local_if.clone(), vid, pip));
                    neigh_map.entry(uid).or_default().push(RipNeighbor {
                        interface: local_if.clone(),
                        peer_ip: pip,
                        metric: 1,
                    });
                }
            }
        }
    }

    let mut tables: BTreeMap<DeviceId, BTreeMap<Ipv4Cidr, DynamicRoute>> = BTreeMap::new();
    for &did in rip_ifs.keys() {
        let mut t = BTreeMap::new();
        for (_, cidr) in topo.devices[&did].primary_l3_ips() {
            let net = cidr.network_cidr();
            t.insert(
                net,
                DynamicRoute {
                    protocol: RoutingProtocol::Rip,
                    prefix: net,
                    next_hop_ip: cidr.addr,
                    egress_if: String::new(),
                    preference: 100,
                    metric: 0,
                    vrf: None,
                    mpls_push_labels: Vec::new(),
                    as_path: Vec::new(),
                    local_pref: 100,
                    med: 0,
                },
            );
        }
        tables.insert(did, t);
    }

    for _ in 0..8 {
        let mut updates: Vec<(DeviceId, Ipv4Cidr, DynamicRoute)> = Vec::new();
        for (&uid, edges) in &adj {
            for (u_if, vid, pip) in edges {
                if let Some(vtbl) = tables.get(vid) {
                    for (net, vr) in vtbl {
                        let nm = vr.metric + 1;
                        if nm >= 16 {
                            continue;
                        }
                        let better = tables[&uid]
                            .get(net)
                            .is_none_or(|cur| nm < cur.metric);
                        if better {
                            updates.push((
                                uid,
                                *net,
                                DynamicRoute {
                                    protocol: RoutingProtocol::Rip,
                                    prefix: *net,
                                    next_hop_ip: *pip,
                                    egress_if: u_if.clone(),
                                    preference: 100,
                                    metric: nm,
                                    vrf: None,
                                    mpls_push_labels: Vec::new(),
                                    as_path: Vec::new(),
                                    local_pref: 100,
                                    med: 0,
                                },
                            ));
                        }
                    }
                }
            }
        }
        if updates.is_empty() {
            break;
        }
        for (uid, net, dr) in updates {
            tables.get_mut(&uid).unwrap().insert(net, dr);
        }
    }

    for (did, tbl) in tables {
        let local_nets: Vec<Ipv4Cidr> = topo.devices[&did]
            .primary_l3_ips()
            .into_iter()
            .map(|(_, c)| c.network_cidr())
            .collect();
        if let Some(mdev) = topo.devices.get_mut(&did) {
            for (net, r) in tbl {
                if r.metric > 0 && !local_nets.contains(&net) {
                    mdev.dynamic_routes.push(r);
                }
            }
            mdev.rip_neighbors = neigh_map.remove(&did).unwrap_or_default();
        }
    }
}

#[derive(Clone)]
struct BgpGroupNeighborCfg {
    group: String,
    peer_ip: Ipv4Addr,
    peer_as: u32,
    is_ibgp: bool,
    export_policy: Option<String>,
    cluster_id: Option<Ipv4Addr>,
}

struct BgpRouterCfg {
    local_as: u32,
    neighbors: Vec<BgpGroupNeighborCfg>,
}

fn parse_bgp_cfg(dev: &Device) -> Option<BgpRouterCfg> {
    let junos = dev.junos.as_ref()?;
    let bgp_node = junos
        .active
        .get_path(&["protocols".into(), "bgp".into()])
        .filter(|n| n.active)?;
    let local_as = junos
        .active
        .get_path(&["routing-options".into(), "autonomous-system".into()])
        .filter(|n| n.active)
        .and_then(|n| n.children.keys().next())
        .and_then(|s| s.parse::<u32>().ok())?;

    let mut neighbors = Vec::new();
    if let Some(groot) = bgp_node.children.get("group").filter(|n| n.active) {
        for (gname, gnode) in &groot.children {
            if !gnode.active {
                continue;
            }
            let gtype = gnode
                .children
                .get("type")
                .filter(|n| n.active)
                .and_then(|n| n.children.keys().next())
                .map(String::as_str)
                .unwrap_or("external");
            let peer_as = gnode
                .children
                .get("peer-as")
                .filter(|n| n.active)
                .and_then(|n| n.children.keys().next())
                .and_then(|s| s.parse::<u32>().ok())
                .unwrap_or(if gtype == "internal" { local_as } else { 0 });
            let export_policy = gnode
                .children
                .get("export")
                .filter(|n| n.active)
                .and_then(|n| n.children.keys().next())
                .cloned();
            let cluster_id = gnode
                .children
                .get("cluster")
                .filter(|n| n.active)
                .and_then(|n| n.children.keys().next())
                .and_then(|s| s.parse::<Ipv4Addr>().ok());

            if let Some(nroot) = gnode.children.get("neighbor").filter(|n| n.active) {
                for (ip_str, nnode) in &nnode_iter(nroot) {
                    if let Ok(peer_ip) = ip_str.parse::<Ipv4Addr>() {
                        let np_as = nnode
                            .children
                            .get("peer-as")
                            .filter(|n| n.active)
                            .and_then(|n| n.children.keys().next())
                            .and_then(|s| s.parse::<u32>().ok())
                            .unwrap_or(peer_as);
                        let is_ibgp = gtype == "internal" || np_as == local_as;
                        neighbors.push(BgpGroupNeighborCfg {
                            group: gname.clone(),
                            peer_ip,
                            peer_as: np_as,
                            is_ibgp,
                            export_policy: export_policy.clone(),
                            cluster_id,
                        });
                    }
                }
            }
        }
    }
    if neighbors.is_empty() {
        return None;
    }
    Some(BgpRouterCfg {
        local_as,
        neighbors,
    })
}

fn nnode_iter(
    nroot: &crate::junos::config_tree::ConfigNode,
) -> Vec<(&String, &crate::junos::config_tree::ConfigNode)> {
    nroot.children.iter().filter(|(_, n)| n.active).collect()
}

fn resolve_igp_next_hop(dev: &Device, target_ip: Ipv4Addr) -> Option<(String, Ipv4Addr)> {
    for (ifn, cidr) in dev.primary_l3_ips() {
        if cidr.contains(target_ip) {
            return Some((ifn, target_ip));
        }
    }
    let mut best: Option<(u8, u32, String, Ipv4Addr)> = None;
    for dr in &dev.dynamic_routes {
        if dr.protocol != RoutingProtocol::Bgp && dr.prefix.contains(target_ip) {
            let replace = best.as_ref().is_none_or(|(pl, pr, _, _)| {
                dr.prefix.prefix_len > *pl || (dr.prefix.prefix_len == *pl && dr.preference < *pr)
            });
            if replace {
                best = Some((
                    dr.prefix.prefix_len,
                    dr.preference,
                    dr.egress_if.clone(),
                    dr.next_hop_ip,
                ));
            }
        }
    }
    for sr in &dev.static_routes {
        if sr.prefix.contains(target_ip) {
            if let RouteNextHop::Ip(nh) = sr.next_hop {
                if let Some((ifn, _)) = resolve_igp_direct(dev, nh) {
                    let replace = best.as_ref().is_none_or(|(pl, pr, _, _)| {
                        sr.prefix.prefix_len > *pl || (sr.prefix.prefix_len == *pl && sr.preference < *pr)
                    });
                    if replace {
                        best = Some((sr.prefix.prefix_len, sr.preference, ifn, nh));
                    }
                }
            }
        }
    }
    best.map(|(_, _, ifn, nh)| (ifn, nh))
}

fn resolve_igp_direct(dev: &Device, ip: Ipv4Addr) -> Option<(String, Ipv4Addr)> {
    for (ifn, cidr) in dev.primary_l3_ips() {
        if cidr.contains(ip) {
            return Some((ifn, ip));
        }
    }
    None
}

#[derive(Clone)]
struct BgpRibEntry {
    prefix: Ipv4Cidr,
    next_hop: Ipv4Addr,
    as_path: Vec<u32>,
    local_pref: u32,
    med: u32,
    learned_from_ibgp: bool,
    source_proto: Option<RoutingProtocol>,
}

pub fn recompute_bgp(topo: &mut Topology) {
    let cfgs: BTreeMap<DeviceId, BgpRouterCfg> = topo
        .devices
        .iter()
        .filter_map(|(&id, dev)| parse_bgp_cfg(dev).map(|c| (id, c)))
        .collect();
    if cfgs.is_empty() {
        return;
    }

    // Build peer ID resolution and check mutual session reachability
    let ip_owner: BTreeMap<Ipv4Addr, DeviceId> = topo
        .devices
        .iter()
        .flat_map(|(&id, d)| d.primary_l3_ips().into_iter().map(move |(_, c)| (c.addr, id)))
        .collect();

    // active_sessions[u] = Vec<(neighbor_cfg, peer_dev_id, local_source_ip)>
    let mut active_sessions: BTreeMap<DeviceId, Vec<(BgpGroupNeighborCfg, DeviceId, Ipv4Addr)>> =
        BTreeMap::new();
    let mut peer_states: BTreeMap<DeviceId, Vec<BgpPeerState>> = BTreeMap::new();

    for (&uid, ucfg) in &cfgs {
        let udev = &topo.devices[&uid];
        for ncfg in &ucfg.neighbors {
            let pid = ip_owner.get(&ncfg.peer_ip).copied();
            let reachable = pid.is_some_and(|p| {
                resolve_igp_next_hop(udev, ncfg.peer_ip).is_some()
                    && cfgs.get(&p).is_some_and(|pcfg| {
                        let pdev = &topo.devices[&p];
                        pcfg.neighbors.iter().any(|pn| {
                            pn.peer_as == ucfg.local_as
                                && udev
                                    .primary_l3_ips()
                                    .iter()
                                    .any(|(_, c)| c.addr == pn.peer_ip)
                                && resolve_igp_next_hop(pdev, pn.peer_ip).is_some()
                        })
                    })
            });

            if let (true, Some(p)) = (reachable, pid) {
                let local_src = resolve_igp_next_hop(udev, ncfg.peer_ip)
                    .and_then(|(ifn, _)| udev.interfaces.get(&ifn).and_then(|i| i.ipv4.first()))
                    .map(|c| c.addr)
                    .or_else(|| udev.primary_l3_ips().first().map(|(_, c)| c.addr))
                    .unwrap_or(Ipv4Addr::UNSPECIFIED);
                active_sessions
                    .entry(uid)
                    .or_default()
                    .push((ncfg.clone(), p, local_src));
            }
            peer_states.entry(uid).or_default().push(BgpPeerState {
                group: ncfg.group.clone(),
                peer_ip: ncfg.peer_ip,
                peer_as: ncfg.peer_as,
                local_as: ucfg.local_as,
                is_ibgp: ncfg.is_ibgp,
                established: reachable,
                received_prefixes: 0,
                export_policy: ncfg.export_policy.clone(),
                cluster_id: ncfg.cluster_id,
            });
        }
    }

    // Seed each BGP router's Loc-RIB with local direct/IGP routes (available for export policy)
    let mut ribs: BTreeMap<DeviceId, BTreeMap<Ipv4Cidr, BgpRibEntry>> = BTreeMap::new();
    for &uid in cfgs.keys() {
        let dev = &topo.devices[&uid];
        let mut r = BTreeMap::new();
        for (_, cidr) in dev.primary_l3_ips() {
            r.insert(
                cidr.network_cidr(),
                BgpRibEntry {
                    prefix: cidr.network_cidr(),
                    next_hop: cidr.addr,
                    as_path: Vec::new(),
                    local_pref: 100,
                    med: 0,
                    learned_from_ibgp: false,
                    source_proto: None,
                },
            );
        }
        for dr in &dev.dynamic_routes {
            if dr.protocol != RoutingProtocol::Bgp {
                r.entry(dr.prefix).or_insert(BgpRibEntry {
                    prefix: dr.prefix,
                    next_hop: dr.next_hop_ip,
                    as_path: Vec::new(),
                    local_pref: 100,
                    med: dr.metric,
                    learned_from_ibgp: false,
                    source_proto: Some(dr.protocol),
                });
            }
        }
        ribs.insert(uid, r);
    }

    let mut received_counts: BTreeMap<(DeviceId, Ipv4Addr), usize> = BTreeMap::new();

    for _ in 0..8 {
        let mut updates: Vec<(DeviceId, Ipv4Addr, BgpRibEntry)> = Vec::new();
        for (&uid, sessions) in &active_sessions {
            let ucfg = &cfgs[&uid];
            let udev = &topo.devices[&uid];
            let Some(urib) = ribs.get(&uid) else {
                continue;
            };

            for (ncfg, pid, local_src) in sessions {
                let p_as = cfgs[pid].local_as;
                for (prefix, entry) in urib {
                    // Split-horizon: do not reflect IBGP->IBGP unless Route Reflector cluster configured
                    if entry.learned_from_ibgp && ncfg.is_ibgp && ncfg.cluster_id.is_none() {
                        continue;
                    }
                    // Loop prevention: do not send back into an AS already in AS_PATH
                    if !ncfg.is_ibgp && entry.as_path.contains(&p_as) {
                        continue;
                    }

                    let mut next_hop = if !ncfg.is_ibgp || entry.source_proto.is_none() {
                        *local_src
                    } else {
                        entry.next_hop
                    };
                    let mut local_pref = entry.local_pref;
                    let mut med = entry.med;

                    if let Some(pol) = &ncfg.export_policy {
                        let ev = evaluate_export_policy(
                            &udev.policy_options,
                            pol,
                            *prefix,
                            entry.source_proto.or(if entry.as_path.is_empty() {
                                None
                            } else {
                                Some(RoutingProtocol::Bgp)
                            }),
                        );
                        if !ev.accepted {
                            continue;
                        }
                        if let Some(lp) = ev.local_pref {
                            local_pref = lp;
                        }
                        if let Some(m) = ev.metric {
                            med = m;
                        }
                        if ev.next_hop_self {
                            next_hop = *local_src;
                        }
                    } else if entry.source_proto.is_some() && entry.as_path.is_empty() {
                        // Without an explicit export policy, still allow direct + explicitly matched BGP routes,
                        // and let OSPF/IGP routes propagate over IBGP next-hop-self or with export policy.
                        continue;
                    }

                    let mut new_as = entry.as_path.clone();
                    if !ncfg.is_ibgp {
                        new_as.insert(0, ucfg.local_as);
                    }

                    updates.push((
                        *pid,
                        *local_src,
                        BgpRibEntry {
                            prefix: *prefix,
                            next_hop,
                            as_path: new_as,
                            local_pref,
                            med,
                            learned_from_ibgp: ncfg.is_ibgp,
                            source_proto: Some(RoutingProtocol::Bgp),
                        },
                    ));
                }
            }
        }

        let mut changed = false;
        for (pid, from_ip, cand) in updates {
            let pdev = &topo.devices[&pid];
            if resolve_igp_next_hop(pdev, cand.next_hop).is_none() {
                continue;
            }
            let prib = ribs.get_mut(&pid).unwrap();
            let take = match prib.get(&cand.prefix) {
                None => true,
                Some(cur) if cur.source_proto != Some(RoutingProtocol::Bgp) => false,
                Some(cur) => {
                    (cand.local_pref, usize::MAX - cand.as_path.len(), u32::MAX - cand.med)
                        > (cur.local_pref, usize::MAX - cur.as_path.len(), u32::MAX - cur.med)
                }
            };
            if take {
                prib.insert(cand.prefix, cand);
                *received_counts.entry((pid, from_ip)).or_insert(0) += 1;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    for (did, rib) in ribs {
        let dev = &topo.devices[&did];
        let local_nets: Vec<Ipv4Cidr> = dev
            .primary_l3_ips()
            .into_iter()
            .map(|(_, c)| c.network_cidr())
            .collect();
        let mut out_routes = Vec::new();
        for (net, e) in rib {
            if e.source_proto != Some(RoutingProtocol::Bgp) || local_nets.contains(&net) {
                continue;
            }
            if let Some((egress_if, nh)) = resolve_igp_next_hop(dev, e.next_hop) {
                out_routes.push(DynamicRoute {
                    protocol: RoutingProtocol::Bgp,
                    prefix: net,
                    next_hop_ip: nh,
                    egress_if,
                    preference: 170,
                    metric: e.med,
                    vrf: None,
                    mpls_push_labels: Vec::new(),
                    as_path: e.as_path,
                    local_pref: e.local_pref,
                    med: e.med,
                });
            }
        }
        let mut peers = peer_states.remove(&did).unwrap_or_default();
        for p in &mut peers {
            if p.established {
                p.received_prefixes = received_counts.get(&(did, p.peer_ip)).copied().unwrap_or(0);
            }
        }
        if let Some(mdev) = topo.devices.get_mut(&did) {
            mdev.dynamic_routes.extend(out_routes);
            mdev.bgp_peers = peers;
        }
    }
}
