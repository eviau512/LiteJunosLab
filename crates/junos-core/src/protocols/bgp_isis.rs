use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap};
use std::net::Ipv4Addr;

use crate::junos::config_tree::ConfigNode;
use crate::model::{Device, DeviceId, Ipv4Cidr, RouteNextHop, Topology};
use crate::protocols::firewall_policy::evaluate_export_policy_with_if;
use crate::protocols::ospf::discover_l2_peers_v4;
use crate::protocols::types::{BgpPeerState, DynamicRoute, IsisAdjacency, RipNeighbor, RoutingProtocol};

fn first_active_key(node: &ConfigNode) -> Option<&String> {
    node.children
        .iter()
        .find(|(_, c)| c.active)
        .map(|(k, _)| k)
}

#[derive(Clone)]
struct IsisIfaceCfg {
    if_name: String,
    passive: bool,
    metric: u32,
    level: u8, // bitmask: 1=L1, 2=L2, 3=L1/L2
}

pub fn recompute_isis(topo: &mut Topology) {
    let mut isis_ifs: BTreeMap<DeviceId, Vec<IsisIfaceCfg>> = BTreeMap::new();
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
                if !c.active || c.children.get("disable").is_some_and(|n| n.active) {
                    continue;
                }
                let phys = crate::protocols::security::normalize_protocol_if_name(name);
                let passive = c.children.get("passive").is_some_and(|n| n.active);
                let mut metric = c
                    .children
                    .get("metric")
                    .filter(|n| n.active)
                    .and_then(first_active_key)
                    .and_then(|s| s.parse::<u32>().ok())
                    .unwrap_or(10);
                let mut level = 3u8;
                if let Some(lvl_n) = c.children.get("level").filter(|n| n.active) {
                    let mut mask = 0u8;
                    for (lk, lc) in &lvl_n.children {
                        if !lc.active {
                            continue;
                        }
                        if lk == "1" {
                            mask |= 1;
                        } else if lk == "2" {
                            mask |= 2;
                        }
                        if let Some(m) = lc
                            .children
                            .get("metric")
                            .filter(|n| n.active)
                            .and_then(first_active_key)
                            .and_then(|s| s.parse::<u32>().ok())
                        {
                            metric = m;
                        }
                    }
                    if mask != 0 {
                        level = mask;
                    }
                }
                ifs.push(IsisIfaceCfg {
                    if_name: phys,
                    passive,
                    metric,
                    level,
                });
            }
        }
        if !ifs.is_empty() {
            isis_ifs.insert(did, ifs);
        }
    }
    if isis_ifs.is_empty() {
        return;
    }

    let mut adj: BTreeMap<DeviceId, Vec<(String, DeviceId, Ipv4Addr, u32)>> = BTreeMap::new();
    let mut adjs_out: BTreeMap<DeviceId, Vec<IsisAdjacency>> = BTreeMap::new();
    for (&uid, ifs) in &isis_ifs {
        for icfg in ifs {
            if icfg.passive {
                continue;
            }
            if !topo.devices[&uid]
                .interfaces
                .get(&icfg.if_name)
                .is_some_and(|i| i.is_up())
            {
                continue;
            }
            for (vid, v_if, peer_ip) in discover_l2_peers_v4(topo, uid, &icfg.if_name) {
                let Some(vifs) = isis_ifs.get(&vid) else {
                    continue;
                };
                let Some(v_icfg) = vifs.iter().find(|vi| vi.if_name == v_if && !vi.passive) else {
                    continue;
                };
                if (icfg.level & v_icfg.level) == 0 {
                    continue;
                }
                adj.entry(uid)
                    .or_default()
                    .push((icfg.if_name.clone(), vid, peer_ip, icfg.metric));
                adjs_out.entry(uid).or_default().push(IsisAdjacency {
                    interface: icfg.if_name.clone(),
                    system_name: topo.devices[&vid].name.clone(),
                    state: "Up".into(),
                    metric: icfg.metric,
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
                for (u_if, vid, pip, metric) in edges {
                    let nd = d + *metric;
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
            .global_l3_ips()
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
            for (ifn, cidr) in dest_dev.global_l3_ips() {
                let phys = crate::protocols::security::normalize_protocol_if_name(&ifn);
                if !dest_ifs.iter().any(|di| di.if_name == phys) {
                    continue;
                }
                let net = cidr.network_cidr();
                if local_nets.contains(&net) {
                    continue;
                }
                let replace = routes.get(&net).is_none_or(|cur| cost < cur.metric);
                if replace {
                    routes.insert(
                        net,
                        DynamicRoute {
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
                            ecmp_next_hops: Vec::new(),
                        },
                    );
                }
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
                for (nname, nc) in &nroot.children {
                    if nc.active {
                        ifs.push(crate::protocols::security::normalize_protocol_if_name(nname));
                    }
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
        for (_, cidr) in topo.devices[&did].global_l3_ips() {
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
                    ecmp_next_hops: Vec::new(),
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
                                    ecmp_next_hops: Vec::new(),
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
            .global_l3_ips()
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
    local_as: u32,
    is_ibgp: bool,
    local_address: Option<Ipv4Addr>,
    export_policies: Vec<String>,
    import_policies: Vec<String>,
    cluster_id: Option<Ipv4Addr>,
    multihop_ttl: Option<u8>,
    no_nexthop_change: bool,
    multipath: bool,
    multipath_multiple_as: bool,
    as_override: bool,
    allow_loops: u8,
    families: Vec<String>,
}

struct BgpRouterCfg {
    neighbors: Vec<BgpGroupNeighborCfg>,
}

fn active_keys(node: &ConfigNode) -> Vec<String> {
    node.children
        .iter()
        .filter(|(_, c)| c.active)
        .map(|(k, _)| k.clone())
        .collect()
}

fn parse_bgp_families(node: &ConfigNode) -> Option<Vec<String>> {
    let fam = node.children.get("family").filter(|n| n.active)?;
    let mut list = Vec::new();
    if let Some(inet) = fam.children.get("inet").filter(|n| n.active) {
        if inet.children.is_empty()
            || inet.children.get("unicast").is_some_and(|n| n.active)
        {
            list.push("inet-unicast".into());
        }
    }
    if fam.children.get("inet-vpn").is_some_and(|n| n.active) {
        list.push("inet-vpn".into());
    }
    if let Some(evpn) = fam.children.get("evpn").filter(|n| n.active) {
        if evpn.children.is_empty()
            || evpn.children.get("signaling").is_some_and(|n| n.active)
        {
            list.push("evpn".into());
        }
    }
    (!list.is_empty()).then_some(list)
}

fn parse_multihop(node: &ConfigNode) -> Option<(Option<u8>, bool)> {
    let mh = node.children.get("multihop").filter(|n| n.active)?;
    let ttl = mh
        .children
        .get("ttl")
        .filter(|n| n.active)
        .and_then(first_active_key)
        .and_then(|s| s.parse::<u8>().ok())
        .or(Some(64));
    let no_nhc = mh
        .children
        .get("no-nexthop-change")
        .is_some_and(|n| n.active);
    Some((ttl, no_nhc))
}

fn parse_multipath(node: &ConfigNode) -> Option<(bool, bool)> {
    let mp = node.children.get("multipath").filter(|n| n.active)?;
    let mult_as = mp.children.get("multiple-as").is_some_and(|n| n.active);
    Some((true, mult_as))
}

fn parse_loops(node: &ConfigNode) -> Option<u8> {
    node.children
        .get("loops")
        .filter(|n| n.active)
        .and_then(first_active_key)
        .and_then(|s| s.parse::<u8>().ok())
}

fn parse_bgp_cfg(dev: &Device) -> Option<BgpRouterCfg> {
    let junos = dev.junos.as_ref()?;
    let bgp_node = junos
        .active
        .get_path(&["protocols".into(), "bgp".into()])
        .filter(|n| n.active)?;
    if bgp_node.children.get("disable").is_some_and(|n| n.active) {
        return None;
    }
    let as_node = junos
        .active
        .get_path(&["routing-options".into(), "autonomous-system".into()])
        .filter(|n| n.active);
    let global_as = as_node
        .and_then(first_active_key)
        .and_then(|s| s.parse::<u32>().ok());
    let global_loops = as_node
        .and_then(|an| {
            first_active_key(an)
                .and_then(|k| an.children.get(k))
                .and_then(parse_loops)
        })
        .or_else(|| parse_loops(bgp_node))
        .unwrap_or(0);
    let bgp_exports = bgp_node
        .children
        .get("export")
        .filter(|n| n.active)
        .map(active_keys)
        .unwrap_or_default();
    let bgp_imports = bgp_node
        .children
        .get("import")
        .filter(|n| n.active)
        .map(active_keys)
        .unwrap_or_default();
    let bgp_families = parse_bgp_families(bgp_node);
    let bgp_multihop = parse_multihop(bgp_node);
    let bgp_multipath = parse_multipath(bgp_node);

    let mut neighbors = Vec::new();
    if let Some(groot) = bgp_node.children.get("group").filter(|n| n.active) {
        for (gname, gnode) in &groot.children {
            if !gnode.active {
                continue;
            }
            let group_local_as = gnode
                .children
                .get("local-as")
                .filter(|n| n.active)
                .and_then(first_active_key)
                .and_then(|s| s.parse::<u32>().ok())
                .or(global_as);
            let Some(eff_group_local_as) = group_local_as else {
                continue;
            };
            let gtype = gnode
                .children
                .get("type")
                .filter(|n| n.active)
                .and_then(first_active_key)
                .map(String::as_str)
                .unwrap_or("external");
            let peer_as = gnode
                .children
                .get("peer-as")
                .filter(|n| n.active)
                .and_then(first_active_key)
                .and_then(|s| s.parse::<u32>().ok())
                .unwrap_or(if gtype == "internal" {
                    eff_group_local_as
                } else {
                    0
                });
            let g_exp = gnode
                .children
                .get("export")
                .filter(|n| n.active)
                .map(active_keys)
                .unwrap_or_default();
            let export_policies = if !g_exp.is_empty() {
                g_exp
            } else {
                bgp_exports.clone()
            };
            let g_imp = gnode
                .children
                .get("import")
                .filter(|n| n.active)
                .map(active_keys)
                .unwrap_or_default();
            let import_policies = if !g_imp.is_empty() {
                g_imp
            } else {
                bgp_imports.clone()
            };
            let cluster_id = gnode
                .children
                .get("cluster")
                .filter(|n| n.active)
                .and_then(first_active_key)
                .and_then(|s| s.parse::<Ipv4Addr>().ok());
            let group_local_addr = gnode
                .children
                .get("local-address")
                .filter(|n| n.active)
                .and_then(first_active_key)
                .and_then(|s| s.parse::<Ipv4Addr>().ok());
            let group_multihop = parse_multihop(gnode).or(bgp_multihop);
            let group_multipath = parse_multipath(gnode).or(bgp_multipath);
            let group_as_override = gnode.children.get("as-override").is_some_and(|n| n.active);
            let group_loops = parse_loops(gnode).unwrap_or(global_loops);
            let group_families = parse_bgp_families(gnode)
                .or_else(|| bgp_families.clone())
                .unwrap_or_else(|| vec!["inet-unicast".into()]);

            if let Some(nroot) = gnode.children.get("neighbor").filter(|n| n.active) {
                for (ip_str, nnode) in nnode_iter(nroot) {
                    if let Ok(peer_ip) = ip_str.parse::<Ipv4Addr>() {
                        let np_local_as = nnode
                            .children
                            .get("local-as")
                            .filter(|n| n.active)
                            .and_then(first_active_key)
                            .and_then(|s| s.parse::<u32>().ok())
                            .unwrap_or(eff_group_local_as);
                        let np_as = nnode
                            .children
                            .get("peer-as")
                            .filter(|n| n.active)
                            .and_then(first_active_key)
                            .and_then(|s| s.parse::<u32>().ok())
                            .unwrap_or(if gtype == "internal" && peer_as == eff_group_local_as {
                                np_local_as
                            } else {
                                peer_as
                            });
                        let local_address = nnode
                            .children
                            .get("local-address")
                            .filter(|n| n.active)
                            .and_then(first_active_key)
                            .and_then(|s| s.parse::<Ipv4Addr>().ok())
                            .or(group_local_addr);
                        let n_exp = nnode
                            .children
                            .get("export")
                            .filter(|n| n.active)
                            .map(active_keys)
                            .unwrap_or_default();
                        let n_imp = nnode
                            .children
                            .get("import")
                            .filter(|n| n.active)
                            .map(active_keys)
                            .unwrap_or_default();
                        let (multihop_ttl, no_nexthop_change) =
                            parse_multihop(nnode).or(group_multihop).unwrap_or((None, false));
                        let (multipath, multipath_multiple_as) =
                            parse_multipath(nnode).or(group_multipath).unwrap_or((false, false));
                        let as_override = group_as_override
                            || nnode.children.get("as-override").is_some_and(|n| n.active);
                        let allow_loops = parse_loops(nnode).unwrap_or(group_loops);
                        let families =
                            parse_bgp_families(nnode).unwrap_or_else(|| group_families.clone());
                        let is_ibgp = gtype == "internal" || np_as == np_local_as;
                        neighbors.push(BgpGroupNeighborCfg {
                            group: gname.clone(),
                            peer_ip,
                            peer_as: np_as,
                            local_as: np_local_as,
                            is_ibgp,
                            local_address,
                            export_policies: if n_exp.is_empty() {
                                export_policies.clone()
                            } else {
                                n_exp
                            },
                            import_policies: if n_imp.is_empty() {
                                import_policies.clone()
                            } else {
                                n_imp
                            },
                            cluster_id,
                            multihop_ttl,
                            no_nexthop_change,
                            multipath,
                            multipath_multiple_as,
                            as_override,
                            allow_loops,
                            families,
                        });
                    }
                }
            }
        }
    }
    if neighbors.is_empty() {
        return None;
    }
    Some(BgpRouterCfg { neighbors })
}

fn nnode_iter(nroot: &ConfigNode) -> Vec<(&String, &ConfigNode)> {
    nroot.children.iter().filter(|(_, n)| n.active).collect()
}

fn resolve_next_hops_with_underlay(
    dev: &Device,
    target_ip: Ipv4Addr,
    underlay_routes: Option<&[DynamicRoute]>,
) -> Vec<(String, Ipv4Addr)> {
    for (ifn, cidr) in dev.global_l3_ips() {
        if cidr.contains(target_ip) {
            return vec![(ifn, target_ip)];
        }
    }
    let mut best_key: Option<(u8, u32)> = None;
    let mut hops: Vec<(String, Ipv4Addr)> = Vec::new();
    let mut consider = |plen: u8, pref: u32, cand_hops: &[(String, Ipv4Addr)]| {
        if cand_hops.is_empty() {
            return;
        }
        let better = best_key
            .is_none_or(|(bpl, bpr)| plen > bpl || (plen == bpl && pref < bpr));
        let tied = best_key == Some((plen, pref));
        if better {
            best_key = Some((plen, pref));
            hops.clear();
            for h in cand_hops {
                if !hops.contains(h) {
                    hops.push(h.clone());
                }
            }
        } else if tied {
            for h in cand_hops {
                if !hops.contains(h) {
                    hops.push(h.clone());
                }
            }
        }
    };

    for sr in &dev.static_routes {
        if sr.prefix.contains(target_ip) {
            if let RouteNextHop::Ip(nh) = sr.next_hop {
                if let Some((ifn, _)) = resolve_igp_direct(dev, nh) {
                    consider(sr.prefix.prefix_len, sr.preference, &[(ifn, nh)]);
                }
            }
        }
    }
    for dr in &dev.dynamic_routes {
        if dr.vrf.is_none() && dr.protocol != RoutingProtocol::Bgp && dr.prefix.contains(target_ip) {
            let mut list = vec![(dr.egress_if.clone(), dr.next_hop_ip)];
            for (enh, eif) in &dr.ecmp_next_hops {
                list.push((eif.clone(), *enh));
            }
            consider(dr.prefix.prefix_len, dr.preference, &list);
        }
    }
    if let Some(u_routes) = underlay_routes {
        for dr in u_routes {
            if dr.vrf.is_none() && dr.prefix.contains(target_ip) {
                let mut list = vec![(dr.egress_if.clone(), dr.next_hop_ip)];
                for (enh, eif) in &dr.ecmp_next_hops {
                    list.push((eif.clone(), *enh));
                }
                consider(dr.prefix.prefix_len, dr.preference, &list);
            }
        }
    }
    hops
}

fn resolve_igp_direct(dev: &Device, ip: Ipv4Addr) -> Option<(String, Ipv4Addr)> {
    for (ifn, cidr) in dev.global_l3_ips() {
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
    source_proto: RoutingProtocol,
    source_if: Option<String>,
    learned_from_peer: Option<DeviceId>,
}

type ActiveBgpSession = (BgpGroupNeighborCfg, DeviceId, Ipv4Addr, Vec<String>);
type BgpRibMap = BTreeMap<DeviceId, BTreeMap<Ipv4Cidr, Vec<BgpRibEntry>>>;
type BgpSessionEvalResult = (
    BTreeMap<DeviceId, Vec<ActiveBgpSession>>,
    BTreeMap<DeviceId, Vec<BgpPeerState>>,
    BTreeMap<(DeviceId, Ipv4Addr), DeviceId>,
);
type BgpCollectedRoutes = (
    BTreeMap<DeviceId, Vec<DynamicRoute>>,
    BTreeMap<DeviceId, BTreeMap<DeviceId, usize>>,
);

fn evaluate_bgp_sessions(
    topo: &Topology,
    cfgs: &BTreeMap<DeviceId, BgpRouterCfg>,
    ip_owner: &BTreeMap<Ipv4Addr, DeviceId>,
    underlay_routes: Option<&BTreeMap<DeviceId, Vec<DynamicRoute>>>,
) -> BgpSessionEvalResult {
    let mut active_sessions: BTreeMap<DeviceId, Vec<ActiveBgpSession>> = BTreeMap::new();
    let mut peer_states: BTreeMap<DeviceId, Vec<BgpPeerState>> = BTreeMap::new();
    let mut peer_dev_lookup: BTreeMap<(DeviceId, Ipv4Addr), DeviceId> = BTreeMap::new();

    for (&uid, ucfg) in cfgs {
        let udev = &topo.devices[&uid];
        let u_underlay = underlay_routes.and_then(|m| m.get(&uid)).map(Vec::as_slice);
        for ncfg in &ucfg.neighbors {
            let pid = ip_owner.get(&ncfg.peer_ip).copied();
            let local_src_valid = ncfg.local_address.is_none_or(|la| {
                udev.global_l3_ips().iter().any(|(_, c)| c.addr == la)
            });
            let u_hops: Vec<(String, Ipv4Addr)> = if !ncfg.is_ibgp && ncfg.multihop_ttl.is_none() {
                resolve_igp_direct(udev, ncfg.peer_ip).into_iter().collect()
            } else {
                resolve_next_hops_with_underlay(udev, ncfg.peer_ip, u_underlay)
            };
            let u_inbound_ok = u_hops
                .iter()
                .any(|(uif, _)| udev.security.allows_host_inbound_protocol(uif, "bgp"));

            let mut matched_families: Vec<String> = Vec::new();
            let mut peer_ok = false;
            if local_src_valid && u_inbound_ok {
                if let Some(p) = pid {
                    if let Some(pcfg) = cfgs.get(&p) {
                        let pdev = &topo.devices[&p];
                        let p_underlay = underlay_routes.and_then(|m| m.get(&p)).map(Vec::as_slice);
                        for pn in &pcfg.neighbors {
                            if pn.peer_as != ncfg.local_as || ncfg.peer_as != pn.local_as {
                                continue;
                            }
                            let src_matches = ncfg.local_address.map_or_else(
                                || udev.global_l3_ips().iter().any(|(_, c)| c.addr == pn.peer_ip),
                                |la| la == pn.peer_ip,
                            );
                            if !src_matches {
                                continue;
                            }
                            let p_hops: Vec<(String, Ipv4Addr)> =
                                if !pn.is_ibgp && pn.multihop_ttl.is_none() {
                                    resolve_igp_direct(pdev, pn.peer_ip).into_iter().collect()
                                } else {
                                    resolve_next_hops_with_underlay(pdev, pn.peer_ip, p_underlay)
                                };
                            if !p_hops
                                .iter()
                                .any(|(pif, _)| pdev.security.allows_host_inbound_protocol(pif, "bgp"))
                            {
                                continue;
                            }
                            let common: Vec<String> = ncfg
                                .families
                                .iter()
                                .filter(|f| pn.families.contains(f))
                                .cloned()
                                .collect();
                            if !common.is_empty() {
                                peer_ok = true;
                                matched_families = common;
                                break;
                            }
                        }
                    }
                }
            }

            if peer_ok {
                if let Some(p) = pid {
                    let local_src = ncfg.local_address.unwrap_or_else(|| {
                        u_hops
                            .first()
                            .and_then(|(ifn, _)| udev.interfaces.get(ifn).and_then(|i| i.ipv4.first()))
                            .map(|c| c.addr)
                            .or_else(|| udev.global_l3_ips().first().map(|(_, c)| c.addr))
                            .unwrap_or(Ipv4Addr::UNSPECIFIED)
                    });
                    active_sessions.entry(uid).or_default().push((
                        ncfg.clone(),
                        p,
                        local_src,
                        matched_families.clone(),
                    ));
                    peer_dev_lookup.insert((uid, ncfg.peer_ip), p);
                }
            }
            peer_states.entry(uid).or_default().push(BgpPeerState {
                group: ncfg.group.clone(),
                peer_ip: ncfg.peer_ip,
                peer_as: ncfg.peer_as,
                local_as: ncfg.local_as,
                is_ibgp: ncfg.is_ibgp,
                established: peer_ok,
                received_prefixes: 0,
                export_policy: ncfg.export_policies.first().cloned(),
                cluster_id: ncfg.cluster_id,
                families: if peer_ok {
                    matched_families
                } else {
                    ncfg.families.clone()
                },
                multihop_ttl: ncfg.multihop_ttl,
            });
        }
    }

    (active_sessions, peer_states, peer_dev_lookup)
}

fn seed_bgp_ribs(
    topo: &Topology,
    cfgs: &BTreeMap<DeviceId, BgpRouterCfg>,
) -> BTreeMap<DeviceId, BTreeMap<Ipv4Cidr, Vec<BgpRibEntry>>> {
    let mut ribs: BTreeMap<DeviceId, BTreeMap<Ipv4Cidr, Vec<BgpRibEntry>>> = BTreeMap::new();
    for &uid in cfgs.keys() {
        let dev = &topo.devices[&uid];
        let mut r: BTreeMap<Ipv4Cidr, Vec<BgpRibEntry>> = BTreeMap::new();
        for (ifn, cidr) in dev.global_l3_ips() {
            r.entry(cidr.network_cidr())
                .or_default()
                .push(BgpRibEntry {
                    prefix: cidr.network_cidr(),
                    next_hop: cidr.addr,
                    as_path: Vec::new(),
                    local_pref: 100,
                    med: 0,
                    learned_from_ibgp: false,
                    source_proto: RoutingProtocol::Direct,
                    source_if: Some(ifn),
                    learned_from_peer: None,
                });
        }
        for sr in &dev.static_routes {
            let nh_opt = match &sr.next_hop {
                RouteNextHop::Ip(nh) => resolve_igp_direct(dev, *nh).map(|_| *nh),
                RouteNextHop::Interface(ifn) => dev
                    .interfaces
                    .get(ifn)
                    .filter(|i| i.is_up())
                    .map(|i| {
                        i.ipv4
                            .first()
                            .map(|c| c.addr)
                            .or_else(|| dev.global_l3_ips().first().map(|(_, c)| c.addr))
                            .unwrap_or(Ipv4Addr::UNSPECIFIED)
                    }),
                RouteNextHop::Discard | RouteNextHop::Reject => dev
                    .global_l3_ips()
                    .first()
                    .map(|(_, c)| c.addr)
                    .or(Some(Ipv4Addr::UNSPECIFIED)),
            };
            if let Some(nh) = nh_opt {
                r.entry(sr.prefix).or_insert_with(|| {
                    vec![BgpRibEntry {
                        prefix: sr.prefix,
                        next_hop: nh,
                        as_path: Vec::new(),
                        local_pref: 100,
                        med: 0,
                        learned_from_ibgp: false,
                        source_proto: RoutingProtocol::Static,
                        source_if: None,
                        learned_from_peer: None,
                    }]
                });
            }
        }
        for dr in &dev.dynamic_routes {
            if dr.vrf.is_none() && dr.protocol != RoutingProtocol::Bgp {
                r.entry(dr.prefix).or_insert_with(|| {
                    vec![BgpRibEntry {
                        prefix: dr.prefix,
                        next_hop: dr.next_hop_ip,
                        as_path: Vec::new(),
                        local_pref: 100,
                        med: dr.metric,
                        learned_from_ibgp: false,
                        source_proto: dr.protocol,
                        source_if: Some(dr.egress_if.clone()),
                        learned_from_peer: None,
                    }]
                });
            }
        }
        ribs.insert(uid, r);
    }
    ribs
}

fn run_bgp_convergence(
    topo: &Topology,
    active_sessions: &BTreeMap<DeviceId, Vec<ActiveBgpSession>>,
    ribs: &mut BTreeMap<DeviceId, BTreeMap<Ipv4Cidr, Vec<BgpRibEntry>>>,
    underlay_routes: Option<&BTreeMap<DeviceId, Vec<DynamicRoute>>>,
) {
    for _ in 0..8 {
        let mut updates: Vec<(DeviceId, BgpRibEntry, bool, bool)> = Vec::new();
        for (&uid, sessions) in active_sessions {
            let udev = &topo.devices[&uid];
            let Some(urib) = ribs.get(&uid) else {
                continue;
            };

            for (ncfg, pid, local_src, fams) in sessions {
                if !fams.iter().any(|f| f == "inet-unicast") {
                    continue;
                }
                let p_as = ncfg.peer_as;
                let peer_rev = active_sessions
                    .get(pid)
                    .and_then(|list| list.iter().find(|(_, rev_id, _, _)| *rev_id == uid));
                let peer_import = peer_rev
                    .map(|(p_ncfg, _, _, _)| p_ncfg.import_policies.as_slice())
                    .unwrap_or(&[]);
                let peer_multipath = peer_rev.is_some_and(|(p_ncfg, _, _, _)| p_ncfg.multipath);
                let peer_mult_as =
                    peer_rev.is_some_and(|(p_ncfg, _, _, _)| p_ncfg.multipath_multiple_as);
                let peer_allow_loops = peer_rev
                    .map(|(p_ncfg, _, _, _)| p_ncfg.allow_loops)
                    .unwrap_or(0);

                for (prefix, entries) in urib {
                    let Some(entry) = entries.first() else {
                        continue;
                    };
                    // Split-horizon: do not reflect IBGP->IBGP unless Route Reflector cluster configured
                    if entry.learned_from_ibgp && ncfg.is_ibgp && ncfg.cluster_id.is_none() {
                        continue;
                    }
                    // Loop prevention: enforce peer's `loops` limit
                    let loop_count = entry.as_path.iter().filter(|&&a| a == p_as).count();
                    if !ncfg.is_ibgp && loop_count > peer_allow_loops as usize {
                        continue;
                    }

                    let mut next_hop = if !ncfg.is_ibgp {
                        if ncfg.no_nexthop_change && entry.source_proto == RoutingProtocol::Bgp {
                            entry.next_hop
                        } else {
                            *local_src
                        }
                    } else if entry.source_proto != RoutingProtocol::Bgp {
                        *local_src
                    } else {
                        entry.next_hop
                    };
                    let mut local_pref = entry.local_pref;
                    let mut med = entry.med;

                    if !ncfg.export_policies.is_empty() {
                        let mut accepted = false;
                        for pol in &ncfg.export_policies {
                            let ev = evaluate_export_policy_with_if(
                                &udev.policy_options,
                                pol,
                                *prefix,
                                Some(entry.source_proto),
                                entry.source_if.as_deref(),
                            );
                            if let Some(lp) = ev.local_pref {
                                local_pref = lp;
                            }
                            if let Some(m) = ev.metric {
                                med = m;
                            }
                            if ev.next_hop_self {
                                next_hop = *local_src;
                            }
                            if ev.accepted {
                                accepted = true;
                                break;
                            }
                        }
                        if !accepted {
                            continue;
                        }
                    } else if entry.source_proto != RoutingProtocol::Bgp {
                        // Authentic Junos BGP default export policy: only re-advertise BGP routes unless export policy matches
                        continue;
                    }

                    let pdev = &topo.devices[pid];
                    if !peer_import.is_empty() {
                        let mut imp_ok = false;
                        for ipol in peer_import {
                            let ev = evaluate_export_policy_with_if(
                                &pdev.policy_options,
                                ipol,
                                *prefix,
                                Some(RoutingProtocol::Bgp),
                                None,
                            );
                            if let Some(lp) = ev.local_pref {
                                local_pref = lp;
                            }
                            if let Some(m) = ev.metric {
                                med = m;
                            }
                            if ev.accepted {
                                imp_ok = true;
                                break;
                            }
                        }
                        if !imp_ok {
                            continue;
                        }
                    }

                    let mut new_as = entry.as_path.clone();
                    if !ncfg.is_ibgp {
                        if ncfg.as_override {
                            for a in &mut new_as {
                                if *a == p_as {
                                    *a = ncfg.local_as;
                                }
                            }
                        }
                        new_as.insert(0, ncfg.local_as);
                    }

                    updates.push((
                        *pid,
                        BgpRibEntry {
                            prefix: *prefix,
                            next_hop,
                            as_path: new_as,
                            local_pref,
                            med,
                            learned_from_ibgp: ncfg.is_ibgp,
                            source_proto: RoutingProtocol::Bgp,
                            source_if: None,
                            learned_from_peer: Some(uid),
                        },
                        peer_multipath,
                        peer_mult_as,
                    ));
                }
            }
        }

        let mut changed = false;
        for (pid, cand, allow_mp, allow_mult_as) in updates {
            let pdev = &topo.devices[&pid];
            let p_underlay = underlay_routes.and_then(|m| m.get(&pid)).map(Vec::as_slice);
            if resolve_next_hops_with_underlay(pdev, cand.next_hop, p_underlay).is_empty() {
                continue;
            }
            let prib = ribs.get_mut(&pid).unwrap();
            let cand_key = (
                cand.local_pref,
                usize::MAX - cand.as_path.len(),
                u32::MAX - cand.med,
            );
            match prib.get_mut(&cand.prefix) {
                None => {
                    prib.insert(cand.prefix, vec![cand]);
                    changed = true;
                }
                Some(cur) => {
                    if cur
                        .first()
                        .is_some_and(|e| e.source_proto != RoutingProtocol::Bgp)
                    {
                        continue;
                    }
                    let cur_key = (
                        cur[0].local_pref,
                        usize::MAX - cur[0].as_path.len(),
                        u32::MAX - cur[0].med,
                    );
                    if cand_key > cur_key {
                        *cur = vec![cand];
                        changed = true;
                    } else if cand_key == cur_key {
                        if let Some(pos) = cur
                            .iter()
                            .position(|e| e.learned_from_peer == cand.learned_from_peer)
                        {
                            if cur[pos].next_hop != cand.next_hop
                                || cur[pos].as_path != cand.as_path
                            {
                                cur[pos] = cand;
                                changed = true;
                            }
                        } else if allow_mp && (allow_mult_as || cur[0].as_path == cand.as_path) {
                            cur.push(cand);
                            changed = true;
                        }
                    }
                }
            }
        }
        if !changed {
            break;
        }
    }
}

fn collect_bgp_routes(
    topo: &Topology,
    ribs: &BgpRibMap,
    underlay_routes: Option<&BTreeMap<DeviceId, Vec<DynamicRoute>>>,
) -> BgpCollectedRoutes {
    let mut out_map: BTreeMap<DeviceId, Vec<DynamicRoute>> = BTreeMap::new();
    let mut counts_map: BTreeMap<DeviceId, BTreeMap<DeviceId, usize>> = BTreeMap::new();
    for (&did, rib) in ribs {
        let dev = &topo.devices[&did];
        let u_routes = underlay_routes.and_then(|m| m.get(&did)).map(Vec::as_slice);
        let local_nets: Vec<Ipv4Cidr> = dev
            .global_l3_ips()
            .into_iter()
            .map(|(_, c)| c.network_cidr())
            .collect();
        let mut out_routes = Vec::new();
        let mut peer_counts: BTreeMap<DeviceId, usize> = BTreeMap::new();
        for (&net, entries) in rib {
            if entries
                .first()
                .is_none_or(|e| e.source_proto != RoutingProtocol::Bgp)
            {
                continue;
            }
            for e in entries {
                if let Some(from_id) = e.learned_from_peer {
                    *peer_counts.entry(from_id).or_insert(0) += 1;
                }
            }
            if local_nets.contains(&net) {
                continue;
            }
            let primary = &entries[0];
            let mut resolved_hops: Vec<(Ipv4Addr, String)> = Vec::new();
            for e in entries {
                for (egress_if, nh) in resolve_next_hops_with_underlay(dev, e.next_hop, u_routes) {
                    let pair = (nh, egress_if);
                    if !resolved_hops.contains(&pair) {
                        resolved_hops.push(pair);
                    }
                }
            }
            if !resolved_hops.is_empty() {
                let (first_nh, first_if) = resolved_hops.remove(0);
                out_routes.push(DynamicRoute {
                    protocol: RoutingProtocol::Bgp,
                    prefix: net,
                    next_hop_ip: first_nh,
                    egress_if: first_if,
                    preference: 170,
                    metric: primary.med,
                    vrf: None,
                    mpls_push_labels: Vec::new(),
                    as_path: primary.as_path.clone(),
                    local_pref: primary.local_pref,
                    med: primary.med,
                    ecmp_next_hops: resolved_hops,
                });
            }
        }
        out_map.insert(did, out_routes);
        counts_map.insert(did, peer_counts);
    }
    (out_map, counts_map)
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

    let ip_owner: BTreeMap<Ipv4Addr, DeviceId> = topo
        .devices
        .iter()
        .flat_map(|(&id, d)| d.global_l3_ips().into_iter().map(move |(_, c)| (c.addr, id)))
        .collect();

    // Phase A: Underlay eBGP + IGP-reachable BGP sessions
    let (sessions_a, mut peer_states, mut peer_dev_lookup) =
        evaluate_bgp_sessions(topo, &cfgs, &ip_owner, None);
    let mut ribs = seed_bgp_ribs(topo, &cfgs);
    run_bgp_convergence(topo, &sessions_a, &mut ribs, None);
    let (underlay_routes, mut counts_map) = collect_bgp_routes(topo, &ribs, None);

    // Phase B: Re-evaluate Overlay (multihop / loopback) sessions over Underlay BGP routes
    let (sessions_b, peer_states_b, peer_dev_lookup_b) =
        evaluate_bgp_sessions(topo, &cfgs, &ip_owner, Some(&underlay_routes));
    let est_a: usize = peer_states
        .values()
        .flat_map(|v| v.iter())
        .filter(|p| p.established)
        .count();
    let est_b: usize = peer_states_b
        .values()
        .flat_map(|v| v.iter())
        .filter(|p| p.established)
        .count();

    let final_routes = if est_b > est_a {
        peer_states = peer_states_b;
        peer_dev_lookup = peer_dev_lookup_b;
        run_bgp_convergence(topo, &sessions_b, &mut ribs, Some(&underlay_routes));
        let (routes_b, counts_b) = collect_bgp_routes(topo, &ribs, Some(&underlay_routes));
        counts_map = counts_b;
        routes_b
    } else {
        underlay_routes
    };

    for (did, out_routes) in final_routes {
        let mut peers = peer_states.remove(&did).unwrap_or_default();
        let peer_counts = counts_map.remove(&did).unwrap_or_default();
        for p in &mut peers {
            if p.established {
                if let Some(pid) = peer_dev_lookup.get(&(did, p.peer_ip)) {
                    p.received_prefixes = peer_counts.get(pid).copied().unwrap_or(0);
                }
            }
        }
        if let Some(mdev) = topo.devices.get_mut(&did) {
            mdev.dynamic_routes.extend(out_routes);
            mdev.bgp_peers = peers;
        }
    }
}
