use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};
use std::net::{Ipv4Addr, Ipv6Addr};

use crate::junos::config_tree::ConfigNode;
use crate::model::{Device, DeviceId, Ipv4Cidr, Ipv6Cidr, RouteNextHop, StaticRoute, Topology};
use crate::protocols::firewall_policy::{
    apply_community_actions, evaluate_export_policy_v6_with_context,
    evaluate_export_policy_with_context, evaluate_export_policy_with_if, PolicyEvalDecision,
    PolicyEvalOutcome, PolicyRouteContext,
};
use crate::protocols::mpls_vrf::{has_mpls_ipv6_tunneling, interface_has_family};
use crate::protocols::ospf::{
    discover_l2_peers_v4, discover_l2_peers_v6, effective_link_local_ipv6,
    interface_has_ipv6_active, ipv6_network_cidr, is_ipv6_link_local, static_routes_v6_in_vrf,
};
use crate::protocols::pir::{
    is_static_route_active_v4, is_static_route_active_v6, lookup_aggregate_meta,
    resolve_static_route_v4, resolve_static_route_v6,
};
use crate::protocols::security::{
    allows_host_inbound_protocol_for_dev, allows_host_inbound_protocol_v6_for_dev,
};
use crate::protocols::types::{
    BgpPeerState, DynamicRoute, DynamicRouteV6, IsisAdjacency, PolicyOptions, RipNeighbor,
    RouteNextHopV6, RoutingProtocol,
};
use crate::protocols::{effective_policy_options, expanded_active};

fn first_active_key(node: &ConfigNode) -> Option<&String> {
    node.children
        .iter()
        .find(|(_, c)| c.active)
        .map(|(k, _)| k)
}

fn active_keys_ordered(node: &ConfigNode) -> Vec<String> {
    node.ordered_children()
        .into_iter()
        .filter(|(_, c)| c.active)
        .map(|(k, _)| k.clone())
        .collect()
}

fn active_keys(node: &ConfigNode) -> Vec<String> {
    active_keys_ordered(node)
}

fn is_loopback_if(if_name: &str) -> bool {
    if_name == "lo0" || if_name.starts_with("lo0.")
}

/// Parses an ISO NSAP / NET address (e.g. `49.0001.0000.0000.0001.00`) into
/// `(area_id_hex, system_id_hex)`.
fn parse_iso_net(raw: &str) -> Option<(String, String)> {
    let hex: String = raw
        .chars()
        .filter(|c| *c != '.')
        .map(|c| c.to_ascii_lowercase())
        .collect();
    if hex.len() < 16 || !hex.len().is_multiple_of(2) || !hex.chars().all(|c| c.is_ascii_hexdigit())
    {
        return None;
    }
    // Last 2 hex chars = NSEL (1 byte); preceding 12 hex chars = System ID (6 bytes);
    // everything prior = Area ID (at least 1 byte AFI).
    let sys_end = hex.len() - 2;
    let sys_start = sys_end - 12;
    let area = hex[..sys_start].to_string();
    let sys_id = hex[sys_start..sys_end].to_string();
    Some((area, sys_id))
}

fn device_iso_net(active: &ConfigNode) -> Option<(String, String)> {
    let lo0 = active
        .get_path(&["interfaces".into(), "lo0".into(), "unit".into()])
        .filter(|n| n.active)?;
    for u_node in lo0.children.values().filter(|n| n.active) {
        let Some(iso_addr) = u_node
            .get_path(&["family".into(), "iso".into(), "address".into()])
            .filter(|n| n.active)
        else {
            continue;
        };
        for (addr_str, c) in iso_addr.ordered_children() {
            if c.active {
                if let Some(parsed) = parse_iso_net(addr_str) {
                    return Some(parsed);
                }
            }
        }
    }
    None
}

#[derive(Clone)]
struct IsisIfaceCfg {
    if_name: String,
    passive: bool,
    l1_metric: u32,
    l2_metric: u32,
    level: u8, // bitmask: 1=L1, 2=L2, 3=L1/L2
}

struct IsisNodeCfg {
    ifs: Vec<IsisIfaceCfg>,
    export_policies: Vec<String>,
    iso_net: Option<(String, String)>,
    ipv6_enabled: bool,
    mt_ipv6_unicast: bool,
}

type IsisNode = (DeviceId, Option<String>);

fn parse_isis_cfg(dev: &Device, vrf: Option<&str>) -> Option<IsisNodeCfg> {
    let active = expanded_active(dev)?;
    let scope = if let Some(vname) = vrf {
        active
            .get_path(&["routing-instances".into(), vname.into()])
            .filter(|n| n.active)?
    } else {
        active.as_ref()
    };
    let inode = scope
        .get_path(&["protocols".into(), "isis".into()])
        .filter(|n| n.active)?;
    if inode.children.get("disable").is_some_and(|n| n.active) {
        return None;
    }

    let mut global_level_mask = 3u8;
    if let Some(glvl) = inode.children.get("level").filter(|n| n.active) {
        for (lk, lc) in &glvl.children {
            if !lc.active {
                continue;
            }
            if lc.children.get("disable").is_some_and(|n| n.active) {
                if lk == "1" {
                    global_level_mask &= !1;
                } else if lk == "2" {
                    global_level_mask &= !2;
                }
            }
        }
    }
    if global_level_mask == 0 {
        return None;
    }

    let export_policies = inode
        .children
        .get("export")
        .filter(|n| n.active)
        .map(active_keys_ordered)
        .unwrap_or_default();

    let parse_if_node = |c: &ConfigNode, default_metric: u32| -> Option<(bool, u32, u32, u8)> {
        let passive = c.children.get("passive").is_some_and(|n| n.active);
        let base_metric = c
            .children
            .get("metric")
            .filter(|n| n.active)
            .and_then(first_active_key)
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(default_metric);
        let mut l1_metric = base_metric;
        let mut l2_metric = base_metric;
        let mut level = global_level_mask;
        if let Some(lvl_n) = c.children.get("level").filter(|n| n.active) {
            for (lk, lc) in &lvl_n.children {
                if !lc.active {
                    continue;
                }
                if lc.children.get("disable").is_some_and(|n| n.active) {
                    if lk == "1" {
                        level &= !1;
                    } else if lk == "2" {
                        level &= !2;
                    }
                    continue;
                }
                if let Some(m) = lc
                    .children
                    .get("metric")
                    .filter(|n| n.active)
                    .and_then(first_active_key)
                    .and_then(|s| s.parse::<u32>().ok())
                {
                    if lk == "1" {
                        l1_metric = m;
                    } else if lk == "2" {
                        l2_metric = m;
                    }
                }
            }
        }
        if level == 0 {
            return None;
        }
        Some((passive, l1_metric, l2_metric, level))
    };

    let mut explicit_ifs: BTreeMap<String, IsisIfaceCfg> = BTreeMap::new();
    let mut disabled_ifs: BTreeSet<String> = BTreeSet::new();
    let mut all_node: Option<&ConfigNode> = None;

    if let Some(if_root) = inode.children.get("interface").filter(|n| n.active) {
        for (name, c) in &if_root.children {
            if !c.active {
                continue;
            }
            if c.children.get("disable").is_some_and(|n| n.active) {
                if name != "all" {
                    disabled_ifs.insert(crate::protocols::security::normalize_protocol_if_name(
                        name,
                    ));
                }
                continue;
            }
            if name == "all" {
                all_node = Some(c);
                continue;
            }
            let phys = crate::protocols::security::normalize_protocol_if_name(name);
            let def_m = if is_loopback_if(&phys) { 0 } else { 10 };
            if let Some((passive, l1_metric, l2_metric, level)) = parse_if_node(c, def_m) {
                explicit_ifs.insert(
                    phys.clone(),
                    IsisIfaceCfg {
                        if_name: phys,
                        passive,
                        l1_metric,
                        l2_metric,
                        level,
                    },
                );
            }
        }
    }

    let mut ifs: Vec<IsisIfaceCfg> = explicit_ifs.values().cloned().collect();
    if let Some(all_c) = all_node {
        let mut seen: BTreeSet<String> = explicit_ifs.keys().cloned().collect();
        for (ifn, iface) in &dev.interfaces {
            if iface.routing_instance.as_deref() != vrf
                || (iface.ipv4.is_empty() && !interface_has_ipv6_active(dev, ifn))
            {
                continue;
            }
            let phys = crate::protocols::security::normalize_protocol_if_name(ifn);
            if disabled_ifs.contains(&phys) || !seen.insert(phys.clone()) {
                continue;
            }
            let def_m = if is_loopback_if(&phys) { 0 } else { 10 };
            if let Some((passive, l1_metric, l2_metric, level)) = parse_if_node(all_c, def_m) {
                ifs.push(IsisIfaceCfg {
                    if_name: phys,
                    passive,
                    l1_metric,
                    l2_metric,
                    level,
                });
            }
        }
    }

    if ifs.is_empty() {
        return None;
    }
    let ipv6_disabled = inode
        .children
        .get("no-ipv6-unicast")
        .is_some_and(|n| n.active)
        || inode
            .get_path(&["topologies".into(), "ipv6-unicast".into(), "disable".into()])
            .is_some_and(|n| n.active);
    let mt_ipv6_unicast = !ipv6_disabled
        && inode
            .get_path(&["topologies".into(), "ipv6-unicast".into()])
            .is_some_and(|n| n.active);
    Some(IsisNodeCfg {
        ifs,
        export_policies,
        iso_net: device_iso_net(&active),
        ipv6_enabled: !ipv6_disabled,
        mt_ipv6_unicast,
    })
}

fn insert_or_merge_isis_route(
    routes: &mut BTreeMap<Ipv4Cidr, DynamicRoute>,
    net: Ipv4Cidr,
    preference: u32,
    metric: u32,
    vrf: Option<&str>,
    hops: &[(String, Ipv4Addr)],
) {
    let Some((first_if, first_nh)) = hops.first() else {
        return;
    };
    let cand_key = (preference, metric);
    match routes.get_mut(&net) {
        None => {
            let mut extra = Vec::new();
            for (eif, enh) in hops.iter().skip(1) {
                let pair = (*enh, eif.clone());
                if pair != (*first_nh, first_if.clone()) && !extra.contains(&pair) {
                    extra.push(pair);
                }
            }
            routes.insert(
                net,
                DynamicRoute {
                    protocol: RoutingProtocol::Isis,
                    prefix: net,
                    next_hop_ip: *first_nh,
                    egress_if: first_if.clone(),
                    preference,
                    metric,
                    vrf: vrf.map(String::from),
                    mpls_push_labels: Vec::new(),
                    as_path: Vec::new(),
                    local_pref: 100,
                    med: 0,
                    ecmp_next_hops: extra,
                },
            );
        }
        Some(cur) => {
            let cur_key = (cur.preference, cur.metric);
            if cand_key < cur_key {
                let mut extra = Vec::new();
                for (eif, enh) in hops.iter().skip(1) {
                    let pair = (*enh, eif.clone());
                    if pair != (*first_nh, first_if.clone()) && !extra.contains(&pair) {
                        extra.push(pair);
                    }
                }
                *cur = DynamicRoute {
                    protocol: RoutingProtocol::Isis,
                    prefix: net,
                    next_hop_ip: *first_nh,
                    egress_if: first_if.clone(),
                    preference,
                    metric,
                    vrf: vrf.map(String::from),
                    mpls_push_labels: Vec::new(),
                    as_path: Vec::new(),
                    local_pref: 100,
                    med: 0,
                    ecmp_next_hops: extra,
                };
            } else if cand_key == cur_key {
                for (eif, enh) in hops {
                    let pair = (*enh, eif.clone());
                    if pair != (cur.next_hop_ip, cur.egress_if.clone())
                        && !cur.ecmp_next_hops.contains(&pair)
                    {
                        cur.ecmp_next_hops.push(pair);
                    }
                }
            }
        }
    }
}

type IsisSpfEdge = (String, IsisNode, Ipv4Addr, u32);
type IsisSpfResult = (
    BTreeMap<IsisNode, u32>,
    BTreeMap<IsisNode, Vec<(String, Ipv4Addr)>>,
);

fn run_isis_spf(root: &IsisNode, adj: &BTreeMap<IsisNode, Vec<IsisSpfEdge>>) -> IsisSpfResult {
    let mut dist: BTreeMap<IsisNode, u32> = BTreeMap::new();
    let mut first_hops: BTreeMap<IsisNode, Vec<(String, Ipv4Addr)>> = BTreeMap::new();
    let mut heap: BinaryHeap<(Reverse<u32>, IsisNode)> = BinaryHeap::new();
    dist.insert(root.clone(), 0);
    heap.push((Reverse(0), root.clone()));

    while let Some((Reverse(d), unode)) = heap.pop() {
        if d > dist.get(&unode).copied().unwrap_or(u32::MAX) {
            continue;
        }
        let u_hops = first_hops.get(&unode).cloned().unwrap_or_default();
        if let Some(edges) = adj.get(&unode) {
            for (u_if, vnode, pip, metric) in edges {
                let nd = d.saturating_add(*metric);
                let cand_hops: Vec<(String, Ipv4Addr)> = if &unode == root {
                    vec![(u_if.clone(), *pip)]
                } else {
                    u_hops.clone()
                };
                let cur_d = dist.get(vnode).copied().unwrap_or(u32::MAX);
                if nd < cur_d {
                    dist.insert(vnode.clone(), nd);
                    first_hops.insert(vnode.clone(), cand_hops);
                    heap.push((Reverse(nd), vnode.clone()));
                } else if nd == cur_d {
                    let entry = first_hops.entry(vnode.clone()).or_default();
                    for h in cand_hops {
                        if !entry.contains(&h) {
                            entry.push(h);
                        }
                    }
                }
            }
        }
    }
    (dist, first_hops)
}

type IsisSpfEdgeV6 = (String, IsisNode, Ipv6Addr, u32);
type IsisSpfResultV6 = (
    BTreeMap<IsisNode, u32>,
    BTreeMap<IsisNode, Vec<(String, Ipv6Addr)>>,
);

fn insert_or_merge_isis_route_v6(
    routes: &mut BTreeMap<Ipv6Cidr, DynamicRouteV6>,
    net: Ipv6Cidr,
    preference: u32,
    metric: u32,
    vrf: Option<&str>,
    hops: &[(String, Ipv6Addr)],
) {
    let Some((first_if, first_nh)) = hops.first() else {
        return;
    };
    let cand_key = (preference, metric);
    match routes.get_mut(&net) {
        None => {
            let mut extra = Vec::new();
            for (eif, enh) in hops.iter().skip(1) {
                let pair = (*enh, eif.clone());
                if pair != (*first_nh, first_if.clone()) && !extra.contains(&pair) {
                    extra.push(pair);
                }
            }
            routes.insert(
                net,
                DynamicRouteV6 {
                    protocol: RoutingProtocol::Isis,
                    prefix: net,
                    next_hop_ip: *first_nh,
                    egress_if: first_if.clone(),
                    preference,
                    metric,
                    vrf: vrf.map(String::from),
                    mpls_push_labels: Vec::new(),
                    as_path: Vec::new(),
                    local_pref: 100,
                    med: 0,
                    ecmp_next_hops: extra,
                },
            );
        }
        Some(cur) => {
            let cur_key = (cur.preference, cur.metric);
            if cand_key < cur_key {
                let mut extra = Vec::new();
                for (eif, enh) in hops.iter().skip(1) {
                    let pair = (*enh, eif.clone());
                    if pair != (*first_nh, first_if.clone()) && !extra.contains(&pair) {
                        extra.push(pair);
                    }
                }
                *cur = DynamicRouteV6 {
                    protocol: RoutingProtocol::Isis,
                    prefix: net,
                    next_hop_ip: *first_nh,
                    egress_if: first_if.clone(),
                    preference,
                    metric,
                    vrf: vrf.map(String::from),
                    mpls_push_labels: Vec::new(),
                    as_path: Vec::new(),
                    local_pref: 100,
                    med: 0,
                    ecmp_next_hops: extra,
                };
            } else if cand_key == cur_key {
                for (eif, enh) in hops {
                    let pair = (*enh, eif.clone());
                    if pair != (cur.next_hop_ip, cur.egress_if.clone())
                        && !cur.ecmp_next_hops.contains(&pair)
                    {
                        cur.ecmp_next_hops.push(pair);
                    }
                }
            }
        }
    }
}

fn run_isis_spf_v6(
    root: &IsisNode,
    adj: &BTreeMap<IsisNode, Vec<IsisSpfEdgeV6>>,
) -> IsisSpfResultV6 {
    let mut dist: BTreeMap<IsisNode, u32> = BTreeMap::new();
    let mut first_hops: BTreeMap<IsisNode, Vec<(String, Ipv6Addr)>> = BTreeMap::new();
    let mut heap: BinaryHeap<(Reverse<u32>, IsisNode)> = BinaryHeap::new();
    dist.insert(root.clone(), 0);
    heap.push((Reverse(0), root.clone()));

    while let Some((Reverse(d), unode)) = heap.pop() {
        if d > dist.get(&unode).copied().unwrap_or(u32::MAX) {
            continue;
        }
        let u_hops = first_hops.get(&unode).cloned().unwrap_or_default();
        if let Some(edges) = adj.get(&unode) {
            for (u_if, vnode, pip6, metric) in edges {
                let nd = d.saturating_add(*metric);
                let cand_hops: Vec<(String, Ipv6Addr)> = if &unode == root {
                    vec![(u_if.clone(), *pip6)]
                } else {
                    u_hops.clone()
                };
                let cur_d = dist.get(vnode).copied().unwrap_or(u32::MAX);
                if nd < cur_d {
                    dist.insert(vnode.clone(), nd);
                    first_hops.insert(vnode.clone(), cand_hops);
                    heap.push((Reverse(nd), vnode.clone()));
                } else if nd == cur_d {
                    let entry = first_hops.entry(vnode.clone()).or_default();
                    for h in cand_hops {
                        if !entry.contains(&h) {
                            entry.push(h);
                        }
                    }
                }
            }
        }
    }
    (dist, first_hops)
}

pub fn recompute_isis(topo: &mut Topology) {
    // Clear only IS-IS routes & adjacencies so multi-round convergence preserves other protocols
    for dev in topo.devices.values_mut() {
        dev.dynamic_routes
            .retain(|r| r.protocol != RoutingProtocol::Isis);
        dev.dynamic_routes_v6
            .retain(|r| r.protocol != RoutingProtocol::Isis);
        dev.isis_adjacencies.clear();
    }

    let mut cfgs: BTreeMap<IsisNode, IsisNodeCfg> = BTreeMap::new();
    for (&did, dev) in &topo.devices {
        if let Some(c) = parse_isis_cfg(dev, None) {
            cfgs.insert((did, None), c);
        }
        for vrf_name in dev.routing_instances.keys() {
            if let Some(c) = parse_isis_cfg(dev, Some(vrf_name)) {
                cfgs.insert((did, Some(vrf_name.clone())), c);
            }
        }
    }
    if cfgs.is_empty() {
        return;
    }

    let mut adj_l1: BTreeMap<IsisNode, Vec<IsisSpfEdge>> = BTreeMap::new();
    let mut adj_l2: BTreeMap<IsisNode, Vec<IsisSpfEdge>> = BTreeMap::new();
    let mut adj_l1_v6: BTreeMap<IsisNode, Vec<IsisSpfEdgeV6>> = BTreeMap::new();
    let mut adj_l2_v6: BTreeMap<IsisNode, Vec<IsisSpfEdgeV6>> = BTreeMap::new();
    type IsisStEdge = (String, IsisNode, Option<Ipv6Addr>, u32);
    let mut adj_l1_st: BTreeMap<IsisNode, Vec<IsisStEdge>> = BTreeMap::new();
    let mut adj_l2_st: BTreeMap<IsisNode, Vec<IsisStEdge>> = BTreeMap::new();
    let mut adjs_out: BTreeMap<DeviceId, Vec<IsisAdjacency>> = BTreeMap::new();

    for (unode, ucfg) in &cfgs {
        let (uid, u_vrf) = unode;
        let udev = &topo.devices[uid];
        let u_active = expanded_active(udev);
        // Authentic Junos / ISO 10589: IS-IS always requires a `lo0 family iso address <NET>`
        // and `family iso` on every participating transit interface.
        if ucfg.iso_net.is_none() {
            continue;
        }
        for icfg in &ucfg.ifs {
            if icfg.passive {
                continue;
            }
            let Some(uiface) = udev.interfaces.get(&icfg.if_name) else {
                continue;
            };
            if !uiface.is_up() || uiface.routing_instance.as_deref() != u_vrf.as_deref() {
                continue;
            }
            if !u_active
                .as_deref()
                .is_some_and(|a| interface_has_family(a, &icfg.if_name, "iso"))
            {
                continue;
            }
            // H-06: require local IPv4 address for IPv4 IS-IS adjacency (never build false
            // unidirectional IPv4 adjacency on pure-IPv6+ISO links!).
            let u_v4_ok = !uiface.ipv4.is_empty()
                && allows_host_inbound_protocol_for_dev(udev, &icfg.if_name, "isis");
            let u_v6_ok = ucfg.ipv6_enabled
                && interface_has_ipv6_active(udev, &icfg.if_name)
                && allows_host_inbound_protocol_v6_for_dev(udev, &icfg.if_name, "isis");
            if !u_v4_ok && !u_v6_ok {
                continue;
            }

            let mut discovered: BTreeMap<(DeviceId, String), (Option<Ipv4Addr>, Option<Ipv6Addr>)> =
                BTreeMap::new();
            if u_v4_ok {
                for (vid, v_if, pip4) in discover_l2_peers_v4(topo, *uid, &icfg.if_name) {
                    discovered.entry((vid, v_if)).or_default().0 = Some(pip4);
                }
            }
            if u_v6_ok {
                for (vid, v_if, pip6) in discover_l2_peers_v6(topo, *uid, &icfg.if_name) {
                    discovered.entry((vid, v_if)).or_default().1 = Some(pip6);
                }
            }

            for ((vid, v_if), (peer_ip4_opt, peer_ip6_opt)) in discovered {
                let vdev = &topo.devices[&vid];
                let v_vrf = vdev
                    .interfaces
                    .get(&v_if)
                    .and_then(|i| i.routing_instance.clone());
                let vnode = (vid, v_vrf);
                let Some(vcfg) = cfgs.get(&vnode) else {
                    continue;
                };
                if vcfg.iso_net.is_none() {
                    continue;
                }
                if !expanded_active(vdev)
                    .is_some_and(|a| interface_has_family(&a, &v_if, "iso"))
                {
                    continue;
                }
                let Some(v_icfg) = vcfg.ifs.iter().find(|vi| vi.if_name == v_if && !vi.passive)
                else {
                    continue;
                };
                // Duplicate ISO System ID check
                if let (Some((_, u_sys)), Some((_, v_sys))) = (&ucfg.iso_net, &vcfg.iso_net) {
                    if u_sys == v_sys {
                        continue;
                    }
                }
                let common_levels = icfg.level & v_icfg.level;
                if common_levels == 0 {
                    continue;
                }
                let areas_match = match (&ucfg.iso_net, &vcfg.iso_net) {
                    (Some((ua, _)), Some((va, _))) => ua == va,
                    _ => true,
                };

                let l1_up = (common_levels & 1) != 0 && areas_match;
                let l2_up = (common_levels & 2) != 0;
                if !l1_up && !l2_up {
                    continue;
                }
                let pair_v4_ok = u_v4_ok
                    && peer_ip4_opt.is_some()
                    && allows_host_inbound_protocol_for_dev(vdev, &v_if, "isis");
                // RFC 5120 MT-ISIS (`topologies ipv6-unicast`) vs RFC 5308 single-topology must match
                let pair_v6_ok = u_v6_ok
                    && vcfg.ipv6_enabled
                    && ucfg.mt_ipv6_unicast == vcfg.mt_ipv6_unicast
                    && peer_ip6_opt.is_some()
                    && allows_host_inbound_protocol_v6_for_dev(vdev, &v_if, "isis");
                if !pair_v4_ok && !pair_v6_ok {
                    continue;
                }
                if let (true, Some(peer_ip)) = (pair_v4_ok, peer_ip4_opt) {
                    if l1_up {
                        adj_l1.entry(unode.clone()).or_default().push((
                            icfg.if_name.clone(),
                            vnode.clone(),
                            peer_ip,
                            icfg.l1_metric,
                        ));
                    }
                    if l2_up {
                        adj_l2.entry(unode.clone()).or_default().push((
                            icfg.if_name.clone(),
                            vnode.clone(),
                            peer_ip,
                            icfg.l2_metric,
                        ));
                    }
                }
                if let (true, Some(peer_ll)) = (pair_v6_ok, peer_ip6_opt) {
                    if l1_up {
                        adj_l1_v6.entry(unode.clone()).or_default().push((
                            icfg.if_name.clone(),
                            vnode.clone(),
                            peer_ll,
                            icfg.l1_metric,
                        ));
                    }
                    if l2_up {
                        adj_l2_v6.entry(unode.clone()).or_default().push((
                            icfg.if_name.clone(),
                            vnode.clone(),
                            peer_ll,
                            icfg.l2_metric,
                        ));
                    }
                }
                let st_ll = if pair_v6_ok { peer_ip6_opt } else { None };
                if l1_up {
                    adj_l1_st.entry(unode.clone()).or_default().push((
                        icfg.if_name.clone(),
                        vnode.clone(),
                        st_ll,
                        icfg.l1_metric,
                    ));
                }
                if l2_up {
                    adj_l2_st.entry(unode.clone()).or_default().push((
                        icfg.if_name.clone(),
                        vnode.clone(),
                        st_ll,
                        icfg.l2_metric,
                    ));
                }
                let adj_metric = if l2_up { icfg.l2_metric } else { icfg.l1_metric };
                adjs_out.entry(*uid).or_default().push(IsisAdjacency {
                    interface: icfg.if_name.clone(),
                    system_name: vdev.name.clone(),
                    state: "Up".into(),
                    metric: adj_metric,
                });
            }
        }
    }

    // Identify L1/L2 boundary routers attached to the L2 backbone (for L1->L2 leaking and ATT-bit)
    let l1l2_attached_nodes: BTreeSet<IsisNode> = cfgs
        .keys()
        .filter(|n| {
            adj_l2.get(*n).is_some_and(|e| !e.is_empty())
                && adj_l1.get(*n).is_some_and(|e| !e.is_empty())
        })
        .cloned()
        .collect();

    // Precompute each L1/L2 node's L1-reachable subnets so L2 SPF can advertise them into L2
    let mut l1_leaked_by_node: BTreeMap<IsisNode, Vec<(Ipv4Cidr, u32)>> = BTreeMap::new();
    for l1l2 in &l1l2_attached_nodes {
        let (l1_dist, _) = run_isis_spf(l1l2, &adj_l1);
        let mut leaked: BTreeMap<Ipv4Cidr, u32> = BTreeMap::new();
        for (dnode, cost) in l1_dist {
            if &dnode == l1l2 {
                continue;
            }
            let (did, dvrf) = &dnode;
            let ddev = &topo.devices[did];
            let dcfg = &cfgs[&dnode];
            for ic in &dcfg.ifs {
                if (ic.level & 1) == 0 {
                    continue;
                }
                if let Some(iface) = ddev.interfaces.get(&ic.if_name) {
                    if !iface.is_up() || iface.routing_instance.as_deref() != dvrf.as_deref() {
                        continue;
                    }
                    let m = cost.saturating_add(ic.l1_metric);
                    for cidr in &iface.ipv4 {
                        let net = cidr.network_cidr();
                        leaked
                            .entry(net)
                            .and_modify(|cur| *cur = (*cur).min(m))
                            .or_insert(m);
                    }
                }
            }
        }
        l1_leaked_by_node.insert(l1l2.clone(), leaked.into_iter().collect());
    }

    let all_nodes: Vec<IsisNode> = cfgs.keys().cloned().collect();
    for root in &all_nodes {
        let (root_id, root_vrf) = root;
        let local_nets: Vec<Ipv4Cidr> = topo.devices[root_id]
            .l3_ips_in_vrf(root_vrf.as_deref())
            .into_iter()
            .map(|(_, c)| c.network_cidr())
            .collect();

        let (dist_l1, hops_l1) = run_isis_spf(root, &adj_l1);
        let (dist_l2, hops_l2) = run_isis_spf(root, &adj_l2);
        let mut routes: BTreeMap<Ipv4Cidr, DynamicRoute> = BTreeMap::new();

        // Helper to evaluate `protocols isis export` on a remote IS-IS router
        let collect_external = |dest_dev: &Device,
                                dest_vrf: Option<&str>,
                                dest_cfg: &IsisNodeCfg,
                                path_cost: u32,
                                ext_pref: u32,
                                hops: &[(String, Ipv4Addr)],
                                routes: &mut BTreeMap<Ipv4Cidr, DynamicRoute>| {
            if dest_cfg.export_policies.is_empty() {
                return;
            }
            type IsisExportCandV4 = (
                Ipv4Cidr,
                RoutingProtocol,
                Option<String>,
                Vec<u32>,
                Vec<String>,
            );
            let mut cands: Vec<IsisExportCandV4> = Vec::new();
            let statics: &[StaticRoute] = if let Some(vn) = dest_vrf {
                dest_dev
                    .routing_instances
                    .get(vn)
                    .map(|ri| ri.static_routes.as_slice())
                    .unwrap_or(&[])
            } else {
                dest_dev.static_routes.as_slice()
            };
            for sr in statics {
                let (RouteNextHop::Ip(_)
                | RouteNextHop::Interface(_)
                | RouteNextHop::Discard
                | RouteNextHop::Reject) = sr.next_hop
                else {
                    continue;
                };
                if !is_static_route_active_v4(dest_dev, dest_vrf, sr) {
                    continue;
                }
                cands.push((
                    sr.prefix,
                    RoutingProtocol::Static,
                    None,
                    Vec::new(),
                    Vec::new(),
                ));
            }
            for (ifn, cidr) in dest_dev.l3_ips_in_vrf(dest_vrf) {
                cands.push((
                    cidr.network_cidr(),
                    RoutingProtocol::Direct,
                    Some(ifn),
                    Vec::new(),
                    Vec::new(),
                ));
            }
            for dr in &dest_dev.dynamic_routes {
                if dr.vrf.as_deref() == dest_vrf
                    && !matches!(dr.protocol, RoutingProtocol::Isis | RoutingProtocol::Ldp)
                {
                    let pproto = if dr.protocol == RoutingProtocol::L3Vpn {
                        RoutingProtocol::Bgp
                    } else {
                        dr.protocol
                    };
                    let comms = if matches!(
                        dr.protocol,
                        RoutingProtocol::Aggregate | RoutingProtocol::Generate
                    ) {
                        dest_dev
                            .aggregate_communities
                            .get(&(dest_vrf.map(String::from), dr.prefix.to_string()))
                            .cloned()
                            .unwrap_or_default()
                    } else {
                        Vec::new()
                    };
                    cands.push((
                        dr.prefix,
                        pproto,
                        Some(dr.egress_if.clone()),
                        dr.as_path.clone(),
                        comms,
                    ));
                }
            }
            let dest_pol_opts = effective_policy_options(dest_dev);
            for (prefix, proto, src_if, as_path, communities) in cands {
                if local_nets.contains(&prefix) {
                    continue;
                }
                let mut accepted = false;
                let mut pol_metric = None;
                for pol in &dest_cfg.export_policies {
                    let ev = evaluate_export_policy_with_context(
                        &dest_pol_opts,
                        pol,
                        prefix,
                        &PolicyRouteContext {
                            source_proto: Some(proto),
                            source_proto_name: None,
                            source_if: src_if.as_deref(),
                            source_instance: dest_vrf,
                            as_path: &as_path,
                            communities: &communities,
                        },
                    );
                    match ev.decision {
                        PolicyEvalDecision::Accept => {
                            if ev.metric.is_some() {
                                pol_metric = ev.metric;
                            }
                            accepted = true;
                            break;
                        }
                        PolicyEvalDecision::Reject => {
                            accepted = false;
                            break;
                        }
                        PolicyEvalDecision::NextPolicy => {
                            if ev.metric.is_some() {
                                pol_metric = ev.metric;
                            }
                        }
                    }
                }
                if accepted {
                    let m = path_cost.saturating_add(pol_metric.unwrap_or(0));
                    insert_or_merge_isis_route(
                        routes,
                        prefix,
                        ext_pref,
                        m,
                        root_vrf.as_deref(),
                        hops,
                    );
                }
            }
        };

        // 1. Level-1 SPF routes (Junos preference = 15)
        let root_has_l2 = adj_l2.get(root).is_some_and(|e| !e.is_empty());
        for (dnode, &cost) in &dist_l1 {
            if dnode == root {
                continue;
            }
            let Some(hops) = hops_l1.get(dnode) else {
                continue;
            };
            let (did, dvrf) = dnode;
            let dest_dev = &topo.devices[did];
            let dest_cfg = &cfgs[dnode];
            for ic in &dest_cfg.ifs {
                if (ic.level & 1) == 0 {
                    continue;
                }
                let Some(iface) = dest_dev.interfaces.get(&ic.if_name) else {
                    continue;
                };
                if !iface.is_up() || iface.routing_instance.as_deref() != dvrf.as_deref() {
                    continue;
                }
                let m = cost.saturating_add(ic.l1_metric);
                for cidr in &iface.ipv4 {
                    let net = cidr.network_cidr();
                    if !local_nets.contains(&net) {
                        insert_or_merge_isis_route(
                            &mut routes,
                            net,
                            15,
                            m,
                            root_vrf.as_deref(),
                            hops,
                        );
                    }
                }
            }
            // L1-only router receives ATT-bit default route 0.0.0.0/0 from nearest L1/L2 router
            if !root_has_l2 && l1l2_attached_nodes.contains(dnode) {
                let def_pfx = Ipv4Cidr {
                    addr: Ipv4Addr::UNSPECIFIED,
                    prefix_len: 0,
                };
                insert_or_merge_isis_route(
                    &mut routes,
                    def_pfx,
                    15,
                    cost,
                    root_vrf.as_deref(),
                    hops,
                );
            }
            collect_external(dest_dev, dvrf.as_deref(), dest_cfg, cost, 160, hops, &mut routes);
        }

        // 2. Level-2 SPF routes (Junos preference = 18; L1=15 automatically preferred over L2=18!)
        for (dnode, &cost) in &dist_l2 {
            if dnode == root {
                continue;
            }
            let Some(hops) = hops_l2.get(dnode) else {
                continue;
            };
            let (did, dvrf) = dnode;
            let dest_dev = &topo.devices[did];
            let dest_cfg = &cfgs[dnode];
            for ic in &dest_cfg.ifs {
                let Some(iface) = dest_dev.interfaces.get(&ic.if_name) else {
                    continue;
                };
                if !iface.is_up() || iface.routing_instance.as_deref() != dvrf.as_deref() {
                    continue;
                }
                let m = cost.saturating_add(ic.l2_metric);
                for cidr in &iface.ipv4 {
                    let net = cidr.network_cidr();
                    if !local_nets.contains(&net) {
                        insert_or_merge_isis_route(
                            &mut routes,
                            net,
                            18,
                            m,
                            root_vrf.as_deref(),
                            hops,
                        );
                    }
                }
            }
            // L1 subnets leaked up into L2 by L1/L2 routers
            if let Some(leaked) = l1_leaked_by_node.get(dnode) {
                for &(net, sub_cost) in leaked {
                    if !local_nets.contains(&net) {
                        insert_or_merge_isis_route(
                            &mut routes,
                            net,
                            18,
                            cost.saturating_add(sub_cost),
                            root_vrf.as_deref(),
                            hops,
                        );
                    }
                }
            }
            collect_external(dest_dev, dvrf.as_deref(), dest_cfg, cost, 165, hops, &mut routes);
        }

        if let Some(mdev) = topo.devices.get_mut(root_id) {
            mdev.dynamic_routes.extend(routes.into_values());
        }
    }

    // IPv6 IS-IS SPF (L1 pref 15, L2 pref 18, L1->L2 leaking, L1 ATT-bit default ::/0, export)
    let l1l2_attached_v6: BTreeSet<IsisNode> = cfgs
        .keys()
        .filter(|n| {
            adj_l2_v6.get(*n).is_some_and(|e| !e.is_empty())
                && adj_l1_v6.get(*n).is_some_and(|e| !e.is_empty())
        })
        .cloned()
        .collect();

    let mut l1_leaked_v6_by_node: BTreeMap<IsisNode, Vec<(Ipv6Cidr, u32)>> = BTreeMap::new();
    for l1l2 in &l1l2_attached_v6 {
        let (l1_dist, _) = run_isis_spf_v6(l1l2, &adj_l1_v6);
        let mut leaked: BTreeMap<Ipv6Cidr, u32> = BTreeMap::new();
        for (dnode, cost) in l1_dist {
            if &dnode == l1l2 {
                continue;
            }
            let (did, dvrf) = &dnode;
            let ddev = &topo.devices[did];
            let dcfg = &cfgs[&dnode];
            for ic in &dcfg.ifs {
                if (ic.level & 1) == 0 {
                    continue;
                }
                if let Some(iface) = ddev.interfaces.get(&ic.if_name) {
                    if !iface.is_up() || iface.routing_instance.as_deref() != dvrf.as_deref() {
                        continue;
                    }
                    let m = cost.saturating_add(ic.l1_metric);
                    for cidr in &iface.ipv6 {
                        if !is_ipv6_link_local(cidr.addr) {
                            let net = ipv6_network_cidr(*cidr);
                            leaked
                                .entry(net)
                                .and_modify(|cur| *cur = (*cur).min(m))
                                .or_insert(m);
                        }
                    }
                }
            }
        }
        l1_leaked_v6_by_node.insert(l1l2.clone(), leaked.into_iter().collect());
    }

    for root in &all_nodes {
        let (root_id, root_vrf) = root;
        if !cfgs[root].ipv6_enabled {
            continue;
        }
        let local_nets_v6: Vec<Ipv6Cidr> = topo.devices[root_id]
            .l3_ipv6s_in_vrf(root_vrf.as_deref())
            .into_iter()
            .filter(|(_, c)| !is_ipv6_link_local(c.addr))
            .map(|(_, c)| ipv6_network_cidr(c))
            .collect();

        let run_st_v6 = |adj_st: &BTreeMap<IsisNode, Vec<IsisStEdge>>| -> IsisSpfResultV6 {
            let mut dist: BTreeMap<IsisNode, u32> = BTreeMap::new();
            let mut first_hops: BTreeMap<IsisNode, Vec<(String, Option<Ipv6Addr>)>> =
                BTreeMap::new();
            let mut heap: BinaryHeap<(Reverse<u32>, IsisNode)> = BinaryHeap::new();
            dist.insert(root.clone(), 0);
            heap.push((Reverse(0), root.clone()));
            while let Some((Reverse(d), unode)) = heap.pop() {
                if d > dist.get(&unode).copied().unwrap_or(u32::MAX) {
                    continue;
                }
                let u_hops = first_hops.get(&unode).cloned().unwrap_or_default();
                if let Some(edges) = adj_st.get(&unode) {
                    for (u_if, vnode, pip6_opt, metric) in edges {
                        let nd = d.saturating_add(*metric);
                        let cand_hops: Vec<(String, Option<Ipv6Addr>)> = if &unode == root {
                            vec![(u_if.clone(), *pip6_opt)]
                        } else {
                            u_hops.clone()
                        };
                        let cur_d = dist.get(vnode).copied().unwrap_or(u32::MAX);
                        if nd < cur_d {
                            dist.insert(vnode.clone(), nd);
                            first_hops.insert(vnode.clone(), cand_hops);
                            heap.push((Reverse(nd), vnode.clone()));
                        } else if nd == cur_d {
                            let entry = first_hops.entry(vnode.clone()).or_default();
                            for h in cand_hops {
                                if !entry.contains(&h) {
                                    entry.push(h);
                                }
                            }
                        }
                    }
                }
            }
            let filtered_hops: BTreeMap<IsisNode, Vec<(String, Ipv6Addr)>> = first_hops
                .into_iter()
                .filter_map(|(n, hs)| {
                    let v6_hs: Vec<(String, Ipv6Addr)> = hs
                        .into_iter()
                        .filter_map(|(ifn, opt_ip)| opt_ip.map(|ip| (ifn, ip)))
                        .collect();
                    (!v6_hs.is_empty()).then_some((n, v6_hs))
                })
                .collect();
            (dist, filtered_hops)
        };
        let (dist_l1, hops_l1) = if cfgs[root].mt_ipv6_unicast {
            run_isis_spf_v6(root, &adj_l1_v6)
        } else {
            run_st_v6(&adj_l1_st)
        };
        let (dist_l2, hops_l2) = if cfgs[root].mt_ipv6_unicast {
            run_isis_spf_v6(root, &adj_l2_v6)
        } else {
            run_st_v6(&adj_l2_st)
        };
        let mut routes_v6: BTreeMap<Ipv6Cidr, DynamicRouteV6> = BTreeMap::new();

        let collect_external_v6 = |dest_dev: &Device,
                                   dest_vrf: Option<&str>,
                                   dest_cfg: &IsisNodeCfg,
                                   path_cost: u32,
                                   ext_pref: u32,
                                   hops: &[(String, Ipv6Addr)],
                                   routes: &mut BTreeMap<Ipv6Cidr, DynamicRouteV6>| {
            if dest_cfg.export_policies.is_empty() {
                return;
            }
            type IsisExportCandV6 = (
                Ipv6Cidr,
                RoutingProtocol,
                Option<String>,
                Vec<u32>,
                Vec<String>,
            );
            let mut cands: Vec<IsisExportCandV6> = Vec::new();
            for sr in static_routes_v6_in_vrf(dest_dev, dest_vrf) {
                let (RouteNextHopV6::Ip(_) | RouteNextHopV6::Discard | RouteNextHopV6::Reject) =
                    sr.next_hop
                else {
                    continue;
                };
                if !is_static_route_active_v6(dest_dev, dest_vrf, &sr) {
                    continue;
                }
                cands.push((
                    ipv6_network_cidr(sr.prefix),
                    RoutingProtocol::Static,
                    None,
                    Vec::new(),
                    Vec::new(),
                ));
            }
            for (ifn, cidr) in dest_dev.l3_ipv6s_in_vrf(dest_vrf) {
                if !is_ipv6_link_local(cidr.addr) {
                    cands.push((
                        ipv6_network_cidr(cidr),
                        RoutingProtocol::Direct,
                        Some(ifn),
                        Vec::new(),
                        Vec::new(),
                    ));
                }
            }
            for dr in &dest_dev.dynamic_routes_v6 {
                if dr.vrf.as_deref() == dest_vrf
                    && !matches!(dr.protocol, RoutingProtocol::Isis | RoutingProtocol::Ldp)
                {
                    let pproto = if dr.protocol == RoutingProtocol::L3Vpn {
                        RoutingProtocol::Bgp
                    } else {
                        dr.protocol
                    };
                    let comms = if matches!(
                        dr.protocol,
                        RoutingProtocol::Aggregate | RoutingProtocol::Generate
                    ) {
                        dest_dev
                            .aggregate_communities
                            .get(&(dest_vrf.map(String::from), dr.prefix.to_string()))
                            .cloned()
                            .unwrap_or_default()
                    } else {
                        Vec::new()
                    };
                    cands.push((
                        ipv6_network_cidr(dr.prefix),
                        pproto,
                        Some(dr.egress_if.clone()),
                        dr.as_path.clone(),
                        comms,
                    ));
                }
            }
            let dest_pol_opts = effective_policy_options(dest_dev);
            for (prefix, proto, src_if, as_path, communities) in cands {
                if local_nets_v6.contains(&prefix) {
                    continue;
                }
                let mut accepted = false;
                let mut pol_metric = None;
                for pol in &dest_cfg.export_policies {
                    let ev = eval_policy_v6_for_proto(
                        &dest_pol_opts,
                        pol,
                        prefix,
                        proto,
                        src_if.as_deref(),
                        dest_vrf,
                        &as_path,
                        &communities,
                    );
                    match ev.decision {
                        PolicyEvalDecision::Accept => {
                            if ev.metric.is_some() {
                                pol_metric = ev.metric;
                            }
                            accepted = true;
                            break;
                        }
                        PolicyEvalDecision::Reject => {
                            accepted = false;
                            break;
                        }
                        PolicyEvalDecision::NextPolicy => {
                            if ev.metric.is_some() {
                                pol_metric = ev.metric;
                            }
                        }
                    }
                }
                if accepted {
                    let m = path_cost.saturating_add(pol_metric.unwrap_or(0));
                    insert_or_merge_isis_route_v6(
                        routes,
                        prefix,
                        ext_pref,
                        m,
                        root_vrf.as_deref(),
                        hops,
                    );
                }
            }
        };

        // 1. Level-1 IPv6 SPF routes (pref 15)
        let root_has_l2 = adj_l2_v6.get(root).is_some_and(|e| !e.is_empty());
        for (dnode, &cost) in &dist_l1 {
            if dnode == root {
                continue;
            }
            let Some(hops) = hops_l1.get(dnode) else {
                continue;
            };
            let (did, dvrf) = dnode;
            let dest_dev = &topo.devices[did];
            let dest_cfg = &cfgs[dnode];
            for ic in &dest_cfg.ifs {
                if (ic.level & 1) == 0 {
                    continue;
                }
                let Some(iface) = dest_dev.interfaces.get(&ic.if_name) else {
                    continue;
                };
                if !iface.is_up() || iface.routing_instance.as_deref() != dvrf.as_deref() {
                    continue;
                }
                let m = cost.saturating_add(ic.l1_metric);
                for cidr in &iface.ipv6 {
                    if !is_ipv6_link_local(cidr.addr) {
                        let net = ipv6_network_cidr(*cidr);
                        if !local_nets_v6.contains(&net) {
                            insert_or_merge_isis_route_v6(
                                &mut routes_v6,
                                net,
                                15,
                                m,
                                root_vrf.as_deref(),
                                hops,
                            );
                        }
                    }
                }
            }
            if !root_has_l2 && l1l2_attached_v6.contains(dnode) {
                let def_pfx = Ipv6Cidr {
                    addr: Ipv6Addr::UNSPECIFIED,
                    prefix_len: 0,
                };
                insert_or_merge_isis_route_v6(
                    &mut routes_v6,
                    def_pfx,
                    15,
                    cost,
                    root_vrf.as_deref(),
                    hops,
                );
            }
            collect_external_v6(
                dest_dev,
                dvrf.as_deref(),
                dest_cfg,
                cost,
                160,
                hops,
                &mut routes_v6,
            );
        }

        // 2. Level-2 IPv6 SPF routes (pref 18)
        for (dnode, &cost) in &dist_l2 {
            if dnode == root {
                continue;
            }
            let Some(hops) = hops_l2.get(dnode) else {
                continue;
            };
            let (did, dvrf) = dnode;
            let dest_dev = &topo.devices[did];
            let dest_cfg = &cfgs[dnode];
            for ic in &dest_cfg.ifs {
                let Some(iface) = dest_dev.interfaces.get(&ic.if_name) else {
                    continue;
                };
                if !iface.is_up() || iface.routing_instance.as_deref() != dvrf.as_deref() {
                    continue;
                }
                let m = cost.saturating_add(ic.l2_metric);
                for cidr in &iface.ipv6 {
                    if !is_ipv6_link_local(cidr.addr) {
                        let net = ipv6_network_cidr(*cidr);
                        if !local_nets_v6.contains(&net) {
                            insert_or_merge_isis_route_v6(
                                &mut routes_v6,
                                net,
                                18,
                                m,
                                root_vrf.as_deref(),
                                hops,
                            );
                        }
                    }
                }
            }
            if let Some(leaked) = l1_leaked_v6_by_node.get(dnode) {
                for &(net, sub_cost) in leaked {
                    if !local_nets_v6.contains(&net) {
                        insert_or_merge_isis_route_v6(
                            &mut routes_v6,
                            net,
                            18,
                            cost.saturating_add(sub_cost),
                            root_vrf.as_deref(),
                            hops,
                        );
                    }
                }
            }
            collect_external_v6(
                dest_dev,
                dvrf.as_deref(),
                dest_cfg,
                cost,
                165,
                hops,
                &mut routes_v6,
            );
        }

        if let Some(mdev) = topo.devices.get_mut(root_id) {
            mdev.dynamic_routes_v6.extend(routes_v6.into_values());
        }
    }

    for (did, adjs) in adjs_out {
        if let Some(mdev) = topo.devices.get_mut(&did) {
            mdev.isis_adjacencies = adjs;
        }
    }
}

#[derive(Clone)]
struct RipIfaceCfg {
    if_name: String,
    export_policies: Vec<String>,
}

type RipNode = (DeviceId, Option<String>);

fn parse_rip_cfg(dev: &Device, vrf: Option<&str>) -> Option<Vec<RipIfaceCfg>> {
    let active = expanded_active(dev)?;
    let scope = if let Some(vname) = vrf {
        active
            .get_path(&["routing-instances".into(), vname.into()])
            .filter(|n| n.active)?
    } else {
        active.as_ref()
    };
    let rip_root = scope
        .get_path(&["protocols".into(), "rip".into()])
        .filter(|n| n.active)?;
    if rip_root.children.get("disable").is_some_and(|n| n.active) {
        return None;
    }
    let global_exports: Vec<String> = rip_root
        .children
        .get("export")
        .filter(|n| n.active)
        .map(active_keys_ordered)
        .unwrap_or_default();
    let rnode = rip_root.children.get("group").filter(|n| n.active)?;
    let mut ifs = Vec::new();
    for gnode in rnode.children.values().filter(|n| n.active) {
        if gnode.children.get("disable").is_some_and(|n| n.active) {
            continue;
        }
        let g_exp = gnode
            .children
            .get("export")
            .filter(|n| n.active)
            .map(active_keys_ordered)
            .unwrap_or_default();
        let export_policies = if !g_exp.is_empty() {
            g_exp
        } else {
            global_exports.clone()
        };
        if let Some(nroot) = gnode.children.get("neighbor").filter(|n| n.active) {
            for (nname, nc) in &nroot.children {
                if !nc.active || nc.children.get("disable").is_some_and(|n| n.active) {
                    continue;
                }
                if nname == "all" {
                    for (ifn, iface) in &dev.interfaces {
                        if iface.routing_instance.as_deref() == vrf
                            && !iface.ipv4.is_empty()
                            && !is_loopback_if(ifn)
                        {
                            ifs.push(RipIfaceCfg {
                                if_name: crate::protocols::security::normalize_protocol_if_name(
                                    ifn,
                                ),
                                export_policies: export_policies.clone(),
                            });
                        }
                    }
                } else {
                    ifs.push(RipIfaceCfg {
                        if_name: crate::protocols::security::normalize_protocol_if_name(nname),
                        export_policies: export_policies.clone(),
                    });
                }
            }
        }
    }
    (!ifs.is_empty()).then_some(ifs)
}

pub fn recompute_rip(topo: &mut Topology) {
    // Clear only RIP routes & neighbors so multi-round convergence preserves other protocols
    for dev in topo.devices.values_mut() {
        dev.dynamic_routes
            .retain(|r| r.protocol != RoutingProtocol::Rip);
        dev.rip_neighbors.clear();
    }

    let mut rip_ifs: BTreeMap<RipNode, Vec<RipIfaceCfg>> = BTreeMap::new();
    for (&did, dev) in &topo.devices {
        if let Some(ifs) = parse_rip_cfg(dev, None) {
            rip_ifs.insert((did, None), ifs);
        }
        for vrf_name in dev.routing_instances.keys() {
            if let Some(ifs) = parse_rip_cfg(dev, Some(vrf_name)) {
                rip_ifs.insert((did, Some(vrf_name.clone())), ifs);
            }
        }
    }
    if rip_ifs.is_empty() {
        return;
    }

    let mut neigh_map: BTreeMap<DeviceId, Vec<RipNeighbor>> = BTreeMap::new();
    // (local_if, peer_node, peer_ip, peer_export_policies)
    type RipAdjEdge = (String, RipNode, Ipv4Addr, Vec<String>);
    let mut adj: BTreeMap<RipNode, Vec<RipAdjEdge>> = BTreeMap::new();

    for (unode, ifs) in &rip_ifs {
        let (uid, u_vrf) = unode;
        let udev = &topo.devices[uid];
        for icfg in ifs {
            let local_if = &icfg.if_name;
            if !udev
                .interfaces
                .get(local_if)
                .is_some_and(|i| i.is_up() && i.routing_instance.as_deref() == u_vrf.as_deref())
            {
                continue;
            }
            if !crate::protocols::security::allows_host_inbound_protocol_for_dev(
                udev, local_if, "rip",
            ) {
                continue;
            }
            for (vid, v_if, pip) in discover_l2_peers_v4(topo, *uid, local_if) {
                let vdev = &topo.devices[&vid];
                if !crate::protocols::security::allows_host_inbound_protocol_for_dev(
                    vdev, &v_if, "rip",
                ) {
                    continue;
                }
                let v_vrf = vdev
                    .interfaces
                    .get(&v_if)
                    .and_then(|i| i.routing_instance.clone());
                let vnode = (vid, v_vrf);
                if let Some(v_icfg) = rip_ifs
                    .get(&vnode)
                    .and_then(|vifs| vifs.iter().find(|vi| vi.if_name == v_if))
                {
                    adj.entry(unode.clone()).or_default().push((
                        local_if.clone(),
                        vnode,
                        pip,
                        v_icfg.export_policies.clone(),
                    ));
                    neigh_map.entry(*uid).or_default().push(RipNeighbor {
                        interface: local_if.clone(),
                        peer_ip: pip,
                        metric: 1,
                    });
                }
            }
        }
    }

    #[derive(Clone)]
    struct RipTableEntry {
        route: DynamicRoute,
        source_proto: RoutingProtocol,
        source_if: Option<String>,
    }

    let mut tables: BTreeMap<RipNode, BTreeMap<Ipv4Cidr, RipTableEntry>> = BTreeMap::new();
    for node in rip_ifs.keys() {
        let (did, vrf) = node;
        let dev = &topo.devices[did];
        let mut t = BTreeMap::new();
        for (ifn, cidr) in dev.l3_ips_in_vrf(vrf.as_deref()) {
            let net = cidr.network_cidr();
            t.insert(
                net,
                RipTableEntry {
                    route: DynamicRoute {
                        protocol: RoutingProtocol::Rip,
                        prefix: net,
                        next_hop_ip: cidr.addr,
                        egress_if: String::new(),
                        preference: 100,
                        metric: 0,
                        vrf: vrf.clone(),
                        mpls_push_labels: Vec::new(),
                        as_path: Vec::new(),
                        local_pref: 100,
                        med: 0,
                        ecmp_next_hops: Vec::new(),
                    },
                    source_proto: RoutingProtocol::Direct,
                    source_if: Some(ifn),
                },
            );
        }
        let statics: &[StaticRoute] = if let Some(vn) = vrf.as_deref() {
            dev.routing_instances
                .get(vn)
                .map(|ri| ri.static_routes.as_slice())
                .unwrap_or(&[])
        } else {
            dev.static_routes.as_slice()
        };
        for sr in statics {
            let (RouteNextHop::Ip(_)
            | RouteNextHop::Interface(_)
            | RouteNextHop::Discard
            | RouteNextHop::Reject) = sr.next_hop
            else {
                continue;
            };
            if !is_static_route_active_v4(dev, vrf.as_deref(), sr) {
                continue;
            }
            t.entry(sr.prefix).or_insert_with(|| RipTableEntry {
                route: DynamicRoute {
                    protocol: RoutingProtocol::Rip,
                    prefix: sr.prefix,
                    next_hop_ip: Ipv4Addr::UNSPECIFIED,
                    egress_if: String::new(),
                    preference: 100,
                    metric: 0,
                    vrf: vrf.clone(),
                    mpls_push_labels: Vec::new(),
                    as_path: Vec::new(),
                    local_pref: 100,
                    med: 0,
                    ecmp_next_hops: Vec::new(),
                },
                source_proto: RoutingProtocol::Static,
                source_if: None,
            });
        }
        for dr in &dev.dynamic_routes {
            if dr.vrf.as_deref() == vrf.as_deref()
                && !matches!(dr.protocol, RoutingProtocol::Rip | RoutingProtocol::Ldp)
            {
                let pproto = if dr.protocol == RoutingProtocol::L3Vpn {
                    RoutingProtocol::Bgp
                } else {
                    dr.protocol
                };
                t.entry(dr.prefix).or_insert_with(|| RipTableEntry {
                    route: DynamicRoute {
                        protocol: RoutingProtocol::Rip,
                        prefix: dr.prefix,
                        next_hop_ip: dr.next_hop_ip,
                        egress_if: String::new(),
                        preference: 100,
                        metric: 0,
                        vrf: vrf.clone(),
                        mpls_push_labels: Vec::new(),
                        as_path: Vec::new(),
                        local_pref: 100,
                        med: 0,
                        ecmp_next_hops: Vec::new(),
                    },
                    source_proto: pproto,
                    source_if: Some(dr.egress_if.clone()),
                });
            }
        }
        tables.insert(node.clone(), t);
    }

    // Full 15-hop RIP diameter convergence obeying Junos default reject-all RIP export policy!
    for _ in 0..16 {
        let mut updates: Vec<(RipNode, Ipv4Cidr, RipTableEntry)> = Vec::new();
        for (unode, edges) in &adj {
            let (_, u_vrf) = unode;
            for (u_if, vnode, pip, peer_exports) in edges {
                // Authentic Junos OS RIP default export policy: REJECT ALL unless an explicit
                // `export` policy is configured on the group or protocol!
                if peer_exports.is_empty() {
                    continue;
                }
                let vdev = &topo.devices[&vnode.0];
                let v_pol_opts = effective_policy_options(vdev);
                if let Some(vtbl) = tables.get(vnode) {
                    for (net, ve) in vtbl {
                        let mut adv_metric = ve.route.metric.saturating_add(1);
                        let mut accepted = false;
                        for pol in peer_exports {
                            let ev = evaluate_export_policy_with_if(
                                &v_pol_opts,
                                pol,
                                *net,
                                Some(ve.source_proto),
                                ve.source_if.as_deref(),
                            );
                            match ev.decision {
                                PolicyEvalDecision::Accept => {
                                    if let Some(m) = ev.metric {
                                        adv_metric = m.max(1);
                                    }
                                    accepted = true;
                                    break;
                                }
                                PolicyEvalDecision::Reject => {
                                    accepted = false;
                                    break;
                                }
                                PolicyEvalDecision::NextPolicy => {
                                    if let Some(m) = ev.metric {
                                        adv_metric = m.max(1);
                                    }
                                }
                            }
                        }
                        if !accepted || adv_metric >= 16 {
                            continue;
                        }
                        let better = tables[unode].get(net).is_none_or(|cur| {
                            cur.source_proto == RoutingProtocol::Rip
                                && adv_metric < cur.route.metric
                        });
                        if better {
                            updates.push((
                                unode.clone(),
                                *net,
                                RipTableEntry {
                                    route: DynamicRoute {
                                        protocol: RoutingProtocol::Rip,
                                        prefix: *net,
                                        next_hop_ip: *pip,
                                        egress_if: u_if.clone(),
                                        preference: 100,
                                        metric: adv_metric,
                                        vrf: u_vrf.clone(),
                                        mpls_push_labels: Vec::new(),
                                        as_path: Vec::new(),
                                        local_pref: 100,
                                        med: 0,
                                        ecmp_next_hops: Vec::new(),
                                    },
                                    source_proto: RoutingProtocol::Rip,
                                    source_if: Some(u_if.clone()),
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
        for (unode, net, entry) in updates {
            tables.get_mut(&unode).unwrap().insert(net, entry);
        }
    }

    for ((did, vrf), tbl) in tables {
        let local_nets: Vec<Ipv4Cidr> = topo.devices[&did]
            .l3_ips_in_vrf(vrf.as_deref())
            .into_iter()
            .map(|(_, c)| c.network_cidr())
            .collect();
        if let Some(mdev) = topo.devices.get_mut(&did) {
            for (net, e) in tbl {
                if e.source_proto == RoutingProtocol::Rip
                    && e.route.metric > 0
                    && !local_nets.contains(&net)
                {
                    mdev.dynamic_routes.push(e.route);
                }
            }
        }
    }
    for (did, neighs) in neigh_map {
        if let Some(mdev) = topo.devices.get_mut(&did) {
            mdev.rip_neighbors = neighs;
        }
    }
}

#[derive(Clone)]
struct BgpGroupNeighborCfg {
    group: String,
    peer_ip: Ipv4Addr,
    peer_ip_v6: Option<Ipv6Addr>,
    peer_as: u32,
    global_as: u32,
    local_as: Option<u32>,
    local_as_no_prepend_global: bool,
    local_as_private: bool,
    local_as_alias: bool,
    is_ibgp: bool,
    local_address: Option<Ipv4Addr>,
    local_address_v6: Option<Ipv6Addr>,
    export_policies: Vec<String>,
    import_policies: Vec<String>,
    cluster_id: Option<Ipv4Addr>,
    multihop_ttl: Option<u8>,
    no_nexthop_change: bool,
    multipath: bool,
    multipath_multiple_as: bool,
    as_override: bool,
    /// Junos `loops N` (`N >= 1`): default 1 (0 occurrences of own AS permitted;
    /// reject if `loop_count >= allow_loops`). `loops 2` permits 1 occurrence.
    allow_loops: u8,
    families: Vec<String>,
    ipv6_labeled_explicit_null: bool,
}

impl BgpGroupNeighborCfg {
    fn peering_as(&self) -> u32 {
        self.local_as.unwrap_or(self.global_as)
    }

    fn is_rr_client(&self) -> bool {
        self.is_ibgp && self.cluster_id.is_some()
    }
}

struct BgpRouterCfg {
    router_id: Ipv4Addr,
    cluster_ids: Vec<Ipv4Addr>,
    neighbors: Vec<BgpGroupNeighborCfg>,
}

impl BgpRouterCfg {
    fn primary_cluster_id(&self) -> Option<Ipv4Addr> {
        self.cluster_ids.first().copied()
    }
}

type BgpNode = (DeviceId, Option<String>);

fn parse_bgp_families_ext(node: &ConfigNode) -> Option<(Vec<String>, bool)> {
    let fam = node.children.get("family").filter(|n| n.active)?;
    let mut list = Vec::new();
    let mut ipv6_explicit_null = false;
    if let Some(inet) = fam.children.get("inet").filter(|n| n.active) {
        if inet.children.is_empty() || inet.children.get("unicast").is_some_and(|n| n.active) {
            list.push("inet-unicast".into());
        }
    }
    if let Some(inet6) = fam.children.get("inet6").filter(|n| n.active) {
        if inet6.children.is_empty() || inet6.children.get("unicast").is_some_and(|n| n.active) {
            list.push("inet6-unicast".into());
        }
        if let Some(lu) = inet6
            .children
            .get("labeled-unicast")
            .filter(|n| n.active)
        {
            list.push("inet6-labeled-unicast".into());
            if lu.children.get("explicit-null").is_some_and(|n| n.active) {
                ipv6_explicit_null = true;
            }
        }
    }
    if fam.children.get("inet-vpn").is_some_and(|n| n.active) {
        list.push("inet-vpn".into());
    }
    if fam.children.get("inet6-vpn").is_some_and(|n| n.active) {
        list.push("inet6-vpn".into());
    }
    if let Some(evpn) = fam.children.get("evpn").filter(|n| n.active) {
        if evpn.children.is_empty() || evpn.children.get("signaling").is_some_and(|n| n.active) {
            list.push("evpn".into());
        }
    }
    let has_active_family_child = fam.children.values().any(|c| c.active);
    if !list.is_empty() || has_active_family_child {
        Some((list, ipv6_explicit_null))
    } else {
        None
    }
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
        .map(|v| v.max(1))
}

fn parse_origin_code(s: &str) -> Option<u8> {
    match s.to_ascii_lowercase().as_str() {
        "igp" => Some(0),
        "egp" => Some(1),
        "incomplete" => Some(2),
        _ => None,
    }
}

fn parse_bgp_cfg(dev: &Device, vrf: Option<&str>) -> Option<BgpRouterCfg> {
    let active = expanded_active(dev)?;
    let scope = if let Some(vname) = vrf {
        active
            .get_path(&["routing-instances".into(), vname.into()])
            .filter(|n| n.active)?
    } else {
        active.as_ref()
    };
    let bgp_node = scope
        .get_path(&["protocols".into(), "bgp".into()])
        .filter(|n| n.active)?;
    if bgp_node.children.get("disable").is_some_and(|n| n.active) {
        return None;
    }

    let as_node = scope
        .get_path(&["routing-options".into(), "autonomous-system".into()])
        .filter(|n| n.active)
        .or_else(|| {
            active
                .get_path(&["routing-options".into(), "autonomous-system".into()])
                .filter(|n| n.active)
        });
    let global_as_pair = as_node.and_then(|an| {
        an.children
            .iter()
            .filter(|(_, c)| c.active)
            .find_map(|(k, c)| k.parse::<u32>().ok().map(|asn| (asn, c)))
    });
    let global_as = global_as_pair.map(|(asn, _)| asn);

    let router_id = scope
        .get_path(&["routing-options".into(), "router-id".into()])
        .filter(|n| n.active)
        .and_then(first_active_key)
        .and_then(|s| s.parse::<Ipv4Addr>().ok())
        .or_else(|| {
            active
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
        .or_else(|| dev.l3_ips_in_vrf(vrf).first().map(|(_, c)| c.addr))
        .or_else(|| dev.primary_l3_ips().first().map(|(_, c)| c.addr))
        .unwrap_or_else(|| {
            let raw = dev.id.0;
            Ipv4Addr::new(
                ((raw >> 24) & 0xff) as u8,
                ((raw >> 16) & 0xff) as u8,
                ((raw >> 8) & 0xff) as u8,
                ((raw & 0xff) as u8).max(1),
            )
        });

    let global_loops = as_node
        .and_then(|an| {
            an.children
                .get("loops")
                .filter(|n| n.active)
                .and_then(first_active_key)
                .and_then(|s| s.parse::<u8>().ok())
                .map(|v| v.max(1))
                .or_else(|| global_as_pair.and_then(|(_, c)| parse_loops(c)))
        })
        .or_else(|| parse_loops(bgp_node))
        .unwrap_or(1);

    let bgp_cluster = bgp_node
        .children
        .get("cluster")
        .filter(|n| n.active)
        .and_then(first_active_key)
        .and_then(|s| s.parse::<Ipv4Addr>().ok());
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
    let bgp_families = parse_bgp_families_ext(bgp_node);
    let bgp_multihop = parse_multihop(bgp_node);
    let bgp_multipath = parse_multipath(bgp_node);

    #[derive(Clone, Copy, Default)]
    struct LocalAsSpec {
        asn: Option<u32>,
        loops: Option<u8>,
        no_prepend_global: bool,
        private: bool,
        alias: bool,
    }

    let parse_local_as = |node: &ConfigNode| -> LocalAsSpec {
        let Some(la) = node.children.get("local-as").filter(|n| n.active) else {
            return LocalAsSpec::default();
        };
        let asn_pair = la
            .children
            .iter()
            .filter(|(_, c)| c.active)
            .find_map(|(k, c)| k.parse::<u32>().ok().map(|asn| (asn, c)));
        let check_flag = |flag: &str| -> bool {
            la.children.get(flag).is_some_and(|n| n.active)
                || asn_pair.is_some_and(|(_, c)| c.children.get(flag).is_some_and(|n| n.active))
        };
        let loops = la
            .children
            .get("loops")
            .filter(|n| n.active)
            .and_then(first_active_key)
            .and_then(|s| s.parse::<u8>().ok())
            .map(|v| v.max(1))
            .or_else(|| asn_pair.and_then(|(_, c)| parse_loops(c)));
        LocalAsSpec {
            asn: asn_pair.map(|(a, _)| a),
            loops,
            no_prepend_global: check_flag("no-prepend-global-as"),
            private: check_flag("private"),
            alias: check_flag("alias"),
        }
    };

    let mut cluster_ids: Vec<Ipv4Addr> = Vec::new();
    if let Some(cid) = bgp_cluster {
        cluster_ids.push(cid);
    }

    let mut neighbors = Vec::new();
    if let Some(groot) = bgp_node.children.get("group").filter(|n| n.active) {
        for (gname, gnode) in &groot.children {
            if !gnode.active || gnode.children.get("disable").is_some_and(|n| n.active) {
                continue;
            }
            let g_la = parse_local_as(gnode);
            let Some(eff_global_as) = global_as.or(g_la.asn) else {
                continue;
            };
            let g_peering_as = g_la.asn.unwrap_or(eff_global_as);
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
                    g_peering_as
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
                .and_then(|s| s.parse::<Ipv4Addr>().ok())
                .or(bgp_cluster);
            if let Some(cid) = cluster_id {
                if !cluster_ids.contains(&cid) {
                    cluster_ids.push(cid);
                }
            }
            let group_local_addr = gnode
                .children
                .get("local-address")
                .filter(|n| n.active)
                .and_then(first_active_key)
                .and_then(|s| s.parse::<Ipv4Addr>().ok());
            let group_local_addr_v6 = gnode
                .children
                .get("local-address")
                .filter(|n| n.active)
                .and_then(first_active_key)
                .and_then(|s| s.parse::<Ipv6Addr>().ok());
            let group_multihop = parse_multihop(gnode).or(bgp_multihop);
            let group_multipath = parse_multipath(gnode).or(bgp_multipath);
            let group_as_override = gnode.children.get("as-override").is_some_and(|n| n.active);
            let group_loops = g_la.loops.or_else(|| parse_loops(gnode)).unwrap_or(global_loops);
            let (group_families, group_v6_explicit_null) = parse_bgp_families_ext(gnode)
                .or_else(|| bgp_families.clone())
                .unwrap_or_else(|| (vec!["inet-unicast".into()], false));

            if let Some(nroot) = gnode.children.get("neighbor").filter(|n| n.active) {
                for (ip_str, nnode) in nnode_iter(nroot) {
                    if nnode.children.get("disable").is_some_and(|n| n.active) {
                        continue;
                    }
                    let parsed_peer: Option<(Ipv4Addr, Option<Ipv6Addr>)> =
                        if let Ok(ip4) = ip_str.parse::<Ipv4Addr>() {
                            Some((ip4, None))
                        } else if let Ok(ip6) = ip_str.parse::<Ipv6Addr>() {
                            Some((Ipv4Addr::UNSPECIFIED, Some(ip6)))
                        } else {
                            None
                        };
                    if let Some((peer_ip, peer_ip_v6)) = parsed_peer {
                        let n_la = parse_local_as(nnode);
                        let eff_local_as = n_la.asn.or(g_la.asn);
                        let np_peering_as = eff_local_as.unwrap_or(eff_global_as);
                        let np_as = nnode
                            .children
                            .get("peer-as")
                            .filter(|n| n.active)
                            .and_then(first_active_key)
                            .and_then(|s| s.parse::<u32>().ok())
                            .unwrap_or(if gtype == "internal" && peer_as == g_peering_as {
                                np_peering_as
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
                        let local_address_v6 = nnode
                            .children
                            .get("local-address")
                            .filter(|n| n.active)
                            .and_then(first_active_key)
                            .and_then(|s| s.parse::<Ipv6Addr>().ok())
                            .or(group_local_addr_v6);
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
                        let allow_loops = n_la
                            .loops
                            .or_else(|| parse_loops(nnode))
                            .unwrap_or(group_loops);
                        let (families, ipv6_labeled_explicit_null) = parse_bgp_families_ext(nnode)
                            .unwrap_or_else(|| (group_families.clone(), group_v6_explicit_null));
                        let n_cluster = nnode
                            .children
                            .get("cluster")
                            .filter(|n| n.active)
                            .and_then(first_active_key)
                            .and_then(|s| s.parse::<Ipv4Addr>().ok())
                            .or(cluster_id);
                        if let Some(cid) = n_cluster {
                            if !cluster_ids.contains(&cid) {
                                cluster_ids.push(cid);
                            }
                        }
                        let is_ibgp = np_as == np_peering_as;
                        neighbors.push(BgpGroupNeighborCfg {
                            group: gname.clone(),
                            peer_ip,
                            peer_ip_v6,
                            peer_as: np_as,
                            global_as: eff_global_as,
                            local_as: eff_local_as,
                            local_as_no_prepend_global: n_la.no_prepend_global
                                || g_la.no_prepend_global,
                            local_as_private: n_la.private || g_la.private,
                            local_as_alias: n_la.alias || g_la.alias,
                            is_ibgp,
                            local_address,
                            local_address_v6,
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
                            cluster_id: n_cluster,
                            multihop_ttl,
                            no_nexthop_change,
                            multipath,
                            multipath_multiple_as,
                            as_override,
                            allow_loops,
                            families,
                            ipv6_labeled_explicit_null,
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
        router_id,
        cluster_ids,
        neighbors,
    })
}

fn nnode_iter(nroot: &ConfigNode) -> Vec<(&String, &ConfigNode)> {
    nroot.children.iter().filter(|(_, n)| n.active).collect()
}

fn resolve_igp_direct_in_vrf(
    dev: &Device,
    vrf: Option<&str>,
    ip: Ipv4Addr,
) -> Option<(String, Ipv4Addr)> {
    for (ifn, cidr) in dev.l3_ips_in_vrf(vrf) {
        if cidr.contains(ip) {
            return Some((ifn, ip));
        }
    }
    None
}

/// Resolves a BGP protocol next-hop against `inet.3` (LDP LSPs, for BGP-free MPLS cores)
/// when `vrf.is_none()`, returning `(egress_if, next_hop_ip, mpls_push_labels, metric)`.
fn resolve_inet3_lsp(
    dev: &Device,
    vrf: Option<&str>,
    target_ip: Ipv4Addr,
) -> Option<(String, Ipv4Addr, Vec<u32>, u32)> {
    if vrf.is_some() {
        return None;
    }
    let mut best: Option<(u8, u32, u32, String, Ipv4Addr, Vec<u32>)> = None;
    for dr in &dev.dynamic_routes {
        if dr.protocol == RoutingProtocol::Ldp
            && (dr.vrf.is_none() || dr.vrf.as_deref() == Some("inet.3"))
            && dr.prefix.contains(target_ip)
        {
            let better = best.as_ref().is_none_or(|(pl, pr, m, _, _, _)| {
                dr.prefix.prefix_len > *pl
                    || (dr.prefix.prefix_len == *pl
                        && (dr.preference < *pr || (dr.preference == *pr && dr.metric < *m)))
            });
            if better {
                best = Some((
                    dr.prefix.prefix_len,
                    dr.preference,
                    dr.metric,
                    dr.egress_if.clone(),
                    dr.next_hop_ip,
                    dr.mpls_push_labels.clone(),
                ));
            }
        }
    }
    best.map(|(_, _, m, eif, nh, labels)| (eif, nh, labels, m))
}

/// Resolves `target_ip` inside `vrf` (using Direct, Static, IGP, and optional Underlay BGP),
/// returning `(hops, igp_metric)`.
fn resolve_next_hops_with_metric(
    dev: &Device,
    vrf: Option<&str>,
    target_ip: Ipv4Addr,
    underlay_routes: Option<&[DynamicRoute]>,
) -> (Vec<(String, Ipv4Addr)>, u32) {
    for (ifn, cidr) in dev.l3_ips_in_vrf(vrf) {
        if cidr.contains(target_ip) {
            return (vec![(ifn, target_ip)], 0);
        }
    }
    let mut best_key: Option<(u8, u32, u32)> = None;
    let mut hops: Vec<(String, Ipv4Addr)> = Vec::new();
    let mut consider = |plen: u8, pref: u32, metric: u32, cand_hops: &[(String, Ipv4Addr)]| {
        if cand_hops.is_empty() {
            return;
        }
        let better = best_key.is_none_or(|(bpl, bpr, bm)| {
            plen > bpl || (plen == bpl && (pref < bpr || (pref == bpr && metric < bm)))
        });
        let tied = best_key == Some((plen, pref, metric));
        if better {
            best_key = Some((plen, pref, metric));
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

    let statics: &[StaticRoute] = if let Some(vn) = vrf {
        dev.routing_instances
            .get(vn)
            .map(|ri| ri.static_routes.as_slice())
            .unwrap_or(&[])
    } else {
        dev.static_routes.as_slice()
    };
    for sr in statics {
        if sr.prefix.contains(target_ip) {
            if let Some((nh, ifn)) = resolve_static_route_v4(dev, vrf, sr) {
                if !matches!(ifn.as_str(), "Discard" | "Reject" | "") {
                    consider(sr.prefix.prefix_len, sr.preference, 0, &[(ifn, nh)]);
                }
            }
        }
    }
    for dr in &dev.dynamic_routes {
        if dr.vrf.as_deref() == vrf
            && !matches!(
                dr.protocol,
                RoutingProtocol::Bgp | RoutingProtocol::Ldp | RoutingProtocol::L3Vpn
            )
            && dr.prefix.contains(target_ip)
        {
            let mut list = vec![(dr.egress_if.clone(), dr.next_hop_ip)];
            for (enh, eif) in &dr.ecmp_next_hops {
                list.push((eif.clone(), *enh));
            }
            consider(dr.prefix.prefix_len, dr.preference, dr.metric, &list);
        }
    }
    if let Some(u_routes) = underlay_routes {
        for dr in u_routes {
            if dr.vrf.as_deref() == vrf && dr.prefix.contains(target_ip) {
                let mut list = vec![(dr.egress_if.clone(), dr.next_hop_ip)];
                for (enh, eif) in &dr.ecmp_next_hops {
                    list.push((eif.clone(), *enh));
                }
                consider(dr.prefix.prefix_len, dr.preference, dr.metric, &list);
            }
        }
    }
    let metric = best_key.map(|(_, _, m)| m).unwrap_or(u32::MAX);
    (hops, metric)
}

fn resolve_bgp_nexthop_igp_metric(
    dev: &Device,
    vrf: Option<&str>,
    target_ip: Ipv4Addr,
    underlay_routes: Option<&[DynamicRoute]>,
) -> Option<u32> {
    if let Some((_, _, _, m)) = resolve_inet3_lsp(dev, vrf, target_ip) {
        return Some(m);
    }
    let (hops, m) = resolve_next_hops_with_metric(dev, vrf, target_ip, underlay_routes);
    (!hops.is_empty()).then_some(m)
}

#[derive(Clone, PartialEq, Eq)]
struct BgpRibEntry {
    prefix: Ipv4Cidr,
    next_hop: Ipv4Addr,
    as_path: Vec<u32>,
    communities: Vec<String>,
    local_pref: u32,
    med: u32,
    /// RFC 4271 ORIGIN: 0 = IGP, 1 = EGP, 2 = Incomplete
    origin: u8,
    learned_from_ibgp: bool,
    learned_from_rr_client: bool,
    learned_rr_cluster_id: Option<Ipv4Addr>,
    originator_id: Option<Ipv4Addr>,
    cluster_list: Vec<Ipv4Addr>,
    peer_router_id: Ipv4Addr,
    source_proto: RoutingProtocol,
    source_if: Option<String>,
    /// Route table preference (Direct=0, Static=sr.pref, OSPF=10, ..., BGP=170)
    preference: u32,
    is_seeded_l3vpn: bool,
    learned_from_peer: Option<BgpNode>,
    learned_from_peer_ip: Option<Ipv4Addr>,
    multipath_enabled: bool,
    multipath_multiple_as: bool,
}

fn has_well_known_community(communities: &[String], name: &str, numeric: &str) -> bool {
    communities
        .iter()
        .any(|c| c.eq_ignore_ascii_case(name) || c == numeric)
}

type ActiveBgpSession = (BgpGroupNeighborCfg, BgpNode, Ipv4Addr, Vec<String>);
/// Per-node active best-path RIB (seeded non-BGP route OR winning BGP path(s)).
type BgpActiveRibMap = BTreeMap<BgpNode, BTreeMap<Ipv4Cidr, Vec<BgpRibEntry>>>;
/// Per-node seeded non-BGP (or L3VPN) best active route per prefix.
type BgpSeedMap = BTreeMap<BgpNode, BTreeMap<Ipv4Cidr, BgpRibEntry>>;
/// Per-node Adj-RIB-In storing every valid received BGP route keyed by `(peer_node, peer_ip, prefix)`.
type BgpAdjRibInMap = BTreeMap<BgpNode, BTreeMap<(BgpNode, Ipv4Addr, Ipv4Cidr), BgpRibEntry>>;

type BgpSessionEvalResult = (
    BTreeMap<BgpNode, Vec<ActiveBgpSession>>,
    BTreeMap<BgpNode, Vec<BgpPeerState>>,
    BTreeMap<(BgpNode, Ipv4Addr), BgpNode>,
);
type BgpCollectedRoutes = (
    BTreeMap<BgpNode, Vec<DynamicRoute>>,
    BTreeMap<BgpNode, BTreeMap<(BgpNode, Ipv4Addr), usize>>,
);

fn evaluate_bgp_sessions(
    topo: &Topology,
    cfgs: &BTreeMap<BgpNode, BgpRouterCfg>,
    underlay_routes: Option<&BTreeMap<BgpNode, Vec<DynamicRoute>>>,
) -> BgpSessionEvalResult {
    // Map each IPv4 address to all owning BgpNodes (supports overlapping VRF IPs!)
    let mut ip_owners: BTreeMap<Ipv4Addr, Vec<BgpNode>> = BTreeMap::new();
    for (&did, dev) in &topo.devices {
        for iface in dev.interfaces.values().filter(|i| i.is_up()) {
            let node = (did, iface.routing_instance.clone());
            for cidr in &iface.ipv4 {
                let entry = ip_owners.entry(cidr.addr).or_default();
                if !entry.contains(&node) {
                    entry.push(node.clone());
                }
            }
        }
    }

    let mut active_sessions: BTreeMap<BgpNode, Vec<ActiveBgpSession>> = BTreeMap::new();
    let mut peer_states: BTreeMap<BgpNode, Vec<BgpPeerState>> = BTreeMap::new();
    let mut peer_dev_lookup: BTreeMap<(BgpNode, Ipv4Addr), BgpNode> = BTreeMap::new();

    for (unode, ucfg) in cfgs {
        let (uid, u_vrf) = unode;
        let udev = &topo.devices[uid];
        let u_underlay = underlay_routes.and_then(|m| m.get(unode)).map(Vec::as_slice);
        for ncfg in &ucfg.neighbors {
            if ncfg.peer_ip_v6.is_some() {
                continue;
            }
            let local_src_valid = ncfg.local_address.is_none_or(|la| {
                udev.l3_ips_in_vrf(u_vrf.as_deref())
                    .iter()
                    .any(|(_, c)| c.addr == la)
            });
            let u_hops: Vec<(String, Ipv4Addr)> = if !ncfg.is_ibgp && ncfg.multihop_ttl.is_none() {
                resolve_igp_direct_in_vrf(udev, u_vrf.as_deref(), ncfg.peer_ip)
                    .into_iter()
                    .collect()
            } else {
                resolve_next_hops_with_metric(udev, u_vrf.as_deref(), ncfg.peer_ip, u_underlay).0
            };
            let u_inbound_ok = u_hops.iter().any(|(uif, _)| {
                crate::protocols::security::allows_host_inbound_protocol_for_dev(udev, uif, "bgp")
            });

            // Authentic Junos TCP source IP selection:
            // If `local-address` is configured, source IP is strictly `local-address`;
            // otherwise source IP is the egress interface IP(s) used to reach `peer_ip`!
            let egress_ips: Vec<Ipv4Addr> = u_hops
                .iter()
                .filter_map(|(ifn, _)| udev.interfaces.get(ifn))
                .flat_map(|i| i.ipv4.iter().map(|c| c.addr))
                .collect();
            let mut expected_local_src = ncfg
                .local_address
                .or_else(|| egress_ips.first().copied())
                .unwrap_or(Ipv4Addr::UNSPECIFIED);

            // Candidate peer nodes owning `ncfg.peer_ip`:
            // Prefer exact L2-discovered peer on direct links (handles overlapping VRF subnets!),
            // otherwise check matching VRF / global owners of `ncfg.peer_ip`.
            let mut candidate_peers: Vec<BgpNode> = Vec::new();
            for (uif, _) in &u_hops {
                for (pid, p_if, pip) in discover_l2_peers_v4(topo, *uid, uif) {
                    if pip == ncfg.peer_ip {
                        let pvrf = topo.devices[&pid]
                            .interfaces
                            .get(&p_if)
                            .and_then(|i| i.routing_instance.clone());
                        let pnode = (pid, pvrf);
                        if !candidate_peers.contains(&pnode) {
                            candidate_peers.push(pnode);
                        }
                    }
                }
            }
            if let Some(owners) = ip_owners.get(&ncfg.peer_ip) {
                for owner in owners {
                    if owner != unode
                        && (owner.1 == *u_vrf || !ncfg.is_ibgp)
                        && !candidate_peers.contains(owner)
                    {
                        candidate_peers.push(owner.clone());
                    }
                }
                for owner in owners {
                    if owner != unode && !candidate_peers.contains(owner) {
                        candidate_peers.push(owner.clone());
                    }
                }
            }

            let mut matched_families: Vec<String> = Vec::new();
            let mut matched_peer_node: Option<BgpNode> = None;

            if local_src_valid && u_inbound_ok {
                'peer_search: for pnode in candidate_peers {
                    if pnode == *unode {
                        continue;
                    }
                    let Some(pcfg) = cfgs.get(&pnode) else {
                        continue;
                    };
                    let (pid, p_vrf) = &pnode;
                    let pdev = &topo.devices[pid];
                    let p_underlay = underlay_routes
                        .and_then(|m| m.get(&pnode))
                        .map(Vec::as_slice);

                    for pn in &pcfg.neighbors {
                        if pn.peer_ip_v6.is_some() {
                            continue;
                        }
                        if pn.peer_as != ncfg.peering_as() || ncfg.peer_as != pn.peering_as() {
                            continue;
                        }
                        // Enforce strict source IP match (fixes iBGP loopback without `local-address`!)
                        let u_src_matches_p = match ncfg.local_address {
                            Some(la) => pn.peer_ip == la,
                            None => egress_ips.contains(&pn.peer_ip),
                        };
                        if !u_src_matches_p {
                            continue;
                        }
                        let p_hops: Vec<(String, Ipv4Addr)> =
                            if !pn.is_ibgp && pn.multihop_ttl.is_none() {
                                resolve_igp_direct_in_vrf(pdev, p_vrf.as_deref(), pn.peer_ip)
                                    .into_iter()
                                    .collect()
                            } else {
                                resolve_next_hops_with_metric(
                                    pdev,
                                    p_vrf.as_deref(),
                                    pn.peer_ip,
                                    p_underlay,
                                )
                                .0
                            };
                        if !p_hops.iter().any(|(pif, _)| {
                            crate::protocols::security::allows_host_inbound_protocol_for_dev(
                                pdev, pif, "bgp",
                            )
                        }) {
                            continue;
                        }
                        let p_egress_ips: Vec<Ipv4Addr> = p_hops
                            .iter()
                            .filter_map(|(ifn, _)| pdev.interfaces.get(ifn))
                            .flat_map(|i| i.ipv4.iter().map(|c| c.addr))
                            .collect();
                        let p_src_matches_u = match pn.local_address {
                            Some(pla) => ncfg.peer_ip == pla,
                            None => p_egress_ips.contains(&ncfg.peer_ip),
                        };
                        if !p_src_matches_u {
                            continue;
                        }

                        let common: Vec<String> = ncfg
                            .families
                            .iter()
                            .filter(|f| pn.families.contains(f))
                            .cloned()
                            .collect();
                        if !common.is_empty() {
                            expected_local_src = ncfg.local_address.unwrap_or(pn.peer_ip);
                            matched_peer_node = Some(pnode.clone());
                            matched_families = common;
                            break 'peer_search;
                        }
                    }
                }
            }

            let peer_ok = matched_peer_node.is_some();
            if let Some(pnode) = matched_peer_node {
                active_sessions.entry(unode.clone()).or_default().push((
                    ncfg.clone(),
                    pnode.clone(),
                    expected_local_src,
                    matched_families.clone(),
                ));
                peer_dev_lookup.insert((unode.clone(), ncfg.peer_ip), pnode);
            }
            peer_states.entry(unode.clone()).or_default().push(BgpPeerState {
                group: ncfg.group.clone(),
                peer_ip: ncfg.peer_ip,
                peer_as: ncfg.peer_as,
                local_as: ncfg.peering_as(),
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
                peer_ip_v6: None,
                local_ip_v6: None,
                active_prefixes_v6: 0,
                received_prefixes_v6: 0,
            });
        }
    }

    (active_sessions, peer_states, peer_dev_lookup)
}

fn seed_bgp_ribs(topo: &Topology, cfgs: &BTreeMap<BgpNode, BgpRouterCfg>) -> BgpSeedMap {
    let mut seeds: BgpSeedMap = BTreeMap::new();
    for (node, cfg) in cfgs {
        let (uid, vrf) = node;
        let dev = &topo.devices[uid];
        let mut r: BTreeMap<Ipv4Cidr, BgpRibEntry> = BTreeMap::new();

        let mut insert_seed = |entry: BgpRibEntry| {
            let pfx = entry.prefix;
            match r.get(&pfx) {
                None => {
                    r.insert(pfx, entry);
                }
                Some(cur) if entry.preference < cur.preference => {
                    r.insert(pfx, entry);
                }
                _ => {}
            }
        };

        for (ifn, cidr) in dev.l3_ips_in_vrf(vrf.as_deref()) {
            insert_seed(BgpRibEntry {
                prefix: cidr.network_cidr(),
                next_hop: cidr.addr,
                as_path: Vec::new(),
                communities: Vec::new(),
                local_pref: 100,
                med: 0,
                origin: 0,
                learned_from_ibgp: false,
                learned_from_rr_client: false,
                learned_rr_cluster_id: None,
                originator_id: None,
                cluster_list: Vec::new(),
                peer_router_id: cfg.router_id,
                source_proto: RoutingProtocol::Direct,
                source_if: Some(ifn),
                preference: 0,
                is_seeded_l3vpn: false,
                learned_from_peer: None,
                learned_from_peer_ip: None,
                multipath_enabled: false,
                multipath_multiple_as: false,
            });
        }

        let statics: &[StaticRoute] = if let Some(vn) = vrf.as_deref() {
            dev.routing_instances
                .get(vn)
                .map(|ri| ri.static_routes.as_slice())
                .unwrap_or(&[])
        } else {
            dev.static_routes.as_slice()
        };
        for sr in statics {
            let nh_opt = resolve_static_route_v4(dev, vrf.as_deref(), sr).map(|(nh, eif)| {
                if !nh.is_unspecified() {
                    nh
                } else if !matches!(eif.as_str(), "Discard" | "Reject" | "") {
                    dev.interfaces
                        .get(&eif)
                        .and_then(|i| i.ipv4.first().map(|c| c.addr))
                        .or_else(|| dev.l3_ips_in_vrf(vrf.as_deref()).first().map(|(_, c)| c.addr))
                        .unwrap_or(Ipv4Addr::UNSPECIFIED)
                } else {
                    dev.l3_ips_in_vrf(vrf.as_deref())
                        .first()
                        .map(|(_, c)| c.addr)
                        .unwrap_or(Ipv4Addr::UNSPECIFIED)
                }
            });
            if let Some(nh) = nh_opt {
                insert_seed(BgpRibEntry {
                    prefix: sr.prefix,
                    next_hop: nh,
                    as_path: Vec::new(),
                    communities: Vec::new(),
                    local_pref: 100,
                    med: 0,
                    origin: 0,
                    learned_from_ibgp: false,
                    learned_from_rr_client: false,
                    learned_rr_cluster_id: None,
                    originator_id: None,
                    cluster_list: Vec::new(),
                    peer_router_id: cfg.router_id,
                    source_proto: RoutingProtocol::Static,
                    source_if: None,
                    preference: sr.preference,
                    is_seeded_l3vpn: false,
                    learned_from_peer: None,
                    learned_from_peer_ip: None,
                    multipath_enabled: false,
                    multipath_multiple_as: false,
                });
            }
        }

        for dr in &dev.dynamic_routes {
            // Never seed LDP (inet.3) or stale BGP into BGP's non-BGP seed table
            if dr.vrf.as_deref() == vrf.as_deref()
                && !matches!(dr.protocol, RoutingProtocol::Bgp | RoutingProtocol::Ldp)
            {
                let is_l3vpn = dr.protocol == RoutingProtocol::L3Vpn;
                // Do NOT auto-set MED = IGP cost! Default MED for IGP->BGP redistribution is 0.
                let seed_med = if is_l3vpn { dr.med } else { 0 };
                let seed_proto = if is_l3vpn {
                    RoutingProtocol::Bgp
                } else {
                    dr.protocol
                };
                let is_agg_or_gen = matches!(
                    dr.protocol,
                    RoutingProtocol::Aggregate | RoutingProtocol::Generate
                );
                let seed_nh = if is_agg_or_gen
                    && (dr.next_hop_ip.is_unspecified()
                        || matches!(dr.egress_if.as_str(), "Discard" | "Reject"))
                {
                    dev.l3_ips_in_vrf(vrf.as_deref())
                        .first()
                        .map(|(_, c)| c.addr)
                        .unwrap_or(Ipv4Addr::UNSPECIFIED)
                } else {
                    dr.next_hop_ip
                };
                let seed_comms = if is_agg_or_gen {
                    dev.aggregate_communities
                        .get(&(vrf.clone(), dr.prefix.to_string()))
                        .cloned()
                        .unwrap_or_default()
                } else {
                    Vec::new()
                };
                let seed_origin = if is_agg_or_gen {
                    lookup_aggregate_meta(dev, vrf.as_deref(), &dr.prefix.to_string(), false)
                        .origin
                        .as_deref()
                        .and_then(parse_origin_code)
                        .unwrap_or(0)
                } else {
                    0
                };
                insert_seed(BgpRibEntry {
                    prefix: dr.prefix,
                    next_hop: seed_nh,
                    as_path: if is_l3vpn || is_agg_or_gen {
                        dr.as_path.clone()
                    } else {
                        Vec::new()
                    },
                    communities: seed_comms,
                    local_pref: if is_l3vpn { dr.local_pref } else { 100 },
                    med: seed_med,
                    origin: seed_origin,
                    learned_from_ibgp: false,
                    learned_from_rr_client: false,
                    learned_rr_cluster_id: None,
                    originator_id: None,
                    cluster_list: Vec::new(),
                    peer_router_id: cfg.router_id,
                    source_proto: seed_proto,
                    source_if: if matches!(dr.egress_if.as_str(), "Discard" | "Reject" | "") {
                        None
                    } else {
                        Some(dr.egress_if.clone())
                    },
                    preference: dr.preference,
                    is_seeded_l3vpn: is_l3vpn,
                    learned_from_peer: None,
                    learned_from_peer_ip: None,
                    multipath_enabled: false,
                    multipath_multiple_as: false,
                });
            }
        }

        seeds.insert(node.clone(), r);
    }
    seeds
}

/// Runs authentic RFC 4271 / Junos 9-step BGP best-path selection across all
/// reachable candidate entries for one prefix, returning `[primary, ecmp_others...]`.
fn select_bgp_best_paths(
    dev: &Device,
    vrf: Option<&str>,
    candidates: &[BgpRibEntry],
    underlay_routes: Option<&[DynamicRoute]>,
) -> Vec<BgpRibEntry> {
    // Filter to entries whose BGP next-hop is resolvable via inet.3 or inet.0/VRF
    let mut pool: Vec<(BgpRibEntry, u32)> = candidates
        .iter()
        .filter_map(|e| {
            let igp_m = resolve_bgp_nexthop_igp_metric(dev, vrf, e.next_hop, underlay_routes)?;
            Some((e.clone(), igp_m))
        })
        .collect();
    if pool.is_empty() {
        return Vec::new();
    }

    // Step 1: Highest LOCAL_PREF
    let max_lp = pool.iter().map(|(e, _)| e.local_pref).max().unwrap();
    pool.retain(|(e, _)| e.local_pref == max_lp);

    // Step 2: Shortest AS_PATH length
    let min_as_len = pool.iter().map(|(e, _)| e.as_path.len()).min().unwrap();
    pool.retain(|(e, _)| e.as_path.len() == min_as_len);

    // Step 3: Lowest ORIGIN (IGP=0 < EGP=1 < Incomplete=2)
    let min_origin = pool.iter().map(|(e, _)| e.origin).min().unwrap();
    pool.retain(|(e, _)| e.origin == min_origin);

    // Step 4: Lowest MED strictly within the SAME first neighbor AS!
    // Candidates from DIFFERENT neighbor ASes are never eliminated by each other's MED.
    let mut min_med_by_as: BTreeMap<Option<u32>, u32> = BTreeMap::new();
    for (e, _) in &pool {
        let first_as = e.as_path.first().copied();
        min_med_by_as
            .entry(first_as)
            .and_modify(|m| *m = (*m).min(e.med))
            .or_insert(e.med);
    }
    pool.retain(|(e, _)| {
        let first_as = e.as_path.first().copied();
        e.med == min_med_by_as[&first_as]
    });

    // Step 5: Prefer eBGP over iBGP
    if pool.iter().any(|(e, _)| !e.learned_from_ibgp) {
        pool.retain(|(e, _)| !e.learned_from_ibgp);
    }

    // Step 6: Lowest IGP / inet.3 metric to BGP next-hop
    let min_igp = pool.iter().map(|(_, m)| *m).min().unwrap();
    pool.retain(|(_, m)| *m == min_igp);

    // Sort remaining equal-cost candidates by authentic Junos / RFC 4456 Steps 7-9 tie-breakers:
    // Step 7: Lowest Router ID (ORIGINATOR_ID if present, else peer Router ID)
    // Step 8: Shortest CLUSTER_LIST length
    // Step 9: Lowest Peer IP
    pool.sort_by_key(|(e, _)| {
        (
            e.originator_id.unwrap_or(e.peer_router_id),
            e.cluster_list.len(),
            e.learned_from_peer_ip.unwrap_or(Ipv4Addr::BROADCAST),
        )
    });

    let primary = pool[0].0.clone();
    let mut out = vec![primary.clone()];

    // Multipath ECMP: include additional equal-cost paths surviving Steps 1-6!
    // Without `multiple-as`, compare first neighbor AS (`as_path.first()`), NOT full AS_PATH!
    if primary.multipath_enabled {
        let primary_first_as = primary.as_path.first().copied();
        for (cand, _) in pool.into_iter().skip(1) {
            if !cand.multipath_enabled {
                continue;
            }
            let mult_as_ok = primary.multipath_multiple_as
                || cand.multipath_multiple_as
                || cand.as_path.first().copied() == primary_first_as;
            if mult_as_ok {
                out.push(cand);
            }
        }
    }
    out
}

fn recompute_active_rib_for_prefix(
    dev: &Device,
    vrf: Option<&str>,
    pfx: Ipv4Cidr,
    seed: Option<&BgpRibEntry>,
    adj_in: &BTreeMap<(BgpNode, Ipv4Addr, Ipv4Cidr), BgpRibEntry>,
    underlay_routes: Option<&[DynamicRoute]>,
) -> Vec<BgpRibEntry> {
    let bgp_cands: Vec<BgpRibEntry> = adj_in
        .iter()
        .filter(|((_, _, p), _)| *p == pfx)
        .map(|(_, e)| e.clone())
        .collect();
    let best_bgp = select_bgp_best_paths(dev, vrf, &bgp_cands, underlay_routes);

    match (seed, best_bgp.is_empty()) {
        (Some(s), true) => vec![s.clone()],
        (None, false) => best_bgp,
        (None, true) => Vec::new(),
        (Some(s), false) => {
            if s.is_seeded_l3vpn {
                // Compare local VRF BGP (`best_bgp`) against remote MP-iBGP L3VPN (`s`) using
                // authentic RFC 4271 best-path rules so L3VPN (pref 170) NEVER unconditionally
                // overrides local VRF eBGP!
                let b = &best_bgp[0];
                let b_rank = (b.local_pref, Reverse(b.as_path.len()), Reverse(b.origin));
                let s_rank = (s.local_pref, Reverse(s.as_path.len()), Reverse(s.origin));
                match b_rank.cmp(&s_rank) {
                    std::cmp::Ordering::Greater => best_bgp,
                    std::cmp::Ordering::Less => vec![s.clone()],
                    std::cmp::Ordering::Equal => {
                        if b.as_path.first() == s.as_path.first() && b.med != s.med {
                            if b.med < s.med {
                                best_bgp
                            } else {
                                vec![s.clone()]
                            }
                        } else {
                            // Prefer local VRF eBGP (and local VRF BGP on tie) over remote MP-iBGP L3VPN
                            best_bgp
                        }
                    }
                }
            } else if 170 < s.preference {
                // P0-14: Floating static routes (pref > 170) NEVER block BGP (pref 170)!
                best_bgp
            } else {
                vec![s.clone()]
            }
        }
    }
}

fn rebuild_all_active_ribs(
    topo: &Topology,
    seeds: &BgpSeedMap,
    adj_rib_in: &BgpAdjRibInMap,
    underlay_routes: Option<&BTreeMap<BgpNode, Vec<DynamicRoute>>>,
) -> BgpActiveRibMap {
    let mut active: BgpActiveRibMap = BTreeMap::new();
    let all_nodes: BTreeSet<BgpNode> = seeds
        .keys()
        .chain(adj_rib_in.keys())
        .cloned()
        .collect();
    for node in all_nodes {
        let dev = &topo.devices[&node.0];
        let u_underlay = underlay_routes.and_then(|m| m.get(&node)).map(Vec::as_slice);
        let node_seeds = seeds.get(&node);
        let node_adj = adj_rib_in.get(&node);
        let mut prefixes: BTreeSet<Ipv4Cidr> = BTreeSet::new();
        if let Some(s) = node_seeds {
            prefixes.extend(s.keys().copied());
        }
        if let Some(a) = node_adj {
            prefixes.extend(a.keys().map(|(_, _, p)| *p));
        }
        let empty_adj = BTreeMap::new();
        let adj_ref = node_adj.unwrap_or(&empty_adj);
        let mut node_active = BTreeMap::new();
        for pfx in prefixes {
            let chosen = recompute_active_rib_for_prefix(
                dev,
                node.1.as_deref(),
                pfx,
                node_seeds.and_then(|s| s.get(&pfx)),
                adj_ref,
                u_underlay,
            );
            if !chosen.is_empty() {
                node_active.insert(pfx, chosen);
            }
        }
        active.insert(node, node_active);
    }
    active
}

fn run_bgp_convergence(
    topo: &Topology,
    cfgs: &BTreeMap<BgpNode, BgpRouterCfg>,
    active_sessions: &BTreeMap<BgpNode, Vec<ActiveBgpSession>>,
    seeds: &BgpSeedMap,
    adj_rib_in: &mut BgpAdjRibInMap,
    underlay_routes: Option<&BTreeMap<BgpNode, Vec<DynamicRoute>>>,
) -> BgpActiveRibMap {
    let mut active_ribs = rebuild_all_active_ribs(topo, seeds, adj_rib_in, underlay_routes);

    for _ in 0..64 {
        let mut updates: Vec<(BgpNode, (BgpNode, Ipv4Addr, Ipv4Cidr), BgpRibEntry)> = Vec::new();
        for (unode, sessions) in active_sessions {
            let udev = &topo.devices[&unode.0];
            let ucfg = &cfgs[unode];
            let Some(urib) = active_ribs.get(unode) else {
                continue;
            };

            for (ncfg, pnode, local_src, fams) in sessions {
                if !fams.iter().any(|f| f == "inet-unicast") {
                    continue;
                }
                let p_as = ncfg.peer_as;
                let pcfg = &cfgs[pnode];
                let peer_rev = active_sessions.get(pnode).and_then(|list| {
                    list.iter()
                        .find(|(p_ncfg, rev_node, p_local_src, _)| {
                            rev_node == unode
                                && p_ncfg.peer_ip == *local_src
                                && *p_local_src == ncfg.peer_ip
                                && p_ncfg.peering_as() == ncfg.peer_as
                                && p_ncfg.peer_as == ncfg.peering_as()
                        })
                        .or_else(|| {
                            list.iter().find(|(p_ncfg, rev_node, _, _)| {
                                rev_node == unode && p_ncfg.peer_ip == *local_src
                            })
                        })
                        .or_else(|| list.iter().find(|(_, rev_node, _, _)| rev_node == unode))
                });
                let peer_ncfg = peer_rev.map(|(p_ncfg, _, _, _)| p_ncfg);
                let peer_import = peer_ncfg
                    .map(|p| p.import_policies.as_slice())
                    .unwrap_or(&[]);
                let peer_multipath = peer_ncfg.is_some_and(|p| p.multipath);
                let peer_mult_as = peer_ncfg.is_some_and(|p| p.multipath_multiple_as);
                let peer_allow_loops = peer_ncfg.map(|p| p.allow_loops).unwrap_or(1);
                let peer_global_as = peer_ncfg.map(|p| p.global_as).unwrap_or(p_as);
                let peer_is_rr_receiving_from_client = peer_ncfg.is_some_and(|p| p.is_rr_client());
                let peer_rr_cluster_id = peer_ncfg.and_then(|p| p.cluster_id);

                for (prefix, entries) in urib {
                    let Some(entry) = entries.first() else {
                        continue;
                    };
                    // Never send a route right back to the peer we learned it from
                    if entry.learned_from_peer.as_ref() == Some(pnode)
                        && entry.learned_from_peer_ip == Some(ncfg.peer_ip)
                    {
                        continue;
                    }
                    // RFC 4456 iBGP Split-Horizon & Route Reflection:
                    // - Client -> Client: ALLOWED
                    // - Client -> Non-Client: ALLOWED (fixes RR Client->Non-Client!)
                    // - Non-Client -> Client: ALLOWED
                    // - Non-Client -> Non-Client: BLOCKED!
                    if entry.learned_from_ibgp && ncfg.is_ibgp {
                        let can_reflect = entry.learned_from_rr_client || ncfg.is_rr_client();
                        if !can_reflect {
                            continue;
                        }
                    }

                    // RFC 1997 well-known community export controls
                    if entry.source_proto == RoutingProtocol::Bgp {
                        if has_well_known_community(
                            &entry.communities,
                            "no-advertise",
                            "65535:65282",
                        ) {
                            continue;
                        }
                        if !ncfg.is_ibgp
                            && (has_well_known_community(
                                &entry.communities,
                                "no-export",
                                "65535:65281",
                            ) || has_well_known_community(
                                &entry.communities,
                                "no-export-subconfed",
                                "65535:65283",
                            ))
                        {
                            continue;
                        }
                    }

                    let mut new_as = entry.as_path.clone();
                    let mut communities = entry.communities.clone();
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

                    // RFC 4271: Strip LOCAL_PREF & MED across eBGP boundaries!
                    // (Export policy on eBGP may still set a fresh outbound MED;
                    // receiver's import policy may still set a fresh LOCAL_PREF.)
                    let mut local_pref = if !ncfg.is_ibgp { 100 } else { entry.local_pref };
                    let mut med = if !ncfg.is_ibgp { 0 } else { entry.med };
                    let mut origin = entry.origin;

                    if !ncfg.export_policies.is_empty() {
                        let u_pol_opts = effective_policy_options(udev);
                        let mut decision = PolicyEvalDecision::NextPolicy;
                        for pol in &ncfg.export_policies {
                            let ev = evaluate_export_policy_with_context(
                                &u_pol_opts,
                                pol,
                                *prefix,
                                &PolicyRouteContext {
                                    source_proto: Some(entry.source_proto),
                                    source_proto_name: None,
                                    source_if: entry.source_if.as_deref(),
                                    source_instance: unode.1.as_deref(),
                                    as_path: &new_as,
                                    communities: &communities,
                                },
                            );
                            match ev.decision {
                                PolicyEvalDecision::Accept => {
                                    if ncfg.is_ibgp {
                                        if let Some(lp) = ev.local_pref {
                                            local_pref = lp;
                                        }
                                    }
                                    if let Some(m) = ev.metric {
                                        med = m;
                                    }
                                    if ev.next_hop_self {
                                        next_hop = *local_src;
                                    }
                                    if let Some(o) = ev
                                        .origin_override
                                        .as_deref()
                                        .and_then(parse_origin_code)
                                    {
                                        origin = o;
                                    }
                                    if !ev.as_path_prepend.is_empty() {
                                        let mut prep = ev.as_path_prepend;
                                        prep.extend(new_as);
                                        new_as = prep;
                                    }
                                    if !ev.community_actions.is_empty() {
                                        apply_community_actions(
                                            &u_pol_opts,
                                            &mut communities,
                                            &ev.community_actions,
                                        );
                                    }
                                    decision = PolicyEvalDecision::Accept;
                                    break;
                                }
                                PolicyEvalDecision::Reject => {
                                    decision = PolicyEvalDecision::Reject;
                                    break;
                                }
                                PolicyEvalDecision::NextPolicy => {
                                    if ncfg.is_ibgp {
                                        if let Some(lp) = ev.local_pref {
                                            local_pref = lp;
                                        }
                                    }
                                    if let Some(m) = ev.metric {
                                        med = m;
                                    }
                                    if ev.next_hop_self {
                                        next_hop = *local_src;
                                    }
                                    if let Some(o) = ev
                                        .origin_override
                                        .as_deref()
                                        .and_then(parse_origin_code)
                                    {
                                        origin = o;
                                    }
                                    if !ev.as_path_prepend.is_empty() {
                                        let mut prep = ev.as_path_prepend;
                                        prep.extend(new_as);
                                        new_as = prep;
                                    }
                                    if !ev.community_actions.is_empty() {
                                        apply_community_actions(
                                            &u_pol_opts,
                                            &mut communities,
                                            &ev.community_actions,
                                        );
                                    }
                                }
                            }
                        }
                        let accepted = match decision {
                            PolicyEvalDecision::Accept => true,
                            PolicyEvalDecision::Reject => false,
                            // Authentic Junos BGP default export: accept BGP, reject non-BGP
                            PolicyEvalDecision::NextPolicy => {
                                entry.source_proto == RoutingProtocol::Bgp
                            }
                        };
                        if !accepted {
                            continue;
                        }
                    } else if entry.source_proto != RoutingProtocol::Bgp {
                        continue;
                    }

                    // Build outbound eBGP AS_PATH (applying `as-override`, `local-as` without
                    // clobbering global AS, and fixing `loops 1` off-by-one!)
                    if !ncfg.is_ibgp {
                        if ncfg.as_override {
                            for a in &mut new_as {
                                if *a == p_as || *a == peer_global_as {
                                    *a = ncfg.peering_as();
                                }
                            }
                        }
                        // Prepend global AS (unless `no-prepend-global-as`) and `local-as` (if distinct)
                        if let Some(la) = ncfg.local_as {
                            if la != ncfg.global_as {
                                if !ncfg.local_as_no_prepend_global {
                                    new_as.insert(0, ncfg.global_as);
                                }
                                new_as.insert(0, la);
                            } else {
                                new_as.insert(0, ncfg.global_as);
                            }
                        } else {
                            new_as.insert(0, ncfg.global_as);
                        }
                        // RFC 4271 / Junos `loops N`: reject if receiver's AS appears >= N times!
                        // Default `loops 1` rejects if count >= 1 (0 occurrences allowed).
                        // `loops 2` rejects if count >= 2 (1 occurrence allowed).
                        let loop_count_peering = new_as.iter().filter(|&&a| a == p_as).count();
                        let loop_count_global =
                            new_as.iter().filter(|&&a| a == peer_global_as).count();
                        let max_loops = loop_count_peering.max(loop_count_global);
                        if max_loops >= peer_allow_loops as usize {
                            continue;
                        }
                        // Also respect `local-as` inbound prepending on receiver side if configured
                        if let Some(p_n) = peer_ncfg {
                            if let Some(pla) = p_n.local_as {
                                if pla != p_n.global_as
                                    && !p_n.local_as_private
                                    && !p_n.local_as_alias
                                {
                                    new_as.insert(0, pla);
                                }
                            }
                        }
                    }

                    // RFC 4456 ORIGINATOR_ID & CLUSTER_LIST handling
                    let (originator_id, cluster_list) = if !ncfg.is_ibgp {
                        // Strip non-transitive RR attributes across eBGP
                        (None, Vec::new())
                    } else if entry.learned_from_ibgp {
                        // Reflecting an iBGP route on a Route Reflector!
                        let orig = entry.originator_id.or(Some(entry.peer_router_id));
                        let mut cl = entry.cluster_list.clone();
                        if let Some(cid) = ncfg
                            .cluster_id
                            .or(entry.learned_rr_cluster_id)
                            .or_else(|| ucfg.primary_cluster_id())
                        {
                            cl.insert(0, cid);
                        }
                        (orig, cl)
                    } else {
                        (entry.originator_id, entry.cluster_list.clone())
                    };

                    // RFC 4456 loop prevention on receiving iBGP router!
                    if ncfg.is_ibgp {
                        if originator_id == Some(pcfg.router_id) {
                            continue;
                        }
                        if cluster_list.iter().any(|c| pcfg.cluster_ids.contains(c)) {
                            continue;
                        }
                    }

                    let pdev = &topo.devices[&pnode.0];
                    if !peer_import.is_empty() {
                        let p_pol_opts = effective_policy_options(pdev);
                        let mut decision = PolicyEvalDecision::NextPolicy;
                        for ipol in peer_import {
                            let ev = evaluate_export_policy_with_context(
                                &p_pol_opts,
                                ipol,
                                *prefix,
                                &PolicyRouteContext {
                                    source_proto: Some(RoutingProtocol::Bgp),
                                    source_proto_name: None,
                                    source_if: None,
                                    source_instance: pnode.1.as_deref(),
                                    as_path: &new_as,
                                    communities: &communities,
                                },
                            );
                            match ev.decision {
                                PolicyEvalDecision::Accept => {
                                    if let Some(lp) = ev.local_pref {
                                        local_pref = lp;
                                    }
                                    if let Some(m) = ev.metric {
                                        med = m;
                                    }
                                    if let Some(o) = ev
                                        .origin_override
                                        .as_deref()
                                        .and_then(parse_origin_code)
                                    {
                                        origin = o;
                                    }
                                    if !ev.as_path_prepend.is_empty() {
                                        let mut prep = ev.as_path_prepend;
                                        prep.extend(new_as);
                                        new_as = prep;
                                    }
                                    if !ev.community_actions.is_empty() {
                                        apply_community_actions(
                                            &p_pol_opts,
                                            &mut communities,
                                            &ev.community_actions,
                                        );
                                    }
                                    decision = PolicyEvalDecision::Accept;
                                    break;
                                }
                                PolicyEvalDecision::Reject => {
                                    decision = PolicyEvalDecision::Reject;
                                    break;
                                }
                                PolicyEvalDecision::NextPolicy => {
                                    if let Some(lp) = ev.local_pref {
                                        local_pref = lp;
                                    }
                                    if let Some(m) = ev.metric {
                                        med = m;
                                    }
                                    if let Some(o) = ev
                                        .origin_override
                                        .as_deref()
                                        .and_then(parse_origin_code)
                                    {
                                        origin = o;
                                    }
                                    if !ev.as_path_prepend.is_empty() {
                                        let mut prep = ev.as_path_prepend;
                                        prep.extend(new_as);
                                        new_as = prep;
                                    }
                                    if !ev.community_actions.is_empty() {
                                        apply_community_actions(
                                            &p_pol_opts,
                                            &mut communities,
                                            &ev.community_actions,
                                        );
                                    }
                                }
                            }
                        }
                        if decision == PolicyEvalDecision::Reject {
                            continue;
                        }
                    }

                    let cand = BgpRibEntry {
                        prefix: *prefix,
                        next_hop,
                        as_path: new_as,
                        communities,
                        local_pref,
                        med,
                        origin,
                        learned_from_ibgp: ncfg.is_ibgp,
                        learned_from_rr_client: peer_is_rr_receiving_from_client,
                        learned_rr_cluster_id: peer_rr_cluster_id,
                        originator_id,
                        cluster_list,
                        peer_router_id: ucfg.router_id,
                        source_proto: RoutingProtocol::Bgp,
                        source_if: None,
                        preference: 170,
                        is_seeded_l3vpn: false,
                        learned_from_peer: Some(unode.clone()),
                        learned_from_peer_ip: Some(*local_src),
                        multipath_enabled: peer_multipath,
                        multipath_multiple_as: peer_mult_as,
                    };
                    updates.push((
                        pnode.clone(),
                        (unode.clone(), *local_src, *prefix),
                        cand,
                    ));
                }
            }
        }

        // Build the complete refreshed Adj-RIB-In for this round so any route a peer stopped
        // advertising (due to best-path change, split-horizon, `no-export`, or policy withdrawal)
        // is immediately withdrawn instead of persisting forever!
        let mut next_adj_rib_in: BgpAdjRibInMap = BTreeMap::new();
        for (pnode, adj_key, cand) in updates {
            next_adj_rib_in
                .entry(pnode)
                .or_default()
                .insert(adj_key, cand);
        }
        if next_adj_rib_in == *adj_rib_in {
            break;
        }
        *adj_rib_in = next_adj_rib_in;
        let next_active_ribs = rebuild_all_active_ribs(topo, seeds, adj_rib_in, underlay_routes);
        if next_active_ribs == active_ribs {
            active_ribs = next_active_ribs;
            break;
        }
        active_ribs = next_active_ribs;
    }

    active_ribs
}

fn collect_bgp_routes(
    topo: &Topology,
    active_ribs: &BgpActiveRibMap,
    adj_rib_in: &BgpAdjRibInMap,
    underlay_routes: Option<&BTreeMap<BgpNode, Vec<DynamicRoute>>>,
) -> BgpCollectedRoutes {
    let mut out_map: BTreeMap<BgpNode, Vec<DynamicRoute>> = BTreeMap::new();
    let mut counts_map: BTreeMap<BgpNode, BTreeMap<(BgpNode, Ipv4Addr), usize>> = BTreeMap::new();

    // Count received prefixes per peer from FULL Adj-RIB-In (so backup neighbors never show 0!)
    for (node, p_adj) in adj_rib_in {
        let mut peer_counts: BTreeMap<(BgpNode, Ipv4Addr), usize> = BTreeMap::new();
        for (from_node, from_ip, _) in p_adj.keys() {
            *peer_counts
                .entry((from_node.clone(), *from_ip))
                .or_insert(0) += 1;
        }
        counts_map.insert(node.clone(), peer_counts);
    }

    for (node, rib) in active_ribs {
        let (did, vrf) = node;
        let dev = &topo.devices[did];
        let u_routes = underlay_routes.and_then(|m| m.get(node)).map(Vec::as_slice);
        let local_nets: Vec<Ipv4Cidr> = dev
            .l3_ips_in_vrf(vrf.as_deref())
            .into_iter()
            .map(|(_, c)| c.network_cidr())
            .collect();
        let mut out_routes = Vec::new();
        for (&net, entries) in rib {
            if entries
                .first()
                .is_none_or(|e| e.source_proto != RoutingProtocol::Bgp || e.is_seeded_l3vpn)
            {
                continue;
            }
            if local_nets.contains(&net) {
                continue;
            }
            let primary = &entries[0];
            // Group ECMP next-hops by their MPLS push label stack so identical/empty label stacks
            // coalesce into `ecmp_next_hops`, while BGP-over-LDP ECMP paths pointing at distinct
            // egress PEs emit one `DynamicRoute` per distinct label stack so each hop pushes its
            // own PE transport label (never copying PE1's label onto PE2's hop!).
            type LabelHopGroup = (Vec<u32>, Vec<(Ipv4Addr, String)>);
            let mut label_groups: Vec<LabelHopGroup> = Vec::new();

            for e in entries {
                // P0-8: Check `inet.3` LDP transport LSP FIRST for BGP-free MPLS cores!
                if let Some((egress_if, nh, labels, _)) =
                    resolve_inet3_lsp(dev, vrf.as_deref(), e.next_hop)
                {
                    let pair = (nh, egress_if);
                    if let Some((_, hops)) = label_groups.iter_mut().find(|(l, _)| *l == labels) {
                        if !hops.contains(&pair) {
                            hops.push(pair);
                        }
                    } else {
                        label_groups.push((labels, vec![pair]));
                    }
                } else {
                    let (hops, _) =
                        resolve_next_hops_with_metric(dev, vrf.as_deref(), e.next_hop, u_routes);
                    if !hops.is_empty() {
                        let target_hops = if let Some((_, existing)) =
                            label_groups.iter_mut().find(|(l, _)| l.is_empty())
                        {
                            existing
                        } else {
                            label_groups.push((Vec::new(), Vec::new()));
                            &mut label_groups.last_mut().unwrap().1
                        };
                        for (egress_if, nh) in hops {
                            let pair = (nh, egress_if);
                            if !target_hops.contains(&pair) {
                                target_hops.push(pair);
                            }
                        }
                    }
                }
            }
            for (mpls_push_labels, mut resolved_hops) in label_groups {
                if !resolved_hops.is_empty() {
                    let (first_nh, first_if) = resolved_hops.remove(0);
                    out_routes.push(DynamicRoute {
                        protocol: RoutingProtocol::Bgp,
                        prefix: net,
                        next_hop_ip: first_nh,
                        egress_if: first_if,
                        preference: 170,
                        metric: primary.med,
                        vrf: vrf.clone(),
                        mpls_push_labels,
                        as_path: primary.as_path.clone(),
                        local_pref: primary.local_pref,
                        med: primary.med,
                        ecmp_next_hops: resolved_hops,
                    });
                }
            }
        }
        out_map.insert(node.clone(), out_routes);
    }
    (out_map, counts_map)
}

/// Evaluates an IPv6 routing policy via `evaluate_export_policy_v6_with_context`,
/// matching both `from protocol ospf3` and `from protocol ospf` for OSPFv3 routes
/// and preserving non-terminating `then` actions (e.g. `then next-hop self` without
/// explicit `accept`) across `NextPolicy`.
#[allow(clippy::too_many_arguments)]
fn eval_policy_v6_for_proto(
    opts: &PolicyOptions,
    pol: &str,
    prefix: Ipv6Cidr,
    source_proto: RoutingProtocol,
    source_if: Option<&str>,
    source_instance: Option<&str>,
    as_path: &[u32],
    communities: &[String],
) -> PolicyEvalOutcome {
    let proto_name_override = if source_proto == RoutingProtocol::Ospf {
        opts.statements
            .get(pol)
            .is_some_and(|st| {
                st.terms
                    .iter()
                    .any(|t| t.from_protocol_names.iter().any(|p| p == "ospf3"))
            })
            .then_some("ospf3")
    } else {
        None
    };
    let ctx = PolicyRouteContext {
        source_proto: Some(source_proto),
        source_proto_name: proto_name_override,
        source_if,
        source_instance,
        as_path,
        communities,
    };
    evaluate_export_policy_v6_with_context(opts, pol, prefix, &ctx)
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum BgpPeerKey {
    V4(Ipv4Addr),
    V6(Ipv6Addr),
}

fn resolve_igp_direct_v6_in_vrf(
    topo: &Topology,
    dev_id: DeviceId,
    vrf: Option<&str>,
    ip: Ipv6Addr,
) -> Option<(String, Ipv6Addr)> {
    let dev = topo.devices.get(&dev_id)?;
    for (ifn, cidr) in dev.l3_ipv6s_in_vrf(vrf) {
        if !is_ipv6_link_local(cidr.addr) && cidr.contains(ip) {
            return Some((ifn, ip));
        }
    }
    if is_ipv6_link_local(ip) {
        for iface in dev.interfaces.values() {
            if !iface.is_up()
                || iface.routing_instance.as_deref() != vrf
                || !interface_has_ipv6_active(dev, &iface.name)
            {
                continue;
            }
            if discover_l2_peers_v6(topo, dev_id, &iface.name)
                .into_iter()
                .any(|(_, _, ll)| ll == ip)
            {
                return Some((iface.name.clone(), ip));
            }
        }
    }
    None
}

fn resolve_next_hops_v6_with_metric(
    topo: &Topology,
    dev_id: DeviceId,
    vrf: Option<&str>,
    target_ip: Ipv6Addr,
    underlay_routes: Option<&[DynamicRouteV6]>,
) -> (Vec<(String, Ipv6Addr)>, u32) {
    if let Some((ifn, nh)) = resolve_igp_direct_v6_in_vrf(topo, dev_id, vrf, target_ip) {
        return (vec![(ifn, nh)], 0);
    }
    let Some(dev) = topo.devices.get(&dev_id) else {
        return (Vec::new(), u32::MAX);
    };
    let mut best_key: Option<(u8, u32, u32)> = None;
    let mut hops: Vec<(String, Ipv6Addr)> = Vec::new();
    let mut consider = |plen: u8, pref: u32, metric: u32, cand_hops: &[(String, Ipv6Addr)]| {
        if cand_hops.is_empty() {
            return;
        }
        let better = best_key.is_none_or(|(bpl, bpr, bm)| {
            plen > bpl || (plen == bpl && (pref < bpr || (pref == bpr && metric < bm)))
        });
        let tied = best_key == Some((plen, pref, metric));
        if better {
            best_key = Some((plen, pref, metric));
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

    for sr in static_routes_v6_in_vrf(dev, vrf) {
        if sr.prefix.contains(target_ip) {
            if let Some((nh, ifn)) = resolve_static_route_v6(dev, vrf, &sr).or_else(|| {
                if let RouteNextHopV6::Ip(nh) = sr.next_hop {
                    resolve_igp_direct_v6_in_vrf(topo, dev_id, vrf, nh).map(|(i, n)| (n, i))
                } else {
                    None
                }
            }) {
                if !matches!(ifn.as_str(), "Discard" | "Reject" | "") {
                    consider(sr.prefix.prefix_len, sr.preference, 0, &[(ifn, nh)]);
                }
            }
        }
    }
    for dr in &dev.dynamic_routes_v6 {
        if dr.vrf.as_deref() == vrf
            && !matches!(
                dr.protocol,
                RoutingProtocol::Bgp | RoutingProtocol::Ldp | RoutingProtocol::L3Vpn
            )
            && !matches!(dr.egress_if.as_str(), "Discard" | "Reject" | "")
            && dr.prefix.contains(target_ip)
        {
            let mut list = vec![(dr.egress_if.clone(), dr.next_hop_ip)];
            for (enh, eif) in &dr.ecmp_next_hops {
                list.push((eif.clone(), *enh));
            }
            consider(dr.prefix.prefix_len, dr.preference, dr.metric, &list);
        }
    }
    if let Some(u_routes) = underlay_routes {
        for dr in u_routes {
            if dr.vrf.as_deref() == vrf
                && dr.mpls_push_labels.is_empty()
                && !matches!(dr.egress_if.as_str(), "Discard" | "Reject" | "")
                && dr.prefix.contains(target_ip)
            {
                let mut list = vec![(dr.egress_if.clone(), dr.next_hop_ip)];
                for (enh, eif) in &dr.ecmp_next_hops {
                    list.push((eif.clone(), *enh));
                }
                consider(dr.prefix.prefix_len, dr.preference, dr.metric, &list);
            }
        }
    }
    let metric = best_key.map(|(_, _, m)| m).unwrap_or(u32::MAX);
    (hops, metric)
}

fn resolve_bgp_nexthop_v6_igp_metric(
    topo: &Topology,
    dev_id: DeviceId,
    cfg: Option<&BgpRouterCfg>,
    vrf: Option<&str>,
    target_ip: Ipv6Addr,
    underlay_routes: Option<&[DynamicRouteV6]>,
) -> Option<u32> {
    let dev = topo.devices.get(&dev_id)?;
    if let Some(v4_nh) = target_ip.to_ipv4_mapped() {
        if crate::protocols::mpls_vrf::has_mpls_ipv6_tunneling(dev) {
            if let Some((_, _, _, m)) = resolve_inet3_lsp(dev, vrf, v4_nh) {
                return Some(m);
            }
        }
        // Allow out-of-band MP-BGP Route Reflectors to select & reflect 6PE routes over IGP
        if cfg.is_some_and(|c| !c.cluster_ids.is_empty()) {
            let (hops, m) = resolve_next_hops_with_metric(dev, vrf, v4_nh, None);
            if !hops.is_empty() {
                return Some(m);
            }
        }
        return None;
    }
    let (hops, m) =
        resolve_next_hops_v6_with_metric(topo, dev_id, vrf, target_ip, underlay_routes);
    (!hops.is_empty()).then_some(m)
}

#[derive(Clone, PartialEq, Eq)]
struct BgpRibEntryV6 {
    prefix: Ipv6Cidr,
    next_hop: Ipv6Addr,
    as_path: Vec<u32>,
    communities: Vec<String>,
    local_pref: u32,
    med: u32,
    origin: u8,
    learned_from_ibgp: bool,
    learned_from_rr_client: bool,
    learned_rr_cluster_id: Option<Ipv4Addr>,
    originator_id: Option<Ipv4Addr>,
    cluster_list: Vec<Ipv4Addr>,
    peer_router_id: Ipv4Addr,
    source_proto: RoutingProtocol,
    source_if: Option<String>,
    preference: u32,
    is_seeded_l3vpn: bool,
    learned_from_peer: Option<BgpNode>,
    learned_from_peer_key: Option<BgpPeerKey>,
    multipath_enabled: bool,
    multipath_multiple_as: bool,
    use_explicit_null: bool,
}

type ActiveBgpSessionV6 = (BgpGroupNeighborCfg, BgpNode, Ipv6Addr, Vec<String>);
type BgpSessionV6EvalResult = (
    BTreeMap<BgpNode, Vec<ActiveBgpSessionV6>>,
    BTreeMap<BgpNode, Vec<BgpPeerState>>,
    BTreeMap<(BgpNode, Ipv6Addr), BgpNode>,
);

#[derive(Clone)]
struct UnifiedBgpSessionV6 {
    ncfg: BgpGroupNeighborCfg,
    pnode: BgpNode,
    local_key: BgpPeerKey,
    peer_key: BgpPeerKey,
    local_nh_v6: Ipv6Addr,
    is_6pe: bool,
    use_explicit_null: bool,
}

type BgpActiveRibMapV6 = BTreeMap<BgpNode, BTreeMap<Ipv6Cidr, Vec<BgpRibEntryV6>>>;
type BgpSeedMapV6 = BTreeMap<BgpNode, BTreeMap<Ipv6Cidr, BgpRibEntryV6>>;
type BgpAdjRibInMapV6 = BTreeMap<BgpNode, BTreeMap<(BgpNode, BgpPeerKey, Ipv6Cidr), BgpRibEntryV6>>;
type BgpV6PeerCounts = BTreeMap<BgpNode, BTreeMap<(BgpNode, BgpPeerKey), usize>>;
type BgpCollectedRoutesV6 = (
    BTreeMap<BgpNode, Vec<DynamicRouteV6>>,
    BgpV6PeerCounts,
    BgpV6PeerCounts,
);

fn evaluate_bgp_sessions_v6(
    topo: &Topology,
    cfgs: &BTreeMap<BgpNode, BgpRouterCfg>,
    underlay_routes_v6: Option<&BTreeMap<BgpNode, Vec<DynamicRouteV6>>>,
) -> BgpSessionV6EvalResult {
    let mut ip6_owners: BTreeMap<Ipv6Addr, Vec<BgpNode>> = BTreeMap::new();
    for (&did, dev) in &topo.devices {
        for iface in dev.interfaces.values().filter(|i| i.is_up()) {
            let node = (did, iface.routing_instance.clone());
            for cidr in &iface.ipv6 {
                let entry = ip6_owners.entry(cidr.addr).or_default();
                if !entry.contains(&node) {
                    entry.push(node.clone());
                }
            }
            if let Some(ll) = effective_link_local_ipv6(dev, &iface.name) {
                let entry = ip6_owners.entry(ll).or_default();
                if !entry.contains(&node) {
                    entry.push(node.clone());
                }
            }
        }
    }

    let mut active_sessions: BTreeMap<BgpNode, Vec<ActiveBgpSessionV6>> = BTreeMap::new();
    let mut peer_states: BTreeMap<BgpNode, Vec<BgpPeerState>> = BTreeMap::new();
    let mut peer_dev_lookup: BTreeMap<(BgpNode, Ipv6Addr), BgpNode> = BTreeMap::new();

    for (unode, ucfg) in cfgs {
        let (uid, u_vrf) = unode;
        let udev = &topo.devices[uid];
        let u_underlay = underlay_routes_v6
            .and_then(|m| m.get(unode))
            .map(Vec::as_slice);
        for ncfg in &ucfg.neighbors {
            let Some(peer_v6) = ncfg.peer_ip_v6 else {
                continue;
            };
            let local_src_valid = ncfg.local_address_v6.is_none_or(|la6| {
                udev.l3_ipv6s_in_vrf(u_vrf.as_deref())
                    .iter()
                    .any(|(_, c)| c.addr == la6)
                    || udev.interfaces.values().any(|i| {
                        i.is_up()
                            && i.routing_instance.as_deref() == u_vrf.as_deref()
                            && effective_link_local_ipv6(udev, &i.name) == Some(la6)
                    })
            });
            let u_hops: Vec<(String, Ipv6Addr)> = if !ncfg.is_ibgp && ncfg.multihop_ttl.is_none() {
                resolve_igp_direct_v6_in_vrf(topo, *uid, u_vrf.as_deref(), peer_v6)
                    .into_iter()
                    .collect()
            } else {
                resolve_next_hops_v6_with_metric(
                    topo,
                    *uid,
                    u_vrf.as_deref(),
                    peer_v6,
                    u_underlay,
                )
                .0
            };
            let u_inbound_ok = u_hops
                .iter()
                .any(|(uif, _)| allows_host_inbound_protocol_v6_for_dev(udev, uif, "bgp"));

            let mut egress_ips_v6: Vec<Ipv6Addr> = Vec::new();
            for (ifn, _) in &u_hops {
                if let Some(iface) = udev.interfaces.get(ifn) {
                    for c in &iface.ipv6 {
                        if !egress_ips_v6.contains(&c.addr) {
                            egress_ips_v6.push(c.addr);
                        }
                    }
                    if let Some(ll) = effective_link_local_ipv6(udev, ifn) {
                        if !egress_ips_v6.contains(&ll) {
                            egress_ips_v6.push(ll);
                        }
                    }
                }
            }
            let mut expected_local_src = ncfg
                .local_address_v6
                .or_else(|| {
                    egress_ips_v6
                        .iter()
                        .copied()
                        .find(|a| !is_ipv6_link_local(*a))
                })
                .or_else(|| egress_ips_v6.first().copied())
                .unwrap_or(Ipv6Addr::UNSPECIFIED);

            let mut candidate_peers: Vec<BgpNode> = Vec::new();
            for (uif, _) in &u_hops {
                for (pid, p_if, p_ll) in discover_l2_peers_v6(topo, *uid, uif) {
                    let pdev = &topo.devices[&pid];
                    let owns_peer = p_ll == peer_v6
                        || pdev
                            .interfaces
                            .get(&p_if)
                            .is_some_and(|i| i.ipv6.iter().any(|c| c.addr == peer_v6));
                    if owns_peer {
                        let pvrf = pdev
                            .interfaces
                            .get(&p_if)
                            .and_then(|i| i.routing_instance.clone());
                        let pnode = (pid, pvrf);
                        if !candidate_peers.contains(&pnode) {
                            candidate_peers.push(pnode);
                        }
                    }
                }
            }
            if let Some(owners) = ip6_owners.get(&peer_v6) {
                for owner in owners {
                    if owner != unode
                        && (owner.1 == *u_vrf || !ncfg.is_ibgp)
                        && !candidate_peers.contains(owner)
                    {
                        candidate_peers.push(owner.clone());
                    }
                }
                for owner in owners {
                    if owner != unode && !candidate_peers.contains(owner) {
                        candidate_peers.push(owner.clone());
                    }
                }
            }

            let mut matched_families: Vec<String> = Vec::new();
            let mut matched_peer_node: Option<BgpNode> = None;

            if local_src_valid && u_inbound_ok {
                'peer_search: for pnode in candidate_peers {
                    if pnode == *unode {
                        continue;
                    }
                    let Some(pcfg) = cfgs.get(&pnode) else {
                        continue;
                    };
                    let (pid, p_vrf) = &pnode;
                    let pdev = &topo.devices[pid];
                    let p_underlay = underlay_routes_v6
                        .and_then(|m| m.get(&pnode))
                        .map(Vec::as_slice);

                    for pn in &pcfg.neighbors {
                        let Some(pn_peer_v6) = pn.peer_ip_v6 else {
                            continue;
                        };
                        if pn.peer_as != ncfg.peering_as() || ncfg.peer_as != pn.peering_as() {
                            continue;
                        }
                        let u_src_matches_p = match ncfg.local_address_v6 {
                            Some(la6) => pn_peer_v6 == la6,
                            None => egress_ips_v6.contains(&pn_peer_v6),
                        };
                        if !u_src_matches_p {
                            continue;
                        }
                        let p_hops: Vec<(String, Ipv6Addr)> =
                            if !pn.is_ibgp && pn.multihop_ttl.is_none() {
                                resolve_igp_direct_v6_in_vrf(
                                    topo,
                                    *pid,
                                    p_vrf.as_deref(),
                                    pn_peer_v6,
                                )
                                .into_iter()
                                .collect()
                            } else {
                                resolve_next_hops_v6_with_metric(
                                    topo,
                                    *pid,
                                    p_vrf.as_deref(),
                                    pn_peer_v6,
                                    p_underlay,
                                )
                                .0
                            };
                        if !p_hops
                            .iter()
                            .any(|(pif, _)| allows_host_inbound_protocol_v6_for_dev(pdev, pif, "bgp"))
                        {
                            continue;
                        }
                        let mut p_egress_ips: Vec<Ipv6Addr> = Vec::new();
                        for (ifn, _) in &p_hops {
                            if let Some(iface) = pdev.interfaces.get(ifn) {
                                for c in &iface.ipv6 {
                                    if !p_egress_ips.contains(&c.addr) {
                                        p_egress_ips.push(c.addr);
                                    }
                                }
                                if let Some(ll) = effective_link_local_ipv6(pdev, ifn) {
                                    if !p_egress_ips.contains(&ll) {
                                        p_egress_ips.push(ll);
                                    }
                                }
                            }
                        }
                        let p_src_matches_u = match pn.local_address_v6 {
                            Some(pla6) => peer_v6 == pla6,
                            None => p_egress_ips.contains(&peer_v6),
                        };
                        if !p_src_matches_u {
                            continue;
                        }
                        let common: Vec<String> = ncfg
                            .families
                            .iter()
                            .filter(|f| pn.families.contains(f))
                            .cloned()
                            .collect();
                        if !common.is_empty() {
                            expected_local_src = ncfg.local_address_v6.unwrap_or(pn_peer_v6);
                            matched_peer_node = Some(pnode.clone());
                            matched_families = common;
                            break 'peer_search;
                        }
                    }
                }
            }

            let peer_ok = matched_peer_node.is_some();
            if let Some(pnode) = matched_peer_node {
                active_sessions.entry(unode.clone()).or_default().push((
                    ncfg.clone(),
                    pnode.clone(),
                    expected_local_src,
                    matched_families.clone(),
                ));
                peer_dev_lookup.insert((unode.clone(), peer_v6), pnode);
            }
            peer_states.entry(unode.clone()).or_default().push(BgpPeerState {
                group: ncfg.group.clone(),
                peer_ip: Ipv4Addr::UNSPECIFIED,
                peer_as: ncfg.peer_as,
                local_as: ncfg.peering_as(),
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
                peer_ip_v6: Some(peer_v6),
                local_ip_v6: (!expected_local_src.is_unspecified())
                    .then_some(expected_local_src)
                    .or(ncfg.local_address_v6),
                active_prefixes_v6: 0,
                received_prefixes_v6: 0,
            });
        }
    }

    (active_sessions, peer_states, peer_dev_lookup)
}

fn build_unified_v6_sessions(
    topo: &Topology,
    sessions_v4: &BTreeMap<BgpNode, Vec<ActiveBgpSession>>,
    sessions_v6: &BTreeMap<BgpNode, Vec<ActiveBgpSessionV6>>,
) -> BTreeMap<BgpNode, Vec<UnifiedBgpSessionV6>> {
    let mut out: BTreeMap<BgpNode, Vec<UnifiedBgpSessionV6>> = BTreeMap::new();

    // 1. Pure IPv6 BGP peers with negotiated `family inet6 unicast`
    for (unode, list) in sessions_v6 {
        for (ncfg, pnode, local_src_v6, fams) in list {
            if !fams.iter().any(|f| f == "inet6-unicast") {
                continue;
            }
            let Some(peer_v6) = ncfg.peer_ip_v6 else {
                continue;
            };
            out.entry(unode.clone())
                .or_default()
                .push(UnifiedBgpSessionV6 {
                    ncfg: ncfg.clone(),
                    pnode: pnode.clone(),
                    local_key: BgpPeerKey::V6(*local_src_v6),
                    peer_key: BgpPeerKey::V6(peer_v6),
                    local_nh_v6: *local_src_v6,
                    is_6pe: false,
                    use_explicit_null: false,
                });
        }
    }

    // 2. IPv4 MP-BGP peers negotiating `family inet6 labeled-unicast` (6PE) or `family inet6 unicast`
    for (unode, list) in sessions_v4 {
        let udev = &topo.devices[&unode.0];
        for (ncfg, pnode, local_src_v4, fams) in list {
            let has_6pe = fams.iter().any(|f| f == "inet6-labeled-unicast");
            let has_v6_uni = fams.iter().any(|f| f == "inet6-unicast");
            if !has_6pe && !has_v6_uni {
                continue;
            }
            if has_6pe {
                out.entry(unode.clone())
                    .or_default()
                    .push(UnifiedBgpSessionV6 {
                        ncfg: ncfg.clone(),
                        pnode: pnode.clone(),
                        local_key: BgpPeerKey::V4(*local_src_v4),
                        peer_key: BgpPeerKey::V4(ncfg.peer_ip),
                        local_nh_v6: local_src_v4.to_ipv6_mapped(),
                        is_6pe: true,
                        use_explicit_null: ncfg.ipv6_labeled_explicit_null,
                    });
            } else if has_v6_uni {
                // Derive local IPv6 next-hop from explicit `local_address_v6`, the interface
                // owning `local_src_v4`, or `lo0` IPv6.
                let derived_v6 = ncfg
                    .local_address_v6
                    .or_else(|| {
                        udev.interfaces
                            .values()
                            .find(|i| {
                                i.is_up()
                                    && i.routing_instance == unode.1
                                    && i.ipv4.iter().any(|c| c.addr == *local_src_v4)
                            })
                            .and_then(|i| {
                                i.ipv6
                                    .iter()
                                    .find(|c| !is_ipv6_link_local(c.addr))
                                    .map(|c| c.addr)
                            })
                    })
                    .or_else(|| {
                        udev.interfaces.get("lo0").and_then(|i| {
                            i.ipv6
                                .iter()
                                .find(|c| !is_ipv6_link_local(c.addr))
                                .map(|c| c.addr)
                        })
                    });
                if let Some(nh6) = derived_v6 {
                    out.entry(unode.clone())
                        .or_default()
                        .push(UnifiedBgpSessionV6 {
                            ncfg: ncfg.clone(),
                            pnode: pnode.clone(),
                            local_key: BgpPeerKey::V4(*local_src_v4),
                            peer_key: BgpPeerKey::V4(ncfg.peer_ip),
                            local_nh_v6: nh6,
                            is_6pe: false,
                            use_explicit_null: false,
                        });
                }
            }
        }
    }

    out
}

fn seed_bgp_ribs_v6(topo: &Topology, cfgs: &BTreeMap<BgpNode, BgpRouterCfg>) -> BgpSeedMapV6 {
    let mut seeds: BgpSeedMapV6 = BTreeMap::new();
    for (node, cfg) in cfgs {
        let (uid, vrf) = node;
        let dev = &topo.devices[uid];
        let mut r: BTreeMap<Ipv6Cidr, BgpRibEntryV6> = BTreeMap::new();

        let mut insert_seed = |entry: BgpRibEntryV6| {
            let pfx = entry.prefix;
            match r.get(&pfx) {
                None => {
                    r.insert(pfx, entry);
                }
                Some(cur) if entry.preference < cur.preference => {
                    r.insert(pfx, entry);
                }
                _ => {}
            }
        };

        for (ifn, cidr) in dev.l3_ipv6s_in_vrf(vrf.as_deref()) {
            if is_ipv6_link_local(cidr.addr) {
                continue;
            }
            insert_seed(BgpRibEntryV6 {
                prefix: ipv6_network_cidr(cidr),
                next_hop: cidr.addr,
                as_path: Vec::new(),
                communities: Vec::new(),
                local_pref: 100,
                med: 0,
                origin: 0,
                learned_from_ibgp: false,
                learned_from_rr_client: false,
                learned_rr_cluster_id: None,
                originator_id: None,
                cluster_list: Vec::new(),
                peer_router_id: cfg.router_id,
                source_proto: RoutingProtocol::Direct,
                source_if: Some(ifn),
                preference: 0,
                is_seeded_l3vpn: false,
                learned_from_peer: None,
                learned_from_peer_key: None,
                multipath_enabled: false,
                multipath_multiple_as: false,
                use_explicit_null: false,
            });
        }

        for sr in static_routes_v6_in_vrf(dev, vrf.as_deref()) {
            let nh_opt = resolve_static_route_v6(dev, vrf.as_deref(), &sr)
                .or_else(|| {
                    if let RouteNextHopV6::Ip(nh) = sr.next_hop {
                        resolve_igp_direct_v6_in_vrf(topo, *uid, vrf.as_deref(), nh)
                            .map(|(ifn, n)| (n, ifn))
                    } else {
                        None
                    }
                })
                .map(|(nh, _)| {
                    if !nh.is_unspecified() {
                        nh
                    } else {
                        dev.l3_ipv6s_in_vrf(vrf.as_deref())
                            .into_iter()
                            .find(|(_, c)| !is_ipv6_link_local(c.addr))
                            .map(|(_, c)| c.addr)
                            .unwrap_or(Ipv6Addr::UNSPECIFIED)
                    }
                });
            if let Some(nh) = nh_opt {
                insert_seed(BgpRibEntryV6 {
                    prefix: ipv6_network_cidr(sr.prefix),
                    next_hop: nh,
                    as_path: Vec::new(),
                    communities: Vec::new(),
                    local_pref: 100,
                    med: 0,
                    origin: 0,
                    learned_from_ibgp: false,
                    learned_from_rr_client: false,
                    learned_rr_cluster_id: None,
                    originator_id: None,
                    cluster_list: Vec::new(),
                    peer_router_id: cfg.router_id,
                    source_proto: RoutingProtocol::Static,
                    source_if: None,
                    preference: sr.preference,
                    is_seeded_l3vpn: false,
                    learned_from_peer: None,
                    learned_from_peer_key: None,
                    multipath_enabled: false,
                    multipath_multiple_as: false,
                    use_explicit_null: false,
                });
            }
        }

        for dr in &dev.dynamic_routes_v6 {
            if dr.vrf.as_deref() == vrf.as_deref()
                && !matches!(dr.protocol, RoutingProtocol::Bgp | RoutingProtocol::Ldp)
            {
                let is_l3vpn = dr.protocol == RoutingProtocol::L3Vpn;
                let seed_med = if is_l3vpn { dr.med } else { 0 };
                let seed_proto = if is_l3vpn {
                    RoutingProtocol::Bgp
                } else {
                    dr.protocol
                };
                let is_agg_or_gen = matches!(
                    dr.protocol,
                    RoutingProtocol::Aggregate | RoutingProtocol::Generate
                );
                let seed_nh = if is_agg_or_gen
                    && (dr.next_hop_ip.is_unspecified()
                        || matches!(dr.egress_if.as_str(), "Discard" | "Reject"))
                {
                    dev.l3_ipv6s_in_vrf(vrf.as_deref())
                        .into_iter()
                        .find(|(_, c)| !is_ipv6_link_local(c.addr))
                        .map(|(_, c)| c.addr)
                        .unwrap_or(Ipv6Addr::UNSPECIFIED)
                } else {
                    dr.next_hop_ip
                };
                let seed_comms = if is_agg_or_gen {
                    dev.aggregate_communities
                        .get(&(vrf.clone(), dr.prefix.to_string()))
                        .cloned()
                        .unwrap_or_default()
                } else {
                    Vec::new()
                };
                let seed_origin = if is_agg_or_gen {
                    lookup_aggregate_meta(dev, vrf.as_deref(), &dr.prefix.to_string(), true)
                        .origin
                        .as_deref()
                        .and_then(parse_origin_code)
                        .unwrap_or(0)
                } else {
                    0
                };
                insert_seed(BgpRibEntryV6 {
                    prefix: ipv6_network_cidr(dr.prefix),
                    next_hop: seed_nh,
                    as_path: if is_l3vpn || is_agg_or_gen {
                        dr.as_path.clone()
                    } else {
                        Vec::new()
                    },
                    communities: seed_comms,
                    local_pref: if is_l3vpn { dr.local_pref } else { 100 },
                    med: seed_med,
                    origin: seed_origin,
                    learned_from_ibgp: false,
                    learned_from_rr_client: false,
                    learned_rr_cluster_id: None,
                    originator_id: None,
                    cluster_list: Vec::new(),
                    peer_router_id: cfg.router_id,
                    source_proto: seed_proto,
                    source_if: if matches!(dr.egress_if.as_str(), "Discard" | "Reject" | "") {
                        None
                    } else {
                        Some(dr.egress_if.clone())
                    },
                    preference: dr.preference,
                    is_seeded_l3vpn: is_l3vpn,
                    learned_from_peer: None,
                    learned_from_peer_key: None,
                    multipath_enabled: false,
                    multipath_multiple_as: false,
                    use_explicit_null: false,
                });
            }
        }

        seeds.insert(node.clone(), r);
    }
    seeds
}

fn select_bgp_best_paths_v6(
    topo: &Topology,
    dev_id: DeviceId,
    cfg: Option<&BgpRouterCfg>,
    vrf: Option<&str>,
    candidates: &[BgpRibEntryV6],
    underlay_routes: Option<&[DynamicRouteV6]>,
) -> Vec<BgpRibEntryV6> {
    let mut pool: Vec<(BgpRibEntryV6, u32)> = candidates
        .iter()
        .filter_map(|e| {
            let igp_m = resolve_bgp_nexthop_v6_igp_metric(
                topo,
                dev_id,
                cfg,
                vrf,
                e.next_hop,
                underlay_routes,
            )?;
            Some((e.clone(), igp_m))
        })
        .collect();
    if pool.is_empty() {
        return Vec::new();
    }

    let max_lp = pool.iter().map(|(e, _)| e.local_pref).max().unwrap();
    pool.retain(|(e, _)| e.local_pref == max_lp);

    let min_as_len = pool.iter().map(|(e, _)| e.as_path.len()).min().unwrap();
    pool.retain(|(e, _)| e.as_path.len() == min_as_len);

    let min_origin = pool.iter().map(|(e, _)| e.origin).min().unwrap();
    pool.retain(|(e, _)| e.origin == min_origin);

    let mut min_med_by_as: BTreeMap<Option<u32>, u32> = BTreeMap::new();
    for (e, _) in &pool {
        let first_as = e.as_path.first().copied();
        min_med_by_as
            .entry(first_as)
            .and_modify(|m| *m = (*m).min(e.med))
            .or_insert(e.med);
    }
    pool.retain(|(e, _)| {
        let first_as = e.as_path.first().copied();
        e.med == min_med_by_as[&first_as]
    });

    if pool.iter().any(|(e, _)| !e.learned_from_ibgp) {
        pool.retain(|(e, _)| !e.learned_from_ibgp);
    }

    let min_igp = pool.iter().map(|(_, m)| *m).min().unwrap();
    pool.retain(|(_, m)| *m == min_igp);

    pool.sort_by_key(|(e, _)| {
        (
            e.originator_id.unwrap_or(e.peer_router_id),
            e.cluster_list.len(),
            e.learned_from_peer_key
                .unwrap_or(BgpPeerKey::V4(Ipv4Addr::BROADCAST)),
        )
    });

    let primary = pool[0].0.clone();
    let mut out = vec![primary.clone()];

    if primary.multipath_enabled {
        let primary_first_as = primary.as_path.first().copied();
        for (cand, _) in pool.into_iter().skip(1) {
            if !cand.multipath_enabled {
                continue;
            }
            let mult_as_ok = primary.multipath_multiple_as
                || cand.multipath_multiple_as
                || cand.as_path.first().copied() == primary_first_as;
            if mult_as_ok {
                out.push(cand);
            }
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn recompute_active_rib_v6_for_prefix(
    topo: &Topology,
    dev_id: DeviceId,
    cfg: Option<&BgpRouterCfg>,
    vrf: Option<&str>,
    pfx: Ipv6Cidr,
    seed: Option<&BgpRibEntryV6>,
    adj_in: &BTreeMap<(BgpNode, BgpPeerKey, Ipv6Cidr), BgpRibEntryV6>,
    underlay_routes: Option<&[DynamicRouteV6]>,
) -> Vec<BgpRibEntryV6> {
    let bgp_cands: Vec<BgpRibEntryV6> = adj_in
        .iter()
        .filter(|((_, _, p), _)| *p == pfx)
        .map(|(_, e)| e.clone())
        .collect();
    let best_bgp = select_bgp_best_paths_v6(topo, dev_id, cfg, vrf, &bgp_cands, underlay_routes);

    match (seed, best_bgp.is_empty()) {
        (Some(s), true) => vec![s.clone()],
        (None, false) => best_bgp,
        (None, true) => Vec::new(),
        (Some(s), false) => {
            if s.is_seeded_l3vpn {
                let b = &best_bgp[0];
                let b_rank = (b.local_pref, Reverse(b.as_path.len()), Reverse(b.origin));
                let s_rank = (s.local_pref, Reverse(s.as_path.len()), Reverse(s.origin));
                match b_rank.cmp(&s_rank) {
                    std::cmp::Ordering::Greater => best_bgp,
                    std::cmp::Ordering::Less => vec![s.clone()],
                    std::cmp::Ordering::Equal => {
                        if b.as_path.first() == s.as_path.first() && b.med != s.med {
                            if b.med < s.med {
                                best_bgp
                            } else {
                                vec![s.clone()]
                            }
                        } else {
                            best_bgp
                        }
                    }
                }
            } else if 170 < s.preference {
                best_bgp
            } else {
                vec![s.clone()]
            }
        }
    }
}

fn rebuild_all_active_ribs_v6(
    topo: &Topology,
    cfgs: &BTreeMap<BgpNode, BgpRouterCfg>,
    seeds: &BgpSeedMapV6,
    adj_rib_in: &BgpAdjRibInMapV6,
    underlay_routes: Option<&BTreeMap<BgpNode, Vec<DynamicRouteV6>>>,
) -> BgpActiveRibMapV6 {
    let mut active: BgpActiveRibMapV6 = BTreeMap::new();
    let all_nodes: BTreeSet<BgpNode> = seeds
        .keys()
        .chain(adj_rib_in.keys())
        .cloned()
        .collect();
    for node in all_nodes {
        let u_underlay = underlay_routes.and_then(|m| m.get(&node)).map(Vec::as_slice);
        let node_seeds = seeds.get(&node);
        let node_adj = adj_rib_in.get(&node);
        let mut prefixes: BTreeSet<Ipv6Cidr> = BTreeSet::new();
        if let Some(s) = node_seeds {
            prefixes.extend(s.keys().copied());
        }
        if let Some(a) = node_adj {
            prefixes.extend(a.keys().map(|(_, _, p)| *p));
        }
        let empty_adj = BTreeMap::new();
        let adj_ref = node_adj.unwrap_or(&empty_adj);
        let mut node_active = BTreeMap::new();
        for pfx in prefixes {
            let chosen = recompute_active_rib_v6_for_prefix(
                topo,
                node.0,
                cfgs.get(&node),
                node.1.as_deref(),
                pfx,
                node_seeds.and_then(|s| s.get(&pfx)),
                adj_ref,
                u_underlay,
            );
            if !chosen.is_empty() {
                node_active.insert(pfx, chosen);
            }
        }
        active.insert(node, node_active);
    }
    active
}

fn run_bgp_convergence_v6(
    topo: &Topology,
    cfgs: &BTreeMap<BgpNode, BgpRouterCfg>,
    sessions_v6: &BTreeMap<BgpNode, Vec<UnifiedBgpSessionV6>>,
    seeds: &BgpSeedMapV6,
    adj_rib_in: &mut BgpAdjRibInMapV6,
    underlay_routes: Option<&BTreeMap<BgpNode, Vec<DynamicRouteV6>>>,
) -> BgpActiveRibMapV6 {
    let mut active_ribs = rebuild_all_active_ribs_v6(topo, cfgs, seeds, adj_rib_in, underlay_routes);

    for _ in 0..64 {
        let mut updates: Vec<(BgpNode, (BgpNode, BgpPeerKey, Ipv6Cidr), BgpRibEntryV6)> =
            Vec::new();
        for (unode, sessions) in sessions_v6 {
            let udev = &topo.devices[&unode.0];
            let ucfg = &cfgs[unode];
            let u_has_6pe_tunnel = has_mpls_ipv6_tunneling(udev);
            let Some(urib) = active_ribs.get(unode) else {
                continue;
            };

            for sess in sessions {
                let ncfg = &sess.ncfg;
                let pnode = &sess.pnode;
                let p_as = ncfg.peer_as;
                let pcfg = &cfgs[pnode];
                let peer_rev = sessions_v6.get(pnode).and_then(|list| {
                    list.iter()
                        .find(|ps| {
                            ps.pnode == *unode
                                && ps.peer_key == sess.local_key
                                && ps.local_key == sess.peer_key
                                && ps.ncfg.peering_as() == ncfg.peer_as
                                && ps.ncfg.peer_as == ncfg.peering_as()
                        })
                        .or_else(|| {
                            list.iter()
                                .find(|ps| ps.pnode == *unode && ps.peer_key == sess.local_key)
                        })
                        .or_else(|| list.iter().find(|ps| ps.pnode == *unode))
                });
                let peer_ncfg = peer_rev.map(|ps| &ps.ncfg);
                let peer_import = peer_ncfg
                    .map(|p| p.import_policies.as_slice())
                    .unwrap_or(&[]);
                let peer_multipath = peer_ncfg.is_some_and(|p| p.multipath);
                let peer_mult_as = peer_ncfg.is_some_and(|p| p.multipath_multiple_as);
                let peer_allow_loops = peer_ncfg.map(|p| p.allow_loops).unwrap_or(1);
                let peer_global_as = peer_ncfg.map(|p| p.global_as).unwrap_or(p_as);
                let peer_is_rr_receiving_from_client = peer_ncfg.is_some_and(|p| p.is_rr_client());
                let peer_rr_cluster_id = peer_ncfg.and_then(|p| p.cluster_id);

                for (prefix, entries) in urib {
                    let Some(entry) = entries.first() else {
                        continue;
                    };
                    if entry.learned_from_peer.as_ref() == Some(pnode)
                        && entry.learned_from_peer_key == Some(sess.peer_key)
                    {
                        continue;
                    }
                    if entry.learned_from_ibgp && ncfg.is_ibgp {
                        let can_reflect = entry.learned_from_rr_client || ncfg.is_rr_client();
                        if !can_reflect {
                            continue;
                        }
                    }
                    if entry.source_proto == RoutingProtocol::Bgp {
                        if has_well_known_community(
                            &entry.communities,
                            "no-advertise",
                            "65535:65282",
                        ) {
                            continue;
                        }
                        if !ncfg.is_ibgp
                            && (has_well_known_community(
                                &entry.communities,
                                "no-export",
                                "65535:65281",
                            ) || has_well_known_community(
                                &entry.communities,
                                "no-export-subconfed",
                                "65535:65283",
                            ))
                        {
                            continue;
                        }
                    }

                    // For 6PE sessions, originating a non-6PE route into IPv4 MPLS requires
                    // `protocols mpls ipv6-tunneling` on the originating PE.
                    let already_6pe = entry.next_hop.to_ipv4_mapped().is_some();
                    if sess.is_6pe && !already_6pe && !u_has_6pe_tunnel {
                        continue;
                    }

                    let mut new_as = entry.as_path.clone();
                    let mut communities = entry.communities.clone();
                    let mut next_hop = if sess.is_6pe {
                        if !ncfg.is_ibgp
                            || entry.source_proto != RoutingProtocol::Bgp
                            || !already_6pe
                        {
                            sess.local_nh_v6
                        } else {
                            entry.next_hop
                        }
                    } else if !ncfg.is_ibgp {
                        if ncfg.no_nexthop_change
                            && entry.source_proto == RoutingProtocol::Bgp
                            && !already_6pe
                        {
                            entry.next_hop
                        } else {
                            sess.local_nh_v6
                        }
                    } else if entry.source_proto != RoutingProtocol::Bgp || already_6pe {
                        sess.local_nh_v6
                    } else {
                        entry.next_hop
                    };

                    let mut local_pref = if !ncfg.is_ibgp { 100 } else { entry.local_pref };
                    let mut med = if !ncfg.is_ibgp { 0 } else { entry.med };
                    let mut origin = entry.origin;

                    if !ncfg.export_policies.is_empty() {
                        let u_pol_opts = effective_policy_options(udev);
                        let mut decision = PolicyEvalDecision::NextPolicy;
                        for pol in &ncfg.export_policies {
                            let ev = eval_policy_v6_for_proto(
                                &u_pol_opts,
                                pol,
                                *prefix,
                                entry.source_proto,
                                entry.source_if.as_deref(),
                                unode.1.as_deref(),
                                &new_as,
                                &communities,
                            );
                            match ev.decision {
                                PolicyEvalDecision::Accept => {
                                    if ncfg.is_ibgp {
                                        if let Some(lp) = ev.local_pref {
                                            local_pref = lp;
                                        }
                                    }
                                    if let Some(m) = ev.metric {
                                        med = m;
                                    }
                                    if ev.next_hop_self {
                                        next_hop = sess.local_nh_v6;
                                    }
                                    if let Some(o) = ev
                                        .origin_override
                                        .as_deref()
                                        .and_then(parse_origin_code)
                                    {
                                        origin = o;
                                    }
                                    if !ev.as_path_prepend.is_empty() {
                                        let mut prep = ev.as_path_prepend;
                                        prep.extend(new_as);
                                        new_as = prep;
                                    }
                                    if !ev.community_actions.is_empty() {
                                        apply_community_actions(
                                            &u_pol_opts,
                                            &mut communities,
                                            &ev.community_actions,
                                        );
                                    }
                                    decision = PolicyEvalDecision::Accept;
                                    break;
                                }
                                PolicyEvalDecision::Reject => {
                                    decision = PolicyEvalDecision::Reject;
                                    break;
                                }
                                PolicyEvalDecision::NextPolicy => {
                                    if ncfg.is_ibgp {
                                        if let Some(lp) = ev.local_pref {
                                            local_pref = lp;
                                        }
                                    }
                                    if let Some(m) = ev.metric {
                                        med = m;
                                    }
                                    if ev.next_hop_self {
                                        next_hop = sess.local_nh_v6;
                                    }
                                    if let Some(o) = ev
                                        .origin_override
                                        .as_deref()
                                        .and_then(parse_origin_code)
                                    {
                                        origin = o;
                                    }
                                    if !ev.as_path_prepend.is_empty() {
                                        let mut prep = ev.as_path_prepend;
                                        prep.extend(new_as);
                                        new_as = prep;
                                    }
                                    if !ev.community_actions.is_empty() {
                                        apply_community_actions(
                                            &u_pol_opts,
                                            &mut communities,
                                            &ev.community_actions,
                                        );
                                    }
                                }
                            }
                        }
                        let accepted = match decision {
                            PolicyEvalDecision::Accept => true,
                            PolicyEvalDecision::Reject => false,
                            PolicyEvalDecision::NextPolicy => {
                                entry.source_proto == RoutingProtocol::Bgp
                            }
                        };
                        if !accepted {
                            continue;
                        }
                    } else if entry.source_proto != RoutingProtocol::Bgp {
                        continue;
                    }

                    if !ncfg.is_ibgp {
                        if ncfg.as_override {
                            for a in &mut new_as {
                                if *a == p_as || *a == peer_global_as {
                                    *a = ncfg.peering_as();
                                }
                            }
                        }
                        if let Some(la) = ncfg.local_as {
                            if la != ncfg.global_as {
                                if !ncfg.local_as_no_prepend_global {
                                    new_as.insert(0, ncfg.global_as);
                                }
                                new_as.insert(0, la);
                            } else {
                                new_as.insert(0, ncfg.global_as);
                            }
                        } else {
                            new_as.insert(0, ncfg.global_as);
                        }
                        let loop_count_peering = new_as.iter().filter(|&&a| a == p_as).count();
                        let loop_count_global =
                            new_as.iter().filter(|&&a| a == peer_global_as).count();
                        if loop_count_peering.max(loop_count_global) >= peer_allow_loops as usize {
                            continue;
                        }
                        if let Some(p_n) = peer_ncfg {
                            if let Some(pla) = p_n.local_as {
                                if pla != p_n.global_as
                                    && !p_n.local_as_private
                                    && !p_n.local_as_alias
                                {
                                    new_as.insert(0, pla);
                                }
                            }
                        }
                    }

                    let (originator_id, cluster_list) = if !ncfg.is_ibgp {
                        (None, Vec::new())
                    } else if entry.learned_from_ibgp {
                        let orig = entry.originator_id.or(Some(entry.peer_router_id));
                        let mut cl = entry.cluster_list.clone();
                        if let Some(cid) = ncfg
                            .cluster_id
                            .or(entry.learned_rr_cluster_id)
                            .or_else(|| ucfg.primary_cluster_id())
                        {
                            cl.insert(0, cid);
                        }
                        (orig, cl)
                    } else {
                        (entry.originator_id, entry.cluster_list.clone())
                    };

                    if ncfg.is_ibgp {
                        if originator_id == Some(pcfg.router_id) {
                            continue;
                        }
                        if cluster_list.iter().any(|c| pcfg.cluster_ids.contains(c)) {
                            continue;
                        }
                    }

                    let pdev = &topo.devices[&pnode.0];
                    if !peer_import.is_empty() {
                        let p_pol_opts = effective_policy_options(pdev);
                        let mut decision = PolicyEvalDecision::NextPolicy;
                        for ipol in peer_import {
                            let ev = eval_policy_v6_for_proto(
                                &p_pol_opts,
                                ipol,
                                *prefix,
                                RoutingProtocol::Bgp,
                                None,
                                pnode.1.as_deref(),
                                &new_as,
                                &communities,
                            );
                            match ev.decision {
                                PolicyEvalDecision::Accept => {
                                    if let Some(lp) = ev.local_pref {
                                        local_pref = lp;
                                    }
                                    if let Some(m) = ev.metric {
                                        med = m;
                                    }
                                    if let Some(o) = ev
                                        .origin_override
                                        .as_deref()
                                        .and_then(parse_origin_code)
                                    {
                                        origin = o;
                                    }
                                    if !ev.as_path_prepend.is_empty() {
                                        let mut prep = ev.as_path_prepend;
                                        prep.extend(new_as);
                                        new_as = prep;
                                    }
                                    if !ev.community_actions.is_empty() {
                                        apply_community_actions(
                                            &p_pol_opts,
                                            &mut communities,
                                            &ev.community_actions,
                                        );
                                    }
                                    decision = PolicyEvalDecision::Accept;
                                    break;
                                }
                                PolicyEvalDecision::Reject => {
                                    decision = PolicyEvalDecision::Reject;
                                    break;
                                }
                                PolicyEvalDecision::NextPolicy => {
                                    if let Some(lp) = ev.local_pref {
                                        local_pref = lp;
                                    }
                                    if let Some(m) = ev.metric {
                                        med = m;
                                    }
                                    if let Some(o) = ev
                                        .origin_override
                                        .as_deref()
                                        .and_then(parse_origin_code)
                                    {
                                        origin = o;
                                    }
                                    if !ev.as_path_prepend.is_empty() {
                                        let mut prep = ev.as_path_prepend;
                                        prep.extend(new_as);
                                        new_as = prep;
                                    }
                                    if !ev.community_actions.is_empty() {
                                        apply_community_actions(
                                            &p_pol_opts,
                                            &mut communities,
                                            &ev.community_actions,
                                        );
                                    }
                                }
                            }
                        }
                        if decision == PolicyEvalDecision::Reject {
                            continue;
                        }
                    }

                    let cand = BgpRibEntryV6 {
                        prefix: *prefix,
                        next_hop,
                        as_path: new_as,
                        communities,
                        local_pref,
                        med,
                        origin,
                        learned_from_ibgp: ncfg.is_ibgp,
                        learned_from_rr_client: peer_is_rr_receiving_from_client,
                        learned_rr_cluster_id: peer_rr_cluster_id,
                        originator_id,
                        cluster_list,
                        peer_router_id: ucfg.router_id,
                        source_proto: RoutingProtocol::Bgp,
                        source_if: None,
                        preference: 170,
                        is_seeded_l3vpn: false,
                        learned_from_peer: Some(unode.clone()),
                        learned_from_peer_key: Some(sess.local_key),
                        multipath_enabled: peer_multipath,
                        multipath_multiple_as: peer_mult_as,
                        use_explicit_null: if sess.is_6pe {
                            sess.use_explicit_null
                        } else {
                            entry.use_explicit_null
                        },
                    };
                    updates.push((
                        pnode.clone(),
                        (unode.clone(), sess.local_key, *prefix),
                        cand,
                    ));
                }
            }
        }

        let mut next_adj_rib_in: BgpAdjRibInMapV6 = BTreeMap::new();
        for (pnode, adj_key, cand) in updates {
            next_adj_rib_in
                .entry(pnode)
                .or_default()
                .insert(adj_key, cand);
        }
        if next_adj_rib_in == *adj_rib_in {
            break;
        }
        *adj_rib_in = next_adj_rib_in;
        let next_active_ribs =
            rebuild_all_active_ribs_v6(topo, cfgs, seeds, adj_rib_in, underlay_routes);
        if next_active_ribs == active_ribs {
            active_ribs = next_active_ribs;
            break;
        }
        active_ribs = next_active_ribs;
    }

    active_ribs
}

fn collect_bgp_routes_v6(
    topo: &Topology,
    active_ribs: &BgpActiveRibMapV6,
    adj_rib_in: &BgpAdjRibInMapV6,
    underlay_routes: Option<&BTreeMap<BgpNode, Vec<DynamicRouteV6>>>,
) -> BgpCollectedRoutesV6 {
    let mut out_map: BTreeMap<BgpNode, Vec<DynamicRouteV6>> = BTreeMap::new();
    let mut received_counts: BgpV6PeerCounts = BTreeMap::new();
    let mut active_counts: BgpV6PeerCounts = BTreeMap::new();

    for (node, p_adj) in adj_rib_in {
        let mut peer_counts: BTreeMap<(BgpNode, BgpPeerKey), usize> = BTreeMap::new();
        for (from_node, from_key, _) in p_adj.keys() {
            *peer_counts
                .entry((from_node.clone(), *from_key))
                .or_insert(0) += 1;
        }
        received_counts.insert(node.clone(), peer_counts);
    }

    for (node, rib) in active_ribs {
        let (did, vrf) = node;
        let dev = &topo.devices[did];
        let has_6pe_tunnel = has_mpls_ipv6_tunneling(dev);
        let u_routes = underlay_routes.and_then(|m| m.get(node)).map(Vec::as_slice);
        let local_nets: Vec<Ipv6Cidr> = dev
            .l3_ipv6s_in_vrf(vrf.as_deref())
            .into_iter()
            .filter(|(_, c)| !is_ipv6_link_local(c.addr))
            .map(|(_, c)| ipv6_network_cidr(c))
            .collect();
        let mut out_routes = Vec::new();
        for (&net, entries) in rib {
            if entries
                .first()
                .is_none_or(|e| e.source_proto != RoutingProtocol::Bgp || e.is_seeded_l3vpn)
            {
                continue;
            }
            if local_nets.contains(&net) {
                continue;
            }
            let primary = &entries[0];
            type LabelHopGroupV6 = (Vec<u32>, Vec<(Ipv6Addr, String)>);
            let mut label_groups: Vec<LabelHopGroupV6> = Vec::new();
            let mut installed_any = false;

            for e in entries {
                if let Some(v4_nh) = e.next_hop.to_ipv4_mapped() {
                    // 6PE: strictly require `protocols mpls ipv6-tunneling` AND an active `inet.3` LDP LSP!
                    if !has_6pe_tunnel {
                        continue;
                    }
                    if let Some((egress_if, ldp_nh_v4, mut labels, _)) =
                        resolve_inet3_lsp(dev, vrf.as_deref(), v4_nh)
                    {
                        // Inner label 2 = IPv6 Explicit Null (RFC 4798) when `explicit-null` is configured
                        if e.use_explicit_null {
                            labels.push(2);
                        }
                        let pair = (ldp_nh_v4.to_ipv6_mapped(), egress_if);
                        if let Some((_, hops)) = label_groups.iter_mut().find(|(l, _)| *l == labels)
                        {
                            if !hops.contains(&pair) {
                                hops.push(pair);
                            }
                        } else {
                            label_groups.push((labels, vec![pair]));
                        }
                    }
                } else {
                    let (hops, _) = resolve_next_hops_v6_with_metric(
                        topo,
                        *did,
                        vrf.as_deref(),
                        e.next_hop,
                        u_routes,
                    );
                    if !hops.is_empty() {
                        let target_hops = if let Some((_, existing)) =
                            label_groups.iter_mut().find(|(l, _)| l.is_empty())
                        {
                            existing
                        } else {
                            label_groups.push((Vec::new(), Vec::new()));
                            &mut label_groups.last_mut().unwrap().1
                        };
                        for (egress_if, nh6) in hops {
                            let pair = (nh6, egress_if);
                            if !target_hops.contains(&pair) {
                                target_hops.push(pair);
                            }
                        }
                    }
                }
            }
            for (mpls_push_labels, mut resolved_hops) in label_groups {
                if !resolved_hops.is_empty() {
                    installed_any = true;
                    let (first_nh, first_if) = resolved_hops.remove(0);
                    out_routes.push(DynamicRouteV6 {
                        protocol: RoutingProtocol::Bgp,
                        prefix: net,
                        next_hop_ip: first_nh,
                        egress_if: first_if,
                        preference: 170,
                        metric: primary.med,
                        vrf: vrf.clone(),
                        mpls_push_labels,
                        as_path: primary.as_path.clone(),
                        local_pref: primary.local_pref,
                        med: primary.med,
                        ecmp_next_hops: resolved_hops,
                    });
                }
            }
            if installed_any {
                if let (Some(from_node), Some(from_key)) = (
                    primary.learned_from_peer.as_ref(),
                    primary.learned_from_peer_key,
                ) {
                    *active_counts
                        .entry(node.clone())
                        .or_default()
                        .entry((from_node.clone(), from_key))
                        .or_insert(0) += 1;
                }
            }
        }
        out_map.insert(node.clone(), out_routes);
    }
    (out_map, received_counts, active_counts)
}

pub fn recompute_bgp(topo: &mut Topology) {
    // Clear only BGP routes & peer states so multi-round convergence preserves other protocols
    for dev in topo.devices.values_mut() {
        dev.dynamic_routes
            .retain(|r| r.protocol != RoutingProtocol::Bgp);
        dev.dynamic_routes_v6
            .retain(|r| r.protocol != RoutingProtocol::Bgp);
        dev.bgp_peers.clear();
    }

    let mut cfgs: BTreeMap<BgpNode, BgpRouterCfg> = BTreeMap::new();
    for (&id, dev) in &topo.devices {
        if let Some(c) = parse_bgp_cfg(dev, None) {
            cfgs.insert((id, None), c);
        }
        for vrf_name in dev.routing_instances.keys() {
            if let Some(c) = parse_bgp_cfg(dev, Some(vrf_name)) {
                cfgs.insert((id, Some(vrf_name.clone())), c);
            }
        }
    }
    if cfgs.is_empty() {
        return;
    }

    // ---- IPv4 BGP (Phase A underlay + Phase B overlay) ----
    let (sessions_a, mut peer_states, mut peer_dev_lookup) =
        evaluate_bgp_sessions(topo, &cfgs, None);
    let seeds = seed_bgp_ribs(topo, &cfgs);
    let mut adj_rib_in: BgpAdjRibInMap = BTreeMap::new();
    let active_a = run_bgp_convergence(topo, &cfgs, &sessions_a, &seeds, &mut adj_rib_in, None);
    let (underlay_routes, mut counts_map) =
        collect_bgp_routes(topo, &active_a, &adj_rib_in, None);

    let (sessions_b, peer_states_b, peer_dev_lookup_b) =
        evaluate_bgp_sessions(topo, &cfgs, Some(&underlay_routes));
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

    let (final_sessions_v4, final_routes) = if est_b > est_a {
        peer_states = peer_states_b;
        peer_dev_lookup = peer_dev_lookup_b;
        let mut adj_rib_in_b: BgpAdjRibInMap = BTreeMap::new();
        let active_b = run_bgp_convergence(
            topo,
            &cfgs,
            &sessions_b,
            &seeds,
            &mut adj_rib_in_b,
            Some(&underlay_routes),
        );
        let (routes_b, counts_b) =
            collect_bgp_routes(topo, &active_b, &adj_rib_in_b, Some(&underlay_routes));
        counts_map = counts_b;
        (sessions_b, routes_b)
    } else {
        (sessions_a, underlay_routes)
    };

    for (node, out_routes) in final_routes {
        if let Some(mdev) = topo.devices.get_mut(&node.0) {
            mdev.dynamic_routes.extend(out_routes);
        }
    }

    // ---- IPv6 MP-BGP (`family inet6 unicast` & 6PE `family inet6 labeled-unicast`) ----
    let (sessions_v6_a, mut peer_states_v6, mut peer_dev_lookup_v6) =
        evaluate_bgp_sessions_v6(topo, &cfgs, None);
    let unified_v6_a = build_unified_v6_sessions(topo, &final_sessions_v4, &sessions_v6_a);
    let seeds_v6 = seed_bgp_ribs_v6(topo, &cfgs);
    let mut adj_rib_in_v6: BgpAdjRibInMapV6 = BTreeMap::new();
    let active_v6_a = run_bgp_convergence_v6(
        topo,
        &cfgs,
        &unified_v6_a,
        &seeds_v6,
        &mut adj_rib_in_v6,
        None,
    );
    let (underlay_routes_v6, mut rx_counts_v6, mut act_counts_v6) =
        collect_bgp_routes_v6(topo, &active_v6_a, &adj_rib_in_v6, None);

    let (sessions_v6_b, peer_states_v6_b, peer_dev_lookup_v6_b) =
        evaluate_bgp_sessions_v6(topo, &cfgs, Some(&underlay_routes_v6));
    let est_v6_a: usize = peer_states_v6
        .values()
        .flat_map(|v| v.iter())
        .filter(|p| p.established)
        .count();
    let est_v6_b: usize = peer_states_v6_b
        .values()
        .flat_map(|v| v.iter())
        .filter(|p| p.established)
        .count();

    let final_routes_v6 = if est_v6_b > est_v6_a {
        peer_states_v6 = peer_states_v6_b;
        peer_dev_lookup_v6 = peer_dev_lookup_v6_b;
        let unified_v6_b = build_unified_v6_sessions(topo, &final_sessions_v4, &sessions_v6_b);
        let mut adj_rib_in_v6_b: BgpAdjRibInMapV6 = BTreeMap::new();
        let active_v6_b = run_bgp_convergence_v6(
            topo,
            &cfgs,
            &unified_v6_b,
            &seeds_v6,
            &mut adj_rib_in_v6_b,
            Some(&underlay_routes_v6),
        );
        let (routes_v6_b, rx_b, act_b) = collect_bgp_routes_v6(
            topo,
            &active_v6_b,
            &adj_rib_in_v6_b,
            Some(&underlay_routes_v6),
        );
        rx_counts_v6 = rx_b;
        act_counts_v6 = act_b;
        routes_v6_b
    } else {
        underlay_routes_v6
    };

    for (node, out_routes) in final_routes_v6 {
        if let Some(mdev) = topo.devices.get_mut(&node.0) {
            mdev.dynamic_routes_v6.extend(out_routes);
        }
    }

    // Commit IPv4 peer states (with v4 + any 6PE/dual-stack v6 prefix counts)
    for (node, mut peers) in peer_states {
        let peer_counts = counts_map.remove(&node).unwrap_or_default();
        let v6_rx = rx_counts_v6.get(&node);
        let v6_act = act_counts_v6.get(&node);
        for p in &mut peers {
            if p.established {
                if let Some(pnode) = peer_dev_lookup.get(&(node.clone(), p.peer_ip)) {
                    p.received_prefixes = peer_counts
                        .get(&(pnode.clone(), p.peer_ip))
                        .copied()
                        .unwrap_or(0);
                    let key = (pnode.clone(), BgpPeerKey::V4(p.peer_ip));
                    p.received_prefixes_v6 = v6_rx.and_then(|m| m.get(&key)).copied().unwrap_or(0);
                    p.active_prefixes_v6 = v6_act.and_then(|m| m.get(&key)).copied().unwrap_or(0);
                }
            }
        }
        if let Some(mdev) = topo.devices.get_mut(&node.0) {
            mdev.bgp_peers.extend(peers);
        }
    }

    // Commit pure IPv6 peer states
    for (node, mut peers) in peer_states_v6 {
        let v6_rx = rx_counts_v6.get(&node);
        let v6_act = act_counts_v6.get(&node);
        for p in &mut peers {
            if p.established {
                if let Some(peer_v6) = p.peer_ip_v6 {
                    if let Some(pnode) = peer_dev_lookup_v6.get(&(node.clone(), peer_v6)) {
                        let key = (pnode.clone(), BgpPeerKey::V6(peer_v6));
                        p.received_prefixes_v6 =
                            v6_rx.and_then(|m| m.get(&key)).copied().unwrap_or(0);
                        p.active_prefixes_v6 =
                            v6_act.and_then(|m| m.get(&key)).copied().unwrap_or(0);
                    }
                }
            }
        }
        if let Some(mdev) = topo.devices.get_mut(&node.0) {
            mdev.bgp_peers.extend(peers);
        }
    }
}
