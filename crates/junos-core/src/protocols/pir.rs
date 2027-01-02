use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, Ipv6Addr};

use crate::junos::config_tree::ConfigNode;
use crate::model::{Device, Ipv4Cidr, Ipv6Cidr, RouteNextHop, StaticRoute, Topology};
use crate::protocols::firewall_policy::{
    evaluate_export_policy_v6_with_context, evaluate_export_policy_with_context, PolicyEvalDecision,
    PolicyRouteContext,
};
use crate::protocols::ospf::{is_ipv6_link_local, parse_vrf_static_routes_v6_from_node};
use crate::protocols::types::{
    DynamicRoute, DynamicRouteV6, PolicyOptions, RouteNextHopV6, RoutingProtocol, StaticRouteV6,
};
use crate::protocols::{effective_policy_options, expanded_active};

fn first_active_key(node: &ConfigNode) -> Option<&String> {
    node.ordered_children()
        .into_iter()
        .find(|(_, child)| child.active)
        .map(|(k, _)| k)
}

fn active_keys_ordered(node: &ConfigNode) -> Vec<String> {
    node.ordered_children()
        .into_iter()
        .filter(|(k, c)| c.active && *k != "[" && *k != "]")
        .map(|(k, _)| k.clone())
        .collect()
}

fn parse_rib_table_name(table: &str) -> Option<(bool, Option<String>)> {
    if table == "inet.0" {
        Some((false, None))
    } else if table == "inet6.0" {
        Some((true, None))
    } else if let Some(ri) = table.strip_suffix(".inet.0") {
        Some((false, Some(ri.to_string())))
    } else {
        table
            .strip_suffix(".inet6.0")
            .map(|ri| (true, Some(ri.to_string())))
    }
}

fn table_name_for(vrf: Option<&str>, is_v6: bool) -> String {
    match (vrf, is_v6) {
        (None, false) => "inet.0".to_string(),
        (None, true) => "inet6.0".to_string(),
        (Some(ri), false) => format!("{ri}.inet.0"),
        (Some(ri), true) => format!("{ri}.inet6.0"),
    }
}

fn vrf_exists(dev: &Device, vrf: Option<&str>) -> bool {
    match vrf {
        None => true,
        Some(ri) => dev.routing_instances.contains_key(ri),
    }
}

fn eval_policy_chain_v4(
    opts: &PolicyOptions,
    policies: &[String],
    prefix: Ipv4Cidr,
    ctx: &PolicyRouteContext<'_>,
) -> bool {
    for pol in policies {
        let ev = evaluate_export_policy_with_context(opts, pol, prefix, ctx);
        match ev.decision {
            PolicyEvalDecision::Accept => return true,
            PolicyEvalDecision::Reject => return false,
            PolicyEvalDecision::NextPolicy => {}
        }
    }
    false
}

fn eval_policy_chain_v6(
    opts: &PolicyOptions,
    policies: &[String],
    prefix: Ipv6Cidr,
    ctx: &PolicyRouteContext<'_>,
) -> bool {
    for pol in policies {
        let ev = evaluate_export_policy_v6_with_context(opts, pol, prefix, ctx);
        match ev.decision {
            PolicyEvalDecision::Accept => return true,
            PolicyEvalDecision::Reject => return false,
            PolicyEvalDecision::NextPolicy => {}
        }
    }
    false
}

fn resolve_direct_v4(dev: &Device, vrf: Option<&str>, ip: Ipv4Addr) -> Option<String> {
    dev.interfaces.values().find_map(|i| {
        if i.is_up()
            && i.routing_instance.as_deref() == vrf
            && i.ipv4.iter().any(|c| c.contains(ip))
        {
            Some(i.name.clone())
        } else {
            None
        }
    })
}

fn resolve_direct_v6(dev: &Device, vrf: Option<&str>, ip: Ipv6Addr) -> Option<String> {
    if let Some(ifn) = dev.interfaces.values().find_map(|i| {
        if i.is_up()
            && i.routing_instance.as_deref() == vrf
            && i.ipv6.iter().any(|c| c.contains(ip))
        {
            Some(i.name.clone())
        } else {
            None
        }
    }) {
        return Some(ifn);
    }
    if is_ipv6_link_local(ip) {
        if let Some(nbr) = dev.ospf3_neighbors.iter().find(|n| {
            n.neighbor_link_local == ip
                && dev
                    .interfaces
                    .get(&n.interface)
                    .is_some_and(|i| i.is_up() && i.routing_instance.as_deref() == vrf)
        }) {
            return Some(nbr.interface.clone());
        }
    }
    None
}

fn resolve_ip_recursive_v4(
    dev: &Device,
    vrf: Option<&str>,
    target_ip: Ipv4Addr,
    depth: u8,
    visited: &mut BTreeSet<Ipv4Addr>,
) -> Option<(Ipv4Addr, String)> {
    if let Some(ifn) = resolve_direct_v4(dev, vrf, target_ip) {
        return Some((target_ip, ifn));
    }
    if depth == 0 || !visited.insert(target_ip) {
        return None;
    }

    enum CandV4<'a> {
        Dyn(&'a DynamicRoute),
        Static(&'a StaticRoute),
    }

    let mut cands: Vec<(std::cmp::Reverse<u8>, u32, u32, CandV4<'_>)> = Vec::new();
    for dr in &dev.dynamic_routes {
        if dr.vrf.as_deref() == vrf
            && !matches!(
                dr.protocol,
                RoutingProtocol::Ldp | RoutingProtocol::Aggregate | RoutingProtocol::Generate
            )
            && !matches!(dr.egress_if.as_str(), "Discard" | "Reject" | "")
            && dr.prefix.contains(target_ip)
        {
            cands.push((
                std::cmp::Reverse(dr.prefix.prefix_len),
                dr.preference,
                dr.metric,
                CandV4::Dyn(dr),
            ));
        }
    }
    let statics: &[StaticRoute] = if let Some(ri_name) = vrf {
        dev.routing_instances
            .get(ri_name)
            .map(|ri| ri.static_routes.as_slice())
            .unwrap_or(&[])
    } else {
        dev.static_routes.as_slice()
    };
    for sr in statics {
        if sr.prefix.contains(target_ip)
            && matches!(sr.next_hop, RouteNextHop::Ip(_) | RouteNextHop::Interface(_))
        {
            cands.push((
                std::cmp::Reverse(sr.prefix.prefix_len),
                sr.preference,
                0,
                CandV4::Static(sr),
            ));
        }
    }
    cands.sort_by_key(|(rlen, pref, metric, _)| (*rlen, *pref, *metric));

    let mut resolved = None;
    for (_, _, _, cand) in cands {
        match cand {
            CandV4::Dyn(dr) => {
                let eff_nh = if dr.next_hop_ip.is_unspecified() {
                    target_ip
                } else {
                    dr.next_hop_ip
                };
                resolved = Some((eff_nh, dr.egress_if.clone()));
                break;
            }
            CandV4::Static(sr) => match &sr.next_hop {
                RouteNextHop::Interface(ifn) => {
                    let norm = ifn.strip_suffix(".0").unwrap_or(ifn.as_str());
                    if let Some(i) = dev
                        .interfaces
                        .get(ifn)
                        .or_else(|| dev.interfaces.get(norm))
                        .filter(|i| i.is_up() && i.routing_instance.as_deref() == vrf)
                    {
                        resolved = Some((Ipv4Addr::UNSPECIFIED, i.name.clone()));
                        break;
                    }
                }
                RouteNextHop::Ip(nh) => {
                    if let Some(ifn) = resolve_direct_v4(dev, vrf, *nh) {
                        resolved = Some((*nh, ifn));
                        break;
                    }
                    if sr.resolve {
                        if let Some(res) =
                            resolve_ip_recursive_v4(dev, vrf, *nh, depth - 1, visited)
                        {
                            resolved = Some(res);
                            break;
                        }
                    }
                }
                _ => {}
            },
        }
    }
    visited.remove(&target_ip);
    resolved
}

/// Resolves an IPv4 static route's forwarding `(next_hop_ip, egress_if)` within `vrf`, supporting
/// `resolve` with depth-8 multi-hop recursion across direct, static(`resolve`), and dynamic routes.
pub fn resolve_static_route_v4(
    dev: &Device,
    vrf: Option<&str>,
    sr: &StaticRoute,
) -> Option<(Ipv4Addr, String)> {
    match &sr.next_hop {
        RouteNextHop::Ip(nh) => {
            if let Some(ifn) = resolve_direct_v4(dev, vrf, *nh) {
                return Some((*nh, ifn));
            }
            if !sr.resolve {
                return None;
            }
            let mut visited = BTreeSet::new();
            resolve_ip_recursive_v4(dev, vrf, *nh, 8, &mut visited)
        }
        RouteNextHop::Interface(ifn) => {
            let norm = ifn.strip_suffix(".0").unwrap_or(ifn.as_str());
            dev.interfaces
                .get(ifn)
                .or_else(|| dev.interfaces.get(norm))
                .filter(|i| i.is_up() && i.routing_instance.as_deref() == vrf)
                .map(|i| (Ipv4Addr::UNSPECIFIED, i.name.clone()))
        }
        RouteNextHop::Discard => Some((Ipv4Addr::UNSPECIFIED, "Discard".to_string())),
        RouteNextHop::Reject => Some((Ipv4Addr::UNSPECIFIED, "Reject".to_string())),
        RouteNextHop::NextTable(_) => None,
    }
}

/// Returns true iff an IPv4 static route is active (directly connected, Discard/Reject, up Interface,
/// or recursively resolvable via `resolve` within 8 hops).
pub fn is_static_route_active_v4(dev: &Device, vrf: Option<&str>, sr: &StaticRoute) -> bool {
    resolve_static_route_v4(dev, vrf, sr).is_some()
}

fn resolve_ip_recursive_v6(
    dev: &Device,
    vrf: Option<&str>,
    vrf_statics: &[StaticRouteV6],
    target_ip: Ipv6Addr,
    depth: u8,
    visited: &mut BTreeSet<Ipv6Addr>,
) -> Option<(Ipv6Addr, String)> {
    if let Some(ifn) = resolve_direct_v6(dev, vrf, target_ip) {
        return Some((target_ip, ifn));
    }
    if depth == 0 || !visited.insert(target_ip) {
        return None;
    }

    enum CandV6<'a> {
        Dyn(&'a DynamicRouteV6),
        Static(&'a StaticRouteV6),
    }

    let mut cands: Vec<(std::cmp::Reverse<u8>, u32, u32, CandV6<'_>)> = Vec::new();
    for dr in &dev.dynamic_routes_v6 {
        if dr.vrf.as_deref() == vrf
            && !matches!(
                dr.protocol,
                RoutingProtocol::Ldp | RoutingProtocol::Aggregate | RoutingProtocol::Generate
            )
            && !matches!(dr.egress_if.as_str(), "Discard" | "Reject" | "")
            && dr.prefix.contains(target_ip)
        {
            cands.push((
                std::cmp::Reverse(dr.prefix.prefix_len),
                dr.preference,
                dr.metric,
                CandV6::Dyn(dr),
            ));
        }
    }
    for sr in vrf_statics {
        if sr.prefix.contains(target_ip) && matches!(sr.next_hop, RouteNextHopV6::Ip(_)) {
            cands.push((
                std::cmp::Reverse(sr.prefix.prefix_len),
                sr.preference,
                0,
                CandV6::Static(sr),
            ));
        }
    }
    cands.sort_by_key(|(rlen, pref, metric, _)| (*rlen, *pref, *metric));

    let mut resolved = None;
    for (_, _, _, cand) in cands {
        match cand {
            CandV6::Dyn(dr) => {
                let eff_nh = if dr.next_hop_ip.is_unspecified() {
                    target_ip
                } else {
                    dr.next_hop_ip
                };
                resolved = Some((eff_nh, dr.egress_if.clone()));
                break;
            }
            CandV6::Static(sr) => {
                if let RouteNextHopV6::Ip(nh) = &sr.next_hop {
                    if let Some(ifn) = resolve_direct_v6(dev, vrf, *nh) {
                        resolved = Some((*nh, ifn));
                        break;
                    }
                    if sr.resolve {
                        if let Some(res) = resolve_ip_recursive_v6(
                            dev,
                            vrf,
                            vrf_statics,
                            *nh,
                            depth - 1,
                            visited,
                        ) {
                            resolved = Some(res);
                            break;
                        }
                    }
                }
            }
        }
    }
    visited.remove(&target_ip);
    resolved
}

fn resolve_static_route_v6_with_table(
    dev: &Device,
    vrf: Option<&str>,
    vrf_statics: &[StaticRouteV6],
    sr: &StaticRouteV6,
) -> Option<(Ipv6Addr, String)> {
    match &sr.next_hop {
        RouteNextHopV6::Ip(nh) => {
            if let Some(ifn) = resolve_direct_v6(dev, vrf, *nh) {
                return Some((*nh, ifn));
            }
            if !sr.resolve {
                return None;
            }
            let mut visited = BTreeSet::new();
            resolve_ip_recursive_v6(dev, vrf, vrf_statics, *nh, 8, &mut visited)
        }
        RouteNextHopV6::Discard => Some((Ipv6Addr::UNSPECIFIED, "Discard".to_string())),
        RouteNextHopV6::Reject => Some((Ipv6Addr::UNSPECIFIED, "Reject".to_string())),
        RouteNextHopV6::NextTable(_) => None,
    }
}

/// Resolves an IPv6 static route's forwarding `(next_hop_ip, egress_if)` within `vrf`, supporting
/// `resolve` with depth-8 multi-hop recursion across direct, static(`resolve`), and dynamic routes.
pub fn resolve_static_route_v6(
    dev: &Device,
    vrf: Option<&str>,
    sr: &StaticRouteV6,
) -> Option<(Ipv6Addr, String)> {
    match &sr.next_hop {
        RouteNextHopV6::Ip(nh) => {
            if let Some(ifn) = resolve_direct_v6(dev, vrf, *nh) {
                return Some((*nh, ifn));
            }
            if !sr.resolve {
                return None;
            }
            let owned_vrf_statics = vrf
                .map(|v| crate::protocols::ospf::static_routes_v6_in_vrf(dev, Some(v)))
                .unwrap_or_default();
            let table: &[StaticRouteV6] = if vrf.is_some() {
                &owned_vrf_statics
            } else {
                &dev.static_routes_v6
            };
            let mut visited = BTreeSet::new();
            resolve_ip_recursive_v6(dev, vrf, table, *nh, 8, &mut visited)
        }
        RouteNextHopV6::Discard => Some((Ipv6Addr::UNSPECIFIED, "Discard".to_string())),
        RouteNextHopV6::Reject => Some((Ipv6Addr::UNSPECIFIED, "Reject".to_string())),
        RouteNextHopV6::NextTable(_) => None,
    }
}

/// Returns true iff an IPv6 static route is active (directly connected, Discard/Reject,
/// or recursively resolvable via `resolve` within 8 hops).
pub fn is_static_route_active_v6(dev: &Device, vrf: Option<&str>, sr: &StaticRouteV6) -> bool {
    resolve_static_route_v6(dev, vrf, sr).is_some()
}

fn parse_vrf_static_routes_v6(active: &ConfigNode, vrf: &str) -> Vec<StaticRouteV6> {
    parse_vrf_static_routes_v6_from_node(active, vrf)
}

#[derive(Debug, Clone)]
struct RouteSnapshotV4 {
    prefix: Ipv4Cidr,
    protocol: RoutingProtocol,
    next_hop_ip: Ipv4Addr,
    egress_if: String,
    preference: u32,
    metric: u32,
    as_path: Vec<u32>,
    local_pref: u32,
    med: u32,
    communities: Vec<String>,
    ecmp_next_hops: Vec<(Ipv4Addr, String)>,
    origin_vrf: Option<Option<String>>,
}

#[derive(Debug, Clone)]
struct RouteSnapshotV6 {
    prefix: Ipv6Cidr,
    protocol: RoutingProtocol,
    next_hop_ip: Ipv6Addr,
    egress_if: String,
    preference: u32,
    metric: u32,
    as_path: Vec<u32>,
    local_pref: u32,
    med: u32,
    communities: Vec<String>,
    ecmp_next_hops: Vec<(Ipv6Addr, String)>,
    origin_vrf: Option<Option<String>>,
}

/// Collects active IPv4 routes in `vrf`. When `include_leaked == false`, excludes routes that were
/// already leaked into `vrf` (preventing cross-instance leaking loops).
fn collect_active_routes_v4(
    dev: &Device,
    vrf: Option<&str>,
    include_leaked: bool,
    include_agg_gen: bool,
) -> Vec<RouteSnapshotV4> {
    let mut best_by_prefix: BTreeMap<(u32, u8), RouteSnapshotV4> = BTreeMap::new();
    let mut consider = |cand: RouteSnapshotV4| {
        let net = cand.prefix.network_cidr();
        let key = (u32::from(net.addr), net.prefix_len);
        let replace = best_by_prefix
            .get(&key)
            .is_none_or(|cur| (cand.preference, cand.metric) < (cur.preference, cur.metric));
        if replace {
            let mut c = cand;
            c.prefix = net;
            best_by_prefix.insert(key, c);
        }
    };

    for iface in dev.interfaces.values() {
        if !iface.is_up() || iface.routing_instance.as_deref() != vrf {
            continue;
        }
        for cidr in &iface.ipv4 {
            consider(RouteSnapshotV4 {
                prefix: cidr.network_cidr(),
                protocol: RoutingProtocol::Direct,
                next_hop_ip: Ipv4Addr::UNSPECIFIED,
                egress_if: iface.name.clone(),
                preference: 0,
                metric: 0,
                as_path: Vec::new(),
                local_pref: 100,
                med: 0,
                communities: Vec::new(),
                ecmp_next_hops: Vec::new(),
                origin_vrf: None,
            });
        }
    }

    let statics: &[StaticRoute] = if let Some(ri_name) = vrf {
        dev.routing_instances
            .get(ri_name)
            .map(|ri| ri.static_routes.as_slice())
            .unwrap_or(&[])
    } else {
        dev.static_routes.as_slice()
    };
    for sr in statics {
        if let Some((nh_ip, eif)) = resolve_static_route_v4(dev, vrf, sr) {
            consider(RouteSnapshotV4 {
                prefix: sr.prefix.network_cidr(),
                protocol: RoutingProtocol::Static,
                next_hop_ip: nh_ip,
                egress_if: eif,
                preference: sr.preference,
                metric: 0,
                as_path: Vec::new(),
                local_pref: 100,
                med: 0,
                communities: Vec::new(),
                ecmp_next_hops: Vec::new(),
                origin_vrf: None,
            });
        }
    }

    for dr in &dev.dynamic_routes {
        if dr.protocol == RoutingProtocol::Ldp || dr.vrf.as_deref() == Some("inet.3") {
            continue;
        }
        if dr.vrf.as_deref() != vrf {
            continue;
        }
        if !include_agg_gen
            && matches!(
                dr.protocol,
                RoutingProtocol::Aggregate | RoutingProtocol::Generate
            )
        {
            continue;
        }
        let leaked_origin = dev.leaked_route_origins.get(&(
            dr.vrf.clone(),
            dr.prefix.to_string(),
            dr.protocol,
            dr.egress_if.clone(),
        ));
        if !include_leaked && leaked_origin.is_some() {
            continue;
        }
        let comms = if matches!(
            dr.protocol,
            RoutingProtocol::Aggregate | RoutingProtocol::Generate
        ) {
            dev.aggregate_communities
                .get(&(dr.vrf.clone(), dr.prefix.to_string()))
                .cloned()
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        consider(RouteSnapshotV4 {
            prefix: dr.prefix.network_cidr(),
            protocol: dr.protocol,
            next_hop_ip: dr.next_hop_ip,
            egress_if: dr.egress_if.clone(),
            preference: dr.preference,
            metric: dr.metric,
            as_path: dr.as_path.clone(),
            local_pref: dr.local_pref,
            med: dr.med,
            communities: comms,
            ecmp_next_hops: dr.ecmp_next_hops.clone(),
            origin_vrf: leaked_origin.cloned(),
        });
    }

    best_by_prefix.into_values().collect()
}

fn collect_active_routes_v6(
    dev: &Device,
    active: &ConfigNode,
    vrf: Option<&str>,
    include_leaked: bool,
    include_agg_gen: bool,
) -> Vec<RouteSnapshotV6> {
    let mut best_by_prefix: BTreeMap<(u128, u8), RouteSnapshotV6> = BTreeMap::new();
    let mut consider = |cand: RouteSnapshotV6| {
        let net_addr = Ipv6Addr::from(u128::from(cand.prefix.addr) & cand.prefix.mask_u128());
        let net = Ipv6Cidr {
            addr: net_addr,
            prefix_len: cand.prefix.prefix_len,
        };
        let key = (u128::from(net.addr), net.prefix_len);
        let replace = best_by_prefix
            .get(&key)
            .is_none_or(|cur| (cand.preference, cand.metric) < (cur.preference, cur.metric));
        if replace {
            let mut c = cand;
            c.prefix = net;
            best_by_prefix.insert(key, c);
        }
    };

    for iface in dev.interfaces.values() {
        if !iface.is_up() || iface.routing_instance.as_deref() != vrf {
            continue;
        }
        for cidr in &iface.ipv6 {
            let net_addr = Ipv6Addr::from(u128::from(cidr.addr) & cidr.mask_u128());
            consider(RouteSnapshotV6 {
                prefix: Ipv6Cidr {
                    addr: net_addr,
                    prefix_len: cidr.prefix_len,
                },
                protocol: RoutingProtocol::Direct,
                next_hop_ip: Ipv6Addr::UNSPECIFIED,
                egress_if: iface.name.clone(),
                preference: 0,
                metric: 0,
                as_path: Vec::new(),
                local_pref: 100,
                med: 0,
                communities: Vec::new(),
                ecmp_next_hops: Vec::new(),
                origin_vrf: None,
            });
        }
    }

    let vrf_statics = vrf
        .map(|v| parse_vrf_static_routes_v6(active, v))
        .unwrap_or_default();
    let static_slice: &[StaticRouteV6] = if vrf.is_some() {
        &vrf_statics
    } else {
        &dev.static_routes_v6
    };
    for sr in static_slice {
        if let Some((nh_ip, eif)) = resolve_static_route_v6_with_table(dev, vrf, static_slice, sr) {
            consider(RouteSnapshotV6 {
                prefix: sr.prefix,
                protocol: RoutingProtocol::Static,
                next_hop_ip: nh_ip,
                egress_if: eif,
                preference: sr.preference,
                metric: 0,
                as_path: Vec::new(),
                local_pref: 100,
                med: 0,
                communities: Vec::new(),
                ecmp_next_hops: Vec::new(),
                origin_vrf: None,
            });
        }
    }

    for dr in &dev.dynamic_routes_v6 {
        if dr.vrf.as_deref() != vrf {
            continue;
        }
        if !include_agg_gen
            && matches!(
                dr.protocol,
                RoutingProtocol::Aggregate | RoutingProtocol::Generate
            )
        {
            continue;
        }
        let leaked_origin = dev.leaked_route_origins.get(&(
            dr.vrf.clone(),
            dr.prefix.to_string(),
            dr.protocol,
            dr.egress_if.clone(),
        ));
        if !include_leaked && leaked_origin.is_some() {
            continue;
        }
        let comms = if matches!(
            dr.protocol,
            RoutingProtocol::Aggregate | RoutingProtocol::Generate
        ) {
            dev.aggregate_communities
                .get(&(dr.vrf.clone(), dr.prefix.to_string()))
                .cloned()
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        consider(RouteSnapshotV6 {
            prefix: dr.prefix,
            protocol: dr.protocol,
            next_hop_ip: dr.next_hop_ip,
            egress_if: dr.egress_if.clone(),
            preference: dr.preference,
            metric: dr.metric,
            as_path: dr.as_path.clone(),
            local_pref: dr.local_pref,
            med: dr.med,
            communities: comms,
            ecmp_next_hops: dr.ecmp_next_hops.clone(),
            origin_vrf: leaked_origin.cloned(),
        });
    }

    best_by_prefix.into_values().collect()
}

// ============================================================================
// 1. RIB-GROUPS & INSTANCE-IMPORT / INSTANCE-EXPORT
// ============================================================================

#[derive(Debug, Clone)]
struct RibGroupDef {
    import_ribs: Vec<String>,
    import_policies: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RibGroupBindingKind {
    DirectV4,
    DirectV6,
    StaticV4,
    StaticV6,
    Protocol(RoutingProtocol),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RibGroupFamily {
    Inet,
    Inet6,
    Any,
}

#[derive(Debug, Clone)]
struct RibGroupBinding {
    kind: RibGroupBindingKind,
    binding_vrf: Option<String>,
    binding_family: RibGroupFamily,
    rg_name: String,
}

fn parse_rib_groups(active: &ConfigNode) -> BTreeMap<String, RibGroupDef> {
    let mut out = BTreeMap::new();
    let collect_from = |ro: &ConfigNode, map: &mut BTreeMap<String, RibGroupDef>| {
        if let Some(rgs) = ro.children.get("rib-groups").filter(|n| n.active) {
            for (name, rg_node) in rgs.ordered_children() {
                if !rg_node.active {
                    continue;
                }
                let import_ribs = rg_node
                    .children
                    .get("import-rib")
                    .filter(|n| n.active)
                    .map(active_keys_ordered)
                    .unwrap_or_default();
                let import_policies = rg_node
                    .children
                    .get("import-policy")
                    .filter(|n| n.active)
                    .map(active_keys_ordered)
                    .unwrap_or_default();
                map.insert(
                    name.clone(),
                    RibGroupDef {
                        import_ribs,
                        import_policies,
                    },
                );
            }
        }
    };
    if let Some(ro) = active.children.get("routing-options").filter(|n| n.active) {
        collect_from(ro, &mut out);
    }
    if let Some(ris) = active.children.get("routing-instances").filter(|n| n.active) {
        for (_, rnode) in ris.ordered_children() {
            if !rnode.active {
                continue;
            }
            if let Some(ro) = rnode.children.get("routing-options").filter(|n| n.active) {
                collect_from(ro, &mut out);
            }
        }
    }
    out
}

fn collect_rib_group_bindings_from_scope(
    scope_vrf: Option<String>,
    ro: Option<&ConfigNode>,
    protos: Option<&ConfigNode>,
    out: &mut Vec<RibGroupBinding>,
) {
    if let Some(ro_node) = ro.filter(|n| n.active) {
        if let Some(ir) = ro_node
            .children
            .get("interface-routes")
            .filter(|n| n.active)
            .and_then(|n| n.children.get("rib-group"))
            .filter(|n| n.active)
        {
            if let Some(rg) = ir
                .children
                .get("inet")
                .filter(|n| n.active)
                .and_then(first_active_key)
            {
                out.push(RibGroupBinding {
                    kind: RibGroupBindingKind::DirectV4,
                    binding_vrf: scope_vrf.clone(),
                    binding_family: RibGroupFamily::Inet,
                    rg_name: rg.clone(),
                });
            }
            if let Some(rg) = ir
                .children
                .get("inet6")
                .filter(|n| n.active)
                .and_then(first_active_key)
            {
                out.push(RibGroupBinding {
                    kind: RibGroupBindingKind::DirectV6,
                    binding_vrf: scope_vrf.clone(),
                    binding_family: RibGroupFamily::Inet6,
                    rg_name: rg.clone(),
                });
            }
        }
        if let Some(rg) = ro_node
            .children
            .get("static")
            .filter(|n| n.active)
            .and_then(|n| n.children.get("rib-group"))
            .filter(|n| n.active)
            .and_then(first_active_key)
        {
            out.push(RibGroupBinding {
                kind: RibGroupBindingKind::StaticV4,
                binding_vrf: scope_vrf.clone(),
                binding_family: RibGroupFamily::Inet,
                rg_name: rg.clone(),
            });
        }
        if let Some(ribs) = ro_node.children.get("rib").filter(|n| n.active) {
            for (rname, rnode) in ribs.ordered_children() {
                if !rnode.active {
                    continue;
                }
                if let Some(rg) = rnode
                    .children
                    .get("static")
                    .filter(|n| n.active)
                    .and_then(|n| n.children.get("rib-group"))
                    .filter(|n| n.active)
                    .and_then(first_active_key)
                {
                    if let Some((is_v6, rib_vrf)) = parse_rib_table_name(rname) {
                        let eff_vrf = rib_vrf.or_else(|| scope_vrf.clone());
                        out.push(RibGroupBinding {
                            kind: if is_v6 {
                                RibGroupBindingKind::StaticV6
                            } else {
                                RibGroupBindingKind::StaticV4
                            },
                            binding_vrf: eff_vrf,
                            binding_family: if is_v6 {
                                RibGroupFamily::Inet6
                            } else {
                                RibGroupFamily::Inet
                            },
                            rg_name: rg.clone(),
                        });
                    }
                }
            }
        }
    }

    if let Some(pnode) = protos.filter(|n| n.active) {
        for (pname, rproto, pfamily) in [
            ("ospf", RoutingProtocol::Ospf, RibGroupFamily::Inet),
            ("ospf3", RoutingProtocol::Ospf, RibGroupFamily::Inet6),
            ("isis", RoutingProtocol::Isis, RibGroupFamily::Any),
            ("rip", RoutingProtocol::Rip, RibGroupFamily::Inet),
            ("bgp", RoutingProtocol::Bgp, RibGroupFamily::Any),
        ] {
            let Some(pn) = pnode.children.get(pname).filter(|n| n.active) else {
                continue;
            };
            if pn.children.get("disable").is_some_and(|n| n.active) {
                continue;
            }
            if let Some(rg) = pn
                .children
                .get("rib-group")
                .filter(|n| n.active)
                .and_then(first_active_key)
            {
                out.push(RibGroupBinding {
                    kind: RibGroupBindingKind::Protocol(rproto),
                    binding_vrf: scope_vrf.clone(),
                    binding_family: pfamily,
                    rg_name: rg.clone(),
                });
            }
            if pname == "bgp" {
                let collect_bgp_family_rgs =
                    |fam: &ConfigNode, bindings: &mut Vec<RibGroupBinding>| {
                        for (fname, fnode) in fam.ordered_children() {
                            if !fnode.active {
                                continue;
                            }
                            let fam_kind = match fname.as_str() {
                                "inet" | "inet-vpn" => Some(RibGroupFamily::Inet),
                                "inet6" | "inet6-vpn" => Some(RibGroupFamily::Inet6),
                                _ => None,
                            };
                            let Some(bfam) = fam_kind else {
                                continue;
                            };
                            for sub in ["unicast", "labeled-unicast"] {
                                if let Some(rg) = fnode
                                    .children
                                    .get(sub)
                                    .filter(|n| n.active)
                                    .and_then(|u| u.children.get("rib-group"))
                                    .filter(|n| n.active)
                                    .and_then(first_active_key)
                                {
                                    bindings.push(RibGroupBinding {
                                        kind: RibGroupBindingKind::Protocol(RoutingProtocol::Bgp),
                                        binding_vrf: scope_vrf.clone(),
                                        binding_family: bfam,
                                        rg_name: rg.clone(),
                                    });
                                }
                            }
                        }
                    };
                if let Some(fam) = pn.children.get("family").filter(|n| n.active) {
                    collect_bgp_family_rgs(fam, out);
                }
                if let Some(groups) = pn.children.get("group").filter(|n| n.active) {
                    for (_, gnode) in groups.ordered_children() {
                        if !gnode.active {
                            continue;
                        }
                        if let Some(rg) = gnode
                            .children
                            .get("rib-group")
                            .filter(|n| n.active)
                            .and_then(first_active_key)
                        {
                            out.push(RibGroupBinding {
                                kind: RibGroupBindingKind::Protocol(RoutingProtocol::Bgp),
                                binding_vrf: scope_vrf.clone(),
                                binding_family: RibGroupFamily::Any,
                                rg_name: rg.clone(),
                            });
                        }
                        if let Some(fam) = gnode.children.get("family").filter(|n| n.active) {
                            collect_bgp_family_rgs(fam, out);
                        }
                    }
                }
            }
        }
    }
}

/// Evaluates `rib-groups` (`interface-routes`, `static`, `ospf`, `isis`, `rip`, `bgp`)
/// and `instance-import` / `instance-export` across `master` (`inet.0`/`inet6.0`) and
/// `routing-instances` (`virtual-router`/`vrf`), with strict loop prevention and deduplication.
pub fn recompute_rib_groups_and_instance_leaking(topo: &mut Topology) {
    let dev_ids: Vec<_> = topo.devices.keys().copied().collect();
    for dev_id in dev_ids {
        let Some(dev) = topo.devices.get_mut(&dev_id) else {
            continue;
        };
        if !dev.kind.can_forward_ip() || dev.junos.is_none() {
            continue;
        }

        // Remove routes previously leaked in earlier rounds so withdrawals propagate cleanly
        if !dev.leaked_route_origins.is_empty() {
            let old_origins = std::mem::take(&mut dev.leaked_route_origins);
            dev.dynamic_routes.retain(|r| {
                !old_origins.contains_key(&(
                    r.vrf.clone(),
                    r.prefix.to_string(),
                    r.protocol,
                    r.egress_if.clone(),
                ))
            });
            dev.dynamic_routes_v6.retain(|r| {
                !old_origins.contains_key(&(
                    r.vrf.clone(),
                    r.prefix.to_string(),
                    r.protocol,
                    r.egress_if.clone(),
                ))
            });
        }

        let Some(active_cow) = expanded_active(dev) else {
            continue;
        };
        let active = active_cow.into_owned();
        let pol_opts = effective_policy_options(dev).into_owned();

        let rib_groups = parse_rib_groups(&active);
        let mut bindings = Vec::new();
        collect_rib_group_bindings_from_scope(
            None,
            active.children.get("routing-options"),
            active.children.get("protocols"),
            &mut bindings,
        );
        if let Some(ris) = active.children.get("routing-instances").filter(|n| n.active) {
            for (rname, rnode) in ris.ordered_children() {
                if !rnode.active {
                    continue;
                }
                collect_rib_group_bindings_from_scope(
                    Some(rname.clone()),
                    rnode.children.get("routing-options"),
                    rnode.children.get("protocols"),
                    &mut bindings,
                );
            }
        }

        // Snapshot native (non-leaked) active routes per instance so neither rib-groups
        // nor instance-import can ever create multi-hop leaking cycles!
        let mut all_vrfs: Vec<Option<String>> = vec![None];
        for ri in dev.routing_instances.keys() {
            all_vrfs.push(Some(ri.clone()));
        }
        let native_v4: BTreeMap<Option<String>, Vec<RouteSnapshotV4>> = all_vrfs
            .iter()
            .map(|v| (v.clone(), collect_active_routes_v4(dev, v.as_deref(), false, true)))
            .collect();
        let native_v6: BTreeMap<Option<String>, Vec<RouteSnapshotV6>> = all_vrfs
            .iter()
            .map(|v| {
                (
                    v.clone(),
                    collect_active_routes_v6(dev, &active, v.as_deref(), false, true),
                )
            })
            .collect();

        // Track already-existing / newly-leaked entries to guarantee deduplication & fixed-point stability
        let mut seen_v4: BTreeSet<(Option<String>, Ipv4Cidr, RoutingProtocol, Ipv4Addr, String)> =
            dev.dynamic_routes
                .iter()
                .map(|r| {
                    (
                        r.vrf.clone(),
                        r.prefix.network_cidr(),
                        r.protocol,
                        r.next_hop_ip,
                        r.egress_if.clone(),
                    )
                })
                .collect();
        let mut seen_v6: BTreeSet<(Option<String>, Ipv6Cidr, RoutingProtocol, Ipv6Addr, String)> =
            dev.dynamic_routes_v6
                .iter()
                .map(|r| {
                    (
                        r.vrf.clone(),
                        r.prefix,
                        r.protocol,
                        r.next_hop_ip,
                        r.egress_if.clone(),
                    )
                })
                .collect();

        let mut new_v4: Vec<(DynamicRoute, Option<String>)> = Vec::new();
        let mut new_v6: Vec<(DynamicRouteV6, Option<String>)> = Vec::new();

        // A. Process rib-groups (strictly require import-rib[0] to match BOTH binding instance & family)
        for binding in bindings {
            let Some(rg) = rib_groups.get(&binding.rg_name) else {
                continue;
            };
            if rg.import_ribs.len() < 2 {
                continue;
            }
            let Some((src_is_v6, src_vrf)) = parse_rib_table_name(&rg.import_ribs[0]) else {
                continue;
            };
            if src_vrf != binding.binding_vrf || !vrf_exists(dev, src_vrf.as_deref()) {
                continue;
            }
            let family_matches = match binding.binding_family {
                RibGroupFamily::Inet => !src_is_v6,
                RibGroupFamily::Inet6 => src_is_v6,
                RibGroupFamily::Any => true,
            };
            if !family_matches {
                continue;
            }
            let kind = binding.kind;
            let proto_matches = |p: RoutingProtocol| -> bool {
                match kind {
                    RibGroupBindingKind::DirectV4 | RibGroupBindingKind::DirectV6 => {
                        p == RoutingProtocol::Direct
                    }
                    RibGroupBindingKind::StaticV4 | RibGroupBindingKind::StaticV6 => {
                        p == RoutingProtocol::Static
                    }
                    RibGroupBindingKind::Protocol(RoutingProtocol::Bgp) => {
                        matches!(p, RoutingProtocol::Bgp | RoutingProtocol::L3Vpn)
                    }
                    RibGroupBindingKind::Protocol(req) => p == req,
                }
            };

            for dst_rib in &rg.import_ribs[1..] {
                let Some((dst_is_v6, dst_vrf)) = parse_rib_table_name(dst_rib) else {
                    continue;
                };
                if dst_is_v6 != src_is_v6
                    || dst_vrf == src_vrf
                    || !vrf_exists(dev, dst_vrf.as_deref())
                {
                    continue;
                }
                let src_inst_label = src_vrf.as_deref().unwrap_or("master");
                if !src_is_v6 {
                    let Some(cands) = native_v4.get(&src_vrf) else {
                        continue;
                    };
                    for c in cands {
                        if !proto_matches(c.protocol) {
                            continue;
                        }
                        if !rg.import_policies.is_empty() {
                            let ctx = PolicyRouteContext {
                                source_proto: Some(c.protocol),
                                source_proto_name: None,
                                source_if: if matches!(c.egress_if.as_str(), "Discard" | "Reject" | "")
                                {
                                    None
                                } else {
                                    Some(c.egress_if.as_str())
                                },
                                source_instance: Some(src_inst_label),
                                as_path: &c.as_path,
                                communities: &c.communities,
                            };
                            if !eval_policy_chain_v4(&pol_opts, &rg.import_policies, c.prefix, &ctx) {
                                continue;
                            }
                        }
                        // Never overwrite a local Direct subnet in destination VRF
                        if c.protocol == RoutingProtocol::Direct
                            && native_v4.get(&dst_vrf).is_some_and(|dn| {
                                dn.iter().any(|r| {
                                    r.protocol == RoutingProtocol::Direct && r.prefix == c.prefix
                                })
                            })
                        {
                            continue;
                        }
                        let key = (
                            dst_vrf.clone(),
                            c.prefix,
                            c.protocol,
                            c.next_hop_ip,
                            c.egress_if.clone(),
                        );
                        if seen_v4.insert(key) {
                            new_v4.push((
                                DynamicRoute {
                                    protocol: c.protocol,
                                    prefix: c.prefix,
                                    next_hop_ip: c.next_hop_ip,
                                    egress_if: c.egress_if.clone(),
                                    preference: c.preference,
                                    metric: c.metric,
                                    vrf: dst_vrf.clone(),
                                    mpls_push_labels: Vec::new(),
                                    as_path: c.as_path.clone(),
                                    local_pref: c.local_pref,
                                    med: c.med,
                                    ecmp_next_hops: c.ecmp_next_hops.clone(),
                                },
                                src_vrf.clone(),
                            ));
                        }
                    }
                } else {
                    let Some(cands) = native_v6.get(&src_vrf) else {
                        continue;
                    };
                    for c in cands {
                        if !proto_matches(c.protocol) {
                            continue;
                        }
                        if !rg.import_policies.is_empty() {
                            let ctx = PolicyRouteContext {
                                source_proto: Some(c.protocol),
                                source_proto_name: None,
                                source_if: if matches!(c.egress_if.as_str(), "Discard" | "Reject" | "")
                                {
                                    None
                                } else {
                                    Some(c.egress_if.as_str())
                                },
                                source_instance: Some(src_inst_label),
                                as_path: &c.as_path,
                                communities: &c.communities,
                            };
                            if !eval_policy_chain_v6(&pol_opts, &rg.import_policies, c.prefix, &ctx) {
                                continue;
                            }
                        }
                        if c.protocol == RoutingProtocol::Direct
                            && native_v6.get(&dst_vrf).is_some_and(|dn| {
                                dn.iter().any(|r| {
                                    r.protocol == RoutingProtocol::Direct && r.prefix == c.prefix
                                })
                            })
                        {
                            continue;
                        }
                        let key = (
                            dst_vrf.clone(),
                            c.prefix,
                            c.protocol,
                            c.next_hop_ip,
                            c.egress_if.clone(),
                        );
                        if seen_v6.insert(key) {
                            new_v6.push((
                                DynamicRouteV6 {
                                    protocol: c.protocol,
                                    prefix: c.prefix,
                                    next_hop_ip: c.next_hop_ip,
                                    egress_if: c.egress_if.clone(),
                                    preference: c.preference,
                                    metric: c.metric,
                                    vrf: dst_vrf.clone(),
                                    mpls_push_labels: Vec::new(),
                                    as_path: c.as_path.clone(),
                                    local_pref: c.local_pref,
                                    med: c.med,
                                    ecmp_next_hops: c.ecmp_next_hops.clone(),
                                },
                                src_vrf.clone(),
                            ));
                        }
                    }
                }
            }
        }

        // B. Process instance-import / instance-export
        let get_inst_policies = |vrf: &Option<String>, key: &str| -> Vec<String> {
            let ro_opt = match vrf {
                None => active.children.get("routing-options").filter(|n| n.active),
                Some(ri) => active
                    .get_path(&[
                        "routing-instances".into(),
                        ri.clone(),
                        "routing-options".into(),
                    ])
                    .filter(|n| n.active),
            };
            ro_opt
                .and_then(|ro| ro.children.get(key))
                .filter(|n| n.active)
                .map(active_keys_ordered)
                .unwrap_or_default()
        };

        let inst_policies: BTreeMap<Option<String>, (Vec<String>, Vec<String>)> = all_vrfs
            .iter()
            .map(|v| {
                (
                    v.clone(),
                    (
                        get_inst_policies(v, "instance-import"),
                        get_inst_policies(v, "instance-export"),
                    ),
                )
            })
            .collect();

        for dst_vrf in &all_vrfs {
            let Some((dst_imp, _)) = inst_policies.get(dst_vrf) else {
                continue;
            };
            if dst_imp.is_empty() {
                continue;
            }
            for src_vrf in &all_vrfs {
                if src_vrf == dst_vrf {
                    continue;
                }
                let src_exp = inst_policies
                    .get(src_vrf)
                    .map(|(_, e)| e.as_slice())
                    .unwrap_or(&[]);
                let src_inst_label = src_vrf.as_deref().unwrap_or("master");

                // IPv4 instance leaking
                if let Some(cands) = native_v4.get(src_vrf) {
                    for c in cands {
                        let ctx = PolicyRouteContext {
                            source_proto: Some(c.protocol),
                            source_proto_name: None,
                            source_if: if matches!(c.egress_if.as_str(), "Discard" | "Reject" | "") {
                                None
                            } else {
                                Some(c.egress_if.as_str())
                            },
                            source_instance: Some(src_inst_label),
                            as_path: &c.as_path,
                            communities: &c.communities,
                        };
                        if !src_exp.is_empty()
                            && !eval_policy_chain_v4(&pol_opts, src_exp, c.prefix, &ctx)
                        {
                            continue;
                        }
                        if !eval_policy_chain_v4(&pol_opts, dst_imp, c.prefix, &ctx) {
                            continue;
                        }
                        if c.protocol == RoutingProtocol::Direct
                            && native_v4.get(dst_vrf).is_some_and(|dn| {
                                dn.iter().any(|r| {
                                    r.protocol == RoutingProtocol::Direct && r.prefix == c.prefix
                                })
                            })
                        {
                            continue;
                        }
                        let key = (
                            dst_vrf.clone(),
                            c.prefix,
                            c.protocol,
                            c.next_hop_ip,
                            c.egress_if.clone(),
                        );
                        if seen_v4.insert(key) {
                            new_v4.push((
                                DynamicRoute {
                                    protocol: c.protocol,
                                    prefix: c.prefix,
                                    next_hop_ip: c.next_hop_ip,
                                    egress_if: c.egress_if.clone(),
                                    preference: c.preference,
                                    metric: c.metric,
                                    vrf: dst_vrf.clone(),
                                    mpls_push_labels: Vec::new(),
                                    as_path: c.as_path.clone(),
                                    local_pref: c.local_pref,
                                    med: c.med,
                                    ecmp_next_hops: c.ecmp_next_hops.clone(),
                                },
                                src_vrf.clone(),
                            ));
                        }
                    }
                }

                // IPv6 instance leaking
                if let Some(cands6) = native_v6.get(src_vrf) {
                    for c in cands6 {
                        let ctx = PolicyRouteContext {
                            source_proto: Some(c.protocol),
                            source_proto_name: None,
                            source_if: if matches!(c.egress_if.as_str(), "Discard" | "Reject" | "") {
                                None
                            } else {
                                Some(c.egress_if.as_str())
                            },
                            source_instance: Some(src_inst_label),
                            as_path: &c.as_path,
                            communities: &c.communities,
                        };
                        if !src_exp.is_empty()
                            && !eval_policy_chain_v6(&pol_opts, src_exp, c.prefix, &ctx)
                        {
                            continue;
                        }
                        if !eval_policy_chain_v6(&pol_opts, dst_imp, c.prefix, &ctx) {
                            continue;
                        }
                        if c.protocol == RoutingProtocol::Direct
                            && native_v6.get(dst_vrf).is_some_and(|dn| {
                                dn.iter().any(|r| {
                                    r.protocol == RoutingProtocol::Direct && r.prefix == c.prefix
                                })
                            })
                        {
                            continue;
                        }
                        let key = (
                            dst_vrf.clone(),
                            c.prefix,
                            c.protocol,
                            c.next_hop_ip,
                            c.egress_if.clone(),
                        );
                        if seen_v6.insert(key) {
                            new_v6.push((
                                DynamicRouteV6 {
                                    protocol: c.protocol,
                                    prefix: c.prefix,
                                    next_hop_ip: c.next_hop_ip,
                                    egress_if: c.egress_if.clone(),
                                    preference: c.preference,
                                    metric: c.metric,
                                    vrf: dst_vrf.clone(),
                                    mpls_push_labels: Vec::new(),
                                    as_path: c.as_path.clone(),
                                    local_pref: c.local_pref,
                                    med: c.med,
                                    ecmp_next_hops: c.ecmp_next_hops.clone(),
                                },
                                src_vrf.clone(),
                            ));
                        }
                    }
                }
            }
        }

        // Install newly leaked routes and record their origin routing-instances
        for (dr, origin_vrf) in new_v4 {
            dev.leaked_route_origins.insert(
                (
                    dr.vrf.clone(),
                    dr.prefix.to_string(),
                    dr.protocol,
                    dr.egress_if.clone(),
                ),
                origin_vrf,
            );
            dev.dynamic_routes.push(dr);
        }
        for (dr6, origin_vrf) in new_v6 {
            dev.leaked_route_origins.insert(
                (
                    dr6.vrf.clone(),
                    dr6.prefix.to_string(),
                    dr6.protocol,
                    dr6.egress_if.clone(),
                ),
                origin_vrf,
            );
            dev.dynamic_routes_v6.push(dr6);
        }
    }
}

// ============================================================================
// 2. AGGREGATE & GENERATE ROUTES
// ============================================================================

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AggregateRouteMeta {
    pub origin: Option<String>,
    pub atomic_aggregate: bool,
    pub tag: Option<u32>,
}

/// Looks up configured `as-path origin`, `as-path atomic-aggregate`, and `tag` attributes
/// for an `aggregate` or `generate` route on `dev` in `(vrf, is_v6)` matching `prefix_str`.
pub fn lookup_aggregate_meta(
    dev: &Device,
    vrf: Option<&str>,
    prefix_str: &str,
    is_v6: bool,
) -> AggregateRouteMeta {
    let Some(active_cow) = expanded_active(dev) else {
        return AggregateRouteMeta::default();
    };
    let active = active_cow.as_ref();
    let mut scopes: Vec<(bool, &ConfigNode)> = Vec::new();
    let ro_opt = match vrf {
        None => active.children.get("routing-options").filter(|n| n.active),
        Some(ri) => active
            .get_path(&[
                "routing-instances".into(),
                ri.to_string(),
                "routing-options".into(),
            ])
            .filter(|n| n.active),
    };
    if let Some(ro) = ro_opt {
        if !is_v6 {
            for (kw, is_gen) in [("aggregate", false), ("generate", true)] {
                if let Some(n) = ro.children.get(kw).filter(|n| n.active) {
                    scopes.push((is_gen, n));
                }
            }
        }
        if let Some(ribs) = ro.children.get("rib").filter(|n| n.active) {
            for (rname, rnode) in ribs.ordered_children() {
                if !rnode.active {
                    continue;
                }
                let Some((rib_v6, rib_vrf)) = parse_rib_table_name(rname) else {
                    continue;
                };
                if rib_v6 == is_v6 && rib_vrf.as_deref().or(vrf) == vrf {
                    for (kw, is_gen) in [("aggregate", false), ("generate", true)] {
                        if let Some(n) = rnode.children.get(kw).filter(|n| n.active) {
                            scopes.push((is_gen, n));
                        }
                    }
                }
            }
        }
    }
    for (is_gen, node) in scopes {
        let base_defaults = AggGenAttrs::default_for(is_gen);
        let defaults = node
            .children
            .get("defaults")
            .filter(|n| n.active)
            .map(|d| parse_agg_gen_attrs(d, &base_defaults))
            .unwrap_or(base_defaults);
        let Some(routes_node) = node.children.get("route").filter(|n| n.active) else {
            continue;
        };
        for (pfx_s, rnode) in routes_node.ordered_children() {
            if !rnode.active {
                continue;
            }
            let normalized = if !is_v6 {
                pfx_s
                    .parse::<Ipv4Cidr>()
                    .ok()
                    .map(|c| c.network_cidr().to_string())
            } else {
                pfx_s.parse::<Ipv6Cidr>().ok().map(|c| {
                    let net = Ipv6Addr::from(u128::from(c.addr) & c.mask_u128());
                    Ipv6Cidr {
                        addr: net,
                        prefix_len: c.prefix_len,
                    }
                    .to_string()
                })
            };
            if normalized.as_deref() == Some(prefix_str) {
                let attrs = parse_agg_gen_attrs(rnode, &defaults);
                return AggregateRouteMeta {
                    origin: attrs.origin,
                    atomic_aggregate: attrs.atomic_aggregate,
                    tag: attrs.tag,
                };
            }
        }
    }
    AggregateRouteMeta::default()
}

#[derive(Debug, Clone)]
struct AggGenAttrs {
    preference: u32,
    metric: u32,
    discard: bool,
    reject: bool,
    passive: bool,
    policies: Vec<String>,
    communities: Vec<String>,
    as_path: Vec<u32>,
    origin: Option<String>,
    atomic_aggregate: bool,
    tag: Option<u32>,
}

impl AggGenAttrs {
    fn default_for(is_gen: bool) -> Self {
        Self {
            preference: 130,
            metric: 0,
            discard: false,
            // Authentic Junos OS: bare `aggregate` defaults to `Reject` (only explicit `discard`
            // switches to `Discard`); bare `generate` forwards via primary contributor next-hop.
            reject: !is_gen,
            passive: false,
            policies: Vec::new(),
            communities: Vec::new(),
            as_path: Vec::new(),
            origin: None,
            atomic_aggregate: false,
            tag: None,
        }
    }
}

fn parse_agg_gen_attrs(node: &ConfigNode, base: &AggGenAttrs) -> AggGenAttrs {
    let mut out = base.clone();
    if let Some(p) = node
        .children
        .get("preference")
        .filter(|n| n.active)
        .and_then(first_active_key)
        .and_then(|s| s.parse::<u32>().ok())
    {
        out.preference = p;
    }
    if let Some(m) = node
        .children
        .get("metric")
        .filter(|n| n.active)
        .and_then(first_active_key)
        .and_then(|s| s.parse::<u32>().ok())
    {
        out.metric = m;
    }
    if let Some(t) = node
        .children
        .get("tag")
        .filter(|n| n.active)
        .and_then(first_active_key)
        .and_then(|s| s.parse::<u32>().ok())
    {
        out.tag = Some(t);
    }
    if node.children.get("discard").is_some_and(|n| n.active) {
        out.discard = true;
        out.reject = false;
    } else if node.children.get("reject").is_some_and(|n| n.active) {
        out.reject = true;
        out.discard = false;
    }
    if node.children.get("passive").is_some_and(|n| n.active) {
        out.passive = true;
    } else if node.children.get("active").is_some_and(|n| n.active) {
        out.passive = false;
    }
    if let Some(pol_node) = node.children.get("policy").filter(|n| n.active) {
        let pols = active_keys_ordered(pol_node);
        if !pols.is_empty() {
            out.policies = pols;
        }
    }
    if let Some(comm_node) = node.children.get("community").filter(|n| n.active) {
        for c in active_keys_ordered(comm_node) {
            if !out.communities.contains(&c) {
                out.communities.push(c);
            }
        }
    }
    if let Some(ap_node) = node.children.get("as-path").filter(|n| n.active) {
        if ap_node
            .children
            .get("atomic-aggregate")
            .is_some_and(|n| n.active)
        {
            out.atomic_aggregate = true;
        }
        if let Some(orig) = ap_node
            .children
            .get("origin")
            .filter(|n| n.active)
            .and_then(first_active_key)
            .map(|s| s.to_ascii_lowercase())
            .filter(|s| matches!(s.as_str(), "igp" | "egp" | "incomplete"))
        {
            out.origin = Some(orig);
        }
        if let Some(path_node) = ap_node.children.get("path").filter(|n| n.active) {
            out.as_path.clear();
            for k in active_keys_ordered(path_node) {
                for tok in k.split_whitespace() {
                    if let Ok(asn) = tok.parse::<u32>() {
                        out.as_path.push(asn);
                    }
                }
            }
        } else {
            let mut parsed = Vec::new();
            for k in active_keys_ordered(ap_node) {
                for tok in k.split_whitespace() {
                    if let Ok(asn) = tok.parse::<u32>() {
                        parsed.push(asn);
                    }
                }
            }
            if !parsed.is_empty() {
                out.as_path = parsed;
            }
        }
    }
    out
}

fn resolve_community_tokens(opts: &PolicyOptions, raw: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for item in raw {
        if let Some(members) = opts.communities.get(item) {
            for m in members {
                if !out.contains(m) {
                    out.push(m.clone());
                }
            }
        } else if !out.contains(item) {
            out.push(item.clone());
        }
    }
    out
}

/// Evaluates all `aggregate` and `generate` routes (global & routing-instances, IPv4 & IPv6).
/// Routes with zero matching active contributing routes remain hidden (not installed) unless `passive`.
pub fn recompute_aggregate_and_generate(topo: &mut Topology) {
    let dev_ids: Vec<_> = topo.devices.keys().copied().collect();
    for dev_id in dev_ids {
        let Some(dev) = topo.devices.get_mut(&dev_id) else {
            continue;
        };
        if !dev.kind.can_forward_ip() || dev.junos.is_none() {
            continue;
        }

        // Remove non-leaked Aggregate/Generate routes before re-evaluating
        let origins = &dev.leaked_route_origins;
        dev.dynamic_routes.retain(|r| {
            !matches!(
                r.protocol,
                RoutingProtocol::Aggregate | RoutingProtocol::Generate
            ) || origins.contains_key(&(
                r.vrf.clone(),
                r.prefix.to_string(),
                r.protocol,
                r.egress_if.clone(),
            ))
        });
        dev.dynamic_routes_v6.retain(|r| {
            !matches!(
                r.protocol,
                RoutingProtocol::Aggregate | RoutingProtocol::Generate
            ) || origins.contains_key(&(
                r.vrf.clone(),
                r.prefix.to_string(),
                r.protocol,
                r.egress_if.clone(),
            ))
        });
        dev.aggregate_contributors.clear();
        dev.generate_route_origins.clear();
        dev.aggregate_communities.clear();

        let Some(active_cow) = expanded_active(dev) else {
            continue;
        };
        let active = active_cow.into_owned();
        let pol_opts = effective_policy_options(dev).into_owned();

        // Collect (vrf, is_v6, is_generate, agg_or_gen_node)
        let mut scopes: Vec<(Option<String>, bool, bool, ConfigNode)> = Vec::new();
        let mut push_ro_scopes = |vrf: Option<String>, ro: &ConfigNode| {
            for (kw, is_gen) in [("aggregate", false), ("generate", true)] {
                if let Some(n) = ro.children.get(kw).filter(|n| n.active) {
                    scopes.push((vrf.clone(), false, is_gen, n.clone()));
                }
            }
            if let Some(ribs) = ro.children.get("rib").filter(|n| n.active) {
                for (rname, rnode) in ribs.ordered_children() {
                    if !rnode.active {
                        continue;
                    }
                    let Some((is_v6, rib_vrf)) = parse_rib_table_name(rname) else {
                        continue;
                    };
                    let eff_vrf = rib_vrf.or_else(|| vrf.clone());
                    for (kw, is_gen) in [("aggregate", false), ("generate", true)] {
                        if let Some(n) = rnode.children.get(kw).filter(|n| n.active) {
                            scopes.push((eff_vrf.clone(), is_v6, is_gen, n.clone()));
                        }
                    }
                }
            }
        };

        if let Some(ro) = active.children.get("routing-options").filter(|n| n.active) {
            push_ro_scopes(None, ro);
        }
        if let Some(ris) = active.children.get("routing-instances").filter(|n| n.active) {
            for (rname, rnode) in ris.ordered_children() {
                if !rnode.active {
                    continue;
                }
                if let Some(ro) = rnode.children.get("routing-options").filter(|n| n.active) {
                    push_ro_scopes(Some(rname.clone()), ro);
                }
            }
        }

        if scopes.is_empty() {
            continue;
        }

        // Cache active candidate routes per (vrf, is_v6)
        let mut active_v4_cache: BTreeMap<Option<String>, Vec<RouteSnapshotV4>> = BTreeMap::new();
        let mut active_v6_cache: BTreeMap<Option<String>, Vec<RouteSnapshotV6>> = BTreeMap::new();

        for (vrf, is_v6, is_gen, node) in scopes {
            if !vrf_exists(dev, vrf.as_deref()) {
                continue;
            }
            let base_defaults = AggGenAttrs::default_for(is_gen);
            let defaults = node
                .children
                .get("defaults")
                .filter(|n| n.active)
                .map(|d| parse_agg_gen_attrs(d, &base_defaults))
                .unwrap_or(base_defaults);
            let Some(routes_node) = node.children.get("route").filter(|n| n.active) else {
                continue;
            };
            let inst_label = vrf.as_deref().unwrap_or("master");
            let tname = table_name_for(vrf.as_deref(), is_v6);
            let proto = if is_gen {
                RoutingProtocol::Generate
            } else {
                RoutingProtocol::Aggregate
            };

            if !is_v6 {
                let table_routes = active_v4_cache
                    .entry(vrf.clone())
                    .or_insert_with(|| collect_active_routes_v4(dev, vrf.as_deref(), true, false));
                for (pfx_str, rnode) in routes_node.ordered_children() {
                    if !rnode.active {
                        continue;
                    }
                    let Ok(raw_pfx) = pfx_str.parse::<Ipv4Cidr>() else {
                        continue;
                    };
                    let agg_pfx = raw_pfx.network_cidr();
                    let attrs = parse_agg_gen_attrs(rnode, &defaults);

                    let mut contribs: Vec<&RouteSnapshotV4> = table_routes
                        .iter()
                        .filter(|c| {
                            if c.prefix.prefix_len <= agg_pfx.prefix_len
                                || !agg_pfx.contains(c.prefix.addr)
                            {
                                return false;
                            }
                            // For generate routes (unless explicit discard/reject), contributing routes must have a real forwarding next-hop (not Direct/Discard/Reject)
                            if is_gen
                                && !attrs.discard
                                && !attrs.reject
                                && (c.protocol == RoutingProtocol::Direct
                                    || matches!(c.egress_if.as_str(), "Discard" | "Reject" | ""))
                            {
                                return false;
                            }
                            if !attrs.policies.is_empty() {
                                let ctx = PolicyRouteContext {
                                    source_proto: Some(c.protocol),
                                    source_proto_name: None,
                                    source_if: if matches!(
                                        c.egress_if.as_str(),
                                        "Discard" | "Reject" | ""
                                    ) {
                                        None
                                    } else {
                                        Some(c.egress_if.as_str())
                                    },
                                    source_instance: Some(inst_label),
                                    as_path: &c.as_path,
                                    communities: &c.communities,
                                };
                                if !eval_policy_chain_v4(&pol_opts, &attrs.policies, c.prefix, &ctx)
                                {
                                    return false;
                                }
                            }
                            true
                        })
                        .collect();

                    contribs.sort_by_key(|c| {
                        (
                            c.preference,
                            u32::from(c.prefix.addr),
                            c.prefix.prefix_len,
                            c.metric,
                        )
                    });

                    if contribs.is_empty() && !attrs.passive {
                        continue;
                    }

                    let (nh_ip, egress_if, gen_origin) = if !is_gen {
                        (
                            Ipv4Addr::UNSPECIFIED,
                            if attrs.discard {
                                "Discard".to_string()
                            } else {
                                "Reject".to_string()
                            },
                            None,
                        )
                    } else if attrs.reject {
                        (Ipv4Addr::UNSPECIFIED, "Reject".to_string(), None)
                    } else if attrs.discard {
                        (Ipv4Addr::UNSPECIFIED, "Discard".to_string(), None)
                    } else if let Some(primary) = contribs
                        .iter()
                        .find(|c| !c.next_hop_ip.is_unspecified())
                        .or_else(|| contribs.first())
                    {
                        (
                            primary.next_hop_ip,
                            primary.egress_if.clone(),
                            primary.origin_vrf.clone(),
                        )
                    } else {
                        (Ipv4Addr::UNSPECIFIED, "Discard".to_string(), None)
                    };

                    let contrib_lines: Vec<String> = contribs
                        .iter()
                        .map(|c| format!("{} (proto {})", c.prefix, c.protocol.junos_name()))
                        .collect();
                    let agg_pfx_str = agg_pfx.to_string();
                    dev.aggregate_contributors
                        .insert((tname.clone(), agg_pfx_str.clone()), contrib_lines);

                    if let Some(orig) = gen_origin {
                        dev.generate_route_origins
                            .insert((vrf.clone(), agg_pfx_str.clone(), egress_if.clone()), orig);
                    }

                    let resolved_comms = resolve_community_tokens(&pol_opts, &attrs.communities);
                    if !resolved_comms.is_empty() {
                        dev.aggregate_communities
                            .insert((vrf.clone(), agg_pfx_str), resolved_comms);
                    }

                    dev.dynamic_routes.push(DynamicRoute {
                        protocol: proto,
                        prefix: agg_pfx,
                        next_hop_ip: nh_ip,
                        egress_if,
                        preference: attrs.preference,
                        metric: attrs.metric,
                        vrf: vrf.clone(),
                        mpls_push_labels: Vec::new(),
                        as_path: attrs.as_path,
                        local_pref: 100,
                        med: 0,
                        ecmp_next_hops: Vec::new(),
                    });
                }
            } else {
                let table_routes = active_v6_cache.entry(vrf.clone()).or_insert_with(|| {
                    collect_active_routes_v6(dev, &active, vrf.as_deref(), true, false)
                });
                for (pfx_str, rnode) in routes_node.ordered_children() {
                    if !rnode.active {
                        continue;
                    }
                    let Ok(raw_pfx) = pfx_str.parse::<Ipv6Cidr>() else {
                        continue;
                    };
                    let net_addr =
                        Ipv6Addr::from(u128::from(raw_pfx.addr) & raw_pfx.mask_u128());
                    let agg_pfx = Ipv6Cidr {
                        addr: net_addr,
                        prefix_len: raw_pfx.prefix_len,
                    };
                    let attrs = parse_agg_gen_attrs(rnode, &defaults);

                    let mut contribs: Vec<&RouteSnapshotV6> = table_routes
                        .iter()
                        .filter(|c| {
                            if c.prefix.prefix_len <= agg_pfx.prefix_len
                                || !agg_pfx.contains(c.prefix.addr)
                            {
                                return false;
                            }
                            if is_gen
                                && !attrs.discard
                                && !attrs.reject
                                && (c.protocol == RoutingProtocol::Direct
                                    || matches!(c.egress_if.as_str(), "Discard" | "Reject" | ""))
                            {
                                return false;
                            }
                            if !attrs.policies.is_empty() {
                                let ctx = PolicyRouteContext {
                                    source_proto: Some(c.protocol),
                                    source_proto_name: None,
                                    source_if: if matches!(
                                        c.egress_if.as_str(),
                                        "Discard" | "Reject" | ""
                                    ) {
                                        None
                                    } else {
                                        Some(c.egress_if.as_str())
                                    },
                                    source_instance: Some(inst_label),
                                    as_path: &c.as_path,
                                    communities: &c.communities,
                                };
                                if !eval_policy_chain_v6(&pol_opts, &attrs.policies, c.prefix, &ctx)
                                {
                                    return false;
                                }
                            }
                            true
                        })
                        .collect();

                    contribs.sort_by_key(|c| {
                        (
                            c.preference,
                            u128::from(c.prefix.addr),
                            c.prefix.prefix_len,
                            c.metric,
                        )
                    });

                    if contribs.is_empty() && !attrs.passive {
                        continue;
                    }

                    let (nh_ip, egress_if, gen_origin) = if !is_gen {
                        (
                            Ipv6Addr::UNSPECIFIED,
                            if attrs.discard {
                                "Discard".to_string()
                            } else {
                                "Reject".to_string()
                            },
                            None,
                        )
                    } else if attrs.reject {
                        (Ipv6Addr::UNSPECIFIED, "Reject".to_string(), None)
                    } else if attrs.discard {
                        (Ipv6Addr::UNSPECIFIED, "Discard".to_string(), None)
                    } else if let Some(primary) = contribs
                        .iter()
                        .find(|c| !c.next_hop_ip.is_unspecified())
                        .or_else(|| contribs.first())
                    {
                        (
                            primary.next_hop_ip,
                            primary.egress_if.clone(),
                            primary.origin_vrf.clone(),
                        )
                    } else {
                        (Ipv6Addr::UNSPECIFIED, "Discard".to_string(), None)
                    };

                    let contrib_lines: Vec<String> = contribs
                        .iter()
                        .map(|c| format!("{} (proto {})", c.prefix, c.protocol.junos_name()))
                        .collect();
                    let agg_pfx_str = agg_pfx.to_string();
                    dev.aggregate_contributors
                        .insert((tname.clone(), agg_pfx_str.clone()), contrib_lines);

                    if let Some(orig) = gen_origin {
                        dev.generate_route_origins
                            .insert((vrf.clone(), agg_pfx_str.clone(), egress_if.clone()), orig);
                    }

                    let resolved_comms = resolve_community_tokens(&pol_opts, &attrs.communities);
                    if !resolved_comms.is_empty() {
                        dev.aggregate_communities
                            .insert((vrf.clone(), agg_pfx_str), resolved_comms);
                    }

                    dev.dynamic_routes_v6.push(DynamicRouteV6 {
                        protocol: proto,
                        prefix: agg_pfx,
                        next_hop_ip: nh_ip,
                        egress_if,
                        preference: attrs.preference,
                        metric: attrs.metric,
                        vrf: vrf.clone(),
                        mpls_push_labels: Vec::new(),
                        as_path: attrs.as_path,
                        local_pref: 100,
                        med: 0,
                        ecmp_next_hops: Vec::new(),
                    });
                }
            }
        }
    }
}
