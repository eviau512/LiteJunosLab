use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};
use std::net::{Ipv4Addr, Ipv6Addr};

use crate::junos::config_tree::ConfigNode;
use crate::model::{
    Device, DeviceId, Ipv4Cidr, Ipv6Cidr, RouteNextHop, StaticRoute, SwitchPortMode, Topology,
};
use crate::protocols::firewall_policy::{
    evaluate_export_policy_v6_with_context, evaluate_export_policy_with_context,
    PolicyEvalDecision, PolicyRouteContext,
};
use crate::protocols::mpls_vrf::interface_has_family;
use crate::protocols::pir::{is_static_route_active_v4, is_static_route_active_v6};
use crate::protocols::security::{
    allows_host_inbound_protocol_for_dev, allows_host_inbound_protocol_v6_for_dev,
};
use crate::protocols::stp_lag::is_stp_blocking_for_vlan;
use crate::protocols::types::{
    DynamicRoute, DynamicRouteV6, Ospf3Neighbor, OspfInterfaceState, OspfLsaEntry, OspfLsaType,
    OspfNeighbor, OspfRouteType, RouteNextHopV6, RoutingProtocol, StaticRouteV6,
};
use crate::protocols::{effective_policy_options, expanded_active};

fn first_active_key(node: &ConfigNode) -> Option<&String> {
    node.children
        .iter()
        .find(|(_, c)| c.active)
        .map(|(k, _)| k)
}

/// Canonicalizes an OSPF area identifier so `"0"` and `"0.0.0.0"` (or `"1"` and `"0.0.0.1"`)
/// always map to identical dotted-quad strings.
pub fn canonicalize_ospf_area(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Ok(ip) = trimmed.parse::<Ipv4Addr>() {
        return ip.to_string();
    }
    if let Ok(num) = trimmed.parse::<u32>() {
        return Ipv4Addr::from(num).to_string();
    }
    trimmed.to_string()
}

fn is_backbone_area(area: &str) -> bool {
    canonicalize_ospf_area(area) == "0.0.0.0"
}

fn is_loopback_if(if_name: &str) -> bool {
    if_name == "lo0" || if_name.starts_with("lo0.")
}

fn effective_interface_mtu(dev: &Device, if_name: &str) -> u16 {
    if let Some(m) = dev.interfaces.get(if_name).and_then(|i| i.mtu) {
        return m;
    }
    if let Some(base) = if_name.split('.').next() {
        if base != if_name {
            if let Some(m) = dev.interfaces.get(base).and_then(|i| i.mtu) {
                return m;
            }
        }
    }
    1500
}

fn parse_ospf_if_auth(inode: &ConfigNode) -> Option<(String, String)> {
    let auth = inode.children.get("authentication").filter(|n| n.active)?;
    if let Some(sp) = auth
        .children
        .get("simple-password")
        .filter(|n| n.active)
        .and_then(first_active_key)
    {
        return Some(("simple".into(), sp.clone()));
    }
    if let Some(md5) = auth.children.get("md5").filter(|n| n.active) {
        if let Some((kid, knode)) = md5.children.iter().find(|(_, c)| c.active) {
            let key_val = knode
                .children
                .get("key")
                .filter(|n| n.active)
                .and_then(first_active_key)
                .cloned()
                .unwrap_or_default();
            return Some((format!("md5:{kid}"), key_val));
        }
    }
    None
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OspfAreaType {
    Normal,
    Stub,
    Nssa,
}

#[derive(Clone)]
struct OspfAreaRange {
    prefix: Ipv4Cidr,
    restrict: bool,
    override_metric: Option<u32>,
}

#[derive(Clone)]
struct OspfIfaceCfg {
    if_name: String,
    passive: bool,
    cost: u32,
    auth: Option<(String, String)>,
    hello_interval: u32,
    dead_interval: u32,
    mtu_ignore: bool,
    priority: u8,
    is_p2p: bool,
}

#[derive(Clone)]
struct OspfAreaCfg {
    area_type: OspfAreaType,
    no_summaries: bool,
    default_metric: u32,
    nssa_default_lsa: bool,
    ranges: Vec<OspfAreaRange>,
    interfaces: Vec<OspfIfaceCfg>,
}

struct OspfDeviceCfg {
    router_id: Ipv4Addr,
    /// canonical area id (e.g. "0.0.0.0") -> OspfAreaCfg
    areas: BTreeMap<String, OspfAreaCfg>,
    export_policies: Vec<String>,
}

fn parse_ospf_cfg(dev: &Device, vrf: Option<&str>) -> Option<OspfDeviceCfg> {
    let active = expanded_active(dev)?;
    let scope_node = if let Some(vrf_name) = vrf {
        active
            .get_path(&["routing-instances".into(), vrf_name.into()])
            .filter(|n| n.active)?
    } else {
        active.as_ref()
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
            let rid = Ipv4Addr::new(
                ((raw >> 24) & 0xff) as u8,
                ((raw >> 16) & 0xff) as u8,
                ((raw >> 8) & 0xff) as u8,
                (raw & 0xff) as u8,
            );
            if rid.is_unspecified() {
                Ipv4Addr::new(0, 0, 0, 1)
            } else {
                rid
            }
        });

    let mut export_policies = Vec::new();
    if let Some(exp) = ospf_node.children.get("export").filter(|n| n.active) {
        for (pol, c) in exp.ordered_children() {
            if c.active {
                export_policies.push(pol.clone());
            }
        }
    }

    let mut areas: BTreeMap<String, OspfAreaCfg> = BTreeMap::new();
    if let Some(area_root) = ospf_node.children.get("area").filter(|n| n.active) {
        for (raw_area_id, anode) in &area_root.children {
            if !anode.active {
                continue;
            }
            let canon_area = canonicalize_ospf_area(raw_area_id);
            let mut area_type = OspfAreaType::Normal;
            let mut no_summaries = false;
            let mut default_metric = 1u32;
            let mut nssa_default_lsa = false;

            if !is_backbone_area(&canon_area) {
                if let Some(stub) = anode.children.get("stub").filter(|n| n.active) {
                    area_type = OspfAreaType::Stub;
                    no_summaries = stub.children.get("no-summaries").is_some_and(|n| n.active);
                    if let Some(dm) = stub
                        .children
                        .get("default-metric")
                        .filter(|n| n.active)
                        .and_then(first_active_key)
                        .and_then(|s| s.parse::<u32>().ok())
                    {
                        default_metric = dm;
                    }
                } else if let Some(nssa) = anode.children.get("nssa").filter(|n| n.active) {
                    area_type = OspfAreaType::Nssa;
                    no_summaries = nssa.children.get("no-summaries").is_some_and(|n| n.active);
                    if let Some(dlsa) = nssa.children.get("default-lsa").filter(|n| n.active) {
                        nssa_default_lsa = true;
                        if let Some(dm) = dlsa
                            .children
                            .get("default-metric")
                            .filter(|n| n.active)
                            .and_then(first_active_key)
                            .and_then(|s| s.parse::<u32>().ok())
                        {
                            default_metric = dm;
                        }
                    } else if let Some(dm) = nssa
                        .children
                        .get("default-metric")
                        .filter(|n| n.active)
                        .and_then(first_active_key)
                        .and_then(|s| s.parse::<u32>().ok())
                    {
                        default_metric = dm;
                    }
                }
            }

            let mut ranges = Vec::new();
            if let Some(ar_root) = anode.children.get("area-range").filter(|n| n.active) {
                for (pfx_s, rnode) in &ar_root.children {
                    if !rnode.active {
                        continue;
                    }
                    if let Ok(cidr) = pfx_s.parse::<Ipv4Cidr>() {
                        let restrict = rnode.children.get("restrict").is_some_and(|n| n.active);
                        let override_metric = rnode
                            .children
                            .get("override-metric")
                            .filter(|n| n.active)
                            .and_then(first_active_key)
                            .and_then(|s| s.parse::<u32>().ok());
                        ranges.push(OspfAreaRange {
                            prefix: cidr.network_cidr(),
                            restrict,
                            override_metric,
                        });
                    }
                }
            }

            // (passive, explicit_cost, auth, hello_interval, dead_interval, mtu_ignore, priority, is_p2p)
            type OspfIfEntry = (
                bool,
                Option<u32>,
                Option<(String, String)>,
                u32,
                u32,
                bool,
                u8,
                bool,
            );
            let mut explicit_ifs: BTreeMap<String, OspfIfEntry> = BTreeMap::new();
            let mut disabled_ifs: BTreeSet<String> = BTreeSet::new();
            let mut all_cfg: Option<OspfIfEntry> = None;

            if let Some(if_root) = anode.children.get("interface").filter(|n| n.active) {
                for (if_name, inode) in &if_root.children {
                    if !inode.active {
                        continue;
                    }
                    if inode.children.get("disable").is_some_and(|n| n.active) {
                        if if_name != "all" {
                            disabled_ifs.insert(
                                crate::protocols::security::normalize_protocol_if_name(if_name),
                            );
                        }
                        continue;
                    }
                    let passive = inode.children.get("passive").is_some_and(|n| n.active);
                    let cost_opt = inode
                        .children
                        .get("metric")
                        .filter(|n| n.active)
                        .and_then(first_active_key)
                        .and_then(|s| s.parse::<u32>().ok());
                    let auth = parse_ospf_if_auth(inode);
                    let hello = inode
                        .children
                        .get("hello-interval")
                        .filter(|n| n.active)
                        .and_then(first_active_key)
                        .and_then(|s| s.parse::<u32>().ok())
                        .unwrap_or(10);
                    let dead = inode
                        .children
                        .get("dead-interval")
                        .filter(|n| n.active)
                        .and_then(first_active_key)
                        .and_then(|s| s.parse::<u32>().ok())
                        .unwrap_or(40);
                    let mtu_ignore = inode.children.get("mtu-ignore").is_some_and(|n| n.active);
                    let priority = inode
                        .children
                        .get("priority")
                        .filter(|n| n.active)
                        .and_then(first_active_key)
                        .and_then(|s| s.parse::<u8>().ok())
                        .unwrap_or(128);
                    let is_p2p = inode
                        .children
                        .get("interface-type")
                        .filter(|n| n.active)
                        .and_then(first_active_key)
                        .is_some_and(|s| {
                            s.eq_ignore_ascii_case("p2p")
                                || s.eq_ignore_ascii_case("point-to-point")
                        });
                    let entry = (
                        passive,
                        cost_opt,
                        auth,
                        hello,
                        dead,
                        mtu_ignore,
                        priority,
                        is_p2p,
                    );
                    if if_name == "all" {
                        all_cfg = Some(entry);
                    } else {
                        let phys = crate::protocols::security::normalize_protocol_if_name(if_name);
                        explicit_ifs.insert(phys, entry);
                    }
                }
            }

            let mut ifs: Vec<OspfIfaceCfg> = explicit_ifs
                .iter()
                .map(
                    |(
                        phys,
                        (passive, cost_opt, auth, hello, dead, mtu_ignore, priority, is_p2p),
                    )| {
                        let default_cost = if is_loopback_if(phys) { 0 } else { 1 };
                        OspfIfaceCfg {
                            if_name: phys.clone(),
                            passive: *passive,
                            cost: cost_opt.unwrap_or(default_cost),
                            auth: auth.clone(),
                            hello_interval: *hello,
                            dead_interval: *dead,
                            mtu_ignore: *mtu_ignore,
                            priority: *priority,
                            is_p2p: *is_p2p || phys.starts_with("st0"),
                        }
                    },
                )
                .collect();

            if let Some((
                all_passive,
                all_cost,
                all_auth,
                all_hello,
                all_dead,
                all_mtu_ignore,
                all_priority,
                all_p2p,
            )) = all_cfg
            {
                let mut seen: BTreeSet<String> = explicit_ifs.keys().cloned().collect();
                for (ifn, iface) in &dev.interfaces {
                    if iface.routing_instance.as_deref() != vrf || iface.ipv4.is_empty() {
                        continue;
                    }
                    let phys = crate::protocols::security::normalize_protocol_if_name(ifn);
                    if !disabled_ifs.contains(&phys) && seen.insert(phys.clone()) {
                        let default_cost = if is_loopback_if(&phys) { 0 } else { 1 };
                        let p2p = all_p2p || phys.starts_with("st0");
                        ifs.push(OspfIfaceCfg {
                            if_name: phys,
                            passive: all_passive,
                            cost: all_cost.unwrap_or(default_cost),
                            auth: all_auth.clone(),
                            hello_interval: all_hello,
                            dead_interval: all_dead,
                            mtu_ignore: all_mtu_ignore,
                            priority: all_priority,
                            is_p2p: p2p,
                        });
                    }
                }
            }

            // Merge if both `area 0` and `area 0.0.0.0` were configured on the same router
            if let Some(existing) = areas.get_mut(&canon_area) {
                if area_type != OspfAreaType::Normal {
                    existing.area_type = area_type;
                    existing.no_summaries |= no_summaries;
                    existing.default_metric = default_metric;
                    existing.nssa_default_lsa |= nssa_default_lsa;
                }
                existing.ranges.extend(ranges);
                for ic in ifs {
                    if !existing
                        .interfaces
                        .iter()
                        .any(|e| e.if_name == ic.if_name)
                    {
                        existing.interfaces.push(ic);
                    }
                }
            } else {
                areas.insert(
                    canon_area,
                    OspfAreaCfg {
                        area_type,
                        no_summaries,
                        default_metric,
                        nssa_default_lsa,
                        ranges,
                        interfaces: ifs,
                    },
                );
            }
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

type OspfNode = (DeviceId, Option<String>);
type OspfEdge = (String, OspfNode, Ipv4Addr, String, u32);

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
enum OspfPathPhase {
    Start,
    /// Path has stayed strictly inside this single area since `Start` (Intra-area!).
    IntraArea(String),
    /// Left a non-backbone starting area via an ABR into Area 0.0.0.0.
    InterViaBackbone,
    /// Crossed from Area 0.0.0.0 (or start area via ABR) into a destination non-backbone area.
    InterDestNonBackbone(String),
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum OspfRouteRank {
    IntraArea = 0,
    InterArea = 1,
    ExternalE1 = 2,
    ExternalE2 = 3,
}

fn is_pure_stub_router(cfg: &OspfDeviceCfg) -> bool {
    !cfg.areas.is_empty()
        && cfg
            .areas
            .values()
            .all(|a| a.area_type == OspfAreaType::Stub)
}

fn is_pure_nssa_router(cfg: &OspfDeviceCfg) -> bool {
    !cfg.areas.is_empty()
        && cfg
            .areas
            .values()
            .all(|a| a.area_type == OspfAreaType::Nssa)
}

fn device_has_active_backbone(dev: &Device, cfg: &OspfDeviceCfg, vrf: Option<&str>) -> bool {
    cfg.areas.iter().any(|(area, acfg)| {
        is_backbone_area(area)
            && acfg.interfaces.iter().any(|ic| {
                dev.interfaces
                    .get(&ic.if_name)
                    .is_some_and(|i| i.is_up() && i.routing_instance.as_deref() == vrf)
            })
    })
}

struct OspfRouteInsert<'a> {
    net: Ipv4Cidr,
    rank: OspfRouteRank,
    preference: u32,
    metric: u32,
    tiebreak_cost: u32,
    vrf: Option<&'a str>,
    hops: &'a [(String, Ipv4Addr)],
}

fn insert_or_merge_ospf_route(
    routes: &mut BTreeMap<Ipv4Cidr, (OspfRouteRank, u32, u32, DynamicRoute)>,
    spec: OspfRouteInsert<'_>,
) {
    let OspfRouteInsert {
        net,
        rank,
        preference,
        metric,
        tiebreak_cost,
        vrf,
        hops,
    } = spec;
    let Some((first_if, first_nh)) = hops.first() else {
        return;
    };
    let cand_key = (rank, metric, tiebreak_cost);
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
                (
                    rank,
                    metric,
                    tiebreak_cost,
                    DynamicRoute {
                        protocol: RoutingProtocol::Ospf,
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
                ),
            );
        }
        Some(cur) => {
            let cur_key = (cur.0, cur.1, cur.2);
            if cand_key < cur_key {
                let mut extra = Vec::new();
                for (eif, enh) in hops.iter().skip(1) {
                    let pair = (*enh, eif.clone());
                    if pair != (*first_nh, first_if.clone()) && !extra.contains(&pair) {
                        extra.push(pair);
                    }
                }
                *cur = (
                    rank,
                    metric,
                    tiebreak_cost,
                    DynamicRoute {
                        protocol: RoutingProtocol::Ospf,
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
            } else if cand_key == cur_key {
                for (eif, enh) in hops {
                    let pair = (*enh, eif.clone());
                    if pair != (cur.3.next_hop_ip, cur.3.egress_if.clone())
                        && !cur.3.ecmp_next_hops.contains(&pair)
                    {
                        cur.3.ecmp_next_hops.push(pair);
                    }
                }
            }
        }
    }
}

type OspfRouteMap = BTreeMap<Ipv4Cidr, (OspfRouteRank, u32, u32, DynamicRoute)>;

/// Internal solved OSPF state across all routers/VRFs in `topo`.
struct OspfSolved {
    cfgs: BTreeMap<OspfNode, OspfDeviceCfg>,
    neigh_map: BTreeMap<DeviceId, Vec<OspfNeighbor>>,
    iface_states: BTreeMap<OspfNode, Vec<OspfInterfaceState>>,
    routes_by_node: BTreeMap<OspfNode, OspfRouteMap>,
    lsdb_by_node: BTreeMap<OspfNode, Vec<OspfLsaEntry>>,
}

fn ospf_rank_to_route_type(rank: OspfRouteRank) -> OspfRouteType {
    match rank {
        OspfRouteRank::IntraArea => OspfRouteType::Intra,
        OspfRouteRank::InterArea => OspfRouteType::Inter,
        OspfRouteRank::ExternalE1 => OspfRouteType::Ext1,
        OspfRouteRank::ExternalE2 => OspfRouteType::Ext2,
    }
}

fn solve_ospf(topo: &Topology) -> OspfSolved {
    let mut cfgs: BTreeMap<OspfNode, OspfDeviceCfg> = BTreeMap::new();
    for (&id, dev) in &topo.devices {
        if let Some(c) = parse_ospf_cfg(dev, None) {
            cfgs.insert((id, None), c);
        }
        for vrf_name in dev.routing_instances.keys() {
            if let Some(c) = parse_ospf_cfg(dev, Some(vrf_name)) {
                cfgs.insert((id, Some(vrf_name.clone())), c);
            }
        }
    }

    let mut adj: BTreeMap<OspfNode, Vec<OspfEdge>> = BTreeMap::new();
    let mut neigh_map: BTreeMap<DeviceId, Vec<OspfNeighbor>> = BTreeMap::new();
    let mut iface_states: BTreeMap<OspfNode, Vec<OspfInterfaceState>> = BTreeMap::new();
    type OspfAreaKey = (Option<String>, String);
    type OspfNetworkLsaInfo = (Ipv4Addr, Ipv4Addr, OspfNode);
    // Track broadcast Network LSAs per (dr_vrf, area): (dr_vrf, area) -> {(dr_ip, dr_rid, dr_node)}
    let mut network_lsas_by_area: BTreeMap<OspfAreaKey, BTreeSet<OspfNetworkLsaInfo>> =
        BTreeMap::new();

    if cfgs.is_empty() {
        return OspfSolved {
            cfgs,
            neigh_map,
            iface_states,
            routes_by_node: BTreeMap::new(),
            lsdb_by_node: BTreeMap::new(),
        };
    }

    struct MatchedOspfPeer {
        vnode: OspfNode,
        v_if: String,
        peer_ip: Ipv4Addr,
        router_id: Ipv4Addr,
        priority: u8,
    }

    for (unode, ucfg) in &cfgs {
        let (uid, u_vrf) = unode;
        let udev = &topo.devices[uid];
        for (area, uacfg) in &ucfg.areas {
            for uic in &uacfg.interfaces {
                let local_if = &uic.if_name;
                let uiface_opt = udev
                    .interfaces
                    .get(local_if)
                    .filter(|i| i.routing_instance.as_deref() == u_vrf.as_deref());
                let is_up = uiface_opt.is_some_and(|i| i.is_up());
                if !is_up {
                    iface_states.entry(unode.clone()).or_default().push(
                        OspfInterfaceState {
                            interface: local_if.clone(),
                            area: area.clone(),
                            state: "Down".into(),
                            priority: uic.priority,
                            dr_ip: None,
                            bdr_ip: None,
                            neighbor_count: 0,
                        },
                    );
                    continue;
                }
                let uiface = uiface_opt.unwrap();
                let local_ip = uiface
                    .ipv4
                    .first()
                    .map(|c| c.addr)
                    .unwrap_or(Ipv4Addr::UNSPECIFIED);
                if uic.passive {
                    iface_states.entry(unode.clone()).or_default().push(
                        OspfInterfaceState {
                            interface: local_if.clone(),
                            area: area.clone(),
                            state: "Passive".into(),
                            priority: uic.priority,
                            dr_ip: None,
                            bdr_ip: None,
                            neighbor_count: 0,
                        },
                    );
                    continue;
                }
                if !allows_host_inbound_protocol_for_dev(udev, local_if, "ospf") {
                    iface_states.entry(unode.clone()).or_default().push(
                        OspfInterfaceState {
                            interface: local_if.clone(),
                            area: area.clone(),
                            state: if uic.is_p2p {
                                "PtToPt".into()
                            } else if uic.priority > 0 {
                                "DR".into()
                            } else {
                                "DROther".into()
                            },
                            priority: uic.priority,
                            dr_ip: (!uic.is_p2p && uic.priority > 0).then_some(ucfg.router_id),
                            bdr_ip: None,
                            neighbor_count: 0,
                        },
                    );
                    continue;
                }
                let u_mtu = effective_interface_mtu(udev, local_if);
                let peers = discover_l2_peers_v4(topo, *uid, local_if);
                let mut matched_peers: Vec<MatchedOspfPeer> = Vec::new();
                for (vid, v_if, peer_ip) in peers {
                    let vdev = &topo.devices[&vid];
                    let Some(viface) = vdev.interfaces.get(&v_if) else {
                        continue;
                    };
                    let v_vrf = viface.routing_instance.clone();
                    let vnode = (vid, v_vrf);
                    let Some(vcfg) = cfgs.get(&vnode) else {
                        continue;
                    };
                    // RFC 2328: duplicate Router ID prevents adjacency formation
                    if ucfg.router_id == vcfg.router_id {
                        continue;
                    }
                    if !allows_host_inbound_protocol_for_dev(vdev, &v_if, "ospf") {
                        continue;
                    }
                    let Some(vacfg) = vcfg.areas.get(area) else {
                        continue;
                    };
                    // Stub / NSSA area flags in Hello Options must match
                    if uacfg.area_type != vacfg.area_type {
                        continue;
                    }
                    let Some(vic) = vacfg
                        .interfaces
                        .iter()
                        .find(|vic| !vic.passive && vic.if_name == v_if)
                    else {
                        continue;
                    };
                    // Authentication, Hello/Dead timers, MTU, and Subnet Mask must match
                    if vic.auth != uic.auth {
                        continue;
                    }
                    if vic.hello_interval != uic.hello_interval
                        || vic.dead_interval != uic.dead_interval
                    {
                        continue;
                    }
                    let v_mtu = effective_interface_mtu(vdev, &v_if);
                    if !uic.mtu_ignore && !vic.mtu_ignore && u_mtu != v_mtu {
                        continue;
                    }
                    let subnet_ok = uiface.ipv4.iter().any(|uc| {
                        viface.ipv4.iter().any(|vc| {
                            vc.addr == peer_ip
                                && uc.prefix_len == vc.prefix_len
                                && uc.contains(vc.addr)
                                && vc.contains(uc.addr)
                        })
                    });
                    if !subnet_ok {
                        continue;
                    }
                    matched_peers.push(MatchedOspfPeer {
                        vnode,
                        v_if,
                        peer_ip,
                        router_id: vcfg.router_id,
                        priority: vic.priority,
                    });
                }

                if uic.is_p2p {
                    iface_states.entry(unode.clone()).or_default().push(
                        OspfInterfaceState {
                            interface: local_if.clone(),
                            area: area.clone(),
                            state: "PtToPt".into(),
                            priority: uic.priority,
                            dr_ip: None,
                            bdr_ip: None,
                            neighbor_count: matched_peers.len(),
                        },
                    );
                    for mp in matched_peers {
                        adj.entry(unode.clone()).or_default().push((
                            local_if.clone(),
                            mp.vnode,
                            mp.peer_ip,
                            area.clone(),
                            uic.cost,
                        ));
                        neigh_map.entry(*uid).or_default().push(OspfNeighbor {
                            interface: local_if.clone(),
                            neighbor_id: mp.router_id,
                            neighbor_ip: mp.peer_ip,
                            area: area.clone(),
                            state: "Full".into(),
                            priority: Some(mp.priority),
                            dr_ip: None,
                            bdr_ip: None,
                            role: Some("P2P".into()),
                            local_role: Some("P2P".into()),
                        });
                    }
                } else {
                    // RFC 2328 broadcast multi-access DR/BDR election:
                    // Eligible routers have priority > 0; highest (priority, router_id) is DR,
                    // second highest is BDR, all others are DROther.
                    let mut participants: Vec<(u8, Ipv4Addr, Ipv4Addr, OspfNode)> = Vec::new();
                    participants.push((uic.priority, ucfg.router_id, local_ip, unode.clone()));
                    for mp in &matched_peers {
                        if !participants
                            .iter()
                            .any(|(_, rid, ip, _)| *rid == mp.router_id && *ip == mp.peer_ip)
                        {
                            participants.push((
                                mp.priority,
                                mp.router_id,
                                mp.peer_ip,
                                mp.vnode.clone(),
                            ));
                        }
                    }
                    let mut eligible: Vec<(u8, Ipv4Addr, Ipv4Addr, OspfNode)> = participants
                        .into_iter()
                        .filter(|(prio, _, _, _)| *prio > 0)
                        .collect();
                    eligible.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));

                    let dr = eligible.first().cloned();
                    let bdr = eligible.get(1).cloned();
                    let dr_ip = dr.as_ref().map(|p| p.2);
                    let bdr_ip = bdr.as_ref().map(|p| p.2);
                    let dr_rid = dr.as_ref().map(|p| p.1);
                    let bdr_rid = bdr.as_ref().map(|p| p.1);
                    let dr_node = dr.as_ref().map(|p| p.3.clone());

                    let role_of = |rid: Ipv4Addr| -> &'static str {
                        if dr_rid == Some(rid) {
                            "DR"
                        } else if bdr_rid == Some(rid) {
                            "BDR"
                        } else {
                            "DROther"
                        }
                    };
                    let local_role = role_of(ucfg.router_id);

                    if let (Some(dip), Some(drid), Some(dnode)) = (dr_ip, dr_rid, dr_node) {
                        if !matched_peers.is_empty() {
                            network_lsas_by_area
                                .entry((dnode.1.clone(), area.clone()))
                                .or_default()
                                .insert((dip, drid, dnode));
                        }
                    }

                    iface_states.entry(unode.clone()).or_default().push(
                        OspfInterfaceState {
                            interface: local_if.clone(),
                            area: area.clone(),
                            state: local_role.into(),
                            priority: uic.priority,
                            dr_ip: dr_rid,
                            bdr_ip: bdr_rid,
                            neighbor_count: matched_peers.len(),
                        },
                    );

                    for mp in matched_peers {
                        let neigh_role = role_of(mp.router_id);
                        let state = if local_role == "DR"
                            || local_role == "BDR"
                            || neigh_role == "DR"
                            || neigh_role == "BDR"
                        {
                            "Full"
                        } else {
                            "2Way"
                        };
                        // On a broadcast segment with an elected DR, all participants share the
                        // Network LSA via DR (even if two DROthers stay in 2Way with each other).
                        // If NO DR is elected (all routers priority 0), no Full adjacency forms!
                        if dr.is_some() {
                            adj.entry(unode.clone()).or_default().push((
                                local_if.clone(),
                                mp.vnode,
                                mp.peer_ip,
                                area.clone(),
                                uic.cost,
                            ));
                        }
                        let _ = mp.v_if;
                        neigh_map.entry(*uid).or_default().push(OspfNeighbor {
                            interface: local_if.clone(),
                            neighbor_id: mp.router_id,
                            neighbor_ip: mp.peer_ip,
                            area: area.clone(),
                            state: state.into(),
                            priority: Some(mp.priority),
                            dr_ip,
                            bdr_ip,
                            role: Some(neigh_role.into()),
                            local_role: Some(local_role.into()),
                        });
                    }
                }
            }
        }
    }

    let active_abrs: BTreeSet<OspfNode> = cfgs
        .iter()
        .filter(|((id, vrf), cfg)| device_has_active_backbone(&topo.devices[id], cfg, vrf.as_deref()))
        .map(|(node, _)| node.clone())
        .collect();

    // Collect area-range definitions across ABRs: area -> Vec<(abr_node, OspfAreaRange)>
    let mut area_ranges_by_area: BTreeMap<String, Vec<(OspfNode, OspfAreaRange)>> = BTreeMap::new();
    for abr in &active_abrs {
        if let Some(acfg_dev) = cfgs.get(abr) {
            for (area, acfg) in &acfg_dev.areas {
                for r in &acfg.ranges {
                    area_ranges_by_area
                        .entry(area.clone())
                        .or_default()
                        .push((abr.clone(), r.clone()));
                }
            }
        }
    }

    let mut routes_by_node: BTreeMap<OspfNode, OspfRouteMap> = BTreeMap::new();
    let mut lsdb_by_node: BTreeMap<OspfNode, Vec<OspfLsaEntry>> = BTreeMap::new();

    let all_nodes: Vec<OspfNode> = cfgs.keys().cloned().collect();
    for root in &all_nodes {
        let (root_id, root_vrf) = root;
        let root_cfg = &cfgs[root];
        let root_is_abr = active_abrs.contains(root);

        // Identify whether `root` is strictly an internal router inside a single Stub or NSSA area
        let root_special_area: Option<(String, OspfAreaType)> = if !root_is_abr
            && root_cfg.areas.len() == 1
        {
            root_cfg
                .areas
                .iter()
                .next()
                .filter(|(_, a)| a.area_type != OspfAreaType::Normal)
                .map(|(aname, a)| (aname.clone(), a.area_type))
        } else {
            None
        };

        type State = (OspfNode, OspfPathPhase);
        let mut dist: BTreeMap<State, u32> = BTreeMap::new();
        let mut first_hops: BTreeMap<State, Vec<(String, Ipv4Addr)>> = BTreeMap::new();
        let mut heap: BinaryHeap<(Reverse<u32>, OspfNode, OspfPathPhase)> = BinaryHeap::new();

        dist.insert((root.clone(), OspfPathPhase::Start), 0);
        heap.push((Reverse(0), root.clone(), OspfPathPhase::Start));

        while let Some((Reverse(d), unode, phase)) = heap.pop() {
            let cur_state = (unode.clone(), phase.clone());
            if d > dist.get(&cur_state).copied().unwrap_or(u32::MAX) {
                continue;
            }
            let u_hops = first_hops.get(&cur_state).cloned().unwrap_or_default();
            if let Some(edges) = adj.get(&unode) {
                for (u_if, vnode, peer_ip, edge_area, cost) in edges {
                    let next_phase = match &phase {
                        OspfPathPhase::Start => Some(OspfPathPhase::IntraArea(edge_area.clone())),
                        OspfPathPhase::IntraArea(a) => {
                            if edge_area == a {
                                Some(OspfPathPhase::IntraArea(a.clone()))
                            } else if is_backbone_area(a) && active_abrs.contains(&unode) {
                                Some(OspfPathPhase::InterDestNonBackbone(edge_area.clone()))
                            } else if is_backbone_area(edge_area) && active_abrs.contains(&unode) {
                                Some(OspfPathPhase::InterViaBackbone)
                            } else if !is_backbone_area(edge_area) && active_abrs.contains(&unode) {
                                Some(OspfPathPhase::InterDestNonBackbone(edge_area.clone()))
                            } else {
                                None
                            }
                        }
                        OspfPathPhase::InterViaBackbone => {
                            if is_backbone_area(edge_area) {
                                Some(OspfPathPhase::InterViaBackbone)
                            } else {
                                Some(OspfPathPhase::InterDestNonBackbone(edge_area.clone()))
                            }
                        }
                        OspfPathPhase::InterDestNonBackbone(b) => {
                            if edge_area == b {
                                Some(OspfPathPhase::InterDestNonBackbone(b.clone()))
                            } else {
                                None
                            }
                        }
                    };
                    let Some(np) = next_phase else {
                        continue;
                    };
                    // If `root` is inside a Totally Stubby / Totally NSSA area and crossing
                    // out via an ABR that has `no-summaries` configured on that area, block
                    // inter-area traversal beyond that ABR!
                    if let Some((ref spec_area, _)) = root_special_area {
                        if matches!(&phase, OspfPathPhase::IntraArea(a) if a == spec_area)
                            && !matches!(&np, OspfPathPhase::IntraArea(a) if a == spec_area)
                            && cfgs
                                .get(&unode)
                                .and_then(|c| c.areas.get(spec_area))
                                .is_some_and(|a| a.no_summaries)
                        {
                            continue;
                        }
                    }

                    let nd = d.saturating_add(*cost);
                    let next_state = (vnode.clone(), np.clone());
                    let cand_hops: Vec<(String, Ipv4Addr)> = if &unode == root {
                        vec![(u_if.clone(), *peer_ip)]
                    } else {
                        u_hops.clone()
                    };
                    let cur_d = dist.get(&next_state).copied().unwrap_or(u32::MAX);
                    if nd < cur_d {
                        dist.insert(next_state.clone(), nd);
                        first_hops.insert(next_state, cand_hops);
                        heap.push((Reverse(nd), vnode.clone(), np));
                    } else if nd == cur_d {
                        let entry = first_hops.entry(next_state).or_default();
                        for h in cand_hops {
                            if !entry.contains(&h) {
                                entry.push(h);
                            }
                        }
                    }
                }
            }
        }

        let Some(root_dev) = topo.devices.get(root_id) else {
            continue;
        };
        let local_nets: Vec<Ipv4Cidr> = root_dev
            .interfaces
            .values()
            .filter(|i| i.is_up() && i.routing_instance.as_deref() == root_vrf.as_deref())
            .flat_map(|i| i.ipv4.iter().map(|c| c.network_cidr()))
            .collect();

        type DestStateEntry = (OspfPathPhase, u32, Vec<(String, Ipv4Addr)>);
        let mut by_dest: BTreeMap<OspfNode, Vec<DestStateEntry>> = BTreeMap::new();
        for ((dest_node, phase), total_cost) in dist {
            if &dest_node == root {
                continue;
            }
            if let Some(hops) = first_hops.get(&(dest_node.clone(), phase.clone())) {
                if !hops.is_empty() {
                    by_dest
                        .entry(dest_node)
                        .or_default()
                        .push((phase, total_cost, hops.clone()));
                }
            }
        }

        let mut routes: BTreeMap<Ipv4Cidr, (OspfRouteRank, u32, u32, DynamicRoute)> =
            BTreeMap::new();
        type AreaRangeKey = (String, Ipv4Cidr, OspfNode);
        type AreaRangeSummaryMeta = (bool, Option<u32>, u32);
        // Track contributing inter-area prefixes for ABR `area-range` summarization:
        // (area, range_prefix, abr_node) -> (restrict, override_metric, max_metric_inside_area)
        let mut range_contributors: BTreeMap<AreaRangeKey, AreaRangeSummaryMeta> = BTreeMap::new();

        let mut lsdb: Vec<OspfLsaEntry> = Vec::new();
        let mut lsa_dedup: BTreeSet<(Option<String>, OspfLsaType, Ipv4Addr, Ipv4Addr)> =
            BTreeSet::new();
        let mut push_lsa = |entry: OspfLsaEntry| {
            let key = (
                entry.area.clone(),
                entry.lsa_type,
                entry.lsa_id,
                entry.advertising_router,
            );
            if lsa_dedup.insert(key) {
                lsdb.push(entry);
            }
        };

        // Self Router LSAs + intra-area Network LSAs strictly within same (vrf/connected partition, area)
        for area in root_cfg.areas.keys() {
            push_lsa(OspfLsaEntry {
                area: Some(area.clone()),
                lsa_type: OspfLsaType::Router,
                lsa_id: root_cfg.router_id,
                advertising_router: root_cfg.router_id,
                metric: 0,
                prefix_len: None,
                external_type: None,
            });
            let mut intra_area_nodes: BTreeSet<&OspfNode> = BTreeSet::new();
            intra_area_nodes.insert(root);
            for (dest_node, states) in &by_dest {
                if states
                    .iter()
                    .any(|(p, _, _)| matches!(p, OspfPathPhase::IntraArea(a) if a == area))
                {
                    intra_area_nodes.insert(dest_node);
                }
            }
            let intra_vrfs: BTreeSet<&Option<String>> =
                intra_area_nodes.iter().map(|n| &n.1).collect();
            for vrf_opt in intra_vrfs {
                if let Some(net_lsas) =
                    network_lsas_by_area.get(&(vrf_opt.clone(), area.clone()))
                {
                    for (dr_ip, dr_rid, dr_node) in net_lsas {
                        if intra_area_nodes.contains(dr_node) {
                            push_lsa(OspfLsaEntry {
                                area: Some(area.clone()),
                                lsa_type: OspfLsaType::Network,
                                lsa_id: *dr_ip,
                                advertising_router: *dr_rid,
                                metric: 0,
                                prefix_len: None,
                                external_type: None,
                            });
                        }
                    }
                }
            }
        }

        // Track reachable intra-area ABR router IDs per local area for Summary/ASBRSum attribution
        let mut area_abr_rid: BTreeMap<String, Ipv4Addr> = BTreeMap::new();
        for (dest_node, states) in &by_dest {
            let dcfg = &cfgs[dest_node];
            if active_abrs.contains(dest_node) && dcfg.areas.len() > 1 {
                for (p, _, _) in states {
                    if let OspfPathPhase::IntraArea(a) = p {
                        if dcfg.areas.contains_key(a) {
                            area_abr_rid.entry(a.clone()).or_insert(dcfg.router_id);
                        }
                    }
                }
            }
        }

        for (dest_node, states) in &by_dest {
            let (dest_id, dest_vrf) = dest_node;
            let dest_dev = &topo.devices[dest_id];
            let dest_cfg = &cfgs[dest_node];
            let dest_is_abr = active_abrs.contains(dest_node);

            // Type 1 Router LSA for every intra-area reachable router
            for (phase, cost, _) in states {
                if let OspfPathPhase::IntraArea(a) = phase {
                    if dest_cfg.areas.contains_key(a) {
                        push_lsa(OspfLsaEntry {
                            area: Some(a.clone()),
                            lsa_type: OspfLsaType::Router,
                            lsa_id: dest_cfg.router_id,
                            advertising_router: dest_cfg.router_id,
                            metric: *cost,
                            prefix_len: None,
                            external_type: None,
                        });
                    }
                }
            }

            // 1. Stub / Totally Stubby / NSSA default route injection from reachable ABRs
            if let Some((ref spec_area, spec_type)) = root_special_area {
                if dest_is_abr {
                    if let Some(abr_area_cfg) = dest_cfg.areas.get(spec_area) {
                        let intra_abr = states
                            .iter()
                            .filter(|(p, _, _)| matches!(p, OspfPathPhase::IntraArea(a) if a == spec_area))
                            .min_by_key(|(_, c, _)| *c);
                        if let Some((_, abr_cost, abr_hops)) = intra_abr {
                            let default_pfx = Ipv4Cidr {
                                addr: Ipv4Addr::UNSPECIFIED,
                                prefix_len: 0,
                            };
                            match spec_type {
                                OspfAreaType::Stub => {
                                    push_lsa(OspfLsaEntry {
                                        area: Some(spec_area.clone()),
                                        lsa_type: OspfLsaType::Summary,
                                        lsa_id: Ipv4Addr::UNSPECIFIED,
                                        advertising_router: dest_cfg.router_id,
                                        metric: abr_area_cfg.default_metric,
                                        prefix_len: Some(0),
                                        external_type: None,
                                    });
                                    insert_or_merge_ospf_route(
                                        &mut routes,
                                        OspfRouteInsert {
                                            net: default_pfx,
                                            rank: OspfRouteRank::InterArea,
                                            preference: 10,
                                            metric: abr_cost
                                                .saturating_add(abr_area_cfg.default_metric),
                                            tiebreak_cost: 0,
                                            vrf: root_vrf.as_deref(),
                                            hops: abr_hops,
                                        },
                                    );
                                }
                                OspfAreaType::Nssa => {
                                    if abr_area_cfg.no_summaries {
                                        push_lsa(OspfLsaEntry {
                                            area: Some(spec_area.clone()),
                                            lsa_type: OspfLsaType::Summary,
                                            lsa_id: Ipv4Addr::UNSPECIFIED,
                                            advertising_router: dest_cfg.router_id,
                                            metric: abr_area_cfg.default_metric,
                                            prefix_len: Some(0),
                                            external_type: None,
                                        });
                                        insert_or_merge_ospf_route(
                                            &mut routes,
                                            OspfRouteInsert {
                                                net: default_pfx,
                                                rank: OspfRouteRank::InterArea,
                                                preference: 10,
                                                metric: abr_cost
                                                    .saturating_add(abr_area_cfg.default_metric),
                                                tiebreak_cost: 0,
                                                vrf: root_vrf.as_deref(),
                                                hops: abr_hops,
                                            },
                                        );
                                    } else if abr_area_cfg.nssa_default_lsa {
                                        push_lsa(OspfLsaEntry {
                                            area: Some(spec_area.clone()),
                                            lsa_type: OspfLsaType::NssaExternal,
                                            lsa_id: Ipv4Addr::UNSPECIFIED,
                                            advertising_router: dest_cfg.router_id,
                                            metric: abr_area_cfg.default_metric,
                                            prefix_len: Some(0),
                                            external_type: Some(2),
                                        });
                                        insert_or_merge_ospf_route(
                                            &mut routes,
                                            OspfRouteInsert {
                                                net: default_pfx,
                                                rank: OspfRouteRank::ExternalE2,
                                                preference: 150,
                                                metric: abr_area_cfg.default_metric,
                                                tiebreak_cost: *abr_cost,
                                                vrf: root_vrf.as_deref(),
                                                hops: abr_hops,
                                            },
                                        );
                                    }
                                }
                                OspfAreaType::Normal => {}
                            }
                        }
                    }
                }
            }

            // 2. Intra-area & Inter-area OSPF interface routes (strictly IntraArea > InterArea!)
            for (area, acfg) in &dest_cfg.areas {
                let mut best_rank_cost: Option<(OspfRouteRank, u32)> = None;
                let mut best_hops: Vec<(String, Ipv4Addr)> = Vec::new();
                for (phase, total_cost, hops) in states {
                    let rank_opt = match phase {
                        OspfPathPhase::Start => None,
                        OspfPathPhase::IntraArea(a) => {
                            if area == a {
                                Some(OspfRouteRank::IntraArea)
                            } else if dest_is_abr {
                                // ABR advertising summary of `area` into `a`: check `no-summaries`
                                let blocked_by_no_sum = root_special_area
                                    .as_ref()
                                    .is_some_and(|(sa, _)| {
                                        sa == a
                                            && dest_cfg
                                                .areas
                                                .get(sa)
                                                .is_some_and(|da| da.no_summaries)
                                    });
                                (!blocked_by_no_sum).then_some(OspfRouteRank::InterArea)
                            } else {
                                None
                            }
                        }
                        OspfPathPhase::InterViaBackbone => {
                            (is_backbone_area(area) || dest_is_abr)
                                .then_some(OspfRouteRank::InterArea)
                        }
                        OspfPathPhase::InterDestNonBackbone(b) => {
                            (area == b).then_some(OspfRouteRank::InterArea)
                        }
                    };
                    let Some(rank) = rank_opt else {
                        continue;
                    };
                    let cand = (rank, *total_cost);
                    match best_rank_cost {
                        None => {
                            best_rank_cost = Some(cand);
                            best_hops = hops.clone();
                        }
                        Some(bc) if cand < bc => {
                            best_rank_cost = Some(cand);
                            best_hops = hops.clone();
                        }
                        Some(bc) if cand == bc => {
                            for h in hops {
                                if !best_hops.contains(h) {
                                    best_hops.push(h.clone());
                                }
                            }
                        }
                        _ => {}
                    }
                }
                let Some((rank, path_cost)) = best_rank_cost else {
                    continue;
                };
                for ic in &acfg.interfaces {
                    let Some(iface) = dest_dev.interfaces.get(&ic.if_name) else {
                        continue;
                    };
                    if !iface.is_up() || iface.routing_instance.as_deref() != dest_vrf.as_deref() {
                        continue;
                    }
                    let metric = path_cost.saturating_add(ic.cost);
                    for cidr in &iface.ipv4 {
                        let net = cidr.network_cidr();
                        if local_nets.contains(&net) {
                            continue;
                        }
                        // If learned Inter-area from `area`, check ABR `area-range` summarization!
                        if rank == OspfRouteRank::InterArea {
                            if let Some(ar_list) = area_ranges_by_area.get(area) {
                                let matching: Vec<_> = ar_list
                                    .iter()
                                    .filter(|(abr_node, ar)| {
                                        (abr_node == root || by_dest.contains_key(abr_node))
                                            && ar.prefix.contains(net.addr)
                                            && net.prefix_len >= ar.prefix.prefix_len
                                    })
                                    .collect();
                                if !matching.is_empty() {
                                    for (abr_node, ar) in matching {
                                        let abr_dist = by_dest
                                            .get(abr_node)
                                            .and_then(|st| st.iter().map(|(_, c, _)| *c).min())
                                            .unwrap_or(0);
                                        let sub_cost =
                                            path_cost.saturating_sub(abr_dist).saturating_add(ic.cost);
                                        let entry = range_contributors
                                            .entry((area.clone(), ar.prefix, abr_node.clone()))
                                            .or_insert((ar.restrict, ar.override_metric, 0));
                                        entry.2 = entry.2.max(sub_cost);
                                    }
                                    continue;
                                }
                            }
                        }
                        if rank == OspfRouteRank::InterArea {
                            // Record Type 3 Summary LSA in root's local area
                            let lsa_area = root_cfg
                                .areas
                                .keys()
                                .find(|a| !dest_cfg.areas.contains_key(*a))
                                .or_else(|| root_cfg.areas.keys().next())
                                .cloned()
                                .unwrap_or_else(|| "0.0.0.0".into());
                            let adv_rtr = if dest_is_abr && dest_cfg.areas.contains_key(&lsa_area) {
                                dest_cfg.router_id
                            } else {
                                area_abr_rid
                                    .get(&lsa_area)
                                    .copied()
                                    .unwrap_or(dest_cfg.router_id)
                            };
                            push_lsa(OspfLsaEntry {
                                area: Some(lsa_area),
                                lsa_type: OspfLsaType::Summary,
                                lsa_id: net.addr,
                                advertising_router: adv_rtr,
                                metric,
                                prefix_len: Some(net.prefix_len),
                                external_type: None,
                            });
                        }
                        insert_or_merge_ospf_route(
                            &mut routes,
                            OspfRouteInsert {
                                net,
                                rank,
                                preference: 10,
                                metric,
                                tiebreak_cost: 0,
                                vrf: root_vrf.as_deref(),
                                hops: &best_hops,
                            },
                        );
                    }
                }
            }

            // 3. OSPF External routes (Type 5 / NSSA Type 7) from `protocols ospf export <policy>`
            // RFC 2328: an internal router attached purely to Stub area(s) CANNOT act as an ASBR
            // or originate Type 5 External LSAs!
            if !dest_cfg.export_policies.is_empty() && !is_pure_stub_router(dest_cfg) {
                // Stub areas block ALL external routes (Type 5).
                // NSSA areas block Type 5 external routes from OUTSIDE the NSSA, but ALLOW
                // Type 7 external routes originated by ASBRs inside the SAME NSSA area!
                let external_allowed = match &root_special_area {
                    None => true,
                    Some((_, OspfAreaType::Stub)) => false,
                    Some((nssa_area, OspfAreaType::Nssa)) => {
                        dest_cfg.areas.contains_key(nssa_area)
                            && states
                                .iter()
                                .any(|(p, _, _)| matches!(p, OspfPathPhase::IntraArea(a) if a == nssa_area))
                    }
                    Some((_, OspfAreaType::Normal)) => true,
                };
                if !external_allowed {
                    continue;
                }

                let mut asbr_cost: Option<u32> = None;
                let mut asbr_hops: Vec<(String, Ipv4Addr)> = Vec::new();
                for (_, total_cost, hops) in states {
                    match asbr_cost {
                        None => {
                            asbr_cost = Some(*total_cost);
                            asbr_hops = hops.clone();
                        }
                        Some(bc) if *total_cost < bc => {
                            asbr_cost = Some(*total_cost);
                            asbr_hops = hops.clone();
                        }
                        Some(bc) if *total_cost == bc => {
                            for h in hops {
                                if !asbr_hops.contains(h) {
                                    asbr_hops.push(h.clone());
                                }
                            }
                        }
                        _ => {}
                    }
                }
                let Some(total_cost) = asbr_cost else {
                    continue;
                };

                type OspfExportCandV4 = (
                    Ipv4Cidr,
                    RoutingProtocol,
                    Option<String>,
                    Vec<u32>,
                    Vec<String>,
                );
                let mut candidates: Vec<OspfExportCandV4> = Vec::new();
                let dest_statics: &[StaticRoute] = if let Some(vname) = dest_vrf.as_deref() {
                    dest_dev
                        .routing_instances
                        .get(vname)
                        .map(|ri| ri.static_routes.as_slice())
                        .unwrap_or(&[])
                } else {
                    dest_dev.static_routes.as_slice()
                };
                for sr in dest_statics {
                    let (RouteNextHop::Ip(_)
                    | RouteNextHop::Interface(_)
                    | RouteNextHop::Discard
                    | RouteNextHop::Reject) = sr.next_hop
                    else {
                        continue;
                    };
                    if !is_static_route_active_v4(dest_dev, dest_vrf.as_deref(), sr) {
                        continue;
                    }
                    candidates.push((
                        sr.prefix,
                        RoutingProtocol::Static,
                        None,
                        Vec::new(),
                        Vec::new(),
                    ));
                }
                for (ifn, iface) in &dest_dev.interfaces {
                    if !iface.is_up() || iface.routing_instance.as_deref() != dest_vrf.as_deref() {
                        continue;
                    }
                    for cidr in &iface.ipv4 {
                        candidates.push((
                            cidr.network_cidr(),
                            RoutingProtocol::Direct,
                            Some(ifn.clone()),
                            Vec::new(),
                            Vec::new(),
                        ));
                    }
                }
                for dr in &dest_dev.dynamic_routes {
                    // Never redistribute OSPF itself or inet.3 LDP transport routes!
                    if dr.vrf.as_deref() == dest_vrf.as_deref()
                        && !matches!(dr.protocol, RoutingProtocol::Ospf | RoutingProtocol::Ldp)
                    {
                        // In Junos, L3VPN VRF routes are protocol `bgp` for policy matching!
                        let policy_proto = if dr.protocol == RoutingProtocol::L3Vpn {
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
                                .get(&(dest_vrf.clone(), dr.prefix.to_string()))
                                .cloned()
                                .unwrap_or_default()
                        } else {
                            Vec::new()
                        };
                        candidates.push((
                            dr.prefix,
                            policy_proto,
                            Some(dr.egress_if.clone()),
                            dr.as_path.clone(),
                            comms,
                        ));
                    }
                }

                let dest_pol_opts = effective_policy_options(dest_dev);
                for (prefix, proto, src_if, as_path, communities) in candidates {
                    if local_nets.contains(&prefix) {
                        continue;
                    }
                    let mut accepted = false;
                    let mut pol_metric: Option<u32> = None;
                    let mut external_type: Option<u8> = None;
                    for pol in &dest_cfg.export_policies {
                        let ev = evaluate_export_policy_with_context(
                            &dest_pol_opts,
                            pol,
                            prefix,
                            &PolicyRouteContext {
                                source_proto: Some(proto),
                                source_proto_name: None,
                                source_if: src_if.as_deref(),
                                source_instance: dest_vrf.as_deref(),
                                as_path: &as_path,
                                communities: &communities,
                            },
                        );
                        match ev.decision {
                            PolicyEvalDecision::Accept => {
                                if ev.metric.is_some() {
                                    pol_metric = ev.metric;
                                }
                                if ev.external_type.is_some() {
                                    external_type = ev.external_type;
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
                                if ev.external_type.is_some() {
                                    external_type = ev.external_type;
                                }
                            }
                        }
                    }
                    if accepted {
                        let ext_seed = pol_metric.unwrap_or(0);
                        let is_type1 = external_type == Some(1);
                        let ext_kind = if is_type1 { 1 } else { 2 };
                        let shared_nssa_area = root_cfg
                            .areas
                            .iter()
                            .find(|(aname, acfg)| {
                                acfg.area_type == OspfAreaType::Nssa
                                    && dest_cfg.areas.contains_key(*aname)
                                    && states.iter().any(|(p, _, _)| {
                                        matches!(p, OspfPathPhase::IntraArea(a) if a == *aname)
                                    })
                            })
                            .map(|(aname, _)| aname.clone());
                        if let Some(nssa_area) = shared_nssa_area {
                            push_lsa(OspfLsaEntry {
                                area: Some(nssa_area),
                                lsa_type: OspfLsaType::NssaExternal,
                                lsa_id: prefix.addr,
                                advertising_router: dest_cfg.router_id,
                                metric: ext_seed,
                                prefix_len: Some(prefix.prefix_len),
                                external_type: Some(ext_kind),
                            });
                            // RFC 3101: NSSA ABR also translates Type 7 into AS-wide Type 5 External LSA
                            if root_is_abr {
                                let ext_adv = if dest_is_abr {
                                    dest_cfg.router_id
                                } else {
                                    root_cfg.router_id
                                };
                                push_lsa(OspfLsaEntry {
                                    area: None,
                                    lsa_type: OspfLsaType::External,
                                    lsa_id: prefix.addr,
                                    advertising_router: ext_adv,
                                    metric: ext_seed,
                                    prefix_len: Some(prefix.prefix_len),
                                    external_type: Some(ext_kind),
                                });
                            }
                        } else if is_pure_nssa_router(dest_cfg) {
                            // Translated Type 7 -> Type 5 originated by the reachable NSSA ABR
                            // (highest Router ID per RFC 3101 Section 3.1).
                            let translator_abr = active_abrs
                                .iter()
                                .filter(|abr| {
                                    by_dest.contains_key(*abr)
                                        && cfgs.get(*abr).is_some_and(|ac| {
                                            ac.areas.iter().any(|(aname, a)| {
                                                a.area_type == OspfAreaType::Nssa
                                                    && dest_cfg.areas.contains_key(aname)
                                            })
                                        })
                                })
                                .max_by_key(|abr| cfgs[*abr].router_id);
                            let translator_rid = translator_abr
                                .map(|abr| cfgs[abr].router_id)
                                .unwrap_or(dest_cfg.router_id);
                            let translator_in_same_area = translator_abr.is_some_and(|abr| {
                                root_cfg
                                    .areas
                                    .keys()
                                    .any(|a| cfgs[abr].areas.contains_key(a))
                            });
                            if !translator_in_same_area {
                                if let Some(lsa_area) = root_cfg.areas.keys().next() {
                                    let adv_rtr = area_abr_rid
                                        .get(lsa_area)
                                        .copied()
                                        .unwrap_or(translator_rid);
                                    push_lsa(OspfLsaEntry {
                                        area: Some(lsa_area.clone()),
                                        lsa_type: OspfLsaType::AsbrSummary,
                                        lsa_id: translator_rid,
                                        advertising_router: adv_rtr,
                                        metric: total_cost,
                                        prefix_len: None,
                                        external_type: None,
                                    });
                                }
                            }
                            push_lsa(OspfLsaEntry {
                                area: None,
                                lsa_type: OspfLsaType::External,
                                lsa_id: prefix.addr,
                                advertising_router: translator_rid,
                                metric: ext_seed,
                                prefix_len: Some(prefix.prefix_len),
                                external_type: Some(ext_kind),
                            });
                        } else {
                            // If ASBR is in a different area, record Type 4 ASBR Summary LSA
                            let same_area = root_cfg
                                .areas
                                .keys()
                                .any(|a| dest_cfg.areas.contains_key(a));
                            if !same_area {
                                if let Some(lsa_area) = root_cfg.areas.keys().next() {
                                    let adv_rtr = area_abr_rid
                                        .get(lsa_area)
                                        .copied()
                                        .unwrap_or(dest_cfg.router_id);
                                    push_lsa(OspfLsaEntry {
                                        area: Some(lsa_area.clone()),
                                        lsa_type: OspfLsaType::AsbrSummary,
                                        lsa_id: dest_cfg.router_id,
                                        advertising_router: adv_rtr,
                                        metric: total_cost,
                                        prefix_len: None,
                                        external_type: None,
                                    });
                                }
                            }
                            push_lsa(OspfLsaEntry {
                                area: None,
                                lsa_type: OspfLsaType::External,
                                lsa_id: prefix.addr,
                                advertising_router: dest_cfg.router_id,
                                metric: ext_seed,
                                prefix_len: Some(prefix.prefix_len),
                                external_type: Some(ext_kind),
                            });
                        }
                        if is_type1 {
                            // E1: total cost = internal path to ASBR + external seed metric
                            let e1_metric = total_cost.saturating_add(ext_seed);
                            insert_or_merge_ospf_route(
                                &mut routes,
                                OspfRouteInsert {
                                    net: prefix,
                                    rank: OspfRouteRank::ExternalE1,
                                    preference: 150,
                                    metric: e1_metric,
                                    tiebreak_cost: 0,
                                    vrf: root_vrf.as_deref(),
                                    hops: &asbr_hops,
                                },
                            );
                        } else {
                            // E2 (Junos default): advertised metric = external seed ONLY;
                            // internal cost to ASBR is used strictly as tie-breaker!
                            insert_or_merge_ospf_route(
                                &mut routes,
                                OspfRouteInsert {
                                    net: prefix,
                                    rank: OspfRouteRank::ExternalE2,
                                    preference: 150,
                                    metric: ext_seed,
                                    tiebreak_cost: total_cost,
                                    vrf: root_vrf.as_deref(),
                                    hops: &asbr_hops,
                                },
                            );
                        }
                    }
                }
            }
        }

        // Install ABR `area-range` Inter-area summary routes (unless `restrict` is set)
        for ((_area, range_pfx, abr_node), (restrict, override_metric, max_sub_cost)) in
            range_contributors
        {
            if restrict || local_nets.contains(&range_pfx) || &abr_node == root {
                continue;
            }
            if let Some(abr_states) = by_dest.get(&abr_node) {
                if let Some((_, abr_cost, abr_hops)) = abr_states.iter().min_by_key(|(_, c, _)| *c)
                {
                    let summary_cost =
                        abr_cost.saturating_add(override_metric.unwrap_or(max_sub_cost));
                    let lsa_area = root_cfg
                        .areas
                        .keys()
                        .next()
                        .cloned()
                        .unwrap_or_else(|| "0.0.0.0".into());
                    push_lsa(OspfLsaEntry {
                        area: Some(lsa_area),
                        lsa_type: OspfLsaType::Summary,
                        lsa_id: range_pfx.addr,
                        advertising_router: cfgs[&abr_node].router_id,
                        metric: override_metric.unwrap_or(max_sub_cost),
                        prefix_len: Some(range_pfx.prefix_len),
                        external_type: None,
                    });
                    insert_or_merge_ospf_route(
                        &mut routes,
                        OspfRouteInsert {
                            net: range_pfx,
                            rank: OspfRouteRank::InterArea,
                            preference: 10,
                            metric: summary_cost,
                            tiebreak_cost: 0,
                            vrf: root_vrf.as_deref(),
                            hops: abr_hops,
                        },
                    );
                }
            }
        }

        // Self-originated Summary LSAs & Stub/NSSA default LSAs when `root` is an ABR
        if root_is_abr && root_cfg.areas.len() > 1 {
            // 1. Self-originated default LSAs into attached Stub / NSSA areas
            for (area, acfg) in &root_cfg.areas {
                match acfg.area_type {
                    OspfAreaType::Stub => {
                        push_lsa(OspfLsaEntry {
                            area: Some(area.clone()),
                            lsa_type: OspfLsaType::Summary,
                            lsa_id: Ipv4Addr::UNSPECIFIED,
                            advertising_router: root_cfg.router_id,
                            metric: acfg.default_metric,
                            prefix_len: Some(0),
                            external_type: None,
                        });
                    }
                    OspfAreaType::Nssa => {
                        if acfg.no_summaries {
                            push_lsa(OspfLsaEntry {
                                area: Some(area.clone()),
                                lsa_type: OspfLsaType::Summary,
                                lsa_id: Ipv4Addr::UNSPECIFIED,
                                advertising_router: root_cfg.router_id,
                                metric: acfg.default_metric,
                                prefix_len: Some(0),
                                external_type: None,
                            });
                        } else if acfg.nssa_default_lsa {
                            push_lsa(OspfLsaEntry {
                                area: Some(area.clone()),
                                lsa_type: OspfLsaType::NssaExternal,
                                lsa_id: Ipv4Addr::UNSPECIFIED,
                                advertising_router: root_cfg.router_id,
                                metric: acfg.default_metric,
                                prefix_len: Some(0),
                                external_type: Some(2),
                            });
                        }
                    }
                    OspfAreaType::Normal => {}
                }
            }

            // 2. Inter-area Type 3 Summary LSAs honoring `area-range` summarization & `restrict`
            for (src_area, src_acfg) in &root_cfg.areas {
                // Collect all active intra-area prefixes in `src_area` (self + intra-area peers)
                let mut src_prefixes: BTreeMap<Ipv4Cidr, u32> = BTreeMap::new();
                for ic in &src_acfg.interfaces {
                    if let Some(iface) = root_dev.interfaces.get(&ic.if_name) {
                        if !iface.is_up()
                            || iface.routing_instance.as_deref() != root_vrf.as_deref()
                        {
                            continue;
                        }
                        for cidr in &iface.ipv4 {
                            let net = cidr.network_cidr();
                            let entry = src_prefixes.entry(net).or_insert(ic.cost);
                            *entry = (*entry).min(ic.cost);
                        }
                    }
                }
                for (dest_node, states) in &by_dest {
                    let (dest_id, dest_vrf) = dest_node;
                    let dest_dev = &topo.devices[dest_id];
                    let dest_cfg = &cfgs[dest_node];
                    let Some(intra_cost) = states
                        .iter()
                        .filter(|(p, _, _)| matches!(p, OspfPathPhase::IntraArea(a) if a == src_area))
                        .map(|(_, c, _)| *c)
                        .min()
                    else {
                        continue;
                    };
                    if let Some(dacfg) = dest_cfg.areas.get(src_area) {
                        for ic in &dacfg.interfaces {
                            if let Some(iface) = dest_dev.interfaces.get(&ic.if_name) {
                                if !iface.is_up()
                                    || iface.routing_instance.as_deref() != dest_vrf.as_deref()
                                {
                                    continue;
                                }
                                let total = intra_cost.saturating_add(ic.cost);
                                for cidr in &iface.ipv4 {
                                    let net = cidr.network_cidr();
                                    let entry = src_prefixes.entry(net).or_insert(total);
                                    *entry = (*entry).min(total);
                                }
                            }
                        }
                    }
                }

                // Partition `src_prefixes` into unsummarized specifics vs active `area-range` aggregates
                let mut unsummarized: Vec<(Ipv4Cidr, u32)> = Vec::new();
                let mut active_ranges: BTreeMap<Ipv4Cidr, (bool, Option<u32>, u32)> =
                    BTreeMap::new();
                for (net, cost) in src_prefixes {
                    let matching_ranges: Vec<&OspfAreaRange> = src_acfg
                        .ranges
                        .iter()
                        .filter(|ar| {
                            ar.prefix.contains(net.addr) && net.prefix_len >= ar.prefix.prefix_len
                        })
                        .collect();
                    if matching_ranges.is_empty() {
                        unsummarized.push((net, cost));
                    } else {
                        for ar in matching_ranges {
                            let entry = active_ranges
                                .entry(ar.prefix)
                                .or_insert((ar.restrict, ar.override_metric, 0));
                            entry.2 = entry.2.max(cost);
                        }
                    }
                }

                for (dst_area, dst_acfg) in &root_cfg.areas {
                    if src_area == dst_area || dst_acfg.no_summaries {
                        continue;
                    }
                    for &(net, cost) in &unsummarized {
                        push_lsa(OspfLsaEntry {
                            area: Some(dst_area.clone()),
                            lsa_type: OspfLsaType::Summary,
                            lsa_id: net.addr,
                            advertising_router: root_cfg.router_id,
                            metric: cost,
                            prefix_len: Some(net.prefix_len),
                            external_type: None,
                        });
                    }
                    for (&range_pfx, &(restrict, override_metric, max_cost)) in &active_ranges {
                        if restrict {
                            continue;
                        }
                        push_lsa(OspfLsaEntry {
                            area: Some(dst_area.clone()),
                            lsa_type: OspfLsaType::Summary,
                            lsa_id: range_pfx.addr,
                            advertising_router: root_cfg.router_id,
                            metric: override_metric.unwrap_or(max_cost),
                            prefix_len: Some(range_pfx.prefix_len),
                            external_type: None,
                        });
                    }
                }
            }
        }

        // Self-originated External (Type 5 / NSSA Type 7) LSAs when `root` is an ASBR
        if !root_cfg.export_policies.is_empty() && !is_pure_stub_router(root_cfg) {
            type OspfSelfExportCandV4 = (
                Ipv4Cidr,
                RoutingProtocol,
                Option<String>,
                Vec<u32>,
                Vec<String>,
            );
            let mut self_candidates: Vec<OspfSelfExportCandV4> = Vec::new();
            let self_statics: &[StaticRoute] = if let Some(vname) = root_vrf.as_deref() {
                root_dev
                    .routing_instances
                    .get(vname)
                    .map(|ri| ri.static_routes.as_slice())
                    .unwrap_or(&[])
            } else {
                root_dev.static_routes.as_slice()
            };
            for sr in self_statics {
                let (RouteNextHop::Ip(_)
                | RouteNextHop::Interface(_)
                | RouteNextHop::Discard
                | RouteNextHop::Reject) = sr.next_hop
                else {
                    continue;
                };
                if !is_static_route_active_v4(root_dev, root_vrf.as_deref(), sr) {
                    continue;
                }
                self_candidates.push((
                    sr.prefix,
                    RoutingProtocol::Static,
                    None,
                    Vec::new(),
                    Vec::new(),
                ));
            }
            for (ifn, iface) in &root_dev.interfaces {
                if !iface.is_up() || iface.routing_instance.as_deref() != root_vrf.as_deref() {
                    continue;
                }
                for cidr in &iface.ipv4 {
                    self_candidates.push((
                        cidr.network_cidr(),
                        RoutingProtocol::Direct,
                        Some(ifn.clone()),
                        Vec::new(),
                        Vec::new(),
                    ));
                }
            }
            for dr in &root_dev.dynamic_routes {
                if dr.vrf.as_deref() == root_vrf.as_deref()
                    && !matches!(dr.protocol, RoutingProtocol::Ospf | RoutingProtocol::Ldp)
                {
                    let policy_proto = if dr.protocol == RoutingProtocol::L3Vpn {
                        RoutingProtocol::Bgp
                    } else {
                        dr.protocol
                    };
                    let comms = if matches!(
                        dr.protocol,
                        RoutingProtocol::Aggregate | RoutingProtocol::Generate
                    ) {
                        root_dev
                            .aggregate_communities
                            .get(&(root_vrf.clone(), dr.prefix.to_string()))
                            .cloned()
                            .unwrap_or_default()
                    } else {
                        Vec::new()
                    };
                    self_candidates.push((
                        dr.prefix,
                        policy_proto,
                        Some(dr.egress_if.clone()),
                        dr.as_path.clone(),
                        comms,
                    ));
                }
            }
            let self_pol_opts = effective_policy_options(root_dev);
            for (prefix, proto, src_if, as_path, communities) in self_candidates {
                let mut accepted = false;
                let mut pol_metric: Option<u32> = None;
                let mut external_type: Option<u8> = None;
                for pol in &root_cfg.export_policies {
                    let ev = evaluate_export_policy_with_context(
                        &self_pol_opts,
                        pol,
                        prefix,
                        &PolicyRouteContext {
                            source_proto: Some(proto),
                            source_proto_name: None,
                            source_if: src_if.as_deref(),
                            source_instance: root_vrf.as_deref(),
                            as_path: &as_path,
                            communities: &communities,
                        },
                    );
                    match ev.decision {
                        PolicyEvalDecision::Accept => {
                            if ev.metric.is_some() {
                                pol_metric = ev.metric;
                            }
                            if ev.external_type.is_some() {
                                external_type = ev.external_type;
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
                            if ev.external_type.is_some() {
                                external_type = ev.external_type;
                            }
                        }
                    }
                }
                if accepted {
                    let ext_seed = pol_metric.unwrap_or(0);
                    let ext_kind = if external_type == Some(1) { 1 } else { 2 };
                    if let Some((ref nssa_area, OspfAreaType::Nssa)) = root_special_area {
                        push_lsa(OspfLsaEntry {
                            area: Some(nssa_area.clone()),
                            lsa_type: OspfLsaType::NssaExternal,
                            lsa_id: prefix.addr,
                            advertising_router: root_cfg.router_id,
                            metric: ext_seed,
                            prefix_len: Some(prefix.prefix_len),
                            external_type: Some(ext_kind),
                        });
                    } else if !is_pure_stub_router(root_cfg) {
                        for (aname, acfg) in &root_cfg.areas {
                            if acfg.area_type == OspfAreaType::Nssa {
                                push_lsa(OspfLsaEntry {
                                    area: Some(aname.clone()),
                                    lsa_type: OspfLsaType::NssaExternal,
                                    lsa_id: prefix.addr,
                                    advertising_router: root_cfg.router_id,
                                    metric: ext_seed,
                                    prefix_len: Some(prefix.prefix_len),
                                    external_type: Some(ext_kind),
                                });
                            }
                        }
                        push_lsa(OspfLsaEntry {
                            area: None,
                            lsa_type: OspfLsaType::External,
                            lsa_id: prefix.addr,
                            advertising_router: root_cfg.router_id,
                            metric: ext_seed,
                            prefix_len: Some(prefix.prefix_len),
                            external_type: Some(ext_kind),
                        });
                    }
                }
            }
        }

        routes_by_node.insert(root.clone(), routes);
        lsdb_by_node.insert(root.clone(), lsdb);
    }

    OspfSolved {
        cfgs,
        neigh_map,
        iface_states,
        routes_by_node,
        lsdb_by_node,
    }
}

pub fn recompute_ospf(topo: &mut Topology) {
    // Clear only OSPF state so multi-round convergence preserves BGP/IS-IS/RIP/LDP/L3VPN routes.
    for dev in topo.devices.values_mut() {
        dev.dynamic_routes
            .retain(|r| r.protocol != RoutingProtocol::Ospf);
        dev.ospf_neighbors.clear();
    }

    let solved = solve_ospf(topo);
    let _ = solved.cfgs;
    for ((root_id, _), routes) in solved.routes_by_node {
        if let Some(mdev) = topo.devices.get_mut(&root_id) {
            mdev.dynamic_routes
                .extend(routes.into_values().map(|(_, _, _, r)| r));
        }
    }
    for (did, neighs) in solved.neigh_map {
        if let Some(mdev) = topo.devices.get_mut(&did) {
            mdev.ospf_neighbors = neighs;
        }
    }
}

/// Computes the real OSPF Link-State Database (Type 1 Router, Type 2 Network, Type 3 Summary,
/// Type 4 ASBR Summary, Type 5 External, and Type 7 NSSA External LSAs) for `dev_id` in `vrf`
/// (`None` for the master/default routing instance, `Some(name)` for a VRF/virtual-router).
pub fn compute_ospf_lsdb(
    topo: &Topology,
    dev_id: DeviceId,
    vrf: Option<&str>,
) -> Vec<OspfLsaEntry> {
    let solved = solve_ospf(topo);
    solved
        .lsdb_by_node
        .get(&(dev_id, vrf.map(String::from)))
        .cloned()
        .unwrap_or_default()
}

/// Computes the OSPF Link-State Database for `dev_id` across ALL active OSPF instances
/// (`None` for master + `Some(vrf_name)` for each routing-instance running OSPF).
pub fn compute_ospf_lsdb_all_instances(
    topo: &Topology,
    dev_id: DeviceId,
) -> BTreeMap<Option<String>, Vec<OspfLsaEntry>> {
    let solved = solve_ospf(topo);
    solved
        .lsdb_by_node
        .into_iter()
        .filter(|((id, _), _)| *id == dev_id)
        .map(|((_, vrf), entries)| (vrf, entries))
        .collect()
}

/// Computes the exact OSPF route classification (`Intra` / `Inter` / `Ext1` / `Ext2`)
/// for every OSPF route learned by `dev_id`.
pub fn compute_ospf_route_types(
    topo: &Topology,
    dev_id: DeviceId,
    vrf: Option<&str>,
) -> BTreeMap<Ipv4Cidr, OspfRouteType> {
    let solved = solve_ospf(topo);
    solved
        .routes_by_node
        .get(&(dev_id, vrf.map(String::from)))
        .map(|rmap| {
            rmap.iter()
                .map(|(&pfx, (rank, _, _, _))| (pfx, ospf_rank_to_route_type(*rank)))
                .collect()
        })
        .unwrap_or_default()
}

/// Computes real OSPF per-interface states (`DR`, `BDR`, `DROther`, `PtToPt`, `Passive`, `Down`)
/// along with priority, elected DR/BDR Router IDs (`dr_ip`/`bdr_ip`), and neighbor count for
/// `dev_id` in `vrf`.
pub fn compute_ospf_interface_states(
    topo: &Topology,
    dev_id: DeviceId,
    vrf: Option<&str>,
) -> Vec<OspfInterfaceState> {
    let solved = solve_ospf(topo);
    solved
        .iface_states
        .get(&(dev_id, vrf.map(String::from)))
        .cloned()
        .unwrap_or_default()
}

/// Computes real OSPF per-interface states for `dev_id` across ALL active OSPF instances
/// (`None` for master + `Some(vrf_name)` for each routing-instance running OSPF).
pub fn compute_ospf_interface_states_all_instances(
    topo: &Topology,
    dev_id: DeviceId,
) -> BTreeMap<Option<String>, Vec<OspfInterfaceState>> {
    let solved = solve_ospf(topo);
    solved
        .iface_states
        .into_iter()
        .filter(|((id, _), _)| *id == dev_id)
        .map(|((_, vrf), states)| (vrf, states))
        .collect()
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
/// honoring VLAN Access/Trunk/Native isolation, STP/VSTP per-VLAN blocking, L2 LAG bundles, and L3 SVIs.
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
                if is_stp_blocking_for_vlan(sdev, &cand.name, Some(svi_vid)) {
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
    } else if src_if.starts_with("ae") {
        let base = src_if.split('.').next().unwrap_or(src_if);
        let tag = if src_if.contains('.') {
            match sdev.interfaces.get(src_if).map(|i| &i.port_mode) {
                Some(SwitchPortMode::Access { vlan_id }) => Some(*vlan_id),
                _ => None,
            }
        } else {
            None
        };
        for (phys, ae) in &sdev.lag_members {
            if ae == base && sdev.interfaces.get(phys).is_some_and(|i| i.is_up()) {
                if let Some((_, pid, pif)) = topo.peer_of(src_dev, phys) {
                    q.push_back((pid, pif, tag));
                }
            }
        }
    } else if sdev.interfaces.get(src_if).is_some_and(|i| i.is_logical) && src_if.contains('.') {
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
            let Some(vid) = eff_mode.and_then(|m| l2_ingress_vlan(m, tag)) else {
                continue;
            };
            if is_stp_blocking_for_vlan(dev, &ifn, Some(vid)) {
                continue;
            }
            let in_lag = dev.lag_members.get(&ifn).cloned();
            let mut seen_lags = BTreeSet::new();
            for cand in dev.interfaces.values() {
                if cand.is_logical || cand.name == ifn || !cand.is_up() {
                    continue;
                }
                if is_stp_blocking_for_vlan(dev, &cand.name, Some(vid)) {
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
            // L3 endpoint (Router, PC, L3Switch routed port/ae, or tagged sub-interface including aeX.Y)
            let target_if = if let Some(vid) = tag {
                let base_name = dev
                    .lag_members
                    .get(&ifn)
                    .map(String::as_str)
                    .unwrap_or(ifn.as_str());
                let direct_sub = format!("{base_name}.{vid}");
                if dev.interfaces.get(&direct_sub).is_some_and(|i| i.is_up()) {
                    Some(direct_sub)
                } else {
                    let prefix = format!("{base_name}.");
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

/// Canonicalizes an IPv6 CIDR by masking off host bits beyond `prefix_len`.
pub(crate) fn ipv6_network_cidr(c: Ipv6Cidr) -> Ipv6Cidr {
    Ipv6Cidr {
        addr: Ipv6Addr::from(u128::from(c.addr) & c.mask_u128()),
        prefix_len: c.prefix_len,
    }
}

/// Returns true iff `addr` is an IPv6 link-local unicast address (`fe80::/10`).
pub(crate) fn is_ipv6_link_local(addr: Ipv6Addr) -> bool {
    (addr.segments()[0] & 0xffc0) == 0xfe80
}

/// Returns true iff `if_name` on `dev` has `family inet6` enabled (either an explicit IPv6
/// address is configured on the interface, or `family inet6` is active in the Junos config).
pub(crate) fn interface_has_ipv6_active(dev: &Device, if_name: &str) -> bool {
    if dev
        .interfaces
        .get(if_name)
        .is_some_and(|i| !i.ipv6.is_empty())
    {
        return true;
    }
    expanded_active(dev).is_some_and(|active| interface_has_family(&active, if_name, "inet6"))
}

/// Returns the effective IPv6 link-local address (`fe80::...`) for an up, IPv6-enabled
/// interface on `dev`: prefers an explicitly configured `fe80::` address, otherwise
/// auto-derives the RFC 4291 EUI-64 link-local address from the interface MAC.
pub(crate) fn effective_link_local_ipv6(dev: &Device, if_name: &str) -> Option<Ipv6Addr> {
    let iface = dev.interfaces.get(if_name)?;
    if !iface.is_up() || !interface_has_ipv6_active(dev, if_name) {
        return None;
    }
    if let Some(ll) = iface
        .ipv6
        .iter()
        .find(|c| is_ipv6_link_local(c.addr))
        .map(|c| c.addr)
    {
        return Some(ll);
    }
    Some(iface.mac.link_local_ipv6().addr)
}

/// Parses VRF IPv6 static routes from an expanded active `ConfigNode` for `vrf_name`,
/// supporting `next-hop`, `qualified-next-hop` (with inherited preference & `resolve`),
/// `next-table`, `discard`, and `reject`.
pub(crate) fn parse_vrf_static_routes_v6_from_node(
    active: &ConfigNode,
    vrf_name: &str,
) -> Vec<StaticRouteV6> {
    let mut out = Vec::new();
    let rib_name = format!("{vrf_name}.inet6.0");
    let paths: [Vec<String>; 2] = [
        vec![
            "routing-instances".into(),
            vrf_name.into(),
            "routing-options".into(),
            "rib".into(),
            rib_name,
            "static".into(),
            "route".into(),
        ],
        vec![
            "routing-instances".into(),
            vrf_name.into(),
            "routing-options".into(),
            "static".into(),
            "route".into(),
        ],
    ];
    for p in &paths {
        let Some(snode) = active.get_path(p).filter(|n| n.active) else {
            continue;
        };
        for (pfx_str, rnode) in snode.ordered_children() {
            if !rnode.active {
                continue;
            }
            let Ok(prefix) = pfx_str.parse::<Ipv6Cidr>() else {
                continue;
            };
            let net_pfx = ipv6_network_cidr(prefix);
            let pref = rnode
                .children
                .get("preference")
                .filter(|n| n.active)
                .and_then(first_active_key)
                .and_then(|s| s.parse::<u32>().ok())
                .unwrap_or(5);
            let route_resolve = rnode.children.get("resolve").is_some_and(|n| n.active);
            if rnode.children.get("discard").is_some_and(|n| n.active) {
                out.push(StaticRouteV6 {
                    prefix: net_pfx,
                    next_hop: RouteNextHopV6::Discard,
                    preference: pref,
                    resolve: false,
                });
            }
            if rnode.children.get("reject").is_some_and(|n| n.active) {
                out.push(StaticRouteV6 {
                    prefix: net_pfx,
                    next_hop: RouteNextHopV6::Reject,
                    preference: pref,
                    resolve: false,
                });
            }
            if let Some(nt_node) = rnode.children.get("next-table").filter(|n| n.active) {
                if let Some(tname) = first_active_key(nt_node) {
                    out.push(StaticRouteV6 {
                        prefix: net_pfx,
                        next_hop: RouteNextHopV6::NextTable(tname.clone()),
                        preference: pref,
                        resolve: false,
                    });
                }
            }
            if let Some(nh_node) = rnode.children.get("next-hop").filter(|n| n.active) {
                for (nh_str, c) in nh_node.ordered_children() {
                    if !c.active {
                        continue;
                    }
                    if let Ok(ip) = nh_str.parse::<Ipv6Addr>() {
                        let nh_resolve =
                            route_resolve || c.children.get("resolve").is_some_and(|n| n.active);
                        out.push(StaticRouteV6 {
                            prefix: net_pfx,
                            next_hop: RouteNextHopV6::Ip(ip),
                            preference: pref,
                            resolve: nh_resolve,
                        });
                    }
                }
            }
            if let Some(qnh_node) = rnode
                .children
                .get("qualified-next-hop")
                .filter(|n| n.active)
            {
                for (nh_str, qnode) in qnh_node.ordered_children() {
                    if !qnode.active {
                        continue;
                    }
                    if let Ok(ip) = nh_str.parse::<Ipv6Addr>() {
                        let qpref = qnode
                            .children
                            .get("preference")
                            .filter(|n| n.active)
                            .and_then(first_active_key)
                            .and_then(|s| s.parse::<u32>().ok())
                            .unwrap_or(pref);
                        let qresolve = route_resolve
                            || qnode.children.get("resolve").is_some_and(|n| n.active);
                        out.push(StaticRouteV6 {
                            prefix: net_pfx,
                            next_hop: RouteNextHopV6::Ip(ip),
                            preference: qpref,
                            resolve: qresolve,
                        });
                    }
                }
            }
        }
    }
    out
}

/// Parses IPv6 static routes for `dev` in `vrf` (`None` -> global `dev.static_routes_v6`,
/// `Some(ri)` -> `[edit routing-instances <ri> routing-options [rib <ri>.inet6.0] static route]`).
pub(crate) fn static_routes_v6_in_vrf(dev: &Device, vrf: Option<&str>) -> Vec<StaticRouteV6> {
    let Some(vrf_name) = vrf else {
        return dev.static_routes_v6.clone();
    };
    let Some(active) = expanded_active(dev) else {
        return Vec::new();
    };
    parse_vrf_static_routes_v6_from_node(&active, vrf_name)
}

/// Discovers IPv6 L3 peers reachable across a point-to-point link OR across up L2 switches,
/// honoring VLAN Access/Trunk/Native isolation, STP/VSTP per-VLAN blocking, L2 LAG bundles,
/// and L3 SVIs. Returns `(peer_device_id, peer_interface, peer_link_local_ipv6)` for every
/// up peer interface with `family inet6` enabled.
pub fn discover_l2_peers_v6(
    topo: &Topology,
    src_dev: DeviceId,
    src_if: &str,
) -> Vec<(DeviceId, String, Ipv6Addr)> {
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
                if is_stp_blocking_for_vlan(sdev, &cand.name, Some(svi_vid)) {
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
    } else if src_if.starts_with("ae") {
        let base = src_if.split('.').next().unwrap_or(src_if);
        let tag = if src_if.contains('.') {
            match sdev.interfaces.get(src_if).map(|i| &i.port_mode) {
                Some(SwitchPortMode::Access { vlan_id }) => Some(*vlan_id),
                _ => None,
            }
        } else {
            None
        };
        for (phys, ae) in &sdev.lag_members {
            if ae == base && sdev.interfaces.get(phys).is_some_and(|i| i.is_up()) {
                if let Some((_, pid, pif)) = topo.peer_of(src_dev, phys) {
                    q.push_back((pid, pif, tag));
                }
            }
        }
    } else if sdev.interfaces.get(src_if).is_some_and(|i| i.is_logical) && src_if.contains('.') {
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
            let Some(vid) = eff_mode.and_then(|m| l2_ingress_vlan(m, tag)) else {
                continue;
            };
            if is_stp_blocking_for_vlan(dev, &ifn, Some(vid)) {
                continue;
            }
            let in_lag = dev.lag_members.get(&ifn).cloned();
            let mut seen_lags = BTreeSet::new();
            for cand in dev.interfaces.values() {
                if cand.is_logical || cand.name == ifn || !cand.is_up() {
                    continue;
                }
                if is_stp_blocking_for_vlan(dev, &cand.name, Some(vid)) {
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
                i.is_logical
                    && (i.name.starts_with("irb.") || i.name.starts_with("vlan."))
                    && i.is_up()
            }) {
                if dev.svi_vlan_id(&svi.name) == Some(vid) {
                    if let Some(ll) = effective_link_local_ipv6(dev, &svi.name) {
                        if seen_peers.insert((did, svi.name.clone())) {
                            out.push((did, svi.name.clone(), ll));
                        }
                    }
                }
            }
        } else {
            let target_if = if let Some(vid) = tag {
                let base_name = dev
                    .lag_members
                    .get(&ifn)
                    .map(String::as_str)
                    .unwrap_or(ifn.as_str());
                let direct_sub = format!("{base_name}.{vid}");
                if dev.interfaces.get(&direct_sub).is_some_and(|i| i.is_up()) {
                    Some(direct_sub)
                } else {
                    let prefix = format!("{base_name}.");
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
                if let Some(ll) = effective_link_local_ipv6(dev, &matched_if) {
                    if seen_peers.insert((did, matched_if.clone())) {
                        out.push((did, matched_if, ll));
                    }
                }
            }
        }
    }
    out
}

// ============================================================================
// OSPFv3 (RFC 5340 — IPv6 dynamic routing over link-local adjacencies)
// ============================================================================

#[derive(Clone)]
struct Ospf3AreaRange {
    prefix: Ipv6Cidr,
    restrict: bool,
    override_metric: Option<u32>,
}

#[derive(Clone)]
struct Ospf3IfaceCfg {
    if_name: String,
    passive: bool,
    cost: u32,
    hello_interval: u32,
    dead_interval: u32,
    mtu_ignore: bool,
    priority: u8,
    is_p2p: bool,
}

#[derive(Clone)]
struct Ospf3AreaCfg {
    area_type: OspfAreaType,
    no_summaries: bool,
    default_metric: u32,
    nssa_default_lsa: bool,
    ranges: Vec<Ospf3AreaRange>,
    interfaces: Vec<Ospf3IfaceCfg>,
}

struct Ospf3DeviceCfg {
    router_id: Ipv4Addr,
    areas: BTreeMap<String, Ospf3AreaCfg>,
    export_policies: Vec<String>,
    preference: u32,
    external_preference: u32,
}

fn parse_ospf_bandwidth_bps(raw: &str) -> Option<u64> {
    let low = raw.trim().to_ascii_lowercase();
    if let Some(num) = low.strip_suffix('g') {
        num.parse::<u64>()
            .ok()
            .map(|v| v.saturating_mul(1_000_000_000))
    } else if let Some(num) = low.strip_suffix('m') {
        num.parse::<u64>().ok().map(|v| v.saturating_mul(1_000_000))
    } else if let Some(num) = low.strip_suffix('k') {
        num.parse::<u64>().ok().map(|v| v.saturating_mul(1_000))
    } else {
        low.parse::<u64>().ok()
    }
}

fn ospf_default_if_cost(if_name: &str, ref_bw_bps: u64) -> u32 {
    if is_loopback_if(if_name) {
        return 0;
    }
    let if_bw_bps: u64 = if if_name.starts_with("et-") {
        100_000_000_000
    } else if if_name.starts_with("xe-") {
        10_000_000_000
    } else if if_name.starts_with("fe-") {
        100_000_000
    } else {
        // ge-*, ae*, irb.*, st0.*, etc. default to 1 Gbps
        1_000_000_000
    };
    (ref_bw_bps / if_bw_bps).clamp(1, u32::MAX as u64) as u32
}

fn ipv6_prefix_lsa_id(net: Ipv6Cidr) -> Ipv4Addr {
    if net.prefix_len == 0 && net.addr.is_unspecified() {
        return Ipv4Addr::UNSPECIFIED;
    }
    let mut h: u32 = 0x811c_9dc5;
    for b in net.addr.octets() {
        h ^= b as u32;
        h = h.wrapping_mul(0x0100_0193);
    }
    h ^= net.prefix_len as u32;
    h = h.wrapping_mul(0x0100_0193);
    if h == 0 {
        Ipv4Addr::new(0, 0, 0, 1)
    } else {
        Ipv4Addr::from(h)
    }
}

fn parse_ospf3_cfg(dev: &Device, vrf: Option<&str>) -> Option<Ospf3DeviceCfg> {
    let active = expanded_active(dev)?;
    let scope_node = if let Some(vrf_name) = vrf {
        active
            .get_path(&["routing-instances".into(), vrf_name.into()])
            .filter(|n| n.active)?
    } else {
        active.as_ref()
    };

    let ospf3_node = scope_node
        .get_path(&["protocols".into(), "ospf3".into()])
        .filter(|n| n.active)?;
    if ospf3_node.children.get("disable").is_some_and(|n| n.active) {
        return None;
    }

    let router_id = scope_node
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
            let rid = Ipv4Addr::new(
                ((raw >> 24) & 0xff) as u8,
                ((raw >> 16) & 0xff) as u8,
                ((raw >> 8) & 0xff) as u8,
                (raw & 0xff) as u8,
            );
            if rid.is_unspecified() {
                Ipv4Addr::new(0, 0, 0, 1)
            } else {
                rid
            }
        });

    let mut export_policies = Vec::new();
    if let Some(exp) = ospf3_node.children.get("export").filter(|n| n.active) {
        for (pol, c) in exp.ordered_children() {
            if c.active {
                export_policies.push(pol.clone());
            }
        }
    }
    let ref_bw_bps = ospf3_node
        .children
        .get("reference-bandwidth")
        .filter(|n| n.active)
        .and_then(first_active_key)
        .and_then(|s| parse_ospf_bandwidth_bps(s))
        .unwrap_or(100_000_000);
    let preference = ospf3_node
        .children
        .get("preference")
        .filter(|n| n.active)
        .and_then(first_active_key)
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(10);
    let external_preference = ospf3_node
        .children
        .get("external-preference")
        .filter(|n| n.active)
        .and_then(first_active_key)
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(150);

    let mut areas: BTreeMap<String, Ospf3AreaCfg> = BTreeMap::new();
    if let Some(area_root) = ospf3_node.children.get("area").filter(|n| n.active) {
        for (raw_area_id, anode) in &area_root.children {
            if !anode.active {
                continue;
            }
            let canon_area = canonicalize_ospf_area(raw_area_id);
            let mut area_type = OspfAreaType::Normal;
            let mut no_summaries = false;
            let mut default_metric = 1u32;
            let mut nssa_default_lsa = false;

            if !is_backbone_area(&canon_area) {
                if let Some(stub) = anode.children.get("stub").filter(|n| n.active) {
                    area_type = OspfAreaType::Stub;
                    no_summaries = stub.children.get("no-summaries").is_some_and(|n| n.active);
                    if let Some(dm) = stub
                        .children
                        .get("default-metric")
                        .filter(|n| n.active)
                        .and_then(first_active_key)
                        .and_then(|s| s.parse::<u32>().ok())
                    {
                        default_metric = dm;
                    }
                } else if let Some(nssa) = anode.children.get("nssa").filter(|n| n.active) {
                    area_type = OspfAreaType::Nssa;
                    no_summaries = nssa.children.get("no-summaries").is_some_and(|n| n.active);
                    if let Some(dlsa) = nssa.children.get("default-lsa").filter(|n| n.active) {
                        nssa_default_lsa = true;
                        if let Some(dm) = dlsa
                            .children
                            .get("default-metric")
                            .filter(|n| n.active)
                            .and_then(first_active_key)
                            .and_then(|s| s.parse::<u32>().ok())
                        {
                            default_metric = dm;
                        }
                    } else if let Some(dm) = nssa
                        .children
                        .get("default-metric")
                        .filter(|n| n.active)
                        .and_then(first_active_key)
                        .and_then(|s| s.parse::<u32>().ok())
                    {
                        default_metric = dm;
                    }
                }
            }

            let mut ranges = Vec::new();
            if let Some(ar_root) = anode.children.get("area-range").filter(|n| n.active) {
                for (pfx_s, rnode) in &ar_root.children {
                    if !rnode.active {
                        continue;
                    }
                    if let Ok(cidr) = pfx_s.parse::<Ipv6Cidr>() {
                        let restrict = rnode.children.get("restrict").is_some_and(|n| n.active);
                        let override_metric = rnode
                            .children
                            .get("override-metric")
                            .filter(|n| n.active)
                            .and_then(first_active_key)
                            .and_then(|s| s.parse::<u32>().ok());
                        ranges.push(Ospf3AreaRange {
                            prefix: ipv6_network_cidr(cidr),
                            restrict,
                            override_metric,
                        });
                    }
                }
            }

            type Ospf3IfEntry = (bool, Option<u32>, u32, u32, bool, u8, bool);
            let mut explicit_ifs: BTreeMap<String, Ospf3IfEntry> = BTreeMap::new();
            let mut disabled_ifs: BTreeSet<String> = BTreeSet::new();
            let mut all_cfg: Option<Ospf3IfEntry> = None;

            if let Some(if_root) = anode.children.get("interface").filter(|n| n.active) {
                for (if_name, inode) in &if_root.children {
                    if !inode.active {
                        continue;
                    }
                    if inode.children.get("disable").is_some_and(|n| n.active) {
                        if if_name != "all" {
                            disabled_ifs.insert(
                                crate::protocols::security::normalize_protocol_if_name(if_name),
                            );
                        }
                        continue;
                    }
                    let passive = inode.children.get("passive").is_some_and(|n| n.active);
                    let cost_opt = inode
                        .children
                        .get("metric")
                        .filter(|n| n.active)
                        .and_then(first_active_key)
                        .and_then(|s| s.parse::<u32>().ok());
                    let hello = inode
                        .children
                        .get("hello-interval")
                        .filter(|n| n.active)
                        .and_then(first_active_key)
                        .and_then(|s| s.parse::<u32>().ok())
                        .unwrap_or(10);
                    let dead = inode
                        .children
                        .get("dead-interval")
                        .filter(|n| n.active)
                        .and_then(first_active_key)
                        .and_then(|s| s.parse::<u32>().ok())
                        .unwrap_or(40);
                    let mtu_ignore = inode.children.get("mtu-ignore").is_some_and(|n| n.active);
                    let priority = inode
                        .children
                        .get("priority")
                        .filter(|n| n.active)
                        .and_then(first_active_key)
                        .and_then(|s| s.parse::<u8>().ok())
                        .unwrap_or(128);
                    let is_p2p = inode
                        .children
                        .get("interface-type")
                        .filter(|n| n.active)
                        .and_then(first_active_key)
                        .is_some_and(|s| {
                            s.eq_ignore_ascii_case("p2p")
                                || s.eq_ignore_ascii_case("point-to-point")
                        });
                    let entry = (passive, cost_opt, hello, dead, mtu_ignore, priority, is_p2p);
                    if if_name == "all" {
                        all_cfg = Some(entry);
                    } else {
                        let phys = crate::protocols::security::normalize_protocol_if_name(if_name);
                        explicit_ifs.insert(phys, entry);
                    }
                }
            }

            let mut ifs: Vec<Ospf3IfaceCfg> = explicit_ifs
                .iter()
                .map(
                    |(phys, (passive, cost_opt, hello, dead, mtu_ignore, priority, is_p2p))| {
                        let default_cost = ospf_default_if_cost(phys, ref_bw_bps);
                        Ospf3IfaceCfg {
                            if_name: phys.clone(),
                            passive: *passive,
                            cost: cost_opt.unwrap_or(default_cost),
                            hello_interval: *hello,
                            dead_interval: *dead,
                            mtu_ignore: *mtu_ignore,
                            priority: *priority,
                            is_p2p: *is_p2p || phys.starts_with("st0"),
                        }
                    },
                )
                .collect();

            if let Some((
                all_passive,
                all_cost,
                all_hello,
                all_dead,
                all_mtu_ignore,
                all_priority,
                all_p2p,
            )) = all_cfg
            {
                let mut seen: BTreeSet<String> = explicit_ifs.keys().cloned().collect();
                for (ifn, iface) in &dev.interfaces {
                    if iface.routing_instance.as_deref() != vrf
                        || !interface_has_ipv6_active(dev, ifn)
                    {
                        continue;
                    }
                    let phys = crate::protocols::security::normalize_protocol_if_name(ifn);
                    if !disabled_ifs.contains(&phys) && seen.insert(phys.clone()) {
                        let default_cost = ospf_default_if_cost(&phys, ref_bw_bps);
                        let p2p = all_p2p || phys.starts_with("st0");
                        ifs.push(Ospf3IfaceCfg {
                            if_name: phys,
                            passive: all_passive,
                            cost: all_cost.unwrap_or(default_cost),
                            hello_interval: all_hello,
                            dead_interval: all_dead,
                            mtu_ignore: all_mtu_ignore,
                            priority: all_priority,
                            is_p2p: p2p,
                        });
                    }
                }
            }

            if let Some(existing) = areas.get_mut(&canon_area) {
                if area_type != OspfAreaType::Normal {
                    existing.area_type = area_type;
                    existing.no_summaries |= no_summaries;
                    existing.default_metric = default_metric;
                    existing.nssa_default_lsa |= nssa_default_lsa;
                }
                existing.ranges.extend(ranges);
                for ic in ifs {
                    if !existing
                        .interfaces
                        .iter()
                        .any(|e| e.if_name == ic.if_name)
                    {
                        existing.interfaces.push(ic);
                    }
                }
            } else {
                areas.insert(
                    canon_area,
                    Ospf3AreaCfg {
                        area_type,
                        no_summaries,
                        default_metric,
                        nssa_default_lsa,
                        ranges,
                        interfaces: ifs,
                    },
                );
            }
        }
    }
    if areas.is_empty() {
        return None;
    }
    Some(Ospf3DeviceCfg {
        router_id,
        areas,
        export_policies,
        preference,
        external_preference,
    })
}

type Ospf3Edge = (String, OspfNode, Ipv6Addr, String, u32);
type Ospf3RouteMap = BTreeMap<Ipv6Cidr, (OspfRouteRank, u32, u32, DynamicRouteV6)>;

fn is_pure_stub_router_v3(cfg: &Ospf3DeviceCfg) -> bool {
    !cfg.areas.is_empty()
        && cfg
            .areas
            .values()
            .all(|a| a.area_type == OspfAreaType::Stub)
}

fn is_pure_nssa_router_v3(cfg: &Ospf3DeviceCfg) -> bool {
    !cfg.areas.is_empty()
        && cfg
            .areas
            .values()
            .all(|a| a.area_type == OspfAreaType::Nssa)
}

fn device_has_active_backbone_v3(dev: &Device, cfg: &Ospf3DeviceCfg, vrf: Option<&str>) -> bool {
    cfg.areas.iter().any(|(area, acfg)| {
        is_backbone_area(area)
            && acfg.interfaces.iter().any(|ic| {
                dev.interfaces.get(&ic.if_name).is_some_and(|i| {
                    i.is_up()
                        && i.routing_instance.as_deref() == vrf
                        && interface_has_ipv6_active(dev, &ic.if_name)
                })
            })
    })
}

struct Ospf3RouteInsert<'a> {
    net: Ipv6Cidr,
    rank: OspfRouteRank,
    preference: u32,
    metric: u32,
    tiebreak_cost: u32,
    vrf: Option<&'a str>,
    hops: &'a [(String, Ipv6Addr)],
}

fn insert_or_merge_ospf3_route(routes: &mut Ospf3RouteMap, spec: Ospf3RouteInsert<'_>) {
    let Ospf3RouteInsert {
        net,
        rank,
        preference,
        metric,
        tiebreak_cost,
        vrf,
        hops,
    } = spec;
    let Some((first_if, first_nh)) = hops.first() else {
        return;
    };
    let cand_key = (rank, metric, tiebreak_cost);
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
                (
                    rank,
                    metric,
                    tiebreak_cost,
                    DynamicRouteV6 {
                        protocol: RoutingProtocol::Ospf,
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
                ),
            );
        }
        Some(cur) => {
            let cur_key = (cur.0, cur.1, cur.2);
            if cand_key < cur_key {
                let mut extra = Vec::new();
                for (eif, enh) in hops.iter().skip(1) {
                    let pair = (*enh, eif.clone());
                    if pair != (*first_nh, first_if.clone()) && !extra.contains(&pair) {
                        extra.push(pair);
                    }
                }
                *cur = (
                    rank,
                    metric,
                    tiebreak_cost,
                    DynamicRouteV6 {
                        protocol: RoutingProtocol::Ospf,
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
            } else if cand_key == cur_key {
                for (eif, enh) in hops {
                    let pair = (*enh, eif.clone());
                    if pair != (cur.3.next_hop_ip, cur.3.egress_if.clone())
                        && !cur.3.ecmp_next_hops.contains(&pair)
                    {
                        cur.3.ecmp_next_hops.push(pair);
                    }
                }
            }
        }
    }
}

struct Ospf3Solved {
    neigh_map: BTreeMap<DeviceId, Vec<Ospf3Neighbor>>,
    iface_states: BTreeMap<OspfNode, Vec<OspfInterfaceState>>,
    routes_by_node: BTreeMap<OspfNode, Ospf3RouteMap>,
    lsdb_by_node: BTreeMap<OspfNode, Vec<OspfLsaEntry>>,
}

fn solve_ospf3(topo: &Topology) -> Ospf3Solved {
    let mut cfgs: BTreeMap<OspfNode, Ospf3DeviceCfg> = BTreeMap::new();
    for (&id, dev) in &topo.devices {
        if let Some(c) = parse_ospf3_cfg(dev, None) {
            cfgs.insert((id, None), c);
        }
        for vrf_name in dev.routing_instances.keys() {
            if let Some(c) = parse_ospf3_cfg(dev, Some(vrf_name)) {
                cfgs.insert((id, Some(vrf_name.clone())), c);
            }
        }
    }

    let mut adj: BTreeMap<OspfNode, Vec<Ospf3Edge>> = BTreeMap::new();
    let mut neigh_map: BTreeMap<DeviceId, Vec<Ospf3Neighbor>> = BTreeMap::new();
    let mut iface_states: BTreeMap<OspfNode, Vec<OspfInterfaceState>> = BTreeMap::new();
    type Ospf3AreaKey = (Option<String>, String);
    type Ospf3NetworkLsaInfo = (Ipv4Addr, OspfNode);
    let mut network_lsas_by_area: BTreeMap<Ospf3AreaKey, BTreeSet<Ospf3NetworkLsaInfo>> =
        BTreeMap::new();

    if cfgs.is_empty() {
        return Ospf3Solved {
            neigh_map,
            iface_states,
            routes_by_node: BTreeMap::new(),
            lsdb_by_node: BTreeMap::new(),
        };
    }

    struct MatchedOspf3Peer {
        vnode: OspfNode,
        peer_ll: Ipv6Addr,
        router_id: Ipv4Addr,
        priority: u8,
    }

    for (unode, ucfg) in &cfgs {
        let (uid, u_vrf) = unode;
        let udev = &topo.devices[uid];
        for (area, uacfg) in &ucfg.areas {
            for uic in &uacfg.interfaces {
                let local_if = &uic.if_name;
                let uiface_opt = udev
                    .interfaces
                    .get(local_if)
                    .filter(|i| i.routing_instance.as_deref() == u_vrf.as_deref());
                let is_up_v6 = uiface_opt.is_some_and(|i| i.is_up())
                    && interface_has_ipv6_active(udev, local_if);
                if !is_up_v6 {
                    iface_states.entry(unode.clone()).or_default().push(
                        OspfInterfaceState {
                            interface: local_if.clone(),
                            area: area.clone(),
                            state: "Down".into(),
                            priority: uic.priority,
                            dr_ip: None,
                            bdr_ip: None,
                            neighbor_count: 0,
                        },
                    );
                    continue;
                }
                if uic.passive {
                    iface_states.entry(unode.clone()).or_default().push(
                        OspfInterfaceState {
                            interface: local_if.clone(),
                            area: area.clone(),
                            state: "Passive".into(),
                            priority: uic.priority,
                            dr_ip: None,
                            bdr_ip: None,
                            neighbor_count: 0,
                        },
                    );
                    continue;
                }
                if !allows_host_inbound_protocol_v6_for_dev(udev, local_if, "ospf3") {
                    iface_states.entry(unode.clone()).or_default().push(
                        OspfInterfaceState {
                            interface: local_if.clone(),
                            area: area.clone(),
                            state: if uic.is_p2p {
                                "PtToPt".into()
                            } else if uic.priority > 0 {
                                "DR".into()
                            } else {
                                "DROther".into()
                            },
                            priority: uic.priority,
                            dr_ip: (!uic.is_p2p && uic.priority > 0).then_some(ucfg.router_id),
                            bdr_ip: None,
                            neighbor_count: 0,
                        },
                    );
                    continue;
                }
                let u_mtu = effective_interface_mtu(udev, local_if);
                let peers = discover_l2_peers_v6(topo, *uid, local_if);
                let mut matched_peers: Vec<MatchedOspf3Peer> = Vec::new();
                for (vid, v_if, peer_ll) in peers {
                    let vdev = &topo.devices[&vid];
                    let Some(viface) = vdev.interfaces.get(&v_if) else {
                        continue;
                    };
                    let v_vrf = viface.routing_instance.clone();
                    let vnode = (vid, v_vrf);
                    let Some(vcfg) = cfgs.get(&vnode) else {
                        continue;
                    };
                    if ucfg.router_id == vcfg.router_id {
                        continue;
                    }
                    if !allows_host_inbound_protocol_v6_for_dev(vdev, &v_if, "ospf3") {
                        continue;
                    }
                    let Some(vacfg) = vcfg.areas.get(area) else {
                        continue;
                    };
                    if uacfg.area_type != vacfg.area_type {
                        continue;
                    }
                    let Some(vic) = vacfg
                        .interfaces
                        .iter()
                        .find(|vic| !vic.passive && vic.if_name == v_if)
                    else {
                        continue;
                    };
                    if vic.hello_interval != uic.hello_interval
                        || vic.dead_interval != uic.dead_interval
                    {
                        continue;
                    }
                    let v_mtu = effective_interface_mtu(vdev, &v_if);
                    if !uic.mtu_ignore && !vic.mtu_ignore && u_mtu != v_mtu {
                        continue;
                    }
                    matched_peers.push(MatchedOspf3Peer {
                        vnode,
                        peer_ll,
                        router_id: vcfg.router_id,
                        priority: vic.priority,
                    });
                }

                if uic.is_p2p {
                    iface_states.entry(unode.clone()).or_default().push(
                        OspfInterfaceState {
                            interface: local_if.clone(),
                            area: area.clone(),
                            state: "PtToPt".into(),
                            priority: uic.priority,
                            dr_ip: None,
                            bdr_ip: None,
                            neighbor_count: matched_peers.len(),
                        },
                    );
                    for mp in matched_peers {
                        adj.entry(unode.clone()).or_default().push((
                            local_if.clone(),
                            mp.vnode,
                            mp.peer_ll,
                            area.clone(),
                            uic.cost,
                        ));
                        neigh_map.entry(*uid).or_default().push(Ospf3Neighbor {
                            interface: local_if.clone(),
                            neighbor_id: mp.router_id,
                            neighbor_link_local: mp.peer_ll,
                            area: area.clone(),
                            state: "Full".into(),
                            priority: mp.priority,
                            dr_ip: None,
                            bdr_ip: None,
                            role: "P2P".into(),
                            local_role: "P2P".into(),
                            vrf: u_vrf.clone(),
                        });
                    }
                } else {
                    let mut participants: Vec<(u8, Ipv4Addr, OspfNode)> = Vec::new();
                    participants.push((uic.priority, ucfg.router_id, unode.clone()));
                    for mp in &matched_peers {
                        if !participants.iter().any(|(_, rid, _)| *rid == mp.router_id) {
                            participants.push((mp.priority, mp.router_id, mp.vnode.clone()));
                        }
                    }
                    let mut eligible: Vec<(u8, Ipv4Addr, OspfNode)> = participants
                        .into_iter()
                        .filter(|(prio, _, _)| *prio > 0)
                        .collect();
                    eligible.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));

                    let dr = eligible.first().cloned();
                    let bdr = eligible.get(1).cloned();
                    let dr_rid = dr.as_ref().map(|p| p.1);
                    let bdr_rid = bdr.as_ref().map(|p| p.1);
                    let dr_node = dr.as_ref().map(|p| p.2.clone());

                    let role_of = |rid: Ipv4Addr| -> &'static str {
                        if dr_rid == Some(rid) {
                            "DR"
                        } else if bdr_rid == Some(rid) {
                            "BDR"
                        } else {
                            "DROther"
                        }
                    };
                    let local_role = role_of(ucfg.router_id);

                    if let (Some(drid), Some(dnode)) = (dr_rid, dr_node) {
                        if !matched_peers.is_empty() {
                            network_lsas_by_area
                                .entry((dnode.1.clone(), area.clone()))
                                .or_default()
                                .insert((drid, dnode));
                        }
                    }

                    iface_states.entry(unode.clone()).or_default().push(
                        OspfInterfaceState {
                            interface: local_if.clone(),
                            area: area.clone(),
                            state: local_role.into(),
                            priority: uic.priority,
                            dr_ip: dr_rid,
                            bdr_ip: bdr_rid,
                            neighbor_count: matched_peers.len(),
                        },
                    );

                    for mp in matched_peers {
                        let neigh_role = role_of(mp.router_id);
                        let state = if local_role == "DR"
                            || local_role == "BDR"
                            || neigh_role == "DR"
                            || neigh_role == "BDR"
                        {
                            "Full"
                        } else {
                            "2Way"
                        };
                        if dr.is_some() {
                            adj.entry(unode.clone()).or_default().push((
                                local_if.clone(),
                                mp.vnode,
                                mp.peer_ll,
                                area.clone(),
                                uic.cost,
                            ));
                        }
                        neigh_map.entry(*uid).or_default().push(Ospf3Neighbor {
                            interface: local_if.clone(),
                            neighbor_id: mp.router_id,
                            neighbor_link_local: mp.peer_ll,
                            area: area.clone(),
                            state: state.into(),
                            priority: mp.priority,
                            dr_ip: dr_rid,
                            bdr_ip: bdr_rid,
                            role: neigh_role.into(),
                            local_role: local_role.into(),
                            vrf: u_vrf.clone(),
                        });
                    }
                }
            }
        }
    }

    let active_abrs: BTreeSet<OspfNode> = cfgs
        .iter()
        .filter(|((id, vrf), cfg)| {
            device_has_active_backbone_v3(&topo.devices[id], cfg, vrf.as_deref())
        })
        .map(|(node, _)| node.clone())
        .collect();

    let mut area_ranges_by_area: BTreeMap<String, Vec<(OspfNode, Ospf3AreaRange)>> =
        BTreeMap::new();
    for abr in &active_abrs {
        if let Some(acfg_dev) = cfgs.get(abr) {
            for (area, acfg) in &acfg_dev.areas {
                for r in &acfg.ranges {
                    area_ranges_by_area
                        .entry(area.clone())
                        .or_default()
                        .push((abr.clone(), r.clone()));
                }
            }
        }
    }

    let mut routes_by_node: BTreeMap<OspfNode, Ospf3RouteMap> = BTreeMap::new();
    let mut lsdb_by_node: BTreeMap<OspfNode, Vec<OspfLsaEntry>> = BTreeMap::new();

    let all_nodes: Vec<OspfNode> = cfgs.keys().cloned().collect();
    for root in &all_nodes {
        let (root_id, root_vrf) = root;
        let root_cfg = &cfgs[root];
        let root_is_abr = active_abrs.contains(root);

        let root_special_area: Option<(String, OspfAreaType)> =
            if !root_is_abr && root_cfg.areas.len() == 1 {
                root_cfg
                    .areas
                    .iter()
                    .next()
                    .filter(|(_, a)| a.area_type != OspfAreaType::Normal)
                    .map(|(aname, a)| (aname.clone(), a.area_type))
            } else {
                None
            };

        type State = (OspfNode, OspfPathPhase);
        let mut dist: BTreeMap<State, u32> = BTreeMap::new();
        let mut first_hops: BTreeMap<State, Vec<(String, Ipv6Addr)>> = BTreeMap::new();
        let mut heap: BinaryHeap<(Reverse<u32>, OspfNode, OspfPathPhase)> = BinaryHeap::new();

        dist.insert((root.clone(), OspfPathPhase::Start), 0);
        heap.push((Reverse(0), root.clone(), OspfPathPhase::Start));

        while let Some((Reverse(d), unode, phase)) = heap.pop() {
            let cur_state = (unode.clone(), phase.clone());
            if d > dist.get(&cur_state).copied().unwrap_or(u32::MAX) {
                continue;
            }
            let u_hops = first_hops.get(&cur_state).cloned().unwrap_or_default();
            if let Some(edges) = adj.get(&unode) {
                for (u_if, vnode, peer_ll, edge_area, cost) in edges {
                    let next_phase = match &phase {
                        OspfPathPhase::Start => Some(OspfPathPhase::IntraArea(edge_area.clone())),
                        OspfPathPhase::IntraArea(a) => {
                            if edge_area == a {
                                Some(OspfPathPhase::IntraArea(a.clone()))
                            } else if is_backbone_area(a) && active_abrs.contains(&unode) {
                                Some(OspfPathPhase::InterDestNonBackbone(edge_area.clone()))
                            } else if is_backbone_area(edge_area) && active_abrs.contains(&unode) {
                                Some(OspfPathPhase::InterViaBackbone)
                            } else if !is_backbone_area(edge_area) && active_abrs.contains(&unode) {
                                Some(OspfPathPhase::InterDestNonBackbone(edge_area.clone()))
                            } else {
                                None
                            }
                        }
                        OspfPathPhase::InterViaBackbone => {
                            if is_backbone_area(edge_area) {
                                Some(OspfPathPhase::InterViaBackbone)
                            } else {
                                Some(OspfPathPhase::InterDestNonBackbone(edge_area.clone()))
                            }
                        }
                        OspfPathPhase::InterDestNonBackbone(b) => {
                            if edge_area == b {
                                Some(OspfPathPhase::InterDestNonBackbone(b.clone()))
                            } else {
                                None
                            }
                        }
                    };
                    let Some(np) = next_phase else {
                        continue;
                    };
                    if let Some((ref spec_area, _)) = root_special_area {
                        if matches!(&phase, OspfPathPhase::IntraArea(a) if a == spec_area)
                            && !matches!(&np, OspfPathPhase::IntraArea(a) if a == spec_area)
                            && cfgs
                                .get(&unode)
                                .and_then(|c| c.areas.get(spec_area))
                                .is_some_and(|a| a.no_summaries)
                        {
                            continue;
                        }
                    }

                    let nd = d.saturating_add(*cost);
                    let next_state = (vnode.clone(), np.clone());
                    let cand_hops: Vec<(String, Ipv6Addr)> = if &unode == root {
                        vec![(u_if.clone(), *peer_ll)]
                    } else {
                        u_hops.clone()
                    };
                    let cur_d = dist.get(&next_state).copied().unwrap_or(u32::MAX);
                    if nd < cur_d {
                        dist.insert(next_state.clone(), nd);
                        first_hops.insert(next_state, cand_hops);
                        heap.push((Reverse(nd), vnode.clone(), np));
                    } else if nd == cur_d {
                        let entry = first_hops.entry(next_state).or_default();
                        for h in cand_hops {
                            if !entry.contains(&h) {
                                entry.push(h);
                            }
                        }
                    }
                }
            }
        }

        let Some(root_dev) = topo.devices.get(root_id) else {
            continue;
        };
        let local_nets: Vec<Ipv6Cidr> = root_dev
            .interfaces
            .values()
            .filter(|i| i.is_up() && i.routing_instance.as_deref() == root_vrf.as_deref())
            .flat_map(|i| {
                i.ipv6
                    .iter()
                    .filter(|c| !is_ipv6_link_local(c.addr))
                    .map(|c| ipv6_network_cidr(*c))
            })
            .collect();

        type DestStateEntryV3 = (OspfPathPhase, u32, Vec<(String, Ipv6Addr)>);
        let mut by_dest: BTreeMap<OspfNode, Vec<DestStateEntryV3>> = BTreeMap::new();
        for ((dest_node, phase), total_cost) in dist {
            if &dest_node == root {
                continue;
            }
            if let Some(hops) = first_hops.get(&(dest_node.clone(), phase.clone())) {
                if !hops.is_empty() {
                    by_dest
                        .entry(dest_node)
                        .or_default()
                        .push((phase, total_cost, hops.clone()));
                }
            }
        }

        let mut routes: Ospf3RouteMap = BTreeMap::new();
        type AreaRangeKeyV3 = (String, Ipv6Cidr, OspfNode);
        type AreaRangeSummaryMetaV3 = (bool, Option<u32>, u32);
        let mut range_contributors: BTreeMap<AreaRangeKeyV3, AreaRangeSummaryMetaV3> =
            BTreeMap::new();

        let mut lsdb: Vec<OspfLsaEntry> = Vec::new();
        let mut lsa_dedup: BTreeSet<(Option<String>, OspfLsaType, Ipv4Addr, Ipv4Addr)> =
            BTreeSet::new();
        let mut push_lsa = |entry: OspfLsaEntry| {
            let key = (
                entry.area.clone(),
                entry.lsa_type,
                entry.lsa_id,
                entry.advertising_router,
            );
            if lsa_dedup.insert(key) {
                lsdb.push(entry);
            }
        };

        for area in root_cfg.areas.keys() {
            push_lsa(OspfLsaEntry {
                area: Some(area.clone()),
                lsa_type: OspfLsaType::Router,
                lsa_id: root_cfg.router_id,
                advertising_router: root_cfg.router_id,
                metric: 0,
                prefix_len: None,
                external_type: None,
            });
            let mut intra_area_nodes: BTreeSet<&OspfNode> = BTreeSet::new();
            intra_area_nodes.insert(root);
            for (dest_node, states) in &by_dest {
                if states
                    .iter()
                    .any(|(p, _, _)| matches!(p, OspfPathPhase::IntraArea(a) if a == area))
                {
                    intra_area_nodes.insert(dest_node);
                }
            }
            let intra_vrfs: BTreeSet<&Option<String>> =
                intra_area_nodes.iter().map(|n| &n.1).collect();
            for vrf_opt in intra_vrfs {
                if let Some(net_lsas) =
                    network_lsas_by_area.get(&(vrf_opt.clone(), area.clone()))
                {
                    for (dr_rid, dr_node) in net_lsas {
                        if intra_area_nodes.contains(dr_node) {
                            push_lsa(OspfLsaEntry {
                                area: Some(area.clone()),
                                lsa_type: OspfLsaType::Network,
                                lsa_id: *dr_rid,
                                advertising_router: *dr_rid,
                                metric: 0,
                                prefix_len: None,
                                external_type: None,
                            });
                        }
                    }
                }
            }
        }

        let mut area_abr_rid: BTreeMap<String, Ipv4Addr> = BTreeMap::new();
        for (dest_node, states) in &by_dest {
            let dcfg = &cfgs[dest_node];
            if active_abrs.contains(dest_node) && dcfg.areas.len() > 1 {
                for (p, _, _) in states {
                    if let OspfPathPhase::IntraArea(a) = p {
                        if dcfg.areas.contains_key(a) {
                            area_abr_rid.entry(a.clone()).or_insert(dcfg.router_id);
                        }
                    }
                }
            }
        }

        for (dest_node, states) in &by_dest {
            let (dest_id, dest_vrf) = dest_node;
            let dest_dev = &topo.devices[dest_id];
            let dest_cfg = &cfgs[dest_node];
            let dest_is_abr = active_abrs.contains(dest_node);

            for (phase, cost, _) in states {
                if let OspfPathPhase::IntraArea(a) = phase {
                    if dest_cfg.areas.contains_key(a) {
                        push_lsa(OspfLsaEntry {
                            area: Some(a.clone()),
                            lsa_type: OspfLsaType::Router,
                            lsa_id: dest_cfg.router_id,
                            advertising_router: dest_cfg.router_id,
                            metric: *cost,
                            prefix_len: None,
                            external_type: None,
                        });
                    }
                }
            }

            // 1. Stub / Totally Stubby / NSSA default ::/0 from reachable ABRs
            if let Some((ref spec_area, spec_type)) = root_special_area {
                if dest_is_abr {
                    if let Some(abr_area_cfg) = dest_cfg.areas.get(spec_area) {
                        let intra_abr = states
                            .iter()
                            .filter(|(p, _, _)| {
                                matches!(p, OspfPathPhase::IntraArea(a) if a == spec_area)
                            })
                            .min_by_key(|(_, c, _)| *c);
                        if let Some((_, abr_cost, abr_hops)) = intra_abr {
                            let default_pfx = Ipv6Cidr {
                                addr: Ipv6Addr::UNSPECIFIED,
                                prefix_len: 0,
                            };
                            match spec_type {
                                OspfAreaType::Stub => {
                                    push_lsa(OspfLsaEntry {
                                        area: Some(spec_area.clone()),
                                        lsa_type: OspfLsaType::Summary,
                                        lsa_id: Ipv4Addr::UNSPECIFIED,
                                        advertising_router: dest_cfg.router_id,
                                        metric: abr_area_cfg.default_metric,
                                        prefix_len: Some(0),
                                        external_type: None,
                                    });
                                    insert_or_merge_ospf3_route(
                                        &mut routes,
                                        Ospf3RouteInsert {
                                            net: default_pfx,
                                            rank: OspfRouteRank::InterArea,
                                            preference: root_cfg.preference,
                                            metric: abr_cost
                                                .saturating_add(abr_area_cfg.default_metric),
                                            tiebreak_cost: 0,
                                            vrf: root_vrf.as_deref(),
                                            hops: abr_hops,
                                        },
                                    );
                                }
                                OspfAreaType::Nssa => {
                                    if abr_area_cfg.no_summaries {
                                        push_lsa(OspfLsaEntry {
                                            area: Some(spec_area.clone()),
                                            lsa_type: OspfLsaType::Summary,
                                            lsa_id: Ipv4Addr::UNSPECIFIED,
                                            advertising_router: dest_cfg.router_id,
                                            metric: abr_area_cfg.default_metric,
                                            prefix_len: Some(0),
                                            external_type: None,
                                        });
                                        insert_or_merge_ospf3_route(
                                            &mut routes,
                                            Ospf3RouteInsert {
                                                net: default_pfx,
                                                rank: OspfRouteRank::InterArea,
                                                preference: root_cfg.preference,
                                                metric: abr_cost
                                                    .saturating_add(abr_area_cfg.default_metric),
                                                tiebreak_cost: 0,
                                                vrf: root_vrf.as_deref(),
                                                hops: abr_hops,
                                            },
                                        );
                                    } else if abr_area_cfg.nssa_default_lsa {
                                        push_lsa(OspfLsaEntry {
                                            area: Some(spec_area.clone()),
                                            lsa_type: OspfLsaType::NssaExternal,
                                            lsa_id: Ipv4Addr::UNSPECIFIED,
                                            advertising_router: dest_cfg.router_id,
                                            metric: abr_area_cfg.default_metric,
                                            prefix_len: Some(0),
                                            external_type: Some(2),
                                        });
                                        insert_or_merge_ospf3_route(
                                            &mut routes,
                                            Ospf3RouteInsert {
                                                net: default_pfx,
                                                rank: OspfRouteRank::ExternalE2,
                                                preference: root_cfg.external_preference,
                                                metric: abr_area_cfg.default_metric,
                                                tiebreak_cost: *abr_cost,
                                                vrf: root_vrf.as_deref(),
                                                hops: abr_hops,
                                            },
                                        );
                                    }
                                }
                                OspfAreaType::Normal => {}
                            }
                        }
                    }
                }
            }

            // 2. Intra-area & Inter-area OSPFv3 interface routes
            for (area, acfg) in &dest_cfg.areas {
                let mut best_rank_cost: Option<(OspfRouteRank, u32)> = None;
                let mut best_hops: Vec<(String, Ipv6Addr)> = Vec::new();
                for (phase, total_cost, hops) in states {
                    let rank_opt = match phase {
                        OspfPathPhase::Start => None,
                        OspfPathPhase::IntraArea(a) => {
                            if area == a {
                                Some(OspfRouteRank::IntraArea)
                            } else if dest_is_abr {
                                let blocked_by_no_sum = root_special_area
                                    .as_ref()
                                    .is_some_and(|(sa, _)| {
                                        sa == a
                                            && dest_cfg
                                                .areas
                                                .get(sa)
                                                .is_some_and(|da| da.no_summaries)
                                    });
                                (!blocked_by_no_sum).then_some(OspfRouteRank::InterArea)
                            } else {
                                None
                            }
                        }
                        OspfPathPhase::InterViaBackbone => {
                            (is_backbone_area(area) || dest_is_abr)
                                .then_some(OspfRouteRank::InterArea)
                        }
                        OspfPathPhase::InterDestNonBackbone(b) => {
                            (area == b).then_some(OspfRouteRank::InterArea)
                        }
                    };
                    let Some(rank) = rank_opt else {
                        continue;
                    };
                    let cand = (rank, *total_cost);
                    match best_rank_cost {
                        None => {
                            best_rank_cost = Some(cand);
                            best_hops = hops.clone();
                        }
                        Some(bc) if cand < bc => {
                            best_rank_cost = Some(cand);
                            best_hops = hops.clone();
                        }
                        Some(bc) if cand == bc => {
                            for h in hops {
                                if !best_hops.contains(h) {
                                    best_hops.push(h.clone());
                                }
                            }
                        }
                        _ => {}
                    }
                }
                let Some((rank, path_cost)) = best_rank_cost else {
                    continue;
                };
                for ic in &acfg.interfaces {
                    let Some(iface) = dest_dev.interfaces.get(&ic.if_name) else {
                        continue;
                    };
                    if !iface.is_up() || iface.routing_instance.as_deref() != dest_vrf.as_deref() {
                        continue;
                    }
                    let metric = path_cost.saturating_add(ic.cost);
                    for cidr in &iface.ipv6 {
                        if is_ipv6_link_local(cidr.addr) {
                            continue;
                        }
                        let net = ipv6_network_cidr(*cidr);
                        if local_nets.contains(&net) {
                            continue;
                        }
                        if rank == OspfRouteRank::InterArea {
                            if let Some(ar_list) = area_ranges_by_area.get(area) {
                                let matching: Vec<_> = ar_list
                                    .iter()
                                    .filter(|(abr_node, ar)| {
                                        (abr_node == root || by_dest.contains_key(abr_node))
                                            && ar.prefix.contains(net.addr)
                                            && net.prefix_len >= ar.prefix.prefix_len
                                    })
                                    .collect();
                                if !matching.is_empty() {
                                    for (abr_node, ar) in matching {
                                        let abr_dist = by_dest
                                            .get(abr_node)
                                            .and_then(|st| st.iter().map(|(_, c, _)| *c).min())
                                            .unwrap_or(0);
                                        let sub_cost = path_cost
                                            .saturating_sub(abr_dist)
                                            .saturating_add(ic.cost);
                                        let entry = range_contributors
                                            .entry((area.clone(), ar.prefix, abr_node.clone()))
                                            .or_insert((ar.restrict, ar.override_metric, 0));
                                        entry.2 = entry.2.max(sub_cost);
                                    }
                                    continue;
                                }
                            }
                            let lsa_area = root_cfg
                                .areas
                                .keys()
                                .find(|a| !dest_cfg.areas.contains_key(*a))
                                .or_else(|| root_cfg.areas.keys().next())
                                .cloned()
                                .unwrap_or_else(|| "0.0.0.0".into());
                            let adv_rtr = if dest_is_abr && dest_cfg.areas.contains_key(&lsa_area) {
                                dest_cfg.router_id
                            } else {
                                area_abr_rid
                                    .get(&lsa_area)
                                    .copied()
                                    .unwrap_or(dest_cfg.router_id)
                            };
                            push_lsa(OspfLsaEntry {
                                area: Some(lsa_area),
                                lsa_type: OspfLsaType::Summary,
                                lsa_id: ipv6_prefix_lsa_id(net),
                                advertising_router: adv_rtr,
                                metric,
                                prefix_len: Some(net.prefix_len),
                                external_type: None,
                            });
                        }
                        insert_or_merge_ospf3_route(
                            &mut routes,
                            Ospf3RouteInsert {
                                net,
                                rank,
                                preference: root_cfg.preference,
                                metric,
                                tiebreak_cost: 0,
                                vrf: root_vrf.as_deref(),
                                hops: &best_hops,
                            },
                        );
                    }
                }
            }

            // 3. OSPFv3 External routes (Type 5 / NSSA Type 7) from `protocols ospf3 export`
            if !dest_cfg.export_policies.is_empty() && !is_pure_stub_router_v3(dest_cfg) {
                let external_allowed = match &root_special_area {
                    None => true,
                    Some((_, OspfAreaType::Stub)) => false,
                    Some((nssa_area, OspfAreaType::Nssa)) => {
                        dest_cfg.areas.contains_key(nssa_area)
                            && states.iter().any(|(p, _, _)| {
                                matches!(p, OspfPathPhase::IntraArea(a) if a == nssa_area)
                            })
                    }
                    Some((_, OspfAreaType::Normal)) => true,
                };
                if !external_allowed {
                    continue;
                }

                let mut asbr_cost: Option<u32> = None;
                let mut asbr_hops: Vec<(String, Ipv6Addr)> = Vec::new();
                for (_, total_cost, hops) in states {
                    match asbr_cost {
                        None => {
                            asbr_cost = Some(*total_cost);
                            asbr_hops = hops.clone();
                        }
                        Some(bc) if *total_cost < bc => {
                            asbr_cost = Some(*total_cost);
                            asbr_hops = hops.clone();
                        }
                        Some(bc) if *total_cost == bc => {
                            for h in hops {
                                if !asbr_hops.contains(h) {
                                    asbr_hops.push(h.clone());
                                }
                            }
                        }
                        _ => {}
                    }
                }
                let Some(total_cost) = asbr_cost else {
                    continue;
                };

                type Ospf3ExportCandV6 = (
                    Ipv6Cidr,
                    RoutingProtocol,
                    Option<String>,
                    Vec<u32>,
                    Vec<String>,
                );
                let mut candidates: Vec<Ospf3ExportCandV6> = Vec::new();
                for sr in static_routes_v6_in_vrf(dest_dev, dest_vrf.as_deref()) {
                    let (RouteNextHopV6::Ip(_)
                    | RouteNextHopV6::Discard
                    | RouteNextHopV6::Reject) = sr.next_hop
                    else {
                        continue;
                    };
                    if !is_static_route_active_v6(dest_dev, dest_vrf.as_deref(), &sr) {
                        continue;
                    }
                    candidates.push((
                        ipv6_network_cidr(sr.prefix),
                        RoutingProtocol::Static,
                        None,
                        Vec::new(),
                        Vec::new(),
                    ));
                }
                for (ifn, iface) in &dest_dev.interfaces {
                    if !iface.is_up() || iface.routing_instance.as_deref() != dest_vrf.as_deref() {
                        continue;
                    }
                    for cidr in &iface.ipv6 {
                        if !is_ipv6_link_local(cidr.addr) {
                            candidates.push((
                                ipv6_network_cidr(*cidr),
                                RoutingProtocol::Direct,
                                Some(ifn.clone()),
                                Vec::new(),
                                Vec::new(),
                            ));
                        }
                    }
                }
                for dr in &dest_dev.dynamic_routes_v6 {
                    if dr.vrf.as_deref() == dest_vrf.as_deref()
                        && !matches!(dr.protocol, RoutingProtocol::Ospf | RoutingProtocol::Ldp)
                    {
                        let policy_proto = if dr.protocol == RoutingProtocol::L3Vpn {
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
                                .get(&(dest_vrf.clone(), dr.prefix.to_string()))
                                .cloned()
                                .unwrap_or_default()
                        } else {
                            Vec::new()
                        };
                        candidates.push((
                            ipv6_network_cidr(dr.prefix),
                            policy_proto,
                            Some(dr.egress_if.clone()),
                            dr.as_path.clone(),
                            comms,
                        ));
                    }
                }

                let dest_pol_opts = effective_policy_options(dest_dev);
                for (prefix, proto, src_if, as_path, communities) in candidates {
                    if local_nets.contains(&prefix) {
                        continue;
                    }
                    let mut accepted = false;
                    let mut pol_metric: Option<u32> = None;
                    let mut external_type: Option<u8> = None;
                    for pol in &dest_cfg.export_policies {
                        let ev = evaluate_export_policy_v6_with_context(
                            &dest_pol_opts,
                            pol,
                            prefix,
                            &PolicyRouteContext {
                                source_proto: Some(proto),
                                source_proto_name: None,
                                source_if: src_if.as_deref(),
                                source_instance: dest_vrf.as_deref(),
                                as_path: &as_path,
                                communities: &communities,
                            },
                        );
                        match ev.decision {
                            PolicyEvalDecision::Accept => {
                                if ev.metric.is_some() {
                                    pol_metric = ev.metric;
                                }
                                if ev.external_type.is_some() {
                                    external_type = ev.external_type;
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
                                if ev.external_type.is_some() {
                                    external_type = ev.external_type;
                                }
                            }
                        }
                    }
                    if accepted {
                        let ext_seed = pol_metric.unwrap_or(0);
                        let is_type1 = external_type == Some(1);
                        let ext_kind = if is_type1 { 1 } else { 2 };
                        let lsa_id = ipv6_prefix_lsa_id(prefix);
                        let shared_nssa_area = root_cfg
                            .areas
                            .iter()
                            .find(|(aname, acfg)| {
                                acfg.area_type == OspfAreaType::Nssa
                                    && dest_cfg.areas.contains_key(*aname)
                                    && states.iter().any(|(p, _, _)| {
                                        matches!(p, OspfPathPhase::IntraArea(a) if a == *aname)
                                    })
                            })
                            .map(|(aname, _)| aname.clone());
                        if let Some(nssa_area) = shared_nssa_area {
                            push_lsa(OspfLsaEntry {
                                area: Some(nssa_area),
                                lsa_type: OspfLsaType::NssaExternal,
                                lsa_id,
                                advertising_router: dest_cfg.router_id,
                                metric: ext_seed,
                                prefix_len: Some(prefix.prefix_len),
                                external_type: Some(ext_kind),
                            });
                            if root_is_abr {
                                let ext_adv = if dest_is_abr {
                                    dest_cfg.router_id
                                } else {
                                    root_cfg.router_id
                                };
                                push_lsa(OspfLsaEntry {
                                    area: None,
                                    lsa_type: OspfLsaType::External,
                                    lsa_id,
                                    advertising_router: ext_adv,
                                    metric: ext_seed,
                                    prefix_len: Some(prefix.prefix_len),
                                    external_type: Some(ext_kind),
                                });
                            }
                        } else if is_pure_nssa_router_v3(dest_cfg) {
                            let translator_abr = active_abrs
                                .iter()
                                .filter(|abr| {
                                    by_dest.contains_key(*abr)
                                        && cfgs.get(*abr).is_some_and(|ac| {
                                            ac.areas.iter().any(|(aname, a)| {
                                                a.area_type == OspfAreaType::Nssa
                                                    && dest_cfg.areas.contains_key(aname)
                                            })
                                        })
                                })
                                .max_by_key(|abr| cfgs[*abr].router_id);
                            let translator_rid = translator_abr
                                .map(|abr| cfgs[abr].router_id)
                                .unwrap_or(dest_cfg.router_id);
                            let translator_in_same_area = translator_abr.is_some_and(|abr| {
                                root_cfg
                                    .areas
                                    .keys()
                                    .any(|a| cfgs[abr].areas.contains_key(a))
                            });
                            if !translator_in_same_area {
                                if let Some(lsa_area) = root_cfg.areas.keys().next() {
                                    let adv_rtr = area_abr_rid
                                        .get(lsa_area)
                                        .copied()
                                        .unwrap_or(translator_rid);
                                    push_lsa(OspfLsaEntry {
                                        area: Some(lsa_area.clone()),
                                        lsa_type: OspfLsaType::AsbrSummary,
                                        lsa_id: translator_rid,
                                        advertising_router: adv_rtr,
                                        metric: total_cost,
                                        prefix_len: None,
                                        external_type: None,
                                    });
                                }
                            }
                            push_lsa(OspfLsaEntry {
                                area: None,
                                lsa_type: OspfLsaType::External,
                                lsa_id,
                                advertising_router: translator_rid,
                                metric: ext_seed,
                                prefix_len: Some(prefix.prefix_len),
                                external_type: Some(ext_kind),
                            });
                        } else {
                            let same_area = root_cfg
                                .areas
                                .keys()
                                .any(|a| dest_cfg.areas.contains_key(a));
                            if !same_area {
                                if let Some(lsa_area) = root_cfg.areas.keys().next() {
                                    let adv_rtr = area_abr_rid
                                        .get(lsa_area)
                                        .copied()
                                        .unwrap_or(dest_cfg.router_id);
                                    push_lsa(OspfLsaEntry {
                                        area: Some(lsa_area.clone()),
                                        lsa_type: OspfLsaType::AsbrSummary,
                                        lsa_id: dest_cfg.router_id,
                                        advertising_router: adv_rtr,
                                        metric: total_cost,
                                        prefix_len: None,
                                        external_type: None,
                                    });
                                }
                            }
                            push_lsa(OspfLsaEntry {
                                area: None,
                                lsa_type: OspfLsaType::External,
                                lsa_id,
                                advertising_router: dest_cfg.router_id,
                                metric: ext_seed,
                                prefix_len: Some(prefix.prefix_len),
                                external_type: Some(ext_kind),
                            });
                        }
                        if is_type1 {
                            insert_or_merge_ospf3_route(
                                &mut routes,
                                Ospf3RouteInsert {
                                    net: prefix,
                                    rank: OspfRouteRank::ExternalE1,
                                    preference: root_cfg.external_preference,
                                    metric: total_cost.saturating_add(ext_seed),
                                    tiebreak_cost: 0,
                                    vrf: root_vrf.as_deref(),
                                    hops: &asbr_hops,
                                },
                            );
                        } else {
                            insert_or_merge_ospf3_route(
                                &mut routes,
                                Ospf3RouteInsert {
                                    net: prefix,
                                    rank: OspfRouteRank::ExternalE2,
                                    preference: root_cfg.external_preference,
                                    metric: ext_seed,
                                    tiebreak_cost: total_cost,
                                    vrf: root_vrf.as_deref(),
                                    hops: &asbr_hops,
                                },
                            );
                        }
                    }
                }
            }
        }

        // Install ABR `area-range` Inter-area summary routes (unless `restrict`)
        for ((_area, range_pfx, abr_node), (restrict, override_metric, max_sub_cost)) in
            range_contributors
        {
            if restrict || local_nets.contains(&range_pfx) || &abr_node == root {
                continue;
            }
            if let Some(abr_states) = by_dest.get(&abr_node) {
                if let Some((_, abr_cost, abr_hops)) = abr_states.iter().min_by_key(|(_, c, _)| *c)
                {
                    let summary_cost =
                        abr_cost.saturating_add(override_metric.unwrap_or(max_sub_cost));
                    let lsa_area = root_cfg
                        .areas
                        .keys()
                        .next()
                        .cloned()
                        .unwrap_or_else(|| "0.0.0.0".into());
                    push_lsa(OspfLsaEntry {
                        area: Some(lsa_area),
                        lsa_type: OspfLsaType::Summary,
                        lsa_id: ipv6_prefix_lsa_id(range_pfx),
                        advertising_router: cfgs[&abr_node].router_id,
                        metric: override_metric.unwrap_or(max_sub_cost),
                        prefix_len: Some(range_pfx.prefix_len),
                        external_type: None,
                    });
                    insert_or_merge_ospf3_route(
                        &mut routes,
                        Ospf3RouteInsert {
                            net: range_pfx,
                            rank: OspfRouteRank::InterArea,
                            preference: root_cfg.preference,
                            metric: summary_cost,
                            tiebreak_cost: 0,
                            vrf: root_vrf.as_deref(),
                            hops: abr_hops,
                        },
                    );
                }
            }
        }

        // Self-originated Summary / Stub-NSSA default LSAs when `root` is an ABR
        if root_is_abr && root_cfg.areas.len() > 1 {
            for (area, acfg) in &root_cfg.areas {
                match acfg.area_type {
                    OspfAreaType::Stub => {
                        push_lsa(OspfLsaEntry {
                            area: Some(area.clone()),
                            lsa_type: OspfLsaType::Summary,
                            lsa_id: Ipv4Addr::UNSPECIFIED,
                            advertising_router: root_cfg.router_id,
                            metric: acfg.default_metric,
                            prefix_len: Some(0),
                            external_type: None,
                        });
                    }
                    OspfAreaType::Nssa => {
                        if acfg.no_summaries {
                            push_lsa(OspfLsaEntry {
                                area: Some(area.clone()),
                                lsa_type: OspfLsaType::Summary,
                                lsa_id: Ipv4Addr::UNSPECIFIED,
                                advertising_router: root_cfg.router_id,
                                metric: acfg.default_metric,
                                prefix_len: Some(0),
                                external_type: None,
                            });
                        } else if acfg.nssa_default_lsa {
                            push_lsa(OspfLsaEntry {
                                area: Some(area.clone()),
                                lsa_type: OspfLsaType::NssaExternal,
                                lsa_id: Ipv4Addr::UNSPECIFIED,
                                advertising_router: root_cfg.router_id,
                                metric: acfg.default_metric,
                                prefix_len: Some(0),
                                external_type: Some(2),
                            });
                        }
                    }
                    OspfAreaType::Normal => {}
                }
            }

            // Inter-area Summary LSAs honoring `area-range` summarization & `restrict`
            for (src_area, src_acfg) in &root_cfg.areas {
                let mut src_prefixes: BTreeMap<Ipv6Cidr, u32> = BTreeMap::new();
                for ic in &src_acfg.interfaces {
                    if let Some(iface) = root_dev.interfaces.get(&ic.if_name) {
                        if !iface.is_up()
                            || iface.routing_instance.as_deref() != root_vrf.as_deref()
                        {
                            continue;
                        }
                        for cidr in &iface.ipv6 {
                            if !is_ipv6_link_local(cidr.addr) {
                                let net = ipv6_network_cidr(*cidr);
                                let entry = src_prefixes.entry(net).or_insert(ic.cost);
                                *entry = (*entry).min(ic.cost);
                            }
                        }
                    }
                }
                for (dest_node, states) in &by_dest {
                    let (dest_id, dest_vrf) = dest_node;
                    let dest_dev = &topo.devices[dest_id];
                    let dest_cfg = &cfgs[dest_node];
                    let Some(intra_cost) = states
                        .iter()
                        .filter(|(p, _, _)| matches!(p, OspfPathPhase::IntraArea(a) if a == src_area))
                        .map(|(_, c, _)| *c)
                        .min()
                    else {
                        continue;
                    };
                    if let Some(dacfg) = dest_cfg.areas.get(src_area) {
                        for ic in &dacfg.interfaces {
                            if let Some(iface) = dest_dev.interfaces.get(&ic.if_name) {
                                if !iface.is_up()
                                    || iface.routing_instance.as_deref() != dest_vrf.as_deref()
                                {
                                    continue;
                                }
                                let total = intra_cost.saturating_add(ic.cost);
                                for cidr in &iface.ipv6 {
                                    if !is_ipv6_link_local(cidr.addr) {
                                        let net = ipv6_network_cidr(*cidr);
                                        let entry = src_prefixes.entry(net).or_insert(total);
                                        *entry = (*entry).min(total);
                                    }
                                }
                            }
                        }
                    }
                }

                let mut unsummarized: Vec<(Ipv6Cidr, u32)> = Vec::new();
                let mut active_ranges: BTreeMap<Ipv6Cidr, (bool, Option<u32>, u32)> =
                    BTreeMap::new();
                for (net, cost) in src_prefixes {
                    let matching_ranges: Vec<&Ospf3AreaRange> = src_acfg
                        .ranges
                        .iter()
                        .filter(|ar| {
                            ar.prefix.contains(net.addr) && net.prefix_len >= ar.prefix.prefix_len
                        })
                        .collect();
                    if matching_ranges.is_empty() {
                        unsummarized.push((net, cost));
                    } else {
                        for ar in matching_ranges {
                            let entry = active_ranges
                                .entry(ar.prefix)
                                .or_insert((ar.restrict, ar.override_metric, 0));
                            entry.2 = entry.2.max(cost);
                        }
                    }
                }

                for (dst_area, dst_acfg) in &root_cfg.areas {
                    if src_area == dst_area || dst_acfg.no_summaries {
                        continue;
                    }
                    for &(net, cost) in &unsummarized {
                        push_lsa(OspfLsaEntry {
                            area: Some(dst_area.clone()),
                            lsa_type: OspfLsaType::Summary,
                            lsa_id: ipv6_prefix_lsa_id(net),
                            advertising_router: root_cfg.router_id,
                            metric: cost,
                            prefix_len: Some(net.prefix_len),
                            external_type: None,
                        });
                    }
                    for (&range_pfx, &(restrict, override_metric, max_cost)) in &active_ranges {
                        if restrict {
                            continue;
                        }
                        push_lsa(OspfLsaEntry {
                            area: Some(dst_area.clone()),
                            lsa_type: OspfLsaType::Summary,
                            lsa_id: ipv6_prefix_lsa_id(range_pfx),
                            advertising_router: root_cfg.router_id,
                            metric: override_metric.unwrap_or(max_cost),
                            prefix_len: Some(range_pfx.prefix_len),
                            external_type: None,
                        });
                    }
                }
            }
        }

        // Self-originated External (Type 5 / NSSA Type 7) LSAs when `root` is an ASBR
        if !root_cfg.export_policies.is_empty() && !is_pure_stub_router_v3(root_cfg) {
            type Ospf3SelfExportCandV6 = (
                Ipv6Cidr,
                RoutingProtocol,
                Option<String>,
                Vec<u32>,
                Vec<String>,
            );
            let mut self_candidates: Vec<Ospf3SelfExportCandV6> = Vec::new();
            for sr in static_routes_v6_in_vrf(root_dev, root_vrf.as_deref()) {
                let (RouteNextHopV6::Ip(_)
                | RouteNextHopV6::Discard
                | RouteNextHopV6::Reject) = sr.next_hop
                else {
                    continue;
                };
                if !is_static_route_active_v6(root_dev, root_vrf.as_deref(), &sr) {
                    continue;
                }
                self_candidates.push((
                    ipv6_network_cidr(sr.prefix),
                    RoutingProtocol::Static,
                    None,
                    Vec::new(),
                    Vec::new(),
                ));
            }
            for (ifn, iface) in &root_dev.interfaces {
                if !iface.is_up() || iface.routing_instance.as_deref() != root_vrf.as_deref() {
                    continue;
                }
                for cidr in &iface.ipv6 {
                    if !is_ipv6_link_local(cidr.addr) {
                        self_candidates.push((
                            ipv6_network_cidr(*cidr),
                            RoutingProtocol::Direct,
                            Some(ifn.clone()),
                            Vec::new(),
                            Vec::new(),
                        ));
                    }
                }
            }
            for dr in &root_dev.dynamic_routes_v6 {
                if dr.vrf.as_deref() == root_vrf.as_deref()
                    && !matches!(dr.protocol, RoutingProtocol::Ospf | RoutingProtocol::Ldp)
                {
                    let policy_proto = if dr.protocol == RoutingProtocol::L3Vpn {
                        RoutingProtocol::Bgp
                    } else {
                        dr.protocol
                    };
                    let comms = if matches!(
                        dr.protocol,
                        RoutingProtocol::Aggregate | RoutingProtocol::Generate
                    ) {
                        root_dev
                            .aggregate_communities
                            .get(&(root_vrf.clone(), dr.prefix.to_string()))
                            .cloned()
                            .unwrap_or_default()
                    } else {
                        Vec::new()
                    };
                    self_candidates.push((
                        ipv6_network_cidr(dr.prefix),
                        policy_proto,
                        Some(dr.egress_if.clone()),
                        dr.as_path.clone(),
                        comms,
                    ));
                }
            }
            let self_pol_opts = effective_policy_options(root_dev);
            for (prefix, proto, src_if, as_path, communities) in self_candidates {
                let mut accepted = false;
                let mut pol_metric: Option<u32> = None;
                let mut external_type: Option<u8> = None;
                for pol in &root_cfg.export_policies {
                    let ev = evaluate_export_policy_v6_with_context(
                        &self_pol_opts,
                        pol,
                        prefix,
                        &PolicyRouteContext {
                            source_proto: Some(proto),
                            source_proto_name: None,
                            source_if: src_if.as_deref(),
                            source_instance: root_vrf.as_deref(),
                            as_path: &as_path,
                            communities: &communities,
                        },
                    );
                    match ev.decision {
                        PolicyEvalDecision::Accept => {
                            if ev.metric.is_some() {
                                pol_metric = ev.metric;
                            }
                            if ev.external_type.is_some() {
                                external_type = ev.external_type;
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
                            if ev.external_type.is_some() {
                                external_type = ev.external_type;
                            }
                        }
                    }
                }
                if accepted {
                    let ext_seed = pol_metric.unwrap_or(0);
                    let ext_kind = if external_type == Some(1) { 1 } else { 2 };
                    let lsa_id = ipv6_prefix_lsa_id(prefix);
                    if let Some((ref nssa_area, OspfAreaType::Nssa)) = root_special_area {
                        push_lsa(OspfLsaEntry {
                            area: Some(nssa_area.clone()),
                            lsa_type: OspfLsaType::NssaExternal,
                            lsa_id,
                            advertising_router: root_cfg.router_id,
                            metric: ext_seed,
                            prefix_len: Some(prefix.prefix_len),
                            external_type: Some(ext_kind),
                        });
                    } else if !is_pure_stub_router_v3(root_cfg) {
                        for (aname, acfg) in &root_cfg.areas {
                            if acfg.area_type == OspfAreaType::Nssa {
                                push_lsa(OspfLsaEntry {
                                    area: Some(aname.clone()),
                                    lsa_type: OspfLsaType::NssaExternal,
                                    lsa_id,
                                    advertising_router: root_cfg.router_id,
                                    metric: ext_seed,
                                    prefix_len: Some(prefix.prefix_len),
                                    external_type: Some(ext_kind),
                                });
                            }
                        }
                        push_lsa(OspfLsaEntry {
                            area: None,
                            lsa_type: OspfLsaType::External,
                            lsa_id,
                            advertising_router: root_cfg.router_id,
                            metric: ext_seed,
                            prefix_len: Some(prefix.prefix_len),
                            external_type: Some(ext_kind),
                        });
                    }
                }
            }
        }

        routes_by_node.insert(root.clone(), routes);
        lsdb_by_node.insert(root.clone(), lsdb);
    }

    Ospf3Solved {
        neigh_map,
        iface_states,
        routes_by_node,
        lsdb_by_node,
    }
}

/// Recomputes OSPFv3 adjacencies (`dev.ospf3_neighbors`) and IPv6 routes
/// (`RoutingProtocol::Ospf` in `dev.dynamic_routes_v6`) across global and routing-instances.
pub fn recompute_ospf3(topo: &mut Topology) {
    for dev in topo.devices.values_mut() {
        dev.dynamic_routes_v6
            .retain(|r| r.protocol != RoutingProtocol::Ospf);
        dev.ospf3_neighbors.clear();
    }

    let solved = solve_ospf3(topo);
    for ((root_id, _), routes) in solved.routes_by_node {
        if let Some(mdev) = topo.devices.get_mut(&root_id) {
            mdev.dynamic_routes_v6
                .extend(routes.into_values().map(|(_, _, _, r)| r));
        }
    }
    for (did, neighs) in solved.neigh_map {
        if let Some(mdev) = topo.devices.get_mut(&did) {
            mdev.ospf3_neighbors = neighs;
        }
    }
}

/// Computes the OSPFv3 Link-State Database for `dev_id` in `vrf`.
pub fn compute_ospf3_lsdb(
    topo: &Topology,
    dev_id: DeviceId,
    vrf: Option<&str>,
) -> Vec<OspfLsaEntry> {
    let solved = solve_ospf3(topo);
    solved
        .lsdb_by_node
        .get(&(dev_id, vrf.map(String::from)))
        .cloned()
        .unwrap_or_default()
}

/// Computes the OSPFv3 Link-State Database for `dev_id` across ALL active OSPFv3 instances.
pub fn compute_ospf3_lsdb_all_instances(
    topo: &Topology,
    dev_id: DeviceId,
) -> BTreeMap<Option<String>, Vec<OspfLsaEntry>> {
    let solved = solve_ospf3(topo);
    solved
        .lsdb_by_node
        .into_iter()
        .filter(|((id, _), _)| *id == dev_id)
        .map(|((_, vrf), entries)| (vrf, entries))
        .collect()
}

/// Computes per-interface OSPFv3 states (`DR`, `BDR`, `DROther`, `PtToPt`, `Passive`, `Down`)
/// for `dev_id` in `vrf`.
pub fn compute_ospf3_interface_states(
    topo: &Topology,
    dev_id: DeviceId,
    vrf: Option<&str>,
) -> Vec<OspfInterfaceState> {
    let solved = solve_ospf3(topo);
    solved
        .iface_states
        .get(&(dev_id, vrf.map(String::from)))
        .cloned()
        .unwrap_or_default()
}

/// Computes per-interface OSPFv3 states for `dev_id` across ALL active OSPFv3 instances.
pub fn compute_ospf3_interface_states_all_instances(
    topo: &Topology,
    dev_id: DeviceId,
) -> BTreeMap<Option<String>, Vec<OspfInterfaceState>> {
    let solved = solve_ospf3(topo);
    solved
        .iface_states
        .into_iter()
        .filter(|((id, _), _)| *id == dev_id)
        .map(|((_, vrf), states)| (vrf, states))
        .collect()
}

/// Computes the exact OSPFv3 route classification (`Intra` / `Inter` / `Ext1` / `Ext2`)
/// for every OSPFv3 route learned by `dev_id` in `vrf`.
pub fn compute_ospf3_route_types(
    topo: &Topology,
    dev_id: DeviceId,
    vrf: Option<&str>,
) -> BTreeMap<Ipv6Cidr, OspfRouteType> {
    let solved = solve_ospf3(topo);
    solved
        .routes_by_node
        .get(&(dev_id, vrf.map(String::from)))
        .map(|rmap| {
            rmap.iter()
                .map(|(&pfx, (rank, _, _, _))| (pfx, ospf_rank_to_route_type(*rank)))
                .collect()
        })
        .unwrap_or_default()
}
