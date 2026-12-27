use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};
use std::net::Ipv4Addr;

use crate::junos::config_tree::ConfigNode;
use crate::model::{Device, DeviceId, Ipv4Cidr, RouteNextHop, StaticRoute, SwitchPortMode, Topology};
use crate::protocols::firewall_policy::{evaluate_export_policy_with_if, PolicyEvalDecision};
use crate::protocols::types::{DynamicRoute, OspfNeighbor, RoutingProtocol, StpState};

fn first_active_key(node: &ConfigNode) -> Option<&String> {
    node.children
        .iter()
        .find(|(_, c)| c.active)
        .map(|(k, _)| k)
}

fn is_backbone_area(area: &str) -> bool {
    area == "0.0.0.0" || area == "0"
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

#[derive(Clone)]
struct OspfIfaceCfg {
    if_name: String,
    passive: bool,
    cost: u32,
    auth: Option<(String, String)>,
}

struct OspfDeviceCfg {
    router_id: Ipv4Addr,
    /// area -> [OspfIfaceCfg]
    areas: BTreeMap<String, Vec<OspfIfaceCfg>>,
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

    let mut areas = BTreeMap::new();
    if let Some(area_root) = ospf_node.children.get("area").filter(|n| n.active) {
        for (area_id, anode) in &area_root.children {
            if !anode.active {
                continue;
            }
            type OspfIfEntry = (bool, u32, Option<(String, String)>);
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
                    let cost = inode
                        .children
                        .get("metric")
                        .filter(|n| n.active)
                        .and_then(first_active_key)
                        .and_then(|s| s.parse::<u32>().ok())
                        .unwrap_or(1);
                    let auth = parse_ospf_if_auth(inode);
                    if if_name == "all" {
                        all_cfg = Some((passive, cost, auth));
                    } else {
                        let phys = crate::protocols::security::normalize_protocol_if_name(if_name);
                        explicit_ifs.insert(phys, (passive, cost, auth));
                    }
                }
            }
            let mut ifs: Vec<OspfIfaceCfg> = explicit_ifs
                .iter()
                .map(|(phys, (passive, cost, auth))| OspfIfaceCfg {
                    if_name: phys.clone(),
                    passive: *passive,
                    cost: *cost,
                    auth: auth.clone(),
                })
                .collect();
            if let Some((all_passive, all_cost, all_auth)) = all_cfg {
                let mut seen: BTreeSet<String> = explicit_ifs.keys().cloned().collect();
                for (ifn, iface) in &dev.interfaces {
                    if iface.routing_instance.as_deref() != vrf || iface.ipv4.is_empty() {
                        continue;
                    }
                    let phys = crate::protocols::security::normalize_protocol_if_name(ifn);
                    if !disabled_ifs.contains(&phys) && seen.insert(phys.clone()) {
                        ifs.push(OspfIfaceCfg {
                            if_name: phys,
                            passive: all_passive,
                            cost: all_cost,
                            auth: all_auth.clone(),
                        });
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

type OspfNode = (DeviceId, Option<String>);
type OspfEdge = (String, OspfNode, Ipv4Addr, String, u32);

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
enum OspfPathPhase {
    Start,
    InStartNonBackbone(String),
    InBackbone,
    InDestNonBackbone(String),
}

fn device_has_active_backbone(dev: &Device, cfg: &OspfDeviceCfg, vrf: Option<&str>) -> bool {
    cfg.areas.iter().any(|(area, ifs)| {
        is_backbone_area(area)
            && ifs.iter().any(|ic| {
                dev.interfaces
                    .get(&ic.if_name)
                    .is_some_and(|i| i.is_up() && i.routing_instance.as_deref() == vrf)
            })
    })
}

fn insert_or_merge_ospf_route(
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

pub fn recompute_ospf(topo: &mut Topology) {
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

    if cfgs.is_empty() {
        return;
    }

    let mut adj: BTreeMap<OspfNode, Vec<OspfEdge>> = BTreeMap::new();
    let mut neigh_map: BTreeMap<DeviceId, Vec<OspfNeighbor>> = BTreeMap::new();

    for (unode, ucfg) in &cfgs {
        let (uid, u_vrf) = unode;
        let udev = &topo.devices[uid];
        for (area, ifs) in &ucfg.areas {
            for uic in ifs {
                if uic.passive {
                    continue;
                }
                let local_if = &uic.if_name;
                let Some(uiface) = udev.interfaces.get(local_if) else {
                    continue;
                };
                if !uiface.is_up() {
                    continue;
                }
                if uiface.routing_instance.as_deref() != u_vrf.as_deref() {
                    continue;
                }
                if !udev.security.allows_host_inbound_protocol(local_if, "ospf") {
                    continue;
                }
                let peers = discover_l2_peers_v4(topo, *uid, local_if);
                for (vid, v_if, peer_ip) in peers {
                    let v_vrf = topo.devices[&vid]
                        .interfaces
                        .get(&v_if)
                        .and_then(|i| i.routing_instance.clone());
                    let vnode = (vid, v_vrf);
                    let Some(vcfg) = cfgs.get(&vnode) else {
                        continue;
                    };
                    if !topo.devices[&vid]
                        .security
                        .allows_host_inbound_protocol(&v_if, "ospf")
                    {
                        continue;
                    }
                    let v_matches = vcfg.areas.get(area).is_some_and(|vifs| {
                        vifs.iter()
                            .any(|vic| !vic.passive && vic.if_name == v_if && vic.auth == uic.auth)
                    });
                    if !v_matches {
                        continue;
                    }
                    adj.entry(unode.clone()).or_default().push((
                        local_if.clone(),
                        vnode,
                        peer_ip,
                        area.clone(),
                        uic.cost,
                    ));
                    neigh_map.entry(*uid).or_default().push(OspfNeighbor {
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

    let active_abrs: BTreeSet<OspfNode> = cfgs
        .iter()
        .filter(|((id, vrf), cfg)| device_has_active_backbone(&topo.devices[id], cfg, vrf.as_deref()))
        .map(|(node, _)| node.clone())
        .collect();

    let all_nodes: Vec<OspfNode> = cfgs.keys().cloned().collect();
    for root in &all_nodes {
        let (root_id, root_vrf) = root;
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
                        OspfPathPhase::Start => {
                            if is_backbone_area(edge_area) {
                                Some(OspfPathPhase::InBackbone)
                            } else {
                                Some(OspfPathPhase::InStartNonBackbone(edge_area.clone()))
                            }
                        }
                        OspfPathPhase::InStartNonBackbone(a) => {
                            if edge_area == a {
                                Some(OspfPathPhase::InStartNonBackbone(a.clone()))
                            } else if is_backbone_area(edge_area) && active_abrs.contains(&unode) {
                                Some(OspfPathPhase::InBackbone)
                            } else if !is_backbone_area(edge_area) && active_abrs.contains(&unode) {
                                Some(OspfPathPhase::InDestNonBackbone(edge_area.clone()))
                            } else {
                                None
                            }
                        }
                        OspfPathPhase::InBackbone => {
                            if is_backbone_area(edge_area) {
                                Some(OspfPathPhase::InBackbone)
                            } else {
                                Some(OspfPathPhase::InDestNonBackbone(edge_area.clone()))
                            }
                        }
                        OspfPathPhase::InDestNonBackbone(b) => {
                            if edge_area == b {
                                Some(OspfPathPhase::InDestNonBackbone(b.clone()))
                            } else {
                                None
                            }
                        }
                    };
                    let Some(np) = next_phase else {
                        continue;
                    };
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

        // Group reachable states by destination OSPF node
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

        let mut routes: BTreeMap<Ipv4Cidr, DynamicRoute> = BTreeMap::new();
        for (dest_node, states) in &by_dest {
            let (dest_id, dest_vrf) = dest_node;
            let dest_dev = &topo.devices[dest_id];
            let dest_cfg = &cfgs[dest_node];
            let dest_is_abr = active_abrs.contains(dest_node);

            // Intra-area & inter-area OSPF interface routes (with per-area stub cost & ABR check)
            for (area, ifs) in &dest_cfg.areas {
                let mut best_cost: Option<u32> = None;
                let mut best_hops: Vec<(String, Ipv4Addr)> = Vec::new();
                for (phase, total_cost, hops) in states {
                    let allowed = match phase {
                        OspfPathPhase::Start => false,
                        OspfPathPhase::InStartNonBackbone(a) => area == a || dest_is_abr,
                        OspfPathPhase::InBackbone => is_backbone_area(area) || dest_is_abr,
                        OspfPathPhase::InDestNonBackbone(b) => area == b,
                    };
                    if !allowed {
                        continue;
                    }
                    match best_cost {
                        None => {
                            best_cost = Some(*total_cost);
                            best_hops = hops.clone();
                        }
                        Some(bc) if *total_cost < bc => {
                            best_cost = Some(*total_cost);
                            best_hops = hops.clone();
                        }
                        Some(bc) if *total_cost == bc => {
                            for h in hops {
                                if !best_hops.contains(h) {
                                    best_hops.push(h.clone());
                                }
                            }
                        }
                        _ => {}
                    }
                }
                let Some(path_cost) = best_cost else {
                    continue;
                };
                for ic in ifs {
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
                        insert_or_merge_ospf_route(
                            &mut routes,
                            net,
                            10,
                            metric,
                            root_vrf.as_deref(),
                            &best_hops,
                        );
                    }
                }
            }

            // OSPF External routes from `protocols ospf export <policy>` on dest_dev
            if !dest_cfg.export_policies.is_empty() {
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

                let mut candidates: Vec<(Ipv4Cidr, RoutingProtocol, Option<String>)> = Vec::new();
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
                    let (RouteNextHop::Ip(_) | RouteNextHop::Discard | RouteNextHop::Reject) =
                        sr.next_hop
                    else {
                        continue;
                    };
                    candidates.push((sr.prefix, RoutingProtocol::Static, None));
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
                        ));
                    }
                }
                for dr in &dest_dev.dynamic_routes {
                    if dr.vrf.as_deref() == dest_vrf.as_deref()
                        && dr.protocol != RoutingProtocol::Ospf
                    {
                        candidates.push((dr.prefix, dr.protocol, Some(dr.egress_if.clone())));
                    }
                }

                for (prefix, proto, src_if) in candidates {
                    if local_nets.contains(&prefix) {
                        continue;
                    }
                    let mut accepted = false;
                    let mut pol_metric: Option<u32> = None;
                    for pol in &dest_cfg.export_policies {
                        let ev = evaluate_export_policy_with_if(
                            &dest_dev.policy_options,
                            pol,
                            prefix,
                            Some(proto),
                            src_if.as_deref(),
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
                        let metric = pol_metric.unwrap_or_else(|| total_cost.saturating_add(1));
                        insert_or_merge_ospf_route(
                            &mut routes,
                            prefix,
                            150,
                            metric,
                            root_vrf.as_deref(),
                            &asbr_hops,
                        );
                    }
                }
            }
        }

        if let Some(mdev) = topo.devices.get_mut(root_id) {
            mdev.dynamic_routes.extend(routes.into_values());
        }
    }

    for (did, neighs) in neigh_map {
        if let Some(mdev) = topo.devices.get_mut(&did) {
            mdev.ospf_neighbors = neighs;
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
