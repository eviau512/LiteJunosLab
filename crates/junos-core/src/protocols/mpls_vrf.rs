use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};
use std::net::Ipv4Addr;

use crate::model::{Device, DeviceId, Ipv4Cidr, MacAddr, RouteNextHop, Topology};
use crate::protocols::ospf::discover_l2_peers_v4;
use crate::protocols::types::{
    DynamicRoute, InstanceType, MplsAction, MplsLfibEntry, RoutingProtocol,
};

pub fn recompute_vrrp(topo: &mut Topology) {
    // Snapshot prior VRRP master/IP state so we can flush stale switch MACs on failover.
    let prev_state: BTreeMap<(DeviceId, String, u8), (bool, Ipv4Addr, MacAddr)> = topo
        .devices
        .iter()
        .flat_map(|(&did, dev)| {
            dev.vrrp_groups.iter().map(move |v| {
                (
                    (did, v.interface.clone(), v.group_id),
                    (v.is_master, v.master_ip, v.virtual_mac),
                )
            })
        })
        .collect();
    let mut changed_vmacs: BTreeSet<MacAddr> = BTreeSet::new();

    // Collect all interface VRRP groups per (device, interface)
    let mut all_groups: Vec<(DeviceId, String, u8, Ipv4Addr, u8, Ipv4Addr)> = Vec::new();
    let mut down_groups: Vec<(DeviceId, String, u8)> = Vec::new();
    for (&did, dev) in &topo.devices {
        for v in &dev.vrrp_groups {
            let vrrp_allowed = dev
                .security
                .allows_host_inbound_protocol(&v.interface, "vrrp");
            let local_ip = if vrrp_allowed {
                dev.interfaces
                    .get(&v.interface)
                    .filter(|i| i.is_up())
                    .and_then(|i| i.ipv4.iter().find(|c| c.contains(v.virtual_ip)))
                    .map(|c| c.addr)
                    .unwrap_or(Ipv4Addr::UNSPECIFIED)
            } else {
                Ipv4Addr::UNSPECIFIED
            };
            if local_ip != Ipv4Addr::UNSPECIFIED {
                all_groups.push((
                    did,
                    v.interface.clone(),
                    v.group_id,
                    v.virtual_ip,
                    v.priority,
                    local_ip,
                ));
            } else {
                down_groups.push((did, v.interface.clone(), v.group_id));
            }
        }
    }
    for (did, ifn, gid) in down_groups {
        if let Some(dev) = topo.devices.get_mut(&did) {
            if let Some(v) = dev
                .vrrp_groups
                .iter_mut()
                .find(|g| g.interface == ifn && g.group_id == gid)
            {
                v.is_master = false;
                v.master_ip = Ipv4Addr::UNSPECIFIED;
                if prev_state
                    .get(&(did, ifn, gid))
                    .is_some_and(|&(was_m, old_ip, _)| was_m || old_ip != Ipv4Addr::UNSPECIFIED)
                {
                    changed_vmacs.insert(v.virtual_mac);
                }
            }
        }
    }
    if all_groups.is_empty() {
        if !changed_vmacs.is_empty() {
            for dev in topo.devices.values_mut() {
                dev.mac_table.retain(|(_, mac), _| !changed_vmacs.contains(mac));
            }
        }
        return;
    }

    // For each group instance, check reachable L2 peers sharing (group_id, virtual_ip)
    let mut updates: Vec<(DeviceId, String, u8, bool, Ipv4Addr)> = Vec::new();
    for &(did, ref ifn, gid, vip, prio, local_ip) in &all_groups {
        let peers = discover_l2_peers_v4(topo, did, ifn);
        let mut best = (prio, local_ip, did);
        for (pid, pif, _) in peers {
            let pdev = &topo.devices[&pid];
            if !pdev.security.allows_host_inbound_protocol(&pif, "vrrp") {
                continue;
            }
            let Some(peer_owning_ip) = pdev
                .interfaces
                .get(&pif)
                .filter(|i| i.is_up())
                .and_then(|i| i.ipv4.iter().find(|c| c.contains(vip)))
                .map(|c| c.addr)
            else {
                continue;
            };
            if let Some(pv) = pdev
                .vrrp_groups
                .iter()
                .find(|g| g.interface == pif && g.group_id == gid && g.virtual_ip == vip)
            {
                let cand = (pv.priority, peer_owning_ip, pid);
                if (cand.0, cand.1) > (best.0, best.1) {
                    best = cand;
                }
            }
        }
        updates.push((did, ifn.clone(), gid, best.2 == did, best.1));
    }

    for (did, ifn, gid, is_master, master_ip) in updates {
        if let Some(dev) = topo.devices.get_mut(&did) {
            if let Some(v) = dev
                .vrrp_groups
                .iter_mut()
                .find(|g| g.interface == ifn && g.group_id == gid)
            {
                v.is_master = is_master;
                v.master_ip = master_ip;
                if prev_state
                    .get(&(did, ifn, gid))
                    .is_none_or(|&(was_m, old_ip, _)| was_m != is_master || old_ip != master_ip)
                {
                    changed_vmacs.insert(v.virtual_mac);
                }
            }
        }
    }

    if !changed_vmacs.is_empty() {
        for dev in topo.devices.values_mut() {
            dev.mac_table.retain(|(_, mac), _| !changed_vmacs.contains(mac));
        }
    }
}

fn mpls_ldp_interfaces(dev: &Device) -> Option<(bool, BTreeSet<String>)> {
    let j = dev.junos.as_ref()?;
    let mpls = j
        .active
        .get_path(&["protocols".into(), "mpls".into()])
        .filter(|n| n.active && !n.children.get("disable").is_some_and(|d| d.active))?;
    let ldp = j
        .active
        .get_path(&["protocols".into(), "ldp".into()])
        .filter(|n| n.active && !n.children.get("disable").is_some_and(|d| d.active))?;

    let collect_ifs = |node: &crate::junos::config_tree::ConfigNode| -> (bool, BTreeSet<String>) {
        let mut all = false;
        let mut set = BTreeSet::new();
        if let Some(ifn) = node.children.get("interface").filter(|n| n.active) {
            for (k, c) in &ifn.children {
                if !c.active || c.children.get("disable").is_some_and(|d| d.active) {
                    continue;
                }
                if k == "all" {
                    all = true;
                } else {
                    set.insert(crate::protocols::security::normalize_protocol_if_name(k));
                }
            }
        }
        (all, set)
    };

    let (mpls_all, mpls_ifs) = collect_ifs(mpls);
    let (ldp_all, ldp_ifs) = collect_ifs(ldp);
    if !mpls_all && !ldp_all {
        let inter: BTreeSet<String> = mpls_ifs.intersection(&ldp_ifs).cloned().collect();
        return (!inter.is_empty()).then_some((false, inter));
    }
    if mpls_all && ldp_all {
        return Some((true, BTreeSet::new()));
    }
    let chosen = if mpls_all { ldp_ifs } else { mpls_ifs };
    (!chosen.is_empty()).then_some((false, chosen))
}

fn igp_link_metric(dev: &Device, if_name: &str) -> u32 {
    let Some(j) = &dev.junos else {
        return 10;
    };
    if let Some(areas) = j
        .active
        .get_path(&["protocols".into(), "ospf".into(), "area".into()])
        .filter(|n| n.active)
    {
        for anode in areas.children.values().filter(|n| n.active) {
            if let Some(ifn) = anode.children.get("interface").filter(|n| n.active) {
                for (k, c) in &ifn.children {
                    if c.active
                        && crate::protocols::security::normalize_protocol_if_name(k)
                            == crate::protocols::security::normalize_protocol_if_name(if_name)
                    {
                        if let Some(m) = c
                            .children
                            .get("metric")
                            .filter(|n| n.active)
                            .and_then(|n| n.children.iter().find(|(_, mc)| mc.active))
                            .and_then(|(ms, _)| ms.parse::<u32>().ok())
                        {
                            return m;
                        }
                        return 1;
                    }
                }
            }
        }
    }
    10
}

fn resolve_igp_for_fec(dev: &Device, target_ip: Ipv4Addr) -> Option<(String, Ipv4Addr)> {
    for (ifn, cidr) in dev.primary_l3_ips() {
        if cidr.contains(target_ip) {
            return Some((ifn, target_ip));
        }
    }
    let mut best: Option<(u8, u32, String, Ipv4Addr)> = None;
    for dr in &dev.dynamic_routes {
        if dr.vrf.is_none()
            && !matches!(dr.protocol, RoutingProtocol::Ldp | RoutingProtocol::L3Vpn)
            && dr.prefix.contains(target_ip)
        {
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
                for (ifn, cidr) in dev.primary_l3_ips() {
                    if cidr.contains(nh) {
                        let replace = best.as_ref().is_none_or(|(pl, pr, _, _)| {
                            sr.prefix.prefix_len > *pl
                                || (sr.prefix.prefix_len == *pl && sr.preference < *pr)
                        });
                        if replace {
                            best = Some((sr.prefix.prefix_len, sr.preference, ifn, nh));
                        }
                    }
                }
            }
        }
    }
    best.map(|(_, _, ifn, nh)| (ifn, nh))
}

pub fn recompute_ldp_mpls_and_l3vpn(topo: &mut Topology) {
    let ldp_cfgs: BTreeMap<DeviceId, (bool, BTreeSet<String>)> = topo
        .devices
        .iter()
        .filter_map(|(&id, d)| mpls_ldp_interfaces(d).map(|cfg| (id, cfg)))
        .collect();
    if ldp_cfgs.is_empty() {
        return;
    }
    let ldp_nodes: BTreeSet<DeviceId> = ldp_cfgs.keys().copied().collect();

    // Build MPLS/LDP adjacency graph across up physical, LAG (`ae*`), sub-interface, and SVI interfaces
    // enabled under both MPLS & LDP (honoring SRX `host-inbound-traffic protocols ldp`).
    let mut adj: BTreeMap<DeviceId, Vec<(String, DeviceId, Ipv4Addr, u32)>> = BTreeMap::new();
    for &uid in &ldp_nodes {
        let dev = &topo.devices[&uid];
        let (u_all, u_ifs) = &ldp_cfgs[&uid];
        for iface in dev.interfaces.values().filter(|i| i.is_up()) {
            if iface.name == "lo0"
                || iface.name.starts_with("st0")
                || dev.lag_members.contains_key(&iface.name)
                || iface.ipv4.is_empty()
            {
                continue;
            }
            let norm = crate::protocols::security::normalize_protocol_if_name(&iface.name);
            if !*u_all && !u_ifs.contains(&norm) {
                continue;
            }
            if !dev.security.allows_host_inbound_protocol(&iface.name, "ldp") {
                continue;
            }
            let metric = igp_link_metric(dev, &iface.name);
            for (vid, v_if, pip) in discover_l2_peers_v4(topo, uid, &iface.name) {
                if let Some((v_all, v_ifs)) = ldp_cfgs.get(&vid) {
                    let v_norm = crate::protocols::security::normalize_protocol_if_name(&v_if);
                    if (*v_all || v_ifs.contains(&v_norm))
                        && topo.devices[&vid]
                            .security
                            .allows_host_inbound_protocol(&v_if, "ldp")
                    {
                        adj.entry(uid)
                            .or_default()
                            .push((iface.name.clone(), vid, pip, metric));
                    }
                }
            }
        }
    }

    let loopback_of = |dev: &Device| -> Option<Ipv4Addr> {
        dev.interfaces
            .get("lo0")
            .and_then(|i| i.ipv4.first())
            .map(|c| c.addr)
    };

    let mut lfib_map: BTreeMap<DeviceId, BTreeMap<u32, MplsLfibEntry>> = BTreeMap::new();
    let mut ldp_routes: BTreeMap<DeviceId, Vec<DynamicRoute>> = BTreeMap::new();
    let mut transport_label_to_pe: BTreeMap<(DeviceId, DeviceId), u32> = BTreeMap::new();

    for &eg in &ldp_nodes {
        let Some(eg_lo) = loopback_of(&topo.devices[&eg]) else {
            continue;
        };
        let eg_fec = Ipv4Cidr {
            addr: eg_lo,
            prefix_len: 32,
        };

        // Weighted shortest-path tree towards `eg` using IGP metrics
        let mut dist: BTreeMap<DeviceId, u32> = BTreeMap::new();
        let mut next_toward_eg: BTreeMap<DeviceId, (DeviceId, String, Ipv4Addr)> = BTreeMap::new();
        dist.insert(eg, 0);
        let mut heap: BinaryHeap<(Reverse<u32>, u64)> = BinaryHeap::new();
        heap.push((Reverse(0), eg.0));

        while let Some((Reverse(d), v_raw)) = heap.pop() {
            let v = DeviceId(v_raw);
            if d > dist.get(&v).copied().unwrap_or(u32::MAX) {
                continue;
            }
            if let Some(edges) = adj.get(&v) {
                for &(_, u, _, _) in edges {
                    if let Some((u_if, _, v_pip, u_metric)) =
                        adj.get(&u).and_then(|es| es.iter().find(|(_, t, _, _)| *t == v))
                    {
                        let nd = d.saturating_add(*u_metric);
                        if nd < dist.get(&u).copied().unwrap_or(u32::MAX) {
                            dist.insert(u, nd);
                            next_toward_eg.insert(u, (v, u_if.clone(), *v_pip));
                            heap.push((Reverse(nd), u.0));
                        }
                    }
                }
            }
        }

        // Assign per-(router, eg) label = 100_000 + router_id * 100 + eg_id
        for &u in &ldp_nodes {
            if u == eg {
                continue;
            }
            let Some((nh_dev, egress_if, nh_ip)) = next_toward_eg.get(&u) else {
                continue;
            };
            let my_hop_dist = dist[&u];
            let out_label = if *nh_dev == eg {
                3 // Implicit Null (PHP) on penultimate hop!
            } else {
                100_000 + (nh_dev.0 as u32) * 100 + (eg.0 as u32)
            };

            if my_hop_dist >= 1 {
                let in_label = 100_000 + (u.0 as u32) * 100 + (eg.0 as u32);
                let action = if out_label == 3 {
                    MplsAction::Pop {
                        next_hop_ip: *nh_ip,
                        egress_if: egress_if.clone(),
                    }
                } else {
                    MplsAction::Swap {
                        out_label,
                        next_hop_ip: *nh_ip,
                        egress_if: egress_if.clone(),
                    }
                };
                lfib_map.entry(u).or_default().insert(
                    in_label,
                    MplsLfibEntry {
                        in_label,
                        prefix: eg_fec,
                        action,
                    },
                );
            }

            let push_vec = if out_label == 3 {
                Vec::new()
            } else {
                vec![out_label]
            };
            if let Some(&l) = push_vec.first() {
                transport_label_to_pe.insert((u, eg), l);
            }
            ldp_routes.entry(u).or_default().push(DynamicRoute {
                protocol: RoutingProtocol::Ldp,
                prefix: eg_fec,
                next_hop_ip: *nh_ip,
                egress_if: egress_if.clone(),
                preference: 9,
                metric: my_hop_dist,
                vrf: None,
                mpls_push_labels: push_vec,
                as_path: Vec::new(),
                local_pref: 100,
                med: 0,
                ecmp_next_hops: Vec::new(),
            });
        }
    }

    // MP-BGP L3VPN: exchange VRF routes between PEs with matching vrf-target (RT)
    // Assign service label 200_000 + pe_id * 100 + idx on egress PE
    let pe_ids: Vec<DeviceId> = ldp_nodes
        .iter()
        .copied()
        .filter(|id| {
            topo.devices[id]
                .routing_instances
                .values()
                .any(|ri| ri.instance_type == InstanceType::Vrf)
        })
        .collect();

    let mut svc_counter: BTreeMap<DeviceId, u32> = BTreeMap::new();
    let mut vpn_routes: BTreeMap<DeviceId, Vec<DynamicRoute>> = BTreeMap::new();

    for &eg_pe in &pe_ids {
        let eg_dev = &topo.devices[&eg_pe];
        let Some(eg_lo) = loopback_of(eg_dev) else {
            continue;
        };

        for (eg_vrf_name, eg_ri) in &eg_dev.routing_instances {
            if eg_ri.instance_type != InstanceType::Vrf || eg_ri.vrf_export_targets.is_empty() {
                continue;
            }
            // Collect CE-facing connected subnets, static routes, AND PE-CE dynamic routes inside this VRF
            let mut exported_nets: BTreeSet<Ipv4Cidr> = BTreeSet::new();
            for ifn in &eg_ri.interfaces {
                if let Some(iface) = eg_dev.interfaces.get(ifn) {
                    if iface.is_up() {
                        for c in &iface.ipv4 {
                            exported_nets.insert(c.network_cidr());
                        }
                    }
                }
            }
            for sr in &eg_ri.static_routes {
                exported_nets.insert(sr.prefix);
            }
            for dr in &eg_dev.dynamic_routes {
                if dr.vrf.as_deref() == Some(eg_vrf_name.as_str())
                    && !matches!(dr.protocol, RoutingProtocol::L3Vpn | RoutingProtocol::Ldp)
                {
                    exported_nets.insert(dr.prefix);
                }
            }

            for prefix in exported_nets {
                let idx = svc_counter.entry(eg_pe).or_insert(0);
                *idx += 1;
                let svc_label = 200_000 + (eg_pe.0 as u32) * 100 + *idx;

                lfib_map.entry(eg_pe).or_default().insert(
                    svc_label,
                    MplsLfibEntry {
                        in_label: svc_label,
                        prefix,
                        action: MplsAction::PopVrf {
                            vrf_name: eg_vrf_name.clone(),
                            dst_prefix: prefix,
                        },
                    },
                );

                // Export to any remote PE whose VRF imports a matching RT and has an active LDP LSP to eg_pe
                for &in_pe in &pe_ids {
                    if in_pe == eg_pe {
                        continue;
                    }
                    let in_dev = &topo.devices[&in_pe];
                    if resolve_igp_for_fec(in_dev, eg_lo).is_none() {
                        continue;
                    }
                    let Some((out_if, out_nh, mut stack)) = ldp_routes
                        .get(&in_pe)
                        .and_then(|rs| rs.iter().find(|r| r.prefix.addr == eg_lo))
                        .map(|r| (r.egress_if.clone(), r.next_hop_ip, r.mpls_push_labels.clone()))
                    else {
                        // Do not install L3VPN route without an LDP transport LSP to the egress PE
                        continue;
                    };
                    stack.push(svc_label);

                    for (in_vrf_name, in_ri) in &in_dev.routing_instances {
                        if in_ri.instance_type != InstanceType::Vrf {
                            continue;
                        }
                        let rt_match = eg_ri
                            .vrf_export_targets
                            .iter()
                            .any(|t| in_ri.vrf_import_targets.contains(t));
                        if rt_match {
                            vpn_routes.entry(in_pe).or_default().push(DynamicRoute {
                                protocol: RoutingProtocol::L3Vpn,
                                prefix,
                                next_hop_ip: out_nh,
                                egress_if: out_if.clone(),
                                preference: 170,
                                metric: 1,
                                vrf: Some(in_vrf_name.clone()),
                                mpls_push_labels: stack.clone(),
                                as_path: Vec::new(),
                                local_pref: 100,
                                med: 0,
                                ecmp_next_hops: Vec::new(),
                            });
                        }
                    }
                }
            }
        }
    }

    for (did, lfib) in lfib_map {
        if let Some(mdev) = topo.devices.get_mut(&did) {
            mdev.mpls_lfib = lfib;
        }
    }
    for (did, rs) in ldp_routes {
        if let Some(mdev) = topo.devices.get_mut(&did) {
            mdev.dynamic_routes.extend(rs);
        }
    }
    for (did, rs) in vpn_routes {
        if let Some(mdev) = topo.devices.get_mut(&did) {
            mdev.dynamic_routes.extend(rs);
        }
    }
}
