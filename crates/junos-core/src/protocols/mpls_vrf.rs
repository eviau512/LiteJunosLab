use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, VecDeque};
use std::net::{Ipv4Addr, Ipv6Addr};

use crate::junos::config_tree::ConfigNode;
use crate::model::{Device, DeviceId, Ipv4Cidr, Ipv6Cidr, MacAddr, RouteNextHop, Topology};
use crate::protocols::expanded_active;
use crate::protocols::ospf::{
    discover_l2_peers_v4, ipv6_network_cidr, is_ipv6_link_local, static_routes_v6_in_vrf,
};
use crate::protocols::pir::{is_static_route_active_v4, is_static_route_active_v6};
use crate::protocols::types::{
    DynamicRoute, DynamicRouteV6, InstanceType, MplsAction, MplsLfibEntry, RoutingProtocol,
    VrrpGroupState,
};

fn first_active_key(node: &ConfigNode) -> Option<&String> {
    node.children
        .iter()
        .find(|(_, c)| c.active)
        .map(|(k, _)| k)
}

#[derive(Clone)]
struct VrrpConfigMeta {
    interface: String,
    group_id: u8,
    virtual_ip: Ipv4Addr,
    local_ip: Ipv4Addr,
    priority: u8,
    no_preempt: bool,
    accept_data: bool,
}

fn parse_unit_vrrp_meta(unit_node: &ConfigNode, if_name: &str) -> Vec<VrrpConfigMeta> {
    let mut out = Vec::new();
    let Some(addr_n) = unit_node
        .children
        .get("family")
        .filter(|n| n.active)
        .and_then(|n| n.children.get("inet"))
        .filter(|n| n.active)
        .and_then(|n| n.children.get("address"))
        .filter(|n| n.active)
    else {
        return out;
    };
    for (cidr_str, cnode) in &addr_n.children {
        if !cnode.active {
            continue;
        }
        let Ok(local_cidr) = cidr_str.parse::<Ipv4Cidr>() else {
            continue;
        };
        let Some(vg) = cnode.children.get("vrrp-group").filter(|n| n.active) else {
            continue;
        };
        for (gid_str, gnode) in &vg.children {
            if !gnode.active {
                continue;
            }
            // RFC 3768 / Junos allows vrrp-group 0..=255
            let Ok(gid) = gid_str.parse::<u8>() else {
                continue;
            };
            let Some(vip) = gnode
                .children
                .get("virtual-address")
                .filter(|n| n.active)
                .and_then(first_active_key)
                .and_then(|s| s.parse::<Ipv4Addr>().ok())
            else {
                continue;
            };
            let is_ip_owner = local_cidr.addr == vip;
            // RFC 3768 / Junos allows priority 1..=255 (255 = IP address owner)
            let prio = if is_ip_owner {
                255
            } else {
                gnode
                    .children
                    .get("priority")
                    .filter(|n| n.active)
                    .and_then(first_active_key)
                    .and_then(|s| s.parse::<u8>().ok())
                    .filter(|&p| p >= 1)
                    .unwrap_or(100)
            };
            let no_preempt = gnode.children.get("no-preempt").is_some_and(|n| n.active)
                && !gnode.children.get("preempt").is_some_and(|n| n.active);
            let accept_data = is_ip_owner
                || prio == 255
                || (gnode.children.get("accept-data").is_some_and(|n| n.active)
                    && !gnode
                        .children
                        .get("no-accept-data")
                        .is_some_and(|n| n.active));
            out.push(VrrpConfigMeta {
                interface: if_name.to_string(),
                group_id: gid,
                virtual_ip: vip,
                local_ip: local_cidr.addr,
                priority: prio,
                no_preempt,
                accept_data,
            });
        }
    }
    out
}

fn parse_device_vrrp_meta(dev: &Device) -> Vec<VrrpConfigMeta> {
    let mut out = Vec::new();
    let Some(active) = expanded_active(dev) else {
        return out;
    };
    let Some(ifs_node) = active.children.get("interfaces").filter(|n| n.active) else {
        return out;
    };
    for (if_name, if_node) in &ifs_node.children {
        if !if_node.active {
            continue;
        }
        let Some(unit_root) = if_node.children.get("unit").filter(|n| n.active) else {
            continue;
        };
        for (unit_str, u_node) in &unit_root.children {
            if !u_node.active {
                continue;
            }
            let target_if = if if_name == "irb" || if_name == "vlan" || if_name == "st0" {
                format!("{if_name}.{unit_str}")
            } else if unit_str == "0" {
                if_name.clone()
            } else {
                format!("{if_name}.{unit_str}")
            };
            out.extend(parse_unit_vrrp_meta(u_node, &target_if));
        }
    }
    out
}

/// Returns true iff `dev`'s VRRP master group for `vip` on `if_name` permits
/// host-destined traffic (`accept-data` configured or RFC 3768 IP address owner / priority 255).
///
/// Glue note for `integrator-3`: `engine.rs` can call this helper to enforce Junos
/// `accept-data` on VIP-destined packets (note `junos_audit_fixes_tests.rs:799` currently
/// pings VIP without `accept-data`).
pub fn vrrp_group_accepts_data(dev: &Device, if_name: &str, vip: Ipv4Addr) -> bool {
    let norm = crate::protocols::security::normalize_protocol_if_name(if_name);
    if dev
        .interfaces
        .get(&norm)
        .or_else(|| dev.interfaces.get(if_name))
        .is_some_and(|i| i.is_up() && i.ipv4.iter().any(|c| c.addr == vip))
    {
        return true;
    }
    if dev
        .vrrp_groups
        .iter()
        .any(|g| (g.interface == if_name || g.interface == norm) && g.is_master && g.virtual_ip == vip && g.priority == 255)
    {
        return true;
    }
    parse_device_vrrp_meta(dev).into_iter().any(|m| {
        (m.interface == if_name || m.interface == norm) && m.virtual_ip == vip && m.accept_data
    })
}

/// Returns true iff `no-preempt` is configured for `(if_name, group_id)` on `dev`.
pub fn vrrp_group_no_preempt(dev: &Device, if_name: &str, group_id: u8) -> bool {
    let norm = crate::protocols::security::normalize_protocol_if_name(if_name);
    parse_device_vrrp_meta(dev).into_iter().any(|m| {
        (m.interface == if_name || m.interface == norm) && m.group_id == group_id && m.no_preempt
    })
}

pub fn recompute_vrrp(topo: &mut Topology) {
    // Snapshot prior VRRP master/IP state so we can flush stale switch MACs on failover
    // and honor `no-preempt` when an incumbent Master is already active.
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

    // Sync VRRP groups from expanded Junos config (`apply-groups`, `vrrp-group 0`, `priority 255`)
    // while preserving any manually-injected groups and prior `is_master`/`master_ip` state.
    let mut no_preempt_map: BTreeMap<(DeviceId, String, u8), bool> = BTreeMap::new();
    let dev_ids: Vec<DeviceId> = topo.devices.keys().copied().collect();
    for did in dev_ids {
        let metas = topo
            .devices
            .get(&did)
            .map(parse_device_vrrp_meta)
            .unwrap_or_default();
        if let Some(dev) = topo.devices.get_mut(&did) {
            for m in metas {
                no_preempt_map.insert((did, m.interface.clone(), m.group_id), m.no_preempt);
                if let Some(existing) = dev
                    .vrrp_groups
                    .iter_mut()
                    .find(|g| g.interface == m.interface && g.group_id == m.group_id)
                {
                    existing.virtual_ip = m.virtual_ip;
                    existing.priority = m.priority;
                } else {
                    dev.vrrp_groups.push(VrrpGroupState {
                        interface: m.interface,
                        group_id: m.group_id,
                        virtual_ip: m.virtual_ip,
                        virtual_mac: MacAddr([0x00, 0x00, 0x5e, 0x00, 0x01, m.group_id]),
                        priority: m.priority,
                        is_master: false,
                        master_ip: m.local_ip,
                    });
                }
            }
        }
    }

    let mut changed_vmacs: BTreeSet<MacAddr> = BTreeSet::new();

    // Collect all eligible interface VRRP groups per (device, interface)
    // (did, ifn, gid, vip, effective_prio, local_ip, no_preempt)
    type EligibleVrrp = (DeviceId, String, u8, Ipv4Addr, u8, Ipv4Addr, bool);
    let mut all_groups: Vec<EligibleVrrp> = Vec::new();
    let mut down_groups: Vec<(DeviceId, String, u8)> = Vec::new();
    for (&did, dev) in &topo.devices {
        for v in &dev.vrrp_groups {
            let vrrp_allowed = crate::protocols::security::allows_host_inbound_protocol_for_dev(
                dev,
                &v.interface,
                "vrrp",
            );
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
                // RFC 3768: IP address owner automatically has priority 255
                let eff_prio = if local_ip == v.virtual_ip {
                    255
                } else {
                    v.priority
                };
                let np = no_preempt_map
                    .get(&(did, v.interface.clone(), v.group_id))
                    .copied()
                    .unwrap_or(false);
                all_groups.push((
                    did,
                    v.interface.clone(),
                    v.group_id,
                    v.virtual_ip,
                    eff_prio,
                    local_ip,
                    np,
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
                dev.mac_table
                    .retain(|(_, mac), _| !changed_vmacs.contains(mac));
            }
        }
        return;
    }

    // For each group instance, collect all reachable L2 peers sharing (group_id, virtual_ip)
    // and elect Master honoring RFC 3768 priority 255, `preempt`/`no-preempt`, and highest IP tie-break.
    let mut updates: Vec<(DeviceId, String, u8, bool, Ipv4Addr)> = Vec::new();
    for &(did, ref ifn, gid, vip, prio, local_ip, local_np) in &all_groups {
        // Member tuple: (prio, ip, dev_id, if_name, no_preempt, was_incumbent_master)
        let was_self_master = prev_state
            .get(&(did, ifn.clone(), gid))
            .is_some_and(|&(was_m, old_ip, _)| was_m && old_ip == local_ip);
        let mut members: Vec<(u8, Ipv4Addr, DeviceId, String, bool, bool)> = vec![(
            prio,
            local_ip,
            did,
            ifn.clone(),
            local_np,
            was_self_master,
        )];

        let peers = discover_l2_peers_v4(topo, did, ifn);
        for (pid, pif, _) in peers {
            let pdev = &topo.devices[&pid];
            if !crate::protocols::security::allows_host_inbound_protocol_for_dev(
                pdev, &pif, "vrrp",
            ) {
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
                let p_prio = if peer_owning_ip == vip {
                    255
                } else {
                    pv.priority
                };
                let p_np = no_preempt_map
                    .get(&(pid, pif.clone(), gid))
                    .copied()
                    .unwrap_or(false);
                let p_was_master = prev_state
                    .get(&(pid, pif.clone(), gid))
                    .is_some_and(|&(was_m, old_ip, _)| was_m && old_ip == peer_owning_ip);
                if !members.iter().any(|m| m.2 == pid && m.3 == pif) {
                    members.push((p_prio, peer_owning_ip, pid, pif, p_np, p_was_master));
                }
            }
        }

        // Election:
        // 1. Priority 255 (IP address owner) always preempts and wins.
        // 2. If there is a unique incumbent Master `M`, only challengers with
        //    `!no_preempt` and `(prio, ip) > (M.prio, M.ip)` may preempt `M`.
        // 3. Otherwise highest `(prio, ip)` wins.
        let incumbents: Vec<_> = members.iter().filter(|m| m.5).collect();
        let owner = members
            .iter()
            .filter(|m| m.0 == 255)
            .max_by_key(|m| (m.0, m.1));
        let winner = if let Some(own) = owner {
            own
        } else if incumbents.len() == 1 {
            let inc = incumbents[0];
            let preempting_challenger = members
                .iter()
                .filter(|m| !m.4 && (m.0, m.1) > (inc.0, inc.1))
                .max_by_key(|m| (m.0, m.1));
            preempting_challenger.unwrap_or(inc)
        } else {
            members.iter().max_by_key(|m| (m.0, m.1)).unwrap()
        };

        updates.push((did, ifn.clone(), gid, winner.2 == did, winner.1));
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
            dev.mac_table
                .retain(|(_, mac), _| !changed_vmacs.contains(mac));
        }
    }
}

/// Checks whether `interfaces <base> unit <unit> family <family>` is active (and not disabled)
/// in `active`. Supports physical interfaces (`ge-0/0/0` -> unit `0`), `aeX`, and sub-interfaces (`ae0.10`).
pub(crate) fn interface_has_family(active: &ConfigNode, if_name: &str, family: &str) -> bool {
    let (base, unit) = match if_name.split_once('.') {
        Some((b, u)) => (b, u),
        None => (if_name, "0"),
    };
    active
        .get_path(&[
            "interfaces".into(),
            base.into(),
            "unit".into(),
            unit.into(),
            "family".into(),
            family.into(),
        ])
        .is_some_and(|n| n.active && !n.children.get("disable").is_some_and(|d| d.active))
}

/// Returns true iff `protocols mpls ipv6-tunneling` is active (and `protocols mpls` is not disabled).
pub(crate) fn has_mpls_ipv6_tunneling(dev: &Device) -> bool {
    let Some(active) = expanded_active(dev) else {
        return false;
    };
    let Some(mpls) = active
        .get_path(&["protocols".into(), "mpls".into()])
        .filter(|n| n.active && !n.children.get("disable").is_some_and(|d| d.active))
    else {
        return false;
    };
    mpls.children
        .get("ipv6-tunneling")
        .is_some_and(|n| n.active)
}

fn mpls_ldp_interfaces(dev: &Device) -> Option<(bool, BTreeSet<String>)> {
    let active = expanded_active(dev)?;
    let mpls = active
        .get_path(&["protocols".into(), "mpls".into()])
        .filter(|n| n.active && !n.children.get("disable").is_some_and(|d| d.active))?;
    let ldp = active
        .get_path(&["protocols".into(), "ldp".into()])
        .filter(|n| n.active && !n.children.get("disable").is_some_and(|d| d.active))?;

    let collect_ifs = |node: &ConfigNode| -> (bool, BTreeSet<String>, BTreeSet<String>) {
        let mut all = false;
        let mut set = BTreeSet::new();
        let mut disabled = BTreeSet::new();
        if let Some(ifn) = node.children.get("interface").filter(|n| n.active) {
            for (k, c) in &ifn.children {
                if !c.active {
                    continue;
                }
                if c.children.get("disable").is_some_and(|d| d.active) {
                    if k != "all" {
                        disabled.insert(crate::protocols::security::normalize_protocol_if_name(k));
                    }
                    continue;
                }
                if k == "all" {
                    all = true;
                } else {
                    set.insert(crate::protocols::security::normalize_protocol_if_name(k));
                }
            }
        }
        (all, set, disabled)
    };

    let (mpls_all, mpls_ifs, mpls_dis) = collect_ifs(mpls);
    let (ldp_all, ldp_ifs, ldp_dis) = collect_ifs(ldp);
    let all_dis: BTreeSet<String> = mpls_dis.union(&ldp_dis).cloned().collect();
    if !mpls_all && !ldp_all {
        let inter: BTreeSet<String> = mpls_ifs
            .intersection(&ldp_ifs)
            .filter(|i| !all_dis.contains(*i))
            .cloned()
            .collect();
        return (!inter.is_empty()).then_some((false, inter));
    }
    if mpls_all && ldp_all {
        // Store disabled interfaces implicitly by checking in caller when `all` is true, or expand now
        let mut expanded_ifs = BTreeSet::new();
        for iface in dev.interfaces.values() {
            if iface.name == "lo0" || iface.name.starts_with("st0") {
                continue;
            }
            let norm = crate::protocols::security::normalize_protocol_if_name(&iface.name);
            if !all_dis.contains(&norm) {
                expanded_ifs.insert(norm);
            }
        }
        return if all_dis.is_empty() {
            Some((true, BTreeSet::new()))
        } else {
            (!expanded_ifs.is_empty()).then_some((false, expanded_ifs))
        };
    }
    let chosen: BTreeSet<String> = (if mpls_all { ldp_ifs } else { mpls_ifs })
        .into_iter()
        .filter(|i| !all_dis.contains(i))
        .collect();
    (!chosen.is_empty()).then_some((false, chosen))
}

fn igp_link_metric(dev: &Device, if_name: &str) -> u32 {
    let Some(active) = expanded_active(dev) else {
        return 10;
    };
    let target = crate::protocols::security::normalize_protocol_if_name(if_name);
    // 1. Check OSPF interface metric (explicit interface first, then `interface all`)
    if let Some(areas) = active
        .get_path(&["protocols".into(), "ospf".into(), "area".into()])
        .filter(|n| n.active)
    {
        let mut ospf_all_metric: Option<u32> = None;
        for anode in areas.children.values().filter(|n| n.active) {
            if let Some(ifn) = anode.children.get("interface").filter(|n| n.active) {
                for (k, c) in &ifn.children {
                    if !c.active || c.children.get("disable").is_some_and(|d| d.active) {
                        continue;
                    }
                    if crate::protocols::security::normalize_protocol_if_name(k) == target {
                        if let Some(m) = c
                            .children
                            .get("metric")
                            .filter(|n| n.active)
                            .and_then(first_active_key)
                            .and_then(|ms| ms.parse::<u32>().ok())
                        {
                            return m;
                        }
                        return 1;
                    }
                    if k == "all" && ospf_all_metric.is_none() {
                        let m = c
                            .children
                            .get("metric")
                            .filter(|n| n.active)
                            .and_then(first_active_key)
                            .and_then(|ms| ms.parse::<u32>().ok())
                            .unwrap_or(1);
                        ospf_all_metric = Some(m);
                    }
                }
            }
        }
        if let Some(m) = ospf_all_metric {
            return m;
        }
    }
    // 2. Check IS-IS interface metric (level 2 / level 1 / bare metric, explicit then `all`)
    if let Some(isis_ifs) = active
        .get_path(&["protocols".into(), "isis".into(), "interface".into()])
        .filter(|n| n.active)
    {
        let extract_isis_metric = |c: &ConfigNode| -> u32 {
            if let Some(lvl) = c.children.get("level").filter(|n| n.active) {
                for lk in ["2", "1"] {
                    if let Some(m) = lvl
                        .children
                        .get(lk)
                        .filter(|n| n.active)
                        .and_then(|ln| ln.children.get("metric"))
                        .filter(|n| n.active)
                        .and_then(first_active_key)
                        .and_then(|ms| ms.parse::<u32>().ok())
                    {
                        return m;
                    }
                }
            }
            c.children
                .get("metric")
                .filter(|n| n.active)
                .and_then(first_active_key)
                .and_then(|ms| ms.parse::<u32>().ok())
                .unwrap_or(10)
        };
        let mut isis_all_metric: Option<u32> = None;
        for (k, c) in &isis_ifs.children {
            if !c.active || c.children.get("disable").is_some_and(|d| d.active) {
                continue;
            }
            if crate::protocols::security::normalize_protocol_if_name(k) == target {
                return extract_isis_metric(c);
            }
            if k == "all" && isis_all_metric.is_none() {
                isis_all_metric = Some(extract_isis_metric(c));
            }
        }
        if let Some(m) = isis_all_metric {
            return m;
        }
    }
    10
}

fn resolve_igp_for_fec(dev: &Device, target_ip: Ipv4Addr) -> Option<(String, Ipv4Addr)> {
    for (ifn, cidr) in dev.global_l3_ips() {
        if cidr.contains(target_ip) {
            return Some((ifn, target_ip));
        }
    }
    let mut best: Option<(u8, u32, String, Ipv4Addr)> = None;
    for dr in &dev.dynamic_routes {
        if dr.vrf.is_none()
            && !matches!(
                dr.protocol,
                RoutingProtocol::Ldp | RoutingProtocol::L3Vpn | RoutingProtocol::Bgp
            )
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
                for (ifn, cidr) in dev.global_l3_ips() {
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

/// Checks whether a bidirectionally established MP-BGP signaling path for `family`
/// (`"inet-vpn"` or `"inet6-vpn"`) exists from `eg_pe` to `in_pe` (either directly peered
/// or reflected through one or more MP-BGP Route Reflectors with `cluster` configured).
fn can_exchange_vpn_family(topo: &Topology, eg_pe: DeviceId, in_pe: DeviceId, family: &str) -> bool {
    let ip_owner: BTreeMap<Ipv4Addr, DeviceId> = topo
        .devices
        .iter()
        .flat_map(|(&id, d)| d.global_l3_ips().into_iter().map(move |(_, c)| (c.addr, id)))
        .collect();
    let ip6_owner: BTreeMap<Ipv6Addr, DeviceId> = topo
        .devices
        .iter()
        .flat_map(|(&id, d)| {
            d.global_l3_ipv6s()
                .into_iter()
                .map(move |(_, c)| (c.addr, id))
        })
        .collect();

    let peer_owner = |peer: &crate::protocols::types::BgpPeerState| -> Option<DeviceId> {
        if let Some(v6) = peer.peer_ip_v6 {
            ip6_owner.get(&v6).copied()
        } else {
            ip_owner.get(&peer.peer_ip).copied()
        }
    };

    // BFS state: (current_dev, arrived_via_ibgp, arrived_from_rr_client)
    let mut visited: BTreeSet<(DeviceId, bool, bool)> = BTreeSet::new();
    let mut q: VecDeque<(DeviceId, bool, bool)> = VecDeque::new();
    visited.insert((eg_pe, false, false));
    q.push_back((eg_pe, false, false));

    while let Some((u, from_ibgp, from_client)) = q.pop_front() {
        if u == in_pe {
            return true;
        }
        let Some(udev) = topo.devices.get(&u) else {
            continue;
        };
        for peer in &udev.bgp_peers {
            if !peer.established || !peer.families.iter().any(|f| f == family) {
                continue;
            }
            let Some(v) = peer_owner(peer) else {
                continue;
            };
            if v == u {
                continue;
            }
            let rev_established = topo.devices.get(&v).is_some_and(|vdev| {
                vdev.bgp_peers.iter().any(|vp| {
                    vp.established
                        && vp.families.iter().any(|f| f == family)
                        && peer_owner(vp) == Some(u)
                })
            });
            if !rev_established {
                continue;
            }
            // Respect RFC 4456 iBGP split-horizon: iBGP->iBGP requires either sender-side
            // or receiver-side to be an RR client!
            let to_client = peer.cluster_id.is_some();
            if from_ibgp && peer.is_ibgp && !from_client && !to_client {
                continue;
            }
            let next_from_client = peer.is_ibgp
                && topo.devices.get(&v).is_some_and(|vdev| {
                    vdev.bgp_peers.iter().any(|vp| {
                        vp.established
                            && vp.families.iter().any(|f| f == family)
                            && vp.cluster_id.is_some()
                            && peer_owner(vp) == Some(u)
                    })
                });
            let state = (v, peer.is_ibgp, next_from_client);
            if visited.insert(state) {
                q.push_back(state);
            }
        }
    }
    false
}

pub fn recompute_ldp_mpls_and_l3vpn(topo: &mut Topology) {
    // Clear only LDP & L3VPN routes + LFIB so multi-round convergence preserves OSPF/IS-IS/RIP/BGP
    for dev in topo.devices.values_mut() {
        dev.dynamic_routes
            .retain(|r| !matches!(r.protocol, RoutingProtocol::Ldp | RoutingProtocol::L3Vpn));
        dev.dynamic_routes_v6
            .retain(|r| !matches!(r.protocol, RoutingProtocol::Ldp | RoutingProtocol::L3Vpn));
        dev.mpls_lfib.clear();
    }

    let ldp_cfgs: BTreeMap<DeviceId, (bool, BTreeSet<String>)> = topo
        .devices
        .iter()
        .filter_map(|(&id, d)| mpls_ldp_interfaces(d).map(|cfg| (id, cfg)))
        .collect();
    if ldp_cfgs.is_empty() {
        return;
    }
    let ldp_nodes: BTreeSet<DeviceId> = ldp_cfgs.keys().copied().collect();

    // Build MPLS/LDP adjacency graph across up physical, LAG (`ae*`), sub-interface, and SVI
    // interfaces enabled under both MPLS & LDP, strictly enforcing `family mpls` and SRX
    // `host-inbound-traffic protocols ldp`.
    let mut adj: BTreeMap<DeviceId, Vec<(String, DeviceId, Ipv4Addr, u32)>> = BTreeMap::new();
    for &uid in &ldp_nodes {
        let dev = &topo.devices[&uid];
        let u_active = expanded_active(dev);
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
            if !u_active
                .as_deref()
                .is_some_and(|a| interface_has_family(a, &iface.name, "mpls"))
            {
                continue;
            }
            if !crate::protocols::security::allows_host_inbound_protocol_for_dev(
                dev,
                &iface.name,
                "ldp",
            ) {
                continue;
            }
            let metric = igp_link_metric(dev, &iface.name);
            for (vid, v_if, pip) in discover_l2_peers_v4(topo, uid, &iface.name) {
                if let Some((v_all, v_ifs)) = ldp_cfgs.get(&vid) {
                    let vdev = &topo.devices[&vid];
                    let v_norm = crate::protocols::security::normalize_protocol_if_name(&v_if);
                    let v_mpls_ok = expanded_active(vdev)
                        .is_some_and(|a| interface_has_family(&a, &v_if, "mpls"));
                    if (*v_all || v_ifs.contains(&v_norm))
                        && v_mpls_ok
                        && crate::protocols::security::allows_host_inbound_protocol_for_dev(
                            vdev, &v_if, "ldp",
                        )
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

    // Collision-free deterministic per-router transport label allocation (safe for any DeviceId >= 100!)
    let mut transport_in_label: BTreeMap<(DeviceId, DeviceId), u32> = BTreeMap::new();
    for &r in &ldp_nodes {
        let mut next_lbl = 300_000u32;
        for &eg in &ldp_nodes {
            if eg != r {
                transport_in_label.insert((r, eg), next_lbl);
                next_lbl += 1;
            }
        }
    }

    let mut lfib_map: BTreeMap<DeviceId, BTreeMap<u32, MplsLfibEntry>> = BTreeMap::new();
    let mut ldp_routes: BTreeMap<DeviceId, Vec<DynamicRoute>> = BTreeMap::new();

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

        for &u in &ldp_nodes {
            if u == eg {
                continue;
            }
            // RFC 5036: LDP only installs an LSP / LFIB for a FEC reachable in the IGP!
            if resolve_igp_for_fec(&topo.devices[&u], eg_lo).is_none() {
                continue;
            }
            let Some((nh_dev, egress_if, nh_ip)) = next_toward_eg.get(&u) else {
                continue;
            };
            let my_hop_dist = dist[&u];
            let out_label = if *nh_dev == eg {
                3 // Implicit Null (PHP) on penultimate hop!
            } else {
                transport_in_label[&(*nh_dev, eg)]
            };

            if my_hop_dist >= 1 {
                let in_label = transport_in_label[&(u, eg)];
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
            // P0-9: LDP transport LSPs live strictly in `inet.3` (NEVER in `inet.0`!)
            ldp_routes.entry(u).or_default().push(DynamicRoute {
                protocol: RoutingProtocol::Ldp,
                prefix: eg_fec,
                next_hop_ip: *nh_ip,
                egress_if: egress_if.clone(),
                preference: 9,
                metric: my_hop_dist,
                vrf: Some("inet.3".into()),
                mpls_push_labels: push_vec,
                as_path: Vec::new(),
                local_pref: 100,
                med: 0,
                ecmp_next_hops: Vec::new(),
            });
        }
    }

    // MP-BGP L3VPN: exchange VRF routes strictly between PEs with RD + matching vrf-target (RT)
    // + established MP-BGP (`family inet-vpn`) signaling + active LDP transport LSP.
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
            // Require `instance-type vrf`, non-empty `route-distinguisher`, and export targets
            if eg_ri.instance_type != InstanceType::Vrf
                || eg_ri.route_distinguisher.is_none()
                || eg_ri.vrf_export_targets.is_empty()
            {
                continue;
            }
            // Collect CE-facing connected subnets, active static routes, AND PE-CE dynamic routes
            // (OSPF/IS-IS/RIP/BGP), selecting the winning route per prefix by `(preference, metric)`
            // so floating static routes NEVER overwrite active dynamic route attributes!
            let mut exported_nets: BTreeMap<Ipv4Cidr, (u32, u32, Vec<u32>, u32, u32)> =
                BTreeMap::new();
            let mut consider_v4 =
                |pfx: Ipv4Cidr, pref: u32, metric: u32, as_path: Vec<u32>, lp: u32, med: u32| {
                    let net = pfx.network_cidr();
                    let replace = exported_nets
                        .get(&net)
                        .is_none_or(|(cp, cm, _, _, _)| (pref, metric) < (*cp, *cm));
                    if replace {
                        exported_nets.insert(net, (pref, metric, as_path, lp, med));
                    }
                };
            for ifn in &eg_ri.interfaces {
                if let Some(iface) = eg_dev.interfaces.get(ifn) {
                    if iface.is_up() {
                        for c in &iface.ipv4 {
                            consider_v4(c.network_cidr(), 0, 0, Vec::new(), 100, 0);
                        }
                    }
                }
            }
            for sr in &eg_ri.static_routes {
                if !is_static_route_active_v4(eg_dev, Some(eg_vrf_name), sr) {
                    continue;
                }
                consider_v4(sr.prefix, sr.preference, 0, Vec::new(), 100, 0);
            }
            for dr in &eg_dev.dynamic_routes {
                if dr.vrf.as_deref() == Some(eg_vrf_name.as_str())
                    && !matches!(dr.protocol, RoutingProtocol::L3Vpn | RoutingProtocol::Ldp)
                {
                    consider_v4(
                        dr.prefix,
                        dr.preference,
                        dr.metric,
                        dr.as_path.clone(),
                        dr.local_pref,
                        dr.med,
                    );
                }
            }

            for (prefix, (_, _, orig_as_path, orig_lp, orig_med)) in exported_nets {
                let idx = svc_counter.entry(eg_pe).or_insert(0);
                let svc_label = 500_000 + *idx;
                *idx += 1;

                lfib_map.entry(eg_pe).or_default().insert(
                    svc_label,
                    MplsLfibEntry {
                        in_label: svc_label,
                        prefix,
                        action: MplsAction::PopVrf {
                            vrf_name: eg_vrf_name.clone(),
                            dst_prefix: prefix,
                            v6_prefix: None,
                        },
                    },
                );

                // Export to any remote PE whose VRF imports a matching RT, has established
                // MP-BGP (`family inet-vpn`) signaling, and has an active LDP transport LSP to `eg_pe`.
                for &in_pe in &pe_ids {
                    if in_pe == eg_pe {
                        continue;
                    }
                    let in_dev = &topo.devices[&in_pe];
                    if !can_exchange_vpn_family(topo, eg_pe, in_pe, "inet-vpn") {
                        continue;
                    }

                    if resolve_igp_for_fec(in_dev, eg_lo).is_none() {
                        continue;
                    }
                    let Some((out_if, out_nh, mut stack)) = ldp_routes
                        .get(&in_pe)
                        .and_then(|rs| rs.iter().find(|r| r.prefix.addr == eg_lo))
                        .map(|r| {
                            (
                                r.egress_if.clone(),
                                r.next_hop_ip,
                                r.mpls_push_labels.clone(),
                            )
                        })
                    else {
                        continue;
                    };
                    stack.push(svc_label);

                    for (in_vrf_name, in_ri) in &in_dev.routing_instances {
                        if in_ri.instance_type != InstanceType::Vrf
                            || in_ri.route_distinguisher.is_none()
                        {
                            continue;
                        }
                        let rt_match = eg_ri
                            .vrf_export_targets
                            .iter()
                            .any(|t| in_ri.vrf_import_targets.contains(t));
                        if rt_match {
                            // Do not let remote MP-iBGP L3VPN (metric 1) overshadow a winning
                            // local VRF eBGP route for the exact same prefix!
                            let beaten_by_local_vrf_bgp = in_dev.dynamic_routes.iter().any(|r| {
                                r.protocol == RoutingProtocol::Bgp
                                    && r.vrf.as_deref() == Some(in_vrf_name.as_str())
                                    && r.prefix == prefix
                                    && (r.local_pref, Reverse(r.as_path.len()))
                                        >= (orig_lp, Reverse(orig_as_path.len()))
                            });
                            if beaten_by_local_vrf_bgp {
                                continue;
                            }
                            // P0-9: L3VPN VRF routes live strictly in `<vrf>.inet.0`!
                            vpn_routes.entry(in_pe).or_default().push(DynamicRoute {
                                protocol: RoutingProtocol::L3Vpn,
                                prefix,
                                next_hop_ip: out_nh,
                                egress_if: out_if.clone(),
                                preference: 170,
                                metric: 1,
                                vrf: Some(in_vrf_name.clone()),
                                mpls_push_labels: stack.clone(),
                                as_path: orig_as_path.clone(),
                                local_pref: orig_lp,
                                med: orig_med,
                                ecmp_next_hops: Vec::new(),
                            });
                        }
                    }
                }
            }
        }
    }

    // 6PE: install MPLS LFIB entry for label 2 (IPv6 Explicit Null -> Pop) on egress PEs
    // with `protocols mpls ipv6-tunneling` configured.
    for &u in &ldp_nodes {
        if has_mpls_ipv6_tunneling(&topo.devices[&u]) {
            lfib_map.entry(u).or_default().insert(
                2,
                MplsLfibEntry {
                    in_label: 2,
                    prefix: Ipv4Cidr {
                        addr: Ipv4Addr::UNSPECIFIED,
                        prefix_len: 0,
                    },
                    action: MplsAction::Pop {
                        next_hop_ip: Ipv4Addr::UNSPECIFIED,
                        egress_if: String::new(),
                    },
                },
            );
        }
    }

    // 6VPE (RFC 4659): exchange VRF IPv6 routes between PEs with RD + matching vrf-target (RT)
    // + `protocols mpls ipv6-tunneling` on BOTH ingress and egress PEs
    // + bidirectionally established MP-BGP (`family inet6-vpn unicast`) + IPv4 LDP LSP in `inet.3`.
    // Multi-PE best-path selection per `(in_pe, in_vrf, prefix_v6)` chooses by
    // `(local_pref desc, as_path.len asc, med asc, igp_cost asc, egress_pe_lo asc)`.
    type BestVpnV6Key = (Reverse<u32>, usize, u32, u32, Ipv4Addr);
    let mut best_vpn_v6: BTreeMap<(DeviceId, String, Ipv6Cidr), (BestVpnV6Key, DynamicRouteV6)> =
        BTreeMap::new();
    for &eg_pe in &pe_ids {
        let eg_dev = &topo.devices[&eg_pe];
        if !has_mpls_ipv6_tunneling(eg_dev) {
            continue;
        }
        let Some(eg_lo) = loopback_of(eg_dev) else {
            continue;
        };

        for (eg_vrf_name, eg_ri) in &eg_dev.routing_instances {
            if eg_ri.instance_type != InstanceType::Vrf
                || eg_ri.route_distinguisher.is_none()
                || eg_ri.vrf_export_targets.is_empty()
            {
                continue;
            }
            let mut exported_nets_v6: BTreeMap<Ipv6Cidr, (u32, u32, Vec<u32>, u32, u32)> =
                BTreeMap::new();
            let mut consider_v6 =
                |pfx: Ipv6Cidr, pref: u32, metric: u32, as_path: Vec<u32>, lp: u32, med: u32| {
                    let net = ipv6_network_cidr(pfx);
                    let replace = exported_nets_v6
                        .get(&net)
                        .is_none_or(|(cp, cm, _, _, _)| (pref, metric) < (*cp, *cm));
                    if replace {
                        exported_nets_v6.insert(net, (pref, metric, as_path, lp, med));
                    }
                };
            for ifn in &eg_ri.interfaces {
                if let Some(iface) = eg_dev.interfaces.get(ifn) {
                    if iface.is_up() {
                        for c in &iface.ipv6 {
                            if !is_ipv6_link_local(c.addr) {
                                consider_v6(*c, 0, 0, Vec::new(), 100, 0);
                            }
                        }
                    }
                }
            }
            for sr in static_routes_v6_in_vrf(eg_dev, Some(eg_vrf_name)) {
                if !is_static_route_active_v6(eg_dev, Some(eg_vrf_name), &sr) {
                    continue;
                }
                consider_v6(sr.prefix, sr.preference, 0, Vec::new(), 100, 0);
            }
            for dr in &eg_dev.dynamic_routes_v6 {
                if dr.vrf.as_deref() == Some(eg_vrf_name.as_str())
                    && !matches!(dr.protocol, RoutingProtocol::L3Vpn | RoutingProtocol::Ldp)
                {
                    consider_v6(
                        dr.prefix,
                        dr.preference,
                        dr.metric,
                        dr.as_path.clone(),
                        dr.local_pref,
                        dr.med,
                    );
                }
            }

            for (prefix_v6, (_, _, orig_as_path, orig_lp, orig_med)) in exported_nets_v6 {
                let idx = svc_counter.entry(eg_pe).or_insert(0);
                let svc_label = 500_000 + *idx;
                *idx += 1;

                lfib_map.entry(eg_pe).or_default().insert(
                    svc_label,
                    MplsLfibEntry {
                        in_label: svc_label,
                        prefix: Ipv4Cidr {
                            addr: Ipv4Addr::UNSPECIFIED,
                            prefix_len: 0,
                        },
                        action: MplsAction::PopVrf {
                            vrf_name: eg_vrf_name.clone(),
                            dst_prefix: Ipv4Cidr {
                                addr: Ipv4Addr::UNSPECIFIED,
                                prefix_len: 0,
                            },
                            v6_prefix: Some(prefix_v6),
                        },
                    },
                );

                for &in_pe in &pe_ids {
                    if in_pe == eg_pe {
                        continue;
                    }
                    let in_dev = &topo.devices[&in_pe];
                    if !has_mpls_ipv6_tunneling(in_dev) {
                        continue;
                    }
                    if !can_exchange_vpn_family(topo, eg_pe, in_pe, "inet6-vpn") {
                        continue;
                    }
                    if resolve_igp_for_fec(in_dev, eg_lo).is_none() {
                        continue;
                    }
                    let Some((out_if, out_nh_v4, mut stack, igp_cost)) = ldp_routes
                        .get(&in_pe)
                        .and_then(|rs| rs.iter().find(|r| r.prefix.addr == eg_lo))
                        .map(|r| {
                            (
                                r.egress_if.clone(),
                                r.next_hop_ip,
                                r.mpls_push_labels.clone(),
                                r.metric,
                            )
                        })
                    else {
                        continue;
                    };
                    stack.push(svc_label);

                    for (in_vrf_name, in_ri) in &in_dev.routing_instances {
                        if in_ri.instance_type != InstanceType::Vrf
                            || in_ri.route_distinguisher.is_none()
                        {
                            continue;
                        }
                        let rt_match = eg_ri
                            .vrf_export_targets
                            .iter()
                            .any(|t| in_ri.vrf_import_targets.contains(t));
                        if rt_match {
                            let beaten_by_local_vrf_bgp = in_dev.dynamic_routes_v6.iter().any(|r| {
                                r.protocol == RoutingProtocol::Bgp
                                    && r.vrf.as_deref() == Some(in_vrf_name.as_str())
                                    && r.prefix == prefix_v6
                                    && (r.local_pref, Reverse(r.as_path.len()))
                                        >= (orig_lp, Reverse(orig_as_path.len()))
                            });
                            if beaten_by_local_vrf_bgp {
                                continue;
                            }
                            let rank: BestVpnV6Key = (
                                Reverse(orig_lp),
                                orig_as_path.len(),
                                orig_med,
                                igp_cost,
                                eg_lo,
                            );
                            let key = (in_pe, in_vrf_name.clone(), prefix_v6);
                            let cand = DynamicRouteV6 {
                                protocol: RoutingProtocol::L3Vpn,
                                prefix: prefix_v6,
                                next_hop_ip: out_nh_v4.to_ipv6_mapped(),
                                egress_if: out_if.clone(),
                                preference: 170,
                                metric: 1,
                                vrf: Some(in_vrf_name.clone()),
                                mpls_push_labels: stack.clone(),
                                as_path: orig_as_path.clone(),
                                local_pref: orig_lp,
                                med: orig_med,
                                ecmp_next_hops: Vec::new(),
                            };
                            if best_vpn_v6
                                .get(&key)
                                .is_none_or(|(cur_rank, _)| rank < *cur_rank)
                            {
                                best_vpn_v6.insert(key, (rank, cand));
                            }
                        }
                    }
                }
            }
        }
    }
    let mut vpn_routes_v6: BTreeMap<DeviceId, Vec<DynamicRouteV6>> = BTreeMap::new();
    for ((in_pe, _, _), (_, dr6)) in best_vpn_v6 {
        vpn_routes_v6.entry(in_pe).or_default().push(dr6);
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
    for (did, rs) in vpn_routes_v6 {
        if let Some(mdev) = topo.devices.get_mut(&did) {
            mdev.dynamic_routes_v6.extend(rs);
        }
    }
}
