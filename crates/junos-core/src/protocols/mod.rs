pub mod bgp_isis;
pub mod firewall_policy;
pub mod mpls_vrf;
pub mod ospf;
pub mod pir;
pub mod security;
pub mod services;
pub mod stp_lag;
pub mod types;

pub use services::advance_commit_confirmed_timers;
pub use types::*;

use std::borrow::Cow;
use std::net::Ipv4Addr;

use crate::junos::config_tree::ConfigNode;
use crate::model::{Device, DeviceId, Ipv4Cidr, Topology};
use crate::protocols::firewall_policy::parse_policy_options;

/// Returns the effective `PolicyOptions` for `dev`, re-parsing from `expanded_active(dev)`
/// when active `groups` exist so policies inherited via nested `apply-groups` / `<wildcard>`
/// templates take effect across OSPF, IS-IS, RIP, and BGP.
pub(crate) fn effective_policy_options(dev: &Device) -> Cow<'_, PolicyOptions> {
    if let Some(Cow::Owned(expanded)) = expanded_active(dev) {
        Cow::Owned(parse_policy_options(&expanded))
    } else {
        Cow::Borrowed(&dev.policy_options)
    }
}

/// Returns the effective active Junos configuration tree for `dev`, delegating
/// `groups` / `apply-groups` / `apply-groups-except` and `<wildcard>` expansion to
/// `crate::junos::effective_active_config(dev)`. Borrows directly with zero allocation
/// when no active `groups` exist.
pub(crate) fn expanded_active(dev: &Device) -> Option<Cow<'_, ConfigNode>> {
    let active = &dev.junos.as_ref()?.active;
    let has_groups = active
        .children
        .get("groups")
        .is_some_and(|n| n.active && !n.children.is_empty());
    if !has_groups {
        return Some(Cow::Borrowed(active));
    }
    Some(Cow::Owned(crate::junos::effective_active_config(dev)))
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct RouteFingerprint {
    protocol: RoutingProtocol,
    prefix: Ipv4Cidr,
    next_hop_ip: Ipv4Addr,
    egress_if: String,
    preference: u32,
    metric: u32,
    vrf: Option<String>,
    mpls_push_labels: Vec<u32>,
    as_path: Vec<u32>,
    local_pref: u32,
    med: u32,
    ecmp_next_hops: Vec<(Ipv4Addr, String)>,
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct LfibFingerprint {
    in_label: u32,
    prefix: Ipv4Cidr,
    action_tag: u8,
    out_label: u32,
    nh: Ipv4Addr,
    text: String,
}

#[derive(PartialEq, Eq)]
struct DeviceControlFingerprint {
    id: DeviceId,
    routes: Vec<RouteFingerprint>,
    v6_route_count: usize,
    agg_contribs: Vec<((String, String), Vec<String>)>,
    lfib: Vec<LfibFingerprint>,
    ospf_count: usize,
    isis_count: usize,
    rip_count: usize,
    bgp_peers: Vec<(String, Ipv4Addr, bool, usize, Vec<String>)>,
    st0_states: Vec<(String, bool)>,
}

fn snapshot_control_plane(topo: &Topology) -> Vec<DeviceControlFingerprint> {
    topo.devices
        .iter()
        .map(|(&id, dev)| {
            let mut routes: Vec<RouteFingerprint> = dev
                .dynamic_routes
                .iter()
                .map(|r| RouteFingerprint {
                    protocol: r.protocol,
                    prefix: r.prefix,
                    next_hop_ip: r.next_hop_ip,
                    egress_if: r.egress_if.clone(),
                    preference: r.preference,
                    metric: r.metric,
                    vrf: r.vrf.clone(),
                    mpls_push_labels: r.mpls_push_labels.clone(),
                    as_path: r.as_path.clone(),
                    local_pref: r.local_pref,
                    med: r.med,
                    ecmp_next_hops: r.ecmp_next_hops.clone(),
                })
                .collect();
            routes.sort();

            let lfib: Vec<LfibFingerprint> = dev
                .mpls_lfib
                .values()
                .map(|e| match &e.action {
                    MplsAction::Swap {
                        out_label,
                        next_hop_ip,
                        egress_if,
                    } => LfibFingerprint {
                        in_label: e.in_label,
                        prefix: e.prefix,
                        action_tag: 1,
                        out_label: *out_label,
                        nh: *next_hop_ip,
                        text: egress_if.clone(),
                    },
                    MplsAction::Pop {
                        next_hop_ip,
                        egress_if,
                    } => LfibFingerprint {
                        in_label: e.in_label,
                        prefix: e.prefix,
                        action_tag: 2,
                        out_label: 0,
                        nh: *next_hop_ip,
                        text: egress_if.clone(),
                    },
                    MplsAction::PopVrf {
                        vrf_name,
                        dst_prefix,
                    } => LfibFingerprint {
                        in_label: e.in_label,
                        prefix: e.prefix,
                        action_tag: 3,
                        out_label: dst_prefix.prefix_len as u32,
                        nh: dst_prefix.addr,
                        text: vrf_name.clone(),
                    },
                })
                .collect();

            let mut bgp_peers: Vec<_> = dev
                .bgp_peers
                .iter()
                .map(|p| {
                    (
                        p.group.clone(),
                        p.peer_ip,
                        p.established,
                        p.received_prefixes,
                        p.families.clone(),
                    )
                })
                .collect();
            bgp_peers.sort();

            let st0_states: Vec<_> = dev
                .interfaces
                .values()
                .filter(|i| i.name.starts_with("st0."))
                .map(|i| (i.name.clone(), i.link_up))
                .collect();

            let agg_contribs: Vec<_> = dev
                .aggregate_contributors
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();

            DeviceControlFingerprint {
                id,
                routes,
                v6_route_count: dev.dynamic_routes_v6.len(),
                agg_contribs,
                lfib,
                ospf_count: dev.ospf_neighbors.len(),
                isis_count: dev.isis_adjacencies.len(),
                rip_count: dev.rip_neighbors.len(),
                bgp_peers,
                st0_states,
            }
        })
        .collect()
}

/// Recomputes all simulated control-plane state deterministically across the topology
/// using multi-round fixed-point convergence (up to 4 passes) so mutual redistribution
/// (BGP/IS-IS/RIP/L3VPN -> OSPF, PE2 L3VPN -> CE2 OSPF/BGP/IS-IS/RIP) and BGP-over-LDP
/// (`inet.3` transport LSP label attachment) converge cleanly.
/// Must NEVER call `Topology::recompute_link_states` (no recursion).
pub fn recompute_control_plane(topo: &mut Topology) {
    let prev_stp: std::collections::BTreeMap<
        DeviceId,
        std::collections::BTreeMap<String, (types::StpRole, types::StpState)>,
    > = topo
        .devices
        .iter()
        .map(|(&id, dev)| {
            (
                id,
                dev.stp_ports
                    .iter()
                    .map(|(k, v)| (k.clone(), (v.role, v.state)))
                    .collect(),
            )
        })
        .collect();

    for dev in topo.devices.values_mut() {
        dev.dynamic_routes.clear();
        dev.aggregate_contributors.clear();
        dev.generate_route_origins.clear();
        dev.aggregate_communities.clear();
        // Clear only PIR-generated/leaked IPv6 routes so manually seeded test v6 routes survive if any
        let old_origins = std::mem::take(&mut dev.leaked_route_origins);
        dev.dynamic_routes_v6.retain(|r| {
            !matches!(
                r.protocol,
                RoutingProtocol::Aggregate | RoutingProtocol::Generate
            ) && !old_origins.contains_key(&(
                r.vrf.clone(),
                r.prefix.to_string(),
                r.protocol,
                r.egress_if.clone(),
            ))
        });
        dev.ospf_neighbors.clear();
        dev.bgp_peers.clear();
        dev.isis_adjacencies.clear();
        dev.rip_neighbors.clear();
        dev.stp_ports.clear();
        dev.mpls_lfib.clear();
    }

    // Layer-2 and first-hop redundancy pass
    stp_lag::recompute_lags(topo);
    stp_lag::recompute_stp(topo);
    // IEEE 802.1w TCN: when STP/VSTP port roles or states change, flush dynamic MAC entries on switches
    // so unicast traffic immediately re-learns the converged topology instead of blackholing.
    let stp_changed = topo.devices.iter().any(|(&id, dev)| {
        let cur: std::collections::BTreeMap<String, (types::StpRole, types::StpState)> = dev
            .stp_ports
            .iter()
            .map(|(k, v)| (k.clone(), (v.role, v.state)))
            .collect();
        prev_stp.get(&id).is_some_and(|old| !old.is_empty() && *old != cur)
    });
    if stp_changed {
        for dev in topo.devices.values_mut() {
            if dev.kind.supports_ethernet_switching() {
                dev.mac_table.retain(|_, entry| !entry.dynamic);
            }
        }
    }
    stp_lag::sync_lldp_tables(topo);
    mpls_vrf::recompute_vrrp(topo);

    // Multi-round L3 + PIR (rib-groups / instance-import / aggregate / generate) + MPLS/L3VPN + IPsec
    // fixed-point convergence (up to 6 passes, breaking immediately once control-plane state reaches a fixed point)
    let mut prev_fp = snapshot_control_plane(topo);
    for _round in 0..6 {
        ospf::recompute_ospf(topo);
        bgp_isis::recompute_isis(topo);
        bgp_isis::recompute_rip(topo);
        pir::recompute_rib_groups_and_instance_leaking(topo);
        pir::recompute_aggregate_and_generate(topo);
        bgp_isis::recompute_bgp(topo);
        mpls_vrf::recompute_ldp_mpls_and_l3vpn(topo);
        pir::recompute_rib_groups_and_instance_leaking(topo);
        pir::recompute_aggregate_and_generate(topo);
        security::recompute_ipsec_sas(topo);

        let cur_fp = snapshot_control_plane(topo);
        if cur_fp == prev_fp {
            break;
        }
        prev_fp = cur_fp;
    }

    crate::wireless::enforce_wireless_runtime_state(topo);
}
