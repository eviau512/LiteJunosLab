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
use std::net::{Ipv4Addr, Ipv6Addr};

use crate::junos::config_tree::ConfigNode;
use crate::model::{Device, DeviceId, Ipv4Cidr, Ipv6Cidr, Topology};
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
struct RouteV6Fingerprint {
    protocol: RoutingProtocol,
    prefix: Ipv6Cidr,
    next_hop_ip: Ipv6Addr,
    egress_if: String,
    preference: u32,
    metric: u32,
    vrf: Option<String>,
    mpls_push_labels: Vec<u32>,
    as_path: Vec<u32>,
    local_pref: u32,
    med: u32,
    ecmp_next_hops: Vec<(Ipv6Addr, String)>,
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

type BgpPeerFingerprint = (
    String,
    Ipv4Addr,
    Option<Ipv6Addr>,
    bool,
    usize,
    usize,
    usize,
    Vec<String>,
);

#[derive(PartialEq, Eq)]
struct DeviceControlFingerprint {
    id: DeviceId,
    routes: Vec<RouteFingerprint>,
    routes_v6: Vec<RouteV6Fingerprint>,
    agg_contribs: Vec<((String, String), Vec<String>)>,
    lfib: Vec<LfibFingerprint>,
    ospf_count: usize,
    ospf3_count: usize,
    isis_count: usize,
    rip_count: usize,
    bgp_peers: Vec<BgpPeerFingerprint>,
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

            let mut routes_v6: Vec<RouteV6Fingerprint> = dev
                .dynamic_routes_v6
                .iter()
                .map(|r| RouteV6Fingerprint {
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
            routes_v6.sort();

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
                        v6_prefix,
                    } => LfibFingerprint {
                        in_label: e.in_label,
                        prefix: e.prefix,
                        action_tag: 3,
                        out_label: dst_prefix.prefix_len as u32,
                        nh: dst_prefix.addr,
                        text: match v6_prefix {
                            Some(v6) => format!("{vrf_name}|{v6}"),
                            None => vrf_name.clone(),
                        },
                    },
                })
                .collect();

            let mut bgp_peers: Vec<BgpPeerFingerprint> = dev
                .bgp_peers
                .iter()
                .map(|p| {
                    (
                        p.group.clone(),
                        p.peer_ip,
                        p.peer_ip_v6,
                        p.established,
                        p.received_prefixes,
                        p.received_prefixes_v6,
                        p.active_prefixes_v6,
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
                routes_v6,
                agg_contribs,
                lfib,
                ospf_count: dev.ospf_neighbors.len(),
                ospf3_count: dev.ospf3_neighbors.len(),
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
        dev.ospf3_neighbors.clear();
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
        ospf::recompute_ospf3(topo);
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

#[cfg(test)]
mod track1a_protocol_unit_tests {
    use super::*;
    use crate::junos::apply_junos_config;
    use crate::model::{DeviceKind, SwitchOsMode};

    fn apply_cmds(topo: &mut Topology, dev_id: DeviceId, cmds: &[&str]) {
        let dev = topo.devices.get_mut(&dev_id).unwrap();
        let is_sw = dev.kind.is_switch();
        if let Some(j) = &mut dev.junos {
            for cmd in cmds {
                let tokens: Vec<String> = cmd.split_whitespace().map(String::from).collect();
                if let Some((first, rest)) = tokens.split_first() {
                    if first == "set" {
                        j.candidate.set(rest);
                    } else if first == "delete" {
                        j.candidate.delete(rest);
                    }
                }
            }
            j.commit(SwitchOsMode::Els, is_sw, "test", None).unwrap();
        }
        apply_junos_config(dev);
        topo.recompute_link_states();
    }

    #[test]
    fn unit_ospf3_multi_area_stub_ecmp_lsdb_and_srx_host_inbound() {
        let mut topo = Topology::new();
        let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
        let r2 = topo.add_device(DeviceKind::Router, [100.0, 0.0]);
        let r3 = topo.add_device(DeviceKind::Router, [200.0, 0.0]);
        let srx = topo.add_device(DeviceKind::Srx, [0.0, 100.0]);

        // R1 <-> R2: two parallel links (ECMP!) in Area 0, R2 <-> R3 in Stub Area 1, R1 <-> SRX in Area 0
        topo.connect(r1, "ge-0/0/0", r2, "ge-0/0/0").unwrap();
        topo.connect(r1, "ge-0/0/1", r2, "ge-0/0/1").unwrap();
        let l_r2_r3 = topo.connect(r2, "ge-0/0/2", r3, "ge-0/0/0").unwrap();
        topo.connect(r1, "ge-0/0/2", srx, "ge-0/0/0").unwrap();

        apply_cmds(
            &mut topo,
            r1,
            &[
                "set routing-options router-id 1.1.1.1",
                "set interfaces lo0 unit 0 family inet6 address 2001:db8:1::1/128",
                "set interfaces ge-0/0/0 unit 0 family inet6",
                "set interfaces ge-0/0/1 unit 0 family inet6",
                "set interfaces ge-0/0/2 unit 0 family inet6 address 2001:db8:14::1/64",
                "set protocols ospf3 area 0.0.0.0 interface lo0.0 passive",
                "set protocols ospf3 area 0.0.0.0 interface ge-0/0/0.0 interface-type p2p",
                "set protocols ospf3 area 0.0.0.0 interface ge-0/0/1.0 interface-type p2p",
                "set protocols ospf3 area 0.0.0.0 interface ge-0/0/2.0",
            ],
        );
        apply_cmds(
            &mut topo,
            r2,
            &[
                "set routing-options router-id 2.2.2.2",
                "set interfaces lo0 unit 0 family inet6 address 2001:db8:2::2/128",
                "set interfaces ge-0/0/0 unit 0 family inet6",
                "set interfaces ge-0/0/1 unit 0 family inet6",
                "set interfaces ge-0/0/2 unit 0 family inet6 address 2001:db8:23::1/64",
                "set protocols ospf3 area 0.0.0.0 interface lo0.0 passive",
                "set protocols ospf3 area 0.0.0.0 interface ge-0/0/0.0 interface-type p2p",
                "set protocols ospf3 area 0.0.0.0 interface ge-0/0/1.0 interface-type p2p",
                "set protocols ospf3 area 0.0.0.1 stub",
                "set protocols ospf3 area 0.0.0.1 interface ge-0/0/2.0",
            ],
        );
        apply_cmds(
            &mut topo,
            r3,
            &[
                "set routing-options router-id 3.3.3.3",
                "set interfaces lo0 unit 0 family inet6 address 2001:db8:3::3/128",
                "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:23::2/64",
                "set protocols ospf3 area 0.0.0.1 stub",
                "set protocols ospf3 area 0.0.0.1 interface lo0.0 passive",
                "set protocols ospf3 area 0.0.0.1 interface ge-0/0/0.0",
            ],
        );
        // SRX without host-inbound-traffic protocols ospf3 -> MUST block adjacency!
        apply_cmds(
            &mut topo,
            srx,
            &[
                "set routing-options router-id 4.4.4.4",
                "set interfaces lo0 unit 0 family inet6 address 2001:db8:4::4/128",
                "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:14::2/64",
                "set security zones security-zone trust interfaces ge-0/0/0.0",
                "set protocols ospf3 area 0.0.0.0 interface lo0.0 passive",
                "set protocols ospf3 area 0.0.0.0 interface ge-0/0/0.0",
            ],
        );

        // Verify SRX is blocked without host-inbound-traffic ospf3
        assert!(topo.devices[&srx].ospf3_neighbors.is_empty());

        // Verify R1 <-> R2 ECMP over unnumbered link-local IPv6 interfaces
        let r1_to_r3 = topo.devices[&r1]
            .dynamic_routes_v6
            .iter()
            .find(|r| r.prefix == "2001:db8:3::3/128".parse().unwrap())
            .expect("R1 must learn R3 lo0 via OSPFv3");
        assert_eq!(r1_to_r3.protocol, RoutingProtocol::Ospf);
        assert_eq!(r1_to_r3.preference, 10);
        assert_eq!(r1_to_r3.ecmp_next_hops.len(), 1, "R1 must have 2 ECMP paths to R3");
        assert_eq!(
            ospf::compute_ospf3_route_types(&topo, r1, None)
                .get(&"2001:db8:3::3/128".parse().unwrap()),
            Some(&OspfRouteType::Inter)
        );
        assert_eq!(
            ospf::compute_ospf3_route_types(&topo, r1, None)
                .get(&"2001:db8:2::2/128".parse().unwrap()),
            Some(&OspfRouteType::Intra)
        );

        // Verify R3 (Stub Area 1) learns ::/0 default from ABR R2
        let r3_def = topo.devices[&r3]
            .dynamic_routes_v6
            .iter()
            .find(|r| r.prefix == "::/0".parse().unwrap())
            .expect("R3 inside Stub Area 1 must receive ::/0 default route");
        assert_eq!(r3_def.protocol, RoutingProtocol::Ospf);
        assert_eq!(r3_def.preference, 10);

        // Verify LSDB & interface state helpers
        let r2_lsdb = ospf::compute_ospf3_lsdb(&topo, r2, None);
        assert!(r2_lsdb.iter().any(|l| l.lsa_type == OspfLsaType::Router));
        assert!(r2_lsdb.iter().any(|l| l.lsa_type == OspfLsaType::Summary));
        let r2_ifs = ospf::compute_ospf3_interface_states(&topo, r2, None);
        assert!(r2_ifs.iter().any(|s| s.interface == "ge-0/0/0" && s.state == "PtToPt"));

        // Enable host-inbound-traffic protocols ospf3 on SRX -> adjacency comes up!
        apply_cmds(
            &mut topo,
            srx,
            &["set security zones security-zone trust host-inbound-traffic protocols ospf3"],
        );
        assert_eq!(topo.devices[&srx].ospf3_neighbors.len(), 1);
        assert_eq!(topo.devices[&srx].ospf3_neighbors[0].state, "Full");
        assert!(topo.devices[&srx]
            .dynamic_routes_v6
            .iter()
            .any(|r| r.prefix == "2001:db8:3::3/128".parse().unwrap()));

        // Disconnect R2 <-> R3 -> R1 withdraws R3 route
        topo.disconnect(l_r2_r3);
        assert!(!topo.devices[&r1]
            .dynamic_routes_v6
            .iter()
            .any(|r| r.prefix == "2001:db8:3::3/128".parse().unwrap()));
    }

    #[test]
    fn unit_mp_bgp_ipv6_ebgp_ibgp_rr_and_family_gating() {
        let mut topo = Topology::new();
        let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
        let r2 = topo.add_device(DeviceKind::Router, [100.0, 0.0]);
        let r3 = topo.add_device(DeviceKind::Router, [200.0, 0.0]);

        topo.connect(r1, "ge-0/0/0", r2, "ge-0/0/0").unwrap();
        topo.connect(r2, "ge-0/0/1", r3, "ge-0/0/0").unwrap();

        // R1 (AS 65001) --eBGPv6-- R2 (AS 65002, RR) --iBGPv6-- R3 (AS 65002)
        apply_cmds(
            &mut topo,
            r1,
            &[
                "set routing-options router-id 1.1.1.1",
                "set routing-options autonomous-system 65001",
                "set interfaces lo0 unit 0 family inet6 address 2001:db8:100::1/128",
                "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:12::1/64",
                "set policy-options policy-statement EXP_LO term 1 from protocol direct",
                "set policy-options policy-statement EXP_LO term 1 from route-filter 2001:db8:100::1/128 exact",
                "set policy-options policy-statement EXP_LO term 1 then accept",
                "set protocols bgp group EBGP type external",
                "set protocols bgp group EBGP peer-as 65002",
                "set protocols bgp group EBGP export EXP_LO",
                "set protocols bgp group EBGP neighbor 2001:db8:12::2",
            ],
        );
        apply_cmds(
            &mut topo,
            r2,
            &[
                "set routing-options router-id 2.2.2.2",
                "set routing-options autonomous-system 65002",
                "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:12::2/64",
                "set interfaces ge-0/0/1 unit 0 family inet6 address 2001:db8:23::1/64",
                "set policy-options policy-statement NHS term 1 then next-hop self",
                "set protocols bgp group EBGP type external",
                "set protocols bgp group EBGP peer-as 65001",
                "set protocols bgp group EBGP neighbor 2001:db8:12::1",
                "set protocols bgp group IBGP type internal",
                "set protocols bgp group IBGP cluster 2.2.2.2",
                "set protocols bgp group IBGP export NHS",
                "set protocols bgp group IBGP neighbor 2001:db8:23::2",
            ],
        );
        apply_cmds(
            &mut topo,
            r3,
            &[
                "set routing-options router-id 3.3.3.3",
                "set routing-options autonomous-system 65002",
                "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:23::2/64",
                "set protocols bgp group IBGP type internal",
                "set protocols bgp group IBGP neighbor 2001:db8:23::1",
            ],
        );

        // Negative: WITHOUT `family inet6 unicast`, NO IPv6 unicast routes may be exchanged!
        assert!(!topo.devices[&r2]
            .dynamic_routes_v6
            .iter()
            .any(|r| r.protocol == RoutingProtocol::Bgp));
        assert!(!topo.devices[&r3]
            .dynamic_routes_v6
            .iter()
            .any(|r| r.protocol == RoutingProtocol::Bgp));

        // Now enable `family inet6 unicast` on all 3 routers!
        apply_cmds(
            &mut topo,
            r1,
            &["set protocols bgp group EBGP family inet6 unicast"],
        );
        apply_cmds(
            &mut topo,
            r2,
            &[
                "set protocols bgp group EBGP family inet6 unicast",
                "set protocols bgp group IBGP family inet6 unicast",
            ],
        );
        apply_cmds(
            &mut topo,
            r3,
            &["set protocols bgp group IBGP family inet6 unicast"],
        );

        let r3_bgp = topo.devices[&r3]
            .dynamic_routes_v6
            .iter()
            .find(|r| r.prefix == "2001:db8:100::1/128".parse().unwrap())
            .expect("R3 must learn R1 loopback over eBGPv6 + iBGPv6 with next-hop self");
        assert_eq!(r3_bgp.protocol, RoutingProtocol::Bgp);
        assert_eq!(r3_bgp.preference, 170);
        assert_eq!(r3_bgp.as_path, vec![65001]);
        assert_eq!(r3_bgp.next_hop_ip, "2001:db8:23::1".parse::<Ipv6Addr>().unwrap());

        let r3_peer = topo.devices[&r3]
            .bgp_peers
            .iter()
            .find(|p| p.peer_ip_v6 == Some("2001:db8:23::1".parse().unwrap()))
            .expect("R3 must record IPv6 BgpPeerState");
        assert_eq!(r3_peer.peer_ip, Ipv4Addr::UNSPECIFIED);
        assert!(r3_peer.established);
        assert_eq!(r3_peer.received_prefixes_v6, 1);
        assert_eq!(r3_peer.active_prefixes_v6, 1);
    }

    #[test]
    fn unit_isis_ipv6_l1_l2_att_default_and_pure_ipv6_link() {
        let mut topo = Topology::new();
        let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
        let r2 = topo.add_device(DeviceKind::Router, [100.0, 0.0]);
        let r3 = topo.add_device(DeviceKind::Router, [200.0, 0.0]);

        topo.connect(r1, "ge-0/0/0", r2, "ge-0/0/0").unwrap();
        topo.connect(r2, "ge-0/0/1", r3, "ge-0/0/0").unwrap();

        // Pure IPv6 + ISO IS-IS (no IPv4 at all!)
        apply_cmds(
            &mut topo,
            r1,
            &[
                "set interfaces lo0 unit 0 family iso address 49.0001.0000.0000.0001.00",
                "set interfaces lo0 unit 0 family inet6 address 2001:db8:a::1/128",
                "set interfaces ge-0/0/0 unit 0 family iso",
                "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:12::1/64",
                "set protocols isis level 2 disable",
                "set protocols isis interface lo0.0 passive",
                "set protocols isis interface ge-0/0/0.0",
            ],
        );
        apply_cmds(
            &mut topo,
            r2,
            &[
                "set interfaces lo0 unit 0 family iso address 49.0001.0000.0000.0002.00",
                "set interfaces lo0 unit 0 family inet6 address 2001:db8:b::2/128",
                "set interfaces ge-0/0/0 unit 0 family iso",
                "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:12::2/64",
                "set interfaces ge-0/0/1 unit 0 family iso",
                "set interfaces ge-0/0/1 unit 0 family inet6 address 2001:db8:23::1/64",
                "set protocols isis interface lo0.0 passive",
                "set protocols isis interface ge-0/0/0.0",
                "set protocols isis interface ge-0/0/1.0",
            ],
        );
        apply_cmds(
            &mut topo,
            r3,
            &[
                "set interfaces lo0 unit 0 family iso address 49.0002.0000.0000.0003.00",
                "set interfaces lo0 unit 0 family inet6 address 2001:db8:c::3/128",
                "set interfaces ge-0/0/0 unit 0 family iso",
                "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:23::2/64",
                "set protocols isis level 1 disable",
                "set protocols isis interface lo0.0 passive",
                "set protocols isis interface ge-0/0/0.0",
            ],
        );

        // R1 (L1-only) gets R2 loopback (pref 15) + ATT-bit ::/0 default (pref 15)
        let r1_def = topo.devices[&r1]
            .dynamic_routes_v6
            .iter()
            .find(|r| r.prefix == "::/0".parse().unwrap())
            .expect("L1-only R1 must receive ATT-bit ::/0 default from L1/L2 R2");
        assert_eq!(r1_def.protocol, RoutingProtocol::Isis);
        assert_eq!(r1_def.preference, 15);

        // R3 (L2-only) receives R1's L1-leaked IPv6 loopback (pref 18)
        let r3_to_r1 = topo.devices[&r3]
            .dynamic_routes_v6
            .iter()
            .find(|r| r.prefix == "2001:db8:a::1/128".parse().unwrap())
            .expect("L2 R3 must learn L1-leaked IPv6 loopback from R1");
        assert_eq!(r3_to_r1.protocol, RoutingProtocol::Isis);
        assert_eq!(r3_to_r1.preference, 18);
    }

    #[test]
    fn unit_6pe_and_6vpe_over_ipv4_mpls_ldp_core() {
        let mut topo = Topology::new();
        let pe1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
        let p = topo.add_device(DeviceKind::Router, [100.0, 0.0]);
        let pe2 = topo.add_device(DeviceKind::Router, [200.0, 0.0]);
        let ce1 = topo.add_device(DeviceKind::Router, [0.0, 100.0]);
        let ce2 = topo.add_device(DeviceKind::Router, [200.0, 100.0]);

        topo.connect(pe1, "ge-0/0/0", p, "ge-0/0/0").unwrap();
        topo.connect(p, "ge-0/0/1", pe2, "ge-0/0/0").unwrap();
        topo.connect(pe1, "ge-0/0/1", ce1, "ge-0/0/0").unwrap();
        topo.connect(pe2, "ge-0/0/1", ce2, "ge-0/0/0").unwrap();

        apply_cmds(
            &mut topo,
            ce1,
            &["set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:ce1::2/64"],
        );
        apply_cmds(
            &mut topo,
            ce2,
            &["set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:ce2::2/64"],
        );
        apply_cmds(
            &mut topo,
            p,
            &[
                "set routing-options router-id 2.2.2.2",
                "set interfaces lo0 unit 0 family inet address 2.2.2.2/32",
                "set interfaces ge-0/0/0 unit 0 family inet address 10.0.12.2/30",
                "set interfaces ge-0/0/0 unit 0 family mpls",
                "set interfaces ge-0/0/1 unit 0 family inet address 10.0.23.1/30",
                "set interfaces ge-0/0/1 unit 0 family mpls",
                "set protocols ospf area 0.0.0.0 interface all",
                "set protocols mpls interface all",
                "set protocols ldp interface all",
            ],
        );
        apply_cmds(
            &mut topo,
            pe1,
            &[
                "set routing-options router-id 1.1.1.1",
                "set routing-options autonomous-system 65000",
                "set interfaces lo0 unit 0 family inet address 1.1.1.1/32",
                "set interfaces lo0 unit 0 family inet6 address 2001:db8:fe01::1/128",
                "set interfaces ge-0/0/0 unit 0 family inet address 10.0.12.1/30",
                "set interfaces ge-0/0/0 unit 0 family mpls",
                "set interfaces ge-0/0/1 unit 0 family inet6 address 2001:db8:ce1::1/64",
                "set protocols ospf area 0.0.0.0 interface ge-0/0/0.0",
                "set protocols ospf area 0.0.0.0 interface lo0.0 passive",
                "set protocols mpls ipv6-tunneling",
                "set protocols mpls interface ge-0/0/0.0",
                "set protocols ldp interface ge-0/0/0.0",
                "set policy-options policy-statement EXP6 term 1 from protocol direct",
                "set policy-options policy-statement EXP6 term 1 then accept",
                "set protocols bgp group CORE type internal",
                "set protocols bgp group CORE local-address 1.1.1.1",
                "set protocols bgp group CORE family inet6 labeled-unicast explicit-null",
                "set protocols bgp group CORE family inet6-vpn unicast",
                "set protocols bgp group CORE export EXP6",
                "set protocols bgp group CORE neighbor 3.3.3.3",
                "set routing-instances CUST instance-type vrf",
                "set routing-instances CUST interface ge-0/0/1.0",
                "set routing-instances CUST route-distinguisher 65000:1",
                "set routing-instances CUST vrf-target target:65000:100",
            ],
        );
        apply_cmds(
            &mut topo,
            pe2,
            &[
                "set routing-options router-id 3.3.3.3",
                "set routing-options autonomous-system 65000",
                "set interfaces lo0 unit 0 family inet address 3.3.3.3/32",
                "set interfaces lo0 unit 0 family inet6 address 2001:db8:fe02::3/128",
                "set interfaces ge-0/0/0 unit 0 family inet address 10.0.23.2/30",
                "set interfaces ge-0/0/0 unit 0 family mpls",
                "set interfaces ge-0/0/1 unit 0 family inet6 address 2001:db8:ce2::1/64",
                "set protocols ospf area 0.0.0.0 interface ge-0/0/0.0",
                "set protocols ospf area 0.0.0.0 interface lo0.0 passive",
                "set protocols mpls ipv6-tunneling",
                "set protocols mpls interface ge-0/0/0.0",
                "set protocols ldp interface ge-0/0/0.0",
                "set policy-options policy-statement EXP6 term 1 from protocol direct",
                "set policy-options policy-statement EXP6 term 1 then accept",
                "set protocols bgp group CORE type internal",
                "set protocols bgp group CORE local-address 3.3.3.3",
                "set protocols bgp group CORE family inet6 labeled-unicast explicit-null",
                "set protocols bgp group CORE family inet6-vpn unicast",
                "set protocols bgp group CORE export EXP6",
                "set protocols bgp group CORE neighbor 1.1.1.1",
                "set routing-instances CUST instance-type vrf",
                "set routing-instances CUST interface ge-0/0/1.0",
                "set routing-instances CUST route-distinguisher 65000:2",
                "set routing-instances CUST vrf-target target:65000:100",
            ],
        );

        // 1. Verify 6PE in inet6.0: PE1 -> PE2's global lo0 IPv6 with [outer_ldp_label, 2]
        let pe1_6pe = topo.devices[&pe1]
            .dynamic_routes_v6
            .iter()
            .find(|r| r.vrf.is_none() && r.prefix == "2001:db8:fe02::3/128".parse().unwrap())
            .expect("PE1 must install 6PE route to PE2 lo0 in inet6.0");
        assert_eq!(pe1_6pe.protocol, RoutingProtocol::Bgp);
        assert_eq!(pe1_6pe.preference, 170);
        assert_eq!(
            pe1_6pe.next_hop_ip,
            Ipv4Addr::new(10, 0, 12, 2).to_ipv6_mapped()
        );
        assert_eq!(pe1_6pe.mpls_push_labels.len(), 2);
        assert_eq!(pe1_6pe.mpls_push_labels[1], 2);
        assert!(matches!(
            topo.devices[&pe2].mpls_lfib.get(&2).map(|e| &e.action),
            Some(MplsAction::Pop { .. })
        ));

        // 2. Verify 6VPE in CUST.inet6.0: PE1 -> PE2's VRF CE2 subnet with [outer_ldp_label, svc_label]
        let pe1_6vpe = topo.devices[&pe1]
            .dynamic_routes_v6
            .iter()
            .find(|r| {
                r.vrf.as_deref() == Some("CUST")
                    && r.prefix == "2001:db8:ce2::/64".parse().unwrap()
            })
            .expect("PE1 must install 6VPE route to CE2 in CUST.inet6.0");
        assert_eq!(pe1_6vpe.protocol, RoutingProtocol::L3Vpn);
        assert_eq!(pe1_6vpe.preference, 170);
        assert_eq!(
            pe1_6vpe.next_hop_ip,
            Ipv4Addr::new(10, 0, 12, 2).to_ipv6_mapped()
        );
        assert_eq!(pe1_6vpe.mpls_push_labels.len(), 2);
        let svc_lbl = pe1_6vpe.mpls_push_labels[1];
        assert!(matches!(
            topo.devices[&pe2].mpls_lfib.get(&svc_lbl).map(|e| &e.action),
            Some(MplsAction::PopVrf { vrf_name, .. }) if vrf_name == "CUST"
        ));

        // 3. Negative: removing `protocols mpls ipv6-tunneling` removes 6PE route & label 2 LFIB
        apply_cmds(&mut topo, pe1, &["delete protocols mpls ipv6-tunneling"]);
        assert!(!topo.devices[&pe1]
            .dynamic_routes_v6
            .iter()
            .any(|r| r.vrf.is_none() && r.prefix == "2001:db8:fe02::3/128".parse().unwrap()));
        assert!(!topo.devices[&pe1].mpls_lfib.contains_key(&2));
    }
}
