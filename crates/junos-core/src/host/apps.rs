use std::collections::{BTreeSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::engine::{
    iface_egress_vlan, make_mpls_stack, mpls_no_propagate_ttl, HttpProbeResult, PacketTraceRecord,
    SimEngine, SimMode,
};
use crate::host::state::{
    evaluate_ipv6_firewall, EmailMessage, FirewallAction, FirewallProto,
};
use crate::junos::ConfigNode;
use crate::model::{
    Device, DeviceId, DeviceKind, Ipv4Cidr, MacAddr, SwitchPortMode, Topology,
};
use crate::packet::{
    default_tcp_flags_for, DnsOp, DnsPacket, Dot1QTag, EthernetFrame, Ipv6Packet, L2Payload,
    L3Payload, MplsLabel, ServiceProto, TcpFlags, ETHERTYPE_IPV6, ETHERTYPE_MPLS,
};
use crate::protocols::firewall_policy::FirewallEvalResult;
use crate::protocols::security::SecurityPolicyAction;
use crate::protocols::types::{FirewallActionKind, MplsAction};

#[derive(Debug, Clone)]
pub enum BrowserFetchResult {
    AcDashboard {
        ac_id: DeviceId,
        ac_name: String,
    },
    WebPage {
        server_name: String,
        title: String,
        body: String,
        status_code: u16,
    },
    Error(String),
}

pub(crate) fn insert_dns_cache_v4(topo: &mut Topology, src_dev: DeviceId, host: &str, ip: Ipv4Addr) {
    let key = host.trim().to_ascii_lowercase();
    if let Some(h) = topo
        .devices
        .get_mut(&src_dev)
        .and_then(|d| d.host.as_mut())
    {
        h.dns_cache.retain(|k, _| !k.eq_ignore_ascii_case(&key));
        h.dns_cache.insert(key, ip);
    }
}

pub(crate) fn insert_dns_cache_v6(topo: &mut Topology, src_dev: DeviceId, host: &str, ip: Ipv6Addr) {
    let key = host.trim().to_ascii_lowercase();
    if let Some(h) = topo
        .devices
        .get_mut(&src_dev)
        .and_then(|d| d.host.as_mut())
    {
        h.ipv6_dns_cache
            .retain(|k, _| !k.eq_ignore_ascii_case(&key));
        h.ipv6_dns_cache.insert(key, ip);
    }
}

fn lookup_dns_cache_v4(topo: &Topology, src_dev: DeviceId, host: &str) -> Option<Ipv4Addr> {
    let h = topo.devices.get(&src_dev).and_then(|d| d.host.as_ref())?;
    let low = host.to_ascii_lowercase();
    h.dns_cache.get(&low).copied().or_else(|| {
        h.dns_cache
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(host))
            .map(|(_, &ip)| ip)
    })
}

fn lookup_dns_cache_v6(topo: &Topology, src_dev: DeviceId, host: &str) -> Option<Ipv6Addr> {
    let h = topo.devices.get(&src_dev).and_then(|d| d.host.as_ref())?;
    let low = host.to_ascii_lowercase();
    h.ipv6_dns_cache.get(&low).copied().or_else(|| {
        h.ipv6_dns_cache
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(host))
            .map(|(_, &ip)| ip)
    })
}

fn own_v4_ip(dev: &Device) -> Ipv4Addr {
    dev.primary_l3_ips()
        .first()
        .map(|(_, c)| c.addr)
        .or_else(|| {
            dev.host
                .as_ref()
                .and_then(|h| h.eth0_ip.or(h.wlan_ip).map(|c| c.addr))
        })
        .unwrap_or(Ipv4Addr::LOCALHOST)
}

fn own_v6_ip(dev: &Device) -> Ipv6Addr {
    let ips = dev.primary_l3_ipv6s();
    ips.iter()
        .find(|(_, c)| !c.addr.is_unicast_link_local())
        .or_else(|| ips.first())
        .map(|(_, c)| c.addr)
        .or_else(|| {
            dev.host
                .as_ref()
                .and_then(|h| h.eth0_ipv6.or(h.wlan_ipv6).map(|c| c.addr))
        })
        .unwrap_or(Ipv6Addr::LOCALHOST)
}

#[derive(Debug, Clone)]
struct V6RouteMatch {
    egress_if: String,
    next_hop_ip: Ipv6Addr,
    egress_vlan: Option<u16>,
    src_ip: Ipv6Addr,
    mpls_push_labels: Vec<u32>,
}

#[derive(Debug, Clone)]
enum V6RouteResolution {
    Forward(V6RouteMatch),
    Discard,
    Reject,
}

fn is_svi_name(if_name: &str) -> bool {
    if_name.starts_with("irb.") || if_name.starts_with("vlan.")
}

fn physical_base_if(if_name: &str) -> &str {
    if if_name.starts_with("irb.")
        || if_name.starts_with("vlan.")
        || if_name.starts_with("st0.")
        || if_name.starts_with("lo0")
    {
        return if_name;
    }
    if_name.split('.').next().unwrap_or(if_name)
}

fn link_local_from_mac_v6(mac: MacAddr) -> Ipv6Addr {
    let m = mac.0;
    Ipv6Addr::new(
        0xfe80,
        0,
        0,
        0,
        u16::from_be_bytes([m[0] ^ 0x02, m[1]]),
        u16::from_be_bytes([m[2], 0xff]),
        u16::from_be_bytes([0xfe, m[3]]),
        u16::from_be_bytes([m[4], m[5]]),
    )
}

fn iface_owns_v6_nh(dev: &Device, iface: &crate::model::Interface, expected_ip: Ipv6Addr) -> bool {
    iface.ipv6.iter().any(|c| c.addr == expected_ip)
        || (link_local_from_mac_v6(iface.mac) == expected_ip
            && (!iface.ipv6.is_empty() || (dev.kind.can_forward_ip() && iface.is_up())))
}

fn resolve_v6_route_for_probe(dev: &Device, dst_ip: Ipv6Addr) -> Option<V6RouteResolution> {
    match SimEngine::resolve_v6_route_for_host_in_vrf(dev, None, dst_ip) {
        Some(Ok(r)) => Some(V6RouteResolution::Forward(V6RouteMatch {
            egress_if: r.egress_if,
            next_hop_ip: r.next_hop_ip,
            egress_vlan: r.egress_vlan,
            src_ip: r.src_ip,
            mpls_push_labels: r.mpls_push_labels,
        })),
        Some(Err("discard")) => Some(V6RouteResolution::Discard),
        Some(Err(_)) => Some(V6RouteResolution::Reject),
        None => None,
    }
}

fn port_accepts_vlan(mode: &SwitchPortMode, tag: Option<u16>) -> Option<u16> {
    match (mode, tag) {
        // Access ports accept ONLY untagged frames; tagged frames are dropped (matching engine.rs).
        (SwitchPortMode::Access { vlan_id }, None) => Some(*vlan_id),
        (SwitchPortMode::Access { .. }, Some(_)) => None,
        // Trunk ports accept tagged frames whose VID is in allowed_vlans.
        (SwitchPortMode::Trunk { allowed_vlans, .. }, Some(v)) if allowed_vlans.contains(&v) => {
            Some(v)
        }
        // Trunk ports accept untagged frames ONLY when `native_vlan` is explicitly configured
        // (never defaulting to VLAN 1 when `native_vlan` is None, matching engine.rs).
        (
            SwitchPortMode::Trunk {
                native_vlan: Some(nvid),
                ..
            },
            None,
        ) => Some(*nvid),
        _ => None,
    }
}

fn port_egress_tag_for_vlan(mode: &SwitchPortMode, vid: u16) -> Option<Option<u16>> {
    match mode {
        SwitchPortMode::Access { vlan_id } if *vlan_id == vid => Some(None),
        SwitchPortMode::Trunk {
            allowed_vlans,
            native_vlan,
        } if allowed_vlans.contains(&vid) || *native_vlan == Some(vid) => {
            if *native_vlan == Some(vid) {
                Some(None)
            } else {
                Some(Some(vid))
            }
        }
        _ => None,
    }
}

fn is_port_blocked_l2(
    dev: &Device,
    phys_if: &str,
    vlan_id: Option<u16>,
    src_mac: MacAddr,
) -> bool {
    if crate::protocols::stp_lag::is_stp_blocking_for_vlan(dev, phys_if, vlan_id) {
        return true;
    }
    if let Some(ae) = dev.lag_members.get(phys_if) {
        if crate::protocols::stp_lag::is_stp_blocking_for_vlan(dev, ae, vlan_id) {
            return true;
        }
    }
    if let Some(dot1x) = dev.dot1x_ports.get(phys_if) {
        if dot1x.enabled && !dot1x.authenticated_macs.contains_key(&src_mac) {
            return true;
        }
    }
    false
}

/// Resolves the logical L3 ingress interface on `dev` receiving a frame on `phys_if` with `vlan_tag`.
fn resolve_l3_ingress_if_v6(
    dev: &Device,
    phys_if: &str,
    vlan_tag: Option<u16>,
    expected_ip: Ipv6Addr,
) -> Option<String> {
    if let Some(vid) = vlan_tag {
        // Sub-interface on physical port or LAG bundle
        let sub_direct = format!("{phys_if}.{vid}");
        if dev
            .interfaces
            .get(&sub_direct)
            .is_some_and(|i| i.is_up() && iface_owns_v6_nh(dev, i, expected_ip))
        {
            return Some(sub_direct);
        }
        if let Some(ae) = dev.lag_members.get(phys_if) {
            let sub_ae = format!("{ae}.{vid}");
            if dev
                .interfaces
                .get(&sub_ae)
                .is_some_and(|i| i.is_up() && iface_owns_v6_nh(dev, i, expected_ip))
            {
                return Some(sub_ae);
            }
        }
    }

    // SVI interface for switched VLAN
    if let Some(iface) = dev.interfaces.get(phys_if) {
        if let Some(vid) = port_accepts_vlan(&iface.port_mode, vlan_tag) {
            if let Some(svi_name) = dev.vlans.get(&vid).and_then(|v| v.l3_interface.as_deref()) {
                if dev
                    .interfaces
                    .get(svi_name)
                    .is_some_and(|i| i.is_up() && iface_owns_v6_nh(dev, i, expected_ip))
                {
                    return Some(svi_name.to_string());
                }
            }
            for prefix in ["irb", "vlan"] {
                let cand = format!("{prefix}.{vid}");
                if dev
                    .interfaces
                    .get(&cand)
                    .is_some_and(|i| i.is_up() && iface_owns_v6_nh(dev, i, expected_ip))
                {
                    return Some(cand);
                }
            }
        }
    }

    if let Some(ae) = dev.lag_members.get(phys_if) {
        if dev
            .interfaces
            .get(ae)
            .is_some_and(|i| i.is_up() && iface_owns_v6_nh(dev, i, expected_ip))
        {
            return Some(ae.clone());
        }
    }

    if dev
        .interfaces
        .get(phys_if)
        .is_some_and(|i| i.is_up() && iface_owns_v6_nh(dev, i, expected_ip))
    {
        return Some(phys_if.to_string());
    }

    // Fallback: any logical interface matching expected_ip on a routed port
    if dev
        .interfaces
        .get(phys_if)
        .is_some_and(|i| i.is_up() && matches!(i.port_mode, SwitchPortMode::Routed))
        && dev
            .primary_l3_ipv6s()
            .iter()
            .any(|(_, c)| c.addr == expected_ip)
    {
        return Some(phys_if.to_string());
    }
    None
}

/// Traverses the L2 broadcast domain from `(from_dev, egress_if, egress_vlan)` to locate the L3
/// peer owning `next_hop_ip`, respecting link state, VLAN access/trunk rules, STP blocking, and 802.1X.
fn find_l2_peer_v6(
    topo: &Topology,
    from_dev: DeviceId,
    egress_if: &str,
    egress_vlan: Option<u16>,
    next_hop_ip: Ipv6Addr,
) -> Option<(DeviceId, String, MacAddr)> {
    let start_dev = topo.devices.get(&from_dev)?;
    let src_mac = start_dev
        .interfaces
        .get(egress_if)
        .or_else(|| start_dev.interfaces.get(physical_base_if(egress_if)))
        .map(|i| i.mac)
        .unwrap_or(MacAddr::ZERO);

    let mut queue: VecDeque<(DeviceId, String, Option<u16>)> = VecDeque::new();
    let mut visited: BTreeSet<(DeviceId, String, Option<u16>)> = BTreeSet::new();

    // Seed physical egress port(s) from the originating L3 device
    if is_svi_name(egress_if) {
        let vid = egress_vlan.or_else(|| start_dev.svi_vlan_id(egress_if))?;
        for iface in start_dev.physical_interfaces() {
            if !iface.is_up() || is_port_blocked_l2(start_dev, &iface.name, Some(vid), src_mac) {
                continue;
            }
            if let Some(out_tag) = port_egress_tag_for_vlan(&iface.port_mode, vid) {
                queue.push_back((from_dev, iface.name.clone(), out_tag));
            }
        }
    } else if egress_if == "wlan0" {
        if let Some(ap_id) = start_dev.host.as_ref().and_then(|h| h.wlan_connected_ap) {
            let ssid_vlan = start_dev
                .host
                .as_ref()
                .and_then(|h| h.wlan_ssid.as_deref())
                .and_then(|ssid| {
                    let ac_id = topo
                        .devices
                        .get(&ap_id)
                        .and_then(|ap| ap.ap.as_ref())
                        .and_then(|a| a.adopted_by)?;
                    topo.devices
                        .get(&ac_id)
                        .and_then(|ac| ac.ac.as_ref())
                        .and_then(|a| a.wlans.iter().find(|w| w.enabled && w.ssid == ssid))
                        .map(|w| w.vlan_id)
                });
            let ap_tag = ssid_vlan.filter(|&v| v > 1);
            queue.push_back((ap_id, "ge-0/0/0".to_string(), ap_tag));
        }
    } else {
        let base = physical_base_if(egress_if);
        if base.starts_with("ae") {
            for (phys, ae) in &start_dev.lag_members {
                if ae == base && start_dev.interfaces.get(phys).is_some_and(|i| i.is_up()) {
                    queue.push_back((from_dev, phys.clone(), egress_vlan));
                }
            }
        } else if start_dev.interfaces.get(base).is_some_and(|i| i.is_up()) {
            queue.push_back((from_dev, base.to_string(), egress_vlan));
        }
    }

    while let Some((cur_dev_id, out_phys, out_tag)) = queue.pop_front() {
        if !visited.insert((cur_dev_id, out_phys.clone(), out_tag)) {
            continue;
        }
        for link in topo.links.values() {
            if !link.up {
                continue;
            }
            let peer = if link.a_dev == cur_dev_id && link.a_if == out_phys {
                Some((link.b_dev, link.b_if.as_str()))
            } else if link.b_dev == cur_dev_id && link.b_if == out_phys {
                Some((link.a_dev, link.a_if.as_str()))
            } else {
                None
            };
            let Some((peer_id, peer_phys)) = peer else {
                continue;
            };
            if peer_id == from_dev {
                continue;
            }
            let Some(peer_dev) = topo.devices.get(&peer_id) else {
                continue;
            };
            let Some(peer_iface) = peer_dev.interfaces.get(peer_phys) else {
                continue;
            };
            let ingress_vid = port_accepts_vlan(&peer_iface.port_mode, out_tag).or(out_tag);
            if !peer_iface.is_up()
                || is_port_blocked_l2(peer_dev, peer_phys, ingress_vid, src_mac)
            {
                continue;
            }

            // Check if this peer owns `next_hop_ip` on the receiving L3/SVI interface
            if let Some(logical_if) =
                resolve_l3_ingress_if_v6(peer_dev, peer_phys, out_tag, next_hop_ip)
            {
                let dst_mac = peer_dev
                    .interfaces
                    .get(&logical_if)
                    .map(|i| i.mac)
                    .unwrap_or(peer_iface.mac);
                return Some((peer_id, logical_if, dst_mac));
            }

            // Check wireless clients associated to a Wireless AP
            if peer_dev.kind == DeviceKind::WirelessAp {
                for client in topo.devices.values() {
                    if client
                        .host
                        .as_ref()
                        .is_some_and(|h| h.wlan_connected_ap == Some(peer_id))
                        && client
                            .interfaces
                            .get("wlan0")
                            .is_some_and(|w| w.is_up() && w.ipv6.iter().any(|c| c.addr == next_hop_ip))
                    {
                        let dst_mac = client.interfaces["wlan0"].mac;
                        return Some((client.id, "wlan0".to_string(), dst_mac));
                    }
                }
            }

            // Continue switching across L2 bridge ports if `peer_phys` is switched
            if let Some(vid) = port_accepts_vlan(&peer_iface.port_mode, out_tag) {
                let in_lag = peer_dev.lag_members.get(peer_phys);
                for other_if in peer_dev.physical_interfaces() {
                    if other_if.name == peer_phys || !other_if.is_up() {
                        continue;
                    }
                    if in_lag.is_some() && peer_dev.lag_members.get(&other_if.name) == in_lag {
                        continue;
                    }
                    if is_port_blocked_l2(peer_dev, &other_if.name, Some(vid), src_mac) {
                        continue;
                    }
                    if let Some(next_tag) = port_egress_tag_for_vlan(&other_if.port_mode, vid) {
                        queue.push_back((peer_id, other_if.name.clone(), next_tag));
                    }
                }
            }
        }
    }

    None
}

/// Resolves the logical L3 IPv4 ingress interface on `dev` receiving a frame on `phys_if`
/// (used for 6PE / 6VPE MPLS hops across IPv4-only LDP cores).
fn resolve_l3_ingress_if_v4(
    dev: &Device,
    phys_if: &str,
    vlan_tag: Option<u16>,
    expected_ip: Ipv4Addr,
) -> Option<String> {
    let owns_v4 = |i: &crate::model::Interface| i.is_up() && i.ipv4.iter().any(|c| c.addr == expected_ip);
    if let Some(vid) = vlan_tag {
        let sub_direct = format!("{phys_if}.{vid}");
        if dev.interfaces.get(&sub_direct).is_some_and(owns_v4) {
            return Some(sub_direct);
        }
        if let Some(ae) = dev.lag_members.get(phys_if) {
            let sub_ae = format!("{ae}.{vid}");
            if dev.interfaces.get(&sub_ae).is_some_and(owns_v4) {
                return Some(sub_ae);
            }
        }
    }
    if let Some(iface) = dev.interfaces.get(phys_if) {
        if let Some(vid) = port_accepts_vlan(&iface.port_mode, vlan_tag) {
            if let Some(svi_name) = dev.vlans.get(&vid).and_then(|v| v.l3_interface.as_deref()) {
                if dev.interfaces.get(svi_name).is_some_and(owns_v4) {
                    return Some(svi_name.to_string());
                }
            }
            for prefix in ["irb", "vlan"] {
                let cand = format!("{prefix}.{vid}");
                if dev.interfaces.get(&cand).is_some_and(owns_v4) {
                    return Some(cand);
                }
            }
        }
    }
    if let Some(ae) = dev.lag_members.get(phys_if) {
        if dev.interfaces.get(ae).is_some_and(owns_v4) {
            return Some(ae.clone());
        }
    }
    if dev.interfaces.get(phys_if).is_some_and(owns_v4) {
        return Some(phys_if.to_string());
    }
    if dev
        .interfaces
        .get(phys_if)
        .is_some_and(|i| i.is_up() && matches!(i.port_mode, SwitchPortMode::Routed))
        && dev.primary_l3_ips().iter().any(|(_, c)| c.addr == expected_ip)
    {
        return Some(phys_if.to_string());
    }
    None
}

/// Traverses the L2 broadcast domain from `(from_dev, egress_if, egress_vlan)` to locate the
/// IPv4 L3/MPLS peer owning `next_hop_ip`.
fn find_l2_peer_v4(
    topo: &Topology,
    from_dev: DeviceId,
    egress_if: &str,
    egress_vlan: Option<u16>,
    next_hop_ip: Ipv4Addr,
) -> Option<(DeviceId, String, MacAddr)> {
    let start_dev = topo.devices.get(&from_dev)?;
    let src_mac = start_dev
        .interfaces
        .get(egress_if)
        .or_else(|| start_dev.interfaces.get(physical_base_if(egress_if)))
        .map(|i| i.mac)
        .unwrap_or(MacAddr::ZERO);

    let mut queue: VecDeque<(DeviceId, String, Option<u16>)> = VecDeque::new();
    let mut visited: BTreeSet<(DeviceId, String, Option<u16>)> = BTreeSet::new();

    if is_svi_name(egress_if) {
        let vid = egress_vlan.or_else(|| start_dev.svi_vlan_id(egress_if))?;
        for iface in start_dev.physical_interfaces() {
            if !iface.is_up() || is_port_blocked_l2(start_dev, &iface.name, Some(vid), src_mac) {
                continue;
            }
            if let Some(out_tag) = port_egress_tag_for_vlan(&iface.port_mode, vid) {
                queue.push_back((from_dev, iface.name.clone(), out_tag));
            }
        }
    } else {
        let base = physical_base_if(egress_if);
        if base.starts_with("ae") {
            for (phys, ae) in &start_dev.lag_members {
                if ae == base && start_dev.interfaces.get(phys).is_some_and(|i| i.is_up()) {
                    queue.push_back((from_dev, phys.clone(), egress_vlan));
                }
            }
        } else if start_dev.interfaces.get(base).is_some_and(|i| i.is_up()) {
            queue.push_back((from_dev, base.to_string(), egress_vlan));
        }
    }

    while let Some((cur_dev_id, out_phys, out_tag)) = queue.pop_front() {
        if !visited.insert((cur_dev_id, out_phys.clone(), out_tag)) {
            continue;
        }
        for link in topo.links.values() {
            if !link.up {
                continue;
            }
            let peer = if link.a_dev == cur_dev_id && link.a_if == out_phys {
                Some((link.b_dev, link.b_if.as_str()))
            } else if link.b_dev == cur_dev_id && link.b_if == out_phys {
                Some((link.a_dev, link.a_if.as_str()))
            } else {
                None
            };
            let Some((peer_id, peer_phys)) = peer else {
                continue;
            };
            if peer_id == from_dev {
                continue;
            }
            let Some(peer_dev) = topo.devices.get(&peer_id) else {
                continue;
            };
            let Some(peer_iface) = peer_dev.interfaces.get(peer_phys) else {
                continue;
            };
            let ingress_vid = port_accepts_vlan(&peer_iface.port_mode, out_tag).or(out_tag);
            if !peer_iface.is_up()
                || is_port_blocked_l2(peer_dev, peer_phys, ingress_vid, src_mac)
            {
                continue;
            }

            if let Some(logical_if) =
                resolve_l3_ingress_if_v4(peer_dev, peer_phys, out_tag, next_hop_ip)
            {
                let dst_mac = peer_dev
                    .interfaces
                    .get(&logical_if)
                    .map(|i| i.mac)
                    .unwrap_or(peer_iface.mac);
                return Some((peer_id, logical_if, dst_mac));
            }

            if let Some(vid) = port_accepts_vlan(&peer_iface.port_mode, out_tag) {
                let in_lag = peer_dev.lag_members.get(peer_phys);
                for other_if in peer_dev.physical_interfaces() {
                    if other_if.name == peer_phys || !other_if.is_up() {
                        continue;
                    }
                    if in_lag.is_some() && peer_dev.lag_members.get(&other_if.name) == in_lag {
                        continue;
                    }
                    if is_port_blocked_l2(peer_dev, &other_if.name, Some(vid), src_mac) {
                        continue;
                    }
                    if let Some(next_tag) = port_egress_tag_for_vlan(&other_if.port_mode, vid) {
                        queue.push_back((peer_id, other_if.name.clone(), next_tag));
                    }
                }
            }
        }
    }
    None
}

struct MplsExitV6 {
    dev_id: DeviceId,
    in_if: String,
    prev_src_mac: MacAddr,
    dst_mac: MacAddr,
    vrf_override: Option<String>,
    pop_decision: Option<String>,
}

/// Forwards an IPv6 L4 probe across a 6PE / 6VPE IPv4 MPLS LDP core (`Swap`, `PHP`,
/// Explicit Null Label `2`, and `PopVrf`), returning control to `probe_ipv6_l4` at the
/// egress PE so SRX zones, `junos-host`, firewall filters, and CE forwarding run normally.
#[allow(clippy::too_many_arguments)]
fn traverse_mpls_core_v6(
    topo: &Topology,
    engine: &mut SimEngine,
    start_dev_id: DeviceId,
    start_egress_if: &str,
    start_egress_vlan: Option<u16>,
    start_v4_nh: Ipv4Addr,
    push_labels: &[u32],
    pkt_src: Ipv6Addr,
    pkt_dst: Ipv6Addr,
    hop_limit: &mut u8,
    next_header: u8,
    payload: &L3Payload,
) -> Result<MplsExitV6, String> {
    let start_dev = topo
        .devices
        .get(&start_dev_id)
        .ok_or_else(|| "Ingress PE device missing".to_string())?;
    let mut stack = make_mpls_stack(push_labels, *hop_limit, mpls_no_propagate_ttl(start_dev));
    let mut cur_dev_id = start_dev_id;
    let mut cur_egress_if = start_egress_if.to_string();
    let mut cur_egress_vlan = start_egress_vlan;
    let mut cur_v4_nh = start_v4_nh;

    for _mpls_hop in 0..16 {
        let m_src_mac = topo
            .devices
            .get(&cur_dev_id)
            .and_then(|d| {
                d.interfaces
                    .get(&cur_egress_if)
                    .or_else(|| d.interfaces.get(physical_base_if(&cur_egress_if)))
                    .map(|i| i.mac)
            })
            .unwrap_or(MacAddr::ZERO);
        let Some((p_dev_id, p_in_if, p_dst_mac)) = find_l2_peer_v4(
            topo,
            cur_dev_id,
            &cur_egress_if,
            cur_egress_vlan,
            cur_v4_nh,
        ) else {
            return Err(format!(
                "MPLS IPv6 next-hop {cur_v4_nh} unreachable from {}",
                topo.devices
                    .get(&cur_dev_id)
                    .map(|d| d.name.as_str())
                    .unwrap_or("PE")
            ));
        };

        let p_dev = topo
            .devices
            .get(&p_dev_id)
            .ok_or_else(|| "MPLS transit/egress device missing".to_string())?;

        if stack.is_empty() {
            return Ok(MplsExitV6 {
                dev_id: p_dev_id,
                in_if: p_in_if,
                prev_src_mac: m_src_mac,
                dst_mac: p_dst_mac,
                vrf_override: None,
                pop_decision: None,
            });
        }

        let in_stack = stack.clone();
        let top = stack.remove(0);
        let no_prop = mpls_no_propagate_ttl(p_dev);

        // RFC 4798 (6PE): Label 2 is IPv6 Explicit Null -> pop and hand off to global inet6.0
        if top.label == 2 {
            let local_v6_if = p_dev
                .l3_ipv6s_in_vrf(None)
                .into_iter()
                .find(|(_, cidr)| cidr.addr == pkt_dst)
                .map(|(ifn, _)| ifn);
            if let Some(v6_if) = local_v6_if {
                if !no_prop {
                    *hop_limit = (*hop_limit).min(top.ttl);
                }
                let local_mac = p_dev
                    .interfaces
                    .get(&v6_if)
                    .map(|i| i.mac)
                    .unwrap_or(p_dst_mac);
                return Ok(MplsExitV6 {
                    dev_id: p_dev_id,
                    in_if: v6_if.clone(),
                    prev_src_mac: m_src_mac,
                    dst_mac: local_mac,
                    vrf_override: None,
                    pop_decision: Some(format!(
                        "MPLS Pop IPv6 Explicit Null (Label=2) -> local inet6.0 interface {v6_if} (MPLS TTL={})",
                        top.ttl
                    )),
                });
            }
            if top.ttl <= 1 {
                return Err(format!(
                    "MPLS IPv6 Explicit Null TTL expired at {}",
                    p_dev.name
                ));
            }
            if !no_prop {
                *hop_limit = (*hop_limit).min(top.ttl);
            }
            return Ok(MplsExitV6 {
                dev_id: p_dev_id,
                in_if: p_in_if,
                prev_src_mac: m_src_mac,
                dst_mac: p_dst_mac,
                vrf_override: None,
                pop_decision: Some(format!(
                    "MPLS Pop IPv6 Explicit Null (Label=2) -> inet6.0 lookup (MPLS TTL={})",
                    top.ttl
                )),
            });
        }

        let Some(lfib) = p_dev.mpls_lfib.get(&top.label) else {
            return Err(format!(
                "MPLS label {} not in LFIB on {}",
                top.label, p_dev.name
            ));
        };

        let make_mpls_frame = |fid: u64,
                               smac: MacAddr,
                               dmac: MacAddr,
                               vlan: Option<u16>,
                               labels: Vec<MplsLabel>,
                               hl: u8| {
            let etype = if labels.is_empty() {
                ETHERTYPE_IPV6
            } else {
                ETHERTYPE_MPLS
            };
            let mut f = EthernetFrame::new(
                fid,
                smac,
                dmac,
                vlan.map(|vid| Dot1QTag { vid, pcp: 0 }),
                etype,
                L2Payload::Ipv6(Ipv6Packet {
                    src_ip: pkt_src,
                    dst_ip: pkt_dst,
                    hop_limit: hl,
                    next_header,
                    payload: payload.clone(),
                }),
            );
            f.mpls_labels = labels;
            f
        };

        match &lfib.action {
            MplsAction::Swap {
                out_label,
                next_hop_ip,
                egress_if,
            } => {
                if top.ttl <= 1 {
                    return Err(format!(
                        "MPLS TTL expired at {} (Swap label {})",
                        p_dev.name, top.label
                    ));
                }
                let out_ttl = top.ttl - 1;
                let bos = stack.is_empty();
                stack.insert(
                    0,
                    MplsLabel {
                        label: *out_label,
                        exp: 0,
                        bos,
                        ttl: out_ttl,
                    },
                );
                let out_vlan = p_dev
                    .interfaces
                    .get(egress_if)
                    .and_then(|i| iface_egress_vlan(p_dev, i));
                let out_src_mac = p_dev
                    .interfaces
                    .get(egress_if)
                    .or_else(|| p_dev.interfaces.get(physical_base_if(egress_if)))
                    .map(|i| i.mac)
                    .unwrap_or(MacAddr::ZERO);
                let out_dst_mac =
                    find_l2_peer_v4(topo, p_dev_id, egress_if, out_vlan, *next_hop_ip)
                        .map(|(_, _, m)| m)
                        .unwrap_or(MacAddr::BROADCAST);
                engine.tick += 1;
                let tid = engine.alloc_trace_id();
                let in_fid = engine.alloc_frame_id();
                let out_fid = engine.alloc_frame_id();
                let in_frame = make_mpls_frame(
                    in_fid,
                    m_src_mac,
                    p_dst_mac,
                    cur_egress_vlan,
                    in_stack,
                    *hop_limit,
                );
                let out_frame = make_mpls_frame(
                    out_fid,
                    out_src_mac,
                    out_dst_mac,
                    out_vlan,
                    stack.clone(),
                    *hop_limit,
                );
                engine.push_trace_record(PacketTraceRecord {
                    id: tid,
                    tick: engine.tick,
                    frame_id: in_fid,
                    device_id: p_dev_id,
                    device_name: p_dev.name.clone(),
                    ingress_if: p_in_if,
                    inbound_frame: in_frame,
                    decisions: vec![format!(
                        "MPLS Swap {} -> {} via {} ({}) (TTL={out_ttl})",
                        top.label, out_label, egress_if, next_hop_ip
                    )],
                    outputs: vec![(egress_if.clone(), out_frame)],
                    dropped_reason: None,
                });
                cur_dev_id = p_dev_id;
                cur_egress_if = egress_if.clone();
                cur_egress_vlan = out_vlan;
                cur_v4_nh = *next_hop_ip;
            }
            MplsAction::Pop {
                next_hop_ip,
                egress_if,
            } => {
                if top.ttl <= 1 {
                    return Err(format!(
                        "MPLS TTL expired at {} (Pop label {})",
                        p_dev.name, top.label
                    ));
                }
                let out_ttl = top.ttl - 1;
                if let Some(inner) = stack.first_mut() {
                    if !no_prop {
                        inner.ttl = inner.ttl.min(out_ttl);
                    }
                } else if !no_prop {
                    *hop_limit = (*hop_limit).min(out_ttl);
                }
                let out_vlan = p_dev
                    .interfaces
                    .get(egress_if)
                    .and_then(|i| iface_egress_vlan(p_dev, i));
                let out_src_mac = p_dev
                    .interfaces
                    .get(egress_if)
                    .or_else(|| p_dev.interfaces.get(physical_base_if(egress_if)))
                    .map(|i| i.mac)
                    .unwrap_or(MacAddr::ZERO);
                let out_dst_mac =
                    find_l2_peer_v4(topo, p_dev_id, egress_if, out_vlan, *next_hop_ip)
                        .map(|(_, _, m)| m)
                        .unwrap_or(MacAddr::BROADCAST);
                engine.tick += 1;
                let tid = engine.alloc_trace_id();
                let in_fid = engine.alloc_frame_id();
                let out_fid = engine.alloc_frame_id();
                let in_frame = make_mpls_frame(
                    in_fid,
                    m_src_mac,
                    p_dst_mac,
                    cur_egress_vlan,
                    in_stack,
                    *hop_limit,
                );
                let out_frame = make_mpls_frame(
                    out_fid,
                    out_src_mac,
                    out_dst_mac,
                    out_vlan,
                    stack.clone(),
                    *hop_limit,
                );
                engine.push_trace_record(PacketTraceRecord {
                    id: tid,
                    tick: engine.tick,
                    frame_id: in_fid,
                    device_id: p_dev_id,
                    device_name: p_dev.name.clone(),
                    ingress_if: p_in_if,
                    inbound_frame: in_frame,
                    decisions: vec![format!(
                        "MPLS Pop/PHP label {} -> forwarding via {} ({}) (TTL={out_ttl})",
                        top.label, egress_if, next_hop_ip
                    )],
                    outputs: vec![(egress_if.clone(), out_frame)],
                    dropped_reason: None,
                });
                cur_dev_id = p_dev_id;
                cur_egress_if = egress_if.clone();
                cur_egress_vlan = out_vlan;
                cur_v4_nh = *next_hop_ip;
            }
            MplsAction::PopVrf { vrf_name, .. } => {
                let local_vrf_if = p_dev
                    .l3_ipv6s_in_vrf(Some(vrf_name.as_str()))
                    .into_iter()
                    .find(|(_, cidr)| cidr.addr == pkt_dst)
                    .map(|(ifn, _)| ifn);
                if let Some(vrf_if) = local_vrf_if {
                    if !no_prop {
                        *hop_limit = (*hop_limit).min(top.ttl);
                    }
                    let local_mac = p_dev
                        .interfaces
                        .get(&vrf_if)
                        .map(|i| i.mac)
                        .unwrap_or(p_dst_mac);
                    return Ok(MplsExitV6 {
                        dev_id: p_dev_id,
                        in_if: vrf_if.clone(),
                        prev_src_mac: m_src_mac,
                        dst_mac: local_mac,
                        vrf_override: Some(vrf_name.clone()),
                        pop_decision: Some(format!(
                            "MPLS PopVrf VPN label {} -> local VRF '{vrf_name}' IPv6 interface {vrf_if} (MPLS TTL={})",
                            top.label, top.ttl
                        )),
                    });
                }
                if top.ttl <= 1 {
                    return Err(format!(
                        "MPLS VPN TTL expired at {} (label {})",
                        p_dev.name, top.label
                    ));
                }
                if !no_prop {
                    *hop_limit = (*hop_limit).min(top.ttl);
                }
                return Ok(MplsExitV6 {
                    dev_id: p_dev_id,
                    in_if: p_in_if,
                    prev_src_mac: m_src_mac,
                    dst_mac: p_dst_mac,
                    vrf_override: Some(vrf_name.clone()),
                    pop_decision: Some(format!(
                        "MPLS PopVrf VPN label {} -> VRF '{vrf_name}' IPv6 lookup (MPLS TTL={})",
                        top.label, top.ttl
                    )),
                });
            }
        }
    }

    Err("MPLS hop limit exceeded while forwarding IPv6 probe".to_string())
}

#[allow(clippy::too_many_arguments)]
fn eval_junos_v6_filter(
    topo: &mut Topology,
    engine: &mut SimEngine,
    dev_id: DeviceId,
    filter_name: &str,
    src_ip: Ipv6Addr,
    dst_ip: Ipv6Addr,
    payload: &L3Payload,
    tcp_flags: Option<TcpFlags>,
    pkt_bytes: u64,
) -> FirewallEvalResult {
    engine.eval_junos_v6_filter_for_host(
        topo,
        dev_id,
        filter_name,
        src_ip,
        dst_ip,
        payload,
        tcp_flags,
        pkt_bytes,
    )
}

#[allow(clippy::too_many_arguments)]
fn push_v6_trace(
    engine: &mut SimEngine,
    dev_id: DeviceId,
    dev_name: String,
    ingress_if: String,
    src_mac: MacAddr,
    dst_mac: MacAddr,
    vlan: Option<u16>,
    pkt: Ipv6Packet,
    decisions: Vec<String>,
    outputs: Vec<(String, EthernetFrame)>,
    dropped_reason: Option<String>,
) {
    engine.tick += 1;
    let next_id = engine.alloc_trace_id();
    let next_fid = engine.alloc_frame_id();
    let frame = EthernetFrame::new(
        next_fid,
        src_mac,
        dst_mac,
        vlan.map(|vid| Dot1QTag { vid, pcp: 0 }),
        ETHERTYPE_IPV6,
        L2Payload::Ipv6(pkt),
    );
    engine.push_trace_record(PacketTraceRecord {
        id: next_id,
        tick: engine.tick,
        frame_id: next_fid,
        device_id: dev_id,
        device_name: dev_name,
        ingress_if,
        inbound_frame: frame,
        decisions,
        outputs,
        dropped_reason,
    });
}

#[derive(Debug, Clone, Copy)]
struct Ipv6L4Spec<'a> {
    next_header: u8,
    fw_proto: FirewallProto,
    src_port: u16,
    dst_port: u16,
    host_inbound_svc: &'a str,
}

/// Probes an IPv6 L4 service (TCP 80/443 or UDP 53) hop-by-hop across L2/L3 links,
/// evaluating real Junos `family inet6` filters (with full prefix-list, tcp-flags, policer,
/// log/syslog, FBF, and packet-mode context), SRX IPv6 security policies, SRX
/// `host-inbound-traffic`, and target PC IPv6 firewalls — WITHOUT emitting ICMPv6 probes.
fn probe_ipv6_l4(
    topo: &mut Topology,
    engine: &mut SimEngine,
    src_dev: DeviceId,
    dst_ip6: Ipv6Addr,
    spec: Ipv6L4Spec<'_>,
    req_payload: L3Payload,
    reply_payload: L3Payload,
) -> Result<DeviceId, String> {
    // Local / loopback delivery on the originating host itself
    let is_self = dst_ip6.is_loopback()
        || topo.devices.get(&src_dev).is_some_and(|d| {
            d.primary_l3_ipv6s()
                .iter()
                .any(|(_, c)| c.addr == dst_ip6)
        });
    if is_self {
        return Ok(src_dev);
    }

    // Respect `SimMode::Simulation`: queue the initial real IPv6 L4 frame into SimEngine
    // rather than bypassing Simulation Mode synchronously.
    if engine.mode == SimMode::Simulation {
        let sim_pkt = Ipv6Packet::new(
            Ipv6Addr::UNSPECIFIED,
            dst_ip6,
            64,
            spec.next_header,
            req_payload,
        );
        engine.originate_ipv6_packet_for_host(topo, src_dev, sim_pkt)?;
        return Err(format!(
            "[Simulation Mode] Queued IPv6 {} probe to [{dst_ip6}]:{} — click 'Step Hop' or 'Play' in Packet Inspector to trace, or switch back to Realtime mode.",
            spec.fw_proto.label(),
            spec.dst_port
        ));
    }

    let first_route = {
        let sdev = topo
            .devices
            .get(&src_dev)
            .ok_or_else(|| "Source device not found".to_string())?;
        match resolve_v6_route_for_probe(sdev, dst_ip6) {
            Some(V6RouteResolution::Forward(r)) => r,
            Some(V6RouteResolution::Discard | V6RouteResolution::Reject) => {
                return Err(format!("IPv6 route to {dst_ip6} is discarded/rejected"));
            }
            None => {
                return Err(format!("No IPv6 route to {dst_ip6}"));
            }
        }
    };
    let src_ip6 = first_route.src_ip;
    let req_tcp_flags = default_tcp_flags_for(spec.next_header, &req_payload);
    let reply_tcp_flags = default_tcp_flags_for(spec.next_header, &reply_payload);
    let probe_pkt_bytes: u64 = 104;

    let mut cur_dev_id = src_dev;
    let mut cur_route = first_route;
    let mut hop_limit = 64u8;
    let mut reached_target: Option<DeviceId> = None;

    for _hop in 0..32 {
        let (next_dev_id, in_if, src_mac, dst_mac, mpls_vrf_override, mpls_pop_decision, ingress_vlan) =
            if !cur_route.mpls_push_labels.is_empty() {
                let Some(v4_nh) = cur_route.next_hop_ip.to_ipv4_mapped() else {
                    return Err(format!(
                        "IPv6 {} probe to [{dst_ip6}]:{} failed (invalid MPLS next-hop {})",
                        spec.fw_proto.label(),
                        spec.dst_port,
                        cur_route.next_hop_ip
                    ));
                };
                let exit = traverse_mpls_core_v6(
                    topo,
                    engine,
                    cur_dev_id,
                    &cur_route.egress_if,
                    cur_route.egress_vlan,
                    v4_nh,
                    &cur_route.mpls_push_labels,
                    src_ip6,
                    dst_ip6,
                    &mut hop_limit,
                    spec.next_header,
                    &req_payload,
                )?;
                (
                    exit.dev_id,
                    exit.in_if,
                    exit.prev_src_mac,
                    exit.dst_mac,
                    exit.vrf_override,
                    exit.pop_decision,
                    None,
                )
            } else {
                let smac = topo
                    .devices
                    .get(&cur_dev_id)
                    .and_then(|d| {
                        d.interfaces
                            .get(&cur_route.egress_if)
                            .or_else(|| d.interfaces.get(physical_base_if(&cur_route.egress_if)))
                            .map(|i| i.mac)
                    })
                    .unwrap_or(MacAddr::ZERO);
                let Some((ndid, iif, dmac)) = find_l2_peer_v6(
                    topo,
                    cur_dev_id,
                    &cur_route.egress_if,
                    cur_route.egress_vlan,
                    cur_route.next_hop_ip,
                ) else {
                    return Err(format!(
                        "IPv6 {} probe to [{dst_ip6}]:{} timed out (next-hop {} unreachable)",
                        spec.fw_proto.label(),
                        spec.dst_port,
                        cur_route.next_hop_ip
                    ));
                };
                (ndid, iif, smac, dmac, None, None, cur_route.egress_vlan)
            };

        let pkt = Ipv6Packet {
            src_ip: src_ip6,
            dst_ip: dst_ip6,
            hop_limit,
            next_header: spec.next_header,
            payload: req_payload.clone(),
        };

        let (next_name, is_local, in_filter_name, can_forward, ingress_vrf) = {
            let ndev = topo
                .devices
                .get(&next_dev_id)
                .ok_or_else(|| "Next-hop device missing".to_string())?;
            let is_local = if let Some(ref vrf) = mpls_vrf_override {
                ndev.l3_ipv6s_in_vrf(Some(vrf.as_str()))
                    .iter()
                    .any(|(_, c)| c.addr == dst_ip6)
            } else {
                ndev.primary_l3_ipv6s()
                    .iter()
                    .any(|(_, c)| c.addr == dst_ip6)
            };
            let in_filter = ndev.interfaces.get(&in_if).and_then(|i| {
                i.filter_input_v6.clone().or_else(|| {
                    i.filter_input.clone().filter(|n| {
                        ndev.firewall_filters_v6.contains_key(n)
                            || ndev.firewall_filters.get(n).is_some_and(|f| f.is_v6)
                    })
                })
            });
            let ivrf = mpls_vrf_override.clone().or_else(|| {
                ndev.interfaces
                    .get(&in_if)
                    .and_then(|i| i.routing_instance.clone())
            });
            (
                ndev.name.clone(),
                is_local,
                in_filter,
                ndev.kind.can_forward_ip(),
                ivrf,
            )
        };

        let mut decisions = Vec::new();
        if let Some(pop_dec) = mpls_pop_decision {
            decisions.push(pop_dec);
        }
        let mut fbf_vrf: Option<String> = None;
        let mut filter_packet_mode = false;

        // 1. Ingress interface Junos `family inet6` filter (full context: prefix-lists, tcp-flags, policer, log, FBF, packet-mode)
        if let Some(fname) = in_filter_name {
            let eval = eval_junos_v6_filter(
                topo,
                engine,
                next_dev_id,
                &fname,
                src_ip6,
                dst_ip6,
                &pkt.payload,
                req_tcp_flags,
                probe_pkt_bytes,
            );
            if eval.action != FirewallActionKind::Accept {
                let msg = format!(
                    "Junos IPv6 firewall '{fname}' {:?} {} -> [{dst_ip6}]:{}",
                    eval.action, src_ip6, spec.dst_port
                );
                decisions.push(msg.clone());
                push_v6_trace(
                    engine,
                    next_dev_id,
                    next_name,
                    in_if,
                    src_mac,
                    dst_mac,
                    cur_route.egress_vlan,
                    pkt,
                    decisions,
                    Vec::new(),
                    Some(msg.clone()),
                );
                return Err(msg);
            }
            if let Some(ri) = eval.routing_instance {
                decisions.push(format!(
                    "Junos IPv6 FBF filter '{fname}' redirected to routing-instance '{ri}'"
                ));
                fbf_vrf = Some(ri);
            }
            if eval.packet_mode {
                decisions.push(format!(
                    "Junos IPv6 firewall '{fname}' set packet-mode bypass"
                ));
                filter_packet_mode = true;
            }
            decisions.push(format!("Junos IPv6 ingress filter '{fname}' accepted"));
        }

        if is_local {
            // 2a. Destination SRX zone host-inbound-traffic (honoring 0-zone SRX Default Deny & inet6 packet-mode)
            let host_inbound_ok = filter_packet_mode
                || topo.devices.get(&next_dev_id).is_none_or(|d| {
                    crate::engine::is_explicit_packet_mode(d, true)
                        || d.security.allows_host_inbound_service_for_kind(
                            d.kind,
                            &in_if,
                            spec.host_inbound_svc,
                        )
                });
            if !host_inbound_ok {
                let msg = format!(
                    "Security zone host-inbound-traffic denied '{}' on {in_if} ({src_ip6} -> {dst_ip6})",
                    spec.host_inbound_svc
                );
                decisions.push(msg.clone());
                push_v6_trace(
                    engine,
                    next_dev_id,
                    next_name,
                    in_if,
                    src_mac,
                    dst_mac,
                    cur_route.egress_vlan,
                    pkt,
                    decisions,
                    Vec::new(),
                    Some(msg.clone()),
                );
                return Err(msg);
            }

            // 2a-bis. Opt-in SRX `from-zone <z> to-zone junos-host` policy on IPv6 local L4 traffic
            let skip_junos_host = filter_packet_mode
                || topo
                    .devices
                    .get(&next_dev_id)
                    .is_some_and(|d| crate::engine::is_explicit_packet_mode(d, true));
            if !skip_junos_host {
                let in_zone = topo.devices.get(&next_dev_id).and_then(|d| {
                    d.security
                        .zone_name_for_interface(&in_if)
                        .map(str::to_string)
                });
                if let Some(fz) = in_zone {
                    let jh = topo.devices.get_mut(&next_dev_id).and_then(|mdev| {
                        mdev.security.evaluate_junos_host_policy_with_icmp(
                            &fz,
                            IpAddr::V6(src_ip6),
                            IpAddr::V6(dst_ip6),
                            spec.next_header,
                            spec.src_port,
                            spec.dst_port,
                            None,
                            None,
                            true,
                        )
                    });
                    if let Some((pol_name, action, log_init, _)) = jh {
                        let pname = match spec.next_header {
                            6 => "tcp",
                            17 => "udp",
                            58 => "icmpv6",
                            _ => "ip",
                        };
                        if action != SecurityPolicyAction::Permit {
                            let msg = format!(
                                "Security junos-host policy '{pol_name}' {} ({fz} -> junos-host) {} [{src_ip6}]:{} -> [{dst_ip6}]:{}",
                                action.label(),
                                spec.fw_proto.label(),
                                spec.src_port,
                                spec.dst_port
                            );
                            decisions.push(msg.clone());
                            if log_init {
                                if let Some(mdev) = topo.devices.get_mut(&next_dev_id) {
                                    mdev.security.security_logs.push(format!(
                                        "RT_FLOW_SESSION_DENY: policy={pol_name} {fz}->junos-host {pname} {src_ip6}/{} -> {dst_ip6}/{}",
                                        spec.src_port, spec.dst_port
                                    ));
                                }
                            }
                            push_v6_trace(
                                engine,
                                next_dev_id,
                                next_name,
                                in_if,
                                src_mac,
                                dst_mac,
                                cur_route.egress_vlan,
                                pkt,
                                decisions,
                                Vec::new(),
                                Some(msg.clone()),
                            );
                            return Err(msg);
                        }
                        decisions.push(format!(
                            "Security junos-host policy '{pol_name}' permit ({fz} -> junos-host)"
                        ));
                        if log_init {
                            if let Some(mdev) = topo.devices.get_mut(&next_dev_id) {
                                mdev.security.security_logs.push(format!(
                                    "RT_FLOW_SESSION_CREATE: policy={pol_name} {fz}->junos-host {pname} {src_ip6}/{} -> {dst_ip6}/{}",
                                    spec.src_port, spec.dst_port
                                ));
                            }
                        }
                    }
                }
            }

            // 2b. Destination Junos lo0 IPv6 RE input filter
            let lo0_filter = topo.devices.get(&next_dev_id).and_then(|d| {
                d.interfaces.get("lo0").and_then(|i| {
                    i.filter_input_v6.clone().or_else(|| {
                        i.filter_input.clone().filter(|n| {
                            d.firewall_filters_v6.contains_key(n)
                                || d.firewall_filters.get(n).is_some_and(|f| f.is_v6)
                        })
                    })
                })
            });
            if let Some(fname) = lo0_filter {
                let eval = eval_junos_v6_filter(
                    topo,
                    engine,
                    next_dev_id,
                    &fname,
                    src_ip6,
                    dst_ip6,
                    &pkt.payload,
                    req_tcp_flags,
                    probe_pkt_bytes,
                );
                if eval.action != FirewallActionKind::Accept {
                    let msg = format!(
                        "Junos lo0 IPv6 firewall '{fname}' {:?} {src_ip6} -> [{dst_ip6}]:{}",
                        eval.action, spec.dst_port
                    );
                    decisions.push(msg.clone());
                    push_v6_trace(
                        engine,
                        next_dev_id,
                        next_name,
                        in_if,
                        src_mac,
                        dst_mac,
                        cur_route.egress_vlan,
                        pkt,
                        decisions,
                        Vec::new(),
                        Some(msg.clone()),
                    );
                    return Err(msg);
                }
            }

            // 2c. Destination PC IPv6 host firewall (actual TCP/UDP proto & ports!)
            if let Some(target_host) = topo.devices.get(&next_dev_id).and_then(|d| d.host.as_ref()) {
                if target_host.ipv6_firewall_enabled {
                    if let Some((rule_id, FirewallAction::Deny)) = evaluate_ipv6_firewall(
                        &target_host.ipv6_firewall_rules,
                        src_ip6,
                        spec.fw_proto,
                        Some(spec.src_port),
                        Some(spec.dst_port),
                    ) {
                        let msg = format!(
                            "PC IPv6 Firewall rule #{rule_id} DENY {} port {} from {src_ip6}",
                            spec.fw_proto.label(),
                            spec.dst_port
                        );
                        decisions.push(msg.clone());
                        push_v6_trace(
                            engine,
                            next_dev_id,
                            next_name,
                            in_if,
                            src_mac,
                            dst_mac,
                            cur_route.egress_vlan,
                            pkt,
                            decisions,
                            Vec::new(),
                            Some(msg.clone()),
                        );
                        return Err(msg);
                    }
                }
            }

            decisions.push(format!(
                "Delivered IPv6 {} packet to [{dst_ip6}]:{}",
                spec.fw_proto.label(),
                spec.dst_port
            ));
            push_v6_trace(
                engine,
                next_dev_id,
                next_name,
                in_if,
                src_mac,
                dst_mac,
                cur_route.egress_vlan,
                pkt,
                decisions,
                Vec::new(),
                None,
            );
            reached_target = Some(next_dev_id);
            break;
        }

        // 3. Transit L3 forwarding checks
        if !can_forward {
            let msg = format!("End host {next_name} does not forward IPv6 packets");
            decisions.push(msg.clone());
            push_v6_trace(
                engine,
                next_dev_id,
                next_name,
                in_if,
                src_mac,
                dst_mac,
                cur_route.egress_vlan,
                pkt,
                decisions,
                Vec::new(),
                Some(msg.clone()),
            );
            return Err(msg);
        }
        if hop_limit <= 1 {
            let msg = format!("IPv6 Hop Limit expired at {next_name}");
            decisions.push(msg.clone());
            push_v6_trace(
                engine,
                next_dev_id,
                next_name,
                in_if,
                src_mac,
                dst_mac,
                cur_route.egress_vlan,
                pkt,
                decisions,
                Vec::new(),
                Some(msg.clone()),
            );
            return Err(msg);
        }
        hop_limit -= 1;

        let lookup_vrf = match fbf_vrf.as_deref() {
            Some("master" | "default" | "inet6.0") => None,
            Some(ri) => Some(ri),
            None => ingress_vrf.as_deref(),
        };
        let next_route = {
            let ndev = topo
                .devices
                .get(&next_dev_id)
                .ok_or_else(|| "Transit device missing".to_string())?;
            let resolved = if lookup_vrf.is_some() {
                match SimEngine::resolve_v6_route_for_host_in_vrf(ndev, lookup_vrf, dst_ip6) {
                    Some(Ok(r)) => Some(V6RouteResolution::Forward(V6RouteMatch {
                        egress_if: r.egress_if,
                        next_hop_ip: r.next_hop_ip,
                        egress_vlan: r.egress_vlan,
                        src_ip: r.src_ip,
                        mpls_push_labels: r.mpls_push_labels,
                    })),
                    Some(Err("discard")) => Some(V6RouteResolution::Discard),
                    Some(Err(_)) => Some(V6RouteResolution::Reject),
                    None => None,
                }
            } else {
                resolve_v6_route_for_probe(ndev, dst_ip6)
            };
            match resolved {
                Some(V6RouteResolution::Forward(r)) => r,
                Some(V6RouteResolution::Discard | V6RouteResolution::Reject) => {
                    let msg = format!("IPv6 discard/reject route matched on {next_name}");
                    decisions.push(msg.clone());
                    push_v6_trace(
                        engine,
                        next_dev_id,
                        next_name,
                        in_if,
                        src_mac,
                        dst_mac,
                        cur_route.egress_vlan,
                        pkt,
                        decisions,
                        Vec::new(),
                        Some(msg.clone()),
                    );
                    return Err(msg);
                }
                None => {
                    let msg = format!("No IPv6 route to {dst_ip6} on {next_name}");
                    decisions.push(msg.clone());
                    push_v6_trace(
                        engine,
                        next_dev_id,
                        next_name,
                        in_if,
                        src_mac,
                        dst_mac,
                        cur_route.egress_vlan,
                        pkt,
                        decisions,
                        Vec::new(),
                        Some(msg.clone()),
                    );
                    return Err(msg);
                }
            }
        };

        // 4. Transit SRX IPv6 security policy check (real L4 proto + ports, 0-zone SRX Default Deny, inet6/filter packet-mode)
        let (enforce_srx, has_policies, in_zone, out_zone, default_permit) = {
            let ndev = &topo.devices[&next_dev_id];
            let enforce = !filter_packet_mode
                && (ndev.kind == DeviceKind::Srx || ndev.security.has_security_enforcement())
                && !crate::engine::is_explicit_packet_mode(ndev, true);
            let iz = ndev
                .security
                .zone_name_for_interface(&in_if)
                .map(str::to_string);
            let oz = ndev
                .security
                .zone_name_for_interface(&next_route.egress_if)
                .map(str::to_string);
            (
                enforce,
                ndev.security.has_security_policies || !ndev.security.global_policies.is_empty(),
                iz,
                oz,
                ndev.security.default_policy_permit,
            )
        };
        if enforce_srx {
            let (fz, tz) = match (in_zone.as_deref(), out_zone.as_deref()) {
                (Some(f), Some(t)) => (f, t),
                _ => {
                    let msg = format!(
                        "Security policy denied IPv6 {} ({} -> {}) on {next_name}: unbound zone",
                        spec.fw_proto.label(),
                        in_zone.as_deref().unwrap_or("none"),
                        out_zone.as_deref().unwrap_or("none")
                    );
                    decisions.push(msg.clone());
                    push_v6_trace(
                        engine,
                        next_dev_id,
                        next_name,
                        in_if,
                        src_mac,
                        dst_mac,
                        cur_route.egress_vlan,
                        pkt,
                        decisions,
                        Vec::new(),
                        Some(msg.clone()),
                    );
                    return Err(msg);
                }
            };
            let (pol_name, action, log_close) = if has_policies {
                let eval = topo.devices.get_mut(&next_dev_id).and_then(|mdev| {
                    mdev.security.evaluate_policies_ip(
                        fz,
                        tz,
                        IpAddr::V6(src_ip6),
                        IpAddr::V6(dst_ip6),
                        spec.next_header,
                        spec.src_port,
                        spec.dst_port,
                        true,
                    )
                });
                match eval {
                    Some((name, act, _, lc)) => (name, act, lc),
                    None => (
                        "default-policy".to_string(),
                        if default_permit {
                            SecurityPolicyAction::Permit
                        } else {
                            SecurityPolicyAction::Deny
                        },
                        false,
                    ),
                }
            } else {
                (
                    "default-policy".to_string(),
                    if default_permit {
                        SecurityPolicyAction::Permit
                    } else {
                        SecurityPolicyAction::Deny
                    },
                    false,
                )
            };

            if action != SecurityPolicyAction::Permit {
                let msg = format!(
                    "Security policy '{pol_name}' {} ({fz} -> {tz}) {} [{src_ip6}]:{} -> [{dst_ip6}]:{}",
                    action.label(),
                    spec.fw_proto.label(),
                    spec.src_port,
                    spec.dst_port
                );
                decisions.push(msg.clone());
                push_v6_trace(
                    engine,
                    next_dev_id,
                    next_name,
                    in_if,
                    src_mac,
                    dst_mac,
                    cur_route.egress_vlan,
                    pkt,
                    decisions,
                    Vec::new(),
                    Some(msg.clone()),
                );
                return Err(msg);
            }
            decisions.push(format!("Security policy '{pol_name}' permit ({fz} -> {tz})"));
            if let Some(mdev) = topo.devices.get_mut(&next_dev_id) {
                mdev.security.record_flow_session_v6(
                    &in_if,
                    &next_route.egress_if,
                    fz,
                    tz,
                    src_ip6,
                    dst_ip6,
                    spec.src_port,
                    spec.dst_port,
                    spec.next_header,
                    &pol_name,
                    log_close,
                );
            }
        }

        // 5. Egress interface Junos `family inet6` filter
        let out_filter_name = topo.devices.get(&next_dev_id).and_then(|ndev| {
            ndev.interfaces.get(&next_route.egress_if).and_then(|i| {
                i.filter_output_v6.clone().or_else(|| {
                    i.filter_output.clone().filter(|n| {
                        ndev.firewall_filters_v6.contains_key(n)
                            || ndev.firewall_filters.get(n).is_some_and(|f| f.is_v6)
                    })
                })
            })
        });
        if let Some(fname) = out_filter_name {
            let eval = eval_junos_v6_filter(
                topo,
                engine,
                next_dev_id,
                &fname,
                src_ip6,
                dst_ip6,
                &pkt.payload,
                req_tcp_flags,
                probe_pkt_bytes,
            );
            if eval.action != FirewallActionKind::Accept {
                let msg = format!(
                    "Junos IPv6 egress firewall '{fname}' {:?} {src_ip6} -> [{dst_ip6}]:{}",
                    eval.action, spec.dst_port
                );
                decisions.push(msg.clone());
                push_v6_trace(
                    engine,
                    next_dev_id,
                    next_name,
                    in_if,
                    src_mac,
                    dst_mac,
                    cur_route.egress_vlan,
                    pkt,
                    decisions,
                    Vec::new(),
                    Some(msg.clone()),
                );
                return Err(msg);
            }
            decisions.push(format!("Junos IPv6 egress filter '{fname}' accepted"));
        }

        let out_src_mac = topo
            .devices
            .get(&next_dev_id)
            .and_then(|d| {
                d.interfaces
                    .get(&next_route.egress_if)
                    .or_else(|| d.interfaces.get(physical_base_if(&next_route.egress_if)))
                    .map(|i| i.mac)
            })
            .unwrap_or(MacAddr::ZERO);
        let (out_dst_mac, out_etype, out_mpls_labels) =
            if !next_route.mpls_push_labels.is_empty() {
                let dmac = next_route
                    .next_hop_ip
                    .to_ipv4_mapped()
                    .and_then(|v4_nh| {
                        find_l2_peer_v4(
                            topo,
                            next_dev_id,
                            &next_route.egress_if,
                            next_route.egress_vlan,
                            v4_nh,
                        )
                    })
                    .map(|(_, _, m)| m)
                    .unwrap_or(MacAddr::BROADCAST);
                let no_prop = topo
                    .devices
                    .get(&next_dev_id)
                    .is_some_and(mpls_no_propagate_ttl);
                let labels = make_mpls_stack(&next_route.mpls_push_labels, hop_limit, no_prop);
                (dmac, ETHERTYPE_MPLS, labels)
            } else {
                let dmac = find_l2_peer_v6(
                    topo,
                    next_dev_id,
                    &next_route.egress_if,
                    next_route.egress_vlan,
                    next_route.next_hop_ip,
                )
                .map(|(_, _, m)| m)
                .unwrap_or(MacAddr::BROADCAST);
                (dmac, ETHERTYPE_IPV6, Vec::new())
            };
        let out_pkt = Ipv6Packet {
            src_ip: src_ip6,
            dst_ip: dst_ip6,
            hop_limit,
            next_header: spec.next_header,
            payload: req_payload.clone(),
        };
        let mut out_frame = EthernetFrame::new(
            engine.alloc_frame_id(),
            out_src_mac,
            out_dst_mac,
            next_route.egress_vlan.map(|vid| Dot1QTag { vid, pcp: 0 }),
            out_etype,
            L2Payload::Ipv6(out_pkt),
        );
        out_frame.mpls_labels = out_mpls_labels;
        decisions.push(if next_route.mpls_push_labels.is_empty() {
            format!(
                "Forwarded IPv6 {} via {} toward {}",
                spec.fw_proto.label(),
                next_route.egress_if,
                next_route.next_hop_ip
            )
        } else {
            format!(
                "MPLS Push labels {:?} for IPv6 {} via {} toward {}",
                next_route.mpls_push_labels,
                spec.fw_proto.label(),
                next_route.egress_if,
                next_route.next_hop_ip
            )
        });
        push_v6_trace(
            engine,
            next_dev_id,
            next_name,
            in_if,
            src_mac,
            dst_mac,
            ingress_vlan,
            pkt,
            decisions,
            vec![(next_route.egress_if.clone(), out_frame)],
            None,
        );

        cur_dev_id = next_dev_id;
        cur_route = next_route;
    }

    let Some(target_id) = reached_target else {
        return Err(format!(
            "IPv6 {} probe to [{dst_ip6}]:{} timed out (TTL/hop limit exceeded)",
            spec.fw_proto.label(),
            spec.dst_port
        ));
    };

    // 6. Validate return path from target back to src_dev (so broken return gateways or return filters fail realistically)
    let mut ret_dev_id = target_id;
    let mut ret_route = {
        let tdev = topo
            .devices
            .get(&target_id)
            .ok_or_else(|| "Target device missing".to_string())?;
        match resolve_v6_route_for_probe(tdev, src_ip6) {
            Some(V6RouteResolution::Forward(r)) => r,
            _ => {
                return Err(format!(
                    "IPv6 {} reply from [{dst_ip6}]:{} timed out (no return route to {src_ip6})",
                    spec.fw_proto.label(),
                    spec.dst_port
                ));
            }
        }
    };
    let mut ret_hop_limit = 64u8;
    let mut ret_reached = false;
    for _hop in 0..32 {
        let (next_dev_id, in_if, r_src_mac, dst_mac, ret_mpls_vrf, ret_mpls_pop, ret_in_vlan) =
            if !ret_route.mpls_push_labels.is_empty() {
                let Some(v4_nh) = ret_route.next_hop_ip.to_ipv4_mapped() else {
                    break;
                };
                let Ok(exit) = traverse_mpls_core_v6(
                    topo,
                    engine,
                    ret_dev_id,
                    &ret_route.egress_if,
                    ret_route.egress_vlan,
                    v4_nh,
                    &ret_route.mpls_push_labels,
                    dst_ip6,
                    src_ip6,
                    &mut ret_hop_limit,
                    spec.next_header,
                    &reply_payload,
                ) else {
                    break;
                };
                (
                    exit.dev_id,
                    exit.in_if,
                    exit.prev_src_mac,
                    exit.dst_mac,
                    exit.vrf_override,
                    exit.pop_decision,
                    None,
                )
            } else {
                let smac = topo
                    .devices
                    .get(&ret_dev_id)
                    .and_then(|d| {
                        d.interfaces
                            .get(&ret_route.egress_if)
                            .or_else(|| d.interfaces.get(physical_base_if(&ret_route.egress_if)))
                            .map(|i| i.mac)
                    })
                    .unwrap_or(MacAddr::ZERO);
                let Some((ndid, iif, dmac)) = find_l2_peer_v6(
                    topo,
                    ret_dev_id,
                    &ret_route.egress_if,
                    ret_route.egress_vlan,
                    ret_route.next_hop_ip,
                ) else {
                    break;
                };
                (ndid, iif, smac, dmac, None, None, ret_route.egress_vlan)
            };
        let rep_pkt = Ipv6Packet {
            src_ip: dst_ip6,
            dst_ip: src_ip6,
            hop_limit: ret_hop_limit,
            next_header: spec.next_header,
            payload: reply_payload.clone(),
        };
        let next_name = topo
            .devices
            .get(&next_dev_id)
            .map(|d| d.name.clone())
            .unwrap_or_default();

        if next_dev_id == src_dev {
            push_v6_trace(
                engine,
                next_dev_id,
                next_name,
                in_if,
                r_src_mac,
                dst_mac,
                ret_in_vlan,
                rep_pkt,
                vec![format!(
                    "Received IPv6 {} reply from [{dst_ip6}]:{}",
                    spec.fw_proto.label(),
                    spec.dst_port
                )],
                Vec::new(),
                None,
            );
            ret_reached = true;
            break;
        }
        // Check return ingress filter on transit routers (full context)
        let mut ret_decisions = Vec::new();
        if let Some(pop_dec) = ret_mpls_pop {
            ret_decisions.push(pop_dec);
        }
        let mut ret_fbf_vrf: Option<String> = None;
        let ret_in_filter = topo.devices.get(&next_dev_id).and_then(|d| {
            d.interfaces.get(&in_if).and_then(|i| {
                i.filter_input_v6.clone().or_else(|| {
                    i.filter_input.clone().filter(|n| {
                        d.firewall_filters_v6.contains_key(n)
                            || d.firewall_filters.get(n).is_some_and(|f| f.is_v6)
                    })
                })
            })
        });
        if let Some(fname) = ret_in_filter {
            let eval = eval_junos_v6_filter(
                topo,
                engine,
                next_dev_id,
                &fname,
                dst_ip6,
                src_ip6,
                &rep_pkt.payload,
                reply_tcp_flags,
                probe_pkt_bytes,
            );
            if eval.action != FirewallActionKind::Accept {
                let msg = format!("Return traffic blocked by Junos IPv6 firewall '{fname}'");
                ret_decisions.push(msg.clone());
                push_v6_trace(
                    engine,
                    next_dev_id,
                    next_name,
                    in_if,
                    r_src_mac,
                    dst_mac,
                    ret_route.egress_vlan,
                    rep_pkt,
                    ret_decisions,
                    Vec::new(),
                    Some(msg.clone()),
                );
                return Err(msg);
            }
            if let Some(ri) = eval.routing_instance {
                ret_fbf_vrf = Some(ri);
            }
            ret_decisions.push(format!("Junos IPv6 return ingress filter '{fname}' accepted"));
        }
        if ret_hop_limit <= 1 {
            break;
        }
        ret_hop_limit -= 1;
        let next_ret = {
            let Some(ndev) = topo.devices.get(&next_dev_id) else {
                break;
            };
            if !ndev.kind.can_forward_ip() {
                break;
            }
            let r_vrf = match ret_fbf_vrf.as_deref() {
                Some("master" | "default" | "inet6.0") => None,
                Some(ri) => Some(ri),
                None => ret_mpls_vrf.as_deref().or_else(|| {
                    ndev.interfaces
                        .get(&in_if)
                        .and_then(|i| i.routing_instance.as_deref())
                }),
            };
            if r_vrf.is_some() {
                match SimEngine::resolve_v6_route_for_host_in_vrf(ndev, r_vrf, src_ip6) {
                    Some(Ok(r)) => Some(V6RouteMatch {
                        egress_if: r.egress_if,
                        next_hop_ip: r.next_hop_ip,
                        egress_vlan: r.egress_vlan,
                        src_ip: r.src_ip,
                        mpls_push_labels: r.mpls_push_labels,
                    }),
                    _ => None,
                }
            } else {
                match resolve_v6_route_for_probe(ndev, src_ip6) {
                    Some(V6RouteResolution::Forward(r)) => Some(r),
                    _ => None,
                }
            }
        };
        let Some(r) = next_ret else {
            break;
        };
        let r_out_src_mac = topo
            .devices
            .get(&next_dev_id)
            .and_then(|d| {
                d.interfaces
                    .get(&r.egress_if)
                    .or_else(|| d.interfaces.get(physical_base_if(&r.egress_if)))
                    .map(|i| i.mac)
            })
            .unwrap_or(MacAddr::ZERO);
        let (r_out_dst_mac, r_out_etype, r_out_mpls) = if !r.mpls_push_labels.is_empty() {
            let dmac = r
                .next_hop_ip
                .to_ipv4_mapped()
                .and_then(|v4_nh| {
                    find_l2_peer_v4(topo, next_dev_id, &r.egress_if, r.egress_vlan, v4_nh)
                })
                .map(|(_, _, m)| m)
                .unwrap_or(MacAddr::BROADCAST);
            let no_prop = topo
                .devices
                .get(&next_dev_id)
                .is_some_and(mpls_no_propagate_ttl);
            let labels = make_mpls_stack(&r.mpls_push_labels, ret_hop_limit, no_prop);
            (dmac, ETHERTYPE_MPLS, labels)
        } else {
            let dmac = find_l2_peer_v6(
                topo,
                next_dev_id,
                &r.egress_if,
                r.egress_vlan,
                r.next_hop_ip,
            )
            .map(|(_, _, m)| m)
            .unwrap_or(MacAddr::BROADCAST);
            (dmac, ETHERTYPE_IPV6, Vec::new())
        };
        let r_out_pkt = Ipv6Packet {
            src_ip: dst_ip6,
            dst_ip: src_ip6,
            hop_limit: ret_hop_limit,
            next_header: spec.next_header,
            payload: reply_payload.clone(),
        };
        let mut r_out_frame = EthernetFrame::new(
            engine.alloc_frame_id(),
            r_out_src_mac,
            r_out_dst_mac,
            r.egress_vlan.map(|vid| Dot1QTag { vid, pcp: 0 }),
            r_out_etype,
            L2Payload::Ipv6(r_out_pkt),
        );
        r_out_frame.mpls_labels = r_out_mpls;
        ret_decisions.push(format!(
            "Forwarded IPv6 {} reply via {} toward {}",
            spec.fw_proto.label(),
            r.egress_if,
            r.next_hop_ip
        ));
        push_v6_trace(
            engine,
            next_dev_id,
            next_name,
            in_if,
            r_src_mac,
            dst_mac,
            ret_in_vlan,
            rep_pkt,
            ret_decisions,
            vec![(r.egress_if.clone(), r_out_frame)],
            None,
        );
        ret_dev_id = next_dev_id;
        ret_route = r;
    }

    if !ret_reached {
        return Err(format!(
            "IPv6 {} reply from [{dst_ip6}]:{} timed out on return path",
            spec.fw_proto.label(),
            spec.dst_port
        ));
    }

    Ok(target_id)
}

/// Queries an IPv6 DNS server over real UDP/53 (evaluating Junos `family inet6` filters,
/// SRX IPv6 policies, SRX `host-inbound-traffic dns`, and target PC IPv6 firewalls).
pub(crate) fn query_dns_v6(
    topo: &mut Topology,
    engine: &mut SimEngine,
    src_dev: DeviceId,
    dns_ip6: Ipv6Addr,
    hostname: &str,
) -> Result<(Option<Ipv4Addr>, Option<Ipv6Addr>), String> {
    let target_id = probe_ipv6_l4(
        topo,
        engine,
        src_dev,
        dns_ip6,
        Ipv6L4Spec {
            next_header: 17,
            fw_proto: FirewallProto::Udp,
            src_port: 53053,
            dst_port: 53,
            host_inbound_svc: "dns",
        },
        L3Payload::Dns(DnsPacket {
            op: DnsOp::Query,
            hostname: hostname.to_string(),
            ipv4: None,
            ipv6: None,
        }),
        L3Payload::Dns(DnsPacket {
            op: DnsOp::Response,
            hostname: hostname.to_string(),
            ipv4: None,
            ipv6: None,
        }),
    )?;

    let Some(target_host) = topo.devices.get(&target_id).and_then(|d| d.host.as_ref()) else {
        return Err(format!("DNS service unavailable on {dns_ip6}"));
    };
    if !target_host.services.dns_enabled {
        return Err(format!("DNS service disabled on {dns_ip6}"));
    }
    let rec = target_host
        .services
        .dns_records
        .iter()
        .find(|r| r.hostname.eq_ignore_ascii_case(hostname));
    Ok(rec.map(|r| (r.ipv4, r.ipv6)).unwrap_or((None, None)))
}

pub fn resolve_hostname(
    topo: &mut Topology,
    engine: &mut SimEngine,
    src_dev: DeviceId,
    target: &str,
) -> Result<Ipv4Addr, String> {
    let trimmed = target.trim();
    if trimmed.is_empty() {
        return Err("Empty hostname".into());
    }
    if let Ok(ip) = trimmed.parse::<Ipv4Addr>() {
        return Ok(ip);
    }
    if trimmed.eq_ignore_ascii_case("localhost") {
        return Ok(Ipv4Addr::LOCALHOST);
    }
    if let Some(dev) = topo.devices.get(&src_dev) {
        if dev.name.eq_ignore_ascii_case(trimmed) {
            return Ok(own_v4_ip(dev));
        }
    }
    if let Some(cached) = lookup_dns_cache_v4(topo, src_dev, trimmed) {
        return Ok(cached);
    }

    let (dns_v4, dns_v6) = topo
        .devices
        .get(&src_dev)
        .and_then(|d| d.host.as_ref())
        .map(|h| (h.dns, h.ipv6_dns))
        .unwrap_or((None, None));

    let v4 = if let Some(dns_ip) = dns_v4 {
        let (v4, _) = engine.run_dns_query(topo, src_dev, dns_ip, trimmed)?;
        v4
    } else if let Some(dns_ip6) = dns_v6 {
        let (v4, _) = query_dns_v6(topo, engine, src_dev, dns_ip6, trimmed)?;
        v4
    } else {
        return Err(format!(
            "Host Name Unresolved: no DNS server configured for '{trimmed}'"
        ));
    };

    let resolved = v4.ok_or_else(|| format!("DNS record for '{trimmed}' has no A record"))?;
    insert_dns_cache_v4(topo, src_dev, trimmed, resolved);
    Ok(resolved)
}

pub fn resolve_hostname_v6(
    topo: &mut Topology,
    engine: &mut SimEngine,
    src_dev: DeviceId,
    target: &str,
) -> Result<Ipv6Addr, String> {
    let trimmed = target.trim();
    if trimmed.is_empty() {
        return Err("Empty hostname".into());
    }
    if let Ok(ip) = trimmed.parse::<Ipv6Addr>() {
        return Ok(ip);
    }
    if trimmed.eq_ignore_ascii_case("localhost") {
        return Ok(Ipv6Addr::LOCALHOST);
    }
    if let Some(dev) = topo.devices.get(&src_dev) {
        if dev.name.eq_ignore_ascii_case(trimmed) {
            return Ok(own_v6_ip(dev));
        }
    }
    if let Some(cached) = lookup_dns_cache_v6(topo, src_dev, trimmed) {
        return Ok(cached);
    }

    let (dns_v4, dns_v6) = topo
        .devices
        .get(&src_dev)
        .and_then(|d| d.host.as_ref())
        .map(|h| (h.dns, h.ipv6_dns))
        .unwrap_or((None, None));

    let mut last_err: Option<String> = None;

    if let Some(dns_ip6) = dns_v6 {
        match query_dns_v6(topo, engine, src_dev, dns_ip6, trimmed) {
            Ok((_, Some(resolved))) => {
                insert_dns_cache_v6(topo, src_dev, trimmed, resolved);
                return Ok(resolved);
            }
            Ok((_, None)) => {
                last_err = Some(format!("DNS record for '{trimmed}' has no AAAA record"));
            }
            Err(e) => {
                last_err = Some(e);
            }
        }
    }

    if let Some(dns_ip) = dns_v4 {
        let (_, v6) = engine.run_dns_query(topo, src_dev, dns_ip, trimmed)?;
        let resolved = v6.ok_or_else(|| format!("DNS record for '{trimmed}' has no AAAA record"))?;
        insert_dns_cache_v6(topo, src_dev, trimmed, resolved);
        return Ok(resolved);
    }

    Err(last_err.unwrap_or_else(|| {
        format!("Host Name Unresolved: no DNS server configured for '{trimmed}'")
    }))
}

fn parse_port_strict(port_str: &str) -> Result<u16, String> {
    let parsed = port_str
        .parse::<u16>()
        .map_err(|_| format!("Invalid port '{port_str}'"))?;
    if parsed == 0 {
        return Err(format!("Invalid port '{port_str}'"));
    }
    Ok(parsed)
}

#[allow(clippy::too_many_arguments)]
fn fetch_http_over_ipv6(
    topo: &mut Topology,
    engine: &mut SimEngine,
    src_dev: DeviceId,
    dst6: Ipv6Addr,
    port: u16,
    raw_path: &str,
    clean_path: &str,
    file_key: &str,
) -> BrowserFetchResult {
    let svc_name = if port == 443 { "https" } else { "http" };
    let tid = match probe_ipv6_l4(
        topo,
        engine,
        src_dev,
        dst6,
        Ipv6L4Spec {
            next_header: 6,
            fw_proto: FirewallProto::Tcp,
            src_port: 54321,
            dst_port: port,
            host_inbound_svc: svc_name,
        },
        L3Payload::HttpProbe {
            src_port: 54321,
            dst_port: port,
            is_reply: false,
            path: raw_path.to_string(),
            status_code: 0,
        },
        L3Payload::HttpProbe {
            src_port: port,
            dst_port: 54321,
            is_reply: true,
            path: raw_path.to_string(),
            status_code: 200,
        },
    ) {
        Ok(id) => id,
        Err(reason) => return BrowserFetchResult::Error(reason),
    };

    if let Some(dev) = topo.devices.get(&tid) {
        if dev.kind.is_ac() {
            return BrowserFetchResult::AcDashboard {
                ac_id: dev.id,
                ac_name: dev.name.clone(),
            };
        }
        if let Some(h) = &dev.host {
            if !h.services.http_enabled {
                return BrowserFetchResult::Error(format!(
                    "Host [{dst6}] refused connection: web service is disabled"
                ));
            }
            let (status_code, body) = match h.files.get(file_key) {
                Some(content) => (200, content.clone()),
                None => (404, format!("404 Not Found: {clean_path}")),
            };
            return BrowserFetchResult::WebPage {
                server_name: dev.name.clone(),
                title: h.services.http_title.clone(),
                body,
                status_code,
            };
        }
    }
    BrowserFetchResult::Error("Server responded but has no web UI.".into())
}

pub fn browser_fetch(
    topo: &mut Topology,
    engine: &mut SimEngine,
    src_dev: DeviceId,
    raw_url: &str,
) -> BrowserFetchResult {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return BrowserFetchResult::Error("Enter a URL or IP address.".into());
    }

    // Case-insensitive scheme handling
    let (cleaned, default_port) = if trimmed.len() >= 8
        && trimmed[..8].eq_ignore_ascii_case("https://")
    {
        (&trimmed[8..], 443u16)
    } else if trimmed.len() >= 7 && trimmed[..7].eq_ignore_ascii_case("http://") {
        (&trimmed[7..], 80u16)
    } else if let Some((scheme, _)) = trimmed.split_once("://") {
        return BrowserFetchResult::Error(format!(
            "Unsupported URL scheme '{scheme}://' (use http:// or https://)."
        ));
    } else {
        (trimmed, 80u16)
    };

    // Split authority from path/query/fragment
    let (host_port, raw_path) = match cleaned.find(['/', '?', '#']) {
        Some(idx) => {
            let suffix = &cleaned[idx..];
            let p = if suffix.starts_with('/') {
                suffix.to_string()
            } else {
                format!("/{suffix}")
            };
            (&cleaned[..idx], p)
        }
        None => (cleaned, "/".to_string()),
    };

    // Strip query string and fragment for file lookup
    let clean_path = raw_path.split(['?', '#']).next().unwrap_or("/");
    let fname = clean_path.trim_start_matches('/');
    let file_key = if fname.is_empty() { "index.html" } else { fname };

    // Parse host & port (supporting IPv6 bracketed literals like [2001:db8::1]:8080)
    let (host, port, is_ipv6_literal) = if host_port.starts_with('[') {
        let Some(end_bracket) = host_port.find(']') else {
            return BrowserFetchResult::Error(
                "Invalid IPv6 URL syntax: missing closing ']'.".into(),
            );
        };
        let v6_host = &host_port[1..end_bracket];
        if v6_host.is_empty() {
            return BrowserFetchResult::Error("Enter a URL or IP address.".into());
        }
        let rest = &host_port[end_bracket + 1..];
        let port = if rest.is_empty() {
            default_port
        } else if let Some(p_str) = rest.strip_prefix(':') {
            match parse_port_strict(p_str) {
                Ok(p) => p,
                Err(e) => return BrowserFetchResult::Error(e),
            }
        } else {
            return BrowserFetchResult::Error(format!("Invalid URL authority '{host_port}'."));
        };
        (v6_host, port, true)
    } else if let Some((h, p_str)) = host_port.split_once(':') {
        // Reject unbracketed IPv6 literals (more than one ':')
        if p_str.contains(':') {
            return BrowserFetchResult::Error(
                "IPv6 addresses in URLs must be enclosed in brackets, e.g. http://[2001:db8::1]/."
                    .into(),
            );
        }
        let port = match parse_port_strict(p_str) {
            Ok(p) => p,
            Err(e) => return BrowserFetchResult::Error(e),
        };
        (h, port, false)
    } else {
        (host_port, default_port, false)
    };

    if host.is_empty() {
        return BrowserFetchResult::Error("Enter a URL or IP address.".into());
    }

    if is_ipv6_literal {
        let dst6 = match host.parse::<Ipv6Addr>() {
            Ok(ip) => ip,
            Err(_) => {
                return BrowserFetchResult::Error(format!("Invalid IPv6 address '[{host}]'."))
            }
        };
        return fetch_http_over_ipv6(
            topo, engine, src_dev, dst6, port, &raw_path, clean_path, file_key,
        );
    }

    // On IPv6-only hosts (or when only an AAAA record exists), fall back cleanly to IPv6 HTTP
    let has_v4_addr = topo
        .devices
        .get(&src_dev)
        .is_some_and(|d| !d.primary_l3_ips().is_empty());
    let has_v6_addr = topo
        .devices
        .get(&src_dev)
        .is_some_and(|d| !d.primary_l3_ipv6s().is_empty());

    if !has_v4_addr && has_v6_addr {
        if let Ok(dst6) = resolve_hostname_v6(topo, engine, src_dev, host) {
            return fetch_http_over_ipv6(
                topo, engine, src_dev, dst6, port, &raw_path, clean_path, file_key,
            );
        }
    }

    let dst_ip = match resolve_hostname(topo, engine, src_dev, host) {
        Ok(ip) => ip,
        Err(v4_err) => {
            if has_v6_addr {
                if let Ok(dst6) = resolve_hostname_v6(topo, engine, src_dev, host) {
                    return fetch_http_over_ipv6(
                        topo, engine, src_dev, dst6, port, &raw_path, clean_path, file_key,
                    );
                }
            }
            return BrowserFetchResult::Error(v4_err);
        }
    };

    match engine.probe_http(topo, src_dev, dst_ip, port, &raw_path) {
        HttpProbeResult::Reachable {
            ac_device_id,
            ac_name,
            status_code,
            ..
        } => {
            if let Some(dev) = topo.devices.get(&ac_device_id) {
                if dev.kind.is_ac() {
                    return BrowserFetchResult::AcDashboard {
                        ac_id: ac_device_id,
                        ac_name,
                    };
                }
                if let Some(h) = &dev.host {
                    let (status_code, body) = match h.files.get(file_key) {
                        Some(content) => (status_code, content.clone()),
                        None => (404, format!("404 Not Found: {clean_path}")),
                    };
                    return BrowserFetchResult::WebPage {
                        server_name: dev.name.clone(),
                        title: h.services.http_title.clone(),
                        body,
                        status_code,
                    };
                }
            }
            BrowserFetchResult::Error("Server responded but has no web UI.".into())
        }
        HttpProbeResult::Unreachable { reason } => BrowserFetchResult::Error(reason),
    }
}

pub fn send_email(
    topo: &mut Topology,
    engine: &mut SimEngine,
    src_dev: DeviceId,
    to: &str,
    subject: &str,
    body: &str,
) -> Result<String, String> {
    let to_trimmed = to.trim();
    if to_trimmed.is_empty() {
        return Err("Recipient email address cannot be empty".into());
    }
    let Some((to_local, to_domain)) = to_trimmed.split_once('@') else {
        return Err(format!("Invalid recipient email address '{to_trimmed}'"));
    };
    if to_local.is_empty()
        || to_domain.is_empty()
        || to_trimmed.chars().any(char::is_whitespace)
    {
        return Err(format!("Invalid recipient email address '{to_trimmed}'"));
    }

    let (out_srv, explicit_from, fallback_user) = {
        let dev = topo
            .devices
            .get(&src_dev)
            .ok_or_else(|| "Source device not found".to_string())?;
        let h = dev
            .host
            .as_ref()
            .ok_or_else(|| "Source is not a PC".to_string())?;
        if h.email_config.outgoing_server.trim().is_empty() {
            return Err("Outgoing Mail Server (SMTP) is not configured".into());
        }
        let user_part = if h.email_config.username.trim().is_empty() {
            dev.name.to_ascii_lowercase()
        } else {
            h.email_config.username.trim().to_string()
        };
        let explicit = if h.email_config.email_address.trim().is_empty() {
            None
        } else {
            Some(h.email_config.email_address.trim().to_string())
        };
        (h.email_config.outgoing_server.clone(), explicit, user_part)
    };

    let srv_ip = resolve_hostname(topo, engine, src_dev, &out_srv)?;
    let probe_domain = topo
        .devices
        .values()
        .find(|d| d.primary_l3_ips().iter().any(|(_, c)| c.addr == srv_ip))
        .and_then(|d| d.host.as_ref())
        .map(|h| h.services.mail_domain.trim())
        .filter(|d| !d.is_empty())
        .unwrap_or("lab.local")
        .to_string();
    let probe_from = explicit_from
        .clone()
        .unwrap_or_else(|| format!("{fallback_user}@{probe_domain}"));

    let (srv_id, _) = engine.probe_service(
        topo,
        src_dev,
        srv_ip,
        ServiceProto::Smtp,
        25,
        &format!("MAIL FROM:<{probe_from}> RCPT TO:<{to_trimmed}>"),
    )?;

    let srv_domain = topo
        .devices
        .get(&srv_id)
        .and_then(|d| d.host.as_ref())
        .map(|h| h.services.mail_domain.trim().to_string())
        .filter(|d| !d.is_empty())
        .unwrap_or_else(|| "lab.local".into());
    let from_addr = explicit_from.unwrap_or_else(|| format!("{fallback_user}@{srv_domain}"));

    let msg_id = engine.tick + 1;
    let msg = EmailMessage {
        id: msg_id,
        from: from_addr,
        to: to_trimmed.to_string(),
        subject: subject.trim().to_string(),
        body: body.to_string(),
        timestamp: format!("Tick #{msg_id}"),
        unread: true,
    };

    let mailbox_key = to_trimmed.to_ascii_lowercase();
    if let Some(srv_host) = topo.devices.get_mut(&srv_id).and_then(|d| d.host.as_mut()) {
        srv_host
            .services
            .mail_boxes
            .entry(mailbox_key)
            .or_default()
            .push(msg.clone());
    } else {
        return Err(format!("Mail server at {srv_ip} has no mailbox store"));
    }
    if let Some(src_host) = topo.devices.get_mut(&src_dev).and_then(|d| d.host.as_mut()) {
        src_host.sent.push(msg);
    }
    Ok(format!("Mail delivered to {to_trimmed} via {srv_ip} (SMTP)"))
}

pub fn receive_emails(
    topo: &mut Topology,
    engine: &mut SimEngine,
    src_dev: DeviceId,
) -> Result<usize, String> {
    let (in_srv, user_addr, user_name) = {
        let h = topo
            .devices
            .get(&src_dev)
            .and_then(|d| d.host.as_ref())
            .ok_or_else(|| "Source is not a PC".to_string())?;
        if h.email_config.incoming_server.trim().is_empty() {
            return Err("Incoming Mail Server (POP3) is not configured".into());
        }
        let addr = h.email_config.email_address.trim().to_string();
        let uname = h.email_config.username.trim().to_string();
        if addr.is_empty() && uname.is_empty() {
            return Err("Email address or username is not configured".into());
        }
        (h.email_config.incoming_server.clone(), addr, uname)
    };

    let srv_ip = resolve_hostname(topo, engine, src_dev, &in_srv)?;
    let (srv_id, _) = engine.probe_service(
        topo,
        src_dev,
        srv_ip,
        ServiceProto::Pop3,
        110,
        &format!("USER {user_name}"),
    )?;

    if topo
        .devices
        .get(&src_dev)
        .and_then(|d| d.host.as_ref())
        .is_none()
    {
        return Err("Source is not a PC".into());
    }

    let mut pulled = Vec::new();
    if let Some(srv_host) = topo.devices.get_mut(&srv_id).and_then(|d| d.host.as_mut()) {
        let srv_domain = if srv_host.services.mail_domain.trim().is_empty() {
            "lab.local"
        } else {
            srv_host.services.mail_domain.trim()
        };
        let addr_low = user_addr.to_ascii_lowercase();
        let alt_low = if user_name.is_empty() {
            String::new()
        } else {
            format!("{user_name}@{srv_domain}").to_ascii_lowercase()
        };
        let matching_keys: Vec<String> = srv_host
            .services
            .mail_boxes
            .keys()
            .filter(|k| {
                let kl = k.to_ascii_lowercase();
                (!addr_low.is_empty() && kl == addr_low) || (!alt_low.is_empty() && kl == alt_low)
            })
            .cloned()
            .collect();
        for key in matching_keys {
            if let Some(msgs) = srv_host.services.mail_boxes.remove(&key) {
                pulled.extend(msgs);
            }
        }
    }
    let count = pulled.len();
    if let Some(src_host) = topo.devices.get_mut(&src_dev).and_then(|d| d.host.as_mut()) {
        src_host.inbox.extend(pulled);
    }
    Ok(count)
}

pub fn transfer_file(
    topo: &mut Topology,
    engine: &mut SimEngine,
    src_dev: DeviceId,
    target_host: &str,
    proto: ServiceProto,
    is_put: bool,
    filename: &str,
) -> Result<String, String> {
    let target_trimmed = target_host.trim();
    if target_trimmed.is_empty() {
        return Err("Target host cannot be empty".into());
    }
    let file_trimmed = filename.trim();
    if file_trimmed.is_empty() {
        return Err("Filename cannot be empty".into());
    }

    // Validate local file existence BEFORE sending any network probe on PUT
    let local_content = if is_put {
        let content = topo
            .devices
            .get(&src_dev)
            .and_then(|d| d.host.as_ref())
            .and_then(|h| h.files.get(file_trimmed).cloned())
            .ok_or_else(|| format!("Local file '{file_trimmed}' not found"))?;
        Some(content)
    } else {
        None
    };

    let srv_ip = resolve_hostname(topo, engine, src_dev, target_trimmed)?;
    let op_str = if is_put { "PUT" } else { "GET" };
    let (srv_id, _) = engine.probe_service(
        topo,
        src_dev,
        srv_ip,
        proto,
        proto.default_port(),
        &format!("{op_str} {file_trimmed}"),
    )?;

    if topo
        .devices
        .get(&srv_id)
        .and_then(|d| d.host.as_ref())
        .is_none()
    {
        return Err(format!(
            "Target device at {srv_ip} does not support file storage"
        ));
    }

    if is_put {
        let content = local_content.unwrap_or_default();
        let bytes = content.len();
        if let Some(srv_h) = topo.devices.get_mut(&srv_id).and_then(|d| d.host.as_mut()) {
            srv_h.files.insert(file_trimmed.to_string(), content);
        }
        Ok(format!(
            "Transfer successful: uploaded '{file_trimmed}' ({bytes} bytes) via {}",
            proto.label()
        ))
    } else {
        let content = topo
            .devices
            .get(&srv_id)
            .and_then(|d| d.host.as_ref())
            .and_then(|h| h.files.get(file_trimmed).cloned())
            .ok_or_else(|| format!("Remote file '{file_trimmed}' not found on {srv_ip}"))?;
        let bytes = content.len();
        if let Some(src_h) = topo.devices.get_mut(&src_dev).and_then(|d| d.host.as_mut()) {
            src_h.files.insert(file_trimmed.to_string(), content);
        }
        Ok(format!(
            "Transfer successful: downloaded '{file_trimmed}' ({bytes} bytes) via {}",
            proto.label()
        ))
    }
}

pub fn list_remote_files(
    topo: &mut Topology,
    engine: &mut SimEngine,
    src_dev: DeviceId,
    target_host: &str,
) -> Result<Vec<String>, String> {
    let target_trimmed = target_host.trim();
    if target_trimmed.is_empty() {
        return Err("Target host cannot be empty".into());
    }
    let srv_ip = resolve_hostname(topo, engine, src_dev, target_trimmed)?;
    let (srv_id, _) = engine.probe_service(topo, src_dev, srv_ip, ServiceProto::Ftp, 21, "LIST")?;
    let srv_host = topo
        .devices
        .get(&srv_id)
        .and_then(|d| d.host.as_ref())
        .ok_or_else(|| {
            format!("Target device at {srv_ip} does not support FTP directory listing")
        })?;
    Ok(srv_host.files.keys().cloned().collect())
}

fn is_group_meta_key(key: &str) -> bool {
    key == "apply-groups" || key == "apply-groups-except"
}

fn find_junos_stanza<'a>(active: &'a ConfigNode, path: &[&str]) -> Option<&'a ConfigNode> {
    let segs: Vec<String> = path.iter().map(|s| (*s).to_string()).collect();
    active.get_path(&segs)
}

fn junos_service_enabled_in(
    dev: &Device,
    active: &ConfigNode,
    proto: ServiceProto,
) -> Result<(), String> {
    let svc_name = match proto {
        ServiceProto::Ssh => "ssh",
        ServiceProto::Telnet => "telnet",
        _ => return Ok(()),
    };

    if let Some(sys) = find_junos_stanza(active, &["system"]) {
        if !sys.active {
            return Err(format!(
                "Connection refused: system configuration is deactivated on {}",
                dev.name
            ));
        }
    }
    let Some(services) = find_junos_stanza(active, &["system", "services"]) else {
        return Ok(());
    };
    if !services.active {
        return Err(format!(
            "Connection refused: system services is disabled on {}",
            dev.name
        ));
    }

    if let Some(svc_node) = services.children.get(svc_name) {
        if svc_node.active {
            return Ok(());
        }
        return Err(format!(
            "Connection refused: {} service is disabled on {}",
            proto.label(),
            dev.name
        ));
    }

    // If any remote management service is explicitly configured under `system services`,
    // require explicit enablement for `ssh`/`telnet`.
    const MGMT_SERVICES: &[&str] = &[
        "ssh",
        "telnet",
        "netconf",
        "web-management",
        "ftp",
        "finger",
        "rest",
        "webapi",
        "xnm-clear-text",
        "xnm-ssl",
        "outbound-ssh",
    ];
    let has_explicit_mgmt = services
        .children
        .keys()
        .any(|k| MGMT_SERVICES.contains(&k.as_str()));
    if has_explicit_mgmt {
        return Err(format!(
            "Connection refused: {} service is not enabled under 'system services' on {}",
            proto.label(),
            dev.name
        ));
    }
    Ok(())
}

/// Checks whether SSH or Telnet is permitted by the target Junos device's `system services`
/// configuration.
///
/// When a Junos device has no `system services` management stanza at all (default lab router),
/// SSH/Telnet remain open by default for backwards compatibility. Once `system services`
/// explicitly configures or deactivates management services (e.g. `set system services ssh`
/// or `deactivate system services telnet`), only explicitly enabled services are accepted.
pub fn junos_service_enabled(dev: &Device, proto: ServiceProto) -> Result<(), String> {
    if dev.junos.is_none() {
        return Ok(());
    }
    let active = crate::junos::effective_active_config(dev);
    junos_service_enabled_in(dev, &active, proto)
}

/// Validates target Junos `system services ssh|telnet` and `system login` authorization
/// for a PC remote login session. Returns `Ok(optional_banner)` on success.
pub fn validate_junos_remote_access(
    dev: &Device,
    proto: ServiceProto,
    username: Option<&str>,
) -> Result<Option<String>, String> {
    if dev.junos.is_none() {
        return Ok(None);
    }
    let active = crate::junos::effective_active_config(dev);
    junos_service_enabled_in(dev, &active, proto)?;

    let uname = username.map(str::trim).filter(|u| !u.is_empty()).unwrap_or("lab");

    // Enforce `system services ssh root-login deny|deny-password|allow`
    if proto == ServiceProto::Ssh && uname.eq_ignore_ascii_case("root") {
        if let Some(rl) = find_junos_stanza(&active, &["system", "services", "ssh", "root-login"]) {
            if rl.active {
                if rl.children.get("deny").is_some_and(|n| n.active) {
                    return Err(format!(
                        "Permission denied: SSH root-login is denied on {}",
                        dev.name
                    ));
                }
                if rl.children.get("deny-password").is_some_and(|n| n.active) {
                    let has_root_ssh_key = find_junos_stanza(
                        &active,
                        &["system", "root-authentication"],
                    )
                    .filter(|n| n.active)
                    .is_some_and(|ra| {
                        ["ssh-rsa", "ssh-ecdsa", "ssh-ed25519"]
                            .iter()
                            .any(|k| ra.children.get(*k).is_some_and(|v| v.active))
                    });
                    if !has_root_ssh_key {
                        return Err(format!(
                            "Permission denied: SSH password login for root is denied (root-login deny-password) on {}",
                            dev.name
                        ));
                    }
                }
            }
        }
    }

    // Enforce `system login` when explicitly configured on the target Junos device
    let mut banner: Option<String> = None;
    if let Some(login) = find_junos_stanza(&active, &["system", "login"]) {
        if !login.active {
            return Err(format!(
                "Login denied: 'system login' is deactivated on {}",
                dev.name
            ));
        }

        if let Some(msg_node) = login
            .children
            .get("message")
            .or_else(|| login.children.get("announcement"))
            .filter(|n| n.active)
        {
            if let Some((txt, _)) = msg_node
                .ordered_children()
                .into_iter()
                .find(|(k, c)| c.active && !is_group_meta_key(k))
            {
                banner = Some(txt.trim_matches('"').to_string());
            }
        }

        if let Some(users_node) = login.children.get("user") {
            if !users_node.active {
                return Err(format!(
                    "Login denied: 'system login user' is deactivated on {}",
                    dev.name
                ));
            }
            let has_configured_users = users_node
                .children
                .keys()
                .any(|k| !is_group_meta_key(k));
            if has_configured_users {
                if uname.eq_ignore_ascii_case("root") {
                    let has_root_auth =
                        find_junos_stanza(&active, &["system", "root-authentication"])
                            .is_some_and(|n| {
                                n.active
                                    && n.children
                                        .iter()
                                        .any(|(k, v)| v.active && !is_group_meta_key(k))
                            });
                    let ssh_root_allowed = proto == ServiceProto::Ssh
                        && find_junos_stanza(
                            &active,
                            &["system", "services", "ssh", "root-login"],
                        )
                        .is_some_and(|rl| {
                            rl.active && rl.children.get("allow").is_some_and(|n| n.active)
                        });
                    if !has_root_auth && !ssh_root_allowed {
                        return Err(format!(
                            "Authentication failed: root login is not permitted on {}",
                            dev.name
                        ));
                    }
                } else {
                    let Some(u_node) = users_node.children.get(uname) else {
                        return Err(format!(
                            "Authentication failed: user '{uname}' is not configured under 'system login' on {}",
                            dev.name
                        ));
                    };
                    if !u_node.active {
                        return Err(format!(
                            "Authentication failed: user '{uname}' is deactivated on {}",
                            dev.name
                        ));
                    }
                    if u_node
                        .children
                        .get("class")
                        .filter(|c| c.active)
                        .and_then(|c| c.children.get("unauthorized"))
                        .is_some_and(|n| n.active)
                    {
                        return Err(format!(
                            "Login denied: user '{uname}' has class 'unauthorized' on {}",
                            dev.name
                        ));
                    }
                }
            }
        }
    }

    Ok(banner)
}

fn validate_snmp_access(
    dev: &Device,
    client_ip: Option<Ipv4Addr>,
    community: &str,
) -> Result<(), String> {
    if dev.junos.is_none() {
        if community == "public" {
            return Ok(());
        }
        return Err(format!(
            "SNMP authentication failed: invalid community '{community}' on {}",
            dev.name
        ));
    }
    let active = crate::junos::effective_active_config(dev);

    let Some(snmp_node) = find_junos_stanza(&active, &["snmp"]) else {
        // Default untouched Junos device keeps "public" open for backwards compatibility
        if community == "public" {
            return Ok(());
        }
        return Err(format!(
            "SNMP authentication failed: invalid community '{community}' on {}",
            dev.name
        ));
    };
    if !snmp_node.active {
        return Err(format!("SNMP service is disabled on {}", dev.name));
    }

    let Some(comm_node) = snmp_node.children.get("community") else {
        return Err(format!(
            "SNMP authentication failed: no communities configured on {}",
            dev.name
        ));
    };
    if !comm_node.active {
        return Err(format!(
            "SNMP authentication failed: communities are disabled on {}",
            dev.name
        ));
    }

    let Some(entry) = comm_node
        .children
        .get(community)
        .filter(|n| n.active && !is_group_meta_key(community))
    else {
        return Err(format!(
            "SNMP authentication failed: invalid community '{community}' on {}",
            dev.name
        ));
    };

    // Honor optional `snmp community <name> clients <cidr> [restrict]`
    if let Some(clients_node) = entry.children.get("clients").filter(|n| n.active) {
        let active_clients: Vec<(&String, &ConfigNode)> = clients_node
            .ordered_children()
            .into_iter()
            .filter(|(k, n)| n.active && !is_group_meta_key(k))
            .collect();
        if !active_clients.is_empty() {
            let Some(cip) = client_ip else {
                return Err(format!(
                    "SNMP access denied by community '{community}' client ACL on {}",
                    dev.name
                ));
            };
            let mut best_match: Option<(u8, bool)> = None;
            for (cidr_str, cnode) in active_clients {
                let parsed = cidr_str
                    .parse::<Ipv4Cidr>()
                    .or_else(|_| cidr_str.parse::<Ipv4Addr>().map(|ip| Ipv4Cidr { addr: ip, prefix_len: 32 }));
                if let Ok(cidr) = parsed {
                    if cidr.contains(cip) {
                        let restricted = cnode
                            .children
                            .get("restrict")
                            .is_some_and(|r| r.active);
                        if best_match.is_none_or(|(plen, _)| cidr.prefix_len >= plen) {
                            best_match = Some((cidr.prefix_len, restricted));
                        }
                    }
                }
            }
            match best_match {
                Some((_, false)) => {}
                _ => {
                    return Err(format!(
                        "SNMP access denied for {cip} by community '{community}' clients list on {}",
                        dev.name
                    ));
                }
            }
        }
    }

    Ok(())
}

pub fn snmp_mib_query(
    topo: &mut Topology,
    engine: &mut SimEngine,
    src_dev: DeviceId,
    target_host: &str,
    community: &str,
    oid: &str,
) -> Result<Vec<(String, String)>, String> {
    if community.trim().is_empty() {
        return Err("SNMP authentication failed: empty community string".into());
    }
    let dst_ip = resolve_hostname(topo, engine, src_dev, target_host)?;
    let (target_id, _) = engine.probe_service(
        topo,
        src_dev,
        dst_ip,
        ServiceProto::Snmp,
        161,
        &format!("GetNextRequest community={community} oid={oid}"),
    )?;

    let src_v4 = topo.devices.get(&src_dev).map(own_v4_ip);
    let dev = topo
        .devices
        .get(&target_id)
        .ok_or_else(|| "Target device missing".to_string())?;

    validate_snmp_access(dev, src_v4, community)?;

    let mut rows = Vec::new();
    match oid.trim() {
        ".1.3.6.1.2.1.1.1"
        | "1.3.6.1.2.1.1.1"
        | ".1.3.6.1.2.1.1.1.0"
        | "1.3.6.1.2.1.1.1.0"
        | "sysDescr"
        | "sysDescr.0" => {
            rows.push((
                ".1.3.6.1.2.1.1.1.0".into(),
                format!(
                    "LiteJunosLab {} ({})",
                    dev.kind.display_name(),
                    dev.kind.sku_name()
                ),
            ));
        }
        ".1.3.6.1.2.1.1.5"
        | "1.3.6.1.2.1.1.5"
        | ".1.3.6.1.2.1.1.5.0"
        | "1.3.6.1.2.1.1.5.0"
        | "sysName"
        | "sysName.0" => {
            rows.push((".1.3.6.1.2.1.1.5.0".into(), dev.name.clone()));
        }
        ".1.3.6.1.2.1.2.2" | "1.3.6.1.2.1.2.2" | "ifTable" => {
            for (idx, iface) in dev.interfaces.values().enumerate() {
                let status = if iface.is_up() { "up(1)" } else { "down(2)" };
                let mode = match &iface.port_mode {
                    SwitchPortMode::Routed => "routed",
                    SwitchPortMode::Access { .. } => "access",
                    SwitchPortMode::Trunk { .. } => "trunk",
                };
                rows.push((
                    format!(".1.3.6.1.2.1.2.2.1.2.{}", idx + 1),
                    format!("{} [{} | {} | mac={}]", iface.name, status, mode, iface.mac),
                ));
            }
        }
        ".1.3.6.1.2.1.4.21" | "1.3.6.1.2.1.4.21" | "ipRouteTable" => {
            for (idx, (_, cidr)) in dev.primary_l3_ips().iter().enumerate() {
                rows.push((
                    format!(".1.3.6.1.2.1.4.21.1.1.{}", idx + 1),
                    format!("{} -> direct", cidr.network_cidr()),
                ));
            }
            let has_default_static = dev.static_routes.iter().any(|r| r.prefix.prefix_len == 0);
            let mut next_hop_idx = 1usize;
            if !has_default_static {
                if let Some(gw) = dev.default_gateway() {
                    rows.push((
                        format!(".1.3.6.1.2.1.4.21.1.7.{next_hop_idx}"),
                        format!("0.0.0.0/0 -> to {gw} (default)"),
                    ));
                    next_hop_idx += 1;
                }
            }
            for r in &dev.static_routes {
                rows.push((
                    format!(".1.3.6.1.2.1.4.21.1.7.{next_hop_idx}"),
                    format!("{} -> {} (pref {})", r.prefix, r.next_hop, r.preference),
                ));
                next_hop_idx += 1;
            }
            for r in &dev.dynamic_routes {
                rows.push((
                    format!(".1.3.6.1.2.1.4.21.1.7.{next_hop_idx}"),
                    format!(
                        "{} -> {} via {} ({:?}, pref {}, metric {})",
                        r.prefix, r.next_hop_ip, r.egress_if, r.protocol, r.preference, r.metric
                    ),
                ));
                next_hop_idx += 1;
            }
        }
        ".1.3.6.1.2.1.4.22" | "1.3.6.1.2.1.4.22" | "ipNetToMediaTable" => {
            for (idx, e) in dev.arp_table.values().enumerate() {
                rows.push((
                    format!(".1.3.6.1.2.1.4.22.1.2.{}", idx + 1),
                    format!("{} -> {} ({})", e.ip, e.mac, e.interface),
                ));
            }
        }
        other => {
            rows.push((
                other.to_string(),
                format!("sysName={} | interfaces={}", dev.name, dev.interfaces.len()),
            ));
        }
    }
    if rows.is_empty() {
        rows.push((oid.to_string(), "(no entries)".into()));
    }
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::port_accepts_vlan;
    use crate::model::SwitchPortMode;

    #[test]
    fn test_port_accepts_vlan_matches_engine_l2_rules() {
        // Access port: accepts ONLY untagged frames; rejects ALL tagged frames (even same VID)
        let access10 = SwitchPortMode::Access { vlan_id: 10 };
        assert_eq!(port_accepts_vlan(&access10, None), Some(10));
        assert_eq!(port_accepts_vlan(&access10, Some(10)), None);
        assert_eq!(port_accepts_vlan(&access10, Some(20)), None);

        // Trunk port with NO native_vlan: rejects untagged frames (NEVER defaults to VLAN 1!)
        let trunk_no_native = SwitchPortMode::Trunk {
            allowed_vlans: vec![1, 10, 20],
            native_vlan: None,
        };
        assert_eq!(port_accepts_vlan(&trunk_no_native, None), None);
        assert_eq!(port_accepts_vlan(&trunk_no_native, Some(1)), Some(1));
        assert_eq!(port_accepts_vlan(&trunk_no_native, Some(10)), Some(10));
        assert_eq!(port_accepts_vlan(&trunk_no_native, Some(30)), None);

        // Trunk port WITH native_vlan: accepts untagged frames into native VLAN
        let trunk_native_99 = SwitchPortMode::Trunk {
            allowed_vlans: vec![10, 20],
            native_vlan: Some(99),
        };
        assert_eq!(port_accepts_vlan(&trunk_native_99, None), Some(99));
        assert_eq!(port_accepts_vlan(&trunk_native_99, Some(10)), Some(10));
        assert_eq!(port_accepts_vlan(&trunk_native_99, Some(30)), None);

        // Routed port is not a switched L2 port
        assert_eq!(port_accepts_vlan(&SwitchPortMode::Routed, None), None);
        assert_eq!(port_accepts_vlan(&SwitchPortMode::Routed, Some(10)), None);
    }
}
