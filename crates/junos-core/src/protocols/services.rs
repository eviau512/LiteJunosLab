use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::sync::{Mutex, OnceLock};

use crate::junos::config_tree::apply_junos_config;
use crate::model::{DeviceId, Topology};
use crate::protocols::security::zone_if_matches;
use crate::protocols::types::{NatKind, NatRule};

fn nat_zone_matches(
    rule_zone: Option<&str>,
    iface: Option<&str>,
    resolved_zone: Option<&str>,
) -> bool {
    let Some(rz) = rule_zone else {
        return true;
    };
    if rz.eq_ignore_ascii_case("any") {
        return true;
    }
    if let Some(z) = resolved_zone {
        if z == rz {
            return true;
        }
    }
    if let Some(ifn) = iface {
        if zone_if_matches(rz, ifn) {
            return true;
        }
    }
    false
}

fn nat_src_matches(rule: &NatRule, src_ip: Ipv4Addr) -> bool {
    rule.src_match.contains(src_ip)
        || rule.extra_src_matches.iter().any(|c| c.contains(src_ip))
}

fn nat_dst_matches(rule: &NatRule, dst_ip: Ipv4Addr) -> bool {
    let Some(dm) = rule.dst_match else {
        return true;
    };
    dm.contains(dst_ip) || rule.extra_dst_matches.iter().any(|c| c.contains(dst_ip))
}

pub fn apply_source_nat(
    rules: &[NatRule],
    src_ip: Ipv4Addr,
    egress_if_ip: Option<Ipv4Addr>,
    in_if: Option<&str>,
    out_if: Option<&str>,
) -> Option<Ipv4Addr> {
    apply_source_nat_with_zones(rules, src_ip, None, egress_if_ip, in_if, out_if, None, None)
        .map(|(ip, _)| ip)
}

fn nat_addr_matches(rule: &NatRule, src_ip: Ipv4Addr, dst_ip: Option<Ipv4Addr>) -> bool {
    if !nat_src_matches(rule, src_ip) {
        return false;
    }
    if let Some(dip) = dst_ip {
        if !nat_dst_matches(rule, dip) {
            return false;
        }
    }
    true
}

#[allow(clippy::too_many_arguments)]
pub fn apply_source_nat_with_zones(
    rules: &[NatRule],
    src_ip: Ipv4Addr,
    dst_ip: Option<Ipv4Addr>,
    egress_if_ip: Option<Ipv4Addr>,
    in_if: Option<&str>,
    out_if: Option<&str>,
    in_zone: Option<&str>,
    out_zone: Option<&str>,
) -> Option<(Ipv4Addr, usize)> {
    // Static 1:1 NAT takes precedence over Source NAT rules in Junos SRX.
    // On static rule-sets, `from zone <ext-zone>` identifies the external zone,
    // so outbound reverse mapping matches `from_zone` against the egress zone/interface.
    for (idx, r) in rules.iter().enumerate() {
        if r.kind != NatKind::StaticOneToOne {
            continue;
        }
        if !nat_zone_matches(r.from_zone.as_deref(), out_if, out_zone) {
            continue;
        }
        if !nat_addr_matches(r, src_ip, dst_ip) {
            continue;
        }
        if !r.translated_ip.is_unspecified() {
            return Some((r.translated_ip, idx));
        }
    }

    for (idx, r) in rules.iter().enumerate() {
        if !matches!(
            r.kind,
            NatKind::SourcePat | NatKind::InterfacePat | NatKind::SourceOff
        ) {
            continue;
        }
        if !nat_zone_matches(r.from_zone.as_deref(), in_if, in_zone) {
            continue;
        }
        if !nat_zone_matches(r.to_zone.as_deref(), out_if, out_zone) {
            continue;
        }
        if !nat_addr_matches(r, src_ip, dst_ip) {
            continue;
        }
        if r.kind == NatKind::SourceOff {
            return None;
        }
        if r.kind == NatKind::InterfacePat && r.translated_ip.is_unspecified() {
            if let Some(ip) = egress_if_ip {
                return Some((ip, idx));
            }
        } else if !r.translated_ip.is_unspecified() {
            return Some((r.translated_ip, idx));
        }
    }
    None
}

pub fn apply_destination_nat(
    rules: &[NatRule],
    src_ip: Option<Ipv4Addr>,
    dst_ip: Ipv4Addr,
    dst_port: Option<u16>,
    in_if: Option<&str>,
    in_zone: Option<&str>,
) -> Option<(Ipv4Addr, Option<u16>, usize)> {
    for (idx, r) in rules.iter().enumerate() {
        if !matches!(r.kind, NatKind::Destination | NatKind::DestinationOff) {
            continue;
        }
        if !nat_zone_matches(r.from_zone.as_deref(), in_if, in_zone) {
            continue;
        }
        if let Some(sip) = src_ip {
            if !nat_src_matches(r, sip) {
                continue;
            }
        }
        if !nat_dst_matches(r, dst_ip) {
            continue;
        }
        if let Some(dp) = r.dst_port {
            if dst_port != Some(dp) {
                continue;
            }
        }
        if r.kind == NatKind::DestinationOff {
            return None;
        }
        return Some((r.translated_ip, r.translated_port, idx));
    }
    None
}

pub fn apply_destination_static_nat(
    rules: &[NatRule],
    dst_ip: Ipv4Addr,
    in_if: Option<&str>,
    in_zone: Option<&str>,
) -> Option<(Ipv4Addr, usize)> {
    for (idx, r) in rules.iter().enumerate() {
        if r.kind == NatKind::StaticOneToOne
            && r.translated_ip == dst_ip
            && nat_zone_matches(r.from_zone.as_deref(), in_if, in_zone)
        {
            return Some((r.src_match.addr, idx));
        }
    }
    None
}

fn commit_confirmed_frac_accum() -> &'static Mutex<BTreeMap<(usize, DeviceId), f32>> {
    static ACC: OnceLock<Mutex<BTreeMap<(usize, DeviceId), f32>>> = OnceLock::new();
    ACC.get_or_init(|| Mutex::new(BTreeMap::new()))
}

/// Ticks `commit confirmed` countdown timers across all Junos devices in the topology.
/// Accumulates sub-second frame ticks per device so GUI render loops count down accurately.
/// Returns human-readable notifications when an unconfirmed commit automatically rolls back.
pub fn advance_commit_confirmed_timers(topo: &mut Topology, elapsed_secs: f32) -> Vec<String> {
    if !elapsed_secs.is_finite() || elapsed_secs <= 0.0 {
        return Vec::new();
    }
    let topo_key = topo as *const Topology as usize;
    let mut rolled_back = Vec::new();
    let mut any_changed = false;

    let mut acc = commit_confirmed_frac_accum()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if acc.len() > 4096 {
        acc.retain(|(tk, _), _| *tk == topo_key);
    }

    for (&did, dev) in topo.devices.iter_mut() {
        let Some(junos) = &mut dev.junos else {
            acc.remove(&(topo_key, did));
            continue;
        };
        let Some(rem) = junos.commit_confirmed_remaining else {
            acc.remove(&(topo_key, did));
            continue;
        };

        let entry = acc.entry((topo_key, did)).or_insert(0.0);
        *entry += elapsed_secs;
        let whole_secs = entry.floor() as u32;
        if whole_secs == 0 {
            continue;
        }
        *entry -= whole_secs as f32;

        if rem > whole_secs {
            junos.commit_confirmed_remaining = Some(rem - whole_secs);
        } else {
            junos.commit_confirmed_remaining = None;
            acc.remove(&(topo_key, did));
            if !junos.rollbacks.is_empty() {
                let prev = junos.rollbacks.remove(0);
                junos.active = prev.config.clone();
                junos.candidate = prev.config.clone();
                junos.active_commit = Some(prev);
                let dev_name = dev.name.clone();
                apply_junos_config(dev);
                rolled_back.push(format!(
                    "{dev_name}: commit confirmed timer expired — automatically rolled back to previous config"
                ));
                any_changed = true;
            }
        }
    }
    drop(acc);

    if any_changed {
        topo.recompute_link_states();
    }
    rolled_back
}
