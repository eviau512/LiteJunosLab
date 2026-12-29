use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::sync::{Mutex, OnceLock};

use crate::junos::config_tree::{apply_junos_config, RollbackEntry};
use crate::model::{DeviceId, Ipv4Cidr, Topology};
use crate::protocols::security::zone_if_matches;
use crate::protocols::types::{NatKind, NatMatchScope, NatRule};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NatLookupResult {
    Translated {
        ip: Ipv4Addr,
        port: Option<u16>,
        rule_idx: usize,
        port_no_translation: bool,
    },
    Off {
        rule_idx: usize,
    },
}

fn nat_direction_matches(
    scope: NatMatchScope,
    single_val: Option<&str>,
    list_vals: &[String],
    routing_inst: Option<&str>,
    iface: Option<&str>,
    resolved_zone: Option<&str>,
    resolved_ri: Option<&str>,
) -> bool {
    match scope {
        NatMatchScope::Interface => {
            let Some(ifn) = iface else {
                return false;
            };
            if !list_vals.is_empty() {
                list_vals.iter().any(|v| zone_if_matches(v, ifn))
            } else if let Some(s) = single_val {
                zone_if_matches(s, ifn)
            } else {
                true
            }
        }
        NatMatchScope::Zone => {
            if !list_vals.is_empty() {
                return list_vals.iter().any(|rz| {
                    rz.eq_ignore_ascii_case("any")
                        || resolved_zone.is_some_and(|z| z == rz)
                        || iface.is_some_and(|ifn| zone_if_matches(rz, ifn))
                });
            }
            let Some(rz) = single_val else {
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
        NatMatchScope::RoutingInstance => {
            let eff_ri = resolved_ri.unwrap_or("default");
            if !list_vals.is_empty() {
                list_vals.iter().any(|ri| ri == eff_ri)
            } else if let Some(ri) = routing_inst {
                ri == eff_ri
            } else {
                true
            }
        }
        NatMatchScope::Any => {
            if !list_vals.is_empty() {
                return list_vals.iter().any(|rz| {
                    rz.eq_ignore_ascii_case("any")
                        || resolved_zone.is_some_and(|z| z == rz)
                        || iface.is_some_and(|ifn| zone_if_matches(rz, ifn))
                });
            }
            let Some(rz) = single_val else {
                return true;
            };
            if rz.eq_ignore_ascii_case("any") {
                return true;
            }
            resolved_zone.is_some_and(|z| z == rz)
                || iface.is_some_and(|ifn| zone_if_matches(rz, ifn))
        }
    }
}

fn nat_from_matches(
    rule: &NatRule,
    iface: Option<&str>,
    zone: Option<&str>,
    ri: Option<&str>,
) -> bool {
    nat_direction_matches(
        rule.from_scope,
        rule.from_zone.as_deref(),
        &rule.from_zones,
        rule.from_routing_instance.as_deref(),
        iface,
        zone,
        ri,
    )
}

fn nat_to_matches(
    rule: &NatRule,
    iface: Option<&str>,
    zone: Option<&str>,
    ri: Option<&str>,
) -> bool {
    nat_direction_matches(
        rule.to_scope,
        rule.to_zone.as_deref(),
        &rule.to_zones,
        rule.to_routing_instance.as_deref(),
        iface,
        zone,
        ri,
    )
}

/// Priority rank for a NAT rule's match scope (lower value = higher priority:
/// `from interface` (0) > `from zone` (1) > `from routing-instance` (2) > `any` (3)).
fn rule_scope_priority(rule: &NatRule, include_to: bool) -> (u8, u8) {
    let rank = |s: NatMatchScope, has_val: bool| -> u8 {
        match s {
            NatMatchScope::Interface => 0,
            NatMatchScope::Zone => {
                if has_val {
                    1
                } else {
                    3
                }
            }
            NatMatchScope::RoutingInstance => 2,
            NatMatchScope::Any => 3,
        }
    };
    let from_has = rule.from_zone.is_some()
        || !rule.from_zones.is_empty()
        || rule.from_routing_instance.is_some();
    let to_has =
        rule.to_zone.is_some() || !rule.to_zones.is_empty() || rule.to_routing_instance.is_some();
    let from_r = rank(rule.from_scope, from_has);
    let to_r = if include_to {
        rank(rule.to_scope, to_has)
    } else {
        0
    };
    (from_r, to_r)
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

fn static_nat_ext_cidr(rule: &NatRule) -> Ipv4Cidr {
    if let Some(dm) = rule.dst_match {
        dm
    } else {
        Ipv4Cidr {
            addr: rule.translated_ip,
            prefix_len: rule.translated_prefix_len.unwrap_or(rule.src_match.prefix_len),
        }
    }
}

/// Translates `ip` from `src_cidr` into `dst_cidr` preserving host offset bits for subnet-to-subnet Static NAT.
fn translate_static_prefix(src_cidr: Ipv4Cidr, dst_cidr: Ipv4Cidr, ip: Ipv4Addr) -> Ipv4Addr {
    if src_cidr.prefix_len >= 32 || dst_cidr.prefix_len >= 32 {
        return dst_cidr.addr;
    }
    let host_mask = !src_cidr.mask();
    let host_offset = u32::from(ip) & host_mask;
    Ipv4Addr::from(dst_cidr.network_u32() | (host_offset & !dst_cidr.mask()))
}

fn translate_source_pool_ip(rule: &NatRule, src_ip: Ipv4Addr) -> Ipv4Addr {
    if let Some(end) = rule.pool_end_ip {
        let lo = u32::from(rule.translated_ip).min(u32::from(end));
        let hi = u32::from(rule.translated_ip).max(u32::from(end));
        let span = (hi - lo) as u64 + 1;
        let offset = (u32::from(src_ip) as u64) % span;
        return Ipv4Addr::from(lo + offset as u32);
    }
    if let Some(plen) = rule.translated_prefix_len {
        if plen < 32 {
            let cidr = Ipv4Cidr {
                addr: rule.translated_ip,
                prefix_len: plen,
            };
            let host_bits = 32 - plen;
            let span = 1u64 << host_bits;
            let offset = (u32::from(src_ip) as u64) % span;
            return Ipv4Addr::from(cidr.network_u32() + offset as u32);
        }
    }
    rule.translated_ip
}

fn translate_destination_pool_ip(
    rule: &NatRule,
    src_ip: Option<Ipv4Addr>,
    dst_ip: Ipv4Addr,
) -> Ipv4Addr {
    let matched_dst_cidr = rule
        .dst_match
        .filter(|dm| dm.contains(dst_ip))
        .or_else(|| {
            rule.extra_dst_matches
                .iter()
                .copied()
                .find(|dm| dm.contains(dst_ip))
        });

    let selector_offset = |span: u64| -> u32 {
        if let Some(dm) = matched_dst_cidr {
            if dm.prefix_len < 32 {
                let host_off = u32::from(dst_ip).saturating_sub(dm.network_u32());
                return ((host_off as u64) % span) as u32;
            }
        }
        ((u32::from(src_ip.unwrap_or(dst_ip)) as u64) % span) as u32
    };

    if let Some(end) = rule.pool_end_ip {
        let lo = u32::from(rule.translated_ip).min(u32::from(end));
        let hi = u32::from(rule.translated_ip).max(u32::from(end));
        let span = (hi - lo) as u64 + 1;
        return Ipv4Addr::from(lo + selector_offset(span));
    }
    if let Some(plen) = rule.translated_prefix_len {
        if plen < 32 {
            let cidr = Ipv4Cidr {
                addr: rule.translated_ip,
                prefix_len: plen,
            };
            let host_bits = 32 - plen;
            let span = 1u64 << host_bits;
            return Ipv4Addr::from(cidr.network_u32() + selector_offset(span));
        }
    }
    rule.translated_ip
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

/// Detailed Source NAT evaluation supporting:
/// - Static 1:1 / subnet-to-subnet reverse NAT precedence
/// - Rule-set priority (`from interface` > `from zone` > `from routing-instance`)
/// - Multi-zone lists and `from/to routing-instance`
/// - Pool range (`to <end>` and `/prefix`) IP selection and `port no-translation`
/// - Explicit `NatLookupResult::Off { rule_idx }` so callers can increment `off` rule hit counts
#[allow(clippy::too_many_arguments)]
pub fn evaluate_source_nat_detailed(
    rules: &[NatRule],
    src_ip: Ipv4Addr,
    dst_ip: Option<Ipv4Addr>,
    egress_if_ip: Option<Ipv4Addr>,
    in_if: Option<&str>,
    out_if: Option<&str>,
    in_zone: Option<&str>,
    out_zone: Option<&str>,
    in_ri: Option<&str>,
    out_ri: Option<&str>,
) -> Option<NatLookupResult> {
    // 1. Static NAT (outbound reverse mapping) takes precedence over Source NAT in Junos SRX.
    // On static rule-sets, `from` identifies the external zone/interface/routing-instance,
    // so outbound reverse mapping matches `from` against egress context.
    let mut static_indices: Vec<usize> = rules
        .iter()
        .enumerate()
        .filter(|(_, r)| r.kind == NatKind::StaticOneToOne)
        .map(|(i, _)| i)
        .collect();
    static_indices.sort_by_key(|&i| (rule_scope_priority(&rules[i], false), i));

    for idx in static_indices {
        let r = &rules[idx];
        if !nat_from_matches(r, out_if, out_zone, out_ri) {
            continue;
        }
        if !nat_src_matches(r, src_ip) {
            continue;
        }
        if !r.translated_ip.is_unspecified() {
            let ext_cidr = static_nat_ext_cidr(r);
            let out_ip = translate_static_prefix(r.src_match, ext_cidr, src_ip);
            return Some(NatLookupResult::Translated {
                ip: out_ip,
                port: None,
                rule_idx: idx,
                port_no_translation: true,
            });
        }
    }

    // 2. Source NAT rules ordered by rule-set specificity (`interface` > `zone` > `routing-instance`),
    // preserving configured rule order within the same specificity tier.
    let mut src_indices: Vec<usize> = rules
        .iter()
        .enumerate()
        .filter(|(_, r)| {
            matches!(
                r.kind,
                NatKind::SourcePat | NatKind::InterfacePat | NatKind::SourceOff
            )
        })
        .map(|(i, _)| i)
        .collect();
    src_indices.sort_by_key(|&i| (rule_scope_priority(&rules[i], true), i));

    for idx in src_indices {
        let r = &rules[idx];
        if !nat_from_matches(r, in_if, in_zone, in_ri) {
            continue;
        }
        if !nat_to_matches(r, out_if, out_zone, out_ri) {
            continue;
        }
        if !nat_addr_matches(r, src_ip, dst_ip) {
            continue;
        }
        if r.kind == NatKind::SourceOff {
            return Some(NatLookupResult::Off { rule_idx: idx });
        }
        if r.kind == NatKind::InterfacePat && r.translated_ip.is_unspecified() {
            if let Some(ip) = egress_if_ip {
                return Some(NatLookupResult::Translated {
                    ip,
                    port: None,
                    rule_idx: idx,
                    port_no_translation: r.port_no_translation,
                });
            }
        } else if !r.translated_ip.is_unspecified() {
            let ip = if r.kind == NatKind::SourcePat {
                translate_source_pool_ip(r, src_ip)
            } else {
                r.translated_ip
            };
            return Some(NatLookupResult::Translated {
                ip,
                port: None,
                rule_idx: idx,
                port_no_translation: r.port_no_translation,
            });
        }
    }
    None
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
    match evaluate_source_nat_detailed(
        rules,
        src_ip,
        dst_ip,
        egress_if_ip,
        in_if,
        out_if,
        in_zone,
        out_zone,
        None,
        None,
    ) {
        Some(NatLookupResult::Translated { ip, rule_idx, .. }) => Some((ip, rule_idx)),
        Some(NatLookupResult::Off { .. }) | None => None,
    }
}

/// Detailed Destination NAT evaluation enforcing rule-set priority (`interface` > `zone` > `routing-instance`)
/// and reporting `NatLookupResult::Off { rule_idx }` for `destination-nat off` hit-count accounting.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_destination_nat_detailed(
    rules: &[NatRule],
    src_ip: Option<Ipv4Addr>,
    dst_ip: Ipv4Addr,
    dst_port: Option<u16>,
    in_if: Option<&str>,
    in_zone: Option<&str>,
    in_ri: Option<&str>,
) -> Option<NatLookupResult> {
    let mut dst_indices: Vec<usize> = rules
        .iter()
        .enumerate()
        .filter(|(_, r)| matches!(r.kind, NatKind::Destination | NatKind::DestinationOff))
        .map(|(i, _)| i)
        .collect();
    dst_indices.sort_by_key(|&i| (rule_scope_priority(&rules[i], false), i));

    for idx in dst_indices {
        let r = &rules[idx];
        if !nat_from_matches(r, in_if, in_zone, in_ri) {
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
            return Some(NatLookupResult::Off { rule_idx: idx });
        }
        let ip = translate_destination_pool_ip(r, src_ip, dst_ip);
        return Some(NatLookupResult::Translated {
            ip,
            port: r.translated_port,
            rule_idx: idx,
            port_no_translation: false,
        });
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
    match evaluate_destination_nat_detailed(rules, src_ip, dst_ip, dst_port, in_if, in_zone, None) {
        Some(NatLookupResult::Translated {
            ip, port, rule_idx, ..
        }) => Some((ip, port, rule_idx)),
        Some(NatLookupResult::Off { .. }) | None => None,
    }
}

pub fn apply_destination_static_nat_in_ri(
    rules: &[NatRule],
    dst_ip: Ipv4Addr,
    in_if: Option<&str>,
    in_zone: Option<&str>,
    in_ri: Option<&str>,
) -> Option<(Ipv4Addr, usize)> {
    let mut static_indices: Vec<usize> = rules
        .iter()
        .enumerate()
        .filter(|(_, r)| r.kind == NatKind::StaticOneToOne)
        .map(|(i, _)| i)
        .collect();
    static_indices.sort_by_key(|&i| (rule_scope_priority(&rules[i], false), i));

    for idx in static_indices {
        let r = &rules[idx];
        if !nat_from_matches(r, in_if, in_zone, in_ri) {
            continue;
        }
        let ext_cidr = static_nat_ext_cidr(r);
        if ext_cidr.contains(dst_ip) {
            let inside_ip = translate_static_prefix(ext_cidr, r.src_match, dst_ip);
            return Some((inside_ip, idx));
        }
    }
    None
}

pub fn apply_destination_static_nat(
    rules: &[NatRule],
    dst_ip: Ipv4Addr,
    in_if: Option<&str>,
    in_zone: Option<&str>,
) -> Option<(Ipv4Addr, usize)> {
    apply_destination_static_nat_in_ri(rules, dst_ip, in_if, in_zone, None)
}

fn commit_confirmed_frac_accum() -> &'static Mutex<BTreeMap<(usize, DeviceId), f32>> {
    static ACC: OnceLock<Mutex<BTreeMap<(usize, DeviceId), f32>>> = OnceLock::new();
    ACC.get_or_init(|| Mutex::new(BTreeMap::new()))
}

/// Ticks `commit confirmed` countdown timers across all Junos devices in the topology.
/// Accumulates sub-second frame ticks per device so GUI render loops count down accurately.
/// Returns human-readable notifications when an unconfirmed commit automatically rolls back,
/// preserving the unconfirmed config in rollback history (`rollback 1`) rather than erasing it.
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
            if let Some(prev) = junos.rollbacks.first().cloned() {
                let expired_dev_name = dev.name.clone();
                // Preserve the unconfirmed configuration as rollback 1 (matching real Junos OS
                // commit-confirmed auto-rollback behavior, where rollback history is never erased).
                let unconfirmed_entry = junos.active_commit.take().unwrap_or_else(|| RollbackEntry {
                    timestamp: "unconfirmed commit".to_string(),
                    user: "lab".to_string(),
                    comment: Some("unconfirmed commit (auto-rolled back)".to_string()),
                    config: junos.active.clone(),
                });
                junos.rollbacks.insert(0, unconfirmed_entry);
                if junos.rollbacks.len() > 49 {
                    junos.rollbacks.truncate(49);
                }
                let restored_comment = prev
                    .comment
                    .clone()
                    .map(|c| format!(" ({c})"))
                    .unwrap_or_default();
                junos.active = prev.config.clone();
                junos.candidate = prev.config.clone();
                junos.active_commit = Some(RollbackEntry {
                    timestamp: prev.timestamp.clone(),
                    user: prev.user.clone(),
                    comment: prev.comment.clone(),
                    config: prev.config.clone(),
                });
                apply_junos_config(dev);
                let restored_name = dev.name.clone();
                rolled_back.push(format!(
                    "{expired_dev_name} (restored {restored_name}): commit confirmed timer expired — automatically rolled back to {}{restored_comment}; unconfirmed config preserved in rollback 1",
                    prev.timestamp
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
