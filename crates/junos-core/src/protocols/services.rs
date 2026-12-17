use std::net::Ipv4Addr;

use crate::junos::config_tree::apply_junos_config;
use crate::model::Topology;
use crate::protocols::types::{NatKind, NatRule};

pub fn apply_source_nat(
    rules: &[NatRule],
    src_ip: Ipv4Addr,
    egress_if_ip: Option<Ipv4Addr>,
    in_if: Option<&str>,
    out_if: Option<&str>,
) -> Option<Ipv4Addr> {
    for r in rules {
        if !matches!(
            r.kind,
            NatKind::SourcePat | NatKind::InterfacePat | NatKind::StaticOneToOne
        ) {
            continue;
        }
        if let Some(fz) = &r.from_zone {
            if let Some(iif) = in_if {
                if fz != iif && !fz.eq_ignore_ascii_case("any") {
                    // When zones are configured by interface or zone name, only skip if it explicitly names a different interface
                    if iif.starts_with("ge-") && fz.starts_with("ge-") && fz != iif {
                        continue;
                    }
                }
            }
        }
        if let Some(tz) = &r.to_zone {
            if let Some(oif) = out_if {
                if tz != oif && !tz.eq_ignore_ascii_case("any") && tz.starts_with("ge-") {
                    continue;
                }
            }
        }
        if r.src_match.contains(src_ip) {
            if r.kind == NatKind::InterfacePat && r.translated_ip.is_unspecified() {
                if let Some(ip) = egress_if_ip {
                    return Some(ip);
                }
            } else if !r.translated_ip.is_unspecified() {
                return Some(r.translated_ip);
            }
        }
    }
    None
}

pub fn apply_destination_static_nat(rules: &[NatRule], dst_ip: Ipv4Addr) -> Option<Ipv4Addr> {
    for r in rules {
        if r.kind == NatKind::StaticOneToOne && r.translated_ip == dst_ip {
            return Some(r.src_match.addr);
        }
    }
    None
}

/// Ticks `commit confirmed` countdown timers across all Junos devices in the topology.
/// Returns human-readable notifications when an unconfirmed commit automatically rolls back.
pub fn advance_commit_confirmed_timers(topo: &mut Topology, elapsed_secs: f32) -> Vec<String> {
    if elapsed_secs <= 0.0 {
        return Vec::new();
    }
    let whole_secs = elapsed_secs.floor() as u32;
    if whole_secs == 0 {
        return Vec::new();
    }
    let mut rolled_back = Vec::new();
    let mut any_changed = false;

    for dev in topo.devices.values_mut() {
        let Some(junos) = &mut dev.junos else {
            continue;
        };
        let Some(rem) = junos.commit_confirmed_remaining else {
            continue;
        };
        if rem > whole_secs {
            junos.commit_confirmed_remaining = Some(rem - whole_secs);
        } else {
            junos.commit_confirmed_remaining = None;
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

    if any_changed {
        topo.recompute_link_states();
    }
    rolled_back
}
