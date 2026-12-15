use std::net::Ipv4Addr;

use crate::junos::config_tree::apply_junos_config;
use crate::model::Topology;
use crate::protocols::types::{NatKind, NatRule};

pub fn apply_source_nat(rules: &[NatRule], src_ip: Ipv4Addr) -> Option<Ipv4Addr> {
    for r in rules {
        if r.src_match.contains(src_ip) {
            return Some(r.translated_ip);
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
    let whole_secs = elapsed_secs.max(1.0) as u32;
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
            if let Some(prev) = junos.rollbacks.first().cloned() {
                junos.active = prev.config.clone();
                junos.candidate = prev.config;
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
