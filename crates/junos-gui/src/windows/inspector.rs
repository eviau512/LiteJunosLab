use std::net::Ipv4Addr;

use egui::{Color32, RichText};
use junos_core::{
    ArpOp, Device, DhcpOp, DnsOp, DnsPacket, EmbeddedFlowV4, EmbeddedFlowV6, EthernetFrame,
    IcmpPacket, InFlightPacket, Ipv4Cidr, L2Payload, L3Payload, PacketTraceRecord, SimMode,
    TcpFlags,
};

use crate::app_state::LabApp;

/// Filter configuration for the Packet Inspector event list (protocol chips + search query).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct TraceFilterState {
    pub icmp: bool,
    pub arp_ndp: bool,
    pub tcp_udp: bool,
    pub dhcp_dns: bool,
    pub mpls: bool,
    pub esp: bool,
    pub vlan: bool,
    pub dropped_only: bool,
    pub search_query: String,
}

impl TraceFilterState {
    /// True when no protocol chip or `Dropped` toggle is restricting the event stream.
    pub fn is_all(&self) -> bool {
        !self.has_protocol_filter() && !self.dropped_only
    }

    pub fn has_protocol_filter(&self) -> bool {
        self.icmp
            || self.arp_ndp
            || self.tcp_udp
            || self.dhcp_dns
            || self.mpls
            || self.esp
            || self.vlan
    }

    /// Resets all toggleable protocol/drop chips back to `All` (preserves search text).
    pub fn clear_chips(&mut self) {
        self.icmp = false;
        self.arp_ndp = false;
        self.tcp_udp = false;
        self.dhcp_dns = false;
        self.mpls = false;
        self.esp = false;
        self.vlan = false;
        self.dropped_only = false;
    }

    /// Clears all chips and search query.
    pub fn reset(&mut self) {
        self.clear_chips();
        self.search_query.clear();
    }

    /// Compact bitmask representing all boolean filter chips for O(1) cache key comparisons.
    pub fn chip_filter_bits(&self) -> u16 {
        u16::from(self.icmp)
            | (u16::from(self.arp_ndp) << 1)
            | (u16::from(self.tcp_udp) << 2)
            | (u16::from(self.dhcp_dns) << 3)
            | (u16::from(self.mpls) << 4)
            | (u16::from(self.esp) << 5)
            | (u16::from(self.vlan) << 6)
            | (u16::from(self.dropped_only) << 7)
    }

    /// Deterministic FNV-1a hash of the normalized (trimmed, ASCII-lowercased) search query.
    pub fn search_query_hash(&self) -> u64 {
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for &b in self.search_query.trim().as_bytes() {
            h ^= u64::from(b.to_ascii_lowercase());
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        h
    }

    pub fn matches_record(&self, rec: &PacketTraceRecord) -> bool {
        if self.dropped_only && rec.dropped_reason.is_none() {
            return false;
        }
        if self.has_protocol_filter() {
            let mut matched_proto = false;
            let frames = std::iter::once(&rec.inbound_frame)
                .chain(rec.outputs.iter().map(|(_, f)| f));
            for f in frames {
                if (self.icmp && frame_is_icmp(f))
                    || (self.arp_ndp && frame_is_arp_or_ndp(f))
                    || (self.tcp_udp && frame_is_tcp_or_udp(f))
                    || (self.dhcp_dns && frame_is_dhcp_or_dns(f))
                    || (self.mpls && frame_has_mpls(f))
                    || (self.esp && frame_has_esp(f))
                    || (self.vlan && frame_has_vlan(f))
                {
                    matched_proto = true;
                    break;
                }
            }
            if !matched_proto {
                return false;
            }
        }
        let q = self.search_query.trim().to_ascii_lowercase();
        if !q.is_empty() && !record_matches_query(rec, &q) {
            return false;
        }
        true
    }
}

/// Cache invalidation key for the Packet Inspector filtered trace index list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TraceFilterCacheKey {
    pub trace_len: usize,
    pub first_trace_id: Option<u64>,
    pub last_trace_id: Option<u64>,
    pub chip_filter_bits: u16,
    pub search_query_hash: u64,
    pub search_query_len: usize,
}

impl TraceFilterCacheKey {
    pub fn compute(trace_log: &[PacketTraceRecord], filter: &TraceFilterState) -> Self {
        Self {
            trace_len: trace_log.len(),
            first_trace_id: trace_log.first().map(|r| r.id),
            last_trace_id: trace_log.last().map(|r| r.id),
            chip_filter_bits: filter.chip_filter_bits(),
            search_query_hash: filter.search_query_hash(),
            search_query_len: filter.search_query.trim().len(),
        }
    }
}

/// Cached `filtered_indices` for the Packet Inspector to avoid 60-FPS full-log scans & allocations.
#[derive(Debug, Default, Clone)]
pub struct TraceFilterCache {
    pub key: Option<TraceFilterCacheKey>,
    pub filtered_indices: Vec<usize>,
    pub rebuild_count: u64,
}

impl TraceFilterCache {
    pub fn invalidate(&mut self) {
        self.key = None;
        self.filtered_indices.clear();
    }

    pub fn ensure_updated(
        &mut self,
        trace_log: &[PacketTraceRecord],
        filter: &TraceFilterState,
    ) -> &[usize] {
        let key = TraceFilterCacheKey::compute(trace_log, filter);
        if self.key.as_ref() != Some(&key) {
            self.filtered_indices.clear();
            self.filtered_indices.extend(
                trace_log
                    .iter()
                    .enumerate()
                    .filter(|(_, r)| filter.matches_record(r))
                    .map(|(idx, _)| idx),
            );
            self.key = Some(key);
            self.rebuild_count = self.rebuild_count.saturating_add(1);
        }
        &self.filtered_indices
    }
}

fn frame_is_outer_esp(frame: &EthernetFrame) -> bool {
    match &frame.payload {
        L2Payload::Ipv4(ip) => ip.protocol == 50,
        L2Payload::Ipv6(ip6) => ip6.next_header == 50,
        _ => false,
    }
}

fn frame_is_icmp(frame: &EthernetFrame) -> bool {
    if frame_is_outer_esp(frame) {
        return false;
    }
    match &frame.payload {
        L2Payload::Ipv4(ip) => ip.protocol == 1 || matches!(ip.payload, L3Payload::Icmp(_)),
        L2Payload::Ipv6(ip6) => matches!(ip6.payload, L3Payload::Icmp(_)),
        _ => false,
    }
}

fn frame_is_arp_or_ndp(frame: &EthernetFrame) -> bool {
    if frame_is_outer_esp(frame) {
        return false;
    }
    match &frame.payload {
        L2Payload::Arp(_) => true,
        L2Payload::Ipv6(ip6) => matches!(ip6.payload, L3Payload::Ndp { .. }),
        _ => false,
    }
}

fn frame_is_tcp_or_udp(frame: &EthernetFrame) -> bool {
    if frame_is_outer_esp(frame) {
        return false;
    }
    match &frame.payload {
        L2Payload::Ipv4(ip) => {
            matches!(ip.protocol, 6 | 17)
                || matches!(
                    ip.payload,
                    L3Payload::HttpProbe { .. } | L3Payload::ServiceProbe { .. }
                )
        }
        L2Payload::Ipv6(ip6) => {
            matches!(ip6.next_header, 6 | 17)
                || matches!(
                    ip6.payload,
                    L3Payload::HttpProbe { .. } | L3Payload::ServiceProbe { .. }
                )
        }
        _ => false,
    }
}

fn frame_is_dhcp_or_dns(frame: &EthernetFrame) -> bool {
    if frame_is_outer_esp(frame) {
        return false;
    }
    match &frame.payload {
        L2Payload::Ipv4(ip) => matches!(ip.payload, L3Payload::Dhcp(_) | L3Payload::Dns(_)),
        L2Payload::Ipv6(ip6) => matches!(ip6.payload, L3Payload::Dhcp(_) | L3Payload::Dns(_)),
        _ => false,
    }
}

fn frame_has_mpls(frame: &EthernetFrame) -> bool {
    !frame.mpls_labels.is_empty() || frame.ethertype == 0x8847
}

fn frame_has_esp(frame: &EthernetFrame) -> bool {
    if frame.esp.is_some() {
        return true;
    }
    match &frame.payload {
        L2Payload::Ipv4(ip) => ip.protocol == 50,
        L2Payload::Ipv6(ip6) => ip6.next_header == 50,
        _ => false,
    }
}

fn frame_has_vlan(frame: &EthernetFrame) -> bool {
    frame.vlan_tag.is_some()
}

fn record_matches_query(rec: &PacketTraceRecord, q_lower: &str) -> bool {
    if rec.device_name.to_ascii_lowercase().contains(q_lower)
        || rec.ingress_if.to_ascii_lowercase().contains(q_lower)
        || rec.frame_id.to_string().contains(q_lower)
        || rec.id.to_string().contains(q_lower)
        || rec
            .inbound_frame
            .protocol_label()
            .to_ascii_lowercase()
            .contains(q_lower)
        || rec
            .inbound_frame
            .summary()
            .to_ascii_lowercase()
            .contains(q_lower)
    {
        return true;
    }
    if let Some(drop) = &rec.dropped_reason {
        if drop.to_ascii_lowercase().contains(q_lower) {
            return true;
        }
    }
    if rec
        .decisions
        .iter()
        .any(|d| d.to_ascii_lowercase().contains(q_lower))
    {
        return true;
    }
    for (out_if, out_f) in &rec.outputs {
        if out_if.to_ascii_lowercase().contains(q_lower)
            || out_f.id.to_string().contains(q_lower)
            || out_f.protocol_label().to_ascii_lowercase().contains(q_lower)
            || out_f.summary().to_ascii_lowercase().contains(q_lower)
        {
            return true;
        }
    }
    // Check full formatted inbound details (MACs, IPs, ports, SPI, DSCP/DF, embedded flow)
    if format_frame_details_lines(&rec.inbound_frame)
        .iter()
        .any(|l| l.to_ascii_lowercase().contains(q_lower))
    {
        return true;
    }
    // Also check key fields of outbound frames (e.g. translated SNAT/DNAT IPs, PAT ports, MPLS, ESP, MACs)
    rec.outputs.iter().any(|(_, out_f)| {
        format_frame_details_lines(out_f)
            .iter()
            .any(|l| l.to_ascii_lowercase().contains(q_lower))
    })
}

/// Filters `records` according to the active `TraceFilterState`, preserving chronological order.
pub fn filter_trace_records<'a>(
    records: &'a [PacketTraceRecord],
    filter: &TraceFilterState,
) -> Vec<&'a PacketTraceRecord> {
    records.iter().filter(|r| filter.matches_record(r)).collect()
}

/// Computes the next selected trace ID when stepping backwards (`delta < 0`) or forwards (`delta > 0`)
/// through chronologically ordered `filtered_ids`.
pub fn navigate_trace_selection(
    filtered_ids: &[u64],
    current: Option<u64>,
    delta: isize,
) -> Option<u64> {
    if filtered_ids.is_empty() {
        return None;
    }
    match current.and_then(|cid| filtered_ids.iter().position(|&id| id == cid)) {
        Some(idx) => {
            let next_idx = if delta < 0 {
                idx.saturating_sub(delta.unsigned_abs())
            } else {
                idx.saturating_add(delta as usize).min(filtered_ids.len() - 1)
            };
            Some(filtered_ids[next_idx])
        }
        None => {
            if delta < 0 {
                filtered_ids.last().copied()
            } else {
                filtered_ids.first().copied()
            }
        }
    }
}

/// Structured Packet Tracer-style OSI Layer 1–7 row comparing Inbound vs Outbound frame state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OsiLayerRow {
    pub layer: String,
    pub inbound: String,
    pub outbound: String,
    pub changed: bool,
    pub change_note: Option<String>,
}

/// Builds the canonical OSI Layer 1–7 side-by-side (`In Layers` vs `Out Layers`) table
/// for a `PacketTraceRecord` (comparing Inbound against primary Outbound frame 0, or Dropped/Local).
pub fn build_osi_layer_comparison(rec: &PacketTraceRecord) -> Vec<OsiLayerRow> {
    build_osi_layer_comparison_for_output_with_device(rec, 0, None)
}

/// Builds the OSI Layer 1–7 side-by-side table comparing Inbound against `rec.outputs[output_idx]`.
pub fn build_osi_layer_comparison_for_output(
    rec: &PacketTraceRecord,
    output_idx: usize,
) -> Vec<OsiLayerRow> {
    build_osi_layer_comparison_for_output_with_device(rec, output_idx, None)
}

/// Builds the OSI Layer 1–7 side-by-side table comparing Inbound against `rec.outputs[output_idx]`,
/// optionally using the actual `Device` metadata (e.g. `lag_members`) for authoritative L1 LAG reporting.
pub fn build_osi_layer_comparison_for_output_with_device(
    rec: &PacketTraceRecord,
    output_idx: usize,
    dev: Option<&Device>,
) -> Vec<OsiLayerRow> {
    let in_f = &rec.inbound_frame;
    let selected_out = rec
        .outputs
        .get(output_idx)
        .or_else(|| rec.outputs.first());

    let mut rows = Vec::with_capacity(6);

    // Layer 1 (Physical)
    let in_lag_parent = device_lag_parent(dev, &rec.ingress_if);
    let in_l1 = format_l1_side(&rec.ingress_if, in_f, in_lag_parent, false, None);
    let (out_l1, l1_changed, l1_note) = if let Some((out_if, out_f)) = selected_out {
        let extra_ports = rec.outputs.len().saturating_sub(1);
        let suffix = if extra_ports > 0 {
            Some(format!("+{extra_ports} flooded egress"))
        } else {
            None
        };
        let out_lag_parent = device_lag_parent(dev, out_if);
        let out_str = format_l1_side(out_if, out_f, out_lag_parent, true, suffix.as_deref());
        let changed = out_if != &rec.ingress_if;
        let note = if changed {
            Some(format!("{} -> {}", rec.ingress_if, out_if))
        } else {
            None
        };
        (out_str, changed, note)
    } else if let Some(drop) = &rec.dropped_reason {
        (
            format!("DROPPED: {drop}"),
            true,
            Some("Frame Dropped".to_string()),
        )
    } else {
        (
            "— (Local Delivery / Terminated)".to_string(),
            false,
            None,
        )
    };
    rows.push(OsiLayerRow {
        layer: "Layer 1 (Physical)".into(),
        inbound: in_l1,
        outbound: out_l1,
        changed: l1_changed,
        change_note: l1_note,
    });

    // Layer 2 (Data Link)
    let in_l2 = format_l2_layer(in_f);
    let (out_l2, l2_changed, l2_note) = if let Some((_, out_f)) = selected_out {
        let out_str = format_l2_layer(out_f);
        let note = diff_l2_layers(in_f, out_f);
        let changed = note.is_some() || in_l2 != out_str;
        (out_str, changed, note)
    } else {
        ("—".to_string(), false, None)
    };
    rows.push(OsiLayerRow {
        layer: "Layer 2 (Data Link)".into(),
        inbound: in_l2,
        outbound: out_l2,
        changed: l2_changed,
        change_note: l2_note,
    });

    // Layer 2.5 (MPLS)
    let in_mpls = format_mpls_layer(in_f);
    let (out_mpls, mpls_changed, mpls_note) = if let Some((_, out_f)) = selected_out {
        let out_str = format_mpls_layer(out_f);
        let note = diff_mpls_layers(in_f, out_f, &rec.decisions);
        let changed = note.is_some() || in_mpls != out_str;
        (out_str, changed, note)
    } else {
        ("—".to_string(), false, None)
    };
    rows.push(OsiLayerRow {
        layer: "Layer 2.5 (MPLS)".into(),
        inbound: in_mpls,
        outbound: out_mpls,
        changed: mpls_changed,
        change_note: mpls_note,
    });

    // Layer 3 (Network)
    let in_l3 = format_l3_layer(in_f);
    let (out_l3, l3_changed, l3_note) = if let Some((_, out_f)) = selected_out {
        let out_str = format_l3_layer(out_f);
        let note = diff_l3_layers(in_f, out_f);
        let changed = note.is_some() || in_l3 != out_str;
        (out_str, changed, note)
    } else {
        ("—".to_string(), false, None)
    };
    rows.push(OsiLayerRow {
        layer: "Layer 3 (Network)".into(),
        inbound: in_l3,
        outbound: out_l3,
        changed: l3_changed,
        change_note: l3_note,
    });

    // Layer 4 (Transport)
    let in_l4 = format_l4_layer(in_f);
    let (out_l4, l4_changed, l4_note) = if let Some((_, out_f)) = selected_out {
        let out_str = format_l4_layer(out_f);
        let note = diff_l4_layers(in_f, out_f);
        let changed = note.is_some() || in_l4 != out_str;
        (out_str, changed, note)
    } else {
        ("—".to_string(), false, None)
    };
    rows.push(OsiLayerRow {
        layer: "Layer 4 (Transport)".into(),
        inbound: in_l4,
        outbound: out_l4,
        changed: l4_changed,
        change_note: l4_note,
    });

    // Layer 7 (Application / Control)
    let in_l7 = format_l7_layer(in_f);
    let (out_l7, l7_changed, l7_note) = if let Some((_, out_f)) = selected_out {
        let out_str = format_l7_layer(out_f);
        let changed = in_l7 != out_str;
        let note = changed.then(|| "Application Payload Updated".to_string());
        (out_str, changed, note)
    } else {
        ("—".to_string(), false, None)
    };
    rows.push(OsiLayerRow {
        layer: "Layer 7 (Application)".into(),
        inbound: in_l7,
        outbound: out_l7,
        changed: l7_changed,
        change_note: l7_note,
    });

    rows
}

/// Builds an OSI Layer 1–7 inspection table for an in-flight canvas envelope (e.g. hop 0
/// before `Step Hop` has produced a `PacketTraceRecord` on the receiving device).
pub fn build_osi_layer_comparison_for_inflight(
    anim: &InFlightPacket,
    from_name: &str,
    to_name: &str,
) -> Vec<OsiLayerRow> {
    let f = &anim.frame;
    vec![
        OsiLayerRow {
            layer: "Layer 1 (Physical)".into(),
            inbound: format!("Origin: {from_name} | Link: UP"),
            outbound: format!("Pending -> {to_name} ({}) | Link: UP", anim.to_if),
            changed: false,
            change_note: None,
        },
        OsiLayerRow {
            layer: "Layer 2 (Data Link)".into(),
            inbound: format_l2_layer(f),
            outbound: "— (In Flight)".into(),
            changed: false,
            change_note: None,
        },
        OsiLayerRow {
            layer: "Layer 2.5 (MPLS)".into(),
            inbound: format_mpls_layer(f),
            outbound: "— (In Flight)".into(),
            changed: false,
            change_note: None,
        },
        OsiLayerRow {
            layer: "Layer 3 (Network)".into(),
            inbound: format_l3_layer(f),
            outbound: "— (In Flight)".into(),
            changed: false,
            change_note: None,
        },
        OsiLayerRow {
            layer: "Layer 4 (Transport)".into(),
            inbound: format_l4_layer(f),
            outbound: "— (In Flight)".into(),
            changed: false,
            change_note: None,
        },
        OsiLayerRow {
            layer: "Layer 7 (Application)".into(),
            inbound: format_l7_layer(f),
            outbound: "— (In Flight)".into(),
            changed: false,
            change_note: None,
        },
    ]
}

fn device_lag_parent<'a>(dev: Option<&'a Device>, port: &str) -> Option<&'a str> {
    let dev = dev?;
    if let Some(ae) = dev.lag_members.get(port) {
        return Some(ae.as_str());
    }
    let base = port.split('.').next().unwrap_or(port);
    dev.lag_members.get(base).map(String::as_str)
}

fn format_l1_side(
    port: &str,
    frame: &EthernetFrame,
    lag_parent: Option<&str>,
    is_egress: bool,
    extra: Option<&str>,
) -> String {
    let mut notes = Vec::new();
    if let Some(tag) = frame.vlan_tag {
        notes.push(format!("802.1Q VLAN {}", tag.vid));
    }
    if port.starts_with("ae") {
        notes.push("LAG Bundle".to_string());
    } else if let Some(ae) = lag_parent {
        notes.push(format!("LAG Member ({ae})"));
    }
    if port.starts_with("st0") {
        notes.push("IPsec Tunnel IF".to_string());
    }
    if let Some(sz) = frame.l3_data_bytes {
        notes.push(format!("L3={sz}B"));
    }
    if let Some(ex) = extra {
        notes.push(ex.to_string());
    }
    let dir = if is_egress { "Egress" } else { "Ingress" };
    if notes.is_empty() {
        format!("{dir} Port: {port} | Link: UP")
    } else {
        format!("{dir} Port: {port} | Link: UP ({})", notes.join(", "))
    }
}

pub fn ethertype_name(ethertype: u16) -> &'static str {
    match ethertype {
        0x0800 => "IPv4",
        0x0806 => "ARP",
        0x8100 => "802.1Q",
        0x86dd => "IPv6",
        0x8847 => "MPLS",
        0x888e => "802.1X EAPoL",
        0x88cc => "LLDP",
        _ => "Ethernet",
    }
}

fn format_l2_layer(frame: &EthernetFrame) -> String {
    let tag_str = frame
        .vlan_tag
        .map(|t| format!("802.1Q VID={} PCP={}", t.vid, t.pcp))
        .unwrap_or_else(|| "Untagged".into());
    format!(
        "EthII: {} -> {} | EtherType: 0x{:04x} ({}) | {tag_str}",
        frame.src_mac,
        frame.dst_mac,
        frame.ethertype,
        ethertype_name(frame.ethertype)
    )
}

fn diff_l2_layers(in_f: &EthernetFrame, out_f: &EthernetFrame) -> Option<String> {
    let mut notes = Vec::new();
    match (in_f.vlan_tag, out_f.vlan_tag) {
        (None, Some(t)) => notes.push(format!("802.1Q Tag Push (VID={})", t.vid)),
        (Some(t), None) => notes.push(format!("802.1Q Tag Pop (VID={})", t.vid)),
        (Some(a), Some(b)) if a.vid != b.vid => {
            notes.push(format!("802.1Q Tag Swap (VID {} -> {})", a.vid, b.vid));
        }
        (Some(a), Some(b)) if a.pcp != b.pcp => {
            notes.push(format!("802.1Q PCP ({} -> {})", a.pcp, b.pcp));
        }
        _ => {}
    }
    if in_f.ethertype != out_f.ethertype {
        notes.push(format!(
            "EtherType 0x{:04x} -> 0x{:04x}",
            in_f.ethertype, out_f.ethertype
        ));
    }
    if in_f.src_mac != out_f.src_mac || in_f.dst_mac != out_f.dst_mac {
        notes.push("L2 MAC Rewrite".to_string());
    }
    if notes.is_empty() {
        None
    } else {
        Some(notes.join(" | "))
    }
}

fn format_mpls_layer(frame: &EthernetFrame) -> String {
    if frame.mpls_labels.is_empty() {
        return "—".to_string();
    }
    let stack: Vec<String> = frame
        .mpls_labels
        .iter()
        .map(|l| {
            let tag = match l.label {
                0 => " (IPv4 Explicit Null)",
                2 => " (Explicit Null)",
                _ => "",
            };
            format!(
                "Label={}{} EXP={} TTL={} S={}",
                l.label,
                tag,
                l.exp,
                l.ttl,
                if l.bos { 1 } else { 0 }
            )
        })
        .collect();
    format!("MPLS Stack: [{}]", stack.join(" -> "))
}

fn diff_mpls_layers(
    in_f: &EthernetFrame,
    out_f: &EthernetFrame,
    decisions: &[String],
) -> Option<String> {
    let in_s = &in_f.mpls_labels;
    let out_s = &out_f.mpls_labels;
    if in_s.is_empty() && out_s.is_empty() {
        return None;
    }
    if in_s.is_empty() && !out_s.is_empty() {
        let ls: Vec<String> = out_s
            .iter()
            .map(|l| {
                if l.label == 2 {
                    "2 (Explicit Null)".to_string()
                } else {
                    l.label.to_string()
                }
            })
            .collect();
        return Some(format!("MPLS Push [{}]", ls.join(" -> ")));
    }
    if !in_s.is_empty() && out_s.is_empty() {
        let popped = in_s[0].label;
        let has_pop_vrf = decisions
            .iter()
            .any(|d| d.contains("PopVrf") || d.to_ascii_lowercase().contains("vrf"));
        let has_php = decisions.iter().any(|d| d.contains("PHP"));
        return Some(if popped == 2 {
            "MPLS Pop Explicit Null (2)".to_string()
        } else if has_pop_vrf {
            format!("MPLS PopVrf (Label={popped})")
        } else if has_php {
            format!("MPLS PHP (Label={popped})")
        } else {
            format!("MPLS Pop (Label={popped})")
        });
    }
    if in_s.len() > out_s.len() {
        let popped = in_s[0].label;
        let has_php = decisions.iter().any(|d| d.contains("PHP"));
        return Some(if has_php {
            format!("MPLS PHP (Pop Label={popped})")
        } else {
            format!("MPLS Pop (Label={popped})")
        });
    }
    if in_s.len() < out_s.len() {
        return Some(format!("MPLS Push (Top Label={})", out_s[0].label));
    }
    let is_swap = in_s[0].label != out_s[0].label
        || decisions.iter().any(|d| d.contains("MPLS Swap"));
    if is_swap {
        if in_s[0].ttl != out_s[0].ttl {
            return Some(format!(
                "MPLS Swap ({} -> {}, TTL {} -> {})",
                in_s[0].label, out_s[0].label, in_s[0].ttl, out_s[0].ttl
            ));
        }
        return Some(format!("MPLS Swap ({} -> {})", in_s[0].label, out_s[0].label));
    }
    if in_s[0].ttl != out_s[0].ttl {
        return Some(format!(
            "MPLS TTL ({} -> {})",
            in_s[0].ttl, out_s[0].ttl
        ));
    }
    None
}

fn format_icmp_v4_detail(icmp: &IcmpPacket, icmp_code: Option<u8>) -> String {
    match icmp {
        IcmpPacket::EchoRequest { id, seq } => {
            format!("ICMPv4 Type=8 Code=0 (Echo Request, id={id}, seq={seq})")
        }
        IcmpPacket::EchoReply { id, seq } => {
            format!("ICMPv4 Type=0 Code=0 (Echo Reply, id={id}, seq={seq})")
        }
        IcmpPacket::TimeExceeded => {
            let code = icmp_code.unwrap_or(0);
            format!("ICMPv4 Type=11 Code={code} (Time Exceeded)")
        }
        IcmpPacket::DestUnreachable => {
            let code = icmp_code.unwrap_or(3);
            let label = match code {
                0 => "Net Unreachable",
                1 => "Host Unreachable",
                2 => "Protocol Unreachable",
                3 => "Dest Unreachable",
                4 => "Fragmentation Needed & DF Set",
                13 => "Admin Prohibited",
                _ => "Dest Unreachable",
            };
            format!("ICMPv4 Type=3 Code={code} ({label})")
        }
        IcmpPacket::PacketTooBig { mtu } => {
            format!("ICMPv4 Type=3 Code=4 (Fragmentation Needed, MTU={mtu})")
        }
    }
}

fn format_icmp_v6_detail(icmp: &IcmpPacket, icmp_code: Option<u8>) -> String {
    match icmp {
        IcmpPacket::EchoRequest { id, seq } => {
            format!("ICMPv6 Type=128 Code=0 (Echo Request, id={id}, seq={seq})")
        }
        IcmpPacket::EchoReply { id, seq } => {
            format!("ICMPv6 Type=129 Code=0 (Echo Reply, id={id}, seq={seq})")
        }
        IcmpPacket::TimeExceeded => {
            let code = icmp_code.unwrap_or(0);
            format!("ICMPv6 Type=3 Code={code} (Time Exceeded)")
        }
        IcmpPacket::DestUnreachable => {
            let code = icmp_code.unwrap_or(0);
            let label = match code {
                1 => "Admin Prohibited",
                3 => "Address Unreachable",
                4 => "Port Unreachable",
                _ => "Dest Unreachable",
            };
            format!("ICMPv6 Type=1 Code={code} ({label})")
        }
        IcmpPacket::PacketTooBig { mtu } => {
            format!("ICMPv6 Type=2 Code=0 (Packet Too Big, MTU={mtu})")
        }
    }
}

fn format_embedded_v4(emb: EmbeddedFlowV4) -> String {
    format!(
        "Embedded Original IPv4: {}:{} -> {}:{} | Proto={} ({})",
        emb.orig_src,
        emb.orig_src_port,
        emb.orig_dst,
        emb.orig_dst_port,
        emb.orig_proto,
        ip_protocol_name(emb.orig_proto)
    )
}

fn format_embedded_v6(emb: EmbeddedFlowV6) -> String {
    format!(
        "Embedded Original IPv6: [{}]:{} -> [{}]:{} | NextHdr={} ({})",
        emb.orig_src,
        emb.orig_src_port,
        emb.orig_dst,
        emb.orig_dst_port,
        emb.orig_proto,
        ip_protocol_name(emb.orig_proto)
    )
}

fn format_esp_header(esp: &junos_core::EspHeader) -> String {
    let gw = match (esp.outer_src, esp.outer_dst) {
        (Some(s), Some(d)) => format!(" | Tunnel GW: {s} -> {d}"),
        (Some(s), None) => format!(" | Tunnel Src: {s}"),
        (None, Some(d)) => format!(" | Tunnel Dst: {d}"),
        (None, None) => String::new(),
    };
    let mut algos = Vec::new();
    if !esp.encryption.is_empty() {
        algos.push(esp.encryption.as_str());
    }
    if !esp.authentication.is_empty() {
        algos.push(esp.authentication.as_str());
    }
    let algo_str = if algos.is_empty() {
        String::new()
    } else {
        format!(" | Algos: {}", algos.join("/"))
    };
    format!(
        "ESP (IPsec Tunnel, Proto=50): SPI=0x{:08x} Seq={}{}{}",
        esp.spi, esp.seq, gw, algo_str
    )
}

fn format_l3_layer(frame: &EthernetFrame) -> String {
    let mut lines = Vec::new();
    let len_str = frame
        .l3_data_bytes
        .map(|sz| format!(" | Len={sz}B"))
        .unwrap_or_default();
    let dscp_str = if frame.dscp != 0 {
        format!(" | DSCP={}", frame.dscp)
    } else {
        String::new()
    };
    let df_str = if frame.df { " | DF" } else { "" };
    match &frame.payload {
        L2Payload::Arp(a) => {
            lines.push(format!(
                "ARP {:?}: {} ({}) -> {} ({})",
                a.op, a.sender_ip, a.sender_mac, a.target_ip, a.target_mac
            ));
        }
        L2Payload::Ipv4(ip) => {
            let proto_name = ip_protocol_name(ip.protocol);
            lines.push(format!(
                "IPv4: {} -> {} | TTL={} | Proto={} ({proto_name}){dscp_str}{df_str}{len_str}",
                ip.src_ip, ip.dst_ip, ip.ttl, ip.protocol
            ));
            if ip.protocol != 50 {
                if let L3Payload::Icmp(icmp) = &ip.payload {
                    lines.push(format_icmp_v4_detail(icmp, frame.icmp_code));
                }
            }
            if let Some(emb) = frame.icmp_embedded_v4 {
                lines.push(format_embedded_v4(emb));
            }
        }
        L2Payload::Ipv6(ip6) => {
            let nh_name = ip_protocol_name(ip6.next_header);
            lines.push(format!(
                "IPv6: {} -> {} | HopLimit={} | NextHdr={} ({nh_name}){dscp_str}{len_str}",
                ip6.src_ip, ip6.dst_ip, ip6.hop_limit, ip6.next_header
            ));
            if ip6.next_header != 50 {
                match &ip6.payload {
                    L3Payload::Icmp(icmp) => {
                        lines.push(format_icmp_v6_detail(icmp, frame.icmp_code))
                    }
                    L3Payload::Ndp {
                        is_ra,
                        is_rs,
                        is_ns,
                        is_na,
                        target,
                        prefix,
                        mac,
                    } => {
                        let mac_part = mac.map(|m| format!(" lladdr={m}")).unwrap_or_default();
                        let ndp_line = if *is_rs {
                            format!("ICMPv6 NDP Type=133 Code=0 (RS){mac_part}")
                        } else if *is_ra {
                            let pfx = prefix.map(|p| format!(" prefix={p}")).unwrap_or_default();
                            format!("ICMPv6 NDP Type=134 Code=0 (RA) router={target}{pfx}{mac_part}")
                        } else if *is_ns {
                            format!("ICMPv6 NDP Type=135 Code=0 (NS) who-has {target}{mac_part}")
                        } else if *is_na {
                            format!("ICMPv6 NDP Type=136 Code=0 (NA) {target} is-at{mac_part}")
                        } else {
                            format!("ICMPv6 NDP target={target}{mac_part}")
                        };
                        lines.push(ndp_line);
                    }
                    _ => {}
                }
            }
            if let Some(emb) = frame.icmp_embedded_v6 {
                lines.push(format_embedded_v6(emb));
            }
        }
        L2Payload::Lldp { .. } | L2Payload::Bpdu { .. } | L2Payload::Eapol { .. } => {
            lines.push("—".to_string());
        }
    }
    if let Some(esp) = &frame.esp {
        if lines.len() == 1 && lines[0] == "—" {
            lines.clear();
        }
        lines.push(format_esp_header(esp));
    }
    lines.join("\n")
}

fn is_icmp_error_frame(frame: &EthernetFrame) -> bool {
    if frame_is_outer_esp(frame) {
        return false;
    }
    match &frame.payload {
        L2Payload::Ipv4(ip) => matches!(
            ip.payload,
            L3Payload::Icmp(
                IcmpPacket::TimeExceeded
                    | IcmpPacket::DestUnreachable
                    | IcmpPacket::PacketTooBig { .. }
            )
        ),
        L2Payload::Ipv6(ip6) => matches!(
            ip6.payload,
            L3Payload::Icmp(
                IcmpPacket::TimeExceeded
                    | IcmpPacket::DestUnreachable
                    | IcmpPacket::PacketTooBig { .. }
            )
        ),
        _ => false,
    }
}

fn is_icmp_error_transition(in_f: &EthernetFrame, out_f: &EthernetFrame) -> bool {
    !is_icmp_error_frame(in_f) && is_icmp_error_frame(out_f)
}

fn is_local_reply_transition(in_f: &EthernetFrame, out_f: &EthernetFrame) -> bool {
    if frame_is_outer_esp(in_f) || frame_is_outer_esp(out_f) {
        return false;
    }
    match (&in_f.payload, &out_f.payload) {
        (L2Payload::Ipv4(a), L2Payload::Ipv4(b)) => {
            is_l3_request_to_reply(&a.payload, &b.payload)
                || (a.src_ip != a.dst_ip && a.src_ip == b.dst_ip && a.dst_ip == b.src_ip)
        }
        (L2Payload::Ipv6(a), L2Payload::Ipv6(b)) => {
            is_l3_request_to_reply(&a.payload, &b.payload)
                || (a.src_ip != a.dst_ip && a.src_ip == b.dst_ip && a.dst_ip == b.src_ip)
        }
        (L2Payload::Arp(a), L2Payload::Arp(b)) => {
            matches!(a.op, ArpOp::Request) && matches!(b.op, ArpOp::Reply)
        }
        _ => false,
    }
}

fn is_l3_request_to_reply(in_p: &L3Payload, out_p: &L3Payload) -> bool {
    matches!(
        (in_p, out_p),
        (
            L3Payload::Icmp(IcmpPacket::EchoRequest { .. }),
            L3Payload::Icmp(IcmpPacket::EchoReply { .. })
        ) | (
            L3Payload::HttpProbe {
                is_reply: false, ..
            },
            L3Payload::HttpProbe { is_reply: true, .. }
        ) | (
            L3Payload::ServiceProbe {
                is_reply: false, ..
            },
            L3Payload::ServiceProbe { is_reply: true, .. }
        ) | (
            L3Payload::Dns(DnsPacket {
                op: DnsOp::Query | DnsOp::Register,
                ..
            }),
            L3Payload::Dns(DnsPacket {
                op: DnsOp::Response,
                ..
            })
        ) | (
            L3Payload::Dhcp(junos_core::DhcpPacket {
                op: DhcpOp::Discover | DhcpOp::Request,
                ..
            }),
            L3Payload::Dhcp(junos_core::DhcpPacket {
                op: DhcpOp::Offer | DhcpOp::Ack,
                ..
            })
        ) | (
            L3Payload::Ndp { is_ns: true, .. },
            L3Payload::Ndp { is_na: true, .. }
        ) | (
            L3Payload::Ndp { is_rs: true, .. },
            L3Payload::Ndp { is_ra: true, .. }
        ) | (
            L3Payload::Capwap { ok: false, .. },
            L3Payload::Capwap { ok: true, .. }
        )
    )
}

fn diff_l3_layers(in_f: &EthernetFrame, out_f: &EthernetFrame) -> Option<String> {
    let mut notes = Vec::new();
    let in_outer_esp = frame_is_outer_esp(in_f);
    let out_outer_esp = frame_is_outer_esp(out_f);

    if !in_outer_esp && out_outer_esp {
        if let Some(esp) = &out_f.esp {
            notes.push(format!("IPsec ESP Encap (SPI=0x{:08x})", esp.spi));
        } else {
            notes.push("IPsec ESP Encap".to_string());
        }
        return Some(notes.join(" | "));
    }
    if in_outer_esp && !out_outer_esp {
        if let Some(esp) = &in_f.esp {
            notes.push(format!("IPsec ESP Decap (SPI=0x{:08x})", esp.spi));
        } else {
            notes.push("IPsec ESP Decap".to_string());
        }
        return Some(notes.join(" | "));
    }
    if is_icmp_error_transition(in_f, out_f) {
        notes.push("ICMP Error".to_string());
        return Some(notes.join(" | "));
    }
    if is_local_reply_transition(in_f, out_f) {
        notes.push("Local Reply".to_string());
        return Some(notes.join(" | "));
    }

    match (&in_f.payload, &out_f.payload) {
        (L2Payload::Ipv4(a), L2Payload::Ipv4(b)) => {
            if a.src_ip != b.src_ip {
                notes.push(format!("SNAT {} -> {}", a.src_ip, b.src_ip));
            }
            if a.dst_ip != b.dst_ip {
                notes.push(format!("DNAT {} -> {}", a.dst_ip, b.dst_ip));
            }
            if a.ttl != b.ttl {
                notes.push(format!("TTL {} -> {}", a.ttl, b.ttl));
            }
            if a.protocol != b.protocol {
                notes.push(format!(
                    "Proto {} ({}) -> {} ({})",
                    a.protocol,
                    ip_protocol_name(a.protocol),
                    b.protocol,
                    ip_protocol_name(b.protocol)
                ));
            }
        }
        (L2Payload::Ipv6(a), L2Payload::Ipv6(b)) => {
            if a.src_ip != b.src_ip {
                notes.push(format!("Src IPv6 {} -> {}", a.src_ip, b.src_ip));
            }
            if a.dst_ip != b.dst_ip {
                notes.push(format!("Dst IPv6 {} -> {}", a.dst_ip, b.dst_ip));
            }
            if a.hop_limit != b.hop_limit {
                notes.push(format!("HopLimit {} -> {}", a.hop_limit, b.hop_limit));
            }
        }
        _ => {}
    }
    if in_f.dscp != out_f.dscp {
        notes.push(format!("DSCP {} -> {}", in_f.dscp, out_f.dscp));
    }
    if in_f.df != out_f.df {
        notes.push(format!(
            "DF {} -> {}",
            if in_f.df { 1 } else { 0 },
            if out_f.df { 1 } else { 0 }
        ));
    }
    if notes.is_empty() {
        None
    } else {
        Some(notes.join(" | "))
    }
}

fn extract_l4_ports(frame: &EthernetFrame) -> Option<(&'static str, u16, u16)> {
    if frame_is_outer_esp(frame) {
        return None;
    }
    let payload = match &frame.payload {
        L2Payload::Ipv4(ip) => &ip.payload,
        L2Payload::Ipv6(ip6) => &ip6.payload,
        _ => return None,
    };
    match payload {
        L3Payload::HttpProbe {
            src_port, dst_port, ..
        } => Some(("TCP", *src_port, *dst_port)),
        L3Payload::ServiceProbe {
            proto,
            src_port,
            dst_port,
            ..
        } => Some((if proto.is_udp() { "UDP" } else { "TCP" }, *src_port, *dst_port)),
        L3Payload::Dhcp(d) => match d.op {
            DhcpOp::Discover | DhcpOp::Request | DhcpOp::Release => Some(("UDP", 68, 67)),
            DhcpOp::Offer | DhcpOp::Ack => Some(("UDP", 67, 68)),
        },
        L3Payload::Dns(dns) => match dns.op {
            DnsOp::Query | DnsOp::Register => Some(("UDP", 53000, 53)),
            DnsOp::Response => Some(("UDP", 53, 53000)),
        },
        L3Payload::Capwap { ok, .. } => {
            if *ok {
                Some(("UDP", 5246, 5246))
            } else {
                Some(("UDP", 5247, 5246))
            }
        }
        _ => None,
    }
}

fn extract_icmp_id(frame: &EthernetFrame) -> Option<u16> {
    if frame_is_outer_esp(frame) {
        return None;
    }
    let payload = match &frame.payload {
        L2Payload::Ipv4(ip) => &ip.payload,
        L2Payload::Ipv6(ip6) => &ip6.payload,
        _ => return None,
    };
    match payload {
        L3Payload::Icmp(IcmpPacket::EchoRequest { id, .. } | IcmpPacket::EchoReply { id, .. }) => {
            Some(*id)
        }
        _ => None,
    }
}

fn format_l4_layer(frame: &EthernetFrame) -> String {
    if frame_is_outer_esp(frame) {
        return "Encrypted (ESP)".to_string();
    }
    let payload = match &frame.payload {
        L2Payload::Ipv4(ip) => &ip.payload,
        L2Payload::Ipv6(ip6) => &ip6.payload,
        _ => return "—".to_string(),
    };
    match payload {
        L3Payload::HttpProbe {
            src_port,
            dst_port,
            is_reply,
            status_code,
            ..
        } => {
            let bits = frame
                .tcp_flags
                .map(tcp_flags_to_bits)
                .unwrap_or_else(|| inferred_tcp_flags(*is_reply, *status_code < 400, ""));
            let flags = format_tcp_flags(bits);
            let seq_part = match frame.tcp_flags {
                Some(tf) if tf.seq != 0 || tf.ack_num != 0 => {
                    format!(" | seq={} ack={}", tf.seq, tf.ack_num)
                }
                _ => String::new(),
            };
            format!("TCP {src_port} -> {dst_port} | Flags=[{flags}]{seq_part}")
        }
        L3Payload::ServiceProbe {
            proto,
            src_port,
            dst_port,
            is_reply,
            detail,
            ok,
        } => {
            if !proto.is_udp() {
                let bits = frame
                    .tcp_flags
                    .map(tcp_flags_to_bits)
                    .unwrap_or_else(|| inferred_tcp_flags(*is_reply, *ok, detail));
                let flags = format_tcp_flags(bits);
                let seq_part = match frame.tcp_flags {
                    Some(tf) if tf.seq != 0 || tf.ack_num != 0 => {
                        format!(" | seq={} ack={}", tf.seq, tf.ack_num)
                    }
                    _ => String::new(),
                };
                format!("TCP {src_port} -> {dst_port} | Flags=[{flags}]{seq_part}")
            } else {
                format!("UDP {src_port} -> {dst_port}")
            }
        }
        L3Payload::Dhcp(d) => match d.op {
            DhcpOp::Discover | DhcpOp::Request | DhcpOp::Release => "UDP 68 -> 67 (BOOTP/DHCP)".into(),
            DhcpOp::Offer | DhcpOp::Ack => "UDP 67 -> 68 (BOOTP/DHCP)".into(),
        },
        L3Payload::Dns(dns) => match dns.op {
            DnsOp::Query | DnsOp::Register => "UDP 53000 -> 53 (DNS)".into(),
            DnsOp::Response => "UDP 53 -> 53000 (DNS)".into(),
        },
        L3Payload::Capwap { ok, .. } => {
            if *ok {
                "UDP 5246 -> 5246 (CAPWAP Control)".into()
            } else {
                "UDP 5247 -> 5246 (CAPWAP Control)".into()
            }
        }
        L3Payload::Icmp(IcmpPacket::EchoRequest { id, seq } | IcmpPacket::EchoReply { id, seq }) => {
            format!("ICMP Identifier={id} Seq={seq}")
        }
        L3Payload::Icmp(_) | L3Payload::Ndp { .. } => "—".to_string(),
    }
}

fn diff_l4_layers(in_f: &EthernetFrame, out_f: &EthernetFrame) -> Option<String> {
    let mut notes = Vec::new();
    let in_outer_esp = frame_is_outer_esp(in_f);
    let out_outer_esp = frame_is_outer_esp(out_f);
    if !in_outer_esp && out_outer_esp {
        return Some("IPsec ESP Encap".to_string());
    }
    if in_outer_esp && !out_outer_esp {
        return Some("IPsec ESP Decap".to_string());
    }
    if is_icmp_error_transition(in_f, out_f) {
        return Some("ICMP Error".to_string());
    }
    let local_reply = is_local_reply_transition(in_f, out_f);
    if local_reply {
        notes.push("Local Reply".to_string());
    } else {
        if let (Some((p1, s1, d1)), Some((p2, s2, d2))) =
            (extract_l4_ports(in_f), extract_l4_ports(out_f))
        {
            if p1 == p2 {
                if s1 != s2 {
                    notes.push(format!("PAT Src Port ({s1} -> {s2})"));
                }
                if d1 != d2 {
                    notes.push(format!("DNAT Dst Port ({d1} -> {d2})"));
                }
            }
        }
        if let (Some(id1), Some(id2)) = (extract_icmp_id(in_f), extract_icmp_id(out_f)) {
            if id1 != id2 {
                notes.push(format!("PAT ICMP ID ({id1} -> {id2})"));
            }
        }
    }
    if in_f.tcp_flags != out_f.tcp_flags {
        if let (Some(a), Some(b)) = (in_f.tcp_flags, out_f.tcp_flags) {
            let la = format_tcp_flags(tcp_flags_to_bits(a));
            let lb = format_tcp_flags(tcp_flags_to_bits(b));
            if la != lb {
                notes.push(format!("TCP Flags [{la}] -> [{lb}]"));
            }
        }
    }
    if notes.is_empty() {
        None
    } else {
        Some(notes.join(" | "))
    }
}

fn format_l7_layer(frame: &EthernetFrame) -> String {
    if frame_is_outer_esp(frame) {
        return "Encrypted (ESP)".to_string();
    }
    match &frame.payload {
        L2Payload::Lldp {
            chassis_name,
            port_name,
        } => format!("LLDP | Chassis={chassis_name} | Port={port_name}"),
        L2Payload::Bpdu {
            root_id,
            root_cost,
            bridge_id,
            port_id,
        } => format!(
            "RSTP BPDU | Root={root_id} Cost={root_cost} Bridge={bridge_id} Port={port_id}"
        ),
        L2Payload::Eapol {
            username, success, ..
        } => format!("802.1X EAPoL | user='{username}' | result={success:?}"),
        L2Payload::Arp(_) => "—".to_string(),
        L2Payload::Ipv4(ip) => format_l7_from_l3(&ip.payload),
        L2Payload::Ipv6(ip6) => format_l7_from_l3(&ip6.payload),
    }
}

fn format_l7_from_l3(payload: &L3Payload) -> String {
    match payload {
        L3Payload::Dhcp(d) => {
            let mut opts = vec![format!("chaddr={}", d.client_mac)];
            if let Some(ip) = d.offered_ip {
                let mask = Ipv4Cidr {
                    addr: ip,
                    prefix_len: d.prefix_len,
                }
                .mask();
                opts.push(format!("yiaddr={ip}/{}", d.prefix_len));
                opts.push(format!("Opt1(mask)={}", Ipv4Addr::from(mask)));
            }
            if let Some(gw) = d.gateway {
                opts.push(format!("Opt3(router)={gw}"));
            }
            if let Some(dns) = d.dns {
                opts.push(format!("Opt6(dns)={dns}"));
            }
            if let Some(srv) = d.server_ip {
                opts.push(format!("Opt54(server)={srv}"));
            }
            format!("DHCP {:?} | {}", d.op, opts.join(", "))
        }
        L3Payload::Dns(dns) => format!(
            "DNS {:?} {} | A={:?} AAAA={:?}",
            dns.op, dns.hostname, dns.ipv4, dns.ipv6
        ),
        L3Payload::HttpProbe {
            dst_port,
            is_reply,
            path,
            status_code,
            ..
        } => {
            let scheme = if *dst_port == 443 { "HTTPS" } else { "HTTP" };
            if *is_reply {
                format!("{scheme} Response {status_code} (path={path})")
            } else {
                format!("{scheme} GET {path}")
            }
        }
        L3Payload::Capwap { op, ap_name, ok } => {
            format!("CAPWAP {op} | AP={ap_name} | ok={ok}")
        }
        L3Payload::ServiceProbe {
            proto,
            is_reply,
            detail,
            ok,
            ..
        } => {
            let status = if *is_reply {
                if *ok { "OK" } else { "ERR" }
            } else {
                "REQ"
            };
            format!("{} {status} ({detail})", proto.label())
        }
        L3Payload::Icmp(_) | L3Payload::Ndp { .. } => "—".to_string(),
    }
}

/// Formats a complete human-readable OSI Layer 1–7 + Processing Decisions report for clipboard copy.
pub fn format_trace_summary_for_clipboard(rec: &PacketTraceRecord) -> String {
    format_trace_summary_for_clipboard_for_output(rec, 0, None)
}

/// Formats a complete human-readable OSI Layer 1–7 + Processing Decisions report for a specific
/// selected egress output index and optional device metadata.
pub fn format_trace_summary_for_clipboard_for_output(
    rec: &PacketTraceRecord,
    output_idx: usize,
    dev: Option<&Device>,
) -> String {
    let mut out = Vec::new();
    let egress_tag = if rec.outputs.len() > 1 {
        let clamped = if output_idx < rec.outputs.len() {
            output_idx
        } else {
            0
        };
        format!(
            " | Egress View: #{} ({})",
            clamped + 1,
            rec.outputs[clamped].0
        )
    } else {
        String::new()
    };
    out.push(format!(
        "=== Trace #{} | Frame #{} | Device: {} | Ingress: {} | Tick: {}{} ===",
        rec.id, rec.frame_id, rec.device_name, rec.ingress_if, rec.tick, egress_tag
    ));
    for row in build_osi_layer_comparison_for_output_with_device(rec, output_idx, dev) {
        let delta = row
            .change_note
            .as_deref()
            .map(|n| format!(" [Δ {n}]"))
            .unwrap_or_default();
        out.push(format!("[{}]{delta}", row.layer));
        out.push(format!("  IN : {}", row.inbound.replace('\n', "\n       ")));
        out.push(format!("  OUT: {}", row.outbound.replace('\n', "\n       ")));
    }
    if !rec.decisions.is_empty() {
        out.push("Processing Decisions:".to_string());
        for d in &rec.decisions {
            out.push(format!("  • {d}"));
        }
    }
    if let Some(drop) = &rec.dropped_reason {
        out.push(format!("DROPPED: {drop}"));
    }
    out.join("\n")
}

// ============================================================================
// Pure-Rust libpcap v2.4 Binary Export (`0xa1b2c3d4`, LINKTYPE_ETHERNET = 1)
// ============================================================================

fn rfc1071_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut chunks = data.chunks_exact(2);
    for c in &mut chunks {
        sum += u32::from(u16::from_be_bytes([c[0], c[1]]));
    }
    if let Some(&rem) = chunks.remainder().first() {
        sum += u32::from(u16::from_be_bytes([rem, 0]));
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn pseudo_checksum_v4(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, payload: &[u8]) -> u16 {
    let mut buf = Vec::with_capacity(12 + payload.len());
    buf.extend_from_slice(&src.octets());
    buf.extend_from_slice(&dst.octets());
    buf.push(0);
    buf.push(proto);
    buf.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    buf.extend_from_slice(payload);
    rfc1071_checksum(&buf)
}

fn pseudo_checksum_v6(
    src: std::net::Ipv6Addr,
    dst: std::net::Ipv6Addr,
    next_hdr: u8,
    payload: &[u8],
) -> u16 {
    let mut buf = Vec::with_capacity(40 + payload.len());
    buf.extend_from_slice(&src.octets());
    buf.extend_from_slice(&dst.octets());
    buf.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    buf.extend_from_slice(&[0, 0, 0, next_hdr]);
    buf.extend_from_slice(payload);
    rfc1071_checksum(&buf)
}

fn encode_esp_payload(frame: &EthernetFrame) -> Vec<u8> {
    let (spi, seq) = frame
        .esp
        .as_ref()
        .map(|e| (e.spi, e.seq))
        .unwrap_or((0x8000_0001, frame.id as u32));
    let mut out = Vec::with_capacity(24);
    out.extend_from_slice(&spi.to_be_bytes());
    out.extend_from_slice(&seq.to_be_bytes());
    // 16-byte synthetic ciphertext block (AES-CBC block-aligned)
    out.extend_from_slice(&[
        0x4c, 0x4a, 0x4c, 0x2d, 0x45, 0x53, 0x50, 0x21, 0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe, 0xba,
        0xbe,
    ]);
    out
}

fn encode_tcp_segment(
    src_port: u16,
    dst_port: u16,
    flags_bits: u8,
    seq: u32,
    ack_num: u32,
    app_data: &[u8],
) -> Vec<u8> {
    let mut seg = Vec::with_capacity(20 + app_data.len());
    seg.extend_from_slice(&src_port.to_be_bytes());
    seg.extend_from_slice(&dst_port.to_be_bytes());
    seg.extend_from_slice(&seq.to_be_bytes());
    seg.extend_from_slice(&ack_num.to_be_bytes());
    seg.push(5u8 << 4); // Data offset = 20 bytes
    seg.push(flags_bits);
    seg.extend_from_slice(&65535u16.to_be_bytes()); // Window
    seg.extend_from_slice(&0u16.to_be_bytes()); // Checksum placeholder
    seg.extend_from_slice(&0u16.to_be_bytes()); // Urgent ptr
    seg.extend_from_slice(app_data);
    seg
}

fn encode_udp_datagram(src_port: u16, dst_port: u16, app_data: &[u8]) -> Vec<u8> {
    let total_len = (8 + app_data.len()) as u16;
    let mut dg = Vec::with_capacity(total_len as usize);
    dg.extend_from_slice(&src_port.to_be_bytes());
    dg.extend_from_slice(&dst_port.to_be_bytes());
    dg.extend_from_slice(&total_len.to_be_bytes());
    dg.extend_from_slice(&0u16.to_be_bytes()); // Checksum placeholder
    dg.extend_from_slice(app_data);
    dg
}

fn encode_dns_wire_message(frame_id: u64, dns: &DnsPacket, is_v6: bool) -> (u16, u16, Vec<u8>) {
    let (sp, dp, flags) = match dns.op {
        DnsOp::Query | DnsOp::Register => (53000u16, 53u16, 0x0100u16),
        DnsOp::Response => (53u16, 53000u16, 0x8180u16),
    };
    let ancount: u16 = if matches!(dns.op, DnsOp::Response) {
        u16::from(dns.ipv4.is_some()) + u16::from(dns.ipv6.is_some())
    } else {
        0
    };
    let qtype: u16 = if dns.ipv6.is_some() && dns.ipv4.is_none() {
        28 // AAAA
    } else if dns.ipv4.is_some() {
        1 // A
    } else if is_v6 {
        28
    } else {
        1
    };
    let mut msg = Vec::with_capacity(64);
    msg.extend_from_slice(&(frame_id as u16).to_be_bytes());
    msg.extend_from_slice(&flags.to_be_bytes());
    msg.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    msg.extend_from_slice(&ancount.to_be_bytes()); // ANCOUNT
    msg.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    msg.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
    // Question section (QNAME starts at offset 12 = 0x0c)
    for label in dns.hostname.split('.').filter(|s| !s.is_empty()) {
        let bytes = label.as_bytes();
        let len = bytes.len().min(63);
        msg.push(len as u8);
        msg.extend_from_slice(&bytes[..len]);
    }
    msg.push(0);
    msg.extend_from_slice(&qtype.to_be_bytes()); // QTYPE
    msg.extend_from_slice(&1u16.to_be_bytes()); // QCLASS IN
    // Answer RRs (RFC 1035) using 0xc0 0x0c compression pointer to QNAME
    if matches!(dns.op, DnsOp::Response) {
        if let Some(ip4) = dns.ipv4 {
            msg.extend_from_slice(&[0xc0, 0x0c]);
            msg.extend_from_slice(&1u16.to_be_bytes()); // TYPE A
            msg.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
            msg.extend_from_slice(&300u32.to_be_bytes()); // TTL
            msg.extend_from_slice(&4u16.to_be_bytes()); // RDLENGTH
            msg.extend_from_slice(&ip4.octets());
        }
        if let Some(ip6) = dns.ipv6 {
            msg.extend_from_slice(&[0xc0, 0x0c]);
            msg.extend_from_slice(&28u16.to_be_bytes()); // TYPE AAAA
            msg.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
            msg.extend_from_slice(&300u32.to_be_bytes()); // TTL
            msg.extend_from_slice(&16u16.to_be_bytes()); // RDLENGTH
            msg.extend_from_slice(&ip6.octets());
        }
    }
    (sp, dp, msg)
}

fn encode_l3_payload_v4(
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    protocol: u8,
    payload: &L3Payload,
    frame: &EthernetFrame,
) -> (u8, Vec<u8>) {
    if protocol == 50 {
        return (50, encode_esp_payload(frame));
    }
    match payload {
        L3Payload::Icmp(icmp) => {
            let is_error = matches!(
                icmp,
                IcmpPacket::TimeExceeded
                    | IcmpPacket::DestUnreachable
                    | IcmpPacket::PacketTooBig { .. }
            );
            let (icmp_type, icmp_code, rest_hdr) = match icmp {
                IcmpPacket::EchoRequest { id, seq } => {
                    let mut r = [0u8; 4];
                    r[0..2].copy_from_slice(&id.to_be_bytes());
                    r[2..4].copy_from_slice(&seq.to_be_bytes());
                    (8u8, 0u8, r)
                }
                IcmpPacket::EchoReply { id, seq } => {
                    let mut r = [0u8; 4];
                    r[0..2].copy_from_slice(&id.to_be_bytes());
                    r[2..4].copy_from_slice(&seq.to_be_bytes());
                    (0u8, 0u8, r)
                }
                IcmpPacket::TimeExceeded => (11u8, frame.icmp_code.unwrap_or(0), [0u8; 4]),
                IcmpPacket::DestUnreachable => (3u8, frame.icmp_code.unwrap_or(3), [0u8; 4]),
                IcmpPacket::PacketTooBig { mtu } => {
                    let m = (*mtu).min(u32::from(u16::MAX)) as u16;
                    let mb = m.to_be_bytes();
                    (3u8, 4u8, [0, 0, mb[0], mb[1]])
                }
            };
            let mut body = Vec::with_capacity(36);
            body.push(icmp_type);
            body.push(icmp_code);
            body.extend_from_slice(&[0, 0]); // checksum placeholder
            body.extend_from_slice(&rest_hdr);
            if let Some(emb) = frame.icmp_embedded_v4 {
                // Embed valid 20-byte IPv4 header + 8-byte original L4/ICMP header
                let mut inner_ip = vec![
                    0x45,
                    0x00,
                    0x00,
                    28,
                    0x00,
                    0x01,
                    0x00,
                    0x00,
                    0x01,
                    emb.orig_proto,
                    0x00,
                    0x00,
                ];
                inner_ip.extend_from_slice(&emb.orig_src.octets());
                inner_ip.extend_from_slice(&emb.orig_dst.octets());
                let csum = rfc1071_checksum(&inner_ip);
                inner_ip[10..12].copy_from_slice(&csum.to_be_bytes());
                body.extend_from_slice(&inner_ip);
                if emb.orig_proto == 1 {
                    // RFC 792: ICMP header has Type(1), Code(1), Checksum(2), ID(2 at 4..6), Seq(2 at 6..8)
                    let mut inner_icmp = [8u8, 0, 0, 0, 0, 0, 0, 0];
                    inner_icmp[4..6].copy_from_slice(&emb.orig_src_port.to_be_bytes());
                    inner_icmp[6..8].copy_from_slice(&emb.orig_dst_port.to_be_bytes());
                    let icsum = rfc1071_checksum(&inner_icmp);
                    inner_icmp[2..4].copy_from_slice(&icsum.to_be_bytes());
                    body.extend_from_slice(&inner_icmp);
                } else {
                    body.extend_from_slice(&emb.orig_src_port.to_be_bytes());
                    body.extend_from_slice(&emb.orig_dst_port.to_be_bytes());
                    body.extend_from_slice(&[0, 8, 0, 0]);
                }
            } else if is_error {
                // Valid minimal 20-byte IPv4 header + 8-byte original ICMP payload
                let mut inner_ip = vec![
                    0x45, 0x00, 0x00, 28, 0x00, 0x01, 0x00, 0x00, 0x01, 1, 0x00, 0x00,
                ];
                inner_ip.extend_from_slice(&dst_ip.octets());
                inner_ip.extend_from_slice(&src_ip.octets());
                let csum = rfc1071_checksum(&inner_ip);
                inner_ip[10..12].copy_from_slice(&csum.to_be_bytes());
                body.extend_from_slice(&inner_ip);
                let mut inner_icmp = [8u8, 0, 0, 0, 0, 0, 0, 0];
                let icsum = rfc1071_checksum(&inner_icmp);
                inner_icmp[2..4].copy_from_slice(&icsum.to_be_bytes());
                body.extend_from_slice(&inner_icmp);
            } else {
                body.extend_from_slice(b"LJLPING!");
            }
            let csum = rfc1071_checksum(&body);
            body[2..4].copy_from_slice(&csum.to_be_bytes());
            (1, body)
        }
        L3Payload::HttpProbe {
            src_port,
            dst_port,
            is_reply,
            path,
            status_code,
        } => {
            let bits = frame
                .tcp_flags
                .map(tcp_flags_to_bits)
                .unwrap_or_else(|| inferred_tcp_flags(*is_reply, *status_code < 400, ""));
            let (seq, ack_num) = frame
                .tcp_flags
                .map(|tf| (tf.seq, tf.ack_num))
                .unwrap_or((1, if *is_reply { 2 } else { 0 }));
            let app = if *is_reply {
                format!("HTTP/1.1 {status_code} OK\r\n\r\n")
            } else {
                format!("GET {path} HTTP/1.1\r\n\r\n")
            };
            let mut seg = encode_tcp_segment(*src_port, *dst_port, bits, seq, ack_num, app.as_bytes());
            let csum = pseudo_checksum_v4(src_ip, dst_ip, 6, &seg);
            seg[16..18].copy_from_slice(&csum.to_be_bytes());
            (6, seg)
        }
        L3Payload::ServiceProbe {
            proto,
            src_port,
            dst_port,
            is_reply,
            detail,
            ok,
        } => {
            if proto.is_udp() {
                let mut dg = encode_udp_datagram(*src_port, *dst_port, detail.as_bytes());
                let csum = pseudo_checksum_v4(src_ip, dst_ip, 17, &dg);
                let final_csum = if csum == 0 { 0xffff } else { csum };
                dg[6..8].copy_from_slice(&final_csum.to_be_bytes());
                (17, dg)
            } else {
                let bits = frame
                    .tcp_flags
                    .map(tcp_flags_to_bits)
                    .unwrap_or_else(|| inferred_tcp_flags(*is_reply, *ok, detail));
                let (seq, ack_num) = frame
                    .tcp_flags
                    .map(|tf| (tf.seq, tf.ack_num))
                    .unwrap_or((1, if *is_reply { 2 } else { 0 }));
                let mut seg =
                    encode_tcp_segment(*src_port, *dst_port, bits, seq, ack_num, detail.as_bytes());
                let csum = pseudo_checksum_v4(src_ip, dst_ip, 6, &seg);
                seg[16..18].copy_from_slice(&csum.to_be_bytes());
                (6, seg)
            }
        }
        L3Payload::Dhcp(d) => {
            let (sp, dp, op_code, msg_type) = match d.op {
                DhcpOp::Discover => (68, 67, 1u8, 1u8),
                DhcpOp::Offer => (67, 68, 2u8, 2u8),
                DhcpOp::Request => (68, 67, 1u8, 3u8),
                DhcpOp::Ack => (67, 68, 2u8, 5u8),
                DhcpOp::Release => (68, 67, 1u8, 7u8),
            };
            // Standard BOOTP/DHCP header (240B) + DHCP magic cookie + Options 53/1/3/6/54 + End(255)
            let mut dhcp = vec![0u8; 240];
            dhcp[0] = op_code;
            dhcp[1] = 1; // Ethernet
            dhcp[2] = 6; // HLEN
            if let Some(yiaddr) = d.offered_ip {
                dhcp[16..20].copy_from_slice(&yiaddr.octets());
            }
            if let Some(siaddr) = d.server_ip {
                dhcp[20..24].copy_from_slice(&siaddr.octets());
            }
            dhcp[28..34].copy_from_slice(&d.client_mac.0);
            dhcp[236..240].copy_from_slice(&[99, 130, 83, 99]); // DHCP magic cookie
            // Option 53: DHCP Message Type
            dhcp.extend_from_slice(&[53, 1, msg_type]);
            // Option 1: Subnet Mask
            if let Some(yiaddr) = d.offered_ip {
                let mask = Ipv4Cidr {
                    addr: yiaddr,
                    prefix_len: d.prefix_len,
                }
                .mask();
                dhcp.push(1);
                dhcp.push(4);
                dhcp.extend_from_slice(&Ipv4Addr::from(mask).octets());
            }
            // Option 3: Router
            if let Some(gw) = d.gateway {
                dhcp.push(3);
                dhcp.push(4);
                dhcp.extend_from_slice(&gw.octets());
            }
            // Option 6: Domain Name Server
            if let Some(dns) = d.dns {
                dhcp.push(6);
                dhcp.push(4);
                dhcp.extend_from_slice(&dns.octets());
            }
            // Option 54: Server Identifier
            if let Some(srv) = d.server_ip {
                dhcp.push(54);
                dhcp.push(4);
                dhcp.extend_from_slice(&srv.octets());
            }
            // Option 255: End
            dhcp.push(255);
            let mut dg = encode_udp_datagram(sp, dp, &dhcp);
            let csum = pseudo_checksum_v4(src_ip, dst_ip, 17, &dg);
            let final_csum = if csum == 0 { 0xffff } else { csum };
            dg[6..8].copy_from_slice(&final_csum.to_be_bytes());
            (17, dg)
        }
        L3Payload::Dns(dns) => {
            let (sp, dp, payload_bytes) = encode_dns_wire_message(frame.id, dns, false);
            let mut dg = encode_udp_datagram(sp, dp, &payload_bytes);
            let csum = pseudo_checksum_v4(src_ip, dst_ip, 17, &dg);
            let final_csum = if csum == 0 { 0xffff } else { csum };
            dg[6..8].copy_from_slice(&final_csum.to_be_bytes());
            (17, dg)
        }
        L3Payload::Capwap { op, ap_name, .. } => {
            let text = format!("CAPWAP:{op}:{ap_name}");
            let mut dg = encode_udp_datagram(5247, 5246, text.as_bytes());
            let csum = pseudo_checksum_v4(src_ip, dst_ip, 17, &dg);
            let final_csum = if csum == 0 { 0xffff } else { csum };
            dg[6..8].copy_from_slice(&final_csum.to_be_bytes());
            (17, dg)
        }
        L3Payload::Ndp { .. } => (protocol, vec![0u8; 8]),
    }
}

fn encode_l3_payload_v6(
    src_ip: std::net::Ipv6Addr,
    dst_ip: std::net::Ipv6Addr,
    next_header: u8,
    payload: &L3Payload,
    frame: &EthernetFrame,
) -> (u8, Vec<u8>) {
    if next_header == 50 {
        return (50, encode_esp_payload(frame));
    }
    match payload {
        L3Payload::Icmp(icmp) => {
            let is_error = matches!(
                icmp,
                IcmpPacket::TimeExceeded
                    | IcmpPacket::DestUnreachable
                    | IcmpPacket::PacketTooBig { .. }
            );
            let (t, c, rest) = match icmp {
                IcmpPacket::EchoRequest { id, seq } => {
                    let mut r = [0u8; 4];
                    r[0..2].copy_from_slice(&id.to_be_bytes());
                    r[2..4].copy_from_slice(&seq.to_be_bytes());
                    (128u8, 0u8, r)
                }
                IcmpPacket::EchoReply { id, seq } => {
                    let mut r = [0u8; 4];
                    r[0..2].copy_from_slice(&id.to_be_bytes());
                    r[2..4].copy_from_slice(&seq.to_be_bytes());
                    (129u8, 0u8, r)
                }
                IcmpPacket::TimeExceeded => (3u8, frame.icmp_code.unwrap_or(0), [0u8; 4]),
                IcmpPacket::DestUnreachable => (1u8, frame.icmp_code.unwrap_or(0), [0u8; 4]),
                IcmpPacket::PacketTooBig { mtu } => (2u8, 0u8, mtu.to_be_bytes()),
            };
            let mut body = Vec::with_capacity(56);
            body.push(t);
            body.push(c);
            body.extend_from_slice(&[0, 0]);
            body.extend_from_slice(&rest);
            if let Some(emb) = frame.icmp_embedded_v6 {
                // Embed valid 40-byte IPv6 header + 8-byte original L4/ICMPv6 header
                body.extend_from_slice(&0x6000_0000u32.to_be_bytes()); // Version=6, TC=0, FL=0
                body.extend_from_slice(&8u16.to_be_bytes()); // Payload length = 8
                body.push(emb.orig_proto);
                body.push(1); // Hop Limit = 1
                body.extend_from_slice(&emb.orig_src.octets());
                body.extend_from_slice(&emb.orig_dst.octets());
                if emb.orig_proto == 58 {
                    let mut inner_icmp6 = [128u8, 0, 0, 0, 0, 0, 0, 0];
                    inner_icmp6[4..6].copy_from_slice(&emb.orig_src_port.to_be_bytes());
                    inner_icmp6[6..8].copy_from_slice(&emb.orig_dst_port.to_be_bytes());
                    let icsum = pseudo_checksum_v6(emb.orig_src, emb.orig_dst, 58, &inner_icmp6);
                    inner_icmp6[2..4].copy_from_slice(&icsum.to_be_bytes());
                    body.extend_from_slice(&inner_icmp6);
                } else {
                    body.extend_from_slice(&emb.orig_src_port.to_be_bytes());
                    body.extend_from_slice(&emb.orig_dst_port.to_be_bytes());
                    body.extend_from_slice(&[0, 8, 0, 0]);
                }
            } else if is_error {
                // Valid minimal 40-byte IPv6 header + 8-byte ICMPv6 Echo header
                body.extend_from_slice(&0x6000_0000u32.to_be_bytes());
                body.extend_from_slice(&8u16.to_be_bytes());
                body.push(58);
                body.push(1);
                body.extend_from_slice(&dst_ip.octets());
                body.extend_from_slice(&src_ip.octets());
                let mut inner_icmp6 = [128u8, 0, 0, 0, 0, 0, 0, 0];
                let icsum = pseudo_checksum_v6(dst_ip, src_ip, 58, &inner_icmp6);
                inner_icmp6[2..4].copy_from_slice(&icsum.to_be_bytes());
                body.extend_from_slice(&inner_icmp6);
            } else {
                body.extend_from_slice(b"LJLV6PNG");
            }
            let csum = pseudo_checksum_v6(src_ip, dst_ip, 58, &body);
            body[2..4].copy_from_slice(&csum.to_be_bytes());
            (58, body)
        }
        L3Payload::Ndp {
            is_ra,
            is_rs,
            is_ns,
            is_na,
            target,
            prefix,
            mac,
        } => {
            let ndp_type = if *is_rs {
                133u8
            } else if *is_ra {
                134u8
            } else if *is_ns {
                135u8
            } else if *is_na {
                136u8
            } else {
                135u8
            };
            let mut body = Vec::with_capacity(64);
            body.push(ndp_type);
            body.push(0); // code
            body.extend_from_slice(&[0, 0]); // checksum
            if *is_ns || *is_na {
                // Reserved / Flags (4B) + Target IPv6 Address (16B)
                let flags: u32 = if *is_na { 0x6000_0000 } else { 0 };
                body.extend_from_slice(&flags.to_be_bytes());
                body.extend_from_slice(&target.octets());
                if let Some(m) = mac {
                    body.push(if *is_na { 2 } else { 1 }); // Target / Source Link-Layer Addr opt
                    body.push(1); // length in 8-octet units
                    body.extend_from_slice(&m.0);
                }
            } else if *is_ra {
                body.extend_from_slice(&[64, 0, 0x07, 0x08]); // Hop limit, flags, lifetime
                body.extend_from_slice(&[0u8; 8]); // Reachable + Retrans timer
                if let Some(m) = mac {
                    body.push(1);
                    body.push(1);
                    body.extend_from_slice(&m.0);
                }
                if let Some(pfx) = prefix {
                    // RFC 4861 Section 4.6.2 Prefix Information Option (Type=3, Length=4 -> 32 bytes)
                    body.push(3);
                    body.push(4);
                    body.push(pfx.prefix_len);
                    body.push(0xc0); // On-link (L) + Autonomous (A)
                    body.extend_from_slice(&2_592_000u32.to_be_bytes()); // Valid Lifetime
                    body.extend_from_slice(&604_800u32.to_be_bytes()); // Preferred Lifetime
                    body.extend_from_slice(&0u32.to_be_bytes()); // Reserved2
                    body.extend_from_slice(&pfx.addr.octets());
                }
            } else {
                body.extend_from_slice(&[0u8; 4]);
                if let Some(m) = mac {
                    body.push(1);
                    body.push(1);
                    body.extend_from_slice(&m.0);
                }
            }
            let csum = pseudo_checksum_v6(src_ip, dst_ip, 58, &body);
            body[2..4].copy_from_slice(&csum.to_be_bytes());
            (58, body)
        }
        L3Payload::HttpProbe {
            src_port,
            dst_port,
            is_reply,
            path,
            status_code,
        } => {
            let bits = frame
                .tcp_flags
                .map(tcp_flags_to_bits)
                .unwrap_or_else(|| inferred_tcp_flags(*is_reply, *status_code < 400, ""));
            let (seq, ack_num) = frame
                .tcp_flags
                .map(|tf| (tf.seq, tf.ack_num))
                .unwrap_or((1, if *is_reply { 2 } else { 0 }));
            let app = if *is_reply {
                format!("HTTP/1.1 {status_code} OK\r\n\r\n")
            } else {
                format!("GET {path} HTTP/1.1\r\n\r\n")
            };
            let mut seg = encode_tcp_segment(*src_port, *dst_port, bits, seq, ack_num, app.as_bytes());
            let csum = pseudo_checksum_v6(src_ip, dst_ip, 6, &seg);
            seg[16..18].copy_from_slice(&csum.to_be_bytes());
            (6, seg)
        }
        L3Payload::ServiceProbe {
            proto,
            src_port,
            dst_port,
            is_reply,
            detail,
            ok,
        } => {
            if proto.is_udp() {
                let mut dg = encode_udp_datagram(*src_port, *dst_port, detail.as_bytes());
                let csum = pseudo_checksum_v6(src_ip, dst_ip, 17, &dg);
                let final_csum = if csum == 0 { 0xffff } else { csum };
                dg[6..8].copy_from_slice(&final_csum.to_be_bytes());
                (17, dg)
            } else {
                let bits = frame
                    .tcp_flags
                    .map(tcp_flags_to_bits)
                    .unwrap_or_else(|| inferred_tcp_flags(*is_reply, *ok, detail));
                let (seq, ack_num) = frame
                    .tcp_flags
                    .map(|tf| (tf.seq, tf.ack_num))
                    .unwrap_or((1, if *is_reply { 2 } else { 0 }));
                let mut seg =
                    encode_tcp_segment(*src_port, *dst_port, bits, seq, ack_num, detail.as_bytes());
                let csum = pseudo_checksum_v6(src_ip, dst_ip, 6, &seg);
                seg[16..18].copy_from_slice(&csum.to_be_bytes());
                (6, seg)
            }
        }
        L3Payload::Dns(dns) => {
            let (sp, dp, payload_bytes) = encode_dns_wire_message(frame.id, dns, true);
            let mut dg = encode_udp_datagram(sp, dp, &payload_bytes);
            let csum = pseudo_checksum_v6(src_ip, dst_ip, 17, &dg);
            let final_csum = if csum == 0 { 0xffff } else { csum };
            dg[6..8].copy_from_slice(&final_csum.to_be_bytes());
            (17, dg)
        }
        _ => (next_header, vec![0u8; 8]),
    }
}

/// Encodes a single simulated `EthernetFrame` into valid wire-format Ethernet II bytes
/// (including optional 802.1Q tag, MPLS label stack, ARP/IPv4/IPv6 headers, and L4/ESP bytes).
pub fn encode_ethernet_frame_bytes(frame: &EthernetFrame) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(96);
    bytes.extend_from_slice(&frame.dst_mac.0);
    bytes.extend_from_slice(&frame.src_mac.0);

    // Optional 802.1Q VLAN tag (TPID 0x8100 + 2-byte TCI)
    if let Some(tag) = frame.vlan_tag {
        bytes.extend_from_slice(&0x8100u16.to_be_bytes());
        let tci = (((tag.pcp as u16) & 0x07) << 13) | (tag.vid & 0x0fff);
        bytes.extend_from_slice(&tci.to_be_bytes());
    }

    let wire_ethertype: u16 = if !frame.mpls_labels.is_empty() {
        0x8847
    } else {
        match &frame.payload {
            L2Payload::Arp(_) => 0x0806,
            L2Payload::Ipv4(_) => 0x0800,
            L2Payload::Ipv6(_) => 0x86dd,
            L2Payload::Lldp { .. } => 0x88cc,
            L2Payload::Eapol { .. } => 0x888e,
            L2Payload::Bpdu { .. } => 0x0027,
        }
    };
    bytes.extend_from_slice(&wire_ethertype.to_be_bytes());

    // Optional MPLS label stack (4 bytes per shim entry)
    for (idx, lbl) in frame.mpls_labels.iter().enumerate() {
        let s_bit = if lbl.bos || idx + 1 == frame.mpls_labels.len() {
            1u32
        } else {
            0u32
        };
        let shim = ((lbl.label & 0x000f_ffff) << 12)
            | (((lbl.exp as u32) & 0x07) << 9)
            | (s_bit << 8)
            | u32::from(lbl.ttl);
        bytes.extend_from_slice(&shim.to_be_bytes());
    }

    match &frame.payload {
        L2Payload::Arp(arp) => {
            bytes.extend_from_slice(&1u16.to_be_bytes()); // HTYPE = Ethernet
            bytes.extend_from_slice(&0x0800u16.to_be_bytes()); // PTYPE = IPv4
            bytes.push(6); // HLEN
            bytes.push(4); // PLEN
            let oper: u16 = match arp.op {
                ArpOp::Request => 1,
                ArpOp::Reply => 2,
            };
            bytes.extend_from_slice(&oper.to_be_bytes());
            bytes.extend_from_slice(&arp.sender_mac.0);
            bytes.extend_from_slice(&arp.sender_ip.octets());
            bytes.extend_from_slice(&arp.target_mac.0);
            bytes.extend_from_slice(&arp.target_ip.octets());
        }
        L2Payload::Ipv4(ip) => {
            let (eff_src, eff_dst) = if ip.protocol == 50 {
                (
                    frame
                        .esp
                        .as_ref()
                        .and_then(|e| e.outer_src)
                        .unwrap_or(ip.src_ip),
                    frame
                        .esp
                        .as_ref()
                        .and_then(|e| e.outer_dst)
                        .unwrap_or(ip.dst_ip),
                )
            } else {
                (ip.src_ip, ip.dst_ip)
            };
            let (eff_proto, l4) =
                encode_l3_payload_v4(eff_src, eff_dst, ip.protocol, &ip.payload, frame);
            let total_len = (20 + l4.len()).min(u16::MAX as usize) as u16;
            let mut ip_hdr = Vec::with_capacity(20);
            ip_hdr.push(0x45); // Version=4, IHL=5
            ip_hdr.push((frame.dscp & 0x3f) << 2); // DSCP/ECN
            ip_hdr.extend_from_slice(&total_len.to_be_bytes());
            ip_hdr.extend_from_slice(&(frame.id as u16).to_be_bytes());
            let flags_frag: u16 = if frame.df { 0x4000 } else { 0x0000 };
            ip_hdr.extend_from_slice(&flags_frag.to_be_bytes());
            ip_hdr.push(ip.ttl);
            ip_hdr.push(eff_proto);
            ip_hdr.extend_from_slice(&0u16.to_be_bytes()); // Checksum placeholder
            ip_hdr.extend_from_slice(&eff_src.octets());
            ip_hdr.extend_from_slice(&eff_dst.octets());
            let csum = rfc1071_checksum(&ip_hdr);
            ip_hdr[10..12].copy_from_slice(&csum.to_be_bytes());
            bytes.extend_from_slice(&ip_hdr);
            bytes.extend_from_slice(&l4);
        }
        L2Payload::Ipv6(ip6) => {
            let (eff_nh, l4) =
                encode_l3_payload_v6(ip6.src_ip, ip6.dst_ip, ip6.next_header, &ip6.payload, frame);
            let payload_len = l4.len().min(u16::MAX as usize) as u16;
            let tc = u32::from((frame.dscp & 0x3f) << 2);
            let ver_tc_fl = 0x6000_0000u32 | (tc << 20);
            bytes.extend_from_slice(&ver_tc_fl.to_be_bytes()); // Version=6 + DSCP Traffic Class
            bytes.extend_from_slice(&payload_len.to_be_bytes());
            bytes.push(eff_nh);
            bytes.push(ip6.hop_limit);
            bytes.extend_from_slice(&ip6.src_ip.octets());
            bytes.extend_from_slice(&ip6.dst_ip.octets());
            bytes.extend_from_slice(&l4);
        }
        L2Payload::Lldp {
            chassis_name,
            port_name,
        } => {
            // Type 1 (Chassis ID, subtype 7 locally assigned)
            let cb = chassis_name.as_bytes();
            let clen = (cb.len() + 1).min(255) as u16;
            bytes.extend_from_slice(&((1u16 << 9) | clen).to_be_bytes());
            bytes.push(7);
            bytes.extend_from_slice(&cb[..(clen as usize - 1)]);
            // Type 2 (Port ID, subtype 5 interface name)
            let pb = port_name.as_bytes();
            let plen = (pb.len() + 1).min(255) as u16;
            bytes.extend_from_slice(&((2u16 << 9) | plen).to_be_bytes());
            bytes.push(5);
            bytes.extend_from_slice(&pb[..(plen as usize - 1)]);
            // Type 3 (TTL = 120s)
            bytes.extend_from_slice(&((3u16 << 9) | 2).to_be_bytes());
            bytes.extend_from_slice(&120u16.to_be_bytes());
            // Type 0 (End of LLDPDU)
            bytes.extend_from_slice(&0u16.to_be_bytes());
        }
        L2Payload::Bpdu {
            root_cost, port_id, ..
        } => {
            // LLC (42 42 03) + minimal RSTP BPDU
            bytes.extend_from_slice(&[0x42, 0x42, 0x03]);
            bytes.extend_from_slice(&[0x00, 0x00, 0x02, 0x02, 0x3c]);
            bytes.extend_from_slice(&[0u8; 8]); // Root ID
            bytes.extend_from_slice(&root_cost.to_be_bytes());
            bytes.extend_from_slice(&[0u8; 8]); // Bridge ID
            bytes.extend_from_slice(&port_id.to_be_bytes());
            bytes.extend_from_slice(&[0x00, 0x00, 0x14, 0x00, 0x02, 0x00, 0x0f, 0x00, 0x00]);
        }
        L2Payload::Eapol {
            username, success, ..
        } => {
            bytes.push(2); // EAPOL version 2
            bytes.push(0); // EAP-Packet
            match success {
                Some(ok) => {
                    // RFC 3748 Section 4.2: EAP Success (3) / Failure (4) have Length=4 and zero payload
                    let eap_len = 4u16;
                    bytes.extend_from_slice(&eap_len.to_be_bytes());
                    bytes.push(if *ok { 3u8 } else { 4u8 });
                    bytes.push((frame.id & 0xff) as u8);
                    bytes.extend_from_slice(&eap_len.to_be_bytes());
                }
                None => {
                    // RFC 3748 Section 4.1 & 5.1: EAP Response (2) with Type=1 (Identity) + username
                    let body = username.as_bytes();
                    let eap_len = (5 + body.len()).min(u16::MAX as usize) as u16;
                    bytes.extend_from_slice(&eap_len.to_be_bytes());
                    bytes.push(2u8); // EAP Response
                    bytes.push((frame.id & 0xff) as u8);
                    bytes.extend_from_slice(&eap_len.to_be_bytes());
                    bytes.push(1u8); // Type = 1 (Identity)
                    bytes.extend_from_slice(&body[..(eap_len as usize - 5)]);
                }
            }
        }
    }

    bytes
}

/// Synthesizes a standard libpcap v2.4 binary capture (`magic = 0xa1b2c3d4`, `LINKTYPE_ETHERNET = 1`)
/// from a slice of `PacketTraceRecord`s. Zero external dependencies, `#![forbid(unsafe_code)]`.
pub fn export_traces_to_pcap(records: &[PacketTraceRecord]) -> Vec<u8> {
    let mut out = Vec::with_capacity(24 + records.len() * 112);

    // 24-byte libpcap v2.4 Global Header (little-endian)
    out.extend_from_slice(&0xa1b2_c3d4u32.to_le_bytes()); // magic_number
    out.extend_from_slice(&2u16.to_le_bytes()); // version_major
    out.extend_from_slice(&4u16.to_le_bytes()); // version_minor
    out.extend_from_slice(&0i32.to_le_bytes()); // thiszone (UTC)
    out.extend_from_slice(&0u32.to_le_bytes()); // sigfigs
    out.extend_from_slice(&65535u32.to_le_bytes()); // snaplen
    out.extend_from_slice(&1u32.to_le_bytes()); // network = LINKTYPE_ETHERNET

    let base_sec: u32 = 1_700_000_000;
    for rec in records {
        let pkt = encode_ethernet_frame_bytes(&rec.inbound_frame);
        let ts_sec = base_sec.saturating_add((rec.tick / 1000) as u32);
        let ts_usec = ((rec.tick % 1000) * 1000) as u32;
        let len = pkt.len() as u32;

        // 16-byte Packet Record Header
        out.extend_from_slice(&ts_sec.to_le_bytes());
        out.extend_from_slice(&ts_usec.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes()); // incl_len
        out.extend_from_slice(&len.to_le_bytes()); // orig_len
        out.extend_from_slice(&pkt);
    }

    out
}

// ============================================================================
// Packet Inspector Panel UI
// ============================================================================

pub fn draw_packet_inspector_panel(ui: &mut egui::Ui, app: &mut LabApp) {
    app.inspector_filter_cache
        .ensure_updated(&app.engine.trace_log, &app.inspector_filter);
    let total_count = app.engine.trace_log.len();

    // Toolbar row: Mode + Playback + Speed + Prev/Next + Copy + Export .pcap + Clear
    ui.horizontal_wrapped(|ui| {
        ui.heading("L2 / L3 Packet Inspector");
        ui.separator();

        let prev_mode = app.engine.mode;
        let mut mode = prev_mode;
        ui.selectable_value(&mut mode, SimMode::Realtime, "Realtime");
        ui.selectable_value(&mut mode, SimMode::Simulation, "Simulation (Step)");
        if mode != prev_mode {
            app.engine.mode = mode;
            if mode == SimMode::Realtime {
                app.sim_auto_play = false;
                app.engine.run_to_completion(&mut app.topology);
                if let Some(last) = app.engine.trace_log.last() {
                    app.selected_trace_id = Some(last.id);
                    app.selected_inflight_frame = None;
                    app.inspector_selected_output_idx = 0;
                }
            }
        }

        if app.engine.mode == SimMode::Simulation {
            let has_pending = app.engine.has_pending_events();
            if ui
                .add_enabled(has_pending, egui::Button::new("Step Hop"))
                .clicked()
            {
                let recs = app.engine.step_simulation(&mut app.topology);
                if let Some(last) = recs.last() {
                    app.selected_trace_id = Some(last.id);
                    app.selected_inflight_frame = None;
                    app.inspector_selected_output_idx = 0;
                }
            }
            let play_lbl = if app.sim_auto_play { "Pause" } else { "Play" };
            if ui
                .add_enabled(has_pending || app.sim_auto_play, egui::Button::new(play_lbl))
                .clicked()
            {
                app.sim_auto_play = !app.sim_auto_play;
                app.sim_step_accum = 0.0;
            }
            if ui
                .add_enabled(has_pending, egui::Button::new("Step All"))
                .clicked()
            {
                app.sim_auto_play = false;
                app.engine.run_to_completion(&mut app.topology);
                if let Some(last) = app.engine.trace_log.last() {
                    app.selected_trace_id = Some(last.id);
                    app.selected_inflight_frame = None;
                    app.inspector_selected_output_idx = 0;
                }
            }
            ui.add(
                egui::Slider::new(&mut app.sim_speed, 0.2..=3.0)
                    .step_by(0.1)
                    .suffix("x")
                    .text("Speed"),
            );
            let pending = app.engine.pending_count();
            if pending > 0 {
                ui.colored_label(
                    Color32::from_rgb(245, 158, 11),
                    format!("Pending: {pending}"),
                );
            }
        }

        app.inspector_filter_cache
            .ensure_updated(&app.engine.trace_log, &app.inspector_filter);

        ui.separator();
        let first_filtered_id = app
            .inspector_filter_cache
            .filtered_indices
            .first()
            .and_then(|&idx| app.engine.trace_log.get(idx))
            .map(|r| r.id);
        let last_filtered_id = app
            .inspector_filter_cache
            .filtered_indices
            .last()
            .and_then(|&idx| app.engine.trace_log.get(idx))
            .map(|r| r.id);
        let can_prev = first_filtered_id.is_some() && app.selected_trace_id != first_filtered_id;
        let can_next = last_filtered_id.is_some() && app.selected_trace_id != last_filtered_id;
        if ui
            .add_enabled(can_prev, egui::Button::new("< Prev"))
            .on_hover_text("Step back to previous event")
            .clicked()
        {
            let filtered_ids: Vec<u64> = app
                .inspector_filter_cache
                .filtered_indices
                .iter()
                .map(|&idx| app.engine.trace_log[idx].id)
                .collect();
            app.selected_trace_id = navigate_trace_selection(&filtered_ids, app.selected_trace_id, -1);
            app.selected_inflight_frame = None;
            app.inspector_selected_output_idx = 0;
        }
        if ui
            .add_enabled(can_next, egui::Button::new("Next >"))
            .on_hover_text("Step forward to next event")
            .clicked()
        {
            let filtered_ids: Vec<u64> = app
                .inspector_filter_cache
                .filtered_indices
                .iter()
                .map(|&idx| app.engine.trace_log[idx].id)
                .collect();
            app.selected_trace_id = navigate_trace_selection(&filtered_ids, app.selected_trace_id, 1);
            app.selected_inflight_frame = None;
            app.inspector_selected_output_idx = 0;
        }

        let has_selected = app.selected_trace_id.is_some();
        if ui
            .add_enabled(has_selected, egui::Button::new("Copy Trace"))
            .on_hover_text("Copy formatted OSI Layers + Decisions to clipboard")
            .clicked()
        {
            if let Some(tid) = app.selected_trace_id {
                if let Some(rec) = app.engine.trace_log.iter().find(|r| r.id == tid) {
                    let dev = app.topology.devices.get(&rec.device_id);
                    ui.ctx().copy_text(format_trace_summary_for_clipboard_for_output(
                        rec,
                        app.inspector_selected_output_idx,
                        dev,
                    ));
                    app.status_banner = format!("Copied Trace #{tid} OSI summary to clipboard");
                }
            }
        }

        if ui
            .add_enabled(
                !app.inspector_filter_cache.filtered_indices.is_empty(),
                egui::Button::new("Export .pcap"),
            )
            .on_hover_text("Export filtered events as standard Wireshark libpcap v2.4 (.pcap)")
            .clicked()
        {
            if let Some(path) = rfd::FileDialog::new()
                .add_filter("Wireshark Packet Capture", &["pcap"])
                .set_file_name("litejunoslab_capture.pcap")
                .save_file()
            {
                let recs: Vec<PacketTraceRecord> = app
                    .inspector_filter_cache
                    .filtered_indices
                    .iter()
                    .map(|&idx| app.engine.trace_log[idx].clone())
                    .collect();
                let bytes = export_traces_to_pcap(&recs);
                match std::fs::write(&path, &bytes) {
                    Ok(()) => {
                        app.status_banner = format!(
                            "Exported {} packet(s) ({} bytes) to {}",
                            recs.len(),
                            bytes.len(),
                            path.display()
                        );
                    }
                    Err(e) => {
                        app.status_banner = format!("PCAP export failed: {e}");
                    }
                }
            }
        }

        if ui.button("Clear Trace").clicked() {
            app.sim_auto_play = false;
            app.engine.clear_traces();
            app.inspector_filter_cache.invalidate();
            app.selected_trace_id = None;
            app.selected_inflight_frame = None;
            app.inspector_selected_output_idx = 0;
        }

        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            let filtered_len = app.inspector_filter_cache.filtered_indices.len();
            let count_lbl = if filtered_len == total_count {
                format!("{total_count} events")
            } else {
                format!("Showing {filtered_len} / {total_count} events")
            };
            ui.label(RichText::new(count_lbl).small().color(Color32::GRAY));
        });
    });

    // Event Filter Bar: toggleable protocol chips + device/text search box
    ui.horizontal_wrapped(|ui| {
        ui.label(RichText::new("Filters:").small().strong());
        let is_all = app.inspector_filter.is_all();
        if ui.selectable_label(is_all, "All").clicked() {
            app.inspector_filter.clear_chips();
        }
        ui.toggle_value(&mut app.inspector_filter.icmp, "ICMP");
        ui.toggle_value(&mut app.inspector_filter.arp_ndp, "ARP/NDP");
        ui.toggle_value(&mut app.inspector_filter.tcp_udp, "TCP/UDP");
        ui.toggle_value(&mut app.inspector_filter.dhcp_dns, "DHCP/DNS");
        ui.toggle_value(&mut app.inspector_filter.mpls, "MPLS");
        ui.toggle_value(&mut app.inspector_filter.esp, "ESP");
        ui.toggle_value(&mut app.inspector_filter.vlan, "VLAN");
        ui.toggle_value(&mut app.inspector_filter.dropped_only, "Dropped");
        ui.separator();
        ui.add(
            egui::TextEdit::singleline(&mut app.inspector_filter.search_query)
                .desired_width(180.0)
                .hint_text("Search device / IP / proto..."),
        );
        if !app.inspector_filter.search_query.is_empty() && ui.small_button("×").clicked() {
            app.inspector_filter.search_query.clear();
        }
    });
    ui.separator();

    // Refresh cache if toolbar or filter bar modified trace_log / filter during this frame (O(1) on cache hit)
    app.inspector_filter_cache
        .ensure_updated(&app.engine.trace_log, &app.inspector_filter);

    ui.columns(2, |cols| {
        // Left column: Next Hop Queue + Virtualized full-capacity Event List (no .take(100)!)
        let pending_items = app.engine.pending_preview(&app.topology);
        if !pending_items.is_empty() {
            cols[0].label(
                RichText::new(format!("Next Hop Queue ({} pending):", pending_items.len()))
                    .small()
                    .strong()
                    .color(Color32::from_rgb(245, 158, 11)),
            );
            for (dev_name, in_if, summary) in pending_items.iter().take(6) {
                cols[0].label(
                    RichText::new(format!("  ⏳ -> {dev_name} ({in_if}): {summary}"))
                        .monospace()
                        .small()
                        .color(Color32::from_rgb(251, 191, 36)),
                );
            }
            if pending_items.len() > 6 {
                cols[0].label(
                    RichText::new(format!("  ... and {} more pending", pending_items.len() - 6))
                        .small()
                        .color(Color32::GRAY),
                );
            }
            cols[0].separator();
        }

        if app.engine.trace_log.is_empty() {
            cols[0].label(
                RichText::new(
                    "No processed hops yet. Use 'Send PDU (Ping)', 'ping', or 'Step Hop'.",
                )
                .color(Color32::GRAY),
            );
        } else if app.inspector_filter_cache.filtered_indices.is_empty() {
            cols[0].label(
                RichText::new("No trace events match the active filters.")
                    .color(Color32::GRAY),
            );
        } else {
            let row_height =
                cols[0].text_style_height(&egui::TextStyle::Monospace).max(16.0) + 4.0;
            let total_rows = app.inspector_filter_cache.filtered_indices.len();
            egui::ScrollArea::vertical()
                .id_salt("trace_list_scroll")
                .auto_shrink([false, false])
                .show_rows(&mut cols[0], row_height, total_rows, |ui, row_range| {
                    for row_idx in row_range {
                        let trace_idx =
                            app.inspector_filter_cache.filtered_indices[total_rows - 1 - row_idx];
                        let rec = &app.engine.trace_log[trace_idx];
                        let selected = app.selected_trace_id == Some(rec.id);
                        let status_col = if rec.dropped_reason.is_some() {
                            Color32::from_rgb(248, 113, 113)
                        } else if frame_is_outer_esp(&rec.inbound_frame) {
                            Color32::from_rgb(251, 191, 36)
                        } else if !rec.inbound_frame.mpls_labels.is_empty() {
                            Color32::from_rgb(192, 132, 252)
                        } else {
                            Color32::from_rgb(52, 211, 153)
                        };
                        let label = format!(
                            "#{} [{}] {} ({}) — {}",
                            rec.frame_id,
                            rec.inbound_frame.protocol_label(),
                            rec.device_name,
                            rec.ingress_if,
                            rec.inbound_frame.summary()
                        );
                        if ui
                            .selectable_label(
                                selected,
                                RichText::new(label).monospace().small().color(status_col),
                            )
                            .clicked()
                        {
                            app.selected_trace_id = Some(rec.id);
                            app.selected_inflight_frame = None;
                            app.inspector_selected_output_idx = 0;
                        }
                    }
                });
        }

        // Right column: Packet Tracer-style OSI Layer 1–7 Side-by-Side Comparison + Decisions
        egui::ScrollArea::vertical()
            .id_salt("trace_detail_scroll")
            .auto_shrink([false, false])
            .show(&mut cols[1], |ui| {
                if let Some(tid) = app.selected_trace_id {
                    let Some(rec) = app.engine.trace_log.iter().find(|r| r.id == tid).cloned()
                    else {
                        ui.label(
                            RichText::new("Selected trace event is no longer in trace log.")
                                .color(Color32::GRAY),
                        );
                        return;
                    };
                    if app.inspector_selected_output_idx >= rec.outputs.len() {
                        app.inspector_selected_output_idx = 0;
                    }

                    ui.horizontal_wrapped(|ui| {
                        ui.label(
                            RichText::new(format!(
                                "Device: {} | Ingress: {} | Tick: {} | Frame #{}",
                                rec.device_name, rec.ingress_if, rec.tick, rec.frame_id
                            ))
                            .strong(),
                        );
                        ui.separator();
                        ui.toggle_value(
                            &mut app.inspector_show_decisions,
                            format!("Decisions ({})", rec.decisions.len()),
                        );
                    });

                    if rec.outputs.len() > 1 {
                        ui.horizontal_wrapped(|ui| {
                            ui.label(RichText::new("Egress View:").small().color(Color32::GRAY));
                            for (idx, (out_if, _)) in rec.outputs.iter().enumerate() {
                                ui.selectable_value(
                                    &mut app.inspector_selected_output_idx,
                                    idx,
                                    format!("#{} ({out_if})", idx + 1),
                                );
                            }
                        });
                    }

                    ui.add_space(4.0);
                    let dev = app.topology.devices.get(&rec.device_id);
                    let osi_rows = build_osi_layer_comparison_for_output_with_device(
                        &rec,
                        app.inspector_selected_output_idx,
                        dev,
                    );
                    render_osi_comparison_table(ui, &osi_rows);

                    if let Some(drop) = &rec.dropped_reason {
                        ui.add_space(4.0);
                        ui.colored_label(
                            Color32::from_rgb(248, 113, 113),
                            RichText::new(format!("DROPPED: {drop}")).strong(),
                        );
                    }

                    if app.inspector_show_decisions && !rec.decisions.is_empty() {
                        ui.add_space(6.0);
                        ui.label(
                            RichText::new("Processing Decisions:")
                                .strong()
                                .color(Color32::from_rgb(245, 158, 11)),
                        );
                        for d in &rec.decisions {
                            ui.label(RichText::new(format!("  • {d}")).monospace().small());
                        }
                    }

                    ui.add_space(4.0);
                    ui.collapsing("Raw Inbound / Outbound Frame Details", |ui| {
                        ui.label(
                            RichText::new("Inbound Frame:")
                                .strong()
                                .color(crate::theme::accent_primary(ui.visuals().dark_mode)),
                        );
                        render_frame_details(ui, &rec.inbound_frame);
                        if !rec.outputs.is_empty() {
                            ui.add_space(3.0);
                            ui.label(
                                RichText::new("Outbound Frames:")
                                    .strong()
                                    .color(Color32::from_rgb(16, 185, 129)),
                            );
                            for (out_if, out_f) in &rec.outputs {
                                ui.label(
                                    RichText::new(format!("  -> Egress {out_if}:"))
                                        .monospace()
                                        .small(),
                                );
                                render_frame_details(ui, out_f);
                            }
                        }
                    });
                } else if let Some(anim) = app.selected_inflight_frame.clone() {
                    let from_name = app
                        .topology
                        .devices
                        .get(&anim.from_dev)
                        .map(|d| d.name.as_str())
                        .unwrap_or("Source");
                    let to_name = app
                        .topology
                        .devices
                        .get(&anim.to_dev)
                        .map(|d| d.name.as_str())
                        .unwrap_or("Destination");
                    ui.label(
                        RichText::new(format!(
                            "In-Flight PDU (Frame #{}) : {from_name} -> {to_name} ({})",
                            anim.frame.id, anim.to_if
                        ))
                        .strong()
                        .color(Color32::from_rgb(251, 191, 36)),
                    );
                    ui.add_space(4.0);
                    let osi_rows =
                        build_osi_layer_comparison_for_inflight(&anim, from_name, to_name);
                    render_osi_comparison_table(ui, &osi_rows);
                    ui.add_space(4.0);
                    ui.collapsing("Raw In-Flight Frame Details", |ui| {
                        render_frame_details(ui, &anim.frame);
                    });
                } else {
                    ui.label(
                        RichText::new(
                            "Select a trace event or click an in-flight canvas envelope to inspect OSI Layer 1–7 headers.",
                        )
                        .color(Color32::GRAY),
                    );
                }
            });
    });
}

fn render_osi_comparison_table(ui: &mut egui::Ui, rows: &[OsiLayerRow]) {
    let accent = crate::theme::accent_primary(ui.visuals().dark_mode);
    let change_col = Color32::from_rgb(251, 191, 36);
    let out_col = Color32::from_rgb(52, 211, 153);

    egui::Grid::new("osi_layer_comparison_grid")
        .striped(true)
        .spacing([10.0, 4.0])
        .min_col_width(110.0)
        .show(ui, |ui| {
            ui.label(RichText::new("OSI Layer").strong().small());
            ui.label(RichText::new("Inbound (In Layers)").strong().small().color(accent));
            ui.label(RichText::new("Outbound (Out Layers)").strong().small().color(out_col));
            ui.end_row();

            for row in rows {
                let is_unused_mpls = row.layer.contains("2.5")
                    && row.inbound == "—"
                    && (row.outbound == "—" || row.outbound.starts_with("— ("));
                ui.vertical(|ui| {
                    let layer_col = if is_unused_mpls {
                        Color32::GRAY
                    } else if row.changed {
                        change_col
                    } else {
                        ui.visuals().strong_text_color()
                    };
                    ui.label(RichText::new(&row.layer).strong().small().color(layer_col));
                    if let Some(note) = &row.change_note {
                        ui.label(
                            RichText::new(format!("Δ {note}"))
                                .monospace()
                                .small()
                                .color(change_col),
                        );
                    }
                });

                let in_col = if row.inbound == "—" {
                    Color32::GRAY
                } else if row.layer.contains("2.5") {
                    Color32::from_rgb(192, 132, 252)
                } else {
                    ui.visuals().text_color()
                };
                ui.add(
                    egui::Label::new(RichText::new(&row.inbound).monospace().small().color(in_col))
                        .wrap(),
                );

                let out_txt_col = if row.outbound.starts_with("DROPPED") {
                    Color32::from_rgb(248, 113, 113)
                } else if row.outbound == "—" || row.outbound.starts_with("— (") {
                    Color32::GRAY
                } else if row.changed {
                    change_col
                } else {
                    out_col
                };
                ui.add(
                    egui::Label::new(
                        RichText::new(&row.outbound)
                            .monospace()
                            .small()
                            .color(out_txt_col),
                    )
                    .wrap(),
                );
                ui.end_row();
            }
        });
}

fn render_frame_details(ui: &mut egui::Ui, frame: &EthernetFrame) {
    for (line, color) in format_frame_details_styled(frame) {
        let mut rt = RichText::new(line).monospace().small();
        if let Some(col) = color {
            rt = rt.color(col);
        }
        ui.label(rt);
    }
}

pub fn format_frame_details_lines(frame: &EthernetFrame) -> Vec<String> {
    format_frame_details_styled(frame)
        .into_iter()
        .map(|(line, _)| line)
        .collect()
}

pub fn ip_protocol_name(proto: u8) -> &'static str {
    match proto {
        1 => "ICMP",
        6 => "TCP",
        17 => "UDP",
        41 => "IPv6",
        47 => "GRE",
        50 => "ESP",
        51 => "AH",
        58 => "ICMPv6",
        89 => "OSPF",
        112 => "VRRP",
        _ => "Other",
    }
}

/// Formats standard TCP header flag bits (`FIN=0x01, SYN=0x02, RST=0x04, PSH=0x08, ACK=0x10, URG=0x20`).
pub fn format_tcp_flags(flags: u8) -> String {
    let mut names = Vec::new();
    if flags & 0x02 != 0 {
        names.push("SYN");
    }
    if flags & 0x10 != 0 {
        names.push("ACK");
    }
    if flags & 0x08 != 0 {
        names.push("PSH");
    }
    if flags & 0x01 != 0 {
        names.push("FIN");
    }
    if flags & 0x04 != 0 {
        names.push("RST");
    }
    if flags & 0x20 != 0 {
        names.push("URG");
    }
    if names.is_empty() {
        "NONE".to_string()
    } else {
        names.join(",")
    }
}

fn tcp_flags_to_bits(tf: TcpFlags) -> u8 {
    let mut bits = 0u8;
    if tf.fin {
        bits |= 0x01;
    }
    if tf.syn {
        bits |= 0x02;
    }
    if tf.rst {
        bits |= 0x04;
    }
    if tf.psh {
        bits |= 0x08;
    }
    if tf.ack {
        bits |= 0x10;
    }
    if tf.urg {
        bits |= 0x20;
    }
    bits
}

fn inferred_tcp_flags(is_reply: bool, ok: bool, detail: &str) -> u8 {
    let upper = detail.to_ascii_uppercase();
    let mut bits = 0u8;
    if upper.contains("SYN") {
        bits |= 0x02;
    }
    if upper.contains("ACK") {
        bits |= 0x10;
    }
    if upper.contains("PSH") {
        bits |= 0x08;
    }
    if upper.contains("FIN") {
        bits |= 0x01;
    }
    if upper.contains("RST") {
        bits |= 0x04;
    }
    if bits != 0 {
        return bits;
    }
    if !is_reply {
        0x02 | 0x08 // SYN,PSH
    } else if ok {
        0x10 | 0x08 // ACK,PSH
    } else {
        0x04 | 0x10 // RST,ACK
    }
}

fn format_frame_details_styled(frame: &EthernetFrame) -> Vec<(String, Option<Color32>)> {
    let mut lines = Vec::new();
    let tag_str = frame
        .vlan_tag
        .map(|t| format!("802.1Q VID={} PCP={}", t.vid, t.pcp))
        .unwrap_or_else(|| "Untagged".into());
    lines.push((
        format!(
            "    L2 EthII: {} -> {} | {tag_str} | Type=0x{:04x}",
            frame.src_mac, frame.dst_mac, frame.ethertype
        ),
        None,
    ));
    if !frame.mpls_labels.is_empty() {
        let ls: Vec<String> = frame
            .mpls_labels
            .iter()
            .map(|l| {
                let tag = if l.label == 2 {
                    " Explicit Null"
                } else {
                    ""
                };
                format!("{}{tag} (EXP={} TTL={} BoS={})", l.label, l.exp, l.ttl, l.bos)
            })
            .collect();
        lines.push((
            format!("    MPLS Label Stack: [{}]", ls.join(" -> ")),
            Some(Color32::from_rgb(192, 132, 252)),
        ));
    }
    if let Some(esp) = &frame.esp {
        let outer = match (esp.outer_src, esp.outer_dst) {
            (Some(s), Some(d)) => format!(" | Outer {s} -> {d}"),
            (Some(s), None) => format!(" | Outer src={s}"),
            (None, Some(d)) => format!(" | Outer dst={d}"),
            (None, None) => String::new(),
        };
        let mut algos = Vec::new();
        if !esp.encryption.is_empty() {
            algos.push(esp.encryption.as_str());
        }
        if !esp.authentication.is_empty() {
            algos.push(esp.authentication.as_str());
        }
        let algo_str = if algos.is_empty() {
            String::new()
        } else {
            format!(" | {}", algos.join("/"))
        };
        lines.push((
            format!(
                "    ESP (IPsec Tunnel, Proto=50): SPI=0x{:08x} Seq={}{}{}",
                esp.spi, esp.seq, outer, algo_str
            ),
            Some(Color32::from_rgb(251, 191, 36)),
        ));
    }
    let len_str = frame
        .l3_data_bytes
        .map(|sz| format!(" | Len={sz}B"))
        .unwrap_or_default();
    let dscp_str = if frame.dscp != 0 {
        format!(" | DSCP={}", frame.dscp)
    } else {
        String::new()
    };
    let df_str = if frame.df { " | DF" } else { "" };
    match &frame.payload {
        L2Payload::Arp(a) => {
            lines.push((
                format!(
                    "    ARP {:?}: {} ({}) -> {} ({})",
                    a.op, a.sender_ip, a.sender_mac, a.target_ip, a.target_mac
                ),
                None,
            ));
        }
        L2Payload::Ipv4(ip) => {
            let proto_name = ip_protocol_name(ip.protocol);
            let l4 = format_l3_payload(
                ip.protocol,
                &ip.payload,
                frame.tcp_flags,
                frame.icmp_code,
                false,
            );
            let col = (ip.protocol == 50).then_some(Color32::from_rgb(251, 191, 36));
            lines.push((
                format!(
                    "    L3 IPv4: {} -> {} | TTL={} | Proto={} ({proto_name}){dscp_str}{df_str}{len_str} | {l4}",
                    ip.src_ip, ip.dst_ip, ip.ttl, ip.protocol
                ),
                col,
            ));
            if let Some(emb) = frame.icmp_embedded_v4 {
                lines.push((
                    format!("    {}", format_embedded_v4(emb)),
                    Some(Color32::from_rgb(251, 191, 36)),
                ));
            }
        }
        L2Payload::Ipv6(ip6) => {
            let nh_name = ip_protocol_name(ip6.next_header);
            let l4 = format_l3_payload(
                ip6.next_header,
                &ip6.payload,
                frame.tcp_flags,
                frame.icmp_code,
                true,
            );
            let col = (ip6.next_header == 50).then_some(Color32::from_rgb(251, 191, 36));
            lines.push((
                format!(
                    "    L3 IPv6: {} -> {} | HopLimit={} | NextHdr={} ({nh_name}){dscp_str}{len_str} | {l4}",
                    ip6.src_ip, ip6.dst_ip, ip6.hop_limit, ip6.next_header
                ),
                col,
            ));
            if let Some(emb) = frame.icmp_embedded_v6 {
                lines.push((
                    format!("    {}", format_embedded_v6(emb)),
                    Some(Color32::from_rgb(251, 191, 36)),
                ));
            }
        }
        L2Payload::Lldp {
            chassis_name,
            port_name,
        } => {
            lines.push((format!("    LLDP: {chassis_name} ({port_name})"), None));
        }
        L2Payload::Bpdu {
            root_id,
            root_cost,
            bridge_id,
            port_id,
        } => {
            lines.push((
                format!(
                    "    RSTP BPDU: Root={root_id} Cost={root_cost} Bridge={bridge_id} Port={port_id}"
                ),
                None,
            ));
        }
        L2Payload::Eapol {
            username, success, ..
        } => {
            lines.push((
                format!("    802.1X EAPoL: user='{username}' result={success:?}"),
                None,
            ));
        }
    }
    lines
}

fn format_l3_payload(
    ip_proto: u8,
    payload: &L3Payload,
    tcp_flags: Option<TcpFlags>,
    icmp_code: Option<u8>,
    is_v6: bool,
) -> String {
    if ip_proto == 50 {
        return "ESP (IPsec Encrypted Payload, Proto=50)".to_string();
    }
    format_l3_payload_inner(payload, tcp_flags, icmp_code, is_v6)
}

fn format_l3_payload_inner(
    payload: &L3Payload,
    tcp_flags: Option<TcpFlags>,
    icmp_code: Option<u8>,
    is_v6: bool,
) -> String {
    match payload {
        L3Payload::Icmp(i) => {
            if is_v6 {
                format_icmp_v6_detail(i, icmp_code)
            } else {
                format_icmp_v4_detail(i, icmp_code)
            }
        }
        L3Payload::HttpProbe {
            src_port,
            dst_port,
            is_reply,
            path,
            status_code,
        } => {
            let bits = tcp_flags
                .map(tcp_flags_to_bits)
                .unwrap_or_else(|| inferred_tcp_flags(*is_reply, *status_code < 400, ""));
            let flags = format_tcp_flags(bits);
            let seq_part = match tcp_flags {
                Some(tf) if tf.seq != 0 || tf.ack_num != 0 => {
                    format!(" seq={} ack={}", tf.seq, tf.ack_num)
                }
                _ => String::new(),
            };
            if *is_reply {
                format!("TCP {src_port}->{dst_port} [{flags}]{seq_part} HTTP {status_code}")
            } else {
                format!("TCP {src_port}->{dst_port} [{flags}]{seq_part} HTTP GET {path}")
            }
        }
        L3Payload::Dhcp(d) => {
            let mut opts = vec![format!("chaddr={}", d.client_mac)];
            if let Some(ip) = d.offered_ip {
                let mask = Ipv4Cidr {
                    addr: ip,
                    prefix_len: d.prefix_len,
                }
                .mask();
                opts.push(format!("yiaddr={ip}/{}", d.prefix_len));
                opts.push(format!("Opt1(mask)={}", Ipv4Addr::from(mask)));
            }
            if let Some(gw) = d.gateway {
                opts.push(format!("Opt3(router)={gw}"));
            }
            if let Some(dns) = d.dns {
                opts.push(format!("Opt6(dns)={dns}"));
            }
            if let Some(srv) = d.server_ip {
                opts.push(format!("Opt54(server)={srv}"));
            }
            format!("DHCP {:?} ({})", d.op, opts.join(", "))
        }
        L3Payload::Dns(dns) => format!(
            "DNS {:?} {} (A={:?} AAAA={:?})",
            dns.op, dns.hostname, dns.ipv4, dns.ipv6
        ),
        L3Payload::Ndp {
            is_ra,
            is_rs,
            is_ns,
            is_na,
            target,
            prefix,
            mac,
        } => {
            let mac_part = mac.map(|m| format!(" lladdr={m}")).unwrap_or_default();
            if *is_rs {
                format!("ICMPv6 NDP RS (Type 133){mac_part}")
            } else if *is_ra {
                let pfx = prefix
                    .map(|p| format!(" prefix={p}"))
                    .unwrap_or_default();
                format!("ICMPv6 NDP RA (Type 134) router={target}{pfx}{mac_part}")
            } else if *is_ns {
                format!("ICMPv6 NDP NS (Type 135) who-has {target}{mac_part}")
            } else if *is_na {
                format!("ICMPv6 NDP NA (Type 136) {target} is-at{mac_part}")
            } else {
                format!(
                    "ICMPv6 NDP (rs={is_rs} ra={is_ra} ns={is_ns} na={is_na} target={target} prefix={prefix:?}{mac_part})"
                )
            }
        }
        L3Payload::Capwap { op, ap_name, ok } => {
            format!("CAPWAP {op} (AP={ap_name} ok={ok})")
        }
        L3Payload::ServiceProbe {
            proto,
            src_port,
            dst_port,
            is_reply,
            detail,
            ok,
        } => {
            let status = if *is_reply {
                if *ok { "OK" } else { "ERR" }
            } else {
                "REQ"
            };
            if !proto.is_udp() {
                let bits = tcp_flags
                    .map(tcp_flags_to_bits)
                    .unwrap_or_else(|| inferred_tcp_flags(*is_reply, *ok, detail));
                let flags = format_tcp_flags(bits);
                let seq_part = match tcp_flags {
                    Some(tf) if tf.seq != 0 || tf.ack_num != 0 => {
                        format!(" seq={} ack={}", tf.seq, tf.ack_num)
                    }
                    _ => String::new(),
                };
                format!(
                    "{} TCP {src_port}->{dst_port} [{flags}]{seq_part} {status} ({detail})",
                    proto.label()
                )
            } else {
                format!(
                    "{} UDP {src_port}->{dst_port} {status} ({detail})",
                    proto.label()
                )
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use junos_core::{
        DhcpOp, DhcpPacket, EspHeader, EthernetFrame, Ipv4Cidr, Ipv4Packet, Ipv6Cidr, Ipv6Packet,
        MacAddr, MplsLabel, ServiceProto, TcpFlags,
    };
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn test_inspector_decodes_mpls_exp_esp_ndp_ns_na_tcp_flags_and_dhcp_options() {
        let mac_a = MacAddr([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
        let mac_b = MacAddr([0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);

        // 1. MPLS EXP/TTL + IPv4 Proto=50 (ESP)
        let mut esp_frame = EthernetFrame::new(
            1,
            mac_a,
            mac_b,
            None,
            0x8847,
            L2Payload::Ipv4(Ipv4Packet::new(
                Ipv4Addr::new(203, 0, 113, 1),
                Ipv4Addr::new(203, 0, 113, 2),
                63,
                50,
                L3Payload::ServiceProbe {
                    proto: ServiceProto::Udp,
                    src_port: 4500,
                    dst_port: 4500,
                    is_reply: false,
                    detail: "SPI=0x1001".into(),
                    ok: true,
                },
            )),
        );
        esp_frame.mpls_labels.push(MplsLabel {
            label: 299776,
            exp: 5,
            bos: true,
            ttl: 62,
        });
        esp_frame.esp = Some(EspHeader {
            spi: 0x1001_beef,
            seq: 7,
            outer_src: Some(Ipv4Addr::new(203, 0, 113, 1)),
            outer_dst: Some(Ipv4Addr::new(203, 0, 113, 2)),
            encryption: "aes-256-cbc".into(),
            authentication: "hmac-sha-256-128".into(),
        });
        let esp_lines = format_frame_details_lines(&esp_frame).join("\n");
        assert!(esp_lines.contains("EXP=5"), "missing MPLS EXP: {esp_lines}");
        assert!(esp_lines.contains("TTL=62"), "missing MPLS TTL: {esp_lines}");
        assert!(esp_lines.contains("Proto=50 (ESP)"), "missing IP proto 50: {esp_lines}");
        assert!(esp_lines.contains("SPI=0x1001beef"), "missing ESP SPI: {esp_lines}");
        assert!(esp_lines.contains("Seq=7"), "missing ESP Seq: {esp_lines}");
        assert!(
            esp_lines.contains("aes-256-cbc/hmac-sha-256-128"),
            "missing ESP algorithms: {esp_lines}"
        );
        assert!(esp_lines.contains("ESP (IPsec Encrypted Payload"), "missing ESP decode: {esp_lines}");

        // 2. NDP NS and NA
        let ns_frame = EthernetFrame::new(
            2,
            mac_a,
            mac_b,
            None,
            0x86dd,
            L2Payload::Ipv6(Ipv6Packet::new(
                "2001:db8:1::10".parse::<Ipv6Addr>().unwrap(),
                "ff02::1:ff00:1".parse::<Ipv6Addr>().unwrap(),
                255,
                58,
                L3Payload::Ndp {
                    is_ra: false,
                    is_rs: false,
                    is_ns: true,
                    is_na: false,
                    target: "2001:db8:1::1".parse::<Ipv6Addr>().unwrap(),
                    prefix: None,
                    mac: Some(mac_a),
                },
            )),
        );
        let ns_lines = format_frame_details_lines(&ns_frame).join("\n");
        assert!(ns_lines.contains("NextHdr=58 (ICMPv6)"), "{ns_lines}");
        assert!(ns_lines.contains("NDP NS (Type 135) who-has 2001:db8:1::1"), "{ns_lines}");
        assert!(ns_lines.contains(&mac_a.to_string()), "{ns_lines}");

        let na_frame = EthernetFrame::new(
            3,
            mac_b,
            mac_a,
            None,
            0x86dd,
            L2Payload::Ipv6(Ipv6Packet::new(
                "2001:db8:1::1".parse::<Ipv6Addr>().unwrap(),
                "2001:db8:1::10".parse::<Ipv6Addr>().unwrap(),
                255,
                58,
                L3Payload::Ndp {
                    is_ra: false,
                    is_rs: false,
                    is_ns: false,
                    is_na: true,
                    target: "2001:db8:1::1".parse::<Ipv6Addr>().unwrap(),
                    prefix: Some("2001:db8:1::/64".parse::<Ipv6Cidr>().unwrap()),
                    mac: Some(mac_b),
                },
            )),
        );
        let na_lines = format_frame_details_lines(&na_frame).join("\n");
        assert!(na_lines.contains("NDP NA (Type 136) 2001:db8:1::1 is-at"), "{na_lines}");
        assert!(na_lines.contains(&mac_b.to_string()), "{na_lines}");

        // 3. TCP flags decoding on HTTP & SSH (direct frame.tcp_flags + None fallback)
        assert_eq!(format_tcp_flags(0x02 | 0x10), "SYN,ACK");
        assert_eq!(format_tcp_flags(0x04 | 0x10), "ACK,RST");
        let mut http_frame = EthernetFrame::new(
            4,
            mac_a,
            mac_b,
            None,
            0x0800,
            L2Payload::Ipv4(Ipv4Packet::new(
                Ipv4Addr::new(10, 0, 1, 10),
                Ipv4Addr::new(10, 0, 2, 100),
                64,
                6,
                L3Payload::HttpProbe {
                    src_port: 54321,
                    dst_port: 443,
                    is_reply: false,
                    path: "/".into(),
                    status_code: 0,
                },
            )),
        );
        let http_lines = format_frame_details_lines(&http_frame).join("\n");
        assert!(http_lines.contains("Proto=6 (TCP)"), "{http_lines}");
        assert!(http_lines.contains("[SYN]"), "{http_lines}");
        http_frame.tcp_flags = Some(TcpFlags {
            syn: true,
            ack: true,
            psh: true,
            seq: 100,
            ack_num: 200,
            ..TcpFlags::default()
        });
        let http_explicit = format_frame_details_lines(&http_frame).join("\n");
        assert!(
            http_explicit.contains("[SYN,ACK,PSH] seq=100 ack=200"),
            "{http_explicit}"
        );
        http_frame.tcp_flags = None;
        let http_fallback = format_frame_details_lines(&http_frame).join("\n");
        assert!(http_fallback.contains("[SYN,PSH]"), "{http_fallback}");

        // 4. DHCP options (Opt1 mask, Opt3 router, Opt6 dns, Opt54 server)
        let dhcp_frame = EthernetFrame::new(
            5,
            mac_b,
            mac_a,
            None,
            0x0800,
            L2Payload::Ipv4(Ipv4Packet::new(
                Ipv4Addr::new(192, 168, 50, 1),
                Ipv4Addr::new(192, 168, 50, 100),
                64,
                17,
                L3Payload::Dhcp(DhcpPacket {
                    op: DhcpOp::Offer,
                    client_mac: mac_a,
                    offered_ip: Some(Ipv4Addr::new(192, 168, 50, 100)),
                    prefix_len: 24,
                    gateway: Some(Ipv4Addr::new(192, 168, 50, 1)),
                    dns: Some(Ipv4Addr::new(8, 8, 8, 8)),
                    server_ip: Some(Ipv4Addr::new(192, 168, 50, 1)),
                }),
            )),
        );
        let dhcp_lines = format_frame_details_lines(&dhcp_frame).join("\n");
        assert!(dhcp_lines.contains("Proto=17 (UDP)"), "{dhcp_lines}");
        assert!(dhcp_lines.contains("yiaddr=192.168.50.100/24"), "{dhcp_lines}");
        assert!(dhcp_lines.contains("Opt1(mask)=255.255.255.0"), "{dhcp_lines}");
        assert!(dhcp_lines.contains("Opt3(router)=192.168.50.1"), "{dhcp_lines}");
        assert!(dhcp_lines.contains("Opt6(dns)=8.8.8.8"), "{dhcp_lines}");
        assert!(dhcp_lines.contains("Opt54(server)=192.168.50.1"), "{dhcp_lines}");
        let _ = Ipv4Cidr::new(Ipv4Addr::new(192, 168, 50, 1), 24).unwrap();
    }
}
