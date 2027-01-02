use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Instant;

use crate::host::{
    evaluate_ipv4_firewall, evaluate_ipv6_firewall, DnsRecord, FirewallAction, FirewallProto,
    HostState,
};
use crate::model::{
    ArpEntry, Device, DeviceId, DeviceKind, Ipv4Cidr, Ipv6Cidr, LinkId, MacAddr, MacTableEntry,
    RouteNextHop, StaticRoute, SwitchPortMode, Topology,
};
use crate::packet::{
    default_tcp_flags_for, ArpOp, ArpPacket, DhcpOp, DhcpPacket, DnsOp, DnsPacket, Dot1QTag,
    EmbeddedFlowV4, EmbeddedFlowV6, EspHeader, EthernetFrame, IcmpPacket, InnerEspMeta, Ipv4Packet,
    Ipv6Packet, L2Payload, L3Payload, MplsLabel, ServiceProto, TcpFlags, ETHERTYPE_ARP,
    ETHERTYPE_EAPOL, ETHERTYPE_IPV4, ETHERTYPE_IPV6, ETHERTYPE_LLDP, ETHERTYPE_MPLS,
};
use crate::protocols::firewall_policy::{
    evaluate_junos_firewall_v4_with_meta, evaluate_junos_firewall_v6_with_meta,
    FirewallEvalContext, FirewallEvalResult, FirewallPacketMeta,
};
use crate::protocols::mpls_vrf::vrrp_group_accepts_data;
use crate::protocols::security::{protocol_label, zone_if_matches, SecurityPolicyAction};
use crate::protocols::services::{
    apply_destination_static_nat_in_ri, evaluate_destination_nat_detailed,
    evaluate_source_nat_detailed, NatLookupResult,
};
use crate::protocols::stp_lag::is_stp_blocking_for_vlan;
use crate::protocols::types::{
    FirewallActionKind, FirewallFilter, FirewallMatchProto, JunosDhcpLease, LldpNeighbor,
    MplsAction, NatKind, NatRule, RouteNextHopV6, RoutingProtocol, StaticRouteV6,
};

pub const MAX_TRACE_LOG_ENTRIES: usize = 2000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SimMode {
    Realtime,
    Simulation,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PacketTraceRecord {
    pub id: u64,
    pub tick: u64,
    pub frame_id: u64,
    pub device_id: DeviceId,
    pub device_name: String,
    pub ingress_if: String,
    pub inbound_frame: EthernetFrame,
    pub decisions: Vec<String>,
    pub outputs: Vec<(String, EthernetFrame)>,
    pub dropped_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InFlightPacket {
    pub frame: EthernetFrame,
    pub link_id: LinkId,
    pub from_dev: DeviceId,
    pub to_dev: DeviceId,
    pub to_if: String,
    pub progress: f32,
}

#[derive(Debug, Clone)]
struct QueuedDelivery {
    to_dev: DeviceId,
    to_if: String,
    frame: EthernetFrame,
}

#[derive(Debug, Clone, Default)]
struct FrameMetaV4 {
    l3_data_bytes: Option<u16>,
    icmp_embedded: Option<EmbeddedFlowV4>,
    icmp_embedded_v6: Option<EmbeddedFlowV6>,
    tcp_flags: Option<TcpFlags>,
    esp: Option<EspHeader>,
    inner_esp_payload: Option<Box<L2Payload>>,
    inner_esp_meta: Option<Box<InnerEspMeta>>,
    df: bool,
    dscp: u8,
    icmp_code: Option<u8>,
}

impl FrameMetaV4 {
    fn from_frame(frame: &EthernetFrame) -> Self {
        Self {
            l3_data_bytes: frame.l3_data_bytes,
            icmp_embedded: frame.icmp_embedded_v4,
            icmp_embedded_v6: frame.icmp_embedded_v6,
            tcp_flags: frame.tcp_flags,
            esp: frame.esp.clone(),
            inner_esp_payload: frame.inner_esp_payload.clone(),
            inner_esp_meta: frame.inner_esp_meta.clone(),
            df: frame.df,
            dscp: frame.dscp,
            icmp_code: frame.icmp_code,
        }
    }

    fn apply_to(self, frame: &mut EthernetFrame) {
        frame.l3_data_bytes = self.l3_data_bytes;
        frame.icmp_embedded_v4 = self.icmp_embedded;
        frame.icmp_embedded_v6 = self.icmp_embedded_v6;
        if let Some(tf) = self.tcp_flags {
            frame.tcp_flags = Some(tf);
        }
        frame.esp = self.esp;
        frame.inner_esp_payload = self.inner_esp_payload;
        frame.inner_esp_meta = self.inner_esp_meta;
        frame.df = self.df;
        frame.dscp = self.dscp;
        frame.icmp_code = self.icmp_code;
    }
}

#[derive(Debug, Clone)]
struct PendingIpPacket {
    egress_if: String,
    egress_vlan: Option<u16>,
    mpls_labels: Vec<MplsLabel>,
    payload: L2Payload,
    meta: FrameMetaV4,
}

#[derive(Debug, Clone)]
pub struct PingOptions {
    pub count: u16,
    pub ttl: u8,
    pub vrf: Option<String>,
    pub source_ip: Option<Ipv4Addr>,
    pub data_bytes: Option<u16>,
    pub do_not_fragment: bool,
    pub egress_interface: Option<String>,
    pub tos: Option<u8>,
    pub bypass_routing: bool,
}

impl Default for PingOptions {
    fn default() -> Self {
        Self {
            count: 4,
            ttl: 64,
            vrf: None,
            source_ip: None,
            data_bytes: None,
            do_not_fragment: false,
            egress_interface: None,
            tos: None,
            bypass_routing: false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct PingOptionsV6 {
    pub count: u32,
    pub ttl: Option<u8>,
    pub source_ip: Option<Ipv6Addr>,
    pub routing_instance: Option<String>,
    pub payload_size: Option<u16>,
    pub do_not_fragment: bool,
    pub egress_interface: Option<String>,
    pub tos: Option<u8>,
    pub bypass_routing: bool,
}

impl Default for PingOptionsV6 {
    fn default() -> Self {
        Self {
            count: 4,
            ttl: None,
            source_ip: None,
            routing_instance: None,
            payload_size: None,
            do_not_fragment: false,
            egress_interface: None,
            tos: None,
            bypass_routing: false,
        }
    }
}

/// Deterministic FNV-1a 32-bit ESP SPI delegated to the single source of truth
/// in `protocols::security::compute_esp_spi`.
pub fn compute_esp_spi(vpn_name: &str, outbound: bool) -> u32 {
    crate::protocols::security::compute_esp_spi(vpn_name, outbound)
}

#[derive(Debug, Clone)]
struct PendingIpv6Packet {
    egress_if: String,
    egress_vlan: Option<u16>,
    ip_packet: Ipv6Packet,
    l3_data_bytes: Option<u16>,
    icmp_embedded: Option<EmbeddedFlowV6>,
    tcp_flags: Option<TcpFlags>,
    df: bool,
    dscp: u8,
    icmp_code: Option<u8>,
}

#[derive(Debug, Clone)]
pub struct PingResult {
    pub target: Ipv4Addr,
    pub sent: u16,
    pub received: u16,
    pub lines: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct TracerouteHop {
    pub ttl: u8,
    pub responder: Option<Ipv4Addr>,
    pub rtt_ms: f32,
}

#[derive(Debug, Clone)]
pub struct TracerouteResult {
    pub target: Ipv4Addr,
    pub hops: Vec<TracerouteHop>,
    pub reached: bool,
}

#[derive(Debug, Clone)]
pub struct PingResultV6 {
    pub target: Ipv6Addr,
    pub sent: u16,
    pub received: u16,
    pub lines: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct TracerouteHopV6 {
    pub ttl: u8,
    pub responder: Option<Ipv6Addr>,
    pub rtt_ms: f32,
}

#[derive(Debug, Clone)]
pub struct TracerouteResultV6 {
    pub target: Ipv6Addr,
    pub hops: Vec<TracerouteHopV6>,
    pub reached: bool,
}

#[derive(Debug, Clone)]
pub enum HttpProbeResult {
    Reachable {
        ac_device_id: DeviceId,
        ac_name: String,
        status_code: u16,
        rtt_ms: f32,
    },
    Unreachable {
        reason: String,
    },
}

#[derive(Debug, Clone)]
struct RouteMatch {
    egress_if: String,
    next_hop_ip: Ipv4Addr,
    egress_vlan: Option<u16>,
    src_ip: Ipv4Addr,
    mpls_push_labels: Vec<u32>,
}

#[derive(Debug, Clone)]
enum RouteResolution {
    Forward(RouteMatch),
    Discard,
    Reject,
}

#[derive(Debug, Clone)]
struct RouteMatchV6 {
    egress_if: String,
    next_hop_ip: Ipv6Addr,
    egress_vlan: Option<u16>,
    src_ip: Ipv6Addr,
    mpls_push_labels: Vec<u32>,
}

type CapturedIcmpReply = (DeviceId, u16, u16, Ipv4Addr, u8, IcmpPacket, Option<u8>);

pub(crate) struct HostV6Route {
    pub egress_if: String,
    pub next_hop_ip: Ipv6Addr,
    pub egress_vlan: Option<u16>,
    pub src_ip: Ipv6Addr,
    pub mpls_push_labels: Vec<u32>,
}

#[derive(Debug, Clone)]
enum RouteResolutionV6 {
    Forward(RouteMatchV6),
    Discard,
    Reject,
}

pub struct SimEngine {
    pub mode: SimMode,
    pub tick: u64,
    next_frame_id: u64,
    next_trace_id: u64,
    queue: VecDeque<QueuedDelivery>,
    pending_arp: BTreeMap<(DeviceId, String, Ipv4Addr), Vec<PendingIpPacket>>,
    pending_ndp: BTreeMap<(DeviceId, String, Ipv6Addr), Vec<PendingIpv6Packet>>,
    local_originated_flows: BTreeMap<(DeviceId, Ipv4Addr, Ipv4Addr, u8, u16, u16), usize>,
    /// Tracks PAT source port / ICMP ID mapping per SRX flow session:
    /// `(dev_id, session_id) -> (orig_nat_src_port, translated_nat_src_port)`.
    /// Integrator glue: once `p0-security-nat` adds `SecurityFlowSession.nat_src_port`,
    /// this can be mirrored directly onto `SecurityFlowSession.nat_src_port`.
    session_pat_ports: BTreeMap<(DeviceId, u64), (u16, u16)>,
    screen_window_start: BTreeMap<(DeviceId, String), Instant>,
    screen_window_elapsed: BTreeMap<(DeviceId, String), f32>,
    policer_usage: BTreeMap<(DeviceId, String), (Instant, u64)>,
    esp_seq_counter: u32,
    pub trace_log: Vec<PacketTraceRecord>,
    pub active_animations: Vec<InFlightPacket>,
    captured_icmp_replies: Vec<CapturedIcmpReply>,
    captured_icmpv6_replies: Vec<(DeviceId, Ipv6Addr, u8, IcmpPacket)>,
    captured_http_replies: Vec<(DeviceId, Ipv4Addr, u16)>,
    captured_dhcp_replies: Vec<(DeviceId, Ipv4Addr, DhcpPacket)>,
    captured_dns_replies: Vec<(DeviceId, DnsPacket)>,
    captured_service_replies: Vec<(DeviceId, DeviceId, ServiceProto, bool, String)>,
    captured_ndp_ra: Vec<(DeviceId, Ipv6Cidr, Ipv6Addr)>,
    captured_capwap: Vec<(DeviceId, DeviceId, bool)>,
    captured_eapol: Vec<(DeviceId, bool)>,
}

impl Default for SimEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl SimEngine {
    pub fn new() -> Self {
        Self {
            mode: SimMode::Realtime,
            tick: 0,
            next_frame_id: 1,
            next_trace_id: 1,
            queue: VecDeque::new(),
            pending_arp: BTreeMap::new(),
            pending_ndp: BTreeMap::new(),
            local_originated_flows: BTreeMap::new(),
            session_pat_ports: BTreeMap::new(),
            screen_window_start: BTreeMap::new(),
            screen_window_elapsed: BTreeMap::new(),
            policer_usage: BTreeMap::new(),
            esp_seq_counter: 0,
            trace_log: Vec::new(),
            active_animations: Vec::new(),
            captured_icmp_replies: Vec::new(),
            captured_icmpv6_replies: Vec::new(),
            captured_http_replies: Vec::new(),
            captured_dhcp_replies: Vec::new(),
            captured_dns_replies: Vec::new(),
            captured_service_replies: Vec::new(),
            captured_ndp_ra: Vec::new(),
            captured_capwap: Vec::new(),
            captured_eapol: Vec::new(),
        }
    }

    pub fn clear_traces(&mut self) {
        self.trace_log.clear();
        self.active_animations.clear();
        self.queue.clear();
        self.pending_arp.clear();
        self.pending_ndp.clear();
        self.local_originated_flows.clear();
        self.screen_window_start.clear();
        self.screen_window_elapsed.clear();
        self.policer_usage.clear();
        self.captured_icmp_replies.clear();
        self.captured_icmpv6_replies.clear();
        self.captured_http_replies.clear();
        self.captured_dhcp_replies.clear();
        self.captured_dns_replies.clear();
        self.captured_service_replies.clear();
        self.captured_ndp_ra.clear();
        self.captured_capwap.clear();
        self.captured_eapol.clear();
    }

    /// Advances SRX Screen per-second flood rate windows by `elapsed_secs`,
    /// resetting zone flood counters whenever a 1-second window rolls over.
    pub fn tick_screen_counters(&mut self, topo: &mut Topology, elapsed_secs: f32) {
        if !elapsed_secs.is_finite() || elapsed_secs <= 0.0 {
            return;
        }
        let now = Instant::now();
        for (&dev_id, dev) in topo.devices.iter_mut() {
            if dev.security.zones.is_empty() {
                continue;
            }
            let zone_names: Vec<String> = dev.security.zones.keys().cloned().collect();
            for zname in zone_names {
                let key = (dev_id, zname.clone());
                let acc = self.screen_window_elapsed.entry(key.clone()).or_insert(0.0);
                *acc += elapsed_secs;
                if *acc >= 1.0 {
                    *acc = 0.0;
                    self.screen_window_start.insert(key, now);
                    dev.security.screen_icmp_hits.remove(&zname);
                    dev.security.screen_udp_hits.remove(&zname);
                    dev.security.screen_syn_hits.remove(&zname);
                }
            }
        }
    }

    pub fn has_pending_events(&self) -> bool {
        !self.queue.is_empty()
    }

    pub fn pending_count(&self) -> usize {
        self.queue.len()
    }

    pub fn pending_preview(&self, topo: &Topology) -> Vec<(String, String, String)> {
        self.queue
            .iter()
            .map(|item| {
                let name = topo
                    .devices
                    .get(&item.to_dev)
                    .map(|d| d.name.clone())
                    .unwrap_or_else(|| format!("Dev#{}", item.to_dev.0));
                (name, item.to_if.clone(), item.frame.summary())
            })
            .collect()
    }

    pub fn run_to_completion(&mut self, topo: &mut Topology) {
        self.drain_queue(topo, 256);
    }

    pub fn start_quick_ping_pdu(
        &mut self,
        topo: &mut Topology,
        src_dev: DeviceId,
        dst_dev: DeviceId,
    ) -> Result<String, String> {
        let dst_ip = topo
            .devices
            .get(&dst_dev)
            .and_then(|d| d.primary_l3_ips().into_iter().next().map(|(_, c)| c.addr))
            .ok_or_else(|| "Destination device has no active IPv4 address".to_string())?;
        let pkt = Ipv4Packet::new(
            Ipv4Addr::UNSPECIFIED,
            dst_ip,
            64,
            1,
            L3Payload::Icmp(IcmpPacket::EchoRequest {
                id: 0x4444,
                seq: 0,
            }),
        );
        self.originate_ip_packet(topo, src_dev, pkt)?;
        if self.mode == SimMode::Realtime {
            self.drain_queue(topo, 256);
            Ok(format!("Sent ICMP Ping PDU to {dst_ip} (Realtime)."))
        } else {
            Ok(format!(
                "Queued ICMP Ping PDU to {dst_ip} ({} pending hop event(s)). Click 'Step Hop' or 'Play'.",
                self.queue.len()
            ))
        }
    }

    pub(crate) fn alloc_frame_id(&mut self) -> u64 {
        let id = self.next_frame_id;
        self.next_frame_id += 1;
        id
    }

    pub(crate) fn alloc_trace_id(&mut self) -> u64 {
        let id = self.next_trace_id;
        self.next_trace_id += 1;
        id
    }

    pub(crate) fn push_trace_record(&mut self, rec: PacketTraceRecord) {
        if self.trace_log.len() >= MAX_TRACE_LOG_ENTRIES {
            let overflow = self.trace_log.len() + 1 - MAX_TRACE_LOG_ENTRIES;
            self.trace_log.drain(0..overflow);
        }
        self.trace_log.push(rec);
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn eval_junos_v6_filter_for_host(
        &mut self,
        topo: &mut Topology,
        dev_id: DeviceId,
        filter_name: &str,
        src_ip: Ipv6Addr,
        dst_ip: Ipv6Addr,
        payload: &L3Payload,
        tcp_flags: Option<TcpFlags>,
        pkt_bytes: u64,
    ) -> FirewallEvalResult {
        let dev_and_filter = topo.devices.get(&dev_id).and_then(|d| {
            let flt = d
                .firewall_filters_v6
                .get(filter_name)
                .or_else(|| d.firewall_filters.get(filter_name).filter(|f| f.is_v6))?
                .clone();
            Some((d.clone(), flt))
        });
        let Some((dev_snap, filter)) = dev_and_filter else {
            return FirewallEvalResult {
                action: FirewallActionKind::Accept,
                routing_instance: None,
                policer: None,
                packet_mode: false,
                log: false,
                syslog: false,
                matched_term: None,
            };
        };
        self.eval_firewall_v6(
            topo,
            &dev_snap,
            &filter,
            src_ip,
            dst_ip,
            payload,
            tcp_flags,
            pkt_bytes,
            FirewallPacketMeta {
                dscp: Some(0),
                icmp_code: effective_icmp_code(payload, None),
            },
        )
    }

    pub(crate) fn originate_ipv6_packet_for_host(
        &mut self,
        topo: &mut Topology,
        src_dev: DeviceId,
        pkt: Ipv6Packet,
    ) -> Result<(), String> {
        self.originate_ipv6_packet_in_vrf_with_size(topo, src_dev, None, pkt, None)
    }

    pub(crate) fn resolve_v6_route_for_host_in_vrf(
        dev: &Device,
        vrf: Option<&str>,
        dst_ip: Ipv6Addr,
    ) -> Option<Result<HostV6Route, &'static str>> {
        match resolve_route_v6_in_vrf(dev, vrf, dst_ip) {
            Some(RouteResolutionV6::Forward(r)) => Some(Ok(HostV6Route {
                egress_if: r.egress_if,
                next_hop_ip: r.next_hop_ip,
                egress_vlan: r.egress_vlan,
                src_ip: r.src_ip,
                mpls_push_labels: r.mpls_push_labels,
            })),
            Some(RouteResolutionV6::Discard) => Some(Err("discard")),
            Some(RouteResolutionV6::Reject) => Some(Err("reject")),
            None => None,
        }
    }

    pub fn run_ping(
        &mut self,
        topo: &mut Topology,
        src_dev: DeviceId,
        dst_ip: Ipv4Addr,
        count: u16,
    ) -> PingResult {
        self.run_ping_with_ttl(topo, src_dev, dst_ip, count, 64)
    }

    pub fn run_ping_with_ttl(
        &mut self,
        topo: &mut Topology,
        src_dev: DeviceId,
        dst_ip: Ipv4Addr,
        count: u16,
        ttl: u8,
    ) -> PingResult {
        self.run_ping_in_vrf(topo, src_dev, dst_ip, count, ttl, None)
    }

    pub fn run_ping_in_vrf(
        &mut self,
        topo: &mut Topology,
        src_dev: DeviceId,
        dst_ip: Ipv4Addr,
        count: u16,
        ttl: u8,
        vrf: Option<&str>,
    ) -> PingResult {
        self.run_ping_in_vrf_with_source(topo, src_dev, dst_ip, count, ttl, vrf, None)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn run_ping_in_vrf_with_source(
        &mut self,
        topo: &mut Topology,
        src_dev: DeviceId,
        dst_ip: Ipv4Addr,
        count: u16,
        ttl: u8,
        vrf: Option<&str>,
        source_ip: Option<Ipv4Addr>,
    ) -> PingResult {
        self.run_ping_in_vrf_with_options(topo, src_dev, dst_ip, count, ttl, vrf, source_ip, None)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn run_ping_in_vrf_with_options(
        &mut self,
        topo: &mut Topology,
        src_dev: DeviceId,
        dst_ip: Ipv4Addr,
        count: u16,
        ttl: u8,
        vrf: Option<&str>,
        source_ip: Option<Ipv4Addr>,
        data_bytes: Option<u16>,
    ) -> PingResult {
        let opts = PingOptions {
            count,
            ttl,
            vrf: vrf.map(str::to_string),
            source_ip,
            data_bytes,
            ..PingOptions::default()
        };
        self.run_ping_with_options(topo, src_dev, dst_ip, &opts)
    }

    pub fn run_ping_with_options(
        &mut self,
        topo: &mut Topology,
        src_dev: DeviceId,
        dst_ip: Ipv4Addr,
        opts: &PingOptions,
    ) -> PingResult {
        let vrf = opts.vrf.as_deref();
        if let Some(sip) = opts.source_ip {
            let owns = topo.devices.get(&src_dev).is_some_and(|d| {
                d.l3_ips_in_vrf(vrf).iter().any(|(_, c)| c.addr == sip)
                    || d.vrrp_groups.iter().any(|v| {
                        v.is_master
                            && v.virtual_ip == sip
                            && d.interfaces
                                .get(&v.interface)
                                .is_some_and(|i| i.routing_instance.as_deref() == vrf)
                    })
            });
            if !owns {
                return PingResult {
                    target: dst_ip,
                    sent: 0,
                    received: 0,
                    lines: vec![format!("ping: bind: Can't assign requested address ({sip})")],
                };
            }
        }
        let pkt_src = opts.source_ip.unwrap_or(Ipv4Addr::UNSPECIFIED);
        let payload_size = opts.data_bytes.unwrap_or(56);
        let reply_bytes = payload_size.saturating_add(8);
        let count = opts.count;
        let ttl = opts.ttl.max(1);
        let dscp = opts.tos.map(|t| t >> 2).unwrap_or(0);
        let base_meta = FrameMetaV4 {
            l3_data_bytes: opts.data_bytes,
            df: opts.do_not_fragment,
            dscp,
            ..FrameMetaV4::default()
        };

        if self.mode == SimMode::Simulation {
            let pkt = Ipv4Packet::new(
                pkt_src,
                dst_ip,
                ttl,
                1,
                L3Payload::Icmp(IcmpPacket::EchoRequest { id: 0x1000, seq: 0 }),
            );
            let lines = match self.originate_ip_packet_with_opts(
                topo,
                src_dev,
                vrf,
                pkt,
                base_meta,
                opts.egress_interface.as_deref(),
                opts.bypass_routing,
            ) {
                Ok(()) => vec![
                    format!("PING {dst_ip}: {payload_size} data bytes"),
                    format!(
                        "[Simulation Mode] Queued initial packet to {dst_ip} ({} event(s) pending).",
                        self.queue.len()
                    ),
                    "Click 'Step Hop' or 'Play' in Packet Inspector to trace hop-by-hop.".into(),
                ],
                Err(err) => vec![format!("ping: sendto: {err}")],
            };
            return PingResult {
                target: dst_ip,
                sent: 1,
                received: 0,
                lines,
            };
        }

        let mut lines = vec![format!("PING {dst_ip}: {payload_size} data bytes")];
        let mut received = 0u16;

        for seq in 0..count {
            self.captured_icmp_replies.clear();
            let icmp_id = 0x1000;
            let pkt = Ipv4Packet::new(
                pkt_src,
                dst_ip,
                ttl,
                1,
                L3Payload::Icmp(IcmpPacket::EchoRequest { id: icmp_id, seq }),
            );
            if let Err(err) = self.originate_ip_packet_with_opts(
                topo,
                src_dev,
                vrf,
                pkt,
                base_meta.clone(),
                opts.egress_interface.as_deref(),
                opts.bypass_routing,
            ) {
                lines.push(format!("ping: sendto: {err}"));
                continue;
            }
            self.drain_queue(topo, 256);

            let got_reply = self
                .captured_icmp_replies
                .iter()
                .find(|(d, _, _, _, _, p, _)| {
                    *d == src_dev
                        && matches!(
                            p,
                            IcmpPacket::EchoReply {
                                id,
                                seq: s
                            } if *id == icmp_id && *s == seq
                        )
                })
                .map(|(_, _, _, _, r_ttl, _, _)| *r_ttl);
            if let Some(reply_ttl) = got_reply {
                received += 1;
                lines.push(format!(
                    "{reply_bytes} bytes from {dst_ip}: icmp_seq={seq} ttl={reply_ttl} time=1.2 ms"
                ));
            } else if let Some((_, _, _, responder, _, err_icmp, icmp_code)) =
                self.captured_icmp_replies.iter().find(|(d, _, _, _, _, p, _)| {
                    *d == src_dev
                        && matches!(
                            p,
                            IcmpPacket::DestUnreachable | IcmpPacket::TimeExceeded
                        )
                })
            {
                match err_icmp {
                    IcmpPacket::DestUnreachable if *icmp_code == Some(4) => {
                        lines.push(format!(
                            "From {responder}: Frag needed and DF set (ICMP type 3, code 4)"
                        ));
                    }
                    IcmpPacket::DestUnreachable => {
                        lines.push(format!("From {responder}: Destination Host Unreachable"));
                    }
                    IcmpPacket::TimeExceeded => {
                        lines.push(format!("From {responder}: Time to live exceeded"));
                    }
                    _ => lines.push(format!("Request timeout for icmp_seq {seq}")),
                }
            } else {
                lines.push(format!("Request timeout for icmp_seq {seq}"));
            }
        }

        let loss = if count == 0 {
            0
        } else {
            ((count - received) * 100) / count
        };
        lines.push(format!("--- {dst_ip} ping statistics ---"));
        lines.push(format!(
            "{count} packets transmitted, {received} packets received, {loss}% packet loss"
        ));
        PingResult {
            target: dst_ip,
            sent: count,
            received,
            lines,
        }
    }

    pub fn run_ping_v6(
        &mut self,
        topo: &mut Topology,
        src_dev: DeviceId,
        dst_ip: Ipv6Addr,
        count: u16,
    ) -> PingResultV6 {
        let opts = PingOptionsV6 {
            count: u32::from(count),
            ..PingOptionsV6::default()
        };
        self.run_ping_v6_with_options(topo, src_dev, dst_ip, &opts)
    }

    pub fn run_ping_v6_with_options(
        &mut self,
        topo: &mut Topology,
        src_dev: DeviceId,
        dst_ip: Ipv6Addr,
        opts: &PingOptionsV6,
    ) -> PingResultV6 {
        let vrf = match opts.routing_instance.as_deref() {
            Some("master" | "default" | "inet6.0") => None,
            other => other,
        };
        if let Some(ri) = vrf {
            let has_vrf = topo.devices.get(&src_dev).is_some_and(|d| {
                d.routing_instances.contains_key(ri)
                    || d.interfaces
                        .values()
                        .any(|i| i.routing_instance.as_deref() == Some(ri))
            });
            if !has_vrf {
                return PingResultV6 {
                    target: dst_ip,
                    sent: 0,
                    received: 0,
                    lines: vec![format!("PING: routing-instance '{ri}' not found")],
                };
            }
        }
        if let Some(sip) = opts.source_ip {
            let owns = topo.devices.get(&src_dev).is_some_and(|d| {
                d.l3_ipv6s_in_vrf(vrf).iter().any(|(_, c)| c.addr == sip)
                    || d.interfaces.iter().any(|(ifn, iface)| {
                        iface.routing_instance.as_deref() == vrf
                            && crate::protocols::ospf::effective_link_local_ipv6(d, ifn)
                                == Some(sip)
                    })
            });
            if !owns {
                return PingResultV6 {
                    target: dst_ip,
                    sent: 0,
                    received: 0,
                    lines: vec![format!("PING: bind: Can't assign requested address ({sip})")],
                };
            }
        }
        let pkt_src = opts.source_ip.unwrap_or(Ipv6Addr::UNSPECIFIED);
        let payload_size = opts.payload_size.unwrap_or(32);
        let reply_bytes = opts.payload_size.map(|s| s.saturating_add(8)).unwrap_or(64);
        let count = opts.count.min(u32::from(u16::MAX)) as u16;
        let hop_limit = opts.ttl.unwrap_or(64).max(1);
        let dscp = opts.tos.map(|t| t >> 2).unwrap_or(0);

        if self.mode == SimMode::Simulation {
            let pkt = Ipv6Packet::new(
                pkt_src,
                dst_ip,
                hop_limit,
                58,
                L3Payload::Icmp(IcmpPacket::EchoRequest { id: 0x1600, seq: 0 }),
            );
            let lines = match self.originate_ipv6_packet_with_opts(
                topo,
                src_dev,
                vrf,
                pkt,
                opts.payload_size,
                opts.do_not_fragment,
                dscp,
                opts.egress_interface.as_deref(),
                opts.bypass_routing,
            ) {
                Ok(()) => vec![
                    format!("Pinging {dst_ip} with {payload_size} bytes of data:"),
                    format!(
                        "[Simulation Mode] Queued IPv6 Echo Request to {dst_ip} ({} event(s) pending).",
                        self.queue.len()
                    ),
                    "Click 'Step Hop' or 'Play' in Packet Inspector to trace hop-by-hop.".into(),
                ],
                Err(err) => vec![format!("PING: transmit failed: {err}")],
            };
            return PingResultV6 {
                target: dst_ip,
                sent: 1,
                received: 0,
                lines,
            };
        }

        let mut lines = vec![format!("Pinging {dst_ip} with {payload_size} bytes of data:")];
        let mut received = 0u16;

        for seq in 0..count {
            self.captured_icmpv6_replies.clear();
            let icmp_id = 0x1600;
            let pkt = Ipv6Packet::new(
                pkt_src,
                dst_ip,
                hop_limit,
                58,
                L3Payload::Icmp(IcmpPacket::EchoRequest { id: icmp_id, seq }),
            );
            if let Err(err) = self.originate_ipv6_packet_with_opts(
                topo,
                src_dev,
                vrf,
                pkt,
                opts.payload_size,
                opts.do_not_fragment,
                dscp,
                opts.egress_interface.as_deref(),
                opts.bypass_routing,
            ) {
                lines.push(format!("PING: transmit failed: {err}"));
                continue;
            }
            self.drain_queue(topo, 256);

            let got_reply = self
                .captured_icmpv6_replies
                .iter()
                .find(|(d, _, _, p)| {
                    *d == src_dev
                        && matches!(p, IcmpPacket::EchoReply { id, seq: s } if *id == icmp_id && *s == seq)
                })
                .map(|(_, _, hlim, _)| *hlim);
            if let Some(reply_hlim) = got_reply {
                received += 1;
                lines.push(format!(
                    "{reply_bytes} bytes from {dst_ip}: icmp_seq={seq} hlim={reply_hlim} time=1.2 ms"
                ));
            } else if let Some((_, responder, _, err_icmp)) =
                self.captured_icmpv6_replies.iter().find(|(d, _, _, p)| {
                    *d == src_dev
                        && matches!(
                            p,
                            IcmpPacket::PacketTooBig { .. }
                                | IcmpPacket::DestUnreachable
                                | IcmpPacket::TimeExceeded
                        )
                })
            {
                match err_icmp {
                    IcmpPacket::PacketTooBig { mtu } => {
                        lines.push(format!(
                            "From {responder}: Packet too big (ICMPv6 type 2, code 0, MTU={mtu})"
                        ));
                    }
                    IcmpPacket::DestUnreachable => {
                        lines.push(format!("From {responder}: Destination Unreachable"));
                    }
                    IcmpPacket::TimeExceeded => {
                        lines.push(format!("From {responder}: Time exceeded: Hop limit"));
                    }
                    _ => lines.push("Request timed out.".into()),
                }
            } else {
                lines.push("Request timed out.".into());
            }
        }

        let loss = if count == 0 {
            0
        } else {
            ((count - received) * 100) / count
        };
        lines.push(format!("Ping statistics for {dst_ip}:"));
        lines.push(format!(
            "    Packets: Sent = {count}, Received = {received}, Lost = {} ({loss}% loss)",
            count - received
        ));
        PingResultV6 {
            target: dst_ip,
            sent: count,
            received,
            lines,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn run_ping_v6_with_all_options(
        &mut self,
        topo: &mut Topology,
        src_dev: DeviceId,
        dst_ip: Ipv6Addr,
        count: u16,
        hop_limit: u8,
        source_ip: Option<Ipv6Addr>,
        data_bytes: Option<u16>,
    ) -> PingResultV6 {
        self.run_ping_v6_in_vrf_with_all_options(
            topo, src_dev, dst_ip, count, hop_limit, None, source_ip, data_bytes,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn run_ping_v6_in_vrf_with_all_options(
        &mut self,
        topo: &mut Topology,
        src_dev: DeviceId,
        dst_ip: Ipv6Addr,
        count: u16,
        hop_limit: u8,
        vrf: Option<&str>,
        source_ip: Option<Ipv6Addr>,
        data_bytes: Option<u16>,
    ) -> PingResultV6 {
        let opts = PingOptionsV6 {
            count: u32::from(count),
            ttl: Some(hop_limit),
            source_ip,
            routing_instance: vrf.map(str::to_string),
            payload_size: data_bytes,
            ..PingOptionsV6::default()
        };
        self.run_ping_v6_with_options(topo, src_dev, dst_ip, &opts)
    }

    pub fn run_traceroute_v6(
        &mut self,
        topo: &mut Topology,
        src_dev: DeviceId,
        dst_ip: Ipv6Addr,
        max_hops: u8,
    ) -> TracerouteResultV6 {
        self.run_traceroute_v6_with_options(
            topo, src_dev, dst_ip, max_hops, None, None, None, None, false,
        )
    }

    pub fn run_traceroute_v6_with_source(
        &mut self,
        topo: &mut Topology,
        src_dev: DeviceId,
        dst_ip: Ipv6Addr,
        max_hops: u8,
        source_ip: Option<Ipv6Addr>,
    ) -> TracerouteResultV6 {
        self.run_traceroute_v6_with_options(
            topo, src_dev, dst_ip, max_hops, source_ip, None, None, None, false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn run_traceroute_v6_with_options(
        &mut self,
        topo: &mut Topology,
        src_dev: DeviceId,
        dst_ip: Ipv6Addr,
        max_hops: u8,
        source_ip: Option<Ipv6Addr>,
        routing_instance: Option<&str>,
        tos: Option<u8>,
        egress_interface: Option<&str>,
        bypass_routing: bool,
    ) -> TracerouteResultV6 {
        let vrf = match routing_instance {
            Some("master" | "default" | "inet6.0") => None,
            other => other,
        };
        if let Some(sip) = source_ip {
            let owns = topo.devices.get(&src_dev).is_some_and(|d| {
                d.l3_ipv6s_in_vrf(vrf).iter().any(|(_, c)| c.addr == sip)
                    || d.interfaces.iter().any(|(ifn, iface)| {
                        iface.routing_instance.as_deref() == vrf
                            && crate::protocols::ospf::effective_link_local_ipv6(d, ifn)
                                == Some(sip)
                    })
            });
            if !owns {
                return TracerouteResultV6 {
                    target: dst_ip,
                    hops: Vec::new(),
                    reached: false,
                };
            }
        }
        let pkt_src = source_ip.unwrap_or(Ipv6Addr::UNSPECIFIED);
        let dscp = tos.map(|t| t >> 2).unwrap_or(0);
        if self.mode == SimMode::Simulation {
            let pkt = Ipv6Packet::new(
                pkt_src,
                dst_ip,
                1,
                58,
                L3Payload::Icmp(IcmpPacket::EchoRequest { id: 0x2600, seq: 1 }),
            );
            let _ = self.originate_ipv6_packet_with_opts(
                topo,
                src_dev,
                vrf,
                pkt,
                None,
                false,
                dscp,
                egress_interface,
                bypass_routing,
            );
            return TracerouteResultV6 {
                target: dst_ip,
                hops: Vec::new(),
                reached: false,
            };
        }

        let mut hops = Vec::new();
        let mut reached = false;

        for ttl in 1..=max_hops {
            self.captured_icmpv6_replies.clear();
            let pkt = Ipv6Packet::new(
                pkt_src,
                dst_ip,
                ttl,
                58,
                L3Payload::Icmp(IcmpPacket::EchoRequest {
                    id: 0x2600,
                    seq: ttl as u16,
                }),
            );
            if self
                .originate_ipv6_packet_with_opts(
                    topo,
                    src_dev,
                    vrf,
                    pkt,
                    None,
                    false,
                    dscp,
                    egress_interface,
                    bypass_routing,
                )
                .is_err()
            {
                hops.push(TracerouteHopV6 {
                    ttl,
                    responder: None,
                    rtt_ms: 0.0,
                });
                break;
            }
            self.drain_queue(topo, 256);
            if let Some((_, responder, _, icmp)) = self
                .captured_icmpv6_replies
                .iter()
                .find(|(d, _, _, _)| *d == src_dev)
            {
                let rtt_ms = 1.0 + (ttl as f32) * 0.6;
                hops.push(TracerouteHopV6 {
                    ttl,
                    responder: Some(*responder),
                    rtt_ms,
                });
                if matches!(icmp, IcmpPacket::EchoReply { .. }) {
                    reached = true;
                    break;
                }
                if matches!(
                    icmp,
                    IcmpPacket::DestUnreachable | IcmpPacket::PacketTooBig { .. }
                ) {
                    break;
                }
            } else {
                hops.push(TracerouteHopV6 {
                    ttl,
                    responder: None,
                    rtt_ms: 0.0,
                });
            }
        }
        TracerouteResultV6 {
            target: dst_ip,
            hops,
            reached,
        }
    }

    pub fn run_traceroute(
        &mut self,
        topo: &mut Topology,
        src_dev: DeviceId,
        dst_ip: Ipv4Addr,
        max_hops: u8,
    ) -> TracerouteResult {
        self.run_traceroute_with_source(topo, src_dev, dst_ip, max_hops, None)
    }

    pub fn run_traceroute_with_source(
        &mut self,
        topo: &mut Topology,
        src_dev: DeviceId,
        dst_ip: Ipv4Addr,
        max_hops: u8,
        source_ip: Option<Ipv4Addr>,
    ) -> TracerouteResult {
        self.run_traceroute_in_vrf_with_source(topo, src_dev, dst_ip, max_hops, None, source_ip)
    }

    pub fn run_traceroute_in_vrf_with_source(
        &mut self,
        topo: &mut Topology,
        src_dev: DeviceId,
        dst_ip: Ipv4Addr,
        max_hops: u8,
        vrf: Option<&str>,
        source_ip: Option<Ipv4Addr>,
    ) -> TracerouteResult {
        self.run_traceroute_in_vrf_with_options(
            topo, src_dev, dst_ip, max_hops, vrf, source_ip, None, None, false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn run_traceroute_in_vrf_with_tos(
        &mut self,
        topo: &mut Topology,
        src_dev: DeviceId,
        dst_ip: Ipv4Addr,
        max_hops: u8,
        vrf: Option<&str>,
        source_ip: Option<Ipv4Addr>,
        tos: Option<u8>,
    ) -> TracerouteResult {
        self.run_traceroute_in_vrf_with_options(
            topo, src_dev, dst_ip, max_hops, vrf, source_ip, tos, None, false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn run_traceroute_in_vrf_with_options(
        &mut self,
        topo: &mut Topology,
        src_dev: DeviceId,
        dst_ip: Ipv4Addr,
        max_hops: u8,
        vrf: Option<&str>,
        source_ip: Option<Ipv4Addr>,
        tos: Option<u8>,
        egress_interface: Option<&str>,
        bypass_routing: bool,
    ) -> TracerouteResult {
        let pkt_src = source_ip.unwrap_or(Ipv4Addr::UNSPECIFIED);
        let base_meta = FrameMetaV4 {
            dscp: tos.map(|t| t >> 2).unwrap_or(0),
            ..FrameMetaV4::default()
        };
        if self.mode == SimMode::Simulation {
            let pkt = Ipv4Packet::new(
                pkt_src,
                dst_ip,
                1,
                1,
                L3Payload::Icmp(IcmpPacket::EchoRequest { id: 0x2000, seq: 1 }),
            );
            let _ = self.originate_ip_packet_with_opts(
                topo,
                src_dev,
                vrf,
                pkt,
                base_meta,
                egress_interface,
                bypass_routing,
            );
            return TracerouteResult {
                target: dst_ip,
                hops: Vec::new(),
                reached: false,
            };
        }

        let mut hops = Vec::new();
        let mut reached = false;

        for ttl in 1..=max_hops {
            self.captured_icmp_replies.clear();
            let pkt = Ipv4Packet::new(
                pkt_src,
                dst_ip,
                ttl,
                1,
                L3Payload::Icmp(IcmpPacket::EchoRequest {
                    id: 0x2000,
                    seq: ttl as u16,
                }),
            );
            if self
                .originate_ip_packet_with_opts(
                    topo,
                    src_dev,
                    vrf,
                    pkt,
                    base_meta.clone(),
                    egress_interface,
                    bypass_routing,
                )
                .is_err()
            {
                hops.push(TracerouteHop {
                    ttl,
                    responder: None,
                    rtt_ms: 0.0,
                });
                break;
            }
            self.drain_queue(topo, 256);

            if let Some((_, _, _, responder, _, icmp, _)) = self
                .captured_icmp_replies
                .iter()
                .find(|(d, _, _, _, _, _, _)| *d == src_dev)
            {
                let rtt_ms = 1.0 + (ttl as f32) * 0.6;
                hops.push(TracerouteHop {
                    ttl,
                    responder: Some(*responder),
                    rtt_ms,
                });
                if matches!(icmp, IcmpPacket::EchoReply { .. }) {
                    reached = true;
                    break;
                }
                if matches!(icmp, IcmpPacket::DestUnreachable) {
                    break;
                }
            } else {
                hops.push(TracerouteHop {
                    ttl,
                    responder: None,
                    rtt_ms: 0.0,
                });
            }
        }

        TracerouteResult {
            target: dst_ip,
            hops,
            reached,
        }
    }

    pub fn probe_http(
        &mut self,
        topo: &mut Topology,
        src_dev: DeviceId,
        dst_ip: Ipv4Addr,
        port: u16,
        path: &str,
    ) -> HttpProbeResult {
        self.captured_http_replies.clear();

        let pkt = Ipv4Packet::new(
            Ipv4Addr::UNSPECIFIED,
            dst_ip,
            64,
            6,
            L3Payload::HttpProbe {
                src_port: 54321,
                dst_port: port,
                is_reply: false,
                path: path.to_string(),
                status_code: 0,
            },
        );

        if let Err(reason) = self.originate_ip_packet(topo, src_dev, pkt) {
            return HttpProbeResult::Unreachable { reason };
        }
        if self.mode == SimMode::Simulation {
            return HttpProbeResult::Unreachable {
                reason: format!(
                    "[Simulation Mode] Queued HTTP GET http://{dst_ip}:{port}{path} — click 'Step Hop' or 'Play' in Packet Inspector to trace, or switch back to Realtime mode."
                ),
            };
        }
        self.drain_queue(topo, 256);

        if let Some((_, responder_ip, status)) = self
            .captured_http_replies
            .iter()
            .find(|(d, _, _)| *d == src_dev)
            .copied()
        {
            let find_http_dev = |ip: Ipv4Addr| {
                topo.devices.values().find(|d| {
                    (d.kind.is_ac() || d.host.as_ref().is_some_and(|h| h.services.http_enabled))
                        && d.primary_l3_ips().iter().any(|(_, cidr)| cidr.addr == ip)
                })
            };
            let src_ips: Vec<Ipv4Addr> = topo
                .devices
                .get(&src_dev)
                .map(|d| d.primary_l3_ips().into_iter().map(|(_, c)| c.addr).collect())
                .unwrap_or_default();
            let nat_translated_ip = topo
                .devices
                .values()
                .find_map(|d| {
                    // 1. Prefer exact client-IP match in protocol-scoped / legacy DNAT reverse tables
                    d.security
                        .dnat_reverse_proto
                        .iter()
                        .find_map(|((p, inside_ip, _, client_ip), (vip_ip, vip_port))| {
                            if *p == 6
                                && *vip_ip == responder_ip
                                && (*vip_port == 0 || *vip_port == port)
                                && src_ips.contains(client_ip)
                            {
                                Some(*inside_ip)
                            } else {
                                None
                            }
                        })
                        .or_else(|| {
                            d.security.dnat_reverse.iter().find_map(
                                |((inside_ip, _, client_ip), (vip_ip, vip_port))| {
                                    if *vip_ip == responder_ip
                                        && (*vip_port == 0 || *vip_port == port)
                                        && src_ips.contains(client_ip)
                                    {
                                        Some(*inside_ip)
                                    } else {
                                        None
                                    }
                                },
                            )
                        })
                        // 2. Also check flow sessions (handles simultaneous SNAT + DNAT for this client)
                        .or_else(|| {
                            d.security.flow_sessions.iter().rev().find_map(|s| {
                                if !s.is_ipv6
                                    && s.protocol == 6
                                    && src_ips.contains(&s.src_ip)
                                    && s.dst_ip == responder_ip
                                    && s.dst_port == port
                                {
                                    s.nat_dst_ip
                                } else {
                                    None
                                }
                            })
                        })
                })
                .or_else(|| {
                    // 3. Fallback when SNAT rewrote client IP on an upstream box
                    topo.devices.values().find_map(|d| {
                        d.security
                            .dnat_reverse_proto
                            .iter()
                            .find_map(|((p, inside_ip, _, _), (vip_ip, vip_port))| {
                                if *p == 6
                                    && *vip_ip == responder_ip
                                    && (*vip_port == 0 || *vip_port == port)
                                {
                                    Some(*inside_ip)
                                } else {
                                    None
                                }
                            })
                            .or_else(|| {
                                d.security.dnat_reverse.iter().find_map(
                                    |((inside_ip, _, _), (vip_ip, vip_port))| {
                                        if *vip_ip == responder_ip
                                            && (*vip_port == 0 || *vip_port == port)
                                        {
                                            Some(*inside_ip)
                                        } else {
                                            None
                                        }
                                    },
                                )
                            })
                    })
                })
                .or_else(|| {
                    topo.devices.values().find_map(|d| {
                        d.nat_rules.iter().find_map(|r| match r.kind {
                            NatKind::Destination
                                if r.dst_match.is_some_and(|dm| dm.contains(responder_ip))
                                    && r.dst_port.is_none_or(|dp| dp == port) =>
                            {
                                Some(r.translated_ip)
                            }
                            NatKind::StaticOneToOne => static_nat_ext_to_inside(r, responder_ip),
                            _ => None,
                        })
                    })
                });
            if let Some(target_dev) = find_http_dev(responder_ip)
                .or_else(|| nat_translated_ip.and_then(find_http_dev))
            {
                return HttpProbeResult::Reachable {
                    ac_device_id: target_dev.id,
                    ac_name: target_dev.name.clone(),
                    status_code: status,
                    rtt_ms: 1.4,
                };
            }
            return HttpProbeResult::Unreachable {
                reason: format!("Host {dst_ip} responded HTTP {status}, but web service is disabled"),
            };
        }

        HttpProbeResult::Unreachable {
            reason: format!("Connection timed out to http://{dst_ip}:{port}{path}"),
        }
    }

    pub fn run_dhcp_renew(
        &mut self,
        topo: &mut Topology,
        client_dev: DeviceId,
    ) -> Result<Ipv4Cidr, String> {
        let (if_name, client_mac) = topo
            .devices
            .get(&client_dev)
            .and_then(select_pc_client_interface)
            .ok_or_else(|| "eth0 and wlan0 links are down".to_string())?;

        self.captured_dhcp_replies.clear();

        let discover = EthernetFrame::new(
            self.alloc_frame_id(),
            client_mac,
            MacAddr::BROADCAST,
            None,
            ETHERTYPE_IPV4,
            L2Payload::Ipv4(Ipv4Packet::new(
                Ipv4Addr::UNSPECIFIED,
                Ipv4Addr::BROADCAST,
                64,
                17,
                L3Payload::Dhcp(DhcpPacket {
                    op: DhcpOp::Discover,
                    client_mac,
                    offered_ip: None,
                    prefix_len: 24,
                    gateway: None,
                    dns: None,
                    server_ip: None,
                }),
            )),
        );
        self.enqueue_egress(topo, client_dev, if_name, discover);
        if self.mode == SimMode::Simulation {
            return Err(
                "[Simulation Mode] Queued DHCP Discover — click 'Step Hop' or 'Play' in Packet Inspector to trace, or switch back to Realtime mode."
                    .into(),
            );
        }
        self.drain_queue(topo, 256);

        let offer = self
            .captured_dhcp_replies
            .iter()
            .find(|(d, _, p)| *d == client_dev && p.op == DhcpOp::Offer)
            .map(|(_, srv_ip, p)| (*srv_ip, p.clone()));

        let Some((srv_ip, offer_pkt)) = offer else {
            return Err("Unable to contact your DHCP server. Request has timed out.".into());
        };
        let offered_ip = offer_pkt
            .offered_ip
            .ok_or_else(|| "DHCP Offer missing IP".to_string())?;

        // Send DHCP Request -> verify DhcpOp::Ack before committing lease
        self.captured_dhcp_replies.clear();
        let req = EthernetFrame::new(
            self.alloc_frame_id(),
            client_mac,
            MacAddr::BROADCAST,
            None,
            ETHERTYPE_IPV4,
            L2Payload::Ipv4(Ipv4Packet::new(
                Ipv4Addr::UNSPECIFIED,
                Ipv4Addr::BROADCAST,
                64,
                17,
                L3Payload::Dhcp(DhcpPacket {
                    op: DhcpOp::Request,
                    client_mac,
                    offered_ip: Some(offered_ip),
                    prefix_len: offer_pkt.prefix_len,
                    gateway: offer_pkt.gateway,
                    dns: offer_pkt.dns,
                    server_ip: Some(srv_ip),
                }),
            )),
        );
        self.enqueue_egress(topo, client_dev, if_name, req);
        self.drain_queue(topo, 256);

        let ack = self
            .captured_dhcp_replies
            .iter()
            .find(|(d, _, p)| *d == client_dev && p.op == DhcpOp::Ack)
            .map(|(_, ack_srv, p)| (*ack_srv, p.clone()));
        let Some((ack_srv, ack_pkt)) = ack else {
            return Err("DHCP Request failed: no DHCP ACK received from server.".into());
        };
        let assigned_ip = ack_pkt.offered_ip.unwrap_or(offered_ip);
        let assigned_plen = if ack_pkt.prefix_len > 0 {
            ack_pkt.prefix_len
        } else {
            offer_pkt.prefix_len
        };
        let cidr = Ipv4Cidr::new(assigned_ip, assigned_plen)?;
        if let Some(dev) = topo.devices.get_mut(&client_dev) {
            if let Some(h) = &mut dev.host {
                if if_name == "wlan0" {
                    h.wlan_ip = Some(cidr);
                } else {
                    h.eth0_ip = Some(cidr);
                }
                let gw = ack_pkt.gateway.or(offer_pkt.gateway);
                if gw.is_some() {
                    h.gateway = gw;
                }
                let dns = ack_pkt.dns.or(offer_pkt.dns);
                if dns.is_some() {
                    h.dns = dns;
                }
                h.dhcp_server_ip = Some(ack_srv);
            }
            HostState::apply_to_device_interfaces(dev);
        }
        Ok(cidr)
    }

    pub fn run_dhcp_release(&mut self, topo: &mut Topology, client_dev: DeviceId) -> String {
        let Some((if_name, client_mac, srv_ip)) = topo.devices.get(&client_dev).and_then(|d| {
            let (ifn, mac) = select_pc_client_interface(d).or_else(|| {
                let use_wlan = d
                    .host
                    .as_ref()
                    .is_some_and(|h| h.wlan_ip.is_some() && h.eth0_ip.is_none());
                if use_wlan {
                    d.interfaces.get("wlan0").map(|i| ("wlan0", i.mac))
                } else {
                    d.interfaces.get("eth0").map(|i| ("eth0", i.mac))
                }
            })?;
            let srv = d.host.as_ref().and_then(|h| h.dhcp_server_ip);
            Some((ifn, mac, srv))
        }) else {
            return "No active eth0 or wlan0 adapter found.".into();
        };

        if let Some(server_ip) = srv_ip {
            let pkt = Ipv4Packet::new(
                Ipv4Addr::UNSPECIFIED,
                server_ip,
                64,
                17,
                L3Payload::Dhcp(DhcpPacket {
                    op: DhcpOp::Release,
                    client_mac,
                    offered_ip: None,
                    prefix_len: 24,
                    gateway: None,
                    dns: None,
                    server_ip: Some(server_ip),
                }),
            );
            let _ = self.originate_ip_packet(topo, client_dev, pkt);
            if self.mode == SimMode::Realtime {
                self.drain_queue(topo, 128);
            }
        }

        if let Some(dev) = topo.devices.get_mut(&client_dev) {
            if let Some(h) = &mut dev.host {
                if if_name == "wlan0" {
                    h.wlan_ip = None;
                } else {
                    h.eth0_ip = None;
                }
                h.gateway = None;
                h.dhcp_server_ip = None;
            }
            HostState::apply_to_device_interfaces(dev);
        }
        format!("Windows IP Configuration\n\nIPv4 address released for interface {if_name}.")
    }

    pub fn run_dns_query(
        &mut self,
        topo: &mut Topology,
        src_dev: DeviceId,
        dns_ip: Ipv4Addr,
        hostname: &str,
    ) -> Result<(Option<Ipv4Addr>, Option<Ipv6Addr>), String> {
        self.captured_dns_replies.clear();

        let pkt = Ipv4Packet::new(
            Ipv4Addr::UNSPECIFIED,
            dns_ip,
            64,
            17,
            L3Payload::Dns(DnsPacket {
                op: DnsOp::Query,
                hostname: hostname.to_string(),
                ipv4: None,
                ipv6: None,
            }),
        );
        self.originate_ip_packet(topo, src_dev, pkt)?;
        if self.mode == SimMode::Simulation {
            return Err(format!(
                "[Simulation Mode] Queued DNS Query for '{hostname}' to {dns_ip} — click 'Step Hop' or 'Play' in Packet Inspector to trace, or switch back to Realtime mode."
            ));
        }
        self.drain_queue(topo, 256);

        if let Some((_, reply)) = self
            .captured_dns_replies
            .iter()
            .find(|(d, _)| *d == src_dev)
            .cloned()
        {
            return Ok((reply.ipv4, reply.ipv6));
        }
        Err(format!("DNS request to {dns_ip} timed out"))
    }

    pub fn run_dns_register(
        &mut self,
        topo: &mut Topology,
        src_dev: DeviceId,
        dns_ip: Ipv4Addr,
        hostname: &str,
        ipv4: Option<Ipv4Addr>,
        ipv6: Option<Ipv6Addr>,
    ) -> Result<String, String> {
        let pkt = Ipv4Packet::new(
            Ipv4Addr::UNSPECIFIED,
            dns_ip,
            64,
            17,
            L3Payload::Dns(DnsPacket {
                op: DnsOp::Register,
                hostname: hostname.to_string(),
                ipv4,
                ipv6,
            }),
        );
        self.originate_ip_packet(topo, src_dev, pkt)?;
        if self.mode == SimMode::Realtime {
            self.drain_queue(topo, 256);
        }
        Ok(format!("Registered {hostname} with DNS {dns_ip}"))
    }

    pub fn probe_service(
        &mut self,
        topo: &mut Topology,
        src_dev: DeviceId,
        dst_ip: Ipv4Addr,
        proto: ServiceProto,
        dst_port: u16,
        detail: &str,
    ) -> Result<(DeviceId, String), String> {
        self.probe_service_with_options(topo, src_dev, dst_ip, proto, dst_port, detail, None, None)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn probe_service_with_options(
        &mut self,
        topo: &mut Topology,
        src_dev: DeviceId,
        dst_ip: Ipv4Addr,
        proto: ServiceProto,
        dst_port: u16,
        detail: &str,
        source_ip: Option<Ipv4Addr>,
        routing_instance: Option<&str>,
    ) -> Result<(DeviceId, String), String> {
        let vrf = match routing_instance {
            Some("master" | "default" | "inet.0") => None,
            other => other,
        };
        if let Some(ri) = vrf {
            let has_vrf = topo.devices.get(&src_dev).is_some_and(|d| {
                d.routing_instances.contains_key(ri)
                    || d.interfaces
                        .values()
                        .any(|i| i.routing_instance.as_deref() == Some(ri))
            });
            if !has_vrf {
                return Err(format!("routing-instance '{ri}' not found"));
            }
        }
        if let Some(sip) = source_ip {
            let owns = topo.devices.get(&src_dev).is_some_and(|d| {
                d.l3_ips_in_vrf(vrf).iter().any(|(_, c)| c.addr == sip)
                    || d.vrrp_groups.iter().any(|v| {
                        v.is_master
                            && v.virtual_ip == sip
                            && d.interfaces
                                .get(&v.interface)
                                .is_some_and(|i| i.routing_instance.as_deref() == vrf)
                    })
            });
            if !owns {
                return Err(format!("bind: Can't assign requested address ({sip})"));
            }
        }

        self.captured_service_replies.clear();

        let ip_proto = if proto.is_udp() { 17 } else { 6 };
        let pkt = Ipv4Packet::new(
            source_ip.unwrap_or(Ipv4Addr::UNSPECIFIED),
            dst_ip,
            64,
            ip_proto,
            L3Payload::ServiceProbe {
                proto,
                src_port: 51000,
                dst_port,
                is_reply: false,
                detail: detail.to_string(),
                ok: false,
            },
        );
        self.originate_ip_packet_in_vrf(topo, src_dev, vrf, pkt)?;
        if self.mode == SimMode::Simulation {
            return Err(format!(
                "[Simulation Mode] Queued {} probe to {dst_ip}:{dst_port} — click 'Step Hop' or 'Play' in Packet Inspector to trace, or switch back to Realtime mode.",
                proto.label()
            ));
        }
        self.drain_queue(topo, 256);

        if let Some((_, responder_id, _, ok, msg)) = self
            .captured_service_replies
            .iter()
            .find(|(d, _, p, _, _)| *d == src_dev && *p == proto)
            .cloned()
        {
            if ok {
                return Ok((responder_id, msg));
            }
            return Err(msg);
        }
        Err(format!(
            "Connection timed out to {dst_ip}:{dst_port} ({})",
            proto.label()
        ))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn probe_service_v6_with_options(
        &mut self,
        topo: &mut Topology,
        src_dev: DeviceId,
        dst_ip: Ipv6Addr,
        proto: ServiceProto,
        dst_port: u16,
        detail: &str,
        source_ip: Option<Ipv6Addr>,
        routing_instance: Option<&str>,
    ) -> Result<(DeviceId, String), String> {
        let vrf = match routing_instance {
            Some("master" | "default" | "inet6.0") => None,
            other => other,
        };
        if let Some(ri) = vrf {
            let has_vrf = topo.devices.get(&src_dev).is_some_and(|d| {
                d.routing_instances.contains_key(ri)
                    || d.interfaces
                        .values()
                        .any(|i| i.routing_instance.as_deref() == Some(ri))
            });
            if !has_vrf {
                return Err(format!("routing-instance '{ri}' not found"));
            }
        }
        if let Some(sip) = source_ip {
            let owns = topo.devices.get(&src_dev).is_some_and(|d| {
                d.l3_ipv6s_in_vrf(vrf).iter().any(|(_, c)| c.addr == sip)
                    || d.interfaces.iter().any(|(ifn, iface)| {
                        iface.routing_instance.as_deref() == vrf
                            && crate::protocols::ospf::effective_link_local_ipv6(d, ifn)
                                == Some(sip)
                    })
            });
            if !owns {
                return Err(format!("bind: Can't assign requested address ({sip})"));
            }
        }

        self.captured_service_replies.clear();

        let next_hdr = if proto.is_udp() { 17 } else { 6 };
        let pkt = Ipv6Packet::new(
            source_ip.unwrap_or(Ipv6Addr::UNSPECIFIED),
            dst_ip,
            64,
            next_hdr,
            L3Payload::ServiceProbe {
                proto,
                src_port: 51000,
                dst_port,
                is_reply: false,
                detail: detail.to_string(),
                ok: false,
            },
        );
        self.originate_ipv6_packet_with_opts(
            topo, src_dev, vrf, pkt, None, false, 0, None, false,
        )?;
        if self.mode == SimMode::Simulation {
            return Err(format!(
                "[Simulation Mode] Queued IPv6 {} probe to [{dst_ip}]:{dst_port} — click 'Step Hop' or 'Play' in Packet Inspector to trace, or switch back to Realtime mode.",
                proto.label()
            ));
        }
        self.drain_queue(topo, 256);

        if let Some((_, responder_id, _, ok, msg)) = self
            .captured_service_replies
            .iter()
            .find(|(d, _, p, _, _)| *d == src_dev && *p == proto)
            .cloned()
        {
            if ok {
                return Ok((responder_id, msg));
            }
            return Err(msg);
        }
        Err(format!(
            "Connection timed out to [{dst_ip}]:{dst_port} ({})",
            proto.label()
        ))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn send_custom_pdu(
        &mut self,
        topo: &mut Topology,
        src_dev: DeviceId,
        proto_name: &str,
        dst_ip: Ipv4Addr,
        src_port: u16,
        dst_port: u16,
        ttl: u8,
        count: u16,
    ) -> Result<String, String> {
        let mut sent = 0u16;
        for seq in 0..count.clamp(1, 20) {
            match proto_name {
                "ARP" => {
                    let (ifn, sender_ip, mac, egress_vlan) = {
                        let dev = topo
                            .devices
                            .get(&src_dev)
                            .ok_or_else(|| "Source device not found".to_string())?;
                        let is_arp_capable = |name: &str| {
                            !name.starts_with("lo0") && !name.starts_with("st0.")
                        };
                        let chosen = dev
                            .primary_l3_ips()
                            .into_iter()
                            .find(|(n, c)| is_arp_capable(n) && c.contains(dst_ip))
                            .map(|(n, c)| (n, c.addr))
                            .or_else(|| match resolve_route(dev, None, dst_ip) {
                                Some(RouteResolution::Forward(r))
                                    if is_arp_capable(&r.egress_if) =>
                                {
                                    Some((r.egress_if, r.src_ip))
                                }
                                _ => None,
                            })
                            .or_else(|| {
                                dev.primary_l3_ips()
                                    .into_iter()
                                    .find(|(n, _)| is_arp_capable(n))
                                    .map(|(n, c)| (n, c.addr))
                            })
                            .ok_or_else(|| {
                                "Source has no active ARP-capable IPv4 interface".to_string()
                            })?;
                        let iface = dev
                            .interfaces
                            .get(&chosen.0)
                            .ok_or_else(|| format!("Interface {} not found", chosen.0))?;
                        (chosen.0, chosen.1, iface.mac, iface_egress_vlan(dev, iface))
                    };
                    if is_svi_if(&ifn) {
                        let vid = egress_vlan.unwrap_or(1);
                        let frame = EthernetFrame::new(
                            self.alloc_frame_id(),
                            mac,
                            MacAddr::BROADCAST,
                            None,
                            ETHERTYPE_ARP,
                            L2Payload::Arp(ArpPacket {
                                op: ArpOp::Request,
                                sender_mac: mac,
                                sender_ip,
                                target_mac: MacAddr::ZERO,
                                target_ip: dst_ip,
                            }),
                        );
                        let mut decs = Vec::new();
                        let mut outs = Vec::new();
                        self.svi_switch_egress(topo, src_dev, vid, frame, &mut decs, &mut outs);
                        if outs.is_empty() {
                            return Err(format!(
                                "No active switch ports in VLAN {vid} for SVI {ifn}"
                            ));
                        }
                        for (out_if, out_frame) in outs {
                            self.enqueue_egress(topo, src_dev, &out_if, out_frame);
                        }
                    } else {
                        let phys = physical_if_name(&ifn).to_string();
                        let can_tx = if phys == "wlan0" {
                            topo.devices
                                .get(&src_dev)
                                .and_then(|d| d.host.as_ref())
                                .is_some_and(|h| h.wlan_connected_ap.is_some())
                        } else if phys.starts_with("ae") {
                            topo.devices.get(&src_dev).is_some_and(|d| {
                                d.lag_members.iter().any(|(p, ae)| {
                                    ae == &phys
                                        && d.interfaces.get(p).is_some_and(|i| i.is_up())
                                        && topo
                                            .peer_of(src_dev, p)
                                            .and_then(|(lid, _, _)| topo.links.get(&lid))
                                            .is_some_and(|l| l.up)
                                })
                            })
                        } else {
                            topo.peer_of(src_dev, &phys)
                                .and_then(|(lid, _, _)| topo.links.get(&lid))
                                .is_some_and(|l| l.up)
                        };
                        if !can_tx {
                            return Err(format!(
                                "Interface {ifn} has no active link to transmit ARP"
                            ));
                        }
                        let frame = EthernetFrame::new(
                            self.alloc_frame_id(),
                            mac,
                            MacAddr::BROADCAST,
                            egress_vlan.map(|vid| Dot1QTag { vid, pcp: 0 }),
                            ETHERTYPE_ARP,
                            L2Payload::Arp(ArpPacket {
                                op: ArpOp::Request,
                                sender_mac: mac,
                                sender_ip,
                                target_mac: MacAddr::ZERO,
                                target_ip: dst_ip,
                            }),
                        );
                        self.enqueue_egress(topo, src_dev, &phys, frame);
                    }
                    sent += 1;
                }
                "HTTP" => {
                    let pkt = Ipv4Packet::new(
                        Ipv4Addr::UNSPECIFIED,
                        dst_ip,
                        ttl.max(1),
                        6,
                        L3Payload::HttpProbe {
                            src_port,
                            dst_port,
                            is_reply: false,
                            path: "/".into(),
                            status_code: 0,
                        },
                    );
                    self.originate_ip_packet(topo, src_dev, pkt)?;
                    sent += 1;
                }
                "TCP" | "UDP" => {
                    let sp = if proto_name == "TCP" {
                        ServiceProto::Tcp
                    } else {
                        ServiceProto::Udp
                    };
                    let pkt = Ipv4Packet::new(
                        Ipv4Addr::UNSPECIFIED,
                        dst_ip,
                        ttl.max(1),
                        if sp.is_udp() { 17 } else { 6 },
                        L3Payload::ServiceProbe {
                            proto: sp,
                            src_port,
                            dst_port,
                            is_reply: false,
                            detail: format!("Custom {proto_name} seq={seq}"),
                            ok: false,
                        },
                    );
                    self.originate_ip_packet(topo, src_dev, pkt)?;
                    sent += 1;
                }
                _ => {
                    let pkt = Ipv4Packet::new(
                        Ipv4Addr::UNSPECIFIED,
                        dst_ip,
                        ttl.max(1),
                        1,
                        L3Payload::Icmp(IcmpPacket::EchoRequest { id: 0x3333, seq }),
                    );
                    self.originate_ip_packet(topo, src_dev, pkt)?;
                    sent += 1;
                }
            }
            if self.mode == SimMode::Realtime {
                self.drain_queue(topo, 128);
            }
        }
        Ok(format!(
            "Dispatched {sent} {proto_name} PDU(s) toward {dst_ip} (mode: {:?}).",
            self.mode
        ))
    }

    /// Emits real LLDP frames across all up Junos links and updates neighbor tables on receipt.
    pub fn send_lldp_discovery(&mut self, topo: &mut Topology) {
        let mut jobs: Vec<(DeviceId, String, MacAddr, String)> = Vec::new();
        for (&did, dev) in &topo.devices {
            if !dev.kind.is_junos() {
                continue;
            }
            let disabled = dev.junos.is_some()
                && crate::junos::effective_active_config(dev)
                    .get_path(&["protocols".into(), "lldp".into(), "disable".into()])
                    .is_some_and(|n| n.active);
            if disabled {
                continue;
            }
            for iface in dev.interfaces.values().filter(|i| !i.is_logical && i.is_up()) {
                jobs.push((did, iface.name.clone(), iface.mac, dev.name.clone()));
            }
        }
        let lldp_dst = MacAddr([0x01, 0x80, 0xc2, 0x00, 0x00, 0x0e]);
        for (did, ifn, mac, cname) in jobs {
            let fid = self.alloc_frame_id();
            let f = EthernetFrame::new(
                fid,
                mac,
                lldp_dst,
                None,
                ETHERTYPE_LLDP,
                L2Payload::Lldp {
                    chassis_name: cname,
                    port_name: ifn.clone(),
                },
            );
            self.enqueue_egress(topo, did, &ifn, f);
        }
        if self.mode == SimMode::Realtime {
            self.drain_queue(topo, 256);
        }
    }

    /// Runs real ICMPv6 Router Solicitation -> Router Advertisement SLAAC/DHCPv6 provisioning.
    pub fn run_ipv6_slaac_or_dhcpv6(
        &mut self,
        topo: &mut Topology,
        client_dev: DeviceId,
    ) -> Result<Ipv6Cidr, String> {
        let (if_name, client_mac) = topo
            .devices
            .get(&client_dev)
            .and_then(select_pc_client_interface)
            .ok_or_else(|| "eth0 and wlan0 links are down".to_string())?;
        self.captured_ndp_ra.clear();

        let src_ll = client_mac.link_local_ipv6().addr;
        let rs_frame = EthernetFrame::new(
            self.alloc_frame_id(),
            client_mac,
            MacAddr([0x33, 0x33, 0x00, 0x00, 0x00, 0x02]),
            None,
            ETHERTYPE_IPV6,
            L2Payload::Ipv6(Ipv6Packet::new(
                src_ll,
                Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 2),
                255,
                58,
                L3Payload::Ndp {
                    is_ra: false,
                    is_rs: true,
                    is_ns: false,
                    is_na: false,
                    target: Ipv6Addr::UNSPECIFIED,
                    prefix: None,
                    mac: Some(client_mac),
                },
            )),
        );
        self.enqueue_egress(topo, client_dev, if_name, rs_frame);
        if self.mode == SimMode::Simulation {
            return Err(
                "[Simulation Mode] Queued IPv6 Router Solicitation — click 'Step Hop' or 'Play' in Packet Inspector to trace, or switch back to Realtime mode."
                    .into(),
            );
        }
        self.drain_queue(topo, 128);

        let Some((_, ra_prefix, ra_gw)) = self
            .captured_ndp_ra
            .iter()
            .find(|(d, _, _)| *d == client_dev)
            .copied()
        else {
            return Err("No IPv6 Router Advertisement received.".into());
        };

        // Derive /64 global IPv6 address from RA prefix + EUI-64 interface ID
        let segs = ra_prefix.addr.segments();
        let ll_segs = client_mac.link_local_ipv6().addr.segments();
        let assigned_ip = Ipv6Addr::new(
            segs[0], segs[1], segs[2], segs[3], ll_segs[4], ll_segs[5], ll_segs[6], ll_segs[7],
        );
        let cidr = Ipv6Cidr {
            addr: assigned_ip,
            prefix_len: 64,
        };
        if let Some(dev) = topo.devices.get_mut(&client_dev) {
            if let Some(h) = &mut dev.host {
                if if_name == "wlan0" {
                    h.wlan_ipv6 = Some(cidr);
                } else {
                    h.eth0_ipv6 = Some(cidr);
                }
                h.ipv6_gateway = Some(ra_gw);
            }
            HostState::apply_to_device_interfaces(dev);
        }
        Ok(cidr)
    }

    /// Routed CAPWAP Discovery/Join adoption between AP and AC controller.
    pub fn adopt_ap_capwap(
        &mut self,
        topo: &mut Topology,
        ap_id: DeviceId,
    ) -> Result<DeviceId, String> {
        let (ctrl_ip, ap_name) = {
            let ap = topo
                .devices
                .get(&ap_id)
                .ok_or_else(|| "AP device not found".to_string())?;
            let cip = ap
                .ap
                .as_ref()
                .and_then(|a| a.controller_ip)
                .ok_or_else(|| "AP has no controller IP configured".to_string())?;
            (cip, ap.name.clone())
        };
        self.captured_capwap.clear();
        let pkt = Ipv4Packet::new(
            Ipv4Addr::UNSPECIFIED,
            ctrl_ip,
            64,
            17,
            L3Payload::Capwap {
                op: "Join-Request".into(),
                ap_name,
                ok: false,
            },
        );
        self.originate_ip_packet(topo, ap_id, pkt)?;
        if self.mode == SimMode::Simulation {
            return Err(format!(
                "[Simulation Mode] Queued CAPWAP Join-Request to {ctrl_ip} — click 'Step Hop' or 'Play' in Packet Inspector to trace, or switch back to Realtime mode."
            ));
        }
        self.drain_queue(topo, 256);

        if let Some((_, ac_id, true)) = self
            .captured_capwap
            .iter()
            .find(|(d, _, ok)| *d == ap_id && *ok)
            .copied()
        {
            if let Some(ap_dev) = topo.devices.get_mut(&ap_id) {
                if let Some(ap) = &mut ap_dev.ap {
                    ap.adopted_by = Some(ac_id);
                }
            }
            return Ok(ac_id);
        }
        Err(format!("CAPWAP Join timed out to {ctrl_ip}"))
    }

    /// Sends an 802.1X EAPoL supplicant authentication frame from PC `eth0`.
    pub fn authenticate_dot1x(
        &mut self,
        topo: &mut Topology,
        pc_id: DeviceId,
    ) -> Result<String, String> {
        let (mac, user, pass) = topo
            .devices
            .get(&pc_id)
            .and_then(|d| {
                let m = d.interfaces.get("eth0").filter(|i| i.is_up())?.mac;
                let h = d.host.as_ref()?;
                Some((m, h.dot1x_user.clone(), h.dot1x_password.clone()))
            })
            .ok_or_else(|| "PC eth0 down or host missing".to_string())?;
        if user.trim().is_empty() {
            return Err("802.1X username is empty".into());
        }
        self.captured_eapol.clear();
        let fid = self.alloc_frame_id();
        let f = EthernetFrame::new(
            fid,
            mac,
            MacAddr([0x01, 0x80, 0xc2, 0x00, 0x00, 0x03]),
            None,
            ETHERTYPE_EAPOL,
            L2Payload::Eapol {
                username: user.clone(),
                password: pass,
                success: None,
            },
        );
        self.enqueue_egress(topo, pc_id, "eth0", f);
        if self.mode == SimMode::Simulation {
            return Err(format!(
                "[Simulation Mode] Queued 802.1X EAPoL authentication for '{user}' — click 'Step Hop' or 'Play' in Packet Inspector to trace, or switch back to Realtime mode."
            ));
        }
        self.drain_queue(topo, 64);

        if self
            .captured_eapol
            .iter()
            .any(|(d, ok)| *d == pc_id && *ok)
        {
            Ok(format!("802.1X EAP-Success for user '{user}'"))
        } else {
            Err("802.1X authentication failed or timed out".into())
        }
    }

    pub fn step_simulation(&mut self, topo: &mut Topology) -> Vec<PacketTraceRecord> {
        self.active_animations.clear();
        let mut produced = Vec::new();
        let wave_len = self.queue.len();
        for _ in 0..wave_len {
            if let Some(item) = self.queue.pop_front() {
                if let Some(rec) = self.process_delivery(topo, item) {
                    produced.push(rec);
                }
            }
        }
        produced
    }

    fn drain_queue(&mut self, topo: &mut Topology, max_steps: usize) {
        for _ in 0..max_steps {
            let Some(item) = self.queue.pop_front() else {
                break;
            };
            self.process_delivery(topo, item);
        }
    }

    fn originate_ip_packet(
        &mut self,
        topo: &mut Topology,
        src_dev: DeviceId,
        pkt: Ipv4Packet,
    ) -> Result<(), String> {
        self.originate_ip_packet_in_vrf(topo, src_dev, None, pkt)
    }

    fn originate_ip_packet_in_vrf(
        &mut self,
        topo: &mut Topology,
        src_dev: DeviceId,
        vrf: Option<&str>,
        pkt: Ipv4Packet,
    ) -> Result<(), String> {
        self.originate_ip_packet_in_vrf_with_size(topo, src_dev, vrf, pkt, None)
    }

    fn originate_ip_packet_in_vrf_with_size(
        &mut self,
        topo: &mut Topology,
        src_dev: DeviceId,
        vrf: Option<&str>,
        pkt: Ipv4Packet,
        data_bytes: Option<u16>,
    ) -> Result<(), String> {
        let meta = FrameMetaV4 {
            l3_data_bytes: data_bytes,
            ..FrameMetaV4::default()
        };
        self.originate_ip_packet_with_opts(topo, src_dev, vrf, pkt, meta, None, false)
    }

    #[allow(clippy::too_many_arguments)]
    fn originate_ip_packet_with_opts(
        &mut self,
        topo: &mut Topology,
        src_dev: DeviceId,
        vrf: Option<&str>,
        mut pkt: Ipv4Packet,
        meta: FrameMetaV4,
        egress_interface: Option<&str>,
        bypass_routing: bool,
    ) -> Result<(), String> {
        let data_bytes = meta.l3_data_bytes;
        let dev = topo
            .devices
            .get(&src_dev)
            .ok_or_else(|| "Source device not found".to_string())?
            .clone();

        // Check if destination is local on this device -> respond locally unless lo0 filter or VRRP accept-data drops it
        let local_iface_hit = dev
            .l3_ips_in_vrf(vrf)
            .iter()
            .any(|(_, c)| c.addr == pkt.dst_ip);
        let local_vrrp_hit = if local_iface_hit {
            None
        } else {
            dev.vrrp_groups.iter().find(|v| {
                v.is_master
                    && v.virtual_ip == pkt.dst_ip
                    && dev
                        .interfaces
                        .get(&v.interface)
                        .is_some_and(|i| i.routing_instance.as_deref() == vrf)
            })
        };
        if let Some(vg) = local_vrrp_hit {
            if !vrrp_group_accepts_data(&dev, &vg.interface, vg.virtual_ip) {
                return Err(format!(
                    "VRRP virtual-address {} on {} does not accept local data (accept-data not configured)",
                    vg.virtual_ip, vg.interface
                ));
            }
        }
        if local_iface_hit || local_vrrp_hit.is_some() {
            let lo0_action = dev
                .interfaces
                .get("lo0")
                .and_then(|i| i.filter_input.as_ref())
                .and_then(|fname| {
                    dev.firewall_filters
                        .get(fname)
                        .map(|flt| (fname.clone(), flt.clone()))
                });
            if let Some((fname, filter)) = lo0_action {
                let src = if pkt.src_ip.is_unspecified() {
                    pkt.dst_ip
                } else {
                    pkt.src_ip
                };
                let pkt_bytes = u64::from(data_bytes.unwrap_or(56)) + 28;
                let pkt_tcp_flags = default_tcp_flags_for(pkt.protocol, &pkt.payload);
                let eval = self.eval_firewall_v4(
                    topo,
                    &dev,
                    &filter,
                    src,
                    pkt.dst_ip,
                    pkt.protocol,
                    &pkt.payload,
                    pkt_tcp_flags,
                    pkt_bytes,
                    FirewallPacketMeta {
                        dscp: Some(meta.dscp),
                        icmp_code: effective_icmp_code(&pkt.payload, meta.icmp_code),
                    },
                );
                if eval.action != FirewallActionKind::Accept {
                    if eval.action == FirewallActionKind::Reject {
                        self.captured_icmp_replies.push((
                            src_dev,
                            0,
                            0,
                            pkt.dst_ip,
                            64,
                            IcmpPacket::DestUnreachable,
                            Some(13),
                        ));
                    }
                    return Err(format!("Local traffic blocked by lo0 filter '{fname}'"));
                }
            }
            if let L3Payload::Icmp(IcmpPacket::EchoRequest { id, seq }) = &pkt.payload {
                self.captured_icmp_replies.push((
                    src_dev,
                    *id,
                    *seq,
                    pkt.dst_ip,
                    pkt.ttl.max(1),
                    IcmpPacket::EchoReply { id: *id, seq: *seq },
                    None,
                ));
                return Ok(());
            }
            return Err("Destination is a local interface on this host".into());
        }

        let route = if let Some(req_if) = egress_interface {
            let norm = req_if.strip_suffix(".0").unwrap_or(req_if);
            let Some(iface) = dev
                .interfaces
                .get(req_if)
                .or_else(|| dev.interfaces.get(norm))
                .or_else(|| dev.interfaces.get(&format!("{req_if}.0")))
            else {
                return Err(format!("Interface {req_if} not found"));
            };
            if !iface.is_up() {
                return Err(format!("Interface {} is down", iface.name));
            }
            let default_src = iface
                .ipv4
                .first()
                .map(|c| c.addr)
                .or_else(|| dev.l3_ips_in_vrf(vrf).first().map(|(_, c)| c.addr))
                .unwrap_or(Ipv4Addr::UNSPECIFIED);
            if bypass_routing || iface.ipv4.iter().any(|c| c.contains(pkt.dst_ip)) {
                RouteMatch {
                    egress_if: iface.name.clone(),
                    next_hop_ip: if iface.name.starts_with("st0.") {
                        Ipv4Addr::UNSPECIFIED
                    } else {
                        pkt.dst_ip
                    },
                    egress_vlan: iface_egress_vlan(&dev, iface),
                    src_ip: default_src,
                    mpls_push_labels: Vec::new(),
                }
            } else {
                match resolve_route_with_hash(&dev, vrf, pkt.dst_ip, compute_flow_hash(&pkt)) {
                    Some(RouteResolution::Forward(r))
                        if iface_unit0_alias_matches(&r.egress_if, &iface.name) =>
                    {
                        r
                    }
                    _ => RouteMatch {
                        egress_if: iface.name.clone(),
                        next_hop_ip: if iface.name.starts_with("st0.") {
                            Ipv4Addr::UNSPECIFIED
                        } else {
                            pkt.dst_ip
                        },
                        egress_vlan: iface_egress_vlan(&dev, iface),
                        src_ip: default_src,
                        mpls_push_labels: Vec::new(),
                    },
                }
            }
        } else if bypass_routing {
            resolve_direct_only(&dev, vrf, pkt.dst_ip)
                .ok_or_else(|| format!("No direct route to host {} (bypass-routing)", pkt.dst_ip))?
        } else {
            match resolve_route_with_hash(&dev, vrf, pkt.dst_ip, compute_flow_hash(&pkt)) {
                Some(RouteResolution::Forward(r)) => r,
                Some(RouteResolution::Discard) => {
                    return Err("Packet discarded by discard route".into());
                }
                Some(RouteResolution::Reject) => {
                    return Err(format!(
                        "Destination {} unreachable (reject route)",
                        pkt.dst_ip
                    ));
                }
                None => return Err(format!("No route to host {}", pkt.dst_ip)),
            }
        };

        if pkt.src_ip == Ipv4Addr::UNSPECIFIED {
            pkt.src_ip = route.src_ip;
        }

        // Enforce egress interface MTU (always when explicit MTU is configured, or against default 1500 when DF is set)
        if let Some(mtu_err) = check_interface_mtu_v4_with_df(
            &dev,
            &route.egress_if,
            data_bytes,
            route.mpls_push_labels.len(),
            meta.df,
        ) {
            return Err(if meta.df {
                format!("Message too long ({mtu_err})")
            } else {
                mtu_err
            });
        }

        // Evaluate Junos lo0 RE output filter on locally originated IPv4 packets
        if let Some(reason) = self.evaluate_lo0_output_filter_v4_with_meta(
            topo,
            src_dev,
            &pkt,
            data_bytes,
            FirewallPacketMeta {
                dscp: Some(meta.dscp),
                icmp_code: effective_icmp_code(&pkt.payload, meta.icmp_code),
            },
        ) {
            return Err(reason);
        }

        // Evaluate Junos egress interface firewall filter on locally originated IPv4 packets
        let egress_flt = topo
            .devices
            .get(&src_dev)
            .and_then(|d| {
                d.interfaces
                    .get(&route.egress_if)
                    .and_then(|i| i.filter_output.as_ref())
                    .and_then(|fname| {
                        d.firewall_filters
                            .get(fname)
                            .map(|flt| (fname.clone(), flt.clone(), d.clone()))
                    })
            });
        if let Some((fname, filter, dev_snap)) = egress_flt {
            let pkt_bytes = u64::from(data_bytes.unwrap_or(56)) + 28;
            let pkt_tcp_flags = default_tcp_flags_for(pkt.protocol, &pkt.payload);
            let eval = self.eval_firewall_v4(
                topo,
                &dev_snap,
                &filter,
                pkt.src_ip,
                pkt.dst_ip,
                pkt.protocol,
                &pkt.payload,
                pkt_tcp_flags,
                pkt_bytes,
                FirewallPacketMeta {
                    dscp: Some(meta.dscp),
                    icmp_code: effective_icmp_code(&pkt.payload, meta.icmp_code),
                },
            );
            if eval.action != FirewallActionKind::Accept {
                if eval.action == FirewallActionKind::Reject
                    && !matches!(
                        pkt.payload,
                        L3Payload::Icmp(IcmpPacket::DestUnreachable | IcmpPacket::TimeExceeded)
                    )
                {
                    self.captured_icmp_replies.push((
                        src_dev,
                        0,
                        0,
                        pkt.src_ip,
                        64,
                        IcmpPacket::DestUnreachable,
                        Some(13),
                    ));
                }
                return Err(format!(
                    "Junos egress firewall '{fname}' on {} {:?} {} -> {}",
                    route.egress_if, eval.action, pkt.src_ip, pkt.dst_ip
                ));
            }
        }

        // Track locally originated flows so reverse SNAT on this device never hijacks our own return traffic
        let (nat_proto, nat_sp, nat_dp) = extract_l3_nat_tuple(&pkt.payload);
        *self
            .local_originated_flows
            .entry((src_dev, pkt.src_ip, pkt.dst_ip, nat_proto, nat_sp, nat_dp))
            .or_insert(0) += 1;

        self.send_routed_packet_with_meta(topo, src_dev, vrf, route, pkt, meta);
        Ok(())
    }

    fn send_routed_packet_with_meta(
        &mut self,
        topo: &mut Topology,
        dev_id: DeviceId,
        vrf: Option<&str>,
        route: RouteMatch,
        pkt: Ipv4Packet,
        mut meta: FrameMetaV4,
    ) {
        let no_prop = topo
            .devices
            .get(&dev_id)
            .is_some_and(mpls_no_propagate_ttl);
        let mpls_labels = make_mpls_stack(&route.mpls_push_labels, pkt.ttl, no_prop);
        if is_svi_if(&route.egress_if) {
            let Some((svi_mac, arp_mac)) = topo.devices.get(&dev_id).and_then(|dev| {
                let svi = dev.interfaces.get(&route.egress_if)?;
                if !svi.is_up() {
                    return None;
                }
                Some((
                    svi.mac,
                    lookup_arp_for_egress(dev, &route.egress_if, vrf, route.next_hop_ip),
                ))
            }) else {
                return;
            };
            let vid = route.egress_vlan.unwrap_or(1);
            let mut svi_outputs = Vec::new();
            let mut decisions = Vec::new();
            if let Some(dst_mac) = arp_mac {
                let mut frame = EthernetFrame::new(
                    self.alloc_frame_id(),
                    svi_mac,
                    dst_mac,
                    None,
                    if mpls_labels.is_empty() {
                        ETHERTYPE_IPV4
                    } else {
                        ETHERTYPE_MPLS
                    },
                    L2Payload::Ipv4(pkt),
                );
                frame.mpls_labels = mpls_labels;
                meta.apply_to(&mut frame);
                self.svi_switch_egress(topo, dev_id, vid, frame, &mut decisions, &mut svi_outputs);
            } else {
                let arp_base = EthernetFrame::new(
                    self.alloc_frame_id(),
                    svi_mac,
                    MacAddr::BROADCAST,
                    None,
                    ETHERTYPE_ARP,
                    L2Payload::Arp(ArpPacket {
                        op: ArpOp::Request,
                        sender_mac: svi_mac,
                        sender_ip: route.src_ip,
                        target_mac: MacAddr::ZERO,
                        target_ip: route.next_hop_ip,
                    }),
                );
                self.svi_switch_egress_with_pending(
                    topo,
                    dev_id,
                    &route.egress_if,
                    vid,
                    arp_base,
                    route.next_hop_ip,
                    mpls_labels,
                    pkt,
                    meta,
                    &mut decisions,
                    &mut svi_outputs,
                );
            }
            for (out_if, out_frame) in svi_outputs {
                self.enqueue_egress(topo, dev_id, &out_if, out_frame);
            }
            return;
        }

        let Some(dev) = topo.devices.get(&dev_id) else {
            return;
        };
        let phys_if = physical_if_name(&route.egress_if).to_string();
        let Some(iface) = dev.interfaces.get(&phys_if) else {
            return;
        };
        if !iface.is_up() {
            return;
        }
        let src_mac = iface.mac;

        if phys_if.starts_with("st0.") {
            let mut decisions = Vec::new();
            let mut outputs = Vec::new();
            if self
                .encapsulate_and_route_st0_frame(
                    topo,
                    dev_id,
                    &phys_if,
                    L2Payload::Ipv4(pkt),
                    meta,
                    &mut decisions,
                    &mut outputs,
                )
                .is_ok()
            {
                for (out_if, out_frame) in outputs {
                    self.enqueue_egress(topo, dev_id, &out_if, out_frame);
                }
            }
            return;
        }

        if let Some(arp_mac) =
            lookup_arp_for_egress(dev, &route.egress_if, vrf, route.next_hop_ip)
        {
            let frame_id = self.alloc_frame_id();
            let mut frame = EthernetFrame::new(
                frame_id,
                src_mac,
                arp_mac,
                route.egress_vlan.map(|vid| Dot1QTag { vid, pcp: 0 }),
                if mpls_labels.is_empty() {
                    ETHERTYPE_IPV4
                } else {
                    ETHERTYPE_MPLS
                },
                L2Payload::Ipv4(pkt),
            );
            frame.mpls_labels = mpls_labels;
            meta.apply_to(&mut frame);
            self.enqueue_egress(topo, dev_id, &phys_if, frame);
        } else {
            // Queue packet and broadcast ARP Request (scoped by egress_if for VRF isolation)
            if meta.tcp_flags.is_none() {
                meta.tcp_flags = default_tcp_flags_for(pkt.protocol, &pkt.payload);
            }
            self.pending_arp
                .entry((dev_id, route.egress_if.clone(), route.next_hop_ip))
                .or_default()
                .push(PendingIpPacket {
                    egress_if: phys_if.clone(),
                    egress_vlan: route.egress_vlan,
                    mpls_labels,
                    payload: L2Payload::Ipv4(pkt),
                    meta,
                });

            let arp_frame_id = self.alloc_frame_id();
            let arp_frame = EthernetFrame::new(
                arp_frame_id,
                src_mac,
                MacAddr::BROADCAST,
                route.egress_vlan.map(|vid| Dot1QTag { vid, pcp: 0 }),
                ETHERTYPE_ARP,
                L2Payload::Arp(ArpPacket {
                    op: ArpOp::Request,
                    sender_mac: src_mac,
                    sender_ip: route.src_ip,
                    target_mac: MacAddr::ZERO,
                    target_ip: route.next_hop_ip,
                }),
            );
            self.enqueue_egress(topo, dev_id, &phys_if, arp_frame);
        }
    }

    fn enqueue_egress(
        &mut self,
        topo: &mut Topology,
        from_dev: DeviceId,
        from_if: &str,
        frame: EthernetFrame,
    ) {
        // Map LAG bundle interface (aeX) onto an eligible physical member using L2/L3/L4 flow hash
        let resolved_if = if from_if.starts_with("ae") {
            let frame_vid = frame.vlan_tag.map(|t| t.vid);
            let phys = topo
                .devices
                .get(&from_dev)
                .and_then(|d| select_lag_member(topo, d, from_if, &frame, frame_vid));
            match phys {
                Some(p) => p,
                None => return,
            }
        } else {
            from_if.to_string()
        };

        if let Some(iface) = topo
            .devices
            .get_mut(&from_dev)
            .and_then(|d| d.interfaces.get_mut(&resolved_if))
        {
            iface.tx_frames += 1;
        }

        // Handle wireless AP <-> PC wireless air link
        if resolved_if == "wlan0" {
            if let Some(dev) = topo.devices.get(&from_dev) {
                if let Some(host) = &dev.host {
                    if let Some(ap_id) = host.wlan_connected_ap {
                        self.queue.push_back(QueuedDelivery {
                            to_dev: ap_id,
                            to_if: "wlan0".into(),
                            frame,
                        });
                    }
                    return;
                }
            }
            // From AP wlan0 -> matching wireless clients (respecting SSID VLAN & IPv6 multicast)
            let ac_ref = topo
                .devices
                .get(&from_dev)
                .and_then(|d| d.ap.as_ref())
                .and_then(|ap| ap.adopted_by)
                .and_then(|ac_id| topo.devices.get(&ac_id))
                .and_then(|d| d.ac.as_ref());
            let target_vid = frame.vlan_tag.map(|t| t.vid);
            let is_mcast_or_bcast = frame.dst_mac.is_broadcast()
                || (frame.dst_mac.0[0] == 0x33 && frame.dst_mac.0[1] == 0x33);
            let clients: Vec<DeviceId> = topo
                .devices
                .values()
                .filter(|d| {
                    let Some(h) = &d.host else {
                        return false;
                    };
                    if h.wlan_connected_ap != Some(from_dev) {
                        return false;
                    }
                    let Some(w_iface) = d.interfaces.get("wlan0") else {
                        return false;
                    };
                    // Never echo a frame back to its wireless sender
                    if w_iface.mac == frame.src_mac {
                        return false;
                    }
                    let Some(client_vid) =
                        resolve_active_wlan_vlan(ac_ref, h.wlan_ssid.as_deref())
                    else {
                        return false;
                    };
                    let vlan_ok = match target_vid {
                        Some(vid) => client_vid == vid,
                        None => client_vid == 1 || ac_ref.is_some_and(|ac| ac.mgmt_vlan == client_vid),
                    };
                    vlan_ok && (is_mcast_or_bcast || w_iface.mac == frame.dst_mac)
                })
                .map(|d| d.id)
                .collect();
            let mut air_frame = frame;
            air_frame.vlan_tag = None;
            for cid in clients {
                self.queue.push_back(QueuedDelivery {
                    to_dev: cid,
                    to_if: "wlan0".into(),
                    frame: air_frame.clone(),
                });
            }
            return;
        }

        // `st0.*` tunnel frames are already encapsulated into real outer IPv4 ESP packets
        // and routed via the WAN egress interface before reaching `enqueue_egress`.
        if resolved_if.starts_with("st0.") {
            return;
        }

        if let Some((link_id, peer_dev, peer_if)) = topo.peer_of(from_dev, &resolved_if) {
            let link_up = topo.links.get(&link_id).is_some_and(|l| l.up);
            if link_up {
                self.active_animations.push(InFlightPacket {
                    frame: frame.clone(),
                    link_id,
                    from_dev,
                    to_dev: peer_dev,
                    to_if: peer_if.clone(),
                    progress: 0.0,
                });
                self.queue.push_back(QueuedDelivery {
                    to_dev: peer_dev,
                    to_if: peer_if,
                    frame,
                });
            }
        }
    }

    fn process_delivery(
        &mut self,
        topo: &mut Topology,
        item: QueuedDelivery,
    ) -> Option<PacketTraceRecord> {
        self.tick += 1;
        let dev_snapshot = topo.devices.get(&item.to_dev)?.clone();
        let dev_name = dev_snapshot.name.clone();
        let dev_kind = dev_snapshot.kind;

        if let Some(iface) = topo
            .devices
            .get_mut(&item.to_dev)
            .and_then(|d| d.interfaces.get_mut(&item.to_if))
        {
            iface.rx_frames += 1;
        }

        let inbound_frame = item.frame.clone();
        let mut decisions = Vec::new();
        let mut outputs: Vec<(String, EthernetFrame)> = Vec::new();
        let mut dropped_reason = None;

        // Wireless AP bridges between wlan0 (tagged by SSID VLAN) and ge-0/0/0 (trunk/mgmt)
        if dev_kind == crate::model::DeviceKind::WirelessAp {
            self.process_ap_bridge(
                topo,
                &dev_snapshot,
                &item.to_if,
                &inbound_frame,
                &mut decisions,
                &mut outputs,
                &mut dropped_reason,
            );
        } else if dev_kind.supports_ethernet_switching() {
            self.process_switch_frame(
                topo,
                &dev_snapshot,
                &item.to_if,
                &inbound_frame,
                &mut decisions,
                &mut outputs,
                &mut dropped_reason,
            );
        } else {
            // Router, WLC, Mist-AC, PC
            self.process_l3_endpoint(
                topo,
                &dev_snapshot,
                &item.to_if,
                &inbound_frame,
                &mut decisions,
                &mut outputs,
                &mut dropped_reason,
            );
        }

        for (out_if, out_frame) in &outputs {
            self.enqueue_egress(topo, item.to_dev, out_if, out_frame.clone());
        }

        let rec = PacketTraceRecord {
            id: self.alloc_trace_id(),
            tick: self.tick,
            frame_id: inbound_frame.id,
            device_id: item.to_dev,
            device_name: dev_name,
            ingress_if: item.to_if,
            inbound_frame,
            decisions,
            outputs,
            dropped_reason,
        };
        self.push_trace_record(rec.clone());
        Some(rec)
    }

    #[allow(clippy::too_many_arguments)]
    fn process_ap_bridge(
        &mut self,
        topo: &mut Topology,
        dev: &Device,
        in_if: &str,
        frame: &EthernetFrame,
        decisions: &mut Vec<String>,
        outputs: &mut Vec<(String, EthernetFrame)>,
        dropped_reason: &mut Option<String>,
    ) {
        // Verify AP uplink PoE power is not disabled on local or peer switch port
        let uplink_poe_off = dev
            .interfaces
            .get("ge-0/0/0")
            .is_some_and(|u| u.poe_disabled)
            || topo.peer_of(dev.id, "ge-0/0/0").is_some_and(|(_, pd, pif)| {
                topo.devices
                    .get(&pd)
                    .and_then(|d| d.interfaces.get(&pif))
                    .is_some_and(|i| i.poe_disabled)
            });
        if uplink_poe_off {
            let msg = format!("AP {} unpowered (uplink PoE disabled) -> dropped", dev.name);
            decisions.push(msg.clone());
            *dropped_reason = Some(msg);
            return;
        }
        if in_if == "wlan0" {
            // Look up client's SSID VLAN on adopted AC and strictly drop unadopted/deleted/disabled WLAN frames
            let Some(ac) = dev
                .ap
                .as_ref()
                .and_then(|ap| ap.adopted_by)
                .and_then(|ac_id| topo.devices.get(&ac_id))
                .and_then(|d| d.ac.as_ref())
            else {
                let msg = format!(
                    "AP {} dropped wireless frame: AP is not adopted by a controller",
                    dev.name
                );
                decisions.push(msg.clone());
                *dropped_reason = Some(msg);
                return;
            };
            let Some(client) = topo.devices.values().find(|d| {
                d.interfaces
                    .get("wlan0")
                    .is_some_and(|i| i.mac == frame.src_mac)
            }) else {
                let msg = format!(
                    "AP {} dropped wireless frame: unknown client MAC {}",
                    dev.name, frame.src_mac
                );
                decisions.push(msg.clone());
                *dropped_reason = Some(msg);
                return;
            };
            let Some(ssid) = client.host.as_ref().and_then(|h| h.wlan_ssid.as_ref()) else {
                let msg = format!(
                    "AP {} dropped wireless frame: client {} has no associated SSID",
                    dev.name, client.name
                );
                decisions.push(msg.clone());
                *dropped_reason = Some(msg);
                return;
            };
            let Some(wlan) = ac.wlans.iter().find(|w| &w.ssid == ssid) else {
                let msg = format!(
                    "AP {} dropped wireless frame: SSID '{ssid}' was deleted on AC",
                    dev.name
                );
                decisions.push(msg.clone());
                *dropped_reason = Some(msg);
                return;
            };
            if !wlan.enabled {
                let msg = format!(
                    "AP {} dropped wireless frame: SSID '{ssid}' is disabled",
                    dev.name
                );
                decisions.push(msg.clone());
                *dropped_reason = Some(msg);
                return;
            }
            let ssid_vlan = wlan.vlan_id;
            let ac_ref = Some(ac);
            let is_mcast_or_bcast = frame.dst_mac.is_broadcast()
                || (frame.dst_mac.0[0] == 0x33 && frame.dst_mac.0[1] == 0x33);
            let mut has_other_same_vlan_client = false;
            let mut has_local_unicast_dst = false;
            for d in topo.devices.values() {
                let Some(h) = &d.host else {
                    continue;
                };
                if h.wlan_connected_ap != Some(dev.id) {
                    continue;
                }
                let Some(w_if) = d.interfaces.get("wlan0") else {
                    continue;
                };
                if w_if.mac == frame.src_mac {
                    continue;
                }
                let Some(c_vid) = resolve_active_wlan_vlan(ac_ref, h.wlan_ssid.as_deref()) else {
                    continue;
                };
                if c_vid == ssid_vlan {
                    has_other_same_vlan_client = true;
                    if w_if.mac == frame.dst_mac {
                        has_local_unicast_dst = true;
                    }
                }
            }
            let mut tagged = frame.clone();
            tagged.vlan_tag = Some(Dot1QTag {
                vid: ssid_vlan,
                pcp: 0,
            });
            if has_local_unicast_dst {
                decisions.push(format!(
                    "AP bridged intra-BSS unicast frame on wlan0 (SSID VLAN {ssid_vlan})"
                ));
                outputs.push(("wlan0".into(), tagged));
            } else {
                decisions.push(format!(
                    "AP bridged wireless frame to uplink ge-0/0/0 with 802.1Q VID={ssid_vlan}"
                ));
                outputs.push(("ge-0/0/0".into(), tagged.clone()));
                if is_mcast_or_bcast && has_other_same_vlan_client {
                    decisions.push(format!(
                        "AP replicated intra-BSS broadcast/multicast on wlan0 (SSID VLAN {ssid_vlan})"
                    ));
                    outputs.push(("wlan0".into(), tagged));
                }
            }
        } else {
            // 1. Handle untagged management traffic addressed to AP's own ge-0/0/0 L3 endpoint
            if frame.vlan_tag.is_none() {
                if let Some(ap_if) = dev.interfaces.get(in_if) {
                    let is_unicast_to_ap = frame.dst_mac == ap_if.mac;
                    let is_arp_for_ap = matches!(
                        &frame.payload,
                        L2Payload::Arp(arp)
                            if arp.op == ArpOp::Request
                                && ap_if.ipv4.iter().any(|c| c.addr == arp.target_ip)
                    );
                    if is_unicast_to_ap || is_arp_for_ap {
                        self.process_l3_endpoint(
                            topo,
                            dev,
                            in_if,
                            frame,
                            decisions,
                            outputs,
                            dropped_reason,
                        );
                        return;
                    }
                }
            }

            // 2. From ge-0/0/0 -> bridge to wireless BSS wlan0 only if a connected client's SSID VLAN matches
            let ac_ref = dev
                .ap
                .as_ref()
                .and_then(|ap| ap.adopted_by)
                .and_then(|ac_id| topo.devices.get(&ac_id))
                .and_then(|d| d.ac.as_ref());

            let incoming_vid = frame.vlan_tag.map(|t| t.vid);
            let client_vlan_matches = topo.devices.values().any(|d| {
                let Some(h) = &d.host else {
                    return false;
                };
                if h.wlan_connected_ap != Some(dev.id) {
                    return false;
                }
                let Some(ssid_vid) = resolve_active_wlan_vlan(ac_ref, h.wlan_ssid.as_deref())
                else {
                    return false;
                };
                match incoming_vid {
                    Some(vid) => ssid_vid == vid,
                    None => ssid_vid == 1 || ac_ref.is_some_and(|ac| ac.mgmt_vlan == ssid_vid),
                }
            });

            if !client_vlan_matches {
                decisions.push(format!(
                    "AP ignored frame ({:?}) not matching any associated wireless SSID VLAN",
                    incoming_vid
                ));
                return;
            }

            let out = frame.clone();
            decisions.push("AP stripped 802.1Q tag and forwarded to wireless BSS wlan0".into());
            outputs.push(("wlan0".into(), out));
            let _ = dropped_reason;
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn process_switch_frame(
        &mut self,
        topo: &mut Topology,
        dev: &Device,
        in_if: &str,
        frame: &EthernetFrame,
        decisions: &mut Vec<String>,
        outputs: &mut Vec<(String, EthernetFrame)>,
        dropped_reason: &mut Option<String>,
    ) {
        let Some(iface) = dev.interfaces.get(in_if) else {
            *dropped_reason = Some(format!("Unknown ingress interface {in_if}"));
            return;
        };

        // Trap link-local LLDP PDUs
        if frame.dst_mac == MacAddr([0x01, 0x80, 0xc2, 0x00, 0x00, 0x0e])
            || matches!(frame.payload, L2Payload::Lldp { .. })
        {
            if let L2Payload::Lldp {
                chassis_name,
                port_name,
            } = &frame.payload
            {
                if let Some(mdev) = topo.devices.get_mut(&dev.id) {
                    mdev.lldp_neighbors.insert(
                        in_if.to_string(),
                        LldpNeighbor {
                            local_if: in_if.to_string(),
                            chassis_mac: frame.src_mac,
                            port_id: port_name.clone(),
                            system_name: chassis_name.clone(),
                        },
                    );
                }
                decisions.push(format!(
                    "LLDP neighbor recorded on {in_if}: {chassis_name} ({port_name})"
                ));
            }
            return;
        }

        // Trap RSTP/MSTP/VSTP BPDUs
        if matches!(frame.payload, L2Payload::Bpdu { .. }) {
            decisions.push(format!("RSTP BPDU processed on {in_if}"));
            return;
        }

        // Trap 802.1X EAPoL authentication frames
        if frame.ethertype == ETHERTYPE_EAPOL || matches!(frame.payload, L2Payload::Eapol { .. }) {
            if let L2Payload::Eapol { username, .. } = &frame.payload {
                let ok = dev
                    .dot1x_ports
                    .get(in_if)
                    .is_some_and(|d| d.enabled)
                    && !username.trim().is_empty();
                if ok {
                    if let Some(mdev) = topo.devices.get_mut(&dev.id) {
                        if let Some(d1x) = mdev.dot1x_ports.get_mut(in_if) {
                            d1x.authenticated_macs
                                .insert(frame.src_mac, username.clone());
                        }
                    }
                }
                let resp = EthernetFrame::new(
                    self.alloc_frame_id(),
                    iface.mac,
                    frame.src_mac,
                    None,
                    ETHERTYPE_EAPOL,
                    L2Payload::Eapol {
                        username: username.clone(),
                        password: String::new(),
                        success: Some(ok),
                    },
                );
                outputs.push((in_if.to_string(), resp));
                decisions.push(format!(
                    "802.1X EAPoL {} for user '{username}' on {in_if}",
                    if ok { "Success" } else { "Failure" }
                ));
            }
            return;
        }

        // Enforce global STP Blocking state on ingress (per-VLAN VSTP enforced right after VLAN resolution)
        if is_stp_blocking_for_vlan(dev, in_if, None) {
            let msg = format!("STP port {in_if} is ALTN/BLK -> dropped ingress frame");
            decisions.push(msg.clone());
            *dropped_reason = Some(msg);
            return;
        }

        // Enforce 802.1X port authorization if enabled
        if let Some(d1x) = dev.dot1x_ports.get(in_if) {
            if d1x.enabled && !d1x.authenticated_macs.contains_key(&frame.src_mac) {
                let msg = format!(
                    "802.1X unauthorized MAC {} on {in_if} -> dropped",
                    frame.src_mac
                );
                decisions.push(msg.clone());
                *dropped_reason = Some(msg);
                return;
            }
        }

        let logical_in = dev
            .lag_members
            .get(in_if)
            .cloned()
            .unwrap_or_else(|| in_if.to_string());
        if let Some(log_iface) = dev.interfaces.get(&logical_in) {
            if !log_iface.is_up() {
                let msg = format!("Interface {logical_in} is down");
                decisions.push(msg.clone());
                *dropped_reason = Some(msg);
                return;
            }
        }
        let effective_in_mode = dev
            .lag_members
            .get(in_if)
            .and_then(|ae| dev.interfaces.get(ae))
            .map(|a| &a.port_mode)
            .unwrap_or(&iface.port_mode);

        // Route 802.1Q ROAS (`vlan-tagging` / `unit <N> vlan-id <V>` / `unit 0 vlan-id <V>`) ports on L3Switch/Srx to L3 endpoint
        if matches!(effective_in_mode, SwitchPortMode::Access { .. })
            && is_roas_interface(dev, &logical_in)
        {
            self.process_l3_endpoint(
                topo,
                dev,
                in_if,
                frame,
                decisions,
                outputs,
                dropped_reason,
            );
            return;
        }

        // Determine ingress VLAN
        let vlan_id = match effective_in_mode {
            SwitchPortMode::Access { vlan_id } => {
                if frame.vlan_tag.is_some() {
                    *dropped_reason = Some("Tagged frame received on Access port".into());
                    decisions.push("Dropped: 802.1Q tag not allowed on Access port".into());
                    return;
                }
                decisions.push(format!("Ingress Access port {in_if} -> VLAN {vlan_id}"));
                *vlan_id
            }
            SwitchPortMode::Trunk {
                allowed_vlans,
                native_vlan,
            } => {
                if let Some(tag) = frame.vlan_tag {
                    if !allowed_vlans.contains(&tag.vid) {
                        *dropped_reason =
                            Some(format!("VLAN {} not in trunk allowed list", tag.vid));
                        decisions.push(format!("Dropped: VLAN {} disallowed on {in_if}", tag.vid));
                        return;
                    }
                    decisions.push(format!("Ingress Trunk {in_if} 802.1Q VID={}", tag.vid));
                    tag.vid
                } else if let Some(nvid) = native_vlan {
                    decisions.push(format!(
                        "Ingress Trunk {in_if} untagged -> Native VLAN {nvid}"
                    ));
                    *nvid
                } else {
                    *dropped_reason = Some("Untagged frame on trunk with no native VLAN".into());
                    decisions.push("Dropped: untagged frame without native-vlan-id".into());
                    return;
                }
            }
            SwitchPortMode::Routed => {
                // L3 switch routed interface (e.g., ge-0/0/0 with family inet)
                self.process_l3_endpoint(
                    topo,
                    dev,
                    in_if,
                    frame,
                    decisions,
                    outputs,
                    dropped_reason,
                );
                return;
            }
        };

        // Enforce per-VLAN VSTP/STP Blocking state on ingress
        if is_stp_blocking_for_vlan(dev, in_if, Some(vlan_id)) {
            let msg = format!(
                "STP/VSTP port {in_if} is ALTN/BLK for VLAN {vlan_id} -> dropped ingress frame"
            );
            decisions.push(msg.clone());
            *dropped_reason = Some(msg);
            return;
        }

        // Enforce Port Security (mac-limit / allowed-mac / static-mac / shutdown action)
        // Honors configs bound to the physical port, its LAG bundle (`aeX`), or `"all"`.
        let ps_cfg = dev
            .port_security
            .get(in_if)
            .or_else(|| dev.port_security.get(&logical_in))
            .or_else(|| dev.port_security.get("all"));
        if let Some(ps) = ps_cfg {
            let static_ok = (ps.static_macs.is_empty() && ps.allowed_macs.is_empty())
                || ps.allowed_macs.contains(&frame.src_mac)
                || ps
                    .static_macs
                    .get(&frame.src_mac)
                    .is_some_and(|&v| v == 0 || v == vlan_id);
            let already_on_this_port = dev
                .mac_table
                .get(&(vlan_id, frame.src_mac))
                .is_some_and(|e| e.interface == in_if || e.interface == logical_in);
            let distinct_on_port = dev
                .mac_table
                .iter()
                .filter(|((v, m), e)| {
                    (e.interface == in_if || e.interface == logical_in)
                        && !(*v == vlan_id && *m == frame.src_mac)
                })
                .count();
            let over_limit =
                ps.mac_limit > 0 && !already_on_this_port && distinct_on_port >= ps.mac_limit;
            if !static_ok || over_limit {
                let reason = if !static_ok {
                    format!(
                        "Port security violation: MAC {} not in static-mac table on {in_if}",
                        frame.src_mac
                    )
                } else {
                    format!(
                        "Port security mac-limit ({}) exceeded on {in_if} for {}",
                        ps.mac_limit, frame.src_mac
                    )
                };
                if ps.shutdown_on_violation {
                    if let Some(mdev) = topo.devices.get_mut(&dev.id) {
                        if let Some(miface) = mdev.interfaces.get_mut(in_if) {
                            miface.admin_up = false;
                            miface.link_up = false;
                        }
                    }
                    topo.recompute_link_states();
                }
                decisions.push(reason.clone());
                *dropped_reason = Some(reason);
                return;
            }
        }

        // Learn source MAC in MAC table (mapped to aeX if member of a LAG), unless VLAN disables learning
        let skip_mac_learn = dev.vlans.get(&vlan_id).is_some_and(|v| v.no_mac_learning);
        if !skip_mac_learn {
            if let Some(mut_dev) = topo.devices.get_mut(&dev.id) {
                mut_dev.mac_table.insert(
                    (vlan_id, frame.src_mac),
                    MacTableEntry {
                        vlan_id,
                        mac: frame.src_mac,
                        interface: logical_in.clone(),
                        dynamic: true,
                    },
                );
            }
            decisions.push(format!(
                "MAC table learned {} on VLAN {vlan_id} -> {logical_in}",
                frame.src_mac
            ));
        }

        // Check if addressed to a local SVI (irb.<vlan> / vlan.<vlan>) on L3Switch
        let svi_match = dev.vlans.get(&vlan_id).and_then(|v| {
            v.l3_interface
                .as_ref()
                .and_then(|name| dev.interfaces.get(name))
        });

        let is_vrrp_svi_vmac = svi_match.is_some_and(|svi| {
            svi.is_up()
                && dev
                    .vrrp_groups
                    .iter()
                    .any(|v| v.is_master && v.interface == svi.name && frame.dst_mac == v.virtual_mac)
        });
        let is_ipv6_mcast_mac = frame.dst_mac.0[0] == 0x33 && frame.dst_mac.0[1] == 0x33;

        let is_for_svi = svi_match.is_some_and(|svi| {
            svi.is_up()
                && (frame.dst_mac == svi.mac
                    || is_vrrp_svi_vmac
                    || frame.dst_mac.is_broadcast()
                    || is_ipv6_mcast_mac)
        });

        if is_for_svi {
            if let Some(svi) = svi_match {
                let mut l3_decisions = Vec::new();
                let mut l3_outputs = Vec::new();
                let is_unicast_for_svi = frame.dst_mac == svi.mac || is_vrrp_svi_vmac;
                let mut svi_drop = None;
                // Enforce explicit ingress MTU on SVI / physical switch port
                if let Some(mtu_err) = check_frame_ingress_mtu(dev, &svi.name, frame)
                    .or_else(|| check_frame_ingress_mtu(dev, in_if, frame))
                {
                    decisions.push(mtu_err.clone());
                    if is_unicast_for_svi {
                        *dropped_reason = Some(mtu_err);
                        return;
                    }
                } else if (frame.ethertype == ETHERTYPE_MPLS || !frame.mpls_labels.is_empty())
                    && !frame.mpls_labels.is_empty()
                {
                    self.handle_mpls_frame(
                        topo,
                        dev,
                        &svi.name,
                        frame,
                        &mut l3_decisions,
                        &mut l3_outputs,
                        &mut svi_drop,
                    );
                } else {
                    self.handle_l3_payload(
                        topo,
                        dev,
                        &svi.name,
                        Some(vlan_id),
                        svi.mac,
                        frame,
                        &mut l3_decisions,
                        &mut l3_outputs,
                        &mut svi_drop,
                    );
                }
                decisions.extend(l3_decisions);
                // Any L3 reply on this SVI needs to be switched/egressed
                for (out_if, out_frame) in l3_outputs {
                    outputs.push((out_if, out_frame));
                }
                if is_unicast_for_svi {
                    *dropped_reason = svi_drop;
                    return;
                }
            }
        }

        // L2 Lookup: Unicast or Flood within VLAN (evict stale dynamic entry if egress port is down)
        let dst_entry = topo
            .devices
            .get(&dev.id)
            .and_then(|d| d.mac_table.get(&(vlan_id, frame.dst_mac)))
            .map(|e| (e.interface.clone(), e.dynamic));

        let valid_unicast = match dst_entry {
            Some((ref out_if, is_dynamic)) => {
                let port_up = if out_if.starts_with("ae") {
                    select_lag_member(topo, dev, out_if, frame, Some(vlan_id)).is_some()
                } else {
                    dev.interfaces.get(out_if).is_some_and(|i| i.is_up())
                };
                if !port_up && is_dynamic {
                    if let Some(mdev) = topo.devices.get_mut(&dev.id) {
                        mdev.mac_table.remove(&(vlan_id, frame.dst_mac));
                    }
                    None
                } else {
                    Some(out_if.clone())
                }
            }
            None => None,
        };

        if let Some(out_if) = valid_unicast {
            if out_if == in_if || out_if == logical_in {
                decisions.push("Split-horizon: dst MAC is on ingress port, dropped".into());
                return;
            }
            // Resolve aeX bundle to an eligible physical member via L2/L3/L4 flow hash (VSTP & LACP aware)
            let target_phys = if out_if.starts_with("ae") {
                if is_stp_blocking_for_vlan(dev, &out_if, Some(vlan_id)) {
                    decisions.push(format!(
                        "STP/VSTP Blocking: suppressed egress to {out_if} (VLAN {vlan_id})"
                    ));
                    return;
                }
                select_lag_member(topo, dev, &out_if, frame, Some(vlan_id))
            } else {
                Some(out_if.clone())
            };
            if let Some(phys_out) = target_phys {
                if is_stp_blocking_for_vlan(dev, &phys_out, Some(vlan_id)) {
                    decisions.push(format!(
                        "STP/VSTP Blocking: suppressed egress to {phys_out} (VLAN {vlan_id})"
                    ));
                    return;
                }
                if let Some(egress) = dev.interfaces.get(&phys_out) {
                    let eff_egress = dev
                        .lag_members
                        .get(&phys_out)
                        .and_then(|ae| dev.interfaces.get(ae))
                        .unwrap_or(egress);
                    if egress.is_up() {
                        if let Some(tagged) = build_egress_l2_frame(frame, eff_egress, vlan_id) {
                            decisions.push(format!(
                                "MAC hit: forwarding to {phys_out} (VLAN {vlan_id})"
                            ));
                            outputs.push((phys_out, tagged));
                        }
                    }
                }
            }
        } else {
            decisions.push(format!(
                "MAC miss/broadcast: flooding on VLAN {vlan_id}"
            ));
            let mut flooded_lags = std::collections::BTreeSet::new();
            for (cand_name, cand_if) in &dev.interfaces {
                if cand_name == in_if || cand_if.is_logical || !cand_if.is_up() {
                    continue;
                }
                if is_stp_blocking_for_vlan(dev, cand_name, Some(vlan_id)) {
                    continue;
                }
                let (out_port, eff_egress) = if let Some(ae) = dev.lag_members.get(cand_name) {
                    if ae == &logical_in || !flooded_lags.insert(ae.clone()) {
                        continue;
                    }
                    let Some(sel) = select_lag_member(topo, dev, ae, frame, Some(vlan_id)) else {
                        continue;
                    };
                    (sel, dev.interfaces.get(ae).unwrap_or(cand_if))
                } else {
                    (cand_name.clone(), cand_if)
                };
                if let Some(tagged) = build_egress_l2_frame(frame, eff_egress, vlan_id) {
                    outputs.push((out_port, tagged));
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn process_l3_endpoint(
        &mut self,
        topo: &mut Topology,
        dev: &Device,
        in_if: &str,
        frame: &EthernetFrame,
        decisions: &mut Vec<String>,
        outputs: &mut Vec<(String, EthernetFrame)>,
        dropped_reason: &mut Option<String>,
    ) {
        // Map physical LAG member (`ge-0/0/0`) up to routed/ROAS parent `aeX` bundle when applicable
        let base_in_if = if let Some(ae_name) = dev.lag_members.get(in_if) {
            if dev
                .interfaces
                .get(ae_name)
                .is_some_and(|i| {
                    matches!(i.port_mode, SwitchPortMode::Routed)
                        || is_roas_interface(dev, ae_name)
                })
            {
                ae_name.as_str()
            } else {
                in_if
            }
        } else {
            in_if
        };

        // Resolve sub-interface if 802.1Q tagged (router-on-a-stick: match explicit `vlan-id` first, then unit 0 `vlan-id`, then Routed fallback)
        let (effective_if, ingress_vlan) = if let Some(tag) = frame.vlan_tag {
            if let Some(resolved_sub) = resolve_roas_tagged_interface(dev, base_in_if, tag.vid) {
                decisions.push(format!(
                    "Matched 802.1Q VID={} on sub-interface {resolved_sub}",
                    tag.vid
                ));
                (resolved_sub, Some(tag.vid))
            } else {
                *dropped_reason = Some(format!(
                    "No sub-interface on {base_in_if} for 802.1Q VID={}",
                    tag.vid
                ));
                decisions.push(format!(
                    "Dropped: unconfigured VLAN tag {} on {base_in_if}",
                    tag.vid
                ));
                return;
            }
        } else {
            if dev.interfaces.get(base_in_if).is_some_and(|i| {
                matches!(i.port_mode, SwitchPortMode::Access { .. })
                    && is_roas_interface(dev, base_in_if)
            }) {
                *dropped_reason = Some(format!(
                    "Untagged frame received on 802.1Q tagged interface {base_in_if}"
                ));
                decisions.push(format!(
                    "Dropped: untagged frame on vlan-tagging interface {base_in_if}"
                ));
                return;
            }
            (base_in_if.to_string(), None)
        };

        let Some(iface) = dev.interfaces.get(&effective_if) else {
            return;
        };
        if !iface.is_up() {
            *dropped_reason = Some(format!("Interface {effective_if} is down"));
            return;
        }

        // Trap link-local LLDP PDUs on L3 interfaces (routers / AC / AP)
        if frame.dst_mac == MacAddr([0x01, 0x80, 0xc2, 0x00, 0x00, 0x0e])
            || matches!(frame.payload, L2Payload::Lldp { .. })
        {
            if let L2Payload::Lldp {
                chassis_name,
                port_name,
            } = &frame.payload
            {
                if let Some(mdev) = topo.devices.get_mut(&dev.id) {
                    mdev.lldp_neighbors.insert(
                        in_if.to_string(),
                        LldpNeighbor {
                            local_if: in_if.to_string(),
                            chassis_mac: frame.src_mac,
                            port_id: port_name.clone(),
                            system_name: chassis_name.clone(),
                        },
                    );
                }
                decisions.push(format!(
                    "LLDP neighbor recorded on {in_if}: {chassis_name} ({port_name})"
                ));
            }
            return;
        }

        let is_vrrp_vmac = dev.vrrp_groups.iter().any(|v| {
            v.is_master && v.interface == effective_if && frame.dst_mac == v.virtual_mac
        });
        let is_accepted_mac = frame.dst_mac == iface.mac
            || is_vrrp_vmac
            || frame.dst_mac.is_broadcast()
            || (frame.dst_mac.0[0] == 0x33 && frame.dst_mac.0[1] == 0x33);
        if !is_accepted_mac {
            decisions.push(format!(
                "Ignored frame: dst MAC {} != {} ({})",
                frame.dst_mac, iface.mac, effective_if
            ));
            return;
        }

        // Enforce ingress MTU when explicit MTU is configured or DF bit exceeds effective MTU
        if let Some(mtu_err) = check_frame_ingress_mtu(dev, &effective_if, frame)
            .or_else(|| check_frame_ingress_mtu(dev, base_in_if, frame))
        {
            decisions.push(mtu_err.clone());
            *dropped_reason = Some(mtu_err);
            if let L2Payload::Ipv4(ip) = &frame.payload {
                if !matches!(
                    ip.payload,
                    L3Payload::Icmp(
                        IcmpPacket::DestUnreachable
                            | IcmpPacket::TimeExceeded
                            | IcmpPacket::PacketTooBig { .. }
                    )
                ) {
                    let ingress_vrf = dev
                        .interfaces
                        .get(&effective_if)
                        .and_then(|i| i.routing_instance.as_deref());
                    let src_ip = dev
                        .interfaces
                        .get(&effective_if)
                        .and_then(|i| i.ipv4.first())
                        .map(|c| c.addr)
                        .or_else(|| dev.l3_ips_in_vrf(ingress_vrf).first().map(|(_, c)| c.addr))
                        .unwrap_or(Ipv4Addr::UNSPECIFIED);
                    if !src_ip.is_unspecified() {
                        let unreach = Ipv4Packet::new(
                            src_ip,
                            ip.src_ip,
                            64,
                            1,
                            L3Payload::Icmp(IcmpPacket::DestUnreachable),
                        );
                        let err_icmp_code = if frame.df { Some(4) } else { None };
                        if self
                            .evaluate_lo0_output_filter_v4_with_meta(
                                topo,
                                dev.id,
                                &unreach,
                                None,
                                FirewallPacketMeta {
                                    dscp: Some(0),
                                    icmp_code: err_icmp_code,
                                },
                            )
                            .is_none()
                        {
                            let mut err_meta = FrameMetaV4 {
                                icmp_embedded: Some(embedded_flow_v4(ip)),
                                icmp_code: err_icmp_code,
                                ..FrameMetaV4::default()
                            };
                            err_meta.tcp_flags = None;
                            let _ = self.forward_ip_from_device_in_vrf_with_meta(
                                topo,
                                dev,
                                ingress_vrf,
                                unreach,
                                err_meta,
                                compute_flow_hash(ip),
                                decisions,
                                outputs,
                            );
                        }
                    }
                }
            } else if let L2Payload::Ipv6(ip6) = &frame.payload {
                if !matches!(
                    ip6.payload,
                    L3Payload::Icmp(
                        IcmpPacket::DestUnreachable
                            | IcmpPacket::TimeExceeded
                            | IcmpPacket::PacketTooBig { .. }
                    )
                ) {
                    let ingress_vrf = dev
                        .interfaces
                        .get(&effective_if)
                        .and_then(|i| i.routing_instance.as_deref());
                    let eff_mtu = dev
                        .interfaces
                        .get(&effective_if)
                        .and_then(|i| i.mtu)
                        .or_else(|| dev.interfaces.get(base_in_if).and_then(|i| i.mtu))
                        .unwrap_or(1500);
                    let src_ip = dev
                        .interfaces
                        .get(&effective_if)
                        .and_then(|i| {
                            i.ipv6
                                .iter()
                                .find(|c| !c.addr.is_unicast_link_local())
                                .or_else(|| i.ipv6.first())
                        })
                        .map(|c| c.addr)
                        .or_else(|| dev.l3_ipv6s_in_vrf(ingress_vrf).first().map(|(_, c)| c.addr))
                        .unwrap_or(Ipv6Addr::UNSPECIFIED);
                    if src_ip != Ipv6Addr::UNSPECIFIED {
                        let ptb = Ipv6Packet::new(
                            src_ip,
                            ip6.src_ip,
                            64,
                            58,
                            L3Payload::Icmp(IcmpPacket::PacketTooBig {
                                mtu: u32::from(eff_mtu),
                            }),
                        );
                        if self
                            .evaluate_lo0_output_filter_v6(topo, dev.id, &ptb, None)
                            .is_none()
                        {
                            self.forward_ipv6_from_device_in_vrf_meta_flags(
                                topo,
                                dev,
                                ingress_vrf,
                                ptb,
                                None,
                                Some(embedded_flow_v6(ip6)),
                                None,
                                false,
                                0,
                                Some(0),
                                decisions,
                                outputs,
                            );
                        }
                    }
                }
            }
            return;
        }

        // Handle MPLS label-switched frames before IP inspection
        if (frame.ethertype == ETHERTYPE_MPLS || !frame.mpls_labels.is_empty())
            && !frame.mpls_labels.is_empty()
        {
            self.handle_mpls_frame(
                topo,
                dev,
                &effective_if,
                frame,
                decisions,
                outputs,
                dropped_reason,
            );
            return;
        }

        self.handle_l3_payload(
            topo,
            dev,
            &effective_if,
            ingress_vlan,
            iface.mac,
            frame,
            decisions,
            outputs,
            dropped_reason,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_mpls_frame(
        &mut self,
        topo: &mut Topology,
        dev: &Device,
        effective_if: &str,
        frame: &EthernetFrame,
        decisions: &mut Vec<String>,
        outputs: &mut Vec<(String, EthernetFrame)>,
        dropped_reason: &mut Option<String>,
    ) {
        let mut stack = frame.mpls_labels.clone();
        if stack.is_empty() {
            return;
        }
        let top = stack.remove(0);
        let no_prop = mpls_no_propagate_ttl(dev);

        // RFC 3032 / RFC 4798 (6PE): Label 2 is IPv6 Explicit Null.
        // Pop Label 2 and deliver/forward the inner IPv6 packet in global `inet6.0`
        // without requiring an explicit entry in `dev.mpls_lfib`.
        if top.label == 2 {
            if let L2Payload::Ipv6(pkt) = &frame.payload {
                // Check local global IPv6 delivery BEFORE `top.ttl <= 1`
                let local_v6_if = dev
                    .l3_ipv6s_in_vrf(None)
                    .into_iter()
                    .find(|(_, cidr)| cidr.addr == pkt.dst_ip)
                    .map(|(ifn, _)| ifn);
                if let Some(v6_if) = local_v6_if {
                    decisions.push(format!(
                        "MPLS Pop IPv6 Explicit Null (Label=2) -> local inet6.0 interface {v6_if} (MPLS TTL={})",
                        top.ttl
                    ));
                    let mut inner_pkt = pkt.clone();
                    if !no_prop {
                        inner_pkt.hop_limit = inner_pkt.hop_limit.min(top.ttl);
                    }
                    let local_mac = dev
                        .interfaces
                        .get(&v6_if)
                        .map(|i| i.mac)
                        .unwrap_or(MacAddr::ZERO);
                    let mut unwrapped = EthernetFrame::new(
                        frame.id,
                        frame.src_mac,
                        local_mac,
                        None,
                        ETHERTYPE_IPV6,
                        L2Payload::Ipv6(inner_pkt),
                    );
                    unwrapped.l3_data_bytes = frame.l3_data_bytes;
                    unwrapped.icmp_embedded_v4 = frame.icmp_embedded_v4;
                    unwrapped.icmp_embedded_v6 = frame.icmp_embedded_v6;
                    unwrapped.tcp_flags = frame.tcp_flags;
                    unwrapped.esp = frame.esp.clone();
                    unwrapped.inner_esp_payload = frame.inner_esp_payload.clone();
                    unwrapped.inner_esp_meta = frame.inner_esp_meta.clone();
                    unwrapped.df = frame.df;
                    unwrapped.dscp = frame.dscp;
                    unwrapped.icmp_code = frame.icmp_code;
                    self.handle_l3_payload(
                        topo,
                        dev,
                        &v6_if,
                        None,
                        local_mac,
                        &unwrapped,
                        decisions,
                        outputs,
                        dropped_reason,
                    );
                    return;
                }
                if top.ttl <= 1 {
                    let msg = format!(
                        "MPLS IPv6 Explicit Null TTL expired at {} (label 2) -> dropped",
                        dev.name
                    );
                    decisions.push(msg.clone());
                    *dropped_reason = Some(msg);
                    let v6s = dev.l3_ipv6s_in_vrf(None);
                    let src_ip = v6s
                        .iter()
                        .find(|(_, c)| !c.addr.is_unicast_link_local())
                        .or_else(|| v6s.first())
                        .map(|(_, c)| c.addr)
                        .unwrap_or(Ipv6Addr::UNSPECIFIED);
                    if src_ip != Ipv6Addr::UNSPECIFIED {
                        let te = Ipv6Packet::new(
                            src_ip,
                            pkt.src_ip,
                            64,
                            58,
                            L3Payload::Icmp(IcmpPacket::TimeExceeded),
                        );
                        if self
                            .evaluate_lo0_output_filter_v6(topo, dev.id, &te, None)
                            .is_none()
                        {
                            self.forward_ipv6_from_device_in_vrf_meta(
                                topo,
                                dev,
                                None,
                                te,
                                None,
                                Some(embedded_flow_v6(pkt)),
                                decisions,
                                outputs,
                            );
                        }
                    }
                    return;
                }
                let mut inner_pkt = pkt.clone();
                if !no_prop {
                    inner_pkt.hop_limit = inner_pkt.hop_limit.min(top.ttl);
                }
                if inner_pkt.hop_limit <= 1 {
                    let msg = format!(
                        "IPv6 Hop Limit expired after MPLS Explicit Null (Label=2) at {} -> sending ICMPv6 Time Exceeded",
                        dev.name
                    );
                    decisions.push(msg);
                    let v6s = dev.l3_ipv6s_in_vrf(None);
                    let src_ip = v6s
                        .iter()
                        .find(|(_, c)| !c.addr.is_unicast_link_local())
                        .or_else(|| v6s.first())
                        .map(|(_, c)| c.addr)
                        .unwrap_or(Ipv6Addr::UNSPECIFIED);
                    if src_ip != Ipv6Addr::UNSPECIFIED {
                        let te = Ipv6Packet::new(
                            src_ip,
                            inner_pkt.src_ip,
                            64,
                            58,
                            L3Payload::Icmp(IcmpPacket::TimeExceeded),
                        );
                        if self
                            .evaluate_lo0_output_filter_v6(topo, dev.id, &te, None)
                            .is_none()
                        {
                            self.forward_ipv6_from_device_in_vrf_meta(
                                topo,
                                dev,
                                None,
                                te,
                                None,
                                Some(embedded_flow_v6(&inner_pkt)),
                                decisions,
                                outputs,
                            );
                        }
                    }
                    return;
                }
                inner_pkt.hop_limit -= 1;
                decisions.push(format!(
                    "MPLS Pop IPv6 Explicit Null (Label=2) -> inet6.0 IPv6 lookup (MPLS TTL={}, HopLimit={})",
                    top.ttl, inner_pkt.hop_limit
                ));
                if !self.forward_ipv6_from_device_in_vrf_meta_flags(
                    topo,
                    dev,
                    None,
                    inner_pkt,
                    frame.l3_data_bytes,
                    frame.icmp_embedded_v6,
                    frame.tcp_flags,
                    frame.df,
                    frame.dscp,
                    frame.icmp_code,
                    decisions,
                    outputs,
                ) {
                    *dropped_reason = Some(format!("No IPv6 route in inet6.0 to {}", pkt.dst_ip));
                }
                return;
            }
        }

        let Some(lfib) = dev.mpls_lfib.get(&top.label) else {
            let msg = format!("MPLS label {} not in LFIB -> dropped", top.label);
            decisions.push(msg.clone());
            *dropped_reason = Some(msg);
            return;
        };
        match &lfib.action {
            MplsAction::Swap {
                out_label,
                next_hop_ip,
                egress_if,
            } => {
                if top.ttl <= 1 {
                    let msg = format!(
                        "MPLS TTL expired at {} (label {}) -> dropped",
                        dev.name, top.label
                    );
                    decisions.push(msg.clone());
                    *dropped_reason = Some(msg);
                    if let L2Payload::Ipv4(pkt) = &frame.payload {
                        let src_ip = dev
                            .interfaces
                            .get(effective_if)
                            .and_then(|i| i.ipv4.first())
                            .map(|c| c.addr)
                            .or_else(|| dev.primary_l3_ips().first().map(|(_, c)| c.addr))
                            .unwrap_or(Ipv4Addr::UNSPECIFIED);
                        if !src_ip.is_unspecified() {
                            let te_pkt = Ipv4Packet::new(
                                src_ip,
                                pkt.src_ip,
                                64,
                                1,
                                L3Payload::Icmp(IcmpPacket::TimeExceeded),
                            );
                            if self
                                .evaluate_lo0_output_filter_v4(topo, dev.id, &te_pkt, None)
                                .is_none()
                            {
                                let _ = self.forward_ip_from_device_in_vrf_meta(
                                    topo,
                                    dev,
                                    None,
                                    te_pkt,
                                    None,
                                    Some(embedded_flow_v4(pkt)),
                                    decisions,
                                    outputs,
                                );
                            }
                        }
                    } else if let L2Payload::Ipv6(pkt) = &frame.payload {
                        let src_ip = dev
                            .interfaces
                            .get(effective_if)
                            .and_then(|i| {
                                i.ipv6
                                    .iter()
                                    .find(|c| !c.addr.is_unicast_link_local())
                                    .or_else(|| i.ipv6.first())
                            })
                            .map(|c| c.addr)
                            .or_else(|| dev.primary_l3_ipv6s().first().map(|(_, c)| c.addr))
                            .unwrap_or(Ipv6Addr::UNSPECIFIED);
                        if src_ip != Ipv6Addr::UNSPECIFIED {
                            let te_pkt = Ipv6Packet::new(
                                src_ip,
                                pkt.src_ip,
                                64,
                                58,
                                L3Payload::Icmp(IcmpPacket::TimeExceeded),
                            );
                            if self
                                .evaluate_lo0_output_filter_v6(topo, dev.id, &te_pkt, None)
                                .is_none()
                            {
                                self.forward_ipv6_from_device_in_vrf_meta(
                                    topo,
                                    dev,
                                    None,
                                    te_pkt,
                                    None,
                                    Some(embedded_flow_v6(pkt)),
                                    decisions,
                                    outputs,
                                );
                            }
                        }
                    }
                    return;
                }
                decisions.push(format!(
                    "MPLS Swap label {} -> {} via {} ({}) (TTL={})",
                    top.label,
                    out_label,
                    egress_if,
                    next_hop_ip,
                    top.ttl - 1
                ));
                let mut out_stack = Vec::with_capacity(stack.len() + 1);
                out_stack.push(MplsLabel {
                    label: *out_label,
                    exp: top.exp,
                    bos: stack.is_empty(),
                    ttl: top.ttl - 1,
                });
                out_stack.extend(stack);
                if let L2Payload::Ipv4(pkt) = &frame.payload {
                    self.forward_mpls_frame(
                        topo,
                        dev,
                        egress_if,
                        *next_hop_ip,
                        out_stack,
                        pkt.clone(),
                        FrameMetaV4::from_frame(frame),
                        decisions,
                        outputs,
                    );
                } else if let L2Payload::Ipv6(pkt) = &frame.payload {
                    self.forward_mpls_frame_v6(
                        topo,
                        dev,
                        egress_if,
                        *next_hop_ip,
                        out_stack,
                        pkt.clone(),
                        FrameMetaV4::from_frame(frame),
                        decisions,
                        outputs,
                    );
                }
            }
            MplsAction::Pop {
                next_hop_ip,
                egress_if,
            } => {
                // Check local global IPv6 delivery BEFORE `top.ttl <= 1` when popping the last label
                if stack.is_empty() {
                    if let L2Payload::Ipv6(pkt) = &frame.payload {
                        let local_v6_if = dev
                            .l3_ipv6s_in_vrf(None)
                            .into_iter()
                            .find(|(_, cidr)| cidr.addr == pkt.dst_ip)
                            .map(|(ifn, _)| ifn);
                        if let Some(v6_if) = local_v6_if {
                            decisions.push(format!(
                                "MPLS Pop label {} -> local inet6.0 interface {v6_if} (MPLS TTL={})",
                                top.label, top.ttl
                            ));
                            let mut inner_pkt = pkt.clone();
                            if !no_prop {
                                inner_pkt.hop_limit = inner_pkt.hop_limit.min(top.ttl);
                            }
                            let local_mac = dev
                                .interfaces
                                .get(&v6_if)
                                .map(|i| i.mac)
                                .unwrap_or(MacAddr::ZERO);
                            let mut unwrapped = EthernetFrame::new(
                                frame.id,
                                frame.src_mac,
                                local_mac,
                                None,
                                ETHERTYPE_IPV6,
                                L2Payload::Ipv6(inner_pkt),
                            );
                            unwrapped.l3_data_bytes = frame.l3_data_bytes;
                            unwrapped.icmp_embedded_v4 = frame.icmp_embedded_v4;
                            unwrapped.icmp_embedded_v6 = frame.icmp_embedded_v6;
                            unwrapped.tcp_flags = frame.tcp_flags;
                            unwrapped.esp = frame.esp.clone();
                            unwrapped.inner_esp_payload = frame.inner_esp_payload.clone();
                            unwrapped.inner_esp_meta = frame.inner_esp_meta.clone();
                            unwrapped.df = frame.df;
                            unwrapped.dscp = frame.dscp;
                            unwrapped.icmp_code = frame.icmp_code;
                            self.handle_l3_payload(
                                topo,
                                dev,
                                &v6_if,
                                None,
                                local_mac,
                                &unwrapped,
                                decisions,
                                outputs,
                                dropped_reason,
                            );
                            return;
                        }
                    }
                }
                if top.ttl <= 1 {
                    let msg = format!(
                        "MPLS TTL expired at {} (Pop label {}) -> dropped",
                        dev.name, top.label
                    );
                    decisions.push(msg.clone());
                    *dropped_reason = Some(msg);
                    if let L2Payload::Ipv4(pkt) = &frame.payload {
                        let src_ip = dev
                            .interfaces
                            .get(effective_if)
                            .and_then(|i| i.ipv4.first())
                            .map(|c| c.addr)
                            .or_else(|| dev.primary_l3_ips().first().map(|(_, c)| c.addr))
                            .unwrap_or(Ipv4Addr::UNSPECIFIED);
                        if !src_ip.is_unspecified() {
                            let te_pkt = Ipv4Packet::new(
                                src_ip,
                                pkt.src_ip,
                                64,
                                1,
                                L3Payload::Icmp(IcmpPacket::TimeExceeded),
                            );
                            if self
                                .evaluate_lo0_output_filter_v4(topo, dev.id, &te_pkt, None)
                                .is_none()
                            {
                                let _ = self.forward_ip_from_device_in_vrf_meta(
                                    topo,
                                    dev,
                                    None,
                                    te_pkt,
                                    None,
                                    Some(embedded_flow_v4(pkt)),
                                    decisions,
                                    outputs,
                                );
                            }
                        }
                    } else if let L2Payload::Ipv6(pkt) = &frame.payload {
                        let src_ip = dev
                            .interfaces
                            .get(effective_if)
                            .and_then(|i| {
                                i.ipv6
                                    .iter()
                                    .find(|c| !c.addr.is_unicast_link_local())
                                    .or_else(|| i.ipv6.first())
                            })
                            .map(|c| c.addr)
                            .or_else(|| dev.primary_l3_ipv6s().first().map(|(_, c)| c.addr))
                            .unwrap_or(Ipv6Addr::UNSPECIFIED);
                        if src_ip != Ipv6Addr::UNSPECIFIED {
                            let te_pkt = Ipv6Packet::new(
                                src_ip,
                                pkt.src_ip,
                                64,
                                58,
                                L3Payload::Icmp(IcmpPacket::TimeExceeded),
                            );
                            if self
                                .evaluate_lo0_output_filter_v6(topo, dev.id, &te_pkt, None)
                                .is_none()
                            {
                                self.forward_ipv6_from_device_in_vrf_meta(
                                    topo,
                                    dev,
                                    None,
                                    te_pkt,
                                    None,
                                    Some(embedded_flow_v6(pkt)),
                                    decisions,
                                    outputs,
                                );
                            }
                        }
                    }
                    return;
                }
                let out_ttl = top.ttl - 1;
                if let Some(inner_label) = stack.first_mut() {
                    if !no_prop {
                        // RFC 3443: never inflate inner label TTL above its existing value
                        inner_label.ttl = inner_label.ttl.min(out_ttl);
                    }
                }
                decisions.push(format!(
                    "MPLS Pop/PHP label {} -> forwarding via {} ({}) (TTL={out_ttl})",
                    top.label, egress_if, next_hop_ip
                ));
                if let L2Payload::Ipv4(pkt) = &frame.payload {
                    let mut out_pkt = pkt.clone();
                    if stack.is_empty() && !no_prop {
                        // RFC 3443: never inflate inner IP TTL when `no-propagate-ttl` pushed 255
                        out_pkt.ttl = out_pkt.ttl.min(out_ttl);
                    }
                    self.forward_mpls_frame(
                        topo,
                        dev,
                        egress_if,
                        *next_hop_ip,
                        stack,
                        out_pkt,
                        FrameMetaV4::from_frame(frame),
                        decisions,
                        outputs,
                    );
                } else if let L2Payload::Ipv6(pkt) = &frame.payload {
                    let mut out_pkt = pkt.clone();
                    if stack.is_empty() && !no_prop {
                        // RFC 3443: never inflate inner IPv6 Hop Limit when `no-propagate-ttl` pushed 255
                        out_pkt.hop_limit = out_pkt.hop_limit.min(out_ttl);
                    }
                    self.forward_mpls_frame_v6(
                        topo,
                        dev,
                        egress_if,
                        *next_hop_ip,
                        stack,
                        out_pkt,
                        FrameMetaV4::from_frame(frame),
                        decisions,
                        outputs,
                    );
                }
            }
            MplsAction::PopVrf { vrf_name, .. } => {
                // P0-10: Check if destination IP is a local VRF interface IP (or VRRP Master VIP in this VRF)
                // BEFORE checking `top.ttl <= 1` so TTL=1 packets addressed to PE's own VRF IP deliver locally!
                if let L2Payload::Ipv4(pkt) = &frame.payload {
                    let local_vrf_if = dev
                        .l3_ips_in_vrf(Some(vrf_name.as_str()))
                        .into_iter()
                        .find(|(_, cidr)| cidr.addr == pkt.dst_ip)
                        .map(|(ifn, _)| ifn)
                        .or_else(|| {
                            dev.vrrp_groups
                                .iter()
                                .find(|v| {
                                    v.is_master
                                        && v.virtual_ip == pkt.dst_ip
                                        && dev.interfaces.get(&v.interface).is_some_and(|i| {
                                            i.routing_instance.as_deref() == Some(vrf_name.as_str())
                                        })
                                })
                                .map(|v| v.interface.clone())
                        });
                    if let Some(vrf_if) = local_vrf_if {
                        decisions.push(format!(
                            "MPLS Pop VPN label {} -> local VRF '{vrf_name}' interface {vrf_if} (MPLS TTL={})",
                            top.label, top.ttl
                        ));
                        let mut inner_pkt = pkt.clone();
                        if !no_prop {
                            inner_pkt.ttl = inner_pkt.ttl.min(top.ttl);
                        }
                        let local_mac = dev
                            .interfaces
                            .get(&vrf_if)
                            .map(|i| i.mac)
                            .unwrap_or(MacAddr::ZERO);
                        let mut unwrapped = EthernetFrame::new(
                            frame.id,
                            frame.src_mac,
                            local_mac,
                            None,
                            ETHERTYPE_IPV4,
                            L2Payload::Ipv4(inner_pkt),
                        );
                        unwrapped.l3_data_bytes = frame.l3_data_bytes;
                        unwrapped.icmp_embedded_v4 = frame.icmp_embedded_v4;
                        unwrapped.icmp_embedded_v6 = frame.icmp_embedded_v6;
                        unwrapped.tcp_flags = frame.tcp_flags;
                        unwrapped.esp = frame.esp.clone();
                        unwrapped.inner_esp_payload = frame.inner_esp_payload.clone();
                        unwrapped.inner_esp_meta = frame.inner_esp_meta.clone();
                        unwrapped.df = frame.df;
                        unwrapped.dscp = frame.dscp;
                        unwrapped.icmp_code = frame.icmp_code;
                        self.handle_l3_payload(
                            topo,
                            dev,
                            &vrf_if,
                            None,
                            local_mac,
                            &unwrapped,
                            decisions,
                            outputs,
                            dropped_reason,
                        );
                        return;
                    }
                } else if let L2Payload::Ipv6(pkt) = &frame.payload {
                    let local_vrf_if = dev
                        .l3_ipv6s_in_vrf(Some(vrf_name.as_str()))
                        .into_iter()
                        .find(|(_, cidr)| cidr.addr == pkt.dst_ip)
                        .map(|(ifn, _)| ifn);
                    if let Some(vrf_if) = local_vrf_if {
                        decisions.push(format!(
                            "MPLS PopVrf VPN label {} -> local VRF '{vrf_name}' IPv6 interface {vrf_if} (MPLS TTL={})",
                            top.label, top.ttl
                        ));
                        let mut inner_pkt = pkt.clone();
                        if !no_prop {
                            inner_pkt.hop_limit = inner_pkt.hop_limit.min(top.ttl);
                        }
                        let local_mac = dev
                            .interfaces
                            .get(&vrf_if)
                            .map(|i| i.mac)
                            .unwrap_or(MacAddr::ZERO);
                        let mut unwrapped = EthernetFrame::new(
                            frame.id,
                            frame.src_mac,
                            local_mac,
                            None,
                            ETHERTYPE_IPV6,
                            L2Payload::Ipv6(inner_pkt),
                        );
                        unwrapped.l3_data_bytes = frame.l3_data_bytes;
                        unwrapped.icmp_embedded_v4 = frame.icmp_embedded_v4;
                        unwrapped.icmp_embedded_v6 = frame.icmp_embedded_v6;
                        unwrapped.tcp_flags = frame.tcp_flags;
                        unwrapped.esp = frame.esp.clone();
                        unwrapped.inner_esp_payload = frame.inner_esp_payload.clone();
                        unwrapped.inner_esp_meta = frame.inner_esp_meta.clone();
                        unwrapped.df = frame.df;
                        unwrapped.dscp = frame.dscp;
                        unwrapped.icmp_code = frame.icmp_code;
                        self.handle_l3_payload(
                            topo,
                            dev,
                            &vrf_if,
                            None,
                            local_mac,
                            &unwrapped,
                            decisions,
                            outputs,
                            dropped_reason,
                        );
                        return;
                    }
                }
                if top.ttl <= 1 {
                    let msg = format!(
                        "MPLS VPN TTL expired at {} (label {}) -> dropped",
                        dev.name, top.label
                    );
                    decisions.push(msg.clone());
                    *dropped_reason = Some(msg);
                    if let L2Payload::Ipv4(pkt) = &frame.payload {
                        let src_ip = dev
                            .l3_ips_in_vrf(Some(vrf_name.as_str()))
                            .first()
                            .map(|(_, c)| c.addr)
                            .or_else(|| dev.primary_l3_ips().first().map(|(_, c)| c.addr))
                            .unwrap_or(Ipv4Addr::UNSPECIFIED);
                        if !src_ip.is_unspecified() {
                            let te_pkt = Ipv4Packet::new(
                                src_ip,
                                pkt.src_ip,
                                64,
                                1,
                                L3Payload::Icmp(IcmpPacket::TimeExceeded),
                            );
                            if self
                                .evaluate_lo0_output_filter_v4(topo, dev.id, &te_pkt, None)
                                .is_none()
                            {
                                let _ = self.forward_ip_from_device_in_vrf_meta(
                                    topo,
                                    dev,
                                    Some(vrf_name.as_str()),
                                    te_pkt,
                                    None,
                                    Some(embedded_flow_v4(pkt)),
                                    decisions,
                                    outputs,
                                );
                            }
                        }
                    } else if let L2Payload::Ipv6(pkt) = &frame.payload {
                        let v6s = dev.l3_ipv6s_in_vrf(Some(vrf_name.as_str()));
                        let src_ip = v6s
                            .iter()
                            .find(|(_, c)| !c.addr.is_unicast_link_local())
                            .or_else(|| v6s.first())
                            .map(|(_, c)| c.addr)
                            .or_else(|| dev.primary_l3_ipv6s().first().map(|(_, c)| c.addr))
                            .unwrap_or(Ipv6Addr::UNSPECIFIED);
                        if src_ip != Ipv6Addr::UNSPECIFIED {
                            let te_pkt = Ipv6Packet::new(
                                src_ip,
                                pkt.src_ip,
                                64,
                                58,
                                L3Payload::Icmp(IcmpPacket::TimeExceeded),
                            );
                            if self
                                .evaluate_lo0_output_filter_v6(topo, dev.id, &te_pkt, None)
                                .is_none()
                            {
                                self.forward_ipv6_from_device_in_vrf_meta(
                                    topo,
                                    dev,
                                    Some(vrf_name.as_str()),
                                    te_pkt,
                                    None,
                                    Some(embedded_flow_v6(pkt)),
                                    decisions,
                                    outputs,
                                );
                            }
                        }
                    }
                    return;
                }
                if let L2Payload::Ipv4(pkt) = &frame.payload {
                    decisions.push(format!(
                        "MPLS Pop VPN label {} -> VRF '{vrf_name}' IPv4 lookup (MPLS TTL={})",
                        top.label, top.ttl
                    ));
                    let mut inner_pkt = pkt.clone();
                    if !no_prop {
                        // RFC 3443: use min(inner_ip_ttl, mpls_ttl) so `no-propagate-ttl` never inflates IP TTL
                        inner_pkt.ttl = inner_pkt.ttl.min(top.ttl);
                    }
                    if inner_pkt.ttl <= 1 {
                        let msg = format!(
                            "IPv4 TTL expired after MPLS PopVrf at {} -> sending ICMP Time Exceeded",
                            dev.name
                        );
                        decisions.push(msg);
                        let src_ip = dev
                            .l3_ips_in_vrf(Some(vrf_name.as_str()))
                            .first()
                            .map(|(_, c)| c.addr)
                            .or_else(|| dev.primary_l3_ips().first().map(|(_, c)| c.addr))
                            .unwrap_or(Ipv4Addr::UNSPECIFIED);
                        if !src_ip.is_unspecified() {
                            let te_pkt = Ipv4Packet::new(
                                src_ip,
                                inner_pkt.src_ip,
                                64,
                                1,
                                L3Payload::Icmp(IcmpPacket::TimeExceeded),
                            );
                            if self
                                .evaluate_lo0_output_filter_v4(topo, dev.id, &te_pkt, None)
                                .is_none()
                            {
                                let _ = self.forward_ip_from_device_in_vrf_meta(
                                    topo,
                                    dev,
                                    Some(vrf_name.as_str()),
                                    te_pkt,
                                    None,
                                    Some(embedded_flow_v4(&inner_pkt)),
                                    decisions,
                                    outputs,
                                );
                            }
                        }
                        return;
                    }
                    inner_pkt.ttl -= 1;
                    if let Err(err) = self.forward_ip_from_device_in_vrf_with_meta(
                        topo,
                        dev,
                        Some(vrf_name.as_str()),
                        inner_pkt.clone(),
                        FrameMetaV4::from_frame(frame),
                        compute_flow_hash(&inner_pkt),
                        decisions,
                        outputs,
                    ) {
                        *dropped_reason = Some(err);
                    }
                } else if let L2Payload::Ipv6(pkt) = &frame.payload {
                    decisions.push(format!(
                        "MPLS PopVrf VPN label {} -> VRF '{vrf_name}' IPv6 lookup (MPLS TTL={})",
                        top.label, top.ttl
                    ));
                    let mut inner_pkt = pkt.clone();
                    if !no_prop {
                        inner_pkt.hop_limit = inner_pkt.hop_limit.min(top.ttl);
                    }
                    if inner_pkt.hop_limit <= 1 {
                        let msg = format!(
                            "IPv6 Hop Limit expired after MPLS PopVrf at {} -> sending ICMPv6 Time Exceeded",
                            dev.name
                        );
                        decisions.push(msg);
                        let v6s = dev.l3_ipv6s_in_vrf(Some(vrf_name.as_str()));
                        let src_ip = v6s
                            .iter()
                            .find(|(_, c)| !c.addr.is_unicast_link_local())
                            .or_else(|| v6s.first())
                            .map(|(_, c)| c.addr)
                            .or_else(|| dev.primary_l3_ipv6s().first().map(|(_, c)| c.addr))
                            .unwrap_or(Ipv6Addr::UNSPECIFIED);
                        if src_ip != Ipv6Addr::UNSPECIFIED {
                            let te_pkt = Ipv6Packet::new(
                                src_ip,
                                inner_pkt.src_ip,
                                64,
                                58,
                                L3Payload::Icmp(IcmpPacket::TimeExceeded),
                            );
                            if self
                                .evaluate_lo0_output_filter_v6(topo, dev.id, &te_pkt, None)
                                .is_none()
                            {
                                self.forward_ipv6_from_device_in_vrf_meta(
                                    topo,
                                    dev,
                                    Some(vrf_name.as_str()),
                                    te_pkt,
                                    None,
                                    Some(embedded_flow_v6(&inner_pkt)),
                                    decisions,
                                    outputs,
                                );
                            }
                        }
                        return;
                    }
                    inner_pkt.hop_limit -= 1;
                    if !self.forward_ipv6_from_device_in_vrf_meta_flags(
                        topo,
                        dev,
                        Some(vrf_name.as_str()),
                        inner_pkt,
                        frame.l3_data_bytes,
                        frame.icmp_embedded_v6,
                        frame.tcp_flags,
                        frame.df,
                        frame.dscp,
                        frame.icmp_code,
                        decisions,
                        outputs,
                    ) {
                        *dropped_reason = Some(format!(
                            "No IPv6 route in VRF '{vrf_name}' to {}",
                            pkt.dst_ip
                        ));
                    }
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_l3_payload(
        &mut self,
        topo: &mut Topology,
        dev: &Device,
        logical_if: &str,
        ingress_vlan: Option<u16>,
        local_mac: MacAddr,
        frame: &EthernetFrame,
        decisions: &mut Vec<String>,
        outputs: &mut Vec<(String, EthernetFrame)>,
        dropped_reason: &mut Option<String>,
    ) {
        self.handle_l3_payload_inner(
            topo,
            dev,
            logical_if,
            ingress_vlan,
            local_mac,
            frame,
            false,
            decisions,
            outputs,
            dropped_reason,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_l3_payload_inner(
        &mut self,
        topo: &mut Topology,
        dev: &Device,
        logical_if: &str,
        ingress_vlan: Option<u16>,
        local_mac: MacAddr,
        frame: &EthernetFrame,
        from_ipsec_decap: bool,
        decisions: &mut Vec<String>,
        outputs: &mut Vec<(String, EthernetFrame)>,
        dropped_reason: &mut Option<String>,
    ) {
        match &frame.payload {
            L2Payload::Arp(arp) => {
                // Record sender in ARP table and interface-scoped ARP cache (VRF isolation)
                if let Some(mdev) = topo.devices.get_mut(&dev.id) {
                    mdev.arp_table.insert(
                        arp.sender_ip,
                        ArpEntry {
                            ip: arp.sender_ip,
                            mac: arp.sender_mac,
                            interface: logical_if.to_string(),
                        },
                    );
                    mdev.arp_cache_by_if
                        .insert((logical_if.to_string(), arp.sender_ip), arp.sender_mac);
                }

                match arp.op {
                    ArpOp::Request => {
                        // P0-5: Strictly disable silent automatic Proxy-ARP.
                        // Only answer Proxy-ARP when `security nat proxy-arp` or interface `proxy-arp` is configured.
                        let proxy_arp_match = dev
                            .security
                            .proxy_arp_matches(logical_if, arp.target_ip)
                            || matches_iface_proxy_arp(dev, logical_if, arp.target_ip);
                        let target_is_local = dev
                            .interfaces
                            .get(logical_if)
                            .is_some_and(|i| i.ipv4.iter().any(|c| c.addr == arp.target_ip))
                            || dev.vrrp_groups.iter().any(|v| {
                                v.is_master
                                    && v.interface == logical_if
                                    && v.virtual_ip == arp.target_ip
                            })
                            || proxy_arp_match;
                        let reply_mac = dev
                            .vrrp_groups
                            .iter()
                            .find(|v| {
                                v.is_master
                                    && v.interface == logical_if
                                    && v.virtual_ip == arp.target_ip
                            })
                            .map(|v| v.virtual_mac)
                            .unwrap_or(local_mac);
                        if target_is_local {
                            decisions.push(format!(
                                "ARP Request for local IP {} -> sending ARP Reply ({reply_mac})",
                                arp.target_ip
                            ));
                            let reply = EthernetFrame::new(
                                self.alloc_frame_id(),
                                reply_mac,
                                arp.sender_mac,
                                None,
                                ETHERTYPE_ARP,
                                L2Payload::Arp(ArpPacket {
                                    op: ArpOp::Reply,
                                    sender_mac: reply_mac,
                                    sender_ip: arp.target_ip,
                                    target_mac: arp.sender_mac,
                                    target_ip: arp.sender_ip,
                                }),
                            );
                            self.push_reply_to_l2(
                                topo,
                                dev,
                                logical_if,
                                ingress_vlan,
                                reply,
                                decisions,
                                outputs,
                            );
                        } else {
                            decisions.push(format!(
                                "ARP Request for {} ignored (not local on {logical_if})",
                                arp.target_ip
                            ));
                        }
                    }
                    ArpOp::Reply => {
                        decisions.push(format!(
                            "ARP Reply learned: {} -> {}",
                            arp.sender_ip, arp.sender_mac
                        ));
                        // Flush pending packets queued strictly on this interface (or unit-0 alias) for this next-hop
                        let mut pending = self
                            .pending_arp
                            .remove(&(dev.id, logical_if.to_string(), arp.sender_ip))
                            .unwrap_or_default();
                        let norm_if = logical_if.strip_suffix(".0").unwrap_or(logical_if);
                        if norm_if != logical_if {
                            if let Some(more) =
                                self.pending_arp
                                    .remove(&(dev.id, norm_if.to_string(), arp.sender_ip))
                            {
                                pending.extend(more);
                            }
                        } else {
                            let dot0 = format!("{logical_if}.0");
                            if let Some(more) =
                                self.pending_arp.remove(&(dev.id, dot0, arp.sender_ip))
                            {
                                pending.extend(more);
                            }
                        }
                        for p in pending {
                            let fid = self.alloc_frame_id();
                            let ethertype = if !p.mpls_labels.is_empty() {
                                ETHERTYPE_MPLS
                            } else if matches!(p.payload, L2Payload::Ipv6(_)) {
                                ETHERTYPE_IPV6
                            } else {
                                ETHERTYPE_IPV4
                            };
                            let mut base = EthernetFrame::new(
                                fid,
                                local_mac,
                                arp.sender_mac,
                                None,
                                ethertype,
                                p.payload,
                            );
                            base.mpls_labels = p.mpls_labels;
                            p.meta.apply_to(&mut base);
                            if is_svi_if(&p.egress_if) {
                                self.svi_switch_egress(
                                    topo,
                                    dev.id,
                                    p.egress_vlan.unwrap_or(1),
                                    base,
                                    decisions,
                                    outputs,
                                );
                            } else {
                                let mut out_frame = base;
                                out_frame.vlan_tag =
                                    p.egress_vlan.map(|vid| Dot1QTag { vid, pcp: 0 });
                                outputs.push((p.egress_if, out_frame));
                            }
                        }
                    }
                }
            }
            L2Payload::Ipv4(ip) => {
                // P0-2: Enforce IPsec `traffic-selector` / `proxy-identity` on inbound `st0.x` tunnel frames
                if logical_if.starts_with("st0.") {
                    if let Some(vpn) = dev
                        .security
                        .ipsec_vpns
                        .values()
                        .find(|v| v.bind_interface.as_deref() == Some(logical_if))
                    {
                        if !dev
                            .security
                            .ipsec_traffic_selector_allows_inbound(&vpn.name, ip.src_ip, ip.dst_ip)
                        {
                            let msg = format!(
                                "IPsec VPN '{}' traffic-selector denied inbound {} -> {} on {logical_if}",
                                vpn.name, ip.src_ip, ip.dst_ip
                            );
                            decisions.push(msg.clone());
                            *dropped_reason = Some(msg);
                            return;
                        }
                    }
                }
                let ingress_vrf = dev
                    .interfaces
                    .get(logical_if)
                    .and_then(|i| i.routing_instance.as_deref());
                let pkt_bytes_v4 = u64::from(frame.l3_data_bytes.unwrap_or(56)) + 28;
                let mut fbf_vrf: Option<String> = None;
                let mut filter_packet_mode = false;

                // Evaluate ingress Junos stateless firewall filter if configured on logical_if
                // (skipped on policy-based IPsec decapsulation re-entry; outer ESP already passed WAN filter)
                if !from_ipsec_decap {
                if let Some(fname) = dev
                    .interfaces
                    .get(logical_if)
                    .and_then(|i| i.filter_input.as_ref())
                {
                    if let Some(filter) = dev.firewall_filters.get(fname) {
                        let eval = self.eval_firewall_v4(
                            topo,
                            dev,
                            filter,
                            ip.src_ip,
                            ip.dst_ip,
                            ip.protocol,
                            &ip.payload,
                            frame.tcp_flags,
                            pkt_bytes_v4,
                            FirewallPacketMeta {
                                dscp: Some(frame.dscp),
                                icmp_code: effective_icmp_code(&ip.payload, frame.icmp_code),
                            },
                        );
                        if eval.action != FirewallActionKind::Accept {
                            let msg = format!(
                                "Junos firewall '{fname}' on {logical_if} {:?} {} -> {}",
                                eval.action, ip.src_ip, ip.dst_ip
                            );
                            decisions.push(msg.clone());
                            *dropped_reason = Some(msg);
                            if eval.action == FirewallActionKind::Reject
                                && !matches!(
                                    ip.payload,
                                    L3Payload::Icmp(
                                        IcmpPacket::DestUnreachable | IcmpPacket::TimeExceeded
                                    )
                                )
                            {
                                let src_ip = dev
                                    .interfaces
                                    .get(logical_if)
                                    .and_then(|i| i.ipv4.first())
                                    .map(|c| c.addr)
                                    .or_else(|| dev.primary_l3_ips().first().map(|(_, c)| c.addr))
                                    .unwrap_or(Ipv4Addr::UNSPECIFIED);
                                if !src_ip.is_unspecified() {
                                    let unreach = Ipv4Packet::new(
                                        src_ip,
                                        ip.src_ip,
                                        64,
                                        1,
                                        L3Payload::Icmp(IcmpPacket::DestUnreachable),
                                    );
                                    if self
                                        .evaluate_lo0_output_filter_v4(topo, dev.id, &unreach, None)
                                        .is_none()
                                    {
                                        let _ = self.forward_ip_from_device_in_vrf_meta(
                                            topo,
                                            dev,
                                            ingress_vrf,
                                            unreach,
                                            None,
                                            Some(embedded_flow_v4(ip)),
                                            decisions,
                                            outputs,
                                        );
                                    }
                                }
                            }
                            return;
                        }
                        if let Some(ri) = eval.routing_instance {
                            decisions.push(format!(
                                "Junos FBF filter '{fname}' redirected to routing-instance '{ri}'"
                            ));
                            fbf_vrf = Some(ri);
                        }
                        if eval.packet_mode {
                            decisions.push(format!(
                                "Junos firewall '{fname}' set packet-mode bypass"
                            ));
                            filter_packet_mode = true;
                        }
                    }
                }
                }

                // Handle broadcast/local DHCP packets on client/server PCs & Junos DHCP Server / Relay
                // (Allow unicast relayed DHCP and unicast Release destined elsewhere to be L3-forwarded by transit routers!)
                if ip.protocol != 50 {
                if let L3Payload::Dhcp(dhcp) = &ip.payload {
                    let dhcp_dst_is_local = dev
                        .l3_ips_in_vrf(ingress_vrf)
                        .iter()
                        .any(|(_, cidr)| cidr.addr == ip.dst_ip)
                        || dev.vrrp_groups.iter().any(|v| {
                            v.is_master
                                && v.virtual_ip == ip.dst_ip
                                && dev
                                    .interfaces
                                    .get(&v.interface)
                                    .is_some_and(|i| i.routing_instance.as_deref() == ingress_vrf)
                        });
                    let handle_dhcp_locally = match dhcp.op {
                        DhcpOp::Discover | DhcpOp::Request => {
                            ip.dst_ip.is_broadcast() || dhcp_dst_is_local
                        }
                        DhcpOp::Offer | DhcpOp::Ack => {
                            dev.host.is_some()
                                || (dev.dhcp_relay.is_some()
                                    && (dhcp_dst_is_local
                                        || dev.interfaces.values().any(|i| {
                                            i.is_up()
                                                && i.routing_instance.as_deref() == ingress_vrf
                                                && i.ipv4.iter().any(|c| {
                                                    dhcp.offered_ip.is_some_and(|o| c.contains(o))
                                                        || dhcp.gateway.is_some_and(|g| c.addr == g)
                                                })
                                        })))
                        }
                        DhcpOp::Release => ip.dst_ip.is_broadcast() || dhcp_dst_is_local,
                    };
                    if handle_dhcp_locally {
                    if matches!(dhcp.op, DhcpOp::Discover | DhcpOp::Request | DhcpOp::Release) {
                        let dhcp_allowed = device_allows_host_inbound_service(
                            dev,
                            logical_if,
                            "dhcp",
                            false,
                            filter_packet_mode,
                        ) || (dev.dhcp_relay.is_some()
                            && device_allows_host_inbound_service(
                                dev,
                                logical_if,
                                "bootp",
                                false,
                                filter_packet_mode,
                            ));
                        if !dhcp_allowed {
                            let msg = format!(
                                "Security zone host-inbound-traffic denied 'dhcp' on {logical_if} ({} -> {})",
                                ip.src_ip, ip.dst_ip
                            );
                            decisions.push(msg.clone());
                            *dropped_reason = Some(msg);
                            return;
                        }
                        // Evaluate opt-in SRX `from-zone <z> to-zone junos-host` policy on local DHCP
                        if !filter_packet_mode && !is_explicit_packet_mode(dev, false) {
                            if let Some(fz) = dev.security.zone_name_for_interface(logical_if) {
                                let (l3_proto, l3_sp, l3_dp) = extract_ipv4_proto_ports(ip);
                                let jh = topo.devices.get_mut(&dev.id).and_then(|mdev| {
                                    mdev.security.evaluate_junos_host_policy_with_icmp(
                                        fz,
                                        IpAddr::V4(ip.src_ip),
                                        IpAddr::V4(ip.dst_ip),
                                        l3_proto,
                                        l3_sp,
                                        l3_dp,
                                        None,
                                        None,
                                        true,
                                    )
                                });
                                if let Some((pol_name, action, log_init, _)) = jh {
                                    if action != SecurityPolicyAction::Permit {
                                        let msg = format!(
                                            "Security junos-host policy '{pol_name}' {} ({fz} -> junos-host) DHCP {} -> {}",
                                            action.label(),
                                            ip.src_ip,
                                            ip.dst_ip
                                        );
                                        decisions.push(msg.clone());
                                        *dropped_reason = Some(msg);
                                        if log_init {
                                            if let Some(mdev) = topo.devices.get_mut(&dev.id) {
                                                mdev.security.security_logs.push(format_flow_log(
                                                    "RT_FLOW_SESSION_DENY",
                                                    &pol_name,
                                                    fz,
                                                    "junos-host",
                                                    l3_proto,
                                                    IpAddr::V4(ip.src_ip),
                                                    l3_sp,
                                                    IpAddr::V4(ip.dst_ip),
                                                    l3_dp,
                                                ));
                                            }
                                        }
                                        return;
                                    }
                                    decisions.push(format!(
                                        "Security junos-host policy '{pol_name}' permit ({fz} -> junos-host)"
                                    ));
                                }
                            }
                        }
                        // Enforce Junos lo0 RE input filter on local DHCP traffic
                        if let Some(fname) = dev
                            .interfaces
                            .get("lo0")
                            .and_then(|i| i.filter_input.as_ref())
                        {
                            if let Some(filter) = dev.firewall_filters.get(fname) {
                                let eval = self.eval_firewall_v4(
                                    topo,
                                    dev,
                                    filter,
                                    ip.src_ip,
                                    ip.dst_ip,
                                    ip.protocol,
                                    &ip.payload,
                                    frame.tcp_flags,
                                    pkt_bytes_v4,
                                    FirewallPacketMeta {
                                        dscp: Some(frame.dscp),
                                        icmp_code: effective_icmp_code(&ip.payload, frame.icmp_code),
                                    },
                                );
                                if eval.action != FirewallActionKind::Accept {
                                    let msg = format!(
                                        "Junos lo0 firewall '{fname}' {:?} DHCP {} -> {}",
                                        eval.action, ip.src_ip, ip.dst_ip
                                    );
                                    decisions.push(msg.clone());
                                    *dropped_reason = Some(msg);
                                    return;
                                }
                            }
                        }
                    }
                    match dhcp.op {
                        DhcpOp::Discover => {
                            let iface_ip = dev
                                .interfaces
                                .get(logical_if)
                                .and_then(|i| i.ipv4.first().map(|c| c.addr));
                            let mut handled_srv = false;
                            if let Some(srv_ip) = dev.primary_l3_ips().first().map(|(_, c)| c.addr) {
                                let allocated = topo.devices.get_mut(&dev.id).and_then(|mdev| {
                                    if mdev.host.is_some() {
                                        if let Some(res) = HostState::allocate_dhcp_for_device(
                                            mdev,
                                            dhcp.client_mac,
                                            logical_if,
                                            dhcp.gateway,
                                        ) {
                                            return Some(res);
                                        }
                                    }
                                    // Check Junos local DHCP server pools
                                    let pool_match = mdev.junos_dhcp_pools.iter().find(|p| {
                                        iface_ip.is_some_and(|a| p.network.contains(a))
                                            || dhcp.gateway.is_some_and(|g| p.network.contains(g))
                                    });
                                    if let Some(pool) = pool_match {
                                        let low_u = u32::from(pool.low);
                                        let high_u = u32::from(pool.high).max(low_u);
                                        let pool_size = u64::from(high_u) - u64::from(low_u) + 1;
                                        let router = pool.router.or(iface_ip);
                                        let existing_ip = mdev
                                            .junos_dhcp_leases
                                            .get(&dhcp.client_mac)
                                            .map(|l| l.ip)
                                            .filter(|&ip_a| {
                                                let u = u32::from(ip_a);
                                                u >= low_u && u <= high_u && pool.network.contains(ip_a)
                                            });
                                        let offer_ip = existing_ip.or_else(|| {
                                            let mac_hash = dhcp.client_mac.0.iter().fold(0u64, |acc, b| {
                                                acc.wrapping_mul(31).wrapping_add(*b as u64)
                                            });
                                            let start_off = mac_hash % pool_size;
                                            let net_ip = pool.network.network();
                                            let bcast_ip = if pool.network.prefix_len < 31 {
                                                Some(pool.network.broadcast())
                                            } else {
                                                None
                                            };
                                            for step in 0..pool_size {
                                                let cand = Ipv4Addr::from(
                                                    (u64::from(low_u) + ((start_off + step) % pool_size)) as u32,
                                                );
                                                if !pool.network.contains(cand) {
                                                    continue;
                                                }
                                                if pool.network.prefix_len < 31
                                                    && (cand == net_ip || Some(cand) == bcast_ip)
                                                {
                                                    continue;
                                                }
                                                if Some(cand) == router || Some(cand) == iface_ip {
                                                    continue;
                                                }
                                                let in_use = mdev
                                                    .junos_dhcp_leases
                                                    .iter()
                                                    .any(|(m, l)| *m != dhcp.client_mac && l.ip == cand);
                                                if !in_use {
                                                    return Some(cand);
                                                }
                                            }
                                            None
                                        })?;
                                        let pool_name = pool.name.clone();
                                        let prefix_len = pool.network.prefix_len;
                                        let dns = pool.dns;
                                        mdev.junos_dhcp_leases.insert(
                                            dhcp.client_mac,
                                            JunosDhcpLease {
                                                ip: offer_ip,
                                                mac: dhcp.client_mac,
                                                pool_name,
                                                interface: logical_if.to_string(),
                                                state: "offered".into(),
                                            },
                                        );
                                        return Some((offer_ip, prefix_len, router, dns));
                                    }
                                    None
                                });
                                if let Some((offered_ip, prefix_len, gw, dns)) = allocated {
                                    handled_srv = true;
                                    let src_srv = iface_ip.unwrap_or(srv_ip);
                                    decisions.push(format!(
                                        "DHCP Server {} offering {offered_ip}/{prefix_len} to {}",
                                        dev.name, dhcp.client_mac
                                    ));
                                    let offer_ip_pkt = Ipv4Packet::new(
                                        src_srv,
                                        if !ip.dst_ip.is_broadcast() {
                                            dhcp.gateway.unwrap_or(ip.src_ip)
                                        } else {
                                            offered_ip
                                        },
                                        64,
                                        17,
                                        L3Payload::Dhcp(DhcpPacket {
                                            op: DhcpOp::Offer,
                                            client_mac: dhcp.client_mac,
                                            offered_ip: Some(offered_ip),
                                            prefix_len,
                                            gateway: gw,
                                            dns,
                                            server_ip: Some(src_srv),
                                        }),
                                    );
                                    if self
                                        .evaluate_lo0_output_filter_v4(
                                            topo,
                                            dev.id,
                                            &offer_ip_pkt,
                                            None,
                                        )
                                        .is_some()
                                    {
                                        return;
                                    }
                                    let relayed_ok = if !ip.dst_ip.is_broadcast()
                                        && dhcp.gateway.is_some()
                                    {
                                        self.forward_ip_from_device_in_vrf(
                                            topo,
                                            dev,
                                            ingress_vrf,
                                            offer_ip_pkt.clone(),
                                            decisions,
                                            outputs,
                                        )
                                        .is_ok()
                                    } else {
                                        false
                                    };
                                    if !relayed_ok {
                                        let reply = EthernetFrame::new(
                                            self.alloc_frame_id(),
                                            local_mac,
                                            frame.src_mac,
                                            ingress_vlan.map(|vid| Dot1QTag { vid, pcp: 0 }),
                                            ETHERTYPE_IPV4,
                                            L2Payload::Ipv4(offer_ip_pkt),
                                        );
                                        self.push_reply_to_l2(
                                            topo,
                                            dev,
                                            logical_if,
                                            ingress_vlan,
                                            reply,
                                            decisions,
                                            outputs,
                                        );
                                    }
                                }
                            }
                            // Check Junos DHCP Relay if not locally served
                            if !handled_srv {
                                if let Some(relay) = &dev.dhcp_relay {
                                    let if_matched = relay.interfaces.is_empty()
                                        || relay.interfaces.iter().any(|i| {
                                            i == logical_if
                                                || i == logical_if.strip_suffix(".0").unwrap_or(logical_if)
                                        });
                                    if if_matched {
                                        if let Some(giaddr) = iface_ip {
                                            for &srv in &relay.server_ips {
                                                let mut rel_dhcp = dhcp.clone();
                                                if rel_dhcp.gateway.is_none() {
                                                    rel_dhcp.gateway = Some(giaddr);
                                                }
                                                let pkt = Ipv4Packet::new(
                                                    giaddr,
                                                    srv,
                                                    64,
                                                    17,
                                                    L3Payload::Dhcp(rel_dhcp),
                                                );
                                                let _ = self.forward_ip_from_device(
                                                    topo, dev, pkt, decisions, outputs,
                                                );
                                            }
                                            decisions.push(format!(
                                                "DHCP Relay on {} ({logical_if}) forwarded Discover",
                                                dev.name
                                            ));
                                        }
                                    }
                                }
                            }
                            return;
                        }
                        DhcpOp::Request => {
                            let iface_ip = dev
                                .interfaces
                                .get(logical_if)
                                .and_then(|i| i.ipv4.first().map(|c| c.addr));
                            let host_srv = dev.host.as_ref().is_some_and(|h| {
                                h.services.dhcp.enabled
                                    && dev
                                        .primary_l3_ips()
                                        .iter()
                                        .any(|(_, c)| Some(c.addr) == dhcp.server_ip)
                            });
                            let junos_srv = !dev.junos_dhcp_pools.is_empty()
                                && dev
                                    .primary_l3_ips()
                                    .iter()
                                    .any(|(_, c)| Some(c.addr) == dhcp.server_ip);
                            if host_srv || junos_srv {
                                if junos_srv {
                                    if let Some(mdev) = topo.devices.get_mut(&dev.id) {
                                        if let Some(lease) = mdev.junos_dhcp_leases.get_mut(&dhcp.client_mac) {
                                            lease.state = "bound".into();
                                        } else if let Some(offered) = dhcp.offered_ip {
                                            let pool_name = mdev
                                                .junos_dhcp_pools
                                                .iter()
                                                .find(|p| p.network.contains(offered))
                                                .map(|p| p.name.clone())
                                                .unwrap_or_else(|| "default".into());
                                            mdev.junos_dhcp_leases.insert(
                                                dhcp.client_mac,
                                                JunosDhcpLease {
                                                    ip: offered,
                                                    mac: dhcp.client_mac,
                                                    pool_name,
                                                    interface: logical_if.to_string(),
                                                    state: "bound".into(),
                                                },
                                            );
                                        }
                                    }
                                }
                                let srv_ip = iface_ip
                                    .or_else(|| {
                                        dev.primary_l3_ips().first().map(|(_, c)| c.addr)
                                    })
                                    .unwrap_or(Ipv4Addr::UNSPECIFIED);
                                decisions.push(format!(
                                    "DHCP Server {} ACK for {}",
                                    dev.name, dhcp.client_mac
                                ));
                                let ack_ip_pkt = Ipv4Packet::new(
                                    srv_ip,
                                    if !ip.dst_ip.is_broadcast() {
                                        dhcp.gateway.unwrap_or(ip.src_ip)
                                    } else {
                                        dhcp.offered_ip.unwrap_or(Ipv4Addr::BROADCAST)
                                    },
                                    64,
                                    17,
                                    L3Payload::Dhcp(DhcpPacket {
                                        op: DhcpOp::Ack,
                                        client_mac: dhcp.client_mac,
                                        offered_ip: dhcp.offered_ip,
                                        prefix_len: dhcp.prefix_len,
                                        gateway: dhcp.gateway,
                                        dns: dhcp.dns,
                                        server_ip: Some(srv_ip),
                                    }),
                                );
                                if self
                                    .evaluate_lo0_output_filter_v4(topo, dev.id, &ack_ip_pkt, None)
                                    .is_some()
                                {
                                    return;
                                }
                                let relayed_ok = if !ip.dst_ip.is_broadcast()
                                    && dhcp.gateway.is_some()
                                {
                                    self.forward_ip_from_device_in_vrf(
                                        topo,
                                        dev,
                                        ingress_vrf,
                                        ack_ip_pkt.clone(),
                                        decisions,
                                        outputs,
                                    )
                                    .is_ok()
                                } else {
                                    false
                                };
                                if !relayed_ok {
                                    let ack = EthernetFrame::new(
                                        self.alloc_frame_id(),
                                        local_mac,
                                        frame.src_mac,
                                        ingress_vlan.map(|vid| Dot1QTag { vid, pcp: 0 }),
                                        ETHERTYPE_IPV4,
                                        L2Payload::Ipv4(ack_ip_pkt),
                                    );
                                    self.push_reply_to_l2(
                                        topo,
                                        dev,
                                        logical_if,
                                        ingress_vlan,
                                        ack,
                                        decisions,
                                        outputs,
                                    );
                                }
                            } else if let Some(relay) = &dev.dhcp_relay {
                                let if_matched = relay.interfaces.is_empty()
                                    || relay.interfaces.iter().any(|i| {
                                        i == logical_if
                                            || i == logical_if.strip_suffix(".0").unwrap_or(logical_if)
                                    });
                                if if_matched {
                                    if let Some(giaddr) = iface_ip {
                                        for &srv in &relay.server_ips {
                                            let mut rel_dhcp = dhcp.clone();
                                            if rel_dhcp.gateway.is_none() {
                                                rel_dhcp.gateway = Some(giaddr);
                                            }
                                            let pkt = Ipv4Packet::new(
                                                giaddr,
                                                srv,
                                                64,
                                                17,
                                                L3Payload::Dhcp(rel_dhcp),
                                            );
                                            let _ = self.forward_ip_from_device(
                                                topo, dev, pkt, decisions, outputs,
                                            );
                                        }
                                    }
                                }
                            }
                            return;
                        }
                        DhcpOp::Offer | DhcpOp::Ack => {
                            if frame.dst_mac == local_mac
                                || frame.dst_mac.is_broadcast()
                                || dev.host.is_some()
                            {
                                if dev.dhcp_relay.is_some() && dev.host.is_none() {
                                    // Relay back down to client subnet (preserving SVI or ROAS 802.1Q VLAN tag)
                                    for (lan_name, iface) in &dev.interfaces {
                                        if !iface.is_up() {
                                            continue;
                                        }
                                        if iface.ipv4.iter().any(|c| {
                                            dhcp.offered_ip.is_some_and(|o| c.contains(o))
                                                || dhcp.gateway.is_some_and(|g| c.addr == g)
                                        }) {
                                            let vid = iface_egress_vlan(dev, iface);
                                            let mut relay_ip = ip.clone();
                                            if let Some(o) = dhcp.offered_ip {
                                                relay_ip.dst_ip = o;
                                            }
                                            let f = EthernetFrame::new(
                                                self.alloc_frame_id(),
                                                iface.mac,
                                                dhcp.client_mac,
                                                vid.map(|v| Dot1QTag { vid: v, pcp: 0 }),
                                                ETHERTYPE_IPV4,
                                                L2Payload::Ipv4(relay_ip),
                                            );
                                            self.push_reply_to_l2(
                                                topo, dev, lan_name, vid, f, decisions, outputs,
                                            );
                                            break;
                                        }
                                    }
                                    return;
                                }
                                decisions.push(format!(
                                    "Received DHCP {:?} from {}",
                                    dhcp.op, ip.src_ip
                                ));
                                self.captured_dhcp_replies
                                    .push((dev.id, ip.src_ip, dhcp.clone()));
                            }
                            return;
                        }
                        DhcpOp::Release => {
                            if let Some(mdev) = topo.devices.get_mut(&dev.id) {
                                if let Some(h) = &mut mdev.host {
                                    if h.services.dhcp.enabled {
                                        h.services.dhcp.release_mac(dhcp.client_mac);
                                        decisions.push(format!(
                                            "DHCP Server {} released lease for {}",
                                            dev.name, dhcp.client_mac
                                        ));
                                    }
                                }
                                if mdev.junos_dhcp_leases.remove(&dhcp.client_mac).is_some() {
                                    decisions.push(format!(
                                        "Junos DHCP Server {} released lease for {}",
                                        dev.name, dhcp.client_mac
                                    ));
                                }
                            }
                            return;
                        }
                    }
                    }
                }
                }

                // Screen IDS check on zone ingress (skip ip spoofing on DHCP client 0.0.0.0; skip L4 checks on outer ESP;
                // skip WAN anti-spoof/screen re-check on policy-based IPsec decapsulation re-entry)
                if !from_ipsec_decap
                    && !self.evaluate_zone_screen(
                        topo,
                        dev,
                        logical_if,
                        ingress_vrf,
                        frame.l3_data_bytes,
                        IpAddr::V4(ip.src_ip),
                        IpAddr::V4(ip.dst_ip),
                        ip.protocol,
                        &ip.payload,
                        frame.tcp_flags,
                        decisions,
                        dropped_reason,
                    )
                {
                    return;
                }

                // Reverse NAT check for inbound/return reply packets (5-tuple keyed + protect locally originated flows + P0-3 ICMP error embedded flow)
                let (l3_proto, l3_sp, l3_dp) = extract_ipv4_proto_ports(ip);
                let (nat_proto, nat_wire_sp, nat_wire_dp) = if ip.protocol == 50 {
                    (50u8, 0u16, 0u16)
                } else {
                    extract_l3_nat_tuple(&ip.payload)
                };
                let in_zone = dev
                    .security
                    .zone_name_for_interface(logical_if)
                    .map(str::to_string);
                let wire_src_ip = ip.src_ip;
                let wire_dst_ip = ip.dst_ip;
                let wire_sp = l3_sp;
                let wire_dp = l3_dp;
                let wire_icmp_embedded = frame.icmp_embedded_v4;
                let mut effective_icmp_embedded = wire_icmp_embedded;
                let mut flow_lookup_dp = wire_dp;
                let mut rev_snat_orig_ip: Option<Ipv4Addr> = None;
                let mut rev_snat_wire_port: Option<u16> = None;
                let mut nat_rewritten: Option<Ipv4Packet> = None;
                let is_icmp_err = ip.protocol != 50
                    && matches!(
                        ip.payload,
                        L3Payload::Icmp(IcmpPacket::TimeExceeded | IcmpPacket::DestUnreachable)
                    );
                if !is_ipv4_inbound_request(ip) {
                    let rev_key = if nat_proto == 1 {
                        (ip.dst_ip, ip.src_ip, 1u8, nat_wire_sp, 0u16)
                    } else {
                        (ip.dst_ip, ip.src_ip, nat_proto, nat_wire_dp, nat_wire_sp)
                    };
                    let local_flow_key =
                        (dev.id, rev_key.0, rev_key.1, rev_key.2, rev_key.3, rev_key.4);
                    let matched_local_origin = if is_icmp_err {
                        if let Some(emb) = wire_icmp_embedded {
                            let emb_local_key = (
                                dev.id,
                                emb.orig_src,
                                emb.orig_dst,
                                emb.orig_proto,
                                emb.orig_src_port,
                                emb.orig_dst_port,
                            );
                            if let Some(cnt) = self.local_originated_flows.get_mut(&emb_local_key) {
                                if *cnt > 0 {
                                    *cnt -= 1;
                                    if *cnt == 0 {
                                        self.local_originated_flows.remove(&emb_local_key);
                                    }
                                    true
                                } else {
                                    false
                                }
                            } else {
                                false
                            }
                        } else {
                            self.local_originated_flows
                                .iter()
                                .any(|((did, sip, _, p, _, _), &cnt)| {
                                    *did == dev.id && *sip == ip.dst_ip && *p == 1 && cnt > 0
                                })
                        }
                    } else if let Some(cnt) = self.local_originated_flows.get_mut(&local_flow_key) {
                        if *cnt > 0 {
                            *cnt -= 1;
                            if *cnt == 0 {
                                self.local_originated_flows.remove(&local_flow_key);
                            }
                            true
                        } else {
                            false
                        }
                    } else {
                        false
                    };
                    if !matched_local_origin {
                        if is_icmp_err {
                            // P0-3: Reverse-SNAT upstream ICMP TimeExceeded/DestUnreachable using embedded original flow
                            if let Some(emb) = wire_icmp_embedded {
                                let emb_key = (
                                    emb.orig_src,
                                    emb.orig_dst,
                                    emb.orig_proto,
                                    emb.orig_src_port,
                                    emb.orig_dst_port,
                                );
                                if let Some(&orig_src) = dev.nat_sessions.get(&emb_key) {
                                    let mut p = ip.clone();
                                    p.dst_ip = orig_src;
                                    let orig_sp = dev
                                        .nat_port_map
                                        .get(&emb_key)
                                        .copied()
                                        .unwrap_or(emb.orig_src_port);
                                    effective_icmp_embedded = Some(EmbeddedFlowV4 {
                                        orig_src,
                                        orig_dst: emb.orig_dst,
                                        orig_proto: emb.orig_proto,
                                        orig_src_port: orig_sp,
                                        orig_dst_port: emb.orig_dst_port,
                                    });
                                    rev_snat_orig_ip = Some(orig_src);
                                    rev_snat_wire_port = Some(emb.orig_src_port);
                                    decisions.push(format!(
                                        "Source NAT reverse translation (ICMP error): {} -> {orig_src}",
                                        ip.dst_ip
                                    ));
                                    nat_rewritten = Some(p);
                                }
                            }
                        } else if let Some(&orig_src) = dev.nat_sessions.get(&rev_key) {
                            let mut p = ip.clone();
                            p.dst_ip = orig_src;
                            rev_snat_orig_ip = Some(orig_src);
                            rev_snat_wire_port = Some(if nat_proto == 1 {
                                nat_wire_sp
                            } else {
                                nat_wire_dp
                            });
                            if let Some(&orig_sp) = dev.nat_port_map.get(&rev_key) {
                                rewrite_l3_nat_dst_port(&mut p.payload, orig_sp);
                                if nat_proto != 1 {
                                    flow_lookup_dp = orig_sp;
                                }
                            }
                            decisions.push(format!(
                                "Source NAT reverse translation: {} -> {orig_src}",
                                ip.dst_ip
                            ));
                            nat_rewritten = Some(p);
                        }
                    }
                    let post_snat_dst = nat_rewritten.as_ref().map(|p| p.dst_ip).unwrap_or(ip.dst_ip);
                    let dnat_rev = if is_icmp_err {
                        wire_icmp_embedded.and_then(|emb| {
                            dev.security.lookup_dnat_reverse(
                                emb.orig_proto,
                                emb.orig_dst,
                                emb.orig_dst_port,
                                post_snat_dst,
                            )
                        })
                    } else {
                        dev.security.lookup_dnat_reverse(
                            l3_proto,
                            ip.src_ip,
                            l3_sp,
                            post_snat_dst,
                        )
                    };
                    if let Some((vip_ip, vip_port)) = dnat_rev {
                        let mut p = nat_rewritten.take().unwrap_or_else(|| ip.clone());
                        if is_icmp_err {
                            if let Some(ref mut emb) = effective_icmp_embedded {
                                emb.orig_dst = vip_ip;
                                if vip_port != 0 {
                                    emb.orig_dst_port = vip_port;
                                }
                            }
                            if p.src_ip
                                == wire_icmp_embedded
                                    .map(|e| e.orig_dst)
                                    .unwrap_or(Ipv4Addr::UNSPECIFIED)
                            {
                                p.src_ip = vip_ip;
                            }
                        } else {
                            let old_src = p.src_ip;
                            p.src_ip = vip_ip;
                            if vip_port != 0 && vip_port != l3_sp {
                                rewrite_l3_ports(&mut p.payload, Some(vip_port), None);
                            }
                            decisions.push(format!(
                                "Destination NAT reverse translation: {old_src} -> {vip_ip}"
                            ));
                        }
                        nat_rewritten = Some(p);
                    }
                }
                let is_return_nat = nat_rewritten.is_some();

                // Static 1:1 DNAT or Destination NAT on inbound packets
                let mut effective_ip = nat_rewritten.unwrap_or_else(|| ip.clone());
                let mut dnat_applied: Option<(Ipv4Addr, Option<Ipv4Addr>, Option<u16>)> = None;
                let mut pending_dnat: Option<(usize, Ipv4Addr, u16, Ipv4Addr, Ipv4Addr, u16)> = None;
                let mut pending_static_dnat: Option<(usize, Ipv4Addr, u16, Ipv4Addr, Ipv4Addr, u16)> =
                    None;
                if !is_return_nat {
                    if let Some((inside_ip, rule_idx)) = apply_destination_static_nat_in_ri(
                        &dev.nat_rules,
                        ip.dst_ip,
                        Some(logical_if),
                        in_zone.as_deref(),
                        ingress_vrf,
                    ) {
                        effective_ip.dst_ip = inside_ip;
                        pending_static_dnat =
                            Some((rule_idx, inside_ip, l3_dp, ip.src_ip, ip.dst_ip, l3_dp));
                        decisions.push(format!("Static NAT DNAT {} -> {inside_ip}", ip.dst_ip));
                        dnat_applied = Some((ip.dst_ip, Some(inside_ip), None));
                    } else if is_ipv4_inbound_request(ip) && !dev.nat_rules.is_empty() {
                        match evaluate_destination_nat_detailed(
                            &dev.nat_rules,
                            Some(ip.src_ip),
                            ip.dst_ip,
                            (l3_dp != 0).then_some(l3_dp),
                            Some(logical_if),
                            in_zone.as_deref(),
                            ingress_vrf,
                        ) {
                            Some(NatLookupResult::Translated {
                                ip: inside_ip,
                                port: opt_tport,
                                rule_idx,
                                ..
                            }) => {
                                effective_ip.dst_ip = inside_ip;
                                if let Some(tp) = opt_tport {
                                    rewrite_l3_ports(&mut effective_ip.payload, None, Some(tp));
                                }
                                pending_dnat = Some((
                                    rule_idx,
                                    inside_ip,
                                    opt_tport.unwrap_or(l3_dp),
                                    ip.src_ip,
                                    ip.dst_ip,
                                    l3_dp,
                                ));
                                decisions.push(format!(
                                    "Destination NAT {} -> {inside_ip}{}",
                                    ip.dst_ip,
                                    opt_tport.map(|p| format!(":{p}")).unwrap_or_default()
                                ));
                                dnat_applied = Some((ip.dst_ip, Some(inside_ip), opt_tport));
                            }
                            Some(NatLookupResult::Off { rule_idx }) => {
                                if let Some(mdev) = topo.devices.get_mut(&dev.id) {
                                    if let Some(r) = mdev.nat_rules.get_mut(rule_idx) {
                                        r.hit_count += 1;
                                    }
                                }
                                decisions.push(format!(
                                    "Destination NAT off rule matched for {}",
                                    ip.dst_ip
                                ));
                            }
                            None => {}
                        }
                    }
                }
                let ip = &effective_ip;

                // Check if destination IP is one of this device's local IPs (within ingress VRF scope) or active VRRP Master VIP in same VRF
                let is_iface_local_ip = dev
                    .l3_ips_in_vrf(ingress_vrf)
                    .iter()
                    .any(|(_, cidr)| cidr.addr == ip.dst_ip);
                let matched_vrrp_vip = if is_iface_local_ip {
                    None
                } else {
                    dev.vrrp_groups.iter().find(|v| {
                        v.is_master
                            && v.virtual_ip == ip.dst_ip
                            && dev
                                .interfaces
                                .get(&v.interface)
                                .is_some_and(|i| i.routing_instance.as_deref() == ingress_vrf)
                    })
                };
                if let Some(vg) = matched_vrrp_vip {
                    if !vrrp_group_accepts_data(dev, &vg.interface, vg.virtual_ip) {
                        let msg = format!(
                            "VRRP virtual-address {} on {} dropped local traffic (accept-data not configured)",
                            vg.virtual_ip, vg.interface
                        );
                        decisions.push(msg.clone());
                        *dropped_reason = Some(msg);
                        return;
                    }
                }
                let is_local_ip = is_iface_local_ip || matched_vrrp_vip.is_some();

                if is_local_ip {
                    // P0-1: Enforce SRX zone host-inbound-traffic (including denying unbound interfaces on 0-zone SRX unless packet-mode)
                    if let Some(svc) = host_inbound_service_for_ipv4(ip) {
                        if !device_allows_host_inbound_service(
                            dev,
                            logical_if,
                            svc,
                            false,
                            filter_packet_mode,
                        ) {
                            let msg = format!(
                                "Security zone host-inbound-traffic denied '{svc}' on {logical_if} ({} -> {})",
                                ip.src_ip, ip.dst_ip
                            );
                            decisions.push(msg.clone());
                            *dropped_reason = Some(msg);
                            return;
                        }
                        // Evaluate opt-in SRX `from-zone <z> to-zone junos-host` policy after host-inbound-traffic
                        if !filter_packet_mode && !is_explicit_packet_mode(dev, false) {
                            if let Some(fz) = dev.security.zone_name_for_interface(logical_if) {
                                let (l3_proto, l3_sp, l3_dp) = extract_ipv4_proto_ports(ip);
                                let icmp_t = icmp_type_for_payload(&ip.payload, false);
                                let icmp_c = effective_icmp_code(&ip.payload, frame.icmp_code);
                                let jh = topo.devices.get_mut(&dev.id).and_then(|mdev| {
                                    mdev.security.evaluate_junos_host_policy_with_icmp(
                                        fz,
                                        IpAddr::V4(ip.src_ip),
                                        IpAddr::V4(ip.dst_ip),
                                        l3_proto,
                                        l3_sp,
                                        l3_dp,
                                        icmp_t,
                                        icmp_c,
                                        true,
                                    )
                                });
                                if let Some((pol_name, action, log_init, _)) = jh {
                                    if action != SecurityPolicyAction::Permit {
                                        let msg = format!(
                                            "Security junos-host policy '{pol_name}' {} ({fz} -> junos-host) {} -> {}",
                                            action.label(),
                                            ip.src_ip,
                                            ip.dst_ip
                                        );
                                        decisions.push(msg.clone());
                                        *dropped_reason = Some(msg);
                                        if log_init {
                                            if let Some(mdev) = topo.devices.get_mut(&dev.id) {
                                                mdev.security.security_logs.push(format_flow_log(
                                                    "RT_FLOW_SESSION_DENY",
                                                    &pol_name,
                                                    fz,
                                                    "junos-host",
                                                    l3_proto,
                                                    IpAddr::V4(ip.src_ip),
                                                    l3_sp,
                                                    IpAddr::V4(ip.dst_ip),
                                                    l3_dp,
                                                ));
                                            }
                                        }
                                        if action == SecurityPolicyAction::Reject
                                            && !matches!(
                                                ip.payload,
                                                L3Payload::Icmp(
                                                    IcmpPacket::DestUnreachable
                                                        | IcmpPacket::TimeExceeded
                                                )
                                            )
                                        {
                                            let unreach = Ipv4Packet::new(
                                                ip.dst_ip,
                                                ip.src_ip,
                                                64,
                                                1,
                                                L3Payload::Icmp(IcmpPacket::DestUnreachable),
                                            );
                                            if self
                                                .evaluate_lo0_output_filter_v4(
                                                    topo, dev.id, &unreach, None,
                                                )
                                                .is_none()
                                            {
                                                let _ = self.forward_ip_from_device_in_vrf_meta(
                                                    topo,
                                                    dev,
                                                    ingress_vrf,
                                                    unreach,
                                                    None,
                                                    Some(embedded_flow_v4(ip)),
                                                    decisions,
                                                    outputs,
                                                );
                                            }
                                        }
                                        return;
                                    }
                                    decisions.push(format!(
                                        "Security junos-host policy '{pol_name}' permit ({fz} -> junos-host)"
                                    ));
                                    if log_init {
                                        if let Some(mdev) = topo.devices.get_mut(&dev.id) {
                                            mdev.security.security_logs.push(format_flow_log(
                                                "RT_FLOW_SESSION_CREATE",
                                                &pol_name,
                                                fz,
                                                "junos-host",
                                                l3_proto,
                                                IpAddr::V4(ip.src_ip),
                                                l3_sp,
                                                IpAddr::V4(ip.dst_ip),
                                                l3_dp,
                                            ));
                                        }
                                    }
                                }
                            }
                        }
                    }
                    // Enforce Junos lo0 RE input filter if configured
                    if let Some(fname) =
                        dev.interfaces.get("lo0").and_then(|i| i.filter_input.as_ref())
                    {
                        if let Some(filter) = dev.firewall_filters.get(fname) {
                            let eval = self.eval_firewall_v4(
                                topo,
                                dev,
                                filter,
                                ip.src_ip,
                                ip.dst_ip,
                                ip.protocol,
                                &ip.payload,
                                frame.tcp_flags,
                                pkt_bytes_v4,
                                FirewallPacketMeta {
                                    dscp: Some(frame.dscp),
                                    icmp_code: effective_icmp_code(&ip.payload, frame.icmp_code),
                                },
                            );
                            if eval.action != FirewallActionKind::Accept {
                                let msg = format!(
                                    "Junos lo0 firewall '{fname}' {:?} {} -> {}",
                                    eval.action, ip.src_ip, ip.dst_ip
                                );
                                decisions.push(msg.clone());
                                *dropped_reason = Some(msg);
                                if eval.action == FirewallActionKind::Reject
                                    && !matches!(
                                        ip.payload,
                                        L3Payload::Icmp(
                                            IcmpPacket::DestUnreachable | IcmpPacket::TimeExceeded
                                        )
                                    )
                                {
                                    let unreach = Ipv4Packet::new(
                                        ip.dst_ip,
                                        ip.src_ip,
                                        64,
                                        1,
                                        L3Payload::Icmp(IcmpPacket::DestUnreachable),
                                    );
                                    if self
                                        .evaluate_lo0_output_filter_v4(topo, dev.id, &unreach, None)
                                        .is_none()
                                    {
                                        let _ = self.forward_ip_from_device_in_vrf_meta(
                                            topo,
                                            dev,
                                            ingress_vrf,
                                            unreach,
                                            None,
                                            Some(embedded_flow_v4(ip)),
                                            decisions,
                                            outputs,
                                        );
                                    }
                                }
                                return;
                            }
                        }
                    }

                    // Handle inbound IPsec ESP packet addressed to our WAN IP: verify SA, decapsulate,
                    // and inject the decrypted inner packet into `st0.x` (or policy-based VPN zone).
                    if ip.protocol == 50 {
                        if let (Some(esp_hdr), Some(inner_boxed)) =
                            (frame.esp.as_ref(), frame.inner_esp_payload.as_ref())
                        {
                            self.handle_inbound_esp_decapsulation(
                                topo,
                                dev,
                                logical_if,
                                ingress_vlan,
                                local_mac,
                                frame,
                                ip,
                                esp_hdr,
                                inner_boxed.as_ref(),
                                decisions,
                                outputs,
                                dropped_reason,
                            );
                            return;
                        }
                    }

                    // Enforce PC IPv4 Firewall on inbound requests
                    if let Some(host) = &dev.host {
                        if host.ipv4_firewall_enabled && is_inbound_request(&ip.payload) {
                            let (fw_proto, sp, dp) = classify_l3_for_firewall(&ip.payload);
                            if let Some((rule_id, FirewallAction::Deny)) = evaluate_ipv4_firewall(
                                &host.ipv4_firewall_rules,
                                ip.src_ip,
                                fw_proto,
                                sp,
                                dp,
                            ) {
                                let msg = format!(
                                    "PC Firewall rule #{rule_id} DENY {} from {}",
                                    fw_proto.label(),
                                    ip.src_ip
                                );
                                decisions.push(msg.clone());
                                *dropped_reason = Some(msg);
                                return;
                            }
                        }
                    }

                    match &ip.payload {
                        L3Payload::Icmp(IcmpPacket::EchoRequest { id, seq }) => {
                            decisions.push(format!(
                                "Local ICMP Echo Request ({} -> {}) -> Echo Reply",
                                ip.src_ip, ip.dst_ip
                            ));
                            let reply_pkt = Ipv4Packet::new(
                                ip.dst_ip,
                                ip.src_ip,
                                64,
                                1,
                                L3Payload::Icmp(IcmpPacket::EchoReply {
                                    id: *id,
                                    seq: *seq,
                                }),
                            );
                            if let Some(reason) = self.evaluate_lo0_output_filter_v4(
                                topo,
                                dev.id,
                                &reply_pkt,
                                frame.l3_data_bytes,
                            ) {
                                decisions.push(reason.clone());
                                *dropped_reason = Some(reason);
                                return;
                            }
                            let _ = self.forward_ip_from_device_in_vrf_with_size(
                                topo,
                                dev,
                                ingress_vrf,
                                reply_pkt,
                                frame.l3_data_bytes,
                                decisions,
                                outputs,
                            );
                        }
                        L3Payload::Icmp(icmp) => {
                            decisions.push(format!("Received ICMP {icmp:?} from {}", ip.src_ip));
                            self.captured_icmp_replies.push((
                                dev.id,
                                0,
                                0,
                                ip.src_ip,
                                ip.ttl,
                                icmp.clone(),
                                frame.icmp_code,
                            ));
                        }
                        L3Payload::HttpProbe {
                            src_port,
                            dst_port,
                            is_reply,
                            path,
                            status_code,
                        } => {
                            let http_open = dev.kind.is_ac()
                                || dev.host.as_ref().is_some_and(|h| h.services.http_enabled);
                            if *is_reply {
                                decisions.push(format!(
                                    "Received HTTP {status_code} response from {}",
                                    ip.src_ip
                                ));
                                self.captured_http_replies
                                    .push((dev.id, ip.src_ip, *status_code));
                            } else if http_open {
                                decisions.push(format!(
                                    "Web Server ({}) accepted HTTP GET {path} -> 200 OK",
                                    dev.name
                                ));
                                let reply_pkt = Ipv4Packet::new(
                                    ip.dst_ip,
                                    ip.src_ip,
                                    64,
                                    6,
                                    L3Payload::HttpProbe {
                                        src_port: *dst_port,
                                        dst_port: *src_port,
                                        is_reply: true,
                                        path: path.clone(),
                                        status_code: 200,
                                    },
                                );
                                if let Some(reason) = self.evaluate_lo0_output_filter_v4(
                                    topo, dev.id, &reply_pkt, None,
                                ) {
                                    decisions.push(reason.clone());
                                    *dropped_reason = Some(reason);
                                    return;
                                }
                                let _ = self.forward_ip_from_device_in_vrf(
                                    topo,
                                    dev,
                                    ingress_vrf,
                                    reply_pkt,
                                    decisions,
                                    outputs,
                                );
                            } else {
                                decisions.push("HTTP probe refused: port 80 closed".into());
                                *dropped_reason = Some("Connection refused (port 80 closed)".into());
                            }
                        }
                        L3Payload::Dns(dns) => match dns.op {
                            DnsOp::Query => {
                                let dns_enabled = dev
                                    .host
                                    .as_ref()
                                    .is_some_and(|h| h.services.dns_enabled);
                                if dns_enabled {
                                    let rec = dev.host.as_ref().and_then(|h| {
                                        h.services.dns_records.iter().find(|r| {
                                            r.hostname.eq_ignore_ascii_case(&dns.hostname)
                                        })
                                    });
                                    let (v4, v6) = rec
                                        .map(|r| (r.ipv4, r.ipv6))
                                        .unwrap_or((None, None));
                                    decisions.push(format!(
                                        "DNS Server {} resolved '{}' -> {:?} / {:?}",
                                        dev.name, dns.hostname, v4, v6
                                    ));
                                    let reply_pkt = Ipv4Packet::new(
                                        ip.dst_ip,
                                        ip.src_ip,
                                        64,
                                        17,
                                        L3Payload::Dns(DnsPacket {
                                            op: DnsOp::Response,
                                            hostname: dns.hostname.clone(),
                                            ipv4: v4,
                                            ipv6: v6,
                                        }),
                                    );
                                    if let Some(reason) = self.evaluate_lo0_output_filter_v4(
                                        topo, dev.id, &reply_pkt, None,
                                    ) {
                                        decisions.push(reason.clone());
                                        *dropped_reason = Some(reason);
                                        return;
                                    }
                                    let _ = self.forward_ip_from_device_in_vrf(
                                        topo,
                                        dev,
                                        ingress_vrf,
                                        reply_pkt,
                                        decisions,
                                        outputs,
                                    );
                                } else {
                                    decisions.push("DNS query refused: DNS service disabled".into());
                                    *dropped_reason = Some("DNS service disabled".into());
                                }
                            }
                            DnsOp::Register => {
                                if let Some(mdev) = topo.devices.get_mut(&dev.id) {
                                    if let Some(h) = &mut mdev.host {
                                        if h.services.dns_enabled {
                                            h.services.dns_records.retain(|r| {
                                                !r.hostname.eq_ignore_ascii_case(&dns.hostname)
                                            });
                                            h.services.dns_records.push(DnsRecord {
                                                hostname: dns.hostname.clone(),
                                                ipv4: dns.ipv4,
                                                ipv6: dns.ipv6,
                                            });
                                            decisions.push(format!(
                                                "DNS Server {} registered '{}'",
                                                dev.name, dns.hostname
                                            ));
                                        }
                                    }
                                }
                            }
                            DnsOp::Response => {
                                decisions.push(format!(
                                    "Received DNS response for '{}'",
                                    dns.hostname
                                ));
                                self.captured_dns_replies.push((dev.id, dns.clone()));
                            }
                        },
                        L3Payload::ServiceProbe {
                            proto,
                            src_port,
                            dst_port,
                            is_reply,
                            detail,
                            ok,
                        } => {
                            if *is_reply {
                                decisions.push(format!(
                                    "Received {} reply from {}: {detail}",
                                    proto.label(),
                                    ip.src_ip
                                ));
                                let probe_proto: u8 = if proto.is_udp() { 17 } else { 6 };
                                let nat_translated_ip = topo
                                    .devices
                                    .values()
                                    .find_map(|d| {
                                        d.security
                                            .dnat_reverse_proto
                                            .iter()
                                            .find_map(
                                                |(
                                                    (p, inside_ip, _, orig_src),
                                                    (vip_ip, vip_port),
                                                )| {
                                                    if *p == probe_proto
                                                        && *vip_ip == ip.src_ip
                                                        && *orig_src == ip.dst_ip
                                                        && (*vip_port == 0
                                                            || *vip_port == *src_port)
                                                    {
                                                        Some(*inside_ip)
                                                    } else {
                                                        None
                                                    }
                                                },
                                            )
                                            .or_else(|| {
                                                d.security.dnat_reverse.iter().find_map(
                                                    |(
                                                        (inside_ip, _, orig_src),
                                                        (vip_ip, vip_port),
                                                    )| {
                                                        if *vip_ip == ip.src_ip
                                                            && *orig_src == ip.dst_ip
                                                            && (*vip_port == 0
                                                                || *vip_port == *src_port)
                                                        {
                                                            Some(*inside_ip)
                                                        } else {
                                                            None
                                                        }
                                                    },
                                                )
                                            })
                                    })
                                    .or_else(|| {
                                        topo.devices.values().find_map(|d| {
                                            d.nat_rules.iter().find_map(|r| match r.kind {
                                                NatKind::Destination
                                                    if r.dst_match
                                                        .is_some_and(|dm| dm.contains(ip.src_ip))
                                                        && r.dst_port
                                                            .is_none_or(|dp| dp == *src_port) =>
                                                {
                                                    Some(r.translated_ip)
                                                }
                                                NatKind::StaticOneToOne => {
                                                    static_nat_ext_to_inside(r, ip.src_ip)
                                                }
                                                _ => None,
                                            })
                                        })
                                    });
                                let find_by_ip = |target_ip: Ipv4Addr| {
                                    topo.devices
                                        .values()
                                        .find(|d| {
                                            d.interfaces.values().any(|i| i.mac == frame.src_mac)
                                                && d.primary_l3_ips()
                                                    .iter()
                                                    .any(|(_, c)| c.addr == target_ip)
                                        })
                                        .or_else(|| {
                                            topo.devices.values().find(|d| {
                                                d.primary_l3_ips()
                                                    .iter()
                                                    .any(|(_, c)| c.addr == target_ip)
                                            })
                                        })
                                        .map(|d| d.id)
                                };
                                let responder_id = nat_translated_ip
                                    .and_then(find_by_ip)
                                    .or_else(|| find_by_ip(ip.src_ip))
                                    .unwrap_or(dev.id);
                                self.captured_service_replies.push((
                                    dev.id,
                                    responder_id,
                                    *proto,
                                    *ok,
                                    detail.clone(),
                                ));
                            } else {
                                let (srv_ok, srv_msg) = evaluate_service_port(dev, *proto, *dst_port);
                                decisions.push(format!(
                                    "{} port {} on {}: {}",
                                    proto.label(),
                                    dst_port,
                                    dev.name,
                                    srv_msg
                                ));
                                let reply_pkt = Ipv4Packet::new(
                                    ip.dst_ip,
                                    ip.src_ip,
                                    64,
                                    if proto.is_udp() { 17 } else { 6 },
                                    L3Payload::ServiceProbe {
                                        proto: *proto,
                                        src_port: *dst_port,
                                        dst_port: *src_port,
                                        is_reply: true,
                                        detail: srv_msg,
                                        ok: srv_ok,
                                    },
                                );
                                if let Some(reason) = self.evaluate_lo0_output_filter_v4(
                                    topo, dev.id, &reply_pkt, None,
                                ) {
                                    decisions.push(reason.clone());
                                    *dropped_reason = Some(reason);
                                    return;
                                }
                                let _ = self.forward_ip_from_device_in_vrf(
                                    topo,
                                    dev,
                                    ingress_vrf,
                                    reply_pkt,
                                    decisions,
                                    outputs,
                                );
                            }
                        }
                        L3Payload::Dhcp(_) | L3Payload::Ndp { .. } => {}
                        L3Payload::Capwap { op, ap_name, ok } => {
                            if op == "Join-Request" && dev.kind.is_ac() {
                                decisions.push(format!(
                                    "AC {} accepted CAPWAP Join-Request from AP '{ap_name}'",
                                    dev.name
                                ));
                                let reply_pkt = Ipv4Packet::new(
                                    ip.dst_ip,
                                    ip.src_ip,
                                    64,
                                    17,
                                    L3Payload::Capwap {
                                        op: "Join-Ack".into(),
                                        ap_name: ap_name.clone(),
                                        ok: true,
                                    },
                                );
                                if let Some(reason) = self.evaluate_lo0_output_filter_v4(
                                    topo, dev.id, &reply_pkt, None,
                                ) {
                                    decisions.push(reason.clone());
                                    *dropped_reason = Some(reason);
                                    return;
                                }
                                let _ = self.forward_ip_from_device_in_vrf(
                                    topo,
                                    dev,
                                    ingress_vrf,
                                    reply_pkt,
                                    decisions,
                                    outputs,
                                );
                            } else if op == "Join-Ack" {
                                let ac_id = topo
                                    .devices
                                    .values()
                                    .find(|d| {
                                        d.primary_l3_ips()
                                            .iter()
                                            .any(|(_, c)| c.addr == ip.src_ip)
                                    })
                                    .map(|d| d.id)
                                    .unwrap_or(dev.id);
                                decisions.push(format!(
                                    "CAPWAP Join-Ack received from AC {} (ok={ok})",
                                    ip.src_ip
                                ));
                                self.captured_capwap.push((dev.id, ac_id, *ok));
                            }
                        }
                    }
                    return;
                }

                // Not local: only routers/L3 switches/SRX forward transit IP packets
                if !dev.kind.can_forward_ip() {
                    *dropped_reason = Some("End host does not perform IP forwarding".into());
                    decisions.push("Dropped: IP forwarding disabled on end device".into());
                    return;
                }

                let mut fwd = ip.clone();
                let effective_vrf = match fbf_vrf.as_deref() {
                    Some("master" | "default" | "inet.0") => None,
                    Some(ri) => Some(ri),
                    None => ingress_vrf,
                };

                // Compute ECMP flow hash once BEFORE SNAT so policy, interface SNAT, flow session, and forwarding select the exact same egress interface
                let flow_hash = compute_flow_hash(&fwd);
                let (out_if_name, egress_if_ip) =
                    match resolve_route_with_hash(dev, effective_vrf, fwd.dst_ip, flow_hash) {
                        Some(RouteResolution::Forward(r)) => {
                            let eip = dev
                                .interfaces
                                .get(&r.egress_if)
                                .and_then(|i| i.ipv4.first())
                                .map(|c| c.addr);
                            (Some(r.egress_if), eip)
                        }
                        _ => (None, None),
                    };
                let out_ri = out_if_name
                    .as_deref()
                    .and_then(|oif| dev.interfaces.get(oif))
                    .and_then(|i| i.routing_instance.as_deref());
                let out_zone = out_if_name
                    .as_deref()
                    .and_then(|oif| dev.security.zone_name_for_interface(oif))
                    .map(str::to_string);

                let (fwd_proto, fwd_sp, fwd_dp) = extract_ipv4_proto_ports(&fwd);
                let orig_src_ip = fwd.src_ip;
                let mut matched_policy_name = String::from("packet-mode");
                let mut matched_log_close = false;
                let mut nat_src_ip = None;

                // Clean stale PAT port mappings if sessions were cleared externally
                if dev.security.flow_sessions.is_empty() {
                    self.session_pat_ports.retain(|(did, _), _| *did != dev.id);
                }

                // P0-1: Enforce SRX Default Deny on ALL SRX devices (including 0-zone SRX!) or any device with zones/policies,
                // unless explicit inet packet-mode or FBF packet-mode is active.
                let enforce_security_policies = !filter_packet_mode
                    && (dev.kind == DeviceKind::Srx || dev.security.has_security_enforcement())
                    && !is_explicit_packet_mode(dev, false);

                // Match existing RETURN session (#90 glue: `find_session_for_icmp_error` & PAT `nat_src_port`)
                let matched_return_idx: Option<usize> = if !is_ipv4_inbound_request(&fwd) {
                    if let (Some(fz), Some(tz)) = (in_zone.as_deref(), out_zone.as_deref()) {
                        if is_icmp_err {
                            // P0-3: Match upstream ICMP TimeExceeded/DestUnreachable back to original forward session
                            let emb_tuple = wire_icmp_embedded.map(|e| {
                                (
                                    e.orig_src,
                                    e.orig_dst,
                                    e.orig_proto,
                                    e.orig_src_port,
                                    e.orig_dst_port,
                                )
                            });
                            dev.security
                                .find_session_for_icmp_error(
                                    Some(fz),
                                    wire_dst_ip,
                                    emb_tuple,
                                )
                                .filter(|&idx| {
                                    dev.security
                                        .flow_sessions
                                        .get(idx)
                                        .is_some_and(|s| s.from_zone == tz && s.to_zone == fz)
                                })
                        } else {
                            // Normal return traffic: match PAT `nat_src_port` and orig_ip cleanly
                            let exact_pat = dev.security.flow_sessions.iter().position(|s| {
                                if s.is_ipv6
                                    || s.to_zone != fz
                                    || s.from_zone != tz
                                    || s.protocol != fwd_proto
                                {
                                    return false;
                                }
                                let eff_dst = s.nat_dst_ip.unwrap_or(s.dst_ip);
                                let eff_src = s.nat_src_ip.unwrap_or(s.src_ip);
                                let eff_dport = s.nat_dst_port.unwrap_or(s.dst_port);
                                if wire_src_ip != eff_dst || wire_dst_ip != eff_src {
                                    return false;
                                }
                                if let Some(orig_ip) = rev_snat_orig_ip {
                                    if s.src_ip != orig_ip {
                                        return false;
                                    }
                                }
                                if let Some(wp) = rev_snat_wire_port {
                                    if let Some(nsp) = s.nat_src_port {
                                        if wp != nsp {
                                            return false;
                                        }
                                    } else if let Some(&(_, x_sp)) =
                                        self.session_pat_ports.get(&(dev.id, s.id))
                                    {
                                        if wp != x_sp {
                                            return false;
                                        }
                                    }
                                }
                                if fwd_proto == 1 {
                                    let eff_sport = s.nat_src_port.unwrap_or(s.src_port);
                                    wire_sp == eff_sport
                                        || (s.nat_src_port.is_none() && wire_sp == s.src_port)
                                } else {
                                    let eff_sport = s.nat_src_port.unwrap_or(s.src_port);
                                    wire_sp == eff_dport
                                        && (wire_dp == eff_sport || flow_lookup_dp == s.src_port)
                                }
                            });
                            exact_pat.or_else(|| {
                                dev.security.find_matching_flow_session_in_zones(
                                    fz,
                                    tz,
                                    wire_src_ip,
                                    wire_dst_ip,
                                    fwd_proto,
                                    wire_sp,
                                    wire_dp,
                                )
                            })
                        }
                    } else {
                        None
                    }
                } else {
                    None
                };
                let is_return_session = matched_return_idx.is_some();

                // P0-4 (#90 glue): Forward Session Fast-Path via `find_forward_flow_session`
                let matched_fwd_idx: Option<usize> = if is_ipv4_inbound_request(&fwd)
                    && (enforce_security_policies || !dev.security.zones.is_empty())
                {
                    if let (Some(fz), Some(tz)) = (in_zone.as_deref(), out_zone.as_deref()) {
                        dev.security
                            .find_forward_flow_session(
                                fz,
                                tz,
                                wire_src_ip,
                                wire_dst_ip,
                                fwd_proto,
                                wire_sp,
                                wire_dp,
                            )
                            .filter(|&idx| {
                                let s = &dev.security.flow_sessions[idx];
                                if enforce_security_policies
                                    && !session_policy_still_active(&dev.security, s)
                                {
                                    return false;
                                }
                                if let Some(&(orig_nsp, _)) =
                                    self.session_pat_ports.get(&(dev.id, s.id))
                                {
                                    orig_nsp == nat_wire_sp
                                } else {
                                    true
                                }
                            })
                    } else {
                        None
                    }
                } else {
                    None
                };
                let is_forward_fast_path = matched_fwd_idx.is_some();

                // SRX Security Policy enforcement (Slow-Path only; skipped on Return & Forward Fast-Path sessions)
                let fwd_icmp_type = if fwd.protocol == 50 {
                    None
                } else {
                    icmp_type_for_payload(&fwd.payload, false)
                };
                let fwd_icmp_code = if fwd.protocol == 50 {
                    None
                } else {
                    effective_icmp_code(&fwd.payload, frame.icmp_code)
                };
                let mut policy_ipsec_vpn: Option<(String, String)> = None;
                if enforce_security_policies {
                    if let Some(ridx) = matched_return_idx {
                        decisions.push(format!(
                            "Security flow session matched return traffic {} -> {}",
                            fwd.src_ip, fwd.dst_ip
                        ));
                        if frame.esp.is_none() {
                            let s = &dev.security.flow_sessions[ridx];
                            let vpn_opt = dev
                                .security
                                .find_policy_based_ipsec_vpn(&s.from_zone, &s.to_zone, &s.policy_name)
                                .or_else(|| {
                                    if let (Some(fz), Some(tz)) =
                                        (in_zone.as_deref(), out_zone.as_deref())
                                    {
                                        dev.security
                                            .find_policy_tunnel_for_flow_with_icmp(
                                                fz,
                                                tz,
                                                fwd.src_ip,
                                                fwd.dst_ip,
                                                fwd_proto,
                                                fwd_sp,
                                                fwd_dp,
                                                fwd_icmp_type,
                                                fwd_icmp_code,
                                            )
                                            .map(|(_, v)| v)
                                    } else {
                                        None
                                    }
                                });
                            if let Some(vpn) = vpn_opt {
                                if vpn.bind_interface.is_none() {
                                    if vpn_external_if_matches(dev, vpn, logical_if) {
                                        let msg = format!(
                                            "Security policy '{}' requires IPsec ESP tunnel '{}' (plaintext return traffic denied on {logical_if})",
                                            s.policy_name, vpn.name
                                        );
                                        decisions.push(msg.clone());
                                        *dropped_reason = Some(msg);
                                        return;
                                    }
                                    policy_ipsec_vpn =
                                        Some((s.policy_name.clone(), vpn.name.clone()));
                                }
                            }
                        }
                    } else if let Some(fidx) = matched_fwd_idx {
                        let s = &dev.security.flow_sessions[fidx];
                        matched_policy_name = s.policy_name.clone();
                        decisions.push(format!(
                            "Security flow session #{} fast-path hit ({} -> {})",
                            s.id, fwd.src_ip, fwd.dst_ip
                        ));
                        if frame.esp.is_none() {
                            let vpn_opt = if let (Some(fz), Some(tz)) =
                                (in_zone.as_deref(), out_zone.as_deref())
                            {
                                dev.security
                                    .find_policy_based_ipsec_vpn(fz, tz, &s.policy_name)
                                    .or_else(|| {
                                        dev.security
                                            .find_policy_tunnel_for_flow_with_icmp(
                                                fz,
                                                tz,
                                                fwd.src_ip,
                                                fwd.dst_ip,
                                                fwd_proto,
                                                fwd_sp,
                                                fwd_dp,
                                                fwd_icmp_type,
                                                fwd_icmp_code,
                                            )
                                            .map(|(_, v)| v)
                                    })
                            } else {
                                None
                            };
                            if let Some(vpn) = vpn_opt {
                                if vpn.bind_interface.is_none() {
                                    if vpn_external_if_matches(dev, vpn, logical_if) {
                                        let msg = format!(
                                            "Security policy '{}' requires IPsec ESP tunnel '{}' (plaintext denied on {logical_if})",
                                            s.policy_name, vpn.name
                                        );
                                        decisions.push(msg.clone());
                                        *dropped_reason = Some(msg);
                                        return;
                                    }
                                    policy_ipsec_vpn =
                                        Some((s.policy_name.clone(), vpn.name.clone()));
                                }
                            }
                        }
                    } else if let (Some(fz), Some(tz)) = (in_zone.as_deref(), out_zone.as_deref()) {
                        let eval = if let Some(mdev) = topo.devices.get_mut(&dev.id) {
                            mdev.security
                                .evaluate_policies_ip_with_icmp(
                                    fz,
                                    tz,
                                    IpAddr::V4(fwd.src_ip),
                                    IpAddr::V4(fwd.dst_ip),
                                    fwd_proto,
                                    fwd_sp,
                                    fwd_dp,
                                    fwd_icmp_type,
                                    fwd_icmp_code,
                                    true,
                                )
                                .or_else(|| {
                                    let default_act = if mdev.security.default_policy_permit {
                                        SecurityPolicyAction::Permit
                                    } else {
                                        SecurityPolicyAction::Deny
                                    };
                                    Some((
                                        "default-policy".to_string(),
                                        default_act,
                                        false,
                                        false,
                                    ))
                                })
                        } else {
                            None
                        };
                        if let Some((pol_name, action, log_init, log_close)) = eval {
                            matched_policy_name = pol_name.clone();
                            matched_log_close = log_close;
                            if action != SecurityPolicyAction::Permit {
                                let msg = format!(
                                    "Security policy '{pol_name}' {} ({fz} -> {tz}) {} -> {}",
                                    action.label(),
                                    fwd.src_ip,
                                    fwd.dst_ip
                                );
                                decisions.push(msg.clone());
                                *dropped_reason = Some(msg);
                                if let Some(mdev) = topo.devices.get_mut(&dev.id) {
                                    if log_init {
                                        mdev.security.security_logs.push(format_flow_log(
                                            "RT_FLOW_SESSION_DENY",
                                            &pol_name,
                                            fz,
                                            tz,
                                            fwd_proto,
                                            IpAddr::V4(fwd.src_ip),
                                            fwd_sp,
                                            IpAddr::V4(fwd.dst_ip),
                                            fwd_dp,
                                        ));
                                    }
                                }
                                if action == SecurityPolicyAction::Reject && !is_icmp_err {
                                    let src_ip = dev
                                        .interfaces
                                        .get(logical_if)
                                        .and_then(|i| i.ipv4.first())
                                        .map(|c| c.addr)
                                        .or_else(|| {
                                            dev.l3_ips_in_vrf(ingress_vrf)
                                                .first()
                                                .map(|(_, c)| c.addr)
                                        })
                                        .unwrap_or(Ipv4Addr::UNSPECIFIED);
                                    if !src_ip.is_unspecified() {
                                        let unreach = Ipv4Packet::new(
                                            src_ip,
                                            fwd.src_ip,
                                            64,
                                            1,
                                            L3Payload::Icmp(IcmpPacket::DestUnreachable),
                                        );
                                        if self
                                            .evaluate_lo0_output_filter_v4(
                                                topo, dev.id, &unreach, None,
                                            )
                                            .is_none()
                                        {
                                            let _ = self.forward_ip_from_device_in_vrf_meta(
                                                topo,
                                                dev,
                                                ingress_vrf,
                                                unreach,
                                                None,
                                                Some(embedded_flow_v4(&fwd)),
                                                decisions,
                                                outputs,
                                            );
                                        }
                                    }
                                }
                                return;
                            }
                            decisions.push(format!(
                                "Security policy '{pol_name}' permit ({fz} -> {tz})"
                            ));
                            if frame.esp.is_none() {
                                if let Some(vpn) =
                                    dev.security.find_policy_based_ipsec_vpn(fz, tz, &pol_name)
                                {
                                    if vpn.bind_interface.is_none() {
                                        if vpn_external_if_matches(dev, vpn, logical_if) {
                                            let msg = format!(
                                                "Security policy '{pol_name}' requires IPsec ESP tunnel '{}' (plaintext denied on {logical_if})",
                                                vpn.name
                                            );
                                            decisions.push(msg.clone());
                                            *dropped_reason = Some(msg);
                                            return;
                                        }
                                        policy_ipsec_vpn =
                                            Some((pol_name.clone(), vpn.name.clone()));
                                    }
                                }
                            }
                            if log_init {
                                if let Some(mdev) = topo.devices.get_mut(&dev.id) {
                                    mdev.security.security_logs.push(format_flow_log(
                                        "RT_FLOW_SESSION_CREATE",
                                        &pol_name,
                                        fz,
                                        tz,
                                        fwd_proto,
                                        IpAddr::V4(fwd.src_ip),
                                        fwd_sp,
                                        IpAddr::V4(fwd.dst_ip),
                                        fwd_dp,
                                    ));
                                }
                            }
                        }
                    } else if in_zone.is_none() || (out_if_name.is_some() && out_zone.is_none()) {
                        let fz_label = in_zone.as_deref().unwrap_or("none");
                        let tz_label = out_zone.as_deref().unwrap_or("none");
                        let msg = format!(
                            "Security policy denied transit traffic ({fz_label} -> {tz_label}) {} -> {}: unbound security zone",
                            fwd.src_ip, fwd.dst_ip
                        );
                        decisions.push(msg.clone());
                        *dropped_reason = Some(msg);
                        return;
                    }
                }

                // Phase B P1: TTL expiration check AFTER SRX security policy so denied packets never leak TimeExceeded
                if fwd.ttl <= 1 {
                    decisions.push(format!(
                        "TTL expired at {} -> sending ICMP Time Exceeded",
                        dev.name
                    ));
                    if !is_icmp_err {
                        let src_ip = dev
                            .interfaces
                            .get(logical_if)
                            .and_then(|i| i.ipv4.first())
                            .map(|c| c.addr)
                            .or_else(|| {
                                dev.l3_ips_in_vrf(ingress_vrf)
                                    .first()
                                    .map(|(_, c)| c.addr)
                            })
                            .unwrap_or(Ipv4Addr::UNSPECIFIED);
                        if !src_ip.is_unspecified() {
                            let te_pkt = Ipv4Packet::new(
                                src_ip,
                                fwd.src_ip,
                                64,
                                1,
                                L3Payload::Icmp(IcmpPacket::TimeExceeded),
                            );
                            if self
                                .evaluate_lo0_output_filter_v4(topo, dev.id, &te_pkt, None)
                                .is_none()
                            {
                                let _ = self.forward_ip_from_device_in_vrf_meta(
                                    topo,
                                    dev,
                                    ingress_vrf,
                                    te_pkt,
                                    None,
                                    Some(embedded_flow_v4(&fwd)),
                                    decisions,
                                    outputs,
                                );
                            }
                        }
                    }
                    return;
                }
                fwd.ttl -= 1;

                // Commit Destination / Static NAT hit count and reverse state only after security policy permits (slow-path only)
                if !is_forward_fast_path && out_if_name.is_some() {
                    for (rule_idx, inside_ip, inside_port, orig_src, vip_ip, vip_port) in
                        pending_static_dnat.into_iter().chain(pending_dnat)
                    {
                        if let Some(mdev) = topo.devices.get_mut(&dev.id) {
                            if let Some(r) = mdev.nat_rules.get_mut(rule_idx) {
                                r.hit_count += 1;
                            }
                            mdev.security.insert_dnat_reverse(
                                fwd_proto,
                                inside_ip,
                                inside_port,
                                orig_src,
                                vip_ip,
                                vip_port,
                            );
                        }
                    }
                }

                // Forward Fast-Path: re-apply session's recorded Source NAT / PAT translation directly
                let mut recorded_pat_pair: Option<(u16, u16)> = None;
                if let Some(fidx) = matched_fwd_idx {
                    let sess_snap = dev.security.flow_sessions[fidx].clone();
                    if let Some(snat_ip) = sess_snap.nat_src_ip {
                        fwd.src_ip = snat_ip;
                        nat_src_ip = Some(snat_ip);
                        if let Some(x_nsp) = sess_snap.nat_src_port {
                            rewrite_l3_nat_src_port(&mut fwd.payload, x_nsp);
                        } else if let Some(&(orig_nsp, x_nsp)) =
                            self.session_pat_ports.get(&(dev.id, sess_snap.id))
                        {
                            if x_nsp != orig_nsp {
                                rewrite_l3_nat_src_port(&mut fwd.payload, x_nsp);
                            }
                        }
                        decisions.push(format!(
                            "Source NAT fast-path translated {} -> {}",
                            orig_src_ip, snat_ip
                        ));
                    }
                } else if !is_return_nat
                    && !is_return_session
                    && out_if_name.is_some()
                    && !dev.nat_rules.is_empty()
                {
                    // Source NAT on new transit flows (#90 glue: `evaluate_source_nat_detailed`, `NatLookupResult::Off`, `port_no_translation`)
                    match evaluate_source_nat_detailed(
                        &dev.nat_rules,
                        fwd.src_ip,
                        Some(fwd.dst_ip),
                        egress_if_ip,
                        Some(logical_if),
                        out_if_name.as_deref(),
                        in_zone.as_deref(),
                        out_zone.as_deref(),
                        ingress_vrf,
                        out_ri,
                    ) {
                        Some(NatLookupResult::Off { rule_idx }) => {
                            if let Some(mdev) = topo.devices.get_mut(&dev.id) {
                                if let Some(r) = mdev.nat_rules.get_mut(rule_idx) {
                                    r.hit_count += 1;
                                }
                            }
                            decisions.push(format!("Source NAT off rule matched for {}", fwd.src_ip));
                        }
                        Some(NatLookupResult::Translated {
                            ip: mut snat_ip,
                            rule_idx,
                            port_no_translation,
                            ..
                        }) => {
                            let orig_src = fwd.src_ip;
                            let (snat_proto, orig_sp, orig_dp) = extract_l3_nat_tuple(&fwd.payload);
                            let is_pat = dev.nat_rules.get(rule_idx).is_some_and(|r| {
                                matches!(r.kind, NatKind::InterfacePat | NatKind::SourcePat)
                            });
                            let can_remap_port = !port_no_translation
                                && is_pat
                                && matches!(
                                    fwd.payload,
                                    L3Payload::Icmp(IcmpPacket::EchoRequest { .. })
                                        | L3Payload::HttpProbe { .. }
                                        | L3Payload::ServiceProbe { .. }
                                );
                            let is_slot_taken_for = |cand_ip: Ipv4Addr, cand_sp: u16| -> bool {
                                let k = (cand_ip, fwd.dst_ip, snat_proto, cand_sp, orig_dp);
                                let taken_by_other_nat = topo
                                    .devices
                                    .get(&dev.id)
                                    .and_then(|d| d.nat_sessions.get(&k))
                                    .is_some_and(|&owner| owner != orig_src);
                                let taken_by_local = self
                                    .local_originated_flows
                                    .get(&(
                                        dev.id, cand_ip, fwd.dst_ip, snat_proto, cand_sp, orig_dp,
                                    ))
                                    .copied()
                                    .unwrap_or(0)
                                    > 0;
                                taken_by_other_nat || taken_by_local
                            };
                            let existing_xlated = topo.devices.get(&dev.id).and_then(|d| {
                                d.nat_sessions.iter().find_map(|(k, &v)| {
                                    if k.1 == fwd.dst_ip
                                        && k.2 == snat_proto
                                        && k.4 == orig_dp
                                        && v == orig_src
                                        && (k.0 == snat_ip
                                            || (port_no_translation
                                                && dev
                                                    .nat_rules
                                                    .get(rule_idx)
                                                    .is_some_and(|r| {
                                                        nat_rule_pool_contains_ip(r, k.0)
                                                    })))
                                    {
                                        let mapped_orig =
                                            d.nat_port_map.get(k).copied().unwrap_or(k.3);
                                        if mapped_orig == orig_sp {
                                            return Some((k.0, k.3));
                                        }
                                    }
                                    None
                                })
                            });
                            let xlated_sp = if let Some((existing_ip, sp)) = existing_xlated {
                                snat_ip = existing_ip;
                                sp
                            } else if port_no_translation {
                                if is_slot_taken_for(snat_ip, orig_sp) {
                                    let alt_ip = dev.nat_rules.get(rule_idx).and_then(|r| {
                                        find_free_pool_ip(r, |cand| {
                                            !is_slot_taken_for(cand, orig_sp)
                                        })
                                    });
                                    if let Some(free_ip) = alt_ip {
                                        snat_ip = free_ip;
                                        orig_sp
                                    } else {
                                        let msg = format!(
                                            "Source NAT port no-translation collision: {}:{} already active for another flow -> dropped",
                                            snat_ip, orig_sp
                                        );
                                        decisions.push(msg.clone());
                                        *dropped_reason = Some(msg);
                                        return;
                                    }
                                } else {
                                    orig_sp
                                }
                            } else if !can_remap_port || !is_slot_taken_for(snat_ip, orig_sp) {
                                orig_sp
                            } else {
                                let range = if snat_proto == 1 {
                                    0x8000u16..=0xfffe
                                } else {
                                    40000u16..=65000
                                };
                                match range
                                    .into_iter()
                                    .find(|&cand| !is_slot_taken_for(snat_ip, cand))
                                {
                                    Some(free_sp) => free_sp,
                                    None => {
                                        let msg = format!(
                                            "Source NAT port exhaustion on {} -> dropped",
                                            snat_ip
                                        );
                                        decisions.push(msg.clone());
                                        *dropped_reason = Some(msg);
                                        return;
                                    }
                                }
                            };
                            if xlated_sp != orig_sp {
                                rewrite_l3_nat_src_port(&mut fwd.payload, xlated_sp);
                            }
                            fwd.src_ip = snat_ip;
                            nat_src_ip = Some(snat_ip);
                            recorded_pat_pair = Some((orig_sp, xlated_sp));
                            let sess_key = (snat_ip, fwd.dst_ip, snat_proto, xlated_sp, orig_dp);
                            if !can_remap_port {
                                // Clear any stale timed-out local entry on non-remappable protocols (e.g. DNS)
                                self.local_originated_flows.remove(&(
                                    dev.id, snat_ip, fwd.dst_ip, snat_proto, xlated_sp, orig_dp,
                                ));
                            }
                            if let Some(mdev) = topo.devices.get_mut(&dev.id) {
                                mdev.nat_sessions.insert(sess_key, orig_src);
                                if xlated_sp != orig_sp {
                                    mdev.nat_port_map.insert(sess_key, orig_sp);
                                } else {
                                    mdev.nat_port_map.remove(&sess_key);
                                }
                                if let Some(r) = mdev.nat_rules.get_mut(rule_idx) {
                                    r.hit_count += 1;
                                }
                            }
                            decisions
                                .push(format!("Source NAT translated {} -> {}", orig_src, snat_ip));
                        }
                        None => {}
                    }
                }

                // Record or update security flow session when security policies or zones are configured
                let pkt_bytes = pkt_bytes_v4;
                if (enforce_security_policies || !dev.security.zones.is_empty())
                    && out_if_name.is_some()
                {
                    if let (Some(fz), Some(tz), Some(oif)) = (
                        in_zone.as_deref(),
                        out_zone.as_deref(),
                        out_if_name.as_deref(),
                    ) {
                        if let Some(ridx) = matched_return_idx {
                            if let Some(mdev) = topo.devices.get_mut(&dev.id) {
                                if let Some(s) = mdev.security.flow_sessions.get_mut(ridx) {
                                    s.packets += 1;
                                    s.bytes += pkt_bytes.max(64);
                                }
                            }
                        } else if let Some(fidx) = matched_fwd_idx {
                            if let Some(mdev) = topo.devices.get_mut(&dev.id) {
                                if let Some(s) = mdev.security.flow_sessions.get_mut(fidx) {
                                    s.packets += 1;
                                    s.bytes += pkt_bytes.max(64);
                                }
                            }
                        } else if is_ipv4_inbound_request(&fwd) {
                            let (sess_dst, sess_nat_dst, sess_nat_dport) = match dnat_applied {
                                Some((orig_d, nat_d, nat_dp)) => (orig_d, nat_d, nat_dp),
                                None => (fwd.dst_ip, None, None),
                            };
                            if let Some(mdev) = topo.devices.get_mut(&dev.id) {
                                let p_idx =
                                    mdev.security.policy_index_for(fz, tz, &matched_policy_name);
                                let nat_src_port = recorded_pat_pair.and_then(|(orig_sp, x_sp)| {
                                    if fwd_proto == 1 {
                                        (x_sp != orig_sp).then_some(x_sp)
                                    } else {
                                        Some(x_sp)
                                    }
                                });
                                let sid = mdev.security.record_flow_session_full(
                                    logical_if,
                                    oif,
                                    fz,
                                    tz,
                                    orig_src_ip,
                                    sess_dst,
                                    fwd_sp,
                                    l3_dp,
                                    nat_src_ip,
                                    nat_src_port,
                                    sess_nat_dst,
                                    sess_nat_dport,
                                    fwd_proto,
                                    &matched_policy_name,
                                    p_idx,
                                    matched_log_close,
                                );
                                if let Some((orig_nsp, x_nsp)) = recorded_pat_pair {
                                    self.session_pat_ports
                                        .insert((dev.id, sid), (orig_nsp, x_nsp));
                                } else {
                                    self.session_pat_ports
                                        .insert((dev.id, sid), (nat_wire_sp, nat_wire_sp));
                                }
                            }
                        }
                    }
                }
                decisions.push(format!(
                    "L3 Routing lookup{} for {} (TTL decremented to {})",
                    effective_vrf
                        .map(|v| format!(" [VRF {v}]"))
                        .unwrap_or_default(),
                    fwd.dst_ip,
                    fwd.ttl
                ));
                let mut fwd_meta = FrameMetaV4::from_frame(frame);
                fwd_meta.icmp_embedded = effective_icmp_embedded;
                if let Some((pol_name, vpn_name)) = policy_ipsec_vpn {
                    if fwd.protocol == 50 && fwd_meta.inner_esp_payload.is_some() {
                        *dropped_reason = Some(format!(
                            "IPsec recursive tunnel loop via policy '{pol_name}' (VPN '{vpn_name}') -> dropped"
                        ));
                    } else if let Err(reason) = self.encapsulate_and_route_vpn_frame(
                        topo,
                        dev.id,
                        &vpn_name,
                        &format!("policy '{pol_name}'"),
                        None,
                        L2Payload::Ipv4(fwd),
                        fwd_meta,
                        decisions,
                        outputs,
                    ) {
                        *dropped_reason = Some(reason);
                    }
                } else {
                    if fwd.protocol != 50 {
                        fwd_meta.esp = None;
                        fwd_meta.inner_esp_payload = None;
                        fwd_meta.inner_esp_meta = None;
                    }
                    if let Err(reason) = self.forward_ip_from_device_in_vrf_with_meta(
                        topo,
                        dev,
                        effective_vrf,
                        fwd,
                        fwd_meta,
                        flow_hash,
                        decisions,
                        outputs,
                    ) {
                        *dropped_reason = Some(reason);
                    }
                }
            }
            L2Payload::Ipv6(ip6) => {
                let ingress_vrf = dev
                    .interfaces
                    .get(logical_if)
                    .and_then(|i| i.routing_instance.as_deref());
                let pkt_bytes_v6 = u64::from(frame.l3_data_bytes.unwrap_or(56)) + 48;
                let mut fbf_vrf_v6: Option<String> = None;
                let mut filter_packet_mode_v6 = false;
                // Evaluate Junos IPv6 ingress firewall filter if configured
                // (skipped on policy-based IPsec decapsulation re-entry)
                if !from_ipsec_decap {
                let v6_in_name = dev.interfaces.get(logical_if).and_then(|i| {
                    i.filter_input_v6.as_ref().or_else(|| {
                        i.filter_input.as_ref().filter(|n| {
                            dev.firewall_filters_v6.contains_key(*n)
                                || dev.firewall_filters.get(*n).is_some_and(|f| f.is_v6)
                        })
                    })
                });
                if let Some(fname) = v6_in_name {
                    let filter_opt = dev
                        .firewall_filters_v6
                        .get(fname)
                        .or_else(|| dev.firewall_filters.get(fname).filter(|f| f.is_v6));
                    if let Some(filter) = filter_opt {
                        let eval = self.eval_firewall_v6(
                            topo,
                            dev,
                            filter,
                            ip6.src_ip,
                            ip6.dst_ip,
                            &ip6.payload,
                            frame.tcp_flags,
                            pkt_bytes_v6,
                            FirewallPacketMeta {
                                dscp: Some(frame.dscp),
                                icmp_code: effective_icmp_code(&ip6.payload, frame.icmp_code),
                            },
                        );
                        if eval.action != FirewallActionKind::Accept {
                            let msg = format!(
                                "Junos IPv6 firewall '{fname}' on {logical_if} {:?} {} -> {}",
                                eval.action, ip6.src_ip, ip6.dst_ip
                            );
                            decisions.push(msg.clone());
                            *dropped_reason = Some(msg);
                            if eval.action == FirewallActionKind::Reject
                                && !matches!(
                                    ip6.payload,
                                    L3Payload::Icmp(
                                        IcmpPacket::DestUnreachable | IcmpPacket::TimeExceeded
                                    )
                                )
                            {
                                let src_ip = dev
                                    .interfaces
                                    .get(logical_if)
                                    .and_then(|i| i.ipv6.first())
                                    .map(|c| c.addr)
                                    .or_else(|| {
                                        dev.l3_ipv6s_in_vrf(ingress_vrf)
                                            .first()
                                            .map(|(_, c)| c.addr)
                                    })
                                    .unwrap_or(Ipv6Addr::UNSPECIFIED);
                                if src_ip != Ipv6Addr::UNSPECIFIED {
                                    let unreach = Ipv6Packet::new(
                                        src_ip,
                                        ip6.src_ip,
                                        64,
                                        58,
                                        L3Payload::Icmp(IcmpPacket::DestUnreachable),
                                    );
                                    if self
                                        .evaluate_lo0_output_filter_v6(topo, dev.id, &unreach, None)
                                        .is_none()
                                    {
                                        self.forward_ipv6_from_device_in_vrf_meta(
                                            topo,
                                            dev,
                                            ingress_vrf,
                                            unreach,
                                            None,
                                            Some(embedded_flow_v6(ip6)),
                                            decisions,
                                            outputs,
                                        );
                                    }
                                }
                            }
                            return;
                        }
                        if let Some(ri) = eval.routing_instance {
                            decisions.push(format!(
                                "Junos IPv6 FBF filter '{fname}' redirected to routing-instance '{ri}'"
                            ));
                            fbf_vrf_v6 = Some(ri);
                        }
                        if eval.packet_mode {
                            decisions.push(format!(
                                "Junos IPv6 firewall '{fname}' set packet-mode bypass"
                            ));
                            filter_packet_mode_v6 = true;
                        }
                    }
                }
                }
                let lookup_vrf_v6 = match fbf_vrf_v6.as_deref() {
                    Some("master" | "default" | "inet6.0") => None,
                    Some(ri) => Some(ri),
                    None => ingress_vrf,
                };
                self.handle_ipv6_payload(
                    topo,
                    dev,
                    logical_if,
                    ingress_vrf,
                    lookup_vrf_v6,
                    ingress_vlan,
                    local_mac,
                    frame.src_mac,
                    ip6,
                    frame.l3_data_bytes,
                    frame.icmp_embedded_v6,
                    frame.tcp_flags,
                    frame.df,
                    frame.dscp,
                    frame.icmp_code,
                    filter_packet_mode_v6,
                    from_ipsec_decap,
                    decisions,
                    outputs,
                    dropped_reason,
                );
            }
            L2Payload::Lldp { .. } => {
                decisions.push("Processed LLDP neighbor PDU".into());
            }
            L2Payload::Bpdu { .. } => {
                decisions.push("Processed RSTP BPDU".into());
            }
            L2Payload::Eapol {
                username, success, ..
            } => {
                if let Some(ok) = success {
                    decisions.push(format!(
                        "802.1X supplicant received EAPoL {} for '{username}'",
                        if *ok { "Success" } else { "Failure" }
                    ));
                    self.captured_eapol.push((dev.id, *ok));
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn push_reply_to_l2(
        &self,
        topo: &Topology,
        dev: &Device,
        logical_if: &str,
        ingress_vlan: Option<u16>,
        mut frame: EthernetFrame,
        decisions: &mut Vec<String>,
        outputs: &mut Vec<(String, EthernetFrame)>,
    ) {
        if is_svi_if(logical_if) {
            frame.vlan_tag = None;
            self.svi_switch_egress(
                topo,
                dev.id,
                ingress_vlan.unwrap_or(1),
                frame,
                decisions,
                outputs,
            );
        } else {
            let phys = physical_if_name(logical_if).to_string();
            if dev.interfaces.get(&phys).is_some_and(|i| i.is_up()) {
                frame.vlan_tag = ingress_vlan.map(|vid| Dot1QTag { vid, pcp: 0 });
                outputs.push((phys, frame));
            }
        }
    }

    fn forward_ip_from_device(
        &mut self,
        topo: &mut Topology,
        dev: &Device,
        pkt: Ipv4Packet,
        decisions: &mut Vec<String>,
        outputs: &mut Vec<(String, EthernetFrame)>,
    ) -> Result<(), String> {
        self.forward_ip_from_device_in_vrf(topo, dev, None, pkt, decisions, outputs)
    }

    fn forward_ip_from_device_in_vrf(
        &mut self,
        topo: &mut Topology,
        dev: &Device,
        vrf: Option<&str>,
        pkt: Ipv4Packet,
        decisions: &mut Vec<String>,
        outputs: &mut Vec<(String, EthernetFrame)>,
    ) -> Result<(), String> {
        self.forward_ip_from_device_in_vrf_with_size(topo, dev, vrf, pkt, None, decisions, outputs)
    }

    #[allow(clippy::too_many_arguments)]
    fn forward_ip_from_device_in_vrf_with_size(
        &mut self,
        topo: &mut Topology,
        dev: &Device,
        vrf: Option<&str>,
        pkt: Ipv4Packet,
        data_bytes: Option<u16>,
        decisions: &mut Vec<String>,
        outputs: &mut Vec<(String, EthernetFrame)>,
    ) -> Result<(), String> {
        self.forward_ip_from_device_in_vrf_meta(
            topo, dev, vrf, pkt, data_bytes, None, decisions, outputs,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn forward_ip_from_device_in_vrf_meta(
        &mut self,
        topo: &mut Topology,
        dev: &Device,
        vrf: Option<&str>,
        pkt: Ipv4Packet,
        data_bytes: Option<u16>,
        icmp_embedded: Option<EmbeddedFlowV4>,
        decisions: &mut Vec<String>,
        outputs: &mut Vec<(String, EthernetFrame)>,
    ) -> Result<(), String> {
        let flow_hash = compute_flow_hash(&pkt);
        let tcp_flags = default_tcp_flags_for(pkt.protocol, &pkt.payload);
        let meta = FrameMetaV4 {
            l3_data_bytes: data_bytes,
            icmp_embedded,
            tcp_flags,
            ..FrameMetaV4::default()
        };
        self.forward_ip_from_device_in_vrf_with_meta(
            topo, dev, vrf, pkt, meta, flow_hash, decisions, outputs,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn forward_ip_from_device_in_vrf_with_meta(
        &mut self,
        topo: &mut Topology,
        dev: &Device,
        vrf: Option<&str>,
        pkt: Ipv4Packet,
        meta: FrameMetaV4,
        flow_hash: u64,
        decisions: &mut Vec<String>,
        outputs: &mut Vec<(String, EthernetFrame)>,
    ) -> Result<(), String> {
        let data_bytes = meta.l3_data_bytes;
        let route = match resolve_route_with_hash(dev, vrf, pkt.dst_ip, flow_hash) {
            Some(RouteResolution::Forward(r)) => r,
            Some(RouteResolution::Discard) => {
                decisions.push(format!(
                    "Discard route matched for {} -> dropped silently",
                    pkt.dst_ip
                ));
                return Err(format!("Discard route for {}", pkt.dst_ip));
            }
            Some(RouteResolution::Reject) => {
                decisions.push(format!(
                    "Reject route matched for {} -> sending ICMP Dest Unreachable",
                    pkt.dst_ip
                ));
                if !matches!(
                    pkt.payload,
                    L3Payload::Icmp(IcmpPacket::DestUnreachable | IcmpPacket::TimeExceeded)
                ) {
                    let src_ip = dev
                        .l3_ips_in_vrf(vrf)
                        .first()
                        .map(|(_, c)| c.addr)
                        .or_else(|| dev.primary_l3_ips().first().map(|(_, c)| c.addr))
                        .unwrap_or(Ipv4Addr::UNSPECIFIED);
                    if !src_ip.is_unspecified() {
                        let unreach = Ipv4Packet::new(
                            src_ip,
                            pkt.src_ip,
                            64,
                            1,
                            L3Payload::Icmp(IcmpPacket::DestUnreachable),
                        );
                        if self
                            .evaluate_lo0_output_filter_v4(topo, dev.id, &unreach, None)
                            .is_none()
                        {
                            let _ = self.forward_ip_from_device_in_vrf_meta(
                                topo,
                                dev,
                                vrf,
                                unreach,
                                None,
                                Some(embedded_flow_v4(&pkt)),
                                decisions,
                                outputs,
                            );
                        }
                    }
                }
                return Err(format!("Reject route for {}", pkt.dst_ip));
            }
            None => {
                decisions.push(format!("Route lookup miss for {}", pkt.dst_ip));
                return Err(format!("No route to {}", pkt.dst_ip));
            }
        };

        // Enforce egress interface MTU (explicit MTU always, or default 1500 when DF is set -> ICMP Type 3 Code 4)
        if let Some(mtu_err) = check_interface_mtu_v4_with_df(
            dev,
            &route.egress_if,
            data_bytes,
            route.mpls_push_labels.len(),
            meta.df,
        ) {
            decisions.push(mtu_err.clone());
            if !matches!(
                pkt.payload,
                L3Payload::Icmp(IcmpPacket::DestUnreachable | IcmpPacket::TimeExceeded)
            ) {
                let src_ip = dev
                    .interfaces
                    .get(&route.egress_if)
                    .and_then(|i| i.ipv4.first())
                    .map(|c| c.addr)
                    .or_else(|| dev.l3_ips_in_vrf(vrf).first().map(|(_, c)| c.addr))
                    .unwrap_or(Ipv4Addr::UNSPECIFIED);
                if !src_ip.is_unspecified() {
                    let unreach = Ipv4Packet::new(
                        src_ip,
                        pkt.src_ip,
                        64,
                        1,
                        L3Payload::Icmp(IcmpPacket::DestUnreachable),
                    );
                    let err_icmp_code = if meta.df { Some(4) } else { None };
                    if self
                        .evaluate_lo0_output_filter_v4_with_meta(
                            topo,
                            dev.id,
                            &unreach,
                            None,
                            FirewallPacketMeta {
                                dscp: Some(0),
                                icmp_code: err_icmp_code,
                            },
                        )
                        .is_none()
                    {
                        let err_meta = FrameMetaV4 {
                            icmp_embedded: Some(embedded_flow_v4(&pkt)),
                            icmp_code: err_icmp_code,
                            ..FrameMetaV4::default()
                        };
                        let _ = self.forward_ip_from_device_in_vrf_with_meta(
                            topo,
                            dev,
                            vrf,
                            unreach,
                            err_meta,
                            compute_flow_hash(&pkt),
                            decisions,
                            outputs,
                        );
                    }
                }
            }
            return Err(mtu_err);
        }

        // Evaluate Junos egress interface firewall filter if configured
        if let Some(fname) = dev
            .interfaces
            .get(&route.egress_if)
            .and_then(|i| i.filter_output.as_ref())
        {
            if let Some(filter) = dev.firewall_filters.get(fname) {
                let pkt_bytes = u64::from(data_bytes.unwrap_or(56)) + 28;
                let eff_tcp_flags =
                    meta.tcp_flags.or_else(|| default_tcp_flags_for(pkt.protocol, &pkt.payload));
                let eval = self.eval_firewall_v4(
                    topo,
                    dev,
                    filter,
                    pkt.src_ip,
                    pkt.dst_ip,
                    pkt.protocol,
                    &pkt.payload,
                    eff_tcp_flags,
                    pkt_bytes,
                    FirewallPacketMeta {
                        dscp: Some(meta.dscp),
                        icmp_code: effective_icmp_code(&pkt.payload, meta.icmp_code),
                    },
                );
                if eval.action != FirewallActionKind::Accept {
                    let msg = format!(
                        "Junos egress firewall '{fname}' on {} {:?} {} -> {}",
                        route.egress_if, eval.action, pkt.src_ip, pkt.dst_ip
                    );
                    decisions.push(msg.clone());
                    if eval.action == FirewallActionKind::Reject
                        && !matches!(
                            pkt.payload,
                            L3Payload::Icmp(
                                IcmpPacket::DestUnreachable | IcmpPacket::TimeExceeded
                            )
                        )
                    {
                        let src_ip = dev
                            .interfaces
                            .get(&route.egress_if)
                            .and_then(|i| i.ipv4.first())
                            .map(|c| c.addr)
                            .or_else(|| dev.l3_ips_in_vrf(vrf).first().map(|(_, c)| c.addr))
                            .unwrap_or(Ipv4Addr::UNSPECIFIED);
                        if !src_ip.is_unspecified() {
                            let unreach = Ipv4Packet::new(
                                src_ip,
                                pkt.src_ip,
                                64,
                                1,
                                L3Payload::Icmp(IcmpPacket::DestUnreachable),
                            );
                            if self
                                .evaluate_lo0_output_filter_v4(topo, dev.id, &unreach, None)
                                .is_none()
                            {
                                let _ = self.forward_ip_from_device_in_vrf_meta(
                                    topo,
                                    dev,
                                    vrf,
                                    unreach,
                                    None,
                                    Some(embedded_flow_v4(&pkt)),
                                    decisions,
                                    outputs,
                                );
                            }
                        }
                    }
                    return Err(msg);
                }
            }
        }

        let no_prop = mpls_no_propagate_ttl(dev);
        let mpls_labels = make_mpls_stack(&route.mpls_push_labels, pkt.ttl, no_prop);
        let ethertype = if mpls_labels.is_empty() {
            ETHERTYPE_IPV4
        } else {
            decisions.push(format!(
                "MPLS Push labels {:?} (TTL={})",
                route.mpls_push_labels,
                mpls_labels.first().map(|l| l.ttl).unwrap_or(64)
            ));
            ETHERTYPE_MPLS
        };

        // If egress is an SVI (irb.X / vlan.X), resolve L2 switch port for next_hop MAC
        if is_svi_if(&route.egress_if) {
            let vid = route.egress_vlan.unwrap_or(1);
            let svi_mac = dev
                .interfaces
                .get(&route.egress_if)
                .map(|i| i.mac)
                .unwrap_or(MacAddr::ZERO);

            if let Some(arp_mac) =
                lookup_arp_for_egress(dev, &route.egress_if, vrf, route.next_hop_ip)
            {
                decisions.push(format!(
                    "SVI {} ARP hit: {} -> {}",
                    route.egress_if, route.next_hop_ip, arp_mac
                ));
                let fid = self.alloc_frame_id();
                let mut base = EthernetFrame::new(
                    fid,
                    svi_mac,
                    arp_mac,
                    None,
                    ethertype,
                    L2Payload::Ipv4(pkt),
                );
                base.mpls_labels = mpls_labels;
                meta.apply_to(&mut base);
                self.svi_switch_egress(topo, dev.id, vid, base, decisions, outputs);
            } else {
                decisions.push(format!(
                    "SVI {} ARP miss for {} -> broadcasting ARP Request on VLAN {vid}",
                    route.egress_if, route.next_hop_ip
                ));
                let arp_fid = self.alloc_frame_id();
                let arp_base = EthernetFrame::new(
                    arp_fid,
                    svi_mac,
                    MacAddr::BROADCAST,
                    None,
                    ETHERTYPE_ARP,
                    L2Payload::Arp(ArpPacket {
                        op: ArpOp::Request,
                        sender_mac: svi_mac,
                        sender_ip: route.src_ip,
                        target_mac: MacAddr::ZERO,
                        target_ip: route.next_hop_ip,
                    }),
                );
                // Queue on SVI and flood ARP across VLAN ports
                self.svi_switch_egress_with_pending(
                    topo,
                    dev.id,
                    &route.egress_if,
                    vid,
                    arp_base,
                    route.next_hop_ip,
                    mpls_labels,
                    pkt,
                    meta,
                    decisions,
                    outputs,
                );
            }
            return Ok(());
        }

        let phys = physical_if_name(&route.egress_if).to_string();
        let Some(iface) = dev.interfaces.get(&phys) else {
            return Err(format!("Egress interface {phys} missing"));
        };
        let src_mac = iface.mac;

        if phys.starts_with("st0.") {
            if pkt.protocol == 50 && meta.inner_esp_payload.is_some() {
                return Err(format!(
                    "IPsec recursive tunnel loop via {phys} -> dropped"
                ));
            }
            decisions.push(format!("Route via {} (IPsec tunnel)", route.egress_if));
            return self.encapsulate_and_route_st0_frame(
                topo,
                dev.id,
                &phys,
                L2Payload::Ipv4(pkt),
                meta,
                decisions,
                outputs,
            );
        }

        if let Some(arp_mac) =
            lookup_arp_for_egress(dev, &route.egress_if, vrf, route.next_hop_ip)
        {
            decisions.push(format!(
                "Route via {} (next-hop {}, ARP {})",
                route.egress_if, route.next_hop_ip, arp_mac
            ));
            let fid = self.alloc_frame_id();
            let mut frame = EthernetFrame::new(
                fid,
                src_mac,
                arp_mac,
                route.egress_vlan.map(|vid| Dot1QTag { vid, pcp: 0 }),
                ethertype,
                L2Payload::Ipv4(pkt),
            );
            frame.mpls_labels = mpls_labels;
            meta.apply_to(&mut frame);
            outputs.push((phys, frame));
        } else {
            decisions.push(format!(
                "Route via {}, ARP miss for {} -> queuing packet & sending ARP Request",
                route.egress_if, route.next_hop_ip
            ));
            self.pending_arp
                .entry((dev.id, route.egress_if.clone(), route.next_hop_ip))
                .or_default()
                .push(PendingIpPacket {
                    egress_if: phys.clone(),
                    egress_vlan: route.egress_vlan,
                    mpls_labels,
                    payload: L2Payload::Ipv4(pkt),
                    meta,
                });
            let arp_fid = self.alloc_frame_id();
            outputs.push((
                phys,
                EthernetFrame::new(
                    arp_fid,
                    src_mac,
                    MacAddr::BROADCAST,
                    route.egress_vlan.map(|vid| Dot1QTag { vid, pcp: 0 }),
                    ETHERTYPE_ARP,
                    L2Payload::Arp(ArpPacket {
                        op: ArpOp::Request,
                        sender_mac: src_mac,
                        sender_ip: route.src_ip,
                        target_mac: MacAddr::ZERO,
                        target_ip: route.next_hop_ip,
                    }),
                ),
            ));
        }
        Ok(())
    }

    /// Encapsulates an inner IPv4/IPv6 packet bound for an IPsec tunnel (`st0.x`) into a real
    /// outer IPv4 ESP packet (`protocol = 50`, `EspHeader` with deterministic FNV-1a SPI,
    /// `inner_esp_payload = Some(inner)`) and routes it via the normal global IPv4 forwarding table
    /// out the WAN interface so intermediate WAN routers genuinely route, trace, animate, and filter ESP.
    #[allow(clippy::too_many_arguments)]
    fn encapsulate_and_route_st0_frame(
        &mut self,
        topo: &mut Topology,
        dev_id: DeviceId,
        st_if: &str,
        inner_payload: L2Payload,
        meta: FrameMetaV4,
        decisions: &mut Vec<String>,
        outputs: &mut Vec<(String, EthernetFrame)>,
    ) -> Result<(), String> {
        let initial_vpn = topo.devices.get(&dev_id).and_then(|d| {
            d.security
                .ipsec_vpns
                .values()
                .find(|v| {
                    v.bind_interface.as_deref() == Some(st_if)
                        && (v.established || v.is_on_traffic())
                })
                .map(|v| v.name.clone())
        });
        let Some(vpn_name) = initial_vpn else {
            let msg = format!("IPsec tunnel {st_if} has no established VPN SA -> dropped");
            decisions.push(msg.clone());
            return Err(msg);
        };
        self.encapsulate_and_route_vpn_frame(
            topo,
            dev_id,
            &vpn_name,
            st_if,
            Some(st_if),
            inner_payload,
            meta,
            decisions,
            outputs,
        )
    }

    /// Shared IPsec ESP encapsulation & outer-IP routing helper used by BOTH route-based (`st0.x`)
    /// and policy-based (`then permit tunnel ipsec-vpn <vpn>`) VPNs.
    #[allow(clippy::too_many_arguments)]
    fn encapsulate_and_route_vpn_frame(
        &mut self,
        topo: &mut Topology,
        dev_id: DeviceId,
        vpn_name: &str,
        source_label: &str,
        st_if: Option<&str>,
        inner_payload: L2Payload,
        mut meta: FrameMetaV4,
        decisions: &mut Vec<String>,
        outputs: &mut Vec<(String, EthernetFrame)>,
    ) -> Result<(), String> {
        let initial_state = topo.devices.get(&dev_id).and_then(|d| {
            d.security
                .ipsec_vpns
                .get(vpn_name)
                .filter(|v| v.established || v.is_on_traffic())
                .map(|v| (v.established, v.is_on_traffic()))
        });
        let Some((was_established, is_on_traffic)) = initial_state else {
            let msg = format!("IPsec VPN '{vpn_name}' via {source_label} has no established SA -> dropped");
            decisions.push(msg.clone());
            return Err(msg);
        };

        // P0-2: Enforce `traffic-selector` / `proxy-identity` and `establish-tunnels on-traffic`
        let (inner_src_v4, inner_dst_v4) = match &inner_payload {
            L2Payload::Ipv4(ip) => (ip.src_ip, ip.dst_ip),
            _ => (Ipv4Addr::UNSPECIFIED, Ipv4Addr::UNSPECIFIED),
        };
        if matches!(inner_payload, L2Payload::Ipv4(_)) {
            let allowed = topo.devices.get(&dev_id).is_some_and(|d| {
                d.security
                    .ipsec_traffic_selector_allows(vpn_name, inner_src_v4, inner_dst_v4)
            });
            if !allowed {
                let msg = format!(
                    "IPsec VPN '{vpn_name}' traffic-selector denied outbound {inner_src_v4} -> {inner_dst_v4} via {source_label}"
                );
                decisions.push(msg.clone());
                return Err(msg);
            }
        }
        if !was_established && is_on_traffic {
            let ok = if let Some(st) = st_if {
                crate::protocols::security::trigger_ipsec_on_traffic(
                    topo,
                    dev_id,
                    st,
                    inner_src_v4,
                    inner_dst_v4,
                )
            } else {
                crate::protocols::security::trigger_policy_ipsec_on_traffic(
                    topo,
                    dev_id,
                    vpn_name,
                    inner_src_v4,
                    inner_dst_v4,
                )
            };
            if !ok {
                let msg = format!("IPsec VPN '{vpn_name}' on-traffic negotiation failed -> dropped");
                decisions.push(msg.clone());
                return Err(msg);
            }
            decisions.push(format!(
                "IPsec VPN '{vpn_name}' on-traffic SA negotiated via {source_label}"
            ));
        }

        let Some(dev_snap) = topo.devices.get(&dev_id).cloned() else {
            return Err("Encrypting device missing".into());
        };
        let Some(vpn) = dev_snap.security.ipsec_vpns.get(vpn_name) else {
            return Err(format!("IPsec VPN '{vpn_name}' missing"));
        };
        if !vpn.established {
            let msg = format!("IPsec VPN '{vpn_name}' SA is down -> dropped");
            decisions.push(msg.clone());
            return Err(msg);
        }
        let Some(gw_name) = vpn.ike_gateway.as_deref() else {
            return Err(format!("IPsec VPN '{vpn_name}' has no IKE gateway"));
        };
        let Some(gw) = dev_snap.security.ike_gateways.get(gw_name) else {
            return Err(format!("IKE gateway '{gw_name}' not found"));
        };
        let Some(peer_outer_ip) = gw.address else {
            return Err(format!("IKE gateway '{gw_name}' has no peer address"));
        };
        if let Some(ext_if) = &gw.external_interface {
            let ext_norm = crate::protocols::security::normalize_zone_if_name(ext_if);
            if !dev_snap
                .interfaces
                .get(ext_if.as_str())
                .or_else(|| dev_snap.interfaces.get(&ext_norm))
                .is_some_and(|i| i.is_up())
            {
                let msg = format!("IPsec external-interface {ext_if} is down -> dropped");
                decisions.push(msg.clone());
                return Err(msg);
            }
        }

        let outer_hash = match &inner_payload {
            L2Payload::Ipv4(ip) => compute_flow_hash(ip),
            L2Payload::Ipv6(ip6) => {
                let mut h = 0x517cc1b727220a95u64;
                h ^= u128::from(ip6.src_ip) as u64;
                h = h.wrapping_mul(0x9e3779b97f4a7c15);
                h ^= u128::from(ip6.dst_ip) as u64;
                h
            }
            _ => 0,
        };
        let Some(RouteResolution::Forward(outer_route)) =
            resolve_route_with_hash(&dev_snap, None, peer_outer_ip, outer_hash)
        else {
            let msg = format!("IPsec peer gateway {peer_outer_ip} unreachable -> dropped");
            decisions.push(msg.clone());
            return Err(msg);
        };
        if physical_if_name(&outer_route.egress_if).starts_with("st0.") {
            let msg = format!(
                "IPsec peer gateway {peer_outer_ip} resolves recursively via {} -> dropped",
                outer_route.egress_if
            );
            decisions.push(msg.clone());
            return Err(msg);
        }

        let local_outer_ip = if let Some(la) = gw.local_address {
            la
        } else if let Some(ext_if) = &gw.external_interface {
            let ext_norm = crate::protocols::security::normalize_zone_if_name(ext_if);
            dev_snap
                .interfaces
                .get(ext_if.as_str())
                .or_else(|| dev_snap.interfaces.get(&ext_norm))
                .and_then(|i| i.ipv4.first().map(|c| c.addr))
                .filter(|ip| !ip.is_unspecified())
                .unwrap_or(outer_route.src_ip)
        } else if !outer_route.src_ip.is_unspecified() {
            outer_route.src_ip
        } else {
            dev_snap
                .primary_l3_ips()
                .first()
                .map(|(_, c)| c.addr)
                .unwrap_or(Ipv4Addr::UNSPECIFIED)
        };
        if local_outer_ip.is_unspecified() {
            let msg = format!("IPsec gateway '{gw_name}' has no local outer IP -> dropped");
            decisions.push(msg.clone());
            return Err(msg);
        }

        self.esp_seq_counter = self.esp_seq_counter.wrapping_add(1);
        let spi = compute_esp_spi(&vpn.name, true);
        let (enc, auth) = dev_snap.security.effective_proposal_algorithms(&vpn.name);
        let esp_hdr = EspHeader {
            spi,
            seq: self.esp_seq_counter,
            outer_src: Some(local_outer_ip),
            outer_dst: Some(peer_outer_ip),
            encryption: enc.clone(),
            authentication: auth.clone(),
        };

        let inner_l3_placeholder = match &inner_payload {
            L2Payload::Ipv4(ip) => ip.payload.clone(),
            L2Payload::Ipv6(ip6) => ip6.payload.clone(),
            _ => L3Payload::Icmp(IcmpPacket::EchoRequest { id: 0, seq: 0 }),
        };
        let outer_pkt = Ipv4Packet::new(
            local_outer_ip,
            peer_outer_ip,
            64,
            50,
            inner_l3_placeholder,
        );
        let saved_tcp_flags = meta.tcp_flags.or_else(|| match &inner_payload {
            L2Payload::Ipv4(ip) => default_tcp_flags_for(ip.protocol, &ip.payload),
            L2Payload::Ipv6(ip6) => default_tcp_flags_for(ip6.next_header, &ip6.payload),
            _ => None,
        });
        let saved_inner_meta = InnerEspMeta {
            tcp_flags: saved_tcp_flags,
            icmp_embedded_v4: meta.icmp_embedded,
            icmp_embedded_v6: meta.icmp_embedded_v6,
            icmp_code: meta.icmp_code,
            df: meta.df,
            dscp: meta.dscp,
            l3_data_bytes: meta.l3_data_bytes,
        };
        meta.esp = Some(esp_hdr.clone());
        meta.inner_esp_payload = Some(Box::new(inner_payload));
        meta.inner_esp_meta = Some(Box::new(saved_inner_meta));
        meta.tcp_flags = None;
        meta.icmp_embedded = None;
        meta.icmp_embedded_v6 = None;
        meta.icmp_code = None;
        meta.df = false;
        meta.dscp = 0;
        meta.l3_data_bytes = None;

        decisions.push(format!(
            "IPsec ESP encrypt via {source_label} (VPN '{}', SPI=0x{:08x}, {enc}/{auth}, outer {} -> {})",
            vpn.name, esp_hdr.spi, local_outer_ip, peer_outer_ip
        ));

        if let Some(st) = st_if {
            if let Some(iface) = topo
                .devices
                .get_mut(&dev_id)
                .and_then(|d| d.interfaces.get_mut(st))
            {
                iface.tx_frames = iface.tx_frames.saturating_add(1);
            }
        }

        self.forward_ip_from_device_in_vrf_with_meta(
            topo,
            &dev_snap,
            None,
            outer_pkt,
            meta,
            outer_hash,
            decisions,
            outputs,
        )
    }

    /// Handles an inbound IPv4 ESP packet (`protocol == 50`, `esp.is_some()`,
    /// `inner_esp_payload.is_some()`) addressed to this device's local WAN IP:
    /// verifies matching established IPsec SA, checks inbound `traffic-selector`,
    /// records decryption decision, and injects the decrypted inner packet into
    /// `st0.x` (route-based VPN) or the ingress WAN zone (policy-based VPN).
    #[allow(clippy::too_many_arguments)]
    fn handle_inbound_esp_decapsulation(
        &mut self,
        topo: &mut Topology,
        dev: &Device,
        logical_if: &str,
        ingress_vlan: Option<u16>,
        local_mac: MacAddr,
        frame: &EthernetFrame,
        outer_ip: &Ipv4Packet,
        esp_hdr: &EspHeader,
        inner_payload: &L2Payload,
        decisions: &mut Vec<String>,
        outputs: &mut Vec<(String, EthernetFrame)>,
        dropped_reason: &mut Option<String>,
    ) {
        // Optional sender SA lookup strictly as multi-tunnel disambiguation tie-breaker
        // when two tunnels share identical (outer_src, outer_dst) with asymmetric VPN names.
        let sender_vpn_opt = topo.devices.values().find_map(|sdev| {
            if sdev.id == dev.id {
                return None;
            }
            let owns_src = sdev
                .primary_l3_ips()
                .iter()
                .any(|(_, c)| c.addr == outer_ip.src_ip);
            if !owns_src {
                return None;
            }
            sdev.security
                .ipsec_vpns
                .values()
                .find(|sv| compute_esp_spi(&sv.name, true) == esp_hdr.spi)
                .map(|sv| (sdev, sv))
        });

        let mut best_vpn: Option<(i32, &crate::protocols::security::IpsecVpn)> = None;
        for pvpn in dev.security.ipsec_vpns.values() {
            if !pvpn.established {
                continue;
            }
            let Some(pg_name) = pvpn.ike_gateway.as_deref() else {
                continue;
            };
            let Some(pgw) = dev.security.ike_gateways.get(pg_name) else {
                continue;
            };
            if pgw.address != Some(outer_ip.src_ip) {
                continue;
            }
            let gw_owns_dst = if let Some(pla) = pgw.local_address {
                pla == outer_ip.dst_ip
            } else if let Some(pext) = &pgw.external_interface {
                let pnorm = crate::protocols::security::normalize_zone_if_name(pext);
                dev.interfaces
                    .get(pext.as_str())
                    .or_else(|| dev.interfaces.get(&pnorm))
                    .is_some_and(|i| i.is_up() && i.ipv4.iter().any(|c| c.addr == outer_ip.dst_ip))
            } else {
                true
            };
            if !gw_owns_dst {
                continue;
            }
            if let Some(st_if) = pvpn.bind_interface.as_deref() {
                if !dev.interfaces.get(st_if).is_some_and(|i| i.is_up()) {
                    continue;
                }
            }

            let mut score = 0i32;
            if compute_esp_spi(&pvpn.name, true) == esp_hdr.spi {
                score += 200;
            }
            if let L2Payload::Ipv4(inner_ip) = inner_payload {
                if !pvpn.traffic_selectors.is_empty()
                    && dev.security.ipsec_traffic_selector_allows_inbound(
                        &pvpn.name,
                        inner_ip.src_ip,
                        inner_ip.dst_ip,
                    )
                {
                    score += 100;
                }
            }
            if let Some((sdev, svpn)) = sender_vpn_opt {
                if let (Some(my_st), Some(s_st)) = (&pvpn.bind_interface, &svpn.bind_interface) {
                    let my_v4 = dev
                        .interfaces
                        .get(my_st)
                        .map(|i| i.ipv4.as_slice())
                        .unwrap_or(&[]);
                    let s_v4 = sdev
                        .interfaces
                        .get(s_st)
                        .map(|i| i.ipv4.as_slice())
                        .unwrap_or(&[]);
                    let my_v6 = dev
                        .interfaces
                        .get(my_st)
                        .map(|i| i.ipv6.as_slice())
                        .unwrap_or(&[]);
                    let s_v6 = sdev
                        .interfaces
                        .get(s_st)
                        .map(|i| i.ipv6.as_slice())
                        .unwrap_or(&[]);
                    let overlap_v4 = !my_v4.is_empty()
                        && !s_v4.is_empty()
                        && my_v4.iter().any(|mc| {
                            s_v4.iter()
                                .any(|sc| mc.contains(sc.addr) || sc.contains(mc.addr))
                        });
                    let overlap_v6 = !my_v6.is_empty()
                        && !s_v6.is_empty()
                        && my_v6.iter().any(|mc| {
                            s_v6.iter()
                                .any(|sc| mc.contains(sc.addr) || sc.contains(mc.addr))
                        });
                    if !my_v4.is_empty() && !s_v4.is_empty() && !overlap_v4 && !overlap_v6 {
                        continue;
                    }
                    if overlap_v4 || overlap_v6 {
                        score += 80;
                    }
                    if my_st.strip_prefix("st0.") == s_st.strip_prefix("st0.") {
                        score += 20;
                    }
                }
                let my_psk = dev
                    .security
                    .ike_policies
                    .get(&pgw.ike_policy)
                    .and_then(|p| p.pre_shared_key.as_deref());
                let sender_psk = svpn
                    .ike_gateway
                    .as_deref()
                    .and_then(|g| sdev.security.ike_gateways.get(g))
                    .and_then(|g| sdev.security.ike_policies.get(&g.ike_policy))
                    .and_then(|p| p.pre_shared_key.as_deref());
                if my_psk.is_some() && my_psk == sender_psk {
                    score += 40;
                }
            }

            if best_vpn.as_ref().is_none_or(|(bs, _)| score > *bs) {
                best_vpn = Some((score, pvpn));
            }
        }

        let Some((_, matched_vpn)) = best_vpn else {
            let msg = format!(
                "IPsec ESP packet from {} -> {} (SPI=0x{:08x}) dropped: no matching established SA",
                outer_ip.src_ip, outer_ip.dst_ip, esp_hdr.spi
            );
            decisions.push(msg.clone());
            *dropped_reason = Some(msg);
            return;
        };

        if let L2Payload::Ipv4(inner_ip) = inner_payload {
            if !dev.security.ipsec_traffic_selector_allows_inbound(
                &matched_vpn.name,
                inner_ip.src_ip,
                inner_ip.dst_ip,
            ) {
                let msg = format!(
                    "IPsec VPN '{}' traffic-selector denied inbound {} -> {} (SPI=0x{:08x})",
                    matched_vpn.name, inner_ip.src_ip, inner_ip.dst_ip, esp_hdr.spi
                );
                decisions.push(msg.clone());
                *dropped_reason = Some(msg);
                return;
            }
        }

        let inner_ethertype = match inner_payload {
            L2Payload::Ipv6(_) => ETHERTYPE_IPV6,
            _ => ETHERTYPE_IPV4,
        };

        if let Some(st_if) = matched_vpn.bind_interface.as_deref() {
            let st_mac = dev
                .interfaces
                .get(st_if)
                .map(|i| i.mac)
                .unwrap_or(local_mac);
            decisions.push(format!(
                "IPsec ESP decrypt (VPN '{}', SPI=0x{:08x}, {}/{}) -> injecting decrypted packet into {st_if}",
                matched_vpn.name, esp_hdr.spi, esp_hdr.encryption, esp_hdr.authentication
            ));
            let mut inner_frame = EthernetFrame::new(
                self.alloc_frame_id(),
                frame.src_mac,
                st_mac,
                None,
                inner_ethertype,
                inner_payload.clone(),
            );
            inner_frame.esp = Some(esp_hdr.clone());
            if let Some(im) = frame.inner_esp_meta.as_deref() {
                inner_frame.tcp_flags = im.tcp_flags;
                inner_frame.icmp_embedded_v4 = im.icmp_embedded_v4;
                inner_frame.icmp_embedded_v6 = im.icmp_embedded_v6;
                inner_frame.icmp_code = im.icmp_code;
                inner_frame.df = im.df;
                inner_frame.dscp = im.dscp;
                inner_frame.l3_data_bytes = im.l3_data_bytes;
            } else {
                inner_frame.l3_data_bytes = frame.l3_data_bytes;
                inner_frame.df = frame.df;
                inner_frame.dscp = frame.dscp;
                inner_frame.icmp_code = frame.icmp_code;
            }
            inner_frame.inner_esp_meta = None;
            // Deliver decrypted inner packet into local `st0.x` tunnel ingress pipeline
            self.queue.push_back(QueuedDelivery {
                to_dev: dev.id,
                to_if: st_if.to_string(),
                frame: inner_frame,
            });
        } else {
            decisions.push(format!(
                "IPsec ESP decrypt (policy-based VPN '{}', SPI=0x{:08x}, {}/{}) -> processing decrypted packet on {logical_if}",
                matched_vpn.name, esp_hdr.spi, esp_hdr.encryption, esp_hdr.authentication
            ));
            let mut inner_frame = EthernetFrame::new(
                self.alloc_frame_id(),
                frame.src_mac,
                local_mac,
                frame.vlan_tag,
                inner_ethertype,
                inner_payload.clone(),
            );
            inner_frame.esp = Some(esp_hdr.clone());
            if let Some(im) = frame.inner_esp_meta.as_deref() {
                inner_frame.tcp_flags = im.tcp_flags;
                inner_frame.icmp_embedded_v4 = im.icmp_embedded_v4;
                inner_frame.icmp_embedded_v6 = im.icmp_embedded_v6;
                inner_frame.icmp_code = im.icmp_code;
                inner_frame.df = im.df;
                inner_frame.dscp = im.dscp;
                inner_frame.l3_data_bytes = im.l3_data_bytes;
            } else {
                inner_frame.l3_data_bytes = frame.l3_data_bytes;
                inner_frame.df = frame.df;
                inner_frame.dscp = frame.dscp;
                inner_frame.icmp_code = frame.icmp_code;
            }
            inner_frame.inner_esp_meta = None;
            self.handle_l3_payload_inner(
                topo,
                dev,
                logical_if,
                ingress_vlan,
                local_mac,
                &inner_frame,
                true,
                decisions,
                outputs,
                dropped_reason,
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn forward_mpls_frame(
        &mut self,
        topo: &Topology,
        dev: &Device,
        egress_if: &str,
        next_hop_ip: Ipv4Addr,
        mpls_labels: Vec<MplsLabel>,
        pkt: Ipv4Packet,
        meta: FrameMetaV4,
        decisions: &mut Vec<String>,
        outputs: &mut Vec<(String, EthernetFrame)>,
    ) {
        if let Some(mtu_err) = check_interface_mtu_v4_with_df(
            dev,
            egress_if,
            meta.l3_data_bytes,
            mpls_labels.len(),
            meta.df,
        ) {
            decisions.push(mtu_err);
            return;
        }
        let egress_iface_opt = dev.interfaces.get(egress_if);
        let egress_vlan = egress_iface_opt.and_then(|i| iface_egress_vlan(dev, i));
        let egress_vrf = egress_iface_opt.and_then(|i| i.routing_instance.as_deref());
        let src_ip = egress_iface_opt
            .and_then(|i| i.ipv4.first())
            .map(|c| c.addr)
            .or_else(|| {
                dev.interfaces
                    .get(physical_if_name(egress_if))
                    .and_then(|i| i.ipv4.first())
                    .map(|c| c.addr)
            })
            .unwrap_or(Ipv4Addr::UNSPECIFIED);
        let ethertype = if mpls_labels.is_empty() {
            ETHERTYPE_IPV4
        } else {
            ETHERTYPE_MPLS
        };

        // P0-10: Support MPLS egress over SVI (`irb.X` / `vlan.X`)
        if is_svi_if(egress_if) {
            let vid = egress_vlan.unwrap_or(1);
            let svi_mac = egress_iface_opt.map(|i| i.mac).unwrap_or(MacAddr::ZERO);
            if let Some(arp_mac) =
                lookup_arp_for_egress(dev, egress_if, egress_vrf, next_hop_ip)
            {
                let mut base = EthernetFrame::new(
                    self.alloc_frame_id(),
                    svi_mac,
                    arp_mac,
                    None,
                    ethertype,
                    L2Payload::Ipv4(pkt),
                );
                base.mpls_labels = mpls_labels;
                meta.apply_to(&mut base);
                self.svi_switch_egress(topo, dev.id, vid, base, decisions, outputs);
            } else {
                let arp_base = EthernetFrame::new(
                    self.alloc_frame_id(),
                    svi_mac,
                    MacAddr::BROADCAST,
                    None,
                    ETHERTYPE_ARP,
                    L2Payload::Arp(ArpPacket {
                        op: ArpOp::Request,
                        sender_mac: svi_mac,
                        sender_ip: src_ip,
                        target_mac: MacAddr::ZERO,
                        target_ip: next_hop_ip,
                    }),
                );
                self.svi_switch_egress_with_pending(
                    topo,
                    dev.id,
                    egress_if,
                    vid,
                    arp_base,
                    next_hop_ip,
                    mpls_labels,
                    pkt,
                    meta,
                    decisions,
                    outputs,
                );
            }
            return;
        }

        let phys = physical_if_name(egress_if).to_string();
        let Some(iface) = dev.interfaces.get(&phys) else {
            return;
        };
        let src_mac = iface.mac;
        if let Some(arp_mac) = lookup_arp_for_egress(dev, egress_if, egress_vrf, next_hop_ip) {
            let mut f = EthernetFrame::new(
                self.alloc_frame_id(),
                src_mac,
                arp_mac,
                egress_vlan.map(|vid| Dot1QTag { vid, pcp: 0 }),
                ethertype,
                L2Payload::Ipv4(pkt),
            );
            f.mpls_labels = mpls_labels;
            meta.apply_to(&mut f);
            outputs.push((phys, f));
        } else {
            self.pending_arp
                .entry((dev.id, egress_if.to_string(), next_hop_ip))
                .or_default()
                .push(PendingIpPacket {
                    egress_if: phys.clone(),
                    egress_vlan,
                    mpls_labels,
                    payload: L2Payload::Ipv4(pkt),
                    meta,
                });
            let arp_f = EthernetFrame::new(
                self.alloc_frame_id(),
                src_mac,
                MacAddr::BROADCAST,
                egress_vlan.map(|vid| Dot1QTag { vid, pcp: 0 }),
                ETHERTYPE_ARP,
                L2Payload::Arp(ArpPacket {
                    op: ArpOp::Request,
                    sender_mac: src_mac,
                    sender_ip: src_ip,
                    target_mac: MacAddr::ZERO,
                    target_ip: next_hop_ip,
                }),
            );
            outputs.push((phys, arp_f));
            decisions.push(format!(
                "MPLS ARP miss for next-hop {next_hop_ip} on {egress_if} -> sending ARP Request"
            ));
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn forward_mpls_frame_v6(
        &mut self,
        topo: &Topology,
        dev: &Device,
        egress_if: &str,
        next_hop_ip: Ipv4Addr,
        mpls_labels: Vec<MplsLabel>,
        pkt: Ipv6Packet,
        meta: FrameMetaV4,
        decisions: &mut Vec<String>,
        outputs: &mut Vec<(String, EthernetFrame)>,
    ) {
        if let Some((_, mtu_err)) = check_interface_mtu_v6_with_df(
            dev,
            egress_if,
            meta.l3_data_bytes,
            mpls_labels.len(),
            meta.df,
        ) {
            decisions.push(mtu_err);
            return;
        }
        let egress_iface_opt = dev.interfaces.get(egress_if);
        let egress_vlan = egress_iface_opt.and_then(|i| iface_egress_vlan(dev, i));
        let egress_vrf = egress_iface_opt.and_then(|i| i.routing_instance.as_deref());
        let src_ip = egress_iface_opt
            .and_then(|i| i.ipv4.first())
            .map(|c| c.addr)
            .or_else(|| {
                dev.interfaces
                    .get(physical_if_name(egress_if))
                    .and_then(|i| i.ipv4.first())
                    .map(|c| c.addr)
            })
            .unwrap_or(Ipv4Addr::UNSPECIFIED);
        let ethertype = if mpls_labels.is_empty() {
            ETHERTYPE_IPV6
        } else {
            ETHERTYPE_MPLS
        };

        if is_svi_if(egress_if) {
            let vid = egress_vlan.unwrap_or(1);
            let svi_mac = egress_iface_opt.map(|i| i.mac).unwrap_or(MacAddr::ZERO);
            if let Some(arp_mac) =
                lookup_arp_for_egress(dev, egress_if, egress_vrf, next_hop_ip)
            {
                let mut base = EthernetFrame::new(
                    self.alloc_frame_id(),
                    svi_mac,
                    arp_mac,
                    None,
                    ethertype,
                    L2Payload::Ipv6(pkt),
                );
                base.mpls_labels = mpls_labels;
                meta.apply_to(&mut base);
                self.svi_switch_egress(topo, dev.id, vid, base, decisions, outputs);
            } else {
                let arp_base = EthernetFrame::new(
                    self.alloc_frame_id(),
                    svi_mac,
                    MacAddr::BROADCAST,
                    None,
                    ETHERTYPE_ARP,
                    L2Payload::Arp(ArpPacket {
                        op: ArpOp::Request,
                        sender_mac: svi_mac,
                        sender_ip: src_ip,
                        target_mac: MacAddr::ZERO,
                        target_ip: next_hop_ip,
                    }),
                );
                self.svi_switch_egress_with_pending_payload(
                    topo,
                    dev.id,
                    egress_if,
                    vid,
                    arp_base,
                    next_hop_ip,
                    mpls_labels,
                    L2Payload::Ipv6(pkt),
                    meta,
                    decisions,
                    outputs,
                );
            }
            return;
        }

        let phys = physical_if_name(egress_if).to_string();
        let Some(iface) = dev.interfaces.get(&phys) else {
            return;
        };
        let src_mac = iface.mac;
        if let Some(arp_mac) = lookup_arp_for_egress(dev, egress_if, egress_vrf, next_hop_ip) {
            let mut f = EthernetFrame::new(
                self.alloc_frame_id(),
                src_mac,
                arp_mac,
                egress_vlan.map(|vid| Dot1QTag { vid, pcp: 0 }),
                ethertype,
                L2Payload::Ipv6(pkt),
            );
            f.mpls_labels = mpls_labels;
            meta.apply_to(&mut f);
            outputs.push((phys, f));
        } else {
            self.pending_arp
                .entry((dev.id, egress_if.to_string(), next_hop_ip))
                .or_default()
                .push(PendingIpPacket {
                    egress_if: phys.clone(),
                    egress_vlan,
                    mpls_labels,
                    payload: L2Payload::Ipv6(pkt),
                    meta,
                });
            let arp_f = EthernetFrame::new(
                self.alloc_frame_id(),
                src_mac,
                MacAddr::BROADCAST,
                egress_vlan.map(|vid| Dot1QTag { vid, pcp: 0 }),
                ETHERTYPE_ARP,
                L2Payload::Arp(ArpPacket {
                    op: ArpOp::Request,
                    sender_mac: src_mac,
                    sender_ip: src_ip,
                    target_mac: MacAddr::ZERO,
                    target_ip: next_hop_ip,
                }),
            );
            outputs.push((phys, arp_f));
            decisions.push(format!(
                "MPLS IPv6 ARP miss for next-hop {next_hop_ip} on {egress_if} -> sending IPv4 ARP Request"
            ));
        }
    }

    fn svi_switch_egress(
        &self,
        topo: &Topology,
        dev_id: DeviceId,
        vid: u16,
        base: EthernetFrame,
        decisions: &mut Vec<String>,
        outputs: &mut Vec<(String, EthernetFrame)>,
    ) {
        let Some(dev) = topo.devices.get(&dev_id) else {
            return;
        };
        if let Some(entry) = dev.mac_table.get(&(vid, base.dst_mac)) {
            if !is_stp_blocking_for_vlan(dev, &entry.interface, Some(vid)) {
                let target_phys = if entry.interface.starts_with("ae") {
                    select_lag_member(topo, dev, &entry.interface, &base, Some(vid))
                } else {
                    Some(entry.interface.clone())
                };
                if let Some(phys_out) = target_phys {
                    if let Some(iface) = dev.interfaces.get(&phys_out) {
                        let eff_if = dev
                            .lag_members
                            .get(&phys_out)
                            .and_then(|ae| dev.interfaces.get(ae))
                            .unwrap_or(iface);
                        if iface.is_up() {
                            if let Some(f) = build_egress_l2_frame(&base, eff_if, vid) {
                                decisions.push(format!("SVI switched unicast to {phys_out}"));
                                outputs.push((phys_out, f));
                                return;
                            }
                        }
                    }
                }
            }
        }
        let mut flooded_lags = std::collections::BTreeSet::new();
        for (name, iface) in &dev.interfaces {
            if iface.is_logical || !iface.is_up() {
                continue;
            }
            if is_stp_blocking_for_vlan(dev, name, Some(vid)) {
                continue;
            }
            let (out_port, eff_if) = if let Some(ae) = dev.lag_members.get(name) {
                if !flooded_lags.insert(ae.clone()) {
                    continue;
                }
                let Some(sel) = select_lag_member(topo, dev, ae, &base, Some(vid)) else {
                    continue;
                };
                (sel, dev.interfaces.get(ae).unwrap_or(iface))
            } else {
                (name.clone(), iface)
            };
            if let Some(f) = build_egress_l2_frame(&base, eff_if, vid) {
                outputs.push((out_port, f));
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn svi_switch_egress_with_pending(
        &mut self,
        topo: &Topology,
        dev_id: DeviceId,
        svi_name: &str,
        vid: u16,
        arp_base: EthernetFrame,
        next_hop_ip: Ipv4Addr,
        mpls_labels: Vec<MplsLabel>,
        pkt: Ipv4Packet,
        meta: FrameMetaV4,
        decisions: &mut Vec<String>,
        outputs: &mut Vec<(String, EthernetFrame)>,
    ) {
        self.svi_switch_egress_with_pending_payload(
            topo,
            dev_id,
            svi_name,
            vid,
            arp_base,
            next_hop_ip,
            mpls_labels,
            L2Payload::Ipv4(pkt),
            meta,
            decisions,
            outputs,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn svi_switch_egress_with_pending_payload(
        &mut self,
        topo: &Topology,
        dev_id: DeviceId,
        svi_name: &str,
        vid: u16,
        arp_base: EthernetFrame,
        next_hop_ip: Ipv4Addr,
        mpls_labels: Vec<MplsLabel>,
        payload: L2Payload,
        meta: FrameMetaV4,
        decisions: &mut Vec<String>,
        outputs: &mut Vec<(String, EthernetFrame)>,
    ) {
        let Some(dev) = topo.devices.get(&dev_id) else {
            return;
        };
        let mut any_sent = false;
        let mut flooded_lags = std::collections::BTreeSet::new();
        for (name, iface) in &dev.interfaces {
            if iface.is_logical || !iface.is_up() {
                continue;
            }
            if is_stp_blocking_for_vlan(dev, name, Some(vid)) {
                continue;
            }
            let (out_port, eff_if) = if let Some(ae) = dev.lag_members.get(name) {
                if !flooded_lags.insert(ae.clone()) {
                    continue;
                }
                let Some(sel) = select_lag_member(topo, dev, ae, &arp_base, Some(vid)) else {
                    continue;
                };
                (sel, dev.interfaces.get(ae).unwrap_or(iface))
            } else {
                (name.clone(), iface)
            };
            if let Some(f) = build_egress_l2_frame(&arp_base, eff_if, vid) {
                any_sent = true;
                outputs.push((out_port, f));
            }
        }
        if any_sent {
            self.pending_arp
                .entry((dev_id, svi_name.to_string(), next_hop_ip))
                .or_default()
                .push(PendingIpPacket {
                    egress_if: svi_name.to_string(),
                    egress_vlan: Some(vid),
                    mpls_labels,
                    payload,
                    meta,
                });
            decisions.push(format!("Queued packet awaiting ARP for {next_hop_ip}"));
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn svi_switch_egress_with_pending_v6(
        &mut self,
        topo: &Topology,
        dev_id: DeviceId,
        svi_name: &str,
        vid: u16,
        ns_base: EthernetFrame,
        next_hop_ip: Ipv6Addr,
        pkt: Ipv6Packet,
        data_bytes: Option<u16>,
        icmp_embedded: Option<EmbeddedFlowV6>,
        tcp_flags: Option<TcpFlags>,
        df: bool,
        dscp: u8,
        icmp_code: Option<u8>,
        decisions: &mut Vec<String>,
        outputs: &mut Vec<(String, EthernetFrame)>,
    ) {
        let Some(dev) = topo.devices.get(&dev_id) else {
            return;
        };
        let mut any_sent = false;
        let mut flooded_lags = std::collections::BTreeSet::new();
        for (name, iface) in &dev.interfaces {
            if iface.is_logical || !iface.is_up() {
                continue;
            }
            if is_stp_blocking_for_vlan(dev, name, Some(vid)) {
                continue;
            }
            let (out_port, eff_if) = if let Some(ae) = dev.lag_members.get(name) {
                if !flooded_lags.insert(ae.clone()) {
                    continue;
                }
                let Some(sel) = select_lag_member(topo, dev, ae, &ns_base, Some(vid)) else {
                    continue;
                };
                (sel, dev.interfaces.get(ae).unwrap_or(iface))
            } else {
                (name.clone(), iface)
            };
            if let Some(f) = build_egress_l2_frame(&ns_base, eff_if, vid) {
                any_sent = true;
                outputs.push((out_port, f));
            }
        }
        if any_sent {
            self.pending_ndp
                .entry((dev_id, svi_name.to_string(), next_hop_ip))
                .or_default()
                .push(PendingIpv6Packet {
                    egress_if: svi_name.to_string(),
                    egress_vlan: Some(vid),
                    ip_packet: pkt,
                    l3_data_bytes: data_bytes,
                    icmp_embedded,
                    tcp_flags,
                    df,
                    dscp,
                    icmp_code,
                });
            decisions.push(format!("Queued IPv6 packet awaiting NDP NA for {next_hop_ip}"));
        }
    }
}

pub(crate) fn make_mpls_stack(labels: &[u32], ip_ttl: u8, no_propagate_ttl: bool) -> Vec<MplsLabel> {
    let len = labels.len();
    let label_ttl = if no_propagate_ttl {
        255
    } else {
        ip_ttl.max(1)
    };
    labels
        .iter()
        .enumerate()
        .map(|(idx, &label)| MplsLabel {
            label,
            exp: 0,
            bos: idx + 1 == len,
            ttl: label_ttl,
        })
        .collect()
}

pub(crate) fn iface_egress_vlan(dev: &Device, iface: &crate::model::Interface) -> Option<u16> {
    match &iface.port_mode {
        SwitchPortMode::Access { vlan_id } => Some(*vlan_id),
        _ => dev.svi_vlan_id(&iface.name),
    }
}

fn is_svi_if(name: &str) -> bool {
    name.starts_with("irb.") || name.starts_with("vlan.")
}

fn build_egress_l2_frame(
    frame: &EthernetFrame,
    egress: &crate::model::Interface,
    vlan_id: u16,
) -> Option<EthernetFrame> {
    if !egress.is_up() {
        return None;
    }
    let mut out = frame.clone();
    match &egress.port_mode {
        SwitchPortMode::Access { vlan_id: acc_vid } => {
            if *acc_vid != vlan_id {
                return None;
            }
            out.vlan_tag = None;
            Some(out)
        }
        SwitchPortMode::Trunk {
            allowed_vlans,
            native_vlan,
        } => {
            if !allowed_vlans.contains(&vlan_id) && *native_vlan != Some(vlan_id) {
                return None;
            }
            if *native_vlan == Some(vlan_id) {
                out.vlan_tag = None;
            } else {
                out.vlan_tag = Some(Dot1QTag {
                    vid: vlan_id,
                    pcp: 0,
                });
            }
            Some(out)
        }
        SwitchPortMode::Routed => None,
    }
}

fn physical_if_name(name: &str) -> &str {
    if is_svi_if(name) || name == "lo0" || name.starts_with("lo0.") || name.starts_with("st0.") {
        return name;
    }
    name.split('.').next().unwrap_or(name)
}

fn compute_flow_hash(pkt: &Ipv4Packet) -> u64 {
    let (proto, sp, dp) = extract_l3_ports(&pkt.payload);
    let mut h: u64 = 0x517cc1b727220a95;
    let mix = |acc: &mut u64, v: u64| {
        *acc ^= v;
        *acc = acc.wrapping_mul(0x9e3779b97f4a7c15);
        *acc ^= *acc >> 30;
    };
    mix(&mut h, u32::from(pkt.src_ip) as u64);
    mix(&mut h, u32::from(pkt.dst_ip) as u64);
    mix(&mut h, proto as u64);
    mix(&mut h, sp as u64);
    mix(&mut h, dp as u64);
    h
}

fn parse_next_table_v4<'a>(dev: &Device, table: &'a str) -> Option<Option<&'a str>> {
    if table == "inet.0" {
        return Some(None);
    }
    if let Some(ri) = table.strip_suffix(".inet.0") {
        if dev.routing_instances.contains_key(ri) || is_forwarding_instance(dev, ri) {
            return Some(Some(ri));
        }
        return None;
    }
    if dev.routing_instances.contains_key(table) || is_forwarding_instance(dev, table) {
        return Some(Some(table));
    }
    None
}

fn parse_next_table_v6<'a>(dev: &Device, table: &'a str) -> Option<Option<&'a str>> {
    if table == "inet6.0" {
        return Some(None);
    }
    if let Some(ri) = table.strip_suffix(".inet6.0") {
        if dev.routing_instances.contains_key(ri) || is_forwarding_instance(dev, ri) {
            return Some(Some(ri));
        }
        return None;
    }
    None
}

fn resolve_route(dev: &Device, vrf: Option<&str>, dst_ip: Ipv4Addr) -> Option<RouteResolution> {
    resolve_route_with_hash(dev, vrf, dst_ip, 0)
}

fn resolve_route_with_hash(
    dev: &Device,
    vrf: Option<&str>,
    dst_ip: Ipv4Addr,
    flow_hash: u64,
) -> Option<RouteResolution> {
    let init_tables = vec![vrf.map(str::to_string)];
    resolve_route_with_hash_inner(dev, vrf, dst_ip, flow_hash, 0, 0, &init_tables, &[])
}

#[allow(clippy::too_many_arguments)]
fn resolve_route_with_hash_inner(
    dev: &Device,
    vrf: Option<&str>,
    dst_ip: Ipv4Addr,
    flow_hash: u64,
    resolve_depth: u8,
    next_table_hops: u8,
    visited_tables: &[Option<String>],
    visited_static_prefixes: &[(Option<String>, Ipv4Cidr)],
) -> Option<RouteResolution> {
    if resolve_depth > 8 || next_table_hops > 4 {
        return None;
    }
    // 1. Unified Longest Prefix Match + lowest preference + lowest metric across Direct (pref 0), Static, and Dynamic routes
    // P0-9: Strictly exclude `RoutingProtocol::Ldp` from `inet.0` (`vrf.is_none()`): LDP belongs strictly to `inet.3`.
    // P0-12: VRF static route next-hop resolution NEVER falls back to global `inet.0`.
    let mut best: Option<(u8, u32, u32, RouteResolution)> = None;
    let is_better = |cur: &Option<(u8, u32, u32, RouteResolution)>,
                     plen: u8,
                     pref: u32,
                     metric: u32|
     -> bool {
        cur.as_ref().is_none_or(|(bplen, bpref, bmet, _)| {
            plen > *bplen
                || (plen == *bplen && (pref < *bpref || (pref == *bpref && metric < *bmet)))
        })
    };

    for iface in dev.interfaces.values() {
        if !iface.is_up() || iface.routing_instance.as_deref() != vrf {
            continue;
        }
        for cidr in &iface.ipv4 {
            if cidr.contains(dst_ip) && is_better(&best, cidr.prefix_len, 0, 0) {
                let vlan = iface_egress_vlan(dev, iface);
                best = Some((
                    cidr.prefix_len,
                    0,
                    0,
                    RouteResolution::Forward(RouteMatch {
                        egress_if: iface.name.clone(),
                        next_hop_ip: dst_ip,
                        egress_vlan: vlan,
                        src_ip: cidr.addr,
                        mpls_push_labels: Vec::new(),
                    }),
                ));
            }
        }
    }

    let is_fwd_ri = vrf.is_some_and(|v| is_forwarding_instance(dev, v));
    let fbf_static_owned: Vec<StaticRoute> = if is_fwd_ri {
        vrf.map(|v| forwarding_instance_static_routes(dev, v))
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    let static_list: &[StaticRoute] = if let Some(vname) = vrf {
        if let Some(ri) = dev.routing_instances.get(vname) {
            if ri.static_routes.is_empty() && !fbf_static_owned.is_empty() {
                fbf_static_owned.as_slice()
            } else {
                ri.static_routes.as_slice()
            }
        } else {
            fbf_static_owned.as_slice()
        }
    } else {
        dev.static_routes.as_slice()
    };

    for r in static_list {
        if !r.prefix.contains(dst_ip) {
            continue;
        }
        if visited_static_prefixes
            .iter()
            .any(|(vv, p)| vv.as_deref() == vrf && *p == r.prefix)
        {
            continue;
        }
        let cand_res = match r.next_hop {
            RouteNextHop::Ip(nh_ip) => {
                // P0-12: strictly resolve within `vrf` — NEVER fall back to global `inet.0`!
                // Exception: `instance-type forwarding` (FBF) cannot own interfaces and resolves direct next-hops via `inet.0`.
                let nh_opt = if is_fwd_ri {
                    resolve_direct_only(dev, vrf, nh_ip)
                        .or_else(|| resolve_direct_only(dev, None, nh_ip))
                } else {
                    resolve_direct_only(dev, vrf, nh_ip)
                };
                if let Some(mut nh_route) = nh_opt {
                    nh_route.next_hop_ip = nh_ip;
                    RouteResolution::Forward(nh_route)
                } else if r.resolve && resolve_depth < 8 {
                    let mut next_vis = visited_static_prefixes.to_vec();
                    next_vis.push((vrf.map(str::to_string), r.prefix));
                    match resolve_route_with_hash_inner(
                        dev,
                        vrf,
                        nh_ip,
                        flow_hash,
                        resolve_depth + 1,
                        next_table_hops,
                        visited_tables,
                        &next_vis,
                    ) {
                        Some(RouteResolution::Forward(rm)) => RouteResolution::Forward(rm),
                        _ => continue,
                    }
                } else {
                    continue;
                }
            }
            RouteNextHop::Interface(ref ifn) => {
                let norm = ifn.strip_suffix(".0").unwrap_or(ifn.as_str());
                let Some(iface) = dev
                    .interfaces
                    .get(ifn)
                    .or_else(|| dev.interfaces.get(norm))
                    .filter(|i| {
                        i.is_up()
                            && (i.routing_instance.as_deref() == vrf
                                || (is_fwd_ri && i.routing_instance.is_none()))
                    })
                else {
                    continue;
                };
                let src_ip = iface
                    .ipv4
                    .first()
                    .map(|c| c.addr)
                    .or_else(|| dev.l3_ips_in_vrf(vrf).first().map(|(_, c)| c.addr))
                    .unwrap_or(Ipv4Addr::UNSPECIFIED);
                let next_hop_ip = if iface.name.starts_with("st0.") {
                    Ipv4Addr::UNSPECIFIED
                } else {
                    dst_ip
                };
                RouteResolution::Forward(RouteMatch {
                    egress_if: iface.name.clone(),
                    next_hop_ip,
                    egress_vlan: iface_egress_vlan(dev, iface),
                    src_ip,
                    mpls_push_labels: Vec::new(),
                })
            }
            RouteNextHop::Discard => RouteResolution::Discard,
            RouteNextHop::Reject => RouteResolution::Reject,
            RouteNextHop::NextTable(ref tname) => {
                let Some(target_vrf) = parse_next_table_v4(dev, tname) else {
                    continue;
                };
                if next_table_hops >= 4
                    || visited_tables
                        .iter()
                        .any(|vt| vt.as_deref() == target_vrf)
                {
                    // Cycle or max next-table hop limit reached -> terminate safely
                    RouteResolution::Discard
                } else {
                    let mut next_tables = visited_tables.to_vec();
                    next_tables.push(target_vrf.map(str::to_string));
                    match resolve_route_with_hash_inner(
                        dev,
                        target_vrf,
                        dst_ip,
                        flow_hash,
                        resolve_depth,
                        next_table_hops + 1,
                        &next_tables,
                        visited_static_prefixes,
                    ) {
                        Some(res) => res,
                        None => RouteResolution::Reject,
                    }
                }
            }
        };
        if is_better(&best, r.prefix.prefix_len, r.preference, 0) {
            best = Some((r.prefix.prefix_len, r.preference, 0, cand_res));
        }
    }

    // Track tied ECMP dynamic routes across Option B separate `DynamicRoute` entries (e.g. distinct MPLS label stacks)
    // as well as same-entry `dr.ecmp_next_hops`, strictly honoring per-route `forwarding_table_allows_ecmp_for_route`.
    let mut best_dyn_ecmp: Option<(u8, u32, u32, RoutingProtocol, Vec<RouteMatch>)> = None;

    for dr in &dev.dynamic_routes {
        // P0-9: LDP / inet.3 transport LSP routes belong strictly to `inet.3` and NEVER enter `inet.0` lookup
        if dr.protocol == RoutingProtocol::Ldp || dr.vrf.as_deref() == Some("inet.3") {
            continue;
        }
        if dr.vrf.as_deref() != vrf || !dr.prefix.contains(dst_ip) {
            continue;
        }
        // Aggregate / Generate / leaked Static discard or reject next-hop
        if (matches!(
            dr.protocol,
            RoutingProtocol::Aggregate | RoutingProtocol::Generate
        ) || (dr.protocol == RoutingProtocol::Static && dr.next_hop_ip.is_unspecified()))
            && matches!(dr.egress_if.as_str(), "Discard" | "Reject")
        {
            if dr.egress_if == "Discard" {
                if is_better(&best, dr.prefix.prefix_len, dr.preference, dr.metric) {
                    best = Some((
                        dr.prefix.prefix_len,
                        dr.preference,
                        dr.metric,
                        RouteResolution::Discard,
                    ));
                    best_dyn_ecmp = None;
                }
                continue;
            }
            if dr.egress_if == "Reject" {
                if is_better(&best, dr.prefix.prefix_len, dr.preference, dr.metric) {
                    best = Some((
                        dr.prefix.prefix_len,
                        dr.preference,
                        dr.metric,
                        RouteResolution::Reject,
                    ));
                    best_dyn_ecmp = None;
                }
                continue;
            }
        }
        // For routes leaked via `rib-groups` / `instance-import` (or `generate` backed by a leaked contributor),
        // resolve egress interface in the origin instance!
        let leaked_origin = dev
            .leaked_route_origins
            .get(&(
                dr.vrf.clone(),
                dr.prefix.to_string(),
                dr.protocol,
                dr.egress_if.clone(),
            ))
            .or_else(|| {
                if dr.protocol == RoutingProtocol::Generate {
                    dev.generate_route_origins.get(&(
                        dr.vrf.clone(),
                        dr.prefix.to_string(),
                        dr.egress_if.clone(),
                    ))
                } else {
                    None
                }
            });
        let eff_lookup_vrf: Option<&str> = match leaked_origin {
            Some(orig) => orig.as_deref(),
            None => vrf,
        };
        // Per-route ECMP forwarding-table policy (P0-15): honors `from protocol`/`prefix-list`/`route-filter`/`interface`
        let route_ecmp_allowed = route_allows_ecmp_v4(dev, dr);
        // BGP-over-LDP: if a global BGP route has no explicit push labels, resolve each next-hop against `inet.3` LDP LSPs
        let find_inet3_lsp = |nh: Ipv4Addr| {
            if vrf.is_none()
                && dr.protocol == RoutingProtocol::Bgp
                && dr.mpls_push_labels.is_empty()
            {
                dev.dynamic_routes
                    .iter()
                    .filter(|r| {
                        (r.vrf.as_deref() == Some("inet.3")
                            || (r.vrf.is_none() && r.protocol == RoutingProtocol::Ldp))
                            && r.prefix.contains(nh)
                    })
                    .max_by_key(|r| r.prefix.prefix_len)
            } else {
                None
            }
        };
        let mut raw_hops: Vec<(Ipv4Addr, &str)> = vec![(dr.next_hop_ip, dr.egress_if.as_str())];
        if route_ecmp_allowed && !dr.ecmp_next_hops.is_empty() {
            for (enh, eif) in &dr.ecmp_next_hops {
                raw_hops.push((*enh, eif.as_str()));
            }
        }
        let mut resolved_matches: Vec<RouteMatch> = Vec::new();
        for (nh_ip, eif) in raw_hops {
            // Leaked Direct route or Direct-backed Generate route (`next_hop_ip == 0.0.0.0`)
            if nh_ip.is_unspecified() && !eif.is_empty() {
                if let Some(iface) = dev
                    .interfaces
                    .get(eif)
                    .filter(|i| i.is_up() && i.routing_instance.as_deref() == eff_lookup_vrf)
                {
                    let src_ip = dev
                        .l3_ips_in_vrf(vrf)
                        .first()
                        .map(|(_, c)| c.addr)
                        .or_else(|| iface.ipv4.first().map(|c| c.addr))
                        .unwrap_or(Ipv4Addr::UNSPECIFIED);
                    let rm = RouteMatch {
                        egress_if: iface.name.clone(),
                        next_hop_ip: dst_ip,
                        egress_vlan: iface_egress_vlan(dev, iface),
                        src_ip,
                        mpls_push_labels: Vec::new(),
                    };
                    if !resolved_matches
                        .iter()
                        .any(|ex| ex.egress_if == rm.egress_if && ex.next_hop_ip == rm.next_hop_ip)
                    {
                        resolved_matches.push(rm);
                    }
                }
                continue;
            }
            let lsp_opt = find_inet3_lsp(nh_ip);
            let (eff_nh, eff_if, eff_labels) = if let Some(lsp) = lsp_opt {
                (
                    lsp.next_hop_ip,
                    lsp.egress_if.as_str(),
                    lsp.mpls_push_labels.clone(),
                )
            } else {
                (nh_ip, eif, dr.mpls_push_labels.clone())
            };
            let is_mpls_route = !eff_labels.is_empty();
            let resolved = resolve_direct_only(dev, eff_lookup_vrf, eff_nh)
                .or_else(|| {
                    let iface = dev.interfaces.get(eff_if).filter(|i| {
                        i.is_up()
                            && (i.routing_instance.as_deref() == eff_lookup_vrf || is_mpls_route)
                    })?;
                    let src_ip = iface
                        .ipv4
                        .first()
                        .map(|c| c.addr)
                        .or_else(|| dev.l3_ips_in_vrf(vrf).first().map(|(_, c)| c.addr))
                        .or_else(|| {
                            if is_mpls_route {
                                dev.primary_l3_ips().first().map(|(_, c)| c.addr)
                            } else {
                                None
                            }
                        })
                        .unwrap_or(Ipv4Addr::UNSPECIFIED);
                    Some(RouteMatch {
                        egress_if: eff_if.to_string(),
                        next_hop_ip: eff_nh,
                        egress_vlan: iface_egress_vlan(dev, iface),
                        src_ip,
                        mpls_push_labels: Vec::new(),
                    })
                })
                .or_else(|| {
                    if vrf.is_some() && is_mpls_route {
                        resolve_direct_only(dev, None, eff_nh)
                    } else {
                        None
                    }
                });
            if let Some(mut rm) = resolved {
                rm.mpls_push_labels = eff_labels;
                if vrf.is_some() || leaked_origin.is_some() {
                    if let Some(vrf_ip) = dev
                        .interfaces
                        .values()
                        .find(|i| {
                            i.is_up()
                                && i.routing_instance.as_deref() == vrf
                                && !i.ipv4.is_empty()
                        })
                        .and_then(|i| i.ipv4.first())
                    {
                        rm.src_ip = vrf_ip.addr;
                    }
                }
                let dup = resolved_matches.iter().any(|existing| {
                    existing.egress_if == rm.egress_if
                        && existing.next_hop_ip == rm.next_hop_ip
                        && existing.mpls_push_labels == rm.mpls_push_labels
                });
                if !dup {
                    resolved_matches.push(rm);
                }
            }
        }
        if resolved_matches.is_empty() {
            continue;
        }
        if is_better(&best, dr.prefix.prefix_len, dr.preference, dr.metric) {
            let pick = if route_ecmp_allowed {
                resolved_matches[(flow_hash as usize) % resolved_matches.len()].clone()
            } else {
                resolved_matches[0].clone()
            };
            best = Some((
                dr.prefix.prefix_len,
                dr.preference,
                dr.metric,
                RouteResolution::Forward(pick),
            ));
            best_dyn_ecmp = Some((
                dr.prefix.prefix_len,
                dr.preference,
                dr.metric,
                dr.protocol,
                if route_ecmp_allowed {
                    resolved_matches
                } else {
                    vec![resolved_matches.into_iter().next().unwrap()]
                },
            ));
        } else if route_ecmp_allowed {
            if let Some((bplen, bpref, bmet, bproto, ref mut acc_matches)) = best_dyn_ecmp {
                let best_still_same = best.as_ref().is_some_and(|(pl, pr, me, _)| {
                    *pl == bplen && *pr == bpref && *me == bmet
                });
                if best_still_same
                    && dr.prefix.prefix_len == bplen
                    && dr.preference == bpref
                    && dr.metric == bmet
                    && dr.protocol == bproto
                {
                    for rm in resolved_matches {
                        let dup = acc_matches.iter().any(|existing| {
                            existing.egress_if == rm.egress_if
                                && existing.next_hop_ip == rm.next_hop_ip
                                && existing.mpls_push_labels == rm.mpls_push_labels
                        });
                        if !dup {
                            acc_matches.push(rm);
                        }
                    }
                    let pick = acc_matches[(flow_hash as usize) % acc_matches.len()].clone();
                    best = Some((bplen, bpref, bmet, RouteResolution::Forward(pick)));
                }
            }
        }
    }

    if let Some((_, _, _, res)) = best {
        return Some(res);
    }

    // 2. Default gateway on end devices / ACs / APs
    if vrf.is_none() {
        if let Some(gw) = dev.default_gateway() {
            if gw != dst_ip {
                if let Some(mut gw_route) = resolve_direct_only(dev, None, gw) {
                    gw_route.next_hop_ip = gw;
                    return Some(RouteResolution::Forward(gw_route));
                }
            }
        }
    }

    None
}

fn resolve_direct_only(dev: &Device, vrf: Option<&str>, target_ip: Ipv4Addr) -> Option<RouteMatch> {
    for iface in dev.interfaces.values() {
        if !iface.is_up() || iface.routing_instance.as_deref() != vrf {
            continue;
        }
        for cidr in &iface.ipv4 {
            if cidr.contains(target_ip) {
                return Some(RouteMatch {
                    egress_if: iface.name.clone(),
                    next_hop_ip: target_ip,
                    egress_vlan: iface_egress_vlan(dev, iface),
                    src_ip: cidr.addr,
                    mpls_push_labels: Vec::new(),
                });
            }
        }
    }
    None
}

/// Returns a formatted routing table (`inet.0`) for `show route`.
pub fn format_routing_table(dev: &Device) -> String {
    format_routing_table_for(dev, None)
}

/// Formats `inet.0`, `inet6.0`, `inet.3`, `mpls.0`, or `<instance>.inet.0`.
pub fn format_routing_table_for(dev: &Device, table: Option<&str>) -> String {
    format_routing_table_filtered(dev, table, None)
}

/// Formats a routing table with an optional prefix or destination IP filter (`show route <prefix|ip>`).
pub fn format_routing_table_filtered(
    dev: &Device,
    table: Option<&str>,
    filter: Option<&str>,
) -> String {
    format_routing_table_with_options(dev, table, filter, None)
}

/// Formats a routing table with optional prefix/IP and protocol filters (`show route protocol <proto>`).
pub fn format_routing_table_with_options(
    dev: &Device,
    table: Option<&str>,
    filter: Option<&str>,
    protocol_filter: Option<&str>,
) -> String {
    format_routing_table_inner(dev, table, filter, protocol_filter, false)
}

/// Formats ONLY active forwarding-table routes (`show route forwarding-table`).
/// Integrator glue: call this from `cli_show.rs` `show_route` when `forwarding_table == true`.
pub fn format_forwarding_table_with_options(
    dev: &Device,
    table: Option<&str>,
    filter: Option<&str>,
    protocol_filter: Option<&str>,
) -> String {
    format_routing_table_inner(dev, table, filter, protocol_filter, true)
}

fn format_routing_table_inner(
    dev: &Device,
    table: Option<&str>,
    filter: Option<&str>,
    protocol_filter: Option<&str>,
    active_only: bool,
) -> String {
    let v4_cidr_filter = filter.and_then(|s| s.parse::<Ipv4Cidr>().ok());
    let v4_ip_filter = if v4_cidr_filter.is_none() {
        filter.and_then(|s| s.parse::<Ipv4Addr>().ok())
    } else {
        None
    };
    let v6_cidr_filter = filter.and_then(|s| s.parse::<Ipv6Cidr>().ok());
    let v6_ip_filter = if v6_cidr_filter.is_none() {
        filter.and_then(|s| s.parse::<Ipv6Addr>().ok())
    } else {
        None
    };

    if table.is_none()
        && v4_cidr_filter.is_none()
        && v4_ip_filter.is_none()
        && v6_cidr_filter.is_none()
        && v6_ip_filter.is_none()
        && !protocol_filter.is_some_and(|pf| pf.eq_ignore_ascii_case("ospf3"))
    {
        let v4_out = format_routing_table_inner(
            dev,
            Some("inet.0"),
            filter,
            protocol_filter,
            active_only,
        );
        let has_v6_candidates = dev
            .interfaces
            .values()
            .any(|i| i.is_up() && i.routing_instance.is_none() && !i.ipv6.is_empty())
            || !dev.static_routes_v6.is_empty()
            || dev.dynamic_routes_v6.iter().any(|r| r.vrf.is_none());
        if has_v6_candidates {
            let v6_out = format_routing_table_inner(
                dev,
                Some("inet6.0"),
                filter,
                protocol_filter,
                active_only,
            );
            if !v6_out.starts_with("inet6.0: 0 destinations, 0 routes") {
                if v4_out.starts_with("inet.0: 0 destinations, 0 routes") {
                    return v6_out;
                }
                return format!("{}\n\n{v6_out}", v4_out.trim_end());
            }
        }
        return v4_out;
    }

    let tname = match table {
        Some(t) => t,
        None if v6_cidr_filter.is_some()
            || v6_ip_filter.is_some()
            || protocol_filter.is_some_and(|pf| pf.eq_ignore_ascii_case("ospf3")) =>
        {
            "inet6.0"
        }
        None => "inet.0",
    };

    if tname == "inet6.0" || tname.ends_with(".inet6.0") {
        let vrf_v6_filter: Option<&str> = tname.strip_suffix(".inet6.0");
        struct RouteCandidateV6 {
            prefix: Ipv6Cidr,
            preference: u32,
            metric: u32,
            active_eligible: bool,
            proto: &'static str,
            dyn_proto: Option<RoutingProtocol>,
            ecmp_allowed: bool,
            metric_note: String,
            hop_lines: Vec<String>,
        }
        let mut cands = Vec::new();
        for iface in dev.interfaces.values() {
            if !iface.is_up() || iface.routing_instance.as_deref() != vrf_v6_filter {
                continue;
            }
            for cidr in &iface.ipv6 {
                let net_addr = Ipv6Addr::from(u128::from(cidr.addr) & cidr.mask_u128());
                let net = Ipv6Cidr {
                    addr: net_addr,
                    prefix_len: cidr.prefix_len,
                };
                cands.push(RouteCandidateV6 {
                    prefix: net,
                    preference: 0,
                    metric: 0,
                    active_eligible: true,
                    proto: "Direct",
                    dyn_proto: None,
                    ecmp_allowed: false,
                    metric_note: String::new(),
                    hop_lines: vec![format!("> via {}", iface.name)],
                });
                let host = Ipv6Cidr {
                    addr: cidr.addr,
                    prefix_len: 128,
                };
                cands.push(RouteCandidateV6 {
                    prefix: host,
                    preference: 0,
                    metric: 0,
                    active_eligible: true,
                    proto: "Local",
                    dyn_proto: None,
                    ecmp_allowed: false,
                    metric_note: String::new(),
                    hop_lines: vec![format!("  Local via {}", iface.name)],
                });
            }
        }
        let is_fwd_ri_v6 = vrf_v6_filter.is_some_and(|v| is_forwarding_instance(dev, v));
        let vrf_v6_statics = vrf_v6_filter
            .map(|v| vrf_static_routes_v6(dev, v))
            .unwrap_or_default();
        let static_v6_slice: &[StaticRouteV6] = if vrf_v6_filter.is_some() {
            &vrf_v6_statics
        } else {
            &dev.static_routes_v6
        };
        for r in static_v6_slice {
            let (reachable, hop_line) = match &r.next_hop {
                RouteNextHopV6::Discard | RouteNextHopV6::Reject => {
                    (true, format!("> {}", r.next_hop))
                }
                RouteNextHopV6::NextTable(tbl) => {
                    let ok = parse_next_table_v6(dev, tbl)
                        .is_some_and(|tv| tv != vrf_v6_filter);
                    (ok, format!("> to table {tbl}"))
                }
                RouteNextHopV6::Ip(nh_ip) => {
                    let direct_ok = dev.interfaces.values().any(|i| {
                        i.is_up()
                            && (i.routing_instance.as_deref() == vrf_v6_filter
                                || (is_fwd_ri_v6 && i.routing_instance.is_none()))
                            && i.ipv6.iter().any(|c| c.contains(*nh_ip))
                    });
                    if direct_ok {
                        (true, format!("> {}", r.next_hop))
                    } else if r.resolve {
                        let init_tables = vec![vrf_v6_filter.map(str::to_string)];
                        let vis_pfx = vec![(vrf_v6_filter.map(str::to_string), r.prefix)];
                        match resolve_route_v6_in_vrf_inner(
                            dev,
                            vrf_v6_filter,
                            *nh_ip,
                            1,
                            0,
                            &init_tables,
                            &vis_pfx,
                        ) {
                            Some(RouteResolutionV6::Forward(rm)) => (
                                true,
                                format!(
                                    "> to {} via {} (resolved via {nh_ip})",
                                    rm.next_hop_ip, rm.egress_if
                                ),
                            ),
                            _ => (false, format!("> {}", r.next_hop)),
                        }
                    } else {
                        (false, format!("> {}", r.next_hop))
                    }
                }
            };
            cands.push(RouteCandidateV6 {
                prefix: r.prefix,
                preference: r.preference,
                metric: 0,
                active_eligible: reachable,
                proto: "Static",
                dyn_proto: None,
                ecmp_allowed: false,
                metric_note: String::new(),
                hop_lines: vec![hop_line],
            });
        }
        for dr in &dev.dynamic_routes_v6 {
            if dr.vrf.as_deref() != vrf_v6_filter {
                continue;
            }
            let route_ecmp = route_allows_ecmp_v6(dev, dr);
            let (reachable, hop_lines) = if (matches!(
                dr.protocol,
                RoutingProtocol::Aggregate | RoutingProtocol::Generate
            ) || (dr.protocol == RoutingProtocol::Static && dr.next_hop_ip.is_unspecified()))
                && matches!(dr.egress_if.as_str(), "Discard" | "Reject")
            {
                (true, vec![format!("> {}", dr.egress_if)])
            } else {
                let leaked_origin = dev
                    .leaked_route_origins
                    .get(&(
                        dr.vrf.clone(),
                        dr.prefix.to_string(),
                        dr.protocol,
                        dr.egress_if.clone(),
                    ))
                    .or_else(|| {
                        if dr.protocol == RoutingProtocol::Generate {
                            dev.generate_route_origins.get(&(
                                dr.vrf.clone(),
                                dr.prefix.to_string(),
                                dr.egress_if.clone(),
                            ))
                        } else {
                            None
                        }
                    });
                let eff_vrf = match leaked_origin {
                    Some(orig) => orig.as_deref(),
                    None => vrf_v6_filter,
                };
                if dr.next_hop_ip.is_unspecified() && !dr.egress_if.is_empty() {
                    let ok = dev
                        .interfaces
                        .get(&dr.egress_if)
                        .is_some_and(|i| i.is_up() && i.routing_instance.as_deref() == eff_vrf);
                    (ok, vec![format!("> via {}", dr.egress_if)])
                } else {
                    let is_mpls_route = !dr.mpls_push_labels.is_empty();
                    let mapped_v4 = dr.next_hop_ip.to_ipv4_mapped();
                    let ok = dev.interfaces.values().any(|i| {
                        i.is_up()
                            && (i.routing_instance.as_deref() == eff_vrf || is_mpls_route)
                            && (iface_unit0_alias_matches(&i.name, &dr.egress_if)
                                || i.ipv6.iter().any(|c| c.contains(dr.next_hop_ip))
                                || mapped_v4.is_some_and(|v4| i.ipv4.iter().any(|c| c.contains(v4))))
                    });
                    let as_note = if dr.as_path.is_empty() {
                        String::new()
                    } else {
                        let asns: Vec<String> = dr.as_path.iter().map(|a| a.to_string()).collect();
                        format!(", AS path: {} I", asns.join(" "))
                    };
                    let push_note = if dr.mpls_push_labels.is_empty() {
                        String::new()
                    } else {
                        let ls: Vec<String> =
                            dr.mpls_push_labels.iter().map(|l| l.to_string()).collect();
                        format!(", Push {}", ls.join(" "))
                    };
                    let mut hls = vec![format!(
                        "> to {} via {}{push_note}{as_note}",
                        dr.next_hop_ip, dr.egress_if
                    )];
                    for (enh, eif) in &dr.ecmp_next_hops {
                        let mark = if route_ecmp { ">" } else { " " };
                        let line = format!("{mark} to {enh} via {eif}{push_note}{as_note}");
                        if !hls.contains(&line) {
                            hls.push(line);
                        }
                    }
                    (ok, hls)
                }
            };
            cands.push(RouteCandidateV6 {
                prefix: dr.prefix,
                preference: dr.preference,
                metric: dr.metric,
                active_eligible: reachable,
                proto: dr.protocol.junos_name(),
                dyn_proto: Some(dr.protocol),
                ecmp_allowed: route_ecmp,
                metric_note: format!(", metric {}", dr.metric),
                hop_lines,
            });
        }

        if let Some(fc) = v6_cidr_filter {
            cands.retain(|c| {
                c.prefix == fc || (fc.contains(c.prefix.addr) && c.prefix.prefix_len >= fc.prefix_len)
            });
        } else if let Some(ip) = v6_ip_filter {
            cands.retain(|c| c.prefix.contains(ip));
            if let Some(best_len) = cands
                .iter()
                .filter(|c| c.active_eligible)
                .map(|c| c.prefix.prefix_len)
                .max()
                .or_else(|| cands.iter().map(|c| c.prefix.prefix_len).max())
            {
                cands.retain(|c| c.prefix.prefix_len == best_len);
            }
        }

        if cands.is_empty() {
            return format!("{tname}: 0 destinations, 0 routes");
        }

        let mut grouped: BTreeMap<(u128, u8), Vec<RouteCandidateV6>> = BTreeMap::new();
        for c in cands {
            grouped
                .entry((u128::from(c.prefix.addr), c.prefix.prefix_len))
                .or_default()
                .push(c);
        }
        let mut selected: BTreeMap<(u128, u8), Vec<(RouteCandidateV6, bool)>> = BTreeMap::new();
        for (k, mut group) in grouped {
            group.sort_by_key(|c| (!c.active_eligible, c.preference, c.metric));
            let mut active_assigned = false;
            let mut active_ecmp_key: Option<(u32, u32, RoutingProtocol)> = None;
            let mut active_idx_in_items: Option<usize> = None;
            let mut items: Vec<(RouteCandidateV6, bool)> = Vec::with_capacity(group.len());
            for c in group {
                if active_assigned
                    && c.active_eligible
                    && c.ecmp_allowed
                    && active_ecmp_key.is_some()
                    && active_ecmp_key == c.dyn_proto.map(|p| (c.preference, c.metric, p))
                {
                    if let Some(aidx) = active_idx_in_items {
                        for hl in c.hop_lines {
                            if !items[aidx].0.hop_lines.contains(&hl) {
                                items[aidx].0.hop_lines.push(hl);
                            }
                        }
                    }
                    continue;
                }
                let is_act = if c.active_eligible && !active_assigned {
                    active_assigned = true;
                    active_ecmp_key = if c.ecmp_allowed {
                        c.dyn_proto.map(|p| (c.preference, c.metric, p))
                    } else {
                        None
                    };
                    true
                } else {
                    false
                };
                if active_only && !is_act {
                    continue;
                }
                if protocol_filter.is_none_or(|pf| {
                    if pf.eq_ignore_ascii_case("generate") {
                        c.dyn_proto == Some(RoutingProtocol::Generate)
                    } else if pf.eq_ignore_ascii_case("ospf3") {
                        c.dyn_proto == Some(RoutingProtocol::Ospf)
                    } else if pf.eq_ignore_ascii_case("bgp") {
                        matches!(
                            c.dyn_proto,
                            Some(RoutingProtocol::Bgp | RoutingProtocol::L3Vpn)
                        )
                    } else {
                        c.proto.eq_ignore_ascii_case(pf)
                    }
                }) {
                    if is_act {
                        active_idx_in_items = Some(items.len());
                    }
                    items.push((c, is_act));
                }
            }
            if !items.is_empty() {
                selected.insert(k, items);
            }
        }
        if selected.is_empty() {
            return format!("{tname}: 0 destinations, 0 routes");
        }
        let dest_count = selected.len();
        let route_count: usize = selected.values().map(Vec::len).sum();
        let mut active_count = 0usize;
        let mut body = Vec::new();
        for (_, group) in selected {
            for (idx, (c, is_act)) in group.into_iter().enumerate() {
                let marker = if is_act {
                    active_count += 1;
                    '*'
                } else {
                    ' '
                };
                let pfx_str = if idx == 0 {
                    c.prefix.to_string()
                } else {
                    String::new()
                };
                let mut entry = format!(
                    "{pfx_str}\n                   {marker}[{}/{}] 00:05:00{}",
                    c.proto, c.preference, c.metric_note
                );
                for hl in c.hop_lines {
                    entry.push_str(&format!("\n                    {hl}"));
                }
                body.push(entry);
            }
        }
        return format!(
            "{tname}: {dest_count} destinations, {route_count} routes ({active_count} active, 0 holddown, 0 hidden)\n+ = Active Route, - = Last Active, * = Both\n\n{}",
            body.join("\n")
        );
    }

    if tname == "mpls.0" {
        if dev.mpls_lfib.is_empty() || protocol_filter.is_some_and(|pf| !pf.eq_ignore_ascii_case("mpls")) {
            return "mpls.0: 0 destinations, 0 routes".into();
        }
        let n = dev.mpls_lfib.len();
        let mut out = format!("mpls.0: {n} destinations, {n} routes ({n} active, 0 holddown, 0 hidden)\n\n");
        for entry in dev.mpls_lfib.values() {
            let act_str = match &entry.action {
                MplsAction::Swap {
                    out_label,
                    next_hop_ip,
                    egress_if,
                } => format!("to {next_hop_ip} via {egress_if}, Swap {out_label}"),
                MplsAction::Pop {
                    next_hop_ip,
                    egress_if,
                } => {
                    if entry.in_label == 2 && egress_if.is_empty() {
                        "Pop (IPv6 Explicit Null)".to_string()
                    } else {
                        format!("to {next_hop_ip} via {egress_if}, Pop")
                    }
                }
                MplsAction::PopVrf {
                    vrf_name,
                    dst_prefix,
                    v6_prefix,
                } => match v6_prefix {
                    Some(v6) => format!("Pop -> VRF {vrf_name} ({v6})"),
                    None => format!("Pop -> VRF {vrf_name} ({dst_prefix})"),
                },
            };
            out.push_str(&format!(
                "{:<19}*[MPLS/0] 00:05:00, metric 1\n                    > {act_str}\n",
                entry.in_label
            ));
        }
        return out;
    }

    if tname == "inet.3" {
        if protocol_filter.is_some_and(|pf| !pf.eq_ignore_ascii_case("ldp")) {
            return "inet.3: 0 destinations, 0 routes".into();
        }
        // P0-9: Strictly include ONLY `inet.3` / global LDP transport tunnel routes — NEVER L3VPN VRF routes!
        let mut ldp_routes: Vec<_> = dev
            .dynamic_routes
            .iter()
            .filter(|r| {
                r.vrf.as_deref() == Some("inet.3")
                    || (r.vrf.is_none() && matches!(r.protocol, RoutingProtocol::Ldp))
            })
            .collect();
        if let Some(fc) = v4_cidr_filter {
            ldp_routes.retain(|r| {
                r.prefix == fc || (fc.contains(r.prefix.addr) && r.prefix.prefix_len >= fc.prefix_len)
            });
        } else if let Some(ip) = v4_ip_filter {
            ldp_routes.retain(|r| r.prefix.contains(ip));
            if let Some(best_len) = ldp_routes.iter().map(|r| r.prefix.prefix_len).max() {
                ldp_routes.retain(|r| r.prefix.prefix_len == best_len);
            }
        }
        if ldp_routes.is_empty() {
            return "inet.3: 0 destinations, 0 routes".into();
        }
        let n = ldp_routes.len();
        let mut out = format!("inet.3: {n} destinations, {n} routes ({n} active, 0 holddown, 0 hidden)\n\n");
        for r in ldp_routes {
            let push_str = if r.mpls_push_labels.is_empty() {
                String::new()
            } else {
                let labels: Vec<String> = r.mpls_push_labels.iter().map(|l| l.to_string()).collect();
                format!(", Push {}", labels.join(" "))
            };
            out.push_str(&format!(
                "{:<19}*[LDP/9] 00:05:00, metric {}\n                    > to {} via {}{push_str}\n",
                r.prefix.to_string(),
                r.metric,
                r.next_hop_ip,
                r.egress_if
            ));
        }
        return out;
    }

    let vrf_filter = tname
        .strip_suffix(".inet.0")
        .map(str::to_string)
        .or_else(|| {
            if tname == "inet.0" {
                None
            } else {
                Some(tname.to_string())
            }
        });

    struct RouteCandidateV4 {
        prefix: Ipv4Cidr,
        preference: u32,
        metric: u32,
        active_eligible: bool,
        proto: &'static str,
        dyn_proto: Option<RoutingProtocol>,
        ecmp_allowed: bool,
        metric_note: String,
        hop_lines: Vec<String>,
    }
    let mut cands: Vec<RouteCandidateV4> = Vec::new();
    for iface in dev.interfaces.values() {
        if !iface.is_up() || iface.routing_instance != vrf_filter {
            continue;
        }
        for cidr in &iface.ipv4 {
            let net = cidr.network_cidr();
            cands.push(RouteCandidateV4 {
                prefix: net,
                preference: 0,
                metric: 0,
                active_eligible: true,
                proto: "Direct",
                dyn_proto: None,
                ecmp_allowed: false,
                metric_note: String::new(),
                hop_lines: vec![format!("> via {}", iface.name)],
            });
            let host_cidr = Ipv4Cidr {
                addr: cidr.addr,
                prefix_len: 32,
            };
            cands.push(RouteCandidateV4 {
                prefix: host_cidr,
                preference: 0,
                metric: 0,
                active_eligible: true,
                proto: "Local",
                dyn_proto: None,
                ecmp_allowed: false,
                metric_note: String::new(),
                hop_lines: vec![format!("  Local via {}", iface.name)],
            });
        }
    }
    let is_fwd_ri = vrf_filter
        .as_deref()
        .is_some_and(|v| is_forwarding_instance(dev, v));
    let fbf_static_owned: Vec<StaticRoute> = if is_fwd_ri {
        vrf_filter
            .as_deref()
            .map(|v| forwarding_instance_static_routes(dev, v))
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    let static_list: &[StaticRoute] = if let Some(ref vname) = vrf_filter {
        if let Some(ri) = dev.routing_instances.get(vname) {
            if ri.static_routes.is_empty() && !fbf_static_owned.is_empty() {
                fbf_static_owned.as_slice()
            } else {
                ri.static_routes.as_slice()
            }
        } else {
            fbf_static_owned.as_slice()
        }
    } else {
        dev.static_routes.as_slice()
    };
    for r in static_list {
        let (reachable, hop_line) = match &r.next_hop {
            RouteNextHop::Discard | RouteNextHop::Reject => (true, format!("> {}", r.next_hop)),
            RouteNextHop::NextTable(tbl) => {
                let ok = parse_next_table_v4(dev, tbl)
                    .is_some_and(|tv| tv != vrf_filter.as_deref());
                (ok, format!("> to table {tbl}"))
            }
            // P0-12: VRF static next-hop NEVER falls back to global `inet.0`, EXCEPT `instance-type forwarding` (FBF) which resolves direct next-hops via `inet.0`
            RouteNextHop::Ip(nh_ip) => {
                let direct_ok = resolve_direct_only(dev, vrf_filter.as_deref(), *nh_ip).is_some()
                    || (is_fwd_ri && resolve_direct_only(dev, None, *nh_ip).is_some());
                if direct_ok {
                    (true, format!("> {}", r.next_hop))
                } else if r.resolve {
                    let init_tables = vec![vrf_filter.clone()];
                    let vis_pfx = vec![(vrf_filter.clone(), r.prefix)];
                    match resolve_route_with_hash_inner(
                        dev,
                        vrf_filter.as_deref(),
                        *nh_ip,
                        0,
                        1,
                        0,
                        &init_tables,
                        &vis_pfx,
                    ) {
                        Some(RouteResolution::Forward(rm)) => (
                            true,
                            format!(
                                "> to {} via {} (resolved via {nh_ip})",
                                rm.next_hop_ip, rm.egress_if
                            ),
                        ),
                        _ => (false, format!("> {}", r.next_hop)),
                    }
                } else {
                    (false, format!("> {}", r.next_hop))
                }
            }
            RouteNextHop::Interface(ref ifn) => {
                let norm = ifn.strip_suffix(".0").unwrap_or(ifn.as_str());
                let ok = dev
                    .interfaces
                    .get(ifn)
                    .or_else(|| dev.interfaces.get(norm))
                    .is_some_and(|i| {
                        i.is_up()
                            && (i.routing_instance == vrf_filter
                                || (is_fwd_ri && i.routing_instance.is_none()))
                    });
                (ok, format!("> {}", r.next_hop))
            }
        };
        cands.push(RouteCandidateV4 {
            prefix: r.prefix,
            preference: r.preference,
            metric: 0,
            active_eligible: reachable,
            proto: "Static",
            dyn_proto: None,
            ecmp_allowed: false,
            metric_note: String::new(),
            hop_lines: vec![hop_line],
        });
    }
    for dr in &dev.dynamic_routes {
        // P0-9: LDP / inet.3 transport routes NEVER appear in `inet.0` (only in `inet.3`)
        if dr.protocol == RoutingProtocol::Ldp || dr.vrf.as_deref() == Some("inet.3") {
            continue;
        }
        if dr.vrf != vrf_filter {
            continue;
        }
        if (matches!(
            dr.protocol,
            RoutingProtocol::Aggregate | RoutingProtocol::Generate
        ) || (dr.protocol == RoutingProtocol::Static && dr.next_hop_ip.is_unspecified()))
            && matches!(dr.egress_if.as_str(), "Discard" | "Reject")
        {
            cands.push(RouteCandidateV4 {
                prefix: dr.prefix,
                preference: dr.preference,
                metric: dr.metric,
                active_eligible: true,
                proto: dr.protocol.junos_name(),
                dyn_proto: Some(dr.protocol),
                ecmp_allowed: false,
                metric_note: String::new(),
                hop_lines: vec![format!("> {}", dr.egress_if)],
            });
            continue;
        }
        let leaked_origin = dev
            .leaked_route_origins
            .get(&(
                dr.vrf.clone(),
                dr.prefix.to_string(),
                dr.protocol,
                dr.egress_if.clone(),
            ))
            .or_else(|| {
                if dr.protocol == RoutingProtocol::Generate {
                    dev.generate_route_origins.get(&(
                        dr.vrf.clone(),
                        dr.prefix.to_string(),
                        dr.egress_if.clone(),
                    ))
                } else {
                    None
                }
            });
        let eff_vrf_opt: Option<&str> = match leaked_origin {
            Some(orig) => orig.as_deref(),
            None => vrf_filter.as_deref(),
        };
        let is_mpls_vpn = dr.vrf.is_some() && !dr.mpls_push_labels.is_empty();
        let reachable = if is_mpls_vpn {
            resolve_direct_only(dev, None, dr.next_hop_ip).is_some()
                || dev.interfaces.get(&dr.egress_if).is_some_and(|i| i.is_up())
        } else if dr.next_hop_ip.is_unspecified() && !dr.egress_if.is_empty() {
            dev.interfaces
                .get(&dr.egress_if)
                .is_some_and(|i| i.is_up() && i.routing_instance.as_deref() == eff_vrf_opt)
        } else {
            resolve_direct_only(dev, eff_vrf_opt, dr.next_hop_ip).is_some()
                || dev
                    .interfaces
                    .get(&dr.egress_if)
                    .is_some_and(|i| i.is_up() && i.routing_instance.as_deref() == eff_vrf_opt)
        };
        let as_note = if dr.as_path.is_empty() {
            String::new()
        } else {
            let asns: Vec<String> = dr.as_path.iter().map(|a| a.to_string()).collect();
            format!(", AS path: {} I", asns.join(" "))
        };
        let format_hop = |nh: Ipv4Addr, eif: &str, labels: &[u32]| -> String {
            if nh.is_unspecified() && !eif.is_empty() {
                return format!("via {eif}{as_note}");
            }
            let (eff_nh, eff_if, eff_labels): (Ipv4Addr, &str, Vec<u32>) =
                if labels.is_empty() && vrf_filter.is_none() && dr.protocol == RoutingProtocol::Bgp
                {
                    if let Some(lsp) = dev
                        .dynamic_routes
                        .iter()
                        .filter(|r| {
                            (r.vrf.as_deref() == Some("inet.3")
                                || (r.vrf.is_none() && r.protocol == RoutingProtocol::Ldp))
                                && r.prefix.contains(nh)
                        })
                        .max_by_key(|r| r.prefix.prefix_len)
                    {
                        (lsp.next_hop_ip, lsp.egress_if.as_str(), lsp.mpls_push_labels.clone())
                    } else {
                        (nh, eif, Vec::new())
                    }
                } else {
                    (nh, eif, labels.to_vec())
                };
            let push_note = if eff_labels.is_empty() {
                String::new()
            } else {
                let ls: Vec<String> = eff_labels.iter().map(|l| l.to_string()).collect();
                format!(", Push {}", ls.join(" "))
            };
            format!("to {eff_nh} via {eff_if}{push_note}{as_note}")
        };
        let route_ecmp = route_allows_ecmp_v4(dev, dr);
        let mut hop_lines = vec![format!(
            "> {}",
            format_hop(dr.next_hop_ip, &dr.egress_if, &dr.mpls_push_labels)
        )];
        for (enh, eif) in &dr.ecmp_next_hops {
            let prefix_mark = if route_ecmp { ">" } else { " " };
            let hline = format!(
                "{prefix_mark} {}",
                format_hop(*enh, eif, &dr.mpls_push_labels)
            );
            if !hop_lines.contains(&hline) {
                hop_lines.push(hline);
            }
        }
        cands.push(RouteCandidateV4 {
            prefix: dr.prefix,
            preference: dr.preference,
            metric: dr.metric,
            active_eligible: reachable,
            proto: dr.protocol.junos_name(),
            dyn_proto: Some(dr.protocol),
            ecmp_allowed: route_ecmp,
            metric_note: format!(", metric {}", dr.metric),
            hop_lines,
        });
    }

    if let Some(fc) = v4_cidr_filter {
        cands.retain(|c| {
            c.prefix == fc || (fc.contains(c.prefix.addr) && c.prefix.prefix_len >= fc.prefix_len)
        });
    } else if let Some(ip) = v4_ip_filter {
        cands.retain(|c| c.prefix.contains(ip));
        if let Some(best_len) = cands
            .iter()
            .filter(|c| c.active_eligible)
            .map(|c| c.prefix.prefix_len)
            .max()
            .or_else(|| cands.iter().map(|c| c.prefix.prefix_len).max())
        {
            cands.retain(|c| c.prefix.prefix_len == best_len);
        }
    }

    if cands.is_empty() {
        return format!("{tname}: 0 destinations, 0 routes");
    }

    let mut grouped: BTreeMap<(u32, u8), Vec<RouteCandidateV4>> = BTreeMap::new();
    for c in cands {
        grouped
            .entry((u32::from(c.prefix.addr), c.prefix.prefix_len))
            .or_default()
            .push(c);
    }
    let mut selected: BTreeMap<(u32, u8), Vec<(RouteCandidateV4, bool)>> = BTreeMap::new();
    for (k, mut group) in grouped {
        group.sort_by_key(|c| (!c.active_eligible, c.preference, c.metric));
        let mut active_assigned = false;
        let mut active_ecmp_key: Option<(u32, u32, RoutingProtocol)> = None;
        let mut active_idx_in_items: Option<usize> = None;
        let mut items: Vec<(RouteCandidateV4, bool)> = Vec::with_capacity(group.len());
        for c in group {
            // P0-8: When multiple DynamicRoute entries tie on best (prefix_len, preference, metric)
            // and per-route ECMP is allowed (e.g., BGP-over-LDP ECMP across PE2 & PE3 with distinct
            // `mpls_push_labels`), coalesce all tied ECMP next-hops onto the active route so BOTH
            // `show route` and `show route forwarding-table` render every active path & Push label!
            if active_assigned
                && c.active_eligible
                && c.ecmp_allowed
                && active_ecmp_key.is_some()
                && active_ecmp_key == c.dyn_proto.map(|p| (c.preference, c.metric, p))
            {
                if let Some(aidx) = active_idx_in_items {
                    for hl in c.hop_lines {
                        if !items[aidx].0.hop_lines.contains(&hl) {
                            items[aidx].0.hop_lines.push(hl);
                        }
                    }
                }
                continue;
            }
            let is_act = if c.active_eligible && !active_assigned {
                active_assigned = true;
                active_ecmp_key = if c.ecmp_allowed {
                    c.dyn_proto.map(|p| (c.preference, c.metric, p))
                } else {
                    None
                };
                true
            } else {
                false
            };
            if active_only && !is_act {
                continue;
            }
            if protocol_filter.is_none_or(|pf| {
                if pf.eq_ignore_ascii_case("generate") {
                    c.dyn_proto == Some(RoutingProtocol::Generate)
                } else {
                    c.proto.eq_ignore_ascii_case(pf)
                }
            }) {
                if is_act {
                    active_idx_in_items = Some(items.len());
                }
                items.push((c, is_act));
            }
        }
        if !items.is_empty() {
            selected.insert(k, items);
        }
    }
    if selected.is_empty() {
        return format!("{tname}: 0 destinations, 0 routes");
    }
    let dest_count = selected.len();
    let route_count: usize = selected.values().map(Vec::len).sum();
    let mut active_count = 0usize;
    let mut out = String::new();
    for (_, group) in selected {
        for (idx, (c, is_act)) in group.into_iter().enumerate() {
            let marker = if is_act {
                active_count += 1;
                '*'
            } else {
                ' '
            };
            let pfx_col = if idx == 0 {
                c.prefix.to_string()
            } else {
                String::new()
            };
            out.push_str(&format!(
                "{:<19}{marker}[{}/{}] 00:05:00{}\n",
                pfx_col, c.proto, c.preference, c.metric_note
            ));
            for hl in c.hop_lines {
                out.push_str(&format!("                    {hl}\n"));
            }
        }
    }
    format!(
        "{tname}: {dest_count} destinations, {route_count} routes ({active_count} active, 0 holddown, 0 hidden)\n+ = Active Route, - = Last Active, * = Both\n\n{out}"
    )
}

impl SimEngine {
    #[allow(clippy::too_many_arguments)]
    fn eval_firewall_v4(
        &mut self,
        topo: &mut Topology,
        dev: &Device,
        filter: &FirewallFilter,
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        ip_proto: u8,
        payload: &L3Payload,
        tcp_flags: Option<TcpFlags>,
        pkt_bytes: u64,
        fw_meta: FirewallPacketMeta,
    ) -> FirewallEvalResult {
        let (fp, sp, dp) = classify_ipv4_for_firewall_proto(ip_proto, payload);
        let ctx = FirewallEvalContext {
            policy_options: Some(&dev.policy_options),
            icmp_type: if ip_proto == 50 {
                None
            } else {
                icmp_type_for_payload(payload, false)
            },
            tcp_is_established: tcp_flags.map(|f| f.ack || f.rst),
            tcp_is_initial: tcp_flags.map(|f| f.syn && !f.ack),
        };
        let mut res = if let Some(mdev) = topo.devices.get_mut(&dev.id) {
            evaluate_junos_firewall_v4_with_meta(
                filter,
                &mut mdev.firewall_counters,
                src_ip,
                dst_ip,
                fp,
                sp,
                dp,
                &ctx,
                &fw_meta,
            )
        } else {
            return FirewallEvalResult {
                action: FirewallActionKind::Accept,
                routing_instance: None,
                policer: None,
                packet_mode: false,
                log: false,
                syslog: false,
                matched_term: None,
            };
        };
        if res.action == FirewallActionKind::Accept {
            if let Some(pname) = &res.policer {
                if self.policer_exceeded(dev.id, filter, pname, pkt_bytes) {
                    res.action = FirewallActionKind::Discard;
                }
            }
        }
        if res.log || res.syslog {
            if let Some(mdev) = topo.devices.get_mut(&dev.id) {
                let proto_label = format_fw_match_proto(fp);
                mdev.security.security_logs.push(format!(
                    "PFE_FW_SYSLOG_IP (FW_LOG): filter={} term={} proto={proto_label} action={:?} {} -> {}",
                    filter.name,
                    res.matched_term.as_deref().unwrap_or("default"),
                    res.action,
                    src_ip,
                    dst_ip
                ));
            }
        }
        res
    }

    #[allow(clippy::too_many_arguments)]
    fn eval_firewall_v6(
        &mut self,
        topo: &mut Topology,
        dev: &Device,
        filter: &FirewallFilter,
        src_ip: Ipv6Addr,
        dst_ip: Ipv6Addr,
        payload: &L3Payload,
        tcp_flags: Option<TcpFlags>,
        pkt_bytes: u64,
        fw_meta: FirewallPacketMeta,
    ) -> FirewallEvalResult {
        let (fp, sp, dp) = classify_l3_for_firewall_proto(payload);
        let ctx = FirewallEvalContext {
            policy_options: Some(&dev.policy_options),
            icmp_type: icmp_type_for_payload(payload, true),
            tcp_is_established: tcp_flags.map(|f| f.ack || f.rst),
            tcp_is_initial: tcp_flags.map(|f| f.syn && !f.ack),
        };
        let mut res = if let Some(mdev) = topo.devices.get_mut(&dev.id) {
            evaluate_junos_firewall_v6_with_meta(
                filter,
                &mut mdev.firewall_counters,
                src_ip,
                dst_ip,
                fp,
                sp,
                dp,
                &ctx,
                &fw_meta,
            )
        } else {
            return FirewallEvalResult {
                action: FirewallActionKind::Accept,
                routing_instance: None,
                policer: None,
                packet_mode: false,
                log: false,
                syslog: false,
                matched_term: None,
            };
        };
        if res.action == FirewallActionKind::Accept {
            if let Some(pname) = &res.policer {
                if self.policer_exceeded(dev.id, filter, pname, pkt_bytes) {
                    res.action = FirewallActionKind::Discard;
                }
            }
        }
        if res.log || res.syslog {
            if let Some(mdev) = topo.devices.get_mut(&dev.id) {
                let proto_label = format_fw_match_proto(fp);
                mdev.security.security_logs.push(format!(
                    "PFE_FW_SYSLOG_IP6 (FW_LOG): filter={} term={} proto={proto_label} action={:?} {} -> {}",
                    filter.name,
                    res.matched_term.as_deref().unwrap_or("default"),
                    res.action,
                    src_ip,
                    dst_ip
                ));
            }
        }
        res
    }

    fn policer_exceeded(
        &mut self,
        dev_id: DeviceId,
        filter: &FirewallFilter,
        policer_name: &str,
        pkt_bytes: u64,
    ) -> bool {
        let Some(pol) = filter.policers.get(policer_name) else {
            return false;
        };
        if !pol.discard {
            return false;
        }
        let now = Instant::now();
        let entry = self
            .policer_usage
            .entry((dev_id, policer_name.to_string()))
            .or_insert((now, 0));
        if now.duration_since(entry.0).as_secs_f32() >= 1.0 {
            entry.0 = now;
            entry.1 = 0;
        }
        let next_bytes = entry.1.saturating_add(pkt_bytes);
        let rate_bytes = pol.bandwidth_limit_bps.map(|bps| bps / 8);
        let burst_bytes = pol.burst_size_limit_bytes;
        let limit = match (rate_bytes, burst_bytes) {
            (Some(r), Some(b)) => r.max(b),
            (Some(r), None) => r,
            (None, Some(b)) => b,
            (None, None) => return false,
        };
        if next_bytes > limit {
            true
        } else {
            entry.1 = next_bytes;
            false
        }
    }

    fn evaluate_lo0_output_filter_v4(
        &mut self,
        topo: &mut Topology,
        dev_id: DeviceId,
        pkt: &Ipv4Packet,
        data_bytes: Option<u16>,
    ) -> Option<String> {
        self.evaluate_lo0_output_filter_v4_with_meta(
            topo,
            dev_id,
            pkt,
            data_bytes,
            FirewallPacketMeta {
                dscp: Some(0),
                icmp_code: effective_icmp_code(&pkt.payload, None),
            },
        )
    }

    fn evaluate_lo0_output_filter_v4_with_meta(
        &mut self,
        topo: &mut Topology,
        dev_id: DeviceId,
        pkt: &Ipv4Packet,
        data_bytes: Option<u16>,
        fw_meta: FirewallPacketMeta,
    ) -> Option<String> {
        let (fname, filter, dev_snap) = {
            let dev = topo.devices.get(&dev_id)?;
            let fname = dev.interfaces.get("lo0")?.filter_output.as_ref()?;
            let filter = dev.firewall_filters.get(fname)?.clone();
            (fname.clone(), filter, dev.clone())
        };
        let pkt_bytes = u64::from(data_bytes.unwrap_or(56)) + 28;
        let tcp_flags = default_tcp_flags_for(pkt.protocol, &pkt.payload);
        let eval = self.eval_firewall_v4(
            topo,
            &dev_snap,
            &filter,
            pkt.src_ip,
            pkt.dst_ip,
            pkt.protocol,
            &pkt.payload,
            tcp_flags,
            pkt_bytes,
            fw_meta,
        );
        if eval.action != FirewallActionKind::Accept {
            Some(format!(
                "Junos lo0 output firewall '{fname}' {:?} {} -> {}",
                eval.action, pkt.src_ip, pkt.dst_ip
            ))
        } else {
            None
        }
    }

    fn evaluate_lo0_output_filter_v6(
        &mut self,
        topo: &mut Topology,
        dev_id: DeviceId,
        pkt: &Ipv6Packet,
        data_bytes: Option<u16>,
    ) -> Option<String> {
        let (fname, filter, dev_snap) = {
            let dev = topo.devices.get(&dev_id)?;
            let lo0 = dev.interfaces.get("lo0")?;
            let fname = lo0.filter_output_v6.as_ref().or_else(|| {
                lo0.filter_output.as_ref().filter(|n| {
                    dev.firewall_filters_v6.contains_key(*n)
                        || dev.firewall_filters.get(*n).is_some_and(|f| f.is_v6)
                })
            })?;
            let filter = dev
                .firewall_filters_v6
                .get(fname)
                .or_else(|| dev.firewall_filters.get(fname).filter(|f| f.is_v6))?
                .clone();
            (fname.clone(), filter, dev.clone())
        };
        let pkt_bytes = u64::from(data_bytes.unwrap_or(56)) + 48;
        let tcp_flags = default_tcp_flags_for(pkt.next_header, &pkt.payload);
        let eval = self.eval_firewall_v6(
            topo,
            &dev_snap,
            &filter,
            pkt.src_ip,
            pkt.dst_ip,
            &pkt.payload,
            tcp_flags,
            pkt_bytes,
            FirewallPacketMeta {
                dscp: Some(0),
                icmp_code: effective_icmp_code(&pkt.payload, None),
            },
        );
        if eval.action != FirewallActionKind::Accept {
            Some(format!(
                "Junos lo0 IPv6 output firewall '{fname}' {:?} {} -> {}",
                eval.action, pkt.src_ip, pkt.dst_ip
            ))
        } else {
            None
        }
    }

    fn originate_ipv6_packet_in_vrf_with_size(
        &mut self,
        topo: &mut Topology,
        src_dev: DeviceId,
        vrf: Option<&str>,
        pkt: Ipv6Packet,
        data_bytes: Option<u16>,
    ) -> Result<(), String> {
        self.originate_ipv6_packet_with_opts(
            topo, src_dev, vrf, pkt, data_bytes, false, 0, None, false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn originate_ipv6_packet_with_opts(
        &mut self,
        topo: &mut Topology,
        src_dev: DeviceId,
        vrf: Option<&str>,
        mut pkt: Ipv6Packet,
        data_bytes: Option<u16>,
        df: bool,
        dscp: u8,
        egress_interface: Option<&str>,
        bypass_routing: bool,
    ) -> Result<(), String> {
        let dev = topo
            .devices
            .get(&src_dev)
            .ok_or_else(|| "Source device not found".to_string())?
            .clone();

        if dev
            .l3_ipv6s_in_vrf(vrf)
            .iter()
            .any(|(_, c)| c.addr == pkt.dst_ip)
            || dev.interfaces.iter().any(|(ifn, iface)| {
                iface.routing_instance.as_deref() == vrf
                    && crate::protocols::ospf::effective_link_local_ipv6(&dev, ifn)
                        == Some(pkt.dst_ip)
            })
        {
            let lo0_v6_action = dev
                .interfaces
                .get("lo0")
                .and_then(|i| {
                    i.filter_input_v6.as_ref().or_else(|| {
                        i.filter_input.as_ref().filter(|n| {
                            dev.firewall_filters_v6.contains_key(*n)
                                || dev.firewall_filters.get(*n).is_some_and(|f| f.is_v6)
                        })
                    })
                })
                .and_then(|fname| {
                    dev.firewall_filters_v6
                        .get(fname)
                        .or_else(|| dev.firewall_filters.get(fname).filter(|f| f.is_v6))
                        .map(|flt| (fname.clone(), flt.clone()))
                });
            if let Some((fname, filter)) = lo0_v6_action {
                let src = if pkt.src_ip == Ipv6Addr::UNSPECIFIED {
                    pkt.dst_ip
                } else {
                    pkt.src_ip
                };
                let pkt_bytes = u64::from(data_bytes.unwrap_or(32)) + 48;
                let pkt_tcp_flags = default_tcp_flags_for(pkt.next_header, &pkt.payload);
                let eval = self.eval_firewall_v6(
                    topo,
                    &dev,
                    &filter,
                    src,
                    pkt.dst_ip,
                    &pkt.payload,
                    pkt_tcp_flags,
                    pkt_bytes,
                    FirewallPacketMeta {
                        dscp: Some(dscp),
                        icmp_code: effective_icmp_code(&pkt.payload, None),
                    },
                );
                if eval.action != FirewallActionKind::Accept {
                    if eval.action == FirewallActionKind::Reject {
                        self.captured_icmpv6_replies.push((
                            src_dev,
                            pkt.dst_ip,
                            64,
                            IcmpPacket::DestUnreachable,
                        ));
                    }
                    return Err(format!("Local IPv6 traffic blocked by lo0 filter '{fname}'"));
                }
            }
            if let L3Payload::Icmp(IcmpPacket::EchoRequest { id, seq }) = &pkt.payload {
                self.captured_icmpv6_replies.push((
                    src_dev,
                    pkt.dst_ip,
                    pkt.hop_limit.max(1),
                    IcmpPacket::EchoReply { id: *id, seq: *seq },
                ));
                return Ok(());
            }
            return Err("Destination IPv6 address is local on this host".into());
        }

        let route = if let Some(req_if) = egress_interface {
            let norm = req_if.strip_suffix(".0").unwrap_or(req_if);
            let Some(iface) = dev
                .interfaces
                .get(req_if)
                .or_else(|| dev.interfaces.get(norm))
                .or_else(|| dev.interfaces.get(&format!("{req_if}.0")))
            else {
                return Err(format!("Interface {req_if} not found"));
            };
            if !iface.is_up() {
                return Err(format!("Interface {} is down", iface.name));
            }
            let default_src = if pkt.dst_ip.is_unicast_link_local() {
                crate::protocols::ospf::effective_link_local_ipv6(&dev, &iface.name)
                    .or_else(|| {
                        iface
                            .ipv6
                            .iter()
                            .find(|c| !c.addr.is_unicast_link_local())
                            .or_else(|| iface.ipv6.first())
                            .map(|c| c.addr)
                    })
                    .unwrap_or_else(|| iface.mac.link_local_ipv6().addr)
            } else {
                iface
                    .ipv6
                    .iter()
                    .find(|c| !c.addr.is_unicast_link_local())
                    .or_else(|| iface.ipv6.first())
                    .map(|c| c.addr)
                    .or_else(|| {
                        let v6s = dev.l3_ipv6s_in_vrf(vrf);
                        v6s.iter()
                            .find(|(_, c)| !c.addr.is_unicast_link_local())
                            .or_else(|| v6s.first())
                            .map(|(_, c)| c.addr)
                    })
                    .unwrap_or_else(|| iface.mac.link_local_ipv6().addr)
            };
            if bypass_routing || iface.ipv6.iter().any(|c| c.contains(pkt.dst_ip)) {
                RouteMatchV6 {
                    egress_if: iface.name.clone(),
                    next_hop_ip: if iface.name.starts_with("st0.") {
                        Ipv6Addr::UNSPECIFIED
                    } else {
                        pkt.dst_ip
                    },
                    egress_vlan: iface_egress_vlan(&dev, iface),
                    src_ip: default_src,
                    mpls_push_labels: Vec::new(),
                }
            } else {
                match resolve_route_v6_with_hash(&dev, vrf, pkt.dst_ip, compute_flow_hash_v6(&pkt))
                {
                    Some(RouteResolutionV6::Forward(r))
                        if iface_unit0_alias_matches(&r.egress_if, &iface.name) =>
                    {
                        r
                    }
                    _ => RouteMatchV6 {
                        egress_if: iface.name.clone(),
                        next_hop_ip: if iface.name.starts_with("st0.") {
                            Ipv6Addr::UNSPECIFIED
                        } else {
                            pkt.dst_ip
                        },
                        egress_vlan: iface_egress_vlan(&dev, iface),
                        src_ip: default_src,
                        mpls_push_labels: Vec::new(),
                    },
                }
            }
        } else if bypass_routing {
            resolve_direct_only_v6(&dev, vrf, pkt.dst_ip).ok_or_else(|| {
                format!(
                    "No direct IPv6 route to host {} (bypass-routing)",
                    pkt.dst_ip
                )
            })?
        } else {
            match resolve_route_v6_with_hash(&dev, vrf, pkt.dst_ip, compute_flow_hash_v6(&pkt)) {
                Some(RouteResolutionV6::Forward(r)) => r,
                Some(RouteResolutionV6::Discard) => {
                    return Err("IPv6 packet discarded by discard route".into());
                }
                Some(RouteResolutionV6::Reject) => {
                    return Err(format!(
                        "IPv6 destination {} unreachable (reject route)",
                        pkt.dst_ip
                    ));
                }
                None => return Err(format!("No IPv6 route to host {}", pkt.dst_ip)),
            }
        };
        if pkt.src_ip == Ipv6Addr::UNSPECIFIED {
            pkt.src_ip = route.src_ip;
        }

        // Enforce egress interface MTU for IPv6 (explicit MTU always, or default 1500 when DF is set)
        if let Some((_, mtu_err)) = check_interface_mtu_v6_with_df(
            &dev,
            &route.egress_if,
            data_bytes,
            route.mpls_push_labels.len(),
            df,
        ) {
            return Err(if df {
                format!("Message too long ({mtu_err})")
            } else {
                mtu_err
            });
        }

        // Evaluate Junos lo0 IPv6 RE output filter on locally originated IPv6 packets
        if let Some(reason) = self.evaluate_lo0_output_filter_v6(topo, src_dev, &pkt, data_bytes) {
            return Err(reason);
        }

        // Evaluate Junos egress IPv6 interface firewall filter on locally originated IPv6 packets
        let v6_out_flt = dev
            .interfaces
            .get(&route.egress_if)
            .and_then(|i| {
                i.filter_output_v6.as_ref().or_else(|| {
                    i.filter_output.as_ref().filter(|n| {
                        dev.firewall_filters_v6.contains_key(*n)
                            || dev.firewall_filters.get(*n).is_some_and(|f| f.is_v6)
                    })
                })
            })
            .and_then(|fname| {
                dev.firewall_filters_v6
                    .get(fname)
                    .or_else(|| dev.firewall_filters.get(fname).filter(|f| f.is_v6))
                    .map(|flt| (fname.clone(), flt.clone()))
            });
        if let Some((fname, filter)) = v6_out_flt {
            let pkt_bytes = u64::from(data_bytes.unwrap_or(32)) + 48;
            let pkt_tcp_flags = default_tcp_flags_for(pkt.next_header, &pkt.payload);
            let eval = self.eval_firewall_v6(
                topo,
                &dev,
                &filter,
                pkt.src_ip,
                pkt.dst_ip,
                &pkt.payload,
                pkt_tcp_flags,
                pkt_bytes,
                FirewallPacketMeta {
                    dscp: Some(dscp),
                    icmp_code: effective_icmp_code(&pkt.payload, None),
                },
            );
            if eval.action != FirewallActionKind::Accept {
                if eval.action == FirewallActionKind::Reject
                    && !matches!(
                        pkt.payload,
                        L3Payload::Icmp(
                            IcmpPacket::DestUnreachable
                                | IcmpPacket::TimeExceeded
                                | IcmpPacket::PacketTooBig { .. }
                        )
                    )
                {
                    self.captured_icmpv6_replies.push((
                        src_dev,
                        pkt.src_ip,
                        64,
                        IcmpPacket::DestUnreachable,
                    ));
                }
                return Err(format!(
                    "Junos egress IPv6 firewall '{fname}' on {} {:?} {} -> {}",
                    route.egress_if, eval.action, pkt.src_ip, pkt.dst_ip
                ));
            }
        }

        let Some(dev) = topo.devices.get(&src_dev).cloned() else {
            return Err("Source device not found".to_string());
        };

        // 6PE / 6VPE: If the winning IPv6 route carries MPLS push labels, push them and forward
        // over the IPv4 MPLS core using IPv4 ARP for `next_hop_ip.to_ipv4_mapped()`.
        if !route.mpls_push_labels.is_empty() {
            if let Some(v4_nh) = route.next_hop_ip.to_ipv4_mapped() {
                let no_prop = mpls_no_propagate_ttl(&dev);
                let mpls_labels =
                    make_mpls_stack(&route.mpls_push_labels, pkt.hop_limit, no_prop);
                let meta = FrameMetaV4 {
                    l3_data_bytes: data_bytes,
                    tcp_flags: default_tcp_flags_for(pkt.next_header, &pkt.payload),
                    df,
                    dscp,
                    ..FrameMetaV4::default()
                };
                let mut mpls_decs = Vec::new();
                let mut mpls_outs = Vec::new();
                self.forward_mpls_frame_v6(
                    topo,
                    &dev,
                    &route.egress_if,
                    v4_nh,
                    mpls_labels,
                    pkt,
                    meta,
                    &mut mpls_decs,
                    &mut mpls_outs,
                );
                for (out_if, out_frame) in mpls_outs {
                    self.enqueue_egress(topo, src_dev, &out_if, out_frame);
                }
                return Ok(());
            }
        }

        if is_svi_if(&route.egress_if) {
            let vid = route.egress_vlan.unwrap_or(1);
            let svi_mac = dev
                .interfaces
                .get(&route.egress_if)
                .map(|i| i.mac)
                .unwrap_or(MacAddr::ZERO);
            let mut svi_outs = Vec::new();
            let mut svi_decs = Vec::new();
            if let Some(dst_mac) =
                lookup_ndp_for_egress(&dev, &route.egress_if, vrf, route.next_hop_ip)
            {
                let mut base = EthernetFrame::new(
                    self.alloc_frame_id(),
                    svi_mac,
                    dst_mac,
                    None,
                    ETHERTYPE_IPV6,
                    L2Payload::Ipv6(pkt),
                );
                base.l3_data_bytes = data_bytes;
                base.df = df;
                base.dscp = dscp;
                self.svi_switch_egress(topo, src_dev, vid, base, &mut svi_decs, &mut svi_outs);
            } else {
                let ns_base = self.build_ndp_ns_frame(
                    svi_mac,
                    None,
                    route.src_ip,
                    route.next_hop_ip,
                );
                let tcp_flags = default_tcp_flags_for(pkt.next_header, &pkt.payload);
                self.svi_switch_egress_with_pending_v6(
                    topo,
                    src_dev,
                    &route.egress_if,
                    vid,
                    ns_base,
                    route.next_hop_ip,
                    pkt,
                    data_bytes,
                    None,
                    tcp_flags,
                    df,
                    dscp,
                    None,
                    &mut svi_decs,
                    &mut svi_outs,
                );
            }
            for (p_if, f) in svi_outs {
                self.enqueue_egress(topo, src_dev, &p_if, f);
            }
            return Ok(());
        }
        let phys = physical_if_name(&route.egress_if).to_string();
        let Some(iface) = dev.interfaces.get(&phys) else {
            return Err("Egress interface missing".into());
        };
        if !iface.is_up() {
            return Err(format!("Interface {phys} is down"));
        }
        if phys.starts_with("st0.") {
            let meta = FrameMetaV4 {
                l3_data_bytes: data_bytes,
                df,
                dscp,
                ..FrameMetaV4::default()
            };
            let mut decisions = Vec::new();
            let mut outputs = Vec::new();
            self.encapsulate_and_route_st0_frame(
                topo,
                src_dev,
                &phys,
                L2Payload::Ipv6(pkt),
                meta,
                &mut decisions,
                &mut outputs,
            )?;
            for (out_if, out_frame) in outputs {
                self.enqueue_egress(topo, src_dev, &out_if, out_frame);
            }
            return Ok(());
        }
        // P0-13: Real NDP Neighbor Solicitation / Advertisement (replaces god-mode BFS bypass)
        if let Some(dst_mac) =
            lookup_ndp_for_egress(&dev, &route.egress_if, vrf, route.next_hop_ip)
        {
            let mut frame = EthernetFrame::new(
                self.alloc_frame_id(),
                iface.mac,
                dst_mac,
                route.egress_vlan.map(|vid| Dot1QTag { vid, pcp: 0 }),
                ETHERTYPE_IPV6,
                L2Payload::Ipv6(pkt),
            );
            frame.l3_data_bytes = data_bytes;
            frame.df = df;
            frame.dscp = dscp;
            self.enqueue_egress(topo, src_dev, &phys, frame);
        } else {
            let tcp_flags = default_tcp_flags_for(pkt.next_header, &pkt.payload);
            self.pending_ndp
                .entry((src_dev, route.egress_if.clone(), route.next_hop_ip))
                .or_default()
                .push(PendingIpv6Packet {
                    egress_if: phys.clone(),
                    egress_vlan: route.egress_vlan,
                    ip_packet: pkt,
                    l3_data_bytes: data_bytes,
                    icmp_embedded: None,
                    tcp_flags,
                    df,
                    dscp,
                    icmp_code: None,
                });
            let ns_frame = self.build_ndp_ns_frame(
                iface.mac,
                route.egress_vlan.map(|vid| Dot1QTag { vid, pcp: 0 }),
                route.src_ip,
                route.next_hop_ip,
            );
            self.enqueue_egress(topo, src_dev, &phys, ns_frame);
        }
        Ok(())
    }

    fn build_ndp_ns_frame(
        &mut self,
        src_mac: MacAddr,
        vlan_tag: Option<Dot1QTag>,
        src_ip: Ipv6Addr,
        target: Ipv6Addr,
    ) -> EthernetFrame {
        let mcast_mac = solicited_node_multicast_mac(target);
        let mcast_ip = solicited_node_multicast_ip(target);
        EthernetFrame::new(
            self.alloc_frame_id(),
            src_mac,
            mcast_mac,
            vlan_tag,
            ETHERTYPE_IPV6,
            L2Payload::Ipv6(Ipv6Packet::new(
                src_ip,
                mcast_ip,
                255,
                58,
                L3Payload::Ndp {
                    is_ra: false,
                    is_rs: false,
                    is_ns: true,
                    is_na: false,
                    target,
                    prefix: None,
                    mac: Some(src_mac),
                },
            )),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_ipv6_payload(
        &mut self,
        topo: &mut Topology,
        dev: &Device,
        logical_if: &str,
        ingress_vrf: Option<&str>,
        lookup_vrf: Option<&str>,
        ingress_vlan: Option<u16>,
        local_mac: MacAddr,
        src_mac: MacAddr,
        ip6: &Ipv6Packet,
        data_bytes: Option<u16>,
        icmp_embedded_v6: Option<EmbeddedFlowV6>,
        tcp_flags: Option<TcpFlags>,
        df: bool,
        dscp: u8,
        icmp_code: Option<u8>,
        filter_packet_mode: bool,
        from_ipsec_decap: bool,
        decisions: &mut Vec<String>,
        outputs: &mut Vec<(String, EthernetFrame)>,
        dropped_reason: &mut Option<String>,
    ) {
        let pkt_bytes_v6 = u64::from(data_bytes.unwrap_or(56)) + 48;

        // Handle NDP Router Solicitation / Router Advertisement / Neighbor Solicitation / Neighbor Advertisement
        if let L3Payload::Ndp {
            is_rs,
            is_ra,
            is_ns,
            is_na,
            target,
            prefix,
            mac,
        } = &ip6.payload
        {
            // Enforce Junos lo0 IPv6 input filter on local NDP control messages (RS/NS/NA)
            if *is_rs || *is_ns || *is_na {
                let lo0_v6 = dev.interfaces.get("lo0").and_then(|i| {
                    i.filter_input_v6.as_ref().or_else(|| {
                        i.filter_input.as_ref().filter(|n| {
                            dev.firewall_filters_v6.contains_key(*n)
                                || dev.firewall_filters.get(*n).is_some_and(|f| f.is_v6)
                        })
                    })
                });
                if let Some(fname) = lo0_v6 {
                    if let Some(filter) = dev
                        .firewall_filters_v6
                        .get(fname)
                        .or_else(|| dev.firewall_filters.get(fname).filter(|f| f.is_v6))
                    {
                        let eval = self.eval_firewall_v6(
                            topo,
                            dev,
                            filter,
                            ip6.src_ip,
                            ip6.dst_ip,
                            &ip6.payload,
                            tcp_flags,
                            pkt_bytes_v6,
                            FirewallPacketMeta {
                                dscp: Some(dscp),
                                icmp_code: effective_icmp_code(&ip6.payload, icmp_code),
                            },
                        );
                        if eval.action != FirewallActionKind::Accept {
                            let msg = format!(
                                "Junos lo0 IPv6 firewall '{fname}' {:?} NDP {} -> {}",
                                eval.action, ip6.src_ip, ip6.dst_ip
                            );
                            decisions.push(msg.clone());
                            *dropped_reason = Some(msg);
                            return;
                        }
                    }
                }
            }

            if *is_rs && dev.kind.can_forward_ip() {
                if let Some(iface) = dev.interfaces.get(logical_if) {
                    if let Some(global) =
                        iface.ipv6.iter().find(|c| !c.addr.is_unicast_link_local())
                    {
                        let s = global.addr.segments();
                        let net = Ipv6Cidr {
                            addr: Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0),
                            prefix_len: 64,
                        };
                        let dst_mac = mac.unwrap_or(src_mac);
                        let ra_pkt = Ipv6Packet::new(
                            global.addr,
                            ip6.src_ip,
                            255,
                            58,
                            L3Payload::Ndp {
                                is_ra: true,
                                is_rs: false,
                                is_ns: false,
                                is_na: false,
                                target: global.addr,
                                prefix: Some(net),
                                mac: Some(iface.mac),
                            },
                        );
                        if self
                            .evaluate_lo0_output_filter_v6(topo, dev.id, &ra_pkt, None)
                            .is_some()
                        {
                            return;
                        }
                        let base_frame = EthernetFrame::new(
                            self.alloc_frame_id(),
                            iface.mac,
                            dst_mac,
                            iface_egress_vlan(dev, iface).map(|vid| Dot1QTag { vid, pcp: 0 }),
                            ETHERTYPE_IPV6,
                            L2Payload::Ipv6(ra_pkt),
                        );
                        if is_svi_if(logical_if) {
                            let vid = iface_egress_vlan(dev, iface).unwrap_or(1);
                            let mut svi_frame = base_frame;
                            svi_frame.vlan_tag = None;
                            self.svi_switch_egress(topo, dev.id, vid, svi_frame, decisions, outputs);
                        } else {
                            outputs.push((physical_if_name(logical_if).to_string(), base_frame));
                        }
                        decisions.push(format!(
                            "NDP RS received on {logical_if} -> sent RA prefix {net}"
                        ));
                    }
                }
                return;
            }
            if *is_ra {
                let ra_mac = mac.unwrap_or(src_mac);
                if ip6.src_ip != Ipv6Addr::UNSPECIFIED {
                    if let Some(mdev) = topo.devices.get_mut(&dev.id) {
                        mdev.ndp_table.insert(ip6.src_ip, ra_mac);
                        mdev.ndp_cache_by_if
                            .insert((logical_if.to_string(), ip6.src_ip), ra_mac);
                    }
                }
                if let Some(pfx) = prefix {
                    decisions.push(format!(
                        "Received IPv6 RA prefix {pfx} from {}",
                        ip6.src_ip
                    ));
                    self.captured_ndp_ra.push((dev.id, *pfx, ip6.src_ip));
                }
                return;
            }
            if *is_ns {
                let peer_mac = mac.unwrap_or(src_mac);
                if ip6.src_ip != Ipv6Addr::UNSPECIFIED {
                    if let Some(mdev) = topo.devices.get_mut(&dev.id) {
                        mdev.ndp_table.insert(ip6.src_ip, peer_mac);
                        mdev.ndp_cache_by_if
                            .insert((logical_if.to_string(), ip6.src_ip), peer_mac);
                    }
                }
                let owns_target = dev.interfaces.get(logical_if).is_some_and(|iface| {
                    iface.ipv6.iter().any(|c| c.addr == *target)
                        || (link_local_from_mac(local_mac) == *target
                            && (!iface.ipv6.is_empty()
                                || (dev.kind.can_forward_ip() && iface.is_up())))
                });
                if owns_target {
                    decisions.push(format!(
                        "NDP NS for {target} on {logical_if} -> sending NA ({local_mac})"
                    ));
                    let na_pkt = Ipv6Packet::new(
                        *target,
                        ip6.src_ip,
                        255,
                        58,
                        L3Payload::Ndp {
                            is_ra: false,
                            is_rs: false,
                            is_ns: false,
                            is_na: true,
                            target: *target,
                            prefix: None,
                            mac: Some(local_mac),
                        },
                    );
                    if self
                        .evaluate_lo0_output_filter_v6(topo, dev.id, &na_pkt, None)
                        .is_some()
                    {
                        return;
                    }
                    let na_frame = EthernetFrame::new(
                        self.alloc_frame_id(),
                        local_mac,
                        peer_mac,
                        ingress_vlan.map(|vid| Dot1QTag { vid, pcp: 0 }),
                        ETHERTYPE_IPV6,
                        L2Payload::Ipv6(na_pkt),
                    );
                    self.push_reply_to_l2(
                        topo,
                        dev,
                        logical_if,
                        ingress_vlan,
                        na_frame,
                        decisions,
                        outputs,
                    );
                } else {
                    decisions.push(format!("Ignored NDP NS for {target} (not local on {logical_if})"));
                }
                return;
            }
            if *is_na {
                let na_mac = mac.unwrap_or(src_mac);
                if let Some(mdev) = topo.devices.get_mut(&dev.id) {
                    mdev.ndp_table.insert(*target, na_mac);
                    mdev.ndp_cache_by_if
                        .insert((logical_if.to_string(), *target), na_mac);
                }
                decisions.push(format!("NDP NA learned: {target} -> {na_mac}"));
                let mut pending = self
                    .pending_ndp
                    .remove(&(dev.id, logical_if.to_string(), *target))
                    .unwrap_or_default();
                let norm_if = logical_if.strip_suffix(".0").unwrap_or(logical_if);
                if norm_if != logical_if {
                    if let Some(more) =
                        self.pending_ndp
                            .remove(&(dev.id, norm_if.to_string(), *target))
                    {
                        pending.extend(more);
                    }
                } else {
                    let dot0 = format!("{logical_if}.0");
                    if let Some(more) = self.pending_ndp.remove(&(dev.id, dot0, *target)) {
                        pending.extend(more);
                    }
                }
                for p in pending {
                    let mut base = EthernetFrame::new(
                        self.alloc_frame_id(),
                        local_mac,
                        na_mac,
                        None,
                        ETHERTYPE_IPV6,
                        L2Payload::Ipv6(p.ip_packet),
                    );
                    base.l3_data_bytes = p.l3_data_bytes;
                    base.icmp_embedded_v6 = p.icmp_embedded;
                    if let Some(tf) = p.tcp_flags {
                        base.tcp_flags = Some(tf);
                    }
                    base.df = p.df;
                    base.dscp = p.dscp;
                    base.icmp_code = p.icmp_code;
                    if is_svi_if(&p.egress_if) {
                        self.svi_switch_egress(
                            topo,
                            dev.id,
                            p.egress_vlan.unwrap_or(1),
                            base,
                            decisions,
                            outputs,
                        );
                    } else {
                        let mut out_frame = base;
                        out_frame.vlan_tag = p.egress_vlan.map(|vid| Dot1QTag { vid, pcp: 0 });
                        outputs.push((p.egress_if, out_frame));
                    }
                }
                return;
            }
        }

        // Screen IDS check on zone ingress (after NDP link-local discovery;
        // skipped on policy-based IPsec decapsulation re-entry)
        if !from_ipsec_decap
            && !self.evaluate_zone_screen(
                topo,
                dev,
                logical_if,
                ingress_vrf,
                data_bytes,
                IpAddr::V6(ip6.src_ip),
                IpAddr::V6(ip6.dst_ip),
                ip6.next_header,
                &ip6.payload,
                tcp_flags,
                decisions,
                dropped_reason,
            )
        {
            return;
        }

        let is_local = dev
            .l3_ipv6s_in_vrf(ingress_vrf)
            .iter()
            .any(|(_, c)| c.addr == ip6.dst_ip)
            || crate::protocols::ospf::effective_link_local_ipv6(dev, logical_if)
                == Some(ip6.dst_ip);
        if is_local {
            // P0-1: Enforce SRX zone host-inbound-traffic (including denying unbound interfaces on 0-zone SRX unless packet-mode)
            if let Some(svc) = host_inbound_service_for_payload(&ip6.payload) {
                if !device_allows_host_inbound_service(
                    dev,
                    logical_if,
                    svc,
                    true,
                    filter_packet_mode,
                ) {
                    let msg = format!(
                        "Security zone host-inbound-traffic denied '{svc}' on {logical_if} ({} -> {})",
                        ip6.src_ip, ip6.dst_ip
                    );
                    decisions.push(msg.clone());
                    *dropped_reason = Some(msg);
                    return;
                }
                // Evaluate opt-in SRX `from-zone <z> to-zone junos-host` policy on IPv6 local traffic
                if !filter_packet_mode && !is_explicit_packet_mode(dev, true) {
                    if let Some(fz) = dev.security.zone_name_for_interface(logical_if) {
                        let (l3_proto, l3_sp, l3_dp) = extract_l3_ports_v6(&ip6.payload);
                        let icmp_t = icmp_type_for_payload(&ip6.payload, true);
                        let icmp_c = effective_icmp_code(&ip6.payload, icmp_code);
                        let jh = topo.devices.get_mut(&dev.id).and_then(|mdev| {
                            mdev.security.evaluate_junos_host_policy_with_icmp(
                                fz,
                                IpAddr::V6(ip6.src_ip),
                                IpAddr::V6(ip6.dst_ip),
                                l3_proto,
                                l3_sp,
                                l3_dp,
                                icmp_t,
                                icmp_c,
                                true,
                            )
                        });
                        if let Some((pol_name, action, log_init, _)) = jh {
                            if action != SecurityPolicyAction::Permit {
                                let msg = format!(
                                    "Security junos-host policy '{pol_name}' {} ({fz} -> junos-host) {} -> {}",
                                    action.label(),
                                    ip6.src_ip,
                                    ip6.dst_ip
                                );
                                decisions.push(msg.clone());
                                *dropped_reason = Some(msg);
                                if log_init {
                                    if let Some(mdev) = topo.devices.get_mut(&dev.id) {
                                        mdev.security.security_logs.push(format_flow_log(
                                            "RT_FLOW_SESSION_DENY",
                                            &pol_name,
                                            fz,
                                            "junos-host",
                                            l3_proto,
                                            IpAddr::V6(ip6.src_ip),
                                            l3_sp,
                                            IpAddr::V6(ip6.dst_ip),
                                            l3_dp,
                                        ));
                                    }
                                }
                                if action == SecurityPolicyAction::Reject
                                    && !matches!(
                                        ip6.payload,
                                        L3Payload::Icmp(
                                            IcmpPacket::DestUnreachable | IcmpPacket::TimeExceeded
                                        )
                                    )
                                {
                                    let unreach = Ipv6Packet::new(
                                        ip6.dst_ip,
                                        ip6.src_ip,
                                        64,
                                        58,
                                        L3Payload::Icmp(IcmpPacket::DestUnreachable),
                                    );
                                    if self
                                        .evaluate_lo0_output_filter_v6(topo, dev.id, &unreach, None)
                                        .is_none()
                                    {
                                        self.forward_ipv6_from_device_in_vrf_meta(
                                            topo,
                                            dev,
                                            ingress_vrf,
                                            unreach,
                                            None,
                                            Some(embedded_flow_v6(ip6)),
                                            decisions,
                                            outputs,
                                        );
                                    }
                                }
                                return;
                            }
                            decisions.push(format!(
                                "Security junos-host policy '{pol_name}' permit ({fz} -> junos-host)"
                            ));
                            if log_init {
                                if let Some(mdev) = topo.devices.get_mut(&dev.id) {
                                    mdev.security.security_logs.push(format_flow_log(
                                        "RT_FLOW_SESSION_CREATE",
                                        &pol_name,
                                        fz,
                                        "junos-host",
                                        l3_proto,
                                        IpAddr::V6(ip6.src_ip),
                                        l3_sp,
                                        IpAddr::V6(ip6.dst_ip),
                                        l3_dp,
                                    ));
                                }
                            }
                        }
                    }
                }
            }
            // Enforce Junos lo0 IPv6 RE input filter if configured
            let lo0_v6 = dev.interfaces.get("lo0").and_then(|i| {
                i.filter_input_v6.as_ref().or_else(|| {
                    i.filter_input.as_ref().filter(|n| {
                        dev.firewall_filters_v6.contains_key(*n)
                            || dev.firewall_filters.get(*n).is_some_and(|f| f.is_v6)
                    })
                })
            });
            if let Some(fname) = lo0_v6 {
                let filter_opt = dev
                    .firewall_filters_v6
                    .get(fname)
                    .or_else(|| dev.firewall_filters.get(fname).filter(|f| f.is_v6));
                if let Some(filter) = filter_opt {
                    let eval = self.eval_firewall_v6(
                        topo,
                        dev,
                        filter,
                        ip6.src_ip,
                        ip6.dst_ip,
                        &ip6.payload,
                        tcp_flags,
                        pkt_bytes_v6,
                        FirewallPacketMeta {
                            dscp: Some(dscp),
                            icmp_code: effective_icmp_code(&ip6.payload, icmp_code),
                        },
                    );
                    if eval.action != FirewallActionKind::Accept {
                        let msg = format!(
                            "Junos lo0 IPv6 firewall '{fname}' {:?} {} -> {}",
                            eval.action, ip6.src_ip, ip6.dst_ip
                        );
                        decisions.push(msg.clone());
                        *dropped_reason = Some(msg);
                        if eval.action == FirewallActionKind::Reject
                            && !matches!(
                                ip6.payload,
                                L3Payload::Icmp(
                                    IcmpPacket::DestUnreachable | IcmpPacket::TimeExceeded
                                )
                            )
                        {
                            let unreach = Ipv6Packet::new(
                                ip6.dst_ip,
                                ip6.src_ip,
                                64,
                                58,
                                L3Payload::Icmp(IcmpPacket::DestUnreachable),
                            );
                            if self
                                .evaluate_lo0_output_filter_v6(topo, dev.id, &unreach, None)
                                .is_none()
                            {
                                self.forward_ipv6_from_device_in_vrf_meta(
                                    topo,
                                    dev,
                                    ingress_vrf,
                                    unreach,
                                    None,
                                    Some(embedded_flow_v6(ip6)),
                                    decisions,
                                    outputs,
                                );
                            }
                        }
                        return;
                    }
                }
            }
            if let Some(host) = &dev.host {
                if host.ipv6_firewall_enabled && is_inbound_request(&ip6.payload) {
                    let (fw_proto, sp, dp) = classify_l3_for_firewall(&ip6.payload);
                    if let Some((rule_id, FirewallAction::Deny)) = evaluate_ipv6_firewall(
                        &host.ipv6_firewall_rules,
                        ip6.src_ip,
                        fw_proto,
                        sp,
                        dp,
                    ) {
                        let msg = format!(
                            "PC IPv6 Firewall rule #{rule_id} DENY {} from {}",
                            fw_proto.label(),
                            ip6.src_ip
                        );
                        decisions.push(msg.clone());
                        *dropped_reason = Some(msg);
                        return;
                    }
                }
            }
            match &ip6.payload {
                L3Payload::Icmp(IcmpPacket::EchoRequest { id, seq }) => {
                    decisions.push(format!(
                        "Local ICMPv6 Echo Request ({} -> {}) -> Echo Reply",
                        ip6.src_ip, ip6.dst_ip
                    ));
                    let reply = Ipv6Packet::new(
                        ip6.dst_ip,
                        ip6.src_ip,
                        64,
                        58,
                        L3Payload::Icmp(IcmpPacket::EchoReply { id: *id, seq: *seq }),
                    );
                    if let Some(reason) =
                        self.evaluate_lo0_output_filter_v6(topo, dev.id, &reply, data_bytes)
                    {
                        decisions.push(reason.clone());
                        *dropped_reason = Some(reason);
                        return;
                    }
                    let ll_egress = reply
                        .dst_ip
                        .is_unicast_link_local()
                        .then_some(logical_if);
                    let reply_tcp = default_tcp_flags_for(reply.next_header, &reply.payload);
                    self.forward_ipv6_from_device_in_vrf_meta_flags_with_ll_if(
                        topo,
                        dev,
                        ingress_vrf,
                        reply,
                        data_bytes,
                        None,
                        reply_tcp,
                        false,
                        0,
                        None,
                        ll_egress,
                        decisions,
                        outputs,
                    );
                }
                L3Payload::Icmp(icmp) => {
                    decisions.push(format!("Received ICMPv6 {icmp:?} from {}", ip6.src_ip));
                    self.captured_icmpv6_replies
                        .push((dev.id, ip6.src_ip, ip6.hop_limit, icmp.clone()));
                }
                L3Payload::ServiceProbe {
                    proto,
                    src_port,
                    dst_port,
                    is_reply,
                    detail,
                    ok,
                } => {
                    if *is_reply {
                        decisions.push(format!(
                            "Received IPv6 {} reply from {}: {detail}",
                            proto.label(),
                            ip6.src_ip
                        ));
                        let responder_id = topo
                            .devices
                            .values()
                            .find(|d| {
                                d.interfaces.values().any(|i| i.mac == src_mac)
                                    && d.interfaces
                                        .values()
                                        .any(|i| i.ipv6.iter().any(|c| c.addr == ip6.src_ip))
                            })
                            .or_else(|| {
                                topo.devices.values().find(|d| {
                                    d.interfaces
                                        .values()
                                        .any(|i| i.ipv6.iter().any(|c| c.addr == ip6.src_ip))
                                })
                            })
                            .map(|d| d.id)
                            .unwrap_or(dev.id);
                        self.captured_service_replies.push((
                            dev.id,
                            responder_id,
                            *proto,
                            *ok,
                            detail.clone(),
                        ));
                    } else {
                        let (srv_ok, srv_msg) = evaluate_service_port(dev, *proto, *dst_port);
                        decisions.push(format!(
                            "IPv6 {} port {} on {}: {}",
                            proto.label(),
                            dst_port,
                            dev.name,
                            srv_msg
                        ));
                        let reply_pkt = Ipv6Packet::new(
                            ip6.dst_ip,
                            ip6.src_ip,
                            64,
                            if proto.is_udp() { 17 } else { 6 },
                            L3Payload::ServiceProbe {
                                proto: *proto,
                                src_port: *dst_port,
                                dst_port: *src_port,
                                is_reply: true,
                                detail: srv_msg,
                                ok: srv_ok,
                            },
                        );
                        if let Some(reason) =
                            self.evaluate_lo0_output_filter_v6(topo, dev.id, &reply_pkt, None)
                        {
                            decisions.push(reason.clone());
                            *dropped_reason = Some(reason);
                            return;
                        }
                        self.forward_ipv6_from_device_in_vrf_meta(
                            topo,
                            dev,
                            ingress_vrf,
                            reply_pkt,
                            None,
                            None,
                            decisions,
                            outputs,
                        );
                    }
                }
                _ => {}
            }
            return;
        }

        if !dev.kind.can_forward_ip() {
            *dropped_reason = Some("End host does not forward IPv6 packets".into());
            decisions.push("Dropped: IPv6 forwarding disabled on end device".into());
            return;
        }

        let mut fwd = ip6.clone();
        let is_icmp_err = matches!(
            fwd.payload,
            L3Payload::Icmp(
                IcmpPacket::TimeExceeded
                    | IcmpPacket::DestUnreachable
                    | IcmpPacket::PacketTooBig { .. }
            )
        );
        let in_zone = dev
            .security
            .zone_name_for_interface(logical_if)
            .map(str::to_string);
        let out_if_name = match resolve_route_v6_in_vrf(dev, lookup_vrf, fwd.dst_ip) {
            Some(RouteResolutionV6::Forward(r)) => Some(r.egress_if),
            _ => None,
        };
        let out_zone = out_if_name
            .as_deref()
            .and_then(|oif| dev.security.zone_name_for_interface(oif))
            .map(str::to_string);
        let (fwd_proto, fwd_sp, fwd_dp) = extract_l3_ports_v6(&fwd.payload);
        let mut matched_policy_name = String::from("packet-mode");
        let mut matched_log_close = false;

        let enforce_security_policies = !filter_packet_mode
            && (dev.kind == DeviceKind::Srx || dev.security.has_security_enforcement())
            && !is_explicit_packet_mode(dev, true);

        let matched_return_idx: Option<usize> = if !is_inbound_request(&fwd.payload) {
            if let (Some(fz), Some(tz)) = (in_zone.as_deref(), out_zone.as_deref()) {
                if is_icmp_err {
                    if let Some(emb) = icmp_embedded_v6 {
                        dev.security.flow_sessions.iter().rposition(|s| {
                            s.is_ipv6
                                && s.to_zone == fz
                                && s.from_zone == tz
                                && s.protocol == emb.orig_proto
                                && s.src_ipv6 == Some(fwd.dst_ip)
                                && s.src_ipv6 == Some(emb.orig_src)
                                && s.dst_ipv6 == Some(emb.orig_dst)
                                && s.src_port == emb.orig_src_port
                                && s.dst_port == emb.orig_dst_port
                        })
                    } else {
                        None
                    }
                } else {
                    dev.security.find_matching_flow_session_v6_in_zones(
                        fz, tz, fwd.src_ip, fwd.dst_ip, fwd_proto, fwd_sp, fwd_dp,
                    )
                }
            } else {
                None
            }
        } else {
            None
        };
        let is_return_session = matched_return_idx.is_some();

        let matched_fwd_idx: Option<usize> = if is_inbound_request(&fwd.payload)
            && (enforce_security_policies || !dev.security.zones.is_empty())
        {
            if let (Some(fz), Some(tz)) = (in_zone.as_deref(), out_zone.as_deref()) {
                dev.security
                    .find_forward_flow_session_v6(
                        fz, tz, fwd.src_ip, fwd.dst_ip, fwd_proto, fwd_sp, fwd_dp,
                    )
                    .filter(|&idx| {
                        !enforce_security_policies
                            || session_policy_still_active(
                                &dev.security,
                                &dev.security.flow_sessions[idx],
                            )
                    })
            } else {
                None
            }
        } else {
            None
        };

        // SRX IPv6 Security Policy enforcement (Default Deny when zones exist, unless packet-mode)
        if enforce_security_policies {
            if is_return_session {
                decisions.push(format!(
                    "Security IPv6 flow session matched return traffic {} -> {}",
                    fwd.src_ip, fwd.dst_ip
                ));
            } else if let Some(fidx) = matched_fwd_idx {
                let s = &dev.security.flow_sessions[fidx];
                matched_policy_name = s.policy_name.clone();
                decisions.push(format!(
                    "Security IPv6 flow session #{} fast-path hit ({} -> {})",
                    s.id, fwd.src_ip, fwd.dst_ip
                ));
            } else if let (Some(fz), Some(tz)) = (in_zone.as_deref(), out_zone.as_deref()) {
                let eval = if let Some(mdev) = topo.devices.get_mut(&dev.id) {
                    mdev.security.evaluate_policies_ip_with_icmp(
                        fz,
                        tz,
                        IpAddr::V6(fwd.src_ip),
                        IpAddr::V6(fwd.dst_ip),
                        fwd_proto,
                        fwd_sp,
                        fwd_dp,
                        icmp_type_for_payload(&fwd.payload, true),
                        effective_icmp_code(&fwd.payload, icmp_code),
                        true,
                    )
                } else {
                    None
                };
                if let Some((pol_name, action, log_init, log_close)) = eval {
                    matched_policy_name = pol_name.clone();
                    matched_log_close = log_close;
                    if action != SecurityPolicyAction::Permit {
                        let msg = format!(
                            "Security policy '{pol_name}' {} ({fz} -> {tz}) {} -> {}",
                            action.label(),
                            fwd.src_ip,
                            fwd.dst_ip
                        );
                        decisions.push(msg.clone());
                        *dropped_reason = Some(msg);
                        if log_init {
                            if let Some(mdev) = topo.devices.get_mut(&dev.id) {
                                mdev.security.security_logs.push(format_flow_log(
                                    "RT_FLOW_SESSION_DENY",
                                    &pol_name,
                                    fz,
                                    tz,
                                    fwd_proto,
                                    IpAddr::V6(fwd.src_ip),
                                    fwd_sp,
                                    IpAddr::V6(fwd.dst_ip),
                                    fwd_dp,
                                ));
                            }
                        }
                        if action == SecurityPolicyAction::Reject && !is_icmp_err {
                            let src_ip = dev
                                .interfaces
                                .get(logical_if)
                                .and_then(|i| i.ipv6.first())
                                .map(|c| c.addr)
                                .or_else(|| {
                                    dev.l3_ipv6s_in_vrf(ingress_vrf)
                                        .first()
                                        .map(|(_, c)| c.addr)
                                })
                                .unwrap_or(Ipv6Addr::UNSPECIFIED);
                            if src_ip != Ipv6Addr::UNSPECIFIED {
                                let unreach = Ipv6Packet::new(
                                    src_ip,
                                    fwd.src_ip,
                                    64,
                                    58,
                                    L3Payload::Icmp(IcmpPacket::DestUnreachable),
                                );
                                if self
                                    .evaluate_lo0_output_filter_v6(topo, dev.id, &unreach, None)
                                    .is_none()
                                {
                                    self.forward_ipv6_from_device_in_vrf_meta(
                                        topo,
                                        dev,
                                        ingress_vrf,
                                        unreach,
                                        None,
                                        Some(embedded_flow_v6(&fwd)),
                                        decisions,
                                        outputs,
                                    );
                                }
                            }
                        }
                        return;
                    }
                    decisions.push(format!(
                        "Security policy '{pol_name}' permit ({fz} -> {tz})"
                    ));
                    if log_init {
                        if let Some(mdev) = topo.devices.get_mut(&dev.id) {
                            mdev.security.security_logs.push(format_flow_log(
                                "RT_FLOW_SESSION_CREATE",
                                &pol_name,
                                fz,
                                tz,
                                fwd_proto,
                                IpAddr::V6(fwd.src_ip),
                                fwd_sp,
                                IpAddr::V6(fwd.dst_ip),
                                fwd_dp,
                            ));
                        }
                    }
                }
            } else if in_zone.is_none() || (out_if_name.is_some() && out_zone.is_none()) {
                let fz_label = in_zone.as_deref().unwrap_or("none");
                let tz_label = out_zone.as_deref().unwrap_or("none");
                let msg = format!(
                    "Security policy denied IPv6 transit traffic ({fz_label} -> {tz_label}) {} -> {}: unbound security zone",
                    fwd.src_ip, fwd.dst_ip
                );
                decisions.push(msg.clone());
                *dropped_reason = Some(msg);
                return;
            }
        }

        // Phase B P1: Check IPv6 Hop Limit AFTER SRX security policy
        if fwd.hop_limit <= 1 {
            decisions.push(format!(
                "IPv6 Hop Limit expired at {} -> sending ICMPv6 Time Exceeded",
                dev.name
            ));
            if !is_icmp_err {
                let src_ip = dev
                    .interfaces
                    .get(logical_if)
                    .and_then(|i| i.ipv6.first())
                    .map(|c| c.addr)
                    .or_else(|| {
                        dev.l3_ipv6s_in_vrf(ingress_vrf)
                            .first()
                            .map(|(_, c)| c.addr)
                    })
                    .or_else(|| crate::protocols::ospf::effective_link_local_ipv6(dev, logical_if))
                    .unwrap_or(Ipv6Addr::UNSPECIFIED);
                if src_ip != Ipv6Addr::UNSPECIFIED {
                    let te = Ipv6Packet::new(
                        src_ip,
                        fwd.src_ip,
                        64,
                        58,
                        L3Payload::Icmp(IcmpPacket::TimeExceeded),
                    );
                    if self
                        .evaluate_lo0_output_filter_v6(topo, dev.id, &te, None)
                        .is_none()
                    {
                        self.forward_ipv6_from_device_in_vrf_meta(
                            topo,
                            dev,
                            ingress_vrf,
                            te,
                            None,
                            Some(embedded_flow_v6(&fwd)),
                            decisions,
                            outputs,
                        );
                    }
                }
            }
            return;
        }
        fwd.hop_limit -= 1;

        // Record or update IPv6 security flow session
        if (enforce_security_policies || !dev.security.zones.is_empty()) && out_if_name.is_some() {
            if let (Some(fz), Some(tz), Some(oif)) = (
                in_zone.as_deref(),
                out_zone.as_deref(),
                out_if_name.as_deref(),
            ) {
                if let Some(ridx) = matched_return_idx {
                    if let Some(mdev) = topo.devices.get_mut(&dev.id) {
                        if let Some(s) = mdev.security.flow_sessions.get_mut(ridx) {
                            s.packets += 1;
                            s.bytes += pkt_bytes_v6.max(64);
                        }
                    }
                } else if let Some(fidx) = matched_fwd_idx {
                    if let Some(mdev) = topo.devices.get_mut(&dev.id) {
                        if let Some(s) = mdev.security.flow_sessions.get_mut(fidx) {
                            s.packets += 1;
                            s.bytes += pkt_bytes_v6.max(64);
                        }
                    }
                } else if is_inbound_request(&fwd.payload) {
                    if let Some(mdev) = topo.devices.get_mut(&dev.id) {
                        mdev.security.record_flow_session_v6(
                            logical_if,
                            oif,
                            fz,
                            tz,
                            fwd.src_ip,
                            fwd.dst_ip,
                            fwd_sp,
                            fwd_dp,
                            fwd_proto,
                            &matched_policy_name,
                            matched_log_close,
                        );
                    }
                }
            }
        }

        decisions.push(format!(
            "IPv6 routing lookup{} for {} (Hop Limit={})",
            lookup_vrf
                .map(|v| format!(" [VRF {v}]"))
                .unwrap_or_default(),
            fwd.dst_ip,
            fwd.hop_limit
        ));
        if !self.forward_ipv6_from_device_in_vrf_meta_flags(
            topo,
            dev,
            lookup_vrf,
            fwd,
            data_bytes,
            icmp_embedded_v6,
            tcp_flags,
            df,
            dscp,
            icmp_code,
            decisions,
            outputs,
        ) {
            *dropped_reason = Some(format!("No IPv6 route to {}", ip6.dst_ip));
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn forward_ipv6_from_device_in_vrf_meta(
        &mut self,
        topo: &mut Topology,
        dev: &Device,
        vrf: Option<&str>,
        pkt: Ipv6Packet,
        data_bytes: Option<u16>,
        icmp_embedded: Option<EmbeddedFlowV6>,
        decisions: &mut Vec<String>,
        outputs: &mut Vec<(String, EthernetFrame)>,
    ) -> bool {
        let tcp_flags = default_tcp_flags_for(pkt.next_header, &pkt.payload);
        self.forward_ipv6_from_device_in_vrf_meta_flags(
            topo,
            dev,
            vrf,
            pkt,
            data_bytes,
            icmp_embedded,
            tcp_flags,
            false,
            0,
            None,
            decisions,
            outputs,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn forward_ipv6_from_device_in_vrf_meta_flags(
        &mut self,
        topo: &mut Topology,
        dev: &Device,
        vrf: Option<&str>,
        pkt: Ipv6Packet,
        data_bytes: Option<u16>,
        icmp_embedded: Option<EmbeddedFlowV6>,
        tcp_flags: Option<TcpFlags>,
        df: bool,
        dscp: u8,
        icmp_code: Option<u8>,
        decisions: &mut Vec<String>,
        outputs: &mut Vec<(String, EthernetFrame)>,
    ) -> bool {
        self.forward_ipv6_from_device_in_vrf_meta_flags_with_ll_if(
            topo,
            dev,
            vrf,
            pkt,
            data_bytes,
            icmp_embedded,
            tcp_flags,
            df,
            dscp,
            icmp_code,
            None,
            decisions,
            outputs,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn forward_ipv6_from_device_in_vrf_meta_flags_with_ll_if(
        &mut self,
        topo: &mut Topology,
        dev: &Device,
        vrf: Option<&str>,
        pkt: Ipv6Packet,
        data_bytes: Option<u16>,
        icmp_embedded: Option<EmbeddedFlowV6>,
        tcp_flags: Option<TcpFlags>,
        df: bool,
        dscp: u8,
        icmp_code: Option<u8>,
        link_local_egress_if: Option<&str>,
        decisions: &mut Vec<String>,
        outputs: &mut Vec<(String, EthernetFrame)>,
    ) -> bool {
        let route = if pkt.dst_ip.is_unicast_link_local() {
            if let Some(ll_if) = link_local_egress_if {
                let egress_vlan = dev
                    .interfaces
                    .get(ll_if)
                    .and_then(|i| iface_egress_vlan(dev, i));
                RouteMatchV6 {
                    egress_if: ll_if.to_string(),
                    next_hop_ip: pkt.dst_ip,
                    egress_vlan,
                    src_ip: pkt.src_ip,
                    mpls_push_labels: Vec::new(),
                }
            } else {
                match resolve_route_v6_with_hash(dev, vrf, pkt.dst_ip, compute_flow_hash_v6(&pkt)) {
                    Some(RouteResolutionV6::Forward(r)) => r,
                    _ => {
                        decisions.push(format!(
                            "IPv6 link-local route lookup miss for {}",
                            pkt.dst_ip
                        ));
                        return false;
                    }
                }
            }
        } else {
            match resolve_route_v6_with_hash(dev, vrf, pkt.dst_ip, compute_flow_hash_v6(&pkt)) {
                Some(RouteResolutionV6::Forward(r)) => r,
                Some(RouteResolutionV6::Discard) => {
                    decisions.push(format!(
                        "IPv6 discard route matched for {}",
                        pkt.dst_ip
                    ));
                    return false;
                }
                Some(RouteResolutionV6::Reject) => {
                    decisions.push(format!(
                        "IPv6 reject route matched for {} -> sending ICMPv6 Dest Unreachable",
                        pkt.dst_ip
                    ));
                    if !matches!(
                        pkt.payload,
                        L3Payload::Icmp(
                            IcmpPacket::DestUnreachable
                                | IcmpPacket::TimeExceeded
                                | IcmpPacket::PacketTooBig { .. }
                        )
                    ) {
                        let src_ip = dev
                            .l3_ipv6s_in_vrf(vrf)
                            .first()
                            .map(|(_, c)| c.addr)
                            .or_else(|| dev.primary_l3_ipv6s().first().map(|(_, c)| c.addr))
                            .unwrap_or(Ipv6Addr::UNSPECIFIED);
                        if src_ip != Ipv6Addr::UNSPECIFIED {
                            let unreach = Ipv6Packet::new(
                                src_ip,
                                pkt.src_ip,
                                64,
                                58,
                                L3Payload::Icmp(IcmpPacket::DestUnreachable),
                            );
                            if self
                                .evaluate_lo0_output_filter_v6(topo, dev.id, &unreach, None)
                                .is_none()
                            {
                                self.forward_ipv6_from_device_in_vrf_meta(
                                    topo,
                                    dev,
                                    vrf,
                                    unreach,
                                    None,
                                    Some(embedded_flow_v6(&pkt)),
                                    decisions,
                                    outputs,
                                );
                            }
                        }
                    }
                    return false;
                }
                None => {
                    decisions.push(format!("IPv6 route lookup miss for {}", pkt.dst_ip));
                    return false;
                }
            }
        };

        if let Some((eff_mtu, mtu_err)) = check_interface_mtu_v6_with_df(
            dev,
            &route.egress_if,
            data_bytes,
            route.mpls_push_labels.len(),
            df,
        ) {
            decisions.push(mtu_err);
            if !matches!(
                pkt.payload,
                L3Payload::Icmp(
                    IcmpPacket::DestUnreachable
                        | IcmpPacket::TimeExceeded
                        | IcmpPacket::PacketTooBig { .. }
                )
            ) {
                let src_ip = dev
                    .interfaces
                    .get(&route.egress_if)
                    .and_then(|i| {
                        i.ipv6
                            .iter()
                            .find(|c| !c.addr.is_unicast_link_local())
                            .or_else(|| i.ipv6.first())
                    })
                    .map(|c| c.addr)
                    .or_else(|| {
                        let v6s = dev.l3_ipv6s_in_vrf(vrf);
                        v6s.iter()
                            .find(|(_, c)| !c.addr.is_unicast_link_local())
                            .or_else(|| v6s.first())
                            .map(|(_, c)| c.addr)
                    })
                    .or_else(|| dev.primary_l3_ipv6s().first().map(|(_, c)| c.addr))
                    .unwrap_or(Ipv6Addr::UNSPECIFIED);
                if src_ip != Ipv6Addr::UNSPECIFIED {
                    let ptb = Ipv6Packet::new(
                        src_ip,
                        pkt.src_ip,
                        64,
                        58,
                        L3Payload::Icmp(IcmpPacket::PacketTooBig {
                            mtu: u32::from(eff_mtu),
                        }),
                    );
                    if self
                        .evaluate_lo0_output_filter_v6(topo, dev.id, &ptb, None)
                        .is_none()
                    {
                        self.forward_ipv6_from_device_in_vrf_meta_flags(
                            topo,
                            dev,
                            vrf,
                            ptb,
                            None,
                            Some(embedded_flow_v6(&pkt)),
                            None,
                            false,
                            0,
                            Some(0),
                            decisions,
                            outputs,
                        );
                    }
                }
            }
            return false;
        }

        let v6_out_name = dev.interfaces.get(&route.egress_if).and_then(|i| {
            i.filter_output_v6.as_ref().or_else(|| {
                i.filter_output.as_ref().filter(|n| {
                    dev.firewall_filters_v6.contains_key(*n)
                        || dev.firewall_filters.get(*n).is_some_and(|f| f.is_v6)
                })
            })
        });
        if let Some(fname) = v6_out_name {
            let filter_opt = dev
                .firewall_filters_v6
                .get(fname)
                .or_else(|| dev.firewall_filters.get(fname).filter(|f| f.is_v6));
            if let Some(filter) = filter_opt {
                let pkt_bytes = u64::from(data_bytes.unwrap_or(56)) + 48;
                let eff_tcp_flags =
                    tcp_flags.or_else(|| default_tcp_flags_for(pkt.next_header, &pkt.payload));
                let eval = self.eval_firewall_v6(
                    topo,
                    dev,
                    filter,
                    pkt.src_ip,
                    pkt.dst_ip,
                    &pkt.payload,
                    eff_tcp_flags,
                    pkt_bytes,
                    FirewallPacketMeta {
                        dscp: Some(dscp),
                        icmp_code: effective_icmp_code(&pkt.payload, icmp_code),
                    },
                );
                if eval.action != FirewallActionKind::Accept {
                    let msg = format!(
                        "Junos egress IPv6 firewall '{fname}' on {} {:?} {} -> {}",
                        route.egress_if, eval.action, pkt.src_ip, pkt.dst_ip
                    );
                    decisions.push(msg);
                    if eval.action == FirewallActionKind::Reject
                        && !matches!(
                            pkt.payload,
                            L3Payload::Icmp(
                                IcmpPacket::DestUnreachable
                                    | IcmpPacket::TimeExceeded
                                    | IcmpPacket::PacketTooBig { .. }
                            )
                        )
                    {
                        let src_ip = dev
                            .interfaces
                            .get(&route.egress_if)
                            .and_then(|i| i.ipv6.first())
                            .map(|c| c.addr)
                            .or_else(|| dev.l3_ipv6s_in_vrf(vrf).first().map(|(_, c)| c.addr))
                            .unwrap_or(Ipv6Addr::UNSPECIFIED);
                        if src_ip != Ipv6Addr::UNSPECIFIED {
                            let unreach = Ipv6Packet::new(
                                src_ip,
                                pkt.src_ip,
                                64,
                                58,
                                L3Payload::Icmp(IcmpPacket::DestUnreachable),
                            );
                            if self
                                .evaluate_lo0_output_filter_v6(topo, dev.id, &unreach, None)
                                .is_none()
                            {
                                self.forward_ipv6_from_device_in_vrf_meta(
                                    topo,
                                    dev,
                                    vrf,
                                    unreach,
                                    None,
                                    Some(embedded_flow_v6(&pkt)),
                                    decisions,
                                    outputs,
                                );
                            }
                        }
                    }
                    return false;
                }
            }
        }

        // 6PE / 6VPE: Push MPLS labels and transmit over IPv4 MPLS core via IPv4 ARP!
        if !route.mpls_push_labels.is_empty() {
            if let Some(v4_nh) = route.next_hop_ip.to_ipv4_mapped() {
                let no_prop = mpls_no_propagate_ttl(dev);
                let mpls_labels =
                    make_mpls_stack(&route.mpls_push_labels, pkt.hop_limit, no_prop);
                decisions.push(format!(
                    "MPLS Push labels {:?} for IPv6 {} -> {} via {} ({}) (TTL={})",
                    route.mpls_push_labels,
                    pkt.src_ip,
                    pkt.dst_ip,
                    route.egress_if,
                    v4_nh,
                    mpls_labels.first().map(|l| l.ttl).unwrap_or(64)
                ));
                let meta = FrameMetaV4 {
                    l3_data_bytes: data_bytes,
                    icmp_embedded_v6: icmp_embedded,
                    tcp_flags,
                    df,
                    dscp,
                    icmp_code,
                    ..FrameMetaV4::default()
                };
                self.forward_mpls_frame_v6(
                    topo,
                    dev,
                    &route.egress_if,
                    v4_nh,
                    mpls_labels,
                    pkt,
                    meta,
                    decisions,
                    outputs,
                );
                return true;
            }
        }

        if is_svi_if(&route.egress_if) {
            let vid = route.egress_vlan.unwrap_or(1);
            let svi_mac = dev
                .interfaces
                .get(&route.egress_if)
                .map(|i| i.mac)
                .unwrap_or(MacAddr::ZERO);
            if let Some(dst_mac) =
                lookup_ndp_for_egress(dev, &route.egress_if, vrf, route.next_hop_ip)
            {
                let mut base = EthernetFrame::new(
                    self.alloc_frame_id(),
                    svi_mac,
                    dst_mac,
                    None,
                    ETHERTYPE_IPV6,
                    L2Payload::Ipv6(pkt),
                );
                base.l3_data_bytes = data_bytes;
                base.icmp_embedded_v6 = icmp_embedded;
                if let Some(tf) = tcp_flags {
                    base.tcp_flags = Some(tf);
                }
                base.df = df;
                base.dscp = dscp;
                base.icmp_code = icmp_code;
                self.svi_switch_egress(topo, dev.id, vid, base, decisions, outputs);
            } else {
                let ns_base = self.build_ndp_ns_frame(
                    svi_mac,
                    None,
                    route.src_ip,
                    route.next_hop_ip,
                );
                self.svi_switch_egress_with_pending_v6(
                    topo,
                    dev.id,
                    &route.egress_if,
                    vid,
                    ns_base,
                    route.next_hop_ip,
                    pkt,
                    data_bytes,
                    icmp_embedded,
                    tcp_flags,
                    df,
                    dscp,
                    icmp_code,
                    decisions,
                    outputs,
                );
            }
            return true;
        }
        let phys = physical_if_name(&route.egress_if).to_string();
        let Some(iface) = dev.interfaces.get(&phys) else {
            return false;
        };
        if phys.starts_with("st0.") {
            let meta = FrameMetaV4 {
                l3_data_bytes: data_bytes,
                icmp_embedded_v6: icmp_embedded,
                tcp_flags,
                df,
                dscp,
                icmp_code,
                ..FrameMetaV4::default()
            };
            decisions.push(format!("Route IPv6 via {} (IPsec tunnel)", route.egress_if));
            return self
                .encapsulate_and_route_st0_frame(
                    topo,
                    dev.id,
                    &phys,
                    L2Payload::Ipv6(pkt),
                    meta,
                    decisions,
                    outputs,
                )
                .is_ok();
        }
        if let Some(dst_mac) = lookup_ndp_for_egress(dev, &route.egress_if, vrf, route.next_hop_ip)
        {
            let mut frame = EthernetFrame::new(
                self.alloc_frame_id(),
                iface.mac,
                dst_mac,
                route.egress_vlan.map(|vid| Dot1QTag { vid, pcp: 0 }),
                ETHERTYPE_IPV6,
                L2Payload::Ipv6(pkt),
            );
            frame.l3_data_bytes = data_bytes;
            frame.icmp_embedded_v6 = icmp_embedded;
            if let Some(tf) = tcp_flags {
                frame.tcp_flags = Some(tf);
            }
            frame.df = df;
            frame.dscp = dscp;
            frame.icmp_code = icmp_code;
            outputs.push((phys, frame));
        } else {
            decisions.push(format!(
                "IPv6 NDP miss for {} on {} -> queuing packet & sending NDP NS",
                route.next_hop_ip, route.egress_if
            ));
            self.pending_ndp
                .entry((dev.id, route.egress_if.clone(), route.next_hop_ip))
                .or_default()
                .push(PendingIpv6Packet {
                    egress_if: phys.clone(),
                    egress_vlan: route.egress_vlan,
                    ip_packet: pkt,
                    l3_data_bytes: data_bytes,
                    icmp_embedded,
                    tcp_flags,
                    df,
                    dscp,
                    icmp_code,
                });
            let ns_frame = self.build_ndp_ns_frame(
                iface.mac,
                route.egress_vlan.map(|vid| Dot1QTag { vid, pcp: 0 }),
                route.src_ip,
                route.next_hop_ip,
            );
            outputs.push((phys, ns_frame));
        }
        true
    }

    #[allow(clippy::too_many_arguments)]
    fn evaluate_zone_screen(
        &mut self,
        topo: &mut Topology,
        dev: &Device,
        logical_if: &str,
        ingress_vrf: Option<&str>,
        data_bytes: Option<u16>,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        ip_proto: u8,
        payload: &L3Payload,
        tcp_flags: Option<TcpFlags>,
        decisions: &mut Vec<String>,
        dropped_reason: &mut Option<String>,
    ) -> bool {
        let Some(zone) = dev.security.zone_for_interface(logical_if) else {
            return true;
        };
        let Some(screen_name) = &zone.screen else {
            return true;
        };
        let Some(screen) = dev.security.screens.get(screen_name) else {
            return true;
        };
        let zone_name = zone.name.as_str();

        // Automatic wall-clock per-second flood counter decay
        let now = Instant::now();
        let win_key = (dev.id, zone_name.to_string());
        let expired = self
            .screen_window_start
            .get(&win_key)
            .is_some_and(|t| now.duration_since(*t).as_secs_f32() >= 1.0);
        if expired {
            self.screen_window_start.insert(win_key.clone(), now);
            self.screen_window_elapsed.insert(win_key, 0.0);
            if let Some(mdev) = topo.devices.get_mut(&dev.id) {
                mdev.security.screen_icmp_hits.remove(zone_name);
                mdev.security.screen_udp_hits.remove(zone_name);
                mdev.security.screen_syn_hits.remove(zone_name);
            }
        } else {
            self.screen_window_start.entry(win_key).or_insert(now);
        }

        let is_esp = ip_proto == 50;
        let (proto, _, _) = if is_esp {
            (50u8, 0u16, 0u16)
        } else {
            match src_ip {
                IpAddr::V4(_) => extract_l3_ports(payload),
                IpAddr::V6(_) => extract_l3_ports_v6(payload),
            }
        };

        let mut triggered: Option<&'static str> = None;

        // ECMP-aware ip spoofing check: allow if ANY best-match / ECMP reverse path matches logical_if;
        // reject unreachable/discard/reject source IPs as well as reverse-path mismatches!
        if screen.ip_spoofing {
            let skip_dhcp_unspec = !is_esp
                && matches!(payload, L3Payload::Dhcp(_))
                && matches!(src_ip, IpAddr::V4(v4) if v4.is_unspecified());
            if !skip_dhcp_unspec {
                let spoofed = match src_ip {
                    IpAddr::V4(v4) => {
                        if v4.is_unspecified()
                            || v4.is_broadcast()
                            || v4.is_multicast()
                            || v4.octets()[0] == 127
                            || dev.l3_ips_in_vrf(ingress_vrf).iter().any(|(_, c)| c.addr == v4)
                        {
                            true
                        } else {
                            let valid_ifs = resolve_all_best_egress_ifs_v4(dev, ingress_vrf, v4);
                            valid_ifs.is_empty()
                                || !valid_ifs.iter().any(|eif| zone_if_matches(eif, logical_if))
                        }
                    }
                    IpAddr::V6(v6) => {
                        if v6.is_unspecified()
                            || v6.is_multicast()
                            || v6.is_loopback()
                            || dev
                                .l3_ipv6s_in_vrf(ingress_vrf)
                                .iter()
                                .any(|(_, c)| c.addr == v6)
                        {
                            true
                        } else {
                            let valid_ifs = resolve_all_best_egress_ifs_v6(dev, ingress_vrf, v6);
                            valid_ifs.is_empty()
                                || !valid_ifs.iter().any(|eif| zone_if_matches(eif, logical_if))
                        }
                    }
                };
                if spoofed {
                    triggered = Some("ip spoofing");
                }
            }
        }

        if triggered.is_none()
            && !is_esp
            && screen.icmp_ping_death
            && matches!(payload, L3Payload::Icmp(_))
        {
            if let Some(sz) = data_bytes {
                let hdr_len: u32 = match src_ip {
                    IpAddr::V4(_) => 28,
                    IpAddr::V6(_) => 48,
                };
                if hdr_len + u32::from(sz) > 65535 {
                    triggered = Some("icmp ping-death");
                }
            }
        }

        if triggered.is_none()
            && !is_esp
            && screen.icmp_large
            && matches!(payload, L3Payload::Icmp(_))
            && data_bytes.is_some_and(|sz| sz > 1024)
        {
            triggered = Some("icmp large");
        }

        if triggered.is_none() && !is_esp && matches!(payload, L3Payload::Icmp(_)) {
            if let Some(thresh) = screen.icmp_flood_threshold {
                if let Some(mdev) = topo.devices.get_mut(&dev.id) {
                    let cnt = mdev
                        .security
                        .screen_icmp_hits
                        .entry(zone_name.to_string())
                        .or_insert(0);
                    *cnt += 1;
                    if *cnt > thresh {
                        triggered = Some("icmp flood");
                    }
                }
            }
        }

        if triggered.is_none() && proto == 17 {
            if let Some(thresh) = screen.udp_flood_threshold {
                if let Some(mdev) = topo.devices.get_mut(&dev.id) {
                    let cnt = mdev
                        .security
                        .screen_udp_hits
                        .entry(zone_name.to_string())
                        .or_insert(0);
                    *cnt += 1;
                    if *cnt > thresh {
                        triggered = Some("udp flood");
                    }
                }
            }
        }

        if triggered.is_none() && proto == 6 && is_inbound_request(payload) {
            if let Some(thresh) = screen.tcp_syn_flood_threshold {
                if let Some(mdev) = topo.devices.get_mut(&dev.id) {
                    let cnt = mdev
                        .security
                        .screen_syn_hits
                        .entry(zone_name.to_string())
                        .or_insert(0);
                    *cnt += 1;
                    if *cnt > thresh {
                        triggered = Some("tcp syn-flood");
                    }
                }
            }
        }

        if triggered.is_none() && screen.tcp_land && proto == 6 && src_ip == dst_ip {
            triggered = Some("tcp land");
        }

        // Additional TCP flag anomaly screen options
        if triggered.is_none() && proto == 6 {
            if let Some(tf) = tcp_flags {
                let has_opt = |needle: &str| {
                    screen
                        .options
                        .iter()
                        .any(|o| o.eq_ignore_ascii_case(needle))
                };
                if tf.syn && tf.fin && has_opt("tcp syn-fin") {
                    triggered = Some("tcp syn-fin");
                } else if tf.fin && !tf.ack && has_opt("tcp fin-no-ack") {
                    triggered = Some("tcp fin-no-ack");
                } else if !tf.syn
                    && !tf.ack
                    && !tf.fin
                    && !tf.rst
                    && !tf.psh
                    && !tf.urg
                    && has_opt("tcp tcp-no-flag")
                {
                    triggered = Some("tcp tcp-no-flag");
                }
            }
        }

        let Some(opt_name) = triggered else {
            return true;
        };

        if let Some(mdev) = topo.devices.get_mut(&dev.id) {
            let stats = mdev
                .security
                .screen_stats
                .entry(zone_name.to_string())
                .or_default();
            stats.alarms_total += 1;
            *stats.by_option.entry(opt_name.to_string()).or_insert(0) += 1;
            if !screen.alarm_without_drop {
                stats.dropped_total += 1;
            }
            let act_label = if screen.alarm_without_drop {
                "alarm-without-drop"
            } else {
                "drop"
            };
            let alarm_msg = format!(
                "RT_SCREEN: zone={zone_name} screen={} option='{opt_name}' {src_ip} -> {dst_ip} action={act_label}",
                screen.name
            );
            mdev.security.alarms.push(alarm_msg.clone());
            mdev.security.security_logs.push(alarm_msg);
        }

        if screen.alarm_without_drop {
            decisions.push(format!(
                "Screen '{}' alarm-without-drop triggered for '{opt_name}' on {zone_name} ({src_ip} -> {dst_ip})",
                screen.name
            ));
            true
        } else {
            let msg = format!(
                "Security screen '{}' dropped packet on zone '{zone_name}' ({opt_name}: {src_ip} -> {dst_ip})",
                screen.name
            );
            decisions.push(msg.clone());
            *dropped_reason = Some(msg);
            false
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn format_flow_log(
    event: &str,
    policy_name: &str,
    from_zone: &str,
    to_zone: &str,
    proto: u8,
    src_ip: IpAddr,
    src_port: u16,
    dst_ip: IpAddr,
    dst_port: u16,
) -> String {
    let pname = protocol_label(proto);
    format!(
        "{event}: policy={policy_name} {from_zone}->{to_zone} {pname} {src_ip}/{src_port} -> {dst_ip}/{dst_port}"
    )
}

fn extract_l3_ports_v6(payload: &L3Payload) -> (u8, u16, u16) {
    match payload {
        L3Payload::Icmp(IcmpPacket::EchoRequest { id, .. })
        | L3Payload::Icmp(IcmpPacket::EchoReply { id, .. }) => (58, *id, 0),
        L3Payload::Icmp(_) => (58, 0, 0),
        other => extract_l3_ports(other),
    }
}

fn is_inbound_request(payload: &L3Payload) -> bool {
    match payload {
        L3Payload::Icmp(IcmpPacket::EchoRequest { .. }) => true,
        L3Payload::Icmp(_) => false,
        L3Payload::HttpProbe { is_reply, .. } => !is_reply,
        L3Payload::Dns(d) => matches!(d.op, DnsOp::Query | DnsOp::Register),
        L3Payload::ServiceProbe { is_reply, .. } => !is_reply,
        L3Payload::Dhcp(_) | L3Payload::Ndp { .. } => false,
        L3Payload::Capwap { op, .. } => op == "Join-Request",
    }
}

fn extract_l3_ports(payload: &L3Payload) -> (u8, u16, u16) {
    match payload {
        L3Payload::Icmp(IcmpPacket::EchoRequest { id, .. })
        | L3Payload::Icmp(IcmpPacket::EchoReply { id, .. }) => (1, *id, 0),
        L3Payload::Icmp(_) => (1, 0, 0),
        L3Payload::Ndp { .. } => (58, 0, 0),
        L3Payload::HttpProbe {
            src_port, dst_port, ..
        } => (6, *src_port, *dst_port),
        L3Payload::Dns(d) => match d.op {
            DnsOp::Query | DnsOp::Register => (17, 5353, 53),
            DnsOp::Response => (17, 53, 5353),
        },
        L3Payload::Dhcp(_) => (17, 68, 67),
        L3Payload::Capwap { .. } => (17, 5246, 5246),
        L3Payload::ServiceProbe {
            proto,
            src_port,
            dst_port,
            ..
        } => (if proto.is_udp() { 17 } else { 6 }, *src_port, *dst_port),
    }
}

fn rewrite_l3_ports(
    payload: &mut L3Payload,
    new_src_port: Option<u16>,
    new_dst_port: Option<u16>,
) {
    match payload {
        L3Payload::HttpProbe {
            src_port, dst_port, ..
        }
        | L3Payload::ServiceProbe {
            src_port, dst_port, ..
        } => {
            if let Some(sp) = new_src_port {
                *src_port = sp;
            }
            if let Some(dp) = new_dst_port {
                *dst_port = dp;
            }
        }
        _ => {}
    }
}

fn host_inbound_service_for_payload(payload: &L3Payload) -> Option<&'static str> {
    match payload {
        L3Payload::Icmp(IcmpPacket::EchoRequest { .. }) => Some("ping"),
        L3Payload::Icmp(_) => None,
        L3Payload::HttpProbe {
            is_reply: false,
            dst_port,
            ..
        } => Some(if *dst_port == 443 { "https" } else { "http" }),
        L3Payload::Dns(d) if matches!(d.op, DnsOp::Query | DnsOp::Register) => Some("dns"),
        L3Payload::Dhcp(d) if matches!(d.op, DhcpOp::Discover | DhcpOp::Request) => Some("dhcp"),
        L3Payload::ServiceProbe {
            proto,
            is_reply: false,
            dst_port,
            ..
        } => match proto {
            ServiceProto::Ssh => Some("ssh"),
            ServiceProto::Telnet => Some("telnet"),
            ServiceProto::Ftp => Some("ftp"),
            ServiceProto::Tftp => Some("tftp"),
            ServiceProto::Snmp => Some("snmp"),
            ServiceProto::Smtp => Some("smtp"),
            ServiceProto::Tcp if *dst_port == 80 => Some("http"),
            ServiceProto::Tcp if *dst_port == 443 => Some("https"),
            _ => Some("any-service"),
        },
        _ => None,
    }
}

fn classify_l3_for_firewall(payload: &L3Payload) -> (FirewallProto, Option<u16>, Option<u16>) {
    match payload {
        L3Payload::Icmp(_) | L3Payload::Ndp { .. } => (FirewallProto::Icmp, None, None),
        L3Payload::HttpProbe {
            src_port, dst_port, ..
        } => (FirewallProto::Tcp, Some(*src_port), Some(*dst_port)),
        L3Payload::Dns(_) => (FirewallProto::Udp, None, Some(53)),
        L3Payload::Dhcp(_) => (FirewallProto::Udp, None, Some(67)),
        L3Payload::Capwap { .. } => (FirewallProto::Udp, None, Some(5246)),
        L3Payload::ServiceProbe {
            proto,
            src_port,
            dst_port,
            ..
        } => {
            let fp = if proto.is_udp() {
                FirewallProto::Udp
            } else {
                FirewallProto::Tcp
            };
            (fp, Some(*src_port), Some(*dst_port))
        }
    }
}

fn classify_l3_for_firewall_proto(
    payload: &L3Payload,
) -> (FirewallMatchProto, Option<u16>, Option<u16>) {
    match classify_l3_for_firewall(payload) {
        (FirewallProto::Icmp, sp, dp) => (FirewallMatchProto::Icmp, sp, dp),
        (FirewallProto::Tcp, sp, dp) => (FirewallMatchProto::Tcp, sp, dp),
        (FirewallProto::Udp, sp, dp) => (FirewallMatchProto::Udp, sp, dp),
        (FirewallProto::Any, sp, dp) => (FirewallMatchProto::Any, sp, dp),
    }
}

fn classify_ipv4_for_firewall_proto(
    ip_proto: u8,
    payload: &L3Payload,
) -> (FirewallMatchProto, Option<u16>, Option<u16>) {
    match ip_proto {
        1 | 6 | 17 => classify_l3_for_firewall_proto(payload),
        other => (FirewallMatchProto::from_ip_proto(other), None, None),
    }
}

fn format_fw_match_proto(fp: FirewallMatchProto) -> String {
    match fp {
        FirewallMatchProto::Any => "any".into(),
        FirewallMatchProto::Icmp => "icmp".into(),
        FirewallMatchProto::Tcp => "tcp".into(),
        FirewallMatchProto::Udp => "udp".into(),
        FirewallMatchProto::Ospf => "ospf".into(),
        FirewallMatchProto::Bgp => "bgp".into(),
        FirewallMatchProto::Isis => "isis".into(),
        FirewallMatchProto::Gre => "gre".into(),
        FirewallMatchProto::Esp => "esp".into(),
        FirewallMatchProto::Ah => "ah".into(),
        FirewallMatchProto::Vrrp => "vrrp".into(),
        FirewallMatchProto::Pim => "pim".into(),
        FirewallMatchProto::Igmp => "igmp".into(),
        FirewallMatchProto::Rip => "rip".into(),
        FirewallMatchProto::Other(n) => n.to_string(),
    }
}

fn extract_ipv4_proto_ports(ip: &Ipv4Packet) -> (u8, u16, u16) {
    match ip.protocol {
        1 | 6 | 17 => extract_l3_ports(&ip.payload),
        other => (other, 0, 0),
    }
}

fn is_ipv4_inbound_request(ip: &Ipv4Packet) -> bool {
    if ip.protocol == 50 {
        return true;
    }
    is_inbound_request(&ip.payload)
}

fn host_inbound_service_for_ipv4(ip: &Ipv4Packet) -> Option<&'static str> {
    if ip.protocol == 50 {
        return None;
    }
    host_inbound_service_for_payload(&ip.payload)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LagLacpMode {
    Static,
    Active,
    Passive,
}

fn lag_lacp_mode(dev: &Device, lag_if: &str) -> LagLacpMode {
    if dev.junos.is_none() {
        return LagLacpMode::Static;
    }
    let active = crate::junos::effective_active_config(dev);
    let Some(lacp) = active
        .get_path(&[
            "interfaces".into(),
            lag_if.into(),
            "aggregated-ether-options".into(),
            "lacp".into(),
        ])
        .filter(|n| n.active)
    else {
        return LagLacpMode::Static;
    };
    if lacp.children.get("active").is_some_and(|n| n.active) {
        LagLacpMode::Active
    } else if lacp.children.get("passive").is_some_and(|n| n.active) {
        LagLacpMode::Passive
    } else {
        LagLacpMode::Static
    }
}

fn lag_member_force_up(dev: &Device, lag_if: &str, phys_if: &str) -> bool {
    if dev.junos.is_none() {
        return false;
    }
    let active = crate::junos::effective_active_config(dev);
    let Some(lacp_ifs) = active
        .get_path(&["protocols".into(), "lacp".into(), "interface".into()])
        .filter(|n| n.active)
    else {
        return false;
    };
    lacp_ifs.children.iter().any(|(k, node)| {
        node.active
            && node.children.get("force-up").is_some_and(|n| n.active)
            && (k == "all"
                || crate::protocols::security::normalize_protocol_if_name(k) == phys_if
                || crate::protocols::security::normalize_protocol_if_name(k) == lag_if)
    })
}

fn compute_lag_frame_hash(frame: &EthernetFrame, vlan_id: Option<u16>) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let mix = |acc: &mut u64, v: u64| {
        *acc ^= v;
        *acc = acc.wrapping_mul(0x0100_0000_01b3);
    };
    let mac_u64 = |m: MacAddr| -> u64 {
        u64::from_be_bytes([0, 0, m.0[0], m.0[1], m.0[2], m.0[3], m.0[4], m.0[5]])
    };
    mix(&mut h, mac_u64(frame.src_mac));
    mix(&mut h, mac_u64(frame.dst_mac));
    let vid = vlan_id
        .or_else(|| frame.vlan_tag.map(|t| t.vid))
        .unwrap_or(0);
    mix(&mut h, u64::from(vid));
    mix(&mut h, u64::from(frame.ethertype));
    for lbl in &frame.mpls_labels {
        mix(&mut h, u64::from(lbl.label));
    }
    if let Some(esp) = &frame.esp {
        mix(&mut h, u64::from(esp.spi));
    }
    match &frame.payload {
        L2Payload::Ipv4(ip) => {
            mix(&mut h, u64::from(u32::from(ip.src_ip)));
            mix(&mut h, u64::from(u32::from(ip.dst_ip)));
            let (proto, sp, dp) = extract_ipv4_proto_ports(ip);
            mix(&mut h, u64::from(proto));
            mix(&mut h, u64::from(sp));
            mix(&mut h, u64::from(dp));
        }
        L2Payload::Ipv6(ip6) => {
            let s = u128::from(ip6.src_ip);
            let d = u128::from(ip6.dst_ip);
            mix(&mut h, (s >> 64) as u64);
            mix(&mut h, s as u64);
            mix(&mut h, (d >> 64) as u64);
            mix(&mut h, d as u64);
            let (proto, sp, dp) = extract_l3_ports_v6(&ip6.payload);
            mix(&mut h, u64::from(proto));
            mix(&mut h, u64::from(sp));
            mix(&mut h, u64::from(dp));
        }
        L2Payload::Arp(arp) => {
            mix(&mut h, u64::from(u32::from(arp.sender_ip)));
            mix(&mut h, u64::from(u32::from(arp.target_ip)));
        }
        _ => {}
    }
    // Murmur3 64-bit finalizer for uniform bit avalanche across small member counts (e.g. % 2)
    h ^= h >> 33;
    h = h.wrapping_mul(0xff51_afd7_ed55_8ccd);
    h ^= h >> 33;
    h = h.wrapping_mul(0xc4ce_b9fe_1a85_ec53);
    h ^= h >> 33;
    h
}

/// Deterministically selects an eligible physical member of LAG bundle `lag_if` using an
/// L2/L3/L4 flow hash across all UP, non-STP-blocked, LACP-active physical member interfaces.
fn select_lag_member(
    topo: &Topology,
    dev: &Device,
    lag_if: &str,
    frame: &EthernetFrame,
    vlan_id: Option<u16>,
) -> Option<String> {
    if dev.interfaces.get(lag_if).is_some_and(|i| !i.is_up()) {
        return None;
    }
    if is_stp_blocking_for_vlan(dev, lag_if, vlan_id) {
        return None;
    }
    let local_mode = lag_lacp_mode(dev, lag_if);
    let mut wired_eligible: Vec<String> = Vec::new();
    let mut static_fallback: Vec<String> = Vec::new();

    for (phys_if, ae) in &dev.lag_members {
        if ae.as_str() != lag_if {
            continue;
        }
        if !dev.interfaces.get(phys_if).is_some_and(|i| i.is_up()) {
            continue;
        }
        if is_stp_blocking_for_vlan(dev, phys_if, vlan_id) {
            continue;
        }
        let link_peer = topo
            .peer_of(dev.id, phys_if)
            .filter(|(lid, _, _)| topo.links.get(lid).is_some_and(|l| l.up));
        match local_mode {
            LagLacpMode::Static => {
                if link_peer.is_some() {
                    wired_eligible.push(phys_if.clone());
                } else {
                    static_fallback.push(phys_if.clone());
                }
            }
            LagLacpMode::Active | LagLacpMode::Passive => {
                if lag_member_force_up(dev, lag_if, phys_if) {
                    if link_peer.is_some() {
                        wired_eligible.push(phys_if.clone());
                    }
                    continue;
                }
                let Some((_, peer_id, peer_if)) = link_peer else {
                    continue;
                };
                let Some(peer_dev) = topo.devices.get(&peer_id) else {
                    continue;
                };
                let peer_phys_up = peer_dev.interfaces.get(&peer_if).is_some_and(|i| i.is_up());
                let peer_ae = peer_dev.lag_members.get(&peer_if);
                let peer_ae_admin_up = peer_ae
                    .and_then(|pae| peer_dev.interfaces.get(pae))
                    .is_some_and(|a| a.admin_up);
                let peer_mode = peer_ae
                    .map(|pae| lag_lacp_mode(peer_dev, pae))
                    .unwrap_or(LagLacpMode::Static);
                if !peer_phys_up || !peer_ae_admin_up {
                    continue;
                }
                let negotiated = match local_mode {
                    LagLacpMode::Active => {
                        matches!(peer_mode, LagLacpMode::Active | LagLacpMode::Passive)
                    }
                    LagLacpMode::Passive => peer_mode == LagLacpMode::Active,
                    LagLacpMode::Static => true,
                };
                if negotiated {
                    wired_eligible.push(phys_if.clone());
                }
            }
        }
    }

    let pool = if !wired_eligible.is_empty() {
        &wired_eligible
    } else if local_mode == LagLacpMode::Static && !static_fallback.is_empty() {
        &static_fallback
    } else {
        return None;
    };
    let h = compute_lag_frame_hash(frame, vlan_id);
    Some(pool[(h as usize) % pool.len()].clone())
}

fn evaluate_service_port(dev: &Device, proto: ServiceProto, port: u16) -> (bool, String) {
    match proto {
        ServiceProto::Ssh => {
            if dev.kind.is_junos() && port == 22 {
                match crate::host::junos_service_enabled(dev, proto) {
                    Ok(()) => (true, format!("SSH server ready on {}", dev.name)),
                    Err(msg) => (false, msg),
                }
            } else {
                (false, format!("SSH port {port} closed on {}", dev.name))
            }
        }
        ServiceProto::Telnet => {
            if dev.kind.is_junos() && port == 23 {
                match crate::host::junos_service_enabled(dev, proto) {
                    Ok(()) => (true, format!("Telnet ready on {}", dev.name)),
                    Err(msg) => (false, msg),
                }
            } else {
                (false, format!("Telnet port {port} closed on {}", dev.name))
            }
        }
        ServiceProto::Snmp => {
            if dev.kind.is_junos() || dev.kind.is_ac() || dev.host.is_some() {
                (true, format!("SNMP agent responded on {}", dev.name))
            } else {
                (false, "SNMP agent unavailable".into())
            }
        }
        ServiceProto::Smtp => {
            if dev.host.as_ref().is_some_and(|h| h.services.mail_enabled) {
                (true, "220 Mail Server Ready".into())
            } else {
                (false, "SMTP port 25 closed".into())
            }
        }
        ServiceProto::Pop3 => {
            if dev.host.as_ref().is_some_and(|h| h.services.mail_enabled) {
                (true, "+OK POP3 Server Ready".into())
            } else {
                (false, "POP3 port 110 closed".into())
            }
        }
        ServiceProto::Ftp => {
            if dev.host.as_ref().is_some_and(|h| h.services.ftp_enabled) {
                (true, "220 FTP Server Ready".into())
            } else {
                (false, "FTP port 21 closed".into())
            }
        }
        ServiceProto::Tftp => {
            if dev.host.as_ref().is_some_and(|h| h.services.tftp_enabled) {
                (true, "TFTP Ready".into())
            } else {
                (false, "TFTP port 69 closed".into())
            }
        }
        ServiceProto::Tcp | ServiceProto::Udp => {
            (true, format!("{} port {port} ACK from {}", proto.label(), dev.name))
        }
    }
}

fn compute_flow_hash_v6(pkt: &Ipv6Packet) -> u64 {
    let (proto, sp, dp) = extract_l3_ports_v6(&pkt.payload);
    let mut h: u64 = 0x517cc1b727220a95;
    let mix = |acc: &mut u64, v: u64| {
        *acc ^= v.wrapping_mul(0x9e3779b97f4a7c15);
        *acc = acc.rotate_left(27).wrapping_mul(0xbf58476d1ce4e5b9);
    };
    let s_u128 = u128::from(pkt.src_ip);
    let d_u128 = u128::from(pkt.dst_ip);
    mix(&mut h, (s_u128 >> 64) as u64);
    mix(&mut h, s_u128 as u64);
    mix(&mut h, (d_u128 >> 64) as u64);
    mix(&mut h, d_u128 as u64);
    mix(&mut h, u64::from(proto));
    mix(&mut h, (u64::from(sp) << 16) | u64::from(dp));
    h ^ (h >> 31)
}

fn resolve_direct_only_v6(
    dev: &Device,
    vrf: Option<&str>,
    target_ip: Ipv6Addr,
) -> Option<RouteMatchV6> {
    let mut best: Option<(u8, RouteMatchV6)> = None;
    for iface in dev.interfaces.values() {
        if !iface.is_up() || iface.routing_instance.as_deref() != vrf {
            continue;
        }
        for cidr in &iface.ipv6 {
            if cidr.contains(target_ip)
                && best.as_ref().is_none_or(|(p, _)| cidr.prefix_len > *p)
            {
                best = Some((
                    cidr.prefix_len,
                    RouteMatchV6 {
                        egress_if: iface.name.clone(),
                        next_hop_ip: target_ip,
                        egress_vlan: iface_egress_vlan(dev, iface),
                        src_ip: cidr.addr,
                        mpls_push_labels: Vec::new(),
                    },
                ));
            }
        }
    }
    best.map(|(_, rm)| rm)
}

fn resolve_route_v6_in_vrf(
    dev: &Device,
    vrf: Option<&str>,
    dst_ip: Ipv6Addr,
) -> Option<RouteResolutionV6> {
    resolve_route_v6_with_hash(dev, vrf, dst_ip, 0)
}

fn resolve_route_v6_with_hash(
    dev: &Device,
    vrf: Option<&str>,
    dst_ip: Ipv6Addr,
    flow_hash: u64,
) -> Option<RouteResolutionV6> {
    let init_tables = vec![vrf.map(str::to_string)];
    resolve_route_v6_with_hash_inner(dev, vrf, dst_ip, flow_hash, 0, 0, &init_tables, &[])
}

fn resolve_route_v6_in_vrf_inner(
    dev: &Device,
    vrf: Option<&str>,
    dst_ip: Ipv6Addr,
    resolve_depth: u8,
    next_table_hops: u8,
    visited_tables: &[Option<String>],
    visited_static_prefixes: &[(Option<String>, Ipv6Cidr)],
) -> Option<RouteResolutionV6> {
    resolve_route_v6_with_hash_inner(
        dev,
        vrf,
        dst_ip,
        0,
        resolve_depth,
        next_table_hops,
        visited_tables,
        visited_static_prefixes,
    )
}

#[allow(clippy::too_many_arguments)]
fn resolve_route_v6_with_hash_inner(
    dev: &Device,
    vrf: Option<&str>,
    dst_ip: Ipv6Addr,
    flow_hash: u64,
    resolve_depth: u8,
    next_table_hops: u8,
    visited_tables: &[Option<String>],
    visited_static_prefixes: &[(Option<String>, Ipv6Cidr)],
) -> Option<RouteResolutionV6> {
    if resolve_depth > 8 || next_table_hops > 4 {
        return None;
    }
    let mut best: Option<(u8, u32, u32, RouteResolutionV6)> = None;
    let mut best_dyn_ecmp: Option<(u8, u32, u32, RoutingProtocol, Vec<RouteMatchV6>)> = None;
    let is_better = |cur: &Option<(u8, u32, u32, RouteResolutionV6)>,
                     plen: u8,
                     pref: u32,
                     metric: u32|
     -> bool {
        cur.as_ref().is_none_or(|(p, pr, m, _)| {
            plen > *p || (plen == *p && (pref < *pr || (pref == *pr && metric < *m)))
        })
    };

    for iface in dev.interfaces.values() {
        if !iface.is_up() || iface.routing_instance.as_deref() != vrf {
            continue;
        }
        for cidr in &iface.ipv6 {
            if cidr.contains(dst_ip) && is_better(&best, cidr.prefix_len, 0, 0) {
                best = Some((
                    cidr.prefix_len,
                    0,
                    0,
                    RouteResolutionV6::Forward(RouteMatchV6 {
                        egress_if: iface.name.clone(),
                        next_hop_ip: dst_ip,
                        egress_vlan: iface_egress_vlan(dev, iface),
                        src_ip: cidr.addr,
                        mpls_push_labels: Vec::new(),
                    }),
                ));
            }
        }
    }

    let is_fwd_ri = vrf.is_some_and(|v| is_forwarding_instance(dev, v));
    let vrf_statics = vrf.map(|v| vrf_static_routes_v6(dev, v)).unwrap_or_default();
    let static_slice: &[StaticRouteV6] = if vrf.is_some() {
        &vrf_statics
    } else {
        &dev.static_routes_v6
    };

    for r in static_slice {
        if !r.prefix.contains(dst_ip) {
            continue;
        }
        if visited_static_prefixes
            .iter()
            .any(|(vv, p)| vv.as_deref() == vrf && *p == r.prefix)
        {
            continue;
        }
        let cand = match &r.next_hop {
            RouteNextHopV6::Ip(nh_ip) => {
                let mut found = None;
                for iface in dev.interfaces.values() {
                    if !iface.is_up() {
                        continue;
                    }
                    let vrf_ok = iface.routing_instance.as_deref() == vrf
                        || (is_fwd_ri && iface.routing_instance.is_none());
                    if !vrf_ok {
                        continue;
                    }
                    if let Some(cidr) = iface.ipv6.iter().find(|c| c.contains(*nh_ip)) {
                        found = Some(RouteMatchV6 {
                            egress_if: iface.name.clone(),
                            next_hop_ip: *nh_ip,
                            egress_vlan: iface_egress_vlan(dev, iface),
                            src_ip: cidr.addr,
                            mpls_push_labels: Vec::new(),
                        });
                        break;
                    }
                }
                if let Some(m) = found {
                    RouteResolutionV6::Forward(m)
                } else if r.resolve && resolve_depth < 8 {
                    let mut next_vis = visited_static_prefixes.to_vec();
                    next_vis.push((vrf.map(str::to_string), r.prefix));
                    match resolve_route_v6_with_hash_inner(
                        dev,
                        vrf,
                        *nh_ip,
                        flow_hash,
                        resolve_depth + 1,
                        next_table_hops,
                        visited_tables,
                        &next_vis,
                    ) {
                        Some(RouteResolutionV6::Forward(m)) => RouteResolutionV6::Forward(m),
                        _ => continue,
                    }
                } else {
                    continue;
                }
            }
            RouteNextHopV6::Discard => RouteResolutionV6::Discard,
            RouteNextHopV6::Reject => RouteResolutionV6::Reject,
            RouteNextHopV6::NextTable(tbl) => {
                let Some(target_vrf) = parse_next_table_v6(dev, tbl) else {
                    continue;
                };
                if next_table_hops >= 4
                    || visited_tables
                        .iter()
                        .any(|vt| vt.as_deref() == target_vrf)
                {
                    RouteResolutionV6::Discard
                } else {
                    let mut next_tables = visited_tables.to_vec();
                    next_tables.push(target_vrf.map(str::to_string));
                    match resolve_route_v6_with_hash_inner(
                        dev,
                        target_vrf,
                        dst_ip,
                        flow_hash,
                        resolve_depth,
                        next_table_hops + 1,
                        &next_tables,
                        visited_static_prefixes,
                    ) {
                        Some(res) => res,
                        None => RouteResolutionV6::Reject,
                    }
                }
            }
        };
        if is_better(&best, r.prefix.prefix_len, r.preference, 0) {
            best = Some((r.prefix.prefix_len, r.preference, 0, cand));
            best_dyn_ecmp = None;
        }
    }

    let find_iface_for_v6_hop = |eff_vrf: Option<&str>,
                                 eif: &str,
                                 nh_ip: Ipv6Addr,
                                 is_mpls_route: bool|
     -> Option<&crate::model::Interface> {
        if !eif.is_empty() {
            let norm = eif.strip_suffix(".0").unwrap_or(eif);
            if let Some(iface) = dev
                .interfaces
                .get(eif)
                .or_else(|| dev.interfaces.get(norm))
                .or_else(|| dev.interfaces.get(&format!("{eif}.0")))
                .filter(|i| {
                    i.is_up() && (i.routing_instance.as_deref() == eff_vrf || is_mpls_route)
                })
            {
                return Some(iface);
            }
        }
        if is_mpls_route {
            if let Some(v4_nh) = nh_ip.to_ipv4_mapped() {
                if let Some(rm4) = resolve_direct_only(dev, None, v4_nh) {
                    if let Some(iface) = dev.interfaces.get(&rm4.egress_if).filter(|i| i.is_up()) {
                        return Some(iface);
                    }
                }
            }
        }
        dev.interfaces.values().find(|iface| {
            iface.is_up()
                && (iface.routing_instance.as_deref() == eff_vrf || is_mpls_route)
                && (iface.ipv6.iter().any(|c| c.contains(nh_ip))
                    || (is_mpls_route
                        && nh_ip
                            .to_ipv4_mapped()
                            .is_some_and(|v4| iface.ipv4.iter().any(|c| c.contains(v4)))))
        })
    };

    let pick_v6_src = |iface: &crate::model::Interface,
                       vrf_scope: Option<&str>,
                       is_mpls_route: bool|
     -> Ipv6Addr {
        if !is_mpls_route {
            if let Some(c) = iface
                .ipv6
                .iter()
                .find(|c| !c.addr.is_unicast_link_local())
                .or_else(|| iface.ipv6.first())
            {
                return c.addr;
            }
        }
        let vrf_ips = dev.l3_ipv6s_in_vrf(vrf_scope);
        vrf_ips
            .iter()
            .find(|(_, c)| !c.addr.is_unicast_link_local())
            .or_else(|| vrf_ips.first())
            .map(|(_, c)| c.addr)
            .or_else(|| {
                let all_ips = dev.primary_l3_ipv6s();
                all_ips
                    .iter()
                    .find(|(_, c)| !c.addr.is_unicast_link_local())
                    .or_else(|| all_ips.first())
                    .map(|(_, c)| c.addr)
            })
            .unwrap_or(Ipv6Addr::UNSPECIFIED)
    };

    for dr in &dev.dynamic_routes_v6 {
        if dr.vrf.as_deref() != vrf || !dr.prefix.contains(dst_ip) {
            continue;
        }
        // Aggregate / Generate / leaked Static discard or reject next-hop
        if (matches!(
            dr.protocol,
            RoutingProtocol::Aggregate | RoutingProtocol::Generate
        ) || (dr.protocol == RoutingProtocol::Static && dr.next_hop_ip.is_unspecified()))
            && matches!(dr.egress_if.as_str(), "Discard" | "Reject")
        {
            if dr.egress_if == "Discard" {
                if is_better(&best, dr.prefix.prefix_len, dr.preference, dr.metric) {
                    best = Some((
                        dr.prefix.prefix_len,
                        dr.preference,
                        dr.metric,
                        RouteResolutionV6::Discard,
                    ));
                    best_dyn_ecmp = None;
                }
                continue;
            }
            if dr.egress_if == "Reject" {
                if is_better(&best, dr.prefix.prefix_len, dr.preference, dr.metric) {
                    best = Some((
                        dr.prefix.prefix_len,
                        dr.preference,
                        dr.metric,
                        RouteResolutionV6::Reject,
                    ));
                    best_dyn_ecmp = None;
                }
                continue;
            }
        }
        let leaked_origin = dev
            .leaked_route_origins
            .get(&(
                dr.vrf.clone(),
                dr.prefix.to_string(),
                dr.protocol,
                dr.egress_if.clone(),
            ))
            .or_else(|| {
                if dr.protocol == RoutingProtocol::Generate {
                    dev.generate_route_origins.get(&(
                        dr.vrf.clone(),
                        dr.prefix.to_string(),
                        dr.egress_if.clone(),
                    ))
                } else {
                    None
                }
            });
        let eff_vrf = match leaked_origin {
            Some(orig) => orig.as_deref(),
            None => vrf,
        };
        let route_ecmp_allowed = route_allows_ecmp_v6(dev, dr);

        let mut raw_hops: Vec<(Ipv6Addr, &str)> = vec![(dr.next_hop_ip, dr.egress_if.as_str())];
        if route_ecmp_allowed && !dr.ecmp_next_hops.is_empty() {
            for (enh, eif) in &dr.ecmp_next_hops {
                raw_hops.push((*enh, eif.as_str()));
            }
        }

        let mut resolved_matches: Vec<RouteMatchV6> = Vec::new();
        for (nh_ip, eif) in raw_hops {
            if nh_ip.is_unspecified() && !eif.is_empty() {
                if let Some(iface) = dev
                    .interfaces
                    .get(eif)
                    .filter(|i| i.is_up() && i.routing_instance.as_deref() == eff_vrf)
                {
                    let rm = RouteMatchV6 {
                        egress_if: iface.name.clone(),
                        next_hop_ip: dst_ip,
                        egress_vlan: iface_egress_vlan(dev, iface),
                        src_ip: pick_v6_src(iface, vrf, false),
                        mpls_push_labels: Vec::new(),
                    };
                    if !resolved_matches.iter().any(|ex| {
                        ex.egress_if == rm.egress_if && ex.next_hop_ip == rm.next_hop_ip
                    }) {
                        resolved_matches.push(rm);
                    }
                }
                continue;
            }

            // 6PE fallback: if a global BGPv6 route has an IPv4-mapped next-hop without explicit
            // push labels, resolve it against `inet.3` LDP LSPs and push Label 2 (IPv6 Explicit Null),
            // strictly gated on `protocols mpls ipv6-tunneling`.
            let (eff_nh, eff_if, eff_labels): (Ipv6Addr, &str, Vec<u32>) = if dr
                .mpls_push_labels
                .is_empty()
                && vrf.is_none()
                && dr.protocol == RoutingProtocol::Bgp
                && crate::protocols::mpls_vrf::has_mpls_ipv6_tunneling(dev)
            {
                if let Some(v4_nh) = nh_ip.to_ipv4_mapped() {
                    if let Some(lsp) = dev
                        .dynamic_routes
                        .iter()
                        .filter(|r| {
                            (r.vrf.as_deref() == Some("inet.3")
                                || (r.vrf.is_none() && r.protocol == RoutingProtocol::Ldp))
                                && r.prefix.contains(v4_nh)
                        })
                        .max_by_key(|r| r.prefix.prefix_len)
                    {
                        let mut labels = lsp.mpls_push_labels.clone();
                        labels.push(2);
                        (
                            lsp.next_hop_ip.to_ipv6_mapped(),
                            lsp.egress_if.as_str(),
                            labels,
                        )
                    } else {
                        (nh_ip, eif, Vec::new())
                    }
                } else {
                    (nh_ip, eif, Vec::new())
                }
            } else {
                (nh_ip, eif, dr.mpls_push_labels.clone())
            };

            let is_mpls_route = !eff_labels.is_empty();
            if let Some(iface) = find_iface_for_v6_hop(eff_vrf, eff_if, eff_nh, is_mpls_route) {
                let rm = RouteMatchV6 {
                    egress_if: iface.name.clone(),
                    next_hop_ip: eff_nh,
                    egress_vlan: iface_egress_vlan(dev, iface),
                    src_ip: pick_v6_src(iface, vrf, is_mpls_route),
                    mpls_push_labels: eff_labels,
                };
                if !resolved_matches.iter().any(|ex| {
                    ex.egress_if == rm.egress_if
                        && ex.next_hop_ip == rm.next_hop_ip
                        && ex.mpls_push_labels == rm.mpls_push_labels
                }) {
                    resolved_matches.push(rm);
                }
            }
        }

        if resolved_matches.is_empty() {
            continue;
        }

        if is_better(&best, dr.prefix.prefix_len, dr.preference, dr.metric) {
            let pick = if route_ecmp_allowed {
                resolved_matches[(flow_hash as usize) % resolved_matches.len()].clone()
            } else {
                resolved_matches[0].clone()
            };
            best = Some((
                dr.prefix.prefix_len,
                dr.preference,
                dr.metric,
                RouteResolutionV6::Forward(pick),
            ));
            best_dyn_ecmp = Some((
                dr.prefix.prefix_len,
                dr.preference,
                dr.metric,
                dr.protocol,
                if route_ecmp_allowed {
                    resolved_matches
                } else {
                    vec![resolved_matches.into_iter().next().unwrap()]
                },
            ));
        } else if route_ecmp_allowed {
            if let Some((bp, bpr, bm, bproto, ref mut ecmp_vec)) = best_dyn_ecmp {
                let best_still_same = best
                    .as_ref()
                    .is_some_and(|(pl, pr, me, _)| *pl == bp && *pr == bpr && *me == bm);
                if best_still_same
                    && bp == dr.prefix.prefix_len
                    && bpr == dr.preference
                    && bm == dr.metric
                    && bproto == dr.protocol
                {
                    for rm in resolved_matches {
                        if !ecmp_vec.iter().any(|ex| {
                            ex.egress_if == rm.egress_if
                                && ex.next_hop_ip == rm.next_hop_ip
                                && ex.mpls_push_labels == rm.mpls_push_labels
                        }) {
                            ecmp_vec.push(rm);
                        }
                    }
                    let pick = ecmp_vec[(flow_hash as usize) % ecmp_vec.len()].clone();
                    best = Some((bp, bpr, bm, RouteResolutionV6::Forward(pick)));
                }
            }
        }
    }

    if let Some((_, _, _, res)) = best {
        return Some(res);
    }

    if vrf.is_none() {
        if let Some(gw) = dev.default_ipv6_gateway() {
            if gw != dst_ip {
                for iface in dev.interfaces.values() {
                    if !iface.is_up() || iface.routing_instance.is_some() {
                        continue;
                    }
                    for cidr in &iface.ipv6 {
                        if cidr.contains(gw)
                            || (gw.is_unicast_link_local() && !iface.ipv6.is_empty())
                        {
                            return Some(RouteResolutionV6::Forward(RouteMatchV6 {
                                egress_if: iface.name.clone(),
                                next_hop_ip: gw,
                                egress_vlan: None,
                                src_ip: iface
                                    .ipv6
                                    .iter()
                                    .find(|c| !c.addr.is_unicast_link_local())
                                    .or_else(|| iface.ipv6.first())
                                    .map(|c| c.addr)
                                    .unwrap_or(cidr.addr),
                                mpls_push_labels: Vec::new(),
                            }));
                        }
                    }
                }
            }
        }
    }
    None
}

fn select_pc_client_interface(dev: &Device) -> Option<(&'static str, MacAddr)> {
    if let Some(eth) = dev.interfaces.get("eth0").filter(|i| i.is_up()) {
        return Some(("eth0", eth.mac));
    }
    if let Some(wlan) = dev.interfaces.get("wlan0").filter(|i| i.is_up()) {
        return Some(("wlan0", wlan.mac));
    }
    None
}

fn is_roas_interface(dev: &Device, if_name: &str) -> bool {
    let has_vlan_tagging_cfg = dev.junos.is_some() && {
        let active = crate::junos::effective_active_config(dev);
        active
            .get_path(&["interfaces".into(), if_name.into(), "vlan-tagging".into()])
            .is_some_and(|n| n.active)
            || active
                .get_path(&[
                    "interfaces".into(),
                    if_name.into(),
                    "flexible-vlan-tagging".into(),
                ])
                .is_some_and(|n| n.active)
    };
    if has_vlan_tagging_cfg {
        return true;
    }
    let prefix = format!("{if_name}.");
    if dev
        .interfaces
        .values()
        .any(|i| i.is_logical && i.name.starts_with(&prefix))
    {
        return true;
    }
    dev.interfaces.get(if_name).is_some_and(|i| {
        matches!(i.port_mode, SwitchPortMode::Access { .. })
            && (!i.ipv4.is_empty() || !i.ipv6.is_empty())
    })
}

fn resolve_roas_tagged_interface(dev: &Device, base_in_if: &str, vid: u16) -> Option<String> {
    let prefix = format!("{base_in_if}.");
    // 1. Match explicit `vlan-id <V>` on logical sub-interfaces FIRST (e.g. `unit 10 vlan-id 20` matches VID=20, never VID=10)
    if let Some(sub) = dev.interfaces.values().find(|i| {
        i.is_logical
            && i.name.starts_with(&prefix)
            && matches!(i.port_mode, SwitchPortMode::Access { vlan_id } if vlan_id == vid)
    }) {
        return Some(sub.name.clone());
    }
    // 2. Match `unit 0 vlan-id <V>` configured directly on `base_in_if`
    if dev.interfaces.get(base_in_if).is_some_and(|i| {
        matches!(i.port_mode, SwitchPortMode::Access { vlan_id } if vlan_id == vid)
            && is_roas_interface(dev, base_in_if)
    }) {
        return Some(base_in_if.to_string());
    }
    // 3. Fallback to `<base>.<vid>` ONLY if that sub-interface is Routed (no conflicting explicit vlan-id)
    let sub_name = format!("{base_in_if}.{vid}");
    if dev
        .interfaces
        .get(&sub_name)
        .is_some_and(|i| i.is_logical && matches!(i.port_mode, SwitchPortMode::Routed))
    {
        return Some(sub_name);
    }
    None
}

fn extract_l3_nat_tuple(payload: &L3Payload) -> (u8, u16, u16) {
    match payload {
        L3Payload::Icmp(IcmpPacket::EchoRequest { id, .. })
        | L3Payload::Icmp(IcmpPacket::EchoReply { id, .. }) => (1, *id, 0),
        L3Payload::Icmp(_) => (1, 0, 0),
        other => extract_l3_ports(other),
    }
}

fn rewrite_l3_nat_src_port(payload: &mut L3Payload, new_sp: u16) {
    match payload {
        L3Payload::Icmp(IcmpPacket::EchoRequest { id, .. }) => *id = new_sp,
        L3Payload::HttpProbe { src_port, .. } | L3Payload::ServiceProbe { src_port, .. } => {
            *src_port = new_sp;
        }
        _ => {}
    }
}

fn rewrite_l3_nat_dst_port(payload: &mut L3Payload, new_dp: u16) {
    match payload {
        L3Payload::Icmp(IcmpPacket::EchoReply { id, .. }) => *id = new_dp,
        L3Payload::HttpProbe { dst_port, .. } | L3Payload::ServiceProbe { dst_port, .. } => {
            *dst_port = new_dp;
        }
        _ => {}
    }
}

pub(crate) fn mpls_no_propagate_ttl(dev: &Device) -> bool {
    dev.junos.is_some()
        && crate::junos::effective_active_config(dev)
            .get_path(&[
                "protocols".into(),
                "mpls".into(),
                "no-propagate-ttl".into(),
            ])
            .is_some_and(|n| n.active)
}

fn effective_icmp_code(payload: &L3Payload, explicit: Option<u8>) -> Option<u8> {
    explicit.or(match payload {
        L3Payload::Icmp(
            IcmpPacket::EchoRequest { .. }
            | IcmpPacket::EchoReply { .. }
            | IcmpPacket::TimeExceeded
            | IcmpPacket::PacketTooBig { .. },
        ) => Some(0),
        _ => None,
    })
}

fn vpn_external_if_matches(
    dev: &Device,
    vpn: &crate::protocols::security::IpsecVpn,
    logical_if: &str,
) -> bool {
    vpn.ike_gateway
        .as_deref()
        .and_then(|g| dev.security.ike_gateways.get(g))
        .and_then(|gw| gw.external_interface.as_deref())
        .is_some_and(|ext_if| zone_if_matches(ext_if, logical_if))
}

pub(crate) fn is_explicit_packet_mode(dev: &Device, is_v6: bool) -> bool {
    if is_v6 {
        crate::protocols::security::is_explicit_packet_mode_v6(dev)
    } else {
        crate::protocols::security::is_explicit_packet_mode_v4(dev)
    }
}

fn device_allows_host_inbound_service(
    dev: &Device,
    logical_if: &str,
    svc: &str,
    is_v6: bool,
    filter_packet_mode: bool,
) -> bool {
    if filter_packet_mode || is_explicit_packet_mode(dev, is_v6) {
        return true;
    }
    if dev.security.zones.is_empty() && dev.kind != DeviceKind::Srx {
        return true;
    }
    dev.security
        .allows_host_inbound_service_for_kind(dev.kind, logical_if, svc)
}

fn session_policy_still_active(
    sec: &crate::protocols::security::SecurityState,
    s: &crate::protocols::security::SecurityFlowSession,
) -> bool {
    if s.policy_name == "packet-mode" {
        return false;
    }
    if s.policy_name == "default-policy" {
        return sec.default_policy_permit;
    }
    sec.policies.iter().any(|p| {
        p.enabled
            && p.from_zone == s.from_zone
            && p.to_zone == s.to_zone
            && p.name == s.policy_name
            && p.action == SecurityPolicyAction::Permit
    }) || sec.global_policies.iter().any(|p| {
        p.enabled && p.name == s.policy_name && p.action == SecurityPolicyAction::Permit
    })
}

fn matches_iface_proxy_arp(dev: &Device, logical_if: &str, target_ip: Ipv4Addr) -> bool {
    let Some(iface) = dev.interfaces.get(logical_if) else {
        return false;
    };
    if !iface.proxy_arp {
        return false;
    }
    let nat_owns = dev.nat_rules.iter().any(|n| {
        (matches!(
            n.kind,
            NatKind::SourcePat | NatKind::InterfacePat | NatKind::StaticOneToOne
        ) && n.translated_ip == target_ip)
            || (matches!(n.kind, NatKind::Destination | NatKind::StaticOneToOne)
                && n.dst_match.is_some_and(|dm| dm.contains(target_ip)))
    });
    if nat_owns {
        return true;
    }
    let vrf = iface.routing_instance.as_deref();
    matches!(
        resolve_route(dev, vrf, target_ip),
        Some(RouteResolution::Forward(r)) if !zone_if_matches(&r.egress_if, logical_if)
    )
}

fn check_interface_mtu_v4_with_df(
    dev: &Device,
    if_name: &str,
    data_bytes: Option<u16>,
    mpls_depth: usize,
    df: bool,
) -> Option<String> {
    let explicit_mtu = dev
        .interfaces
        .get(if_name)
        .and_then(|i| i.mtu)
        .or_else(|| dev.interfaces.get(physical_if_name(if_name)).and_then(|i| i.mtu));
    let mtu = match explicit_mtu {
        Some(m) => m,
        None if df => 1500,
        None => return None,
    };
    let payload_len = u32::from(data_bytes.unwrap_or(56));
    let total_l3 = 20u32 + 8 + payload_len + (mpls_depth as u32) * 4;
    if total_l3 > u32::from(mtu) {
        if df {
            Some(format!(
                "Packet size ({total_l3} bytes) exceeds MTU ({mtu}) on {if_name} with DF set -> Fragmentation Needed (ICMP type 3, code 4)"
            ))
        } else {
            Some(format!(
                "Packet size ({total_l3} bytes) exceeds MTU ({mtu}) on {if_name} -> dropped"
            ))
        }
    } else {
        None
    }
}

fn check_interface_mtu_v6_with_df(
    dev: &Device,
    if_name: &str,
    data_bytes: Option<u16>,
    mpls_depth: usize,
    df: bool,
) -> Option<(u16, String)> {
    let explicit_mtu = dev
        .interfaces
        .get(if_name)
        .and_then(|i| i.mtu)
        .or_else(|| dev.interfaces.get(physical_if_name(if_name)).and_then(|i| i.mtu));
    let mtu = match explicit_mtu {
        Some(m) => m,
        None if df => 1500,
        None => return None,
    };
    let payload_len = u32::from(data_bytes.unwrap_or(32));
    let total_l3 = 40u32 + 8 + payload_len + (mpls_depth as u32) * 4;
    if total_l3 > u32::from(mtu) {
        Some((
            mtu,
            format!(
                "IPv6 packet size ({total_l3} bytes) exceeds MTU ({mtu}) on {if_name} -> Packet Too Big (ICMPv6 type 2, code 0)"
            ),
        ))
    } else {
        None
    }
}

fn check_frame_ingress_mtu(dev: &Device, if_name: &str, frame: &EthernetFrame) -> Option<String> {
    match &frame.payload {
        L2Payload::Ipv4(_) => check_interface_mtu_v4_with_df(
            dev,
            if_name,
            frame.l3_data_bytes,
            frame.mpls_labels.len(),
            frame.df,
        ),
        L2Payload::Ipv6(ip6) => {
            if matches!(ip6.payload, L3Payload::Ndp { .. }) {
                None
            } else {
                check_interface_mtu_v6_with_df(
                    dev,
                    if_name,
                    frame.l3_data_bytes,
                    frame.mpls_labels.len(),
                    frame.df,
                )
                .map(|(_, err)| err)
            }
        }
        _ => None,
    }
}

fn lookup_arp_for_egress(
    dev: &Device,
    egress_if: &str,
    _vrf: Option<&str>,
    next_hop_ip: Ipv4Addr,
) -> Option<MacAddr> {
    if let Some(&mac) = dev.arp_cache_by_if.get(&(egress_if.to_string(), next_hop_ip)) {
        return Some(mac);
    }
    // Only allow unit-0 alias (`ge-0/0/0` <-> `ge-0/0/0.0`), NEVER cross sub-interfaces (e.g. `.10` vs `.20`)!
    if let Some(base) = egress_if.strip_suffix(".0") {
        if let Some(&mac) = dev.arp_cache_by_if.get(&(base.to_string(), next_hop_ip)) {
            return Some(mac);
        }
    } else if !egress_if.contains('.') {
        if let Some(&mac) = dev
            .arp_cache_by_if
            .get(&(format!("{egress_if}.0"), next_hop_ip))
        {
            return Some(mac);
        }
    }
    dev.arp_table.get(&next_hop_ip).and_then(|entry| {
        if iface_unit0_alias_matches(&entry.interface, egress_if) {
            Some(entry.mac)
        } else {
            None
        }
    })
}

fn lookup_ndp_for_egress(
    dev: &Device,
    egress_if: &str,
    _vrf: Option<&str>,
    next_hop_ip: Ipv6Addr,
) -> Option<MacAddr> {
    if let Some(&mac) = dev
        .ndp_cache_by_if
        .get(&(egress_if.to_string(), next_hop_ip))
    {
        return Some(mac);
    }
    if let Some(base) = egress_if.strip_suffix(".0") {
        if let Some(&mac) = dev.ndp_cache_by_if.get(&(base.to_string(), next_hop_ip)) {
            return Some(mac);
        }
    } else if !egress_if.contains('.') {
        if let Some(&mac) = dev
            .ndp_cache_by_if
            .get(&(format!("{egress_if}.0"), next_hop_ip))
        {
            return Some(mac);
        }
    }
    // Fallback to ndp_table ONLY if ndp_cache_by_if is completely empty (e.g. manually seeded in a unit test)
    if dev.ndp_cache_by_if.is_empty() {
        dev.ndp_table.get(&next_hop_ip).copied()
    } else {
        None
    }
}

fn iface_unit0_alias_matches(a: &str, b: &str) -> bool {
    if a == b {
        return true;
    }
    let na = a.strip_suffix(".0").unwrap_or(a);
    let nb = b.strip_suffix(".0").unwrap_or(b);
    !na.contains('.') && !nb.contains('.') && na == nb
}

fn static_nat_ext_to_inside(rule: &NatRule, ext_ip: Ipv4Addr) -> Option<Ipv4Addr> {
    if rule.kind != NatKind::StaticOneToOne {
        return None;
    }
    let ext_cidr = rule.dst_match.unwrap_or(Ipv4Cidr {
        addr: rule.translated_ip,
        prefix_len: rule.translated_prefix_len.unwrap_or(rule.src_match.prefix_len),
    });
    if !ext_cidr.contains(ext_ip) {
        return None;
    }
    let int_cidr = rule.src_match;
    if ext_cidr.prefix_len >= 32 || int_cidr.prefix_len >= 32 {
        return Some(int_cidr.addr);
    }
    let host_offset = u32::from(ext_ip) & !ext_cidr.mask();
    Some(Ipv4Addr::from(
        int_cidr.network_u32() | (host_offset & !int_cidr.mask()),
    ))
}

fn nat_rule_pool_bounds(rule: &NatRule) -> (u32, u32) {
    if let Some(end) = rule.pool_end_ip {
        let lo = u32::from(rule.translated_ip).min(u32::from(end));
        let hi = u32::from(rule.translated_ip).max(u32::from(end));
        return (lo, hi);
    }
    if let Some(plen) = rule.translated_prefix_len {
        if plen < 32 {
            let cidr = Ipv4Cidr {
                addr: rule.translated_ip,
                prefix_len: plen,
            };
            let lo = cidr.network_u32();
            let hi = lo | !cidr.mask();
            return (lo, hi);
        }
    }
    let single = u32::from(rule.translated_ip);
    (single, single)
}

fn nat_rule_pool_contains_ip(rule: &NatRule, ip: Ipv4Addr) -> bool {
    if rule.translated_ip.is_unspecified() {
        return false;
    }
    let (lo, hi) = nat_rule_pool_bounds(rule);
    let u = u32::from(ip);
    u >= lo && u <= hi
}

fn find_free_pool_ip<F>(rule: &NatRule, mut is_free: F) -> Option<Ipv4Addr>
where
    F: FnMut(Ipv4Addr) -> bool,
{
    if rule.translated_ip.is_unspecified() {
        return None;
    }
    let (lo, hi) = nat_rule_pool_bounds(rule);
    let max_probe = (hi - lo).min(1024);
    for off in 0..=max_probe {
        let cand = Ipv4Addr::from(lo + off);
        if is_free(cand) {
            return Some(cand);
        }
    }
    None
}

fn route_allows_ecmp_v4(dev: &Device, dr: &crate::protocols::types::DynamicRoute) -> bool {
    if dev.junos.is_some() {
        let active = crate::junos::effective_active_config(dev);
        let has_ft_export = active
            .get_path(&[
                "routing-options".into(),
                "forwarding-table".into(),
                "export".into(),
            ])
            .is_some_and(|n| n.active && n.children.values().any(|c| c.active));
        if has_ft_export {
            return crate::junos::forwarding_table_allows_ecmp_for_route(
                dev,
                dr.prefix,
                Some(dr.protocol),
                Some(dr.egress_if.as_str()),
            );
        }
    }
    dev.ecmp_load_balance
}

fn route_allows_ecmp_v6(dev: &Device, dr: &crate::protocols::types::DynamicRouteV6) -> bool {
    if dev.junos.is_some() {
        let active = crate::junos::effective_active_config(dev);
        let has_ft_export = active
            .get_path(&[
                "routing-options".into(),
                "forwarding-table".into(),
                "export".into(),
            ])
            .is_some_and(|n| n.active && n.children.values().any(|c| c.active));
        if has_ft_export {
            return crate::junos::forwarding_table_allows_ecmp_for_route_v6(
                dev,
                dr.prefix,
                Some(dr.protocol),
                Some(dr.egress_if.as_str()),
            );
        }
    }
    dev.ecmp_load_balance
}

fn resolve_active_wlan_vlan(
    ac_ref: Option<&crate::wireless::AcControllerState>,
    ssid: Option<&str>,
) -> Option<u16> {
    let ac = ac_ref?;
    let ssid = ssid?;
    ac.wlans
        .iter()
        .find(|w| w.ssid == ssid && w.enabled)
        .map(|w| w.vlan_id)
}

fn embedded_flow_v4(pkt: &Ipv4Packet) -> EmbeddedFlowV4 {
    let (proto, sp, dp) = extract_l3_nat_tuple(&pkt.payload);
    EmbeddedFlowV4 {
        orig_src: pkt.src_ip,
        orig_dst: pkt.dst_ip,
        orig_proto: proto,
        orig_src_port: sp,
        orig_dst_port: dp,
    }
}

fn embedded_flow_v6(pkt: &Ipv6Packet) -> EmbeddedFlowV6 {
    let (proto, sp, dp) = extract_l3_ports_v6(&pkt.payload);
    EmbeddedFlowV6 {
        orig_src: pkt.src_ip,
        orig_dst: pkt.dst_ip,
        orig_proto: proto,
        orig_src_port: sp,
        orig_dst_port: dp,
    }
}

fn icmp_type_for_payload(payload: &L3Payload, is_v6: bool) -> Option<u8> {
    match payload {
        L3Payload::Icmp(IcmpPacket::EchoRequest { .. }) => Some(if is_v6 { 128 } else { 8 }),
        L3Payload::Icmp(IcmpPacket::EchoReply { .. }) => Some(if is_v6 { 129 } else { 0 }),
        L3Payload::Icmp(IcmpPacket::DestUnreachable) => Some(if is_v6 { 1 } else { 3 }),
        L3Payload::Icmp(IcmpPacket::TimeExceeded) => Some(if is_v6 { 3 } else { 11 }),
        L3Payload::Icmp(IcmpPacket::PacketTooBig { .. }) => Some(if is_v6 { 2 } else { 3 }),
        L3Payload::Ndp {
            is_rs,
            is_ra,
            is_ns,
            is_na,
            ..
        } => {
            if *is_rs {
                Some(133)
            } else if *is_ra {
                Some(134)
            } else if *is_ns {
                Some(135)
            } else if *is_na {
                Some(136)
            } else {
                None
            }
        }
        _ => None,
    }
}

fn solicited_node_multicast_ip(target: Ipv6Addr) -> Ipv6Addr {
    let b = target.octets();
    Ipv6Addr::from([
        0xff, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0xff, b[13], b[14],
        b[15],
    ])
}

fn solicited_node_multicast_mac(target: Ipv6Addr) -> MacAddr {
    let b = target.octets();
    MacAddr([0x33, 0x33, 0xff, b[13], b[14], b[15]])
}

fn link_local_from_mac(mac: MacAddr) -> Ipv6Addr {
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

fn is_forwarding_instance(dev: &Device, ri_name: &str) -> bool {
    dev.junos.is_some()
        && crate::junos::effective_active_config(dev)
            .get_path(&[
                "routing-instances".into(),
                ri_name.into(),
                "instance-type".into(),
                "forwarding".into(),
            ])
            .is_some_and(|n| n.active)
}

fn forwarding_instance_static_routes(dev: &Device, ri_name: &str) -> Vec<StaticRoute> {
    let mut out = Vec::new();
    if dev.junos.is_none() {
        return out;
    }
    let active = crate::junos::effective_active_config(dev);
    let rib_name = format!("{ri_name}.inet.0");
    let candidate_paths: [Vec<String>; 2] = [
        vec![
            "routing-instances".into(),
            ri_name.into(),
            "routing-options".into(),
            "rib".into(),
            rib_name,
            "static".into(),
            "route".into(),
        ],
        vec![
            "routing-instances".into(),
            ri_name.into(),
            "routing-options".into(),
            "static".into(),
            "route".into(),
        ],
    ];
    for path in &candidate_paths {
        let Some(snode) = active.get_path(path).filter(|n| n.active) else {
            continue;
        };
        for (pfx_str, rnode) in snode.ordered_children() {
            if !rnode.active {
                continue;
            }
            let Ok(prefix) = pfx_str.parse::<Ipv4Cidr>() else {
                continue;
            };
            let pref = rnode
                .children
                .get("preference")
                .filter(|n| n.active)
                .and_then(|n| n.ordered_children().into_iter().find(|(_, c)| c.active))
                .and_then(|(k, _)| k.parse::<u32>().ok())
                .unwrap_or(5);
            let route_resolve = rnode.children.get("resolve").is_some_and(|n| n.active);
            if rnode.children.get("discard").is_some_and(|n| n.active) {
                out.push(StaticRoute {
                    prefix,
                    next_hop: RouteNextHop::Discard,
                    preference: pref,
                    resolve: false,
                });
            }
            if rnode.children.get("reject").is_some_and(|n| n.active) {
                out.push(StaticRoute {
                    prefix,
                    next_hop: RouteNextHop::Reject,
                    preference: pref,
                    resolve: false,
                });
            }
            if let Some(nt_node) = rnode.children.get("next-table").filter(|n| n.active) {
                if let Some((tname, _)) =
                    nt_node.ordered_children().into_iter().find(|(_, c)| c.active)
                {
                    out.push(StaticRoute {
                        prefix,
                        next_hop: RouteNextHop::NextTable(tname.clone()),
                        preference: pref,
                        resolve: false,
                    });
                }
            }
            if let Some(nh_node) = rnode.children.get("next-hop").filter(|n| n.active) {
                for (nh_str, c) in nh_node.ordered_children() {
                    if !c.active {
                        continue;
                    }
                    let nh_resolve =
                        route_resolve || c.children.get("resolve").is_some_and(|n| n.active);
                    let next_hop = if let Ok(ip) = nh_str.parse::<Ipv4Addr>() {
                        RouteNextHop::Ip(ip)
                    } else {
                        RouteNextHop::Interface(nh_str.clone())
                    };
                    out.push(StaticRoute {
                        prefix,
                        next_hop,
                        preference: pref,
                        resolve: nh_resolve,
                    });
                }
            }
            if let Some(qnh_node) = rnode
                .children
                .get("qualified-next-hop")
                .filter(|n| n.active)
            {
                for (nh_str, qnode) in qnh_node.ordered_children() {
                    if !qnode.active {
                        continue;
                    }
                    let qpref = qnode
                        .children
                        .get("preference")
                        .filter(|n| n.active)
                        .and_then(|n| n.ordered_children().into_iter().find(|(_, c)| c.active))
                        .and_then(|(k, _)| k.parse::<u32>().ok())
                        .unwrap_or(pref);
                    let qresolve =
                        route_resolve || qnode.children.get("resolve").is_some_and(|n| n.active);
                    let next_hop = if let Ok(ip) = nh_str.parse::<Ipv4Addr>() {
                        RouteNextHop::Ip(ip)
                    } else {
                        RouteNextHop::Interface(nh_str.clone())
                    };
                    out.push(StaticRoute {
                        prefix,
                        next_hop,
                        preference: qpref,
                        resolve: qresolve,
                    });
                }
            }
        }
    }
    out
}

fn vrf_static_routes_v6(dev: &Device, vrf: &str) -> Vec<StaticRouteV6> {
    let mut out = Vec::new();
    if dev.junos.is_none() {
        return out;
    }
    let active = crate::junos::effective_active_config(dev);
    let rib_name = format!("{vrf}.inet6.0");
    let candidate_paths: [Vec<String>; 2] = [
        vec![
            "routing-instances".into(),
            vrf.into(),
            "routing-options".into(),
            "rib".into(),
            rib_name,
            "static".into(),
            "route".into(),
        ],
        vec![
            "routing-instances".into(),
            vrf.into(),
            "routing-options".into(),
            "static".into(),
            "route".into(),
        ],
    ];
    for path in &candidate_paths {
        let Some(snode) = active.get_path(path).filter(|n| n.active) else {
            continue;
        };
        for (pfx_str, rnode) in snode.ordered_children() {
            if !rnode.active {
                continue;
            }
            let Ok(prefix) = pfx_str.parse::<Ipv6Cidr>() else {
                continue;
            };
            let pref = rnode
                .children
                .get("preference")
                .filter(|n| n.active)
                .and_then(|n| n.ordered_children().into_iter().find(|(_, c)| c.active))
                .and_then(|(k, _)| k.parse::<u32>().ok())
                .unwrap_or(5);
            let route_resolve = rnode.children.get("resolve").is_some_and(|n| n.active);
            if rnode.children.get("discard").is_some_and(|n| n.active) {
                out.push(StaticRouteV6 {
                    prefix,
                    next_hop: RouteNextHopV6::Discard,
                    preference: pref,
                    resolve: false,
                });
            }
            if rnode.children.get("reject").is_some_and(|n| n.active) {
                out.push(StaticRouteV6 {
                    prefix,
                    next_hop: RouteNextHopV6::Reject,
                    preference: pref,
                    resolve: false,
                });
            }
            if let Some(nt_node) = rnode.children.get("next-table").filter(|n| n.active) {
                if let Some((tname, _)) =
                    nt_node.ordered_children().into_iter().find(|(_, c)| c.active)
                {
                    out.push(StaticRouteV6 {
                        prefix,
                        next_hop: RouteNextHopV6::NextTable(tname.clone()),
                        preference: pref,
                        resolve: false,
                    });
                }
            }
            if let Some(nh_node) = rnode.children.get("next-hop").filter(|n| n.active) {
                for (nh_str, c) in nh_node.ordered_children() {
                    if !c.active {
                        continue;
                    }
                    if let Ok(ip) = nh_str.parse::<Ipv6Addr>() {
                        let nh_resolve =
                            route_resolve || c.children.get("resolve").is_some_and(|n| n.active);
                        out.push(StaticRouteV6 {
                            prefix,
                            next_hop: RouteNextHopV6::Ip(ip),
                            preference: pref,
                            resolve: nh_resolve,
                        });
                    }
                }
            }
            if let Some(qnh_node) = rnode
                .children
                .get("qualified-next-hop")
                .filter(|n| n.active)
            {
                for (nh_str, qnode) in qnh_node.ordered_children() {
                    if !qnode.active {
                        continue;
                    }
                    if let Ok(ip) = nh_str.parse::<Ipv6Addr>() {
                        let qpref = qnode
                            .children
                            .get("preference")
                            .filter(|n| n.active)
                            .and_then(|n| n.ordered_children().into_iter().find(|(_, c)| c.active))
                            .and_then(|(k, _)| k.parse::<u32>().ok())
                            .unwrap_or(pref);
                        let qresolve =
                            route_resolve || qnode.children.get("resolve").is_some_and(|n| n.active);
                        out.push(StaticRouteV6 {
                            prefix,
                            next_hop: RouteNextHopV6::Ip(ip),
                            preference: qpref,
                            resolve: qresolve,
                        });
                    }
                }
            }
        }
    }
    out
}

fn resolve_all_best_egress_ifs_v4(dev: &Device, vrf: Option<&str>, ip: Ipv4Addr) -> Vec<String> {
    let mut best_key: Option<(u8, u32, u32)> = None;
    let mut best_ifs: Vec<String> = Vec::new();
    let mut consider = |plen: u8, pref: u32, metric: u32, eifs: Vec<String>| {
        let key = (plen, pref, metric);
        let cmp = match best_key {
            None => std::cmp::Ordering::Greater,
            Some((bp, bpr, bm)) => {
                if plen != bp {
                    plen.cmp(&bp)
                } else if pref != bpr {
                    bpr.cmp(&pref)
                } else {
                    bm.cmp(&metric)
                }
            }
        };
        match cmp {
            std::cmp::Ordering::Greater => {
                best_key = Some(key);
                best_ifs = eifs;
            }
            std::cmp::Ordering::Equal => {
                for e in eifs {
                    if !best_ifs.contains(&e) {
                        best_ifs.push(e);
                    }
                }
            }
            std::cmp::Ordering::Less => {}
        }
    };

    for iface in dev.interfaces.values() {
        if !iface.is_up() || iface.routing_instance.as_deref() != vrf {
            continue;
        }
        for cidr in &iface.ipv4 {
            if cidr.contains(ip) {
                consider(cidr.prefix_len, 0, 0, vec![iface.name.clone()]);
            }
        }
    }

    let static_list: &[StaticRoute] = if let Some(vname) = vrf {
        dev.routing_instances
            .get(vname)
            .map(|r| r.static_routes.as_slice())
            .unwrap_or(&[])
    } else {
        dev.static_routes.as_slice()
    };
    for r in static_list {
        if !r.prefix.contains(ip) {
            continue;
        }
        match &r.next_hop {
            RouteNextHop::Ip(nh) => {
                if let Some(m) = resolve_direct_only(dev, vrf, *nh) {
                    consider(r.prefix.prefix_len, r.preference, 0, vec![m.egress_if]);
                } else if r.resolve {
                    let init_tables = vec![vrf.map(str::to_string)];
                    let vis_pfx = vec![(vrf.map(str::to_string), r.prefix)];
                    if let Some(RouteResolution::Forward(rm)) = resolve_route_with_hash_inner(
                        dev,
                        vrf,
                        *nh,
                        0,
                        1,
                        0,
                        &init_tables,
                        &vis_pfx,
                    ) {
                        consider(r.prefix.prefix_len, r.preference, 0, vec![rm.egress_if]);
                    }
                }
            }
            RouteNextHop::Interface(ifn) => {
                let norm = ifn.strip_suffix(".0").unwrap_or(ifn.as_str());
                if let Some(iface) = dev
                    .interfaces
                    .get(ifn)
                    .or_else(|| dev.interfaces.get(norm))
                    .filter(|i| i.is_up() && i.routing_instance.as_deref() == vrf)
                {
                    consider(r.prefix.prefix_len, r.preference, 0, vec![iface.name.clone()]);
                }
            }
            RouteNextHop::Discard | RouteNextHop::Reject => {
                consider(r.prefix.prefix_len, r.preference, 0, Vec::new());
            }
            RouteNextHop::NextTable(tbl) => {
                if let Some(target_vrf) = parse_next_table_v4(dev, tbl) {
                    let init_tables = vec![vrf.map(str::to_string), target_vrf.map(str::to_string)];
                    if target_vrf != vrf {
                        if let Some(RouteResolution::Forward(rm)) = resolve_route_with_hash_inner(
                            dev,
                            target_vrf,
                            ip,
                            0,
                            0,
                            1,
                            &init_tables,
                            &[],
                        ) {
                            consider(r.prefix.prefix_len, r.preference, 0, vec![rm.egress_if]);
                        }
                    }
                }
            }
        }
    }

    for dr in &dev.dynamic_routes {
        if dr.protocol == RoutingProtocol::Ldp
            || dr.vrf.as_deref() == Some("inet.3")
            || dr.vrf.as_deref() != vrf
            || !dr.prefix.contains(ip)
        {
            continue;
        }
        let mut hops = vec![dr.egress_if.clone()];
        for (_, eif) in &dr.ecmp_next_hops {
            if !hops.contains(eif) {
                hops.push(eif.clone());
            }
        }
        consider(dr.prefix.prefix_len, dr.preference, dr.metric, hops);
    }

    best_ifs
}

fn resolve_all_best_egress_ifs_v6(dev: &Device, vrf: Option<&str>, ip: Ipv6Addr) -> Vec<String> {
    let mut best_key: Option<(u8, u32, u32)> = None;
    let mut best_ifs: Vec<String> = Vec::new();
    let mut consider = |plen: u8, pref: u32, metric: u32, eifs: Vec<String>| {
        let key = (plen, pref, metric);
        let cmp = match best_key {
            None => std::cmp::Ordering::Greater,
            Some((bp, bpr, bm)) => {
                if plen != bp {
                    plen.cmp(&bp)
                } else if pref != bpr {
                    bpr.cmp(&pref)
                } else {
                    bm.cmp(&metric)
                }
            }
        };
        match cmp {
            std::cmp::Ordering::Greater => {
                best_key = Some(key);
                best_ifs = eifs;
            }
            std::cmp::Ordering::Equal => {
                for e in eifs {
                    if !best_ifs.contains(&e) {
                        best_ifs.push(e);
                    }
                }
            }
            std::cmp::Ordering::Less => {}
        }
    };

    for iface in dev.interfaces.values() {
        if !iface.is_up() || iface.routing_instance.as_deref() != vrf {
            continue;
        }
        for cidr in &iface.ipv6 {
            if cidr.contains(ip) {
                consider(cidr.prefix_len, 0, 0, vec![iface.name.clone()]);
            }
        }
    }

    let vrf_statics = vrf.map(|v| vrf_static_routes_v6(dev, v)).unwrap_or_default();
    let static_slice: &[StaticRouteV6] = if vrf.is_some() {
        &vrf_statics
    } else {
        &dev.static_routes_v6
    };
    for r in static_slice {
        if !r.prefix.contains(ip) {
            continue;
        }
        match &r.next_hop {
            RouteNextHopV6::Ip(nh) => {
                let mut matched = false;
                for iface in dev.interfaces.values() {
                    if iface.is_up()
                        && iface.routing_instance.as_deref() == vrf
                        && iface.ipv6.iter().any(|c| c.contains(*nh))
                    {
                        consider(r.prefix.prefix_len, r.preference, 0, vec![iface.name.clone()]);
                        matched = true;
                        break;
                    }
                }
                if !matched && r.resolve {
                    let init_tables = vec![vrf.map(str::to_string)];
                    let vis_pfx = vec![(vrf.map(str::to_string), r.prefix)];
                    if let Some(RouteResolutionV6::Forward(rm)) = resolve_route_v6_in_vrf_inner(
                        dev,
                        vrf,
                        *nh,
                        1,
                        0,
                        &init_tables,
                        &vis_pfx,
                    ) {
                        consider(r.prefix.prefix_len, r.preference, 0, vec![rm.egress_if]);
                    }
                }
            }
            RouteNextHopV6::Discard | RouteNextHopV6::Reject => {
                consider(r.prefix.prefix_len, r.preference, 0, Vec::new());
            }
            RouteNextHopV6::NextTable(tbl) => {
                if let Some(target_vrf) = parse_next_table_v6(dev, tbl) {
                    if target_vrf != vrf {
                        let init_tables =
                            vec![vrf.map(str::to_string), target_vrf.map(str::to_string)];
                        if let Some(RouteResolutionV6::Forward(rm)) =
                            resolve_route_v6_in_vrf_inner(
                                dev,
                                target_vrf,
                                ip,
                                0,
                                1,
                                &init_tables,
                                &[],
                            )
                        {
                            consider(r.prefix.prefix_len, r.preference, 0, vec![rm.egress_if]);
                        }
                    }
                }
            }
        }
    }

    for dr in &dev.dynamic_routes_v6 {
        if dr.vrf.as_deref() != vrf || !dr.prefix.contains(ip) {
            continue;
        }
        let mut hops = vec![dr.egress_if.clone()];
        for (_, eif) in &dr.ecmp_next_hops {
            if !hops.contains(eif) {
                hops.push(eif.clone());
            }
        }
        consider(dr.prefix.prefix_len, dr.preference, dr.metric, hops);
    }

    best_ifs
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::junos::cli::{execute_cli_line, CliSession};
    use crate::model::{DeviceKind, Topology};

    fn cfg_commit(topo: &mut Topology, engine: &mut SimEngine, id: DeviceId, cmds: &[&str]) {
        let mut sess = CliSession::default();
        assert!(!execute_cli_line(topo, engine, id, &mut sess, "configure").is_error);
        for cmd in cmds {
            let out = execute_cli_line(topo, engine, id, &mut sess, cmd);
            assert!(!out.is_error, "{cmd}: {}", out.text);
        }
        let c = execute_cli_line(topo, engine, id, &mut sess, "commit");
        assert!(!c.is_error, "commit: {}", c.text);
    }

    #[test]
    fn test_r2_audit_ipv6_icmp_error_strict_outer_dst_and_no_zero_port_wildcard() {
        let mut topo = Topology::new();
        let mut engine = SimEngine::new();
        let pc_a = topo.add_device(DeviceKind::Pc, [0.0, 0.0]);
        let pc_b = topo.add_device(DeviceKind::Pc, [0.0, 60.0]);
        let sw = topo.add_device(DeviceKind::L2Switch, [80.0, 30.0]);
        let srx = topo.add_device(DeviceKind::Srx, [180.0, 30.0]);
        let r_ext = topo.add_device(DeviceKind::Router, [300.0, 30.0]);

        topo.connect(pc_a, "eth0", sw, "ge-0/0/0").unwrap();
        topo.connect(pc_b, "eth0", sw, "ge-0/0/1").unwrap();
        topo.connect(sw, "ge-0/0/2", srx, "ge-0/0/0").unwrap();
        topo.connect(srx, "ge-0/0/1", r_ext, "ge-0/0/0").unwrap();

        for (pc, name, ip6) in [
            (pc_a, "HostA", "2001:db8:1::10/64"),
            (pc_b, "VictimB", "2001:db8:1::20/64"),
        ] {
            let d = topo.devices.get_mut(&pc).unwrap();
            d.name = name.into();
            let h = d.host.as_mut().unwrap();
            h.eth0_ipv6 = Some(ip6.parse().unwrap());
            h.ipv6_gateway = Some("2001:db8:1::1".parse().unwrap());
            crate::host::HostState::apply_to_device_interfaces(d);
        }

        cfg_commit(
            &mut topo,
            &mut engine,
            srx,
            &[
                "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:1::1/64",
                "set interfaces ge-0/0/1 unit 0 family inet6 address 2001:db8:2::1/64",
                "set security zones security-zone trust interfaces ge-0/0/0.0 host-inbound-traffic system-services all",
                "set security zones security-zone untrust interfaces ge-0/0/1.0 host-inbound-traffic system-services all",
                "set security policies from-zone trust to-zone untrust policy allow-out match source-address any destination-address any application any",
                "set security policies from-zone trust to-zone untrust policy allow-out then permit",
            ],
        );
        cfg_commit(
            &mut topo,
            &mut engine,
            r_ext,
            &[
                "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:2::2/64",
                "set routing-options rib inet6.0 static route 2001:db8:1::/64 next-hop 2001:db8:2::1",
            ],
        );

        // Establish a real IPv6 ICMPv6 Echo flow session from HostA -> R-Ext (records real non-zero Echo ID in src_port)
        let host_a_ip: Ipv6Addr = "2001:db8:1::10".parse().unwrap();
        let victim_b_ip: Ipv6Addr = "2001:db8:1::20".parse().unwrap();
        let ext_ip: Ipv6Addr = "2001:db8:2::2".parse().unwrap();
        let ping = engine.run_ping_v6(&mut topo, pc_a, ext_ip, 1);
        assert_eq!(ping.received, 1);
        let sess = topo.devices[&srx]
            .security
            .flow_sessions
            .iter()
            .find(|s| s.is_ipv6 && s.src_ipv6 == Some(host_a_ip) && s.dst_ipv6 == Some(ext_ip))
            .expect("SRX must record IPv6 flow session for HostA -> R-Ext")
            .clone();
        assert_ne!(sess.src_port, 0, "IPv6 ICMPv6 Echo session must store real non-zero Echo ID");

        let ext_mac = topo.devices[&r_ext].interfaces["ge-0/0/0"].mac;
        let srx_untrust_mac = topo.devices[&srx].interfaces["ge-0/0/1"].mac;
        let inject_icmpv6_err = |eng: &mut SimEngine,
                                 t: &mut Topology,
                                 outer_dst: Ipv6Addr,
                                 emb: EmbeddedFlowV6|
         -> bool {
            eng.clear_traces();
            let pkt = Ipv6Packet::new(
                ext_ip,
                outer_dst,
                64,
                58,
                L3Payload::Icmp(IcmpPacket::TimeExceeded),
            );
            let mut frame = EthernetFrame::new(
                eng.alloc_frame_id(),
                ext_mac,
                srx_untrust_mac,
                None,
                ETHERTYPE_IPV6,
                L2Payload::Ipv6(pkt),
            );
            frame.icmp_embedded_v6 = Some(emb);
            eng.queue.push_back(QueuedDelivery {
                to_dev: srx,
                to_if: "ge-0/0/1".into(),
                frame,
            });
            eng.drain_queue(t, 32);
            eng.trace_log
                .iter()
                .any(|r| r.device_id == srx && r.ingress_if == "ge-0/0/1" && r.dropped_reason.is_none())
        };

        // 1. Forged outer_dst = VictimB carrying emb.orig_src = HostA MUST be DENIED!
        assert!(
            !inject_icmpv6_err(
                &mut engine,
                &mut topo,
                victim_b_ip,
                EmbeddedFlowV6 {
                    orig_src: host_a_ip,
                    orig_dst: ext_ip,
                    orig_proto: 58,
                    orig_src_port: sess.src_port,
                    orig_dst_port: 0,
                }
            ),
            "Forged ICMPv6 error with mismatched outer_dst (VictimB != emb.orig_src HostA) must be dropped"
        );

        // 2. Forged emb.orig_src_port = 0 wildcard bypass against real non-zero Echo ID MUST be DENIED!
        assert!(
            !inject_icmpv6_err(
                &mut engine,
                &mut topo,
                host_a_ip,
                EmbeddedFlowV6 {
                    orig_src: host_a_ip,
                    orig_dst: ext_ip,
                    orig_proto: 58,
                    orig_src_port: 0,
                    orig_dst_port: 0,
                }
            ),
            "ICMPv6 error with orig_src_port=0 must NOT wildcard-match session with non-zero Echo ID"
        );

        // 3. Authentic ICMPv6 error matching outer_dst == emb.orig_src == HostA and exact Echo ID MUST be PERMITTED!
        assert!(
            inject_icmpv6_err(
                &mut engine,
                &mut topo,
                host_a_ip,
                EmbeddedFlowV6 {
                    orig_src: host_a_ip,
                    orig_dst: ext_ip,
                    orig_proto: 58,
                    orig_src_port: sess.src_port,
                    orig_dst_port: 0,
                }
            ),
            "Legitimate ICMPv6 error matching outer_dst, embedded tuple, and exact Echo ID must be permitted"
        );
    }

    #[test]
    fn test_r3_audit_policy_based_ipsec_return_session_rejects_spoofed_wan_plaintext() {
        let mut topo = Topology::new();
        let mut engine = SimEngine::new();
        let pc_a = topo.add_device(DeviceKind::Pc, [0.0, 0.0]);
        let srx_a = topo.add_device(DeviceKind::Srx, [120.0, 0.0]);
        let r_isp = topo.add_device(DeviceKind::Router, [240.0, 0.0]);
        let srx_b = topo.add_device(DeviceKind::Srx, [360.0, 0.0]);
        let pc_b = topo.add_device(DeviceKind::Pc, [480.0, 0.0]);

        topo.connect(pc_a, "eth0", srx_a, "ge-0/0/1").unwrap();
        topo.connect(srx_a, "ge-0/0/0", r_isp, "ge-0/0/0").unwrap();
        topo.connect(r_isp, "ge-0/0/1", srx_b, "ge-0/0/0").unwrap();
        topo.connect(srx_b, "ge-0/0/1", pc_b, "eth0").unwrap();

        for (pc, name, cidr, gw) in [
            (pc_a, "PC-A", "10.1.0.10/24", "10.1.0.1"),
            (pc_b, "PC-B", "10.2.0.10/24", "10.2.0.1"),
        ] {
            let d = topo.devices.get_mut(&pc).unwrap();
            d.name = name.into();
            let h = d.host.as_mut().unwrap();
            h.eth0_ip = Some(cidr.parse().unwrap());
            h.gateway = Some(gw.parse().unwrap());
            crate::host::HostState::apply_to_device_interfaces(d);
        }

        cfg_commit(
            &mut topo,
            &mut engine,
            r_isp,
            &[
                "set system host-name R-ISP",
                "set interfaces ge-0/0/0 unit 0 family inet address 203.0.113.2/30",
                "set interfaces ge-0/0/1 unit 0 family inet address 198.51.100.1/30",
            ],
        );
        cfg_commit(
            &mut topo,
            &mut engine,
            srx_a,
            &[
                "set system host-name SRX-A",
                "set interfaces ge-0/0/0 unit 0 family inet address 203.0.113.1/30",
                "set interfaces ge-0/0/1 unit 0 family inet address 10.1.0.1/24",
                "set routing-options static route 0.0.0.0/0 next-hop 203.0.113.2",
                "set security ike policy ike-pol mode main",
                "set security ike policy ike-pol proposal-set standard",
                "set security ike policy ike-pol pre-shared-key ascii-text ret-audit-psk",
                "set security ike gateway gw-b ike-policy ike-pol",
                "set security ike gateway gw-b address 198.51.100.2",
                "set security ike gateway gw-b external-interface ge-0/0/0.0",
                "set security ipsec policy ipsec-pol proposal-set standard",
                "set security ipsec vpn vpn-to-b ike gateway gw-b",
                "set security ipsec vpn vpn-to-b ike ipsec-policy ipsec-pol",
                "set security address-book global address net-a 10.1.0.0/24",
                "set security address-book global address net-b 10.2.0.0/24",
                "set security zones security-zone trust interfaces ge-0/0/1.0 host-inbound-traffic system-services ping",
                "set security zones security-zone untrust interfaces ge-0/0/0.0 host-inbound-traffic system-services ike",
                "set security policies from-zone trust to-zone untrust policy allow-vpn-out match source-address net-a destination-address net-b application any",
                "set security policies from-zone trust to-zone untrust policy allow-vpn-out then permit tunnel ipsec-vpn vpn-to-b pair-policy allow-vpn-in",
                "set security policies from-zone untrust to-zone trust policy allow-vpn-in match source-address net-b destination-address net-a application any",
                "set security policies from-zone untrust to-zone trust policy allow-vpn-in then permit tunnel ipsec-vpn vpn-to-b pair-policy allow-vpn-out",
            ],
        );
        cfg_commit(
            &mut topo,
            &mut engine,
            srx_b,
            &[
                "set system host-name SRX-B",
                "set interfaces ge-0/0/0 unit 0 family inet address 198.51.100.2/30",
                "set interfaces ge-0/0/1 unit 0 family inet address 10.2.0.1/24",
                "set routing-options static route 0.0.0.0/0 next-hop 198.51.100.1",
                "set security ike policy ike-pol mode main",
                "set security ike policy ike-pol proposal-set standard",
                "set security ike policy ike-pol pre-shared-key ascii-text ret-audit-psk",
                "set security ike gateway gw-a ike-policy ike-pol",
                "set security ike gateway gw-a address 203.0.113.1",
                "set security ike gateway gw-a external-interface ge-0/0/0.0",
                "set security ipsec policy ipsec-pol proposal-set standard",
                "set security ipsec vpn vpn-to-a ike gateway gw-a",
                "set security ipsec vpn vpn-to-a ike ipsec-policy ipsec-pol",
                "set security address-book global address net-a 10.1.0.0/24",
                "set security address-book global address net-b 10.2.0.0/24",
                "set security zones security-zone trust interfaces ge-0/0/1.0 host-inbound-traffic system-services ping",
                "set security zones security-zone untrust interfaces ge-0/0/0.0 host-inbound-traffic system-services ike",
                "set security policies from-zone trust to-zone untrust policy allow-vpn-out match source-address net-b destination-address net-a application any",
                "set security policies from-zone trust to-zone untrust policy allow-vpn-out then permit tunnel ipsec-vpn vpn-to-a pair-policy allow-vpn-in",
                "set security policies from-zone untrust to-zone trust policy allow-vpn-in match source-address net-a destination-address net-b application any",
                "set security policies from-zone untrust to-zone trust policy allow-vpn-in then permit tunnel ipsec-vpn vpn-to-a pair-policy allow-vpn-out",
            ],
        );

        // 1. Establish a legitimate policy-based IPsec session on SRX-A
        let ping_ok = engine.run_ping(&mut topo, pc_a, Ipv4Addr::new(10, 2, 0, 10), 1);
        assert_eq!(ping_ok.received, 1, "Initial policy-based IPsec ping must succeed");
        let sess = topo.devices[&srx_a]
            .security
            .flow_sessions
            .iter()
            .find(|s| {
                !s.is_ipv6
                    && s.src_ip == Ipv4Addr::new(10, 1, 0, 10)
                    && s.dst_ip == Ipv4Addr::new(10, 2, 0, 10)
                    && s.protocol == 1
            })
            .expect("SRX-A must have an active IPv4 ICMP flow session for PC-A -> PC-B")
            .clone();

        // 2. Inject a spoofed UNENCRYPTED plaintext ICMP EchoReply matching SRX-A's active return session
        //    directly onto SRX-A's WAN external-interface (`ge-0/0/0`, `frame.esp == None`).
        engine.clear_traces();
        let isp_mac = topo.devices[&r_isp].interfaces["ge-0/0/0"].mac;
        let srx_wan_mac = topo.devices[&srx_a].interfaces["ge-0/0/0"].mac;
        let spoof_pkt = Ipv4Packet::new(
            Ipv4Addr::new(10, 2, 0, 10),
            Ipv4Addr::new(10, 1, 0, 10),
            64,
            1,
            L3Payload::Icmp(IcmpPacket::EchoReply {
                id: sess.src_port,
                seq: 77,
            }),
        );
        let spoof_frame = EthernetFrame::new(
            engine.alloc_frame_id(),
            isp_mac,
            srx_wan_mac,
            None,
            ETHERTYPE_IPV4,
            L2Payload::Ipv4(spoof_pkt),
        );
        assert!(spoof_frame.esp.is_none());
        engine.queue.push_back(QueuedDelivery {
            to_dev: srx_a,
            to_if: "ge-0/0/0".into(),
            frame: spoof_frame,
        });
        engine.drain_queue(&mut topo, 32);

        let srx_drop_rec = engine
            .trace_log
            .iter()
            .find(|r| r.device_id == srx_a && r.ingress_if == "ge-0/0/0")
            .expect("SRX-A must trace the spoofed WAN plaintext return frame");
        assert!(
            srx_drop_rec
                .dropped_reason
                .as_deref()
                .is_some_and(|d| d.contains("plaintext return traffic denied") && d.contains("vpn-to-b")),
            "SRX-A must drop spoofed plaintext return packet on WAN external-interface, got: {:?} / outputs={:?}",
            srx_drop_rec.dropped_reason,
            srx_drop_rec.outputs
        );
        assert!(
            srx_drop_rec.outputs.is_empty(),
            "Spoofed plaintext return packet must NOT be forwarded into LAN"
        );
        assert!(
            !engine.trace_log.iter().any(|r| r.device_id == pc_a),
            "PC-A must NEVER receive spoofed WAN plaintext return frame"
        );

        // 3. Legitimate ESP-encrypted return traffic must still succeed end-to-end
        let ping_after = engine.run_ping(&mut topo, pc_a, Ipv4Addr::new(10, 2, 0, 10), 1);
        assert_eq!(
            ping_after.received, 1,
            "Legitimate ESP-encrypted ping must continue succeeding after spoof drop"
        );
    }
}
