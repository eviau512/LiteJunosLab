use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::host::{
    evaluate_ipv4_firewall, evaluate_ipv6_firewall, DnsRecord, FirewallAction, FirewallProto,
    HostState,
};
use crate::model::{
    ArpEntry, Device, DeviceId, Ipv4Cidr, Ipv6Cidr, LinkId, MacAddr, MacTableEntry, RouteNextHop,
    StaticRoute, SwitchPortMode, Topology,
};
use crate::packet::{
    ArpOp, ArpPacket, DhcpOp, DhcpPacket, DnsOp, DnsPacket, Dot1QTag, EthernetFrame, IcmpPacket,
    Ipv4Packet, Ipv6Packet, L2Payload, L3Payload, MplsLabel, ServiceProto, ETHERTYPE_ARP,
    ETHERTYPE_EAPOL, ETHERTYPE_IPV4, ETHERTYPE_IPV6, ETHERTYPE_LLDP, ETHERTYPE_MPLS,
};
use crate::protocols::firewall_policy::{evaluate_junos_firewall_v4, evaluate_junos_firewall_v6};
use crate::protocols::security::{
    protocol_label, zone_if_matches, SecurityPolicyAction,
};
use crate::protocols::services::{
    apply_destination_nat, apply_destination_static_nat, apply_source_nat_with_zones,
};
use crate::protocols::types::{
    FirewallActionKind, FirewallMatchProto, JunosDhcpLease, LldpNeighbor, MplsAction, NatKind,
    RouteNextHopV6, RoutingProtocol, StpState,
};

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

#[derive(Debug, Clone)]
struct PendingIpPacket {
    egress_if: String,
    egress_vlan: Option<u16>,
    mpls_labels: Vec<MplsLabel>,
    ip_packet: Ipv4Packet,
    l3_data_bytes: Option<u16>,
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
    pending_arp: BTreeMap<(DeviceId, Ipv4Addr), Vec<PendingIpPacket>>,
    local_originated_flows: BTreeMap<(DeviceId, Ipv4Addr, Ipv4Addr, u8, u16, u16), usize>,
    pub trace_log: Vec<PacketTraceRecord>,
    pub active_animations: Vec<InFlightPacket>,
    captured_icmp_replies: Vec<(DeviceId, u16, u16, Ipv4Addr, IcmpPacket)>,
    captured_icmpv6_replies: Vec<(DeviceId, Ipv6Addr, IcmpPacket)>,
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
            local_originated_flows: BTreeMap::new(),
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
        self.local_originated_flows.clear();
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
        let pkt = Ipv4Packet {
            src_ip: Ipv4Addr::UNSPECIFIED,
            dst_ip,
            ttl: 64,
            protocol: 1,
            payload: L3Payload::Icmp(IcmpPacket::EchoRequest {
                id: 0x4444,
                seq: 0,
            }),
        };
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

    fn alloc_frame_id(&mut self) -> u64 {
        let id = self.next_frame_id;
        self.next_frame_id += 1;
        id
    }

    fn alloc_trace_id(&mut self) -> u64 {
        let id = self.next_trace_id;
        self.next_trace_id += 1;
        id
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
        if let Some(sip) = source_ip {
            let owns = topo.devices.get(&src_dev).is_some_and(|d| {
                d.primary_l3_ips().iter().any(|(_, c)| c.addr == sip)
                    || d.vrrp_groups.iter().any(|v| v.is_master && v.virtual_ip == sip)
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
        let pkt_src = source_ip.unwrap_or(Ipv4Addr::UNSPECIFIED);

        if self.mode == SimMode::Simulation {
            let pkt = Ipv4Packet {
                src_ip: pkt_src,
                dst_ip,
                ttl: ttl.max(1),
                protocol: 1,
                payload: L3Payload::Icmp(IcmpPacket::EchoRequest { id: 0x1000, seq: 0 }),
            };
            let lines = match self.originate_ip_packet_in_vrf_with_size(topo, src_dev, vrf, pkt, data_bytes) {
                Ok(()) => vec![
                    format!("PING {dst_ip}: 56 data bytes"),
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

        let mut lines = vec![format!("PING {dst_ip}: 56 data bytes")];
        let mut received = 0u16;

        for seq in 0..count {
            self.captured_icmp_replies.clear();
            let icmp_id = 0x1000;
            let pkt = Ipv4Packet {
                src_ip: pkt_src,
                dst_ip,
                ttl: ttl.max(1),
                protocol: 1,
                payload: L3Payload::Icmp(IcmpPacket::EchoRequest { id: icmp_id, seq }),
            };
            if let Err(err) = self.originate_ip_packet_in_vrf_with_size(topo, src_dev, vrf, pkt, data_bytes) {
                lines.push(format!("ping: sendto: {err}"));
                continue;
            }
            self.drain_queue(topo, 256);

            let got_reply = self.captured_icmp_replies.iter().find(|(d, _, _, _, p)| {
                *d == src_dev
                    && matches!(
                        p,
                        IcmpPacket::EchoReply {
                            id,
                            seq: s
                        } if *id == icmp_id && *s == seq
                    )
            });
            if got_reply.is_some() {
                received += 1;
                lines.push(format!(
                    "64 bytes from {dst_ip}: icmp_seq={seq} ttl=64 time=1.2 ms"
                ));
            } else if let Some((_, _, _, responder, err_icmp)) =
                self.captured_icmp_replies.iter().find(|(d, _, _, _, p)| {
                    *d == src_dev
                        && matches!(
                            p,
                            IcmpPacket::DestUnreachable | IcmpPacket::TimeExceeded
                        )
                })
            {
                match err_icmp {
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
        self.run_ping_v6_with_options(topo, src_dev, dst_ip, count, 64, None)
    }

    pub fn run_ping_v6_with_options(
        &mut self,
        topo: &mut Topology,
        src_dev: DeviceId,
        dst_ip: Ipv6Addr,
        count: u16,
        hop_limit: u8,
        source_ip: Option<Ipv6Addr>,
    ) -> PingResultV6 {
        self.run_ping_v6_with_all_options(topo, src_dev, dst_ip, count, hop_limit, source_ip, None)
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
        if let Some(sip) = source_ip {
            let owns = topo
                .devices
                .get(&src_dev)
                .is_some_and(|d| d.primary_l3_ipv6s().iter().any(|(_, c)| c.addr == sip));
            if !owns {
                return PingResultV6 {
                    target: dst_ip,
                    sent: 0,
                    received: 0,
                    lines: vec![format!("PING: bind: Can't assign requested address ({sip})")],
                };
            }
        }
        let pkt_src = source_ip.unwrap_or(Ipv6Addr::UNSPECIFIED);

        if self.mode == SimMode::Simulation {
            let pkt = Ipv6Packet {
                src_ip: pkt_src,
                dst_ip,
                hop_limit: hop_limit.max(1),
                next_header: 58,
                payload: L3Payload::Icmp(IcmpPacket::EchoRequest { id: 0x1600, seq: 0 }),
            };
            let lines = match self.originate_ipv6_packet_with_size(topo, src_dev, pkt, data_bytes) {
                Ok(()) => vec![
                    format!("Pinging {dst_ip} with 32 bytes of data:"),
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

        let mut lines = vec![format!("Pinging {dst_ip} with 32 bytes of data:")];
        let mut received = 0u16;
        self.captured_icmpv6_replies.clear();

        for seq in 0..count {
            let icmp_id = 0x1600;
            let pkt = Ipv6Packet {
                src_ip: pkt_src,
                dst_ip,
                hop_limit: hop_limit.max(1),
                next_header: 58,
                payload: L3Payload::Icmp(IcmpPacket::EchoRequest { id: icmp_id, seq }),
            };
            if let Err(err) = self.originate_ipv6_packet_with_size(topo, src_dev, pkt, data_bytes) {
                lines.push(format!("PING: transmit failed: {err}"));
                continue;
            }
            self.drain_queue(topo, 256);

            let got_reply = self.captured_icmpv6_replies.iter().find(|(d, _, p)| {
                *d == src_dev
                    && matches!(p, IcmpPacket::EchoReply { id, seq: s } if *id == icmp_id && *s == seq)
            });
            if got_reply.is_some() {
                received += 1;
                lines.push(format!(
                    "64 bytes from {dst_ip}: icmp_seq={seq} hlim=64 time=1.2 ms"
                ));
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

    pub fn run_traceroute_v6(
        &mut self,
        topo: &mut Topology,
        src_dev: DeviceId,
        dst_ip: Ipv6Addr,
        max_hops: u8,
    ) -> TracerouteResultV6 {
        self.run_traceroute_v6_with_source(topo, src_dev, dst_ip, max_hops, None)
    }

    pub fn run_traceroute_v6_with_source(
        &mut self,
        topo: &mut Topology,
        src_dev: DeviceId,
        dst_ip: Ipv6Addr,
        max_hops: u8,
        source_ip: Option<Ipv6Addr>,
    ) -> TracerouteResultV6 {
        let pkt_src = source_ip.unwrap_or(Ipv6Addr::UNSPECIFIED);
        if self.mode == SimMode::Simulation {
            let pkt = Ipv6Packet {
                src_ip: pkt_src,
                dst_ip,
                hop_limit: 1,
                next_header: 58,
                payload: L3Payload::Icmp(IcmpPacket::EchoRequest { id: 0x2600, seq: 1 }),
            };
            let _ = self.originate_ipv6_packet(topo, src_dev, pkt);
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
            let pkt = Ipv6Packet {
                src_ip: pkt_src,
                dst_ip,
                hop_limit: ttl,
                next_header: 58,
                payload: L3Payload::Icmp(IcmpPacket::EchoRequest {
                    id: 0x2600,
                    seq: ttl as u16,
                }),
            };
            if self.originate_ipv6_packet(topo, src_dev, pkt).is_err() {
                hops.push(TracerouteHopV6 {
                    ttl,
                    responder: None,
                    rtt_ms: 0.0,
                });
                break;
            }
            self.drain_queue(topo, 256);
            if let Some((_, responder, icmp)) = self
                .captured_icmpv6_replies
                .iter()
                .find(|(d, _, _)| *d == src_dev)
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
        let pkt_src = source_ip.unwrap_or(Ipv4Addr::UNSPECIFIED);
        if self.mode == SimMode::Simulation {
            let pkt = Ipv4Packet {
                src_ip: pkt_src,
                dst_ip,
                ttl: 1,
                protocol: 1,
                payload: L3Payload::Icmp(IcmpPacket::EchoRequest { id: 0x2000, seq: 1 }),
            };
            let _ = self.originate_ip_packet_in_vrf(topo, src_dev, vrf, pkt);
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
            let pkt = Ipv4Packet {
                src_ip: pkt_src,
                dst_ip,
                ttl,
                protocol: 1,
                payload: L3Payload::Icmp(IcmpPacket::EchoRequest {
                    id: 0x2000,
                    seq: ttl as u16,
                }),
            };
            if self.originate_ip_packet_in_vrf(topo, src_dev, vrf, pkt).is_err() {
                hops.push(TracerouteHop {
                    ttl,
                    responder: None,
                    rtt_ms: 0.0,
                });
                break;
            }
            self.drain_queue(topo, 256);

            if let Some((_, _, _, responder, icmp)) =
                self.captured_icmp_replies.iter().find(|(d, _, _, _, _)| *d == src_dev)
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

        let pkt = Ipv4Packet {
            src_ip: Ipv4Addr::UNSPECIFIED,
            dst_ip,
            ttl: 64,
            protocol: 6,
            payload: L3Payload::HttpProbe {
                src_port: 54321,
                dst_port: port,
                is_reply: false,
                path: path.to_string(),
                status_code: 0,
            },
        };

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
            let nat_translated_ip = topo.devices.values().find_map(|d| {
                d.nat_rules.iter().find_map(|r| match r.kind {
                    NatKind::Destination
                        if r.dst_match.is_some_and(|dm| dm.contains(responder_ip))
                            && r.dst_port.is_none_or(|dp| dp == port) =>
                    {
                        Some(r.translated_ip)
                    }
                    NatKind::StaticOneToOne if r.translated_ip == responder_ip => {
                        Some(r.src_match.addr)
                    }
                    _ => None,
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
            L2Payload::Ipv4(Ipv4Packet {
                src_ip: Ipv4Addr::UNSPECIFIED,
                dst_ip: Ipv4Addr::BROADCAST,
                ttl: 64,
                protocol: 17,
                payload: L3Payload::Dhcp(DhcpPacket {
                    op: DhcpOp::Discover,
                    client_mac,
                    offered_ip: None,
                    prefix_len: 24,
                    gateway: None,
                    dns: None,
                    server_ip: None,
                }),
            }),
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

        // Send DHCP Request -> Ack
        self.captured_dhcp_replies.clear();
        let req = EthernetFrame::new(
            self.alloc_frame_id(),
            client_mac,
            MacAddr::BROADCAST,
            None,
            ETHERTYPE_IPV4,
            L2Payload::Ipv4(Ipv4Packet {
                src_ip: Ipv4Addr::UNSPECIFIED,
                dst_ip: Ipv4Addr::BROADCAST,
                ttl: 64,
                protocol: 17,
                payload: L3Payload::Dhcp(DhcpPacket {
                    op: DhcpOp::Request,
                    client_mac,
                    offered_ip: Some(offered_ip),
                    prefix_len: offer_pkt.prefix_len,
                    gateway: offer_pkt.gateway,
                    dns: offer_pkt.dns,
                    server_ip: Some(srv_ip),
                }),
            }),
        );
        self.enqueue_egress(topo, client_dev, if_name, req);
        self.drain_queue(topo, 256);

        let cidr = Ipv4Cidr::new(offered_ip, offer_pkt.prefix_len)?;
        if let Some(dev) = topo.devices.get_mut(&client_dev) {
            if let Some(h) = &mut dev.host {
                if if_name == "wlan0" {
                    h.wlan_ip = Some(cidr);
                } else {
                    h.eth0_ip = Some(cidr);
                }
                if offer_pkt.gateway.is_some() {
                    h.gateway = offer_pkt.gateway;
                }
                if offer_pkt.dns.is_some() {
                    h.dns = offer_pkt.dns;
                }
                h.dhcp_server_ip = Some(srv_ip);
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
            let pkt = Ipv4Packet {
                src_ip: Ipv4Addr::UNSPECIFIED,
                dst_ip: server_ip,
                ttl: 64,
                protocol: 17,
                payload: L3Payload::Dhcp(DhcpPacket {
                    op: DhcpOp::Release,
                    client_mac,
                    offered_ip: None,
                    prefix_len: 24,
                    gateway: None,
                    dns: None,
                    server_ip: Some(server_ip),
                }),
            };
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

        let pkt = Ipv4Packet {
            src_ip: Ipv4Addr::UNSPECIFIED,
            dst_ip: dns_ip,
            ttl: 64,
            protocol: 17,
            payload: L3Payload::Dns(DnsPacket {
                op: DnsOp::Query,
                hostname: hostname.to_string(),
                ipv4: None,
                ipv6: None,
            }),
        };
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
        let pkt = Ipv4Packet {
            src_ip: Ipv4Addr::UNSPECIFIED,
            dst_ip: dns_ip,
            ttl: 64,
            protocol: 17,
            payload: L3Payload::Dns(DnsPacket {
                op: DnsOp::Register,
                hostname: hostname.to_string(),
                ipv4,
                ipv6,
            }),
        };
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
        self.captured_service_replies.clear();

        let ip_proto = if proto.is_udp() { 17 } else { 6 };
        let pkt = Ipv4Packet {
            src_ip: Ipv4Addr::UNSPECIFIED,
            dst_ip,
            ttl: 64,
            protocol: ip_proto,
            payload: L3Payload::ServiceProbe {
                proto,
                src_port: 51000,
                dst_port,
                is_reply: false,
                detail: detail.to_string(),
                ok: false,
            },
        };
        self.originate_ip_packet(topo, src_dev, pkt)?;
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
                    let pkt = Ipv4Packet {
                        src_ip: Ipv4Addr::UNSPECIFIED,
                        dst_ip,
                        ttl: ttl.max(1),
                        protocol: 6,
                        payload: L3Payload::HttpProbe {
                            src_port,
                            dst_port,
                            is_reply: false,
                            path: "/".into(),
                            status_code: 0,
                        },
                    };
                    self.originate_ip_packet(topo, src_dev, pkt)?;
                    sent += 1;
                }
                "TCP" | "UDP" => {
                    let sp = if proto_name == "TCP" {
                        ServiceProto::Tcp
                    } else {
                        ServiceProto::Udp
                    };
                    let pkt = Ipv4Packet {
                        src_ip: Ipv4Addr::UNSPECIFIED,
                        dst_ip,
                        ttl: ttl.max(1),
                        protocol: if sp.is_udp() { 17 } else { 6 },
                        payload: L3Payload::ServiceProbe {
                            proto: sp,
                            src_port,
                            dst_port,
                            is_reply: false,
                            detail: format!("Custom {proto_name} seq={seq}"),
                            ok: false,
                        },
                    };
                    self.originate_ip_packet(topo, src_dev, pkt)?;
                    sent += 1;
                }
                _ => {
                    let pkt = Ipv4Packet {
                        src_ip: Ipv4Addr::UNSPECIFIED,
                        dst_ip,
                        ttl: ttl.max(1),
                        protocol: 1,
                        payload: L3Payload::Icmp(IcmpPacket::EchoRequest { id: 0x3333, seq }),
                    };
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
            let disabled = dev
                .junos
                .as_ref()
                .and_then(|j| {
                    j.active
                        .get_path(&["protocols".into(), "lldp".into(), "disable".into()])
                })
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
            MacAddr::BROADCAST,
            None,
            ETHERTYPE_IPV6,
            L2Payload::Ipv6(Ipv6Packet {
                src_ip: src_ll,
                dst_ip: Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 2),
                hop_limit: 255,
                next_header: 58,
                payload: L3Payload::Ndp {
                    is_ra: false,
                    is_rs: true,
                    is_ns: false,
                    is_na: false,
                    target: Ipv6Addr::UNSPECIFIED,
                    prefix: None,
                    mac: Some(client_mac),
                },
            }),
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
        let pkt = Ipv4Packet {
            src_ip: Ipv4Addr::UNSPECIFIED,
            dst_ip: ctrl_ip,
            ttl: 64,
            protocol: 17,
            payload: L3Payload::Capwap {
                op: "Join-Request".into(),
                ap_name,
                ok: false,
            },
        };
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
        mut pkt: Ipv4Packet,
        data_bytes: Option<u16>,
    ) -> Result<(), String> {
        let dev = topo
            .devices
            .get(&src_dev)
            .ok_or_else(|| "Source device not found".to_string())?;

        // Check if destination is local on this device -> respond locally unless lo0 filter drops it
        if dev
            .primary_l3_ips()
            .iter()
            .any(|(ifn, c)| {
                c.addr == pkt.dst_ip
                    && dev
                        .interfaces
                        .get(ifn)
                        .is_some_and(|i| i.routing_instance.as_deref() == vrf)
            })
        {
            let lo0_action = dev
                .interfaces
                .get("lo0")
                .and_then(|i| i.filter_input.as_ref())
                .and_then(|fname| dev.firewall_filters.get(fname).map(|flt| (fname.clone(), flt.clone())));
            if let Some((fname, filter)) = lo0_action {
                let (fp, sp, dp) = classify_l3_for_firewall_proto(&pkt.payload);
                let src = if pkt.src_ip.is_unspecified() {
                    pkt.dst_ip
                } else {
                    pkt.src_ip
                };
                if let Some(mdev) = topo.devices.get_mut(&src_dev) {
                    let act = evaluate_junos_firewall_v4(
                        &filter,
                        &mut mdev.firewall_counters,
                        src,
                        pkt.dst_ip,
                        fp,
                        sp,
                        dp,
                    );
                    if act != FirewallActionKind::Accept {
                        if act == FirewallActionKind::Reject {
                            self.captured_icmp_replies.push((
                                src_dev,
                                0,
                                0,
                                pkt.dst_ip,
                                IcmpPacket::DestUnreachable,
                            ));
                        }
                        return Err(format!("Local traffic blocked by lo0 filter '{fname}'"));
                    }
                }
            }
            if let L3Payload::Icmp(IcmpPacket::EchoRequest { id, seq }) = &pkt.payload {
                self.captured_icmp_replies.push((
                    src_dev,
                    *id,
                    *seq,
                    pkt.dst_ip,
                    IcmpPacket::EchoReply { id: *id, seq: *seq },
                ));
                return Ok(());
            }
            return Err("Destination is a local interface on this host".into());
        }

        let route = match resolve_route_with_hash(dev, vrf, pkt.dst_ip, compute_flow_hash(&pkt)) {
            Some(RouteResolution::Forward(r)) => r,
            Some(RouteResolution::Discard) => {
                return Err("Packet discarded by static discard route".into());
            }
            Some(RouteResolution::Reject) => {
                return Err(format!(
                    "Destination {} unreachable (static reject route)",
                    pkt.dst_ip
                ));
            }
            None => return Err(format!("No route to host {}", pkt.dst_ip)),
        };

        if pkt.src_ip == Ipv4Addr::UNSPECIFIED {
            pkt.src_ip = route.src_ip;
        }

        // Evaluate Junos egress interface firewall filter on locally originated IPv4 packets
        let egress_flt = dev
            .interfaces
            .get(&route.egress_if)
            .and_then(|i| i.filter_output.as_ref())
            .and_then(|fname| {
                dev.firewall_filters
                    .get(fname)
                    .map(|flt| (fname.clone(), flt.clone()))
            });
        if let Some((fname, filter)) = egress_flt {
            let (fp, sp, dp) = classify_l3_for_firewall_proto(&pkt.payload);
            if let Some(mdev) = topo.devices.get_mut(&src_dev) {
                let act = evaluate_junos_firewall_v4(
                    &filter,
                    &mut mdev.firewall_counters,
                    pkt.src_ip,
                    pkt.dst_ip,
                    fp,
                    sp,
                    dp,
                );
                if act != FirewallActionKind::Accept {
                    if act == FirewallActionKind::Reject
                        && !matches!(
                            pkt.payload,
                            L3Payload::Icmp(
                                IcmpPacket::DestUnreachable | IcmpPacket::TimeExceeded
                            )
                        )
                    {
                        self.captured_icmp_replies.push((
                            src_dev,
                            0,
                            0,
                            pkt.src_ip,
                            IcmpPacket::DestUnreachable,
                        ));
                    }
                    return Err(format!(
                        "Junos egress firewall '{fname}' on {} {:?} {} -> {}",
                        route.egress_if, act, pkt.src_ip, pkt.dst_ip
                    ));
                }
            }
        }

        // Track locally originated flows so reverse SNAT on this device never hijacks our own return traffic
        let (nat_proto, nat_sp, nat_dp) = extract_l3_nat_tuple(&pkt.payload);
        *self
            .local_originated_flows
            .entry((src_dev, pkt.src_ip, pkt.dst_ip, nat_proto, nat_sp, nat_dp))
            .or_insert(0) += 1;

        self.send_routed_packet_with_size(topo, src_dev, route, pkt, data_bytes);
        Ok(())
    }

    fn send_routed_packet_with_size(
        &mut self,
        topo: &mut Topology,
        dev_id: DeviceId,
        route: RouteMatch,
        pkt: Ipv4Packet,
        data_bytes: Option<u16>,
    ) {
        let mpls_labels = make_mpls_stack(&route.mpls_push_labels);
        if is_svi_if(&route.egress_if) {
            let Some((svi_mac, arp_mac)) = topo.devices.get(&dev_id).and_then(|dev| {
                let svi = dev.interfaces.get(&route.egress_if)?;
                if !svi.is_up() {
                    return None;
                }
                Some((svi.mac, dev.arp_table.get(&route.next_hop_ip).map(|a| a.mac)))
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
                frame.l3_data_bytes = data_bytes;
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
                    data_bytes,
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
            let mut frame = EthernetFrame::new(
                self.alloc_frame_id(),
                src_mac,
                MacAddr::BROADCAST,
                None,
                if mpls_labels.is_empty() {
                    ETHERTYPE_IPV4
                } else {
                    ETHERTYPE_MPLS
                },
                L2Payload::Ipv4(pkt),
            );
            frame.mpls_labels = mpls_labels;
            frame.l3_data_bytes = data_bytes;
            self.enqueue_egress(topo, dev_id, &phys_if, frame);
            return;
        }

        if let Some(arp) = dev.arp_table.get(&route.next_hop_ip) {
            let frame_id = self.alloc_frame_id();
            let mut frame = EthernetFrame::new(
                frame_id,
                src_mac,
                arp.mac,
                route.egress_vlan.map(|vid| Dot1QTag { vid, pcp: 0 }),
                if mpls_labels.is_empty() {
                    ETHERTYPE_IPV4
                } else {
                    ETHERTYPE_MPLS
                },
                L2Payload::Ipv4(pkt),
            );
            frame.mpls_labels = mpls_labels;
            frame.l3_data_bytes = data_bytes;
            self.enqueue_egress(topo, dev_id, &phys_if, frame);
        } else {
            // Queue packet and broadcast ARP Request
            self.pending_arp
                .entry((dev_id, route.next_hop_ip))
                .or_default()
                .push(PendingIpPacket {
                    egress_if: phys_if.clone(),
                    egress_vlan: route.egress_vlan,
                    mpls_labels,
                    ip_packet: pkt,
                    l3_data_bytes: data_bytes,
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
        // Map LAG bundle interface (aeX) onto first active, unblocked physical member
        let resolved_if = if from_if.starts_with("ae") {
            let phys = topo.devices.get(&from_dev).and_then(|d| {
                d.lag_members
                    .iter()
                    .find(|(p, ae)| {
                        ae.as_str() == from_if
                            && d.interfaces.get(*p).is_some_and(|i| i.is_up())
                            && d.stp_ports
                                .get(*p)
                                .is_none_or(|s| s.state == StpState::Forwarding)
                    })
                    .map(|(p, _)| p.clone())
            });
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
                    let client_vid = h
                        .wlan_ssid
                        .as_ref()
                        .and_then(|s| ac_ref.and_then(|ac| ac.wlans.iter().find(|w| &w.ssid == s)))
                        .map(|w| w.vlan_id)
                        .unwrap_or(1);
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

        if resolved_if.starts_with("st0.") {
            let Some(dev) = topo.devices.get(&from_dev) else {
                return;
            };
            let Some(vpn) = dev.security.ipsec_vpns.values().find(|v| {
                v.established && v.bind_interface.as_deref() == Some(resolved_if.as_str())
            }) else {
                return;
            };
            let Some(gw_name) = &vpn.ike_gateway else {
                return;
            };
            let Some(gw) = dev.security.ike_gateways.get(gw_name) else {
                return;
            };
            let Some(peer_outer_ip) = gw.address else {
                return;
            };
            if let Some(ext_if) = &gw.external_interface {
                let ext_norm = crate::protocols::security::normalize_zone_if_name(ext_if);
                if !dev
                    .interfaces
                    .get(ext_if.as_str())
                    .or_else(|| dev.interfaces.get(&ext_norm))
                    .is_some_and(|i| i.is_up())
                {
                    return;
                }
            }
            if resolve_route(dev, None, peer_outer_ip).is_none() {
                return;
            }
            let my_ips: Vec<Ipv4Addr> = dev.primary_l3_ips().into_iter().map(|(_, c)| c.addr).collect();
            let peer_target = topo.devices.values().find_map(|pdev| {
                if pdev.id == from_dev {
                    return None;
                }
                let owns_peer_ip = pdev
                    .primary_l3_ips()
                    .iter()
                    .any(|(_, c)| c.addr == peer_outer_ip);
                if !owns_peer_ip {
                    return None;
                }
                let pvpn = pdev.security.ipsec_vpns.values().find(|pv| {
                    pv.established
                        && pv.ike_gateway.as_deref().is_some_and(|pg_name| {
                            pdev.security
                                .ike_gateways
                                .get(pg_name)
                                .is_some_and(|pgw| {
                                    pgw.address.is_some_and(|a| my_ips.contains(&a))
                                })
                        })
                })?;
                let p_st_if = pvpn.bind_interface.as_ref()?;
                let p_iface = pdev.interfaces.get(p_st_if)?;
                if !p_iface.is_up() {
                    return None;
                }
                Some((pdev.id, p_st_if.clone(), p_iface.mac))
            });
            if let Some((peer_dev, peer_st_if, peer_st_mac)) = peer_target {
                let mut tun_frame = frame;
                tun_frame.dst_mac = peer_st_mac;
                if let Some(ext_if) = &gw.external_interface {
                    let ext_phys = physical_if_name(ext_if);
                    if let Some((link_id, link_peer, _)) = topo.peer_of(from_dev, ext_phys) {
                        if link_peer == peer_dev && topo.links.get(&link_id).is_some_and(|l| l.up) {
                            self.active_animations.push(InFlightPacket {
                                frame: tun_frame.clone(),
                                link_id,
                                from_dev,
                                to_dev: peer_dev,
                                to_if: peer_st_if.clone(),
                                progress: 0.0,
                            });
                        }
                    }
                }
                self.queue.push_back(QueuedDelivery {
                    to_dev: peer_dev,
                    to_if: peer_st_if,
                    frame: tun_frame,
                });
            }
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
        self.trace_log.push(rec.clone());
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
        if in_if == "wlan0" {
            // Look up client's SSID VLAN on adopted AC
            let ac_ref = dev
                .ap
                .as_ref()
                .and_then(|ap| ap.adopted_by)
                .and_then(|ac_id| topo.devices.get(&ac_id))
                .and_then(|d| d.ac.as_ref());
            let mut ssid_vlan = 1u16;
            if let Some(ac) = ac_ref {
                if let Some(client) = topo.devices.values().find(|d| {
                    d.interfaces
                        .get("wlan0")
                        .is_some_and(|i| i.mac == frame.src_mac)
                }) {
                    if let Some(ssid) = client.host.as_ref().and_then(|h| h.wlan_ssid.as_ref()) {
                        if let Some(w) = ac.wlans.iter().find(|w| &w.ssid == ssid) {
                            ssid_vlan = w.vlan_id;
                        }
                    }
                }
            }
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
                let c_vid = h
                    .wlan_ssid
                    .as_ref()
                    .and_then(|s| ac_ref.and_then(|ac| ac.wlans.iter().find(|w| &w.ssid == s)))
                    .map(|w| w.vlan_id)
                    .unwrap_or(1);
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
                let ssid_vid = h
                    .wlan_ssid
                    .as_ref()
                    .and_then(|s| ac_ref.and_then(|ac| ac.wlans.iter().find(|w| &w.ssid == s)))
                    .map(|w| w.vlan_id)
                    .unwrap_or(1);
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

        // Enforce STP Blocking state on ingress
        if dev
            .stp_ports
            .get(in_if)
            .is_some_and(|s| s.state == StpState::Blocking)
        {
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

        // Enforce Port Security (mac-limit / allowed-mac / static-mac / shutdown action)
        if let Some(ps) = dev.port_security.get(in_if) {
            let static_ok = (ps.static_macs.is_empty() && ps.allowed_macs.is_empty())
                || ps.allowed_macs.contains(&frame.src_mac)
                || ps.static_macs.get(&frame.src_mac) == Some(&vlan_id);
            let distinct_on_port = dev
                .mac_table
                .iter()
                .filter(|((_, m), e)| {
                    (e.interface == in_if || e.interface == logical_in) && *m != frame.src_mac
                })
                .count();
            let over_limit = ps.mac_limit > 0
                && !dev.mac_table.contains_key(&(vlan_id, frame.src_mac))
                && distinct_on_port >= ps.mac_limit;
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

        // L2 Lookup: Unicast or Flood within VLAN
        let dst_entry = topo
            .devices
            .get(&dev.id)
            .and_then(|d| d.mac_table.get(&(vlan_id, frame.dst_mac)))
            .map(|e| e.interface.clone());

        if let Some(out_if) = dst_entry {
            if out_if == in_if || out_if == logical_in {
                decisions.push("Split-horizon: dst MAC is on ingress port, dropped".into());
                return;
            }
            // Resolve aeX bundle to first active, unblocked physical member
            let target_phys = if out_if.starts_with("ae") {
                dev.lag_members
                    .iter()
                    .find(|(p, ae)| {
                        ae.as_str() == out_if
                            && dev.interfaces.get(*p).is_some_and(|i| i.is_up())
                            && dev
                                .stp_ports
                                .get(*p)
                                .is_none_or(|s| s.state == StpState::Forwarding)
                    })
                    .map(|(p, _)| p.clone())
            } else {
                Some(out_if.clone())
            };
            if let Some(phys_out) = target_phys {
                if dev
                    .stp_ports
                    .get(&phys_out)
                    .is_some_and(|s| s.state == StpState::Blocking)
                {
                    decisions.push(format!("STP Blocking: suppressed egress to {phys_out}"));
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
                if dev
                    .stp_ports
                    .get(cand_name)
                    .is_some_and(|s| s.state == StpState::Blocking)
                {
                    continue;
                }
                let eff_egress = if let Some(ae) = dev.lag_members.get(cand_name) {
                    if ae == &logical_in || !flooded_lags.insert(ae.clone()) {
                        continue;
                    }
                    dev.interfaces.get(ae).unwrap_or(cand_if)
                } else {
                    cand_if
                };
                if let Some(tagged) = build_egress_l2_frame(frame, eff_egress, vlan_id) {
                    outputs.push((cand_name.clone(), tagged));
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

        // Handle MPLS label-switched frames before IP inspection
        if (frame.ethertype == ETHERTYPE_MPLS || !frame.mpls_labels.is_empty())
            && !frame.mpls_labels.is_empty()
        {
            let mut stack = frame.mpls_labels.clone();
            let top = stack.remove(0);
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
                                .get(&effective_if)
                                .and_then(|i| i.ipv4.first())
                                .map(|c| c.addr)
                                .or_else(|| dev.primary_l3_ips().first().map(|(_, c)| c.addr))
                                .unwrap_or(Ipv4Addr::UNSPECIFIED);
                            if !src_ip.is_unspecified() {
                                let te_pkt = Ipv4Packet {
                                    src_ip,
                                    dst_ip: pkt.src_ip,
                                    ttl: 64,
                                    protocol: 1,
                                    payload: L3Payload::Icmp(IcmpPacket::TimeExceeded),
                                };
                                let _ = self.forward_ip_from_device_in_vrf(
                                    topo, dev, None, te_pkt, decisions, outputs,
                                );
                            }
                        }
                        return;
                    }
                    decisions.push(format!(
                        "MPLS Swap label {} -> {} via {} ({})",
                        top.label, out_label, egress_if, next_hop_ip
                    ));
                    let mut out_stack = Vec::with_capacity(stack.len() + 1);
                    out_stack.push(MplsLabel {
                        label: *out_label,
                        exp: 0,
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
                            frame.l3_data_bytes,
                            decisions,
                            outputs,
                        );
                    }
                    return;
                }
                MplsAction::Pop {
                    next_hop_ip,
                    egress_if,
                } => {
                    decisions.push(format!(
                        "MPLS Pop/PHP label {} -> forwarding via {} ({})",
                        top.label, egress_if, next_hop_ip
                    ));
                    if let L2Payload::Ipv4(pkt) = &frame.payload {
                        self.forward_mpls_frame(
                            topo,
                            dev,
                            egress_if,
                            *next_hop_ip,
                            stack,
                            pkt.clone(),
                            frame.l3_data_bytes,
                            decisions,
                            outputs,
                        );
                    }
                    return;
                }
                MplsAction::PopVrf { vrf_name, .. } => {
                    decisions.push(format!(
                        "MPLS Pop VPN label {} -> VRF '{vrf_name}' IPv4 lookup",
                        top.label
                    ));
                    if let L2Payload::Ipv4(pkt) = &frame.payload {
                        if let Err(err) = self.forward_ip_from_device_in_vrf_with_size(
                            topo,
                            dev,
                            Some(vrf_name.as_str()),
                            pkt.clone(),
                            frame.l3_data_bytes,
                            decisions,
                            outputs,
                        ) {
                            *dropped_reason = Some(err);
                        }
                    }
                    return;
                }
            }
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
        match &frame.payload {
            L2Payload::Arp(arp) => {
                // Record sender in ARP table
                if let Some(mdev) = topo.devices.get_mut(&dev.id) {
                    mdev.arp_table.insert(
                        arp.sender_ip,
                        ArpEntry {
                            ip: arp.sender_ip,
                            mac: arp.sender_mac,
                            interface: logical_if.to_string(),
                        },
                    );
                }

                match arp.op {
                    ArpOp::Request => {
                        let explicit_proxy_arp = !dev.security.proxy_arp_entries.is_empty()
                            || dev.interfaces.values().any(|i| i.proxy_arp);
                        let nat_owns_ip = dev.nat_rules.iter().any(|n| {
                            (matches!(n.kind, NatKind::SourcePat | NatKind::InterfacePat | NatKind::StaticOneToOne)
                                && n.translated_ip == arp.target_ip)
                                || (n.kind == NatKind::Destination
                                    && n.dst_match.is_some_and(|dm| dm.contains(arp.target_ip)))
                        });
                        let proxy_arp_match = if explicit_proxy_arp {
                            dev.security.proxy_arp_entries.iter().any(|pa| {
                                zone_if_matches(&pa.interface, logical_if)
                                    && pa.contains(arp.target_ip)
                            }) || dev
                                .interfaces
                                .get(logical_if)
                                .is_some_and(|i| i.proxy_arp && nat_owns_ip)
                        } else {
                            nat_owns_ip
                        };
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
                        // Flush any pending packets waiting on this next-hop
                        if let Some(pending) = self.pending_arp.remove(&(dev.id, arp.sender_ip)) {
                            for p in pending {
                                let fid = self.alloc_frame_id();
                                let ethertype = if p.mpls_labels.is_empty() {
                                    ETHERTYPE_IPV4
                                } else {
                                    ETHERTYPE_MPLS
                                };
                                let mut base = EthernetFrame::new(
                                    fid,
                                    local_mac,
                                    arp.sender_mac,
                                    None,
                                    ethertype,
                                    L2Payload::Ipv4(p.ip_packet),
                                );
                                base.mpls_labels = p.mpls_labels;
                                base.l3_data_bytes = p.l3_data_bytes;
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
            }
            L2Payload::Ipv4(ip) => {
                let ingress_vrf = dev
                    .interfaces
                    .get(logical_if)
                    .and_then(|i| i.routing_instance.as_deref());

                // Evaluate ingress Junos stateless firewall filter if configured on logical_if
                if let Some(fname) = dev
                    .interfaces
                    .get(logical_if)
                    .and_then(|i| i.filter_input.as_ref())
                {
                    if let Some(filter) = dev.firewall_filters.get(fname) {
                        let (fp, sp, dp) = classify_l3_for_firewall_proto(&ip.payload);
                        let act = if let Some(mdev) = topo.devices.get_mut(&dev.id) {
                            evaluate_junos_firewall_v4(
                                filter,
                                &mut mdev.firewall_counters,
                                ip.src_ip,
                                ip.dst_ip,
                                fp,
                                sp,
                                dp,
                            )
                        } else {
                            FirewallActionKind::Accept
                        };
                        if act != FirewallActionKind::Accept {
                            let msg = format!(
                                "Junos firewall '{fname}' on {logical_if} {:?} {} -> {}",
                                act, ip.src_ip, ip.dst_ip
                            );
                            decisions.push(msg.clone());
                            *dropped_reason = Some(msg);
                            if act == FirewallActionKind::Reject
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
                                    let unreach = Ipv4Packet {
                                        src_ip,
                                        dst_ip: ip.src_ip,
                                        ttl: 64,
                                        protocol: 1,
                                        payload: L3Payload::Icmp(IcmpPacket::DestUnreachable),
                                    };
                                    let _ = self.forward_ip_from_device_in_vrf(
                                        topo, dev, ingress_vrf, unreach, decisions, outputs,
                                    );
                                }
                            }
                            return;
                        }
                    }
                }

                // Handle broadcast/local DHCP packets on client/server PCs & Junos DHCP Server / Relay
                // (Allow unicast relayed DHCP and unicast Release destined elsewhere to be L3-forwarded by transit routers!)
                if let L3Payload::Dhcp(dhcp) = &ip.payload {
                    let dhcp_dst_is_local = dev
                        .l3_ips_in_vrf(ingress_vrf)
                        .iter()
                        .any(|(_, cidr)| cidr.addr == ip.dst_ip)
                        || dev
                            .vrrp_groups
                            .iter()
                            .any(|v| v.is_master && v.virtual_ip == ip.dst_ip);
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
                        let dhcp_allowed = dev.security.allows_host_inbound_service(logical_if, "dhcp")
                            || (dev.dhcp_relay.is_some()
                                && dev.security.allows_host_inbound_service(logical_if, "bootp"));
                        if !dhcp_allowed {
                            let msg = format!(
                                "Security zone host-inbound-traffic denied 'dhcp' on {logical_if} ({} -> {})",
                                ip.src_ip, ip.dst_ip
                            );
                            decisions.push(msg.clone());
                            *dropped_reason = Some(msg);
                            return;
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
                                    if let Some(h) = mdev.host.as_mut() {
                                        if h.services.dhcp.enabled {
                                            let ip_addr = h.services.dhcp.allocate_for(dhcp.client_mac)?;
                                            return Some((
                                                ip_addr,
                                                h.services.dhcp.prefix_len,
                                                h.services.dhcp.gateway,
                                                h.services.dhcp.dns,
                                            ));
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
                                    let offer_ip_pkt = Ipv4Packet {
                                        src_ip: src_srv,
                                        dst_ip: if !ip.dst_ip.is_broadcast() {
                                            dhcp.gateway.unwrap_or(ip.src_ip)
                                        } else {
                                            offered_ip
                                        },
                                        ttl: 64,
                                        protocol: 17,
                                        payload: L3Payload::Dhcp(DhcpPacket {
                                            op: DhcpOp::Offer,
                                            client_mac: dhcp.client_mac,
                                            offered_ip: Some(offered_ip),
                                            prefix_len,
                                            gateway: gw,
                                            dns,
                                            server_ip: Some(src_srv),
                                        }),
                                    };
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
                                                let pkt = Ipv4Packet {
                                                    src_ip: giaddr,
                                                    dst_ip: srv,
                                                    ttl: 64,
                                                    protocol: 17,
                                                    payload: L3Payload::Dhcp(rel_dhcp),
                                                };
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
                                let ack_ip_pkt = Ipv4Packet {
                                    src_ip: srv_ip,
                                    dst_ip: if !ip.dst_ip.is_broadcast() {
                                        dhcp.gateway.unwrap_or(ip.src_ip)
                                    } else {
                                        dhcp.offered_ip.unwrap_or(Ipv4Addr::BROADCAST)
                                    },
                                    ttl: 64,
                                    protocol: 17,
                                    payload: L3Payload::Dhcp(DhcpPacket {
                                        op: DhcpOp::Ack,
                                        client_mac: dhcp.client_mac,
                                        offered_ip: dhcp.offered_ip,
                                        prefix_len: dhcp.prefix_len,
                                        gateway: dhcp.gateway,
                                        dns: dhcp.dns,
                                        server_ip: Some(srv_ip),
                                    }),
                                };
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
                                            let pkt = Ipv4Packet {
                                                src_ip: giaddr,
                                                dst_ip: srv,
                                                ttl: 64,
                                                protocol: 17,
                                                payload: L3Payload::Dhcp(rel_dhcp),
                                            };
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

                // Screen IDS check on zone ingress (skip ip spoofing on DHCP client 0.0.0.0)
                if !self.evaluate_zone_screen(
                    topo,
                    dev,
                    logical_if,
                    ingress_vrf,
                    frame.l3_data_bytes,
                    IpAddr::V4(ip.src_ip),
                    IpAddr::V4(ip.dst_ip),
                    &ip.payload,
                    decisions,
                    dropped_reason,
                ) {
                    return;
                }

                // Reverse NAT check for inbound/return reply packets (5-tuple keyed + protect locally originated flows)
                let (l3_proto, l3_sp, l3_dp) = extract_l3_ports(&ip.payload);
                let (nat_proto, nat_wire_sp, nat_wire_dp) = extract_l3_nat_tuple(&ip.payload);
                let in_zone = dev
                    .security
                    .zone_name_for_interface(logical_if)
                    .map(str::to_string);
                let wire_src_ip = ip.src_ip;
                let wire_dst_ip = ip.dst_ip;
                let wire_sp = l3_sp;
                let wire_dp = l3_dp;
                let mut flow_lookup_dp = wire_dp;
                let mut nat_rewritten: Option<Ipv4Packet> = None;
                if !is_inbound_request(&ip.payload) {
                    let rev_key = if nat_proto == 1 {
                        (ip.dst_ip, ip.src_ip, 1u8, nat_wire_sp, 0u16)
                    } else {
                        (ip.dst_ip, ip.src_ip, nat_proto, nat_wire_dp, nat_wire_sp)
                    };
                    let local_flow_key =
                        (dev.id, rev_key.0, rev_key.1, rev_key.2, rev_key.3, rev_key.4);
                    let is_icmp_err = matches!(
                        ip.payload,
                        L3Payload::Icmp(IcmpPacket::TimeExceeded | IcmpPacket::DestUnreachable)
                    );
                    let matched_local_origin = if is_icmp_err {
                        self.local_originated_flows
                            .iter()
                            .any(|((did, sip, _, p, _, _), &cnt)| {
                                *did == dev.id && *sip == ip.dst_ip && *p == 1 && cnt > 0
                            })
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
                    if !matched_local_origin && !is_icmp_err {
                        if let Some(&orig_src) = dev.nat_sessions.get(&rev_key) {
                            let mut p = ip.clone();
                            p.dst_ip = orig_src;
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
                    let dnat_rev = dev.security.lookup_dnat_reverse(
                        l3_proto,
                        ip.src_ip,
                        l3_sp,
                        post_snat_dst,
                    );
                    if let Some((vip_ip, vip_port)) = dnat_rev {
                        let mut p = nat_rewritten.take().unwrap_or_else(|| ip.clone());
                        let old_src = p.src_ip;
                        p.src_ip = vip_ip;
                        if vip_port != 0 && vip_port != l3_sp {
                            rewrite_l3_ports(&mut p.payload, Some(vip_port), None);
                        }
                        decisions.push(format!(
                            "Destination NAT reverse translation: {old_src} -> {vip_ip}"
                        ));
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
                    if let Some((inside_ip, rule_idx)) = apply_destination_static_nat(
                        &dev.nat_rules,
                        ip.dst_ip,
                        Some(logical_if),
                        in_zone.as_deref(),
                    ) {
                        effective_ip.dst_ip = inside_ip;
                        pending_static_dnat =
                            Some((rule_idx, inside_ip, l3_dp, ip.src_ip, ip.dst_ip, l3_dp));
                        decisions.push(format!(
                            "Static NAT DNAT {} -> {inside_ip}",
                            ip.dst_ip
                        ));
                        dnat_applied = Some((ip.dst_ip, Some(inside_ip), None));
                    } else if is_inbound_request(&ip.payload) && !dev.nat_rules.is_empty() {
                        if let Some((inside_ip, opt_tport, rule_idx)) = apply_destination_nat(
                            &dev.nat_rules,
                            Some(ip.src_ip),
                            ip.dst_ip,
                            (l3_dp != 0).then_some(l3_dp),
                            Some(logical_if),
                            in_zone.as_deref(),
                        ) {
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
                    }
                }
                let ip = &effective_ip;

                // Check if destination IP is one of this device's local IPs (within ingress VRF scope) or active VRRP Master VIP
                let is_local_ip = dev
                    .l3_ips_in_vrf(ingress_vrf)
                    .iter()
                    .any(|(_, cidr)| cidr.addr == ip.dst_ip)
                    || dev
                        .vrrp_groups
                        .iter()
                        .any(|v| v.is_master && v.virtual_ip == ip.dst_ip);

                if is_local_ip {
                    // Enforce SRX zone host-inbound-traffic when configured on this zone/interface
                    if let Some(svc) = host_inbound_service_for_payload(&ip.payload) {
                        if !dev.security.allows_host_inbound_service(logical_if, svc) {
                            let msg = format!(
                                "Security zone host-inbound-traffic denied '{svc}' on {logical_if} ({} -> {})",
                                ip.src_ip, ip.dst_ip
                            );
                            decisions.push(msg.clone());
                            *dropped_reason = Some(msg);
                            return;
                        }
                    }
                    // Enforce Junos lo0 RE input filter if configured
                    if let Some(fname) =
                        dev.interfaces.get("lo0").and_then(|i| i.filter_input.as_ref())
                    {
                        if let Some(filter) = dev.firewall_filters.get(fname) {
                            let (fp, sp, dp) = classify_l3_for_firewall_proto(&ip.payload);
                            let act = if let Some(mdev) = topo.devices.get_mut(&dev.id) {
                                evaluate_junos_firewall_v4(
                                    filter,
                                    &mut mdev.firewall_counters,
                                    ip.src_ip,
                                    ip.dst_ip,
                                    fp,
                                    sp,
                                    dp,
                                )
                            } else {
                                FirewallActionKind::Accept
                            };
                            if act != FirewallActionKind::Accept {
                                let msg = format!(
                                    "Junos lo0 firewall '{fname}' {:?} {} -> {}",
                                    act, ip.src_ip, ip.dst_ip
                                );
                                decisions.push(msg.clone());
                                *dropped_reason = Some(msg);
                                if act == FirewallActionKind::Reject
                                    && !matches!(
                                        ip.payload,
                                        L3Payload::Icmp(
                                            IcmpPacket::DestUnreachable | IcmpPacket::TimeExceeded
                                        )
                                    )
                                {
                                    let unreach = Ipv4Packet {
                                        src_ip: ip.dst_ip,
                                        dst_ip: ip.src_ip,
                                        ttl: 64,
                                        protocol: 1,
                                        payload: L3Payload::Icmp(IcmpPacket::DestUnreachable),
                                    };
                                    let _ = self.forward_ip_from_device_in_vrf(
                                        topo, dev, ingress_vrf, unreach, decisions, outputs,
                                    );
                                }
                                return;
                            }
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
                            let reply_pkt = Ipv4Packet {
                                src_ip: ip.dst_ip,
                                dst_ip: ip.src_ip,
                                ttl: 64,
                                protocol: 1,
                                payload: L3Payload::Icmp(IcmpPacket::EchoReply {
                                    id: *id,
                                    seq: *seq,
                                }),
                            };
                            let _ = self.forward_ip_from_device_in_vrf(
                                topo,
                                dev,
                                ingress_vrf,
                                reply_pkt,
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
                                icmp.clone(),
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
                                let reply_pkt = Ipv4Packet {
                                    src_ip: ip.dst_ip,
                                    dst_ip: ip.src_ip,
                                    ttl: 64,
                                    protocol: 6,
                                    payload: L3Payload::HttpProbe {
                                        src_port: *dst_port,
                                        dst_port: *src_port,
                                        is_reply: true,
                                        path: path.clone(),
                                        status_code: 200,
                                    },
                                };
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
                                    let reply_pkt = Ipv4Packet {
                                        src_ip: ip.dst_ip,
                                        dst_ip: ip.src_ip,
                                        ttl: 64,
                                        protocol: 17,
                                        payload: L3Payload::Dns(DnsPacket {
                                            op: DnsOp::Response,
                                            hostname: dns.hostname.clone(),
                                            ipv4: v4,
                                            ipv6: v6,
                                        }),
                                    };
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
                                                NatKind::StaticOneToOne
                                                    if r.translated_ip == ip.src_ip =>
                                                {
                                                    Some(r.src_match.addr)
                                                }
                                                _ => None,
                                            })
                                        })
                                    });
                                let find_by_ip = |target_ip: Ipv4Addr| {
                                    topo.devices
                                        .values()
                                        .find(|d| {
                                            d.primary_l3_ips()
                                                .iter()
                                                .any(|(_, c)| c.addr == target_ip)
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
                                let reply_pkt = Ipv4Packet {
                                    src_ip: ip.dst_ip,
                                    dst_ip: ip.src_ip,
                                    ttl: 64,
                                    protocol: if proto.is_udp() { 17 } else { 6 },
                                    payload: L3Payload::ServiceProbe {
                                        proto: *proto,
                                        src_port: *dst_port,
                                        dst_port: *src_port,
                                        is_reply: true,
                                        detail: srv_msg,
                                        ok: srv_ok,
                                    },
                                };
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
                                let reply_pkt = Ipv4Packet {
                                    src_ip: ip.dst_ip,
                                    dst_ip: ip.src_ip,
                                    ttl: 64,
                                    protocol: 17,
                                    payload: L3Payload::Capwap {
                                        op: "Join-Ack".into(),
                                        ap_name: ap_name.clone(),
                                        ok: true,
                                    },
                                };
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

                if ip.ttl <= 1 {
                    decisions.push(format!(
                        "TTL expired at {} -> sending ICMP Time Exceeded",
                        dev.name
                    ));
                    let src_ip = dev
                        .interfaces
                        .get(logical_if)
                        .and_then(|i| i.ipv4.first())
                        .map(|c| c.addr)
                        .or_else(|| dev.primary_l3_ips().first().map(|(_, c)| c.addr))
                        .unwrap_or(Ipv4Addr::UNSPECIFIED);
                    let te_pkt = Ipv4Packet {
                        src_ip,
                        dst_ip: ip.src_ip,
                        ttl: 64,
                        protocol: 1,
                        payload: L3Payload::Icmp(IcmpPacket::TimeExceeded),
                    };
                    let _ = self.forward_ip_from_device_in_vrf(
                        topo,
                        dev,
                        ingress_vrf,
                        te_pkt,
                        decisions,
                        outputs,
                    );
                    return;
                }

                let mut fwd = ip.clone();
                fwd.ttl -= 1;

                let ingress_vrf = dev
                    .interfaces
                    .get(logical_if)
                    .and_then(|i| i.routing_instance.as_deref());

                // Compute ECMP flow hash once BEFORE SNAT so policy, interface SNAT, flow session, and forwarding select the exact same egress interface
                let flow_hash = compute_flow_hash(&fwd);
                let (out_if_name, egress_if_ip) =
                    match resolve_route_with_hash(dev, ingress_vrf, fwd.dst_ip, flow_hash) {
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
                let out_zone = out_if_name
                    .as_deref()
                    .and_then(|oif| dev.security.zone_name_for_interface(oif))
                    .map(str::to_string);

                let (fwd_proto, fwd_sp, fwd_dp) = extract_l3_ports(&fwd.payload);
                let orig_src_ip = fwd.src_ip;
                let mut matched_policy_name = String::from("packet-mode");
                let mut matched_log_close = false;
                let mut nat_src_ip = None;
                let is_return_session = !is_inbound_request(&fwd.payload)
                    && if let (Some(fz), Some(tz)) = (in_zone.as_deref(), out_zone.as_deref()) {
                        dev.security
                            .find_matching_flow_session_in_zones(
                                fz,
                                tz,
                                wire_src_ip,
                                wire_dst_ip,
                                fwd_proto,
                                wire_sp,
                                flow_lookup_dp,
                            )
                            .is_some()
                    } else {
                        false
                    };

                // SRX Security Policy enforcement (only when `security policies` are configured)
                if dev.security.has_security_policies {
                    if is_return_session {
                        decisions.push(format!(
                            "Security flow session matched return traffic {} -> {}",
                            fwd.src_ip, fwd.dst_ip
                        ));
                    } else if let (Some(fz), Some(tz)) = (in_zone.as_deref(), out_zone.as_deref()) {
                        let eval = if let Some(mdev) = topo.devices.get_mut(&dev.id) {
                            mdev.security.evaluate_policies_ip(
                                fz,
                                tz,
                                IpAddr::V4(fwd.src_ip),
                                IpAddr::V4(fwd.dst_ip),
                                fwd_proto,
                                fwd_sp,
                                fwd_dp,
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
                                if action == SecurityPolicyAction::Reject
                                    && !matches!(
                                        fwd.payload,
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
                                        let unreach = Ipv4Packet {
                                            src_ip,
                                            dst_ip: fwd.src_ip,
                                            ttl: 64,
                                            protocol: 1,
                                            payload: L3Payload::Icmp(IcmpPacket::DestUnreachable),
                                        };
                                        let _ = self.forward_ip_from_device_in_vrf(
                                            topo,
                                            dev,
                                            ingress_vrf,
                                            unreach,
                                            decisions,
                                            outputs,
                                        );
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

                // Commit Destination / Static NAT hit count and reverse state only after security policy permits
                if out_if_name.is_some() {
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

                // Source NAT on new transit flows if configured (5-tuple keyed with PAT port/ICMP-ID disambiguation)
                if !is_return_nat && !is_return_session && out_if_name.is_some() && !dev.nat_rules.is_empty() {
                    if let Some((snat_ip, rule_idx)) = apply_source_nat_with_zones(
                        &dev.nat_rules,
                        fwd.src_ip,
                        Some(fwd.dst_ip),
                        egress_if_ip,
                        Some(logical_if),
                        out_if_name.as_deref(),
                        in_zone.as_deref(),
                        out_zone.as_deref(),
                    ) {
                        let orig_src = fwd.src_ip;
                        let (snat_proto, orig_sp, orig_dp) = extract_l3_nat_tuple(&fwd.payload);
                        let is_pat = dev
                            .nat_rules
                            .get(rule_idx)
                            .is_some_and(|r| matches!(r.kind, NatKind::InterfacePat | NatKind::SourcePat));
                        let can_remap_port = is_pat
                            && matches!(
                                fwd.payload,
                                L3Payload::Icmp(IcmpPacket::EchoRequest { .. })
                                    | L3Payload::HttpProbe { .. }
                                    | L3Payload::ServiceProbe { .. }
                            );
                        let existing_xlated = topo.devices.get(&dev.id).and_then(|d| {
                            d.nat_sessions.iter().find_map(|(k, &v)| {
                                if k.0 == snat_ip
                                    && k.1 == fwd.dst_ip
                                    && k.2 == snat_proto
                                    && k.4 == orig_dp
                                    && v == orig_src
                                {
                                    let mapped_orig = d.nat_port_map.get(k).copied().unwrap_or(k.3);
                                    if mapped_orig == orig_sp {
                                        return Some(k.3);
                                    }
                                }
                                None
                            })
                        });
                        let xlated_sp = if let Some(sp) = existing_xlated {
                            sp
                        } else {
                            let is_slot_taken = |cand_sp: u16| -> bool {
                                let k = (snat_ip, fwd.dst_ip, snat_proto, cand_sp, orig_dp);
                                let taken_by_other_nat = topo
                                    .devices
                                    .get(&dev.id)
                                    .and_then(|d| d.nat_sessions.get(&k))
                                    .is_some_and(|&owner| owner != orig_src);
                                let taken_by_local = self
                                    .local_originated_flows
                                    .get(&(dev.id, snat_ip, fwd.dst_ip, snat_proto, cand_sp, orig_dp))
                                    .copied()
                                    .unwrap_or(0)
                                    > 0;
                                taken_by_other_nat || taken_by_local
                            };
                            if !can_remap_port || !is_slot_taken(orig_sp) {
                                orig_sp
                            } else {
                                let range = if snat_proto == 1 {
                                    0x8000u16..=0xfffe
                                } else {
                                    40000u16..=65000
                                };
                                range
                                    .into_iter()
                                    .find(|&cand| !is_slot_taken(cand))
                                    .unwrap_or(orig_sp)
                            }
                        };
                        if xlated_sp != orig_sp {
                            rewrite_l3_nat_src_port(&mut fwd.payload, xlated_sp);
                        }
                        fwd.src_ip = snat_ip;
                        nat_src_ip = Some(snat_ip);
                        let sess_key = (snat_ip, fwd.dst_ip, snat_proto, xlated_sp, orig_dp);
                        if !can_remap_port {
                            // Clear any stale timed-out local entry on non-remappable protocols (e.g. DNS)
                            self.local_originated_flows.remove(&(
                                dev.id,
                                snat_ip,
                                fwd.dst_ip,
                                snat_proto,
                                xlated_sp,
                                orig_dp,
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
                        decisions.push(format!(
                            "Source NAT translated {} -> {}",
                            orig_src, snat_ip
                        ));
                    }
                }

                // Record or update security flow session when security policies or zones are configured
                if (dev.security.has_security_policies || !dev.security.zones.is_empty())
                    && out_if_name.is_some()
                {
                    if let (Some(fz), Some(tz), Some(oif)) = (
                        in_zone.as_deref(),
                        out_zone.as_deref(),
                        out_if_name.as_deref(),
                    ) {
                        if !is_inbound_request(&fwd.payload) {
                            if is_return_session || is_return_nat {
                                if let Some(mdev) = topo.devices.get_mut(&dev.id) {
                                    if mdev
                                        .security
                                        .find_matching_flow_session_in_zones(
                                            fz,
                                            tz,
                                            wire_src_ip,
                                            wire_dst_ip,
                                            fwd_proto,
                                            wire_sp,
                                            flow_lookup_dp,
                                        )
                                        .is_some()
                                    {
                                        mdev.security.record_flow_session(
                                            logical_if,
                                            oif,
                                            fz,
                                            tz,
                                            wire_src_ip,
                                            wire_dst_ip,
                                            wire_sp,
                                            flow_lookup_dp,
                                            None,
                                            None,
                                            None,
                                            fwd_proto,
                                            &matched_policy_name,
                                        );
                                    }
                                }
                            }
                        } else {
                            let (sess_dst, sess_nat_dst, sess_nat_dport) = match dnat_applied {
                                Some((orig_d, nat_d, nat_dp)) => (orig_d, nat_d, nat_dp),
                                None => (fwd.dst_ip, None, None),
                            };
                            if let Some(mdev) = topo.devices.get_mut(&dev.id) {
                                mdev.security.record_flow_session_with_log(
                                    logical_if,
                                    oif,
                                    fz,
                                    tz,
                                    orig_src_ip,
                                    sess_dst,
                                    fwd_sp,
                                    l3_dp,
                                    nat_src_ip,
                                    sess_nat_dst,
                                    sess_nat_dport,
                                    fwd_proto,
                                    &matched_policy_name,
                                    matched_log_close,
                                );
                            }
                        }
                    }
                }
                decisions.push(format!(
                    "L3 Routing lookup{} for {} (TTL decremented to {})",
                    ingress_vrf
                        .map(|v| format!(" [VRF {v}]"))
                        .unwrap_or_default(),
                    fwd.dst_ip,
                    fwd.ttl
                ));
                if let Err(reason) = self.forward_ip_from_device_in_vrf_with_size_and_hash(
                    topo,
                    dev,
                    ingress_vrf,
                    fwd,
                    frame.l3_data_bytes,
                    flow_hash,
                    decisions,
                    outputs,
                ) {
                    *dropped_reason = Some(reason);
                }
            }
            L2Payload::Ipv6(ip6) => {
                let ingress_vrf = dev
                    .interfaces
                    .get(logical_if)
                    .and_then(|i| i.routing_instance.as_deref());
                // Evaluate Junos IPv6 ingress firewall filter if configured
                let v6_in_name = dev.interfaces.get(logical_if).and_then(|i| {
                    i.filter_input_v6.as_ref().or_else(|| {
                        i.filter_input
                            .as_ref()
                            .filter(|n| {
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
                        let (fp, sp, dp) = classify_l3_for_firewall_proto(&ip6.payload);
                        let act = if let Some(mdev) = topo.devices.get_mut(&dev.id) {
                            evaluate_junos_firewall_v6(
                                filter,
                                &mut mdev.firewall_counters,
                                ip6.src_ip,
                                ip6.dst_ip,
                                fp,
                                sp,
                                dp,
                            )
                        } else {
                            FirewallActionKind::Accept
                        };
                        if act != FirewallActionKind::Accept {
                            let msg = format!(
                                "Junos IPv6 firewall '{fname}' on {logical_if} {:?} {} -> {}",
                                act, ip6.src_ip, ip6.dst_ip
                            );
                            decisions.push(msg.clone());
                            *dropped_reason = Some(msg);
                            if act == FirewallActionKind::Reject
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
                                    .or_else(|| dev.primary_l3_ipv6s().first().map(|(_, c)| c.addr))
                                    .unwrap_or(Ipv6Addr::UNSPECIFIED);
                                if src_ip != Ipv6Addr::UNSPECIFIED {
                                    let unreach = Ipv6Packet {
                                        src_ip,
                                        dst_ip: ip6.src_ip,
                                        hop_limit: 64,
                                        next_header: 58,
                                        payload: L3Payload::Icmp(IcmpPacket::DestUnreachable),
                                    };
                                    self.forward_ipv6_from_device(
                                        topo, dev, unreach, decisions, outputs,
                                    );
                                }
                            }
                            return;
                        }
                    }
                }
                let _ = ingress_vrf;
                self.handle_ipv6_payload(
                    topo,
                    dev,
                    logical_if,
                    ip6,
                    frame.l3_data_bytes,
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
        let flow_hash = compute_flow_hash(&pkt);
        self.forward_ip_from_device_in_vrf_with_size_and_hash(
            topo,
            dev,
            vrf,
            pkt,
            data_bytes,
            flow_hash,
            decisions,
            outputs,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn forward_ip_from_device_in_vrf_with_size_and_hash(
        &mut self,
        topo: &mut Topology,
        dev: &Device,
        vrf: Option<&str>,
        pkt: Ipv4Packet,
        data_bytes: Option<u16>,
        flow_hash: u64,
        decisions: &mut Vec<String>,
        outputs: &mut Vec<(String, EthernetFrame)>,
    ) -> Result<(), String> {
        let route = match resolve_route_with_hash(dev, vrf, pkt.dst_ip, flow_hash) {
            Some(RouteResolution::Forward(r)) => r,
            Some(RouteResolution::Discard) => {
                decisions.push(format!(
                    "Static discard route matched for {} -> dropped silently",
                    pkt.dst_ip
                ));
                return Err(format!("Static discard route for {}", pkt.dst_ip));
            }
            Some(RouteResolution::Reject) => {
                decisions.push(format!(
                    "Static reject route matched for {} -> sending ICMP Dest Unreachable",
                    pkt.dst_ip
                ));
                if !matches!(
                    pkt.payload,
                    L3Payload::Icmp(IcmpPacket::DestUnreachable | IcmpPacket::TimeExceeded)
                ) {
                    let src_ip = dev
                        .primary_l3_ips()
                        .first()
                        .map(|(_, c)| c.addr)
                        .unwrap_or(Ipv4Addr::UNSPECIFIED);
                    let unreach = Ipv4Packet {
                        src_ip,
                        dst_ip: pkt.src_ip,
                        ttl: 64,
                        protocol: 1,
                        payload: L3Payload::Icmp(IcmpPacket::DestUnreachable),
                    };
                    let _ = self.forward_ip_from_device_in_vrf(
                        topo, dev, vrf, unreach, decisions, outputs,
                    );
                }
                return Err(format!("Static reject route for {}", pkt.dst_ip));
            }
            None => {
                decisions.push(format!("Route lookup miss for {}", pkt.dst_ip));
                return Err(format!("No route to {}", pkt.dst_ip));
            }
        };

        // Evaluate Junos egress interface firewall filter if configured
        if let Some(fname) = dev
            .interfaces
            .get(&route.egress_if)
            .and_then(|i| i.filter_output.as_ref())
        {
            if let Some(filter) = dev.firewall_filters.get(fname) {
                let (fp, sp, dp) = classify_l3_for_firewall_proto(&pkt.payload);
                let act = if let Some(mdev) = topo.devices.get_mut(&dev.id) {
                    evaluate_junos_firewall_v4(
                        filter,
                        &mut mdev.firewall_counters,
                        pkt.src_ip,
                        pkt.dst_ip,
                        fp,
                        sp,
                        dp,
                    )
                } else {
                    FirewallActionKind::Accept
                };
                if act != FirewallActionKind::Accept {
                    let msg = format!(
                        "Junos egress firewall '{fname}' on {} {:?} {} -> {}",
                        route.egress_if, act, pkt.src_ip, pkt.dst_ip
                    );
                    decisions.push(msg.clone());
                    if act == FirewallActionKind::Reject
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
                            .or_else(|| dev.primary_l3_ips().first().map(|(_, c)| c.addr))
                            .unwrap_or(Ipv4Addr::UNSPECIFIED);
                        let unreach = Ipv4Packet {
                            src_ip,
                            dst_ip: pkt.src_ip,
                            ttl: 64,
                            protocol: 1,
                            payload: L3Payload::Icmp(IcmpPacket::DestUnreachable),
                        };
                        let _ = self.forward_ip_from_device_in_vrf(
                            topo, dev, vrf, unreach, decisions, outputs,
                        );
                    }
                    return Err(msg);
                }
            }
        }

        let mpls_labels = make_mpls_stack(&route.mpls_push_labels);
        let ethertype = if mpls_labels.is_empty() {
            ETHERTYPE_IPV4
        } else {
            decisions.push(format!("MPLS Push labels {:?}", route.mpls_push_labels));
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

            if let Some(arp) = dev.arp_table.get(&route.next_hop_ip) {
                decisions.push(format!(
                    "SVI {} ARP hit: {} -> {}",
                    route.egress_if, route.next_hop_ip, arp.mac
                ));
                let fid = self.alloc_frame_id();
                let mut base = EthernetFrame::new(
                    fid,
                    svi_mac,
                    arp.mac,
                    None,
                    ethertype,
                    L2Payload::Ipv4(pkt),
                );
                base.mpls_labels = mpls_labels;
                base.l3_data_bytes = data_bytes;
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
                    data_bytes,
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
            decisions.push(format!("Route via {} (IPsec tunnel)", route.egress_if));
            let fid = self.alloc_frame_id();
            let mut frame = EthernetFrame::new(
                fid,
                src_mac,
                MacAddr::BROADCAST,
                None,
                ethertype,
                L2Payload::Ipv4(pkt),
            );
            frame.mpls_labels = mpls_labels;
            frame.l3_data_bytes = data_bytes;
            outputs.push((phys, frame));
            return Ok(());
        }

        if let Some(arp) = dev.arp_table.get(&route.next_hop_ip) {
            decisions.push(format!(
                "Route via {} (next-hop {}, ARP {})",
                route.egress_if, route.next_hop_ip, arp.mac
            ));
            let fid = self.alloc_frame_id();
            let mut frame = EthernetFrame::new(
                fid,
                src_mac,
                arp.mac,
                route.egress_vlan.map(|vid| Dot1QTag { vid, pcp: 0 }),
                ethertype,
                L2Payload::Ipv4(pkt),
            );
            frame.mpls_labels = mpls_labels;
            frame.l3_data_bytes = data_bytes;
            outputs.push((phys, frame));
        } else {
            decisions.push(format!(
                "Route via {}, ARP miss for {} -> queuing packet & sending ARP Request",
                route.egress_if, route.next_hop_ip
            ));
            self.pending_arp
                .entry((dev.id, route.next_hop_ip))
                .or_default()
                .push(PendingIpPacket {
                    egress_if: phys.clone(),
                    egress_vlan: route.egress_vlan,
                    mpls_labels,
                    ip_packet: pkt,
                    l3_data_bytes: data_bytes,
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

    #[allow(clippy::too_many_arguments)]
    fn forward_mpls_frame(
        &mut self,
        dev_topo: &Topology,
        dev: &Device,
        egress_if: &str,
        next_hop_ip: Ipv4Addr,
        mpls_labels: Vec<MplsLabel>,
        pkt: Ipv4Packet,
        data_bytes: Option<u16>,
        decisions: &mut Vec<String>,
        outputs: &mut Vec<(String, EthernetFrame)>,
    ) {
        let _ = dev_topo;
        let phys = physical_if_name(egress_if).to_string();
        let Some(iface) = dev.interfaces.get(&phys) else {
            return;
        };
        let src_mac = iface.mac;
        let src_ip = dev
            .interfaces
            .get(egress_if)
            .and_then(|i| i.ipv4.first())
            .map(|c| c.addr)
            .or_else(|| iface.ipv4.first().map(|c| c.addr))
            .unwrap_or(Ipv4Addr::UNSPECIFIED);
        let ethertype = if mpls_labels.is_empty() {
            ETHERTYPE_IPV4
        } else {
            ETHERTYPE_MPLS
        };
        if let Some(arp) = dev.arp_table.get(&next_hop_ip) {
            let mut f = EthernetFrame::new(
                self.alloc_frame_id(),
                src_mac,
                arp.mac,
                None,
                ethertype,
                L2Payload::Ipv4(pkt),
            );
            f.mpls_labels = mpls_labels;
            f.l3_data_bytes = data_bytes;
            outputs.push((phys, f));
        } else {
            self.pending_arp
                .entry((dev.id, next_hop_ip))
                .or_default()
                .push(PendingIpPacket {
                    egress_if: phys.clone(),
                    egress_vlan: None,
                    mpls_labels,
                    ip_packet: pkt,
                    l3_data_bytes: data_bytes,
                });
            let arp_f = EthernetFrame::new(
                self.alloc_frame_id(),
                src_mac,
                MacAddr::BROADCAST,
                None,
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
            if !dev
                .stp_ports
                .get(&entry.interface)
                .is_some_and(|s| s.state == StpState::Blocking)
            {
                let target_phys = if entry.interface.starts_with("ae") {
                    dev.lag_members
                        .iter()
                        .find(|(p, ae)| {
                            ae.as_str() == entry.interface
                                && dev.interfaces.get(*p).is_some_and(|i| i.is_up())
                                && dev
                                    .stp_ports
                                    .get(*p)
                                    .is_none_or(|s| s.state == StpState::Forwarding)
                        })
                        .map(|(p, _)| p.clone())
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
            if dev
                .stp_ports
                .get(name)
                .is_some_and(|s| s.state == StpState::Blocking)
            {
                continue;
            }
            let eff_if = if let Some(ae) = dev.lag_members.get(name) {
                if !flooded_lags.insert(ae.clone()) {
                    continue;
                }
                dev.interfaces.get(ae).unwrap_or(iface)
            } else {
                iface
            };
            if let Some(f) = build_egress_l2_frame(&base, eff_if, vid) {
                outputs.push((name.clone(), f));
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
        data_bytes: Option<u16>,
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
            if dev
                .stp_ports
                .get(name)
                .is_some_and(|s| s.state == StpState::Blocking)
            {
                continue;
            }
            let eff_if = if let Some(ae) = dev.lag_members.get(name) {
                if !flooded_lags.insert(ae.clone()) {
                    continue;
                }
                dev.interfaces.get(ae).unwrap_or(iface)
            } else {
                iface
            };
            if let Some(f) = build_egress_l2_frame(&arp_base, eff_if, vid) {
                any_sent = true;
                outputs.push((name.clone(), f));
            }
        }
        if any_sent {
            self.pending_arp
                .entry((dev_id, next_hop_ip))
                .or_default()
                .push(PendingIpPacket {
                    egress_if: svi_name.to_string(),
                    egress_vlan: Some(vid),
                    mpls_labels,
                    ip_packet: pkt,
                    l3_data_bytes: data_bytes,
                });
            decisions.push(format!("Queued packet awaiting ARP for {next_hop_ip}"));
        }
    }
}

fn make_mpls_stack(labels: &[u32]) -> Vec<MplsLabel> {
    let len = labels.len();
    labels
        .iter()
        .enumerate()
        .map(|(idx, &label)| MplsLabel {
            label,
            exp: 0,
            bos: idx + 1 == len,
            ttl: 64,
        })
        .collect()
}

fn iface_egress_vlan(dev: &Device, iface: &crate::model::Interface) -> Option<u16> {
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

fn resolve_route(dev: &Device, vrf: Option<&str>, dst_ip: Ipv4Addr) -> Option<RouteResolution> {
    resolve_route_with_hash(dev, vrf, dst_ip, 0)
}

fn resolve_route_with_hash(
    dev: &Device,
    vrf: Option<&str>,
    dst_ip: Ipv4Addr,
    flow_hash: u64,
) -> Option<RouteResolution> {
    // 1. Unified Longest Prefix Match + lowest preference across Direct (pref 0), Static, and Dynamic routes
    let mut best: Option<(u8, u32, RouteResolution)> = None;

    for iface in dev.interfaces.values() {
        if !iface.is_up() || iface.routing_instance.as_deref() != vrf {
            continue;
        }
        for cidr in &iface.ipv4 {
            if cidr.contains(dst_ip) {
                let vlan = iface_egress_vlan(dev, iface);
                let replace = best
                    .as_ref()
                    .is_none_or(|(plen, pref, _)| cidr.prefix_len > *plen || (cidr.prefix_len == *plen && 0 < *pref));
                if replace {
                    best = Some((
                        cidr.prefix_len,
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
        if !r.prefix.contains(dst_ip) {
            continue;
        }
        let cand_res = match r.next_hop {
            RouteNextHop::Ip(nh_ip) => {
                let Some(mut nh_route) = resolve_direct_only(dev, vrf, nh_ip)
                    .or_else(|| resolve_direct_only(dev, None, nh_ip))
                else {
                    continue;
                };
                nh_route.next_hop_ip = nh_ip;
                RouteResolution::Forward(nh_route)
            }
            RouteNextHop::Interface(ref ifn) => {
                let norm = ifn.strip_suffix(".0").unwrap_or(ifn.as_str());
                let Some(iface) = dev
                    .interfaces
                    .get(ifn)
                    .or_else(|| dev.interfaces.get(norm))
                    .filter(|i| i.is_up() && i.routing_instance.as_deref() == vrf)
                else {
                    continue;
                };
                let src_ip = iface
                    .ipv4
                    .first()
                    .map(|c| c.addr)
                    .or_else(|| dev.l3_ips_in_vrf(vrf).first().map(|(_, c)| c.addr))
                    .or_else(|| dev.primary_l3_ips().first().map(|(_, c)| c.addr))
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
        };
        let replace = best.as_ref().is_none_or(|(plen, pref, _)| {
            r.prefix.prefix_len > *plen
                || (r.prefix.prefix_len == *plen && r.preference < *pref)
        });
        if replace {
            best = Some((r.prefix.prefix_len, r.preference, cand_res));
        }
    }

    for dr in &dev.dynamic_routes {
        if dr.vrf.as_deref() != vrf || !dr.prefix.contains(dst_ip) {
            continue;
        }
        let mut cand_hops: Vec<(Ipv4Addr, &str)> = vec![(dr.next_hop_ip, dr.egress_if.as_str())];
        if dev.ecmp_load_balance && !dr.ecmp_next_hops.is_empty() {
            for (enh, eif) in &dr.ecmp_next_hops {
                cand_hops.push((*enh, eif.as_str()));
            }
        }
        let is_mpls_route = !dr.mpls_push_labels.is_empty();
        let resolve_hop = |nh_ip: Ipv4Addr, eif: &str| -> Option<RouteMatch> {
            resolve_direct_only(dev, vrf, nh_ip)
                .or_else(|| {
                    let iface = dev.interfaces.get(eif).filter(|i| {
                        i.is_up() && (i.routing_instance.as_deref() == vrf || is_mpls_route)
                    })?;
                    let src_ip = iface
                        .ipv4
                        .first()
                        .map(|c| c.addr)
                        .or_else(|| dev.l3_ips_in_vrf(vrf).first().map(|(_, c)| c.addr))
                        .or_else(|| dev.primary_l3_ips().first().map(|(_, c)| c.addr))
                        .unwrap_or(Ipv4Addr::UNSPECIFIED);
                    Some(RouteMatch {
                        egress_if: eif.to_string(),
                        next_hop_ip: nh_ip,
                        egress_vlan: iface_egress_vlan(dev, iface),
                        src_ip,
                        mpls_push_labels: Vec::new(),
                    })
                })
                .or_else(|| {
                    if vrf.is_some() && is_mpls_route {
                        resolve_direct_only(dev, None, nh_ip)
                    } else {
                        None
                    }
                })
        };
        let mut resolved_matches: Vec<RouteMatch> = cand_hops
            .into_iter()
            .filter_map(|(nh, eif)| resolve_hop(nh, eif))
            .collect();
        if resolved_matches.is_empty() {
            continue;
        }
        let idx = (flow_hash as usize) % resolved_matches.len();
        let mut route_m = resolved_matches.swap_remove(idx);
        route_m.mpls_push_labels = dr.mpls_push_labels.clone();
        // Prefer L3Vpn VRF source IP from VRF interface if inside VRF
        if vrf.is_some() {
            if let Some(vrf_ip) = dev
                .interfaces
                .values()
                .find(|i| i.is_up() && i.routing_instance.as_deref() == vrf && !i.ipv4.is_empty())
                .and_then(|i| i.ipv4.first())
            {
                route_m.src_ip = vrf_ip.addr;
            }
        }
        let replace = best.as_ref().is_none_or(|(plen, pref, _)| {
            dr.prefix.prefix_len > *plen
                || (dr.prefix.prefix_len == *plen && dr.preference < *pref)
        });
        if replace {
            best = Some((
                dr.prefix.prefix_len,
                dr.preference,
                RouteResolution::Forward(route_m),
            ));
        }
    }

    if let Some((_, _, res)) = best {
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

    let tname = match table {
        Some(t) => t,
        None if v6_cidr_filter.is_some() || v6_ip_filter.is_some() => "inet6.0",
        None => "inet.0",
    };

    if tname == "inet6.0" {
        struct RouteCandidateV6 {
            prefix: Ipv6Cidr,
            preference: u32,
            active_eligible: bool,
            proto: &'static str,
            detail: String,
        }
        let mut cands = Vec::new();
        for iface in dev.interfaces.values() {
            if !iface.is_up() {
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
                    active_eligible: true,
                    proto: "Direct",
                    detail: format!("> via {}", iface.name),
                });
                let host = Ipv6Cidr {
                    addr: cidr.addr,
                    prefix_len: 128,
                };
                cands.push(RouteCandidateV6 {
                    prefix: host,
                    preference: 0,
                    active_eligible: true,
                    proto: "Local",
                    detail: format!("  Local via {}", iface.name),
                });
            }
        }
        for r in &dev.static_routes_v6 {
            let reachable = match r.next_hop {
                RouteNextHopV6::Discard | RouteNextHopV6::Reject => true,
                RouteNextHopV6::Ip(nh_ip) => dev
                    .interfaces
                    .values()
                    .any(|i| i.is_up() && i.ipv6.iter().any(|c| c.contains(nh_ip))),
            };
            cands.push(RouteCandidateV6 {
                prefix: r.prefix,
                preference: r.preference,
                active_eligible: reachable,
                proto: "Static",
                detail: format!("> {}", r.next_hop),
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
            return "inet6.0: 0 destinations, 0 routes".into();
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
            group.sort_by_key(|c| (!c.active_eligible, c.preference));
            let mut active_assigned = false;
            let mut items = Vec::with_capacity(group.len());
            for c in group {
                let is_act = if c.active_eligible && !active_assigned {
                    active_assigned = true;
                    true
                } else {
                    false
                };
                if protocol_filter.is_none_or(|pf| c.proto.eq_ignore_ascii_case(pf)) {
                    items.push((c, is_act));
                }
            }
            if !items.is_empty() {
                selected.insert(k, items);
            }
        }
        if selected.is_empty() {
            return "inet6.0: 0 destinations, 0 routes".into();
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
                body.push(format!(
                    "{pfx_str}\n                   {marker}[{}/{}] 00:05:00\n                    {}",
                    c.proto, c.preference, c.detail
                ));
            }
        }
        return format!(
            "inet6.0: {dest_count} destinations, {route_count} routes ({active_count} active, 0 holddown, 0 hidden)\n+ = Active Route, - = Last Active, * = Both\n\n{}",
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
                } => format!("to {next_hop_ip} via {egress_if}, Pop"),
                MplsAction::PopVrf {
                    vrf_name,
                    dst_prefix,
                } => format!("Pop -> VRF {vrf_name} ({dst_prefix})"),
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
        let mut ldp_routes: Vec<_> = dev
            .dynamic_routes
            .iter()
            .filter(|r| matches!(r.protocol, RoutingProtocol::Ldp) || !r.mpls_push_labels.is_empty())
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
                metric_note: String::new(),
                hop_lines: vec![format!("  Local via {}", iface.name)],
            });
        }
    }
    let static_list: &[StaticRoute] = if let Some(ref vname) = vrf_filter {
        dev.routing_instances
            .get(vname)
            .map(|r| r.static_routes.as_slice())
            .unwrap_or(&[])
    } else {
        dev.static_routes.as_slice()
    };
    for r in static_list {
        let reachable = match r.next_hop {
            RouteNextHop::Discard | RouteNextHop::Reject => true,
            RouteNextHop::Ip(nh_ip) => resolve_direct_only(dev, vrf_filter.as_deref(), nh_ip)
                .or_else(|| resolve_direct_only(dev, None, nh_ip))
                .is_some(),
            RouteNextHop::Interface(ref ifn) => {
                let norm = ifn.strip_suffix(".0").unwrap_or(ifn.as_str());
                dev.interfaces
                    .get(ifn)
                    .or_else(|| dev.interfaces.get(norm))
                    .is_some_and(|i| i.is_up() && i.routing_instance == vrf_filter)
            }
        };
        cands.push(RouteCandidateV4 {
            prefix: r.prefix,
            preference: r.preference,
            metric: 0,
            active_eligible: reachable,
            proto: "Static",
            metric_note: String::new(),
            hop_lines: vec![format!("> {}", r.next_hop)],
        });
    }
    for dr in &dev.dynamic_routes {
        if dr.vrf != vrf_filter {
            continue;
        }
        let reachable = resolve_direct_only(dev, None, dr.next_hop_ip).is_some()
            || dev.interfaces.get(&dr.egress_if).is_some_and(|i| i.is_up());
        let push_note = if dr.mpls_push_labels.is_empty() {
            String::new()
        } else {
            let labels: Vec<String> = dr.mpls_push_labels.iter().map(|l| l.to_string()).collect();
            format!(", Push {}", labels.join(" "))
        };
        let as_note = if dr.as_path.is_empty() {
            String::new()
        } else {
            let asns: Vec<String> = dr.as_path.iter().map(|a| a.to_string()).collect();
            format!(", AS path: {} I", asns.join(" "))
        };
        let mut hop_lines = vec![format!(
            "> to {} via {}{push_note}{as_note}",
            dr.next_hop_ip, dr.egress_if
        )];
        for (enh, eif) in &dr.ecmp_next_hops {
            let prefix_mark = if dev.ecmp_load_balance { ">" } else { " " };
            hop_lines.push(format!("{prefix_mark} to {enh} via {eif}{push_note}{as_note}"));
        }
        cands.push(RouteCandidateV4 {
            prefix: dr.prefix,
            preference: dr.preference,
            metric: dr.metric,
            active_eligible: reachable,
            proto: dr.protocol.junos_name(),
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
        let mut items = Vec::with_capacity(group.len());
        for c in group {
            let is_act = if c.active_eligible && !active_assigned {
                active_assigned = true;
                true
            } else {
                false
            };
            if protocol_filter.is_none_or(|pf| c.proto.eq_ignore_ascii_case(pf)) {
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
    fn originate_ipv6_packet(
        &mut self,
        topo: &mut Topology,
        src_dev: DeviceId,
        pkt: Ipv6Packet,
    ) -> Result<(), String> {
        self.originate_ipv6_packet_with_size(topo, src_dev, pkt, None)
    }

    fn originate_ipv6_packet_with_size(
        &mut self,
        topo: &mut Topology,
        src_dev: DeviceId,
        mut pkt: Ipv6Packet,
        data_bytes: Option<u16>,
    ) -> Result<(), String> {
        let dev = topo
            .devices
            .get(&src_dev)
            .ok_or_else(|| "Source device not found".to_string())?;

        if dev
            .primary_l3_ipv6s()
            .iter()
            .any(|(_, c)| c.addr == pkt.dst_ip)
        {
            let lo0_v6_action = dev
                .interfaces
                .get("lo0")
                .and_then(|i| {
                    i.filter_input_v6.as_ref().or_else(|| {
                        i.filter_input
                            .as_ref()
                            .filter(|n| {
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
                let (fp, sp, dp) = classify_l3_for_firewall_proto(&pkt.payload);
                let src = if pkt.src_ip == Ipv6Addr::UNSPECIFIED {
                    pkt.dst_ip
                } else {
                    pkt.src_ip
                };
                if let Some(mdev) = topo.devices.get_mut(&src_dev) {
                    let act = evaluate_junos_firewall_v6(
                        &filter,
                        &mut mdev.firewall_counters,
                        src,
                        pkt.dst_ip,
                        fp,
                        sp,
                        dp,
                    );
                    if act != FirewallActionKind::Accept {
                        if act == FirewallActionKind::Reject {
                            self.captured_icmpv6_replies.push((
                                src_dev,
                                pkt.dst_ip,
                                IcmpPacket::DestUnreachable,
                            ));
                        }
                        return Err(format!("Local IPv6 traffic blocked by lo0 filter '{fname}'"));
                    }
                }
            }
            if let L3Payload::Icmp(IcmpPacket::EchoRequest { id, seq }) = &pkt.payload {
                self.captured_icmpv6_replies.push((
                    src_dev,
                    pkt.dst_ip,
                    IcmpPacket::EchoReply { id: *id, seq: *seq },
                ));
                return Ok(());
            }
            return Err("Destination IPv6 address is local on this host".into());
        }

        let route = match resolve_route_v6(dev, pkt.dst_ip) {
            Some(RouteResolutionV6::Forward(r)) => r,
            Some(RouteResolutionV6::Discard) => {
                return Err("IPv6 packet discarded by static discard route".into());
            }
            Some(RouteResolutionV6::Reject) => {
                return Err(format!(
                    "IPv6 destination {} unreachable (static reject route)",
                    pkt.dst_ip
                ));
            }
            None => return Err(format!("No IPv6 route to host {}", pkt.dst_ip)),
        };
        if pkt.src_ip == Ipv6Addr::UNSPECIFIED {
            pkt.src_ip = route.src_ip;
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
            let (fp, sp, dp) = classify_l3_for_firewall_proto(&pkt.payload);
            if let Some(mdev) = topo.devices.get_mut(&src_dev) {
                let act = evaluate_junos_firewall_v6(
                    &filter,
                    &mut mdev.firewall_counters,
                    pkt.src_ip,
                    pkt.dst_ip,
                    fp,
                    sp,
                    dp,
                );
                if act != FirewallActionKind::Accept {
                    if act == FirewallActionKind::Reject
                        && !matches!(
                            pkt.payload,
                            L3Payload::Icmp(
                                IcmpPacket::DestUnreachable | IcmpPacket::TimeExceeded
                            )
                        )
                    {
                        self.captured_icmpv6_replies.push((
                            src_dev,
                            pkt.src_ip,
                            IcmpPacket::DestUnreachable,
                        ));
                    }
                    return Err(format!(
                        "Junos egress IPv6 firewall '{fname}' on {} {:?} {} -> {}",
                        route.egress_if, act, pkt.src_ip, pkt.dst_ip
                    ));
                }
            }
        }
        let Some(dev) = topo.devices.get(&src_dev) else {
            return Err("Source device not found".to_string());
        };
        if is_svi_if(&route.egress_if) {
            let vid = route.egress_vlan.unwrap_or(1);
            let svi_mac = dev
                .interfaces
                .get(&route.egress_if)
                .map(|i| i.mac)
                .unwrap_or(MacAddr::ZERO);
            let dst_mac = resolve_next_hop_mac_v6(
                topo,
                src_dev,
                &route.egress_if,
                Some(vid),
                route.next_hop_ip,
            );
            let mut base = EthernetFrame::new(
                self.alloc_frame_id(),
                svi_mac,
                dst_mac,
                None,
                ETHERTYPE_IPV6,
                L2Payload::Ipv6(pkt),
            );
            base.l3_data_bytes = data_bytes;
            let mut svi_outs = Vec::new();
            let mut svi_decs = Vec::new();
            self.svi_switch_egress(topo, src_dev, vid, base, &mut svi_decs, &mut svi_outs);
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
        let dst_mac = if phys.starts_with("st0.") {
            MacAddr::BROADCAST
        } else {
            resolve_next_hop_mac_v6(topo, src_dev, &phys, route.egress_vlan, route.next_hop_ip)
        };
        let mut frame = EthernetFrame::new(
            self.alloc_frame_id(),
            iface.mac,
            dst_mac,
            if phys.starts_with("st0.") {
                None
            } else {
                route.egress_vlan.map(|vid| Dot1QTag { vid, pcp: 0 })
            },
            ETHERTYPE_IPV6,
            L2Payload::Ipv6(pkt),
        );
        frame.l3_data_bytes = data_bytes;
        self.enqueue_egress(topo, src_dev, &phys, frame);
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_ipv6_payload(
        &mut self,
        topo: &mut Topology,
        dev: &Device,
        logical_if: &str,
        ip6: &Ipv6Packet,
        data_bytes: Option<u16>,
        decisions: &mut Vec<String>,
        outputs: &mut Vec<(String, EthernetFrame)>,
        dropped_reason: &mut Option<String>,
    ) {
        // Handle NDP Router Solicitation / Router Advertisement / NS / NA first
        if let L3Payload::Ndp {
            is_rs,
            is_ra,
            prefix,
            mac,
            ..
        } = &ip6.payload
        {
            if *is_rs && dev.kind.can_forward_ip() {
                if let Some(iface) = dev.interfaces.get(logical_if) {
                    if let Some(global) = iface.ipv6.iter().find(|c| !c.addr.is_unicast_link_local()) {
                        let s = global.addr.segments();
                        let net = Ipv6Cidr {
                            addr: Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0),
                            prefix_len: 64,
                        };
                        let dst_mac = mac.unwrap_or(MacAddr::BROADCAST);
                        let ra_pkt = Ipv6Packet {
                            src_ip: global.addr,
                            dst_ip: ip6.src_ip,
                            hop_limit: 255,
                            next_header: 58,
                            payload: L3Payload::Ndp {
                                is_ra: true,
                                is_rs: false,
                                is_ns: false,
                                is_na: false,
                                target: global.addr,
                                prefix: Some(net),
                                mac: Some(iface.mac),
                            },
                        };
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
                if let Some(pfx) = prefix {
                    decisions.push(format!("Received IPv6 RA prefix {pfx} from {}", ip6.src_ip));
                    self.captured_ndp_ra.push((dev.id, *pfx, ip6.src_ip));
                }
                return;
            }
        }

        // Screen IDS check on zone ingress (after NDP link-local discovery)
        if !self.evaluate_zone_screen(
            topo,
            dev,
            logical_if,
            None,
            data_bytes,
            IpAddr::V6(ip6.src_ip),
            IpAddr::V6(ip6.dst_ip),
            &ip6.payload,
            decisions,
            dropped_reason,
        ) {
            return;
        }

        let is_local = dev
            .primary_l3_ipv6s()
            .iter()
            .any(|(_, c)| c.addr == ip6.dst_ip);
        if is_local {
            // Enforce SRX zone host-inbound-traffic when configured on this zone/interface
            if let Some(svc) = host_inbound_service_for_payload(&ip6.payload) {
                if !dev.security.allows_host_inbound_service(logical_if, svc) {
                    let msg = format!(
                        "Security zone host-inbound-traffic denied '{svc}' on {logical_if} ({} -> {})",
                        ip6.src_ip, ip6.dst_ip
                    );
                    decisions.push(msg.clone());
                    *dropped_reason = Some(msg);
                    return;
                }
            }
            // Enforce Junos lo0 IPv6 RE input filter if configured
            let lo0_v6 = dev.interfaces.get("lo0").and_then(|i| {
                i.filter_input_v6.as_ref().or_else(|| {
                    i.filter_input
                        .as_ref()
                        .filter(|n| {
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
                    let (fp, sp, dp) = classify_l3_for_firewall_proto(&ip6.payload);
                    let act = if let Some(mdev) = topo.devices.get_mut(&dev.id) {
                        evaluate_junos_firewall_v6(
                            filter,
                            &mut mdev.firewall_counters,
                            ip6.src_ip,
                            ip6.dst_ip,
                            fp,
                            sp,
                            dp,
                        )
                    } else {
                        FirewallActionKind::Accept
                    };
                    if act != FirewallActionKind::Accept {
                        let msg = format!(
                            "Junos lo0 IPv6 firewall '{fname}' {:?} {} -> {}",
                            act, ip6.src_ip, ip6.dst_ip
                        );
                        decisions.push(msg.clone());
                        *dropped_reason = Some(msg);
                        if act == FirewallActionKind::Reject
                            && !matches!(
                                ip6.payload,
                                L3Payload::Icmp(
                                    IcmpPacket::DestUnreachable | IcmpPacket::TimeExceeded
                                )
                            )
                        {
                            let unreach = Ipv6Packet {
                                src_ip: ip6.dst_ip,
                                dst_ip: ip6.src_ip,
                                hop_limit: 64,
                                next_header: 58,
                                payload: L3Payload::Icmp(IcmpPacket::DestUnreachable),
                            };
                            self.forward_ipv6_from_device(topo, dev, unreach, decisions, outputs);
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
                    let reply = Ipv6Packet {
                        src_ip: ip6.dst_ip,
                        dst_ip: ip6.src_ip,
                        hop_limit: 64,
                        next_header: 58,
                        payload: L3Payload::Icmp(IcmpPacket::EchoReply { id: *id, seq: *seq }),
                    };
                    self.forward_ipv6_from_device(topo, dev, reply, decisions, outputs);
                }
                L3Payload::Icmp(icmp) => {
                    decisions.push(format!("Received ICMPv6 {icmp:?} from {}", ip6.src_ip));
                    self.captured_icmpv6_replies
                        .push((dev.id, ip6.src_ip, icmp.clone()));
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

        if ip6.hop_limit <= 1 {
            decisions.push(format!(
                "IPv6 Hop Limit expired at {} -> sending ICMPv6 Time Exceeded",
                dev.name
            ));
            let src_ip = dev
                .interfaces
                .get(logical_if)
                .and_then(|i| i.ipv6.first())
                .map(|c| c.addr)
                .or_else(|| dev.primary_l3_ipv6s().first().map(|(_, c)| c.addr))
                .unwrap_or(Ipv6Addr::UNSPECIFIED);
            let te = Ipv6Packet {
                src_ip,
                dst_ip: ip6.src_ip,
                hop_limit: 64,
                next_header: 58,
                payload: L3Payload::Icmp(IcmpPacket::TimeExceeded),
            };
            self.forward_ipv6_from_device(topo, dev, te, decisions, outputs);
            return;
        }

        let mut fwd = ip6.clone();
        fwd.hop_limit -= 1;

        let in_zone = dev
            .security
            .zone_name_for_interface(logical_if)
            .map(str::to_string);
        let out_if_name = match resolve_route_v6(dev, fwd.dst_ip) {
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
        let is_return_session = !is_inbound_request(&fwd.payload)
            && if let (Some(fz), Some(tz)) = (in_zone.as_deref(), out_zone.as_deref()) {
                dev.security
                    .find_matching_flow_session_v6_in_zones(
                        fz,
                        tz,
                        fwd.src_ip,
                        fwd.dst_ip,
                        fwd_proto,
                        fwd_sp,
                        fwd_dp,
                    )
                    .is_some()
            } else {
                false
            };

        // SRX IPv6 Security Policy enforcement (only when `security policies` are configured)
        if dev.security.has_security_policies {
            if is_return_session {
                decisions.push(format!(
                    "Security IPv6 flow session matched return traffic {} -> {}",
                    fwd.src_ip, fwd.dst_ip
                ));
            } else if let (Some(fz), Some(tz)) = (in_zone.as_deref(), out_zone.as_deref()) {
                let eval = if let Some(mdev) = topo.devices.get_mut(&dev.id) {
                    mdev.security.evaluate_policies_ip(
                        fz,
                        tz,
                        IpAddr::V6(fwd.src_ip),
                        IpAddr::V6(fwd.dst_ip),
                        fwd_proto,
                        fwd_sp,
                        fwd_dp,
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
                        if action == SecurityPolicyAction::Reject
                            && !matches!(
                                fwd.payload,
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
                                .or_else(|| dev.primary_l3_ipv6s().first().map(|(_, c)| c.addr))
                                .unwrap_or(Ipv6Addr::UNSPECIFIED);
                            if src_ip != Ipv6Addr::UNSPECIFIED {
                                let unreach = Ipv6Packet {
                                    src_ip,
                                    dst_ip: fwd.src_ip,
                                    hop_limit: 64,
                                    next_header: 58,
                                    payload: L3Payload::Icmp(IcmpPacket::DestUnreachable),
                                };
                                self.forward_ipv6_from_device(
                                    topo, dev, unreach, decisions, outputs,
                                );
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

        // Record or update IPv6 security flow session
        if (dev.security.has_security_policies || !dev.security.zones.is_empty())
            && out_if_name.is_some()
        {
            if let (Some(fz), Some(tz), Some(oif)) = (
                in_zone.as_deref(),
                out_zone.as_deref(),
                out_if_name.as_deref(),
            ) {
                if !is_inbound_request(&fwd.payload) {
                    if is_return_session {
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
                } else if let Some(mdev) = topo.devices.get_mut(&dev.id) {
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

        decisions.push(format!(
            "IPv6 routing lookup for {} (Hop Limit={})",
            fwd.dst_ip, fwd.hop_limit
        ));
        if !self.forward_ipv6_from_device_with_size(
            topo, dev, fwd, data_bytes, decisions, outputs,
        ) {
            *dropped_reason = Some(format!("No IPv6 route to {}", ip6.dst_ip));
        }
    }

    fn forward_ipv6_from_device(
        &mut self,
        topo: &mut Topology,
        dev: &Device,
        pkt: Ipv6Packet,
        decisions: &mut Vec<String>,
        outputs: &mut Vec<(String, EthernetFrame)>,
    ) -> bool {
        self.forward_ipv6_from_device_with_size(topo, dev, pkt, None, decisions, outputs)
    }

    fn forward_ipv6_from_device_with_size(
        &mut self,
        topo: &mut Topology,
        dev: &Device,
        pkt: Ipv6Packet,
        data_bytes: Option<u16>,
        decisions: &mut Vec<String>,
        outputs: &mut Vec<(String, EthernetFrame)>,
    ) -> bool {
        let route = match resolve_route_v6(dev, pkt.dst_ip) {
            Some(RouteResolutionV6::Forward(r)) => r,
            Some(RouteResolutionV6::Discard) => {
                decisions.push(format!("IPv6 static discard route matched for {}", pkt.dst_ip));
                return false;
            }
            Some(RouteResolutionV6::Reject) => {
                decisions.push(format!(
                    "IPv6 static reject route matched for {} -> sending ICMPv6 Dest Unreachable",
                    pkt.dst_ip
                ));
                if !matches!(
                    pkt.payload,
                    L3Payload::Icmp(IcmpPacket::DestUnreachable | IcmpPacket::TimeExceeded)
                ) {
                    let src_ip = dev
                        .primary_l3_ipv6s()
                        .first()
                        .map(|(_, c)| c.addr)
                        .unwrap_or(Ipv6Addr::UNSPECIFIED);
                    if src_ip != Ipv6Addr::UNSPECIFIED {
                        let unreach = Ipv6Packet {
                            src_ip,
                            dst_ip: pkt.src_ip,
                            hop_limit: 64,
                            next_header: 58,
                            payload: L3Payload::Icmp(IcmpPacket::DestUnreachable),
                        };
                        self.forward_ipv6_from_device(topo, dev, unreach, decisions, outputs);
                    }
                }
                return false;
            }
            None => {
                decisions.push(format!("IPv6 route lookup miss for {}", pkt.dst_ip));
                return false;
            }
        };
        let v6_out_name = dev.interfaces.get(&route.egress_if).and_then(|i| {
            i.filter_output_v6.as_ref().or_else(|| {
                i.filter_output
                    .as_ref()
                    .filter(|n| {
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
                let (fp, sp, dp) = classify_l3_for_firewall_proto(&pkt.payload);
                let act = if let Some(mdev) = topo.devices.get_mut(&dev.id) {
                    evaluate_junos_firewall_v6(
                        filter,
                        &mut mdev.firewall_counters,
                        pkt.src_ip,
                        pkt.dst_ip,
                        fp,
                        sp,
                        dp,
                    )
                } else {
                    FirewallActionKind::Accept
                };
                if act != FirewallActionKind::Accept {
                    let msg = format!(
                        "Junos egress IPv6 firewall '{fname}' on {} {:?} {} -> {}",
                        route.egress_if, act, pkt.src_ip, pkt.dst_ip
                    );
                    decisions.push(msg);
                    if act == FirewallActionKind::Reject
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
                            .and_then(|i| i.ipv6.first())
                            .map(|c| c.addr)
                            .or_else(|| dev.primary_l3_ipv6s().first().map(|(_, c)| c.addr))
                            .unwrap_or(Ipv6Addr::UNSPECIFIED);
                        let unreach = Ipv6Packet {
                            src_ip,
                            dst_ip: pkt.src_ip,
                            hop_limit: 64,
                            next_header: 58,
                            payload: L3Payload::Icmp(IcmpPacket::DestUnreachable),
                        };
                        self.forward_ipv6_from_device(topo, dev, unreach, decisions, outputs);
                    }
                    return false;
                }
            }
        }
        if is_svi_if(&route.egress_if) {
            let vid = route.egress_vlan.unwrap_or(1);
            let svi_mac = dev
                .interfaces
                .get(&route.egress_if)
                .map(|i| i.mac)
                .unwrap_or(MacAddr::ZERO);
            let dst_mac = resolve_next_hop_mac_v6(
                topo,
                dev.id,
                &route.egress_if,
                Some(vid),
                route.next_hop_ip,
            );
            let mut base = EthernetFrame::new(
                self.alloc_frame_id(),
                svi_mac,
                dst_mac,
                None,
                ETHERTYPE_IPV6,
                L2Payload::Ipv6(pkt),
            );
            base.l3_data_bytes = data_bytes;
            self.svi_switch_egress(topo, dev.id, vid, base, decisions, outputs);
            return true;
        }
        let phys = physical_if_name(&route.egress_if).to_string();
        let Some(iface) = dev.interfaces.get(&phys) else {
            return false;
        };
        let dst_mac = if phys.starts_with("st0.") {
            MacAddr::BROADCAST
        } else {
            resolve_next_hop_mac_v6(topo, dev.id, &phys, route.egress_vlan, route.next_hop_ip)
        };
        let fid = self.alloc_frame_id();
        let mut frame = EthernetFrame::new(
            fid,
            iface.mac,
            dst_mac,
            if phys.starts_with("st0.") {
                None
            } else {
                route.egress_vlan.map(|vid| Dot1QTag { vid, pcp: 0 })
            },
            ETHERTYPE_IPV6,
            L2Payload::Ipv6(pkt),
        );
        frame.l3_data_bytes = data_bytes;
        outputs.push((phys, frame));
        true
    }

    #[allow(clippy::too_many_arguments)]
    fn evaluate_zone_screen(
        &self,
        topo: &mut Topology,
        dev: &Device,
        logical_if: &str,
        ingress_vrf: Option<&str>,
        data_bytes: Option<u16>,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        payload: &L3Payload,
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
        let (proto, _, _) = match src_ip {
            IpAddr::V4(_) => extract_l3_ports(payload),
            IpAddr::V6(_) => extract_l3_ports_v6(payload),
        };

        let mut triggered: Option<&'static str> = None;

        if screen.ip_spoofing {
            let skip_dhcp_unspec = matches!(payload, L3Payload::Dhcp(_))
                && matches!(src_ip, IpAddr::V4(v4) if v4.is_unspecified());
            if !skip_dhcp_unspec {
                let spoofed = match src_ip {
                    IpAddr::V4(v4) => {
                        v4.is_unspecified()
                            || v4.is_broadcast()
                            || v4.is_multicast()
                            || v4.octets()[0] == 127
                            || dev.l3_ips_in_vrf(ingress_vrf).iter().any(|(_, c)| c.addr == v4)
                            || matches!(
                                resolve_route(dev, ingress_vrf, v4),
                                Some(RouteResolution::Forward(r)) if !zone_if_matches(&r.egress_if, logical_if)
                            )
                    }
                    IpAddr::V6(v6) => {
                        v6.is_unspecified()
                            || v6.is_multicast()
                            || v6.is_loopback()
                            || dev.primary_l3_ipv6s().iter().any(|(_, c)| c.addr == v6)
                            || matches!(
                                resolve_route_v6(dev, v6),
                                Some(RouteResolutionV6::Forward(r)) if !zone_if_matches(&r.egress_if, logical_if)
                            )
                    }
                };
                if spoofed {
                    triggered = Some("ip spoofing");
                }
            }
        }

        if triggered.is_none() && screen.icmp_ping_death && matches!(payload, L3Payload::Icmp(_)) {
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
            && screen.icmp_large
            && matches!(payload, L3Payload::Icmp(_))
            && data_bytes.is_some_and(|sz| sz > 1024)
        {
            triggered = Some("icmp large");
        }

        if triggered.is_none() && matches!(payload, L3Payload::Icmp(_)) {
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

fn evaluate_service_port(dev: &Device, proto: ServiceProto, port: u16) -> (bool, String) {
    match proto {
        ServiceProto::Ssh => {
            if dev.kind.is_junos() && port == 22 {
                (true, format!("SSH server ready on {}", dev.name))
            } else {
                (false, format!("SSH port {port} closed on {}", dev.name))
            }
        }
        ServiceProto::Telnet => {
            if dev.kind.is_junos() && port == 23 {
                (true, format!("Telnet ready on {}", dev.name))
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

fn resolve_route_v6(dev: &Device, dst_ip: Ipv6Addr) -> Option<RouteResolutionV6> {
    let mut best: Option<(u8, u32, RouteResolutionV6)> = None;
    for iface in dev.interfaces.values() {
        if !iface.is_up() {
            continue;
        }
        for cidr in &iface.ipv6 {
            if cidr.contains(dst_ip)
                && best
                    .as_ref()
                    .is_none_or(|(p, pref, _)| cidr.prefix_len > *p || (cidr.prefix_len == *p && 0 < *pref))
            {
                best = Some((
                    cidr.prefix_len,
                    0,
                    RouteResolutionV6::Forward(RouteMatchV6 {
                        egress_if: iface.name.clone(),
                        next_hop_ip: dst_ip,
                        egress_vlan: iface_egress_vlan(dev, iface),
                        src_ip: cidr.addr,
                    }),
                ));
            }
        }
    }

    for r in &dev.static_routes_v6 {
        if !r.prefix.contains(dst_ip) {
            continue;
        }
        let cand = match r.next_hop {
            RouteNextHopV6::Ip(nh_ip) => {
                let mut found = None;
                for iface in dev.interfaces.values() {
                    if !iface.is_up() {
                        continue;
                    }
                    if let Some(cidr) = iface.ipv6.iter().find(|c| c.contains(nh_ip)) {
                        found = Some(RouteMatchV6 {
                            egress_if: iface.name.clone(),
                            next_hop_ip: nh_ip,
                            egress_vlan: iface_egress_vlan(dev, iface),
                            src_ip: cidr.addr,
                        });
                        break;
                    }
                }
                let Some(m) = found else {
                    continue;
                };
                RouteResolutionV6::Forward(m)
            }
            RouteNextHopV6::Discard => RouteResolutionV6::Discard,
            RouteNextHopV6::Reject => RouteResolutionV6::Reject,
        };
        if best.as_ref().is_none_or(|(p, pref, _)| {
            r.prefix.prefix_len > *p || (r.prefix.prefix_len == *p && r.preference < *pref)
        }) {
            best = Some((r.prefix.prefix_len, r.preference, cand));
        }
    }

    if let Some((_, _, res)) = best {
        return Some(res);
    }

    if let Some(gw) = dev.default_ipv6_gateway() {
        if gw != dst_ip {
            for iface in dev.interfaces.values() {
                if !iface.is_up() {
                    continue;
                }
                for cidr in &iface.ipv6 {
                    if cidr.contains(gw) || (gw.is_unicast_link_local() && !iface.ipv6.is_empty()) {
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
                        }));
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
    let has_vlan_tagging_cfg = dev.junos.as_ref().is_some_and(|j| {
        j.active
            .get_path(&["interfaces".into(), if_name.into(), "vlan-tagging".into()])
            .is_some_and(|n| n.active)
            || j.active
                .get_path(&[
                    "interfaces".into(),
                    if_name.into(),
                    "flexible-vlan-tagging".into(),
                ])
                .is_some_and(|n| n.active)
    });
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

fn resolve_next_hop_mac_v6(
    topo: &Topology,
    from_dev: DeviceId,
    from_if: &str,
    egress_vlan: Option<u16>,
    target_ip: Ipv6Addr,
) -> MacAddr {
    // BFS through L2 switches/LAGs/VLANs from (from_dev, from_if) to locate the L3 neighbor holding target_ip
    let mut visited = std::collections::BTreeSet::new();
    let mut q: VecDeque<(DeviceId, String, Option<u16>)> = VecDeque::new();
    if is_svi_if(from_if) {
        if let Some(sdev) = topo.devices.get(&from_dev) {
            let vid = egress_vlan.or_else(|| sdev.svi_vlan_id(from_if)).unwrap_or(1);
            for cand in sdev.interfaces.values() {
                if !cand.is_logical && cand.is_up() {
                    if sdev
                        .stp_ports
                        .get(&cand.name)
                        .is_some_and(|s| s.state == StpState::Blocking)
                    {
                        continue;
                    }
                    let eff = sdev
                        .lag_members
                        .get(&cand.name)
                        .and_then(|ae| sdev.interfaces.get(ae))
                        .unwrap_or(cand);
                    if !eff.is_up() {
                        continue;
                    }
                    let out_vid = match &eff.port_mode {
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
                    };
                    if let Some(wire_vid) = out_vid {
                        if let Some((_, pd, pif)) = topo.peer_of(from_dev, &cand.name) {
                            q.push_back((pd, pif, wire_vid));
                        }
                    }
                }
            }
        }
    } else if from_if == "wlan0" {
        if let Some(sdev) = topo.devices.get(&from_dev) {
            if let Some(ap_id) = sdev.host.as_ref().and_then(|h| h.wlan_connected_ap) {
                q.push_back((ap_id, "wlan0".into(), None));
            }
        }
    } else if from_if.starts_with("ae") {
        if let Some(sdev) = topo.devices.get(&from_dev) {
            if sdev.interfaces.get(from_if).is_some_and(|i| i.is_up()) {
                for (phys, ae) in &sdev.lag_members {
                    if ae == from_if
                        && sdev.interfaces.get(phys).is_some_and(|i| i.is_up())
                        && sdev
                            .stp_ports
                            .get(phys)
                            .is_none_or(|s| s.state == StpState::Forwarding)
                    {
                        if let Some((_, pd, pif)) = topo.peer_of(from_dev, phys) {
                            q.push_back((pd, pif, egress_vlan));
                        }
                    }
                }
            }
        }
    } else if let Some((_, peer_dev, peer_if)) = topo.peer_of(from_dev, from_if) {
        q.push_back((peer_dev, peer_if, egress_vlan));
    }

    while let Some((did, ifn, wire_vid)) = q.pop_front() {
        if !visited.insert((did, ifn.clone(), wire_vid)) {
            continue;
        }
        let Some(d) = topo.devices.get(&did) else {
            continue;
        };
        if d.kind == crate::model::DeviceKind::WirelessAp {
            let ac_ref = d
                .ap
                .as_ref()
                .and_then(|ap| ap.adopted_by)
                .and_then(|ac_id| topo.devices.get(&ac_id))
                .and_then(|ac_d| ac_d.ac.as_ref());
            if ifn == "wlan0" {
                let mut client_vid = 1u16;
                if let Some(src_dev) = topo.devices.get(&from_dev) {
                    if let Some(ssid) = src_dev.host.as_ref().and_then(|h| h.wlan_ssid.as_ref()) {
                        if let Some(w) = ac_ref.and_then(|ac| ac.wlans.iter().find(|w| &w.ssid == ssid)) {
                            client_vid = w.vlan_id;
                        }
                    }
                }
                for client in topo.devices.values() {
                    if client.id == from_dev {
                        continue;
                    }
                    let Some(h) = &client.host else { continue };
                    if h.wlan_connected_ap != Some(did) {
                        continue;
                    }
                    let c_vid = h
                        .wlan_ssid
                        .as_ref()
                        .and_then(|s| ac_ref.and_then(|ac| ac.wlans.iter().find(|w| &w.ssid == s)))
                        .map(|w| w.vlan_id)
                        .unwrap_or(1);
                    if c_vid == client_vid {
                        if let Some(w_if) = client.interfaces.get("wlan0").filter(|i| i.is_up()) {
                            if w_if.ipv6.iter().any(|c| c.addr == target_ip) {
                                return w_if.mac;
                            }
                        }
                    }
                }
                if let Some((_, pd, pif)) = topo.peer_of(did, "ge-0/0/0") {
                    q.push_back((pd, pif, Some(client_vid)));
                }
            } else {
                for client in topo.devices.values() {
                    let Some(h) = &client.host else { continue };
                    if h.wlan_connected_ap != Some(did) {
                        continue;
                    }
                    let c_vid = h
                        .wlan_ssid
                        .as_ref()
                        .and_then(|s| ac_ref.and_then(|ac| ac.wlans.iter().find(|w| &w.ssid == s)))
                        .map(|w| w.vlan_id)
                        .unwrap_or(1);
                    let vlan_ok = match wire_vid {
                        Some(v) => c_vid == v,
                        None => c_vid == 1 || ac_ref.is_some_and(|ac| ac.mgmt_vlan == c_vid),
                    };
                    if vlan_ok {
                        if let Some(w_if) = client.interfaces.get("wlan0").filter(|i| i.is_up()) {
                            if w_if.ipv6.iter().any(|c| c.addr == target_ip) {
                                return w_if.mac;
                            }
                        }
                    }
                }
            }
            continue;
        }

        let Some(phys_iface) = d.interfaces.get(&ifn) else {
            continue;
        };
        if !phys_iface.is_up() {
            continue;
        }
        let logical_in = d
            .lag_members
            .get(&ifn)
            .cloned()
            .unwrap_or_else(|| ifn.clone());
        let Some(eff_in_if) = d.interfaces.get(&logical_in) else {
            continue;
        };
        if !eff_in_if.is_up() {
            continue;
        }

        // Check direct L3 match on this interface / LAG / ROAS sub-interface
        if let Some(vid) = wire_vid {
            if let Some(roas_if_name) = resolve_roas_tagged_interface(d, &logical_in, vid) {
                if let Some(rif) = d.interfaces.get(&roas_if_name).filter(|i| i.is_up()) {
                    if rif.ipv6.iter().any(|c| c.addr == target_ip) {
                        return rif.mac;
                    }
                }
            }
        } else if eff_in_if.ipv6.iter().any(|c| c.addr == target_ip) {
            return eff_in_if.mac;
        } else if phys_iface.ipv6.iter().any(|c| c.addr == target_ip) {
            return phys_iface.mac;
        }

        let in_is_switched = d.kind.supports_ethernet_switching()
            && !matches!(eff_in_if.port_mode, SwitchPortMode::Routed)
            && !(wire_vid.is_some() && is_roas_interface(d, &logical_in));
        if in_is_switched {
            if d.stp_ports
                .get(&ifn)
                .is_some_and(|s| s.state == StpState::Blocking)
            {
                continue;
            }
            let vlan_id = match &eff_in_if.port_mode {
                SwitchPortMode::Access { vlan_id } => {
                    if wire_vid.is_some() {
                        continue;
                    }
                    *vlan_id
                }
                SwitchPortMode::Trunk {
                    allowed_vlans,
                    native_vlan,
                } => match wire_vid {
                    Some(v) if allowed_vlans.contains(&v) => v,
                    None => match *native_vlan {
                        Some(nv) => nv,
                        None => continue,
                    },
                    _ => continue,
                },
                SwitchPortMode::Routed => continue,
            };

            if let Some(svi) = d
                .vlans
                .get(&vlan_id)
                .and_then(|v| v.l3_interface.as_ref())
                .and_then(|name| d.interfaces.get(name))
                .filter(|i| i.is_up())
            {
                if svi.ipv6.iter().any(|c| c.addr == target_ip) {
                    return svi.mac;
                }
            }

            for cand_if in d.interfaces.values() {
                if cand_if.is_logical || cand_if.name == ifn || !cand_if.is_up() {
                    continue;
                }
                if d.stp_ports
                    .get(&cand_if.name)
                    .is_some_and(|s| s.state == StpState::Blocking)
                {
                    continue;
                }
                let cand_logical = d
                    .lag_members
                    .get(&cand_if.name)
                    .cloned()
                    .unwrap_or_else(|| cand_if.name.clone());
                if cand_logical == logical_in {
                    continue;
                }
                let Some(cand_eff) = d.interfaces.get(&cand_logical) else {
                    continue;
                };
                if !cand_eff.is_up() {
                    continue;
                }
                let out_vid = match &cand_eff.port_mode {
                    SwitchPortMode::Access { vlan_id: acc_vid } if *acc_vid == vlan_id => {
                        Some(None)
                    }
                    SwitchPortMode::Trunk {
                        allowed_vlans,
                        native_vlan,
                    } if allowed_vlans.contains(&vlan_id) || *native_vlan == Some(vlan_id) => {
                        if *native_vlan == Some(vlan_id) {
                            Some(None)
                        } else {
                            Some(Some(vlan_id))
                        }
                    }
                    _ => None,
                };
                if let Some(next_wire_vid) = out_vid {
                    if let Some((_, nd, nif)) = topo.peer_of(did, &cand_if.name) {
                        q.push_back((nd, nif, next_wire_vid));
                    }
                }
            }
        }
    }
    MacAddr::BROADCAST
}
