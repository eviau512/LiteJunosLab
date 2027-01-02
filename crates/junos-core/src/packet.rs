use serde::{Deserialize, Serialize};
use std::net::{Ipv4Addr, Ipv6Addr};

use crate::model::{Ipv6Cidr, MacAddr};

pub const ETHERTYPE_IPV4: u16 = 0x0800;
pub const ETHERTYPE_ARP: u16 = 0x0806;
pub const ETHERTYPE_IPV6: u16 = 0x86dd;
pub const ETHERTYPE_LLDP: u16 = 0x88cc;
pub const ETHERTYPE_MPLS: u16 = 0x8847;
pub const ETHERTYPE_EAPOL: u16 = 0x888e;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Dot1QTag {
    pub vid: u16,
    pub pcp: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MplsLabel {
    pub label: u32,
    pub exp: u8,
    pub bos: bool,
    pub ttl: u8,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EthernetFrame {
    pub id: u64,
    pub src_mac: MacAddr,
    pub dst_mac: MacAddr,
    pub vlan_tag: Option<Dot1QTag>,
    #[serde(default)]
    pub mpls_labels: Vec<MplsLabel>,
    pub ethertype: u16,
    pub payload: L2Payload,
    #[serde(default)]
    pub l3_data_bytes: Option<u16>,
    #[serde(default)]
    pub icmp_embedded_v4: Option<EmbeddedFlowV4>,
    #[serde(default)]
    pub icmp_embedded_v6: Option<EmbeddedFlowV6>,
    #[serde(default)]
    pub tcp_flags: Option<TcpFlags>,
    #[serde(default)]
    pub esp: Option<EspHeader>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inner_esp_payload: Option<Box<L2Payload>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inner_esp_meta: Option<Box<InnerEspMeta>>,
    #[serde(default)]
    pub df: bool,
    #[serde(default)]
    pub dscp: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icmp_code: Option<u8>,
}

/// Inner packet metadata preserved across IPsec ESP encapsulation/decapsulation
/// so outer ESP frames do not leak or lose inner TCP flags, ICMP error flow/code,
/// DF bit, DSCP, or L3 payload size.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InnerEspMeta {
    #[serde(default)]
    pub tcp_flags: Option<TcpFlags>,
    #[serde(default)]
    pub icmp_embedded_v4: Option<EmbeddedFlowV4>,
    #[serde(default)]
    pub icmp_embedded_v6: Option<EmbeddedFlowV6>,
    #[serde(default)]
    pub icmp_code: Option<u8>,
    #[serde(default)]
    pub df: bool,
    #[serde(default)]
    pub dscp: u8,
    #[serde(default)]
    pub l3_data_bytes: Option<u16>,
}

impl EthernetFrame {
    pub fn new(
        id: u64,
        src_mac: MacAddr,
        dst_mac: MacAddr,
        vlan_tag: Option<Dot1QTag>,
        ethertype: u16,
        payload: L2Payload,
    ) -> Self {
        let tcp_flags = match &payload {
            L2Payload::Ipv4(ip) => default_tcp_flags_for(ip.protocol, &ip.payload),
            L2Payload::Ipv6(ip6) => default_tcp_flags_for(ip6.next_header, &ip6.payload),
            _ => None,
        };
        Self {
            id,
            src_mac,
            dst_mac,
            vlan_tag,
            mpls_labels: Vec::new(),
            ethertype,
            payload,
            l3_data_bytes: None,
            icmp_embedded_v4: None,
            icmp_embedded_v6: None,
            tcp_flags,
            esp: None,
            inner_esp_payload: None,
            inner_esp_meta: None,
            df: false,
            dscp: 0,
            icmp_code: None,
        }
    }

    pub fn protocol_label(&self) -> &'static str {
        if !self.mpls_labels.is_empty() {
            return "MPLS";
        }
        if self.esp.is_some() {
            return "ESP";
        }
        match &self.payload {
            L2Payload::Arp(_) => "ARP",
            L2Payload::Lldp { .. } => "LLDP",
            L2Payload::Bpdu { .. } => "STP",
            L2Payload::Eapol { .. } => "802.1X",
            L2Payload::Ipv4(ip) => {
                if ip.protocol == 50 {
                    "ESP"
                } else {
                    payload_label(&ip.payload)
                }
            }
            L2Payload::Ipv6(ip6) => {
                if ip6.next_header == 50 {
                    "ESP"
                } else {
                    match &ip6.payload {
                        L3Payload::Icmp(_) => "ICMPv6",
                        L3Payload::Ndp { .. } => "NDP",
                        _ => "IPv6",
                    }
                }
            }
        }
    }

    pub fn summary(&self) -> String {
        let vlan = self
            .vlan_tag
            .map(|t| format!(" [802.1Q VID={}]", t.vid))
            .unwrap_or_default();
        let mpls = if self.mpls_labels.is_empty() {
            String::new()
        } else {
            let ls: Vec<String> = self
                .mpls_labels
                .iter()
                .map(|l| l.label.to_string())
                .collect();
            format!(" [MPLS L={}]", ls.join("->"))
        };
        let esp_tag = self
            .esp
            .as_ref()
            .map(|e| format!(" [ESP SPI=0x{:08x}]", e.spi))
            .unwrap_or_default();
        let tcp_tag = self
            .tcp_flags
            .as_ref()
            .map(|f| {
                let lbl = f.short_label();
                if lbl.is_empty() {
                    String::new()
                } else {
                    format!(" [{lbl}]")
                }
            })
            .unwrap_or_default();
        match &self.payload {
            L2Payload::Arp(arp) => {
                let op = match arp.op {
                    ArpOp::Request => "Who has",
                    ArpOp::Reply => "Reply",
                };
                format!("ARP {op} {} (src {}){vlan}{mpls}", arp.target_ip, arp.sender_ip)
            }
            L2Payload::Lldp {
                chassis_name,
                port_name,
            } => format!("LLDP {chassis_name} ({port_name}){vlan}"),
            L2Payload::Bpdu {
                root_id,
                root_cost,
                bridge_id,
                ..
            } => format!("RSTP BPDU Root={root_id} Cost={root_cost} Br={bridge_id}"),
            L2Payload::Eapol {
                username, success, ..
            } => match success {
                Some(true) => format!("EAPOL-Success ({username})"),
                Some(false) => format!("EAPOL-Failure ({username})"),
                None => format!("EAPOL-Response ({username})"),
            },
            L2Payload::Ipv4(ip) => {
                if ip.protocol == 50 {
                    format!(
                        "ESP: {} -> {}{esp_tag}{vlan}{mpls}",
                        ip.src_ip, ip.dst_ip
                    )
                } else {
                    format!(
                        "{}: {} -> {}{tcp_tag}{esp_tag}{vlan}{mpls}",
                        payload_summary(&ip.payload),
                        ip.src_ip,
                        ip.dst_ip
                    )
                }
            }
            L2Payload::Ipv6(ip6) => {
                if ip6.next_header == 50 {
                    format!(
                        "ESP: {} -> {}{esp_tag}{vlan}{mpls}",
                        ip6.src_ip, ip6.dst_ip
                    )
                } else {
                    format!(
                        "IPv6 {}: {} -> {}{tcp_tag}{esp_tag}{vlan}{mpls}",
                        payload_summary(&ip6.payload),
                        ip6.src_ip,
                        ip6.dst_ip
                    )
                }
            }
        }
    }
}

fn payload_label(payload: &L3Payload) -> &'static str {
    match payload {
        L3Payload::Icmp(_) => "ICMP",
        L3Payload::HttpProbe { .. } => "HTTP",
        L3Payload::Dhcp(_) => "DHCP",
        L3Payload::Dns(_) => "DNS",
        L3Payload::ServiceProbe { proto, .. } => proto.label(),
        L3Payload::Ndp { .. } => "NDP",
        L3Payload::Capwap { .. } => "CAPWAP",
    }
}

fn payload_summary(payload: &L3Payload) -> String {
    match payload {
        L3Payload::Icmp(icmp) => match icmp {
            IcmpPacket::EchoRequest { seq, .. } => format!("ICMP Echo Request seq={seq}"),
            IcmpPacket::EchoReply { seq, .. } => format!("ICMP Echo Reply seq={seq}"),
            IcmpPacket::TimeExceeded => "ICMP Time Exceeded".to_string(),
            IcmpPacket::DestUnreachable => "ICMP Dest Unreachable".to_string(),
            IcmpPacket::PacketTooBig { mtu } => format!("ICMPv6 Packet Too Big (MTU={mtu})"),
        },
        L3Payload::HttpProbe {
            is_reply,
            path,
            status_code,
            ..
        } => {
            if *is_reply {
                format!("HTTP {status_code} OK")
            } else {
                format!("HTTP GET {path}")
            }
        }
        L3Payload::Dhcp(d) => match d.op {
            DhcpOp::Discover => format!("DHCP Discover ({})", d.client_mac),
            DhcpOp::Offer => format!(
                "DHCP Offer {}",
                d.offered_ip.map(|i| i.to_string()).unwrap_or_default()
            ),
            DhcpOp::Request => format!(
                "DHCP Request {}",
                d.offered_ip.map(|i| i.to_string()).unwrap_or_default()
            ),
            DhcpOp::Ack => format!(
                "DHCP Ack {}",
                d.offered_ip.map(|i| i.to_string()).unwrap_or_default()
            ),
            DhcpOp::Release => format!("DHCP Release ({})", d.client_mac),
        },
        L3Payload::Dns(dns) => match dns.op {
            DnsOp::Query => format!("DNS Query {}", dns.hostname),
            DnsOp::Response => format!("DNS Response {}", dns.hostname),
            DnsOp::Register => format!("DNS Register {}", dns.hostname),
        },
        L3Payload::ServiceProbe {
            proto,
            is_reply,
            detail,
            ok,
            ..
        } => {
            if *is_reply {
                format!(
                    "{} {} ({detail})",
                    proto.label(),
                    if *ok { "OK" } else { "ERR" }
                )
            } else {
                format!("{} {detail}", proto.label())
            }
        }
        L3Payload::Ndp {
            is_ra,
            is_rs,
            is_ns,
            is_na,
            target,
            prefix,
            ..
        } => {
            if *is_rs {
                "NDP Router Solicitation".into()
            } else if *is_ra {
                format!(
                    "NDP RA {}",
                    prefix.map(|p| p.to_string()).unwrap_or_default()
                )
            } else if *is_ns {
                format!("NDP NS {target}")
            } else if *is_na {
                format!("NDP NA {target}")
            } else {
                "NDP".into()
            }
        }
        L3Payload::Capwap { op, ap_name, ok } => {
            format!("CAPWAP {op} {ap_name} ({})", if *ok { "OK" } else { "REQ" })
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum L2Payload {
    Arp(ArpPacket),
    Ipv4(Ipv4Packet),
    Ipv6(Ipv6Packet),
    Lldp {
        chassis_name: String,
        port_name: String,
    },
    Bpdu {
        root_id: String,
        root_cost: u32,
        bridge_id: String,
        port_id: u16,
    },
    Eapol {
        username: String,
        password: String,
        success: Option<bool>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ArpOp {
    Request,
    Reply,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArpPacket {
    pub op: ArpOp,
    pub sender_mac: MacAddr,
    pub sender_ip: Ipv4Addr,
    pub target_mac: MacAddr,
    pub target_ip: Ipv4Addr,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmbeddedFlowV4 {
    pub orig_src: Ipv4Addr,
    pub orig_dst: Ipv4Addr,
    pub orig_proto: u8,
    pub orig_src_port: u16,
    pub orig_dst_port: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmbeddedFlowV6 {
    pub orig_src: Ipv6Addr,
    pub orig_dst: Ipv6Addr,
    pub orig_proto: u8,
    pub orig_src_port: u16,
    pub orig_dst_port: u16,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TcpFlags {
    #[serde(default)]
    pub syn: bool,
    #[serde(default)]
    pub ack: bool,
    #[serde(default)]
    pub fin: bool,
    #[serde(default)]
    pub rst: bool,
    #[serde(default)]
    pub psh: bool,
    #[serde(default)]
    pub urg: bool,
    #[serde(default)]
    pub seq: u32,
    #[serde(default)]
    pub ack_num: u32,
}

impl TcpFlags {
    pub fn syn_only() -> Self {
        Self {
            syn: true,
            ..Self::default()
        }
    }

    pub fn syn_ack() -> Self {
        Self {
            syn: true,
            ack: true,
            ..Self::default()
        }
    }

    pub fn ack_only() -> Self {
        Self {
            ack: true,
            ..Self::default()
        }
    }

    pub fn rst_only() -> Self {
        Self {
            rst: true,
            ..Self::default()
        }
    }

    pub fn short_label(&self) -> String {
        let mut parts = Vec::new();
        if self.syn {
            parts.push("SYN");
        }
        if self.ack {
            parts.push("ACK");
        }
        if self.fin {
            parts.push("FIN");
        }
        if self.rst {
            parts.push("RST");
        }
        if self.psh {
            parts.push("PSH");
        }
        if self.urg {
            parts.push("URG");
        }
        parts.join(",")
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EspHeader {
    pub spi: u32,
    #[serde(default)]
    pub seq: u32,
    #[serde(default)]
    pub outer_src: Option<Ipv4Addr>,
    #[serde(default)]
    pub outer_dst: Option<Ipv4Addr>,
    #[serde(default)]
    pub encryption: String,
    #[serde(default)]
    pub authentication: String,
}

pub fn default_tcp_flags_for(protocol: u8, payload: &L3Payload) -> Option<TcpFlags> {
    if protocol != 6 {
        return None;
    }
    match payload {
        L3Payload::HttpProbe { is_reply, .. } | L3Payload::ServiceProbe { is_reply, .. } => {
            if *is_reply {
                Some(TcpFlags::syn_ack())
            } else {
                Some(TcpFlags::syn_only())
            }
        }
        _ => Some(TcpFlags::ack_only()),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ipv4Packet {
    pub src_ip: Ipv4Addr,
    pub dst_ip: Ipv4Addr,
    pub ttl: u8,
    pub protocol: u8,
    pub payload: L3Payload,
}

impl Ipv4Packet {
    pub fn new(
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        ttl: u8,
        protocol: u8,
        payload: L3Payload,
    ) -> Self {
        Self {
            src_ip,
            dst_ip,
            ttl,
            protocol,
            payload,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ipv6Packet {
    pub src_ip: Ipv6Addr,
    pub dst_ip: Ipv6Addr,
    pub hop_limit: u8,
    pub next_header: u8,
    pub payload: L3Payload,
}

impl Ipv6Packet {
    pub fn new(
        src_ip: Ipv6Addr,
        dst_ip: Ipv6Addr,
        hop_limit: u8,
        next_header: u8,
        payload: L3Payload,
    ) -> Self {
        Self {
            src_ip,
            dst_ip,
            hop_limit,
            next_header,
            payload,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DhcpOp {
    Discover,
    Offer,
    Request,
    Ack,
    Release,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DhcpPacket {
    pub op: DhcpOp,
    pub client_mac: MacAddr,
    pub offered_ip: Option<Ipv4Addr>,
    pub prefix_len: u8,
    pub gateway: Option<Ipv4Addr>,
    pub dns: Option<Ipv4Addr>,
    pub server_ip: Option<Ipv4Addr>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DnsOp {
    Query,
    Response,
    Register,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsPacket {
    pub op: DnsOp,
    pub hostname: String,
    pub ipv4: Option<Ipv4Addr>,
    pub ipv6: Option<Ipv6Addr>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ServiceProto {
    Ssh,
    Telnet,
    Smtp,
    Pop3,
    Ftp,
    Tftp,
    Snmp,
    Tcp,
    Udp,
}

impl ServiceProto {
    pub fn label(self) -> &'static str {
        match self {
            Self::Ssh => "SSH",
            Self::Telnet => "TELNET",
            Self::Smtp => "SMTP",
            Self::Pop3 => "POP3",
            Self::Ftp => "FTP",
            Self::Tftp => "TFTP",
            Self::Snmp => "SNMP",
            Self::Tcp => "TCP",
            Self::Udp => "UDP",
        }
    }

    pub fn default_port(self) -> u16 {
        match self {
            Self::Ssh => 22,
            Self::Telnet => 23,
            Self::Smtp => 25,
            Self::Pop3 => 110,
            Self::Ftp => 21,
            Self::Tftp => 69,
            Self::Snmp => 161,
            Self::Tcp => 80,
            Self::Udp => 5000,
        }
    }

    pub fn is_udp(self) -> bool {
        matches!(self, Self::Tftp | Self::Snmp | Self::Udp)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum L3Payload {
    Icmp(IcmpPacket),
    HttpProbe {
        src_port: u16,
        dst_port: u16,
        is_reply: bool,
        path: String,
        status_code: u16,
    },
    Dhcp(DhcpPacket),
    Dns(DnsPacket),
    ServiceProbe {
        proto: ServiceProto,
        src_port: u16,
        dst_port: u16,
        is_reply: bool,
        detail: String,
        ok: bool,
    },
    Ndp {
        is_ra: bool,
        is_rs: bool,
        is_ns: bool,
        is_na: bool,
        target: Ipv6Addr,
        prefix: Option<Ipv6Cidr>,
        mac: Option<MacAddr>,
    },
    Capwap {
        op: String,
        ap_name: String,
        ok: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum IcmpPacket {
    EchoRequest { id: u16, seq: u16 },
    EchoReply { id: u16, seq: u16 },
    TimeExceeded,
    DestUnreachable,
    PacketTooBig { mtu: u32 },
}
