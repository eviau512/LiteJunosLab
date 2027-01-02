use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

use crate::model::{Ipv4Cidr, Ipv6Cidr, MacAddr, StaticRoute};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RouteNextHopV6 {
    Ip(Ipv6Addr),
    Discard,
    Reject,
    NextTable(String),
}

impl fmt::Display for RouteNextHopV6 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ip(ip) => write!(f, "to {ip}"),
            Self::Discard => write!(f, "Discard"),
            Self::Reject => write!(f, "Reject"),
            Self::NextTable(table) => write!(f, "to table {table}"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StaticRouteV6 {
    pub prefix: Ipv6Cidr,
    pub next_hop: RouteNextHopV6,
    pub preference: u32,
    #[serde(default)]
    pub resolve: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum RoutingProtocol {
    Direct,
    Static,
    Ospf,
    Isis,
    Rip,
    Bgp,
    Ldp,
    L3Vpn,
    Aggregate,
    Generate,
}

impl RoutingProtocol {
    pub fn junos_name(self) -> &'static str {
        match self {
            Self::Direct => "Direct",
            Self::Static => "Static",
            Self::Ospf => "OSPF",
            Self::Isis => "IS-IS",
            Self::Rip => "RIP",
            Self::Bgp => "BGP",
            Self::Ldp => "LDP",
            Self::L3Vpn => "BGP",
            Self::Aggregate | Self::Generate => "Aggregate",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DynamicRoute {
    pub protocol: RoutingProtocol,
    pub prefix: Ipv4Cidr,
    pub next_hop_ip: Ipv4Addr,
    pub egress_if: String,
    pub preference: u32,
    pub metric: u32,
    pub vrf: Option<String>,
    pub mpls_push_labels: Vec<u32>,
    pub as_path: Vec<u32>,
    pub local_pref: u32,
    pub med: u32,
    #[serde(default)]
    pub ecmp_next_hops: Vec<(Ipv4Addr, String)>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DynamicRouteV6 {
    #[serde(default = "default_routing_proto_ospf")]
    pub protocol: RoutingProtocol,
    pub prefix: Ipv6Cidr,
    pub next_hop_ip: Ipv6Addr,
    #[serde(default)]
    pub egress_if: String,
    #[serde(default)]
    pub preference: u32,
    #[serde(default)]
    pub metric: u32,
    #[serde(default)]
    pub vrf: Option<String>,
    #[serde(default)]
    pub mpls_push_labels: Vec<u32>,
    #[serde(default)]
    pub as_path: Vec<u32>,
    #[serde(default)]
    pub local_pref: u32,
    #[serde(default)]
    pub med: u32,
    #[serde(default)]
    pub ecmp_next_hops: Vec<(Ipv6Addr, String)>,
}

fn default_routing_proto_ospf() -> RoutingProtocol {
    RoutingProtocol::Ospf
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RsvpLspState {
    #[serde(default)]
    pub name: String,
    #[serde(default = "default_unspec_v4")]
    pub from: Ipv4Addr,
    #[serde(default = "default_unspec_v4")]
    pub to: Ipv4Addr,
    #[serde(default)]
    pub state: String,
    #[serde(default)]
    pub primary_path: Option<String>,
    #[serde(default)]
    pub active_path: Option<String>,
    #[serde(default)]
    pub ero_hops: Vec<Ipv4Addr>,
    #[serde(default)]
    pub out_label: Option<u32>,
    #[serde(default)]
    pub in_label: Option<u32>,
    #[serde(default)]
    pub egress_if: Option<String>,
    #[serde(default)]
    pub next_hop_ip: Option<Ipv4Addr>,
    #[serde(default)]
    pub cspf_enabled: bool,
    #[serde(default)]
    pub bandwidth_kbps: Option<u32>,
    #[serde(default)]
    pub fast_reroute: bool,
    #[serde(default)]
    pub up: bool,
}

impl Default for RsvpLspState {
    fn default() -> Self {
        Self {
            name: String::new(),
            from: Ipv4Addr::UNSPECIFIED,
            to: Ipv4Addr::UNSPECIFIED,
            state: String::new(),
            primary_path: None,
            active_path: None,
            ero_hops: Vec::new(),
            out_label: None,
            in_label: None,
            egress_if: None,
            next_hop_ip: None,
            cspf_enabled: false,
            bandwidth_kbps: None,
            fast_reroute: false,
            up: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BfdSessionState {
    #[serde(default)]
    pub interface: String,
    #[serde(default = "default_unspec_v4")]
    pub neighbor_ip: Ipv4Addr,
    #[serde(default)]
    pub neighbor_ipv6: Option<Ipv6Addr>,
    #[serde(default)]
    pub client_protocol: String,
    #[serde(default)]
    pub state: String,
    #[serde(default)]
    pub detect_time_ms: u32,
    #[serde(default)]
    pub tx_interval_ms: u32,
    #[serde(default)]
    pub multiplier: u8,
    #[serde(default)]
    pub up: bool,
}

impl Default for BfdSessionState {
    fn default() -> Self {
        Self {
            interface: String::new(),
            neighbor_ip: Ipv4Addr::UNSPECIFIED,
            neighbor_ipv6: None,
            client_protocol: String::new(),
            state: String::new(),
            detect_time_ms: 0,
            tx_interval_ms: 0,
            multiplier: 0,
            up: false,
        }
    }
}

fn default_unspec_v4() -> Ipv4Addr {
    Ipv4Addr::UNSPECIFIED
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LldpNeighbor {
    pub local_if: String,
    pub chassis_mac: MacAddr,
    pub port_id: String,
    pub system_name: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum StpRole {
    Root,
    Designated,
    Alternate,
}

impl StpRole {
    pub fn label(self) -> &'static str {
        match self {
            Self::Root => "ROOT",
            Self::Designated => "DESG",
            Self::Alternate => "ALTN",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum StpState {
    Forwarding,
    Blocking,
}

impl StpState {
    pub fn label(self) -> &'static str {
        match self {
            Self::Forwarding => "FWD",
            Self::Blocking => "BLK",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StpPortState {
    pub role: StpRole,
    pub state: StpState,
    pub cost: u32,
    pub root_id: String,
    pub designated_bridge_id: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FirewallMatchProto {
    Any,
    Icmp,
    Tcp,
    Udp,
    Ospf,
    Bgp,
    Isis,
    Gre,
    Esp,
    Ah,
    Vrrp,
    Pim,
    Igmp,
    Rip,
    Other(u8),
}

impl FirewallMatchProto {
    /// Convert an IP protocol number into `FirewallMatchProto`.
    pub fn from_ip_proto(proto: u8) -> Self {
        match proto {
            1 | 58 => Self::Icmp,
            2 => Self::Igmp,
            6 => Self::Tcp,
            17 => Self::Udp,
            47 => Self::Gre,
            50 => Self::Esp,
            51 => Self::Ah,
            89 => Self::Ospf,
            103 => Self::Pim,
            112 => Self::Vrrp,
            other => Self::Other(other),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FirewallActionKind {
    Accept,
    Discard,
    Reject,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CommunityActionKind {
    Add,
    Delete,
    Set,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommunityAction {
    pub kind: CommunityActionKind,
    pub community: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallPolicer {
    pub name: String,
    #[serde(default)]
    pub bandwidth_limit_bps: Option<u64>,
    #[serde(default)]
    pub burst_size_limit_bytes: Option<u64>,
    #[serde(default)]
    pub discard: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FirewallTerm {
    pub name: String,
    pub source_address: Option<Ipv4Cidr>,
    pub destination_address: Option<Ipv4Cidr>,
    pub source_address_v6: Option<Ipv6Cidr>,
    pub destination_address_v6: Option<Ipv6Cidr>,
    pub protocol: FirewallMatchProto,
    pub destination_port: Option<u16>,
    pub source_port: Option<u16>,
    pub action: FirewallActionKind,
    pub count_name: Option<String>,
    #[serde(default)]
    pub extra_source_addresses: Vec<Ipv4Cidr>,
    #[serde(default)]
    pub extra_destination_addresses: Vec<Ipv4Cidr>,
    #[serde(default)]
    pub extra_source_addresses_v6: Vec<Ipv6Cidr>,
    #[serde(default)]
    pub extra_destination_addresses_v6: Vec<Ipv6Cidr>,
    #[serde(default)]
    pub source_address_except: Vec<Ipv4Cidr>,
    #[serde(default)]
    pub destination_address_except: Vec<Ipv4Cidr>,
    #[serde(default)]
    pub source_address_v6_except: Vec<Ipv6Cidr>,
    #[serde(default)]
    pub destination_address_v6_except: Vec<Ipv6Cidr>,
    #[serde(default)]
    pub addresses: Vec<Ipv4Cidr>,
    #[serde(default)]
    pub addresses_except: Vec<Ipv4Cidr>,
    #[serde(default)]
    pub addresses_v6: Vec<Ipv6Cidr>,
    #[serde(default)]
    pub addresses_v6_except: Vec<Ipv6Cidr>,
    #[serde(default)]
    pub source_prefix_lists: Vec<String>,
    #[serde(default)]
    pub destination_prefix_lists: Vec<String>,
    #[serde(default)]
    pub source_prefix_list_except: Vec<String>,
    #[serde(default)]
    pub destination_prefix_list_except: Vec<String>,
    #[serde(default)]
    pub prefix_lists: Vec<String>,
    #[serde(default)]
    pub prefix_list_except: Vec<String>,
    #[serde(default)]
    pub dscps: Vec<u8>,
    #[serde(default)]
    pub dscp_except: bool,
    #[serde(default)]
    pub extra_protocols: Vec<FirewallMatchProto>,
    #[serde(default)]
    pub protocol_except: bool,
    #[serde(default)]
    pub extra_destination_ports: Vec<u16>,
    #[serde(default)]
    pub extra_source_ports: Vec<u16>,
    #[serde(default)]
    pub destination_port_ranges: Vec<(u16, u16)>,
    #[serde(default)]
    pub source_port_ranges: Vec<(u16, u16)>,
    #[serde(default)]
    pub port_ranges: Vec<(u16, u16)>,
    #[serde(default)]
    pub ports: Vec<u16>,
    #[serde(default)]
    pub destination_port_except: bool,
    #[serde(default)]
    pub source_port_except: bool,
    #[serde(default)]
    pub port_except: bool,
    #[serde(default)]
    pub icmp_types: Vec<u8>,
    #[serde(default)]
    pub icmp_type_except: bool,
    #[serde(default)]
    pub icmp_codes: Vec<u8>,
    #[serde(default)]
    pub icmp_code_except: bool,
    #[serde(default)]
    pub tcp_established: bool,
    #[serde(default)]
    pub tcp_initial: bool,
    #[serde(default)]
    pub has_unrecognized_match: bool,
    #[serde(default)]
    pub next_term: bool,
    #[serde(default)]
    pub policer: Option<String>,
    #[serde(default)]
    pub routing_instance: Option<String>,
    #[serde(default)]
    pub packet_mode: bool,
    #[serde(default)]
    pub log: bool,
    #[serde(default)]
    pub syslog: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FirewallFilter {
    pub name: String,
    pub is_v6: bool,
    pub terms: Vec<FirewallTerm>,
    #[serde(default)]
    pub policers: BTreeMap<String, FirewallPolicer>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum RouteFilterMatch {
    Exact,
    #[default]
    OrLonger,
    Longer,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RouteFilterMatchExt {
    Exact,
    OrLonger,
    Longer,
    Upto(u8),
    PrefixLengthRange(u8, u8),
    Through(Ipv4Cidr),
}

impl From<RouteFilterMatch> for RouteFilterMatchExt {
    fn from(m: RouteFilterMatch) -> Self {
        match m {
            RouteFilterMatch::Exact => Self::Exact,
            RouteFilterMatch::OrLonger => Self::OrLonger,
            RouteFilterMatch::Longer => Self::Longer,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PolicyTerm {
    pub name: String,
    pub from_protocol: Option<RoutingProtocol>,
    #[serde(default)]
    pub from_protocols: Vec<RoutingProtocol>,
    #[serde(default)]
    pub from_protocol_names: Vec<String>,
    #[serde(default)]
    pub from_interface: Option<String>,
    #[serde(default)]
    pub from_interfaces: Vec<String>,
    pub from_prefix_list: Option<String>,
    #[serde(default)]
    pub from_prefix_lists: Vec<String>,
    #[serde(default)]
    pub from_prefix_list_filters: Vec<(String, RouteFilterMatchExt)>,
    #[serde(default)]
    pub from_prefix_list_filter_inline_actions: Vec<Option<bool>>,
    pub from_route_filters: Vec<(Ipv4Cidr, RouteFilterMatch)>,
    #[serde(default)]
    pub from_route_filters_ext: Vec<(Ipv4Cidr, RouteFilterMatchExt)>,
    #[serde(default)]
    pub from_route_filter_inline_actions: Vec<Option<bool>>,
    #[serde(default)]
    pub from_route_filters_v6: Vec<(Ipv6Cidr, RouteFilterMatchExt)>,
    #[serde(default)]
    pub from_route_filter_v6_inline_actions: Vec<Option<bool>>,
    #[serde(default)]
    pub from_instances: Vec<String>,
    #[serde(default)]
    pub from_as_paths: Vec<String>,
    #[serde(default)]
    pub from_communities: Vec<String>,
    #[serde(default)]
    pub has_unrecognized_match: bool,
    pub local_pref: Option<u32>,
    pub metric: Option<u32>,
    #[serde(default)]
    pub external_type: Option<u8>,
    #[serde(default)]
    pub origin_override: Option<String>,
    pub next_hop_self: bool,
    #[serde(default)]
    pub load_balance_per_packet: bool,
    #[serde(default)]
    pub next_term: bool,
    #[serde(default)]
    pub next_policy: bool,
    #[serde(default)]
    pub as_path_prepend: Vec<u32>,
    #[serde(default)]
    pub community_actions: Vec<CommunityAction>,
    pub accept: Option<bool>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PolicyStatement {
    pub name: String,
    pub terms: Vec<PolicyTerm>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PolicyOptions {
    pub prefix_lists: BTreeMap<String, Vec<Ipv4Cidr>>,
    #[serde(default)]
    pub prefix_lists_v6: BTreeMap<String, Vec<Ipv6Cidr>>,
    #[serde(default)]
    pub as_paths: BTreeMap<String, String>,
    #[serde(default)]
    pub communities: BTreeMap<String, Vec<String>>,
    pub statements: BTreeMap<String, PolicyStatement>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VrrpGroupState {
    pub interface: String,
    pub group_id: u8,
    pub virtual_ip: Ipv4Addr,
    pub virtual_mac: MacAddr,
    pub priority: u8,
    pub is_master: bool,
    pub master_ip: Ipv4Addr,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum NatKind {
    SourcePat,
    InterfacePat,
    SourceOff,
    StaticOneToOne,
    Destination,
    DestinationOff,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default, Serialize, Deserialize)]
pub enum NatMatchScope {
    Interface,
    #[default]
    Zone,
    RoutingInstance,
    Any,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NatPool {
    pub name: String,
    pub kind: NatKind,
    pub address: Ipv4Cidr,
    #[serde(default)]
    pub end_address: Option<Ipv4Addr>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub port_no_translation: bool,
}

impl NatPool {
    /// Returns true if `ip` lies within this pool's configured CIDR or `to <end>` range.
    pub fn contains_ip(&self, ip: Ipv4Addr) -> bool {
        if let Some(end) = self.end_address {
            let v = u32::from(ip);
            let lo = u32::from(self.address.addr).min(u32::from(end));
            let hi = u32::from(self.address.addr).max(u32::from(end));
            (lo..=hi).contains(&v)
        } else {
            self.address.contains(ip)
        }
    }

    /// Deterministically selects a translated IP from the pool range for a given source IP.
    pub fn translate_ip(&self, src_ip: Ipv4Addr) -> Ipv4Addr {
        if let Some(end) = self.end_address {
            let lo = u32::from(self.address.addr).min(u32::from(end));
            let hi = u32::from(self.address.addr).max(u32::from(end));
            let span = (hi - lo) as u64 + 1;
            let offset = (u32::from(src_ip) as u64) % span;
            Ipv4Addr::from(lo + offset as u32)
        } else if self.address.prefix_len < 32 {
            let net = self.address.network_u32();
            let host_bits = 32 - self.address.prefix_len;
            let span = 1u64 << host_bits;
            let offset = (u32::from(src_ip) as u64) % span;
            Ipv4Addr::from(net + offset as u32)
        } else {
            self.address.addr
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NatRule {
    pub name: String,
    pub kind: NatKind,
    pub src_match: Ipv4Cidr,
    pub translated_ip: Ipv4Addr,
    pub dst_match: Option<Ipv4Cidr>,
    #[serde(default)]
    pub from_zone: Option<String>,
    #[serde(default)]
    pub to_zone: Option<String>,
    #[serde(default)]
    pub from_zones: Vec<String>,
    #[serde(default)]
    pub to_zones: Vec<String>,
    #[serde(default)]
    pub from_scope: NatMatchScope,
    #[serde(default)]
    pub to_scope: NatMatchScope,
    #[serde(default)]
    pub from_routing_instance: Option<String>,
    #[serde(default)]
    pub to_routing_instance: Option<String>,
    #[serde(default)]
    pub translated_prefix_len: Option<u8>,
    #[serde(default)]
    pub pool_end_ip: Option<Ipv4Addr>,
    #[serde(default)]
    pub port_no_translation: bool,
    #[serde(default)]
    pub dst_port: Option<u16>,
    #[serde(default)]
    pub translated_port: Option<u16>,
    #[serde(default)]
    pub pool_name: Option<String>,
    #[serde(default)]
    pub rule_set: Option<String>,
    #[serde(default)]
    pub hit_count: u64,
    #[serde(default)]
    pub extra_src_matches: Vec<Ipv4Cidr>,
    #[serde(default)]
    pub extra_dst_matches: Vec<Ipv4Cidr>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum InstanceType {
    VirtualRouter,
    Vrf,
}

impl InstanceType {
    pub fn label(self) -> &'static str {
        match self {
            Self::VirtualRouter => "virtual-router",
            Self::Vrf => "vrf",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoutingInstance {
    pub name: String,
    pub instance_type: InstanceType,
    pub interfaces: Vec<String>,
    pub route_distinguisher: Option<String>,
    pub vrf_import_targets: Vec<String>,
    pub vrf_export_targets: Vec<String>,
    pub static_routes: Vec<StaticRoute>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum MplsAction {
    Swap {
        out_label: u32,
        next_hop_ip: Ipv4Addr,
        egress_if: String,
    },
    Pop {
        next_hop_ip: Ipv4Addr,
        egress_if: String,
    },
    PopVrf {
        vrf_name: String,
        dst_prefix: Ipv4Cidr,
        #[serde(default)]
        v6_prefix: Option<Ipv6Cidr>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MplsLfibEntry {
    pub in_label: u32,
    pub prefix: Ipv4Cidr,
    pub action: MplsAction,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OspfNeighbor {
    pub interface: String,
    pub neighbor_id: Ipv4Addr,
    pub neighbor_ip: Ipv4Addr,
    pub area: String,
    pub state: String,
    /// Neighbor's configured OSPF DR-election priority (0..=255, default 128).
    #[serde(default)]
    pub priority: Option<u8>,
    /// Elected DR interface IP on broadcast segments (`None` on P2P or all-priority-0 segments).
    #[serde(default)]
    pub dr_ip: Option<Ipv4Addr>,
    /// Elected BDR interface IP on broadcast segments (`None` on P2P or single-eligible segments).
    #[serde(default)]
    pub bdr_ip: Option<Ipv4Addr>,
    /// Neighbor's role on the segment: `"DR"`, `"BDR"`, `"DROther"`, or `"P2P"`.
    #[serde(default)]
    pub role: Option<String>,
    /// Local router's interface role on the segment: `"DR"`, `"BDR"`, `"DROther"`, or `"P2P"`.
    #[serde(default)]
    pub local_role: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum OspfLsaType {
    Router,
    Network,
    Summary,
    AsbrSummary,
    External,
    NssaExternal,
}

impl OspfLsaType {
    pub fn junos_label(self) -> &'static str {
        match self {
            Self::Router => "Router",
            Self::Network => "Network",
            Self::Summary => "Summary",
            Self::AsbrSummary => "ASBRSum",
            Self::External => "Extern",
            Self::NssaExternal => "NSSA",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OspfLsaEntry {
    /// Area ID (e.g. `"0.0.0.0"`), or `None` for AS-wide Type 5 External LSAs.
    pub area: Option<String>,
    pub lsa_type: OspfLsaType,
    pub lsa_id: Ipv4Addr,
    pub advertising_router: Ipv4Addr,
    pub metric: u32,
    #[serde(default)]
    pub prefix_len: Option<u8>,
    #[serde(default)]
    pub external_type: Option<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum OspfRouteType {
    Intra,
    Inter,
    Ext1,
    Ext2,
}

impl OspfRouteType {
    pub fn junos_label(self) -> &'static str {
        match self {
            Self::Intra => "Intra",
            Self::Inter => "Inter",
            Self::Ext1 => "Ext1",
            Self::Ext2 => "Ext2",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OspfInterfaceState {
    pub interface: String,
    pub area: String,
    pub state: String,
    pub priority: u8,
    pub dr_ip: Option<Ipv4Addr>,
    pub bdr_ip: Option<Ipv4Addr>,
    pub neighbor_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ospf3Neighbor {
    pub interface: String,
    pub neighbor_id: Ipv4Addr,
    pub neighbor_link_local: Ipv6Addr,
    pub area: String,
    pub state: String,
    pub priority: u8,
    #[serde(default)]
    pub dr_ip: Option<Ipv4Addr>,
    #[serde(default)]
    pub bdr_ip: Option<Ipv4Addr>,
    pub role: String,
    pub local_role: String,
    #[serde(default)]
    pub vrf: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BgpPeerState {
    pub group: String,
    pub peer_ip: Ipv4Addr,
    pub peer_as: u32,
    pub local_as: u32,
    pub is_ibgp: bool,
    pub established: bool,
    pub received_prefixes: usize,
    pub export_policy: Option<String>,
    pub cluster_id: Option<Ipv4Addr>,
    #[serde(default)]
    pub families: Vec<String>,
    #[serde(default)]
    pub multihop_ttl: Option<u8>,
    #[serde(default)]
    pub peer_ip_v6: Option<Ipv6Addr>,
    #[serde(default)]
    pub local_ip_v6: Option<Ipv6Addr>,
    #[serde(default)]
    pub active_prefixes_v6: usize,
    #[serde(default)]
    pub received_prefixes_v6: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IsisAdjacency {
    pub interface: String,
    pub system_name: String,
    pub state: String,
    pub metric: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RipNeighbor {
    pub interface: String,
    pub peer_ip: Ipv4Addr,
    pub metric: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortSecurityConfig {
    pub mac_limit: usize,
    pub shutdown_on_violation: bool,
    pub static_macs: BTreeMap<MacAddr, u16>,
    #[serde(default)]
    pub allowed_macs: BTreeSet<MacAddr>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Dot1xPortState {
    pub enabled: bool,
    pub authenticated_macs: BTreeMap<MacAddr, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JunosDhcpPool {
    pub name: String,
    pub network: Ipv4Cidr,
    pub low: Ipv4Addr,
    pub high: Ipv4Addr,
    pub router: Option<Ipv4Addr>,
    pub dns: Option<Ipv4Addr>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DhcpRelayConfig {
    pub server_ips: Vec<Ipv4Addr>,
    pub interfaces: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JunosDhcpLease {
    pub ip: Ipv4Addr,
    pub mac: MacAddr,
    pub pool_name: String,
    pub interface: String,
    pub state: String,
}
