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
}

impl fmt::Display for RouteNextHopV6 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ip(ip) => write!(f, "to {ip}"),
            Self::Discard => write!(f, "Discard"),
            Self::Reject => write!(f, "Reject"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StaticRouteV6 {
    pub prefix: Ipv6Cidr,
    pub next_hop: RouteNextHopV6,
    pub preference: u32,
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
            Self::L3Vpn => "BGP-VRF",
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
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FirewallActionKind {
    Accept,
    Discard,
    Reject,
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
    pub extra_protocols: Vec<FirewallMatchProto>,
    #[serde(default)]
    pub extra_destination_ports: Vec<u16>,
    #[serde(default)]
    pub extra_source_ports: Vec<u16>,
    #[serde(default)]
    pub ports: Vec<u16>,
    #[serde(default)]
    pub next_term: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FirewallFilter {
    pub name: String,
    pub is_v6: bool,
    pub terms: Vec<FirewallTerm>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum RouteFilterMatch {
    Exact,
    #[default]
    OrLonger,
    Longer,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PolicyTerm {
    pub name: String,
    pub from_protocol: Option<RoutingProtocol>,
    #[serde(default)]
    pub from_interface: Option<String>,
    pub from_prefix_list: Option<String>,
    pub from_route_filters: Vec<(Ipv4Cidr, RouteFilterMatch)>,
    pub local_pref: Option<u32>,
    pub metric: Option<u32>,
    pub next_hop_self: bool,
    #[serde(default)]
    pub load_balance_per_packet: bool,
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NatPool {
    pub name: String,
    pub kind: NatKind,
    pub address: Ipv4Cidr,
    #[serde(default)]
    pub port: Option<u16>,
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
