use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use crate::host::{DnsRecord, HostState};
use crate::junos::{apply_junos_config, JunosConfigState};
use crate::protocols::security::SecurityState;
use crate::protocols::types::{
    BgpPeerState, DhcpRelayConfig, Dot1xPortState, DynamicRoute, DynamicRouteV6, FirewallFilter,
    IsisAdjacency, JunosDhcpLease, JunosDhcpPool, LldpNeighbor, MplsLfibEntry, NatRule,
    Ospf3Neighbor, OspfNeighbor, PolicyOptions, PortSecurityConfig, RipNeighbor, RoutingInstance,
    RoutingProtocol, StaticRouteV6, StpPortState, VrrpGroupState,
};
use crate::wireless::{AcControllerState, AcStyle, ApState, WirelessSecurity, WlanProfile};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct DeviceId(pub u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct LinkId(pub u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct MacAddr(pub [u8; 6]);

impl MacAddr {
    pub const BROADCAST: Self = Self([0xff, 0xff, 0xff, 0xff, 0xff, 0xff]);
    pub const ZERO: Self = Self([0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);

    pub fn for_interface(dev_id: DeviceId, if_index: usize) -> Self {
        let d = dev_id.0;
        Self([
            0x02,
            0x4a,
            ((d >> 16) & 0xff) as u8,
            ((d >> 8) & 0xff) as u8,
            (d & 0xff) as u8,
            (if_index & 0xff) as u8,
        ])
    }

    pub fn is_broadcast(self) -> bool {
        self == Self::BROADCAST
    }

    pub fn is_multicast(self) -> bool {
        (self.0[0] & 0x01) != 0
    }

    pub fn to_windows_dash_string(self) -> String {
        format!(
            "{:02X}-{:02X}-{:02X}-{:02X}-{:02X}-{:02X}",
            self.0[0], self.0[1], self.0[2], self.0[3], self.0[4], self.0[5]
        )
    }

    /// Generates an EUI-64 link-local IPv6 address `fe80::.../64` from this MAC.
    pub fn link_local_ipv6(self) -> Ipv6Cidr {
        let b = self.0;
        let first = b[0] ^ 0x02;
        let addr = Ipv6Addr::new(
            0xfe80,
            0,
            0,
            0,
            u16::from_be_bytes([first, b[1]]),
            u16::from_be_bytes([b[2], 0xff]),
            u16::from_be_bytes([0xfe, b[3]]),
            u16::from_be_bytes([b[4], b[5]]),
        );
        Ipv6Cidr {
            addr,
            prefix_len: 64,
        }
    }
}

impl fmt::Display for MacAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            self.0[0], self.0[1], self.0[2], self.0[3], self.0[4], self.0[5]
        )
    }
}

impl FromStr for MacAddr {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let parts: Vec<&str> = s.trim().split(':').collect();
        if parts.len() != 6 {
            return Err(format!("invalid MAC address: {s}"));
        }
        let mut bytes = [0u8; 6];
        for (i, part) in parts.iter().enumerate() {
            bytes[i] = u8::from_str_radix(part, 16)
                .map_err(|_| format!("invalid MAC octet '{part}' in {s}"))?;
        }
        Ok(Self(bytes))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Ipv4Cidr {
    pub addr: Ipv4Addr,
    pub prefix_len: u8,
}

impl Ipv4Cidr {
    pub fn new(addr: Ipv4Addr, prefix_len: u8) -> Result<Self, String> {
        if prefix_len > 32 {
            return Err(format!("invalid prefix length /{prefix_len}"));
        }
        Ok(Self { addr, prefix_len })
    }

    pub fn mask(self) -> u32 {
        if self.prefix_len == 0 {
            0
        } else {
            (!0u32) << (32 - self.prefix_len)
        }
    }

    pub fn network_u32(self) -> u32 {
        u32::from(self.addr) & self.mask()
    }

    pub fn network(self) -> Ipv4Addr {
        Ipv4Addr::from(self.network_u32())
    }

    pub fn broadcast(self) -> Ipv4Addr {
        Ipv4Addr::from(self.network_u32() | !self.mask())
    }

    pub fn contains(self, ip: Ipv4Addr) -> bool {
        (u32::from(ip) & self.mask()) == self.network_u32()
    }

    pub fn same_subnet(self, other: Ipv4Addr) -> bool {
        self.contains(other)
    }

    pub fn network_cidr(self) -> Self {
        Self {
            addr: self.network(),
            prefix_len: self.prefix_len,
        }
    }
}

impl fmt::Display for Ipv4Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix_len)
    }
}

impl FromStr for Ipv4Cidr {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (ip_str, plen_str) = s
            .trim()
            .split_once('/')
            .ok_or_else(|| format!("expected CIDR address/prefix, got '{s}'"))?;
        let addr: Ipv4Addr = ip_str
            .parse()
            .map_err(|_| format!("invalid IPv4 address '{ip_str}'"))?;
        let prefix_len: u8 = plen_str
            .parse()
            .map_err(|_| format!("invalid prefix length '{plen_str}'"))?;
        Self::new(addr, prefix_len)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Ipv6Cidr {
    pub addr: Ipv6Addr,
    pub prefix_len: u8,
}

impl Ipv6Cidr {
    pub fn new(addr: Ipv6Addr, prefix_len: u8) -> Result<Self, String> {
        if prefix_len > 128 {
            return Err(format!("invalid IPv6 prefix length /{prefix_len}"));
        }
        Ok(Self { addr, prefix_len })
    }

    pub fn mask_u128(self) -> u128 {
        if self.prefix_len == 0 {
            0
        } else {
            (!0u128) << (128 - self.prefix_len)
        }
    }

    pub fn contains(self, ip: Ipv6Addr) -> bool {
        let m = self.mask_u128();
        (u128::from(ip) & m) == (u128::from(self.addr) & m)
    }

    pub fn same_subnet(self, other: Ipv6Addr) -> bool {
        self.contains(other)
    }
}

impl fmt::Display for Ipv6Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix_len)
    }
}

impl FromStr for Ipv6Cidr {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (ip_str, plen_str) = s
            .trim()
            .split_once('/')
            .ok_or_else(|| format!("expected IPv6 CIDR address/prefix, got '{s}'"))?;
        let addr: Ipv6Addr = ip_str
            .parse()
            .map_err(|_| format!("invalid IPv6 address '{ip_str}'"))?;
        let prefix_len: u8 = plen_str
            .parse()
            .map_err(|_| format!("invalid IPv6 prefix length '{plen_str}'"))?;
        Self::new(addr, prefix_len)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SwitchOsMode {
    Els,
    Legacy,
}

impl SwitchOsMode {
    pub fn label(self) -> &'static str {
        match self {
            Self::Els => "Modern ELS",
            Self::Legacy => "Legacy Non-ELS",
        }
    }

    pub fn junos_version(self) -> &'static str {
        match self {
            Self::Els => "23.4R1.9 (ELS)",
            Self::Legacy => "12.3R12.4 (Non-ELS)",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeviceKind {
    Router,
    Srx,
    L2Switch,
    L3Switch,
    WlcClassic,
    MistAc,
    WirelessAp,
    Pc,
}

impl DeviceKind {
    pub fn sku_name(self) -> &'static str {
        match self {
            Self::Router => "vMX-Lite",
            Self::Srx => "SRX300",
            Self::L2Switch => "EX-L2",
            Self::L3Switch => "EX-L3",
            Self::WlcClassic => "WLC-Classic",
            Self::MistAc => "Mist-AC",
            Self::WirelessAp => "AP-Lite",
            Self::Pc => "PC / Host",
        }
    }

    pub fn display_name(self) -> &'static str {
        match self {
            Self::Router => "Router",
            Self::Srx => "SRX Firewall",
            Self::L2Switch => "L2 Switch",
            Self::L3Switch => "L3 Switch",
            Self::WlcClassic => "WLC-Classic",
            Self::MistAc => "Mist-AC",
            Self::WirelessAp => "Wireless AP",
            Self::Pc => "PC / Host",
        }
    }

    pub fn prefix(self) -> &'static str {
        match self {
            Self::Router => "R",
            Self::Srx => "SRX",
            Self::L2Switch => "SW",
            Self::L3Switch => "L3SW",
            Self::WlcClassic => "WLC",
            Self::MistAc => "MistAC",
            Self::WirelessAp => "AP",
            Self::Pc => "PC",
        }
    }

    pub fn is_junos(self) -> bool {
        matches!(self, Self::Router | Self::Srx | Self::L2Switch | Self::L3Switch)
    }

    pub fn is_switch(self) -> bool {
        matches!(self, Self::L2Switch | Self::L3Switch)
    }

    pub fn supports_ethernet_switching(self) -> bool {
        matches!(self, Self::L2Switch | Self::L3Switch | Self::Srx)
    }

    pub fn can_forward_ip(self) -> bool {
        matches!(self, Self::Router | Self::L3Switch | Self::Srx)
    }

    pub fn is_l3_capable(self) -> bool {
        matches!(
            self,
            Self::Router | Self::L3Switch | Self::Srx | Self::WlcClassic | Self::MistAc | Self::Pc
        )
    }

    pub fn is_ac(self) -> bool {
        matches!(self, Self::WlcClassic | Self::MistAc)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SwitchPortMode {
    Routed,
    Access {
        vlan_id: u16,
    },
    Trunk {
        allowed_vlans: Vec<u16>,
        native_vlan: Option<u16>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Interface {
    pub name: String,
    pub mac: MacAddr,
    pub admin_up: bool,
    pub link_up: bool,
    pub description: String,
    pub ipv4: Vec<Ipv4Cidr>,
    #[serde(default)]
    pub ipv6: Vec<Ipv6Cidr>,
    pub port_mode: SwitchPortMode,
    pub rx_frames: u64,
    pub tx_frames: u64,
    pub is_logical: bool,
    #[serde(default)]
    pub unit_description: String,
    #[serde(default)]
    pub filter_input: Option<String>,
    #[serde(default)]
    pub filter_output: Option<String>,
    #[serde(default)]
    pub filter_input_v6: Option<String>,
    #[serde(default)]
    pub filter_output_v6: Option<String>,
    #[serde(default)]
    pub routing_instance: Option<String>,
    #[serde(default)]
    pub mtu: Option<u16>,
    #[serde(default)]
    pub speed: Option<String>,
    #[serde(default)]
    pub link_mode: Option<String>,
    #[serde(default)]
    pub poe_disabled: bool,
    #[serde(default)]
    pub proxy_arp: bool,
}

impl Interface {
    pub fn new_physical(name: impl Into<String>, mac: MacAddr, port_mode: SwitchPortMode) -> Self {
        Self {
            name: name.into(),
            mac,
            admin_up: true,
            link_up: false,
            description: String::new(),
            ipv4: Vec::new(),
            ipv6: Vec::new(),
            port_mode,
            rx_frames: 0,
            tx_frames: 0,
            is_logical: false,
            unit_description: String::new(),
            filter_input: None,
            filter_output: None,
            filter_input_v6: None,
            filter_output_v6: None,
            routing_instance: None,
            mtu: None,
            speed: None,
            link_mode: None,
            poe_disabled: false,
            proxy_arp: false,
        }
    }

    pub fn new_logical(name: impl Into<String>, mac: MacAddr) -> Self {
        Self {
            name: name.into(),
            mac,
            admin_up: true,
            link_up: true,
            description: String::new(),
            ipv4: Vec::new(),
            ipv6: Vec::new(),
            port_mode: SwitchPortMode::Routed,
            rx_frames: 0,
            tx_frames: 0,
            is_logical: true,
            unit_description: String::new(),
            filter_input: None,
            filter_output: None,
            filter_input_v6: None,
            filter_output_v6: None,
            routing_instance: None,
            mtu: None,
            speed: None,
            link_mode: None,
            poe_disabled: false,
            proxy_arp: false,
        }
    }

    pub fn is_up(&self) -> bool {
        self.admin_up && self.link_up
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VlanConfig {
    pub name: String,
    pub vlan_id: u16,
    pub l3_interface: Option<String>,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub no_mac_learning: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RouteNextHop {
    Ip(Ipv4Addr),
    Interface(String),
    Discard,
    Reject,
    NextTable(String),
}

impl fmt::Display for RouteNextHop {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ip(ip) => write!(f, "to {ip}"),
            Self::Interface(ifn) => write!(f, "via {ifn}"),
            Self::Discard => write!(f, "Discard"),
            Self::Reject => write!(f, "Reject"),
            Self::NextTable(table) => write!(f, "to table {table}"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StaticRoute {
    pub prefix: Ipv4Cidr,
    pub next_hop: RouteNextHop,
    pub preference: u32,
    #[serde(default)]
    pub resolve: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MacTableEntry {
    pub vlan_id: u16,
    pub mac: MacAddr,
    pub interface: String,
    pub dynamic: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArpEntry {
    pub ip: Ipv4Addr,
    pub mac: MacAddr,
    pub interface: String,
}

mod serde_junos_dhcp_leases {
    use super::*;
    use serde::{Deserializer, Serializer};

    pub fn serialize<S>(
        map: &BTreeMap<MacAddr, JunosDhcpLease>,
        serializer: S,
    ) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let str_map: BTreeMap<String, &JunosDhcpLease> =
            map.iter().map(|(k, v)| (k.to_string(), v)).collect();
        str_map.serialize(serializer)
    }

    pub fn deserialize<'de, D>(
        deserializer: D,
    ) -> Result<BTreeMap<MacAddr, JunosDhcpLease>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let str_map = BTreeMap::<String, JunosDhcpLease>::deserialize(deserializer)?;
        let mut out = BTreeMap::new();
        for (k, v) in str_map {
            let mac = k.parse::<MacAddr>().map_err(serde::de::Error::custom)?;
            out.insert(mac, v);
        }
        Ok(out)
    }
}

mod serde_dot1x_ports {
    use super::*;
    use serde::{Deserializer, Serializer};

    #[derive(Serialize, Deserialize)]
    struct Dot1xPortSerde {
        enabled: bool,
        #[serde(default)]
        authenticated_macs: BTreeMap<String, String>,
    }

    pub fn serialize<S>(
        map: &BTreeMap<String, Dot1xPortState>,
        serializer: S,
    ) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let proxy: BTreeMap<&String, Dot1xPortSerde> = map
            .iter()
            .map(|(ifn, st)| {
                (
                    ifn,
                    Dot1xPortSerde {
                        enabled: st.enabled,
                        authenticated_macs: st
                            .authenticated_macs
                            .iter()
                            .map(|(m, u)| (m.to_string(), u.clone()))
                            .collect(),
                    },
                )
            })
            .collect();
        proxy.serialize(serializer)
    }

    pub fn deserialize<'de, D>(
        deserializer: D,
    ) -> Result<BTreeMap<String, Dot1xPortState>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let proxy = BTreeMap::<String, Dot1xPortSerde>::deserialize(deserializer)?;
        let mut out = BTreeMap::new();
        for (ifn, st) in proxy {
            let mut auth = BTreeMap::new();
            for (m_str, u) in st.authenticated_macs {
                let mac = m_str.parse::<MacAddr>().map_err(serde::de::Error::custom)?;
                auth.insert(mac, u);
            }
            out.insert(
                ifn,
                Dot1xPortState {
                    enabled: st.enabled,
                    authenticated_macs: auth,
                },
            );
        }
        Ok(out)
    }
}

mod serde_arp_cache_by_if {
    use super::*;
    use serde::{Deserializer, Serializer};

    pub fn serialize<S>(
        map: &BTreeMap<(String, Ipv4Addr), MacAddr>,
        serializer: S,
    ) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let entries: Vec<ArpEntry> = map
            .iter()
            .map(|((interface, ip), mac)| ArpEntry {
                ip: *ip,
                mac: *mac,
                interface: interface.clone(),
            })
            .collect();
        entries.serialize(serializer)
    }

    pub fn deserialize<'de, D>(
        deserializer: D,
    ) -> Result<BTreeMap<(String, Ipv4Addr), MacAddr>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let entries = Vec::<ArpEntry>::deserialize(deserializer)?;
        let mut out = BTreeMap::new();
        for e in entries {
            out.insert((e.interface, e.ip), e.mac);
        }
        Ok(out)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Device {
    pub id: DeviceId,
    pub name: String,
    pub kind: DeviceKind,
    pub pos: [f32; 2],
    pub os_mode: SwitchOsMode,
    pub interfaces: BTreeMap<String, Interface>,
    pub vlans: BTreeMap<u16, VlanConfig>,
    pub static_routes: Vec<StaticRoute>,
    #[serde(default)]
    pub static_routes_v6: Vec<StaticRouteV6>,
    #[serde(skip)]
    pub dynamic_routes: Vec<DynamicRoute>,
    #[serde(skip)]
    pub dynamic_routes_v6: Vec<DynamicRouteV6>,
    /// Active contributing route descriptions for `aggregate` / `generate` routes,
    /// keyed by `(table_name, prefix_str)`.
    #[serde(skip)]
    pub aggregate_contributors: BTreeMap<(String, String), Vec<String>>,
    /// Origin routing-instance (`None` = master, `Some(ri)` = VR/VRF) for routes leaked via
    /// `rib-groups` or `instance-import`/`instance-export`, keyed by `(dst_vrf, prefix_str, protocol, egress_if)`.
    #[serde(skip)]
    pub leaked_route_origins: BTreeMap<(Option<String>, String, RoutingProtocol, String), Option<String>>,
    /// Origin routing-instance for `generate` routes whose primary contributor was a leaked route,
    /// keyed by `(vrf, prefix_str, egress_if)`.
    #[serde(skip)]
    pub generate_route_origins: BTreeMap<(Option<String>, String, String), Option<String>>,
    /// Communities attached to active `aggregate`/`generate` routes, keyed by `(vrf, prefix_str)`.
    #[serde(skip)]
    pub aggregate_communities: BTreeMap<(Option<String>, String), Vec<String>>,
    #[serde(skip)]
    pub mac_table: BTreeMap<(u16, MacAddr), MacTableEntry>,
    pub arp_table: BTreeMap<Ipv4Addr, ArpEntry>,
    #[serde(
        default,
        skip_serializing_if = "BTreeMap::is_empty",
        with = "serde_arp_cache_by_if"
    )]
    pub arp_cache_by_if: BTreeMap<(String, Ipv4Addr), MacAddr>,
    #[serde(skip)]
    pub ndp_table: BTreeMap<Ipv6Addr, MacAddr>,
    #[serde(skip)]
    pub ndp_cache_by_if: BTreeMap<(String, Ipv6Addr), MacAddr>,
    #[serde(skip)]
    pub lldp_neighbors: BTreeMap<String, LldpNeighbor>,
    #[serde(skip)]
    pub stp_ports: BTreeMap<String, StpPortState>,
    #[serde(skip)]
    pub lag_members: BTreeMap<String, String>,
    #[serde(skip)]
    pub firewall_filters: BTreeMap<String, FirewallFilter>,
    #[serde(skip)]
    pub firewall_filters_v6: BTreeMap<String, FirewallFilter>,
    #[serde(skip)]
    pub firewall_counters: BTreeMap<String, u64>,
    #[serde(skip)]
    pub policy_options: PolicyOptions,
    #[serde(skip)]
    pub ecmp_load_balance: bool,
    #[serde(skip)]
    pub vrrp_groups: Vec<VrrpGroupState>,
    #[serde(skip)]
    pub nat_rules: Vec<NatRule>,
    #[serde(skip)]
    pub nat_sessions: BTreeMap<(Ipv4Addr, Ipv4Addr, u8, u16, u16), Ipv4Addr>,
    #[serde(skip)]
    pub nat_port_map: BTreeMap<(Ipv4Addr, Ipv4Addr, u8, u16, u16), u16>,
    #[serde(skip)]
    pub routing_instances: BTreeMap<String, RoutingInstance>,
    #[serde(skip)]
    pub mpls_lfib: BTreeMap<u32, MplsLfibEntry>,
    #[serde(skip)]
    pub ospf_neighbors: Vec<OspfNeighbor>,
    #[serde(skip)]
    pub ospf3_neighbors: Vec<Ospf3Neighbor>,
    #[serde(skip)]
    pub bgp_peers: Vec<BgpPeerState>,
    #[serde(skip)]
    pub isis_adjacencies: Vec<IsisAdjacency>,
    #[serde(skip)]
    pub rip_neighbors: Vec<RipNeighbor>,
    #[serde(skip)]
    pub port_security: BTreeMap<String, PortSecurityConfig>,
    #[serde(default, with = "serde_dot1x_ports")]
    pub dot1x_ports: BTreeMap<String, Dot1xPortState>,
    #[serde(skip)]
    pub junos_dhcp_pools: Vec<JunosDhcpPool>,
    #[serde(default, with = "serde_junos_dhcp_leases")]
    pub junos_dhcp_leases: BTreeMap<MacAddr, JunosDhcpLease>,
    #[serde(skip)]
    pub dhcp_relay: Option<DhcpRelayConfig>,
    #[serde(skip)]
    pub security: SecurityState,
    pub junos: Option<JunosConfigState>,
    pub ac: Option<AcControllerState>,
    pub ap: Option<ApState>,
    pub host: Option<HostState>,
}

impl Device {
    pub fn new(id: DeviceId, name: String, kind: DeviceKind, pos: [f32; 2]) -> Self {
        let mut interfaces = BTreeMap::new();
        let mut vlans = BTreeMap::new();
        let mut idx = 0usize;

        let mut add_phys = |if_name: &str, mode: SwitchPortMode| {
            let mac = MacAddr::for_interface(id, idx);
            idx += 1;
            interfaces.insert(
                if_name.to_string(),
                Interface::new_physical(if_name, mac, mode),
            );
        };

        match kind {
            DeviceKind::Router => {
                for p in 0..6 {
                    add_phys(&format!("ge-0/0/{p}"), SwitchPortMode::Routed);
                }
                let mac = MacAddr::for_interface(id, idx);
                interfaces.insert("lo0".to_string(), Interface::new_logical("lo0", mac));
            }
            DeviceKind::Srx => {
                for p in 0..8 {
                    add_phys(&format!("ge-0/0/{p}"), SwitchPortMode::Routed);
                }
                let mac = MacAddr::for_interface(id, idx);
                interfaces.insert("lo0".to_string(), Interface::new_logical("lo0", mac));
                vlans.insert(
                    1,
                    VlanConfig {
                        name: "default".to_string(),
                        vlan_id: 1,
                        l3_interface: None,
                        description: String::new(),
                        no_mac_learning: false,
                    },
                );
            }
            DeviceKind::L2Switch => {
                for p in 0..8 {
                    add_phys(&format!("ge-0/0/{p}"), SwitchPortMode::Access { vlan_id: 1 });
                }
                vlans.insert(
                    1,
                    VlanConfig {
                        name: "default".to_string(),
                        vlan_id: 1,
                        l3_interface: None,
                        description: String::new(),
                        no_mac_learning: false,
                    },
                );
            }
            DeviceKind::L3Switch => {
                for p in 0..8 {
                    add_phys(&format!("ge-0/0/{p}"), SwitchPortMode::Access { vlan_id: 1 });
                }
                let mac = MacAddr::for_interface(id, idx);
                interfaces.insert("lo0".to_string(), Interface::new_logical("lo0", mac));
                vlans.insert(
                    1,
                    VlanConfig {
                        name: "default".to_string(),
                        vlan_id: 1,
                        l3_interface: None,
                        description: String::new(),
                        no_mac_learning: false,
                    },
                );
            }
            DeviceKind::WlcClassic | DeviceKind::MistAc => {
                add_phys("ge-0/0/0", SwitchPortMode::Routed);
                add_phys("ge-0/0/1", SwitchPortMode::Routed);
            }
            DeviceKind::WirelessAp => {
                add_phys("ge-0/0/0", SwitchPortMode::Routed);
                let mac = MacAddr::for_interface(id, idx);
                let mut wlan = Interface::new_physical("wlan0", mac, SwitchPortMode::Routed);
                wlan.link_up = true;
                interfaces.insert("wlan0".to_string(), wlan);
            }
            DeviceKind::Pc => {
                add_phys("eth0", SwitchPortMode::Routed);
                let mac = MacAddr::for_interface(id, idx);
                let mut wlan = Interface::new_physical("wlan0", mac, SwitchPortMode::Routed);
                wlan.link_up = false;
                interfaces.insert("wlan0".to_string(), wlan);
            }
        }

        let junos = if kind.is_junos() {
            Some(JunosConfigState::new_default(&name, kind, SwitchOsMode::Els))
        } else {
            None
        };

        let ac = match kind {
            DeviceKind::WlcClassic => Some(AcControllerState::new_default(AcStyle::ClassicWlc)),
            DeviceKind::MistAc => Some(AcControllerState::new_default(AcStyle::MistCloud)),
            _ => None,
        };

        let ap = if kind == DeviceKind::WirelessAp {
            Some(ApState::default())
        } else {
            None
        };

        let host = if kind == DeviceKind::Pc {
            Some(HostState::default())
        } else {
            None
        };

        let mut dev = Self {
            id,
            name,
            kind,
            pos,
            os_mode: SwitchOsMode::Els,
            interfaces,
            vlans,
            static_routes: Vec::new(),
            static_routes_v6: Vec::new(),
            dynamic_routes: Vec::new(),
            dynamic_routes_v6: Vec::new(),
            aggregate_contributors: BTreeMap::new(),
            leaked_route_origins: BTreeMap::new(),
            generate_route_origins: BTreeMap::new(),
            aggregate_communities: BTreeMap::new(),
            mac_table: BTreeMap::new(),
            arp_table: BTreeMap::new(),
            arp_cache_by_if: BTreeMap::new(),
            ndp_table: BTreeMap::new(),
            ndp_cache_by_if: BTreeMap::new(),
            lldp_neighbors: BTreeMap::new(),
            stp_ports: BTreeMap::new(),
            lag_members: BTreeMap::new(),
            firewall_filters: BTreeMap::new(),
            firewall_filters_v6: BTreeMap::new(),
            firewall_counters: BTreeMap::new(),
            policy_options: PolicyOptions::default(),
            ecmp_load_balance: false,
            vrrp_groups: Vec::new(),
            nat_rules: Vec::new(),
            nat_sessions: BTreeMap::new(),
            nat_port_map: BTreeMap::new(),
            routing_instances: BTreeMap::new(),
            mpls_lfib: BTreeMap::new(),
            ospf_neighbors: Vec::new(),
            ospf3_neighbors: Vec::new(),
            bgp_peers: Vec::new(),
            isis_adjacencies: Vec::new(),
            rip_neighbors: Vec::new(),
            port_security: BTreeMap::new(),
            dot1x_ports: BTreeMap::new(),
            junos_dhcp_pools: Vec::new(),
            junos_dhcp_leases: BTreeMap::new(),
            dhcp_relay: None,
            security: SecurityState::default(),
            junos,
            ac,
            ap,
            host,
        };
        if dev.junos.is_some() {
            apply_junos_config(&mut dev);
        }
        dev
    }

    pub fn physical_interfaces(&self) -> Vec<&Interface> {
        self.interfaces
            .values()
            .filter(|i| !i.is_logical)
            .collect()
    }

    pub fn set_switch_os_mode(&mut self, mode: SwitchOsMode) {
        if !self.kind.is_switch() || self.os_mode == mode {
            return;
        }
        self.os_mode = mode;
        if let Some(junos) = &mut self.junos {
            junos.migrate_switch_os_mode(mode);
        }
        apply_junos_config(self);
    }

    pub fn primary_l3_ips(&self) -> Vec<(String, Ipv4Cidr)> {
        let mut out = Vec::new();
        for iface in self.interfaces.values() {
            if iface.is_up() {
                for cidr in &iface.ipv4 {
                    out.push((iface.name.clone(), *cidr));
                }
            }
        }
        out
    }

    pub fn global_l3_ips(&self) -> Vec<(String, Ipv4Cidr)> {
        self.l3_ips_in_vrf(None)
    }

    pub fn l3_ips_in_vrf(&self, vrf: Option<&str>) -> Vec<(String, Ipv4Cidr)> {
        let mut out = Vec::new();
        for iface in self.interfaces.values() {
            if iface.is_up() && iface.routing_instance.as_deref() == vrf {
                for cidr in &iface.ipv4 {
                    out.push((iface.name.clone(), *cidr));
                }
            }
        }
        out
    }

    pub fn primary_l3_ipv6s(&self) -> Vec<(String, Ipv6Cidr)> {
        let mut out = Vec::new();
        for iface in self.interfaces.values() {
            if iface.is_up() {
                for cidr in &iface.ipv6 {
                    out.push((iface.name.clone(), *cidr));
                }
            }
        }
        out
    }

    pub fn global_l3_ipv6s(&self) -> Vec<(String, Ipv6Cidr)> {
        self.l3_ipv6s_in_vrf(None)
    }

    pub fn l3_ipv6s_in_vrf(&self, vrf: Option<&str>) -> Vec<(String, Ipv6Cidr)> {
        let mut out = Vec::new();
        for iface in self.interfaces.values() {
            if iface.is_up() && iface.routing_instance.as_deref() == vrf {
                for cidr in &iface.ipv6 {
                    out.push((iface.name.clone(), *cidr));
                }
            }
        }
        out
    }

    pub fn svi_vlan_id(&self, if_name: &str) -> Option<u16> {
        if !if_name.starts_with("irb.") && !if_name.starts_with("vlan.") {
            return None;
        }
        if let Some((vid, _)) = self
            .vlans
            .iter()
            .find(|(_, v)| v.l3_interface.as_deref() == Some(if_name))
        {
            return Some(*vid);
        }
        if_name
            .strip_prefix("irb.")
            .or_else(|| if_name.strip_prefix("vlan."))
            .and_then(|s| s.parse::<u16>().ok())
    }

    pub fn default_ipv6_gateway(&self) -> Option<Ipv6Addr> {
        self.host.as_ref().and_then(|h| h.ipv6_gateway)
    }

    pub fn default_gateway(&self) -> Option<Ipv4Addr> {
        if let Some(host) = &self.host {
            return host.gateway;
        }
        if let Some(ac) = &self.ac {
            return ac.gateway;
        }
        if let Some(ap) = &self.ap {
            return ap.gateway;
        }
        self.static_routes.iter().find_map(|r| {
            if r.prefix.prefix_len == 0 {
                if let RouteNextHop::Ip(ip) = r.next_hop {
                    return Some(ip);
                }
            }
            None
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Link {
    pub id: LinkId,
    pub a_dev: DeviceId,
    pub a_if: String,
    pub b_dev: DeviceId,
    pub b_if: String,
    pub up: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Topology {
    pub devices: BTreeMap<DeviceId, Device>,
    pub links: BTreeMap<LinkId, Link>,
    pub next_device_id: u64,
    pub next_link_id: u64,
}

impl Default for Topology {
    fn default() -> Self {
        Self::new()
    }
}

impl Topology {
    pub fn new() -> Self {
        Self {
            devices: BTreeMap::new(),
            links: BTreeMap::new(),
            next_device_id: 1,
            next_link_id: 1,
        }
    }

    pub fn add_device(&mut self, kind: DeviceKind, pos: [f32; 2]) -> DeviceId {
        let id = DeviceId(self.next_device_id);
        self.next_device_id += 1;

        let mut num = 1usize;
        let prefix = kind.prefix();
        let name = loop {
            let candidate = format!("{prefix}{num}");
            if !self.devices.values().any(|d| d.name == candidate) {
                break candidate;
            }
            num += 1;
        };

        let dev = Device::new(id, name, kind, pos);
        self.devices.insert(id, dev);
        id
    }

    pub fn add_device_with_mode(
        &mut self,
        kind: DeviceKind,
        os_mode: SwitchOsMode,
        pos: [f32; 2],
    ) -> DeviceId {
        let id = self.add_device(kind, pos);
        if kind.is_switch() && os_mode != SwitchOsMode::Els {
            if let Some(dev) = self.devices.get_mut(&id) {
                dev.set_switch_os_mode(os_mode);
            }
        }
        id
    }

    pub fn remove_device(&mut self, id: DeviceId) {
        self.devices.remove(&id);
        let to_remove: Vec<LinkId> = self
            .links
            .iter()
            .filter(|(_, l)| l.a_dev == id || l.b_dev == id)
            .map(|(lid, _)| *lid)
            .collect();
        for lid in to_remove {
            self.links.remove(&lid);
        }
        // Clear wireless associations pointing to removed AP
        for dev in self.devices.values_mut() {
            if let Some(host) = &mut dev.host {
                if host.wlan_connected_ap == Some(id) {
                    host.wlan_connected_ap = None;
                    host.wlan_ssid = None;
                }
            }
            if let Some(ap) = &mut dev.ap {
                if ap.adopted_by == Some(id) {
                    ap.adopted_by = None;
                }
            }
        }
        self.recompute_link_states();
    }

    pub fn is_interface_connected(&self, dev_id: DeviceId, if_name: &str) -> bool {
        self.links.values().any(|l| {
            (l.a_dev == dev_id && l.a_if == if_name) || (l.b_dev == dev_id && l.b_if == if_name)
        })
    }

    pub fn connect(
        &mut self,
        a_dev: DeviceId,
        a_if: &str,
        b_dev: DeviceId,
        b_if: &str,
    ) -> Result<LinkId, String> {
        if a_dev == b_dev && a_if == b_if {
            return Err("Cannot connect an interface to itself".into());
        }
        if a_if == "wlan0" || b_if == "wlan0" {
            return Err("Wireless interface wlan0 cannot be cabled".into());
        }
        let a_iface = self
            .devices
            .get(&a_dev)
            .and_then(|d| d.interfaces.get(a_if))
            .ok_or_else(|| format!("Interface {a_if} not found on source device"))?;
        if a_iface.is_logical {
            return Err(format!("Logical interface {a_if} cannot be cabled"));
        }
        let b_iface = self
            .devices
            .get(&b_dev)
            .and_then(|d| d.interfaces.get(b_if))
            .ok_or_else(|| format!("Interface {b_if} not found on target device"))?;
        if b_iface.is_logical {
            return Err(format!("Logical interface {b_if} cannot be cabled"));
        }
        if self.is_interface_connected(a_dev, a_if) {
            return Err(format!("Interface {a_if} is already connected"));
        }
        if self.is_interface_connected(b_dev, b_if) {
            return Err(format!("Interface {b_if} is already connected"));
        }

        let id = LinkId(self.next_link_id);
        self.next_link_id += 1;
        self.links.insert(
            id,
            Link {
                id,
                a_dev,
                a_if: a_if.to_string(),
                b_dev,
                b_if: b_if.to_string(),
                up: true,
            },
        );
        self.recompute_link_states();
        Ok(id)
    }

    pub fn disconnect(&mut self, link_id: LinkId) {
        self.links.remove(&link_id);
        self.recompute_link_states();
    }

    pub fn peer_of(&self, dev_id: DeviceId, if_name: &str) -> Option<(LinkId, DeviceId, String)> {
        for link in self.links.values() {
            if link.a_dev == dev_id && link.a_if == if_name {
                return Some((link.id, link.b_dev, link.b_if.clone()));
            }
            if link.b_dev == dev_id && link.b_if == if_name {
                return Some((link.id, link.a_dev, link.a_if.clone()));
            }
        }
        None
    }

    pub fn recompute_link_states(&mut self) {
        for dev in self.devices.values_mut() {
            for iface in dev.interfaces.values_mut() {
                if !iface.is_logical && iface.name != "wlan0" {
                    iface.link_up = false;
                }
            }
            if let Some(host) = &mut dev.host {
                if let Some(wlan) = dev.interfaces.get_mut("wlan0") {
                    wlan.link_up = host.wlan_connected_ap.is_some();
                }
            }
        }

        let link_ids: Vec<LinkId> = self.links.keys().copied().collect();
        for lid in link_ids {
            let (a_dev, a_if, b_dev, b_if) = {
                let l = &self.links[&lid];
                (l.a_dev, l.a_if.clone(), l.b_dev, l.b_if.clone())
            };
            let a_admin = self
                .devices
                .get(&a_dev)
                .and_then(|d| d.interfaces.get(&a_if))
                .is_some_and(|i| i.admin_up);
            let b_admin = self
                .devices
                .get(&b_dev)
                .and_then(|d| d.interfaces.get(&b_if))
                .is_some_and(|i| i.admin_up);
            let up = a_admin && b_admin;

            if let Some(l) = self.links.get_mut(&lid) {
                l.up = up;
            }
            if let Some(iface) = self
                .devices
                .get_mut(&a_dev)
                .and_then(|d| d.interfaces.get_mut(&a_if))
            {
                iface.link_up = up;
            }
            if let Some(iface) = self
                .devices
                .get_mut(&b_dev)
                .and_then(|d| d.interfaces.get_mut(&b_if))
            {
                iface.link_up = up;
            }
        }
        // Recompute LAG bundle (`aeX`) link states and propagate parent link states down to logical sub-interfaces (e.g. ge-0/0/0.10, ae0.10)
        for dev in self.devices.values_mut() {
            let mut ae_member_up: BTreeMap<String, bool> = BTreeMap::new();
            for (phys_if, ae_name) in &dev.lag_members {
                let member_up = dev.interfaces.get(phys_if).is_some_and(|i| i.is_up());
                let entry = ae_member_up.entry(ae_name.clone()).or_insert(false);
                if member_up {
                    *entry = true;
                }
            }
            for (name, iface) in dev.interfaces.iter_mut() {
                if name.starts_with("ae") && !name.contains('.') {
                    iface.link_up = ae_member_up.get(name).copied().unwrap_or(false) && iface.admin_up;
                }
            }
            let parent_up: BTreeMap<String, bool> = dev
                .interfaces
                .values()
                .filter(|i| !i.is_logical || (i.name.starts_with("ae") && !i.name.contains('.')))
                .map(|i| (i.name.clone(), i.is_up()))
                .collect();
            for iface in dev.interfaces.values_mut() {
                if iface.is_logical
                    && iface.name.contains('.')
                    && !iface.name.starts_with("irb.")
                    && !iface.name.starts_with("vlan.")
                    && !iface.name.starts_with("lo0")
                    && !iface.name.starts_with("st0.")
                {
                    if let Some(base) = iface.name.split('.').next() {
                        iface.link_up = parent_up.get(base).copied().unwrap_or(false);
                    }
                }
            }
            // Flush dynamic MAC table entries learned on ports that went down
            let up_ifs: std::collections::BTreeSet<String> = dev
                .interfaces
                .iter()
                .filter(|(_, i)| i.is_up())
                .map(|(k, _)| k.clone())
                .collect();
            dev.mac_table
                .retain(|_, entry| !entry.dynamic || up_ifs.contains(&entry.interface));
        }
        crate::protocols::recompute_control_plane(self);
    }

    /// Starter Lab 1: PC1 <-> SW1 (ELS, VLAN 10) <-> R1 <-> SW2 (Legacy, VLAN 20) <-> PC2
    pub fn starter_els_legacy_lab() -> Self {
        let mut topo = Self::new();
        let pc1 = topo.add_device(DeviceKind::Pc, [90.0, 250.0]);
        let sw1 = topo.add_device(DeviceKind::L2Switch, [260.0, 250.0]);
        let r1 = topo.add_device(DeviceKind::Router, [450.0, 170.0]);
        let sw2 = topo.add_device(DeviceKind::L3Switch, [640.0, 250.0]);
        let pc2 = topo.add_device(DeviceKind::Pc, [810.0, 250.0]);

        let _ = topo.connect(pc1, "eth0", sw1, "ge-0/0/0");
        let _ = topo.connect(sw1, "ge-0/0/1", r1, "ge-0/0/0");
        let _ = topo.connect(r1, "ge-0/0/1", sw2, "ge-0/0/0");
        let _ = topo.connect(sw2, "ge-0/0/1", pc2, "eth0");

        // Configure PC1
        if let Some(d) = topo.devices.get_mut(&pc1) {
            d.name = "PC1".into();
            if let Some(h) = &mut d.host {
                h.eth0_ip = "10.0.10.10/24".parse().ok();
                h.gateway = "10.0.10.1".parse().ok();
            }
            HostState::apply_to_device_interfaces(d);
        }

        // Configure SW1 (EX-L2, Modern ELS, VLAN 10)
        if let Some(d) = topo.devices.get_mut(&sw1) {
            d.os_mode = SwitchOsMode::Els;
            if let Some(j) = &mut d.junos {
                for cmd in [
                    "set system host-name SW1-ELS",
                    "set vlans CORP_A vlan-id 10",
                    "set interfaces ge-0/0/0 unit 0 family ethernet-switching interface-mode access",
                    "set interfaces ge-0/0/0 unit 0 family ethernet-switching vlan members CORP_A",
                    "set interfaces ge-0/0/1 unit 0 family ethernet-switching interface-mode trunk",
                    "set interfaces ge-0/0/1 unit 0 family ethernet-switching vlan members CORP_A",
                ] {
                    let tokens: Vec<String> = cmd.split_whitespace().skip(1).map(String::from).collect();
                    j.candidate.set(&tokens);
                }
                let _ = j.commit(SwitchOsMode::Els, true, "lab", Some("Initial ELS config".into()));
            }
            apply_junos_config(d);
        }

        // Configure R1 (vMX-Lite)
        if let Some(d) = topo.devices.get_mut(&r1) {
            if let Some(j) = &mut d.junos {
                for cmd in [
                    "set system host-name R1",
                    "set interfaces ge-0/0/0 vlan-tagging",
                    "set interfaces ge-0/0/0 unit 10 vlan-id 10",
                    "set interfaces ge-0/0/0 unit 10 family inet address 10.0.10.1/24",
                    "set interfaces ge-0/0/1 unit 0 family inet address 172.16.12.1/30",
                    "set interfaces lo0 unit 0 family inet address 1.1.1.1/32",
                    "set routing-options static route 10.0.20.0/24 next-hop 172.16.12.2",
                ] {
                    let tokens: Vec<String> = cmd.split_whitespace().skip(1).map(String::from).collect();
                    j.candidate.set(&tokens);
                }
                let _ = j.commit(SwitchOsMode::Els, false, "lab", Some("Initial Router config".into()));
            }
            apply_junos_config(d);
        }

        // Configure SW2 (EX-L3, Legacy Non-ELS, vlan.20)
        if let Some(d) = topo.devices.get_mut(&sw2) {
            d.set_switch_os_mode(SwitchOsMode::Legacy);
            if let Some(j) = &mut d.junos {
                for cmd in [
                    "set system host-name SW2-Legacy",
                    "set vlans CORP_B vlan-id 20",
                    "set vlans CORP_B l3-interface vlan.20",
                    "set interfaces vlan unit 20 family inet address 10.0.20.1/24",
                    "set interfaces ge-0/0/1 unit 0 family ethernet-switching port-mode access",
                    "set interfaces ge-0/0/1 unit 0 family ethernet-switching vlan members CORP_B",
                    "set interfaces ge-0/0/0 unit 0 family inet address 172.16.12.2/30",
                    "set routing-options static route 0.0.0.0/0 next-hop 172.16.12.1",
                ] {
                    let tokens: Vec<String> = cmd.split_whitespace().skip(1).map(String::from).collect();
                    j.candidate.set(&tokens);
                }
                let _ = j.commit(SwitchOsMode::Legacy, true, "lab", Some("Initial Legacy L3SW config".into()));
            }
            apply_junos_config(d);
        }

        // Configure PC2
        if let Some(d) = topo.devices.get_mut(&pc2) {
            d.name = "PC2".into();
            if let Some(h) = &mut d.host {
                h.eth0_ip = "10.0.20.20/24".parse().ok();
                h.gateway = "10.0.20.1".parse().ok();
            }
            HostState::apply_to_device_interfaces(d);
        }

        topo.recompute_link_states();
        topo
    }

    /// Starter Lab 2: Dual-AC (WLC-Classic + Mist-AC) + L3SW + AP + Wired & Wireless PCs
    pub fn starter_wireless_ac_lab() -> Self {
        let mut topo = Self::new();
        let pc1 = topo.add_device(DeviceKind::Pc, [110.0, 260.0]);
        let l3sw = topo.add_device(DeviceKind::L3Switch, [340.0, 260.0]);
        let wlc = topo.add_device(DeviceKind::WlcClassic, [340.0, 100.0]);
        let mist = topo.add_device(DeviceKind::MistAc, [560.0, 100.0]);
        let ap1 = topo.add_device(DeviceKind::WirelessAp, [580.0, 260.0]);
        let pc2 = topo.add_device(DeviceKind::Pc, [780.0, 260.0]);

        let _ = topo.connect(pc1, "eth0", l3sw, "ge-0/0/0");
        let _ = topo.connect(wlc, "ge-0/0/0", l3sw, "ge-0/0/1");
        let _ = topo.connect(mist, "ge-0/0/0", l3sw, "ge-0/0/2");
        let _ = topo.connect(ap1, "ge-0/0/0", l3sw, "ge-0/0/3");

        if let Some(d) = topo.devices.get_mut(&pc1) {
            d.name = "Admin-PC".into();
            if let Some(h) = &mut d.host {
                h.eth0_ip = "192.168.100.50/24".parse().ok();
                h.gateway = "192.168.100.1".parse().ok();
            }
            HostState::apply_to_device_interfaces(d);
        }

        if let Some(d) = topo.devices.get_mut(&l3sw) {
            if let Some(j) = &mut d.junos {
                for cmd in [
                    "set system host-name Core-L3SW",
                    "set vlans MGMT vlan-id 100",
                    "set vlans MGMT l3-interface irb.100",
                    "set vlans CORP_WIFI vlan-id 200",
                    "set vlans CORP_WIFI l3-interface irb.200",
                    "set interfaces irb unit 100 family inet address 192.168.100.1/24",
                    "set interfaces irb unit 200 family inet address 192.168.200.1/24",
                    "set interfaces ge-0/0/0 unit 0 family ethernet-switching interface-mode access",
                    "set interfaces ge-0/0/0 unit 0 family ethernet-switching vlan members MGMT",
                    "set interfaces ge-0/0/1 unit 0 family ethernet-switching interface-mode access",
                    "set interfaces ge-0/0/1 unit 0 family ethernet-switching vlan members MGMT",
                    "set interfaces ge-0/0/2 unit 0 family ethernet-switching interface-mode access",
                    "set interfaces ge-0/0/2 unit 0 family ethernet-switching vlan members MGMT",
                    "set interfaces ge-0/0/3 unit 0 family ethernet-switching interface-mode trunk",
                    "set interfaces ge-0/0/3 native-vlan-id 100",
                    "set interfaces ge-0/0/3 unit 0 family ethernet-switching vlan members [ MGMT CORP_WIFI ]",
                ] {
                    let tokens: Vec<String> = cmd.split_whitespace().skip(1).map(String::from).collect();
                    j.candidate.set(&tokens);
                }
                let _ = j.commit(SwitchOsMode::Els, true, "lab", Some("Wireless core switch".into()));
            }
            apply_junos_config(d);
        }

        if let Some(d) = topo.devices.get_mut(&wlc) {
            d.name = "WLC-Classic1".into();
            if let Some(ac) = &mut d.ac {
                ac.mgmt_ip = "192.168.100.10/24".parse().ok();
                ac.gateway = "192.168.100.1".parse().ok();
                ac.wlans = vec![WlanProfile {
                    id: 1,
                    ssid: "Corp-Classic".into(),
                    vlan_id: 200,
                    security: WirelessSecurity::Wpa2Psk {
                        passphrase: "junos123".into(),
                    },
                    enabled: true,
                }];
            }
            if let Some(eth) = d.interfaces.get_mut("ge-0/0/0") {
                eth.ipv4 = vec!["192.168.100.10/24".parse().unwrap()];
            }
        }

        if let Some(d) = topo.devices.get_mut(&mist) {
            d.name = "Mist-AC1".into();
            if let Some(ac) = &mut d.ac {
                ac.mgmt_ip = "192.168.100.20/24".parse().ok();
                ac.gateway = "192.168.100.1".parse().ok();
                ac.wlans = vec![WlanProfile {
                    id: 1,
                    ssid: "Mist-Enterprise".into(),
                    vlan_id: 200,
                    security: WirelessSecurity::Wpa2Psk {
                        passphrase: "mist1234".into(),
                    },
                    enabled: true,
                }];
            }
            if let Some(eth) = d.interfaces.get_mut("ge-0/0/0") {
                eth.ipv4 = vec!["192.168.100.20/24".parse().unwrap()];
            }
        }

        if let Some(d) = topo.devices.get_mut(&ap1) {
            d.name = "AP-Lobby".into();
            if let Some(ap) = &mut d.ap {
                ap.mgmt_ip = "192.168.100.31/24".parse().ok();
                ap.gateway = "192.168.100.1".parse().ok();
                ap.controller_ip = "192.168.100.20".parse().ok();
                ap.adopted_by = Some(mist);
                ap.channel = 36;
            }
            if let Some(eth) = d.interfaces.get_mut("ge-0/0/0") {
                eth.ipv4 = vec!["192.168.100.31/24".parse().unwrap()];
            }
        }

        if let Some(d) = topo.devices.get_mut(&pc2) {
            d.name = "Laptop-WiFi".into();
            if let Some(h) = &mut d.host {
                h.wlan_connected_ap = Some(ap1);
                h.wlan_ssid = Some("Mist-Enterprise".into());
                h.wlan_ip = "192.168.200.55/24".parse().ok();
                h.gateway = "192.168.200.1".parse().ok();
            }
            HostState::apply_to_device_interfaces(d);
        }

        topo.recompute_link_states();
        topo
    }

    /// Starter Lab 3: PC Services & Firewall Lab (DHCP/DNS/HTTP/Mail/TFTP Server + R1 + Client-PC)
    pub fn starter_pc_services_lab() -> Self {
        let mut topo = Self::new();
        let client = topo.add_device(DeviceKind::Pc, [110.0, 240.0]);
        let sw1 = topo.add_device(DeviceKind::L2Switch, [310.0, 240.0]);
        let r1 = topo.add_device(DeviceKind::Router, [510.0, 140.0]);
        let server = topo.add_device(DeviceKind::Pc, [710.0, 240.0]);

        let _ = topo.connect(client, "eth0", sw1, "ge-0/0/0");
        let _ = topo.connect(sw1, "ge-0/0/1", r1, "ge-0/0/0");
        let _ = topo.connect(r1, "ge-0/0/1", server, "eth0");

        if let Some(d) = topo.devices.get_mut(&sw1) {
            if let Some(j) = &mut d.junos {
                for cmd in [
                    "set system host-name SW-Access",
                    "set vlans LAN vlan-id 10",
                    "set interfaces ge-0/0/0 unit 0 family ethernet-switching interface-mode access",
                    "set interfaces ge-0/0/0 unit 0 family ethernet-switching vlan members LAN",
                    "set interfaces ge-0/0/1 unit 0 family ethernet-switching interface-mode access",
                    "set interfaces ge-0/0/1 unit 0 family ethernet-switching vlan members LAN",
                ] {
                    let tokens: Vec<String> = cmd.split_whitespace().skip(1).map(String::from).collect();
                    j.candidate.set(&tokens);
                }
                let _ = j.commit(SwitchOsMode::Els, true, "lab", None);
            }
            apply_junos_config(d);
        }

        if let Some(d) = topo.devices.get_mut(&r1) {
            if let Some(j) = &mut d.junos {
                for cmd in [
                    "set system host-name R1",
                    "set interfaces ge-0/0/0 unit 0 family inet address 10.10.1.1/24",
                    "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:1::1/64",
                    "set interfaces ge-0/0/1 unit 0 family inet address 10.10.2.1/24",
                    "set interfaces ge-0/0/1 unit 0 family inet6 address 2001:db8:2::1/64",
                    "set interfaces lo0 unit 0 family inet address 1.1.1.1/32",
                ] {
                    let tokens: Vec<String> = cmd.split_whitespace().skip(1).map(String::from).collect();
                    j.candidate.set(&tokens);
                }
                let _ = j.commit(SwitchOsMode::Els, false, "lab", None);
            }
            apply_junos_config(d);
        }

        if let Some(d) = topo.devices.get_mut(&client) {
            d.name = "Workstation-1".into();
            if let Some(h) = &mut d.host {
                h.eth0_ip = "10.10.1.10/24".parse().ok();
                h.gateway = "10.10.1.1".parse().ok();
                h.dns = "10.10.2.100".parse().ok();
                h.eth0_ipv6 = "2001:db8:1::10/64".parse().ok();
                h.ipv6_gateway = "2001:db8:1::1".parse().ok();
                h.email_config.display_name = "Alice".into();
                h.email_config.email_address = "alice@lab.local".into();
                h.email_config.incoming_server = "mail.lab.local".into();
                h.email_config.outgoing_server = "mail.lab.local".into();
                h.email_config.username = "alice".into();
                h.email_config.password = "lab123".into();
            }
            HostState::apply_to_device_interfaces(d);
        }

        if let Some(d) = topo.devices.get_mut(&server) {
            d.name = "Lab-Server".into();
            if let Some(h) = &mut d.host {
                h.eth0_ip = "10.10.2.100/24".parse().ok();
                h.gateway = "10.10.2.1".parse().ok();
                h.dns = "10.10.2.100".parse().ok();
                h.eth0_ipv6 = "2001:db8:2::100/64".parse().ok();
                h.ipv6_gateway = "2001:db8:2::1".parse().ok();

                h.services.dns_enabled = true;
                h.services.dns_records = vec![
                    DnsRecord {
                        hostname: "www.lab.local".into(),
                        ipv4: "10.10.2.100".parse().ok(),
                        ipv6: "2001:db8:2::100".parse().ok(),
                    },
                    DnsRecord {
                        hostname: "mail.lab.local".into(),
                        ipv4: "10.10.2.100".parse().ok(),
                        ipv6: "2001:db8:2::100".parse().ok(),
                    },
                    DnsRecord {
                        hostname: "r1.lab.local".into(),
                        ipv4: "10.10.1.1".parse().ok(),
                        ipv6: "2001:db8:1::1".parse().ok(),
                    },
                ];
                h.services.http_enabled = true;
                h.services.http_title = "LiteJunosLab Enterprise Portal".into();
                h.services.mail_enabled = true;
                h.services.mail_domain = "lab.local".into();
                h.services.tftp_enabled = true;
                h.services.ftp_enabled = true;
                h.files.insert(
                    "junos-baseline.cfg".into(),
                    "set system host-name R1\nset interfaces lo0 unit 0 family inet address 1.1.1.1/32\n".into(),
                );
            }
            HostState::apply_to_device_interfaces(d);
        }

        topo.recompute_link_states();
        topo
    }
}
