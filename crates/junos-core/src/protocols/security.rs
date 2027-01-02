use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::junos::config_tree::ConfigNode;
use crate::model::{Device, DeviceId, DeviceKind, Ipv4Cidr, Ipv6Cidr, RouteNextHop, Topology};
use crate::protocols::firewall_policy::{parse_icmp_code_token, parse_icmp_type_token};
use crate::protocols::ospf::discover_l2_peers_v4;
use crate::protocols::types::{NatKind, NatMatchScope, NatPool, NatRule, RoutingProtocol};

/// Standard Junos SRX ALGs enabled by default unless explicitly disabled under `[edit security alg]`.
pub const STANDARD_JUNOS_ALGS: &[&str] = &[
    "dns",
    "ftp",
    "h323",
    "mgcp",
    "msrpc",
    "pptp",
    "rsh",
    "rtsp",
    "sccp",
    "sip",
    "sql",
    "sunrpc",
    "talk",
    "tftp",
    "ike-esp-nat",
];

/// Built-in `junos-*` application catalog (`(name, summary)`) for policy matching and `show applications`.
pub const BUILTIN_JUNOS_APPLICATIONS: &[(&str, &str)] = &[
    ("junos-bgp", "tcp/179"),
    ("junos-dhcp-client", "udp/68"),
    ("junos-dhcp-server", "udp/67"),
    ("junos-dns-tcp", "tcp/53"),
    ("junos-dns-udp", "udp/53"),
    ("junos-esp", "ip/50 (ESP)"),
    ("junos-ftp", "tcp/21"),
    ("junos-gre", "ip/47 (GRE)"),
    ("junos-http", "tcp/80"),
    ("junos-https", "tcp/443"),
    ("junos-icmp-all", "icmp (all)"),
    ("junos-icmp-ping", "icmp (echo-request)"),
    ("junos-icmp6-all", "icmp6 (all)"),
    ("junos-icmp6-ping", "icmp6 (type 128)"),
    ("junos-ike", "udp/500"),
    ("junos-ike-nat", "udp/4500"),
    ("junos-imap", "tcp/143"),
    ("junos-ldap", "tcp/389"),
    ("junos-ldaps", "tcp/636"),
    ("junos-ntp", "udp/123"),
    ("junos-ping", "icmp (echo-request)"),
    ("junos-pop3", "tcp/110"),
    ("junos-rdp", "tcp/3389"),
    ("junos-smtp", "tcp/25"),
    ("junos-snmp", "udp/161"),
    ("junos-ssh", "tcp/22"),
    ("junos-syslog", "udp/514"),
    ("junos-telnet", "tcp/23"),
    ("junos-tftp", "udp/69"),
    ("junos-traceroute", "udp/33434-33523"),
];

/// Deterministic shared ESP SPI helper using FNV-1a 32-bit over `vpn_name`:
/// - `outbound == true`: `0x8000_0000 | (h & 0x7fff_ffff)`
/// - `outbound == false`: `0x4000_0000 | (h & 0x3fff_ffff)`
///
/// Guaranteed non-zero and consistent across `security.rs`, `engine.rs`, and `cli_show.rs`.
pub fn compute_esp_spi(vpn_name: &str, outbound: bool) -> u32 {
    let mut h: u32 = 0x811c_9dc5;
    for &b in vpn_name.as_bytes() {
        h ^= b as u32;
        h = h.wrapping_mul(0x0100_0193);
    }
    if outbound {
        0x8000_0000 | (h & 0x7fff_ffff)
    } else {
        0x4000_0000 | (h & 0x3fff_ffff)
    }
}

/// Returns true if `dev` explicitly configures `security forwarding-options family <family> mode packet-based`
/// (honoring `apply-groups` via `effective_active_config`).
pub fn is_explicit_packet_mode_family(dev: &Device, family: &str) -> bool {
    let Some(active) = crate::protocols::expanded_active(dev) else {
        return false;
    };
    active
        .get_path(&[
            "security".into(),
            "forwarding-options".into(),
            "family".into(),
            family.into(),
            "mode".into(),
        ])
        .filter(|n| n.active)
        .is_some_and(|node| node.children.get("packet-based").is_some_and(|c| c.active))
}

/// Returns true if `dev` explicitly configures `security forwarding-options family inet mode packet-based`
/// (honoring `apply-groups` via `effective_active_config`).
pub fn is_explicit_packet_mode_v4(dev: &Device) -> bool {
    is_explicit_packet_mode_family(dev, "inet")
}

/// Returns true if `dev` explicitly configures `security forwarding-options family inet6 mode packet-based`
/// (honoring `apply-groups` via `effective_active_config`).
pub fn is_explicit_packet_mode_v6(dev: &Device) -> bool {
    is_explicit_packet_mode_family(dev, "inet6")
}

/// Device-aware host-inbound protocol check honoring explicit SRX `family inet mode packet-based`.
/// Returns `true` for `DeviceKind::Srx` when `is_explicit_packet_mode_v4(dev)` is active;
/// otherwise delegates to `dev.security.allows_host_inbound_protocol_for_kind(dev.kind, iface, proto)`.
pub fn allows_host_inbound_protocol_for_dev(dev: &Device, iface: &str, proto: &str) -> bool {
    if dev.kind == DeviceKind::Srx && is_explicit_packet_mode_v4(dev) {
        return true;
    }
    dev.security
        .allows_host_inbound_protocol_for_kind(dev.kind, iface, proto)
}

/// Device-aware IPv6 host-inbound protocol check honoring explicit SRX
/// `family inet6 mode packet-based`.
/// Returns `true` for `DeviceKind::Srx` when `is_explicit_packet_mode_v6(dev)` is active;
/// otherwise delegates to `dev.security.allows_host_inbound_protocol_for_kind(dev.kind, iface, proto)`.
pub fn allows_host_inbound_protocol_v6_for_dev(dev: &Device, iface: &str, proto: &str) -> bool {
    if dev.kind == DeviceKind::Srx && is_explicit_packet_mode_v6(dev) {
        return true;
    }
    dev.security
        .allows_host_inbound_protocol_for_kind(dev.kind, iface, proto)
}

/// Device-aware host-inbound system-service check honoring explicit SRX `family inet mode packet-based`.
pub fn allows_host_inbound_service_for_dev(dev: &Device, iface: &str, svc: &str) -> bool {
    if dev.kind == DeviceKind::Srx && is_explicit_packet_mode_v4(dev) {
        return true;
    }
    dev.security
        .allows_host_inbound_service_for_kind(dev.kind, iface, svc)
}

fn first_active_key(node: &ConfigNode) -> Option<&String> {
    node.ordered_children()
        .into_iter()
        .find(|(_, c)| c.active)
        .map(|(k, _)| k)
}

pub fn normalize_protocol_if_name(if_spec: &str) -> String {
    if if_spec.starts_with("irb.")
        || if_spec.starts_with("vlan.")
        || if_spec.starts_with("st0.")
    {
        return if_spec.to_string();
    }
    if let Some((base, unit)) = if_spec.split_once('.') {
        if unit == "0" {
            return base.to_string();
        }
    }
    if_spec.to_string()
}

pub fn normalize_zone_if_name(if_spec: &str) -> String {
    normalize_protocol_if_name(if_spec)
}

pub fn zone_if_matches(bound: &str, candidate: &str) -> bool {
    if bound == candidate {
        return true;
    }
    normalize_zone_if_name(bound) == normalize_zone_if_name(candidate)
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HostInboundTraffic {
    pub system_services: BTreeSet<String>,
    pub protocols: BTreeSet<String>,
    #[serde(default)]
    pub system_services_except: BTreeSet<String>,
    #[serde(default)]
    pub protocols_except: BTreeSet<String>,
}

impl HostInboundTraffic {
    pub fn is_empty(&self) -> bool {
        self.system_services.is_empty()
            && self.protocols.is_empty()
            && self.system_services_except.is_empty()
            && self.protocols_except.is_empty()
    }

    pub fn allows_service(&self, svc: &str) -> bool {
        let low = svc.to_ascii_lowercase();
        if self.system_services_except.contains("all")
            || self.system_services_except.contains("any-service")
            || self.system_services_except.contains(&low)
            || (low == "dhcp" && self.system_services_except.contains("bootp"))
            || (low == "bootp" && self.system_services_except.contains("dhcp"))
        {
            return false;
        }
        if self.system_services.contains("all") || self.system_services.contains("any-service") {
            return true;
        }
        if self.system_services.contains(&low) {
            return true;
        }
        // `dhcp` implies `bootp` and vice-versa on SRX
        if (low == "dhcp" && self.system_services.contains("bootp"))
            || (low == "bootp" && self.system_services.contains("dhcp"))
        {
            return true;
        }
        false
    }

    pub fn allows_protocol(&self, proto: &str) -> bool {
        let low = proto.to_ascii_lowercase();
        if self.protocols_except.contains("all") || self.protocols_except.contains(&low) {
            return false;
        }
        if self.protocols.contains("all") {
            return true;
        }
        self.protocols.contains(&low)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AddressSet {
    pub addresses: Vec<String>,
    pub address_sets: Vec<String>,
}

/// Junos SRX `wildcard-address <ip>/<mask>`: bit `1` in `mask` means must-match,
/// bit `0` means wildcard (don't care): `(candidate & mask) == (addr & mask)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct WildcardAddressV4 {
    pub addr: Ipv4Addr,
    pub mask: Ipv4Addr,
}

impl WildcardAddressV4 {
    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        (u32::from(ip) & u32::from(self.mask)) == (u32::from(self.addr) & u32::from(self.mask))
    }
}

/// Junos SRX `range-address <start> to <end>` inclusive IPv4 range.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddressRangeV4 {
    pub start: Ipv4Addr,
    pub end: Ipv4Addr,
}

impl AddressRangeV4 {
    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        let v = u32::from(ip);
        let lo = u32::from(self.start).min(u32::from(self.end));
        let hi = u32::from(self.start).max(u32::from(self.end));
        (lo..=hi).contains(&v)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SecurityAddressBook {
    pub addresses: BTreeMap<String, Ipv4Cidr>,
    #[serde(default)]
    pub addresses_v6: BTreeMap<String, Ipv6Cidr>,
    #[serde(default)]
    pub wildcard_addresses: BTreeMap<String, WildcardAddressV4>,
    #[serde(default)]
    pub range_addresses: BTreeMap<String, AddressRangeV4>,
    #[serde(default)]
    pub range_addresses_v6: BTreeMap<String, (Ipv6Addr, Ipv6Addr)>,
    pub address_sets: BTreeMap<String, AddressSet>,
    pub attaches: Vec<String>,
}

impl SecurityAddressBook {
    pub fn is_empty(&self) -> bool {
        self.addresses.is_empty()
            && self.addresses_v6.is_empty()
            && self.wildcard_addresses.is_empty()
            && self.range_addresses.is_empty()
            && self.range_addresses_v6.is_empty()
            && self.address_sets.is_empty()
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SecurityZone {
    pub name: String,
    pub description: String,
    pub interfaces: Vec<String>,
    pub host_inbound: HostInboundTraffic,
    pub interface_host_inbound: BTreeMap<String, HostInboundTraffic>,
    pub screen: Option<String>,
    pub tcp_rst: bool,
    pub address_book: SecurityAddressBook,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ApplicationTerm {
    pub name: String,
    pub protocol: Option<String>,
    pub destination_port: Option<(u16, u16)>,
    pub source_port: Option<(u16, u16)>,
    pub icmp_type: Option<u8>,
    #[serde(default)]
    pub icmp_code: Option<u8>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ApplicationDef {
    pub name: String,
    pub protocol: Option<String>,
    pub destination_port: Option<(u16, u16)>,
    pub source_port: Option<(u16, u16)>,
    pub icmp_type: Option<u8>,
    #[serde(default)]
    pub icmp_code: Option<u8>,
    pub terms: Vec<ApplicationTerm>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SecurityPolicyAction {
    Permit,
    Deny,
    Reject,
}

impl SecurityPolicyAction {
    pub fn label(self) -> &'static str {
        match self {
            Self::Permit => "permit",
            Self::Deny => "deny",
            Self::Reject => "reject",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityPolicyRule {
    pub name: String,
    pub from_zone: String,
    pub to_zone: String,
    pub index: usize,
    pub enabled: bool,
    pub description: String,
    pub source_addresses: Vec<String>,
    pub destination_addresses: Vec<String>,
    pub applications: Vec<String>,
    pub action: SecurityPolicyAction,
    pub log_session_init: bool,
    pub log_session_close: bool,
    pub count: bool,
    pub hit_count: u64,
    #[serde(default)]
    pub tunnel_ipsec_vpn: Option<String>,
    #[serde(default)]
    pub pair_policy: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityFlowSession {
    pub id: u64,
    pub in_if: String,
    pub out_if: String,
    pub from_zone: String,
    pub to_zone: String,
    pub src_ip: Ipv4Addr,
    pub dst_ip: Ipv4Addr,
    pub src_port: u16,
    pub dst_port: u16,
    pub nat_src_ip: Option<Ipv4Addr>,
    #[serde(default)]
    pub nat_src_port: Option<u16>,
    pub nat_dst_ip: Option<Ipv4Addr>,
    pub nat_dst_port: Option<u16>,
    pub protocol: u8,
    pub policy_name: String,
    #[serde(default)]
    pub policy_index: usize,
    pub packets: u64,
    pub bytes: u64,
    #[serde(default)]
    pub timeout: u32,
    #[serde(default)]
    pub is_ipv6: bool,
    #[serde(default)]
    pub src_ipv6: Option<Ipv6Addr>,
    #[serde(default)]
    pub dst_ipv6: Option<Ipv6Addr>,
    #[serde(default)]
    pub log_session_close: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SecurityScreenOption {
    pub name: String,
    pub alarm_without_drop: bool,
    pub options: Vec<String>,
    #[serde(default)]
    pub ip_spoofing: bool,
    #[serde(default)]
    pub icmp_ping_death: bool,
    #[serde(default)]
    pub icmp_large: bool,
    #[serde(default)]
    pub icmp_flood_threshold: Option<u32>,
    #[serde(default)]
    pub udp_flood_threshold: Option<u32>,
    #[serde(default)]
    pub tcp_syn_flood_threshold: Option<u32>,
    #[serde(default)]
    pub tcp_land: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScreenZoneStats {
    pub dropped_total: u64,
    pub alarms_total: u64,
    pub by_option: BTreeMap<String, u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyArpEntry {
    pub interface: String,
    pub address: Ipv4Addr,
    pub end_address: Option<Ipv4Addr>,
    pub prefix_len: u8,
}

impl ProxyArpEntry {
    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        if let Some(end) = self.end_address {
            let v = u32::from(ip);
            let lo = u32::from(self.address).min(u32::from(end));
            let hi = u32::from(self.address).max(u32::from(end));
            (lo..=hi).contains(&v)
        } else {
            Ipv4Cidr {
                addr: self.address,
                prefix_len: self.prefix_len,
            }
            .contains(ip)
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct IkeProposal {
    pub name: String,
    pub authentication_method: String,
    pub dh_group: String,
    pub authentication_algorithm: String,
    pub encryption_algorithm: String,
    pub lifetime_seconds: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct IkePolicy {
    pub name: String,
    pub mode: String,
    pub proposals: Vec<String>,
    #[serde(default)]
    pub proposal_set: Option<String>,
    pub pre_shared_key: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct IkeDeadPeerDetection {
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub interval: Option<u32>,
    #[serde(default)]
    pub threshold: Option<u32>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct IkeGateway {
    pub name: String,
    pub ike_policy: String,
    pub address: Option<Ipv4Addr>,
    pub external_interface: Option<String>,
    pub local_address: Option<Ipv4Addr>,
    pub version: String,
    #[serde(default)]
    pub local_identity: Option<String>,
    #[serde(default)]
    pub remote_identity: Option<String>,
    #[serde(default)]
    pub dead_peer_detection: Option<IkeDeadPeerDetection>,
    #[serde(default)]
    pub no_nat_traversal: bool,
    #[serde(default)]
    pub nat_keepalive: Option<u32>,
    #[serde(default)]
    pub established: bool,
    #[serde(default)]
    pub sa_cleared: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct IpsecProposal {
    pub name: String,
    pub protocol: String,
    pub authentication_algorithm: String,
    pub encryption_algorithm: String,
    pub lifetime_seconds: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct IpsecPolicy {
    pub name: String,
    pub proposals: Vec<String>,
    #[serde(default)]
    pub proposal_set: Option<String>,
    pub pfs_keys: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpsecTrafficSelector {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub local_ip: Option<Ipv4Cidr>,
    #[serde(default)]
    pub remote_ip: Option<Ipv4Cidr>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpsecProxyIdentity {
    #[serde(default)]
    pub local: Option<Ipv4Cidr>,
    #[serde(default)]
    pub remote: Option<Ipv4Cidr>,
    #[serde(default)]
    pub service: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct IpsecVpn {
    pub name: String,
    pub bind_interface: Option<String>,
    pub ike_gateway: Option<String>,
    pub ipsec_policy: Option<String>,
    #[serde(default)]
    pub establish_tunnels: Option<String>,
    #[serde(default)]
    pub proxy_identity: Option<IpsecProxyIdentity>,
    #[serde(default)]
    pub traffic_selectors: Vec<IpsecTrafficSelector>,
    pub established: bool,
    #[serde(default)]
    pub sa_cleared: bool,
    #[serde(default)]
    pub traffic_triggered: bool,
    #[serde(default)]
    pub negotiated_encryption: Option<String>,
    #[serde(default)]
    pub negotiated_authentication: Option<String>,
}

impl IpsecVpn {
    /// Returns true if this VPN is configured with `establish-tunnels on-traffic`.
    pub fn is_on_traffic(&self) -> bool {
        self.establish_tunnels
            .as_deref()
            .is_some_and(|s| s.eq_ignore_ascii_case("on-traffic"))
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SecurityState {
    pub zones: BTreeMap<String, SecurityZone>,
    pub global_address_book: SecurityAddressBook,
    pub named_address_books: BTreeMap<String, SecurityAddressBook>,
    pub applications: BTreeMap<String, ApplicationDef>,
    pub application_sets: BTreeMap<String, Vec<String>>,
    pub policies: Vec<SecurityPolicyRule>,
    pub global_policies: Vec<SecurityPolicyRule>,
    pub default_policy_permit: bool,
    pub has_security_policies: bool,
    pub flow_sessions: Vec<SecurityFlowSession>,
    pub next_session_id: u64,
    pub nat_pools: Vec<NatPool>,
    /// Key: (inside_ip, inside_port, client_ip) -> (vip_ip, vip_port)
    pub dnat_reverse: BTreeMap<(Ipv4Addr, u16, Ipv4Addr), (Ipv4Addr, u16)>,
    /// Protocol-scoped reverse DNAT table: (protocol, inside_ip, inside_port, client_ip) -> (vip_ip, vip_port)
    #[serde(default)]
    pub dnat_reverse_proto: BTreeMap<(u8, Ipv4Addr, u16, Ipv4Addr), (Ipv4Addr, u16)>,
    pub screens: BTreeMap<String, SecurityScreenOption>,
    pub ike_proposals: BTreeMap<String, IkeProposal>,
    pub ike_policies: BTreeMap<String, IkePolicy>,
    pub ike_gateways: BTreeMap<String, IkeGateway>,
    pub ipsec_proposals: BTreeMap<String, IpsecProposal>,
    pub ipsec_policies: BTreeMap<String, IpsecPolicy>,
    pub ipsec_vpns: BTreeMap<String, IpsecVpn>,
    pub alarms_enabled: bool,
    pub alarms: Vec<String>,
    pub security_logs: Vec<String>,
    #[serde(default)]
    pub screen_stats: BTreeMap<String, ScreenZoneStats>,
    #[serde(default)]
    pub screen_icmp_hits: BTreeMap<String, u32>,
    #[serde(default)]
    pub screen_udp_hits: BTreeMap<String, u32>,
    #[serde(default)]
    pub screen_syn_hits: BTreeMap<String, u32>,
    #[serde(default)]
    pub proxy_arp_entries: Vec<ProxyArpEntry>,
    #[serde(default)]
    pub proxy_arp_ranges: BTreeMap<String, Vec<Ipv4Cidr>>,
    #[serde(default)]
    pub management_zone: Option<SecurityZone>,
    #[serde(default)]
    pub disabled_algs: BTreeSet<String>,
}

impl SecurityState {
    /// Returns true whenever security policy enforcement should be active:
    /// configuring any security zone, zone policy, or global policy enforces Default Deny
    /// unless an explicit permit rule or `default-policy permit-all` matches.
    pub fn has_security_enforcement(&self) -> bool {
        !self.zones.is_empty() || self.has_security_policies || !self.global_policies.is_empty()
    }

    pub fn zone_for_interface(&self, if_name: &str) -> Option<&SecurityZone> {
        self.zones
            .values()
            .find(|z| z.interfaces.iter().any(|zi| zone_if_matches(zi, if_name)))
    }

    pub fn zone_name_for_interface(&self, if_name: &str) -> Option<&str> {
        self.zone_for_interface(if_name).map(|z| z.name.as_str())
    }

    pub fn effective_host_inbound<'a>(
        &self,
        zone: &'a SecurityZone,
        if_name: &str,
    ) -> Option<&'a HostInboundTraffic> {
        if let Some((_, hit)) = zone
            .interface_host_inbound
            .iter()
            .find(|(k, _)| zone_if_matches(k, if_name))
        {
            if !hit.is_empty() {
                return Some(hit);
            }
        }
        if !zone.host_inbound.is_empty() {
            return Some(&zone.host_inbound);
        }
        None
    }

    pub fn management_zone(&self) -> Option<&SecurityZone> {
        self.management_zone.as_ref()
    }

    pub fn is_management_zone_interface(&self, if_name: &str) -> bool {
        self.management_zone
            .as_ref()
            .is_some_and(|mz| mz.interfaces.iter().any(|zi| zone_if_matches(zi, if_name)))
    }

    /// Returns whether the named Junos ALG is enabled. Standard Junos ALGs default to `true`
    /// unless explicitly disabled via `[edit security alg <alg> disable]`.
    pub fn alg_enabled(&self, name: &str) -> bool {
        let low = name.to_ascii_lowercase();
        if self.disabled_algs.contains(&low) {
            return false;
        }
        STANDARD_JUNOS_ALGS.contains(&low.as_str())
    }

    fn host_inbound_zone_for_interface(&self, if_name: &str) -> Option<&SecurityZone> {
        self.zone_for_interface(if_name).or_else(|| {
            self.management_zone
                .as_ref()
                .filter(|mz| mz.interfaces.iter().any(|zi| zone_if_matches(zi, if_name)))
        })
    }

    pub fn allows_host_inbound_service(&self, if_name: &str, service: &str) -> bool {
        let Some(zone) = self.host_inbound_zone_for_interface(if_name) else {
            return true;
        };
        let Some(hit) = self.effective_host_inbound(zone, if_name) else {
            return false;
        };
        hit.allows_service(service)
    }

    pub fn allows_host_inbound_protocol(&self, if_name: &str, proto: &str) -> bool {
        let Some(zone) = self.host_inbound_zone_for_interface(if_name) else {
            return true;
        };
        let Some(hit) = self.effective_host_inbound(zone, if_name) else {
            return false;
        };
        hit.allows_protocol(proto)
    }

    /// SRX-aware host-inbound service check:
    /// On `DeviceKind::Srx`, an interface not bound to any security zone (or `functional-zone management`)
    /// is denied by default (Junos SRX Default Deny for unbound interfaces), whereas non-SRX devices
    /// without zones remain permitted.
    pub fn allows_host_inbound_service_for_kind(
        &self,
        kind: DeviceKind,
        if_name: &str,
        service: &str,
    ) -> bool {
        let Some(zone) = self.host_inbound_zone_for_interface(if_name) else {
            return kind != DeviceKind::Srx;
        };
        let Some(hit) = self.effective_host_inbound(zone, if_name) else {
            return false;
        };
        hit.allows_service(service)
    }

    /// SRX-aware host-inbound protocol check:
    /// On `DeviceKind::Srx`, an interface not bound to any security zone (or `functional-zone management`)
    /// is denied by default.
    pub fn allows_host_inbound_protocol_for_kind(
        &self,
        kind: DeviceKind,
        if_name: &str,
        proto: &str,
    ) -> bool {
        let Some(zone) = self.host_inbound_zone_for_interface(if_name) else {
            return kind != DeviceKind::Srx;
        };
        let Some(hit) = self.effective_host_inbound(zone, if_name) else {
            return false;
        };
        hit.allows_protocol(proto)
    }

    /// Finds the policy-based `IpsecVpn` bound to a permitted security policy (`then permit tunnel ipsec-vpn <vpn>`).
    pub fn find_policy_based_ipsec_vpn(
        &self,
        from_zone: &str,
        to_zone: &str,
        policy_name: &str,
    ) -> Option<&IpsecVpn> {
        let pol = self
            .policies
            .iter()
            .find(|p| {
                p.enabled
                    && p.from_zone == from_zone
                    && p.to_zone == to_zone
                    && p.name == policy_name
            })
            .or_else(|| {
                self.global_policies.iter().find(|p| {
                    p.enabled
                        && p.name == policy_name
                        && (p.from_zone == "any" || p.from_zone == from_zone)
                        && (p.to_zone == "any" || p.to_zone == to_zone)
                })
            })?;
        if pol.action != SecurityPolicyAction::Permit {
            return None;
        }
        let vpn_name = pol.tunnel_ipsec_vpn.as_deref()?;
        self.ipsec_vpns.get(vpn_name)
    }

    /// Finds a matching enabled policy-based IPsec rule and its `IpsecVpn` for an outbound IPv4 flow.
    #[allow(clippy::too_many_arguments)]
    pub fn find_policy_tunnel_for_flow(
        &self,
        from_zone: &str,
        to_zone: &str,
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        proto: u8,
        src_port: u16,
        dst_port: u16,
    ) -> Option<(&SecurityPolicyRule, &IpsecVpn)> {
        self.find_policy_tunnel_for_flow_with_icmp(
            from_zone, to_zone, src_ip, dst_ip, proto, src_port, dst_port, None, None,
        )
    }

    /// ICMP-aware variant of `find_policy_tunnel_for_flow`.
    #[allow(clippy::too_many_arguments)]
    pub fn find_policy_tunnel_for_flow_with_icmp(
        &self,
        from_zone: &str,
        to_zone: &str,
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        proto: u8,
        src_port: u16,
        dst_port: u16,
        icmp_type: Option<u8>,
        icmp_code: Option<u8>,
    ) -> Option<(&SecurityPolicyRule, &IpsecVpn)> {
        let src = IpAddr::V4(src_ip);
        let dst = IpAddr::V4(dst_ip);
        for pol in self
            .policies
            .iter()
            .filter(|p| p.enabled && p.from_zone == from_zone && p.to_zone == to_zone)
            .chain(self.global_policies.iter().filter(|p| {
                p.enabled
                    && (p.from_zone == "any" || p.from_zone == from_zone)
                    && (p.to_zone == "any" || p.to_zone == to_zone)
            }))
        {
            if policy_matches_ip_icmp(
                self, pol, from_zone, to_zone, src, dst, proto, src_port, dst_port, icmp_type,
                icmp_code,
            ) {
                if pol.action == SecurityPolicyAction::Permit {
                    if let Some(vpn_name) = pol.tunnel_ipsec_vpn.as_deref() {
                        if let Some(vpn) = self.ipsec_vpns.get(vpn_name) {
                            return Some((pol, vpn));
                        }
                    }
                }
                return None;
            }
        }
        None
    }

    /// Finds an inbound IPsec VPN matching the remote WAN peer IP (and optional SPI preference).
    /// Prefers established VPNs and exact SPI match when available, while falling back to the
    /// peer-matched VPN when peers use distinct local VPN names (e.g. `vpn-branch` vs `vpn-hq`).
    pub fn find_inbound_ipsec_vpn_by_peer(
        &self,
        peer_wan_ip: Ipv4Addr,
        spi: Option<u32>,
    ) -> Option<&IpsecVpn> {
        let matching: Vec<&IpsecVpn> = self
            .ipsec_vpns
            .values()
            .filter(|vpn| {
                !vpn.sa_cleared
                    && vpn
                        .ike_gateway
                        .as_deref()
                        .and_then(|g| self.ike_gateways.get(g))
                        .is_some_and(|gw| !gw.sa_cleared && gw.address == Some(peer_wan_ip))
            })
            .collect();
        if let Some(target_spi) = spi {
            if let Some(exact) = matching.iter().copied().find(|v| {
                v.established
                    && (compute_esp_spi(&v.name, false) == target_spi
                        || compute_esp_spi(&v.name, true) == target_spi)
            }) {
                return Some(exact);
            }
        }
        matching
            .iter()
            .copied()
            .find(|v| v.established)
            .or_else(|| matching.first().copied())
    }

    /// Finds an IPsec VPN matching `(local_ip, remote_ip)` outer WAN tunnel endpoints.
    /// Prefers established VPNs and explicit `local-address == Some(local_ip)`.
    pub fn find_ipsec_vpn_for_wan_peer(
        &self,
        local_ip: Ipv4Addr,
        remote_ip: Ipv4Addr,
    ) -> Option<&IpsecVpn> {
        let matching: Vec<(&IpsecVpn, bool)> = self
            .ipsec_vpns
            .values()
            .filter_map(|vpn| {
                if vpn.sa_cleared {
                    return None;
                }
                let gw = vpn
                    .ike_gateway
                    .as_deref()
                    .and_then(|g| self.ike_gateways.get(g))?;
                if gw.sa_cleared || gw.address != Some(remote_ip) {
                    return None;
                }
                match gw.local_address {
                    Some(la) if la == local_ip => Some((vpn, true)),
                    None => Some((vpn, false)),
                    Some(_) => None,
                }
            })
            .collect();
        matching
            .iter()
            .find(|(v, exact_la)| v.established && *exact_la)
            .or_else(|| matching.iter().find(|(v, _)| v.established))
            .or_else(|| matching.iter().find(|(_, exact_la)| *exact_la))
            .or_else(|| matching.first())
            .map(|(v, _)| *v)
    }

    /// Returns `(from_zone, to_zone)` of an enabled inbound policy referencing `vpn_name`
    /// (useful when decapsulating outer ESP for a policy-based VPN).
    pub fn find_policy_based_inbound_zone(&self, vpn_name: &str) -> Option<(&str, &str)> {
        self.policies
            .iter()
            .find(|p| {
                p.enabled
                    && p.action == SecurityPolicyAction::Permit
                    && p.tunnel_ipsec_vpn.as_deref() == Some(vpn_name)
                    && p.pair_policy.is_some()
            })
            .or_else(|| {
                self.policies.iter().find(|p| {
                    p.enabled
                        && p.action == SecurityPolicyAction::Permit
                        && p.tunnel_ipsec_vpn.as_deref() == Some(vpn_name)
                })
            })
            .map(|p| (p.from_zone.as_str(), p.to_zone.as_str()))
    }

    /// Checks whether outbound transit traffic `(src, dst)` is permitted by the IPsec VPN's
    /// configured `traffic-selector` (or `proxy-identity`) entries. When neither is configured,
    /// standard route-based `0.0.0.0/0` VPNs allow all traffic.
    pub fn ipsec_traffic_selector_allows(
        &self,
        vpn_name: &str,
        src: Ipv4Addr,
        dst: Ipv4Addr,
    ) -> bool {
        let Some(vpn) = self.ipsec_vpns.get(vpn_name) else {
            return false;
        };
        if !vpn.traffic_selectors.is_empty() {
            let matched = vpn.traffic_selectors.iter().any(|ts| {
                let local_ok = ts.local_ip.is_none_or(|c| c.contains(src));
                let remote_ok = ts.remote_ip.is_none_or(|c| c.contains(dst));
                local_ok && remote_ok
            });
            if !matched {
                return false;
            }
        }
        if let Some(pi) = &vpn.proxy_identity {
            let local_ok = pi.local.is_none_or(|c| c.contains(src));
            let remote_ok = pi.remote.is_none_or(|c| c.contains(dst));
            if !local_ok || !remote_ok {
                return false;
            }
        }
        true
    }

    /// Checks whether inbound decrypted traffic `(src, dst)` is permitted by the IPsec VPN's
    /// configured `traffic-selector` (or `proxy-identity`), where `src` matches `remote-ip`
    /// and `dst` matches `local-ip`.
    pub fn ipsec_traffic_selector_allows_inbound(
        &self,
        vpn_name: &str,
        src: Ipv4Addr,
        dst: Ipv4Addr,
    ) -> bool {
        self.ipsec_traffic_selector_allows(vpn_name, dst, src)
    }

    /// Resolves the effective `(encryption_algorithm, authentication_algorithm)` for an IPsec VPN,
    /// honoring peer-negotiated proposals, explicit `proposals`, and `proposal-set`
    /// (`standard` / `compatible` / `basic`).
    pub fn effective_proposal_algorithms(&self, vpn_name: &str) -> (String, String) {
        let default_algos = || ("aes-128-cbc".to_string(), "hmac-sha1-96".to_string());
        let Some(vpn) = self.ipsec_vpns.get(vpn_name) else {
            return default_algos();
        };
        if let (Some(enc), Some(auth)) = (
            vpn.negotiated_encryption.as_ref().filter(|s| !s.is_empty()),
            vpn.negotiated_authentication
                .as_ref()
                .filter(|s| !s.is_empty()),
        ) {
            return (enc.clone(), auth.clone());
        }
        let Some(pol) = vpn
            .ipsec_policy
            .as_deref()
            .and_then(|pn| self.ipsec_policies.get(pn))
        else {
            return default_algos();
        };
        let props = effective_ipsec_proposals(self, pol);
        if let Some(prop) = props.first() {
            let enc = if prop.encryption_algorithm.is_empty() {
                "aes-128-cbc".to_string()
            } else {
                prop.encryption_algorithm.clone()
            };
            let auth = if prop.authentication_algorithm.is_empty() {
                "hmac-sha1-96".to_string()
            } else {
                prop.authentication_algorithm.clone()
            };
            (enc, auth)
        } else {
            default_algos()
        }
    }

    /// Resolves the effective `(encryption_algorithm, authentication_algorithm)` for an IKE gateway,
    /// supporting both explicit `proposals` and `proposal-set` (`standard` / `compatible` / `basic`).
    pub fn effective_ike_proposal_algorithms(&self, gw_name: &str) -> (String, String) {
        let default_algos = || ("aes-128-cbc".to_string(), "sha1".to_string());
        let Some(gw) = self.ike_gateways.get(gw_name) else {
            return default_algos();
        };
        let Some(pol) = self.ike_policies.get(&gw.ike_policy) else {
            return default_algos();
        };
        let props = effective_ike_proposals(self, pol);
        if let Some(prop) = props.first() {
            let enc = if prop.encryption_algorithm.is_empty() {
                "aes-128-cbc".to_string()
            } else {
                prop.encryption_algorithm.clone()
            };
            let auth = if prop.authentication_algorithm.is_empty() {
                "sha1".to_string()
            } else {
                prop.authentication_algorithm.clone()
            };
            (enc, auth)
        } else {
            default_algos()
        }
    }

    /// Returns true if `ip` is explicitly covered by a `security nat proxy-arp` entry on `if_name`.
    pub fn proxy_arp_matches(&self, if_name: &str, ip: Ipv4Addr) -> bool {
        if self
            .proxy_arp_entries
            .iter()
            .any(|pa| zone_if_matches(&pa.interface, if_name) && pa.contains(ip))
        {
            return true;
        }
        self.proxy_arp_ranges.iter().any(|(pa_if, cidrs)| {
            zone_if_matches(pa_if, if_name) && cidrs.iter().any(|c| c.contains(ip))
        })
    }

    /// Record a protocol-scoped reverse DNAT mapping (also mirroring into `dnat_reverse` for legacy readers).
    pub fn insert_dnat_reverse(
        &mut self,
        proto: u8,
        inside_ip: Ipv4Addr,
        inside_port: u16,
        client_ip: Ipv4Addr,
        vip_ip: Ipv4Addr,
        vip_port: u16,
    ) {
        self.dnat_reverse_proto
            .insert((proto, inside_ip, inside_port, client_ip), (vip_ip, vip_port));
        self.dnat_reverse
            .insert((inside_ip, inside_port, client_ip), (vip_ip, vip_port));
    }

    /// Look up a reverse DNAT mapping scoped by IP protocol so TCP/UDP services on the same port never collide.
    pub fn lookup_dnat_reverse(
        &self,
        proto: u8,
        inside_ip: Ipv4Addr,
        inside_port: u16,
        client_ip: Ipv4Addr,
    ) -> Option<(Ipv4Addr, u16)> {
        if let Some(&hit) = self
            .dnat_reverse_proto
            .get(&(proto, inside_ip, inside_port, client_ip))
        {
            return Some(hit);
        }
        if (proto == 1 || proto == 58 || inside_port == 0)
            && self
                .dnat_reverse_proto
                .contains_key(&(proto, inside_ip, 0, client_ip))
        {
            return self
                .dnat_reverse_proto
                .get(&(proto, inside_ip, 0, client_ip))
                .copied();
        }
        // Only fall back to legacy protocol-less `dnat_reverse` if `dnat_reverse_proto` does not already
        // track a different protocol for this same (inside_ip, inside_port, client_ip) tuple.
        let tracked_under_other_proto = self.dnat_reverse_proto.keys().any(|&(p, ip, port, cip)| {
            p != proto && ip == inside_ip && (port == inside_port || port == 0) && cip == client_ip
        });
        if tracked_under_other_proto {
            return None;
        }
        self.dnat_reverse
            .get(&(inside_ip, inside_port, client_ip))
            .or_else(|| self.dnat_reverse.get(&(inside_ip, 0, client_ip)))
            .copied()
    }

    pub fn clear_dnat_reverse(&mut self) {
        self.dnat_reverse.clear();
        self.dnat_reverse_proto.clear();
    }

    pub fn resolve_address_match(&self, zone_name: &str, addr_name: &str, ip: Ipv4Addr) -> bool {
        self.resolve_address_match_ip(zone_name, addr_name, IpAddr::V4(ip))
    }

    pub fn resolve_address_match_v6(&self, zone_name: &str, addr_name: &str, ip: Ipv6Addr) -> bool {
        self.resolve_address_match_ip(zone_name, addr_name, IpAddr::V6(ip))
    }

    pub fn resolve_address_match_ip(&self, zone_name: &str, addr_name: &str, ip: IpAddr) -> bool {
        let mut visited = BTreeSet::new();
        self.resolve_address_match_inner(zone_name, addr_name, ip, &mut visited)
    }

    fn resolve_address_match_inner(
        &self,
        zone_name: &str,
        addr_name: &str,
        ip: IpAddr,
        visited: &mut BTreeSet<String>,
    ) -> bool {
        if addr_name == "any" {
            return true;
        }
        match ip {
            IpAddr::V4(v4) => {
                if addr_name == "any-ipv4" {
                    return true;
                }
                if addr_name == "any-ipv6" {
                    return false;
                }
                if let Ok(cidr) = addr_name.parse::<Ipv4Cidr>() {
                    return cidr.contains(v4);
                }
                if let Ok(exact_ip) = addr_name.parse::<Ipv4Addr>() {
                    return exact_ip == v4;
                }
            }
            IpAddr::V6(v6) => {
                if addr_name == "any-ipv6" {
                    return true;
                }
                if addr_name == "any-ipv4" {
                    return false;
                }
                if let Ok(cidr) = addr_name.parse::<Ipv6Cidr>() {
                    return cidr.contains(v6);
                }
                if let Ok(exact_ip) = addr_name.parse::<Ipv6Addr>() {
                    return exact_ip == v6;
                }
            }
        }
        if !visited.insert(addr_name.to_string()) {
            return false;
        }

        // 1. Zone-scoped address book (if non-empty, Junos SRX uses the zone address-book
        // exclusively for that zone and does NOT fall back to the global address book).
        let has_zone_book = self
            .zones
            .get(zone_name)
            .is_some_and(|z| !z.address_book.is_empty());
        if let Some(zone) = self.zones.get(zone_name) {
            if Self::book_matches(
                &zone.address_book,
                addr_name,
                ip,
                visited,
                zone_name,
                self,
            ) {
                return true;
            }
        }
        // 2. Named address books explicitly attached to this zone (unattached named books are inactive)
        let mut has_attached_named_book = false;
        for book in self.named_address_books.values() {
            if book.attaches.iter().any(|z| z == zone_name) {
                has_attached_named_book = true;
                if Self::book_matches(book, addr_name, ip, visited, zone_name, self) {
                    return true;
                }
            }
        }
        if has_zone_book || has_attached_named_book {
            return false;
        }
        // 3. Global address book (only when no zone-scoped or attached named address book exists for this zone)
        Self::book_matches(
            &self.global_address_book,
            addr_name,
            ip,
            visited,
            zone_name,
            self,
        )
    }

    fn book_matches(
        book: &SecurityAddressBook,
        addr_name: &str,
        ip: IpAddr,
        visited: &mut BTreeSet<String>,
        zone_name: &str,
        state: &SecurityState,
    ) -> bool {
        match ip {
            IpAddr::V4(v4) => {
                if let Some(cidr) = book.addresses.get(addr_name) {
                    return cidr.contains(v4);
                }
                if let Some(wild) = book.wildcard_addresses.get(addr_name) {
                    return wild.contains(v4);
                }
                if let Some(rng) = book.range_addresses.get(addr_name) {
                    return rng.contains(v4);
                }
            }
            IpAddr::V6(v6) => {
                if let Some(cidr) = book.addresses_v6.get(addr_name) {
                    return cidr.contains(v6);
                }
                if let Some(&(s, e)) = book.range_addresses_v6.get(addr_name) {
                    let v = u128::from(v6);
                    let lo = u128::from(s).min(u128::from(e));
                    let hi = u128::from(s).max(u128::from(e));
                    return (lo..=hi).contains(&v);
                }
            }
        }
        if let Some(aset) = book.address_sets.get(addr_name) {
            for a in &aset.addresses {
                if state.resolve_address_match_inner(zone_name, a, ip, visited) {
                    return true;
                }
            }
            for sub in &aset.address_sets {
                if state.resolve_address_match_inner(zone_name, sub, ip, visited) {
                    return true;
                }
            }
        }
        false
    }

    pub fn resolve_application_match(
        &self,
        app_name: &str,
        proto: u8,
        src_port: u16,
        dst_port: u16,
    ) -> bool {
        self.resolve_application_match_icmp(app_name, proto, src_port, dst_port, None, None)
    }

    /// Resolves application matching including optional ICMP/ICMPv6 `(icmp_type, icmp_code)`.
    pub fn resolve_application_match_icmp(
        &self,
        app_name: &str,
        proto: u8,
        src_port: u16,
        dst_port: u16,
        icmp_type: Option<u8>,
        icmp_code: Option<u8>,
    ) -> bool {
        let mut visited = BTreeSet::new();
        self.resolve_app_inner(
            app_name,
            proto,
            src_port,
            dst_port,
            icmp_type,
            icmp_code,
            &mut visited,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn resolve_app_inner(
        &self,
        app_name: &str,
        proto: u8,
        src_port: u16,
        dst_port: u16,
        icmp_type: Option<u8>,
        icmp_code: Option<u8>,
        visited: &mut BTreeSet<String>,
    ) -> bool {
        if app_name == "any" {
            return true;
        }
        if !visited.insert(app_name.to_string()) {
            return false;
        }
        if let Some(app) = self.applications.get(app_name) {
            if !app.terms.is_empty() {
                return app.terms.iter().any(|t| {
                    match_app_fields(
                        t.protocol.as_deref(),
                        t.source_port,
                        t.destination_port,
                        t.icmp_type,
                        t.icmp_code,
                        proto,
                        src_port,
                        dst_port,
                        icmp_type,
                        icmp_code,
                    )
                });
            }
            return match_app_fields(
                app.protocol.as_deref(),
                app.source_port,
                app.destination_port,
                app.icmp_type,
                app.icmp_code,
                proto,
                src_port,
                dst_port,
                icmp_type,
                icmp_code,
            );
        }
        if let Some(members) = self.application_sets.get(app_name) {
            return members.iter().any(|m| {
                self.resolve_app_inner(
                    m, proto, src_port, dst_port, icmp_type, icmp_code, visited,
                )
            });
        }
        match_builtin_junos_application(app_name, proto, dst_port, icmp_type)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn evaluate_policies(
        &mut self,
        from_zone: &str,
        to_zone: &str,
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        proto: u8,
        src_port: u16,
        dst_port: u16,
        increment_hit: bool,
    ) -> Option<(String, SecurityPolicyAction, bool)> {
        self.evaluate_policies_ip(
            from_zone,
            to_zone,
            IpAddr::V4(src_ip),
            IpAddr::V4(dst_ip),
            proto,
            src_port,
            dst_port,
            increment_hit,
        )
        .map(|(n, a, li, _)| (n, a, li))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn evaluate_policies_ip(
        &mut self,
        from_zone: &str,
        to_zone: &str,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        proto: u8,
        src_port: u16,
        dst_port: u16,
        increment_hit: bool,
    ) -> Option<(String, SecurityPolicyAction, bool, bool)> {
        self.evaluate_policies_ip_with_icmp(
            from_zone,
            to_zone,
            src_ip,
            dst_ip,
            proto,
            src_port,
            dst_port,
            None,
            None,
            increment_hit,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn evaluate_policies_ip_with_icmp(
        &mut self,
        from_zone: &str,
        to_zone: &str,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        proto: u8,
        src_port: u16,
        dst_port: u16,
        icmp_type: Option<u8>,
        icmp_code: Option<u8>,
        increment_hit: bool,
    ) -> Option<(String, SecurityPolicyAction, bool, bool)> {
        if !self.has_security_enforcement() {
            return None;
        }
        // Snapshot immutable lookups for address/app resolution without double-borrowing `self`
        let lookup = self.clone();
        for pol in &mut self.policies {
            if !pol.enabled || pol.from_zone != from_zone || pol.to_zone != to_zone {
                continue;
            }
            if policy_matches_ip_icmp(
                &lookup, pol, from_zone, to_zone, src_ip, dst_ip, proto, src_port, dst_port,
                icmp_type, icmp_code,
            ) {
                if increment_hit {
                    pol.hit_count += 1;
                }
                return Some((
                    pol.name.clone(),
                    pol.action,
                    pol.log_session_init,
                    pol.log_session_close,
                ));
            }
        }
        for pol in &mut self.global_policies {
            if !pol.enabled {
                continue;
            }
            let fz_ok = pol.from_zone == "any" || pol.from_zone == from_zone;
            let tz_ok = pol.to_zone == "any" || pol.to_zone == to_zone;
            if !fz_ok || !tz_ok {
                continue;
            }
            if policy_matches_ip_icmp(
                &lookup, pol, from_zone, to_zone, src_ip, dst_ip, proto, src_port, dst_port,
                icmp_type, icmp_code,
            ) {
                if increment_hit {
                    pol.hit_count += 1;
                }
                return Some((
                    pol.name.clone(),
                    pol.action,
                    pol.log_session_init,
                    pol.log_session_close,
                ));
            }
        }
        let default_action = if self.default_policy_permit {
            SecurityPolicyAction::Permit
        } else {
            SecurityPolicyAction::Deny
        };
        Some(("default-policy".to_string(), default_action, false, false))
    }

    /// Returns true if any enabled security policy targets `to-zone junos-host` from `from_zone`.
    pub fn has_junos_host_policies(&self, from_zone: &str) -> bool {
        self.policies
            .iter()
            .any(|p| p.enabled && p.from_zone == from_zone && p.to_zone == "junos-host")
            || self.global_policies.iter().any(|p| {
                p.enabled
                    && p.to_zone == "junos-host"
                    && (p.from_zone == "any" || p.from_zone == from_zone)
            })
    }

    /// Evaluates Junos SRX `from-zone <from_zone> to-zone junos-host` policies for traffic
    /// terminating on the SRX itself (after `host-inbound-traffic` has permitted the service).
    /// Returns `None` if no `junos-host` policies exist for `from_zone` (Junos opt-in semantics).
    #[allow(clippy::too_many_arguments)]
    pub fn evaluate_junos_host_policy(
        &mut self,
        from_zone: &str,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        proto: u8,
        src_port: u16,
        dst_port: u16,
        increment_hit: bool,
    ) -> Option<(String, SecurityPolicyAction, bool, bool)> {
        self.evaluate_junos_host_policy_with_icmp(
            from_zone,
            src_ip,
            dst_ip,
            proto,
            src_port,
            dst_port,
            None,
            None,
            increment_hit,
        )
    }

    /// ICMP-aware variant of `evaluate_junos_host_policy`.
    #[allow(clippy::too_many_arguments)]
    pub fn evaluate_junos_host_policy_with_icmp(
        &mut self,
        from_zone: &str,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        proto: u8,
        src_port: u16,
        dst_port: u16,
        icmp_type: Option<u8>,
        icmp_code: Option<u8>,
        increment_hit: bool,
    ) -> Option<(String, SecurityPolicyAction, bool, bool)> {
        if !self.has_junos_host_policies(from_zone) {
            return None;
        }
        let lookup = self.clone();
        for pol in &mut self.policies {
            if !pol.enabled || pol.from_zone != from_zone || pol.to_zone != "junos-host" {
                continue;
            }
            if policy_matches_ip_icmp(
                &lookup,
                pol,
                from_zone,
                "junos-host",
                src_ip,
                dst_ip,
                proto,
                src_port,
                dst_port,
                icmp_type,
                icmp_code,
            ) {
                if increment_hit {
                    pol.hit_count += 1;
                }
                return Some((
                    pol.name.clone(),
                    pol.action,
                    pol.log_session_init,
                    pol.log_session_close,
                ));
            }
        }
        for pol in &mut self.global_policies {
            if !pol.enabled || pol.to_zone != "junos-host" {
                continue;
            }
            if pol.from_zone != "any" && pol.from_zone != from_zone {
                continue;
            }
            if policy_matches_ip_icmp(
                &lookup,
                pol,
                from_zone,
                "junos-host",
                src_ip,
                dst_ip,
                proto,
                src_port,
                dst_port,
                icmp_type,
                icmp_code,
            ) {
                if increment_hit {
                    pol.hit_count += 1;
                }
                return Some((
                    pol.name.clone(),
                    pol.action,
                    pol.log_session_init,
                    pol.log_session_close,
                ));
            }
        }
        let default_action = if self.default_policy_permit {
            SecurityPolicyAction::Permit
        } else {
            SecurityPolicyAction::Deny
        };
        Some(("default-policy".to_string(), default_action, false, false))
    }

    /// Look up the 1-based Junos policy index for a policy name and zone pair (0 for default-policy).
    pub fn policy_index_for(&self, from_zone: &str, to_zone: &str, policy_name: &str) -> usize {
        if let Some(p) = self
            .policies
            .iter()
            .find(|p| p.from_zone == from_zone && p.to_zone == to_zone && p.name == policy_name)
        {
            return p.index;
        }
        if let Some(p) = self
            .global_policies
            .iter()
            .find(|p| p.name == policy_name)
        {
            return p.index;
        }
        0
    }

    fn session_matches_v4_forward(
        s: &SecurityFlowSession,
        zones: Option<(&str, &str)>,
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        proto: u8,
        src_port: u16,
        dst_port: u16,
    ) -> bool {
        if s.is_ipv6 || s.protocol != proto {
            return false;
        }
        let fwd_zones_ok = zones.is_none_or(|(fz, tz)| s.from_zone == fz && s.to_zone == tz);
        if !fwd_zones_ok {
            return false;
        }
        let eff_dst = s.nat_dst_ip.unwrap_or(s.dst_ip);
        let eff_src = s.nat_src_ip.unwrap_or(s.src_ip);
        let eff_sport = s.nat_src_port.unwrap_or(s.src_port);
        let eff_dport = s.nat_dst_port.unwrap_or(s.dst_port);

        let orig_match = s.src_ip == src_ip
            && s.dst_ip == dst_ip
            && s.src_port == src_port
            && (if proto == 1 || proto == 58 {
                s.dst_port == dst_port
            } else {
                s.dst_port == dst_port || eff_dport == dst_port
            });
        let post_nat_match = eff_src == src_ip
            && eff_dst == dst_ip
            && (s.src_port == src_port || eff_sport == src_port)
            && (if proto == 1 || proto == 58 {
                s.dst_port == dst_port
            } else {
                s.dst_port == dst_port || eff_dport == dst_port
            });
        orig_match || post_nat_match
    }

    fn session_matches_v4_reverse(
        s: &SecurityFlowSession,
        zones: Option<(&str, &str)>,
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        proto: u8,
        src_port: u16,
        dst_port: u16,
    ) -> bool {
        if s.is_ipv6 || s.protocol != proto {
            return false;
        }
        let rev_zones_ok = zones.is_none_or(|(fz, tz)| s.to_zone == fz && s.from_zone == tz);
        if !rev_zones_ok {
            return false;
        }
        let eff_dst = s.nat_dst_ip.unwrap_or(s.dst_ip);
        let eff_src = s.nat_src_ip.unwrap_or(s.src_ip);
        let eff_sport = s.nat_src_port.unwrap_or(s.src_port);
        let eff_dport = s.nat_dst_port.unwrap_or(s.dst_port);

        let rev_ports_ok = if proto == 1 || proto == 58 {
            // ICMP echo reply carries the translated ICMP ID in src_port (or original ID if no PAT remap)
            (src_port == eff_sport && dst_port == s.dst_port)
                || (src_port == eff_dport && dst_port == eff_sport)
                || (s.nat_src_port.is_none()
                    && ((src_port == s.src_port && dst_port == s.dst_port)
                        || (src_port == eff_dport && dst_port == s.src_port)))
        } else {
            src_port == eff_dport && dst_port == eff_sport
        };
        src_ip == eff_dst && dst_ip == eff_src && rev_ports_ok
    }

    fn session_matches_v4(
        s: &SecurityFlowSession,
        zones: Option<(&str, &str)>,
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        proto: u8,
        src_port: u16,
        dst_port: u16,
    ) -> bool {
        Self::session_matches_v4_forward(s, zones, src_ip, dst_ip, proto, src_port, dst_port)
            || Self::session_matches_v4_reverse(s, zones, src_ip, dst_ip, proto, src_port, dst_port)
    }

    fn session_matches_v6_forward(
        s: &SecurityFlowSession,
        zones: Option<(&str, &str)>,
        src_ip: Ipv6Addr,
        dst_ip: Ipv6Addr,
        proto: u8,
        src_port: u16,
        dst_port: u16,
    ) -> bool {
        if !s.is_ipv6 || s.protocol != proto {
            return false;
        }
        let (Some(s_src), Some(s_dst)) = (s.src_ipv6, s.dst_ipv6) else {
            return false;
        };
        let fwd_zones_ok = zones.is_none_or(|(fz, tz)| s.from_zone == fz && s.to_zone == tz);
        fwd_zones_ok
            && s_src == src_ip
            && s_dst == dst_ip
            && s.src_port == src_port
            && s.dst_port == dst_port
    }

    fn session_matches_v6(
        s: &SecurityFlowSession,
        zones: Option<(&str, &str)>,
        src_ip: Ipv6Addr,
        dst_ip: Ipv6Addr,
        proto: u8,
        src_port: u16,
        dst_port: u16,
    ) -> bool {
        if !s.is_ipv6 || s.protocol != proto {
            return false;
        }
        let (Some(s_src), Some(s_dst)) = (s.src_ipv6, s.dst_ipv6) else {
            return false;
        };
        let rev_ports_ok = if proto == 58 || proto == 1 {
            (src_port == s.src_port && dst_port == s.dst_port)
                || (src_port == s.dst_port && dst_port == s.src_port)
        } else {
            src_port == s.dst_port && dst_port == s.src_port
        };
        let rev_zones_ok = zones.is_none_or(|(fz, tz)| s.to_zone == fz && s.from_zone == tz);

        let fwd_match =
            Self::session_matches_v6_forward(s, zones, src_ip, dst_ip, proto, src_port, dst_port);
        let rev_match = rev_zones_ok && src_ip == s_dst && dst_ip == s_src && rev_ports_ok;
        fwd_match || rev_match
    }

    /// Forward-direction Fast-Path flow session lookup (matching original client -> server traffic
    /// so subsequent packets bypass first-path policy evaluation & duplicate NAT allocation).
    #[allow(clippy::too_many_arguments)]
    pub fn find_forward_flow_session(
        &self,
        from_zone: &str,
        to_zone: &str,
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        proto: u8,
        src_port: u16,
        dst_port: u16,
    ) -> Option<usize> {
        self.flow_sessions.iter().position(|s| {
            Self::session_matches_v4_forward(
                s,
                Some((from_zone, to_zone)),
                src_ip,
                dst_ip,
                proto,
                src_port,
                dst_port,
            )
        })
    }

    /// IPv6 forward-direction Fast-Path flow session lookup.
    #[allow(clippy::too_many_arguments)]
    pub fn find_forward_flow_session_v6(
        &self,
        from_zone: &str,
        to_zone: &str,
        src_ip: Ipv6Addr,
        dst_ip: Ipv6Addr,
        proto: u8,
        src_port: u16,
        dst_port: u16,
    ) -> Option<usize> {
        self.flow_sessions.iter().position(|s| {
            Self::session_matches_v6_forward(
                s,
                Some((from_zone, to_zone)),
                src_ip,
                dst_ip,
                proto,
                src_port,
                dst_port,
            )
        })
    }

    /// Strictly matches an upstream ICMP error (TimeExceeded / DestUnreachable) against an
    /// existing flow session using the embedded original packet's 5-tuple, arrival zone,
    /// and post-NAT wire identity. Never falls back to an unconditional wildcard match so
    /// spoofed ICMP errors cannot bypass security policy and multi-zone SNAT traceroute
    /// sessions never cross-match.
    ///
    /// `in_zone` is the zone on which the ICMP error arrived (the session's `to_zone`).
    /// `outer_dst_ip` is the ICMP error's outer IPv4 destination (matching the session's post-SNAT source IP).
    /// `embedded_orig` provides `(orig_src_ip, orig_dst_ip, orig_proto, orig_src_port, orig_dst_port)`
    /// from the ICMP error payload's embedded original IP header.
    #[allow(clippy::too_many_arguments)]
    pub fn find_session_for_icmp_error(
        &self,
        in_zone: Option<&str>,
        outer_dst_ip: Ipv4Addr,
        embedded_orig: Option<(Ipv4Addr, Ipv4Addr, u8, u16, u16)>,
    ) -> Option<usize> {
        let (emb_src, emb_dst, emb_proto, emb_sp, emb_dp) = embedded_orig?;
        self.flow_sessions.iter().rposition(|s| {
            if s.is_ipv6 || s.protocol != emb_proto {
                return false;
            }
            if let Some(iz) = in_zone {
                if s.to_zone != iz {
                    return false;
                }
            }
            let eff_src = s.nat_src_ip.unwrap_or(s.src_ip);
            let eff_dst = s.nat_dst_ip.unwrap_or(s.dst_ip);
            let eff_sp = s.nat_src_port.unwrap_or(s.src_port);
            let eff_dp = s.nat_dst_port.unwrap_or(s.dst_port);
            let ip_ok = eff_src == outer_dst_ip && eff_src == emb_src && eff_dst == emb_dst;
            if !ip_ok {
                return false;
            }
            if emb_proto == 1 {
                // Exact ICMP Echo ID match against `eff_sp` (real ICMP ID / PAT-translated ID).
                // Only treat session `src_port == 0 && nat_src_port.is_none()` as legacy-unspecified
                // when the session itself had no ICMP Echo ID recorded.
                let id_ok = if eff_sp != 0 {
                    eff_sp == emb_sp
                } else {
                    s.nat_src_port.is_none() && s.src_port == 0
                };
                id_ok && eff_dp == emb_dp
            } else {
                eff_sp == emb_sp && eff_dp == emb_dp
            }
        })
    }

    pub fn find_matching_flow_session(
        &self,
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        proto: u8,
        src_port: u16,
        dst_port: u16,
    ) -> Option<usize> {
        self.flow_sessions
            .iter()
            .position(|s| Self::session_matches_v4(s, None, src_ip, dst_ip, proto, src_port, dst_port))
    }

    /// Zone-checked stateful flow session match (prevents cross-zone reply spoofing).
    #[allow(clippy::too_many_arguments)]
    pub fn find_matching_flow_session_in_zones(
        &self,
        from_zone: &str,
        to_zone: &str,
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        proto: u8,
        src_port: u16,
        dst_port: u16,
    ) -> Option<usize> {
        self.flow_sessions.iter().position(|s| {
            Self::session_matches_v4(
                s,
                Some((from_zone, to_zone)),
                src_ip,
                dst_ip,
                proto,
                src_port,
                dst_port,
            )
        })
    }

    pub fn find_matching_flow_session_v6(
        &self,
        src_ip: Ipv6Addr,
        dst_ip: Ipv6Addr,
        proto: u8,
        src_port: u16,
        dst_port: u16,
    ) -> Option<usize> {
        self.flow_sessions
            .iter()
            .position(|s| Self::session_matches_v6(s, None, src_ip, dst_ip, proto, src_port, dst_port))
    }

    /// Zone-checked IPv6 stateful flow session match (prevents cross-zone reply spoofing).
    #[allow(clippy::too_many_arguments)]
    pub fn find_matching_flow_session_v6_in_zones(
        &self,
        from_zone: &str,
        to_zone: &str,
        src_ip: Ipv6Addr,
        dst_ip: Ipv6Addr,
        proto: u8,
        src_port: u16,
        dst_port: u16,
    ) -> Option<usize> {
        self.flow_sessions.iter().position(|s| {
            Self::session_matches_v6(
                s,
                Some((from_zone, to_zone)),
                src_ip,
                dst_ip,
                proto,
                src_port,
                dst_port,
            )
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_flow_session(
        &mut self,
        in_if: &str,
        out_if: &str,
        from_zone: &str,
        to_zone: &str,
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        src_port: u16,
        dst_port: u16,
        nat_src_ip: Option<Ipv4Addr>,
        nat_dst_ip: Option<Ipv4Addr>,
        nat_dst_port: Option<u16>,
        protocol: u8,
        policy_name: &str,
    ) -> u64 {
        self.record_flow_session_with_log(
            in_if,
            out_if,
            from_zone,
            to_zone,
            src_ip,
            dst_ip,
            src_port,
            dst_port,
            nat_src_ip,
            nat_dst_ip,
            nat_dst_port,
            protocol,
            policy_name,
            false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_flow_session_with_log(
        &mut self,
        in_if: &str,
        out_if: &str,
        from_zone: &str,
        to_zone: &str,
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        src_port: u16,
        dst_port: u16,
        nat_src_ip: Option<Ipv4Addr>,
        nat_dst_ip: Option<Ipv4Addr>,
        nat_dst_port: Option<u16>,
        protocol: u8,
        policy_name: &str,
        log_session_close: bool,
    ) -> u64 {
        let policy_index = self.policy_index_for(from_zone, to_zone, policy_name);
        self.record_flow_session_full(
            in_if,
            out_if,
            from_zone,
            to_zone,
            src_ip,
            dst_ip,
            src_port,
            dst_port,
            nat_src_ip,
            None,
            nat_dst_ip,
            nat_dst_port,
            protocol,
            policy_name,
            policy_index,
            log_session_close,
        )
    }

    /// Full-fidelity IPv4 flow session recorder capturing PAT `nat_src_port` and `policy_index`.
    #[allow(clippy::too_many_arguments)]
    pub fn record_flow_session_full(
        &mut self,
        in_if: &str,
        out_if: &str,
        from_zone: &str,
        to_zone: &str,
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        src_port: u16,
        dst_port: u16,
        nat_src_ip: Option<Ipv4Addr>,
        nat_src_port: Option<u16>,
        nat_dst_ip: Option<Ipv4Addr>,
        nat_dst_port: Option<u16>,
        protocol: u8,
        policy_name: &str,
        policy_index: usize,
        log_session_close: bool,
    ) -> u64 {
        if let Some(idx) = self.find_matching_flow_session_in_zones(
            from_zone, to_zone, src_ip, dst_ip, protocol, src_port, dst_port,
        ) {
            self.flow_sessions[idx].packets += 1;
            self.flow_sessions[idx].bytes += 64;
            if nat_src_port.is_some() && self.flow_sessions[idx].nat_src_port.is_none() {
                self.flow_sessions[idx].nat_src_port = nat_src_port;
            }
            if policy_index != 0 && self.flow_sessions[idx].policy_index == 0 {
                self.flow_sessions[idx].policy_index = policy_index;
            }
            return self.flow_sessions[idx].id;
        }
        self.next_session_id += 1;
        let id = self.next_session_id;
        self.flow_sessions.push(SecurityFlowSession {
            id,
            in_if: in_if.to_string(),
            out_if: out_if.to_string(),
            from_zone: from_zone.to_string(),
            to_zone: to_zone.to_string(),
            src_ip,
            dst_ip,
            src_port,
            dst_port,
            nat_src_ip,
            nat_src_port,
            nat_dst_ip,
            nat_dst_port,
            protocol,
            policy_name: policy_name.to_string(),
            policy_index,
            packets: 1,
            bytes: 64,
            timeout: if protocol == 6 { 1800 } else { 60 },
            is_ipv6: false,
            src_ipv6: None,
            dst_ipv6: None,
            log_session_close,
        });
        id
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_flow_session_v6(
        &mut self,
        in_if: &str,
        out_if: &str,
        from_zone: &str,
        to_zone: &str,
        src_ip: Ipv6Addr,
        dst_ip: Ipv6Addr,
        src_port: u16,
        dst_port: u16,
        protocol: u8,
        policy_name: &str,
        log_session_close: bool,
    ) -> u64 {
        if let Some(idx) = self.find_matching_flow_session_v6_in_zones(
            from_zone, to_zone, src_ip, dst_ip, protocol, src_port, dst_port,
        ) {
            self.flow_sessions[idx].packets += 1;
            self.flow_sessions[idx].bytes += 64;
            return self.flow_sessions[idx].id;
        }
        let policy_index = self.policy_index_for(from_zone, to_zone, policy_name);
        self.next_session_id += 1;
        let id = self.next_session_id;
        self.flow_sessions.push(SecurityFlowSession {
            id,
            in_if: in_if.to_string(),
            out_if: out_if.to_string(),
            from_zone: from_zone.to_string(),
            to_zone: to_zone.to_string(),
            src_ip: Ipv4Addr::UNSPECIFIED,
            dst_ip: Ipv4Addr::UNSPECIFIED,
            src_port,
            dst_port,
            nat_src_ip: None,
            nat_src_port: None,
            nat_dst_ip: None,
            nat_dst_port: None,
            protocol,
            policy_name: policy_name.to_string(),
            policy_index,
            packets: 1,
            bytes: 64,
            timeout: if protocol == 6 { 1800 } else { 60 },
            is_ipv6: true,
            src_ipv6: Some(src_ip),
            dst_ipv6: Some(dst_ip),
            log_session_close,
        });
        id
    }

    pub fn clear_flow_sessions_with_logging(&mut self) -> usize {
        let sessions = std::mem::take(&mut self.flow_sessions);
        let count = sessions.len();
        for s in sessions {
            if s.log_session_close {
                let pname = protocol_label(s.protocol);
                let (src_s, dst_s) = if s.is_ipv6 {
                    (
                        s.src_ipv6.map(|a| a.to_string()).unwrap_or_default(),
                        s.dst_ipv6.map(|a| a.to_string()).unwrap_or_default(),
                    )
                } else {
                    (s.src_ip.to_string(), s.dst_ip.to_string())
                };
                self.security_logs.push(format!(
                    "RT_FLOW_SESSION_CLOSE: session closed reason=clear policy={} {}->{} {} {}/{} -> {}/{} pkts={} bytes={}",
                    s.policy_name,
                    s.from_zone,
                    s.to_zone,
                    pname,
                    src_s,
                    s.src_port,
                    dst_s,
                    s.dst_port,
                    s.packets,
                    s.bytes
                ));
            }
        }
        self.dnat_reverse.clear();
        self.dnat_reverse_proto.clear();
        count
    }
}

pub fn protocol_label(proto: u8) -> &'static str {
    match proto {
        1 => "icmp",
        2 => "igmp",
        4 => "ipip",
        6 => "tcp",
        8 => "egp",
        17 => "udp",
        46 => "rsvp",
        47 => "gre",
        50 => "esp",
        51 => "ah",
        58 => "icmp6",
        89 => "ospf",
        103 => "pim",
        132 => "sctp",
        _ => "ip",
    }
}

pub fn parse_protocol_name_or_num(s: &str) -> Option<u8> {
    match s.to_ascii_lowercase().as_str() {
        "icmp" | "1" => Some(1),
        "igmp" | "2" => Some(2),
        "ipip" | "4" => Some(4),
        "tcp" | "6" => Some(6),
        "egp" | "8" => Some(8),
        "udp" | "17" => Some(17),
        "rsvp" | "46" => Some(46),
        "gre" | "47" => Some(47),
        "esp" | "50" => Some(50),
        "ah" | "51" => Some(51),
        "icmp6" | "icmpv6" | "58" => Some(58),
        "ospf" | "89" => Some(89),
        "pim" | "103" => Some(103),
        "sctp" | "132" => Some(132),
        other => other.parse::<u8>().ok(),
    }
}

#[allow(clippy::too_many_arguments)]
fn policy_matches_ip_icmp(
    state: &SecurityState,
    pol: &SecurityPolicyRule,
    from_zone: &str,
    to_zone: &str,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    proto: u8,
    src_port: u16,
    dst_port: u16,
    icmp_type: Option<u8>,
    icmp_code: Option<u8>,
) -> bool {
    let src_ok = pol.source_addresses.is_empty()
        || pol
            .source_addresses
            .iter()
            .any(|a| state.resolve_address_match_ip(from_zone, a, src_ip));
    if !src_ok {
        return false;
    }
    let dst_ok = pol.destination_addresses.is_empty()
        || pol
            .destination_addresses
            .iter()
            .any(|a| state.resolve_address_match_ip(to_zone, a, dst_ip));
    if !dst_ok {
        return false;
    }
    pol.applications.is_empty()
        || pol.applications.iter().any(|app| {
            state.resolve_application_match_icmp(
                app, proto, src_port, dst_port, icmp_type, icmp_code,
            )
        })
}

#[allow(clippy::too_many_arguments)]
fn match_app_fields(
    app_proto: Option<&str>,
    app_sport: Option<(u16, u16)>,
    app_dport: Option<(u16, u16)>,
    app_icmp_type: Option<u8>,
    app_icmp_code: Option<u8>,
    pkt_proto: u8,
    pkt_sport: u16,
    pkt_dport: u16,
    pkt_icmp_type: Option<u8>,
    pkt_icmp_code: Option<u8>,
) -> bool {
    if let Some(p) = app_proto {
        let low = p.to_ascii_lowercase();
        let ok = if low == "any" || low == "0" {
            true
        } else {
            parse_protocol_name_or_num(&low).is_some_and(|n| n == pkt_proto)
        };
        if !ok {
            return false;
        }
    }
    if let Some((lo, hi)) = app_sport {
        if pkt_sport < lo || pkt_sport > hi {
            return false;
        }
    }
    if let Some((lo, hi)) = app_dport {
        if pkt_dport < lo || pkt_dport > hi {
            return false;
        }
    }
    if let Some(req_type) = app_icmp_type {
        if pkt_proto != 1 && pkt_proto != 58 {
            return false;
        }
        if pkt_icmp_type != Some(req_type) {
            return false;
        }
    }
    if let Some(req_code) = app_icmp_code {
        if pkt_proto != 1 && pkt_proto != 58 {
            return false;
        }
        if pkt_icmp_code != Some(req_code) {
            return false;
        }
    }
    true
}

fn match_builtin_junos_application(
    name: &str,
    proto: u8,
    dst_port: u16,
    icmp_type: Option<u8>,
) -> bool {
    match name.to_ascii_lowercase().as_str() {
        "any" => true,
        "junos-icmp-all" => proto == 1,
        "junos-ping" | "junos-icmp-ping" => {
            proto == 1 && icmp_type.is_none_or(|t| t == 8)
        }
        "junos-icmp6-all" => proto == 58,
        "junos-icmp6-ping" | "junos-pingv6" => {
            proto == 58 && icmp_type.is_none_or(|t| t == 128)
        }
        "junos-http" => proto == 6 && dst_port == 80,
        "junos-https" => proto == 6 && dst_port == 443,
        "junos-ssh" => proto == 6 && dst_port == 22,
        "junos-telnet" => proto == 6 && dst_port == 23,
        "junos-dns-udp" => proto == 17 && dst_port == 53,
        "junos-dns-tcp" => proto == 6 && dst_port == 53,
        "junos-ftp" => proto == 6 && dst_port == 21,
        "junos-tftp" => proto == 17 && dst_port == 69,
        "junos-smtp" => proto == 6 && dst_port == 25,
        "junos-pop3" => proto == 6 && dst_port == 110,
        "junos-imap" => proto == 6 && dst_port == 143,
        "junos-snmp" => proto == 17 && dst_port == 161,
        "junos-ntp" => proto == 17 && dst_port == 123,
        "junos-dhcp-client" => proto == 17 && dst_port == 68,
        "junos-dhcp-server" => proto == 17 && dst_port == 67,
        "junos-bgp" => proto == 6 && dst_port == 179,
        "junos-ike" => proto == 17 && dst_port == 500,
        "junos-ike-nat" => proto == 17 && dst_port == 4500,
        "junos-gre" => proto == 47,
        "junos-esp" => proto == 50,
        "junos-rdp" => proto == 6 && dst_port == 3389,
        "junos-syslog" => proto == 17 && dst_port == 514,
        "junos-ldap" => proto == 6 && dst_port == 389,
        "junos-ldaps" => proto == 6 && dst_port == 636,
        "junos-traceroute" => proto == 17 && (33434..=33523).contains(&dst_port),
        _ => false,
    }
}

pub fn parse_port_spec(s: &str) -> Option<(u16, u16)> {
    let low = s.to_ascii_lowercase();
    if let Some((a, b)) = low.split_once('-') {
        let p1 = parse_single_port(a)?;
        let p2 = parse_single_port(b)?;
        return Some((p1.min(p2), p1.max(p2)));
    }
    let p = parse_single_port(&low)?;
    Some((p, p))
}

fn parse_single_port(s: &str) -> Option<u16> {
    if let Ok(p) = s.parse::<u16>() {
        return Some(p);
    }
    match s {
        "http" => Some(80),
        "https" => Some(443),
        "ssh" => Some(22),
        "telnet" => Some(23),
        "domain" | "dns" => Some(53),
        "ftp" => Some(21),
        "tftp" => Some(69),
        "smtp" => Some(25),
        "pop3" => Some(110),
        "imap" => Some(143),
        "snmp" => Some(161),
        "ntp" => Some(123),
        "bgp" => Some(179),
        "ldap" => Some(389),
        "ldaps" => Some(636),
        "isakmp" | "ike" => Some(500),
        "syslog" => Some(514),
        "rdp" => Some(3389),
        "bootps" | "dhcps" => Some(67),
        "bootpc" | "dhcpc" => Some(68),
        _ => None,
    }
}

fn parse_host_inbound_node(node: &ConfigNode) -> HostInboundTraffic {
    let mut hit = HostInboundTraffic::default();
    if let Some(svcs) = node.children.get("system-services").filter(|n| n.active) {
        for (k, c) in &svcs.children {
            if !c.active {
                continue;
            }
            let low = k.to_ascii_lowercase();
            if c.children.get("except").is_some_and(|n| n.active) {
                hit.system_services_except.insert(low);
            } else {
                hit.system_services.insert(low);
            }
        }
    }
    if let Some(protos) = node.children.get("protocols").filter(|n| n.active) {
        for (k, c) in &protos.children {
            if !c.active {
                continue;
            }
            let low = k.to_ascii_lowercase();
            if c.children.get("except").is_some_and(|n| n.active) {
                hit.protocols_except.insert(low);
            } else {
                hit.protocols.insert(low);
            }
        }
    }
    hit
}

fn parse_wildcard_address_v4(node: &ConfigNode) -> Option<WildcardAddressV4> {
    for (k, c) in node.ordered_children() {
        if !c.active {
            continue;
        }
        if let Some((ip_s, mask_s)) = k.split_once('/') {
            if let (Ok(addr), Ok(mask)) = (ip_s.parse::<Ipv4Addr>(), mask_s.parse::<Ipv4Addr>()) {
                return Some(WildcardAddressV4 { addr, mask });
            }
        } else if let Ok(addr) = k.parse::<Ipv4Addr>() {
            if let Some(mask) = first_active_key(c).and_then(|s| s.parse::<Ipv4Addr>().ok()) {
                return Some(WildcardAddressV4 { addr, mask });
            }
        }
    }
    None
}

fn parse_range_address_v4(node: &ConfigNode) -> Option<AddressRangeV4> {
    for (k, c) in node.ordered_children() {
        if !c.active || k == "to" {
            continue;
        }
        let Some(start) = parse_ipv4_cidr_or_host(k).map(|cidr| cidr.addr) else {
            continue;
        };
        let end = c
            .children
            .get("to")
            .filter(|n| n.active)
            .and_then(first_active_key)
            .or_else(|| {
                node.children
                    .get("to")
                    .filter(|n| n.active)
                    .and_then(first_active_key)
            })
            .and_then(|s| parse_ipv4_cidr_or_host(s).map(|cidr| cidr.addr));
        if let Some(end) = end {
            return Some(AddressRangeV4 { start, end });
        }
    }
    None
}

fn parse_ipv6_addr_or_cidr(s: &str) -> Option<Ipv6Addr> {
    s.parse::<Ipv6Addr>()
        .ok()
        .or_else(|| s.parse::<Ipv6Cidr>().ok().map(|c| c.addr))
}

fn parse_range_address_v6(node: &ConfigNode) -> Option<(Ipv6Addr, Ipv6Addr)> {
    for (k, c) in node.ordered_children() {
        if !c.active || k == "to" {
            continue;
        }
        let Some(start) = parse_ipv6_addr_or_cidr(k) else {
            continue;
        };
        let end = c
            .children
            .get("to")
            .filter(|n| n.active)
            .and_then(first_active_key)
            .or_else(|| {
                node.children
                    .get("to")
                    .filter(|n| n.active)
                    .and_then(first_active_key)
            })
            .and_then(|s| parse_ipv6_addr_or_cidr(s));
        if let Some(end) = end {
            return Some((start, end));
        }
    }
    None
}

fn parse_address_book_node(node: &ConfigNode) -> SecurityAddressBook {
    let mut book = SecurityAddressBook::default();
    if let Some(addrs) = node.children.get("address").filter(|n| n.active) {
        for (name, anode) in &addrs.children {
            if !anode.active {
                continue;
            }
            // Iterate all active children so a `description` configured before the CIDR/IP/range/wildcard
            // never hides the actual address entry.
            for (k, c) in anode.ordered_children() {
                if !c.active || k == "description" {
                    continue;
                }
                if k == "wildcard-address" {
                    if let Some(w) = parse_wildcard_address_v4(c) {
                        book.wildcard_addresses.insert(name.clone(), w);
                        break;
                    }
                } else if k == "range-address" {
                    if let Some(r4) = parse_range_address_v4(c) {
                        book.range_addresses.insert(name.clone(), r4);
                        break;
                    } else if let Some(r6) = parse_range_address_v6(c) {
                        book.range_addresses_v6.insert(name.clone(), r6);
                        break;
                    }
                } else if let Ok(cidr) = k.parse::<Ipv4Cidr>() {
                    book.addresses.insert(name.clone(), cidr);
                    break;
                } else if let Ok(ip) = k.parse::<Ipv4Addr>() {
                    book.addresses
                        .insert(name.clone(), Ipv4Cidr { addr: ip, prefix_len: 32 });
                    break;
                } else if let Ok(cidr6) = k.parse::<Ipv6Cidr>() {
                    book.addresses_v6.insert(name.clone(), cidr6);
                    break;
                } else if let Ok(ip6) = k.parse::<Ipv6Addr>() {
                    book.addresses_v6.insert(
                        name.clone(),
                        Ipv6Cidr {
                            addr: ip6,
                            prefix_len: 128,
                        },
                    );
                    break;
                }
            }
        }
    }
    if let Some(sets) = node.children.get("address-set").filter(|n| n.active) {
        for (sname, snode) in &sets.children {
            if !snode.active {
                continue;
            }
            let mut aset = AddressSet::default();
            if let Some(addrs) = snode.children.get("address").filter(|n| n.active) {
                for (k, c) in &addrs.children {
                    if c.active {
                        aset.addresses.push(k.clone());
                    }
                }
            }
            if let Some(sub_sets) = snode.children.get("address-set").filter(|n| n.active) {
                for (k, c) in &sub_sets.children {
                    if c.active {
                        aset.address_sets.push(k.clone());
                    }
                }
            }
            book.address_sets.insert(sname.clone(), aset);
        }
    }
    if let Some(attach) = node.children.get("attach").filter(|n| n.active) {
        if let Some(zones) = attach.children.get("zone").filter(|n| n.active) {
            for (zname, zc) in &zones.children {
                if zc.active {
                    book.attaches.push(zname.clone());
                }
            }
        }
    }
    book
}

fn parse_policy_rule(
    pname: &str,
    pnode: &ConfigNode,
    from_zone: &str,
    to_zone: &str,
    index: usize,
) -> SecurityPolicyRule {
    let description = pnode
        .children
        .get("description")
        .filter(|n| n.active)
        .and_then(first_active_key)
        .cloned()
        .unwrap_or_default();

    let mut source_addresses = Vec::new();
    let mut destination_addresses = Vec::new();
    let mut applications = Vec::new();
    let mut policy_from_zone = from_zone.to_string();
    let mut policy_to_zone = to_zone.to_string();

    if let Some(m) = pnode.children.get("match").filter(|n| n.active) {
        if let Some(sa) = m.children.get("source-address").filter(|n| n.active) {
            for (k, c) in sa.ordered_children() {
                if c.active {
                    source_addresses.push(k.clone());
                }
            }
        }
        if let Some(da) = m.children.get("destination-address").filter(|n| n.active) {
            for (k, c) in da.ordered_children() {
                if c.active {
                    destination_addresses.push(k.clone());
                }
            }
        }
        if let Some(ap) = m.children.get("application").filter(|n| n.active) {
            for (k, c) in ap.ordered_children() {
                if c.active {
                    applications.push(k.clone());
                }
            }
        }
        if let Some(fz) = m.children.get("from-zone").filter(|n| n.active).and_then(first_active_key) {
            policy_from_zone = fz.clone();
        }
        if let Some(tz) = m.children.get("to-zone").filter(|n| n.active).and_then(first_active_key) {
            policy_to_zone = tz.clone();
        }
    }

    let mut action = SecurityPolicyAction::Deny;
    let mut log_session_init = false;
    let mut log_session_close = false;
    let mut count = false;
    let mut tunnel_ipsec_vpn = None;
    let mut pair_policy = None;

    if let Some(then) = pnode.children.get("then").filter(|n| n.active) {
        if let Some(permit_node) = then.children.get("permit").filter(|n| n.active) {
            action = SecurityPolicyAction::Permit;
            if let Some(tunnel_node) = permit_node.children.get("tunnel").filter(|n| n.active) {
                if let Some(vpn_node) = tunnel_node.children.get("ipsec-vpn").filter(|n| n.active) {
                    if let Some(vpn_name) = first_active_key(vpn_node) {
                        tunnel_ipsec_vpn = Some(vpn_name.clone());
                        if let Some(vchild) = vpn_node.children.get(vpn_name).filter(|n| n.active) {
                            if let Some(pp) = vchild
                                .children
                                .get("pair-policy")
                                .filter(|n| n.active)
                                .and_then(first_active_key)
                            {
                                pair_policy = Some(pp.clone());
                            }
                        }
                    }
                }
                if pair_policy.is_none() {
                    if let Some(pp_node) = tunnel_node.children.get("pair-policy").filter(|n| n.active)
                    {
                        if let Some(pp_name) = first_active_key(pp_node) {
                            pair_policy = Some(pp_name.clone());
                            // Also handle reverse compound order `pair-policy <p> ipsec-vpn <vpn>`
                            if tunnel_ipsec_vpn.is_none() {
                                if let Some(pchild) = pp_node.children.get(pp_name).filter(|n| n.active)
                                {
                                    tunnel_ipsec_vpn = pchild
                                        .children
                                        .get("ipsec-vpn")
                                        .filter(|n| n.active)
                                        .and_then(first_active_key)
                                        .cloned();
                                }
                            }
                        }
                    }
                }
            }
        } else if then.children.get("reject").is_some_and(|n| n.active) {
            action = SecurityPolicyAction::Reject;
        } else if then.children.get("deny").is_some_and(|n| n.active) {
            action = SecurityPolicyAction::Deny;
        }
        if let Some(log) = then.children.get("log").filter(|n| n.active) {
            log_session_init = log.children.is_empty()
                || log.children.get("session-init").is_some_and(|n| n.active);
            log_session_close = log.children.get("session-close").is_some_and(|n| n.active);
        }
        count = then.children.get("count").is_some_and(|n| n.active);
    }

    SecurityPolicyRule {
        name: pname.to_string(),
        from_zone: policy_from_zone,
        to_zone: policy_to_zone,
        index,
        enabled: pnode.active,
        description,
        source_addresses,
        destination_addresses,
        applications,
        action,
        log_session_init,
        log_session_close,
        count,
        hit_count: 0,
        tunnel_ipsec_vpn,
        pair_policy,
    }
}

fn node_has_active_icmp6(node: &ConfigNode) -> bool {
    node.children.get("icmp6-type").is_some_and(|n| n.active)
        || node.children.get("icmp6-code").is_some_and(|n| n.active)
}

fn parse_app_icmp_type(node: &ConfigNode, is_v6: bool) -> Option<u8> {
    if let Some(s) = node
        .children
        .get("icmp6-type")
        .filter(|n| n.active)
        .and_then(first_active_key)
    {
        return parse_icmp_type_token(s, true);
    }
    node.children
        .get("icmp-type")
        .filter(|n| n.active)
        .and_then(first_active_key)
        .and_then(|s| parse_icmp_type_token(s, is_v6))
}

fn parse_app_icmp_code(node: &ConfigNode, is_v6: bool) -> Option<u8> {
    if let Some(s) = node
        .children
        .get("icmp6-code")
        .filter(|n| n.active)
        .and_then(first_active_key)
    {
        return parse_icmp_code_token(s, true);
    }
    node.children
        .get("icmp-code")
        .filter(|n| n.active)
        .and_then(first_active_key)
        .and_then(|s| parse_icmp_code_token(s, is_v6))
}

fn parse_security_zone_node(zname: &str, znode: &ConfigNode) -> SecurityZone {
    let description = znode
        .children
        .get("description")
        .filter(|n| n.active)
        .and_then(first_active_key)
        .cloned()
        .unwrap_or_default();
    let screen = znode
        .children
        .get("screen")
        .filter(|n| n.active)
        .and_then(first_active_key)
        .cloned();
    let tcp_rst = znode.children.get("tcp-rst").is_some_and(|n| n.active);
    let host_inbound = znode
        .children
        .get("host-inbound-traffic")
        .filter(|n| n.active)
        .map(parse_host_inbound_node)
        .unwrap_or_default();
    let mut interfaces = Vec::new();
    let mut interface_host_inbound = BTreeMap::new();
    if let Some(ifs) = znode.children.get("interfaces").filter(|n| n.active) {
        for (if_spec, inode) in ifs.ordered_children() {
            if !inode.active {
                continue;
            }
            interfaces.push(if_spec.clone());
            if let Some(hit) = inode
                .children
                .get("host-inbound-traffic")
                .filter(|n| n.active)
            {
                interface_host_inbound.insert(if_spec.clone(), parse_host_inbound_node(hit));
            }
        }
    }
    let address_book = znode
        .children
        .get("address-book")
        .filter(|n| n.active)
        .map(parse_address_book_node)
        .unwrap_or_default();
    SecurityZone {
        name: zname.to_string(),
        description,
        interfaces,
        host_inbound,
        interface_host_inbound,
        screen,
        tcp_rst,
        address_book,
    }
}

pub fn parse_security_state(active: &ConfigNode) -> SecurityState {
    let mut state = SecurityState::default();

    // 1. Parse `[edit applications]`
    if let Some(apps_root) = active.children.get("applications").filter(|n| n.active) {
        if let Some(apps) = apps_root.children.get("application").filter(|n| n.active) {
            for (aname, anode) in &apps.children {
                if !anode.active {
                    continue;
                }
                let has_icmp6 = node_has_active_icmp6(anode);
                let mut protocol = anode
                    .children
                    .get("protocol")
                    .filter(|n| n.active)
                    .and_then(first_active_key)
                    .cloned();
                let is_v6 = has_icmp6
                    || protocol.as_deref().is_some_and(|p| {
                        matches!(p.to_ascii_lowercase().as_str(), "icmp6" | "icmpv6" | "58")
                    });
                if protocol.is_none() && has_icmp6 {
                    protocol = Some("icmp6".to_string());
                }
                let destination_port = anode
                    .children
                    .get("destination-port")
                    .filter(|n| n.active)
                    .and_then(first_active_key)
                    .and_then(|s| parse_port_spec(s));
                let source_port = anode
                    .children
                    .get("source-port")
                    .filter(|n| n.active)
                    .and_then(first_active_key)
                    .and_then(|s| parse_port_spec(s));
                let icmp_type = parse_app_icmp_type(anode, is_v6);
                let icmp_code = parse_app_icmp_code(anode, is_v6);
                let mut terms = Vec::new();
                if let Some(troot) = anode.children.get("term").filter(|n| n.active) {
                    for (tname, tnode) in troot.ordered_children() {
                        if !tnode.active {
                            continue;
                        }
                        let t_has_icmp6 = node_has_active_icmp6(tnode);
                        let mut t_proto = tnode
                            .children
                            .get("protocol")
                            .filter(|n| n.active)
                            .and_then(first_active_key)
                            .cloned();
                        let t_v6 = t_has_icmp6
                            || t_proto.as_deref().is_some_and(|p| {
                                matches!(p.to_ascii_lowercase().as_str(), "icmp6" | "icmpv6" | "58")
                            });
                        if t_proto.is_none() && t_has_icmp6 {
                            t_proto = Some("icmp6".to_string());
                        }
                        terms.push(ApplicationTerm {
                            name: tname.clone(),
                            protocol: t_proto,
                            destination_port: tnode
                                .children
                                .get("destination-port")
                                .filter(|n| n.active)
                                .and_then(first_active_key)
                                .and_then(|s| parse_port_spec(s)),
                            source_port: tnode
                                .children
                                .get("source-port")
                                .filter(|n| n.active)
                                .and_then(first_active_key)
                                .and_then(|s| parse_port_spec(s)),
                            icmp_type: parse_app_icmp_type(tnode, t_v6),
                            icmp_code: parse_app_icmp_code(tnode, t_v6),
                        });
                    }
                }
                state.applications.insert(
                    aname.clone(),
                    ApplicationDef {
                        name: aname.clone(),
                        protocol,
                        destination_port,
                        source_port,
                        icmp_type,
                        icmp_code,
                        terms,
                    },
                );
            }
        }
        if let Some(sets) = apps_root.children.get("application-set").filter(|n| n.active) {
            for (sname, snode) in &sets.children {
                if !snode.active {
                    continue;
                }
                let mut members = Vec::new();
                if let Some(ap) = snode.children.get("application").filter(|n| n.active) {
                    for (k, c) in &ap.children {
                        if c.active {
                            members.push(k.clone());
                        }
                    }
                }
                if let Some(apset) = snode.children.get("application-set").filter(|n| n.active) {
                    for (k, c) in &apset.children {
                        if c.active {
                            members.push(k.clone());
                        }
                    }
                }
                state.application_sets.insert(sname.clone(), members);
            }
        }
    }

    let Some(sec) = active.children.get("security").filter(|n| n.active) else {
        return state;
    };

    // 2. Security zones + functional-zone management
    if let Some(sz_root) = sec
        .get_path(&["zones".into(), "security-zone".into()])
        .filter(|n| n.active)
    {
        for (zname, znode) in sz_root.ordered_children() {
            if !znode.active {
                continue;
            }
            state
                .zones
                .insert(zname.clone(), parse_security_zone_node(zname, znode));
        }
    }
    if let Some(mgmt_node) = sec
        .get_path(&[
            "zones".into(),
            "functional-zone".into(),
            "management".into(),
        ])
        .filter(|n| n.active)
    {
        state.management_zone = Some(parse_security_zone_node("management", mgmt_node));
    }

    // 2b. Security ALG disable toggles (`[edit security alg <alg> disable]`)
    if let Some(alg_root) = sec.children.get("alg").filter(|n| n.active) {
        if alg_root
            .children
            .get("all")
            .filter(|n| n.active)
            .is_some_and(|n| n.children.get("disable").is_some_and(|d| d.active))
        {
            for &alg in STANDARD_JUNOS_ALGS {
                state.disabled_algs.insert(alg.to_string());
            }
        }
        for (aname, anode) in &alg_root.children {
            if !anode.active || aname.eq_ignore_ascii_case("all") {
                continue;
            }
            if anode.children.get("disable").is_some_and(|d| d.active) {
                state.disabled_algs.insert(aname.to_ascii_lowercase());
            }
        }
    }

    // 3. Global & named address books
    if let Some(ab_root) = sec.children.get("address-book").filter(|n| n.active) {
        for (bname, bnode) in &ab_root.children {
            if !bnode.active {
                continue;
            }
            let parsed = parse_address_book_node(bnode);
            if bname == "global" {
                state.global_address_book = parsed;
            } else {
                state.named_address_books.insert(bname.clone(), parsed);
            }
        }
    }

    // 4. Security policies (strictly ordered via ordered_children!)
    if let Some(pol_root) = sec.children.get("policies").filter(|n| n.active) {
        if let Some(dp) = pol_root.children.get("default-policy").filter(|n| n.active) {
            state.has_security_policies = true;
            state.default_policy_permit = dp.children.get("permit-all").is_some_and(|n| n.active);
        }
        let mut seq_idx = 4usize;
        if let Some(fz_root) = pol_root.children.get("from-zone").filter(|n| n.active) {
            for (fz_name, fz_node) in fz_root.ordered_children() {
                if !fz_node.active {
                    continue;
                }
                if let Some(tz_root) = fz_node.children.get("to-zone").filter(|n| n.active) {
                    for (tz_name, tz_node) in tz_root.ordered_children() {
                        if !tz_node.active {
                            continue;
                        }
                        if let Some(p_root) = tz_node.children.get("policy").filter(|n| n.active) {
                            let mut ctx_seq = 1usize;
                            for (pname, pnode) in p_root.ordered_children() {
                                state.has_security_policies = true;
                                state.policies.push(parse_policy_rule(
                                    pname, pnode, fz_name, tz_name, ctx_seq,
                                ));
                                ctx_seq += 1;
                                seq_idx += 1;
                            }
                        }
                    }
                }
            }
        }
        let _ = seq_idx;
        if let Some(g_root) = pol_root.children.get("global").filter(|n| n.active) {
            if let Some(p_root) = g_root.children.get("policy").filter(|n| n.active) {
                for (idx, (pname, pnode)) in p_root.ordered_children().into_iter().enumerate() {
                    state.has_security_policies = true;
                    state.global_policies.push(parse_policy_rule(
                        pname,
                        pnode,
                        "any",
                        "any",
                        idx + 1,
                    ));
                }
            }
        }
    }

    // 5. Screen IDS options
    if let Some(scr) = sec
        .get_path(&["screen".into(), "ids-option".into()])
        .filter(|n| n.active)
    {
        for (sname, snode) in &scr.children {
            if !snode.active {
                continue;
            }
            let alarm_without_drop = snode
                .children
                .get("alarm-without-drop")
                .is_some_and(|n| n.active);
            let mut ip_spoofing = false;
            let mut icmp_ping_death = false;
            let mut icmp_large = false;
            let mut icmp_flood_threshold = None;
            let mut udp_flood_threshold = None;
            let mut tcp_syn_flood_threshold = None;
            let mut tcp_land = false;
            let mut options = Vec::new();
            for (k, c) in &snode.children {
                if !c.active || k == "alarm-without-drop" || k == "description" {
                    continue;
                }
                if c.children.is_empty() {
                    options.push(k.clone());
                } else {
                    for (sub_k, sub_c) in &c.children {
                        if !sub_c.active {
                            continue;
                        }
                        options.push(format!("{k} {sub_k}"));
                        match (k.as_str(), sub_k.as_str()) {
                            ("ip", "spoofing") => ip_spoofing = true,
                            ("icmp", "ping-death") => icmp_ping_death = true,
                            ("icmp", "large") => icmp_large = true,
                            ("icmp", "flood") => {
                                let thresh = sub_c
                                    .children
                                    .get("threshold")
                                    .filter(|n| n.active)
                                    .and_then(first_active_key)
                                    .and_then(|s| s.parse::<u32>().ok())
                                    .unwrap_or(1000);
                                icmp_flood_threshold = Some(thresh);
                            }
                            ("udp", "flood") => {
                                let thresh = sub_c
                                    .children
                                    .get("threshold")
                                    .filter(|n| n.active)
                                    .and_then(first_active_key)
                                    .and_then(|s| s.parse::<u32>().ok())
                                    .unwrap_or(1000);
                                udp_flood_threshold = Some(thresh);
                            }
                            ("tcp", "syn-flood") => {
                                let thresh = sub_c
                                    .children
                                    .get("attack-threshold")
                                    .or_else(|| sub_c.children.get("alarm-threshold"))
                                    .filter(|n| n.active)
                                    .and_then(first_active_key)
                                    .and_then(|s| s.parse::<u32>().ok())
                                    .unwrap_or(1000);
                                tcp_syn_flood_threshold = Some(thresh);
                            }
                            ("tcp", "land") => tcp_land = true,
                            _ => {}
                        }
                    }
                }
            }
            state.screens.insert(
                sname.clone(),
                SecurityScreenOption {
                    name: sname.clone(),
                    alarm_without_drop,
                    options,
                    ip_spoofing,
                    icmp_ping_death,
                    icmp_large,
                    icmp_flood_threshold,
                    udp_flood_threshold,
                    tcp_syn_flood_threshold,
                    tcp_land,
                },
            );
        }
    }

    // 6. IKE & IPsec
    if let Some(ike) = sec.children.get("ike").filter(|n| n.active) {
        if let Some(props) = ike.children.get("proposal").filter(|n| n.active) {
            for (pname, pnode) in &props.children {
                if !pnode.active {
                    continue;
                }
                state.ike_proposals.insert(
                    pname.clone(),
                    IkeProposal {
                        name: pname.clone(),
                        authentication_method: pnode
                            .children
                            .get("authentication-method")
                            .and_then(first_active_key)
                            .cloned()
                            .unwrap_or_else(|| "pre-shared-keys".into()),
                        dh_group: pnode
                            .children
                            .get("dh-group")
                            .and_then(first_active_key)
                            .cloned()
                            .unwrap_or_else(|| "group2".into()),
                        authentication_algorithm: pnode
                            .children
                            .get("authentication-algorithm")
                            .and_then(first_active_key)
                            .cloned()
                            .unwrap_or_else(|| "sha1".into()),
                        encryption_algorithm: pnode
                            .children
                            .get("encryption-algorithm")
                            .and_then(first_active_key)
                            .cloned()
                            .unwrap_or_else(|| "aes-128-cbc".into()),
                        lifetime_seconds: pnode
                            .children
                            .get("lifetime-seconds")
                            .and_then(first_active_key)
                            .and_then(|s| s.parse().ok())
                            .unwrap_or(28800),
                    },
                );
            }
        }
        if let Some(pols) = ike.children.get("policy").filter(|n| n.active) {
            for (pname, pnode) in &pols.children {
                if !pnode.active {
                    continue;
                }
                let mode = pnode
                    .children
                    .get("mode")
                    .and_then(first_active_key)
                    .cloned()
                    .unwrap_or_else(|| "main".into());
                let mut proposals = Vec::new();
                if let Some(pr) = pnode.children.get("proposals").filter(|n| n.active) {
                    for (k, c) in &pr.children {
                        if c.active {
                            proposals.push(k.clone());
                        }
                    }
                }
                let proposal_set = pnode
                    .children
                    .get("proposal-set")
                    .filter(|n| n.active)
                    .and_then(first_active_key)
                    .cloned();
                let pre_shared_key = pnode
                    .get_path(&["pre-shared-key".into(), "ascii-text".into()])
                    .and_then(first_active_key)
                    .cloned()
                    .or_else(|| {
                        pnode
                            .get_path(&["pre-shared-key".into(), "hexadecimal".into()])
                            .and_then(first_active_key)
                            .cloned()
                    });
                state.ike_policies.insert(
                    pname.clone(),
                    IkePolicy {
                        name: pname.clone(),
                        mode,
                        proposals,
                        proposal_set,
                        pre_shared_key,
                    },
                );
            }
        }
        if let Some(gws) = ike.children.get("gateway").filter(|n| n.active) {
            for (gname, gnode) in &gws.children {
                if !gnode.active {
                    continue;
                }
                let local_identity = parse_ike_identity_node(gnode.children.get("local-identity"));
                let remote_identity = parse_ike_identity_node(gnode.children.get("remote-identity"));
                let dead_peer_detection = gnode
                    .children
                    .get("dead-peer-detection")
                    .filter(|n| n.active)
                    .map(|dpd| {
                        let mode = ["optimized", "always-send", "probe-idle-tunnel"]
                            .into_iter()
                            .find(|m| dpd.children.get(*m).is_some_and(|n| n.active))
                            .map(str::to_string);
                        let interval = dpd
                            .children
                            .get("interval")
                            .filter(|n| n.active)
                            .and_then(first_active_key)
                            .and_then(|s| s.parse::<u32>().ok());
                        let threshold = dpd
                            .children
                            .get("threshold")
                            .filter(|n| n.active)
                            .and_then(first_active_key)
                            .and_then(|s| s.parse::<u32>().ok());
                        IkeDeadPeerDetection {
                            mode,
                            interval,
                            threshold,
                        }
                    });
                let no_nat_traversal = gnode
                    .children
                    .get("no-nat-traversal")
                    .is_some_and(|n| n.active);
                let nat_keepalive = gnode
                    .children
                    .get("nat-keepalive")
                    .filter(|n| n.active)
                    .and_then(first_active_key)
                    .and_then(|s| s.parse::<u32>().ok());
                state.ike_gateways.insert(
                    gname.clone(),
                    IkeGateway {
                        name: gname.clone(),
                        ike_policy: gnode
                            .children
                            .get("ike-policy")
                            .and_then(first_active_key)
                            .cloned()
                            .unwrap_or_default(),
                        address: gnode
                            .children
                            .get("address")
                            .and_then(first_active_key)
                            .and_then(|s| s.parse().ok()),
                        external_interface: gnode
                            .children
                            .get("external-interface")
                            .and_then(first_active_key)
                            .cloned(),
                        local_address: gnode
                            .children
                            .get("local-address")
                            .and_then(first_active_key)
                            .and_then(|s| s.parse().ok()),
                        version: gnode
                            .children
                            .get("version")
                            .and_then(first_active_key)
                            .cloned()
                            .unwrap_or_else(|| "v1-only".into()),
                        local_identity,
                        remote_identity,
                        dead_peer_detection,
                        no_nat_traversal,
                        nat_keepalive,
                        established: false,
                        sa_cleared: false,
                    },
                );
            }
        }
    }

    if let Some(ipsec) = sec.children.get("ipsec").filter(|n| n.active) {
        if let Some(props) = ipsec.children.get("proposal").filter(|n| n.active) {
            for (pname, pnode) in &props.children {
                if !pnode.active {
                    continue;
                }
                state.ipsec_proposals.insert(
                    pname.clone(),
                    IpsecProposal {
                        name: pname.clone(),
                        protocol: pnode
                            .children
                            .get("protocol")
                            .and_then(first_active_key)
                            .cloned()
                            .unwrap_or_else(|| "esp".into()),
                        authentication_algorithm: pnode
                            .children
                            .get("authentication-algorithm")
                            .and_then(first_active_key)
                            .cloned()
                            .unwrap_or_else(|| "hmac-sha1-96".into()),
                        encryption_algorithm: pnode
                            .children
                            .get("encryption-algorithm")
                            .and_then(first_active_key)
                            .cloned()
                            .unwrap_or_else(|| "aes-128-cbc".into()),
                        lifetime_seconds: pnode
                            .children
                            .get("lifetime-seconds")
                            .and_then(first_active_key)
                            .and_then(|s| s.parse().ok())
                            .unwrap_or(3600),
                    },
                );
            }
        }
        if let Some(pols) = ipsec.children.get("policy").filter(|n| n.active) {
            for (pname, pnode) in &pols.children {
                if !pnode.active {
                    continue;
                }
                let mut proposals = Vec::new();
                if let Some(pr) = pnode.children.get("proposals").filter(|n| n.active) {
                    for (k, c) in &pr.children {
                        if c.active {
                            proposals.push(k.clone());
                        }
                    }
                }
                let proposal_set = pnode
                    .children
                    .get("proposal-set")
                    .filter(|n| n.active)
                    .and_then(first_active_key)
                    .cloned();
                let pfs_keys = pnode
                    .get_path(&["perfect-forward-secrecy".into(), "keys".into()])
                    .and_then(first_active_key)
                    .cloned();
                state.ipsec_policies.insert(
                    pname.clone(),
                    IpsecPolicy {
                        name: pname.clone(),
                        proposals,
                        proposal_set,
                        pfs_keys,
                    },
                );
            }
        }
        if let Some(vpns) = ipsec.children.get("vpn").filter(|n| n.active) {
            for (vname, vnode) in &vpns.children {
                if !vnode.active {
                    continue;
                }
                let bind_interface = vnode
                    .children
                    .get("bind-interface")
                    .and_then(first_active_key)
                    .cloned();
                let ike_gateway = vnode
                    .get_path(&["ike".into(), "gateway".into()])
                    .and_then(first_active_key)
                    .cloned();
                let ipsec_policy = vnode
                    .get_path(&["ike".into(), "ipsec-policy".into()])
                    .and_then(first_active_key)
                    .cloned();
                let establish_tunnels = vnode
                    .children
                    .get("establish-tunnels")
                    .filter(|n| n.active)
                    .and_then(first_active_key)
                    .cloned();
                let proxy_identity = vnode
                    .get_path(&["ike".into(), "proxy-identity".into()])
                    .filter(|n| n.active)
                    .map(|pi| IpsecProxyIdentity {
                        local: pi
                            .children
                            .get("local")
                            .filter(|n| n.active)
                            .and_then(first_active_key)
                            .and_then(|s| parse_ipv4_cidr_or_host(s)),
                        remote: pi
                            .children
                            .get("remote")
                            .filter(|n| n.active)
                            .and_then(first_active_key)
                            .and_then(|s| parse_ipv4_cidr_or_host(s)),
                        service: pi
                            .children
                            .get("service")
                            .filter(|n| n.active)
                            .and_then(first_active_key)
                            .cloned(),
                    });
                let mut traffic_selectors = Vec::new();
                if let Some(ts_root) = vnode.children.get("traffic-selector").filter(|n| n.active) {
                    for (ts_name, ts_node) in ts_root.ordered_children() {
                        if !ts_node.active {
                            continue;
                        }
                        traffic_selectors.push(IpsecTrafficSelector {
                            name: ts_name.clone(),
                            local_ip: ts_node
                                .children
                                .get("local-ip")
                                .filter(|n| n.active)
                                .and_then(first_active_key)
                                .and_then(|s| parse_ipv4_cidr_or_host(s)),
                            remote_ip: ts_node
                                .children
                                .get("remote-ip")
                                .filter(|n| n.active)
                                .and_then(first_active_key)
                                .and_then(|s| parse_ipv4_cidr_or_host(s)),
                        });
                    }
                }
                state.ipsec_vpns.insert(
                    vname.clone(),
                    IpsecVpn {
                        name: vname.clone(),
                        bind_interface,
                        ike_gateway,
                        ipsec_policy,
                        establish_tunnels,
                        proxy_identity,
                        traffic_selectors,
                        established: false,
                        sa_cleared: false,
                        traffic_triggered: false,
                        negotiated_encryption: None,
                        negotiated_authentication: None,
                    },
                );
            }
        }
    }

    if let Some(alarms) = sec.children.get("alarms").filter(|n| n.active) {
        state.alarms_enabled = !alarms.children.is_empty() || alarms.active;
    }

    if let Some(pa_ifs) = sec
        .get_path(&["nat".into(), "proxy-arp".into(), "interface".into()])
        .filter(|n| n.active)
    {
        for (if_name, inode) in &pa_ifs.children {
            if !inode.active {
                continue;
            }
            if let Some(addrs) = inode.children.get("address").filter(|n| n.active) {
                for (addr_s, anode) in &addrs.children {
                    if !anode.active {
                        continue;
                    }
                    let Some(cidr) = parse_ipv4_cidr_or_host(addr_s) else {
                        continue;
                    };
                    let end_address = anode
                        .children
                        .get("to")
                        .filter(|n| n.active)
                        .and_then(first_active_key)
                        .and_then(|s| parse_ipv4_cidr_or_host(s))
                        .map(|c| c.addr);
                    state.proxy_arp_entries.push(ProxyArpEntry {
                        interface: if_name.clone(),
                        address: cidr.addr,
                        end_address,
                        prefix_len: cidr.prefix_len,
                    });
                    let range_entry = state
                        .proxy_arp_ranges
                        .entry(normalize_zone_if_name(if_name))
                        .or_default();
                    if let Some(end_ip) = end_address {
                        let lo = u32::from(cidr.addr).min(u32::from(end_ip));
                        let hi = u32::from(cidr.addr).max(u32::from(end_ip));
                        if hi - lo <= 1024 {
                            for v in lo..=hi {
                                range_entry.push(Ipv4Cidr {
                                    addr: Ipv4Addr::from(v),
                                    prefix_len: 32,
                                });
                            }
                        } else {
                            range_entry.push(cidr);
                        }
                    } else {
                        range_entry.push(cidr);
                    }
                }
            }
        }
    }

    state
}

fn parse_ike_identity_node(node: Option<&ConfigNode>) -> Option<String> {
    let n = node.filter(|n| n.active)?;
    for (k, c) in n.ordered_children() {
        if !c.active {
            continue;
        }
        if let Some(val) = first_active_key(c) {
            return Some(format!("{k}:{val}"));
        }
        return Some(k.clone());
    }
    None
}

fn parse_ipv4_cidr_or_host(s: &str) -> Option<Ipv4Cidr> {
    s.parse::<Ipv4Cidr>().ok().or_else(|| {
        s.parse::<Ipv4Addr>()
            .ok()
            .map(|ip| Ipv4Cidr { addr: ip, prefix_len: 32 })
    })
}

fn parse_ipv4_cidr_list(node: &ConfigNode) -> Vec<Ipv4Cidr> {
    node.ordered_children()
        .into_iter()
        .filter(|(_, c)| c.active)
        .filter_map(|(k, _)| parse_ipv4_cidr_or_host(k))
        .collect()
}

fn parse_nat_direction(
    rset: &ConfigNode,
    dir: &str,
) -> (Option<String>, Vec<String>, NatMatchScope, Option<String>) {
    let Some(dir_node) = rset.children.get(dir).filter(|n| n.active) else {
        return (None, Vec::new(), NatMatchScope::Any, None);
    };
    let active_list = |sub: &str| -> Vec<String> {
        dir_node
            .children
            .get(sub)
            .filter(|n| n.active)
            .map(|n| {
                n.ordered_children()
                    .into_iter()
                    .filter(|(_, c)| c.active)
                    .map(|(k, _)| k.clone())
                    .collect()
            })
            .unwrap_or_default()
    };
    let if_list = active_list("interface");
    if !if_list.is_empty() {
        let first = if_list.first().cloned();
        return (first, if_list, NatMatchScope::Interface, None);
    }
    let zone_list = active_list("zone");
    if !zone_list.is_empty() {
        let first = zone_list.first().cloned();
        return (first, zone_list, NatMatchScope::Zone, None);
    }
    let ri_list = active_list("routing-instance");
    if !ri_list.is_empty() {
        let first = ri_list.first().cloned();
        return (None, ri_list, NatMatchScope::RoutingInstance, first);
    }
    (None, Vec::new(), NatMatchScope::Any, None)
}

pub fn parse_nat_rules_and_pools(active: &ConfigNode) -> (Vec<NatRule>, Vec<NatPool>) {
    let mut rules = Vec::new();
    let mut nat_pools = Vec::new();
    let Some(nat) = active
        .get_path(&["security".into(), "nat".into()])
        .filter(|n| n.active)
    else {
        return (rules, nat_pools);
    };

    // 1. Source NAT pools & rule-sets
    let mut src_pools: BTreeMap<String, NatPool> = BTreeMap::new();
    if let Some(src) = nat.children.get("source").filter(|n| n.active) {
        if let Some(pn) = src.children.get("pool").filter(|n| n.active) {
            for (pname, pnode) in pn.ordered_children() {
                if !pnode.active {
                    continue;
                }
                if let Some(addr_node) = pnode.children.get("address").filter(|n| n.active) {
                    if let Some(addr_str) = first_active_key(addr_node) {
                        if let Some(c) = parse_ipv4_cidr_or_host(addr_str) {
                            let end_address = addr_node
                                .children
                                .get(addr_str)
                                .and_then(|n| n.children.get("to"))
                                .or_else(|| addr_node.children.get("to"))
                                .filter(|n| n.active)
                                .and_then(first_active_key)
                                .and_then(|s| parse_ipv4_cidr_or_host(s))
                                .map(|ec| ec.addr);
                            let port_no_translation = pnode
                                .get_path(&["port".into(), "no-translation".into()])
                                .is_some_and(|n| n.active);
                            let pool = NatPool {
                                name: pname.clone(),
                                kind: NatKind::SourcePat,
                                address: c,
                                end_address,
                                port: None,
                                port_no_translation,
                            };
                            src_pools.insert(pname.clone(), pool.clone());
                            nat_pools.push(pool);
                        }
                    }
                }
            }
        }
        if let Some(rs) = src.children.get("rule-set").filter(|n| n.active) {
            for (rs_name, rset) in rs.ordered_children() {
                if !rset.active {
                    continue;
                }
                let (from_zone, from_zones, from_scope, from_ri) = parse_nat_direction(rset, "from");
                let (to_zone, to_zones, to_scope, to_ri) = parse_nat_direction(rset, "to");
                if let Some(rn) = rset.children.get("rule").filter(|n| n.active) {
                    for (rname, rnode) in rn.ordered_children() {
                        if !rnode.active {
                            continue;
                        }
                        let mut src_list = rnode
                            .get_path(&["match".into(), "source-address".into()])
                            .filter(|n| n.active)
                            .map(parse_ipv4_cidr_list)
                            .unwrap_or_default();
                        let src_match = if src_list.is_empty() {
                            Ipv4Cidr {
                                addr: Ipv4Addr::UNSPECIFIED,
                                prefix_len: 0,
                            }
                        } else {
                            src_list.remove(0)
                        };
                        let mut dst_list = rnode
                            .get_path(&["match".into(), "destination-address".into()])
                            .filter(|n| n.active)
                            .map(parse_ipv4_cidr_list)
                            .unwrap_or_default();
                        let dst_match = if dst_list.is_empty() {
                            None
                        } else {
                            Some(dst_list.remove(0))
                        };
                        let off_node = rnode
                            .get_path(&["then".into(), "source-nat".into(), "off".into()])
                            .is_some_and(|n| n.active);
                        let iface_node = rnode
                            .get_path(&["then".into(), "source-nat".into(), "interface".into()])
                            .filter(|n| n.active);
                        let pool_name = rnode
                            .get_path(&["then".into(), "source-nat".into(), "pool".into()])
                            .filter(|n| n.active)
                            .and_then(first_active_key)
                            .cloned();
                        let matched_pool = pool_name.as_deref().and_then(|pn| src_pools.get(pn));
                        let pool_or_addr_ip = matched_pool
                            .map(|p| p.address.addr)
                            .or_else(|| {
                                pool_name
                                    .as_deref()
                                    .and_then(|pn| pn.parse::<Ipv4Addr>().ok())
                            })
                            .or_else(|| {
                                rnode
                                    .get_path(&["then".into(), "source-nat".into(), "address".into()])
                                    .filter(|n| n.active)
                                    .and_then(first_active_key)
                                    .and_then(|s| s.parse::<Ipv4Addr>().ok())
                            });
                        if off_node {
                            rules.push(NatRule {
                                name: rname.clone(),
                                kind: NatKind::SourceOff,
                                src_match,
                                translated_ip: Ipv4Addr::UNSPECIFIED,
                                dst_match,
                                from_zone: from_zone.clone(),
                                to_zone: to_zone.clone(),
                                from_zones: from_zones.clone(),
                                to_zones: to_zones.clone(),
                                from_scope,
                                to_scope,
                                from_routing_instance: from_ri.clone(),
                                to_routing_instance: to_ri.clone(),
                                translated_prefix_len: None,
                                pool_end_ip: None,
                                port_no_translation: false,
                                dst_port: None,
                                translated_port: None,
                                pool_name: None,
                                rule_set: Some(rs_name.clone()),
                                hit_count: 0,
                                extra_src_matches: src_list,
                                extra_dst_matches: dst_list,
                            });
                        } else if let Some(tip) = pool_or_addr_ip {
                            rules.push(NatRule {
                                name: rname.clone(),
                                kind: NatKind::SourcePat,
                                src_match,
                                translated_ip: tip,
                                dst_match,
                                from_zone: from_zone.clone(),
                                to_zone: to_zone.clone(),
                                from_zones: from_zones.clone(),
                                to_zones: to_zones.clone(),
                                from_scope,
                                to_scope,
                                from_routing_instance: from_ri.clone(),
                                to_routing_instance: to_ri.clone(),
                                translated_prefix_len: matched_pool.map(|p| p.address.prefix_len),
                                pool_end_ip: matched_pool.and_then(|p| p.end_address),
                                port_no_translation: matched_pool
                                    .is_some_and(|p| p.port_no_translation),
                                dst_port: None,
                                translated_port: None,
                                pool_name,
                                rule_set: Some(rs_name.clone()),
                                hit_count: 0,
                                extra_src_matches: src_list,
                                extra_dst_matches: dst_list,
                            });
                        } else if let Some(inode) = iface_node {
                            let override_ip = first_active_key(inode)
                                .and_then(|s| s.parse::<Ipv4Addr>().ok())
                                .unwrap_or(Ipv4Addr::UNSPECIFIED);
                            rules.push(NatRule {
                                name: rname.clone(),
                                kind: NatKind::InterfacePat,
                                src_match,
                                translated_ip: override_ip,
                                dst_match,
                                from_zone: from_zone.clone(),
                                to_zone: to_zone.clone(),
                                from_zones: from_zones.clone(),
                                to_zones: to_zones.clone(),
                                from_scope,
                                to_scope,
                                from_routing_instance: from_ri.clone(),
                                to_routing_instance: to_ri.clone(),
                                translated_prefix_len: None,
                                pool_end_ip: None,
                                port_no_translation: false,
                                dst_port: None,
                                translated_port: None,
                                pool_name: None,
                                rule_set: Some(rs_name.clone()),
                                hit_count: 0,
                                extra_src_matches: src_list,
                                extra_dst_matches: dst_list,
                            });
                        }
                    }
                }
            }
        }
    }

    // 2. Destination NAT pools & rule-sets
    let mut dst_pools: BTreeMap<String, (Ipv4Cidr, Option<Ipv4Addr>, Option<u16>)> = BTreeMap::new();
    if let Some(dst) = nat.children.get("destination").filter(|n| n.active) {
        if let Some(pn) = dst.children.get("pool").filter(|n| n.active) {
            for (pname, pnode) in pn.ordered_children() {
                if !pnode.active {
                    continue;
                }
                if let Some(addr_node) = pnode.children.get("address").filter(|n| n.active) {
                    if let Some(addr_str) = first_active_key(addr_node) {
                        let cidr = parse_ipv4_cidr_or_host(addr_str);
                        let end_address = addr_node
                            .children
                            .get(addr_str)
                            .and_then(|n| n.children.get("to"))
                            .or_else(|| addr_node.children.get("to"))
                            .filter(|n| n.active)
                            .and_then(first_active_key)
                            .and_then(|s| parse_ipv4_cidr_or_host(s))
                            .map(|ec| ec.addr);
                        // Support both `address <ip> port <p>` (nested under <ip> or sibling `port <p>`)
                        let port = addr_node
                            .children
                            .get(addr_str)
                            .and_then(|n| n.children.get("port"))
                            .or_else(|| addr_node.children.get("port"))
                            .or_else(|| pnode.children.get("port"))
                            .filter(|n| n.active)
                            .and_then(first_active_key)
                            .and_then(|s| parse_single_port(&s.to_ascii_lowercase()));
                        if let Some(c) = cidr {
                            dst_pools.insert(pname.clone(), (c, end_address, port));
                            nat_pools.push(NatPool {
                                name: pname.clone(),
                                kind: NatKind::Destination,
                                address: c,
                                end_address,
                                port,
                                port_no_translation: false,
                            });
                        }
                    }
                }
            }
        }
        if let Some(rs) = dst.children.get("rule-set").filter(|n| n.active) {
            for (rs_name, rset) in rs.ordered_children() {
                if !rset.active {
                    continue;
                }
                let (from_zone, from_zones, from_scope, from_ri) = parse_nat_direction(rset, "from");
                if let Some(rn) = rset.children.get("rule").filter(|n| n.active) {
                    for (rname, rnode) in rn.ordered_children() {
                        if !rnode.active {
                            continue;
                        }
                        let mut dst_list = rnode
                            .get_path(&["match".into(), "destination-address".into()])
                            .filter(|n| n.active)
                            .map(parse_ipv4_cidr_list)
                            .unwrap_or_default();
                        let dst_match = if dst_list.is_empty() {
                            None
                        } else {
                            Some(dst_list.remove(0))
                        };
                        let dst_port = rnode
                            .get_path(&["match".into(), "destination-port".into()])
                            .filter(|n| n.active)
                            .and_then(first_active_key)
                            .and_then(|s| parse_single_port(&s.to_ascii_lowercase()));
                        let mut src_list = rnode
                            .get_path(&["match".into(), "source-address".into()])
                            .filter(|n| n.active)
                            .map(parse_ipv4_cidr_list)
                            .unwrap_or_default();
                        let src_match = if src_list.is_empty() {
                            Ipv4Cidr {
                                addr: Ipv4Addr::UNSPECIFIED,
                                prefix_len: 0,
                            }
                        } else {
                            src_list.remove(0)
                        };
                        if rnode
                            .get_path(&["then".into(), "destination-nat".into(), "off".into()])
                            .is_some_and(|n| n.active)
                        {
                            rules.push(NatRule {
                                name: rname.clone(),
                                kind: NatKind::DestinationOff,
                                src_match,
                                translated_ip: Ipv4Addr::UNSPECIFIED,
                                dst_match,
                                from_zone: from_zone.clone(),
                                to_zone: None,
                                from_zones: from_zones.clone(),
                                to_zones: Vec::new(),
                                from_scope,
                                to_scope: NatMatchScope::Any,
                                from_routing_instance: from_ri.clone(),
                                to_routing_instance: None,
                                translated_prefix_len: None,
                                pool_end_ip: None,
                                port_no_translation: false,
                                dst_port,
                                translated_port: None,
                                pool_name: None,
                                rule_set: Some(rs_name.clone()),
                                hit_count: 0,
                                extra_src_matches: src_list,
                                extra_dst_matches: dst_list,
                            });
                        } else if let Some(pname) = rnode
                            .get_path(&["then".into(), "destination-nat".into(), "pool".into()])
                            .filter(|n| n.active)
                            .and_then(first_active_key)
                        {
                            if let Some(&(tcidr, end_ip, tport)) = dst_pools.get(pname) {
                                rules.push(NatRule {
                                    name: rname.clone(),
                                    kind: NatKind::Destination,
                                    src_match,
                                    translated_ip: tcidr.addr,
                                    dst_match,
                                    from_zone: from_zone.clone(),
                                    to_zone: None,
                                    from_zones: from_zones.clone(),
                                    to_zones: Vec::new(),
                                    from_scope,
                                    to_scope: NatMatchScope::Any,
                                    from_routing_instance: from_ri.clone(),
                                    to_routing_instance: None,
                                    translated_prefix_len: Some(tcidr.prefix_len),
                                    pool_end_ip: end_ip,
                                    port_no_translation: false,
                                    dst_port,
                                    translated_port: tport,
                                    pool_name: Some(pname.clone()),
                                    rule_set: Some(rs_name.clone()),
                                    hit_count: 0,
                                    extra_src_matches: src_list,
                                    extra_dst_matches: dst_list,
                                });
                            }
                        }
                    }
                }
            }
        }
    }

    // 3. Static 1:1 NAT (preserving full prefix length for subnet-to-subnet offset translation!)
    if let Some(st) = nat.children.get("static").filter(|n| n.active) {
        if let Some(rs) = st.children.get("rule-set").filter(|n| n.active) {
            for (rs_name, rset) in rs.ordered_children() {
                if !rset.active {
                    continue;
                }
                let (from_zone, from_zones, from_scope, from_ri) = parse_nat_direction(rset, "from");
                if let Some(rn) = rset.children.get("rule").filter(|n| n.active) {
                    for (rname, rnode) in rn.ordered_children() {
                        if !rnode.active {
                            continue;
                        }
                        let pub_cidr = rnode
                            .get_path(&["match".into(), "destination-address".into()])
                            .filter(|n| n.active)
                            .and_then(first_active_key)
                            .and_then(|s| parse_ipv4_cidr_or_host(s));
                        let priv_cidr = rnode
                            .get_path(&["then".into(), "static-nat".into(), "prefix".into()])
                            .filter(|n| n.active)
                            .and_then(first_active_key)
                            .and_then(|s| parse_ipv4_cidr_or_host(s));
                        if let (Some(ext_cidr), Some(int_cidr)) = (pub_cidr, priv_cidr) {
                            rules.push(NatRule {
                                name: rname.clone(),
                                kind: NatKind::StaticOneToOne,
                                src_match: int_cidr,
                                translated_ip: ext_cidr.addr,
                                dst_match: Some(ext_cidr),
                                from_zone: from_zone.clone(),
                                to_zone: None,
                                from_zones: from_zones.clone(),
                                to_zones: Vec::new(),
                                from_scope,
                                to_scope: NatMatchScope::Any,
                                from_routing_instance: from_ri.clone(),
                                to_routing_instance: None,
                                translated_prefix_len: Some(ext_cidr.prefix_len),
                                pool_end_ip: None,
                                port_no_translation: false,
                                dst_port: None,
                                translated_port: None,
                                pool_name: None,
                                rule_set: Some(rs_name.clone()),
                                hit_count: 0,
                                extra_src_matches: Vec::new(),
                                extra_dst_matches: Vec::new(),
                            });
                        }
                    }
                }
            }
        }
    }

    (rules, nat_pools)
}

fn gw_ext_interface_up_and_ips(
    dev_ifs: &BTreeMap<String, crate::model::Interface>,
    gw: &IkeGateway,
) -> (bool, Vec<Ipv4Addr>) {
    if let Some(ext) = &gw.external_interface {
        let norm = normalize_zone_if_name(ext);
        let Some(iface) = dev_ifs.get(ext).or_else(|| dev_ifs.get(&norm)) else {
            return (false, Vec::new());
        };
        if !iface.is_up() {
            return (false, Vec::new());
        }
        let mut ips: Vec<Ipv4Addr> = iface.ipv4.iter().map(|c| c.addr).collect();
        if let Some(la) = gw.local_address {
            if !ips.contains(&la) {
                ips.push(la);
            }
        }
        (true, ips)
    } else {
        let ips: Vec<Ipv4Addr> = dev_ifs
            .values()
            .filter(|i| i.is_up())
            .flat_map(|i| i.ipv4.iter().map(|c| c.addr))
            .collect();
        (!ips.is_empty(), ips)
    }
}

fn expand_ike_proposal_set(set_name: &str) -> Vec<IkeProposal> {
    match set_name.to_ascii_lowercase().as_str() {
        "basic" => vec![
            IkeProposal {
                name: "psk-sha1-des".into(),
                authentication_method: "pre-shared-keys".into(),
                dh_group: "group2".into(),
                authentication_algorithm: "sha1".into(),
                encryption_algorithm: "des-cbc".into(),
                lifetime_seconds: 28800,
            },
            IkeProposal {
                name: "psk-sha1-3des".into(),
                authentication_method: "pre-shared-keys".into(),
                dh_group: "group2".into(),
                authentication_algorithm: "sha1".into(),
                encryption_algorithm: "3des-cbc".into(),
                lifetime_seconds: 28800,
            },
        ],
        "standard" => vec![
            IkeProposal {
                name: "psk-sha256-aes256".into(),
                authentication_method: "pre-shared-keys".into(),
                dh_group: "group14".into(),
                authentication_algorithm: "sha-256".into(),
                encryption_algorithm: "aes-256-cbc".into(),
                lifetime_seconds: 28800,
            },
            IkeProposal {
                name: "psk-sha1-aes128".into(),
                authentication_method: "pre-shared-keys".into(),
                dh_group: "group2".into(),
                authentication_algorithm: "sha1".into(),
                encryption_algorithm: "aes-128-cbc".into(),
                lifetime_seconds: 28800,
            },
        ],
        "compatible" => vec![
            IkeProposal {
                name: "psk-sha256-aes256".into(),
                authentication_method: "pre-shared-keys".into(),
                dh_group: "group14".into(),
                authentication_algorithm: "sha-256".into(),
                encryption_algorithm: "aes-256-cbc".into(),
                lifetime_seconds: 28800,
            },
            IkeProposal {
                name: "psk-sha1-aes128".into(),
                authentication_method: "pre-shared-keys".into(),
                dh_group: "group2".into(),
                authentication_algorithm: "sha1".into(),
                encryption_algorithm: "aes-128-cbc".into(),
                lifetime_seconds: 28800,
            },
            IkeProposal {
                name: "psk-sha1-3des".into(),
                authentication_method: "pre-shared-keys".into(),
                dh_group: "group2".into(),
                authentication_algorithm: "sha1".into(),
                encryption_algorithm: "3des-cbc".into(),
                lifetime_seconds: 28800,
            },
            IkeProposal {
                name: "psk-sha1-des".into(),
                authentication_method: "pre-shared-keys".into(),
                dh_group: "group2".into(),
                authentication_algorithm: "sha1".into(),
                encryption_algorithm: "des-cbc".into(),
                lifetime_seconds: 28800,
            },
        ],
        _ => Vec::new(),
    }
}

fn expand_ipsec_proposal_set(set_name: &str) -> Vec<IpsecProposal> {
    match set_name.to_ascii_lowercase().as_str() {
        "basic" => vec![
            IpsecProposal {
                name: "basic-esp-3des-sha".into(),
                protocol: "esp".into(),
                authentication_algorithm: "hmac-sha1-96".into(),
                encryption_algorithm: "3des-cbc".into(),
                lifetime_seconds: 3600,
            },
            IpsecProposal {
                name: "basic-esp-des-sha".into(),
                protocol: "esp".into(),
                authentication_algorithm: "hmac-sha1-96".into(),
                encryption_algorithm: "des-cbc".into(),
                lifetime_seconds: 3600,
            },
        ],
        "standard" => vec![
            IpsecProposal {
                name: "std-esp-aes256-sha256".into(),
                protocol: "esp".into(),
                authentication_algorithm: "hmac-sha-256-128".into(),
                encryption_algorithm: "aes-256-cbc".into(),
                lifetime_seconds: 3600,
            },
            IpsecProposal {
                name: "std-esp-aes128-sha".into(),
                protocol: "esp".into(),
                authentication_algorithm: "hmac-sha1-96".into(),
                encryption_algorithm: "aes-128-cbc".into(),
                lifetime_seconds: 3600,
            },
        ],
        "compatible" => vec![
            IpsecProposal {
                name: "compat-esp-aes256-sha256".into(),
                protocol: "esp".into(),
                authentication_algorithm: "hmac-sha-256-128".into(),
                encryption_algorithm: "aes-256-cbc".into(),
                lifetime_seconds: 3600,
            },
            IpsecProposal {
                name: "compat-esp-aes128-sha".into(),
                protocol: "esp".into(),
                authentication_algorithm: "hmac-sha1-96".into(),
                encryption_algorithm: "aes-128-cbc".into(),
                lifetime_seconds: 3600,
            },
            IpsecProposal {
                name: "compat-esp-3des-sha".into(),
                protocol: "esp".into(),
                authentication_algorithm: "hmac-sha1-96".into(),
                encryption_algorithm: "3des-cbc".into(),
                lifetime_seconds: 3600,
            },
            IpsecProposal {
                name: "compat-esp-des-sha".into(),
                protocol: "esp".into(),
                authentication_algorithm: "hmac-sha1-96".into(),
                encryption_algorithm: "des-cbc".into(),
                lifetime_seconds: 3600,
            },
        ],
        _ => Vec::new(),
    }
}

fn effective_ike_proposals(sec: &SecurityState, pol: &IkePolicy) -> Vec<IkeProposal> {
    if !pol.proposals.is_empty() {
        pol.proposals
            .iter()
            .filter_map(|n| sec.ike_proposals.get(n).cloned())
            .collect()
    } else if let Some(set_name) = &pol.proposal_set {
        expand_ike_proposal_set(set_name)
    } else {
        Vec::new()
    }
}

fn effective_ipsec_proposals(sec: &SecurityState, pol: &IpsecPolicy) -> Vec<IpsecProposal> {
    if !pol.proposals.is_empty() {
        pol.proposals
            .iter()
            .filter_map(|n| sec.ipsec_proposals.get(n).cloned())
            .collect()
    } else if let Some(set_name) = &pol.proposal_set {
        expand_ipsec_proposal_set(set_name)
    } else {
        Vec::new()
    }
}

fn ike_proposals_compatible(
    my_sec: &SecurityState,
    my_pol: &IkePolicy,
    peer_sec: &SecurityState,
    peer_pol: &IkePolicy,
) -> bool {
    let my_has_any_spec = !my_pol.proposals.is_empty() || my_pol.proposal_set.is_some();
    let peer_has_any_spec = !peer_pol.proposals.is_empty() || peer_pol.proposal_set.is_some();
    if !my_has_any_spec && !peer_has_any_spec {
        return true;
    }
    let my_props = effective_ike_proposals(my_sec, my_pol);
    let peer_props = effective_ike_proposals(peer_sec, peer_pol);
    if my_props.is_empty() || peer_props.is_empty() {
        return false;
    }
    my_props.iter().any(|mp| {
        peer_props.iter().any(|pp| {
            mp.authentication_method
                .eq_ignore_ascii_case(&pp.authentication_method)
                && mp.dh_group.eq_ignore_ascii_case(&pp.dh_group)
                && mp
                    .authentication_algorithm
                    .eq_ignore_ascii_case(&pp.authentication_algorithm)
                && mp
                    .encryption_algorithm
                    .eq_ignore_ascii_case(&pp.encryption_algorithm)
        })
    })
}

/// Negotiates the first mutually compatible IPsec proposal `(encryption, authentication)`
/// between `my_pol` and `peer_pol` (honoring PFS, explicit `proposals`, and `proposal-set`).
/// Returns `Some((enc, auth))` if compatible, `None` otherwise.
fn negotiate_ipsec_policy(
    my_sec: &SecurityState,
    my_pol: &IpsecPolicy,
    peer_sec: &SecurityState,
    peer_pol: &IpsecPolicy,
) -> Option<(String, String)> {
    let pfs_match = match (&my_pol.pfs_keys, &peer_pol.pfs_keys) {
        (None, None) => true,
        (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
        _ => false,
    };
    if !pfs_match {
        return None;
    }
    let my_has_any_spec = !my_pol.proposals.is_empty() || my_pol.proposal_set.is_some();
    let peer_has_any_spec = !peer_pol.proposals.is_empty() || peer_pol.proposal_set.is_some();
    if !my_has_any_spec && !peer_has_any_spec {
        return Some(("aes-128-cbc".into(), "hmac-sha1-96".into()));
    }
    let my_props = effective_ipsec_proposals(my_sec, my_pol);
    let peer_props = effective_ipsec_proposals(peer_sec, peer_pol);
    if my_props.is_empty() || peer_props.is_empty() {
        return None;
    }
    for mp in &my_props {
        if peer_props.iter().any(|pp| {
            mp.protocol.eq_ignore_ascii_case(&pp.protocol)
                && mp
                    .authentication_algorithm
                    .eq_ignore_ascii_case(&pp.authentication_algorithm)
                && mp
                    .encryption_algorithm
                    .eq_ignore_ascii_case(&pp.encryption_algorithm)
        }) {
            let enc = if mp.encryption_algorithm.is_empty() {
                "aes-128-cbc".to_string()
            } else {
                mp.encryption_algorithm.clone()
            };
            let auth = if mp.authentication_algorithm.is_empty() {
                "hmac-sha1-96".to_string()
            } else {
                mp.authentication_algorithm.clone()
            };
            return Some((enc, auth));
        }
    }
    None
}

fn ike_identities_compatible(my_gw: &IkeGateway, peer_gw: &IkeGateway) -> bool {
    if let (Some(req_remote), Some(peer_local)) = (&my_gw.remote_identity, &peer_gw.local_identity)
    {
        if !req_remote.eq_ignore_ascii_case(peer_local) {
            return false;
        }
    }
    if let (Some(req_remote), Some(my_local)) = (&peer_gw.remote_identity, &my_gw.local_identity) {
        if !req_remote.eq_ignore_ascii_case(my_local) {
            return false;
        }
    }
    true
}

fn ipsec_selectors_compatible(my_vpn: &IpsecVpn, peer_vpn: &IpsecVpn) -> bool {
    if !my_vpn.traffic_selectors.is_empty() || !peer_vpn.traffic_selectors.is_empty() {
        if my_vpn.traffic_selectors.is_empty() || peer_vpn.traffic_selectors.is_empty() {
            return false;
        }
        // At least one local traffic-selector must mirror a peer traffic-selector (local <-> remote)
        let matched = my_vpn.traffic_selectors.iter().any(|mts| {
            peer_vpn.traffic_selectors.iter().any(|pts| {
                mts.local_ip.map(Ipv4Cidr::network_cidr)
                    == pts.remote_ip.map(Ipv4Cidr::network_cidr)
                    && mts.remote_ip.map(Ipv4Cidr::network_cidr)
                        == pts.local_ip.map(Ipv4Cidr::network_cidr)
            })
        });
        if !matched {
            return false;
        }
    }
    if let (Some(mpi), Some(ppi)) = (&my_vpn.proxy_identity, &peer_vpn.proxy_identity) {
        let local_ok = mpi.local.map(Ipv4Cidr::network_cidr)
            == ppi.remote.map(Ipv4Cidr::network_cidr);
        let remote_ok = mpi.remote.map(Ipv4Cidr::network_cidr)
            == ppi.local.map(Ipv4Cidr::network_cidr);
        let svc_ok = match (&mpi.service, &ppi.service) {
            (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
            _ => true,
        };
        if !local_ok || !remote_ok || !svc_ok {
            return false;
        }
    }
    true
}

/// Resolves `(external_if_name, local_wan_ip, remote_peer_ip)` for an IPsec VPN on `dev`,
/// supporting both route-based (`st0.x`) and policy-based VPNs for real outer-IP ESP routing.
pub fn resolve_ipsec_vpn_wan_endpoints(
    dev: &Device,
    vpn_name: &str,
) -> Option<(String, Ipv4Addr, Ipv4Addr)> {
    let vpn = dev.security.ipsec_vpns.get(vpn_name)?;
    let gw = vpn
        .ike_gateway
        .as_deref()
        .and_then(|g| dev.security.ike_gateways.get(g))?;
    let remote_ip = gw.address?;
    let ext_raw = gw.external_interface.as_deref()?;
    let norm_ext = normalize_zone_if_name(ext_raw);
    let iface = dev
        .interfaces
        .get(ext_raw)
        .or_else(|| dev.interfaces.get(&norm_ext))?;
    let local_ip = gw
        .local_address
        .or_else(|| iface.ipv4.first().map(|c| c.addr))?;
    Some((iface.name.clone(), local_ip, remote_ip))
}

/// Device-aware lookup of an IPsec VPN matching `(local_ip, remote_ip)` outer WAN addresses,
/// verifying `local_ip` against both `gw.local_address` and `gw.external_interface` IPv4 addresses.
pub fn find_ipsec_vpn_for_dev_wan_peer<'a>(
    dev: &'a Device,
    local_ip: Ipv4Addr,
    remote_ip: Ipv4Addr,
) -> Option<&'a IpsecVpn> {
    let matching: Vec<&'a IpsecVpn> = dev
        .security
        .ipsec_vpns
        .values()
        .filter(|vpn| {
            if vpn.sa_cleared {
                return false;
            }
            let Some(gw) = vpn
                .ike_gateway
                .as_deref()
                .and_then(|g| dev.security.ike_gateways.get(g))
            else {
                return false;
            };
            if gw.sa_cleared || gw.address != Some(remote_ip) {
                return false;
            }
            let (ext_up, my_ext_ips) = gw_ext_interface_up_and_ips(&dev.interfaces, gw);
            ext_up && my_ext_ips.contains(&local_ip)
        })
        .collect();
    matching
        .iter()
        .copied()
        .find(|v| v.established)
        .or_else(|| matching.first().copied())
}

/// Strictly requires an explicit `external-interface` on the IKE gateway and enforces
/// `allows_host_inbound_service_for_kind(kind, ext_if, "ike")` unless the SRX is explicitly
/// configured in `family inet mode packet-based`.
fn gw_allows_ike_inbound(
    sec: &SecurityState,
    kind: DeviceKind,
    packet_mode_v4: bool,
    gw: &IkeGateway,
) -> bool {
    let Some(ext_if) = gw.external_interface.as_deref() else {
        return false;
    };
    if kind == DeviceKind::Srx && packet_mode_v4 {
        return true;
    }
    sec.allows_host_inbound_service_for_kind(kind, ext_if, "ike")
}

/// Returns true if an IPsec VPN is either route-based (`bind-interface st0.x`) or policy-based
/// (referenced by at least one active `Permit` security policy via `then permit tunnel ipsec-vpn`).
fn vpn_is_bound_or_policy_referenced(sec: &SecurityState, vpn: &IpsecVpn) -> bool {
    if vpn.bind_interface.is_some() {
        return true;
    }
    sec.policies
        .iter()
        .chain(sec.global_policies.iter())
        .any(|p| {
            p.enabled
                && p.action == SecurityPolicyAction::Permit
                && p.tunnel_ipsec_vpn.as_deref() == Some(vpn.name.as_str())
        })
}

fn ipsec_l3_next_hop(dev: &Device, dst_ip: Ipv4Addr) -> Option<(String, Ipv4Addr)> {
    for (ifn, cidr) in dev.global_l3_ips() {
        if cidr.contains(dst_ip) {
            return Some((ifn, dst_ip));
        }
    }
    let mut best: Option<(u8, u32, String, Ipv4Addr)> = None;
    for sr in &dev.static_routes {
        if sr.prefix.contains(dst_ip) {
            if let RouteNextHop::Ip(nh) = sr.next_hop {
                if let Some((ifn, _)) = dev.global_l3_ips().into_iter().find(|(_, c)| c.contains(nh))
                {
                    let better = best.as_ref().is_none_or(|(pl, pr, _, _)| {
                        sr.prefix.prefix_len > *pl
                            || (sr.prefix.prefix_len == *pl && sr.preference < *pr)
                    });
                    if better {
                        best = Some((sr.prefix.prefix_len, sr.preference, ifn, nh));
                    }
                }
            }
        }
    }
    for dr in &dev.dynamic_routes {
        if dr.vrf.is_none()
            && !matches!(dr.protocol, RoutingProtocol::Ldp | RoutingProtocol::L3Vpn)
            && dr.prefix.contains(dst_ip)
        {
            let better = best.as_ref().is_none_or(|(pl, pr, _, _)| {
                dr.prefix.prefix_len > *pl || (dr.prefix.prefix_len == *pl && dr.preference < *pr)
            });
            if better {
                best = Some((
                    dr.prefix.prefix_len,
                    dr.preference,
                    dr.egress_if.clone(),
                    dr.next_hop_ip,
                ));
            }
        }
    }
    best.map(|(_, _, ifn, nh)| (ifn, nh))
}

fn ipsec_can_reach_peer_l3(
    topo: &Topology,
    src_dev: DeviceId,
    dst_dev: DeviceId,
    dst_ip: Ipv4Addr,
) -> bool {
    let mut cur = src_dev;
    let mut visited = BTreeSet::new();
    for _ in 0..16 {
        if cur == dst_dev {
            return true;
        }
        if !visited.insert(cur) {
            return false;
        }
        let Some(dev) = topo.devices.get(&cur) else {
            return false;
        };
        let Some((out_if, nh_ip)) = ipsec_l3_next_hop(dev, dst_ip) else {
            return false;
        };
        let peers = discover_l2_peers_v4(topo, cur, &out_if);
        if peers.iter().any(|(pid, pif, _)| {
            *pid == dst_dev
                && topo.devices.get(pid).is_some_and(|pd| {
                    pd.interfaces
                        .get(pif)
                        .is_some_and(|i| i.is_up() && i.ipv4.iter().any(|c| c.addr == dst_ip))
                })
        }) {
            return true;
        }
        if let Some((next_dev, _, _)) = peers.iter().find(|(pid, pif, _)| {
            topo.devices.get(pid).is_some_and(|pd| {
                pd.interfaces
                    .get(pif)
                    .is_some_and(|i| i.is_up() && i.ipv4.iter().any(|c| c.addr == nh_ip))
                    || pd
                        .vrrp_groups
                        .iter()
                        .any(|v| v.interface == *pif && v.is_master && v.virtual_ip == nh_ip)
            })
        }) {
            cur = *next_dev;
        } else {
            return false;
        }
    }
    false
}

/// Triggers on-demand Phase 1/2 SA negotiation for a VPN configured with
/// `establish-tunnels on-traffic` when interesting traffic `(src_ip, dst_ip)` hits `bind_if`.
/// Returns `true` if the VPN is established (either already up or brought up by this trigger),
/// and `false` if blocked by `traffic-selector`, cleared, or peer-unreachable/incompatible.
pub fn trigger_ipsec_on_traffic(
    topo: &mut Topology,
    dev_id: DeviceId,
    bind_if: &str,
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
) -> bool {
    let vpn_name = {
        let Some(dev) = topo.devices.get(&dev_id) else {
            return false;
        };
        let Some(vpn) = dev
            .security
            .ipsec_vpns
            .values()
            .find(|v| v.bind_interface.as_deref() == Some(bind_if))
        else {
            return false;
        };
        if vpn.sa_cleared {
            return false;
        }
        if !dev
            .security
            .ipsec_traffic_selector_allows(&vpn.name, src_ip, dst_ip)
        {
            return false;
        }
        if vpn.established {
            return true;
        }
        if !vpn.is_on_traffic() {
            return false;
        }
        vpn.name.clone()
    };

    if let Some(dev) = topo.devices.get_mut(&dev_id) {
        if let Some(vpn) = dev.security.ipsec_vpns.get_mut(&vpn_name) {
            vpn.traffic_triggered = true;
        }
    }
    recompute_ipsec_sas(topo);

    topo.devices
        .get(&dev_id)
        .and_then(|d| d.security.ipsec_vpns.get(&vpn_name))
        .is_some_and(|v| v.established)
}

/// Triggers on-demand Phase 1/2 SA negotiation for a policy-based (or named) IPsec VPN
/// configured with `establish-tunnels on-traffic` when interesting traffic `(src_ip, dst_ip)` hits it.
pub fn trigger_policy_ipsec_on_traffic(
    topo: &mut Topology,
    dev_id: DeviceId,
    vpn_name: &str,
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
) -> bool {
    let should_trigger = {
        let Some(dev) = topo.devices.get(&dev_id) else {
            return false;
        };
        let Some(vpn) = dev.security.ipsec_vpns.get(vpn_name) else {
            return false;
        };
        if vpn.sa_cleared || !vpn_is_bound_or_policy_referenced(&dev.security, vpn) {
            return false;
        }
        if !dev
            .security
            .ipsec_traffic_selector_allows(vpn_name, src_ip, dst_ip)
        {
            return false;
        }
        if vpn.established {
            return true;
        }
        vpn.is_on_traffic()
    };
    if !should_trigger {
        return false;
    }
    if let Some(dev) = topo.devices.get_mut(&dev_id) {
        if let Some(vpn) = dev.security.ipsec_vpns.get_mut(vpn_name) {
            vpn.traffic_triggered = true;
        }
    }
    recompute_ipsec_sas(topo);
    topo.devices
        .get(&dev_id)
        .and_then(|d| d.security.ipsec_vpns.get(vpn_name))
        .is_some_and(|v| v.established)
}

pub fn recompute_ipsec_sas(topo: &mut Topology) {
    let dev_ids: Vec<_> = topo.devices.keys().copied().collect();
    let snapshots: BTreeMap<_, _> = dev_ids
        .iter()
        .filter_map(|id| {
            let d = topo.devices.get(id)?;
            let local_ips: Vec<Ipv4Addr> = d
                .interfaces
                .values()
                .flat_map(|i| i.ipv4.iter().map(|c| c.addr))
                .collect();
            let packet_mode_v4 = is_explicit_packet_mode_v4(d);
            Some((
                *id,
                (
                    d.kind,
                    packet_mode_v4,
                    local_ips,
                    d.security.clone(),
                    d.interfaces.clone(),
                ),
            ))
        })
        .collect();

    for id in dev_ids {
        let Some((my_kind, my_pm_v4, _, sec_snap, ifs_snap)) = snapshots.get(&id) else {
            continue;
        };
        if sec_snap.ike_gateways.is_empty() && sec_snap.ipsec_vpns.is_empty() {
            continue;
        }
        // Track (gw_peer_compatible, Option<(peer_id, matched_peer_gw_name)>)
        let mut gw_results: BTreeMap<String, (bool, Option<(DeviceId, String)>)> = BTreeMap::new();
        for (gname, gw) in &sec_snap.ike_gateways {
            let mut up = false;
            let mut matched_peer: Option<(DeviceId, String)> = None;
            if !gw.sa_cleared && gw_allows_ike_inbound(sec_snap, *my_kind, *my_pm_v4, gw) {
                let (ext_up, my_ext_ips) = gw_ext_interface_up_and_ips(ifs_snap, gw);
                let my_ike_pol = sec_snap.ike_policies.get(&gw.ike_policy);
                if ext_up {
                    if let (Some(my_pol), Some(peer_ip)) = (my_ike_pol, gw.address) {
                        let peer_dev = snapshots
                            .iter()
                            .find(|(pid, (_, _, ips, _, _))| **pid != id && ips.contains(&peer_ip));
                        if let Some((&peer_id, (peer_kind, peer_pm_v4, _, peer_sec, peer_ifs))) =
                            peer_dev
                        {
                            for (pgname, pgw) in &peer_sec.ike_gateways {
                                if pgw.sa_cleared
                                    || !gw_allows_ike_inbound(
                                        peer_sec,
                                        *peer_kind,
                                        *peer_pm_v4,
                                        pgw,
                                    )
                                {
                                    continue;
                                }
                                let (pext_up, peer_ext_ips) =
                                    gw_ext_interface_up_and_ips(peer_ifs, pgw);
                                if !pext_up || !peer_ext_ips.contains(&peer_ip) {
                                    continue;
                                }
                                let Some(pgw_target_ip) = pgw.address else {
                                    continue;
                                };
                                if !my_ext_ips.contains(&pgw_target_ip) {
                                    continue;
                                }
                                if !gw.version.eq_ignore_ascii_case(&pgw.version) {
                                    continue;
                                }
                                if !ike_identities_compatible(gw, pgw) {
                                    continue;
                                }
                                let Some(peer_pol) = peer_sec.ike_policies.get(&pgw.ike_policy)
                                else {
                                    continue;
                                };
                                let mode_ok = gw.version.eq_ignore_ascii_case("v2-only")
                                    || my_pol.mode.eq_ignore_ascii_case(&peer_pol.mode);
                                if !mode_ok {
                                    continue;
                                }
                                let psk_ok = my_pol.pre_shared_key.is_some()
                                    && my_pol.pre_shared_key == peer_pol.pre_shared_key;
                                if !psk_ok {
                                    continue;
                                }
                                if !ike_proposals_compatible(sec_snap, my_pol, peer_sec, peer_pol) {
                                    continue;
                                }
                                if !ipsec_can_reach_peer_l3(topo, id, peer_id, peer_ip)
                                    || !ipsec_can_reach_peer_l3(topo, peer_id, id, pgw_target_ip)
                                {
                                    continue;
                                }
                                up = true;
                                matched_peer = Some((peer_id, pgname.clone()));
                                break;
                            }
                        }
                        // Never fake UP when no reachable, compatible peer exists (even in a single-device topology).
                    }
                }
            }
            gw_results.insert(gname.clone(), (up, matched_peer));
        }

        // Per-VPN result: (established, st0_standby_up, Option<(enc, auth)>)
        type VpnRecomputeResult = (bool, bool, Option<(String, String)>);
        let mut vpn_results: BTreeMap<String, VpnRecomputeResult> = BTreeMap::new();
        // Track whether each IKE gateway has any VPNs and whether ALL VPNs on it are waiting
        // in `establish-tunnels on-traffic` idle mode (not triggered yet).
        let mut gw_has_vpn: BTreeSet<String> = BTreeSet::new();
        let mut gw_all_vpns_idle_on_traffic: BTreeMap<String, bool> = BTreeMap::new();

        for (vname, vpn) in &sec_snap.ipsec_vpns {
            if let Some(gname) = &vpn.ike_gateway {
                gw_has_vpn.insert(gname.clone());
                gw_all_vpns_idle_on_traffic.entry(gname.clone()).or_insert(true);
            }
            let gw_entry = vpn
                .ike_gateway
                .as_deref()
                .and_then(|g| gw_results.get(g));
            let my_ipsec_pol = vpn
                .ipsec_policy
                .as_ref()
                .and_then(|p| sec_snap.ipsec_policies.get(p));
            let mut this_vpn_idle_on_traffic = false;
            let (established, st0_up, negotiated) = if !vpn.sa_cleared
                && vpn_is_bound_or_policy_referenced(sec_snap, vpn)
            {
                match (gw_entry, my_ipsec_pol) {
                    (Some((true, Some((peer_id, peer_gw_name)))), Some(my_pol)) => {
                        let (_, _, _, peer_sec, _) = &snapshots[peer_id];
                        let mut matched_algos: Option<(String, String)> = None;
                        let mut should_establish = false;
                        for pvpn in peer_sec.ipsec_vpns.values() {
                            if pvpn.sa_cleared
                                || !vpn_is_bound_or_policy_referenced(peer_sec, pvpn)
                                || pvpn.ike_gateway.as_deref() != Some(peer_gw_name.as_str())
                                || !ipsec_selectors_compatible(vpn, pvpn)
                            {
                                continue;
                            }
                            let Some(peer_pol) = pvpn
                                .ipsec_policy
                                .as_ref()
                                .and_then(|pp| peer_sec.ipsec_policies.get(pp))
                            else {
                                continue;
                            };
                            if let Some(algos) =
                                negotiate_ipsec_policy(sec_snap, my_pol, peer_sec, peer_pol)
                            {
                                matched_algos = Some(algos);
                                let initiated = !vpn.is_on_traffic()
                                    || !pvpn.is_on_traffic()
                                    || vpn.traffic_triggered
                                    || pvpn.traffic_triggered;
                                if initiated {
                                    should_establish = true;
                                    break;
                                }
                            }
                        }
                        if let Some(algos) = matched_algos {
                            if !should_establish {
                                this_vpn_idle_on_traffic = true;
                            }
                            // If `on-traffic` peer is compatible and waiting for traffic, keep `st0.x`
                            // link_up so static routes via `st0.x` stay active to trigger negotiation.
                            (should_establish, true, Some(algos))
                        } else {
                            (false, false, None)
                        }
                    }
                    _ => (false, false, None),
                }
            } else {
                (false, false, None)
            };
            if !this_vpn_idle_on_traffic {
                if let Some(gname) = &vpn.ike_gateway {
                    gw_all_vpns_idle_on_traffic.insert(gname.clone(), false);
                }
            }
            vpn_results.insert(vname.clone(), (established, st0_up, negotiated));
        }

        if let Some(dev) = topo.devices.get_mut(&id) {
            for (gname, (peer_ok, _)) in gw_results {
                if let Some(gw) = dev.security.ike_gateways.get_mut(&gname) {
                    // Keep Phase 1 IKE SA DOWN only when all VPNs on this gateway are explicitly
                    // configured `establish-tunnels on-traffic` and idle waiting for traffic.
                    // Phase 2 IPsec proposal/PFS mismatch still lets Phase 1 IKE establish!
                    let idle_on_traffic = gw_has_vpn.contains(&gname)
                        && gw_all_vpns_idle_on_traffic
                            .get(&gname)
                            .copied()
                            .unwrap_or(false);
                    gw.established = peer_ok && !idle_on_traffic;
                }
            }
            for (vname, (up, st0_up, negotiated)) in vpn_results {
                if let Some(vpn) = dev.security.ipsec_vpns.get_mut(&vname) {
                    if !up {
                        vpn.traffic_triggered = false;
                    }
                    vpn.established = up;
                    match negotiated {
                        Some((enc, auth)) => {
                            vpn.negotiated_encryption = Some(enc);
                            vpn.negotiated_authentication = Some(auth);
                        }
                        None => {
                            vpn.negotiated_encryption = None;
                            vpn.negotiated_authentication = None;
                        }
                    }
                    if let Some(bind_if) = &vpn.bind_interface {
                        if let Some(iface) = dev.interfaces.get_mut(bind_if) {
                            iface.link_up = st0_up && iface.admin_up;
                        }
                    }
                }
            }
        }
    }
}
