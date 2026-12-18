use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

use crate::junos::config_tree::ConfigNode;
use crate::model::{Ipv4Cidr, Topology};
use crate::protocols::types::{NatKind, NatPool, NatRule};

fn first_active_key(node: &ConfigNode) -> Option<&String> {
    node.ordered_children()
        .into_iter()
        .find(|(_, c)| c.active)
        .map(|(k, _)| k)
}

pub fn normalize_zone_if_name(if_spec: &str) -> String {
    if if_spec.starts_with("irb.")
        || if_spec.starts_with("vlan.")
        || if_spec.starts_with("st0.")
        || if_spec.starts_with("lo0.")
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
}

impl HostInboundTraffic {
    pub fn is_empty(&self) -> bool {
        self.system_services.is_empty() && self.protocols.is_empty()
    }

    pub fn allows_service(&self, svc: &str) -> bool {
        if self.system_services.contains("all") || self.system_services.contains("any-service") {
            return true;
        }
        let low = svc.to_ascii_lowercase();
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
        if self.protocols.contains("all") {
            return true;
        }
        self.protocols.contains(&proto.to_ascii_lowercase())
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AddressSet {
    pub addresses: Vec<String>,
    pub address_sets: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SecurityAddressBook {
    pub addresses: BTreeMap<String, Ipv4Cidr>,
    pub address_sets: BTreeMap<String, AddressSet>,
    pub attaches: Vec<String>,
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
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ApplicationDef {
    pub name: String,
    pub protocol: Option<String>,
    pub destination_port: Option<(u16, u16)>,
    pub source_port: Option<(u16, u16)>,
    pub icmp_type: Option<u8>,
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
    pub nat_dst_ip: Option<Ipv4Addr>,
    pub nat_dst_port: Option<u16>,
    pub protocol: u8,
    pub policy_name: String,
    pub packets: u64,
    pub bytes: u64,
    pub timeout: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SecurityScreenOption {
    pub name: String,
    pub alarm_without_drop: bool,
    pub options: Vec<String>,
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
    pub pre_shared_key: Option<String>,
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
    pub pfs_keys: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct IpsecVpn {
    pub name: String,
    pub bind_interface: Option<String>,
    pub ike_gateway: Option<String>,
    pub ipsec_policy: Option<String>,
    pub established: bool,
    #[serde(default)]
    pub sa_cleared: bool,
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
}

impl SecurityState {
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

    pub fn allows_host_inbound_service(&self, if_name: &str, service: &str) -> bool {
        let Some(zone) = self.zone_for_interface(if_name) else {
            return true;
        };
        let Some(hit) = self.effective_host_inbound(zone, if_name) else {
            return true;
        };
        hit.allows_service(service)
    }

    pub fn allows_host_inbound_protocol(&self, if_name: &str, proto: &str) -> bool {
        let Some(zone) = self.zone_for_interface(if_name) else {
            return true;
        };
        let Some(hit) = self.effective_host_inbound(zone, if_name) else {
            return true;
        };
        hit.allows_protocol(proto)
    }

    pub fn resolve_address_match(&self, zone_name: &str, addr_name: &str, ip: Ipv4Addr) -> bool {
        let mut visited = BTreeSet::new();
        self.resolve_address_match_inner(zone_name, addr_name, ip, &mut visited)
    }

    fn resolve_address_match_inner(
        &self,
        zone_name: &str,
        addr_name: &str,
        ip: Ipv4Addr,
        visited: &mut BTreeSet<String>,
    ) -> bool {
        if addr_name == "any" || addr_name == "any-ipv4" {
            return true;
        }
        if addr_name == "any-ipv6" {
            return false;
        }
        if let Ok(cidr) = addr_name.parse::<Ipv4Cidr>() {
            return cidr.contains(ip);
        }
        if let Ok(exact_ip) = addr_name.parse::<Ipv4Addr>() {
            return exact_ip == ip;
        }
        if !visited.insert(addr_name.to_string()) {
            return false;
        }

        // 1. Zone-scoped address book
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
        // 2. Named address books attached to this zone
        for book in self.named_address_books.values() {
            if (book.attaches.is_empty() || book.attaches.iter().any(|z| z == zone_name))
                && Self::book_matches(book, addr_name, ip, visited, zone_name, self)
            {
                return true;
            }
        }
        // 3. Global address book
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
        ip: Ipv4Addr,
        visited: &mut BTreeSet<String>,
        zone_name: &str,
        state: &SecurityState,
    ) -> bool {
        if let Some(cidr) = book.addresses.get(addr_name) {
            return cidr.contains(ip);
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
        let mut visited = BTreeSet::new();
        self.resolve_app_inner(app_name, proto, src_port, dst_port, &mut visited)
    }

    fn resolve_app_inner(
        &self,
        app_name: &str,
        proto: u8,
        src_port: u16,
        dst_port: u16,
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
                        proto,
                        src_port,
                        dst_port,
                    )
                });
            }
            return match_app_fields(
                app.protocol.as_deref(),
                app.source_port,
                app.destination_port,
                proto,
                src_port,
                dst_port,
            );
        }
        if let Some(members) = self.application_sets.get(app_name) {
            return members
                .iter()
                .any(|m| self.resolve_app_inner(m, proto, src_port, dst_port, visited));
        }
        match_builtin_junos_application(app_name, proto, dst_port)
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
        if !self.has_security_policies {
            return None;
        }
        // Snapshot immutable lookups for address/app resolution without double-borrowing `self`
        let lookup = self.clone();
        for pol in &mut self.policies {
            if !pol.enabled || pol.from_zone != from_zone || pol.to_zone != to_zone {
                continue;
            }
            if policy_matches(&lookup, pol, from_zone, to_zone, src_ip, dst_ip, proto, src_port, dst_port) {
                if increment_hit {
                    pol.hit_count += 1;
                }
                return Some((pol.name.clone(), pol.action, pol.log_session_init));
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
            if policy_matches(&lookup, pol, from_zone, to_zone, src_ip, dst_ip, proto, src_port, dst_port) {
                if increment_hit {
                    pol.hit_count += 1;
                }
                return Some((pol.name.clone(), pol.action, pol.log_session_init));
            }
        }
        let default_action = if self.default_policy_permit {
            SecurityPolicyAction::Permit
        } else {
            SecurityPolicyAction::Deny
        };
        Some(("default-policy".to_string(), default_action, false))
    }

    pub fn find_matching_flow_session(
        &self,
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        proto: u8,
        src_port: u16,
        dst_port: u16,
    ) -> Option<usize> {
        self.flow_sessions.iter().position(|s| {
            let eff_dst = s.nat_dst_ip.unwrap_or(s.dst_ip);
            let eff_src = s.nat_src_ip.unwrap_or(s.src_ip);
            let eff_dport = s.nat_dst_port.unwrap_or(s.dst_port);
            let fwd_match = s.protocol == proto
                && s.src_ip == src_ip
                && s.dst_ip == dst_ip
                && (proto == 1 || (s.src_port == src_port && s.dst_port == dst_port));
            let rev_match = s.protocol == proto
                && src_ip == eff_dst
                && dst_ip == eff_src
                && (proto == 1 || (src_port == eff_dport && dst_port == s.src_port));
            fwd_match || rev_match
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
        if let Some(idx) = self.find_matching_flow_session(src_ip, dst_ip, protocol, src_port, dst_port) {
            self.flow_sessions[idx].packets += 1;
            self.flow_sessions[idx].bytes += 64;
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
            nat_dst_ip,
            nat_dst_port,
            protocol,
            policy_name: policy_name.to_string(),
            packets: 1,
            bytes: 64,
            timeout: if protocol == 6 { 1800 } else { 60 },
        });
        id
    }
}

#[allow(clippy::too_many_arguments)]
fn policy_matches(
    state: &SecurityState,
    pol: &SecurityPolicyRule,
    from_zone: &str,
    to_zone: &str,
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    proto: u8,
    src_port: u16,
    dst_port: u16,
) -> bool {
    let src_ok = pol.source_addresses.is_empty()
        || pol
            .source_addresses
            .iter()
            .any(|a| state.resolve_address_match(from_zone, a, src_ip));
    if !src_ok {
        return false;
    }
    let dst_ok = pol.destination_addresses.is_empty()
        || pol
            .destination_addresses
            .iter()
            .any(|a| state.resolve_address_match(to_zone, a, dst_ip));
    if !dst_ok {
        return false;
    }
    pol.applications.is_empty()
        || pol
            .applications
            .iter()
            .any(|app| state.resolve_application_match(app, proto, src_port, dst_port))
}

fn match_app_fields(
    app_proto: Option<&str>,
    app_sport: Option<(u16, u16)>,
    app_dport: Option<(u16, u16)>,
    pkt_proto: u8,
    pkt_sport: u16,
    pkt_dport: u16,
) -> bool {
    if let Some(p) = app_proto {
        let ok = match p.to_ascii_lowercase().as_str() {
            "any" | "0" => true,
            "icmp" | "1" => pkt_proto == 1,
            "tcp" | "6" => pkt_proto == 6,
            "udp" | "17" => pkt_proto == 17,
            n => n.parse::<u8>().is_ok_and(|num| num == pkt_proto),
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
    true
}

fn match_builtin_junos_application(name: &str, proto: u8, dst_port: u16) -> bool {
    match name.to_ascii_lowercase().as_str() {
        "any" => true,
        "junos-icmp-all" | "junos-ping" | "junos-icmp-ping" => proto == 1,
        "junos-http" => proto == 6 && dst_port == 80,
        "junos-https" => proto == 6 && dst_port == 443,
        "junos-ssh" => proto == 6 && dst_port == 22,
        "junos-telnet" => proto == 6 && dst_port == 23,
        "junos-dns-udp" => proto == 17 && dst_port == 53,
        "junos-dns-tcp" => proto == 6 && dst_port == 53,
        "junos-ftp" => proto == 6 && dst_port == 21,
        "junos-tftp" => proto == 17 && dst_port == 69,
        "junos-smtp" => proto == 6 && dst_port == 25,
        "junos-snmp" => proto == 17 && dst_port == 161,
        "junos-ntp" => proto == 17 && dst_port == 123,
        "junos-dhcp-client" => proto == 17 && dst_port == 68,
        "junos-dhcp-server" => proto == 17 && dst_port == 67,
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
        "snmp" => Some(161),
        "ntp" => Some(123),
        "bootps" | "dhcps" => Some(67),
        "bootpc" | "dhcpc" => Some(68),
        _ => None,
    }
}

fn parse_host_inbound_node(node: &ConfigNode) -> HostInboundTraffic {
    let mut hit = HostInboundTraffic::default();
    if let Some(svcs) = node.children.get("system-services").filter(|n| n.active) {
        for (k, c) in &svcs.children {
            if c.active {
                hit.system_services.insert(k.to_ascii_lowercase());
            }
        }
    }
    if let Some(protos) = node.children.get("protocols").filter(|n| n.active) {
        for (k, c) in &protos.children {
            if c.active {
                hit.protocols.insert(k.to_ascii_lowercase());
            }
        }
    }
    hit
}

fn parse_address_book_node(node: &ConfigNode) -> SecurityAddressBook {
    let mut book = SecurityAddressBook::default();
    if let Some(addrs) = node.children.get("address").filter(|n| n.active) {
        for (name, anode) in &addrs.children {
            if !anode.active {
                continue;
            }
            if let Some(cidr_s) = first_active_key(anode) {
                if let Ok(cidr) = cidr_s.parse::<Ipv4Cidr>() {
                    book.addresses.insert(name.clone(), cidr);
                } else if let Ok(ip) = cidr_s.parse::<Ipv4Addr>() {
                    book.addresses
                        .insert(name.clone(), Ipv4Cidr { addr: ip, prefix_len: 32 });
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

    if let Some(then) = pnode.children.get("then").filter(|n| n.active) {
        if then.children.get("permit").is_some_and(|n| n.active) {
            action = SecurityPolicyAction::Permit;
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
                let protocol = anode
                    .children
                    .get("protocol")
                    .filter(|n| n.active)
                    .and_then(first_active_key)
                    .cloned();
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
                let icmp_type = anode
                    .children
                    .get("icmp-type")
                    .filter(|n| n.active)
                    .and_then(first_active_key)
                    .and_then(|s| s.parse::<u8>().ok());
                let mut terms = Vec::new();
                if let Some(troot) = anode.children.get("term").filter(|n| n.active) {
                    for (tname, tnode) in troot.ordered_children() {
                        if !tnode.active {
                            continue;
                        }
                        terms.push(ApplicationTerm {
                            name: tname.clone(),
                            protocol: tnode
                                .children
                                .get("protocol")
                                .filter(|n| n.active)
                                .and_then(first_active_key)
                                .cloned(),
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
                            icmp_type: tnode
                                .children
                                .get("icmp-type")
                                .filter(|n| n.active)
                                .and_then(first_active_key)
                                .and_then(|s| s.parse::<u8>().ok()),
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

    // 2. Security zones
    if let Some(sz_root) = sec
        .get_path(&["zones".into(), "security-zone".into()])
        .filter(|n| n.active)
    {
        for (zname, znode) in sz_root.ordered_children() {
            if !znode.active {
                continue;
            }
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
                        interface_host_inbound
                            .insert(if_spec.clone(), parse_host_inbound_node(hit));
                    }
                }
            }
            let address_book = znode
                .children
                .get("address-book")
                .filter(|n| n.active)
                .map(parse_address_book_node)
                .unwrap_or_default();
            state.zones.insert(
                zname.clone(),
                SecurityZone {
                    name: zname.clone(),
                    description,
                    interfaces,
                    host_inbound,
                    interface_host_inbound,
                    screen,
                    tcp_rst,
                    address_book,
                },
            );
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
            let mut options = Vec::new();
            for (k, c) in &snode.children {
                if !c.active || k == "alarm-without-drop" || k == "description" {
                    continue;
                }
                if c.children.is_empty() {
                    options.push(k.clone());
                } else {
                    for (sub_k, sub_c) in &c.children {
                        if sub_c.active {
                            options.push(format!("{k} {sub_k}"));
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
                let pfs_keys = pnode
                    .get_path(&["perfect-forward-secrecy".into(), "keys".into()])
                    .and_then(first_active_key)
                    .cloned();
                state.ipsec_policies.insert(
                    pname.clone(),
                    IpsecPolicy {
                        name: pname.clone(),
                        proposals,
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
                state.ipsec_vpns.insert(
                    vname.clone(),
                    IpsecVpn {
                        name: vname.clone(),
                        bind_interface,
                        ike_gateway,
                        ipsec_policy,
                        established: false,
                        sa_cleared: false,
                    },
                );
            }
        }
    }

    if let Some(alarms) = sec.children.get("alarms").filter(|n| n.active) {
        state.alarms_enabled = !alarms.children.is_empty() || alarms.active;
    }

    state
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
    let mut src_pools: BTreeMap<String, Ipv4Addr> = BTreeMap::new();
    if let Some(src) = nat.children.get("source").filter(|n| n.active) {
        if let Some(pn) = src.children.get("pool").filter(|n| n.active) {
            for (pname, pnode) in pn.ordered_children() {
                if !pnode.active {
                    continue;
                }
                if let Some(addr_str) = pnode
                    .children
                    .get("address")
                    .filter(|n| n.active)
                    .and_then(first_active_key)
                {
                    let cidr = addr_str.parse::<Ipv4Cidr>().ok().or_else(|| {
                        addr_str
                            .parse::<Ipv4Addr>()
                            .ok()
                            .map(|ip| Ipv4Cidr { addr: ip, prefix_len: 32 })
                    });
                    if let Some(c) = cidr {
                        src_pools.insert(pname.clone(), c.addr);
                        nat_pools.push(NatPool {
                            name: pname.clone(),
                            kind: NatKind::SourcePat,
                            address: c,
                            port: None,
                        });
                    }
                }
            }
        }
        if let Some(rs) = src.children.get("rule-set").filter(|n| n.active) {
            for (rs_name, rset) in rs.ordered_children() {
                if !rset.active {
                    continue;
                }
                let from_zone = rset
                    .get_path(&["from".into(), "zone".into()])
                    .filter(|n| n.active)
                    .and_then(first_active_key)
                    .cloned();
                let to_zone = rset
                    .get_path(&["to".into(), "zone".into()])
                    .filter(|n| n.active)
                    .and_then(first_active_key)
                    .cloned();
                if let Some(rn) = rset.children.get("rule").filter(|n| n.active) {
                    for (rname, rnode) in rn.ordered_children() {
                        if !rnode.active {
                            continue;
                        }
                        let src_match = rnode
                            .get_path(&["match".into(), "source-address".into()])
                            .filter(|n| n.active)
                            .and_then(first_active_key)
                            .and_then(|s| s.parse::<Ipv4Cidr>().ok())
                            .unwrap_or(Ipv4Cidr {
                                addr: Ipv4Addr::UNSPECIFIED,
                                prefix_len: 0,
                            });
                        let iface_node = rnode
                            .get_path(&["then".into(), "source-nat".into(), "interface".into()])
                            .filter(|n| n.active);
                        let pool_name = rnode
                            .get_path(&["then".into(), "source-nat".into(), "pool".into()])
                            .filter(|n| n.active)
                            .and_then(first_active_key)
                            .cloned();
                        let pool_or_addr_ip = pool_name
                            .as_deref()
                            .and_then(|pn| {
                                src_pools
                                    .get(pn)
                                    .copied()
                                    .or_else(|| pn.parse::<Ipv4Addr>().ok())
                            })
                            .or_else(|| {
                                rnode
                                    .get_path(&["then".into(), "source-nat".into(), "address".into()])
                                    .filter(|n| n.active)
                                    .and_then(first_active_key)
                                    .and_then(|s| s.parse::<Ipv4Addr>().ok())
                            });
                        if let Some(tip) = pool_or_addr_ip {
                            rules.push(NatRule {
                                name: rname.clone(),
                                kind: NatKind::SourcePat,
                                src_match,
                                translated_ip: tip,
                                dst_match: None,
                                from_zone: from_zone.clone(),
                                to_zone: to_zone.clone(),
                                dst_port: None,
                                translated_port: None,
                                pool_name,
                                rule_set: Some(rs_name.clone()),
                                hit_count: 0,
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
                                dst_match: None,
                                from_zone: from_zone.clone(),
                                to_zone: to_zone.clone(),
                                dst_port: None,
                                translated_port: None,
                                pool_name: None,
                                rule_set: Some(rs_name.clone()),
                                hit_count: 0,
                            });
                        }
                    }
                }
            }
        }
    }

    // 2. Destination NAT pools & rule-sets
    let mut dst_pools: BTreeMap<String, (Ipv4Addr, Option<u16>)> = BTreeMap::new();
    if let Some(dst) = nat.children.get("destination").filter(|n| n.active) {
        if let Some(pn) = dst.children.get("pool").filter(|n| n.active) {
            for (pname, pnode) in pn.ordered_children() {
                if !pnode.active {
                    continue;
                }
                if let Some(addr_node) = pnode.children.get("address").filter(|n| n.active) {
                    if let Some(addr_str) = first_active_key(addr_node) {
                        let cidr = addr_str.parse::<Ipv4Cidr>().ok().or_else(|| {
                            addr_str
                                .parse::<Ipv4Addr>()
                                .ok()
                                .map(|ip| Ipv4Cidr { addr: ip, prefix_len: 32 })
                        });
                        // Support both `address <ip> port <p>` (nested under <ip> or sibling `port <p>`)
                        let port = addr_node
                            .children
                            .get(addr_str)
                            .and_then(|n| n.children.get("port"))
                            .or_else(|| addr_node.children.get("port"))
                            .or_else(|| pnode.children.get("port"))
                            .filter(|n| n.active)
                            .and_then(first_active_key)
                            .and_then(|s| s.parse::<u16>().ok());
                        if let Some(c) = cidr {
                            dst_pools.insert(pname.clone(), (c.addr, port));
                            nat_pools.push(NatPool {
                                name: pname.clone(),
                                kind: NatKind::Destination,
                                address: c,
                                port,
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
                let from_zone = rset
                    .get_path(&["from".into(), "zone".into()])
                    .filter(|n| n.active)
                    .and_then(first_active_key)
                    .cloned();
                if let Some(rn) = rset.children.get("rule").filter(|n| n.active) {
                    for (rname, rnode) in rn.ordered_children() {
                        if !rnode.active {
                            continue;
                        }
                        let dst_match = rnode
                            .get_path(&["match".into(), "destination-address".into()])
                            .filter(|n| n.active)
                            .and_then(first_active_key)
                            .and_then(|s| {
                                s.parse::<Ipv4Cidr>().ok().or_else(|| {
                                    s.parse::<Ipv4Addr>()
                                        .ok()
                                        .map(|ip| Ipv4Cidr { addr: ip, prefix_len: 32 })
                                })
                            });
                        let dst_port = rnode
                            .get_path(&["match".into(), "destination-port".into()])
                            .filter(|n| n.active)
                            .and_then(first_active_key)
                            .and_then(|s| s.parse::<u16>().ok());
                        let src_match = rnode
                            .get_path(&["match".into(), "source-address".into()])
                            .filter(|n| n.active)
                            .and_then(first_active_key)
                            .and_then(|s| s.parse::<Ipv4Cidr>().ok())
                            .unwrap_or(Ipv4Cidr {
                                addr: Ipv4Addr::UNSPECIFIED,
                                prefix_len: 0,
                            });
                        if let Some(pname) = rnode
                            .get_path(&["then".into(), "destination-nat".into(), "pool".into()])
                            .filter(|n| n.active)
                            .and_then(first_active_key)
                        {
                            if let Some(&(tip, tport)) = dst_pools.get(pname) {
                                rules.push(NatRule {
                                    name: rname.clone(),
                                    kind: NatKind::Destination,
                                    src_match,
                                    translated_ip: tip,
                                    dst_match,
                                    from_zone: from_zone.clone(),
                                    to_zone: None,
                                    dst_port,
                                    translated_port: tport,
                                    pool_name: Some(pname.clone()),
                                    rule_set: Some(rs_name.clone()),
                                    hit_count: 0,
                                });
                            }
                        }
                    }
                }
            }
        }
    }

    // 3. Static 1:1 NAT
    if let Some(st) = nat.children.get("static").filter(|n| n.active) {
        if let Some(rs) = st.children.get("rule-set").filter(|n| n.active) {
            for (rs_name, rset) in rs.ordered_children() {
                if !rset.active {
                    continue;
                }
                let from_zone = rset
                    .get_path(&["from".into(), "zone".into()])
                    .filter(|n| n.active)
                    .and_then(first_active_key)
                    .cloned();
                if let Some(rn) = rset.children.get("rule").filter(|n| n.active) {
                    for (rname, rnode) in rn.ordered_children() {
                        if !rnode.active {
                            continue;
                        }
                        let pub_ip = rnode
                            .get_path(&["match".into(), "destination-address".into()])
                            .filter(|n| n.active)
                            .and_then(first_active_key)
                            .and_then(|s| s.split('/').next().unwrap_or(s).parse::<Ipv4Addr>().ok());
                        let priv_ip = rnode
                            .get_path(&["then".into(), "static-nat".into(), "prefix".into()])
                            .filter(|n| n.active)
                            .and_then(first_active_key)
                            .and_then(|s| s.split('/').next().unwrap_or(s).parse::<Ipv4Addr>().ok());
                        if let (Some(ext), Some(int_ip)) = (pub_ip, priv_ip) {
                            rules.push(NatRule {
                                name: rname.clone(),
                                kind: NatKind::StaticOneToOne,
                                src_match: Ipv4Cidr {
                                    addr: int_ip,
                                    prefix_len: 32,
                                },
                                translated_ip: ext,
                                dst_match: None,
                                from_zone: from_zone.clone(),
                                to_zone: None,
                                dst_port: None,
                                translated_port: None,
                                pool_name: None,
                                rule_set: Some(rs_name.clone()),
                                hit_count: 0,
                            });
                        }
                    }
                }
            }
        }
    }

    (rules, nat_pools)
}

pub fn recompute_ipsec_sas(topo: &mut Topology) {
    let dev_ids: Vec<_> = topo.devices.keys().copied().collect();
    // Collect snapshot of all devices' local IPs and IKE gateways/policies
    let snapshots: BTreeMap<_, _> = dev_ids
        .iter()
        .filter_map(|id| {
            let d = topo.devices.get(id)?;
            let local_ips: Vec<Ipv4Addr> = d.primary_l3_ips().into_iter().map(|(_, c)| c.addr).collect();
            Some((*id, (local_ips, d.security.clone(), d.interfaces.clone())))
        })
        .collect();

    for id in dev_ids {
        let Some((_, sec_snap, ifs_snap)) = snapshots.get(&id) else {
            continue;
        };
        if sec_snap.ike_gateways.is_empty() && sec_snap.ipsec_vpns.is_empty() {
            continue;
        }
        let mut gw_results: BTreeMap<String, bool> = BTreeMap::new();
        for (gname, gw) in &sec_snap.ike_gateways {
            let mut up = false;
            if !gw.sa_cleared {
                let ext_up = gw.external_interface.as_ref().is_none_or(|ext| {
                    let norm = normalize_zone_if_name(ext);
                    ifs_snap
                        .get(ext)
                        .or_else(|| ifs_snap.get(&norm))
                        .is_some_and(|i| i.is_up())
                });
                let has_ike_pol = sec_snap.ike_policies.contains_key(&gw.ike_policy);
                if ext_up && has_ike_pol {
                    if let Some(peer_ip) = gw.address {
                        // If a peer device in topology owns `peer_ip`, verify peer has a matching IKE gateway
                        let peer_dev = snapshots
                            .iter()
                            .find(|(pid, (ips, _, _))| **pid != id && ips.contains(&peer_ip));
                        if let Some((_, (_, peer_sec, _))) = peer_dev {
                            let my_psk = sec_snap
                                .ike_policies
                                .get(&gw.ike_policy)
                                .and_then(|p| p.pre_shared_key.as_ref());
                            up = peer_sec.ike_gateways.values().any(|pgw| {
                                !pgw.sa_cleared
                                    && peer_sec
                                        .ike_policies
                                        .get(&pgw.ike_policy)
                                        .and_then(|p| p.pre_shared_key.as_ref())
                                        == my_psk
                                    && pgw
                                        .address
                                        .is_some_and(|a| snapshots[&id].0.contains(&a))
                            });
                        } else {
                            // Single-device configuration test: valid policy + up external interface
                            up = true;
                        }
                    }
                }
            }
            gw_results.insert(gname.clone(), up);
        }

        let mut vpn_results: BTreeMap<String, bool> = BTreeMap::new();
        for (vname, vpn) in &sec_snap.ipsec_vpns {
            let gw_up = vpn
                .ike_gateway
                .as_deref()
                .is_some_and(|g| gw_results.get(g).copied().unwrap_or(false));
            let has_ipsec_pol = vpn
                .ipsec_policy
                .as_ref()
                .is_some_and(|p| sec_snap.ipsec_policies.contains_key(p));
            let up = !vpn.sa_cleared && gw_up && has_ipsec_pol;
            vpn_results.insert(vname.clone(), up);
        }

        if let Some(dev) = topo.devices.get_mut(&id) {
            for (gname, up) in gw_results {
                if let Some(gw) = dev.security.ike_gateways.get_mut(&gname) {
                    gw.established = up;
                }
            }
            for (vname, up) in vpn_results {
                if let Some(vpn) = dev.security.ipsec_vpns.get_mut(&vname) {
                    vpn.established = up;
                    if let Some(bind_if) = &vpn.bind_interface {
                        if let Some(iface) = dev.interfaces.get_mut(bind_if) {
                            iface.link_up = up && iface.admin_up;
                        }
                    }
                }
            }
        }
    }
}
