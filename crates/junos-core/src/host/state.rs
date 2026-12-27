use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::{Ipv4Addr, Ipv6Addr};

use crate::model::{
    Device, DeviceId, Ipv4Cidr, Ipv6Cidr, MacAddr, RouteNextHop, StaticRoute,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum Ipv4ConfigMode {
    #[default]
    Static,
    Dhcp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum Ipv6ConfigMode {
    #[default]
    Static,
    AutoSlaac,
    Dhcpv6,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FirewallAction {
    Allow,
    Deny,
}

impl FirewallAction {
    pub fn label(self) -> &'static str {
        match self {
            Self::Allow => "Allow",
            Self::Deny => "Deny",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FirewallProto {
    Any,
    Icmp,
    Tcp,
    Udp,
}

impl FirewallProto {
    pub fn label(self) -> &'static str {
        match self {
            Self::Any => "IP/Any",
            Self::Icmp => "ICMP",
            Self::Tcp => "TCP",
            Self::Udp => "UDP",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FirewallRule {
    pub id: u32,
    pub action: FirewallAction,
    pub proto: FirewallProto,
    pub remote_ip: String,
    pub wildcard: String,
    pub remote_port: Option<u16>,
    pub local_port: Option<u16>,
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostStaticRoute {
    pub dest: Ipv4Cidr,
    pub gateway: Ipv4Addr,
    pub metric: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WirelessProfile {
    pub name: String,
    pub ssid: String,
    pub passphrase: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EmailConfig {
    pub display_name: String,
    pub email_address: String,
    pub incoming_server: String,
    pub outgoing_server: String,
    pub username: String,
    pub password: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmailMessage {
    pub id: u64,
    pub from: String,
    pub to: String,
    pub subject: String,
    pub body: String,
    pub timestamp: String,
    pub unread: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DhcpServerConfig {
    pub enabled: bool,
    pub pool_name: String,
    pub start_ip: Ipv4Addr,
    pub prefix_len: u8,
    pub gateway: Option<Ipv4Addr>,
    pub dns: Option<Ipv4Addr>,
    pub max_users: u16,
    pub leases: BTreeMap<String, Ipv4Addr>,
}

impl Default for DhcpServerConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            pool_name: "serverPool".into(),
            start_ip: Ipv4Addr::new(192, 168, 1, 100),
            prefix_len: 24,
            gateway: None,
            dns: None,
            max_users: 50,
            leases: BTreeMap::new(),
        }
    }
}

impl DhcpServerConfig {
    pub fn allocate_for(&mut self, mac: MacAddr) -> Option<Ipv4Addr> {
        let key = mac.to_string();
        if let Some(&existing) = self.leases.get(&key) {
            return Some(existing);
        }
        let subnet = Ipv4Cidr::new(self.start_ip, self.prefix_len).ok()?;
        let network = subnet.network();
        let broadcast = subnet.broadcast();
        let start_u32 = u32::from(self.start_ip);
        for offset in 0..u32::from(self.max_users) {
            let cand_u32 = start_u32.checked_add(offset)?;
            let candidate = Ipv4Addr::from(cand_u32);
            if !subnet.contains(candidate) {
                break;
            }
            if candidate.is_unspecified() || candidate.is_broadcast() {
                continue;
            }
            if self.prefix_len < 31 && (candidate == network || candidate == broadcast) {
                continue;
            }
            if !self.leases.values().any(|&ip| ip == candidate) {
                self.leases.insert(key, candidate);
                return Some(candidate);
            }
        }
        None
    }

    pub fn release_mac(&mut self, mac: MacAddr) {
        self.leases.remove(&mac.to_string());
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsRecord {
    pub hostname: String,
    pub ipv4: Option<Ipv4Addr>,
    pub ipv6: Option<Ipv6Addr>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalServices {
    pub dhcp: DhcpServerConfig,
    pub dns_enabled: bool,
    pub dns_records: Vec<DnsRecord>,
    pub http_enabled: bool,
    pub http_title: String,
    pub mail_enabled: bool,
    pub mail_domain: String,
    pub mail_boxes: BTreeMap<String, Vec<EmailMessage>>,
    pub tftp_enabled: bool,
    pub ftp_enabled: bool,
}

impl Default for LocalServices {
    fn default() -> Self {
        Self {
            dhcp: DhcpServerConfig::default(),
            dns_enabled: false,
            dns_records: Vec::new(),
            http_enabled: false,
            http_title: "LiteJunosLab Web Server".into(),
            mail_enabled: false,
            mail_domain: "lab.local".into(),
            mail_boxes: BTreeMap::new(),
            tftp_enabled: false,
            ftp_enabled: false,
        }
    }
}

fn default_files() -> BTreeMap<String, String> {
    let mut m = BTreeMap::new();
    m.insert(
        "readme.txt".into(),
        "LiteJunosLab Workstation File System\nUse Text Editor, TFTP, or FTP to manage files.\n"
            .into(),
    );
    m.insert(
        "index.html".into(),
        "<h1>Welcome to LiteJunosLab Web Server</h1>\n<p>Served directly through simulated L2/L3 network frames.</p>\n"
            .into(),
    );
    m
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostState {
    #[serde(default)]
    pub ipv4_mode: Ipv4ConfigMode,
    pub eth0_ip: Option<Ipv4Cidr>,
    pub gateway: Option<Ipv4Addr>,
    pub dns: Option<Ipv4Addr>,
    #[serde(default)]
    pub dhcp_server_ip: Option<Ipv4Addr>,

    #[serde(default)]
    pub ipv6_mode: Ipv6ConfigMode,
    #[serde(default)]
    pub eth0_ipv6: Option<Ipv6Cidr>,
    #[serde(default)]
    pub ipv6_gateway: Option<Ipv6Addr>,
    #[serde(default)]
    pub ipv6_dns: Option<Ipv6Addr>,
    #[serde(default)]
    pub wlan_ipv6: Option<Ipv6Cidr>,

    pub wlan_connected_ap: Option<DeviceId>,
    pub wlan_ssid: Option<String>,
    pub wlan_ip: Option<Ipv4Cidr>,
    #[serde(default)]
    pub wlan_profiles: Vec<WirelessProfile>,
    #[serde(default)]
    pub dot1x_enabled: bool,
    #[serde(default)]
    pub dot1x_user: String,
    #[serde(default)]
    pub dot1x_password: String,

    #[serde(default)]
    pub dns_cache: BTreeMap<String, Ipv4Addr>,
    #[serde(default)]
    pub ipv6_dns_cache: BTreeMap<String, Ipv6Addr>,
    #[serde(default)]
    pub host_routes: Vec<HostStaticRoute>,

    #[serde(default)]
    pub ipv4_firewall_enabled: bool,
    #[serde(default)]
    pub ipv4_firewall_rules: Vec<FirewallRule>,
    #[serde(default)]
    pub ipv6_firewall_enabled: bool,
    #[serde(default)]
    pub ipv6_firewall_rules: Vec<FirewallRule>,

    #[serde(default = "default_files")]
    pub files: BTreeMap<String, String>,

    #[serde(default)]
    pub email_config: EmailConfig,
    #[serde(default)]
    pub inbox: Vec<EmailMessage>,
    #[serde(default)]
    pub sent: Vec<EmailMessage>,

    #[serde(default)]
    pub services: LocalServices,
}

impl Default for HostState {
    fn default() -> Self {
        Self {
            ipv4_mode: Ipv4ConfigMode::Static,
            eth0_ip: None,
            gateway: None,
            dns: None,
            dhcp_server_ip: None,
            ipv6_mode: Ipv6ConfigMode::Static,
            eth0_ipv6: None,
            ipv6_gateway: None,
            ipv6_dns: None,
            wlan_ipv6: None,
            wlan_connected_ap: None,
            wlan_ssid: None,
            wlan_ip: None,
            wlan_profiles: Vec::new(),
            dot1x_enabled: false,
            dot1x_user: String::new(),
            dot1x_password: String::new(),
            dns_cache: BTreeMap::new(),
            ipv6_dns_cache: BTreeMap::new(),
            host_routes: Vec::new(),
            ipv4_firewall_enabled: false,
            ipv4_firewall_rules: Vec::new(),
            ipv6_firewall_enabled: false,
            ipv6_firewall_rules: Vec::new(),
            files: default_files(),
            email_config: EmailConfig::default(),
            inbox: Vec::new(),
            sent: Vec::new(),
            services: LocalServices::default(),
        }
    }
}

impl HostState {
    pub fn apply_to_device_interfaces(dev: &mut Device) {
        let Some(host) = dev.host.clone() else {
            return;
        };
        if let Some(eth) = dev.interfaces.get_mut("eth0") {
            eth.ipv4 = host.eth0_ip.into_iter().collect();
            let mut v6s: Vec<Ipv6Cidr> = host.eth0_ipv6.into_iter().collect();
            if host.eth0_ipv6.is_some() || host.ipv6_mode != Ipv6ConfigMode::Static {
                let ll = eth.mac.link_local_ipv6();
                if !v6s.contains(&ll) {
                    v6s.push(ll);
                }
            }
            eth.ipv6 = v6s;
        }
        if let Some(wlan) = dev.interfaces.get_mut("wlan0") {
            wlan.ipv4 = host.wlan_ip.into_iter().collect();
            let mut v6s: Vec<Ipv6Cidr> = host.wlan_ipv6.into_iter().collect();
            if host.wlan_ipv6.is_some() || host.ipv6_mode != Ipv6ConfigMode::Static {
                let ll = wlan.mac.link_local_ipv6();
                if !v6s.contains(&ll) {
                    v6s.push(ll);
                }
            }
            wlan.ipv6 = v6s;
            wlan.link_up = host.wlan_connected_ap.is_some();
        }
        dev.static_routes = host
            .host_routes
            .iter()
            .map(|r| StaticRoute {
                prefix: r.dest,
                next_hop: RouteNextHop::Ip(r.gateway),
                preference: r.metric,
            })
            .collect();
    }
}

pub fn evaluate_ipv4_firewall(
    rules: &[FirewallRule],
    src_ip: Ipv4Addr,
    proto: FirewallProto,
    src_port: Option<u16>,
    dst_port: Option<u16>,
) -> Option<(u32, FirewallAction)> {
    for r in rules {
        if !r.enabled {
            continue;
        }
        if r.proto != FirewallProto::Any && r.proto != proto {
            continue;
        }
        if !ipv4_matches_wildcard(src_ip, &r.remote_ip, &r.wildcard) {
            continue;
        }
        if let Some(rp) = r.remote_port {
            if src_port != Some(rp) {
                continue;
            }
        }
        if let Some(lp) = r.local_port {
            if dst_port != Some(lp) {
                continue;
            }
        }
        return Some((r.id, r.action));
    }
    None
}

pub fn evaluate_ipv6_firewall(
    rules: &[FirewallRule],
    src_ip: Ipv6Addr,
    proto: FirewallProto,
    src_port: Option<u16>,
    dst_port: Option<u16>,
) -> Option<(u32, FirewallAction)> {
    for r in rules {
        if !r.enabled {
            continue;
        }
        if r.proto != FirewallProto::Any && r.proto != proto {
            continue;
        }
        let remote_norm: String = r.remote_ip.split_whitespace().collect();
        let wild_t = r.wildcard.trim();
        if !remote_norm.is_empty() && !remote_norm.eq_ignore_ascii_case("any") {
            if let Ok(cidr) = remote_norm.parse::<Ipv6Cidr>() {
                if !wild_t.is_empty()
                    && wild_t != "0.0.0.0"
                    && wild_t != "::"
                    && wild_t.parse::<Ipv6Addr>().is_err()
                {
                    continue;
                }
                if !cidr.contains(src_ip) {
                    continue;
                }
            } else if let Ok(ip) = remote_norm.parse::<Ipv6Addr>() {
                if wild_t.is_empty() || wild_t == "0.0.0.0" || wild_t == "::" {
                    if ip != src_ip {
                        continue;
                    }
                } else if let Ok(wild6) = wild_t.parse::<Ipv6Addr>() {
                    let mask = !u128::from(wild6);
                    if (u128::from(src_ip) & mask) != (u128::from(ip) & mask) {
                        continue;
                    }
                } else {
                    continue;
                }
            } else {
                continue;
            }
        }
        if let Some(rp) = r.remote_port {
            if src_port != Some(rp) {
                continue;
            }
        }
        if let Some(lp) = r.local_port {
            if dst_port != Some(lp) {
                continue;
            }
        }
        return Some((r.id, r.action));
    }
    None
}

fn ipv4_matches_wildcard(ip: Ipv4Addr, remote: &str, wildcard: &str) -> bool {
    let remote_t = remote.trim();
    let wild_t = wildcard.trim();
    if remote_t.is_empty() || remote_t.eq_ignore_ascii_case("any") {
        return true;
    }
    if let Ok(cidr) = remote_t.parse::<Ipv4Cidr>() {
        if !wild_t.is_empty() && wild_t.parse::<Ipv4Addr>().is_err() {
            return false;
        }
        return cidr.contains(ip);
    }
    let Ok(rem_ip) = remote_t.parse::<Ipv4Addr>() else {
        return false;
    };
    if wild_t.is_empty() {
        if rem_ip.is_unspecified() {
            return true;
        }
        return ip == rem_ip;
    }
    let Ok(wild_ip) = wild_t.parse::<Ipv4Addr>() else {
        return false;
    };
    let mask = !u32::from(wild_ip);
    (u32::from(ip) & mask) == (u32::from(rem_ip) & mask)
}
