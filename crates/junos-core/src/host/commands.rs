use std::net::{Ipv4Addr, Ipv6Addr};

use crate::engine::SimEngine;
use crate::host::apps::{list_remote_files, resolve_hostname, resolve_hostname_v6, transfer_file};
use crate::host::state::{HostState, HostStaticRoute, Ipv4ConfigMode, Ipv6ConfigMode};
use crate::model::{ArpEntry, DeviceId, Ipv4Cidr, Ipv6Cidr, MacAddr, Topology};
use crate::packet::ServiceProto;

#[derive(Debug, Clone)]
pub struct RemoteSessionTarget {
    pub device_id: DeviceId,
    pub proto: ServiceProto,
    pub username: String,
}

#[derive(Debug, Clone, Default)]
pub struct PcCommandOutcome {
    pub output: String,
    pub clear_screen: bool,
    pub remote_session: Option<RemoteSessionTarget>,
}

impl PcCommandOutcome {
    fn text(s: impl Into<String>) -> Self {
        Self {
            output: s.into(),
            clear_screen: false,
            remote_session: None,
        }
    }
}

pub fn execute_pc_command(
    topo: &mut Topology,
    engine: &mut SimEngine,
    dev_id: DeviceId,
    raw: &str,
) -> String {
    execute_pc_command_full(topo, engine, dev_id, raw).output
}

pub fn execute_pc_command_full(
    topo: &mut Topology,
    engine: &mut SimEngine,
    dev_id: DeviceId,
    raw: &str,
) -> PcCommandOutcome {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return PcCommandOutcome::default();
    }

    // Handle simple redirection: echo <text> > <file>
    if let Some((left, right)) = trimmed.split_once('>') {
        let left_trim = left.trim();
        if left_trim.to_ascii_lowercase().starts_with("echo") {
            let content = left_trim[4..].trim().trim_matches('"').to_string();
            let filename = right.trim();
            if filename.is_empty() {
                return PcCommandOutcome::text("The syntax of the command is incorrect.");
            }
            if let Some(h) = topo
                .devices
                .get_mut(&dev_id)
                .and_then(|d| d.host.as_mut())
            {
                h.files.insert(filename.to_string(), format!("{content}\n"));
            }
            return PcCommandOutcome::text(String::new());
        }
    }

    let parts: Vec<&str> = trimmed.split_whitespace().collect();
    let cmd = parts[0].to_ascii_lowercase();
    let args = &parts[1..];

    match cmd.as_str() {
        "cls" | "clear" => PcCommandOutcome {
            output: String::new(),
            clear_screen: true,
            remote_session: None,
        },
        "help" | "?" => PcCommandOutcome::text(
            [
                "LiteJunosLab PC Command Prompt — Supported Commands:",
                "  ipconfig [/?|/all|/release|/renew|/flushdns|/displaydns|/registerdns|/setip|/dns]",
                "  ipv6config [/?|/all|/release|/renew|/setip]",
                "  ping [-n count] [-l size] [-i ttl] [-4|-6] <ip|host>",
                "  tracert [-h max_hops] <ip|host>   (alias: traceroute)",
                "  arp [-a | -d [*|<ip>] | -s <ip> <mac>]",
                "  nslookup <hostname> [dns-server]",
                "  netstat [-a | -n | -r | -s]",
                "  route [print | add <net> mask <mask> <gw> | delete <net>]",
                "  ssh [-l user] <ip|host>    telnet <ip|host> [port]",
                "  tftp <host> get|put <file> ftp <host> [ls|get|put <file>]",
                "  dir / ls, type / cat <file>, del / rm <file>, echo <txt> > <file>",
                "  hostname, whoami, ver, cls / clear",
            ]
            .join("\n"),
        ),
        "hostname" => {
            let name = topo
                .devices
                .get(&dev_id)
                .map(|d| d.name.clone())
                .unwrap_or_else(|| "PC".into());
            PcCommandOutcome::text(name)
        }
        "whoami" => {
            let name = topo
                .devices
                .get(&dev_id)
                .map(|d| d.name.to_ascii_lowercase())
                .unwrap_or_else(|| "pc".into());
            PcCommandOutcome::text(format!("{name}\\user"))
        }
        "ver" => PcCommandOutcome::text("LiteJunosLab Workstation OS [Version 1.0 (Packet-Tracer Parity)]"),
        "ipconfig" => PcCommandOutcome::text(cmd_ipconfig(topo, engine, dev_id, args)),
        "ipv6config" => PcCommandOutcome::text(cmd_ipv6config(topo, engine, dev_id, args)),
        "arp" => PcCommandOutcome::text(cmd_arp(topo, dev_id, args)),
        "ping" => PcCommandOutcome::text(cmd_ping(topo, engine, dev_id, args)),
        "tracert" | "traceroute" => PcCommandOutcome::text(cmd_tracert(topo, engine, dev_id, args)),
        "nslookup" => PcCommandOutcome::text(cmd_nslookup(topo, engine, dev_id, args)),
        "netstat" => PcCommandOutcome::text(cmd_netstat(topo, dev_id, args)),
        "route" => PcCommandOutcome::text(cmd_route(topo, dev_id, args)),
        "ssh" => cmd_ssh(topo, engine, dev_id, args),
        "telnet" => cmd_telnet(topo, engine, dev_id, args),
        "tftp" => PcCommandOutcome::text(cmd_tftp(topo, engine, dev_id, args)),
        "ftp" => PcCommandOutcome::text(cmd_ftp(topo, engine, dev_id, args)),
        "dir" | "ls" => PcCommandOutcome::text(cmd_dir(topo, dev_id)),
        "type" | "cat" => PcCommandOutcome::text(cmd_type(topo, dev_id, args)),
        "del" | "rm" => PcCommandOutcome::text(cmd_del(topo, dev_id, args)),
        "echo" => PcCommandOutcome::text(args.join(" ")),
        other => PcCommandOutcome::text(format!(
            "'{other}' is not recognized as an internal or external command.\nType 'help' for a list of supported commands."
        )),
    }
}

fn cmd_ipconfig(
    topo: &mut Topology,
    engine: &mut SimEngine,
    dev_id: DeviceId,
    args: &[&str],
) -> String {
    if args.is_empty() {
        return format_ipconfig_summary(topo, dev_id, false);
    }

    let flag = args[0].to_ascii_lowercase();
    match flag.as_str() {
        "/?" | "-?" | "-h" | "--help" | "/help" => [
            "USAGE:",
            "   ipconfig [/all | /release | /renew | /flushdns | /displaydns |",
            "             /registerdns | /setip <ip/prefix> [gateway] | /dns <ip>]",
            "",
            "Options:",
            "   /?            Display this help message",
            "   /all          Display full configuration information",
            "   /release      Release the IPv4 address for the DHCP-configured adapter",
            "   /renew        Renew the IPv4 address for the DHCP-configured adapter",
            "   /flushdns     Purge the DNS Resolver cache",
            "   /displaydns   Display the contents of the DNS Resolver cache",
            "   /registerdns  Refresh DHCP leases and re-register DNS names",
            "   /setip        Assign static IPv4 CIDR and optional default gateway",
            "   /dns          Set primary IPv4 DNS server address",
        ]
        .join("\n"),
        "/all" | "-all" => format_ipconfig_summary(topo, dev_id, true),
        "/flushdns" | "-flushdns" => {
            if let Some(h) = topo.devices.get_mut(&dev_id).and_then(|d| d.host.as_mut()) {
                h.dns_cache.clear();
                h.ipv6_dns_cache.clear();
            }
            "Windows IP Configuration\n\nSuccessfully flushed the DNS Resolver Cache.".into()
        }
        "/displaydns" | "-displaydns" => {
            let Some(h) = topo.devices.get(&dev_id).and_then(|d| d.host.as_ref()) else {
                return "Host state missing.".into();
            };
            if h.dns_cache.is_empty() && h.ipv6_dns_cache.is_empty() {
                return "Windows IP Configuration\n\nDNS Resolver Cache is empty.".into();
            }
            let mut out = String::from("Windows IP Configuration\n\n");
            for (host, ip) in &h.dns_cache {
                out.push_str(&format!(
                    "    {host}\n    ----------------------------------------\n    Record Type . . . . . : 1 (A)\n    A (Host) Record . . . : {ip}\n\n"
                ));
            }
            for (host, ip6) in &h.ipv6_dns_cache {
                out.push_str(&format!(
                    "    {host}\n    ----------------------------------------\n    Record Type . . . . . : 28 (AAAA)\n    AAAA Record . . . . . : {ip6}\n\n"
                ));
            }
            out
        }
        "/registerdns" | "-registerdns" => {
            let (name, dns_ip, v4, v6) = {
                let Some(dev) = topo.devices.get(&dev_id) else {
                    return "Device not found".into();
                };
                let h = dev.host.as_ref();
                (
                    dev.name.clone(),
                    h.and_then(|x| x.dns),
                    h.and_then(|x| x.eth0_ip.map(|c| c.addr)),
                    h.and_then(|x| x.eth0_ipv6.map(|c| c.addr)),
                )
            };
            if let Some(dns) = dns_ip {
                let _ = engine.run_dns_register(topo, dev_id, dns, &name, v4, v6);
            }
            "Windows IP Configuration\n\nRegistration of the DNS resource records for all adapters of this computer has been initiated. Any errors will be reported in the Event Viewer in 15 minutes.".into()
        }
        "/release" | "-release" => {
            let is_dhcp = topo
                .devices
                .get(&dev_id)
                .and_then(|d| d.host.as_ref())
                .is_some_and(|h| h.ipv4_mode == Ipv4ConfigMode::Dhcp);
            if !is_dhcp {
                return "Windows IP Configuration\n\nAn error occurred while releasing interface eth0 : DHCP is not enabled on this adapter (static mode).".into();
            }
            let msg = engine.run_dhcp_release(topo, dev_id);
            format!("{msg}\n\n{}", format_ipconfig_summary(topo, dev_id, false))
        }
        "/renew" | "-renew" => {
            let is_dhcp = topo
                .devices
                .get(&dev_id)
                .and_then(|d| d.host.as_ref())
                .is_some_and(|h| h.ipv4_mode == Ipv4ConfigMode::Dhcp);
            if !is_dhcp {
                return "Windows IP Configuration\n\nAn error occurred while renewing interface eth0 : DHCP is not enabled on this adapter. Switch to DHCP in IP Configuration first.".into();
            }
            match engine.run_dhcp_renew(topo, dev_id) {
                Ok(_) => format_ipconfig_summary(topo, dev_id, false),
                Err(e) => format!("Windows IP Configuration\n\nAn error occurred while renewing interface eth0 : {e}"),
            }
        }
        "/setip" | "-setip" => {
            let Some(cidr_str) = args.get(1) else {
                return "Usage: ipconfig /setip <ip/prefix> [gateway]".into();
            };
            let Ok(cidr) = cidr_str.parse::<Ipv4Cidr>() else {
                return format!("Invalid IPv4 CIDR '{cidr_str}'. Example: 10.0.10.10/24");
            };
            let gw = if let Some(gw_str) = args.get(2) {
                let Ok(parsed) = gw_str.parse::<Ipv4Addr>() else {
                    return format!("Invalid gateway IP '{gw_str}'");
                };
                Some(parsed)
            } else {
                None
            };
            if let Some(dev) = topo.devices.get_mut(&dev_id) {
                if let Some(h) = &mut dev.host {
                    h.ipv4_mode = Ipv4ConfigMode::Static;
                    h.eth0_ip = Some(cidr);
                    if gw.is_some() {
                        h.gateway = gw;
                    }
                    h.dhcp_server_ip = None;
                }
                HostState::apply_to_device_interfaces(dev);
            }
            format_ipconfig_summary(topo, dev_id, false)
        }
        "/dns" | "-dns" => {
            let Some(ip_str) = args.get(1) else {
                return "Usage: ipconfig /dns <ip>".into();
            };
            let Ok(ip) = ip_str.parse::<Ipv4Addr>() else {
                return format!("Invalid DNS IP '{ip_str}'");
            };
            if let Some(h) = topo.devices.get_mut(&dev_id).and_then(|d| d.host.as_mut()) {
                h.dns = Some(ip);
            }
            format!("Primary DNS server set to {ip}.")
        }
        _ => "Error: unrecognized or incomplete command line.\nType 'ipconfig /?' for usage.".into(),
    }
}

fn format_ipconfig_summary(topo: &Topology, dev_id: DeviceId, all: bool) -> String {
    let Some(dev) = topo.devices.get(&dev_id) else {
        return "Device not found".into();
    };
    let host = dev.host.as_ref();
    let mut out = String::from("Windows IP Configuration\n\n");

    if all {
        out.push_str(&format!("   Host Name . . . . . . . . . . . . : {}\n", dev.name));
        out.push_str("   Primary Dns Suffix  . . . . . . . : lab.local\n");
        out.push_str("   Node Type . . . . . . . . . . . . : Hybrid\n");
        out.push_str("   IP Routing Enabled. . . . . . . . : No\n\n");
    }

    for (title, if_name) in [
        ("Ethernet adapter eth0:", "eth0"),
        ("Wireless LAN adapter wlan0:", "wlan0"),
    ] {
        let Some(iface) = dev.interfaces.get(if_name) else {
            continue;
        };
        out.push_str(&format!("{title}\n\n"));
        if !iface.is_up() {
            out.push_str("   Media State . . . . . . . . . . . : Media disconnected\n");
        }
        if all {
            out.push_str(&format!(
                "   Physical Address. . . . . . . . . : {}\n",
                iface.mac.to_windows_dash_string()
            ));
            let dhcp_str = if if_name == "eth0"
                && host.is_some_and(|h| h.ipv4_mode == Ipv4ConfigMode::Dhcp)
            {
                "Yes"
            } else {
                "No"
            };
            out.push_str(&format!("   DHCP Enabled. . . . . . . . . . . : {dhcp_str}\n"));
        }
        if let Some(cidr) = iface.ipv4.first() {
            let mask = Ipv4Addr::from(cidr.mask());
            out.push_str(&format!("   IPv4 Address. . . . . . . . . . . : {}\n", cidr.addr));
            out.push_str(&format!("   Subnet Mask . . . . . . . . . . . : {mask}\n"));
        } else if iface.is_up() {
            out.push_str("   IPv4 Address. . . . . . . . . . . : (unassigned)\n");
        }
        if let Some(v6) = iface.ipv6.iter().find(|c| !c.addr.is_unicast_link_local()) {
            out.push_str(&format!("   IPv6 Address. . . . . . . . . . . : {v6}\n"));
        }
        if let Some(ll) = iface.ipv6.iter().find(|c| c.addr.is_unicast_link_local()) {
            out.push_str(&format!("   Link-local IPv6 Address . . . . . : {ll}\n"));
        }
        if iface.is_up() {
            if let Some(gw) = host.and_then(|h| h.gateway) {
                out.push_str(&format!("   Default Gateway . . . . . . . . . : {gw}\n"));
            }
            if let Some(gw6) = host.and_then(|h| h.ipv6_gateway) {
                out.push_str(&format!("   IPv6 Default Gateway. . . . . . . : {gw6}\n"));
            }
        }
        if all {
            if if_name == "eth0" {
                if let Some(srv) = host.and_then(|h| h.dhcp_server_ip) {
                    out.push_str(&format!("   DHCP Server . . . . . . . . . . . : {srv}\n"));
                }
            }
            if let Some(dns) = host.and_then(|h| h.dns) {
                out.push_str(&format!("   DNS Servers . . . . . . . . . . . : {dns}\n"));
            }
            if if_name == "wlan0" {
                if let Some(ssid) = host.and_then(|h| h.wlan_ssid.as_ref()) {
                    out.push_str(&format!("   Connected SSID. . . . . . . . . . : {ssid}\n"));
                }
            }
        }
        out.push('\n');
    }

    out
}

fn cmd_ipv6config(
    topo: &mut Topology,
    engine: &mut SimEngine,
    dev_id: DeviceId,
    args: &[&str],
) -> String {
    if let Some(flag) = args.first() {
        match flag.to_ascii_lowercase().as_str() {
            "/?" | "-?" | "/help" => {
                return [
                    "USAGE:",
                    "   ipv6config [/all | /release | /renew | /setip <ipv6/prefix> [gateway]]",
                ]
                .join("\n");
            }
            "/all" => return format_ipconfig_summary(topo, dev_id, true),
            "/release" => {
                if let Some(dev) = topo.devices.get_mut(&dev_id) {
                    if let Some(h) = &mut dev.host {
                        h.eth0_ipv6 = None;
                        h.ipv6_gateway = None;
                    }
                    HostState::apply_to_device_interfaces(dev);
                }
            }
            "/renew" => {
                if let Some(dev) = topo.devices.get_mut(&dev_id) {
                    if let Some(h) = &mut dev.host {
                        h.ipv6_mode = Ipv6ConfigMode::AutoSlaac;
                    }
                    HostState::apply_to_device_interfaces(dev);
                }
                if let Err(e) = engine.run_ipv6_slaac_or_dhcpv6(topo, dev_id) {
                    return format!("IPv6 SLAAC/DHCPv6 failed: {e}");
                }
            }
            "/setip" => {
                let Some(c_str) = args.get(1) else {
                    return "Usage: ipv6config /setip <ipv6/prefix> [gateway]".into();
                };
                let Ok(cidr) = c_str.parse::<Ipv6Cidr>() else {
                    return format!("Invalid IPv6 CIDR '{c_str}'");
                };
                let gw = args.get(2).and_then(|s| s.parse::<Ipv6Addr>().ok());
                if let Some(dev) = topo.devices.get_mut(&dev_id) {
                    if let Some(h) = &mut dev.host {
                        h.ipv6_mode = Ipv6ConfigMode::Static;
                        h.eth0_ipv6 = Some(cidr);
                        if gw.is_some() {
                            h.ipv6_gateway = gw;
                        }
                    }
                    HostState::apply_to_device_interfaces(dev);
                }
            }
            _ => return "Invalid ipv6config option. Type 'ipv6config /?' for usage.".into(),
        }
    }

    let Some(dev) = topo.devices.get(&dev_id) else {
        return "Device not found".into();
    };
    let mut out = String::from("IPv6 Configuration\n\n");
    for if_name in ["eth0", "wlan0"] {
        if let Some(iface) = dev.interfaces.get(if_name) {
            out.push_str(&format!("Interface {if_name}:\n"));
            for v6 in &iface.ipv6 {
                out.push_str(&format!("   IPv6 Address: {v6}\n"));
            }
            if iface.ipv6.is_empty() {
                out.push_str(&format!("   Link-Local  : {}\n", iface.mac.link_local_ipv6()));
            }
        }
    }
    if let Some(gw) = dev.default_ipv6_gateway() {
        out.push_str(&format!("   IPv6 Gateway: {gw}\n"));
    }
    out
}

fn cmd_arp(topo: &mut Topology, dev_id: DeviceId, args: &[&str]) -> String {
    if args.is_empty() || args[0] == "/?" || args[0] == "-?" {
        return [
            "Displays and modifies the IP-to-Physical address translation tables used by ARP.",
            "  arp -a                 Display current ARP entries",
            "  arp -d [* | <ip>]      Delete all or specified ARP entry",
            "  arp -s <ip> <mac>      Add a static ARP entry",
        ]
        .join("\n");
    }

    match args[0].to_ascii_lowercase().as_str() {
        "-a" | "/a" => {
            let Some(dev) = topo.devices.get(&dev_id) else {
                return "Device not found".into();
            };
            if dev.arp_table.is_empty() {
                return "No ARP Entries Found.".into();
            }
            let mut out = format!(
                "{:<16} {:<19} {}\n",
                "Internet Address", "Physical Address", "Interface"
            );
            for e in dev.arp_table.values() {
                out.push_str(&format!(
                    "{:<16} {:<19} {}\n",
                    e.ip.to_string(),
                    e.mac.to_windows_dash_string().to_ascii_lowercase(),
                    e.interface
                ));
            }
            out
        }
        "-d" | "/d" => {
            let Some(dev) = topo.devices.get_mut(&dev_id) else {
                return "Device not found".into();
            };
            if let Some(&target) = args.get(1) {
                if target == "*" {
                    dev.arp_table.clear();
                    return "ARP cache cleared.".into();
                }
                let Ok(ip) = target.parse::<Ipv4Addr>() else {
                    return format!("Invalid IP address: {target}");
                };
                if dev.arp_table.remove(&ip).is_some() {
                    return format!("Deleted ARP entry for {ip}.");
                }
                return format!("No ARP entry found for {ip}.");
            }
            dev.arp_table.clear();
            "ARP cache cleared.".into()
        }
        "-s" | "/s" => {
            if args.len() < 3 {
                return "Usage: arp -s <ip> <mac>".into();
            }
            let Ok(ip) = args[1].parse::<Ipv4Addr>() else {
                return format!("Invalid IPv4 address: {}", args[1]);
            };
            let normalized = args[2].replace('-', ":");
            let Ok(mac) = normalized.parse::<MacAddr>() else {
                return format!("Invalid MAC address: {}", args[2]);
            };
            if let Some(dev) = topo.devices.get_mut(&dev_id) {
                dev.arp_table.insert(
                    ip,
                    ArpEntry {
                        ip,
                        mac,
                        interface: "eth0".into(),
                    },
                );
            }
            format!("Added static ARP entry: {ip} -> {mac}")
        }
        _ => "Invalid ARP flag. Type 'arp /?' for usage.".into(),
    }
}

fn cmd_ping(
    topo: &mut Topology,
    engine: &mut SimEngine,
    dev_id: DeviceId,
    args: &[&str],
) -> String {
    if args.is_empty() || args.contains(&"/?") {
        return [
            "Usage: ping [-t] [-n count] [-l size] [-i ttl] [-4|-6] target_name",
        ]
        .join("\n");
    }

    let mut count = 4u16;
    let mut ttl = 64u8;
    let mut force_v6 = false;
    let mut target: Option<&str> = None;
    let mut i = 0;

    while i < args.len() {
        match args[i].to_ascii_lowercase().as_str() {
            "-n" => {
                if let Some(v) = args.get(i + 1).and_then(|s| s.parse::<u16>().ok()) {
                    count = v.clamp(1, 20);
                }
                i += 2;
            }
            "-t" => {
                count = 8;
                i += 1;
            }
            "-l" => {
                i += 2;
            }
            "-i" => {
                if let Some(v) = args.get(i + 1).and_then(|s| s.parse::<u8>().ok()) {
                    ttl = v.max(1);
                }
                i += 2;
            }
            "-4" => {
                force_v6 = false;
                i += 1;
            }
            "-6" => {
                force_v6 = true;
                i += 1;
            }
            _ => {
                let tok = args[i];
                if target.is_none() {
                    target = Some(tok);
                } else if let Ok(c) = tok.parse::<u16>() {
                    count = c.clamp(1, 20);
                }
                i += 1;
            }
        }
    }

    let Some(t) = target else {
        return "Ping request could not find target host.".into();
    };

    if force_v6 || t.contains(':') {
        let dst6 = match resolve_hostname_v6(topo, engine, dev_id, t) {
            Ok(ip) => ip,
            Err(e) => return format!("Ping request could not find host {t}. ({e})"),
        };
        let res = engine.run_ping_v6(topo, dev_id, dst6, count);
        return res.lines.join("\n");
    }

    let dst4 = match resolve_hostname(topo, engine, dev_id, t) {
        Ok(ip) => ip,
        Err(e) => return format!("Ping request could not find host {t}. ({e})"),
    };
    let res = engine.run_ping_with_ttl(topo, dev_id, dst4, count, ttl);
    res.lines.join("\n")
}

fn cmd_tracert(
    topo: &mut Topology,
    engine: &mut SimEngine,
    dev_id: DeviceId,
    args: &[&str],
) -> String {
    if args.is_empty() || args.contains(&"/?") {
        return "Usage: tracert [-d] [-h maximum_hops] target_name".into();
    }
    let mut max_hops = 15u8;
    let mut target: Option<&str> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].to_ascii_lowercase().as_str() {
            "-h" => {
                if let Some(v) = args.get(i + 1).and_then(|s| s.parse::<u8>().ok()) {
                    max_hops = v.clamp(1, 30);
                }
                i += 2;
            }
            "-d" => i += 1,
            _ => {
                target = Some(args[i]);
                i += 1;
            }
        }
    }
    let Some(t) = target else {
        return "Usage: tracert <target>".into();
    };

    if t.contains(':') {
        let dst6 = match resolve_hostname_v6(topo, engine, dev_id, t) {
            Ok(ip) => ip,
            Err(e) => return format!("Unable to resolve target system name {t}: {e}"),
        };
        let res = engine.run_traceroute_v6(topo, dev_id, dst6, max_hops);
        let mut out = format!("Tracing route to {t} [{dst6}] over a maximum of {max_hops} hops:\n\n");
        for hop in res.hops {
            match hop.responder {
                Some(ip) => out.push_str(&format!(" {:>2}  {ip}  {:.2} ms\n", hop.ttl, hop.rtt_ms)),
                None => out.push_str(&format!(" {:>2}  * * *  Request timed out.\n", hop.ttl)),
            }
        }
        return out;
    }

    let dst4 = match resolve_hostname(topo, engine, dev_id, t) {
        Ok(ip) => ip,
        Err(e) => return format!("Unable to resolve target system name {t}: {e}"),
    };
    let res = engine.run_traceroute(topo, dev_id, dst4, max_hops);
    let mut out = format!("Tracing route to {t} [{dst4}] over a maximum of {max_hops} hops:\n\n");
    for hop in res.hops {
        match hop.responder {
            Some(ip) => out.push_str(&format!(" {:>2}  {ip}  {:.2} ms\n", hop.ttl, hop.rtt_ms)),
            None => out.push_str(&format!(" {:>2}  * * *  Request timed out.\n", hop.ttl)),
        }
    }
    out.push_str("\nTrace complete.");
    out
}

fn cmd_nslookup(
    topo: &mut Topology,
    engine: &mut SimEngine,
    dev_id: DeviceId,
    args: &[&str],
) -> String {
    let Some(&domain) = args.first() else {
        return "Usage: nslookup <hostname> [dns-server-ip]".into();
    };
    let dns_ip = if let Some(&srv) = args.get(1) {
        let Ok(ip) = srv.parse::<Ipv4Addr>() else {
            return format!("Invalid DNS server address: {srv}");
        };
        ip
    } else {
        match topo
            .devices
            .get(&dev_id)
            .and_then(|d| d.host.as_ref())
            .and_then(|h| h.dns)
        {
            Some(ip) => ip,
            None => return "*** No DNS server configured on this PC.".into(),
        }
    };

    let mut out = format!("Server:  dns-server\nAddress:  {dns_ip}\n\n");
    match engine.run_dns_query(topo, dev_id, dns_ip, domain) {
        Ok((v4, v6)) => {
            if let Some(ip4) = v4 {
                if let Some(h) = topo.devices.get_mut(&dev_id).and_then(|d| d.host.as_mut()) {
                    h.dns_cache.insert(domain.to_string(), ip4);
                }
                out.push_str(&format!("Name:    {domain}\nAddress: {ip4}\n"));
            }
            if let Some(ip6) = v6 {
                if let Some(h) = topo.devices.get_mut(&dev_id).and_then(|d| d.host.as_mut()) {
                    h.ipv6_dns_cache.insert(domain.to_string(), ip6);
                }
                out.push_str(&format!("Name:    {domain}\nAddress: {ip6}\n"));
            }
            if v4.is_none() && v6.is_none() {
                out.push_str(&format!("*** dns-server can't find {domain}: Non-existent domain"));
            }
            out
        }
        Err(e) => format!("{out}*** Request to {dns_ip} failed: {e}"),
    }
}

fn cmd_netstat(topo: &Topology, dev_id: DeviceId, args: &[&str]) -> String {
    let flag = args.first().map(|s| s.to_ascii_lowercase()).unwrap_or_default();
    if flag == "/?" {
        return "Usage: netstat [-a] [-n] [-r] [-s]".into();
    }
    if flag == "-r" {
        return cmd_route_print(topo, dev_id);
    }
    let Some(dev) = topo.devices.get(&dev_id) else {
        return "Device not found".into();
    };
    if flag == "-s" {
        let (rx, tx): (u64, u64) = dev
            .interfaces
            .values()
            .fold((0, 0), |(r, t), i| (r + i.rx_frames, t + i.tx_frames));
        return format!(
            "Interface Statistics:\n  Frames Received = {rx}\n  Frames Sent     = {tx}\n  ARP Cache Size  = {}",
            dev.arp_table.len()
        );
    }

    let local_ip = dev
        .primary_l3_ips()
        .first()
        .map(|(_, c)| c.addr.to_string())
        .unwrap_or_else(|| "0.0.0.0".into());
    let mut out = String::from("Active Connections\n\n  Proto  Local Address          Foreign Address        State\n");
    if let Some(h) = &dev.host {
        if h.services.http_enabled {
            out.push_str(&format!("  TCP    {local_ip}:80       0.0.0.0:0              LISTENING\n"));
        }
        if h.services.ftp_enabled {
            out.push_str(&format!("  TCP    {local_ip}:21       0.0.0.0:0              LISTENING\n"));
        }
        if h.services.mail_enabled {
            out.push_str(&format!("  TCP    {local_ip}:25       0.0.0.0:0              LISTENING\n"));
            out.push_str(&format!("  TCP    {local_ip}:110      0.0.0.0:0              LISTENING\n"));
        }
        if h.services.dns_enabled {
            out.push_str(&format!("  UDP    {local_ip}:53       *:*                    \n"));
        }
        if h.services.dhcp.enabled {
            out.push_str(&format!("  UDP    {local_ip}:67       *:*                    \n"));
        }
        if h.services.tftp_enabled {
            out.push_str(&format!("  UDP    {local_ip}:69       *:*                    \n"));
        }
    }
    if out.lines().count() <= 3 {
        out.push_str("  (no active listening sockets; enable Local Services to listen)\n");
    }
    out
}

fn cmd_route(topo: &mut Topology, dev_id: DeviceId, args: &[&str]) -> String {
    let Some(&sub) = args.first() else {
        return "Usage: route [print | add <dest> mask <mask> <gw> | delete <dest>]".into();
    };
    match sub.to_ascii_lowercase().as_str() {
        "print" => cmd_route_print(topo, dev_id),
        "add" => {
            // route add <dest> mask <mask> <gw>
            if args.len() < 5 || !args[2].eq_ignore_ascii_case("mask") {
                return "Usage: route add <dest> mask <netmask> <gateway>".into();
            }
            let Ok(dest_ip) = args[1].parse::<Ipv4Addr>() else {
                return format!("Invalid destination: {}", args[1]);
            };
            let Ok(mask_ip) = args[3].parse::<Ipv4Addr>() else {
                return format!("Invalid mask: {}", args[3]);
            };
            let Ok(gw) = args[4].parse::<Ipv4Addr>() else {
                return format!("Invalid gateway: {}", args[4]);
            };
            let mask_u32 = u32::from(mask_ip);
            let leading = mask_u32.leading_ones();
            let valid_mask = if leading == 0 {
                mask_u32 == 0
            } else {
                mask_u32 == (!0u32).checked_shl(32 - leading).unwrap_or(0)
            };
            if !valid_mask {
                return format!("Invalid non-contiguous netmask: {}", args[3]);
            }
            let prefix_len = leading as u8;
            let cidr = Ipv4Cidr {
                addr: dest_ip,
                prefix_len,
            };
            if let Some(dev) = topo.devices.get_mut(&dev_id) {
                if let Some(h) = &mut dev.host {
                    h.host_routes.push(HostStaticRoute {
                        dest: cidr,
                        gateway: gw,
                        metric: 1,
                    });
                }
                HostState::apply_to_device_interfaces(dev);
            }
            " OK!".into()
        }
        "delete" => {
            let Some(&dest_s) = args.get(1) else {
                return "Usage: route delete <dest>".into();
            };
            let Ok(dest_ip) = dest_s.parse::<Ipv4Addr>() else {
                return format!("Invalid destination: {dest_s}");
            };
            if let Some(dev) = topo.devices.get_mut(&dev_id) {
                if let Some(h) = &mut dev.host {
                    h.host_routes.retain(|r| r.dest.addr != dest_ip);
                }
                HostState::apply_to_device_interfaces(dev);
            }
            " OK!".into()
        }
        _ => "Usage: route [print | add <dest> mask <mask> <gw> | delete <dest>]".into(),
    }
}

fn cmd_route_print(topo: &Topology, dev_id: DeviceId) -> String {
    let Some(dev) = topo.devices.get(&dev_id) else {
        return "Device not found".into();
    };
    let mut out = String::from(
        "===========================================================================\n\
         IPv4 Route Table\n\
         ===========================================================================\n\
         Network Destination        Netmask          Gateway       Interface  Metric\n",
    );
    if let Some(gw) = dev.default_gateway() {
        let local_ip = dev
            .primary_l3_ips()
            .first()
            .map(|(_, c)| c.addr.to_string())
            .unwrap_or_else(|| "On-link".into());
        out.push_str(&format!(
            "          0.0.0.0          0.0.0.0  {:>15}  {:>14}      1\n",
            gw.to_string(),
            local_ip
        ));
    }
    for (_, cidr) in dev.primary_l3_ips() {
        let mask = Ipv4Addr::from(cidr.mask());
        out.push_str(&format!(
            "  {:>15}  {:>15}          On-link  {:>14}      1\n",
            cidr.network().to_string(),
            mask.to_string(),
            cidr.addr.to_string()
        ));
    }
    if let Some(h) = &dev.host {
        for r in &h.host_routes {
            let mask = Ipv4Addr::from(r.dest.mask());
            out.push_str(&format!(
                "  {:>15}  {:>15}  {:>15}  {:>14}  {:>5}\n",
                r.dest.network().to_string(),
                mask.to_string(),
                r.gateway.to_string(),
                "eth0",
                r.metric
            ));
        }
    }
    out
}

fn cmd_ssh(
    topo: &mut Topology,
    engine: &mut SimEngine,
    dev_id: DeviceId,
    args: &[&str],
) -> PcCommandOutcome {
    let mut user = "lab".to_string();
    let mut target: Option<&str> = None;
    let mut i = 0;
    while i < args.len() {
        if args[i] == "-l" {
            if let Some(&u) = args.get(i + 1) {
                user = u.to_string();
            }
            i += 2;
        } else {
            target = Some(args[i]);
            i += 1;
        }
    }
    let Some(t) = target else {
        return PcCommandOutcome::text("Usage: ssh [-l username] <ip|hostname>");
    };
    let dst_ip = match resolve_hostname(topo, engine, dev_id, t) {
        Ok(ip) => ip,
        Err(e) => return PcCommandOutcome::text(e),
    };
    match engine.probe_service(
        topo,
        dev_id,
        dst_ip,
        ServiceProto::Ssh,
        22,
        &format!("SSH-2.0 user={user}"),
    ) {
        Ok((target_id, msg)) => {
            let is_junos = topo.devices.get(&target_id).is_some_and(|d| d.kind.is_junos());
            if is_junos {
                PcCommandOutcome {
                    output: format!("Connected via SSH to {dst_ip} (type 'exit' to close SSH session)."),
                    clear_screen: false,
                    remote_session: Some(RemoteSessionTarget {
                        device_id: target_id,
                        proto: ServiceProto::Ssh,
                        username: user,
                    }),
                }
            } else {
                PcCommandOutcome::text(msg)
            }
        }
        Err(e) => PcCommandOutcome::text(format!("ssh: connect to host {dst_ip} port 22: {e}")),
    }
}

fn cmd_telnet(
    topo: &mut Topology,
    engine: &mut SimEngine,
    dev_id: DeviceId,
    args: &[&str],
) -> PcCommandOutcome {
    let Some(&t) = args.first() else {
        return PcCommandOutcome::text("Usage: telnet <ip|hostname> [port]");
    };
    let port = args
        .get(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(23);
    let dst_ip = match resolve_hostname(topo, engine, dev_id, t) {
        Ok(ip) => ip,
        Err(e) => return PcCommandOutcome::text(e),
    };
    match engine.probe_service(
        topo,
        dev_id,
        dst_ip,
        ServiceProto::Telnet,
        port,
        "TELNET OPEN",
    ) {
        Ok((target_id, msg)) => {
            let is_junos = topo.devices.get(&target_id).is_some_and(|d| d.kind.is_junos());
            if is_junos && port == 23 {
                PcCommandOutcome {
                    output: format!("Connected via Telnet to {dst_ip} (type 'exit' to close session)."),
                    clear_screen: false,
                    remote_session: Some(RemoteSessionTarget {
                        device_id: target_id,
                        proto: ServiceProto::Telnet,
                        username: "lab".into(),
                    }),
                }
            } else {
                PcCommandOutcome::text(msg)
            }
        }
        Err(e) => PcCommandOutcome::text(format!("Trying {dst_ip}...\n% Connection failed: {e}")),
    }
}

fn cmd_tftp(
    topo: &mut Topology,
    engine: &mut SimEngine,
    dev_id: DeviceId,
    args: &[&str],
) -> String {
    if args.len() < 3 {
        return "Usage: tftp <host> <get|put> <filename>".into();
    }
    let host = args[0];
    let op = args[1].to_ascii_lowercase();
    let file = args[2];
    let is_put = match op.as_str() {
        "put" => true,
        "get" => false,
        _ => return "Usage: tftp <host> <get|put> <filename>".into(),
    };
    match transfer_file(topo, engine, dev_id, host, ServiceProto::Tftp, is_put, file) {
        Ok(msg) | Err(msg) => msg,
    }
}

fn cmd_ftp(
    topo: &mut Topology,
    engine: &mut SimEngine,
    dev_id: DeviceId,
    args: &[&str],
) -> String {
    if args.is_empty() {
        return "Usage: ftp <host> [ls | get <filename> | put <filename>]".into();
    }
    let host = args[0];
    let op = args.get(1).map(|s| s.to_ascii_lowercase()).unwrap_or_else(|| "ls".into());
    match op.as_str() {
        "ls" | "dir" => match list_remote_files(topo, engine, dev_id, host) {
            Ok(files) => {
                if files.is_empty() {
                    "Remote FTP directory is empty.".into()
                } else {
                    format!("FTP Directory on {host}:\n  {}", files.join("\n  "))
                }
            }
            Err(e) => e,
        },
        "get" | "put" => {
            let Some(&file) = args.get(2) else {
                return format!("Usage: ftp {host} {op} <filename>");
            };
            match transfer_file(topo, engine, dev_id, host, ServiceProto::Ftp, op == "put", file) {
                Ok(msg) | Err(msg) => msg,
            }
        }
        _ => "Usage: ftp <host> [ls | get <filename> | put <filename>]".into(),
    }
}

fn cmd_dir(topo: &Topology, dev_id: DeviceId) -> String {
    let Some(h) = topo.devices.get(&dev_id).and_then(|d| d.host.as_ref()) else {
        return "Device not found".into();
    };
    if h.files.is_empty() {
        return "Directory of C:\\Users\\lab\n\n  0 File(s)".into();
    }
    let mut out = String::from("Directory of C:\\Users\\lab\n\n");
    for (name, content) in &h.files {
        out.push_str(&format!("  {:>8}  {name}\n", content.len()));
    }
    out.push_str(&format!("\n  {} File(s)", h.files.len()));
    out
}

fn cmd_type(topo: &Topology, dev_id: DeviceId, args: &[&str]) -> String {
    let Some(&fname) = args.first() else {
        return "The syntax of the command is incorrect.".into();
    };
    let Some(h) = topo.devices.get(&dev_id).and_then(|d| d.host.as_ref()) else {
        return "Device not found".into();
    };
    h.files
        .get(fname)
        .cloned()
        .unwrap_or_else(|| format!("The system cannot find the file specified: {fname}"))
}

fn cmd_del(topo: &mut Topology, dev_id: DeviceId, args: &[&str]) -> String {
    let Some(&fname) = args.first() else {
        return "The syntax of the command is incorrect.".into();
    };
    let Some(h) = topo.devices.get_mut(&dev_id).and_then(|d| d.host.as_mut()) else {
        return "Device not found".into();
    };
    if h.files.remove(fname).is_some() {
        format!("Deleted '{fname}'.")
    } else {
        format!("Could not find '{fname}'.")
    }
}
