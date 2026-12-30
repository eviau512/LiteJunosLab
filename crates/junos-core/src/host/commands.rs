use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::engine::SimEngine;
use crate::host::apps::{
    insert_dns_cache_v4, insert_dns_cache_v6, list_remote_files, query_dns_v6, resolve_hostname,
    resolve_hostname_v6, transfer_file, validate_junos_remote_access,
};
use crate::host::state::{HostState, HostStaticRoute, Ipv4ConfigMode, Ipv6ConfigMode};
use crate::model::{ArpEntry, Device, DeviceId, Ipv4Cidr, Ipv6Cidr, MacAddr, Topology};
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

/// Returns `"eth0"` if `eth0` is link-up, else `"wlan0"` if `wlan0` is link-up, else `"eth0"`.
fn active_host_interface(dev: &Device) -> &'static str {
    if dev.interfaces.get("eth0").is_some_and(|i| i.is_up()) {
        "eth0"
    } else if dev.interfaces.get("wlan0").is_some_and(|i| i.is_up()) {
        "wlan0"
    } else {
        "eth0"
    }
}

/// Splits a command line into arguments while respecting `"..."` and `'...'` quoted spans.
fn tokenize_args(input: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_token = false;
    let mut quote: Option<char> = None;

    for ch in input.chars() {
        match quote {
            Some(q) => {
                if ch == q {
                    quote = None;
                } else {
                    current.push(ch);
                }
            }
            None => {
                if ch == '"' || ch == '\'' {
                    quote = Some(ch);
                    in_token = true;
                } else if ch.is_whitespace() {
                    if in_token {
                        tokens.push(std::mem::take(&mut current));
                        in_token = false;
                    }
                } else {
                    current.push(ch);
                    in_token = true;
                }
            }
        }
    }
    if in_token {
        tokens.push(current);
    }
    tokens
}

fn unquote_outer(s: &str) -> String {
    let t = s.trim();
    if t.len() >= 2
        && ((t.starts_with('"') && t.ends_with('"')) || (t.starts_with('\'') && t.ends_with('\'')))
    {
        t[1..t.len() - 1].to_string()
    } else {
        t.to_string()
    }
}

/// Handles `echo` with quote-aware `>` (overwrite) and `>>` (append) redirection,
/// as well as plain `echo` preserving internal whitespace.
fn handle_echo_command(topo: &mut Topology, dev_id: DeviceId, after_echo: &str) -> PcCommandOutcome {
    let payload = after_echo.trim_start();
    let mut quote: Option<char> = None;
    let mut redir: Option<(usize, bool)> = None;

    let bytes = payload.as_bytes();
    let mut idx = 0;
    while idx < bytes.len() {
        let ch = payload[idx..].chars().next().unwrap();
        let ch_len = ch.len_utf8();
        match quote {
            Some(q) => {
                if ch == q {
                    quote = None;
                }
            }
            None => {
                if ch == '"' || ch == '\'' {
                    quote = Some(ch);
                } else if ch == '>' {
                    let append = idx + 1 < bytes.len() && bytes[idx + 1] == b'>';
                    redir = Some((idx, append));
                    break;
                }
            }
        }
        idx += ch_len;
    }

    if let Some((pos, append)) = redir {
        let content_raw = payload[..pos].trim_end();
        let content = unquote_outer(content_raw);
        let right = if append {
            &payload[pos + 2..]
        } else {
            &payload[pos + 1..]
        };
        let filename = unquote_outer(right);
        if filename.is_empty() {
            return PcCommandOutcome::text("The syntax of the command is incorrect.");
        }
        if let Some(h) = topo
            .devices
            .get_mut(&dev_id)
            .and_then(|d| d.host.as_mut())
        {
            if append {
                h.files
                    .entry(filename)
                    .and_modify(|existing| {
                        if !existing.is_empty() && !existing.ends_with('\n') {
                            existing.push('\n');
                        }
                        existing.push_str(&format!("{content}\n"));
                    })
                    .or_insert_with(|| format!("{content}\n"));
            } else {
                h.files.insert(filename, format!("{content}\n"));
            }
        }
        return PcCommandOutcome::text(String::new());
    }

    PcCommandOutcome::text(payload)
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

    // Match exact command token "echo" before generic tokenization so internal whitespace
    // and quote-aware `>` / `>>` redirection are preserved accurately.
    let first_tok_end = trimmed.find(char::is_whitespace).unwrap_or(trimmed.len());
    let first_tok = &trimmed[..first_tok_end];
    if first_tok.eq_ignore_ascii_case("echo") {
        return handle_echo_command(topo, dev_id, &trimmed[first_tok_end..]);
    }

    let owned_parts = tokenize_args(trimmed);
    if owned_parts.is_empty() {
        return PcCommandOutcome::default();
    }
    let parts: Vec<&str> = owned_parts.iter().map(String::as_str).collect();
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
                "  tracert [-d] [-h max_hops] [-4|-6] <ip|host>   (alias: traceroute)",
                "  arp [-a | -d [*|<ip>] | -s <ip> <mac>]",
                "  nslookup <hostname> [dns-server]",
                "  netstat [-a | -n | -r | -s]",
                "  route [print | add <net> mask <mask> <gw> | delete <net> [mask <mask>]]",
                "  ssh [-l user] [-p port] [user@]<ip|host>    telnet <ip|host> [port]",
                "  tftp <host> get|put <file> ftp <host> [ls|get|put <file>]",
                "  dir / ls, type / cat <file>, del / rm <file>, echo <txt> >|>> <file>",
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
        "/?" | "-?" | "-h" | "--help" | "/help" => {
            if args.len() > 1 {
                return "Error: unrecognized or incomplete command line.\nType 'ipconfig /?' for usage.".into();
            }
            [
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
            .join("\n")
        }
        "/all" | "-all" => {
            if args.len() > 1 {
                return "Error: unrecognized or incomplete command line.\nType 'ipconfig /?' for usage.".into();
            }
            format_ipconfig_summary(topo, dev_id, true)
        }
        "/flushdns" | "-flushdns" => {
            if args.len() > 1 {
                return "Error: unrecognized or incomplete command line.\nType 'ipconfig /?' for usage.".into();
            }
            if let Some(h) = topo.devices.get_mut(&dev_id).and_then(|d| d.host.as_mut()) {
                h.dns_cache.clear();
                h.ipv6_dns_cache.clear();
            }
            "Windows IP Configuration\n\nSuccessfully flushed the DNS Resolver Cache.".into()
        }
        "/displaydns" | "-displaydns" => {
            if args.len() > 1 {
                return "Error: unrecognized or incomplete command line.\nType 'ipconfig /?' for usage.".into();
            }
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
            if args.len() > 1 {
                return "Error: unrecognized or incomplete command line.\nType 'ipconfig /?' for usage.".into();
            }
            let (name, dns_ip, v4, v6) = {
                let Some(dev) = topo.devices.get(&dev_id) else {
                    return "Device not found".into();
                };
                let active_if = active_host_interface(dev);
                let h = dev.host.as_ref();
                let (v4, v6) = if active_if == "wlan0" {
                    (
                        h.and_then(|x| x.wlan_ip.or(x.eth0_ip).map(|c| c.addr)),
                        h.and_then(|x| x.wlan_ipv6.or(x.eth0_ipv6).map(|c| c.addr)),
                    )
                } else {
                    (
                        h.and_then(|x| x.eth0_ip.or(x.wlan_ip).map(|c| c.addr)),
                        h.and_then(|x| x.eth0_ipv6.or(x.wlan_ipv6).map(|c| c.addr)),
                    )
                };
                (dev.name.clone(), h.and_then(|x| x.dns), v4, v6)
            };
            let Some(dns) = dns_ip else {
                return "Windows IP Configuration\n\nRegistration of the DNS resource records failed: No DNS server configured on this adapter.".into();
            };
            if v4.is_none() && v6.is_none() {
                return "Windows IP Configuration\n\nRegistration of the DNS resource records failed: No IP address assigned on active adapter.".into();
            }
            match engine.run_dns_register(topo, dev_id, dns, &name, v4, v6) {
                Ok(msg) => format!(
                    "Windows IP Configuration\n\nRegistration of the DNS resource records for all adapters of this computer has been initiated. ({msg})"
                ),
                Err(e) => format!(
                    "Windows IP Configuration\n\nRegistration of the DNS resource records failed: {e}"
                ),
            }
        }
        "/release" | "-release" => {
            if args.len() > 1 {
                return "Error: unrecognized or incomplete command line.\nType 'ipconfig /?' for usage.".into();
            }
            let (is_dhcp, active_if) = topo
                .devices
                .get(&dev_id)
                .map(|d| {
                    (
                        d.host
                            .as_ref()
                            .is_some_and(|h| h.ipv4_mode == Ipv4ConfigMode::Dhcp),
                        active_host_interface(d),
                    )
                })
                .unwrap_or((false, "eth0"));
            if !is_dhcp {
                return format!(
                    "Windows IP Configuration\n\nAn error occurred while releasing interface {active_if} : DHCP is not enabled on this adapter (static mode)."
                );
            }
            let msg = engine.run_dhcp_release(topo, dev_id);
            format!("{msg}\n\n{}", format_ipconfig_summary(topo, dev_id, false))
        }
        "/renew" | "-renew" => {
            if args.len() > 1 {
                return "Error: unrecognized or incomplete command line.\nType 'ipconfig /?' for usage.".into();
            }
            let (is_dhcp, active_if) = topo
                .devices
                .get(&dev_id)
                .map(|d| {
                    (
                        d.host
                            .as_ref()
                            .is_some_and(|h| h.ipv4_mode == Ipv4ConfigMode::Dhcp),
                        active_host_interface(d),
                    )
                })
                .unwrap_or((false, "eth0"));
            if !is_dhcp {
                return format!(
                    "Windows IP Configuration\n\nAn error occurred while renewing interface {active_if} : DHCP is not enabled on this adapter. Switch to DHCP in IP Configuration first."
                );
            }
            match engine.run_dhcp_renew(topo, dev_id) {
                Ok(_) => format_ipconfig_summary(topo, dev_id, false),
                Err(e) => format!(
                    "Windows IP Configuration\n\nAn error occurred while renewing interface {active_if} : {e}"
                ),
            }
        }
        "/setip" | "-setip" => {
            if args.len() < 2 || args.len() > 3 {
                return "Usage: ipconfig /setip <ip/prefix> [gateway]".into();
            }
            let cidr_str = args[1];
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
                let target_if = active_host_interface(dev);
                let other_up_cidr = if target_if == "wlan0" {
                    dev.interfaces
                        .get("eth0")
                        .filter(|i| i.is_up())
                        .and_then(|i| i.ipv4.first().copied())
                } else {
                    dev.interfaces
                        .get("wlan0")
                        .filter(|i| i.is_up())
                        .and_then(|i| i.ipv4.first().copied())
                };
                if let Some(h) = &mut dev.host {
                    h.ipv4_mode = Ipv4ConfigMode::Static;
                    if target_if == "wlan0" {
                        h.wlan_ip = Some(cidr);
                    } else {
                        h.eth0_ip = Some(cidr);
                    }
                    if let Some(new_gw) = gw {
                        h.gateway = Some(new_gw);
                    } else if let Some(old_gw) = h.gateway {
                        let still_reachable = cidr.same_subnet(old_gw)
                            || other_up_cidr.is_some_and(|c| c.same_subnet(old_gw));
                        if !still_reachable {
                            h.gateway = None;
                        }
                    }
                    h.dhcp_server_ip = None;
                }
                HostState::apply_to_device_interfaces(dev);
            }
            format_ipconfig_summary(topo, dev_id, false)
        }
        "/dns" | "-dns" => {
            if args.len() != 2 {
                return "Usage: ipconfig /dns <ip>".into();
            }
            let ip_str = args[1];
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
    let active_if = active_host_interface(dev);
    let mut out = String::from("Windows IP Configuration\n\n");

    if all {
        let dns_suffix = host
            .and_then(|h| {
                let d = h.services.mail_domain.trim();
                if !d.is_empty() && d != "lab.local" {
                    Some(d)
                } else {
                    h.email_config
                        .email_address
                        .split_once('@')
                        .map(|(_, dom)| dom.trim())
                        .filter(|dom| !dom.is_empty())
                }
            })
            .unwrap_or("lab.local");
        out.push_str(&format!("   Host Name . . . . . . . . . . . . : {}\n", dev.name));
        out.push_str(&format!("   Primary Dns Suffix  . . . . . . . : {dns_suffix}\n"));
        out.push_str("   Node Type . . . . . . . . . . . . : Hybrid\n");
        out.push_str("   IP Routing Enabled. . . . . . . . : No\n\n");
    }

    // Determine which up interface owns the IPv4 / IPv6 gateway and DNS servers
    let gw_v4_owner = host.and_then(|h| h.gateway).map(|gw| {
        ["eth0", "wlan0"]
            .into_iter()
            .find(|&n| {
                dev.interfaces
                    .get(n)
                    .is_some_and(|i| i.is_up() && i.ipv4.iter().any(|c| c.same_subnet(gw)))
            })
            .unwrap_or(active_if)
    });
    let gw_v6_owner = host.and_then(|h| h.ipv6_gateway).map(|gw6| {
        if gw6.is_unicast_link_local() {
            active_if
        } else {
            ["eth0", "wlan0"]
                .into_iter()
                .find(|&n| {
                    dev.interfaces.get(n).is_some_and(|i| {
                        i.is_up()
                            && i.ipv6
                                .iter()
                                .any(|c| !c.addr.is_unicast_link_local() && c.same_subnet(gw6))
                    })
                })
                .unwrap_or(active_if)
        }
    });
    let dns_v4_owner = host.and_then(|h| h.dns).map(|dns4| {
        ["eth0", "wlan0"]
            .into_iter()
            .find(|&n| {
                dev.interfaces
                    .get(n)
                    .is_some_and(|i| i.is_up() && i.ipv4.iter().any(|c| c.same_subnet(dns4)))
            })
            .or(gw_v4_owner)
            .unwrap_or(active_if)
    });
    let dns_v6_owner = host.and_then(|h| h.ipv6_dns).map(|dns6| {
        ["eth0", "wlan0"]
            .into_iter()
            .find(|&n| {
                dev.interfaces.get(n).is_some_and(|i| {
                    i.is_up()
                        && i.ipv6
                            .iter()
                            .any(|c| !c.addr.is_unicast_link_local() && c.same_subnet(dns6))
                })
            })
            .or(gw_v6_owner)
            .unwrap_or(active_if)
    });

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
            let dhcp_str = if if_name == active_if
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
            if gw_v4_owner == Some(if_name) {
                if let Some(gw) = host.and_then(|h| h.gateway) {
                    out.push_str(&format!("   Default Gateway . . . . . . . . . : {gw}\n"));
                }
            }
            if gw_v6_owner == Some(if_name) {
                if let Some(gw6) = host.and_then(|h| h.ipv6_gateway) {
                    out.push_str(&format!("   IPv6 Default Gateway. . . . . . . : {gw6}\n"));
                }
            }
            if all {
                if if_name == active_if {
                    if let Some(srv) = host.and_then(|h| h.dhcp_server_ip) {
                        out.push_str(&format!("   DHCP Server . . . . . . . . . . . : {srv}\n"));
                    }
                }
                let show_v4_dns = (dns_v4_owner == Some(if_name))
                    .then(|| host.and_then(|h| h.dns))
                    .flatten();
                let show_v6_dns = (dns_v6_owner == Some(if_name))
                    .then(|| host.and_then(|h| h.ipv6_dns))
                    .flatten();
                match (show_v4_dns, show_v6_dns) {
                    (Some(d4), Some(d6)) => {
                        out.push_str(&format!("   DNS Servers . . . . . . . . . . . : {d4}\n"));
                        out.push_str(&format!("                                       {d6}\n"));
                    }
                    (Some(d4), None) => {
                        out.push_str(&format!("   DNS Servers . . . . . . . . . . . : {d4}\n"));
                    }
                    (None, Some(d6)) => {
                        out.push_str(&format!("   DNS Servers . . . . . . . . . . . : {d6}\n"));
                    }
                    (None, None) => {}
                }
            }
        }
        if all && if_name == "wlan0" {
            if let Some(ssid) = host.and_then(|h| h.wlan_ssid.as_ref()) {
                out.push_str(&format!("   Connected SSID. . . . . . . . . . : {ssid}\n"));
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
                    let target_if = active_host_interface(dev);
                    if let Some(h) = &mut dev.host {
                        if target_if == "wlan0" {
                            h.wlan_ipv6 = None;
                        } else {
                            h.eth0_ipv6 = None;
                        }
                        h.ipv6_gateway = None;
                    }
                    HostState::apply_to_device_interfaces(dev);
                }
            }
            "/renew" => {
                let prev_mode = topo
                    .devices
                    .get(&dev_id)
                    .and_then(|d| d.host.as_ref())
                    .map(|h| h.ipv6_mode)
                    .unwrap_or(Ipv6ConfigMode::Static);
                if let Some(dev) = topo.devices.get_mut(&dev_id) {
                    if let Some(h) = &mut dev.host {
                        if h.ipv6_mode == Ipv6ConfigMode::Static {
                            h.ipv6_mode = Ipv6ConfigMode::AutoSlaac;
                        }
                    }
                    HostState::apply_to_device_interfaces(dev);
                }
                if let Err(e) = engine.run_ipv6_slaac_or_dhcpv6(topo, dev_id) {
                    if let Some(dev) = topo.devices.get_mut(&dev_id) {
                        if let Some(h) = &mut dev.host {
                            h.ipv6_mode = prev_mode;
                        }
                        HostState::apply_to_device_interfaces(dev);
                    }
                    return format!("IPv6 SLAAC/DHCPv6 failed: {e}");
                }
            }
            "/setip" => {
                if args.len() < 2 || args.len() > 3 {
                    return "Usage: ipv6config /setip <ipv6/prefix> [gateway]".into();
                }
                let c_str = args[1];
                let Ok(cidr) = c_str.parse::<Ipv6Cidr>() else {
                    return format!("Invalid IPv6 CIDR '{c_str}'");
                };
                let gw = if let Some(gw_str) = args.get(2) {
                    let Ok(parsed) = gw_str.parse::<Ipv6Addr>() else {
                        return format!("Invalid IPv6 gateway '{gw_str}'");
                    };
                    Some(parsed)
                } else {
                    None
                };
                if let Some(dev) = topo.devices.get_mut(&dev_id) {
                    let target_if = active_host_interface(dev);
                    if let Some(h) = &mut dev.host {
                        h.ipv6_mode = Ipv6ConfigMode::Static;
                        if target_if == "wlan0" {
                            h.wlan_ipv6 = Some(cidr);
                        } else {
                            h.eth0_ipv6 = Some(cidr);
                        }
                        if let Some(new_gw) = gw {
                            h.ipv6_gateway = Some(new_gw);
                        } else if let Some(old_gw) = h.ipv6_gateway {
                            if !old_gw.is_unicast_link_local() && !cidr.same_subnet(old_gw) {
                                h.ipv6_gateway = None;
                            }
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
            if iface.ipv6.is_empty() {
                out.push_str("   (unassigned)\n");
            } else {
                for v6 in &iface.ipv6 {
                    out.push_str(&format!("   IPv6 Address: {v6}\n"));
                }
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
                    dev.arp_cache_by_if.clear();
                    return "ARP cache cleared.".into();
                }
                let Ok(ip) = target.parse::<Ipv4Addr>() else {
                    return format!("Invalid IP address: {target}");
                };
                let removed_legacy = dev.arp_table.remove(&ip).is_some();
                let before_by_if = dev.arp_cache_by_if.len();
                dev.arp_cache_by_if.retain(|(_, e_ip), _| *e_ip != ip);
                if removed_legacy || dev.arp_cache_by_if.len() < before_by_if {
                    return format!("Deleted ARP entry for {ip}.");
                }
                return format!("No ARP entry found for {ip}.");
            }
            dev.arp_table.clear();
            dev.arp_cache_by_if.clear();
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
                let if_name = active_host_interface(dev).to_string();
                dev.arp_cache_by_if.insert((if_name.clone(), ip), mac);
                dev.arp_table.insert(
                    ip,
                    ArpEntry {
                        ip,
                        mac,
                        interface: if_name,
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
        return "Usage: ping [-t] [-f] [-n count] [-l size] [-i ttl] [-4|-6] target_name".into();
    }

    let mut count = 4u16;
    let mut ttl = 64u8;
    let mut data_bytes: Option<u16> = None;
    let mut do_not_fragment = false;
    let mut force_v4 = false;
    let mut force_v6 = false;
    let mut target: Option<&str> = None;
    let mut i = 0;

    while i < args.len() {
        let tok = args[i];
        match tok.to_ascii_lowercase().as_str() {
            "-n" => {
                let Some(val_str) = args.get(i + 1) else {
                    return "Value must be supplied for option -n.".into();
                };
                let Ok(v) = val_str.parse::<u16>() else {
                    return format!("Bad value for option -n: '{val_str}'.");
                };
                if v == 0 {
                    return "Bad value for option -n, valid range is from 1 to 20.".into();
                }
                count = v.clamp(1, 20);
                i += 2;
            }
            "-t" => {
                count = 8;
                i += 1;
            }
            "-f" => {
                do_not_fragment = true;
                i += 1;
            }
            "-l" => {
                let Some(val_str) = args.get(i + 1) else {
                    return "Value must be supplied for option -l.".into();
                };
                let Ok(sz) = val_str.parse::<u16>() else {
                    return format!("Bad value for option -l: '{val_str}'.");
                };
                data_bytes = Some(sz);
                i += 2;
            }
            "-i" => {
                let Some(val_str) = args.get(i + 1) else {
                    return "Value must be supplied for option -i.".into();
                };
                let Ok(v) = val_str.parse::<u8>() else {
                    return format!("Bad value for option -i: '{val_str}'.");
                };
                if v == 0 {
                    return "Bad value for option -i, valid range is from 1 to 255.".into();
                }
                ttl = v;
                i += 2;
            }
            "-4" => {
                force_v4 = true;
                force_v6 = false;
                i += 1;
            }
            "-6" => {
                force_v6 = true;
                force_v4 = false;
                i += 1;
            }
            _ if tok.starts_with('-') => {
                return format!(
                    "Bad option {tok}.\nUsage: ping [-t] [-f] [-n count] [-l size] [-i ttl] [-4|-6] target_name"
                );
            }
            _ => {
                if target.is_none() {
                    target = Some(tok);
                } else if let Ok(c) = tok.parse::<u16>() {
                    if c == 0 {
                        return "Bad count value: must be >= 1.".into();
                    }
                    count = c.clamp(1, 20);
                } else {
                    return format!("Bad parameter {tok}.");
                }
                i += 1;
            }
        }
    }

    let Some(t) = target else {
        return "Ping request could not find target host.".into();
    };

    if force_v6 || (!force_v4 && t.contains(':')) {
        if t.parse::<Ipv4Addr>().is_ok() {
            return format!("Ping request could not find IPv6 host {t}.");
        }
        let dst6 = match resolve_hostname_v6(topo, engine, dev_id, t) {
            Ok(ip) => ip,
            Err(e) => return format!("Ping request could not find host {t}. ({e})"),
        };
        let res = engine.run_ping_v6_with_all_options(
            topo, dev_id, dst6, count, ttl, None, data_bytes,
        );
        return res.lines.join("\n");
    }

    if force_v4 && t.contains(':') {
        return format!("Ping request could not find IPv4 host {t}.");
    }

    let dst4 = match resolve_hostname(topo, engine, dev_id, t) {
        Ok(ip) => ip,
        Err(e) => return format!("Ping request could not find host {t}. ({e})"),
    };
    let opts = crate::engine::PingOptions {
        count,
        ttl,
        data_bytes,
        do_not_fragment,
        ..crate::engine::PingOptions::default()
    };
    let res = engine.run_ping_with_options(topo, dev_id, dst4, &opts);
    res.lines.join("\n")
}

fn cmd_tracert(
    topo: &mut Topology,
    engine: &mut SimEngine,
    dev_id: DeviceId,
    args: &[&str],
) -> String {
    if args.is_empty() || args.contains(&"/?") {
        return "Usage: tracert [-d] [-h maximum_hops] [-4|-6] target_name".into();
    }
    let mut max_hops = 15u8;
    let mut force_v4 = false;
    let mut force_v6 = false;
    let mut target: Option<&str> = None;
    let mut i = 0;
    while i < args.len() {
        let tok = args[i];
        match tok.to_ascii_lowercase().as_str() {
            "-h" => {
                let Some(val_str) = args.get(i + 1) else {
                    return "Value must be supplied for option -h.".into();
                };
                let Ok(v) = val_str.parse::<u8>() else {
                    return format!("Bad value for option -h: '{val_str}'.");
                };
                if v == 0 {
                    return "Bad value for option -h, valid range is from 1 to 30.".into();
                }
                max_hops = v.clamp(1, 30);
                i += 2;
            }
            "-d" => i += 1,
            "-4" => {
                force_v4 = true;
                force_v6 = false;
                i += 1;
            }
            "-6" => {
                force_v6 = true;
                force_v4 = false;
                i += 1;
            }
            _ if tok.starts_with('-') => {
                return format!(
                    "Bad option {tok}.\nUsage: tracert [-d] [-h maximum_hops] [-4|-6] target_name"
                );
            }
            _ => {
                if target.is_some() {
                    return format!("Bad parameter {tok}.");
                }
                target = Some(tok);
                i += 1;
            }
        }
    }
    let Some(t) = target else {
        return "Usage: tracert [-d] [-h maximum_hops] [-4|-6] target_name".into();
    };

    if force_v6 || (!force_v4 && t.contains(':')) {
        if t.parse::<Ipv4Addr>().is_ok() {
            return format!("Unable to resolve IPv6 target system name {t}.");
        }
        let dst6 = match resolve_hostname_v6(topo, engine, dev_id, t) {
            Ok(ip) => ip,
            Err(e) => return format!("Unable to resolve target system name {t}: {e}"),
        };
        let res = engine.run_traceroute_v6(topo, dev_id, dst6, max_hops);
        let mut out =
            format!("Tracing route to {t} [{dst6}] over a maximum of {max_hops} hops:\n\n");
        for hop in res.hops {
            match hop.responder {
                Some(ip) => out.push_str(&format!(" {:>2}  {ip}  {:.2} ms\n", hop.ttl, hop.rtt_ms)),
                None => out.push_str(&format!(" {:>2}  * * *  Request timed out.\n", hop.ttl)),
            }
        }
        out.push_str("\nTrace complete.");
        return out;
    }

    if force_v4 && t.contains(':') {
        return format!("Unable to resolve IPv4 target system name {t}.");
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
    let dns_ip: IpAddr = if let Some(&srv) = args.get(1) {
        let Ok(ip) = srv.parse::<IpAddr>() else {
            return format!("Invalid DNS server address: {srv}");
        };
        ip
    } else {
        let configured = topo
            .devices
            .get(&dev_id)
            .and_then(|d| d.host.as_ref())
            .and_then(|h| {
                h.dns
                    .map(IpAddr::V4)
                    .or_else(|| h.ipv6_dns.map(IpAddr::V6))
            });
        match configured {
            Some(ip) => ip,
            None => return "*** No DNS server configured on this PC.".into(),
        }
    };

    let mut out = format!("Server:  dns-server\nAddress:  {dns_ip}\n\n");
    let query_res = match dns_ip {
        IpAddr::V4(ip4) => engine.run_dns_query(topo, dev_id, ip4, domain),
        IpAddr::V6(ip6) => query_dns_v6(topo, engine, dev_id, ip6, domain),
    };
    match query_res {
        Ok((v4, v6)) => {
            if let Some(ip4) = v4 {
                insert_dns_cache_v4(topo, dev_id, domain, ip4);
                out.push_str(&format!("Name:    {domain}\nAddress: {ip4}\n"));
            }
            if let Some(ip6) = v6 {
                insert_dns_cache_v6(topo, dev_id, domain, ip6);
                out.push_str(&format!("Name:    {domain}\nAddress: {ip6}\n"));
            }
            if v4.is_none() && v6.is_none() {
                out.push_str(&format!(
                    "*** dns-server can't find {domain}: Non-existent domain"
                ));
            }
            out
        }
        Err(e) => format!("{out}*** Request to {dns_ip} failed: {e}"),
    }
}

fn cmd_netstat(topo: &Topology, dev_id: DeviceId, args: &[&str]) -> String {
    let mut show_route = false;
    let mut show_stats = false;

    for &arg in args {
        let low = arg.to_ascii_lowercase();
        if low == "/?" || low == "-?" || low == "--help" || low == "-h" {
            return "Usage: netstat [-a] [-n] [-r] [-s]".into();
        }
        if let Some(flags) = low.strip_prefix('-') {
            if flags.is_empty() {
                return format!("Invalid netstat option '{arg}'.\nUsage: netstat [-a] [-n] [-r] [-s]");
            }
            for ch in flags.chars() {
                match ch {
                    'a' | 'n' => {}
                    'r' => show_route = true,
                    's' => show_stats = true,
                    _ => {
                        return format!(
                            "Invalid netstat option '{arg}'.\nUsage: netstat [-a] [-n] [-r] [-s]"
                        );
                    }
                }
            }
        } else {
            return format!("Invalid netstat option '{arg}'.\nUsage: netstat [-a] [-n] [-r] [-s]");
        }
    }

    if show_route {
        return cmd_route_print(topo, dev_id);
    }
    let Some(dev) = topo.devices.get(&dev_id) else {
        return "Device not found".into();
    };
    if show_stats {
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
    let mut out = String::from(
        "Active Connections\n\n  Proto  Local Address          Foreign Address        State\n",
    );
    if let Some(h) = &dev.host {
        if h.services.http_enabled {
            out.push_str(&format!(
                "  TCP    {local_ip}:80       0.0.0.0:0              LISTENING\n"
            ));
        }
        if h.services.ftp_enabled {
            out.push_str(&format!(
                "  TCP    {local_ip}:21       0.0.0.0:0              LISTENING\n"
            ));
        }
        if h.services.mail_enabled {
            out.push_str(&format!(
                "  TCP    {local_ip}:25       0.0.0.0:0              LISTENING\n"
            ));
            out.push_str(&format!(
                "  TCP    {local_ip}:110      0.0.0.0:0              LISTENING\n"
            ));
        }
        if h.services.dns_enabled {
            out.push_str(&format!(
                "  UDP    {local_ip}:53       *:*                    \n"
            ));
        }
        if h.services.dhcp.enabled {
            out.push_str(&format!(
                "  UDP    {local_ip}:67       *:*                    \n"
            ));
        }
        if h.services.tftp_enabled {
            out.push_str(&format!(
                "  UDP    {local_ip}:69       *:*                    \n"
            ));
        }
        // PC hosts always answer SNMP agent probes on UDP/161
        out.push_str(&format!(
            "  UDP    {local_ip}:161      *:*                    \n"
        ));
    }
    if out.lines().count() <= 3 {
        out.push_str("  (no active listening sockets; enable Local Services to listen)\n");
    }
    out
}

fn parse_contiguous_mask(mask_str: &str) -> Result<u8, String> {
    let Ok(mask_ip) = mask_str.parse::<Ipv4Addr>() else {
        return Err(format!("Invalid mask: {mask_str}"));
    };
    let mask_u32 = u32::from(mask_ip);
    let leading = mask_u32.leading_ones();
    let valid_mask = if leading == 0 {
        mask_u32 == 0
    } else {
        mask_u32 == (!0u32).checked_shl(32 - leading).unwrap_or(0)
    };
    if !valid_mask {
        return Err(format!("Invalid non-contiguous netmask: {mask_str}"));
    }
    Ok(leading as u8)
}

fn cmd_route(topo: &mut Topology, dev_id: DeviceId, args: &[&str]) -> String {
    let Some(&sub) = args.first() else {
        return "Usage: route [print | add <dest> mask <mask> <gw> [metric <n>] | delete <dest> [mask <mask>]]".into();
    };
    match sub.to_ascii_lowercase().as_str() {
        "print" => cmd_route_print(topo, dev_id),
        "add" => {
            // route add <dest> mask <mask> <gw> [metric <n>]
            if args.len() < 5 || !args[2].eq_ignore_ascii_case("mask") {
                return "Usage: route add <dest> mask <netmask> <gateway> [metric <n>]".into();
            }
            let Ok(dest_ip) = args[1].parse::<Ipv4Addr>() else {
                return format!("Invalid destination: {}", args[1]);
            };
            let prefix_len = match parse_contiguous_mask(args[3]) {
                Ok(p) => p,
                Err(e) => return e,
            };
            let Ok(gw) = args[4].parse::<Ipv4Addr>() else {
                return format!("Invalid gateway: {}", args[4]);
            };
            let metric = if args.len() == 5 {
                1u32
            } else if args.len() == 7 && args[5].eq_ignore_ascii_case("metric") {
                match args[6].parse::<u32>() {
                    Ok(m) if m >= 1 => m,
                    _ => return format!("Invalid metric: {}", args[6]),
                }
            } else {
                return "Usage: route add <dest> mask <netmask> <gateway> [metric <n>]".into();
            };

            let cidr = Ipv4Cidr {
                addr: dest_ip,
                prefix_len,
            }
            .network_cidr();
            if let Some(dev) = topo.devices.get_mut(&dev_id) {
                if let Some(h) = &mut dev.host {
                    if let Some(existing) = h
                        .host_routes
                        .iter_mut()
                        .find(|r| r.dest.network_cidr() == cidr)
                    {
                        existing.dest = cidr;
                        existing.gateway = gw;
                        existing.metric = metric;
                    } else {
                        h.host_routes.push(HostStaticRoute {
                            dest: cidr,
                            gateway: gw,
                            metric,
                        });
                    }
                }
                HostState::apply_to_device_interfaces(dev);
            }
            " OK!".into()
        }
        "delete" => {
            let Some(&dest_s) = args.get(1) else {
                return "Usage: route delete <dest> [mask <netmask>]".into();
            };
            let Ok(dest_ip) = dest_s.parse::<Ipv4Addr>() else {
                return format!("Invalid destination: {dest_s}");
            };
            let filter_mask: Option<u8> = if args.len() == 2 {
                None
            } else if args.len() == 4 && args[2].eq_ignore_ascii_case("mask") {
                match parse_contiguous_mask(args[3]) {
                    Ok(p) => Some(p),
                    Err(e) => return e,
                }
            } else {
                return "Usage: route delete <dest> [mask <netmask>]".into();
            };

            let mut removed = false;
            if let Some(dev) = topo.devices.get_mut(&dev_id) {
                if let Some(h) = &mut dev.host {
                    let before = h.host_routes.len();
                    if let Some(prefix_len) = filter_mask {
                        let target_cidr = Ipv4Cidr {
                            addr: dest_ip,
                            prefix_len,
                        }
                        .network_cidr();
                        h.host_routes
                            .retain(|r| r.dest.network_cidr() != target_cidr);
                    } else {
                        h.host_routes
                            .retain(|r| r.dest.network() != dest_ip && r.dest.addr != dest_ip);
                    }
                    removed = h.host_routes.len() < before;
                }
                if removed {
                    HostState::apply_to_device_interfaces(dev);
                }
            }
            if removed {
                " OK!".into()
            } else {
                format!("The route deletion failed: Element not found ({dest_ip}).")
            }
        }
        _ => "Usage: route [print | add <dest> mask <mask> <gw> [metric <n>] | delete <dest> [mask <mask>]]".into(),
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
    let primary_ips = dev.primary_l3_ips();
    let default_if = active_host_interface(dev);
    if let Some(gw) = dev.default_gateway() {
        let local_ip = primary_ips
            .iter()
            .find(|(_, c)| c.same_subnet(gw))
            .or_else(|| primary_ips.first())
            .map(|(_, c)| c.addr.to_string())
            .unwrap_or_else(|| "On-link".into());
        out.push_str(&format!(
            "          0.0.0.0          0.0.0.0  {:>15}  {:>14}      1\n",
            gw.to_string(),
            local_ip
        ));
    }
    for (_, cidr) in &primary_ips {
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
            let egress_if = primary_ips
                .iter()
                .find(|(_, c)| c.same_subnet(r.gateway))
                .map(|(name, _)| name.as_str())
                .unwrap_or(default_if);
            out.push_str(&format!(
                "  {:>15}  {:>15}  {:>15}  {:>14}  {:>5}\n",
                r.dest.network().to_string(),
                mask.to_string(),
                r.gateway.to_string(),
                egress_if,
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
    let usage = "Usage: ssh [-l username] [-p port] [user@]<ip|hostname>";
    if args.is_empty() || args.contains(&"/?") {
        return PcCommandOutcome::text(usage);
    }

    let mut user: Option<String> = None;
    let mut port: u16 = 22;
    let mut target: Option<&str> = None;
    let mut i = 0;

    while i < args.len() {
        let tok = args[i];
        match tok {
            "-l" => {
                let Some(&u) = args.get(i + 1) else {
                    return PcCommandOutcome::text(format!(
                        "ssh: option '-l' requires a username.\n{usage}"
                    ));
                };
                if u.is_empty() || u.starts_with('-') {
                    return PcCommandOutcome::text(format!(
                        "ssh: invalid username '{u}'.\n{usage}"
                    ));
                }
                user = Some(u.to_string());
                i += 2;
            }
            "-p" => {
                let Some(&p_str) = args.get(i + 1) else {
                    return PcCommandOutcome::text(format!(
                        "ssh: option '-p' requires a port number.\n{usage}"
                    ));
                };
                let Ok(p) = p_str.parse::<u16>() else {
                    return PcCommandOutcome::text(format!("ssh: invalid port '{p_str}'."));
                };
                if p == 0 {
                    return PcCommandOutcome::text(format!("ssh: invalid port '{p_str}'."));
                }
                port = p;
                i += 2;
            }
            _ if tok.starts_with('-') => {
                return PcCommandOutcome::text(format!("ssh: unknown option '{tok}'.\n{usage}"));
            }
            _ => {
                if target.is_some() {
                    return PcCommandOutcome::text(usage);
                }
                target = Some(tok);
                i += 1;
            }
        }
    }

    let Some(t) = target else {
        return PcCommandOutcome::text(usage);
    };

    let host = if let Some((u, h)) = t.split_once('@') {
        if u.is_empty() || h.is_empty() {
            return PcCommandOutcome::text(format!("ssh: invalid target '{t}'.\n{usage}"));
        }
        if user.is_none() {
            user = Some(u.to_string());
        }
        h
    } else {
        t
    };

    let user = user.unwrap_or_else(|| "lab".to_string());

    let dst_ip = match resolve_hostname(topo, engine, dev_id, host) {
        Ok(ip) => ip,
        Err(e) => return PcCommandOutcome::text(e),
    };
    match engine.probe_service(
        topo,
        dev_id,
        dst_ip,
        ServiceProto::Ssh,
        port,
        &format!("SSH-2.0 user={user}"),
    ) {
        Ok((target_id, msg)) => {
            if let Some(target_dev) = topo.devices.get(&target_id) {
                if target_dev.kind.is_junos() {
                    match validate_junos_remote_access(target_dev, ServiceProto::Ssh, Some(&user)) {
                        Ok(banner) => {
                            let mut out = String::new();
                            if let Some(b) = banner {
                                out.push_str(&b);
                                out.push('\n');
                            }
                            out.push_str(&format!(
                                "Connected via SSH to {dst_ip} (type 'exit' to close SSH session)."
                            ));
                            PcCommandOutcome {
                                output: out,
                                clear_screen: false,
                                remote_session: Some(RemoteSessionTarget {
                                    device_id: target_id,
                                    proto: ServiceProto::Ssh,
                                    username: user,
                                }),
                            }
                        }
                        Err(err) => PcCommandOutcome::text(format!(
                            "ssh: connect to host {dst_ip} port {port}: {err}"
                        )),
                    }
                } else {
                    PcCommandOutcome::text(msg)
                }
            } else {
                PcCommandOutcome::text(msg)
            }
        }
        Err(e) => PcCommandOutcome::text(format!("ssh: connect to host {dst_ip} port {port}: {e}")),
    }
}

fn cmd_telnet(
    topo: &mut Topology,
    engine: &mut SimEngine,
    dev_id: DeviceId,
    args: &[&str],
) -> PcCommandOutcome {
    let usage = "Usage: telnet [-l username] <ip|hostname> [port]";
    if args.is_empty() || args.contains(&"/?") {
        return PcCommandOutcome::text(usage);
    }

    let mut user = "lab".to_string();
    let mut rest = args;
    if rest[0] == "-l" {
        let Some(&u) = rest.get(1) else {
            return PcCommandOutcome::text(format!(
                "telnet: option '-l' requires a username.\n{usage}"
            ));
        };
        if u.is_empty() || u.starts_with('-') {
            return PcCommandOutcome::text(format!("telnet: invalid username '{u}'.\n{usage}"));
        }
        user = u.to_string();
        rest = &rest[2..];
    }

    if rest.is_empty() || rest.len() > 2 || rest[0].starts_with('-') {
        return PcCommandOutcome::text(usage);
    }
    let t = rest[0];
    let port = if let Some(&p_str) = rest.get(1) {
        let Ok(p) = p_str.parse::<u16>() else {
            return PcCommandOutcome::text(format!("telnet: invalid port '{p_str}'"));
        };
        if p == 0 {
            return PcCommandOutcome::text(format!("telnet: invalid port '{p_str}'"));
        }
        p
    } else {
        23
    };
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
            if let Some(target_dev) = topo.devices.get(&target_id) {
                if target_dev.kind.is_junos() && port == 23 {
                    match validate_junos_remote_access(target_dev, ServiceProto::Telnet, Some(&user))
                    {
                        Ok(banner) => {
                            let mut out = String::new();
                            if let Some(b) = banner {
                                out.push_str(&b);
                                out.push('\n');
                            }
                            out.push_str(&format!(
                                "Connected via Telnet to {dst_ip} (type 'exit' to close session)."
                            ));
                            PcCommandOutcome {
                                output: out,
                                clear_screen: false,
                                remote_session: Some(RemoteSessionTarget {
                                    device_id: target_id,
                                    proto: ServiceProto::Telnet,
                                    username: user,
                                }),
                            }
                        }
                        Err(err) => PcCommandOutcome::text(format!(
                            "Trying {dst_ip}...\n% Connection failed: {err}"
                        )),
                    }
                } else {
                    PcCommandOutcome::text(msg)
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
    let op = args
        .get(1)
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_else(|| "ls".into());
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
    if args.is_empty() {
        return "The syntax of the command is incorrect.".into();
    }
    let Some(h) = topo.devices.get(&dev_id).and_then(|d| d.host.as_ref()) else {
        return "Device not found".into();
    };
    let joined = if args.len() > 1 {
        args.join(" ")
    } else {
        args[0].to_string()
    };
    h.files
        .get(&joined)
        .or_else(|| h.files.get(args[0]))
        .cloned()
        .unwrap_or_else(|| format!("The system cannot find the file specified: {joined}"))
}

fn cmd_del(topo: &mut Topology, dev_id: DeviceId, args: &[&str]) -> String {
    if args.is_empty() {
        return "The syntax of the command is incorrect.".into();
    }
    let Some(h) = topo.devices.get_mut(&dev_id).and_then(|d| d.host.as_mut()) else {
        return "Device not found".into();
    };
    let joined = if args.len() > 1 {
        args.join(" ")
    } else {
        args[0].to_string()
    };
    if h.files.remove(&joined).is_some() {
        format!("Deleted '{joined}'.")
    } else if args.len() > 1 && h.files.remove(args[0]).is_some() {
        format!("Deleted '{}'.", args[0])
    } else {
        format!("Could not find '{joined}'.")
    }
}
