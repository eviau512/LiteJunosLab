use std::net::{Ipv4Addr, Ipv6Addr};

use crate::engine::{HttpProbeResult, SimEngine};
use crate::host::state::{
    evaluate_ipv6_firewall, EmailMessage, FirewallAction, FirewallProto,
};
use crate::model::{Device, DeviceId, SwitchPortMode, Topology};
use crate::packet::ServiceProto;

#[derive(Debug, Clone)]
pub enum BrowserFetchResult {
    AcDashboard {
        ac_id: DeviceId,
        ac_name: String,
    },
    WebPage {
        server_name: String,
        title: String,
        body: String,
        status_code: u16,
    },
    Error(String),
}

pub(crate) fn insert_dns_cache_v4(topo: &mut Topology, src_dev: DeviceId, host: &str, ip: Ipv4Addr) {
    let key = host.trim().to_ascii_lowercase();
    if let Some(h) = topo
        .devices
        .get_mut(&src_dev)
        .and_then(|d| d.host.as_mut())
    {
        h.dns_cache.retain(|k, _| !k.eq_ignore_ascii_case(&key));
        h.dns_cache.insert(key, ip);
    }
}

pub(crate) fn insert_dns_cache_v6(topo: &mut Topology, src_dev: DeviceId, host: &str, ip: Ipv6Addr) {
    let key = host.trim().to_ascii_lowercase();
    if let Some(h) = topo
        .devices
        .get_mut(&src_dev)
        .and_then(|d| d.host.as_mut())
    {
        h.ipv6_dns_cache
            .retain(|k, _| !k.eq_ignore_ascii_case(&key));
        h.ipv6_dns_cache.insert(key, ip);
    }
}

fn lookup_dns_cache_v4(topo: &Topology, src_dev: DeviceId, host: &str) -> Option<Ipv4Addr> {
    let h = topo.devices.get(&src_dev).and_then(|d| d.host.as_ref())?;
    let low = host.to_ascii_lowercase();
    h.dns_cache.get(&low).copied().or_else(|| {
        h.dns_cache
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(host))
            .map(|(_, &ip)| ip)
    })
}

fn lookup_dns_cache_v6(topo: &Topology, src_dev: DeviceId, host: &str) -> Option<Ipv6Addr> {
    let h = topo.devices.get(&src_dev).and_then(|d| d.host.as_ref())?;
    let low = host.to_ascii_lowercase();
    h.ipv6_dns_cache.get(&low).copied().or_else(|| {
        h.ipv6_dns_cache
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(host))
            .map(|(_, &ip)| ip)
    })
}

fn own_v4_ip(dev: &Device) -> Ipv4Addr {
    dev.primary_l3_ips()
        .first()
        .map(|(_, c)| c.addr)
        .or_else(|| {
            dev.host
                .as_ref()
                .and_then(|h| h.eth0_ip.or(h.wlan_ip).map(|c| c.addr))
        })
        .unwrap_or(Ipv4Addr::LOCALHOST)
}

fn own_v6_ip(dev: &Device) -> Ipv6Addr {
    let ips = dev.primary_l3_ipv6s();
    ips.iter()
        .find(|(_, c)| !c.addr.is_unicast_link_local())
        .or_else(|| ips.first())
        .map(|(_, c)| c.addr)
        .or_else(|| {
            dev.host
                .as_ref()
                .and_then(|h| h.eth0_ipv6.or(h.wlan_ipv6).map(|c| c.addr))
        })
        .unwrap_or(Ipv6Addr::LOCALHOST)
}

/// Queries an IPv6 DNS server after validating IPv6 reachability and target DNS/firewall state.
pub(crate) fn query_dns_v6(
    topo: &mut Topology,
    engine: &mut SimEngine,
    src_dev: DeviceId,
    dns_ip6: Ipv6Addr,
    hostname: &str,
) -> Result<(Option<Ipv4Addr>, Option<Ipv6Addr>), String> {
    // Local / loopback DNS server on the querying device itself
    let is_self = dns_ip6.is_loopback()
        || topo.devices.get(&src_dev).is_some_and(|d| {
            d.primary_l3_ipv6s()
                .iter()
                .any(|(_, c)| c.addr == dns_ip6)
        });

    let target_id = if is_self {
        src_dev
    } else {
        let trace_before = engine.trace_log.len();
        let ping_res = engine.run_ping_v6(topo, src_dev, dns_ip6, 1);

        let found_id = topo
            .devices
            .values()
            .find(|d| {
                d.primary_l3_ipv6s()
                    .iter()
                    .any(|(_, c)| c.addr == dns_ip6)
            })
            .map(|d| d.id);

        if ping_res.received == 0 {
            // Allow proceeding only if the probe actually reached the target host and was merely
            // dropped by the target's ICMPv6 host firewall (UDP/53 may still be allowed).
            let reached_target_icmp_fw = found_id.is_some_and(|tid| {
                engine.trace_log[trace_before..].iter().any(|rec| {
                    rec.device_id == tid
                        && rec
                            .dropped_reason
                            .as_deref()
                            .is_some_and(|r| r.contains("Firewall"))
                })
            });
            if !reached_target_icmp_fw {
                return Err(format!("DNS request to {dns_ip6} timed out"));
            }
        }

        let Some(tid) = found_id else {
            return Err(format!("DNS request to {dns_ip6} timed out"));
        };

        // Check IPv6 host firewall on target for UDP/53
        let src_v6 = topo
            .devices
            .get(&src_dev)
            .map(own_v6_ip)
            .unwrap_or(Ipv6Addr::UNSPECIFIED);
        if let Some(target_host) = topo.devices.get(&tid).and_then(|d| d.host.as_ref()) {
            if target_host.ipv6_firewall_enabled {
                if let Some((rule_id, FirewallAction::Deny)) = evaluate_ipv6_firewall(
                    &target_host.ipv6_firewall_rules,
                    src_v6,
                    FirewallProto::Udp,
                    None,
                    Some(53),
                ) {
                    return Err(format!(
                        "DNS query to {dns_ip6} blocked by IPv6 firewall rule #{rule_id}"
                    ));
                }
            }
        }
        tid
    };

    let Some(target_host) = topo.devices.get(&target_id).and_then(|d| d.host.as_ref()) else {
        return Err(format!("DNS service unavailable on {dns_ip6}"));
    };
    if !target_host.services.dns_enabled {
        return Err(format!("DNS service disabled on {dns_ip6}"));
    }
    let rec = target_host
        .services
        .dns_records
        .iter()
        .find(|r| r.hostname.eq_ignore_ascii_case(hostname));
    Ok(rec.map(|r| (r.ipv4, r.ipv6)).unwrap_or((None, None)))
}

pub fn resolve_hostname(
    topo: &mut Topology,
    engine: &mut SimEngine,
    src_dev: DeviceId,
    target: &str,
) -> Result<Ipv4Addr, String> {
    let trimmed = target.trim();
    if trimmed.is_empty() {
        return Err("Empty hostname".into());
    }
    if let Ok(ip) = trimmed.parse::<Ipv4Addr>() {
        return Ok(ip);
    }
    if trimmed.eq_ignore_ascii_case("localhost") {
        return Ok(Ipv4Addr::LOCALHOST);
    }
    if let Some(dev) = topo.devices.get(&src_dev) {
        if dev.name.eq_ignore_ascii_case(trimmed) {
            return Ok(own_v4_ip(dev));
        }
    }
    if let Some(cached) = lookup_dns_cache_v4(topo, src_dev, trimmed) {
        return Ok(cached);
    }

    let (dns_v4, dns_v6) = topo
        .devices
        .get(&src_dev)
        .and_then(|d| d.host.as_ref())
        .map(|h| (h.dns, h.ipv6_dns))
        .unwrap_or((None, None));

    let v4 = if let Some(dns_ip) = dns_v4 {
        let (v4, _) = engine.run_dns_query(topo, src_dev, dns_ip, trimmed)?;
        v4
    } else if let Some(dns_ip6) = dns_v6 {
        let (v4, _) = query_dns_v6(topo, engine, src_dev, dns_ip6, trimmed)?;
        v4
    } else {
        return Err(format!(
            "Host Name Unresolved: no DNS server configured for '{trimmed}'"
        ));
    };

    let resolved = v4.ok_or_else(|| format!("DNS record for '{trimmed}' has no A record"))?;
    insert_dns_cache_v4(topo, src_dev, trimmed, resolved);
    Ok(resolved)
}

pub fn resolve_hostname_v6(
    topo: &mut Topology,
    engine: &mut SimEngine,
    src_dev: DeviceId,
    target: &str,
) -> Result<Ipv6Addr, String> {
    let trimmed = target.trim();
    if trimmed.is_empty() {
        return Err("Empty hostname".into());
    }
    if let Ok(ip) = trimmed.parse::<Ipv6Addr>() {
        return Ok(ip);
    }
    if trimmed.eq_ignore_ascii_case("localhost") {
        return Ok(Ipv6Addr::LOCALHOST);
    }
    if let Some(dev) = topo.devices.get(&src_dev) {
        if dev.name.eq_ignore_ascii_case(trimmed) {
            return Ok(own_v6_ip(dev));
        }
    }
    if let Some(cached) = lookup_dns_cache_v6(topo, src_dev, trimmed) {
        return Ok(cached);
    }

    let (dns_v4, dns_v6) = topo
        .devices
        .get(&src_dev)
        .and_then(|d| d.host.as_ref())
        .map(|h| (h.dns, h.ipv6_dns))
        .unwrap_or((None, None));

    let mut last_err: Option<String> = None;

    if let Some(dns_ip6) = dns_v6 {
        match query_dns_v6(topo, engine, src_dev, dns_ip6, trimmed) {
            Ok((_, Some(resolved))) => {
                insert_dns_cache_v6(topo, src_dev, trimmed, resolved);
                return Ok(resolved);
            }
            Ok((_, None)) => {
                last_err = Some(format!("DNS record for '{trimmed}' has no AAAA record"));
            }
            Err(e) => {
                last_err = Some(e);
            }
        }
    }

    if let Some(dns_ip) = dns_v4 {
        let (_, v6) = engine.run_dns_query(topo, src_dev, dns_ip, trimmed)?;
        let resolved = v6.ok_or_else(|| format!("DNS record for '{trimmed}' has no AAAA record"))?;
        insert_dns_cache_v6(topo, src_dev, trimmed, resolved);
        return Ok(resolved);
    }

    Err(last_err.unwrap_or_else(|| {
        format!("Host Name Unresolved: no DNS server configured for '{trimmed}'")
    }))
}

fn parse_port_strict(port_str: &str) -> Result<u16, String> {
    let parsed = port_str
        .parse::<u16>()
        .map_err(|_| format!("Invalid port '{port_str}'"))?;
    if parsed == 0 {
        return Err(format!("Invalid port '{port_str}'"));
    }
    Ok(parsed)
}

pub fn browser_fetch(
    topo: &mut Topology,
    engine: &mut SimEngine,
    src_dev: DeviceId,
    raw_url: &str,
) -> BrowserFetchResult {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return BrowserFetchResult::Error("Enter a URL or IP address.".into());
    }

    // Case-insensitive scheme handling
    let (cleaned, default_port) = if trimmed.len() >= 8
        && trimmed[..8].eq_ignore_ascii_case("https://")
    {
        (&trimmed[8..], 443u16)
    } else if trimmed.len() >= 7 && trimmed[..7].eq_ignore_ascii_case("http://") {
        (&trimmed[7..], 80u16)
    } else if let Some((scheme, _)) = trimmed.split_once("://") {
        return BrowserFetchResult::Error(format!(
            "Unsupported URL scheme '{scheme}://' (use http:// or https://)."
        ));
    } else {
        (trimmed, 80u16)
    };

    // Split authority from path/query/fragment
    let (host_port, raw_path) = match cleaned.find(['/', '?', '#']) {
        Some(idx) => {
            let suffix = &cleaned[idx..];
            let p = if suffix.starts_with('/') {
                suffix.to_string()
            } else {
                format!("/{suffix}")
            };
            (&cleaned[..idx], p)
        }
        None => (cleaned, "/".to_string()),
    };

    // Strip query string and fragment for file lookup
    let clean_path = raw_path.split(['?', '#']).next().unwrap_or("/");
    let fname = clean_path.trim_start_matches('/');
    let file_key = if fname.is_empty() { "index.html" } else { fname };

    // Parse host & port (supporting IPv6 bracketed literals like [2001:db8::1]:8080)
    let (host, port, is_ipv6_literal) = if host_port.starts_with('[') {
        let Some(end_bracket) = host_port.find(']') else {
            return BrowserFetchResult::Error(
                "Invalid IPv6 URL syntax: missing closing ']'.".into(),
            );
        };
        let v6_host = &host_port[1..end_bracket];
        if v6_host.is_empty() {
            return BrowserFetchResult::Error("Enter a URL or IP address.".into());
        }
        let rest = &host_port[end_bracket + 1..];
        let port = if rest.is_empty() {
            default_port
        } else if let Some(p_str) = rest.strip_prefix(':') {
            match parse_port_strict(p_str) {
                Ok(p) => p,
                Err(e) => return BrowserFetchResult::Error(e),
            }
        } else {
            return BrowserFetchResult::Error(format!("Invalid URL authority '{host_port}'."));
        };
        (v6_host, port, true)
    } else if let Some((h, p_str)) = host_port.split_once(':') {
        // Reject unbracketed IPv6 literals (more than one ':')
        if p_str.contains(':') {
            return BrowserFetchResult::Error(
                "IPv6 addresses in URLs must be enclosed in brackets, e.g. http://[2001:db8::1]/."
                    .into(),
            );
        }
        let port = match parse_port_strict(p_str) {
            Ok(p) => p,
            Err(e) => return BrowserFetchResult::Error(e),
        };
        (h, port, false)
    } else {
        (host_port, default_port, false)
    };

    if host.is_empty() {
        return BrowserFetchResult::Error("Enter a URL or IP address.".into());
    }

    if is_ipv6_literal {
        let dst6 = match host.parse::<Ipv6Addr>() {
            Ok(ip) => ip,
            Err(_) => {
                return BrowserFetchResult::Error(format!("Invalid IPv6 address '[{host}]'."))
            }
        };
        let trace_before = engine.trace_log.len();
        let ping_res = engine.run_ping_v6(topo, src_dev, dst6, 1);
        let target_id = topo
            .devices
            .values()
            .find(|d| d.primary_l3_ipv6s().iter().any(|(_, c)| c.addr == dst6))
            .map(|d| d.id);

        if ping_res.received == 0 {
            let reached_target_icmp_fw = target_id.is_some_and(|tid| {
                engine.trace_log[trace_before..].iter().any(|rec| {
                    rec.device_id == tid
                        && rec
                            .dropped_reason
                            .as_deref()
                            .is_some_and(|r| r.contains("Firewall"))
                })
            });
            if !reached_target_icmp_fw {
                return BrowserFetchResult::Error(format!(
                    "Connection timed out to [{dst6}]:{port}{clean_path}"
                ));
            }
        }

        let Some(tid) = target_id else {
            return BrowserFetchResult::Error(format!(
                "Connection timed out to [{dst6}]:{port}{clean_path}"
            ));
        };

        let src_v6 = topo
            .devices
            .get(&src_dev)
            .map(own_v6_ip)
            .unwrap_or(Ipv6Addr::UNSPECIFIED);
        if let Some(dev) = topo.devices.get(&tid) {
            if let Some(h) = &dev.host {
                if h.ipv6_firewall_enabled {
                    if let Some((rule_id, FirewallAction::Deny)) = evaluate_ipv6_firewall(
                        &h.ipv6_firewall_rules,
                        src_v6,
                        FirewallProto::Tcp,
                        Some(54321),
                        Some(port),
                    ) {
                        return BrowserFetchResult::Error(format!(
                            "Connection to [{dst6}]:{port} blocked by IPv6 firewall rule #{rule_id}"
                        ));
                    }
                }
            }
            if dev.kind.is_ac() {
                return BrowserFetchResult::AcDashboard {
                    ac_id: dev.id,
                    ac_name: dev.name.clone(),
                };
            }
            if let Some(h) = &dev.host {
                if !h.services.http_enabled {
                    return BrowserFetchResult::Error(format!(
                        "Host [{dst6}] refused connection: web service is disabled"
                    ));
                }
                let (status_code, body) = match h.files.get(file_key) {
                    Some(content) => (200, content.clone()),
                    None => (404, format!("404 Not Found: {clean_path}")),
                };
                return BrowserFetchResult::WebPage {
                    server_name: dev.name.clone(),
                    title: h.services.http_title.clone(),
                    body,
                    status_code,
                };
            }
        }
        return BrowserFetchResult::Error("Server responded but has no web UI.".into());
    }

    let dst_ip = match resolve_hostname(topo, engine, src_dev, host) {
        Ok(ip) => ip,
        Err(e) => return BrowserFetchResult::Error(e),
    };

    match engine.probe_http(topo, src_dev, dst_ip, port, &raw_path) {
        HttpProbeResult::Reachable {
            ac_device_id,
            ac_name,
            status_code,
            ..
        } => {
            if let Some(dev) = topo.devices.get(&ac_device_id) {
                if dev.kind.is_ac() {
                    return BrowserFetchResult::AcDashboard {
                        ac_id: ac_device_id,
                        ac_name,
                    };
                }
                if let Some(h) = &dev.host {
                    let (status_code, body) = match h.files.get(file_key) {
                        Some(content) => (status_code, content.clone()),
                        None => (404, format!("404 Not Found: {clean_path}")),
                    };
                    return BrowserFetchResult::WebPage {
                        server_name: dev.name.clone(),
                        title: h.services.http_title.clone(),
                        body,
                        status_code,
                    };
                }
            }
            BrowserFetchResult::Error("Server responded but has no web UI.".into())
        }
        HttpProbeResult::Unreachable { reason } => BrowserFetchResult::Error(reason),
    }
}

pub fn send_email(
    topo: &mut Topology,
    engine: &mut SimEngine,
    src_dev: DeviceId,
    to: &str,
    subject: &str,
    body: &str,
) -> Result<String, String> {
    let to_trimmed = to.trim();
    if to_trimmed.is_empty() {
        return Err("Recipient email address cannot be empty".into());
    }
    let Some((to_local, to_domain)) = to_trimmed.split_once('@') else {
        return Err(format!("Invalid recipient email address '{to_trimmed}'"));
    };
    if to_local.is_empty()
        || to_domain.is_empty()
        || to_trimmed.chars().any(char::is_whitespace)
    {
        return Err(format!("Invalid recipient email address '{to_trimmed}'"));
    }

    let (out_srv, explicit_from, fallback_user) = {
        let dev = topo
            .devices
            .get(&src_dev)
            .ok_or_else(|| "Source device not found".to_string())?;
        let h = dev
            .host
            .as_ref()
            .ok_or_else(|| "Source is not a PC".to_string())?;
        if h.email_config.outgoing_server.trim().is_empty() {
            return Err("Outgoing Mail Server (SMTP) is not configured".into());
        }
        let user_part = if h.email_config.username.trim().is_empty() {
            dev.name.to_ascii_lowercase()
        } else {
            h.email_config.username.trim().to_string()
        };
        let explicit = if h.email_config.email_address.trim().is_empty() {
            None
        } else {
            Some(h.email_config.email_address.trim().to_string())
        };
        (h.email_config.outgoing_server.clone(), explicit, user_part)
    };

    let srv_ip = resolve_hostname(topo, engine, src_dev, &out_srv)?;
    let probe_domain = topo
        .devices
        .values()
        .find(|d| d.primary_l3_ips().iter().any(|(_, c)| c.addr == srv_ip))
        .and_then(|d| d.host.as_ref())
        .map(|h| h.services.mail_domain.trim())
        .filter(|d| !d.is_empty())
        .unwrap_or("lab.local")
        .to_string();
    let probe_from = explicit_from
        .clone()
        .unwrap_or_else(|| format!("{fallback_user}@{probe_domain}"));

    let (srv_id, _) = engine.probe_service(
        topo,
        src_dev,
        srv_ip,
        ServiceProto::Smtp,
        25,
        &format!("MAIL FROM:<{probe_from}> RCPT TO:<{to_trimmed}>"),
    )?;

    let srv_domain = topo
        .devices
        .get(&srv_id)
        .and_then(|d| d.host.as_ref())
        .map(|h| h.services.mail_domain.trim().to_string())
        .filter(|d| !d.is_empty())
        .unwrap_or_else(|| "lab.local".into());
    let from_addr = explicit_from.unwrap_or_else(|| format!("{fallback_user}@{srv_domain}"));

    let msg_id = engine.tick + 1;
    let msg = EmailMessage {
        id: msg_id,
        from: from_addr,
        to: to_trimmed.to_string(),
        subject: subject.trim().to_string(),
        body: body.to_string(),
        timestamp: format!("Tick #{msg_id}"),
        unread: true,
    };

    let mailbox_key = to_trimmed.to_ascii_lowercase();
    if let Some(srv_host) = topo.devices.get_mut(&srv_id).and_then(|d| d.host.as_mut()) {
        srv_host
            .services
            .mail_boxes
            .entry(mailbox_key)
            .or_default()
            .push(msg.clone());
    } else {
        return Err(format!("Mail server at {srv_ip} has no mailbox store"));
    }
    if let Some(src_host) = topo.devices.get_mut(&src_dev).and_then(|d| d.host.as_mut()) {
        src_host.sent.push(msg);
    }
    Ok(format!("Mail delivered to {to_trimmed} via {srv_ip} (SMTP)"))
}

pub fn receive_emails(
    topo: &mut Topology,
    engine: &mut SimEngine,
    src_dev: DeviceId,
) -> Result<usize, String> {
    let (in_srv, user_addr, user_name) = {
        let h = topo
            .devices
            .get(&src_dev)
            .and_then(|d| d.host.as_ref())
            .ok_or_else(|| "Source is not a PC".to_string())?;
        if h.email_config.incoming_server.trim().is_empty() {
            return Err("Incoming Mail Server (POP3) is not configured".into());
        }
        let addr = h.email_config.email_address.trim().to_string();
        let uname = h.email_config.username.trim().to_string();
        if addr.is_empty() && uname.is_empty() {
            return Err("Email address or username is not configured".into());
        }
        (h.email_config.incoming_server.clone(), addr, uname)
    };

    let srv_ip = resolve_hostname(topo, engine, src_dev, &in_srv)?;
    let (srv_id, _) = engine.probe_service(
        topo,
        src_dev,
        srv_ip,
        ServiceProto::Pop3,
        110,
        &format!("USER {user_name}"),
    )?;

    if topo
        .devices
        .get(&src_dev)
        .and_then(|d| d.host.as_ref())
        .is_none()
    {
        return Err("Source is not a PC".into());
    }

    let mut pulled = Vec::new();
    if let Some(srv_host) = topo.devices.get_mut(&srv_id).and_then(|d| d.host.as_mut()) {
        let srv_domain = if srv_host.services.mail_domain.trim().is_empty() {
            "lab.local"
        } else {
            srv_host.services.mail_domain.trim()
        };
        let addr_low = user_addr.to_ascii_lowercase();
        let alt_low = if user_name.is_empty() {
            String::new()
        } else {
            format!("{user_name}@{srv_domain}").to_ascii_lowercase()
        };
        let matching_keys: Vec<String> = srv_host
            .services
            .mail_boxes
            .keys()
            .filter(|k| {
                let kl = k.to_ascii_lowercase();
                (!addr_low.is_empty() && kl == addr_low) || (!alt_low.is_empty() && kl == alt_low)
            })
            .cloned()
            .collect();
        for key in matching_keys {
            if let Some(msgs) = srv_host.services.mail_boxes.remove(&key) {
                pulled.extend(msgs);
            }
        }
    }
    let count = pulled.len();
    if let Some(src_host) = topo.devices.get_mut(&src_dev).and_then(|d| d.host.as_mut()) {
        src_host.inbox.extend(pulled);
    }
    Ok(count)
}

pub fn transfer_file(
    topo: &mut Topology,
    engine: &mut SimEngine,
    src_dev: DeviceId,
    target_host: &str,
    proto: ServiceProto,
    is_put: bool,
    filename: &str,
) -> Result<String, String> {
    let target_trimmed = target_host.trim();
    if target_trimmed.is_empty() {
        return Err("Target host cannot be empty".into());
    }
    let file_trimmed = filename.trim();
    if file_trimmed.is_empty() {
        return Err("Filename cannot be empty".into());
    }

    // Validate local file existence BEFORE sending any network probe on PUT
    let local_content = if is_put {
        let content = topo
            .devices
            .get(&src_dev)
            .and_then(|d| d.host.as_ref())
            .and_then(|h| h.files.get(file_trimmed).cloned())
            .ok_or_else(|| format!("Local file '{file_trimmed}' not found"))?;
        Some(content)
    } else {
        None
    };

    let srv_ip = resolve_hostname(topo, engine, src_dev, target_trimmed)?;
    let op_str = if is_put { "PUT" } else { "GET" };
    let (srv_id, _) = engine.probe_service(
        topo,
        src_dev,
        srv_ip,
        proto,
        proto.default_port(),
        &format!("{op_str} {file_trimmed}"),
    )?;

    if topo
        .devices
        .get(&srv_id)
        .and_then(|d| d.host.as_ref())
        .is_none()
    {
        return Err(format!(
            "Target device at {srv_ip} does not support file storage"
        ));
    }

    if is_put {
        let content = local_content.unwrap_or_default();
        let bytes = content.len();
        if let Some(srv_h) = topo.devices.get_mut(&srv_id).and_then(|d| d.host.as_mut()) {
            srv_h.files.insert(file_trimmed.to_string(), content);
        }
        Ok(format!(
            "Transfer successful: uploaded '{file_trimmed}' ({bytes} bytes) via {}",
            proto.label()
        ))
    } else {
        let content = topo
            .devices
            .get(&srv_id)
            .and_then(|d| d.host.as_ref())
            .and_then(|h| h.files.get(file_trimmed).cloned())
            .ok_or_else(|| format!("Remote file '{file_trimmed}' not found on {srv_ip}"))?;
        let bytes = content.len();
        if let Some(src_h) = topo.devices.get_mut(&src_dev).and_then(|d| d.host.as_mut()) {
            src_h.files.insert(file_trimmed.to_string(), content);
        }
        Ok(format!(
            "Transfer successful: downloaded '{file_trimmed}' ({bytes} bytes) via {}",
            proto.label()
        ))
    }
}

pub fn list_remote_files(
    topo: &mut Topology,
    engine: &mut SimEngine,
    src_dev: DeviceId,
    target_host: &str,
) -> Result<Vec<String>, String> {
    let target_trimmed = target_host.trim();
    if target_trimmed.is_empty() {
        return Err("Target host cannot be empty".into());
    }
    let srv_ip = resolve_hostname(topo, engine, src_dev, target_trimmed)?;
    let (srv_id, _) = engine.probe_service(topo, src_dev, srv_ip, ServiceProto::Ftp, 21, "LIST")?;
    let srv_host = topo
        .devices
        .get(&srv_id)
        .and_then(|d| d.host.as_ref())
        .ok_or_else(|| {
            format!("Target device at {srv_ip} does not support FTP directory listing")
        })?;
    Ok(srv_host.files.keys().cloned().collect())
}

fn configured_snmp_communities(dev: &Device) -> Vec<String> {
    let Some(junos) = &dev.junos else {
        return Vec::new();
    };
    let Some(snmp_node) = junos.active.children.get("snmp") else {
        return Vec::new();
    };
    if !snmp_node.active {
        return Vec::new();
    }
    let Some(comm_node) = snmp_node.children.get("community") else {
        return Vec::new();
    };
    if !comm_node.active {
        return Vec::new();
    }
    comm_node
        .children
        .iter()
        .filter(|(_, node)| node.active)
        .map(|(name, _)| name.clone())
        .collect()
}

pub fn snmp_mib_query(
    topo: &mut Topology,
    engine: &mut SimEngine,
    src_dev: DeviceId,
    target_host: &str,
    community: &str,
    oid: &str,
) -> Result<Vec<(String, String)>, String> {
    if community.trim().is_empty() {
        return Err("SNMP authentication failed: empty community string".into());
    }
    let dst_ip = resolve_hostname(topo, engine, src_dev, target_host)?;
    let (target_id, _) = engine.probe_service(
        topo,
        src_dev,
        dst_ip,
        ServiceProto::Snmp,
        161,
        &format!("GetNextRequest community={community} oid={oid}"),
    )?;

    let dev = topo
        .devices
        .get(&target_id)
        .ok_or_else(|| "Target device missing".to_string())?;

    let configured = configured_snmp_communities(dev);
    let community_ok = if configured.is_empty() {
        community == "public"
    } else {
        configured.iter().any(|c| c == community)
    };
    if !community_ok {
        return Err(format!(
            "SNMP authentication failed: invalid community '{community}' on {}",
            dev.name
        ));
    }

    let mut rows = Vec::new();
    match oid.trim() {
        ".1.3.6.1.2.1.1.1"
        | "1.3.6.1.2.1.1.1"
        | ".1.3.6.1.2.1.1.1.0"
        | "1.3.6.1.2.1.1.1.0"
        | "sysDescr"
        | "sysDescr.0" => {
            rows.push((
                ".1.3.6.1.2.1.1.1.0".into(),
                format!(
                    "LiteJunosLab {} ({})",
                    dev.kind.display_name(),
                    dev.kind.sku_name()
                ),
            ));
        }
        ".1.3.6.1.2.1.1.5"
        | "1.3.6.1.2.1.1.5"
        | ".1.3.6.1.2.1.1.5.0"
        | "1.3.6.1.2.1.1.5.0"
        | "sysName"
        | "sysName.0" => {
            rows.push((".1.3.6.1.2.1.1.5.0".into(), dev.name.clone()));
        }
        ".1.3.6.1.2.1.2.2" | "1.3.6.1.2.1.2.2" | "ifTable" => {
            for (idx, iface) in dev.interfaces.values().enumerate() {
                let status = if iface.is_up() { "up(1)" } else { "down(2)" };
                let mode = match &iface.port_mode {
                    SwitchPortMode::Routed => "routed",
                    SwitchPortMode::Access { .. } => "access",
                    SwitchPortMode::Trunk { .. } => "trunk",
                };
                rows.push((
                    format!(".1.3.6.1.2.1.2.2.1.2.{}", idx + 1),
                    format!("{} [{} | {} | mac={}]", iface.name, status, mode, iface.mac),
                ));
            }
        }
        ".1.3.6.1.2.1.4.21" | "1.3.6.1.2.1.4.21" | "ipRouteTable" => {
            for (idx, (_, cidr)) in dev.primary_l3_ips().iter().enumerate() {
                rows.push((
                    format!(".1.3.6.1.2.1.4.21.1.1.{}", idx + 1),
                    format!("{} -> direct", cidr.network_cidr()),
                ));
            }
            let has_default_static = dev.static_routes.iter().any(|r| r.prefix.prefix_len == 0);
            let mut next_hop_idx = 1usize;
            if !has_default_static {
                if let Some(gw) = dev.default_gateway() {
                    rows.push((
                        format!(".1.3.6.1.2.1.4.21.1.7.{next_hop_idx}"),
                        format!("0.0.0.0/0 -> to {gw} (default)"),
                    ));
                    next_hop_idx += 1;
                }
            }
            for r in &dev.static_routes {
                rows.push((
                    format!(".1.3.6.1.2.1.4.21.1.7.{next_hop_idx}"),
                    format!("{} -> {} (pref {})", r.prefix, r.next_hop, r.preference),
                ));
                next_hop_idx += 1;
            }
            for r in &dev.dynamic_routes {
                rows.push((
                    format!(".1.3.6.1.2.1.4.21.1.7.{next_hop_idx}"),
                    format!(
                        "{} -> {} via {} ({:?}, pref {}, metric {})",
                        r.prefix, r.next_hop_ip, r.egress_if, r.protocol, r.preference, r.metric
                    ),
                ));
                next_hop_idx += 1;
            }
        }
        ".1.3.6.1.2.1.4.22" | "1.3.6.1.2.1.4.22" | "ipNetToMediaTable" => {
            for (idx, e) in dev.arp_table.values().enumerate() {
                rows.push((
                    format!(".1.3.6.1.2.1.4.22.1.2.{}", idx + 1),
                    format!("{} -> {} ({})", e.ip, e.mac, e.interface),
                ));
            }
        }
        other => {
            rows.push((
                other.to_string(),
                format!("sysName={} | interfaces={}", dev.name, dev.interfaces.len()),
            ));
        }
    }
    if rows.is_empty() {
        rows.push((oid.to_string(), "(no entries)".into()));
    }
    Ok(rows)
}
