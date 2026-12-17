use std::net::{Ipv4Addr, Ipv6Addr};

use crate::engine::{HttpProbeResult, SimEngine};
use crate::host::state::EmailMessage;
use crate::model::{DeviceId, SwitchPortMode, Topology};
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

pub fn resolve_hostname(
    topo: &mut Topology,
    engine: &mut SimEngine,
    src_dev: DeviceId,
    target: &str,
) -> Result<Ipv4Addr, String> {
    let trimmed = target.trim();
    if let Ok(ip) = trimmed.parse::<Ipv4Addr>() {
        return Ok(ip);
    }
    if let Some(cached) = topo
        .devices
        .get(&src_dev)
        .and_then(|d| d.host.as_ref())
        .and_then(|h| h.dns_cache.get(trimmed).copied())
    {
        return Ok(cached);
    }
    let dns_ip = topo
        .devices
        .get(&src_dev)
        .and_then(|d| d.host.as_ref())
        .and_then(|h| h.dns)
        .ok_or_else(|| format!("Host Name Unresolved: no DNS server configured for '{trimmed}'"))?;

    let (v4, _) = engine.run_dns_query(topo, src_dev, dns_ip, trimmed)?;
    let resolved = v4.ok_or_else(|| format!("DNS record for '{trimmed}' has no A record"))?;
    if let Some(h) = topo
        .devices
        .get_mut(&src_dev)
        .and_then(|d| d.host.as_mut())
    {
        h.dns_cache.insert(trimmed.to_string(), resolved);
    }
    Ok(resolved)
}

pub fn resolve_hostname_v6(
    topo: &mut Topology,
    engine: &mut SimEngine,
    src_dev: DeviceId,
    target: &str,
) -> Result<Ipv6Addr, String> {
    let trimmed = target.trim();
    if let Ok(ip) = trimmed.parse::<Ipv6Addr>() {
        return Ok(ip);
    }
    if let Some(cached) = topo
        .devices
        .get(&src_dev)
        .and_then(|d| d.host.as_ref())
        .and_then(|h| h.ipv6_dns_cache.get(trimmed).copied())
    {
        return Ok(cached);
    }
    let dns_ip = topo
        .devices
        .get(&src_dev)
        .and_then(|d| d.host.as_ref())
        .and_then(|h| h.dns)
        .ok_or_else(|| format!("Host Name Unresolved: no DNS server configured for '{trimmed}'"))?;

    let (_, v6) = engine.run_dns_query(topo, src_dev, dns_ip, trimmed)?;
    let resolved = v6.ok_or_else(|| format!("DNS record for '{trimmed}' has no AAAA record"))?;
    if let Some(h) = topo
        .devices
        .get_mut(&src_dev)
        .and_then(|d| d.host.as_mut())
    {
        h.ipv6_dns_cache.insert(trimmed.to_string(), resolved);
    }
    Ok(resolved)
}

pub fn browser_fetch(
    topo: &mut Topology,
    engine: &mut SimEngine,
    src_dev: DeviceId,
    raw_url: &str,
) -> BrowserFetchResult {
    let cleaned = raw_url
        .trim()
        .trim_start_matches("http://")
        .trim_start_matches("https://");
    let (host_port, path_part) = match cleaned.split_once('/') {
        Some((hp, p)) => (hp, format!("/{p}")),
        None => (cleaned, "/".to_string()),
    };
    let (host, port) = match host_port.split_once(':') {
        Some((h, p)) => (h, p.parse::<u16>().unwrap_or(80)),
        None => (host_port, 80),
    };
    if host.is_empty() {
        return BrowserFetchResult::Error("Enter a URL or IP address.".into());
    }

    let dst_ip = match resolve_hostname(topo, engine, src_dev, host) {
        Ok(ip) => ip,
        Err(e) => return BrowserFetchResult::Error(e),
    };

    match engine.probe_http(topo, src_dev, dst_ip, port, &path_part) {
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
                    let fname = path_part.trim_start_matches('/');
                    let key = if fname.is_empty() { "index.html" } else { fname };
                    let (status_code, body) = match h.files.get(key) {
                        Some(content) => (status_code, content.clone()),
                        None => (404, format!("404 Not Found: {path_part}")),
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
    let (out_srv, from_addr) = {
        let h = topo
            .devices
            .get(&src_dev)
            .and_then(|d| d.host.as_ref())
            .ok_or_else(|| "Source is not a PC".to_string())?;
        if h.email_config.outgoing_server.trim().is_empty() {
            return Err("Outgoing Mail Server (SMTP) is not configured".into());
        }
        let from = if h.email_config.email_address.trim().is_empty() {
            format!("{}@lab.local", h.email_config.username)
        } else {
            h.email_config.email_address.clone()
        };
        (h.email_config.outgoing_server.clone(), from)
    };

    let srv_ip = resolve_hostname(topo, engine, src_dev, &out_srv)?;
    let (srv_id, _) = engine.probe_service(
        topo,
        src_dev,
        srv_ip,
        ServiceProto::Smtp,
        25,
        &format!("MAIL FROM:<{from_addr}> RCPT TO:<{to}>"),
    )?;

    let msg_id = engine.tick + 1;
    let msg = EmailMessage {
        id: msg_id,
        from: from_addr,
        to: to.trim().to_string(),
        subject: subject.trim().to_string(),
        body: body.to_string(),
        timestamp: format!("Tick #{msg_id}"),
        unread: true,
    };

    if let Some(srv_host) = topo.devices.get_mut(&srv_id).and_then(|d| d.host.as_mut()) {
        srv_host
            .services
            .mail_boxes
            .entry(to.trim().to_string())
            .or_default()
            .push(msg.clone());
    }
    if let Some(src_host) = topo.devices.get_mut(&src_dev).and_then(|d| d.host.as_mut()) {
        src_host.sent.push(msg);
    }
    Ok(format!("Mail delivered to {to} via {srv_ip} (SMTP)"))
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
        (
            h.email_config.incoming_server.clone(),
            h.email_config.email_address.clone(),
            h.email_config.username.clone(),
        )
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

    let mut pulled = Vec::new();
    if let Some(srv_host) = topo.devices.get_mut(&srv_id).and_then(|d| d.host.as_mut()) {
        if let Some(msgs) = srv_host.services.mail_boxes.remove(&user_addr) {
            pulled.extend(msgs);
        }
        let alt_key = format!("{user_name}@{}", srv_host.services.mail_domain);
        if alt_key != user_addr {
            if let Some(msgs) = srv_host.services.mail_boxes.remove(&alt_key) {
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
    let srv_ip = resolve_hostname(topo, engine, src_dev, target_host)?;
    let op_str = if is_put { "PUT" } else { "GET" };
    let (srv_id, _) = engine.probe_service(
        topo,
        src_dev,
        srv_ip,
        proto,
        proto.default_port(),
        &format!("{op_str} {filename}"),
    )?;

    if is_put {
        let content = topo
            .devices
            .get(&src_dev)
            .and_then(|d| d.host.as_ref())
            .and_then(|h| h.files.get(filename).cloned())
            .ok_or_else(|| format!("Local file '{filename}' not found"))?;
        let bytes = content.len();
        if let Some(srv_h) = topo.devices.get_mut(&srv_id).and_then(|d| d.host.as_mut()) {
            srv_h.files.insert(filename.to_string(), content);
        }
        Ok(format!(
            "Transfer successful: uploaded '{filename}' ({bytes} bytes) via {}",
            proto.label()
        ))
    } else {
        let content = topo
            .devices
            .get(&srv_id)
            .and_then(|d| d.host.as_ref())
            .and_then(|h| h.files.get(filename).cloned())
            .ok_or_else(|| format!("Remote file '{filename}' not found on {srv_ip}"))?;
        let bytes = content.len();
        if let Some(src_h) = topo.devices.get_mut(&src_dev).and_then(|d| d.host.as_mut()) {
            src_h.files.insert(filename.to_string(), content);
        }
        Ok(format!(
            "Transfer successful: downloaded '{filename}' ({bytes} bytes) via {}",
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
    let srv_ip = resolve_hostname(topo, engine, src_dev, target_host)?;
    let (srv_id, _) = engine.probe_service(topo, src_dev, srv_ip, ServiceProto::Ftp, 21, "LIST")?;
    let files = topo
        .devices
        .get(&srv_id)
        .and_then(|d| d.host.as_ref())
        .map(|h| h.files.keys().cloned().collect())
        .unwrap_or_default();
    Ok(files)
}

pub fn snmp_mib_query(
    topo: &mut Topology,
    engine: &mut SimEngine,
    src_dev: DeviceId,
    target_host: &str,
    community: &str,
    oid: &str,
) -> Result<Vec<(String, String)>, String> {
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

    let mut rows = Vec::new();
    match oid.trim() {
        ".1.3.6.1.2.1.1.1" | "1.3.6.1.2.1.1.1" | "sysDescr" => {
            rows.push((
                ".1.3.6.1.2.1.1.1.0".into(),
                format!(
                    "LiteJunosLab {} ({})",
                    dev.kind.display_name(),
                    dev.kind.sku_name()
                ),
            ));
        }
        ".1.3.6.1.2.1.1.5" | "1.3.6.1.2.1.1.5" | "sysName" => {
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
            for (idx, r) in dev.static_routes.iter().enumerate() {
                rows.push((
                    format!(".1.3.6.1.2.1.4.21.1.7.{}", idx + 1),
                    format!("{} -> {} (pref {})", r.prefix, r.next_hop, r.preference),
                ));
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
