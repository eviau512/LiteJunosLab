use serde::{Deserialize, Serialize};

use crate::engine::SimEngine;
use crate::junos::cli_help::{
    configuration_candidates, matches_prefix, operational_candidates, pipe_candidates,
};
use crate::junos::cli_show::execute_show;
use crate::junos::config_tree::{apply_junos_config, diff_configs, JunosConfigState};
use crate::model::{Device, DeviceId, Topology};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CliMode {
    Operational,
    Configuration { edit_path: Vec<String> },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CliSession {
    pub user: String,
    pub mode: CliMode,
    #[serde(default)]
    pub loading_set: bool,
}

impl Default for CliSession {
    fn default() -> Self {
        Self {
            user: "lab".to_string(),
            mode: CliMode::Operational,
            loading_set: false,
        }
    }
}

impl CliSession {
    pub fn prompt(&self, host_name: &str) -> String {
        match &self.mode {
            CliMode::Operational => format!("{}@{}> ", self.user, host_name),
            CliMode::Configuration { .. } => format!("{}@{}# ", self.user, host_name),
        }
    }

    pub fn edit_banner(&self) -> Option<String> {
        match &self.mode {
            CliMode::Configuration { edit_path } => {
                if edit_path.is_empty() {
                    Some("[edit]".into())
                } else {
                    Some(format!("[edit {}]", edit_path.join(" ")))
                }
            }
            CliMode::Operational => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct CliOutput {
    pub text: String,
    pub is_error: bool,
}

impl CliOutput {
    pub(super) fn ok(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            is_error: false,
        }
    }

    pub(super) fn err(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            is_error: true,
        }
    }
}

pub fn execute_cli_line(
    topo: &mut Topology,
    engine: &mut SimEngine,
    dev_id: DeviceId,
    session: &mut CliSession,
    raw_line: &str,
) -> CliOutput {
    if raw_line.contains('\n') {
        let mut outputs = Vec::new();
        for line in raw_line.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if session.loading_set && is_load_eof(trimmed) {
                session.loading_set = false;
                outputs.push("load complete".to_string());
                continue;
            }
            let out = execute_single_cli_line(topo, engine, dev_id, session, trimmed);
            if out.is_error {
                return out;
            }
            if !out.text.is_empty() {
                outputs.push(out.text);
            }
        }
        return CliOutput::ok(outputs.join("\n"));
    }

    execute_single_cli_line(topo, engine, dev_id, session, raw_line)
}

fn is_load_eof(trimmed: &str) -> bool {
    matches!(trimmed, "^D" | "\x04" | "." | "eof" | "end")
}

fn execute_single_cli_line(
    topo: &mut Topology,
    engine: &mut SimEngine,
    dev_id: DeviceId,
    session: &mut CliSession,
    raw_line: &str,
) -> CliOutput {
    let trimmed = raw_line.trim();
    if trimmed.is_empty() {
        return CliOutput::ok("");
    }

    if session.loading_set {
        if is_load_eof(trimmed) {
            session.loading_set = false;
            return CliOutput::ok("load complete");
        }
        return apply_load_set_statement(topo, dev_id, session, trimmed);
    }

    // Split optional pipe filter: cmd | filter
    let (cmd_part, pipe_part) = if let Some((left, right)) = trimmed.split_once('|') {
        (left.trim(), Some(right.trim()))
    } else {
        (trimmed, None)
    };

    let tokens: Vec<String> = split_shell_tokens(cmd_part);
    if tokens.is_empty() {
        return CliOutput::ok("");
    }

    let mut out = match &session.mode {
        CliMode::Operational => execute_operational(topo, engine, dev_id, session, &tokens, pipe_part),
        CliMode::Configuration { .. } => {
            if tokens[0] == "run" && tokens.len() > 1 {
                execute_operational(topo, engine, dev_id, session, &tokens[1..], pipe_part)
            } else {
                execute_configuration(topo, dev_id, session, &tokens, pipe_part)
            }
        }
    };

    if !out.is_error {
        if let Some(pipe) = pipe_part {
            out.text = apply_pipe_filter(&out.text, pipe);
        }
    }
    out
}

fn apply_load_set_statement(
    topo: &mut Topology,
    dev_id: DeviceId,
    session: &CliSession,
    trimmed: &str,
) -> CliOutput {
    if trimmed.starts_with('#') {
        return CliOutput::ok("");
    }
    let tokens = split_shell_tokens(trimmed);
    if tokens.is_empty() {
        return CliOutput::ok("");
    }
    let Some(dev) = topo.devices.get_mut(&dev_id) else {
        return CliOutput::err("error: device not found");
    };
    let Some(junos) = &mut dev.junos else {
        return CliOutput::err("error: device does not run Junos OS");
    };
    let edit_path = match &session.mode {
        CliMode::Configuration { edit_path } => edit_path.as_slice(),
        CliMode::Operational => &[],
    };
    let first = tokens[0].to_ascii_lowercase();
    if first == "set" && tokens.len() > 1 {
        let mut full = edit_path.to_vec();
        full.extend(tokens[1..].iter().cloned());
        junos.candidate.set(&full);
        return CliOutput::ok("");
    }
    if first == "delete" && tokens.len() > 1 {
        let mut full = edit_path.to_vec();
        full.extend(tokens[1..].iter().cloned());
        junos.candidate.delete(&full);
        return CliOutput::ok("");
    }
    if first == "deactivate" && tokens.len() > 1 {
        let mut full = edit_path.to_vec();
        full.extend(tokens[1..].iter().cloned());
        junos.candidate.set_active(&full, false);
        return CliOutput::ok("");
    }
    if first == "activate" && tokens.len() > 1 {
        let mut full = edit_path.to_vec();
        full.extend(tokens[1..].iter().cloned());
        junos.candidate.set_active(&full, true);
        return CliOutput::ok("");
    }
    CliOutput::err(syntax_caret(&tokens, 0, "expected set/delete/activate/deactivate"))
}

fn execute_operational(
    topo: &mut Topology,
    engine: &mut SimEngine,
    dev_id: DeviceId,
    session: &mut CliSession,
    tokens: &[String],
    pipe_part: Option<&str>,
) -> CliOutput {
    let cmd = tokens[0].to_ascii_lowercase();
    if (matches_prefix(&cmd, "configure") || matches_prefix(&cmd, "edit"))
        && matches!(session.mode, CliMode::Operational)
    {
        session.mode = CliMode::Configuration {
            edit_path: Vec::new(),
        };
        return CliOutput::ok("Entering configuration mode\n[edit]");
    }

    if matches_prefix(&cmd, "exit") || matches_prefix(&cmd, "quit") {
        return CliOutput::ok("Session remains open in operational mode.");
    }

    if matches_prefix(&cmd, "help") {
        return CliOutput::ok(
            [
                "Operational mode commands:",
                "  configure                               Enter configuration mode",
                "  show version                            Display Junos OS & SKU info",
                "  show configuration [| display set]      Display active configuration",
                "  show interfaces [terse|brief|detail|descriptions|media]",
                "  show vlans [brief|detail|summary|<name>] Display configured VLANs",
                "  show ethernet-switching interfaces [brief|detail|<if>]",
                "  show ethernet-switching table [brief|detail|vlan|interface]",
                "  show ethernet-switching mac-learning-log",
                "  show spanning-tree [bridge|interface|statistics]",
                "  show lldp [neighbors|local-information|statistics]",
                "  show chassis [hardware|environment|alarms|mac-addresses|fpc]",
                "  show system [uptime|users|storage|commit|alarms|rollback]",
                "  show arp / show route                   Display ARP / inet.0 routing table",
                "  ping <ip> [count <n> rapid size <n> source <ip> ttl <n>]",
                "  traceroute <ip> [ttl <n>]               Trace route to destination IP",
                "  clear arp / clear lldp neighbors / clear interfaces statistics",
                "  clear ethernet-switching table [vlan <name>|interface <if>]",
                "  request system configuration rescue <save|delete>",
            ]
            .join("\n"),
        );
    }

    if matches_prefix(&cmd, "ping") {
        return execute_ping(topo, engine, dev_id, tokens);
    }

    if matches_prefix(&cmd, "traceroute") {
        return execute_traceroute(topo, engine, dev_id, tokens);
    }

    if matches_prefix(&cmd, "clear") {
        return execute_clear(topo, dev_id, tokens);
    }

    if matches_prefix(&cmd, "request") {
        if tokens.len() >= 5
            && matches_prefix(&tokens[1], "system")
            && matches_prefix(&tokens[2], "configuration")
            && matches_prefix(&tokens[3], "rescue")
        {
            if let Some(dev) = topo.devices.get_mut(&dev_id) {
                if let Some(j) = &mut dev.junos {
                    if matches_prefix(&tokens[4], "save") {
                        j.rescue = Some(j.active.clone());
                        return CliOutput::ok("Rescue configuration saved.");
                    }
                    if matches_prefix(&tokens[4], "delete") {
                        j.rescue = None;
                        return CliOutput::ok("Rescue configuration deleted.");
                    }
                }
            }
        }
        return CliOutput::err(syntax_caret(tokens, 1, "unknown request command"));
    }

    if matches_prefix(&cmd, "set") {
        if tokens.get(1).is_some_and(|s| matches_prefix(s, "cli")) {
            let prop = tokens.get(2).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
            if matches_prefix(&prop, "screen-length") {
                let val = tokens.get(3).map(String::as_str).unwrap_or("24");
                return CliOutput::ok(format!("Screen length set to {val}"));
            }
            if matches_prefix(&prop, "screen-width") {
                let val = tokens.get(3).map(String::as_str).unwrap_or("80");
                return CliOutput::ok(format!("Screen width set to {val}"));
            }
            if matches_prefix(&prop, "complete-on-space") {
                let val = tokens.get(3).map(String::as_str).unwrap_or("on");
                return CliOutput::ok(format!("Complete-on-space set to {val}"));
            }
            return CliOutput::ok("CLI setting updated.");
        }
        return CliOutput::err(syntax_caret(tokens, 1, "unknown set command"));
    }

    if matches_prefix(&cmd, "show") {
        return execute_show(topo, dev_id, session, &tokens[1..], pipe_part);
    }

    CliOutput::err(syntax_caret(tokens, 0, "unknown command"))
}

fn execute_ping(
    topo: &mut Topology,
    engine: &mut SimEngine,
    dev_id: DeviceId,
    tokens: &[String],
) -> CliOutput {
    let Some(ip_s) = tokens.get(1) else {
        return CliOutput::err(
            "error: missing target IP address\nUsage: ping <ip> [count <n> rapid size <n> source <ip> ttl <n> routing-instance <name>]",
        );
    };
    let Ok(dst_ip) = ip_s.parse::<std::net::IpAddr>() else {
        return CliOutput::err(syntax_caret(tokens, 1, "invalid IPv4/IPv6 address"));
    };

    let mut count: Option<u16> = None;
    let mut rapid = false;
    let mut size: u16 = 56;
    let mut ttl: u8 = 64;
    let mut vrf: Option<String> = None;

    let mut i = 2usize;
    while i < tokens.len() {
        let flag = tokens[i].to_ascii_lowercase();
        if matches_prefix(&flag, "rapid") {
            rapid = true;
        } else if matches_prefix(&flag, "count") {
            if let Some(n) = tokens.get(i + 1).and_then(|s| s.parse::<u16>().ok()) {
                count = Some(n.clamp(1, 20));
                i += 1;
            } else {
                return CliOutput::err(syntax_caret(tokens, i, "missing numeric count"));
            }
        } else if matches_prefix(&flag, "size") {
            if let Some(n) = tokens.get(i + 1).and_then(|s| s.parse::<u16>().ok()) {
                size = n;
                i += 1;
            } else {
                return CliOutput::err(syntax_caret(tokens, i, "missing numeric size"));
            }
        } else if matches_prefix(&flag, "ttl") {
            if let Some(n) = tokens.get(i + 1).and_then(|s| s.parse::<u8>().ok()) {
                ttl = n.max(1);
                i += 1;
            } else {
                return CliOutput::err(syntax_caret(tokens, i, "missing numeric ttl"));
            }
        } else if matches_prefix(&flag, "routing-instance") {
            if let Some(inst) = tokens.get(i + 1) {
                vrf = Some(inst.clone());
                i += 1;
            } else {
                return CliOutput::err(syntax_caret(tokens, i, "missing routing-instance name"));
            }
        } else if matches_prefix(&flag, "source") {
            if tokens
                .get(i + 1)
                .and_then(|s| s.parse::<std::net::IpAddr>().ok())
                .is_none()
            {
                return CliOutput::err(syntax_caret(tokens, i + 1, "invalid source IP address"));
            }
            i += 1;
        }
        i += 1;
    }

    let final_count = count.unwrap_or(if rapid { 5 } else { 4 });
    match dst_ip {
        std::net::IpAddr::V6(v6) => {
            let res = engine.run_ping_v6(topo, dev_id, v6, final_count);
            CliOutput::ok(res.lines.join("\n"))
        }
        std::net::IpAddr::V4(v4) => {
            let res = engine.run_ping_in_vrf(topo, dev_id, v4, final_count, ttl, vrf.as_deref());

            if rapid {
                let mut out = vec![format!("PING {v4} ({v4}): {size} data bytes")];
                let mut dots = String::new();
                for l in &res.lines {
                    if l.starts_with("64 bytes from") {
                        dots.push('!');
                    } else if l.contains("timeout")
                        || l.contains("Unreachable")
                        || l.contains("exceeded")
                    {
                        dots.push('.');
                    }
                }
                if !dots.is_empty() {
                    out.push(dots);
                }
                for l in &res.lines {
                    if l.starts_with("--- ")
                        || l.contains("packets transmitted")
                        || l.contains("Simulation Mode")
                    {
                        out.push(l.clone());
                    }
                }
                return CliOutput::ok(out.join("\n"));
            }

            if size != 56 {
                let mut lines = res.lines;
                if let Some(first) = lines.first_mut() {
                    *first = format!("PING {v4}: {size} data bytes");
                }
                return CliOutput::ok(lines.join("\n"));
            }

            CliOutput::ok(res.lines.join("\n"))
        }
    }
}

fn execute_traceroute(
    topo: &mut Topology,
    engine: &mut SimEngine,
    dev_id: DeviceId,
    tokens: &[String],
) -> CliOutput {
    let Some(ip_s) = tokens.get(1) else {
        return CliOutput::err("error: missing target IP address\nUsage: traceroute <ip>");
    };
    let Ok(dst_ip) = ip_s.parse::<std::net::IpAddr>() else {
        return CliOutput::err(syntax_caret(tokens, 1, "invalid IPv4/IPv6 address"));
    };
    let mut max_ttl = 15u8;
    if let Some(idx) = tokens.iter().position(|t| t == "ttl") {
        if let Some(n) = tokens.get(idx + 1).and_then(|s| s.parse::<u8>().ok()) {
            max_ttl = n.clamp(1, 30);
        }
    }
    match dst_ip {
        std::net::IpAddr::V6(v6) => {
            let res = engine.run_traceroute_v6(topo, dev_id, v6, max_ttl);
            let mut out = format!("traceroute6 to {v6}, {max_ttl} hops max\n");
            for hop in res.hops {
                match hop.responder {
                    Some(ip) => {
                        out.push_str(&format!(" {:>2}  {ip}  {:.3} ms\n", hop.ttl, hop.rtt_ms))
                    }
                    None => out.push_str(&format!(" {:>2}  * * *\n", hop.ttl)),
                }
            }
            CliOutput::ok(out)
        }
        std::net::IpAddr::V4(v4) => {
            let res = engine.run_traceroute(topo, dev_id, v4, max_ttl);
            let mut out = format!("traceroute to {v4}, {max_ttl} hops max, 40 byte packets\n");
            for hop in res.hops {
                match hop.responder {
                    Some(ip) => {
                        out.push_str(&format!(" {:>2}  {ip}  {:.3} ms\n", hop.ttl, hop.rtt_ms))
                    }
                    None => out.push_str(&format!(" {:>2}  * * *\n", hop.ttl)),
                }
            }
            CliOutput::ok(out)
        }
    }
}

fn execute_clear(topo: &mut Topology, dev_id: DeviceId, tokens: &[String]) -> CliOutput {
    let sub = tokens.get(1).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
    let Some(dev) = topo.devices.get_mut(&dev_id) else {
        return CliOutput::err("error: device not found");
    };

    if matches_prefix(&sub, "arp") {
        dev.arp_table.clear();
        return CliOutput::ok("ARP cache cleared.");
    }

    if matches_prefix(&sub, "ethernet-switching") {
        let sub2 = tokens.get(2).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
        if sub2.is_empty() || matches_prefix(&sub2, "table") {
            let sub3 = tokens.get(3).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
            if matches_prefix(&sub3, "vlan") {
                let Some(vtok) = tokens.get(4) else {
                    return CliOutput::err("error: missing VLAN name or ID");
                };
                let target_vid = vtok
                    .parse::<u16>()
                    .ok()
                    .or_else(|| dev.vlans.values().find(|v| v.name == *vtok).map(|v| v.vlan_id));
                let Some(vid) = target_vid else {
                    return CliOutput::err(format!("error: vlan '{vtok}' not found"));
                };
                dev.mac_table.retain(|(v, _), _| *v != vid);
                return CliOutput::ok(format!("Cleared MAC entries for VLAN {vtok}."));
            }
            if matches_prefix(&sub3, "interface") {
                let Some(itok) = tokens.get(4) else {
                    return CliOutput::err("error: missing interface name");
                };
                let target_if = itok.split('.').next().unwrap_or(itok.as_str());
                dev.mac_table.retain(|_, e| e.interface != target_if);
                return CliOutput::ok(format!("Cleared MAC entries on interface {itok}."));
            }
            dev.mac_table.clear();
            return CliOutput::ok("Ethernet switching table cleared.");
        }
        if matches_prefix(&sub2, "mac-learning-log") {
            return CliOutput::ok("MAC learning log cleared.");
        }
        if matches_prefix(&sub2, "statistics") {
            return CliOutput::ok("Ethernet switching statistics cleared.");
        }
        return CliOutput::err(syntax_caret(tokens, 2, "unknown clear ethernet-switching target"));
    }

    if matches_prefix(&sub, "interfaces") {
        if tokens.get(2).is_some_and(|s| matches_prefix(&s.to_ascii_lowercase(), "statistics")) {
            let target = tokens.get(3).map(|s| s.as_str()).unwrap_or("all");
            if target == "all" {
                for iface in dev.interfaces.values_mut() {
                    iface.rx_frames = 0;
                    iface.tx_frames = 0;
                }
                return CliOutput::ok("Cleared statistics for all interfaces.");
            }
            let phys = target.split('.').next().unwrap_or(target);
            let key = if dev.interfaces.contains_key(target) {
                target
            } else {
                phys
            };
            if let Some(iface) = dev.interfaces.get_mut(key) {
                iface.rx_frames = 0;
                iface.tx_frames = 0;
                return CliOutput::ok(format!("Cleared statistics for interface {target}."));
            }
            return CliOutput::err(format!("error: interface {target} not found"));
        }
        return CliOutput::err(syntax_caret(tokens, 2, "unknown clear interfaces target"));
    }

    if matches_prefix(&sub, "lldp") {
        let sub2 = tokens.get(2).map(|s| s.to_ascii_lowercase()).unwrap_or_else(|| "neighbors".into());
        if matches_prefix(&sub2, "neighbors") {
            return CliOutput::ok("LLDP neighbor information cleared.");
        }
        if matches_prefix(&sub2, "statistics") {
            return CliOutput::ok("LLDP statistics cleared.");
        }
        return CliOutput::err(syntax_caret(tokens, 2, "unknown clear lldp target"));
    }

    CliOutput::err(syntax_caret(tokens, 1, "unknown clear target"))
}

fn execute_configuration(
    topo: &mut Topology,
    dev_id: DeviceId,
    session: &mut CliSession,
    tokens: &[String],
    pipe_part: Option<&str>,
) -> CliOutput {
    let mut edit_path = match &session.mode {
        CliMode::Configuration { edit_path } => edit_path.clone(),
        CliMode::Operational => Vec::new(),
    };

    let cmd = tokens[0].to_ascii_lowercase();

    if matches_prefix(&cmd, "exit") || matches_prefix(&cmd, "quit") {
        let has_uncommitted = topo
            .devices
            .get(&dev_id)
            .and_then(|d| d.junos.as_ref())
            .is_some_and(|j| j.has_uncommitted_changes());
        if edit_path.is_empty() {
            session.mode = CliMode::Operational;
            if has_uncommitted {
                return CliOutput::ok(
                    "Exiting configuration mode (warning: uncommitted changes remain in candidate)",
                );
            }
            return CliOutput::ok("Exiting configuration mode");
        } else {
            edit_path.pop();
            session.mode = CliMode::Configuration {
                edit_path: edit_path.clone(),
            };
            let banner = session.edit_banner().unwrap_or_default();
            return CliOutput::ok(banner);
        }
    }

    if matches_prefix(&cmd, "top") {
        session.mode = CliMode::Configuration {
            edit_path: Vec::new(),
        };
        return CliOutput::ok("[edit]");
    }

    if matches_prefix(&cmd, "up") {
        let levels = tokens
            .get(1)
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(1);
        for _ in 0..levels {
            edit_path.pop();
        }
        session.mode = CliMode::Configuration {
            edit_path: edit_path.clone(),
        };
        return CliOutput::ok(session.edit_banner().unwrap_or_default());
    }

    if matches_prefix(&cmd, "edit") {
        if tokens.len() < 2 {
            return CliOutput::err("error: missing hierarchy path for 'edit'");
        }
        edit_path.extend(tokens[1..].iter().cloned());
        session.mode = CliMode::Configuration {
            edit_path: edit_path.clone(),
        };
        return CliOutput::ok(session.edit_banner().unwrap_or_default());
    }

    if matches_prefix(&cmd, "status") {
        let banner = session.edit_banner().unwrap_or_else(|| "[edit]".into());
        return CliOutput::ok(format!(
            "Users currently editing the configuration:\n  {} terminal u0 (pid 1340) on since 2026-12-04 00:00:00 UTC\n      {{master:0}}{banner}",
            session.user
        ));
    }

    let Some(dev) = topo.devices.get_mut(&dev_id) else {
        return CliOutput::err("error: device not found");
    };
    let dev_name = dev.name.clone();
    let dev_kind = dev.kind;
    let os_mode = dev.os_mode;
    let is_switch = dev.kind.is_switch();
    let Some(junos) = &mut dev.junos else {
        return CliOutput::err("error: device does not run Junos OS");
    };

    if matches_prefix(&cmd, "set") {
        if tokens.len() < 2 {
            return CliOutput::err("error: incomplete 'set' statement");
        }
        let mut full = edit_path.clone();
        full.extend(tokens[1..].iter().cloned());
        junos.candidate.set(&full);
        return CliOutput::ok("");
    }

    if matches_prefix(&cmd, "delete") {
        if tokens.len() < 2 {
            return CliOutput::err("error: incomplete 'delete' statement");
        }
        let mut full = edit_path.clone();
        full.extend(tokens[1..].iter().cloned());
        if junos.candidate.delete(&full) {
            return CliOutput::ok("");
        }
        return CliOutput::err("warning: statement not found");
    }

    if matches_prefix(&cmd, "copy") || matches_prefix(&cmd, "rename") {
        let Some(to_pos) = tokens.iter().position(|t| t == "to") else {
            return CliOutput::err(format!("Usage: {cmd} <source> to <destination>"));
        };
        if to_pos <= 1 || to_pos + 1 >= tokens.len() {
            return CliOutput::err(format!("Usage: {cmd} <source> to <destination>"));
        }
        let mut src = edit_path.clone();
        src.extend(tokens[1..to_pos].iter().cloned());
        let rhs = &tokens[to_pos + 1..];
        let res = if matches_prefix(&cmd, "copy") {
            junos.candidate.copy_path(&src, rhs)
        } else {
            junos.candidate.rename_path(&src, rhs)
        };
        return match res {
            Ok(()) => CliOutput::ok(""),
            Err(e) => CliOutput::err(e),
        };
    }

    if matches_prefix(&cmd, "deactivate") {
        let mut full = edit_path.clone();
        full.extend(tokens[1..].iter().cloned());
        if junos.candidate.set_active(&full, false) {
            return CliOutput::ok("");
        }
        return CliOutput::err("warning: statement not found");
    }

    if matches_prefix(&cmd, "activate") {
        let mut full = edit_path.clone();
        full.extend(tokens[1..].iter().cloned());
        if junos.candidate.set_active(&full, true) {
            return CliOutput::ok("");
        }
        return CliOutput::err("warning: statement not found");
    }

    if matches_prefix(&cmd, "annotate") {
        if tokens.len() < 3 {
            return CliOutput::err("Usage: annotate <path-token...> \"<comment>\"");
        }
        let mut full = edit_path.clone();
        full.extend(tokens[1..tokens.len() - 1].iter().cloned());
        let text = tokens[tokens.len() - 1].clone();
        if junos.candidate.annotate(&full, text) {
            return CliOutput::ok("");
        }
        return CliOutput::err("warning: statement not found");
    }

    if matches_prefix(&cmd, "load") {
        let sub = tokens.get(1).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
        if matches_prefix(&sub, "set") {
            if tokens.get(2).is_some_and(|s| matches_prefix(s, "terminal") || matches_prefix(s, "relative")) {
                session.loading_set = true;
                return CliOutput::ok("[Type ^D at a new line to end input]");
            }
            return CliOutput::err("Usage: load set terminal");
        }
        if matches_prefix(&sub, "factory-default") {
            let def = JunosConfigState::new_default(&dev_name, dev_kind, os_mode);
            junos.candidate = def.active;
            return CliOutput::ok("load complete");
        }
        return CliOutput::err("Usage: load <set terminal | factory-default>");
    }

    if matches_prefix(&cmd, "save") {
        if tokens.get(1).is_some_and(|s| matches_prefix(s, "terminal")) {
            return CliOutput::ok(junos.candidate.render_hierarchical(&[]));
        }
        return CliOutput::err("Usage: save terminal");
    }

    if matches_prefix(&cmd, "show") {
        let mut path = edit_path.clone();
        path.extend(tokens[1..].iter().cloned());
        if let Some(pipe) = pipe_part {
            if let Some(cmp_stage) = pipe
                .split('|')
                .map(str::trim)
                .find(|s| s.starts_with("compare"))
            {
                let cmp_toks: Vec<&str> = cmp_stage.split_whitespace().collect();
                let diff = if cmp_toks.get(1).is_some_and(|s| *s == "rollback") {
                    let idx = cmp_toks
                        .get(2)
                        .and_then(|s| s.parse::<usize>().ok())
                        .unwrap_or(0);
                    if idx == 0 {
                        junos.diff_candidate_vs_active()
                    } else if let Some(entry) = junos.rollbacks.get(idx - 1) {
                        diff_configs(&entry.config, &junos.candidate)
                    } else {
                        return CliOutput::err(format!("error: rollback {idx} not found"));
                    }
                } else {
                    junos.diff_candidate_vs_active()
                };
                return CliOutput::ok(if diff.is_empty() {
                    "No differences between candidate and active configuration.".into()
                } else {
                    diff
                });
            }
        }
        if pipe_part.is_some_and(|p| p.contains("display set")) {
            let lines = if path.is_empty() {
                junos.candidate.render_set(&[])
            } else if let Some(sub) = junos.candidate.get_path(&path) {
                sub.render_set(&path)
            } else {
                Vec::new()
            };
            return CliOutput::ok(lines.join("\n"));
        }
        let text = junos.candidate.render_hierarchical(&path);
        return CliOutput::ok(if text.is_empty() {
            "## Empty".into()
        } else {
            text
        });
    }

    if matches_prefix(&cmd, "rollback") {
        if tokens.get(1).is_some_and(|a| a == "rescue") {
            if let Some(rescue) = &junos.rescue {
                junos.candidate = rescue.clone();
                return CliOutput::ok("load complete");
            }
            return CliOutput::err("error: no rescue configuration saved");
        }
        let idx = tokens
            .get(1)
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(0);
        return match junos.rollback(idx) {
            Ok(msg) => CliOutput::ok(msg),
            Err(e) => CliOutput::err(e),
        };
    }

    if matches_prefix(&cmd, "commit") {
        if tokens.iter().any(|t| t == "check") {
            return match junos.commit_check(os_mode, is_switch) {
                Ok(msg) => CliOutput::ok(msg),
                Err(e) => CliOutput::err(e),
            };
        }
        let comment = tokens
            .iter()
            .position(|t| t == "comment")
            .and_then(|i| tokens.get(i + 1).cloned());
        let confirmed_pos = tokens.iter().position(|t| t == "confirmed");
        let confirmed_mins = confirmed_pos
            .and_then(|i| tokens.get(i + 1))
            .and_then(|s| s.parse::<u32>().ok())
            .map(|m| m.clamp(1, 65535))
            .unwrap_or(10);
        let and_quit = tokens.iter().any(|t| t == "and-quit");

        match junos.commit(os_mode, is_switch, &session.user, comment) {
            Ok(mut msg) => {
                if confirmed_pos.is_some() {
                    junos.commit_confirmed_remaining = Some(confirmed_mins * 60);
                    msg = format!(
                        "commit confirmed will be automatically rolled back in {confirmed_mins} minutes unless confirmed\ncommit complete"
                    );
                }
                apply_junos_config(dev);
                topo.recompute_link_states();
                if and_quit {
                    session.mode = CliMode::Operational;
                    msg.push_str("\nExiting configuration mode");
                }
                CliOutput::ok(msg)
            }
            Err(e) => CliOutput::err(e),
        }
    } else if matches_prefix(&cmd, "help") {
        CliOutput::ok(
            [
                "Configuration mode commands:",
                "  edit <hierarchy>          Navigate into hierarchy",
                "  up [n] / top / exit       Move up or exit configuration mode",
                "  set <path>                Add or modify configuration statement",
                "  delete <path>             Remove configuration statement",
                "  copy <src> to <dst>       Copy a configuration statement",
                "  rename <old> to <new>     Rename a configuration statement",
                "  annotate <path> \"<msg>\"   Add comment to a statement",
                "  deactivate / activate     Disable or re-enable statement",
                "  load set terminal         Paste multi-line set commands",
                "  status                    Show users editing configuration",
                "  show [| display set | display inheritance | compare [rollback <n>]]",
                "  commit [check | confirmed [min] | and-quit | comment \"...\"]",
                "  rollback [0..49 | rescue] Restore candidate configuration",
                "  run <op-cmd>              Run operational command",
            ]
            .join("\n"),
        )
    } else {
        CliOutput::err(syntax_caret(tokens, 0, "unknown configuration command"))
    }
}

fn apply_pipe_filter(text: &str, pipe: &str) -> String {
    let mut out = text.to_string();
    for stage in pipe.split('|').map(|s| s.trim()) {
        if stage == "display set"
            || stage == "display inheritance"
            || stage.starts_with("compare")
            || stage == "no-more"
        {
            continue;
        }
        if let Some(pat) = stage.strip_prefix("match ") {
            let pat = pat.trim();
            out = out
                .lines()
                .filter(|l| l.contains(pat))
                .collect::<Vec<_>>()
                .join("\n");
        } else if let Some(pat) = stage.strip_prefix("except ") {
            let pat = pat.trim();
            out = out
                .lines()
                .filter(|l| !l.contains(pat))
                .collect::<Vec<_>>()
                .join("\n");
        } else if let Some(pat) = stage.strip_prefix("find ") {
            let pat = pat.trim();
            let mut found = false;
            out = out
                .lines()
                .filter(|l| {
                    if l.contains(pat) {
                        found = true;
                    }
                    found
                })
                .collect::<Vec<_>>()
                .join("\n");
        } else if stage == "count" {
            let count = out.lines().filter(|l| !l.is_empty()).count();
            out = format!("Count: {count} lines");
        } else if stage == "last" || stage.starts_with("last ") {
            let n = stage
                .strip_prefix("last")
                .and_then(|s| s.trim().parse::<usize>().ok())
                .unwrap_or(10);
            let lines: Vec<&str> = out.lines().collect();
            let start = lines.len().saturating_sub(n);
            out = lines[start..].join("\n");
        } else if let Some(cols_str) = stage.strip_prefix("trim ") {
            if let Ok(cols) = cols_str.trim().parse::<usize>() {
                out = out
                    .lines()
                    .map(|l| l.chars().skip(cols).collect::<String>())
                    .collect::<Vec<_>>()
                    .join("\n");
            }
        }
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompletionTrigger {
    Space,
    Tab,
}

#[derive(Debug, Clone)]
pub struct CompletionResult {
    pub completed: String,
    pub matches: Vec<(String, String)>,
    pub ambiguous: bool,
}

pub fn complete_cli(
    dev: &Device,
    session: &CliSession,
    input: &str,
) -> (String, Vec<(String, String)>) {
    let res = complete_cli_with_trigger(dev, session, input, CompletionTrigger::Tab);
    (res.completed, res.matches)
}

pub fn complete_cli_with_trigger(
    dev: &Device,
    session: &CliSession,
    input: &str,
    trigger: CompletionTrigger,
) -> CompletionResult {
    // Handle pipe filter completion (after '|')
    if let Some((before_pipe, pipe_part)) = input.rsplit_once('|') {
        let pipe_trimmed_start = pipe_part.trim_start();
        let ends_with_space = pipe_part.ends_with(' ');
        let pipe_tokens = split_shell_tokens(pipe_trimmed_start);
        let pipe_candidates = pipe_candidates(&pipe_tokens, ends_with_space);
        let prefix = if ends_with_space {
            ""
        } else {
            pipe_tokens.last().map(|s| s.as_str()).unwrap_or("")
        };
        return resolve_completion(
            input,
            &format!("{before_pipe}| "),
            &pipe_tokens,
            ends_with_space,
            pipe_candidates,
            prefix,
            trigger,
        );
    }

    let ends_with_space = input.ends_with(' ');
    let tokens = split_shell_tokens(input);
    let candidates = context_candidates(dev, session, &tokens, ends_with_space);
    let prefix = if ends_with_space {
        ""
    } else {
        tokens.last().map(|s| s.as_str()).unwrap_or("")
    };

    resolve_completion(
        input,
        "",
        &tokens,
        ends_with_space,
        candidates,
        prefix,
        trigger,
    )
}

fn resolve_completion(
    raw_input: &str,
    fixed_prefix: &str,
    tokens: &[String],
    ends_with_space: bool,
    candidates: Vec<(String, String)>,
    prefix: &str,
    trigger: CompletionTrigger,
) -> CompletionResult {
    let matches: Vec<(String, String)> = candidates
        .into_iter()
        .filter(|(k, _)| !k.starts_with('<') && k.starts_with(prefix))
        .collect();

    match trigger {
        CompletionTrigger::Space => {
            if ends_with_space || prefix.is_empty() {
                return CompletionResult {
                    completed: format!("{raw_input} "),
                    matches: Vec::new(),
                    ambiguous: false,
                };
            }
            if matches.iter().any(|(k, _)| k == prefix) {
                return CompletionResult {
                    completed: format!("{raw_input} "),
                    matches: Vec::new(),
                    ambiguous: false,
                };
            }
            if matches.is_empty() {
                return CompletionResult {
                    completed: format!("{raw_input} "),
                    matches: Vec::new(),
                    ambiguous: false,
                };
            }
            if matches.len() == 1 {
                let mut new_tokens = tokens.to_vec();
                if let Some(last) = new_tokens.last_mut() {
                    *last = matches[0].0.clone();
                }
                return CompletionResult {
                    completed: format!("{fixed_prefix}{} ", new_tokens.join(" ")),
                    matches,
                    ambiguous: false,
                };
            }
            let lcp = longest_common_prefix(&matches);
            let mut new_tokens = tokens.to_vec();
            if lcp.len() > prefix.len() {
                if let Some(last) = new_tokens.last_mut() {
                    *last = lcp;
                }
            }
            let completed = if fixed_prefix.is_empty() {
                new_tokens.join(" ")
            } else {
                format!("{fixed_prefix}{}", new_tokens.join(" "))
            };
            CompletionResult {
                completed,
                matches,
                ambiguous: true,
            }
        }
        CompletionTrigger::Tab => {
            if matches.is_empty() {
                return CompletionResult {
                    completed: raw_input.to_string(),
                    matches,
                    ambiguous: false,
                };
            }
            if matches.len() == 1 {
                let mut new_tokens = tokens.to_vec();
                if ends_with_space {
                    new_tokens.push(matches[0].0.clone());
                } else if let Some(last) = new_tokens.last_mut() {
                    *last = matches[0].0.clone();
                }
                return CompletionResult {
                    completed: format!("{fixed_prefix}{} ", new_tokens.join(" ")),
                    matches,
                    ambiguous: false,
                };
            }
            let lcp = longest_common_prefix(&matches);
            let mut completed = raw_input.to_string();
            if !ends_with_space && lcp.len() > prefix.len() {
                let mut new_tokens = tokens.to_vec();
                if let Some(last) = new_tokens.last_mut() {
                    *last = lcp;
                }
                completed = format!("{fixed_prefix}{}", new_tokens.join(" "));
            }
            CompletionResult {
                completed,
                matches,
                ambiguous: true,
            }
        }
    }
}

fn longest_common_prefix(matches: &[(String, String)]) -> String {
    let Some((first, _)) = matches.first() else {
        return String::new();
    };
    let mut prefix = first.clone();
    for (cand, _) in &matches[1..] {
        while !cand.starts_with(&prefix) {
            if prefix.pop().is_none() {
                break;
            }
        }
    }
    prefix
}

pub fn help_cli(dev: &Device, session: &CliSession, input: &str) -> Vec<(String, String)> {
    if let Some((_, pipe_part)) = input.rsplit_once('|') {
        let ends_with_space = pipe_part.ends_with(' ') || pipe_part.trim().is_empty();
        let pipe_tokens = split_shell_tokens(pipe_part);
        let prefix = if ends_with_space {
            ""
        } else {
            pipe_tokens.last().map(|s| s.as_str()).unwrap_or("")
        };
        return pipe_candidates(&pipe_tokens, ends_with_space)
            .into_iter()
            .filter(|(k, _)| k.starts_with(prefix))
            .collect();
    }
    let ends_with_space = input.ends_with(' ') || input.trim().is_empty();
    let tokens = split_shell_tokens(input);
    let prefix = if ends_with_space {
        ""
    } else {
        tokens.last().map(|s| s.as_str()).unwrap_or("")
    };
    context_candidates(dev, session, &tokens, ends_with_space)
        .into_iter()
        .filter(|(k, _)| k.starts_with(prefix))
        .collect()
}

fn context_candidates(
    dev: &Device,
    session: &CliSession,
    tokens: &[String],
    ends_with_space: bool,
) -> Vec<(String, String)> {
    let depth = if ends_with_space {
        tokens.len()
    } else {
        tokens.len().saturating_sub(1)
    };

    match &session.mode {
        CliMode::Operational => operational_candidates(dev, tokens, depth),
        CliMode::Configuration { edit_path } => {
            configuration_candidates(dev, edit_path, tokens, ends_with_space)
        }
    }
}

pub(super) fn syntax_caret(tokens: &[String], bad_idx: usize, msg: &str) -> String {
    let mut offset = 0usize;
    for (i, t) in tokens.iter().enumerate() {
        if i == bad_idx {
            break;
        }
        offset += t.len() + 1;
    }
    let line = tokens.join(" ");
    let spaces = " ".repeat(offset);
    format!("{line}\n{spaces}^\nsyntax error: {msg}")
}

fn split_shell_tokens(input: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    for ch in input.chars() {
        match ch {
            '"' => in_quotes = !in_quotes,
            c if c.is_whitespace() && !in_quotes => {
                if !cur.is_empty() {
                    tokens.push(std::mem::take(&mut cur));
                }
            }
            c => cur.push(c),
        }
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    tokens
}
