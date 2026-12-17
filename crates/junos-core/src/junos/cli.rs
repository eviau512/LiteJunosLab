use serde::{Deserialize, Serialize};

use crate::engine::SimEngine;
use crate::junos::cli_help::{
    configuration_candidates, matches_prefix, operational_candidates, pipe_candidates,
};
use crate::junos::cli_show::execute_show;
use crate::junos::config_tree::{apply_junos_config, diff_configs, ConfigNode, JunosConfigState};
use crate::model::{Device, DeviceId, Topology};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CliMode {
    Operational,
    Configuration { edit_path: Vec<String> },
}

fn default_screen_length() -> u16 {
    24
}

fn default_screen_width() -> u16 {
    80
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CliSession {
    pub user: String,
    pub mode: CliMode,
    #[serde(default)]
    pub loading_set: bool,
    #[serde(default)]
    pub loading_override: bool,
    #[serde(default = "default_screen_length")]
    pub screen_length: u16,
    #[serde(default = "default_screen_width")]
    pub screen_width: u16,
    #[serde(default = "default_true")]
    pub complete_on_space: bool,
    #[serde(default)]
    pub idle_timeout: u16,
    #[serde(default)]
    pub timestamp: bool,
    #[serde(default)]
    pub custom_prompt: Option<String>,
}

impl Default for CliSession {
    fn default() -> Self {
        Self {
            user: "lab".to_string(),
            mode: CliMode::Operational,
            loading_set: false,
            loading_override: false,
            screen_length: 24,
            screen_width: 80,
            complete_on_space: true,
            idle_timeout: 0,
            timestamp: false,
            custom_prompt: None,
        }
    }
}

impl CliSession {
    pub fn prompt(&self, host_name: &str) -> String {
        if let Some(p) = &self.custom_prompt {
            return format!("{p} ");
        }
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
        if session.loading_set {
            let trimmed_block: Vec<&str> = raw_line
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .collect();
            let is_hierarchical = trimmed_block
                .iter()
                .any(|l| l.ends_with('{') || l.ends_with(';') || *l == "}");
            if is_hierarchical {
                return load_hierarchical_block(topo, dev_id, session, &trimmed_block);
            }
        }
        let mut outputs = Vec::new();
        for line in raw_line.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if session.loading_set && is_load_eof(trimmed) {
                session.loading_set = false;
                session.loading_override = false;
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

    if session.loading_set && is_load_eof(raw_line.trim()) {
        session.loading_set = false;
        session.loading_override = false;
        return CliOutput::ok("load complete");
    }

    execute_single_cli_line(topo, engine, dev_id, session, raw_line)
}

fn load_hierarchical_block(
    topo: &mut Topology,
    dev_id: DeviceId,
    session: &mut CliSession,
    lines: &[&str],
) -> CliOutput {
    let mut stack: Vec<Vec<String>> = Vec::new();
    let mut stmts: Vec<(Vec<String>, bool)> = Vec::new();
    let mut saw_eof = false;

    for &raw in lines {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("/*") {
            continue;
        }
        if is_load_eof(line) {
            saw_eof = true;
            break;
        }
        if line == "}" {
            if stack.pop().is_none() {
                return CliOutput::err("error: unexpected '}' in hierarchical config");
            }
            continue;
        }
        let mut inactive = false;
        let rest = if let Some(r) = line.strip_prefix("inactive:") {
            inactive = true;
            r.trim()
        } else {
            line
        };
        if let Some(before_brace) = rest.strip_suffix('{') {
            let toks = split_shell_tokens(before_brace.trim());
            if toks.is_empty() {
                return CliOutput::err("error: empty block header before '{'");
            }
            stack.push(toks);
            if inactive {
                let full: Vec<String> = stack.iter().flatten().cloned().collect();
                stmts.push((full, true));
            }
        } else if let Some(stmt_body) = rest.strip_suffix(';') {
            let mut toks = split_shell_tokens(stmt_body.trim());
            if toks.is_empty() {
                continue;
            }
            if stack.is_empty() && toks.first().is_some_and(|t| t == "version") {
                continue;
            }
            let mut full: Vec<String> = stack.iter().flatten().cloned().collect();
            full.append(&mut toks);
            stmts.push((full, inactive));
        } else {
            return CliOutput::err(format!("syntax error in hierarchical input: '{line}'"));
        }
    }

    if !stack.is_empty() {
        return CliOutput::err("error: unclosed '{' in hierarchical config");
    }

    let Some(dev) = topo.devices.get_mut(&dev_id) else {
        return CliOutput::err("error: device not found");
    };
    let Some(junos) = &mut dev.junos else {
        return CliOutput::err("error: device does not run Junos OS");
    };

    if session.loading_override {
        junos.candidate = ConfigNode::new();
    }
    for (path, inactive) in stmts {
        if inactive {
            if !path.is_empty() && junos.candidate.get_path(&path).is_none() {
                junos.candidate.set(&path);
            }
            junos.candidate.set_active(&path, false);
        } else {
            junos.candidate.set(&path);
        }
    }
    if saw_eof {
        session.loading_set = false;
        session.loading_override = false;
    }
    CliOutput::ok("load complete")
}

fn is_load_eof(trimmed: &str) -> bool {
    matches!(trimmed, "^D" | "\x04" | "." | "eof" | "end")
}

#[derive(Debug, Clone)]
pub(super) enum PipeStage {
    DisplaySet,
    DisplayInheritance,
    Compare(Option<usize>),
    Match(String),
    Except(String),
    Find(String),
    Count,
    Last(usize),
    Trim(usize),
    NoMore,
}

pub(super) fn split_outside_quotes_once(input: &str, delim: char) -> Option<(&str, &str)> {
    let mut in_quotes = false;
    for (idx, ch) in input.char_indices() {
        if ch == '"' {
            in_quotes = !in_quotes;
        } else if ch == delim && !in_quotes {
            let left = &input[..idx];
            let right = &input[idx + ch.len_utf8()..];
            return Some((left, right));
        }
    }
    None
}

fn split_outside_quotes_all(input: &str, delim: char) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut in_quotes = false;
    let mut start = 0usize;
    for (idx, ch) in input.char_indices() {
        if ch == '"' {
            in_quotes = !in_quotes;
        } else if ch == delim && !in_quotes {
            parts.push(&input[start..idx]);
            start = idx + ch.len_utf8();
        }
    }
    parts.push(&input[start..]);
    parts
}

pub(super) fn parse_pipe_stages(pipe: &str) -> Result<Vec<PipeStage>, String> {
    let mut stages = Vec::new();
    for raw_stage in split_outside_quotes_all(pipe, '|') {
        let stage = raw_stage.trim();
        if stage.is_empty() {
            return Err("syntax error: empty pipe stage after '|'".into());
        }
        let toks = split_shell_tokens(stage);
        if toks.is_empty() {
            return Err("syntax error: empty pipe stage after '|'".into());
        }
        let first = toks[0].to_ascii_lowercase();
        const PIPE_CMDS: &[&str] = &[
            "compare", "count", "display", "except", "find", "last", "match", "no-more", "trim",
        ];
        let matched = resolve_command_name(&first, PIPE_CMDS)?;
        match matched {
            "display" => {
                let Some(sub) = toks.get(1).map(|s| s.to_ascii_lowercase()) else {
                    return Err("syntax error: missing argument after 'display'".into());
                };
                let sub_m = resolve_command_name(&sub, &["inheritance", "set"])?;
                match sub_m {
                    "set" => stages.push(PipeStage::DisplaySet),
                    "inheritance" => stages.push(PipeStage::DisplayInheritance),
                    _ => unreachable!(),
                }
            }
            "compare" => {
                if toks.len() == 1 {
                    stages.push(PipeStage::Compare(None));
                } else if toks.get(1).is_some_and(|s| matches_prefix(&s.to_ascii_lowercase(), "rollback")) {
                    let Some(idx_s) = toks.get(2) else {
                        return Err("syntax error: missing rollback number after 'compare rollback'".into());
                    };
                    let idx = idx_s
                        .parse::<usize>()
                        .map_err(|_| format!("syntax error: invalid rollback index '{idx_s}'"))?;
                    stages.push(PipeStage::Compare(Some(idx)));
                } else {
                    return Err(syntax_caret(&toks, 1, "unknown argument to 'compare'"));
                }
            }
            "match" => {
                let pat = toks.get(1..).map(|s| s.join(" ")).unwrap_or_default();
                if pat.is_empty() {
                    return Err("syntax error: missing pattern for 'match'".into());
                }
                stages.push(PipeStage::Match(pat));
            }
            "except" => {
                let pat = toks.get(1..).map(|s| s.join(" ")).unwrap_or_default();
                if pat.is_empty() {
                    return Err("syntax error: missing pattern for 'except'".into());
                }
                stages.push(PipeStage::Except(pat));
            }
            "find" => {
                let pat = toks.get(1..).map(|s| s.join(" ")).unwrap_or_default();
                if pat.is_empty() {
                    return Err("syntax error: missing pattern for 'find'".into());
                }
                stages.push(PipeStage::Find(pat));
            }
            "count" => stages.push(PipeStage::Count),
            "no-more" => stages.push(PipeStage::NoMore),
            "last" => {
                let n = if let Some(ns) = toks.get(1) {
                    ns.parse::<usize>()
                        .map_err(|_| format!("syntax error: invalid count '{ns}' for 'last'"))?
                } else {
                    10
                };
                stages.push(PipeStage::Last(n));
            }
            "trim" => {
                let Some(cs) = toks.get(1) else {
                    return Err("syntax error: missing column count for 'trim'".into());
                };
                let cols = cs
                    .parse::<usize>()
                    .map_err(|_| format!("syntax error: invalid column count '{cs}' for 'trim'"))?;
                stages.push(PipeStage::Trim(cols));
            }
            _ => unreachable!(),
        }
    }
    Ok(stages)
}

pub(super) fn resolve_command_name<'a>(input: &str, allowed: &[&'a str]) -> Result<&'a str, String> {
    if let Some(&exact) = allowed.iter().find(|&&c| c == input) {
        return Ok(exact);
    }
    let matches: Vec<&'a str> = allowed
        .iter()
        .copied()
        .filter(|c| matches_prefix(input, c))
        .collect();
    match matches.len() {
        0 => Err(format!("syntax error: unknown command '{input}'")),
        1 => Ok(matches[0]),
        _ => Err(format!(
            "error: '{input}' is ambiguous.\nPossible completions:\n{}",
            matches
                .iter()
                .map(|m| format!("  {m}"))
                .collect::<Vec<_>>()
                .join("\n")
        )),
    }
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

    // Split optional pipe filter outside quotes: cmd | filter
    let (cmd_part, pipe_part) = if let Some((left, right)) = split_outside_quotes_once(trimmed, '|') {
        (left.trim(), Some(right.trim()))
    } else {
        (trimmed, None)
    };

    let pipe_stages = if let Some(pipe) = pipe_part {
        match parse_pipe_stages(pipe) {
            Ok(st) => Some(st),
            Err(e) => return CliOutput::err(e),
        }
    } else {
        None
    };

    let tokens: Vec<String> = split_shell_tokens(cmd_part);
    if tokens.is_empty() {
        return CliOutput::ok("");
    }

    let mut out = match &session.mode {
        CliMode::Operational => {
            execute_operational(topo, engine, dev_id, session, &tokens, pipe_stages.as_deref(), false)
        }
        CliMode::Configuration { .. } => {
            let cmd = tokens[0].to_ascii_lowercase();
            const CONFIG_TOP_CMDS: &[&str] = &[
                "activate", "annotate", "commit", "copy", "deactivate", "delete", "edit", "exit",
                "help", "load", "quit", "rename", "rollback", "run", "save", "set", "show",
                "status", "top", "up", "wildcard",
            ];
            let resolved_top = resolve_command_name(&cmd, CONFIG_TOP_CMDS);
            match resolved_top {
                Ok("run") => {
                    if tokens.len() > 1 {
                        execute_operational(
                            topo,
                            engine,
                            dev_id,
                            session,
                            &tokens[1..],
                            pipe_stages.as_deref(),
                            true,
                        )
                    } else {
                        CliOutput::err("error: incomplete 'run' command")
                    }
                }
                Ok(resolved) => execute_configuration(
                    topo,
                    dev_id,
                    session,
                    &tokens,
                    resolved,
                    pipe_stages.as_deref(),
                ),
                Err(e) => {
                    if e.contains("ambiguous") {
                        CliOutput::err(e)
                    } else {
                        CliOutput::err(syntax_caret(&tokens, 0, "unknown configuration command"))
                    }
                }
            }
        }
    };

    if !out.is_error {
        if let Some(stages) = &pipe_stages {
            out.text = apply_pipe_stages(&out.text, stages);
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
    pipe_stages: Option<&[PipeStage]>,
    from_run: bool,
) -> CliOutput {
    let cmd = tokens[0].to_ascii_lowercase();
    let allowed: &[&str] = if from_run {
        &["clear", "help", "ping", "request", "set", "show", "traceroute"]
    } else {
        &[
            "clear",
            "configure",
            "edit",
            "exit",
            "help",
            "ping",
            "quit",
            "request",
            "set",
            "show",
            "traceroute",
        ]
    };

    let resolved = match resolve_command_name(&cmd, allowed) {
        Ok(r) => r,
        Err(e) => {
            if e.contains("ambiguous") {
                return CliOutput::err(e);
            }
            return CliOutput::err(syntax_caret(tokens, 0, "unknown command"));
        }
    };

    match resolved {
        "configure" | "edit" => {
            session.mode = CliMode::Configuration {
                edit_path: Vec::new(),
            };
            CliOutput::ok("Entering configuration mode\n[edit]")
        }
        "exit" | "quit" => CliOutput::ok("Session remains open in operational mode."),
        "help" => CliOutput::ok(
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
                "  traceroute <ip> [ttl <n> source <ip> no-resolve]",
                "  clear arp / clear lldp neighbors / clear interfaces statistics",
                "  clear ethernet-switching table [vlan <name>|interface <if>]",
                "  request system configuration rescue <save|delete>",
            ]
            .join("\n"),
        ),
        "ping" => execute_ping(topo, engine, dev_id, tokens),
        "traceroute" => execute_traceroute(topo, engine, dev_id, tokens),
        "clear" => execute_clear(topo, dev_id, tokens),
        "request" => {
            if tokens.len() >= 5
                && matches_prefix(&tokens[1].to_ascii_lowercase(), "system")
                && matches_prefix(&tokens[2].to_ascii_lowercase(), "configuration")
                && matches_prefix(&tokens[3].to_ascii_lowercase(), "rescue")
            {
                if let Some(dev) = topo.devices.get_mut(&dev_id) {
                    if let Some(j) = &mut dev.junos {
                        if matches_prefix(&tokens[4].to_ascii_lowercase(), "save") {
                            j.rescue = Some(j.active.clone());
                            return CliOutput::ok("Rescue configuration saved.");
                        }
                        if matches_prefix(&tokens[4].to_ascii_lowercase(), "delete") {
                            j.rescue = None;
                            return CliOutput::ok("Rescue configuration deleted.");
                        }
                    }
                }
            }
            CliOutput::err(syntax_caret(tokens, 1, "unknown request command"))
        }
        "set" => {
            if tokens.get(1).is_some_and(|s| matches_prefix(&s.to_ascii_lowercase(), "cli")) {
                let prop = tokens.get(2).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
                let val_opt = tokens.get(3).map(String::as_str);
                if matches_prefix(&prop, "screen-length") {
                    let Some(val_s) = val_opt else {
                        return CliOutput::err(syntax_caret(tokens, 2, "missing numeric screen-length"));
                    };
                    let Ok(n) = val_s.parse::<u16>() else {
                        return CliOutput::err(syntax_caret(tokens, 3, "invalid numeric value"));
                    };
                    session.screen_length = n;
                    return CliOutput::ok(format!("Screen length set to {n}"));
                }
                if matches_prefix(&prop, "screen-width") {
                    let Some(val_s) = val_opt else {
                        return CliOutput::err(syntax_caret(tokens, 2, "missing numeric screen-width"));
                    };
                    let Ok(n) = val_s.parse::<u16>() else {
                        return CliOutput::err(syntax_caret(tokens, 3, "invalid numeric value"));
                    };
                    session.screen_width = n;
                    return CliOutput::ok(format!("Screen width set to {n}"));
                }
                if matches_prefix(&prop, "complete-on-space") {
                    let val = val_opt.unwrap_or("on").to_ascii_lowercase();
                    match val.as_str() {
                        "on" => session.complete_on_space = true,
                        "off" => session.complete_on_space = false,
                        _ => return CliOutput::err(syntax_caret(tokens, 3, "expected 'on' or 'off'")),
                    }
                    return CliOutput::ok(format!("Complete-on-space set to {val}"));
                }
                if matches_prefix(&prop, "idle-timeout") {
                    let Some(val_s) = val_opt else {
                        return CliOutput::err(syntax_caret(tokens, 2, "missing numeric idle-timeout"));
                    };
                    let Ok(n) = val_s.parse::<u16>() else {
                        return CliOutput::err(syntax_caret(tokens, 3, "invalid numeric value"));
                    };
                    session.idle_timeout = n;
                    return CliOutput::ok(format!("Idle timeout set to {n} minutes"));
                }
                if matches_prefix(&prop, "timestamp") {
                    let val = val_opt.unwrap_or("on").to_ascii_lowercase();
                    match val.as_str() {
                        "on" => session.timestamp = true,
                        "off" => session.timestamp = false,
                        _ => return CliOutput::err(syntax_caret(tokens, 3, "expected 'on' or 'off'")),
                    }
                    return CliOutput::ok(format!("CLI timestamp set to {val}"));
                }
                if matches_prefix(&prop, "prompt") {
                    let Some(p) = val_opt else {
                        return CliOutput::err(syntax_caret(tokens, 2, "missing prompt string"));
                    };
                    session.custom_prompt = Some(p.to_string());
                    return CliOutput::ok(format!("CLI prompt set to '{p}'"));
                }
                return CliOutput::err(syntax_caret(tokens, 2, "unknown cli setting"));
            }
            CliOutput::err(syntax_caret(tokens, 1, "unknown set command"))
        }
        "show" => execute_show(topo, dev_id, session, tokens, 1, pipe_stages),
        _ => CliOutput::err(syntax_caret(tokens, 0, "unknown command")),
    }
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
    let mut source_ip: Option<std::net::IpAddr> = None;

    const PING_FLAGS: &[&str] = &["count", "rapid", "routing-instance", "size", "source", "ttl"];
    let mut i = 2usize;
    while i < tokens.len() {
        let flag = tokens[i].to_ascii_lowercase();
        let resolved_flag = match resolve_command_name(&flag, PING_FLAGS) {
            Ok(f) => f,
            Err(_) => return CliOutput::err(syntax_caret(tokens, i, "unknown ping option")),
        };
        match resolved_flag {
            "rapid" => rapid = true,
            "count" => {
                if let Some(n) = tokens.get(i + 1).and_then(|s| s.parse::<u16>().ok()) {
                    count = Some(n.clamp(1, 20));
                    i += 1;
                } else {
                    return CliOutput::err(syntax_caret(tokens, i, "missing numeric count"));
                }
            }
            "size" => {
                if let Some(n) = tokens.get(i + 1).and_then(|s| s.parse::<u16>().ok()) {
                    size = n;
                    i += 1;
                } else {
                    return CliOutput::err(syntax_caret(tokens, i, "missing numeric size"));
                }
            }
            "ttl" => {
                if let Some(n) = tokens.get(i + 1).and_then(|s| s.parse::<u8>().ok()) {
                    ttl = n.max(1);
                    i += 1;
                } else {
                    return CliOutput::err(syntax_caret(tokens, i, "missing numeric ttl"));
                }
            }
            "routing-instance" => {
                if let Some(inst) = tokens.get(i + 1) {
                    vrf = Some(inst.clone());
                    i += 1;
                } else {
                    return CliOutput::err(syntax_caret(tokens, i, "missing routing-instance name"));
                }
            }
            "source" => {
                let Some(src_ip) = tokens
                    .get(i + 1)
                    .and_then(|s| s.parse::<std::net::IpAddr>().ok())
                else {
                    return CliOutput::err(syntax_caret(tokens, i + 1, "invalid source IP address"));
                };
                source_ip = Some(src_ip);
                i += 1;
            }
            _ => unreachable!(),
        }
        i += 1;
    }

    let final_count = count.unwrap_or(if rapid { 5 } else { 4 });
    let wire_bytes = size as usize + 8;
    match dst_ip {
        std::net::IpAddr::V6(v6) => {
            let v6_src = match source_ip {
                Some(std::net::IpAddr::V6(s)) => Some(s),
                Some(std::net::IpAddr::V4(_)) => {
                    return CliOutput::err(
                        "error: IPv4 source address cannot be used with IPv6 destination",
                    );
                }
                None => None,
            };
            let res = engine.run_ping_v6_with_options(topo, dev_id, v6, final_count, ttl, v6_src);
            if rapid {
                let mut out = vec![format!("PING6 {v6} ({v6}): {size} data bytes")];
                let mut dots = String::new();
                for l in &res.lines {
                    if l.contains("bytes from") {
                        dots.push('!');
                    } else if l.contains("timeout") || l.contains("Unreachable") || l.contains("exceeded") {
                        dots.push('.');
                    }
                }
                if !dots.is_empty() {
                    out.push(dots);
                }
                for l in &res.lines {
                    if l.starts_with("--- ") || l.contains("packets transmitted") || l.contains("Simulation Mode") {
                        out.push(l.clone());
                    }
                }
                return CliOutput::ok(out.join("\n"));
            }
            let lines: Vec<String> = res
                .lines
                .into_iter()
                .map(|l| {
                    if size != 56 {
                        if l.starts_with("PING6 ") {
                            format!("PING6 {v6}: {size} data bytes")
                        } else if l.starts_with("64 bytes from") {
                            l.replacen("64 bytes from", &format!("{wire_bytes} bytes from"), 1)
                        } else {
                            l
                        }
                    } else {
                        l
                    }
                })
                .collect();
            CliOutput::ok(lines.join("\n"))
        }
        std::net::IpAddr::V4(v4) => {
            let v4_src = match source_ip {
                Some(std::net::IpAddr::V4(s)) => Some(s),
                Some(std::net::IpAddr::V6(_)) => {
                    return CliOutput::err(
                        "error: IPv6 source address cannot be used with IPv4 destination",
                    );
                }
                None => None,
            };
            let res = engine.run_ping_in_vrf_with_source(
                topo,
                dev_id,
                v4,
                final_count,
                ttl,
                vrf.as_deref(),
                v4_src,
            );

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
                for line in &mut lines {
                    if line.starts_with("64 bytes from") {
                        *line = line.replacen("64 bytes from", &format!("{wire_bytes} bytes from"), 1);
                    }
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
    let mut _no_resolve = false;
    let mut source_ip: Option<std::net::IpAddr> = None;

    const TRACE_FLAGS: &[&str] = &["no-resolve", "source", "ttl"];
    let mut i = 2usize;
    while i < tokens.len() {
        let flag = tokens[i].to_ascii_lowercase();
        let resolved_flag = match resolve_command_name(&flag, TRACE_FLAGS) {
            Ok(f) => f,
            Err(_) => return CliOutput::err(syntax_caret(tokens, i, "unknown traceroute option")),
        };
        match resolved_flag {
            "no-resolve" => _no_resolve = true,
            "ttl" => {
                if let Some(n) = tokens.get(i + 1).and_then(|s| s.parse::<u8>().ok()) {
                    max_ttl = n.clamp(1, 30);
                    i += 1;
                } else {
                    return CliOutput::err(syntax_caret(tokens, i, "missing numeric ttl"));
                }
            }
            "source" => {
                let Some(ip) = tokens
                    .get(i + 1)
                    .and_then(|s| s.parse::<std::net::IpAddr>().ok())
                else {
                    return CliOutput::err(syntax_caret(tokens, i + 1, "invalid source IP address"));
                };
                source_ip = Some(ip);
                i += 1;
            }
            _ => unreachable!(),
        }
        i += 1;
    }

    match dst_ip {
        std::net::IpAddr::V6(v6) => {
            let v6_src = match source_ip {
                Some(std::net::IpAddr::V6(s)) => Some(s),
                Some(std::net::IpAddr::V4(_)) => {
                    return CliOutput::err(
                        "error: IPv4 source address cannot be used with IPv6 destination",
                    );
                }
                None => None,
            };
            let res = engine.run_traceroute_v6_with_source(topo, dev_id, v6, max_ttl, v6_src);
            let mut out = format!("traceroute6 to {v6}, {max_ttl} hops max\n");
            if res.hops.is_empty() && engine.has_pending_events() {
                out.push_str("  [Simulation Mode] Traceroute queued — use Step / Auto-Play in Packet Inspector.\n");
            }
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
            let v4_src = match source_ip {
                Some(std::net::IpAddr::V4(s)) => Some(s),
                Some(std::net::IpAddr::V6(_)) => {
                    return CliOutput::err(
                        "error: IPv6 source address cannot be used with IPv4 destination",
                    );
                }
                None => None,
            };
            let res = engine.run_traceroute_with_source(topo, dev_id, v4, max_ttl, v4_src);
            let mut out = format!("traceroute to {v4}, {max_ttl} hops max, 40 byte packets\n");
            if res.hops.is_empty() && engine.has_pending_events() {
                out.push_str("  [Simulation Mode] Traceroute queued — use Step / Auto-Play in Packet Inspector.\n");
            }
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
            dev.mac_table.retain(|_, e| !e.dynamic);
            return CliOutput::ok("MAC learning log cleared.");
        }
        if matches_prefix(&sub2, "statistics") {
            for iface in dev.interfaces.values_mut() {
                iface.rx_frames = 0;
                iface.tx_frames = 0;
            }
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
            dev.lldp_neighbors.clear();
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
    resolved_cmd: &str,
    pipe_stages: Option<&[PipeStage]>,
) -> CliOutput {
    let mut edit_path = match &session.mode {
        CliMode::Configuration { edit_path } => edit_path.clone(),
        CliMode::Operational => Vec::new(),
    };

    match resolved_cmd {
        "exit" | "quit" => {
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
            }
            edit_path.pop();
            session.mode = CliMode::Configuration {
                edit_path: edit_path.clone(),
            };
            let banner = session.edit_banner().unwrap_or_default();
            return CliOutput::ok(banner);
        }
        "top" => {
            session.mode = CliMode::Configuration {
                edit_path: Vec::new(),
            };
            return CliOutput::ok("[edit]");
        }
        "up" => {
            let levels = if let Some(lvl_s) = tokens.get(1) {
                match lvl_s.parse::<usize>() {
                    Ok(n) if n >= 1 => n,
                    _ => return CliOutput::err(syntax_caret(tokens, 1, "expected positive integer level count")),
                }
            } else {
                1
            };
            for _ in 0..levels {
                edit_path.pop();
            }
            session.mode = CliMode::Configuration {
                edit_path: edit_path.clone(),
            };
            return CliOutput::ok(session.edit_banner().unwrap_or_default());
        }
        "edit" => {
            if tokens.len() < 2 {
                return CliOutput::err("error: missing hierarchy path for 'edit'");
            }
            edit_path.extend(tokens[1..].iter().cloned());
            session.mode = CliMode::Configuration {
                edit_path: edit_path.clone(),
            };
            return CliOutput::ok(session.edit_banner().unwrap_or_default());
        }
        "status" => {
            let banner = session.edit_banner().unwrap_or_else(|| "[edit]".into());
            return CliOutput::ok(format!(
                "Users currently editing the configuration:\n  {} terminal u0 (pid 1340)\n      {{master:0}}{banner}",
                session.user
            ));
        }
        "help" => {
            return CliOutput::ok(
                [
                    "Configuration mode commands:",
                    "  edit <hierarchy>          Navigate into hierarchy",
                    "  up [n] / top / exit       Move up or exit configuration mode",
                    "  set <path>                Add or modify configuration statement",
                    "  delete <path>             Remove configuration statement",
                    "  wildcard delete <pat>     Delete statements matching wildcard pattern",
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
            );
        }
        _ => {}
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

    match resolved_cmd {
        "set" => {
            if tokens.len() < 2 {
                return CliOutput::err("error: incomplete 'set' statement");
            }
            let mut full = edit_path.clone();
            full.extend(tokens[1..].iter().cloned());
            junos.candidate.set(&full);
            CliOutput::ok("")
        }
        "delete" => {
            if tokens.len() < 2 {
                return CliOutput::err("error: incomplete 'delete' statement");
            }
            let mut full = edit_path.clone();
            full.extend(tokens[1..].iter().cloned());
            if junos.candidate.delete(&full) {
                CliOutput::ok("")
            } else {
                CliOutput::err("warning: statement not found")
            }
        }
        "wildcard" => {
            if tokens.len() < 3 || !matches_prefix(&tokens[1].to_ascii_lowercase(), "delete") {
                return CliOutput::err("Usage: wildcard delete <hierarchy-with-*>");
            }
            let mut full = edit_path.clone();
            full.extend(tokens[2..].iter().cloned());
            let removed = delete_wildcard_paths(&mut junos.candidate, &full);
            if removed > 0 {
                CliOutput::ok(format!("matched and deleted {removed} statement(s)"))
            } else {
                CliOutput::err("warning: no matching statements found")
            }
        }
        "copy" | "rename" => {
            let Some(to_pos) = tokens.iter().position(|t| t == "to") else {
                return CliOutput::err(format!("Usage: {resolved_cmd} <source> to <destination>"));
            };
            if to_pos <= 1 || to_pos + 1 >= tokens.len() {
                return CliOutput::err(format!("Usage: {resolved_cmd} <source> to <destination>"));
            }
            let mut src = edit_path.clone();
            src.extend(tokens[1..to_pos].iter().cloned());
            let rhs = &tokens[to_pos + 1..];
            let res = if resolved_cmd == "copy" {
                junos.candidate.copy_path(&src, rhs)
            } else {
                junos.candidate.rename_path(&src, rhs)
            };
            match res {
                Ok(()) => CliOutput::ok(""),
                Err(e) => CliOutput::err(e),
            }
        }
        "deactivate" | "activate" => {
            if tokens.len() < 2 {
                return CliOutput::err(format!(
                    "error: missing statement path for '{resolved_cmd}'"
                ));
            }
            let mut full = edit_path.clone();
            full.extend(tokens[1..].iter().cloned());
            if full.is_empty() {
                return CliOutput::err("error: cannot deactivate root configuration");
            }
            let active = resolved_cmd == "activate";
            if junos.candidate.set_active(&full, active) {
                CliOutput::ok("")
            } else {
                CliOutput::err("warning: statement not found")
            }
        }
        "annotate" => {
            if tokens.len() < 3 {
                return CliOutput::err("Usage: annotate <path-token...> \"<comment>\"");
            }
            let mut full = edit_path.clone();
            full.extend(tokens[1..tokens.len() - 1].iter().cloned());
            let text = tokens[tokens.len() - 1].clone();
            if junos.candidate.annotate(&full, text) {
                CliOutput::ok("")
            } else {
                CliOutput::err("warning: statement not found")
            }
        }
        "load" => {
            let sub = tokens.get(1).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
            if matches_prefix(&sub, "set") {
                if tokens
                    .get(2)
                    .is_some_and(|s| matches_prefix(&s.to_ascii_lowercase(), "terminal") || matches_prefix(&s.to_ascii_lowercase(), "relative"))
                {
                    session.loading_set = true;
                    session.loading_override = false;
                    return CliOutput::ok("[Type ^D at a new line to end input]");
                }
                return CliOutput::err("Usage: load set terminal");
            }
            if matches_prefix(&sub, "merge") {
                if tokens.get(2).is_some_and(|s| matches_prefix(&s.to_ascii_lowercase(), "terminal")) {
                    session.loading_set = true;
                    session.loading_override = false;
                    return CliOutput::ok("[Type ^D at a new line to end input]");
                }
                return CliOutput::err("Usage: load merge terminal");
            }
            if matches_prefix(&sub, "override") {
                if tokens.get(2).is_some_and(|s| matches_prefix(&s.to_ascii_lowercase(), "terminal")) {
                    session.loading_set = true;
                    session.loading_override = true;
                    return CliOutput::ok("[Type ^D at a new line to end input]");
                }
                return CliOutput::err("Usage: load override terminal");
            }
            if matches_prefix(&sub, "factory-default") {
                let def = JunosConfigState::new_default(&dev_name, dev_kind, os_mode);
                junos.candidate = def.active;
                return CliOutput::ok("load complete");
            }
            CliOutput::err("Usage: load <set terminal | merge terminal | override terminal | factory-default>")
        }
        "save" => {
            if tokens.get(1).is_some_and(|s| matches_prefix(&s.to_ascii_lowercase(), "terminal")) {
                CliOutput::ok(junos.candidate.render_hierarchical(&[]))
            } else {
                CliOutput::err("Usage: save terminal")
            }
        }
        "show" => {
            let mut path = edit_path.clone();
            path.extend(tokens[1..].iter().cloned());
            if let Some(stages) = pipe_stages {
                if let Some(PipeStage::Compare(rb_idx)) = stages.iter().find(|s| matches!(s, PipeStage::Compare(_))) {
                    let idx = rb_idx.unwrap_or(0);
                    let diff = if idx == 0 {
                        if path.is_empty() {
                            junos.diff_candidate_vs_active()
                        } else {
                            let empty = ConfigNode::default();
                            let a = junos.active.get_path(&path).unwrap_or(&empty);
                            let c = junos.candidate.get_path(&path).unwrap_or(&empty);
                            diff_configs(a, c)
                        }
                    } else if let Some(entry) = junos.rollbacks.get(idx - 1) {
                        if path.is_empty() {
                            diff_configs(&entry.config, &junos.candidate)
                        } else {
                            let empty = ConfigNode::default();
                            let a = entry.config.get_path(&path).unwrap_or(&empty);
                            let c = junos.candidate.get_path(&path).unwrap_or(&empty);
                            diff_configs(a, c)
                        }
                    } else {
                        return CliOutput::err(format!("error: rollback {idx} not found"));
                    };
                    return CliOutput::ok(if diff.is_empty() {
                        "No differences between candidate and active configuration.".into()
                    } else {
                        diff
                    });
                }
                if stages.iter().any(|s| matches!(s, PipeStage::DisplaySet)) {
                    let lines = if path.is_empty() {
                        junos.candidate.render_set(&[])
                    } else if let Some(sub) = junos.candidate.get_path(&path) {
                        sub.render_set(&path)
                    } else {
                        Vec::new()
                    };
                    return CliOutput::ok(lines.join("\n"));
                }
            }
            let text = junos.candidate.render_hierarchical(&path);
            CliOutput::ok(if text.is_empty() {
                "## Empty".into()
            } else {
                text
            })
        }
        "rollback" => {
            if let Some(arg) = tokens.get(1) {
                if matches_prefix(&arg.to_ascii_lowercase(), "rescue") {
                    if let Some(rescue) = &junos.rescue {
                        junos.candidate = rescue.clone();
                        return CliOutput::ok("load complete");
                    }
                    return CliOutput::err("error: no rescue configuration saved");
                }
                let Ok(idx) = arg.parse::<usize>() else {
                    return CliOutput::err(syntax_caret(tokens, 1, "invalid rollback number (expected 0..49 or rescue)"));
                };
                match junos.rollback(idx) {
                    Ok(msg) => CliOutput::ok(msg),
                    Err(e) => CliOutput::err(e),
                }
            } else {
                match junos.rollback(0) {
                    Ok(msg) => CliOutput::ok(msg),
                    Err(e) => CliOutput::err(e),
                }
            }
        }
        "commit" => {
            const COMMIT_FLAGS: &[&str] = &["and-quit", "check", "comment", "confirmed"];
            let mut is_check = false;
            let mut is_and_quit = false;
            let mut confirmed_mins: Option<u32> = None;
            let mut comment: Option<String> = None;

            let mut i = 1usize;
            while i < tokens.len() {
                let raw_tok = tokens[i].to_ascii_lowercase();
                let flag = match resolve_command_name(&raw_tok, COMMIT_FLAGS) {
                    Ok(f) => f,
                    Err(e) => {
                        if e.contains("ambiguous") {
                            return CliOutput::err(e);
                        }
                        return CliOutput::err(syntax_caret(tokens, i, "unknown commit option"));
                    }
                };
                match flag {
                    "check" => is_check = true,
                    "and-quit" => is_and_quit = true,
                    "comment" => {
                        let Some(c) = tokens.get(i + 1) else {
                            return CliOutput::err(syntax_caret(tokens, i, "missing comment string"));
                        };
                        comment = Some(c.clone());
                        i += 1;
                    }
                    "confirmed" => {
                        if let Some(next_tok) = tokens.get(i + 1) {
                            let next_low = next_tok.to_ascii_lowercase();
                            if resolve_command_name(&next_low, COMMIT_FLAGS).is_ok() {
                                confirmed_mins = Some(10);
                            } else {
                                match next_tok.parse::<u32>() {
                                    Ok(m) if (1..=65535).contains(&m) => {
                                        confirmed_mins = Some(m);
                                        i += 1;
                                    }
                                    Ok(_) => {
                                        return CliOutput::err(syntax_caret(
                                            tokens,
                                            i + 1,
                                            "confirmed minutes out of range (1..65535)",
                                        ));
                                    }
                                    Err(_) => {
                                        return CliOutput::err(syntax_caret(
                                            tokens,
                                            i + 1,
                                            "invalid confirmed minutes (expected 1..65535)",
                                        ));
                                    }
                                }
                            }
                        } else {
                            confirmed_mins = Some(10);
                        }
                    }
                    _ => unreachable!(),
                }
                i += 1;
            }

            if is_check && (is_and_quit || confirmed_mins.is_some() || comment.is_some()) {
                return CliOutput::err(
                    "error: 'commit check' cannot be combined with 'confirmed', 'and-quit', or 'comment'",
                );
            }

            if is_check {
                return match junos.commit_check(os_mode, is_switch) {
                    Ok(msg) => CliOutput::ok(msg),
                    Err(e) => CliOutput::err(e),
                };
            }

            match junos.commit(os_mode, is_switch, &session.user, comment) {
                Ok(mut msg) => {
                    if let Some(mins) = confirmed_mins {
                        junos.commit_confirmed_remaining = Some(mins * 60);
                        msg = format!(
                            "commit confirmed will be automatically rolled back in {mins} minutes unless confirmed\ncommit complete"
                        );
                    }
                    apply_junos_config(dev);
                    topo.recompute_link_states();
                    if is_and_quit {
                        session.mode = CliMode::Operational;
                        msg.push_str("\nExiting configuration mode");
                    }
                    CliOutput::ok(msg)
                }
                Err(e) => CliOutput::err(e),
            }
        }
        _ => CliOutput::err(syntax_caret(tokens, 0, "unknown configuration command")),
    }
}

fn wildcard_matches(pattern: &str, text: &str) -> bool {
    if !pattern.contains('*') {
        return pattern == text;
    }
    let parts: Vec<&str> = pattern.split('*').collect();
    let mut rest = text;
    if !pattern.starts_with('*') {
        let first = parts[0];
        if !rest.starts_with(first) {
            return false;
        }
        rest = &rest[first.len()..];
    }
    for part in &parts[1..parts.len().saturating_sub(1)] {
        if part.is_empty() {
            continue;
        }
        if let Some(pos) = rest.find(part) {
            rest = &rest[pos + part.len()..];
        } else {
            return false;
        }
    }
    if !pattern.ends_with('*') {
        if let Some(last) = parts.last() {
            return rest.ends_with(last);
        }
    }
    true
}

fn delete_wildcard_paths(node: &mut ConfigNode, path: &[String]) -> usize {
    if path.is_empty() {
        return 0;
    }
    let pat = &path[0];
    let matching_keys: Vec<String> = node
        .children
        .keys()
        .filter(|k| wildcard_matches(pat, k))
        .cloned()
        .collect();
    if path.len() == 1 {
        let mut count = 0;
        for k in matching_keys {
            if node.children.remove(&k).is_some() {
                count += 1;
            }
        }
        return count;
    }
    let mut count = 0;
    for k in matching_keys {
        let mut is_empty = false;
        if let Some(child) = node.children.get_mut(&k) {
            count += delete_wildcard_paths(child, &path[1..]);
            is_empty = child.children.is_empty();
        }
        if is_empty {
            node.children.remove(&k);
        }
    }
    count
}

pub(super) fn apply_pipe_stages(text: &str, stages: &[PipeStage]) -> String {
    let mut out = text.to_string();
    for stage in stages {
        match stage {
            PipeStage::DisplaySet
            | PipeStage::DisplayInheritance
            | PipeStage::Compare(_)
            | PipeStage::NoMore => {}
            PipeStage::Match(pat) => {
                out = out
                    .lines()
                    .filter(|l| l.contains(pat.as_str()))
                    .collect::<Vec<_>>()
                    .join("\n");
            }
            PipeStage::Except(pat) => {
                out = out
                    .lines()
                    .filter(|l| !l.contains(pat.as_str()))
                    .collect::<Vec<_>>()
                    .join("\n");
            }
            PipeStage::Find(pat) => {
                let mut found = false;
                out = out
                    .lines()
                    .filter(|l| {
                        if l.contains(pat.as_str()) {
                            found = true;
                        }
                        found
                    })
                    .collect::<Vec<_>>()
                    .join("\n");
            }
            PipeStage::Count => {
                let count = out.lines().filter(|l| !l.is_empty()).count();
                out = format!("Count: {count} lines");
            }
            PipeStage::Last(n) => {
                let lines: Vec<&str> = out.lines().collect();
                let start = lines.len().saturating_sub(*n);
                out = lines[start..].join("\n");
            }
            PipeStage::Trim(cols) => {
                out = out
                    .lines()
                    .map(|l| l.chars().skip(*cols).collect::<String>())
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
    // Handle pipe filter completion (after '|' outside quotes)
    if let Some((before_pipe, pipe_part)) = input.rsplit_once('|') {
        if !before_pipe.contains('"') || before_pipe.matches('"').count() % 2 == 0 {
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
        .filter(|(k, _)| !k.starts_with('<') && !k.starts_with('[') && k.starts_with(prefix))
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
    if let Some((before, pipe_part)) = input.rsplit_once('|') {
        if before.matches('"').count() % 2 == 0 {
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

pub(super) fn split_shell_tokens(input: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut escaped = false;
    for ch in input.chars() {
        if escaped {
            cur.push(ch);
            escaped = false;
            continue;
        }
        if ch == '\\' && in_quotes {
            escaped = true;
            continue;
        }
        match ch {
            '"' => in_quotes = !in_quotes,
            '[' | ']' if !in_quotes => {
                if !cur.is_empty() {
                    tokens.push(std::mem::take(&mut cur));
                }
                tokens.push(ch.to_string());
            }
            c if c.is_whitespace() && !in_quotes => {
                if !cur.is_empty() {
                    tokens.push(std::mem::take(&mut cur));
                }
            }
            c => cur.push(c),
        }
    }
    if escaped {
        cur.push('\\');
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    tokens
}
