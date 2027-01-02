use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

use crate::engine::SimEngine;
use crate::junos::cli_help::{
    apropos_search, configuration_candidates, matches_prefix, operational_candidates,
    pipe_candidates_for_mode, resolve_config_path, resolve_wildcard_delete_path,
    validate_edit_path, ConfigPathMode,
};
use crate::junos::cli_show::execute_show;
use crate::junos::config_tree::{
    apply_junos_config, diff_configs, effective_active_config, ConfigNode, JunosConfigState,
};
use crate::model::{Device, DeviceId, DeviceKind, Ipv4Cidr, Topology};
use crate::packet::ServiceProto;
use crate::protocols::firewall_policy::evaluate_export_policy;
use crate::protocols::recompute_control_plane;
use crate::protocols::types::{NatKind, RoutingProtocol};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum ConfigEditMode {
    #[default]
    Shared,
    Exclusive,
    Private,
    Batch,
    Dynamic,
}

impl ConfigEditMode {
    pub fn label(self) -> &'static str {
        match self {
            Self::Shared => "shared",
            Self::Exclusive => "exclusive",
            Self::Private => "private",
            Self::Batch => "batch",
            Self::Dynamic => "dynamic",
        }
    }
}

static NEXT_SESSION_ID: AtomicU64 = AtomicU64::new(1);

fn next_session_id() -> u64 {
    NEXT_SESSION_ID.fetch_add(1, Ordering::Relaxed)
}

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
    #[serde(default = "next_session_id")]
    pub session_id: u64,
    #[serde(default)]
    pub config_mode: ConfigEditMode,
    #[serde(default)]
    pub private_candidate: Option<ConfigNode>,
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
    #[serde(default)]
    pub loading_hierarchical: bool,
    #[serde(default)]
    pub loading_relative: bool,
    #[serde(default)]
    pub loading_replace: bool,
    #[serde(default)]
    pub loading_patch: bool,
    #[serde(default)]
    pub loading_update: bool,
    #[serde(default)]
    pub loading_buffer: Vec<String>,
    #[serde(default)]
    pub screen_length_explicit: bool,
    #[serde(default)]
    pub monitored_logs: Vec<String>,
    #[serde(skip)]
    pub pager_lines: Vec<String>,
    #[serde(skip)]
    pub pager_offset: usize,
    #[serde(skip)]
    pub pager_page_size: usize,
}

impl Default for CliSession {
    fn default() -> Self {
        Self {
            user: "lab".to_string(),
            mode: CliMode::Operational,
            session_id: next_session_id(),
            config_mode: ConfigEditMode::Shared,
            private_candidate: None,
            loading_set: false,
            loading_override: false,
            screen_length: 24,
            screen_width: 80,
            complete_on_space: true,
            idle_timeout: 0,
            timestamp: false,
            custom_prompt: None,
            loading_hierarchical: false,
            loading_relative: false,
            loading_replace: false,
            loading_patch: false,
            loading_update: false,
            loading_buffer: Vec::new(),
            screen_length_explicit: false,
            monitored_logs: Vec::new(),
            pager_lines: Vec::new(),
            pager_offset: 0,
            pager_page_size: 0,
        }
    }
}

impl CliSession {
    pub fn is_paging(&self) -> bool {
        self.pager_offset < self.pager_lines.len()
    }

    pub fn clear_pager(&mut self) {
        self.pager_lines.clear();
        self.pager_offset = 0;
        self.pager_page_size = 0;
    }

    fn format_pager_chunk(&mut self) -> String {
        let page = self.pager_page_size.max(1);
        self.format_pager_chunk_lines(page)
    }

    fn format_pager_chunk_lines(&mut self, count: usize) -> String {
        let total = self.pager_lines.len();
        let step = count.max(1);
        let start = self.pager_offset.min(total);
        let end = (start + step).min(total);
        let chunk = self.pager_lines[start..end].join("\n");
        self.pager_offset = end;
        if end < total {
            let pct = ((end * 100) / total).clamp(1, 99);
            format!("{chunk}\n---(more {pct}%)---")
        } else {
            self.clear_pager();
            chunk
        }
    }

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

fn reset_loading_state(session: &mut CliSession) {
    session.loading_set = false;
    session.loading_override = false;
    session.loading_hierarchical = false;
    session.loading_relative = false;
    session.loading_replace = false;
    session.loading_patch = false;
    session.loading_update = false;
    session.loading_buffer.clear();
}

fn finish_load_session(
    topo: &mut Topology,
    dev_id: DeviceId,
    session: &mut CliSession,
) -> CliOutput {
    if session.loading_patch {
        let buffered = std::mem::take(&mut session.loading_buffer);
        let refs: Vec<&str> = buffered.iter().map(String::as_str).collect();
        let res = load_patch_block(topo, dev_id, session, &refs);
        reset_loading_state(session);
        return res;
    }
    if session.loading_hierarchical || session.loading_replace {
        let buffered = std::mem::take(&mut session.loading_buffer);
        if !buffered.is_empty() {
            let refs: Vec<&str> = buffered.iter().map(String::as_str).collect();
            let res = load_hierarchical_block(topo, dev_id, session, &refs);
            reset_loading_state(session);
            return res;
        }
    }
    if session.loading_update {
        let buffered = std::mem::take(&mut session.loading_buffer);
        let refs: Vec<&str> = buffered.iter().map(String::as_str).collect();
        let res = load_set_update_block(topo, dev_id, session, &refs);
        reset_loading_state(session);
        return res;
    }
    reset_loading_state(session);
    CliOutput::ok("load complete")
}

fn load_set_update_block(
    topo: &mut Topology,
    dev_id: DeviceId,
    session: &mut CliSession,
    lines: &[&str],
) -> CliOutput {
    let Some(dev_snap) = topo.devices.get(&dev_id).cloned() else {
        return CliOutput::err("error: device not found");
    };
    let Some(dev) = topo.devices.get_mut(&dev_id) else {
        return CliOutput::err("error: device not found");
    };
    let Some(junos) = &mut dev.junos else {
        return CliOutput::err("error: device does not run Junos OS");
    };
    let base_path = if session.loading_relative {
        match &session.mode {
            CliMode::Configuration { edit_path } => edit_path.clone(),
            CliMode::Operational => Vec::new(),
        }
    } else {
        Vec::new()
    };
    let cand = effective_candidate_mut(junos, session);
    let mut next_cand = if base_path.is_empty() {
        ConfigNode::new()
    } else {
        let mut staged = cand.clone();
        staged.clear_subtree_unchecked(&base_path);
        staged
    };
    for (line_idx, raw_line) in lines.iter().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let ltoks = match split_shell_tokens_checked(line) {
            Ok(t) => t,
            Err(e) => return CliOutput::err(format!("line {}: {e}", line_idx + 1)),
        };
        if ltoks.is_empty() {
            continue;
        }
        let op = ltoks[0].to_ascii_lowercase();
        if ltoks.len() < 2 {
            return CliOutput::err(format!(
                "error: line {}: incomplete '{op}' statement",
                line_idx + 1
            ));
        }
        match op.as_str() {
            "set" => {
                if let Err(e) = validate_set_syntax(&ltoks[1..]) {
                    return CliOutput::err(format!("line {}: {e}", line_idx + 1));
                }
                let full = match resolve_config_path(
                    &dev_snap,
                    &next_cand,
                    &base_path,
                    &ltoks[1..],
                    ConfigPathMode::Set,
                ) {
                    Ok(p) => p,
                    Err(e) => return CliOutput::err(format!("line {}: {e}", line_idx + 1)),
                };
                if next_cand.would_clobber_protected(&full) {
                    return CliOutput::err(format!(
                        "error: line {}: statement is protected",
                        line_idx + 1
                    ));
                }
                next_cand.set(&full);
            }
            "delete" => {
                let full = match resolve_config_path(
                    &dev_snap,
                    &next_cand,
                    &base_path,
                    &ltoks[1..],
                    ConfigPathMode::Existing,
                ) {
                    Ok(p) => p,
                    Err(e) => return CliOutput::err(format!("line {}: {e}", line_idx + 1)),
                };
                if next_cand.is_path_or_descendant_protected(&full) {
                    return CliOutput::err(format!(
                        "error: line {}: statement is protected",
                        line_idx + 1
                    ));
                }
                next_cand.delete(&full);
            }
            "deactivate" => {
                let full = match resolve_config_path(
                    &dev_snap,
                    &next_cand,
                    &base_path,
                    &ltoks[1..],
                    ConfigPathMode::Existing,
                ) {
                    Ok(p) => p,
                    Err(e) => return CliOutput::err(format!("line {}: {e}", line_idx + 1)),
                };
                if next_cand.is_path_or_descendant_protected(&full) {
                    return CliOutput::err(format!(
                        "error: line {}: statement is protected",
                        line_idx + 1
                    ));
                }
                next_cand.set_active(&full, false);
            }
            "activate" => {
                let full = match resolve_config_path(
                    &dev_snap,
                    &next_cand,
                    &base_path,
                    &ltoks[1..],
                    ConfigPathMode::Existing,
                ) {
                    Ok(p) => p,
                    Err(e) => return CliOutput::err(format!("line {}: {e}", line_idx + 1)),
                };
                if next_cand.is_path_or_descendant_protected(&full) {
                    return CliOutput::err(format!(
                        "error: line {}: statement is protected",
                        line_idx + 1
                    ));
                }
                next_cand.set_active(&full, true);
            }
            "protect" => {
                let full = match resolve_config_path(
                    &dev_snap,
                    &next_cand,
                    &base_path,
                    &ltoks[1..],
                    ConfigPathMode::Existing,
                ) {
                    Ok(p) => p,
                    Err(e) => return CliOutput::err(format!("line {}: {e}", line_idx + 1)),
                };
                next_cand.set_protected(&full, true);
            }
            "annotate" if ltoks.len() >= 3 => {
                let full = match resolve_config_path(
                    &dev_snap,
                    &next_cand,
                    &base_path,
                    &ltoks[1..ltoks.len() - 1],
                    ConfigPathMode::Existing,
                ) {
                    Ok(p) => p,
                    Err(e) => return CliOutput::err(format!("line {}: {e}", line_idx + 1)),
                };
                next_cand.annotate(&full, ltoks[ltoks.len() - 1].clone());
            }
            _ => {
                return CliOutput::err(format!(
                    "error: line {}: expected set/delete/activate/deactivate",
                    line_idx + 1
                ));
            }
        }
    }
    if cand.rollback_alters_protected(&next_cand) {
        return CliOutput::err("error: cannot update protected configuration");
    }
    *cand = next_cand;
    CliOutput::ok("load complete")
}

fn looks_like_hierarchical_line(trimmed: &str) -> bool {
    if trimmed.starts_with('#') {
        return false;
    }
    if trimmed.starts_with("/*") || trimmed == "}" {
        return true;
    }
    let first_word = trimmed
        .split_whitespace()
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    if matches!(first_word.as_str(), "set" | "delete" | "activate" | "deactivate") {
        return false;
    }
    let mut in_quotes = false;
    let mut escaped = false;
    let mut last_non_ws = None;
    for ch in trimmed.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' && in_quotes {
            escaped = true;
            continue;
        }
        if ch == '"' {
            in_quotes = !in_quotes;
            last_non_ws = Some(ch);
            continue;
        }
        if !in_quotes && ch == '#' {
            break;
        }
        if !in_quotes && !ch.is_whitespace() {
            last_non_ws = Some(ch);
        }
    }
    matches!(last_non_ws, Some('{') | Some(';') | Some('}'))
}

pub fn execute_cli_line(
    topo: &mut Topology,
    engine: &mut SimEngine,
    dev_id: DeviceId,
    session: &mut CliSession,
    raw_line: &str,
) -> CliOutput {
    if raw_line.contains('\n') {
        let lines: Vec<&str> = raw_line.lines().collect();
        let mut outputs = Vec::new();
        for (idx, line) in lines.iter().enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if session.loading_set && is_load_eof(trimmed) {
                let res = finish_load_session(topo, dev_id, session);
                if res.is_error {
                    return res;
                }
                if !res.text.is_empty() {
                    outputs.push(res.text);
                }
                continue;
            }
            if session.loading_set {
                if session.loading_patch {
                    session.loading_buffer.push(trimmed.to_string());
                    continue;
                }
                if session.loading_hierarchical
                    || session.loading_replace
                    || session.loading_update
                    || looks_like_hierarchical_line(trimmed)
                {
                    if looks_like_hierarchical_line(trimmed) {
                        session.loading_hierarchical = true;
                    }
                    session.loading_buffer.push(trimmed.to_string());
                    continue;
                }
                let out = apply_load_set_statement(topo, dev_id, session, trimmed);
                if out.is_error {
                    if lines[idx + 1..].iter().any(|l| is_load_eof(l.trim())) {
                        reset_loading_state(session);
                    }
                    return out;
                }
                if !out.text.is_empty() {
                    outputs.push(out.text);
                }
                continue;
            }
            let out = execute_single_cli_line(topo, engine, dev_id, session, trimmed);
            if out.is_error {
                if session.loading_set && lines[idx + 1..].iter().any(|l| is_load_eof(l.trim())) {
                    reset_loading_state(session);
                }
                return out;
            }
            if !out.text.is_empty() {
                outputs.push(out.text);
            }
        }
        return CliOutput::ok(outputs.join("\n"));
    }

    if session.loading_set && is_load_eof(raw_line.trim()) {
        return finish_load_session(topo, dev_id, session);
    }

    execute_single_cli_line(topo, engine, dev_id, session, raw_line)
}

struct HierarchicalStmt {
    path: Vec<String>,
    flag_path: Vec<String>,
    inactive: bool,
    protected: bool,
    replace: bool,
}

fn strip_hierarchical_comments(line: &str, in_block_comment: &mut bool) -> String {
    let mut out = String::with_capacity(line.len());
    let chars: Vec<char> = line.chars().collect();
    let mut i = 0;
    let mut in_quotes = false;
    let mut escaped = false;
    while i < chars.len() {
        if *in_block_comment {
            if chars[i] == '*' && i + 1 < chars.len() && chars[i + 1] == '/' {
                *in_block_comment = false;
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        let ch = chars[i];
        if escaped {
            out.push(ch);
            escaped = false;
            i += 1;
            continue;
        }
        if ch == '\\' && in_quotes {
            out.push(ch);
            escaped = true;
            i += 1;
            continue;
        }
        if ch == '"' {
            in_quotes = !in_quotes;
            out.push(ch);
            i += 1;
            continue;
        }
        if !in_quotes {
            if ch == '/' && i + 1 < chars.len() && chars[i + 1] == '*' {
                *in_block_comment = true;
                i += 2;
                continue;
            }
            if ch == '#' {
                break;
            }
        }
        out.push(ch);
        i += 1;
    }
    out
}

fn split_hierarchical_clauses(line: &str) -> Vec<String> {
    let mut clauses = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut escaped = false;
    for ch in line.chars() {
        if escaped {
            cur.push(ch);
            escaped = false;
            continue;
        }
        if ch == '\\' && in_quotes {
            cur.push(ch);
            escaped = true;
            continue;
        }
        if ch == '"' {
            in_quotes = !in_quotes;
            cur.push(ch);
            continue;
        }
        if !in_quotes {
            match ch {
                '{' | ';' => {
                    cur.push(ch);
                    let trimmed = cur.trim();
                    if !trimmed.is_empty() {
                        clauses.push(trimmed.to_string());
                    }
                    cur.clear();
                    continue;
                }
                '}' => {
                    let trimmed = cur.trim();
                    if !trimmed.is_empty() {
                        clauses.push(trimmed.to_string());
                    }
                    cur.clear();
                    clauses.push("}".to_string());
                    continue;
                }
                _ => {}
            }
        }
        cur.push(ch);
    }
    let trimmed = cur.trim();
    if !trimmed.is_empty() {
        clauses.push(trimmed.to_string());
    }
    clauses
}

fn parse_hierarchical_lines(lines: &[&str]) -> Result<(Vec<HierarchicalStmt>, bool), String> {
    let mut stack: Vec<Vec<String>> = Vec::new();
    let mut stmts: Vec<HierarchicalStmt> = Vec::new();
    let mut saw_eof = false;
    let mut in_block_comment = false;

    for &raw in lines {
        let trimmed_raw = raw.trim();
        if !in_block_comment && is_load_eof(trimmed_raw) {
            saw_eof = true;
            break;
        }
        let stripped = strip_hierarchical_comments(trimmed_raw, &mut in_block_comment);
        let stripped_trimmed = stripped.trim();
        if stripped_trimmed.is_empty() {
            continue;
        }
        for clause in split_hierarchical_clauses(stripped_trimmed) {
            let line = clause.as_str();
            if line == "}" {
                if stack.pop().is_none() {
                    return Err("error: unexpected '}' in hierarchical config".into());
                }
                continue;
            }
            let mut inactive = false;
            let mut protected = false;
            let mut replace = false;
            let mut rest = line;
            loop {
                if let Some(r) = rest.strip_prefix("inactive:") {
                    inactive = true;
                    rest = r.trim();
                } else if let Some(r) = rest.strip_prefix("protect:") {
                    protected = true;
                    rest = r.trim();
                } else if let Some(r) = rest.strip_prefix("replace:") {
                    replace = true;
                    rest = r.trim();
                } else {
                    break;
                }
            }
            if let Some(before_brace) = rest.strip_suffix('{') {
                let toks = split_shell_tokens_checked(before_brace.trim())?;
                if toks.is_empty() {
                    return Err("error: empty block header before '{'".into());
                }
                stack.push(toks);
                if inactive || protected || replace {
                    let path: Vec<String> = stack.iter().flatten().cloned().collect();
                    stmts.push(HierarchicalStmt {
                        flag_path: path.clone(),
                        path,
                        inactive,
                        protected,
                        replace,
                    });
                }
            } else if let Some(stmt_body) = rest.strip_suffix(';') {
                let mut toks = split_shell_tokens_checked(stmt_body.trim())?;
                if toks.is_empty() {
                    continue;
                }
                if stack.is_empty() && toks.first().is_some_and(|t| t == "version") {
                    continue;
                }
                let base: Vec<String> = stack.iter().flatten().cloned().collect();
                let mut flag_path = base.clone();
                if toks.last().is_some_and(|t| t == "]") {
                    if let Some(lb_idx) = toks.iter().position(|t| t == "[") {
                        flag_path.extend_from_slice(&toks[..lb_idx]);
                    } else {
                        flag_path.extend_from_slice(&toks);
                    }
                } else if toks.len() >= 2 {
                    let mut parent_path = base.clone();
                    parent_path.extend_from_slice(&toks[..toks.len() - 1]);
                    if ConfigNode::is_single_value_parent_at(&parent_path) {
                        flag_path = parent_path;
                    } else {
                        flag_path.extend_from_slice(&toks);
                    }
                } else {
                    flag_path.extend_from_slice(&toks);
                }
                let mut path = base;
                path.append(&mut toks);
                stmts.push(HierarchicalStmt {
                    path,
                    flag_path,
                    inactive,
                    protected,
                    replace,
                });
            } else {
                return Err(format!("syntax error in hierarchical input: '{line}'"));
            }
        }
    }

    if in_block_comment {
        return Err("error: unclosed '/*' comment in hierarchical config".into());
    }
    if !stack.is_empty() {
        return Err("error: unclosed '{' in hierarchical config".into());
    }
    Ok((stmts, saw_eof))
}

fn apply_parsed_hierarchical_stmts_full(
    candidate: &mut ConfigNode,
    base_path: &[String],
    stmts: Vec<HierarchicalStmt>,
    is_replace_mode: bool,
) {
    let resolved: Vec<HierarchicalStmt> = if base_path.is_empty() {
        stmts
    } else {
        stmts
            .into_iter()
            .map(|mut s| {
                let mut p = base_path.to_vec();
                p.append(&mut s.path);
                let mut fp = base_path.to_vec();
                fp.append(&mut s.flag_path);
                HierarchicalStmt {
                    path: p,
                    flag_path: fp,
                    inactive: s.inactive,
                    protected: s.protected,
                    replace: s.replace,
                }
            })
            .collect()
    };

    // Pass 0 (load replace): remove stanzas tagged with `replace:` before repopulating
    if is_replace_mode {
        for stmt in &resolved {
            if stmt.replace && !candidate.is_path_or_descendant_protected(&stmt.flag_path) {
                candidate.delete(&stmt.flag_path);
            }
        }
    }

    // Pass 1: populate all paths against pre-existing protection state
    for stmt in &resolved {
        if stmt.replace && stmt.path == stmt.flag_path && !stmt.inactive && !stmt.protected {
            // Pure block-level `replace:` marker; child statements populate the block
            continue;
        }
        let path = &stmt.path;
        if !candidate.would_clobber_protected(path)
            && ((!path.is_empty() && candidate.get_path(path).is_none())
                || (!stmt.inactive && !stmt.protected))
        {
            candidate.set(path);
        }
    }
    // Pass 2: apply inactive flags before applying new protections from this load
    for stmt in &resolved {
        if stmt.inactive {
            candidate.set_active(&stmt.flag_path, false);
        }
    }
    // Pass 3: apply protect flags after children have been loaded
    for stmt in &resolved {
        if stmt.protected && !candidate.is_path_protected(&stmt.flag_path) {
            candidate.set_protected(&stmt.flag_path, true);
        }
    }
}

fn has_any_protected(node: &ConfigNode) -> bool {
    if node.protected {
        return true;
    }
    node.children.values().any(has_any_protected)
}

fn effective_candidate<'a>(junos: &'a JunosConfigState, session: &'a CliSession) -> &'a ConfigNode {
    if session.config_mode == ConfigEditMode::Private {
        session.private_candidate.as_ref().unwrap_or(&junos.active)
    } else {
        &junos.candidate
    }
}

fn effective_candidate_mut<'a>(
    junos: &'a mut JunosConfigState,
    session: &'a mut CliSession,
) -> &'a mut ConfigNode {
    if session.config_mode == ConfigEditMode::Private {
        session
            .private_candidate
            .get_or_insert_with(|| junos.active.clone())
    } else {
        &mut junos.candidate
    }
}

fn release_session_config_state(
    junos: &mut JunosConfigState,
    session: &mut CliSession,
) -> bool {
    junos
        .active_editors
        .retain(|(sid, _, _)| *sid != session.session_id);
    if junos
        .exclusive_lock
        .as_ref()
        .is_some_and(|(sid, _)| *sid == session.session_id)
    {
        junos.exclusive_lock = None;
    }
    let discarded = match session.config_mode {
        ConfigEditMode::Exclusive => {
            let changed = junos.has_uncommitted_changes();
            if changed {
                junos.candidate = junos.active.clone();
            }
            changed
        }
        ConfigEditMode::Private => session
            .private_candidate
            .take()
            .is_some_and(|priv_cand| priv_cand != junos.active),
        ConfigEditMode::Shared | ConfigEditMode::Batch | ConfigEditMode::Dynamic => false,
    };
    session.config_mode = ConfigEditMode::Shared;
    session.private_candidate = None;
    discarded
}

fn validate_and_canonicalize_hierarchical_stmts(
    dev: &Device,
    cand: &ConfigNode,
    base_path: &[String],
    stmts: Vec<HierarchicalStmt>,
) -> Result<Vec<HierarchicalStmt>, String> {
    let mut out = Vec::with_capacity(stmts.len());
    for stmt in stmts {
        let resolved_full =
            resolve_config_path(dev, cand, base_path, &stmt.path, ConfigPathMode::Set)?;
        let resolved_rel = resolved_full[base_path.len()..].to_vec();
        let resolved_flag_full = if stmt.flag_path == stmt.path {
            resolved_full
        } else {
            resolve_config_path(dev, cand, base_path, &stmt.flag_path, ConfigPathMode::Set)?
        };
        let resolved_flag_rel = resolved_flag_full[base_path.len()..].to_vec();
        out.push(HierarchicalStmt {
            path: resolved_rel,
            flag_path: resolved_flag_rel,
            inactive: stmt.inactive,
            protected: stmt.protected,
            replace: stmt.replace,
        });
    }
    Ok(out)
}

fn load_hierarchical_block(
    topo: &mut Topology,
    dev_id: DeviceId,
    session: &mut CliSession,
    lines: &[&str],
) -> CliOutput {
    let (raw_stmts, saw_eof) = match parse_hierarchical_lines(lines) {
        Ok(v) => v,
        Err(e) => return CliOutput::err(e),
    };

    let Some(dev_snap) = topo.devices.get(&dev_id).cloned() else {
        return CliOutput::err("error: device not found");
    };
    let Some(dev) = topo.devices.get_mut(&dev_id) else {
        return CliOutput::err("error: device not found");
    };
    let Some(junos) = &mut dev.junos else {
        return CliOutput::err("error: device does not run Junos OS");
    };

    let is_override = session.loading_override;
    let is_replace = session.loading_replace;
    let is_update = session.loading_update;
    let base_path = if session.loading_relative {
        match &session.mode {
            CliMode::Configuration { edit_path } => edit_path.clone(),
            CliMode::Operational => Vec::new(),
        }
    } else {
        Vec::new()
    };
    let stmts = match validate_and_canonicalize_hierarchical_stmts(
        &dev_snap,
        effective_candidate(junos, session),
        &base_path,
        raw_stmts,
    ) {
        Ok(s) => s,
        Err(e) => return CliOutput::err(e),
    };
    let cand = effective_candidate_mut(junos, session);
    if is_override {
        if has_any_protected(cand) {
            return CliOutput::err("error: cannot override protected configuration");
        }
        *cand = ConfigNode::new();
    } else if is_update {
        let mut target = if base_path.is_empty() {
            ConfigNode::new()
        } else {
            let mut staged = cand.clone();
            staged.clear_subtree_unchecked(&base_path);
            staged
        };
        apply_parsed_hierarchical_stmts_full(&mut target, &base_path, stmts, false);
        if cand.rollback_alters_protected(&target) {
            return CliOutput::err("error: cannot update protected configuration");
        }
        *cand = target;
        if saw_eof {
            reset_loading_state(session);
        } else {
            session.loading_update = false;
        }
        return CliOutput::ok("load complete");
    }
    if is_replace {
        for s in &stmts {
            if s.replace {
                let mut fp = base_path.clone();
                fp.extend_from_slice(&s.flag_path);
                if cand.is_path_or_descendant_protected(&fp) {
                    return CliOutput::err("error: cannot replace protected configuration");
                }
            }
        }
    }
    apply_parsed_hierarchical_stmts_full(cand, &base_path, stmts, is_replace);
    if saw_eof {
        reset_loading_state(session);
    } else {
        session.loading_override = false;
        session.loading_replace = false;
    }
    CliOutput::ok("load complete")
}

fn apply_patch_lines_to_candidate(
    dev: &Device,
    cand: &mut ConfigNode,
    base_path: &[String],
    lines: &[&str],
) -> Result<(), String> {
    let mut staged = cand.clone();
    let mut cur_section = base_path.to_vec();
    for (idx, raw) in lines.iter().enumerate() {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || is_load_eof(trimmed) {
            continue;
        }
        if let Some(inner) = trimmed
            .strip_prefix("[edit")
            .and_then(|s| s.strip_suffix(']'))
        {
            cur_section = base_path.to_vec();
            let extra = split_shell_tokens_checked(inner.trim())?;
            cur_section.extend(extra);
            continue;
        }
        let (is_add, body) = if let Some(rest) = trimmed.strip_prefix('+') {
            (true, rest.trim())
        } else if let Some(rest) = trimmed.strip_prefix('-') {
            (false, rest.trim())
        } else {
            continue;
        };
        if body.is_empty() {
            continue;
        }
        let body_clean = body.trim_end_matches(';').trim();
        let toks = split_shell_tokens_checked(body_clean)?;
        if toks.is_empty() {
            continue;
        }
        let first = toks[0].to_ascii_lowercase();
        let (op, path_toks) = if matches!(
            first.as_str(),
            "set" | "delete" | "activate" | "deactivate" | "protect" | "unprotect" | "annotate"
        ) {
            (first.as_str(), &toks[1..])
        } else if is_add {
            ("set", toks.as_slice())
        } else {
            ("delete", toks.as_slice())
        };
        if path_toks.is_empty() {
            continue;
        }
        match (is_add, op) {
            (true, "set") => {
                validate_set_syntax(path_toks)?;
                let full = resolve_config_path(dev, &staged, &cur_section, path_toks, ConfigPathMode::Set)
                    .map_err(|e| format!("line {}: {e}", idx + 1))?;
                if staged.would_clobber_protected(&full) {
                    return Err(format!("error: line {}: statement is protected", idx + 1));
                }
                staged.set(&full);
            }
            (false, "set") | (_, "delete") => {
                let full = resolve_config_path(
                    dev,
                    &staged,
                    &cur_section,
                    path_toks,
                    ConfigPathMode::Existing,
                )
                .map_err(|e| format!("line {}: {e}", idx + 1))?;
                if staged.is_path_or_descendant_protected(&full) {
                    return Err(format!("error: line {}: statement is protected", idx + 1));
                }
                staged.delete(&full);
            }
            (true, "deactivate") | (false, "activate") => {
                let full = resolve_config_path(
                    dev,
                    &staged,
                    &cur_section,
                    path_toks,
                    ConfigPathMode::Existing,
                )
                .map_err(|e| format!("line {}: {e}", idx + 1))?;
                if staged.is_path_or_descendant_protected(&full) {
                    return Err(format!("error: line {}: statement is protected", idx + 1));
                }
                staged.set_active(&full, false);
            }
            (true, "activate") | (false, "deactivate") => {
                let full = resolve_config_path(
                    dev,
                    &staged,
                    &cur_section,
                    path_toks,
                    ConfigPathMode::Existing,
                )
                .map_err(|e| format!("line {}: {e}", idx + 1))?;
                if staged.is_path_or_descendant_protected(&full) {
                    return Err(format!("error: line {}: statement is protected", idx + 1));
                }
                staged.set_active(&full, true);
            }
            (true, "protect") => {
                let full = resolve_config_path(
                    dev,
                    &staged,
                    &cur_section,
                    path_toks,
                    ConfigPathMode::Existing,
                )
                .map_err(|e| format!("line {}: {e}", idx + 1))?;
                staged.set_protected(&full, true);
            }
            (false, "protect") | (true, "unprotect") => {
                let full = resolve_config_path(
                    dev,
                    &staged,
                    &cur_section,
                    path_toks,
                    ConfigPathMode::Existing,
                )
                .map_err(|e| format!("line {}: {e}", idx + 1))?;
                staged.set_protected(&full, false);
            }
            (true, "annotate") if path_toks.len() >= 2 => {
                let full = resolve_config_path(
                    dev,
                    &staged,
                    &cur_section,
                    &path_toks[..path_toks.len() - 1],
                    ConfigPathMode::Existing,
                )
                .map_err(|e| format!("line {}: {e}", idx + 1))?;
                staged.annotate(&full, path_toks[path_toks.len() - 1].clone());
            }
            (false, "annotate") if path_toks.len() >= 2 => {
                let full = resolve_config_path(
                    dev,
                    &staged,
                    &cur_section,
                    &path_toks[..path_toks.len() - 1],
                    ConfigPathMode::Existing,
                )
                .map_err(|e| format!("line {}: {e}", idx + 1))?;
                staged.annotate(&full, String::new());
            }
            _ => {}
        }
    }
    *cand = staged;
    Ok(())
}

fn load_patch_block(
    topo: &mut Topology,
    dev_id: DeviceId,
    session: &mut CliSession,
    lines: &[&str],
) -> CliOutput {
    let Some(dev_snap) = topo.devices.get(&dev_id).cloned() else {
        return CliOutput::err("error: device not found");
    };
    let Some(dev) = topo.devices.get_mut(&dev_id) else {
        return CliOutput::err("error: device not found");
    };
    let Some(junos) = &mut dev.junos else {
        return CliOutput::err("error: device does not run Junos OS");
    };
    let base_path = if session.loading_relative {
        match &session.mode {
            CliMode::Configuration { edit_path } => edit_path.clone(),
            CliMode::Operational => Vec::new(),
        }
    } else {
        Vec::new()
    };
    let cand = effective_candidate_mut(junos, session);
    match apply_patch_lines_to_candidate(&dev_snap, cand, &base_path, lines) {
        Ok(()) => CliOutput::ok("load complete"),
        Err(e) => CliOutput::err(e),
    }
}

fn is_load_eof(trimmed: &str) -> bool {
    matches!(trimmed, "^D" | "\x04")
}

#[derive(Debug, Clone)]
pub(super) enum PipeStage {
    DisplaySet,
    DisplaySetRelative,
    DisplayDetail,
    DisplayOmit,
    DisplayJson,
    DisplayInheritance { no_comments: bool },
    DisplayXml,
    Compare(Option<usize>),
    Match(String),
    Except(String),
    Find(String),
    Count,
    Last(usize),
    Trim(usize),
    NoMore,
    Refresh(u16),
    Save(String),
}

pub(super) fn has_config_only_pipe_stage(stages: Option<&[PipeStage]>) -> bool {
    stages.is_some_and(|st| {
        st.iter().any(|s| {
            matches!(
                s,
                PipeStage::DisplaySet
                    | PipeStage::DisplaySetRelative
                    | PipeStage::DisplayDetail
                    | PipeStage::DisplayOmit
                    | PipeStage::DisplayJson
                    | PipeStage::DisplayInheritance { .. }
                    | PipeStage::DisplayXml
                    | PipeStage::Compare(_)
            )
        })
    })
}

/// Formats the current wall-clock UTC time as `YYYY-MM-DD HH:MM:SS UTC` using zero external crates.
pub(super) fn current_utc_timestamp() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;
    // Howard Hinnant's civil-from-days algorithm
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };
    format!("{year:04}-{month:02}-{day:02} {hour:02}:{min:02}:{sec:02} UTC")
}

pub(super) fn split_outside_quotes_once(input: &str, delim: char) -> Option<(&str, &str)> {
    let mut in_quotes = false;
    let mut escaped = false;
    for (idx, ch) in input.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' && in_quotes {
            escaped = true;
            continue;
        }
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

fn find_last_outside_quotes(input: &str, delim: char) -> Option<usize> {
    let mut in_quotes = false;
    let mut escaped = false;
    let mut last = None;
    for (idx, ch) in input.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' && in_quotes {
            escaped = true;
            continue;
        }
        if ch == '"' {
            in_quotes = !in_quotes;
        } else if ch == delim && !in_quotes {
            last = Some(idx);
        }
    }
    last
}

fn split_outside_quotes_all(input: &str, delim: char) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut in_quotes = false;
    let mut escaped = false;
    let mut start = 0usize;
    for (idx, ch) in input.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' && in_quotes {
            escaped = true;
            continue;
        }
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

fn parse_pipe_pattern(rest: &str) -> Result<String, String> {
    let trimmed = rest.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    if let Some(inner) = trimmed.strip_prefix('"') {
        let mut out = String::new();
        let mut escaped = false;
        let mut closed = false;
        for ch in inner.chars() {
            if escaped {
                out.push(ch);
                escaped = false;
                continue;
            }
            if ch == '\\' {
                escaped = true;
                continue;
            }
            if ch == '"' {
                closed = true;
                break;
            }
            out.push(ch);
        }
        if !closed {
            return Err("syntax error: unclosed quote in pipe pattern".into());
        }
        return Ok(out);
    }
    Ok(trimmed.to_string())
}

pub(super) fn parse_pipe_stages(pipe: &str) -> Result<Vec<PipeStage>, String> {
    let mut stages = Vec::new();
    for raw_stage in split_outside_quotes_all(pipe, '|') {
        let stage = raw_stage.trim();
        if stage.is_empty() {
            return Err("syntax error: empty pipe stage after '|'".into());
        }
        let first_end = stage
            .find(char::is_whitespace)
            .unwrap_or(stage.len());
        let first_raw = &stage[..first_end];
        let rest = stage[first_end..].trim();
        let first = first_raw.to_ascii_lowercase();
        const PIPE_CMDS: &[&str] = &[
            "compare", "count", "display", "except", "find", "last", "match", "no-more", "refresh",
            "save", "trim",
        ];
        let matched = resolve_command_name(&first, PIPE_CMDS)?;
        match matched {
            "match" | "except" | "find" => {
                let pat = parse_pipe_pattern(rest)?;
                if pat.is_empty() {
                    return Err(format!("syntax error: missing pattern for '{matched}'"));
                }
                compile_regex(&pat)?;
                match matched {
                    "match" => stages.push(PipeStage::Match(pat)),
                    "except" => stages.push(PipeStage::Except(pat)),
                    "find" => stages.push(PipeStage::Find(pat)),
                    _ => unreachable!(),
                }
                continue;
            }
            _ => {}
        }
        let toks = split_shell_tokens_checked(stage)?;
        if toks.is_empty() {
            return Err("syntax error: empty pipe stage after '|'".into());
        }
        match matched {
            "display" => {
                let Some(sub) = toks.get(1).map(|s| s.to_ascii_lowercase()) else {
                    return Err("syntax error: missing argument after 'display'".into());
                };
                let sub_m = resolve_command_name(
                    &sub,
                    &["detail", "inheritance", "json", "omit", "set", "xml"],
                )?;
                match sub_m {
                    "set" => {
                        if toks.len() == 2 {
                            stages.push(PipeStage::DisplaySet);
                        } else if toks.len() == 3
                            && matches_prefix(&toks[2].to_ascii_lowercase(), "relative")
                        {
                            stages.push(PipeStage::DisplaySetRelative);
                        } else {
                            return Err(syntax_caret(&toks, 2, "unexpected argument"));
                        }
                    }
                    "detail" => {
                        if toks.len() > 2 {
                            return Err(syntax_caret(&toks, 2, "unexpected argument"));
                        }
                        stages.push(PipeStage::DisplayDetail);
                    }
                    "omit" => {
                        if toks.len() > 2 {
                            return Err(syntax_caret(&toks, 2, "unexpected argument"));
                        }
                        stages.push(PipeStage::DisplayOmit);
                    }
                    "json" => {
                        if toks.len() > 2 {
                            return Err(syntax_caret(&toks, 2, "unexpected argument"));
                        }
                        stages.push(PipeStage::DisplayJson);
                    }
                    "inheritance" => {
                        if toks.len() == 2 {
                            stages.push(PipeStage::DisplayInheritance { no_comments: false });
                        } else if toks.len() == 3
                            && matches_prefix(&toks[2].to_ascii_lowercase(), "no-comments")
                        {
                            stages.push(PipeStage::DisplayInheritance { no_comments: true });
                        } else {
                            return Err(syntax_caret(&toks, 2, "unexpected argument"));
                        }
                    }
                    "xml" => {
                        if toks.len() > 2 {
                            return Err(syntax_caret(&toks, 2, "unexpected argument"));
                        }
                        stages.push(PipeStage::DisplayXml);
                    }
                    _ => unreachable!(),
                }
            }
            "save" => {
                let Some(fname) = toks.get(1) else {
                    return Err("syntax error: missing filename after 'save'".into());
                };
                if toks.len() > 2 {
                    return Err(syntax_caret(&toks, 2, "unexpected argument"));
                }
                stages.push(PipeStage::Save(fname.clone()));
            }
            "compare" => {
                if toks.len() == 1 {
                    stages.push(PipeStage::Compare(None));
                } else if toks.get(1).is_some_and(|s| matches_prefix(&s.to_ascii_lowercase(), "rollback")) {
                    let Some(idx_s) = toks.get(2) else {
                        return Err("syntax error: missing rollback number after 'compare rollback'".into());
                    };
                    if toks.len() > 3 {
                        return Err(syntax_caret(&toks, 3, "unexpected argument"));
                    }
                    let idx = idx_s
                        .parse::<usize>()
                        .map_err(|_| format!("syntax error: invalid rollback index '{idx_s}'"))?;
                    stages.push(PipeStage::Compare(Some(idx)));
                } else {
                    return Err(syntax_caret(&toks, 1, "unknown argument to 'compare'"));
                }
            }
            "count" => {
                if toks.len() > 1 {
                    return Err(syntax_caret(&toks, 1, "unexpected argument"));
                }
                stages.push(PipeStage::Count);
            }
            "no-more" => {
                if toks.len() > 1 {
                    return Err(syntax_caret(&toks, 1, "unexpected argument"));
                }
                stages.push(PipeStage::NoMore);
            }
            "refresh" => {
                if toks.len() > 2 {
                    return Err(syntax_caret(&toks, 2, "unexpected argument"));
                }
                let secs = if let Some(s) = toks.get(1) {
                    let n = s
                        .parse::<u16>()
                        .map_err(|_| format!("syntax error: invalid refresh interval '{s}'"))?;
                    if n == 0 || n > 3600 {
                        return Err(format!(
                            "syntax error: refresh interval '{s}' out of range (1..3600)"
                        ));
                    }
                    n
                } else {
                    1
                };
                stages.push(PipeStage::Refresh(secs));
            }
            "last" => {
                if toks.len() > 2 {
                    return Err(syntax_caret(&toks, 2, "unexpected argument"));
                }
                let n = if let Some(ns) = toks.get(1) {
                    ns.parse::<usize>()
                        .map_err(|_| format!("syntax error: invalid count '{ns}' for 'last'"))?
                } else {
                    10
                };
                stages.push(PipeStage::Last(n));
            }
            "trim" => {
                if toks.len() > 2 {
                    return Err(syntax_caret(&toks, 2, "unexpected argument"));
                }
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

#[derive(Debug, Clone)]
enum CommandResolveError {
    Unknown,
    Ambiguous(String),
}

fn resolve_command_typed<'a>(
    input: &str,
    allowed: &[&'a str],
) -> Result<&'a str, CommandResolveError> {
    if let Some(&exact) = allowed.iter().find(|&&c| c == input) {
        return Ok(exact);
    }
    let matches: Vec<&'a str> = allowed
        .iter()
        .copied()
        .filter(|c| matches_prefix(input, c))
        .collect();
    match matches.len() {
        0 => Err(CommandResolveError::Unknown),
        1 => Ok(matches[0]),
        _ => Err(CommandResolveError::Ambiguous(format!(
            "error: '{input}' is ambiguous.\nPossible completions:\n{}",
            matches
                .iter()
                .map(|m| format!("  {m}"))
                .collect::<Vec<_>>()
                .join("\n")
        ))),
    }
}

pub(super) fn resolve_command_name<'a>(input: &str, allowed: &[&'a str]) -> Result<&'a str, String> {
    resolve_command_typed(input, allowed).map_err(|err| match err {
        CommandResolveError::Unknown => format!("syntax error: unknown command '{input}'"),
        CommandResolveError::Ambiguous(msg) => msg,
    })
}

fn execute_single_cli_line(
    topo: &mut Topology,
    engine: &mut SimEngine,
    dev_id: DeviceId,
    session: &mut CliSession,
    raw_line: &str,
) -> CliOutput {
    let trimmed = raw_line.trim();
    if session.is_paging() {
        if raw_line.is_empty() {
            // Enter advances 1 line (matching real Junos `more` pager)
            return CliOutput::ok(session.format_pager_chunk_lines(1));
        }
        if raw_line == " " || trimmed.is_empty() || trimmed.eq_ignore_ascii_case("f") {
            // Space / `f` advances 1 full screen-length page
            return CliOutput::ok(session.format_pager_chunk());
        }
        if trimmed.eq_ignore_ascii_case("q") {
            session.clear_pager();
            return CliOutput::ok("");
        }
        // Any normal command clears the active pager and executes normally
        session.clear_pager();
    }
    if trimmed.is_empty() {
        return CliOutput::ok("");
    }

    if session.loading_set {
        if is_load_eof(trimmed) {
            return finish_load_session(topo, dev_id, session);
        }
        if session.loading_patch {
            session.loading_buffer.push(trimmed.to_string());
            return CliOutput::ok("");
        }
        if session.loading_hierarchical
            || session.loading_replace
            || session.loading_update
            || looks_like_hierarchical_line(trimmed)
        {
            if looks_like_hierarchical_line(trimmed) {
                session.loading_hierarchical = true;
            }
            session.loading_buffer.push(trimmed.to_string());
            return CliOutput::ok("");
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

    let tokens: Vec<String> = match split_shell_tokens_checked(cmd_part) {
        Ok(t) => t,
        Err(e) => return CliOutput::err(e),
    };
    if tokens.is_empty() {
        return CliOutput::ok("");
    }

    let was_timestamp_on = session.timestamp;
    let was_op_mode = matches!(session.mode, CliMode::Operational);
    let mut out = match &session.mode {
        CliMode::Operational => {
            execute_operational(topo, engine, dev_id, session, &tokens, pipe_stages.as_deref(), false)
        }
        CliMode::Configuration { .. } => {
            let cmd = tokens[0].to_ascii_lowercase();
            const CONFIG_TOP_CMDS: &[&str] = &[
                "activate", "annotate", "commit", "copy", "deactivate", "delete", "edit", "exit",
                "help", "insert", "load", "protect", "quit", "rename", "replace", "rollback",
                "run", "set", "save", "show", "status", "top", "unprotect", "up", "wildcard",
            ];
            let resolved_top = resolve_command_typed(&cmd, CONFIG_TOP_CMDS);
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
                    engine,
                    dev_id,
                    session,
                    &tokens,
                    cmd_part,
                    resolved,
                    pipe_stages.as_deref(),
                ),
                Err(CommandResolveError::Ambiguous(e)) => CliOutput::err(e),
                Err(CommandResolveError::Unknown) => {
                    CliOutput::err(syntax_caret(&tokens, 0, "unknown configuration command"))
                }
            }
        }
    };

    if !out.is_error {
        let mut no_more = false;
        if let Some(stages) = &pipe_stages {
            no_more = stages.iter().any(|s| matches!(s, PipeStage::NoMore));
            for stage in stages {
                if let PipeStage::Save(fname) = stage {
                    if let Some(j) = topo.devices.get_mut(&dev_id).and_then(|d| d.junos.as_mut()) {
                        let line_count = out.text.lines().count();
                        j.saved_files.insert(fname.clone(), out.text.clone());
                        out.text = format!("Wrote {line_count} lines of output to '{fname}'");
                    } else {
                        return CliOutput::err("error: device does not run Junos OS");
                    }
                } else {
                    out.text = apply_pipe_stages(&out.text, std::slice::from_ref(stage));
                }
            }
        }
        // Apply CLI timestamp header when `set cli timestamp on` is active
        if was_timestamp_on && was_op_mode && !out.text.is_empty() {
            out.text = format!("{}\n{}", current_utc_timestamp(), out.text);
        }
        // Apply CLI screen-length pagination when explicitly configured and not bypassed by `| no-more`
        if session.screen_length_explicit && session.screen_length > 0 && !no_more {
            let lines: Vec<String> = out.text.lines().map(String::from).collect();
            let limit = session.screen_length as usize;
            if lines.len() > limit {
                session.pager_lines = lines;
                session.pager_offset = 0;
                session.pager_page_size = limit;
                out.text = session.format_pager_chunk();
            } else {
                session.clear_pager();
            }
        } else {
            session.clear_pager();
        }
    }
    out
}

fn validate_set_syntax(tokens: &[String]) -> Result<(), String> {
    if tokens.is_empty() {
        return Err("error: incomplete 'set' statement".into());
    }
    if tokens.iter().all(|t| t.is_empty()) || tokens[0].is_empty() {
        return Err("syntax error: empty statement".into());
    }
    let mut bracket_depth = 0usize;
    let mut items_in_bracket = 0usize;
    for (i, tok) in tokens.iter().enumerate() {
        if tok == "[" {
            if bracket_depth > 0 {
                return Err(syntax_caret(tokens, i, "nested '[' is not supported"));
            }
            bracket_depth = 1;
            items_in_bracket = 0;
        } else if tok == "]" {
            if bracket_depth == 0 {
                return Err(syntax_caret(tokens, i, "unmatched ']'"));
            }
            if items_in_bracket == 0 {
                return Err(syntax_caret(tokens, i, "empty bracket list '[]'"));
            }
            bracket_depth = 0;
        } else if bracket_depth > 0 {
            items_in_bracket += 1;
        }
    }
    if bracket_depth != 0 {
        return Err("syntax error: unclosed '[' bracket".into());
    }
    Ok(())
}

fn apply_load_set_statement(
    topo: &mut Topology,
    dev_id: DeviceId,
    session: &mut CliSession,
    trimmed: &str,
) -> CliOutput {
    if trimmed.starts_with('#') {
        return CliOutput::ok("");
    }
    let tokens = match split_shell_tokens_checked(trimmed) {
        Ok(t) => t,
        Err(e) => return CliOutput::err(e),
    };
    if tokens.is_empty() {
        return CliOutput::ok("");
    }
    let first = tokens[0].to_ascii_lowercase();
    if !matches!(first.as_str(), "set" | "delete" | "activate" | "deactivate") || tokens.len() < 2 {
        return CliOutput::err(syntax_caret(&tokens, 0, "expected set/delete/activate/deactivate"));
    }
    if first == "set" {
        if let Err(e) = validate_set_syntax(&tokens[1..]) {
            return CliOutput::err(e);
        }
    }
    let Some(dev_snap) = topo.devices.get(&dev_id).cloned() else {
        return CliOutput::err("error: device not found");
    };
    let Some(dev) = topo.devices.get_mut(&dev_id) else {
        return CliOutput::err("error: device not found");
    };
    let Some(junos) = &mut dev.junos else {
        return CliOutput::err("error: device does not run Junos OS");
    };
    let base_path = if session.loading_relative {
        match &session.mode {
            CliMode::Configuration { edit_path } => edit_path.clone(),
            CliMode::Operational => Vec::new(),
        }
    } else {
        Vec::new()
    };
    let path_mode = if first == "set" {
        ConfigPathMode::Set
    } else {
        ConfigPathMode::Existing
    };
    let full = match resolve_config_path(
        &dev_snap,
        effective_candidate(junos, session),
        &base_path,
        &tokens[1..],
        path_mode,
    ) {
        Ok(p) => p,
        Err(e) => return CliOutput::err(e),
    };
    let is_override = session.loading_override;
    if is_override && has_any_protected(effective_candidate(junos, session)) {
        return CliOutput::err("error: cannot override protected configuration");
    }
    if is_override {
        session.loading_override = false;
    }
    let cand = effective_candidate_mut(junos, session);
    if is_override {
        *cand = ConfigNode::new();
    }
    match first.as_str() {
        "set" => {
            if cand.would_clobber_protected(&full) {
                return CliOutput::err("error: statement is protected");
            }
            cand.set(&full);
            CliOutput::ok("")
        }
        "delete" => {
            if cand.is_path_or_descendant_protected(&full) {
                return CliOutput::err("error: statement is protected");
            }
            cand.delete(&full);
            CliOutput::ok("")
        }
        "deactivate" => {
            if cand.is_path_or_descendant_protected(&full) {
                return CliOutput::err("error: statement is protected");
            }
            cand.set_active(&full, false);
            CliOutput::ok("")
        }
        "activate" => {
            if cand.is_path_or_descendant_protected(&full) {
                return CliOutput::err("error: statement is protected");
            }
            cand.set_active(&full, true);
            CliOutput::ok("")
        }
        _ => unreachable!(),
    }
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
        &[
            "clear",
            "file",
            "help",
            "monitor",
            "ping",
            "request",
            "restart",
            "set",
            "show",
            "ssh",
            "telnet",
            "test",
            "traceroute",
        ]
    } else {
        &[
            "clear",
            "configure",
            "edit",
            "exit",
            "file",
            "help",
            "monitor",
            "ping",
            "quit",
            "request",
            "restart",
            "set",
            "show",
            "ssh",
            "telnet",
            "test",
            "traceroute",
        ]
    };

    let resolved = match resolve_command_typed(&cmd, allowed) {
        Ok(r) => r,
        Err(CommandResolveError::Ambiguous(e)) => return CliOutput::err(e),
        Err(CommandResolveError::Unknown) => {
            return CliOutput::err(syntax_caret(tokens, 0, "unknown command"));
        }
    };

    if resolved != "show" && has_config_only_pipe_stage(pipe_stages) {
        return CliOutput::err(
            "error: '| display ...' and '| compare' are only valid with configuration commands",
        );
    }

    match resolved {
        "configure" | "edit" => {
            const CFG_MODES: &[&str] = &["batch", "dynamic", "exclusive", "private"];
            let mut saw_exclusive = false;
            let mut saw_private = false;
            let mut saw_batch = false;
            let mut saw_dynamic = false;
            for (idx, arg) in tokens.iter().enumerate().skip(1) {
                let low = arg.to_ascii_lowercase();
                let m = match resolve_command_typed(&low, CFG_MODES) {
                    Ok(v) => v,
                    Err(CommandResolveError::Ambiguous(e)) => return CliOutput::err(e),
                    Err(CommandResolveError::Unknown) => {
                        return CliOutput::err(syntax_caret(
                            tokens,
                            idx,
                            "unknown configuration mode",
                        ));
                    }
                };
                match m {
                    "exclusive" => {
                        if saw_exclusive {
                            return CliOutput::err(syntax_caret(
                                tokens,
                                idx,
                                "duplicate 'exclusive' option",
                            ));
                        }
                        saw_exclusive = true;
                    }
                    "private" => {
                        if saw_private {
                            return CliOutput::err(syntax_caret(
                                tokens,
                                idx,
                                "duplicate 'private' option",
                            ));
                        }
                        saw_private = true;
                    }
                    "batch" => {
                        if saw_batch {
                            return CliOutput::err(syntax_caret(tokens, idx, "duplicate 'batch' option"));
                        }
                        saw_batch = true;
                    }
                    "dynamic" => {
                        if saw_dynamic {
                            return CliOutput::err(syntax_caret(
                                tokens,
                                idx,
                                "duplicate 'dynamic' option",
                            ));
                        }
                        saw_dynamic = true;
                    }
                    _ => unreachable!(),
                }
            }
            if saw_exclusive && saw_private {
                return CliOutput::err("error: 'exclusive' and 'private' cannot be combined");
            }
            if (saw_exclusive || saw_private) && saw_dynamic {
                return CliOutput::err("error: 'dynamic' cannot be combined with 'exclusive' or 'private'");
            }
            if saw_batch && (saw_exclusive || saw_private || saw_dynamic) {
                return CliOutput::err(
                    "error: 'batch' cannot be combined with 'exclusive', 'private', or 'dynamic'",
                );
            }
            let target_mode = if saw_exclusive {
                ConfigEditMode::Exclusive
            } else if saw_private {
                ConfigEditMode::Private
            } else if saw_dynamic {
                ConfigEditMode::Dynamic
            } else if saw_batch {
                ConfigEditMode::Batch
            } else {
                ConfigEditMode::Shared
            };

            if let Some(junos) = topo.devices.get_mut(&dev_id).and_then(|d| d.junos.as_mut()) {
                if let Some((holder_sid, holder_user)) = &junos.exclusive_lock {
                    if *holder_sid != session.session_id {
                        return CliOutput::err(format!(
                            "error: configuration database locked by user '{holder_user}' (exclusive mode)"
                        ));
                    }
                }
                if target_mode == ConfigEditMode::Exclusive {
                    if junos.has_uncommitted_changes() {
                        return CliOutput::err(
                            "error: configuration database modified\nUncommitted changes remain in shared candidate; commit or rollback before using 'configure exclusive'.",
                        );
                    }
                    if junos
                        .active_editors
                        .iter()
                        .any(|(sid, _, _)| *sid != session.session_id)
                    {
                        return CliOutput::err(
                            "error: configuration database is currently being edited by another user",
                        );
                    }
                    junos.exclusive_lock = Some((session.session_id, session.user.clone()));
                } else if junos
                    .exclusive_lock
                    .as_ref()
                    .is_some_and(|(sid, _)| *sid == session.session_id)
                {
                    junos.exclusive_lock = None;
                }

                if target_mode == ConfigEditMode::Private {
                    session.private_candidate = Some(junos.active.clone());
                } else {
                    session.private_candidate = None;
                }

                junos
                    .active_editors
                    .retain(|(sid, _, _)| *sid != session.session_id);
                junos.active_editors.push((
                    session.session_id,
                    session.user.clone(),
                    target_mode.label().to_string(),
                ));
            }
            session.config_mode = target_mode;
            session.mode = CliMode::Configuration {
                edit_path: Vec::new(),
            };
            if matches!(target_mode, ConfigEditMode::Exclusive | ConfigEditMode::Private) {
                CliOutput::ok(
                    "warning: uncommitted changes will be discarded on exit\nEntering configuration mode\n[edit]",
                )
            } else {
                CliOutput::ok("Entering configuration mode\n[edit]")
            }
        }
        "exit" | "quit" => {
            if tokens.len() > 1 {
                return CliOutput::err(syntax_caret(tokens, 1, "unexpected argument"));
            }
            CliOutput::ok("Session remains open in operational mode.")
        }
        "help" => {
            const OP_HELP_LINES: &[&str] = &[
                "Operational mode commands:",
                "  configure [exclusive | private | batch | dynamic]",
                "                                          Enter configuration mode",
                "  show version                            Display Junos OS & SKU info",
                "  show configuration [| display set|xml|inheritance | compare [rollback <n>]]",
                "  show interfaces [terse|brief|detail|descriptions|media]",
                "  show vlans [brief|detail|summary|<name>] Display configured VLANs",
                "  show ethernet-switching interfaces [brief|detail|<if>]",
                "  show ethernet-switching table [brief|detail|vlan|interface]",
                "  show ethernet-switching mac-learning-log",
                "  show spanning-tree [bridge|interface|statistics]",
                "  show lldp [neighbors|local-information|statistics]",
                "  show chassis [hardware|environment|alarms|mac-addresses|fpc]",
                "  show system [uptime|users|storage|commit|alarms|rollback]",
                "  show arp / show route / show ipv6       Display ARP / routing / IPv6 tables",
                "  show security [address-book|alg|zones|policies|flow|nat|screen|ike|ipsec|log]",
                "  show applications [<name>]              Display built-in and custom applications",
                "  ping <ip> [count <n> rapid size <n> do-not-fragment interface <if> source <ip> ttl <n> tos <n> wait <n> bypass-routing routing-instance <name>]",
                "  traceroute <ip> [ttl <n> source <ip> interface <if> tos <n> wait <n> no-resolve as-number-lookup bypass-routing routing-instance <name>]",
                "  ssh <host|user@host> [\"<op-cmd>\"]       Start SSH session or execute remote command",
                "  telnet <host> [port <n>]                Start Telnet session to remote host",
                "  clear arp / clear lldp neighbors / clear interfaces statistics",
                "  clear ethernet-switching table [vlan <name>|interface <if>]",
                "  clear firewall [all|<name>] / clear bgp / clear ospf / clear security",
                "  file <list|show|delete> [filename]      Manage saved configuration files",
                "  test <policy <name> <prefix> | configuration>",
                "  set cli <screen-length|screen-width|complete-on-space|idle-timeout|timestamp|prompt> <val>",
                "  request system configuration rescue <save|delete>",
                "  request system reboot                   Reboot from active configuration",
                "  request security <ike re-initiate | internal-security-association>",
            ];
            if tokens.len() == 1 {
                return CliOutput::ok(OP_HELP_LINES.join("\n"));
            }
            let sub = tokens[1].to_ascii_lowercase();
            let resolved_help = match resolve_command_typed(
                &sub,
                &["apropos", "reference", "syslog", "tip", "topic"],
            ) {
                Ok(v) => v,
                Err(CommandResolveError::Ambiguous(e)) => return CliOutput::err(e),
                Err(CommandResolveError::Unknown) => {
                    return CliOutput::err(syntax_caret(tokens, 1, "unknown 'help' argument"));
                }
            };
            match resolved_help {
                "tip" => {
                    if tokens.len() > 2 {
                        return CliOutput::err(syntax_caret(tokens, 2, "unexpected argument"));
                    }
                    CliOutput::ok(
                        "Tip: Use '?' at any point for context-sensitive help, or '| display set' to view configuration as set commands.",
                    )
                }
                "apropos" => {
                    let Some(kw) = tokens.get(2) else {
                        return CliOutput::err("error: missing search keyword after 'help apropos'");
                    };
                    if tokens.len() > 3 {
                        return CliOutput::err(syntax_caret(tokens, 3, "unexpected argument"));
                    }
                    let Some(dev) = topo.devices.get(&dev_id) else {
                        return CliOutput::err("error: device not found");
                    };
                    let hits = apropos_search(dev, kw);
                    if hits.is_empty() {
                        CliOutput::ok(format!("No help entries matching '{kw}'."))
                    } else {
                        let lines: Vec<String> = hits
                            .into_iter()
                            .map(|(cmd, desc)| format!("  {cmd:<40} {desc}"))
                            .collect();
                        CliOutput::ok(lines.join("\n"))
                    }
                }
                "reference" | "syslog" | "topic" => {
                    if tokens.len() > 3 {
                        return CliOutput::err(syntax_caret(tokens, 3, "unexpected argument"));
                    }
                    if let Some(topic) = tokens.get(2) {
                        CliOutput::ok(format!(
                            "Help {resolved_help} for '{topic}': use '?' after commands or 'help apropos {topic}' for matching commands."
                        ))
                    } else {
                        CliOutput::ok(format!(
                            "Usage: help {resolved_help} <topic>\nUse 'help apropos <keyword>' to search commands."
                        ))
                    }
                }
                _ => unreachable!(),
            }
        }
        "ping" => execute_ping(topo, engine, dev_id, tokens),
        "traceroute" => execute_traceroute(topo, engine, dev_id, tokens),
        "ssh" => execute_ssh(topo, engine, dev_id, session, tokens),
        "telnet" => execute_telnet(topo, engine, dev_id, tokens),
        "clear" => execute_clear(topo, dev_id, tokens),
        "file" => execute_file(topo, dev_id, tokens),
        "test" => execute_test(topo, dev_id, session, tokens),
        "request" => execute_request(topo, dev_id, session, tokens),
        "monitor" => execute_monitor(topo, engine, dev_id, session, tokens),
        "restart" => execute_restart(topo, dev_id, tokens),
        "set" => {
            if tokens.len() < 2 {
                return CliOutput::err("error: incomplete 'set' command");
            }
            if tokens.get(1).is_some_and(|s| matches_prefix(&s.to_ascii_lowercase(), "cli")) {
                let Some(prop_raw) = tokens.get(2) else {
                    return CliOutput::err("error: incomplete 'set cli' command");
                };
                let prop = prop_raw.to_ascii_lowercase();
                let val_opt = tokens.get(3).map(String::as_str);
                const CLI_PROPS: &[&str] = &[
                    "complete-on-space",
                    "idle-timeout",
                    "prompt",
                    "screen-length",
                    "screen-width",
                    "timestamp",
                ];
                let resolved_prop = match resolve_command_typed(&prop, CLI_PROPS) {
                    Ok(p) => p,
                    Err(CommandResolveError::Ambiguous(e)) => return CliOutput::err(e),
                    Err(CommandResolveError::Unknown) => {
                        return CliOutput::err(syntax_caret(tokens, 2, "unknown cli setting"));
                    }
                };
                match resolved_prop {
                    "screen-length" => {
                        if tokens.len() > 4 {
                            return CliOutput::err(syntax_caret(tokens, 4, "unexpected argument"));
                        }
                        let Some(val_s) = val_opt else {
                            return CliOutput::err(syntax_caret(tokens, 2, "missing numeric screen-length"));
                        };
                        let Ok(n) = val_s.parse::<u16>() else {
                            return CliOutput::err(syntax_caret(tokens, 3, "invalid numeric value"));
                        };
                        session.screen_length = n;
                        session.screen_length_explicit = true;
                        CliOutput::ok(format!("Screen length set to {n}"))
                    }
                    "screen-width" => {
                        if tokens.len() > 4 {
                            return CliOutput::err(syntax_caret(tokens, 4, "unexpected argument"));
                        }
                        let Some(val_s) = val_opt else {
                            return CliOutput::err(syntax_caret(tokens, 2, "missing numeric screen-width"));
                        };
                        let Ok(n) = val_s.parse::<u16>() else {
                            return CliOutput::err(syntax_caret(tokens, 3, "invalid numeric value"));
                        };
                        session.screen_width = n;
                        CliOutput::ok(format!("Screen width set to {n}"))
                    }
                    "complete-on-space" => {
                        if tokens.len() > 4 {
                            return CliOutput::err(syntax_caret(tokens, 4, "unexpected argument"));
                        }
                        let Some(val_s) = val_opt else {
                            return CliOutput::err(syntax_caret(tokens, 2, "missing value ('on' or 'off')"));
                        };
                        let val = val_s.to_ascii_lowercase();
                        match val.as_str() {
                            "on" => session.complete_on_space = true,
                            "off" => session.complete_on_space = false,
                            _ => return CliOutput::err(syntax_caret(tokens, 3, "expected 'on' or 'off'")),
                        }
                        CliOutput::ok(format!("Complete-on-space set to {val}"))
                    }
                    "idle-timeout" => {
                        if tokens.len() > 4 {
                            return CliOutput::err(syntax_caret(tokens, 4, "unexpected argument"));
                        }
                        let Some(val_s) = val_opt else {
                            return CliOutput::err(syntax_caret(tokens, 2, "missing numeric idle-timeout"));
                        };
                        let Ok(n) = val_s.parse::<u16>() else {
                            return CliOutput::err(syntax_caret(tokens, 3, "invalid numeric value"));
                        };
                        session.idle_timeout = n;
                        CliOutput::ok(format!("Idle timeout set to {n} minutes"))
                    }
                    "timestamp" => {
                        if tokens.len() > 4 {
                            return CliOutput::err(syntax_caret(tokens, 4, "unexpected argument"));
                        }
                        let Some(val_s) = val_opt else {
                            return CliOutput::err(syntax_caret(tokens, 2, "missing value ('on' or 'off')"));
                        };
                        let val = val_s.to_ascii_lowercase();
                        match val.as_str() {
                            "on" => session.timestamp = true,
                            "off" => session.timestamp = false,
                            _ => return CliOutput::err(syntax_caret(tokens, 3, "expected 'on' or 'off'")),
                        }
                        CliOutput::ok(format!("CLI timestamp set to {val}"))
                    }
                    "prompt" => {
                        if tokens.len() < 4 {
                            return CliOutput::err(syntax_caret(tokens, 2, "missing prompt string"));
                        }
                        let p = tokens[3..].join(" ");
                        session.custom_prompt = Some(p.clone());
                        CliOutput::ok(format!("CLI prompt set to '{p}'"))
                    }
                    _ => unreachable!(),
                }
            } else {
                CliOutput::err(syntax_caret(tokens, 1, "unknown set command"))
            }
        }
        "show" => execute_show(topo, dev_id, session, tokens, 1, pipe_stages),
        _ => CliOutput::err(syntax_caret(tokens, 0, "unknown command")),
    }
}

fn resolve_if_source_ip(
    dev: &Device,
    if_spec: &str,
    want_v6: bool,
) -> Result<Option<std::net::IpAddr>, String> {
    let base = if_spec.strip_suffix(".0").unwrap_or(if_spec);
    let iface = dev
        .interfaces
        .get(if_spec)
        .or_else(|| dev.interfaces.get(base))
        .ok_or_else(|| format!("error: interface '{if_spec}' not found on {}", dev.name))?;
    if want_v6 {
        if let Some(ip) = iface
            .ipv6
            .iter()
            .find(|c| !c.addr.is_unicast_link_local())
            .or_else(|| iface.ipv6.first())
            .map(|c| std::net::IpAddr::V6(c.addr))
        {
            return Ok(Some(ip));
        }
        if crate::protocols::ospf::interface_has_ipv6_active(dev, &iface.name)
            || crate::protocols::ospf::interface_has_ipv6_active(dev, if_spec)
        {
            // Unnumbered `family inet6` interface: allow engine to choose VRF/loopback global
            // IPv6 or auto-derived EUI-64 link-local source address.
            return Ok(None);
        }
        Err(format!("error: interface '{if_spec}' has no IPv6 address"))
    } else {
        iface
            .ipv4
            .first()
            .map(|c| Some(std::net::IpAddr::V4(c.addr)))
            .ok_or_else(|| format!("error: interface '{if_spec}' has no IPv4 address"))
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
            "error: missing target IP address\nUsage: ping <ip> [count <n> rapid size <n> do-not-fragment interface <if> source <ip> ttl <n> tos <n> wait <n> bypass-routing routing-instance <name>]",
        );
    };
    let Ok(dst_ip) = ip_s.parse::<std::net::IpAddr>() else {
        return CliOutput::err(syntax_caret(tokens, 1, "invalid IPv4/IPv6 address"));
    };

    let mut count: Option<u16> = None;
    let mut rapid = false;
    let mut do_not_fragment = false;
    let mut bypass_routing = false;
    let mut size: u16 = 56;
    let mut ttl: u8 = 64;
    let mut tos: Option<u8> = None;
    let mut _wait_secs: Option<u16> = None;
    let mut vrf: Option<String> = None;
    let mut source_ip: Option<std::net::IpAddr> = None;
    let mut explicit_if: Option<String> = None;

    const PING_FLAGS: &[&str] = &[
        "bypass-routing",
        "count",
        "do-not-fragment",
        "interface",
        "rapid",
        "routing-instance",
        "size",
        "source",
        "tos",
        "ttl",
        "wait",
    ];
    let mut i = 2usize;
    while i < tokens.len() {
        let flag = tokens[i].to_ascii_lowercase();
        let resolved_flag = match resolve_command_typed(&flag, PING_FLAGS) {
            Ok(f) => f,
            Err(CommandResolveError::Ambiguous(e)) => return CliOutput::err(e),
            Err(CommandResolveError::Unknown) => {
                return CliOutput::err(syntax_caret(tokens, i, "unknown ping option"));
            }
        };
        match resolved_flag {
            "rapid" => rapid = true,
            "do-not-fragment" => do_not_fragment = true,
            "bypass-routing" => bypass_routing = true,
            "count" => {
                let Some(val_s) = tokens.get(i + 1) else {
                    return CliOutput::err(syntax_caret(tokens, i, "missing numeric count"));
                };
                match val_s.parse::<u16>() {
                    Ok(n) if n >= 1 => {
                        count = Some(n.min(20));
                        i += 1;
                    }
                    Ok(_) => {
                        return CliOutput::err(syntax_caret(tokens, i + 1, "count must be >= 1"));
                    }
                    Err(_) => {
                        return CliOutput::err(syntax_caret(tokens, i + 1, "invalid numeric count"));
                    }
                }
            }
            "interface" => {
                let Some(if_tok) = tokens.get(i + 1) else {
                    return CliOutput::err(syntax_caret(tokens, i, "missing interface name"));
                };
                explicit_if = Some(if_tok.clone());
                i += 1;
            }
            "size" => {
                let Some(val_s) = tokens.get(i + 1) else {
                    return CliOutput::err(syntax_caret(tokens, i, "missing numeric size"));
                };
                match val_s.parse::<u16>() {
                    Ok(n) if n <= 65468 => {
                        size = n;
                        i += 1;
                    }
                    _ => {
                        return CliOutput::err(syntax_caret(
                            tokens,
                            i + 1,
                            "invalid size (expected 0..65468)",
                        ));
                    }
                }
            }
            "tos" => {
                let Some(val_s) = tokens.get(i + 1) else {
                    return CliOutput::err(syntax_caret(tokens, i, "missing numeric tos"));
                };
                match val_s.parse::<u8>() {
                    Ok(n) => {
                        tos = Some(n);
                        i += 1;
                    }
                    Err(_) => {
                        return CliOutput::err(syntax_caret(tokens, i + 1, "invalid tos (expected 0..255)"));
                    }
                }
            }
            "wait" => {
                let Some(val_s) = tokens.get(i + 1) else {
                    return CliOutput::err(syntax_caret(tokens, i, "missing numeric wait seconds"));
                };
                match val_s.parse::<u16>() {
                    Ok(n) if n >= 1 => {
                        _wait_secs = Some(n);
                        i += 1;
                    }
                    _ => {
                        return CliOutput::err(syntax_caret(tokens, i + 1, "invalid wait seconds (expected >= 1)"));
                    }
                }
            }
            "ttl" => {
                let Some(val_s) = tokens.get(i + 1) else {
                    return CliOutput::err(syntax_caret(tokens, i, "missing numeric ttl"));
                };
                match val_s.parse::<u8>() {
                    Ok(n) if n >= 1 => {
                        ttl = n;
                        i += 1;
                    }
                    Ok(_) => {
                        return CliOutput::err(syntax_caret(tokens, i + 1, "ttl must be >= 1"));
                    }
                    Err(_) => {
                        return CliOutput::err(syntax_caret(tokens, i + 1, "invalid numeric ttl"));
                    }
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
                let Some(src_tok) = tokens.get(i + 1) else {
                    return CliOutput::err(syntax_caret(tokens, i, "missing source IP address"));
                };
                let Ok(src_ip) = src_tok.parse::<std::net::IpAddr>() else {
                    return CliOutput::err(syntax_caret(tokens, i + 1, "invalid source IP address"));
                };
                source_ip = Some(src_ip);
                i += 1;
            }
            _ => unreachable!(),
        }
        i += 1;
    }

    if let Some(ref ifn) = explicit_if {
        let Some(dev) = topo.devices.get(&dev_id) else {
            return CliOutput::err("error: device not found");
        };
        let want_v6 = matches!(dst_ip, std::net::IpAddr::V6(_));
        let resolved_if_ip = match resolve_if_source_ip(dev, ifn, want_v6) {
            Ok(ip) => ip,
            Err(e) => return CliOutput::err(e),
        };
        if source_ip.is_none() {
            source_ip = resolved_if_ip;
        }
    }

    let final_count = count.unwrap_or(if rapid { 5 } else { 4 });
    let wire_bytes = size as usize + 8;
    match dst_ip {
        std::net::IpAddr::V6(v6) => {
            let norm_vrf = match vrf.as_deref() {
                Some("master" | "default" | "inet6.0") => None,
                other => other,
            };
            if let Some(ri) = norm_vrf {
                let exists = topo
                    .devices
                    .get(&dev_id)
                    .is_some_and(|d| d.routing_instances.contains_key(ri));
                if !exists {
                    return CliOutput::err(format!("ping6: routing-instance '{ri}' not found"));
                }
            }
            let v6_src = match source_ip {
                Some(std::net::IpAddr::V6(s)) => Some(s),
                Some(std::net::IpAddr::V4(_)) => {
                    return CliOutput::err(
                        "error: IPv4 source address cannot be used with IPv6 destination",
                    );
                }
                None => None,
            };
            let opts_v6 = crate::engine::PingOptionsV6 {
                count: final_count as u32,
                ttl: Some(ttl),
                source_ip: v6_src,
                routing_instance: norm_vrf.map(str::to_string),
                payload_size: Some(size),
                do_not_fragment,
                egress_interface: explicit_if,
                tos,
                bypass_routing,
            };
            let res = engine.run_ping_v6_with_options(topo, dev_id, v6, &opts_v6);
            if rapid {
                if res.sent == 0
                    || res.lines.first().is_some_and(|l| {
                        l.starts_with("PING: bind:")
                            || l.starts_with("PING: routing-instance")
                            || l.starts_with("ping6:")
                            || l.starts_with("ping:")
                    })
                {
                    return CliOutput::ok(res.lines.join("\n"));
                }
                let mut out = vec![format!("PING6 {v6} ({v6}): {size} data bytes")];
                let mut dots = String::new();
                for l in &res.lines {
                    if l.contains("bytes from") {
                        dots.push('!');
                    } else if l.contains("timeout")
                        || l.contains("timed out")
                        || l.contains("Unreachable")
                        || l.contains("exceeded")
                        || l.contains("Packet too big")
                        || l.contains("Message too long")
                        || l.starts_with("ping6: sendto:")
                        || l.starts_with("PING: transmit failed:")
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
                        || l.contains("Ping statistics")
                        || l.contains("Packets:")
                        || l.contains("Simulation Mode")
                    {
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
                        if l.starts_with("PING6 ") || l.starts_with("Pinging ") {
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
            let opts = crate::engine::PingOptions {
                count: final_count,
                ttl,
                vrf,
                source_ip: v4_src,
                data_bytes: Some(size),
                do_not_fragment,
                egress_interface: explicit_if,
                tos,
                bypass_routing,
            };
            let res = engine.run_ping_with_options(topo, dev_id, v4, &opts);

            if rapid {
                if res.lines.first().is_some_and(|l| l.starts_with("ping:")) {
                    return CliOutput::ok(res.lines.join("\n"));
                }
                let mut out = vec![format!("PING {v4} ({v4}): {size} data bytes")];
                let mut dots = String::new();
                for l in &res.lines {
                    if l.contains("bytes from") {
                        dots.push('!');
                    } else if l.contains("timeout")
                        || l.contains("Unreachable")
                        || l.contains("exceeded")
                        || l.contains("Frag needed")
                        || l.contains("Message too long")
                        || l.starts_with("ping: sendto:")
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

            CliOutput::ok(res.lines.join("\n"))
        }
    }
}

fn lookup_hop_asn_v4(topo: &Topology, ip: std::net::Ipv4Addr) -> Option<u32> {
    for dev in topo.devices.values() {
        if dev.primary_l3_ips().iter().any(|(_, c)| c.addr == ip) {
            let active = effective_active_config(dev);
            if let Some(asn) = active
                .get_path(&["routing-options".into(), "autonomous-system".into()])
                .filter(|n| n.active)
                .and_then(|n| n.ordered_children().into_iter().find(|(_, c)| c.active))
                .and_then(|(k, _)| k.parse::<u32>().ok())
            {
                return Some(asn);
            }
        }
    }
    None
}

fn lookup_hop_asn_v6(topo: &Topology, ip: std::net::Ipv6Addr) -> Option<u32> {
    for dev in topo.devices.values() {
        if dev
            .interfaces
            .values()
            .any(|i| i.ipv6.iter().any(|c| c.addr == ip))
        {
            let active = effective_active_config(dev);
            if let Some(asn) = active
                .get_path(&["routing-options".into(), "autonomous-system".into()])
                .filter(|n| n.active)
                .and_then(|n| n.ordered_children().into_iter().find(|(_, c)| c.active))
                .and_then(|(k, _)| k.parse::<u32>().ok())
            {
                return Some(asn);
            }
        }
    }
    None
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
    let mut as_lookup = false;
    let mut bypass_routing = false;
    let mut tos: Option<u8> = None;
    let mut _wait_secs: Option<u16> = None;
    let mut vrf: Option<String> = None;
    let mut source_ip: Option<std::net::IpAddr> = None;
    let mut explicit_if: Option<String> = None;

    const TRACE_FLAGS: &[&str] = &[
        "as-number-lookup",
        "bypass-routing",
        "interface",
        "no-resolve",
        "routing-instance",
        "source",
        "tos",
        "ttl",
        "wait",
    ];
    let mut i = 2usize;
    while i < tokens.len() {
        let flag = tokens[i].to_ascii_lowercase();
        let resolved_flag = match resolve_command_typed(&flag, TRACE_FLAGS) {
            Ok(f) => f,
            Err(CommandResolveError::Ambiguous(e)) => return CliOutput::err(e),
            Err(CommandResolveError::Unknown) => {
                return CliOutput::err(syntax_caret(tokens, i, "unknown traceroute option"));
            }
        };
        match resolved_flag {
            "no-resolve" => _no_resolve = true,
            "as-number-lookup" => as_lookup = true,
            "bypass-routing" => bypass_routing = true,
            "interface" => {
                let Some(if_tok) = tokens.get(i + 1) else {
                    return CliOutput::err(syntax_caret(tokens, i, "missing interface name"));
                };
                explicit_if = Some(if_tok.clone());
                i += 1;
            }
            "tos" => {
                let Some(val_s) = tokens.get(i + 1) else {
                    return CliOutput::err(syntax_caret(tokens, i, "missing numeric tos"));
                };
                match val_s.parse::<u8>() {
                    Ok(n) => {
                        tos = Some(n);
                        i += 1;
                    }
                    Err(_) => {
                        return CliOutput::err(syntax_caret(tokens, i + 1, "invalid tos (expected 0..255)"));
                    }
                }
            }
            "wait" => {
                let Some(val_s) = tokens.get(i + 1) else {
                    return CliOutput::err(syntax_caret(tokens, i, "missing numeric wait seconds"));
                };
                match val_s.parse::<u16>() {
                    Ok(n) if n >= 1 => {
                        _wait_secs = Some(n);
                        i += 1;
                    }
                    _ => {
                        return CliOutput::err(syntax_caret(tokens, i + 1, "invalid wait seconds (expected >= 1)"));
                    }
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
            "ttl" => {
                let Some(val_s) = tokens.get(i + 1) else {
                    return CliOutput::err(syntax_caret(tokens, i, "missing numeric ttl"));
                };
                match val_s.parse::<u8>() {
                    Ok(n) if n >= 1 => {
                        max_ttl = n.min(30);
                        i += 1;
                    }
                    Ok(_) => {
                        return CliOutput::err(syntax_caret(tokens, i + 1, "ttl must be >= 1"));
                    }
                    Err(_) => {
                        return CliOutput::err(syntax_caret(tokens, i + 1, "invalid numeric ttl"));
                    }
                }
            }
            "source" => {
                let Some(ip_tok) = tokens.get(i + 1) else {
                    return CliOutput::err(syntax_caret(tokens, i, "missing source IP address"));
                };
                let Ok(ip) = ip_tok.parse::<std::net::IpAddr>() else {
                    return CliOutput::err(syntax_caret(tokens, i + 1, "invalid source IP address"));
                };
                source_ip = Some(ip);
                i += 1;
            }
            _ => unreachable!(),
        }
        i += 1;
    }

    if let Some(ref ifn) = explicit_if {
        let Some(dev) = topo.devices.get(&dev_id) else {
            return CliOutput::err("error: device not found");
        };
        let want_v6 = matches!(dst_ip, std::net::IpAddr::V6(_));
        let resolved_if_ip = match resolve_if_source_ip(dev, ifn, want_v6) {
            Ok(ip) => ip,
            Err(e) => return CliOutput::err(e),
        };
        if source_ip.is_none() {
            source_ip = resolved_if_ip;
        }
    }

    match dst_ip {
        std::net::IpAddr::V6(v6) => {
            let norm_vrf = match vrf.as_deref() {
                Some("master" | "default" | "inet6.0") => None,
                other => other,
            };
            if let Some(ri) = norm_vrf {
                let exists = topo
                    .devices
                    .get(&dev_id)
                    .is_some_and(|d| d.routing_instances.contains_key(ri));
                if !exists {
                    return CliOutput::err(format!("traceroute6: routing-instance '{ri}' not found"));
                }
            }
            let v6_src = match source_ip {
                Some(std::net::IpAddr::V6(s)) => {
                    let owns = topo.devices.get(&dev_id).is_some_and(|d| {
                        d.l3_ipv6s_in_vrf(norm_vrf).iter().any(|(_, c)| c.addr == s)
                            || d.interfaces.iter().any(|(ifn, iface)| {
                                iface.routing_instance.as_deref() == norm_vrf
                                    && crate::protocols::ospf::effective_link_local_ipv6(d, ifn)
                                        == Some(s)
                            })
                    });
                    if !owns {
                        return CliOutput::err(format!(
                            "traceroute6: bind: Can't assign requested address ({s})"
                        ));
                    }
                    Some(s)
                }
                Some(std::net::IpAddr::V4(_)) => {
                    return CliOutput::err(
                        "error: IPv4 source address cannot be used with IPv6 destination",
                    );
                }
                None => None,
            };
            let res = engine.run_traceroute_v6_with_options(
                topo,
                dev_id,
                v6,
                max_ttl,
                v6_src,
                norm_vrf,
                tos,
                explicit_if.as_deref(),
                bypass_routing,
            );
            let mut out = format!("traceroute6 to {v6}, {max_ttl} hops max\n");
            if res.hops.is_empty() && engine.has_pending_events() {
                out.push_str("  [Simulation Mode] Traceroute queued — use Step / Auto-Play in Packet Inspector.\n");
            }
            for hop in res.hops {
                match hop.responder {
                    Some(ip) => {
                        let as_tag = if as_lookup {
                            lookup_hop_asn_v6(topo, ip)
                                .map(|a| format!(" [AS {a}]"))
                                .unwrap_or_default()
                        } else {
                            String::new()
                        };
                        out.push_str(&format!(
                            " {:>2}  {ip}{as_tag}  {:.3} ms\n",
                            hop.ttl, hop.rtt_ms
                        ))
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
            let res = engine.run_traceroute_in_vrf_with_options(
                topo,
                dev_id,
                v4,
                max_ttl,
                vrf.as_deref(),
                v4_src,
                tos,
                explicit_if.as_deref(),
                bypass_routing,
            );
            let mut out = format!("traceroute to {v4}, {max_ttl} hops max, 40 byte packets\n");
            if res.hops.is_empty() && engine.has_pending_events() {
                out.push_str("  [Simulation Mode] Traceroute queued — use Step / Auto-Play in Packet Inspector.\n");
            }
            for hop in res.hops {
                match hop.responder {
                    Some(ip) => {
                        let as_tag = if as_lookup {
                            lookup_hop_asn_v4(topo, ip)
                                .map(|a| format!(" [AS {a}]"))
                                .unwrap_or_default()
                        } else {
                            String::new()
                        };
                        out.push_str(&format!(
                            " {:>2}  {ip}{as_tag}  {:.3} ms\n",
                            hop.ttl, hop.rtt_ms
                        ))
                    }
                    None => out.push_str(&format!(" {:>2}  * * *\n", hop.ttl)),
                }
            }
            CliOutput::ok(out)
        }
    }
}

fn validate_service_probe_options(
    topo: &Topology,
    dev_id: DeviceId,
    cmd_name: &str,
    source_ip: Option<std::net::IpAddr>,
    routing_instance: Option<&str>,
) -> Result<(), String> {
    let Some(dev) = topo.devices.get(&dev_id) else {
        return Err("error: device not found".to_string());
    };
    let vrf = match routing_instance {
        Some("master" | "default" | "inet.0" | "inet6.0") => None,
        other => other,
    };
    if let Some(ri) = vrf {
        if !dev.routing_instances.contains_key(ri) {
            return Err(format!("{cmd_name}: routing-instance '{ri}' not found"));
        }
    }
    match source_ip {
        Some(std::net::IpAddr::V4(sip)) => {
            let owns = dev
                .l3_ips_in_vrf(vrf)
                .iter()
                .any(|(_, c)| c.addr == sip)
                || dev.vrrp_groups.iter().any(|v| {
                    v.is_master
                        && v.virtual_ip == sip
                        && dev
                            .interfaces
                            .get(&v.interface)
                            .is_some_and(|i| i.routing_instance.as_deref() == vrf)
                });
            if !owns {
                return Err(format!(
                    "{cmd_name}: bind: Can't assign requested address ({sip})"
                ));
            }
        }
        Some(std::net::IpAddr::V6(sip)) => {
            let owns = dev.interfaces.values().any(|i| {
                i.is_up()
                    && i.routing_instance.as_deref() == vrf
                    && i.ipv6.iter().any(|c| c.addr == sip)
            });
            if !owns {
                return Err(format!(
                    "{cmd_name}: bind: Can't assign requested address ({sip})"
                ));
            }
        }
        None => {}
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn probe_service_for_cli(
    topo: &mut Topology,
    engine: &mut SimEngine,
    dev_id: DeviceId,
    dst_ip: std::net::IpAddr,
    proto: ServiceProto,
    dst_port: u16,
    detail: &str,
    source_ip: Option<std::net::IpAddr>,
    routing_instance: Option<&str>,
) -> Result<(DeviceId, String), String> {
    match dst_ip {
        std::net::IpAddr::V4(v4) => {
            let v4_src = match source_ip {
                Some(std::net::IpAddr::V4(s)) => Some(s),
                _ => None,
            };
            engine.probe_service_with_options(
                topo,
                dev_id,
                v4,
                proto,
                dst_port,
                detail,
                v4_src,
                routing_instance,
            )
        }
        std::net::IpAddr::V6(v6) => {
            let v6_src = match source_ip {
                Some(std::net::IpAddr::V6(s)) => Some(s),
                _ => None,
            };
            probe_service_v6_for_cli(
                topo,
                engine,
                dev_id,
                v6,
                proto,
                dst_port,
                detail,
                v6_src,
                routing_instance,
            )
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn probe_service_v6_for_cli(
    topo: &mut Topology,
    engine: &mut SimEngine,
    dev_id: DeviceId,
    dst_ip: std::net::Ipv6Addr,
    proto: ServiceProto,
    dst_port: u16,
    detail: &str,
    source_ip: Option<std::net::Ipv6Addr>,
    routing_instance: Option<&str>,
) -> Result<(DeviceId, String), String> {
    engine.probe_service_v6_with_options(
        topo,
        dev_id,
        dst_ip,
        proto,
        dst_port,
        detail,
        source_ip,
        routing_instance,
    )
}

fn execute_ssh(
    topo: &mut Topology,
    engine: &mut SimEngine,
    dev_id: DeviceId,
    session: &CliSession,
    tokens: &[String],
) -> CliOutput {
    let Some(target_raw) = tokens.get(1) else {
        return CliOutput::err(
            "error: missing destination host\nUsage: ssh <host|user@host> [source <ip>] [routing-instance <name>] [\"<command>\"]",
        );
    };
    let (mut user, host_s) = if let Some((u, h)) = target_raw.split_once('@') {
        if u.is_empty() || h.is_empty() {
            return CliOutput::err(syntax_caret(tokens, 1, "invalid user@host specification"));
        }
        (u.to_string(), h)
    } else {
        (session.user.clone(), target_raw.as_str())
    };
    let Ok(dst_ip) = host_s.parse::<std::net::IpAddr>() else {
        return CliOutput::err(syntax_caret(tokens, 1, "invalid IPv4/IPv6 host address"));
    };

    let mut i = 2usize;
    let mut source_ip: Option<std::net::IpAddr> = None;
    let mut source_tok_idx: Option<usize> = None;
    let mut routing_instance: Option<String> = None;
    let mut remote_cmd_parts: Vec<String> = Vec::new();
    while i < tokens.len() {
        let low = tokens[i].to_ascii_lowercase();
        if low == "-l" {
            let Some(u) = tokens.get(i + 1) else {
                return CliOutput::err(syntax_caret(tokens, i, "missing username after '-l'"));
            };
            user = u.clone();
            i += 2;
        } else if low.len() >= 2 && matches_prefix(&low, "source") {
            let Some(s) = tokens.get(i + 1) else {
                return CliOutput::err(syntax_caret(tokens, i, "missing source IP address"));
            };
            let Ok(ip) = s.parse::<std::net::IpAddr>() else {
                return CliOutput::err(syntax_caret(tokens, i + 1, "invalid source IP address"));
            };
            source_ip = Some(ip);
            source_tok_idx = Some(i + 1);
            i += 2;
        } else if low.len() >= 2 && matches_prefix(&low, "routing-instance") {
            let Some(inst) = tokens.get(i + 1) else {
                return CliOutput::err(syntax_caret(tokens, i, "missing routing-instance name"));
            };
            routing_instance = Some(inst.clone());
            i += 2;
        } else {
            remote_cmd_parts.extend(tokens[i..].iter().cloned());
            break;
        }
    }

    if let (Some(src), Some(idx)) = (source_ip, source_tok_idx) {
        if src.is_ipv4() != dst_ip.is_ipv4() {
            return CliOutput::err(syntax_caret(
                tokens,
                idx,
                "source IP address family does not match destination address family",
            ));
        }
    }

    if let Err(e) = validate_service_probe_options(
        topo,
        dev_id,
        "ssh",
        source_ip,
        routing_instance.as_deref(),
    ) {
        return CliOutput::err(e);
    }

    // Real data-plane SSH probe validates L3 reachability, target `system services ssh`,
    // SRX `host-inbound-traffic system-services ssh`, intermediate SRX policies/NAT, and `lo0` filter!
    let (responder_id, probe_msg) = match probe_service_for_cli(
        topo,
        engine,
        dev_id,
        dst_ip,
        ServiceProto::Ssh,
        22,
        &format!("ssh {user}@{dst_ip}"),
        source_ip,
        routing_instance.as_deref(),
    ) {
        Ok(res) => res,
        Err(e) => {
            return CliOutput::err(format!("ssh: connect to host {dst_ip} port 22: {e}"));
        }
    };

    let (target_name, banner) = {
        let Some(tdev) = topo.devices.get(&responder_id) else {
            return CliOutput::err(format!("ssh: remote host {dst_ip} unreachable"));
        };
        match crate::host::validate_junos_remote_access(tdev, ServiceProto::Ssh, Some(&user)) {
            Ok(b) => (tdev.name.clone(), b),
            Err(e) => {
                return CliOutput::err(format!("ssh: {user}@{dst_ip}: {e}"));
            }
        }
    };

    if !remote_cmd_parts.is_empty() {
        let remote_cmd = remote_cmd_parts.join(" ");
        let mut remote_sess = CliSession {
            user: user.clone(),
            ..CliSession::default()
        };
        let remote_out = execute_cli_line(topo, engine, responder_id, &mut remote_sess, &remote_cmd);
        return remote_out;
    }

    let mut out = String::new();
    if let Some(b) = banner {
        out.push_str(&b);
        out.push('\n');
    }
    out.push_str(&format!(
        "Connected to {target_name} ({dst_ip}) via SSH (port 22) as '{user}'.\n\
         {probe_msg}\n\
         Use 'ssh {user}@{dst_ip} \"<op-command>\"' for non-interactive remote execution."
    ));
    CliOutput::ok(out)
}

fn execute_telnet(
    topo: &mut Topology,
    engine: &mut SimEngine,
    dev_id: DeviceId,
    tokens: &[String],
) -> CliOutput {
    let Some(host_s) = tokens.get(1) else {
        return CliOutput::err(
            "error: missing destination host\nUsage: telnet <host> [port <n> | <n>] [source <ip>] [routing-instance <name>]",
        );
    };
    let Ok(dst_ip) = host_s.parse::<std::net::IpAddr>() else {
        return CliOutput::err(syntax_caret(tokens, 1, "invalid IPv4/IPv6 host address"));
    };

    let mut port: u16 = 23;
    let mut source_ip: Option<std::net::IpAddr> = None;
    let mut source_tok_idx: Option<usize> = None;
    let mut routing_instance: Option<String> = None;
    let mut i = 2usize;
    while i < tokens.len() {
        let low = tokens[i].to_ascii_lowercase();
        if let Ok(p) = tokens[i].parse::<u16>() {
            if p == 0 {
                return CliOutput::err(syntax_caret(tokens, i, "port must be 1..65535"));
            }
            port = p;
            i += 1;
        } else if matches_prefix(&low, "port") {
            let Some(ps) = tokens.get(i + 1) else {
                return CliOutput::err(syntax_caret(tokens, i, "missing port number"));
            };
            match ps.parse::<u16>() {
                Ok(p) if p >= 1 => {
                    port = p;
                    i += 2;
                }
                _ => return CliOutput::err(syntax_caret(tokens, i + 1, "invalid port (1..65535)")),
            }
        } else if low.len() >= 2 && matches_prefix(&low, "source") {
            let Some(s) = tokens.get(i + 1) else {
                return CliOutput::err(syntax_caret(tokens, i, "missing source IP address"));
            };
            let Ok(ip) = s.parse::<std::net::IpAddr>() else {
                return CliOutput::err(syntax_caret(tokens, i + 1, "invalid source IP address"));
            };
            source_ip = Some(ip);
            source_tok_idx = Some(i + 1);
            i += 2;
        } else if low.len() >= 2 && matches_prefix(&low, "routing-instance") {
            let Some(inst) = tokens.get(i + 1) else {
                return CliOutput::err(syntax_caret(tokens, i, "missing routing-instance name"));
            };
            routing_instance = Some(inst.clone());
            i += 2;
        } else {
            return CliOutput::err(syntax_caret(tokens, i, "unknown telnet option"));
        }
    }

    if let (Some(src), Some(idx)) = (source_ip, source_tok_idx) {
        if src.is_ipv4() != dst_ip.is_ipv4() {
            return CliOutput::err(syntax_caret(
                tokens,
                idx,
                "source IP address family does not match destination address family",
            ));
        }
    }

    if let Err(e) = validate_service_probe_options(
        topo,
        dev_id,
        "telnet",
        source_ip,
        routing_instance.as_deref(),
    ) {
        return CliOutput::err(e);
    }

    let (responder_id, probe_msg) = match probe_service_for_cli(
        topo,
        engine,
        dev_id,
        dst_ip,
        ServiceProto::Telnet,
        port,
        &format!("telnet {dst_ip}:{port}"),
        source_ip,
        routing_instance.as_deref(),
    ) {
        Ok(res) => res,
        Err(e) => {
            return CliOutput::err(format!(
                "Trying {dst_ip}...\ntelnet: Unable to connect to remote host ({dst_ip}:{port}): {e}"
            ));
        }
    };

    let (target_name, banner) = {
        let Some(tdev) = topo.devices.get(&responder_id) else {
            return CliOutput::err(format!("telnet: remote host {dst_ip} unreachable"));
        };
        match crate::host::validate_junos_remote_access(tdev, ServiceProto::Telnet, None) {
            Ok(b) => (tdev.name.clone(), b),
            Err(e) => {
                return CliOutput::err(format!(
                    "Trying {dst_ip}...\ntelnet: Connection refused by {dst_ip}:{port}: {e}"
                ));
            }
        }
    };

    let mut out = format!(
        "Trying {dst_ip}...\nConnected to {target_name} ({dst_ip}) on port {port}.\nEscape character is '^]'."
    );
    if let Some(b) = banner {
        out.push('\n');
        out.push_str(&b);
    }
    out.push('\n');
    out.push_str(&probe_msg);
    CliOutput::ok(out)
}

fn execute_clear(topo: &mut Topology, dev_id: DeviceId, tokens: &[String]) -> CliOutput {
    let sub = tokens.get(1).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
    if sub.is_empty() {
        return CliOutput::err("error: incomplete 'clear' command");
    }
    const CLEAR_TARGETS: &[&str] = &[
        "arp",
        "bgp",
        "dhcp",
        "dot1x",
        "ethernet-switching",
        "firewall",
        "interfaces",
        "ipv6",
        "lldp",
        "ospf",
        "ospf3",
        "security",
        "system",
    ];
    let resolved_clear = match resolve_command_typed(&sub, CLEAR_TARGETS) {
        Ok(c) => c,
        Err(CommandResolveError::Ambiguous(e)) => return CliOutput::err(e),
        Err(CommandResolveError::Unknown) => {
            return CliOutput::err(syntax_caret(tokens, 1, "unknown clear target"));
        }
    };

    let Some(dev) = topo.devices.get_mut(&dev_id) else {
        return CliOutput::err("error: device not found");
    };

    let is_l3 = dev.kind.is_l3_capable();
    let has_switching = dev.kind.supports_ethernet_switching();
    let is_legacy = dev.kind.is_switch() && dev.os_mode == crate::model::SwitchOsMode::Legacy;

    let allowed = match resolved_clear {
        "arp" | "interfaces" | "ipv6" | "lldp" | "system" => true,
        "dot1x" | "ethernet-switching" => has_switching,
        "bgp" | "dhcp" | "firewall" | "ospf" | "ospf3" => is_l3,
        "security" => dev.kind == DeviceKind::Srx,
        _ => false,
    };
    if !allowed {
        return CliOutput::err(format!(
            "error: 'clear {resolved_clear}' is not supported on this device platform"
        ));
    }

    match resolved_clear {
        "arp" => {
            if let Some(arg) = tokens.get(2) {
                let low = arg.to_ascii_lowercase();
                let resolved_arp = match resolve_command_typed(
                    &low,
                    &["all", "hostname", "interface", "logical-system", "vpn"],
                ) {
                    Ok(v) => v,
                    Err(CommandResolveError::Ambiguous(e)) => return CliOutput::err(e),
                    Err(CommandResolveError::Unknown) => {
                        return CliOutput::err(syntax_caret(tokens, 2, "unknown clear arp argument"));
                    }
                };
                if resolved_arp == "all" {
                    if tokens.len() > 3 {
                        return CliOutput::err(syntax_caret(tokens, 3, "unexpected argument"));
                    }
                } else {
                    if tokens.get(3).is_none() {
                        return CliOutput::err(format!("error: missing argument after '{resolved_arp}'"));
                    }
                    if tokens.len() > 4 {
                        return CliOutput::err(syntax_caret(tokens, 4, "unexpected argument"));
                    }
                    if resolved_arp == "interface" {
                        let if_tok = &tokens[3];
                        let phys = crate::protocols::security::normalize_protocol_if_name(if_tok);
                        let exists = dev.interfaces.contains_key(if_tok.as_str())
                            || (!if_tok.contains('.') && dev.interfaces.contains_key(&phys))
                            || dev.interfaces.contains_key(&phys);
                        if !exists {
                            return CliOutput::err(format!("error: interface '{if_tok}' not found"));
                        }
                        dev.arp_table
                            .retain(|_, e| e.interface != *if_tok && e.interface != phys);
                        dev.arp_cache_by_if.retain(|(ifn, _), _| {
                            let norm =
                                crate::protocols::security::normalize_protocol_if_name(ifn);
                            ifn != if_tok && ifn != &phys && norm != phys
                        });
                        return CliOutput::ok(format!("ARP cache cleared on {if_tok}."));
                    }
                    return CliOutput::err(format!(
                        "error: clearing ARP by '{resolved_arp}' is not supported in simulation"
                    ));
                }
            }
            dev.arp_table.clear();
            dev.arp_cache_by_if.clear();
            CliOutput::ok("ARP cache cleared.")
        }
        "ipv6" => {
            let Some(sub2) = tokens.get(2).map(|s| s.to_ascii_lowercase()) else {
                return CliOutput::err("error: incomplete 'clear ipv6' command");
            };
            let resolved_v6 = match resolve_command_typed(&sub2, &["neighbors", "router-advertisement"]) {
                Ok(v) => v,
                Err(CommandResolveError::Ambiguous(e)) => return CliOutput::err(e),
                Err(CommandResolveError::Unknown) => {
                    return CliOutput::err(syntax_caret(tokens, 2, "unknown clear ipv6 target"));
                }
            };
            if tokens.len() > 3 {
                return CliOutput::err(syntax_caret(tokens, 3, "unexpected argument"));
            }
            if resolved_v6 == "neighbors" {
                dev.ndp_table.clear();
                dev.ndp_cache_by_if.clear();
                CliOutput::ok("IPv6 neighbor cache cleared.")
            } else {
                CliOutput::err(
                    "error: 'clear ipv6 router-advertisement' is not implemented in simulation",
                )
            }
        }
        "firewall" => {
            if tokens.len() > 3 {
                return CliOutput::err(syntax_caret(tokens, 3, "unexpected argument"));
            }
            let target = tokens.get(2).map(|s| s.as_str()).unwrap_or("all");
            if target == "all" {
                dev.firewall_counters.clear();
                return CliOutput::ok("Firewall counters cleared.");
            }
            let filter_opt = dev
                .firewall_filters
                .get(target)
                .or_else(|| dev.firewall_filters_v6.get(target));
            let Some(flt) = filter_opt else {
                return CliOutput::err(format!("error: firewall filter '{target}' not found"));
            };
            let counter_names: Vec<String> = flt
                .terms
                .iter()
                .filter_map(|t| t.count_name.clone())
                .collect();
            for cname in counter_names {
                dev.firewall_counters.remove(&cname);
            }
            CliOutput::ok(format!("Firewall counters cleared for filter '{target}'."))
        }
        "bgp" => {
            let Some(sub2) = tokens.get(2).map(|s| s.to_ascii_lowercase()) else {
                return CliOutput::err("error: incomplete 'clear bgp' command");
            };
            let resolved_bgp = match resolve_command_typed(&sub2, &["damping", "neighbor", "table"]) {
                Ok(v) => v,
                Err(CommandResolveError::Ambiguous(e)) => return CliOutput::err(e),
                Err(CommandResolveError::Unknown) => {
                    return CliOutput::err(syntax_caret(tokens, 2, "unknown clear bgp target"));
                }
            };
            if resolved_bgp == "neighbor" {
                let target = tokens.get(3).map(|s| s.as_str()).unwrap_or("all");
                if tokens.len() > 4 {
                    return CliOutput::err(syntax_caret(tokens, 4, "unexpected argument"));
                }
                if target != "all" {
                    let Ok(ip) = target.parse::<std::net::IpAddr>() else {
                        return CliOutput::err(syntax_caret(tokens, 3, "invalid BGP neighbor address"));
                    };
                    let matched = match ip {
                        std::net::IpAddr::V4(v4) => dev
                            .bgp_peers
                            .iter()
                            .any(|p| p.peer_ip_v6.is_none() && p.peer_ip == v4),
                        std::net::IpAddr::V6(v6) => {
                            dev.bgp_peers.iter().any(|p| p.peer_ip_v6 == Some(v6))
                        }
                    };
                    if !matched {
                        return CliOutput::err("error: BGP peer not found");
                    }
                }
                recompute_control_plane(topo);
                return CliOutput::ok(format!("Cleared BGP neighbor {target}."));
            }
            if tokens.len() > 3 {
                return CliOutput::err(syntax_caret(tokens, 3, "unexpected argument"));
            }
            recompute_control_plane(topo);
            CliOutput::ok(format!("Cleared BGP {resolved_bgp}."))
        }
        "ospf" => {
            let Some(sub2) = tokens.get(2).map(|s| s.to_ascii_lowercase()) else {
                return CliOutput::err("error: incomplete 'clear ospf' command");
            };
            let resolved_ospf = match resolve_command_typed(
                &sub2,
                &[
                    "database",
                    "database-protection",
                    "io-statistics",
                    "neighbor",
                    "overload",
                    "statistics",
                ],
            ) {
                Ok(v) => v,
                Err(CommandResolveError::Ambiguous(e)) => return CliOutput::err(e),
                Err(CommandResolveError::Unknown) => {
                    return CliOutput::err(syntax_caret(tokens, 2, "unknown clear ospf target"));
                }
            };
            if resolved_ospf != "neighbor" {
                if tokens.len() > 3 {
                    return CliOutput::err(syntax_caret(tokens, 3, "unexpected argument"));
                }
                recompute_control_plane(topo);
                return CliOutput::ok(format!("Cleared OSPF {resolved_ospf}."));
            }
            let target = match tokens.get(3).map(|s| s.as_str()) {
                None => "all".to_string(),
                Some(t) => {
                    let low = t.to_ascii_lowercase();
                    match resolve_command_typed(&low, &["all", "area", "instance", "interface"]) {
                        Ok("all") => {
                            if tokens.len() > 4 {
                                return CliOutput::err(syntax_caret(
                                    tokens,
                                    4,
                                    "unexpected argument",
                                ));
                            }
                            "all".to_string()
                        }
                        Ok(kw) => {
                            let Some(val) = tokens.get(4) else {
                                return CliOutput::err(format!(
                                    "error: missing argument after '{kw}'"
                                ));
                            };
                            if tokens.len() > 5 {
                                return CliOutput::err(syntax_caret(
                                    tokens,
                                    5,
                                    "unexpected argument",
                                ));
                            }
                            if kw == "interface"
                                && !dev.interfaces.contains_key(val.as_str())
                                && !dev.interfaces.contains_key(&format!("{val}.0"))
                            {
                                return CliOutput::err(syntax_caret(
                                    tokens,
                                    4,
                                    "unknown OSPF interface",
                                ));
                            }
                            if kw == "area"
                                && val.parse::<std::net::Ipv4Addr>().is_err()
                                && val.parse::<u32>().is_err()
                            {
                                return CliOutput::err(syntax_caret(
                                    tokens,
                                    4,
                                    "invalid OSPF area ID",
                                ));
                            }
                            format!("{kw} {val}")
                        }
                        Err(CommandResolveError::Ambiguous(e)) => {
                            return CliOutput::err(e);
                        }
                        Err(CommandResolveError::Unknown) => {
                            if t.parse::<std::net::Ipv4Addr>().is_ok()
                                || dev.interfaces.contains_key(t)
                                || dev.interfaces.contains_key(&format!("{t}.0"))
                            {
                                if tokens.len() > 4 {
                                    return CliOutput::err(syntax_caret(
                                        tokens,
                                        4,
                                        "unexpected argument",
                                    ));
                                }
                                t.to_string()
                            } else {
                                return CliOutput::err(syntax_caret(
                                    tokens,
                                    3,
                                    "invalid OSPF neighbor target",
                                ));
                            }
                        }
                    }
                }
            };
            recompute_control_plane(topo);
            CliOutput::ok(format!("Cleared OSPF neighbor {target}."))
        }
        "ospf3" => {
            let Some(sub2) = tokens.get(2).map(|s| s.to_ascii_lowercase()) else {
                return CliOutput::err("error: incomplete 'clear ospf3' command");
            };
            let resolved_ospf3 = match resolve_command_typed(
                &sub2,
                &[
                    "database",
                    "io-statistics",
                    "neighbor",
                    "overload",
                    "statistics",
                ],
            ) {
                Ok(v) => v,
                Err(CommandResolveError::Ambiguous(e)) => return CliOutput::err(e),
                Err(CommandResolveError::Unknown) => {
                    return CliOutput::err(syntax_caret(tokens, 2, "unknown clear ospf3 target"));
                }
            };
            if resolved_ospf3 != "neighbor" {
                if tokens.len() > 3 {
                    return CliOutput::err(syntax_caret(tokens, 3, "unexpected argument"));
                }
                recompute_control_plane(topo);
                return CliOutput::ok(format!("Cleared OSPF3 {resolved_ospf3}."));
            }
            let target = match tokens.get(3).map(|s| s.as_str()) {
                None => "all".to_string(),
                Some(t) => {
                    let low = t.to_ascii_lowercase();
                    match resolve_command_typed(&low, &["all", "area", "instance", "interface"]) {
                        Ok("all") => {
                            if tokens.len() > 4 {
                                return CliOutput::err(syntax_caret(
                                    tokens,
                                    4,
                                    "unexpected argument",
                                ));
                            }
                            "all".to_string()
                        }
                        Ok(kw) => {
                            let Some(val) = tokens.get(4) else {
                                return CliOutput::err(format!(
                                    "error: missing argument after '{kw}'"
                                ));
                            };
                            if tokens.len() > 5 {
                                return CliOutput::err(syntax_caret(
                                    tokens,
                                    5,
                                    "unexpected argument",
                                ));
                            }
                            if kw == "interface"
                                && !dev.interfaces.contains_key(val.as_str())
                                && !dev.interfaces.contains_key(&format!("{val}.0"))
                            {
                                return CliOutput::err(syntax_caret(
                                    tokens,
                                    4,
                                    "unknown OSPFv3 interface",
                                ));
                            }
                            if kw == "area"
                                && val.parse::<std::net::Ipv4Addr>().is_err()
                                && val.parse::<u32>().is_err()
                            {
                                return CliOutput::err(syntax_caret(
                                    tokens,
                                    4,
                                    "invalid OSPFv3 area ID",
                                ));
                            }
                            if kw == "instance"
                                && !val.eq_ignore_ascii_case("master")
                                && !val.eq_ignore_ascii_case("default")
                                && !dev.routing_instances.contains_key(val.as_str())
                            {
                                return CliOutput::err(format!(
                                    "error: routing-instance '{val}' not found"
                                ));
                            }
                            format!("{kw} {val}")
                        }
                        Err(CommandResolveError::Ambiguous(e)) => {
                            return CliOutput::err(e);
                        }
                        Err(CommandResolveError::Unknown) => {
                            if t.parse::<std::net::Ipv4Addr>().is_ok()
                                || t.parse::<std::net::Ipv6Addr>().is_ok()
                                || dev.interfaces.contains_key(t)
                                || dev.interfaces.contains_key(&format!("{t}.0"))
                            {
                                if tokens.len() > 4 {
                                    return CliOutput::err(syntax_caret(
                                        tokens,
                                        4,
                                        "unexpected argument",
                                    ));
                                }
                                t.to_string()
                            } else {
                                return CliOutput::err(syntax_caret(
                                    tokens,
                                    3,
                                    "invalid OSPFv3 neighbor target",
                                ));
                            }
                        }
                    }
                }
            };
            recompute_control_plane(topo);
            CliOutput::ok(format!("Cleared OSPF3 neighbor {target}."))
        }
        "dot1x" => {
            if tokens
                .get(2)
                .is_some_and(|s| matches_prefix(&s.to_ascii_lowercase(), "interface"))
            {
                if tokens.len() > 4 {
                    return CliOutput::err(syntax_caret(tokens, 4, "unexpected argument"));
                }
                let target = tokens.get(3).map(|s| s.as_str()).unwrap_or("all");
                if target == "all" {
                    for p in dev.dot1x_ports.values_mut() {
                        p.authenticated_macs.clear();
                    }
                    return CliOutput::ok("Cleared 802.1X sessions on all interfaces.");
                }
                let dot1x_key = if dev.dot1x_ports.contains_key(target) {
                    Some(target)
                } else {
                    target
                        .strip_suffix(".0")
                        .filter(|phys| dev.dot1x_ports.contains_key(*phys))
                };
                if let Some(k) = dot1x_key {
                    let k_owned = k.to_string();
                    if let Some(p) = dev.dot1x_ports.get_mut(&k_owned) {
                        p.authenticated_macs.clear();
                    }
                    return CliOutput::ok(format!("Cleared 802.1X sessions on {target}."));
                }
                return CliOutput::err(format!("error: 802.1X interface '{target}' not found"));
            }
            CliOutput::err(syntax_caret(tokens, 2, "unknown clear dot1x target"))
        }
        "dhcp" => {
            let Some(sub2) = tokens.get(2).map(|s| s.to_ascii_lowercase()) else {
                return CliOutput::err("error: incomplete 'clear dhcp' command");
            };
            if !matches_prefix(&sub2, "server") {
                return CliOutput::err(syntax_caret(tokens, 2, "unknown clear dhcp target"));
            }
            let Some(sub3) = tokens.get(3).map(|s| s.to_ascii_lowercase()) else {
                return CliOutput::err("error: incomplete 'clear dhcp server' command");
            };
            if !matches_prefix(&sub3, "binding") {
                return CliOutput::err(syntax_caret(tokens, 3, "unknown clear dhcp server target"));
            }
            if tokens.len() > 4 {
                return CliOutput::err(syntax_caret(tokens, 4, "unexpected argument"));
            }
            dev.junos_dhcp_leases.clear();
            CliOutput::ok("DHCP server bindings cleared.")
        }
        "security" => {
            let Some(sub2) = tokens.get(2).map(|s| s.to_ascii_lowercase()) else {
                return CliOutput::err("error: incomplete 'clear security' command");
            };
            let resolved_sec = match resolve_command_typed(
                &sub2,
                &["alarms", "flow", "ike", "ipsec", "log", "nat", "policies", "screen"],
            ) {
                Ok(v) => v,
                Err(CommandResolveError::Ambiguous(e)) => return CliOutput::err(e),
                Err(CommandResolveError::Unknown) => {
                    return CliOutput::err(syntax_caret(tokens, 2, "unknown clear security target"));
                }
            };
            match resolved_sec {
                "policies" => {
                    let sub3 = tokens.get(3).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
                    if tokens.len() > 4 {
                        return CliOutput::err(syntax_caret(tokens, 4, "unexpected argument"));
                    }
                    let valid = if sub3.is_empty() {
                        true
                    } else {
                        match resolve_command_typed(&sub3, &["hit-count", "statistics"]) {
                            Ok(_) => true,
                            Err(CommandResolveError::Ambiguous(e)) => return CliOutput::err(e),
                            Err(CommandResolveError::Unknown) => false,
                        }
                    };
                    if valid {
                        for p in &mut dev.security.policies {
                            p.hit_count = 0;
                        }
                        for p in &mut dev.security.global_policies {
                            p.hit_count = 0;
                        }
                        CliOutput::ok("Security policy hit-counts cleared.")
                    } else {
                        CliOutput::err(syntax_caret(
                            tokens,
                            3,
                            "unknown clear security policies target",
                        ))
                    }
                }
                "flow" => {
                    let sub3 = tokens.get(3).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
                    if tokens.len() > 4 {
                        return CliOutput::err(syntax_caret(tokens, 4, "unexpected argument"));
                    }
                    if sub3.is_empty() {
                        let count = dev.security.clear_flow_sessions_with_logging();
                        dev.nat_sessions.clear();
                        dev.nat_port_map.clear();
                        return CliOutput::ok(format!("{count} sessions cleared"));
                    }
                    match resolve_command_typed(&sub3, &["ip-action", "session", "statistics"]) {
                        Ok("session") => {
                            let count = dev.security.clear_flow_sessions_with_logging();
                            dev.nat_sessions.clear();
                            dev.nat_port_map.clear();
                            CliOutput::ok(format!("{count} sessions cleared"))
                        }
                        Ok("ip-action") => CliOutput::err(
                            "error: 'clear security flow ip-action' is not implemented in simulation",
                        ),
                        Ok("statistics") => CliOutput::err(
                            "error: 'clear security flow statistics' is not implemented in simulation",
                        ),
                        Ok(_) => unreachable!(),
                        Err(CommandResolveError::Ambiguous(e)) => CliOutput::err(e),
                        Err(CommandResolveError::Unknown) => CliOutput::err(syntax_caret(
                            tokens,
                            3,
                            "unknown clear security flow target",
                        )),
                    }
                }
                "nat" => {
                    if tokens.len() > 4 {
                        return CliOutput::err(syntax_caret(tokens, 4, "unexpected argument"));
                    }
                    let kind_tok = tokens
                        .get(3)
                        .map(|s| s.to_ascii_lowercase())
                        .unwrap_or_else(|| "all".into());
                    // Support live SRX300 (`incoming-table`, `source`, `statistics`) plus backwards-compat aliases
                    let resolved_nat = match resolve_command_typed(
                        &kind_tok,
                        &[
                            "all",
                            "destination",
                            "incoming-table",
                            "source",
                            "static",
                            "statistics",
                        ],
                    ) {
                        Ok(v) => v,
                        Err(CommandResolveError::Ambiguous(e)) => return CliOutput::err(e),
                        Err(CommandResolveError::Unknown) => {
                            return CliOutput::err(syntax_caret(
                                tokens,
                                3,
                                "unknown clear security nat target",
                            ));
                        }
                    };
                    match resolved_nat {
                        "all" => {
                            dev.nat_sessions.clear();
                            dev.nat_port_map.clear();
                            dev.security.clear_dnat_reverse();
                            for r in &mut dev.nat_rules {
                                r.hit_count = 0;
                            }
                        }
                        "source" => {
                            dev.nat_sessions.clear();
                            dev.nat_port_map.clear();
                            for r in &mut dev.nat_rules {
                                if matches!(r.kind, NatKind::SourcePat | NatKind::InterfacePat) {
                                    r.hit_count = 0;
                                }
                            }
                        }
                        "destination" => {
                            dev.security.clear_dnat_reverse();
                            for r in &mut dev.nat_rules {
                                if r.kind == NatKind::Destination {
                                    r.hit_count = 0;
                                }
                            }
                        }
                        "static" => {
                            for r in &mut dev.nat_rules {
                                if r.kind == NatKind::StaticOneToOne {
                                    r.hit_count = 0;
                                }
                            }
                        }
                        "incoming-table" => {
                            dev.nat_sessions.clear();
                            dev.nat_port_map.clear();
                            dev.security.clear_dnat_reverse();
                        }
                        "statistics" => {
                            for r in &mut dev.nat_rules {
                                r.hit_count = 0;
                            }
                        }
                        _ => unreachable!(),
                    }
                    CliOutput::ok("NAT translations and statistics cleared.")
                }
                "ike" => {
                    let Some(sub3) = tokens.get(3).map(|s| s.to_ascii_lowercase()) else {
                        return CliOutput::err("error: incomplete 'clear security ike' command");
                    };
                    let resolved_ike = match resolve_command_typed(
                        &sub3,
                        &["respond-bad-spi-count", "security-associations"],
                    ) {
                        Ok(v) => v,
                        Err(CommandResolveError::Ambiguous(e)) => return CliOutput::err(e),
                        Err(CommandResolveError::Unknown) => {
                            return CliOutput::err(syntax_caret(
                                tokens,
                                3,
                                "unknown clear security ike target",
                            ));
                        }
                    };
                    if resolved_ike == "security-associations" {
                        let peer_filter = if let Some(peer) = tokens.get(4) {
                            if tokens.len() > 5 {
                                return CliOutput::err(syntax_caret(tokens, 5, "unexpected argument"));
                            }
                            let Ok(ip) = peer.parse::<std::net::Ipv4Addr>() else {
                                return CliOutput::err(syntax_caret(
                                    tokens,
                                    4,
                                    "invalid IKE peer IP address",
                                ));
                            };
                            Some(ip)
                        } else {
                            None
                        };
                        let mut cleared_gws = Vec::new();
                        for gw in dev.security.ike_gateways.values_mut() {
                            if peer_filter.is_none_or(|p| gw.address == Some(p)) {
                                gw.established = false;
                                gw.sa_cleared = true;
                                cleared_gws.push(gw.name.clone());
                            }
                        }
                        for vpn in dev.security.ipsec_vpns.values_mut() {
                            if peer_filter.is_none()
                                || vpn
                                    .ike_gateway
                                    .as_ref()
                                    .is_some_and(|g| cleared_gws.contains(g))
                            {
                                vpn.established = false;
                                vpn.sa_cleared = true;
                            }
                        }
                        recompute_control_plane(topo);
                        return CliOutput::ok("Cleared IKE security associations.");
                    }
                    if tokens.len() > 4 {
                        return CliOutput::err(syntax_caret(tokens, 4, "unexpected argument"));
                    }
                    CliOutput::err(
                        "error: 'clear security ike respond-bad-spi-count' is not implemented in simulation",
                    )
                }
                "ipsec" => {
                    let Some(sub3) = tokens.get(3).map(|s| s.to_ascii_lowercase()) else {
                        return CliOutput::err("error: incomplete 'clear security ipsec' command");
                    };
                    let resolved_ipsec = match resolve_command_typed(
                        &sub3,
                        &[
                            "security-associations",
                            "statistics",
                            "tunnel-events-statistics",
                        ],
                    ) {
                        Ok(v) => v,
                        Err(CommandResolveError::Ambiguous(e)) => return CliOutput::err(e),
                        Err(CommandResolveError::Unknown) => {
                            return CliOutput::err(syntax_caret(
                                tokens,
                                3,
                                "unknown clear security ipsec target",
                            ));
                        }
                    };
                    if tokens.len() > 4 {
                        return CliOutput::err(syntax_caret(tokens, 4, "unexpected argument"));
                    }
                    if resolved_ipsec == "security-associations" {
                        for vpn in dev.security.ipsec_vpns.values_mut() {
                            vpn.established = false;
                            vpn.sa_cleared = true;
                        }
                        recompute_control_plane(topo);
                        return CliOutput::ok("Cleared IPsec security associations.");
                    }
                    CliOutput::err(format!(
                        "error: 'clear security ipsec {resolved_ipsec}' is not implemented in simulation"
                    ))
                }
                "screen" => {
                    if tokens.len() > 4 {
                        return CliOutput::err(syntax_caret(tokens, 4, "unexpected argument"));
                    }
                    let sub3 = tokens.get(3).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
                    if sub3.is_empty() || matches_prefix(&sub3, "statistics") {
                        dev.security.screen_stats.clear();
                        dev.security.screen_icmp_hits.clear();
                        dev.security.screen_udp_hits.clear();
                        dev.security.screen_syn_hits.clear();
                        CliOutput::ok("Cleared screen statistics.")
                    } else {
                        CliOutput::err(syntax_caret(tokens, 3, "unknown clear security screen target"))
                    }
                }
                "alarms" => {
                    if tokens.len() > 3 {
                        return CliOutput::err(syntax_caret(tokens, 3, "unexpected argument"));
                    }
                    dev.security.alarms.clear();
                    CliOutput::ok("Security alarms cleared.")
                }
                "log" => {
                    if tokens.len() > 3 {
                        return CliOutput::err(syntax_caret(tokens, 3, "unexpected argument"));
                    }
                    dev.security.security_logs.clear();
                    CliOutput::ok("Security logs cleared.")
                }
                _ => unreachable!(),
            }
        }
        "ethernet-switching" => {
            let sub2 = tokens.get(2).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
            let resolved_es = if sub2.is_empty() {
                "table"
            } else {
                match resolve_command_typed(&sub2, &["mac-learning-log", "statistics", "table"]) {
                    Ok(v) => v,
                    Err(CommandResolveError::Ambiguous(e)) => return CliOutput::err(e),
                    Err(CommandResolveError::Unknown) => {
                        return CliOutput::err(syntax_caret(
                            tokens,
                            2,
                            "unknown clear ethernet-switching target",
                        ));
                    }
                }
            };
            if resolved_es == "table" {
                let sub3 = tokens.get(3).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
                if sub3.is_empty() {
                    dev.mac_table.clear();
                    return CliOutput::ok("Ethernet switching table cleared.");
                }
                let resolved_tbl = match resolve_command_typed(&sub3, &["interface", "vlan"]) {
                    Ok(v) => v,
                    Err(CommandResolveError::Ambiguous(e)) => return CliOutput::err(e),
                    Err(CommandResolveError::Unknown) => {
                        return CliOutput::err(syntax_caret(
                            tokens,
                            3,
                            "unknown clear ethernet-switching table argument",
                        ));
                    }
                };
                if tokens.len() > 5 {
                    return CliOutput::err(syntax_caret(tokens, 5, "unexpected argument"));
                }
                if resolved_tbl == "vlan" {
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
                let Some(itok) = tokens.get(4) else {
                    return CliOutput::err("error: missing interface name");
                };
                let target_if = itok.split('.').next().unwrap_or(itok.as_str());
                let exists = dev.interfaces.contains_key(itok.as_str())
                    || (!itok.contains('.') && dev.interfaces.contains_key(target_if))
                    || dev.interfaces.contains_key(target_if);
                if !exists {
                    return CliOutput::err(format!("error: interface '{itok}' not found"));
                }
                dev.mac_table.retain(|_, e| e.interface != target_if);
                return CliOutput::ok(format!("Cleared MAC entries on interface {itok}."));
            }
            if tokens.len() > 3 {
                return CliOutput::err(syntax_caret(tokens, 3, "unexpected argument"));
            }
            if !is_legacy {
                return CliOutput::err(format!(
                    "error: 'clear ethernet-switching {resolved_es}' is only supported in Legacy Non-ELS mode"
                ));
            }
            if resolved_es == "mac-learning-log" {
                return CliOutput::err(
                    "error: 'clear ethernet-switching mac-learning-log' is not implemented in simulation",
                );
            }
            for iface in dev.interfaces.values_mut() {
                iface.rx_frames = 0;
                iface.tx_frames = 0;
            }
            CliOutput::ok("Ethernet switching statistics cleared.")
        }
        "interfaces" => {
            let Some(sub2) = tokens.get(2).map(|s| s.to_ascii_lowercase()) else {
                return CliOutput::err("error: incomplete 'clear interfaces' command");
            };
            let resolved_if = match resolve_command_typed(
                &sub2,
                &[
                    "interface-set",
                    "interval",
                    "mac-database",
                    "statistics",
                    "transport",
                ],
            ) {
                Ok(v) => v,
                Err(CommandResolveError::Ambiguous(e)) => return CliOutput::err(e),
                Err(CommandResolveError::Unknown) => {
                    return CliOutput::err(syntax_caret(tokens, 2, "unknown clear interfaces target"));
                }
            };
            if tokens.len() > 4 {
                return CliOutput::err(syntax_caret(tokens, 4, "unexpected argument"));
            }
            if resolved_if != "statistics" {
                return CliOutput::err(format!(
                    "error: 'clear interfaces {resolved_if}' is not implemented in simulation"
                ));
            }
            let target = tokens.get(3).map(|s| s.as_str()).unwrap_or("all");
            if target == "all" {
                for iface in dev.interfaces.values_mut() {
                    iface.rx_frames = 0;
                    iface.tx_frames = 0;
                }
                return CliOutput::ok("Cleared statistics for all interfaces.");
            }
            if let Some(iface) = dev.interfaces.get_mut(target) {
                iface.rx_frames = 0;
                iface.tx_frames = 0;
                return CliOutput::ok(format!("Cleared statistics for interface {target}."));
            }
            if let Some(base) = target.strip_suffix(".0") {
                if let Some(iface) = dev.interfaces.get_mut(base).filter(|i| !i.is_logical) {
                    iface.rx_frames = 0;
                    iface.tx_frames = 0;
                    return CliOutput::ok(format!("Cleared statistics for interface {target}."));
                }
            }
            CliOutput::err(format!("error: interface {target} not found"))
        }
        "lldp" => {
            let sub2 = tokens
                .get(2)
                .map(|s| s.to_ascii_lowercase())
                .unwrap_or_else(|| "neighbors".into());
            if tokens.len() > 3 {
                return CliOutput::err(syntax_caret(tokens, 3, "unexpected argument"));
            }
            let resolved_lldp = match resolve_command_typed(&sub2, &["neighbors", "statistics"]) {
                Ok(v) => v,
                Err(CommandResolveError::Ambiguous(e)) => return CliOutput::err(e),
                Err(CommandResolveError::Unknown) => {
                    return CliOutput::err(syntax_caret(tokens, 2, "unknown clear lldp target"));
                }
            };
            if resolved_lldp == "neighbors" {
                dev.lldp_neighbors.clear();
                return CliOutput::ok("LLDP neighbor information cleared.");
            }
            CliOutput::err("error: 'clear lldp statistics' is not implemented in simulation")
        }
        "system" => {
            let Some(sub2_raw) = tokens.get(2) else {
                return CliOutput::err("error: incomplete 'clear system' command");
            };
            let sub2 = sub2_raw.to_ascii_lowercase();
            match resolve_command_typed(&sub2, &["commit"]) {
                Ok("commit") => {
                    if tokens.len() > 3 {
                        return CliOutput::err(syntax_caret(tokens, 3, "unexpected argument"));
                    }
                    let Some(j) = &mut dev.junos else {
                        return CliOutput::err("error: device does not run Junos OS");
                    };
                    if let Some(sched) = j.take_pending_commit_at() {
                        CliOutput::ok(format!("Pending commit at '{sched}' cleared."))
                    } else {
                        CliOutput::ok("No pending commit requests.")
                    }
                }
                Ok(_) => unreachable!(),
                Err(CommandResolveError::Ambiguous(e)) => CliOutput::err(e),
                Err(CommandResolveError::Unknown) => {
                    CliOutput::err(syntax_caret(tokens, 2, "unknown clear system target"))
                }
            }
        }
        _ => unreachable!(),
    }
}

fn execute_restart(topo: &mut Topology, dev_id: DeviceId, tokens: &[String]) -> CliOutput {
    let Some(sub_raw) = tokens.get(1) else {
        return CliOutput::err("error: incomplete 'restart' command");
    };
    if tokens.len() > 2 {
        return CliOutput::err(syntax_caret(tokens, 2, "unexpected argument"));
    }
    const DAEMONS: &[&str] = &[
        "all",
        "chassis-control",
        "dhcp-service",
        "ethernet-switching",
        "interface-control",
        "ipsec-key-management",
        "lldpd",
        "management",
        "routing",
    ];
    let resolved = match resolve_command_typed(&sub_raw.to_ascii_lowercase(), DAEMONS) {
        Ok(d) => d,
        Err(CommandResolveError::Ambiguous(e)) => return CliOutput::err(e),
        Err(CommandResolveError::Unknown) => {
            return CliOutput::err(syntax_caret(tokens, 1, "unknown software process"));
        }
    };
    if !topo.devices.contains_key(&dev_id) {
        return CliOutput::err("error: device not found");
    }
    match resolved {
        "routing" => {
            if let Some(dev) = topo.devices.get_mut(&dev_id) {
                dev.dynamic_routes.clear();
                dev.dynamic_routes_v6.clear();
                dev.ospf_neighbors.clear();
                dev.bgp_peers.clear();
                dev.isis_adjacencies.clear();
                dev.rip_neighbors.clear();
            }
            recompute_control_plane(topo);
            CliOutput::ok("Routing protocols process started, pid 945")
        }
        "lldpd" => {
            if let Some(dev) = topo.devices.get_mut(&dev_id) {
                dev.lldp_neighbors.clear();
            }
            recompute_control_plane(topo);
            CliOutput::ok("Link Layer Discovery Protocol daemon started, pid 951")
        }
        "ipsec-key-management" => {
            if let Some(dev) = topo.devices.get_mut(&dev_id) {
                for gw in dev.security.ike_gateways.values_mut() {
                    gw.sa_cleared = false;
                }
                for vpn in dev.security.ipsec_vpns.values_mut() {
                    vpn.sa_cleared = false;
                }
            }
            recompute_control_plane(topo);
            CliOutput::ok("IPsec Key Management daemon started, pid 988")
        }
        "interface-control" => {
            if let Some(dev) = topo.devices.get_mut(&dev_id) {
                apply_junos_config(dev);
            }
            topo.recompute_link_states();
            CliOutput::ok("Interface control process started, pid 960")
        }
        "ethernet-switching" => {
            if let Some(dev) = topo.devices.get_mut(&dev_id) {
                dev.mac_table.clear();
            }
            recompute_control_plane(topo);
            CliOutput::ok("Ethernet switching process started, pid 965")
        }
        "dhcp-service" => {
            if let Some(dev) = topo.devices.get_mut(&dev_id) {
                dev.junos_dhcp_leases.clear();
            }
            CliOutput::ok("DHCP service process started, pid 970")
        }
        "chassis-control" => CliOutput::ok("Chassis control process started, pid 930"),
        "management" => CliOutput::ok("Management process started, pid 920"),
        "all" => {
            if let Some(dev) = topo.devices.get_mut(&dev_id) {
                dev.arp_table.clear();
                dev.arp_cache_by_if.clear();
                dev.ndp_table.clear();
                dev.ndp_cache_by_if.clear();
                dev.mac_table.clear();
                dev.lldp_neighbors.clear();
                dev.nat_sessions.clear();
                dev.nat_port_map.clear();
                apply_junos_config(dev);
            }
            topo.recompute_link_states();
            recompute_control_plane(topo);
            CliOutput::ok("All daemons restarted.")
        }
        _ => unreachable!(),
    }
}

fn execute_monitor(
    topo: &Topology,
    engine: &SimEngine,
    dev_id: DeviceId,
    session: &mut CliSession,
    tokens: &[String],
) -> CliOutput {
    let Some(dev) = topo.devices.get(&dev_id) else {
        return CliOutput::err("error: device not found");
    };
    let Some(sub_raw) = tokens.get(1) else {
        return CliOutput::err("error: incomplete 'monitor' command");
    };
    let resolved = match resolve_command_typed(
        &sub_raw.to_ascii_lowercase(),
        &["interface", "list", "start", "stop", "traffic"],
    ) {
        Ok(v) => v,
        Err(CommandResolveError::Ambiguous(e)) => return CliOutput::err(e),
        Err(CommandResolveError::Unknown) => {
            return CliOutput::err(syntax_caret(tokens, 1, "unknown monitor target"));
        }
    };
    match resolved {
        "interface" => {
            if tokens.len() > 3 {
                return CliOutput::err(syntax_caret(tokens, 3, "unexpected argument"));
            }
            let target = tokens.get(2).map(String::as_str);
            if let Some(ifn) = target.filter(|t| !t.eq_ignore_ascii_case("traffic")) {
                let base = ifn.split('.').next().unwrap_or(ifn);
                let Some(iface) = dev.interfaces.get(ifn).or_else(|| dev.interfaces.get(base)) else {
                    return CliOutput::err(format!("error: interface '{ifn}' not found"));
                };
                let link = if iface.is_up() { "Up" } else { "Down" };
                return CliOutput::ok(format!(
                    "{}\nInterface: {}, Enabled, Link is {link}\n  Input  bytes  : {:>12} (0 bps)\n  Output bytes  : {:>12} (0 bps)\n  Input  packets: {:>12} (0 pps)\n  Output packets: {:>12} (0 pps)",
                    dev.name,
                    iface.name,
                    iface.rx_frames * 64,
                    iface.tx_frames * 64,
                    iface.rx_frames,
                    iface.tx_frames
                ));
            }
            let mut out = format!(
                "{}\nInterface    Link  Input packets  Output packets  Input bytes  Output bytes\n",
                dev.name
            );
            for iface in dev.interfaces.values() {
                let link = if iface.is_up() { "Up" } else { "Down" };
                out.push_str(&format!(
                    "{:<12} {:<5} {:<14} {:<15} {:<12} {}\n",
                    iface.name,
                    link,
                    iface.rx_frames,
                    iface.tx_frames,
                    iface.rx_frames * 64,
                    iface.tx_frames * 64
                ));
            }
            CliOutput::ok(out)
        }
        "traffic" => {
            let mut filter_if: Option<String> = None;
            if let Some(arg) = tokens.get(2) {
                if matches_prefix(&arg.to_ascii_lowercase(), "interface") {
                    let Some(ifn) = tokens.get(3) else {
                        return CliOutput::err("error: missing interface name after 'interface'");
                    };
                    if tokens.len() > 4 {
                        return CliOutput::err(syntax_caret(tokens, 4, "unexpected argument"));
                    }
                    if !ifn.eq_ignore_ascii_case("all") {
                        let base = ifn.split('.').next().unwrap_or(ifn);
                        if !dev.interfaces.contains_key(ifn.as_str())
                            && !dev.interfaces.contains_key(base)
                        {
                            return CliOutput::err(format!("error: interface '{ifn}' not found"));
                        }
                        filter_if = Some(base.to_string());
                    }
                } else {
                    return CliOutput::err(syntax_caret(tokens, 2, "unknown monitor traffic argument"));
                }
            }
            let listen_lbl = filter_if.as_deref().unwrap_or("all");
            let mut out = format!("verbose output suppressed, use <detail> or <extensive> for full protocol decode\nAddress resolution is ON. Use <no-resolve> to avoid any reverse lookup delay.\nListening on {listen_lbl}, capture size 96 bytes\n");
            let mut matched = 0usize;
            for rec in engine.trace_log.iter().rev().take(20) {
                if rec.device_id != dev_id {
                    continue;
                }
                if let Some(fi) = &filter_if {
                    let match_in = rec.ingress_if == *fi;
                    let match_out = rec.outputs.iter().any(|(out_if, _)| out_if == fi);
                    if !match_in && !match_out {
                        continue;
                    }
                }
                let if_lbl = if !rec.ingress_if.is_empty() {
                    rec.ingress_if.as_str()
                } else if let Some((out_if, _)) = rec.outputs.first() {
                    out_if.as_str()
                } else {
                    listen_lbl
                };
                let summary = rec
                    .decisions
                    .first()
                    .map(String::as_str)
                    .or(rec.dropped_reason.as_deref())
                    .unwrap_or("Ethernet frame");
                out.push_str(&format!(
                    "00:00:00.000000  In/Out {if_lbl}: {} -> {} ({summary})\n",
                    rec.inbound_frame.src_mac, rec.inbound_frame.dst_mac
                ));
                matched += 1;
            }
            if matched == 0 {
                out.push_str("0 packets received by filter");
            } else {
                out.push_str(&format!("{matched} packets received by filter"));
            }
            CliOutput::ok(out)
        }
        "start" => {
            let Some(fname) = tokens.get(2) else {
                return CliOutput::err("error: missing log filename after 'monitor start'");
            };
            if tokens.len() > 3 {
                return CliOutput::err(syntax_caret(tokens, 3, "unexpected argument"));
            }
            if !session.monitored_logs.iter().any(|f| f == fname) {
                session.monitored_logs.push(fname.clone());
            }
            CliOutput::ok(format!("*** {fname} ***\nMonitoring log file '{fname}' started."))
        }
        "stop" => {
            if tokens.len() > 3 {
                return CliOutput::err(syntax_caret(tokens, 3, "unexpected argument"));
            }
            if let Some(fname) = tokens.get(2) {
                let before = session.monitored_logs.len();
                session.monitored_logs.retain(|f| f != fname);
                if session.monitored_logs.len() == before {
                    CliOutput::ok(format!("Log file '{fname}' is not being monitored."))
                } else {
                    CliOutput::ok(format!("Stopped monitoring '{fname}'."))
                }
            } else {
                session.monitored_logs.clear();
                CliOutput::ok("Stopped monitoring all log files.")
            }
        }
        "list" => {
            if tokens.len() > 2 {
                return CliOutput::err(syntax_caret(tokens, 2, "unexpected argument"));
            }
            if session.monitored_logs.is_empty() {
                CliOutput::ok("No monitored files.")
            } else {
                CliOutput::ok(format!(
                    "Active monitored files:\n  {}",
                    session.monitored_logs.join("\n  ")
                ))
            }
        }
        _ => unreachable!(),
    }
}

fn execute_file(topo: &mut Topology, dev_id: DeviceId, tokens: &[String]) -> CliOutput {
    let Some(dev) = topo.devices.get_mut(&dev_id) else {
        return CliOutput::err("error: device not found");
    };
    let Some(junos) = &mut dev.junos else {
        return CliOutput::err("error: device does not run Junos OS");
    };
    let sub = tokens.get(1).map(|s| s.to_ascii_lowercase()).unwrap_or_else(|| "list".into());
    if matches_prefix(&sub, "list") {
        if tokens.len() > 2 {
            return CliOutput::err(syntax_caret(tokens, 2, "unexpected argument"));
        }
        let visible: Vec<_> = junos
            .saved_files
            .iter()
            .filter(|(k, _)| !k.starts_with('\x00'))
            .collect();
        if visible.is_empty() {
            return CliOutput::ok("/var/home/lab:\n(no saved files)");
        }
        let mut out = String::from("/var/home/lab:\n");
        for (name, body) in visible {
            out.push_str(&format!("{:<24} {:>8} bytes\n", name, body.len()));
        }
        return CliOutput::ok(out);
    }
    if matches_prefix(&sub, "show") {
        let Some(fname) = tokens.get(2) else {
            return CliOutput::err("Usage: file show <filename>");
        };
        if tokens.len() > 3 {
            return CliOutput::err(syntax_caret(tokens, 3, "unexpected argument"));
        }
        return match junos.saved_files.get(fname) {
            Some(content) => CliOutput::ok(content.clone()),
            None => CliOutput::err(format!("error: file '{fname}' not found")),
        };
    }
    if matches_prefix(&sub, "delete") {
        let Some(fname) = tokens.get(2) else {
            return CliOutput::err("Usage: file delete <filename>");
        };
        if tokens.len() > 3 {
            return CliOutput::err(syntax_caret(tokens, 3, "unexpected argument"));
        }
        return if junos.saved_files.remove(fname).is_some() {
            CliOutput::ok(format!("deleted '{fname}'"))
        } else {
            CliOutput::err(format!("error: file '{fname}' not found"))
        };
    }
    CliOutput::err(syntax_caret(tokens, 1, "unknown file operation"))
}

fn execute_test(
    topo: &Topology,
    dev_id: DeviceId,
    session: &CliSession,
    tokens: &[String],
) -> CliOutput {
    let Some(dev) = topo.devices.get(&dev_id) else {
        return CliOutput::err("error: device not found");
    };
    let sub = tokens.get(1).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
    if matches_prefix(&sub, "policy") {
        let Some(pol_name) = tokens.get(2) else {
            return CliOutput::err("Usage: test policy <policy-name> <prefix>");
        };
        let Some(pfx_s) = tokens.get(3) else {
            return CliOutput::err("Usage: test policy <policy-name> <prefix>");
        };
        if tokens.len() > 4 {
            return CliOutput::err(syntax_caret(tokens, 4, "unexpected argument"));
        }
        let cidr = pfx_s
            .parse::<Ipv4Cidr>()
            .ok()
            .or_else(|| {
                pfx_s
                    .parse::<std::net::Ipv4Addr>()
                    .ok()
                    .map(|ip| Ipv4Cidr { addr: ip, prefix_len: 32 })
            });
        let Some(cidr) = cidr else {
            return CliOutput::err(syntax_caret(tokens, 3, "invalid IPv4 prefix"));
        };
        if !dev.policy_options.statements.contains_key(pol_name) {
            return CliOutput::err(format!("error: policy '{pol_name}' not found"));
        }
        let source_proto = if dev
            .primary_l3_ips()
            .iter()
            .any(|(_, c)| c.network_cidr() == cidr)
        {
            Some(RoutingProtocol::Direct)
        } else if dev.static_routes.iter().any(|sr| sr.prefix == cidr) {
            Some(RoutingProtocol::Static)
        } else {
            dev.dynamic_routes
                .iter()
                .filter(|r| r.vrf.is_none() && r.prefix == cidr)
                .min_by_key(|r| r.preference)
                .map(|r| r.protocol)
        };
        let res = evaluate_export_policy(&dev.policy_options, pol_name, cidr, source_proto);
        let verdict = if res.accepted { "Accepted" } else { "Rejected" };
        let mut details = vec![format!(
            "Policy {pol_name}, prefix {cidr}: {verdict}"
        )];
        if let Some(lp) = res.local_pref {
            details.push(format!("  Local Preference: {lp}"));
        }
        if let Some(m) = res.metric {
            details.push(format!("  Metric: {m}"));
        }
        if res.next_hop_self {
            details.push("  Next-hop: self".into());
        }
        return CliOutput::ok(details.join("\n"));
    }
    if matches_prefix(&sub, "configuration") {
        if tokens.len() > 2 {
            return CliOutput::err(syntax_caret(tokens, 2, "unexpected argument"));
        }
        let Some(j) = &dev.junos else {
            return CliOutput::err("error: device does not run Junos OS");
        };
        let cand = effective_candidate(j, session);
        return match JunosConfigState::validate_node_for_kind(cand, dev.os_mode, dev.kind) {
            Ok(()) => CliOutput::ok("configuration check succeeds"),
            Err(e) => CliOutput::err(e),
        };
    }
    CliOutput::err(syntax_caret(tokens, 1, "unknown test command"))
}

fn execute_request(
    topo: &mut Topology,
    dev_id: DeviceId,
    session: &mut CliSession,
    tokens: &[String],
) -> CliOutput {
    let Some(sub1_raw) = tokens.get(1) else {
        return CliOutput::err("error: incomplete 'request' command");
    };
    let sub1 = sub1_raw.to_ascii_lowercase();
    let resolved_top = match resolve_command_typed(&sub1, &["security", "system"]) {
        Ok(v) => v,
        Err(CommandResolveError::Ambiguous(e)) => return CliOutput::err(e),
        Err(CommandResolveError::Unknown) => {
            return CliOutput::err(syntax_caret(tokens, 1, "unknown request command"));
        }
    };
    if resolved_top == "system" {
        let Some(sub2_raw) = tokens.get(2) else {
            return CliOutput::err("error: incomplete 'request system' command");
        };
        let sub2 = sub2_raw.to_ascii_lowercase();
        let resolved_sys = match resolve_command_typed(
            &sub2,
            &["configuration", "halt", "reboot", "snapshot", "zeroize"],
        ) {
            Ok(v) => v,
            Err(CommandResolveError::Ambiguous(e)) => return CliOutput::err(e),
            Err(CommandResolveError::Unknown) => {
                return CliOutput::err(syntax_caret(tokens, 2, "unknown request system command"));
            }
        };
        if resolved_sys == "configuration" {
            if !tokens
                .get(3)
                .is_some_and(|s| matches_prefix(&s.to_ascii_lowercase(), "rescue"))
            {
                return CliOutput::err(syntax_caret(tokens, 3, "expected 'rescue'"));
            }
            let Some(op_tok) = tokens.get(4) else {
                return CliOutput::err(syntax_caret(tokens, 4, "expected save or delete"));
            };
            let resolved_op =
                match resolve_command_typed(&op_tok.to_ascii_lowercase(), &["delete", "save"]) {
                    Ok(v) => v,
                    Err(CommandResolveError::Ambiguous(e)) => return CliOutput::err(e),
                    Err(CommandResolveError::Unknown) => {
                        return CliOutput::err(syntax_caret(tokens, 4, "expected save or delete"));
                    }
                };
            if tokens.len() > 5 {
                return CliOutput::err(syntax_caret(tokens, 5, "unexpected argument"));
            }
            if let Some(dev) = topo.devices.get_mut(&dev_id) {
                if let Some(j) = &mut dev.junos {
                    if resolved_op == "save" {
                        j.rescue = Some(j.active.clone());
                        return CliOutput::ok("Rescue configuration saved.");
                    }
                    j.rescue = None;
                    return CliOutput::ok("Rescue configuration deleted.");
                }
            }
            return CliOutput::err("error: device does not run Junos OS");
        }
        if tokens.len() > 3 {
            return CliOutput::err(syntax_caret(tokens, 3, "unexpected argument"));
        }
        if resolved_sys == "snapshot" {
            if let Some(dev) = topo.devices.get_mut(&dev_id) {
                if let Some(j) = &mut dev.junos {
                    let snap = j.active.render_hierarchical(&[]);
                    j.saved_files.insert("snapshot".to_string(), snap);
                    return CliOutput::ok(
                        "Snapshot of active configuration and system state completed.",
                    );
                }
            }
            return CliOutput::err("error: device does not run Junos OS");
        }
        if resolved_sys == "halt" {
            if let Some(dev) = topo.devices.get_mut(&dev_id) {
                dev.arp_table.clear();
                dev.arp_cache_by_if.clear();
                dev.ndp_table.clear();
                dev.ndp_cache_by_if.clear();
                dev.mac_table.clear();
                dev.nat_sessions.clear();
                dev.nat_port_map.clear();
                dev.security.flow_sessions.clear();
                if let Some(j) = &mut dev.junos {
                    j.exclusive_lock = None;
                    j.active_editors.clear();
                }
            }
            session.mode = CliMode::Operational;
            session.config_mode = ConfigEditMode::Shared;
            session.private_candidate = None;
            session.clear_pager();
            reset_loading_state(session);
            return CliOutput::ok("Halting system...\nSystem halted cleanly.");
        }
        if resolved_sys == "zeroize" {
            if let Some(dev) = topo.devices.get_mut(&dev_id) {
                let dname = dev.name.clone();
                let dkind = dev.kind;
                let dos = dev.os_mode;
                dev.arp_table.clear();
                dev.arp_cache_by_if.clear();
                dev.ndp_table.clear();
                dev.ndp_cache_by_if.clear();
                dev.mac_table.clear();
                dev.nat_sessions.clear();
                dev.nat_port_map.clear();
                dev.firewall_counters.clear();
                dev.junos_dhcp_leases.clear();
                dev.security.flow_sessions.clear();
                dev.security.clear_dnat_reverse();
                dev.security.security_logs.clear();
                dev.junos = Some(JunosConfigState::new_default(&dname, dkind, dos));
                apply_junos_config(dev);
            }
            session.mode = CliMode::Operational;
            session.config_mode = ConfigEditMode::Shared;
            session.private_candidate = None;
            session.clear_pager();
            reset_loading_state(session);
            topo.recompute_link_states();
            recompute_control_plane(topo);
            return CliOutput::ok(
                "Zeroizing system...\nSystem zeroized to factory defaults.",
            );
        }
        if let Some(dev) = topo.devices.get_mut(&dev_id) {
            dev.arp_table.clear();
            dev.arp_cache_by_if.clear();
            dev.ndp_table.clear();
            dev.ndp_cache_by_if.clear();
            dev.mac_table.clear();
            dev.nat_sessions.clear();
            dev.nat_port_map.clear();
            dev.firewall_counters.clear();
            dev.junos_dhcp_leases.clear();
            dev.security.flow_sessions.clear();
            dev.security.clear_dnat_reverse();
            dev.security.security_logs.clear();
            if let Some(j) = &mut dev.junos {
                j.exclusive_lock = None;
                j.active_editors.clear();
            }
            apply_junos_config(dev);
        }
        session.mode = CliMode::Operational;
        session.config_mode = ConfigEditMode::Shared;
        session.private_candidate = None;
        session.clear_pager();
        reset_loading_state(session);
        topo.recompute_link_states();
        return CliOutput::ok(
            "Rebooting system...\nSystem rebooted cleanly from active configuration.",
        );
    }
    if !topo
        .devices
        .get(&dev_id)
        .is_some_and(|d| d.kind == DeviceKind::Srx)
    {
        return CliOutput::err(
            "error: 'request security' is not supported on this device platform",
        );
    }
    let Some(sub2) = tokens.get(2).map(|s| s.to_ascii_lowercase()) else {
        return CliOutput::err(syntax_caret(tokens, 2, "incomplete request security command"));
    };
    const REQ_SEC_SUBS: &[&str] = &[
        "idp",
        "ike",
        "internal-security-association",
        "pki",
        "ssh",
        "user-identification",
        "utm",
    ];
    let resolved_sec = match resolve_command_typed(&sub2, REQ_SEC_SUBS) {
        Ok(v) => v,
        Err(CommandResolveError::Ambiguous(e)) => return CliOutput::err(e),
        Err(CommandResolveError::Unknown) => {
            return CliOutput::err(syntax_caret(tokens, 2, "unknown request security target"));
        }
    };
    match resolved_sec {
        "ike" => {
            let Some(sub3) = tokens.get(3).map(|s| s.to_ascii_lowercase()) else {
                return CliOutput::err("error: incomplete 'request security ike' command");
            };
            let resolved_ike = match resolve_command_typed(
                &sub3,
                &["debug-disable", "debug-enable", "re-initiate"],
            ) {
                Ok(v) => v,
                Err(CommandResolveError::Ambiguous(e)) => return CliOutput::err(e),
                Err(CommandResolveError::Unknown) => {
                    return CliOutput::err(syntax_caret(
                        tokens,
                        3,
                        "unknown request security ike operation",
                    ));
                }
            };
            if tokens.len() > 4 {
                return CliOutput::err(syntax_caret(tokens, 4, "unexpected argument"));
            }
            if resolved_ike == "re-initiate" {
                if let Some(dev) = topo.devices.get_mut(&dev_id) {
                    for gw in dev.security.ike_gateways.values_mut() {
                        gw.sa_cleared = false;
                    }
                    for vpn in dev.security.ipsec_vpns.values_mut() {
                        vpn.sa_cleared = false;
                    }
                }
                recompute_control_plane(topo);
                return CliOutput::ok("IKE/IPsec security associations re-initiated.");
            }
            CliOutput::err(format!(
                "error: 'request security ike {resolved_ike}' is not implemented in simulation"
            ))
        }
        "internal-security-association" => {
            if tokens.len() > 3 {
                return CliOutput::err(syntax_caret(tokens, 3, "unexpected argument"));
            }
            if let Some(dev) = topo.devices.get_mut(&dev_id) {
                for gw in dev.security.ike_gateways.values_mut() {
                    gw.sa_cleared = false;
                }
                for vpn in dev.security.ipsec_vpns.values_mut() {
                    vpn.sa_cleared = false;
                }
            }
            recompute_control_plane(topo);
            CliOutput::ok("Internal security associations re-established.")
        }
        "pki" => {
            let Some(sub3) = tokens.get(3).map(|s| s.to_ascii_lowercase()) else {
                return CliOutput::err("error: incomplete 'request security pki' command");
            };
            let resolved_pki = match resolve_command_typed(
                &sub3,
                &[
                    "ca-certificate",
                    "crl",
                    "generate-certificate-request",
                    "generate-key-pair",
                    "key-pair",
                    "local-certificate",
                    "verify-integrity-status",
                ],
            ) {
                Ok(v) => v,
                Err(CommandResolveError::Ambiguous(e)) => return CliOutput::err(e),
                Err(CommandResolveError::Unknown) => {
                    return CliOutput::err(syntax_caret(
                        tokens,
                        3,
                        "unknown request security pki operation",
                    ));
                }
            };
            if tokens.len() > 4 {
                return CliOutput::err(syntax_caret(tokens, 4, "unexpected argument"));
            }
            CliOutput::err(format!(
                "error: 'request security pki {resolved_pki}' is not implemented in simulation"
            ))
        }
        other => {
            if tokens.len() > 3 {
                return CliOutput::err(syntax_caret(tokens, 3, "unexpected argument"));
            }
            CliOutput::err(format!(
                "error: 'request security {other}' is not implemented in simulation"
            ))
        }
    }
}

fn allows_config_pipe_completion(session: &CliSession, before_pipe: &str) -> bool {
    let tokens = split_shell_tokens(before_pipe.trim());
    let Some(first) = tokens.first() else {
        return false;
    };
    let first_low = first.to_ascii_lowercase();
    let op_tokens = match session.mode {
        CliMode::Configuration { .. } => {
            if matches_prefix(&first_low, "show") && first_low.len() >= 2 {
                return true;
            }
            if matches_prefix(&first_low, "run") && first_low.len() >= 2 {
                tokens.get(1..).unwrap_or(&[])
            } else {
                return false;
            }
        }
        CliMode::Operational => tokens.as_slice(),
    };
    let Some(op_cmd) = op_tokens.first() else {
        return false;
    };
    if !(matches_prefix(&op_cmd.to_ascii_lowercase(), "show") && op_cmd.len() >= 2) {
        return false;
    }
    let Some(sub) = op_tokens.get(1) else {
        return false;
    };
    let sub_low = sub.to_ascii_lowercase();
    if matches_prefix(&sub_low, "configuration") && sub_low.len() >= 2 {
        return true;
    }
    matches_prefix(&sub_low, "system")
        && sub_low.len() >= 2
        && op_tokens.get(2).is_some_and(|s| {
            let low = s.to_ascii_lowercase();
            (matches_prefix(&low, "configuration") || matches_prefix(&low, "rollback"))
                && !low.is_empty()
        })
}

#[allow(clippy::too_many_arguments)]
fn execute_configuration(
    topo: &mut Topology,
    engine: &mut SimEngine,
    dev_id: DeviceId,
    session: &mut CliSession,
    tokens: &[String],
    cmd_part: &str,
    resolved_cmd: &str,
    pipe_stages: Option<&[PipeStage]>,
) -> CliOutput {
    if resolved_cmd != "show" && resolved_cmd != "top" && has_config_only_pipe_stage(pipe_stages) {
        return CliOutput::err(
            "error: '| display ...' and '| compare' are only valid with 'show'",
        );
    }
    let mut edit_path = match &session.mode {
        CliMode::Configuration { edit_path } => edit_path.clone(),
        CliMode::Operational => Vec::new(),
    };

    match resolved_cmd {
        "exit" | "quit" => {
            let force_exit_cfg = if tokens.len() == 2 {
                if matches_prefix(&tokens[1].to_ascii_lowercase(), "configuration-mode") {
                    true
                } else {
                    return CliOutput::err(syntax_caret(tokens, 1, "unexpected argument"));
                }
            } else if tokens.len() > 2 {
                return CliOutput::err(syntax_caret(tokens, 1, "unexpected argument"));
            } else {
                false
            };
            if edit_path.is_empty() || force_exit_cfg {
                let is_ephemeral = matches!(
                    session.config_mode,
                    ConfigEditMode::Exclusive | ConfigEditMode::Private
                );
                let had_shared_changes = topo
                    .devices
                    .get(&dev_id)
                    .and_then(|d| d.junos.as_ref())
                    .is_some_and(|j| j.has_uncommitted_changes());
                let discarded = topo
                    .devices
                    .get_mut(&dev_id)
                    .and_then(|d| d.junos.as_mut())
                    .is_some_and(|j| release_session_config_state(j, session));
                session.mode = CliMode::Operational;
                if is_ephemeral && discarded {
                    return CliOutput::ok(
                        "warning: uncommitted changes discarded\nExiting configuration mode",
                    );
                }
                if !is_ephemeral && had_shared_changes {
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
            if tokens.len() == 1 {
                session.mode = CliMode::Configuration {
                    edit_path: Vec::new(),
                };
                return CliOutput::ok("[edit]");
            }
            let prev_mode = session.mode.clone();
            session.mode = CliMode::Configuration {
                edit_path: Vec::new(),
            };
            let sub_cmd = tokens[1].to_ascii_lowercase();
            const CONFIG_TOP_CMDS: &[&str] = &[
                "activate", "annotate", "commit", "copy", "deactivate", "delete", "edit", "exit",
                "help", "insert", "load", "protect", "quit", "rename", "replace", "rollback",
                "run", "set", "save", "show", "status", "top", "unprotect", "up", "wildcard",
            ];
            let sub_part = cmd_part
                .trim_start()
                .split_once(char::is_whitespace)
                .map(|(_, rest)| rest.trim())
                .unwrap_or("");
            let (out, keep_new_mode) = match resolve_command_typed(&sub_cmd, CONFIG_TOP_CMDS) {
                Ok("run") => {
                    let res = if tokens.len() > 2 {
                        execute_operational(
                            topo,
                            engine,
                            dev_id,
                            session,
                            &tokens[2..],
                            pipe_stages,
                            true,
                        )
                    } else {
                        CliOutput::err("error: incomplete 'run' command")
                    };
                    (res, false)
                }
                Ok(sub_resolved) => {
                    let res = execute_configuration(
                        topo,
                        engine,
                        dev_id,
                        session,
                        &tokens[1..],
                        sub_part,
                        sub_resolved,
                        pipe_stages,
                    );
                    let keep = matches!(sub_resolved, "edit" | "exit" | "quit" | "top");
                    (res, keep)
                }
                Err(CommandResolveError::Ambiguous(e)) => (CliOutput::err(e), false),
                Err(CommandResolveError::Unknown) => (
                    CliOutput::err(syntax_caret(tokens, 1, "unknown configuration command")),
                    false,
                ),
            };
            // Per Junos OS TechLibrary: `top <cmd>` (e.g. `top set ...`, `top show ...`,
            // `top delete ...`, `top commit ...`) preserves the caller's previous hierarchy!
            // Only bare `top`, `top edit ...`, `top exit`/`quit`, or a command that exited
            // configuration mode (e.g. `top commit and-quit`, `top run request system reboot`)
            // changes `edit_path`/mode.
            let exited_config = !out.is_error && matches!(session.mode, CliMode::Operational);
            if (!keep_new_mode && !exited_config) || out.is_error {
                session.mode = prev_mode;
            }
            return out;
        }
        "up" => {
            if tokens.len() > 2 {
                return CliOutput::err(syntax_caret(tokens, 2, "unexpected argument"));
            }
            let levels = if let Some(lvl_s) = tokens.get(1) {
                match lvl_s.parse::<usize>() {
                    Ok(n) if n >= 1 => n,
                    _ => return CliOutput::err(syntax_caret(tokens, 1, "expected positive integer level count")),
                }
            } else {
                1
            };
            edit_path.truncate(edit_path.len().saturating_sub(levels));
            session.mode = CliMode::Configuration {
                edit_path: edit_path.clone(),
            };
            return CliOutput::ok(session.edit_banner().unwrap_or_default());
        }
        "edit" => {
            if tokens.len() < 2 {
                return CliOutput::err("error: missing hierarchy path for 'edit'");
            }
            let Some(dev) = topo.devices.get(&dev_id) else {
                return CliOutput::err("error: device not found");
            };
            let resolved_path = match validate_edit_path(dev, &edit_path, &tokens[1..]) {
                Ok(p) => p,
                Err(e) => return CliOutput::err(e),
            };
            session.mode = CliMode::Configuration {
                edit_path: resolved_path,
            };
            return CliOutput::ok(session.edit_banner().unwrap_or_default());
        }
        "status" => {
            if tokens.len() > 1 {
                return CliOutput::err(syntax_caret(tokens, 1, "unexpected argument"));
            }
            let banner = session.edit_banner().unwrap_or_else(|| "[edit]".into());
            let lines = topo
                .devices
                .get(&dev_id)
                .and_then(|d| d.junos.as_ref())
                .map(|j| {
                    if j.active_editors.is_empty() {
                        vec![format!(
                            "  {} terminal u0 (pid 1340) [{}]\n      {{master:0}}{}",
                            session.user,
                            session.config_mode.label(),
                            banner
                        )]
                    } else {
                        j.active_editors
                            .iter()
                            .map(|(sid, u, mode_lbl)| {
                                let b = if *sid == session.session_id {
                                    banner.as_str()
                                } else {
                                    "[edit]"
                                };
                                format!(
                                    "  {} terminal u{} (pid {}) [{}]\n      {{master:0}}{}",
                                    u,
                                    sid % 100,
                                    1340 + (*sid % 1000),
                                    mode_lbl,
                                    b
                                )
                            })
                            .collect()
                    }
                })
                .unwrap_or_default();
            return CliOutput::ok(format!(
                "Users currently editing the configuration:\n{}",
                lines.join("\n")
            ));
        }
        "help" => {
            const CFG_HELP_LINES: &[&str] = &[
                "Configuration mode commands:",
                "  edit <hierarchy>          Navigate into hierarchy",
                "  up [n] / top [cmd] / exit [configuration-mode] / quit",
                "                            Move up, run from top, or exit configuration mode",
                "  set <path>                Add or modify configuration statement",
                "  delete <path>             Remove configuration statement",
                "  wildcard delete <pat>     Delete statements matching wildcard pattern",
                "  wildcard range <set|delete> <expr>",
                "                            Expand numeric/list ranges in set or delete",
                "  copy <src> to <dst>       Copy a configuration statement",
                "  rename <old> to <new>     Rename a configuration statement",
                "  insert <path> before|after <target>",
                "                            Reorder list statement relative to target",
                "  replace pattern <old> with <new>",
                "                            Replace pattern under current hierarchy",
                "  protect / unprotect <path> Protect or unprotect configuration statement",
                "  annotate [path] \"<msg>\"   Add or clear comment on a statement",
                "  deactivate / activate     Disable or re-enable statement",
                "  load <set|merge|override|replace|patch|update> [relative] <terminal|filename>",
                "  load factory-default      Reset candidate to factory defaults",
                "  save <terminal|filename>  Save candidate configuration",
                "  status                    Show users editing configuration",
                "  show [| display <set [relative]|xml|json|detail|omit|inheritance> | compare [rollback <n>]]",
                "  commit [check | confirmed [min] | and-quit | comment \"...\" | synchronize | at <time> | full]",
                "  rollback [0..49 | rescue] Restore candidate configuration",
                "  run <op-cmd>              Run operational command",
            ];
            if tokens.len() == 1 {
                return CliOutput::ok(CFG_HELP_LINES.join("\n"));
            }
            let sub = tokens[1].to_ascii_lowercase();
            let resolved_help = match resolve_command_typed(
                &sub,
                &["apropos", "reference", "syslog", "tip", "topic"],
            ) {
                Ok(v) => v,
                Err(CommandResolveError::Ambiguous(e)) => return CliOutput::err(e),
                Err(CommandResolveError::Unknown) => {
                    return CliOutput::err(syntax_caret(tokens, 1, "unknown 'help' argument"));
                }
            };
            return match resolved_help {
                "tip" => {
                    if tokens.len() > 2 {
                        return CliOutput::err(syntax_caret(tokens, 2, "unexpected argument"));
                    }
                    CliOutput::ok(
                        "Tip: Use 'show | compare' before 'commit', or 'commit confirmed <min>' for safe remote changes.",
                    )
                }
                "apropos" => {
                    let Some(kw) = tokens.get(2) else {
                        return CliOutput::err("error: missing search keyword after 'help apropos'");
                    };
                    if tokens.len() > 3 {
                        return CliOutput::err(syntax_caret(tokens, 3, "unexpected argument"));
                    }
                    let Some(dev) = topo.devices.get(&dev_id) else {
                        return CliOutput::err("error: device not found");
                    };
                    let hits = apropos_search(dev, kw);
                    if hits.is_empty() {
                        CliOutput::ok(format!("No help entries matching '{kw}'."))
                    } else {
                        let lines: Vec<String> = hits
                            .into_iter()
                            .map(|(cmd, desc)| format!("  {cmd:<40} {desc}"))
                            .collect();
                        CliOutput::ok(lines.join("\n"))
                    }
                }
                "reference" | "syslog" | "topic" => {
                    if tokens.len() > 3 {
                        return CliOutput::err(syntax_caret(tokens, 3, "unexpected argument"));
                    }
                    if let Some(topic) = tokens.get(2) {
                        CliOutput::ok(format!(
                            "Configuration help {resolved_help} for '{topic}': use '?' for syntax options or 'help apropos {topic}'."
                        ))
                    } else {
                        CliOutput::ok(format!(
                            "Usage: help {resolved_help} <topic>\nUse 'help apropos <keyword>' to search configuration commands."
                        ))
                    }
                }
                _ => unreachable!(),
            };
        }
        _ => {}
    }

    let Some(dev_snap) = topo.devices.get(&dev_id).cloned() else {
        return CliOutput::err("error: device not found");
    };
    let Some(dev) = topo.devices.get_mut(&dev_id) else {
        return CliOutput::err("error: device not found");
    };
    let dev_name = dev.name.clone();
    if resolved_cmd == "set" && tokens.len() >= 2 && !edit_path.is_empty() {
        if let Err(e) = validate_edit_path(dev, &[], &edit_path) {
            if e.contains("is a leaf statement") {
                let leaf = edit_path.last().map(String::as_str).unwrap_or("");
                return CliOutput::err(format!(
                    "error: cannot run 'set' under leaf statement '{leaf}'"
                ));
            }
        }
    }
    let dev_kind = dev.kind;
    let os_mode = dev.os_mode;
    let is_switch = dev.kind.supports_ethernet_switching();
    let Some(junos) = &mut dev.junos else {
        return CliOutput::err("error: device does not run Junos OS");
    };

    match resolved_cmd {
        "set" => {
            if tokens.len() < 2 {
                return CliOutput::err("error: incomplete 'set' statement");
            }
            if let Err(e) = validate_set_syntax(&tokens[1..]) {
                return CliOutput::err(e);
            }
            let cand = effective_candidate_mut(junos, session);
            let full = match resolve_config_path(
                &dev_snap,
                cand,
                &edit_path,
                &tokens[1..],
                ConfigPathMode::Set,
            ) {
                Ok(p) => p,
                Err(e) => return CliOutput::err(e),
            };
            if cand.would_clobber_protected(&full) {
                return CliOutput::err("error: statement is protected");
            }
            cand.set(&full);
            CliOutput::ok("")
        }
        "delete" => {
            if tokens.len() < 2 && edit_path.is_empty() {
                return CliOutput::err("error: incomplete 'delete' statement");
            }
            let cand = effective_candidate_mut(junos, session);
            let full = if tokens.len() >= 2 {
                match resolve_config_path(
                    &dev_snap,
                    cand,
                    &edit_path,
                    &tokens[1..],
                    ConfigPathMode::Existing,
                ) {
                    Ok(p) => p,
                    Err(e) => return CliOutput::err(e),
                }
            } else {
                edit_path.clone()
            };
            if full.is_empty() {
                return CliOutput::err("error: incomplete 'delete' statement");
            }
            if cand.is_path_or_descendant_protected(&full) {
                return CliOutput::err("error: statement is protected");
            }
            if cand.delete(&full) {
                CliOutput::ok("")
            } else {
                CliOutput::ok("warning: statement not found")
            }
        }
        "wildcard" => {
            let Some(sub_raw) = tokens.get(1) else {
                return CliOutput::err(
                    "Usage: wildcard <delete <pattern> | range <set|delete> <range-expr>>",
                );
            };
            let resolved_wc = match resolve_command_typed(
                &sub_raw.to_ascii_lowercase(),
                &["delete", "range"],
            ) {
                Ok(v) => v,
                Err(CommandResolveError::Ambiguous(e)) => return CliOutput::err(e),
                Err(CommandResolveError::Unknown) => {
                    return CliOutput::err(
                        "Usage: wildcard <delete <pattern> | range <set|delete> <range-expr>>",
                    );
                }
            };
            if resolved_wc == "delete" {
                if tokens.len() < 3 {
                    return CliOutput::err("Usage: wildcard delete <hierarchy-with-*>");
                }
                let cand = effective_candidate_mut(junos, session);
                let full = match resolve_wildcard_delete_path(&dev_snap, cand, &edit_path, &tokens[2..])
                {
                    Ok(p) => p,
                    Err(e) => return CliOutput::err(e),
                };
                if cand.is_path_protected(&full) || has_protected_wildcard_match(cand, &full) {
                    return CliOutput::err("error: cannot delete protected statement");
                }
                let removed = delete_wildcard_paths(cand, &full);
                if removed > 0 {
                    CliOutput::ok(format!("matched and deleted {removed} statement(s)"))
                } else {
                    CliOutput::ok("warning: no matching statements found")
                }
            } else {
                // `wildcard range set|delete <tokens-with-[lo-hi]>`
                let raw_words = match split_whitespace_preserving_quotes(cmd_part) {
                    Ok(w) => w,
                    Err(e) => return CliOutput::err(e),
                };
                if raw_words.len() < 4 {
                    return CliOutput::err("Usage: wildcard range <set|delete> <path-with-[a-b]>");
                }
                let op_resolved = match resolve_command_typed(
                    &raw_words[2].to_ascii_lowercase(),
                    &["delete", "set"],
                ) {
                    Ok(v) => v,
                    Err(CommandResolveError::Ambiguous(e)) => return CliOutput::err(e),
                    Err(CommandResolveError::Unknown) => {
                        return CliOutput::err(
                            "Usage: wildcard range <set|delete> <path-with-[a-b]>",
                        );
                    }
                };
                let expanded_cmds = match expand_wildcard_range_words(&raw_words[3..]) {
                    Ok(v) => v,
                    Err(e) => return CliOutput::err(e),
                };
                let cand = effective_candidate_mut(junos, session);
                let mut staged = cand.clone();
                let mut count = 0usize;
                for cmd_words in &expanded_cmds {
                    let path_mode = if op_resolved == "set" {
                        ConfigPathMode::Set
                    } else {
                        ConfigPathMode::Existing
                    };
                    if op_resolved == "set" {
                        if let Err(e) = validate_set_syntax(cmd_words) {
                            return CliOutput::err(e);
                        }
                    }
                    let full = match resolve_config_path(
                        &dev_snap,
                        &staged,
                        &edit_path,
                        cmd_words,
                        path_mode,
                    ) {
                        Ok(p) => p,
                        Err(e) => return CliOutput::err(e),
                    };
                    if op_resolved == "set" {
                        if staged.would_clobber_protected(&full) {
                            return CliOutput::err("error: statement is protected");
                        }
                        staged.set(&full);
                        count += 1;
                    } else {
                        if staged.is_path_or_descendant_protected(&full) {
                            return CliOutput::err("error: statement is protected");
                        }
                        if staged.delete(&full) {
                            count += 1;
                        }
                    }
                }
                *cand = staged;
                if op_resolved == "set" {
                    CliOutput::ok(format!("applied {count} statement(s)"))
                } else if count > 0 {
                    CliOutput::ok(format!("deleted {count} statement(s)"))
                } else {
                    CliOutput::ok("warning: no matching statements found")
                }
            }
        }
        "copy" | "rename" => {
            let Some(to_pos) = tokens.iter().position(|t| t.eq_ignore_ascii_case("to")) else {
                return CliOutput::err(format!("Usage: {resolved_cmd} <source> to <destination>"));
            };
            if to_pos <= 1 || to_pos + 1 >= tokens.len() {
                return CliOutput::err(format!("Usage: {resolved_cmd} <source> to <destination>"));
            }
            let cand = effective_candidate_mut(junos, session);
            let src = match resolve_config_path(
                &dev_snap,
                cand,
                &edit_path,
                &tokens[1..to_pos],
                ConfigPathMode::Existing,
            ) {
                Ok(p) => p,
                Err(e) => return CliOutput::err(e),
            };
            if resolved_cmd == "rename" && cand.is_path_or_descendant_protected(&src) {
                return CliOutput::err("error: statement is protected");
            }
            let raw_rhs = &tokens[to_pos + 1..];
            let target_base: &[String] = if raw_rhs.len() < src.len() {
                &src[..src.len() - raw_rhs.len()]
            } else {
                &[]
            };
            let resolved_dst = match resolve_config_path(
                &dev_snap,
                cand,
                target_base,
                raw_rhs,
                ConfigPathMode::Set,
            ) {
                Ok(p) => p,
                Err(e) => return CliOutput::err(e),
            };
            let rhs = &resolved_dst[target_base.len()..];
            let res = if resolved_cmd == "copy" {
                cand.copy_path(&src, rhs)
            } else {
                cand.rename_path(&src, rhs)
            };
            match res {
                Ok(()) => CliOutput::ok(""),
                Err(e) => CliOutput::err(e),
            }
        }
        "insert" => {
            let Some(rel_pos) = tokens
                .iter()
                .position(|t| t.eq_ignore_ascii_case("before") || t.eq_ignore_ascii_case("after"))
            else {
                return CliOutput::err("Usage: insert <path> before|after <target>");
            };
            if rel_pos <= 1 || rel_pos + 1 >= tokens.len() {
                return CliOutput::err("Usage: insert <path> before|after <target>");
            }
            let cand = effective_candidate_mut(junos, session);
            let full = match resolve_config_path(
                &dev_snap,
                cand,
                &edit_path,
                &tokens[1..rel_pos],
                ConfigPathMode::Existing,
            ) {
                Ok(p) => p,
                Err(e) => return CliOutput::err(e),
            };
            let before = tokens[rel_pos].eq_ignore_ascii_case("before");
            let rhs = &tokens[rel_pos + 1..];
            let target = if rhs.len() == 1 {
                &rhs[0]
            } else {
                let prefix_len = rhs.len() - 1;
                if full.len() <= prefix_len {
                    return CliOutput::err(syntax_caret(tokens, rel_pos + 1, "invalid insert target"));
                }
                let parent_tail = &full[full.len() - 1 - prefix_len..full.len() - 1];
                if parent_tail != &rhs[..prefix_len] {
                    return CliOutput::err(syntax_caret(
                        tokens,
                        rel_pos + 1,
                        "insert target hierarchy does not match source statement",
                    ));
                }
                &rhs[rhs.len() - 1]
            };
            match cand.insert_relative(&full, before, target) {
                Ok(()) => CliOutput::ok(""),
                Err(e) => CliOutput::err(e),
            }
        }
        "replace" => {
            if tokens.len() < 5
                || !matches_prefix(&tokens[1].to_ascii_lowercase(), "pattern")
                || !tokens[3].eq_ignore_ascii_case("with")
            {
                return CliOutput::err("Usage: replace pattern <old> with <new>");
            }
            if tokens.len() > 5 {
                return CliOutput::err(syntax_caret(tokens, 5, "unexpected argument"));
            }
            let cand = effective_candidate_mut(junos, session);
            match cand.replace_pattern(&edit_path, &tokens[2], &tokens[4]) {
                Ok(0) => CliOutput::ok("warning: pattern not found"),
                Ok(n) => CliOutput::ok(format!("replaced {n} occurrence(s)")),
                Err(e) => CliOutput::err(e),
            }
        }
        "protect" | "unprotect" => {
            let cand = effective_candidate_mut(junos, session);
            let full = if tokens.len() >= 2 {
                match resolve_config_path(
                    &dev_snap,
                    cand,
                    &edit_path,
                    &tokens[1..],
                    ConfigPathMode::Existing,
                ) {
                    Ok(p) => p,
                    Err(e) => return CliOutput::err(e),
                }
            } else {
                edit_path.clone()
            };
            if full.is_empty() {
                return CliOutput::err(format!(
                    "error: missing statement path for '{resolved_cmd}'"
                ));
            }
            let prot = resolved_cmd == "protect";
            if cand.set_protected(&full, prot) {
                CliOutput::ok("")
            } else {
                CliOutput::ok("warning: statement not found")
            }
        }
        "deactivate" | "activate" => {
            let cand = effective_candidate_mut(junos, session);
            let full = if tokens.len() >= 2 {
                match resolve_config_path(
                    &dev_snap,
                    cand,
                    &edit_path,
                    &tokens[1..],
                    ConfigPathMode::Existing,
                ) {
                    Ok(p) => p,
                    Err(e) => return CliOutput::err(e),
                }
            } else {
                edit_path.clone()
            };
            if full.is_empty() {
                return CliOutput::err(format!(
                    "error: missing statement path for '{resolved_cmd}'"
                ));
            }
            if cand.is_path_or_descendant_protected(&full) {
                return CliOutput::err("error: statement is protected");
            }
            let active = resolved_cmd == "activate";
            if cand.set_active(&full, active) {
                CliOutput::ok("")
            } else {
                CliOutput::ok("warning: statement not found")
            }
        }
        "annotate" => {
            if tokens.len() < 2 || (tokens.len() == 2 && edit_path.is_empty()) {
                return CliOutput::err("Usage: annotate <path-token...> \"<comment>\"");
            }
            let cand = effective_candidate_mut(junos, session);
            let full = if tokens.len() > 2 {
                match resolve_config_path(
                    &dev_snap,
                    cand,
                    &edit_path,
                    &tokens[1..tokens.len() - 1],
                    ConfigPathMode::Existing,
                ) {
                    Ok(p) => p,
                    Err(e) => return CliOutput::err(e),
                }
            } else {
                edit_path.clone()
            };
            let text = tokens[tokens.len() - 1].clone();
            if cand.is_path_or_descendant_protected(&full) {
                return CliOutput::err("error: statement is protected");
            }
            if cand.annotate(&full, text) {
                CliOutput::ok("")
            } else {
                CliOutput::ok("warning: statement not found")
            }
        }
        "load" => {
            let Some(sub_raw) = tokens.get(1) else {
                return CliOutput::err(
                    "Usage: load <set|merge|override|replace|patch|update> [relative] <terminal|filename> | factory-default",
                );
            };
            let load_mode = match resolve_command_typed(
                &sub_raw.to_ascii_lowercase(),
                &[
                    "factory-default",
                    "merge",
                    "override",
                    "patch",
                    "replace",
                    "set",
                    "update",
                ],
            ) {
                Ok(m) => m,
                Err(CommandResolveError::Ambiguous(e)) => return CliOutput::err(e),
                Err(CommandResolveError::Unknown) => {
                    return CliOutput::err(
                        "Usage: load <set|merge|override|replace|patch|update> [relative] <terminal|filename> | factory-default",
                    );
                }
            };
            if load_mode == "factory-default" {
                if tokens.len() > 2 {
                    return CliOutput::err(syntax_caret(tokens, 2, "unexpected argument"));
                }
                let def = JunosConfigState::new_default(&dev_name, dev_kind, os_mode);
                let cand = effective_candidate_mut(junos, session);
                if has_any_protected(cand) {
                    return CliOutput::err("error: cannot override protected configuration");
                }
                *cand = def.active;
                return CliOutput::ok("load complete");
            }
            let is_override = load_mode == "override";
            let is_replace = load_mode == "replace";
            let is_patch = load_mode == "patch";
            let is_update = load_mode == "update";
            let allows_rel = matches!(load_mode, "set" | "merge" | "replace" | "patch" | "update");

            let Some(arg2) = tokens.get(2) else {
                return CliOutput::err(
                    "Usage: load <set|merge|override|replace|patch|update> [relative] <terminal|filename>",
                );
            };
            let arg2_low = arg2.to_ascii_lowercase();
            let (is_relative, src_opt) = if allows_rel && arg2_low == "relative" {
                if tokens.len() > 4 {
                    return CliOutput::err(syntax_caret(tokens, 4, "unexpected argument"));
                }
                // Support both 3-token `load set relative` (implies terminal) and standard 4-token `load set relative terminal|<file>`
                (true, tokens.get(3).map(String::as_str).unwrap_or("terminal"))
            } else {
                if tokens.len() > 3 {
                    return CliOutput::err(syntax_caret(tokens, 3, "unexpected argument"));
                }
                (false, arg2.as_str())
            };

            let is_terminal = src_opt.eq_ignore_ascii_case("terminal");
            if is_terminal {
                if is_override && has_any_protected(effective_candidate(junos, session)) {
                    return CliOutput::err("error: cannot override protected configuration");
                }
                session.loading_set = true;
                session.loading_override = is_override;
                session.loading_relative = is_relative;
                session.loading_replace = is_replace;
                session.loading_patch = is_patch;
                session.loading_update = is_update;
                session.loading_hierarchical = is_replace;
                session.loading_buffer.clear();
                return CliOutput::ok("[Type ^D at a new line to end input]");
            }
            // Load from in-memory saved_files
            let Some(content) = junos.saved_files.get(src_opt).cloned() else {
                return CliOutput::err(format!("error: file '{src_opt}' not found"));
            };
            if is_override && has_any_protected(effective_candidate(junos, session)) {
                return CliOutput::err("error: cannot override protected configuration");
            }
            let base_path = if is_relative {
                edit_path.clone()
            } else {
                Vec::new()
            };
            let lines: Vec<&str> = content
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .collect();
            let cand = effective_candidate_mut(junos, session);
            if is_patch {
                return match apply_patch_lines_to_candidate(&dev_snap, cand, &base_path, &lines) {
                    Ok(()) => CliOutput::ok("load complete"),
                    Err(e) => CliOutput::err(e),
                };
            }
            let is_hierarchical = is_replace || lines.iter().any(|l| looks_like_hierarchical_line(l));
            if is_hierarchical {
                let (raw_stmts, _) = match parse_hierarchical_lines(&lines) {
                    Ok(v) => v,
                    Err(e) => return CliOutput::err(e),
                };
                let stmts = match validate_and_canonicalize_hierarchical_stmts(
                    &dev_snap,
                    cand,
                    &base_path,
                    raw_stmts,
                ) {
                    Ok(s) => s,
                    Err(e) => return CliOutput::err(e),
                };
                if is_override {
                    *cand = ConfigNode::new();
                } else if is_update {
                    let mut target = if base_path.is_empty() {
                        ConfigNode::new()
                    } else {
                        let mut staged = cand.clone();
                        staged.clear_subtree_unchecked(&base_path);
                        staged
                    };
                    apply_parsed_hierarchical_stmts_full(&mut target, &base_path, stmts, false);
                    if cand.rollback_alters_protected(&target) {
                        return CliOutput::err("error: cannot update protected configuration");
                    }
                    *cand = target;
                    return CliOutput::ok("load complete");
                }
                if is_replace {
                    for s in &stmts {
                        if s.replace {
                            let mut fp = base_path.clone();
                            fp.extend_from_slice(&s.flag_path);
                            if cand.is_path_or_descendant_protected(&fp) {
                                return CliOutput::err(
                                    "error: cannot replace protected configuration",
                                );
                            }
                        }
                    }
                }
                apply_parsed_hierarchical_stmts_full(cand, &base_path, stmts, is_replace);
                return CliOutput::ok("load complete");
            }
            let mut next_cand = if is_override {
                ConfigNode::new()
            } else if is_update {
                if base_path.is_empty() {
                    ConfigNode::new()
                } else {
                    let mut staged = cand.clone();
                    staged.clear_subtree_unchecked(&base_path);
                    staged
                }
            } else {
                cand.clone()
            };
            for (line_idx, line) in lines.iter().enumerate() {
                if line.starts_with('#') {
                    continue;
                }
                let ltoks = match split_shell_tokens_checked(line) {
                    Ok(t) => t,
                    Err(e) => {
                        return CliOutput::err(format!("line {}: {e}", line_idx + 1));
                    }
                };
                if ltoks.is_empty() {
                    continue;
                }
                let op = ltoks[0].to_ascii_lowercase();
                if ltoks.len() < 2 {
                    return CliOutput::err(format!(
                        "error: line {}: incomplete '{op}' statement in '{src_opt}'",
                        line_idx + 1
                    ));
                }
                match op.as_str() {
                    "set" => {
                        if let Err(e) = validate_set_syntax(&ltoks[1..]) {
                            return CliOutput::err(format!("line {}: {e}", line_idx + 1));
                        }
                        let full = match resolve_config_path(
                            &dev_snap,
                            &next_cand,
                            &base_path,
                            &ltoks[1..],
                            ConfigPathMode::Set,
                        ) {
                            Ok(p) => p,
                            Err(e) => {
                                return CliOutput::err(format!("line {}: {e}", line_idx + 1));
                            }
                        };
                        if next_cand.would_clobber_protected(&full) {
                            return CliOutput::err(format!(
                                "error: line {}: statement is protected",
                                line_idx + 1
                            ));
                        }
                        next_cand.set(&full);
                    }
                    "delete" => {
                        let full = match resolve_config_path(
                            &dev_snap,
                            &next_cand,
                            &base_path,
                            &ltoks[1..],
                            ConfigPathMode::Existing,
                        ) {
                            Ok(p) => p,
                            Err(e) => {
                                return CliOutput::err(format!("line {}: {e}", line_idx + 1));
                            }
                        };
                        if next_cand.is_path_or_descendant_protected(&full) {
                            return CliOutput::err(format!(
                                "error: line {}: statement is protected",
                                line_idx + 1
                            ));
                        }
                        next_cand.delete(&full);
                    }
                    "deactivate" => {
                        let full = match resolve_config_path(
                            &dev_snap,
                            &next_cand,
                            &base_path,
                            &ltoks[1..],
                            ConfigPathMode::Existing,
                        ) {
                            Ok(p) => p,
                            Err(e) => {
                                return CliOutput::err(format!("line {}: {e}", line_idx + 1));
                            }
                        };
                        if next_cand.is_path_or_descendant_protected(&full) {
                            return CliOutput::err(format!(
                                "error: line {}: statement is protected",
                                line_idx + 1
                            ));
                        }
                        next_cand.set_active(&full, false);
                    }
                    "activate" => {
                        let full = match resolve_config_path(
                            &dev_snap,
                            &next_cand,
                            &base_path,
                            &ltoks[1..],
                            ConfigPathMode::Existing,
                        ) {
                            Ok(p) => p,
                            Err(e) => {
                                return CliOutput::err(format!("line {}: {e}", line_idx + 1));
                            }
                        };
                        if next_cand.is_path_or_descendant_protected(&full) {
                            return CliOutput::err(format!(
                                "error: line {}: statement is protected",
                                line_idx + 1
                            ));
                        }
                        next_cand.set_active(&full, true);
                    }
                    "protect" => {
                        let full = match resolve_config_path(
                            &dev_snap,
                            &next_cand,
                            &base_path,
                            &ltoks[1..],
                            ConfigPathMode::Existing,
                        ) {
                            Ok(p) => p,
                            Err(e) => {
                                return CliOutput::err(format!("line {}: {e}", line_idx + 1));
                            }
                        };
                        next_cand.set_protected(&full, true);
                    }
                    "annotate" if ltoks.len() >= 3 => {
                        let full = match resolve_config_path(
                            &dev_snap,
                            &next_cand,
                            &base_path,
                            &ltoks[1..ltoks.len() - 1],
                            ConfigPathMode::Existing,
                        ) {
                            Ok(p) => p,
                            Err(e) => {
                                return CliOutput::err(format!("line {}: {e}", line_idx + 1));
                            }
                        };
                        next_cand.annotate(&full, ltoks[ltoks.len() - 1].clone());
                    }
                    _ => {
                        return CliOutput::err(format!(
                            "error: line {}: expected set/delete/activate/deactivate in '{src_opt}'",
                            line_idx + 1
                        ));
                    }
                }
            }
            if is_update && cand.rollback_alters_protected(&next_cand) {
                return CliOutput::err("error: cannot update protected configuration");
            }
            *cand = next_cand;
            CliOutput::ok("load complete")
        }
        "save" => {
            let Some(target) = tokens.get(1) else {
                return CliOutput::err("Usage: save <terminal | filename>");
            };
            if tokens.len() > 2 {
                return CliOutput::err(syntax_caret(tokens, 2, "unexpected argument"));
            }
            let body = effective_candidate(junos, session).render_hierarchical(&[]);
            if target.eq_ignore_ascii_case("terminal") {
                CliOutput::ok(body)
            } else {
                let line_count = body.lines().count();
                junos.saved_files.insert(target.clone(), body);
                CliOutput::ok(format!(
                    "Wrote {line_count} lines of configuration to '{target}'"
                ))
            }
        }
        "show" => {
            let cand = effective_candidate(junos, session);
            let path = if tokens.len() >= 2 {
                match resolve_config_path(
                    &dev_snap,
                    cand,
                    &edit_path,
                    &tokens[1..],
                    ConfigPathMode::Existing,
                ) {
                    Ok(p) => p,
                    Err(e) => return CliOutput::err(e),
                }
            } else {
                edit_path.clone()
            };
            if let Some(stages) = pipe_stages {
                let has_cmp = stages.iter().any(|s| matches!(s, PipeStage::Compare(_)));
                let has_set = stages.iter().any(|s| matches!(s, PipeStage::DisplaySet));
                let has_set_rel = stages
                    .iter()
                    .any(|s| matches!(s, PipeStage::DisplaySetRelative));
                let has_detail = stages.iter().any(|s| matches!(s, PipeStage::DisplayDetail));
                let has_omit = stages.iter().any(|s| matches!(s, PipeStage::DisplayOmit));
                let has_json = stages.iter().any(|s| matches!(s, PipeStage::DisplayJson));
                let has_xml = stages.iter().any(|s| matches!(s, PipeStage::DisplayXml));
                let inh_stage = stages.iter().find_map(|s| match s {
                    PipeStage::DisplayInheritance { no_comments } => Some(*no_comments),
                    _ => None,
                });
                let non_inh_fmt_count = usize::from(has_cmp)
                    + usize::from(has_set)
                    + usize::from(has_set_rel)
                    + usize::from(has_detail)
                    + usize::from(has_omit)
                    + usize::from(has_json)
                    + usize::from(has_xml);
                let invalid_combo = if inh_stage.is_some() {
                    non_inh_fmt_count > 1 || (non_inh_fmt_count == 1 && !has_set && !has_set_rel)
                } else {
                    non_inh_fmt_count > 1
                };
                if invalid_combo {
                    return CliOutput::err(
                        "error: cannot combine multiple '| display ...' or '| compare' pipe stages",
                    );
                }
                if let Some(PipeStage::Compare(rb_idx)) = stages.iter().find(|s| matches!(s, PipeStage::Compare(_))) {
                    let idx = rb_idx.unwrap_or(0);
                    let diff = if idx == 0 {
                        if path.is_empty() {
                            diff_configs(&junos.active, cand)
                        } else {
                            let empty = ConfigNode::default();
                            let a = junos.active.get_path(&path).unwrap_or(&empty);
                            let c = cand.get_path(&path).unwrap_or(&empty);
                            diff_configs(a, c)
                        }
                    } else if let Some(entry) = junos.rollbacks.get(idx - 1) {
                        if path.is_empty() {
                            diff_configs(&entry.config, cand)
                        } else {
                            let empty = ConfigNode::default();
                            let a = entry.config.get_path(&path).unwrap_or(&empty);
                            let c = cand.get_path(&path).unwrap_or(&empty);
                            diff_configs(a, c)
                        }
                    } else {
                        return CliOutput::err(format!("error: rollback {idx} not found"));
                    };
                    return CliOutput::ok(if diff.is_empty() {
                        if idx == 0 {
                            "No differences between candidate and active configuration.".into()
                        } else {
                            format!("No differences between candidate and rollback {idx}.")
                        }
                    } else {
                        diff
                    });
                }
                if let Some(no_comments) = inh_stage {
                    if has_set || has_set_rel {
                        let expanded = cand.expanded_with_groups();
                        let lines = if has_set_rel {
                            let rel_prefix = &path[edit_path.len()..];
                            if let Some(sub) = expanded.get_path(&path) {
                                if rel_prefix.is_empty() {
                                    sub.render_set_relative()
                                } else {
                                    sub.render_set(rel_prefix)
                                }
                            } else {
                                Vec::new()
                            }
                        } else if path.is_empty() {
                            expanded.render_set(&[])
                        } else if let Some(sub) = expanded.get_path(&path) {
                            sub.render_set(&path)
                        } else {
                            Vec::new()
                        };
                        return CliOutput::ok(lines.join("\n"));
                    }
                    let text = cand.render_with_inheritance_opts(&path, no_comments);
                    return CliOutput::ok(if text.is_empty() {
                        "## Empty".into()
                    } else {
                        text
                    });
                }
                if has_set_rel {
                    let rel_prefix = &path[edit_path.len()..];
                    let lines = if let Some(sub) = cand.get_path(&path) {
                        if rel_prefix.is_empty() {
                            sub.render_set_relative()
                        } else {
                            sub.render_set(rel_prefix)
                        }
                    } else {
                        Vec::new()
                    };
                    return CliOutput::ok(lines.join("\n"));
                }
                if has_set {
                    let lines = if path.is_empty() {
                        cand.render_set(&[])
                    } else if let Some(sub) = cand.get_path(&path) {
                        sub.render_set(&path)
                    } else {
                        Vec::new()
                    };
                    return CliOutput::ok(lines.join("\n"));
                }
                if has_detail {
                    let text = cand.render_detail(&path);
                    return CliOutput::ok(if text.is_empty() { "## Empty".into() } else { text });
                }
                if has_omit {
                    let text = cand.render_omit(&path);
                    return CliOutput::ok(if text.is_empty() { "## Empty".into() } else { text });
                }
                if has_json {
                    return CliOutput::ok(cand.render_json(&path));
                }
                if has_xml {
                    let xml = cand.render_xml(&path);
                    return CliOutput::ok(if xml.is_empty() {
                        "<configuration/>".into()
                    } else {
                        xml
                    });
                }
            }
            let text = cand.render_hierarchical(&path);
            CliOutput::ok(if text.is_empty() {
                "## Empty".into()
            } else {
                text
            })
        }
        "rollback" => {
            if tokens.len() > 2 {
                return CliOutput::err(syntax_caret(tokens, 2, "unexpected argument"));
            }
            if let Some(arg) = tokens.get(1) {
                if matches_prefix(&arg.to_ascii_lowercase(), "rescue") {
                    let Some(rescue) = junos.rescue.clone() else {
                        return CliOutput::err("error: no rescue configuration saved");
                    };
                    let cand = effective_candidate_mut(junos, session);
                    if cand.rollback_alters_protected(&rescue) {
                        return CliOutput::err("error: cannot rollback over protected configuration");
                    }
                    *cand = rescue;
                    return CliOutput::ok("load complete");
                }
                let Ok(idx) = arg.parse::<usize>() else {
                    return CliOutput::err(syntax_caret(tokens, 1, "invalid rollback number (expected 0..49 or rescue)"));
                };
                if session.config_mode == ConfigEditMode::Private {
                    if idx > 0 {
                        return CliOutput::err(
                            "error: 'rollback <1..49>' is not allowed in 'configure private' mode; only 'rollback 0' is permitted",
                        );
                    }
                    if effective_candidate(junos, session).rollback_alters_protected(&junos.active) {
                        return CliOutput::err("error: cannot rollback over protected configuration");
                    }
                    session.private_candidate = Some(junos.active.clone());
                    return CliOutput::ok("load complete");
                }
                let target_cfg = if idx == 0 {
                    &junos.active
                } else {
                    let Some(entry) = junos.rollbacks.get(idx - 1) else {
                        return CliOutput::err(format!("error: rollback {idx} not found"));
                    };
                    &entry.config
                };
                if junos.candidate.rollback_alters_protected(target_cfg) {
                    return CliOutput::err("error: cannot rollback over protected configuration");
                }
                match junos.rollback(idx) {
                    Ok(msg) => CliOutput::ok(msg),
                    Err(e) => CliOutput::err(e),
                }
            } else {
                if effective_candidate(junos, session).rollback_alters_protected(&junos.active) {
                    return CliOutput::err("error: cannot rollback over protected configuration");
                }
                if session.config_mode == ConfigEditMode::Private {
                    session.private_candidate = Some(junos.active.clone());
                    CliOutput::ok("load complete")
                } else {
                    match junos.rollback(0) {
                        Ok(msg) => CliOutput::ok(msg),
                        Err(e) => CliOutput::err(e),
                    }
                }
            }
        }
        "commit" => {
            const COMMIT_FLAGS: &[&str] = &[
                "and-quit",
                "at",
                "check",
                "comment",
                "confirmed",
                "full",
                "synchronize",
            ];
            let mut is_check = false;
            let mut is_and_quit = false;
            let mut is_full = false;
            let mut is_sync = false;
            let mut commit_at: Option<String> = None;
            let mut confirmed_mins: Option<u32> = None;
            let mut comment: Option<String> = None;

            let mut i = 1usize;
            while i < tokens.len() {
                let raw_tok = tokens[i].to_ascii_lowercase();
                let flag = match resolve_command_typed(&raw_tok, COMMIT_FLAGS) {
                    Ok(f) => f,
                    Err(CommandResolveError::Ambiguous(e)) => return CliOutput::err(e),
                    Err(CommandResolveError::Unknown) => {
                        return CliOutput::err(syntax_caret(tokens, i, "unknown commit option"));
                    }
                };
                match flag {
                    "check" => {
                        if is_check {
                            return CliOutput::err(syntax_caret(tokens, i, "duplicate 'check' option"));
                        }
                        is_check = true;
                    }
                    "and-quit" => {
                        if is_and_quit {
                            return CliOutput::err(syntax_caret(tokens, i, "duplicate 'and-quit' option"));
                        }
                        is_and_quit = true;
                    }
                    "full" => {
                        if is_full {
                            return CliOutput::err(syntax_caret(tokens, i, "duplicate 'full' option"));
                        }
                        is_full = true;
                    }
                    "synchronize" => {
                        if is_sync {
                            return CliOutput::err(syntax_caret(tokens, i, "duplicate 'synchronize' option"));
                        }
                        is_sync = true;
                    }
                    "at" => {
                        if commit_at.is_some() {
                            return CliOutput::err(syntax_caret(tokens, i, "duplicate 'at' option"));
                        }
                        let Some(t_spec) = tokens.get(i + 1) else {
                            return CliOutput::err(syntax_caret(tokens, i, "missing time specification after 'at'"));
                        };
                        commit_at = Some(t_spec.clone());
                        i += 1;
                    }
                    "comment" => {
                        if comment.is_some() {
                            return CliOutput::err(syntax_caret(tokens, i, "duplicate 'comment' option"));
                        }
                        let Some(c) = tokens.get(i + 1) else {
                            return CliOutput::err(syntax_caret(tokens, i, "missing comment string"));
                        };
                        comment = Some(c.clone());
                        i += 1;
                    }
                    "confirmed" => {
                        if confirmed_mins.is_some() {
                            return CliOutput::err(syntax_caret(tokens, i, "duplicate 'confirmed' option"));
                        }
                        if let Some(next_tok) = tokens.get(i + 1) {
                            let next_low = next_tok.to_ascii_lowercase();
                            match resolve_command_typed(&next_low, COMMIT_FLAGS) {
                                Ok(_) => {
                                    confirmed_mins = Some(10);
                                }
                                Err(CommandResolveError::Ambiguous(e)) => {
                                    return CliOutput::err(e);
                                }
                                Err(CommandResolveError::Unknown) => {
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
                            }
                        } else {
                            confirmed_mins = Some(10);
                        }
                    }
                    _ => unreachable!(),
                }
                i += 1;
            }

            if is_check
                && (is_and_quit
                    || confirmed_mins.is_some()
                    || comment.is_some()
                    || is_full
                    || is_sync
                    || commit_at.is_some())
            {
                return CliOutput::err(
                    "error: 'commit check' cannot be combined with 'confirmed', 'and-quit', 'comment', 'at', 'full', or 'synchronize'",
                );
            }

            if is_check {
                let cand = effective_candidate(junos, session);
                return match JunosConfigState::validate_node_for_kind(cand, os_mode, dev_kind) {
                    Ok(()) => CliOutput::ok("configuration check succeeds"),
                    Err(e) => CliOutput::err(e),
                };
            }
            if let Some(at_spec) = commit_at.filter(|s| !s.eq_ignore_ascii_case("now")) {
                let cand = effective_candidate(junos, session);
                if let Err(e) = JunosConfigState::validate_node_for_kind(cand, os_mode, dev_kind) {
                    return CliOutput::err(e);
                }
                junos.set_pending_commit_at(at_spec.clone());
                let mut msg = format!(
                    "configuration check succeeds\ncommit at will be executed at {at_spec}"
                );
                if is_and_quit {
                    let _ = release_session_config_state(junos, session);
                    session.mode = CliMode::Operational;
                    msg.push_str("\nExiting configuration mode");
                }
                return CliOutput::ok(msg);
            }
            if session.config_mode == ConfigEditMode::Private && confirmed_mins.is_some() {
                return CliOutput::err(
                    "error: 'commit confirmed' is not allowed in 'configure private' mode",
                );
            }

            let commit_res = if session.config_mode == ConfigEditMode::Private {
                let priv_cand = session
                    .private_candidate
                    .clone()
                    .unwrap_or_else(|| junos.active.clone());
                if let Err(e) =
                    JunosConfigState::validate_node_for_kind(&priv_cand, os_mode, dev_kind)
                {
                    return CliOutput::err(e);
                }
                let res = junos.commit_node(
                    &priv_cand,
                    os_mode,
                    is_switch,
                    &session.user,
                    comment,
                    true,
                );
                if res.is_ok() {
                    session.private_candidate = Some(junos.active.clone());
                }
                res
            } else {
                if let Err(e) =
                    JunosConfigState::validate_node_for_kind(&junos.candidate, os_mode, dev_kind)
                {
                    return CliOutput::err(e);
                }
                junos.commit(os_mode, is_switch, &session.user, comment)
            };

            match commit_res {
                Ok(mut msg) => {
                    let _ = junos.take_pending_commit_at();
                    if let Some(mins) = confirmed_mins {
                        junos.commit_confirmed_remaining = Some(mins * 60);
                        msg = format!(
                            "commit confirmed will be automatically rolled back in {mins} minutes unless confirmed\ncommit complete"
                        );
                    } else if is_sync {
                        msg = "re0:\nconfiguration check succeeds\nre1:\ncommit complete\nre0:\ncommit complete".to_string();
                    }
                    if is_and_quit {
                        let _ = release_session_config_state(junos, session);
                        session.mode = CliMode::Operational;
                        msg.push_str("\nExiting configuration mode");
                    }
                    apply_junos_config(dev);
                    topo.recompute_link_states();
                    if is_full {
                        recompute_control_plane(topo);
                    }
                    CliOutput::ok(msg)
                }
                Err(e) => CliOutput::err(e),
            }
        }
        _ => CliOutput::err(syntax_caret(tokens, 0, "unknown configuration command")),
    }
}

fn split_whitespace_preserving_quotes(input: &str) -> Result<Vec<String>, String> {
    let mut words = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut escaped = false;
    let mut had_quotes = false;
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
            '"' => {
                in_quotes = !in_quotes;
                had_quotes = true;
            }
            c if c.is_whitespace() && !in_quotes => {
                if !cur.is_empty() || had_quotes {
                    words.push(std::mem::take(&mut cur));
                    had_quotes = false;
                }
            }
            c => cur.push(c),
        }
    }
    if in_quotes {
        return Err("syntax error: unclosed quote".into());
    }
    if !cur.is_empty() || had_quotes {
        words.push(cur);
    }
    Ok(words)
}

fn expand_single_range_word(word: &str) -> Result<Vec<String>, String> {
    let Some(open) = word.find('[') else {
        return Ok(vec![word.to_string()]);
    };
    let Some(close_rel) = word[open + 1..].find(']') else {
        return Err(format!("syntax error: unclosed '[' in wildcard range '{word}'"));
    };
    let close = open + 1 + close_rel;
    let prefix = &word[..open];
    let inner = &word[open + 1..close];
    let suffix = &word[close + 1..];

    let mut values = Vec::new();
    for part in inner.split(',') {
        let p = part.trim();
        if p.is_empty() {
            continue;
        }
        if let Some((a_s, b_s)) = p.split_once('-') {
            let a = a_s
                .trim()
                .parse::<u32>()
                .map_err(|_| format!("syntax error: invalid range bound '{a_s}' in '{word}'"))?;
            let b = b_s
                .trim()
                .parse::<u32>()
                .map_err(|_| format!("syntax error: invalid range bound '{b_s}' in '{word}'"))?;
            if b < a || b - a > 1024 {
                return Err(format!("syntax error: invalid range '{p}' in '{word}'"));
            }
            for n in a..=b {
                values.push(n.to_string());
            }
        } else {
            values.push(p.to_string());
        }
    }
    if values.is_empty() {
        return Err(format!("syntax error: empty range '[]' in '{word}'"));
    }
    let suffix_exp = expand_single_range_word(suffix)?;
    let mut out = Vec::new();
    for v in values {
        for s in &suffix_exp {
            out.push(format!("{prefix}{v}{s}"));
        }
    }
    Ok(out)
}

fn expand_wildcard_range_words(words: &[String]) -> Result<Vec<Vec<String>>, String> {
    let mut acc: Vec<Vec<String>> = vec![Vec::new()];
    let mut in_value_list = false;
    let mut i = 0usize;
    while i < words.len() {
        let w = &words[i];
        // Handle Junos value lists `[ v10 v20 ]` (standalone `[` ... `]`, or `[v10` ... `v20]`):
        // do NOT mistake standalone/multi-word Junos `[ ... ]` value lists for a single-word `[0-3]` range!
        if !in_value_list {
            if w == "[" {
                in_value_list = true;
                for base in &mut acc {
                    base.push("[".to_string());
                }
                i += 1;
                continue;
            }
            if let Some(rest) = w.strip_prefix('[') {
                if !rest.contains(']') && words[i + 1..].iter().any(|t| t.contains(']')) {
                    in_value_list = true;
                    for base in &mut acc {
                        base.push("[".to_string());
                        if !rest.is_empty() {
                            base.push(rest.to_string());
                        }
                    }
                    i += 1;
                    continue;
                }
            }
        } else {
            if w == "]" {
                in_value_list = false;
                for base in &mut acc {
                    base.push("]".to_string());
                }
                i += 1;
                continue;
            }
            if let Some(before) = w.strip_suffix(']') {
                if !before.contains('[') {
                    in_value_list = false;
                    for base in &mut acc {
                        if !before.is_empty() {
                            base.push(before.to_string());
                        }
                        base.push("]".to_string());
                    }
                    i += 1;
                    continue;
                }
            }
        }

        let opts = expand_single_range_word(w)?;
        let mut next = Vec::new();
        for base in &acc {
            for o in &opts {
                let mut v = base.clone();
                v.push(o.clone());
                next.push(v);
                if next.len() > 2048 {
                    return Err("error: wildcard range expansion exceeds limit (2048)".into());
                }
            }
        }
        acc = next;
        i += 1;
    }
    if in_value_list {
        return Err("syntax error: unclosed '[' bracket".into());
    }
    Ok(acc)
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

fn has_protected_wildcard_match(node: &ConfigNode, path: &[String]) -> bool {
    if path.is_empty() {
        return false;
    }
    let pat = &path[0];
    for (k, child) in &node.children {
        if wildcard_matches(pat, k) {
            if path.len() == 1 {
                if child.has_protected_descendant() {
                    return true;
                }
            } else if child.protected || has_protected_wildcard_match(child, &path[1..]) {
                return true;
            }
        }
    }
    false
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
                node.child_order.retain(|x| x != &k);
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
            node.child_order.retain(|x| x != &k);
        }
    }
    count
}

#[derive(Clone, Debug)]
enum RegexClassItem {
    Char(char),
    Range(char, char),
    Digit,
    Word,
    Space,
}

#[derive(Clone, Debug)]
enum NfaState {
    Literal(char, usize),
    Any(usize),
    Class {
        negated: bool,
        items: Vec<RegexClassItem>,
        next: usize,
    },
    Split(usize, usize),
    Jump(usize),
    AnchorStart(usize),
    AnchorEnd(usize),
    Match,
}

struct CompiledRegex {
    states: Vec<NfaState>,
    start: usize,
}

struct RegexParser {
    chars: Vec<char>,
    pos: usize,
    states: Vec<NfaState>,
}

impl RegexParser {
    fn new(pattern: &str) -> Self {
        Self {
            chars: pattern.chars().collect(),
            pos: 0,
            states: Vec::new(),
        }
    }

    fn push_state(&mut self, s: NfaState) -> usize {
        let id = self.states.len();
        self.states.push(s);
        id
    }

    fn patch_end(&mut self, exits: &[usize], target: usize) {
        for &id in exits {
            match &mut self.states[id] {
                NfaState::Literal(_, next)
                | NfaState::Any(next)
                | NfaState::Class { next, .. }
                | NfaState::Jump(next)
                | NfaState::AnchorStart(next)
                | NfaState::AnchorEnd(next) => {
                    if *next == usize::MAX {
                        *next = target;
                    }
                }
                NfaState::Split(a, b) => {
                    if *a == usize::MAX {
                        *a = target;
                    }
                    if *b == usize::MAX {
                        *b = target;
                    }
                }
                NfaState::Match => {}
            }
        }
    }

    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }

    fn next(&mut self) -> Option<char> {
        let c = self.peek()?;
        self.pos += 1;
        Some(c)
    }

    fn parse_alternation(&mut self) -> Result<(usize, Vec<usize>), String> {
        let (first_start, mut exits) = self.parse_concat()?;
        let mut cur_start = first_start;
        while self.peek() == Some('|') {
            self.pos += 1;
            let (rhs_start, rhs_exits) = self.parse_concat()?;
            cur_start = self.push_state(NfaState::Split(cur_start, rhs_start));
            exits.extend(rhs_exits);
        }
        Ok((cur_start, exits))
    }

    fn parse_concat(&mut self) -> Result<(usize, Vec<usize>), String> {
        let mut start_opt: Option<usize> = None;
        let mut exits: Vec<usize> = Vec::new();
        while let Some(ch) = self.peek() {
            if ch == '|' || ch == ')' {
                break;
            }
            let (atom_start, atom_exits) = self.parse_quantified()?;
            if start_opt.is_none() {
                start_opt = Some(atom_start);
            } else {
                self.patch_end(&exits, atom_start);
            }
            exits = atom_exits;
        }
        if let Some(start) = start_opt {
            Ok((start, exits))
        } else {
            let j = self.push_state(NfaState::Jump(usize::MAX));
            Ok((j, vec![j]))
        }
    }

    fn parse_quantified(&mut self) -> Result<(usize, Vec<usize>), String> {
        let (atom_start, atom_exits) = self.parse_atom()?;
        match self.peek() {
            Some('*') => {
                self.pos += 1;
                let split = self.push_state(NfaState::Split(atom_start, usize::MAX));
                self.patch_end(&atom_exits, split);
                Ok((split, vec![split]))
            }
            Some('+') => {
                self.pos += 1;
                let split = self.push_state(NfaState::Split(atom_start, usize::MAX));
                self.patch_end(&atom_exits, split);
                Ok((atom_start, vec![split]))
            }
            Some('?') => {
                self.pos += 1;
                let split = self.push_state(NfaState::Split(atom_start, usize::MAX));
                let mut exits = atom_exits;
                exits.push(split);
                Ok((split, exits))
            }
            _ => Ok((atom_start, atom_exits)),
        }
    }

    fn parse_atom(&mut self) -> Result<(usize, Vec<usize>), String> {
        let Some(ch) = self.next() else {
            return Err("syntax error: unexpected end of regex pattern".into());
        };
        match ch {
            '(' => {
                let (s, e) = self.parse_alternation()?;
                if self.next() != Some(')') {
                    return Err("syntax error: unclosed '(' in regex pattern".into());
                }
                Ok((s, e))
            }
            ')' => Err("syntax error: unmatched ')' in regex pattern".into()),
            '[' => self.parse_class(),
            '.' => {
                let id = self.push_state(NfaState::Any(usize::MAX));
                Ok((id, vec![id]))
            }
            '^' => {
                let id = self.push_state(NfaState::AnchorStart(usize::MAX));
                Ok((id, vec![id]))
            }
            '$' => {
                let id = self.push_state(NfaState::AnchorEnd(usize::MAX));
                Ok((id, vec![id]))
            }
            '\\' => {
                let Some(esc) = self.next() else {
                    return Err("syntax error: trailing '\\' in regex pattern".into());
                };
                let state = match esc {
                    'd' => NfaState::Class {
                        negated: false,
                        items: vec![RegexClassItem::Digit],
                        next: usize::MAX,
                    },
                    'D' => NfaState::Class {
                        negated: true,
                        items: vec![RegexClassItem::Digit],
                        next: usize::MAX,
                    },
                    'w' => NfaState::Class {
                        negated: false,
                        items: vec![RegexClassItem::Word],
                        next: usize::MAX,
                    },
                    'W' => NfaState::Class {
                        negated: true,
                        items: vec![RegexClassItem::Word],
                        next: usize::MAX,
                    },
                    's' => NfaState::Class {
                        negated: false,
                        items: vec![RegexClassItem::Space],
                        next: usize::MAX,
                    },
                    'S' => NfaState::Class {
                        negated: true,
                        items: vec![RegexClassItem::Space],
                        next: usize::MAX,
                    },
                    other => NfaState::Literal(other, usize::MAX),
                };
                let id = self.push_state(state);
                Ok((id, vec![id]))
            }
            '*' | '+' | '?' => Err(format!(
                "syntax error: invalid quantifier '{ch}' in regex pattern"
            )),
            other => {
                let id = self.push_state(NfaState::Literal(other, usize::MAX));
                Ok((id, vec![id]))
            }
        }
    }

    fn parse_class(&mut self) -> Result<(usize, Vec<usize>), String> {
        let mut negated = false;
        if self.peek() == Some('^') {
            negated = true;
            self.pos += 1;
        }
        let mut items = Vec::new();
        let mut closed = false;
        let mut first = true;
        while let Some(ch) = self.next() {
            if ch == ']' && !first {
                closed = true;
                break;
            }
            first = false;
            if ch == '\\' {
                let Some(esc) = self.next() else {
                    return Err("syntax error: trailing '\\' in character class".into());
                };
                match esc {
                    'd' => items.push(RegexClassItem::Digit),
                    'w' => items.push(RegexClassItem::Word),
                    's' => items.push(RegexClassItem::Space),
                    other => items.push(RegexClassItem::Char(other)),
                }
                continue;
            }
            if self.peek() == Some('-') {
                let next_after = self.chars.get(self.pos + 1).copied();
                if let Some(end_ch) = next_after.filter(|&c| c != ']') {
                    self.pos += 2;
                    let end_val = if end_ch == '\\' {
                        self.next()
                            .ok_or_else(|| "syntax error: trailing '\\' in character range".to_string())?
                    } else {
                        end_ch
                    };
                    items.push(RegexClassItem::Range(ch, end_val));
                    continue;
                }
            }
            items.push(RegexClassItem::Char(ch));
        }
        if !closed {
            return Err("syntax error: unclosed '[' in regex pattern".into());
        }
        let id = self.push_state(NfaState::Class {
            negated,
            items,
            next: usize::MAX,
        });
        Ok((id, vec![id]))
    }
}

fn compile_regex(pattern: &str) -> Result<CompiledRegex, String> {
    let mut parser = RegexParser::new(pattern);
    let (start, exits) = parser.parse_alternation()?;
    if parser.peek().is_some() {
        return Err("syntax error: unmatched ')' in regex pattern".into());
    }
    let match_id = parser.push_state(NfaState::Match);
    parser.patch_end(&exits, match_id);
    Ok(CompiledRegex {
        states: parser.states,
        start,
    })
}

fn char_matches_item(ch: char, item: &RegexClassItem) -> bool {
    match *item {
        RegexClassItem::Char(c) => ch == c,
        RegexClassItem::Range(a, b) => a <= ch && ch <= b,
        RegexClassItem::Digit => ch.is_ascii_digit(),
        RegexClassItem::Word => ch.is_ascii_alphanumeric() || ch == '_',
        RegexClassItem::Space => ch.is_whitespace(),
    }
}

fn regex_is_match(re: &CompiledRegex, line: &str) -> bool {
    let chars: Vec<char> = line.chars().collect();
    let len = chars.len();
    let n = re.states.len();

    let add_closure = |out: &mut Vec<usize>, seen: &mut [bool], seed: usize, pos: usize| {
        let mut stack = vec![seed];
        while let Some(st) = stack.pop() {
            if st >= n || seen[st] {
                continue;
            }
            seen[st] = true;
            match &re.states[st] {
                NfaState::Split(a, b) => {
                    stack.push(*a);
                    stack.push(*b);
                }
                NfaState::Jump(next) => stack.push(*next),
                NfaState::AnchorStart(next) => {
                    if pos == 0 {
                        stack.push(*next);
                    }
                }
                NfaState::AnchorEnd(next) => {
                    if pos == len {
                        stack.push(*next);
                    }
                }
                _ => out.push(st),
            }
        }
    };

    let mut cur = Vec::new();
    let mut next = Vec::new();
    let mut seen = vec![false; n];
    for pos in 0..=len {
        seen.fill(false);
        add_closure(&mut cur, &mut seen, re.start, pos);
        if cur.iter().any(|&id| matches!(re.states[id], NfaState::Match)) {
            return true;
        }
        let Some(&ch) = chars.get(pos) else {
            break;
        };
        next.clear();
        seen.fill(false);
        for &id in &cur {
            let target = match &re.states[id] {
                NfaState::Literal(c, nxt) if *c == ch => Some(*nxt),
                NfaState::Any(nxt) if ch != '\n' => Some(*nxt),
                NfaState::Class {
                    negated,
                    items,
                    next: nxt,
                } => {
                    let hit = items.iter().any(|it| char_matches_item(ch, it));
                    if hit != *negated {
                        Some(*nxt)
                    } else {
                        None
                    }
                }
                _ => None,
            };
            if let Some(t) = target {
                add_closure(&mut next, &mut seen, t, pos + 1);
            }
        }
        std::mem::swap(&mut cur, &mut next);
    }
    false
}

pub(super) fn apply_pipe_stages(text: &str, stages: &[PipeStage]) -> String {
    let mut out = text.to_string();
    for stage in stages {
        match stage {
            PipeStage::DisplaySet
            | PipeStage::DisplaySetRelative
            | PipeStage::DisplayDetail
            | PipeStage::DisplayOmit
            | PipeStage::DisplayJson
            | PipeStage::DisplayInheritance { .. }
            | PipeStage::DisplayXml
            | PipeStage::Compare(_)
            | PipeStage::NoMore
            | PipeStage::Save(_) => {}
            PipeStage::Refresh(secs) => {
                let ts = current_utc_timestamp();
                out = format!("---(refreshed at {ts}, interval {secs}s)---\n{out}");
            }
            PipeStage::Match(pat) => {
                let re = compile_regex(pat).ok();
                out = out
                    .lines()
                    .filter(|l| {
                        re.as_ref()
                            .is_some_and(|r| regex_is_match(r, l))
                    })
                    .collect::<Vec<_>>()
                    .join("\n");
            }
            PipeStage::Except(pat) => {
                let re = compile_regex(pat).ok();
                out = out
                    .lines()
                    .filter(|l| {
                        re.as_ref()
                            .is_none_or(|r| !regex_is_match(r, l))
                    })
                    .collect::<Vec<_>>()
                    .join("\n");
            }
            PipeStage::Find(pat) => {
                let re = compile_regex(pat).ok();
                let mut found = false;
                out = out
                    .lines()
                    .filter(|l| {
                        if re.as_ref().is_some_and(|r| regex_is_match(r, l)) {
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

fn input_ends_with_unquoted_whitespace(input: &str) -> bool {
    let mut in_quotes = false;
    let mut escaped = false;
    let mut last = None;
    for ch in input.chars() {
        if escaped {
            escaped = false;
            last = Some(ch);
            continue;
        }
        if ch == '\\' && in_quotes {
            escaped = true;
            last = Some(ch);
            continue;
        }
        if ch == '"' {
            in_quotes = !in_quotes;
        }
        last = Some(ch);
    }
    !in_quotes && last.is_some_and(char::is_whitespace)
}

fn replace_last_token_preserving_prefix(raw_input: &str, replacement: &str) -> String {
    let trimmed = raw_input.trim_end_matches(char::is_whitespace);
    if trimmed.is_empty() {
        return replacement.to_string();
    }
    // Find byte offset where the last token begins (respecting quotes/escapes)
    let mut in_quotes = false;
    let mut escaped = false;
    let mut tok_start = 0usize;
    let mut in_token = false;
    for (idx, ch) in trimmed.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' && in_quotes {
            escaped = true;
            continue;
        }
        if ch == '"' {
            if !in_token {
                tok_start = idx;
                in_token = true;
            }
            in_quotes = !in_quotes;
            continue;
        }
        if (ch == '[' || ch == ']') && !in_quotes {
            tok_start = idx;
            in_token = false;
            continue;
        }
        if ch.is_whitespace() && !in_quotes {
            in_token = false;
        } else if !in_token {
            tok_start = idx;
            in_token = true;
        }
    }
    format!("{}{}", &trimmed[..tok_start], replacement)
}

pub fn complete_cli_with_trigger(
    dev: &Device,
    session: &CliSession,
    input: &str,
    trigger: CompletionTrigger,
) -> CompletionResult {
    // Handle pipe filter completion (after '|' outside quotes, escape-aware)
    if let Some(pipe_idx) = find_last_outside_quotes(input, '|') {
        let before_pipe = &input[..pipe_idx];
        let pipe_part = &input[pipe_idx + 1..];
        let pipe_trimmed_start = pipe_part.trim_start();
        let ends_with_space = input_ends_with_unquoted_whitespace(pipe_part);
        let pipe_tokens = split_shell_tokens(pipe_trimmed_start);
        let allow_cfg_pipes = allows_config_pipe_completion(session, before_pipe);
        let pipe_candidates =
            pipe_candidates_for_mode(&pipe_tokens, ends_with_space, allow_cfg_pipes);
        let prefix = if ends_with_space {
            ""
        } else {
            pipe_tokens.last().map(|s| s.as_str()).unwrap_or("")
        };
        return resolve_completion(
            input,
            &format!("{before_pipe}| "),
            pipe_trimmed_start,
            ends_with_space,
            pipe_candidates,
            prefix,
            trigger,
        );
    }

    let ends_with_space = input_ends_with_unquoted_whitespace(input);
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
        input,
        ends_with_space,
        candidates,
        prefix,
        trigger,
    )
}

fn resolve_completion(
    raw_input: &str,
    fixed_prefix: &str,
    segment_input: &str,
    ends_with_space: bool,
    candidates: Vec<(String, String)>,
    prefix: &str,
    trigger: CompletionTrigger,
) -> CompletionResult {
    let prefix_low = prefix.to_ascii_lowercase();
    let matches: Vec<(String, String)> = candidates
        .into_iter()
        .filter(|(k, _)| {
            !k.starts_with('<')
                && !k.starts_with('[')
                && k.to_ascii_lowercase().starts_with(&prefix_low)
        })
        .collect();

    match trigger {
        CompletionTrigger::Space => {
            if ends_with_space || prefix.is_empty() {
                return CompletionResult {
                    completed: if ends_with_space {
                        raw_input.to_string()
                    } else {
                        format!("{raw_input} ")
                    },
                    matches: Vec::new(),
                    ambiguous: false,
                };
            }
            if matches.iter().any(|(k, _)| k.eq_ignore_ascii_case(prefix)) {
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
                let spliced = replace_last_token_preserving_prefix(segment_input, &matches[0].0);
                return CompletionResult {
                    completed: format!("{fixed_prefix}{spliced} "),
                    matches,
                    ambiguous: false,
                };
            }
            let lcp = longest_common_prefix(&matches);
            let completed = if lcp.chars().count() > prefix.chars().count() {
                let spliced = replace_last_token_preserving_prefix(segment_input, &lcp);
                format!("{fixed_prefix}{spliced}")
            } else {
                raw_input.to_string()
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
                let completed = if ends_with_space {
                    format!("{raw_input}{} ", matches[0].0)
                } else {
                    let spliced = replace_last_token_preserving_prefix(segment_input, &matches[0].0);
                    format!("{fixed_prefix}{spliced} ")
                };
                return CompletionResult {
                    completed,
                    matches,
                    ambiguous: false,
                };
            }
            let lcp = longest_common_prefix(&matches);
            let mut completed = raw_input.to_string();
            if !ends_with_space && lcp.chars().count() > prefix.chars().count() {
                let spliced = replace_last_token_preserving_prefix(segment_input, &lcp);
                completed = format!("{fixed_prefix}{spliced}");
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
        while !cand
            .to_ascii_lowercase()
            .starts_with(&prefix.to_ascii_lowercase())
        {
            if prefix.pop().is_none() {
                break;
            }
        }
    }
    prefix
}

pub fn help_cli(dev: &Device, session: &CliSession, input: &str) -> Vec<(String, String)> {
    if let Some(pipe_idx) = find_last_outside_quotes(input, '|') {
        let before_pipe = &input[..pipe_idx];
        let pipe_part = &input[pipe_idx + 1..];
        let ends_with_space =
            input_ends_with_unquoted_whitespace(pipe_part) || pipe_part.trim().is_empty();
        let pipe_tokens = split_shell_tokens(pipe_part);
        let prefix = if ends_with_space {
            ""
        } else {
            pipe_tokens.last().map(|s| s.as_str()).unwrap_or("")
        };
        let prefix_low = prefix.to_ascii_lowercase();
        let allow_cfg_pipes = allows_config_pipe_completion(session, before_pipe);
        return pipe_candidates_for_mode(&pipe_tokens, ends_with_space, allow_cfg_pipes)
            .into_iter()
            .filter(|(k, _)| k.to_ascii_lowercase().starts_with(&prefix_low))
            .collect();
    }
    let ends_with_space = input_ends_with_unquoted_whitespace(input) || input.trim().is_empty();
    let tokens = split_shell_tokens(input);
    let prefix = if ends_with_space {
        ""
    } else {
        tokens.last().map(|s| s.as_str()).unwrap_or("")
    };
    let prefix_low = prefix.to_ascii_lowercase();
    context_candidates(dev, session, &tokens, ends_with_space)
        .into_iter()
        .filter(|(k, _)| k.to_ascii_lowercase().starts_with(&prefix_low))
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
            if session.config_mode == ConfigEditMode::Private {
                if let Some(priv_cand) = &session.private_candidate {
                    let mut dev_view = dev.clone();
                    if let Some(j) = dev_view.junos.as_mut() {
                        j.candidate = priv_cand.clone();
                    }
                    return configuration_candidates(&dev_view, edit_path, tokens, ends_with_space);
                }
            }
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
        offset += t.chars().count() + 1;
    }
    let line = tokens.join(" ");
    let spaces = " ".repeat(offset);
    format!("{line}\n{spaces}^\nsyntax error: {msg}")
}

fn split_shell_tokens_inner(input: &str, check_unclosed: bool) -> Result<Vec<String>, String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut in_angle = false;
    let mut escaped = false;
    let mut had_quotes = false;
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
            '"' => {
                in_quotes = !in_quotes;
                had_quotes = true;
            }
            '<' if !in_quotes && cur.is_empty() && !had_quotes => {
                in_angle = true;
                cur.push(ch);
            }
            '>' if !in_quotes && in_angle => {
                in_angle = false;
                cur.push(ch);
            }
            '[' | ']' if !in_quotes && !in_angle => {
                if !cur.is_empty() || had_quotes {
                    tokens.push(std::mem::take(&mut cur));
                    had_quotes = false;
                }
                tokens.push(ch.to_string());
            }
            c if c.is_whitespace() && !in_quotes => {
                in_angle = false;
                if !cur.is_empty() || had_quotes {
                    tokens.push(std::mem::take(&mut cur));
                    had_quotes = false;
                }
            }
            c => cur.push(c),
        }
    }
    if escaped {
        cur.push('\\');
    }
    if check_unclosed && in_quotes {
        return Err("syntax error: unclosed quote".into());
    }
    if !cur.is_empty() || had_quotes {
        tokens.push(cur);
    }
    Ok(tokens)
}

fn split_shell_tokens_checked(input: &str) -> Result<Vec<String>, String> {
    split_shell_tokens_inner(input, true)
}

pub(super) fn split_shell_tokens(input: &str) -> Vec<String> {
    split_shell_tokens_inner(input, false).unwrap_or_default()
}
