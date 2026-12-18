use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, Ipv6Addr};

use crate::model::{
    Device, DeviceKind, Interface, Ipv4Cidr, Ipv6Cidr, MacAddr, RouteNextHop, StaticRoute,
    SwitchOsMode, SwitchPortMode, VlanConfig,
};
use crate::protocols::firewall_policy::{parse_firewall_filters_split, parse_policy_options};
use crate::protocols::security::{parse_nat_rules_and_pools, parse_security_state};
use crate::protocols::types::{
    DhcpRelayConfig, Dot1xPortState, InstanceType, JunosDhcpPool, PortSecurityConfig,
    RouteNextHopV6, RoutingInstance, StaticRouteV6, VrrpGroupState,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfigNode {
    pub children: BTreeMap<String, ConfigNode>,
    pub active: bool,
    pub annotation: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub child_order: Vec<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub protected: bool,
}

impl PartialEq for ConfigNode {
    fn eq(&self, other: &Self) -> bool {
        self.children == other.children
            && self.active == other.active
            && self.annotation == other.annotation
            && self.protected == other.protected
            && self.ordered_keys() == other.ordered_keys()
    }
}

impl Eq for ConfigNode {}

impl Default for ConfigNode {
    fn default() -> Self {
        Self::new()
    }
}

impl ConfigNode {
    pub fn new() -> Self {
        Self {
            children: BTreeMap::new(),
            active: true,
            annotation: None,
            child_order: Vec::new(),
            protected: false,
        }
    }

    fn ensure_child_order(&mut self, key: &str) {
        if !self.child_order.iter().any(|k| k == key) {
            self.child_order.push(key.to_string());
        }
    }

    /// Iterates children in configured insertion order (falling back to BTreeMap order
    /// for `.jlab` v1 files deserialized without `child_order`).
    pub fn ordered_children(&self) -> Vec<(&String, &ConfigNode)> {
        let mut out = Vec::with_capacity(self.children.len());
        let mut seen = BTreeSet::new();
        for key in &self.child_order {
            if let Some((k, v)) = self.children.get_key_value(key) {
                out.push((k, v));
                seen.insert(key.as_str());
            }
        }
        for (k, v) in &self.children {
            if !seen.contains(k.as_str()) {
                out.push((k, v));
            }
        }
        out
    }

    fn ordered_keys(&self) -> Vec<&str> {
        self.ordered_children()
            .into_iter()
            .map(|(k, _)| k.as_str())
            .collect()
    }

    pub fn is_empty(&self) -> bool {
        self.children.is_empty()
    }

    pub fn has_protected_descendant(&self) -> bool {
        self.protected
            || self
                .children
                .values()
                .any(Self::has_protected_descendant)
    }

    pub fn is_path_or_descendant_protected(&self, path: &[String]) -> bool {
        self.is_path_protected(path)
            || self
                .get_path(path)
                .is_some_and(Self::has_protected_descendant)
    }

    fn is_single_value_parent(parent: &str) -> bool {
        matches!(
            parent,
            "host-name"
                | "description"
                | "vlan-id"
                | "vlan-range"
                | "l3-interface"
                | "interface-mode"
                | "port-mode"
                | "native-vlan-id"
                | "preference"
                | "bridge-priority"
                | "hello-time"
                | "max-age"
                | "forward-delay"
                | "advertisement-interval"
                | "hold-multiplier"
                | "domain-name"
                | "time-zone"
                | "device-count"
                | "metric"
                | "local-preference"
                | "peer-as"
                | "autonomous-system"
                | "router-id"
                | "virtual-address"
                | "priority"
                | "route-distinguisher"
                | "vrf-target"
                | "802.3ad"
                | "input"
                | "output"
                | "instance-type"
                | "type"
                | "mtu"
                | "speed"
                | "link-mode"
                | "cluster"
                | "cost"
                | "configuration-name"
                | "revision-level"
                | "max-hops"
                | "class"
                | "uid"
                | "full-name"
                | "count"
                | "low"
                | "high"
                | "router"
                | "network"
                | "local-address"
                | "action"
                | "packet-action"
                | "default-policy"
                | "screen"
                | "ike-policy"
                | "ipsec-policy"
                | "bind-interface"
                | "external-interface"
                | "mode"
                | "dh-group"
                | "encryption-algorithm"
                | "authentication-algorithm"
                | "authentication-method"
                | "lifetime-seconds"
                | "protocol"
                | "destination-port"
                | "source-port"
                | "inactivity-timeout"
                | "icmp-type"
                | "version"
                | "port"
                | "ttl"
                | "loops"
                | "load-balance"
                | "local-as"
        )
    }

    fn split_attr_tail(
        prefix: &[String],
        tail: &[String],
        attr_keys: &[&str],
    ) -> Option<Vec<Vec<String>>> {
        let mut slices: Vec<&[String]> = Vec::new();
        let mut start: Option<usize> = None;
        let mut in_bracket = false;
        for (idx, tok) in tail.iter().enumerate() {
            if tok == "[" {
                in_bracket = true;
                continue;
            }
            if tok == "]" {
                in_bracket = false;
                continue;
            }
            if !in_bracket && attr_keys.contains(&tok.as_str()) {
                if let Some(prev) = start {
                    if idx > prev {
                        slices.push(&tail[prev..idx]);
                    }
                }
                start = Some(idx);
            }
        }
        if let Some(prev) = start {
            if prev < tail.len() {
                slices.push(&tail[prev..]);
            }
        }
        if slices.len() >= 2 {
            Some(
                slices
                    .into_iter()
                    .map(|s| {
                        let mut v = Vec::with_capacity(prefix.len() + s.len());
                        v.extend_from_slice(prefix);
                        v.extend_from_slice(s);
                        v
                    })
                    .collect(),
            )
        } else {
            None
        }
    }

    fn split_compound_set_tokens(tokens: &[String]) -> Option<Vec<Vec<String>>> {
        if let Some(m_idx) = tokens.iter().position(|t| t == "match") {
            if tokens.first().map(String::as_str) == Some("security") && m_idx + 2 < tokens.len()
            {
                if let Some(parts) = Self::split_attr_tail(
                    &tokens[..=m_idx],
                    &tokens[m_idx + 1..],
                    &[
                        "source-address",
                        "destination-address",
                        "application",
                        "source-port",
                        "destination-port",
                        "protocol",
                        "from-zone",
                        "to-zone",
                    ],
                ) {
                    return Some(parts);
                }
            }
        }
        if tokens.first().map(String::as_str) == Some("applications")
            && tokens.get(1).map(String::as_str) == Some("application")
            && tokens.len() > 4
        {
            let prefix_end = if tokens.get(3).map(String::as_str) == Some("term")
                && tokens.len() > 6
            {
                5
            } else {
                3
            };
            return Self::split_attr_tail(
                &tokens[..prefix_end],
                &tokens[prefix_end..],
                &[
                    "protocol",
                    "destination-port",
                    "source-port",
                    "icmp-type",
                    "icmp-code",
                    "inactivity-timeout",
                    "description",
                ],
            );
        }
        None
    }

    pub fn would_clobber_protected(&self, tokens: &[String]) -> bool {
        if let Some(parts) = Self::split_compound_set_tokens(tokens) {
            return parts.iter().any(|p| self.would_clobber_protected(p));
        }
        if self.is_path_protected(tokens) {
            return true;
        }
        let mut cur = self;
        for (i, tok) in tokens.iter().enumerate() {
            if tok == "[" {
                return false;
            }
            if i + 1 == tokens.len() && i > 0 {
                let parent = tokens[i - 1].as_str();
                if matches!(parent, "mac-limit" | "interface-mac-limit")
                    && tok.parse::<u32>().is_ok()
                {
                    if cur
                        .children
                        .iter()
                        .any(|(k, v)| k.parse::<u32>().is_ok() && v.has_protected_descendant())
                    {
                        return true;
                    }
                } else if Self::is_single_value_parent(parent)
                    && cur.children.values().any(Self::has_protected_descendant)
                {
                    return true;
                }
            }
            let Some(next) = cur.children.get(tok) else {
                break;
            };
            if next.protected {
                return true;
            }
            cur = next;
        }
        false
    }

    pub fn set(&mut self, tokens: &[String]) {
        if tokens.is_empty() || self.would_clobber_protected(tokens) {
            return;
        }
        if let Some(parts) = Self::split_compound_set_tokens(tokens) {
            for part in parts {
                self.set(&part);
            }
            return;
        }
        let mut cur = self;
        for (i, tok) in tokens.iter().enumerate() {
            if tok == "[" {
                let mut end = tokens.len();
                for (j, t) in tokens.iter().enumerate().skip(i + 1) {
                    if t == "]" {
                        end = j;
                        break;
                    }
                }
                let after_close = if end < tokens.len() { end + 1 } else { end };
                for elem in &tokens[i + 1..end] {
                    if elem == "[" || elem == "]" {
                        continue;
                    }
                    if cur.children.get(elem).is_some_and(|c| c.protected) {
                        continue;
                    }
                    cur.ensure_child_order(elem);
                    let child = cur.children.entry(elem.clone()).or_default();
                    if after_close < tokens.len() {
                        child.set(&tokens[after_close..]);
                    }
                }
                return;
            }
            if i + 1 == tokens.len() && i > 0 {
                let parent = tokens[i - 1].as_str();
                if matches!(parent, "mac-limit" | "interface-mac-limit")
                    && tok.parse::<u32>().is_ok()
                {
                    // Only overwrite sibling numeric limits so subtrees like `action shutdown` survive.
                    cur.children.retain(|k, _| k.parse::<u32>().is_err());
                    cur.child_order.retain(|k| k.parse::<u32>().is_err());
                } else if Self::is_single_value_parent(parent) {
                    cur.children.clear();
                    cur.child_order.clear();
                }
            }
            cur.ensure_child_order(tok);
            cur = cur.children.entry(tok.clone()).or_default();
        }
    }

    pub fn delete(&mut self, tokens: &[String]) -> bool {
        if tokens.is_empty() || self.is_path_or_descendant_protected(tokens) {
            return false;
        }
        self.delete_inner(tokens)
    }

    fn delete_inner(&mut self, tokens: &[String]) -> bool {
        if tokens.is_empty() {
            return false;
        }
        if tokens.len() == 1 {
            let removed = self.children.remove(&tokens[0]).is_some();
            if removed {
                self.child_order.retain(|k| k != &tokens[0]);
            }
            return removed;
        }
        if let Some(child) = self.children.get_mut(&tokens[0]) {
            let removed = child.delete_inner(&tokens[1..]);
            if child.children.is_empty() {
                self.children.remove(&tokens[0]);
                self.child_order.retain(|k| k != &tokens[0]);
            }
            return removed;
        }
        false
    }

    pub fn get_path(&self, path: &[String]) -> Option<&ConfigNode> {
        let mut cur = self;
        for seg in path {
            cur = cur.children.get(seg)?;
        }
        Some(cur)
    }

    pub fn get_path_mut(&mut self, path: &[String]) -> Option<&mut ConfigNode> {
        let mut cur = self;
        for seg in path {
            cur = cur.children.get_mut(seg)?;
        }
        Some(cur)
    }

    pub fn is_path_protected(&self, path: &[String]) -> bool {
        if self.protected {
            return true;
        }
        let mut cur = self;
        for seg in path {
            let Some(next) = cur.children.get(seg) else {
                return false;
            };
            if next.protected {
                return true;
            }
            cur = next;
        }
        false
    }

    pub fn set_protected(&mut self, path: &[String], protected: bool) -> bool {
        if path.is_empty() {
            return false;
        }
        if let Some(node) = self.get_path_mut(path) {
            node.protected = protected;
            true
        } else {
            false
        }
    }

    pub fn insert_relative(
        &mut self,
        path: &[String],
        before: bool,
        target: &str,
    ) -> Result<(), String> {
        if path.is_empty() {
            return Err("error: missing statement path for 'insert'".into());
        }
        let (parent_path, item_key) = (&path[..path.len() - 1], &path[path.len() - 1]);
        if self.is_path_protected(parent_path) || self.is_path_protected(path) {
            return Err("error: statement is protected".into());
        }
        let Some(parent) = self.get_path_mut(parent_path) else {
            return Err("warning: statement not found".into());
        };
        if !parent.children.contains_key(item_key) {
            return Err(format!("error: statement '{item_key}' not found"));
        }
        if !parent.children.contains_key(target) {
            return Err(format!("error: target statement '{target}' not found"));
        }
        if item_key == target {
            return Ok(());
        }
        // Populate child_order with all existing keys before reordering
        let all_keys: Vec<String> = parent.children.keys().cloned().collect();
        for k in all_keys {
            parent.ensure_child_order(&k);
        }
        parent.child_order.retain(|k| k != item_key);
        let pos = parent
            .child_order
            .iter()
            .position(|k| k == target)
            .unwrap_or(parent.child_order.len());
        let insert_idx = if before { pos } else { pos + 1 };
        parent.child_order.insert(insert_idx, item_key.clone());
        Ok(())
    }

    pub fn replace_pattern(
        &mut self,
        edit_path: &[String],
        old: &str,
        new: &str,
    ) -> Result<usize, String> {
        if old.is_empty() {
            return Err("error: empty search pattern".into());
        }
        if self.is_path_protected(edit_path) {
            return Err("error: cannot replace inside protected statement".into());
        }
        let Some(sub) = self.get_path_mut(edit_path) else {
            return Err("warning: statement not found".into());
        };
        if let Some(prot_key) = sub.find_protected_matching_key(old) {
            return Err(format!("error: statement '{prot_key}' is protected"));
        }
        Ok(sub.replace_pattern_recursive(old, new))
    }

    fn find_protected_matching_key(&self, pat: &str) -> Option<String> {
        for (k, c) in &self.children {
            if c.protected && (k.contains(pat) || c.has_matching_key_recursive(pat)) {
                return Some(k.clone());
            }
            if let Some(sub) = c.find_protected_matching_key(pat) {
                return Some(sub);
            }
        }
        None
    }

    fn replace_pattern_recursive(&mut self, old: &str, new: &str) -> usize {
        let mut count = 0usize;
        let ordered_keys: Vec<String> = self
            .ordered_children()
            .into_iter()
            .map(|(k, _)| k.clone())
            .collect();
        let mut new_children = BTreeMap::new();
        let mut new_order = Vec::new();
        for key in ordered_keys {
            let mut child = self.children.remove(&key).unwrap();
            count += child.replace_pattern_recursive(old, new);
            let updated_key = if key.contains(old) {
                count += 1;
                key.replace(old, new)
            } else {
                key
            };
            if !new_order.iter().any(|k| k == &updated_key) {
                new_order.push(updated_key.clone());
            }
            if let Some(existing) = new_children.get_mut(&updated_key) {
                Self::merge_nodes(existing, child);
            } else {
                new_children.insert(updated_key, child);
            }
        }
        self.children = new_children;
        self.child_order = new_order;
        count
    }

    fn has_matching_key_recursive(&self, pat: &str) -> bool {
        for (k, c) in &self.children {
            if k.contains(pat) || c.has_matching_key_recursive(pat) {
                return true;
            }
        }
        false
    }

    fn merge_nodes(dst: &mut ConfigNode, src: ConfigNode) {
        for (k, v) in src.ordered_children() {
            dst.ensure_child_order(k);
            if let Some(existing) = dst.children.get_mut(k) {
                Self::merge_nodes(existing, v.clone());
            } else {
                dst.children.insert(k.clone(), v.clone());
            }
        }
    }

    pub fn set_active(&mut self, path: &[String], active: bool) -> bool {
        if self.is_path_or_descendant_protected(path) {
            return false;
        }
        if let Some(node) = self.get_path_mut(path) {
            node.active = active;
            true
        } else {
            false
        }
    }

    pub fn annotate(&mut self, path: &[String], text: String) -> bool {
        if let Some(node) = self.get_path_mut(path) {
            node.annotation = Some(text);
            true
        } else {
            false
        }
    }

    pub fn copy_path(&mut self, src: &[String], rhs: &[String]) -> Result<(), String> {
        if src.is_empty() || rhs.is_empty() {
            return Err("error: invalid copy path".into());
        }
        let cloned = self
            .get_path(src)
            .cloned()
            .ok_or_else(|| "warning: statement not found".to_string())?;
        let dst = resolve_relative_target(src, rhs);
        if self.is_path_or_descendant_protected(&dst) {
            return Err("error: statement is protected".into());
        }
        self.insert_path(&dst, cloned);
        Ok(())
    }

    pub fn rename_path(&mut self, src: &[String], rhs: &[String]) -> Result<(), String> {
        if src.is_empty() || rhs.is_empty() {
            return Err("error: invalid rename path".into());
        }
        let dst = resolve_relative_target(src, rhs);
        if dst == src {
            return Ok(());
        }
        if self.is_path_or_descendant_protected(src) || self.is_path_or_descendant_protected(&dst) {
            return Err("error: statement is protected".into());
        }
        let cloned = self
            .get_path(src)
            .cloned()
            .ok_or_else(|| "warning: statement not found".to_string())?;
        self.insert_path(&dst, cloned);
        self.delete(src);
        Ok(())
    }

    fn insert_path(&mut self, path: &[String], node: ConfigNode) {
        if path.is_empty() {
            return;
        }
        let mut cur = self;
        for seg in &path[..path.len() - 1] {
            cur.ensure_child_order(seg);
            cur = cur.children.entry(seg.clone()).or_default();
        }
        let leaf = &path[path.len() - 1];
        cur.ensure_child_order(leaf);
        cur.children.insert(leaf.clone(), node);
    }

    pub fn render_set(&self, prefix: &[String]) -> Vec<String> {
        let mut lines = Vec::new();
        self.collect_set_lines(prefix, &mut lines);
        lines
    }

    pub fn render_active_set(&self, prefix: &[String]) -> Vec<String> {
        let mut lines = Vec::new();
        self.collect_active_set_lines(prefix, &mut lines);
        lines
    }

    fn collect_active_set_lines(&self, prefix: &[String], out: &mut Vec<String>) {
        if !self.active {
            return;
        }
        if self.children.is_empty() {
            if !prefix.is_empty() {
                let joined = prefix
                    .iter()
                    .map(|t| quote_config_token(t))
                    .collect::<Vec<_>>()
                    .join(" ");
                out.push(format!("set {joined}"));
            }
            return;
        }
        for (k, child) in self.ordered_children() {
            if !child.active {
                continue;
            }
            let mut next = prefix.to_vec();
            next.push(k.clone());
            child.collect_active_set_lines(&next, out);
        }
    }

    fn collect_set_lines(&self, prefix: &[String], out: &mut Vec<String>) {
        if self.children.is_empty() {
            if !prefix.is_empty() {
                let joined = prefix
                    .iter()
                    .map(|t| quote_config_token(t))
                    .collect::<Vec<_>>()
                    .join(" ");
                out.push(format!("set {joined}"));
                if !self.active {
                    out.push(format!("deactivate {joined}"));
                }
            }
            return;
        }
        for (k, child) in self.ordered_children() {
            let mut next = prefix.to_vec();
            next.push(k.clone());
            child.collect_set_lines(&next, out);
            if !child.active && !child.children.is_empty() {
                let joined = next
                    .iter()
                    .map(|t| quote_config_token(t))
                    .collect::<Vec<_>>()
                    .join(" ");
                out.push(format!("deactivate {joined}"));
            }
        }
    }

    pub fn render_hierarchical(&self, path: &[String]) -> String {
        let Some(node) = self.get_path(path) else {
            return String::new();
        };
        let mut out = String::new();
        Self::render_node_indented(node, 0, &mut out);
        out
    }

    pub fn render_with_inheritance(&self, path: &[String]) -> String {
        let mut expanded = self.clone();
        if let Some(groups) = self.children.get("groups").filter(|n| n.active) {
            Self::expand_apply_groups(&mut expanded, groups);
        }
        expanded.render_hierarchical(path)
    }

    fn expand_apply_groups(node: &mut ConfigNode, groups: &ConfigNode) {
        if let Some(ag) = node.children.get("apply-groups").filter(|n| n.active).cloned() {
            for (gname, gc) in ag.ordered_children() {
                if !gc.active {
                    continue;
                }
                if let Some(gnode) = groups.children.get(gname).filter(|n| n.active) {
                    Self::merge_nodes(node, gnode.clone());
                }
            }
        }
        for child in node.children.values_mut() {
            Self::expand_apply_groups(child, groups);
        }
    }

    pub fn render_xml(&self, path: &[String]) -> String {
        let Some(node) = self.get_path(path) else {
            return String::new();
        };
        let mut out = String::from("<configuration>\n");
        let mut cur = self;
        let mut wrapper_tags: Vec<(usize, String, String)> = Vec::new();
        for (idx, seg) in path.iter().enumerate() {
            cur = cur.children.get(seg).expect("path already verified");
            let mut attrs = String::new();
            if !cur.active {
                attrs.push_str(" inactive=\"inactive\"");
            }
            if cur.protected {
                attrs.push_str(" protect=\"protect\"");
            }
            let tag = sanitize_xml_tag(seg);
            let pad = "    ".repeat(idx + 1);
            out.push_str(&format!("{pad}<{tag}{attrs}>\n"));
            wrapper_tags.push((idx + 1, tag, pad));
        }
        Self::render_node_xml(node, path.len() + 1, &mut out);
        for (_, tag, pad) in wrapper_tags.into_iter().rev() {
            out.push_str(&format!("{pad}</{tag}>\n"));
        }
        out.push_str("</configuration>\n");
        out
    }

    fn render_node_xml(node: &ConfigNode, indent: usize, out: &mut String) {
        let pad = "    ".repeat(indent);
        for (k, child) in node.ordered_children() {
            let mut attrs = String::new();
            if !child.active {
                attrs.push_str(" inactive=\"inactive\"");
            }
            if child.protected {
                attrs.push_str(" protect=\"protect\"");
            }
            let tag = sanitize_xml_tag(k);
            if child.children.is_empty() {
                out.push_str(&format!("{pad}<{tag}{attrs}/>\n"));
            } else if child.children.len() == 1 {
                let (ck, cc) = child.children.iter().next().unwrap();
                if cc.children.is_empty() && cc.active && !cc.protected {
                    out.push_str(&format!("{pad}<{tag}{attrs}>{}</{tag}>\n", escape_xml(ck)));
                } else {
                    out.push_str(&format!("{pad}<{tag}{attrs}>\n"));
                    Self::render_node_xml(child, indent + 1, out);
                    out.push_str(&format!("{pad}</{tag}>\n"));
                }
            } else {
                out.push_str(&format!("{pad}<{tag}{attrs}>\n"));
                Self::render_node_xml(child, indent + 1, out);
                out.push_str(&format!("{pad}</{tag}>\n"));
            }
        }
    }

    fn render_node_indented(node: &ConfigNode, indent: usize, out: &mut String) {
        let pad = "    ".repeat(indent);
        for (k, child) in node.ordered_children() {
            if let Some(ann) = &child.annotation {
                out.push_str(&format!("{pad}/* {ann} */\n"));
            }
            let mut prefix = String::new();
            if !child.active {
                prefix.push_str("inactive: ");
            }
            if child.protected {
                prefix.push_str("protect: ");
            }
            let qk = quote_config_token(k);
            if child.children.is_empty() {
                out.push_str(&format!("{pad}{prefix}{qk};\n"));
            } else if child.children.len() == 1 {
                // Keep Junos concise leaf-pair formatting where natural
                let (ck, cc) = child.children.iter().next().unwrap();
                if cc.children.is_empty() && cc.active && !cc.protected && cc.annotation.is_none() {
                    let qck = quote_config_token(ck);
                    out.push_str(&format!("{pad}{prefix}{qk} {qck};\n"));
                } else {
                    out.push_str(&format!("{pad}{prefix}{qk} {{\n"));
                    Self::render_node_indented(child, indent + 1, out);
                    out.push_str(&format!("{pad}}}\n"));
                }
            } else {
                out.push_str(&format!("{pad}{prefix}{qk} {{\n"));
                Self::render_node_indented(child, indent + 1, out);
                out.push_str(&format!("{pad}}}\n"));
            }
        }
    }
}

fn sanitize_xml_tag(s: &str) -> String {
    let cleaned: String = s
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if cleaned.is_empty() || cleaned.chars().next().is_some_and(|c| c.is_ascii_digit()) {
        format!("item_{cleaned}")
    } else {
        cleaned
    }
}

fn escape_xml(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RollbackEntry {
    pub timestamp: String,
    pub user: String,
    pub comment: Option<String>,
    pub config: ConfigNode,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JunosConfigState {
    pub active: ConfigNode,
    pub candidate: ConfigNode,
    pub rollbacks: Vec<RollbackEntry>,
    #[serde(default)]
    pub active_commit: Option<RollbackEntry>,
    pub rescue: Option<ConfigNode>,
    pub commit_confirmed_remaining: Option<u32>,
    #[serde(default)]
    pub saved_files: BTreeMap<String, String>,
    #[serde(skip)]
    pub exclusive_lock: Option<(u64, String)>,
    #[serde(skip)]
    pub active_editors: Vec<(u64, String, String)>,
}

impl JunosConfigState {
    pub fn new_default(hostname: &str, kind: DeviceKind, os_mode: SwitchOsMode) -> Self {
        let mut active = ConfigNode::new();
        active.set(&["system".into(), "host-name".into(), hostname.into()]);
        if kind.is_switch() {
            active.set(&["vlans".into(), "default".into(), "vlan-id".into(), "1".into()]);
            let _ = os_mode;
        }
        let candidate = active.clone();
        Self {
            active,
            candidate,
            rollbacks: Vec::new(),
            active_commit: None,
            rescue: None,
            commit_confirmed_remaining: None,
            saved_files: BTreeMap::new(),
            exclusive_lock: None,
            active_editors: Vec::new(),
        }
    }

    pub fn has_uncommitted_changes(&self) -> bool {
        self.candidate != self.active
    }

    pub fn diff_candidate_vs_active(&self) -> String {
        diff_configs(&self.active, &self.candidate)
    }

    pub fn validate(&self, os_mode: SwitchOsMode, is_switch: bool) -> Result<(), String> {
        Self::validate_node(&self.candidate, os_mode, is_switch)
    }

    pub fn validate_node(
        node: &ConfigNode,
        os_mode: SwitchOsMode,
        is_switch: bool,
    ) -> Result<(), String> {
        if is_switch {
            let lines = node.render_active_set(&[]);
            for line in &lines {
                let trimmed = line.trim();
                if !trimmed.starts_with("set ") {
                    continue;
                }
                let toks: Vec<&str> = trimmed.split_whitespace().collect();
                match os_mode {
                    SwitchOsMode::Els => {
                        if trimmed.contains("family ethernet-switching port-mode ") {
                            return Err(
                                "error: 'port-mode' is Legacy Non-ELS syntax; use 'interface-mode' in Modern ELS mode (or switch OS mode to Legacy Non-ELS)."
                                    .into(),
                            );
                        }
                        if trimmed.contains("family ethernet-switching native-vlan-id ") {
                            return Err(
                                "error: 'family ethernet-switching native-vlan-id' is Legacy Non-ELS syntax; use 'set interfaces <if> native-vlan-id <vid>' in Modern ELS mode."
                                    .into(),
                            );
                        }
                        if trimmed.contains("set interfaces vlan unit ")
                            || trimmed.contains("l3-interface vlan.")
                        {
                            return Err(
                                "error: 'vlan.<unit>' SVI is Legacy Non-ELS syntax; use 'irb.<unit>' in Modern ELS mode."
                                    .into(),
                            );
                        }
                        if trimmed.starts_with("set ethernet-switching-options ") {
                            return Err(
                                "error: 'ethernet-switching-options' is Legacy Non-ELS syntax; not valid in Modern ELS mode."
                                    .into(),
                            );
                        }
                        if toks.len() >= 5
                            && toks[0] == "set"
                            && toks[1] == "vlans"
                            && toks[3] == "interface"
                        {
                            return Err(
                                "error: 'vlans <name> interface' is Legacy Non-ELS syntax; configure 'unit 0 family ethernet-switching vlan members' in Modern ELS mode."
                                    .into(),
                            );
                        }
                    }
                    SwitchOsMode::Legacy => {
                        if trimmed.contains("family ethernet-switching interface-mode ") {
                            return Err(
                                "error: 'interface-mode' is Modern ELS syntax; use 'port-mode' in Legacy Non-ELS mode (or switch OS mode to Modern ELS)."
                                    .into(),
                            );
                        }
                        if toks.len() >= 4
                            && toks[0] == "set"
                            && toks[1] == "interfaces"
                            && toks[3] == "native-vlan-id"
                        {
                            return Err(
                                "error: physical-level 'native-vlan-id' is Modern ELS syntax; use 'unit 0 family ethernet-switching native-vlan-id' in Legacy Non-ELS mode."
                                    .into(),
                            );
                        }
                        if trimmed.contains("set interfaces irb unit ")
                            || trimmed.contains("l3-interface irb.")
                        {
                            return Err(
                                "error: 'irb.<unit>' SVI is Modern ELS syntax; use 'vlan.<unit>' in Legacy Non-ELS mode."
                                    .into(),
                            );
                        }
                        if trimmed.starts_with("set switch-options ") {
                            return Err(
                                "error: 'switch-options' is Modern ELS syntax; use 'ethernet-switching-options' in Legacy Non-ELS mode."
                                    .into(),
                            );
                        }
                    }
                }
            }
        }
        validate_active_semantics(node, is_switch)
    }

    pub fn commit_check(&self, os_mode: SwitchOsMode, is_switch: bool) -> Result<String, String> {
        Self::commit_check_node(&self.candidate, os_mode, is_switch)
    }

    pub fn commit_check_node(
        node: &ConfigNode,
        os_mode: SwitchOsMode,
        is_switch: bool,
    ) -> Result<String, String> {
        Self::validate_node(node, os_mode, is_switch)?;
        Ok("configuration check succeeds".to_string())
    }

    pub fn commit(
        &mut self,
        os_mode: SwitchOsMode,
        is_switch: bool,
        user: &str,
        comment: Option<String>,
    ) -> Result<String, String> {
        Self::validate_node(&self.candidate, os_mode, is_switch)?;
        // Confirming an active `commit confirmed` with no further edits simply clears the timer.
        if self.commit_confirmed_remaining.is_some() && !self.has_uncommitted_changes() {
            self.commit_confirmed_remaining = None;
            if let Some(c) = comment {
                if let Some(ac) = &mut self.active_commit {
                    ac.comment = Some(c);
                }
            }
            return Ok("commit complete".to_string());
        }
        let next_active = self.candidate.clone();
        self.apply_commit_snapshot(next_active, user, comment, false);
        Ok("commit complete".to_string())
    }

    pub fn commit_node(
        &mut self,
        node: &ConfigNode,
        os_mode: SwitchOsMode,
        is_switch: bool,
        user: &str,
        comment: Option<String>,
        sync_shared_if_clean: bool,
    ) -> Result<String, String> {
        Self::validate_node(node, os_mode, is_switch)?;
        self.apply_commit_snapshot(node.clone(), user, comment, sync_shared_if_clean);
        Ok("commit complete".to_string())
    }

    fn apply_commit_snapshot(
        &mut self,
        next_active: ConfigNode,
        user: &str,
        comment: Option<String>,
        sync_shared_if_clean: bool,
    ) {
        let sync_shared = sync_shared_if_clean && !self.has_uncommitted_changes();
        let prev_meta = self.active_commit.as_ref();
        let prev_entry = RollbackEntry {
            timestamp: prev_meta
                .map(|m| m.timestamp.clone())
                .unwrap_or_else(|| "initial boot".to_string()),
            user: prev_meta
                .map(|m| m.user.clone())
                .unwrap_or_else(|| "lab".to_string()),
            comment: prev_meta.and_then(|m| m.comment.clone()),
            config: self.active.clone(),
        };
        self.rollbacks.insert(0, prev_entry);
        if self.rollbacks.len() > 49 {
            self.rollbacks.truncate(49);
        }
        self.active = next_active;
        if sync_shared {
            self.candidate = self.active.clone();
        }
        self.active_commit = Some(RollbackEntry {
            timestamp: format!("commit #{}", self.rollbacks.len()),
            user: user.to_string(),
            comment,
            config: self.active.clone(),
        });
        self.commit_confirmed_remaining = None;
    }

    pub fn rollback(&mut self, index: usize) -> Result<String, String> {
        if index == 0 {
            self.candidate = self.active.clone();
            return Ok("load complete".to_string());
        }
        let idx = index - 1;
        let Some(entry) = self.rollbacks.get(idx) else {
            return Err(format!("error: rollback {index} not found"));
        };
        self.candidate = entry.config.clone();
        Ok("load complete".to_string())
    }

    /// Translates switching syntax when the user toggles ELS <-> Legacy in device properties.
    pub fn migrate_switch_os_mode(&mut self, target: SwitchOsMode) {
        self.active = migrate_config_tree(&self.active, target, &[]);
        self.candidate = migrate_config_tree(&self.candidate, target, &[]);
    }
}

pub fn diff_configs(old: &ConfigNode, new: &ConfigNode) -> String {
    let old_lines: Vec<String> = old.render_set(&[]);
    let new_lines: Vec<String> = new.render_set(&[]);

    // Trim matching prefix & suffix before computing LCS on the differing span.
    let mut prefix = 0usize;
    while prefix < old_lines.len()
        && prefix < new_lines.len()
        && old_lines[prefix] == new_lines[prefix]
    {
        prefix += 1;
    }
    let mut suffix = 0usize;
    while prefix + suffix < old_lines.len()
        && prefix + suffix < new_lines.len()
        && old_lines[old_lines.len() - 1 - suffix] == new_lines[new_lines.len() - 1 - suffix]
    {
        suffix += 1;
    }

    let a = &old_lines[prefix..old_lines.len() - suffix];
    let b = &new_lines[prefix..new_lines.len() - suffix];
    if a.is_empty() && b.is_empty() {
        return String::new();
    }

    let m = a.len();
    let n = b.len();
    let mut diffs = Vec::new();
    if m.saturating_mul(n) <= 250_000 {
        let mut dp = vec![vec![0usize; n + 1]; m + 1];
        for i in (0..m).rev() {
            for j in (0..n).rev() {
                dp[i][j] = if a[i] == b[j] {
                    dp[i + 1][j + 1] + 1
                } else {
                    dp[i + 1][j].max(dp[i][j + 1])
                };
            }
        }
        let (mut i, mut j) = (0usize, 0usize);
        while i < m && j < n {
            if a[i] == b[j] {
                i += 1;
                j += 1;
            } else if dp[i + 1][j] >= dp[i][j + 1] {
                diffs.push(format!("- {}", a[i]));
                i += 1;
            } else {
                diffs.push(format!("+ {}", b[j]));
                j += 1;
            }
        }
        while i < m {
            diffs.push(format!("- {}", a[i]));
            i += 1;
        }
        while j < n {
            diffs.push(format!("+ {}", b[j]));
            j += 1;
        }
    } else {
        for line in a {
            diffs.push(format!("- {line}"));
        }
        for line in b {
            diffs.push(format!("+ {line}"));
        }
    }
    diffs.join("\n")
}

/// Compiles `device.junos.active` into live interfaces, VLANs, and static routes.
pub fn apply_junos_config(device: &mut Device) {
    let Some(junos) = device.junos.clone() else {
        return;
    };
    let active = &junos.active;

    // 1. system host-name
    if let Some(sys) = active
        .children
        .get("system")
        .filter(|n| n.active)
        .and_then(|n| n.children.get("host-name"))
        .filter(|n| n.active)
    {
        if let Some(name) = first_active_key(sys) {
            device.name = name.clone();
        }
    }

    // Reset dynamic/logical interfaces (keep physical + lo0)
    device.interfaces.retain(|k, v| !v.is_logical || k == "lo0");
    for iface in device.interfaces.values_mut() {
        iface.admin_up = true;
        iface.description.clear();
        iface.unit_description.clear();
        iface.ipv4.clear();
        iface.ipv6.clear();
        iface.filter_input = None;
        iface.filter_output = None;
        iface.filter_input_v6 = None;
        iface.filter_output_v6 = None;
        iface.routing_instance = None;
        iface.mtu = None;
        iface.speed = None;
        iface.link_mode = None;
        iface.poe_disabled = false;
        iface.proxy_arp = false;
        iface.port_mode = if device.kind.is_switch() {
            SwitchPortMode::Access { vlan_id: 1 }
        } else {
            SwitchPortMode::Routed
        };
    }

    // Pre-create LAG bundle interfaces `ae0..aeN` if configured under chassis aggregated-devices
    if let Some(ae_cnt) = active
        .get_path(&[
            "chassis".into(),
            "aggregated-devices".into(),
            "ethernet".into(),
            "device-count".into(),
        ])
        .filter(|n| n.active)
        .and_then(first_active_key)
        .and_then(|s| s.parse::<usize>().ok())
    {
        for idx in 0..ae_cnt.min(16) {
            let ae_name = format!("ae{idx}");
            let mac = MacAddr::for_interface(device.id, 100 + idx);
            let mut ae = Interface::new_logical(&ae_name, mac);
            ae.link_up = false;
            device.interfaces.insert(ae_name, ae);
        }
    }

    // 2. Parse VLANs first so name -> vlan_id lookup works for interfaces
    let mut vlans = BTreeMap::new();
    let mut vlan_name_to_id: BTreeMap<String, u16> = BTreeMap::new();
    let mut vlan_if_bindings: BTreeMap<String, Vec<u16>> = BTreeMap::new();
    if let Some(vlans_node) = active.children.get("vlans").filter(|n| n.active) {
        for (vname, vnode) in &vlans_node.children {
            if !vnode.active {
                continue;
            }
            let no_mac_learning = vnode
                .children
                .get("no-mac-learning")
                .is_some_and(|n| n.active);
            if let Some(vlist) = vnode
                .children
                .get("vlan-id-list")
                .or_else(|| vnode.children.get("vlan-range"))
                .filter(|n| n.active)
            {
                for (tok, vc) in &vlist.children {
                    if !vc.active {
                        continue;
                    }
                    if let Some((a, b)) = tok.split_once('-') {
                        if let (Ok(s), Ok(e)) = (a.parse::<u16>(), b.parse::<u16>()) {
                            for vid in s..=e.min(4094) {
                                let name = format!("{vname}_{vid}");
                                vlan_name_to_id.insert(name.clone(), vid);
                                vlans.insert(
                                    vid,
                                    VlanConfig {
                                        name,
                                        vlan_id: vid,
                                        l3_interface: None,
                                        description: String::new(),
                                        no_mac_learning,
                                    },
                                );
                            }
                        }
                    } else if let Ok(vid) = tok.parse::<u16>() {
                        let name = format!("{vname}_{vid}");
                        vlan_name_to_id.insert(name.clone(), vid);
                        vlans.insert(
                            vid,
                            VlanConfig {
                                name,
                                vlan_id: vid,
                                l3_interface: None,
                                description: String::new(),
                                no_mac_learning,
                            },
                        );
                    }
                }
            }
            let vid = vnode
                .children
                .get("vlan-id")
                .filter(|n| n.active)
                .and_then(first_active_key)
                .and_then(|s| s.parse::<u16>().ok())
                .or_else(|| if vname == "default" { Some(1) } else { None });
            if let Some(vlan_id) = vid {
                let l3_interface = vnode
                    .children
                    .get("l3-interface")
                    .filter(|n| n.active)
                    .and_then(first_active_key)
                    .cloned();
                let description = vnode
                    .children
                    .get("description")
                    .filter(|n| n.active)
                    .and_then(first_active_key)
                    .cloned()
                    .unwrap_or_default();
                if let Some(if_node) = vnode.children.get("interface").filter(|n| n.active) {
                    for (if_spec, child) in &if_node.children {
                        if !child.active {
                            continue;
                        }
                        let phys = if_spec.split('.').next().unwrap_or(if_spec).to_string();
                        let entry = vlan_if_bindings.entry(phys).or_default();
                        if !entry.contains(&vlan_id) {
                            entry.push(vlan_id);
                        }
                    }
                }
                vlan_name_to_id.insert(vname.clone(), vlan_id);
                vlans.insert(
                    vlan_id,
                    VlanConfig {
                        name: vname.clone(),
                        vlan_id,
                        l3_interface,
                        description,
                        no_mac_learning,
                    },
                );
            }
        }
    }
    if device.kind.is_switch() && !vlans.contains_key(&1) {
        vlans.insert(
            1,
            VlanConfig {
                name: "default".into(),
                vlan_id: 1,
                l3_interface: None,
                description: String::new(),
                no_mac_learning: false,
            },
        );
        vlan_name_to_id.insert("default".into(), 1);
    }
    device.vlans = vlans;

    // 3. Parse interfaces
    let mut next_mac_idx = device.interfaces.len() + 10;
    let mut eth_sw_configured: std::collections::BTreeSet<String> =
        std::collections::BTreeSet::new();
    let mut lag_members = BTreeMap::new();
    let mut vrrp_groups = Vec::new();
    if let Some(ifs_node) = active.children.get("interfaces").filter(|n| n.active) {
        for (if_name, if_node) in &ifs_node.children {
            if !if_node.active {
                continue;
            }

            // SVI: irb unit X (ELS) or vlan unit X (Legacy) or st0 tunnel unit X
            if if_name == "irb" || if_name == "vlan" || if_name == "st0" {
                if let Some(unit_node) = if_node.children.get("unit").filter(|n| n.active) {
                    for (unit_str, u_node) in &unit_node.children {
                        if !u_node.active {
                            continue;
                        }
                        let svi_name = format!("{if_name}.{unit_str}");
                        let mac = MacAddr::for_interface(device.id, next_mac_idx);
                        next_mac_idx += 1;
                        let mut svi = Interface::new_logical(&svi_name, mac);
                        svi.admin_up = !u_node.children.get("disable").is_some_and(|n| n.active);
                        svi.proxy_arp = u_node.children.get("proxy-arp").is_some_and(|n| n.active);
                        if let Some(desc) = u_node
                            .children
                            .get("description")
                            .filter(|n| n.active)
                            .and_then(first_active_key)
                        {
                            svi.description = desc.clone();
                        }
                        svi.ipv4 = parse_unit_ipv4(u_node);
                        svi.ipv6 = parse_unit_ipv6(u_node);
                        let (fi4, fo4, fi6, fo6) = parse_unit_filters(u_node);
                        svi.filter_input = fi4;
                        svi.filter_output = fo4;
                        svi.filter_input_v6 = fi6;
                        svi.filter_output_v6 = fo6;
                        vrrp_groups.extend(parse_unit_vrrp(u_node, &svi_name));
                        device.interfaces.insert(svi_name, svi);
                    }
                }
                continue;
            }

            // Ensure configured `aeX` exists even if chassis aggregated-devices wasn't explicitly set
            if if_name.starts_with("ae") && !device.interfaces.contains_key(if_name) {
                let idx = if_name[2..].parse::<usize>().unwrap_or(0);
                let mut ae =
                    Interface::new_logical(if_name, MacAddr::for_interface(device.id, 100 + idx));
                ae.link_up = false;
                device.interfaces.insert(if_name.clone(), ae);
            }

            // Physical / lo0 / aeX interface
            let Some(iface) = device.interfaces.get_mut(if_name) else {
                continue;
            };
            if if_node.children.get("disable").is_some_and(|n| n.active) {
                iface.admin_up = false;
            }
            if let Some(desc_node) = if_node.children.get("description").filter(|n| n.active) {
                if let Some(d) = first_active_key(desc_node) {
                    iface.description = d.clone();
                }
            }
            if let Some(mtu_val) = if_node
                .children
                .get("mtu")
                .filter(|n| n.active)
                .and_then(first_active_key)
                .and_then(|s| s.parse::<u16>().ok())
            {
                iface.mtu = Some(mtu_val);
            }

            let eth_opts = if_node
                .children
                .get("ether-options")
                .or_else(|| if_node.children.get("gigether-options"))
                .filter(|n| n.active);
            if let Some(eo) = eth_opts {
                if let Some(spd) = eo
                    .children
                    .get("speed")
                    .filter(|n| n.active)
                    .and_then(first_active_key)
                {
                    iface.speed = Some(spd.clone());
                }
                if let Some(lm) = eo
                    .children
                    .get("link-mode")
                    .filter(|n| n.active)
                    .and_then(first_active_key)
                {
                    iface.link_mode = Some(lm.clone());
                }
                if let Some(ae) = eo
                    .children
                    .get("802.3ad")
                    .filter(|n| n.active)
                    .and_then(first_active_key)
                {
                    lag_members.insert(if_name.clone(), ae.clone());
                }
            }

            // ELS physical-level native-vlan-id (accepts name or numeric ID)
            let phys_native_vid = if_node
                .children
                .get("native-vlan-id")
                .filter(|n| n.active)
                .and_then(first_active_key)
                .and_then(|s| resolve_vlan_token(s, &vlan_name_to_id));

            if let Some(units) = if_node.children.get("unit").filter(|n| n.active) {
                let mut router_subifs: Vec<(String, Interface)> = Vec::new();
                for (unit_id, u_node) in &units.children {
                    if !u_node.active {
                        continue;
                    }
                    if unit_id == "0" {
                        if u_node.children.get("disable").is_some_and(|n| n.active) {
                            iface.admin_up = false;
                        }
                        if u_node.children.get("proxy-arp").is_some_and(|n| n.active) {
                            iface.proxy_arp = true;
                        }
                        if let Some(desc) = u_node
                            .children
                            .get("description")
                            .filter(|n| n.active)
                            .and_then(first_active_key)
                        {
                            iface.unit_description = desc.clone();
                            if iface.description.is_empty() {
                                iface.description = desc.clone();
                            }
                        }
                    }
                    let Some(fam) = u_node.children.get("family").filter(|n| n.active) else {
                        continue;
                    };

                    if let Some(eth_sw) = fam
                        .children
                        .get("ethernet-switching")
                        .filter(|n| n.active)
                    {
                        eth_sw_configured.insert(if_name.clone());
                        let is_trunk = eth_sw
                            .children
                            .get("interface-mode")
                            .or_else(|| eth_sw.children.get("port-mode"))
                            .filter(|n| n.active)
                            .and_then(first_active_key)
                            .is_some_and(|m| m == "trunk");

                        let mut member_vids = Vec::new();
                        if let Some(vlan_n) = eth_sw.children.get("vlan").filter(|n| n.active) {
                            if let Some(members) =
                                vlan_n.children.get("members").filter(|n| n.active)
                            {
                                for (tok, m_node) in &members.children {
                                    if !m_node.active || tok == "[" || tok == "]" {
                                        continue;
                                    }
                                    if tok == "all" {
                                        for &v in device.vlans.keys() {
                                            if !member_vids.contains(&v) {
                                                member_vids.push(v);
                                            }
                                        }
                                    } else if let Some(v) =
                                        resolve_vlan_token(tok, &vlan_name_to_id)
                                    {
                                        if !member_vids.contains(&v) {
                                            member_vids.push(v);
                                        }
                                    }
                                }
                            }
                        }
                        if let Some(bound) = vlan_if_bindings.get(if_name) {
                            for &v in bound {
                                if !member_vids.contains(&v) {
                                    member_vids.push(v);
                                }
                            }
                        }
                        if member_vids.is_empty() {
                            member_vids.push(1);
                        }
                        let fam_native = eth_sw
                            .children
                            .get("native-vlan-id")
                            .filter(|n| n.active)
                            .and_then(first_active_key)
                            .and_then(|s| resolve_vlan_token(s, &vlan_name_to_id));

                        if is_trunk {
                            iface.port_mode = SwitchPortMode::Trunk {
                                allowed_vlans: member_vids,
                                native_vlan: phys_native_vid.or(fam_native),
                            };
                        } else {
                            iface.port_mode = SwitchPortMode::Access {
                                vlan_id: member_vids[0],
                            };
                        }
                    }

                    let has_inet = fam.children.get("inet").is_some_and(|n| n.active);
                    let has_inet6 = fam.children.get("inet6").is_some_and(|n| n.active);
                    if has_inet || has_inet6 {
                        let ips4 = if has_inet {
                            parse_unit_ipv4(u_node)
                        } else {
                            Vec::new()
                        };
                        let ips6 = if has_inet6 {
                            parse_unit_ipv6(u_node)
                        } else {
                            Vec::new()
                        };
                        let (fi4, fo4, fi6, fo6) = parse_unit_filters(u_node);
                        if unit_id == "0" {
                            iface.port_mode = SwitchPortMode::Routed;
                            iface.ipv4.extend(ips4);
                            iface.ipv6.extend(ips6);
                            iface.filter_input = fi4;
                            iface.filter_output = fo4;
                            iface.filter_input_v6 = fi6;
                            iface.filter_output_v6 = fo6;
                            vrrp_groups.extend(parse_unit_vrrp(u_node, if_name));
                        } else {
                            // Router-on-a-stick sub-interface (e.g. ge-0/0/0.10)
                            let sub_name = format!("{if_name}.{unit_id}");
                            let vid = u_node
                                .children
                                .get("vlan-id")
                                .filter(|n| n.active)
                                .and_then(first_active_key)
                                .and_then(|s| s.parse::<u16>().ok())
                                .or_else(|| unit_id.parse::<u16>().ok());
                            let mut sub = Interface::new_logical(&sub_name, iface.mac);
                            sub.admin_up = !u_node.children.get("disable").is_some_and(|n| n.active);
                            sub.proxy_arp = u_node.children.get("proxy-arp").is_some_and(|n| n.active);
                            if let Some(desc) = u_node
                                .children
                                .get("description")
                                .filter(|n| n.active)
                                .and_then(first_active_key)
                            {
                                sub.description = desc.clone();
                            }
                            sub.ipv4 = ips4;
                            sub.ipv6 = ips6;
                            sub.filter_input = fi4;
                            sub.filter_output = fo4;
                            sub.filter_input_v6 = fi6;
                            sub.filter_output_v6 = fo6;
                            if if_name == "lo0" {
                                sub.port_mode = SwitchPortMode::Routed;
                            } else if let Some(v) = vid {
                                sub.port_mode = SwitchPortMode::Access { vlan_id: v };
                            }
                            vrrp_groups.extend(parse_unit_vrrp(u_node, &sub_name));
                            router_subifs.push((sub_name, sub));
                        }
                    }
                }
                for (sname, sub) in router_subifs {
                    device.interfaces.insert(sname, sub);
                }
            }
        }
    }
    device.lag_members = lag_members;
    device.vrrp_groups = vrrp_groups;

    // Apply Legacy `vlans <name> interface <if.0>` bindings for ports without explicit family ethernet-switching
    if device.kind.is_switch() {
        for (phys_if, bound_vids) in vlan_if_bindings {
            if eth_sw_configured.contains(&phys_if) || bound_vids.is_empty() {
                continue;
            }
            if let Some(iface) = device.interfaces.get_mut(&phys_if) {
                if !matches!(iface.port_mode, SwitchPortMode::Routed) {
                    iface.port_mode = SwitchPortMode::Access {
                        vlan_id: bound_vids[0],
                    };
                }
            }
        }
    }

    // 4. Parse static IPv4 & IPv6 routes
    let mut routes = Vec::new();
    let mut routes_v6 = Vec::new();
    if let Some(ro_root) = active.children.get("routing-options").filter(|n| n.active) {
        if let Some(st) = ro_root.children.get("static").filter(|n| n.active) {
            routes = parse_static_routes_from_node(st);
        }
        if let Some(rib) = ro_root.children.get("rib").filter(|n| n.active) {
            if let Some(v6rib) = rib.children.get("inet6.0").filter(|n| n.active) {
                if let Some(st6) = v6rib.children.get("static").filter(|n| n.active) {
                    routes_v6 = parse_static_routes_v6_from_node(st6);
                }
            }
        }
    }
    device.static_routes = routes;
    device.static_routes_v6 = routes_v6;

    // 5. Parse firewall filters & policy-options
    let (fw4, fw6) = parse_firewall_filters_split(active);
    device.firewall_filters = fw4;
    device.firewall_filters_v6 = fw6;
    device.policy_options = parse_policy_options(active);
    device.ecmp_load_balance = active
        .get_path(&[
            "routing-options".into(),
            "forwarding-table".into(),
            "export".into(),
        ])
        .filter(|n| n.active)
        .is_some_and(|exp| {
            exp.children.iter().any(|(pname, pnode)| {
                pnode.active
                    && device
                        .policy_options
                        .statements
                        .get(pname)
                        .is_some_and(|st| st.terms.iter().any(|t| t.load_balance_per_packet))
            })
        });

    // 6. Parse routing-instances (virtual-router / vrf)
    let mut instances = BTreeMap::new();
    if let Some(ri_root) = active.children.get("routing-instances").filter(|n| n.active) {
        for (rname, rnode) in &ri_root.children {
            if !rnode.active {
                continue;
            }
            let itype = rnode
                .children
                .get("instance-type")
                .filter(|n| n.active)
                .and_then(first_active_key)
                .map(String::as_str)
                .map(|t| {
                    if t == "vrf" {
                        InstanceType::Vrf
                    } else {
                        InstanceType::VirtualRouter
                    }
                })
                .unwrap_or(InstanceType::VirtualRouter);
            let mut ifs = Vec::new();
            if let Some(ifn) = rnode.children.get("interface").filter(|n| n.active) {
                for (k, c) in &ifn.children {
                    if c.active {
                        let base = crate::protocols::security::normalize_protocol_if_name(k);
                        ifs.push(base.clone());
                        if let Some(dev_if) = device.interfaces.get_mut(&base) {
                            dev_if.routing_instance = Some(rname.clone());
                        }
                    }
                }
            }
            let rd = rnode
                .children
                .get("route-distinguisher")
                .filter(|n| n.active)
                .and_then(first_active_key)
                .cloned();
            let mut rt_imp = Vec::new();
            let mut rt_exp = Vec::new();
            if let Some(vt) = rnode.children.get("vrf-target").filter(|n| n.active) {
                for (k, c) in &vt.children {
                    if c.active && k != "import" && k != "export" {
                        rt_imp.push(k.clone());
                        rt_exp.push(k.clone());
                    }
                }
                if let Some(imp) = vt.children.get("import").filter(|n| n.active) {
                    if let Some(t) = first_active_key(imp) {
                        rt_imp.push(t.clone());
                    }
                }
                if let Some(exp) = vt.children.get("export").filter(|n| n.active) {
                    if let Some(t) = first_active_key(exp) {
                        rt_exp.push(t.clone());
                    }
                }
            }
            let ri_static = rnode
                .children
                .get("routing-options")
                .filter(|n| n.active)
                .and_then(|n| n.children.get("static"))
                .filter(|n| n.active)
                .map(parse_static_routes_from_node)
                .unwrap_or_default();

            instances.insert(
                rname.clone(),
                RoutingInstance {
                    name: rname.clone(),
                    instance_type: itype,
                    interfaces: ifs,
                    route_distinguisher: rd,
                    vrf_import_targets: rt_imp,
                    vrf_export_targets: rt_exp,
                    static_routes: ri_static,
                },
            );
        }
    }
    device.routing_instances = instances;

    // 7. Parse security zones, address-books, applications, policies, NAT, screen, IKE/IPsec
    let (nat_rules, nat_pools) = parse_nat_rules_and_pools(active);
    device.nat_rules = nat_rules;
    let prev_sessions = std::mem::take(&mut device.security.flow_sessions);
    let prev_next_sid = device.security.next_session_id;
    let prev_dnat_rev = std::mem::take(&mut device.security.dnat_reverse);
    let prev_logs = std::mem::take(&mut device.security.security_logs);
    let mut new_sec = parse_security_state(active);
    new_sec.nat_pools = nat_pools;
    new_sec.flow_sessions = prev_sessions;
    new_sec.next_session_id = prev_next_sid;
    new_sec.dnat_reverse = prev_dnat_rev;
    new_sec.security_logs = prev_logs;
    // Ensure st0.<n> interfaces bound to IPsec VPNs exist even if not declared under [edit interfaces]
    for vpn in new_sec.ipsec_vpns.values() {
        if let Some(bind_if) = &vpn.bind_interface {
            if bind_if.starts_with("st0.") && !device.interfaces.contains_key(bind_if) {
                let mac = MacAddr::for_interface(device.id, next_mac_idx);
                next_mac_idx += 1;
                let mut st = Interface::new_logical(bind_if, mac);
                st.link_up = false;
                device.interfaces.insert(bind_if.clone(), st);
            }
        }
    }
    for (rname, ri) in &device.routing_instances {
        for ifn in &ri.interfaces {
            if let Some(dev_if) = device.interfaces.get_mut(ifn) {
                if dev_if.routing_instance.is_none() {
                    dev_if.routing_instance = Some(rname.clone());
                }
            }
        }
    }
    device.security = new_sec;

    // 8. Parse Port Security & 802.1X & DHCP server/relay & PoE
    device.port_security = parse_port_security(active);
    device.dot1x_ports = parse_dot1x_ports(active);
    device.junos_dhcp_pools = parse_junos_dhcp_pools(active);
    device.dhcp_relay = parse_dhcp_relay(active);

    if let Some(poe_ifs) = active
        .get_path(&["poe".into(), "interface".into()])
        .filter(|n| n.active)
    {
        for (if_spec, inode) in &poe_ifs.children {
            if !inode.active || !inode.children.get("disable").is_some_and(|n| n.active) {
                continue;
            }
            if if_spec == "all" {
                for iface in device.interfaces.values_mut() {
                    if !iface.is_logical {
                        iface.poe_disabled = true;
                    }
                }
            } else {
                let phys = if_spec.split('.').next().unwrap_or(if_spec);
                if let Some(iface) = device.interfaces.get_mut(phys) {
                    iface.poe_disabled = true;
                }
            }
        }
    }
}

fn parse_static_routes_from_node(st: &ConfigNode) -> Vec<StaticRoute> {
    let mut routes = Vec::new();
    let Some(ro) = st.children.get("route").filter(|n| n.active) else {
        return routes;
    };
    for (prefix_str, rnode) in &ro.children {
        if !rnode.active {
            continue;
        }
        let Ok(prefix) = prefix_str.parse::<Ipv4Cidr>() else {
            continue;
        };
        let pref = rnode
            .children
            .get("preference")
            .filter(|n| n.active)
            .and_then(first_active_key)
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(5);

        if let Some(nh_node) = rnode.children.get("next-hop").filter(|n| n.active) {
            for (nh_str, nh_child) in &nh_node.children {
                if !nh_child.active {
                    continue;
                }
                if let Ok(ip) = nh_str.parse::<Ipv4Addr>() {
                    routes.push(StaticRoute {
                        prefix,
                        next_hop: RouteNextHop::Ip(ip),
                        preference: pref,
                    });
                } else if !nh_str.is_empty() {
                    routes.push(StaticRoute {
                        prefix,
                        next_hop: RouteNextHop::Interface(nh_str.clone()),
                        preference: pref,
                    });
                }
            }
        }
        if rnode.children.get("discard").is_some_and(|n| n.active) {
            routes.push(StaticRoute {
                prefix,
                next_hop: RouteNextHop::Discard,
                preference: pref,
            });
        }
        if rnode.children.get("reject").is_some_and(|n| n.active) {
            routes.push(StaticRoute {
                prefix,
                next_hop: RouteNextHop::Reject,
                preference: pref,
            });
        }
        if let Some(qnh_node) = rnode
            .children
            .get("qualified-next-hop")
            .filter(|n| n.active)
        {
            for (ip_str, qnode) in &qnh_node.children {
                if !qnode.active {
                    continue;
                }
                if let Ok(ip) = ip_str.parse::<Ipv4Addr>() {
                    let qpref = qnode
                        .children
                        .get("preference")
                        .filter(|n| n.active)
                        .and_then(first_active_key)
                        .and_then(|s| s.parse::<u32>().ok())
                        .unwrap_or(5);
                    routes.push(StaticRoute {
                        prefix,
                        next_hop: RouteNextHop::Ip(ip),
                        preference: qpref,
                    });
                }
            }
        }
    }
    routes
}

fn parse_static_routes_v6_from_node(st: &ConfigNode) -> Vec<StaticRouteV6> {
    let mut routes = Vec::new();
    let Some(ro) = st.children.get("route").filter(|n| n.active) else {
        return routes;
    };
    for (prefix_str, rnode) in &ro.children {
        if !rnode.active {
            continue;
        }
        let Ok(prefix) = prefix_str.parse::<Ipv6Cidr>() else {
            continue;
        };
        let pref = rnode
            .children
            .get("preference")
            .filter(|n| n.active)
            .and_then(first_active_key)
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(5);

        if let Some(nh_node) = rnode.children.get("next-hop").filter(|n| n.active) {
            for (nh_str, nh_child) in &nh_node.children {
                if !nh_child.active {
                    continue;
                }
                if let Ok(ip) = nh_str.parse::<Ipv6Addr>() {
                    routes.push(StaticRouteV6 {
                        prefix,
                        next_hop: RouteNextHopV6::Ip(ip),
                        preference: pref,
                    });
                }
            }
        }
        if rnode.children.get("discard").is_some_and(|n| n.active) {
            routes.push(StaticRouteV6 {
                prefix,
                next_hop: RouteNextHopV6::Discard,
                preference: pref,
            });
        }
        if rnode.children.get("reject").is_some_and(|n| n.active) {
            routes.push(StaticRouteV6 {
                prefix,
                next_hop: RouteNextHopV6::Reject,
                preference: pref,
            });
        }
    }
    routes
}

fn parse_unit_filters(
    unit_node: &ConfigNode,
) -> (Option<String>, Option<String>, Option<String>, Option<String>) {
    let mut in4 = None;
    let mut out4 = None;
    let mut in6 = None;
    let mut out6 = None;
    if let Some(fam) = unit_node.children.get("family").filter(|n| n.active) {
        if let Some(flt) = fam
            .children
            .get("inet")
            .filter(|n| n.active)
            .and_then(|n| n.children.get("filter"))
            .filter(|n| n.active)
        {
            if let Some(f) = flt
                .children
                .get("input")
                .filter(|n| n.active)
                .and_then(first_active_key)
            {
                in4 = Some(f.clone());
            }
            if let Some(f) = flt
                .children
                .get("output")
                .filter(|n| n.active)
                .and_then(first_active_key)
            {
                out4 = Some(f.clone());
            }
        }
        if let Some(flt) = fam
            .children
            .get("inet6")
            .filter(|n| n.active)
            .and_then(|n| n.children.get("filter"))
            .filter(|n| n.active)
        {
            if let Some(f) = flt
                .children
                .get("input")
                .filter(|n| n.active)
                .and_then(first_active_key)
            {
                in6 = Some(f.clone());
            }
            if let Some(f) = flt
                .children
                .get("output")
                .filter(|n| n.active)
                .and_then(first_active_key)
            {
                out6 = Some(f.clone());
            }
        }
    }
    (in4, out4, in6, out6)
}

fn parse_unit_vrrp(unit_node: &ConfigNode, if_name: &str) -> Vec<VrrpGroupState> {
    let mut out = Vec::new();
    let Some(addr_n) = unit_node
        .children
        .get("family")
        .filter(|n| n.active)
        .and_then(|n| n.children.get("inet"))
        .filter(|n| n.active)
        .and_then(|n| n.children.get("address"))
        .filter(|n| n.active)
    else {
        return out;
    };
    for (cidr_str, cnode) in &addr_n.children {
        if !cnode.active {
            continue;
        }
        let Ok(local_cidr) = cidr_str.parse::<Ipv4Cidr>() else {
            continue;
        };
        let Some(vg) = cnode.children.get("vrrp-group").filter(|n| n.active) else {
            continue;
        };
        for (gid_str, gnode) in &vg.children {
            if !gnode.active {
                continue;
            }
            let Ok(gid) = gid_str.parse::<u8>() else {
                continue;
            };
            let Some(vip) = gnode
                .children
                .get("virtual-address")
                .filter(|n| n.active)
                .and_then(first_active_key)
                .and_then(|s| s.parse::<Ipv4Addr>().ok())
            else {
                continue;
            };
            let prio = gnode
                .children
                .get("priority")
                .filter(|n| n.active)
                .and_then(first_active_key)
                .and_then(|s| s.parse::<u8>().ok())
                .unwrap_or(100);
            out.push(VrrpGroupState {
                interface: if_name.to_string(),
                group_id: gid,
                virtual_ip: vip,
                virtual_mac: MacAddr([0x00, 0x00, 0x5e, 0x00, 0x01, gid]),
                priority: prio,
                is_master: true,
                master_ip: local_cidr.addr,
            });
        }
    }
    out
}

fn parse_port_security(active: &ConfigNode) -> BTreeMap<String, PortSecurityConfig> {
    let mut map = BTreeMap::new();
    // Legacy: `ethernet-switching-options secure-access-port interface <if> mac-limit <n>`
    if let Some(ifs) = active
        .get_path(&[
            "ethernet-switching-options".into(),
            "secure-access-port".into(),
            "interface".into(),
        ])
        .filter(|n| n.active)
    {
        for (if_spec, inode) in &ifs.children {
            if !inode.active {
                continue;
            }
            let phys = if_spec.split('.').next().unwrap_or(if_spec).to_string();
            let mac_limit = inode
                .children
                .get("mac-limit")
                .filter(|n| n.active)
                .and_then(first_active_key)
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(1);
            let shutdown_on_violation = inode
                .get_path(&["mac-limit".into(), "action".into(), "shutdown".into()])
                .is_some_and(|n| n.active);
            let static_macs = BTreeMap::new();
            let mut allowed_macs = BTreeSet::new();
            if let Some(sm) = inode
                .children
                .get("static-mac")
                .or_else(|| inode.children.get("allowed-mac"))
                .filter(|n| n.active)
            {
                for (mac_s, mc) in &sm.children {
                    if !mc.active {
                        continue;
                    }
                    if let Ok(mac) = mac_s.parse::<MacAddr>() {
                        allowed_macs.insert(mac);
                    }
                }
            }
            map.insert(
                phys,
                PortSecurityConfig {
                    mac_limit,
                    shutdown_on_violation,
                    static_macs,
                    allowed_macs,
                },
            );
        }
    }
    // ELS: `switch-options interface <if> interface-mac-limit <n> [packet-action shutdown]`
    if let Some(ifs) = active
        .get_path(&["switch-options".into(), "interface".into()])
        .filter(|n| n.active)
    {
        for (if_spec, inode) in &ifs.children {
            if !inode.active {
                continue;
            }
            let phys = if_spec.split('.').next().unwrap_or(if_spec).to_string();
            let iml_node = inode.children.get("interface-mac-limit").filter(|n| n.active);
            let lim = iml_node
                .and_then(|n| {
                    n.children
                        .iter()
                        .find(|(k, c)| c.active && k.parse::<usize>().is_ok())
                        .and_then(|(k, _)| k.parse::<usize>().ok())
                });
            let shutdown_on_violation = iml_node
                .and_then(|n| n.children.get("packet-action"))
                .or_else(|| inode.children.get("packet-action"))
                .filter(|n| n.active)
                .is_some_and(|n| n.children.get("shutdown").is_some_and(|s| s.active));
            if lim.is_some() || shutdown_on_violation {
                map.insert(
                    phys,
                    PortSecurityConfig {
                        mac_limit: lim.unwrap_or(1),
                        shutdown_on_violation,
                        static_macs: BTreeMap::new(),
                        allowed_macs: BTreeSet::new(),
                    },
                );
            }
        }
    }
    map
}

fn parse_dot1x_ports(active: &ConfigNode) -> BTreeMap<String, Dot1xPortState> {
    let mut out = BTreeMap::new();
    let Some(ifs) = active
        .get_path(&[
            "protocols".into(),
            "dot1x".into(),
            "authenticator".into(),
            "interface".into(),
        ])
        .filter(|n| n.active)
    else {
        return out;
    };
    for (if_spec, inode) in &ifs.children {
        if !inode.active {
            continue;
        }
        let phys = if_spec.split('.').next().unwrap_or(if_spec).to_string();
        out.insert(
            phys,
            Dot1xPortState {
                enabled: true,
                authenticated_macs: BTreeMap::new(),
            },
        );
    }
    out
}

fn parse_junos_dhcp_pools(active: &ConfigNode) -> Vec<JunosDhcpPool> {
    let mut pools = Vec::new();
    let Some(pnode_root) = active
        .get_path(&["access".into(), "address-assignment".into(), "pool".into()])
        .filter(|n| n.active)
    else {
        return pools;
    };
    for (pname, pnode) in &pnode_root.children {
        if !pnode.active {
            continue;
        }
        let Some(inet) = pnode
            .children
            .get("family")
            .filter(|n| n.active)
            .and_then(|n| n.children.get("inet"))
            .filter(|n| n.active)
        else {
            continue;
        };
        let Some(network) = inet
            .children
            .get("network")
            .filter(|n| n.active)
            .and_then(first_active_key)
            .and_then(|s| s.parse::<Ipv4Cidr>().ok())
        else {
            continue;
        };
        let mut low = Ipv4Addr::from(network.network_u32() + 10);
        let mut high = Ipv4Addr::from(network.network_u32() + 200);
        if let Some(range) = inet.children.get("range").filter(|n| n.active) {
            if let Some(rnode) = range.children.values().find(|n| n.active) {
                if let Some(l) = rnode
                    .children
                    .get("low")
                    .filter(|n| n.active)
                    .and_then(first_active_key)
                    .and_then(|s| s.parse::<Ipv4Addr>().ok())
                {
                    low = l;
                }
                if let Some(h) = rnode
                    .children
                    .get("high")
                    .filter(|n| n.active)
                    .and_then(first_active_key)
                    .and_then(|s| s.parse::<Ipv4Addr>().ok())
                {
                    high = h;
                }
            }
        }
        let attrs = inet.children.get("dhcp-attributes").filter(|n| n.active);
        let router = attrs
            .and_then(|a| a.children.get("router"))
            .filter(|n| n.active)
            .and_then(first_active_key)
            .and_then(|s| s.parse::<Ipv4Addr>().ok());
        let dns = attrs
            .and_then(|a| a.children.get("name-server"))
            .filter(|n| n.active)
            .and_then(first_active_key)
            .and_then(|s| s.parse::<Ipv4Addr>().ok());
        pools.push(JunosDhcpPool {
            name: pname.clone(),
            network,
            low,
            high,
            router,
            dns,
        });
    }
    // Also parse legacy `system services dhcp pool <cidr>` for backwards compatibility
    if let Some(legacy_pools) = active
        .get_path(&["system".into(), "services".into(), "dhcp".into(), "pool".into()])
        .filter(|n| n.active)
    {
        for (cidr_str, pnode) in &legacy_pools.children {
            if !pnode.active {
                continue;
            }
            let Ok(network) = cidr_str.parse::<Ipv4Cidr>() else {
                continue;
            };
            let mut low = Ipv4Addr::from(network.network_u32() + 10);
            let mut high = Ipv4Addr::from(network.network_u32() + 200);
            if let Some(ar) = pnode.children.get("address-range").filter(|n| n.active) {
                if let Some(l) = ar
                    .children
                    .get("low")
                    .filter(|n| n.active)
                    .and_then(first_active_key)
                    .and_then(|s| s.parse::<Ipv4Addr>().ok())
                {
                    low = l;
                }
                if let Some(h) = ar
                    .children
                    .get("high")
                    .filter(|n| n.active)
                    .and_then(first_active_key)
                    .and_then(|s| s.parse::<Ipv4Addr>().ok())
                {
                    high = h;
                }
            }
            let router = pnode
                .children
                .get("router")
                .filter(|n| n.active)
                .and_then(first_active_key)
                .and_then(|s| s.parse::<Ipv4Addr>().ok());
            let dns = pnode
                .children
                .get("name-server")
                .filter(|n| n.active)
                .and_then(first_active_key)
                .and_then(|s| s.parse::<Ipv4Addr>().ok());
            pools.push(JunosDhcpPool {
                name: format!("legacy-{cidr_str}"),
                network,
                low,
                high,
                router,
                dns,
            });
        }
    }
    pools
}

fn parse_dhcp_relay(active: &ConfigNode) -> Option<DhcpRelayConfig> {
    let relay = active
        .get_path(&["forwarding-options".into(), "dhcp-relay".into()])
        .filter(|n| n.active)?;
    let mut server_ips = Vec::new();
    if let Some(sg) = relay.children.get("server-group").filter(|n| n.active) {
        for gnode in sg.children.values().filter(|n| n.active) {
            for (k, c) in &gnode.children {
                if !c.active {
                    continue;
                }
                if let Ok(ip) = k.parse::<Ipv4Addr>() {
                    server_ips.push(ip);
                }
            }
        }
    }
    let mut interfaces = Vec::new();
    if let Some(grps) = relay.children.get("group").filter(|n| n.active) {
        for gnode in grps.children.values().filter(|n| n.active) {
            if let Some(ifs) = gnode.children.get("interface").filter(|n| n.active) {
                for (k, c) in &ifs.children {
                    if !c.active {
                        continue;
                    }
                    let normalized = if k.starts_with("irb.") || k.starts_with("vlan.") {
                        k.clone()
                    } else {
                        k.strip_suffix(".0").unwrap_or(k).to_string()
                    };
                    interfaces.push(normalized);
                }
            }
        }
    }
    if server_ips.is_empty() {
        return None;
    }
    Some(DhcpRelayConfig {
        server_ips,
        interfaces,
    })
}

fn first_active_key(node: &ConfigNode) -> Option<&String> {
    node.children
        .iter()
        .find(|(_, child)| child.active)
        .map(|(k, _)| k)
}

fn resolve_relative_target(src: &[String], rhs: &[String]) -> Vec<String> {
    if rhs.len() < src.len() {
        let mut out = src[..src.len() - rhs.len()].to_vec();
        out.extend(rhs.iter().cloned());
        out
    } else {
        rhs.to_vec()
    }
}

fn resolve_vlan_token(tok: &str, vlan_name_to_id: &BTreeMap<String, u16>) -> Option<u16> {
    tok.parse::<u16>()
        .ok()
        .or_else(|| vlan_name_to_id.get(tok).copied())
}

fn parse_unit_ips<T: std::str::FromStr>(unit_node: &ConfigNode, family: &str) -> Vec<T> {
    let mut ips = Vec::new();
    if let Some(addr_node) = unit_node
        .children
        .get("family")
        .filter(|n| n.active)
        .and_then(|n| n.children.get(family))
        .filter(|n| n.active)
        .and_then(|n| n.children.get("address"))
        .filter(|n| n.active)
    {
        for (cidr_str, c_node) in &addr_node.children {
            if !c_node.active {
                continue;
            }
            if let Ok(cidr) = cidr_str.parse::<T>() {
                ips.push(cidr);
            }
        }
    }
    ips
}

fn parse_unit_ipv4(unit_node: &ConfigNode) -> Vec<Ipv4Cidr> {
    parse_unit_ips(unit_node, "inet")
}

fn parse_unit_ipv6(unit_node: &ConfigNode) -> Vec<Ipv6Cidr> {
    parse_unit_ips(unit_node, "inet6")
}

fn quote_config_token(tok: &str) -> String {
    if tok.is_empty()
        || tok
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, '"' | '{' | '}' | ';' | '[' | ']'))
    {
        format!("\"{}\"", tok.replace('"', "\\\""))
    } else {
        tok.to_string()
    }
}

fn translate_svi_token(tok: &str, target: SwitchOsMode) -> String {
    match target {
        SwitchOsMode::Els => {
            if let Some(rest) = tok.strip_prefix("vlan.") {
                format!("irb.{rest}")
            } else {
                tok.to_string()
            }
        }
        SwitchOsMode::Legacy => {
            if let Some(rest) = tok.strip_prefix("irb.") {
                format!("vlan.{rest}")
            } else {
                tok.to_string()
            }
        }
    }
}

fn migrate_config_tree(node: &ConfigNode, target: SwitchOsMode, path: &[String]) -> ConfigNode {
    let mut out = ConfigNode {
        children: BTreeMap::new(),
        active: node.active,
        annotation: node.annotation.clone(),
        child_order: Vec::new(),
        protected: node.protected,
    };
    for (k, child) in node.ordered_children() {
        let mut child_path = path.to_vec();
        child_path.push(k.clone());
        let mut migrated = migrate_config_tree(child, target, &child_path);

        let new_key = match (target, path) {
            (SwitchOsMode::Els, []) if k == "ethernet-switching-options" => {
                "switch-options".to_string()
            }
            (SwitchOsMode::Legacy, []) if k == "switch-options" => {
                "ethernet-switching-options".to_string()
            }
            (SwitchOsMode::Els, [p0]) if p0 == "interfaces" && k == "vlan" => "irb".to_string(),
            (SwitchOsMode::Legacy, [p0]) if p0 == "interfaces" && k == "irb" => "vlan".to_string(),
            (SwitchOsMode::Els, [.., p_fam]) if p_fam == "ethernet-switching" && k == "port-mode" => {
                "interface-mode".to_string()
            }
            (SwitchOsMode::Legacy, [.., p_fam])
                if p_fam == "ethernet-switching" && k == "interface-mode" =>
            {
                "port-mode".to_string()
            }
            _ => translate_svi_token(k, target),
        };

        // Handle physical vs ethernet-switching native-vlan-id relocation on `interfaces <if>`
        if child_path.len() == 2 && child_path[0] == "interfaces" {
            match target {
                SwitchOsMode::Els => {
                    if let Some(u0) = migrated.children.get_mut("unit").and_then(|u| u.children.get_mut("0")) {
                        if let Some(eth) = u0
                            .children
                            .get_mut("family")
                            .and_then(|f| f.children.get_mut("ethernet-switching"))
                        {
                            if let Some(nv) = eth.children.remove("native-vlan-id") {
                                eth.child_order.retain(|x| x != "native-vlan-id");
                                migrated.ensure_child_order("native-vlan-id");
                                migrated.children.insert("native-vlan-id".to_string(), nv);
                            }
                        }
                    }
                }
                SwitchOsMode::Legacy => {
                    if let Some(nv) = migrated.children.remove("native-vlan-id") {
                        migrated.child_order.retain(|x| x != "native-vlan-id");
                        migrated.ensure_child_order("unit");
                        let uroot = migrated.children.entry("unit".into()).or_default();
                        uroot.ensure_child_order("0");
                        let u0 = uroot.children.entry("0".into()).or_default();
                        u0.ensure_child_order("family");
                        let fam = u0.children.entry("family".into()).or_default();
                        fam.ensure_child_order("ethernet-switching");
                        let eth = fam.children.entry("ethernet-switching".into()).or_default();
                        eth.ensure_child_order("native-vlan-id");
                        eth.children.insert("native-vlan-id".to_string(), nv);
                    }
                }
            }
        }

        out.ensure_child_order(&new_key);
        out.children.insert(new_key, migrated);
    }
    out
}

fn validate_active_semantics(root: &ConfigNode, _is_switch: bool) -> Result<(), String> {
    // 1. Validate VLAN IDs (`1..=4094`) and collect defined VLAN names
    let mut defined_vlans = BTreeSet::new();
    defined_vlans.insert("default".to_string());
    if let Some(vlans) = root.children.get("vlans").filter(|n| n.active) {
        for (vname, vnode) in &vlans.children {
            if !vnode.active {
                continue;
            }
            defined_vlans.insert(vname.clone());
            if let Some(vid_n) = vnode.children.get("vlan-id").filter(|n| n.active) {
                if let Some(vid_s) = first_active_key(vid_n) {
                    let vid = vid_s.parse::<u16>().map_err(|_| {
                        format!("error: invalid vlan-id '{vid_s}' under vlans {vname}")
                    })?;
                    if !(1..=4094).contains(&vid) {
                        return Err(format!(
                            "error: vlan-id {vid} out of range (1..4094) under vlans {vname}"
                        ));
                    }
                }
            }
        }
    }

    // Collect defined firewall filters (`v4` & `v6`) and policy-statements
    let mut defined_filters_v4 = BTreeSet::new();
    let mut defined_filters_v6 = BTreeSet::new();
    if let Some(fw) = root.children.get("firewall").filter(|n| n.active) {
        if let Some(f4) = fw.get_path(&["family".into(), "inet".into(), "filter".into()]).filter(|n| n.active) {
            for (fname, fnode) in &f4.children {
                if fnode.active {
                    defined_filters_v4.insert(fname.clone());
                }
            }
        }
        if let Some(f6) = fw.get_path(&["family".into(), "inet6".into(), "filter".into()]).filter(|n| n.active) {
            for (fname, fnode) in &f6.children {
                if fnode.active {
                    defined_filters_v6.insert(fname.clone());
                }
            }
        }
    }
    let mut defined_policies = BTreeSet::new();
    if let Some(ps) = root
        .get_path(&["policy-options".into(), "policy-statement".into()])
        .filter(|n| n.active)
    {
        for (pname, pnode) in &ps.children {
            if pnode.active {
                defined_policies.insert(pname.clone());
            }
        }
    }

    // 2. Validate interfaces: IPv4/IPv6 CIDRs, filter references, and switch VLAN member refs
    if let Some(ifs) = root.children.get("interfaces").filter(|n| n.active) {
        for (if_name, if_node) in &ifs.children {
            if !if_node.active {
                continue;
            }
            if let Some(units) = if_node.children.get("unit").filter(|n| n.active) {
                for (uid, u_node) in &units.children {
                    if !u_node.active {
                        continue;
                    }
                    let Some(fam) = u_node.children.get("family").filter(|n| n.active) else {
                        continue;
                    };
                    if let Some(inet) = fam.children.get("inet").filter(|n| n.active) {
                        if let Some(addrs) = inet.children.get("address").filter(|n| n.active) {
                            for (cidr_s, cnode) in &addrs.children {
                                if cnode.active && cidr_s.parse::<Ipv4Cidr>().is_err() {
                                    return Err(format!(
                                        "error: invalid IPv4 CIDR '{cidr_s}' on {if_name}.{uid}"
                                    ));
                                }
                            }
                        }
                        if let Some(flt) = inet.children.get("filter").filter(|n| n.active) {
                            for dir in ["input", "output"] {
                                if let Some(fname) = flt
                                    .children
                                    .get(dir)
                                    .filter(|n| n.active)
                                    .and_then(first_active_key)
                                {
                                    if !defined_filters_v4.contains(fname) {
                                        return Err(format!(
                                            "error: firewall filter '{fname}' referenced on {if_name}.{uid} is not defined under 'firewall family inet filter'"
                                        ));
                                    }
                                }
                            }
                        }
                    }
                    if let Some(inet6) = fam.children.get("inet6").filter(|n| n.active) {
                        if let Some(addrs) = inet6.children.get("address").filter(|n| n.active) {
                            for (cidr_s, cnode) in &addrs.children {
                                if cnode.active && cidr_s.parse::<Ipv6Cidr>().is_err() {
                                    return Err(format!(
                                        "error: invalid IPv6 CIDR '{cidr_s}' on {if_name}.{uid}"
                                    ));
                                }
                            }
                        }
                        if let Some(flt) = inet6.children.get("filter").filter(|n| n.active) {
                            for dir in ["input", "output"] {
                                if let Some(fname) = flt
                                    .children
                                    .get(dir)
                                    .filter(|n| n.active)
                                    .and_then(first_active_key)
                                {
                                    if !defined_filters_v6.contains(fname) {
                                        return Err(format!(
                                            "error: IPv6 firewall filter '{fname}' referenced on {if_name}.{uid} is not defined under 'firewall family inet6 filter'"
                                        ));
                                    }
                                }
                            }
                        }
                    }
                    if let Some(eth) = fam.children.get("ethernet-switching").filter(|n| n.active) {
                        if let Some(members) = eth
                            .get_path(&["vlan".into(), "members".into()])
                            .filter(|n| n.active)
                        {
                            for (mname, mnode) in &members.children {
                                if !mnode.active || mname == "all" {
                                    continue;
                                }
                                let is_valid_id = mname
                                    .parse::<u16>()
                                    .is_ok_and(|v| (1..=4094).contains(&v));
                                if !is_valid_id && !defined_vlans.contains(mname) {
                                    return Err(format!(
                                        "error: VLAN '{mname}' referenced on {if_name}.{uid} is not defined under [edit vlans]"
                                    ));
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // 3. Validate routing-options static routes
    if let Some(ro) = root.children.get("routing-options").filter(|n| n.active) {
        if let Some(st) = ro.children.get("static").filter(|n| n.active) {
            if let Some(routes) = st.children.get("route").filter(|n| n.active) {
                for (pfx, rnode) in &routes.children {
                    if !rnode.active {
                        continue;
                    }
                    if pfx.parse::<Ipv4Cidr>().is_err() {
                        return Err(format!("error: invalid IPv4 static route prefix '{pfx}'"));
                    }
                    if let Some(nh) = rnode.children.get("next-hop").filter(|n| n.active) {
                        for (nh_s, nhc) in &nh.children {
                            if !nhc.active {
                                continue;
                            }
                            if nh_s.parse::<Ipv4Addr>().is_err() {
                                let is_if_nh = nh_s.starts_with("st0.")
                                    || nh_s.starts_with("ge-")
                                    || nh_s.starts_with("xe-")
                                    || nh_s.starts_with("et-")
                                    || nh_s.starts_with("irb.")
                                    || nh_s.starts_with("vlan.")
                                    || nh_s.starts_with("ae")
                                    || nh_s == "lo0"
                                    || nh_s.starts_with("lo0.")
                                    || root
                                        .get_path(&["interfaces".into(), nh_s.split('.').next().unwrap_or(nh_s).into()])
                                        .is_some_and(|n| n.active);
                                if !is_if_nh {
                                    return Err(format!(
                                        "error: invalid IPv4 next-hop '{nh_s}' for static route {pfx}"
                                    ));
                                }
                            }
                        }
                    }
                }
            }
        }
        if let Some(routes6) = ro
            .get_path(&["rib".into(), "inet6.0".into(), "static".into(), "route".into()])
            .filter(|n| n.active)
        {
            for (pfx, rnode) in &routes6.children {
                if !rnode.active {
                    continue;
                }
                if pfx.parse::<Ipv6Cidr>().is_err() {
                    return Err(format!("error: invalid IPv6 static route prefix '{pfx}'"));
                }
                if let Some(nh) = rnode.children.get("next-hop").filter(|n| n.active) {
                    for (nh_s, nhc) in &nh.children {
                        if nhc.active && nh_s.parse::<Ipv6Addr>().is_err() {
                            return Err(format!(
                                "error: invalid IPv6 next-hop '{nh_s}' for static route {pfx}"
                            ));
                        }
                    }
                }
            }
        }
    }

    // 4. Validate BGP requires autonomous-system and valid policy references
    let has_global_as = root
        .get_path(&["routing-options".into(), "autonomous-system".into()])
        .filter(|n| n.active)
        .and_then(first_active_key)
        .and_then(|s| s.parse::<u32>().ok())
        .is_some();
    if let Some(bgp) = root
        .get_path(&["protocols".into(), "bgp".into()])
        .filter(|n| n.active)
    {
        if !bgp.children.get("disable").is_some_and(|n| n.active) {
            if let Some(groups) = bgp.children.get("group").filter(|n| n.active) {
                for (gname, gnode) in &groups.children {
                    if !gnode.active {
                        continue;
                    }
                    let has_local_as = gnode
                        .children
                        .get("local-as")
                        .filter(|n| n.active)
                        .and_then(first_active_key)
                        .and_then(|s| s.parse::<u32>().ok())
                        .is_some();
                    if !has_global_as && !has_local_as {
                        return Err(format!(
                            "error: BGP group '{gname}' requires 'routing-options autonomous-system' (or group 'local-as')"
                        ));
                    }
                    for dir in ["export", "import"] {
                        if let Some(pols) = gnode.children.get(dir).filter(|n| n.active) {
                            for (pname, pnode) in &pols.children {
                                if pnode.active && !defined_policies.contains(pname) {
                                    return Err(format!(
                                        "error: BGP {dir} policy '{pname}' referenced in group '{gname}' is not defined under 'policy-options policy-statement'"
                                    ));
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    Ok(())
}
