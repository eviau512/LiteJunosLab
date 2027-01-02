use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, Ipv6Addr};

use crate::junos::cli_help::is_schema_keyword_at;
use crate::model::{
    Device, DeviceKind, Interface, Ipv4Cidr, Ipv6Cidr, MacAddr, RouteNextHop, StaticRoute,
    SwitchOsMode, SwitchPortMode, VlanConfig,
};
use crate::protocols::firewall_policy::{parse_firewall_filters_split, parse_policy_options};
use crate::protocols::security::{parse_nat_rules_and_pools, parse_security_state};
use crate::protocols::types::{
    DhcpRelayConfig, Dot1xPortState, InstanceType, JunosDhcpPool, PolicyTerm, PortSecurityConfig,
    RouteFilterMatch, RouteFilterMatchExt, RouteNextHopV6, RoutingInstance, RoutingProtocol,
    StaticRouteV6, VrrpGroupState,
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
    #[serde(skip)]
    pub inherited_from: Option<String>,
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
            inherited_from: None,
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

    /// Returns `true` if replacing `self` with `target` would delete, modify, or unprotect
    /// any currently protected node or subtree in `self`.
    pub fn rollback_alters_protected(&self, target: &ConfigNode) -> bool {
        let mut path = Vec::new();
        self.rollback_alters_protected_inner(target, &mut path)
    }

    fn rollback_alters_protected_inner(&self, target: &ConfigNode, path: &mut Vec<String>) -> bool {
        if self.protected {
            return target.get_path(path) != Some(self);
        }
        for (k, child) in &self.children {
            path.push(k.clone());
            let alters = child.rollback_alters_protected_inner(target, path);
            path.pop();
            if alters {
                return true;
            }
        }
        false
    }

    pub fn is_path_or_descendant_protected(&self, path: &[String]) -> bool {
        if path.iter().any(|t| t == "[") {
            let expanded = Self::expand_bracket_paths(path);
            return expanded
                .iter()
                .any(|p| self.is_path_or_descendant_protected_plain(p));
        }
        self.is_path_or_descendant_protected_plain(path)
    }

    fn is_path_or_descendant_protected_plain(&self, path: &[String]) -> bool {
        self.is_path_protected(path)
            || self
                .get_path(path)
                .is_some_and(Self::has_protected_descendant)
    }

    pub(crate) fn expand_bracket_paths(tokens: &[String]) -> Vec<Vec<String>> {
        let Some(open_idx) = tokens.iter().position(|t| t == "[") else {
            return vec![tokens.to_vec()];
        };
        let end = Self::find_matching_bracket(tokens, open_idx);
        let after_close = if end < tokens.len() { end + 1 } else { end };
        let prefix = &tokens[..open_idx];
        let suffixes = if after_close < tokens.len() {
            Self::expand_bracket_paths(&tokens[after_close..])
        } else {
            vec![Vec::new()]
        };
        let mut out = Vec::new();
        for elem in &tokens[open_idx + 1..end] {
            if elem == "[" || elem == "]" {
                continue;
            }
            for suf in &suffixes {
                let mut v = Vec::with_capacity(prefix.len() + 1 + suf.len());
                v.extend_from_slice(prefix);
                v.push(elem.clone());
                v.extend_from_slice(suf);
                out.push(v);
            }
        }
        out
    }

    pub(crate) fn is_single_value_parent_at(path_to_parent: &[String]) -> bool {
        let Some(parent) = path_to_parent.last().map(String::as_str) else {
            return false;
        };
        let grandparent = path_to_parent
            .len()
            .checked_sub(2)
            .map(|idx| path_to_parent[idx].as_str());
        match parent {
            "protocol" | "destination-port" | "source-port" | "icmp-type" | "icmp-code"
            | "icmp6-type" | "icmp6-code" => {
                // Multi-value under firewall/policy `from` and security `match`
                !matches!(grandparent, Some("from") | Some("match"))
            }
            "class" => {
                // `system login user <name> class <role>` is single-value;
                // `system login class <name>` is a multi-entry container of class definitions.
                grandparent != Some("login")
                    && path_to_parent.iter().any(|s| s == "user")
            }
            "router" => grandparent == Some("dhcp-attributes"),
            "next-hop" => grandparent == Some("then"),
            "gateway" => path_to_parent.iter().any(|s| s == "vpn"),
            "rib-group" => grandparent != Some("interface-routes"),
            "inet" | "inet6" => {
                grandparent == Some("rib-group")
                    && path_to_parent.iter().any(|s| s == "interface-routes")
            }
            "type" | "port" | "mode" => {
                !matches!(grandparent, Some("from") | Some("match"))
            }
            "host-name"
            | "next-table"
            | "description"
            | "vlan-id"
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
            | "802.3ad"
            | "input"
            | "output"
            | "instance-type"
            | "mtu"
            | "mac"
            | "speed"
            | "link-mode"
            | "cluster"
            | "cost"
            | "configuration-name"
            | "revision-level"
            | "max-hops"
            | "uid"
            | "full-name"
            | "count"
            | "low"
            | "high"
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
            | "dh-group"
            | "encryption-algorithm"
            | "authentication-algorithm"
            | "authentication-method"
            | "lifetime-seconds"
            | "inactivity-timeout"
            | "version"
            | "ttl"
            | "loops"
            | "load-balance"
            | "ascii-text"
            | "hexadecimal"
            | "root-login"
            | "protocol-version"
            | "encrypted-password"
            | "establish-tunnels"
            | "proposal-set"
            | "reference-bandwidth"
            | "external-preference"
            | "minimum-links"
            | "periodic"
            | "system-priority"
            | "maximum-lease-time"
            | "maximum-power"
            | "default-metric"
            | "ipsec-vpn"
            | "pair-policy"
            | "wildcard-address"
            | "threshold" => true,
            _ => false,
        }
    }

    fn split_attr_tail(
        prefix: &[String],
        tail: &[String],
        attr_specs: &[(&str, usize)],
    ) -> Option<Vec<Vec<String>>> {
        if tail.is_empty() {
            return None;
        }
        let mut slices: Vec<&[String]> = Vec::new();
        let mut idx = 0usize;
        while idx < tail.len() {
            let tok = tail[idx].as_str();
            let &(_, arity) = attr_specs.iter().find(|(k, _)| *k == tok)?;
            let start = idx;
            idx += 1;
            let mut vals_needed = arity;
            // Special-case multi-token forms: `next term <name>` / `next policy` / `as-path (origin|path) <v>`
            if tok == "next" && idx < tail.len() {
                vals_needed = if tail[idx] == "term" { 2 } else { 1 };
            } else if tok == "as-path" && idx < tail.len() {
                vals_needed = if matches!(tail[idx].as_str(), "origin" | "path") {
                    2
                } else {
                    1
                };
            }
            for _ in 0..vals_needed {
                if idx >= tail.len() {
                    break;
                }
                if tail[idx] == "[" {
                    let end = Self::find_matching_bracket(tail, idx);
                    idx = if end < tail.len() { end + 1 } else { end };
                } else {
                    idx += 1;
                }
            }
            slices.push(&tail[start..idx]);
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

    fn find_structural_security_match(tokens: &[String]) -> Option<usize> {
        if tokens.first().map(String::as_str) != Some("security") {
            return None;
        }
        // security policies from-zone <z1> to-zone <z2> policy <p> match ...
        if tokens.len() > 10
            && tokens[1] == "policies"
            && tokens[2] == "from-zone"
            && tokens[4] == "to-zone"
            && tokens[6] == "policy"
            && tokens[8] == "match"
        {
            return Some(8);
        }
        // security policies global policy <p> match ...
        if tokens.len() > 7
            && tokens[1] == "policies"
            && tokens[2] == "global"
            && tokens[3] == "policy"
            && tokens[5] == "match"
        {
            return Some(5);
        }
        // security nat (source|destination|static) rule-set <rs> rule <r> match ...
        if tokens.len() > 9
            && tokens[1] == "nat"
            && matches!(tokens[2].as_str(), "source" | "destination" | "static")
            && tokens[3] == "rule-set"
            && tokens[5] == "rule"
            && tokens[7] == "match"
        {
            return Some(7);
        }
        None
    }

    fn find_matching_bracket(tokens: &[String], open_idx: usize) -> usize {
        let mut depth = 0usize;
        for (j, t) in tokens.iter().enumerate().skip(open_idx) {
            if t == "[" {
                depth += 1;
            } else if t == "]" {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return j;
                }
            }
        }
        tokens.len()
    }

    fn split_compound_set_tokens(tokens: &[String]) -> Option<Vec<Vec<String>>> {
        // ELS port security: `switch-options interface <if> interface-mac-limit <N> packet-action <act>`
        if tokens.len() >= 6
            && tokens[0] == "switch-options"
            && tokens[1] == "interface"
            && tokens[3] == "interface-mac-limit"
            && tokens[4].parse::<u32>().is_ok()
            && tokens[5] == "packet-action"
        {
            let mut p1 = tokens[..5].to_vec();
            let mut p2 = tokens[..4].to_vec();
            p2.extend_from_slice(&tokens[5..]);
            // Ensure p1 stays well-formed
            p1.truncate(5);
            return Some(vec![p1, p2]);
        }
        // Legacy port security: `ethernet-switching-options secure-access-port interface <if> mac-limit <N> action <act>`
        if tokens.len() >= 7
            && tokens[0] == "ethernet-switching-options"
            && tokens[1] == "secure-access-port"
            && tokens[2] == "interface"
            && tokens[4] == "mac-limit"
            && tokens[5].parse::<u32>().is_ok()
            && tokens[6] == "action"
        {
            let p1 = tokens[..6].to_vec();
            let mut p2 = tokens[..5].to_vec();
            p2.extend_from_slice(&tokens[6..]);
            return Some(vec![p1, p2]);
        }
        // Static / Aggregate / Generate route compound:
        // `routing-options static|aggregate|generate route <pfx> ...`
        // `routing-options rib <r> static|aggregate|generate route <pfx> ...`
        // `routing-instances <ri> routing-options [rib <r>] static|aggregate|generate route <pfx> ...`
        let route_kind_and_prefix_end: Option<(&str, usize)> = if tokens.len() > 5
            && tokens[0] == "routing-options"
            && matches!(tokens[1].as_str(), "static" | "aggregate" | "generate")
            && tokens[2] == "route"
        {
            Some((tokens[1].as_str(), 4))
        } else if tokens.len() > 7
            && matches!(tokens[3].as_str(), "static" | "aggregate" | "generate")
            && tokens[4] == "route"
            && ((tokens[0] == "routing-options" && tokens[1] == "rib")
                || (tokens[0] == "routing-instances" && tokens[2] == "routing-options"))
        {
            Some((tokens[3].as_str(), 6))
        } else if tokens.len() > 9
            && tokens[0] == "routing-instances"
            && tokens[2] == "routing-options"
            && tokens[3] == "rib"
            && matches!(tokens[5].as_str(), "static" | "aggregate" | "generate")
            && tokens[6] == "route"
        {
            Some((tokens[5].as_str(), 8))
        } else {
            None
        };
        if let Some((rkind, prefix_end)) = route_kind_and_prefix_end {
            let tail = &tokens[prefix_end..];
            if rkind == "static" {
                // Handle compound `qualified-next-hop <ip> preference <p> resolve` cleanly under qualified-next-hop
                if tail.first().map(String::as_str) == Some("qualified-next-hop") && tail.len() > 2
                {
                    if let Some(parts) = Self::split_attr_tail(
                        &tokens[..prefix_end + 2],
                        &tail[2..],
                        &[
                            ("preference", 1),
                            ("metric", 1),
                            ("tag", 1),
                            ("resolve", 0),
                        ],
                    ) {
                        return Some(parts);
                    }
                } else if tail.first().map(String::as_str) != Some("qualified-next-hop") {
                    if let Some(parts) = Self::split_attr_tail(
                        &tokens[..prefix_end],
                        tail,
                        &[
                            ("next-hop", 1),
                            ("preference", 1),
                            ("metric", 1),
                            ("tag", 1),
                            ("discard", 0),
                            ("reject", 0),
                            ("resolve", 0),
                            ("no-readvertise", 0),
                            ("next-table", 1),
                        ],
                    ) {
                        return Some(parts);
                    }
                }
            } else if let Some(parts) = Self::split_attr_tail(
                &tokens[..prefix_end],
                tail,
                &[
                    ("policy", 1),
                    ("preference", 1),
                    ("metric", 1),
                    ("tag", 1),
                    ("community", 1),
                    ("as-path", 1),
                    ("discard", 0),
                    ("reject", 0),
                    ("passive", 0),
                    ("active", 0),
                    ("brief", 0),
                    ("full", 0),
                ],
            ) {
                return Some(parts);
            }
        }
        // Also split compound attributes under `(aggregate|generate) defaults`:
        // `routing-options [rib <r>] (aggregate|generate) defaults <attr1> ...`
        // `routing-instances <ri> routing-options [rib <r>] (aggregate|generate) defaults <attr1> ...`
        let agg_gen_defaults_end: Option<usize> = if tokens.len() > 4
            && tokens[0] == "routing-options"
            && matches!(tokens[1].as_str(), "aggregate" | "generate")
            && tokens[2] == "defaults"
        {
            Some(3)
        } else if tokens.len() > 6
            && matches!(tokens[3].as_str(), "aggregate" | "generate")
            && tokens[4] == "defaults"
            && ((tokens[0] == "routing-options" && tokens[1] == "rib")
                || (tokens[0] == "routing-instances" && tokens[2] == "routing-options"))
        {
            Some(5)
        } else if tokens.len() > 8
            && tokens[0] == "routing-instances"
            && tokens[2] == "routing-options"
            && tokens[3] == "rib"
            && matches!(tokens[5].as_str(), "aggregate" | "generate")
            && tokens[6] == "defaults"
        {
            Some(7)
        } else {
            None
        };
        if let Some(def_end) = agg_gen_defaults_end {
            let tail = &tokens[def_end..];
            if let Some(parts) = Self::split_attr_tail(
                &tokens[..def_end],
                tail,
                &[
                    ("policy", 1),
                    ("preference", 1),
                    ("metric", 1),
                    ("tag", 1),
                    ("community", 1),
                    ("as-path", 1),
                    ("discard", 0),
                    ("reject", 0),
                    ("passive", 0),
                    ("active", 0),
                    ("brief", 0),
                    ("full", 0),
                ],
            ) {
                return Some(parts);
            }
        }
        // Multi-family compound under `interfaces <if> unit <u> family <f1> ... family <f2> ...`
        if tokens.len() > 6
            && tokens[0] == "interfaces"
            && tokens[2] == "unit"
            && tokens[4] == "family"
        {
            let mut fam_positions = Vec::new();
            let mut i = 4usize;
            while i < tokens.len() {
                if tokens[i] == "[" {
                    let end = Self::find_matching_bracket(tokens, i);
                    i = if end < tokens.len() { end + 1 } else { end };
                    continue;
                }
                if tokens[i] == "family" {
                    fam_positions.push(i);
                }
                i += 1;
            }
            if fam_positions.len() >= 2 {
                let mut parts = Vec::new();
                for idx in 0..fam_positions.len() {
                    let start = fam_positions[idx];
                    let end = fam_positions.get(idx + 1).copied().unwrap_or(tokens.len());
                    let mut v = tokens[..4].to_vec();
                    v.extend_from_slice(&tokens[start..end]);
                    parts.push(v);
                }
                return Some(parts);
            }
        }
        if let Some(m_idx) = Self::find_structural_security_match(tokens) {
            if let Some(parts) = Self::split_attr_tail(
                &tokens[..=m_idx],
                &tokens[m_idx + 1..],
                &[
                    ("source-address", 1),
                    ("destination-address", 1),
                    ("source-address-name", 1),
                    ("destination-address-name", 1),
                    ("application", 1),
                    ("source-port", 1),
                    ("destination-port", 1),
                    ("protocol", 1),
                    ("from-zone", 1),
                    ("to-zone", 1),
                ],
            ) {
                return Some(parts);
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
                    ("protocol", 1),
                    ("destination-port", 1),
                    ("source-port", 1),
                    ("icmp-type", 1),
                    ("icmp-code", 1),
                    ("icmp6-type", 1),
                    ("icmp6-code", 1),
                    ("inactivity-timeout", 1),
                    ("description", 1),
                ],
            );
        }
        // vlans <name> vlan-id <id> l3-interface <svi> description <text> ...
        if tokens.first().map(String::as_str) == Some("vlans") && tokens.len() > 3 {
            if let Some(parts) = Self::split_attr_tail(
                &tokens[..2],
                &tokens[2..],
                &[
                    ("vlan-id", 1),
                    ("l3-interface", 1),
                    ("description", 1),
                    ("vlan-id-list", 1),
                    ("vlan-range", 1),
                    ("interface", 1),
                    ("no-mac-learning", 0),
                ],
            ) {
                return Some(parts);
            }
        }
        // firewall [family <fam>] filter <f> term <t> (from|then) ...
        let fw_clause_idx = if tokens.len() > 8
            && tokens[0] == "firewall"
            && tokens[1] == "family"
            && tokens[3] == "filter"
            && tokens[5] == "term"
        {
            Some(7)
        } else if tokens.len() > 6
            && tokens[0] == "firewall"
            && tokens[1] == "filter"
            && tokens[3] == "term"
        {
            Some(5)
        } else {
            None
        };
        if let Some(cidx) = fw_clause_idx {
            if tokens[cidx] == "from" {
                if let Some(parts) = Self::split_attr_tail(
                    &tokens[..=cidx],
                    &tokens[cidx + 1..],
                    &[
                        ("source-address", 1),
                        ("destination-address", 1),
                        ("address", 1),
                        ("protocol", 1),
                        ("next-header", 1),
                        ("source-port", 1),
                        ("destination-port", 1),
                        ("port", 1),
                        ("icmp-type", 1),
                        ("icmp-code", 1),
                        ("dscp", 1),
                        ("source-prefix-list", 1),
                        ("destination-prefix-list", 1),
                        ("prefix-list", 1),
                        ("tcp-established", 0),
                        ("tcp-initial", 0),
                    ],
                ) {
                    return Some(parts);
                }
            } else if tokens[cidx] == "then" {
                if let Some(parts) = Self::split_attr_tail(
                    &tokens[..=cidx],
                    &tokens[cidx + 1..],
                    &[
                        ("accept", 0),
                        ("discard", 0),
                        ("reject", 0),
                        ("packet-mode", 0),
                        ("log", 0),
                        ("syslog", 0),
                        ("sample", 0),
                        ("count", 1),
                        ("policer", 1),
                        ("routing-instance", 1),
                        ("loss-priority", 1),
                        ("forwarding-class", 1),
                        ("dscp", 1),
                        ("next", 1),
                    ],
                ) {
                    return Some(parts);
                }
            }
        }
        // policy-options policy-statement <p> [term <t>] (from|then) ...
        if tokens.first().map(String::as_str) == Some("policy-options")
            && tokens.get(1).map(String::as_str) == Some("policy-statement")
        {
            let clause_idx = if tokens.get(3).map(String::as_str) == Some("term")
                && tokens.len() > 6
            {
                Some(5)
            } else if tokens.len() > 4 {
                Some(3)
            } else {
                None
            };
            if let Some(cidx) = clause_idx {
                if tokens[cidx] == "from" {
                    if let Some(parts) = Self::split_attr_tail(
                        &tokens[..=cidx],
                        &tokens[cidx + 1..],
                        &[
                            ("protocol", 1),
                            ("prefix-list", 1),
                            ("neighbor", 1),
                            ("community", 1),
                            ("as-path", 1),
                            ("interface", 1),
                            ("instance", 1),
                            ("rib", 1),
                            ("family", 1),
                            ("local-preference", 1),
                            ("metric", 1),
                            ("tag", 1),
                            ("next-hop", 1),
                        ],
                    ) {
                        return Some(parts);
                    }
                } else if tokens[cidx] == "then" {
                    if let Some(parts) = Self::split_attr_tail(
                        &tokens[..=cidx],
                        &tokens[cidx + 1..],
                        &[
                            ("accept", 0),
                            ("reject", 0),
                            ("next-hop", 1),
                            ("local-preference", 1),
                            ("metric", 1),
                            ("preference", 1),
                            ("origin", 1),
                            ("as-path-prepend", 1),
                            ("tag", 1),
                            ("load-balance", 1),
                            ("community", 2),
                            ("next", 1),
                        ],
                    ) {
                        return Some(parts);
                    }
                }
            }
        }
        // OSPF / OSPFv3 stub compound:
        // `protocols (ospf|ospf3) area <id> stub no-summaries default-metric <n>` (both orders)
        // `routing-instances <ri> protocols (ospf|ospf3) area <id> stub ...`
        let ospf_stub_prefix_end = if tokens.len() > 5
            && tokens[0] == "protocols"
            && matches!(tokens[1].as_str(), "ospf" | "ospf3")
            && tokens[2] == "area"
            && tokens[4] == "stub"
        {
            Some(5)
        } else if tokens.len() > 7
            && tokens[0] == "routing-instances"
            && tokens[2] == "protocols"
            && matches!(tokens[3].as_str(), "ospf" | "ospf3")
            && tokens[4] == "area"
            && tokens[6] == "stub"
        {
            Some(7)
        } else {
            None
        };
        if let Some(prefix_end) = ospf_stub_prefix_end {
            if let Some(parts) = Self::split_attr_tail(
                &tokens[..prefix_end],
                &tokens[prefix_end..],
                &[("no-summaries", 0), ("default-metric", 1)],
            ) {
                return Some(parts);
            }
        }
        // Security policy tunnel compound:
        // `security policies ... then permit tunnel ipsec-vpn <vpn> pair-policy <p>` (both orders)
        if tokens.first().map(String::as_str) == Some("security")
            && tokens.get(1).map(String::as_str) == Some("policies")
        {
            if let Some(t_idx) = tokens.windows(3).position(|w| {
                w[0] == "then" && w[1] == "permit" && w[2] == "tunnel"
            }) {
                let prefix_end = t_idx + 3;
                if tokens.len() > prefix_end + 2 {
                    if let Some(parts) = Self::split_attr_tail(
                        &tokens[..prefix_end],
                        &tokens[prefix_end..],
                        &[("ipsec-vpn", 1), ("pair-policy", 1)],
                    ) {
                        return Some(parts);
                    }
                }
            }
        }
        // PoE interface compound:
        // `poe interface <if> maximum-power <w> priority <p> ...`
        if tokens.len() > 4 && tokens[0] == "poe" && tokens[1] == "interface" {
            if let Some(parts) = Self::split_attr_tail(
                &tokens[..3],
                &tokens[3..],
                &[
                    ("disable", 0),
                    ("maximum-power", 1),
                    ("priority", 1),
                    ("telemetries", 0),
                ],
            ) {
                return Some(parts);
            }
        }
        None
    }

    pub fn would_clobber_protected(&self, tokens: &[String]) -> bool {
        if let Some(parts) = Self::split_compound_set_tokens(tokens) {
            return parts.iter().any(|p| self.would_clobber_protected(p));
        }
        self.would_clobber_protected_with_prefix(&[], tokens)
    }

    fn would_clobber_protected_with_prefix(&self, prefix: &[String], tokens: &[String]) -> bool {
        if self.is_path_protected(tokens) {
            return true;
        }
        let mut cur = self;
        let mut full_prefix = prefix.to_vec();
        for (i, tok) in tokens.iter().enumerate() {
            if tok == "[" {
                let end = Self::find_matching_bracket(tokens, i);
                let after_close = if end < tokens.len() { end + 1 } else { end };
                let parent = full_prefix.last().map(String::as_str).unwrap_or("");
                for elem in &tokens[i + 1..end] {
                    if elem == "[" || elem == "]" {
                        continue;
                    }
                    if after_close == tokens.len() {
                        if matches!(parent, "mac-limit" | "interface-mac-limit")
                            && elem.parse::<u32>().is_ok()
                        {
                            if cur
                                .children
                                .iter()
                                .any(|(k, v)| k.parse::<u32>().is_ok() && v.has_protected_descendant())
                            {
                                return true;
                            }
                        } else if parent == "vrf-target" && elem != "import" && elem != "export" {
                            if cur.children.iter().any(|(k, v)| {
                                k != "import" && k != "export" && v.has_protected_descendant()
                            }) {
                                return true;
                            }
                        } else if parent == "local-as" && elem.parse::<u32>().is_ok() {
                            if cur
                                .children
                                .iter()
                                .any(|(k, v)| k.parse::<u32>().is_ok() && v.has_protected_descendant())
                            {
                                return true;
                            }
                        } else if Self::is_single_value_parent_at(&full_prefix)
                            && cur.children.values().any(Self::has_protected_descendant)
                        {
                            return true;
                        }
                    }
                    if let Some(child) = cur.children.get(elem) {
                        if child.protected {
                            return true;
                        }
                        if after_close < tokens.len() {
                            let mut next_pfx = full_prefix.clone();
                            next_pfx.push(elem.clone());
                            if child
                                .would_clobber_protected_with_prefix(&next_pfx, &tokens[after_close..])
                            {
                                return true;
                            }
                        }
                    }
                }
                return false;
            }
            if i + 1 == tokens.len() && !full_prefix.is_empty() {
                let parent = full_prefix.last().map(String::as_str).unwrap_or("");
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
                } else if parent == "vrf-target" && tok != "import" && tok != "export" {
                    if cur
                        .children
                        .iter()
                        .any(|(k, v)| k != "import" && k != "export" && v.has_protected_descendant())
                    {
                        return true;
                    }
                } else if parent == "local-as" && tok.parse::<u32>().is_ok() {
                    if cur
                        .children
                        .iter()
                        .any(|(k, v)| k.parse::<u32>().is_ok() && v.has_protected_descendant())
                    {
                        return true;
                    }
                } else if Self::is_single_value_parent_at(&full_prefix)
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
            full_prefix.push(tok.clone());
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
        self.set_with_prefix(&[], tokens);
    }

    fn set_with_prefix(&mut self, prefix: &[String], tokens: &[String]) {
        let mut cur = self;
        let mut full_prefix = prefix.to_vec();
        for (i, tok) in tokens.iter().enumerate() {
            if tok == "[" {
                let end = Self::find_matching_bracket(tokens, i);
                let after_close = if end < tokens.len() { end + 1 } else { end };
                let parent = full_prefix.last().map(String::as_str).unwrap_or("");
                for elem in &tokens[i + 1..end] {
                    if elem == "[" || elem == "]" {
                        continue;
                    }
                    if cur.children.get(elem).is_some_and(|c| c.protected) {
                        return;
                    }
                    if after_close == tokens.len() {
                        if matches!(parent, "mac-limit" | "interface-mac-limit")
                            && elem.parse::<u32>().is_ok()
                        {
                            cur.children.retain(|k, _| k.parse::<u32>().is_err());
                            cur.child_order.retain(|k| k.parse::<u32>().is_err());
                        } else if parent == "vrf-target" && elem != "import" && elem != "export" {
                            cur.children.retain(|k, _| k == "import" || k == "export");
                            cur.child_order.retain(|k| k == "import" || k == "export");
                        } else if parent == "local-as" && elem.parse::<u32>().is_ok() {
                            cur.children.retain(|k, _| k.parse::<u32>().is_err());
                            cur.child_order.retain(|k| k.parse::<u32>().is_err());
                        } else if Self::is_single_value_parent_at(&full_prefix) {
                            cur.children.clear();
                            cur.child_order.clear();
                        }
                    }
                    cur.ensure_child_order(elem);
                    let child = cur.children.entry(elem.clone()).or_default();
                    if after_close < tokens.len() {
                        let mut next_pfx = full_prefix.clone();
                        next_pfx.push(elem.clone());
                        child.set_with_prefix(&next_pfx, &tokens[after_close..]);
                    }
                }
                return;
            }
            if i + 1 == tokens.len() && !full_prefix.is_empty() {
                let parent = full_prefix.last().map(String::as_str).unwrap_or("");
                if matches!(parent, "mac-limit" | "interface-mac-limit")
                    && tok.parse::<u32>().is_ok()
                {
                    // Only overwrite sibling numeric limits so subtrees like `action shutdown` survive.
                    cur.children.retain(|k, _| k.parse::<u32>().is_err());
                    cur.child_order.retain(|k| k.parse::<u32>().is_err());
                } else if parent == "vrf-target" && tok != "import" && tok != "export" {
                    // Only overwrite sibling direct targets so `import`/`export` subtrees survive.
                    cur.children.retain(|k, _| k == "import" || k == "export");
                    cur.child_order.retain(|k| k == "import" || k == "export");
                } else if parent == "local-as" && tok.parse::<u32>().is_ok() {
                    // Only overwrite sibling numeric ASN so `private`/`no-prepend-global-as`/`loops`/`alias` survive.
                    cur.children.retain(|k, _| k.parse::<u32>().is_err());
                    cur.child_order.retain(|k| k.parse::<u32>().is_err());
                } else if Self::is_single_value_parent_at(&full_prefix) {
                    cur.children.clear();
                    cur.child_order.clear();
                }
            }
            cur.ensure_child_order(tok);
            full_prefix.push(tok.clone());
            cur = cur.children.entry(tok.clone()).or_default();
        }
    }

    pub fn delete(&mut self, tokens: &[String]) -> bool {
        if tokens.is_empty() || self.is_path_or_descendant_protected(tokens) {
            return false;
        }
        if tokens.iter().any(|t| t == "[") {
            let expanded = Self::expand_bracket_paths(tokens);
            let mut removed_any = false;
            for p in expanded {
                if self.delete_inner(&p) {
                    removed_any = true;
                }
            }
            return removed_any;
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
        let mut staged = sub.clone();
        let count = staged.replace_pattern_recursive(old, new, edit_path)?;
        *sub = staged;
        Ok(count)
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

    fn has_protected_collision(dst: &ConfigNode, src: &ConfigNode) -> bool {
        if dst.protected || src.protected {
            return true;
        }
        for (k, v) in &src.children {
            if let Some(existing) = dst.children.get(k) {
                if Self::has_protected_collision(existing, v) {
                    return true;
                }
            }
        }
        false
    }

    fn replace_pattern_recursive(
        &mut self,
        old: &str,
        new: &str,
        cur_path: &[String],
    ) -> Result<usize, String> {
        let mut count = 0usize;
        let parent_key = cur_path.last().map(String::as_str);
        let ordered_keys: Vec<String> = self
            .ordered_children()
            .into_iter()
            .map(|(k, _)| k.clone())
            .collect();
        let mut new_children: BTreeMap<String, ConfigNode> = BTreeMap::new();
        let mut new_order = Vec::new();
        for key in ordered_keys {
            let mut child = self.children.remove(&key).unwrap();
            let mut child_path = cur_path.to_vec();
            child_path.push(key.clone());
            count += child.replace_pattern_recursive(old, new, &child_path)?;
            let is_kw = is_schema_keyword_at(cur_path, &key);
            let updated_key = if !is_kw && key.contains(old) {
                count += 1;
                key.replace(old, new)
            } else {
                key
            };
            if updated_key.is_empty() {
                let allow_empty_desc = child.children.is_empty()
                    && parent_key == Some("description")
                    && !new_children.contains_key("");
                if !allow_empty_desc {
                    return Err("error: replace pattern would produce an empty key".into());
                }
            }
            if !new_order.iter().any(|k| k == &updated_key) {
                new_order.push(updated_key.clone());
            }
            if let Some(existing) = new_children.get_mut(&updated_key) {
                if Self::has_protected_collision(existing, &child) {
                    return Err(format!("error: statement '{updated_key}' is protected"));
                }
                Self::merge_nodes(existing, child);
            } else {
                new_children.insert(updated_key, child);
            }
        }
        self.children = new_children;
        self.child_order = new_order;
        Ok(count)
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
        dst.active = dst.active && src.active;
        dst.protected = dst.protected || src.protected;
        if dst.annotation.is_none() {
            dst.annotation = src.annotation.clone();
        }
        for (k, v) in src.ordered_children() {
            dst.ensure_child_order(k);
            if let Some(existing) = dst.children.get_mut(k) {
                Self::merge_nodes(existing, v.clone());
            } else {
                dst.children.insert(k.clone(), v.clone());
            }
        }
    }

    fn is_group_excluded(node: &ConfigNode, group_name: &str) -> bool {
        let Some(exc) = node.children.get("apply-groups-except").filter(|n| n.active) else {
            return false;
        };
        exc.children
            .iter()
            .any(|(k, c)| c.active && (k == group_name || k == "*" || k == "all"))
    }

    fn merge_group_defaults_at(
        dst: &mut ConfigNode,
        src: &ConfigNode,
        group_name: &str,
        cur_path: &[String],
    ) {
        if Self::is_group_excluded(dst, group_name) {
            return;
        }
        let is_single_val = Self::is_single_value_parent_at(cur_path);
        let dst_has_active_child = dst.children.values().any(|c| c.active);

        for (k, v) in src.ordered_children() {
            if !v.active || k == "groups" || k == "apply-groups" || k == "apply-groups-except" {
                continue;
            }
            // Junos `<wildcard>` matching (e.g. `<*>`, `<ge-*>`, `<ge-0/0/[0-3]>`)
            if let Some(pat) = k.strip_prefix('<').and_then(|s| s.strip_suffix('>')) {
                if !pat.is_empty() {
                    let matching_keys: Vec<String> = dst
                        .ordered_children()
                        .into_iter()
                        .filter(|(dk, dv)| {
                            dv.active
                                && *dk != "groups"
                                && *dk != "apply-groups"
                                && *dk != "apply-groups-except"
                                && junos_wildcard_matches(pat, dk)
                        })
                        .map(|(dk, _)| dk.clone())
                        .collect();
                    for dk in matching_keys {
                        if let Some(existing) = dst.children.get_mut(&dk) {
                            if Self::is_group_excluded(existing, group_name) {
                                continue;
                            }
                            let mut next_path = cur_path.to_vec();
                            next_path.push(dk);
                            Self::merge_group_defaults_at(existing, v, group_name, &next_path);
                        }
                    }
                    continue;
                }
            }

            if let Some(existing) = dst.children.get_mut(k) {
                if !Self::is_group_excluded(existing, group_name) {
                    let mut next_path = cur_path.to_vec();
                    next_path.push(k.clone());
                    Self::merge_group_defaults_at(existing, v, group_name, &next_path);
                }
            } else {
                // Explicit single-value leaf takes precedence over inherited group defaults
                if is_single_val && dst_has_active_child {
                    continue;
                }
                let mut cloned = ConfigNode::new();
                cloned.active = v.active;
                cloned.annotation = v.annotation.clone();
                cloned.inherited_from = Some(group_name.to_string());
                let mut next_path = cur_path.to_vec();
                next_path.push(k.clone());
                Self::merge_group_defaults_at(&mut cloned, v, group_name, &next_path);
                // Only insert a container if it was a leaf or materialized at least one child
                if !v.children.is_empty() && cloned.children.is_empty() {
                    continue;
                }
                dst.ensure_child_order(k);
                dst.children.insert(k.clone(), cloned);
            }
        }
    }

    /// Collect all active subnodes inside `gnode` reachable via `path` (supporting `<wildcard>` keys).
    fn collect_group_subnodes_at<'a>(gnode: &'a ConfigNode, path: &[String]) -> Vec<&'a ConfigNode> {
        if path.is_empty() {
            return vec![gnode];
        }
        let seg = &path[0];
        let mut out = Vec::new();
        for (k, child) in gnode.ordered_children() {
            if !child.active {
                continue;
            }
            let matched = if k == seg {
                true
            } else if let Some(pat) = k.strip_prefix('<').and_then(|s| s.strip_suffix('>')) {
                !pat.is_empty() && junos_wildcard_matches(pat, seg)
            } else {
                false
            };
            if matched {
                out.extend(Self::collect_group_subnodes_at(child, &path[1..]));
            }
        }
        out
    }

    pub fn set_active(&mut self, path: &[String], active: bool) -> bool {
        if self.is_path_or_descendant_protected(path) {
            return false;
        }
        if path.iter().any(|t| t == "[") {
            let expanded = Self::expand_bracket_paths(path);
            let mut changed_any = false;
            for p in expanded {
                if let Some(node) = self.get_path_mut(&p) {
                    node.active = active;
                    changed_any = true;
                }
            }
            return changed_any;
        }
        if let Some(node) = self.get_path_mut(path) {
            node.active = active;
            true
        } else {
            false
        }
    }

    pub fn annotate(&mut self, path: &[String], text: String) -> bool {
        if self.is_path_protected(path) {
            return false;
        }
        if let Some(node) = self.get_path_mut(path) {
            node.annotation = if text.is_empty() { None } else { Some(text) };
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
        if self.get_path(&dst).is_some() {
            return Err(format!("error: statement '{}' already exists", dst.join(" ")));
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
        if dst.len() > src.len() && dst.starts_with(src) {
            return Err("error: cannot rename statement into its own descendant".into());
        }
        if self.is_path_or_descendant_protected(src) || self.is_path_or_descendant_protected(&dst) {
            return Err("error: statement is protected".into());
        }
        if self.get_path(&dst).is_some() {
            return Err(format!("error: statement '{}' already exists", dst.join(" ")));
        }
        // Preserve in-place child_order when renaming a sibling under the same parent
        if src.len() == dst.len() && src[..src.len() - 1] == dst[..dst.len() - 1] {
            let parent_path = &src[..src.len() - 1];
            let old_key = &src[src.len() - 1];
            let new_key = &dst[dst.len() - 1];
            let Some(parent) = self.get_path_mut(parent_path) else {
                return Err("warning: statement not found".into());
            };
            let Some(node) = parent.children.remove(old_key) else {
                return Err("warning: statement not found".into());
            };
            // Populate full child_order before replacing in-place so order is never lost
            let existing_keys: Vec<String> = parent.children.keys().cloned().collect();
            parent.ensure_child_order(old_key);
            for k in existing_keys {
                parent.ensure_child_order(&k);
            }
            if let Some(slot) = parent.child_order.iter_mut().find(|k| *k == old_key) {
                *slot = new_key.clone();
            } else {
                parent.child_order.push(new_key.clone());
            }
            parent.children.insert(new_key.clone(), node);
            return Ok(());
        }
        let cloned = self
            .get_path(src)
            .cloned()
            .ok_or_else(|| "warning: statement not found".to_string())?;
        if !self.delete(src) {
            return Err("error: failed to remove source statement".into());
        }
        self.insert_path(&dst, cloned);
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
        if !prefix.is_empty() {
            let joined = prefix
                .iter()
                .map(|t| quote_config_token(t))
                .collect::<Vec<_>>()
                .join(" ");
            if !self.children.is_empty() {
                if !self.active {
                    lines.push(format!("deactivate {joined}"));
                }
                if let Some(ann) = &self.annotation {
                    lines.push(format!("annotate {joined} {}", quote_config_token(ann)));
                }
                if self.protected {
                    lines.push(format!("protect {joined}"));
                }
            }
        }
        lines
    }

    pub fn render_set_relative(&self) -> Vec<String> {
        let mut lines = Vec::new();
        self.collect_set_lines(&[], &mut lines);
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
                if let Some(ann) = &self.annotation {
                    out.push(format!("annotate {joined} {}", quote_config_token(ann)));
                }
                if self.protected {
                    out.push(format!("protect {joined}"));
                }
            }
            return;
        }
        for (k, child) in self.ordered_children() {
            let mut next = prefix.to_vec();
            next.push(k.clone());
            child.collect_set_lines(&next, out);
            if !child.children.is_empty() {
                let joined = next
                    .iter()
                    .map(|t| quote_config_token(t))
                    .collect::<Vec<_>>()
                    .join(" ");
                if !child.active {
                    out.push(format!("deactivate {joined}"));
                }
                if let Some(ann) = &child.annotation {
                    out.push(format!("annotate {joined} {}", quote_config_token(ann)));
                }
                if child.protected {
                    out.push(format!("protect {joined}"));
                }
            }
        }
    }

    /// Removes a subtree unconditionally on a staging copy (used by `load update relative`
    /// before checking `rollback_alters_protected` against the live candidate).
    pub(crate) fn clear_subtree_unchecked(&mut self, path: &[String]) {
        if path.is_empty() {
            *self = ConfigNode::new();
            return;
        }
        let parent_path = &path[..path.len() - 1];
        let leaf = &path[path.len() - 1];
        if let Some(parent) = self.get_path_mut(parent_path) {
            parent.children.remove(leaf);
            parent.child_order.retain(|k| k != leaf);
        }
    }

    pub fn render_hierarchical(&self, path: &[String]) -> String {
        let Some(node) = self.get_path(path) else {
            return String::new();
        };
        let mut out = String::new();
        Self::render_node_indented(node, 0, false, None, &mut out);
        out
    }

    pub fn render_detail(&self, path: &[String]) -> String {
        let Some(node) = self.get_path(path) else {
            return String::new();
        };
        let mut out = String::new();
        Self::render_node_detail(node, 0, &mut out);
        out
    }

    fn render_node_detail(node: &ConfigNode, indent: usize, out: &mut String) {
        let pad = "    ".repeat(indent);
        for (k, child) in node.ordered_children() {
            if let Some(ann) = &child.annotation {
                out.push_str(&format!("{pad}/* {ann} */\n"));
            }
            let mut tags = Vec::new();
            if !child.active {
                tags.push("inactive");
            }
            if child.protected {
                tags.push("protected");
            }
            let meta = if tags.is_empty() {
                "## active".to_string()
            } else {
                format!("## {}", tags.join(", "))
            };
            let mut prefix = String::new();
            if !child.active {
                prefix.push_str("inactive: ");
            }
            if child.protected {
                prefix.push_str("protect: ");
            }
            let qk = quote_config_token(k);
            if child.children.is_empty() {
                out.push_str(&format!("{pad}{prefix}{qk}; {meta}\n"));
            } else if child.children.len() == 1 {
                let (ck, cc) = child.children.iter().next().unwrap();
                if cc.children.is_empty() && cc.active && !cc.protected && cc.annotation.is_none() {
                    let qck = quote_config_token(ck);
                    out.push_str(&format!("{pad}{prefix}{qk} {qck}; {meta}\n"));
                } else {
                    out.push_str(&format!("{pad}{prefix}{qk} {{ {meta}\n"));
                    Self::render_node_detail(child, indent + 1, out);
                    out.push_str(&format!("{pad}}}\n"));
                }
            } else {
                out.push_str(&format!("{pad}{prefix}{qk} {{ {meta}\n"));
                Self::render_node_detail(child, indent + 1, out);
                out.push_str(&format!("{pad}}}\n"));
            }
        }
    }

    pub fn render_omit(&self, path: &[String]) -> String {
        let Some(node) = self.get_path(path) else {
            return String::new();
        };
        let mut out = String::new();
        Self::render_node_omit(node, 0, &mut out);
        out
    }

    fn render_node_omit(node: &ConfigNode, indent: usize, out: &mut String) {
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
            // In `| display omit`, omit subtrees containing `omit`, `inactive:` statements, or secret credentials
            let should_omit_block = !child.active
                || child.children.get("omit").is_some_and(|n| n.active)
                || matches!(k.as_str(), "encrypted-password" | "pre-shared-key");
            if should_omit_block {
                if !child.children.is_empty() {
                    out.push_str(&format!("{pad}{prefix}{qk} {{ /* OMITTED */ }}\n"));
                }
                continue;
            }
            if child.children.is_empty() {
                out.push_str(&format!("{pad}{prefix}{qk};\n"));
            } else if child.children.len() == 1 {
                let (ck, cc) = child.children.iter().next().unwrap();
                if cc.children.is_empty() && cc.active && !cc.protected && cc.annotation.is_none() {
                    let qck = quote_config_token(ck);
                    out.push_str(&format!("{pad}{prefix}{qk} {qck};\n"));
                } else {
                    out.push_str(&format!("{pad}{prefix}{qk} {{\n"));
                    Self::render_node_omit(child, indent + 1, out);
                    out.push_str(&format!("{pad}}}\n"));
                }
            } else {
                out.push_str(&format!("{pad}{prefix}{qk} {{\n"));
                Self::render_node_omit(child, indent + 1, out);
                out.push_str(&format!("{pad}}}\n"));
            }
        }
    }

    pub fn render_json(&self, path: &[String]) -> String {
        let Some(node) = self.get_path(path) else {
            return "{\n    \"configuration\": {}\n}".to_string();
        };
        let mut out = String::from("{\n    \"configuration\": ");
        Self::render_node_json(node, 1, !node.active, &mut out);
        out.push_str("\n}");
        out
    }

    fn render_node_json(
        node: &ConfigNode,
        indent: usize,
        include_inactive: bool,
        out: &mut String,
    ) {
        let entries: Vec<_> = node.ordered_children();
        if entries.is_empty() && !include_inactive {
            out.push_str("{}");
            return;
        }
        let pad = "    ".repeat(indent + 1);
        let close_pad = "    ".repeat(indent);
        out.push_str("{\n");
        if include_inactive {
            out.push_str(&format!("{pad}\"@inactive\": true"));
            if !entries.is_empty() {
                out.push(',');
            }
            out.push('\n');
        }
        for (idx, (k, child)) in entries.iter().enumerate() {
            out.push_str(&format!("{pad}\"{}\": ", escape_json_str(k)));
            if child.children.is_empty() {
                if !child.active {
                    out.push_str("{ \"@inactive\": true }");
                } else {
                    out.push_str("true");
                }
            } else if child.children.len() == 1 {
                let (ck, cc) = child.children.iter().next().unwrap();
                if cc.children.is_empty() && cc.active && !cc.protected && cc.annotation.is_none() {
                    if !child.active {
                        out.push_str(&format!(
                            "{{ \"@inactive\": true, \"value\": \"{}\" }}",
                            escape_json_str(ck)
                        ));
                    } else {
                        out.push_str(&format!("\"{}\"", escape_json_str(ck)));
                    }
                } else {
                    Self::render_node_json(child, indent + 1, !child.active, out);
                }
            } else {
                Self::render_node_json(child, indent + 1, !child.active, out);
            }
            if idx + 1 < entries.len() {
                out.push(',');
            }
            out.push('\n');
        }
        out.push_str(&format!("{close_pad}}}"));
    }

    pub fn expanded_with_groups(&self) -> ConfigNode {
        let mut expanded = self.clone();
        if let Some(groups) = self.children.get("groups").filter(|n| n.active) {
            Self::expand_apply_groups(&mut expanded, groups);
        }
        expanded
    }

    pub fn render_with_inheritance(&self, path: &[String]) -> String {
        self.render_with_inheritance_opts(path, false)
    }

    pub fn render_with_inheritance_opts(&self, path: &[String], no_comments: bool) -> String {
        let expanded = self.expanded_with_groups();
        let Some(node) = expanded.get_path(path) else {
            return String::new();
        };
        let mut out = String::new();
        Self::render_node_indented(node, 0, !no_comments, None, &mut out);
        out
    }

    pub fn expand_apply_groups(node: &mut ConfigNode, groups: &ConfigNode) {
        let mut path = Vec::new();
        Self::expand_apply_groups_inner(node, groups, &mut path, true, 0);
    }

    fn expand_apply_groups_inner(
        node: &mut ConfigNode,
        groups: &ConfigNode,
        path: &mut Vec<String>,
        is_root: bool,
        depth: usize,
    ) {
        if depth > 8 {
            return;
        }
        // Bottom-up first: more specific child-level `apply-groups` take precedence over ancestors
        let child_keys: Vec<String> = node
            .ordered_children()
            .into_iter()
            .map(|(k, _)| k.clone())
            .collect();
        for k in child_keys {
            if is_root && k == "groups" {
                continue;
            }
            if k == "apply-groups" || k == "apply-groups-except" {
                continue;
            }
            if let Some(child) = node.children.get_mut(&k) {
                if !child.active {
                    continue;
                }
                path.push(k);
                Self::expand_apply_groups_inner(child, groups, path, false, depth + 1);
                path.pop();
            }
        }
        // Now apply `apply-groups` attached at `path`
        if let Some(ag) = node.children.get("apply-groups").filter(|n| n.active).cloned() {
            for (gname, gc) in ag.ordered_children() {
                if !gc.active || Self::is_group_excluded(node, gname) {
                    continue;
                }
                if let Some(gnode) = groups.children.get(gname).filter(|n| n.active) {
                    let subnodes = Self::collect_group_subnodes_at(gnode, path);
                    for sub in subnodes {
                        Self::merge_group_defaults_at(node, sub, gname, path);
                    }
                }
            }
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

    fn render_node_indented(
        node: &ConfigNode,
        indent: usize,
        show_inheritance: bool,
        parent_inh: Option<&str>,
        out: &mut String,
    ) {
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
                if show_inheritance {
                    if let Some(g) = child.inherited_from.as_deref() {
                        out.push_str(&format!("{pad}## inherited from group '{g}'\n"));
                    }
                }
                out.push_str(&format!("{pad}{prefix}{qk};\n"));
            } else if child.children.len() == 1 {
                // Keep Junos concise leaf-pair formatting where natural
                let (ck, cc) = child.children.iter().next().unwrap();
                if cc.children.is_empty() && cc.active && !cc.protected && cc.annotation.is_none() {
                    if show_inheritance {
                        if let Some(g) = child
                            .inherited_from
                            .as_deref()
                            .or(cc.inherited_from.as_deref())
                        {
                            out.push_str(&format!("{pad}## inherited from group '{g}'\n"));
                        }
                    }
                    let qck = quote_config_token(ck);
                    out.push_str(&format!("{pad}{prefix}{qk} {qck};\n"));
                } else {
                    if show_inheritance {
                        if let Some(g) = child.inherited_from.as_deref() {
                            if parent_inh != Some(g) {
                                out.push_str(&format!("{pad}## inherited from group '{g}'\n"));
                            }
                        }
                    }
                    out.push_str(&format!("{pad}{prefix}{qk} {{\n"));
                    Self::render_node_indented(
                        child,
                        indent + 1,
                        show_inheritance,
                        child.inherited_from.as_deref().or(parent_inh),
                        out,
                    );
                    out.push_str(&format!("{pad}}}\n"));
                }
            } else {
                if show_inheritance {
                    if let Some(g) = child.inherited_from.as_deref() {
                        if parent_inh != Some(g) {
                            out.push_str(&format!("{pad}## inherited from group '{g}'\n"));
                        }
                    }
                }
                out.push_str(&format!("{pad}{prefix}{qk} {{\n"));
                Self::render_node_indented(
                    child,
                    indent + 1,
                    show_inheritance,
                    child.inherited_from.as_deref().or(parent_inh),
                    out,
                );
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

fn escape_json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// Glob-style wildcard matcher for Junos `groups` `<...>` keys (supports `*`, `?`, `[a-z]`, `[!a-z]`).
pub(crate) fn junos_wildcard_matches(pattern: &str, text: &str) -> bool {
    let pat: Vec<char> = pattern.chars().collect();
    let txt: Vec<char> = text.chars().collect();
    fn rec(pat: &[char], txt: &[char]) -> bool {
        if pat.is_empty() {
            return txt.is_empty();
        }
        match pat[0] {
            '*' => {
                let mut p_next = 1;
                while p_next < pat.len() && pat[p_next] == '*' {
                    p_next += 1;
                }
                for skip in 0..=txt.len() {
                    if rec(&pat[p_next..], &txt[skip..]) {
                        return true;
                    }
                }
                false
            }
            '?' => !txt.is_empty() && rec(&pat[1..], &txt[1..]),
            '[' => {
                if txt.is_empty() {
                    return false;
                }
                if let Some(end_rel) = pat[1..].iter().position(|&c| c == ']') {
                    let class = &pat[1..1 + end_rel];
                    let (neg, body) = if class.first() == Some(&'!') || class.first() == Some(&'^')
                    {
                        (true, &class[1..])
                    } else {
                        (false, class)
                    };
                    let ch = txt[0];
                    let mut matched = false;
                    let mut idx = 0;
                    while idx < body.len() {
                        if idx + 2 < body.len() && body[idx + 1] == '-' {
                            if body[idx] <= ch && ch <= body[idx + 2] {
                                matched = true;
                            }
                            idx += 3;
                        } else {
                            if body[idx] == ch {
                                matched = true;
                            }
                            idx += 1;
                        }
                    }
                    if matched != neg {
                        return rec(&pat[2 + end_rel..], &txt[1..]);
                    }
                    return false;
                }
                txt[0] == '[' && rec(&pat[1..], &txt[1..])
            }
            c => !txt.is_empty() && txt[0] == c && rec(&pat[1..], &txt[1..]),
        }
    }
    rec(&pat, &txt)
}

/// Returns the device's active Junos configuration with all `apply-groups`, `<wildcard>`
/// templates, and `apply-groups-except` exclusions fully expanded.
pub fn effective_active_config(dev: &Device) -> ConfigNode {
    let Some(junos) = &dev.junos else {
        return ConfigNode::new();
    };
    junos.active.expanded_with_groups()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RollbackEntry {
    pub timestamp: String,
    pub user: String,
    pub comment: Option<String>,
    pub config: ConfigNode,
}

pub(crate) const PENDING_COMMIT_AT_KEY: &str = "\x00pending_commit_at";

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
    pub fn pending_commit_at(&self) -> Option<&str> {
        self.saved_files
            .get(PENDING_COMMIT_AT_KEY)
            .map(String::as_str)
    }

    pub fn set_pending_commit_at(&mut self, when: String) {
        self.saved_files
            .insert(PENDING_COMMIT_AT_KEY.to_string(), when);
    }

    pub fn take_pending_commit_at(&mut self) -> Option<String> {
        self.saved_files.remove(PENDING_COMMIT_AT_KEY)
    }

    pub fn new_default(hostname: &str, kind: DeviceKind, os_mode: SwitchOsMode) -> Self {
        let mut active = ConfigNode::new();
        active.set(&["system".into(), "host-name".into(), hostname.into()]);
        if kind.supports_ethernet_switching() {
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

    pub fn validate_node_for_kind(
        node: &ConfigNode,
        os_mode: SwitchOsMode,
        kind: DeviceKind,
    ) -> Result<(), String> {
        let expanded_owned;
        let effective = if let Some(groups) = node.children.get("groups").filter(|n| n.active) {
            let mut e = node.clone();
            ConfigNode::expand_apply_groups(&mut e, groups);
            expanded_owned = e;
            &expanded_owned
        } else {
            node
        };
        if kind == DeviceKind::Router {
            for forbidden in [
                "vlans",
                "switch-options",
                "ethernet-switching-options",
                "poe",
                "security",
            ] {
                if effective.children.get(forbidden).is_some_and(|n| n.active) {
                    return Err(format!(
                        "error: '{forbidden}' is not supported on Router"
                    ));
                }
            }
            if let Some(ifs) = effective.children.get("interfaces").filter(|n| n.active) {
                for svi in ["irb", "vlan"] {
                    if ifs.children.get(svi).is_some_and(|n| n.active) {
                        return Err(format!(
                            "error: Layer-2/SVI interface '{svi}' is not supported on Router"
                        ));
                    }
                }
                if ifs.children.get("st0").is_some_and(|n| n.active) {
                    return Err(
                        "error: tunnel interface 'st0' is not supported on Router".into(),
                    );
                }
                for (if_name, if_node) in ifs.ordered_children() {
                    if !if_node.active {
                        continue;
                    }
                    if let Some(units) = if_node.children.get("unit").filter(|n| n.active) {
                        for (uid, u_node) in units.ordered_children() {
                            if u_node.active
                                && u_node
                                    .get_path(&["family".into(), "ethernet-switching".into()])
                                    .is_some_and(|n| n.active)
                            {
                                return Err(format!(
                                    "error: 'family ethernet-switching' on {if_name}.{uid} is not supported on Router"
                                ));
                            }
                        }
                    }
                }
            }
            if let Some(protos) = effective.children.get("protocols").filter(|n| n.active) {
                for p in ["rstp", "stp", "mstp", "vstp", "dot1x"] {
                    if protos.children.get(p).is_some_and(|n| n.active) {
                        return Err(format!(
                            "error: 'protocols {p}' is not supported on Router"
                        ));
                    }
                }
            }
        }
        if kind == DeviceKind::L2Switch {
            if let Some(ifs) = effective.children.get("interfaces").filter(|n| n.active) {
                for svi in ["irb", "vlan"] {
                    if ifs.children.get(svi).is_some_and(|n| n.active) {
                        return Err(format!(
                            "error: Layer-3 SVI '{svi}' is not supported on L2Switch"
                        ));
                    }
                }
                if ifs.children.get("st0").is_some_and(|n| n.active) {
                    return Err(
                        "error: tunnel interface 'st0' is not supported on L2Switch".into(),
                    );
                }
            }
            if let Some(vlans) = effective.children.get("vlans").filter(|n| n.active) {
                for (vname, vnode) in vlans.ordered_children() {
                    if vnode.active
                        && vnode.children.get("l3-interface").is_some_and(|n| n.active)
                    {
                        return Err(format!(
                            "error: 'l3-interface' on VLAN '{vname}' is not supported on L2Switch"
                        ));
                    }
                }
            }
            for forbidden in [
                "security",
                "routing-instances",
                "firewall",
                "policy-options",
                "applications",
                "access",
                "forwarding-options",
            ] {
                if effective.children.get(forbidden).is_some_and(|n| n.active) {
                    return Err(format!(
                        "error: '{forbidden}' is not supported on L2Switch"
                    ));
                }
            }
            if let Some(protos) = effective.children.get("protocols").filter(|n| n.active) {
                for p in ["bgp", "ospf", "ospf3", "isis", "rip", "ldp", "mpls"] {
                    if protos.children.get(p).is_some_and(|n| n.active) {
                        return Err(format!(
                            "error: 'protocols {p}' is not supported on L2Switch"
                        ));
                    }
                }
            }
        }
        if kind == DeviceKind::L3Switch {
            if effective.children.get("security").is_some_and(|n| n.active) {
                return Err("error: 'security' is not supported on L3Switch".into());
            }
            if let Some(ifs) = effective.children.get("interfaces").filter(|n| n.active) {
                if ifs.children.get("st0").is_some_and(|n| n.active) {
                    return Err(
                        "error: tunnel interface 'st0' is not supported on L3Switch".into(),
                    );
                }
            }
        }
        if kind == DeviceKind::Srx && effective.children.get("poe").is_some_and(|n| n.active) {
            return Err("error: 'poe' is not supported on SRX".into());
        }
        Self::validate_effective_node_for_kind(
            effective,
            os_mode,
            Some(kind),
            kind.supports_ethernet_switching(),
        )
    }

    pub fn validate_node(
        node: &ConfigNode,
        os_mode: SwitchOsMode,
        is_switch: bool,
    ) -> Result<(), String> {
        let expanded_owned;
        let effective = if let Some(groups) = node.children.get("groups").filter(|n| n.active) {
            let mut e = node.clone();
            ConfigNode::expand_apply_groups(&mut e, groups);
            expanded_owned = e;
            &expanded_owned
        } else {
            node
        };
        Self::validate_effective_node_for_kind(effective, os_mode, None, is_switch)
    }

    fn validate_effective_node_for_kind(
        node: &ConfigNode,
        os_mode: SwitchOsMode,
        kind: Option<DeviceKind>,
        is_switch: bool,
    ) -> Result<(), String> {
        if is_switch {
            match os_mode {
                SwitchOsMode::Els => {
                    if node
                        .children
                        .get("ethernet-switching-options")
                        .is_some_and(|n| n.active)
                    {
                        return Err(
                            "error: 'ethernet-switching-options' is Legacy Non-ELS syntax; not valid in Modern ELS mode."
                                .into(),
                        );
                    }
                    if let Some(ifs) = node.children.get("interfaces").filter(|n| n.active) {
                        if ifs.children.get("vlan").is_some_and(|n| n.active) {
                            return Err(
                                "error: 'vlan.<unit>' SVI is Legacy Non-ELS syntax; use 'irb.<unit>' in Modern ELS mode."
                                    .into(),
                            );
                        }
                        for (_, if_node) in ifs.ordered_children() {
                            if !if_node.active {
                                continue;
                            }
                            if let Some(units) = if_node.children.get("unit").filter(|n| n.active) {
                                for (_, u_node) in units.ordered_children() {
                                    if !u_node.active {
                                        continue;
                                    }
                                    if let Some(eth) = u_node
                                        .children
                                        .get("family")
                                        .filter(|n| n.active)
                                        .and_then(|f| f.children.get("ethernet-switching"))
                                        .filter(|n| n.active)
                                    {
                                        if eth.children.get("port-mode").is_some_and(|n| n.active) {
                                            return Err(
                                                "error: 'port-mode' is Legacy Non-ELS syntax; use 'interface-mode' in Modern ELS mode (or switch OS mode to Legacy Non-ELS)."
                                                    .into(),
                                            );
                                        }
                                        if eth
                                            .children
                                            .get("native-vlan-id")
                                            .is_some_and(|n| n.active)
                                        {
                                            return Err(
                                                "error: 'family ethernet-switching native-vlan-id' is Legacy Non-ELS syntax; use 'set interfaces <if> native-vlan-id <vid>' in Modern ELS mode."
                                                    .into(),
                                            );
                                        }
                                    }
                                }
                            }
                        }
                    }
                    if let Some(vlans) = node.children.get("vlans").filter(|n| n.active) {
                        for (_, vnode) in vlans.ordered_children() {
                            if !vnode.active {
                                continue;
                            }
                            if vnode.children.get("interface").is_some_and(|n| n.active) {
                                return Err(
                                    "error: 'vlans <name> interface' is Legacy Non-ELS syntax; configure 'unit 0 family ethernet-switching vlan members' in Modern ELS mode."
                                        .into(),
                                );
                            }
                            if vnode
                                .children
                                .get("no-mac-learning")
                                .is_some_and(|n| n.active)
                            {
                                return Err(
                                    "error: 'vlans <name> no-mac-learning' is Legacy Non-ELS syntax; not valid in Modern ELS mode."
                                        .into(),
                                );
                            }
                            if vnode.children.get("vlan-range").is_some_and(|n| n.active) {
                                return Err(
                                    "error: 'vlans <name> vlan-range' is Legacy Non-ELS syntax; use 'vlan-id-list' in Modern ELS mode."
                                        .into(),
                                );
                            }
                            if let Some(l3_if) = vnode
                                .children
                                .get("l3-interface")
                                .filter(|n| n.active)
                                .and_then(first_active_key)
                            {
                                if l3_if.starts_with("vlan.") {
                                    return Err(
                                        "error: 'vlan.<unit>' SVI is Legacy Non-ELS syntax; use 'irb.<unit>' in Modern ELS mode."
                                            .into(),
                                    );
                                }
                            }
                        }
                    }
                }
                SwitchOsMode::Legacy => {
                    if node
                        .children
                        .get("switch-options")
                        .is_some_and(|n| n.active)
                    {
                        return Err(
                            "error: 'switch-options' is Modern ELS syntax; use 'ethernet-switching-options' in Legacy Non-ELS mode."
                                .into(),
                        );
                    }
                    if let Some(ifs) = node.children.get("interfaces").filter(|n| n.active) {
                        if ifs.children.get("irb").is_some_and(|n| n.active) {
                            return Err(
                                "error: 'irb.<unit>' SVI is Modern ELS syntax; use 'vlan.<unit>' in Legacy Non-ELS mode."
                                    .into(),
                            );
                        }
                        for (_, if_node) in ifs.ordered_children() {
                            if !if_node.active {
                                continue;
                            }
                            if if_node
                                .children
                                .get("native-vlan-id")
                                .is_some_and(|n| n.active)
                            {
                                return Err(
                                    "error: physical-level 'native-vlan-id' is Modern ELS syntax; use 'unit 0 family ethernet-switching native-vlan-id' in Legacy Non-ELS mode."
                                        .into(),
                                );
                            }
                            if let Some(units) = if_node.children.get("unit").filter(|n| n.active) {
                                for (_, u_node) in units.ordered_children() {
                                    if !u_node.active {
                                        continue;
                                    }
                                    if let Some(eth) = u_node
                                        .children
                                        .get("family")
                                        .filter(|n| n.active)
                                        .and_then(|f| f.children.get("ethernet-switching"))
                                        .filter(|n| n.active)
                                    {
                                        if eth
                                            .children
                                            .get("interface-mode")
                                            .is_some_and(|n| n.active)
                                        {
                                            return Err(
                                                "error: 'interface-mode' is Modern ELS syntax; use 'port-mode' in Legacy Non-ELS mode (or switch OS mode to Modern ELS)."
                                                    .into(),
                                            );
                                        }
                                    }
                                }
                            }
                        }
                    }
                    if let Some(vlans) = node.children.get("vlans").filter(|n| n.active) {
                        for (_, vnode) in vlans.ordered_children() {
                            if !vnode.active {
                                continue;
                            }
                            if let Some(l3_if) = vnode
                                .children
                                .get("l3-interface")
                                .filter(|n| n.active)
                                .and_then(first_active_key)
                            {
                                if l3_if.starts_with("irb.") {
                                    return Err(
                                        "error: 'irb.<unit>' SVI is Modern ELS syntax; use 'vlan.<unit>' in Legacy Non-ELS mode."
                                            .into(),
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }
        validate_active_semantics(node, kind, is_switch)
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

fn policy_term_has_any_from(term: &PolicyTerm) -> bool {
    term.has_unrecognized_match
        || term.from_protocol.is_some()
        || !term.from_protocols.is_empty()
        || !term.from_protocol_names.is_empty()
        || term.from_interface.is_some()
        || !term.from_interfaces.is_empty()
        || term.from_prefix_list.is_some()
        || !term.from_prefix_lists.is_empty()
        || !term.from_prefix_list_filters.is_empty()
        || !term.from_route_filters.is_empty()
        || !term.from_route_filters_ext.is_empty()
        || !term.from_as_paths.is_empty()
        || !term.from_communities.is_empty()
}

fn route_filter_matches_ext(
    route: Ipv4Cidr,
    filter_cidr: Ipv4Cidr,
    mode: RouteFilterMatchExt,
) -> bool {
    let within = route.prefix_len >= filter_cidr.prefix_len
        && (u32::from(route.network()) & filter_cidr.mask()) == filter_cidr.network_u32();
    match mode {
        RouteFilterMatchExt::Exact => {
            route.prefix_len == filter_cidr.prefix_len
                && route.network() == filter_cidr.network()
        }
        RouteFilterMatchExt::OrLonger => within,
        RouteFilterMatchExt::Longer => within && route.prefix_len > filter_cidr.prefix_len,
        RouteFilterMatchExt::Upto(max_len) => within && route.prefix_len <= max_len,
        RouteFilterMatchExt::PrefixLengthRange(lo, hi) => {
            within && route.prefix_len >= lo && route.prefix_len <= hi
        }
        RouteFilterMatchExt::Through(end_cidr) => {
            within
                && route.prefix_len <= end_cidr.prefix_len
                && (u32::from(end_cidr.network()) & route.mask()) == route.network_u32()
        }
    }
}

fn route_filter_matches_cidr(
    route: Ipv4Cidr,
    filter_cidr: Ipv4Cidr,
    mode: RouteFilterMatch,
) -> bool {
    route_filter_matches_ext(route, filter_cidr, mode.into())
}

fn policy_term_matches_route(
    dev: &Device,
    term: &PolicyTerm,
    prefix: Ipv4Cidr,
    proto: Option<RoutingProtocol>,
    iface: Option<&str>,
) -> bool {
    if term.has_unrecognized_match {
        return false;
    }
    if !term.from_protocols.is_empty() {
        if !proto.is_some_and(|p| term.from_protocols.contains(&p)) {
            return false;
        }
    } else if let Some(req_proto) = term.from_protocol {
        if proto != Some(req_proto) {
            return false;
        }
    }
    if !term.from_interfaces.is_empty() {
        let ok = iface.is_some_and(|i| {
            let norm_i = crate::protocols::security::normalize_protocol_if_name(i);
            term.from_interfaces.iter().any(|req_if| {
                i == req_if
                    || norm_i == crate::protocols::security::normalize_protocol_if_name(req_if)
            })
        });
        if !ok {
            return false;
        }
    } else if let Some(req_if) = &term.from_interface {
        let norm_req = crate::protocols::security::normalize_protocol_if_name(req_if);
        let ok = iface.is_some_and(|i| {
            i == req_if || crate::protocols::security::normalize_protocol_if_name(i) == norm_req
        });
        if !ok {
            return false;
        }
    }
    if !term.from_prefix_lists.is_empty() {
        let matched = term.from_prefix_lists.iter().any(|pl_name| {
            dev.policy_options
                .prefix_lists
                .get(pl_name)
                .is_some_and(|entries| {
                    entries
                        .iter()
                        .any(|e| e.prefix_len == prefix.prefix_len && e.network() == prefix.network())
                })
        });
        if !matched {
            return false;
        }
    } else if let Some(pl_name) = &term.from_prefix_list {
        let Some(entries) = dev.policy_options.prefix_lists.get(pl_name) else {
            return false;
        };
        if !entries
            .iter()
            .any(|e| e.prefix_len == prefix.prefix_len && e.network() == prefix.network())
        {
            return false;
        }
    }
    if !term.from_prefix_list_filters.is_empty() {
        let matched = term.from_prefix_list_filters.iter().any(|(pl_name, mode)| {
            dev.policy_options
                .prefix_lists
                .get(pl_name)
                .is_some_and(|entries| {
                    entries
                        .iter()
                        .any(|e| route_filter_matches_ext(prefix, *e, *mode))
                })
        });
        if !matched {
            return false;
        }
    }
    if !term.from_route_filters_ext.is_empty() {
        if !term
            .from_route_filters_ext
            .iter()
            .any(|(fc, mode)| route_filter_matches_ext(prefix, *fc, *mode))
        {
            return false;
        }
    } else if !term.from_route_filters.is_empty() {
        if !term
            .from_route_filters
            .iter()
            .any(|(fc, mode)| route_filter_matches_cidr(prefix, *fc, *mode))
        {
            return false;
        }
    } else if !term.from_route_filters_v6.is_empty() {
        // Term specifies only IPv6 route-filters; does not match IPv4 routes.
        return false;
    }
    true
}

fn route_filter_matches_ext_v6(
    route: Ipv6Cidr,
    filter_cidr: Ipv6Cidr,
    mode: RouteFilterMatchExt,
) -> bool {
    let f_net = u128::from(filter_cidr.addr) & filter_cidr.mask_u128();
    let r_net = u128::from(route.addr) & route.mask_u128();
    let within = route.prefix_len >= filter_cidr.prefix_len
        && (r_net & filter_cidr.mask_u128()) == f_net;
    match mode {
        RouteFilterMatchExt::Exact => route.prefix_len == filter_cidr.prefix_len && r_net == f_net,
        RouteFilterMatchExt::OrLonger => within,
        RouteFilterMatchExt::Longer => within && route.prefix_len > filter_cidr.prefix_len,
        RouteFilterMatchExt::Upto(max_len) => within && route.prefix_len <= max_len,
        RouteFilterMatchExt::PrefixLengthRange(lo, hi) => {
            within && route.prefix_len >= lo && route.prefix_len <= hi
        }
        RouteFilterMatchExt::Through(_) => within,
    }
}

fn policy_term_matches_route_v6(
    dev: &Device,
    term: &PolicyTerm,
    prefix: Ipv6Cidr,
    proto: Option<RoutingProtocol>,
    iface: Option<&str>,
) -> bool {
    if term.has_unrecognized_match {
        return false;
    }
    if !term.from_protocol_names.is_empty() {
        let pname = proto.map(|p| match p {
            RoutingProtocol::Direct => "direct",
            RoutingProtocol::Static => "static",
            RoutingProtocol::Ospf => "ospf3",
            RoutingProtocol::Isis => "isis",
            RoutingProtocol::Rip => "rip",
            RoutingProtocol::Bgp | RoutingProtocol::L3Vpn => "bgp",
            RoutingProtocol::Ldp => "ldp",
            RoutingProtocol::Aggregate => "aggregate",
            RoutingProtocol::Generate => "generate",
        });
        let matched = pname.is_some_and(|pn| {
            term.from_protocol_names.iter().any(|r| {
                r == pn
                    || (r == "aggregate" && pn == "generate")
                    || ((r == "ospf3" || r == "ospf") && pn == "ospf3")
            })
        });
        if !matched {
            return false;
        }
    } else if !term.from_protocols.is_empty() {
        if !proto.is_some_and(|p| term.from_protocols.contains(&p)) {
            return false;
        }
    } else if let Some(req_proto) = term.from_protocol {
        if proto != Some(req_proto) {
            return false;
        }
    }
    if !term.from_interfaces.is_empty() {
        let ok = iface.is_some_and(|i| {
            let norm_i = crate::protocols::security::normalize_protocol_if_name(i);
            term.from_interfaces.iter().any(|req_if| {
                i == req_if
                    || norm_i == crate::protocols::security::normalize_protocol_if_name(req_if)
            })
        });
        if !ok {
            return false;
        }
    } else if let Some(req_if) = &term.from_interface {
        let norm_req = crate::protocols::security::normalize_protocol_if_name(req_if);
        let ok = iface.is_some_and(|i| {
            i == req_if || crate::protocols::security::normalize_protocol_if_name(i) == norm_req
        });
        if !ok {
            return false;
        }
    }
    let p_net = u128::from(prefix.addr) & prefix.mask_u128();
    if !term.from_prefix_lists.is_empty() {
        let matched = term.from_prefix_lists.iter().any(|pl_name| {
            dev.policy_options
                .prefix_lists_v6
                .get(pl_name)
                .is_some_and(|entries| {
                    entries.iter().any(|e| {
                        e.prefix_len == prefix.prefix_len
                            && (u128::from(e.addr) & e.mask_u128()) == p_net
                    })
                })
        });
        if !matched {
            return false;
        }
    } else if let Some(pl_name) = &term.from_prefix_list {
        let Some(entries) = dev.policy_options.prefix_lists_v6.get(pl_name) else {
            return false;
        };
        if !entries.iter().any(|e| {
            e.prefix_len == prefix.prefix_len && (u128::from(e.addr) & e.mask_u128()) == p_net
        }) {
            return false;
        }
    }
    if !term.from_prefix_list_filters.is_empty() {
        let matched = term.from_prefix_list_filters.iter().any(|(pl_name, mode)| {
            dev.policy_options
                .prefix_lists_v6
                .get(pl_name)
                .is_some_and(|entries| {
                    entries
                        .iter()
                        .any(|e| route_filter_matches_ext_v6(prefix, *e, *mode))
                })
        });
        if !matched {
            return false;
        }
    }
    if !term.from_route_filters_v6.is_empty() {
        if !term
            .from_route_filters_v6
            .iter()
            .any(|(fc, mode)| route_filter_matches_ext_v6(prefix, *fc, *mode))
        {
            return false;
        }
    } else if !term.from_route_filters_ext.is_empty() || !term.from_route_filters.is_empty() {
        // Term specifies only IPv4 route-filters; does not match IPv6 routes.
        return false;
    }
    true
}

/// Evaluates `[edit routing-options forwarding-table export]` policies for a specific IPv6 route,
/// honoring `from` match conditions (`protocol`, `interface`, `prefix-list`, `route-filter`)
/// and term ordering (`reject` vs `load-balance per-packet`).
pub fn forwarding_table_allows_ecmp_for_route_v6(
    dev: &Device,
    prefix: Ipv6Cidr,
    protocol: Option<RoutingProtocol>,
    egress_if: Option<&str>,
) -> bool {
    let active = effective_active_config(dev);
    let Some(exp) = active
        .get_path(&[
            "routing-options".into(),
            "forwarding-table".into(),
            "export".into(),
        ])
        .filter(|n| n.active)
    else {
        return false;
    };
    for (pname, pnode) in exp.ordered_children() {
        if !pnode.active {
            continue;
        }
        let Some(stmt) = dev.policy_options.statements.get(pname) else {
            continue;
        };
        for term in &stmt.terms {
            if !policy_term_matches_route_v6(dev, term, prefix, protocol, egress_if) {
                continue;
            }
            if term.accept == Some(false) {
                return false;
            }
            if term.load_balance_per_packet {
                return true;
            }
            if term.accept == Some(true) {
                return false;
            }
        }
    }
    false
}

/// Evaluates `[edit routing-options forwarding-table export]` policies for a specific route,
/// honoring `from` match conditions (`protocol`, `interface`, `prefix-list`, `route-filter`)
/// and term ordering (`reject` vs `load-balance per-packet`).
pub fn forwarding_table_allows_ecmp_for_route(
    dev: &Device,
    prefix: Ipv4Cidr,
    proto: Option<RoutingProtocol>,
    iface: Option<&str>,
) -> bool {
    let active = effective_active_config(dev);
    let Some(exp) = active
        .get_path(&[
            "routing-options".into(),
            "forwarding-table".into(),
            "export".into(),
        ])
        .filter(|n| n.active)
    else {
        return false;
    };
    for (pname, pnode) in exp.ordered_children() {
        if !pnode.active {
            continue;
        }
        let Some(stmt) = dev.policy_options.statements.get(pname) else {
            continue;
        };
        for term in &stmt.terms {
            if !policy_term_matches_route(dev, term, prefix, proto, iface) {
                continue;
            }
            if term.accept == Some(false) {
                return false;
            }
            if term.load_balance_per_packet {
                return true;
            }
            if term.accept == Some(true) {
                return false;
            }
        }
    }
    false
}

fn protocol_active_in_config(dev: &Device, active: &ConfigNode, proto: RoutingProtocol) -> bool {
    match proto {
        RoutingProtocol::Direct => dev
            .interfaces
            .values()
            .any(|i| !i.ipv4.is_empty() || !i.ipv6.is_empty()),
        RoutingProtocol::Static => !dev.static_routes.is_empty() || !dev.static_routes_v6.is_empty(),
        RoutingProtocol::Ospf => {
            active
                .get_path(&["protocols".into(), "ospf".into()])
                .is_some_and(|n| n.active && !n.children.get("disable").is_some_and(|d| d.active))
                || active
                    .get_path(&["protocols".into(), "ospf3".into()])
                    .is_some_and(|n| {
                        n.active && !n.children.get("disable").is_some_and(|d| d.active)
                    })
        }
        RoutingProtocol::Isis => active
            .get_path(&["protocols".into(), "isis".into()])
            .is_some_and(|n| n.active && !n.children.get("disable").is_some_and(|d| d.active)),
        RoutingProtocol::Rip => active
            .get_path(&["protocols".into(), "rip".into()])
            .is_some_and(|n| n.active && !n.children.get("disable").is_some_and(|d| d.active)),
        RoutingProtocol::Bgp | RoutingProtocol::L3Vpn => active
            .get_path(&["protocols".into(), "bgp".into()])
            .is_some_and(|n| n.active && !n.children.get("disable").is_some_and(|d| d.active)),
        RoutingProtocol::Ldp => active
            .get_path(&["protocols".into(), "ldp".into()])
            .is_some_and(|n| n.active && !n.children.get("disable").is_some_and(|d| d.active)),
        RoutingProtocol::Aggregate => active
            .get_path(&["routing-options".into(), "aggregate".into()])
            .is_some_and(|n| n.active),
        RoutingProtocol::Generate => active
            .get_path(&["routing-options".into(), "generate".into()])
            .is_some_and(|n| n.active),
    }
}

fn compute_forwarding_table_ecmp(dev: &Device, active: &ConfigNode) -> bool {
    let Some(exp) = active
        .get_path(&[
            "routing-options".into(),
            "forwarding-table".into(),
            "export".into(),
        ])
        .filter(|n| n.active)
    else {
        return false;
    };
    for (pname, pnode) in exp.ordered_children() {
        if !pnode.active {
            continue;
        }
        let Some(stmt) = dev.policy_options.statements.get(pname) else {
            continue;
        };
        for term in &stmt.terms {
            let unconditional = !policy_term_has_any_from(term);
            if unconditional && term.accept == Some(false) {
                return false;
            }
            if term.accept == Some(false) {
                continue;
            }
            if !term.load_balance_per_packet {
                if unconditional && term.accept == Some(true) {
                    return false;
                }
                continue;
            }
            if term.has_unrecognized_match {
                continue;
            }
            // Term requests `load-balance per-packet`: verify its `from` constraints can match
            if !term.from_protocol_names.is_empty() {
                let any_active = term.from_protocol_names.iter().any(|name| match name.as_str() {
                    "direct" => protocol_active_in_config(dev, active, RoutingProtocol::Direct),
                    "static" => protocol_active_in_config(dev, active, RoutingProtocol::Static),
                    "ospf" => active
                        .get_path(&["protocols".into(), "ospf".into()])
                        .is_some_and(|n| {
                            n.active && !n.children.get("disable").is_some_and(|d| d.active)
                        }),
                    "ospf3" => active
                        .get_path(&["protocols".into(), "ospf3".into()])
                        .is_some_and(|n| {
                            n.active && !n.children.get("disable").is_some_and(|d| d.active)
                        }),
                    "isis" => protocol_active_in_config(dev, active, RoutingProtocol::Isis),
                    "rip" => protocol_active_in_config(dev, active, RoutingProtocol::Rip),
                    "bgp" => protocol_active_in_config(dev, active, RoutingProtocol::Bgp),
                    "ldp" => protocol_active_in_config(dev, active, RoutingProtocol::Ldp),
                    "aggregate" => {
                        protocol_active_in_config(dev, active, RoutingProtocol::Aggregate)
                    }
                    "generate" => {
                        protocol_active_in_config(dev, active, RoutingProtocol::Generate)
                    }
                    _ => false,
                });
                if !any_active {
                    continue;
                }
            } else if !term.from_protocols.is_empty() {
                if !term
                    .from_protocols
                    .iter()
                    .any(|p| protocol_active_in_config(dev, active, *p))
                {
                    continue;
                }
            } else if let Some(req_proto) = term.from_protocol {
                if !protocol_active_in_config(dev, active, req_proto) {
                    continue;
                }
            }
            if !term.from_interfaces.is_empty() {
                let any_if = term.from_interfaces.iter().any(|req_if| {
                    let norm = crate::protocols::security::normalize_protocol_if_name(req_if);
                    dev.interfaces.contains_key(req_if) || dev.interfaces.contains_key(&norm)
                });
                if !any_if {
                    continue;
                }
            } else if let Some(req_if) = &term.from_interface {
                let norm = crate::protocols::security::normalize_protocol_if_name(req_if);
                if !dev.interfaces.contains_key(req_if) && !dev.interfaces.contains_key(&norm) {
                    continue;
                }
            }
            if !term.from_prefix_lists.is_empty() {
                let any_pl = term.from_prefix_lists.iter().any(|pl_name| {
                    dev.policy_options
                        .prefix_lists
                        .get(pl_name)
                        .is_some_and(|v| !v.is_empty())
                        || dev
                            .policy_options
                            .prefix_lists_v6
                            .get(pl_name)
                            .is_some_and(|v| !v.is_empty())
                });
                if !any_pl {
                    continue;
                }
            } else if let Some(pl_name) = &term.from_prefix_list {
                let has_v4 = dev
                    .policy_options
                    .prefix_lists
                    .get(pl_name)
                    .is_some_and(|v| !v.is_empty());
                let has_v6 = dev
                    .policy_options
                    .prefix_lists_v6
                    .get(pl_name)
                    .is_some_and(|v| !v.is_empty());
                if !has_v4 && !has_v6 {
                    continue;
                }
            }
            return true;
        }
    }
    false
}

/// Compiles `device.junos.active` into live interfaces, VLANs, and static routes.
pub fn apply_junos_config(device: &mut Device) {
    let Some(junos) = device.junos.clone() else {
        return;
    };
    let expanded_active = junos.active.expanded_with_groups();
    let active = &expanded_active;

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
        iface.port_mode = if device.kind.is_switch() && iface.name != "lo0" {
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
            if !vnode.active || is_group_meta_key(vname) {
                continue;
            }
            let no_mac_learning = vnode
                .children
                .get("no-mac-learning")
                .is_some_and(|n| n.active);
            let description = vnode
                .children
                .get("description")
                .filter(|n| n.active)
                .and_then(first_active_key)
                .cloned()
                .unwrap_or_default();
            for list_key in ["vlan-id-list", "vlan-range"] {
                if let Some(vlist) = vnode.children.get(list_key).filter(|n| n.active) {
                    for (tok, vc) in vlist.ordered_children() {
                        if !vc.active {
                            continue;
                        }
                        if let Some((a, b)) = tok.split_once('-') {
                            if let (Ok(s), Ok(e)) = (a.parse::<u16>(), b.parse::<u16>()) {
                                if (1..=4094).contains(&s) && (1..=4094).contains(&e) && s <= e {
                                    for vid in s..=e {
                                        let name = format!("{vname}_{vid}");
                                        vlan_name_to_id.insert(name.clone(), vid);
                                        vlans.insert(
                                            vid,
                                            VlanConfig {
                                                name,
                                                vlan_id: vid,
                                                l3_interface: None,
                                                description: description.clone(),
                                                no_mac_learning,
                                            },
                                        );
                                    }
                                }
                            }
                        } else if let Ok(vid) = tok.parse::<u16>() {
                            if (1..=4094).contains(&vid) {
                                let name = format!("{vname}_{vid}");
                                vlan_name_to_id.insert(name.clone(), vid);
                                vlans.insert(
                                    vid,
                                    VlanConfig {
                                        name,
                                        vlan_id: vid,
                                        l3_interface: None,
                                        description: description.clone(),
                                        no_mac_learning,
                                    },
                                );
                            }
                        }
                    }
                }
            }
            let vid = vnode
                .children
                .get("vlan-id")
                .filter(|n| n.active)
                .and_then(first_active_key)
                .and_then(|s| s.parse::<u16>().ok())
                .filter(|&v| (1..=4094).contains(&v))
                .or_else(|| if vname == "default" { Some(1) } else { None });
            if let Some(vlan_id) = vid {
                let l3_interface = vnode
                    .children
                    .get("l3-interface")
                    .filter(|n| n.active)
                    .and_then(first_active_key)
                    .cloned();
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
    if device.kind.supports_ethernet_switching() && !vlans.contains_key(&1) {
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
            if is_group_meta_key(if_name) || !if_node.active {
                continue;
            }

            // SVI: irb unit X (ELS) or vlan unit X (Legacy) or st0 tunnel unit X
            if if_name == "irb" || if_name == "vlan" || if_name == "st0" {
                if (if_name == "irb" || if_name == "vlan")
                    && (!device.kind.supports_ethernet_switching()
                        || device.kind == DeviceKind::L2Switch)
                {
                    continue;
                }
                if if_name == "st0" && device.kind != DeviceKind::Srx {
                    continue;
                }
                if let Some(unit_node) = if_node.children.get("unit").filter(|n| n.active) {
                    for (unit_str, u_node) in &unit_node.children {
                        if is_group_meta_key(unit_str) || !u_node.active {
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

            // Create `aeX` only for numeric indices within range (avoid non-numeric MAC collision with ae0)
            if if_name.starts_with("ae") && !device.interfaces.contains_key(if_name) {
                if let Ok(idx) = if_name[2..].parse::<usize>() {
                    if idx < 16 {
                        let mut ae =
                            Interface::new_logical(if_name, MacAddr::for_interface(device.id, 100 + idx));
                        ae.link_up = false;
                        device.interfaces.insert(if_name.clone(), ae);
                    }
                }
            }

            // Physical / lo0 / aeX interface
            let Some(iface) = device.interfaces.get_mut(if_name) else {
                continue;
            };
            if if_node.children.get("disable").is_some_and(|n| n.active) {
                iface.admin_up = false;
            }
            if let Some(mac_val) = if_node
                .children
                .get("mac")
                .filter(|n| n.active)
                .and_then(first_active_key)
                .and_then(|s| s.parse::<MacAddr>().ok())
            {
                iface.mac = mac_val;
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
            let has_vlan_tagging = if_node.children.get("vlan-tagging").is_some_and(|n| n.active)
                || if_node
                    .children
                    .get("flexible-vlan-tagging")
                    .is_some_and(|n| n.active);

            if let Some(units) = if_node.children.get("unit").filter(|n| n.active) {
                let mut router_subifs: Vec<(String, Interface)> = Vec::new();
                for (unit_id, u_node) in &units.children {
                    if !u_node.active {
                        continue;
                    }
                    let explicit_vid = u_node
                        .children
                        .get("vlan-id")
                        .filter(|n| n.active)
                        .and_then(first_active_key)
                        .and_then(|s| s.parse::<u16>().ok())
                        .filter(|&v| (1..=4094).contains(&v));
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
                        }
                        if has_vlan_tagging {
                            if let Some(v) = explicit_vid {
                                iface.port_mode = SwitchPortMode::Access { vlan_id: v };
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
                            if !(has_vlan_tagging && explicit_vid.is_some()) {
                                iface.port_mode = SwitchPortMode::Routed;
                            }
                            iface.ipv4.extend(ips4);
                            iface.ipv6.extend(ips6);
                            iface.filter_input = fi4;
                            iface.filter_output = fo4;
                            iface.filter_input_v6 = fi6;
                            iface.filter_output_v6 = fo6;
                            vrrp_groups.extend(parse_unit_vrrp(u_node, if_name));
                        }
                    } else {
                        // Non-0 sub-interface (keep even without inet/inet6)
                        let sub_name = format!("{if_name}.{unit_id}");
                        let vid = if if_name == "lo0" {
                            None
                        } else {
                            explicit_vid.or_else(|| {
                                unit_id
                                    .parse::<u16>()
                                    .ok()
                                    .filter(|&v| (1..=4094).contains(&v))
                            })
                        };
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
                        if let Some(fam) = u_node.children.get("family").filter(|n| n.active) {
                            let has_inet = fam.children.get("inet").is_some_and(|n| n.active);
                            let has_inet6 = fam.children.get("inet6").is_some_and(|n| n.active);
                            if has_inet {
                                sub.ipv4 = parse_unit_ipv4(u_node);
                            }
                            if has_inet6 {
                                sub.ipv6 = parse_unit_ipv6(u_node);
                            }
                            if has_inet || has_inet6 {
                                let (fi4, fo4, fi6, fo6) = parse_unit_filters(u_node);
                                sub.filter_input = fi4;
                                sub.filter_output = fo4;
                                sub.filter_input_v6 = fi6;
                                sub.filter_output_v6 = fo6;
                                vrrp_groups.extend(parse_unit_vrrp(u_node, &sub_name));
                            }
                        }
                        if if_name == "lo0" {
                            sub.port_mode = SwitchPortMode::Routed;
                        } else if let Some(v) = vid {
                            sub.port_mode = SwitchPortMode::Access { vlan_id: v };
                        }
                        router_subifs.push((sub_name, sub));
                    }
                }
                for (sname, sub) in router_subifs {
                    device.interfaces.insert(sname, sub);
                }
            }
        }
    }
    device.lag_members = lag_members;
    // Preserve prior VRRP (is_master, master_ip) across config re-apply so `no-preempt`
    // incumbents survive CLI commits without resetting to hardcoded `is_master: true`.
    let prev_vrrp: BTreeMap<(String, u8), (bool, Ipv4Addr)> = device
        .vrrp_groups
        .iter()
        .map(|v| ((v.interface.clone(), v.group_id), (v.is_master, v.master_ip)))
        .collect();
    for vg in &mut vrrp_groups {
        if let Some(&(was_master, prev_master_ip)) =
            prev_vrrp.get(&(vg.interface.clone(), vg.group_id))
        {
            vg.is_master = was_master;
            vg.master_ip = prev_master_ip;
        }
    }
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

    // 4. Parse static IPv4 & IPv6 routes (including `rib inet.0 static` and `rib inet6.0 static`)
    let mut routes = Vec::new();
    let mut routes_v6 = Vec::new();
    if let Some(ro_root) = active.children.get("routing-options").filter(|n| n.active) {
        if let Some(st) = ro_root.children.get("static").filter(|n| n.active) {
            routes = parse_static_routes_from_node(st);
        }
        if let Some(rib) = ro_root.children.get("rib").filter(|n| n.active) {
            if let Some(v4rib) = rib.children.get("inet.0").filter(|n| n.active) {
                if let Some(st4) = v4rib.children.get("static").filter(|n| n.active) {
                    routes.extend(parse_static_routes_from_node(st4));
                }
            }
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
    device.ecmp_load_balance = compute_forwarding_table_ecmp(device, active);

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
                let mut shared = Vec::new();
                for (k, c) in vt.ordered_children() {
                    if c.active && k != "import" && k != "export" {
                        shared.push(k.clone());
                    }
                }
                if let Some(imp) = vt.children.get("import").filter(|n| n.active) {
                    for (k, c) in imp.ordered_children() {
                        if c.active {
                            rt_imp.push(k.clone());
                        }
                    }
                }
                if rt_imp.is_empty() {
                    rt_imp.extend(shared.iter().cloned());
                }
                if let Some(exp) = vt.children.get("export").filter(|n| n.active) {
                    for (k, c) in exp.ordered_children() {
                        if c.active {
                            rt_exp.push(k.clone());
                        }
                    }
                }
                if rt_exp.is_empty() {
                    rt_exp.extend(shared);
                }
            }
            let mut ri_static = rnode
                .children
                .get("routing-options")
                .filter(|n| n.active)
                .and_then(|n| n.children.get("static"))
                .filter(|n| n.active)
                .map(parse_static_routes_from_node)
                .unwrap_or_default();
            if let Some(rib_st) = rnode
                .children
                .get("routing-options")
                .filter(|n| n.active)
                .and_then(|n| n.children.get("rib"))
                .filter(|n| n.active)
                .and_then(|n| n.children.get(&format!("{rname}.inet.0")))
                .filter(|n| n.active)
                .and_then(|n| n.children.get("static"))
                .filter(|n| n.active)
            {
                ri_static.extend(parse_static_routes_from_node(rib_st));
            }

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
    let prev_dnat_rev_proto = std::mem::take(&mut device.security.dnat_reverse_proto);
    let prev_logs = std::mem::take(&mut device.security.security_logs);
    let mut new_sec = parse_security_state(active);
    new_sec.nat_pools = nat_pools;
    new_sec.flow_sessions = prev_sessions;
    new_sec.next_session_id = prev_next_sid;
    new_sec.dnat_reverse = prev_dnat_rev;
    new_sec.dnat_reverse_proto = prev_dnat_rev_proto;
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
    let mut new_dot1x = parse_dot1x_ports(active);
    for (phys, st) in &mut new_dot1x {
        if let Some(prev) = device.dot1x_ports.get(phys) {
            st.authenticated_macs = prev.authenticated_macs.clone();
        }
    }
    device.dot1x_ports = new_dot1x;
    device.junos_dhcp_pools = parse_junos_dhcp_pools(active);
    device.dhcp_relay = parse_dhcp_relay(active);

    if let Some(poe_ifs) = active
        .get_path(&["poe".into(), "interface".into()])
        .filter(|n| n.active)
    {
        // Pass 1: Apply `poe interface all disable` baseline first
        if poe_ifs
            .children
            .get("all")
            .is_some_and(|n| n.active && n.children.get("disable").is_some_and(|d| d.active))
        {
            for iface in device.interfaces.values_mut() {
                if !iface.is_logical && iface.name != "lo0" {
                    iface.poe_disabled = true;
                }
            }
        }
        // Pass 2: Specific per-interface PoE entries override `all disable`
        for (if_spec, inode) in &poe_ifs.children {
            if if_spec == "all" || is_group_meta_key(if_spec) || !inode.active {
                continue;
            }
            let phys = if_spec.split('.').next().unwrap_or(if_spec);
            if let Some(iface) = device.interfaces.get_mut(phys) {
                iface.poe_disabled = inode.children.get("disable").is_some_and(|n| n.active);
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
        let route_resolve = rnode.children.get("resolve").is_some_and(|n| n.active);

        if let Some(nh_node) = rnode.children.get("next-hop").filter(|n| n.active) {
            for (nh_str, nh_child) in &nh_node.children {
                if !nh_child.active {
                    continue;
                }
                let nh_resolve =
                    route_resolve || nh_child.children.get("resolve").is_some_and(|n| n.active);
                if let Ok(ip) = nh_str.parse::<Ipv4Addr>() {
                    routes.push(StaticRoute {
                        prefix,
                        next_hop: RouteNextHop::Ip(ip),
                        preference: pref,
                        resolve: nh_resolve,
                    });
                } else if !nh_str.is_empty() {
                    routes.push(StaticRoute {
                        prefix,
                        next_hop: RouteNextHop::Interface(nh_str.clone()),
                        preference: pref,
                        resolve: false,
                    });
                }
            }
        }
        if let Some(nt_node) = rnode.children.get("next-table").filter(|n| n.active) {
            if let Some(tname) = first_active_key(nt_node) {
                routes.push(StaticRoute {
                    prefix,
                    next_hop: RouteNextHop::NextTable(tname.clone()),
                    preference: pref,
                    resolve: false,
                });
            }
        }
        if rnode.children.get("discard").is_some_and(|n| n.active) {
            routes.push(StaticRoute {
                prefix,
                next_hop: RouteNextHop::Discard,
                preference: pref,
                resolve: false,
            });
        }
        if rnode.children.get("reject").is_some_and(|n| n.active) {
            routes.push(StaticRoute {
                prefix,
                next_hop: RouteNextHop::Reject,
                preference: pref,
                resolve: false,
            });
        }
        if let Some(qnh_node) = rnode
            .children
            .get("qualified-next-hop")
            .filter(|n| n.active)
        {
            for (nh_str, qnode) in qnh_node.ordered_children() {
                if !qnode.active {
                    continue;
                }
                let qpref = qnode
                    .children
                    .get("preference")
                    .filter(|n| n.active)
                    .and_then(first_active_key)
                    .and_then(|s| s.parse::<u32>().ok())
                    .unwrap_or(pref);
                if let Ok(ip) = nh_str.parse::<Ipv4Addr>() {
                    let qresolve =
                        route_resolve || qnode.children.get("resolve").is_some_and(|n| n.active);
                    routes.push(StaticRoute {
                        prefix,
                        next_hop: RouteNextHop::Ip(ip),
                        preference: qpref,
                        resolve: qresolve,
                    });
                } else if !nh_str.is_empty() {
                    routes.push(StaticRoute {
                        prefix,
                        next_hop: RouteNextHop::Interface(nh_str.clone()),
                        preference: qpref,
                        resolve: false,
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
        let route_resolve = rnode.children.get("resolve").is_some_and(|n| n.active);

        if let Some(nh_node) = rnode.children.get("next-hop").filter(|n| n.active) {
            for (nh_str, nh_child) in &nh_node.children {
                if !nh_child.active {
                    continue;
                }
                let nh_resolve =
                    route_resolve || nh_child.children.get("resolve").is_some_and(|n| n.active);
                if let Ok(ip) = nh_str.parse::<Ipv6Addr>() {
                    routes.push(StaticRouteV6 {
                        prefix,
                        next_hop: RouteNextHopV6::Ip(ip),
                        preference: pref,
                        resolve: nh_resolve,
                    });
                }
            }
        }
        if let Some(nt_node) = rnode.children.get("next-table").filter(|n| n.active) {
            if let Some(tname) = first_active_key(nt_node) {
                routes.push(StaticRouteV6 {
                    prefix,
                    next_hop: RouteNextHopV6::NextTable(tname.clone()),
                    preference: pref,
                    resolve: false,
                });
            }
        }
        if rnode.children.get("discard").is_some_and(|n| n.active) {
            routes.push(StaticRouteV6 {
                prefix,
                next_hop: RouteNextHopV6::Discard,
                preference: pref,
                resolve: false,
            });
        }
        if rnode.children.get("reject").is_some_and(|n| n.active) {
            routes.push(StaticRouteV6 {
                prefix,
                next_hop: RouteNextHopV6::Reject,
                preference: pref,
                resolve: false,
            });
        }
        if let Some(qnh_node) = rnode
            .children
            .get("qualified-next-hop")
            .filter(|n| n.active)
        {
            for (ip_str, qnode) in qnh_node.ordered_children() {
                if !qnode.active {
                    continue;
                }
                if let Ok(ip) = ip_str.parse::<Ipv6Addr>() {
                    let qpref = qnode
                        .children
                        .get("preference")
                        .filter(|n| n.active)
                        .and_then(first_active_key)
                        .and_then(|s| s.parse::<u32>().ok())
                        .unwrap_or(pref);
                    let qresolve =
                        route_resolve || qnode.children.get("resolve").is_some_and(|n| n.active);
                    routes.push(StaticRouteV6 {
                        prefix,
                        next_hop: RouteNextHopV6::Ip(ip),
                        preference: qpref,
                        resolve: qresolve,
                    });
                }
            }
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
        let Ok(_local_cidr) = cidr_str.parse::<Ipv4Cidr>() else {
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
                .filter(|&p| (1..=255).contains(&p))
                .unwrap_or(100);
            out.push(VrrpGroupState {
                interface: if_name.to_string(),
                group_id: gid,
                virtual_ip: vip,
                virtual_mac: MacAddr([0x00, 0x00, 0x5e, 0x00, 0x01, gid]),
                priority: prio,
                is_master: false,
                master_ip: Ipv4Addr::UNSPECIFIED,
            });
        }
    }
    out
}

fn collect_allowed_macs(inode: &ConfigNode) -> BTreeSet<MacAddr> {
    let mut allowed_macs = BTreeSet::new();
    for key in ["static-mac", "allowed-mac"] {
        if let Some(sm) = inode.children.get(key).filter(|n| n.active) {
            for (mac_s, mc) in sm.ordered_children() {
                if !mc.active {
                    continue;
                }
                if let Ok(mac) = mac_s.parse::<MacAddr>() {
                    allowed_macs.insert(mac);
                }
            }
        }
    }
    allowed_macs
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
        for (if_spec, inode) in ifs.ordered_children() {
            if !inode.active {
                continue;
            }
            let phys = if_spec.split('.').next().unwrap_or(if_spec).to_string();
            let lim_node = inode.children.get("mac-limit").filter(|n| n.active);
            let lim = lim_node.and_then(|n| {
                n.ordered_children()
                    .into_iter()
                    .find(|(k, c)| c.active && k.parse::<usize>().is_ok())
                    .and_then(|(k, _)| k.parse::<usize>().ok())
            });
            let shutdown_on_violation = inode
                .get_path(&["mac-limit".into(), "action".into(), "shutdown".into()])
                .is_some_and(|n| n.active)
                || lim_node.is_some_and(|n| {
                    n.ordered_children().into_iter().any(|(k, c)| {
                        c.active
                            && k.parse::<usize>().is_ok()
                            && c.get_path(&["action".into(), "shutdown".into()])
                                .is_some_and(|s| s.active)
                    })
                });
            let static_macs = BTreeMap::new();
            let allowed_macs = collect_allowed_macs(inode);
            if lim.is_some() || shutdown_on_violation || !allowed_macs.is_empty() {
                map.insert(
                    phys,
                    PortSecurityConfig {
                        mac_limit: lim.unwrap_or(0),
                        shutdown_on_violation,
                        static_macs,
                        allowed_macs,
                    },
                );
            }
        }
    }
    // ELS: `switch-options interface <if> interface-mac-limit <n> [packet-action shutdown]`
    if let Some(ifs) = active
        .get_path(&["switch-options".into(), "interface".into()])
        .filter(|n| n.active)
    {
        for (if_spec, inode) in ifs.ordered_children() {
            if !inode.active {
                continue;
            }
            let phys = if_spec.split('.').next().unwrap_or(if_spec).to_string();
            let iml_node = inode.children.get("interface-mac-limit").filter(|n| n.active);
            let lim = iml_node.and_then(|n| {
                n.ordered_children()
                    .into_iter()
                    .find(|(k, c)| c.active && k.parse::<usize>().is_ok())
                    .and_then(|(k, _)| k.parse::<usize>().ok())
            });
            let shutdown_on_violation = iml_node
                .and_then(|n| n.children.get("packet-action"))
                .or_else(|| inode.children.get("packet-action"))
                .filter(|n| n.active)
                .is_some_and(|n| n.children.get("shutdown").is_some_and(|s| s.active))
                || iml_node.is_some_and(|n| {
                    n.ordered_children().into_iter().any(|(k, c)| {
                        c.active
                            && k.parse::<usize>().is_ok()
                            && c.get_path(&["packet-action".into(), "shutdown".into()])
                                .is_some_and(|s| s.active)
                    })
                });
            let allowed_macs = collect_allowed_macs(inode);
            if lim.is_some() || shutdown_on_violation || !allowed_macs.is_empty() {
                map.insert(
                    phys,
                    PortSecurityConfig {
                        mac_limit: lim.unwrap_or(0),
                        shutdown_on_violation,
                        static_macs: BTreeMap::new(),
                        allowed_macs,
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

fn default_dhcp_range(network: Ipv4Cidr) -> (Ipv4Addr, Ipv4Addr) {
    let base = network.network_u32();
    let bcast = u32::from(network.broadcast());
    if network.prefix_len >= 31 {
        return (Ipv4Addr::from(base), Ipv4Addr::from(bcast));
    }
    let first_host = base.saturating_add(1);
    let last_host = bcast.saturating_sub(1);
    let low = base.saturating_add(10).clamp(first_host, last_host);
    let high = base.saturating_add(200).clamp(low, last_host);
    (Ipv4Addr::from(low), Ipv4Addr::from(high))
}

fn parse_junos_dhcp_pools(active: &ConfigNode) -> Vec<JunosDhcpPool> {
    let mut pools = Vec::new();
    let Some(pnode_root) = active
        .get_path(&["access".into(), "address-assignment".into(), "pool".into()])
        .filter(|n| n.active)
    else {
        return pools;
    };
    for (pname, pnode) in pnode_root.ordered_children() {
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
        let (mut low, mut high) = default_dhcp_range(network);
        if let Some(range) = inet.children.get("range").filter(|n| n.active) {
            if let Some((_, rnode)) = range.ordered_children().into_iter().find(|(_, n)| n.active) {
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
        for (cidr_str, pnode) in legacy_pools.ordered_children() {
            if !pnode.active {
                continue;
            }
            let Ok(network) = cidr_str.parse::<Ipv4Cidr>() else {
                continue;
            };
            let (mut low, mut high) = default_dhcp_range(network);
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
    let mut server_groups: BTreeMap<String, Vec<Ipv4Addr>> = BTreeMap::new();
    if let Some(sg) = relay.children.get("server-group").filter(|n| n.active) {
        for (gname, gnode) in sg.ordered_children() {
            if !gnode.active {
                continue;
            }
            let ips = server_groups.entry(gname.clone()).or_default();
            for (k, c) in gnode.ordered_children() {
                if !c.active {
                    continue;
                }
                if let Ok(ip) = k.parse::<Ipv4Addr>() {
                    if !ips.contains(&ip) {
                        ips.push(ip);
                    }
                }
            }
        }
    }
    let relay_active_sg = relay
        .children
        .get("active-server-group")
        .filter(|n| n.active);
    let mut server_ips = Vec::new();
    let mut interfaces = Vec::new();
    let mut saw_active_sg = false;
    if let Some(grps) = relay.children.get("group").filter(|n| n.active) {
        for (_, gnode) in grps.ordered_children() {
            if !gnode.active {
                continue;
            }
            if let Some(active_sg_node) = gnode
                .children
                .get("active-server-group")
                .filter(|n| n.active)
                .or(relay_active_sg)
            {
                saw_active_sg = true;
                for (sg_name, sgc) in active_sg_node.ordered_children() {
                    if !sgc.active {
                        continue;
                    }
                    if let Some(ips) = server_groups.get(sg_name) {
                        for &ip in ips {
                            if !server_ips.contains(&ip) {
                                server_ips.push(ip);
                            }
                        }
                    }
                }
            }
            if let Some(ifs) = gnode.children.get("interface").filter(|n| n.active) {
                for (k, c) in ifs.ordered_children() {
                    if !c.active {
                        continue;
                    }
                    let normalized = if k.starts_with("irb.") || k.starts_with("vlan.") {
                        k.clone()
                    } else {
                        k.strip_suffix(".0").unwrap_or(k).to_string()
                    };
                    if !interfaces.contains(&normalized) {
                        interfaces.push(normalized);
                    }
                }
            }
        }
    }
    if !saw_active_sg {
        if let Some(active_sg_node) = relay_active_sg {
            saw_active_sg = true;
            for (sg_name, sgc) in active_sg_node.ordered_children() {
                if !sgc.active {
                    continue;
                }
                if let Some(ips) = server_groups.get(sg_name) {
                    for &ip in ips {
                        if !server_ips.contains(&ip) {
                            server_ips.push(ip);
                        }
                    }
                }
            }
        }
    }
    if !saw_active_sg {
        for ips in server_groups.values() {
            for &ip in ips {
                if !server_ips.contains(&ip) {
                    server_ips.push(ip);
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
    node.ordered_children()
        .into_iter()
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

fn is_svi_ref_path(path: &[String]) -> bool {
    let strs: Vec<&str> = path.iter().map(String::as_str).collect();
    matches!(
        strs.as_slice(),
        ["vlans", _, "l3-interface"]
            | ["forwarding-options", "dhcp-relay", "group", _, "interface"]
            | ["routing-instances", _, "interface"]
            | ["security", "zones", "security-zone", _, "interfaces"]
            | ["protocols", .., "interface"]
            | [.., "next-hop"]
            | [.., "qualified-next-hop"]
    )
}

fn insert_or_merge(parent: &mut ConfigNode, key: String, node: ConfigNode) {
    parent.ensure_child_order(&key);
    if let Some(existing) = parent.children.get_mut(&key) {
        ConfigNode::merge_nodes(existing, node);
    } else {
        parent.children.insert(key, node);
    }
}

fn migrate_config_node(node: &ConfigNode, target: SwitchOsMode, path: &[String]) -> ConfigNode {
    let mut out = ConfigNode {
        children: BTreeMap::new(),
        active: node.active,
        annotation: node.annotation.clone(),
        child_order: Vec::new(),
        protected: node.protected,
        inherited_from: node.inherited_from.clone(),
    };
    for (k, child) in node.ordered_children() {
        let mut child_path = path.to_vec();
        child_path.push(k.clone());
        let mut migrated = migrate_config_node(child, target, &child_path);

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
            (SwitchOsMode::Els, [p0, _]) if p0 == "vlans" && k == "vlan-range" => {
                "vlan-id-list".to_string()
            }
            _ if is_svi_ref_path(path) => translate_svi_token(k, target),
            _ => k.clone(),
        };

        // Handle physical vs ethernet-switching native-vlan-id relocation on `interfaces <if>`
        if child_path.len() == 2 && child_path[0] == "interfaces" {
            match target {
                SwitchOsMode::Els => {
                    if let Some(u0) = migrated
                        .children
                        .get_mut("unit")
                        .and_then(|u| u.children.get_mut("0"))
                    {
                        if let Some(eth) = u0
                            .children
                            .get_mut("family")
                            .and_then(|f| f.children.get_mut("ethernet-switching"))
                        {
                            if let Some(nv) = eth.children.remove("native-vlan-id") {
                                eth.child_order.retain(|x| x != "native-vlan-id");
                                insert_or_merge(&mut migrated, "native-vlan-id".to_string(), nv);
                            }
                        }
                    }
                }
                SwitchOsMode::Legacy => {
                    // Only relocate into `unit 0 family ethernet-switching` if it already exists.
                    let has_eth_sw = migrated
                        .get_path(&[
                            "unit".into(),
                            "0".into(),
                            "family".into(),
                            "ethernet-switching".into(),
                        ])
                        .is_some();
                    if has_eth_sw {
                        if let Some(nv) = migrated.children.remove("native-vlan-id") {
                            migrated.child_order.retain(|x| x != "native-vlan-id");
                            if let Some(eth) = migrated.get_path_mut(&[
                                "unit".into(),
                                "0".into(),
                                "family".into(),
                                "ethernet-switching".into(),
                            ]) {
                                insert_or_merge(eth, "native-vlan-id".to_string(), nv);
                            }
                        }
                    }
                }
            }
        }

        insert_or_merge(&mut out, new_key, migrated);
    }
    out
}

fn migrate_config_tree(node: &ConfigNode, target: SwitchOsMode, path: &[String]) -> ConfigNode {
    let mut out = migrate_config_node(node, target, path);
    if !path.is_empty() {
        return out;
    }

    match target {
        SwitchOsMode::Els => {
            // 1. Port-security: `switch-options secure-access-port interface <if>` -> `switch-options interface <if>`
            if let Some(so) = out.children.get_mut("switch-options") {
                if let Some(mut sap) = so.children.remove("secure-access-port") {
                    so.child_order.retain(|k| k != "secure-access-port");
                    if let Some(ifs) = sap.children.remove("interface") {
                        so.ensure_child_order("interface");
                        let dst_ifs = so.children.entry("interface".into()).or_default();
                        for (if_spec, mut inode) in ifs.ordered_children()
                            .into_iter()
                            .map(|(k, v)| (k.clone(), v.clone()))
                            .collect::<Vec<_>>()
                        {
                            if let Some(mut ml) = inode.children.remove("mac-limit") {
                                inode.child_order.retain(|k| k != "mac-limit");
                                if let Some(act) = ml.children.remove("action") {
                                    ml.child_order.retain(|k| k != "action");
                                    insert_or_merge(&mut ml, "packet-action".to_string(), act);
                                }
                                insert_or_merge(&mut inode, "interface-mac-limit".to_string(), ml);
                            }
                            insert_or_merge(dst_ifs, if_spec, inode);
                        }
                    }
                    for (k, v) in sap
                        .ordered_children()
                        .into_iter()
                        .map(|(k, v)| (k.clone(), v.clone()))
                        .collect::<Vec<_>>()
                    {
                        insert_or_merge(so, k, v);
                    }
                }
            }

            // 2. VLAN bindings: `vlans <name> interface <if.unit>` -> `interfaces <if> unit <unit> family ethernet-switching vlan members <name>`
            let mut moved_bindings: Vec<(String, String, String, ConfigNode)> = Vec::new();
            if let Some(vlans) = out.children.get_mut("vlans") {
                for (vname, vnode) in &mut vlans.children {
                    if let Some(if_node) = vnode.children.remove("interface") {
                        vnode.child_order.retain(|k| k != "interface");
                        for (if_spec, if_entry) in if_node.ordered_children() {
                            let (phys, unit) = match if_spec.split_once('.') {
                                Some((p, u)) => (p.to_string(), u.to_string()),
                                None => (if_spec.clone(), "0".to_string()),
                            };
                            let mut member = ConfigNode::new();
                            member.active = vnode.active && if_node.active && if_entry.active;
                            member.protected = if_entry.protected;
                            member.annotation = if_entry.annotation.clone();
                            moved_bindings.push((phys, unit, vname.clone(), member));
                        }
                    }
                }
            }
            if !moved_bindings.is_empty() {
                out.ensure_child_order("interfaces");
                let ifs_root = out.children.entry("interfaces".into()).or_default();
                for (phys, unit, vname, member) in moved_bindings {
                    ifs_root.ensure_child_order(&phys);
                    let if_node = ifs_root.children.entry(phys).or_default();
                    if_node.ensure_child_order("unit");
                    let uroot = if_node.children.entry("unit".into()).or_default();
                    uroot.ensure_child_order(&unit);
                    let unode = uroot.children.entry(unit).or_default();
                    unode.ensure_child_order("family");
                    let fam = unode.children.entry("family".into()).or_default();
                    fam.ensure_child_order("ethernet-switching");
                    let eth = fam.children.entry("ethernet-switching".into()).or_default();
                    eth.ensure_child_order("vlan");
                    let vn = eth.children.entry("vlan".into()).or_default();
                    vn.ensure_child_order("members");
                    let members = vn.children.entry("members".into()).or_default();
                    insert_or_merge(members, vname, member);
                }
            }
        }
        SwitchOsMode::Legacy => {
            // 1. Port-security: `ethernet-switching-options interface <if>` -> `ethernet-switching-options secure-access-port interface <if>`
            if let Some(eso) = out.children.get_mut("ethernet-switching-options") {
                if let Some(ifs) = eso.children.remove("interface") {
                    eso.child_order.retain(|k| k != "interface");
                    eso.ensure_child_order("secure-access-port");
                    let sap = eso.children.entry("secure-access-port".into()).or_default();
                    sap.ensure_child_order("interface");
                    let dst_ifs = sap.children.entry("interface".into()).or_default();
                    for (if_spec, mut inode) in ifs
                        .ordered_children()
                        .into_iter()
                        .map(|(k, v)| (k.clone(), v.clone()))
                        .collect::<Vec<_>>()
                    {
                        let top_pa = inode.children.remove("packet-action");
                        if top_pa.is_some() {
                            inode.child_order.retain(|k| k != "packet-action");
                        }
                        if let Some(mut iml) = inode.children.remove("interface-mac-limit") {
                            inode.child_order.retain(|k| k != "interface-mac-limit");
                            if let Some(pa) = iml.children.remove("packet-action") {
                                iml.child_order.retain(|k| k != "packet-action");
                                insert_or_merge(&mut iml, "action".to_string(), pa);
                            }
                            if let Some(pa) = top_pa {
                                insert_or_merge(&mut iml, "action".to_string(), pa);
                            }
                            insert_or_merge(&mut inode, "mac-limit".to_string(), iml);
                        } else if let Some(pa) = top_pa {
                            let mut ml = ConfigNode::new();
                            insert_or_merge(&mut ml, "action".to_string(), pa);
                            insert_or_merge(&mut inode, "mac-limit".to_string(), ml);
                        }
                        insert_or_merge(dst_ifs, if_spec, inode);
                    }
                }
            }

            // 2. VLAN bindings: `interfaces <if> unit <unit> family ethernet-switching vlan members <name>` -> `vlans <name> interface <if>.<unit>`
            let defined_vlan_names: BTreeSet<String> = out
                .children
                .get("vlans")
                .map(|v| v.children.keys().cloned().collect())
                .unwrap_or_default();
            let mut moved_bindings: Vec<(String, String, ConfigNode)> = Vec::new();
            if let Some(ifs_root) = out.children.get_mut("interfaces") {
                for (phys, if_node) in &mut ifs_root.children {
                    if let Some(uroot) = if_node.children.get_mut("unit") {
                        for (unit, unode) in &mut uroot.children {
                            if let Some(eth) = unode
                                .children
                                .get_mut("family")
                                .and_then(|f| f.children.get_mut("ethernet-switching"))
                            {
                                let mut remove_vlan_node = false;
                                if let Some(vn) = eth.children.get_mut("vlan") {
                                    let mut remove_members_node = false;
                                    if let Some(members) = vn.children.get_mut("members") {
                                        let to_move: Vec<String> = members
                                            .ordered_children()
                                            .into_iter()
                                            .map(|(k, _)| k.clone())
                                            .filter(|m| m != "all" && defined_vlan_names.contains(m))
                                            .collect();
                                        for mname in to_move {
                                            if let Some(mnode) = members.children.remove(&mname) {
                                                members.child_order.retain(|k| k != &mname);
                                                moved_bindings.push((
                                                    mname,
                                                    format!("{phys}.{unit}"),
                                                    mnode,
                                                ));
                                            }
                                        }
                                        if members.children.is_empty() {
                                            remove_members_node = true;
                                        }
                                    }
                                    if remove_members_node {
                                        vn.children.remove("members");
                                        vn.child_order.retain(|k| k != "members");
                                    }
                                    if vn.children.is_empty() {
                                        remove_vlan_node = true;
                                    }
                                }
                                if remove_vlan_node {
                                    eth.children.remove("vlan");
                                    eth.child_order.retain(|k| k != "vlan");
                                }
                            }
                        }
                    }
                }
            }
            if !moved_bindings.is_empty() {
                if let Some(vlans_root) = out.children.get_mut("vlans") {
                    for (vname, if_spec, mnode) in moved_bindings {
                        if let Some(vnode) = vlans_root.children.get_mut(&vname) {
                            vnode.ensure_child_order("interface");
                            let if_node = vnode.children.entry("interface".into()).or_default();
                            insert_or_merge(if_node, if_spec, mnode);
                        }
                    }
                }
            }
        }
    }

    out
}

fn is_valid_interface_name_for_kind(
    if_name: &str,
    kind: Option<DeviceKind>,
    is_switch: bool,
) -> bool {
    if if_name == "lo0" {
        return true;
    }
    if matches!(if_name, "irb" | "vlan") {
        return match kind {
            Some(k) => k.supports_ethernet_switching() && k != DeviceKind::L2Switch,
            None => is_switch,
        };
    }
    if if_name == "st0" {
        return match kind {
            Some(k) => k == DeviceKind::Srx,
            None => true,
        };
    }
    let has_8_ports = kind.map_or(is_switch, |k| k.supports_ethernet_switching());
    if let Some(p) = if_name.strip_prefix("ge-0/0/") {
        return p
            .parse::<u8>()
            .is_ok_and(|n| if has_8_ports { n <= 7 } else { n <= 5 });
    }
    if let Some(idx) = if_name.strip_prefix("ae") {
        return !idx.is_empty()
            && idx.bytes().all(|b| b.is_ascii_digit())
            && idx.parse::<usize>().is_ok_and(|n| n < 16);
    }
    false
}

fn is_valid_if_next_hop(root: &ConfigNode, nh_s: &str, kind: Option<DeviceKind>) -> bool {
    if nh_s == "st0" || nh_s.starts_with("st0.") {
        return match kind {
            Some(k) => k == DeviceKind::Srx,
            None => true,
        };
    }
    nh_s.starts_with("ge-")
        || nh_s.starts_with("xe-")
        || nh_s.starts_with("et-")
        || nh_s.starts_with("irb.")
        || nh_s.starts_with("vlan.")
        || nh_s.starts_with("ae")
        || nh_s == "lo0"
        || nh_s.starts_with("lo0.")
        || root
            .get_path(&[
                "interfaces".into(),
                nh_s.split('.').next().unwrap_or(nh_s).into(),
            ])
            .is_some_and(|n| n.active)
}

fn validate_static_pref(node: &ConfigNode, ctx: &str) -> Result<(), String> {
    if let Some(p_s) = node
        .children
        .get("preference")
        .filter(|n| n.active)
        .and_then(first_active_key)
    {
        let p = p_s
            .parse::<u32>()
            .map_err(|_| format!("error: invalid preference '{p_s}' {ctx}"))?;
        if p > 255 {
            return Err(format!("error: preference {p} out of range (0..=255) {ctx}"));
        }
    }
    Ok(())
}

fn is_group_meta_key(key: &str) -> bool {
    matches!(key, "apply-groups" | "apply-groups-except")
}

fn validate_next_table_name(
    tname: &str,
    want_v6: bool,
    defined_ris: &BTreeSet<String>,
    current_table: &str,
    pfx: &str,
    ctx: &str,
) -> Result<(), String> {
    let af_label = if want_v6 { "IPv6" } else { "IPv4" };
    let expected = if want_v6 {
        "'inet6.0' or '<instance>.inet6.0'"
    } else {
        "'inet.0' or '<instance>.inet.0'"
    };
    let is_v4_syntax = tname == "inet.0"
        || tname
            .strip_suffix(".inet.0")
            .is_some_and(|ri| !ri.is_empty());
    let is_v6_syntax = tname == "inet6.0"
        || tname
            .strip_suffix(".inet6.0")
            .is_some_and(|ri| !ri.is_empty());

    if want_v6 {
        if is_v4_syntax {
            return Err(format!(
                "error: next-table '{tname}' address-family mismatch for {af_label} static route {pfx}{ctx} (expected {expected})"
            ));
        }
        if !is_v6_syntax {
            return Err(format!(
                "error: invalid next-table '{tname}' for {af_label} static route {pfx}{ctx} (expected {expected})"
            ));
        }
        if let Some(ri) = tname.strip_suffix(".inet6.0") {
            if !defined_ris.contains(ri) {
                return Err(format!(
                    "error: next-table '{tname}' references unknown routing-instance '{ri}' for {af_label} static route {pfx}{ctx}"
                ));
            }
        }
    } else {
        if is_v6_syntax {
            return Err(format!(
                "error: next-table '{tname}' address-family mismatch for {af_label} static route {pfx}{ctx} (expected {expected})"
            ));
        }
        if !is_v4_syntax {
            return Err(format!(
                "error: invalid next-table '{tname}' for {af_label} static route {pfx}{ctx} (expected {expected})"
            ));
        }
        if let Some(ri) = tname.strip_suffix(".inet.0") {
            if !defined_ris.contains(ri) {
                return Err(format!(
                    "error: next-table '{tname}' references unknown routing-instance '{ri}' for {af_label} static route {pfx}{ctx}"
                ));
            }
        }
    }
    if tname == current_table {
        return Err(format!(
            "error: Next-table may loop: '{current_table}' -> '{tname}' for {af_label} static route {pfx}{ctx}"
        ));
    }
    Ok(())
}

fn validate_static_routes_v4(
    st: &ConfigNode,
    root: &ConfigNode,
    kind: Option<DeviceKind>,
    defined_ris: &BTreeSet<String>,
    current_table: &str,
    ctx: &str,
    nt_edges: &mut Vec<(String, Ipv4Cidr, String)>,
) -> Result<(), String> {
    let Some(routes) = st.children.get("route").filter(|n| n.active) else {
        return Ok(());
    };
    for (pfx, rnode) in routes.ordered_children() {
        if !rnode.active || is_group_meta_key(pfx) {
            continue;
        }
        let Ok(cidr) = pfx.parse::<Ipv4Cidr>() else {
            return Err(format!("error: invalid IPv4 static route prefix '{pfx}'{ctx}"));
        };
        validate_static_pref(rnode, &format!("for static route {pfx}{ctx}"))?;
        if let Some(nh) = rnode.children.get("next-hop").filter(|n| n.active) {
            for (nh_s, nhc) in nh.ordered_children() {
                if !nhc.active || is_group_meta_key(nh_s) {
                    continue;
                }
                if nh_s.parse::<Ipv4Addr>().is_err() && !is_valid_if_next_hop(root, nh_s, kind) {
                    return Err(format!(
                        "error: invalid IPv4 next-hop '{nh_s}' for static route {pfx}{ctx}"
                    ));
                }
            }
        }
        if let Some(nt) = rnode.children.get("next-table").filter(|n| n.active) {
            for (tname, tnode) in nt.ordered_children() {
                if !tnode.active || is_group_meta_key(tname) {
                    continue;
                }
                validate_next_table_name(tname, false, defined_ris, current_table, pfx, ctx)?;
                nt_edges.push((current_table.to_string(), cidr, tname.clone()));
            }
        }
        if let Some(qnh) = rnode
            .children
            .get("qualified-next-hop")
            .filter(|n| n.active)
        {
            for (nh_s, qnode) in qnh.ordered_children() {
                if !qnode.active || is_group_meta_key(nh_s) {
                    continue;
                }
                if nh_s.parse::<Ipv4Addr>().is_err() && !is_valid_if_next_hop(root, nh_s, kind) {
                    return Err(format!(
                        "error: invalid IPv4 qualified-next-hop '{nh_s}' for static route {pfx}{ctx}"
                    ));
                }
                validate_static_pref(
                    qnode,
                    &format!("for qualified-next-hop '{nh_s}' on static route {pfx}{ctx}"),
                )?;
            }
        }
    }
    Ok(())
}

fn validate_static_routes_v6(
    st6: &ConfigNode,
    root: &ConfigNode,
    kind: Option<DeviceKind>,
    defined_ris: &BTreeSet<String>,
    current_table: &str,
    ctx: &str,
    nt_edges: &mut Vec<(String, Ipv6Cidr, String)>,
) -> Result<(), String> {
    let Some(routes6) = st6.children.get("route").filter(|n| n.active) else {
        return Ok(());
    };
    for (pfx, rnode) in routes6.ordered_children() {
        if !rnode.active || is_group_meta_key(pfx) {
            continue;
        }
        let Ok(cidr) = pfx.parse::<Ipv6Cidr>() else {
            return Err(format!("error: invalid IPv6 static route prefix '{pfx}'{ctx}"));
        };
        validate_static_pref(rnode, &format!("for IPv6 static route {pfx}{ctx}"))?;
        if let Some(nh) = rnode.children.get("next-hop").filter(|n| n.active) {
            for (nh_s, nhc) in nh.ordered_children() {
                if nhc.active && !is_group_meta_key(nh_s) && nh_s.parse::<Ipv6Addr>().is_err() {
                    return Err(format!(
                        "error: invalid IPv6 next-hop '{nh_s}' for static route {pfx}{ctx}"
                    ));
                }
            }
        }
        if let Some(nt) = rnode.children.get("next-table").filter(|n| n.active) {
            for (tname, tnode) in nt.ordered_children() {
                if !tnode.active || is_group_meta_key(tname) {
                    continue;
                }
                validate_next_table_name(tname, true, defined_ris, current_table, pfx, ctx)?;
                nt_edges.push((current_table.to_string(), cidr, tname.clone()));
            }
        }
        if let Some(qnh) = rnode
            .children
            .get("qualified-next-hop")
            .filter(|n| n.active)
        {
            for (nh_s, qnode) in qnh.ordered_children() {
                if !qnode.active || is_group_meta_key(nh_s) {
                    continue;
                }
                if nh_s.parse::<Ipv6Addr>().is_err() && !is_valid_if_next_hop(root, nh_s, kind) {
                    return Err(format!(
                        "error: invalid IPv6 qualified-next-hop '{nh_s}' for static route {pfx}{ctx}"
                    ));
                }
                validate_static_pref(
                    qnode,
                    &format!("for IPv6 qualified-next-hop '{nh_s}' on static route {pfx}{ctx}"),
                )?;
            }
        }
    }
    Ok(())
}

fn cidr_v4_overlap(a: Ipv4Cidr, b: Ipv4Cidr) -> Option<Ipv4Cidr> {
    if a.contains(b.network()) {
        Some(b)
    } else if b.contains(a.network()) {
        Some(a)
    } else {
        None
    }
}

fn cidr_v6_overlap(a: Ipv6Cidr, b: Ipv6Cidr) -> Option<Ipv6Cidr> {
    let a_net = Ipv6Addr::from(u128::from(a.addr) & a.mask_u128());
    let b_net = Ipv6Addr::from(u128::from(b.addr) & b.mask_u128());
    if a.contains(b_net) {
        Some(b)
    } else if b.contains(a_net) {
        Some(a)
    } else {
        None
    }
}

fn detect_next_table_loops_v4(edges: &[(String, Ipv4Cidr, String)]) -> Result<(), String> {
    fn dfs(
        cur_tbl: &str,
        cur_pfx: Ipv4Cidr,
        path: &mut Vec<String>,
        edges: &[(String, Ipv4Cidr, String)],
    ) -> Result<(), String> {
        for (src, epfx, dst) in edges {
            if src != cur_tbl {
                continue;
            }
            let Some(inter) = cidr_v4_overlap(cur_pfx, *epfx) else {
                continue;
            };
            if path.iter().any(|t| t == dst) {
                return Err(format!(
                    "error: Next-table may loop ({} -> {dst} for {inter})",
                    path.join(" -> ")
                ));
            }
            if path.len() < 16 {
                path.push(dst.clone());
                dfs(dst, inter, path, edges)?;
                path.pop();
            }
        }
        Ok(())
    }
    for (src, pfx, dst) in edges {
        let mut path = vec![src.clone(), dst.clone()];
        dfs(dst, *pfx, &mut path, edges)?;
    }
    Ok(())
}

fn detect_next_table_loops_v6(edges: &[(String, Ipv6Cidr, String)]) -> Result<(), String> {
    fn dfs(
        cur_tbl: &str,
        cur_pfx: Ipv6Cidr,
        path: &mut Vec<String>,
        edges: &[(String, Ipv6Cidr, String)],
    ) -> Result<(), String> {
        for (src, epfx, dst) in edges {
            if src != cur_tbl {
                continue;
            }
            let Some(inter) = cidr_v6_overlap(cur_pfx, *epfx) else {
                continue;
            };
            if path.iter().any(|t| t == dst) {
                return Err(format!(
                    "error: Next-table may loop ({} -> {dst} for {inter})",
                    path.join(" -> ")
                ));
            }
            if path.len() < 16 {
                path.push(dst.clone());
                dfs(dst, inter, path, edges)?;
                path.pop();
            }
        }
        Ok(())
    }
    for (src, pfx, dst) in edges {
        let mut path = vec![src.clone(), dst.clone()];
        dfs(dst, *pfx, &mut path, edges)?;
    }
    Ok(())
}

fn validate_rib_group_refs_in_scope(
    scope: &ConfigNode,
    defined_rib_groups: &BTreeSet<String>,
    scope_ctx: &str,
) -> Result<(), String> {
    let check_rg = |rg_node: &ConfigNode, where_s: &str| -> Result<(), String> {
        for (rg_name, c) in rg_node.ordered_children() {
            if !c.active || is_group_meta_key(rg_name) {
                continue;
            }
            if !defined_rib_groups.contains(rg_name) {
                return Err(format!(
                    "error: rib-group '{rg_name}' referenced under {where_s}{scope_ctx} is not defined under 'routing-options rib-groups'"
                ));
            }
        }
        Ok(())
    };

    if let Some(if_rg) = scope
        .get_path(&[
            "routing-options".into(),
            "interface-routes".into(),
            "rib-group".into(),
        ])
        .filter(|n| n.active)
    {
        for fam in ["inet", "inet6"] {
            if let Some(fnode) = if_rg.children.get(fam).filter(|n| n.active) {
                check_rg(fnode, &format!("interface-routes rib-group {fam}"))?;
            }
        }
    }

    if let Some(protos) = scope.children.get("protocols").filter(|n| n.active) {
        for pname in ["ospf", "ospf3", "isis", "rip"] {
            if let Some(pnode) = protos.children.get(pname).filter(|n| n.active) {
                if let Some(rg_n) = pnode.children.get("rib-group").filter(|n| n.active) {
                    check_rg(rg_n, &format!("protocols {pname}"))?;
                }
            }
        }
        if let Some(bgp) = protos.children.get("bgp").filter(|n| n.active) {
            let check_bgp_level = |node: &ConfigNode, lbl: &str| -> Result<(), String> {
                if let Some(rg_n) = node.children.get("rib-group").filter(|n| n.active) {
                    check_rg(rg_n, lbl)?;
                }
                if let Some(fam) = node.children.get("family").filter(|n| n.active) {
                    for (fname, fnode) in fam.ordered_children() {
                        if !fnode.active || is_group_meta_key(fname) {
                            continue;
                        }
                        for (subk, subn) in fnode.ordered_children() {
                            if !subn.active || is_group_meta_key(subk) {
                                continue;
                            }
                            if let Some(rg_n) = subn.children.get("rib-group").filter(|n| n.active)
                            {
                                check_rg(rg_n, &format!("{lbl} family {fname} {subk}"))?;
                            }
                        }
                    }
                }
                Ok(())
            };
            check_bgp_level(bgp, "protocols bgp")?;
            if let Some(groups) = bgp.children.get("group").filter(|n| n.active) {
                for (gname, gnode) in groups.ordered_children() {
                    if !gnode.active || is_group_meta_key(gname) {
                        continue;
                    }
                    check_bgp_level(gnode, &format!("protocols bgp group '{gname}'"))?;
                    if let Some(nbrs) = gnode.children.get("neighbor").filter(|n| n.active) {
                        for (nip, nnode) in nbrs.ordered_children() {
                            if !nnode.active || is_group_meta_key(nip) {
                                continue;
                            }
                            check_bgp_level(
                                nnode,
                                &format!("protocols bgp group '{gname}' neighbor {nip}"),
                            )?;
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

fn validate_active_semantics(
    root: &ConfigNode,
    kind: Option<DeviceKind>,
    is_switch: bool,
) -> Result<(), String> {
    // 0. Validate chassis aggregated-devices ethernet device-count
    let ae_device_count = if let Some(dc_s) = root
        .get_path(&[
            "chassis".into(),
            "aggregated-devices".into(),
            "ethernet".into(),
            "device-count".into(),
        ])
        .filter(|n| n.active)
        .and_then(first_active_key)
    {
        let cnt = dc_s.parse::<usize>().map_err(|_| {
            format!("error: invalid aggregated-devices device-count '{dc_s}'")
        })?;
        if !(1..=16).contains(&cnt) {
            return Err(format!(
                "error: aggregated-devices device-count {cnt} out of range (1..=16)"
            ));
        }
        Some(cnt)
    } else {
        None
    };

    // 1. Validate VLAN IDs (`1..=4094`), duplicate VLAN IDs, vlan-id-list/vlan-range, l3-interface, and collect defined VLAN names
    let mut defined_vlans = BTreeSet::new();
    defined_vlans.insert("default".to_string());
    let mut seen_vlan_ids: BTreeMap<u16, String> = BTreeMap::new();
    let mut register_vlan_id = |vid: u16, owner: &str| -> Result<(), String> {
        if !(1..=4094).contains(&vid) {
            return Err(format!(
                "error: vlan-id {vid} out of range (1..4094) under vlans {owner}"
            ));
        }
        if let Some(prev) = seen_vlan_ids.get(&vid) {
            return Err(format!(
                "error: duplicate vlan-id {vid} under vlans '{owner}' (already assigned to '{prev}')"
            ));
        }
        seen_vlan_ids.insert(vid, owner.to_string());
        Ok(())
    };

    if let Some(vlans) = root.children.get("vlans").filter(|n| n.active) {
        for (vname, vnode) in vlans.ordered_children() {
            if !vnode.active || is_group_meta_key(vname) {
                continue;
            }
            defined_vlans.insert(vname.clone());
            if let Some(vid_n) = vnode.children.get("vlan-id").filter(|n| n.active) {
                if let Some(vid_s) = first_active_key(vid_n) {
                    let vid = vid_s.parse::<u16>().map_err(|_| {
                        format!("error: invalid vlan-id '{vid_s}' under vlans {vname}")
                    })?;
                    register_vlan_id(vid, vname)?;
                }
            } else if vname == "default" {
                register_vlan_id(1, "default")?;
            }
            for list_key in ["vlan-id-list", "vlan-range"] {
                if let Some(vlist) = vnode.children.get(list_key).filter(|n| n.active) {
                    for (tok, vc) in vlist.ordered_children() {
                        if !vc.active {
                            continue;
                        }
                        if let Some((a, b)) = tok.split_once('-') {
                            let s = a.parse::<u16>().map_err(|_| {
                                format!("error: invalid {list_key} entry '{tok}' under vlans {vname}")
                            })?;
                            let e = b.parse::<u16>().map_err(|_| {
                                format!("error: invalid {list_key} entry '{tok}' under vlans {vname}")
                            })?;
                            if !(1..=4094).contains(&s) || !(1..=4094).contains(&e) || s > e {
                                return Err(format!(
                                    "error: {list_key} range '{tok}' out of bounds (1..=4094, start <= end) under vlans {vname}"
                                ));
                            }
                            for vid in s..=e {
                                let sub_name = format!("{vname}_{vid}");
                                register_vlan_id(vid, &sub_name)?;
                                defined_vlans.insert(sub_name);
                            }
                        } else {
                            let vid = tok.parse::<u16>().map_err(|_| {
                                format!("error: invalid {list_key} entry '{tok}' under vlans {vname}")
                            })?;
                            let sub_name = format!("{vname}_{vid}");
                            register_vlan_id(vid, &sub_name)?;
                            defined_vlans.insert(sub_name);
                        }
                    }
                }
            }
            if let Some(l3_if) = vnode
                .children
                .get("l3-interface")
                .filter(|n| n.active)
                .and_then(first_active_key)
            {
                let Some((svi_kind, svi_unit)) = l3_if.split_once('.') else {
                    return Err(format!(
                        "error: invalid l3-interface '{l3_if}' under vlans {vname} (expected irb.<unit> or vlan.<unit>)"
                    ));
                };
                if !matches!(svi_kind, "irb" | "vlan") || svi_unit.is_empty() {
                    return Err(format!(
                        "error: invalid l3-interface '{l3_if}' under vlans {vname} (expected irb.<unit> or vlan.<unit>)"
                    ));
                }
                let unit_exists = root
                    .get_path(&[
                        "interfaces".into(),
                        svi_kind.into(),
                        "unit".into(),
                        svi_unit.into(),
                    ])
                    .is_some_and(|n| n.active);
                if !unit_exists {
                    return Err(format!(
                        "error: l3-interface '{l3_if}' referenced under vlans {vname} is not configured under [edit interfaces {svi_kind} unit {svi_unit}]"
                    ));
                }
            }
            if let Some(v_ifs) = vnode.children.get("interface").filter(|n| n.active) {
                for (if_spec, cnode) in v_ifs.ordered_children() {
                    if !cnode.active || is_group_meta_key(if_spec) {
                        continue;
                    }
                    let base = if_spec.split('.').next().unwrap_or(if_spec);
                    if !is_valid_interface_name_for_kind(base, kind, is_switch) {
                        return Err(format!(
                            "error: interface '{if_spec}' referenced under vlans {vname} does not exist on this device"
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
        // Junos shorthand `[edit firewall filter <name>]` defines IPv4 filters
        if let Some(f4_short) = fw.children.get("filter").filter(|n| n.active) {
            for (fname, fnode) in &f4_short.children {
                if fnode.active && !is_group_meta_key(fname) {
                    defined_filters_v4.insert(fname.clone());
                }
            }
        }
        if let Some(f4) = fw
            .get_path(&["family".into(), "inet".into(), "filter".into()])
            .filter(|n| n.active)
        {
            for (fname, fnode) in &f4.children {
                if fnode.active && !is_group_meta_key(fname) {
                    defined_filters_v4.insert(fname.clone());
                }
            }
        }
        if let Some(f6) = fw
            .get_path(&["family".into(), "inet6".into(), "filter".into()])
            .filter(|n| n.active)
        {
            for (fname, fnode) in &f6.children {
                if fnode.active && !is_group_meta_key(fname) {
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
            if pnode.active && !is_group_meta_key(pname) {
                defined_policies.insert(pname.clone());
            }
        }
    }

    let validate_native_vlan = |tok: &str, ctx: &str| -> Result<(), String> {
        if let Ok(vid) = tok.parse::<u16>() {
            if !(1..=4094).contains(&vid) {
                return Err(format!(
                    "error: native-vlan-id {vid} out of range (1..4094) {ctx}"
                ));
            }
            return Ok(());
        }
        if !defined_vlans.contains(tok) {
            return Err(format!(
                "error: native-vlan-id VLAN '{tok}' {ctx} is not defined under [edit vlans]"
            ));
        }
        Ok(())
    };

    // 2. Validate interfaces: existence, mtu, mac, vlan-tagging, 802.3ad, CIDRs, filters, conflicts, VRRP, VLAN refs
    if let Some(ifs) = root.children.get("interfaces").filter(|n| n.active) {
        for (if_name, if_node) in ifs.ordered_children() {
            if !if_node.active || is_group_meta_key(if_name) {
                continue;
            }
            if !is_valid_interface_name_for_kind(if_name, kind, is_switch) {
                return Err(format!(
                    "error: interface '{if_name}' does not exist on this device"
                ));
            }
            if let Some(ae_idx_s) = if_name.strip_prefix("ae") {
                if let (Ok(idx), Some(cnt)) = (ae_idx_s.parse::<usize>(), ae_device_count) {
                    if idx >= cnt {
                        return Err(format!(
                            "error: interface '{if_name}' exceeds configured chassis aggregated-devices device-count ({cnt})"
                        ));
                    }
                }
            }
            if let Some(mtu_s) = if_node
                .children
                .get("mtu")
                .filter(|n| n.active)
                .and_then(first_active_key)
            {
                let mtu_val = mtu_s
                    .parse::<u32>()
                    .map_err(|_| format!("error: invalid mtu '{mtu_s}' on {if_name}"))?;
                if !(256..=9216).contains(&mtu_val) {
                    return Err(format!(
                        "error: mtu {mtu_val} on {if_name} out of range (256..=9216)"
                    ));
                }
            }
            if let Some(mac_s) = if_node
                .children
                .get("mac")
                .filter(|n| n.active)
                .and_then(first_active_key)
            {
                if mac_s.parse::<MacAddr>().is_err() {
                    return Err(format!("error: invalid MAC address '{mac_s}' on {if_name}"));
                }
            }
            if let Some(ae_target) = if_node
                .children
                .get("ether-options")
                .or_else(|| if_node.children.get("gigether-options"))
                .filter(|n| n.active)
                .and_then(|eo| eo.children.get("802.3ad"))
                .filter(|n| n.active)
                .and_then(first_active_key)
            {
                let valid_ae = ae_target
                    .strip_prefix("ae")
                    .and_then(|s| s.parse::<usize>().ok())
                    .is_some_and(|idx| {
                        idx < 16 && ae_device_count.is_none_or(|cnt| idx < cnt)
                    });
                if !valid_ae {
                    return Err(format!(
                        "error: invalid 802.3ad target '{ae_target}' on {if_name}"
                    ));
                }
            }
            if let Some(nv_s) = if_node
                .children
                .get("native-vlan-id")
                .filter(|n| n.active)
                .and_then(first_active_key)
            {
                validate_native_vlan(nv_s, &format!("on {if_name}"))?;
            }

            let has_vlan_tagging = if_node.children.get("vlan-tagging").is_some_and(|n| n.active)
                || if_node
                    .children
                    .get("flexible-vlan-tagging")
                    .is_some_and(|n| n.active);
            let is_logical_parent = matches!(if_name.as_str(), "lo0" | "irb" | "vlan" | "st0");

            if let Some(units) = if_node.children.get("unit").filter(|n| n.active) {
                for (uid, u_node) in units.ordered_children() {
                    if !u_node.active || is_group_meta_key(uid) {
                        continue;
                    }
                    if let Some(vid_s) = u_node
                        .children
                        .get("vlan-id")
                        .filter(|n| n.active)
                        .and_then(first_active_key)
                    {
                        let vid = vid_s.parse::<u16>().map_err(|_| {
                            format!("error: invalid vlan-id '{vid_s}' on {if_name}.{uid}")
                        })?;
                        if !(1..=4094).contains(&vid) {
                            return Err(format!(
                                "error: vlan-id {vid} out of range (1..4094) on {if_name}.{uid}"
                            ));
                        }
                        if !has_vlan_tagging {
                            return Err(format!(
                                "error: 'unit {uid} vlan-id' on {if_name} requires 'vlan-tagging' or 'flexible-vlan-tagging' to be configured on {if_name}"
                            ));
                        }
                    }
                    if uid != "0" && !is_logical_parent && !has_vlan_tagging {
                        return Err(format!(
                            "error: non-zero unit '{uid}' on {if_name} requires 'vlan-tagging' or 'flexible-vlan-tagging'"
                        ));
                    }

                    let Some(fam) = u_node.children.get("family").filter(|n| n.active) else {
                        continue;
                    };
                    let has_eth = fam
                        .children
                        .get("ethernet-switching")
                        .is_some_and(|n| n.active);
                    let has_inet = fam.children.get("inet").is_some_and(|n| n.active);
                    let has_inet6 = fam.children.get("inet6").is_some_and(|n| n.active);

                    if has_eth && (has_inet || has_inet6) {
                        return Err(format!(
                            "error: 'family ethernet-switching' cannot be combined with 'family inet/inet6' on {if_name}.{uid}"
                        ));
                    }
                    if has_eth && uid != "0" {
                        return Err(format!(
                            "error: 'family ethernet-switching' is only supported on unit 0 ({if_name}.{uid})"
                        ));
                    }

                    if let Some(inet) = fam.children.get("inet").filter(|n| n.active) {
                        if let Some(addrs) = inet.children.get("address").filter(|n| n.active) {
                            for (cidr_s, cnode) in addrs.ordered_children() {
                                if !cnode.active || is_group_meta_key(cidr_s) {
                                    continue;
                                }
                                if cidr_s.parse::<Ipv4Cidr>().is_err() {
                                    return Err(format!(
                                        "error: invalid IPv4 CIDR '{cidr_s}' on {if_name}.{uid}"
                                    ));
                                }
                                if let Some(vg) =
                                    cnode.children.get("vrrp-group").filter(|n| n.active)
                                {
                                    for (gid_s, gnode) in vg.ordered_children() {
                                        if !gnode.active || is_group_meta_key(gid_s) {
                                            continue;
                                        }
                                        let gid = gid_s.parse::<u16>().map_err(|_| {
                                            format!("error: invalid vrrp-group '{gid_s}' on {if_name}.{uid}")
                                        })?;
                                        if gid > 255 {
                                            return Err(format!(
                                                "error: vrrp-group {gid} out of range (0..=255) on {if_name}.{uid}"
                                            ));
                                        }
                                        if let Some(prio_s) = gnode
                                            .children
                                            .get("priority")
                                            .filter(|n| n.active)
                                            .and_then(first_active_key)
                                        {
                                            let prio = prio_s.parse::<u16>().map_err(|_| {
                                                format!("error: invalid VRRP priority '{prio_s}' on {if_name}.{uid} group {gid}")
                                            })?;
                                            if !(1..=255).contains(&prio) {
                                                return Err(format!(
                                                    "error: VRRP priority {prio} out of range (1..=255) on {if_name}.{uid} group {gid}"
                                                ));
                                            }
                                        }
                                        if let Some(vips) = gnode
                                            .children
                                            .get("virtual-address")
                                            .filter(|n| n.active)
                                        {
                                            for (vip_s, vc) in vips.ordered_children() {
                                                if vc.active && vip_s.parse::<Ipv4Addr>().is_err() {
                                                    return Err(format!(
                                                        "error: invalid VRRP virtual-address '{vip_s}' on {if_name}.{uid} group {gid}"
                                                    ));
                                                }
                                            }
                                        }
                                    }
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
                            for (cidr_s, cnode) in addrs.ordered_children() {
                                if cnode.active
                                    && !is_group_meta_key(cidr_s)
                                    && cidr_s.parse::<Ipv6Cidr>().is_err()
                                {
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
                        if let Some(mode_s) = eth
                            .children
                            .get("interface-mode")
                            .or_else(|| eth.children.get("port-mode"))
                            .filter(|n| n.active)
                            .and_then(first_active_key)
                        {
                            if !matches!(mode_s.as_str(), "access" | "trunk") {
                                return Err(format!(
                                    "error: invalid switching mode '{mode_s}' on {if_name}.{uid} (expected 'access' or 'trunk')"
                                ));
                            }
                        }
                        if let Some(nv_s) = eth
                            .children
                            .get("native-vlan-id")
                            .filter(|n| n.active)
                            .and_then(first_active_key)
                        {
                            validate_native_vlan(nv_s, &format!("on {if_name}.{uid}"))?;
                        }
                        if let Some(members) = eth
                            .get_path(&["vlan".into(), "members".into()])
                            .filter(|n| n.active)
                        {
                            for (mname, mnode) in members.ordered_children() {
                                if !mnode.active || mname == "all" || is_group_meta_key(mname) {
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

    // Collect defined routing-instances & rib-groups for PIR commit checks
    let mut defined_ris = BTreeSet::new();
    if let Some(ris) = root.children.get("routing-instances").filter(|n| n.active) {
        for (rname, rnode) in ris.ordered_children() {
            if rnode.active && !is_group_meta_key(rname) {
                defined_ris.insert(rname.clone());
            }
        }
    }
    let mut defined_rib_groups = BTreeSet::new();
    if let Some(rgs) = root
        .get_path(&["routing-options".into(), "rib-groups".into()])
        .filter(|n| n.active)
    {
        for (rgname, rgnode) in rgs.ordered_children() {
            if rgnode.active && !is_group_meta_key(rgname) {
                defined_rib_groups.insert(rgname.clone());
            }
        }
    }
    validate_rib_group_refs_in_scope(root, &defined_rib_groups, "")?;

    // 3. Validate routing-options static routes (IPv4 & IPv6) + collect next-table graph
    let mut nt_edges_v4: Vec<(String, Ipv4Cidr, String)> = Vec::new();
    let mut nt_edges_v6: Vec<(String, Ipv6Cidr, String)> = Vec::new();
    if let Some(ro) = root.children.get("routing-options").filter(|n| n.active) {
        if let Some(st) = ro.children.get("static").filter(|n| n.active) {
            validate_static_routes_v4(
                st,
                root,
                kind,
                &defined_ris,
                "inet.0",
                "",
                &mut nt_edges_v4,
            )?;
        }
        if let Some(st4) = ro
            .get_path(&["rib".into(), "inet.0".into(), "static".into()])
            .filter(|n| n.active)
        {
            validate_static_routes_v4(
                st4,
                root,
                kind,
                &defined_ris,
                "inet.0",
                "",
                &mut nt_edges_v4,
            )?;
        }
        if let Some(st6) = ro
            .get_path(&["rib".into(), "inet6.0".into(), "static".into()])
            .filter(|n| n.active)
        {
            validate_static_routes_v6(
                st6,
                root,
                kind,
                &defined_ris,
                "inet6.0",
                "",
                &mut nt_edges_v6,
            )?;
        }
    }

    // 3b. Validate routing-instances
    if let Some(ris) = root.children.get("routing-instances").filter(|n| n.active) {
        for (rname, rnode) in ris.ordered_children() {
            if !rnode.active || is_group_meta_key(rname) {
                continue;
            }
            if let Some(it) = rnode
                .children
                .get("instance-type")
                .filter(|n| n.active)
                .and_then(first_active_key)
            {
                if !matches!(it.as_str(), "virtual-router" | "vrf" | "forwarding") {
                    return Err(format!(
                        "error: invalid instance-type '{it}' in routing-instance '{rname}' (expected 'virtual-router', 'vrf', or 'forwarding')"
                    ));
                }
            }
            if let Some(rd) = rnode
                .children
                .get("route-distinguisher")
                .filter(|n| n.active)
                .and_then(first_active_key)
            {
                let valid_rd = rd
                    .split_once(':')
                    .is_some_and(|(a, b)| !a.is_empty() && !b.is_empty());
                if !valid_rd {
                    return Err(format!(
                        "error: invalid route-distinguisher '{rd}' in routing-instance '{rname}'"
                    ));
                }
            }
            if let Some(ri_ifs) = rnode.children.get("interface").filter(|n| n.active) {
                for (if_spec, cnode) in ri_ifs.ordered_children() {
                    if !cnode.active || is_group_meta_key(if_spec) {
                        continue;
                    }
                    let base = if_spec.split('.').next().unwrap_or(if_spec);
                    if !is_valid_interface_name_for_kind(base, kind, is_switch) {
                        return Err(format!(
                            "error: interface '{if_spec}' in routing-instance '{rname}' does not exist on this device"
                        ));
                    }
                }
            }
            let ri_ctx = format!(" in routing-instance '{rname}'");
            validate_rib_group_refs_in_scope(rnode, &defined_rib_groups, &ri_ctx)?;
            let ri_t4 = format!("{rname}.inet.0");
            let ri_t6 = format!("{rname}.inet6.0");
            if let Some(st) = rnode
                .get_path(&["routing-options".into(), "static".into()])
                .filter(|n| n.active)
            {
                validate_static_routes_v4(
                    st,
                    root,
                    kind,
                    &defined_ris,
                    &ri_t4,
                    &ri_ctx,
                    &mut nt_edges_v4,
                )?;
            }
            if let Some(st4) = rnode
                .get_path(&[
                    "routing-options".into(),
                    "rib".into(),
                    ri_t4.clone(),
                    "static".into(),
                ])
                .filter(|n| n.active)
            {
                validate_static_routes_v4(
                    st4,
                    root,
                    kind,
                    &defined_ris,
                    &ri_t4,
                    &ri_ctx,
                    &mut nt_edges_v4,
                )?;
            }
            if let Some(st6) = rnode
                .get_path(&[
                    "routing-options".into(),
                    "rib".into(),
                    ri_t6.clone(),
                    "static".into(),
                ])
                .filter(|n| n.active)
            {
                validate_static_routes_v6(
                    st6,
                    root,
                    kind,
                    &defined_ris,
                    &ri_t6,
                    &ri_ctx,
                    &mut nt_edges_v6,
                )?;
            }
        }
    }
    detect_next_table_loops_v4(&nt_edges_v4)?;
    detect_next_table_loops_v6(&nt_edges_v6)?;

    // 3c. Validate security zones interface references
    if let Some(zones) = root
        .get_path(&["security".into(), "zones".into(), "security-zone".into()])
        .filter(|n| n.active)
    {
        for (zname, znode) in zones.ordered_children() {
            if !znode.active || is_group_meta_key(zname) {
                continue;
            }
            if let Some(z_ifs) = znode.children.get("interfaces").filter(|n| n.active) {
                for (if_spec, cnode) in z_ifs.ordered_children() {
                    if !cnode.active || is_group_meta_key(if_spec) {
                        continue;
                    }
                    let base = if_spec.split('.').next().unwrap_or(if_spec);
                    if !is_valid_interface_name_for_kind(base, kind, is_switch) {
                        return Err(format!(
                            "error: interface '{if_spec}' in security-zone '{zname}' does not exist on this device"
                        ));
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
                    if !gnode.active || is_group_meta_key(gname) {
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
                                if pnode.active
                                    && !is_group_meta_key(pname)
                                    && !defined_policies.contains(pname)
                                {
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
