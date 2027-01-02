use std::collections::BTreeMap;
use std::net::{Ipv4Addr, Ipv6Addr};

use crate::junos::config_tree::ConfigNode;
use crate::model::{Ipv4Cidr, Ipv6Cidr};
use crate::protocols::types::{
    CommunityAction, CommunityActionKind, FirewallActionKind, FirewallFilter, FirewallMatchProto,
    FirewallPolicer, FirewallTerm, PolicyOptions, PolicyStatement, PolicyTerm, RouteFilterMatch,
    RouteFilterMatchExt, RoutingProtocol,
};

fn first_active_key(node: &ConfigNode) -> Option<&String> {
    node.ordered_children()
        .into_iter()
        .find(|(_, child)| child.active)
        .map(|(k, _)| k)
}

fn active_keys_ordered(node: &ConfigNode) -> Vec<String> {
    node.ordered_children()
        .into_iter()
        .filter(|(_, c)| c.active)
        .map(|(k, _)| k.clone())
        .collect()
}

pub fn parse_policy_options(active: &ConfigNode) -> PolicyOptions {
    let mut opts = PolicyOptions::default();
    let Some(po) = active.children.get("policy-options").filter(|n| n.active) else {
        return opts;
    };

    if let Some(pls) = po.children.get("prefix-list").filter(|n| n.active) {
        for (name, pnode) in &pls.children {
            if !pnode.active {
                continue;
            }
            let mut cidrs_v4 = Vec::new();
            let mut cidrs_v6 = Vec::new();
            for (k, c) in pnode.ordered_children() {
                if !c.active {
                    continue;
                }
                if let Ok(c4) = k.parse::<Ipv4Cidr>() {
                    cidrs_v4.push(c4);
                } else if let Ok(c6) = k.parse::<Ipv6Cidr>() {
                    cidrs_v6.push(c6);
                }
            }
            opts.prefix_lists.insert(name.clone(), cidrs_v4);
            if !cidrs_v6.is_empty() {
                opts.prefix_lists_v6.insert(name.clone(), cidrs_v6);
            }
        }
    }

    if let Some(aps) = po.children.get("as-path").filter(|n| n.active) {
        for (name, anode) in &aps.children {
            if !anode.active {
                continue;
            }
            if let Some(expr) = first_active_key(anode) {
                opts.as_paths.insert(name.clone(), expr.clone());
            }
        }
    }

    if let Some(comms) = po.children.get("community").filter(|n| n.active) {
        for (name, cnode) in &comms.children {
            if !cnode.active {
                continue;
            }
            let mut members = Vec::new();
            if let Some(mnode) = cnode.children.get("members").filter(|n| n.active) {
                members.extend(active_keys_ordered(mnode));
            }
            opts.communities.insert(name.clone(), members);
        }
    }

    if let Some(stmts) = po.children.get("policy-statement").filter(|n| n.active) {
        for (name, snode) in &stmts.children {
            if !snode.active {
                continue;
            }
            let mut terms = Vec::new();
            if let Some(tnode_root) = snode.children.get("term").filter(|n| n.active) {
                for (tname, tnode) in tnode_root.ordered_children() {
                    if !tnode.active {
                        continue;
                    }
                    terms.push(parse_policy_term(tname, tnode));
                }
            }
            // Also support direct unnamed top-level from/then inside policy-statement
            if snode.children.get("from").is_some_and(|n| n.active)
                || snode.children.get("then").is_some_and(|n| n.active)
            {
                terms.push(parse_policy_term("default", snode));
            }
            opts.statements.insert(
                name.clone(),
                PolicyStatement {
                    name: name.clone(),
                    terms,
                },
            );
        }
    }

    opts
}

fn parse_inline_route_action(node: &ConfigNode) -> Option<bool> {
    if node.children.get("accept").is_some_and(|n| n.active) {
        Some(true)
    } else if node.children.get("reject").is_some_and(|n| n.active) {
        Some(false)
    } else if let Some(then) = node.children.get("then").filter(|n| n.active) {
        if then.children.get("accept").is_some_and(|n| n.active) {
            Some(true)
        } else if then.children.get("reject").is_some_and(|n| n.active) {
            Some(false)
        } else {
            None
        }
    } else {
        None
    }
}

fn parse_route_filter_entries(c: &ConfigNode) -> Vec<(RouteFilterMatchExt, Option<bool>)> {
    let mut entries = Vec::new();
    for (mkey, mnode) in c.ordered_children() {
        if !mnode.active {
            continue;
        }
        match mkey.as_str() {
            "exact" => {
                entries.push((RouteFilterMatchExt::Exact, parse_inline_route_action(mnode)));
            }
            "longer" => {
                entries.push((RouteFilterMatchExt::Longer, parse_inline_route_action(mnode)));
            }
            "orlonger" => {
                entries.push((
                    RouteFilterMatchExt::OrLonger,
                    parse_inline_route_action(mnode),
                ));
            }
            "upto" => {
                for (val, vnode) in mnode.ordered_children() {
                    if !vnode.active {
                        continue;
                    }
                    if let Ok(len) = val.trim_start_matches('/').parse::<u8>() {
                        if len <= 32 {
                            entries.push((
                                RouteFilterMatchExt::Upto(len),
                                parse_inline_route_action(vnode),
                            ));
                        }
                    }
                }
            }
            "prefix-length-range" => {
                for (val, vnode) in mnode.ordered_children() {
                    if !vnode.active {
                        continue;
                    }
                    if let Some((a, b)) = val.split_once('-') {
                        if let (Ok(lo), Ok(hi)) = (
                            a.trim_start_matches('/').parse::<u8>(),
                            b.trim_start_matches('/').parse::<u8>(),
                        ) {
                            if lo <= hi && hi <= 32 {
                                entries.push((
                                    RouteFilterMatchExt::PrefixLengthRange(lo, hi),
                                    parse_inline_route_action(vnode),
                                ));
                            }
                        }
                    }
                }
            }
            "through" => {
                for (val, vnode) in mnode.ordered_children() {
                    if !vnode.active {
                        continue;
                    }
                    if let Ok(end_cidr) = val.parse::<Ipv4Cidr>() {
                        entries.push((
                            RouteFilterMatchExt::Through(end_cidr),
                            parse_inline_route_action(vnode),
                        ));
                    }
                }
            }
            _ => {}
        }
    }
    // No qualifier specified -> default Junos orlonger when node has no active children
    if entries.is_empty() && c.ordered_children().into_iter().all(|(_, ch)| !ch.active) {
        entries.push((RouteFilterMatchExt::OrLonger, None));
    }
    entries
}

fn parse_route_filter_entries_v6(c: &ConfigNode) -> Vec<(RouteFilterMatchExt, Option<bool>)> {
    let mut entries = Vec::new();
    for (mkey, mnode) in c.ordered_children() {
        if !mnode.active {
            continue;
        }
        match mkey.as_str() {
            "exact" => {
                entries.push((RouteFilterMatchExt::Exact, parse_inline_route_action(mnode)));
            }
            "longer" => {
                entries.push((RouteFilterMatchExt::Longer, parse_inline_route_action(mnode)));
            }
            "orlonger" => {
                entries.push((
                    RouteFilterMatchExt::OrLonger,
                    parse_inline_route_action(mnode),
                ));
            }
            "upto" => {
                for (val, vnode) in mnode.ordered_children() {
                    if !vnode.active {
                        continue;
                    }
                    if let Ok(len) = val.trim_start_matches('/').parse::<u8>() {
                        if len <= 128 {
                            entries.push((
                                RouteFilterMatchExt::Upto(len),
                                parse_inline_route_action(vnode),
                            ));
                        }
                    }
                }
            }
            "prefix-length-range" => {
                for (val, vnode) in mnode.ordered_children() {
                    if !vnode.active {
                        continue;
                    }
                    if let Some((a, b)) = val.split_once('-') {
                        if let (Ok(lo), Ok(hi)) = (
                            a.trim_start_matches('/').parse::<u8>(),
                            b.trim_start_matches('/').parse::<u8>(),
                        ) {
                            if lo <= hi && hi <= 128 {
                                entries.push((
                                    RouteFilterMatchExt::PrefixLengthRange(lo, hi),
                                    parse_inline_route_action(vnode),
                                ));
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }
    if entries.is_empty() && c.ordered_children().into_iter().all(|(_, ch)| !ch.active) {
        entries.push((RouteFilterMatchExt::OrLonger, None));
    }
    entries
}

fn parse_prefix_list_filter_entries(c: &ConfigNode) -> Vec<(RouteFilterMatchExt, Option<bool>)> {
    let mut entries = Vec::new();
    for (mkey, mnode) in c.ordered_children() {
        if !mnode.active {
            continue;
        }
        match mkey.as_str() {
            "exact" => {
                entries.push((RouteFilterMatchExt::Exact, parse_inline_route_action(mnode)));
            }
            "longer" => {
                entries.push((RouteFilterMatchExt::Longer, parse_inline_route_action(mnode)));
            }
            "orlonger" => {
                entries.push((
                    RouteFilterMatchExt::OrLonger,
                    parse_inline_route_action(mnode),
                ));
            }
            "upto" => {
                for (val, vnode) in mnode.ordered_children() {
                    if !vnode.active {
                        continue;
                    }
                    if let Ok(len) = val.trim_start_matches('/').parse::<u8>() {
                        if len <= 128 {
                            entries.push((
                                RouteFilterMatchExt::Upto(len),
                                parse_inline_route_action(vnode),
                            ));
                        }
                    }
                }
            }
            "prefix-length-range" => {
                for (val, vnode) in mnode.ordered_children() {
                    if !vnode.active {
                        continue;
                    }
                    if let Some((a, b)) = val.split_once('-') {
                        if let (Ok(lo), Ok(hi)) = (
                            a.trim_start_matches('/').parse::<u8>(),
                            b.trim_start_matches('/').parse::<u8>(),
                        ) {
                            if lo <= hi && hi <= 128 {
                                entries.push((
                                    RouteFilterMatchExt::PrefixLengthRange(lo, hi),
                                    parse_inline_route_action(vnode),
                                ));
                            }
                        }
                    }
                }
            }
            "through" => {
                for (val, vnode) in mnode.ordered_children() {
                    if !vnode.active {
                        continue;
                    }
                    if let Ok(end_cidr) = val.parse::<Ipv4Cidr>() {
                        entries.push((
                            RouteFilterMatchExt::Through(end_cidr),
                            parse_inline_route_action(vnode),
                        ));
                    }
                }
            }
            _ => {}
        }
    }
    if entries.is_empty() && c.ordered_children().into_iter().all(|(_, ch)| !ch.active) {
        entries.push((RouteFilterMatchExt::OrLonger, None));
    }
    entries
}

fn route_filter_ext_matches_v6(base: Ipv6Cidr, mode: RouteFilterMatchExt, prefix: Ipv6Cidr) -> bool {
    let base_net = Ipv6Addr::from(u128::from(base.addr) & base.mask_u128());
    let pfx_net = Ipv6Addr::from(u128::from(prefix.addr) & prefix.mask_u128());
    match mode {
        RouteFilterMatchExt::Exact => base_net == pfx_net && base.prefix_len == prefix.prefix_len,
        RouteFilterMatchExt::OrLonger => {
            base.contains(prefix.addr) && prefix.prefix_len >= base.prefix_len
        }
        RouteFilterMatchExt::Longer => {
            base.contains(prefix.addr) && prefix.prefix_len > base.prefix_len
        }
        RouteFilterMatchExt::Upto(max_len) => {
            max_len <= 128
                && base.contains(prefix.addr)
                && prefix.prefix_len >= base.prefix_len
                && prefix.prefix_len <= max_len
        }
        RouteFilterMatchExt::PrefixLengthRange(lo, hi) => {
            hi <= 128
                && base.contains(prefix.addr)
                && prefix.prefix_len >= base.prefix_len
                && prefix.prefix_len >= lo
                && prefix.prefix_len <= hi
        }
        RouteFilterMatchExt::Through(_) => false,
    }
}

fn route_filter_mode_specificity(mode: RouteFilterMatchExt) -> (u8, u8) {
    match mode {
        RouteFilterMatchExt::Exact => (5, 32),
        RouteFilterMatchExt::Through(end) => (4, end.prefix_len),
        RouteFilterMatchExt::PrefixLengthRange(lo, hi) => (3, 32u8.saturating_sub(hi.saturating_sub(lo))),
        RouteFilterMatchExt::Upto(max_len) => (2, 32u8.saturating_sub(max_len)),
        RouteFilterMatchExt::Longer => (1, 0),
        RouteFilterMatchExt::OrLonger => (0, 0),
    }
}

fn route_filter_mode_specificity_v6(mode: RouteFilterMatchExt) -> (u8, u8) {
    match mode {
        RouteFilterMatchExt::Exact => (5, 128),
        RouteFilterMatchExt::Through(end) => (4, end.prefix_len),
        RouteFilterMatchExt::PrefixLengthRange(lo, hi) => {
            (3, 128u8.saturating_sub(hi.saturating_sub(lo)))
        }
        RouteFilterMatchExt::Upto(max_len) => (2, 128u8.saturating_sub(max_len)),
        RouteFilterMatchExt::Longer => (1, 0),
        RouteFilterMatchExt::OrLonger => (0, 0),
    }
}

fn parse_policy_protocol_token(tok: &str) -> (Option<RoutingProtocol>, Option<String>) {
    match tok.to_ascii_lowercase().as_str() {
        "direct" => (Some(RoutingProtocol::Direct), Some("direct".into())),
        "static" => (Some(RoutingProtocol::Static), Some("static".into())),
        "ospf" => (Some(RoutingProtocol::Ospf), Some("ospf".into())),
        "isis" => (Some(RoutingProtocol::Isis), Some("isis".into())),
        "rip" => (Some(RoutingProtocol::Rip), Some("rip".into())),
        "bgp" => (Some(RoutingProtocol::Bgp), Some("bgp".into())),
        "ldp" => (Some(RoutingProtocol::Ldp), Some("ldp".into())),
        "local" => (None, Some("local".into())),
        "aggregate" => (Some(RoutingProtocol::Aggregate), Some("aggregate".into())),
        "generate" => (Some(RoutingProtocol::Generate), Some("generate".into())),
        "ospf3" => (None, Some("ospf3".into())),
        "rsvp" => (None, Some("rsvp".into())),
        _ => (None, None),
    }
}

fn parse_policy_term(name: &str, node: &ConfigNode) -> PolicyTerm {
    let mut term = PolicyTerm {
        name: name.to_string(),
        ..Default::default()
    };

    if let Some(from) = node.children.get("from").filter(|n| n.active) {
        for (fkey, fnode) in from.ordered_children() {
            if !fnode.active {
                continue;
            }
            match fkey.as_str() {
                "protocol" => {
                    let keys = active_keys_ordered(fnode);
                    if keys.is_empty() {
                        term.has_unrecognized_match = true;
                    }
                    let mut any_valid = false;
                    for p in keys {
                        let (rp, pname) = parse_policy_protocol_token(&p);
                        if let Some(proto) = rp {
                            any_valid = true;
                            if term.from_protocol.is_none() {
                                term.from_protocol = Some(proto);
                            }
                            if !term.from_protocols.contains(&proto) {
                                term.from_protocols.push(proto);
                            }
                        }
                        if let Some(pn) = pname {
                            any_valid = true;
                            if !term.from_protocol_names.contains(&pn) {
                                term.from_protocol_names.push(pn);
                            }
                        } else {
                            term.has_unrecognized_match = true;
                        }
                    }
                    if !any_valid {
                        term.has_unrecognized_match = true;
                    }
                }
                "interface" => {
                    let keys = active_keys_ordered(fnode);
                    if keys.is_empty() {
                        term.has_unrecognized_match = true;
                    }
                    for ifn in keys {
                        let norm = crate::protocols::security::normalize_protocol_if_name(&ifn);
                        if term.from_interface.is_none() {
                            term.from_interface = Some(norm.clone());
                        }
                        if !term.from_interfaces.contains(&norm) {
                            term.from_interfaces.push(norm);
                        }
                    }
                }
                "prefix-list" => {
                    let keys = active_keys_ordered(fnode);
                    if keys.is_empty() {
                        term.has_unrecognized_match = true;
                    }
                    for pl in keys {
                        if term.from_prefix_list.is_none() {
                            term.from_prefix_list = Some(pl.clone());
                        }
                        if !term.from_prefix_lists.contains(&pl) {
                            term.from_prefix_lists.push(pl);
                        }
                    }
                }
                "prefix-list-filter" => {
                    let mut parsed_any = false;
                    for (pl_name, pl_node) in fnode.ordered_children() {
                        if !pl_node.active {
                            continue;
                        }
                        let entries = parse_prefix_list_filter_entries(pl_node);
                        if !entries.is_empty() {
                            parsed_any = true;
                            for (mode, inline_act) in entries {
                                term.from_prefix_list_filters.push((pl_name.clone(), mode));
                                term.from_prefix_list_filter_inline_actions.push(inline_act);
                            }
                        } else {
                            term.has_unrecognized_match = true;
                        }
                    }
                    if !parsed_any {
                        term.has_unrecognized_match = true;
                    }
                }
                "route-filter" => {
                    let mut parsed_any = false;
                    for (k, c) in fnode.ordered_children() {
                        if !c.active {
                            continue;
                        }
                        if let Ok(cidr) = k.parse::<Ipv4Cidr>() {
                            let entries = parse_route_filter_entries(c);
                            if !entries.is_empty() {
                                parsed_any = true;
                                for (ext_mode, inline_act) in entries {
                                    term.from_route_filters_ext.push((cidr, ext_mode));
                                    term.from_route_filter_inline_actions.push(inline_act);
                                    // Mirror basic modes into legacy `from_route_filters` for existing show/inspectors
                                    let legacy_mode = match ext_mode {
                                        RouteFilterMatchExt::Exact => RouteFilterMatch::Exact,
                                        RouteFilterMatchExt::Longer => RouteFilterMatch::Longer,
                                        RouteFilterMatchExt::OrLonger
                                        | RouteFilterMatchExt::Upto(_)
                                        | RouteFilterMatchExt::PrefixLengthRange(_, _)
                                        | RouteFilterMatchExt::Through(_) => {
                                            RouteFilterMatch::OrLonger
                                        }
                                    };
                                    term.from_route_filters.push((cidr, legacy_mode));
                                }
                            } else {
                                term.has_unrecognized_match = true;
                            }
                        } else if let Ok(cidr6) = k.parse::<Ipv6Cidr>() {
                            let entries = parse_route_filter_entries_v6(c);
                            if !entries.is_empty() {
                                parsed_any = true;
                                for (ext_mode, inline_act) in entries {
                                    term.from_route_filters_v6.push((cidr6, ext_mode));
                                    term.from_route_filter_v6_inline_actions.push(inline_act);
                                }
                            } else {
                                term.has_unrecognized_match = true;
                            }
                        } else {
                            term.has_unrecognized_match = true;
                        }
                    }
                    if !parsed_any {
                        term.has_unrecognized_match = true;
                    }
                }
                "instance" => {
                    let keys = active_keys_ordered(fnode);
                    if keys.is_empty() {
                        term.has_unrecognized_match = true;
                    } else {
                        term.from_instances.extend(keys);
                    }
                }
                "as-path" => {
                    let keys = active_keys_ordered(fnode);
                    if keys.is_empty() {
                        term.has_unrecognized_match = true;
                    } else {
                        term.from_as_paths.extend(keys);
                    }
                }
                "community" => {
                    let keys = active_keys_ordered(fnode);
                    if keys.is_empty() {
                        term.has_unrecognized_match = true;
                    } else {
                        term.from_communities.extend(keys);
                    }
                }
                _ => {
                    // Fail-Closed: unrecognized `from` criteria MUST NOT silently widen to match-all!
                    term.has_unrecognized_match = true;
                }
            }
        }
    }

    if let Some(then) = node.children.get("then").filter(|n| n.active) {
        if let Some(lp) = then
            .children
            .get("local-preference")
            .filter(|n| n.active)
            .and_then(first_active_key)
            .and_then(|s| s.parse::<u32>().ok())
        {
            term.local_pref = Some(lp);
        }
        if let Some(m) = then
            .children
            .get("metric")
            .filter(|n| n.active)
            .and_then(first_active_key)
            .and_then(|s| s.parse::<u32>().ok())
        {
            term.metric = Some(m);
        }
        if let Some(ext_type) = then
            .children
            .get("external")
            .filter(|n| n.active)
            .and_then(|ext| ext.children.get("type"))
            .filter(|n| n.active)
            .and_then(first_active_key)
            .and_then(|s| s.parse::<u8>().ok())
            .filter(|&v| v == 1 || v == 2)
            .or_else(|| {
                then.children
                    .get("metric-type")
                    .filter(|n| n.active)
                    .and_then(first_active_key)
                    .and_then(|s| s.parse::<u8>().ok())
                    .filter(|&v| v == 1 || v == 2)
            })
        {
            term.external_type = Some(ext_type);
        }
        if let Some(orig) = then
            .children
            .get("origin")
            .filter(|n| n.active)
            .and_then(first_active_key)
            .map(|s| s.to_ascii_lowercase())
            .filter(|s| matches!(s.as_str(), "igp" | "egp" | "incomplete"))
        {
            term.origin_override = Some(orig);
        }
        if then
            .children
            .get("next-hop")
            .filter(|n| n.active)
            .is_some_and(|n| n.children.get("self").is_some_and(|s| s.active))
        {
            term.next_hop_self = true;
        }
        if then
            .children
            .get("load-balance")
            .filter(|n| n.active)
            .is_some_and(|n| n.children.get("per-packet").is_some_and(|p| p.active))
        {
            term.load_balance_per_packet = true;
        }
        if let Some(prep) = then.children.get("as-path-prepend").filter(|n| n.active) {
            for k in active_keys_ordered(prep) {
                for tok in k.split_whitespace() {
                    if let Ok(asn) = tok.parse::<u32>() {
                        term.as_path_prepend.push(asn);
                    }
                }
            }
        }
        if let Some(comm) = then.children.get("community").filter(|n| n.active) {
            for (op_key, op_node) in comm.ordered_children() {
                if !op_node.active {
                    continue;
                }
                let kind = match op_key.as_str() {
                    "add" => Some(CommunityActionKind::Add),
                    "delete" => Some(CommunityActionKind::Delete),
                    "set" => Some(CommunityActionKind::Set),
                    _ => None,
                };
                if let Some(k) = kind {
                    for cname in active_keys_ordered(op_node) {
                        term.community_actions.push(CommunityAction {
                            kind: k,
                            community: cname,
                        });
                    }
                }
            }
        }
        if let Some(next_node) = then.children.get("next").filter(|n| n.active) {
            if next_node.children.get("policy").is_some_and(|n| n.active) {
                term.next_policy = true;
            } else if next_node.children.get("term").is_some_and(|n| n.active) {
                term.next_term = true;
            }
        }
        if then.children.get("accept").is_some_and(|n| n.active) {
            term.accept = Some(true);
        } else if then.children.get("reject").is_some_and(|n| n.active) {
            term.accept = Some(false);
        }
    }

    term
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyEvalDecision {
    Accept,
    Reject,
    NextPolicy,
}

#[derive(Debug, Clone)]
pub struct PolicyEvalOutcome {
    pub accepted: bool,
    pub decision: PolicyEvalDecision,
    pub local_pref: Option<u32>,
    pub metric: Option<u32>,
    pub external_type: Option<u8>,
    pub origin_override: Option<String>,
    pub next_hop_self: bool,
    pub load_balance_per_packet: bool,
    pub as_path_prepend: Vec<u32>,
    pub community_actions: Vec<CommunityAction>,
}

/// Optional route attributes for full policy evaluation (BGP AS-Path, communities, and string protocol names like `"local"`, `"aggregate"`, `"generate"`).
#[derive(Debug, Clone, Default)]
pub struct PolicyRouteContext<'a> {
    pub source_proto: Option<RoutingProtocol>,
    pub source_proto_name: Option<&'a str>,
    pub source_if: Option<&'a str>,
    pub source_instance: Option<&'a str>,
    pub as_path: &'a [u32],
    pub communities: &'a [String],
}

fn route_filter_ext_matches(base: Ipv4Cidr, mode: RouteFilterMatchExt, prefix: Ipv4Cidr) -> bool {
    match mode {
        RouteFilterMatchExt::Exact => {
            base.network_cidr() == prefix.network_cidr() && base.prefix_len == prefix.prefix_len
        }
        RouteFilterMatchExt::OrLonger => {
            base.contains(prefix.addr) && prefix.prefix_len >= base.prefix_len
        }
        RouteFilterMatchExt::Longer => {
            base.contains(prefix.addr) && prefix.prefix_len > base.prefix_len
        }
        RouteFilterMatchExt::Upto(max_len) => {
            max_len <= 32
                && base.contains(prefix.addr)
                && prefix.prefix_len >= base.prefix_len
                && prefix.prefix_len <= max_len
        }
        RouteFilterMatchExt::PrefixLengthRange(lo, hi) => {
            hi <= 32
                && base.contains(prefix.addr)
                && prefix.prefix_len >= base.prefix_len
                && prefix.prefix_len >= lo
                && prefix.prefix_len <= hi
        }
        RouteFilterMatchExt::Through(end_cidr) => {
            // Junos `route-filter A/p1 through B/p2`:
            // Matches any prefix along the binary radix path from A/p1 down to B/p2
            // (i.e. prefix_len in p1..=p2, contained in A/p1, and prefix contains B's network address).
            if prefix.prefix_len < base.prefix_len || prefix.prefix_len > end_cidr.prefix_len {
                return false;
            }
            if !base.contains(end_cidr.network()) {
                return false;
            }
            base.contains(prefix.addr) && prefix.contains(end_cidr.network())
        }
    }
}

/// Matches a Junos AS-Path regular expression against an AS-Path sequence.
/// Supports `^`, `$`, `.`, `.*`, `.+`, `.?`, `<asn>`, `<asn>+`, `<asn>*`, `<asn>?`, `{m,n}`, `[a b]`, `(a|b)`, and `()`.
pub fn match_as_path_regex(pattern: &str, as_path: &[u32]) -> bool {
    let trimmed = pattern.trim().trim_matches('"');
    if trimmed == "()" || trimmed == "^$" {
        return as_path.is_empty();
    }
    let anchored_start = trimmed.starts_with('^');
    let anchored_end = trimmed.ends_with('$');
    let body = trimmed
        .strip_prefix('^')
        .unwrap_or(trimmed)
        .strip_suffix('$')
        .unwrap_or(trimmed.strip_prefix('^').unwrap_or(trimmed))
        .trim();

    if body.is_empty() {
        return if anchored_start && anchored_end {
            as_path.is_empty()
        } else {
            true
        };
    }

    let tokens = parse_as_regex_tokens(body);
    let Some(tokens) = tokens else {
        return false;
    };

    if anchored_start {
        as_regex_match_from(&tokens, 0, as_path, 0, anchored_end)
    } else {
        for start in 0..=as_path.len() {
            if as_regex_match_from(&tokens, 0, as_path, start, anchored_end) {
                return true;
            }
        }
        false
    }
}

#[derive(Debug, Clone)]
enum AsAtom {
    Any,
    Exact(u32),
    Set(Vec<u32>, bool), // (values, negated)
    Alt(Vec<Vec<AsTok>>),
}

#[derive(Debug, Clone)]
struct AsTok {
    atom: AsAtom,
    min: usize,
    max: Option<usize>,
}

fn parse_as_regex_tokens(input: &str) -> Option<Vec<AsTok>> {
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0;
    let mut out = Vec::new();
    while i < chars.len() {
        if chars[i].is_whitespace() {
            i += 1;
            continue;
        }
        let atom = if chars[i] == '.' {
            i += 1;
            AsAtom::Any
        } else if chars[i] == '[' {
            i += 1;
            let mut neg = false;
            if i < chars.len() && chars[i] == '^' {
                neg = true;
                i += 1;
            }
            let start = i;
            while i < chars.len() && chars[i] != ']' {
                i += 1;
            }
            if i >= chars.len() {
                return None;
            }
            let inner: String = chars[start..i].iter().collect();
            i += 1; // skip ']'
            let mut vals = Vec::new();
            for part in inner.split_whitespace() {
                if let Some((a, b)) = part.split_once('-') {
                    let lo: u32 = a.parse().ok()?;
                    let hi: u32 = b.parse().ok()?;
                    if hi >= lo && hi - lo <= 1024 {
                        vals.extend(lo..=hi);
                    } else {
                        return None;
                    }
                } else {
                    vals.push(part.parse::<u32>().ok()?);
                }
            }
            AsAtom::Set(vals, neg)
        } else if chars[i] == '(' {
            i += 1;
            let start = i;
            let mut depth = 1usize;
            while i < chars.len() && depth > 0 {
                if chars[i] == '(' {
                    depth += 1;
                } else if chars[i] == ')' {
                    depth -= 1;
                }
                if depth > 0 {
                    i += 1;
                }
            }
            if depth != 0 {
                return None;
            }
            let inner: String = chars[start..i].iter().collect();
            i += 1; // skip ')'
            let mut alts = Vec::new();
            for branch in split_top_level_pipes(&inner) {
                alts.push(parse_as_regex_tokens(&branch)?);
            }
            AsAtom::Alt(alts)
        } else if chars[i].is_ascii_digit() {
            let start = i;
            while i < chars.len() && chars[i].is_ascii_digit() {
                i += 1;
            }
            let num: String = chars[start..i].iter().collect();
            AsAtom::Exact(num.parse::<u32>().ok()?)
        } else {
            return None;
        };

        let (min, max) = if i < chars.len() && chars[i] == '*' {
            i += 1;
            (0, None)
        } else if i < chars.len() && chars[i] == '+' {
            i += 1;
            (1, None)
        } else if i < chars.len() && chars[i] == '?' {
            i += 1;
            (0, Some(1))
        } else if i < chars.len() && chars[i] == '{' {
            i += 1;
            let start = i;
            while i < chars.len() && chars[i] != '}' {
                i += 1;
            }
            if i >= chars.len() {
                return None;
            }
            let spec: String = chars[start..i].iter().collect();
            i += 1;
            if let Some((a, b)) = spec.split_once(',') {
                let lo = a.trim().parse::<usize>().ok()?;
                let hi = if b.trim().is_empty() {
                    None
                } else {
                    Some(b.trim().parse::<usize>().ok()?)
                };
                (lo, hi)
            } else {
                let exact = spec.trim().parse::<usize>().ok()?;
                (exact, Some(exact))
            }
        } else {
            (1, Some(1))
        };

        out.push(AsTok { atom, min, max });
    }
    Some(out)
}

fn split_top_level_pipes(s: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut depth = 0usize;
    for ch in s.chars() {
        match ch {
            '(' => {
                depth += 1;
                cur.push(ch);
            }
            ')' => {
                depth = depth.saturating_sub(1);
                cur.push(ch);
            }
            '|' if depth == 0 => {
                parts.push(std::mem::take(&mut cur));
            }
            _ => cur.push(ch),
        }
    }
    parts.push(cur);
    parts
}

fn match_atom_once(atom: &AsAtom, as_path: &[u32], pos: usize) -> Vec<usize> {
    match atom {
        AsAtom::Any => {
            if pos < as_path.len() {
                vec![pos + 1]
            } else {
                Vec::new()
            }
        }
        AsAtom::Exact(v) => {
            if as_path.get(pos) == Some(v) {
                vec![pos + 1]
            } else {
                Vec::new()
            }
        }
        AsAtom::Set(vals, neg) => {
            if let Some(cur) = as_path.get(pos) {
                let in_set = vals.contains(cur);
                if (!neg && in_set) || (*neg && !in_set) {
                    return vec![pos + 1];
                }
            }
            Vec::new()
        }
        AsAtom::Alt(branches) => {
            let mut next_positions = Vec::new();
            for br in branches {
                let ends = collect_seq_ends(br, 0, as_path, pos);
                for e in ends {
                    if !next_positions.contains(&e) {
                        next_positions.push(e);
                    }
                }
            }
            next_positions
        }
    }
}

fn collect_seq_ends(tokens: &[AsTok], tidx: usize, as_path: &[u32], pos: usize) -> Vec<usize> {
    if tidx >= tokens.len() {
        return vec![pos];
    }
    let tok = &tokens[tidx];
    let mut results = Vec::new();
    collect_tok_reps(tok, 0, as_path, pos, &mut |after_tok| {
        for end in collect_seq_ends(tokens, tidx + 1, as_path, after_tok) {
            if !results.contains(&end) {
                results.push(end);
            }
        }
    });
    results
}

fn collect_tok_reps<F: FnMut(usize)>(
    tok: &AsTok,
    count: usize,
    as_path: &[u32],
    pos: usize,
    emit: &mut F,
) {
    if count >= tok.min {
        emit(pos);
    }
    if tok.max.is_some_and(|m| count >= m) {
        return;
    }
    for next_pos in match_atom_once(&tok.atom, as_path, pos) {
        if next_pos == pos && count > 0 {
            continue;
        }
        collect_tok_reps(tok, count + 1, as_path, next_pos, emit);
    }
}

fn as_regex_match_from(
    tokens: &[AsTok],
    tidx: usize,
    as_path: &[u32],
    pos: usize,
    anchored_end: bool,
) -> bool {
    let ends = collect_seq_ends(tokens, tidx, as_path, pos);
    if anchored_end {
        ends.contains(&as_path.len())
    } else {
        !ends.is_empty()
    }
}

fn community_member_matches(pattern: &str, value: &str) -> bool {
    if pattern.eq_ignore_ascii_case(value) {
        return true;
    }
    if pattern == "*:*" || pattern == "*" {
        return true;
    }
    if let (Some((pa, pb)), Some((va, vb))) = (pattern.split_once(':'), value.split_once(':')) {
        let a_ok = pa == "*" || pa.eq_ignore_ascii_case(va);
        let b_ok = pb == "*" || pb.eq_ignore_ascii_case(vb);
        return a_ok && b_ok;
    }
    false
}

/// Applies `then community add|delete|set` actions from a policy evaluation outcome to a route's communities.
pub fn apply_community_actions(
    opts: &PolicyOptions,
    communities: &mut Vec<String>,
    actions: &[CommunityAction],
) {
    for act in actions {
        let resolved: Vec<String> = opts
            .communities
            .get(&act.community)
            .cloned()
            .unwrap_or_else(|| vec![act.community.clone()]);
        match act.kind {
            CommunityActionKind::Set => {
                communities.clear();
                for m in resolved {
                    if !communities.contains(&m) {
                        communities.push(m);
                    }
                }
            }
            CommunityActionKind::Add => {
                for m in resolved {
                    if !communities.contains(&m) {
                        communities.push(m);
                    }
                }
            }
            CommunityActionKind::Delete => {
                communities.retain(|c| !resolved.iter().any(|p| community_member_matches(p, c)));
            }
        }
    }
}

pub fn evaluate_export_policy(
    opts: &PolicyOptions,
    policy_name: &str,
    prefix: Ipv4Cidr,
    source_proto: Option<RoutingProtocol>,
) -> PolicyEvalOutcome {
    evaluate_export_policy_with_if(opts, policy_name, prefix, source_proto, None)
}

pub fn evaluate_export_policy_with_if(
    opts: &PolicyOptions,
    policy_name: &str,
    prefix: Ipv4Cidr,
    source_proto: Option<RoutingProtocol>,
    source_if: Option<&str>,
) -> PolicyEvalOutcome {
    evaluate_export_policy_with_context(
        opts,
        policy_name,
        prefix,
        &PolicyRouteContext {
            source_proto,
            source_proto_name: None,
            source_if,
            source_instance: None,
            as_path: &[],
            communities: &[],
        },
    )
}

pub fn evaluate_export_policy_with_context(
    opts: &PolicyOptions,
    policy_name: &str,
    prefix: Ipv4Cidr,
    ctx: &PolicyRouteContext<'_>,
) -> PolicyEvalOutcome {
    let Some(stmt) = opts.statements.get(policy_name) else {
        return PolicyEvalOutcome {
            accepted: false,
            decision: PolicyEvalDecision::NextPolicy,
            local_pref: None,
            metric: None,
            external_type: None,
            origin_override: None,
            next_hop_self: false,
            load_balance_per_packet: false,
            as_path_prepend: Vec::new(),
            community_actions: Vec::new(),
        };
    };

    let mut local_pref = None;
    let mut metric = None;
    let mut external_type = None;
    let mut origin_override = None;
    let mut next_hop_self = false;
    let mut load_balance_per_packet = false;
    let mut as_path_prepend = Vec::new();
    let mut community_actions = Vec::new();
    let mut matched_any = false;

    let effective_proto_name: Option<String> = ctx
        .source_proto_name
        .map(|s| s.to_ascii_lowercase())
        .or_else(|| {
            ctx.source_proto.map(|p| match p {
                RoutingProtocol::Direct => "direct".into(),
                RoutingProtocol::Static => "static".into(),
                RoutingProtocol::Ospf => "ospf".into(),
                RoutingProtocol::Isis => "isis".into(),
                RoutingProtocol::Rip => "rip".into(),
                RoutingProtocol::Bgp | RoutingProtocol::L3Vpn => "bgp".into(),
                RoutingProtocol::Ldp => "ldp".into(),
                RoutingProtocol::Aggregate => "aggregate".into(),
                RoutingProtocol::Generate => "generate".into(),
            })
        });

    for term in &stmt.terms {
        // Fail-Closed: any unrecognized `from` clause prevents the term from ever matching.
        if term.has_unrecognized_match {
            continue;
        }
        // Protocol match (supports multi-element bracket lists & local/aggregate/generate/etc.)
        // In Junos OS, `from protocol aggregate` matches BOTH `aggregate` and `generate` routes.
        if !term.from_protocol_names.is_empty() {
            let matched = effective_proto_name.as_deref().is_some_and(|pn| {
                term.from_protocol_names
                    .iter()
                    .any(|r| r == pn || (r == "aggregate" && pn == "generate"))
            });
            if !matched {
                continue;
            }
        } else if !term.from_protocols.is_empty() {
            let matched = ctx.source_proto.is_some_and(|sp| {
                term.from_protocols.contains(&sp)
                    || (sp == RoutingProtocol::Generate
                        && term.from_protocols.contains(&RoutingProtocol::Aggregate))
            });
            if !matched {
                continue;
            }
        } else if let Some(req_proto) = term.from_protocol {
            let matched = ctx.source_proto == Some(req_proto)
                || (req_proto == RoutingProtocol::Aggregate
                    && ctx.source_proto == Some(RoutingProtocol::Generate));
            if !matched {
                continue;
            }
        }

        // Source routing-instance match (`from instance <name>` where master == global inet.0)
        if !term.from_instances.is_empty() {
            let eff_inst = ctx.source_instance.unwrap_or("master");
            let matched = term.from_instances.iter().any(|req| req == eff_inst);
            if !matched {
                continue;
            }
        }

        // Interface match (supports bracket lists)
        if !term.from_interfaces.is_empty() {
            let norm_src = ctx
                .source_if
                .map(crate::protocols::security::normalize_protocol_if_name);
            let matched = norm_src
                .as_deref()
                .is_some_and(|s| term.from_interfaces.iter().any(|req| req == s));
            if !matched {
                continue;
            }
        } else if let Some(req_if) = &term.from_interface {
            let norm_src = ctx
                .source_if
                .map(crate::protocols::security::normalize_protocol_if_name);
            if norm_src.as_deref() != Some(req_if.as_str()) {
                continue;
            }
        }

        // Prefix-list match (supports bracket lists `[ P1 P2 ]`)
        if !term.from_prefix_lists.is_empty() {
            let matched = term.from_prefix_lists.iter().any(|pl_name| {
                opts.prefix_lists.get(pl_name).is_some_and(|list| {
                    list.iter().any(|c| {
                        c.network_cidr() == prefix.network_cidr()
                            && c.prefix_len == prefix.prefix_len
                    })
                })
            });
            if !matched {
                continue;
            }
        } else if let Some(pl_name) = &term.from_prefix_list {
            let matched = opts.prefix_lists.get(pl_name).is_some_and(|list| {
                list.iter().any(|c| {
                    c.network_cidr() == prefix.network_cidr() && c.prefix_len == prefix.prefix_len
                })
            });
            if !matched {
                continue;
            }
        }

        // Prefix-list-filter & route-filter match (tracking optional inline accept/reject via
        // unified longest-prefix + match-mode specificity across both clauses)
        type InlineRank = (u8, (u8, u8));
        let mut best_inline: Option<(InlineRank, Option<bool>)> = None;
        if !term.from_prefix_list_filters.is_empty() {
            let mut best_match: Option<(InlineRank, Option<bool>)> = None;
            for (idx, (pl_name, mode)) in term.from_prefix_list_filters.iter().enumerate() {
                if let Some(list) = opts.prefix_lists.get(pl_name) {
                    let act = term
                        .from_prefix_list_filter_inline_actions
                        .get(idx)
                        .copied()
                        .flatten();
                    for c in list {
                        if route_filter_ext_matches(*c, *mode, prefix) {
                            let rank: InlineRank =
                                (c.prefix_len, route_filter_mode_specificity(*mode));
                            if best_match.as_ref().is_none_or(|(br, _)| rank > *br) {
                                best_match = Some((rank, act));
                            }
                        }
                    }
                }
            }
            let Some((rank, act)) = best_match else {
                continue;
            };
            if best_inline.as_ref().is_none_or(|(br, _)| rank > *br) {
                best_inline = Some((rank, act));
            }
        }

        // Fail-Closed: if a term specifies ONLY IPv6 route-filters, it must never match IPv4 routes.
        if !term.from_route_filters_v6.is_empty()
            && term.from_route_filters_ext.is_empty()
            && term.from_route_filters.is_empty()
        {
            continue;
        }
        // Route-filter match (prefer full extended list with longest-match inline accept/reject;
        // fallback to legacy list for deserialized v1 state)
        if !term.from_route_filters_ext.is_empty() {
            let mut best_match: Option<(InlineRank, Option<bool>)> = None;
            for (idx, (c, mode)) in term.from_route_filters_ext.iter().enumerate() {
                if route_filter_ext_matches(*c, *mode, prefix) {
                    let act = term
                        .from_route_filter_inline_actions
                        .get(idx)
                        .copied()
                        .flatten();
                    let rank: InlineRank = (c.prefix_len, route_filter_mode_specificity(*mode));
                    if best_match.as_ref().is_none_or(|(br, _)| rank > *br) {
                        best_match = Some((rank, act));
                    }
                }
            }
            let Some((rank, act)) = best_match else {
                continue;
            };
            if best_inline.as_ref().is_none_or(|(br, _)| rank >= *br) {
                best_inline = Some((rank, act));
            }
        } else if !term.from_route_filters.is_empty() {
            let matched = term
                .from_route_filters
                .iter()
                .any(|(c, mode)| route_filter_ext_matches(*c, (*mode).into(), prefix));
            if !matched {
                continue;
            }
        }
        let inline_filter_action = best_inline.and_then(|(_, act)| act);

        // AS-Path match
        if !term.from_as_paths.is_empty() {
            let matched = term.from_as_paths.iter().any(|ap_name| {
                opts.as_paths
                    .get(ap_name)
                    .is_some_and(|regex| match_as_path_regex(regex, ctx.as_path))
            });
            if !matched {
                continue;
            }
        }

        // Community match (all members of a named community must match; multiple `from community` entries OR)
        if !term.from_communities.is_empty() {
            let matched = term.from_communities.iter().any(|comm_name| {
                opts.communities.get(comm_name).is_some_and(|members| {
                    !members.is_empty()
                        && members.iter().all(|m| {
                            ctx.communities
                                .iter()
                                .any(|rc| community_member_matches(m, rc))
                        })
                })
            });
            if !matched {
                continue;
            }
        }

        // Inline `route-filter <prefix> <match> accept|reject` executes immediately upon match
        // (taking precedence over the term's `then` block, matching Junos OS semantics).
        if let Some(inline_accept) = inline_filter_action {
            if !inline_accept {
                return PolicyEvalOutcome {
                    accepted: false,
                    decision: PolicyEvalDecision::Reject,
                    local_pref: None,
                    metric: None,
                    external_type: None,
                    origin_override: None,
                    next_hop_self: false,
                    load_balance_per_packet: false,
                    as_path_prepend: Vec::new(),
                    community_actions: Vec::new(),
                };
            }
            return PolicyEvalOutcome {
                accepted: true,
                decision: PolicyEvalDecision::Accept,
                local_pref,
                metric,
                external_type,
                origin_override,
                next_hop_self,
                load_balance_per_packet,
                as_path_prepend,
                community_actions,
            };
        }

        // An explicit rejecting term drops the route immediately without leaking its
        // non-terminating `then` attributes to subsequent policies.
        if term.accept == Some(false) {
            return PolicyEvalOutcome {
                accepted: false,
                decision: PolicyEvalDecision::Reject,
                local_pref: None,
                metric: None,
                external_type: None,
                origin_override: None,
                next_hop_self: false,
                load_balance_per_packet: false,
                as_path_prepend: Vec::new(),
                community_actions: Vec::new(),
            };
        }

        matched_any = true;
        if term.local_pref.is_some() {
            local_pref = term.local_pref;
        }
        if term.metric.is_some() {
            metric = term.metric;
        }
        if term.external_type.is_some() {
            external_type = term.external_type;
        }
        if term.origin_override.is_some() {
            origin_override = term.origin_override.clone();
        }
        if term.next_hop_self {
            next_hop_self = true;
        }
        if term.load_balance_per_packet {
            load_balance_per_packet = true;
        }
        if !term.as_path_prepend.is_empty() {
            as_path_prepend.extend_from_slice(&term.as_path_prepend);
        }
        if !term.community_actions.is_empty() {
            community_actions.extend(term.community_actions.iter().cloned());
        }
        if term.accept == Some(true) {
            return PolicyEvalOutcome {
                accepted: true,
                decision: PolicyEvalDecision::Accept,
                local_pref,
                metric,
                external_type,
                origin_override,
                next_hop_self,
                load_balance_per_packet,
                as_path_prepend,
                community_actions,
            };
        }
        if term.next_policy {
            return PolicyEvalOutcome {
                accepted: false,
                decision: PolicyEvalDecision::NextPolicy,
                local_pref,
                metric,
                external_type,
                origin_override,
                next_hop_self,
                load_balance_per_packet,
                as_path_prepend,
                community_actions,
            };
        }
        // `next term` or non-terminating action falls through to the next term
    }

    PolicyEvalOutcome {
        accepted: matched_any,
        decision: PolicyEvalDecision::NextPolicy,
        local_pref,
        metric,
        external_type,
        origin_override,
        next_hop_self,
        load_balance_per_packet,
        as_path_prepend,
        community_actions,
    }
}

/// Evaluates a routing policy statement against an IPv6 route prefix and route context.
pub fn evaluate_export_policy_v6_with_context(
    opts: &PolicyOptions,
    policy_name: &str,
    prefix: Ipv6Cidr,
    ctx: &PolicyRouteContext<'_>,
) -> PolicyEvalOutcome {
    let Some(stmt) = opts.statements.get(policy_name) else {
        return PolicyEvalOutcome {
            accepted: false,
            decision: PolicyEvalDecision::NextPolicy,
            local_pref: None,
            metric: None,
            external_type: None,
            origin_override: None,
            next_hop_self: false,
            load_balance_per_packet: false,
            as_path_prepend: Vec::new(),
            community_actions: Vec::new(),
        };
    };

    let effective_proto_name: Option<String> = ctx
        .source_proto_name
        .map(|s| s.to_ascii_lowercase())
        .or_else(|| {
            ctx.source_proto.map(|p| match p {
                RoutingProtocol::Direct => "direct".into(),
                RoutingProtocol::Static => "static".into(),
                RoutingProtocol::Ospf => "ospf".into(),
                RoutingProtocol::Isis => "isis".into(),
                RoutingProtocol::Rip => "rip".into(),
                RoutingProtocol::Bgp | RoutingProtocol::L3Vpn => "bgp".into(),
                RoutingProtocol::Ldp => "ldp".into(),
                RoutingProtocol::Aggregate => "aggregate".into(),
                RoutingProtocol::Generate => "generate".into(),
            })
        });

    let pfx_net = Ipv6Addr::from(u128::from(prefix.addr) & prefix.mask_u128());
    let mut matched_any = false;
    let mut local_pref: Option<u32> = None;
    let mut metric: Option<u32> = None;
    let mut external_type: Option<u8> = None;
    let mut origin_override: Option<String> = None;
    let mut next_hop_self = false;
    let mut load_balance_per_packet = false;
    let mut as_path_prepend: Vec<u32> = Vec::new();
    let mut community_actions: Vec<CommunityAction> = Vec::new();

    for term in &stmt.terms {
        if term.has_unrecognized_match {
            continue;
        }
        if !term.from_protocol_names.is_empty() {
            let matched = effective_proto_name.as_deref().is_some_and(|pn| {
                term.from_protocol_names.iter().any(|r| {
                    r == pn
                        || (r == "aggregate" && pn == "generate")
                        || ((r == "ospf3" || r == "ospf") && (pn == "ospf" || pn == "ospf3"))
                })
            });
            if !matched {
                continue;
            }
        } else if !term.from_protocols.is_empty() {
            let matched = ctx.source_proto.is_some_and(|sp| {
                term.from_protocols.contains(&sp)
                    || (sp == RoutingProtocol::Generate
                        && term.from_protocols.contains(&RoutingProtocol::Aggregate))
            });
            if !matched {
                continue;
            }
        } else if let Some(req_proto) = term.from_protocol {
            let matched = ctx.source_proto == Some(req_proto)
                || (req_proto == RoutingProtocol::Aggregate
                    && ctx.source_proto == Some(RoutingProtocol::Generate));
            if !matched {
                continue;
            }
        }
        if !term.from_instances.is_empty() {
            let eff_inst = ctx.source_instance.unwrap_or("master");
            if !term.from_instances.iter().any(|req| req == eff_inst) {
                continue;
            }
        }
        if !term.from_interfaces.is_empty() {
            let norm_src = ctx
                .source_if
                .map(crate::protocols::security::normalize_protocol_if_name);
            let matched = norm_src
                .as_deref()
                .is_some_and(|s| term.from_interfaces.iter().any(|req| req == s));
            if !matched {
                continue;
            }
        } else if let Some(req_if) = &term.from_interface {
            let norm_src = ctx
                .source_if
                .map(crate::protocols::security::normalize_protocol_if_name);
            if norm_src.as_deref() != Some(req_if.as_str()) {
                continue;
            }
        }
        if !term.from_prefix_lists.is_empty() {
            let matched = term.from_prefix_lists.iter().any(|pl_name| {
                opts.prefix_lists_v6.get(pl_name).is_some_and(|list| {
                    list.iter().any(|c| {
                        let cnet = Ipv6Addr::from(u128::from(c.addr) & c.mask_u128());
                        cnet == pfx_net && c.prefix_len == prefix.prefix_len
                    })
                })
            });
            if !matched {
                continue;
            }
        } else if let Some(pl_name) = &term.from_prefix_list {
            let matched = opts.prefix_lists_v6.get(pl_name).is_some_and(|list| {
                list.iter().any(|c| {
                    let cnet = Ipv6Addr::from(u128::from(c.addr) & c.mask_u128());
                    cnet == pfx_net && c.prefix_len == prefix.prefix_len
                })
            });
            if !matched {
                continue;
            }
        }

        // Prefix-list-filter & route-filter match (unified longest-prefix + match-mode specificity)
        type InlineRank = (u8, (u8, u8));
        let mut best_inline: Option<(InlineRank, Option<bool>)> = None;
        if !term.from_prefix_list_filters.is_empty() {
            let mut best_match: Option<(InlineRank, Option<bool>)> = None;
            for (idx, (pl_name, mode)) in term.from_prefix_list_filters.iter().enumerate() {
                if let Some(list) = opts.prefix_lists_v6.get(pl_name) {
                    let act = term
                        .from_prefix_list_filter_inline_actions
                        .get(idx)
                        .copied()
                        .flatten();
                    for c in list {
                        if route_filter_ext_matches_v6(*c, *mode, prefix) {
                            let rank: InlineRank =
                                (c.prefix_len, route_filter_mode_specificity_v6(*mode));
                            if best_match.as_ref().is_none_or(|(br, _)| rank > *br) {
                                best_match = Some((rank, act));
                            }
                        }
                    }
                }
            }
            let Some((rank, act)) = best_match else {
                continue;
            };
            if best_inline.as_ref().is_none_or(|(br, _)| rank > *br) {
                best_inline = Some((rank, act));
            }
        }
        // If IPv4 route-filters (extended or legacy) were specified on a term with no v6 route-filters, fail closed for v6.
        if (!term.from_route_filters_ext.is_empty() || !term.from_route_filters.is_empty())
            && term.from_route_filters_v6.is_empty()
        {
            continue;
        }
        if !term.from_route_filters_v6.is_empty() {
            let mut best_match: Option<(InlineRank, Option<bool>)> = None;
            for (idx, (c, mode)) in term.from_route_filters_v6.iter().enumerate() {
                if route_filter_ext_matches_v6(*c, *mode, prefix) {
                    let act = term
                        .from_route_filter_v6_inline_actions
                        .get(idx)
                        .copied()
                        .flatten();
                    let rank: InlineRank =
                        (c.prefix_len, route_filter_mode_specificity_v6(*mode));
                    if best_match.as_ref().is_none_or(|(br, _)| rank > *br) {
                        best_match = Some((rank, act));
                    }
                }
            }
            let Some((rank, act)) = best_match else {
                continue;
            };
            if best_inline.as_ref().is_none_or(|(br, _)| rank >= *br) {
                best_inline = Some((rank, act));
            }
        }
        let inline_action = best_inline.and_then(|(_, act)| act);

        if !term.from_as_paths.is_empty() {
            let matched = term.from_as_paths.iter().any(|ap_name| {
                opts.as_paths
                    .get(ap_name)
                    .is_some_and(|regex| match_as_path_regex(regex, ctx.as_path))
            });
            if !matched {
                continue;
            }
        }
        if !term.from_communities.is_empty() {
            let matched = term.from_communities.iter().any(|comm_name| {
                opts.communities.get(comm_name).is_some_and(|members| {
                    !members.is_empty()
                        && members.iter().all(|m| {
                            ctx.communities
                                .iter()
                                .any(|rc| community_member_matches(m, rc))
                        })
                })
            });
            if !matched {
                continue;
            }
        }
        if let Some(inline_accept) = inline_action {
            if !inline_accept {
                return PolicyEvalOutcome {
                    accepted: false,
                    decision: PolicyEvalDecision::Reject,
                    local_pref: None,
                    metric: None,
                    external_type: None,
                    origin_override: None,
                    next_hop_self: false,
                    load_balance_per_packet: false,
                    as_path_prepend: Vec::new(),
                    community_actions: Vec::new(),
                };
            }
            return PolicyEvalOutcome {
                accepted: true,
                decision: PolicyEvalDecision::Accept,
                local_pref,
                metric,
                external_type,
                origin_override,
                next_hop_self,
                load_balance_per_packet,
                as_path_prepend,
                community_actions,
            };
        }
        if term.accept == Some(false) {
            return PolicyEvalOutcome {
                accepted: false,
                decision: PolicyEvalDecision::Reject,
                local_pref: None,
                metric: None,
                external_type: None,
                origin_override: None,
                next_hop_self: false,
                load_balance_per_packet: false,
                as_path_prepend: Vec::new(),
                community_actions: Vec::new(),
            };
        }
        matched_any = true;
        if term.local_pref.is_some() {
            local_pref = term.local_pref;
        }
        if term.metric.is_some() {
            metric = term.metric;
        }
        if term.external_type.is_some() {
            external_type = term.external_type;
        }
        if term.origin_override.is_some() {
            origin_override = term.origin_override.clone();
        }
        if term.next_hop_self {
            next_hop_self = true;
        }
        if term.load_balance_per_packet {
            load_balance_per_packet = true;
        }
        if !term.as_path_prepend.is_empty() {
            as_path_prepend.extend_from_slice(&term.as_path_prepend);
        }
        if !term.community_actions.is_empty() {
            community_actions.extend(term.community_actions.iter().cloned());
        }
        if term.accept == Some(true) {
            return PolicyEvalOutcome {
                accepted: true,
                decision: PolicyEvalDecision::Accept,
                local_pref,
                metric,
                external_type,
                origin_override,
                next_hop_self,
                load_balance_per_packet,
                as_path_prepend,
                community_actions,
            };
        }
        if term.next_policy {
            return PolicyEvalOutcome {
                accepted: false,
                decision: PolicyEvalDecision::NextPolicy,
                local_pref,
                metric,
                external_type,
                origin_override,
                next_hop_self,
                load_balance_per_packet,
                as_path_prepend,
                community_actions,
            };
        }
    }

    PolicyEvalOutcome {
        accepted: matched_any,
        decision: PolicyEvalDecision::NextPolicy,
        local_pref,
        metric,
        external_type,
        origin_override,
        next_hop_self,
        load_balance_per_packet,
        as_path_prepend,
        community_actions,
    }
}

fn parse_bandwidth_or_size(tok: &str) -> Option<u64> {
    let low = tok.trim().to_ascii_lowercase();
    if let Some(num) = low.strip_suffix('g') {
        num.parse::<u64>().ok().map(|v| v.saturating_mul(1_000_000_000))
    } else if let Some(num) = low.strip_suffix('m') {
        num.parse::<u64>().ok().map(|v| v.saturating_mul(1_000_000))
    } else if let Some(num) = low.strip_suffix('k') {
        num.parse::<u64>().ok().map(|v| v.saturating_mul(1_000))
    } else {
        low.parse::<u64>().ok()
    }
}

fn parse_firewall_policers(fw: &ConfigNode) -> BTreeMap<String, FirewallPolicer> {
    let mut policers = BTreeMap::new();
    let Some(proot) = fw.children.get("policer").filter(|n| n.active) else {
        return policers;
    };
    for (pname, pnode) in proot.ordered_children() {
        if !pnode.active {
            continue;
        }
        let if_exc = pnode.children.get("if-exceeding").filter(|n| n.active);
        let bandwidth_limit_bps = if_exc
            .and_then(|n| n.children.get("bandwidth-limit"))
            .filter(|n| n.active)
            .and_then(first_active_key)
            .and_then(|s| parse_bandwidth_or_size(s));
        let burst_size_limit_bytes = if_exc
            .and_then(|n| n.children.get("burst-size-limit"))
            .filter(|n| n.active)
            .and_then(first_active_key)
            .and_then(|s| parse_bandwidth_or_size(s));
        let discard = pnode
            .children
            .get("then")
            .filter(|n| n.active)
            .is_some_and(|t| t.children.get("discard").is_some_and(|d| d.active));
        policers.insert(
            pname.clone(),
            FirewallPolicer {
                name: pname.clone(),
                bandwidth_limit_bps,
                burst_size_limit_bytes,
                discard,
            },
        );
    }
    policers
}

fn parse_filter_container(
    filters: &ConfigNode,
    is_v6: bool,
    policers: &BTreeMap<String, FirewallPolicer>,
    out: &mut BTreeMap<String, FirewallFilter>,
) {
    for (fname, flt_node) in filters.ordered_children() {
        if !flt_node.active {
            continue;
        }
        let mut terms = Vec::new();
        if let Some(troot) = flt_node.children.get("term").filter(|n| n.active) {
            for (tname, tnode) in troot.ordered_children() {
                if !tnode.active {
                    continue;
                }
                terms.push(parse_firewall_term(tname, is_v6, tnode));
            }
        }
        let flt = FirewallFilter {
            name: fname.clone(),
            is_v6,
            terms,
            policers: policers.clone(),
        };
        out.insert(fname.clone(), flt);
    }
}

pub fn parse_firewall_filters_split(
    active: &ConfigNode,
) -> (BTreeMap<String, FirewallFilter>, BTreeMap<String, FirewallFilter>) {
    let mut out_v4 = BTreeMap::new();
    let mut out_v6 = BTreeMap::new();
    let Some(fw) = active.children.get("firewall").filter(|n| n.active) else {
        return (out_v4, out_v6);
    };
    let policers = parse_firewall_policers(fw);

    // Support shorthand `set firewall filter <name> ...` (defaults to family inet in Junos OS)
    if let Some(shorthand_filters) = fw.children.get("filter").filter(|n| n.active) {
        parse_filter_container(shorthand_filters, false, &policers, &mut out_v4);
    }

    if let Some(fam) = fw.children.get("family").filter(|n| n.active) {
        for (fam_name, is_v6) in [("inet", false), ("inet6", true)] {
            let Some(fnode) = fam.children.get(fam_name).filter(|n| n.active) else {
                continue;
            };
            let Some(filters) = fnode.children.get("filter").filter(|n| n.active) else {
                continue;
            };
            if is_v6 {
                parse_filter_container(filters, true, &policers, &mut out_v6);
            } else {
                parse_filter_container(filters, false, &policers, &mut out_v4);
            }
        }
    }
    (out_v4, out_v6)
}

#[allow(dead_code)]
pub fn parse_firewall_filters(active: &ConfigNode) -> BTreeMap<String, FirewallFilter> {
    let (mut v4, v6) = parse_firewall_filters_split(active);
    v4.extend(v6);
    v4
}

fn parse_fw_proto_token(tok: &str) -> Option<FirewallMatchProto> {
    match tok.to_ascii_lowercase().as_str() {
        "icmp" | "icmpv6" | "icmp6" | "1" | "58" => Some(FirewallMatchProto::Icmp),
        "igmp" | "2" => Some(FirewallMatchProto::Igmp),
        "tcp" | "6" => Some(FirewallMatchProto::Tcp),
        "udp" | "17" => Some(FirewallMatchProto::Udp),
        "gre" | "47" => Some(FirewallMatchProto::Gre),
        "esp" | "50" => Some(FirewallMatchProto::Esp),
        "ah" | "51" => Some(FirewallMatchProto::Ah),
        "ospf" | "89" => Some(FirewallMatchProto::Ospf),
        "pim" | "103" => Some(FirewallMatchProto::Pim),
        "vrrp" | "112" => Some(FirewallMatchProto::Vrrp),
        "bgp" => Some(FirewallMatchProto::Bgp),
        "isis" => Some(FirewallMatchProto::Isis),
        "rip" => Some(FirewallMatchProto::Rip),
        other => other.parse::<u8>().ok().map(FirewallMatchProto::from_ip_proto),
    }
}

fn parse_port_keyword(tok: &str) -> Option<u16> {
    match tok.to_ascii_lowercase().as_str() {
        "ftp" => Some(21),
        "ssh" => Some(22),
        "telnet" => Some(23),
        "smtp" => Some(25),
        "domain" | "dns" => Some(53),
        "bootps" | "dhcps" => Some(67),
        "bootpc" | "dhcpc" => Some(68),
        "tftp" => Some(69),
        "http" => Some(80),
        "pop3" => Some(110),
        "ntp" => Some(123),
        "snmp" => Some(161),
        "snmptrap" => Some(162),
        "bgp" => Some(179),
        "https" => Some(443),
        "isakmp" | "ike" => Some(500),
        "syslog" => Some(514),
        "rip" => Some(520),
        "ldp" => Some(646),
        "tacacs" => Some(49),
        "radius" => Some(1812),
        other => other.parse::<u16>().ok(),
    }
}

fn parse_port_or_range(tok: &str) -> Option<(u16, u16)> {
    if let Some((a, b)) = tok.split_once('-') {
        let p1 = parse_port_keyword(a)?;
        let p2 = parse_port_keyword(b)?;
        Some((p1.min(p2), p1.max(p2)))
    } else {
        let p = parse_port_keyword(tok)?;
        Some((p, p))
    }
}

pub fn parse_icmp_type_token(tok: &str, is_v6: bool) -> Option<u8> {
    let low = tok.to_ascii_lowercase();
    if is_v6 {
        match low.as_str() {
            "destination-unreachable" | "unreachable" => Some(1),
            "packet-too-big" => Some(2),
            "time-exceeded" => Some(3),
            "parameter-problem" => Some(4),
            "echo-request" => Some(128),
            "echo-reply" => Some(129),
            "membership-query" => Some(130),
            "membership-report" => Some(131),
            "membership-termination" => Some(132),
            "router-solicitation" | "router-solicit" => Some(133),
            "router-advertisement" => Some(134),
            "neighbor-solicitation" | "neighbor-solicit" => Some(135),
            "neighbor-advertisement" => Some(136),
            "redirect" => Some(137),
            other => other.parse::<u8>().ok(),
        }
    } else {
        match low.as_str() {
            "echo-reply" => Some(0),
            "unreachable" | "destination-unreachable" => Some(3),
            "source-quench" => Some(4),
            "redirect" => Some(5),
            "echo-request" => Some(8),
            "router-advertisement" => Some(9),
            "router-solicit" | "router-solicitation" => Some(10),
            "time-exceeded" => Some(11),
            "parameter-problem" => Some(12),
            "timestamp" => Some(13),
            "timestamp-reply" => Some(14),
            other => other.parse::<u8>().ok(),
        }
    }
}

pub fn parse_icmp_code_token(tok: &str, is_v6: bool) -> Option<u8> {
    let low = tok.trim().to_ascii_lowercase();
    if let Ok(n) = low.parse::<u8>() {
        return Some(n);
    }
    if is_v6 {
        match low.as_str() {
            "no-route-to-destination" | "no-route" | "ttl-eq-zero-during-transit"
            | "hop-limit-exceeded" | "erroneous-header-field" => Some(0),
            "communication-prohibited" | "admin-prohibited"
            | "ttl-eq-zero-during-reassembly" | "fragment-reassembly-time-exceeded"
            | "unrecognized-next-header" => Some(1),
            "beyond-scope-of-source-address" | "beyond-scope" | "unrecognized-ipv6-option" => {
                Some(2)
            }
            "address-unreachable" => Some(3),
            "port-unreachable" => Some(4),
            "source-address-failed-policy" => Some(5),
            "reject-route-to-destination" => Some(6),
            _ => None,
        }
    } else {
        match low.as_str() {
            "network-unreachable" | "ttl-eq-zero-during-transit" | "redirect-for-network" => {
                Some(0)
            }
            "host-unreachable" | "ttl-eq-zero-during-reassembly" | "redirect-for-host" => Some(1),
            "protocol-unreachable" | "redirect-for-tos-and-net" => Some(2),
            "port-unreachable" | "redirect-for-tos-and-host" => Some(3),
            "fragmentation-needed" => Some(4),
            "source-route-failed" => Some(5),
            "destination-network-unknown" | "network-unknown" => Some(6),
            "destination-host-unknown" | "host-unknown" => Some(7),
            "source-host-isolated" => Some(8),
            "destination-network-prohibited" | "network-prohibited" => Some(9),
            "destination-host-prohibited" | "host-prohibited" => Some(10),
            "network-unreachable-for-tos" => Some(11),
            "host-unreachable-for-tos" => Some(12),
            "communication-prohibited-by-filtering"
            | "communication-prohibited"
            | "admin-prohibited" => Some(13),
            "host-precedence-violation" => Some(14),
            "precedence-cutoff-in-effect" => Some(15),
            _ => None,
        }
    }
}

pub fn parse_dscp_token(tok: &str) -> Option<u8> {
    let low = tok.trim().to_ascii_lowercase();
    if let Some(bits) = low.strip_prefix('b') {
        if bits.len() == 6 && bits.chars().all(|c| c == '0' || c == '1') {
            return u8::from_str_radix(bits, 2).ok();
        }
    }
    if let Ok(v) = low.parse::<u8>() {
        return (v <= 63).then_some(v);
    }
    match low.as_str() {
        "be" | "default" | "cs0" => Some(0),
        "cs1" => Some(8),
        "af11" => Some(10),
        "af12" => Some(12),
        "af13" => Some(14),
        "cs2" => Some(16),
        "af21" => Some(18),
        "af22" => Some(20),
        "af23" => Some(22),
        "cs3" => Some(24),
        "af31" => Some(26),
        "af32" => Some(28),
        "af33" => Some(30),
        "cs4" => Some(32),
        "af41" => Some(34),
        "af42" => Some(36),
        "af43" => Some(38),
        "cs5" => Some(40),
        "va" => Some(44),
        "ef" => Some(46),
        "cs6" => Some(48),
        "cs7" => Some(56),
        _ => None,
    }
}

fn parse_dscp_or_range(tok: &str) -> Option<Vec<u8>> {
    if let Some((a, b)) = tok.split_once('-') {
        let lo = parse_dscp_token(a)?;
        let hi = parse_dscp_token(b)?;
        let (start, end) = (lo.min(hi), lo.max(hi));
        Some((start..=end).collect())
    } else {
        parse_dscp_token(tok).map(|v| vec![v])
    }
}

fn parse_ipv4_cidr_or_host_fw(s: &str) -> Option<Ipv4Cidr> {
    s.parse::<Ipv4Cidr>().ok().or_else(|| {
        s.parse::<Ipv4Addr>()
            .ok()
            .map(|addr| Ipv4Cidr { addr, prefix_len: 32 })
    })
}

fn parse_ipv6_cidr_or_host_fw(s: &str) -> Option<Ipv6Cidr> {
    s.parse::<Ipv6Cidr>().ok().or_else(|| {
        s.parse::<Ipv6Addr>().ok().map(|addr| Ipv6Cidr {
            addr,
            prefix_len: 128,
        })
    })
}

fn parse_firewall_term(name: &str, is_v6: bool, tnode: &ConfigNode) -> FirewallTerm {
    let mut source_address = None;
    let mut destination_address = None;
    let mut source_address_v6 = None;
    let mut destination_address_v6 = None;
    let mut extra_source_addresses = Vec::new();
    let mut extra_destination_addresses = Vec::new();
    let mut extra_source_addresses_v6 = Vec::new();
    let mut extra_destination_addresses_v6 = Vec::new();
    let mut source_address_except = Vec::new();
    let mut destination_address_except = Vec::new();
    let mut source_address_v6_except = Vec::new();
    let mut destination_address_v6_except = Vec::new();
    let mut addresses = Vec::new();
    let mut addresses_except = Vec::new();
    let mut addresses_v6 = Vec::new();
    let mut addresses_v6_except = Vec::new();
    let mut source_prefix_lists = Vec::new();
    let mut destination_prefix_lists = Vec::new();
    let mut source_prefix_list_except = Vec::new();
    let mut destination_prefix_list_except = Vec::new();
    let mut prefix_lists = Vec::new();
    let mut prefix_list_except = Vec::new();
    let mut dscps = Vec::new();
    let mut dscp_except = false;
    let mut protocol = FirewallMatchProto::Any;
    let mut extra_protocols = Vec::new();
    let mut protocol_except = false;
    let mut destination_port = None;
    let mut source_port = None;
    let mut extra_destination_ports = Vec::new();
    let mut extra_source_ports = Vec::new();
    let mut destination_port_ranges = Vec::new();
    let mut source_port_ranges = Vec::new();
    let mut port_ranges = Vec::new();
    let mut ports = Vec::new();
    let mut destination_port_except = false;
    let mut source_port_except = false;
    let mut port_except = false;
    let mut icmp_types = Vec::new();
    let mut icmp_type_except = false;
    let mut icmp_codes = Vec::new();
    let mut icmp_code_except = false;
    let mut tcp_established = false;
    let mut tcp_initial = false;
    let mut has_unrecognized_match = false;
    let mut action = FirewallActionKind::Accept;
    let mut count_name = None;
    let mut next_term = false;
    let mut policer = None;
    let mut routing_instance = None;
    let mut packet_mode = false;
    let mut log = false;
    let mut syslog = false;

    if let Some(from) = tnode.children.get("from").filter(|n| n.active) {
        for (fkey, fnode) in from.ordered_children() {
            if !fnode.active {
                continue;
            }
            match fkey.as_str() {
                "source-address" => {
                    let mut parsed_any = false;
                    for (sa, sa_c) in fnode.ordered_children() {
                        if !sa_c.active {
                            continue;
                        }
                        let is_exc = sa_c.children.get("except").is_some_and(|n| n.active);
                        if is_v6 {
                            if let Ok(cidr) = sa.parse::<Ipv6Cidr>() {
                                parsed_any = true;
                                if is_exc {
                                    source_address_v6_except.push(cidr);
                                } else if source_address_v6.is_none() {
                                    source_address_v6 = Some(cidr);
                                } else {
                                    extra_source_addresses_v6.push(cidr);
                                }
                            } else {
                                has_unrecognized_match = true;
                            }
                        } else if let Ok(cidr) = sa.parse::<Ipv4Cidr>() {
                            parsed_any = true;
                            if is_exc {
                                source_address_except.push(cidr);
                            } else if source_address.is_none() {
                                source_address = Some(cidr);
                            } else {
                                extra_source_addresses.push(cidr);
                            }
                        } else {
                            has_unrecognized_match = true;
                        }
                    }
                    if !parsed_any {
                        has_unrecognized_match = true;
                    }
                }
                "destination-address" => {
                    let mut parsed_any = false;
                    for (da, da_c) in fnode.ordered_children() {
                        if !da_c.active {
                            continue;
                        }
                        let is_exc = da_c.children.get("except").is_some_and(|n| n.active);
                        if is_v6 {
                            if let Ok(cidr) = da.parse::<Ipv6Cidr>() {
                                parsed_any = true;
                                if is_exc {
                                    destination_address_v6_except.push(cidr);
                                } else if destination_address_v6.is_none() {
                                    destination_address_v6 = Some(cidr);
                                } else {
                                    extra_destination_addresses_v6.push(cidr);
                                }
                            } else {
                                has_unrecognized_match = true;
                            }
                        } else if let Ok(cidr) = da.parse::<Ipv4Cidr>() {
                            parsed_any = true;
                            if is_exc {
                                destination_address_except.push(cidr);
                            } else if destination_address.is_none() {
                                destination_address = Some(cidr);
                            } else {
                                extra_destination_addresses.push(cidr);
                            }
                        } else {
                            has_unrecognized_match = true;
                        }
                    }
                    if !parsed_any {
                        has_unrecognized_match = true;
                    }
                }
                "address" => {
                    let mut parsed_any = false;
                    for (addr_s, addr_c) in fnode.ordered_children() {
                        if !addr_c.active {
                            continue;
                        }
                        let is_exc = addr_c.children.get("except").is_some_and(|n| n.active);
                        if is_v6 {
                            if let Some(cidr) = parse_ipv6_cidr_or_host_fw(addr_s) {
                                parsed_any = true;
                                if is_exc {
                                    addresses_v6_except.push(cidr);
                                } else {
                                    addresses_v6.push(cidr);
                                }
                            } else {
                                has_unrecognized_match = true;
                            }
                        } else if let Some(cidr) = parse_ipv4_cidr_or_host_fw(addr_s) {
                            parsed_any = true;
                            if is_exc {
                                addresses_except.push(cidr);
                            } else {
                                addresses.push(cidr);
                            }
                        } else {
                            has_unrecognized_match = true;
                        }
                    }
                    if !parsed_any {
                        has_unrecognized_match = true;
                    }
                }
                "prefix-list" => {
                    let mut parsed_any = false;
                    for (pl, pl_c) in fnode.ordered_children() {
                        if !pl_c.active {
                            continue;
                        }
                        parsed_any = true;
                        if pl_c.children.get("except").is_some_and(|n| n.active) {
                            prefix_list_except.push(pl.clone());
                        } else {
                            prefix_lists.push(pl.clone());
                        }
                    }
                    if !parsed_any {
                        has_unrecognized_match = true;
                    }
                }
                "dscp" | "dscp-except" => {
                    if fkey == "dscp-except" {
                        dscp_except = true;
                    }
                    let mut parsed_any = false;
                    for (ds, ds_c) in fnode.ordered_children() {
                        if !ds_c.active {
                            continue;
                        }
                        if ds_c.children.get("except").is_some_and(|n| n.active) {
                            dscp_except = true;
                        }
                        if let Some(vals) = parse_dscp_or_range(ds) {
                            parsed_any = true;
                            for v in vals {
                                if !dscps.contains(&v) {
                                    dscps.push(v);
                                }
                            }
                        } else {
                            has_unrecognized_match = true;
                        }
                    }
                    if !parsed_any {
                        has_unrecognized_match = true;
                    }
                }
                "icmp-code" | "icmp-code-except" => {
                    if fkey == "icmp-code-except" {
                        icmp_code_except = true;
                    }
                    let mut parsed_any = false;
                    for (ic, ic_c) in fnode.ordered_children() {
                        if !ic_c.active {
                            continue;
                        }
                        if ic_c.children.get("except").is_some_and(|n| n.active) {
                            icmp_code_except = true;
                        }
                        if let Some(code) = parse_icmp_code_token(ic, is_v6) {
                            parsed_any = true;
                            if !icmp_codes.contains(&code) {
                                icmp_codes.push(code);
                            }
                        } else {
                            has_unrecognized_match = true;
                        }
                    }
                    if !parsed_any {
                        has_unrecognized_match = true;
                    }
                }
                "source-prefix-list" => {
                    let mut parsed_any = false;
                    for (pl, pl_c) in fnode.ordered_children() {
                        if !pl_c.active {
                            continue;
                        }
                        parsed_any = true;
                        if pl_c.children.get("except").is_some_and(|n| n.active) {
                            source_prefix_list_except.push(pl.clone());
                        } else {
                            source_prefix_lists.push(pl.clone());
                        }
                    }
                    if !parsed_any {
                        has_unrecognized_match = true;
                    }
                }
                "destination-prefix-list" => {
                    let mut parsed_any = false;
                    for (pl, pl_c) in fnode.ordered_children() {
                        if !pl_c.active {
                            continue;
                        }
                        parsed_any = true;
                        if pl_c.children.get("except").is_some_and(|n| n.active) {
                            destination_prefix_list_except.push(pl.clone());
                        } else {
                            destination_prefix_lists.push(pl.clone());
                        }
                    }
                    if !parsed_any {
                        has_unrecognized_match = true;
                    }
                }
                "protocol" | "next-header" | "protocol-except" | "next-header-except" => {
                    if fkey.ends_with("-except") {
                        protocol_except = true;
                    }
                    let mut parsed_any = false;
                    for (p, p_c) in fnode.ordered_children() {
                        if !p_c.active {
                            continue;
                        }
                        if p_c.children.get("except").is_some_and(|n| n.active) {
                            protocol_except = true;
                        }
                        if let Some(mp) = parse_fw_proto_token(p) {
                            parsed_any = true;
                            if protocol == FirewallMatchProto::Any {
                                protocol = mp;
                            } else if protocol != mp && !extra_protocols.contains(&mp) {
                                extra_protocols.push(mp);
                            }
                        } else {
                            has_unrecognized_match = true;
                        }
                    }
                    if !parsed_any {
                        has_unrecognized_match = true;
                    }
                }
                "destination-port" | "destination-port-except" => {
                    if fkey == "destination-port-except" {
                        destination_port_except = true;
                    }
                    let mut parsed_any = false;
                    for (dp, dp_c) in fnode.ordered_children() {
                        if !dp_c.active {
                            continue;
                        }
                        if dp_c.children.get("except").is_some_and(|n| n.active) {
                            destination_port_except = true;
                        }
                        if let Some((lo, hi)) = parse_port_or_range(dp) {
                            parsed_any = true;
                            if lo == hi {
                                if destination_port.is_none() {
                                    destination_port = Some(lo);
                                } else if destination_port != Some(lo)
                                    && !extra_destination_ports.contains(&lo)
                                {
                                    extra_destination_ports.push(lo);
                                }
                            } else {
                                destination_port_ranges.push((lo, hi));
                            }
                        } else {
                            has_unrecognized_match = true;
                        }
                    }
                    if !parsed_any {
                        has_unrecognized_match = true;
                    }
                }
                "source-port" | "source-port-except" => {
                    if fkey == "source-port-except" {
                        source_port_except = true;
                    }
                    let mut parsed_any = false;
                    for (sp, sp_c) in fnode.ordered_children() {
                        if !sp_c.active {
                            continue;
                        }
                        if sp_c.children.get("except").is_some_and(|n| n.active) {
                            source_port_except = true;
                        }
                        if let Some((lo, hi)) = parse_port_or_range(sp) {
                            parsed_any = true;
                            if lo == hi {
                                if source_port.is_none() {
                                    source_port = Some(lo);
                                } else if source_port != Some(lo)
                                    && !extra_source_ports.contains(&lo)
                                {
                                    extra_source_ports.push(lo);
                                }
                            } else {
                                source_port_ranges.push((lo, hi));
                            }
                        } else {
                            has_unrecognized_match = true;
                        }
                    }
                    if !parsed_any {
                        has_unrecognized_match = true;
                    }
                }
                "port" | "port-except" => {
                    if fkey == "port-except" {
                        port_except = true;
                    }
                    let mut parsed_any = false;
                    for (pt, pt_c) in fnode.ordered_children() {
                        if !pt_c.active {
                            continue;
                        }
                        if pt_c.children.get("except").is_some_and(|n| n.active) {
                            port_except = true;
                        }
                        if let Some((lo, hi)) = parse_port_or_range(pt) {
                            parsed_any = true;
                            if lo == hi {
                                if !ports.contains(&lo) {
                                    ports.push(lo);
                                }
                            } else {
                                port_ranges.push((lo, hi));
                            }
                        } else {
                            has_unrecognized_match = true;
                        }
                    }
                    if !parsed_any {
                        has_unrecognized_match = true;
                    }
                }
                "icmp-type" | "icmp-type-except" => {
                    if fkey == "icmp-type-except" {
                        icmp_type_except = true;
                    }
                    let mut parsed_any = false;
                    for (it, it_c) in fnode.ordered_children() {
                        if !it_c.active {
                            continue;
                        }
                        if it_c.children.get("except").is_some_and(|n| n.active) {
                            icmp_type_except = true;
                        }
                        if let Some(code) = parse_icmp_type_token(it, is_v6) {
                            parsed_any = true;
                            if !icmp_types.contains(&code) {
                                icmp_types.push(code);
                            }
                        } else {
                            has_unrecognized_match = true;
                        }
                    }
                    if !parsed_any {
                        has_unrecognized_match = true;
                    }
                }
                "tcp-established" => {
                    tcp_established = true;
                }
                "tcp-initial" => {
                    tcp_initial = true;
                }
                _ => {
                    // Fail-Closed: unrecognized `from` key MUST NEVER silently match all packets!
                    has_unrecognized_match = true;
                }
            }
        }
    }

    if let Some(then) = tnode.children.get("then").filter(|n| n.active) {
        if let Some(c) = then
            .children
            .get("count")
            .filter(|n| n.active)
            .and_then(first_active_key)
        {
            count_name = Some(c.clone());
        }
        if let Some(p) = then
            .children
            .get("policer")
            .filter(|n| n.active)
            .and_then(first_active_key)
        {
            policer = Some(p.clone());
        }
        if let Some(ri) = then
            .children
            .get("routing-instance")
            .filter(|n| n.active)
            .and_then(first_active_key)
        {
            routing_instance = Some(ri.clone());
        }
        if then.children.get("packet-mode").is_some_and(|n| n.active) {
            packet_mode = true;
        }
        if then.children.get("log").is_some_and(|n| n.active) {
            log = true;
        }
        if then.children.get("syslog").is_some_and(|n| n.active) {
            syslog = true;
        }
        if then.children.get("discard").is_some_and(|n| n.active) {
            action = FirewallActionKind::Discard;
        } else if then.children.get("reject").is_some_and(|n| n.active) {
            action = FirewallActionKind::Reject;
        } else if then.children.get("accept").is_some_and(|n| n.active) {
            action = FirewallActionKind::Accept;
        } else if then
            .children
            .get("next")
            .filter(|n| n.active)
            .is_some_and(|n| n.children.get("term").is_some_and(|t| t.active))
        {
            next_term = true;
        }
    }

    FirewallTerm {
        name: name.to_string(),
        source_address,
        destination_address,
        source_address_v6,
        destination_address_v6,
        protocol,
        destination_port,
        source_port,
        action,
        count_name,
        extra_source_addresses,
        extra_destination_addresses,
        extra_source_addresses_v6,
        extra_destination_addresses_v6,
        source_address_except,
        destination_address_except,
        source_address_v6_except,
        destination_address_v6_except,
        addresses,
        addresses_except,
        addresses_v6,
        addresses_v6_except,
        source_prefix_lists,
        destination_prefix_lists,
        source_prefix_list_except,
        destination_prefix_list_except,
        prefix_lists,
        prefix_list_except,
        dscps,
        dscp_except,
        extra_protocols,
        protocol_except,
        extra_destination_ports,
        extra_source_ports,
        destination_port_ranges,
        source_port_ranges,
        port_ranges,
        ports,
        destination_port_except,
        source_port_except,
        port_except,
        icmp_types,
        icmp_type_except,
        icmp_codes,
        icmp_code_except,
        tcp_established,
        tcp_initial,
        has_unrecognized_match,
        next_term,
        policer,
        routing_instance,
        packet_mode,
        log,
        syslog,
    }
}

/// Optional L4/L3 packet context for extended firewall filter evaluation.
#[derive(Debug, Clone, Default)]
pub struct FirewallEvalContext<'a> {
    pub policy_options: Option<&'a PolicyOptions>,
    pub icmp_type: Option<u8>,
    pub tcp_is_established: Option<bool>,
    pub tcp_is_initial: Option<bool>,
}

/// Optional extended packet metadata (`dscp` and `icmp_code`) for stateless firewall filters.
/// Kept separate from `FirewallEvalContext` to preserve backwards-compatible struct literals.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FirewallPacketMeta {
    pub dscp: Option<u8>,
    pub icmp_code: Option<u8>,
}

/// Detailed firewall filter evaluation outcome exposing FBF `routing-instance`, `packet-mode`,
/// `policer`, and `log`/`syslog` actions alongside the terminal `FirewallActionKind`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirewallEvalResult {
    pub action: FirewallActionKind,
    pub routing_instance: Option<String>,
    pub policer: Option<String>,
    pub packet_mode: bool,
    pub log: bool,
    pub syslog: bool,
    pub matched_term: Option<String>,
}

fn port_in_spec(
    port: Option<u16>,
    single: Option<u16>,
    extras: &[u16],
    ranges: &[(u16, u16)],
) -> bool {
    let Some(p) = port else {
        return false;
    };
    single == Some(p)
        || extras.contains(&p)
        || ranges.iter().any(|&(lo, hi)| p >= lo && p <= hi)
}

fn term_matches_common(
    term: &FirewallTerm,
    proto: FirewallMatchProto,
    src_port: Option<u16>,
    dst_port: Option<u16>,
    ctx: &FirewallEvalContext<'_>,
    meta: &FirewallPacketMeta,
) -> bool {
    if term.has_unrecognized_match {
        return false;
    }

    if term.protocol != FirewallMatchProto::Any {
        let in_list = term.protocol == proto || term.extra_protocols.contains(&proto);
        if term.protocol_except {
            if in_list {
                return false;
            }
        } else if !in_list {
            return false;
        }
    }

    if !term.dscps.is_empty() {
        let Some(d) = meta.dscp else {
            return false;
        };
        let in_list = term.dscps.contains(&d);
        if term.dscp_except {
            if in_list {
                return false;
            }
        } else if !in_list {
            return false;
        }
    }

    let has_sp = term.source_port.is_some()
        || !term.extra_source_ports.is_empty()
        || !term.source_port_ranges.is_empty();
    if has_sp {
        let in_list = port_in_spec(
            src_port,
            term.source_port,
            &term.extra_source_ports,
            &term.source_port_ranges,
        );
        if term.source_port_except {
            if src_port.is_none() || in_list {
                return false;
            }
        } else if !in_list {
            return false;
        }
    }

    let has_dp = term.destination_port.is_some()
        || !term.extra_destination_ports.is_empty()
        || !term.destination_port_ranges.is_empty();
    if has_dp {
        let in_list = port_in_spec(
            dst_port,
            term.destination_port,
            &term.extra_destination_ports,
            &term.destination_port_ranges,
        );
        if term.destination_port_except {
            if dst_port.is_none() || in_list {
                return false;
            }
        } else if !in_list {
            return false;
        }
    }

    let has_port = !term.ports.is_empty() || !term.port_ranges.is_empty();
    if has_port {
        let in_list = port_in_spec(src_port, None, &term.ports, &term.port_ranges)
            || port_in_spec(dst_port, None, &term.ports, &term.port_ranges);
        if term.port_except {
            if (src_port.is_none() && dst_port.is_none()) || in_list {
                return false;
            }
        } else if !in_list {
            return false;
        }
    }

    if !term.icmp_types.is_empty() {
        if proto != FirewallMatchProto::Icmp {
            return false;
        }
        let Some(it) = ctx.icmp_type else {
            return false;
        };
        let in_list = term.icmp_types.contains(&it);
        if term.icmp_type_except {
            if in_list {
                return false;
            }
        } else if !in_list {
            return false;
        }
    }

    if !term.icmp_codes.is_empty() {
        if proto != FirewallMatchProto::Icmp {
            return false;
        }
        let Some(ic) = meta.icmp_code else {
            return false;
        };
        let in_list = term.icmp_codes.contains(&ic);
        if term.icmp_code_except {
            if in_list {
                return false;
            }
        } else if !in_list {
            return false;
        }
    }

    if term.tcp_established
        && (proto != FirewallMatchProto::Tcp || ctx.tcp_is_established != Some(true))
    {
        return false;
    }
    if term.tcp_initial && (proto != FirewallMatchProto::Tcp || ctx.tcp_is_initial != Some(true)) {
        return false;
    }

    true
}

fn prefix_list_matches_v4(opts: Option<&PolicyOptions>, name: &str, ip: Ipv4Addr) -> bool {
    opts.and_then(|o| o.prefix_lists.get(name))
        .is_some_and(|list| list.iter().any(|c| c.contains(ip)))
}

fn prefix_list_matches_v6(opts: Option<&PolicyOptions>, name: &str, ip: Ipv6Addr) -> bool {
    opts.and_then(|o| o.prefix_lists_v6.get(name))
        .is_some_and(|list| list.iter().any(|c| c.contains(ip)))
}

#[allow(clippy::too_many_arguments)]
pub fn evaluate_junos_firewall_v4_with_meta(
    filter: &FirewallFilter,
    counters: &mut BTreeMap<String, u64>,
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    proto: FirewallMatchProto,
    src_port: Option<u16>,
    dst_port: Option<u16>,
    ctx: &FirewallEvalContext<'_>,
    meta: &FirewallPacketMeta,
) -> FirewallEvalResult {
    let mut routing_instance = None;
    let mut policer = None;
    let mut packet_mode = false;
    let mut log = false;
    let mut syslog = false;

    for term in &filter.terms {
        if term.has_unrecognized_match {
            continue;
        }
        // Generic `from address` (matches if src OR dst independently satisfies include && !except)
        if !term.addresses.is_empty() || !term.addresses_except.is_empty() {
            let matches_ip = |ip: Ipv4Addr| {
                (term.addresses.is_empty() || term.addresses.iter().any(|c| c.contains(ip)))
                    && !term.addresses_except.iter().any(|c| c.contains(ip))
            };
            if !(matches_ip(src_ip) || matches_ip(dst_ip)) {
                continue;
            }
        }
        // Source address include + except
        if term.source_address.is_some() || !term.extra_source_addresses.is_empty() {
            let matched = term.source_address.is_some_and(|sa| sa.contains(src_ip))
                || term.extra_source_addresses.iter().any(|c| c.contains(src_ip));
            if !matched {
                continue;
            }
        }
        if term.source_address_except.iter().any(|c| c.contains(src_ip)) {
            continue;
        }
        // Destination address include + except
        if term.destination_address.is_some() || !term.extra_destination_addresses.is_empty() {
            let matched = term
                .destination_address
                .is_some_and(|da| da.contains(dst_ip))
                || term
                    .extra_destination_addresses
                    .iter()
                    .any(|c| c.contains(dst_ip));
            if !matched {
                continue;
            }
        }
        if term
            .destination_address_except
            .iter()
            .any(|c| c.contains(dst_ip))
        {
            continue;
        }
        // Generic `from prefix-list` (matches if src OR dst independently satisfies include && !except)
        if !term.prefix_lists.is_empty() || !term.prefix_list_except.is_empty() {
            let matches_pl = |ip: Ipv4Addr| {
                (term.prefix_lists.is_empty()
                    || term
                        .prefix_lists
                        .iter()
                        .any(|pl| prefix_list_matches_v4(ctx.policy_options, pl, ip)))
                    && !term
                        .prefix_list_except
                        .iter()
                        .any(|pl| prefix_list_matches_v4(ctx.policy_options, pl, ip))
            };
            if !(matches_pl(src_ip) || matches_pl(dst_ip)) {
                continue;
            }
        }
        // Prefix-list include + except
        if !term.source_prefix_lists.is_empty()
            && !term
                .source_prefix_lists
                .iter()
                .any(|pl| prefix_list_matches_v4(ctx.policy_options, pl, src_ip))
        {
            continue;
        }
        if term
            .source_prefix_list_except
            .iter()
            .any(|pl| prefix_list_matches_v4(ctx.policy_options, pl, src_ip))
        {
            continue;
        }
        if !term.destination_prefix_lists.is_empty()
            && !term
                .destination_prefix_lists
                .iter()
                .any(|pl| prefix_list_matches_v4(ctx.policy_options, pl, dst_ip))
        {
            continue;
        }
        if term
            .destination_prefix_list_except
            .iter()
            .any(|pl| prefix_list_matches_v4(ctx.policy_options, pl, dst_ip))
        {
            continue;
        }

        if !term_matches_common(term, proto, src_port, dst_port, ctx, meta) {
            continue;
        }
        if let Some(cname) = &term.count_name {
            *counters.entry(cname.clone()).or_insert(0) += 1;
        }
        if term.routing_instance.is_some() {
            routing_instance = term.routing_instance.clone();
        }
        if term.policer.is_some() {
            policer = term.policer.clone();
        }
        if term.packet_mode {
            packet_mode = true;
        }
        if term.log {
            log = true;
        }
        if term.syslog {
            syslog = true;
        }
        if term.next_term {
            continue;
        }
        return FirewallEvalResult {
            action: term.action,
            routing_instance,
            policer,
            packet_mode,
            log,
            syslog,
            matched_term: Some(term.name.clone()),
        };
    }

    FirewallEvalResult {
        action: FirewallActionKind::Discard,
        routing_instance,
        policer,
        packet_mode,
        log,
        syslog,
        matched_term: None,
    }
}

#[allow(clippy::too_many_arguments)]
pub fn evaluate_junos_firewall_v4_detailed(
    filter: &FirewallFilter,
    counters: &mut BTreeMap<String, u64>,
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    proto: FirewallMatchProto,
    src_port: Option<u16>,
    dst_port: Option<u16>,
    ctx: &FirewallEvalContext<'_>,
) -> FirewallEvalResult {
    evaluate_junos_firewall_v4_with_meta(
        filter,
        counters,
        src_ip,
        dst_ip,
        proto,
        src_port,
        dst_port,
        ctx,
        &FirewallPacketMeta::default(),
    )
}

pub fn evaluate_junos_firewall_v4(
    filter: &FirewallFilter,
    counters: &mut BTreeMap<String, u64>,
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    proto: FirewallMatchProto,
    src_port: Option<u16>,
    dst_port: Option<u16>,
) -> FirewallActionKind {
    evaluate_junos_firewall_v4_detailed(
        filter,
        counters,
        src_ip,
        dst_ip,
        proto,
        src_port,
        dst_port,
        &FirewallEvalContext::default(),
    )
    .action
}

#[allow(clippy::too_many_arguments)]
pub fn evaluate_junos_firewall_v6_with_meta(
    filter: &FirewallFilter,
    counters: &mut BTreeMap<String, u64>,
    src_ip: Ipv6Addr,
    dst_ip: Ipv6Addr,
    proto: FirewallMatchProto,
    src_port: Option<u16>,
    dst_port: Option<u16>,
    ctx: &FirewallEvalContext<'_>,
    meta: &FirewallPacketMeta,
) -> FirewallEvalResult {
    let mut routing_instance = None;
    let mut policer = None;
    let mut packet_mode = false;
    let mut log = false;
    let mut syslog = false;

    for term in &filter.terms {
        if term.has_unrecognized_match {
            continue;
        }
        // Generic `from address` (matches if src OR dst independently satisfies include && !except)
        if !term.addresses_v6.is_empty() || !term.addresses_v6_except.is_empty() {
            let matches_ip = |ip: Ipv6Addr| {
                (term.addresses_v6.is_empty()
                    || term.addresses_v6.iter().any(|c| c.contains(ip)))
                    && !term.addresses_v6_except.iter().any(|c| c.contains(ip))
            };
            if !(matches_ip(src_ip) || matches_ip(dst_ip)) {
                continue;
            }
        }
        if term.source_address_v6.is_some() || !term.extra_source_addresses_v6.is_empty() {
            let matched = term.source_address_v6.is_some_and(|sa| sa.contains(src_ip))
                || term
                    .extra_source_addresses_v6
                    .iter()
                    .any(|c| c.contains(src_ip));
            if !matched {
                continue;
            }
        }
        if term
            .source_address_v6_except
            .iter()
            .any(|c| c.contains(src_ip))
        {
            continue;
        }
        if term.destination_address_v6.is_some() || !term.extra_destination_addresses_v6.is_empty()
        {
            let matched = term
                .destination_address_v6
                .is_some_and(|da| da.contains(dst_ip))
                || term
                    .extra_destination_addresses_v6
                    .iter()
                    .any(|c| c.contains(dst_ip));
            if !matched {
                continue;
            }
        }
        if term
            .destination_address_v6_except
            .iter()
            .any(|c| c.contains(dst_ip))
        {
            continue;
        }
        // Generic `from prefix-list` (matches if src OR dst independently satisfies include && !except)
        if !term.prefix_lists.is_empty() || !term.prefix_list_except.is_empty() {
            let matches_pl = |ip: Ipv6Addr| {
                (term.prefix_lists.is_empty()
                    || term
                        .prefix_lists
                        .iter()
                        .any(|pl| prefix_list_matches_v6(ctx.policy_options, pl, ip)))
                    && !term
                        .prefix_list_except
                        .iter()
                        .any(|pl| prefix_list_matches_v6(ctx.policy_options, pl, ip))
            };
            if !(matches_pl(src_ip) || matches_pl(dst_ip)) {
                continue;
            }
        }
        if !term.source_prefix_lists.is_empty()
            && !term
                .source_prefix_lists
                .iter()
                .any(|pl| prefix_list_matches_v6(ctx.policy_options, pl, src_ip))
        {
            continue;
        }
        if term
            .source_prefix_list_except
            .iter()
            .any(|pl| prefix_list_matches_v6(ctx.policy_options, pl, src_ip))
        {
            continue;
        }
        if !term.destination_prefix_lists.is_empty()
            && !term
                .destination_prefix_lists
                .iter()
                .any(|pl| prefix_list_matches_v6(ctx.policy_options, pl, dst_ip))
        {
            continue;
        }
        if term
            .destination_prefix_list_except
            .iter()
            .any(|pl| prefix_list_matches_v6(ctx.policy_options, pl, dst_ip))
        {
            continue;
        }
        if !term_matches_common(term, proto, src_port, dst_port, ctx, meta) {
            continue;
        }
        if let Some(cname) = &term.count_name {
            *counters.entry(cname.clone()).or_insert(0) += 1;
        }
        if term.routing_instance.is_some() {
            routing_instance = term.routing_instance.clone();
        }
        if term.policer.is_some() {
            policer = term.policer.clone();
        }
        if term.packet_mode {
            packet_mode = true;
        }
        if term.log {
            log = true;
        }
        if term.syslog {
            syslog = true;
        }
        if term.next_term {
            continue;
        }
        return FirewallEvalResult {
            action: term.action,
            routing_instance,
            policer,
            packet_mode,
            log,
            syslog,
            matched_term: Some(term.name.clone()),
        };
    }

    FirewallEvalResult {
        action: FirewallActionKind::Discard,
        routing_instance,
        policer,
        packet_mode,
        log,
        syslog,
        matched_term: None,
    }
}

#[allow(clippy::too_many_arguments)]
pub fn evaluate_junos_firewall_v6_detailed(
    filter: &FirewallFilter,
    counters: &mut BTreeMap<String, u64>,
    src_ip: Ipv6Addr,
    dst_ip: Ipv6Addr,
    proto: FirewallMatchProto,
    src_port: Option<u16>,
    dst_port: Option<u16>,
    ctx: &FirewallEvalContext<'_>,
) -> FirewallEvalResult {
    evaluate_junos_firewall_v6_with_meta(
        filter,
        counters,
        src_ip,
        dst_ip,
        proto,
        src_port,
        dst_port,
        ctx,
        &FirewallPacketMeta::default(),
    )
}

pub fn evaluate_junos_firewall_v6(
    filter: &FirewallFilter,
    counters: &mut BTreeMap<String, u64>,
    src_ip: Ipv6Addr,
    dst_ip: Ipv6Addr,
    proto: FirewallMatchProto,
    src_port: Option<u16>,
    dst_port: Option<u16>,
) -> FirewallActionKind {
    evaluate_junos_firewall_v6_detailed(
        filter,
        counters,
        src_ip,
        dst_ip,
        proto,
        src_port,
        dst_port,
        &FirewallEvalContext::default(),
    )
    .action
}
