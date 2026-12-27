use std::collections::BTreeMap;
use std::net::{Ipv4Addr, Ipv6Addr};

use crate::junos::config_tree::ConfigNode;
use crate::model::{Ipv4Cidr, Ipv6Cidr};
use crate::protocols::types::{
    FirewallActionKind, FirewallFilter, FirewallMatchProto, FirewallTerm, PolicyOptions,
    PolicyStatement, PolicyTerm, RouteFilterMatch, RoutingProtocol,
};

fn first_active_key(node: &ConfigNode) -> Option<&String> {
    node.children
        .iter()
        .find(|(_, child)| child.active)
        .map(|(k, _)| k)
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
            let cidrs: Vec<Ipv4Cidr> = pnode
                .children
                .iter()
                .filter(|(_, c)| c.active)
                .filter_map(|(k, _)| k.parse::<Ipv4Cidr>().ok())
                .collect();
            opts.prefix_lists.insert(name.clone(), cidrs);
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

fn parse_policy_term(name: &str, node: &ConfigNode) -> PolicyTerm {
    let mut term = PolicyTerm {
        name: name.to_string(),
        ..Default::default()
    };

    if let Some(from) = node.children.get("from").filter(|n| n.active) {
        if let Some(proto_n) = from.children.get("protocol").filter(|n| n.active) {
            if let Some(p) = first_active_key(proto_n) {
                term.from_protocol = match p.as_str() {
                    "direct" => Some(RoutingProtocol::Direct),
                    "static" => Some(RoutingProtocol::Static),
                    "ospf" => Some(RoutingProtocol::Ospf),
                    "isis" => Some(RoutingProtocol::Isis),
                    "rip" => Some(RoutingProtocol::Rip),
                    "bgp" => Some(RoutingProtocol::Bgp),
                    _ => None,
                };
            }
        }
        if let Some(if_n) = from.children.get("interface").filter(|n| n.active) {
            if let Some(ifn) = first_active_key(if_n) {
                term.from_interface = Some(crate::protocols::security::normalize_protocol_if_name(ifn));
            }
        }
        if let Some(pl_n) = from.children.get("prefix-list").filter(|n| n.active) {
            term.from_prefix_list = first_active_key(pl_n).cloned();
        }
        if let Some(rf_n) = from.children.get("route-filter").filter(|n| n.active) {
            for (k, c) in &rf_n.children {
                if !c.active {
                    continue;
                }
                if let Ok(cidr) = k.parse::<Ipv4Cidr>() {
                    let match_mode = if c.children.get("exact").is_some_and(|n| n.active) {
                        RouteFilterMatch::Exact
                    } else if c.children.get("longer").is_some_and(|n| n.active) {
                        RouteFilterMatch::Longer
                    } else {
                        RouteFilterMatch::OrLonger
                    };
                    term.from_route_filters.push((cidr, match_mode));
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
        if then.children.get("accept").is_some_and(|n| n.active) {
            term.accept = Some(true);
        } else if then.children.get("reject").is_some_and(|n| n.active) {
            term.accept = Some(false);
        }
    }

    term
}

fn active_keys_ordered(node: &ConfigNode) -> Vec<String> {
    node.ordered_children()
        .into_iter()
        .filter(|(_, c)| c.active)
        .map(|(k, _)| k.clone())
        .collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyEvalDecision {
    Accept,
    Reject,
    NextPolicy,
}

pub struct PolicyEvalOutcome {
    pub accepted: bool,
    pub decision: PolicyEvalDecision,
    pub local_pref: Option<u32>,
    pub metric: Option<u32>,
    pub next_hop_self: bool,
    pub load_balance_per_packet: bool,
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
    let Some(stmt) = opts.statements.get(policy_name) else {
        return PolicyEvalOutcome {
            accepted: false,
            decision: PolicyEvalDecision::NextPolicy,
            local_pref: None,
            metric: None,
            next_hop_self: false,
            load_balance_per_packet: false,
        };
    };

    let mut local_pref = None;
    let mut metric = None;
    let mut next_hop_self = false;
    let mut load_balance_per_packet = false;
    let mut matched_any = false;

    for term in &stmt.terms {
        if let Some(req_proto) = term.from_protocol {
            if source_proto != Some(req_proto) {
                continue;
            }
        }
        if let Some(req_if) = &term.from_interface {
            let norm_src = source_if.map(crate::protocols::security::normalize_protocol_if_name);
            if norm_src.as_deref() != Some(req_if.as_str()) {
                continue;
            }
        }
        if let Some(pl_name) = &term.from_prefix_list {
            let matched = opts
                .prefix_lists
                .get(pl_name)
                .is_some_and(|list| {
                    list.iter().any(|c| {
                        c.network_cidr() == prefix.network_cidr()
                            && c.prefix_len == prefix.prefix_len
                    })
                });
            if !matched {
                continue;
            }
        }
        if !term.from_route_filters.is_empty()
            && !term.from_route_filters.iter().any(|(c, mode)| match mode {
                RouteFilterMatch::Exact => {
                    c.network_cidr() == prefix.network_cidr() && c.prefix_len == prefix.prefix_len
                }
                RouteFilterMatch::OrLonger => {
                    c.contains(prefix.addr) && prefix.prefix_len >= c.prefix_len
                }
                RouteFilterMatch::Longer => {
                    c.contains(prefix.addr) && prefix.prefix_len > c.prefix_len
                }
            })
        {
            continue;
        }

        // An explicit rejecting term drops the route immediately without leaking its
        // non-terminating `then` attributes to subsequent policies.
        if term.accept == Some(false) {
            return PolicyEvalOutcome {
                accepted: false,
                decision: PolicyEvalDecision::Reject,
                local_pref: None,
                metric: None,
                next_hop_self: false,
                load_balance_per_packet: false,
            };
        }

        matched_any = true;
        if term.local_pref.is_some() {
            local_pref = term.local_pref;
        }
        if term.metric.is_some() {
            metric = term.metric;
        }
        if term.next_hop_self {
            next_hop_self = true;
        }
        if term.load_balance_per_packet {
            load_balance_per_packet = true;
        }
        if term.accept == Some(true) {
            return PolicyEvalOutcome {
                accepted: true,
                decision: PolicyEvalDecision::Accept,
                local_pref,
                metric,
                next_hop_self,
                load_balance_per_packet,
            };
        }
    }

    PolicyEvalOutcome {
        accepted: matched_any,
        decision: PolicyEvalDecision::NextPolicy,
        local_pref,
        metric,
        next_hop_self,
        load_balance_per_packet,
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
    let Some(fam) = fw.children.get("family").filter(|n| n.active) else {
        return (out_v4, out_v6);
    };

    for (fam_name, is_v6) in [("inet", false), ("inet6", true)] {
        let Some(fnode) = fam.children.get(fam_name).filter(|n| n.active) else {
            continue;
        };
        let Some(filters) = fnode.children.get("filter").filter(|n| n.active) else {
            continue;
        };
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
            };
            if is_v6 {
                out_v6.insert(fname.clone(), flt);
            } else {
                out_v4.insert(fname.clone(), flt);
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
        "tcp" | "6" => Some(FirewallMatchProto::Tcp),
        "udp" | "17" => Some(FirewallMatchProto::Udp),
        _ => None,
    }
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
    let mut protocol = FirewallMatchProto::Any;
    let mut extra_protocols = Vec::new();
    let mut destination_port = None;
    let mut source_port = None;
    let mut extra_destination_ports = Vec::new();
    let mut extra_source_ports = Vec::new();
    let mut ports = Vec::new();
    let mut action = FirewallActionKind::Accept;
    let mut count_name = None;
    let mut next_term = false;

    if let Some(from) = tnode.children.get("from").filter(|n| n.active) {
        if let Some(sa_node) = from.children.get("source-address").filter(|n| n.active) {
            for sa in active_keys_ordered(sa_node) {
                if is_v6 {
                    if let Ok(cidr) = sa.parse::<Ipv6Cidr>() {
                        if source_address_v6.is_none() {
                            source_address_v6 = Some(cidr);
                        } else {
                            extra_source_addresses_v6.push(cidr);
                        }
                    }
                } else if let Ok(cidr) = sa.parse::<Ipv4Cidr>() {
                    if source_address.is_none() {
                        source_address = Some(cidr);
                    } else {
                        extra_source_addresses.push(cidr);
                    }
                }
            }
        }
        if let Some(da_node) = from.children.get("destination-address").filter(|n| n.active) {
            for da in active_keys_ordered(da_node) {
                if is_v6 {
                    if let Ok(cidr) = da.parse::<Ipv6Cidr>() {
                        if destination_address_v6.is_none() {
                            destination_address_v6 = Some(cidr);
                        } else {
                            extra_destination_addresses_v6.push(cidr);
                        }
                    }
                } else if let Ok(cidr) = da.parse::<Ipv4Cidr>() {
                    if destination_address.is_none() {
                        destination_address = Some(cidr);
                    } else {
                        extra_destination_addresses.push(cidr);
                    }
                }
            }
        }
        for proto_key in ["protocol", "next-header"] {
            if let Some(pnode) = from.children.get(proto_key).filter(|n| n.active) {
                for p in active_keys_ordered(pnode) {
                    if let Some(mp) = parse_fw_proto_token(&p) {
                        if protocol == FirewallMatchProto::Any {
                            protocol = mp;
                        } else if protocol != mp && !extra_protocols.contains(&mp) {
                            extra_protocols.push(mp);
                        }
                    }
                }
            }
        }
        if let Some(dp_node) = from.children.get("destination-port").filter(|n| n.active) {
            for dp in active_keys_ordered(dp_node) {
                if let Some(p) = parse_port_keyword(&dp) {
                    if destination_port.is_none() {
                        destination_port = Some(p);
                    } else if destination_port != Some(p) && !extra_destination_ports.contains(&p) {
                        extra_destination_ports.push(p);
                    }
                }
            }
        }
        if let Some(sp_node) = from.children.get("source-port").filter(|n| n.active) {
            for sp in active_keys_ordered(sp_node) {
                if let Some(p) = parse_port_keyword(&sp) {
                    if source_port.is_none() {
                        source_port = Some(p);
                    } else if source_port != Some(p) && !extra_source_ports.contains(&p) {
                        extra_source_ports.push(p);
                    }
                }
            }
        }
        if let Some(port_node) = from.children.get("port").filter(|n| n.active) {
            for pt in active_keys_ordered(port_node) {
                if let Some(p) = parse_port_keyword(&pt) {
                    if !ports.contains(&p) {
                        ports.push(p);
                    }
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
        extra_protocols,
        extra_destination_ports,
        extra_source_ports,
        ports,
        next_term,
    }
}

fn parse_port_keyword(tok: &str) -> Option<u16> {
    match tok.to_ascii_lowercase().as_str() {
        "ftp" => Some(21),
        "ssh" => Some(22),
        "telnet" => Some(23),
        "smtp" => Some(25),
        "domain" | "dns" => Some(53),
        "tftp" => Some(69),
        "http" => Some(80),
        "pop3" => Some(110),
        "ntp" => Some(123),
        "snmp" => Some(161),
        "bgp" => Some(179),
        "https" => Some(443),
        "syslog" => Some(514),
        other => other.parse::<u16>().ok(),
    }
}

fn term_matches_common(
    term: &FirewallTerm,
    proto: FirewallMatchProto,
    src_port: Option<u16>,
    dst_port: Option<u16>,
) -> bool {
    if term.protocol != FirewallMatchProto::Any
        && term.protocol != proto
        && !term.extra_protocols.contains(&proto)
    {
        return false;
    }
    if let Some(sp) = term.source_port {
        let matched = src_port == Some(sp)
            || src_port.is_some_and(|p| term.extra_source_ports.contains(&p));
        if !matched {
            return false;
        }
    }
    if let Some(dp) = term.destination_port {
        let matched = dst_port == Some(dp)
            || dst_port.is_some_and(|p| term.extra_destination_ports.contains(&p));
        if !matched {
            return false;
        }
    }
    if !term.ports.is_empty() {
        let matched = src_port.is_some_and(|p| term.ports.contains(&p))
            || dst_port.is_some_and(|p| term.ports.contains(&p));
        if !matched {
            return false;
        }
    }
    true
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
    for term in &filter.terms {
        if let Some(sa) = term.source_address {
            let matched = sa.contains(src_ip)
                || term.extra_source_addresses.iter().any(|c| c.contains(src_ip));
            if !matched {
                continue;
            }
        }
        if let Some(da) = term.destination_address {
            let matched = da.contains(dst_ip)
                || term
                    .extra_destination_addresses
                    .iter()
                    .any(|c| c.contains(dst_ip));
            if !matched {
                continue;
            }
        }
        if !term_matches_common(term, proto, src_port, dst_port) {
            continue;
        }
        if let Some(cname) = &term.count_name {
            *counters.entry(cname.clone()).or_insert(0) += 1;
        }
        if term.next_term {
            continue;
        }
        return term.action;
    }
    FirewallActionKind::Discard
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
    for term in &filter.terms {
        if let Some(sa) = term.source_address_v6 {
            let matched = sa.contains(src_ip)
                || term
                    .extra_source_addresses_v6
                    .iter()
                    .any(|c| c.contains(src_ip));
            if !matched {
                continue;
            }
        }
        if let Some(da) = term.destination_address_v6 {
            let matched = da.contains(dst_ip)
                || term
                    .extra_destination_addresses_v6
                    .iter()
                    .any(|c| c.contains(dst_ip));
            if !matched {
                continue;
            }
        }
        if !term_matches_common(term, proto, src_port, dst_port) {
            continue;
        }
        if let Some(cname) = &term.count_name {
            *counters.entry(cname.clone()).or_insert(0) += 1;
        }
        if term.next_term {
            continue;
        }
        return term.action;
    }
    FirewallActionKind::Discard
}
