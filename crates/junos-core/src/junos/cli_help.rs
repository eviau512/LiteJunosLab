use crate::junos::cli::resolve_command_name;
use crate::junos::config_tree::ConfigNode;
use crate::model::{Device, DeviceKind, SwitchOsMode};

pub fn matches_prefix(input: &str, full: &str) -> bool {
    !input.is_empty()
        && full
            .to_ascii_lowercase()
            .starts_with(&input.to_ascii_lowercase())
}

fn opt(name: &str, desc: &str) -> (String, String) {
    (name.to_string(), desc.to_string())
}

enum SubMatch<'a> {
    Exact(&'a str),
    Unique(&'a str),
    Ambiguous(Vec<(String, String)>),
    None,
}

fn match_subcommand<'a>(input: &str, options: &'a [(String, String)]) -> SubMatch<'a> {
    if input.is_empty() {
        return SubMatch::None;
    }
    let low = input.to_ascii_lowercase();
    if let Some((k, _)) = options
        .iter()
        .find(|(k, _)| !k.starts_with('[') && !k.starts_with('<') && k.eq_ignore_ascii_case(&low))
    {
        return SubMatch::Exact(k.as_str());
    }
    let matches: Vec<(String, String)> = options
        .iter()
        .filter(|(k, _)| !k.starts_with('[') && !k.starts_with('<') && matches_prefix(&low, k))
        .cloned()
        .collect();
    match matches.len() {
        0 => SubMatch::None,
        1 => {
            let name = &matches[0].0;
            let found = options.iter().find(|(k, _)| k == name).unwrap();
            SubMatch::Unique(found.0.as_str())
        }
        _ => SubMatch::Ambiguous(matches),
    }
}

struct FlagScan {
    seen: Vec<&'static str>,
    expecting_value_for: Option<&'static str>,
    ambiguous_last: Option<Vec<&'static str>>,
    had_earlier_ambiguous: bool,
}

fn scan_flags(
    used: &[String],
    value_flags: &[&'static str],
    bool_flags: &[&'static str],
) -> FlagScan {
    let mut all_flags: Vec<&'static str> =
        Vec::with_capacity(value_flags.len() + bool_flags.len());
    all_flags.extend_from_slice(value_flags);
    all_flags.extend_from_slice(bool_flags);
    all_flags.sort_unstable();
    all_flags.dedup();

    let mut seen = Vec::new();
    let mut expecting_value_for = None;
    let mut ambiguous_last = None;
    let mut had_earlier_ambiguous = false;
    let mut i = 0usize;
    while i < used.len() {
        let low = used[i].to_ascii_lowercase();
        if let Some(&exact) = all_flags.iter().find(|f| f.eq_ignore_ascii_case(&low)) {
            seen.push(exact);
            if value_flags.contains(&exact) {
                if i + 1 == used.len() {
                    expecting_value_for = Some(exact);
                    break;
                }
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        let matches: Vec<&'static str> = all_flags
            .iter()
            .copied()
            .filter(|f| matches_prefix(&low, f))
            .collect();
        match matches.len() {
            1 => {
                let resolved = matches[0];
                seen.push(resolved);
                if value_flags.contains(&resolved) {
                    if i + 1 == used.len() {
                        expecting_value_for = Some(resolved);
                        break;
                    }
                    i += 2;
                    continue;
                }
            }
            n if n > 1 => {
                if i + 1 == used.len() {
                    ambiguous_last = Some(matches);
                } else {
                    had_earlier_ambiguous = true;
                }
                break;
            }
            _ => {}
        }
        i += 1;
    }
    FlagScan {
        seen,
        expecting_value_for,
        ambiguous_last,
        had_earlier_ambiguous,
    }
}

fn filter_ambiguous_flag_opts(
    opts: Vec<(String, String)>,
    amb: &[&'static str],
) -> Vec<(String, String)> {
    opts.into_iter()
        .filter(|(k, _)| amb.iter().any(|a| k == a))
        .collect()
}

pub fn pipe_candidates(tokens: &[String], ends_with_space: bool) -> Vec<(String, String)> {
    pipe_candidates_for_mode(tokens, ends_with_space, true)
}

pub fn pipe_candidates_for_mode(
    tokens: &[String],
    ends_with_space: bool,
    allow_config_pipes: bool,
) -> Vec<(String, String)> {
    let depth = if ends_with_space {
        tokens.len()
    } else {
        tokens.len().saturating_sub(1)
    };
    let pipe_top = || {
        let mut v = Vec::new();
        if allow_config_pipes {
            v.push(opt(
                "compare",
                "Compare configuration changes with prior version",
            ));
        }
        v.push(opt("count", "Count occurrences"));
        if allow_config_pipes {
            v.push(opt("display", "Show additional kinds of information"));
        }
        v.extend([
            opt("except", "Show only text that does not match a pattern"),
            opt("find", "Search for first occurrence of pattern"),
            opt("last", "Display end of output only"),
            opt("match", "Show only text that matches a pattern"),
            opt("no-more", "Don't paginate output"),
            opt("refresh", "Refresh display periodically"),
            opt("save", "Save output text to file"),
            opt("trim", "Trim specified number of columns from start of line"),
        ]);
        v
    };
    if depth == 0 {
        return pipe_top();
    }
    let top_opts = pipe_top();
    let first = tokens[0].to_ascii_lowercase();
    let resolved = match match_subcommand(&first, &top_opts) {
        SubMatch::Exact(r) | SubMatch::Unique(r) => r,
        SubMatch::Ambiguous(m) => return if depth == 1 { m } else { Vec::new() },
        SubMatch::None => return Vec::new(),
    };
    match resolved {
        "display" if allow_config_pipes => {
            let disp_opts = vec![
                opt("detail", "Show configuration detail"),
                opt("inheritance", "Show inherited configuration values"),
                opt("json", "Show configuration as JSON"),
                opt("omit", "Emit configuration statements with the 'omit' option"),
                opt("set", "Show configuration as set commands"),
                opt("xml", "Show configuration as XML"),
            ];
            if depth == 1 {
                return disp_opts;
            }
            let sub = tokens.get(1).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
            match match_subcommand(&sub, &disp_opts) {
                SubMatch::Exact("set") | SubMatch::Unique("set") => {
                    if depth == 2 {
                        vec![
                            opt("[Enter]", "Execute this command"),
                            opt("relative", "Show set commands relative to current edit hierarchy"),
                        ]
                    } else if depth == 3
                        && tokens.get(2).is_some_and(|s| matches_prefix(s, "relative"))
                    {
                        vec![opt("[Enter]", "Execute this command")]
                    } else {
                        Vec::new()
                    }
                }
                SubMatch::Exact("inheritance") | SubMatch::Unique("inheritance") => {
                    if depth == 2 {
                        vec![
                            opt("[Enter]", "Execute this command"),
                            opt("no-comments", "Do not display inheritance comments"),
                        ]
                    } else if depth == 3
                        && tokens
                            .get(2)
                            .is_some_and(|s| matches_prefix(s, "no-comments"))
                    {
                        vec![opt("[Enter]", "Execute this command")]
                    } else {
                        Vec::new()
                    }
                }
                SubMatch::Exact(_) | SubMatch::Unique(_) if depth == 2 => {
                    vec![opt("[Enter]", "Execute this command")]
                }
                SubMatch::Ambiguous(m) if depth == 2 => m,
                _ => Vec::new(),
            }
        }
        "compare" if allow_config_pipes => {
            if depth == 1 {
                return vec![
                    opt("[Enter]", "Compare candidate with active configuration"),
                    opt("rollback", "Compare against a specific rollback"),
                ];
            }
            if depth == 2 && tokens.get(1).is_some_and(|s| matches_prefix(s, "rollback")) {
                return vec![opt("<0..49>", "Rollback version to compare against")];
            }
            if depth == 3 && tokens.get(1).is_some_and(|s| matches_prefix(s, "rollback")) {
                return vec![opt("[Enter]", "Execute this command")];
            }
            Vec::new()
        }
        "count" | "no-more" if depth == 1 => vec![opt("[Enter]", "Execute this command")],
        "match" | "except" | "find" => {
            if depth == 1 {
                vec![opt("<pattern>", "String or pattern to match")]
            } else if depth == 2 {
                vec![opt("[Enter]", "Execute this command")]
            } else {
                Vec::new()
            }
        }
        "refresh" => {
            if depth == 1 {
                vec![
                    opt("[Enter]", "Refresh display (default 1 second)"),
                    opt("<seconds>", "Refresh interval in seconds (1..3600)"),
                ]
            } else if depth == 2 {
                vec![opt("[Enter]", "Execute this command")]
            } else {
                Vec::new()
            }
        }
        "save" => {
            if depth == 1 {
                vec![opt("<filename>", "Filename to save output to")]
            } else if depth == 2 {
                vec![opt("[Enter]", "Execute this command")]
            } else {
                Vec::new()
            }
        }
        "last" => {
            if depth == 1 {
                vec![
                    opt("<lines>", "Number of trailing lines to display (default 10)"),
                    opt("[Enter]", "Display last 10 lines"),
                ]
            } else if depth == 2 {
                vec![opt("[Enter]", "Execute this command")]
            } else {
                Vec::new()
            }
        }
        "trim" => {
            if depth == 1 {
                vec![opt("<columns>", "Number of leading columns to trim")]
            } else if depth == 2 {
                vec![opt("[Enter]", "Execute this command")]
            } else {
                Vec::new()
            }
        }
        _ => Vec::new(),
    }
}

pub fn operational_candidates(
    dev: &Device,
    tokens: &[String],
    depth: usize,
) -> Vec<(String, String)> {
    let is_switch = dev.kind.supports_ethernet_switching();
    let is_legacy = dev.kind.is_switch() && dev.os_mode == SwitchOsMode::Legacy;

    let top_cmds = || {
        let mut cmds = vec![
            opt("clear", "Clear information in the system"),
            opt("configure", "Manipulate software configuration information"),
            opt("edit", "Manipulate software configuration information"),
            opt("exit", "Exit this session"),
            opt("file", "Perform file operations"),
            opt("help", "Provide help information"),
            opt("monitor", "Show real-time debugging information"),
            opt("ping", "Ping remote target"),
            opt("quit", "Exit the management session"),
            opt("request", "Make system-level requests"),
            opt("restart", "Restart software process"),
            opt("set", "Set CLI properties, date/time, craft interface message"),
            opt("show", "Show system information"),
            opt("ssh", "Start secure shell on another host"),
            opt("telnet", "Start telnet session on another host"),
            opt("test", "Perform diagnostic debugging"),
            opt("traceroute", "Trace route to remote host"),
        ];
        cmds.sort_by(|a, b| a.0.cmp(&b.0));
        cmds
    };

    if depth == 0 {
        return top_cmds();
    }

    let first = tokens[0].to_ascii_lowercase();
    let top_list = top_cmds();
    let resolved = match match_subcommand(&first, &top_list) {
        SubMatch::Exact(r) | SubMatch::Unique(r) => r,
        SubMatch::Ambiguous(m) => return if depth == 1 { m } else { Vec::new() },
        SubMatch::None => return Vec::new(),
    };
    match resolved {
        "show" => show_candidates(dev, tokens, depth, is_switch, is_legacy),
        "clear" => {
            let mut clear_subs = vec![
                opt("arp", "Clear address resolution information"),
                opt("interfaces", "Clear interface information"),
                opt("ipv6", "Clear IP version 6 information"),
                opt("lldp", "Clear Link Layer Discovery Protocol information"),
                opt("system", "Clear system information"),
            ];
            if is_switch {
                clear_subs.push(opt("dot1x", "Clear 802.1X session"));
                clear_subs.push(opt(
                    "ethernet-switching",
                    "Clear ethernet switching information",
                ));
            }
            if dev.kind.is_l3_capable() {
                clear_subs.extend([
                    opt("bgp", "Clear Border Gateway Protocol information"),
                    opt("dhcp", "Clear DHCP information"),
                    opt("firewall", "Clear firewall counters"),
                    opt("ospf", "Clear Open Shortest Path First information"),
                    opt("ospf3", "Clear Open Shortest Path First version 3 (IPv6) information"),
                ]);
            }
            if dev.kind == DeviceKind::Srx {
                clear_subs.push(opt("security", "Clear security information"));
            }
            clear_subs.sort_by(|a, b| a.0.cmp(&b.0));
            clear_subs.dedup_by(|a, b| a.0 == b.0);
            if depth == 1 {
                return clear_subs;
            }
            let sub = tokens.get(1).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
            let resolved_clear = match match_subcommand(&sub, &clear_subs) {
                SubMatch::Exact(r) | SubMatch::Unique(r) => r,
                SubMatch::Ambiguous(m) => return if depth == 2 { m } else { Vec::new() },
                SubMatch::None => return Vec::new(),
            };
            match resolved_clear {
                "arp" => {
                    let arp_opts = vec![
                        opt("[Enter]", "Execute this command"),
                        opt("all", "Clear All ARP entries"),
                        opt("hostname", "Name of host"),
                        opt("interface", "Name of the interface"),
                        opt("logical-system", "Name of logical system"),
                        opt("vpn", "Name of VPN routing table"),
                    ];
                    if depth == 2 {
                        return arp_opts;
                    }
                    if depth == 3 {
                        let s2 = tokens.get(2).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
                        match match_subcommand(&s2, &arp_opts) {
                            SubMatch::Exact("hostname") | SubMatch::Unique("hostname") => {
                                return vec![opt("<hostname>", "Hostname or IP address to clear")];
                            }
                            SubMatch::Exact("interface") | SubMatch::Unique("interface") => {
                                return all_logical_and_phys_ifs(dev);
                            }
                            SubMatch::Exact("logical-system")
                            | SubMatch::Unique("logical-system") => {
                                return vec![opt("<logical-system>", "Logical system name")];
                            }
                            SubMatch::Exact("vpn") | SubMatch::Unique("vpn") => {
                                let mut v: Vec<_> = dev
                                    .routing_instances
                                    .keys()
                                    .map(|ri| opt(ri, "VPN routing instance name"))
                                    .collect();
                                v.push(opt("<vpn-name>", "VPN routing table name"));
                                return v;
                            }
                            SubMatch::Exact("all") | SubMatch::Unique("all") => {
                                return vec![opt("[Enter]", "Execute this command")];
                            }
                            SubMatch::Ambiguous(m) => return m,
                            _ => {}
                        }
                    }
                }
                "ipv6" => {
                    let v6_opts = vec![
                        opt("neighbors", "Clear IPv6 neighbor cache information"),
                        opt(
                            "router-advertisement",
                            "Clear IPv6 router advertisement information",
                        ),
                    ];
                    if depth == 2 {
                        return v6_opts;
                    }
                    if depth == 3 {
                        let s2 = tokens.get(2).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
                        return match match_subcommand(&s2, &v6_opts) {
                            SubMatch::Exact(_) | SubMatch::Unique(_) => {
                                vec![opt("[Enter]", "Execute this command")]
                            }
                            SubMatch::Ambiguous(m) => m,
                            SubMatch::None => Vec::new(),
                        };
                    }
                }
                "firewall" if dev.kind.is_l3_capable() => {
                    if depth == 2 {
                        let mut v = vec![opt("all", "Clear all firewall counters")];
                        for k in dev.firewall_filters.keys() {
                            v.push(opt(k, "Filter name"));
                        }
                        for k in dev.firewall_filters_v6.keys() {
                            if !dev.firewall_filters.contains_key(k) {
                                v.push(opt(k, "IPv6 filter name"));
                            }
                        }
                        return v;
                    }
                }
                "bgp" if dev.kind.is_l3_capable() => {
                    let bgp_opts = vec![
                        opt("damping", "Clear damping information"),
                        opt("neighbor", "Clear BGP neighbor session"),
                        opt("table", "Refresh routes in a routing table"),
                    ];
                    if depth == 2 {
                        return bgp_opts;
                    }
                    let s2 = tokens.get(2).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
                    let r2 = match match_subcommand(&s2, &bgp_opts) {
                        SubMatch::Exact(r) | SubMatch::Unique(r) => r,
                        SubMatch::Ambiguous(m) => return if depth == 3 { m } else { Vec::new() },
                        SubMatch::None => return Vec::new(),
                    };
                    if depth == 3 && r2 == "neighbor" {
                        let mut v = vec![opt("all", "Clear all BGP neighbors")];
                        for p in &dev.bgp_peers {
                            let addr = p
                                .peer_ip_v6
                                .map(|ip| ip.to_string())
                                .unwrap_or_else(|| p.peer_ip.to_string());
                            v.push(opt(&addr, "BGP neighbor IP"));
                        }
                        return v;
                    }
                    if depth == 3 && (r2 == "damping" || r2 == "table") {
                        return vec![opt("[Enter]", "Execute this command")];
                    }
                    if depth == 4 && r2 == "neighbor" {
                        return vec![opt("[Enter]", "Execute this command")];
                    }
                }
                "ospf" if dev.kind.is_l3_capable() => {
                    let ospf_opts = vec![
                        opt("database", "Clear OSPF database entries"),
                        opt(
                            "database-protection",
                            "Clear OSPF database protection related state",
                        ),
                        opt("io-statistics", "Clear OSPF I/O statistics"),
                        opt("neighbor", "Clear OSPF neighbor session"),
                        opt("overload", "Clear overload bit and rebuild LSAs"),
                        opt("statistics", "Clear OSPF statistics"),
                    ];
                    if depth == 2 {
                        return ospf_opts;
                    }
                    let s2 = tokens.get(2).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
                    let r2 = match match_subcommand(&s2, &ospf_opts) {
                        SubMatch::Exact(r) | SubMatch::Unique(r) => r,
                        SubMatch::Ambiguous(m) => return if depth == 3 { m } else { Vec::new() },
                        SubMatch::None => return Vec::new(),
                    };
                    if depth == 3 && r2 == "neighbor" {
                        return vec![
                            opt("[Enter]", "Execute this command"),
                            opt("<neighbor>", "Name of neighbor"),
                            opt("all", "Clear all Neighbor"),
                            opt("area", "OSPF area ID"),
                            opt("instance", "Name of OSPF instance"),
                            opt("interface", "Name of logical interface"),
                        ];
                    }
                    if depth == 3 {
                        return vec![opt("[Enter]", "Execute this command")];
                    }
                    if depth == 4 && r2 == "neighbor" {
                        let s3 = tokens.get(3).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
                        let nbr_opts = vec![
                            opt("all", "Clear all Neighbor"),
                            opt("area", "OSPF area ID"),
                            opt("instance", "Name of OSPF instance"),
                            opt("interface", "Name of logical interface"),
                        ];
                        return match match_subcommand(&s3, &nbr_opts) {
                            SubMatch::Exact("area") | SubMatch::Unique("area") => {
                                vec![opt("<area-id>", "OSPF area ID (e.g. 0.0.0.0)")]
                            }
                            SubMatch::Exact("instance") | SubMatch::Unique("instance") => {
                                let mut v: Vec<_> = dev
                                    .routing_instances
                                    .keys()
                                    .map(|ri| opt(ri, "OSPF routing instance"))
                                    .collect();
                                v.push(opt("<instance-name>", "OSPF instance name"));
                                v
                            }
                            SubMatch::Exact("interface") | SubMatch::Unique("interface") => {
                                all_logical_and_phys_ifs(dev)
                            }
                            SubMatch::Ambiguous(m) => m,
                            _ => vec![opt("[Enter]", "Execute this command")],
                        };
                    }
                }
                "ospf3" if dev.kind.is_l3_capable() => {
                    let ospf3_opts = vec![
                        opt("database", "Clear OSPFv3 database entries"),
                        opt("io-statistics", "Clear OSPFv3 I/O statistics"),
                        opt("neighbor", "Clear OSPFv3 neighbor session"),
                        opt("overload", "Clear overload bit and rebuild LSAs"),
                        opt("statistics", "Clear OSPFv3 statistics"),
                    ];
                    if depth == 2 {
                        return ospf3_opts;
                    }
                    let s2 = tokens.get(2).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
                    let r2 = match match_subcommand(&s2, &ospf3_opts) {
                        SubMatch::Exact(r) | SubMatch::Unique(r) => r,
                        SubMatch::Ambiguous(m) => return if depth == 3 { m } else { Vec::new() },
                        SubMatch::None => return Vec::new(),
                    };
                    if depth == 3 && r2 == "neighbor" {
                        return vec![
                            opt("[Enter]", "Execute this command"),
                            opt("<neighbor>", "Router ID or interface of OSPFv3 neighbor"),
                            opt("all", "Clear all OSPFv3 neighbors"),
                            opt("area", "OSPFv3 area ID"),
                            opt("instance", "Name of OSPFv3 instance"),
                            opt("interface", "Name of logical interface"),
                        ];
                    }
                    if depth == 3 {
                        return vec![opt("[Enter]", "Execute this command")];
                    }
                    if depth == 4 && r2 == "neighbor" {
                        let s3 = tokens.get(3).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
                        let nbr_opts = vec![
                            opt("all", "Clear all OSPFv3 neighbors"),
                            opt("area", "OSPFv3 area ID"),
                            opt("instance", "Name of OSPFv3 instance"),
                            opt("interface", "Name of logical interface"),
                        ];
                        return match match_subcommand(&s3, &nbr_opts) {
                            SubMatch::Exact("area") | SubMatch::Unique("area") => {
                                vec![opt("<area-id>", "OSPFv3 area ID (e.g. 0.0.0.0)")]
                            }
                            SubMatch::Exact("instance") | SubMatch::Unique("instance") => {
                                let mut v: Vec<_> = dev
                                    .routing_instances
                                    .keys()
                                    .map(|ri| opt(ri, "OSPFv3 routing instance"))
                                    .collect();
                                v.push(opt("<instance-name>", "OSPFv3 instance name"));
                                v
                            }
                            SubMatch::Exact("interface") | SubMatch::Unique("interface") => {
                                all_logical_and_phys_ifs(dev)
                            }
                            SubMatch::Ambiguous(m) => m,
                            _ => vec![opt("[Enter]", "Execute this command")],
                        };
                    }
                }
                "dot1x" if is_switch => {
                    if depth == 2 {
                        return vec![opt("interface", "Clear 802.1X interface sessions")];
                    }
                    if depth == 3 && tokens.get(2).is_some_and(|s| matches_prefix(s, "interface")) {
                        let mut v = all_and_phys_ifs(dev);
                        v.insert(0, opt("[Enter]", "Clear all 802.1X interface sessions"));
                        return v;
                    }
                }
                "dhcp" if dev.kind.is_l3_capable() => {
                    if depth == 2 {
                        return vec![opt("server", "Clear DHCP server information")];
                    }
                    if depth == 3 && tokens.get(2).is_some_and(|s| matches_prefix(s, "server")) {
                        return vec![opt("binding", "Clear DHCP server bindings")];
                    }
                    if depth == 4
                        && tokens.get(2).is_some_and(|s| matches_prefix(s, "server"))
                        && tokens.get(3).is_some_and(|s| matches_prefix(s, "binding"))
                    {
                        return vec![opt("[Enter]", "Execute this command")];
                    }
                }
                "security" if dev.kind == DeviceKind::Srx => {
                    let sec_opts = vec![
                        opt("alarms", "Clear (acknowledge) security alarms"),
                        opt("flow", "Clear flow information"),
                        opt("ike", "Clear IKE information"),
                        opt("ipsec", "Clear IPSec Security information"),
                        opt("log", "Clear auditable security logs"),
                        opt("nat", "Clear Network Address Translation information"),
                        opt("policies", "Clear security policies information"),
                        opt("screen", "Clear screen services information"),
                    ];
                    if depth == 2 {
                        return sec_opts;
                    }
                    let s2 = tokens.get(2).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
                    let r2 = match match_subcommand(&s2, &sec_opts) {
                        SubMatch::Exact(r) | SubMatch::Unique(r) => r,
                        SubMatch::Ambiguous(m) => return if depth == 3 { m } else { Vec::new() },
                        SubMatch::None => return Vec::new(),
                    };
                    match r2 {
                        "alarms" | "log" if depth == 3 => {
                            return vec![opt("[Enter]", "Execute this command")];
                        }
                        "policies" if depth == 3 => {
                            return vec![
                                opt("[Enter]", "Clear security policies hit counts and statistics"),
                                opt("hit-count", "Clear hit count of security policies"),
                                opt("statistics", "Clear security policies statistics"),
                            ];
                        }
                        "flow" if depth == 3 => {
                            return vec![
                                opt("[Enter]", "Clear flow session table and statistics"),
                                opt("ip-action", "Clear IP action information"),
                                opt("session", "Clear session table"),
                                opt("statistics", "Clear flow statistics"),
                            ];
                        }
                        "nat" if depth == 3 => {
                            // Note: live SRX300 parity tests require omitting all/destination/static from ?
                            return vec![
                                opt("[Enter]", "Clear all NAT state"),
                                opt("incoming-table", "Clear incoming table information"),
                                opt("source", "Clear source NAT information"),
                                opt("statistics", "Clear NAT statistics"),
                            ];
                        }
                        "ike" => {
                            let ike_opts = vec![
                                opt("respond-bad-spi-count", "Clear IKE bad SPI count"),
                                opt("security-associations", "Clear IKE security associations"),
                            ];
                            if depth == 3 {
                                return ike_opts;
                            }
                            if depth == 4 {
                                let s3 = tokens.get(3).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
                                return match match_subcommand(&s3, &ike_opts) {
                                    SubMatch::Exact("security-associations")
                                    | SubMatch::Unique("security-associations") => vec![
                                        opt("[Enter]", "Clear all IKE security associations"),
                                        opt("<peer-ip>", "Optional remote peer IP address"),
                                    ],
                                    SubMatch::Exact(_) | SubMatch::Unique(_) => {
                                        vec![opt("[Enter]", "Execute this command")]
                                    }
                                    SubMatch::Ambiguous(m) => m,
                                    SubMatch::None => Vec::new(),
                                };
                            }
                        }
                        "ipsec" if depth == 3 => {
                            return vec![
                                opt(
                                    "security-associations",
                                    "Clear IPSec dynamic security associations",
                                ),
                                opt("statistics", "Clear IPSec statistics"),
                                opt(
                                    "tunnel-events-statistics",
                                    "Clear IPSec tunnel event statistics",
                                ),
                            ];
                        }
                        "screen" => {
                            if depth == 3 {
                                return vec![
                                    opt("[Enter]", "Clear screen attack statistics"),
                                    opt(
                                        "statistics",
                                        "Clear screen attack statistics information",
                                    ),
                                ];
                            }
                            if depth == 4
                                && tokens.get(3).is_some_and(|s| matches_prefix(s, "statistics"))
                            {
                                return vec![opt("[Enter]", "Execute this command")];
                            }
                        }
                        _ => {}
                    }
                }
                "ethernet-switching" if is_switch => {
                    let mut es_opts = vec![
                        opt("[Enter]", "Clear ethernet switching table"),
                        opt("table", "Clear all learned MAC addresses"),
                    ];
                    if is_legacy {
                        es_opts.push(opt("mac-learning-log", "Clear all MAC address learning log"));
                        es_opts.push(opt("statistics", "Clear media access control statistics"));
                    }
                    if depth == 2 {
                        return es_opts;
                    }
                    let s2 = tokens.get(2).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
                    let r2 = match match_subcommand(&s2, &es_opts) {
                        SubMatch::Exact(r) | SubMatch::Unique(r) => r,
                        SubMatch::Ambiguous(m) => return if depth == 3 { m } else { Vec::new() },
                        SubMatch::None => return Vec::new(),
                    };
                    if r2 == "table" {
                        let tbl_opts = vec![
                            opt("interface", "Clear MAC entries for specified interface"),
                            opt("vlan", "Clear MAC entries for specified VLAN"),
                            opt("[Enter]", "Clear entire MAC table"),
                        ];
                        if depth == 3 {
                            return tbl_opts;
                        }
                        if depth == 4 {
                            let s3 = tokens.get(3).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
                            return match match_subcommand(&s3, &tbl_opts) {
                                SubMatch::Exact("vlan") | SubMatch::Unique("vlan") => dev
                                    .vlans
                                    .values()
                                    .map(|vl| opt(&vl.name, &format!("VLAN {}", vl.vlan_id)))
                                    .collect(),
                                SubMatch::Exact("interface") | SubMatch::Unique("interface") => {
                                    logical_ifs_with_unit0(dev)
                                }
                                SubMatch::Ambiguous(m) => m,
                                _ => Vec::new(),
                            };
                        }
                    }
                }
                "interfaces" => {
                    let if_opts = vec![
                        opt("interface-set", "Clear interface-set statistics"),
                        opt("interval", "Clear interface interval statistics"),
                        opt("mac-database", "Clear MAC database on interface"),
                        opt("statistics", "Clear interface statistics"),
                        opt("transport", "Clear transport layer statistics"),
                    ];
                    if depth == 2 {
                        return if_opts;
                    }
                    if depth == 3 {
                        let s2 = tokens.get(2).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
                        return match match_subcommand(&s2, &if_opts) {
                            SubMatch::Exact("statistics") | SubMatch::Unique("statistics") => {
                                let mut v = vec![
                                    opt("[Enter]", "Clear statistics for all interfaces"),
                                    opt("all", "Clear statistics for all interfaces"),
                                ];
                                for ifn in dev.interfaces.keys() {
                                    v.push(opt(ifn, "Interface name"));
                                }
                                v
                            }
                            SubMatch::Ambiguous(m) => m,
                            SubMatch::Exact(_) | SubMatch::Unique(_) => {
                                vec![opt("[Enter]", "Execute this command")]
                            }
                            SubMatch::None => Vec::new(),
                        };
                    }
                }
                "lldp" => {
                    if depth == 2 {
                        return vec![
                            opt("[Enter]", "Clear LLDP neighbors and statistics"),
                            opt("neighbors", "Clear LLDP neighbor information"),
                            opt("statistics", "Clear LLDP statistics"),
                        ];
                    }
                    if depth == 3 {
                        let s2 = tokens.get(2).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
                        let lldp_opts = vec![
                            opt("neighbors", "Clear LLDP neighbor information"),
                            opt("statistics", "Clear LLDP statistics"),
                        ];
                        return match match_subcommand(&s2, &lldp_opts) {
                            SubMatch::Exact(_) | SubMatch::Unique(_) => {
                                vec![opt("[Enter]", "Execute this command")]
                            }
                            SubMatch::Ambiguous(m) => m,
                            SubMatch::None => Vec::new(),
                        };
                    }
                }
                "system" => {
                    let sys_opts = vec![opt("commit", "Clear pending commit requests")];
                    if depth == 2 {
                        return sys_opts;
                    }
                    if depth == 3 {
                        let s2 = tokens.get(2).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
                        return match match_subcommand(&s2, &sys_opts) {
                            SubMatch::Exact(_) | SubMatch::Unique(_) => {
                                vec![opt("[Enter]", "Execute this command")]
                            }
                            SubMatch::Ambiguous(m) => m,
                            SubMatch::None => Vec::new(),
                        };
                    }
                }
                _ => {}
            }
            Vec::new()
        }
        "file" => {
            let file_opts = vec![
                opt("delete", "Delete files from the system"),
                opt("list", "List file information"),
                opt("show", "Show file contents"),
            ];
            if depth == 1 {
                return file_opts;
            }
            let sub = tokens.get(1).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
            match match_subcommand(&sub, &file_opts) {
                SubMatch::Exact("show")
                | SubMatch::Unique("show")
                | SubMatch::Exact("delete")
                | SubMatch::Unique("delete")
                    if depth == 2 =>
                {
                    let mut v = Vec::new();
                    if let Some(j) = &dev.junos {
                        for f in j.saved_files.keys().filter(|k| !k.starts_with('\x00')) {
                            v.push(opt(f, "Saved configuration file"));
                        }
                    }
                    v.push(opt("<filename>", "Filename"));
                    v
                }
                SubMatch::Exact("list") | SubMatch::Unique("list") if depth == 2 => {
                    vec![opt("[Enter]", "Execute this command")]
                }
                SubMatch::Ambiguous(m) if depth == 2 => m,
                _ => Vec::new(),
            }
        }
        "test" => {
            let test_opts = vec![
                opt("configuration", "Check correctness of configuration file"),
                opt("policy", "Import and export policy evaluation"),
            ];
            if depth == 1 {
                return test_opts;
            }
            let sub = tokens.get(1).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
            match match_subcommand(&sub, &test_opts) {
                SubMatch::Exact("configuration") | SubMatch::Unique("configuration")
                    if depth == 2 =>
                {
                    vec![opt("[Enter]", "Execute this command")]
                }
                SubMatch::Exact("policy") | SubMatch::Unique("policy") => {
                    if depth == 2 {
                        let mut v: Vec<_> = dev
                            .policy_options
                            .statements
                            .keys()
                            .map(|p| opt(p, "Policy name"))
                            .collect();
                        v.push(opt("<policy-name>", "Routing policy name"));
                        v
                    } else if depth == 3 {
                        vec![opt("<prefix>", "IPv4 prefix/len to test against policy")]
                    } else {
                        Vec::new()
                    }
                }
                SubMatch::Ambiguous(m) if depth == 2 => m,
                _ => Vec::new(),
            }
        }
        "request" => {
            let mut req_subs = vec![opt("system", "Perform system-level operations")];
            if dev.kind == DeviceKind::Srx {
                req_subs.insert(0, opt("security", "Request security operation"));
            }
            if depth == 1 {
                return req_subs;
            }
            let sub1 = tokens.get(1).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
            let r1 = match match_subcommand(&sub1, &req_subs) {
                SubMatch::Exact(r) | SubMatch::Unique(r) => r,
                SubMatch::Ambiguous(m) => return if depth == 2 { m } else { Vec::new() },
                SubMatch::None => return Vec::new(),
            };
            if r1 == "security" && dev.kind == DeviceKind::Srx {
                let sec_opts = vec![
                    opt("idp", "Perform IDP policy operations"),
                    opt("ike", "IKE operations"),
                    opt(
                        "internal-security-association",
                        "Re-establish internal security associations",
                    ),
                    opt("pki", "Manage public-key infrastructure certificates"),
                    opt("ssh", "Perform SSH operation"),
                    opt(
                        "user-identification",
                        "Local user authentication table operations",
                    ),
                    opt("utm", "Perform UTM operations"),
                ];
                if depth == 2 {
                    return sec_opts;
                }
                if depth == 3 {
                    let sub2 = tokens.get(2).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
                    return match match_subcommand(&sub2, &sec_opts) {
                        SubMatch::Exact("ike") | SubMatch::Unique("ike") => vec![
                            opt("debug-disable", "Disable ike debug"),
                            opt("debug-enable", "Enable ike debug"),
                            opt("re-initiate", "Re-initiate IKE security associations"),
                        ],
                        SubMatch::Exact("pki") | SubMatch::Unique("pki") => vec![
                            opt(
                                "ca-certificate",
                                "Perform operations on certificate-authority certificates",
                            ),
                            opt("crl", "Perform operations on certificate revocation list"),
                            opt(
                                "generate-certificate-request",
                                "Generate the certificate request in PKCS-10 format",
                            ),
                            opt(
                                "generate-key-pair",
                                "Generate RSA, DSA or ECDSA private and public key pair",
                            ),
                            opt("key-pair", "Manage PKI key pair"),
                            opt("local-certificate", "Manage local certificates"),
                            opt(
                                "verify-integrity-status",
                                "Check the integrity of PKI files (in CC mode)",
                            ),
                        ],
                        SubMatch::Ambiguous(m) => m,
                        _ => Vec::new(),
                    };
                }
                return Vec::new();
            }
            if r1 == "system" {
                let sys_opts = vec![
                    opt("configuration", "Request operation on system configuration"),
                    opt("halt", "Halt the system"),
                    opt("reboot", "Reboot the system"),
                    opt("snapshot", "Archive data and executable areas"),
                    opt("zeroize", "Remove configuration information and reset all key values"),
                ];
                if depth == 2 {
                    return sys_opts;
                }
                let sub2 = tokens.get(2).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
                let r2 = match match_subcommand(&sub2, &sys_opts) {
                    SubMatch::Exact(r) | SubMatch::Unique(r) => r,
                    SubMatch::Ambiguous(m) => return if depth == 3 { m } else { Vec::new() },
                    SubMatch::None => return Vec::new(),
                };
                if r2 == "configuration" {
                    if depth == 3 {
                        return vec![opt(
                            "rescue",
                            "Request operation on system rescue configuration",
                        )];
                    }
                    if depth == 4
                        && tokens.get(3).is_some_and(|s| matches_prefix(s, "rescue"))
                    {
                        return vec![
                            opt("delete", "Delete rescue configuration"),
                            opt("save", "Save active configuration as rescue"),
                        ];
                    }
                } else if depth == 3 {
                    return vec![opt("[Enter]", "Execute this command")];
                }
            }
            Vec::new()
        }
        "monitor" => {
            let mon_opts = vec![
                opt("interface", "Show interface traffic and statistics"),
                opt("list", "Show active monitored log files"),
                opt("start", "Start monitoring system log file"),
                opt("stop", "Stop monitoring system log file"),
                opt("traffic", "Show packet headers on interface"),
            ];
            if depth == 1 {
                return mon_opts;
            }
            let sub = tokens.get(1).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
            let r1 = match match_subcommand(&sub, &mon_opts) {
                SubMatch::Exact(r) | SubMatch::Unique(r) => r,
                SubMatch::Ambiguous(m) => return if depth == 2 { m } else { Vec::new() },
                SubMatch::None => return Vec::new(),
            };
            match r1 {
                "interface" => {
                    if depth == 2 {
                        let mut v = vec![
                            opt("[Enter]", "Monitor all interfaces"),
                            opt("traffic", "Show summary traffic for all interfaces"),
                        ];
                        for ifn in dev.interfaces.keys() {
                            v.push(opt(ifn, "Interface name"));
                        }
                        v
                    } else if depth == 3 {
                        vec![opt("[Enter]", "Execute this command")]
                    } else {
                        Vec::new()
                    }
                }
                "traffic" => {
                    if depth == 2 {
                        vec![
                            opt("[Enter]", "Monitor packets on all interfaces"),
                            opt("interface", "Interface to capture packets on"),
                        ]
                    } else if depth == 3
                        && tokens.get(2).is_some_and(|s| matches_prefix(s, "interface"))
                    {
                        let mut v = all_logical_and_phys_ifs(dev);
                        v.insert(0, opt("all", "All interfaces"));
                        v
                    } else if depth == 4 {
                        vec![opt("[Enter]", "Execute this command")]
                    } else {
                        Vec::new()
                    }
                }
                "start" => {
                    if depth == 2 {
                        vec![
                            opt("interactive-commands", "Interactive CLI command history log"),
                            opt("messages", "System log file"),
                            opt("<filename>", "Log file name"),
                        ]
                    } else if depth == 3 {
                        vec![opt("[Enter]", "Execute this command")]
                    } else {
                        Vec::new()
                    }
                }
                "stop" => {
                    if depth == 2 {
                        vec![
                            opt("[Enter]", "Stop monitoring all log files"),
                            opt("<filename>", "Log file name to stop monitoring"),
                        ]
                    } else if depth == 3 {
                        vec![opt("[Enter]", "Execute this command")]
                    } else {
                        Vec::new()
                    }
                }
                "list" if depth == 2 => vec![opt("[Enter]", "Execute this command")],
                _ => Vec::new(),
            }
        }
        "restart" => {
            let daemons = vec![
                opt("all", "Restart all simulation daemons"),
                opt("chassis-control", "Chassis control process (chassisd)"),
                opt("dhcp-service", "DHCP service process (jdhcpd)"),
                opt("ethernet-switching", "Ethernet switching process (l2ald)"),
                opt("interface-control", "Interface control process (dcd)"),
                opt("ipsec-key-management", "IPsec key management process (kmd)"),
                opt("lldpd", "LLDP daemon"),
                opt("management", "Management daemon (mgd)"),
                opt("routing", "Routing protocol process (rpd)"),
            ];
            if depth == 1 {
                return daemons;
            }
            if depth == 2 {
                let sub = tokens.get(1).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
                return match match_subcommand(&sub, &daemons) {
                    SubMatch::Exact(_) | SubMatch::Unique(_) => {
                        vec![opt("[Enter]", "Execute this command")]
                    }
                    SubMatch::Ambiguous(m) => m,
                    SubMatch::None => Vec::new(),
                };
            }
            Vec::new()
        }
        "set" => {
            if depth == 1 {
                return vec![opt("cli", "Set CLI properties")];
            }
            let cli_props = vec![
                opt("complete-on-space", "Set whether typing space completes current word"),
                opt("idle-timeout", "Set maximum idle time before login session ends"),
                opt("prompt", "Set CLI command prompt string"),
                opt("screen-length", "Set number of lines on screen"),
                opt("screen-width", "Set number of characters on a line"),
                opt("timestamp", "Timestamp CLI output"),
            ];
            if depth == 2 && tokens.get(1).is_some_and(|s| matches_prefix(s, "cli")) {
                return cli_props;
            }
            if depth == 3 && tokens.get(1).is_some_and(|s| matches_prefix(s, "cli")) {
                let prop = tokens.get(2).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
                return match match_subcommand(&prop, &cli_props) {
                    SubMatch::Exact("complete-on-space")
                    | SubMatch::Unique("complete-on-space")
                    | SubMatch::Exact("timestamp")
                    | SubMatch::Unique("timestamp") => {
                        vec![opt("on", "Enable"), opt("off", "Disable")]
                    }
                    SubMatch::Exact("screen-length")
                    | SubMatch::Unique("screen-length")
                    | SubMatch::Exact("screen-width")
                    | SubMatch::Unique("screen-width")
                    | SubMatch::Exact("idle-timeout")
                    | SubMatch::Unique("idle-timeout") => {
                        vec![opt("<number>", "Numeric value")]
                    }
                    SubMatch::Exact("prompt") | SubMatch::Unique("prompt") => {
                        vec![opt("<string>", "Custom CLI prompt")]
                    }
                    SubMatch::Ambiguous(m) => m,
                    _ => Vec::new(),
                };
            }
            Vec::new()
        }
        "ping" => {
            if depth == 1 {
                return vec![opt("<host>", "Hostname or IPv4/IPv6 address of remote host")];
            }
            let used = &tokens[2..depth.min(tokens.len())];
            let mut val_flags = vec!["count", "interface", "size", "source", "tos", "ttl", "wait"];
            if dev.kind.is_l3_capable() {
                val_flags.push("routing-instance");
            }
            let scan = scan_flags(
                used,
                &val_flags,
                &["bypass-routing", "do-not-fragment", "rapid"],
            );
            if scan.had_earlier_ambiguous {
                return Vec::new();
            }
            if let Some(amb) = &scan.ambiguous_last {
                let mut all_opts = vec![
                    opt("bypass-routing", "Bypass routing table, use specified interface"),
                    opt("count", "Number of ping requests to send (1..20 packets)"),
                    opt("do-not-fragment", "Don't fragment echo request packets"),
                    opt("interface", "Source interface (multicast, all-ones, unnumbered)"),
                    opt("rapid", "Send requests rapidly (default count of 5)"),
                    opt("size", "Size of request packets (0..65468 bytes)"),
                    opt("source", "Source IPv4/IPv6 address of echo request"),
                    opt("tos", "IP type-of-service / IPv6 traffic-class value (0..255)"),
                    opt("ttl", "IP time-to-live / hop-limit value (hops)"),
                    opt("wait", "Delay after sending last packet (seconds)"),
                ];
                if dev.kind.is_l3_capable() {
                    all_opts.push(opt("routing-instance", "Routing instance for ping"));
                }
                return filter_ambiguous_flag_opts(all_opts, amb);
            }
            if let Some(flag) = scan.expecting_value_for {
                return match flag {
                    "count" => vec![opt("<1..20>", "Number of ping requests to send")],
                    "interface" => all_logical_and_phys_ifs(dev),
                    "size" => vec![opt("<0..65468>", "Size of request packet data bytes")],
                    "tos" => vec![opt("<0..255>", "IP type-of-service / IPv6 traffic-class value")],
                    "ttl" => vec![opt("<1..255>", "IP time-to-live / hop-limit value (hops)")],
                    "wait" => vec![opt("<1..60>", "Wait time in seconds")],
                    "source" => vec![opt("<ip-address>", "Local source IPv4/IPv6 address")],
                    "routing-instance" => {
                        let mut v: Vec<_> = dev
                            .routing_instances
                            .keys()
                            .map(|n| opt(n, "Routing instance name"))
                            .collect();
                        if v.is_empty() {
                            v.push(opt("<instance-name>", "Routing instance name"));
                        }
                        v
                    }
                    _ => Vec::new(),
                };
            }
            let has_flag = |name: &str| scan.seen.contains(&name);
            let mut opts = vec![opt("[Enter]", "Execute ping")];
            if !has_flag("bypass-routing") {
                opts.push(opt("bypass-routing", "Bypass routing table, use specified interface"));
            }
            if !has_flag("count") {
                opts.push(opt("count", "Number of ping requests to send (1..20 packets)"));
            }
            if !has_flag("do-not-fragment") {
                opts.push(opt("do-not-fragment", "Don't fragment echo request packets"));
            }
            if !has_flag("interface") {
                opts.push(opt("interface", "Source interface for echo request"));
            }
            if !has_flag("rapid") {
                opts.push(opt("rapid", "Send requests rapidly (default count of 5)"));
            }
            if !has_flag("size") {
                opts.push(opt("size", "Size of request packets (0..65468 bytes)"));
            }
            if !has_flag("source") {
                opts.push(opt("source", "Source IPv4/IPv6 address of echo request"));
            }
            if !has_flag("tos") {
                opts.push(opt("tos", "IP type-of-service / IPv6 traffic-class value (0..255)"));
            }
            if !has_flag("ttl") {
                opts.push(opt("ttl", "IP time-to-live / hop-limit value (hops)"));
            }
            if !has_flag("wait") {
                opts.push(opt("wait", "Delay after sending last packet (seconds)"));
            }
            if dev.kind.is_l3_capable() && !has_flag("routing-instance") {
                opts.push(opt("routing-instance", "Routing instance for ping"));
            }
            opts
        }
        "traceroute" => {
            if depth == 1 {
                return vec![opt("<host>", "Hostname or IPv4/IPv6 address of remote host")];
            }
            let used = &tokens[2..depth.min(tokens.len())];
            let mut val_flags = vec!["interface", "source", "tos", "ttl", "wait"];
            if dev.kind.is_l3_capable() {
                val_flags.push("routing-instance");
            }
            let scan = scan_flags(
                used,
                &val_flags,
                &["as-number-lookup", "bypass-routing", "no-resolve"],
            );
            if scan.had_earlier_ambiguous {
                return Vec::new();
            }
            if let Some(amb) = &scan.ambiguous_last {
                let mut all_opts = vec![
                    opt("as-number-lookup", "Look up AS number for each hop"),
                    opt("bypass-routing", "Bypass routing table, use specified interface"),
                    opt("interface", "Source interface for outgoing traceroute packets"),
                    opt("no-resolve", "Don't attempt to print addresses symbolically"),
                    opt("source", "Source IPv4/IPv6 address to use in outgoing traceroute packets"),
                    opt("tos", "IP type-of-service / IPv6 traffic-class value (0..255)"),
                    opt("ttl", "IP maximum time-to-live / hop-limit value"),
                    opt("wait", "Number of seconds to wait for response"),
                ];
                if dev.kind.is_l3_capable() {
                    all_opts.push(opt(
                        "routing-instance",
                        "Name of routing instance for traceroute attempt",
                    ));
                }
                return filter_ambiguous_flag_opts(all_opts, amb);
            }
            if let Some(flag) = scan.expecting_value_for {
                return match flag {
                    "interface" => all_logical_and_phys_ifs(dev),
                    "tos" => vec![opt("<0..255>", "IP type-of-service / IPv6 traffic-class value")],
                    "ttl" => vec![opt("<1..30>", "Maximum hop count")],
                    "wait" => vec![opt("<1..60>", "Wait time in seconds")],
                    "source" => vec![opt("<ip-address>", "Source IPv4/IPv6 address")],
                    "routing-instance" => {
                        let mut v: Vec<_> = dev
                            .routing_instances
                            .keys()
                            .map(|n| opt(n, "Routing instance name"))
                            .collect();
                        if v.is_empty() {
                            v.push(opt("<instance-name>", "Routing instance name"));
                        }
                        v
                    }
                    _ => Vec::new(),
                };
            }
            let has_flag = |name: &str| scan.seen.contains(&name);
            let mut opts = vec![opt("[Enter]", "Execute traceroute")];
            if !has_flag("as-number-lookup") {
                opts.push(opt("as-number-lookup", "Look up AS number for each hop"));
            }
            if !has_flag("bypass-routing") {
                opts.push(opt("bypass-routing", "Bypass routing table, use specified interface"));
            }
            if !has_flag("interface") {
                opts.push(opt("interface", "Source interface for outgoing traceroute packets"));
            }
            if !has_flag("no-resolve") {
                opts.push(opt("no-resolve", "Don't attempt to print addresses symbolically"));
            }
            if !has_flag("source") {
                opts.push(opt("source", "Source IPv4/IPv6 address to use in outgoing traceroute packets"));
            }
            if !has_flag("tos") {
                opts.push(opt("tos", "IP type-of-service / IPv6 traffic-class value (0..255)"));
            }
            if !has_flag("ttl") {
                opts.push(opt("ttl", "IP maximum time-to-live / hop-limit value"));
            }
            if !has_flag("wait") {
                opts.push(opt("wait", "Number of seconds to wait for response"));
            }
            if dev.kind.is_l3_capable() && !has_flag("routing-instance") {
                opts.push(opt("routing-instance", "Name of routing instance for traceroute attempt"));
            }
            opts
        }
        "ssh" => {
            if depth == 1 {
                return vec![opt("<host|user@host>", "Remote host IPv4/IPv6 address or user@host")];
            }
            if let Some(prev) = tokens.get(depth.saturating_sub(1)) {
                let plow = prev.to_ascii_lowercase();
                if plow.len() >= 2 && matches_prefix(&plow, "source") {
                    return vec![opt("<ip-address>", "Source IPv4/IPv6 address for SSH connection")];
                }
                if plow.len() >= 2 && matches_prefix(&plow, "routing-instance") && dev.kind.is_l3_capable() {
                    let mut v: Vec<_> = dev
                        .routing_instances
                        .keys()
                        .map(|ri| opt(ri, "Routing-instance name"))
                        .collect();
                    v.push(opt("<instance-name>", "Routing instance for SSH connection"));
                    return v;
                }
                if plow == "-l" {
                    return vec![opt("<username>", "Remote login username")];
                }
            }
            let mut opts = vec![
                opt("[Enter]", "Connect via SSH"),
                opt("source", "Source IPv4/IPv6 address for SSH connection"),
                opt("\"<command>\"", "Optional remote operational command to execute"),
            ];
            if dev.kind.is_l3_capable() {
                opts.push(opt("routing-instance", "Routing instance for SSH connection"));
            }
            opts
        }
        "telnet" => {
            if depth == 1 {
                return vec![opt("<host>", "Remote host IPv4/IPv6 address")];
            }
            if let Some(prev) = tokens.get(depth.saturating_sub(1)) {
                let plow = prev.to_ascii_lowercase();
                if matches_prefix(&plow, "port") {
                    return vec![opt("<1..65535>", "TCP port number")];
                }
                if plow.len() >= 2 && matches_prefix(&plow, "source") {
                    return vec![opt("<ip-address>", "Source IPv4/IPv6 address for Telnet connection")];
                }
                if plow.len() >= 2 && matches_prefix(&plow, "routing-instance") && dev.kind.is_l3_capable() {
                    let mut v: Vec<_> = dev
                        .routing_instances
                        .keys()
                        .map(|ri| opt(ri, "Routing-instance name"))
                        .collect();
                    v.push(opt("<instance-name>", "Routing instance for Telnet connection"));
                    return v;
                }
            }
            let mut opts = vec![
                opt("[Enter]", "Connect via Telnet (port 23)"),
                opt("port", "Remote TCP port number"),
                opt("source", "Source IPv4/IPv6 address for Telnet connection"),
            ];
            if dev.kind.is_l3_capable() {
                opts.push(opt("routing-instance", "Routing instance for Telnet connection"));
            }
            opts
        }
        "configure" | "edit" => {
            if depth == 1 {
                return vec![
                    opt("[Enter]", "Execute this command"),
                    opt("batch", "Work in batch mode (commit happens in batch)"),
                    opt("dynamic", "Work in dynamic database"),
                    opt(
                        "exclusive",
                        "Obtain exclusive lock (other users cannot make changes)",
                    ),
                    opt(
                        "private",
                        "Work in private database (other's changes do not show)",
                    ),
                ];
            }
            let sub = tokens.get(1).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
            if depth == 2
                && (matches_prefix(&sub, "exclusive")
                    || matches_prefix(&sub, "private")
                    || matches_prefix(&sub, "batch")
                    || matches_prefix(&sub, "dynamic"))
            {
                return vec![opt("[Enter]", "Execute this command")];
            }
            Vec::new()
        }
        "help" => {
            if depth == 1 {
                return vec![
                    opt("[Enter]", "Execute this command"),
                    opt("apropos", "Find help information about a topic"),
                    opt("reference", "Reference material"),
                    opt("syslog", "System log error messages"),
                    opt("tip", "Tip for the day"),
                    opt("topic", "Help for high level topics"),
                ];
            }
            Vec::new()
        }
        "quit" | "exit" => {
            if depth == 1 {
                return vec![opt("[Enter]", "Execute this command")];
            }
            Vec::new()
        }
        _ => Vec::new(),
    }
}

fn show_candidates(
    dev: &Device,
    tokens: &[String],
    depth: usize,
    is_switch: bool,
    is_legacy: bool,
) -> Vec<(String, String)> {
    let is_l3 = dev.kind.is_l3_capable();

    let show_top = || {
        let mut v = vec![
            opt("arp", "Show system Address Resolution Protocol table entries"),
            opt("chassis", "Show chassis information"),
            opt("cli", "Show command-line interface settings"),
            opt("configuration", "Show current configuration"),
            opt("interfaces", "Show interface information"),
            opt("lacp", "Show Link Aggregation Control Protocol information"),
            opt("lldp", "Show Link Layer Discovery Protocol information"),
            opt("route", "Show routing table information"),
            opt("system", "Show system information"),
            opt("version", "Show software process revision levels"),
        ];
        if is_l3 {
            v.extend([
                opt("applications", "Show built-in and configured applications"),
                opt("bgp", "Show Border Gateway Protocol information"),
                opt("dhcp", "Show Dynamic Host Configuration Protocol information"),
                opt("firewall", "Show firewall information"),
                opt("ipv6", "Show IP version 6 information"),
                opt("isis", "Show Intermediate System-to-Intermediate System information"),
                opt("ldp", "Show Label Distribution Protocol information"),
                opt("log", "Show contents of log file"),
                opt("mpls", "Show mpls information"),
                opt("ospf", "Show Open Shortest Path First information"),
                opt("ospf3", "Show Open Shortest Path First version 3 (IPv6) information"),
                opt("policy", "Show policy information"),
                opt("rip", "Show Routing Information Protocol information"),
                opt("vrrp", "Show Virtual Router Redundancy Protocol information"),
            ]);
        }
        if dev.kind == DeviceKind::Srx {
            v.push(opt("security", "Show security information"));
        }
        if is_switch {
            v.push(opt("dot1x", "Show 802.1X information"));
            v.push(opt("ethernet-switching", "Show ethernet switching information"));
            v.push(opt("ipv6", "Show IP version 6 information"));
            v.push(opt("log", "Show contents of log file"));
            v.push(opt("spanning-tree", "Show Spanning Tree Protocol information"));
            v.push(opt("vlans", "Show VLANs information"));
            if dev.kind.is_switch() {
                v.push(opt("poe", "Show power-over-ethernet information"));
            }
        }
        v.sort_by(|a, b| a.0.cmp(&b.0));
        v.dedup_by(|a, b| a.0 == b.0);
        v
    };

    let top_opts = show_top();
    if depth == 1 {
        return top_opts;
    }

    let sub = tokens.get(1).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
    let resolved_sub = match match_subcommand(&sub, &top_opts) {
        SubMatch::Exact(r) | SubMatch::Unique(r) => r,
        SubMatch::Ambiguous(m) => return if depth == 2 { m } else { Vec::new() },
        SubMatch::None => return Vec::new(),
    };

    if resolved_sub == "configuration" {
        let rel: Vec<String> = tokens[2..depth.min(tokens.len())].to_vec();
        let mut v = config_hierarchy_candidates(dev, &rel);
        if depth >= 2 && !v.iter().any(|(k, _)| k == "[Enter]") {
            v.insert(0, opt("[Enter]", "Execute this command"));
        }
        return v;
    }

    if resolved_sub == "interfaces" {
        const IF_MODES: &[&str] = &[
            "brief",
            "descriptions",
            "detail",
            "extensive",
            "media",
            "statistics",
            "terse",
        ];
        if depth == 2 {
            let mut v = vec![
                opt("[Enter]", "Show standard interface output"),
                opt("brief", "Display brief output"),
                opt("descriptions", "Display interface description strings"),
                opt("detail", "Display detailed output"),
                opt("extensive", "Display extensive output"),
                opt("media", "Display media information"),
                opt("statistics", "Display interface statistics"),
                opt("terse", "Display terse output"),
            ];
            for ifn in dev.interfaces.keys() {
                v.push(opt(ifn, "Interface name"));
            }
            for iface in dev.interfaces.values().filter(|i| !i.is_logical) {
                let unit0 = format!("{}.0", iface.name);
                if !dev.interfaces.contains_key(&unit0) {
                    v.push(opt(&unit0, "Logical interface unit 0"));
                }
            }
            return v;
        }
        if depth == 3 {
            let sub2 = tokens.get(2).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
            let mode_opts: Vec<(String, String)> =
                IF_MODES.iter().map(|m| opt(m, "Display output mode")).collect();
            match match_subcommand(&sub2, &mode_opts) {
                SubMatch::Exact(_) | SubMatch::Unique(_) => {
                    let mut v: Vec<_> = dev
                        .interfaces
                        .keys()
                        .map(|ifn| opt(ifn, "Filter by interface name"))
                        .collect();
                    for iface in dev.interfaces.values().filter(|i| !i.is_logical) {
                        let unit0 = format!("{}.0", iface.name);
                        if !dev.interfaces.contains_key(&unit0) {
                            v.push(opt(&unit0, "Filter by logical interface"));
                        }
                    }
                    v.push(opt("[Enter]", "Show all interfaces"));
                    return v;
                }
                SubMatch::Ambiguous(m) => return m,
                SubMatch::None => {}
            }
            let is_known_logical = sub2
                .split_once('.')
                .is_some_and(|(base, unit)| {
                    dev.interfaces.keys().any(|k| k.eq_ignore_ascii_case(base))
                        && unit.parse::<u32>().is_ok()
                });
            if dev.interfaces.keys().any(|k| k.eq_ignore_ascii_case(&sub2)) || is_known_logical {
                return vec![
                    opt("[Enter]", "Show standard interface output"),
                    opt("brief", "Display brief output"),
                    opt("descriptions", "Display interface description strings"),
                    opt("detail", "Display detailed output"),
                    opt("extensive", "Display extensive output"),
                    opt("media", "Display media information"),
                    opt("statistics", "Display interface statistics"),
                    opt("terse", "Display terse output"),
                ];
            }
        }
        return Vec::new();
    }

    if resolved_sub == "route" {
        let used = &tokens[2..depth.min(tokens.len())];
        let mut value_flags = vec!["protocol"];
        if is_l3 {
            value_flags.push("instance");
            value_flags.push("table");
        }
        let scan = scan_flags(
            used,
            &value_flags,
            &["brief", "detail", "extensive", "forwarding-table", "summary", "terse"],
        );
        if scan.had_earlier_ambiguous {
            return Vec::new();
        }
        if let Some(amb) = &scan.ambiguous_last {
            let mut all_opts = vec![
                opt("brief", "Display brief output"),
                opt("detail", "Display detailed output"),
                opt("extensive", "Display extensive output"),
                opt("forwarding-table", "Show kernel forwarding table"),
                opt("protocol", "Name of protocol that is source for entries"),
                opt("summary", "Show routing table statistics"),
                opt("terse", "Display terse output"),
            ];
            if is_l3 {
                all_opts.push(opt(
                    "instance",
                    "Show routing table for specific routing-instance",
                ));
                all_opts.push(opt("table", "Show specified routing table"));
                all_opts.sort_by(|a, b| a.0.cmp(&b.0));
            }
            return filter_ambiguous_flag_opts(all_opts, amb);
        }
        if let Some(flag) = scan.expecting_value_for {
            if flag == "protocol" {
                let mut v = vec![
                    opt("direct", "Directly connected networks"),
                    opt("local", "Local interface addresses"),
                    opt("static", "Static routes"),
                ];
                if is_l3 {
                    v.extend([
                        opt("aggregate", "Aggregate routes"),
                        opt("bgp", "Border Gateway Protocol"),
                        opt("generate", "Generated routes"),
                        opt("isis", "Intermediate System-to-Intermediate System"),
                        opt("ldp", "Label Distribution Protocol"),
                        opt("mpls", "Multiprotocol Label Switching"),
                        opt("ospf", "Open Shortest Path First"),
                        opt("ospf3", "Open Shortest Path First version 3"),
                        opt("rip", "Routing Information Protocol"),
                    ]);
                    v.sort_by(|a, b| a.0.cmp(&b.0));
                }
                return v;
            }
            if flag == "table" && is_l3 {
                let mut v = vec![
                    opt("inet.0", "IPv4 unicast routing table"),
                    opt("inet6.0", "IPv6 unicast routing table"),
                    opt("inet.3", "MPLS ingress table"),
                    opt("mpls.0", "MPLS switching table"),
                ];
                for ri in dev.routing_instances.keys() {
                    v.push(opt(&format!("{ri}.inet.0"), "Instance routing table"));
                    v.push(opt(&format!("{ri}.inet6.0"), "Instance IPv6 routing table"));
                }
                return v;
            }
            if flag == "instance" && is_l3 {
                let mut v: Vec<_> = dev
                    .routing_instances
                    .keys()
                    .map(|ri| opt(ri, "Routing instance name"))
                    .collect();
                if v.is_empty() {
                    v.push(opt("<instance-name>", "Routing instance name"));
                }
                return v;
            }
        }
        if !is_l3 {
            let prev = tokens
                .get(depth.saturating_sub(1))
                .map(|s| s.to_ascii_lowercase())
                .unwrap_or_default();
            if matches!(
                resolve_command_name(
                    &prev,
                    &[
                        "brief",
                        "detail",
                        "extensive",
                        "forwarding-table",
                        "instance",
                        "protocol",
                        "summary",
                        "table",
                        "terse",
                    ]
                ),
                Ok("instance") | Ok("table")
            ) {
                return Vec::new();
            }
        }
        let has_flag = |name: &str| scan.seen.contains(&name);
        if has_flag("forwarding-table") {
            return vec![opt("[Enter]", "Show kernel forwarding table")];
        }
        let mut opts = vec![
            opt("[Enter]", "Show routing table"),
            opt("<prefix/len>", "Destination network prefix or IP address"),
        ];
        if !has_flag("brief") {
            opts.push(opt("brief", "Display brief output"));
        }
        if !has_flag("detail") {
            opts.push(opt("detail", "Display detailed output"));
        }
        if !has_flag("extensive") {
            opts.push(opt("extensive", "Display extensive output"));
        }
        if depth == 2 {
            opts.push(opt("forwarding-table", "Show kernel forwarding table"));
        }
        if is_l3 && !has_flag("instance") && !has_flag("table") {
            opts.push(opt("instance", "Show routing table for specific routing-instance"));
            opts.push(opt("table", "Show specified routing table"));
        }
        if !has_flag("protocol") {
            opts.push(opt("protocol", "Name of protocol that is source for entries"));
        }
        if !has_flag("summary") {
            opts.push(opt("summary", "Show routing table statistics"));
        }
        if !has_flag("terse") {
            opts.push(opt("terse", "Display terse output"));
        }
        return opts;
    }
    if resolved_sub == "ipv6" {
        if depth == 2 {
            return vec![opt("neighbors", "Show IPv6 neighbor cache information")];
        }
        if depth == 3 && tokens.get(2).is_some_and(|s| matches_prefix(s, "neighbors")) {
            return vec![
                opt("[Enter]", "Show IPv6 neighbor cache"),
                opt("no-resolve", "Do not attempt to print addresses symbolically"),
            ];
        }
        if depth == 4
            && tokens.get(2).is_some_and(|s| matches_prefix(s, "neighbors"))
            && tokens
                .get(3)
                .is_some_and(|s| matches_prefix(s, "no-resolve"))
        {
            return vec![opt("[Enter]", "Execute this command")];
        }
        return Vec::new();
    }
    if resolved_sub == "dot1x" && is_switch {
        if depth == 2 {
            return vec![opt("interface", "Show 802.1X interface information")];
        }
        if depth == 3 && tokens.get(2).is_some_and(|s| matches_prefix(s, "interface")) {
            let mut v = vec![opt("[Enter]", "Show all 802.1X interfaces")];
            for iface in dev.interfaces.values().filter(|i| !i.is_logical) {
                v.push(opt(&iface.name, "Interface name"));
            }
            return v;
        }
    }
    if resolved_sub == "dhcp" && is_l3 {
        let dhcp_opts = vec![
            opt("relay", "Show DHCP relay information"),
            opt("server", "Show DHCP server information"),
        ];
        if depth == 2 {
            return dhcp_opts;
        }
        if depth == 3 {
            let s2 = tokens.get(2).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
            return match match_subcommand(&s2, &dhcp_opts) {
                SubMatch::Exact("relay") | SubMatch::Unique("relay") => {
                    vec![opt("[Enter]", "Show DHCP relay status")]
                }
                SubMatch::Exact("server") | SubMatch::Unique("server") => vec![
                    opt("[Enter]", "Show DHCP server pools"),
                    opt("binding", "Show DHCP server address bindings"),
                ],
                SubMatch::Ambiguous(m) => m,
                _ => Vec::new(),
            };
        }
    }
    if resolved_sub == "policy" && is_l3 && depth == 2 {
        let mut v = vec![opt("[Enter]", "Show all policy statements")];
        for pname in dev.policy_options.statements.keys() {
            v.push(opt(pname, "Policy name"));
        }
        return v;
    }
    if resolved_sub == "log" && depth == 2 {
        return vec![
            opt("[Enter]", "Show messages log"),
            opt("chassisd", "Chassis daemon log file"),
            opt("dcd", "Device control daemon log file"),
            opt("interactive-commands", "Interactive CLI command history log"),
            opt("kmd", "IKE/IPsec key management daemon log file"),
            opt("messages", "System log file"),
            opt("nsd", "Network security daemon log file"),
            opt("rtlogd", "Real-time security log daemon file"),
            opt("user", "User-level log file"),
        ];
    }
    if resolved_sub == "arp" {
        if depth == 2 {
            return vec![
                opt("[Enter]", "Show ARP table"),
                opt("no-resolve", "Do not attempt to print addresses symbolically"),
            ];
        }
        if depth == 3 && tokens.get(2).is_some_and(|s| matches_prefix(s, "no-resolve")) {
            return vec![opt("[Enter]", "Execute this command")];
        }
        return Vec::new();
    }
    if resolved_sub == "applications" && is_l3 {
        if depth == 2 {
            let mut v = vec![
                opt("[Enter]", "Show all applications"),
                opt("application", "Show specific application details"),
            ];
            for name in dev.security.applications.keys() {
                v.push(opt(name, "Configured application"));
            }
            return v;
        }
        if depth == 3 && tokens.get(2).is_some_and(|s| matches_prefix(s, "application")) {
            let mut v = vec![opt("[Enter]", "Show all applications")];
            for name in dev.security.applications.keys() {
                v.push(opt(name, "Configured application"));
            }
            v.push(opt("<application-name>", "Built-in or custom application name"));
            return v;
        }
        return vec![opt("[Enter]", "Execute this command")];
    }
    if resolved_sub == "security" && dev.kind == DeviceKind::Srx {
        return show_security_candidates(dev, tokens, depth);
    }
    if resolved_sub == "ospf" && is_l3 {
        let ospf_opts = vec![
            opt("backup", "Show OSPF backup information"),
            opt("context-identifier", "Show OSPF context identifier information"),
            opt("database", "Show OSPF link-state database"),
            opt("interface", "Show OSPF interface information"),
            opt("io-statistics", "Show OSPF I/O statistics"),
            opt("log", "Show OSPF SPF log"),
            opt("neighbor", "Show OSPF neighbor information"),
            opt("overview", "Show OSPF overview information"),
            opt("route", "Show OSPF routing table entries"),
            opt("statistics", "Show OSPF statistics"),
        ];
        if depth == 2 {
            return ospf_opts;
        }
        let s2 = tokens.get(2).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
        let r2 = match match_subcommand(&s2, &ospf_opts) {
            SubMatch::Exact(r) | SubMatch::Unique(r) => r,
            SubMatch::Ambiguous(m) => return if depth == 3 { m } else { Vec::new() },
            SubMatch::None => return Vec::new(),
        };
        let supports_instance = matches!(
            r2,
            "database"
                | "interface"
                | "io-statistics"
                | "log"
                | "neighbor"
                | "overview"
                | "route"
                | "statistics"
        );
        if depth == 3 {
            let mut opts = vec![opt("[Enter]", "Execute this command")];
            if supports_instance {
                opts.push(opt(
                    "instance",
                    "Show OSPF information for specific routing-instance",
                ));
            }
            return opts;
        }
        if supports_instance
            && tokens
                .get(3)
                .is_some_and(|s| matches_prefix(&s.to_ascii_lowercase(), "instance"))
        {
            if depth == 4 {
                let mut v = vec![
                    opt("all", "Show OSPF information for all routing-instances"),
                    opt("master", "Show OSPF information for master routing-instance"),
                ];
                for ri in dev.routing_instances.keys() {
                    v.push(opt(ri, "Routing-instance name"));
                }
                v.push(opt("<instance-name>", "Routing-instance name"));
                return v;
            }
            if depth == 5 {
                return vec![opt("[Enter]", "Execute this command")];
            }
        }
        return Vec::new();
    }
    if resolved_sub == "ospf3" && is_l3 {
        let ospf3_opts = vec![
            opt("database", "Show OSPFv3 link-state database"),
            opt("interface", "Show OSPFv3 interface information"),
            opt("neighbor", "Show OSPFv3 neighbor information"),
            opt("overview", "Show OSPFv3 overview information"),
            opt("route", "Show OSPFv3 routing table entries"),
        ];
        if depth == 2 {
            return ospf3_opts;
        }
        let s2 = tokens.get(2).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
        match match_subcommand(&s2, &ospf3_opts) {
            SubMatch::Exact(_) | SubMatch::Unique(_) => {}
            SubMatch::Ambiguous(m) => return if depth == 3 { m } else { Vec::new() },
            SubMatch::None => return Vec::new(),
        }
        if depth == 3 {
            return vec![
                opt("[Enter]", "Execute this command"),
                opt(
                    "instance",
                    "Show OSPFv3 information for specific routing-instance",
                ),
            ];
        }
        if tokens
            .get(3)
            .is_some_and(|s| matches_prefix(&s.to_ascii_lowercase(), "instance"))
        {
            if depth == 4 {
                let mut v = vec![
                    opt("all", "Show OSPFv3 information for all routing-instances"),
                    opt("master", "Show OSPFv3 information for master routing-instance"),
                ];
                for ri in dev.routing_instances.keys() {
                    v.push(opt(ri, "Routing-instance name"));
                }
                v.push(opt("<instance-name>", "Routing-instance name"));
                return v;
            }
            if depth == 5 {
                return vec![opt("[Enter]", "Execute this command")];
            }
        }
        return Vec::new();
    }
    if resolved_sub == "bgp" && is_l3 {
        let bgp_opts = vec![
            opt("bmp", "Show BGP monitoring protocol information"),
            opt("group", "Show BGP peer group information"),
            opt("neighbor", "Show BGP neighbor details"),
            opt("replication", "Show BGP replication state"),
            opt("summary", "Show BGP summary"),
        ];
        if depth == 2 {
            return bgp_opts;
        }
        let s2 = tokens.get(2).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
        let r2 = match match_subcommand(&s2, &bgp_opts) {
            SubMatch::Exact(r) | SubMatch::Unique(r) => r,
            SubMatch::Ambiguous(m) => return if depth == 3 { m } else { Vec::new() },
            SubMatch::None => return Vec::new(),
        };
        if depth == 3 && r2 == "neighbor" {
            let mut v: Vec<_> = dev
                .bgp_peers
                .iter()
                .map(|p| {
                    let addr = p
                        .peer_ip_v6
                        .map(|ip| ip.to_string())
                        .unwrap_or_else(|| p.peer_ip.to_string());
                    opt(&addr, "Filter by neighbor IP")
                })
                .collect();
            v.push(opt("[Enter]", "Show all BGP neighbors"));
            return v;
        }
        if depth == 3 {
            return vec![opt("[Enter]", "Execute this command")];
        }
        if depth == 4 && r2 == "neighbor" {
            return vec![opt("[Enter]", "Show details for specified BGP neighbor")];
        }
    }
    if resolved_sub == "isis" && is_l3 {
        let isis_opts = vec![
            opt("adjacency", "Show IS-IS adjacencies"),
            opt("authentication", "Show IS-IS authentication information"),
            opt("backup", "Show IS-IS backup information"),
            opt("context-identifier", "Show IS-IS context identifier information"),
            opt("database", "Show IS-IS link-state database"),
            opt("hostname", "Show IS-IS dynamic hostname database"),
            opt("interface", "Show IS-IS interface information"),
            opt("overview", "Show IS-IS overview information"),
            opt("route", "Show IS-IS routing table entries"),
            opt("spf", "Show IS-IS SPF computation log"),
            opt("statistics", "Show IS-IS statistics"),
        ];
        if depth == 2 {
            return isis_opts;
        }
        if depth == 3 {
            let s2 = tokens.get(2).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
            return match match_subcommand(&s2, &isis_opts) {
                SubMatch::Exact(_) | SubMatch::Unique(_) => {
                    vec![opt("[Enter]", "Execute this command")]
                }
                SubMatch::Ambiguous(m) => m,
                SubMatch::None => Vec::new(),
            };
        }
    }
    if resolved_sub == "rip" && is_l3 {
        let rip_opts = vec![
            opt("general-statistics", "Show RIP general statistics"),
            opt("neighbor", "Show RIP neighbor information"),
            opt("statistics", "Show RIP statistics"),
        ];
        if depth == 2 {
            return rip_opts;
        }
        if depth == 3 {
            let s2 = tokens.get(2).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
            return match match_subcommand(&s2, &rip_opts) {
                SubMatch::Exact(_) | SubMatch::Unique(_) => {
                    vec![opt("[Enter]", "Execute this command")]
                }
                SubMatch::Ambiguous(m) => m,
                SubMatch::None => Vec::new(),
            };
        }
    }
    if resolved_sub == "vrrp" && is_l3 {
        let vrrp_opts = vec![
            opt("[Enter]", "Execute this command"),
            opt("brief", "Display brief output"),
            opt("detail", "Display detailed output"),
            opt("extensive", "Display extensive output"),
            opt("interface", "Display VRRP information for interface"),
            opt("nsr", "Display VRRP NSR status"),
            opt("summary", "Display summary output"),
            opt("track", "Display VRRP tracking information"),
        ];
        if depth == 2 {
            return vrrp_opts;
        }
        let sub2 = tokens.get(2).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
        let r2 = match match_subcommand(&sub2, &vrrp_opts) {
            SubMatch::Exact(r) | SubMatch::Unique(r) => r,
            SubMatch::Ambiguous(m) => return if depth == 3 { m } else { Vec::new() },
            SubMatch::None => return Vec::new(),
        };
        if depth == 3 && r2 == "interface" {
            return all_logical_and_phys_ifs(dev);
        }
        if depth == 4 && r2 == "interface" {
            return vec![
                opt("[Enter]", "Show VRRP information for interface"),
                opt("brief", "Display brief output"),
                opt("detail", "Display detailed output"),
                opt("extensive", "Display extensive output"),
                opt("summary", "Display summary output"),
            ];
        }
        if depth == 3 {
            return vec![opt("[Enter]", "Execute this command")];
        }
    }
    if resolved_sub == "firewall" && is_l3 {
        let fw_opts = vec![
            opt("[Enter]", "Execute this command"),
            opt("application", "Show firewall application counters"),
            opt("counter", "Show specific firewall counter"),
            opt("filter", "Show specific firewall filter"),
            opt("log", "Show firewall packet log"),
            opt("prefix-action-stats", "Show prefix action statistics"),
            opt("terse", "Display terse output"),
        ];
        if depth == 2 {
            return fw_opts;
        }
        let s2 = tokens.get(2).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
        let r2 = match match_subcommand(&s2, &fw_opts) {
            SubMatch::Exact(r) | SubMatch::Unique(r) => r,
            SubMatch::Ambiguous(m) => return if depth == 3 { m } else { Vec::new() },
            SubMatch::None => return Vec::new(),
        };
        if depth == 3 && r2 == "filter" {
            let mut v = Vec::new();
            let mut seen = std::collections::BTreeSet::new();
            for k in dev
                .firewall_filters
                .keys()
                .chain(dev.firewall_filters_v6.keys())
            {
                if seen.insert(k.clone()) {
                    v.push(opt(k, "Configured firewall filter"));
                }
            }
            if v.is_empty() {
                v.push(opt("<filter-name>", "Firewall filter name"));
            }
            return v;
        }
        if depth == 4 && r2 == "filter" {
            return vec![opt("[Enter]", "Show specified firewall filter")];
        }
        if depth == 3 && r2 == "counter" {
            let mut names = std::collections::BTreeSet::new();
            for k in dev.firewall_counters.keys() {
                names.insert(k.clone());
            }
            for f in dev
                .firewall_filters
                .values()
                .chain(dev.firewall_filters_v6.values())
            {
                for t in &f.terms {
                    if let Some(cn) = &t.count_name {
                        names.insert(cn.clone());
                    }
                }
            }
            let mut v: Vec<_> = names
                .into_iter()
                .map(|c| opt(&c, "Configured firewall counter"))
                .collect();
            if v.is_empty() {
                v.push(opt("<counter-name>", "Firewall counter name"));
            }
            return v;
        }
        if depth == 4 && r2 == "counter" {
            return vec![opt("[Enter]", "Show specified firewall counter")];
        }
        if depth == 3 {
            return vec![opt("[Enter]", "Execute this command")];
        }
    }
    if resolved_sub == "ldp" && is_l3 {
        let ldp_opts = vec![
            opt("database", "Show LDP label bindings"),
            opt("interface", "Show LDP interface information"),
            opt("neighbor", "Show LDP neighbors"),
            opt("overview", "Show LDP overview information"),
            opt("route", "Show LDP routing information"),
            opt("session", "Show LDP sessions"),
            opt("statistics", "Show LDP statistics"),
        ];
        if depth == 2 {
            return ldp_opts;
        }
        if depth == 3 {
            let s2 = tokens.get(2).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
            return match match_subcommand(&s2, &ldp_opts) {
                SubMatch::Exact(_) | SubMatch::Unique(_) => {
                    vec![opt("[Enter]", "Execute this command")]
                }
                SubMatch::Ambiguous(m) => m,
                SubMatch::None => Vec::new(),
            };
        }
    }
    if resolved_sub == "mpls" && is_l3 {
        let mpls_opts = vec![
            opt("admin-groups", "Show MPLS administrative groups"),
            opt("cspf", "Show MPLS CSPF information"),
            opt("interface", "Show MPLS interfaces"),
            opt("label", "Show MPLS label allocations"),
            opt("lsp", "Show MPLS label switched paths"),
            opt("path", "Show MPLS paths"),
            opt("srlg", "Show MPLS shared risk link groups"),
            opt("static-lsp", "Show static MPLS LSPs"),
            opt("traceroute", "Show MPLS traceroute"),
        ];
        if depth == 2 {
            return mpls_opts;
        }
        if depth == 3 {
            let s2 = tokens.get(2).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
            return match match_subcommand(&s2, &mpls_opts) {
                SubMatch::Exact(_) | SubMatch::Unique(_) => {
                    vec![opt("[Enter]", "Execute this command")]
                }
                SubMatch::Ambiguous(m) => m,
                SubMatch::None => Vec::new(),
            };
        }
    }
    if resolved_sub == "lacp" {
        let lacp_opts = vec![
            opt("interfaces", "Show LACP member interfaces"),
            opt("statistics", "Show LACP protocol statistics"),
            opt("timeouts", "Show LACP timeout state"),
        ];
        if depth == 2 {
            return lacp_opts;
        }
        if depth == 3 {
            let s2 = tokens.get(2).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
            return match match_subcommand(&s2, &lacp_opts) {
                SubMatch::Exact(_) | SubMatch::Unique(_) => {
                    vec![opt("[Enter]", "Execute this command")]
                }
                SubMatch::Ambiguous(m) => m,
                SubMatch::None => Vec::new(),
            };
        }
    }

    if resolved_sub == "ethernet-switching" && is_switch {
        let mut es_opts = vec![
            opt("interfaces", "Display Ethernet-switching interface information"),
            opt("table", "Show media access control table"),
        ];
        if is_legacy {
            es_opts.push(opt("mac-learning-log", "Show MAC address learning log"));
            es_opts.push(opt("statistics", "Show media access control statistics"));
        }
        es_opts.sort_by(|a, b| a.0.cmp(&b.0));
        if depth == 2 {
            return es_opts;
        }
        let sub2 = tokens.get(2).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
        let r2 = match match_subcommand(&sub2, &es_opts) {
            SubMatch::Exact(r) | SubMatch::Unique(r) => r,
            SubMatch::Ambiguous(m) => return if depth == 3 { m } else { Vec::new() },
            SubMatch::None => return Vec::new(),
        };
        if r2 == "interfaces" && depth == 3 {
            let mut v = vec![
                opt("[Enter]", "Display ethernet-switching interfaces"),
                opt("brief", "Display brief output (default)"),
                opt("detail", "Display detailed output"),
                opt("summary", "Display summary output"),
            ];
            v.extend(logical_ifs_with_unit0(dev));
            return v;
        }
        if r2 == "table" {
            let tbl_opts = vec![
                opt("[Enter]", "Display media access control table"),
                opt("brief", "Display brief output (default)"),
                opt("detail", "Display detailed output"),
                opt("extensive", "Display extensive output"),
                opt("interface", "Display MAC table for a specified interface"),
                opt("summary", "Display summary output"),
                opt("vlan", "Display MAC table for a specified VLAN"),
            ];
            if depth == 3 {
                return tbl_opts;
            }
            if depth == 4 {
                let sub3 = tokens.get(3).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
                return match match_subcommand(&sub3, &tbl_opts) {
                    SubMatch::Exact("vlan") | SubMatch::Unique("vlan") => dev
                        .vlans
                        .values()
                        .map(|vl| opt(&vl.name, &format!("VLAN {}", vl.vlan_id)))
                        .collect(),
                    SubMatch::Exact("interface") | SubMatch::Unique("interface") => {
                        logical_ifs_with_unit0(dev)
                    }
                    SubMatch::Ambiguous(m) => m,
                    SubMatch::Exact(_) | SubMatch::Unique(_) => {
                        vec![opt("[Enter]", "Execute this command")]
                    }
                    SubMatch::None => Vec::new(),
                };
            }
        }
        return Vec::new();
    }

    if resolved_sub == "vlans" && is_switch && depth == 2 {
        let mut v = vec![
            opt("[Enter]", "Display VLANs information"),
            opt("brief", "Display brief output"),
            opt("detail", "Display detailed output"),
            opt("extensive", "Display extensive output"),
            opt("summary", "Display summary output"),
        ];
        for vl in dev.vlans.values() {
            v.push(opt(&vl.name, &format!("VLAN {}", vl.vlan_id)));
        }
        return v;
    }

    if resolved_sub == "spanning-tree" && is_switch {
        let stp_opts = vec![
            opt("[Enter]", "Show STP bridge information"),
            opt("bridge", "Show STP bridge parameters"),
            opt("interface", "Show STP interface parameters"),
            opt("mstp", "Show Multiple Spanning Tree Protocol information"),
            opt("statistics", "Show STP statistics"),
        ];
        if depth == 2 {
            return stp_opts;
        }
        let sub2 = tokens.get(2).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
        let r2 = match match_subcommand(&sub2, &stp_opts) {
            SubMatch::Exact(r) | SubMatch::Unique(r) => r,
            SubMatch::Ambiguous(m) => return if depth == 3 { m } else { Vec::new() },
            SubMatch::None => return Vec::new(),
        };
        if depth == 3 && r2 == "interface" {
            let mut v = vec![opt("[Enter]", "Show all STP interfaces")];
            v.extend(logical_ifs_with_unit0(dev));
            return v;
        }
        if depth == 3 {
            return vec![opt("[Enter]", "Execute this command")];
        }
    }

    if resolved_sub == "lldp" {
        let lldp_opts = vec![
            opt("detail", "Show detailed LLDP information"),
            opt("local-information", "Show LLDP information of local device"),
            opt("neighbors", "Show LLDP neighbor information"),
            opt("statistics", "Show LLDP statistics"),
        ];
        if depth == 2 {
            return lldp_opts;
        }
        if depth == 3 {
            let s2 = tokens.get(2).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
            return match match_subcommand(&s2, &lldp_opts) {
                SubMatch::Exact(_) | SubMatch::Unique(_) => {
                    vec![opt("[Enter]", "Execute this command")]
                }
                SubMatch::Ambiguous(m) => m,
                SubMatch::None => Vec::new(),
            };
        }
    }

    if resolved_sub == "chassis" {
        let chassis_opts = vec![
            opt("alarms", "Show alarm status"),
            opt(
                "environment",
                "Show component status and temperature, cooling system speeds",
            ),
            opt("fpc", "Show Flexible PIC Concentrator status"),
            opt("hardware", "Show installed hardware components"),
            opt("mac-addresses", "Show media access control addresses"),
            opt("routing-engine", "Show Routing Engine status"),
        ];
        if depth == 2 {
            return chassis_opts;
        }
        if depth == 3 {
            let s2 = tokens.get(2).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
            return match match_subcommand(&s2, &chassis_opts) {
                SubMatch::Exact(_) | SubMatch::Unique(_) => {
                    vec![opt("[Enter]", "Execute this command")]
                }
                SubMatch::Ambiguous(m) => m,
                SubMatch::None => Vec::new(),
            };
        }
    }

    if resolved_sub == "poe" && dev.kind.is_switch() {
        let poe_opts = vec![
            opt("[Enter]", "Show PoE summary information"),
            opt("controller", "Show PoE system information"),
            opt("interface", "Show PoE interfaces"),
        ];
        if depth == 2 {
            return poe_opts;
        }
        let sub2 = tokens.get(2).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
        let r2 = match match_subcommand(&sub2, &poe_opts) {
            SubMatch::Exact(r) | SubMatch::Unique(r) => r,
            SubMatch::Ambiguous(m) => return if depth == 3 { m } else { Vec::new() },
            SubMatch::None => return Vec::new(),
        };
        if depth == 3 && r2 == "interface" {
            let mut v = vec![opt("[Enter]", "Show all PoE interfaces")];
            v.extend(all_and_phys_ifs(dev));
            return v;
        }
        if depth == 3 {
            return vec![opt("[Enter]", "Execute this command")];
        }
    }

    if resolved_sub == "system" {
        let sys_opts = vec![
            opt("alarms", "Show system alarm status"),
            opt("commit", "Show pending commit requests (if any) and commit history"),
            opt("configuration", "Show configuration information"),
            opt("processes", "Show system process table"),
            opt("rollback", "Show rolled back configuration"),
            opt("services", "Show service applications information"),
            opt("storage", "Show local storage data"),
            opt("uptime", "Show time since system and processes started"),
            opt("users", "Show users who are currently logged in"),
        ];
        if depth == 2 {
            return sys_opts;
        }
        let s2 = tokens.get(2).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
        let r2 = match match_subcommand(&s2, &sys_opts) {
            SubMatch::Exact(r) | SubMatch::Unique(r) => r,
            SubMatch::Ambiguous(m) => return if depth == 3 { m } else { Vec::new() },
            SubMatch::None => return Vec::new(),
        };
        if r2 == "configuration" {
            let rel: Vec<String> = tokens[3..depth.min(tokens.len())].to_vec();
            let mut v = config_hierarchy_candidates(dev, &rel);
            if !v.iter().any(|(k, _)| k == "[Enter]") {
                v.insert(0, opt("[Enter]", "Show system configuration"));
            }
            return v;
        }
        if r2 == "services" {
            if depth == 3 {
                return vec![opt("dhcp", "Show DHCP server information")];
            }
            if depth == 4 && tokens.get(3).is_some_and(|s| matches_prefix(s, "dhcp")) {
                return vec![opt("binding", "Show DHCP server bindings")];
            }
        }
        if r2 == "rollback" {
            if depth == 3 {
                let mut v = vec![opt("0", "Active configuration")];
                if let Some(j) = &dev.junos {
                    for (i, r) in j.rollbacks.iter().enumerate() {
                        let desc = r
                            .comment
                            .as_deref()
                            .unwrap_or("Previous committed configuration");
                        v.push(opt(&(i + 1).to_string(), desc));
                    }
                }
                v.push(opt("compare", "Compare two rollback configurations"));
                return v;
            }
            if (depth == 4 || depth == 5)
                && tokens.get(3).is_some_and(|s| matches_prefix(s, "compare"))
            {
                let mut v = vec![opt("0", "Active configuration")];
                if let Some(j) = &dev.junos {
                    for (i, r) in j.rollbacks.iter().enumerate() {
                        let desc = r
                            .comment
                            .as_deref()
                            .unwrap_or("Previous committed configuration");
                        v.push(opt(&(i + 1).to_string(), desc));
                    }
                }
                v.push(opt(
                    "<0..49>",
                    if depth == 4 {
                        "First rollback version to compare"
                    } else {
                        "Second rollback version to compare"
                    },
                ));
                return v;
            }
        }
        if depth == 3 {
            return vec![opt("[Enter]", "Execute this command")];
        }
    }

    Vec::new()
}

pub fn configuration_candidates(
    dev: &Device,
    edit_path: &[String],
    tokens: &[String],
    ends_with_space: bool,
) -> Vec<(String, String)> {
    let depth = if ends_with_space {
        tokens.len()
    } else {
        tokens.len().saturating_sub(1)
    };

    let top_cmds = || {
        vec![
            opt("activate", "Remove the inactive tag from a statement"),
            opt("annotate", "Annotate the statement with a comment"),
            opt("commit", "Commit current set of changes"),
            opt("copy", "Copy a statement"),
            opt("deactivate", "Add the inactive tag to a statement"),
            opt("delete", "Delete a data element"),
            opt("edit", "Edit a sub-element"),
            opt("exit", "Exit from this level"),
            opt("help", "Show configuration help"),
            opt("insert", "Insert a new ordered data element"),
            opt("load", "Load configuration from ASCII file"),
            opt("protect", "Protect the statement"),
            opt("quit", "Quit from this level"),
            opt("rename", "Rename a statement"),
            opt("replace", "Replace character string in configuration"),
            opt("rollback", "Roll back database to last committed version"),
            opt("run", "Run an operational-mode command"),
            opt("save", "Save configuration to ASCII file"),
            opt("set", "Set a parameter"),
            opt("show", "Show a parameter"),
            opt("status", "Show users currently editing configuration"),
            opt("top", "Exit to top level of configuration"),
            opt("unprotect", "Unprotect the statement"),
            opt("up", "Exit one level of configuration"),
            opt("wildcard", "Wildcard delete operations"),
        ]
    };

    if depth == 0 {
        return top_cmds();
    }

    let first = tokens[0].to_ascii_lowercase();
    let top_list = top_cmds();
    let exact = top_list.iter().find(|(k, _)| k == &first).map(|(k, _)| k.as_str());
    let matched: Vec<(String, String)> = if let Some(cmd) = exact {
        vec![opt(cmd, "")]
    } else {
        top_list
            .into_iter()
            .filter(|(k, _)| matches_prefix(&first, k))
            .collect()
    };

    if matched.is_empty() {
        return Vec::new();
    }
    if matched.len() > 1 {
        return if depth == 1 { matched } else { Vec::new() };
    }

    let resolved = matched[0].0.as_str();
    match resolved {
        "run" => operational_candidates(dev, &tokens[1..], depth - 1),
        "commit" => commit_candidates(tokens, ends_with_space),
        "rollback" if depth == 1 => {
            let mut v = vec![opt("0", "Current active configuration")];
            if let Some(j) = &dev.junos {
                for (idx, entry) in j.rollbacks.iter().enumerate() {
                    let desc = entry
                        .comment
                        .as_deref()
                        .unwrap_or("Previous committed configuration");
                    v.push(opt(&(idx + 1).to_string(), desc));
                }
            } else {
                v.push(opt("1", "Previous committed configuration"));
            }
            v.push(opt("rescue", "Rescue configuration"));
            v
        }
        "load" => {
            let load_modes = vec![
                opt("factory-default", "Override existing configuration with factory default"),
                opt("merge", "Merge configuration from file or terminal"),
                opt("override", "Override candidate configuration from file or terminal"),
                opt("patch", "Apply diff patch to candidate configuration"),
                opt("replace", "Replace tagged configuration stanzas from file or terminal"),
                opt("set", "Execute set commands on existing configuration"),
                opt("update", "Update configuration from file or terminal"),
            ];
            if depth == 1 {
                return load_modes;
            }
            let sub = tokens.get(1).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
            let r1 = match match_subcommand(&sub, &load_modes) {
                SubMatch::Exact(r) | SubMatch::Unique(r) => r,
                SubMatch::Ambiguous(m) => return if depth == 2 { m } else { Vec::new() },
                SubMatch::None => return Vec::new(),
            };
            if r1 == "factory-default" {
                return if depth == 2 {
                    vec![opt("[Enter]", "Execute this command")]
                } else {
                    Vec::new()
                };
            }
            let file_opts = |include_relative: bool| {
                let mut v = Vec::new();
                if include_relative {
                    v.push(opt("relative", "Load relative to current edit hierarchy"));
                }
                v.push(opt("terminal", "Use login terminal"));
                if let Some(j) = &dev.junos {
                    for f in j.saved_files.keys().filter(|k| !k.starts_with('\x00')) {
                        v.push(opt(f, "Saved configuration file"));
                    }
                }
                v.push(opt("<filename>", "Saved configuration filename"));
                v
            };
            let allows_rel = matches!(r1, "set" | "merge" | "replace" | "patch" | "update");
            if depth == 2 {
                return file_opts(allows_rel);
            }
            if depth == 3 {
                let s2 = tokens.get(2).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
                if allows_rel && s2 == "relative" {
                    return file_opts(false);
                }
                return vec![opt("[Enter]", "Execute this command")];
            }
            if depth == 4
                && allows_rel
                && tokens.get(2).is_some_and(|s| s.eq_ignore_ascii_case("relative"))
            {
                return vec![opt("[Enter]", "Execute this command")];
            }
            Vec::new()
        }
        "help" => {
            let help_opts = vec![
                opt("[Enter]", "Show configuration help"),
                opt("apropos", "Find help information about a topic"),
                opt("reference", "Reference material for configuration statements"),
                opt("syslog", "System log error messages"),
                opt("tip", "Tip for the day"),
                opt("topic", "Help for high-level topics"),
            ];
            if depth == 1 {
                return help_opts;
            }
            if depth == 2 {
                let sub = tokens.get(1).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
                return match match_subcommand(&sub, &help_opts) {
                    SubMatch::Exact("apropos")
                    | SubMatch::Unique("apropos")
                    | SubMatch::Exact("reference")
                    | SubMatch::Unique("reference")
                    | SubMatch::Exact("topic")
                    | SubMatch::Unique("topic") => vec![opt("<topic>", "Help topic or keyword")],
                    SubMatch::Exact(_) | SubMatch::Unique(_) => {
                        vec![opt("[Enter]", "Execute this command")]
                    }
                    SubMatch::Ambiguous(m) => m,
                    SubMatch::None => Vec::new(),
                };
            }
            Vec::new()
        }
        "top" => {
            if depth == 1 {
                let mut v = vec![opt("[Enter]", "Exit to top level of configuration")];
                for (k, d) in top_cmds() {
                    if k != "top" {
                        v.push((k, d));
                    }
                }
                return v;
            }
            configuration_candidates(dev, &[], &tokens[1..], ends_with_space)
        }
        "exit" | "quit" => {
            if depth == 1 {
                return vec![
                    opt("[Enter]", "Exit from this level"),
                    opt("configuration-mode", "Exit directly from configuration mode"),
                ];
            }
            if depth == 2
                && tokens
                    .get(1)
                    .is_some_and(|s| matches_prefix(s, "configuration-mode"))
            {
                return vec![opt("[Enter]", "Exit from configuration mode")];
            }
            Vec::new()
        }
        "save" if depth == 1 => vec![
            opt("<filename>", "Save configuration to file"),
            opt("terminal", "Write configuration to terminal"),
        ],
        "replace" => {
            if depth == 1 {
                return vec![opt("pattern", "Search pattern to replace")];
            }
            if depth == 2 {
                return vec![opt("<old-pattern>", "Pattern string to match")];
            }
            if depth == 3 {
                return vec![opt("with", "Replacement string keyword")];
            }
            if depth == 4 {
                return vec![opt("<new-pattern>", "Replacement string")];
            }
            Vec::new()
        }
        "insert" => {
            let arg_slice = if ends_with_space {
                &tokens[1..]
            } else {
                &tokens[1..tokens.len().saturating_sub(1)]
            };
            if let Some(rel_pos) = arg_slice
                .iter()
                .position(|t| t.eq_ignore_ascii_case("before") || t.eq_ignore_ascii_case("after"))
            {
                if rel_pos + 1 < arg_slice.len() {
                    return vec![opt("[Enter]", "Execute insert")];
                }
                let item_slice = &arg_slice[..rel_pos];
                if let (Some(junos), Some(item_key)) = (&dev.junos, item_slice.last()) {
                    let mut parent_path = edit_path.to_vec();
                    parent_path.extend(item_slice[..item_slice.len() - 1].iter().cloned());
                    if let Some(parent) = junos.candidate.get_path(&parent_path) {
                        let mut siblings: Vec<(String, String)> = parent
                            .ordered_children()
                            .into_iter()
                            .filter(|(k, _)| *k != item_key)
                            .map(|(k, _)| opt(k, "Target sibling identifier"))
                            .collect();
                        if !siblings.is_empty() {
                            return siblings;
                        }
                        siblings.push(opt("<target>", "Target sibling identifier"));
                        return siblings;
                    }
                }
                return vec![opt("<target>", "Target sibling identifier")];
            }
            let mut rel = edit_path.to_vec();
            rel.extend(arg_slice.iter().cloned());
            let mut cands = config_hierarchy_candidates(dev, &rel);
            if !arg_slice.is_empty() {
                cands.push(opt("after", "Insert after target element"));
                cands.push(opt("before", "Insert before target element"));
            }
            cands
        }
        "wildcard" => {
            let wc_opts = vec![
                opt("delete", "Delete matching configuration elements"),
                opt("range", "Expand numeric/list ranges in set or delete commands"),
            ];
            if depth == 1 {
                return wc_opts;
            }
            let sub = tokens.get(1).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
            let r1 = match match_subcommand(&sub, &wc_opts) {
                SubMatch::Exact(r) | SubMatch::Unique(r) => r,
                SubMatch::Ambiguous(m) => return if depth == 2 { m } else { Vec::new() },
                SubMatch::None => return Vec::new(),
            };
            if r1 == "delete" {
                let arg_slice = if ends_with_space {
                    &tokens[2..]
                } else {
                    &tokens[2..tokens.len().saturating_sub(1)]
                };
                let mut rel = edit_path.to_vec();
                rel.extend(arg_slice.iter().cloned());
                return config_hierarchy_candidates(dev, &rel);
            }
            if r1 == "range" {
                let range_opts = vec![
                    opt("delete", "Delete range of configuration elements"),
                    opt("set", "Set range of configuration elements"),
                ];
                if depth == 2 {
                    return range_opts;
                }
                let s2 = tokens.get(2).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
                let r2 = match match_subcommand(&s2, &range_opts) {
                    SubMatch::Exact(r) | SubMatch::Unique(r) => r,
                    SubMatch::Ambiguous(m) => return if depth == 3 { m } else { Vec::new() },
                    SubMatch::None => return Vec::new(),
                };
                if r2 == "set" || r2 == "delete" {
                    let arg_slice = if ends_with_space {
                        &tokens[3..]
                    } else {
                        &tokens[3..tokens.len().saturating_sub(1)]
                    };
                    let mut rel = edit_path.to_vec();
                    rel.extend(arg_slice.iter().cloned());
                    return config_hierarchy_candidates(dev, &rel);
                }
            }
            Vec::new()
        }
        "up" if depth == 1 => vec![
            opt("[Enter]", "Move up one level"),
            opt("<levels>", "Number of hierarchy levels to move up"),
        ],
        "set" | "edit" | "delete" | "show" | "activate" | "deactivate" | "copy" | "rename"
        | "annotate" | "protect" | "unprotect" => {
            let arg_slice = if ends_with_space {
                &tokens[1..]
            } else {
                &tokens[1..tokens.len().saturating_sub(1)]
            };

            if resolved == "copy" || resolved == "rename" {
                if let Some(to_pos) = arg_slice.iter().position(|t| t.eq_ignore_ascii_case("to")) {
                    let src = &arg_slice[..to_pos];
                    let dst = &arg_slice[to_pos + 1..];
                    if dst.is_empty() {
                        let mut rel = edit_path.to_vec();
                        if !src.is_empty() {
                            rel.extend(src[..src.len().saturating_sub(1)].iter().cloned());
                        }
                        return config_hierarchy_candidates(dev, &rel);
                    }
                    return vec![opt("[Enter]", "Execute this command")];
                }
            }

            let mut rel = edit_path.to_vec();
            rel.extend(arg_slice.iter().cloned());

            if resolved == "edit" {
                let canon_rel = match validate_edit_path(dev, edit_path, arg_slice) {
                    Ok(p) => p,
                    Err(_) => {
                        // If the last argument token is an ambiguous prefix, surface its matches
                        if let Some(last) = arg_slice.last() {
                            let base_ok = if arg_slice.len() > 1 {
                                validate_edit_path(dev, edit_path, &arg_slice[..arg_slice.len() - 1])
                                    .ok()
                            } else {
                                Some(edit_path.to_vec())
                            };
                            if let Some(base) = base_ok {
                                let raw = config_hierarchy_candidates(dev, &base);
                                let filtered: Vec<(String, String)> = raw
                                    .into_iter()
                                    .filter(|(k, _)| {
                                        k != "[Enter]"
                                            && !matches!(
                                                classify_stmt(&base, k),
                                                StmtKind::ValueLeaf | StmtKind::FlagLeaf
                                            )
                                    })
                                    .collect();
                                if let SubMatch::Ambiguous(m) = match_subcommand(last, &filtered) {
                                    return m;
                                }
                            }
                        }
                        return Vec::new();
                    }
                };
                let raw_cands = config_hierarchy_candidates(dev, &canon_rel);
                let mut cands: Vec<(String, String)> = raw_cands
                    .iter()
                    .filter(|(k, _)| {
                        k != "[Enter]"
                            && !matches!(
                                classify_stmt(&canon_rel, k),
                                StmtKind::ValueLeaf | StmtKind::FlagLeaf
                            )
                    })
                    .cloned()
                    .collect();
                let requires_dynamic_key = !raw_cands.is_empty()
                    && raw_cands
                        .iter()
                        .all(|(k, _)| k.starts_with('<') || k == "[Enter]")
                    || (canon_rel.last().is_some_and(|s| {
                        s.eq_ignore_ascii_case("unit")
                            || s.eq_ignore_ascii_case("address")
                            || s.eq_ignore_ascii_case("vrrp-group")
                            || s.eq_ignore_ascii_case("area")
                            || s.eq_ignore_ascii_case("group")
                            || s.eq_ignore_ascii_case("neighbor")
                            || s.eq_ignore_ascii_case("term")
                            || s.eq_ignore_ascii_case("policy-statement")
                            || s.eq_ignore_ascii_case("security-zone")
                            || s.eq_ignore_ascii_case("policy")
                            || s.eq_ignore_ascii_case("pool")
                            || s.eq_ignore_ascii_case("rule-set")
                            || s.eq_ignore_ascii_case("rule")
                            || s.eq_ignore_ascii_case("ids-option")
                            || s.eq_ignore_ascii_case("groups")
                    }) && raw_cands.iter().any(|(k, _)| k.starts_with('<')));
                if !arg_slice.is_empty() && !requires_dynamic_key {
                    cands.insert(0, opt("[Enter]", "Edit this hierarchy level"));
                }
                return cands;
            }

            let in_open_bracket = match (
                rel.iter().rposition(|t| t == "["),
                rel.iter().rposition(|t| t == "]"),
            ) {
                (Some(open_i), Some(close_i)) => open_i > close_i,
                (Some(_), None) => true,
                _ => false,
            };
            let rel = match resolve_help_rel_path(dev, &rel) {
                Ok(p) => p,
                Err(ambig) => return ambig,
            };
            let mut cands = config_hierarchy_candidates(dev, &rel);
            if in_open_bracket && !cands.is_empty() && !cands.iter().any(|(k, _)| k == "]") {
                cands.push(opt("]", "Close list of values"));
            }
            if (resolved == "copy" || resolved == "rename") && !arg_slice.is_empty() {
                cands.push(opt("to", "Destination statement name"));
            }
            let has_enter = cands.iter().any(|(k, _)| k == "[Enter]");
            let needs_enter = match resolved {
                "show" => true,
                "activate" | "deactivate" | "delete" | "protect" | "unprotect" => !rel.is_empty(),
                "set" => {
                    if arg_slice.is_empty() || !cands.is_empty() {
                        false
                    } else if let Some(last) = rel.last() {
                        let parent = &rel[..rel.len() - 1];
                        let last_kind = classify_stmt(parent, last);
                        if last_kind == StmtKind::FlagLeaf {
                            // Verify parent path is valid (not a bogus prefix)
                            parent.is_empty()
                                || !config_hierarchy_candidates(dev, parent).is_empty()
                        } else if !parent.is_empty() {
                            let grand_parent = &parent[..parent.len() - 1];
                            let parent_tok = &parent[parent.len() - 1];
                            let parent_kind = classify_stmt(grand_parent, parent_tok);
                            // Provided value for a value leaf or dynamic key leaf
                            parent_kind == StmtKind::ValueLeaf
                                || (last_kind == StmtKind::ValueLeaf
                                    && config_hierarchy_candidates(dev, parent)
                                        .iter()
                                        .any(|(k, _)| k.starts_with('<')))
                                || is_completed_set_value(dev, &rel)
                        } else {
                            false
                        }
                    } else {
                        false
                    }
                }
                _ => false,
            };
            if needs_enter && !has_enter {
                cands.insert(0, opt("[Enter]", "Execute this command"));
            }
            if resolved == "annotate" && !arg_slice.is_empty() {
                cands.push(opt("\"<comment>\"", "Quoted annotation comment text"));
            }
            cands
        }
        _ => Vec::new(),
    }
}

fn commit_candidates(tokens: &[String], ends_with_space: bool) -> Vec<(String, String)> {
    let args = if ends_with_space {
        &tokens[1..]
    } else {
        &tokens[1..tokens.len().saturating_sub(1)]
    };

    let all_commit_opts = || {
        vec![
            opt("[Enter]", "Commit current configuration"),
            opt("and-quit", "Quit configuration mode if commit succeeds"),
            opt("at", "Time at which to activate configuration changes"),
            opt("check", "Check correctness of syntax; do not apply"),
            opt("comment", "Message describing commit"),
            opt("confirmed", "Automatically rollback if not confirmed"),
            opt("full", "Force all daemons to re-read full configuration"),
            opt("synchronize", "Synchronize commit on both Routing Engines"),
        ]
    };

    if args.is_empty() {
        return all_commit_opts();
    }

    let mut has_check = false;
    let mut has_confirmed = false;
    let mut has_and_quit = false;
    let mut has_comment = false;
    let mut has_at = false;
    let mut has_full = false;
    let mut has_sync = false;

    let mut i = 0usize;
    while i < args.len() {
        let low = args[i].to_ascii_lowercase();
        let mut avail = Vec::new();
        if !has_check && !has_at && !has_confirmed && !has_and_quit && !has_comment && !has_full && !has_sync {
            avail.push(opt("check", "Check correctness of syntax; do not apply"));
        }
        if !has_and_quit && !has_check {
            avail.push(opt("and-quit", "Quit configuration mode if commit succeeds"));
        }
        if !has_at && !has_check {
            avail.push(opt("at", "Time at which to activate configuration changes"));
        }
        if !has_comment && !has_check {
            avail.push(opt("comment", "Message describing commit"));
        }
        if !has_confirmed && !has_check {
            avail.push(opt("confirmed", "Automatically rollback if not confirmed"));
        }
        if !has_full && !has_check {
            avail.push(opt("full", "Force all daemons to re-read full configuration"));
        }
        if !has_sync && !has_check {
            avail.push(opt("synchronize", "Synchronize commit on both Routing Engines"));
        }
        avail.sort_by(|a, b| a.0.cmp(&b.0));

        let resolved = match match_subcommand(&low, &avail) {
            SubMatch::Exact(r) | SubMatch::Unique(r) => r,
            SubMatch::Ambiguous(m) => {
                return if i + 1 == args.len() { m } else { Vec::new() };
            }
            SubMatch::None => return Vec::new(),
        };

        match resolved {
            "check" => {
                has_check = true;
                i += 1;
            }
            "and-quit" => {
                has_and_quit = true;
                i += 1;
            }
            "full" => {
                has_full = true;
                i += 1;
            }
            "synchronize" => {
                has_sync = true;
                i += 1;
            }
            "at" => {
                if i + 1 == args.len() {
                    return vec![
                        opt("<HH:MM>", "Time of day (e.g. 23:30 or \"2026-01-01 02:00\")"),
                        opt("now", "Commit immediately"),
                    ];
                }
                has_at = true;
                i += 2;
            }
            "comment" => {
                if i + 1 == args.len() {
                    return vec![opt("<comment>", "Quoted commit description string")];
                }
                has_comment = true;
                i += 2;
            }
            "confirmed" => {
                has_confirmed = true;
                if i + 1 == args.len() {
                    let mut opts = vec![
                        opt("<1..65535>", "Number of minutes before automatic rollback (default 10)"),
                        opt("[Enter]", "Commit confirmed with 10-minute default timer"),
                    ];
                    if !has_and_quit {
                        opts.push(opt("and-quit", "Quit configuration mode if commit succeeds"));
                    }
                    if !has_comment {
                        opts.push(opt("comment", "Message describing commit"));
                    }
                    if !has_full {
                        opts.push(opt("full", "Force all daemons to re-read full configuration"));
                    }
                    if !has_sync {
                        opts.push(opt("synchronize", "Synchronize commit on both Routing Engines"));
                    }
                    return opts;
                }
                if args[i + 1].parse::<u32>().is_ok() {
                    i += 2;
                } else {
                    i += 1;
                }
            }
            _ => i += 1,
        }
    }

    if has_check {
        return vec![opt("[Enter]", "Execute configuration check")];
    }

    let mut opts = vec![opt("[Enter]", "Commit current configuration")];
    if !has_and_quit {
        opts.push(opt("and-quit", "Quit configuration mode if commit succeeds"));
    }
    if !has_at {
        opts.push(opt("at", "Time at which to activate configuration changes"));
    }
    if !has_comment {
        opts.push(opt("comment", "Message describing commit"));
    }
    if !has_confirmed {
        opts.push(opt("confirmed", "Automatically rollback if not confirmed"));
    }
    if !has_full {
        opts.push(opt("full", "Force all daemons to re-read full configuration"));
    }
    if !has_sync {
        opts.push(opt("synchronize", "Synchronize commit on both Routing Engines"));
    }
    opts
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StmtKind {
    Container,
    ValueLeaf,
    FlagLeaf,
    DynamicKey,
}

fn is_completed_set_value(dev: &Device, rel: &[String]) -> bool {
    if rel.len() < 2 {
        return false;
    }
    let parent = &rel[..rel.len() - 1];
    let last = &rel[rel.len() - 1];
    let parent_cands = config_hierarchy_candidates(dev, parent);
    if parent_cands.is_empty() {
        return false;
    }
    // Check if parent explicitly offered `last` as a flag/enum literal or dynamic value
    if parent_cands
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case(last) && !k.starts_with('<') && !k.starts_with('['))
    {
        return matches!(classify_stmt(parent, last), StmtKind::FlagLeaf);
    }
    if parent_cands.iter().any(|(k, _)| k.starts_with('<')) {
        // Value supplied for a placeholder on a leaf statement (e.g. `vlan-id 10`, `description foo`, `address 10.0.0.1/24`)
        if parent.len() >= 2 {
            let gp = &parent[..parent.len() - 1];
            let ptok = &parent[parent.len() - 1];
            return matches!(classify_stmt(gp, ptok), StmtKind::ValueLeaf);
        }
        return parent.first().is_some_and(|p| p.eq_ignore_ascii_case("apply-groups"));
    }
    false
}

fn classify_stmt(parent: &[String], name: &str) -> StmtKind {
    if name.starts_with('<') || name.starts_with('[') || name == "]" {
        return StmtKind::DynamicKey;
    }
    let low = name.to_ascii_lowercase();
    let root = parent.first().map(|s| s.to_ascii_lowercase()).unwrap_or_default();
    let p_last = parent.last().map(|s| s.to_ascii_lowercase()).unwrap_or_default();

    // Top-level statements
    if parent.is_empty() {
        return if low == "apply-groups" || low == "apply-groups-except" {
            StmtKind::ValueLeaf
        } else {
            StmtKind::Container
        };
    }

    // Recurse inside `groups <group-name> ...`
    if root == "groups" && parent.len() >= 2 {
        return classify_stmt(&parent[2..], name);
    }
    // Recurse inside `routing-instances <name> protocols|routing-options ...`
    if root == "routing-instances" && parent.len() >= 3 {
        let sub = parent[2].to_ascii_lowercase();
        if sub == "protocols" || sub == "routing-options" {
            return classify_stmt(&parent[2..], name);
        }
    }

    // Universal valueless flags & modifiers
    if matches!(low.as_str(), "disable" | "omit" | "except") {
        return StmtKind::FlagLeaf;
    }
    if matches!(low.as_str(), "apply-groups" | "apply-groups-except") {
        return StmtKind::ValueLeaf;
    }

    match root.as_str() {
        "system" => {
            if parent.len() == 1 {
                return match low.as_str() {
                    "host-name" | "domain-name" | "name-server" | "time-zone" => {
                        StmtKind::ValueLeaf
                    }
                    _ => StmtKind::Container,
                };
            }
            match parent[1].to_ascii_lowercase().as_str() {
                "root-authentication" => match low.as_str() {
                    "plain-text-password" => StmtKind::FlagLeaf,
                    "encrypted-password" | "ssh-ecdsa" | "ssh-ed25519" | "ssh-rsa" => {
                        StmtKind::ValueLeaf
                    }
                    _ => StmtKind::Container,
                },
                "login" => {
                    if parent.len() == 2 {
                        match low.as_str() {
                            "announcement" | "message" => StmtKind::ValueLeaf,
                            _ => StmtKind::Container,
                        }
                    } else if p_last == "class" && parent.len() >= 5 {
                        StmtKind::FlagLeaf
                    } else {
                        match low.as_str() {
                            "class" | "full-name" | "uid" => StmtKind::ValueLeaf,
                            _ => StmtKind::Container,
                        }
                    }
                }
                "services" => {
                    if parent.len() == 2 {
                        match low.as_str() {
                            "finger" | "ftp" | "netconf" | "tftp-server" | "xnm-clear-text"
                            | "xnm-ssl" => StmtKind::FlagLeaf,
                            _ => StmtKind::Container,
                        }
                    } else if p_last == "root-login"
                        || p_last == "web-management"
                        || p_last == "rest"
                        || p_last == "webapi"
                        || (p_last == "dns" && low == "dns-proxy")
                    {
                        StmtKind::FlagLeaf
                    } else if p_last == "ssh" || p_last == "telnet" {
                        StmtKind::ValueLeaf
                    } else {
                        StmtKind::Container
                    }
                }
                "syslog" if p_last == "archive" => StmtKind::ValueLeaf,
                "ntp" if parent.len() == 2 => match low.as_str() {
                    "boot-server" | "peer" | "server" | "source-address" => StmtKind::ValueLeaf,
                    _ => StmtKind::Container,
                },
                _ => StmtKind::Container,
            }
        }
        "interfaces" => {
            if parent.len() == 1 {
                return StmtKind::Container;
            }
            if parent.len() == 2 {
                return match low.as_str() {
                    "description" | "mac" | "mtu" | "native-vlan-id" => StmtKind::ValueLeaf,
                    "flexible-vlan-tagging" | "vlan-tagging" => StmtKind::FlagLeaf,
                    _ => StmtKind::Container,
                };
            }
            if parent.len() == 3 && (p_last == "ether-options" || p_last == "gigether-options") {
                return StmtKind::ValueLeaf;
            }
            if parent.len() == 4
                && (parent[2].eq_ignore_ascii_case("ether-options")
                    || parent[2].eq_ignore_ascii_case("gigether-options"))
            {
                return StmtKind::FlagLeaf;
            }
            if parent.len() == 4 && parent[2].eq_ignore_ascii_case("unit") {
                return match low.as_str() {
                    "arp-resp" | "description" | "vlan-id" => StmtKind::ValueLeaf,
                    "proxy-arp" => StmtKind::FlagLeaf,
                    _ => StmtKind::Container,
                };
            }
            if p_last == "arp-resp" {
                return StmtKind::FlagLeaf;
            }
            if p_last == "filter" {
                return StmtKind::ValueLeaf;
            }
            if p_last == "input" || p_last == "output" {
                return StmtKind::FlagLeaf;
            }
            if parent.len() >= 2 && parent[parent.len() - 2].eq_ignore_ascii_case("vrrp-group") {
                return match low.as_str() {
                    "accept-data" | "no-preempt" | "preempt" => StmtKind::FlagLeaf,
                    "track" => StmtKind::Container,
                    _ => StmtKind::ValueLeaf,
                };
            }
            if p_last == "aggregated-ether-options" {
                return match low.as_str() {
                    "minimum-links" | "link-speed" => StmtKind::ValueLeaf,
                    _ => StmtKind::Container,
                };
            }
            if p_last == "lacp" && parent.iter().any(|s| s == "aggregated-ether-options") {
                return match low.as_str() {
                    "active" | "passive" => StmtKind::FlagLeaf,
                    "periodic" => StmtKind::ValueLeaf,
                    _ => StmtKind::Container,
                };
            }
            if p_last == "periodic" && parent.iter().any(|s| s == "aggregated-ether-options") {
                return StmtKind::FlagLeaf;
            }
            if matches!(p_last.as_str(), "inet" | "inet6") && low == "rpf-check" {
                return StmtKind::FlagLeaf;
            }
            if matches!(p_last.as_str(), "inet" | "inet6") && low == "mtu" {
                return StmtKind::ValueLeaf;
            }
            if p_last == "ethernet-switching" {
                return match low.as_str() {
                    "interface-mode" | "port-mode" | "native-vlan-id" => StmtKind::ValueLeaf,
                    _ => StmtKind::Container,
                };
            }
            if p_last == "interface-mode" || p_last == "port-mode" || p_last == "native-vlan-id" {
                return StmtKind::FlagLeaf;
            }
            if p_last == "vlan"
                && parent
                    .get(parent.len().saturating_sub(2))
                    .is_some_and(|s| s.eq_ignore_ascii_case("ethernet-switching"))
            {
                return StmtKind::ValueLeaf;
            }
            if p_last == "members" || p_last == "mpls" {
                return StmtKind::FlagLeaf;
            }
            StmtKind::Container
        }
        "vlans" => {
            if parent.len() == 2 {
                return match low.as_str() {
                    "description" | "interface" | "l3-interface" | "vlan-id" | "vlan-id-list"
                    | "vlan-range" => StmtKind::ValueLeaf,
                    "no-mac-learning" => StmtKind::FlagLeaf,
                    _ => StmtKind::Container,
                };
            }
            StmtKind::Container
        }
        "switch-options" => {
            if parent.len() == 3 && low == "interface-mac-limit" {
                return StmtKind::ValueLeaf;
            }
            if p_last == "packet-action" {
                return StmtKind::FlagLeaf;
            }
            if parent.len() >= 2
                && parent[1] == "voip"
                && (low == "vlan" || low == "forwarding-class")
            {
                return StmtKind::ValueLeaf;
            }
            StmtKind::Container
        }
        "snmp" => {
            if parent.len() == 1 && matches!(low.as_str(), "location" | "contact" | "description") {
                return StmtKind::ValueLeaf;
            }
            if parent.len() == 3 && parent[1] == "community" {
                return StmtKind::ValueLeaf;
            }
            if p_last == "authorization" {
                return StmtKind::FlagLeaf;
            }
            StmtKind::Container
        }
        "ethernet-switching-options" => {
            if p_last == "action" {
                return StmtKind::FlagLeaf;
            }
            match low.as_str() {
                "allowed-mac" | "static-mac" | "mac-limit" | "bandwidth" | "vlan"
                | "forwarding-class" => StmtKind::ValueLeaf,
                "drop" => StmtKind::FlagLeaf,
                _ => StmtKind::Container,
            }
        }
        "poe" => match low.as_str() {
            "maximum-power" | "priority" | "interval" => StmtKind::ValueLeaf,
            "disable" => StmtKind::FlagLeaf,
            _ => StmtKind::Container,
        },
        "chassis" => {
            if low == "device-count" {
                StmtKind::ValueLeaf
            } else {
                StmtKind::Container
            }
        }
        "forwarding-options" => {
            if parent.len() == 4
                && (low == "active-server-group" || low == "interface")
            {
                StmtKind::ValueLeaf
            } else {
                StmtKind::Container
            }
        }
        "routing-options" => {
            if parent.len() == 1 {
                return match low.as_str() {
                    "autonomous-system" | "router-id" | "instance-import" | "instance-export" => {
                        StmtKind::ValueLeaf
                    }
                    _ => StmtKind::Container,
                };
            }
            if p_last == "forwarding-table" && low == "export" {
                return StmtKind::ValueLeaf;
            }
            if p_last == "static" && low == "rib-group" {
                return StmtKind::ValueLeaf;
            }
            if parent.len() == 3
                && parent[1].eq_ignore_ascii_case("interface-routes")
                && parent[2].eq_ignore_ascii_case("rib-group")
                && matches!(low.as_str(), "inet" | "inet6")
            {
                return StmtKind::ValueLeaf;
            }
            if parent.len() >= 3 && parent[1].eq_ignore_ascii_case("rib-groups") {
                if parent.len() == 3 {
                    return match low.as_str() {
                        "import-rib" | "export-rib" | "import-policy" => StmtKind::ValueLeaf,
                        _ => StmtKind::Container,
                    };
                }
                if p_last == "import-rib" || p_last == "export-rib" {
                    return StmtKind::FlagLeaf;
                }
            }
            if p_last == "next-table" {
                return StmtKind::FlagLeaf;
            }
            if p_last == "as-path" {
                return match low.as_str() {
                    "atomic-aggregate" => StmtKind::FlagLeaf,
                    "path" | "origin" => StmtKind::ValueLeaf,
                    _ => StmtKind::FlagLeaf,
                };
            }
            if p_last == "origin" {
                return StmtKind::FlagLeaf;
            }
            if parent.len() >= 3
                && (parent[parent.len() - 2].eq_ignore_ascii_case("route")
                    || p_last == "defaults")
            {
                return match low.as_str() {
                    "discard" | "reject" | "resolve" | "no-readvertise" | "active" | "passive"
                    | "brief" | "full" => StmtKind::FlagLeaf,
                    "next-hop" | "preference" | "qualified-next-hop" | "metric" | "tag"
                    | "next-table" | "policy" | "community" => StmtKind::ValueLeaf,
                    _ => StmtKind::Container,
                };
            }
            if parent.len() >= 4
                && parent[parent.len() - 2].eq_ignore_ascii_case("qualified-next-hop")
            {
                return if low == "resolve" {
                    StmtKind::FlagLeaf
                } else {
                    StmtKind::ValueLeaf
                };
            }
            StmtKind::Container
        }
        "routing-instances" => {
            if parent.len() == 2 {
                return match low.as_str() {
                    "instance-type" | "interface" | "route-distinguisher" | "vrf-target" => {
                        StmtKind::ValueLeaf
                    }
                    _ => StmtKind::Container,
                };
            }
            if p_last == "instance-type" {
                return StmtKind::FlagLeaf;
            }
            if p_last == "vrf-target" && (low == "import" || low == "export") {
                return StmtKind::ValueLeaf;
            }
            StmtKind::Container
        }
        "firewall" => {
            if p_last == "from" {
                return match low.as_str() {
                    "tcp-established" | "tcp-initial" => StmtKind::FlagLeaf,
                    _ => StmtKind::ValueLeaf,
                };
            }
            if p_last == "then" {
                return match low.as_str() {
                    "accept" | "discard" | "reject" | "packet-mode" | "log" | "syslog"
                    | "sample" => StmtKind::FlagLeaf,
                    "count" | "policer" | "routing-instance" | "dscp" | "forwarding-class"
                    | "loss-priority" => StmtKind::ValueLeaf,
                    _ => StmtKind::Container,
                };
            }
            if p_last == "next" {
                return StmtKind::FlagLeaf;
            }
            if p_last == "if-exceeding" {
                return StmtKind::ValueLeaf;
            }
            StmtKind::Container
        }
        "policy-options" => {
            if p_last == "from" {
                return StmtKind::ValueLeaf;
            }
            if p_last == "then" {
                return match low.as_str() {
                    "accept" | "reject" => StmtKind::FlagLeaf,
                    "local-preference" | "metric" | "next-hop" | "as-path-prepend"
                    | "preference" | "tag" | "origin" => StmtKind::ValueLeaf,
                    _ => StmtKind::Container,
                };
            }
            if p_last == "load-balance" || p_last == "next" || p_last == "origin" {
                return StmtKind::FlagLeaf;
            }
            if p_last == "external" && low == "type" {
                return StmtKind::ValueLeaf;
            }
            if p_last == "community" && parent.iter().any(|s| s == "then") {
                return StmtKind::ValueLeaf;
            }
            if p_last == "protocol" || p_last == "prefix-list" || p_last == "instance" {
                return StmtKind::FlagLeaf;
            }
            if parent.len() >= 2
                && parent[1].eq_ignore_ascii_case("community")
                && low == "members"
            {
                return StmtKind::ValueLeaf;
            }
            StmtKind::Container
        }
        "protocols" => {
            if p_last == "rstp" || p_last == "stp" || p_last == "mstp" {
                return match low.as_str() {
                    "bridge-priority" | "forward-delay" | "hello-time" | "max-age"
                    | "configuration-name" | "revision-level" => StmtKind::ValueLeaf,
                    _ => StmtKind::Container,
                };
            }
            if parent.len() == 4
                && matches!(
                    parent[1].to_ascii_lowercase().as_str(),
                    "rstp" | "stp" | "mstp"
                )
                && parent[2].eq_ignore_ascii_case("interface")
            {
                return match low.as_str() {
                    "cost" | "priority" => StmtKind::ValueLeaf,
                    "edge" | "no-root-port" => StmtKind::FlagLeaf,
                    _ => StmtKind::Container,
                };
            }
            if p_last == "lldp" {
                return match low.as_str() {
                    "advertisement-interval" | "hold-multiplier" => StmtKind::ValueLeaf,
                    _ => StmtKind::Container,
                };
            }
            if p_last == "ospf" || p_last == "ospf3" {
                return match low.as_str() {
                    "export" | "external-preference" | "import" | "preference"
                    | "reference-bandwidth" | "rib-group" => StmtKind::ValueLeaf,
                    _ => StmtKind::Container,
                };
            }
            if parent.len() == 6
                && matches!(parent[1].to_ascii_lowercase().as_str(), "ospf" | "ospf3")
                && parent[2].eq_ignore_ascii_case("area")
                && parent[4].eq_ignore_ascii_case("interface")
            {
                return match low.as_str() {
                    "metric" | "priority" | "hello-interval" | "dead-interval"
                    | "interface-type" => StmtKind::ValueLeaf,
                    "mtu-ignore" | "passive" => StmtKind::FlagLeaf,
                    _ => StmtKind::Container,
                };
            }
            if p_last == "stub" || p_last == "nssa" || p_last == "default-lsa" {
                return match low.as_str() {
                    "no-summaries" | "type-7" => StmtKind::FlagLeaf,
                    "default-metric" => StmtKind::ValueLeaf,
                    _ => StmtKind::Container,
                };
            }
            if parent.len() == 6
                && matches!(parent[1].to_ascii_lowercase().as_str(), "ospf" | "ospf3")
                && parent[2].eq_ignore_ascii_case("area")
                && parent[4].eq_ignore_ascii_case("area-range")
            {
                return match low.as_str() {
                    "restrict" => StmtKind::FlagLeaf,
                    "override-metric" => StmtKind::ValueLeaf,
                    _ => StmtKind::Container,
                };
            }
            if p_last == "interface-type" && parent.iter().any(|s| s == "ospf" || s == "ospf3") {
                return StmtKind::FlagLeaf;
            }
            if p_last == "bgp" {
                return match low.as_str() {
                    "cluster" | "export" | "import" | "local-address" | "local-as" | "loops"
                    | "peer-as" | "rib-group" => StmtKind::ValueLeaf,
                    _ => StmtKind::Container,
                };
            }
            if p_last == "unicast" && low == "rib-group" {
                return StmtKind::ValueLeaf;
            }
            if p_last == "local-as"
                || (parent.len() >= 2 && parent[parent.len() - 2].eq_ignore_ascii_case("local-as"))
            {
                return match low.as_str() {
                    "alias" | "no-prepend-global-as" | "private" => StmtKind::FlagLeaf,
                    "loops" => StmtKind::ValueLeaf,
                    _ => StmtKind::Container,
                };
            }
            if parent.len() == 4
                && parent[1].eq_ignore_ascii_case("bgp")
                && parent[2].eq_ignore_ascii_case("group")
            {
                return match low.as_str() {
                    "as-override" => StmtKind::FlagLeaf,
                    "cluster" | "export" | "import" | "local-address" | "local-as" | "loops"
                    | "peer-as" | "rib-group" | "type" => StmtKind::ValueLeaf,
                    _ => StmtKind::Container,
                };
            }
            if p_last == "multihop" {
                return match low.as_str() {
                    "no-nexthop-change" => StmtKind::FlagLeaf,
                    "ttl" => StmtKind::ValueLeaf,
                    _ => StmtKind::Container,
                };
            }
            if p_last == "labeled-unicast" && low == "explicit-null" {
                return StmtKind::FlagLeaf;
            }
            if p_last == "multipath"
                || p_last == "type"
                || p_last == "evpn"
                || p_last == "inet"
                || p_last == "inet-vpn"
                || p_last == "inet6"
                || p_last == "inet6-vpn"
            {
                return StmtKind::FlagLeaf;
            }
            if parent.len() == 6
                && parent[1].eq_ignore_ascii_case("bgp")
                && parent[4].eq_ignore_ascii_case("neighbor")
            {
                return match low.as_str() {
                    "as-override" => StmtKind::FlagLeaf,
                    "family" | "multihop" | "multipath" => StmtKind::Container,
                    _ => StmtKind::ValueLeaf,
                };
            }
            if p_last == "isis" {
                return match low.as_str() {
                    "no-ipv6-unicast" | "overload" => StmtKind::FlagLeaf,
                    "export" | "rib-group" => StmtKind::ValueLeaf,
                    _ => StmtKind::Container,
                };
            }
            if parent.len() == 4
                && parent[1].eq_ignore_ascii_case("isis")
                && parent[2].eq_ignore_ascii_case("level")
            {
                return match low.as_str() {
                    "wide-metrics-only" => StmtKind::FlagLeaf,
                    _ => StmtKind::Container,
                };
            }
            if parent.len() == 4
                && parent[1].eq_ignore_ascii_case("isis")
                && parent[2].eq_ignore_ascii_case("interface")
            {
                return match low.as_str() {
                    "passive" | "point-to-point" => StmtKind::FlagLeaf,
                    "metric" => StmtKind::ValueLeaf,
                    _ => StmtKind::Container,
                };
            }
            if parent.len() == 6
                && parent[1].eq_ignore_ascii_case("isis")
                && parent[2].eq_ignore_ascii_case("interface")
                && parent[4].eq_ignore_ascii_case("level")
            {
                return match low.as_str() {
                    "metric" | "priority" => StmtKind::ValueLeaf,
                    _ => StmtKind::Container,
                };
            }
            if p_last == "rip" {
                return match low.as_str() {
                    "export" | "import" | "metric-in" | "rib-group" | "update-interval" => {
                        StmtKind::ValueLeaf
                    }
                    _ => StmtKind::Container,
                };
            }
            if parent.len() == 4
                && parent[1].eq_ignore_ascii_case("rip")
                && parent[2].eq_ignore_ascii_case("group")
            {
                return StmtKind::ValueLeaf;
            }
            if (p_last == "ldp" || p_last == "mpls") && low == "interface" {
                return StmtKind::ValueLeaf;
            }
            if p_last == "ldp" && low == "transport-address" {
                return StmtKind::ValueLeaf;
            }
            if p_last == "transport-address" {
                return StmtKind::FlagLeaf;
            }
            if p_last == "mpls"
                && matches!(
                    low.as_str(),
                    "no-propagate-ttl" | "icmp-tunneling" | "ipv6-tunneling"
                )
            {
                return StmtKind::FlagLeaf;
            }
            if parent.len() == 4
                && parent[1].eq_ignore_ascii_case("mpls")
                && parent[2].eq_ignore_ascii_case("label-switched-path")
            {
                return match low.as_str() {
                    "no-cspf" => StmtKind::FlagLeaf,
                    "bandwidth" | "primary" | "secondary" | "to" => StmtKind::ValueLeaf,
                    _ => StmtKind::Container,
                };
            }
            if parent.len() == 5
                && parent[1].eq_ignore_ascii_case("mpls")
                && parent[2].eq_ignore_ascii_case("path")
            {
                return match low.as_str() {
                    "loose" | "strict" => StmtKind::FlagLeaf,
                    _ => StmtKind::Container,
                };
            }
            if parent.len() == 4
                && parent[1].eq_ignore_ascii_case("router-advertisement")
                && parent[2].eq_ignore_ascii_case("interface")
            {
                return match low.as_str() {
                    "managed-configuration" | "other-stateful-configuration" => StmtKind::FlagLeaf,
                    "prefix"
                    | "default-lifetime"
                    | "max-advertisement-interval"
                    | "min-advertisement-interval" => StmtKind::ValueLeaf,
                    _ => StmtKind::Container,
                };
            }
            if parent.len() == 4
                && parent[1].eq_ignore_ascii_case("lacp")
                && parent[2].eq_ignore_ascii_case("interface")
            {
                return match low.as_str() {
                    "force-up" => StmtKind::FlagLeaf,
                    "periodic" | "system-priority" => StmtKind::ValueLeaf,
                    _ => StmtKind::Container,
                };
            }
            StmtKind::Container
        }
        "applications" => {
            if parent.len() == 3 || (parent.len() == 5 && parent[3].eq_ignore_ascii_case("term")) {
                return match low.as_str() {
                    "term" => StmtKind::Container,
                    _ => StmtKind::ValueLeaf,
                };
            }
            if parent.len() == 3 && parent[1].eq_ignore_ascii_case("application-set") {
                return StmtKind::ValueLeaf;
            }
            StmtKind::Container
        }
        "security" => {
            if p_last == "default-policy" || p_last == "mode" {
                return StmtKind::FlagLeaf;
            }
            if p_last == "match" {
                return StmtKind::ValueLeaf;
            }
            if p_last == "then" {
                return match low.as_str() {
                    "permit" | "deny" | "reject" => StmtKind::FlagLeaf,
                    "count" => StmtKind::ValueLeaf,
                    _ => StmtKind::Container,
                };
            }
            if p_last == "natv6v4" || p_last == "flag" {
                return StmtKind::FlagLeaf;
            }
            if p_last == "log" || p_last == "system-services" || p_last == "protocols" {
                return StmtKind::FlagLeaf;
            }
            if low == "description" || low == "tcp-rst" {
                return if low == "tcp-rst" {
                    StmtKind::FlagLeaf
                } else {
                    StmtKind::ValueLeaf
                };
            }
            if p_last == "source-nat" || p_last == "destination-nat" {
                return match low.as_str() {
                    "interface" | "off" => StmtKind::FlagLeaf,
                    _ => StmtKind::ValueLeaf,
                };
            }
            if p_last == "static-nat" {
                return StmtKind::ValueLeaf;
            }
            if p_last == "tunnel" {
                return StmtKind::ValueLeaf;
            }
            if matches!(low.as_str(), "range-address" | "wildcard-address") {
                return StmtKind::ValueLeaf;
            }
            if parent.len() == 4
                && parent[1].eq_ignore_ascii_case("zones")
                && (parent[2].eq_ignore_ascii_case("security-zone")
                    || parent[2].eq_ignore_ascii_case("functional-zone"))
                && low == "screen"
            {
                return StmtKind::ValueLeaf;
            }
            if parent.len() == 4
                && parent[1].eq_ignore_ascii_case("ike")
                && matches!(
                    parent[2].to_ascii_lowercase().as_str(),
                    "proposal" | "policy" | "gateway"
                )
            {
                return match low.as_str() {
                    "no-nat-traversal" => StmtKind::FlagLeaf,
                    "dead-peer-detection" | "local-identity" | "remote-identity" => {
                        StmtKind::Container
                    }
                    _ => StmtKind::ValueLeaf,
                };
            }
            if p_last == "dead-peer-detection" {
                return match low.as_str() {
                    "always-send" | "optimized" | "probe-idle-tunnel" => StmtKind::FlagLeaf,
                    _ => StmtKind::ValueLeaf,
                };
            }
            if p_last == "local-identity" || p_last == "remote-identity" {
                return StmtKind::ValueLeaf;
            }
            if parent.len() == 4
                && parent[1].eq_ignore_ascii_case("ipsec")
                && matches!(parent[2].to_ascii_lowercase().as_str(), "proposal" | "policy")
                && low != "perfect-forward-secrecy"
            {
                return StmtKind::ValueLeaf;
            }
            if parent.len() == 4
                && parent[1].eq_ignore_ascii_case("ipsec")
                && parent[2].eq_ignore_ascii_case("vpn")
                && matches!(low.as_str(), "bind-interface" | "establish-tunnels")
            {
                return StmtKind::ValueLeaf;
            }
            if parent.len() == 6
                && parent[1].eq_ignore_ascii_case("ipsec")
                && parent[4].eq_ignore_ascii_case("traffic-selector")
            {
                return StmtKind::ValueLeaf;
            }
            if p_last == "port" && parent.iter().any(|s| s == "pool") {
                return StmtKind::FlagLeaf;
            }
            if parent.len() == 5
                && parent[1].eq_ignore_ascii_case("ipsec")
                && parent[4].eq_ignore_ascii_case("ike")
            {
                return match low.as_str() {
                    "no-anti-replay" => StmtKind::FlagLeaf,
                    "proxy-identity" => StmtKind::Container,
                    _ => StmtKind::ValueLeaf,
                };
            }
            if p_last == "proxy-identity" {
                return StmtKind::ValueLeaf;
            }
            if p_last == "service" && parent.iter().any(|s| s.eq_ignore_ascii_case("proxy-identity"))
            {
                return StmtKind::FlagLeaf;
            }
            if p_last == "flow" {
                return match low.as_str() {
                    "allow-dns-reply" | "allow-embedded-icmp" => StmtKind::FlagLeaf,
                    "route-change-timeout" | "syn-flood-protection-mode" => StmtKind::ValueLeaf,
                    _ => StmtKind::Container,
                };
            }
            if p_last == "all-tcp" || p_last == "ipsec-vpn" {
                return StmtKind::ValueLeaf;
            }
            if p_last == "aging" || p_last == "tcp-session" {
                return if low == "no-sequence-check" || low == "strict-syn-check" {
                    StmtKind::FlagLeaf
                } else {
                    StmtKind::ValueLeaf
                };
            }
            if parent.len() == 4 && parent[1].eq_ignore_ascii_case("screen") {
                return if low == "alarm-without-drop" {
                    StmtKind::FlagLeaf
                } else if low == "description" {
                    StmtKind::ValueLeaf
                } else {
                    StmtKind::Container
                };
            }
            if p_last == "alarms" {
                return StmtKind::Container;
            }
            if parent.len() == 4
                && parent[1].eq_ignore_ascii_case("address-book")
                && parent[3].eq_ignore_ascii_case("address-set")
            {
                return StmtKind::ValueLeaf;
            }
            StmtKind::Container
        }
        "access" => {
            if parent.len() == 6 && low == "network" {
                StmtKind::ValueLeaf
            } else {
                StmtKind::Container
            }
        }
        _ => StmtKind::Container,
    }
}

/// Validate and canonicalize an `edit` hierarchy traversal starting at `base_edit_path`.
///
/// - Resolves unambiguous case-insensitive prefixes for literal keywords.
/// - Rejects ambiguous prefixes.
/// - Rejects leaf statements (both value-requiring and valueless flags) with
///   `error: '<tok>' is a leaf statement; use 'set <tok> ...' instead of 'edit'`.
/// - Rejects invalid container keywords while permitting dynamic `<name>`/`<unit>`/`<ip>` keys.
pub fn validate_edit_path(
    dev: &Device,
    base_edit_path: &[String],
    extra: &[String],
) -> Result<Vec<String>, String> {
    let mut path: Vec<String> = base_edit_path.to_vec();
    for raw_tok in extra {
        let cands = config_hierarchy_candidates(dev, &path);
        let real_cands: Vec<(String, String)> = cands
            .into_iter()
            .filter(|(k, _)| k != "[Enter]")
            .collect();
        let literal_cands: Vec<&(String, String)> = real_cands
            .iter()
            .filter(|(k, _)| !k.starts_with('<') && !k.starts_with('['))
            .collect();
        let dyn_cands: Vec<&str> = real_cands
            .iter()
            .filter(|(k, _)| k.starts_with('<'))
            .map(|(k, _)| k.as_str())
            .collect();
        let has_dynamic = !dyn_cands.is_empty();

        // 1. Exact case-insensitive literal match
        if let Some((canon, _)) = literal_cands
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(raw_tok))
        {
            if matches!(
                classify_stmt(&path, canon),
                StmtKind::ValueLeaf | StmtKind::FlagLeaf
            ) {
                return Err(format!(
                    "error: '{canon}' is a leaf statement; use 'set {canon} ...' instead of 'edit'"
                ));
            }
            path.push(canon.clone());
            continue;
        }

        // 2. Allow `ae<N>` aggregated ethernet interfaces under `interfaces` even before created
        if path.len() == 1 && path[0].eq_ignore_ascii_case("interfaces") {
            let low = raw_tok.to_ascii_lowercase();
            if let Some(num) = low.strip_prefix("ae") {
                if !num.is_empty() && num.chars().all(|c| c.is_ascii_digit()) {
                    path.push(low);
                    continue;
                }
            }
        }

        // 3. Unambiguous prefix resolution when no dynamic placeholder applies
        let prefix_matches: Vec<&str> = literal_cands
            .iter()
            .filter(|(k, _)| matches_prefix(raw_tok, k))
            .map(|(k, _)| k.as_str())
            .collect();

        if !has_dynamic {
            if prefix_matches.len() == 1 {
                let canon = prefix_matches[0];
                if matches!(
                    classify_stmt(&path, canon),
                    StmtKind::ValueLeaf | StmtKind::FlagLeaf
                ) {
                    return Err(format!(
                        "error: '{canon}' is a leaf statement; use 'set {canon} ...' instead of 'edit'"
                    ));
                }
                path.push(canon.to_string());
                continue;
            }
            if prefix_matches.len() > 1 {
                return Err(format!(
                    "error: '{raw_tok}' is ambiguous: {}",
                    prefix_matches.join(", ")
                ));
            }
            return Err(format!("error: unknown edit target '{raw_tok}'"));
        }

        // 4. Dynamic key allowed — check strict numeric bounds for unit/group placeholders
        if dyn_cands.len() == 1 && dyn_cands[0] == "<0..16385>" {
            match raw_tok.parse::<u32>() {
                Ok(u) if u <= 16385 => {
                    path.push(raw_tok.clone());
                    continue;
                }
                _ => {
                    return Err(format!(
                        "error: invalid unit number '{raw_tok}' (expected 0..16385)"
                    ));
                }
            }
        }
        if dyn_cands.len() == 1 && dyn_cands[0] == "<0..255>" {
            match raw_tok.parse::<u32>() {
                Ok(n) if n <= 255 => {
                    path.push(raw_tok.clone());
                    continue;
                }
                _ => {
                    return Err(format!(
                        "error: invalid value '{raw_tok}' (expected 0..255)"
                    ));
                }
            }
        }

        path.push(raw_tok.clone());
    }
    Ok(path)
}

fn config_hierarchy_candidates(dev: &Device, rel: &[String]) -> Vec<(String, String)> {
    let is_switch = dev.kind.supports_ethernet_switching();
    let is_l3 = dev.kind.is_l3_capable();
    let is_legacy = dev.kind.is_switch() && dev.os_mode == SwitchOsMode::Legacy;
    let is_els = is_switch && dev.os_mode == SwitchOsMode::Els;

    // 1. Top level [edit]
    if rel.is_empty() {
        let mut opts = vec![
            opt("chassis", "Chassis configuration"),
            opt("groups", "Configuration groups"),
            opt("interfaces", "Interface configuration"),
            opt("protocols", "Routing and L2 protocol configuration"),
            opt("routing-options", "Protocol-independent routing option configuration"),
            opt("snmp", "Simple Network Management Protocol configuration"),
            opt("system", "System parameters"),
        ];
        if is_l3 {
            opts.extend([
                opt("access", "Access profile / DHCP address-assignment configuration"),
                opt("applications", "Define applications by protocol characteristics"),
                opt("firewall", "Stateless firewall filter configuration"),
                opt("forwarding-options", "Forwarding and DHCP relay options"),
                opt("policy-options", "Routing policy configuration"),
                opt("routing-instances", "Virtual router and VRF instances"),
            ]);
        }
        if dev.kind == DeviceKind::Srx {
            opts.push(opt(
                "security",
                "Security zones, policies, NAT, flow, screen, IKE/IPsec",
            ));
        }
        if is_switch {
            opts.push(opt("vlans", "VLAN configuration"));
            if dev.kind.is_switch() {
                opts.push(opt("poe", "Power-over-Ethernet options"));
            }
            if is_legacy {
                opts.push(opt(
                    "ethernet-switching-options",
                    "Ethernet-switching configuration options",
                ));
            } else if is_els {
                opts.push(opt("switch-options", "Switch options (ELS)"));
            }
        }
        opts.sort_by(|a, b| a.0.cmp(&b.0));
        return opts;
    }

    match rel[0].to_ascii_lowercase().as_str() {
        "system" => system_candidates(rel),
        "snmp" => snmp_candidates(rel),
        "vlans" if is_switch => vlans_candidates(dev, rel, is_legacy, is_l3),
        "interfaces" => interfaces_candidates(dev, rel, is_switch, is_l3, is_legacy, is_els),
        "ethernet-switching-options" if is_legacy => eth_sw_opts_candidates(dev, rel),
        "switch-options" if is_els => switch_options_candidates(dev, rel),
        "protocols" => protocols_candidates(dev, rel, is_switch, is_l3),
        "chassis" => chassis_candidates(rel),
        "poe" if dev.kind.is_switch() => poe_candidates(dev, rel),
        "routing-options" => routing_options_candidates(dev, rel, is_l3),
        "firewall" if is_l3 => firewall_candidates(rel),
        "policy-options" if is_l3 => policy_options_candidates(dev, rel),
        "routing-instances" if is_l3 => routing_instances_candidates(dev, rel, is_switch, is_l3),
        "security" if dev.kind == DeviceKind::Srx => security_candidates(dev, rel),
        "applications" if is_l3 => applications_candidates(dev, rel),
        "access" if is_l3 => access_candidates(rel),
        "forwarding-options" if is_l3 => forwarding_options_candidates(dev, rel),
        "groups" => groups_candidates(dev, rel),
        "apply-groups" | "apply-groups-except" if rel.len() == 1 => {
            let mut v = Vec::new();
            if let Some(j) = &dev.junos {
                if let Some(g) = j.candidate.children.get("groups") {
                    for k in g.children.keys() {
                        v.push(opt(k, "Configured configuration group"));
                    }
                }
            }
            v.push(opt("<group-name>", "Configuration group name"));
            v
        }
        _ => Vec::new(),
    }
}

fn snmp_candidates(rel: &[String]) -> Vec<(String, String)> {
    if rel.len() == 1 {
        return vec![
            opt("community", "Configure a community string"),
            opt("contact", "Contact information for administrator"),
            opt("description", "System description"),
            opt("location", "Physical location of system"),
        ];
    }
    match rel[1].as_str() {
        "location" | "contact" | "description" if rel.len() == 2 => {
            vec![opt("<string>", "SNMP text string")]
        }
        "community" => {
            if rel.len() == 2 {
                vec![opt("<community-name>", "SNMP community string")]
            } else if rel.len() == 3 {
                vec![
                    opt("authorization", "Authorization type (read-only | read-write)"),
                    opt("clients", "List of source address prefixes allowed"),
                ]
            } else if rel.len() == 4 && rel[3] == "authorization" {
                vec![
                    opt("read-only", "Allow read-only access"),
                    opt("read-write", "Allow read-write access"),
                ]
            } else if rel.len() == 4 && rel[3] == "clients" {
                vec![opt("<ip/prefix>", "Allowed SNMP client CIDR")]
            } else {
                Vec::new()
            }
        }
        _ => Vec::new(),
    }
}

fn groups_candidates(dev: &Device, rel: &[String]) -> Vec<(String, String)> {
    if rel.len() == 1 {
        let mut v = Vec::new();
        if let Some(j) = &dev.junos {
            if let Some(g) = j.candidate.children.get("groups") {
                for k in g.children.keys() {
                    v.push(opt(k, "Configured configuration group"));
                }
            }
        }
        v.push(opt("<group-name>", "Configuration group name"));
        return v;
    }
    config_hierarchy_candidates(dev, &rel[2..])
}

fn switch_options_candidates(dev: &Device, rel: &[String]) -> Vec<(String, String)> {
    if rel.len() == 1 {
        return vec![
            opt("interface", "Configure switch options on an interface"),
            opt("voip", "Voice-over-IP configuration"),
        ];
    }
    if rel[1] == "voip" {
        if rel.len() == 2 {
            return vec![opt("interface", "Enable voice over IP on this port")];
        }
        if rel.len() == 3 && rel[2] == "interface" {
            return all_and_phys_ifs(dev);
        }
        if rel.len() == 4 && rel[2] == "interface" {
            return vec![
                opt("forwarding-class", "Forwarding class for VoIP traffic"),
                opt("vlan", "Voice VLAN name or ID"),
            ];
        }
        if rel.len() == 5 && rel[2] == "interface" && rel[4] == "vlan" {
            let mut v: Vec<_> = dev
                .vlans
                .values()
                .map(|vl| opt(&vl.name, &format!("VLAN {}", vl.vlan_id)))
                .collect();
            v.push(opt("<vlan-name>", "Voice VLAN name or ID"));
            return v;
        }
        if rel.len() == 5 && rel[2] == "interface" && rel[4] == "forwarding-class" {
            return vec![opt("<class-name>", "Forwarding class name")];
        }
        return Vec::new();
    }
    if rel.len() == 2 && rel[1] == "interface" {
        return all_and_phys_ifs(dev);
    }
    if rel.len() == 3 && rel[1] == "interface" {
        return vec![
            opt("allowed-mac", "Allowed MAC addresses on this interface"),
            opt("interface-mac-limit", "Maximum MAC addresses allowed (1..131071)"),
        ];
    }
    if rel.len() == 4 && rel[1] == "interface" && rel[3] == "allowed-mac" {
        return vec![opt("<mac-address>", "Allowed MAC address")];
    }
    if rel.len() == 4 && rel[1] == "interface" && rel[3] == "interface-mac-limit" {
        return vec![
            opt("<1..131071>", "MAC limit on this interface"),
            opt("packet-action", "Action when MAC limit is exceeded"),
        ];
    }
    if rel.len() == 5 && rel[1] == "interface" && rel[3] == "interface-mac-limit" {
        if rel[4] == "packet-action" {
            return vec![
                opt("drop", "Drop packets on MAC limit violation"),
                opt("log", "Log MAC limit violation"),
                opt("none", "No action on MAC limit violation"),
                opt("shutdown", "Shutdown interface on MAC limit violation"),
            ];
        }
        return vec![
            opt("[Enter]", "Apply interface MAC limit"),
            opt("packet-action", "Action when MAC limit is exceeded"),
        ];
    }
    if rel.len() == 6
        && rel[1] == "interface"
        && rel[3] == "interface-mac-limit"
        && rel[5] == "packet-action"
    {
        return vec![
            opt("drop", "Drop packets on MAC limit violation"),
            opt("log", "Log MAC limit violation"),
            opt("none", "No action on MAC limit violation"),
            opt("shutdown", "Shutdown interface on MAC limit violation"),
        ];
    }
    Vec::new()
}

fn forwarding_options_candidates(dev: &Device, rel: &[String]) -> Vec<(String, String)> {
    if rel.len() == 1 {
        return vec![opt("dhcp-relay", "DHCP relay agent configuration")];
    }
    if rel.len() == 2 && rel[1] == "dhcp-relay" {
        return vec![
            opt("group", "DHCP relay interface group"),
            opt("server-group", "DHCP server address group"),
        ];
    }
    if rel.len() == 3 && rel[1] == "dhcp-relay" && rel[2] == "server-group" {
        return vec![opt("<group-name>", "Server group name")];
    }
    if rel.len() == 4 && rel[1] == "dhcp-relay" && rel[2] == "server-group" {
        return vec![opt("<ip-address>", "DHCP server IPv4 address")];
    }
    if rel.len() == 3 && rel[1] == "dhcp-relay" && rel[2] == "group" {
        return vec![opt("<group-name>", "Relay interface group name")];
    }
    if rel.len() == 4 && rel[1] == "dhcp-relay" && rel[2] == "group" {
        return vec![
            opt("active-server-group", "Bind server-group to relay group"),
            opt("interface", "Interface listening for DHCP broadcasts"),
        ];
    }
    if rel.len() == 5
        && rel[1] == "dhcp-relay"
        && rel[2] == "group"
        && rel[4] == "active-server-group"
    {
        let mut v = Vec::new();
        if let Some(j) = &dev.junos {
            if let Some(sg) = j.candidate.get_path(&[
                "forwarding-options".into(),
                "dhcp-relay".into(),
                "server-group".into(),
            ]) {
                for k in sg.children.keys() {
                    v.push(opt(k, "Configured DHCP server group"));
                }
            }
        }
        v.push(opt("<server-group-name>", "DHCP server group name"));
        return v;
    }
    if rel.len() == 5 && rel[1] == "dhcp-relay" && rel[2] == "group" && rel[4] == "interface" {
        return dev
            .interfaces
            .keys()
            .filter(|k| *k != "lo0")
            .map(|k| opt(k, "Interface name"))
            .collect();
    }
    Vec::new()
}

fn system_candidates(rel: &[String]) -> Vec<(String, String)> {
    if rel.len() == 1 {
        return vec![
            opt("domain-name", "Domain name for this switch/router"),
            opt("host-name", "Hostname for this router/switch"),
            opt("login", "Names, login classes, and passwords for users"),
            opt("name-server", "DNS name servers"),
            opt("ntp", "Network Time Protocol services"),
            opt("root-authentication", "Authentication information for the root login"),
            opt("services", "System services"),
            opt("syslog", "System logging facility"),
            opt("time-zone", "Time zone name"),
        ];
    }
    match rel[1].as_str() {
        "host-name" if rel.len() == 2 => vec![opt("<hostname>", "System hostname")],
        "domain-name" if rel.len() == 2 => vec![opt("<domain>", "Domain name")],
        "name-server" if rel.len() == 2 => vec![opt("<ip-address>", "DNS server IPv4 address")],
        "time-zone" if rel.len() == 2 => vec![opt("<time-zone>", "e.g. UTC or Asia/Shanghai")],
        "root-authentication" if rel.len() == 2 => vec![
            opt("encrypted-password", "Encrypted password string"),
            opt("plain-text-password", "Prompt for plain text password"),
            opt("ssh-ecdsa", "Public key ECDSA"),
            opt("ssh-ed25519", "Public key ED25519"),
            opt("ssh-rsa", "Public key RSA"),
        ],
        "root-authentication"
            if rel.len() == 3
                && matches!(
                    rel[2].as_str(),
                    "encrypted-password" | "ssh-ecdsa" | "ssh-ed25519" | "ssh-rsa"
                ) =>
        {
            vec![opt("<string>", "Password hash or SSH public key")]
        }
        "login" => {
            if rel.len() == 2 {
                vec![
                    opt("announcement", "System announcement message"),
                    opt("class", "Login class"),
                    opt("message", "System login message"),
                    opt("retry-options", "Configure password retry options"),
                    opt("user", "Username"),
                ]
            } else if rel.len() == 3 && (rel[2] == "announcement" || rel[2] == "message") {
                vec![opt("<message>", "Quoted banner text")]
            } else if rel.len() == 3 && rel[2] == "class" {
                vec![opt("<class-name>", "Login class name")]
            } else if rel.len() == 3 && rel[2] == "retry-options" {
                vec![
                    opt("tries-before-disconnect", "Number of retries before disconnect"),
                    opt("minimum-time", "Minimum time between retries"),
                ]
            } else if rel.len() == 4
                && rel[2] == "retry-options"
                && (rel[3] == "tries-before-disconnect" || rel[3] == "minimum-time")
            {
                vec![opt("<number>", "Numeric value")]
            } else if rel.len() == 3 && rel[2] == "user" {
                vec![opt("<username>", "User account name")]
            } else if rel.len() == 4 && rel[2] == "user" {
                vec![
                    opt("authentication", "Authentication method"),
                    opt("class", "Login class (super-user | operator | read-only)"),
                    opt("full-name", "Full name"),
                    opt("uid", "User identifier (100..64000)"),
                ]
            } else if rel.len() == 5 && rel[2] == "user" && rel[4] == "authentication" {
                vec![
                    opt("encrypted-password", "Encrypted password string"),
                    opt("plain-text-password", "Prompt for plain text password"),
                    opt("ssh-rsa", "Public key RSA"),
                ]
            } else if rel.len() == 6
                && rel[2] == "user"
                && rel[4] == "authentication"
                && (rel[5] == "encrypted-password" || rel[5] == "ssh-rsa")
            {
                vec![opt("<string>", "Password hash or SSH public key")]
            } else if rel.len() == 5 && rel[2] == "user" && rel[4] == "full-name" {
                vec![opt("<full-name>", "User full name string")]
            } else if rel.len() == 5 && rel[2] == "user" && rel[4] == "uid" {
                vec![opt("<100..64000>", "User ID number")]
            } else if rel.len() == 5 && rel[2] == "user" && rel[4] == "class" {
                vec![
                    opt("operator", "Operator login class"),
                    opt("read-only", "Read-only login class"),
                    opt("super-user", "Super-user login class"),
                    opt("unauthorized", "Unauthorized login class"),
                ]
            } else {
                Vec::new()
            }
        }
        "services" => {
            if rel.len() == 2 {
                vec![
                    opt("dhcp-local-server", "Dynamic Host Configuration Protocol server"),
                    opt("dns", "Domain Name System services"),
                    opt("dynamic-dns", "Dynamic DNS client configuration"),
                    opt("finger", "Allow finger requests"),
                    opt("ftp", "Allow FTP file transfers"),
                    opt("netconf", "Allow NETCONF connections"),
                    opt("outbound-ssh", "Outbound SSH client configuration"),
                    opt("rest", "REST API configuration"),
                    opt("ssh", "Allow ssh access"),
                    opt("telnet", "Allow telnet login"),
                    opt("tftp-server", "Allow TFTP file transfers"),
                    opt("web-management", "Web management configuration"),
                    opt("webapi", "Web API service"),
                    opt("xnm-clear-text", "Allow JUNOScript clear-text connections"),
                    opt("xnm-ssl", "Allow JUNOScript SSL connections"),
                ]
            } else if rel.len() == 3 && rel[2] == "dhcp-local-server" {
                vec![opt("group", "DHCP local server interface group")]
            } else if rel.len() == 4 && rel[2] == "dhcp-local-server" && rel[3] == "group" {
                vec![opt("<group-name>", "DHCP local server group name")]
            } else if rel.len() == 5 && rel[2] == "dhcp-local-server" && rel[3] == "group" {
                vec![opt("interface", "Interface listening for DHCP requests")]
            } else if rel.len() == 6
                && rel[2] == "dhcp-local-server"
                && rel[3] == "group"
                && rel[5] == "interface"
            {
                vec![opt("<interface-name>", "Logical interface name (e.g. ge-0/0/0.0)")]
            } else if rel.len() == 3 && rel[2] == "dns" {
                vec![
                    opt("dns-proxy", "DNS proxy configuration"),
                    opt("forwarders", "DNS forwarder configuration"),
                ]
            } else if rel.len() == 4 && rel[2] == "dns" && rel[3] == "dns-proxy" {
                vec![opt("[Enter]", "Enable DNS proxy")]
            } else if rel.len() == 4 && rel[2] == "dns" && rel[3] == "forwarders" {
                vec![opt("<ip-address>", "Forwarder DNS server IP")]
            } else if rel.len() == 3 && rel[2] == "dynamic-dns" {
                vec![opt("client", "Dynamic DNS client name")]
            } else if rel.len() == 4 && rel[2] == "dynamic-dns" && rel[3] == "client" {
                vec![opt("<client-name>", "Dynamic DNS client profile name")]
            } else if rel.len() == 3 && rel[2] == "outbound-ssh" {
                vec![opt("client", "Outbound SSH client configuration")]
            } else if rel.len() == 4 && rel[2] == "outbound-ssh" && rel[3] == "client" {
                vec![opt("<client-name>", "Outbound SSH client name")]
            } else if rel.len() == 3 && rel[2] == "rest" {
                vec![
                    opt("http", "HTTP REST API access"),
                    opt("https", "HTTPS REST API access"),
                ]
            } else if rel.len() == 3 && rel[2] == "webapi" {
                vec![
                    opt("clear-text", "Unencrypted Web API access"),
                    opt("ssl", "SSL-encrypted Web API access"),
                ]
            } else if rel.len() == 3 && rel[2] == "ssh" {
                vec![
                    opt("protocol-version", "Allowed SSH protocol version (v2)"),
                    opt("root-login", "Configure root login via SSH"),
                ]
            } else if rel.len() == 4 && rel[2] == "ssh" && rel[3] == "protocol-version" {
                vec![opt("v2", "SSH protocol version 2")]
            } else if rel.len() == 4 && rel[2] == "ssh" && rel[3] == "root-login" {
                vec![
                    opt("allow", "Allow root login"),
                    opt("deny", "Deny root login"),
                    opt("deny-password", "Deny password-based root login"),
                ]
            } else if rel.len() == 3 && rel[2] == "web-management" {
                vec![
                    opt("http", "HTTP management"),
                    opt("https", "HTTPS management"),
                ]
            } else if rel.len() == 3 && rel[2] == "telnet" {
                vec![
                    opt("connection-limit", "Maximum number of connections"),
                    opt("rate-limit", "Maximum connections per minute"),
                ]
            } else if rel.len() == 4
                && rel[2] == "telnet"
                && (rel[3] == "connection-limit" || rel[3] == "rate-limit")
            {
                vec![opt("<number>", "Numeric limit")]
            } else {
                Vec::new()
            }
        }
        "ntp" if rel.len() == 2 => vec![
            opt("authentication-key", "Authentication key information"),
            opt("boot-server", "Server to query during boot sequence"),
            opt("peer", "Peer parameters"),
            opt("server", "Server parameters"),
            opt("source-address", "Source-Address parameters"),
        ],
        "ntp"
            if rel.len() == 3
                && (rel[2] == "server"
                    || rel[2] == "peer"
                    || rel[2] == "boot-server"
                    || rel[2] == "source-address") =>
        {
            vec![opt("<address>", "NTP server IP address or hostname")]
        }
        "ntp" if rel.len() == 3 && rel[2] == "authentication-key" => {
            vec![opt("<key-id>", "NTP authentication key identifier")]
        }
        "syslog" => {
            if rel.len() == 2 {
                vec![
                    opt("archive", "Archive parameters"),
                    opt("file", "File to log to"),
                    opt("host", "Host to log to"),
                    opt("user", "User terminal to log to"),
                ]
            } else if rel.len() == 3 && rel[2] == "file" {
                vec![opt("<filename>", "Syslog filename, e.g. messages")]
            } else if rel.len() == 4 && matches!(rel[2].as_str(), "file" | "host" | "user") {
                vec![
                    opt("any", "All facilities"),
                    opt("authorization", "Authorization system"),
                    opt("change-log", "Configuration change log"),
                    opt("daemon", "System daemons"),
                    opt("interactive-commands", "Commands executed by UI"),
                    opt("kernel", "Kernel"),
                    opt("user", "User processes"),
                ]
            } else if rel.len() == 5 && matches!(rel[2].as_str(), "file" | "host" | "user") {
                vec![
                    opt("alert", "Action must be taken immediately"),
                    opt("any", "All severity levels"),
                    opt("critical", "Critical conditions"),
                    opt("debug", "Debug-level messages"),
                    opt("emergency", "System is unusable"),
                    opt("error", "Error conditions"),
                    opt("info", "Informational"),
                    opt("notice", "Normal but significant condition"),
                    opt("warning", "Warning conditions"),
                ]
            } else if rel.len() == 3 && rel[2] == "host" {
                vec![opt("<ip-address>", "Remote syslog server IP")]
            } else if rel.len() == 3 && rel[2] == "user" {
                vec![opt("<username>", "User terminal name or *")]
            } else if rel.len() == 3 && rel[2] == "archive" {
                vec![
                    opt("files", "Number of files to archive"),
                    opt("size", "Maximum archive file size"),
                ]
            } else if rel.len() == 4 && rel[2] == "archive" && rel[3] == "files" {
                vec![opt("<1..1000>", "Number of archive files to retain")]
            } else if rel.len() == 4 && rel[2] == "archive" && rel[3] == "size" {
                vec![opt("<size>", "Maximum file size (e.g. 1m, 10m)")]
            } else {
                Vec::new()
            }
        }
        _ => Vec::new(),
    }
}

fn vlans_candidates(
    dev: &Device,
    rel: &[String],
    is_legacy: bool,
    is_l3: bool,
) -> Vec<(String, String)> {
    if rel.len() == 1 {
        let mut v: Vec<(String, String)> = dev
            .vlans
            .values()
            .map(|vl| opt(&vl.name, &format!("VLAN {}", vl.vlan_id)))
            .collect();
        v.push(opt("<vlan-name>", "VLAN name"));
        return v;
    }
    if rel.len() == 2 {
        let mut opts = vec![
            opt("description", "Text description of the VLAN"),
            opt("vlan-id", "802.1q tag (1..4094)"),
        ];
        if !is_legacy {
            opts.push(opt("vlan-id-list", "VLAN range '<low>-<high>'"));
        }
        if is_l3 {
            let desc = if is_legacy {
                "Layer 3 interface for this VLAN (vlan.<unit>)"
            } else {
                "Layer 3 interface for this VLAN (irb.<unit>)"
            };
            opts.push(opt("l3-interface", desc));
        }
        if is_legacy {
            opts.push(opt("interface", "Name of interface that uses this VLAN"));
            opts.push(opt("no-mac-learning", "Disable MAC learning on this VLAN"));
            opts.push(opt("vlan-range", "VLAN range '<low>-<high>'"));
        }
        opts.sort_by(|a, b| a.0.cmp(&b.0));
        return opts;
    }
    if rel.len() == 3 {
        match rel[2].as_str() {
            "vlan-id" => return vec![opt("<1..4094>", "IEEE 802.1Q VLAN tag")],
            "vlan-range" | "vlan-id-list" => {
                return vec![opt("<low>-<high>", "VLAN range, e.g. 100-110")]
            }
            "description" => return vec![opt("<description>", "VLAN description text")],
            "interface" if is_legacy => {
                return dev
                    .interfaces
                    .values()
                    .filter(|i| !i.is_logical)
                    .map(|i| opt(&format!("{}.0", i.name), "Logical interface unit"))
                    .collect();
            }
            "l3-interface" if is_l3 => {
                let prefix = if is_legacy { "vlan" } else { "irb" };
                let mut v = Vec::new();
                if let Some(vid) = dev
                    .vlans
                    .values()
                    .find(|vl| vl.name == rel[1])
                    .map(|vl| vl.vlan_id)
                {
                    let unit = if rel[1] == "default" && is_legacy { 0 } else { vid };
                    v.push(opt(&format!("{prefix}.{unit}"), "Routed VLAN interface"));
                }
                v.push(opt(&format!("<{prefix}.unit>"), "Layer 3 SVI interface name"));
                return v;
            }
            _ => {}
        }
    }
    Vec::new()
}

fn interfaces_candidates(
    dev: &Device,
    rel: &[String],
    is_switch: bool,
    is_l3: bool,
    is_legacy: bool,
    is_els: bool,
) -> Vec<(String, String)> {
    if rel.len() == 1 {
        let mut ifs: Vec<(String, String)> = dev
            .interfaces
            .keys()
            .filter(|k| !k.contains('.'))
            .map(|k| opt(k, "Physical or logical interface"))
            .collect();
        if is_switch && is_l3 {
            if is_els {
                ifs.push(opt("irb", "Integrated Routing and Bridging (ELS)"));
            } else {
                ifs.push(opt("vlan", "Routed VLAN Interface (Legacy Non-ELS)"));
            }
        }
        if dev.kind == DeviceKind::Srx {
            ifs.push(opt("st0", "Secure Tunnel interface"));
        }
        ifs.sort_by(|a, b| a.0.cmp(&b.0));
        return ifs;
    }

    let if_name = rel[1].as_str();
    if (!is_l3 && matches!(if_name, "irb" | "vlan" | "st0"))
        || (!is_switch && matches!(if_name, "irb" | "vlan"))
        || (if_name == "st0" && dev.kind != DeviceKind::Srx)
        || (is_els && if_name == "vlan")
        || (is_legacy && if_name == "irb")
    {
        return Vec::new();
    }
    let is_svi = is_switch && is_l3 && ((is_els && if_name == "irb") || (is_legacy && if_name == "vlan"));

    if rel.len() == 2 {
        let mut opts = vec![
            opt("description", "Text description of interface"),
            opt("disable", "Disable this interface"),
            opt("mtu", "Maximum transmit packet size (256..9216)"),
            opt("unit", "Logical interface"),
        ];
        if !is_svi && if_name != "lo0" && if_name != "me0" && if_name != "st0" {
            if if_name.starts_with("ae") {
                opts.push(opt(
                    "aggregated-ether-options",
                    "Aggregated Ethernet interface options (LACP, minimum-links)",
                ));
            }
            opts.push(opt("ether-options", "Ethernet interface-specific options"));
            opts.push(opt("flexible-vlan-tagging", "Support 802.1Q flexible VLAN tagging"));
            opts.push(opt("gigether-options", "Gigabit Ethernet interface options"));
            opts.push(opt("mac", "Hardware MAC address"));
            opts.push(opt("vlan-tagging", "802.1q VLAN tagging support"));
            if is_els {
                opts.push(opt("native-vlan-id", "Native VLAN ID (ELS physical level)"));
            }
        }
        opts.sort_by(|a, b| a.0.cmp(&b.0));
        return opts;
    }

    if rel.len() >= 3 && rel[2] == "aggregated-ether-options" && if_name.starts_with("ae") {
        if rel.len() == 3 {
            return vec![
                opt("lacp", "Link Aggregation Control Protocol configuration"),
                opt("link-speed", "Link speed of individual interface members"),
                opt("minimum-links", "Minimum number of aggregated links (1..64)"),
            ];
        }
        if rel.len() == 4 {
            return match rel[3].as_str() {
                "lacp" => vec![
                    opt("active", "Initiate transmission of LACP packets"),
                    opt("passive", "Respond to LACP packets"),
                    opt("periodic", "Interval at which to transmit LACP packets"),
                ],
                "minimum-links" => vec![opt("<1..64>", "Minimum active member links")],
                "link-speed" => vec![opt("1g", "1 Gbps"), opt("10g", "10 Gbps"), opt("mixed", "Mixed speeds")],
                _ => Vec::new(),
            };
        }
        if rel.len() == 5 && rel[3] == "lacp" && rel[4] == "periodic" {
            return vec![opt("fast", "Fast (1s)"), opt("slow", "Slow (30s)")];
        }
        return Vec::new();
    }

    if rel.len() == 3 {
        match rel[2].as_str() {
            "description" => return vec![opt("<description>", "Text description of interface")],
            "mtu" => return vec![opt("<256..9216>", "Maximum transmit packet size")],
            "mac" if !is_svi && if_name != "lo0" && if_name != "me0" && if_name != "st0" => {
                return vec![opt("<mac-address>", "Hardware MAC address (xx:xx:xx:xx:xx:xx)")];
            }
            "native-vlan-id" if is_els && !is_svi && if_name != "lo0" && if_name != "me0" && if_name != "st0" => {
                let mut v: Vec<(String, String)> = dev
                    .vlans
                    .values()
                    .map(|vl| opt(&vl.name, &format!("VLAN {}", vl.vlan_id)))
                    .collect();
                v.push(opt("<1..4094>", "Native VLAN ID or name"));
                return v;
            }
            "ether-options" | "gigether-options"
                if !is_svi && if_name != "lo0" && if_name != "me0" && if_name != "st0" =>
            {
                return vec![
                    opt("802.3ad", "IEEE 802.3ad link aggregation"),
                    opt("link-mode", "Link duplex"),
                    opt("speed", "Specify speed"),
                ];
            }
            "unit" => {
                let mut units: Vec<(String, String)> = Vec::new();
                if let Some(junos) = &dev.junos {
                    if let Some(u_node) = junos
                        .candidate
                        .get_path(&["interfaces".into(), rel[1].clone(), "unit".into()])
                    {
                        for unit_id in u_node.children.keys() {
                            units.push(opt(unit_id, "Configured logical unit"));
                        }
                    }
                }
                units.push(opt("<0..16385>", "Logical unit number"));
                return units;
            }
            _ => return Vec::new(),
        }
    }

    if rel.len() == 4
        && (rel[2] == "ether-options" || rel[2] == "gigether-options")
        && !is_svi
        && if_name != "lo0"
        && if_name != "me0"
        && if_name != "st0"
    {
        return match rel[3].as_str() {
            "speed" => vec![
                opt("100m", "100 Mbps"),
                opt("10m", "10 Mbps"),
                opt("1g", "1 Gbps"),
            ],
            "link-mode" => vec![
                opt("automatic", "Auto-negotiate duplex"),
                opt("full-duplex", "Full-duplex"),
                opt("half-duplex", "Half-duplex"),
            ],
            "802.3ad" => vec![opt("<aeX>", "Aggregated ethernet interface, e.g. ae0")],
            _ => Vec::new(),
        };
    }

    if rel.len() == 4 && rel[2] == "unit" {
        let mut opts = vec![
            opt("description", "Text description of logical unit"),
            opt("disable", "Disable this logical unit"),
            opt("family", "Protocol family"),
        ];
        if !is_svi && if_name != "lo0" && if_name != "st0" {
            opts.push(opt("arp-resp", "ARP response mode"));
            opts.push(opt("proxy-arp", "Enable proxy ARP on logical interface"));
        }
        if !is_svi && if_name != "st0" && if_name != "lo0" && if_name != "me0" {
            opts.push(opt("vlan-id", "Virtual LAN identifier"));
        }
        opts.sort_by(|a, b| a.0.cmp(&b.0));
        return opts;
    }

    // Everything deeper must be anchored at `interfaces <if> unit <unit> ...`
    if rel.len() < 5 || rel[2] != "unit" {
        return Vec::new();
    }

    if rel.len() == 5 {
        return match rel[4].as_str() {
            "description" => vec![opt("<description>", "Text description of logical unit")],
            "arp-resp" if !is_svi && if_name != "lo0" && if_name != "st0" => vec![
                opt("restricted", "Respond only if target IP is on same subnet"),
                opt("unrestricted", "Respond to all ARP requests"),
            ],
            "vlan-id" if !is_svi && if_name != "st0" && if_name != "lo0" && if_name != "me0" => {
                vec![opt("<1..4094>", "IEEE 802.1Q VLAN tag")]
            }
            "family" => {
                let mut fams = Vec::new();
                if is_l3 || is_svi || if_name == "lo0" || if_name == "me0" {
                    fams.push(opt("inet", "IPv4 protocol parameters"));
                    fams.push(opt("inet6", "IPv6 protocol parameters"));
                    if is_l3 && !is_svi {
                        fams.push(opt("iso", "OSI / IS-IS protocol parameters"));
                        fams.push(opt("mpls", "MPLS protocol parameters"));
                    }
                }
                if is_switch && !is_svi && if_name != "lo0" && if_name != "me0" && if_name != "st0" {
                    fams.push(opt("ethernet-switching", "Ethernet switching parameters"));
                }
                fams
            }
            _ => Vec::new(),
        };
    }

    if rel[4] != "family" {
        return Vec::new();
    }

    let fam = rel[5].as_str();
    match fam {
        "inet" if is_l3 || is_svi || if_name == "lo0" || if_name == "me0" => {
            if rel.len() == 6 {
                let mut v = vec![
                    opt("address", "Interface IPv4 address/prefix"),
                    opt("mtu", "Protocol family maximum transmission unit"),
                ];
                if is_l3 {
                    v.push(opt("filter", "Stateless IPv4 firewall filters"));
                    v.push(opt("policer", "Stateless IPv4 policer"));
                    v.push(opt("rpf-check", "Reverse-path-forwarding check"));
                }
                v.sort_by(|a, b| a.0.cmp(&b.0));
                return v;
            }
            if rel.len() == 7 && rel[6] == "mtu" {
                return vec![opt("<256..9192>", "Protocol inet MTU")];
            }
            if rel[6] == "policer" {
                if rel.len() == 7 {
                    return vec![
                        opt("input", "Policer applied to incoming packets"),
                        opt("output", "Policer applied to outgoing packets"),
                    ];
                }
                if rel.len() == 8 && (rel[7] == "input" || rel[7] == "output") {
                    return vec![opt("<policer-name>", "Firewall policer name")];
                }
                return Vec::new();
            }
            if rel[6] == "filter" {
                if rel.len() == 7 {
                    return vec![
                        opt("input", "Firewall filter applied to incoming packets"),
                        opt("output", "Firewall filter applied to outgoing packets"),
                    ];
                }
                if rel.len() == 8 && (rel[7] == "input" || rel[7] == "output") {
                    let mut v: Vec<_> = dev
                        .firewall_filters
                        .keys()
                        .map(|f| opt(f, "Configured IPv4 firewall filter"))
                        .collect();
                    v.push(opt("<filter-name>", "Firewall filter name"));
                    return v;
                }
                return Vec::new();
            }
            if rel[6] == "address" {
                if rel.len() == 7 {
                    let mut addrs: Vec<(String, String)> = Vec::new();
                    if let Some(junos) = &dev.junos {
                        if let Some(addr_node) = junos.candidate.get_path(rel) {
                            for a in addr_node.children.keys() {
                                addrs.push(opt(a, "Configured IPv4 address"));
                            }
                        }
                    }
                    addrs.push(opt(
                        "<ip/prefix>",
                        "IPv4 address and prefix length, e.g. 10.0.10.1/24",
                    ));
                    return addrs;
                }
                if rel.len() == 8 && is_l3 {
                    return vec![
                        opt("[Enter]", "Configure IPv4 address"),
                        opt("vrrp-group", "VRRP group ID (0..255)"),
                    ];
                }
                if rel.len() == 8 {
                    return vec![opt("[Enter]", "Configure IPv4 address")];
                }
                if rel.len() == 9 && is_l3 && rel[8] == "vrrp-group" {
                    return vec![opt("<0..255>", "VRRP group ID")];
                }
                if rel.len() == 10 && is_l3 && rel[8] == "vrrp-group" {
                    return vec![
                        opt("accept-data", "Accept packets destined for virtual IP address"),
                        opt("no-preempt", "Disable VRRP preemption"),
                        opt("preempt", "Allow preemption"),
                        opt("priority", "VRRP master election priority (1..255)"),
                        opt("track", "Track interface or route"),
                        opt("virtual-address", "Virtual router IPv4 address"),
                    ];
                }
                if rel.len() == 11 && is_l3 && rel[8] == "vrrp-group" {
                    return match rel[10].as_str() {
                        "priority" => vec![opt("<1..255>", "VRRP priority value")],
                        "virtual-address" => vec![opt("<ip-address>", "Virtual router IPv4 address")],
                        "track" => vec![opt("interface", "Track interface state")],
                        _ => Vec::new(),
                    };
                }
                if rel.len() == 12 && is_l3 && rel[8] == "vrrp-group" && rel[10] == "track" && rel[11] == "interface" {
                    return all_logical_and_phys_ifs(dev);
                }
                if rel.len() == 13 && is_l3 && rel[8] == "vrrp-group" && rel[10] == "track" && rel[11] == "interface" {
                    return vec![opt("priority-cost", "Value to subtract from priority")];
                }
                if rel.len() == 14 && is_l3 && rel[8] == "vrrp-group" && rel[10] == "track" && rel[13] == "priority-cost" {
                    return vec![opt("<1..254>", "Priority cost")];
                }
            }
        }
        "inet6" if is_l3 || is_svi || if_name == "lo0" || if_name == "me0" => {
            if rel.len() == 6 {
                let mut v = vec![
                    opt("[Enter]", "Enable IPv6 family on logical interface"),
                    opt("address", "Interface IPv6 address/prefix"),
                ];
                if is_l3 {
                    v.push(opt("filter", "Stateless IPv6 firewall filters"));
                }
                return v;
            }
            if rel[6] == "filter" {
                if rel.len() == 7 {
                    return vec![
                        opt("input", "Firewall filter applied to incoming packets"),
                        opt("output", "Firewall filter applied to outgoing packets"),
                    ];
                }
                if rel.len() == 8 && (rel[7] == "input" || rel[7] == "output") {
                    let mut v: Vec<_> = dev
                        .firewall_filters_v6
                        .keys()
                        .map(|f| opt(f, "Configured IPv6 firewall filter"))
                        .collect();
                    v.push(opt("<filter-name>", "IPv6 firewall filter name"));
                    return v;
                }
                return Vec::new();
            }
            if rel[6] == "address" {
                if rel.len() == 7 {
                    let mut addrs: Vec<(String, String)> = Vec::new();
                    if let Some(junos) = &dev.junos {
                        if let Some(addr_node) = junos.candidate.get_path(rel) {
                            for a in addr_node.children.keys() {
                                addrs.push(opt(a, "Configured IPv6 address"));
                            }
                        }
                    }
                    addrs.push(opt(
                        "<ipv6/prefix>",
                        "IPv6 address and prefix length, e.g. 2001:db8:1::1/64",
                    ));
                    return addrs;
                }
                if rel.len() == 8 {
                    return vec![opt("[Enter]", "Configure IPv6 address")];
                }
            }
        }
        "iso" if is_l3 => {
            if rel.len() == 6 {
                return vec![
                    opt("[Enter]", "Enable ISO family on logical interface"),
                    opt("address", "ISO NET address (e.g. 49.0001.0001.0001.0001.00)"),
                ];
            }
            if rel.len() == 7 && rel[6] == "address" {
                return vec![opt(
                    "<iso-net>",
                    "NSAP NET address, e.g. 49.0001.0000.0000.0001.00",
                )];
            }
        }
        "mpls" if is_l3 => {
            if rel.len() == 6 {
                return vec![opt("[Enter]", "Enable MPLS on logical interface")];
            }
        }
        "ethernet-switching" if is_switch && !is_svi && if_name != "lo0" && if_name != "me0" && if_name != "st0" => {
            if rel.len() == 6 {
                let mut opts = vec![opt("vlan", "Virtual LAN parameters")];
                if is_els {
                    opts.push(opt("interface-mode", "ELS port mode (access | trunk)"));
                } else {
                    opts.push(opt("native-vlan-id", "Legacy native VLAN ID or name"));
                    opts.push(opt("port-mode", "Legacy Non-ELS port mode (access | trunk)"));
                }
                opts.sort_by(|a, b| a.0.cmp(&b.0));
                return opts;
            }
            if rel.len() == 7 && rel[6] == "native-vlan-id" && is_legacy {
                let mut v: Vec<(String, String)> = dev
                    .vlans
                    .values()
                    .map(|vl| opt(&vl.name, &format!("VLAN {}", vl.vlan_id)))
                    .collect();
                v.push(opt("<1..4094>", "Native VLAN ID or name"));
                return v;
            }
            if rel.len() == 7 && (rel[6] == "interface-mode" || rel[6] == "port-mode") {
                return vec![
                    opt("access", "Access port (untagged single VLAN)"),
                    opt("trunk", "802.1Q Trunk port"),
                ];
            }
            if rel.len() == 7 && rel[6] == "vlan" {
                return vec![opt("members", "Membership for this interface (name or id)")];
            }
            if rel.len() >= 8 && rel[6] == "vlan" && rel[7] == "members" {
                let tail = &rel[8..];
                let in_bracket_list =
                    tail.first().is_some_and(|s| s == "[") && !tail.iter().any(|s| s == "]");
                if tail.is_empty() {
                    let mut v = vec![opt("[", "Open a list of VLAN members")];
                    for vl in dev.vlans.values() {
                        v.push(opt(&vl.name, &format!("VLAN {}", vl.vlan_id)));
                    }
                    v.push(opt("all", "All configured VLANs"));
                    v.push(opt("<vlan-name>", "VLAN name or ID"));
                    return v;
                }
                if in_bracket_list {
                    let mut v = vec![opt("]", "Close list of VLAN members")];
                    for vl in dev.vlans.values() {
                        v.push(opt(&vl.name, &format!("VLAN {}", vl.vlan_id)));
                    }
                    v.push(opt("all", "All configured VLANs"));
                    v.push(opt("<vlan-name>", "VLAN name or ID"));
                    return v;
                }
            }
        }
        _ => {}
    }

    Vec::new()
}

fn eth_sw_opts_candidates(dev: &Device, rel: &[String]) -> Vec<(String, String)> {
    if rel.len() == 1 {
        return vec![
            opt("bpdu-block", "Block BPDU on interface (BPDU Protect)"),
            opt("secure-access-port", "Access port security options"),
            opt("storm-control", "Storm control configuration"),
            opt("voip", "Voice-over-IP configuration"),
        ];
    }
    match rel[1].as_str() {
        "storm-control" => {
            if rel.len() == 2 {
                return vec![opt("interface", "Configure storm control for this interface")];
            }
            if rel.len() == 3 && rel[2] == "interface" {
                return all_and_phys_ifs(dev);
            }
            if rel.len() == 4 && rel[2] == "interface" {
                return vec![
                    opt("[Enter]", "Enable default storm control"),
                    opt("bandwidth", "Storm control bandwidth limit (kbps)"),
                ];
            }
            if rel.len() == 5 && rel[2] == "interface" && rel[4] == "bandwidth" {
                return vec![opt("<kbps>", "Bandwidth limit in kbps")];
            }
        }
        "secure-access-port" => {
            if rel.len() == 2 {
                return vec![opt("interface", "Configure access port security for this interface")];
            }
            if rel.len() == 3 && rel[2] == "interface" {
                return all_and_phys_ifs(dev);
            }
            if rel.len() == 4 && rel[2] == "interface" {
                return vec![
                    opt("allowed-mac", "Allowed MAC addresses on this interface"),
                    opt("mac-limit", "Maximum MAC addresses allowed (1..131071)"),
                    opt("static-mac", "Statically allowed MAC address"),
                ];
            }
            if rel.len() == 5
                && rel[2] == "interface"
                && (rel[4] == "allowed-mac" || rel[4] == "static-mac")
            {
                return vec![opt("<mac-address>", "MAC address (xx:xx:xx:xx:xx:xx)")];
            }
            if rel.len() == 6
                && rel[2] == "interface"
                && (rel[4] == "allowed-mac" || rel[4] == "static-mac")
            {
                return vec![
                    opt("[Enter]", "Apply MAC address entry"),
                    opt("vlan", "VLAN name or ID for MAC binding"),
                ];
            }
            if rel.len() == 7
                && rel[2] == "interface"
                && (rel[4] == "allowed-mac" || rel[4] == "static-mac")
                && rel[6] == "vlan"
            {
                let mut v: Vec<_> = dev
                    .vlans
                    .values()
                    .map(|vl| opt(&vl.name, &format!("VLAN {}", vl.vlan_id)))
                    .collect();
                v.push(opt("<vlan-name>", "VLAN name or ID"));
                return v;
            }
            if rel.len() == 5 && rel[2] == "interface" && rel[4] == "mac-limit" {
                return vec![
                    opt("<1..131071>", "Maximum MAC count"),
                    opt("action", "Action on MAC limit violation"),
                ];
            }
            if rel.len() == 6 && rel[4] == "mac-limit" {
                if rel[5] == "action" {
                    return vec![
                        opt("drop", "Drop packets on MAC limit violation"),
                        opt("log", "Log MAC limit violation"),
                        opt("none", "No action"),
                        opt("shutdown", "Shutdown interface on MAC security violation"),
                    ];
                }
                return vec![
                    opt("[Enter]", "Apply MAC limit"),
                    opt("action", "Action on MAC limit violation"),
                ];
            }
            if rel.len() == 7 && rel[4] == "mac-limit" && rel[6] == "action" {
                return vec![
                    opt("drop", "Drop packets on MAC limit violation"),
                    opt("log", "Log MAC limit violation"),
                    opt("none", "No action"),
                    opt("shutdown", "Shutdown interface on MAC security violation"),
                ];
            }
        }
        "voip" => {
            if rel.len() == 2 {
                return vec![opt("interface", "Enable voice over IP on this port")];
            }
            if rel.len() == 3 && rel[2] == "interface" {
                return all_and_phys_ifs(dev);
            }
            if rel.len() == 4 && rel[2] == "interface" {
                return vec![
                    opt("forwarding-class", "Forwarding class for VoIP traffic"),
                    opt("vlan", "Voice VLAN name or ID"),
                ];
            }
            if rel.len() == 5 && rel[2] == "interface" && rel[4] == "vlan" {
                let mut v: Vec<_> = dev
                    .vlans
                    .values()
                    .map(|vl| opt(&vl.name, &format!("VLAN {}", vl.vlan_id)))
                    .collect();
                v.push(opt("<vlan-name>", "Voice VLAN name or ID"));
                return v;
            }
            if rel.len() == 5 && rel[2] == "interface" && rel[4] == "forwarding-class" {
                return vec![opt("<class-name>", "Forwarding class name")];
            }
        }
        "bpdu-block" => {
            if rel.len() == 2 {
                return vec![opt("interface", "Interface name to block BPDU on")];
            }
            if rel.len() == 3 && rel[2] == "interface" {
                return all_and_phys_ifs(dev);
            }
            if rel.len() == 4 && rel[2] == "interface" {
                return vec![
                    opt("[Enter]", "Enable BPDU block on interface"),
                    opt("drop", "Drop BPDU frames without disabling interface"),
                ];
            }
        }
        _ => {}
    }
    Vec::new()
}

fn protocols_candidates(
    dev: &Device,
    rel: &[String],
    is_switch: bool,
    is_l3: bool,
) -> Vec<(String, String)> {
    if rel.len() == 1 {
        let mut v = vec![opt("lldp", "Link Layer Discovery Protocol")];
        if is_l3 {
            v.extend([
                opt("bgp", "BGP configuration"),
                opt("isis", "IS-IS configuration"),
                opt("ldp", "Label Distribution Protocol"),
                opt("mpls", "Multiprotocol Label Switching"),
                opt("ospf", "OSPF configuration"),
                opt("ospf3", "OSPF version 3 (IPv6) configuration"),
                opt("rip", "RIP configuration"),
                opt("router-advertisement", "IPv6 Router Advertisement (NDP RA)"),
            ]);
        }
        v.push(opt("lacp", "Link Aggregation Control Protocol configuration"));
        if is_switch {
            v.extend([
                opt("dot1x", "802.1X options"),
                opt("mstp", "Multiple Spanning Tree Protocol options"),
                opt("rstp", "Rapid Spanning Tree Protocol options"),
                opt("stp", "Spanning Tree Protocol options"),
                opt("vstp", "VLAN Spanning Tree Protocol options"),
            ]);
        }
        v.sort_by(|a, b| a.0.cmp(&b.0));
        return v;
    }
    match rel[1].as_str() {
        "rstp" | "stp" if is_switch => {
            if rel.len() == 2 {
                return vec![
                    opt("bridge-priority", "Priority of the bridge (0, 4k, 8k, .. 60k)"),
                    opt("disable", "Disable STP"),
                    opt("forward-delay", "Forward delay (4..30 seconds)"),
                    opt("hello-time", "Hello interval (1..10 seconds)"),
                    opt("interface", "Interface STP options"),
                    opt("max-age", "Maximum age (6..40 seconds)"),
                ];
            }
            if rel.len() == 3 {
                return match rel[2].as_str() {
                    "bridge-priority" => {
                        vec![opt("<0..61440>", "Bridge priority (e.g. 4k, 8k, 32k)")]
                    }
                    "forward-delay" => vec![opt("<4..30>", "Forward delay in seconds")],
                    "hello-time" => vec![opt("<1..10>", "Hello interval in seconds")],
                    "max-age" => vec![opt("<6..40>", "Maximum age in seconds")],
                    "interface" => all_and_phys_ifs(dev),
                    _ => Vec::new(),
                };
            }
            if rel.len() == 4 && rel[2] == "interface" {
                return vec![
                    opt("cost", "Interface path cost (1..200000000)"),
                    opt("disable", "Disable STP on interface"),
                    opt("edge", "Configure interface as edge port"),
                    opt("no-root-port", "Disallow interface as root port"),
                    opt("priority", "Port priority (0..240)"),
                ];
            }
            if rel.len() == 5 && rel[2] == "interface" {
                return match rel[4].as_str() {
                    "cost" => vec![opt("<1..200000000>", "STP path cost")],
                    "priority" => vec![opt("<0..240>", "STP port priority")],
                    _ => Vec::new(),
                };
            }
        }
        "mstp" if is_switch => {
            if rel.len() == 2 {
                return vec![
                    opt("bridge-priority", "Priority of the bridge"),
                    opt("configuration-name", "MST configuration name"),
                    opt("disable", "Disable MSTP"),
                    opt("interface", "Interface MSTP options"),
                    opt("revision-level", "MST revision level"),
                ];
            }
            if rel.len() == 3 {
                return match rel[2].as_str() {
                    "bridge-priority" => vec![opt("<0..61440>", "Bridge priority (e.g. 4k, 8k, 32k)")],
                    "configuration-name" => vec![opt("<name>", "MST configuration name")],
                    "revision-level" => vec![opt("<0..65535>", "MST revision level")],
                    "interface" => all_and_phys_ifs(dev),
                    _ => Vec::new(),
                };
            }
            if rel.len() == 4 && rel[2] == "interface" {
                return vec![
                    opt("cost", "Interface path cost (1..200000000)"),
                    opt("disable", "Disable MSTP on interface"),
                    opt("edge", "Configure interface as edge port"),
                    opt("no-root-port", "Disallow interface as root port"),
                    opt("priority", "Port priority (0..240)"),
                ];
            }
            if rel.len() == 5 && rel[2] == "interface" {
                return match rel[4].as_str() {
                    "cost" => vec![opt("<1..200000000>", "MSTP path cost")],
                    "priority" => vec![opt("<0..240>", "MSTP port priority")],
                    _ => Vec::new(),
                };
            }
        }
        "vstp" if is_switch => {
            if rel.len() == 2 {
                return vec![
                    opt("disable", "Disable VSTP"),
                    opt("vlan", "VLAN spanning tree options"),
                ];
            }
            if rel.len() == 3 && rel[2] == "vlan" {
                let mut v: Vec<(String, String)> = dev
                    .vlans
                    .values()
                    .map(|vl| opt(&vl.name, &format!("VLAN {}", vl.vlan_id)))
                    .collect();
                v.push(opt("all", "All VLANs"));
                v.push(opt("<vlan-id|name>", "VLAN ID (1..4094) or VLAN name"));
                return v;
            }
            if rel.len() == 4 && rel[2] == "vlan" {
                return vec![
                    opt("bridge-priority", "Priority of the bridge (0, 4k, 8k, .. 60k)"),
                    opt("disable", "Disable VSTP for this VLAN"),
                    opt("forward-delay", "Forward delay (4..30 seconds)"),
                    opt("hello-time", "Hello interval (1..10 seconds)"),
                    opt("interface", "Interface VSTP options"),
                    opt("max-age", "Maximum age (6..40 seconds)"),
                ];
            }
            if rel.len() == 5 && rel[2] == "vlan" {
                return match rel[4].as_str() {
                    "bridge-priority" => vec![opt("<0..61440>", "Bridge priority")],
                    "forward-delay" => vec![opt("<4..30>", "Forward delay in seconds")],
                    "hello-time" => vec![opt("<1..10>", "Hello interval in seconds")],
                    "max-age" => vec![opt("<6..40>", "Maximum age in seconds")],
                    "interface" => all_and_phys_ifs(dev),
                    _ => Vec::new(),
                };
            }
            if rel.len() == 6 && rel[2] == "vlan" && rel[4] == "interface" {
                return vec![
                    opt("cost", "Interface path cost (1..200000000)"),
                    opt("disable", "Disable VSTP on interface"),
                    opt("edge", "Configure interface as edge port"),
                    opt("no-root-port", "Disallow interface as root port"),
                    opt("priority", "Port priority (0..240)"),
                ];
            }
            if rel.len() == 7 && rel[2] == "vlan" && rel[4] == "interface" {
                return match rel[6].as_str() {
                    "cost" => vec![opt("<1..200000000>", "VSTP path cost")],
                    "priority" => vec![opt("<0..240>", "VSTP port priority")],
                    _ => Vec::new(),
                };
            }
        }
        "lacp" => {
            if rel.len() == 2 {
                return vec![opt("interface", "Interface LACP configuration")];
            }
            if rel.len() == 3 && rel[2] == "interface" {
                return all_and_phys_ifs(dev);
            }
            if rel.len() == 4 && rel[2] == "interface" {
                return vec![
                    opt("force-up", "Bring interface up without peer LACP"),
                    opt("periodic", "Transmission interval (fast | slow)"),
                    opt("system-priority", "LACP system priority (0..65535)"),
                ];
            }
            if rel.len() == 5 && rel[2] == "interface" {
                return match rel[4].as_str() {
                    "periodic" => vec![opt("fast", "Fast (1s)"), opt("slow", "Slow (30s)")],
                    "system-priority" => vec![opt("<0..65535>", "LACP system priority")],
                    _ => Vec::new(),
                };
            }
        }
        "lldp" => {
            if rel.len() == 2 {
                return vec![
                    opt("advertisement-interval", "Transmit interval (5..32768 seconds)"),
                    opt("disable", "Disable LLDP"),
                    opt("hold-multiplier", "Hold timer multiplier (2..10)"),
                    opt("interface", "Interface configuration"),
                ];
            }
            if rel.len() == 3 {
                return match rel[2].as_str() {
                    "advertisement-interval" => vec![opt("<5..32768>", "Transmit interval in seconds")],
                    "hold-multiplier" => vec![opt("<2..10>", "Hold timer multiplier")],
                    "interface" => all_and_phys_ifs(dev),
                    _ => Vec::new(),
                };
            }
            if rel.len() == 4 && rel[2] == "interface" {
                return vec![opt("disable", "Disable LLDP on this interface")];
            }
        }
        "dot1x" if is_switch => {
            if rel.len() == 2 {
                return vec![opt("authenticator", "802.1X authenticator options")];
            }
            if rel.len() == 3 && rel[2] == "authenticator" {
                return vec![opt("interface", "802.1X interface options")];
            }
            if rel.len() == 4 && rel[2] == "authenticator" && rel[3] == "interface" {
                return all_and_phys_ifs(dev);
            }
            if rel.len() == 5 && rel[2] == "authenticator" && rel[3] == "interface" {
                return vec![
                    opt("mac-radius", "Enable MAC RADIUS authentication"),
                    opt("supplicant", "Supplicant mode (single | multiple)"),
                    opt("transmit-period", "EAPOL transmit period (1..65535)"),
                ];
            }
        }
        "ospf" if is_l3 => {
            if rel.len() == 2 {
                return vec![
                    opt("area", "OSPF area ID (e.g. 0.0.0.0)"),
                    opt("disable", "Disable OSPF"),
                    opt("export", "Export policy name"),
                    opt("external-preference", "Preference of OSPF external routes"),
                    opt("import", "Import policy name"),
                    opt("preference", "Preference of OSPF internal routes"),
                    opt("reference-bandwidth", "Bandwidth for calculating default interface metric"),
                    opt("rib-group", "Routing table group for importing OSPF routes"),
                ];
            }
            if rel.len() == 3 {
                return match rel[2].as_str() {
                    "area" => vec![opt("<area-id>", "Area ID, e.g. 0.0.0.0")],
                    "export" | "import" => policy_name_options(dev),
                    "preference" | "external-preference" => vec![opt("<0..255>", "Route preference")],
                    "reference-bandwidth" => vec![opt("<bps>", "Reference bandwidth (e.g. 10g)")],
                    "rib-group" => rib_group_name_options(dev),
                    _ => Vec::new(),
                };
            }
            if rel.len() == 4 && rel[2] == "area" {
                return vec![
                    opt("area-range", "Summarize inter-area routes for this area"),
                    opt("interface", "OSPF interface in this area"),
                    opt("nssa", "Configure Not-So-Stubby Area (NSSA)"),
                    opt("stub", "Configure stub area"),
                ];
            }
            if rel.len() == 5 && rel[2] == "area" {
                return match rel[4].as_str() {
                    "interface" => {
                        let mut v = vec![opt("all", "All interfaces")];
                        v.extend(all_logical_and_phys_ifs(dev));
                        v
                    }
                    "area-range" => vec![opt("<prefix/len>", "Summary area range prefix/length")],
                    "stub" => vec![
                        opt("[Enter]", "Configure stub area"),
                        opt("default-metric", "Metric for default summary LSA"),
                        opt("no-summaries", "Do not inject summary LSAs (totally stubby)"),
                    ],
                    "nssa" => vec![
                        opt("[Enter]", "Configure NSSA area"),
                        opt("default-lsa", "Originate default route into NSSA"),
                        opt("no-summaries", "Do not inject summary LSAs (totally NSSA)"),
                    ],
                    _ => Vec::new(),
                };
            }
            if rel.len() == 6 && rel[2] == "area" && rel[4] == "area-range" {
                return vec![
                    opt("[Enter]", "Advertise area summary range"),
                    opt("override-metric", "Override metric for summary LSA"),
                    opt("restrict", "Do not advertise summary range"),
                ];
            }
            if rel.len() == 7
                && rel[2] == "area"
                && rel[4] == "area-range"
                && rel[6] == "override-metric"
            {
                return vec![opt("<1..16777215>", "Override summary LSA metric")];
            }
            if rel.len() == 6 && rel[2] == "area" && rel[4] == "stub" {
                return match rel[5].as_str() {
                    "default-metric" => vec![opt("<1..16777215>", "Default summary LSA metric")],
                    "no-summaries" => vec![
                        opt("[Enter]", "Configure totally stubby area"),
                        opt("default-metric", "Metric for default summary LSA"),
                    ],
                    _ => Vec::new(),
                };
            }
            if rel.len() == 7 && rel[2] == "area" && rel[4] == "stub" {
                if rel[5] == "no-summaries" && rel[6] == "default-metric" {
                    return vec![opt("<1..16777215>", "Default summary LSA metric")];
                }
                if rel[5] == "default-metric" {
                    return vec![
                        opt("[Enter]", "Configure stub area"),
                        opt("no-summaries", "Do not inject summary LSAs (totally stubby)"),
                    ];
                }
            }
            if rel.len() == 8
                && rel[2] == "area"
                && rel[4] == "stub"
                && rel[5] == "no-summaries"
                && rel[6] == "default-metric"
            {
                return vec![opt("[Enter]", "Configure totally stubby area")];
            }
            if rel.len() == 6 && rel[2] == "area" && rel[4] == "nssa" && rel[5] == "default-lsa" {
                return vec![
                    opt("[Enter]", "Originate default LSA into NSSA"),
                    opt("default-metric", "Metric for NSSA default LSA"),
                    opt("type-7", "Originate Type-7 default LSA"),
                ];
            }
            if rel.len() == 7
                && rel[2] == "area"
                && rel[4] == "nssa"
                && rel[5] == "default-lsa"
                && rel[6] == "default-metric"
            {
                return vec![opt("<1..16777215>", "Default NSSA LSA metric")];
            }
            if rel.len() == 6 && rel[2] == "area" && rel[4] == "interface" {
                return vec![
                    opt("authentication", "OSPF interface authentication"),
                    opt("dead-interval", "OSPF dead interval in seconds"),
                    opt("disable", "Disable OSPF on interface"),
                    opt("hello-interval", "OSPF hello interval in seconds"),
                    opt("interface-type", "OSPF interface network type (p2p)"),
                    opt("metric", "OSPF link cost"),
                    opt("mtu-ignore", "Ignore MTU mismatch on OSPF interface"),
                    opt("passive", "Suppress OSPF hellos on interface"),
                    opt("priority", "OSPF DR election priority (0..255)"),
                ];
            }
            if rel.len() == 7 && rel[2] == "area" && rel[4] == "interface" {
                return match rel[6].as_str() {
                    "authentication" => vec![
                        opt("md5", "MD5 authentication key"),
                        opt("simple-password", "Plaintext OSPF password"),
                    ],
                    "metric" => vec![opt("<1..65535>", "OSPF interface metric")],
                    "priority" => vec![opt("<0..255>", "OSPF interface priority")],
                    "hello-interval" | "dead-interval" => vec![opt("<1..65535>", "Interval in seconds")],
                    "interface-type" => vec![opt("p2p", "Point-to-point interface")],
                    _ => Vec::new(),
                };
            }
            if rel.len() == 8
                && rel[2] == "area"
                && rel[4] == "interface"
                && rel[6] == "authentication"
            {
                return match rel[7].as_str() {
                    "simple-password" => vec![opt("<password>", "OSPF authentication password")],
                    "md5" => vec![opt("<0..255>", "MD5 key ID")],
                    _ => Vec::new(),
                };
            }
            if rel.len() == 9
                && rel[2] == "area"
                && rel[4] == "interface"
                && rel[6] == "authentication"
                && rel[7] == "md5"
            {
                return vec![opt("key", "MD5 authentication key string")];
            }
            if rel.len() == 10
                && rel[2] == "area"
                && rel[4] == "interface"
                && rel[6] == "authentication"
                && rel[7] == "md5"
                && rel[9] == "key"
            {
                return vec![opt("<key>", "MD5 secret key string")];
            }
        }
        "ospf3" if is_l3 => {
            if rel.len() == 2 {
                return vec![
                    opt("area", "OSPFv3 area ID (e.g. 0.0.0.0)"),
                    opt("disable", "Disable OSPFv3"),
                    opt("export", "Export policy name"),
                    opt("external-preference", "Preference of OSPFv3 external routes"),
                    opt("import", "Import policy name"),
                    opt("preference", "Preference of OSPFv3 internal routes"),
                    opt("reference-bandwidth", "Bandwidth for calculating default interface metric"),
                    opt("rib-group", "Routing table group for importing OSPFv3 routes"),
                ];
            }
            if rel.len() == 3 {
                return match rel[2].as_str() {
                    "area" => vec![opt("<area-id>", "Area ID, e.g. 0.0.0.0")],
                    "export" | "import" => policy_name_options(dev),
                    "preference" | "external-preference" => vec![opt("<0..255>", "Route preference")],
                    "reference-bandwidth" => vec![opt("<bps>", "Reference bandwidth (e.g. 10g)")],
                    "rib-group" => rib_group_name_options(dev),
                    _ => Vec::new(),
                };
            }
            if rel.len() == 4 && rel[2] == "area" {
                return vec![
                    opt("area-range", "Summarize inter-area IPv6 routes for this area"),
                    opt("interface", "OSPFv3 interface in this area"),
                    opt("nssa", "Configure Not-So-Stubby Area (NSSA)"),
                    opt("stub", "Configure stub area"),
                ];
            }
            if rel.len() == 5 && rel[2] == "area" {
                return match rel[4].as_str() {
                    "interface" => {
                        let mut v = vec![opt("all", "All interfaces")];
                        v.extend(all_logical_and_phys_ifs(dev));
                        v
                    }
                    "area-range" => vec![opt("<ipv6-prefix/len>", "Summary IPv6 area range prefix/length")],
                    "stub" => vec![
                        opt("[Enter]", "Configure stub area"),
                        opt("default-metric", "Metric for default summary LSA"),
                        opt("no-summaries", "Do not inject summary LSAs (totally stubby)"),
                    ],
                    "nssa" => vec![
                        opt("[Enter]", "Configure NSSA area"),
                        opt("default-lsa", "Originate default route into NSSA"),
                        opt("no-summaries", "Do not inject summary LSAs (totally NSSA)"),
                    ],
                    _ => Vec::new(),
                };
            }
            if rel.len() == 6 && rel[2] == "area" && rel[4] == "area-range" {
                return vec![
                    opt("[Enter]", "Advertise area summary range"),
                    opt("override-metric", "Override metric for summary LSA"),
                    opt("restrict", "Do not advertise summary range"),
                ];
            }
            if rel.len() == 7
                && rel[2] == "area"
                && rel[4] == "area-range"
                && rel[6] == "override-metric"
            {
                return vec![opt("<1..16777215>", "Override summary LSA metric")];
            }
            if rel.len() == 6 && rel[2] == "area" && rel[4] == "stub" {
                return match rel[5].as_str() {
                    "default-metric" => vec![opt("<1..16777215>", "Default summary LSA metric")],
                    "no-summaries" => vec![
                        opt("[Enter]", "Configure totally stubby area"),
                        opt("default-metric", "Metric for default summary LSA"),
                    ],
                    _ => Vec::new(),
                };
            }
            if rel.len() == 7 && rel[2] == "area" && rel[4] == "stub" {
                if rel[5] == "no-summaries" && rel[6] == "default-metric" {
                    return vec![opt("<1..16777215>", "Default summary LSA metric")];
                }
                if rel[5] == "default-metric" {
                    return vec![
                        opt("[Enter]", "Configure stub area"),
                        opt("no-summaries", "Do not inject summary LSAs (totally stubby)"),
                    ];
                }
            }
            if rel.len() == 8
                && rel[2] == "area"
                && rel[4] == "stub"
                && rel[5] == "no-summaries"
                && rel[6] == "default-metric"
            {
                return vec![opt("[Enter]", "Configure totally stubby area")];
            }
            if rel.len() == 6 && rel[2] == "area" && rel[4] == "nssa" && rel[5] == "default-lsa" {
                return vec![
                    opt("[Enter]", "Originate default LSA into NSSA"),
                    opt("default-metric", "Metric for NSSA default LSA"),
                    opt("type-7", "Originate Type-7 default LSA"),
                ];
            }
            if rel.len() == 7
                && rel[2] == "area"
                && rel[4] == "nssa"
                && rel[5] == "default-lsa"
                && rel[6] == "default-metric"
            {
                return vec![opt("<1..16777215>", "Default NSSA LSA metric")];
            }
            if rel.len() == 6 && rel[2] == "area" && rel[4] == "interface" {
                return vec![
                    opt("[Enter]", "Enable OSPFv3 on interface"),
                    opt("dead-interval", "OSPFv3 dead interval in seconds"),
                    opt("disable", "Disable OSPFv3 on interface"),
                    opt("hello-interval", "OSPFv3 hello interval in seconds"),
                    opt("interface-type", "OSPFv3 interface network type (p2p)"),
                    opt("metric", "OSPFv3 link cost"),
                    opt("mtu-ignore", "Ignore MTU mismatch on OSPFv3 interface"),
                    opt("passive", "Suppress OSPFv3 hellos on interface"),
                    opt("priority", "OSPFv3 DR election priority (0..255)"),
                ];
            }
            if rel.len() == 7 && rel[2] == "area" && rel[4] == "interface" {
                return match rel[6].as_str() {
                    "metric" => vec![opt("<1..65535>", "OSPFv3 interface metric")],
                    "priority" => vec![opt("<0..255>", "OSPFv3 interface priority")],
                    "hello-interval" | "dead-interval" => vec![opt("<1..65535>", "Interval in seconds")],
                    "interface-type" => vec![opt("p2p", "Point-to-point interface")],
                    _ => Vec::new(),
                };
            }
        }
        "bgp" if is_l3 => {
            let bgp_family_top = || {
                vec![
                    opt("evpn", "EVPN NLRI"),
                    opt("inet", "IPv4 NLRI"),
                    opt("inet-vpn", "L3VPN IPv4 NLRI"),
                    opt("inet6", "IPv6 NLRI"),
                    opt("inet6-vpn", "L3VPN IPv6 NLRI"),
                ]
            };
            let bgp_family_sub = |fam: &str| match fam {
                "evpn" => vec![opt("signaling", "Enable EVPN signaling")],
                "inet6" => vec![
                    opt("labeled-unicast", "IPv6 labeled-unicast NLRI (6PE)"),
                    opt("unicast", "Unicast NLRI"),
                ],
                "inet" | "inet-vpn" | "inet6-vpn" => vec![opt("unicast", "Unicast NLRI")],
                _ => Vec::new(),
            };
            let bgp_local_as_opts = || {
                vec![
                    opt("alias", "Treat local-as as an alias"),
                    opt("loops", "Allow local AS loops in AS path"),
                    opt("no-prepend-global-as", "Do not prepend global AS to external peers"),
                    opt("private", "Hide local AS from external peers"),
                ]
            };
            if rel.len() == 2 {
                return vec![
                    opt("cluster", "Route reflector cluster ID"),
                    opt("disable", "Disable BGP"),
                    opt("export", "Export policy name"),
                    opt("family", "Protocol family for BGP"),
                    opt("group", "BGP peer group"),
                    opt("import", "Import policy name"),
                    opt("local-address", "Local BGP session source IPv4/IPv6 address"),
                    opt("local-as", "Autonomous system number"),
                    opt("loops", "Allow local AS loops in AS path"),
                    opt("multihop", "Configure eBGP multihop"),
                    opt("multipath", "Allow BGP ECMP multipath"),
                    opt("peer-as", "Autonomous system number in plain number"),
                    opt("rib-group", "Routing table group for importing BGP routes"),
                ];
            }
            if rel.len() == 3 {
                return match rel[2].as_str() {
                    "cluster" => vec![opt("<ip-address>", "Route reflector cluster ID")],
                    "group" => vec![opt("<group-name>", "BGP peer group name")],
                    "export" | "import" => policy_name_options(dev),
                    "local-address" => vec![opt("<ip-address>", "Local BGP source IPv4 or IPv6 address")],
                    "local-as" => {
                        let mut v = vec![opt("<asn>", "Autonomous system number")];
                        v.extend(bgp_local_as_opts());
                        v
                    }
                    "loops" => vec![opt("<1..10>", "Maximum allowed AS loops")],
                    "multihop" => vec![
                        opt("no-nexthop-change", "Preserve BGP next-hop over eBGP multihop"),
                        opt("ttl", "Multihop IP TTL value"),
                    ],
                    "multipath" => vec![opt("multiple-as", "Allow ECMP across distinct AS paths")],
                    "peer-as" => vec![opt("<asn>", "Autonomous system number")],
                    "family" => bgp_family_top(),
                    "rib-group" => rib_group_name_options(dev),
                    _ => Vec::new(),
                };
            }
            if rel.len() == 4 && rel[2] == "family" {
                return bgp_family_sub(rel[3].as_str());
            }
            if rel.len() == 5 && rel[2] == "family" && rel[4] == "unicast" {
                return vec![
                    opt("[Enter]", "Enable unicast family"),
                    opt("rib-group", "Routing table group for this BGP family"),
                ];
            }
            if rel.len() == 5
                && rel[2] == "family"
                && rel[3] == "inet6"
                && rel[4] == "labeled-unicast"
            {
                return vec![
                    opt("[Enter]", "Enable IPv6 labeled-unicast NLRI (6PE)"),
                    opt("explicit-null", "Advertise IPv6 explicit-null label (2)"),
                ];
            }
            if rel.len() == 6
                && rel[2] == "family"
                && rel[3] == "inet6"
                && rel[4] == "labeled-unicast"
                && rel[5] == "explicit-null"
            {
                return vec![opt("[Enter]", "Advertise IPv6 explicit-null label (2)")];
            }
            if rel.len() == 6 && rel[2] == "family" && rel[4] == "unicast" && rel[5] == "rib-group" {
                return rib_group_name_options(dev);
            }
            if rel.len() == 4 && rel[2] == "local-as" {
                if rel[3] == "loops" {
                    return vec![opt("<1..10>", "Maximum allowed AS loops")];
                }
                if matches!(rel[3].as_str(), "alias" | "no-prepend-global-as" | "private") {
                    return Vec::new();
                }
                let mut v = vec![opt("[Enter]", "Commit local-as value")];
                v.extend(bgp_local_as_opts());
                return v;
            }
            if rel.len() == 5 && rel[2] == "local-as" && rel[4] == "loops" {
                return vec![opt("<1..10>", "Maximum allowed AS loops")];
            }
            if rel.len() == 4 && rel[2] == "multihop" && rel[3] == "ttl" {
                return vec![opt("<1..255>", "Multihop IP TTL value")];
            }
            if rel.len() == 4 && rel[2] == "group" {
                return vec![
                    opt("as-override", "Override peer AS with local AS"),
                    opt("cluster", "Route reflector cluster ID"),
                    opt("disable", "Disable BGP group"),
                    opt("export", "Export policy name"),
                    opt("family", "Protocol family for BGP group"),
                    opt("import", "Import policy name"),
                    opt("local-address", "Local BGP session source IPv4/IPv6 address"),
                    opt("local-as", "Local AS override"),
                    opt("loops", "Allow local AS loops in AS path"),
                    opt("multihop", "Configure eBGP multihop"),
                    opt("multipath", "Allow BGP ECMP multipath"),
                    opt("neighbor", "BGP neighbor IPv4 or IPv6 address"),
                    opt("peer-as", "Peer autonomous system"),
                    opt("rib-group", "Routing table group for importing BGP group routes"),
                    opt("type", "Peer type (internal | external)"),
                ];
            }
            if rel.len() == 5 && rel[2] == "group" {
                return match rel[4].as_str() {
                    "cluster" => vec![opt("<ip-address>", "Route reflector cluster ID")],
                    "export" | "import" => policy_name_options(dev),
                    "local-address" => vec![opt("<ip-address>", "Local BGP source IPv4 or IPv6 address")],
                    "local-as" => {
                        let mut v = vec![opt("<asn>", "Autonomous system number")];
                        v.extend(bgp_local_as_opts());
                        v
                    }
                    "peer-as" => vec![opt("<asn>", "Autonomous system number")],
                    "loops" => vec![opt("<1..10>", "Maximum allowed AS loops")],
                    "family" => bgp_family_top(),
                    "multipath" => vec![opt("multiple-as", "Allow ECMP across distinct AS paths")],
                    "multihop" => vec![
                        opt("no-nexthop-change", "Preserve BGP next-hop over eBGP multihop"),
                        opt("ttl", "Multihop IP TTL value"),
                    ],
                    "rib-group" => rib_group_name_options(dev),
                    "type" => vec![opt("external", "EBGP group"), opt("internal", "IBGP group")],
                    "neighbor" => vec![opt("<ip-address>", "BGP neighbor IPv4 or IPv6 address")],
                    _ => Vec::new(),
                };
            }
            if rel.len() == 6 && rel[2] == "group" && rel[4] == "family" {
                return bgp_family_sub(rel[5].as_str());
            }
            if rel.len() == 7 && rel[2] == "group" && rel[4] == "family" && rel[6] == "unicast" {
                return vec![
                    opt("[Enter]", "Enable unicast family"),
                    opt("rib-group", "Routing table group for this BGP group family"),
                ];
            }
            if rel.len() == 7
                && rel[2] == "group"
                && rel[4] == "family"
                && rel[5] == "inet6"
                && rel[6] == "labeled-unicast"
            {
                return vec![
                    opt("[Enter]", "Enable IPv6 labeled-unicast NLRI (6PE)"),
                    opt("explicit-null", "Advertise IPv6 explicit-null label (2)"),
                ];
            }
            if rel.len() == 8
                && rel[2] == "group"
                && rel[4] == "family"
                && rel[5] == "inet6"
                && rel[6] == "labeled-unicast"
                && rel[7] == "explicit-null"
            {
                return vec![opt("[Enter]", "Advertise IPv6 explicit-null label (2)")];
            }
            if rel.len() == 8
                && rel[2] == "group"
                && rel[4] == "family"
                && rel[6] == "unicast"
                && rel[7] == "rib-group"
            {
                return rib_group_name_options(dev);
            }
            if rel.len() == 6 && rel[2] == "group" && rel[4] == "local-as" {
                if rel[5] == "loops" {
                    return vec![opt("<1..10>", "Maximum allowed AS loops")];
                }
                if matches!(rel[5].as_str(), "alias" | "no-prepend-global-as" | "private") {
                    return Vec::new();
                }
                let mut v = vec![opt("[Enter]", "Commit local-as value")];
                v.extend(bgp_local_as_opts());
                return v;
            }
            if rel.len() == 7 && rel[2] == "group" && rel[4] == "local-as" && rel[6] == "loops" {
                return vec![opt("<1..10>", "Maximum allowed AS loops")];
            }
            if rel.len() == 6 && rel[2] == "group" && rel[4] == "multihop" && rel[5] == "ttl" {
                return vec![opt("<1..255>", "Multihop IP TTL value")];
            }
            if rel.len() == 6 && rel[2] == "group" && rel[4] == "neighbor" {
                return vec![
                    opt("as-override", "Override peer AS with local AS"),
                    opt("cluster", "Route reflector cluster ID"),
                    opt("description", "Neighbor description"),
                    opt("disable", "Disable BGP neighbor"),
                    opt("export", "Export policy"),
                    opt("family", "Protocol family for BGP neighbor"),
                    opt("import", "Import policy"),
                    opt("local-address", "Local source IPv4/IPv6 address"),
                    opt("local-as", "Local AS override"),
                    opt("loops", "Allow local AS loops in AS path"),
                    opt("multihop", "Configure eBGP multihop"),
                    opt("multipath", "Allow BGP ECMP multipath"),
                    opt("peer-as", "Peer autonomous system"),
                ];
            }
            if rel.len() == 7 && rel[2] == "group" && rel[4] == "neighbor" {
                return match rel[6].as_str() {
                    "cluster" => vec![opt("<ip-address>", "Route reflector cluster ID")],
                    "description" => vec![opt("<description>", "Neighbor description")],
                    "export" | "import" => policy_name_options(dev),
                    "family" => bgp_family_top(),
                    "local-address" => vec![opt("<ip-address>", "Local source IPv4 or IPv6 address")],
                    "local-as" => {
                        let mut v = vec![opt("<asn>", "Autonomous system number")];
                        v.extend(bgp_local_as_opts());
                        v
                    }
                    "loops" => vec![opt("<1..10>", "Maximum allowed AS loops")],
                    "multihop" => vec![
                        opt("no-nexthop-change", "Preserve BGP next-hop over eBGP multihop"),
                        opt("ttl", "Multihop IP TTL value"),
                    ],
                    "multipath" => vec![opt("multiple-as", "Allow ECMP across distinct AS paths")],
                    "peer-as" => vec![opt("<asn>", "Peer autonomous system")],
                    _ => Vec::new(),
                };
            }
            if rel.len() == 8 && rel[2] == "group" && rel[4] == "neighbor" {
                if rel[6] == "family" {
                    return bgp_family_sub(rel[7].as_str());
                }
                if rel[6] == "multihop" && rel[7] == "ttl" {
                    return vec![opt("<1..255>", "Multihop IP TTL value")];
                }
                if rel[6] == "local-as" {
                    if rel[7] == "loops" {
                        return vec![opt("<1..10>", "Maximum allowed AS loops")];
                    }
                    if matches!(rel[7].as_str(), "alias" | "no-prepend-global-as" | "private") {
                        return Vec::new();
                    }
                    let mut v = vec![opt("[Enter]", "Commit local-as value")];
                    v.extend(bgp_local_as_opts());
                    return v;
                }
            }
            if rel.len() == 9 && rel[2] == "group" && rel[4] == "neighbor" {
                if rel[6] == "family" && rel[8] == "unicast" {
                    return vec![
                        opt("[Enter]", "Enable unicast family"),
                        opt("rib-group", "Routing table group for this BGP neighbor family"),
                    ];
                }
                if rel[6] == "family" && rel[7] == "inet6" && rel[8] == "labeled-unicast" {
                    return vec![
                        opt("[Enter]", "Enable IPv6 labeled-unicast NLRI (6PE)"),
                        opt("explicit-null", "Advertise IPv6 explicit-null label (2)"),
                    ];
                }
                if rel[6] == "local-as" && rel[8] == "loops" {
                    return vec![opt("<1..10>", "Maximum allowed AS loops")];
                }
            }
            if rel.len() == 10
                && rel[2] == "group"
                && rel[4] == "neighbor"
                && rel[6] == "family"
            {
                if rel[8] == "unicast" && rel[9] == "rib-group" {
                    return rib_group_name_options(dev);
                }
                if rel[7] == "inet6" && rel[8] == "labeled-unicast" && rel[9] == "explicit-null" {
                    return vec![opt("[Enter]", "Advertise IPv6 explicit-null label (2)")];
                }
            }
        }
        "isis" if is_l3 => {
            if rel.len() == 2 {
                return vec![
                    opt("disable", "Disable IS-IS"),
                    opt("export", "Export policy name"),
                    opt("interface", "IS-IS enabled interface"),
                    opt("level", "Configure IS-IS level options"),
                    opt("no-ipv6-unicast", "Disable IPv6 unicast routing in IS-IS"),
                    opt("overload", "Set overload bit"),
                    opt("rib-group", "Routing table group for importing IS-IS routes"),
                    opt("topologies", "Configure IS-IS multi-topology routing"),
                ];
            }
            if rel.len() == 3 {
                return match rel[2].as_str() {
                    "export" => policy_name_options(dev),
                    "level" => vec![opt("1", "IS-IS Level 1"), opt("2", "IS-IS Level 2")],
                    "interface" => {
                        let mut v = vec![opt("all", "All interfaces")];
                        v.extend(all_logical_and_phys_ifs(dev));
                        v
                    }
                    "rib-group" => rib_group_name_options(dev),
                    "topologies" => vec![opt("ipv6-unicast", "Enable IPv6 unicast topology (MT-ISIS)")],
                    _ => Vec::new(),
                };
            }
            if rel.len() == 4 && rel[2] == "topologies" && rel[3] == "ipv6-unicast" {
                return vec![
                    opt("[Enter]", "Enable IPv6 unicast topology"),
                    opt("disable", "Disable IPv6 unicast topology"),
                ];
            }
            if rel.len() == 5
                && rel[2] == "topologies"
                && rel[3] == "ipv6-unicast"
                && rel[4] == "disable"
            {
                return vec![opt("[Enter]", "Disable IPv6 unicast topology")];
            }
            if rel.len() == 4 && rel[2] == "level" {
                return vec![
                    opt("disable", "Disable this IS-IS level"),
                    opt("wide-metrics-only", "Use wide metrics only"),
                ];
            }
            if rel.len() == 4 && rel[2] == "interface" {
                return vec![
                    opt("disable", "Disable IS-IS on interface"),
                    opt("level", "IS-IS level (1 | 2)"),
                    opt("metric", "IS-IS link metric"),
                    opt("passive", "Suppress IS-IS IIH on interface"),
                    opt("point-to-point", "Configure point-to-point interface"),
                ];
            }
            if rel.len() == 5 && rel[2] == "interface" {
                return match rel[4].as_str() {
                    "level" => vec![opt("1", "IS-IS Level 1"), opt("2", "IS-IS Level 2")],
                    "metric" => vec![opt("<1..16777215>", "IS-IS link metric")],
                    _ => Vec::new(),
                };
            }
            if rel.len() == 6 && rel[2] == "interface" && rel[4] == "level" {
                return vec![
                    opt("disable", "Disable this IS-IS level on interface"),
                    opt("metric", "IS-IS level-specific link metric"),
                    opt("priority", "IS-IS DIS election priority"),
                ];
            }
            if rel.len() == 7 && rel[2] == "interface" && rel[4] == "level" {
                return match rel[6].as_str() {
                    "metric" => vec![opt("<1..16777215>", "IS-IS level-specific link metric")],
                    "priority" => vec![opt("<0..127>", "IS-IS DIS priority")],
                    _ => Vec::new(),
                };
            }
        }
        "rip" if is_l3 => {
            if rel.len() == 2 {
                return vec![
                    opt("disable", "Disable RIP"),
                    opt("export", "Export policy name"),
                    opt("group", "RIP group configuration"),
                    opt("import", "Import policy name"),
                    opt("metric-in", "Metric value added to incoming routes"),
                    opt("rib-group", "Routing table group for importing RIP routes"),
                    opt("update-interval", "Interval between periodic updates"),
                ];
            }
            if rel.len() == 3 {
                return match rel[2].as_str() {
                    "group" => vec![opt("<group-name>", "RIP group name")],
                    "export" | "import" => policy_name_options(dev),
                    "metric-in" => vec![opt("<1..15>", "Metric value added to incoming routes")],
                    "rib-group" => rib_group_name_options(dev),
                    "update-interval" => vec![opt("<10..300>", "Update interval in seconds")],
                    _ => Vec::new(),
                };
            }
            if rel.len() == 4 && rel[2] == "group" {
                return vec![
                    opt("export", "Export policy name"),
                    opt("neighbor", "RIP enabled interface"),
                ];
            }
            if rel.len() == 5 && rel[2] == "group" {
                return match rel[4].as_str() {
                    "export" => policy_name_options(dev),
                    "neighbor" => all_logical_and_phys_ifs(dev),
                    _ => Vec::new(),
                };
            }
        }
        "ldp" | "mpls" if is_l3 => {
            if rel.len() == 2 {
                let mut v = vec![
                    opt("disable", "Disable protocol"),
                    opt("interface", "Enable on interface"),
                ];
                if rel[1] == "mpls" {
                    v.push(opt("icmp-tunneling", "Enable MPLS ICMP tunneling"));
                    v.push(opt(
                        "ipv6-tunneling",
                        "Enable IPv6 tunneling over MPLS (6PE/6VPE)",
                    ));
                    v.push(opt("label-switched-path", "Configure MPLS LSP"));
                    v.push(opt("no-propagate-ttl", "Do not propagate IP TTL into MPLS label"));
                    v.push(opt("path", "Configure MPLS explicit path"));
                } else {
                    v.push(opt("transport-address", "LDP transport address"));
                }
                v.sort_by(|a, b| a.0.cmp(&b.0));
                return v;
            }
            if rel.len() == 3 {
                if rel[2] == "interface" {
                    let mut v = vec![opt("all", "All interfaces")];
                    for (ifn, desc) in all_logical_and_phys_ifs(dev) {
                        v.push(opt(&ifn, &desc));
                    }
                    return v;
                }
                if rel[1] == "mpls" && rel[2] == "label-switched-path" {
                    return vec![opt("<lsp-name>", "MPLS label-switched path name")];
                }
                if rel[1] == "mpls" && rel[2] == "path" {
                    return vec![opt("<path-name>", "MPLS explicit path name")];
                }
                if rel[1] == "ldp" && rel[2] == "transport-address" {
                    return vec![
                        opt("<ip-address>", "LDP transport IPv4 address"),
                        opt("interface", "Use interface address"),
                        opt("router-id", "Use routing-options router-id"),
                    ];
                }
            }
            if rel.len() == 4 {
                if rel[2] == "interface" {
                    return vec![
                        opt("[Enter]", "Enable protocol on interface"),
                        opt("disable", "Disable protocol on interface"),
                    ];
                }
                if rel[1] == "mpls" && rel[2] == "label-switched-path" {
                    return vec![
                        opt("bandwidth", "LSP bandwidth reservation"),
                        opt("disable", "Disable LSP"),
                        opt("no-cspf", "Disable CSPF computation"),
                        opt("primary", "Primary explicit path"),
                        opt("secondary", "Secondary explicit path"),
                        opt("to", "LSP egress IPv4 destination"),
                    ];
                }
                if rel[1] == "mpls" && rel[2] == "path" {
                    return vec![opt("<hop-ip>", "Explicit path hop IPv4 address")];
                }
            }
            if rel.len() == 5 && rel[1] == "mpls" {
                if rel[2] == "label-switched-path" {
                    return match rel[4].as_str() {
                        "to" => vec![opt("<ip-address>", "LSP egress destination IPv4 address")],
                        "primary" | "secondary" => vec![opt("<path-name>", "Explicit path name")],
                        "bandwidth" => vec![opt("<rate>", "Bandwidth reservation (e.g. 100m)")],
                        _ => Vec::new(),
                    };
                }
                if rel[2] == "path" {
                    return vec![
                        opt("[Enter]", "Add hop to explicit path"),
                        opt("loose", "Loose hop"),
                        opt("strict", "Strict hop"),
                    ];
                }
            }
        }
        "router-advertisement" if is_l3 => {
            if rel.len() == 2 {
                return vec![opt("interface", "Interface for IPv6 Router Advertisements")];
            }
            if rel.len() == 3 && rel[2] == "interface" {
                return all_logical_and_phys_ifs(dev);
            }
            if rel.len() == 4 && rel[2] == "interface" {
                return vec![
                    opt("default-lifetime", "Router default lifetime (seconds)"),
                    opt("managed-configuration", "Set Managed Address Configuration (M) flag"),
                    opt("max-advertisement-interval", "Maximum RA interval (seconds)"),
                    opt("min-advertisement-interval", "Minimum RA interval (seconds)"),
                    opt("other-stateful-configuration", "Set Other Configuration (O) flag"),
                    opt("prefix", "IPv6 prefix to advertise in Router Advertisements"),
                ];
            }
            if rel.len() == 5 && rel[2] == "interface" {
                return match rel[4].as_str() {
                    "prefix" => vec![opt("<ipv6-prefix/len>", "IPv6 prefix/length to advertise")],
                    "default-lifetime"
                    | "max-advertisement-interval"
                    | "min-advertisement-interval" => vec![opt("<seconds>", "Interval in seconds")],
                    _ => Vec::new(),
                };
            }
        }
        _ => {}
    }
    Vec::new()
}

fn firewall_candidates(rel: &[String]) -> Vec<(String, String)> {
    if rel.len() == 1 {
        return vec![
            opt("family", "Protocol family (inet | inet6)"),
            opt("filter", "Configure stateless IPv4 firewall filter (shorthand)"),
            opt("policer", "Configure firewall policer"),
        ];
    }
    if rel[1] == "policer" {
        if rel.len() == 2 {
            return vec![opt("<policer-name>", "Firewall policer name")];
        }
        if rel.len() == 3 {
            return vec![
                opt("if-exceeding", "Traffic rate limits"),
                opt("then", "Action when traffic exceeds limits"),
            ];
        }
        if rel.len() == 4 && rel[3] == "if-exceeding" {
            return vec![
                opt("bandwidth-limit", "Bandwidth limit (e.g. 10m, 100k)"),
                opt("burst-size-limit", "Burst size limit (e.g. 100k, 1m)"),
            ];
        }
        if rel.len() == 5 && rel[3] == "if-exceeding" {
            return vec![opt("<limit>", "Bandwidth or burst size limit")];
        }
        if rel.len() == 4 && rel[3] == "then" {
            return vec![opt("discard", "Discard exceeding packets")];
        }
        return Vec::new();
    }
    // Support both `firewall family <fam> filter <f> term <t> ...` and shorthand `firewall filter <f> term <t> ...`
    let term_offset = if rel[1] == "family" {
        if rel.len() == 2 {
            return vec![
                opt("inet", "IPv4 firewall filters"),
                opt("inet6", "IPv6 firewall filters"),
            ];
        }
        if rel.len() == 3 {
            return vec![opt("filter", "Configure stateless firewall filter")];
        }
        if rel[3] != "filter" {
            return Vec::new();
        }
        4usize
    } else if rel[1] == "filter" {
        2usize
    } else {
        return Vec::new();
    };
    let sub = &rel[term_offset..];
    if sub.is_empty() {
        return vec![opt("<filter-name>", "Firewall filter name")];
    }
    if sub.len() == 1 {
        return vec![opt("term", "Firewall filter term")];
    }
    if sub[1] != "term" {
        return Vec::new();
    }
    if sub.len() == 2 {
        return vec![opt("<term-name>", "Filter term name")];
    }
    if sub.len() == 3 {
        return vec![
            opt("from", "Match criteria"),
            opt("then", "Action to take"),
        ];
    }
    if sub[3] == "from" {
        if sub.len() == 4 {
            return vec![
                opt("address", "Match source or destination CIDR"),
                opt("destination-address", "Match destination CIDR"),
                opt("destination-port", "Match TCP/UDP destination port or range"),
                opt("destination-prefix-list", "Match destination prefix-list"),
                opt("dscp", "Match DSCP code point"),
                opt("icmp-code", "Match ICMP code"),
                opt("icmp-type", "Match ICMP type"),
                opt("next-header", "Match IPv6 next-header"),
                opt("port", "Match source or destination port"),
                opt("prefix-list", "Match source or destination prefix-list"),
                opt("protocol", "Match IP protocol"),
                opt("source-address", "Match source CIDR"),
                opt("source-port", "Match TCP/UDP source port or range"),
                opt("source-prefix-list", "Match source prefix-list"),
                opt("tcp-established", "Match established TCP packets"),
                opt("tcp-initial", "Match initial TCP SYN packets"),
            ];
        }
        if sub.len() == 5 {
            return match sub[4].as_str() {
                "address" | "destination-address" | "source-address" => {
                    vec![opt("<cidr>", "IP prefix/length")]
                }
                "port" | "destination-port" | "source-port" => {
                    vec![opt("<port>", "TCP/UDP port number, range, or name")]
                }
                "prefix-list" | "destination-prefix-list" | "source-prefix-list" => {
                    vec![opt("<prefix-list>", "Prefix-list name")]
                }
                "protocol" | "next-header" => {
                    let mut v = vec![opt("<0..255>", "Numeric IP protocol")];
                    v.extend(ip_protocol_named_candidates());
                    v
                }
                "icmp-type" => vec![
                    opt("<type>", "ICMP type name or number (e.g. echo-request, 8)"),
                    opt("echo-reply", "ICMP echo reply (0)"),
                    opt("echo-request", "ICMP echo request (8)"),
                    opt("time-exceeded", "ICMP time exceeded (11)"),
                    opt("unreachable", "ICMP destination unreachable (3)"),
                ],
                "icmp-code" => vec![opt("<0..255>", "ICMP code")],
                "dscp" => vec![opt("<dscp>", "DSCP name or value (e.g. ef, af11)")],
                _ => Vec::new(),
            };
        }
        if sub.len() == 6
            && matches!(
                sub[4].as_str(),
                "address"
                    | "destination-address"
                    | "source-address"
                    | "prefix-list"
                    | "destination-prefix-list"
                    | "source-prefix-list"
                    | "protocol"
                    | "next-header"
                    | "port"
                    | "destination-port"
                    | "source-port"
                    | "icmp-type"
                    | "icmp-code"
                    | "dscp"
            )
        {
            return vec![
                opt("[Enter]", "Apply match condition"),
                opt("except", "Negate this match condition"),
            ];
        }
        return Vec::new();
    }
    if sub[3] == "then" {
        if sub.len() == 4 {
            return vec![
                opt("accept", "Accept matching packets"),
                opt("count", "Increment named counter"),
                opt("discard", "Discard matching packets silently"),
                opt("log", "Log matching packet header"),
                opt("next", "Continue to next term"),
                opt("packet-mode", "Bypass flow processing (packet-based)"),
                opt("policer", "Apply named firewall policer"),
                opt("reject", "Reject matching packets with ICMP unreachable"),
                opt("routing-instance", "Redirect packet to routing instance (FBF)"),
                opt("syslog", "Send log message to syslog"),
            ];
        }
        if sub.len() == 5 {
            return match sub[4].as_str() {
                "count" => vec![opt("<counter-name>", "Firewall counter name")],
                "policer" => vec![opt("<policer-name>", "Firewall policer name")],
                "routing-instance" => vec![opt("<instance-name>", "Forwarding routing instance")],
                "next" => vec![opt("term", "Continue evaluation at next term")],
                _ => Vec::new(),
            };
        }
    }
    Vec::new()
}

fn policy_options_candidates(dev: &Device, rel: &[String]) -> Vec<(String, String)> {
    if rel.len() == 1 {
        return vec![
            opt("as-path", "Define AS path regular expression"),
            opt("community", "Define BGP community"),
            opt("policy-statement", "Named routing policy statement"),
            opt("prefix-list", "Named IPv4 prefix list"),
        ];
    }
    if rel.len() == 2 {
        let mut v = Vec::new();
        if rel[1] == "policy-statement" {
            for pname in dev.policy_options.statements.keys() {
                v.push(opt(pname, "Configured policy statement"));
            }
        } else if rel[1] == "prefix-list" {
            for pl in dev.policy_options.prefix_lists.keys() {
                v.push(opt(pl, "Configured prefix-list"));
            }
        }
        v.push(opt("<name>", "Policy, prefix-list, community, or as-path name"));
        return v;
    }
    if rel.len() == 3 && rel[1] == "prefix-list" {
        return vec![opt("<cidr>", "IPv4 prefix/mask (e.g. 10.0.0.0/24)")];
    }
    if rel.len() == 3 && rel[1] == "as-path" {
        return vec![opt("<regex>", "AS path regular expression (e.g. \".*65000.*\")")];
    }
    if rel.len() == 3 && rel[1] == "community" {
        return vec![opt("members", "Community members (e.g. 65000:100)")];
    }
    if rel.len() == 4 && rel[1] == "community" && rel[3] == "members" {
        return vec![opt("<community>", "Community value (e.g. 65000:100 or target:65000:1)")];
    }
    if rel.len() == 3 && rel[1] == "policy-statement" {
        return vec![
            opt("from", "Default term match criteria"),
            opt("term", "Named policy evaluation term"),
            opt("then", "Default term action"),
        ];
    }
    if rel[1] == "policy-statement" {
        // Default term: `policy-statement <name> from|then ...`
        if rel.len() == 4 && rel[3] == "term" {
            return vec![opt("<term-name>", "Policy term name")];
        }
        if rel.len() == 5 && rel[3] == "term" {
            return vec![
                opt("from", "Match conditions"),
                opt("then", "Action parameters"),
            ];
        }
        let clause_idx = if rel.len() >= 4 && (rel[3] == "from" || rel[3] == "then") {
            Some(3)
        } else if rel.len() >= 6 && rel[3] == "term" && (rel[5] == "from" || rel[5] == "then") {
            Some(5)
        } else {
            None
        };
        if let Some(ci) = clause_idx {
            let clause = rel[ci].as_str();
            if rel.len() == ci + 1 {
                return if clause == "from" {
                    vec![
                        opt("as-path", "Match BGP AS path regular expression"),
                        opt("community", "Match BGP community"),
                        opt("instance", "Match source routing instance (master or instance name)"),
                        opt("interface", "Match direct route source interface"),
                        opt("neighbor", "Match peer neighbor address"),
                        opt("prefix-list", "Match named prefix-list"),
                        opt("prefix-list-filter", "Match named prefix-list with match type"),
                        opt("protocol", "Match source protocol (direct | static | ospf | isis | rip | bgp)"),
                        opt("route-filter", "Match prefix range"),
                        opt("tag", "Match route tag"),
                    ]
                } else {
                    vec![
                        opt("accept", "Accept matching route"),
                        opt("as-path-prepend", "Prepend AS numbers to BGP AS path"),
                        opt("community", "Modify BGP communities (add | delete | set)"),
                        opt("external", "Set OSPF external route type (type 1 | type 2)"),
                        opt("load-balance", "Configure forwarding-table load-balance"),
                        opt("local-preference", "Set BGP local preference"),
                        opt("metric", "Set IGP/MED metric"),
                        opt("next", "Continue to next term or policy"),
                        opt("next-hop", "Override next-hop (self)"),
                        opt("origin", "Set BGP origin attribute (igp | egp | incomplete)"),
                        opt("preference", "Set route preference"),
                        opt("reject", "Reject matching route"),
                        opt("tag", "Set route tag"),
                    ]
                };
            }
            if rel.len() == ci + 2 {
                let key = rel[ci + 1].as_str();
                if clause == "from" {
                    return match key {
                        "as-path" => {
                            let mut v: Vec<_> = dev
                                .policy_options
                                .as_paths
                                .keys()
                                .map(|a| opt(a, "Configured AS path"))
                                .collect();
                            v.push(opt("<as-path-name>", "AS path name"));
                            v
                        }
                        "community" => {
                            let mut v: Vec<_> = dev
                                .policy_options
                                .communities
                                .keys()
                                .map(|c| opt(c, "Configured community"))
                                .collect();
                            v.push(opt("<community-name>", "Community name"));
                            v
                        }
                        "instance" => {
                            let mut v = vec![opt("master", "Global master routing instance (inet.0)")];
                            for ri in dev.routing_instances.keys() {
                                v.push(opt(ri, "Routing instance name"));
                            }
                            v.push(opt("<instance-name>", "Routing instance name"));
                            v
                        }
                        "interface" => all_logical_and_phys_ifs(dev),
                        "neighbor" => vec![opt("<ip-address>", "Neighbor IP address")],
                        "prefix-list" | "prefix-list-filter" => {
                            let mut v: Vec<_> = dev
                                .policy_options
                                .prefix_lists
                                .keys()
                                .map(|pl| opt(pl, "Configured prefix-list"))
                                .collect();
                            v.push(opt("<prefix-list>", "Prefix-list name"));
                            v
                        }
                        "protocol" => vec![
                            opt("aggregate", "Aggregate routes"),
                            opt("bgp", "Border Gateway Protocol"),
                            opt("direct", "Directly connected routes"),
                            opt("generate", "Generated routes"),
                            opt("isis", "IS-IS routes"),
                            opt("ldp", "Label Distribution Protocol"),
                            opt("local", "Local interface routes"),
                            opt("ospf", "OSPF routes"),
                            opt("ospf3", "OSPFv3 routes"),
                            opt("rip", "RIP routes"),
                            opt("rsvp", "RSVP routes"),
                            opt("static", "Static routes"),
                        ],
                        "route-filter" => vec![opt("<prefix/len>", "Route prefix/length")],
                        "tag" => vec![opt("<tag>", "Numeric route tag")],
                        _ => Vec::new(),
                    };
                }
                return match key {
                    "as-path-prepend" => vec![opt("<as-numbers>", "Quoted AS number list")],
                    "community" => vec![
                        opt("add", "Add community to route"),
                        opt("delete", "Delete community from route"),
                        opt("set", "Replace communities on route"),
                    ],
                    "external" => vec![opt("type", "OSPF external metric type (1 | 2)")],
                    "load-balance" => vec![opt("per-packet", "Per-flow ECMP load balancing")],
                    "local-preference" => vec![opt("<0..4294967295>", "BGP local preference")],
                    "metric" => vec![opt("<0..4294967295>", "IGP/MED metric")],
                    "next" => vec![
                        opt("policy", "Continue evaluation at next policy"),
                        opt("term", "Continue evaluation at next term"),
                    ],
                    "next-hop" => vec![
                        opt("self", "Set next-hop to self"),
                        opt("<ip-address>", "Next-hop IP address"),
                    ],
                    "origin" => vec![
                        opt("egp", "EGP origin attribute"),
                        opt("igp", "IGP origin attribute"),
                        opt("incomplete", "Incomplete origin attribute"),
                    ],
                    "preference" => vec![opt("<0..255>", "Route preference")],
                    "tag" => vec![opt("<tag>", "Numeric route tag")],
                    _ => Vec::new(),
                };
            }
            if rel.len() == ci + 3 {
                let key = rel[ci + 1].as_str();
                if clause == "from" && (key == "route-filter" || key == "prefix-list-filter") {
                    let mut v = vec![
                        opt("exact", "Match exact prefix"),
                        opt("longer", "Match longer prefixes"),
                        opt("orlonger", "Match prefix or longer"),
                        opt("prefix-length-range", "Match prefix length range (/lo-/hi)"),
                        opt("upto", "Match up to maximum prefix length (/len)"),
                    ];
                    if key == "route-filter" {
                        v.push(opt("through", "Match through destination prefix"));
                    }
                    return v;
                }
                if clause == "then" && key == "community" {
                    let mut v: Vec<_> = dev
                        .policy_options
                        .communities
                        .keys()
                        .map(|c| opt(c, "Configured community"))
                        .collect();
                    v.push(opt("<community-name>", "Community name"));
                    return v;
                }
                if clause == "then" && key == "external" && rel[ci + 2] == "type" {
                    return vec![
                        opt("1", "OSPF External Type 1 (seed + internal cost)"),
                        opt("2", "OSPF External Type 2 (constant seed metric)"),
                    ];
                }
            }
            if rel.len() == ci + 4
                && clause == "from"
                && (rel[ci + 1] == "route-filter" || rel[ci + 1] == "prefix-list-filter")
            {
                return match rel[ci + 3].as_str() {
                    "upto" => {
                        vec![opt("</len>", "Maximum prefix length, e.g. /24")]
                    }
                    "prefix-length-range" => {
                        vec![opt("</lo-/hi>", "Prefix length range, e.g. /22-/24")]
                    }
                    "through" if rel[ci + 1] == "route-filter" => {
                        vec![opt("<prefix/len>", "Upper bound prefix/len")]
                    }
                    "exact" | "longer" | "orlonger" => vec![
                        opt("[Enter]", "Match prefix without inline action"),
                        opt("accept", "Accept matching route"),
                        opt("reject", "Reject matching route"),
                    ],
                    _ => Vec::new(),
                };
            }
            if rel.len() == ci + 5
                && clause == "from"
                && ((rel[ci + 1] == "route-filter"
                    && matches!(
                        rel[ci + 3].as_str(),
                        "upto" | "prefix-length-range" | "through"
                    ))
                    || (rel[ci + 1] == "prefix-list-filter"
                        && matches!(rel[ci + 3].as_str(), "upto" | "prefix-length-range")))
            {
                return vec![
                    opt("[Enter]", "Match prefix without inline action"),
                    opt("accept", "Accept matching route"),
                    opt("reject", "Reject matching route"),
                ];
            }
        }
    }
    Vec::new()
}

fn routing_instances_candidates(
    dev: &Device,
    rel: &[String],
    is_switch: bool,
    is_l3: bool,
) -> Vec<(String, String)> {
    if rel.len() == 1 {
        let mut v: Vec<_> = dev
            .routing_instances
            .keys()
            .map(|n| opt(n, "Routing instance name"))
            .collect();
        v.push(opt("<instance-name>", "New virtual-router or vrf name"));
        return v;
    }
    if rel.len() == 2 {
        return vec![
            opt("instance-type", "virtual-router or vrf"),
            opt("interface", "Bind interface to instance"),
            opt("protocols", "Instance-scoped routing protocols"),
            opt("route-distinguisher", "VRF route distinguisher (e.g. 65000:1)"),
            opt("routing-options", "Instance-scoped static routes"),
            opt("vrf-target", "Route target community (target:AS:VAL)"),
        ];
    }
    match rel[2].as_str() {
        "instance-type" if rel.len() == 3 => vec![
            opt("forwarding", "Filter-based forwarding instance"),
            opt("virtual-router", "Virtual router instance"),
            opt("vrf", "L3VPN VRF instance"),
        ],
        "interface" if rel.len() == 3 => {
            let mut v = all_logical_and_phys_ifs(dev);
            v.push(opt("<interface-name>", "Interface to bind to instance"));
            v
        }
        "route-distinguisher" if rel.len() == 3 => {
            vec![opt("<rd>", "Route distinguisher (e.g. 65000:1)")]
        }
        "vrf-target" if rel.len() == 3 => vec![
            opt("<target:AS:VAL>", "Route target community"),
            opt("export", "Export route target community"),
            opt("import", "Import route target community"),
        ],
        "vrf-target" if rel.len() == 4 && (rel[3] == "import" || rel[3] == "export") => {
            vec![opt("<target:AS:VAL>", "Route target community")]
        }
        "protocols" => protocols_candidates(dev, &rel[2..], is_switch, is_l3),
        "routing-options" => routing_options_candidates(dev, &rel[2..], is_l3),
        _ => Vec::new(),
    }
}

fn ip_protocol_named_candidates() -> Vec<(String, String)> {
    vec![
        opt("ah", "IP Security authentication header"),
        opt("egp", "Exterior gateway protocol"),
        opt("esp", "IPSec Encapsulating Security Payload"),
        opt("gre", "Generic routing encapsulation"),
        opt("icmp", "Internet Control Message Protocol"),
        opt("icmp6", "Internet Control Message Protocol Version 6"),
        opt("igmp", "Internet Group Management Protocol"),
        opt("ipip", "IP in IP"),
        opt("ospf", "Open Shortest Path First"),
        opt("pim", "Protocol Independent Multicast"),
        opt("rsvp", "Resource Reservation Protocol"),
        opt("sctp", "Stream Control Transmission Protocol"),
        opt("tcp", "Transmission Control Protocol"),
        opt("udp", "User Datagram Protocol"),
    ]
}

fn security_protocol_candidates() -> Vec<(String, String)> {
    let mut v = vec![opt("<protocol-number>", "Numeric protocol value (0 .. 255)")];
    v.extend(ip_protocol_named_candidates());
    v
}

fn show_security_candidates(dev: &Device, tokens: &[String], depth: usize) -> Vec<(String, String)> {
    let sec_top = vec![
        opt("address-book", "Show security address book entries"),
        opt("alarms", "Show active security alarm information"),
        opt("alg", "Show Application Layer Gateway status"),
        opt("flow", "Show flow information"),
        opt("ike", "Show Internet Key Exchange information"),
        opt("ipsec", "Show IP Security information"),
        opt("log", "Show auditable security log information"),
        opt("match-policies", "Show security match policies"),
        opt("nat", "Show Network Address Translation information"),
        opt("policies", "Show security firewall policies"),
        opt("screen", "Show screen service information"),
        opt("zones", "Show security zone information"),
    ];
    if depth == 2 {
        return sec_top;
    }
    let s2 = tokens.get(2).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
    let r2 = match match_subcommand(&s2, &sec_top) {
        SubMatch::Exact(r) | SubMatch::Unique(r) => r,
        SubMatch::Ambiguous(m) => return if depth == 3 { m } else { Vec::new() },
        SubMatch::None => return Vec::new(),
    };
    if r2 == "address-book" {
        if depth == 3 {
            let mut v = vec![
                opt("[Enter]", "Show all address books"),
                opt("global", "Show global address book"),
            ];
            for b in dev.security.named_address_books.keys() {
                v.push(opt(b, "Named address book"));
            }
            for z in dev.security.zones.keys() {
                v.push(opt(z, "Security zone address book"));
            }
            return v;
        }
        if depth == 4 {
            return vec![opt("[Enter]", "Execute this command")];
        }
        return Vec::new();
    }
    if r2 == "alg" {
        if depth == 3 {
            return vec![
                opt("[Enter]", "Show ALG status"),
                opt("status", "Show Application Layer Gateway status"),
            ];
        }
        if depth == 4 && tokens.get(3).is_some_and(|s| matches_prefix(s, "status")) {
            return vec![opt("[Enter]", "Execute this command")];
        }
        return Vec::new();
    }
    if r2 == "alarms" && depth == 3 {
        return vec![opt("[Enter]", "Execute this command")];
    }
    if r2 == "log" {
        let used = &tokens[3..depth.min(tokens.len())];
        let scan = scan_flags(
            used,
            &["destination-address", "policy-name", "protocol", "source-address"],
            &["detail"],
        );
        if scan.had_earlier_ambiguous {
            return Vec::new();
        }
        if let Some(amb) = &scan.ambiguous_last {
            return filter_ambiguous_flag_opts(
                vec![
                    opt("destination-address", "Destination address filter"),
                    opt("detail", "Show detail log and alarm information"),
                    opt("policy-name", "Policy name filter"),
                    opt("protocol", "Protocol filter"),
                    opt("source-address", "Source address filter"),
                ],
                amb,
            );
        }
        if let Some(flag) = scan.expecting_value_for {
            return match flag {
                "policy-name" => {
                    let mut v: Vec<_> = dev
                        .security
                        .policies
                        .iter()
                        .chain(dev.security.global_policies.iter())
                        .map(|p| opt(&p.name, "Policy name"))
                        .collect();
                    v.push(opt("<policy-name>", "Policy name filter"));
                    v
                }
                "source-address" | "destination-address" => {
                    vec![opt("<ip-address>", "IP address or prefix filter")]
                }
                "protocol" => security_protocol_candidates(),
                _ => Vec::new(),
            };
        }
        let has_flag = |name: &str| scan.seen.contains(&name);
        let mut v = vec![opt("[Enter]", "Execute this command")];
        if !has_flag("destination-address") {
            v.push(opt("destination-address", "Destination address filter"));
        }
        if !has_flag("detail") {
            v.push(opt("detail", "Show detail log and alarm information"));
        }
        if !has_flag("policy-name") {
            v.push(opt("policy-name", "Policy name filter"));
        }
        if !has_flag("protocol") {
            v.push(opt("protocol", "Protocol filter"));
        }
        if !has_flag("source-address") {
            v.push(opt("source-address", "Source address filter"));
        }
        return v;
    }
    if r2 == "zones" {
        let zone_opts = vec![
            opt("[Enter]", "Execute this command"),
            opt("detail", "Display detailed output (default)"),
            opt("terse", "Display terse output"),
            opt("type", "Show zones of given type"),
        ];
        if depth == 3 {
            let mut v = zone_opts;
            for z in dev.security.zones.keys() {
                v.push(opt(z, "Security zone name"));
            }
            v.push(opt("<name>", "Show information for a specified zone"));
            return v;
        }
        let prev = tokens
            .get(depth.saturating_sub(1))
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();
        if depth == 4 {
            return match match_subcommand(&prev, &zone_opts) {
                SubMatch::Exact("type") | SubMatch::Unique("type") => vec![
                    opt("functional", "Functional zones"),
                    opt("security", "Security zones"),
                ],
                SubMatch::Exact("detail")
                | SubMatch::Unique("detail")
                | SubMatch::Exact("terse")
                | SubMatch::Unique("terse") => vec![opt("[Enter]", "Execute this command")],
                SubMatch::Ambiguous(m) => m,
                SubMatch::None => Vec::new(),
                _ => Vec::new(),
            };
        }
        return Vec::new();
    }
    if r2 == "policies" {
        let used = &tokens[3..depth.min(tokens.len())];
        let scan = scan_flags(
            used,
            &["from-zone", "policy-name", "to-zone"],
            &["detail", "global", "hit-count", "zone-context"],
        );
        if scan.had_earlier_ambiguous {
            return Vec::new();
        }
        if let Some(amb) = &scan.ambiguous_last {
            return filter_ambiguous_flag_opts(
                vec![
                    opt("detail", "Show the detailed information"),
                    opt("from-zone", "Show the policy information matching the given source zone"),
                    opt("global", "Show the policy information of global policies"),
                    opt("hit-count", "Show the hit count of policies"),
                    opt("policy-name", "Show the policy information matching the given policy name"),
                    opt("to-zone", "Show the policy information matching the given destination zone"),
                    opt("zone-context", "Show the count of policies in each context"),
                ],
                amb,
            );
        }
        if let Some(flag) = scan.expecting_value_for {
            return match flag {
                "from-zone" | "to-zone" => {
                    let mut v: Vec<_> =
                        dev.security.zones.keys().map(|z| opt(z, "Zone name")).collect();
                    v.push(opt("<zone-name>", "Security zone name"));
                    v
                }
                "policy-name" => {
                    let mut v: Vec<_> = dev
                        .security
                        .policies
                        .iter()
                        .chain(dev.security.global_policies.iter())
                        .map(|p| opt(&p.name, "Policy name"))
                        .collect();
                    v.push(opt("<policy-name>", "Security policy name"));
                    v
                }
                _ => Vec::new(),
            };
        }
        let has_flag = |name: &str| scan.seen.contains(&name);
        let mut v = vec![opt("[Enter]", "Execute this command")];
        if !has_flag("detail") {
            v.push(opt("detail", "Show the detailed information"));
        }
        if !has_flag("from-zone") && !has_flag("global") {
            v.push(opt("from-zone", "Show the policy information matching the given source zone"));
        }
        if !has_flag("global") && !has_flag("from-zone") && !has_flag("to-zone") {
            v.push(opt("global", "Show the policy information of global policies"));
        }
        if !has_flag("hit-count") {
            v.push(opt("hit-count", "Show the hit count of policies"));
        }
        if !has_flag("policy-name") {
            v.push(opt("policy-name", "Show the policy information matching the given policy name"));
        }
        if !has_flag("to-zone") && !has_flag("global") {
            v.push(opt("to-zone", "Show the policy information matching the given destination zone"));
        }
        if !has_flag("zone-context") {
            v.push(opt("zone-context", "Show the count of policies in each context"));
        }
        return v;
    }
    if r2 == "match-policies" {
        let used = &tokens[3..depth.min(tokens.len())];
        let scan = scan_flags(
            used,
            &[
                "destination-ip",
                "destination-port",
                "from-zone",
                "protocol",
                "source-ip",
                "source-port",
                "to-zone",
            ],
            &["global"],
        );
        if scan.had_earlier_ambiguous {
            return Vec::new();
        }
        if let Some(amb) = &scan.ambiguous_last {
            return filter_ambiguous_flag_opts(
                vec![
                    opt("destination-ip", "Match policy for the given destination IP"),
                    opt("destination-port", "Match policy for the given destination port (1..65535)"),
                    opt("from-zone", "Match policy for the given source zone"),
                    opt("global", "Match global policy"),
                    opt("protocol", "Match policy for the given protocol"),
                    opt("source-ip", "Match policy for the given source IP"),
                    opt("source-port", "Match policy for the given source port (1..65535)"),
                    opt("to-zone", "Match policy for the given destination zone"),
                ],
                amb,
            );
        }
        if let Some(flag) = scan.expecting_value_for {
            return match flag {
                "from-zone" | "to-zone" => zone_name_options(dev),
                "protocol" => security_protocol_candidates(),
                "source-ip" | "destination-ip" => vec![opt("<ip-address>", "IPv4 address")],
                "source-port" | "destination-port" => {
                    vec![opt("<1..65535>", "TCP/UDP port number")]
                }
                _ => Vec::new(),
            };
        }
        let has_flag = |name: &str| scan.seen.contains(&name);
        let mut v = Vec::new();
        if has_flag("source-ip") && has_flag("destination-ip") {
            v.push(opt("[Enter]", "Execute this command"));
        }
        if !has_flag("destination-ip") {
            v.push(opt("destination-ip", "Match policy for the given destination IP"));
        }
        if !has_flag("destination-port") {
            v.push(opt("destination-port", "Match policy for the given destination port (1..65535)"));
        }
        if !has_flag("from-zone") {
            v.push(opt("from-zone", "Match policy for the given source zone"));
        }
        if !has_flag("global") {
            v.push(opt("global", "Match global policy"));
        }
        if !has_flag("protocol") {
            v.push(opt("protocol", "Match policy for the given protocol"));
        }
        if !has_flag("source-ip") {
            v.push(opt("source-ip", "Match policy for the given source IP"));
        }
        if !has_flag("source-port") {
            v.push(opt("source-port", "Match policy for the given source port (1..65535)"));
        }
        if !has_flag("to-zone") {
            v.push(opt("to-zone", "Match policy for the given destination zone"));
        }
        return v;
    }
    if r2 == "flow" {
        let flow_opts = vec![
            opt("[Enter]", "Show flow status"),
            opt("session", "Show session table"),
            opt("statistics", "Show flow statistics"),
            opt("status", "Show flow status"),
        ];
        if depth == 3 {
            return flow_opts;
        }
        let s3 = tokens.get(3).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
        let r3 = match match_subcommand(&s3, &flow_opts) {
            SubMatch::Exact(r) | SubMatch::Unique(r) => r,
            SubMatch::Ambiguous(m) => return if depth == 4 { m } else { Vec::new() },
            SubMatch::None => return Vec::new(),
        };
        if depth >= 4 && r3 == "session" {
            let used = &tokens[4..depth.min(tokens.len())];
            let scan = scan_flags(
                used,
                &["destination-prefix", "protocol", "source-prefix"],
                &["summary"],
            );
            if scan.had_earlier_ambiguous {
                return Vec::new();
            }
            if let Some(amb) = &scan.ambiguous_last {
                return filter_ambiguous_flag_opts(
                    vec![
                        opt("destination-prefix", "Destination IP prefix or address"),
                        opt("protocol", "IP protocol name or number"),
                        opt("source-prefix", "Source IP prefix or address"),
                        opt("summary", "Show output summary"),
                    ],
                    amb,
                );
            }
            if let Some(flag) = scan.expecting_value_for {
                return match flag {
                    "protocol" => security_protocol_candidates(),
                    "source-prefix" | "destination-prefix" => {
                        vec![opt("<prefix/len>", "IPv4 prefix or address")]
                    }
                    _ => Vec::new(),
                };
            }
            let has_flag = |name: &str| scan.seen.contains(&name);
            let mut v = vec![opt("[Enter]", "Execute this command")];
            if !has_flag("destination-prefix") {
                v.push(opt("destination-prefix", "Destination IP prefix or address"));
            }
            if !has_flag("protocol") {
                v.push(opt("protocol", "IP protocol name or number"));
            }
            if !has_flag("source-prefix") {
                v.push(opt("source-prefix", "Source IP prefix or address"));
            }
            if !has_flag("summary") {
                v.push(opt("summary", "Show output summary"));
            }
            return v;
        }
        if depth == 4 {
            return vec![opt("[Enter]", "Execute this command")];
        }
    }
    if r2 == "nat" {
        let nat_opts = vec![
            opt("[Enter]", "Show NAT summary"),
            opt("destination", "Show destination NAT information"),
            opt("interface-nat-ports", "Show interface NAT port allocation"),
            opt("proxy-arp", "Show proxy ARP configuration"),
            opt("resource-usage", "Show NAT resource usage"),
            opt("source", "Show source NAT information"),
            opt("static", "Show static NAT information"),
        ];
        if depth == 3 {
            return nat_opts;
        }
        let s3 = tokens.get(3).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
        let nat_sub = match match_subcommand(&s3, &nat_opts) {
            SubMatch::Exact(r) | SubMatch::Unique(r) => r,
            SubMatch::Ambiguous(m) => return if depth == 4 { m } else { Vec::new() },
            SubMatch::None => return Vec::new(),
        };
        if depth == 4 {
            return match nat_sub {
                "interface-nat-ports" | "proxy-arp" => vec![opt("[Enter]", "Execute this command")],
                "resource-usage" => vec![
                    opt("source-pool", "Show source pool resource usage information"),
                ],
                "static" => vec![
                    opt("rule", "Show static NAT rule information"),
                    opt("summary", "Show static NAT summary information"),
                ],
                "source" | "destination" => vec![
                    opt("pool", "Show NAT pool information"),
                    opt("rule", "Show NAT rule-set information"),
                    opt("summary", "Show NAT summary information"),
                ],
                _ => Vec::new(),
            };
        }
        let s4 = tokens.get(4).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
        if depth == 5 {
            return match nat_sub {
                "resource-usage" if matches_prefix(&s4, "source-pool") => vec![
                    opt("<pool-name>", "Source address pool name"),
                    opt("all", "Display all source NAT pool resource usage"),
                ],
                "static" => match resolve_command_name(&s4, &["rule", "summary"]) {
                    Ok("rule") => vec![
                        opt("<rule-name>", "Static NAT rule name"),
                        opt("all", "Display all static NAT rule information"),
                    ],
                    Ok("summary") => vec![opt("[Enter]", "Execute this command")],
                    _ => Vec::new(),
                },
                "source" | "destination" => match resolve_command_name(&s4, &["pool", "rule", "summary"]) {
                    Ok("pool") | Ok("rule") => vec![
                        opt("all", "Show all entries"),
                        opt("<name>", "Pool or rule name"),
                    ],
                    Ok("summary") => vec![opt("[Enter]", "Execute this command")],
                    _ => Vec::new(),
                },
                _ => Vec::new(),
            };
        }
        if depth == 6 {
            return match nat_sub {
                "resource-usage" if matches_prefix(&s4, "source-pool") => {
                    vec![opt("[Enter]", "Execute this command")]
                }
                "static" if matches_prefix(&s4, "rule") => {
                    vec![opt("[Enter]", "Execute this command")]
                }
                "source" | "destination"
                    if matches!(
                        resolve_command_name(&s4, &["pool", "rule", "summary"]),
                        Ok("pool") | Ok("rule")
                    ) =>
                {
                    vec![opt("[Enter]", "Execute this command")]
                }
                _ => Vec::new(),
            };
        }
        return Vec::new();
    }
    if r2 == "screen" {
        let scr_opts = vec![
            opt("[Enter]", "Show screen status"),
            opt("ids-option", "Show status of screen object"),
            opt("statistics", "Show screen attack statistics information"),
            opt("status", "Show screen data"),
        ];
        if depth == 3 {
            return scr_opts;
        }
        let s3 = tokens.get(3).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
        let r3 = match match_subcommand(&s3, &scr_opts) {
            SubMatch::Exact(r) | SubMatch::Unique(r) => r,
            SubMatch::Ambiguous(m) => return if depth == 4 { m } else { Vec::new() },
            SubMatch::None => return Vec::new(),
        };
        if depth == 4 && r3 == "ids-option" {
            let mut v: Vec<_> = dev
                .security
                .screens
                .keys()
                .map(|s| opt(s, "Configured screen object"))
                .collect();
            v.push(opt("<screen-name>", "Screen object name"));
            return v;
        }
        if depth == 4 {
            return vec![opt("[Enter]", "Execute this command")];
        }
        if depth == 5 && r3 == "ids-option" {
            return vec![opt("[Enter]", "Show specified screen object")];
        }
    }
    if r2 == "ike" {
        let ike_opts = vec![
            opt("active-peer", "Show IKE active peers"),
            opt("debug-status", "Show current enabled IKE debug information"),
            opt("pre-shared-key", "Show IKE pre-shared key information"),
            opt("security-associations", "Show IKE security association information"),
        ];
        if depth == 3 {
            return ike_opts;
        }
        if depth == 4 {
            let s3 = tokens.get(3).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
            return match match_subcommand(&s3, &ike_opts) {
                SubMatch::Exact(_) | SubMatch::Unique(_) => {
                    vec![opt("[Enter]", "Execute this command")]
                }
                SubMatch::Ambiguous(m) => m,
                SubMatch::None => Vec::new(),
            };
        }
    }
    if r2 == "ipsec" {
        let ipsec_opts = vec![
            opt(
                "control-plane-security-associations",
                "Show IPSec control plane security association information",
            ),
            opt("inactive-tunnels", "Inactive-tunnels"),
            opt("next-hop-tunnels", "Show manual and auto next-hop-tunnel entries"),
            opt("security-associations", "Show IPSec security association information"),
            opt("statistics", "Show IPSec statistics"),
            opt("traffic-selector", "Show traffic-selector information for a st0 interface"),
            opt("tunnel-events-statistics", "Show tunnel event statistics"),
        ];
        if depth == 3 {
            return ipsec_opts;
        }
        if depth == 4 {
            let s3 = tokens.get(3).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
            return match match_subcommand(&s3, &ipsec_opts) {
                SubMatch::Exact(_) | SubMatch::Unique(_) => {
                    vec![opt("[Enter]", "Execute this command")]
                }
                SubMatch::Ambiguous(m) => m,
                SubMatch::None => Vec::new(),
            };
        }
    }
    Vec::new()
}

fn applications_candidates(dev: &Device, rel: &[String]) -> Vec<(String, String)> {
    if rel.len() == 1 {
        return vec![
            opt("application", "Define an application"),
            opt("application-set", "Define an application set"),
        ];
    }
    if rel.len() == 2 {
        if rel[1] == "application" || rel[1] == "application-set" {
            return vec![opt("<name>", "Application or application-set name")];
        }
        return Vec::new();
    }
    if rel[1] == "application" {
        if rel.len() == 3 {
            return vec![
                opt("description", "Text description of application"),
                opt("destination-port", "Match TCP/UDP destination port"),
                opt("icmp-code", "Match ICMP message code"),
                opt("icmp-type", "Match ICMP message type"),
                opt("icmp6-code", "Match ICMPv6 message code"),
                opt("icmp6-type", "Match ICMPv6 message type"),
                opt("inactivity-timeout", "Application-specific inactivity timeout"),
                opt("protocol", "Match IP protocol type"),
                opt("source-port", "Match TCP/UDP source port"),
                opt("term", "Define individual application protocols"),
            ];
        }
        if rel.len() == 4 && rel[3] == "term" {
            return vec![opt("<term-name>", "Application term name")];
        }
        if rel.len() == 5 && rel[3] == "term" {
            return vec![
                opt("destination-port", "Match TCP/UDP destination port"),
                opt("icmp-code", "Match ICMP message code"),
                opt("icmp-type", "Match ICMP message type"),
                opt("icmp6-code", "Match ICMPv6 message code"),
                opt("icmp6-type", "Match ICMPv6 message type"),
                opt("protocol", "Match IP protocol type"),
                opt("source-port", "Match TCP/UDP source port"),
            ];
        }
        if rel.last().is_some_and(|s| s == "protocol") {
            let mut v = vec![opt("<0..255>", "Numeric IP protocol number")];
            v.extend(ip_protocol_named_candidates());
            return v;
        }
        if rel.last().is_some_and(|s| s == "destination-port" || s == "source-port") {
            return vec![opt("<port-or-range>", "Port number or range (e.g. 80 or 8000-8010)")];
        }
        if rel.last().is_some_and(|s| s == "description") {
            return vec![opt("<description>", "Text description of application")];
        }
        if rel.last().is_some_and(|s| s == "icmp-type") {
            return vec![
                opt("<0..255>", "ICMP message type number"),
                opt("destination-unreachable", "ICMP destination unreachable (3)"),
                opt("echo-reply", "ICMP echo reply (0)"),
                opt("echo-request", "ICMP echo request (8)"),
                opt("parameter-problem", "ICMP parameter problem (12)"),
                opt("redirect", "ICMP redirect (5)"),
                opt("router-advertisement", "ICMP router advertisement (9)"),
                opt("router-solicit", "ICMP router solicitation (10)"),
                opt("router-solicitation", "ICMP router solicitation (10)"),
                opt("source-quench", "ICMP source quench (4)"),
                opt("time-exceeded", "ICMP time exceeded (11)"),
                opt("timestamp", "ICMP timestamp request (13)"),
                opt("timestamp-reply", "ICMP timestamp reply (14)"),
                opt("unreachable", "ICMP destination unreachable (3)"),
            ];
        }
        if rel.last().is_some_and(|s| s == "icmp-code") {
            return vec![
                opt("<0..255>", "ICMP message code number"),
                opt("communication-prohibited", "Communication administratively prohibited (13)"),
                opt("fragmentation-needed", "Fragmentation needed and DF set (4)"),
                opt("host-prohibited", "Destination host administratively prohibited (10)"),
                opt("host-unreachable", "Host unreachable (1)"),
                opt("network-prohibited", "Destination network administratively prohibited (9)"),
                opt("network-unreachable", "Network unreachable (0)"),
                opt("port-unreachable", "Port unreachable (3)"),
                opt("protocol-unreachable", "Protocol unreachable (2)"),
                opt("ttl-eq-zero-during-reassembly", "TTL equal to zero during reassembly (1)"),
                opt("ttl-eq-zero-during-transit", "TTL equal to zero during transit (0)"),
            ];
        }
        if rel.last().is_some_and(|s| s == "icmp6-type") {
            return vec![
                opt("<0..255>", "ICMPv6 message type number"),
                opt("destination-unreachable", "ICMPv6 destination unreachable (1)"),
                opt("echo-reply", "ICMPv6 echo reply (129)"),
                opt("echo-request", "ICMPv6 echo request (128)"),
                opt("membership-query", "ICMPv6 multicast listener query (130)"),
                opt("membership-report", "ICMPv6 multicast listener report (131)"),
                opt("membership-termination", "ICMPv6 multicast listener done (132)"),
                opt("neighbor-advertisement", "ICMPv6 neighbor advertisement (136)"),
                opt("neighbor-solicit", "ICMPv6 neighbor solicitation (135)"),
                opt("neighbor-solicitation", "ICMPv6 neighbor solicitation (135)"),
                opt("packet-too-big", "ICMPv6 packet too big (2)"),
                opt("parameter-problem", "ICMPv6 parameter problem (4)"),
                opt("redirect", "ICMPv6 redirect (137)"),
                opt("router-advertisement", "ICMPv6 router advertisement (134)"),
                opt("router-solicit", "ICMPv6 router solicitation (133)"),
                opt("router-solicitation", "ICMPv6 router solicitation (133)"),
                opt("time-exceeded", "ICMPv6 time exceeded (3)"),
                opt("unreachable", "ICMPv6 destination unreachable (1)"),
            ];
        }
        if rel.last().is_some_and(|s| s == "icmp6-code") {
            return vec![
                opt("<0..255>", "ICMPv6 message code number"),
                opt("address-unreachable", "Address unreachable (3)"),
                opt("admin-prohibited", "Communication administratively prohibited (1)"),
                opt("beyond-scope", "Beyond scope of source address (2)"),
                opt("beyond-scope-of-source-address", "Beyond scope of source address (2)"),
                opt("communication-prohibited", "Communication administratively prohibited (1)"),
                opt("erroneous-header-field", "Erroneous header field encountered (0)"),
                opt("fragment-reassembly-time-exceeded", "Fragment reassembly time exceeded (1)"),
                opt("hop-limit-exceeded", "Hop limit exceeded in transit (0)"),
                opt("no-route", "No route to destination (0)"),
                opt("no-route-to-destination", "No route to destination (0)"),
                opt("port-unreachable", "Port unreachable (4)"),
                opt("reject-route-to-destination", "Reject route to destination (6)"),
                opt("source-address-failed-policy", "Source address failed ingress/egress policy (5)"),
                opt("ttl-eq-zero-during-reassembly", "Fragment reassembly time exceeded (1)"),
                opt("ttl-eq-zero-during-transit", "Hop limit exceeded in transit (0)"),
                opt("unrecognized-ipv6-option", "Unrecognized IPv6 option encountered (2)"),
                opt("unrecognized-next-header", "Unrecognized next header type encountered (1)"),
            ];
        }
        if rel.last().is_some_and(|s| s == "inactivity-timeout") {
            return vec![opt("<4..86400>", "Inactivity timeout in seconds")];
        }
    }
    if rel[1] == "application-set" {
        if rel.len() == 3 {
            return vec![
                opt("application", "Application to include in set"),
                opt("application-set", "Nested application-set to include"),
            ];
        }
        if rel.len() == 4 && rel[3] == "application" {
            let mut v: Vec<_> = dev
                .security
                .applications
                .keys()
                .map(|a| opt(a, "Configured application"))
                .collect();
            v.extend([
                opt("junos-dns-udp", "Built-in DNS UDP application"),
                opt("junos-http", "Built-in HTTP application"),
                opt("junos-https", "Built-in HTTPS application"),
                opt("junos-icmp-all", "Built-in ICMP all application"),
                opt("junos-ping", "Built-in ICMP ping application"),
                opt("junos-ssh", "Built-in SSH application"),
                opt("<application-name>", "Application name"),
            ]);
            return v;
        }
        if rel.len() == 4 && rel[3] == "application-set" {
            let mut v: Vec<_> = dev
                .security
                .application_sets
                .keys()
                .map(|s| opt(s, "Configured application-set"))
                .collect();
            v.push(opt("<application-set-name>", "Application-set name"));
            return v;
        }
    }
    Vec::new()
}

fn security_candidates(dev: &Device, rel: &[String]) -> Vec<(String, String)> {
    if rel.len() == 1 {
        return vec![
            opt("address-book", "Security address book"),
            opt("alarms", "Configure security alarms"),
            opt("alg", "Application Layer Gateway configuration"),
            opt("flow", "FLOW configuration"),
            opt("forwarding-options", "Configure security forwarding options"),
            opt("ike", "IKE configuration"),
            opt("ipsec", "IPSec configuration"),
            opt("nat", "Configure Network Address Translation"),
            opt("policies", "Configure Network Security Policies"),
            opt("screen", "Configure screen feature"),
            opt("zones", "Zone configuration"),
        ];
    }
    match rel[1].as_str() {
        "alg" => {
            if rel.len() == 2 {
                return vec![
                    opt("all", "All Application Layer Gateways"),
                    opt("dns", "DNS ALG"),
                    opt("ftp", "FTP ALG"),
                    opt("h323", "H.323 ALG"),
                    opt("ike-esp-nat", "IKE/ESP NAT ALG"),
                    opt("mgcp", "MGCP ALG"),
                    opt("msrpc", "MSRPC ALG"),
                    opt("pptp", "PPTP ALG"),
                    opt("rsh", "RSH ALG"),
                    opt("rtsp", "RTSP ALG"),
                    opt("sccp", "SCCP ALG"),
                    opt("sip", "SIP ALG"),
                    opt("sql", "SQL ALG"),
                    opt("sunrpc", "SunRPC ALG"),
                    opt("talk", "Talk ALG"),
                    opt("tftp", "TFTP ALG"),
                ];
            }
            if rel.len() == 3 {
                return vec![opt("disable", "Disable this ALG")];
            }
            if rel.len() == 4 && rel[3] == "disable" {
                return vec![opt("[Enter]", "Disable this ALG")];
            }
            return Vec::new();
        }
        "forwarding-options" => {
            if rel.len() == 2 {
                return vec![opt("family", "Protocol family forwarding mode")];
            }
            if rel.len() == 3 && rel[2] == "family" {
                return vec![
                    opt("inet", "IPv4 forwarding mode"),
                    opt("inet6", "IPv6 forwarding mode"),
                    opt("iso", "ISO forwarding mode"),
                    opt("mpls", "MPLS forwarding mode"),
                ];
            }
            if rel.len() == 4 && rel[2] == "family" {
                return vec![opt("mode", "Forwarding mode (flow-based | packet-based)")];
            }
            if rel.len() == 5 && rel[2] == "family" && rel[4] == "mode" {
                return vec![
                    opt("flow-based", "Stateful flow-based forwarding (default)"),
                    opt("packet-based", "Stateless packet-based forwarding"),
                ];
            }
        }
        "zones" => {
            if rel.len() == 2 {
                return vec![
                    opt("functional-zone", "Functional zones (management)"),
                    opt("security-zone", "Security zones"),
                ];
            }
            if rel.len() == 3 && rel[2] == "functional-zone" {
                return vec![opt("management", "Management functional zone")];
            }
            if rel.len() == 4 && rel[2] == "functional-zone" && rel[3] == "management" {
                return vec![
                    opt("description", "Text description of functional zone"),
                    opt("host-inbound-traffic", "Allowed system services & protocols"),
                    opt("interfaces", "Interfaces in management functional zone"),
                    opt("screen", "Name of ids option object applied to the zone"),
                ];
            }
            if rel.len() == 3 && rel[2] == "security-zone" {
                let mut v: Vec<_> = dev
                    .security
                    .zones
                    .keys()
                    .map(|z| opt(z, "Configured security zone"))
                    .collect();
                v.push(opt("<zone-name>", "Zone name (e.g. trust | untrust)"));
                return v;
            }
            if rel.len() == 4 && rel[2] == "security-zone" {
                return vec![
                    opt("address-book", "Address book entries"),
                    opt("description", "Text description of zone"),
                    opt("host-inbound-traffic", "Allowed system services & protocols"),
                    opt("interfaces", "Interfaces that are part of this zone"),
                    opt("screen", "Name of ids option object applied to the zone"),
                    opt("tcp-rst", "Send RST for NON-SYN packet not matching TCP session"),
                ];
            }
            if rel.len() == 5
                && (rel[2] == "security-zone" || rel[2] == "functional-zone")
                && rel[4] == "description"
            {
                return vec![opt("<description>", "Text description of zone")];
            }
            if rel.len() == 5 && rel[4] == "interfaces" {
                let mut seen = std::collections::BTreeSet::new();
                let mut v = Vec::new();
                for iface in dev.interfaces.values() {
                    if iface.is_logical {
                        if seen.insert(iface.name.clone()) {
                            v.push(opt(&iface.name, "Interface name"));
                        }
                    } else {
                        let unit0 = format!("{}.0", iface.name);
                        if seen.insert(unit0.clone()) {
                            v.push(opt(&unit0, "Logical interface unit 0"));
                        }
                        if seen.insert(iface.name.clone()) {
                            v.push(opt(&iface.name, "Physical interface"));
                        }
                    }
                }
                v.push(opt("<interface-name>", "Logical interface name (e.g. ge-0/0/0.0)"));
                return v;
            }
            if rel.len() == 6 && rel[4] == "interfaces" {
                return vec![opt("host-inbound-traffic", "Allowed system services & protocols")];
            }
            if rel.last().is_some_and(|s| s == "host-inbound-traffic") {
                return vec![
                    opt("protocols", "Protocol type of incoming traffic to accept"),
                    opt("system-services", "Type of incoming system-service traffic to accept"),
                ];
            }
            if rel.last().is_some_and(|s| s == "system-services") {
                return vec![
                    opt("all", "All system services"),
                    opt("any-service", "Enable services on entire port range"),
                    opt("bootp", "Bootp and dhcp relay-agent service"),
                    opt("dhcp", "Dynamic Host Configuration Protocol"),
                    opt("dns", "DNS service"),
                    opt("ftp", "FTP"),
                    opt("http", "Web management service using HTTP"),
                    opt("https", "Web management service using HTTP secured by SSL"),
                    opt("ike", "Internet Key Exchange"),
                    opt("netconf", "NETCONF service"),
                    opt("ntp", "Network Time Protocol service"),
                    opt("ping", "Internet Control Message Protocol echo requests"),
                    opt("snmp", "Simple Network Management Protocol service"),
                    opt("ssh", "SSH service"),
                    opt("telnet", "Telnet service"),
                    opt("tftp", "TFTP"),
                    opt("traceroute", "Traceroute service"),
                ];
            }
            if rel.len() >= 2
                && rel[rel.len() - 2] == "system-services"
            {
                return vec![
                    opt("[Enter]", "Allow this system service"),
                    opt("except", "Exclude this system service"),
                ];
            }
            if rel.last().is_some_and(|s| s == "protocols") {
                return vec![
                    opt("all", "All protocols"),
                    opt("bfd", "Bidirectional Forwarding Detection"),
                    opt("bgp", "Border Gateway Protocol"),
                    opt("igmp", "Internet Group Management Protocol"),
                    opt("ldp", "Label Distribution Protocol"),
                    opt("ospf", "Open Shortest Path First"),
                    opt("ospf3", "Open Shortest Path First version 3"),
                    opt("pim", "Protocol Independent Multicast"),
                    opt("rip", "Routing Information Protocol"),
                    opt("rsvp", "Resource Reservation Protocol"),
                    opt("vrrp", "Virtual Router Redundancy Protocol"),
                ];
            }
            if rel.len() >= 2
                && rel[rel.len() - 2] == "protocols"
                && rel.len() >= 3
                && rel[rel.len() - 3] == "host-inbound-traffic"
            {
                return vec![
                    opt("[Enter]", "Allow this protocol"),
                    opt("except", "Exclude this protocol"),
                ];
            }
            if rel.len() >= 5 && rel[4] == "address-book" {
                return address_book_candidates(dev, &rel[5..]);
            }
            if rel.len() == 5 && rel[4] == "screen" {
                let mut v: Vec<_> = dev
                    .security
                    .screens
                    .keys()
                    .map(|s| opt(s, "Configured screen object"))
                    .collect();
                v.push(opt("<screen-name>", "Screen ids-option name"));
                return v;
            }
        }
        "address-book" => {
            if rel.len() == 2 {
                return vec![
                    opt("<book-name>", "Address book name"),
                    opt("global", "Default global address book name"),
                ];
            }
            return address_book_candidates(dev, &rel[3..]);
        }
        "alarms" => {
            if rel.len() == 2 {
                return vec![opt("potential-violation", "Configure potential security violation alarms")];
            }
            if rel.len() == 3 && rel[2] == "potential-violation" {
                return vec![opt("interface", "Interface monitoring configuration")];
            }
            if rel.len() == 4 && rel[2] == "potential-violation" && rel[3] == "interface" {
                return all_and_phys_ifs(dev);
            }
            if rel.len() == 5 && rel[2] == "potential-violation" && rel[3] == "interface" {
                return vec![
                    opt("high-watermark", "High alarm threshold"),
                    opt("low-watermark", "Low alarm threshold"),
                ];
            }
        }
        "policies" => {
            if rel.len() == 2 {
                return vec![
                    opt("default-policy", "Configure default action when no user-defined policy match"),
                    opt("from-zone", "Define a policy context from this zone"),
                    opt("global", "Define a global policy context"),
                ];
            }
            if rel.len() == 3 && rel[2] == "default-policy" {
                return vec![
                    opt("deny-all", "Deny all unmatched traffic"),
                    opt("permit-all", "Permit all unmatched traffic"),
                ];
            }
            if rel.len() == 3 && rel[2] == "from-zone" {
                return zone_name_options(dev);
            }
            if rel.len() == 4 && rel[2] == "from-zone" {
                return vec![opt("to-zone", "Destination zone for policy context")];
            }
            if rel.len() == 5 && rel[2] == "from-zone" && rel[4] == "to-zone" {
                let mut v = zone_name_options(dev);
                v.insert(0, opt("junos-host", "Built-in host-bound traffic zone"));
                return v;
            }
            if rel.len() == 6 && rel[2] == "from-zone" && rel[4] == "to-zone" {
                return vec![opt("policy", "Define a security policy")];
            }
            if rel.len() == 7 && rel[2] == "from-zone" && rel[6] == "policy" {
                return vec![opt("<policy-name>", "Policy name")];
            }
            if rel.len() == 3 && rel[2] == "global" {
                return vec![opt("policy", "Global security policy")];
            }
            if rel.len() == 4 && rel[2] == "global" && rel[3] == "policy" {
                return vec![opt("<policy-name>", "Global policy name")];
            }
            if (rel.len() == 8 && rel[2] == "from-zone" && rel[6] == "policy")
                || (rel.len() == 5 && rel[2] == "global" && rel[3] == "policy")
            {
                return vec![
                    opt("description", "Text description of policy"),
                    opt("match", "Specify security policy match-criteria"),
                    opt("then", "Specify policy action to take when packet match criteria"),
                ];
            }
            let body_idx = if rel.len() >= 9 && rel[2] == "from-zone" && rel[6] == "policy" {
                Some(8)
            } else if rel.len() >= 6 && rel[2] == "global" && rel[3] == "policy" {
                Some(5)
            } else {
                None
            };
            if let Some(bi) = body_idx {
                let tail = &rel[bi..];
                if tail.len() == 1 && tail[0] == "description" {
                    return vec![opt("<description>", "Text description of policy")];
                }
                if tail[0] == "match" {
                    if tail.len() == 1 {
                        return vec![
                            opt("application", "Port-based application"),
                            opt("destination-address", "Match destination address"),
                            opt("from-zone", "Match source zone (global policy)"),
                            opt("source-address", "Match source address"),
                            opt("to-zone", "Match destination zone (global policy)"),
                        ];
                    }
                    let field = tail[1].as_str();
                    let vals = &tail[2..];
                    let in_bracket_list =
                        vals.first().is_some_and(|s| s == "[") && !vals.iter().any(|s| s == "]");
                    if vals.is_empty() || in_bracket_list {
                        return match field {
                            "source-address" | "destination-address" => {
                                let mut v = if in_bracket_list {
                                    vec![opt("]", "Close set of values")]
                                } else {
                                    vec![opt("[", "Open a set of values")]
                                };
                                v.extend([
                                    opt("any", "Any IPv4 or IPv6 address"),
                                    opt("any-ipv4", "Any IPv4 address"),
                                    opt("any-ipv6", "Any IPv6 address"),
                                ]);
                                v.extend(all_address_book_names(dev));
                                v.push(opt("<address>", "Address from address book"));
                                v
                            }
                            "application" => {
                                let mut v = if in_bracket_list {
                                    vec![opt("]", "Close set of values")]
                                } else {
                                    vec![opt("[", "Open a set of values")]
                                };
                                v.extend([
                                    opt("any", "Any application"),
                                    opt("junos-bgp", "Built-in BGP application"),
                                    opt("junos-dns-tcp", "Built-in DNS TCP application"),
                                    opt("junos-dns-udp", "Built-in DNS UDP application"),
                                    opt("junos-esp", "Built-in ESP application"),
                                    opt("junos-ftp", "Built-in FTP application"),
                                    opt("junos-gre", "Built-in GRE application"),
                                    opt("junos-http", "Built-in HTTP application"),
                                    opt("junos-https", "Built-in HTTPS application"),
                                    opt("junos-icmp-all", "Built-in ICMP all application"),
                                    opt("junos-icmp6-all", "Built-in ICMPv6 all application"),
                                    opt("junos-icmp6-ping", "Built-in ICMPv6 ping application"),
                                    opt("junos-ike", "Built-in IKE UDP/500 application"),
                                    opt("junos-ike-nat", "Built-in IKE NAT-T UDP/4500 application"),
                                    opt("junos-ntp", "Built-in NTP application"),
                                    opt("junos-ping", "Built-in ICMP ping application"),
                                    opt("junos-rdp", "Built-in RDP application"),
                                    opt("junos-smtp", "Built-in SMTP application"),
                                    opt("junos-snmp", "Built-in SNMP application"),
                                    opt("junos-ssh", "Built-in SSH application"),
                                    opt("junos-syslog", "Built-in Syslog application"),
                                    opt("junos-telnet", "Built-in Telnet application"),
                                    opt("junos-tftp", "Built-in TFTP application"),
                                    opt("junos-traceroute", "Built-in Traceroute application"),
                                ]);
                                for a in dev.security.applications.keys() {
                                    v.push(opt(a, "Configured application"));
                                }
                                for s in dev.security.application_sets.keys() {
                                    v.push(opt(s, "Configured application-set"));
                                }
                                v.push(opt("<application>", "Application or application-set name"));
                                v
                            }
                            "from-zone" | "to-zone" if vals.is_empty() => {
                                let mut v = vec![opt("any", "Any security zone")];
                                v.extend(zone_name_options(dev));
                                v
                            }
                            _ => Vec::new(),
                        };
                    }
                }
                if tail[0] == "then" {
                    if tail.len() == 1 {
                        return vec![
                            opt("count", "Enable count"),
                            opt("deny", "Deny packets"),
                            opt("log", "Enable log"),
                            opt("permit", "Permit packets"),
                            opt("reject", "Reject packets"),
                        ];
                    }
                    if tail.len() == 2 && tail[1] == "permit" {
                        return vec![
                            opt("[Enter]", "Permit packets"),
                            opt("tunnel", "IPsec VPN tunnel action"),
                        ];
                    }
                    if tail.len() == 3 && tail[1] == "permit" && tail[2] == "tunnel" {
                        return vec![
                            opt("ipsec-vpn", "Bind policy to an IPsec VPN"),
                            opt("pair-policy", "Reverse-direction paired policy name"),
                        ];
                    }
                    if tail.len() == 4
                        && tail[1] == "permit"
                        && tail[2] == "tunnel"
                        && tail[3] == "ipsec-vpn"
                    {
                        let mut v: Vec<_> = dev
                            .security
                            .ipsec_vpns
                            .keys()
                            .map(|k| opt(k, "Configured IPsec VPN"))
                            .collect();
                        v.push(opt("<vpn-name>", "IPsec VPN name"));
                        return v;
                    }
                    if tail.len() == 4
                        && tail[1] == "permit"
                        && tail[2] == "tunnel"
                        && tail[3] == "pair-policy"
                    {
                        return vec![opt("<policy-name>", "Paired reverse policy name")];
                    }
                    if tail.len() == 5
                        && tail[1] == "permit"
                        && tail[2] == "tunnel"
                        && tail[3] == "ipsec-vpn"
                    {
                        return vec![
                            opt("[Enter]", "Permit packets through IPsec VPN"),
                            opt("pair-policy", "Reverse-direction paired policy name"),
                        ];
                    }
                    if tail.len() == 6
                        && tail[1] == "permit"
                        && tail[2] == "tunnel"
                        && tail[3] == "ipsec-vpn"
                        && tail[5] == "pair-policy"
                    {
                        return vec![opt("<policy-name>", "Paired reverse policy name")];
                    }
                    if tail.len() == 2 && tail[1] == "count" {
                        return vec![opt("<counter-name>", "Policy counter name")];
                    }
                    if tail.len() == 2 && tail[1] == "log" {
                        return vec![
                            opt("session-close", "Log at session close"),
                            opt("session-init", "Log at session initiation"),
                        ];
                    }
                }
            }
        }
        "nat" => {
            if rel.len() == 2 {
                return vec![
                    opt("destination", "Configure Destination NAT"),
                    opt("natv6v4", "Configure NAT64"),
                    opt("proxy-arp", "Configure proxy ARP"),
                    opt("proxy-ndp", "Configure proxy NDP"),
                    opt("source", "Configure Source NAT"),
                    opt("static", "Configure Static NAT"),
                    opt("traceoptions", "Trace options for NAT"),
                ];
            }
            if rel[2] == "proxy-arp" || rel[2] == "proxy-ndp" {
                if rel.len() == 3 {
                    return vec![opt("interface", "Interface with proxy ARP/NDP configured")];
                }
                if rel.len() == 4 && rel[3] == "interface" {
                    return logical_ifs_with_unit0(dev);
                }
                if rel.len() == 5 && rel[3] == "interface" {
                    return vec![opt("address", "Proxy ARP/NDP address")];
                }
                if rel.len() == 6 && rel[3] == "interface" && rel[5] == "address" {
                    return vec![opt("<ip/prefix>", "Proxy ARP/NDP address/prefix")];
                }
                if rel.len() == 7 && rel[3] == "interface" && rel[5] == "address" {
                    return vec![
                        opt("[Enter]", "Execute this command"),
                        opt("to", "Upper limit of address range"),
                    ];
                }
                if rel.len() == 8 && rel[3] == "interface" && rel[5] == "address" && rel[7] == "to"
                {
                    return vec![opt("<ip/prefix>", "Upper limit address/prefix")];
                }
                return Vec::new();
            }
            if rel[2] == "natv6v4" {
                if rel.len() == 3 {
                    return vec![opt("no-v4-fragment-header", "Disable IPv4 fragment header")];
                }
                return Vec::new();
            }
            if rel[2] == "traceoptions" {
                if rel.len() == 3 {
                    return vec![
                        opt("file", "Trace file options"),
                        opt("flag", "Tracing flag parameters"),
                    ];
                }
                if rel.len() == 4 && rel[3] == "file" {
                    return vec![opt("<filename>", "NAT trace filename")];
                }
                if rel.len() == 4 && rel[3] == "flag" {
                    return vec![
                        opt("all", "Trace everything"),
                        opt("session", "Trace NAT sessions"),
                    ];
                }
                return Vec::new();
            }
            if !matches!(rel[2].as_str(), "source" | "destination" | "static") {
                return Vec::new();
            }
            if rel.len() == 3 {
                if rel[2] == "static" {
                    return vec![opt("rule-set", "Configure a set of rules")];
                }
                return vec![
                    opt("pool", "Define a NAT address pool"),
                    opt("rule-set", "Configure a set of rules"),
                ];
            }
            if rel.len() == 4 && rel[3] == "pool" {
                return vec![opt("<pool-name>", "NAT pool name")];
            }
            if rel.len() == 5 && rel[3] == "pool" {
                let mut v = vec![opt("address", "Translated IP/CIDR")];
                if rel[2] == "source" {
                    v.push(opt("port", "Source NAT port translation options"));
                }
                return v;
            }
            if rel.len() == 6 && rel[3] == "pool" && rel[2] == "source" && rel[5] == "port" {
                return vec![opt("no-translation", "Disable source port translation")];
            }
            if rel.len() == 6 && rel[3] == "pool" && rel[5] == "address" {
                return vec![opt("<ip/prefix>", "Pool IPv4 address/prefix")];
            }
            if rel.len() == 7 && rel[3] == "pool" && rel[5] == "address" {
                let mut v = vec![
                    opt("[Enter]", "Execute this command"),
                    opt("to", "Upper limit of address range"),
                ];
                if rel[2] == "destination" {
                    v.push(opt("port", "Specify the port value"));
                }
                return v;
            }
            if rel.len() == 8 && rel[3] == "pool" && rel[5] == "address" {
                if rel[7] == "port" {
                    return vec![opt("<1..65535>", "Translated destination port")];
                }
                if rel[7] == "to" {
                    return vec![opt("<ip/prefix>", "Upper limit IPv4 address/prefix")];
                }
            }
            if rel.len() == 4 && rel[3] == "rule-set" {
                return vec![opt("<rule-set-name>", "NAT rule-set name")];
            }
            if rel.len() == 5 && rel[3] == "rule-set" {
                return vec![
                    opt("from", "Source zone"),
                    opt("rule", "NAT rule"),
                    opt("to", "Destination zone"),
                ];
            }
            if rel.len() == 6 && rel[3] == "rule-set" && (rel[5] == "from" || rel[5] == "to") {
                return vec![
                    opt("interface", "Source/destination interface list"),
                    opt("routing-instance", "Source/destination routing instance list"),
                    opt("zone", "Source/destination zone list"),
                ];
            }
            if rel.len() == 7 && rel[3] == "rule-set" && (rel[5] == "from" || rel[5] == "to") {
                if rel[6] == "zone" {
                    return zone_name_options(dev);
                }
                if rel[6] == "interface" {
                    return dev
                        .interfaces
                        .keys()
                        .map(|k| opt(k, "Interface name"))
                        .collect();
                }
                if rel[6] == "routing-instance" {
                    let mut v: Vec<_> = dev
                        .routing_instances
                        .keys()
                        .map(|k| opt(k, "Routing instance name"))
                        .collect();
                    v.push(opt("<routing-instance>", "Routing instance name"));
                    return v;
                }
            }
            if rel.len() >= 6 && rel[3] == "rule-set" && rel[5] == "rule" {
                if rel.len() == 6 {
                    return vec![opt("<rule-name>", "NAT rule name")];
                }
                if rel.len() == 7 {
                    return vec![
                        opt("match", "Match packet criteria"),
                        opt("then", "NAT translation action"),
                    ];
                }
                if rel.len() == 8 && rel[7] == "match" {
                    return vec![
                        opt("destination-address", "Match destination CIDR"),
                        opt("destination-port", "Match destination port"),
                        opt("source-address", "Match source CIDR"),
                    ];
                }
                if rel.len() == 9 && rel[7] == "match" {
                    if rel[8].ends_with("address") {
                        return vec![opt("<ip/prefix>", "IPv4 CIDR prefix")];
                    }
                    if rel[8].ends_with("port") {
                        return vec![opt("<1..65535>", "Port number")];
                    }
                }
                if rel.len() == 8 && rel[7] == "then" {
                    return match rel[2].as_str() {
                        "source" => vec![opt("source-nat", "Source NAT action")],
                        "destination" => vec![opt("destination-nat", "Destination NAT action")],
                        "static" => vec![opt("static-nat", "Static NAT action")],
                        _ => vec![
                            opt("destination-nat", "Destination NAT action"),
                            opt("source-nat", "Source NAT action"),
                            opt("static-nat", "Static NAT action"),
                        ],
                    };
                }
                if rel.len() == 9 && rel[7] == "then" {
                    match rel[8].as_str() {
                        "source-nat" => {
                            return vec![
                                opt("interface", "Use egress interface address"),
                                opt("off", "No action"),
                                opt("pool", "Use Source NAT pool"),
                            ];
                        }
                        "destination-nat" => {
                            return vec![
                                opt("off", "No action"),
                                opt("pool", "Use Destination NAT pool"),
                            ];
                        }
                        "static-nat" => {
                            return vec![
                                opt("inet", "Translated to IPv4 address"),
                                opt("prefix", "Address prefix"),
                                opt("prefix-name", "Address from address book"),
                            ];
                        }
                        _ => {}
                    }
                }
                if rel.len() == 10 && rel[7] == "then" {
                    if rel[9] == "pool" {
                        let mut v: Vec<_> = dev
                            .security
                            .nat_pools
                            .iter()
                            .map(|p| opt(&p.name, "Configured NAT pool"))
                            .collect();
                        v.push(opt("<pool-name>", "NAT pool name"));
                        return v;
                    }
                    if rel[9] == "prefix" || rel[9] == "inet" {
                        return vec![opt("<ip/prefix>", "Translated IPv4 prefix or address")];
                    }
                    if rel[9] == "prefix-name" {
                        let mut v = all_address_book_names(dev);
                        v.push(opt("<address-name>", "Address book entry name"));
                        return v;
                    }
                }
            }
        }
        "screen" => {
            if rel.len() == 2 {
                return vec![opt("ids-option", "Configure ids-option")];
            }
            if rel.len() == 3 && rel[2] == "ids-option" {
                return vec![opt("<screen-name>", "Screen object name")];
            }
            if rel.len() == 4 && rel[2] == "ids-option" {
                return vec![
                    opt("alarm-without-drop", "Do not drop packet, only generate alarm"),
                    opt("description", "Text description of screen"),
                    opt("icmp", "Configure ICMP ids options"),
                    opt("ip", "Configure IP layer ids options"),
                    opt("limit-session", "Limit sessions"),
                    opt("tcp", "Configure TCP Layer ids options"),
                    opt("udp", "Configure UDP layer ids options"),
                ];
            }
            if rel.len() == 5 && rel[2] == "ids-option" {
                return match rel[4].as_str() {
                    "description" => vec![opt("<description>", "Text description of screen")],
                    "icmp" => vec![
                        opt("flood", "ICMP flood protection"),
                        opt("fragment", "Block fragmented ICMP packets"),
                        opt("ip-sweep", "IP sweep detection"),
                        opt("large", "Block large ICMP packets (>1024 bytes)"),
                        opt("ping-death", "Ping of death protection"),
                    ],
                    "ip" => vec![
                        opt("bad-option", "Drop IP packets with bad options"),
                        opt("block-frag", "Block IP fragments"),
                        opt("loose-source-route-option", "Drop loose source routed packets"),
                        opt("record-route-option", "Drop record-route packets"),
                        opt("source-route-option", "Drop source-routed packets"),
                        opt("spoofing", "IP spoofing protection"),
                        opt("strict-source-route-option", "Drop strict source routed packets"),
                        opt("tear-drop", "Teardrop attack protection"),
                        opt("timestamp-option", "Drop timestamp option packets"),
                        opt("unknown-protocol", "Drop unknown IP protocols"),
                    ],
                    "limit-session" => vec![
                        opt("destination-ip-based", "Limit sessions by destination IP"),
                        opt("source-ip-based", "Limit sessions by source IP"),
                    ],
                    "tcp" => vec![
                        opt("fin-no-ack", "FIN without ACK protection"),
                        opt("land", "Land attack protection"),
                        opt("port-scan", "TCP port scan detection"),
                        opt("syn-ack-ack-proxy", "TCP SYN-ACK-ACK proxy protection"),
                        opt("syn-fin", "Drop TCP packets with both SYN and FIN set"),
                        opt("syn-flood", "TCP SYN flood protection"),
                        opt("syn-frag", "Drop fragmented TCP SYN packets"),
                        opt("tcp-no-flag", "Drop TCP packets with no flags set"),
                        opt("winnuke", "WinNuke attack protection"),
                    ],
                    "udp" => vec![opt("flood", "UDP flood protection")],
                    _ => Vec::new(),
                };
            }
            if rel.len() == 6 && rel[2] == "ids-option" {
                return match (rel[4].as_str(), rel[5].as_str()) {
                    ("icmp", "flood" | "ip-sweep")
                    | ("udp", "flood")
                    | ("tcp", "port-scan") => vec![
                        opt("[Enter]", "Enable with default threshold"),
                        opt("threshold", "Threshold packets per second"),
                    ],
                    ("tcp", "syn-flood") => vec![
                        opt("[Enter]", "Enable with default SYN flood thresholds"),
                        opt("alarm-threshold", "SYN flood alarm threshold"),
                        opt("attack-threshold", "SYN flood attack threshold"),
                        opt("destination-threshold", "SYN flood destination threshold"),
                        opt("source-threshold", "SYN flood source threshold"),
                        opt("timeout", "SYN flood timeout"),
                    ],
                    ("limit-session", "source-ip-based" | "destination-ip-based") => {
                        vec![opt("<1..65535>", "Maximum concurrent sessions per IP")]
                    }
                    _ => Vec::new(),
                };
            }
            if rel.len() == 7 && rel[2] == "ids-option" {
                return match (rel[4].as_str(), rel[5].as_str()) {
                    ("icmp", "flood" | "ip-sweep")
                    | ("udp", "flood")
                    | ("tcp", "port-scan" | "syn-flood") => {
                        vec![opt("<number>", "Numeric threshold value")]
                    }
                    _ => Vec::new(),
                };
            }
        }
        "ike" => {
            if rel.len() == 2 {
                return vec![
                    opt("gateway", "Define an IKE gateway"),
                    opt("policy", "Define an IKE policy"),
                    opt("proposal", "Define an IKE proposal"),
                ];
            }
            if rel.len() == 3 {
                return vec![opt("<name>", "IKE object name")];
            }
            if rel.len() == 4 {
                match rel[2].as_str() {
                    "proposal" => {
                        return vec![
                            opt("authentication-algorithm", "Define authentication algorithm"),
                            opt("authentication-method", "Define authentication method"),
                            opt("dh-group", "Define Diffie-Hellman group"),
                            opt("encryption-algorithm", "Define encryption algorithm"),
                            opt("lifetime-seconds", "Lifetime in seconds"),
                        ];
                    }
                    "policy" => {
                        return vec![
                            opt("mode", "Define the IKE mode for Phase 1"),
                            opt("pre-shared-key", "Define a preshared key"),
                            opt("proposal-set", "Types of default IPsec proposal-set"),
                            opt("proposals", "Define the set of IKE proposals"),
                        ];
                    }
                    "gateway" => {
                        return vec![
                            opt("address", "Peer gateway IP address"),
                            opt("dead-peer-detection", "Enable Dead Peer Detection"),
                            opt("external-interface", "External interface for IKE negotiations"),
                            opt("ike-policy", "Name of the IKE policy"),
                            opt("local-address", "Local IP address for IKE negotiations"),
                            opt("local-identity", "Set the local IKE identity"),
                            opt("nat-keepalive", "Interval at which to send NAT keepalives"),
                            opt("no-nat-traversal", "Disable NAT-traversal"),
                            opt("remote-identity", "Set the remote IKE identity"),
                            opt("version", "IKE version (v1-only | v2-only)"),
                        ];
                    }
                    _ => {}
                }
            }
            if rel.len() == 5 {
                match (rel[2].as_str(), rel[4].as_str()) {
                    ("proposal", "lifetime-seconds") => {
                        return vec![opt("<180..86400>", "IKE SA lifetime in seconds")];
                    }
                    ("proposal", "dh-group") => {
                        return vec![
                            opt("group1", "Diffie-Hellman Group 1"),
                            opt("group2", "Diffie-Hellman Group 2"),
                            opt("group5", "Diffie-Hellman Group 5"),
                            opt("group14", "Diffie-Hellman Group 14"),
                            opt("group19", "Diffie-Hellman Group 19"),
                            opt("group20", "Diffie-Hellman Group 20"),
                            opt("group24", "Diffie-Hellman Group 24"),
                        ];
                    }
                    ("proposal", "encryption-algorithm") => {
                        return vec![
                            opt("3des-cbc", "3DES-CBC encryption algorithm"),
                            opt("aes-128-cbc", "AES-CBC 128-bit encryption algorithm"),
                            opt("aes-128-gcm", "AES-GCM 128-bit encryption algorithm"),
                            opt("aes-192-cbc", "AES-CBC 192-bit encryption algorithm"),
                            opt("aes-256-cbc", "AES-CBC 256-bit encryption algorithm"),
                            opt("aes-256-gcm", "AES-GCM 256-bit encryption algorithm"),
                            opt("des-cbc", "DES-CBC encryption algorithm"),
                        ];
                    }
                    ("proposal", "authentication-algorithm") => {
                        return vec![
                            opt("md5", "MD5 authentication algorithm"),
                            opt("sha-256", "SHA 256-bit authentication algorithm"),
                            opt("sha-384", "SHA 384-bit authentication algorithm"),
                            opt("sha1", "SHA1 authentication algorithm"),
                        ];
                    }
                    ("proposal", "authentication-method") => {
                        return vec![
                            opt("pre-shared-keys", "Pre-shared key authentication"),
                            opt("rsa-signatures", "RSA signature authentication"),
                        ];
                    }
                    ("policy", "mode") => {
                        return vec![
                            opt("aggressive", "Aggressive mode"),
                            opt("main", "Main mode"),
                        ];
                    }
                    ("policy", "pre-shared-key") => {
                        return vec![
                            opt("ascii-text", "ASCII text pre-shared key"),
                            opt("hexadecimal", "Hexadecimal pre-shared key"),
                        ];
                    }
                    ("policy", "proposal-set") => {
                        return vec![
                            opt("basic", "Basic proposal set"),
                            opt("compatible", "Compatible proposal set"),
                            opt("standard", "Standard proposal set"),
                        ];
                    }
                    ("policy", "proposals") => {
                        let mut v: Vec<_> = dev
                            .security
                            .ike_proposals
                            .keys()
                            .map(|k| opt(k, "Configured IKE proposal"))
                            .collect();
                        v.push(opt("<proposal-name>", "IKE proposal name"));
                        return v;
                    }
                    ("gateway", "address") | ("gateway", "local-address") => {
                        return vec![opt("<ip-address>", "Gateway IPv4 address")];
                    }
                    ("gateway", "dead-peer-detection") => {
                        return vec![
                            opt("always-send", "Send DPD messages periodically regardless of traffic"),
                            opt("interval", "Interval at which to send DPD messages"),
                            opt("optimized", "Send DPD messages only when no incoming traffic"),
                            opt("probe-idle-tunnel", "Probe idle tunnel with DPD"),
                            opt("threshold", "Maximum number of DPD retransmissions"),
                        ];
                    }
                    ("gateway", "local-identity") | ("gateway", "remote-identity") => {
                        return vec![
                            opt("distinguished-name", "Use a distinguished name"),
                            opt("hostname", "Use a fully-qualified domain name"),
                            opt("inet", "Use an IPv4 address"),
                            opt("user-at-hostname", "Use an e-mail address"),
                        ];
                    }
                    ("gateway", "nat-keepalive") => {
                        return vec![opt("<1..300>", "NAT-T keepalive interval in seconds")];
                    }
                    ("gateway", "version") => {
                        return vec![
                            opt("v1-only", "Negotiate IKEv1 only"),
                            opt("v2-only", "Negotiate IKEv2 only"),
                        ];
                    }
                    ("gateway", "ike-policy") => {
                        let mut v: Vec<_> = dev
                            .security
                            .ike_policies
                            .keys()
                            .map(|k| opt(k, "Configured IKE policy"))
                            .collect();
                        v.push(opt("<policy-name>", "IKE policy name"));
                        return v;
                    }
                    ("gateway", "external-interface") => {
                        return dev
                            .interfaces
                            .keys()
                            .map(|k| opt(k, "External interface"))
                            .collect();
                    }
                    _ => {}
                }
            }
            if rel.len() == 6 && rel[2] == "policy" && rel[4] == "pre-shared-key" {
                return vec![opt("<key>", "Pre-shared key string")];
            }
            if rel.len() == 6 && rel[2] == "gateway" {
                match (rel[4].as_str(), rel[5].as_str()) {
                    ("dead-peer-detection", "interval") | ("dead-peer-detection", "threshold") => {
                        return vec![opt("<number>", "DPD numeric value")];
                    }
                    ("local-identity" | "remote-identity", _) => {
                        return vec![opt("<identity>", "IKE identity value")];
                    }
                    _ => {}
                }
            }
        }
        "ipsec" => {
            if rel.len() == 2 {
                return vec![
                    opt("policy", "Define an IPSec policy"),
                    opt("proposal", "Define an IPSec proposal"),
                    opt("vpn", "Define an IPSec VPN"),
                ];
            }
            if rel.len() == 3 {
                return vec![opt("<name>", "IPsec object name")];
            }
            if rel.len() == 4 {
                match rel[2].as_str() {
                    "proposal" => {
                        return vec![
                            opt("authentication-algorithm", "Define authentication algorithm"),
                            opt("encryption-algorithm", "Define encryption algorithm"),
                            opt("lifetime-seconds", "Lifetime in seconds"),
                            opt("protocol", "Define an IPSec protocol (esp | ah)"),
                        ];
                    }
                    "policy" => {
                        return vec![
                            opt("perfect-forward-secrecy", "Define PFS"),
                            opt("proposal-set", "Types of default IPsec proposal-set"),
                            opt("proposals", "Define the set of IPSec proposals"),
                        ];
                    }
                    "vpn" => {
                        return vec![
                            opt("bind-interface", "Bind to tunnel interface (e.g. st0.0)"),
                            opt("establish-tunnels", "Define when to establish tunnels"),
                            opt("ike", "Define an IKE-keyed IPSec vpn"),
                            opt("traffic-selector", "Declare traffic-selector configuration"),
                        ];
                    }
                    _ => {}
                }
            }
            if rel.len() == 5 {
                match (rel[2].as_str(), rel[4].as_str()) {
                    ("proposal", "lifetime-seconds") => {
                        return vec![opt("<180..86400>", "IPsec SA lifetime in seconds")];
                    }
                    ("proposal", "protocol") => {
                        return vec![
                            opt("ah", "Authentication Header"),
                            opt("esp", "Encapsulating Security Payload"),
                        ];
                    }
                    ("proposal", "encryption-algorithm") => {
                        return vec![
                            opt("3des-cbc", "3DES-CBC encryption algorithm"),
                            opt("aes-128-cbc", "AES-CBC 128-bit encryption algorithm"),
                            opt("aes-128-gcm", "AES-GCM 128-bit encryption algorithm"),
                            opt("aes-192-cbc", "AES-CBC 192-bit encryption algorithm"),
                            opt("aes-256-cbc", "AES-CBC 256-bit encryption algorithm"),
                            opt("aes-256-gcm", "AES-GCM 256-bit encryption algorithm"),
                            opt("des-cbc", "DES-CBC encryption algorithm"),
                        ];
                    }
                    ("proposal", "authentication-algorithm") => {
                        return vec![
                            opt("hmac-md5-96", "HMAC-MD5-96 authentication algorithm"),
                            opt("hmac-sha-256-128", "HMAC-SHA-256-128 authentication algorithm"),
                            opt("hmac-sha1-96", "HMAC-SHA1-96 authentication algorithm"),
                        ];
                    }
                    ("policy", "perfect-forward-secrecy") => {
                        return vec![opt("keys", "Define Diffie-Hellman group")];
                    }
                    ("policy", "proposal-set") => {
                        return vec![
                            opt("basic", "Basic proposal set"),
                            opt("compatible", "Compatible proposal set"),
                            opt("standard", "Standard proposal set"),
                        ];
                    }
                    ("policy", "proposals") => {
                        let mut v: Vec<_> = dev
                            .security
                            .ipsec_proposals
                            .keys()
                            .map(|k| opt(k, "Configured IPsec proposal"))
                            .collect();
                        v.push(opt("<proposal-name>", "IPsec proposal name"));
                        return v;
                    }
                    ("vpn", "establish-tunnels") => {
                        return vec![
                            opt("immediately", "Establish tunnels immediately"),
                            opt("on-traffic", "Establish tunnels on traffic"),
                        ];
                    }
                    ("vpn", "traffic-selector") => {
                        return vec![opt("<ts-name>", "Traffic selector name")];
                    }
                    ("vpn", "bind-interface") => {
                        let mut v: Vec<_> = dev
                            .interfaces
                            .keys()
                            .filter(|k| k.starts_with("st0."))
                            .map(|k| opt(k, "Secure tunnel logical interface"))
                            .collect();
                        if !dev.interfaces.contains_key("st0.0") {
                            v.push(opt("st0.0", "Secure tunnel logical interface"));
                        }
                        return v;
                    }
                    ("vpn", "ike") => {
                        return vec![
                            opt("gateway", "Name of remote gateway"),
                            opt("idle-time", "Idle time to delete SA (60..999999 seconds)"),
                            opt("install-interval", "Delay installation of rekeyed outbound SAs (0..10 seconds)"),
                            opt("ipsec-policy", "Name of the IPSec policy"),
                            opt("no-anti-replay", "Disable the anti-replay check"),
                            opt("proxy-identity", "IPSec proxy-id to use in IKE negotiations"),
                        ];
                    }
                    _ => {}
                }
            }
            if rel.len() == 6
                && rel[2] == "policy"
                && rel[4] == "perfect-forward-secrecy"
                && rel[5] == "keys"
            {
                return vec![
                    opt("group1", "Diffie-Hellman Group 1"),
                    opt("group2", "Diffie-Hellman Group 2"),
                    opt("group5", "Diffie-Hellman Group 5"),
                    opt("group14", "Diffie-Hellman Group 14"),
                    opt("group19", "Diffie-Hellman Group 19"),
                    opt("group20", "Diffie-Hellman Group 20"),
                    opt("group24", "Diffie-Hellman Group 24"),
                ];
            }
            if rel.len() == 6 && rel[2] == "vpn" && rel[4] == "traffic-selector" {
                return vec![
                    opt("local-ip", "Local traffic-selector CIDR"),
                    opt("remote-ip", "Remote traffic-selector CIDR"),
                ];
            }
            if rel.len() == 7
                && rel[2] == "vpn"
                && rel[4] == "traffic-selector"
                && (rel[6] == "local-ip" || rel[6] == "remote-ip")
            {
                return vec![opt("<ip/prefix>", "IPv4 CIDR prefix")];
            }
            if rel.len() == 6 && rel[2] == "vpn" && rel[4] == "ike" {
                match rel[5].as_str() {
                    "gateway" => {
                        let mut v: Vec<_> = dev
                            .security
                            .ike_gateways
                            .keys()
                            .map(|k| opt(k, "Configured IKE gateway"))
                            .collect();
                        v.push(opt("<gateway-name>", "IKE gateway name"));
                        return v;
                    }
                    "ipsec-policy" => {
                        let mut v: Vec<_> = dev
                            .security
                            .ipsec_policies
                            .keys()
                            .map(|k| opt(k, "Configured IPsec policy"))
                            .collect();
                        v.push(opt("<policy-name>", "IPsec policy name"));
                        return v;
                    }
                    "idle-time" => return vec![opt("<60..999999>", "Idle time in seconds")],
                    "install-interval" => {
                        return vec![opt("<0..10>", "Rekeyed SA install delay in seconds")];
                    }
                    "proxy-identity" => {
                        return vec![
                            opt("local", "Local proxy-id CIDR"),
                            opt("remote", "Remote proxy-id CIDR"),
                            opt("service", "Service protocol"),
                        ];
                    }
                    _ => {}
                }
            }
            if rel.len() == 7
                && rel[2] == "vpn"
                && rel[4] == "ike"
                && rel[5] == "proxy-identity"
            {
                return match rel[6].as_str() {
                    "local" | "remote" => {
                        vec![opt("<ip/prefix>", "Proxy-identity IPv4 CIDR prefix")]
                    }
                    "service" => vec![
                        opt("any", "Any service"),
                        opt("<service>", "Service or application name"),
                    ],
                    _ => Vec::new(),
                };
            }
        }
        "flow" => {
            if rel.len() == 2 {
                return vec![
                    opt("aging", "Aging configuration"),
                    opt("allow-dns-reply", "Allow unmatched incoming DNS reply packet"),
                    opt("allow-embedded-icmp", "Allow unmatched incoming embedded ICMP packet"),
                    opt("route-change-timeout", "Timeout value for route change"),
                    opt("syn-flood-protection-mode", "TCP SYN flood protection mode"),
                    opt("tcp-mss", "TCP maximum segment size configuration"),
                    opt("tcp-session", "Transmission Control Protocol session configuration"),
                ];
            }
            if rel.len() == 3 && rel[2] == "aging" {
                return vec![
                    opt("early-ageout", "Delay before device logs out"),
                    opt("high-watermark", "Percentage of session table capacity for early ageout"),
                    opt("low-watermark", "Percentage of session table capacity to stop early ageout"),
                ];
            }
            if rel.len() == 4 && rel[2] == "aging" {
                return vec![opt("<number>", "Aging parameter value")];
            }
            if rel.len() == 3 && rel[2] == "tcp-session" {
                return vec![
                    opt("fin-invalidate-timeout", "Delay before invalidating TCP session on FIN"),
                    opt("maximum-window", "TCP sequence number window size"),
                    opt("no-sequence-check", "Disable TCP sequence number checking"),
                    opt("rst-invalidate-timeout", "Delay before invalidating TCP session on RST"),
                    opt("strict-syn-check", "Enable strict TCP SYN check"),
                    opt("time-wait-state", "Configure TCP TIME_WAIT state parameters"),
                ];
            }
            if rel.len() == 4 && rel[2] == "tcp-session" {
                return match rel[3].as_str() {
                    "fin-invalidate-timeout" | "rst-invalidate-timeout" => {
                        vec![opt("<seconds>", "Timeout in seconds")]
                    }
                    "maximum-window" => vec![opt("<64K..1M>", "Maximum TCP window size")],
                    "time-wait-state" => vec![opt("session-timeout", "TIME_WAIT timeout")],
                    _ => Vec::new(),
                };
            }
            if rel.len() == 3 && rel[2] == "route-change-timeout" {
                return vec![opt("<seconds>", "Route change timeout in seconds")];
            }
            if rel.len() == 3 && rel[2] == "syn-flood-protection-mode" {
                return vec![
                    opt("syn-cookie", "Use SYN cookies"),
                    opt("syn-proxy", "Use SYN proxy"),
                ];
            }
            if rel.len() == 3 && rel[2] == "tcp-mss" {
                return vec![
                    opt("all-tcp", "MSS for all TCP packets"),
                    opt("ipsec-vpn", "MSS for IPsec VPN packets"),
                ];
            }
            if rel.len() == 4
                && rel[2] == "tcp-mss"
                && matches!(rel[3].as_str(), "all-tcp" | "ipsec-vpn")
            {
                return vec![opt("mss", "Maximum segment size (64..65535)")];
            }
            if rel.len() == 5
                && rel[2] == "tcp-mss"
                && matches!(rel[3].as_str(), "all-tcp" | "ipsec-vpn")
                && rel[4] == "mss"
            {
                return vec![opt("<64..65535>", "TCP maximum segment size in bytes")];
            }
        }
        _ => {}
    }
    Vec::new()
}

fn zone_name_options(dev: &Device) -> Vec<(String, String)> {
    let mut v: Vec<_> = dev
        .security
        .zones
        .keys()
        .map(|z| opt(z, "Configured security zone"))
        .collect();
    v.push(opt("<zone-name>", "Security zone name"));
    v
}

fn all_address_book_names(dev: &Device) -> Vec<(String, String)> {
    let mut v = Vec::new();
    for a in dev.security.global_address_book.addresses.keys() {
        v.push(opt(a, "Global address book entry"));
    }
    for book in dev.security.named_address_books.values() {
        for a in book.addresses.keys() {
            v.push(opt(a, "Address book entry"));
        }
    }
    for z in dev.security.zones.values() {
        for a in z.address_book.addresses.keys() {
            v.push(opt(a, "Zone address book entry"));
        }
    }
    v
}

fn address_book_candidates(dev: &Device, sub: &[String]) -> Vec<(String, String)> {
    if sub.is_empty() {
        return vec![
            opt("address", "Define a security address"),
            opt("address-set", "Define a security address set"),
            opt("attach", "Attach this address book to zone"),
            opt("description", "Text description of address book"),
        ];
    }
    if sub.len() == 1 {
        if sub[0] == "attach" {
            return vec![opt("zone", "Define a zone to be attached")];
        }
        if sub[0] == "description" {
            return vec![opt("<description>", "Text description of address book")];
        }
        return vec![opt("<name>", "Address or address-set name")];
    }
    if sub.len() == 2 && sub[0] == "attach" && sub[1] == "zone" {
        return zone_name_options(dev);
    }
    if sub.len() == 2 && sub[0] == "address" {
        return vec![
            opt("<ip/prefix>", "IPv4/IPv6 CIDR address (e.g. 10.0.1.0/24)"),
            opt("description", "Text description of address"),
            opt("range-address", "Address range (<start-ip> to <end-ip>)"),
            opt("wildcard-address", "IPv4 address with wildcard mask (<ip/mask>)"),
        ];
    }
    if sub.len() == 3 && sub[0] == "address" {
        if sub[2] == "description" {
            return vec![opt("<description>", "Text description of address")];
        }
        if sub[2] == "range-address" {
            return vec![opt("<start-ip>", "Starting IPv4 address of range")];
        }
        if sub[2] == "wildcard-address" {
            return vec![opt(
                "<ip/mask>",
                "IPv4 address with wildcard mask (e.g. 10.0.0.0/255.255.0.255)",
            )];
        }
        return vec![
            opt("[Enter]", "Configure address entry"),
            opt("description", "Text description of address"),
        ];
    }
    if sub.len() == 4 && sub[0] == "address" {
        if sub[2] == "range-address" {
            return vec![opt("to", "Upper limit of address range")];
        }
        if sub[2] == "wildcard-address" {
            return vec![opt("[Enter]", "Configure wildcard address")];
        }
        if sub[3] == "description" {
            return vec![opt("<description>", "Text description of address")];
        }
    }
    if sub.len() == 5
        && sub[0] == "address"
        && sub[2] == "range-address"
        && sub[4] == "to"
    {
        return vec![opt("<end-ip>", "Ending IPv4 address of range")];
    }
    if sub.len() == 6
        && sub[0] == "address"
        && sub[2] == "range-address"
        && sub[4] == "to"
    {
        return vec![opt("[Enter]", "Configure address range")];
    }
    if sub.len() == 2 && sub[0] == "address-set" {
        return vec![
            opt("address", "Address name to add to set"),
            opt("address-set", "Nested address-set name"),
        ];
    }
    if sub.len() == 3 && sub[0] == "address-set" && sub[2] == "address" {
        let mut v = all_address_book_names(dev);
        v.push(opt("<address-name>", "Address name"));
        return v;
    }
    if sub.len() == 3 && sub[0] == "address-set" && sub[2] == "address-set" {
        let mut v = Vec::new();
        for s in dev.security.global_address_book.address_sets.keys() {
            v.push(opt(s, "Global address-set"));
        }
        v.push(opt("<address-set-name>", "Address-set name"));
        return v;
    }
    Vec::new()
}

fn access_candidates(rel: &[String]) -> Vec<(String, String)> {
    if rel.len() == 1 {
        return vec![opt("address-assignment", "DHCP address pool assignment")];
    }
    if rel.len() == 2 && rel[1] == "address-assignment" {
        return vec![opt("pool", "Address assignment pool")];
    }
    if rel.len() == 3 && rel[1] == "address-assignment" && rel[2] == "pool" {
        return vec![opt("<pool-name>", "Pool name")];
    }
    if rel.len() == 4 && rel[1] == "address-assignment" && rel[2] == "pool" {
        return vec![opt("family", "Protocol family")];
    }
    if rel.len() == 5 && rel[4] == "family" {
        return vec![opt("inet", "IPv4 pool attributes")];
    }
    if rel.len() == 6 && rel[4] == "family" {
        return vec![
            opt("dhcp-attributes", "DHCP options (router, name-server)"),
            opt("network", "Pool subnet CIDR"),
            opt("range", "Address allocation range"),
        ];
    }
    if rel.len() == 7 && rel[4] == "family" {
        return match rel[6].as_str() {
            "network" => vec![opt("<ip/prefix>", "Pool subnet CIDR (e.g. 10.0.10.0/24)")],
            "range" => vec![opt("<range-name>", "Address allocation range name")],
            "dhcp-attributes" => vec![
                opt("domain-name", "Domain name option"),
                opt("maximum-lease-time", "Maximum lease time in seconds"),
                opt("name-server", "DNS server IPv4 address"),
                opt("router", "Default gateway IPv4 address"),
            ],
            _ => Vec::new(),
        };
    }
    if rel.len() == 8 && rel[4] == "family" && rel[6] == "range" {
        return vec![
            opt("high", "Highest IP address in range"),
            opt("low", "Lowest IP address in range"),
        ];
    }
    if rel.len() == 9
        && rel[4] == "family"
        && rel[6] == "range"
        && (rel[8] == "low" || rel[8] == "high")
    {
        return vec![opt("<ip-address>", "IPv4 address")];
    }
    if rel.len() == 8 && rel[4] == "family" && rel[6] == "dhcp-attributes" {
        return match rel[7].as_str() {
            "router" | "name-server" => vec![opt("<ip-address>", "IPv4 address")],
            "domain-name" => vec![opt("<domain>", "Domain name")],
            "maximum-lease-time" => vec![opt("<seconds>", "Lease time in seconds")],
            _ => Vec::new(),
        };
    }
    Vec::new()
}

fn chassis_candidates(rel: &[String]) -> Vec<(String, String)> {
    if rel.len() == 1 {
        return vec![opt("aggregated-devices", "Aggregated devices configuration")];
    }
    if rel.len() == 2 && rel[1] == "aggregated-devices" {
        return vec![opt("ethernet", "Aggregated device options for Ethernet")];
    }
    if rel.len() == 3 && rel[1] == "aggregated-devices" && rel[2] == "ethernet" {
        return vec![opt("device-count", "Number of aggregated Ethernet devices (1..16)")];
    }
    if rel.len() == 4
        && rel[1] == "aggregated-devices"
        && rel[2] == "ethernet"
        && rel[3] == "device-count"
    {
        return vec![opt("<1..16>", "Number of ae interfaces")];
    }
    Vec::new()
}

fn poe_candidates(dev: &Device, rel: &[String]) -> Vec<(String, String)> {
    if rel.len() == 1 {
        return vec![opt("interface", "Interface PoE configuration")];
    }
    if rel.len() == 2 && rel[1] == "interface" {
        return all_and_phys_ifs(dev);
    }
    if rel.len() == 3 && rel[1] == "interface" {
        return vec![
            opt("disable", "Disable PoE on interface"),
            opt("maximum-power", "Maximum power allocated to interface (1.0..90.0W)"),
            opt("priority", "Power priority for interface (low | high)"),
            opt("telemetries", "Enable PoE telemetry collection"),
        ];
    }
    if rel.len() == 4 && rel[1] == "interface" {
        return match rel[3].as_str() {
            "maximum-power" => vec![opt("<1.0..90.0>", "Maximum power in watts (e.g. 15.4, 30.0)")],
            "priority" => vec![
                opt("high", "High PoE priority"),
                opt("low", "Low PoE priority"),
            ],
            "telemetries" => vec![
                opt("[Enter]", "Enable PoE telemetry"),
                opt("disable", "Disable PoE telemetry"),
                opt("interval", "Telemetry collection interval in minutes"),
            ],
            _ => Vec::new(),
        };
    }
    if rel.len() == 5 && rel[1] == "interface" {
        if rel[3] == "telemetries" && rel[4] == "interval" {
            return vec![opt("<5..60>", "Interval in minutes")];
        }
        if matches!(rel[3].as_str(), "priority" | "maximum-power")
            || (rel[3] == "telemetries" && rel[4] == "disable")
        {
            return vec![opt("[Enter]", "Execute this command")];
        }
    }
    if rel.len() == 6
        && rel[1] == "interface"
        && rel[3] == "telemetries"
        && rel[4] == "interval"
    {
        return vec![opt("[Enter]", "Configure PoE telemetry interval")];
    }
    Vec::new()
}

fn routing_table_name_options(dev: &Device, is_l3: bool, v6_hint: bool) -> Vec<(String, String)> {
    let mut v = vec![
        opt("inet.0", "IPv4 unicast routing table"),
        opt("inet6.0", "IPv6 unicast routing table"),
    ];
    if is_l3 {
        v.push(opt("inet.3", "MPLS ingress routing table"));
        v.push(opt("mpls.0", "MPLS switching table"));
        for ri in dev.routing_instances.keys() {
            v.push(opt(&format!("{ri}.inet.0"), "Routing-instance IPv4 table"));
            v.push(opt(&format!("{ri}.inet6.0"), "Routing-instance IPv6 table"));
        }
        v.sort_by(|a, b| a.0.cmp(&b.0));
        v.push(opt(
            "<table-name>",
            if v6_hint {
                "Routing table name (e.g. inet6.0 or <instance>.inet6.0)"
            } else {
                "Routing table name (e.g. inet.0 or <instance>.inet.0)"
            },
        ));
    }
    v
}

fn rib_group_name_options(dev: &Device) -> Vec<(String, String)> {
    let mut v = Vec::new();
    if let Some(j) = &dev.junos {
        if let Some(rgs) = j
            .candidate
            .get_path(&["routing-options".into(), "rib-groups".into()])
            .filter(|n| n.active)
        {
            for (name, node) in &rgs.children {
                if node.active {
                    v.push(opt(name, "Configured RIB group"));
                }
            }
        }
    }
    v.push(opt("<rib-group-name>", "Routing table group name"));
    v
}

fn agg_gen_attr_options() -> Vec<(String, String)> {
    vec![
        opt("active", "Install route only when contributing route is active (default)"),
        opt("as-path", "AS path attributes"),
        opt("brief", "Do not include full AS path"),
        opt("community", "BGP community value or name"),
        opt("discard", "Drop packets silently"),
        opt("full", "Include full AS path (AS_SET)"),
        opt("metric", "Route metric"),
        opt("passive", "Keep route installed even without contributing routes"),
        opt("policy", "Contributing route selection policy"),
        opt("preference", "Route preference (default 130)"),
        opt("reject", "Drop packets and send ICMP unreachable"),
        opt("tag", "Route tag"),
    ]
}

fn agg_gen_attr_value_options(dev: &Device, key: &str) -> Vec<(String, String)> {
    match key {
        "preference" => vec![opt("<0..255>", "Route preference (default 130)")],
        "metric" | "tag" => vec![opt("<number>", "Numeric route metric or tag")],
        "policy" => policy_name_options(dev),
        "community" => {
            let mut v: Vec<_> = dev
                .policy_options
                .communities
                .keys()
                .map(|c| opt(c, "Configured community"))
                .collect();
            v.push(opt("<community>", "Community value (e.g. 65000:100) or name"));
            v
        }
        "as-path" => vec![
            opt("atomic-aggregate", "Set BGP atomic-aggregate attribute"),
            opt("origin", "Set BGP origin attribute (igp | egp | incomplete)"),
            opt("path", "AS path sequence"),
            opt("<as-path>", "AS path sequence"),
        ],
        _ => Vec::new(),
    }
}

fn agg_gen_candidates(dev: &Device, tail: &[String], is_v6: bool) -> Vec<(String, String)> {
    // tail starts after "aggregate" / "generate"
    if tail.is_empty() {
        return vec![
            opt("defaults", "Default aggregate/generate route options"),
            opt("route", "Aggregate/generate destination prefix"),
        ];
    }
    if tail[0] == "defaults" {
        if tail.len() == 1 {
            return agg_gen_attr_options();
        }
        if tail.len() == 2 {
            return agg_gen_attr_value_options(dev, tail[1].as_str());
        }
        if tail.len() == 3 && tail[1] == "as-path" {
            return match tail[2].as_str() {
                "path" => vec![opt("<as-numbers>", "AS number sequence")],
                "origin" => vec![
                    opt("egp", "EGP origin attribute"),
                    opt("igp", "IGP origin attribute"),
                    opt("incomplete", "Incomplete origin attribute"),
                ],
                _ => Vec::new(),
            };
        }
        return Vec::new();
    }
    if tail[0] == "route" {
        if tail.len() == 1 {
            return if is_v6 {
                vec![opt("<ipv6-prefix/len>", "Destination IPv6 prefix/length")]
            } else {
                vec![opt("<prefix/len>", "Destination network prefix/length")]
            };
        }
        if tail.len() == 2 {
            return agg_gen_attr_options();
        }
        if tail.len() == 3 {
            return agg_gen_attr_value_options(dev, tail[2].as_str());
        }
        if tail.len() == 4 && tail[2] == "as-path" {
            return match tail[3].as_str() {
                "path" => vec![opt("<as-numbers>", "AS number sequence")],
                "origin" => vec![
                    opt("egp", "EGP origin attribute"),
                    opt("igp", "IGP origin attribute"),
                    opt("incomplete", "Incomplete origin attribute"),
                ],
                _ => Vec::new(),
            };
        }
    }
    Vec::new()
}

fn routing_options_candidates(dev: &Device, rel: &[String], is_l3: bool) -> Vec<(String, String)> {
    if rel.len() == 1 {
        let mut opts = vec![
            opt("rib", "Routing table options (e.g. inet6.0)"),
            opt("static", "Static routes"),
        ];
        if is_l3 {
            opts.push(opt("aggregate", "Configure aggregate routes"));
            opts.push(opt("autonomous-system", "Local BGP autonomous system number"));
            opts.push(opt("forwarding-table", "Forwarding table options (ECMP export)"));
            opts.push(opt("generate", "Configure generated routes"));
            opts.push(opt("instance-export", "Export policy for routing instance"));
            opts.push(opt("instance-import", "Import policy for routing instance"));
            opts.push(opt("interface-routes", "Interface route options (rib-group)"));
            opts.push(opt("rib-groups", "Configure routing table groups"));
            opts.push(opt("router-id", "Global router ID"));
            opts.sort_by(|a, b| a.0.cmp(&b.0));
        }
        return opts;
    }
    if rel.len() >= 2 && matches!(rel[1].as_str(), "aggregate" | "generate") && is_l3 {
        return agg_gen_candidates(dev, &rel[2..], false);
    }
    if rel.len() == 2 && matches!(rel[1].as_str(), "instance-import" | "instance-export") && is_l3 {
        return policy_name_options(dev);
    }
    if rel.len() >= 2 && rel[1] == "rib-groups" && is_l3 {
        if rel.len() == 2 {
            return rib_group_name_options(dev);
        }
        if rel.len() == 3 {
            return vec![
                opt("export-rib", "Routing table to export routes from"),
                opt("import-policy", "Import policy for RIB group"),
                opt("import-rib", "Routing tables to import routes into"),
            ];
        }
        if rel.len() == 4 {
            return match rel[3].as_str() {
                "import-rib" | "export-rib" => routing_table_name_options(dev, is_l3, false),
                "import-policy" => policy_name_options(dev),
                _ => Vec::new(),
            };
        }
        return Vec::new();
    }
    if rel.len() >= 2 && rel[1] == "interface-routes" && is_l3 {
        if rel.len() == 2 {
            return vec![opt("rib-group", "RIB group for interface routes")];
        }
        if rel.len() == 3 && rel[2] == "rib-group" {
            return vec![
                opt("inet", "IPv4 interface routes RIB group"),
                opt("inet6", "IPv6 interface routes RIB group"),
            ];
        }
        if rel.len() == 4 && rel[2] == "rib-group" && matches!(rel[3].as_str(), "inet" | "inet6") {
            return rib_group_name_options(dev);
        }
        return Vec::new();
    }
    if rel.len() == 2 && rel[1] == "autonomous-system" && is_l3 {
        return vec![opt("<1..4294967295>", "Autonomous system number")];
    }
    if rel.len() == 3 && rel[1] == "autonomous-system" && is_l3 {
        return vec![
            opt("[Enter]", "Configure local autonomous system"),
            opt("loops", "Maximum times local AS can appear in AS path (1..10)"),
        ];
    }
    if rel.len() == 4 && rel[1] == "autonomous-system" && rel[3] == "loops" && is_l3 {
        return vec![opt("<1..10>", "Maximum AS path loops")];
    }
    if rel.len() == 2 && rel[1] == "router-id" && is_l3 {
        return vec![opt("<ip-address>", "Global router ID (IPv4 address)")];
    }
    if rel.len() == 2 && rel[1] == "forwarding-table" && is_l3 {
        return vec![opt("export", "Forwarding table export policy")];
    }
    if rel.len() == 3 && rel[1] == "forwarding-table" && rel[2] == "export" && is_l3 {
        return policy_name_options(dev);
    }
    if rel.len() == 2 && rel[1] == "rib" {
        return routing_table_name_options(dev, is_l3, true);
    }
    if rel.len() >= 3 && rel[1] == "rib" && !is_l3 && !matches!(rel[2].as_str(), "inet.0" | "inet6.0") {
        return Vec::new();
    }
    if rel.len() == 3 && rel[1] == "rib" {
        let mut v = vec![opt("static", "Static routes in this RIB")];
        if is_l3 {
            v.push(opt("aggregate", "Aggregate routes in this RIB"));
            v.push(opt("generate", "Generated routes in this RIB"));
            v.sort_by(|a, b| a.0.cmp(&b.0));
        }
        return v;
    }
    if rel.len() >= 4
        && rel[1] == "rib"
        && matches!(rel[3].as_str(), "aggregate" | "generate")
        && is_l3
    {
        let is_v6 = rel[2] == "inet6.0" || rel[2].ends_with(".inet6.0");
        return agg_gen_candidates(dev, &rel[4..], is_v6);
    }
    if rel.len() == 4 && rel[1] == "rib" && rel[3] == "static" {
        let mut v = vec![opt("route", "Static route prefix")];
        if is_l3 {
            v.push(opt("rib-group", "RIB group for static routes"));
            v.sort_by(|a, b| a.0.cmp(&b.0));
        }
        return v;
    }
    if rel.len() == 5 && rel[1] == "rib" && rel[3] == "static" && rel[4] == "rib-group" && is_l3 {
        return rib_group_name_options(dev);
    }
    if rel.len() == 5 && rel[1] == "rib" && rel[3] == "static" && rel[4] == "route" {
        return if rel[2] == "inet6.0" || rel[2].ends_with(".inet6.0") {
            vec![opt("<ipv6-prefix/len>", "Destination IPv6 prefix/length")]
        } else {
            vec![opt("<prefix/len>", "Destination network prefix/length")]
        };
    }
    if rel.len() == 6 && rel[1] == "rib" && rel[3] == "static" && rel[4] == "route" {
        return vec![
            opt("discard", "Drop packets silently"),
            opt("next-hop", "Next-hop router IP or interface"),
            opt("next-table", "Next routing table for lookup"),
            opt("preference", "Route preference"),
            opt("qualified-next-hop", "Next-hop with per-hop preference"),
            opt("reject", "Drop packets and send ICMP unreachable"),
            opt("resolve", "Allow resolution of indirectly connected next-hop"),
        ];
    }
    if rel.len() == 7 && rel[1] == "rib" && rel[3] == "static" && rel[4] == "route" {
        let is_v6 = rel[2] == "inet6.0" || rel[2].ends_with(".inet6.0");
        return match rel[6].as_str() {
            "preference" => vec![opt("<0..255>", "Static route preference")],
            "next-table" => routing_table_name_options(dev, is_l3, is_v6),
            "next-hop" | "qualified-next-hop" => {
                if is_v6 {
                    vec![opt("<ipv6-address>", "Next-hop IPv6 address")]
                } else {
                    vec![opt("<ip-address>", "Next-hop IPv4 address")]
                }
            }
            _ => Vec::new(),
        };
    }
    if rel.len() == 2 && rel[1] == "static" {
        let mut v = vec![opt("route", "Static route prefix")];
        if is_l3 {
            v.push(opt("rib-group", "RIB group for static routes"));
            v.sort_by(|a, b| a.0.cmp(&b.0));
        }
        return v;
    }
    if rel.len() == 3 && rel[1] == "static" && rel[2] == "rib-group" && is_l3 {
        return rib_group_name_options(dev);
    }
    if rel.len() == 3 && rel[1] == "static" && rel[2] == "route" {
        return vec![opt(
            "<prefix/len>",
            "Destination network prefix, e.g. 10.0.20.0/24",
        )];
    }
    if rel.len() == 4 && rel[1] == "static" && rel[2] == "route" {
        return vec![
            opt("discard", "Drop packets silently"),
            opt("metric", "Route metric"),
            opt("next-hop", "Next-hop router IP or interface"),
            opt("next-table", "Next routing table for lookup"),
            opt("no-readvertise", "Mark route as ineligible for readvertisement"),
            opt("preference", "Route preference"),
            opt("qualified-next-hop", "Next-hop with per-hop preference"),
            opt("reject", "Drop packets and send ICMP unreachable"),
            opt("resolve", "Allow resolution of indirectly connected next-hop"),
            opt("tag", "Route tag"),
        ];
    }
    if rel.len() == 5 && rel[1] == "static" && rel[2] == "route" {
        return match rel[4].as_str() {
            "preference" => vec![opt("<0..255>", "Static route preference")],
            "metric" | "tag" => vec![opt("<number>", "Numeric route metric or tag")],
            "next-table" => routing_table_name_options(dev, is_l3, false),
            "next-hop" | "qualified-next-hop" => {
                let mut v = vec![opt("<ip-address>", "Next-hop IPv4 address")];
                for k in dev.interfaces.keys() {
                    if k.starts_with("st0.") {
                        v.push(opt(k, "Next-hop tunnel interface"));
                    }
                }
                if !dev.interfaces.contains_key("st0.0") && dev.kind == DeviceKind::Srx {
                    v.push(opt("st0.0", "Secure tunnel interface next-hop"));
                }
                v
            }
            _ => Vec::new(),
        };
    }
    if rel.len() == 6
        && rel[1] == "static"
        && rel[2] == "route"
        && rel[4] == "qualified-next-hop"
    {
        return vec![
            opt("[Enter]", "Configure qualified next-hop"),
            opt("metric", "Qualified next-hop metric"),
            opt("preference", "Qualified next-hop preference"),
            opt("resolve", "Allow resolution of indirectly connected next-hop"),
            opt("tag", "Qualified next-hop tag"),
        ];
    }
    if rel.len() == 7
        && rel[1] == "static"
        && rel[2] == "route"
        && rel[4] == "qualified-next-hop"
    {
        return match rel[6].as_str() {
            "preference" => vec![opt("<0..255>", "Qualified next-hop preference")],
            "metric" | "tag" => vec![opt("<number>", "Numeric value")],
            _ => Vec::new(),
        };
    }
    if rel.len() == 8
        && rel[1] == "rib"
        && rel[3] == "static"
        && rel[4] == "route"
        && rel[6] == "qualified-next-hop"
    {
        return vec![
            opt("[Enter]", "Configure qualified next-hop"),
            opt("preference", "Qualified next-hop preference"),
            opt("resolve", "Allow resolution of indirectly connected next-hop"),
        ];
    }
    if rel.len() == 9
        && rel[1] == "rib"
        && rel[3] == "static"
        && rel[4] == "route"
        && rel[6] == "qualified-next-hop"
        && rel[8] == "preference"
    {
        return vec![opt("<0..255>", "Qualified next-hop preference")];
    }
    Vec::new()
}

fn policy_name_options(dev: &Device) -> Vec<(String, String)> {
    let mut v: Vec<_> = dev
        .policy_options
        .statements
        .keys()
        .map(|p| opt(p, "Configured policy statement"))
        .collect();
    v.push(opt("<policy-name>", "Routing policy name"));
    v
}

fn all_logical_and_phys_ifs(dev: &Device) -> Vec<(String, String)> {
    let mut seen = std::collections::BTreeSet::new();
    let mut v = Vec::new();
    for iface in dev.interfaces.values() {
        if seen.insert(iface.name.clone()) {
            let desc = if iface.is_logical {
                "Logical interface"
            } else {
                "Physical interface"
            };
            v.push(opt(&iface.name, desc));
        }
        if !iface.is_logical {
            let unit0 = format!("{}.0", iface.name);
            if seen.insert(unit0.clone()) {
                v.push(opt(&unit0, "Logical interface unit 0"));
            }
        }
    }
    v
}

fn logical_ifs_with_unit0(dev: &Device) -> Vec<(String, String)> {
    let mut seen = std::collections::BTreeSet::new();
    let mut v = Vec::new();
    for iface in dev.interfaces.values() {
        if iface.is_logical && iface.name.contains('.') {
            if seen.insert(iface.name.clone()) {
                v.push(opt(&iface.name, "Logical interface"));
            }
        } else if !iface.is_logical {
            let unit0 = format!("{}.0", iface.name);
            if seen.insert(unit0.clone()) {
                v.push(opt(&unit0, "Logical interface"));
            }
        }
    }
    v
}

fn all_and_phys_ifs(dev: &Device) -> Vec<(String, String)> {
    let mut v = vec![opt("all", "All interfaces")];
    for iface in dev.interfaces.values().filter(|i| !i.is_logical) {
        v.push(opt(&iface.name, "Physical interface"));
    }
    v
}

fn schema_probe_devices() -> (Device, Device) {
    let mut srx = Device::new(
        crate::model::DeviceId(0),
        "probe-srx".to_string(),
        DeviceKind::Srx,
        [0.0, 0.0],
    );
    srx.os_mode = SwitchOsMode::Els;
    srx.interfaces.clear();

    let mut leg = Device::new(
        crate::model::DeviceId(0),
        "probe-leg".to_string(),
        DeviceKind::L3Switch,
        [0.0, 0.0],
    );
    leg.os_mode = SwitchOsMode::Legacy;
    leg.interfaces.clear();

    (srx, leg)
}

fn union_schema_candidates(path: &[String]) -> Vec<(String, String)> {
    let (srx, leg) = schema_probe_devices();
    let mut cands = config_hierarchy_candidates(&srx, path);
    for (k, d) in config_hierarchy_candidates(&leg, path) {
        if !cands.iter().any(|(ek, _)| ek == &k) {
            cands.push((k, d));
        }
    }
    cands
}

fn is_valid_junos_if_token(tok: &str, in_groups: bool) -> bool {
    if in_groups && tok.starts_with('<') && tok.ends_with('>') && tok.len() > 2 {
        return true;
    }
    let low = tok.to_ascii_lowercase();
    if matches!(low.as_str(), "lo0" | "irb" | "vlan" | "st0" | "me0" | "fxp0" | "all") {
        return true;
    }
    if let Some(rest) = low.strip_prefix("ae") {
        return !rest.is_empty()
            && rest
                .split('.')
                .all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()));
    }
    for pfx in [
        "ge-", "xe-", "et-", "fe-", "gr-", "em", "fxp", "me", "lo", "st", "irb.", "vlan.",
    ] {
        if let Some(rest) = low.strip_prefix(pfx) {
            if !rest.is_empty()
                && rest
                    .chars()
                    .all(|c| c.is_ascii_digit() || c == '/' || c == '.')
            {
                return true;
            }
        }
    }
    false
}

/// Returns `true` if `tok` is a Junos schema keyword at `parent` (not a user value/identifier),
/// preventing `replace pattern` from mutating structural keywords like `inet`, `interfaces`, etc.
pub(crate) fn is_schema_keyword_at(parent: &[String], tok: &str) -> bool {
    if matches!(
        tok.to_ascii_lowercase().as_str(),
        "apply-groups" | "apply-groups-except" | "omit" | "disable" | "except"
    ) {
        return true;
    }
    let cands = union_schema_candidates(parent);
    cands.iter().any(|(k, _)| {
        !k.starts_with('<')
            && !k.starts_with('[')
            && k != "]"
            && k.eq_ignore_ascii_case(tok)
    })
}

fn resolve_help_rel_path(
    dev: &Device,
    rel: &[String],
) -> Result<Vec<String>, Vec<(String, String)>> {
    let mut cur: Vec<String> = Vec::with_capacity(rel.len());
    let mut i = 0usize;
    while i < rel.len() {
        let raw = &rel[i];
        let is_last = i + 1 == rel.len();
        if raw == "[" {
            if let Some(close_rel) = rel[i + 1..].iter().position(|t| t == "]") {
                let first_elem = rel.get(i + 1).filter(|t| *t != "]").cloned();
                i += close_rel + 2;
                if i < rel.len() {
                    if let Some(rep) = first_elem {
                        cur.push(rep);
                    }
                }
                continue;
            } else {
                // Still inside an open bracket list `[ ...`; candidates belong to `cur` before `[`.
                break;
            }
        }
        let cands = config_hierarchy_candidates(dev, &cur);
        let real_cands: Vec<(String, String)> = cands
            .into_iter()
            .filter(|(k, _)| k != "[Enter]")
            .collect();
        let literal_cands: Vec<(String, String)> = real_cands
            .iter()
            .filter(|(k, _)| !k.starts_with('<') && !k.starts_with('[') && k != "]")
            .cloned()
            .collect();
        let has_dynamic = real_cands.iter().any(|(k, _)| k.starts_with('<'));

        if let Some((canon, _)) = literal_cands
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(raw))
        {
            cur.push(canon.clone());
            i += 1;
            continue;
        }
        if matches!(
            raw.to_ascii_lowercase().as_str(),
            "apply-groups" | "apply-groups-except" | "omit"
        ) {
            cur.push(raw.to_ascii_lowercase());
            i += 1;
            continue;
        }
        let in_groups = cur.first().is_some_and(|s| s.eq_ignore_ascii_case("groups"));
        let at_interfaces = cur.len() == 1 && cur[0] == "interfaces"
            || (in_groups && cur.len() == 3 && cur[2] == "interfaces");
        if at_interfaces && is_valid_junos_if_token(raw, in_groups) {
            cur.push(raw.clone());
            i += 1;
            continue;
        }
        if !has_dynamic {
            match match_subcommand(raw, &literal_cands) {
                SubMatch::Exact(r) | SubMatch::Unique(r) => {
                    cur.push(r.to_string());
                    i += 1;
                    continue;
                }
                SubMatch::Ambiguous(m) => {
                    return if is_last { Err(m) } else { Err(Vec::new()) };
                }
                SubMatch::None => {
                    // Unrecognized token at a closed keyword position
                    return Err(Vec::new());
                }
            }
        }
        cur.push(raw.clone());
        i += 1;
    }
    Ok(cur)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ConfigPathMode {
    Set,
    Existing,
}

fn is_compound_restart_ancestor(anc: &[String]) -> bool {
    if anc.is_empty() {
        return false;
    }
    let eff = if anc.len() >= 2 && anc[0] == "groups" {
        &anc[2..]
    } else {
        anc
    };
    if eff.is_empty() {
        return false;
    }
    let last = eff[eff.len() - 1].as_str();
    if matches!(last, "match" | "from" | "then" | "interface-mac-limit" | "mac-limit") {
        return true;
    }
    // `vlans <name>`
    if eff.len() == 2 && eff[0] == "vlans" {
        return true;
    }
    // `interfaces <if> unit <u>` (multi-family compound)
    if eff.len() == 4 && eff[0] == "interfaces" && eff[2] == "unit" {
        return true;
    }
    // `routing-options [rib <r>] (static|aggregate|generate) route <pfx>` or `routing-instances <ri> routing-options ...`
    if eff.len() >= 4
        && eff[eff.len() - 2] == "route"
        && matches!(eff[eff.len() - 3].as_str(), "static" | "aggregate" | "generate")
    {
        return true;
    }
    // `routing-options [rib <r>] (aggregate|generate) defaults`
    if eff.len() >= 3
        && eff[eff.len() - 1] == "defaults"
        && matches!(eff[eff.len() - 2].as_str(), "aggregate" | "generate")
    {
        return true;
    }
    // `... static route <pfx> qualified-next-hop <ip>` (allows e.g. `qualified-next-hop <ip> preference 10 resolve`)
    if eff.len() >= 6
        && eff[eff.len() - 2] == "qualified-next-hop"
        && eff[eff.len() - 4] == "route"
        && eff[eff.len() - 5] == "static"
    {
        return true;
    }
    // `applications application <a> [term <t>]`
    if eff[0] == "applications"
        && eff.get(1).map(String::as_str) == Some("application")
        && (eff.len() == 3 || (eff.len() == 5 && eff[3] == "term"))
    {
        return true;
    }
    // `... address-book ... address <name>`
    if eff.len() >= 3
        && eff[eff.len() - 2] == "address"
        && eff.iter().any(|s| s == "address-book")
    {
        return true;
    }
    // `protocols (ospf|ospf3) area <id> stub` or `routing-instances <ri> protocols (ospf|ospf3) area <id> stub`
    if eff.len() >= 5
        && eff[eff.len() - 1] == "stub"
        && eff[eff.len() - 3] == "area"
        && matches!(eff[eff.len() - 4].as_str(), "ospf" | "ospf3")
    {
        return true;
    }
    // `security policies ... then permit tunnel`
    if eff.len() >= 4
        && eff[0] == "security"
        && eff[eff.len() - 1] == "tunnel"
        && eff[eff.len() - 2] == "permit"
    {
        return true;
    }
    // `poe interface <if>`
    if eff.len() == 3 && eff[0] == "poe" && eff[1] == "interface" {
        return true;
    }
    false
}

fn format_ambiguous_err(raw: &str, matches: &[String]) -> String {
    format!(
        "error: '{raw}' is ambiguous.\nPossible completions:\n{}",
        matches
            .iter()
            .map(|m| format!("  {m}"))
            .collect::<Vec<_>>()
            .join("\n")
    )
}

/// Returns `true` if the placeholder `(k, desc)` strictly accepts only structured
/// non-name values (numeric range, IP/CIDR, MAC, ISO NET, RT target, ICMP type),
/// meaning alphabetic tokens in this slot cannot be arbitrary user-defined identifiers.
fn is_structured_non_name_placeholder(k: &str, desc: &str) -> bool {
    let dlow = desc.to_ascii_lowercase();
    if dlow.contains("or name") || dlow.contains("vlan name") {
        return false;
    }
    matches!(
        k,
        "<ip-address>"
            | "<ip/prefix>"
            | "<ipv6-address>"
            | "<ipv6/prefix>"
            | "<ipv6-prefix/len>"
            | "<target:AS:VAL>"
            | "<type>"
            | "<mac-address>"
            | "<iso-net>"
            | "<port-or-range>"
            | "<number>"
            | "<seconds>"
            | "<kbps>"
            | "<bps>"
            | "<prefix/len>"
            | "<low>-<high>"
            | "<as-number>"
            | "<start-ip>"
            | "<end-ip>"
            | "<ip/mask>"
    ) || k.starts_with("<0..")
        || k.starts_with("<1..")
}

/// Returns `true` if any `<...>` placeholder in `real_cands` accepts arbitrary
/// user-defined names (e.g. `<vlan-name>`, `<application>`, `<address>`, `<name>`,
/// `<zone-name>`, `<policy-name>`, `<book-name>`, `<service>`, etc.).
/// When `true`, a non-exact short token MUST NEVER be silently rewritten into
/// `"all"`, `"any"`, `"global"`, or an existing dynamic entity name!
fn slot_accepts_arbitrary_user_name(real_cands: &[(String, String)]) -> bool {
    real_cands
        .iter()
        .filter(|(k, _)| k.starts_with('<'))
        .any(|(k, d)| !is_structured_non_name_placeholder(k, d))
}

fn is_schema_keyword_candidate(k: &str, desc: &str) -> bool {
    if k.starts_with('<') || k.starts_with('[') {
        return false;
    }
    if !k.chars().next().is_some_and(|c| c.is_ascii_alphabetic()) {
        return false;
    }
    if is_valid_junos_if_token(k, false) {
        return false;
    }
    // Never treat dynamic entity suggestions or wildcard value tokens as schema keywords
    // eligible for prefix expansion in mixed dynamic slots.
    if matches!(k, "all" | "any" | "any-ipv4" | "any-ipv6" | "global" | "junos-host") {
        return false;
    }
    if desc.starts_with("Configured ")
        || desc.starts_with("VLAN ")
        || desc.starts_with("Built-in ")
        || desc.contains("address book entry")
        || desc.contains("Address book entry")
        || desc.contains("Address set")
        || desc.contains("address-set")
        || desc.contains("Routing-instance")
        || desc.contains("Next-hop tunnel")
        || matches!(
            desc,
            "Logical interface"
                | "Physical interface"
                | "Physical or logical interface"
                | "Logical unit 0"
                | "Interface name"
                | "External interface"
                | "Aggregate interface"
                | "Secure tunnel logical interface"
                | "Routed VLAN interface"
                | "Security zone name"
                | "Zone name"
                | "Policy name"
                | "Routing policy"
                | "Routing instance name"
                | "VLAN name"
                | "Voice VLAN name or ID"
                | "Named address book"
                | "Security zone address book"
                | "All VLANs"
                | "All configured VLANs"
                | "Any application"
                | "Any service"
                | "Default global address book name"
        )
    {
        return false;
    }
    true
}

fn expand_unambiguous_keyword_with_dynamic(
    raw_tok: &str,
    real_cands: &[(String, String)],
    literal_cands: &[&(String, String)],
) -> Option<String> {
    if slot_accepts_arbitrary_user_name(real_cands) {
        return None;
    }
    if !raw_tok
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic())
        || raw_tok.contains('/')
        || raw_tok.contains(':')
        || raw_tok.contains('.')
    {
        return None;
    }
    let mut kw_matches: Vec<String> = literal_cands
        .iter()
        .filter(|(k, d)| is_schema_keyword_candidate(k, d) && matches_prefix(raw_tok, k))
        .map(|(k, _)| k.clone())
        .collect();
    kw_matches.sort();
    kw_matches.dedup();
    if kw_matches.len() == 1 {
        Some(kw_matches.remove(0))
    } else {
        None
    }
}

fn resolve_single_token_at(
    dev: &Device,
    cand: &ConfigNode,
    cur_path: &[String],
    raw_tok: &str,
    mode: ConfigPathMode,
) -> Result<String, String> {
    let in_groups = cur_path
        .first()
        .is_some_and(|s| s.eq_ignore_ascii_case("groups"));

    // Inside `apply-groups <name>` / `apply-groups-except <name>` -> dynamic group name
    if cur_path
        .last()
        .is_some_and(|s| s == "apply-groups" || s == "apply-groups-except")
    {
        return Ok(raw_tok.to_string());
    }

    // Universal container modifiers
    let low = raw_tok.to_ascii_lowercase();
    if matches!(low.as_str(), "apply-groups" | "apply-groups-except" | "omit") {
        return Ok(low);
    }

    let cands = config_hierarchy_candidates(dev, cur_path);
    let real_cands: Vec<(String, String)> = cands
        .into_iter()
        .filter(|(k, _)| k != "[Enter]" && k != "[" && k != "]")
        .collect();
    let literal_cands: Vec<&(String, String)> = real_cands
        .iter()
        .filter(|(k, _)| !k.starts_with('<'))
        .collect();
    let has_dynamic = real_cands.iter().any(|(k, _)| k.starts_with('<'));

    // 1. Exact case-insensitive literal match on device's own schema
    if let Some((canon, _)) = literal_cands
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(raw_tok))
    {
        return Ok(canon.clone());
    }

    // 2. Wildcard token `<...>` inside `groups <name> ...`
    if in_groups && raw_tok.starts_with('<') && raw_tok.ends_with('>') && raw_tok.len() > 2 {
        return Ok(raw_tok.to_string());
    }

    // 3. Valid Junos interface name at any interface-taking position
    //    (allows e.g. `ge-0/0/99`, `ge-0/0/0.0`, `ae0`, `ae0.10`, `lo0.0`, `all` at `set` time, validated at `commit`)
    let at_if_position = cur_path.last().is_some_and(|last| {
        matches!(
            last.as_str(),
            "interface" | "interfaces" | "external-interface" | "bind-interface"
        )
    }) || (cur_path.len() >= 3
        && cur_path[cur_path.len() - 1] == "neighbor"
        && cur_path.iter().any(|s| s == "rip"));
    if at_if_position && is_valid_junos_if_token(raw_tok, in_groups) {
        return Ok(raw_tok.to_string());
    }

    // 4. In Existing mode (delete/activate/deactivate/show/etc.), allow exact existing child keys in candidate
    if mode == ConfigPathMode::Existing {
        if let Some(existing_node) = cand.get_path(cur_path) {
            if let Some(existing_key) = existing_node
                .children
                .keys()
                .find(|k| k.eq_ignore_ascii_case(raw_tok))
            {
                return Ok(existing_key.clone());
            }
        }
    }

    // 5. Dynamic placeholder allowed: still expand unambiguous schema keyword abbreviations
    //    only when the slot does NOT accept arbitrary user-defined names,
    //    otherwise keep user-supplied identifier/value verbatim
    if has_dynamic {
        if let Some(expanded) =
            expand_unambiguous_keyword_with_dynamic(raw_tok, &real_cands, &literal_cands)
        {
            return Ok(expanded);
        }
        return Ok(raw_tok.to_string());
    }

    // 6. Prefix resolution on device's literal keywords (plus universal apply-groups* when container has options)
    let mut prefix_matches: Vec<String> = literal_cands
        .iter()
        .filter(|(k, _)| matches_prefix(raw_tok, k))
        .map(|(k, _)| k.clone())
        .collect();
    if !real_cands.is_empty() {
        for univ in ["apply-groups", "apply-groups-except"] {
            if matches_prefix(raw_tok, univ) && !prefix_matches.iter().any(|m| m == univ) {
                prefix_matches.push(univ.to_string());
            }
        }
    }
    prefix_matches.sort();
    prefix_matches.dedup();
    if prefix_matches.len() == 1 {
        return Ok(prefix_matches.remove(0));
    }
    if prefix_matches.len() > 1 {
        return Err(format_ambiguous_err(raw_tok, &prefix_matches));
    }

    // 7. Cross-mode / cross-platform union schema fallback (preserves commit-time OS-mode/platform validation tests)
    let union_cands: Vec<(String, String)> = union_schema_candidates(cur_path)
        .into_iter()
        .filter(|(k, _)| k != "[Enter]" && k != "[" && k != "]")
        .collect();
    let union_literals: Vec<&(String, String)> = union_cands
        .iter()
        .filter(|(k, _)| !k.starts_with('<'))
        .collect();
    let union_has_dynamic = union_cands.iter().any(|(k, _)| k.starts_with('<'));

    if let Some((canon, _)) = union_literals
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(raw_tok))
    {
        return Ok(canon.clone());
    }
    if union_has_dynamic {
        if let Some(expanded) =
            expand_unambiguous_keyword_with_dynamic(raw_tok, &union_cands, &union_literals)
        {
            return Ok(expanded);
        }
        return Ok(raw_tok.to_string());
    }
    let union_prefix: Vec<String> = union_literals
        .iter()
        .filter(|(k, _)| matches_prefix(raw_tok, k))
        .map(|(k, _)| k.clone())
        .collect();
    if union_prefix.len() == 1 {
        return Ok(union_prefix[0].clone());
    }
    if union_prefix.len() > 1 {
        return Err(format_ambiguous_err(raw_tok, &union_prefix));
    }

    Err(format!("syntax error: unknown statement '{raw_tok}'"))
}

/// Validates and canonicalizes a `wildcard delete <path-with-*>` pattern against the Junos schema.
pub(crate) fn resolve_wildcard_delete_path(
    dev: &Device,
    cand: &ConfigNode,
    base_edit_path: &[String],
    extra: &[String],
) -> Result<Vec<String>, String> {
    let mut cur_path: Vec<String> = base_edit_path.to_vec();
    let mut out: Vec<String> = base_edit_path.to_vec();
    let mut saw_wildcard = false;

    for raw_tok in extra {
        if raw_tok.contains('*') || raw_tok.contains('?') {
            if !saw_wildcard {
                // Verify the container at `cur_path` actually permits child statements
                let has_schema_children = !union_schema_candidates(&cur_path)
                    .iter()
                    .all(|(k, _)| k == "[Enter]");
                let has_cand_children = cand
                    .get_path(&cur_path)
                    .is_some_and(|n| !n.children.is_empty());
                if !has_schema_children && !has_cand_children {
                    return Err(format!(
                        "syntax error: invalid wildcard pattern '{raw_tok}' at this hierarchy"
                    ));
                }
                // Pick a representative child key so subsequent segments can still be schema-validated
                let rep = cand
                    .get_path(&cur_path)
                    .and_then(|n| n.children.keys().next().cloned())
                    .or_else(|| {
                        union_schema_candidates(&cur_path)
                            .into_iter()
                            .find(|(k, _)| k != "[Enter]" && k != "[" && k != "]")
                            .map(|(k, _)| {
                                if k.starts_with('<') {
                                    "placeholder".to_string()
                                } else {
                                    k
                                }
                            })
                    })
                    .unwrap_or_else(|| raw_tok.clone());
                cur_path.push(rep);
            } else {
                cur_path.push(raw_tok.clone());
            }
            saw_wildcard = true;
            out.push(raw_tok.clone());
            continue;
        }
        let resolved =
            resolve_single_token_at(dev, cand, &cur_path, raw_tok, ConfigPathMode::Existing)?;
        cur_path.push(resolved.clone());
        out.push(resolved);
    }

    Ok(out)
}

/// Resolves unambiguous Junos schema keyword abbreviations and rejects misspelled/unknown
/// keywords in `set`/`delete`/`activate`/`deactivate`/`show` and related config commands.
pub(crate) fn resolve_config_path(
    dev: &Device,
    cand: &ConfigNode,
    base_edit_path: &[String],
    extra: &[String],
    mode: ConfigPathMode,
) -> Result<Vec<String>, String> {
    let mut cur_path: Vec<String> = base_edit_path.to_vec();
    let mut out: Vec<String> = base_edit_path.to_vec();
    let mut i = 0usize;

    while i < extra.len() {
        let raw_tok = &extra[i];
        if raw_tok == "[" {
            out.push("[".to_string());
            i += 1;
            let mut first_elem: Option<String> = None;
            while i < extra.len() && extra[i] != "]" {
                let resolved_elem =
                    resolve_single_token_at(dev, cand, &cur_path, &extra[i], mode)?;
                if first_elem.is_none() {
                    first_elem = Some(resolved_elem.clone());
                }
                out.push(resolved_elem);
                i += 1;
            }
            if i < extra.len() && extra[i] == "]" {
                out.push("]".to_string());
                i += 1;
            }
            if i < extra.len() {
                if let Some(rep) = first_elem {
                    cur_path.push(rep);
                }
            }
            continue;
        }

        match resolve_single_token_at(dev, cand, &cur_path, raw_tok, mode) {
            Ok(canon) => {
                cur_path.push(canon.clone());
                out.push(canon);
            }
            Err(primary_err) => {
                // For single-line compound `set` (e.g. `static route ... next-hop X preference Y`
                // or `interfaces lo0 unit 0 family inet address ... family iso address ...`),
                // check if we reached a valid completion point and this token restarts a sibling clause on a compound ancestor.
                let mut recovered = false;
                if mode == ConfigPathMode::Set {
                    let next_union = union_schema_candidates(&cur_path);
                    let can_restart =
                        next_union.is_empty() || next_union.iter().any(|(k, _)| k == "[Enter]");
                    if can_restart {
                        for anc_len in (1..cur_path.len()).rev() {
                            let anc = &cur_path[..anc_len];
                            if !is_compound_restart_ancestor(anc) {
                                continue;
                            }
                            if let Ok(canon) =
                                resolve_single_token_at(dev, cand, anc, raw_tok, mode)
                            {
                                cur_path.truncate(anc_len);
                                cur_path.push(canon.clone());
                                out.push(canon);
                                recovered = true;
                                break;
                            }
                        }
                    }
                }
                if !recovered {
                    return Err(primary_err);
                }
            }
        }
        i += 1;
    }

    Ok(out)
}

/// Scans the live operational, pipe, and configuration CLI help tables for entries
/// whose command path or description matches `keyword` (case-insensitive).
pub(crate) fn apropos_search(dev: &Device, keyword: &str) -> Vec<(String, String)> {
    let needle = keyword.to_ascii_lowercase();
    if needle.is_empty() {
        return Vec::new();
    }
    let mut results: Vec<(String, String)> = Vec::new();
    let mut seen: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();

    let mut maybe_push = |cmd: String, desc: String| {
        if (cmd.to_ascii_lowercase().contains(&needle)
            || desc.to_ascii_lowercase().contains(&needle))
            && seen.insert(cmd.clone())
        {
            results.push((cmd, desc));
        }
    };

    // 1. Operational commands + 1st/2nd level subcommands
    for (op, op_desc) in operational_candidates(dev, &[], 0) {
        if op.starts_with('[') || op.starts_with('<') {
            continue;
        }
        maybe_push(op.clone(), op_desc);
        let t1 = vec![op.clone()];
        for (sub1, d1) in operational_candidates(dev, &t1, 1) {
            if sub1.starts_with('[') || sub1.starts_with('<') {
                continue;
            }
            let p1 = format!("{op} {sub1}");
            maybe_push(p1.clone(), d1);
            // Traverse 2nd-level subcommands for major trees (show, clear, request, monitor, set)
            if matches!(op.as_str(), "show" | "clear" | "request" | "monitor" | "set")
                && sub1 != "configuration"
            {
                let t2 = vec![op.clone(), sub1.clone()];
                for (sub2, d2) in operational_candidates(dev, &t2, 2) {
                    if sub2.starts_with('[') || sub2.starts_with('<') {
                        continue;
                    }
                    let p2 = format!("{p1} {sub2}");
                    maybe_push(p2.clone(), d2);
                    // 3rd-level for `show security <sub2> <sub3>` (e.g. nat proxy-arp, alg status, flow status)
                    if op == "show" && sub1 == "security" {
                        let t3 = vec![op.clone(), sub1.clone(), sub2.clone()];
                        for (sub3, d3) in operational_candidates(dev, &t3, 3) {
                            if sub3.starts_with('[') || sub3.starts_with('<') {
                                continue;
                            }
                            maybe_push(format!("{p2} {sub3}"), d3);
                        }
                    }
                }
            }
        }
    }

    // 2. Output pipe stages
    for (p, p_desc) in pipe_candidates_for_mode(&[], true, true) {
        if p.starts_with('[') || p.starts_with('<') {
            continue;
        }
        let pname = format!("| {p}");
        maybe_push(pname.clone(), p_desc);
        if p == "display" {
            let t1 = vec![p.clone()];
            for (dsub, ddesc) in pipe_candidates_for_mode(&t1, true, true) {
                if !dsub.starts_with('[') && !dsub.starts_with('<') {
                    maybe_push(format!("{pname} {dsub}"), ddesc);
                }
            }
        }
    }

    // 3. Configuration hierarchy statements (top 2 levels)
    for (c0, d0) in config_hierarchy_candidates(dev, &[]) {
        if c0.starts_with('[') || c0.starts_with('<') {
            continue;
        }
        maybe_push(format!("set {c0}"), d0);
        let p0 = vec![c0.clone()];
        for (c1, d1) in config_hierarchy_candidates(dev, &p0) {
            if c1.starts_with('[')
                || c1.starts_with('<')
                || !is_schema_keyword_candidate(&c1, &d1)
            {
                continue;
            }
            maybe_push(format!("set {c0} {c1}"), d1);
            if matches!(c0.as_str(), "security" | "protocols" | "routing-options" | "poe" | "system") {
                let p1 = vec![c0.clone(), c1.clone()];
                for (c2, d2) in config_hierarchy_candidates(dev, &p1) {
                    if c2.starts_with('[')
                        || c2.starts_with('<')
                        || !is_schema_keyword_candidate(&c2, &d2)
                    {
                        continue;
                    }
                    maybe_push(format!("set {c0} {c1} {c2}"), d2);
                }
            }
        }
    }

    // 4. Configuration mode commands
    for (cfg_cmd, desc) in [
        ("activate", "Remove the inactive tag from a statement"),
        ("annotate", "Annotate a statement with a comment"),
        ("commit", "Commit current set of changes"),
        ("copy", "Copy a statement"),
        ("deactivate", "Add the inactive tag to a statement"),
        ("delete", "Delete a data element"),
        ("edit", "Edit a sub-element"),
        ("insert", "Insert a new ordered data element"),
        ("load", "Load configuration from ASCII file or terminal"),
        ("protect", "Protect a statement from modification"),
        ("rename", "Rename a statement"),
        ("replace", "Replace a pattern in the configuration"),
        ("rollback", "Roll back database to last committed version"),
        ("run", "Run an operational-mode command"),
        ("save", "Save configuration to ASCII file"),
        ("set", "Set a parameter"),
        ("show", "Show a parameter"),
        ("top", "Exit to top level of configuration"),
        ("unprotect", "Remove protection from a statement"),
        ("up", "Exit one level of configuration"),
        ("wildcard", "Perform wildcard operations (range set / delete)"),
    ] {
        maybe_push(cfg_cmd.to_string(), desc.to_string());
    }

    results
}
