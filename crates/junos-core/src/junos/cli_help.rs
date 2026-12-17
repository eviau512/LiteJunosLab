use crate::model::{Device, DeviceKind, SwitchOsMode};

pub fn matches_prefix(input: &str, full: &str) -> bool {
    !input.is_empty() && full.starts_with(input)
}

fn opt(name: &str, desc: &str) -> (String, String) {
    (name.to_string(), desc.to_string())
}

pub fn pipe_candidates(tokens: &[String], ends_with_space: bool) -> Vec<(String, String)> {
    let depth = if ends_with_space {
        tokens.len()
    } else {
        tokens.len().saturating_sub(1)
    };
    if depth == 0 {
        return vec![
            opt("compare", "Compare configuration changes with prior version"),
            opt("count", "Count occurrences"),
            opt("display", "Show additional kinds of information"),
            opt("except", "Show only text that does not match a pattern"),
            opt("find", "Search for first occurrence of pattern"),
            opt("last", "Display end of output only"),
            opt("match", "Show only text that matches a pattern"),
            opt("no-more", "Don't paginate output"),
            opt("trim", "Trim specified number of columns from start of line"),
        ];
    }
    let first = tokens[0].to_ascii_lowercase();
    if depth == 1 && matches_prefix(&first, "display") {
        return vec![
            opt("inheritance", "Show inherited configuration values"),
            opt("set", "Show configuration as set commands"),
        ];
    }
    if depth == 1 && matches_prefix(&first, "compare") {
        return vec![opt("rollback", "Compare against a specific rollback")];
    }
    if depth == 2
        && matches_prefix(&first, "compare")
        && tokens.get(1).is_some_and(|s| matches_prefix(s, "rollback"))
    {
        return vec![opt("<0..49>", "Rollback version to compare against")];
    }
    if depth == 1
        && (matches_prefix(&first, "match")
            || matches_prefix(&first, "except")
            || matches_prefix(&first, "find"))
    {
        return vec![opt("<pattern>", "String or pattern to match")];
    }
    if depth == 1 && matches_prefix(&first, "last") {
        return vec![
            opt("<lines>", "Number of trailing lines to display (default 10)"),
            opt("[Enter]", "Display last 10 lines"),
        ];
    }
    if depth == 1 && matches_prefix(&first, "trim") {
        return vec![opt("<columns>", "Number of leading columns to trim")];
    }
    Vec::new()
}

pub fn operational_candidates(
    dev: &Device,
    tokens: &[String],
    depth: usize,
) -> Vec<(String, String)> {
    let is_switch = dev.kind.is_switch();
    let is_legacy = is_switch && dev.os_mode == SwitchOsMode::Legacy;

    let top_cmds = || {
        let mut cmds = vec![
            opt("clear", "Clear information in the system"),
            opt("configure", "Manipulate software configuration information"),
            opt("edit", "Manipulate software configuration information"),
            opt("exit", "Exit this session"),
            opt("help", "Provide help information"),
            opt("ping", "Ping remote target"),
            opt("quit", "Exit the management session"),
            opt("request", "Make system-level requests"),
            opt("set", "Set CLI properties, date/time, craft interface message"),
            opt("show", "Show system information"),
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
        // Ambiguous first command (e.g., `c ?`): only return matching command names at depth 1
        return if depth == 1 { matched } else { Vec::new() };
    }

    let resolved = matched[0].0.as_str();
    match resolved {
        "show" => show_candidates(dev, tokens, depth, is_switch, is_legacy),
        "clear" => {
            if depth == 1 {
                let mut v = vec![
                    opt("arp", "Clear address resolution information"),
                    opt("interfaces", "Clear interface information"),
                ];
                if is_switch {
                    v.push(opt("ethernet-switching", "Clear ethernet switching information"));
                }
                v.push(opt("lldp", "Clear Link Layer Discovery Protocol information"));
                v.sort_by(|a, b| a.0.cmp(&b.0));
                return v;
            }
            let sub = tokens.get(1).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
            if depth == 2 && matches_prefix(&sub, "ethernet-switching") && is_switch {
                let mut v = vec![opt("table", "Clear all learned MAC addresses")];
                if is_legacy {
                    v.push(opt("mac-learning-log", "Clear all MAC address learning log"));
                    v.push(opt("statistics", "Clear media access control statistics"));
                }
                return v;
            }
            if depth == 3
                && matches_prefix(&sub, "ethernet-switching")
                && is_switch
                && tokens.get(2).is_some_and(|s| matches_prefix(s, "table"))
            {
                return vec![
                    opt("interface", "Clear MAC entries for specified interface"),
                    opt("vlan", "Clear MAC entries for specified VLAN"),
                    opt("[Enter]", "Clear entire MAC table"),
                ];
            }
            if depth == 4
                && matches_prefix(&sub, "ethernet-switching")
                && is_switch
                && tokens.get(2).is_some_and(|s| matches_prefix(s, "table"))
            {
                let sub3 = tokens.get(3).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
                if matches_prefix(&sub3, "vlan") {
                    return dev
                        .vlans
                        .values()
                        .map(|vl| opt(&vl.name, &format!("VLAN {}", vl.vlan_id)))
                        .collect();
                }
                if matches_prefix(&sub3, "interface") {
                    return dev
                        .interfaces
                        .values()
                        .filter(|i| !i.is_logical)
                        .map(|i| opt(&format!("{}.0", i.name), "Logical interface"))
                        .collect();
                }
            }
            if depth == 2 && matches_prefix(&sub, "interfaces") {
                return vec![opt("statistics", "Clear interface statistics")];
            }
            if depth == 3
                && matches_prefix(&sub, "interfaces")
                && tokens.get(2).is_some_and(|s| matches_prefix(s, "statistics"))
            {
                let mut v = vec![opt("all", "Clear statistics for all interfaces")];
                for ifn in dev.interfaces.keys() {
                    v.push(opt(ifn, "Interface name"));
                }
                return v;
            }
            if depth == 2 && matches_prefix(&sub, "lldp") {
                return vec![
                    opt("neighbors", "Clear LLDP neighbor information"),
                    opt("statistics", "Clear LLDP statistics"),
                ];
            }
            Vec::new()
        }
        "request" => {
            if depth == 1 {
                return vec![opt("system", "Perform system-level operations")];
            }
            if depth == 2 && tokens.get(1).is_some_and(|s| matches_prefix(s, "system")) {
                return vec![opt("configuration", "Request operation on system configuration")];
            }
            if depth == 3
                && tokens
                    .get(2)
                    .is_some_and(|s| matches_prefix(s, "configuration"))
            {
                return vec![opt("rescue", "Request operation on system rescue configuration")];
            }
            if depth == 4 && tokens.get(3).is_some_and(|s| matches_prefix(s, "rescue")) {
                return vec![
                    opt("delete", "Delete rescue configuration"),
                    opt("save", "Save active configuration as rescue"),
                ];
            }
            Vec::new()
        }
        "set" => {
            if depth == 1 {
                return vec![opt("cli", "Set CLI properties")];
            }
            if depth == 2 && tokens.get(1).is_some_and(|s| matches_prefix(s, "cli")) {
                return vec![
                    opt("complete-on-space", "Set whether typing space completes current word"),
                    opt("idle-timeout", "Set maximum idle time before login session ends"),
                    opt("prompt", "Set CLI command prompt string"),
                    opt("screen-length", "Set number of lines on screen"),
                    opt("screen-width", "Set number of characters on a line"),
                    opt("timestamp", "Timestamp CLI output"),
                ];
            }
            if depth == 3 && tokens.get(1).is_some_and(|s| matches_prefix(s, "cli")) {
                let prop = tokens.get(2).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
                if matches_prefix(&prop, "complete-on-space") || matches_prefix(&prop, "timestamp") {
                    return vec![opt("on", "Enable"), opt("off", "Disable")];
                }
                if matches_prefix(&prop, "screen-length")
                    || matches_prefix(&prop, "screen-width")
                    || matches_prefix(&prop, "idle-timeout")
                {
                    return vec![opt("<number>", "Numeric value")];
                }
                if matches_prefix(&prop, "prompt") {
                    return vec![opt("<string>", "Custom CLI prompt")];
                }
            }
            Vec::new()
        }
        "ping" => {
            if depth == 1 {
                return vec![opt("<host>", "Hostname or IP address of remote host")];
            }
            let prev = tokens.get(depth.saturating_sub(1)).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
            if matches_prefix(&prev, "count") {
                return vec![opt("<1..20>", "Number of ping requests to send")];
            }
            if matches_prefix(&prev, "size") {
                return vec![opt("<0..65468>", "Size of request packet data bytes")];
            }
            if matches_prefix(&prev, "ttl") {
                return vec![opt("<1..255>", "IP time-to-live value (hops)")];
            }
            if matches_prefix(&prev, "source") {
                return vec![opt("<ip-address>", "Local source IPv4/IPv6 address")];
            }
            if matches_prefix(&prev, "routing-instance") {
                let mut v: Vec<_> = dev
                    .routing_instances
                    .keys()
                    .map(|n| opt(n, "Routing instance name"))
                    .collect();
                if v.is_empty() {
                    v.push(opt("<instance-name>", "Routing instance name"));
                }
                return v;
            }
            let mut opts = vec![
                opt("[Enter]", "Execute ping"),
                opt("count", "Number of ping requests to send (1..20 packets)"),
                opt("rapid", "Send requests rapidly (default count of 5)"),
                opt("size", "Size of request packets (0..65468 bytes)"),
                opt("source", "Source address of echo request"),
                opt("ttl", "IP time-to-live value (hops)"),
            ];
            if dev.kind.is_l3_capable() {
                opts.push(opt("routing-instance", "Routing instance for ping"));
            }
            opts
        }
        "traceroute" => {
            if depth == 1 {
                return vec![opt("<host>", "Hostname or address of remote host")];
            }
            let prev = tokens.get(depth.saturating_sub(1)).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
            if matches_prefix(&prev, "ttl") {
                return vec![opt("<1..30>", "Maximum hop count")];
            }
            if matches_prefix(&prev, "source") {
                return vec![opt("<ip-address>", "Source IP address")];
            }
            vec![
                opt("[Enter]", "Execute traceroute"),
                opt("no-resolve", "Don't attempt to print addresses symbolically"),
                opt("source", "Source address to use in outgoing traceroute packets"),
                opt("ttl", "IP maximum time-to-live value"),
            ]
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
                opt("bgp", "Show Border Gateway Protocol information"),
                opt("dhcp", "Show DHCP server bindings"),
                opt("firewall", "Show firewall filter counters"),
                opt("isis", "Show IS-IS protocol information"),
                opt("ldp", "Show Label Distribution Protocol information"),
                opt("mpls", "Show MPLS label switched path information"),
                opt("ospf", "Show Open Shortest Path First information"),
                opt("rip", "Show Routing Information Protocol information"),
                opt("security", "Show NAT/security translations"),
                opt("vrrp", "Show Virtual Router Redundancy Protocol information"),
            ]);
        }
        if is_switch {
            v.push(opt("ethernet-switching", "Show Ethernet-switching information"));
            v.push(opt("spanning-tree", "Show Spanning Tree Protocol information"));
            v.push(opt("vlans", "Show VLAN information"));
            if is_legacy {
                v.push(opt("poe", "Show power-over-ethernet information"));
            }
        }
        v.sort_by(|a, b| a.0.cmp(&b.0));
        v
    };

    if depth == 1 {
        return show_top();
    }

    let sub = tokens.get(1).map(|s| s.to_ascii_lowercase()).unwrap_or_default();

    if matches_prefix(&sub, "interfaces") {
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
            if is_legacy {
                for iface in dev.interfaces.values().filter(|i| !i.is_logical) {
                    v.push(opt(&format!("{}.0", iface.name), "Logical interface unit 0"));
                }
            }
            return v;
        }
        if depth == 3 {
            let sub2 = tokens.get(2).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
            if matches!(
                sub2.as_str(),
                "brief" | "descriptions" | "detail" | "extensive" | "media" | "statistics" | "terse"
            ) {
                let mut v: Vec<_> = dev
                    .interfaces
                    .keys()
                    .map(|ifn| opt(ifn, "Filter by interface name"))
                    .collect();
                v.push(opt("[Enter]", "Show all interfaces"));
                return v;
            }
            if dev.interfaces.contains_key(&sub2) || sub2.ends_with(".0") {
                return vec![
                    opt("[Enter]", "Show standard interface output"),
                    opt("brief", "Display brief output"),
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

    if matches_prefix(&sub, "route") {
        if depth == 2 {
            return vec![
                opt("[Enter]", "Show all routing tables"),
                opt("<prefix/len>", "Destination network prefix or IP address"),
                opt("forwarding-table", "Show kernel forwarding table"),
                opt("instance", "Show routing table for specific routing-instance"),
                opt("table", "Show specified routing table"),
            ];
        }
        if depth == 3 {
            let sub2 = tokens.get(2).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
            if matches_prefix(&sub2, "table") {
                let mut v = vec![
                    opt("inet.0", "IPv4 unicast routing table"),
                    opt("inet6.0", "IPv6 unicast routing table"),
                    opt("inet.3", "MPLS ingress table"),
                    opt("mpls.0", "MPLS switching table"),
                ];
                for ri in dev.routing_instances.keys() {
                    v.push(opt(&format!("{ri}.inet.0"), "Instance routing table"));
                }
                return v;
            }
            if matches_prefix(&sub2, "instance") {
                return dev
                    .routing_instances
                    .keys()
                    .map(|ri| opt(ri, "Routing instance name"))
                    .collect();
            }
        }
        return Vec::new();
    }
    if matches_prefix(&sub, "ospf") && is_l3 && depth == 2 {
        return vec![
            opt("database", "Show OSPF link-state database"),
            opt("interface", "Show OSPF interface information"),
            opt("neighbor", "Show OSPF neighbor information"),
            opt("route", "Show OSPF routing table entries"),
        ];
    }
    if matches_prefix(&sub, "bgp") && is_l3 {
        if depth == 2 {
            return vec![
                opt("neighbor", "Show BGP neighbor details"),
                opt("summary", "Show BGP summary"),
            ];
        }
        if depth == 3 && tokens.get(2).is_some_and(|s| matches_prefix(s, "neighbor")) {
            let mut v: Vec<_> = dev
                .bgp_peers
                .iter()
                .map(|p| opt(&p.peer_ip.to_string(), "Filter by neighbor IP"))
                .collect();
            v.push(opt("[Enter]", "Show all BGP neighbors"));
            return v;
        }
    }
    if matches_prefix(&sub, "isis") && is_l3 && depth == 2 {
        return vec![
            opt("adjacency", "Show IS-IS adjacencies"),
            opt("database", "Show IS-IS link-state database"),
        ];
    }
    if matches_prefix(&sub, "ldp") && is_l3 && depth == 2 {
        return vec![
            opt("database", "Show LDP label bindings"),
            opt("neighbor", "Show LDP neighbors"),
        ];
    }
    if matches_prefix(&sub, "mpls") && is_l3 && depth == 2 {
        return vec![
            opt("database", "Show MPLS label forwarding database"),
            opt("interface", "Show MPLS interfaces"),
            opt("lsp", "Show MPLS label switched paths"),
        ];
    }
    if matches_prefix(&sub, "lacp") && depth == 2 {
        return vec![opt("interfaces", "Show LACP member interfaces")];
    }

    if matches_prefix(&sub, "ethernet-switching") && is_switch {
        if depth == 2 {
            let mut v = vec![
                opt("interfaces", "Display Ethernet-switching interface information"),
                opt("table", "Show media access control table"),
            ];
            if is_legacy {
                v.push(opt("mac-learning-log", "Show MAC address learning log"));
                v.push(opt("statistics", "Show media access control statistics"));
            }
            v.sort_by(|a, b| a.0.cmp(&b.0));
            return v;
        }
        let sub2 = tokens.get(2).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
        if matches_prefix(&sub2, "interfaces") && depth == 3 {
            let mut v = vec![
                opt("brief", "Display brief output (default)"),
                opt("detail", "Display detailed output"),
                opt("summary", "Display summary output"),
            ];
            for iface in dev.interfaces.values().filter(|i| !i.is_logical) {
                v.push(opt(&format!("{}.0", iface.name), "Logical interface"));
            }
            return v;
        }
        if matches_prefix(&sub2, "table") {
            if depth == 3 {
                return vec![
                    opt("brief", "Display brief output (default)"),
                    opt("detail", "Display detailed output"),
                    opt("extensive", "Display extensive output"),
                    opt("interface", "Display MAC table for a specified interface"),
                    opt("summary", "Display summary output"),
                    opt("vlan", "Display MAC table for a specified VLAN"),
                ];
            }
            if depth == 4 {
                let sub3 = tokens.get(3).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
                if matches_prefix(&sub3, "vlan") {
                    return dev
                        .vlans
                        .values()
                        .map(|vl| opt(&vl.name, &format!("VLAN {}", vl.vlan_id)))
                        .collect();
                }
                if matches_prefix(&sub3, "interface") {
                    return dev
                        .interfaces
                        .values()
                        .filter(|i| !i.is_logical)
                        .map(|i| opt(&format!("{}.0", i.name), "Logical interface"))
                        .collect();
                }
            }
        }
        return Vec::new();
    }

    if matches_prefix(&sub, "vlans") && is_switch && depth == 2 {
        let mut v = vec![
            opt("brief", "Display brief output"),
            opt("detail", "Display detailed output"),
            opt("summary", "Display summary output"),
        ];
        for vl in dev.vlans.values() {
            v.push(opt(&vl.name, &format!("VLAN {}", vl.vlan_id)));
        }
        return v;
    }

    if matches_prefix(&sub, "spanning-tree") && is_switch && depth == 2 {
        return vec![
            opt("bridge", "Show STP bridge parameters"),
            opt("interface", "Show STP interface parameters"),
            opt("mstp", "Show Multiple Spanning Tree Protocol information"),
            opt("statistics", "Show STP statistics"),
        ];
    }

    if matches_prefix(&sub, "lldp") && depth == 2 {
        return vec![
            opt("detail", "Show detailed LLDP information"),
            opt("local-information", "Show LLDP information of local device"),
            opt("neighbors", "Show LLDP neighbor information"),
            opt("statistics", "Show LLDP statistics"),
        ];
    }

    if matches_prefix(&sub, "chassis") && depth == 2 {
        return vec![
            opt("alarms", "Show alarm status"),
            opt("environment", "Show component status and temperature, cooling system speeds"),
            opt("fpc", "Show Flexible PIC Concentrator status"),
            opt("hardware", "Show installed hardware components"),
            opt("mac-addresses", "Show media access control addresses"),
        ];
    }

    if matches_prefix(&sub, "poe") && is_legacy && depth == 2 {
        return vec![
            opt("controller", "Show PoE system information"),
            opt("interface", "Show PoE interfaces"),
        ];
    }

    if matches_prefix(&sub, "system") {
        if depth == 2 {
            return vec![
                opt("alarms", "Show system alarm status"),
                opt("commit", "Show pending commit requests (if any) and commit history"),
                opt("configuration", "Show configuration information"),
                opt("rollback", "Show rolled back configuration"),
                opt("storage", "Show local storage data"),
                opt("uptime", "Show time since system and processes started"),
                opt("users", "Show users who are currently logged in"),
            ];
        }
        if depth == 3 && tokens.get(2).is_some_and(|s| matches_prefix(s, "rollback")) {
            let mut v = vec![opt("0", "Active configuration")];
            if let Some(j) = &dev.junos {
                for (i, r) in j.rollbacks.iter().enumerate() {
                    let desc = r.comment.as_deref().unwrap_or("Previous committed configuration");
                    v.push(opt(&(i + 1).to_string(), desc));
                }
            }
            v.push(opt("compare", "Compare two rollback configurations"));
            return v;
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
            opt("load", "Load configuration from ASCII input"),
            opt("quit", "Quit from this level"),
            opt("rename", "Rename a statement"),
            opt("rollback", "Roll back database to last committed version"),
            opt("run", "Run an operational-mode command"),
            opt("save", "Save configuration to terminal"),
            opt("set", "Set a parameter"),
            opt("show", "Show a parameter"),
            opt("status", "Show users currently editing configuration"),
            opt("top", "Exit to top level of configuration"),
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
            if depth == 1 {
                return vec![
                    opt("factory-default", "Override existing configuration with factory default"),
                    opt("merge", "Merge set commands from terminal"),
                    opt("override", "Override candidate configuration from terminal"),
                    opt("set", "Execute set of commands on existing configuration"),
                ];
            }
            if depth == 2 {
                let sub = tokens.get(1).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
                if matches_prefix(&sub, "set") {
                    return vec![
                        opt("relative", "Execute set of commands relative to current edit point"),
                        opt("terminal", "Use login terminal"),
                    ];
                }
                if matches_prefix(&sub, "merge") || matches_prefix(&sub, "override") {
                    return vec![opt("terminal", "Use login terminal")];
                }
            }
            Vec::new()
        }
        "save" if depth == 1 => vec![opt("terminal", "Write configuration to terminal")],
        "wildcard" => {
            if depth == 1 {
                return vec![opt("delete", "Delete matching configuration elements")];
            }
            if tokens.get(1).is_some_and(|s| matches_prefix(s, "delete")) {
                let arg_slice = if ends_with_space {
                    &tokens[2..]
                } else {
                    &tokens[2..tokens.len().saturating_sub(1)]
                };
                let mut rel = edit_path.to_vec();
                rel.extend(arg_slice.iter().cloned());
                return config_hierarchy_candidates(dev, &rel);
            }
            Vec::new()
        }
        "up" if depth == 1 => vec![
            opt("[Enter]", "Move up one level"),
            opt("<levels>", "Number of hierarchy levels to move up"),
        ],
        "set" | "edit" | "delete" | "show" | "activate" | "deactivate" | "copy" | "rename"
        | "annotate" => {
            let arg_slice = if ends_with_space {
                &tokens[1..]
            } else {
                &tokens[1..tokens.len().saturating_sub(1)]
            };

            let effective_slice: &[String] =
                if (resolved == "copy" || resolved == "rename")
                    && arg_slice.iter().any(|t| t == "to")
                {
                    if let Some(to_pos) = arg_slice.iter().position(|t| t == "to") {
                        let src = &arg_slice[..to_pos];
                        let dst = &arg_slice[to_pos + 1..];
                        let mut rel = edit_path.to_vec();
                        if !src.is_empty() {
                            rel.extend(src[..src.len().saturating_sub(1)].iter().cloned());
                        }
                        if dst.is_empty() {
                            return config_hierarchy_candidates(dev, &rel);
                        }
                        arg_slice
                    } else {
                        arg_slice
                    }
                } else {
                    arg_slice
                };

            let mut rel = edit_path.to_vec();
            rel.extend(effective_slice.iter().cloned());

            let mut cands = config_hierarchy_candidates(dev, &rel);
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

    if args.is_empty() {
        return vec![
            opt("[Enter]", "Commit current configuration"),
            opt("and-quit", "Quit configuration mode if commit succeeds"),
            opt("check", "Check correctness of syntax; do not apply"),
            opt("comment", "Message describing commit"),
            opt("confirmed", "Automatically rollback if not confirmed"),
        ];
    }

    let mut has_check = false;
    let mut has_confirmed = false;
    let mut has_and_quit = false;
    let mut has_comment = false;

    let mut i = 0usize;
    while i < args.len() {
        let low = args[i].to_ascii_lowercase();
        if matches_prefix(&low, "check") {
            has_check = true;
            i += 1;
        } else if matches_prefix(&low, "and-quit") {
            has_and_quit = true;
            i += 1;
        } else if matches_prefix(&low, "comment") {
            if i + 1 == args.len() {
                return vec![opt("<comment>", "Quoted commit description string")];
            }
            has_comment = true;
            i += 2;
        } else if matches_prefix(&low, "confirmed") {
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
                return opts;
            }
            if args[i + 1].parse::<u32>().is_ok() {
                i += 2;
            } else {
                i += 1;
            }
        } else {
            i += 1;
        }
    }

    if has_check {
        return vec![opt("[Enter]", "Execute configuration check")];
    }

    let mut opts = vec![opt("[Enter]", "Commit current configuration")];
    if !has_and_quit {
        opts.push(opt("and-quit", "Quit configuration mode if commit succeeds"));
    }
    if !has_comment {
        opts.push(opt("comment", "Message describing commit"));
    }
    if !has_confirmed {
        opts.push(opt("confirmed", "Automatically rollback if not confirmed"));
    }
    opts
}

fn config_hierarchy_candidates(dev: &Device, rel: &[String]) -> Vec<(String, String)> {
    let is_switch = dev.kind.is_switch();
    let is_l3 = dev.kind.is_l3_capable();
    let is_legacy = is_switch && dev.os_mode == SwitchOsMode::Legacy;
    let is_els = is_switch && dev.os_mode == SwitchOsMode::Els;

    // 1. Top level [edit]
    if rel.is_empty() {
        let mut opts = vec![
            opt("chassis", "Chassis configuration"),
            opt("interfaces", "Interface configuration"),
            opt("protocols", "Routing and L2 protocol configuration"),
            opt("routing-options", "Protocol-independent routing option configuration"),
            opt("system", "System parameters"),
        ];
        if is_l3 {
            opts.extend([
                opt("access", "Access profile / DHCP address-assignment configuration"),
                opt("firewall", "Stateless firewall filter configuration"),
                opt("forwarding-options", "Forwarding and DHCP relay options"),
                opt("policy-options", "Routing policy configuration"),
                opt("routing-instances", "Virtual router and VRF instances"),
                opt("security", "NAT and security options"),
            ]);
        }
        if is_switch {
            opts.push(opt("vlans", "VLAN configuration"));
            if is_legacy {
                opts.push(opt(
                    "ethernet-switching-options",
                    "Ethernet-switching configuration options",
                ));
                opts.push(opt("poe", "Power-over-Ethernet options"));
            } else if is_els {
                opts.push(opt("switch-options", "Switch options (ELS)"));
            }
        }
        opts.sort_by(|a, b| a.0.cmp(&b.0));
        return opts;
    }

    match rel[0].as_str() {
        "system" => system_candidates(rel),
        "vlans" if is_switch => vlans_candidates(dev, rel, is_legacy),
        "interfaces" => interfaces_candidates(dev, rel, is_switch, is_l3, is_legacy, is_els),
        "ethernet-switching-options" if is_legacy => eth_sw_opts_candidates(dev, rel),
        "switch-options" if is_els => switch_options_candidates(dev, rel),
        "protocols" => protocols_candidates(dev, rel, is_switch, is_l3),
        "chassis" => chassis_candidates(rel),
        "poe" if is_legacy => poe_candidates(dev, rel),
        "routing-options" => routing_options_candidates(rel),
        "firewall" if is_l3 => firewall_candidates(rel),
        "policy-options" if is_l3 => policy_options_candidates(rel),
        "routing-instances" if is_l3 => routing_instances_candidates(dev, rel),
        "security" if is_l3 => security_candidates(rel),
        "access" if is_l3 => access_candidates(rel),
        "forwarding-options" if is_l3 => forwarding_options_candidates(dev, rel),
        _ => Vec::new(),
    }
}

fn switch_options_candidates(dev: &Device, rel: &[String]) -> Vec<(String, String)> {
    if rel.len() == 1 {
        return vec![opt("interface", "Configure switch options on an interface")];
    }
    if rel.len() == 2 && rel[1] == "interface" {
        return all_and_phys_ifs(dev);
    }
    if rel.len() == 3 && rel[1] == "interface" {
        return vec![opt("interface-mac-limit", "Maximum MAC addresses allowed (1..131071)")];
    }
    if rel.len() == 4 && rel[1] == "interface" && rel[3] == "interface-mac-limit" {
        return vec![opt("<1..131071>", "MAC limit on this interface")];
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
        "login" => {
            if rel.len() == 2 {
                vec![
                    opt("announcement", "System announcement message"),
                    opt("class", "Login class"),
                    opt("message", "System login message"),
                    opt("retry-options", "Configure password retry options"),
                    opt("user", "Username"),
                ]
            } else if rel.len() == 3 && rel[2] == "user" {
                vec![opt("<username>", "User account name")]
            } else if rel.len() == 4 && rel[2] == "user" {
                vec![
                    opt("authentication", "Authentication method"),
                    opt("class", "Login class (super-user | operator | read-only)"),
                    opt("full-name", "Full name"),
                    opt("uid", "User identifier (100..64000)"),
                ]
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
                    opt("dhcp", "Configure DHCP server"),
                    opt("ftp", "Allow FTP file transfers"),
                    opt("netconf", "Allow NETCONF connections"),
                    opt("ssh", "Allow ssh access"),
                    opt("telnet", "Allow telnet login"),
                    opt("tftp-server", "Allow TFTP file transfers"),
                    opt("web-management", "Web management configuration"),
                ]
            } else if rel.len() == 3 && rel[2] == "ssh" {
                vec![
                    opt("protocol-version", "Allowed SSH protocol version (v2)"),
                    opt("root-login", "Configure root login via SSH"),
                ]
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
        "ntp" if rel.len() == 3 && (rel[2] == "server" || rel[2] == "peer") => {
            vec![opt("<address>", "NTP server IP address or hostname")]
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
            } else if rel.len() == 3 && rel[2] == "host" {
                vec![opt("<ip-address>", "Remote syslog server IP")]
            } else {
                Vec::new()
            }
        }
        _ => Vec::new(),
    }
}

fn vlans_candidates(dev: &Device, rel: &[String], is_legacy: bool) -> Vec<(String, String)> {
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
            opt("vlan-id-list", "VLAN range '<low>-<high>'"),
        ];
        if dev.kind == DeviceKind::L3Switch || is_legacy {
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
            "l3-interface" => {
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
        if is_switch {
            if is_els {
                ifs.push(opt("irb", "Integrated Routing and Bridging (ELS)"));
            } else {
                ifs.push(opt("vlan", "Routed VLAN Interface (Legacy Non-ELS)"));
            }
        }
        ifs.sort_by(|a, b| a.0.cmp(&b.0));
        return ifs;
    }

    let if_name = rel[1].as_str();
    let is_svi = if_name == "irb" || if_name == "vlan";

    if rel.len() == 2 {
        let mut opts = vec![
            opt("description", "Text description of interface"),
            opt("disable", "Disable this interface"),
            opt("mtu", "Maximum transmit packet size (256..9216)"),
            opt("unit", "Logical interface"),
        ];
        if !is_svi && if_name != "lo0" {
            opts.push(opt("ether-options", "Ethernet interface-specific options"));
            if is_els {
                opts.push(opt("native-vlan-id", "Native VLAN ID (ELS physical level)"));
            } else if dev.kind == DeviceKind::Router || is_legacy {
                opts.push(opt("vlan-tagging", "802.1q VLAN tagging support"));
            }
        }
        opts.sort_by(|a, b| a.0.cmp(&b.0));
        return opts;
    }

    if rel.len() == 3 && rel[2] == "ether-options" && !is_svi {
        return vec![
            opt("802.3ad", "IEEE 802.3ad link aggregation"),
            opt("link-mode", "Link duplex"),
            opt("speed", "Specify speed"),
        ];
    }
    if rel.len() == 4 && rel[2] == "ether-options" {
        match rel[3].as_str() {
            "speed" => {
                return vec![
                    opt("100m", "100 Mbps"),
                    opt("10m", "10 Mbps"),
                    opt("1g", "1 Gbps"),
                ]
            }
            "link-mode" => {
                return vec![
                    opt("automatic", "Auto-negotiate duplex"),
                    opt("full-duplex", "Full-duplex"),
                    opt("half-duplex", "Half-duplex"),
                ]
            }
            "802.3ad" => return vec![opt("<aeX>", "Aggregated ethernet interface, e.g. ae0")],
            _ => {}
        }
    }

    if rel.len() == 3 && rel[2] == "unit" {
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

    if rel.len() == 4 && rel[2] == "unit" {
        let mut opts = vec![
            opt("description", "Text description of logical unit"),
            opt("disable", "Disable this logical unit"),
            opt("family", "Protocol family"),
        ];
        if !is_svi {
            opts.push(opt("vlan-id", "Virtual LAN identifier"));
        }
        return opts;
    }

    if rel.last().is_some_and(|s| s == "family") {
        let mut fams = Vec::new();
        if is_l3 || is_svi {
            fams.push(opt("inet", "IPv4 protocol parameters"));
            fams.push(opt("inet6", "IPv6 protocol parameters"));
            if is_l3 && !is_svi {
                fams.push(opt("iso", "OSI / IS-IS protocol parameters"));
                fams.push(opt("mpls", "MPLS protocol parameters"));
            }
        }
        if is_switch && !is_svi && if_name != "lo0" {
            fams.push(opt("ethernet-switching", "Ethernet switching parameters"));
        }
        return fams;
    }

    if rel.last().is_some_and(|s| s == "inet") && (is_l3 || is_svi || if_name == "me0") {
        let mut v = vec![opt("address", "Interface IPv4 address/prefix")];
        if is_l3 {
            v.push(opt("filter", "Stateless IPv4 firewall filters"));
        }
        return v;
    }
    if rel.last().is_some_and(|s| s == "inet6") && (is_l3 || is_svi || if_name == "me0") {
        let mut v = vec![opt("address", "Interface IPv6 address/prefix")];
        if is_l3 {
            v.push(opt("filter", "Stateless IPv6 firewall filters"));
        }
        return v;
    }
    if rel.last().is_some_and(|s| s == "iso") && is_l3 {
        return vec![opt("address", "ISO NET address (e.g. 49.0001.0001.0001.0001.00)")];
    }
    if rel.last().is_some_and(|s| s == "filter") && rel.iter().any(|s| s == "inet" || s == "inet6") {
        return vec![
            opt("input", "Firewall filter applied to incoming packets"),
            opt("output", "Firewall filter applied to outgoing packets"),
        ];
    }
    if (rel.last().is_some_and(|s| s == "input" || s == "output"))
        && rel.iter().any(|s| s == "filter")
        && rel.iter().any(|s| s == "inet" || s == "inet6")
    {
        let is_v6 = rel.iter().any(|s| s == "inet6");
        let mut v: Vec<_> = dev
            .firewall_filters
            .values()
            .filter(|f| f.is_v6 == is_v6)
            .map(|f| opt(&f.name, "Configured firewall filter"))
            .collect();
        v.push(opt("<filter-name>", "Firewall filter name"));
        return v;
    }
    if rel.last().is_some_and(|s| s == "address")
        && rel.iter().any(|s| s == "inet" || s == "inet6" || s == "iso")
    {
        if rel.iter().any(|s| s == "iso") {
            return vec![opt(
                "<iso-net>",
                "NSAP NET address, e.g. 49.0001.0000.0000.0001.00",
            )];
        }
        let is_v6 = rel.iter().any(|s| s == "inet6");
        let mut addrs: Vec<(String, String)> = Vec::new();
        if let Some(junos) = &dev.junos {
            if let Some(addr_node) = junos.candidate.get_path(rel) {
                for a in addr_node.children.keys() {
                    addrs.push(opt(
                        a,
                        if is_v6 {
                            "Configured IPv6 address"
                        } else {
                            "Configured IPv4 address"
                        },
                    ));
                }
            }
        }
        if is_v6 {
            addrs.push(opt(
                "<ipv6/prefix>",
                "IPv6 address and prefix length, e.g. 2001:db8:1::1/64",
            ));
        } else {
            addrs.push(opt(
                "<ip/prefix>",
                "IPv4 address and prefix length, e.g. 10.0.10.1/24",
            ));
        }
        return addrs;
    }
    if rel.len() >= 2
        && rel[rel.len() - 2] == "address"
        && rel.iter().any(|s| s == "inet")
        && is_l3
    {
        return vec![opt("vrrp-group", "VRRP group ID (0..255)")];
    }
    if rel.last().is_some_and(|s| s == "vrrp-group") {
        return vec![opt("<0..255>", "VRRP group ID")];
    }
    if rel.len() >= 2 && rel[rel.len() - 2] == "vrrp-group" {
        return vec![
            opt("priority", "VRRP master election priority (1..255)"),
            opt("virtual-address", "Virtual router IPv4 address"),
        ];
    }

    if rel.last().is_some_and(|s| s == "ethernet-switching") && is_switch {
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
    if rel.last().is_some_and(|s| s == "native-vlan-id") {
        let mut v: Vec<(String, String)> = dev
            .vlans
            .values()
            .map(|vl| opt(&vl.name, &format!("VLAN {}", vl.vlan_id)))
            .collect();
        v.push(opt("<1..4094>", "Native VLAN ID or name"));
        return v;
    }
    if rel.last().is_some_and(|s| s == "vlan") && rel.iter().any(|s| s == "ethernet-switching") {
        return vec![opt("members", "Membership for this interface (name or id)")];
    }
    if let Some(m_pos) = rel.iter().position(|s| s == "members") {
        let tail = &rel[m_pos + 1..];
        let in_bracket_list =
            tail.first().is_some_and(|s| s == "[") && !tail.iter().any(|s| s == "]");
        if tail.is_empty() || in_bracket_list {
            let mut v: Vec<(String, String)> = dev
                .vlans
                .values()
                .map(|vl| opt(&vl.name, &format!("VLAN {}", vl.vlan_id)))
                .collect();
            v.push(opt("all", "All configured VLANs"));
            return v;
        }
    }
    if rel.last().is_some_and(|s| s == "interface-mode" || s == "port-mode") {
        return vec![
            opt("access", "Access port (untagged single VLAN)"),
            opt("trunk", "802.1Q Trunk port"),
        ];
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
            if rel.len() == 5 && rel[2] == "interface" && rel[4] == "mac-limit" {
                return vec![
                    opt("<1..131071>", "Maximum MAC count"),
                    opt("action", "Action on MAC limit violation"),
                ];
            }
            if rel.len() == 6 && rel[4] == "mac-limit" && rel[5] == "action" {
                return vec![opt("shutdown", "Shutdown interface on MAC security violation")];
            }
        }
        "voip" => {
            if rel.len() == 2 {
                return vec![opt("interface", "Enable voice over IP on this port")];
            }
            if rel.len() == 3 && rel[2] == "interface" {
                return all_and_phys_ifs(dev);
            }
        }
        "bpdu-block" => {
            if rel.len() == 2 {
                return vec![opt("interface", "Interface name to block BPDU on")];
            }
            if rel.len() == 3 && rel[2] == "interface" {
                return all_and_phys_ifs(dev);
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
                opt("rip", "RIP configuration"),
            ]);
        }
        if is_switch {
            v.extend([
                opt("dot1x", "802.1X options"),
                opt("lacp", "Link Aggregation Control Protocol configuration"),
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
            if rel.len() == 3 && rel[2] == "bridge-priority" {
                return vec![opt("<0..61440>", "Bridge priority (e.g. 4k, 8k, 32k)")];
            }
            if rel.len() == 3 && rel[2] == "interface" {
                return all_and_phys_ifs(dev);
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
            if rel.len() == 3 && rel[2] == "interface" {
                return all_and_phys_ifs(dev);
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
                return v;
            }
        }
        "lacp" if is_switch => {
            if rel.len() == 2 {
                return vec![opt("interface", "Interface LACP configuration")];
            }
            if rel.len() == 3 && rel[2] == "interface" {
                return all_and_phys_ifs(dev);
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
            if rel.len() == 3 && rel[2] == "interface" {
                return all_and_phys_ifs(dev);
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
        }
        "ospf" if is_l3 => {
            if rel.len() == 2 {
                return vec![
                    opt("area", "OSPF area ID (e.g. 0.0.0.0)"),
                    opt("disable", "Disable OSPF"),
                    opt("export", "Export policy name"),
                ];
            }
            if rel.len() == 3 && rel[2] == "area" {
                return vec![opt("<area-id>", "Area ID, e.g. 0.0.0.0")];
            }
            if rel.len() == 4 && rel[2] == "area" {
                return vec![opt("interface", "OSPF interface in this area")];
            }
            if rel.len() == 5 && rel[2] == "area" && rel[4] == "interface" {
                return dev
                    .interfaces
                    .keys()
                    .filter(|k| !k.contains('.'))
                    .map(|k| opt(k, "Interface name"))
                    .collect();
            }
            if rel.len() == 6 && rel[2] == "area" && rel[4] == "interface" {
                return vec![
                    opt("disable", "Disable OSPF on interface"),
                    opt("metric", "OSPF link cost"),
                    opt("passive", "Suppress OSPF hellos on interface"),
                ];
            }
        }
        "bgp" if is_l3 => {
            if rel.len() == 2 {
                return vec![
                    opt("disable", "Disable BGP"),
                    opt("group", "BGP peer group"),
                ];
            }
            if rel.len() == 3 && rel[2] == "group" {
                return vec![opt("<group-name>", "BGP peer group name")];
            }
            if rel.len() == 4 && rel[2] == "group" {
                return vec![
                    opt("cluster", "Route reflector cluster ID"),
                    opt("export", "Export policy name"),
                    opt("import", "Import policy name"),
                    opt("local-address", "Local BGP session source IP"),
                    opt("local-as", "Local AS override"),
                    opt("neighbor", "BGP neighbor IPv4 address"),
                    opt("peer-as", "Peer autonomous system"),
                    opt("type", "Peer type (internal | external)"),
                ];
            }
            if rel.len() == 5 && rel[2] == "group" && rel[4] == "type" {
                return vec![
                    opt("external", "EBGP group"),
                    opt("internal", "IBGP group"),
                ];
            }
            if rel.len() == 5 && rel[2] == "group" && rel[4] == "neighbor" {
                return vec![opt("<ip>", "BGP neighbor IPv4 address")];
            }
            if rel.len() == 6 && rel[2] == "group" && rel[4] == "neighbor" {
                return vec![
                    opt("description", "Neighbor description"),
                    opt("export", "Export policy"),
                    opt("import", "Import policy"),
                    opt("local-address", "Local source address"),
                    opt("peer-as", "Peer autonomous system"),
                ];
            }
        }
        "isis" if is_l3 => {
            if rel.len() == 2 {
                return vec![
                    opt("disable", "Disable IS-IS"),
                    opt("interface", "IS-IS enabled interface"),
                ];
            }
            if rel.len() == 3 && rel[2] == "interface" {
                return dev
                    .interfaces
                    .keys()
                    .filter(|k| !k.contains('.'))
                    .map(|k| opt(k, "Interface name"))
                    .collect();
            }
            if rel.len() == 4 && rel[2] == "interface" {
                return vec![
                    opt("disable", "Disable IS-IS on interface"),
                    opt("level", "IS-IS level (1 | 2)"),
                    opt("metric", "IS-IS link metric"),
                    opt("passive", "Suppress IS-IS IIH on interface"),
                ];
            }
        }
        "rip" if is_l3 => {
            if rel.len() == 2 {
                return vec![opt("group", "RIP group configuration")];
            }
            if rel.len() == 3 && rel[2] == "group" {
                return vec![opt("<group-name>", "RIP group name")];
            }
            if rel.len() == 4 && rel[2] == "group" {
                return vec![opt("neighbor", "RIP enabled interface")];
            }
            if rel.len() == 5 && rel[2] == "group" && rel[4] == "neighbor" {
                return dev
                    .interfaces
                    .keys()
                    .filter(|k| !k.contains('.'))
                    .map(|k| opt(k, "Interface name"))
                    .collect();
            }
        }
        "ldp" | "mpls" if is_l3 => {
            if rel.len() == 2 {
                return vec![opt("interface", "Enable on interface")];
            }
            if rel.len() == 3 && rel[2] == "interface" {
                let mut v = vec![opt("all", "All interfaces")];
                for ifn in dev.interfaces.keys().filter(|k| !k.contains('.')) {
                    v.push(opt(ifn, "Interface name"));
                }
                return v;
            }
        }
        _ => {}
    }
    Vec::new()
}

fn firewall_candidates(rel: &[String]) -> Vec<(String, String)> {
    if rel.len() == 1 {
        return vec![opt("family", "Protocol family (inet | inet6)")];
    }
    if rel.len() == 2 && rel[1] == "family" {
        return vec![
            opt("inet", "IPv4 firewall filters"),
            opt("inet6", "IPv6 firewall filters"),
        ];
    }
    if rel.len() == 3 && rel[1] == "family" {
        return vec![opt("filter", "Configure stateless firewall filter")];
    }
    if rel.len() == 4 && rel[1] == "family" && rel[3] == "filter" {
        return vec![opt("<filter-name>", "Firewall filter name")];
    }
    if rel.len() == 5 && rel[1] == "family" && rel[3] == "filter" {
        return vec![opt("term", "Firewall filter term")];
    }
    if rel.len() == 6 && rel[1] == "family" && rel[3] == "filter" && rel[5] == "term" {
        return vec![opt("<term-name>", "Filter term name")];
    }
    if rel.len() == 7 && rel[1] == "family" && rel[3] == "filter" && rel[5] == "term" {
        return vec![
            opt("from", "Match criteria"),
            opt("then", "Action to take"),
        ];
    }
    if rel.len() == 8 && rel[7] == "from" {
        return vec![
            opt("destination-address", "Match destination CIDR"),
            opt("destination-port", "Match TCP/UDP destination port"),
            opt("protocol", "Match IP protocol (icmp | tcp | udp)"),
            opt("source-address", "Match source CIDR"),
            opt("source-port", "Match TCP/UDP source port"),
        ];
    }
    if rel.len() == 8 && rel[7] == "then" {
        return vec![
            opt("accept", "Accept matching packets"),
            opt("count", "Increment named counter"),
            opt("discard", "Discard matching packets silently"),
            opt("reject", "Reject matching packets with ICMP unreachable"),
        ];
    }
    Vec::new()
}

fn policy_options_candidates(rel: &[String]) -> Vec<(String, String)> {
    if rel.len() == 1 {
        return vec![
            opt("policy-statement", "Named routing policy statement"),
            opt("prefix-list", "Named IPv4 prefix list"),
        ];
    }
    if rel.len() == 2 {
        return vec![opt("<name>", "Policy or prefix-list name")];
    }
    if rel.len() == 3 && rel[1] == "prefix-list" {
        return vec![opt("<cidr>", "IPv4 prefix/mask (e.g. 10.0.0.0/24)")];
    }
    if rel.len() == 3 && rel[1] == "policy-statement" {
        return vec![
            opt("from", "Default term match criteria"),
            opt("term", "Named policy evaluation term"),
            opt("then", "Default term action"),
        ];
    }
    if rel.len() == 4 && rel[1] == "policy-statement" && rel[3] == "term" {
        return vec![opt("<term-name>", "Policy term name")];
    }
    if rel[1] == "policy-statement" && (rel.len() == 4 || (rel.len() == 5 && rel[3] == "term")) {
        return vec![
            opt("from", "Match conditions"),
            opt("then", "Action parameters"),
        ];
    }
    if rel.last().is_some_and(|s| s == "from") {
        return vec![
            opt("prefix-list", "Match named prefix-list"),
            opt("protocol", "Match source protocol (direct | static | ospf | isis | rip | bgp)"),
            opt("route-filter", "Match prefix range"),
        ];
    }
    if rel.last().is_some_and(|s| s == "then") {
        return vec![
            opt("accept", "Accept matching route"),
            opt("local-preference", "Set BGP local preference"),
            opt("metric", "Set IGP/MED metric"),
            opt("next-hop", "Override next-hop (self)"),
            opt("reject", "Reject matching route"),
        ];
    }
    Vec::new()
}

fn routing_instances_candidates(dev: &Device, rel: &[String]) -> Vec<(String, String)> {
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
    if rel.len() == 3 && rel[2] == "instance-type" {
        return vec![
            opt("virtual-router", "Virtual router instance"),
            opt("vrf", "L3VPN VRF instance"),
        ];
    }
    Vec::new()
}

fn security_candidates(rel: &[String]) -> Vec<(String, String)> {
    if rel.len() == 1 {
        return vec![
            opt("nat", "Network Address Translation"),
            opt("zones", "Security zone assignments"),
        ];
    }
    if rel.len() == 2 && rel[1] == "zones" {
        return vec![opt("security-zone", "Named security zone")];
    }
    if rel.len() == 3 && rel[1] == "zones" && rel[2] == "security-zone" {
        return vec![opt("<zone-name>", "Zone name (e.g. trust | untrust)")];
    }
    if rel.len() == 4 && rel[1] == "zones" && rel[2] == "security-zone" {
        return vec![opt("interfaces", "Bind interface to security zone")];
    }
    if rel.len() == 2 && rel[1] == "nat" {
        return vec![
            opt("source", "Source NAT rulesets"),
            opt("static", "Static 1:1 NAT rulesets"),
        ];
    }
    if rel.len() == 3 && rel[1] == "nat" {
        return vec![
            opt("pool", "NAT translation pool"),
            opt("rule-set", "NAT rule-set"),
        ];
    }
    if rel.len() == 4 && rel[1] == "nat" && rel[3] == "pool" {
        return vec![opt("<pool-name>", "NAT pool name")];
    }
    if rel.len() == 5 && rel[1] == "nat" && rel[3] == "pool" {
        return vec![opt("address", "Translated IP/CIDR")];
    }
    if rel.len() == 4 && rel[1] == "nat" && rel[3] == "rule-set" {
        return vec![opt("<rule-set-name>", "NAT rule-set name")];
    }
    if rel.len() == 5 && rel[1] == "nat" && rel[3] == "rule-set" {
        return vec![
            opt("from", "Source zone"),
            opt("rule", "NAT rule"),
            opt("to", "Destination zone"),
        ];
    }
    if rel.len() >= 6 && rel[1] == "nat" && rel[3] == "rule-set" && rel[5] == "rule" {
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
                opt("source-address", "Match source CIDR"),
            ];
        }
        if rel.len() == 8 && rel[7] == "then" {
            return vec![
                opt("source-nat", "Source NAT action"),
                opt("static-nat", "Static NAT action"),
            ];
        }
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
        return vec![opt("disable", "Disable PoE on interface")];
    }
    Vec::new()
}

fn routing_options_candidates(rel: &[String]) -> Vec<(String, String)> {
    if rel.len() == 1 {
        return vec![
            opt("autonomous-system", "Local BGP autonomous system number"),
            opt("rib", "Routing table options (e.g. inet6.0)"),
            opt("router-id", "Global router ID"),
            opt("static", "Static routes"),
        ];
    }
    if rel.len() == 2 && rel[1] == "static" {
        return vec![opt("route", "Static route prefix")];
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
            opt("next-hop", "Next-hop router IP"),
            opt("preference", "Route preference"),
            opt("qualified-next-hop", "Next-hop with per-hop preference"),
            opt("reject", "Drop packets and send ICMP unreachable"),
        ];
    }
    if rel.len() == 5
        && rel[1] == "static"
        && rel[2] == "route"
        && (rel[4] == "next-hop" || rel[4] == "qualified-next-hop")
    {
        return vec![opt("<ip-address>", "Next-hop IPv4 address")];
    }
    Vec::new()
}

fn all_and_phys_ifs(dev: &Device) -> Vec<(String, String)> {
    let mut v = vec![opt("all", "All interfaces")];
    for iface in dev.interfaces.values().filter(|i| !i.is_logical) {
        v.push(opt(&iface.name, "Physical interface"));
    }
    v
}
