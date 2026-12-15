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
    if depth == 1 && tokens.first().is_some_and(|s| matches_prefix(s, "display")) {
        return vec![
            opt("inheritance", "Show inherited configuration values"),
            opt("set", "Show configuration as set commands"),
        ];
    }
    if depth == 1 && tokens.first().is_some_and(|s| matches_prefix(s, "compare")) {
        return vec![opt("rollback", "Compare against a specific rollback")];
    }
    if depth == 2
        && tokens.first().is_some_and(|s| matches_prefix(s, "compare"))
        && tokens.get(1).is_some_and(|s| matches_prefix(s, "rollback"))
    {
        return vec![opt("<0..49>", "Rollback version to compare against")];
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

    if depth == 0 {
        let mut cmds = vec![
            opt("clear", "Clear information in the system"),
            opt("configure", "Manipulate software configuration information"),
            opt("edit", "Manipulate software configuration information"),
            opt("help", "Provide help information"),
            opt("ping", "Ping remote target"),
            opt("quit", "Exit the management session"),
            opt("request", "Make system-level requests"),
            opt("set", "Set CLI properties, date/time, craft interface message"),
            opt("show", "Show system information"),
            opt("traceroute", "Trace route to remote host"),
        ];
        if is_legacy {
            cmds.push(opt("monitor", "Show real-time debugging information"));
            cmds.push(opt("restart", "Restart software process"));
        }
        cmds.sort_by(|a, b| a.0.cmp(&b.0));
        return cmds;
    }

    let first = tokens[0].to_ascii_lowercase();

    if matches_prefix(&first, "show") {
        return show_candidates(dev, tokens, depth, is_switch, is_legacy);
    }

    if matches_prefix(&first, "clear") {
        if depth == 1 {
            let mut v = vec![
                opt("arp", "Clear address resolution information"),
                opt("interfaces", "Clear interface information"),
            ];
            if is_switch {
                v.push(opt("ethernet-switching", "Clear ethernet switching information"));
                v.push(opt("lldp", "Clear Link Layer Discovery Protocol information"));
            }
            v.sort_by(|a, b| a.0.cmp(&b.0));
            return v;
        }
        let sub = tokens.get(1).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
        if depth == 2 && matches_prefix(&sub, "ethernet-switching") {
            let mut v = vec![opt("table", "Clear all learned MAC addresses")];
            if is_legacy {
                v.push(opt("mac-learning-log", "Clear all MAC address learning log"));
                v.push(opt("statistics", "Clear media access control statistics"));
            }
            return v;
        }
        if depth == 3
            && matches_prefix(&sub, "ethernet-switching")
            && tokens.get(2).is_some_and(|s| matches_prefix(s, "table"))
        {
            return vec![
                opt("interface", "Clear MAC entries for specified interface"),
                opt("vlan", "Clear MAC entries for specified VLAN"),
            ];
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
        return Vec::new();
    }

    if matches_prefix(&first, "request") {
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
        return Vec::new();
    }

    if matches_prefix(&first, "set") {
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
        return Vec::new();
    }

    if matches_prefix(&first, "ping") {
        if depth == 1 {
            return vec![opt("<host>", "Hostname or IP address of remote host")];
        }
        return vec![
            opt("count", "Number of ping requests to send (1..20 packets)"),
            opt("rapid", "Send requests rapidly (default count of 5)"),
            opt("size", "Size of request packets (0..65468 bytes)"),
            opt("source", "Source address of echo request"),
            opt("ttl", "IP time-to-live value (hops)"),
        ];
    }

    if matches_prefix(&first, "traceroute") {
        if depth == 1 {
            return vec![opt("<host>", "Hostname or address of remote host")];
        }
        return vec![
            opt("no-resolve", "Don't attempt to print addresses symbolically"),
            opt("source", "Source address to use in outgoing traceroute packets"),
            opt("ttl", "IP maximum time-to-live value"),
        ];
    }

    Vec::new()
}

fn show_candidates(
    dev: &Device,
    tokens: &[String],
    depth: usize,
    is_switch: bool,
    is_legacy: bool,
) -> Vec<(String, String)> {
    if depth == 1 {
        let mut v = vec![
            opt("arp", "Show system Address Resolution Protocol table entries"),
            opt("bgp", "Show Border Gateway Protocol information"),
            opt("chassis", "Show chassis information"),
            opt("cli", "Show command-line interface settings"),
            opt("configuration", "Show current configuration"),
            opt("dhcp", "Show DHCP server bindings"),
            opt("firewall", "Show firewall filter counters"),
            opt("interfaces", "Show interface information"),
            opt("isis", "Show IS-IS protocol information"),
            opt("lacp", "Show Link Aggregation Control Protocol information"),
            opt("ldp", "Show Label Distribution Protocol information"),
            opt("mpls", "Show MPLS label switched path information"),
            opt("ospf", "Show Open Shortest Path First information"),
            opt("rip", "Show Routing Information Protocol information"),
            opt("route", "Show routing table information"),
            opt("security", "Show NAT/security translations"),
            opt("system", "Show system information"),
            opt("version", "Show software process revision levels"),
            opt("vrrp", "Show Virtual Router Redundancy Protocol information"),
        ];
        if is_switch {
            v.push(opt("ethernet-switching", "Show Ethernet-switching information"));
            v.push(opt("lldp", "Show Link Layer Discovery Protocol information"));
            v.push(opt("spanning-tree", "Show Spanning Tree Protocol information"));
            v.push(opt("vlans", "Show VLAN information"));
            if is_legacy {
                v.push(opt("poe", "Show power-over-ethernet information"));
            }
        }
        v.sort_by(|a, b| a.0.cmp(&b.0));
        return v;
    }

    let sub = tokens.get(1).map(|s| s.to_ascii_lowercase()).unwrap_or_default();

    if matches_prefix(&sub, "interfaces") {
        if depth == 2 {
            let mut v = vec![
                opt("brief", "Display brief output"),
                opt("descriptions", "Display interface description strings"),
                opt("detail", "Display detailed output"),
                opt("extensive", "Display extensive output"),
                opt("media", "Display media information"),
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
            let mut v = Vec::new();
            for ifn in dev.interfaces.keys() {
                v.push(opt(ifn, "Interface name"));
            }
            return v;
        }
        return Vec::new();
    }

    if matches_prefix(&sub, "route") && depth == 2 {
        return vec![
            opt("forwarding-table", "Show kernel forwarding table"),
            opt("instance", "Show routing table for specific routing-instance"),
            opt("table", "Show specified routing table (inet.0 | inet6.0 | inet.3 | mpls.0)"),
        ];
    }
    if matches_prefix(&sub, "ospf") && depth == 2 {
        return vec![
            opt("database", "Show OSPF link-state database"),
            opt("interface", "Show OSPF interface information"),
            opt("neighbor", "Show OSPF neighbor information"),
            opt("route", "Show OSPF routing table entries"),
        ];
    }
    if matches_prefix(&sub, "bgp") && depth == 2 {
        return vec![
            opt("neighbor", "Show BGP neighbor details"),
            opt("summary", "Show BGP summary"),
        ];
    }
    if matches_prefix(&sub, "isis") && depth == 2 {
        return vec![
            opt("adjacency", "Show IS-IS adjacencies"),
            opt("database", "Show IS-IS link-state database"),
        ];
    }
    if matches_prefix(&sub, "ldp") && depth == 2 {
        return vec![
            opt("database", "Show LDP label bindings"),
            opt("neighbor", "Show LDP neighbors"),
        ];
    }
    if matches_prefix(&sub, "mpls") && depth == 2 {
        return vec![opt("lsp", "Show MPLS label switched paths")];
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

    if matches_prefix(&sub, "lldp") && is_switch && depth == 2 {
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

    if matches_prefix(&sub, "route") && depth == 2 {
        return vec![opt("forwarding-table", "Show forwarding table")];
    }

    if matches_prefix(&sub, "system") && depth == 2 {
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

    if depth == 0 {
        return vec![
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
            opt("up", "Exit one level of configuration"),
            opt("wildcard", "Wildcard operations"),
        ];
    }

    let first = tokens[0].to_ascii_lowercase();
    if matches_prefix(&first, "run") {
        return operational_candidates(dev, &tokens[1..], depth - 1);
    }
    if matches_prefix(&first, "commit") {
        return vec![
            opt("and-quit", "Quit configuration mode if commit succeeds"),
            opt("check", "Check correctness of syntax; do not apply"),
            opt("comment", "Message describing commit"),
            opt("confirmed", "Automatically rollback if not confirmed"),
        ];
    }
    if matches_prefix(&first, "rollback") && depth == 1 {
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
        return v;
    }
    if matches_prefix(&first, "load") {
        if depth == 1 {
            return vec![
                opt("factory-default", "Override existing configuration with factory default"),
                opt("merge", "Merge contents with existing configuration"),
                opt("override", "Override existing configuration"),
                opt("patch", "Load patch file into configuration"),
                opt("replace", "Replace configuration data"),
                opt("set", "Execute set of commands on existing configuration"),
                opt("update", "Update existing configuration"),
            ];
        }
        if depth == 2 && tokens.get(1).is_some_and(|s| matches_prefix(s, "set")) {
            return vec![
                opt("<filename>", "Filename"),
                opt("relative", "Execute set of commands relative to current edit point"),
                opt("terminal", "Use login terminal"),
            ];
        }
        return Vec::new();
    }
    if matches_prefix(&first, "save") && depth == 1 {
        return vec![
            opt("<filename>", "Filename"),
            opt("terminal", "Use login terminal"),
        ];
    }

    let is_hierarchy_cmd = matches_prefix(&first, "set")
        || matches_prefix(&first, "edit")
        || matches_prefix(&first, "delete")
        || matches_prefix(&first, "show")
        || matches_prefix(&first, "activate")
        || matches_prefix(&first, "deactivate")
        || matches_prefix(&first, "copy")
        || matches_prefix(&first, "rename");

    if !is_hierarchy_cmd {
        return Vec::new();
    }

    let arg_slice = if ends_with_space {
        &tokens[1..]
    } else {
        &tokens[1..tokens.len().saturating_sub(1)]
    };

    // For `copy <src> to <dst>` and `rename <old> to <new>`, once past `to`, offer matching target level
    let effective_slice: &[String] =
        if (matches_prefix(&first, "copy") || matches_prefix(&first, "rename"))
            && arg_slice.iter().any(|t| t == "to")
        {
            if let Some(to_pos) = arg_slice.iter().position(|t| t == "to") {
                // Use prefix up to parent of src + tokens after `to`
                let src = &arg_slice[..to_pos];
                let dst = &arg_slice[to_pos + 1..];
                if src.len() > 1 && dst.is_empty() {
                    let mut rel = edit_path.to_vec();
                    rel.extend(src[..src.len() - 1].iter().cloned());
                    return config_hierarchy_candidates(dev, &rel);
                }
            }
            arg_slice
        } else {
            arg_slice
        };

    let mut rel = edit_path.to_vec();
    rel.extend(effective_slice.iter().cloned());

    config_hierarchy_candidates(dev, &rel)
}

fn config_hierarchy_candidates(dev: &Device, rel: &[String]) -> Vec<(String, String)> {
    let is_switch = dev.kind.is_switch();
    let is_legacy = is_switch && dev.os_mode == SwitchOsMode::Legacy;
    let is_els = is_switch && dev.os_mode == SwitchOsMode::Els;

    // 1. Top level [edit]
    if rel.is_empty() {
        let mut opts = vec![
            opt("access", "Access profile / DHCP address-assignment configuration"),
            opt("firewall", "Stateless firewall filter configuration"),
            opt("forwarding-options", "Forwarding and DHCP relay options"),
            opt("interfaces", "Interface configuration"),
            opt("policy-options", "Routing policy configuration"),
            opt("protocols", "Routing protocol configuration"),
            opt("routing-instances", "Virtual router and VRF instances"),
            opt("routing-options", "Protocol-independent routing option configuration"),
            opt("security", "NAT and security options"),
            opt("system", "System parameters"),
        ];
        if is_switch {
            opts.push(opt("chassis", "Chassis configuration"));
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
        "interfaces" => interfaces_candidates(dev, rel, is_switch, is_legacy, is_els),
        "ethernet-switching-options" if is_legacy => eth_sw_opts_candidates(dev, rel),
        "protocols" => protocols_candidates(dev, rel, is_switch),
        "chassis" if is_switch => chassis_candidates(rel),
        "poe" if is_legacy => poe_candidates(dev, rel),
        "routing-options" => routing_options_candidates(rel),
        "firewall" => firewall_candidates(rel),
        "policy-options" => policy_options_candidates(rel),
        "routing-instances" => routing_instances_candidates(dev, rel),
        "security" => security_candidates(rel),
        "access" => access_candidates(rel),
        "forwarding-options" => vec![
            opt("dhcp-relay", "DHCP relay agent configuration"),
        ],
        _ => Vec::new(),
    }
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
            opts.push(opt("mac-limit", "Number of MAC addresses allowed on this VLAN"));
            opts.push(opt("mac-table-aging-time", "MAC aging time configuration"));
            opts.push(opt("no-local-switching", "Disable local switching"));
            opts.push(opt("no-mac-learning", "Disable mac learning"));
            opts.push(opt("vlan-range", "VLAN range '<low>-<high>'"));
        }
        opts.sort_by(|a, b| a.0.cmp(&b.0));
        return opts;
    }
    if rel.len() == 3 {
        match rel[2].as_str() {
            "vlan-id" => return vec![opt("<1..4094>", "IEEE 802.1Q VLAN tag")],
            "vlan-range" if is_legacy => {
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
                ifs.push(opt("me0", "Management Ethernet interface"));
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
        if !is_svi {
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
            opt("auto-negotiation", "Enable auto-negotiation"),
            opt("flow-control", "Enable flow control"),
            opt("link-mode", "Link duplex"),
            opt("loopback", "Enable loopback"),
            opt("no-auto-negotiation", "Don't enable auto-negotiation"),
            opt("no-flow-control", "Don't enable flow control"),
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
        let mut fams = vec![
            opt("inet", "IPv4 protocol parameters"),
            opt("inet6", "IPv6 protocol parameters"),
        ];
        if is_switch && !is_svi && if_name != "lo0" && if_name != "me0" {
            fams.push(opt("ethernet-switching", "Ethernet switching parameters"));
        }
        return fams;
    }

    if rel.last().is_some_and(|s| s == "inet") {
        return vec![opt("address", "Interface IPv4 address/prefix")];
    }
    if rel.last().is_some_and(|s| s == "inet6") {
        return vec![opt("address", "Interface IPv6 address/prefix")];
    }
    if rel.last().is_some_and(|s| s == "address") && rel.iter().any(|s| s == "inet" || s == "inet6")
    {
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

    if rel.last().is_some_and(|s| s == "ethernet-switching") {
        let mut opts = vec![
            opt("filter", "Packet filtering"),
            opt("vlan", "Virtual LAN parameters"),
        ];
        if is_els {
            opts.push(opt("interface-mode", "ELS port mode (access | trunk)"));
        } else {
            opts.push(opt("native-vlan-id", "Legacy native VLAN ID or name"));
            opts.push(opt("port-mode", "Legacy Non-ELS port mode (access | trunk)"));
        }
        opts.sort_by(|a, b| a.0.cmp(&b.0));
        return opts;
    }
    if rel.last().is_some_and(|s| s == "filter")
        && rel.iter().any(|s| s == "ethernet-switching")
    {
        return vec![
            opt("group", "Group to which interface belongs (1..255)"),
            opt("input", "Name of filter applied to received packets"),
            opt("output", "Name of filter applied to transmitted packets"),
        ];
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
    // Suggest VLANs both directly after `members` and inside `[ ...`
    if let Some(m_pos) = rel.iter().position(|s| s == "members") {
        let tail = &rel[m_pos + 1..];
        let in_bracket_list = tail.first().is_some_and(|s| s == "[")
            && !tail.iter().any(|s| s == "]");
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
            opt("analyzer", "Analyzer options"),
            opt("bpdu-block", "Block BPDU on interface (BPDU Protect)"),
            opt("mac-notification", "MAC notification options"),
            opt("mac-table-aging-time", "MAC aging time configuration"),
            opt("mac-table-size", "MAC table size limit"),
            opt("port-error-disable", "Port error disable options"),
            opt("redundant-trunk-group", "Redundant trunk group"),
            opt("secure-access-port", "Access port security options"),
            opt("static", "Static forwarding entries"),
            opt("storm-control", "Storm control configuration"),
            opt("voip", "Voice-over-IP configuration"),
        ];
    }
    match rel[1].as_str() {
        "storm-control" => {
            if rel.len() == 2 {
                return vec![
                    opt("action-shutdown", "Port is disabled for excessive storm control errors"),
                    opt("interface", "Configure storm control for this interface"),
                ];
            }
            if rel.len() == 3 && rel[2] == "interface" {
                return all_and_phys_ifs(dev);
            }
            if rel.len() == 4 && rel[2] == "interface" {
                return vec![
                    opt("bandwidth-level", "Bandwidth threshold (100..1000000 kbps)"),
                    opt("bandwidth-percentage", "Bandwidth percentage (1..100)"),
                    opt("disable", "Disable storm control"),
                    opt("no-multicast", "Do not control multicast traffic"),
                    opt("no-registered-multicast", "Do not control registered multicast"),
                    opt("no-unknown-unicast", "Do not control unknown unicast"),
                ];
            }
        }
        "secure-access-port" => {
            if rel.len() == 2 {
                return vec![
                    opt("dhcp-snooping-file", "Configure DHCP snooping persistence file"),
                    opt("interface", "Configure access port security for this interface"),
                    opt("vlan", "Configure access port security for this VLAN"),
                ];
            }
            if rel.len() == 3 && rel[2] == "interface" {
                return all_and_phys_ifs(dev);
            }
            if rel.len() == 4 && rel[2] == "interface" {
                return vec![
                    opt("allowed-mac", "Allowed MAC addresses on this interface"),
                    opt("dhcp-trusted", "Mark interface as DHCP trusted"),
                    opt("mac-limit", "Maximum MAC addresses allowed (1..131071)"),
                    opt("no-dhcp-trusted", "Mark interface as untrusted for DHCP"),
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
            if rel.len() == 4 && rel[2] == "vlan" {
                return vec![
                    opt("arp-inspection", "Enable Dynamic ARP Inspection"),
                    opt("examine-dhcp", "Enable DHCP snooping"),
                    opt("ip-source-guard", "Enable IP source guard"),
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
                    opt("forwarding-class", "Forwarding class for voice traffic"),
                    opt("vlan", "Voice VLAN name or ID"),
                ];
            }
        }
        "bpdu-block" => {
            if rel.len() == 2 {
                return vec![
                    opt("disable-timeout", "Disable timeout for BPDU Protect (10..3600 seconds)"),
                    opt("interface", "Interface name to block BPDU on"),
                ];
            }
            if rel.len() == 3 && rel[2] == "interface" {
                return all_and_phys_ifs(dev);
            }
            if rel.len() == 4 && rel[2] == "interface" {
                return vec![
                    opt("disable", "Disable BPDU block on this interface"),
                    opt("drop", "Drop BPDUs without disabling interface"),
                ];
            }
        }
        "mac-table-size" | "mac-table-aging-time" if rel.len() == 2 => {
            return vec![opt("<value>", "Numeric value")];
        }
        _ => {}
    }
    Vec::new()
}

fn protocols_candidates(dev: &Device, rel: &[String], is_switch: bool) -> Vec<(String, String)> {
    if rel.len() == 1 {
        let mut v = vec![
            opt("bgp", "BGP configuration"),
            opt("isis", "IS-IS configuration"),
            opt("ldp", "Label Distribution Protocol"),
            opt("lldp", "Link Layer Discovery Protocol"),
            opt("mpls", "Multiprotocol Label Switching"),
            opt("ospf", "OSPF configuration"),
            opt("rip", "RIP configuration"),
        ];
        if is_switch {
            v.extend([
                opt("dot1x", "802.1X options"),
                opt("igmp-snooping", "IGMP Snooping Configuration"),
                opt("lacp", "Link Aggregation Control Protocol configuration"),
                opt("lldp-med", "LLDP Media Endpoint Discovery"),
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
        "rstp" | "stp" => {
            if rel.len() == 2 {
                return vec![
                    opt("bpdu-block-on-edge", "Block BPDU on all edge interfaces"),
                    opt("bridge-priority", "Priority of the bridge (0, 4k, 8k, .. 60k)"),
                    opt("disable", "Disable STP"),
                    opt("forward-delay", "Forward delay (4..30 seconds)"),
                    opt("hello-time", "Hello interval (1..10 seconds)"),
                    opt("interface", "Interface STP options"),
                    opt("max-age", "Maximum age (6..40 seconds)"),
                ];
            }
            if rel.len() == 3 && rel[2] == "interface" {
                return all_and_phys_ifs(dev);
            }
            if rel.len() == 4 && rel[2] == "interface" {
                return vec![
                    opt("cost", "Interface path cost"),
                    opt("disable", "Disable STP on interface"),
                    opt("edge", "Configure interface as edge port"),
                    opt("mode", "Point-to-point or shared mode"),
                    opt("no-root-port", "Disallow interface as root port"),
                    opt("priority", "Port priority (0..240)"),
                ];
            }
        }
        "mstp" => {
            if rel.len() == 2 {
                return vec![
                    opt("bpdu-block-on-edge", "Block BPDU on edge interfaces"),
                    opt("bridge-priority", "Priority of the bridge"),
                    opt("configuration-name", "MST configuration name"),
                    opt("disable", "Disable MSTP"),
                    opt("forward-delay", "Forward delay (4..30 seconds)"),
                    opt("hello-time", "Hello interval (1..10 seconds)"),
                    opt("interface", "Interface MSTP options"),
                    opt("max-age", "Maximum age (6..40 seconds)"),
                    opt("max-hops", "Maximum number of hops (1..255)"),
                    opt("msti", "Per-MSTI options"),
                    opt("revision-level", "MST revision level"),
                ];
            }
            if rel.len() == 3 && rel[2] == "interface" {
                return all_and_phys_ifs(dev);
            }
        }
        "vstp" => {
            if rel.len() == 2 {
                return vec![
                    opt("bpdu-block-on-edge", "Block BPDU on edge interfaces"),
                    opt("disable", "Disable VSTP"),
                    opt("force-version", "Force protocol version"),
                    opt("vlan", "VLAN spanning tree options"),
                    opt("vlan-group", "Spanning tree options for group of VLANs"),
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
        "lldp" => {
            if rel.len() == 2 {
                return vec![
                    opt("advertisement-interval", "Transmit interval (5..32768 seconds)"),
                    opt("disable", "Disable LLDP"),
                    opt("hold-multiplier", "Hold timer multiplier (2..10)"),
                    opt("interface", "Interface configuration"),
                    opt("management-address", "LLDP management address"),
                    opt("port-id-subtype", "Port ID TLV subtype"),
                    opt("transmit-delay", "Transmit delay (seconds)"),
                ];
            }
            if rel.len() == 3 && rel[2] == "interface" {
                return all_and_phys_ifs(dev);
            }
            if rel.len() == 4 && rel[2] == "interface" {
                return vec![opt("disable", "Disable LLDP on this interface")];
            }
        }
        "igmp-snooping" => {
            if rel.len() == 2 {
                return vec![opt("vlan", "VLAN options")];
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
            if rel.len() == 4 && rel[2] == "vlan" {
                return vec![
                    opt("disable", "Disable IGMP snooping on VLAN"),
                    opt("immediate-leave", "Enable IGMP immediate leave"),
                    opt("proxy", "Enable IGMP snooping proxy"),
                ];
            }
        }
        "dot1x" => {
            if rel.len() == 2 {
                return vec![
                    opt("authenticator", "802.1X authenticator options"),
                    opt("traceoptions", "Trace options for 802.1X"),
                ];
            }
            if rel.len() == 3 && rel[2] == "authenticator" {
                return vec![
                    opt("authentication-profile-name", "Access profile name"),
                    opt("interface", "802.1X interface options"),
                ];
            }
            if rel.len() == 4 && rel[2] == "authenticator" && rel[3] == "interface" {
                return all_and_phys_ifs(dev);
            }
        }
        "rip" | "bgp" | "isis" | "ospf" | "ldp" | "mpls" => {
            return vec![
                opt("<name>", "Protocol configuration block (area/group/interface/export)"),
            ];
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
    Vec::new()
}

fn policy_options_candidates(rel: &[String]) -> Vec<(String, String)> {
    if rel.len() == 1 {
        return vec![
            opt("policy-statement", "Named routing policy statement"),
            opt("prefix-list", "Named IPv4 prefix list"),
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
            opt("route-distinguisher", "VRF route distinguisher (e.g. 65000:1)"),
            opt("routing-options", "Instance-scoped static routes"),
            opt("vrf-target", "Route target community (target:AS:VAL)"),
        ];
    }
    Vec::new()
}

fn security_candidates(rel: &[String]) -> Vec<(String, String)> {
    if rel.len() == 1 {
        return vec![opt("nat", "Network Address Translation")];
    }
    if rel.len() == 2 && rel[1] == "nat" {
        return vec![
            opt("source", "Source NAT rulesets"),
            opt("static", "Static 1:1 NAT rulesets"),
        ];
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
    Vec::new()
}

fn chassis_candidates(rel: &[String]) -> Vec<(String, String)> {
    if rel.len() == 1 {
        return vec![
            opt("aggregated-devices", "Aggregated devices configuration"),
            opt("alarm", "Global alarm settings"),
            opt("auto-image-upgrade", "Auto image upgrade using DHCP"),
        ];
    }
    if rel.len() == 2 && rel[1] == "aggregated-devices" {
        return vec![opt("ethernet", "Aggregated device options for Ethernet")];
    }
    if rel.len() == 3 && rel[1] == "aggregated-devices" && rel[2] == "ethernet" {
        return vec![
            opt("device-count", "Number of aggregated Ethernet devices (1..32)"),
            opt("lacp", "Global Link Aggregation Control Protocol configuration"),
        ];
    }
    if rel.len() == 4
        && rel[1] == "aggregated-devices"
        && rel[2] == "ethernet"
        && rel[3] == "device-count"
    {
        return vec![opt("<1..32>", "Number of ae interfaces")];
    }
    if rel.len() == 2 && rel[1] == "alarm" {
        return vec![opt("management-ethernet", "Management Ethernet alarm settings")];
    }
    if rel.len() == 3 && rel[1] == "alarm" && rel[2] == "management-ethernet" {
        return vec![opt("link-down", "Management Ethernet link down alarm")];
    }
    if rel.len() == 4 && rel[1] == "alarm" && rel[2] == "management-ethernet" && rel[3] == "link-down" {
        return vec![
            opt("ignore", "Ignore link down alarm"),
            opt("red", "Major (red) alarm"),
            opt("yellow", "Minor (yellow) alarm"),
        ];
    }
    Vec::new()
}

fn poe_candidates(dev: &Device, rel: &[String]) -> Vec<(String, String)> {
    if rel.len() == 1 {
        return vec![
            opt("guard-band", "Guard band for PoE (0..19 watts)"),
            opt("interface", "Interface configuration"),
            opt("management", "PoE management mode"),
        ];
    }
    if rel.len() == 2 && rel[1] == "interface" {
        return all_and_phys_ifs(dev);
    }
    if rel.len() == 3 && rel[1] == "interface" {
        return vec![
            opt("disable", "Disable PoE on interface"),
            opt("maximum-power", "Maximum PoE power (watts)"),
            opt("priority", "PoE priority (high | low)"),
        ];
    }
    if rel.len() == 2 && rel[1] == "management" {
        return vec![
            opt("class", "Class-based PoE power management"),
            opt("static", "Static PoE power management"),
        ];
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
