use crate::junos::cli::resolve_command_name;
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
            opt("xml", "Show configuration as XML"),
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
            opt("file", "Perform file operations"),
            opt("help", "Provide help information"),
            opt("ping", "Ping remote target"),
            opt("quit", "Exit the management session"),
            opt("request", "Make system-level requests"),
            opt("set", "Set CLI properties, date/time, craft interface message"),
            opt("show", "Show system information"),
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
                    opt("ipv6", "Clear IP version 6 information"),
                    opt("lldp", "Clear Link Layer Discovery Protocol information"),
                ];
                if is_switch {
                    v.push(opt("dot1x", "Clear 802.1X session"));
                    v.push(opt("ethernet-switching", "Clear ethernet switching information"));
                }
                if dev.kind.is_l3_capable() {
                    v.extend([
                        opt("bgp", "Clear Border Gateway Protocol information"),
                        opt("dhcp", "Clear DHCP information"),
                        opt("firewall", "Clear firewall counters"),
                        opt("ospf", "Clear Open Shortest Path First information"),
                        opt("security", "Clear security information"),
                    ]);
                }
                v.sort_by(|a, b| a.0.cmp(&b.0));
                v.dedup_by(|a, b| a.0 == b.0);
                return v;
            }
            let sub = tokens.get(1).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
            if depth == 2 && matches_prefix(&sub, "arp") {
                return vec![
                    opt("[Enter]", "Execute this command"),
                    opt("all", "Clear All ARP entries"),
                    opt("hostname", "Name of host"),
                    opt("interface", "Name of the interface"),
                    opt("logical-system", "Name of logical system"),
                    opt("vpn", "Name of VPN routing table"),
                ];
            }
            if depth == 2 && matches_prefix(&sub, "ipv6") {
                return vec![
                    opt("neighbors", "Clear IPv6 neighbor cache information"),
                    opt("router-advertisement", "Clear IPv6 router advertisement information"),
                ];
            }
            if depth == 2 && matches_prefix(&sub, "firewall") {
                let mut v = vec![opt("all", "Clear all firewall counters")];
                for k in dev.firewall_filters.keys() {
                    v.push(opt(k, "Filter name"));
                }
                return v;
            }
            if matches_prefix(&sub, "bgp") {
                if depth == 2 {
                    return vec![
                        opt("damping", "Clear damping information"),
                        opt("neighbor", "Clear BGP neighbor session"),
                        opt("table", "Refresh routes in a routing table"),
                    ];
                }
                if depth == 3 && tokens.get(2).is_some_and(|s| matches_prefix(s, "neighbor")) {
                    let mut v = vec![opt("all", "Clear all BGP neighbors")];
                    for p in &dev.bgp_peers {
                        v.push(opt(&p.peer_ip.to_string(), "BGP neighbor IP"));
                    }
                    return v;
                }
            }
            if matches_prefix(&sub, "ospf") {
                if depth == 2 {
                    return vec![
                        opt("database", "Clear OSPF database entries"),
                        opt("database-protection", "Clear OSPF database protection related state"),
                        opt("io-statistics", "Clear OSPF I/O statistics"),
                        opt("neighbor", "Clear OSPF neighbor session"),
                        opt("overload", "Clear overload bit and rebuild LSAs"),
                        opt("statistics", "Clear OSPF statistics"),
                    ];
                }
                if depth == 3 && tokens.get(2).is_some_and(|s| matches_prefix(s, "neighbor")) {
                    return vec![
                        opt("[Enter]", "Execute this command"),
                        opt("<neighbor>", "Name of neighbor"),
                        opt("all", "Clear all Neighbor"),
                        opt("area", "OSPF area ID"),
                        opt("instance", "Name of OSPF instance"),
                        opt("interface", "Name of logical interface"),
                    ];
                }
            }
            if matches_prefix(&sub, "dot1x") {
                if depth == 2 {
                    return vec![opt("interface", "Clear 802.1X interface sessions")];
                }
                if depth == 3 {
                    return all_and_phys_ifs(dev);
                }
            }
            if matches_prefix(&sub, "dhcp") {
                if depth == 2 {
                    return vec![opt("server", "Clear DHCP server information")];
                }
                if depth == 3 {
                    return vec![opt("binding", "Clear DHCP server bindings")];
                }
            }
            if matches_prefix(&sub, "security") {
                if depth == 2 {
                    return vec![
                        opt("alarms", "Clear (acknowledge) security alarms"),
                        opt("flow", "Clear flow information"),
                        opt("ike", "Clear IKE information"),
                        opt("ipsec", "Clear IPSec Security information"),
                        opt("log", "Clear auditable security logs"),
                        opt("nat", "Clear Network Address Translation information"),
                        opt("policies", "Clear security policies information"),
                        opt("screen", "Clear screen services information"),
                    ];
                }
                let s2 = tokens.get(2).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
                if depth == 3 && matches_prefix(&s2, "policies") {
                    return vec![
                        opt("hit-count", "Clear hit count of security policies"),
                        opt("statistics", "Clear security policies statistics"),
                    ];
                }
                if depth == 3 && matches_prefix(&s2, "flow") {
                    return vec![
                        opt("ip-action", "Clear IP action information"),
                        opt("session", "Clear session table"),
                        opt("statistics", "Clear flow statistics"),
                    ];
                }
                if depth == 3 && matches_prefix(&s2, "nat") {
                    return vec![
                        opt("incoming-table", "Clear incoming table information"),
                        opt("source", "Clear source NAT information"),
                        opt("statistics", "Clear NAT statistics"),
                    ];
                }
                if depth == 3 && matches_prefix(&s2, "ike") {
                    return vec![
                        opt("respond-bad-spi-count", "Clear IKE bad SPI count"),
                        opt("security-associations", "Clear IKE security associations"),
                    ];
                }
                if depth == 3 && matches_prefix(&s2, "ipsec") {
                    return vec![
                        opt("security-associations", "Clear IPSec dynamic security associations"),
                        opt("statistics", "Clear IPSec statistics"),
                        opt("tunnel-events-statistics", "Clear IPSec tunnel event statistics"),
                    ];
                }
                if depth == 3 && matches_prefix(&s2, "screen") {
                    return vec![opt(
                        "statistics",
                        "Clear screen attack statistics information",
                    )];
                }
                if depth == 4
                    && matches_prefix(&s2, "screen")
                    && tokens.get(3).is_some_and(|s| matches_prefix(s, "statistics"))
                {
                    return vec![opt("[Enter]", "Execute this command")];
                }
            }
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
                return vec![
                    opt("interface-set", "Clear interface-set statistics"),
                    opt("interval", "Clear interface interval statistics"),
                    opt("mac-database", "Clear MAC database on interface"),
                    opt("statistics", "Clear interface statistics"),
                    opt("transport", "Clear transport layer statistics"),
                ];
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
        "file" => {
            if depth == 1 {
                return vec![
                    opt("delete", "Delete files from the system"),
                    opt("list", "List file information"),
                    opt("show", "Show file contents"),
                ];
            }
            let sub = tokens.get(1).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
            if depth == 2 && (matches_prefix(&sub, "show") || matches_prefix(&sub, "delete")) {
                let mut v = Vec::new();
                if let Some(j) = &dev.junos {
                    for f in j.saved_files.keys() {
                        v.push(opt(f, "Saved configuration file"));
                    }
                }
                v.push(opt("<filename>", "Filename"));
                return v;
            }
            Vec::new()
        }
        "test" => {
            if depth == 1 {
                return vec![
                    opt("configuration", "Check correctness of configuration file"),
                    opt("policy", "Import and export policy evaluation"),
                ];
            }
            if depth == 2 && tokens.get(1).is_some_and(|s| matches_prefix(s, "policy")) {
                let mut v: Vec<_> = dev
                    .policy_options
                    .statements
                    .keys()
                    .map(|p| opt(p, "Policy name"))
                    .collect();
                v.push(opt("<policy-name>", "Routing policy name"));
                return v;
            }
            if depth == 3 && tokens.get(1).is_some_and(|s| matches_prefix(s, "policy")) {
                return vec![opt("<prefix>", "IPv4 prefix/len to test against policy")];
            }
            Vec::new()
        }
        "request" => {
            if depth == 1 {
                let mut v = vec![opt("system", "Perform system-level operations")];
                if dev.kind.is_l3_capable() {
                    v.insert(0, opt("security", "Request security operation"));
                }
                return v;
            }
            let sub1 = tokens.get(1).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
            if depth == 2 && matches_prefix(&sub1, "security") {
                return vec![
                    opt("idp", "Perform IDP policy operations"),
                    opt("ike", "IKE operations"),
                    opt("internal-security-association", "Re-establish internal security associations"),
                    opt("pki", "Manage public-key infrastructure certificates"),
                    opt("ssh", "Perform SSH operation"),
                    opt("user-identification", "Local user authentication table operations"),
                    opt("utm", "Perform UTM operations"),
                ];
            }
            if depth == 3 && matches_prefix(&sub1, "security") {
                let sub2 = tokens.get(2).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
                if matches_prefix(&sub2, "ike") {
                    return vec![
                        opt("debug-disable", "Disable ike debug"),
                        opt("debug-enable", "Enable ike debug"),
                        opt("re-initiate", "Re-initiate IKE security associations"),
                    ];
                }
                if matches_prefix(&sub2, "pki") {
                    return vec![
                        opt("ca-certificate", "Perform operations on certificate-authority certificates"),
                        opt("crl", "Perform operations on certificate revocation list"),
                        opt("generate-certificate-request", "Generate the certificate request in PKCS-10 format"),
                        opt("generate-key-pair", "Generate RSA, DSA or ECDSA private and public key pair"),
                        opt("key-pair", "Manage PKI key pair"),
                        opt("local-certificate", "Manage local certificates"),
                        opt("verify-integrity-status", "Check the integrity of PKI files (in CC mode)"),
                    ];
                }
            }
            if depth == 2 && matches_prefix(&sub1, "system") {
                return vec![
                    opt("configuration", "Request operation on system configuration"),
                    opt("reboot", "Reboot the system"),
                ];
            }
            if depth == 3
                && matches_prefix(&sub1, "system")
                && tokens
                    .get(2)
                    .is_some_and(|s| matches_prefix(s, "configuration"))
            {
                return vec![opt("rescue", "Request operation on system rescue configuration")];
            }
            if depth == 4
                && matches_prefix(&sub1, "system")
                && tokens.get(3).is_some_and(|s| matches_prefix(s, "rescue"))
            {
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
            let used = &tokens[2..depth.min(tokens.len())];
            let has_flag = |name: &str| used.iter().any(|t| matches_prefix(&t.to_ascii_lowercase(), name));
            let mut opts = vec![opt("[Enter]", "Execute ping")];
            if !has_flag("count") {
                opts.push(opt("count", "Number of ping requests to send (1..20 packets)"));
            }
            if !has_flag("rapid") {
                opts.push(opt("rapid", "Send requests rapidly (default count of 5)"));
            }
            if !has_flag("size") {
                opts.push(opt("size", "Size of request packets (0..65468 bytes)"));
            }
            if !has_flag("source") {
                opts.push(opt("source", "Source address of echo request"));
            }
            if !has_flag("ttl") {
                opts.push(opt("ttl", "IP time-to-live value (hops)"));
            }
            if dev.kind.is_l3_capable() && !has_flag("routing-instance") {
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
            let used = &tokens[2..depth.min(tokens.len())];
            let has_flag = |name: &str| used.iter().any(|t| matches_prefix(&t.to_ascii_lowercase(), name));
            let mut opts = vec![opt("[Enter]", "Execute traceroute")];
            if !has_flag("no-resolve") {
                opts.push(opt("no-resolve", "Don't attempt to print addresses symbolically"));
            }
            if !has_flag("source") {
                opts.push(opt("source", "Source address to use in outgoing traceroute packets"));
            }
            if !has_flag("ttl") {
                opts.push(opt("ttl", "IP maximum time-to-live value"));
            }
            if dev.kind.is_l3_capable() && !has_flag("routing-instance") {
                opts.push(opt("routing-instance", "Name of routing instance for traceroute attempt"));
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
            if depth == 2 && matches_prefix(&sub, "exclusive") {
                return vec![
                    opt("[Enter]", "Execute this command"),
                    opt("batch", "Work in batch mode (commit happens in batch)"),
                    opt("dynamic", "Work in dynamic database"),
                    opt(
                        "private",
                        "Work in private database (other's changes do not show)",
                    ),
                ];
            }
            if depth == 2 && matches_prefix(&sub, "private") {
                return vec![
                    opt("[Enter]", "Execute this command"),
                    opt(
                        "exclusive",
                        "Obtain exclusive lock (other users cannot make changes)",
                    ),
                ];
            }
            if depth == 2 && (matches_prefix(&sub, "batch") || matches_prefix(&sub, "dynamic")) {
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
                opt("bgp", "Show Border Gateway Protocol information"),
                opt("dhcp", "Show Dynamic Host Configuration Protocol information"),
                opt("dot1x", "Show 802.1X information"),
                opt("firewall", "Show firewall information"),
                opt("ipv6", "Show IP version 6 information"),
                opt("isis", "Show Intermediate System-to-Intermediate System information"),
                opt("ldp", "Show Label Distribution Protocol information"),
                opt("log", "Show contents of log file"),
                opt("mpls", "Show mpls information"),
                opt("ospf", "Show Open Shortest Path First information"),
                opt("policy", "Show policy information"),
                opt("rip", "Show Routing Information Protocol information"),
                opt("security", "Show security information"),
                opt("vrrp", "Show Virtual Router Redundancy Protocol information"),
            ]);
        }
        if is_switch {
            v.push(opt("dot1x", "Show 802.1X information"));
            v.push(opt("ethernet-switching", "Show ethernet switching information"));
            v.push(opt("ipv6", "Show IP version 6 information"));
            v.push(opt("log", "Show contents of log file"));
            v.push(opt("spanning-tree", "Show Spanning Tree Protocol information"));
            v.push(opt("vlans", "Show VLANs information"));
            if is_legacy {
                v.push(opt("poe", "Show power-over-ethernet information"));
            }
        }
        v.sort_by(|a, b| a.0.cmp(&b.0));
        v.dedup_by(|a, b| a.0 == b.0);
        v
    };

    if depth == 1 {
        return show_top();
    }

    let sub = tokens.get(1).map(|s| s.to_ascii_lowercase()).unwrap_or_default();

    if matches_prefix(&sub, "configuration") {
        let rel: Vec<String> = tokens[2..depth.min(tokens.len())].to_vec();
        let mut v = config_hierarchy_candidates(dev, &rel);
        if depth == 2 {
            v.insert(0, opt("[Enter]", "Execute this command"));
        }
        return v;
    }

    if matches_prefix(&sub, "interfaces") {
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
            let _ = is_legacy;
            return v;
        }
        if depth == 3 {
            let sub2 = tokens.get(2).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
            let matched_modes: Vec<_> = IF_MODES
                .iter()
                .filter(|m| matches_prefix(&sub2, m))
                .collect();
            if matched_modes.len() == 1 || IF_MODES.contains(&sub2.as_str()) {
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
        let prev = tokens
            .get(depth.saturating_sub(1))
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();
        if depth >= 3 {
            if matches_prefix(&prev, "protocol") {
                return vec![
                    opt("bgp", "Border Gateway Protocol"),
                    opt("direct", "Directly connected networks"),
                    opt("isis", "Intermediate System-to-Intermediate System"),
                    opt("ldp", "Label Distribution Protocol"),
                    opt("local", "Local interface addresses"),
                    opt("ospf", "Open Shortest Path First"),
                    opt("rip", "Routing Information Protocol"),
                    opt("static", "Static routes"),
                ];
            }
            if matches_prefix(&prev, "table") {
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
            if matches_prefix(&prev, "instance") {
                return dev
                    .routing_instances
                    .keys()
                    .map(|ri| opt(ri, "Routing instance name"))
                    .collect();
            }
        }
        let used = &tokens[2..depth.min(tokens.len())];
        let has_flag = |name: &str| used.iter().any(|t| matches_prefix(&t.to_ascii_lowercase(), name));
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
        if !has_flag("instance") && !has_flag("table") {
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
    if matches_prefix(&sub, "ipv6") && depth == 2 {
        return vec![opt("neighbors", "Show IPv6 neighbor cache information")];
    }
    if matches_prefix(&sub, "dot1x") {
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
    if matches_prefix(&sub, "dhcp") && is_l3 {
        if depth == 2 {
            return vec![
                opt("relay", "Show DHCP relay information"),
                opt("server", "Show DHCP server information"),
            ];
        }
        if depth == 3 && tokens.get(2).is_some_and(|s| matches_prefix(s, "server")) {
            return vec![
                opt("[Enter]", "Show DHCP server pools"),
                opt("binding", "Show DHCP server address bindings"),
            ];
        }
    }
    if matches_prefix(&sub, "policy") && is_l3 && depth == 2 {
        let mut v = vec![opt("[Enter]", "Show all policy statements")];
        for pname in dev.policy_options.statements.keys() {
            v.push(opt(pname, "Policy name"));
        }
        return v;
    }
    if matches_prefix(&sub, "log") && depth == 2 {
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
    if matches_prefix(&sub, "security") && is_l3 {
        return show_security_candidates(dev, tokens, depth);
    }
    if matches_prefix(&sub, "ospf") && is_l3 && depth == 2 {
        return vec![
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
    }
    if matches_prefix(&sub, "bgp") && is_l3 {
        if depth == 2 {
            return vec![
                opt("bmp", "Show BGP monitoring protocol information"),
                opt("group", "Show BGP peer group information"),
                opt("neighbor", "Show BGP neighbor details"),
                opt("replication", "Show BGP replication state"),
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
    }
    if matches_prefix(&sub, "rip") && is_l3 && depth == 2 {
        return vec![
            opt("general-statistics", "Show RIP general statistics"),
            opt("neighbor", "Show RIP neighbor information"),
            opt("statistics", "Show RIP statistics"),
        ];
    }
    if matches_prefix(&sub, "vrrp") && is_l3 && depth == 2 {
        return vec![
            opt("[Enter]", "Execute this command"),
            opt("brief", "Display brief output"),
            opt("detail", "Display detailed output"),
            opt("extensive", "Display extensive output"),
            opt("interface", "Display VRRP information for interface"),
            opt("nsr", "Display VRRP NSR status"),
            opt("summary", "Display summary output"),
            opt("track", "Display VRRP tracking information"),
        ];
    }
    if matches_prefix(&sub, "firewall") && is_l3 {
        if depth == 2 {
            return vec![
                opt("[Enter]", "Execute this command"),
                opt("application", "Show firewall application counters"),
                opt("counter", "Show specific firewall counter"),
                opt("filter", "Show specific firewall filter"),
                opt("log", "Show firewall packet log"),
                opt("prefix-action-stats", "Show prefix action statistics"),
                opt("terse", "Display terse output"),
            ];
        }
        if depth == 3
            && tokens
                .get(2)
                .is_some_and(|s| matches_prefix(s, "filter") || matches_prefix(s, "counter"))
        {
            return dev
                .firewall_filters
                .keys()
                .map(|k| opt(k, "Configured firewall filter"))
                .collect();
        }
    }
    if matches_prefix(&sub, "ldp") && is_l3 && depth == 2 {
        return vec![
            opt("database", "Show LDP label bindings"),
            opt("interface", "Show LDP interface information"),
            opt("neighbor", "Show LDP neighbors"),
            opt("overview", "Show LDP overview information"),
            opt("route", "Show LDP routing information"),
            opt("session", "Show LDP sessions"),
            opt("statistics", "Show LDP statistics"),
        ];
    }
    if matches_prefix(&sub, "mpls") && is_l3 && depth == 2 {
        return vec![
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
    }
    if matches_prefix(&sub, "lacp") && depth == 2 {
        return vec![
            opt("interfaces", "Show LACP member interfaces"),
            opt("statistics", "Show LACP protocol statistics"),
            opt("timeouts", "Show LACP timeout state"),
        ];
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
            opt("routing-engine", "Show Routing Engine status"),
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
                opt("processes", "Show system process table"),
                opt("rollback", "Show rolled back configuration"),
                opt("services", "Show service applications information"),
                opt("storage", "Show local storage data"),
                opt("uptime", "Show time since system and processes started"),
                opt("users", "Show users who are currently logged in"),
            ];
        }
        if depth == 3 && tokens.get(2).is_some_and(|s| matches_prefix(s, "services")) {
            return vec![opt("dhcp", "Show DHCP server information")];
        }
        if depth == 4
            && tokens.get(2).is_some_and(|s| matches_prefix(s, "services"))
            && tokens.get(3).is_some_and(|s| matches_prefix(s, "dhcp"))
        {
            return vec![opt("binding", "Show DHCP server bindings")];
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
                let mut v = Vec::new();
                if matches_prefix(&sub, "set") {
                    v.push(opt("relative", "Execute set of commands relative to current edit point"));
                    v.push(opt("terminal", "Use login terminal"));
                } else if matches_prefix(&sub, "merge") || matches_prefix(&sub, "override") {
                    v.push(opt("terminal", "Use login terminal"));
                }
                if !v.is_empty() {
                    if let Some(j) = &dev.junos {
                        for f in j.saved_files.keys() {
                            v.push(opt(f, "Saved configuration file"));
                        }
                    }
                    v.push(opt("<filename>", "Saved configuration filename"));
                    return v;
                }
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
        | "annotate" | "protect" | "unprotect" => {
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
            let has_enter = cands.iter().any(|(k, _)| k == "[Enter]");
            let needs_enter = match resolved {
                "show" => true,
                "activate" | "deactivate" | "delete" | "protect" | "unprotect" => !rel.is_empty(),
                "edit" => !arg_slice.is_empty(),
                "set" => !arg_slice.is_empty() && cands.is_empty(),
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
                opt("applications", "Define applications by protocol characteristics"),
                opt("firewall", "Stateless firewall filter configuration"),
                opt("forwarding-options", "Forwarding and DHCP relay options"),
                opt("groups", "Configuration groups"),
                opt("policy-options", "Routing policy configuration"),
                opt("routing-instances", "Virtual router and VRF instances"),
                opt("security", "Security zones, policies, NAT, flow, screen, IKE/IPsec"),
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
        "routing-options" => routing_options_candidates(dev, rel),
        "firewall" if is_l3 => firewall_candidates(rel),
        "policy-options" if is_l3 => policy_options_candidates(dev, rel),
        "routing-instances" if is_l3 => routing_instances_candidates(dev, rel),
        "security" if is_l3 => security_candidates(dev, rel),
        "applications" if is_l3 => applications_candidates(dev, rel),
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
            } else if rel.len() == 3 && rel[2] == "dns" {
                vec![
                    opt("dns-proxy", "DNS proxy configuration"),
                    opt("forwarders", "DNS forwarder configuration"),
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
        } else if is_l3 {
            ifs.push(opt("st0", "Secure Tunnel interface"));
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
            if if_name != "st0" {
                opts.push(opt("flexible-vlan-tagging", "Support 802.1Q flexible VLAN tagging"));
                opts.push(opt("gigether-options", "Gigabit Ethernet interface options"));
                opts.push(opt("mac", "Hardware MAC address"));
            }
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
        if !is_svi && if_name != "lo0" {
            opts.push(opt("arp-resp", "ARP response mode"));
            opts.push(opt("proxy-arp", "Enable proxy ARP on logical interface"));
        }
        if !is_svi && if_name != "st0" && if_name != "lo0" {
            opts.push(opt("vlan-id", "Virtual LAN identifier"));
        }
        opts.sort_by(|a, b| a.0.cmp(&b.0));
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
                    opt("external-preference", "Preference of OSPF external routes"),
                    opt("import", "Import policy name"),
                    opt("preference", "Preference of OSPF internal routes"),
                    opt("reference-bandwidth", "Bandwidth for calculating default interface metric"),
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
                    opt("export", "Export policy name"),
                    opt("family", "Protocol family for BGP"),
                    opt("group", "BGP peer group"),
                    opt("import", "Import policy name"),
                    opt("local-address", "Local BGP session source IP"),
                    opt("local-as", "Autonomous system number"),
                    opt("peer-as", "Autonomous system number in plain number"),
                ];
            }
            if rel.len() == 3 && rel[2] == "group" {
                return vec![opt("<group-name>", "BGP peer group name")];
            }
            if rel.len() == 4 && rel[2] == "group" {
                return vec![
                    opt("as-override", "Override peer AS with local AS"),
                    opt("cluster", "Route reflector cluster ID"),
                    opt("export", "Export policy name"),
                    opt("family", "Protocol family for BGP group"),
                    opt("import", "Import policy name"),
                    opt("local-address", "Local BGP session source IP"),
                    opt("local-as", "Local AS override"),
                    opt("loops", "Allow local AS loops in AS path"),
                    opt("multihop", "Configure eBGP multihop"),
                    opt("multipath", "Allow BGP ECMP multipath"),
                    opt("neighbor", "BGP neighbor IPv4 address"),
                    opt("peer-as", "Peer autonomous system"),
                    opt("type", "Peer type (internal | external)"),
                ];
            }
            if rel.len() == 5 && rel[2] == "group" && rel[4] == "family" {
                return vec![
                    opt("evpn", "EVPN NLRI"),
                    opt("inet", "IPv4 NLRI"),
                    opt("inet-vpn", "L3VPN IPv4 NLRI"),
                ];
            }
            if rel.len() == 6 && rel[2] == "group" && rel[4] == "family" && rel[5] == "evpn" {
                return vec![opt("signaling", "Enable EVPN signaling")];
            }
            if rel.len() == 6 && rel[2] == "group" && rel[4] == "family" && rel[5] == "inet" {
                return vec![opt("unicast", "IPv4 unicast")];
            }
            if rel.len() == 5 && rel[2] == "group" && rel[4] == "multipath" {
                return vec![opt("multiple-as", "Allow ECMP across distinct AS paths")];
            }
            if rel.len() == 5 && rel[2] == "group" && rel[4] == "multihop" {
                return vec![
                    opt("no-nexthop-change", "Preserve BGP next-hop over eBGP multihop"),
                    opt("ttl", "Multihop IP TTL value"),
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
                    opt("export", "Export policy name"),
                    opt("interface", "IS-IS enabled interface"),
                    opt("level", "Configure IS-IS level options"),
                    opt("overload", "Set overload bit"),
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
                return vec![
                    opt("group", "RIP group configuration"),
                    opt("import", "Import policy name"),
                    opt("metric-in", "Metric value added to incoming routes"),
                    opt("update-interval", "Interval between periodic updates"),
                ];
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
            opt("interface", "Match direct route source interface"),
            opt("prefix-list", "Match named prefix-list"),
            opt("protocol", "Match source protocol (direct | static | ospf | isis | rip | bgp)"),
            opt("route-filter", "Match prefix range"),
        ];
    }
    if rel.last().is_some_and(|s| s == "then") {
        return vec![
            opt("accept", "Accept matching route"),
            opt("load-balance", "Configure forwarding-table load-balance"),
            opt("local-preference", "Set BGP local preference"),
            opt("metric", "Set IGP/MED metric"),
            opt("next-hop", "Override next-hop (self)"),
            opt("reject", "Reject matching route"),
        ];
    }
    if rel.last().is_some_and(|s| s == "load-balance") {
        return vec![opt("per-packet", "Per-flow ECMP load balancing")];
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
    if depth == 2 {
        return vec![
            opt("alarms", "Show active security alarm information"),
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
    }
    let s2 = tokens.get(2).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
    if matches_prefix(&s2, "log") {
        let prev = tokens
            .get(depth.saturating_sub(1))
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();
        if matches_prefix(&prev, "policy-name") {
            let mut v: Vec<_> = dev
                .security
                .policies
                .iter()
                .chain(dev.security.global_policies.iter())
                .map(|p| opt(&p.name, "Policy name"))
                .collect();
            v.push(opt("<policy-name>", "Policy name filter"));
            return v;
        }
        if matches_prefix(&prev, "source-address") || matches_prefix(&prev, "destination-address") {
            return vec![opt("<ip-address>", "IP address or prefix filter")];
        }
        if matches_prefix(&prev, "protocol") {
            return security_protocol_candidates();
        }
        let used = &tokens[3..depth.min(tokens.len())];
        let has_flag = |name: &str| used.iter().any(|t| matches_prefix(&t.to_ascii_lowercase(), name));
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
    if matches_prefix(&s2, "zones") {
        if depth == 3 {
            let mut v = vec![
                opt("[Enter]", "Execute this command"),
                opt("detail", "Display detailed output (default)"),
                opt("terse", "Display terse output"),
                opt("type", "Show zones of given type"),
            ];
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
        if depth == 4 && matches_prefix(&prev, "type") {
            return vec![
                opt("functional", "Functional zones"),
                opt("security", "Security zones"),
            ];
        }
        return Vec::new();
    }
    if matches_prefix(&s2, "policies") {
        let prev = tokens
            .get(depth.saturating_sub(1))
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();
        if depth >= 4 && (matches_prefix(&prev, "from-zone") || matches_prefix(&prev, "to-zone")) {
            let mut v: Vec<_> = dev.security.zones.keys().map(|z| opt(z, "Zone name")).collect();
            v.push(opt("<zone-name>", "Security zone name"));
            return v;
        }
        if depth >= 4 && matches_prefix(&prev, "policy-name") {
            let mut v: Vec<_> = dev
                .security
                .policies
                .iter()
                .chain(dev.security.global_policies.iter())
                .map(|p| opt(&p.name, "Policy name"))
                .collect();
            v.push(opt("<policy-name>", "Security policy name"));
            return v;
        }
        let used = &tokens[3..depth.min(tokens.len())];
        let has_flag = |name: &str| used.iter().any(|t| matches_prefix(&t.to_ascii_lowercase(), name));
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
    if matches_prefix(&s2, "match-policies") {
        let prev = tokens
            .get(depth.saturating_sub(1))
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();
        if depth >= 4 {
            if matches_prefix(&prev, "from-zone") || matches_prefix(&prev, "to-zone") {
                return zone_name_options(dev);
            }
            if matches_prefix(&prev, "protocol") {
                return security_protocol_candidates();
            }
            if matches_prefix(&prev, "source-ip") || matches_prefix(&prev, "destination-ip") {
                return vec![opt("<ip-address>", "IPv4 address")];
            }
            if matches_prefix(&prev, "source-port") || matches_prefix(&prev, "destination-port") {
                return vec![opt("<1..65535>", "TCP/UDP port number")];
            }
        }
        let used = &tokens[3..depth.min(tokens.len())];
        let has_flag = |name: &str| used.iter().any(|t| matches_prefix(&t.to_ascii_lowercase(), name));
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
    if matches_prefix(&s2, "flow") {
        if depth == 3 {
            return vec![
                opt("session", "Show session table"),
                opt("statistics", "Show flow statistics"),
                opt("status", "Show flow status"),
            ];
        }
        if depth >= 4 && tokens.get(3).is_some_and(|s| matches_prefix(s, "session")) {
            let prev = tokens
                .get(depth.saturating_sub(1))
                .map(|s| s.to_ascii_lowercase())
                .unwrap_or_default();
            if depth >= 5 && matches_prefix(&prev, "protocol") {
                return security_protocol_candidates();
            }
            if depth >= 5
                && (matches_prefix(&prev, "source-prefix")
                    || matches_prefix(&prev, "destination-prefix"))
            {
                return vec![opt("<prefix/len>", "IPv4 prefix or address")];
            }
            let used = &tokens[4..depth.min(tokens.len())];
            let has_flag = |name: &str| used.iter().any(|t| matches_prefix(&t.to_ascii_lowercase(), name));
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
    }
    if matches_prefix(&s2, "nat") {
        if depth == 3 {
            return vec![
                opt("destination", "Show destination NAT information"),
                opt("interface-nat-ports", "Show interface NAT port allocation"),
                opt("resource-usage", "Show NAT resource usage"),
                opt("source", "Show source NAT information"),
                opt("static", "Show static NAT information"),
            ];
        }
        let s3 = tokens.get(3).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
        let Ok(nat_sub) = resolve_command_name(
            &s3,
            &[
                "destination",
                "interface-nat-ports",
                "resource-usage",
                "source",
                "static",
            ],
        ) else {
            return Vec::new();
        };
        if depth == 4 {
            return match nat_sub {
                "interface-nat-ports" => vec![opt("[Enter]", "Execute this command")],
                "resource-usage" => vec![
                    opt("source-pool", "Show source pool resource usage information"),
                ],
                "static" => vec![opt("rule", "Show static NAT rule information")],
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
                "static" if matches_prefix(&s4, "rule") => vec![
                    opt("<rule-name>", "Static NAT rule name"),
                    opt("all", "Display all static NAT rule information"),
                ],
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
    if matches_prefix(&s2, "screen") && depth == 3 {
        return vec![
            opt("ids-option", "Show status of screen object"),
            opt("statistics", "Show screen attack statistics information"),
            opt("status", "Show screen data"),
        ];
    }
    if matches_prefix(&s2, "ike") && depth == 3 {
        return vec![
            opt("active-peer", "Show IKE active peers"),
            opt("debug-status", "Show current enabled IKE debug information"),
            opt("pre-shared-key", "Show IKE pre-shared key information"),
            opt("security-associations", "Show IKE security association information"),
        ];
    }
    if matches_prefix(&s2, "ipsec") && depth == 3 {
        return vec![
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
        return vec![opt("<name>", "Application or application-set name")];
    }
    if rel[1] == "application" {
        if rel.len() == 3 {
            return vec![
                opt("description", "Text description of application"),
                opt("destination-port", "Match TCP/UDP destination port"),
                opt("icmp-type", "Match ICMP message type"),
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
                opt("icmp-type", "Match ICMP message type"),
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
            opt("flow", "FLOW configuration"),
            opt("ike", "IKE configuration"),
            opt("ipsec", "IPSec configuration"),
            opt("nat", "Configure Network Address Translation"),
            opt("policies", "Configure Network Security Policies"),
            opt("screen", "Configure screen feature"),
            opt("zones", "Zone configuration"),
        ];
    }
    match rel[1].as_str() {
        "zones" => {
            if rel.len() == 2 {
                return vec![opt("security-zone", "Security zones")];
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
                return zone_name_options(dev);
            }
            if rel.len() == 6 && rel[2] == "from-zone" && rel[4] == "to-zone" {
                return vec![opt("policy", "Define a security policy")];
            }
            if rel.len() == 7 && rel[2] == "from-zone" && rel[6] == "policy" {
                return vec![opt("<policy-name>", "Policy name")];
            }
            if (rel.len() == 8 && rel[2] == "from-zone" && rel[6] == "policy")
                || (rel.len() == 4 && rel[2] == "global" && rel[3] != "policy")
                || (rel.len() == 5 && rel[2] == "global" && rel[3] == "policy")
            {
                return vec![
                    opt("description", "Text description of policy"),
                    opt("match", "Specify security policy match-criteria"),
                    opt("then", "Specify policy action to take when packet match criteria"),
                ];
            }
            if rel.len() == 3 && rel[2] == "global" {
                return vec![opt("policy", "Global security policy")];
            }
            if rel.len() == 4 && rel[2] == "global" && rel[3] == "policy" {
                return vec![opt("<policy-name>", "Global policy name")];
            }
            if rel.last().is_some_and(|s| s == "match") {
                return vec![
                    opt("application", "Port-based application"),
                    opt("destination-address", "Match destination address"),
                    opt("from-zone", "Match source zone (global policy)"),
                    opt("source-address", "Match source address"),
                    opt("to-zone", "Match destination zone (global policy)"),
                ];
            }
            if rel.len() >= 2 && rel[rel.len() - 2] == "match" {
                match rel[rel.len() - 1].as_str() {
                    "source-address" | "destination-address" => {
                        let mut v = vec![
                            opt("[", "Open a set of values"),
                            opt("any", "Any IPv4 or IPv6 address"),
                            opt("any-ipv4", "Any IPv4 address"),
                            opt("any-ipv6", "Any IPv6 address"),
                        ];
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
                        v.push(opt("<address>", "Address from address book"));
                        return v;
                    }
                    "application" => {
                        let mut v = vec![
                            opt("[", "Open a set of values"),
                            opt("any", "Any application"),
                            opt("junos-dns-udp", "Built-in DNS UDP application"),
                            opt("junos-http", "Built-in HTTP application"),
                            opt("junos-https", "Built-in HTTPS application"),
                            opt("junos-icmp-all", "Built-in ICMP all application"),
                            opt("junos-ping", "Built-in ICMP ping application"),
                            opt("junos-ssh", "Built-in SSH application"),
                        ];
                        for a in dev.security.applications.keys() {
                            v.push(opt(a, "Configured application"));
                        }
                        for s in dev.security.application_sets.keys() {
                            v.push(opt(s, "Configured application-set"));
                        }
                        v.push(opt("<application>", "Application or application-set name"));
                        return v;
                    }
                    "from-zone" | "to-zone" => {
                        let mut v = vec![opt("any", "Any security zone")];
                        v.extend(zone_name_options(dev));
                        return v;
                    }
                    _ => {}
                }
            }
            if rel.last().is_some_and(|s| s == "then") {
                return vec![
                    opt("count", "Enable count"),
                    opt("deny", "Deny packets"),
                    opt("log", "Enable log"),
                    opt("permit", "Permit packets"),
                    opt("reject", "Reject packets"),
                ];
            }
            if rel.last().is_some_and(|s| s == "log") {
                return vec![
                    opt("session-close", "Log at session close"),
                    opt("session-init", "Log at session initiation"),
                ];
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
            if rel[2] == "proxy-arp" {
                if rel.len() == 3 {
                    return vec![opt("interface", "Interface with proxy arp configured")];
                }
                if rel.len() == 4 && rel[3] == "interface" {
                    let mut v: Vec<_> = dev
                        .interfaces
                        .keys()
                        .filter(|k| k.contains('.'))
                        .map(|k| opt(k, "Logical interface"))
                        .collect();
                    for iface in dev.interfaces.values().filter(|i| !i.is_logical) {
                        let unit0 = format!("{}.0", iface.name);
                        if !dev.interfaces.contains_key(&unit0) {
                            v.push(opt(&unit0, "Logical interface"));
                        }
                    }
                    return v;
                }
                if rel.len() == 5 && rel[3] == "interface" {
                    return vec![opt("address", "Proxy ARP address")];
                }
                if rel.len() == 6 && rel[3] == "interface" && rel[5] == "address" {
                    return vec![opt("<ip/prefix>", "Proxy ARP IPv4 address/prefix")];
                }
                if rel.len() == 7 && rel[3] == "interface" && rel[5] == "address" {
                    return vec![
                        opt("[Enter]", "Execute this command"),
                        opt("to", "Upper limit of address range"),
                    ];
                }
                if rel.len() == 8 && rel[3] == "interface" && rel[5] == "address" && rel[7] == "to"
                {
                    return vec![opt("<ip/prefix>", "Upper limit IPv4 address/prefix")];
                }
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
                return vec![opt("address", "Translated IP/CIDR")];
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
                    return dev
                        .routing_instances
                        .keys()
                        .map(|k| opt(k, "Routing instance name"))
                        .collect();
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
                    if rel[9] == "prefix" {
                        return vec![opt("<ip/prefix>", "Translated IPv4 prefix")];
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
                            opt("proposals", "Define the set of IKE proposals"),
                        ];
                    }
                    "gateway" => {
                        return vec![
                            opt("address", "Peer gateway IP address"),
                            opt("external-interface", "External interface for IKE negotiations"),
                            opt("ike-policy", "Name of the IKE policy"),
                            opt("local-address", "Local IP address for IKE negotiations"),
                            opt("version", "IKE version (v1-only | v2-only)"),
                        ];
                    }
                    _ => {}
                }
            }
            if rel.len() == 5 {
                match (rel[2].as_str(), rel[4].as_str()) {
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
                            opt("proposals", "Define the set of IPSec proposals"),
                        ];
                    }
                    "vpn" => {
                        return vec![
                            opt("bind-interface", "Bind to tunnel interface (e.g. st0.0)"),
                            opt("ike", "Define an IKE-keyed IPSec vpn"),
                        ];
                    }
                    _ => {}
                }
            }
            if rel.len() == 5 {
                match (rel[2].as_str(), rel[4].as_str()) {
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
                    _ => {}
                }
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
        return vec![opt("<ip/prefix>", "IPv4 CIDR address (e.g. 10.0.1.0/24)")];
    }
    if sub.len() == 2 && sub[0] == "address-set" {
        return vec![
            opt("address", "Address name to add to set"),
            opt("address-set", "Nested address-set name"),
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

fn routing_options_candidates(dev: &Device, rel: &[String]) -> Vec<(String, String)> {
    if rel.len() == 1 {
        return vec![
            opt("autonomous-system", "Local BGP autonomous system number"),
            opt("forwarding-table", "Forwarding table options (ECMP export)"),
            opt("rib", "Routing table options (e.g. inet6.0)"),
            opt("router-id", "Global router ID"),
            opt("static", "Static routes"),
        ];
    }
    if rel.len() == 2 && rel[1] == "forwarding-table" {
        return vec![opt("export", "Forwarding table export policy")];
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
            opt("next-hop", "Next-hop router IP or interface"),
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
        let mut v = vec![opt("<ip-address>", "Next-hop IPv4 address")];
        for k in dev.interfaces.keys() {
            if k.starts_with("st0.") {
                v.push(opt(k, "Next-hop tunnel interface"));
            }
        }
        if !dev.interfaces.contains_key("st0.0") && dev.kind.is_l3_capable() {
            v.push(opt("st0.0", "Secure tunnel interface next-hop"));
        }
        return v;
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
