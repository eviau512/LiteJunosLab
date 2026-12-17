use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::engine::{format_routing_table_filtered, format_routing_table_for};
use crate::junos::cli::{resolve_command_name, syntax_caret, CliOutput, CliSession, PipeStage};
use crate::junos::cli_help::matches_prefix;
use crate::junos::config_tree::{diff_configs, ConfigNode};
use crate::model::{
    Device, DeviceId, DeviceKind, Interface, Ipv4Cidr, Ipv6Cidr, SwitchOsMode, SwitchPortMode,
    Topology,
};
use crate::protocols::stp_lag::parse_bridge_priority;
use crate::protocols::types::{MplsAction, NatKind, RoutingProtocol, StpState};

pub(super) fn execute_show(
    topo: &Topology,
    dev_id: DeviceId,
    session: &CliSession,
    tokens: &[String],
    arg_start: usize,
    stages: Option<&[PipeStage]>,
) -> CliOutput {
    let Some(dev) = topo.devices.get(&dev_id) else {
        return CliOutput::err("error: device not found");
    };
    let args = tokens.get(arg_start..).unwrap_or(&[]);
    if args.is_empty() {
        return CliOutput::err("error: incomplete 'show' command. Try 'show ?' for options.");
    }
    let sub = args[0].to_ascii_lowercase();
    const SHOW_CMDS: &[&str] = &[
        "arp",
        "bgp",
        "chassis",
        "cli",
        "configuration",
        "dhcp",
        "ethernet-switching",
        "firewall",
        "interfaces",
        "isis",
        "lacp",
        "ldp",
        "lldp",
        "mpls",
        "ospf",
        "poe",
        "rip",
        "route",
        "security",
        "spanning-tree",
        "system",
        "version",
        "vlans",
        "vrrp",
    ];
    let resolved = match resolve_command_name(&sub, SHOW_CMDS) {
        Ok(c) => c,
        Err(e) => {
            if e.contains("ambiguous") {
                return CliOutput::err(e);
            }
            return CliOutput::err(syntax_caret(tokens, arg_start, "unknown 'show' argument"));
        }
    };

    match resolved {
        "version" => show_version(dev),
        "cli" => {
            let prompt_line = session
                .custom_prompt
                .as_deref()
                .map(|p| format!("\nCLI prompt set to '{p}'"))
                .unwrap_or_default();
            CliOutput::ok(format!(
                "CLI complete-on-space set to {}\nCLI screen-length set to {}\nCLI screen-width set to {}\nCLI idle-timeout set to {} minutes\nCLI timestamp set to {}{prompt_line}",
                if session.complete_on_space { "on" } else { "off" },
                session.screen_length,
                session.screen_width,
                session.idle_timeout,
                if session.timestamp { "on" } else { "off" },
            ))
        }
        "configuration" => show_configuration(dev, &args[1..], stages),
        "interfaces" => show_interfaces(dev, tokens, arg_start + 1),
        "vlans" => show_vlans(dev, &args[1..]),
        "ethernet-switching" => show_ethernet_switching(dev, tokens, arg_start + 1),
        "spanning-tree" => show_spanning_tree(dev, tokens, arg_start + 1),
        "lldp" => show_lldp(topo, dev, tokens, arg_start + 1),
        "chassis" => show_chassis(dev, tokens, arg_start + 1),
        "poe" => show_poe(dev, tokens, arg_start + 1),
        "arp" => show_arp(dev),
        "route" => show_route(dev, &args[1..]),
        "ospf" => show_ospf(dev, tokens, arg_start + 1),
        "bgp" => show_bgp(dev, tokens, arg_start + 1),
        "isis" => show_isis(dev, tokens, arg_start + 1),
        "rip" => {
            if args.len() > 1 {
                return CliOutput::err(syntax_caret(tokens, arg_start + 1, "unknown 'show rip' argument"));
            }
            show_rip(dev)
        }
        "vrrp" => {
            if args.len() > 1 {
                return CliOutput::err(syntax_caret(tokens, arg_start + 1, "unknown 'show vrrp' argument"));
            }
            show_vrrp(dev)
        }
        "firewall" => {
            if args.len() > 1 {
                return CliOutput::err(syntax_caret(tokens, arg_start + 1, "unknown 'show firewall' argument"));
            }
            show_firewall(dev)
        }
        "lacp" => {
            if args.len() > 1 && !matches_prefix(&args[1].to_ascii_lowercase(), "interfaces") {
                return CliOutput::err(syntax_caret(tokens, arg_start + 1, "unknown 'show lacp' argument"));
            }
            show_lacp(dev)
        }
        "ldp" => show_ldp(dev, &args[1..]),
        "mpls" => show_mpls(dev, tokens, arg_start + 1),
        "security" => {
            if args.len() > 1 && !matches_prefix(&args[1].to_ascii_lowercase(), "nat") {
                return CliOutput::err(syntax_caret(tokens, arg_start + 1, "unknown 'show security' argument"));
            }
            show_security_nat(dev)
        }
        "dhcp" => {
            if args.len() > 1
                && !matches_prefix(&args[1].to_ascii_lowercase(), "server")
                && !matches_prefix(&args[1].to_ascii_lowercase(), "relay")
            {
                return CliOutput::err(syntax_caret(tokens, arg_start + 1, "unknown 'show dhcp' argument"));
            }
            show_dhcp_server(dev)
        }
        "system" => show_system(dev, session, tokens, arg_start + 1, stages),
        _ => CliOutput::err(syntax_caret(tokens, arg_start, "unknown 'show' argument")),
    }
}

fn show_version(dev: &Device) -> CliOutput {
    if dev.kind.is_switch() && dev.os_mode == SwitchOsMode::Legacy {
        let model = match dev.kind {
            DeviceKind::L2Switch => "ex2200-c-12t-2g",
            DeviceKind::L3Switch => "ex3300-24t",
            _ => dev.kind.sku_name(),
        };
        let ver = "12.3R6.6";
        return CliOutput::ok(format!(
            "fpc0:\n\
             --------------------------------------------------------------------------\n\
             Hostname: {}\n\
             Model: {model}\n\
             JUNOS Base OS boot [{ver}]\n\
             JUNOS Base OS Software Suite [{ver}]\n\
             JUNOS Kernel Software Suite [{ver}]\n\
             JUNOS Enterprise Software Suite [{ver}]\n\
             JUNOS Packet Forwarding Engine Enterprise Software Suite [{ver}]\n\
             JUNOS Routing Software Suite [{ver}]\n\
             JUNOS Web Management [{ver}]",
            dev.name
        ));
    }

    let ver = if dev.kind.is_switch() {
        dev.os_mode.junos_version()
    } else {
        "23.4R1.9"
    };
    CliOutput::ok(format!(
        "Hostname: {}\nModel: {} ({})\nJunos: {}\nJUNOS OS Simulator Core [LiteJunosLab]",
        dev.name,
        dev.kind.sku_name(),
        dev.kind.display_name(),
        ver
    ))
}

fn show_configuration(dev: &Device, path: &[String], stages: Option<&[PipeStage]>) -> CliOutput {
    let Some(j) = &dev.junos else {
        return CliOutput::err("error: no Junos configuration on this device");
    };
    if let Some(st) = stages {
        for stage in st {
            if let PipeStage::Compare(rb_idx) = stage {
                let d = match rb_idx {
                    None => {
                        let empty = ConfigNode::default();
                        let a = if path.is_empty() {
                            &j.active
                        } else {
                            j.active.get_path(path).unwrap_or(&empty)
                        };
                        let c = if path.is_empty() {
                            &j.candidate
                        } else {
                            j.candidate.get_path(path).unwrap_or(&empty)
                        };
                        diff_configs(a, c)
                    }
                    Some(0) => String::new(),
                    Some(n) => {
                        let Some(entry) = j.rollbacks.get(*n - 1) else {
                            return CliOutput::err(format!("error: rollback {n} not found"));
                        };
                        diff_configs(&entry.config, &j.active)
                    }
                };
                return CliOutput::ok(if d.is_empty() {
                    "No uncommitted differences".into()
                } else {
                    d
                });
            }
        }
        if st.iter().any(|s| matches!(s, PipeStage::DisplaySet)) {
            let lines = if path.is_empty() {
                j.active.render_set(&[])
            } else if let Some(sub_node) = j.active.get_path(path) {
                sub_node.render_set(path)
            } else {
                Vec::new()
            };
            return CliOutput::ok(lines.join("\n"));
        }
    }
    let text = j.active.render_hierarchical(path);
    if text.is_empty() {
        return CliOutput::ok("## Empty configuration");
    }
    if stages.is_some_and(|st| st.iter().any(|s| matches!(s, PipeStage::DisplayInheritance)))
        && path.is_empty()
    {
        let ver = if dev.kind.is_switch() && dev.os_mode == SwitchOsMode::Legacy {
            "12.3R6.6"
        } else {
            "23.4R1.9"
        };
        return CliOutput::ok(format!("## Last commit: active\nversion {ver};\n{text}"));
    }
    CliOutput::ok(text)
}

fn show_interfaces(dev: &Device, tokens: &[String], arg_start: usize) -> CliOutput {
    let args = tokens.get(arg_start..).unwrap_or(&[]);
    let mut mode = "default";
    let mut filter_if: Option<&str> = None;

    for (idx, arg) in args.iter().enumerate() {
        let low = arg.to_ascii_lowercase();
        if matches_prefix(&low, "terse") {
            mode = "terse";
        } else if matches_prefix(&low, "brief") {
            mode = "brief";
        } else if matches_prefix(&low, "descriptions") {
            mode = "descriptions";
        } else if matches_prefix(&low, "extensive") {
            mode = "extensive";
        } else if matches_prefix(&low, "detail") {
            mode = "detail";
        } else if matches_prefix(&low, "media") {
            mode = "media";
        } else if matches_prefix(&low, "statistics") {
            mode = "detail";
        } else if filter_if.is_none() {
            filter_if = Some(arg.as_str());
        } else {
            return CliOutput::err(syntax_caret(
                tokens,
                arg_start + idx,
                "unknown 'show interfaces' argument",
            ));
        }
    }

    let normalized_filter = filter_if.map(|f| f.split('.').next().unwrap_or(f));
    let has_matching_if = |iface: &Interface| -> bool {
        if let Some(target) = normalized_filter {
            iface.name == target || Some(iface.name.as_str()) == filter_if
        } else {
            true
        }
    };
    if filter_if.is_some() && !dev.interfaces.values().any(has_matching_if) {
        return CliOutput::err("error: interface not found");
    }

    match mode {
        "terse" => {
            let mut out = format!(
                "{:<23} {:<5} {:<4} {:<8} {:<21} {}\n",
                "Interface", "Admin", "Link", "Proto", "Local", "Remote"
            );
            for iface in dev.interfaces.values() {
                if !has_matching_if(iface) {
                    continue;
                }
                let admin = if iface.admin_up { "up" } else { "down" };
                let link = if iface.link_up { "up" } else { "down" };
                let has_explicit_subifs = !iface.is_logical
                    && dev
                        .interfaces
                        .keys()
                        .any(|k| k.starts_with(&format!("{}.", iface.name)));
                let emit_unit_zero = !iface.is_logical
                    && !has_explicit_subifs
                    && !iface.name.starts_with("irb")
                    && !iface.name.starts_with("vlan");
                let (proto, local) = iface_proto_local(iface);
                let mut extra_addrs: Vec<(&'static str, String)> = Vec::new();
                for (cidx, c) in iface.ipv4.iter().enumerate() {
                    if cidx > 0 {
                        extra_addrs.push(("inet", c.to_string()));
                    }
                }
                let skip_first_v6 = iface.ipv4.is_empty() && !iface.ipv6.is_empty();
                for (cidx, c) in iface.ipv6.iter().enumerate() {
                    if !(skip_first_v6 && cidx == 0) {
                        extra_addrs.push(("inet6", c.to_string()));
                    }
                }
                if emit_unit_zero {
                    out.push_str(&format!(
                        "{:<23} {:<5} {:<4}\n",
                        iface.name, admin, link
                    ));
                    out.push_str(&format!(
                        "{:<23} {:<5} {:<4} {:<8} {}\n",
                        format!("{}.0", iface.name),
                        admin,
                        link,
                        proto,
                        local
                    ));
                } else {
                    out.push_str(&format!(
                        "{:<23} {:<5} {:<4} {:<8} {}\n",
                        iface.name, admin, link, proto, local
                    ));
                }
                for (ep, el) in extra_addrs {
                    out.push_str(&format!(
                        "{:<23} {:<5} {:<4} {:<8} {}\n",
                        "", "", "", ep, el
                    ));
                }
            }
            CliOutput::ok(out)
        }
        "descriptions" => {
            let mut out = String::new();
            for iface in dev.interfaces.values() {
                if !has_matching_if(iface) {
                    continue;
                }
                let admin = if iface.admin_up { "up" } else { "down" };
                let link = if iface.link_up { "up" } else { "down" };
                if !iface.description.is_empty() {
                    out.push_str(&format!(
                        "{:<15} {:<5} {:<4} {}\n",
                        iface.name, admin, link, iface.description
                    ));
                }
                if !iface.is_logical && !iface.unit_description.is_empty() {
                    out.push_str(&format!(
                        "{:<15} {:<5} {:<4} {}\n",
                        format!("{}.0", iface.name),
                        admin,
                        link,
                        iface.unit_description
                    ));
                }
            }
            if out.is_empty() {
                return CliOutput::ok("");
            }
            CliOutput::ok(format!(
                "{:<15} {:<5} {:<4} {}\n{}",
                "Interface", "Admin", "Link", "Description", out
            ))
        }
        "brief" | "detail" | "extensive" | "media" | "default" => {
            let mut out = String::new();
            for (idx, iface) in dev.interfaces.values().enumerate() {
                if !has_matching_if(iface) {
                    continue;
                }
                let admin = if iface.admin_up { "Enabled" } else { "Disabled" };
                let link = if iface.link_up { "Up" } else { "Down" };
                let mode_str = format_port_mode(&iface.port_mode);

                if mode == "default" {
                    out.push_str(&format!(
                        "Physical interface: {}, {admin}, Physical link is {link}\n  Current address: {}, Mode: {mode_str}\n  Traffic: rx {} frames, tx {} frames\n",
                        iface.name, iface.mac, iface.rx_frames, iface.tx_frames
                    ));
                    if !iface.description.is_empty() {
                        out.push_str(&format!("  Description: {}\n", iface.description));
                    }
                    for cidr in &iface.ipv4 {
                        out.push_str(&format!("  Protocol inet, Local: {cidr}\n"));
                    }
                    for cidr in &iface.ipv6 {
                        out.push_str(&format!("  Protocol inet6, Local: {cidr}\n"));
                    }
                } else {
                    let if_index = 130 + idx;
                    let snmp_index = 500 + idx;
                    let speed = iface.speed.as_deref().unwrap_or("1000mbps");
                    let duplex = match iface.link_mode.as_deref() {
                        Some(m) if m.eq_ignore_ascii_case("half-duplex") => "Half-Duplex",
                        _ => "Full-Duplex",
                    };
                    out.push_str(&format!(
                        "Physical interface: {}, {admin}, Physical link is {link}\n",
                        iface.name
                    ));
                    if !iface.description.is_empty() {
                        out.push_str(&format!("  Description: {}\n", iface.description));
                    }
                    out.push_str(&format!(
                        "  Interface index: {if_index}, SNMP ifIndex: {snmp_index}\n\
                         \x20 Link-level type: Ethernet, MTU: {}, Speed: {speed}, Duplex: {duplex},\n\
                         \x20 BPDU Error: None, Loopback: Disabled, Flow control: Enabled, Auto-negotiation: Enabled,\n\
                         \x20 Media type: Copper\n\
                         \x20 Current address: {}, Hardware address: {}\n",
                        iface.mtu.unwrap_or(1514), iface.mac, iface.mac
                    ));
                    if mode == "media" || mode == "extensive" || mode == "detail" {
                        out.push_str(&format!(
                            "  Traffic statistics:\n\
                             \x20  Input  bytes  : {:>18}\n\
                             \x20  Output bytes  : {:>18}\n\
                             \x20  Input  packets: {:>18}\n\
                             \x20  Output packets: {:>18}\n",
                            iface.rx_frames * 64,
                            iface.tx_frames * 64,
                            iface.rx_frames,
                            iface.tx_frames
                        ));
                    }
                    if mode == "media" && iface.link_up {
                        out.push_str(
                            "  Autonegotiation information:\n\
                             \x20   Negotiation status: Complete\n\
                             \x20   Link partner:\n\
                             \x20       Link mode: Full-duplex, Link partner Speed: 1000 Mbps\n",
                        );
                    }
                    if mode != "media" {
                        let unit_name = if iface.is_logical {
                            iface.name.clone()
                        } else {
                            format!("{}.0", iface.name)
                        };
                        let proto = if !iface.ipv4.is_empty() {
                            "inet"
                        } else if !iface.ipv6.is_empty() {
                            "inet6"
                        } else {
                            "eth-switch"
                        };
                        out.push_str(&format!(
                            "  Logical interface {unit_name} (Index {}) (SNMP ifIndex {})\n\
                             \x20   Flags: SNMP-Traps 0x4000 Encapsulation: ENET2\n",
                            68 + idx,
                            snmp_index + 1
                        ));
                        if !iface.unit_description.is_empty() {
                            out.push_str(&format!(
                                "    Description: {}\n",
                                iface.unit_description
                            ));
                        }
                        out.push_str(&format!("    Protocol {proto}, Mode: {mode_str}\n"));
                        for cidr in &iface.ipv4 {
                            out.push_str(&format!("      Addresses, Local: {cidr}\n"));
                        }
                        for cidr in &iface.ipv6 {
                            out.push_str(&format!("      Addresses, Local: {cidr}\n"));
                        }
                    }
                }
            }
            if out.is_empty() {
                return CliOutput::err("error: interface not found");
            }
            CliOutput::ok(out)
        }
        _ => CliOutput::err("error: invalid show interfaces option"),
    }
}

fn iface_proto_local(iface: &Interface) -> (&'static str, String) {
    if !iface.ipv4.is_empty() {
        ("inet", iface.ipv4[0].to_string())
    } else if !iface.ipv6.is_empty() {
        ("inet6", iface.ipv6[0].to_string())
    } else if matches!(
        iface.port_mode,
        SwitchPortMode::Access { .. } | SwitchPortMode::Trunk { .. }
    ) {
        ("eth-switch", String::new())
    } else {
        ("", String::new())
    }
}

fn format_port_mode(mode: &SwitchPortMode) -> String {
    match mode {
        SwitchPortMode::Routed => "Routed".to_string(),
        SwitchPortMode::Access { vlan_id } => format!("Access (VLAN {vlan_id})"),
        SwitchPortMode::Trunk {
            allowed_vlans,
            native_vlan,
        } => {
            let vlans: Vec<String> = allowed_vlans.iter().map(|v| v.to_string()).collect();
            let vlist = if vlans.is_empty() {
                "none".to_string()
            } else {
                vlans.join(", ")
            };
            match native_vlan {
                Some(nat) => format!("Trunk (VLANs {vlist}, native {nat})"),
                None => format!("Trunk (VLANs {vlist})"),
            }
        }
    }
}

fn vlan_members(dev: &Device, vlan_id: u16) -> Vec<(String, bool, bool)> {
    // Returns (if_unit, is_active, is_tagged)
    let mut out = Vec::new();
    for iface in dev
        .interfaces
        .values()
        .filter(|i| !i.is_logical || i.name.starts_with("ae"))
    {
        if !iface.is_logical && dev.lag_members.contains_key(&iface.name) {
            continue;
        }
        match &iface.port_mode {
            SwitchPortMode::Access { vlan_id: v } if *v == vlan_id => {
                out.push((format!("{}.0", iface.name), iface.is_up(), false));
            }
            SwitchPortMode::Trunk {
                allowed_vlans,
                native_vlan,
            } if allowed_vlans.contains(&vlan_id) => {
                let tagged = *native_vlan != Some(vlan_id);
                out.push((format!("{}.0", iface.name), iface.is_up(), tagged));
            }
            _ => {}
        }
    }
    out
}

fn show_vlans(dev: &Device, args: &[String]) -> CliOutput {
    if dev.vlans.is_empty() {
        return CliOutput::ok("No VLANs configured.");
    }

    let mut mode = "brief";
    let mut explicit_mode = false;
    let mut target_vlan: Option<&str> = None;

    for arg in args {
        let low = arg.to_ascii_lowercase();
        if matches_prefix(&low, "brief") {
            mode = "brief";
            explicit_mode = true;
        } else if matches_prefix(&low, "detail") || matches_prefix(&low, "extensive") {
            mode = "detail";
            explicit_mode = true;
        } else if matches_prefix(&low, "summary") {
            mode = "summary";
            explicit_mode = true;
        } else {
            target_vlan = Some(arg.as_str());
            if !explicit_mode {
                mode = "detail";
            }
        }
    }

    if mode == "summary" {
        let total = dev.vlans.len();
        return CliOutput::ok(format!(
            "VLANs summary:\n    Total: {total},   Configured VLANs: {total}\n    Internal VLANs: 0,  Temporary VLANs: 0\n\nDot1q VLANs summary:\n    Total: {total},  Tagged VLANs: {total}, Untagged VLANs: 0"
        ));
    }

    if mode == "detail" {
        let mut out = String::new();
        for v in dev.vlans.values() {
            if let Some(name) = target_vlan {
                if v.name != name && v.vlan_id.to_string() != name {
                    continue;
                }
            }
            let members = vlan_members(dev, v.vlan_id);
            let active_count = members.iter().filter(|(_, up, _)| *up).count();
            let untagged: Vec<String> = members
                .iter()
                .filter(|(_, _, tagged)| !*tagged)
                .map(|(n, up, _)| if *up { format!("{n}*") } else { n.clone() })
                .collect();
            let tagged: Vec<String> = members
                .iter()
                .filter(|(_, _, tagged)| *tagged)
                .map(|(n, up, _)| if *up { format!("{n}*") } else { n.clone() })
                .collect();

            out.push_str(&format!(
                "VLAN: {}, 802.1Q Tag: {}, Admin State: Enabled\n",
                v.name, v.vlan_id
            ));
            if !v.description.is_empty() {
                out.push_str(&format!("  Description: {}\n", v.description));
            }
            if let Some(l3) = &v.l3_interface {
                out.push_str(&format!("  L3-Interface: {l3}\n"));
                if let Some(svi) = dev.interfaces.get(l3) {
                    if let Some(ip) = svi.ipv4.first() {
                        out.push_str(&format!("  Primary IP: {ip}\n"));
                    }
                }
            }
            out.push_str(&format!(
                "Number of interfaces: {} (Active = {active_count})\n",
                members.len()
            ));
            if !untagged.is_empty() {
                out.push_str(&format!("  Untagged interfaces: {}\n", untagged.join(", ")));
            }
            if !tagged.is_empty() {
                out.push_str(&format!("  Tagged interfaces: {}\n", tagged.join(", ")));
            }
            out.push('\n');
        }
        if out.is_empty() {
            return CliOutput::err(format!(
                "error: vlan {} not found",
                target_vlan.unwrap_or("")
            ));
        }
        return CliOutput::ok(out.trim_end().to_string());
    }

    // Default / brief
    let mut rows = String::new();
    for v in dev.vlans.values() {
        if let Some(name) = target_vlan {
            if v.name != name && v.vlan_id.to_string() != name {
                continue;
            }
        }
        let members: Vec<String> = vlan_members(dev, v.vlan_id)
            .into_iter()
            .map(|(n, up, _)| if up { format!("{n}*") } else { n })
            .collect();
        rows.push_str(&format!(
            "{:<18} {:<8} {:<12} {}\n",
            v.name,
            v.vlan_id,
            v.l3_interface.as_deref().unwrap_or("-"),
            members.join(", ")
        ));
    }
    if rows.is_empty() && target_vlan.is_some() {
        return CliOutput::err(format!(
            "error: vlan {} not found",
            target_vlan.unwrap_or("")
        ));
    }
    CliOutput::ok(format!(
        "{:<18} {:<8} {:<12} {}\n{rows}",
        "Name", "Tag", "L3-Interface", "Interfaces"
    ))
}

fn show_ethernet_switching(dev: &Device, tokens: &[String], arg_start: usize) -> CliOutput {
    let args = tokens.get(arg_start..).unwrap_or(&[]);
    if args.is_empty() {
        return CliOutput::err("error: incomplete 'show ethernet-switching' command");
    }
    let sub = args[0].to_ascii_lowercase();

    if matches_prefix(&sub, "interfaces") {
        return show_eth_sw_interfaces(dev, &args[1..]);
    }
    if matches_prefix(&sub, "table") {
        return show_eth_sw_table(dev, &args[1..]);
    }
    if matches_prefix(&sub, "mac-learning-log") {
        if dev.mac_table.is_empty() {
            return CliOutput::ok("No MAC learning log entries.");
        }
        let mut out = String::new();
        for e in dev.mac_table.values() {
            let vname = dev
                .vlans
                .get(&e.vlan_id)
                .map(|v| v.name.as_str())
                .unwrap_or("unknown");
            let verb = if e.dynamic {
                format!("was learned on {}.0", e.interface)
            } else {
                "was added".to_string()
            };
            out.push_str(&format!("vlan_name {vname} mac {} {verb}\n", e.mac));
        }
        return CliOutput::ok(out);
    }
    if matches_prefix(&sub, "statistics") {
        let mut rx_total = 0u64;
        let mut tx_total = 0u64;
        for iface in dev.interfaces.values().filter(|i| !i.is_logical) {
            rx_total += iface.rx_frames;
            tx_total += iface.tx_frames;
        }
        return CliOutput::ok(format!(
            "Ethernet-switching statistics:\n  Received frames    : {rx_total}\n  Transmitted frames : {tx_total}\n  Learned MACs       : {}",
            dev.mac_table.len()
        ));
    }

    CliOutput::err(syntax_caret(
        tokens,
        arg_start,
        "unknown 'show ethernet-switching' argument",
    ))
}

fn show_eth_sw_interfaces(dev: &Device, args: &[String]) -> CliOutput {
    let mut mode = "brief";
    let mut filter_if: Option<&str> = None;

    for arg in args {
        let low = arg.to_ascii_lowercase();
        if matches_prefix(&low, "brief") {
            mode = "brief";
        } else if matches_prefix(&low, "detail") {
            mode = "detail";
        } else if matches_prefix(&low, "summary") {
            mode = "summary";
        } else {
            filter_if = Some(arg.split('.').next().unwrap_or(arg.as_str()));
        }
    }

    let sw_ifs: Vec<(usize, &Interface)> = dev
        .interfaces
        .values()
        .enumerate()
        .filter(|(_, i)| {
            (!i.is_logical && !dev.lag_members.contains_key(&i.name) || i.name.starts_with("ae"))
                && !matches!(i.port_mode, SwitchPortMode::Routed)
        })
        .filter(|(_, i)| filter_if.is_none_or(|f| i.name == f))
        .collect();

    if sw_ifs.is_empty() && filter_if.is_some() {
        return CliOutput::err("error: interface not found");
    }

    if mode == "summary" {
        let total = sw_ifs.len();
        let up = sw_ifs.iter().filter(|(_, i)| i.is_up()).count();
        return CliOutput::ok(format!(
            "Ethernet-switching interfaces summary:\n  Total: {total}, Up: {up}, Down: {}",
            total - up
        ));
    }

    if mode == "detail" {
        let mut out = String::new();
        for (idx, iface) in &sw_ifs {
            let state = if iface.is_up() { "up" } else { "down" };
            let stp_blk = dev
                .stp_ports
                .get(&iface.name)
                .is_some_and(|s| s.state == StpState::Blocking);
            let blocking = if !iface.admin_up {
                "disabled"
            } else if stp_blk || !iface.is_up() {
                "blocked by STP"
            } else {
                "unblocked"
            };
            let port_mode = match &iface.port_mode {
                SwitchPortMode::Access { .. } => "Access",
                SwitchPortMode::Trunk { .. } => "Trunk",
                SwitchPortMode::Routed => "Routed",
            };
            let mac_count = dev
                .mac_table
                .values()
                .filter(|m| m.interface == iface.name)
                .count();
            out.push_str(&format!(
                "Interface: {}.0, Index: {}, State: {state}, Port mode: {port_mode}\n\
                 Ether type for the interface: 0x8100\n\
                 VLAN membership:\n",
                iface.name,
                68 + idx
            ));
            match &iface.port_mode {
                SwitchPortMode::Access { vlan_id } => {
                    let vname = dev
                        .vlans
                        .get(vlan_id)
                        .map(|v| v.name.as_str())
                        .unwrap_or("default");
                    out.push_str(&format!(
                        "    {vname}, untagged, msti-id: 0, {blocking}\n"
                    ));
                }
                SwitchPortMode::Trunk {
                    allowed_vlans,
                    native_vlan,
                } => {
                    for vid in allowed_vlans {
                        let vname = dev
                            .vlans
                            .get(vid)
                            .map(|v| v.name.as_str())
                            .unwrap_or("unknown");
                        let tagging = if *native_vlan == Some(*vid) {
                            "untagged"
                        } else {
                            "tagged"
                        };
                        out.push_str(&format!(
                            "    {vname}, {tagging}, msti-id: 0, {blocking}\n"
                        ));
                    }
                }
                SwitchPortMode::Routed => {}
            }
            out.push_str(&format!("Number of MACs learned on IFL: {mac_count}\n\n"));
        }
        return CliOutput::ok(out.trim_end().to_string());
    }

    // ELS (EX3400 / EX4300) vs Legacy (EX2200 Non-ELS) brief format
    if dev.kind.is_switch() && dev.os_mode == SwitchOsMode::Els {
        let mut out = format!(
            "Routing Instance Name : default-switch\n{:<19} {:<10} {:<17} {:<5} {:<9} {}\n",
            "Logical Interface", "Switching", "VLAN members", "Tag", "Tagging", "Blocking"
        );
        for (_, iface) in sw_ifs {
            let switching = if iface.is_up() { "Enabled" } else { "Disabled" };
            let stp_blk = dev
                .stp_ports
                .get(&iface.name)
                .is_some_and(|s| s.state == StpState::Blocking);
            let blocking = if !iface.admin_up {
                "disabled"
            } else if stp_blk || !iface.is_up() {
                "blocked by STP"
            } else {
                "unblocked"
            };
            let unit_name = format!("{}.0", iface.name);
            match &iface.port_mode {
                SwitchPortMode::Access { vlan_id } => {
                    let vname = dev
                        .vlans
                        .get(vlan_id)
                        .map(|v| v.name.as_str())
                        .unwrap_or("default");
                    let tag_col = if *vlan_id == 1 && vname == "default" {
                        String::new()
                    } else {
                        vlan_id.to_string()
                    };
                    out.push_str(&format!(
                        "{:<19} {:<10} {:<17} {:<5} {:<9} {}\n",
                        unit_name, switching, vname, tag_col, "untagged", blocking
                    ));
                }
                SwitchPortMode::Trunk {
                    allowed_vlans,
                    native_vlan,
                } => {
                    for (i, vid) in allowed_vlans.iter().enumerate() {
                        let vname = dev
                            .vlans
                            .get(vid)
                            .map(|v| v.name.as_str())
                            .unwrap_or("unknown");
                        let tagging = if *native_vlan == Some(*vid) {
                            "untagged"
                        } else {
                            "tagged"
                        };
                        let if_col = if i == 0 { unit_name.as_str() } else { "" };
                        let sw_col = if i == 0 { switching } else { "" };
                        out.push_str(&format!(
                            "{:<19} {:<10} {:<17} {:<5} {:<9} {}\n",
                            if_col, sw_col, vname, vid, tagging, blocking
                        ));
                    }
                }
                SwitchPortMode::Routed => {}
            }
        }
        return CliOutput::ok(out);
    }

    // Default / brief (EX2200 Non-ELS format)
    let mut out = format!(
        "{:<12} {:<6} {:<19} {:<5} {:<8} {}\n",
        "Interface", "State", "VLAN members", "Tag", "Tagging", "Blocking"
    );
    for (_, iface) in sw_ifs {
        let state = if iface.is_up() { "up" } else { "down" };
        let stp_blk = dev
            .stp_ports
            .get(&iface.name)
            .is_some_and(|s| s.state == StpState::Blocking);
        let blocking = if !iface.admin_up {
            "disabled"
        } else if stp_blk || !iface.is_up() {
            "blocked by STP"
        } else {
            "unblocked"
        };
        let unit_name = format!("{}.0", iface.name);
        match &iface.port_mode {
            SwitchPortMode::Access { vlan_id } => {
                let vname = dev
                    .vlans
                    .get(vlan_id)
                    .map(|v| v.name.as_str())
                    .unwrap_or("default");
                let tag_col = if *vlan_id == 1 && vname == "default" {
                    String::new()
                } else {
                    vlan_id.to_string()
                };
                out.push_str(&format!(
                    "{:<12} {:<6} {:<19} {:<5} {:<8} {}\n",
                    unit_name, state, vname, tag_col, "untagged", blocking
                ));
            }
            SwitchPortMode::Trunk {
                allowed_vlans,
                native_vlan,
            } => {
                for (i, vid) in allowed_vlans.iter().enumerate() {
                    let vname = dev
                        .vlans
                        .get(vid)
                        .map(|v| v.name.as_str())
                        .unwrap_or("unknown");
                    let tagging = if *native_vlan == Some(*vid) {
                        "untagged"
                    } else {
                        "tagged"
                    };
                    let if_col = if i == 0 { unit_name.as_str() } else { "" };
                    let st_col = if i == 0 { state } else { "" };
                    out.push_str(&format!(
                        "{:<12} {:<6} {:<19} {:<5} {:<8} {}\n",
                        if_col, st_col, vname, vid, tagging, blocking
                    ));
                }
            }
            SwitchPortMode::Routed => {}
        }
    }
    CliOutput::ok(out)
}

fn show_eth_sw_table(dev: &Device, args: &[String]) -> CliOutput {
    let mut mode = "brief";
    let mut filter_vlan: Option<u16> = None;
    let mut filter_if: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        let low = args[i].to_ascii_lowercase();
        if matches_prefix(&low, "brief") {
            mode = "brief";
        } else if matches_prefix(&low, "detail") || matches_prefix(&low, "extensive") {
            mode = "detail";
        } else if matches_prefix(&low, "summary") {
            mode = "summary";
        } else if matches_prefix(&low, "vlan") {
            if let Some(vtok) = args.get(i + 1) {
                filter_vlan = vtok
                    .parse::<u16>()
                    .ok()
                    .or_else(|| dev.vlans.values().find(|v| v.name == *vtok).map(|v| v.vlan_id));
                if filter_vlan.is_none() {
                    return CliOutput::err(format!("error: vlan '{vtok}' not found"));
                }
                i += 1;
            }
        } else if matches_prefix(&low, "interface") {
            if let Some(itok) = args.get(i + 1) {
                filter_if = Some(itok.split('.').next().unwrap_or(itok.as_str()).to_string());
                i += 1;
            }
        }
        i += 1;
    }

    let entries: Vec<_> = dev
        .mac_table
        .values()
        .filter(|e| filter_vlan.is_none_or(|v| e.vlan_id == v))
        .filter(|e| filter_if.as_ref().is_none_or(|f| &e.interface == f))
        .collect();

    let learned_cnt = entries.iter().filter(|e| e.dynamic).count();
    let static_cnt = entries.len() - learned_cnt;

    if mode == "summary" {
        let svi_cnt = dev
            .vlans
            .values()
            .filter(|v| v.l3_interface.is_some())
            .count();
        let flood_cnt = dev.vlans.len();
        return CliOutput::ok(format!(
            "    Total                               : {}\n\
             \x20   L3 receive route entries            : {svi_cnt}\n\
             \x20   Dynamic entries                     : {learned_cnt}\n\
             \x20   Flood entries                       : {flood_cnt}",
            entries.len() + svi_cnt + flood_cnt
        ));
    }

    if mode == "detail" {
        if entries.is_empty() {
            return CliOutput::ok("Ethernet-switching table: 0 entries, 0 learned, 0 persistent entries");
        }
        let mut out = String::new();
        for e in &entries {
            let vname = dev
                .vlans
                .get(&e.vlan_id)
                .map(|v| v.name.as_str())
                .unwrap_or("unknown");
            out.push_str(&format!(
                "VLAN: {vname} (tag {}), MAC: {}, Type: {}, Age: 0, Logical interface: {}.0\n",
                e.vlan_id,
                e.mac,
                if e.dynamic { "Learn" } else { "Static" },
                e.interface
            ));
        }
        return CliOutput::ok(out);
    }

    // ELS MAC table format vs EX2200 Non-ELS format
    if dev.kind.is_switch() && dev.os_mode == SwitchOsMode::Els {
        let mut out = format!(
            "MAC flags (S - static MAC, D - dynamic MAC, L - locally learned, P - Persistent MAC)\n\
             Routing instance : default-switch\n\
             \x20  {:<17} {:<19} {:<10} {}\n",
            "VLAN", "MAC address", "MAC flags", "Logical interface"
        );
        for e in entries {
            let vname = dev
                .vlans
                .get(&e.vlan_id)
                .map(|v| v.name.as_str())
                .unwrap_or("unknown");
            let flags = if e.dynamic { "D,L" } else { "S" };
            out.push_str(&format!(
                "   {:<17} {:<19} {:<10} {}.0\n",
                vname,
                e.mac.to_string(),
                flags,
                e.interface
            ));
        }
        return CliOutput::ok(out);
    }

    // Default / brief
    let mut out = format!(
        "Ethernet-switching table: {} entries, {learned_cnt} learned, {static_cnt} persistent entries\n  {:<17} {:<17} {:<12} {:>3} {}\n",
        entries.len(),
        "VLAN",
        "MAC address",
        "Type",
        "Age",
        "Interfaces"
    );
    for e in entries {
        let vname = dev
            .vlans
            .get(&e.vlan_id)
            .map(|v| v.name.as_str())
            .unwrap_or("unknown");
        out.push_str(&format!(
            "  {:<17} {:<17} {:<12} {:>3} {}.0\n",
            vname,
            e.mac.to_string(),
            if e.dynamic { "Learn" } else { "Static" },
            0,
            e.interface
        ));
    }
    CliOutput::ok(out)
}

fn show_spanning_tree(dev: &Device, tokens: &[String], arg_start: usize) -> CliOutput {
    let args = tokens.get(arg_start..).unwrap_or(&[]);
    let sub = args.first().map(|s| s.to_ascii_lowercase()).unwrap_or_else(|| "bridge".into());
    let base_mac = dev
        .interfaces
        .values()
        .next()
        .map(|i| i.mac.to_string())
        .unwrap_or_else(|| "02:4a:00:00:00:00".to_string());

    let (proto_name, prio, hello, max_age, fwd_delay) = detect_stp_params(dev);

    if matches_prefix(&sub, "bridge") || matches_prefix(&sub, "mstp") {
        let root_id = dev
            .stp_ports
            .values()
            .next()
            .map(|s| s.root_id.clone())
            .unwrap_or_else(|| format!("{prio}.{}", base_mac.replace(':', "")));
        return CliOutput::ok(format!(
            "STP bridge parameters\n\
             Context ID                          : 0\n\
             Enabled protocol                    : {proto_name}\n\
             \x20 Root ID                           : {root_id}\n\
             \x20 Hello time                        : {hello} seconds\n\
             \x20 Maximum age                       : {max_age} seconds\n\
             \x20 Forward delay                     : {fwd_delay} seconds\n\
             \x20 Message age                       : 0\n\
             \x20 Number of topology changes        : 0\n\
             \x20 Local parameters\n\
             \x20   Bridge ID                       : {prio}.{base_mac}\n\
             \x20   Extended system ID              : 0\n\
             \x20   Internal instance ID            : 0"
        ));
    }

    if matches_prefix(&sub, "interface") {
        let compact_mac = base_mac.replace(':', "");
        let mut out = String::from(
            "Spanning tree interface parameters for instance 0\n\n\
             Interface    Port ID    Designated      Designated         Port    State  Role\n\
             \x20                        port ID        bridge ID          Cost\n",
        );
        let mut count = 0;
        for (idx, iface) in dev
            .interfaces
            .values()
            .filter(|i| {
                (!i.is_logical && !dev.lag_members.contains_key(&i.name) || i.name.starts_with("ae"))
                    && !matches!(i.port_mode, SwitchPortMode::Routed)
            })
            .enumerate()
        {
            if !iface.is_up() {
                continue;
            }
            count += 1;
            let pid = format!("128:{}", 513 + idx);
            let (cost, des_br, state_lbl, role_lbl) =
                if let Some(sp) = dev.stp_ports.get(&iface.name) {
                    (
                        sp.cost,
                        sp.designated_bridge_id.as_str(),
                        sp.state.label(),
                        sp.role.label(),
                    )
                } else {
                    (20000, compact_mac.as_str(), "FWD", "DESG")
                };
            out.push_str(&format!(
                "{:<12} {:>7}      {:>7}  {:<18} {:<7} {:<6} {}\n",
                format!("{}.0", iface.name),
                pid,
                pid,
                des_br,
                cost,
                state_lbl,
                role_lbl
            ));
        }
        if count == 0 {
            out.push_str("(no active spanning-tree interfaces)\n");
        }
        return CliOutput::ok(out);
    }

    if matches_prefix(&sub, "statistics") {
        let mut out = String::from("Interface    BPDUs Transmitted    BPDUs Received\n");
        for iface in dev
            .interfaces
            .values()
            .filter(|i| !i.is_logical && i.is_up() && !matches!(i.port_mode, SwitchPortMode::Routed))
        {
            out.push_str(&format!("{:<12} {:<20} {}\n", format!("{}.0", iface.name), 12, 0));
        }
        return CliOutput::ok(out);
    }

    CliOutput::err(syntax_caret(
        tokens,
        arg_start,
        "unknown 'show spanning-tree' argument",
    ))
}

fn detect_stp_params(dev: &Device) -> (&'static str, String, String, String, String) {
    let mut proto = "RSTP";
    let mut prio = "32768".to_string();
    let mut hello = "2".to_string();
    let mut max_age = "20".to_string();
    let mut fwd = "15".to_string();

    if let Some(j) = &dev.junos {
        if let Some(pnode) = j.active.children.get("protocols").filter(|n| n.active) {
            for (name, key) in [
                ("RSTP", "rstp"),
                ("STP", "stp"),
                ("MSTP", "mstp"),
                ("VSTP", "vstp"),
            ] {
                if let Some(s) = pnode.children.get(key).filter(|n| n.active) {
                    if s.children.get("disable").is_some_and(|n| n.active) {
                        proto = "None (Disabled)";
                    } else {
                        proto = name;
                    }
                    if let Some(v) = first_leaf(s, "bridge-priority") {
                        prio = parse_bridge_priority(&v)
                            .map(|p| p.to_string())
                            .unwrap_or_else(|| v.replace('k', "000"));
                    }
                    if let Some(v) = first_leaf(s, "hello-time") {
                        hello = v;
                    }
                    if let Some(v) = first_leaf(s, "max-age") {
                        max_age = v;
                    }
                    if let Some(v) = first_leaf(s, "forward-delay") {
                        fwd = v;
                    }
                    break;
                }
            }
        }
    }
    (proto, prio, hello, max_age, fwd)
}

fn show_lldp(topo: &Topology, dev: &Device, tokens: &[String], arg_start: usize) -> CliOutput {
    let args = tokens.get(arg_start..).unwrap_or(&[]);
    let sub = args.first().map(|s| s.to_ascii_lowercase()).unwrap_or_default();
    let lldp_disabled = dev
        .junos
        .as_ref()
        .and_then(|j| j.active.get_path(&["protocols".into(), "lldp".into(), "disable".into()]))
        .is_some_and(|n| n.active);
    let chassis_mac = dev
        .interfaces
        .values()
        .next()
        .map(|i| i.mac.to_string())
        .unwrap_or_else(|| "02:4a:00:00:00:00".to_string());

    if sub.is_empty() || matches_prefix(&sub, "detail") {
        let interval = dev
            .junos
            .as_ref()
            .and_then(|j| {
                j.active
                    .get_path(&["protocols".into(), "lldp".into(), "advertisement-interval".into()])
            })
            .filter(|n| n.active)
            .and_then(|n| n.children.iter().find(|(_, c)| c.active))
            .map(|(k, _)| k.as_str())
            .unwrap_or("30");
        let status = if lldp_disabled { "Disabled" } else { "Enabled" };
        return CliOutput::ok(format!(
            "LLDP                   : {status}\n\
             Advertisement interval : {interval} seconds\n\
             Transmit delay         : 2 seconds\n\
             Hold timer             : 4 seconds\n\
             Port ID TLV subtype    : locally-assigned\n\
             LLDP MED               : {status}\n\n\
             Interface      Parent Interface    LLDP        LLDP-MED\n\
             all            -                   {status:<11} {status}"
        ));
    }

    if matches_prefix(&sub, "local-information") {
        let mut out = format!(
            "LLDP Local Information details\n\n\
             Chassis ID   : {chassis_mac}\n\
             System name  : {}\n\
             System descr : Juniper Networks, Inc. {} , version {}\n\n\
             System Capabilities\n\
             \x20   Supported       : Bridge Router\n\
             \x20   Enabled         : Bridge Router\n\n\
             Interface name    Parent Interface  SNMP Index      Interface description    Status\n",
            dev.name,
            dev.kind.sku_name(),
            dev.os_mode.junos_version()
        );
        for (idx, iface) in dev.interfaces.values().filter(|i| !i.is_logical).enumerate() {
            if iface.is_up() {
                out.push_str(&format!(
                    "{:<17} -                 {:<15} {:<24} Up\n",
                    format!("{}.0", iface.name),
                    500 + idx,
                    iface.name
                ));
            }
        }
        return CliOutput::ok(out);
    }

    if matches_prefix(&sub, "neighbors") {
        if lldp_disabled {
            return CliOutput::ok("LLDP is disabled.");
        }
        let mut rows = Vec::new();
        if !dev.lldp_neighbors.is_empty() {
            for n in dev.lldp_neighbors.values() {
                rows.push(format!(
                    "{:<18} {:<19} {:<19} {:<18} {}",
                    n.local_if, "-", n.chassis_mac, n.port_id, n.system_name
                ));
            }
        } else {
            for iface in dev.interfaces.values().filter(|i| !i.is_logical && i.is_up()) {
                if let Some((_, peer_id, peer_if)) = topo.peer_of(dev.id, &iface.name) {
                    if let Some(peer) = topo.devices.get(&peer_id) {
                        let peer_mac = peer
                            .interfaces
                            .get(&peer_if)
                            .or_else(|| peer.interfaces.values().next())
                            .map(|i| i.mac.to_string())
                            .unwrap_or_else(|| "02:4a:00:00:00:00".into());
                        rows.push(format!(
                            "{:<18} {:<19} {:<19} {:<18} {}",
                            iface.name, "-", peer_mac, peer_if, peer.name
                        ));
                    }
                }
            }
        }
        if rows.is_empty() {
            return CliOutput::ok("");
        }
        return CliOutput::ok(format!(
            "{:<18} {:<19} {:<19} {:<18} {}\n{}",
            "Local Interface",
            "Parent Interface",
            "Chassis Id",
            "Port info",
            "System Name",
            rows.join("\n")
        ));
    }

    if matches_prefix(&sub, "statistics") {
        let mut out = String::from("Interface    Parent Interface  Received  Unknown TLVs  Transmitted\n");
        for iface in dev.interfaces.values().filter(|i| !i.is_logical && i.is_up()) {
            out.push_str(&format!("{:<12} -                 10        0             12\n", iface.name));
        }
        return CliOutput::ok(out);
    }

    CliOutput::err(syntax_caret(tokens, arg_start, "unknown 'show lldp' argument"))
}

fn show_system(
    dev: &Device,
    session: &CliSession,
    tokens: &[String],
    arg_start: usize,
    stages: Option<&[PipeStage]>,
) -> CliOutput {
    let args = tokens.get(arg_start..).unwrap_or(&[]);
    if args.is_empty() {
        return CliOutput::err("error: incomplete 'show system' command");
    }
    let sub = args[0].to_ascii_lowercase();

    if matches_prefix(&sub, "uptime") {
        let last_commit = dev
            .junos
            .as_ref()
            .and_then(|j| j.active_commit.as_ref().or_else(|| j.rollbacks.first()))
            .map(|r| format!("{} by {}", r.timestamp, r.user))
            .unwrap_or_else(|| "factory-default by lab".to_string());
        return CliOutput::ok(format!(
            "fpc0:\n\
             --------------------------------------------------------------------------\n\
             Current time: 2026-12-04 00:00:00 UTC\n\
             System booted: 2026-12-04 00:00:00 UTC (00:05:00 ago)\n\
             Protocols started: 2026-12-04 00:00:05 UTC (00:04:55 ago)\n\
             Last configured: {last_commit}\n\
             12:00AM  up 5 mins, 1 user, load averages: 0.02, 0.04, 0.05"
        ));
    }
    if matches_prefix(&sub, "users") {
        return CliOutput::ok(format!(
            "fpc0:\n\
             --------------------------------------------------------------------------\n\
             12:00AM  up 5 mins, 1 user, load averages: 0.02, 0.04, 0.05\n\
             USER     TTY      FROM                              LOGIN@  IDLE WHAT\n\
             {:<8} u0       -                                12:00AM     - cli",
            session.user
        ));
    }
    if matches_prefix(&sub, "storage") {
        return CliOutput::ok(
            "fpc0:\n\
             --------------------------------------------------------------------------\n\
             Filesystem              Size       Used      Avail  Capacity   Mounted on\n\
             /dev/da0s1a             183M       111M        57M       66%  /\n\
             /dev/da0s3e             123M       3.8M       109M        3%  /var\n\
             /dev/da0s4d              62M        80K        57M        0%  /config",
        );
    }
    if matches_prefix(&sub, "commit") {
        let Some(j) = &dev.junos else {
            return CliOutput::ok("No commit history.");
        };
        let mut lines = Vec::new();
        let pending_note = j
            .commit_confirmed_remaining
            .map(|rem| format!(" [commit confirmed: {rem}s remaining]"))
            .unwrap_or_default();
        if let Some(ac) = &j.active_commit {
            let comment = ac
                .comment
                .as_deref()
                .map(|c| format!(" ({c})"))
                .unwrap_or_default();
            lines.push(format!(
                "0   {} by {} via cli{pending_note}{comment}",
                ac.timestamp, ac.user
            ));
        } else {
            lines.push(format!("0   initial boot by lab via cli{pending_note}"));
        }
        for (idx, r) in j.rollbacks.iter().enumerate() {
            let comment = r
                .comment
                .as_deref()
                .map(|c| format!(" ({c})"))
                .unwrap_or_default();
            lines.push(format!(
                "{:<3} {} by {} via cli{comment}",
                idx + 1,
                r.timestamp,
                r.user
            ));
        }
        return CliOutput::ok(lines.join("\n"));
    }
    if matches_prefix(&sub, "alarms") {
        return CliOutput::ok("No alarms currently active");
    }
    if matches_prefix(&sub, "configuration") {
        return show_configuration(dev, &args[1..], stages);
    }
    if matches_prefix(&sub, "rollback") {
        let Some(j) = &dev.junos else {
            return CliOutput::err("error: no Junos config");
        };
        if args.get(1).is_some_and(|a| a == "compare") {
            let a = args.get(2).and_then(|s| s.parse::<usize>().ok()).unwrap_or(1);
            let b = args.get(3).and_then(|s| s.parse::<usize>().ok()).unwrap_or(0);
            let cfg_a = if a == 0 {
                Some(&j.active)
            } else {
                j.rollbacks.get(a - 1).map(|r| &r.config)
            };
            let cfg_b = if b == 0 {
                Some(&j.active)
            } else {
                j.rollbacks.get(b - 1).map(|r| &r.config)
            };
            if let (Some(ca), Some(cb)) = (cfg_a, cfg_b) {
                let d = diff_configs(ca, cb);
                return CliOutput::ok(if d.is_empty() { "No differences".into() } else { d });
            }
            return CliOutput::err("error: rollback index not found");
        }
        let idx = args.get(1).and_then(|s| s.parse::<usize>().ok()).unwrap_or(0);
        let want_set = stages.is_some_and(|st| st.iter().any(|s| matches!(s, PipeStage::DisplaySet)));
        let node_opt = if idx == 0 {
            Some(&j.active)
        } else {
            j.rollbacks.get(idx - 1).map(|e| &e.config)
        };
        return match node_opt {
            Some(cfg) => {
                if want_set {
                    CliOutput::ok(cfg.render_set(&[]).join("\n"))
                } else {
                    CliOutput::ok(cfg.render_hierarchical(&[]))
                }
            }
            None => CliOutput::err(format!("error: rollback {idx} not found")),
        };
    }

    CliOutput::err(syntax_caret(tokens, arg_start, "unknown 'show system' argument"))
}

fn show_chassis(dev: &Device, tokens: &[String], arg_start: usize) -> CliOutput {
    let args = tokens.get(arg_start..).unwrap_or(&[]);
    if args.is_empty() {
        return CliOutput::err("error: incomplete 'show chassis' command");
    }
    let sub = args[0].to_ascii_lowercase();
    let model = if dev.kind.is_switch() && dev.os_mode == SwitchOsMode::Legacy {
        "EX2200-C-12T-2G"
    } else {
        dev.kind.sku_name()
    };
    let serial = format!("LJLAB{:07}", dev.id.0);

    if matches_prefix(&sub, "hardware") {
        let psu_line = if dev.kind.is_switch() {
            "Power Supply 0                                           PS 30W AC"
        } else {
            "PEM 0            REV 05   740-027736   BUILTIN           DC Power Entry Module"
        };
        return CliOutput::ok(format!(
            "Hardware inventory:\n\
             Item             Version  Part number  Serial number     Description\n\
             Chassis                                {serial:<17} {model}\n\
             Routing Engine 0 REV 11   650-036546   {serial:<17} {model}\n\
             FPC 0            REV 11   650-036546   {serial:<17} {model}\n\
             \x20 CPU                     BUILTIN      BUILTIN           FPC CPU\n\
             \x20 PIC 0                   BUILTIN      BUILTIN           {}x 10/100/1000 Base-T\n\
             {psu_line}",
            dev.interfaces.values().filter(|i| !i.is_logical).count()
        ));
    }
    if matches_prefix(&sub, "environment") {
        return CliOutput::ok(
            "Class Item                           Status     Measurement\n\
             Power FPC 0 Power Supply 0           OK\n\
             Temp  FPC 0 GEPHY1                   OK         25 degrees C / 77 degrees F\n\
                   FPC 0 GEPHY2                   OK         25 degrees C / 77 degrees F",
        );
    }
    if matches_prefix(&sub, "alarms") {
        return CliOutput::ok("No alarms currently active");
    }
    if matches_prefix(&sub, "mac-addresses") {
        let base_mac = dev
            .interfaces
            .values()
            .next()
            .map(|i| i.mac.to_string())
            .unwrap_or_else(|| "02:4a:00:00:00:00".to_string());
        return CliOutput::ok(format!(
            "    FPC 0   MAC address information:\n\
             \x20     Public base address     {base_mac}\n\
             \x20     Public count            64"
        ));
    }
    if matches_prefix(&sub, "fpc") {
        return CliOutput::ok(
            "                     Temp  CPU Utilization (%)   Memory    Utilization (%)\n\
             Slot State            (C)  Total  Interrupt      DRAM (MB) Heap     Buffer\n\
               0  Online                   16          0       512                   49",
        );
    }

    CliOutput::err(syntax_caret(tokens, arg_start, "unknown 'show chassis' argument"))
}

fn show_poe(dev: &Device, tokens: &[String], arg_start: usize) -> CliOutput {
    let args = tokens.get(arg_start..).unwrap_or(&[]);
    let sub = args.first().map(|s| s.to_ascii_lowercase()).unwrap_or_else(|| "controller".into());
    if matches_prefix(&sub, "controller") {
        return CliOutput::ok(
            "Controller  Maximum   Power         Guard    Management   Status\n\
             index       power     consumption   band     mode\n\
             0           100.00W   0.00W         0W       Class        AT_MODE",
        );
    }
    if matches_prefix(&sub, "interface") {
        let mut out = String::from(
            "Interface    Admin       Oper    Max        Priority       Power          Class\n\
             \x20            status      status  power                     consumption\n",
        );
        for iface in dev.interfaces.values().filter(|i| !i.is_logical) {
            let adm = if iface.poe_disabled {
                "Disabled"
            } else {
                "Enabled"
            };
            out.push_str(&format!(
                "{:<12} {:<11} OFF     15.4W      Low            0.0W           not-applicable\n",
                iface.name, adm
            ));
        }
        return CliOutput::ok(out);
    }
    CliOutput::err(syntax_caret(tokens, arg_start, "unknown 'show poe' argument"))
}

fn show_arp(dev: &Device) -> CliOutput {
    if dev.arp_table.is_empty() {
        return CliOutput::ok("Total entries: 0");
    }
    let mut out = format!(
        "{:<19} {:<16} {}\n",
        "MAC Address", "Address", "Interface"
    );
    for e in dev.arp_table.values() {
        out.push_str(&format!(
            "{:<19} {:<16} {}\n",
            e.mac.to_string(),
            e.ip.to_string(),
            e.interface
        ));
    }
    CliOutput::ok(out)
}

fn first_leaf(node: &ConfigNode, key: &str) -> Option<String> {
    node.children
        .get(key)
        .filter(|n| n.active)
        .and_then(|n| n.children.iter().find(|(_, c)| c.active))
        .map(|(k, _)| k.clone())
}

fn show_route(dev: &Device, args: &[String]) -> CliOutput {
    if args.is_empty() {
        return CliOutput::ok(format_routing_table_for(dev, None));
    }
    let sub = args[0].to_ascii_lowercase();
    if matches_prefix(&sub, "table") {
        let tbl = args.get(1).map(String::as_str).unwrap_or("inet.0");
        let filter = args.get(2).map(String::as_str);
        return CliOutput::ok(format_routing_table_filtered(dev, Some(tbl), filter));
    }
    if matches_prefix(&sub, "instance") {
        let Some(inst) = args.get(1) else {
            let names: Vec<_> = dev.routing_instances.keys().cloned().collect();
            return CliOutput::ok(if names.is_empty() {
                "No routing-instances configured.".into()
            } else {
                format!("Configured routing-instances:\n  {}", names.join("\n  "))
            });
        };
        let tname = format!("{inst}.inet.0");
        return CliOutput::ok(format_routing_table_for(dev, Some(&tname)));
    }
    if matches_prefix(&sub, "forwarding-table") {
        let mut out = format_routing_table_for(dev, Some("inet.0"));
        if !dev.mpls_lfib.is_empty() {
            out.push('\n');
            out.push_str(&format_routing_table_for(dev, Some("mpls.0")));
        }
        return CliOutput::ok(out);
    }
    if args[0].parse::<Ipv4Cidr>().is_ok()
        || args[0].parse::<Ipv4Addr>().is_ok()
        || args[0].parse::<Ipv6Cidr>().is_ok()
        || args[0].parse::<Ipv6Addr>().is_ok()
    {
        return CliOutput::ok(format_routing_table_filtered(dev, None, Some(&args[0])));
    }
    CliOutput::ok(format_routing_table_for(dev, Some(&args[0])))
}

fn show_ospf(dev: &Device, tokens: &[String], arg_start: usize) -> CliOutput {
    let args = tokens.get(arg_start..).unwrap_or(&[]);
    let sub = args.first().map(|s| s.to_ascii_lowercase()).unwrap_or_else(|| "neighbor".into());
    if matches_prefix(&sub, "route") {
        let ospf_routes: Vec<_> = dev
            .dynamic_routes
            .iter()
            .filter(|r| r.protocol == RoutingProtocol::Ospf)
            .collect();
        if ospf_routes.is_empty() {
            return CliOutput::ok("Topology default Route Table:\n(no OSPF routes)");
        }
        let mut out = String::from("Topology default Route Table:\nPrefix              Path  Metric  Next-hop        Via\n");
        for r in ospf_routes {
            out.push_str(&format!(
                "{:<19} Intra {:<7} {:<15} {}\n",
                r.prefix.to_string(),
                r.metric,
                r.next_hop_ip,
                r.egress_if
            ));
        }
        return CliOutput::ok(out);
    }
    if matches_prefix(&sub, "database") {
        let mut out = String::from("    OSPF link state database, Area 0.0.0.0\nType       ID               Adv Rtr          Metric\n");
        for n in &dev.ospf_neighbors {
            out.push_str(&format!(
                "Router     {:<16} {:<16} 1\n",
                n.neighbor_id, n.neighbor_id
            ));
        }
        if dev.ospf_neighbors.is_empty() {
            out.push_str("(no OSPF LSAs learned)\n");
        }
        return CliOutput::ok(out);
    }
    if matches_prefix(&sub, "interface") {
        let mut out = String::from("Interface           State   Area            Neighbor Count\n");
        for n in &dev.ospf_neighbors {
            out.push_str(&format!(
                "{:<19} PtToPt  {:<15} 1\n",
                n.interface, n.area
            ));
        }
        return CliOutput::ok(out);
    }
    if !matches_prefix(&sub, "neighbor") {
        return CliOutput::err(syntax_caret(tokens, arg_start, "unknown 'show ospf' argument"));
    }
    if dev.ospf_neighbors.is_empty() {
        return CliOutput::ok("Address          Interface              State           ID               Pri  Dead");
    }
    let mut out = String::from("Address          Interface              State           ID               Pri  Dead\n");
    for n in &dev.ospf_neighbors {
        out.push_str(&format!(
            "{:<16} {:<22} {:<15} {:<16} 128    38\n",
            n.neighbor_ip, n.interface, n.state, n.neighbor_id
        ));
    }
    CliOutput::ok(out)
}

fn show_bgp(dev: &Device, tokens: &[String], arg_start: usize) -> CliOutput {
    let args = tokens.get(arg_start..).unwrap_or(&[]);
    let sub = args.first().map(|s| s.to_ascii_lowercase()).unwrap_or_else(|| "summary".into());
    if !matches_prefix(&sub, "neighbor") && !matches_prefix(&sub, "summary") {
        return CliOutput::err(syntax_caret(tokens, arg_start, "unknown 'show bgp' argument"));
    }
    if dev.bgp_peers.is_empty() {
        return CliOutput::ok("BGP is not running (no peers configured)");
    }
    if matches_prefix(&sub, "neighbor") {
        let filter_ip: Option<IpAddr> = if let Some(ip_s) = args.get(1) {
            match ip_s.parse::<IpAddr>() {
                Ok(ip) => Some(ip),
                Err(_) => {
                    return CliOutput::err(syntax_caret(
                        tokens,
                        arg_start + 1,
                        "invalid BGP neighbor address",
                    ));
                }
            }
        } else {
            None
        };
        let mut out = String::new();
        for p in &dev.bgp_peers {
            if filter_ip.is_some_and(|ip| IpAddr::V4(p.peer_ip) != ip) {
                continue;
            }
            let st = if p.established { "Established" } else { "Active" };
            let typ = if p.is_ibgp { "Internal" } else { "External" };
            out.push_str(&format!(
                "Peer: {} AS {} Local AS {} Type: {} State: {}\n  Group: {}, Accepted prefixes: {}, RR Cluster: {}\n",
                p.peer_ip,
                p.peer_as,
                p.local_as,
                typ,
                st,
                p.group,
                p.received_prefixes,
                p.cluster_id.map(|c| c.to_string()).unwrap_or_else(|| "none".into())
            ));
        }
        if out.is_empty() {
            return CliOutput::err("error: BGP peer not found");
        }
        return CliOutput::ok(out);
    }
    let group_cnt = dev
        .bgp_peers
        .iter()
        .map(|p| p.group.as_str())
        .collect::<BTreeSet<_>>()
        .len();
    let est = dev.bgp_peers.iter().filter(|p| p.established).count();
    let down = dev.bgp_peers.len() - est;
    let mut out = format!(
        "Groups: {} Peers: {} Down peers: {down}\nPeer                     AS      InPkt   OutPkt  OutQ   Flaps Last Up/Dwn State\n",
        group_cnt,
        dev.bgp_peers.len()
    );
    for p in &dev.bgp_peers {
        let st = if p.established {
            format!("Establ ({} pfx)", p.received_prefixes)
        } else {
            "Active".into()
        };
        out.push_str(&format!(
            "{:<24} {:<7} 10      10      0      0     00:05:00    {st}\n",
            p.peer_ip, p.peer_as
        ));
    }
    CliOutput::ok(out)
}

fn show_isis(dev: &Device, tokens: &[String], arg_start: usize) -> CliOutput {
    let args = tokens.get(arg_start..).unwrap_or(&[]);
    let sub = args.first().map(|s| s.to_ascii_lowercase()).unwrap_or_else(|| "adjacency".into());
    if matches_prefix(&sub, "database") {
        let mut out = String::from("IS-IS level 2 link-state database:\nLSP ID                      Metric   Interface\n");
        for a in &dev.isis_adjacencies {
            out.push_str(&format!("{:<27} {:<8} {}\n", a.system_name, a.metric, a.interface));
        }
        return CliOutput::ok(out);
    }
    if !matches_prefix(&sub, "adjacency") {
        return CliOutput::err(syntax_caret(tokens, arg_start, "unknown 'show isis' argument"));
    }
    let mut out = String::from("Interface             System         L State        Hold (secs)\n");
    for a in &dev.isis_adjacencies {
        out.push_str(&format!(
            "{:<21} {:<14} 2 {:<12} 24\n",
            a.interface, a.system_name, a.state
        ));
    }
    CliOutput::ok(out)
}

fn show_rip(dev: &Device) -> CliOutput {
    if dev.rip_neighbors.is_empty() {
        return CliOutput::ok("No RIP neighbors active.");
    }
    let mut out = String::from("Neighbor         Interface          Metric\n");
    for r in &dev.rip_neighbors {
        out.push_str(&format!("{:<16} {:<18} {}\n", r.peer_ip, r.interface, r.metric));
    }
    CliOutput::ok(out)
}

fn show_vrrp(dev: &Device) -> CliOutput {
    if dev.vrrp_groups.is_empty() {
        return CliOutput::ok("VRRP is not running on any interface.");
    }
    let mut out = String::from("Interface     State       Group   VR state VR Mode   Timer    Type   Address\n");
    for v in &dev.vrrp_groups {
        let iface_up = dev.interfaces.get(&v.interface).is_some_and(|i| i.is_up());
        let st_str = if iface_up { "up" } else { "down" };
        let role = if !iface_up {
            "init"
        } else if v.is_master {
            "master"
        } else {
            "backup"
        };
        out.push_str(&format!(
            "{:<13} {:<11} {:<7} {:<8} Active    3.57     vip    {}\n",
            v.interface, st_str, v.group_id, role, v.virtual_ip
        ));
    }
    CliOutput::ok(out)
}

fn show_firewall(dev: &Device) -> CliOutput {
    if dev.firewall_filters.is_empty()
        && dev.firewall_filters_v6.is_empty()
        && dev.firewall_counters.is_empty()
    {
        return CliOutput::ok("No firewall filters configured.");
    }
    let mut out = String::new();
    let mut shown_counters = BTreeSet::new();
    for flt in dev
        .firewall_filters
        .values()
        .chain(dev.firewall_filters_v6.values())
    {
        out.push_str(&format!(
            "Filter: {} (family {})\n",
            flt.name,
            if flt.is_v6 { "inet6" } else { "inet" }
        ));
        let mut flt_cnts = Vec::new();
        for term in &flt.terms {
            if let Some(cname) = &term.count_name {
                if let Some(&cnt) = dev.firewall_counters.get(cname) {
                    flt_cnts.push((cname.as_str(), cnt));
                    shown_counters.insert(cname.as_str());
                }
            }
        }
        if !flt_cnts.is_empty() {
            out.push_str("Counters:\nName                                                Packets\n");
            for (cname, cnt) in flt_cnts {
                out.push_str(&format!("{cname:<52} {cnt}\n"));
            }
        }
    }
    let extra: Vec<_> = dev
        .firewall_counters
        .iter()
        .filter(|(k, _)| !shown_counters.contains(k.as_str()))
        .collect();
    if !extra.is_empty() {
        out.push_str("Counters:\nName                                                Packets\n");
        for (cname, cnt) in extra {
            out.push_str(&format!("{cname:<52} {cnt}\n"));
        }
    }
    CliOutput::ok(out)
}

fn show_lacp(dev: &Device) -> CliOutput {
    if dev.lag_members.is_empty() {
        return CliOutput::ok("No LACP aggregated interfaces configured.");
    }
    let mut out = String::from("Aggregated interface   Member interface   State\n");
    for (phys, ae) in &dev.lag_members {
        let st = if dev.interfaces.get(phys).is_some_and(|i| i.is_up()) {
            "Collecting distributing"
        } else {
            "Detached"
        };
        out.push_str(&format!("{ae:<22} {phys:<18} {st}\n"));
    }
    CliOutput::ok(out)
}

fn show_ldp(dev: &Device, args: &[String]) -> CliOutput {
    let sub = args.first().map(|s| s.to_ascii_lowercase()).unwrap_or_else(|| "database".into());
    if matches_prefix(&sub, "neighbor") {
        let ldp_enabled = dev.junos.as_ref().is_some_and(|j| {
            j.active
                .get_path(&["protocols".into(), "ldp".into()])
                .is_some_and(|n| n.active && !n.children.get("disable").is_some_and(|d| d.active))
        });
        return CliOutput::ok(if !ldp_enabled || (dev.mpls_lfib.is_empty() && dev.ospf_neighbors.is_empty()) {
            "No LDP neighbors."
        } else {
            "Address            Interface          Label space ID\nLDP sessions established via IGP adjacencies"
        });
    }
    CliOutput::ok(format_routing_table_for(dev, Some("mpls.0")))
}

fn show_mpls(dev: &Device, tokens: &[String], arg_start: usize) -> CliOutput {
    let args = tokens.get(arg_start..).unwrap_or(&[]);
    if let Some(sub) = args.first() {
        let low = sub.to_ascii_lowercase();
        if !matches_prefix(&low, "lsp")
            && !matches_prefix(&low, "interface")
            && !matches_prefix(&low, "database")
        {
            return CliOutput::err(syntax_caret(tokens, arg_start, "unknown 'show mpls' argument"));
        }
    }
    if dev.mpls_lfib.is_empty() {
        return CliOutput::ok("MPLS LFIB is empty.");
    }
    let mut out = String::from("InLabel  Prefix              Action\n");
    for entry in dev.mpls_lfib.values() {
        let act = match &entry.action {
            MplsAction::Swap {
                out_label,
                next_hop_ip,
                egress_if,
            } => format!("Swap -> {out_label} via {egress_if} ({next_hop_ip})"),
            MplsAction::Pop {
                next_hop_ip,
                egress_if,
            } => format!("Pop/PHP via {egress_if} ({next_hop_ip})"),
            MplsAction::PopVrf {
                vrf_name,
                dst_prefix,
            } => format!("Pop -> VRF {vrf_name} ({dst_prefix})"),
        };
        out.push_str(&format!(
            "{:<8} {:<19} {}\n",
            entry.in_label,
            entry.prefix.to_string(),
            act
        ));
    }
    CliOutput::ok(out)
}

fn show_security_nat(dev: &Device) -> CliOutput {
    if dev.nat_rules.is_empty() {
        return CliOutput::ok("No NAT rules configured.");
    }
    let mut out = format!(
        "Total NAT rules: {}, active sessions: {}\n",
        dev.nat_rules.len(),
        dev.nat_sessions.len()
    );
    for r in &dev.nat_rules {
        let kind_str = match r.kind {
            NatKind::SourcePat => "source pool",
            NatKind::InterfacePat => "source interface",
            NatKind::StaticOneToOne => "static",
        };
        let target_str = match r.kind {
            NatKind::InterfacePat => "egress-interface".to_string(),
            _ => r.translated_ip.to_string(),
        };
        let zone_note = match (&r.from_zone, &r.to_zone) {
            (Some(fz), Some(tz)) => format!(" [{fz} -> {tz}]"),
            (Some(fz), None) => format!(" [from {fz}]"),
            (None, Some(tz)) => format!(" [to {tz}]"),
            (None, None) => String::new(),
        };
        out.push_str(&format!(
            "  Rule: {:<14} {:<16} match {} -> {target_str}{zone_note}\n",
            r.name, kind_str, r.src_match
        ));
    }
    CliOutput::ok(out)
}

fn show_dhcp_server(dev: &Device) -> CliOutput {
    if dev.junos_dhcp_pools.is_empty() {
        return CliOutput::ok("No local DHCP server pools configured.");
    }
    let mut out = String::new();
    for p in &dev.junos_dhcp_pools {
        let router_str = p
            .router
            .map(|ip| ip.to_string())
            .unwrap_or_else(|| "none".to_string());
        out.push_str(&format!(
            "Pool: {} ({}), Range: {} - {}, Router: {router_str}\n",
            p.name, p.network, p.low, p.high
        ));
    }
    CliOutput::ok(out)
}
