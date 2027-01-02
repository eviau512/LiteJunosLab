use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::engine::{
    format_forwarding_table_with_options, format_routing_table_for,
    format_routing_table_with_options,
};
use crate::junos::cli::{
    has_config_only_pipe_stage, resolve_command_name, syntax_caret, CliOutput, CliSession,
    ConfigEditMode, PipeStage,
};
use crate::junos::cli_help::{matches_prefix, resolve_config_path, ConfigPathMode};
use crate::junos::config_tree::{diff_configs, effective_active_config, ConfigNode};
use crate::model::{
    Device, DeviceId, DeviceKind, Interface, Ipv4Cidr, Ipv6Cidr, SwitchOsMode, SwitchPortMode,
    Topology,
};
use crate::protocols::security::{
    normalize_zone_if_name, parse_protocol_name_or_num, protocol_label, SecurityPolicyRule,
};
use crate::protocols::stp_lag::parse_bridge_priority;
use crate::protocols::types::{
    CommunityActionKind, MplsAction, NatKind, RouteFilterMatchExt, RoutingProtocol, StpPortState,
    StpRole, StpState,
};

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
        "applications",
        "arp",
        "bgp",
        "chassis",
        "cli",
        "configuration",
        "dhcp",
        "dot1x",
        "ethernet-switching",
        "firewall",
        "interfaces",
        "ipv6",
        "isis",
        "lacp",
        "ldp",
        "lldp",
        "log",
        "mpls",
        "ospf",
        "ospf3",
        "poe",
        "policy",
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

    let is_l3 = dev.kind.is_l3_capable();
    let has_switching = dev.kind.supports_ethernet_switching();

    let allowed = match resolved {
        "arp" | "chassis" | "cli" | "configuration" | "interfaces" | "ipv6" | "lacp" | "lldp"
        | "log" | "route" | "system" | "version" => true,
        "applications" | "bgp" | "dhcp" | "firewall" | "isis" | "ldp" | "mpls" | "ospf"
        | "ospf3" | "policy" | "rip" | "vrrp" => is_l3,
        "security" => dev.kind == DeviceKind::Srx,
        "dot1x" | "ethernet-switching" | "spanning-tree" | "vlans" => has_switching,
        "poe" => dev.kind.is_switch(),
        _ => false,
    };
    if !allowed {
        let reason = match resolved {
            "poe" => "only supported on switches",
            "security" => "only supported on SRX security devices",
            "dot1x" | "ethernet-switching" | "spanning-tree" | "vlans" => {
                "only supported on switching-capable devices (switches and SRX)"
            }
            _ => "not supported on this device platform",
        };
        return CliOutput::err(format!("error: 'show {resolved}' is {reason}"));
    }

    if has_config_only_pipe_stage(stages) {
        let allow_cfg_pipe = resolved == "configuration"
            || (resolved == "system"
                && args.get(1).is_some_and(|s| {
                    let low = s.to_ascii_lowercase();
                    matches_prefix(&low, "configuration") || matches_prefix(&low, "rollback")
                }));
        if !allow_cfg_pipe {
            return CliOutput::err(
                "error: '| display ...' and '| compare' are only valid with configuration commands",
            );
        }
    }

    match resolved {
        "version" => {
            if args.len() > 1 {
                return CliOutput::err(syntax_caret(tokens, arg_start + 1, "unknown 'show version' argument"));
            }
            show_version(dev)
        }
        "cli" => {
            if args.len() > 1 {
                return CliOutput::err(syntax_caret(tokens, arg_start + 1, "unknown 'show cli' argument"));
            }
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
        "configuration" => show_configuration(dev, session, &args[1..], stages),
        "interfaces" => show_interfaces(dev, tokens, arg_start + 1),
        "vlans" => show_vlans(dev, tokens, arg_start + 1),
        "ethernet-switching" => show_ethernet_switching(dev, tokens, arg_start + 1),
        "spanning-tree" => show_spanning_tree(dev, tokens, arg_start + 1),
        "lldp" => show_lldp(topo, dev, tokens, arg_start + 1),
        "chassis" => show_chassis(dev, tokens, arg_start + 1),
        "poe" => show_poe(topo, dev, tokens, arg_start + 1),
        "arp" => show_arp(dev, tokens, arg_start + 1),
        "applications" => show_applications(dev, tokens, arg_start + 1),
        "route" => show_route(dev, tokens, arg_start + 1),
        "ospf" => show_ospf(topo, dev, tokens, arg_start + 1),
        "ospf3" => show_ospf3(topo, dev, tokens, arg_start + 1),
        "bgp" => show_bgp(dev, tokens, arg_start + 1),
        "isis" => show_isis(topo, dev, tokens, arg_start + 1),
        "rip" => show_rip(dev, tokens, arg_start + 1),
        "vrrp" => show_vrrp(dev, tokens, arg_start + 1),
        "firewall" => show_firewall(dev, tokens, arg_start + 1),
        "lacp" => show_lacp(topo, dev, tokens, arg_start + 1),
        "ldp" => show_ldp(topo, dev, tokens, arg_start + 1),
        "mpls" => show_mpls(dev, tokens, arg_start + 1),
        "security" => show_security(dev, tokens, arg_start + 1),
        "ipv6" => show_ipv6(dev, tokens, arg_start + 1),
        "dot1x" => show_dot1x(dev, tokens, arg_start + 1),
        "policy" => show_policy(dev, tokens, arg_start + 1),
        "log" => show_log(dev, tokens, arg_start + 1),
        "dhcp" => show_dhcp(dev, tokens, arg_start + 1),
        "system" => show_system(dev, session, tokens, arg_start + 1, stages),
        _ => CliOutput::err(syntax_caret(tokens, arg_start, "unknown 'show' argument")),
    }
}

fn effective_junos_version(dev: &Device) -> &'static str {
    if dev.kind.is_switch() {
        match dev.os_mode {
            SwitchOsMode::Legacy => "12.3R6.6",
            SwitchOsMode::Els => dev.os_mode.junos_version(),
        }
    } else {
        "23.4R1.9"
    }
}

fn show_version(dev: &Device) -> CliOutput {
    let model = effective_hw_model(dev);
    let ver = effective_junos_version(dev);
    if dev.kind.is_switch() && dev.os_mode == SwitchOsMode::Legacy {
        let model_low = model.to_ascii_lowercase();
        return CliOutput::ok(format!(
            "fpc0:\n\
             --------------------------------------------------------------------------\n\
             Hostname: {}\n\
             Model: {model_low}\n\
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

    CliOutput::ok(format!(
        "Hostname: {}\nModel: {} ({})\nJunos: {}\nJUNOS OS Simulator Core [LiteJunosLab]",
        dev.name,
        model,
        dev.kind.display_name(),
        ver
    ))
}

fn effective_hw_model(dev: &Device) -> &'static str {
    if dev.kind.is_switch() && dev.os_mode == SwitchOsMode::Legacy {
        return "EX2200-C-12T-2G";
    }
    if dev.kind == DeviceKind::Srx {
        return "SRX300";
    }
    dev.kind.sku_name()
}

fn show_configuration(
    dev: &Device,
    session: &CliSession,
    raw_path: &[String],
    stages: Option<&[PipeStage]>,
) -> CliOutput {
    let Some(j) = &dev.junos else {
        return CliOutput::err("error: no Junos configuration on this device");
    };
    let resolved_path: Vec<String> = if raw_path.is_empty() {
        Vec::new()
    } else {
        match resolve_config_path(dev, &j.active, &[], raw_path, ConfigPathMode::Existing) {
            Ok(p) => p,
            Err(e) if e.contains("ambiguous") => return CliOutput::err(e),
            Err(_) => raw_path.to_vec(),
        }
    };
    let path = resolved_path.as_slice();
    if let Some(st) = stages {
        let has_cmp = st.iter().any(|s| matches!(s, PipeStage::Compare(_)));
        let has_set = st.iter().any(|s| matches!(s, PipeStage::DisplaySet));
        let has_set_rel = st.iter().any(|s| matches!(s, PipeStage::DisplaySetRelative));
        let has_detail = st.iter().any(|s| matches!(s, PipeStage::DisplayDetail));
        let has_omit = st.iter().any(|s| matches!(s, PipeStage::DisplayOmit));
        let has_json = st.iter().any(|s| matches!(s, PipeStage::DisplayJson));
        let has_xml = st.iter().any(|s| matches!(s, PipeStage::DisplayXml));
        let inh_stage = st.iter().find_map(|s| match s {
            PipeStage::DisplayInheritance { no_comments } => Some(*no_comments),
            _ => None,
        });
        let has_inh = inh_stage.is_some();
        let non_inh_fmt_count = usize::from(has_cmp)
            + usize::from(has_set)
            + usize::from(has_set_rel)
            + usize::from(has_detail)
            + usize::from(has_omit)
            + usize::from(has_json)
            + usize::from(has_xml);
        // Allow chaining `| display inheritance [no-comments] | display set [relative]`;
        // reject other conflicting combinations.
        let invalid_combo = if has_inh {
            non_inh_fmt_count > 1 || (non_inh_fmt_count == 1 && !has_set && !has_set_rel)
        } else {
            non_inh_fmt_count > 1
        };
        if invalid_combo {
            return CliOutput::err(
                "error: conflicting configuration pipe stages (combine only one of '| compare', '| display set', '| display detail', '| display omit', '| display json', '| display xml', or '| display inheritance [| display set]')",
            );
        }
        if !path.is_empty() && !has_cmp && !has_inh && j.active.get_path(path).is_none() {
            return CliOutput::err(format!("error: configuration path '{}' not found", path.join(" ")));
        }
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
                        let cand_root = if session.config_mode == ConfigEditMode::Private {
                            session.private_candidate.as_ref().unwrap_or(&j.active)
                        } else {
                            &j.candidate
                        };
                        let c = if path.is_empty() {
                            cand_root
                        } else {
                            cand_root.get_path(path).unwrap_or(&empty)
                        };
                        diff_configs(a, c)
                    }
                    Some(0) => String::new(),
                    Some(n) => {
                        let Some(entry) = j.rollbacks.get(*n - 1) else {
                            return CliOutput::err(format!("error: rollback {n} not found"));
                        };
                        let empty = ConfigNode::default();
                        let a = if path.is_empty() {
                            &entry.config
                        } else {
                            entry.config.get_path(path).unwrap_or(&empty)
                        };
                        let c = if path.is_empty() {
                            &j.active
                        } else {
                            j.active.get_path(path).unwrap_or(&empty)
                        };
                        diff_configs(a, c)
                    }
                };
                return CliOutput::ok(if d.is_empty() {
                    "No uncommitted differences".into()
                } else {
                    d
                });
            }
        }
        if let Some(no_comments) = inh_stage {
            if has_set || has_set_rel {
                let expanded = j.active.expanded_with_groups();
                if !path.is_empty() && expanded.get_path(path).is_none() {
                    return CliOutput::err(format!(
                        "error: configuration path '{}' not found",
                        path.join(" ")
                    ));
                }
                let lines = if has_set_rel {
                    if let Some(sub_node) = expanded.get_path(path) {
                        sub_node.render_set_relative()
                    } else {
                        Vec::new()
                    }
                } else if path.is_empty() {
                    expanded.render_set(&[])
                } else if let Some(sub_node) = expanded.get_path(path) {
                    sub_node.render_set(path)
                } else {
                    Vec::new()
                };
                return CliOutput::ok(lines.join("\n"));
            }
            let text = j.active.render_with_inheritance_opts(path, no_comments);
            if text.is_empty() {
                if !path.is_empty() {
                    return CliOutput::err(format!(
                        "error: configuration path '{}' not found",
                        path.join(" ")
                    ));
                }
                return CliOutput::ok("## Empty configuration");
            }
            if path.is_empty() {
                let ver = effective_junos_version(dev);
                let last_commit = j
                    .active_commit
                    .as_ref()
                    .map(|c| format!("{} by {}", c.timestamp, c.user))
                    .unwrap_or_else(|| "active".to_string());
                return CliOutput::ok(format!("## Last commit: {last_commit}\nversion {ver};\n{text}"));
            }
            return CliOutput::ok(text);
        }
        if has_set_rel {
            let lines = if let Some(sub_node) = j.active.get_path(path) {
                sub_node.render_set_relative()
            } else {
                Vec::new()
            };
            return CliOutput::ok(lines.join("\n"));
        }
        if has_set {
            let lines = if path.is_empty() {
                j.active.render_set(&[])
            } else if let Some(sub_node) = j.active.get_path(path) {
                sub_node.render_set(path)
            } else {
                Vec::new()
            };
            return CliOutput::ok(lines.join("\n"));
        }
        if has_detail {
            let text = j.active.render_detail(path);
            return CliOutput::ok(if text.is_empty() {
                "## Empty configuration".into()
            } else {
                text
            });
        }
        if has_omit {
            let text = j.active.render_omit(path);
            return CliOutput::ok(if text.is_empty() {
                "## Empty configuration".into()
            } else {
                text
            });
        }
        if has_json {
            return CliOutput::ok(j.active.render_json(path));
        }
        if has_xml {
            let xml = j.active.render_xml(path);
            return CliOutput::ok(if xml.is_empty() {
                "<configuration/>".into()
            } else {
                xml
            });
        }
    }
    if !path.is_empty() && j.active.get_path(path).is_none() {
        return CliOutput::err(format!("error: configuration path '{}' not found", path.join(" ")));
    }
    let text = j.active.render_hierarchical(path);
    if text.is_empty() {
        return CliOutput::ok("## Empty configuration");
    }
    CliOutput::ok(text)
}

fn has_unit0_omitted_by_vlan_tagging(dev: &Device, iface: &Interface) -> bool {
    if iface.name.contains('.') || iface.name == "lo0" {
        return false;
    }
    if dev.interfaces.contains_key(&format!("{}.0", iface.name)) {
        return false;
    }
    let active = effective_active_config(dev);
    let Some(if_node) = active
        .get_path(&["interfaces".into(), iface.name.clone()])
        .filter(|n| n.active)
    else {
        return false;
    };
    let vlan_tagged = if_node
        .children
        .get("vlan-tagging")
        .is_some_and(|n| n.active)
        || if_node
            .children
            .get("flexible-vlan-tagging")
            .is_some_and(|n| n.active);
    if !vlan_tagged {
        return false;
    }
    let has_unit_0 = if_node
        .get_path(&["unit".into(), "0".into()])
        .is_some_and(|n| n.active);
    !has_unit_0
}

fn show_interfaces(dev: &Device, tokens: &[String], arg_start: usize) -> CliOutput {
    let args = tokens.get(arg_start..).unwrap_or(&[]);
    let mut mode = "default";
    let mut filter_if: Option<&str> = None;

    const IF_MODES: &[&str] = &[
        "brief",
        "descriptions",
        "detail",
        "extensive",
        "media",
        "statistics",
        "terse",
    ];
    for (idx, arg) in args.iter().enumerate() {
        let low = arg.to_ascii_lowercase();
        match resolve_command_name(&low, IF_MODES) {
            Ok("terse") => mode = "terse",
            Ok("brief") => mode = "brief",
            Ok("descriptions") => mode = "descriptions",
            Ok("extensive") => mode = "extensive",
            Ok("detail" | "statistics") => mode = "detail",
            Ok("media") => mode = "media",
            Ok(_) => unreachable!(),
            Err(e) if e.contains("ambiguous") => return CliOutput::err(e),
            Err(_) if filter_if.is_none() => filter_if = Some(arg.as_str()),
            Err(_) => {
                return CliOutput::err(syntax_caret(
                    tokens,
                    arg_start + idx,
                    "unknown 'show interfaces' argument",
                ));
            }
        }
    }

    let has_matching_if = |iface: &Interface| -> bool {
        let Some(f) = filter_if else {
            return true;
        };
        if iface.name == f {
            return true;
        }
        if !f.contains('.') {
            return iface.name.starts_with(&format!("{f}."));
        }
        if !f.starts_with("irb.") && !f.starts_with("vlan.") && !f.starts_with("st0.") {
            let base = f.split('.').next().unwrap_or(f);
            if iface.name == base && f.ends_with(".0") && !dev.interfaces.contains_key(f) {
                if has_unit0_omitted_by_vlan_tagging(dev, iface) {
                    return false;
                }
                return !iface.is_logical || iface.name == "lo0" || iface.name.starts_with("ae");
            }
        }
        false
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
                let is_base_logical_with_unit0 =
                    !iface.name.contains('.') && (iface.name == "lo0" || iface.name.starts_with("ae"));
                let omit_unit0 = has_unit0_omitted_by_vlan_tagging(dev, iface);
                let has_explicit_subifs = (!iface.is_logical || is_base_logical_with_unit0)
                    && dev
                        .interfaces
                        .keys()
                        .any(|k| k.starts_with(&format!("{}.", iface.name)));
                let has_unit0_config = !omit_unit0
                    && (!iface.ipv4.is_empty()
                        || !iface.ipv6.is_empty()
                        || matches!(
                            iface.port_mode,
                            SwitchPortMode::Access { .. } | SwitchPortMode::Trunk { .. }
                        )
                        || !iface.unit_description.is_empty()
                        || dev.lag_members.contains_key(&iface.name)
                        || filter_if.is_some_and(|f| f == format!("{}.0", iface.name)));
                let emit_unit_zero = !omit_unit0
                    && (!iface.is_logical || is_base_logical_with_unit0)
                    && (!has_explicit_subifs || has_unit0_config)
                    && !iface.name.starts_with("irb")
                    && !iface.name.starts_with("vlan");
                let (proto, local) = if let Some(ae) = dev.lag_members.get(&iface.name) {
                    ("aenet", format!("--> {ae}.0"))
                } else {
                    iface_proto_local(iface)
                };
                let mut extra_addrs: Vec<(&'static str, String)> = Vec::new();
                if !dev.lag_members.contains_key(&iface.name) {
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
                } else if (!iface.is_logical || is_base_logical_with_unit0)
                    && (has_explicit_subifs || omit_unit0)
                {
                    out.push_str(&format!(
                        "{:<23} {:<5} {:<4}\n",
                        iface.name, admin, link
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
                } else if iface.is_logical && !iface.unit_description.is_empty() && iface.description.is_empty() {
                    out.push_str(&format!(
                        "{:<15} {:<5} {:<4} {}\n",
                        iface.name, admin, link, iface.unit_description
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
                    let hdr_kind = if iface.is_logical {
                        "Logical interface"
                    } else {
                        "Physical interface"
                    };
                    out.push_str(&format!(
                        "{hdr_kind}: {}, {admin}, Physical link is {link}\n  Current address: {}, Mode: {mode_str}\n  Traffic: rx {} frames, tx {} frames\n",
                        iface.name, iface.mac, iface.rx_frames, iface.tx_frames
                    ));
                    if !iface.description.is_empty() {
                        out.push_str(&format!("  Description: {}\n", iface.description));
                    }
                    if !iface.unit_description.is_empty()
                        && iface.unit_description != iface.description
                    {
                        out.push_str(&format!("  Unit 0 Description: {}\n", iface.unit_description));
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
                    if !iface.is_logical {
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
                    } else if mode == "media" {
                        out.push_str(&format!(
                            "Logical interface: {}, {admin}, Link is {link}\n\
                             \x20 Traffic statistics:\n\
                             \x20  Input  bytes  : {:>18}\n\
                             \x20  Output bytes  : {:>18}\n\
                             \x20  Input  packets: {:>18}\n\
                             \x20  Output packets: {:>18}\n",
                            iface.name,
                            iface.rx_frames * 64,
                            iface.tx_frames * 64,
                            iface.rx_frames,
                            iface.tx_frames
                        ));
                    }
                    if mode != "media" && !has_unit0_omitted_by_vlan_tagging(dev, iface) {
                        let unit_name = if iface.name.contains('.') {
                            iface.name.clone()
                        } else {
                            format!("{}.0", iface.name)
                        };
                        let indent = if iface.is_logical { "" } else { "  " };
                        out.push_str(&format!(
                            "{indent}Logical interface {unit_name} (Index {}) (SNMP ifIndex {})\n\
                             {indent}  Flags: SNMP-Traps 0x4000 Encapsulation: ENET2\n",
                            68 + idx,
                            snmp_index + 1
                        ));
                        let desc_to_show = if iface.is_logical && !iface.description.is_empty() {
                            iface.description.as_str()
                        } else {
                            iface.unit_description.as_str()
                        };
                        if !desc_to_show.is_empty() {
                            out.push_str(&format!("{indent}  Description: {desc_to_show}\n"));
                        }
                        if iface.is_logical && (mode == "extensive" || mode == "detail") {
                            out.push_str(&format!(
                                "{indent}  Traffic statistics:\n\
                                 {indent}   Input  bytes  : {:>18}\n\
                                 {indent}   Output bytes  : {:>18}\n\
                                 {indent}   Input  packets: {:>18}\n\
                                 {indent}   Output packets: {:>18}\n",
                                iface.rx_frames * 64,
                                iface.tx_frames * 64,
                                iface.rx_frames,
                                iface.tx_frames
                            ));
                        }
                        if let Some(ae) = dev.lag_members.get(&iface.name) {
                            out.push_str(&format!("{indent}  Protocol aenet, AE bundle: {ae}.0\n"));
                        } else {
                            if !iface.ipv4.is_empty() {
                                out.push_str(&format!("{indent}  Protocol inet, Mode: {mode_str}\n"));
                                for cidr in &iface.ipv4 {
                                    out.push_str(&format!("{indent}    Addresses, Local: {cidr}\n"));
                                }
                            }
                            if !iface.ipv6.is_empty() {
                                out.push_str(&format!("{indent}  Protocol inet6, Mode: {mode_str}\n"));
                                for cidr in &iface.ipv6 {
                                    out.push_str(&format!("{indent}    Addresses, Local: {cidr}\n"));
                                }
                            }
                            if iface.ipv4.is_empty() && iface.ipv6.is_empty() {
                                let proto = if matches!(
                                    iface.port_mode,
                                    SwitchPortMode::Access { .. } | SwitchPortMode::Trunk { .. }
                                ) {
                                    "eth-switch"
                                } else {
                                    "none"
                                };
                                out.push_str(&format!("{indent}  Protocol {proto}, Mode: {mode_str}\n"));
                            }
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

fn format_es_unit(name: &str) -> String {
    if name.contains('.') {
        name.to_string()
    } else {
        format!("{name}.0")
    }
}

fn is_switch_port_candidate(dev: &Device, iface: &Interface) -> bool {
    (!iface.is_logical && !dev.lag_members.contains_key(&iface.name) && iface.name != "lo0")
        || iface.name.starts_with("ae")
}

fn vlan_members(dev: &Device, vlan_id: u16) -> Vec<(String, bool, bool)> {
    // Returns (if_unit, is_active, is_tagged)
    let mut out = Vec::new();
    for iface in dev
        .interfaces
        .values()
        .filter(|i| is_switch_port_candidate(dev, i))
    {
        match &iface.port_mode {
            SwitchPortMode::Access { vlan_id: v } if *v == vlan_id => {
                out.push((format_es_unit(&iface.name), iface.is_up(), false));
            }
            SwitchPortMode::Trunk {
                allowed_vlans,
                native_vlan,
            } if allowed_vlans.contains(&vlan_id) => {
                let tagged = *native_vlan != Some(vlan_id);
                out.push((format_es_unit(&iface.name), iface.is_up(), tagged));
            }
            _ => {}
        }
    }
    out
}

fn show_vlans(dev: &Device, tokens: &[String], arg_start: usize) -> CliOutput {
    let args = tokens.get(arg_start..).unwrap_or(&[]);
    let mut mode = "brief";
    let mut explicit_mode = false;
    let mut target_vlan: Option<&str> = None;

    const VLAN_MODES: &[&str] = &["brief", "detail", "extensive", "summary"];
    for (idx, arg) in args.iter().enumerate() {
        let low = arg.to_ascii_lowercase();
        // Exact VLAN name or numeric ID match takes priority over mode flags.
        let matches_existing_vlan = dev
            .vlans
            .values()
            .any(|v| v.name == *arg || v.vlan_id.to_string() == *arg);
        if matches_existing_vlan && target_vlan.is_none() {
            target_vlan = Some(arg.as_str());
            if !explicit_mode {
                mode = "detail";
            }
            continue;
        }
        match resolve_command_name(&low, VLAN_MODES) {
            Ok("brief") if !explicit_mode => {
                mode = "brief";
                explicit_mode = true;
            }
            Ok("detail" | "extensive") if !explicit_mode => {
                mode = "detail";
                explicit_mode = true;
            }
            Ok("summary") if !explicit_mode => {
                mode = "summary";
                explicit_mode = true;
            }
            Ok(_) => {
                return CliOutput::err(syntax_caret(
                    tokens,
                    arg_start + idx,
                    "unexpected 'show vlans' argument",
                ));
            }
            Err(e) if e.contains("ambiguous") => {
                if matches_existing_vlan && target_vlan.is_none() {
                    target_vlan = Some(arg.as_str());
                    if !explicit_mode {
                        mode = "detail";
                    }
                } else {
                    return CliOutput::err(e);
                }
            }
            Err(_) if target_vlan.is_none() => {
                target_vlan = Some(arg.as_str());
                if !explicit_mode {
                    mode = "detail";
                }
            }
            Err(_) => {
                return CliOutput::err(syntax_caret(
                    tokens,
                    arg_start + idx,
                    "unexpected 'show vlans' argument",
                ));
            }
        }
    }

    if mode == "summary" {
        if target_vlan.is_some() {
            return CliOutput::err("error: cannot specify VLAN name with 'summary'");
        }
        let total = dev.vlans.len();
        let mut tagged_vlans = 0usize;
        let mut untagged_vlans = 0usize;
        for v in dev.vlans.values() {
            let members = vlan_members(dev, v.vlan_id);
            let has_tagged = members.iter().any(|(_, _, t)| *t);
            let has_untagged = members.iter().any(|(_, _, t)| !*t);
            if has_tagged {
                tagged_vlans += 1;
            } else if has_untagged {
                untagged_vlans += 1;
            }
        }
        return CliOutput::ok(format!(
            "VLANs summary:\n    Total: {total},   Configured VLANs: {total}\n    Internal VLANs: 0,  Temporary VLANs: 0\n\nDot1q VLANs summary:\n    Total: {total},  Tagged VLANs: {tagged_vlans}, Untagged VLANs: {untagged_vlans}"
        ));
    }

    if dev.vlans.is_empty() {
        if let Some(name) = target_vlan {
            return CliOutput::err(format!("error: vlan {name} not found"));
        }
        return CliOutput::ok("No VLANs configured.");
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
    let resolved_es = match resolve_command_name(
        &sub,
        &["interfaces", "mac-learning-log", "statistics", "table"],
    ) {
        Ok(v) => v,
        Err(e) => {
            if e.contains("ambiguous") {
                return CliOutput::err(e);
            }
            return CliOutput::err(syntax_caret(
                tokens,
                arg_start,
                "unknown 'show ethernet-switching' argument",
            ));
        }
    };

    if resolved_es == "interfaces" {
        return show_eth_sw_interfaces(dev, tokens, arg_start + 1);
    }
    if resolved_es == "table" {
        return show_eth_sw_table(dev, tokens, arg_start + 1);
    }
    if args.len() > 1 {
        return CliOutput::err(syntax_caret(
            tokens,
            arg_start + 1,
            "unknown 'show ethernet-switching' argument",
        ));
    }
    if resolved_es == "mac-learning-log" {
        if !(dev.kind.is_switch() && dev.os_mode == SwitchOsMode::Legacy) {
            return CliOutput::err(
                "error: 'show ethernet-switching mac-learning-log' is only supported in Legacy Non-ELS mode",
            );
        }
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
                format!("was learned on {}", format_es_unit(&e.interface))
            } else {
                "was added".to_string()
            };
            out.push_str(&format!("vlan_name {vname} mac {} {verb}\n", e.mac));
        }
        return CliOutput::ok(out);
    }
    if resolved_es == "statistics" {
        if !(dev.kind.is_switch() && dev.os_mode == SwitchOsMode::Legacy) {
            return CliOutput::err(
                "error: 'show ethernet-switching statistics' is only supported in Legacy Non-ELS mode",
            );
        }
        let mut rx_total = 0u64;
        let mut tx_total = 0u64;
        for iface in dev
            .interfaces
            .values()
            .filter(|i| !i.is_logical && i.name != "lo0" && !matches!(i.port_mode, SwitchPortMode::Routed))
        {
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

fn effective_stp_port_state<'a>(dev: &'a Device, if_name: &str) -> Option<&'a StpPortState> {
    if let Some(sp) = dev.stp_ports.get(if_name) {
        return Some(sp);
    }
    if if_name.starts_with("ae") {
        let mut best: Option<&StpPortState> = None;
        for (member, ae) in &dev.lag_members {
            if ae != if_name {
                continue;
            }
            if let Some(sp) = dev.stp_ports.get(member) {
                best = match best {
                    None => Some(sp),
                    Some(prev) => {
                        // Prefer Forwarding over Blocking, and Root over Designated
                        let rank = |s: &StpPortState| match (s.state, s.role) {
                            (StpState::Forwarding, StpRole::Root) => 3,
                            (StpState::Forwarding, StpRole::Designated) => 2,
                            (StpState::Forwarding, _) => 1,
                            (StpState::Blocking, _) => 0,
                        };
                        if rank(sp) > rank(prev) {
                            Some(sp)
                        } else {
                            Some(prev)
                        }
                    }
                };
            }
        }
        return best;
    }
    None
}

fn show_eth_sw_interfaces(dev: &Device, tokens: &[String], arg_start: usize) -> CliOutput {
    let args = tokens.get(arg_start..).unwrap_or(&[]);
    let mut mode = "brief";
    let mut filter_if: Option<&str> = None;

    for (idx, arg) in args.iter().enumerate() {
        let low = arg.to_ascii_lowercase();
        match resolve_command_name(&low, &["brief", "detail", "summary"]) {
            Ok("brief") => mode = "brief",
            Ok("detail") => mode = "detail",
            Ok("summary") => mode = "summary",
            Ok(_) => unreachable!(),
            Err(e) if e.contains("ambiguous") => return CliOutput::err(e),
            Err(_) if filter_if.is_none() => {
                filter_if = Some(arg.split('.').next().unwrap_or(arg.as_str()));
            }
            Err(_) => {
                return CliOutput::err(syntax_caret(
                    tokens,
                    arg_start + idx,
                    "unknown 'show ethernet-switching interfaces' argument",
                ));
            }
        }
    }

    let sw_ifs: Vec<(usize, &Interface)> = dev
        .interfaces
        .values()
        .enumerate()
        .filter(|(_, i)| is_switch_port_candidate(dev, i) && !matches!(i.port_mode, SwitchPortMode::Routed))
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
            let stp_blk = effective_stp_port_state(dev, &iface.name)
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
            let unit_name = format_es_unit(&iface.name);
            out.push_str(&format!(
                "Interface: {unit_name}, Index: {}, State: {state}, Port mode: {port_mode}\n\
                 Ether type for the interface: 0x8100\n\
                 VLAN membership:\n",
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

    // ELS (EX3400 / EX4300 / SRX300) vs Legacy (EX2200 Non-ELS) brief format
    if dev.kind.supports_ethernet_switching() && dev.os_mode == SwitchOsMode::Els {
        let mut out = format!(
            "Routing Instance Name : default-switch\n{:<19} {:<10} {:<17} {:<5} {:<9} {}\n",
            "Logical Interface", "Switching", "VLAN members", "Tag", "Tagging", "Blocking"
        );
        for (_, iface) in sw_ifs {
            let switching = if iface.is_up() { "Enabled" } else { "Disabled" };
            let stp_blk = effective_stp_port_state(dev, &iface.name)
                .is_some_and(|s| s.state == StpState::Blocking);
            let blocking = if !iface.admin_up {
                "disabled"
            } else if stp_blk || !iface.is_up() {
                "blocked by STP"
            } else {
                "unblocked"
            };
            let unit_name = format_es_unit(&iface.name);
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
                    if allowed_vlans.is_empty() {
                        out.push_str(&format!(
                            "{:<19} {:<10} {:<17} {:<5} {:<9} {}\n",
                            unit_name, switching, "none", "-", "-", blocking
                        ));
                    }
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
        let stp_blk = effective_stp_port_state(dev, &iface.name)
            .is_some_and(|s| s.state == StpState::Blocking);
        let blocking = if !iface.admin_up {
            "disabled"
        } else if stp_blk || !iface.is_up() {
            "blocked by STP"
        } else {
            "unblocked"
        };
        let unit_name = format_es_unit(&iface.name);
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
                if allowed_vlans.is_empty() {
                    out.push_str(&format!(
                        "{:<12} {:<6} {:<19} {:<5} {:<8} {}\n",
                        unit_name, state, "none", "-", "-", blocking
                    ));
                }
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

fn show_eth_sw_table(dev: &Device, tokens: &[String], arg_start: usize) -> CliOutput {
    let args = tokens.get(arg_start..).unwrap_or(&[]);
    let mut mode = "brief";
    let mut filter_vlan: Option<u16> = None;
    let mut filter_if: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        let low = args[i].to_ascii_lowercase();
        match resolve_command_name(
            &low,
            &["brief", "detail", "extensive", "interface", "summary", "vlan"],
        ) {
            Ok("brief") => mode = "brief",
            Ok("detail" | "extensive") => mode = "detail",
            Ok("summary") => mode = "summary",
            Ok("vlan") => {
                let Some(vtok) = args.get(i + 1) else {
                    return CliOutput::err("error: missing VLAN name or ID after 'vlan'");
                };
                filter_vlan = match vtok.parse::<u16>() {
                    Ok(vid) if dev.vlans.contains_key(&vid) => Some(vid),
                    Ok(_) => None,
                    Err(_) => dev.vlans.values().find(|v| v.name == *vtok).map(|v| v.vlan_id),
                };
                if filter_vlan.is_none() {
                    return CliOutput::err(format!("error: vlan '{vtok}' not found"));
                }
                i += 1;
            }
            Ok("interface") => {
                let Some(itok) = args.get(i + 1) else {
                    return CliOutput::err("error: missing interface name after 'interface'");
                };
                let normalized = if dev.interfaces.contains_key(itok.as_str()) {
                    itok.clone()
                } else {
                    itok.split('.').next().unwrap_or(itok.as_str()).to_string()
                };
                if !dev.interfaces.contains_key(&normalized) {
                    return CliOutput::err(format!("error: interface '{itok}' not found"));
                }
                filter_if = Some(normalized);
                i += 1;
            }
            Ok(_) => unreachable!(),
            Err(e) if e.contains("ambiguous") => return CliOutput::err(e),
            Err(_) => {
                return CliOutput::err(syntax_caret(
                    tokens,
                    arg_start + i,
                    "unknown 'show ethernet-switching table' argument",
                ));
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
        let matching_vlans: Vec<_> = dev
            .vlans
            .values()
            .filter(|v| filter_vlan.is_none_or(|fv| v.vlan_id == fv))
            .filter(|v| {
                filter_if.as_ref().is_none_or(|fi| {
                    vlan_members(dev, v.vlan_id)
                        .iter()
                        .any(|(m, _, _)| m == fi || m.split('.').next() == Some(fi.as_str()))
                })
            })
            .collect();
        let svi_cnt = matching_vlans
            .iter()
            .filter(|v| v.l3_interface.is_some())
            .count();
        let flood_cnt = matching_vlans.len();
        return CliOutput::ok(format!(
            "    Total                               : {}\n\
             \x20   L3 receive route entries            : {svi_cnt}\n\
             \x20   Dynamic entries                     : {learned_cnt}\n\
             \x20   Static entries                      : {static_cnt}\n\
             \x20   Flood entries                       : {flood_cnt}",
            learned_cnt + static_cnt + svi_cnt + flood_cnt
        ));
    }

    if mode == "detail" {
        if entries.is_empty() {
            return CliOutput::ok("Ethernet-switching table (detail): 0 entries");
        }
        let mut out = String::new();
        for e in &entries {
            let vname = dev
                .vlans
                .get(&e.vlan_id)
                .map(|v| v.name.as_str())
                .unwrap_or("unknown");
            out.push_str(&format!(
                "VLAN: {vname} (tag {}), MAC: {}, Type: {}, Age: 0, Logical interface: {}\n",
                e.vlan_id,
                e.mac,
                if e.dynamic { "Learn" } else { "Static" },
                format_es_unit(&e.interface)
            ));
        }
        return CliOutput::ok(out);
    }

    // ELS MAC table format vs EX2200 Non-ELS format
    if dev.kind.supports_ethernet_switching() && dev.os_mode == SwitchOsMode::Els {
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
                "   {:<17} {:<19} {:<10} {}\n",
                vname,
                e.mac.to_string(),
                flags,
                format_es_unit(&e.interface)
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
            "  {:<17} {:<17} {:<12} {:>3} {}\n",
            vname,
            e.mac.to_string(),
            if e.dynamic { "Learn" } else { "Static" },
            0,
            format_es_unit(&e.interface)
        ));
    }
    CliOutput::ok(out)
}

fn show_spanning_tree(dev: &Device, tokens: &[String], arg_start: usize) -> CliOutput {
    let args = tokens.get(arg_start..).unwrap_or(&[]);
    let sub = args.first().map(|s| s.to_ascii_lowercase()).unwrap_or_else(|| "bridge".into());
    let resolved = match resolve_command_name(&sub, &["bridge", "interface", "mstp", "statistics"]) {
        Ok(v) => v,
        Err(e) if e.contains("ambiguous") => return CliOutput::err(e),
        Err(_) => {
            return CliOutput::err(syntax_caret(
                tokens,
                arg_start,
                "unknown 'show spanning-tree' argument",
            ));
        }
    };
    let max_args = if resolved == "interface" { 2 } else { 1 };
    if args.len() > max_args {
        return CliOutput::err(syntax_caret(tokens, arg_start + max_args, "unexpected argument"));
    }
    let filter_if = if resolved == "interface" {
        args.get(1).map(|s| s.as_str())
    } else {
        None
    };
    if let Some(f) = filter_if {
        let base = f.strip_suffix(".0").unwrap_or(f);
        if !dev.interfaces.contains_key(f) && !dev.interfaces.contains_key(base) {
            return CliOutput::err(format!("error: interface '{f}' not found"));
        }
    }
    let base_mac = dev
        .interfaces
        .values()
        .next()
        .map(|i| i.mac.to_string())
        .unwrap_or_else(|| "02:4a:00:00:00:00".to_string());

    let (proto_name, prio, hello, max_age, fwd_delay) = detect_stp_params(dev);

    let stp_disabled = proto_name == "None (Disabled)";

    if resolved == "bridge" || resolved == "mstp" {
        if proto_name == "VSTP" && !stp_disabled {
            let mut vstp_vlans: BTreeSet<u16> = BTreeSet::new();
            for k in dev.stp_ports.keys() {
                if let Some(rest) = k.strip_prefix("vlan:") {
                    if let Some((vid_s, _)) = rest.split_once(':') {
                        if let Ok(vid) = vid_s.parse::<u16>() {
                            vstp_vlans.insert(vid);
                        }
                    }
                }
            }
            if !vstp_vlans.is_empty() {
                let active = effective_active_config(dev);
                let mut out = String::new();
                for (v_idx, vid) in vstp_vlans.iter().enumerate() {
                    if v_idx > 0 {
                        out.push('\n');
                    }
                    let prefix = format!("vlan:{vid}:");
                    let vlan_ports: Vec<&StpPortState> = dev
                        .stp_ports
                        .iter()
                        .filter(|(k, _)| k.starts_with(&prefix))
                        .map(|(_, s)| s)
                        .collect();
                    let vid_prio = active
                        .get_path(&["protocols".into(), "vstp".into(), "vlan".into()])
                        .filter(|n| n.active)
                        .and_then(|vr| {
                            let by_id = vr
                                .children
                                .get(&vid.to_string())
                                .filter(|n| n.active)
                                .and_then(|v| first_leaf(v, "bridge-priority"));
                            let by_name = dev.vlans.get(vid).and_then(|vl| {
                                vr.children
                                    .get(&vl.name)
                                    .filter(|n| n.active)
                                    .and_then(|v| first_leaf(v, "bridge-priority"))
                            });
                            let by_all = vr
                                .children
                                .get("all")
                                .filter(|n| n.active)
                                .and_then(|v| first_leaf(v, "bridge-priority"));
                            by_id.or(by_name).or(by_all)
                        })
                        .map(|v| {
                            parse_bridge_priority(&v)
                                .map(|p| p.to_string())
                                .unwrap_or_else(|| v.replace('k', "000"))
                        })
                        .unwrap_or_else(|| prio.clone());
                    let root_id = vlan_ports
                        .first()
                        .map(|s| s.root_id.clone())
                        .unwrap_or_else(|| format!("{vid_prio}.{base_mac}"));
                    let tc_count = usize::from(!vlan_ports.is_empty());
                    out.push_str(&format!(
                        "STP bridge parameters for VLAN {vid}\n\
                         Context ID                          : 0\n\
                         Enabled protocol                    : VSTP\n\
                         \x20 Root ID                           : {root_id}\n\
                         \x20 Hello time                        : {hello} seconds\n\
                         \x20 Maximum age                       : {max_age} seconds\n\
                         \x20 Forward delay                     : {fwd_delay} seconds\n\
                         \x20 Message age                       : 0\n\
                         \x20 Number of topology changes        : {tc_count}\n\
                         \x20 Local parameters\n\
                         \x20   Bridge ID                       : {vid_prio}.{base_mac}\n\
                         \x20   Extended system ID              : {vid}\n\
                         \x20   Internal instance ID            : {vid}\n"
                    ));
                }
                return CliOutput::ok(out);
            }
        }
        let root_id = if stp_disabled {
            format!("{prio}.{base_mac}")
        } else {
            dev.stp_ports
                .values()
                .next()
                .map(|s| s.root_id.clone())
                .unwrap_or_else(|| format!("{prio}.{base_mac}"))
        };
        let tc_count = usize::from(!stp_disabled && !dev.stp_ports.is_empty());
        return CliOutput::ok(format!(
            "STP bridge parameters\n\
             Context ID                          : 0\n\
             Enabled protocol                    : {proto_name}\n\
             \x20 Root ID                           : {root_id}\n\
             \x20 Hello time                        : {hello} seconds\n\
             \x20 Maximum age                       : {max_age} seconds\n\
             \x20 Forward delay                     : {fwd_delay} seconds\n\
             \x20 Message age                       : 0\n\
             \x20 Number of topology changes        : {tc_count}\n\
             \x20 Local parameters\n\
             \x20   Bridge ID                       : {prio}.{base_mac}\n\
             \x20   Extended system ID              : 0\n\
             \x20   Internal instance ID            : 0"
        ));
    }

    if resolved == "interface" {
        if stp_disabled {
            return CliOutput::ok("Spanning tree protocol is disabled.");
        }
        // Collect per-VLAN VSTP instances if present in `dev.stp_ports` (`vlan:<vid>:<if>`)
        let mut vstp_vlans: BTreeSet<u16> = BTreeSet::new();
        if proto_name == "VSTP" {
            for k in dev.stp_ports.keys() {
                if let Some(rest) = k.strip_prefix("vlan:") {
                    if let Some((vid_s, _)) = rest.split_once(':') {
                        if let Ok(vid) = vid_s.parse::<u16>() {
                            vstp_vlans.insert(vid);
                        }
                    }
                }
            }
        }
        if !vstp_vlans.is_empty() {
            let mut out = String::new();
            for (v_idx, vid) in vstp_vlans.iter().enumerate() {
                if v_idx > 0 {
                    out.push('\n');
                }
                out.push_str(&format!(
                    "Spanning tree interface parameters for VLAN {vid}\n\n\
                     Interface    Port ID    Designated      Designated         Port    State  Role\n\
                     \x20                        port ID        bridge ID          Cost\n"
                ));
                let mut count = 0;
                for (idx, iface) in dev.interfaces.values().enumerate() {
                    if !is_switch_port_candidate(dev, iface)
                        || matches!(iface.port_mode, SwitchPortMode::Routed)
                        || !iface.is_up()
                    {
                        continue;
                    }
                    let es_name = format_es_unit(&iface.name);
                    if let Some(f) = filter_if {
                        if iface.name != f && es_name != f {
                            continue;
                        }
                    }
                    let Some(sp) = crate::protocols::stp_lag::stp_port_state_for_vlan(
                        dev,
                        &iface.name,
                        Some(*vid),
                    ) else {
                        continue;
                    };
                    count += 1;
                    let pid = format!("128:{}", 513 + idx);
                    out.push_str(&format!(
                        "{:<12} {:>7}      {:>7}  {:<18} {:<7} {:<6} {}\n",
                        es_name,
                        pid,
                        pid,
                        sp.designated_bridge_id.as_str(),
                        sp.cost,
                        sp.state.label(),
                        sp.role.label()
                    ));
                }
                if count == 0 {
                    out.push_str("(no active spanning-tree interfaces)\n");
                }
            }
            return CliOutput::ok(out);
        }
        let mut out = String::from(
            "Spanning tree interface parameters for instance 0\n\n\
             Interface    Port ID    Designated      Designated         Port    State  Role\n\
             \x20                        port ID        bridge ID          Cost\n",
        );
        let mut count = 0;
        for (idx, iface) in dev.interfaces.values().enumerate() {
            if !is_switch_port_candidate(dev, iface)
                || matches!(iface.port_mode, SwitchPortMode::Routed)
                || !iface.is_up()
            {
                continue;
            }
            let es_name = format_es_unit(&iface.name);
            if let Some(f) = filter_if {
                if iface.name != f && es_name != f {
                    continue;
                }
            }
            let (cost, des_br, state_lbl, role_lbl) =
                if let Some(sp) = effective_stp_port_state(dev, &iface.name) {
                    (
                        sp.cost,
                        sp.designated_bridge_id.as_str(),
                        sp.state.label(),
                        sp.role.label(),
                    )
                } else if iface.name.starts_with("ae") {
                    // Never fabricate `FWD DESG` when LAG STP state is absent
                    continue;
                } else {
                    // Standalone switched port without computed STP adjacency: show Discarding/Disabled, never fake FWD DESG
                    (20000, base_mac.as_str(), "DIS", "DIS")
                };
            count += 1;
            let pid = format!("128:{}", 513 + idx);
            out.push_str(&format!(
                "{:<12} {:>7}      {:>7}  {:<18} {:<7} {:<6} {}\n",
                format_es_unit(&iface.name),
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

    if resolved == "statistics" {
        let mut out = String::from("Interface    BPDUs Transmitted    BPDUs Received\n");
        for iface in dev
            .interfaces
            .values()
            .filter(|i| is_switch_port_candidate(dev, i) && i.is_up() && !matches!(i.port_mode, SwitchPortMode::Routed))
        {
            let (bpdu_tx, bpdu_rx) = if stp_disabled {
                (0usize, 0usize)
            } else {
                // Count per-VLAN VSTP instances if present; otherwise use single-instance STP role
                let suffix = format!(":{}", iface.name);
                let vstp_states: Vec<&StpPortState> = dev
                    .stp_ports
                    .iter()
                    .filter(|(k, _)| k.starts_with("vlan:") && k.ends_with(&suffix))
                    .map(|(_, s)| s)
                    .collect();
                if !vstp_states.is_empty() {
                    let tx = vstp_states
                        .iter()
                        .filter(|s| matches!(s.role, StpRole::Designated))
                        .count();
                    let rx = vstp_states
                        .iter()
                        .filter(|s| matches!(s.role, StpRole::Root | StpRole::Alternate))
                        .count();
                    (tx, rx)
                } else if let Some(sp) = effective_stp_port_state(dev, &iface.name) {
                    match sp.role {
                        StpRole::Designated => (1, 0),
                        StpRole::Root | StpRole::Alternate => (0, 1),
                    }
                } else {
                    (0, 0)
                }
            };
            out.push_str(&format!(
                "{:<12} {:<20} {}\n",
                format_es_unit(&iface.name),
                bpdu_tx,
                bpdu_rx
            ));
        }
        return CliOutput::ok(out);
    }

    unreachable!()
}

fn detect_stp_params(dev: &Device) -> (&'static str, String, String, String, String) {
    let mut proto = "RSTP";
    let mut prio = "32768".to_string();
    let mut hello = "2".to_string();
    let mut max_age = "20".to_string();
    let mut fwd = "15".to_string();

    let active = effective_active_config(dev);
    if let Some(pnode) = active.children.get("protocols").filter(|n| n.active) {
        let mut found_active = false;
        let mut any_disabled = false;
        // Mirror `stp_lag::parse_device_stp_config` priority: VSTP > MSTP > RSTP > STP.
        // Never let `rstp disable` short-circuit and hide an active `mstp` or `vstp` instance!
        for (name, key) in [
            ("VSTP", "vstp"),
            ("MSTP", "mstp"),
            ("RSTP", "rstp"),
            ("STP", "stp"),
        ] {
            if let Some(s) = pnode.children.get(key).filter(|n| n.active) {
                if s.children.get("disable").is_some_and(|n| n.active) {
                    any_disabled = true;
                    continue;
                }
                proto = name;
                found_active = true;
                let prio_raw = first_leaf(s, "bridge-priority")
                    .or_else(|| {
                        if key == "vstp" {
                            s.children
                                .get("vlan")
                                .filter(|n| n.active)
                                .and_then(|vr| {
                                    vr.children
                                        .get("all")
                                        .filter(|n| n.active)
                                        .and_then(|v| first_leaf(v, "bridge-priority"))
                                        .or_else(|| {
                                            vr.ordered_children()
                                                .into_iter()
                                                .filter(|(_, vn)| vn.active)
                                                .find_map(|(_, vn)| {
                                                    first_leaf(vn, "bridge-priority")
                                                })
                                        })
                                })
                        } else if key == "mstp" {
                            s.children
                                .get("msti")
                                .filter(|n| n.active)
                                .and_then(|mr| {
                                    mr.ordered_children()
                                        .into_iter()
                                        .filter(|(_, mn)| mn.active)
                                        .find_map(|(_, mn)| first_leaf(mn, "bridge-priority"))
                                })
                        } else {
                            None
                        }
                    });
                if let Some(v) = prio_raw {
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
        if !found_active && any_disabled {
            proto = "None (Disabled)";
        }
    }
    (proto, prio, hello, max_age, fwd)
}

fn is_lldp_disabled(dev: &Device) -> bool {
    effective_active_config(dev)
        .get_path(&["protocols".into(), "lldp".into(), "disable".into()])
        .is_some_and(|n| n.active)
}

fn is_lldp_if_disabled(dev: &Device, if_name: &str) -> bool {
    if is_lldp_disabled(dev) {
        return true;
    }
    effective_active_config(dev)
        .get_path(&[
            "protocols".into(),
            "lldp".into(),
            "interface".into(),
            if_name.into(),
            "disable".into(),
        ])
        .is_some_and(|n| n.active)
}

fn show_lldp(topo: &Topology, dev: &Device, tokens: &[String], arg_start: usize) -> CliOutput {
    let args = tokens.get(arg_start..).unwrap_or(&[]);
    if args.len() > 1 {
        return CliOutput::err(syntax_caret(
            tokens,
            arg_start + 1,
            "unknown 'show lldp' argument",
        ));
    }
    let resolved = if let Some(raw) = args.first() {
        let low = raw.to_ascii_lowercase();
        match resolve_command_name(
            &low,
            &["detail", "local-information", "neighbors", "statistics"],
        ) {
            Ok(v) => v,
            Err(e) if e.contains("ambiguous") => return CliOutput::err(e),
            Err(_) => {
                return CliOutput::err(syntax_caret(tokens, arg_start, "unknown 'show lldp' argument"));
            }
        }
    } else {
        "detail"
    };
    let lldp_disabled = is_lldp_disabled(dev);
    let chassis_mac = dev
        .interfaces
        .values()
        .next()
        .map(|i| i.mac.to_string())
        .unwrap_or_else(|| "02:4a:00:00:00:00".to_string());

    if resolved == "detail" {
        let active = effective_active_config(dev);
        let interval = active
            .get_path(&["protocols".into(), "lldp".into(), "advertisement-interval".into()])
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

    if resolved == "local-information" {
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
            effective_hw_model(dev),
            effective_junos_version(dev)
        );
        for (idx, iface) in dev
            .interfaces
            .values()
            .filter(|i| !i.is_logical && i.name != "lo0")
            .enumerate()
        {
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

    if resolved == "neighbors" {
        if lldp_disabled {
            return CliOutput::ok("LLDP is disabled.");
        }
        let mut rows = Vec::new();
        for n in dev.lldp_neighbors.values() {
            if is_lldp_if_disabled(dev, &n.local_if) {
                continue;
            }
            if dev
                .interfaces
                .get(&n.local_if)
                .is_some_and(|iface| !iface.is_up())
            {
                continue;
            }
            if let Some((_, peer_id, peer_if)) = topo.peer_of(dev.id, &n.local_if) {
                if let Some(peer) = topo.devices.get(&peer_id) {
                    if is_lldp_if_disabled(peer, &peer_if)
                        || peer.interfaces.get(&peer_if).is_some_and(|pi| !pi.is_up())
                    {
                        continue;
                    }
                }
            }
            rows.push(format!(
                "{:<18} {:<19} {:<19} {:<18} {}",
                n.local_if, "-", n.chassis_mac, n.port_id, n.system_name
            ));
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

    if resolved == "statistics" {
        let mut out = String::from("Interface    Parent Interface  Received  Unknown TLVs  Transmitted\n");
        for iface in dev
            .interfaces
            .values()
            .filter(|i| !i.is_logical && i.name != "lo0" && i.is_up())
        {
            let disabled = is_lldp_if_disabled(dev, &iface.name);
            let rx = if disabled || !dev.lldp_neighbors.contains_key(&iface.name) {
                0
            } else {
                1
            };
            let tx = if disabled { 0 } else { 1 };
            out.push_str(&format!(
                "{:<12} -                 {rx:<9} 0             {tx}\n",
                iface.name
            ));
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
    let resolved_sys = match resolve_command_name(
        &sub,
        &[
            "alarms",
            "commit",
            "configuration",
            "processes",
            "rollback",
            "services",
            "storage",
            "uptime",
            "users",
        ],
    ) {
        Ok(v) => v,
        Err(e) => {
            if e.contains("ambiguous") {
                return CliOutput::err(e);
            }
            return CliOutput::err(syntax_caret(tokens, arg_start, "unknown 'show system' argument"));
        }
    };

    if matches!(
        resolved_sys,
        "uptime" | "users" | "storage" | "commit" | "alarms" | "processes"
    ) && args.len() > 1
    {
        return CliOutput::err(syntax_caret(
            tokens,
            arg_start + 1,
            "unknown 'show system' argument",
        ));
    }

    if resolved_sys == "uptime" {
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
    if resolved_sys == "users" {
        return CliOutput::ok(format!(
            "fpc0:\n\
             --------------------------------------------------------------------------\n\
             12:00AM  up 5 mins, 1 user, load averages: 0.02, 0.04, 0.05\n\
             USER     TTY      FROM                              LOGIN@  IDLE WHAT\n\
             {:<8} u0       -                                12:00AM     - cli",
            session.user
        ));
    }
    if resolved_sys == "storage" {
        return CliOutput::ok(
            "fpc0:\n\
             --------------------------------------------------------------------------\n\
             Filesystem              Size       Used      Avail  Capacity   Mounted on\n\
             /dev/da0s1a             183M       111M        57M       66%  /\n\
             /dev/da0s3e             123M       3.8M       109M        3%  /var\n\
             /dev/da0s4d              62M        80K        57M        0%  /config",
        );
    }
    if resolved_sys == "commit" {
        let Some(j) = &dev.junos else {
            return CliOutput::ok("No commit history.");
        };
        let mut lines = Vec::new();
        let pending_note = j
            .commit_confirmed_remaining
            .map(|rem| format!(" [commit confirmed: {rem}s remaining]"))
            .unwrap_or_default();
        if let Some(at_spec) = j.pending_commit_at() {
            lines.push(format!("Pending commit at: {at_spec}"));
        }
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
    if resolved_sys == "alarms" {
        if dev.security.alarms.is_empty() {
            return CliOutput::ok("No alarms currently active");
        }
        return CliOutput::ok(format!(
            "{} alarms currently active\n{}",
            dev.security.alarms.len(),
            dev.security.alarms.join("\n")
        ));
    }
    if resolved_sys == "processes" {
        let mut out = String::from(
            "  PID TT  STAT      TIME COMMAND\n\
                 1 ??  ILs    0:01.02 /sbin/init\n\
               920 ??  Ss     0:03.10 /usr/sbin/mgd -N\n\
               945 ??  Ss     0:05.42 /usr/sbin/rpd -N\n\
               960 ??  Ss     0:02.18 /usr/sbin/dcd -N",
        );
        if matches!(dev.kind, DeviceKind::Router | DeviceKind::Srx) {
            out.push_str(
                "\n  972 ??  Ss     0:04.05 /usr/sbin/flowd_srx -N\n\
                  988 ??  Ss     0:01.40 /usr/sbin/iked -N",
            );
        }
        return CliOutput::ok(out);
    }
    if resolved_sys == "services" {
        if let Some(s1) = args.get(1) {
            if resolve_command_name(&s1.to_ascii_lowercase(), &["dhcp"]).is_ok() {
                if !dev.kind.is_l3_capable() {
                    return CliOutput::err("error: 'show system services dhcp' is not supported on this device platform");
                }
                return show_dhcp(dev, tokens, arg_start + 2);
            }
            return CliOutput::err(syntax_caret(
                tokens,
                arg_start + 1,
                "unknown 'show system services' argument",
            ));
        }
        let active = effective_active_config(dev);
        let configured: Vec<String> = active
            .get_path(&["system".into(), "services".into()])
            .filter(|n| n.active)
            .map(|n| {
                n.children
                    .iter()
                    .filter(|(_, c)| c.active)
                    .map(|(k, _)| k.clone())
                    .collect()
            })
            .unwrap_or_default();
        if configured.is_empty() {
            return CliOutput::ok("System services: ssh, netconf, web-management");
        }
        return CliOutput::ok(format!("System services: {}", configured.join(", ")));
    }
    if resolved_sys == "configuration" {
        return show_configuration(dev, session, &args[1..], stages);
    }
    if resolved_sys == "rollback" {
        let Some(j) = &dev.junos else {
            return CliOutput::err("error: no Junos config");
        };
        if args
            .get(1)
            .is_some_and(|a| resolve_command_name(&a.to_ascii_lowercase(), &["compare"]).is_ok())
        {
            if args.len() > 4 {
                return CliOutput::err(syntax_caret(
                    tokens,
                    arg_start + 4,
                    "unexpected argument",
                ));
            }
            if has_config_only_pipe_stage(stages) {
                return CliOutput::err(
                    "error: '| display ...' and '| compare' cannot be combined with 'show system rollback compare'",
                );
            }
            let a = match args.get(2) {
                None => 1,
                Some(s) => match s.parse::<usize>() {
                    Ok(v) => v,
                    Err(_) => {
                        return CliOutput::err(syntax_caret(
                            tokens,
                            arg_start + 2,
                            "invalid rollback index",
                        ));
                    }
                },
            };
            let b = match args.get(3) {
                None => 0,
                Some(s) => match s.parse::<usize>() {
                    Ok(v) => v,
                    Err(_) => {
                        return CliOutput::err(syntax_caret(
                            tokens,
                            arg_start + 3,
                            "invalid rollback index",
                        ));
                    }
                },
            };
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
        if args.len() > 2 {
            return CliOutput::err(syntax_caret(
                tokens,
                arg_start + 2,
                "unknown 'show system rollback' argument",
            ));
        }
        let idx = match args.get(1) {
            None => 0,
            Some(s) => match s.parse::<usize>() {
                Ok(v) => v,
                Err(_) => {
                    return CliOutput::err(syntax_caret(
                        tokens,
                        arg_start + 1,
                        "invalid rollback index",
                    ));
                }
            },
        };
        let node_opt = if idx == 0 {
            Some(&j.active)
        } else {
            j.rollbacks.get(idx - 1).map(|e| &e.config)
        };
        return match node_opt {
            Some(cfg) => {
                if let Some(st) = stages {
                    let has_cmp = st.iter().any(|s| matches!(s, PipeStage::Compare(_)));
                    let has_set = st.iter().any(|s| matches!(s, PipeStage::DisplaySet));
                    let has_set_rel = st.iter().any(|s| matches!(s, PipeStage::DisplaySetRelative));
                    let has_detail = st.iter().any(|s| matches!(s, PipeStage::DisplayDetail));
                    let has_omit = st.iter().any(|s| matches!(s, PipeStage::DisplayOmit));
                    let has_json = st.iter().any(|s| matches!(s, PipeStage::DisplayJson));
                    let has_xml = st.iter().any(|s| matches!(s, PipeStage::DisplayXml));
                    let inh_stage = st.iter().find_map(|s| match s {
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
                        non_inh_fmt_count > 1
                            || (non_inh_fmt_count == 1 && !has_set && !has_set_rel)
                    } else {
                        non_inh_fmt_count > 1
                    };
                    if invalid_combo {
                        return CliOutput::err(
                            "error: conflicting configuration pipe stages (combine only one of '| compare', '| display set', '| display detail', '| display omit', '| display json', '| display xml', or '| display inheritance [| display set]')",
                        );
                    }
                    for stage in st {
                        if let PipeStage::Compare(rb_idx) = stage {
                            let target_opt = match rb_idx {
                                None | Some(0) => Some(&j.active),
                                Some(n) => j.rollbacks.get(*n - 1).map(|e| &e.config),
                            };
                            let Some(target) = target_opt else {
                                return CliOutput::err(format!(
                                    "error: rollback {} not found",
                                    rb_idx.unwrap_or(0)
                                ));
                            };
                            let d = diff_configs(cfg, target);
                            return CliOutput::ok(if d.is_empty() {
                                "No differences".into()
                            } else {
                                d
                            });
                        }
                    }
                    if let Some(no_comments) = inh_stage {
                        if has_set || has_set_rel {
                            return CliOutput::ok(cfg.expanded_with_groups().render_set(&[]).join("\n"));
                        }
                        return CliOutput::ok(cfg.render_with_inheritance_opts(&[], no_comments));
                    }
                    if has_set || has_set_rel {
                        return CliOutput::ok(cfg.render_set(&[]).join("\n"));
                    }
                    if has_detail {
                        return CliOutput::ok(cfg.render_detail(&[]));
                    }
                    if has_omit {
                        return CliOutput::ok(cfg.render_omit(&[]));
                    }
                    if has_json {
                        return CliOutput::ok(cfg.render_json(&[]));
                    }
                    if has_xml {
                        let xml = cfg.render_xml(&[]);
                        return CliOutput::ok(if xml.is_empty() {
                            "<configuration/>".into()
                        } else {
                            xml
                        });
                    }
                }
                CliOutput::ok(cfg.render_hierarchical(&[]))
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
    if args.len() > 1 {
        return CliOutput::err(syntax_caret(
            tokens,
            arg_start + 1,
            "unknown 'show chassis' argument",
        ));
    }
    let sub = args[0].to_ascii_lowercase();
    const CHASSIS_SUBS: &[&str] = &[
        "alarms",
        "environment",
        "fpc",
        "hardware",
        "mac-addresses",
        "routing-engine",
    ];
    let resolved_ch = match resolve_command_name(&sub, CHASSIS_SUBS) {
        Ok(v) => v,
        Err(e) if e.contains("ambiguous") => return CliOutput::err(e),
        Err(_) => {
            return CliOutput::err(syntax_caret(
                tokens,
                arg_start,
                "unknown 'show chassis' argument",
            ));
        }
    };
    let model = effective_hw_model(dev);
    let serial = format!("LJLAB{:07}", dev.id.0);

    if resolved_ch == "hardware" {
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
            dev.interfaces.values().filter(|i| !i.is_logical && i.name != "lo0").count()
        ));
    }
    if resolved_ch == "environment" {
        return CliOutput::ok(
            "Class Item                           Status     Measurement\n\
             Power FPC 0 Power Supply 0           OK\n\
             Temp  FPC 0 GEPHY1                   OK         25 degrees C / 77 degrees F\n\
                   FPC 0 GEPHY2                   OK         25 degrees C / 77 degrees F",
        );
    }
    if resolved_ch == "alarms" {
        if dev.security.alarms.is_empty() {
            return CliOutput::ok("No alarms currently active");
        }
        return CliOutput::ok(format!(
            "{} alarms currently active\n{}",
            dev.security.alarms.len(),
            dev.security.alarms.join("\n")
        ));
    }
    if resolved_ch == "mac-addresses" {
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
    if resolved_ch == "fpc" {
        return CliOutput::ok(
            "                     Temp  CPU Utilization (%)   Memory    Utilization (%)\n\
             Slot State            (C)  Total  Interrupt      DRAM (MB) Heap     Buffer\n\
               0  Online           25     16      0             512       12       49",
        );
    }
    if resolved_ch == "routing-engine" {
        let re_model = format!("RE-{model}");
        return CliOutput::ok(format!(
            "Routing Engine status:\n\
               Slot 0:\n\
                 Current state                  Master\n\
                 Temperature                 35 degrees C / 95 degrees F\n\
                 CPU temperature             38 degrees C / 100 degrees F\n\
                 DRAM                      4096 MB\n\
                 Memory utilization          34 percent\n\
                 5 sec CPU utilization:\n\
                   User                       2 percent\n\
                   Background                 0 percent\n\
                   Kernel                     3 percent\n\
                   Idle                      95 percent\n\
                 Model                          {re_model}"
        ));
    }

    CliOutput::err(syntax_caret(tokens, arg_start, "unknown 'show chassis' argument"))
}

fn show_poe(topo: &Topology, dev: &Device, tokens: &[String], arg_start: usize) -> CliOutput {
    let args = tokens.get(arg_start..).unwrap_or(&[]);
    let sub = args.first().map(|s| s.to_ascii_lowercase()).unwrap_or_else(|| "controller".into());
    let resolved = match resolve_command_name(&sub, &["controller", "interface"]) {
        Ok(v) => v,
        Err(e) if e.contains("ambiguous") => return CliOutput::err(e),
        Err(_) => {
            return CliOutput::err(syntax_caret(tokens, arg_start, "unknown 'show poe' argument"));
        }
    };
    let max_args = if resolved == "interface" { 2 } else { 1 };
    if args.len() > max_args {
        return CliOutput::err(syntax_caret(tokens, arg_start + max_args, "unexpected argument"));
    }

    let active = effective_active_config(dev);
    let poe_ifs_node = active
        .get_path(&["poe".into(), "interface".into()])
        .filter(|n| n.active);
    let poe_all_node = poe_ifs_node
        .and_then(|n| n.children.get("all"))
        .filter(|n| n.active);

    let port_poe_info = |iface: &Interface| -> (&'static str, &'static str, f32, &'static str, f32, &'static str) {
        let if_node = poe_ifs_node.and_then(|n| {
            n.children
                .get(&iface.name)
                .or_else(|| n.children.get(&format!("{}.0", iface.name)))
                .filter(|c| c.active)
        });
        let max_w = if_node
            .and_then(|n| first_leaf(n, "maximum-power"))
            .or_else(|| poe_all_node.and_then(|n| first_leaf(n, "maximum-power")))
            .and_then(|s| s.parse::<f32>().ok())
            .filter(|w| *w > 0.0)
            .unwrap_or(15.4);
        let prio_raw = if_node
            .and_then(|n| first_leaf(n, "priority"))
            .or_else(|| poe_all_node.and_then(|n| first_leaf(n, "priority")));
        let prio = if prio_raw
            .as_deref()
            .is_some_and(|p| p.eq_ignore_ascii_case("high"))
        {
            "High"
        } else {
            "Low"
        };
        if iface.poe_disabled {
            return ("Disabled", "Disabled", max_w, prio, 0.0, "not-applicable");
        }
        let pd_connected = iface.is_up()
            && topo
                .peer_of(dev.id, &iface.name)
                .is_some_and(|(lid, peer_id, _)| {
                    topo.links.get(&lid).is_some_and(|l| l.up)
                        && topo
                            .devices
                            .get(&peer_id)
                            .is_some_and(|pd| pd.kind == DeviceKind::WirelessAp)
                });
        if pd_connected {
            let draw = max_w.min(15.4);
            ("Enabled", "ON", max_w, prio, draw, "3")
        } else {
            ("Enabled", "Searching", max_w, prio, 0.0, "not-applicable")
        }
    };

    if resolved == "controller" {
        let total_draw: f32 = dev
            .interfaces
            .values()
            .filter(|i| !i.is_logical && i.name != "lo0")
            .map(|i| port_poe_info(i).4)
            .sum();
        return CliOutput::ok(format!(
            "Controller  Maximum   Power         Guard    Management   Status\n\
             index       power     consumption   band     mode\n\
             0           100.00W   {:<13} 0W       Class        AT_MODE",
            format!("{total_draw:.2}W")
        ));
    }
    let filter_if = args
        .get(1)
        .map(|s| s.as_str())
        .filter(|s| !s.eq_ignore_ascii_case("all"));
    if let Some(f) = filter_if {
        let base = f.strip_suffix(".0").unwrap_or(f);
        if !dev
            .interfaces
            .get(base)
            .is_some_and(|i| !i.is_logical && i.name != "lo0")
        {
            return CliOutput::err(format!("error: PoE interface '{f}' not found"));
        }
    }
    let mut out = String::from(
        "Interface    Admin       Oper      Max        Priority       Power          Class\n\
         \x20            status      status    power                     consumption\n",
    );
    for iface in dev.interfaces.values().filter(|i| !i.is_logical && i.name != "lo0") {
        if let Some(f) = filter_if {
            let base = f.strip_suffix(".0").unwrap_or(f);
            if iface.name != base {
                continue;
            }
        }
        let (adm, oper, max_w, prio, draw_w, class) = port_poe_info(iface);
        out.push_str(&format!(
            "{:<12} {:<11} {:<9} {:<10} {:<14} {:<14} {class}\n",
            iface.name,
            adm,
            oper,
            format!("{max_w:.1}W"),
            prio,
            format!("{draw_w:.1}W")
        ));
    }
    CliOutput::ok(out)
}

fn show_arp(dev: &Device, tokens: &[String], arg_start: usize) -> CliOutput {
    let args = tokens.get(arg_start..).unwrap_or(&[]);
    if args.len() > 1 {
        return CliOutput::err(syntax_caret(
            tokens,
            arg_start + 1,
            "unknown 'show arp' argument",
        ));
    }
    if let Some(arg) = args.first() {
        let low = arg.to_ascii_lowercase();
        if resolve_command_name(&low, &["no-resolve"]).is_err() {
            return CliOutput::err(syntax_caret(
                tokens,
                arg_start,
                "unknown 'show arp' argument",
            ));
        }
    }
    if !dev.arp_cache_by_if.is_empty() {
        let mut out = format!(
            "{:<19} {:<16} {}\n",
            "MAC Address", "Address", "Interface"
        );
        for ((iface, ip), mac) in &dev.arp_cache_by_if {
            out.push_str(&format!(
                "{:<19} {:<16} {}\n",
                mac.to_string(),
                ip.to_string(),
                iface
            ));
        }
        out.push_str(&format!("Total entries: {}", dev.arp_cache_by_if.len()));
        return CliOutput::ok(out);
    }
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
    out.push_str(&format!("Total entries: {}", dev.arp_table.len()));
    CliOutput::ok(out)
}

fn first_leaf(node: &ConfigNode, key: &str) -> Option<String> {
    node.children
        .get(key)
        .filter(|n| n.active)
        .and_then(|n| n.children.iter().find(|(_, c)| c.active))
        .map(|(k, _)| k.clone())
}

fn is_known_routing_table(dev: &Device, t: &str) -> bool {
    if matches!(t, "inet.0" | "inet6.0" | "inet.3" | "mpls.0") {
        return true;
    }
    if let Some(vrf) = t.strip_suffix(".inet.0").or_else(|| t.strip_suffix(".inet6.0")) {
        return dev.routing_instances.contains_key(vrf);
    }
    false
}

fn format_route_summary_from_table(
    dev: &Device,
    table: &str,
    prefix_filter: Option<&str>,
    proto_filter: Option<&str>,
) -> String {
    let text = format_routing_table_with_options(dev, Some(table), prefix_filter, proto_filter);
    let mut destinations = 0usize;
    let mut routes = 0usize;
    let mut active = 0usize;
    let mut by_proto: std::collections::BTreeMap<String, (usize, usize)> =
        std::collections::BTreeMap::new();
    let is_v6_table = table == "inet6.0" || table.ends_with(".inet6.0");
    let mut in_route_block = false;
    let mut pending_standalone_dest = false;
    for line in text.lines() {
        if line.contains('[') && line.contains('/') && line.contains(']') {
            if let Some(bpos) = line.find('[') {
                let before = line[..bpos].trim_end();
                let is_active = before.ends_with('*');
                let pfx_part = before.trim_end_matches('*').trim();
                let is_new_dest = pending_standalone_dest
                    || (!pfx_part.is_empty() && pfx_part != line.trim());
                if is_new_dest || !in_route_block {
                    destinations += 1;
                }
                pending_standalone_dest = false;
                in_route_block = true;
                let proto = line[bpos + 1..]
                    .split('/')
                    .next()
                    .unwrap_or("Unknown")
                    .to_string();
                let entry = by_proto.entry(proto).or_default();
                entry.0 += 1;
                routes += 1;
                if is_active {
                    entry.1 += 1;
                    active += 1;
                }
            }
        } else if line.trim().is_empty() {
            if !is_v6_table {
                in_route_block = false;
            }
            pending_standalone_dest = false;
        } else if !line.starts_with(' ') && !line.contains(": ") && line.contains('/') {
            // Standalone IPv6 prefix header line (e.g. `2001:db8:10::/48`) preceding `[Proto/Pref]`
            pending_standalone_dest = true;
        }
    }
    let rid = dev
        .primary_l3_ips()
        .first()
        .map(|(_, c)| c.addr.to_string())
        .unwrap_or_else(|| "0.0.0.0".to_string());
    let mut out = format!(
        "Router ID: {rid}\n\n{table}: {destinations} destinations, {routes} routes ({active} active, 0 holddown, 0 hidden)\n"
    );
    for proto_order in [
        "Direct", "Local", "Static", "Aggregate", "Generate", "OSPF", "OSPF3", "IS-IS", "RIP",
        "BGP", "LDP", "MPLS",
    ] {
        if let Some((tot, act)) = by_proto.remove(proto_order) {
            out.push_str(&format!("{proto_order:>20}: {tot:>6} routes, {act:>6} active\n"));
        }
    }
    for (proto, (tot, act)) in by_proto {
        out.push_str(&format!("{proto:>20}: {tot:>6} routes, {act:>6} active\n"));
    }
    out
}

fn show_route(dev: &Device, tokens: &[String], arg_start: usize) -> CliOutput {
    let args = tokens.get(arg_start..).unwrap_or(&[]);
    if args.is_empty() {
        return CliOutput::ok(format_routing_table_for(dev, None));
    }

    let mut table: Option<String> = None;
    let mut instance_name: Option<String> = None;
    let mut proto_filter: Option<String> = None;
    let mut prefix_filter: Option<String> = None;
    let mut summary = false;
    let mut terse = false;
    let mut detail = false;
    let mut forwarding_table = false;

    const VALID_PROTOS: &[&str] = &[
        "aggregate",
        "bgp",
        "direct",
        "generate",
        "isis",
        "ldp",
        "local",
        "mpls",
        "ospf",
        "ospf3",
        "rip",
        "static",
    ];
    const ROUTE_FLAGS: &[&str] = &[
        "brief",
        "detail",
        "extensive",
        "forwarding-table",
        "instance",
        "protocol",
        "summary",
        "table",
        "terse",
    ];

    let mut i = 0usize;
    while i < args.len() {
        let low = args[i].to_ascii_lowercase();
        if args[i].parse::<Ipv4Cidr>().is_ok()
            || args[i].parse::<Ipv4Addr>().is_ok()
            || args[i].parse::<Ipv6Cidr>().is_ok()
            || args[i].parse::<Ipv6Addr>().is_ok()
        {
            if prefix_filter.is_some() {
                return CliOutput::err(syntax_caret(
                    tokens,
                    arg_start + i,
                    "duplicate prefix filter in 'show route'",
                ));
            }
            prefix_filter = Some(args[i].clone());
            i += 1;
            continue;
        }
        match resolve_command_name(&low, ROUTE_FLAGS) {
            Ok("table") => {
                if !dev.kind.is_l3_capable() {
                    return CliOutput::err(
                        "error: 'show route table' is not supported on this device platform",
                    );
                }
                if table.is_some() || instance_name.is_some() {
                    return CliOutput::err(syntax_caret(
                        tokens,
                        arg_start + i,
                        "duplicate 'table'/'instance' filter in 'show route'",
                    ));
                }
                let Some(tname) = args.get(i + 1) else {
                    return CliOutput::err("error: missing table name after 'table'");
                };
                if !is_known_routing_table(dev, tname) {
                    return CliOutput::err(syntax_caret(
                        tokens,
                        arg_start + i + 1,
                        "unknown routing table",
                    ));
                }
                table = Some(tname.clone());
                i += 2;
            }
            Ok("protocol") => {
                if proto_filter.is_some() {
                    return CliOutput::err(syntax_caret(
                        tokens,
                        arg_start + i,
                        "duplicate 'protocol' filter in 'show route'",
                    ));
                }
                let Some(p) = args.get(i + 1) else {
                    return CliOutput::err("error: missing protocol name after 'protocol'");
                };
                let plow = p.to_ascii_lowercase();
                let resolved_p = match resolve_command_name(&plow, VALID_PROTOS) {
                    Ok(rp) => rp,
                    Err(e) => {
                        if e.contains("ambiguous") {
                            return CliOutput::err(e);
                        }
                        return CliOutput::err(syntax_caret(
                            tokens,
                            arg_start + i + 1,
                            "unknown routing protocol",
                        ));
                    }
                };
                if !dev.kind.is_l3_capable()
                    && !matches!(resolved_p, "direct" | "local" | "static")
                {
                    return CliOutput::err(format!(
                        "error: 'show route protocol {resolved_p}' is not supported on this device platform"
                    ));
                }
                proto_filter = Some(match resolved_p {
                    "aggregate" => "Aggregate".to_string(),
                    "generate" => "Generate".to_string(),
                    "isis" => "IS-IS".to_string(),
                    "bgp" => "BGP".to_string(),
                    "ospf" => "OSPF".to_string(),
                    "ospf3" => "OSPF3".to_string(),
                    "rip" => "RIP".to_string(),
                    "ldp" => "LDP".to_string(),
                    "mpls" => "MPLS".to_string(),
                    "direct" => "Direct".to_string(),
                    "local" => "Local".to_string(),
                    "static" => "Static".to_string(),
                    other => other.to_string(),
                });
                i += 2;
            }
            Ok("summary") => {
                summary = true;
                i += 1;
            }
            Ok("terse") => {
                terse = true;
                i += 1;
            }
            Ok("detail" | "extensive") => {
                detail = true;
                i += 1;
            }
            Ok("brief") => {
                i += 1;
            }
            Ok("instance") => {
                if !dev.kind.is_l3_capable() {
                    return CliOutput::err(
                        "error: 'show route instance' is not supported on this device platform",
                    );
                }
                if table.is_some() || instance_name.is_some() {
                    return CliOutput::err(syntax_caret(
                        tokens,
                        arg_start + i,
                        "duplicate 'table'/'instance' filter in 'show route'",
                    ));
                }
                let Some(inst) = args.get(i + 1) else {
                    let names: Vec<_> = dev.routing_instances.keys().cloned().collect();
                    return CliOutput::ok(if names.is_empty() {
                        "No routing-instances configured.".into()
                    } else {
                        format!("Configured routing-instances:\n  {}", names.join("\n  "))
                    });
                };
                if !dev.routing_instances.contains_key(inst) {
                    return CliOutput::err(syntax_caret(
                        tokens,
                        arg_start + i + 1,
                        "unknown routing instance",
                    ));
                }
                instance_name = Some(inst.clone());
                i += 2;
            }
            Ok("forwarding-table") => {
                forwarding_table = true;
                i += 1;
            }
            Ok(_) => unreachable!(),
            Err(e) if e.contains("ambiguous") => return CliOutput::err(e),
            Err(_) if table.is_none() && instance_name.is_none() && is_known_routing_table(dev, &args[i]) => {
                table = Some(args[i].clone());
                i += 1;
            }
            Err(_) => {
                return CliOutput::err(syntax_caret(
                    tokens,
                    arg_start + i,
                    "unknown 'show route' argument",
                ));
            }
        }
    }

    let is_v6_prefix = prefix_filter.as_deref().is_some_and(|p| p.contains(':'));
    let is_v4_prefix = prefix_filter.is_some() && !is_v6_prefix;
    let is_ospf3_filter = proto_filter
        .as_deref()
        .is_some_and(|p| p.eq_ignore_ascii_case("ospf3"));
    let default_table = if is_v6_prefix || is_ospf3_filter {
        "inet6.0"
    } else {
        "inet.0"
    };

    let instance_tables: Option<Vec<String>> = instance_name.as_ref().map(|ri| {
        let t4 = format!("{ri}.inet.0");
        let t6 = format!("{ri}.inet6.0");
        if is_v6_prefix || is_ospf3_filter {
            vec![t6]
        } else if is_v4_prefix {
            vec![t4]
        } else {
            let v4_text = format_routing_table_with_options(
                dev,
                Some(&t4),
                prefix_filter.as_deref(),
                proto_filter.as_deref(),
            );
            let v6_text = format_routing_table_with_options(
                dev,
                Some(&t6),
                prefix_filter.as_deref(),
                proto_filter.as_deref(),
            );
            let has_v4 = !v4_text.ends_with("0 destinations, 0 routes");
            let has_v6 = !v6_text.ends_with("0 destinations, 0 routes");
            match (has_v4, has_v6) {
                (true, true) => vec![t4, t6],
                (false, true) => vec![t6],
                _ => vec![t4],
            }
        }
    });

    if forwarding_table {
        let mut tables: Vec<String> = Vec::new();
        if let Some(ref t) = table {
            tables.push(t.clone());
        } else if let Some(ref inst_tbls) = instance_tables {
            tables.extend(inst_tbls.iter().cloned());
        } else if is_v6_prefix || is_ospf3_filter {
            tables.push("inet6.0".to_string());
        } else {
            tables.push("inet.0".to_string());
            let has_v6 = dev.interfaces.values().any(|iface| !iface.ipv6.is_empty())
                || !dev.static_routes_v6.is_empty()
                || !dev.dynamic_routes_v6.is_empty();
            if has_v6 {
                tables.push("inet6.0".to_string());
            }
            if !dev.mpls_lfib.is_empty() {
                tables.push("mpls.0".to_string());
            }
        }
        if summary {
            let parts: Vec<String> = tables
                .iter()
                .map(|t| {
                    format_route_summary_from_table(
                        dev,
                        t,
                        prefix_filter.as_deref(),
                        proto_filter.as_deref(),
                    )
                })
                .collect();
            return CliOutput::ok(parts.join("\n"));
        }
        let parts: Vec<String> = tables
            .iter()
            .map(|t| {
                format_forwarding_table_with_options(
                    dev,
                    Some(t),
                    prefix_filter.as_deref(),
                    proto_filter.as_deref(),
                )
            })
            .collect();
        return CliOutput::ok(parts.join("\n"));
    }

    if summary {
        if let Some(ref inst_tbls) = instance_tables {
            let parts: Vec<String> = inst_tbls
                .iter()
                .map(|t| {
                    format_route_summary_from_table(
                        dev,
                        t,
                        prefix_filter.as_deref(),
                        proto_filter.as_deref(),
                    )
                })
                .collect();
            return CliOutput::ok(parts.join("\n"));
        }
        let target_table = table.as_deref().unwrap_or(default_table);
        return CliOutput::ok(format_route_summary_from_table(
            dev,
            target_table,
            prefix_filter.as_deref(),
            proto_filter.as_deref(),
        ));
    }

    let table_outputs: Vec<(String, String)> = if let Some(ref inst_tbls) = instance_tables {
        inst_tbls
            .iter()
            .map(|t| {
                (
                    t.clone(),
                    format_routing_table_with_options(
                        dev,
                        Some(t),
                        prefix_filter.as_deref(),
                        proto_filter.as_deref(),
                    ),
                )
            })
            .collect()
    } else {
        vec![(
            table.as_deref().unwrap_or(default_table).to_string(),
            format_routing_table_with_options(
                dev,
                table.as_deref(),
                prefix_filter.as_deref(),
                proto_filter.as_deref(),
            ),
        )]
    };

    if terse {
        let filtered = table_outputs
            .iter()
            .map(|(_, s)| s.as_str())
            .collect::<Vec<_>>()
            .join("\n\n");
        let mut out = String::from("A V Destination        P Prf   Metric 1   Metric 2  Next hop        AS path\n");
        let lines: Vec<&str> = filtered.lines().collect();
        let mut idx = 0usize;
        let mut last_dest = String::new();
        while idx < lines.len() {
            let line = lines[idx];
            if let Some(bpos) = line.find('[') {
                if line[bpos..].contains('/') && line[bpos..].contains(']') {
                    let prefix_part = line[..bpos].trim_end_matches('*').trim();
                    if !prefix_part.is_empty() {
                        last_dest = prefix_part.to_string();
                    }
                    let meta = line[bpos.saturating_sub(1)..].trim();
                    let active = if meta.starts_with('*') { "*" } else { " " };
                    let proto_ch = line[bpos + 1..].chars().next().unwrap_or('?');
                    let pref = line[bpos..]
                        .split('/')
                        .nth(1)
                        .and_then(|s| s.split(']').next())
                        .unwrap_or("0");
                    let mut hop_idx = idx + 1;
                    let mut emitted_hop = false;
                    while hop_idx < lines.len() {
                        let hline = lines[hop_idx].trim();
                        if hline.is_empty() || (hline.contains('[') && hline.contains('/') && hline.contains(']')) {
                            break;
                        }
                        if hline.starts_with('>') || hline.starts_with("to ") || hline.starts_with("Local via ") || hline.starts_with("Discard") || hline.starts_with("Reject") {
                            let hop = hline.trim_start_matches('>').trim();
                            if !emitted_hop {
                                out.push_str(&format!(
                                    "{active} ? {last_dest:<18} {proto_ch} {pref:>3}                     {hop}\n"
                                ));
                                emitted_hop = true;
                            } else {
                                out.push_str(&format!(
                                    "                                               {hop}\n"
                                ));
                            }
                            hop_idx += 1;
                        } else {
                            break;
                        }
                    }
                    if !emitted_hop {
                        out.push_str(&format!(
                            "{active} ? {last_dest:<18} {proto_ch} {pref:>3}\n"
                        ));
                    }
                    idx = hop_idx;
                    continue;
                }
            }
            if idx + 1 < lines.len() && lines[idx + 1].contains('[') && lines[idx + 1].contains('/') && lines[idx + 1].contains(']') {
                let prefix_part = line.trim();
                if !prefix_part.is_empty() && !prefix_part.contains(' ') {
                    last_dest = prefix_part.to_string();
                }
                idx += 1;
            } else {
                idx += 1;
            }
        }
        return CliOutput::ok(out);
    }

    if detail {
        let mut sections = Vec::new();
        for (target_table, filtered) in &table_outputs {
            let mut out = String::new();
            let lines: Vec<&str> = filtered.lines().collect();
            let mut cur_prefix = String::new();
            let mut cur_proto = String::new();
            for (idx, line) in lines.iter().enumerate() {
                if let Some(bpos) = line.find('[') {
                    if line[bpos..].contains('/') && line[bpos..].contains(']') {
                        let pfx_part = line[..bpos].trim_end_matches('*').trim();
                        if !pfx_part.is_empty() {
                            cur_prefix = pfx_part.to_string();
                        }
                        if let Some(slash) = line[bpos + 1..].find('/') {
                            cur_proto = line[bpos + 1..bpos + 1 + slash].to_string();
                        }
                    }
                } else if idx + 1 < lines.len()
                    && lines[idx + 1].contains('[')
                    && lines[idx + 1].contains('/')
                    && lines[idx + 1].contains(']')
                {
                    let pfx_part = line.trim();
                    if !pfx_part.is_empty() && !pfx_part.contains(' ') {
                        cur_prefix = pfx_part.to_string();
                    }
                }

                out.push_str(line);
                out.push('\n');
                let is_hop = line.trim().starts_with('>')
                    || line.trim().starts_with("Local via ")
                    || line.trim().starts_with("to ");
                let next_is_hop = lines.get(idx + 1).is_some_and(|n| {
                    let nt = n.trim();
                    nt.starts_with('>') || nt.starts_with("to ") || nt.starts_with("Local via ")
                });
                if is_hop && !next_is_hop {
                    if cur_proto.eq_ignore_ascii_case("Aggregate") {
                        out.push_str("                State: <Active Int Ext>\n                Task: Aggregate\n");
                        if let Some(contribs) = dev
                            .aggregate_contributors
                            .get(&(target_table.clone(), cur_prefix.clone()))
                        {
                            out.push_str(&format!(
                                "                Contributing Routes: ({})\n",
                                contribs.len()
                            ));
                            for c in contribs {
                                out.push_str(&format!("                    {c}\n"));
                            }
                        }
                    } else {
                        out.push_str("                State: <Active Int Ext>\n                Task: RT\n");
                    }
                }
            }
            sections.push(out);
        }
        return CliOutput::ok(sections.join("\n"));
    }

    CliOutput::ok(
        table_outputs
            .into_iter()
            .map(|(_, s)| s)
            .collect::<Vec<_>>()
            .join("\n\n"),
    )
}

fn ospf_device_router_id_for(dev: &Device, vrf: Option<&str>) -> Ipv4Addr {
    let active = effective_active_config(dev);
    if let Some(ri) = vrf {
        if let Some(rid) = active
            .get_path(&[
                "routing-instances".into(),
                ri.into(),
                "routing-options".into(),
                "router-id".into(),
            ])
            .filter(|n| n.active)
            .and_then(|n| n.ordered_children().into_iter().find(|(_, c)| c.active))
            .and_then(|(k, _)| k.parse::<Ipv4Addr>().ok())
        {
            return rid;
        }
    }
    active
        .get_path(&["routing-options".into(), "router-id".into()])
        .filter(|n| n.active)
        .and_then(|n| n.ordered_children().into_iter().find(|(_, c)| c.active))
        .and_then(|(k, _)| k.parse::<Ipv4Addr>().ok())
        .or_else(|| dev.interfaces.get("lo0").and_then(|i| i.ipv4.first()).map(|c| c.addr))
        .or_else(|| {
            vrf.and_then(|_| dev.l3_ips_in_vrf(vrf).first().map(|(_, c)| c.addr))
        })
        .or_else(|| dev.primary_l3_ips().first().map(|(_, c)| c.addr))
        .unwrap_or(Ipv4Addr::UNSPECIFIED)
}

fn ospf_device_router_id(dev: &Device) -> Ipv4Addr {
    ospf_device_router_id_for(dev, None)
}

fn ospf_if_node_for<'a>(
    active: &'a ConfigNode,
    vrf: Option<&str>,
    area_norm: &str,
    ifn: &str,
) -> Option<&'a ConfigNode> {
    let areas = if let Some(ri) = vrf {
        active
            .get_path(&[
                "routing-instances".into(),
                ri.into(),
                "protocols".into(),
                "ospf".into(),
                "area".into(),
            ])
            .filter(|n| n.active)?
    } else {
        active
            .get_path(&["protocols".into(), "ospf".into(), "area".into()])
            .filter(|n| n.active)?
    };
    let base = ifn.strip_suffix(".0").unwrap_or(ifn);
    let unit0 = format!("{base}.0");
    for (aid, anode) in areas.ordered_children() {
        if !anode.active || crate::protocols::ospf::canonicalize_ospf_area(aid) != area_norm {
            continue;
        }
        if let Some(ifs) = anode.children.get("interface").filter(|n| n.active) {
            if let Some(n) = ifs
                .children
                .get(ifn)
                .or_else(|| ifs.children.get(&unit0))
                .or_else(|| ifs.children.get(base))
                .or_else(|| ifs.children.get("all"))
                .filter(|c| c.active)
            {
                return Some(n);
            }
        }
    }
    None
}

fn ospf_iface_vrf<'a>(dev: &'a Device, ifn: &str) -> Option<&'a str> {
    let base = ifn.strip_suffix(".0").unwrap_or(ifn);
    dev.interfaces
        .get(ifn)
        .or_else(|| dev.interfaces.get(base))
        .and_then(|i| i.routing_instance.as_deref())
}

fn resolve_ospf_elected_router_id(
    topo: &Topology,
    dev: &Device,
    vrf: Option<&str>,
    ifn: &str,
    elected_ip_or_rid: Option<Ipv4Addr>,
) -> Ipv4Addr {
    let Some(ip) = elected_ip_or_rid else {
        return Ipv4Addr::UNSPECIFIED;
    };
    let local_rid = ospf_device_router_id_for(dev, vrf);
    if ip == local_rid {
        return local_rid;
    }
    let base = ifn.strip_suffix(".0").unwrap_or(ifn);
    // If `elected_ip_or_rid` already matches a neighbor's Router ID on this interface, keep it.
    if let Some(n) = dev.ospf_neighbors.iter().find(|n| {
        let nb = n.interface.strip_suffix(".0").unwrap_or(&n.interface);
        (n.interface == ifn || nb == base) && n.neighbor_id == ip
    }) {
        return n.neighbor_id;
    }
    // If `ip` is our own local interface IP on this interface (or VRF), map it to our Router ID.
    let owns_on_if = dev
        .interfaces
        .get(ifn)
        .or_else(|| dev.interfaces.get(base))
        .is_some_and(|iface| iface.ipv4.iter().any(|c| c.addr == ip));
    if owns_on_if || dev.l3_ips_in_vrf(vrf).iter().any(|(_, c)| c.addr == ip) {
        return local_rid;
    }
    // If `ip` is a neighbor's interface IP on this interface, map it to that neighbor's Router ID.
    if let Some(n) = dev.ospf_neighbors.iter().find(|n| {
        let nb = n.interface.strip_suffix(".0").unwrap_or(&n.interface);
        (n.interface == ifn || nb == base) && n.neighbor_ip == ip
    }) {
        return n.neighbor_id;
    }
    // Fallback: locate the device owning `ip` in topology and return its OSPF Router ID.
    for peer in topo.devices.values() {
        for iface in peer.interfaces.values() {
            if iface.ipv4.iter().any(|c| c.addr == ip) {
                return ospf_device_router_id_for(peer, iface.routing_instance.as_deref());
            }
        }
    }
    ip
}

fn format_ospf_lsdb_entries(
    entries: &[crate::protocols::types::OspfLsaEntry],
    instance_header: Option<&str>,
    out: &mut String,
) {
    let mut by_area: std::collections::BTreeMap<
        String,
        Vec<&crate::protocols::types::OspfLsaEntry>,
    > = std::collections::BTreeMap::new();
    let mut as_wide: Vec<&crate::protocols::types::OspfLsaEntry> = Vec::new();
    for entry in entries {
        if let Some(area) = &entry.area {
            by_area.entry(area.clone()).or_default().push(entry);
        } else {
            as_wide.push(entry);
        }
    }
    if let Some(inst) = instance_header {
        out.push_str(&format!("Instance: {inst}\n"));
    }
    for (area, area_entries) in &by_area {
        out.push_str(&format!(
            "    OSPF link state database, Area {area}\nType       ID               Adv Rtr          Metric\n"
        ));
        for e in area_entries {
            out.push_str(&format!(
                "{:<10} {:<16} {:<16} {}\n",
                e.lsa_type.junos_label(),
                e.lsa_id,
                e.advertising_router,
                e.metric
            ));
        }
    }
    if !as_wide.is_empty() {
        out.push_str(
            "    OSPF AS SCOPE link state database\nType       ID               Adv Rtr          Metric\n",
        );
        for e in &as_wide {
            out.push_str(&format!(
                "{:<10} {:<16} {:<16} {}\n",
                e.lsa_type.junos_label(),
                e.lsa_id,
                e.advertising_router,
                e.metric
            ));
        }
    }
}

fn format_ospf_interface_table(
    topo: &Topology,
    dev: &Device,
    vrf: Option<&str>,
    if_states: &[crate::protocols::types::OspfInterfaceState],
    instance_header: Option<&str>,
    out: &mut String,
) {
    format_ospf_interface_table_impl(topo, dev, vrf, if_states, instance_header, false, out);
}

fn format_ospf3_interface_table(
    topo: &Topology,
    dev: &Device,
    vrf: Option<&str>,
    if_states: &[crate::protocols::types::OspfInterfaceState],
    instance_header: Option<&str>,
    out: &mut String,
) {
    format_ospf_interface_table_impl(topo, dev, vrf, if_states, instance_header, true, out);
}

fn format_ospf_interface_table_impl(
    topo: &Topology,
    dev: &Device,
    vrf: Option<&str>,
    if_states: &[crate::protocols::types::OspfInterfaceState],
    instance_header: Option<&str>,
    is_v3: bool,
    out: &mut String,
) {
    if let Some(inst) = instance_header {
        out.push_str(&format!("Instance: {inst}\n"));
    }
    out.push_str(
        "Interface           State   Area            DR ID           BDR ID          Nbrs\n",
    );
    for st in if_states {
        let display_if = if st.interface.contains('.') {
            st.interface.clone()
        } else {
            format!("{}.0", st.interface)
        };
        let (dr, bdr) = if is_v3 {
            // OSPFv3 already stores Router IDs directly in `dr_ip` / `bdr_ip`
            (
                st.dr_ip.unwrap_or(Ipv4Addr::UNSPECIFIED),
                st.bdr_ip.unwrap_or(Ipv4Addr::UNSPECIFIED),
            )
        } else {
            (
                resolve_ospf_elected_router_id(topo, dev, vrf, &st.interface, st.dr_ip),
                resolve_ospf_elected_router_id(topo, dev, vrf, &st.interface, st.bdr_ip),
            )
        };
        out.push_str(&format!(
            "{display_if:<19} {:<7} {:<15} {:<15} {:<15} {}\n",
            st.state, st.area, dr, bdr, st.neighbor_count
        ));
    }
}

fn show_ospf(topo: &Topology, dev: &Device, tokens: &[String], arg_start: usize) -> CliOutput {
    let args = tokens.get(arg_start..).unwrap_or(&[]);
    let Some(first) = args.first() else {
        return CliOutput::err("error: incomplete 'show ospf' command");
    };
    let sub = first.to_ascii_lowercase();
    const OSPF_SUBS: &[&str] = &[
        "backup",
        "context-identifier",
        "database",
        "interface",
        "io-statistics",
        "log",
        "neighbor",
        "overview",
        "route",
        "statistics",
    ];
    let resolved = match resolve_command_name(&sub, OSPF_SUBS) {
        Ok(v) => v,
        Err(e) => {
            if e.contains("ambiguous") {
                return CliOutput::err(e);
            }
            return CliOutput::err(syntax_caret(tokens, arg_start, "unknown 'show ospf' argument"));
        }
    };

    let supports_instance = matches!(
        resolved,
        "database"
            | "interface"
            | "io-statistics"
            | "log"
            | "neighbor"
            | "overview"
            | "route"
            | "statistics"
    );
    // `None` = no explicit `instance` filter (default: master + VRFs for database/interface, all for neighbor/route);
    // `Some(None)` = explicitly `instance master|default`;
    // `Some(Some(ri))` = explicitly `instance <ri>`.
    let mut instance_filter: Option<Option<String>> = None;
    if args.len() > 1 {
        let opt_tok = args[1].to_ascii_lowercase();
        if !supports_instance || !matches_prefix(&opt_tok, "instance") {
            return CliOutput::err(syntax_caret(
                tokens,
                arg_start + 1,
                "unknown 'show ospf' argument",
            ));
        }
        let Some(inst_name) = args.get(2) else {
            return CliOutput::err(syntax_caret(
                tokens,
                arg_start + 1,
                "missing routing-instance name",
            ));
        };
        if args.len() > 3 {
            return CliOutput::err(syntax_caret(
                tokens,
                arg_start + 3,
                "unknown 'show ospf' argument",
            ));
        }
        if inst_name.eq_ignore_ascii_case("all") {
            instance_filter = None;
        } else if inst_name.eq_ignore_ascii_case("master")
            || inst_name.eq_ignore_ascii_case("default")
        {
            instance_filter = Some(None);
        } else if dev.routing_instances.contains_key(inst_name) {
            instance_filter = Some(Some(inst_name.clone()));
        } else {
            return CliOutput::err(format!("error: routing-instance '{inst_name}' not found"));
        }
    }

    let active = effective_active_config(dev);
    let selected_vrf = instance_filter.as_ref().and_then(|v| v.as_deref());
    let local_rid_ip = ospf_device_router_id_for(dev, selected_vrf);
    let local_rid = local_rid_ip.to_string();

    match resolved {
        "route" => {
            let ospf_routes: Vec<_> = dev
                .dynamic_routes
                .iter()
                .filter(|r| {
                    r.protocol == RoutingProtocol::Ospf
                        && match &instance_filter {
                            None => true,
                            Some(target) => r.vrf.as_deref() == target.as_deref(),
                        }
                })
                .collect();
            let tbl_label = match &instance_filter {
                Some(Some(ri)) => ri.as_str(),
                _ => "default",
            };
            if ospf_routes.is_empty() {
                return CliOutput::ok(format!("Topology {tbl_label} Route Table:\n(no OSPF routes)"));
            }
            let default_types = crate::protocols::ospf::compute_ospf_route_types(topo, dev.id, None);
            let mut vrf_types_cache: std::collections::BTreeMap<
                String,
                std::collections::BTreeMap<crate::model::Ipv4Cidr, crate::protocols::types::OspfRouteType>,
            > = std::collections::BTreeMap::new();
            let mut by_inst: std::collections::BTreeMap<
                Option<&str>,
                Vec<&crate::protocols::types::DynamicRoute>,
            > = std::collections::BTreeMap::new();
            for r in ospf_routes {
                by_inst.entry(r.vrf.as_deref()).or_default().push(r);
            }
            let mut sections = Vec::new();
            for (vrf_opt, routes) in by_inst {
                let label = vrf_opt.unwrap_or("default");
                let mut block = format!(
                    "Topology {label} Route Table:\nPrefix              Path  Metric  Next-hop        Via\n"
                );
                for r in routes {
                    let rtype = if let Some(vrf_name) = r.vrf.as_deref() {
                        let map = vrf_types_cache.entry(vrf_name.to_string()).or_insert_with(|| {
                            crate::protocols::ospf::compute_ospf_route_types(
                                topo,
                                dev.id,
                                Some(vrf_name),
                            )
                        });
                        map.get(&r.prefix).copied()
                    } else {
                        default_types.get(&r.prefix).copied()
                    }
                    .unwrap_or(if r.preference >= 150 {
                        crate::protocols::types::OspfRouteType::Ext2
                    } else {
                        crate::protocols::types::OspfRouteType::Intra
                    });
                    block.push_str(&format!(
                        "{:<19} {:<5} {:<7} {:<15} {}\n",
                        r.prefix.to_string(),
                        rtype.junos_label(),
                        r.metric,
                        r.next_hop_ip,
                        r.egress_if
                    ));
                }
                sections.push(block);
            }
            CliOutput::ok(sections.join("\n"))
        }
        "database" => {
            if let Some(target_vrf) = &instance_filter {
                let lsdb =
                    crate::protocols::ospf::compute_ospf_lsdb(topo, dev.id, target_vrf.as_deref());
                if lsdb.is_empty() {
                    return CliOutput::ok(
                        "    OSPF link state database\nType       ID               Adv Rtr          Metric\n(no OSPF LSAs learned)\n",
                    );
                }
                let mut out = String::new();
                format_ospf_lsdb_entries(&lsdb, target_vrf.as_deref(), &mut out);
                return CliOutput::ok(out);
            }

            let mut all_lsdbs =
                crate::protocols::ospf::compute_ospf_lsdb_all_instances(topo, dev.id);
            let master_lsdb = all_lsdbs.remove(&None).unwrap_or_default();
            let vrf_lsdbs: Vec<(String, Vec<crate::protocols::types::OspfLsaEntry>)> = all_lsdbs
                .into_iter()
                .filter_map(|(k, v)| k.filter(|_| !v.is_empty()).map(|ri| (ri, v)))
                .collect();
            if master_lsdb.is_empty() && vrf_lsdbs.is_empty() {
                return CliOutput::ok(
                    "    OSPF link state database\nType       ID               Adv Rtr          Metric\n(no OSPF LSAs learned)\n",
                );
            }
            let mut out = String::new();
            if !master_lsdb.is_empty() {
                format_ospf_lsdb_entries(&master_lsdb, None, &mut out);
            }
            for (ri, entries) in &vrf_lsdbs {
                format_ospf_lsdb_entries(entries, Some(ri.as_str()), &mut out);
            }
            CliOutput::ok(out)
        }
        "interface" => {
            if let Some(target_vrf) = &instance_filter {
                let if_states = crate::protocols::ospf::compute_ospf_interface_states(
                    topo,
                    dev.id,
                    target_vrf.as_deref(),
                );
                let mut out = String::new();
                format_ospf_interface_table(
                    topo,
                    dev,
                    target_vrf.as_deref(),
                    &if_states,
                    target_vrf.as_deref(),
                    &mut out,
                );
                return CliOutput::ok(out);
            }

            let mut all_states =
                crate::protocols::ospf::compute_ospf_interface_states_all_instances(topo, dev.id);
            let mut master_states = all_states.remove(&None).unwrap_or_default();
            let vrf_states: Vec<(String, Vec<crate::protocols::types::OspfInterfaceState>)> =
                all_states
                    .into_iter()
                    .filter_map(|(k, v)| k.filter(|_| !v.is_empty()).map(|ri| (ri, v)))
                    .collect();
            // Preserve fallback for unit tests that inject `dev.ospf_neighbors` without config
            if master_states.is_empty() && vrf_states.is_empty() && !dev.ospf_neighbors.is_empty() {
                let mut by_if: std::collections::BTreeMap<
                    String,
                    crate::protocols::types::OspfInterfaceState,
                > = std::collections::BTreeMap::new();
                for n in &dev.ospf_neighbors {
                    let area_norm = crate::protocols::ospf::canonicalize_ospf_area(&n.area);
                    let entry = by_if.entry(n.interface.clone()).or_insert_with(|| {
                        let role = n.local_role.as_deref().unwrap_or("DR");
                        let state = if role == "P2P" { "PtToPt" } else { role };
                        crate::protocols::types::OspfInterfaceState {
                            interface: n.interface.clone(),
                            area: area_norm.clone(),
                            state: state.to_string(),
                            priority: 128,
                            dr_ip: n.dr_ip,
                            bdr_ip: n.bdr_ip,
                            neighbor_count: 0,
                        }
                    });
                    entry.neighbor_count += 1;
                }
                master_states = by_if.into_values().collect();
            }
            let mut out = String::new();
            if !master_states.is_empty() || vrf_states.is_empty() {
                format_ospf_interface_table(topo, dev, None, &master_states, None, &mut out);
            }
            for (ri, states) in &vrf_states {
                format_ospf_interface_table(
                    topo,
                    dev,
                    Some(ri.as_str()),
                    states,
                    Some(ri.as_str()),
                    &mut out,
                );
            }
            CliOutput::ok(out)
        }
        "overview" => {
            if let Some(target) = &instance_filter {
                let inst_label = target.as_deref().unwrap_or("master");
                let nbr_count = dev
                    .ospf_neighbors
                    .iter()
                    .filter(|n| ospf_iface_vrf(dev, &n.interface) == target.as_deref())
                    .count();
                let rt_count = dev
                    .dynamic_routes
                    .iter()
                    .filter(|r| {
                        r.protocol == RoutingProtocol::Ospf && r.vrf.as_deref() == target.as_deref()
                    })
                    .count();
                return CliOutput::ok(format!(
                    "Instance: {inst_label}\n  Router ID: {local_rid}\n  Neighbors: {nbr_count}\n  OSPF routes: {rt_count}"
                ));
            }
            let mut instances: Vec<Option<String>> = Vec::new();
            let master_has_cfg = active
                .get_path(&["protocols".into(), "ospf".into()])
                .is_some_and(|n| n.active && !n.children.get("disable").is_some_and(|d| d.active));
            let master_has_rt = dev
                .ospf_neighbors
                .iter()
                .any(|n| ospf_iface_vrf(dev, &n.interface).is_none())
                || dev
                    .dynamic_routes
                    .iter()
                    .any(|r| r.protocol == RoutingProtocol::Ospf && r.vrf.is_none());
            if master_has_cfg || master_has_rt {
                instances.push(None);
            }
            let mut vrf_names: BTreeSet<String> = BTreeSet::new();
            for ri in dev.routing_instances.keys() {
                let ri_cfg = active
                    .get_path(&[
                        "routing-instances".into(),
                        ri.clone(),
                        "protocols".into(),
                        "ospf".into(),
                    ])
                    .is_some_and(|n| {
                        n.active && !n.children.get("disable").is_some_and(|d| d.active)
                    });
                let ri_rt = dev
                    .ospf_neighbors
                    .iter()
                    .any(|n| ospf_iface_vrf(dev, &n.interface) == Some(ri.as_str()))
                    || dev.dynamic_routes.iter().any(|r| {
                        r.protocol == RoutingProtocol::Ospf && r.vrf.as_deref() == Some(ri.as_str())
                    });
                if ri_cfg || ri_rt {
                    vrf_names.insert(ri.clone());
                }
            }
            for ri in vrf_names {
                instances.push(Some(ri));
            }
            if instances.is_empty() {
                instances.push(None);
            }
            let blocks: Vec<String> = instances
                .iter()
                .map(|inst| {
                    let vrf_ref = inst.as_deref();
                    let label = vrf_ref.unwrap_or("master");
                    let rid = ospf_device_router_id_for(dev, vrf_ref);
                    let nbr_count = dev
                        .ospf_neighbors
                        .iter()
                        .filter(|n| ospf_iface_vrf(dev, &n.interface) == vrf_ref)
                        .count();
                    let rt_count = dev
                        .dynamic_routes
                        .iter()
                        .filter(|r| {
                            r.protocol == RoutingProtocol::Ospf && r.vrf.as_deref() == vrf_ref
                        })
                        .count();
                    format!(
                        "Instance: {label}\n  Router ID: {rid}\n  Neighbors: {nbr_count}\n  OSPF routes: {rt_count}"
                    )
                })
                .collect();
            CliOutput::ok(blocks.join("\n"))
        }
        "statistics" | "io-statistics" => {
            let nbr_count = dev
                .ospf_neighbors
                .iter()
                .filter(|n| match &instance_filter {
                    None => true,
                    Some(target) => ospf_iface_vrf(dev, &n.interface) == target.as_deref(),
                })
                .count();
            CliOutput::ok(format!(
                "OSPF statistics:\n  Hello packets: {}\n  LSA updates: {}\n  Active neighbors: {nbr_count}",
                nbr_count * 12,
                nbr_count * 4
            ))
        }
        "log" => {
            let has_nbr = dev.ospf_neighbors.iter().any(|n| match &instance_filter {
                None => true,
                Some(target) => ospf_iface_vrf(dev, &n.interface) == target.as_deref(),
            });
            CliOutput::ok(format!(
                "OSPF SPF log:\n  SPF runs: {}",
                if has_nbr { 1 } else { 0 }
            ))
        }
        "backup" | "context-identifier" => {
            CliOutput::ok(format!("OSPF {resolved}: none configured."))
        }
        "neighbor" => {
            let nbrs: Vec<_> = dev
                .ospf_neighbors
                .iter()
                .filter(|n| match &instance_filter {
                    None => true,
                    Some(target) => ospf_iface_vrf(dev, &n.interface) == target.as_deref(),
                })
                .collect();
            if nbrs.is_empty() {
                return CliOutput::ok(
                    "Address          Interface              State           ID               Pri  Dead",
                );
            }
            let mut out = String::from(
                "Address          Interface              State           ID               Pri  Dead\n",
            );
            for n in nbrs {
                let area_norm = crate::protocols::ospf::canonicalize_ospf_area(&n.area);
                let pri = n.priority.unwrap_or(128);
                let nbr_vrf = ospf_iface_vrf(dev, &n.interface);
                let dead = ospf_if_node_for(&active, nbr_vrf, &area_norm, &n.interface)
                    .and_then(|node| first_leaf(node, "dead-interval"))
                    .unwrap_or_else(|| "40".to_string());
                out.push_str(&format!(
                    "{:<16} {:<22} {:<15} {:<16} {:<4} {dead}\n",
                    n.neighbor_ip, n.interface, n.state, n.neighbor_id, pri
                ));
            }
            CliOutput::ok(out)
        }
        _ => unreachable!(),
    }
}

fn ospf3_areas_node<'a>(active: &'a ConfigNode, vrf: Option<&str>) -> Option<&'a ConfigNode> {
    if let Some(ri) = vrf {
        active
            .get_path(&[
                "routing-instances".into(),
                ri.into(),
                "protocols".into(),
                "ospf3".into(),
                "area".into(),
            ])
            .filter(|n| n.active)
    } else {
        active
            .get_path(&["protocols".into(), "ospf3".into(), "area".into()])
            .filter(|n| n.active)
    }
}

fn ospf3_if_node_for<'a>(
    active: &'a ConfigNode,
    vrf: Option<&str>,
    area_norm: &str,
    ifn: &str,
) -> Option<&'a ConfigNode> {
    let areas = ospf3_areas_node(active, vrf)?;
    let base = ifn.strip_suffix(".0").unwrap_or(ifn);
    let unit0 = format!("{base}.0");
    for (aid, anode) in areas.ordered_children() {
        if !anode.active || crate::protocols::ospf::canonicalize_ospf_area(aid) != area_norm {
            continue;
        }
        if let Some(ifs) = anode.children.get("interface").filter(|n| n.active) {
            if let Some(n) = ifs
                .children
                .get(ifn)
                .or_else(|| ifs.children.get(&unit0))
                .or_else(|| ifs.children.get(base))
                .or_else(|| ifs.children.get("all"))
                .filter(|c| c.active)
            {
                return Some(n);
            }
        }
    }
    None
}

fn format_ospf3_lsdb_entries(
    entries: &[crate::protocols::types::OspfLsaEntry],
    instance_header: Option<&str>,
    out: &mut String,
) {
    let mut by_area: std::collections::BTreeMap<
        String,
        Vec<&crate::protocols::types::OspfLsaEntry>,
    > = std::collections::BTreeMap::new();
    let mut as_wide: Vec<&crate::protocols::types::OspfLsaEntry> = Vec::new();
    for entry in entries {
        if let Some(area) = &entry.area {
            by_area.entry(area.clone()).or_default().push(entry);
        } else {
            as_wide.push(entry);
        }
    }
    if let Some(inst) = instance_header {
        out.push_str(&format!("Instance: {inst}\n"));
    }
    for (area, area_entries) in &by_area {
        out.push_str(&format!(
            "    OSPF3 link state database, Area {area}\nType       ID               Adv Rtr          Metric\n"
        ));
        for e in area_entries {
            out.push_str(&format!(
                "{:<10} {:<16} {:<16} {}\n",
                e.lsa_type.junos_label(),
                e.lsa_id,
                e.advertising_router,
                e.metric
            ));
        }
    }
    if !as_wide.is_empty() {
        out.push_str(
            "    OSPF3 AS SCOPE link state database\nType       ID               Adv Rtr          Metric\n",
        );
        for e in &as_wide {
            out.push_str(&format!(
                "{:<10} {:<16} {:<16} {}\n",
                e.lsa_type.junos_label(),
                e.lsa_id,
                e.advertising_router,
                e.metric
            ));
        }
    }
}

fn show_ospf3(topo: &Topology, dev: &Device, tokens: &[String], arg_start: usize) -> CliOutput {
    let args = tokens.get(arg_start..).unwrap_or(&[]);
    let Some(first) = args.first() else {
        return CliOutput::err("error: incomplete 'show ospf3' command");
    };
    let sub = first.to_ascii_lowercase();
    const OSPF3_SUBS: &[&str] = &["database", "interface", "neighbor", "overview", "route"];
    let resolved = match resolve_command_name(&sub, OSPF3_SUBS) {
        Ok(v) => v,
        Err(e) => {
            if e.contains("ambiguous") {
                return CliOutput::err(e);
            }
            return CliOutput::err(syntax_caret(
                tokens,
                arg_start,
                "unknown 'show ospf3' argument",
            ));
        }
    };

    // `None` = all instances (default); `Some(None)` = explicit `master|default`; `Some(Some(ri))` = explicit VRF.
    let mut instance_filter: Option<Option<String>> = None;
    if args.len() > 1 {
        let opt_tok = args[1].to_ascii_lowercase();
        if !matches_prefix(&opt_tok, "instance") {
            return CliOutput::err(syntax_caret(
                tokens,
                arg_start + 1,
                "unknown 'show ospf3' argument",
            ));
        }
        let Some(inst_name) = args.get(2) else {
            return CliOutput::err(syntax_caret(
                tokens,
                arg_start + 1,
                "missing routing-instance name",
            ));
        };
        if args.len() > 3 {
            return CliOutput::err(syntax_caret(
                tokens,
                arg_start + 3,
                "unknown 'show ospf3' argument",
            ));
        }
        if inst_name.eq_ignore_ascii_case("all") {
            instance_filter = None;
        } else if inst_name.eq_ignore_ascii_case("master")
            || inst_name.eq_ignore_ascii_case("default")
        {
            instance_filter = Some(None);
        } else if dev.routing_instances.contains_key(inst_name) {
            instance_filter = Some(Some(inst_name.clone()));
        } else {
            return CliOutput::err(format!("error: routing-instance '{inst_name}' not found"));
        }
    }

    let active = effective_active_config(dev);
    let selected_vrf = instance_filter.as_ref().and_then(|v| v.as_deref());
    let local_rid_ip = ospf_device_router_id_for(dev, selected_vrf);
    let local_rid = local_rid_ip.to_string();

    match resolved {
        "route" => {
            let ospf3_routes: Vec<_> = dev
                .dynamic_routes_v6
                .iter()
                .filter(|r| {
                    r.protocol == RoutingProtocol::Ospf
                        && match &instance_filter {
                            None => true,
                            Some(target) => r.vrf.as_deref() == target.as_deref(),
                        }
                })
                .collect();
            let tbl_label = match &instance_filter {
                Some(Some(ri)) => ri.as_str(),
                _ => "default",
            };
            if ospf3_routes.is_empty() {
                return CliOutput::ok(format!(
                    "Topology {tbl_label} Route Table:\n(no OSPFv3 routes)"
                ));
            }
            let default_types =
                crate::protocols::ospf::compute_ospf3_route_types(topo, dev.id, None);
            let mut vrf_types_cache: std::collections::BTreeMap<
                String,
                std::collections::BTreeMap<
                    crate::model::Ipv6Cidr,
                    crate::protocols::types::OspfRouteType,
                >,
            > = std::collections::BTreeMap::new();
            let mut by_inst: std::collections::BTreeMap<
                Option<&str>,
                Vec<&crate::protocols::types::DynamicRouteV6>,
            > = std::collections::BTreeMap::new();
            for r in ospf3_routes {
                by_inst.entry(r.vrf.as_deref()).or_default().push(r);
            }
            let mut sections = Vec::new();
            for (vrf_opt, routes) in by_inst {
                let label = vrf_opt.unwrap_or("default");
                let mut block = format!(
                    "Topology {label} Route Table:\nPrefix                                  Path  Metric  Next-hop                                Via\n"
                );
                for r in routes {
                    let rtype = if let Some(vrf_name) = r.vrf.as_deref() {
                        let map = vrf_types_cache.entry(vrf_name.to_string()).or_insert_with(|| {
                            crate::protocols::ospf::compute_ospf3_route_types(
                                topo,
                                dev.id,
                                Some(vrf_name),
                            )
                        });
                        map.get(&r.prefix).copied()
                    } else {
                        default_types.get(&r.prefix).copied()
                    }
                    .unwrap_or(if r.preference >= 150 {
                        crate::protocols::types::OspfRouteType::Ext2
                    } else {
                        crate::protocols::types::OspfRouteType::Intra
                    });
                    block.push_str(&format!(
                        "{:<39} {:<5} {:<7} {:<39} {}\n",
                        r.prefix.to_string(),
                        rtype.junos_label(),
                        r.metric,
                        r.next_hop_ip,
                        r.egress_if
                    ));
                }
                sections.push(block);
            }
            CliOutput::ok(sections.join("\n"))
        }
        "database" => {
            if let Some(target_vrf) = &instance_filter {
                let lsdb = crate::protocols::ospf::compute_ospf3_lsdb(
                    topo,
                    dev.id,
                    target_vrf.as_deref(),
                );
                if lsdb.is_empty() {
                    return CliOutput::ok(
                        "    OSPF3 link state database\nType       ID               Adv Rtr          Metric\n(no OSPFv3 LSAs learned)\n",
                    );
                }
                let mut out = String::new();
                format_ospf3_lsdb_entries(&lsdb, target_vrf.as_deref(), &mut out);
                return CliOutput::ok(out);
            }

            let mut all_lsdbs =
                crate::protocols::ospf::compute_ospf3_lsdb_all_instances(topo, dev.id);
            let master_lsdb = all_lsdbs.remove(&None).unwrap_or_default();
            let vrf_lsdbs: Vec<(String, Vec<crate::protocols::types::OspfLsaEntry>)> = all_lsdbs
                .into_iter()
                .filter_map(|(k, v)| k.filter(|_| !v.is_empty()).map(|ri| (ri, v)))
                .collect();
            if master_lsdb.is_empty() && vrf_lsdbs.is_empty() {
                return CliOutput::ok(
                    "    OSPF3 link state database\nType       ID               Adv Rtr          Metric\n(no OSPFv3 LSAs learned)\n",
                );
            }
            let mut out = String::new();
            if !master_lsdb.is_empty() {
                format_ospf3_lsdb_entries(&master_lsdb, None, &mut out);
            }
            for (ri, entries) in &vrf_lsdbs {
                format_ospf3_lsdb_entries(entries, Some(ri.as_str()), &mut out);
            }
            CliOutput::ok(out)
        }
        "interface" => {
            if let Some(target_vrf) = &instance_filter {
                let if_states = crate::protocols::ospf::compute_ospf3_interface_states(
                    topo,
                    dev.id,
                    target_vrf.as_deref(),
                );
                let mut out = String::new();
                format_ospf3_interface_table(
                    topo,
                    dev,
                    target_vrf.as_deref(),
                    &if_states,
                    target_vrf.as_deref(),
                    &mut out,
                );
                return CliOutput::ok(out);
            }

            let mut all_states =
                crate::protocols::ospf::compute_ospf3_interface_states_all_instances(topo, dev.id);
            let mut master_states = all_states.remove(&None).unwrap_or_default();
            let vrf_states: Vec<(String, Vec<crate::protocols::types::OspfInterfaceState>)> =
                all_states
                    .into_iter()
                    .filter_map(|(k, v)| k.filter(|_| !v.is_empty()).map(|ri| (ri, v)))
                    .collect();
            if master_states.is_empty() && vrf_states.is_empty() && !dev.ospf3_neighbors.is_empty()
            {
                let mut by_if: std::collections::BTreeMap<
                    String,
                    crate::protocols::types::OspfInterfaceState,
                > = std::collections::BTreeMap::new();
                for n in &dev.ospf3_neighbors {
                    let area_norm = crate::protocols::ospf::canonicalize_ospf_area(&n.area);
                    let entry = by_if.entry(n.interface.clone()).or_insert_with(|| {
                        let role = if n.local_role.is_empty() {
                            "DR"
                        } else {
                            n.local_role.as_str()
                        };
                        let state = if role == "P2P" { "PtToPt" } else { role };
                        crate::protocols::types::OspfInterfaceState {
                            interface: n.interface.clone(),
                            area: area_norm.clone(),
                            state: state.to_string(),
                            priority: n.priority,
                            dr_ip: n.dr_ip,
                            bdr_ip: n.bdr_ip,
                            neighbor_count: 0,
                        }
                    });
                    entry.neighbor_count += 1;
                }
                master_states = by_if.into_values().collect();
            }
            let mut out = String::new();
            if !master_states.is_empty() || vrf_states.is_empty() {
                format_ospf3_interface_table(topo, dev, None, &master_states, None, &mut out);
            }
            for (ri, states) in &vrf_states {
                format_ospf3_interface_table(
                    topo,
                    dev,
                    Some(ri.as_str()),
                    states,
                    Some(ri.as_str()),
                    &mut out,
                );
            }
            CliOutput::ok(out)
        }
        "overview" => {
            if let Some(target) = &instance_filter {
                let inst_label = target.as_deref().unwrap_or("master");
                let nbr_count = dev
                    .ospf3_neighbors
                    .iter()
                    .filter(|n| n.vrf.as_deref() == target.as_deref())
                    .count();
                let rt_count = dev
                    .dynamic_routes_v6
                    .iter()
                    .filter(|r| {
                        r.protocol == RoutingProtocol::Ospf && r.vrf.as_deref() == target.as_deref()
                    })
                    .count();
                return CliOutput::ok(format!(
                    "Instance: {inst_label}\n  Router ID: {local_rid}\n  Neighbors: {nbr_count}\n  OSPF3 routes: {rt_count}"
                ));
            }
            let mut instances: Vec<Option<String>> = Vec::new();
            let master_has_cfg = active
                .get_path(&["protocols".into(), "ospf3".into()])
                .is_some_and(|n| n.active && !n.children.get("disable").is_some_and(|d| d.active));
            let master_has_rt = dev.ospf3_neighbors.iter().any(|n| n.vrf.is_none())
                || dev
                    .dynamic_routes_v6
                    .iter()
                    .any(|r| r.protocol == RoutingProtocol::Ospf && r.vrf.is_none());
            if master_has_cfg || master_has_rt {
                instances.push(None);
            }
            let mut vrf_names: BTreeSet<String> = BTreeSet::new();
            for ri in dev.routing_instances.keys() {
                let ri_cfg = active
                    .get_path(&[
                        "routing-instances".into(),
                        ri.clone(),
                        "protocols".into(),
                        "ospf3".into(),
                    ])
                    .is_some_and(|n| {
                        n.active && !n.children.get("disable").is_some_and(|d| d.active)
                    });
                let ri_rt = dev
                    .ospf3_neighbors
                    .iter()
                    .any(|n| n.vrf.as_deref() == Some(ri.as_str()))
                    || dev.dynamic_routes_v6.iter().any(|r| {
                        r.protocol == RoutingProtocol::Ospf && r.vrf.as_deref() == Some(ri.as_str())
                    });
                if ri_cfg || ri_rt {
                    vrf_names.insert(ri.clone());
                }
            }
            for ri in vrf_names {
                instances.push(Some(ri));
            }
            if instances.is_empty() {
                instances.push(None);
            }
            let blocks: Vec<String> = instances
                .iter()
                .map(|inst| {
                    let vrf_ref = inst.as_deref();
                    let label = vrf_ref.unwrap_or("master");
                    let rid = ospf_device_router_id_for(dev, vrf_ref);
                    let nbr_count = dev
                        .ospf3_neighbors
                        .iter()
                        .filter(|n| n.vrf.as_deref() == vrf_ref)
                        .count();
                    let rt_count = dev
                        .dynamic_routes_v6
                        .iter()
                        .filter(|r| {
                            r.protocol == RoutingProtocol::Ospf && r.vrf.as_deref() == vrf_ref
                        })
                        .count();
                    format!(
                        "Instance: {label}\n  Router ID: {rid}\n  Neighbors: {nbr_count}\n  OSPF3 routes: {rt_count}"
                    )
                })
                .collect();
            CliOutput::ok(blocks.join("\n"))
        }
        "neighbor" => {
            let nbrs: Vec<_> = dev
                .ospf3_neighbors
                .iter()
                .filter(|n| match &instance_filter {
                    None => true,
                    Some(target) => n.vrf.as_deref() == target.as_deref(),
                })
                .collect();
            if nbrs.is_empty() {
                return CliOutput::ok(
                    "ID               Interface              State     Pri   Dead",
                );
            }
            let mut out =
                String::from("ID               Interface              State     Pri   Dead\n");
            for n in nbrs {
                let area_norm = crate::protocols::ospf::canonicalize_ospf_area(&n.area);
                let dead = ospf3_if_node_for(&active, n.vrf.as_deref(), &area_norm, &n.interface)
                    .and_then(|node| first_leaf(node, "dead-interval"))
                    .unwrap_or_else(|| "40".to_string());
                out.push_str(&format!(
                    "{:<16} {:<22} {:<9} {:<5} {dead}\n  Neighbor-address {}\n",
                    n.neighbor_id, n.interface, n.state, n.priority, n.neighbor_link_local
                ));
            }
            CliOutput::ok(out)
        }
        _ => unreachable!(),
    }
}

fn bgp_peer_display_addr(p: &crate::protocols::types::BgpPeerState) -> std::net::IpAddr {
    p.peer_ip_v6
        .map(std::net::IpAddr::V6)
        .unwrap_or(std::net::IpAddr::V4(p.peer_ip))
}

fn bgp_peer_v6_prefix_counts(p: &crate::protocols::types::BgpPeerState) -> (usize, usize) {
    (p.active_prefixes_v6, p.received_prefixes_v6)
}

fn show_bgp(dev: &Device, tokens: &[String], arg_start: usize) -> CliOutput {
    let args = tokens.get(arg_start..).unwrap_or(&[]);
    let sub = args
        .first()
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_else(|| "summary".into());
    const BGP_SUBS: &[&str] = &["bmp", "group", "neighbor", "replication", "summary"];
    let resolved = match resolve_command_name(&sub, BGP_SUBS) {
        Ok(v) => v,
        Err(e) => {
            if e.contains("ambiguous") {
                return CliOutput::err(e);
            }
            return CliOutput::err(syntax_caret(tokens, arg_start, "unknown 'show bgp' argument"));
        }
    };
    if resolved != "neighbor" && args.len() > 1 {
        return CliOutput::err(syntax_caret(
            tokens,
            arg_start + 1,
            "unknown 'show bgp' argument",
        ));
    }
    if resolved == "neighbor" {
        if args.len() > 2 {
            return CliOutput::err(syntax_caret(
                tokens,
                arg_start + 2,
                "unknown 'show bgp neighbor' argument",
            ));
        }
        let filter_ip: Option<std::net::IpAddr> = if let Some(ip_s) = args.get(1) {
            match ip_s.parse::<std::net::IpAddr>() {
                Ok(ip) => Some(ip),
                Err(_) => {
                    return CliOutput::err(syntax_caret(
                        tokens,
                        arg_start + 1,
                        "invalid BGP neighbor IP address",
                    ));
                }
            }
        } else {
            None
        };
        if dev.bgp_peers.is_empty() {
            if filter_ip.is_some() {
                return CliOutput::err("error: BGP peer not found");
            }
            return CliOutput::ok("BGP is not running (no peers configured)");
        }
        let mut out = String::new();
        for p in &dev.bgp_peers {
            let peer_addr = bgp_peer_display_addr(p);
            if filter_ip.is_some_and(|ip| peer_addr != ip) {
                continue;
            }
            let st = if p.established { "Established" } else { "Active" };
            let typ = if p.is_ibgp { "Internal" } else { "External" };
            let fam_list = if p.families.is_empty() {
                "inet-unicast".to_string()
            } else {
                p.families.join(", ")
            };
            let mh_note = p
                .multihop_ttl
                .map(|t| format!(", Multihop TTL: {t}"))
                .unwrap_or_default();
            let (v6_act, v6_rcv) = bgp_peer_v6_prefix_counts(p);
            let v6_note = if v6_rcv > 0
                || v6_act > 0
                || p.families.iter().any(|f| f.contains("inet6"))
            {
                format!(", inet6.0 (act:{v6_act}/rcv:{v6_rcv})")
            } else {
                String::new()
            };
            out.push_str(&format!(
                "Peer: {} AS {} Local AS {} Type: {} State: {}\n  Group: {}, Accepted prefixes: {}, RR Cluster: {}, NLRI: {}{}{}\n",
                peer_addr,
                p.peer_as,
                p.local_as,
                typ,
                st,
                p.group,
                p.received_prefixes,
                p.cluster_id.map(|c| c.to_string()).unwrap_or_else(|| "none".into()),
                fam_list,
                v6_note,
                mh_note,
            ));
        }
        if out.is_empty() {
            return CliOutput::err("error: BGP peer not found");
        }
        return CliOutput::ok(out);
    }
    if dev.bgp_peers.is_empty() {
        return CliOutput::ok("BGP is not running (no peers configured)");
    }
    if resolved == "group" {
        let mut out = String::from("Group                Type       Peers   Established\n");
        let groups: BTreeSet<&str> = dev.bgp_peers.iter().map(|p| p.group.as_str()).collect();
        for g in groups {
            let peers: Vec<_> = dev.bgp_peers.iter().filter(|p| p.group == g).collect();
            let est = peers.iter().filter(|p| p.established).count();
            let typ = if peers.first().is_some_and(|p| p.is_ibgp) {
                "Internal"
            } else {
                "External"
            };
            out.push_str(&format!("{g:<20} {typ:<10} {:<7} {est}\n", peers.len()));
        }
        return CliOutput::ok(out);
    }
    if resolved == "bmp" || resolved == "replication" {
        return CliOutput::ok(format!("BGP {resolved}: inactive"));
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
        let fam_note = if p.families.iter().any(|f| f != "inet-unicast") {
            format!(" [{}]", p.families.join(","))
        } else {
            String::new()
        };
        let active_pfx = if p.established {
            let direct_matches = dev
                .dynamic_routes
                .iter()
                .filter(|r| {
                    matches!(r.protocol, RoutingProtocol::Bgp | RoutingProtocol::L3Vpn)
                        && r.next_hop_ip == p.peer_ip
                })
                .count();
            if direct_matches > 0 {
                direct_matches.min(p.received_prefixes)
            } else {
                // Loopback/recursive next-hop peer: cap total active BGP routes by received_prefixes
                let total_bgp = dev
                    .dynamic_routes
                    .iter()
                    .filter(|r| {
                        matches!(r.protocol, RoutingProtocol::Bgp | RoutingProtocol::L3Vpn)
                    })
                    .count();
                total_bgp.min(p.received_prefixes)
            }
        } else {
            0
        };
        let peer_addr = bgp_peer_display_addr(p);
        let (v6_act, v6_rcv) = bgp_peer_v6_prefix_counts(p);
        let has_v4_family = p.families.is_empty()
            || p.families
                .iter()
                .any(|f| f == "inet-unicast" || f == "inet-vpn-unicast");
        let has_v6_unicast = p
            .families
            .iter()
            .any(|f| f == "inet6-unicast" || f == "inet6-labeled-unicast");
        let has_v6_vpn = p.families.iter().any(|f| f == "inet6-vpn-unicast");
        let mut v6_vpn_by_vrf: std::collections::BTreeMap<&str, usize> =
            std::collections::BTreeMap::new();
        if p.established && has_v6_vpn {
            for r in &dev.dynamic_routes_v6 {
                if r.protocol == RoutingProtocol::L3Vpn {
                    if let Some(vrf_name) = r.vrf.as_deref() {
                        *v6_vpn_by_vrf.entry(vrf_name).or_default() += 1;
                    }
                }
            }
        }
        let v6_vpn_total: usize = v6_vpn_by_vrf.values().sum();
        let show_v4_counts =
            has_v4_family || p.received_prefixes > 0 || active_pfx > 0 || (!has_v6_unicast && !has_v6_vpn && v6_rcv == 0 && v6_act == 0);
        let (in_pkt, out_pkt, up_str, st) = if p.established {
            let total_pfx = p.received_prefixes + v6_rcv + v6_vpn_total;
            let rx_updates = 1 + total_pfx;
            let tx_updates = 1 + usize::from(p.export_policy.is_some());
            let mut tbl_parts: Vec<String> = Vec::new();
            if show_v4_counts {
                tbl_parts.push(format!("(act:{active_pfx}/rcv:{})", p.received_prefixes));
            }
            if v6_rcv > 0 || v6_act > 0 || has_v6_unicast {
                tbl_parts.push(format!("inet6.0:{v6_act}/{v6_rcv}"));
            }
            if has_v6_vpn {
                if v6_vpn_by_vrf.is_empty() {
                    if !has_v6_unicast && v6_rcv == 0 && v6_act == 0 {
                        tbl_parts.push("bgp.l3vpn-inet6.0:0/0".to_string());
                    }
                } else {
                    for (vrf_name, cnt) in &v6_vpn_by_vrf {
                        tbl_parts.push(format!("{vrf_name}.inet6.0:{cnt}/{cnt}"));
                    }
                }
            }
            let detail_str = if tbl_parts.is_empty() {
                String::new()
            } else {
                format!(" {}", tbl_parts.join(" "))
            };
            (
                rx_updates,
                tx_updates,
                "Up",
                format!("Establ ({total_pfx} pfx){detail_str}{fam_note}"),
            )
        } else {
            (0, 0, "Never", format!("Active{fam_note}"))
        };
        out.push_str(&format!(
            "{:<24} {:<7} {in_pkt:<7} {out_pkt:<7} 0      0     {up_str:<11} {st}\n",
            peer_addr, p.peer_as
        ));
    }
    CliOutput::ok(out)
}

struct IsisShowIfInfo {
    name: String,
    level_mask: u8,
    l1_metric: u32,
    l2_metric: u32,
    passive: bool,
    up: bool,
}

fn parse_iso_net_show(active: &ConfigNode) -> Option<(String, String, String)> {
    let lo0 = active
        .get_path(&["interfaces".into(), "lo0".into(), "unit".into()])
        .filter(|n| n.active)?;
    for (_, unode) in lo0.ordered_children() {
        if !unode.active {
            continue;
        }
        let Some(iso_addrs) = unode
            .get_path(&["family".into(), "iso".into(), "address".into()])
            .filter(|n| n.active)
        else {
            continue;
        };
        for (raw, c) in iso_addrs.ordered_children() {
            if !c.active {
                continue;
            }
            let hex: String = raw
                .chars()
                .filter(|ch| ch.is_ascii_hexdigit())
                .map(|ch| ch.to_ascii_lowercase())
                .collect();
            if hex.len() >= 16 {
                let n = hex.len();
                let sys_id = hex[n - 14..n - 2].to_string();
                let area = hex[..n - 14].to_string();
                return Some((raw.clone(), area, sys_id));
            }
        }
    }
    None
}

struct IsisShowConfig {
    enabled: bool,
    global_level_mask: u8,
    iso_net: Option<(String, String, String)>,
    ifs: Vec<IsisShowIfInfo>,
}

fn collect_isis_show_config(dev: &Device) -> IsisShowConfig {
    let active = effective_active_config(dev);
    let iso_net = parse_iso_net_show(&active);
    let Some(inode) = active
        .get_path(&["protocols".into(), "isis".into()])
        .filter(|n| n.active && !n.children.get("disable").is_some_and(|d| d.active))
    else {
        return IsisShowConfig {
            enabled: false,
            global_level_mask: 0,
            iso_net,
            ifs: Vec::new(),
        };
    };
    let mut global_level_mask = 3u8;
    if let Some(glvl) = inode.children.get("level").filter(|n| n.active) {
        for (lk, lc) in &glvl.children {
            if !lc.active {
                continue;
            }
            if lc.children.get("disable").is_some_and(|n| n.active) {
                if lk == "1" {
                    global_level_mask &= !1;
                } else if lk == "2" {
                    global_level_mask &= !2;
                }
            }
        }
    }
    if global_level_mask == 0 {
        return IsisShowConfig {
            enabled: false,
            global_level_mask: 0,
            iso_net,
            ifs: Vec::new(),
        };
    }
    let parse_if_node = |c: &ConfigNode, default_metric: u32| -> (bool, u32, u32, u8) {
        let passive = c.children.get("passive").is_some_and(|n| n.active);
        let base_metric = first_leaf(c, "metric")
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(default_metric);
        let mut l1_metric = base_metric;
        let mut l2_metric = base_metric;
        let mut level = global_level_mask;
        if let Some(lvl_n) = c.children.get("level").filter(|n| n.active) {
            for (lk, lc) in &lvl_n.children {
                if !lc.active {
                    continue;
                }
                if lc.children.get("disable").is_some_and(|n| n.active) {
                    if lk == "1" {
                        level &= !1;
                    } else if lk == "2" {
                        level &= !2;
                    }
                    continue;
                }
                if let Some(m) = first_leaf(lc, "metric").and_then(|s| s.parse::<u32>().ok()) {
                    if lk == "1" {
                        l1_metric = m;
                    } else if lk == "2" {
                        l2_metric = m;
                    }
                }
            }
        }
        (passive, l1_metric, l2_metric, level)
    };

    let mut explicit_ifs: std::collections::BTreeMap<String, IsisShowIfInfo> =
        std::collections::BTreeMap::new();
    let mut disabled_ifs: BTreeSet<String> = BTreeSet::new();
    let mut all_node: Option<&ConfigNode> = None;

    if let Some(if_root) = inode.children.get("interface").filter(|n| n.active) {
        for (name, c) in if_root.ordered_children() {
            if !c.active {
                continue;
            }
            if c.children.get("disable").is_some_and(|n| n.active) {
                if name != "all" {
                    disabled_ifs.insert(crate::protocols::security::normalize_protocol_if_name(
                        name,
                    ));
                }
                continue;
            }
            if name == "all" {
                all_node = Some(c);
                continue;
            }
            let phys = crate::protocols::security::normalize_protocol_if_name(name);
            let def_m = if phys.starts_with("lo0") { 0 } else { 10 };
            let (passive, l1_metric, l2_metric, level_mask) = parse_if_node(c, def_m);
            if level_mask == 0 {
                continue;
            }
            let up = dev
                .interfaces
                .get(name)
                .or_else(|| dev.interfaces.get(&phys))
                .is_some_and(|i| i.is_up());
            explicit_ifs.insert(
                phys,
                IsisShowIfInfo {
                    name: name.clone(),
                    level_mask,
                    l1_metric,
                    l2_metric,
                    passive,
                    up,
                },
            );
        }
    }

    let mut out: Vec<IsisShowIfInfo> = explicit_ifs.values().cloned().collect();
    if let Some(all_c) = all_node {
        let mut seen: BTreeSet<String> = explicit_ifs.keys().cloned().collect();
        for (ifn, iface) in &dev.interfaces {
            let has_ip = !iface.ipv4.is_empty()
                || !iface.ipv6.is_empty()
                || crate::protocols::ospf::interface_has_ipv6_active(dev, ifn);
            if iface.routing_instance.is_some() || !has_ip {
                continue;
            }
            let phys = crate::protocols::security::normalize_protocol_if_name(ifn);
            if disabled_ifs.contains(&phys) || !seen.insert(phys.clone()) {
                continue;
            }
            let def_m = if phys.starts_with("lo0") { 0 } else { 10 };
            let (passive, l1_metric, l2_metric, level_mask) = parse_if_node(all_c, def_m);
            if level_mask == 0 {
                continue;
            }
            out.push(IsisShowIfInfo {
                name: format!("{phys}.0"),
                level_mask,
                l1_metric,
                l2_metric,
                passive,
                up: iface.is_up(),
            });
        }
    }
    IsisShowConfig {
        enabled: true,
        global_level_mask,
        iso_net,
        ifs: out,
    }
}

impl Clone for IsisShowIfInfo {
    fn clone(&self) -> Self {
        Self {
            name: self.name.clone(),
            level_mask: self.level_mask,
            l1_metric: self.l1_metric,
            l2_metric: self.l2_metric,
            passive: self.passive,
            up: self.up,
        }
    }
}

fn show_isis(topo: &Topology, dev: &Device, tokens: &[String], arg_start: usize) -> CliOutput {
    let args = tokens.get(arg_start..).unwrap_or(&[]);
    let sub = args
        .first()
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_else(|| "adjacency".into());
    if args.len() > 1 {
        return CliOutput::err(syntax_caret(
            tokens,
            arg_start + 1,
            "unknown 'show isis' argument",
        ));
    }
    const ISIS_SUBS: &[&str] = &[
        "adjacency",
        "authentication",
        "backup",
        "context-identifier",
        "database",
        "hostname",
        "interface",
        "overview",
        "route",
        "spf",
        "statistics",
    ];
    let resolved = match resolve_command_name(&sub, ISIS_SUBS) {
        Ok(v) => v,
        Err(e) => {
            if e.contains("ambiguous") {
                return CliOutput::err(e);
            }
            return CliOutput::err(syntax_caret(tokens, arg_start, "unknown 'show isis' argument"));
        }
    };

    let IsisShowConfig {
        enabled: isis_enabled,
        global_level_mask,
        iso_net: local_iso,
        ifs: local_ifs,
    } = collect_isis_show_config(dev);

    // Determine effective negotiated L1/L2 level mask for each active IS-IS adjacency
    let adj_levels: Vec<(u8, bool, bool)> = dev
        .isis_adjacencies
        .iter()
        .map(|a| {
            let norm_if = crate::protocols::security::normalize_protocol_if_name(&a.interface);
            let local_mask = local_ifs
                .iter()
                .find(|i| {
                    crate::protocols::security::normalize_protocol_if_name(&i.name) == norm_if
                })
                .map(|i| i.level_mask)
                .unwrap_or(if global_level_mask == 0 {
                    3
                } else {
                    global_level_mask
                });

            let peer_dev_opt = topo
                .peer_of(dev.id, &a.interface)
                .and_then(|(_, pid, pif)| topo.devices.get(&pid).map(|d| (d, Some(pif))))
                .or_else(|| {
                    topo.devices
                        .values()
                        .find(|d| d.id != dev.id && d.name == a.system_name)
                        .map(|d| (d, None))
                });
            let (peer_mask, areas_match) = if let Some((pdev, pif_opt)) = peer_dev_opt {
                let IsisShowConfig {
                    global_level_mask: p_global,
                    iso_net: peer_iso,
                    ifs: peer_ifs,
                    ..
                } = collect_isis_show_config(pdev);
                let pm = if let Some(pif) = pif_opt {
                    let pnorm = crate::protocols::security::normalize_protocol_if_name(&pif);
                    peer_ifs
                        .iter()
                        .find(|i| {
                            crate::protocols::security::normalize_protocol_if_name(&i.name)
                                == pnorm
                        })
                        .map(|i| i.level_mask)
                        .unwrap_or(if p_global == 0 { 3 } else { p_global })
                } else if p_global == 0 {
                    3
                } else {
                    p_global
                };
                let am = match (&local_iso, &peer_iso) {
                    (Some((_, la, _)), Some((_, pa, _))) => la == pa,
                    _ => true,
                };
                (pm, am)
            } else {
                (local_mask, true)
            };
            let common = local_mask & peer_mask;
            let l1 = (common & 1) != 0 && areas_match;
            let l2 = (common & 2) != 0;
            let mask = (if l1 { 1 } else { 0 }) | (if l2 { 2 } else { 0 });
            let eff_mask = if mask == 0 { local_mask } else { mask };
            (eff_mask, (eff_mask & 1) != 0, (eff_mask & 2) != 0)
        })
        .collect();

    let level_col = |mask: u8| -> &'static str {
        match mask {
            1 => "1",
            2 => "2",
            _ => "3",
        }
    };

    match resolved {
        "database" => {
            if !isis_enabled && dev.isis_adjacencies.is_empty() {
                return CliOutput::ok("IS-IS instance is not running");
            }
            let show_l1 = (global_level_mask & 1) != 0
                || adj_levels.iter().any(|(_, l1, _)| *l1);
            let show_l2 = (global_level_mask & 2) != 0
                || adj_levels.iter().any(|(_, _, l2)| *l2);
            let mut out = String::new();
            if show_l1 {
                out.push_str(
                    "IS-IS level 1 link-state database:\nLSP ID                      Metric   Interface\n",
                );
                out.push_str(&format!("{:<27} {:<8} local\n", format!("{}.00-00", dev.name), 0));
                for (a, (_, l1, _)) in dev.isis_adjacencies.iter().zip(&adj_levels) {
                    if *l1 {
                        out.push_str(&format!(
                            "{:<27} {:<8} {}\n",
                            format!("{}.00-00", a.system_name),
                            a.metric,
                            a.interface
                        ));
                    }
                }
            }
            if show_l2 {
                if !out.is_empty() {
                    out.push('\n');
                }
                out.push_str(
                    "IS-IS level 2 link-state database:\nLSP ID                      Metric   Interface\n",
                );
                out.push_str(&format!("{:<27} {:<8} local\n", format!("{}.00-00", dev.name), 0));
                for (a, (_, _, l2)) in dev.isis_adjacencies.iter().zip(&adj_levels) {
                    if *l2 {
                        out.push_str(&format!(
                            "{:<27} {:<8} {}\n",
                            format!("{}.00-00", a.system_name),
                            a.metric,
                            a.interface
                        ));
                    }
                }
            }
            CliOutput::ok(out)
        }
        "interface" => {
            if !isis_enabled && local_ifs.is_empty() && dev.isis_adjacencies.is_empty() {
                return CliOutput::ok("IS-IS instance is not running");
            }
            let mut out = String::from(
                "IS-IS interface database:\nInterface             L CircID   State        L1/L2 Metric\n",
            );
            if !local_ifs.is_empty() {
                for (idx, info) in local_ifs.iter().enumerate() {
                    let st = if !info.up {
                        "Down"
                    } else if info.passive {
                        "Passive"
                    } else {
                        "Up"
                    };
                    let l1_s = if (info.level_mask & 1) != 0 {
                        info.l1_metric.to_string()
                    } else {
                        "-".to_string()
                    };
                    let l2_s = if (info.level_mask & 2) != 0 {
                        info.l2_metric.to_string()
                    } else {
                        "-".to_string()
                    };
                    out.push_str(&format!(
                        "{:<21} {} 0x{:<6x} {:<12} {l1_s}/{l2_s}\n",
                        info.name,
                        level_col(info.level_mask),
                        idx + 1,
                        st
                    ));
                }
            } else {
                for (a, (mask, _, _)) in dev.isis_adjacencies.iter().zip(&adj_levels) {
                    out.push_str(&format!(
                        "{:<21} {} 0x1      {:<12} {}\n",
                        a.interface,
                        level_col(*mask),
                        a.state,
                        a.metric
                    ));
                }
            }
            CliOutput::ok(out)
        }
        "route" => {
            let isis_routes_v4: Vec<_> = dev
                .dynamic_routes
                .iter()
                .filter(|r| r.protocol == RoutingProtocol::Isis)
                .collect();
            let isis_routes_v6: Vec<_> = dev
                .dynamic_routes_v6
                .iter()
                .filter(|r| r.protocol == RoutingProtocol::Isis)
                .collect();
            if isis_routes_v4.is_empty() && isis_routes_v6.is_empty() {
                return CliOutput::ok("IS-IS routing table:\n(no IS-IS routes)");
            }
            let level_label = |pref: u32| -> &'static str {
                match pref {
                    15 => "L1",
                    18 => "L2",
                    160 => "L1-ext",
                    165 => "L2-ext",
                    _ => "L1/L2",
                }
            };
            let mut out = String::new();
            if !isis_routes_v4.is_empty() {
                out.push_str(
                    "IS-IS routing table:\nPrefix              Level   Metric  Next-hop        Via\n",
                );
                for r in isis_routes_v4 {
                    out.push_str(&format!(
                        "{:<19} {:<7} {:<7} {:<15} {}\n",
                        r.prefix.to_string(),
                        level_label(r.preference),
                        r.metric,
                        r.next_hop_ip,
                        r.egress_if
                    ));
                }
            }
            if !isis_routes_v6.is_empty() {
                if !out.is_empty() {
                    out.push('\n');
                }
                out.push_str(
                    "IS-IS IPv6 routing table:\nPrefix                                  Level   Metric  Next-hop                                Via\n",
                );
                for r in isis_routes_v6 {
                    out.push_str(&format!(
                        "{:<39} {:<7} {:<7} {:<39} {}\n",
                        r.prefix.to_string(),
                        level_label(r.preference),
                        r.metric,
                        r.next_hop_ip,
                        r.egress_if
                    ));
                }
            }
            CliOutput::ok(out)
        }
        "overview" => {
            let levels_str = match global_level_mask {
                1 => "Level 1",
                2 => "Level 2",
                3 => "Level 1, Level 2",
                _ => "Disabled",
            };
            let l1_cnt = adj_levels.iter().filter(|(_, l1, _)| *l1).count();
            let l2_cnt = adj_levels.iter().filter(|(_, _, l2)| *l2).count();
            let iso_str = local_iso
                .as_ref()
                .map(|(raw, _, _)| raw.as_str())
                .unwrap_or("<none>");
            let v4_cnt = dev
                .dynamic_routes
                .iter()
                .filter(|r| r.protocol == RoutingProtocol::Isis)
                .count();
            let v6_cnt = dev
                .dynamic_routes_v6
                .iter()
                .filter(|r| r.protocol == RoutingProtocol::Isis)
                .count();
            let routes_str = if v6_cnt > 0 {
                format!("{} (IPv4: {v4_cnt}, IPv6: {v6_cnt})", v4_cnt + v6_cnt)
            } else {
                v4_cnt.to_string()
            };
            CliOutput::ok(format!(
                "Instance: master\n  ISO NET: {iso_str}\n  Enabled levels: {levels_str}\n  Adjacencies: {} (L1: {l1_cnt}, L2: {l2_cnt})\n  IS-IS routes: {routes_str}",
                dev.isis_adjacencies.len(),
            ))
        }
        "statistics" => CliOutput::ok(format!(
            "IS-IS statistics:\n  Active adjacencies: {} (L1: {}, L2: {})",
            dev.isis_adjacencies.len(),
            adj_levels.iter().filter(|(_, l1, _)| *l1).count(),
            adj_levels.iter().filter(|(_, _, l2)| *l2).count()
        )),
        "hostname" => {
            let mut out = format!("IS-IS hostname database:\n  {} (local)\n", dev.name);
            for a in &dev.isis_adjacencies {
                out.push_str(&format!("  {}\n", a.system_name));
            }
            CliOutput::ok(out)
        }
        "authentication" | "backup" | "context-identifier" | "spf" => {
            CliOutput::ok(format!("IS-IS {resolved}: active (default)"))
        }
        "adjacency" => {
            let mut out =
                String::from("Interface             System         L State        Hold (secs)\n");
            for (a, (mask, _, _)) in dev.isis_adjacencies.iter().zip(&adj_levels) {
                out.push_str(&format!(
                    "{:<21} {:<14} {} {:<12} 24\n",
                    a.interface,
                    a.system_name,
                    level_col(*mask),
                    a.state
                ));
            }
            CliOutput::ok(out)
        }
        _ => unreachable!(),
    }
}

fn show_rip(dev: &Device, tokens: &[String], arg_start: usize) -> CliOutput {
    let args = tokens.get(arg_start..).unwrap_or(&[]);
    if args.len() > 1 {
        return CliOutput::err(syntax_caret(
            tokens,
            arg_start + 1,
            "unknown 'show rip' argument",
        ));
    }
    let resolved = if let Some(a) = args.first() {
        match resolve_command_name(
            &a.to_ascii_lowercase(),
            &["general-statistics", "neighbor", "statistics"],
        ) {
            Ok(v) => v,
            Err(e) => {
                if e.contains("ambiguous") {
                    return CliOutput::err(e);
                }
                return CliOutput::err(syntax_caret(tokens, arg_start, "unknown 'show rip' argument"));
            }
        }
    } else {
        "neighbor"
    };
    if resolved == "general-statistics" || resolved == "statistics" {
        let rip_routes = dev
            .dynamic_routes
            .iter()
            .filter(|r| r.protocol == RoutingProtocol::Rip)
            .count();
        return CliOutput::ok(format!(
            "RIPv2 statistics:\n  Active neighbors: {}\n  Routes learned: {rip_routes}",
            dev.rip_neighbors.len()
        ));
    }
    if dev.rip_neighbors.is_empty() {
        return CliOutput::ok("No RIP neighbors active.");
    }
    let mut out = String::from("Neighbor         Interface          Metric\n");
    for r in &dev.rip_neighbors {
        out.push_str(&format!("{:<16} {:<18} {}\n", r.peer_ip, r.interface, r.metric));
    }
    CliOutput::ok(out)
}

fn show_vrrp(dev: &Device, tokens: &[String], arg_start: usize) -> CliOutput {
    let args = tokens.get(arg_start..).unwrap_or(&[]);
    const VRRP_SUBS: &[&str] = &[
        "brief",
        "detail",
        "extensive",
        "interface",
        "nsr",
        "summary",
        "track",
    ];
    let mut mode = "brief";
    let mut filter_if: Option<&str> = None;
    let mut i = 0usize;
    while i < args.len() {
        let low = args[i].to_ascii_lowercase();
        match resolve_command_name(&low, VRRP_SUBS) {
            Ok("brief") => mode = "brief",
            Ok("detail" | "extensive") => mode = "detail",
            Ok("summary") => mode = "summary",
            Ok("nsr" | "track") => mode = "summary",
            Ok("interface") => {
                let Some(ifn) = args.get(i + 1) else {
                    return CliOutput::err("error: missing interface name after 'interface'");
                };
                filter_if = Some(ifn.as_str());
                i += 1;
            }
            Ok(_) => unreachable!(),
            Err(e) if e.contains("ambiguous") => return CliOutput::err(e),
            Err(_) => {
                return CliOutput::err(syntax_caret(
                    tokens,
                    arg_start + i,
                    "unknown 'show vrrp' argument",
                ));
            }
        }
        i += 1;
    }
    let groups: Vec<_> = dev
        .vrrp_groups
        .iter()
        .filter(|v| filter_if.is_none_or(|f| v.interface == f))
        .collect();
    if groups.is_empty() {
        if let Some(ifn) = filter_if {
            return CliOutput::err(format!("error: no VRRP groups on interface '{ifn}'"));
        }
        return CliOutput::ok("VRRP is not running on any interface.");
    }
    if mode == "summary" {
        let masters = groups.iter().filter(|v| v.is_master).count();
        return CliOutput::ok(format!(
            "VRRP summary:\n  Total groups: {}, Master: {}, Backup: {}",
            groups.len(),
            masters,
            groups.len() - masters
        ));
    }
    if mode == "detail" {
        let mut out = String::new();
        for v in groups {
            let iface_up = dev.interfaces.get(&v.interface).is_some_and(|i| i.is_up());
            let role = if !iface_up {
                "init"
            } else if v.is_master {
                "master"
            } else {
                "backup"
            };
            out.push_str(&format!(
                "Interface: {}, Group: {}, State: {role}, Priority: {}, Virtual IP: {}, Virtual MAC: {}\n",
                v.interface, v.group_id, v.priority, v.virtual_ip, v.virtual_mac
            ));
        }
        return CliOutput::ok(out);
    }
    let mut out = String::from("Interface     State       Group   VR state VR Mode   Timer    Type   Address\n");
    for v in groups {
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

fn show_firewall(dev: &Device, tokens: &[String], arg_start: usize) -> CliOutput {
    let args = tokens.get(arg_start..).unwrap_or(&[]);
    const FW_SUBS: &[&str] = &[
        "application",
        "counter",
        "filter",
        "log",
        "prefix-action-stats",
        "terse",
    ];
    let mut filter_name: Option<&str> = None;
    let mut counter_name: Option<&str> = None;
    let mut terse = false;
    if let Some(first) = args.first() {
        let low = first.to_ascii_lowercase();
        let resolved = match resolve_command_name(&low, FW_SUBS) {
            Ok(v) => v,
            Err(e) => {
                if e.contains("ambiguous") {
                    return CliOutput::err(e);
                }
                return CliOutput::err(syntax_caret(
                    tokens,
                    arg_start,
                    "unknown 'show firewall' argument",
                ));
            }
        };
        match resolved {
            "filter" => {
                if args.len() > 2 {
                    return CliOutput::err(syntax_caret(tokens, arg_start + 2, "unexpected argument"));
                }
                filter_name = args.get(1).map(String::as_str);
            }
            "counter" => {
                if args.len() > 2 {
                    return CliOutput::err(syntax_caret(tokens, arg_start + 2, "unexpected argument"));
                }
                counter_name = args.get(1).map(String::as_str);
            }
            "terse" => {
                if args.len() > 1 {
                    return CliOutput::err(syntax_caret(tokens, arg_start + 1, "unexpected argument"));
                }
                terse = true;
            }
            "log" => {
                if args.len() > 1 {
                    return CliOutput::err(syntax_caret(tokens, arg_start + 1, "unexpected argument"));
                }
                let fw_logs: Vec<&str> = dev
                    .security
                    .security_logs
                    .iter()
                    .map(String::as_str)
                    .filter(|entry| {
                        entry.contains("PFE_FW_SYSLOG")
                            || entry.contains("FW_LOG")
                            || entry.contains("filter=")
                    })
                    .collect();
                if fw_logs.is_empty() {
                    return CliOutput::ok("Log:\n(no firewall log entries)");
                }
                return CliOutput::ok(format!("Log:\n{}", fw_logs.join("\n")));
            }
            "application" | "prefix-action-stats" => {
                if args.len() > 1 {
                    return CliOutput::err(syntax_caret(tokens, arg_start + 1, "unexpected argument"));
                }
                return CliOutput::ok(format!("Firewall {resolved}: 0 entries"));
            }
            _ => unreachable!(),
        }
    }
    if let Some(cn) = counter_name {
        let configured = dev
            .firewall_filters
            .values()
            .chain(dev.firewall_filters_v6.values())
            .any(|flt| flt.terms.iter().any(|t| t.count_name.as_deref() == Some(cn)));
        let cnt = match dev.firewall_counters.get(cn).copied() {
            Some(c) => c,
            None if configured => 0,
            None => return CliOutput::err(format!("error: firewall counter '{cn}' not found")),
        };
        return CliOutput::ok(format!("Counter: {cn}\n  Packets: {cnt}"));
    }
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
        .filter(|f| filter_name.is_none_or(|n| f.name == n))
    {
        out.push_str(&format!(
            "Filter: {} (family {})\n",
            flt.name,
            if flt.is_v6 { "inet6" } else { "inet" }
        ));
        if terse {
            continue;
        }
        let mut flt_cnts = Vec::new();
        let mut seen_in_flt = BTreeSet::new();
        for term in &flt.terms {
            if let Some(cname) = &term.count_name {
                if seen_in_flt.insert(cname.as_str()) {
                    let cnt = dev.firewall_counters.get(cname).copied().unwrap_or(0);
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
    if filter_name.is_some() && out.is_empty() {
        return CliOutput::err(format!(
            "error: firewall filter '{}' not found",
            filter_name.unwrap_or("")
        ));
    }
    if filter_name.is_none() && !terse {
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
    }
    CliOutput::ok(out)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ShowLacpMode {
    Static,
    Active,
    Passive,
}

fn device_ae_lacp_cfg(dev: &Device, ae: &str, phys: &str) -> (ShowLacpMode, bool, bool) {
    let active = effective_active_config(dev);
    let ae_lacp = active
        .get_path(&[
            "interfaces".into(),
            ae.to_string(),
            "aggregated-ether-options".into(),
            "lacp".into(),
        ])
        .filter(|n| n.active);
    let proto_lacp = active
        .get_path(&["protocols".into(), "lacp".into(), "interface".into(), ae.to_string()])
        .or_else(|| {
            active.get_path(&[
                "protocols".into(),
                "lacp".into(),
                "interface".into(),
                phys.to_string(),
            ])
        })
        .or_else(|| {
            active.get_path(&[
                "protocols".into(),
                "lacp".into(),
                "interface".into(),
                "all".into(),
            ])
        })
        .filter(|n| n.active);
    let mode = if ae_lacp
        .is_some_and(|n| n.children.get("active").is_some_and(|c| c.active))
    {
        ShowLacpMode::Active
    } else if ae_lacp
        .is_some_and(|n| n.children.get("passive").is_some_and(|c| c.active))
    {
        ShowLacpMode::Passive
    } else if proto_lacp.is_some() {
        ShowLacpMode::Active
    } else {
        ShowLacpMode::Static
    };
    let fast = ae_lacp
        .and_then(|n| first_leaf(n, "periodic"))
        .or_else(|| proto_lacp.and_then(|n| first_leaf(n, "periodic")))
        .is_some_and(|v| v.eq_ignore_ascii_case("fast"));
    let force_up = proto_lacp
        .is_some_and(|n| n.children.get("force-up").is_some_and(|c| c.active));
    (mode, fast, force_up)
}

fn show_lacp(topo: &Topology, dev: &Device, tokens: &[String], arg_start: usize) -> CliOutput {
    let args = tokens.get(arg_start..).unwrap_or(&[]);
    if args.len() > 1 {
        return CliOutput::err(syntax_caret(
            tokens,
            arg_start + 1,
            "unknown 'show lacp' argument",
        ));
    }
    let resolved = if let Some(a) = args.first() {
        match resolve_command_name(
            &a.to_ascii_lowercase(),
            &["interfaces", "statistics", "timeouts"],
        ) {
            Ok(v) => v,
            Err(e) => {
                if e.contains("ambiguous") {
                    return CliOutput::err(e);
                }
                return CliOutput::err(syntax_caret(tokens, arg_start, "unknown 'show lacp' argument"));
            }
        }
    } else {
        "interfaces"
    };
    if dev.lag_members.is_empty() {
        return CliOutput::ok("No LACP aggregated interfaces configured.");
    }

    // Evaluate each member's real local + peer LACP negotiation state (mirroring `stp_lag::recompute_lags`)
    struct MemberLacpStatus {
        ae: String,
        phys: String,
        fast: bool,
        rx: u32,
        tx: u32,
        recv: &'static str,
        state: &'static str,
    }
    let mut rows = Vec::new();
    for (phys, ae) in &dev.lag_members {
        let (local_mode, fast, force_up) = device_ae_lacp_cfg(dev, ae, phys);
        let local_up = dev.interfaces.get(phys).is_some_and(|i| i.is_up());
        let ae_up = dev.interfaces.get(ae).is_some_and(|i| i.is_up());

        let (rx, tx, recv, state) = if !local_up {
            (0, 0, "Defaulted", "Detached")
        } else if local_mode == ShowLacpMode::Static {
            (0, 0, "Defaulted", "Detached (LACP not configured)")
        } else if force_up {
            (0, 1, "Current", "Collecting distributing")
        } else if let Some((_, peer_id, peer_if)) = topo.peer_of(dev.id, phys) {
            let peer_dev = &topo.devices[&peer_id];
            let peer_phys_up = peer_dev.interfaces.get(&peer_if).is_some_and(|i| i.is_up());
            let peer_ae = peer_dev.lag_members.get(&peer_if);
            let peer_ae_admin_up = peer_ae
                .and_then(|pae| peer_dev.interfaces.get(pae))
                .is_some_and(|a| a.admin_up);
            let peer_mode = peer_ae
                .map(|pae| device_ae_lacp_cfg(peer_dev, pae, &peer_if).0)
                .unwrap_or(ShowLacpMode::Static);

            if !peer_phys_up || !peer_ae_admin_up || peer_mode == ShowLacpMode::Static {
                let tx = if local_mode == ShowLacpMode::Active { 1 } else { 0 };
                (0, tx, "Defaulted", "Detached (no LACP peer)")
            } else if local_mode == ShowLacpMode::Passive && peer_mode == ShowLacpMode::Passive {
                (0, 0, "Defaulted", "Detached (passive-passive mismatch)")
            } else if ae_up {
                (1, 1, "Current", "Collecting distributing")
            } else {
                (1, 1, "Current", "Attached (below minimum-links)")
            }
        } else {
            let tx = if local_mode == ShowLacpMode::Active { 1 } else { 0 };
            (0, tx, "Defaulted", "Detached (no LACP peer)")
        };

        rows.push(MemberLacpStatus {
            ae: ae.clone(),
            phys: phys.clone(),
            fast,
            rx,
            tx,
            recv,
            state,
        });
    }

    if resolved == "statistics" {
        let mut out = String::from("Aggregated interface   Member interface   Rx LACPDU   Tx LACPDU\n");
        for r in &rows {
            out.push_str(&format!("{:<22} {:<18} {:<11} {}\n", r.ae, r.phys, r.rx, r.tx));
        }
        return CliOutput::ok(out);
    }
    if resolved == "timeouts" {
        let mut out = String::from("Aggregated interface   Member interface   Timeout   Receive\n");
        for r in &rows {
            let timeout = if r.fast { "Fast" } else { "Slow" };
            out.push_str(&format!("{:<22} {:<18} {:<9} {}\n", r.ae, r.phys, timeout, r.recv));
        }
        return CliOutput::ok(out);
    }
    let mut out = String::from("Aggregated interface   Member interface   State\n");
    for r in &rows {
        out.push_str(&format!("{:<22} {:<18} {}\n", r.ae, r.phys, r.state));
    }
    CliOutput::ok(out)
}

struct ProtoIfSet {
    all: bool,
    enabled_norm: BTreeSet<String>,
    disabled_norm: BTreeSet<String>,
    display_order: Vec<String>,
}

fn device_proto_if_set(active: &ConfigNode, proto: &str) -> Option<ProtoIfSet> {
    let pnode = active
        .get_path(&["protocols".into(), proto.into()])
        .filter(|n| n.active && !n.children.get("disable").is_some_and(|d| d.active))?;
    let mut all = false;
    let mut enabled_norm = BTreeSet::new();
    let mut disabled_norm = BTreeSet::new();
    let mut display_order = Vec::new();
    if let Some(if_root) = pnode.children.get("interface").filter(|n| n.active) {
        for (k, c) in if_root.ordered_children() {
            if !c.active {
                continue;
            }
            if c.children.get("disable").is_some_and(|d| d.active) {
                if k != "all" {
                    disabled_norm.insert(crate::protocols::security::normalize_protocol_if_name(k));
                }
                continue;
            }
            if k == "all" {
                all = true;
            } else {
                enabled_norm.insert(crate::protocols::security::normalize_protocol_if_name(k));
                display_order.push(k.clone());
            }
        }
    }
    Some(ProtoIfSet {
        all,
        enabled_norm,
        disabled_norm,
        display_order,
    })
}

fn proto_set_allows_if(set: &ProtoIfSet, ifn: &str) -> bool {
    let norm = crate::protocols::security::normalize_protocol_if_name(ifn);
    if set.disabled_norm.contains(&norm) {
        return false;
    }
    set.all || set.enabled_norm.contains(&norm)
}

fn device_ldp_router_id(dev: &Device) -> Option<Ipv4Addr> {
    dev.interfaces
        .get("lo0")
        .and_then(|i| i.ipv4.first())
        .map(|c| c.addr)
        .or_else(|| {
            effective_active_config(dev)
                .get_path(&["routing-options".into(), "router-id".into()])
                .filter(|n| n.active)
                .and_then(|n| n.ordered_children().into_iter().find(|(_, c)| c.active))
                .and_then(|(k, _)| k.parse::<Ipv4Addr>().ok())
        })
}

fn show_ldp(topo: &Topology, dev: &Device, tokens: &[String], arg_start: usize) -> CliOutput {
    let args = tokens.get(arg_start..).unwrap_or(&[]);
    if args.len() > 1 {
        return CliOutput::err(syntax_caret(
            tokens,
            arg_start + 1,
            "unknown 'show ldp' argument",
        ));
    }
    let sub = args
        .first()
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_else(|| "database".into());
    const LDP_SUBS: &[&str] = &[
        "database",
        "fec-filters",
        "interface",
        "neighbor",
        "oam",
        "overview",
        "p2mp",
        "path",
        "rib-groups",
        "route",
        "session",
        "statistics",
        "traffic-statistics",
    ];
    let resolved = match resolve_command_name(&sub, LDP_SUBS) {
        Ok(v) => v,
        Err(e) => {
            if e.contains("ambiguous") {
                return CliOutput::err(e);
            }
            return CliOutput::err(syntax_caret(tokens, arg_start, "unknown 'show ldp' argument"));
        }
    };
    let active = effective_active_config(dev);
    let ldp_cfg = device_proto_if_set(&active, "ldp");
    let mpls_cfg = device_proto_if_set(&active, "mpls");
    let ldp_enabled = ldp_cfg.is_some();

    let mut ldp_ifs: Vec<String> = Vec::new();
    if let Some(ref ldp) = ldp_cfg {
        ldp_ifs.extend(ldp.display_order.iter().cloned());
        if ldp.all {
            for iface in dev.interfaces.values().filter(|i| !i.is_logical && i.name != "lo0") {
                let norm = crate::protocols::security::normalize_protocol_if_name(&iface.name);
                if ldp.disabled_norm.contains(&norm) {
                    continue;
                }
                let unit0 = format!("{}.0", iface.name);
                if !ldp_ifs.contains(&unit0) && !ldp_ifs.contains(&iface.name) {
                    ldp_ifs.push(unit0);
                }
            }
        }
    }

    // Discover real LDP link adjacencies & sessions across topology (IGP-agnostic: works under OSPF, IS-IS, static, etc.)
    struct LdpAdj {
        peer_ip: Ipv4Addr,
        local_if: String,
        peer_lsr_id: Ipv4Addr,
    }
    let mut ldp_adjs: Vec<LdpAdj> = Vec::new();
    if let (Some(ldp), Some(mpls)) = (&ldp_cfg, &mpls_cfg) {
        for iface in dev.interfaces.values().filter(|i| i.is_up()) {
            if iface.name == "lo0"
                || iface.name.starts_with("st0")
                || dev.lag_members.contains_key(&iface.name)
                || iface.ipv4.is_empty()
            {
                continue;
            }
            if !proto_set_allows_if(ldp, &iface.name) || !proto_set_allows_if(mpls, &iface.name) {
                continue;
            }
            if !crate::protocols::mpls_vrf::interface_has_family(&active, &iface.name, "mpls") {
                continue;
            }
            if !dev
                .security
                .allows_host_inbound_protocol_for_kind(dev.kind, &iface.name, "ldp")
            {
                continue;
            }
            for (vid, v_if, peer_ip) in
                crate::protocols::ospf::discover_l2_peers_v4(topo, dev.id, &iface.name)
            {
                let vdev = &topo.devices[&vid];
                let v_active = effective_active_config(vdev);
                let Some(v_ldp) = device_proto_if_set(&v_active, "ldp") else {
                    continue;
                };
                let Some(v_mpls) = device_proto_if_set(&v_active, "mpls") else {
                    continue;
                };
                if !proto_set_allows_if(&v_ldp, &v_if) || !proto_set_allows_if(&v_mpls, &v_if) {
                    continue;
                }
                if !crate::protocols::mpls_vrf::interface_has_family(&v_active, &v_if, "mpls") {
                    continue;
                }
                if !vdev
                    .security
                    .allows_host_inbound_protocol_for_kind(vdev.kind, &v_if, "ldp")
                {
                    continue;
                }
                let peer_lsr_id = device_ldp_router_id(vdev).unwrap_or(peer_ip);
                ldp_adjs.push(LdpAdj {
                    peer_ip,
                    local_if: iface.name.clone(),
                    peer_lsr_id,
                });
            }
        }
    }

    // Deduplicate LDP sessions by peer LSR ID
    let mut session_peers: Vec<Ipv4Addr> = Vec::new();
    for adj in &ldp_adjs {
        if !session_peers.contains(&adj.peer_lsr_id) {
            session_peers.push(adj.peer_lsr_id);
        }
    }

    match resolved {
        "neighbor" => {
            if !ldp_enabled {
                return CliOutput::ok("LDP instance is not running");
            }
            if ldp_adjs.is_empty() {
                return CliOutput::ok("No LDP neighbors.");
            }
            let mut out = String::from(
                "Address                             Interface          Label space ID     Hold time\n",
            );
            for n in &ldp_adjs {
                out.push_str(&format!(
                    "{:<35} {:<18} {}:0   15\n",
                    n.peer_ip, n.local_if, n.peer_lsr_id
                ));
            }
            CliOutput::ok(out)
        }
        "session" => {
            if !ldp_enabled {
                return CliOutput::ok("LDP instance is not running");
            }
            if session_peers.is_empty() {
                return CliOutput::ok("No LDP sessions.");
            }
            let mut out = String::from(
                "Address                             State       Connection  Hold time  Adv. Mode\n",
            );
            for lsr in &session_peers {
                out.push_str(&format!(
                    "{:<35} Operational Open        30         DU\n",
                    lsr
                ));
            }
            CliOutput::ok(out)
        }
        "interface" => {
            if !ldp_enabled {
                return CliOutput::ok("LDP instance is not running");
            }
            if ldp_ifs.is_empty() {
                return CliOutput::ok("No LDP interfaces configured.");
            }
            let mut out = String::from(
                "Interface            Label space ID        Nbr count   Next hello\n",
            );
            let rid = device_ldp_router_id(dev)
                .map(|ip| ip.to_string())
                .unwrap_or_else(|| "0.0.0.0".into());
            for ifn in &ldp_ifs {
                let norm = crate::protocols::security::normalize_protocol_if_name(ifn);
                let cnt = ldp_adjs
                    .iter()
                    .filter(|n| {
                        crate::protocols::security::normalize_protocol_if_name(&n.local_if) == norm
                    })
                    .count();
                out.push_str(&format!("{ifn:<20} {rid}:0        {cnt:<11} 5\n"));
            }
            CliOutput::ok(out)
        }
        "overview" => {
            let sess_cnt = if ldp_enabled { session_peers.len() } else { 0 };
            CliOutput::ok(format!(
                "LDP overview:\n  Status: {}\n  Interfaces: {}\n  Sessions: {}\n  LFIB entries: {}",
                if ldp_enabled { "Enabled" } else { "Disabled" },
                ldp_ifs.len(),
                sess_cnt,
                dev.mpls_lfib.len()
            ))
        }
        "route" => CliOutput::ok(format_routing_table_for(dev, Some("inet.3"))),
        "database" => CliOutput::ok(format_routing_table_for(dev, Some("mpls.0"))),
        "statistics" | "traffic-statistics" => CliOutput::ok(format!(
            "LDP {resolved}:\n  Status: {}\n  Label bindings: {}",
            if ldp_enabled { "Enabled" } else { "Disabled" },
            dev.mpls_lfib.len()
        )),
        _ => CliOutput::ok(format!("LDP {resolved}: no entries")),
    }
}

fn show_mpls(dev: &Device, tokens: &[String], arg_start: usize) -> CliOutput {
    let args = tokens.get(arg_start..).unwrap_or(&[]);
    if args.len() > 1 {
        return CliOutput::err(syntax_caret(
            tokens,
            arg_start + 1,
            "unknown 'show mpls' argument",
        ));
    }
    const MPLS_SUBS: &[&str] = &[
        "admin-groups",
        "admin-groups-extended",
        "call-admission-control",
        "container-lsp",
        "context-identifier",
        "cspf",
        "diffserv-te",
        "egress-protection",
        "interface",
        "label",
        "lsp",
        "path",
        "srlg",
        "static-lsp",
        "traceroute",
    ];
    let resolved = if let Some(sub) = args.first() {
        let low = sub.to_ascii_lowercase();
        match resolve_command_name(&low, MPLS_SUBS) {
            Ok(v) => Some(v),
            Err(e) => {
                if e.contains("ambiguous") {
                    return CliOutput::err(e);
                }
                return CliOutput::err(syntax_caret(tokens, arg_start, "unknown 'show mpls' argument"));
            }
        }
    } else {
        None
    };

    let active = effective_active_config(dev);
    match resolved {
        Some("interface") => {
            let mpls_ifs = active
                .get_path(&["protocols".into(), "mpls".into(), "interface".into()])
                .filter(|n| n.active);
            let mut rows = Vec::new();
            if let Some(if_root) = mpls_ifs {
                let mut names: Vec<String> = Vec::new();
                for (k, c) in if_root.ordered_children() {
                    if !c.active || c.children.get("disable").is_some_and(|d| d.active) {
                        continue;
                    }
                    if k == "all" {
                        for iface in dev.interfaces.values().filter(|i| !i.is_logical && i.name != "lo0") {
                            let u0 = format!("{}.0", iface.name);
                            if !names.contains(&u0) {
                                names.push(u0);
                            }
                        }
                    } else if !names.contains(k) {
                        names.push(k.clone());
                    }
                }
                for ifn in names {
                    let base = ifn.strip_suffix(".0").unwrap_or(&ifn);
                    let st = if dev
                        .interfaces
                        .get(&ifn)
                        .or_else(|| dev.interfaces.get(base))
                        .is_some_and(|i| i.is_up())
                    {
                        "Up"
                    } else {
                        "Down"
                    };
                    rows.push(format!("{ifn:<24} {st:<8} <none>"));
                }
            }
            if rows.is_empty() {
                return CliOutput::ok("MPLS not configured on any interface.");
            }
            CliOutput::ok(format!(
                "Interface                State    Administrative groups (x: extended)\n{}",
                rows.join("\n")
            ))
        }
        Some("lsp") => {
            let mpls_disabled = active
                .get_path(&["protocols".into(), "mpls".into(), "disable".into()])
                .is_some_and(|n| n.active);
            let lsps = active
                .get_path(&["protocols".into(), "mpls".into(), "label-switched-path".into()])
                .filter(|n| n.active);
            let from_ip = ospf_device_router_id(dev);
            let from_str = if from_ip == Ipv4Addr::UNSPECIFIED {
                "-".to_string()
            } else {
                from_ip.to_string()
            };
            let mut rows = Vec::new();
            let mut up_count = 0usize;
            if let Some(lsp_root) = lsps {
                for (name, lnode) in lsp_root.ordered_children() {
                    if !lnode.active {
                        continue;
                    }
                    let to_ip = first_leaf(lnode, "to").unwrap_or_else(|| "-".to_string());
                    let lsp_disabled = mpls_disabled
                        || lnode.children.get("disable").is_some_and(|n| n.active);
                    // Only report `Up` when an actual RSVP-TE LSP route (pref 7 in inet.3) is active!
                    let has_active_rsvp_lsp = !lsp_disabled
                        && to_ip.parse::<Ipv4Addr>().ok().is_some_and(|dst| {
                            dev.dynamic_routes.iter().any(|r| {
                                r.preference == 7
                                    && r.prefix.addr == dst
                                    && r.prefix.prefix_len == 32
                                    && !r.mpls_push_labels.is_empty()
                            })
                        });
                    let state = if has_active_rsvp_lsp {
                        up_count += 1;
                        "Up"
                    } else {
                        "Dn"
                    };
                    rows.push(format!("{to_ip:<16} {from_str:<16} {state:<9} {name}"));
                }
            }
            let total = rows.len();
            let down_count = total - up_count;
            let mut out = format!("Ingress LSP: {total} sessions\n");
            if !rows.is_empty() {
                out.push_str("To               From             State     LSPname\n");
                out.push_str(&rows.join("\n"));
                out.push('\n');
                out.push_str(&format!(
                    "Total {total} displayed, {up_count} Up, {down_count} Down\n"
                ));
            }
            out.push_str("Egress LSP: 0 sessions\nTransit LSP: 0 sessions");
            CliOutput::ok(out)
        }
        Some("path") => {
            let paths = active
                .get_path(&["protocols".into(), "mpls".into(), "path".into()])
                .filter(|n| n.active);
            let Some(pnode) = paths else {
                return CliOutput::ok("No MPLS explicit paths configured.");
            };
            let mut out = String::from("Path name        Hops\n");
            for (pname, hops) in pnode.ordered_children() {
                if !hops.active {
                    continue;
                }
                let hop_list: Vec<String> = hops
                    .ordered_children()
                    .into_iter()
                    .filter(|(_, c)| c.active)
                    .map(|(k, _)| k.clone())
                    .collect();
                out.push_str(&format!("{pname:<16} {}\n", hop_list.join(" -> ")));
            }
            CliOutput::ok(out)
        }
        None | Some("label") => {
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
                        v6_prefix,
                    } => match v6_prefix {
                        Some(v6) => format!("Pop -> VRF {vrf_name} ({v6})"),
                        None => format!("Pop -> VRF {vrf_name} ({dst_prefix})"),
                    },
                };
                let pfx_str = match &entry.action {
                    MplsAction::PopVrf {
                        v6_prefix: Some(v6),
                        ..
                    } => v6.to_string(),
                    _ => entry.prefix.to_string(),
                };
                out.push_str(&format!(
                    "{:<8} {:<19} {}\n",
                    entry.in_label,
                    pfx_str,
                    act
                ));
            }
            CliOutput::ok(out)
        }
        Some(other) => CliOutput::ok(format!("MPLS {other}: no entries")),
    }
}

fn show_security(dev: &Device, tokens: &[String], arg_start: usize) -> CliOutput {
    let args = tokens.get(arg_start..).unwrap_or(&[]);
    if args.is_empty() {
        return CliOutput::err("error: incomplete 'show security' command");
    }
    let sub = args[0].to_ascii_lowercase();
    const SEC_SUBS: &[&str] = &[
        "address-book",
        "alarms",
        "alg",
        "flow",
        "ike",
        "ipsec",
        "log",
        "match-policies",
        "nat",
        "policies",
        "screen",
        "zones",
    ];
    let resolved = match resolve_command_name(&sub, SEC_SUBS) {
        Ok(r) => r,
        Err(e) => {
            if e.contains("ambiguous") {
                return CliOutput::err(e);
            }
            return CliOutput::err(syntax_caret(tokens, arg_start, "unknown 'show security' argument"));
        }
    };

    match resolved {
        "address-book" => show_security_address_book(dev, tokens, arg_start + 1),
        "alg" => show_security_alg(dev, tokens, arg_start + 1),
        "zones" => show_security_zones(dev, tokens, arg_start + 1),
        "policies" => show_security_policies(dev, tokens, arg_start + 1),
        "match-policies" => show_security_match_policies(dev, tokens, arg_start + 1),
        "flow" => show_security_flow(dev, tokens, arg_start + 1),
        "nat" => show_security_nat_sub(dev, tokens, arg_start + 1),
        "screen" => show_security_screen(dev, tokens, arg_start + 1),
        "ike" => show_security_ike(dev, tokens, arg_start + 1),
        "ipsec" => show_security_ipsec(dev, tokens, arg_start + 1),
        "log" => show_security_log(dev, tokens, arg_start + 1),
        "alarms" => {
            if !dev.security.alarms_enabled {
                CliOutput::ok("The security alarm subsystem is not enabled")
            } else if dev.security.alarms.is_empty() {
                CliOutput::ok("No security alarms currently active")
            } else {
                CliOutput::ok(dev.security.alarms.join("\n"))
            }
        }
        _ => unreachable!(),
    }
}

fn show_security_address_book(dev: &Device, tokens: &[String], arg_start: usize) -> CliOutput {
    let args = tokens.get(arg_start..).unwrap_or(&[]);
    if args.len() > 1 {
        return CliOutput::err(syntax_caret(
            tokens,
            arg_start + 1,
            "unexpected argument",
        ));
    }
    let filter_book = args.first().map(|s| s.as_str());
    let mut out = String::new();
    let mut matched_any = false;

    let render_book = |out: &mut String,
                       title: &str,
                       book: &crate::protocols::security::SecurityAddressBook| {
        out.push_str(&format!("Address book: {title}\n"));
        if !book.attaches.is_empty() {
            out.push_str(&format!("  Attach zones: {}\n", book.attaches.join(", ")));
        }
        for (name, cidr) in &book.addresses {
            out.push_str(&format!("  Address: {name:<20} {cidr}\n"));
        }
        for (name, cidr6) in &book.addresses_v6 {
            out.push_str(&format!("  Address: {name:<20} {cidr6}\n"));
        }
        for (name, range) in &book.range_addresses {
            out.push_str(&format!(
                "  Address: {name:<20} {} to {} (range)\n",
                range.start, range.end
            ));
        }
        for (name, (start6, end6)) in &book.range_addresses_v6 {
            out.push_str(&format!(
                "  Address: {name:<20} {start6} to {end6} (range)\n"
            ));
        }
        for (name, wc) in &book.wildcard_addresses {
            out.push_str(&format!(
                "  Address: {name:<20} {}/{} (wildcard)\n",
                wc.addr, wc.mask
            ));
        }
        for (sname, aset) in &book.address_sets {
            let mut members = aset.addresses.clone();
            members.extend(aset.address_sets.iter().map(|s| format!("set:{s}")));
            out.push_str(&format!(
                "  Address-set: {sname:<16} [{}]\n",
                members.join(", ")
            ));
        }
        out.push('\n');
    };

    if filter_book.is_none_or(|f| f.eq_ignore_ascii_case("global"))
        && !dev.security.global_address_book.is_empty()
    {
        matched_any = true;
        render_book(&mut out, "global", &dev.security.global_address_book);
    }

    for (bname, book) in &dev.security.named_address_books {
        if filter_book.is_some_and(|f| f != bname) {
            continue;
        }
        if book.is_empty() {
            continue;
        }
        matched_any = true;
        render_book(&mut out, bname, book);
    }

    for (zname, zone) in &dev.security.zones {
        if filter_book.is_some_and(|f| f != zname) {
            continue;
        }
        if zone.address_book.is_empty() {
            continue;
        }
        matched_any = true;
        render_book(&mut out, &format!("zone:{zname}"), &zone.address_book);
    }

    if !matched_any {
        if let Some(fb) = filter_book {
            return CliOutput::err(format!("error: security address-book '{fb}' not found"));
        }
        return CliOutput::ok("No security address-book entries configured.");
    }
    CliOutput::ok(out.trim_end().to_string())
}

fn show_security_alg(dev: &Device, tokens: &[String], arg_start: usize) -> CliOutput {
    let args = tokens.get(arg_start..).unwrap_or(&[]);
    if args.len() > 1 {
        return CliOutput::err(syntax_caret(
            tokens,
            arg_start + 1,
            "unexpected argument",
        ));
    }
    if let Some(sub) = args.first() {
        let low = sub.to_ascii_lowercase();
        if resolve_command_name(&low, &["status"]).is_err() {
            return CliOutput::err(syntax_caret(
                tokens,
                arg_start,
                "unknown 'show security alg' argument",
            ));
        }
    }
    let mut out = String::from("ALG Status :\n");
    for &key in crate::protocols::security::STANDARD_JUNOS_ALGS {
        let label = if key == "ike-esp-nat" {
            "IKE-ESP".to_string()
        } else {
            key.to_ascii_uppercase()
        };
        let status = if dev.security.alg_enabled(key) {
            "Enabled"
        } else {
            "Disabled"
        };
        out.push_str(&format!("  {label:<10} : {status}\n"));
    }
    CliOutput::ok(out.trim_end().to_string())
}

fn log_entry_matches_addr(entry: &str, is_src: bool, target: &str) -> bool {
    let Some((lhs, rhs)) = entry.split_once(" -> ") else {
        return false;
    };
    let tok = if is_src {
        lhs.split_whitespace().last().unwrap_or("")
    } else {
        rhs.split_whitespace().next().unwrap_or("")
    };
    let ip_part = tok
        .rsplit_once('/')
        .and_then(|(ip, port)| port.parse::<u16>().ok().map(|_| ip))
        .unwrap_or(tok);
    let Ok(pkt_ip) = ip_part.parse::<IpAddr>() else {
        return false;
    };
    match pkt_ip {
        IpAddr::V4(v4) => {
            if let Ok(cidr) = target.parse::<Ipv4Cidr>() {
                cidr.contains(v4)
            } else if let Ok(ip) = target.parse::<Ipv4Addr>() {
                ip == v4
            } else {
                false
            }
        }
        IpAddr::V6(v6) => {
            if let Ok(cidr) = target.parse::<Ipv6Cidr>() {
                cidr.contains(v6)
            } else if let Ok(ip) = target.parse::<Ipv6Addr>() {
                ip == v6
            } else {
                false
            }
        }
    }
}

fn log_entry_matches_proto(entry: &str, target: &str) -> bool {
    let expected = parse_protocol_name_or_num(target)
        .map(protocol_label)
        .unwrap_or(target);
    entry
        .split_whitespace()
        .any(|w| w.eq_ignore_ascii_case(expected) || w.eq_ignore_ascii_case(target))
}

fn show_security_log(dev: &Device, tokens: &[String], arg_start: usize) -> CliOutput {
    let args = tokens.get(arg_start..).unwrap_or(&[]);
    let mut policy_filter: Option<String> = None;
    let mut src_filter: Option<String> = None;
    let mut dst_filter: Option<String> = None;
    let mut proto_filter: Option<String> = None;
    let mut detail = false;

    const LOG_FLAGS: &[&str] = &[
        "destination-address",
        "detail",
        "policy-name",
        "protocol",
        "source-address",
    ];
    let mut i = 0usize;
    while i < args.len() {
        let low = args[i].to_ascii_lowercase();
        let resolved_flag = match resolve_command_name(&low, LOG_FLAGS) {
            Ok(f) => f,
            Err(e) => {
                if e.contains("ambiguous") {
                    return CliOutput::err(e);
                }
                return CliOutput::err(syntax_caret(
                    tokens,
                    arg_start + i,
                    "unknown 'show security log' argument",
                ));
            }
        };
        match resolved_flag {
            "detail" => {
                detail = true;
                i += 1;
            }
            "policy-name" => {
                let Some(v) = args.get(i + 1) else {
                    return CliOutput::err("error: missing policy name after 'policy-name'");
                };
                policy_filter = Some(v.clone());
                i += 2;
            }
            "source-address" => {
                let Some(v) = args.get(i + 1) else {
                    return CliOutput::err("error: missing address after 'source-address'");
                };
                if v.parse::<Ipv4Cidr>().is_err()
                    && v.parse::<Ipv4Addr>().is_err()
                    && v.parse::<Ipv6Cidr>().is_err()
                    && v.parse::<Ipv6Addr>().is_err()
                {
                    return CliOutput::err(syntax_caret(
                        tokens,
                        arg_start + i + 1,
                        "invalid source address/prefix",
                    ));
                }
                src_filter = Some(v.clone());
                i += 2;
            }
            "destination-address" => {
                let Some(v) = args.get(i + 1) else {
                    return CliOutput::err("error: missing address after 'destination-address'");
                };
                if v.parse::<Ipv4Cidr>().is_err()
                    && v.parse::<Ipv4Addr>().is_err()
                    && v.parse::<Ipv6Cidr>().is_err()
                    && v.parse::<Ipv6Addr>().is_err()
                {
                    return CliOutput::err(syntax_caret(
                        tokens,
                        arg_start + i + 1,
                        "invalid destination address/prefix",
                    ));
                }
                dst_filter = Some(v.clone());
                i += 2;
            }
            "protocol" => {
                let Some(v) = args.get(i + 1) else {
                    return CliOutput::err("error: missing protocol after 'protocol'");
                };
                if parse_protocol_name_or_num(v).is_none() {
                    return CliOutput::err(syntax_caret(
                        tokens,
                        arg_start + i + 1,
                        "unknown protocol",
                    ));
                }
                proto_filter = Some(v.to_ascii_lowercase());
                i += 2;
            }
            _ => unreachable!(),
        }
    }

    let mut lines = Vec::new();
    for entry in &dev.security.security_logs {
        if let Some(ref pf) = policy_filter {
            if !entry
                .split_whitespace()
                .any(|w| w == format!("policy={pf}"))
            {
                continue;
            }
        }
        if let Some(ref sf) = src_filter {
            if !log_entry_matches_addr(entry, true, sf) {
                continue;
            }
        }
        if let Some(ref df) = dst_filter {
            if !log_entry_matches_addr(entry, false, df) {
                continue;
            }
        }
        if let Some(ref pr) = proto_filter {
            if !log_entry_matches_proto(entry, pr) {
                continue;
            }
        }
        lines.push(format!("Dec 18 00:02:00 {} RT_FLOW: {entry}", dev.name));
    }
    if detail
        || (!dev.security.alarms.is_empty()
            && policy_filter.is_none()
            && src_filter.is_none()
            && dst_filter.is_none()
            && proto_filter.is_none())
    {
        for alarm in &dev.security.alarms {
            lines.push(format!("Dec 18 00:02:00 {} RT_IDS: {alarm}", dev.name));
        }
    }
    if lines.is_empty() {
        return CliOutput::ok(
            if !dev.security.has_security_policies && dev.security.zones.is_empty() {
                "Security logging is disabled"
            } else {
                "No security log entries."
            },
        );
    }
    CliOutput::ok(lines.join("\n"))
}

fn show_security_zones(dev: &Device, tokens: &[String], arg_start: usize) -> CliOutput {
    let args = tokens.get(arg_start..).unwrap_or(&[]);
    let mut terse = false;
    let mut detail = false;
    let mut filter_zone: Option<&str> = None;
    let mut filter_type: Option<String> = None;

    const ZONE_FLAGS: &[&str] = &["detail", "terse", "type"];
    let mut i = 0usize;
    while i < args.len() {
        let a = &args[i];
        let low = a.to_ascii_lowercase();
        let is_exact_zone = dev.security.zones.contains_key(a.as_str()) || a == "junos-host";
        let looks_like_type_flag = low == "type"
            && args
                .get(i + 1)
                .is_some_and(|n| matches!(n.to_ascii_lowercase().as_str(), "security" | "functional"));
        if is_exact_zone && filter_zone.is_none() && !looks_like_type_flag {
            filter_zone = Some(a.as_str());
            i += 1;
            continue;
        }
        match resolve_command_name(&low, ZONE_FLAGS) {
            Ok("terse") => {
                terse = true;
                i += 1;
            }
            Ok("detail") => {
                detail = true;
                i += 1;
            }
            Ok("type") => {
                let Some(tval) = args.get(i + 1) else {
                    return CliOutput::err("error: missing type after 'type'");
                };
                let tlow = tval.to_ascii_lowercase();
                if !matches!(tlow.as_str(), "security" | "functional") {
                    return CliOutput::err(syntax_caret(
                        tokens,
                        arg_start + i + 1,
                        "expected 'security' or 'functional'",
                    ));
                }
                filter_type = Some(tlow);
                i += 2;
            }
            Ok(_) => unreachable!(),
            Err(e) if e.contains("ambiguous") => return CliOutput::err(e),
            Err(_) if filter_zone.is_none() => {
                return CliOutput::err(format!("error: security zone '{a}' not found"));
            }
            Err(_) => {
                return CliOutput::err(syntax_caret(
                    tokens,
                    arg_start + i,
                    "unknown 'show security zones' argument",
                ));
            }
        }
    }

    if filter_type.as_deref() == Some("functional") {
        if let Some(zname) = filter_zone {
            if zname != "management" {
                return CliOutput::err(format!("error: security zone '{zname}' not found"));
            }
        }
        let active = effective_active_config(dev);
        let mgmt_ifs: Vec<String> = active
            .get_path(&[
                "security".into(),
                "zones".into(),
                "functional-zone".into(),
                "management".into(),
                "interfaces".into(),
            ])
            .filter(|n| n.active)
            .map(|ifs| {
                ifs.ordered_children()
                    .into_iter()
                    .filter(|(_, c)| c.active)
                    .map(|(k, _)| k.clone())
                    .collect()
            })
            .unwrap_or_default();
        if terse {
            let if_col = if mgmt_ifs.is_empty() {
                "-".to_string()
            } else {
                mgmt_ifs.join(",")
            };
            return CliOutput::ok(format!(
                "Zone               Interfaces                     Screen           Inbound-services\n\
                 management         {if_col:<30} -                -\n"
            ));
        }
        let mut out = format!(
            "Functional zone: management\n  Interfaces bound: {}\n",
            mgmt_ifs.len()
        );
        if !mgmt_ifs.is_empty() {
            out.push_str("  Interfaces:\n");
            for ifn in mgmt_ifs {
                out.push_str(&format!("    {ifn}\n"));
            }
        }
        return CliOutput::ok(out.trim_end().to_string());
    }

    if terse {
        let mut out = String::from("Zone               Interfaces                     Screen           Inbound-services\n");
        for z in dev.security.zones.values() {
            if filter_zone.is_some_and(|fz| fz != z.name) {
                continue;
            }
            let ifs = if z.interfaces.is_empty() {
                "-".into()
            } else {
                z.interfaces.join(",")
            };
            let scr = z.screen.as_deref().unwrap_or("-");
            let svcs: Vec<String> = z.host_inbound.system_services.iter().cloned().collect();
            let svc_str = if svcs.is_empty() {
                "-".into()
            } else {
                svcs.join(",")
            };
            out.push_str(&format!("{:<18} {:<30} {:<16} {svc_str}\n", z.name, ifs, scr));
        }
        if filter_zone.is_none() || filter_zone == Some("junos-host") {
            out.push_str(&format!("{:<18} {:<30} {:<16} -\n", "junos-host", "-", "-"));
        }
        return CliOutput::ok(out);
    }

    let mut out = String::new();
    for z in dev.security.zones.values() {
        if filter_zone.is_some_and(|fz| fz != z.name) {
            continue;
        }
        let rst = if z.tcp_rst { "On" } else { "Off" };
        out.push_str(&format!(
            "\nSecurity zone: {}\n  Send reset for non-SYN session TCP packets: {rst}\n  Policy configurable: Yes\n",
            z.name
        ));
        if let Some(scr) = &z.screen {
            out.push_str(&format!("  Screen: {scr}\n"));
        }
        if detail && !z.host_inbound.is_empty() {
            let svcs: Vec<String> = z.host_inbound.system_services.iter().cloned().collect();
            let protos: Vec<String> = z.host_inbound.protocols.iter().cloned().collect();
            if !svcs.is_empty() {
                out.push_str(&format!("  Host-inbound-traffic system-services: {}\n", svcs.join(", ")));
            }
            if !protos.is_empty() {
                out.push_str(&format!("  Host-inbound-traffic protocols: {}\n", protos.join(", ")));
            }
        }
        out.push_str(&format!(
            "  Interfaces bound: {}\n  Interfaces:\n",
            z.interfaces.len()
        ));
        for ifn in &z.interfaces {
            out.push_str(&format!("    {ifn}\n"));
        }
        if detail && !z.address_book.addresses.is_empty() {
            out.push_str("  Address book:\n");
            for (aname, cidr) in &z.address_book.addresses {
                out.push_str(&format!("    {aname}: {cidr}\n"));
            }
        }
    }
    if filter_zone.is_none() || filter_zone == Some("junos-host") {
        out.push_str(
            "\nSecurity zone: junos-host\n  Send reset for non-SYN session TCP packets: Off\n  Policy configurable: Yes\n  Interfaces bound: 0\n  Interfaces:\n",
        );
    }
    CliOutput::ok(out)
}

fn show_security_policies(dev: &Device, tokens: &[String], arg_start: usize) -> CliOutput {
    let args = tokens.get(arg_start..).unwrap_or(&[]);
    let mut from_zone: Option<String> = None;
    let mut to_zone: Option<String> = None;
    let mut policy_name: Option<String> = None;
    let mut global_only = false;
    let mut detail = false;
    let mut hit_count = false;
    let mut zone_context = false;

    const POL_FLAGS: &[&str] = &[
        "detail",
        "from-zone",
        "global",
        "hit-count",
        "policy-name",
        "to-zone",
        "zone-context",
    ];
    let mut i = 0usize;
    while i < args.len() {
        let low = args[i].to_ascii_lowercase();
        let resolved_flag = match resolve_command_name(&low, POL_FLAGS) {
            Ok(f) => f,
            Err(e) if e.contains("ambiguous") => return CliOutput::err(e),
            Err(_) => {
                return CliOutput::err(syntax_caret(
                    tokens,
                    arg_start + i,
                    "unknown 'show security policies' argument",
                ));
            }
        };
        match resolved_flag {
            "from-zone" => {
                let Some(val) = args.get(i + 1) else {
                    return CliOutput::err("error: missing zone name after 'from-zone'");
                };
                from_zone = Some(val.clone());
                i += 2;
            }
            "to-zone" => {
                let Some(val) = args.get(i + 1) else {
                    return CliOutput::err("error: missing zone name after 'to-zone'");
                };
                to_zone = Some(val.clone());
                i += 2;
            }
            "policy-name" => {
                let Some(val) = args.get(i + 1) else {
                    return CliOutput::err("error: missing policy name after 'policy-name'");
                };
                policy_name = Some(val.clone());
                i += 2;
            }
            "global" => {
                global_only = true;
                i += 1;
            }
            "detail" => {
                detail = true;
                i += 1;
            }
            "hit-count" => {
                hit_count = true;
                i += 1;
            }
            "zone-context" => {
                zone_context = true;
                i += 1;
            }
            _ => unreachable!(),
        }
    }

    if !dev.security.has_security_policies {
        let v4_pkt = crate::protocols::security::is_explicit_packet_mode_v4(dev);
        let v6_pkt = crate::protocols::security::is_explicit_packet_mode_v6(dev);
        if v4_pkt && v6_pkt {
            return CliOutput::ok(
                "No security policies configured (Packet based forwarding active for Inet and Inet6).",
            );
        }
        let def_str = if dev.security.default_policy_permit {
            "permit-all"
        } else {
            "deny-all"
        };
        let v4_mode = if v4_pkt { "Packet based" } else { "Flow based" };
        let v6_mode = if v6_pkt { "Packet based" } else { "Flow based" };
        return CliOutput::ok(format!(
            "Default policy: {def_str}\nNo user-defined security policies configured (Inet: {v4_mode}, Inet6: {v6_mode})."
        ));
    }

    let filter_rule = |p: &SecurityPolicyRule| -> bool {
        if let Some(ref fz) = from_zone {
            if &p.from_zone != fz {
                return false;
            }
        }
        if let Some(ref tz) = to_zone {
            if &p.to_zone != tz {
                return false;
            }
        }
        if let Some(ref pn) = policy_name {
            if &p.name != pn {
                return false;
            }
        }
        true
    };
    let filter_global_rule = |p: &SecurityPolicyRule| -> bool {
        policy_name.as_ref().is_none_or(|pn| &p.name == pn)
            && from_zone.as_ref().is_none_or(|fz| p.from_zone == "any" || &p.from_zone == fz)
            && to_zone.as_ref().is_none_or(|tz| p.to_zone == "any" || &p.to_zone == tz)
    };

    if zone_context {
        let mut counts: std::collections::BTreeMap<(&str, &str), usize> =
            std::collections::BTreeMap::new();
        if !global_only {
            for p in dev.security.policies.iter().filter(|p| filter_rule(p)) {
                *counts.entry((&p.from_zone, &p.to_zone)).or_default() += 1;
            }
        }
        let mut out = String::from("From zone          To zone            Policy count\n");
        for ((fz, tz), cnt) in counts {
            out.push_str(&format!("{fz:<18} {tz:<18} {cnt}\n"));
        }
        let g_cnt = dev
            .security
            .global_policies
            .iter()
            .filter(|p| filter_global_rule(p))
            .count();
        if g_cnt > 0 {
            out.push_str(&format!("Global             -                  {g_cnt}\n"));
        }
        return CliOutput::ok(out);
    }

    if hit_count {
        let mut out = String::from("Logical system: root-logical-system\nIndex  From zone        To zone          Name             Policy count\n");
        let mut idx = 1usize;
        let rules: Vec<&SecurityPolicyRule> = if global_only {
            dev.security
                .global_policies
                .iter()
                .filter(|p| filter_global_rule(p))
                .collect()
        } else {
            dev.security
                .policies
                .iter()
                .filter(|p| filter_rule(p))
                .chain(
                    dev.security
                        .global_policies
                        .iter()
                        .filter(|p| filter_global_rule(p)),
                )
                .collect()
        };
        for p in rules {
            out.push_str(&format!(
                "{:<6} {:<16} {:<16} {:<16} {}\n",
                idx, p.from_zone, p.to_zone, p.name, p.hit_count
            ));
            idx += 1;
        }
        return CliOutput::ok(out);
    }

    let def_str = if dev.security.default_policy_permit {
        "permit-all"
    } else {
        "deny-all"
    };
    let mut out = format!("Default policy: {def_str}\n");
    let mut last_ctx: Option<(&str, &str)> = None;

    if !global_only {
        for p in dev.security.policies.iter().filter(|p| filter_rule(p)) {
            let ctx = (p.from_zone.as_str(), p.to_zone.as_str());
            if last_ctx != Some(ctx) {
                out.push_str(&format!("From zone: {}, To zone: {}\n", ctx.0, ctx.1));
                last_ctx = Some(ctx);
            }
            format_policy_entry(&mut out, p, p.index, detail);
        }
    }

    let g_rules: Vec<&SecurityPolicyRule> = dev
        .security
        .global_policies
        .iter()
        .filter(|p| filter_global_rule(p))
        .collect();
    if !g_rules.is_empty() {
        out.push_str("Global policies:\n");
        for p in g_rules {
            format_policy_entry(&mut out, p, p.index, detail);
        }
    }
    CliOutput::ok(out)
}

fn format_policy_entry(out: &mut String, p: &SecurityPolicyRule, idx: usize, detail: bool) {
    let state = if p.enabled { "enabled" } else { "disabled" };
    let srcs = if p.source_addresses.is_empty() {
        "any".to_string()
    } else {
        p.source_addresses.join(", ")
    };
    let dsts = if p.destination_addresses.is_empty() {
        "any".to_string()
    } else {
        p.destination_addresses.join(", ")
    };
    let apps = if p.applications.is_empty() {
        "any".to_string()
    } else {
        p.applications.join(", ")
    };
    out.push_str(&format!(
        "  Policy: {}, State: {state}, Index: {idx}, Scope Policy: 0, Sequence number: {}\n\
         \x20   Source addresses: {srcs}\n\
         \x20   Destination addresses: {dsts}\n\
         \x20   Applications: {apps}\n\
         \x20   Action: {}\n",
        p.name,
        p.index,
        p.action.label()
    ));
    if detail {
        if !p.description.is_empty() {
            out.push_str(&format!("    Description: {}\n", p.description));
        }
        out.push_str(&format!(
            "    Session log: init={}, close={}\n    Policy statistics: hit-count {}\n",
            p.log_session_init, p.log_session_close, p.hit_count
        ));
    }
}

fn show_security_match_policies(
    dev: &Device,
    tokens: &[String],
    arg_start: usize,
) -> CliOutput {
    let args = tokens.get(arg_start..).unwrap_or(&[]);
    let mut from_zone = String::new();
    let mut to_zone = String::new();
    let mut src_ip: Option<IpAddr> = None;
    let mut dst_ip: Option<IpAddr> = None;
    let mut src_port: u16 = 0;
    let mut dst_port: u16 = 0;
    let mut proto_num: u8 = 6;
    let mut is_global = false;

    const MP_FLAGS: &[&str] = &[
        "destination-ip",
        "destination-port",
        "from-zone",
        "global",
        "protocol",
        "source-ip",
        "source-port",
        "to-zone",
    ];
    let mut i = 0usize;
    while i < args.len() {
        let low = args[i].to_ascii_lowercase();
        let resolved_flag = match resolve_command_name(&low, MP_FLAGS) {
            Ok(f) => f,
            Err(e) => {
                if e.contains("ambiguous") {
                    return CliOutput::err(e);
                }
                return CliOutput::err(syntax_caret(
                    tokens,
                    arg_start + i,
                    "unknown 'show security match-policies' argument",
                ));
            }
        };
        match resolved_flag {
            "from-zone" => {
                let Some(val) = args.get(i + 1) else {
                    return CliOutput::err("error: missing zone name after 'from-zone'");
                };
                from_zone = val.clone();
                i += 2;
            }
            "to-zone" => {
                let Some(val) = args.get(i + 1) else {
                    return CliOutput::err("error: missing zone name after 'to-zone'");
                };
                to_zone = val.clone();
                i += 2;
            }
            "global" => {
                is_global = true;
                i += 1;
            }
            "source-ip" => {
                let Some(val) = args.get(i + 1) else {
                    return CliOutput::err("error: missing IP address after 'source-ip'");
                };
                let Ok(ip) = val.parse::<IpAddr>() else {
                    return CliOutput::err(syntax_caret(
                        tokens,
                        arg_start + i + 1,
                        "invalid source IP address",
                    ));
                };
                src_ip = Some(ip);
                i += 2;
            }
            "destination-ip" => {
                let Some(val) = args.get(i + 1) else {
                    return CliOutput::err("error: missing IP address after 'destination-ip'");
                };
                let Ok(ip) = val.parse::<IpAddr>() else {
                    return CliOutput::err(syntax_caret(
                        tokens,
                        arg_start + i + 1,
                        "invalid destination IP address",
                    ));
                };
                dst_ip = Some(ip);
                i += 2;
            }
            "source-port" => {
                let Some(val) = args.get(i + 1) else {
                    return CliOutput::err("error: missing port after 'source-port'");
                };
                let Ok(p) = val.parse() else {
                    return CliOutput::err(syntax_caret(
                        tokens,
                        arg_start + i + 1,
                        "invalid source port",
                    ));
                };
                src_port = p;
                i += 2;
            }
            "destination-port" => {
                let Some(val) = args.get(i + 1) else {
                    return CliOutput::err("error: missing port after 'destination-port'");
                };
                let Ok(p) = val.parse() else {
                    return CliOutput::err(syntax_caret(
                        tokens,
                        arg_start + i + 1,
                        "invalid destination port",
                    ));
                };
                dst_port = p;
                i += 2;
            }
            "protocol" => {
                let Some(p) = args.get(i + 1) else {
                    return CliOutput::err("error: missing protocol after 'protocol'");
                };
                let Some(num) = parse_protocol_name_or_num(p) else {
                    return CliOutput::err(syntax_caret(
                        tokens,
                        arg_start + i + 1,
                        "unknown protocol",
                    ));
                };
                proto_num = num;
                i += 2;
            }
            _ => unreachable!(),
        }
    }

    let (Some(sip), Some(dip)) = (src_ip, dst_ip) else {
        return CliOutput::err(
            "Usage: show security match-policies from-zone <z1> to-zone <z2> source-ip <ip> destination-ip <ip> source-port <p> destination-port <p> protocol <proto>",
        );
    };
    if is_global && from_zone.is_empty() {
        from_zone = "any".into();
        to_zone = "any".into();
    } else if !is_global && (from_zone.is_empty() || to_zone.is_empty()) {
        return CliOutput::err(
            "Usage: show security match-policies from-zone <z1> to-zone <z2> source-ip <ip> destination-ip <ip> source-port <p> destination-port <p> protocol <proto>",
        );
    }
    let mut sec_copy = dev.security.clone();
    let Some((pol_name, action, _, _)) = sec_copy.evaluate_policies_ip(
        &from_zone,
        &to_zone,
        sip,
        dip,
        proto_num,
        src_port,
        dst_port,
        false,
    ) else {
        return CliOutput::ok("No security policies configured.");
    };
    if let Some(rule) = sec_copy
        .policies
        .iter()
        .find(|p| p.name == pol_name && p.from_zone == from_zone && p.to_zone == to_zone)
        .or_else(|| {
            sec_copy.global_policies.iter().find(|p| {
                p.name == pol_name
                    && (p.from_zone == from_zone || p.from_zone == "any")
                    && (p.to_zone == to_zone || p.to_zone == "any")
            })
        })
    {
        let mut out = String::new();
        format_policy_entry(&mut out, rule, rule.index, false);
        return CliOutput::ok(out);
    }
    CliOutput::ok(format!(
        "Policy: {pol_name}, Action: {}, State: enabled",
        action.label()
    ))
}

fn show_security_flow(dev: &Device, tokens: &[String], arg_start: usize) -> CliOutput {
    let args = tokens.get(arg_start..).unwrap_or(&[]);
    let sub = args
        .first()
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_else(|| "session".into());
    let resolved_flow = match resolve_command_name(&sub, &["session", "statistics", "status"]) {
        Ok(v) => v,
        Err(e) => {
            if e.contains("ambiguous") {
                return CliOutput::err(e);
            }
            return CliOutput::err(syntax_caret(
                tokens,
                arg_start,
                "unknown 'show security flow' argument",
            ));
        }
    };
    if resolved_flow == "status" {
        if args.len() > 1 {
            return CliOutput::err(syntax_caret(
                tokens,
                arg_start + 1,
                "unknown 'show security flow status' argument",
            ));
        }
        let v4_mode = if crate::protocols::security::is_explicit_packet_mode_v4(dev) {
            "Packet based"
        } else {
            "Flow based"
        };
        let v6_mode = if crate::protocols::security::is_explicit_packet_mode_v6(dev) {
            "Packet based"
        } else {
            "Flow based"
        };
        let mpls_mode = if crate::protocols::security::is_explicit_packet_mode_family(dev, "mpls") {
            "Packet based"
        } else {
            "Drop"
        };
        let iso_mode = if crate::protocols::security::is_explicit_packet_mode_family(dev, "iso") {
            "Packet based"
        } else {
            "Drop"
        };
        return CliOutput::ok(format!(
            "Flow forwarding mode:\n  Inet forwarding mode: {v4_mode}\n  Inet6 forwarding mode: {v6_mode}\n  MPLS forwarding mode: {mpls_mode}\n  ISO forwarding mode: {iso_mode}"
        ));
    }
    if resolved_flow == "statistics" {
        if args.len() > 1 {
            return CliOutput::err(syntax_caret(
                tokens,
                arg_start + 1,
                "unknown 'show security flow statistics' argument",
            ));
        }
        let total = dev.security.flow_sessions.len();
        return CliOutput::ok(format!(
            "Flow statistics:\n  Current active sessions: {total}\n  Packets forwarded: {}",
            dev.security.flow_sessions.iter().map(|s| s.packets).sum::<u64>()
        ));
    }

    #[derive(Clone, Copy)]
    enum PrefixFilter {
        V4(Ipv4Cidr),
        V6(Ipv6Cidr),
    }
    let parse_pfx = |val: &str| -> Option<PrefixFilter> {
        val.parse::<Ipv4Cidr>()
            .ok()
            .map(PrefixFilter::V4)
            .or_else(|| {
                val.parse::<Ipv4Addr>()
                    .ok()
                    .map(|ip| PrefixFilter::V4(Ipv4Cidr { addr: ip, prefix_len: 32 }))
            })
            .or_else(|| val.parse::<Ipv6Cidr>().ok().map(PrefixFilter::V6))
            .or_else(|| {
                val.parse::<Ipv6Addr>()
                    .ok()
                    .map(|ip| PrefixFilter::V6(Ipv6Cidr { addr: ip, prefix_len: 128 }))
            })
    };

    let sess_args = if args.len() > 1 { &args[1..] } else { &[] };
    let mut summary = false;
    let mut src_pfx: Option<PrefixFilter> = None;
    let mut dst_pfx: Option<PrefixFilter> = None;
    let mut proto_filter: Option<u8> = None;
    const FLOW_SESS_FLAGS: &[&str] = &[
        "destination-prefix",
        "protocol",
        "source-prefix",
        "summary",
    ];
    let mut i = 0usize;
    while i < sess_args.len() {
        let low = sess_args[i].to_ascii_lowercase();
        let resolved_flag = match resolve_command_name(&low, FLOW_SESS_FLAGS) {
            Ok(f) => f,
            Err(e) => {
                if e.contains("ambiguous") {
                    return CliOutput::err(e);
                }
                return CliOutput::err(syntax_caret(
                    tokens,
                    arg_start + 1 + i,
                    "unknown 'show security flow session' argument",
                ));
            }
        };
        match resolved_flag {
            "summary" => {
                summary = true;
                i += 1;
            }
            "source-prefix" => {
                let Some(val) = sess_args.get(i + 1) else {
                    return CliOutput::err("error: missing prefix after 'source-prefix'");
                };
                let Some(pfx) = parse_pfx(val) else {
                    return CliOutput::err(syntax_caret(
                        tokens,
                        arg_start + 1 + i + 1,
                        "invalid IP prefix",
                    ));
                };
                src_pfx = Some(pfx);
                i += 2;
            }
            "destination-prefix" => {
                let Some(val) = sess_args.get(i + 1) else {
                    return CliOutput::err("error: missing prefix after 'destination-prefix'");
                };
                let Some(pfx) = parse_pfx(val) else {
                    return CliOutput::err(syntax_caret(
                        tokens,
                        arg_start + 1 + i + 1,
                        "invalid IP prefix",
                    ));
                };
                dst_pfx = Some(pfx);
                i += 2;
            }
            "protocol" => {
                let Some(p) = sess_args.get(i + 1) else {
                    return CliOutput::err("error: missing protocol after 'protocol'");
                };
                let Some(proto) = parse_protocol_name_or_num(p) else {
                    return CliOutput::err(syntax_caret(
                        tokens,
                        arg_start + 1 + i + 1,
                        "unknown protocol",
                    ));
                };
                proto_filter = Some(proto);
                i += 2;
            }
            _ => unreachable!(),
        }
    }

    let sessions: Vec<_> = dev
        .security
        .flow_sessions
        .iter()
        .filter(|s| {
            let src_ok = src_pfx.is_none_or(|pf| match (pf, s.is_ipv6) {
                (PrefixFilter::V4(c), false) => c.contains(s.src_ip),
                (PrefixFilter::V6(c), true) => s.src_ipv6.is_some_and(|ip6| c.contains(ip6)),
                _ => false,
            });
            let dst_ok = dst_pfx.is_none_or(|pf| match (pf, s.is_ipv6) {
                (PrefixFilter::V4(c), false) => c.contains(s.dst_ip),
                (PrefixFilter::V6(c), true) => s.dst_ipv6.is_some_and(|ip6| c.contains(ip6)),
                _ => false,
            });
            src_ok && dst_ok && proto_filter.is_none_or(|p| s.protocol == p)
        })
        .collect();

    if summary {
        let n = sessions.len();
        return CliOutput::ok(format!(
            "Unicast-sessions: {n}\n\
             Multicast-sessions: 0\n\
             Failed-sessions: 0\n\
             Sessions-in-use: {n}\n\
             \x20 Valid sessions: {n}\n\
             \x20 Pending sessions: 0\n\
             \x20 Invalidated sessions: 0\n\
             \x20 Sessions in other states: 0\n\
             Maximum-sessions: 65536"
        ));
    }

    if sessions.is_empty() {
        return CliOutput::ok("Total sessions: 0");
    }
    let mut out = String::new();
    for s in &sessions {
        let pname = protocol_label(s.protocol);
        let pol_idx = if s.policy_index > 0 {
            s.policy_index
        } else {
            dev.security
                .policies
                .iter()
                .chain(dev.security.global_policies.iter())
                .find(|p| p.name == s.policy_name)
                .map(|p| p.index)
                .unwrap_or(0)
        };
        if s.is_ipv6 {
            let s6 = s.src_ipv6.unwrap_or(Ipv6Addr::UNSPECIFIED);
            let d6 = s.dst_ipv6.unwrap_or(Ipv6Addr::UNSPECIFIED);
            let out_dst_p = s.nat_src_port.unwrap_or(s.src_port);
            out.push_str(&format!(
                "Session ID: {}, Policy name: {}/{pol_idx}, Timeout: {}, Valid\n\
                 \x20 In: {s6}/{} --> {d6}/{};{pname}, Conn Tag: 0x0, If: {}, Pkts: {}, Bytes: {}\n\
                 \x20 Out: {d6}/{} --> {s6}/{out_dst_p};{pname}, Conn Tag: 0x0, If: {}, Pkts: {}, Bytes: {}\n",
                s.id,
                s.policy_name,
                s.timeout,
                s.src_port,
                s.dst_port,
                s.in_if,
                s.packets,
                s.bytes,
                s.dst_port,
                s.out_if,
                s.packets,
                s.bytes
            ));
        } else {
            let out_src = s.nat_dst_ip.unwrap_or(s.dst_ip);
            let out_src_p = s.nat_dst_port.unwrap_or(s.dst_port);
            let out_dst = s.nat_src_ip.unwrap_or(s.src_ip);
            let out_dst_p = s.nat_src_port.unwrap_or(s.src_port);
            out.push_str(&format!(
                "Session ID: {}, Policy name: {}/{pol_idx}, Timeout: {}, Valid\n\
                 \x20 In: {}/{} --> {}/{};{pname}, Conn Tag: 0x0, If: {}, Pkts: {}, Bytes: {}\n\
                 \x20 Out: {out_src}/{out_src_p} --> {out_dst}/{out_dst_p};{pname}, Conn Tag: 0x0, If: {}, Pkts: {}, Bytes: {}\n",
                s.id,
                s.policy_name,
                s.timeout,
                s.src_ip,
                s.src_port,
                s.dst_ip,
                s.dst_port,
                s.in_if,
                s.packets,
                s.bytes,
                s.out_if,
                s.packets,
                s.bytes
            ));
        }
    }
    out.push_str(&format!("Total sessions: {}", sessions.len()));
    CliOutput::ok(out)
}

fn show_security_nat_all(dev: &Device) -> CliOutput {
    if dev.nat_rules.is_empty() {
        return CliOutput::ok("No NAT rules configured.");
    }
    let mut out = format!(
        "Total NAT rules: {}, active sessions: {}\n",
        dev.nat_rules.len(),
        dev.nat_sessions.len() + dev.security.dnat_reverse.len()
    );
    for r in &dev.nat_rules {
        let kind_str = match r.kind {
            NatKind::SourcePat => "source pool",
            NatKind::InterfacePat => "source interface",
            NatKind::SourceOff => "source off",
            NatKind::StaticOneToOne => "static",
            NatKind::Destination => "destination pool",
            NatKind::DestinationOff => "destination off",
        };
        let target_str = match r.kind {
            NatKind::InterfacePat => "egress-interface".to_string(),
            NatKind::SourceOff | NatKind::DestinationOff => "off".to_string(),
            NatKind::StaticOneToOne => r.src_match.to_string(),
            NatKind::Destination => format!(
                "{}{}",
                r.translated_ip,
                r.translated_port.map(|p| format!(":{p}")).unwrap_or_default()
            ),
            _ => r.translated_ip.to_string(),
        };
        let match_str = match r.kind {
            NatKind::Destination | NatKind::DestinationOff | NatKind::StaticOneToOne => r
                .dst_match
                .map(|d| d.to_string())
                .unwrap_or_else(|| r.translated_ip.to_string()),
            _ => r.src_match.to_string(),
        };
        let zone_note = match (&r.from_zone, &r.to_zone) {
            (Some(fz), Some(tz)) => format!(" [{fz} -> {tz}]"),
            (Some(fz), None) => format!(" [from {fz}]"),
            (None, Some(tz)) => format!(" [to {tz}]"),
            (None, None) => String::new(),
        };
        out.push_str(&format!(
            "  Rule: {:<14} {:<16} match {match_str} -> {target_str}{zone_note}\n",
            r.name, kind_str
        ));
    }
    CliOutput::ok(out)
}

fn eol_caret_err(tokens: &[String], msg: &str) -> CliOutput {
    let line = tokens.join(" ");
    let spaces = " ".repeat(line.len() + 1);
    CliOutput::err(format!("{line} \n{spaces}^\n{msg}"))
}

fn show_security_nat_sub(dev: &Device, tokens: &[String], arg_start: usize) -> CliOutput {
    let args = tokens.get(arg_start..).unwrap_or(&[]);
    if args.is_empty() {
        return show_security_nat_all(dev);
    }
    let sub = args[0].to_ascii_lowercase();
    const NAT_SUBS: &[&str] = &[
        "destination",
        "interface-nat-ports",
        "proxy-arp",
        "resource-usage",
        "source",
        "static",
    ];
    let resolved_nat = match resolve_command_name(&sub, NAT_SUBS) {
        Ok(v) => v,
        Err(e) => {
            if e.contains("ambiguous") {
                return CliOutput::err(e);
            }
            return CliOutput::err(syntax_caret(tokens, arg_start, "unknown 'show security nat' target"));
        }
    };
    if resolved_nat == "proxy-arp" {
        if args.len() > 1 {
            return CliOutput::err(syntax_caret(
                tokens,
                arg_start + 1,
                "unknown 'show security nat proxy-arp' argument",
            ));
        }
        if dev.security.proxy_arp_entries.is_empty() {
            return CliOutput::ok("No proxy-arp entries configured.");
        }
        let mut out = String::from("Interface         Address\n");
        for e in &dev.security.proxy_arp_entries {
            let range = if let Some(end) = e.end_address {
                format!("{}/{} to {end}/{}", e.address, e.prefix_len, e.prefix_len)
            } else {
                format!("{}/{}", e.address, e.prefix_len)
            };
            out.push_str(&format!("{:<17} {range}\n", e.interface));
        }
        return CliOutput::ok(out.trim_end().to_string());
    }
    if resolved_nat == "interface-nat-ports" {
        if args.len() > 1 {
            return CliOutput::err(syntax_caret(
                tokens,
                arg_start + 1,
                "unknown 'show security nat interface-nat-ports' argument",
            ));
        }
        // Key.0 in `dev.nat_sessions` is the translated public `snat_ip` (value is orig private src).
        let iface_pat_sessions = dev
            .nat_sessions
            .keys()
            .filter(|(snat_ip, ..)| {
                !dev.security
                    .nat_pools
                    .iter()
                    .any(|p| p.kind == NatKind::SourcePat && p.contains_ip(*snat_ip))
            })
            .count();
        return CliOutput::ok(format!(
            "Interface NAT port allocation:\n  Active translated sessions: {iface_pat_sessions}\n  Allocated port ranges: 1024-65535"
        ));
    }
    if resolved_nat == "resource-usage" {
        let Some(sub_raw) = args.get(1) else {
            return eol_caret_err(tokens, "syntax error, expecting <command>.");
        };
        let sub_arg = sub_raw.to_ascii_lowercase();
        let Ok("source-pool") = resolve_command_name(&sub_arg, &["source-pool"]) else {
            return CliOutput::err(syntax_caret(
                tokens,
                arg_start + 1,
                "unknown 'show security nat resource-usage' argument",
            ));
        };
        let Some(target_pool) = args.get(2).map(String::as_str) else {
            return eol_caret_err(tokens, "missing argument.");
        };
        if args.len() > 3 {
            return CliOutput::err(syntax_caret(
                tokens,
                arg_start + 3,
                "unexpected argument",
            ));
        }
        let matched_pools: Vec<_> = dev
            .security
            .nat_pools
            .iter()
            .enumerate()
            .filter(|(_, p)| {
                p.kind == NatKind::SourcePat
                    && (target_pool == "all" || p.name == target_pool)
            })
            .collect();
        if matched_pools.is_empty() {
            if target_pool != "all" {
                return CliOutput::err(format!("error: source NAT pool '{target_pool}' not found"));
            }
            return CliOutput::ok("No source NAT pools configured.");
        }
        let mut out = String::new();
        for (pool_idx, p) in matched_pools {
            let rule_hits: u64 = dev
                .nat_rules
                .iter()
                .filter(|r| {
                    r.kind == NatKind::SourcePat
                        && r.pool_name.as_deref() == Some(p.name.as_str())
                })
                .map(|r| r.hit_count)
                .sum();
            let active_in_pool = dev
                .nat_sessions
                .keys()
                .filter(|(snat_ip, ..)| p.contains_ip(*snat_ip))
                .count();
            let addr_disp = if let Some(end) = p.end_address {
                format!("{} to {end}", p.address)
            } else {
                p.address.to_string()
            };
            out.push_str(&format!(
                "Pool name: {}, Pool id: {}\n  Address: {addr_disp}\n  Translation hits: {}\n  Active NAT sessions: {}\n",
                p.name,
                pool_idx + 1,
                rule_hits,
                active_in_pool,
            ));
        }
        return CliOutput::ok(out);
    }

    let kind_filter: Option<NatKind> = match resolved_nat {
        "source" => Some(NatKind::SourcePat),
        "destination" => Some(NatKind::Destination),
        "static" => Some(NatKind::StaticOneToOne),
        _ => unreachable!(),
    };

    let Some(m) = args.get(1) else {
        return eol_caret_err(tokens, "syntax error, expecting <command>.");
    };
    let low = m.to_ascii_lowercase();
    let valid_modes: &[&str] = if resolved_nat == "static" {
        &["rule", "summary"]
    } else {
        &["pool", "rule", "summary"]
    };
    let mode = match resolve_command_name(&low, valid_modes) {
        Ok(v) => v,
        Err(e) => {
            if e.contains("ambiguous") {
                return CliOutput::err(e);
            }
            return CliOutput::err(syntax_caret(
                tokens,
                arg_start + 1,
                "unknown 'show security nat' subcommand",
            ));
        }
    };
    let target_name = if mode == "summary" {
        if args.len() > 2 {
            return CliOutput::err(syntax_caret(
                tokens,
                arg_start + 2,
                "unexpected argument after 'summary'",
            ));
        }
        ""
    } else {
        let Some(name) = args.get(2).map(String::as_str) else {
            return eol_caret_err(tokens, "missing argument.");
        };
        if args.len() > 3 {
            return CliOutput::err(syntax_caret(tokens, arg_start + 3, "unexpected argument"));
        }
        name
    };

    let rules: Vec<_> = dev
        .nat_rules
        .iter()
        .filter(|r| match kind_filter {
            Some(NatKind::SourcePat) => {
                matches!(r.kind, NatKind::SourcePat | NatKind::InterfacePat | NatKind::SourceOff)
            }
            Some(NatKind::Destination) => {
                matches!(r.kind, NatKind::Destination | NatKind::DestinationOff)
            }
            Some(k) => r.kind == k,
            None => true,
        })
        .collect();
    let pools: Vec<_> = dev
        .security
        .nat_pools
        .iter()
        .filter(|p| Some(p.kind) == kind_filter)
        .collect();

    if mode == "pool" {
        let matched_pools: Vec<_> = pools
            .into_iter()
            .enumerate()
            .filter(|(_, p)| target_name == "all" || p.name == target_name)
            .collect();
        if matched_pools.is_empty() {
            if target_name != "all" {
                return CliOutput::err(format!("error: NAT pool '{target_name}' not found"));
            }
            return CliOutput::ok("No NAT pools configured.");
        }
        let mut out = String::new();
        for (pool_idx, p) in matched_pools {
            let addr_display = if let Some(end) = p.end_address {
                format!("{} to {end}", p.address)
            } else {
                p.address.to_string()
            };
            out.push_str(&format!(
                "Pool name: {}, Pool id: {}\n  Address: {addr_display}\n",
                p.name,
                pool_idx + 1,
            ));
            if let Some(port) = p.port {
                out.push_str(&format!("  Port: {port}\n"));
            }
            if p.port_no_translation {
                out.push_str("  Port translation: none\n");
            }
        }
        return CliOutput::ok(out);
    }

    if mode == "rule" {
        let matched_rules: Vec<_> = rules
            .into_iter()
            .filter(|r| target_name == "all" || r.name == target_name)
            .collect();
        if matched_rules.is_empty() {
            if target_name != "all" {
                return CliOutput::err(format!("error: NAT rule '{target_name}' not found"));
            }
            return CliOutput::ok("No NAT rules configured.");
        }
        let mut out = String::new();
        for r in matched_rules {
            let rs = r.rule_set.as_deref().unwrap_or("default");
            let from_desc = if let Some(ri) = &r.from_routing_instance {
                format!("From routing-instance: {ri}")
            } else if r.from_zones.len() > 1 {
                format!("From zone: {}", r.from_zones.join(", "))
            } else {
                format!("From zone: {}", r.from_zone.as_deref().unwrap_or("any"))
            };
            let to_desc = if let Some(ri) = &r.to_routing_instance {
                format!("To routing-instance: {ri}")
            } else if r.to_zones.len() > 1 {
                format!("To zone: {}", r.to_zones.join(", "))
            } else {
                format!("To zone: {}", r.to_zone.as_deref().unwrap_or("any"))
            };
            let act = match r.kind {
                NatKind::InterfacePat => "interface".to_string(),
                NatKind::SourceOff | NatKind::DestinationOff => "off".to_string(),
                NatKind::SourcePat => format!(
                    "pool {}",
                    r.pool_name
                        .as_deref()
                        .unwrap_or(&r.translated_ip.to_string())
                ),
                NatKind::Destination => format!(
                    "pool {}{}",
                    r.pool_name
                        .as_deref()
                        .unwrap_or(&r.translated_ip.to_string()),
                    r.translated_port
                        .map(|p| format!(" port {p}"))
                        .unwrap_or_default()
                ),
                NatKind::StaticOneToOne => format!("prefix {}", r.src_match),
            };
            let match_line = match r.kind {
                NatKind::StaticOneToOne => {
                    let ext = r
                        .dst_match
                        .map(|d| d.to_string())
                        .unwrap_or_else(|| r.translated_ip.to_string());
                    format!("  Match: destination-address {ext}\n")
                }
                NatKind::Destination | NatKind::DestinationOff => {
                    let dst = r
                        .dst_match
                        .map(|d| d.to_string())
                        .unwrap_or_else(|| "0.0.0.0/0".into());
                    format!("  Match: destination-address {dst}\n")
                }
                _ => format!("  Match: source-address {}\n", r.src_match),
            };
            out.push_str(&format!(
                "Rule name: {}, Rule-set: {rs}\n  {from_desc}, {to_desc}\n{match_line}  Action: {act}\n  Translation hits: {}\n",
                r.name, r.hit_count
            ));
        }
        return CliOutput::ok(out);
    }

    // Default: summary
    let src_pool_sessions = dev
        .nat_sessions
        .keys()
        .filter(|(snat_ip, ..)| {
            pools
                .iter()
                .any(|p| p.kind == NatKind::SourcePat && p.contains_ip(*snat_ip))
        })
        .count();
    let mut out = match kind_filter {
        Some(NatKind::SourcePat) => format!(
            "Total port number usage for port translation pool: {src_pool_sessions}\nTotal pools: {}\n\nTotal rules: {}\n",
            pools.len(),
            rules.len()
        ),
        Some(NatKind::Destination) => format!(
            "Total pools: {}\n\nTotal rules: {}\n",
            pools.len(),
            rules.len()
        ),
        _ => format!("Total static NAT rules: {}\n", rules.len()),
    };
    if !rules.is_empty() {
        out.push_str("Rule name          Rule set         From           To             Action\n");
        for r in rules {
            let rs = r.rule_set.as_deref().unwrap_or("-");
            let fz = r
                .from_routing_instance
                .as_deref()
                .or(r.from_zone.as_deref())
                .unwrap_or("-");
            let tz = r
                .to_routing_instance
                .as_deref()
                .or(r.to_zone.as_deref())
                .unwrap_or("-");
            let act = match r.kind {
                NatKind::InterfacePat => "interface".to_string(),
                NatKind::SourceOff | NatKind::DestinationOff => "off".to_string(),
                NatKind::StaticOneToOne => r.src_match.to_string(),
                _ => r.pool_name.clone().unwrap_or_else(|| r.translated_ip.to_string()),
            };
            out.push_str(&format!(
                "{:<18} {:<16} {:<14} {:<14} {act}\n",
                r.name, rs, fz, tz
            ));
        }
    }
    CliOutput::ok(out)
}

fn show_security_screen(dev: &Device, tokens: &[String], arg_start: usize) -> CliOutput {
    let args = tokens.get(arg_start..).unwrap_or(&[]);
    let sub = args
        .first()
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_else(|| "status".into());
    let resolved_scr = match resolve_command_name(&sub, &["ids-option", "statistics", "status"]) {
        Ok(v) => v,
        Err(e) => {
            if e.contains("ambiguous") {
                return CliOutput::err(e);
            }
            return CliOutput::err(syntax_caret(
                tokens,
                arg_start,
                "unknown 'show security screen' argument",
            ));
        }
    };
    if resolved_scr == "ids-option" {
        if args.len() > 2 {
            return CliOutput::err(syntax_caret(tokens, arg_start + 2, "unexpected argument"));
        }
        let Some(name) = args.get(1) else {
            if dev.security.screens.is_empty() {
                return CliOutput::ok("No screen ids-option configured.");
            }
            let mut out = String::new();
            for s in dev.security.screens.values() {
                out.push_str(&format!(
                    "Screen object: {} (alarm-without-drop: {})\n",
                    s.name, s.alarm_without_drop
                ));
                for opt in &s.options {
                    out.push_str(&format!("  {opt}\n"));
                }
            }
            return CliOutput::ok(out);
        };
        let Some(s) = dev.security.screens.get(name) else {
            return CliOutput::err(format!("error: screen ids-option '{name}' not found"));
        };
        let mut out = format!(
            "Screen object: {}\n  Alarm without drop: {}\n",
            s.name,
            if s.alarm_without_drop { "enabled" } else { "disabled" }
        );
        for opt in &s.options {
            out.push_str(&format!("  Option: {opt}\n"));
        }
        return CliOutput::ok(out);
    }
    if resolved_scr == "statistics" {
        let mut zone_filter: Option<&str> = None;
        if let Some(zflag) = args.get(1) {
            if resolve_command_name(&zflag.to_ascii_lowercase(), &["zone"]).is_ok() {
                let Some(zn) = args.get(2) else {
                    return CliOutput::err("error: missing zone name after 'zone'");
                };
                if args.len() > 3 {
                    return CliOutput::err(syntax_caret(tokens, arg_start + 3, "unexpected argument"));
                }
                if !dev.security.zones.contains_key(zn) && !dev.security.screen_stats.contains_key(zn) {
                    return CliOutput::err(format!("error: security zone '{zn}' not found"));
                }
                zone_filter = Some(zn.as_str());
            } else {
                return CliOutput::err(syntax_caret(
                    tokens,
                    arg_start + 1,
                    "unknown 'show security screen statistics' argument",
                ));
            }
        }
        let mut total_dropped = 0u64;
        let mut total_alarms = 0u64;
        let mut detail_lines = Vec::new();
        for (zn, st) in &dev.security.screen_stats {
            if zone_filter.is_some_and(|f| f != zn) {
                continue;
            }
            total_dropped += st.dropped_total;
            total_alarms += st.alarms_total;
            detail_lines.push(format!(
                "  Zone {zn}: dropped={}, alarms={}",
                st.dropped_total, st.alarms_total
            ));
            for (opt, cnt) in &st.by_option {
                detail_lines.push(format!("    {opt}: {cnt}"));
            }
        }
        let mut out = format!(
            "Screen statistics:\n  Total dropped packets: {total_dropped}\n  Total alarm events: {total_alarms}"
        );
        if !detail_lines.is_empty() {
            out.push('\n');
            out.push_str(&detail_lines.join("\n"));
        }
        return CliOutput::ok(out);
    }
    if args.len() > 1 {
        return CliOutput::err(syntax_caret(
            tokens,
            arg_start + 1,
            "unknown 'show security screen status' argument",
        ));
    }
    let bound: Vec<_> = dev
        .security
        .zones
        .values()
        .filter_map(|z| z.screen.as_ref().map(|s| format!("  Zone {}: {s}", z.name)))
        .collect();
    if bound.is_empty() {
        CliOutput::ok("No zones have screen objects bound.")
    } else {
        CliOutput::ok(format!("Screen status:\n{}", bound.join("\n")))
    }
}

fn fnv1a_hash64(seed: u64, bytes: &[u8]) -> u64 {
    let mut h = seed ^ 0xcbf29ce484222325;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

fn short_enc_label(alg: &str) -> &str {
    match alg.to_ascii_lowercase().as_str() {
        "aes-128-cbc" => "aes-128",
        "aes-128-gcm" => "aes-128-gcm",
        "aes-192-cbc" => "aes-192",
        "aes-256-cbc" => "aes-256",
        "aes-256-gcm" => "aes-256-gcm",
        "3des-cbc" => "3des",
        "des-cbc" => "des",
        _ => alg,
    }
}

fn short_auth_label(alg: &str) -> &str {
    match alg.to_ascii_lowercase().as_str() {
        "hmac-sha1-96" | "sha1" => "sha1",
        "hmac-sha-256-128" | "sha-256" => "sha256",
        "hmac-md5-96" | "md5" => "md5",
        "sha-384" => "sha384",
        _ => alg,
    }
}

fn show_security_ike(dev: &Device, tokens: &[String], arg_start: usize) -> CliOutput {
    let args = tokens.get(arg_start..).unwrap_or(&[]);
    let Some(sub) = args.first().map(|s| s.to_ascii_lowercase()) else {
        return CliOutput::err("error: incomplete 'show security ike' command");
    };
    const IKE_SUBS: &[&str] = &[
        "active-peer",
        "debug-status",
        "pre-shared-key",
        "security-associations",
    ];
    let resolved = match resolve_command_name(&sub, IKE_SUBS) {
        Ok(r) => r,
        Err(e) => {
            if e.contains("ambiguous") {
                return CliOutput::err(e);
            }
            return CliOutput::err(syntax_caret(
                tokens,
                arg_start,
                "unknown 'show security ike' argument",
            ));
        }
    };
    if args.len() > 1 {
        return CliOutput::err(syntax_caret(
            tokens,
            arg_start + 1,
            "unknown 'show security ike' argument",
        ));
    }

    match resolved {
        "security-associations" => {
            if dev.security.ike_gateways.is_empty() {
                return CliOutput::ok("No IKE security associations.");
            }
            let mut rows = vec![
                "Index   State  Initiator cookie  Responder cookie  Mode           Remote Address"
                    .to_string(),
            ];
            for (idx, gw) in dev.security.ike_gateways.values().enumerate() {
                let state = if gw.established { "UP" } else { "DOWN" };
                let peer = gw
                    .address
                    .map(|a| a.to_string())
                    .unwrap_or_else(|| "dynamic".into());
                let pol = dev.security.ike_policies.get(&gw.ike_policy);
                let mode = if gw.version.eq_ignore_ascii_case("v2-only") {
                    "IKEv2"
                } else {
                    pol.map(|p| p.mode.as_str()).unwrap_or("main")
                };
                let seed_str = format!("{}:{}:{peer}", dev.id.0, gw.name);
                let init_cookie = fnv1a_hash64(0x1337 + idx as u64, seed_str.as_bytes());
                let resp_cookie = if gw.established {
                    fnv1a_hash64(0xbeef + idx as u64, seed_str.as_bytes())
                } else {
                    0u64
                };
                rows.push(format!(
                    "{:<7} {:<6} {:016x}  {:016x}  {:<14} {peer}",
                    idx + 1,
                    state,
                    init_cookie,
                    resp_cookie,
                    mode
                ));
            }
            CliOutput::ok(rows.join("\n"))
        }
        "active-peer" => {
            let active: Vec<_> = dev
                .security
                .ike_gateways
                .values()
                .filter(|g| g.established)
                .collect();
            if active.is_empty() {
                return CliOutput::ok("Total active peers: 0");
            }
            let mut out = String::from("Remote Address   Port   Peer IKE-ID              State\n");
            for gw in active {
                let peer = gw
                    .address
                    .map(|a| a.to_string())
                    .unwrap_or_else(|| "dynamic".into());
                let port = if gw.nat_keepalive.is_some() && !gw.no_nat_traversal {
                    4500
                } else {
                    500
                };
                let ike_id = gw.remote_identity.as_deref().unwrap_or(&peer);
                out.push_str(&format!("{peer:<16} {port:<6} {ike_id:<24} UP\n"));
            }
            CliOutput::ok(out)
        }
        "debug-status" => CliOutput::ok("IKE debug is disabled"),
        "pre-shared-key" => {
            if dev.security.ike_gateways.is_empty() {
                return CliOutput::ok("No IKE gateways configured.");
            }
            let mut out = String::new();
            for gw in dev.security.ike_gateways.values() {
                let peer = gw
                    .address
                    .map(|a| a.to_string())
                    .unwrap_or_else(|| "dynamic".into());
                let has_psk = dev
                    .security
                    .ike_policies
                    .get(&gw.ike_policy)
                    .and_then(|p| p.pre_shared_key.as_ref())
                    .is_some();
                out.push_str(&format!(
                    "Gateway: {}, Peer: {peer}, Policy: {}, PSK: {}\n",
                    gw.name,
                    gw.ike_policy,
                    if has_psk { "<configured>" } else { "<none>" }
                ));
            }
            CliOutput::ok(out)
        }
        _ => unreachable!(),
    }
}

fn show_security_ipsec(dev: &Device, tokens: &[String], arg_start: usize) -> CliOutput {
    let args = tokens.get(arg_start..).unwrap_or(&[]);
    let Some(sub) = args.first().map(|s| s.to_ascii_lowercase()) else {
        return CliOutput::err("error: incomplete 'show security ipsec' command");
    };
    const IPSEC_SUBS: &[&str] = &[
        "control-plane-security-associations",
        "inactive-tunnels",
        "next-hop-tunnels",
        "security-associations",
        "statistics",
        "traffic-selector",
        "tunnel-events-statistics",
    ];
    let resolved = match resolve_command_name(&sub, IPSEC_SUBS) {
        Ok(r) => r,
        Err(e) => {
            if e.contains("ambiguous") {
                return CliOutput::err(e);
            }
            return CliOutput::err(syntax_caret(
                tokens,
                arg_start,
                "unknown 'show security ipsec' argument",
            ));
        }
    };
    if args.len() > 1 {
        return CliOutput::err(syntax_caret(
            tokens,
            arg_start + 1,
            "unknown 'show security ipsec' argument",
        ));
    }

    match resolved {
        "security-associations" => {
            let active: Vec<_> = dev
                .security
                .ipsec_vpns
                .values()
                .filter(|v| v.established)
                .collect();
            let mut out = format!("  Total active tunnels: {}\n", active.len());
            if !dev.security.ipsec_vpns.is_empty() {
                out.push_str(
                    "  ID    Algorithm            SPI        Life:sec/kb   Mon lsys Port  Gateway\n",
                );
                for (idx, vpn) in dev.security.ipsec_vpns.values().enumerate() {
                    let gw = vpn
                        .ike_gateway
                        .as_deref()
                        .and_then(|g| dev.security.ike_gateways.get(g));
                    let gw_ip = gw
                        .and_then(|g| g.address)
                        .map(|a| a.to_string())
                        .unwrap_or_else(|| "-".into());
                    let port = if gw.is_some_and(|g| g.nat_keepalive.is_some() && !g.no_nat_traversal)
                    {
                        4500
                    } else {
                        500
                    };
                    let ipsec_pol = vpn
                        .ipsec_policy
                        .as_deref()
                        .and_then(|p| dev.security.ipsec_policies.get(p));
                    let prop = ipsec_pol
                        .and_then(|pol| pol.proposals.first())
                        .and_then(|pname| dev.security.ipsec_proposals.get(pname));
                    let (alg_str, lifetime) = if vpn.established
                        && (vpn.negotiated_encryption.is_some()
                            || vpn.negotiated_authentication.is_some())
                    {
                        let proto = prop
                            .map(|p| p.protocol.to_ascii_uppercase())
                            .unwrap_or_else(|| "ESP".to_string());
                        let enc = short_enc_label(
                            vpn.negotiated_encryption
                                .as_deref()
                                .unwrap_or("aes-256-cbc"),
                        );
                        let auth = short_auth_label(
                            vpn.negotiated_authentication
                                .as_deref()
                                .unwrap_or("hmac-sha-256-128"),
                        );
                        let lt = prop.map(|p| p.lifetime_seconds).unwrap_or(3600);
                        (format!("{proto}:{enc}/{auth}"), lt)
                    } else if let Some(p) = prop {
                        let proto = p.protocol.to_ascii_uppercase();
                        let enc = short_enc_label(&p.encryption_algorithm);
                        let auth = short_auth_label(&p.authentication_algorithm);
                        (format!("{proto}:{enc}/{auth}"), p.lifetime_seconds)
                    } else if let Some(pset) = ipsec_pol.and_then(|pol| pol.proposal_set.as_deref()) {
                        let (enc, auth) = match pset.to_ascii_lowercase().as_str() {
                            "standard" | "compatible" => ("aes-256", "sha256"),
                            "basic" => ("3des", "sha1"),
                            _ => ("aes-128", "sha1"),
                        };
                        (format!("ESP:{enc}/{auth}"), 3600)
                    } else {
                        ("ESP:aes-128/sha1".to_string(), 3600)
                    };
                    let bind = vpn.bind_interface.as_deref().unwrap_or("-");
                    let sa_id = 131073 + idx;
                    if vpn.established {
                        let in_spi = crate::protocols::security::compute_esp_spi(&vpn.name, false);
                        let out_spi = crate::protocols::security::compute_esp_spi(&vpn.name, true);
                        out.push_str(&format!(
                            "  <{:<4} {:<20} 0x{:08x} {:<13} -   root {:<5} {gw_ip} ({}, {bind}, UP)\n",
                            sa_id,
                            alg_str,
                            in_spi,
                            format!("{lifetime}/unlim"),
                            port,
                            vpn.name
                        ));
                        out.push_str(&format!(
                            "  >{:<4} {:<20} 0x{:08x} {:<13} -   root {:<5} {gw_ip} ({}, {bind}, UP)\n",
                            sa_id,
                            alg_str,
                            out_spi,
                            format!("{lifetime}/unlim"),
                            port,
                            vpn.name
                        ));
                    } else {
                        out.push_str(&format!(
                            "  {:<5} {:<20} 0x{:08x} {:<13} -   root {:<5} {gw_ip} ({}, {bind}, DOWN)\n",
                            sa_id,
                            alg_str,
                            0u32,
                            format!("{lifetime}/unlim"),
                            port,
                            vpn.name
                        ));
                    }
                }
            }
            CliOutput::ok(out)
        }
        "statistics" | "tunnel-events-statistics" => {
            let active = dev
                .security
                .ipsec_vpns
                .values()
                .filter(|v| v.established)
                .count();
            let mut enc_pkts = 0u64;
            let mut dec_pkts = 0u64;
            for vpn in dev.security.ipsec_vpns.values() {
                if let Some(bind) = &vpn.bind_interface {
                    if let Some(iface) = dev.interfaces.get(bind) {
                        enc_pkts = enc_pkts.saturating_add(iface.tx_frames);
                        dec_pkts = dec_pkts.saturating_add(iface.rx_frames);
                    }
                }
            }
            CliOutput::ok(format!(
                "IPsec statistics:\n  Active tunnels: {active}\n  Configured tunnels: {}\n  ESP packets encrypted: {enc_pkts}\n  ESP packets decrypted: {dec_pkts}",
                dev.security.ipsec_vpns.len()
            ))
        }
        "inactive-tunnels" => {
            let inactive: Vec<_> = dev
                .security
                .ipsec_vpns
                .values()
                .filter(|v| !v.established)
                .collect();
            if inactive.is_empty() {
                return CliOutput::ok("Total inactive tunnels: 0");
            }
            let mut out = format!("Total inactive tunnels: {}\n", inactive.len());
            for vpn in inactive {
                out.push_str(&format!(
                    "  VPN: {}, Bind-interface: {}\n",
                    vpn.name,
                    vpn.bind_interface.as_deref().unwrap_or("-")
                ));
            }
            CliOutput::ok(out)
        }
        "traffic-selector" => {
            let active = dev
                .security
                .ipsec_vpns
                .values()
                .filter(|v| v.established)
                .count();
            let mut out = format!("Total active tunnels: {active}\n");
            for vpn in dev.security.ipsec_vpns.values() {
                for ts in &vpn.traffic_selectors {
                    let loc = ts
                        .local_ip
                        .map(|c| c.to_string())
                        .unwrap_or_else(|| "0.0.0.0/0".into());
                    let rem = ts
                        .remote_ip
                        .map(|c| c.to_string())
                        .unwrap_or_else(|| "0.0.0.0/0".into());
                    out.push_str(&format!(
                        "  VPN: {}, TS: {}, Local: {loc}, Remote: {rem}\n",
                        vpn.name, ts.name
                    ));
                }
                if let Some(pi) = &vpn.proxy_identity {
                    let loc = pi
                        .local
                        .map(|c| c.to_string())
                        .unwrap_or_else(|| "0.0.0.0/0".into());
                    let rem = pi
                        .remote
                        .map(|c| c.to_string())
                        .unwrap_or_else(|| "0.0.0.0/0".into());
                    let svc = pi.service.as_deref().unwrap_or("any");
                    out.push_str(&format!(
                        "  VPN: {}, Proxy-ID: local {loc} remote {rem} service {svc}\n",
                        vpn.name
                    ));
                }
            }
            CliOutput::ok(out.trim_end().to_string())
        }
        "next-hop-tunnels" | "control-plane-security-associations" => {
            let active = dev
                .security
                .ipsec_vpns
                .values()
                .filter(|v| v.established)
                .count();
            CliOutput::ok(format!("Total active tunnels: {active}"))
        }
        _ => unreachable!(),
    }
}

fn show_applications(dev: &Device, tokens: &[String], arg_start: usize) -> CliOutput {
    let args = tokens.get(arg_start..).unwrap_or(&[]);
    let filter_name: Option<&str> = match args {
        [] => None,
        [a] if matches_prefix(&a.to_ascii_lowercase(), "application") => None,
        [a] => Some(a.as_str()),
        [a, name] if matches_prefix(&a.to_ascii_lowercase(), "application") => Some(name.as_str()),
        _ => {
            return CliOutput::err(syntax_caret(
                tokens,
                arg_start + args.len().saturating_sub(1),
                "unexpected argument",
            ));
        }
    };

    let mut out = String::from(
        "Application             Origin    Protocol      Destination-Port / Detail\n",
    );
    let mut matched = false;
    for &(name, summary) in crate::protocols::security::BUILTIN_JUNOS_APPLICATIONS {
        if filter_name.is_some_and(|f| !f.eq_ignore_ascii_case(name)) {
            continue;
        }
        matched = true;
        let (proto, detail) = if let Some((p, d)) = summary.split_once('/') {
            (p, d)
        } else if let Some((p, d)) = summary.split_once(' ') {
            (p, d.trim_matches(|c| c == '(' || c == ')'))
        } else {
            (summary, "-")
        };
        out.push_str(&format!("{name:<23} built-in  {proto:<13} {detail}\n"));
    }
    for app in dev.security.applications.values() {
        if filter_name.is_some_and(|f| !f.eq_ignore_ascii_case(&app.name)) {
            continue;
        }
        matched = true;
        let proto = app.protocol.as_deref().unwrap_or("any");
        let port_str = if let Some((lo, hi)) = app.destination_port {
            if lo == hi {
                lo.to_string()
            } else {
                format!("{lo}-{hi}")
            }
        } else if let (Some(it), Some(ic)) = (app.icmp_type, app.icmp_code) {
            format!("icmp-type {it} icmp-code {ic}")
        } else if let Some(it) = app.icmp_type {
            format!("icmp-type {it}")
        } else if let Some(ic) = app.icmp_code {
            format!("icmp-code {ic}")
        } else if !app.terms.is_empty() {
            format!("{} term(s)", app.terms.len())
        } else {
            "-".to_string()
        };
        out.push_str(&format!("{:<23} custom    {proto:<13} {port_str}\n", app.name));
    }
    if filter_name.is_none() && !dev.security.application_sets.is_empty() {
        out.push_str("\nApplication sets:\n");
        for (sname, members) in &dev.security.application_sets {
            out.push_str(&format!("  {sname:<21} [{}]\n", members.join(", ")));
        }
    }
    if !matched {
        if let Some(f) = filter_name {
            return CliOutput::err(format!("error: application '{f}' not found"));
        }
    }
    CliOutput::ok(out.trim_end().to_string())
}

fn show_ipv6(dev: &Device, tokens: &[String], arg_start: usize) -> CliOutput {
    let args = tokens.get(arg_start..).unwrap_or(&[]);
    let sub = args.first().map(|s| s.to_ascii_lowercase()).unwrap_or_else(|| "neighbors".into());
    if !matches_prefix(&sub, "neighbors") {
        return CliOutput::err(syntax_caret(tokens, arg_start, "unknown 'show ipv6' argument"));
    }
    if let Some(opt_arg) = args.get(1) {
        let low = opt_arg.to_ascii_lowercase();
        if !matches_prefix(&low, "no-resolve") {
            return CliOutput::err(syntax_caret(
                tokens,
                arg_start + 1,
                "unknown 'show ipv6 neighbors' argument",
            ));
        }
        if args.len() > 2 {
            return CliOutput::err(syntax_caret(tokens, arg_start + 2, "unexpected argument"));
        }
    }
    // Always display raw IPv6 addresses (no DNS lookup; honors `no-resolve`), reading `ndp_cache_by_if` first.
    if !dev.ndp_cache_by_if.is_empty() {
        let mut out = String::from(
            "IPv6 Address                         Linklayer Address  State       Interface\n",
        );
        for ((iface, ip6), mac) in &dev.ndp_cache_by_if {
            out.push_str(&format!("{ip6:<36} {mac:<18} reachable   {iface}\n"));
        }
        return CliOutput::ok(out);
    }
    if dev.ndp_table.is_empty() {
        return CliOutput::ok("Total entries: 0");
    }
    let mut out = String::from("IPv6 Address                         Linklayer Address  State       Interface\n");
    for (ip6, mac) in &dev.ndp_table {
        let iface = dev
            .interfaces
            .values()
            .find(|i| i.is_up() && i.ipv6.iter().any(|c| c.contains(*ip6)))
            .or_else(|| dev.interfaces.values().find(|i| i.is_up() && !i.ipv6.is_empty()))
            .map(|i| i.name.as_str())
            .unwrap_or("unknown");
        out.push_str(&format!("{ip6:<36} {mac:<18} reachable   {iface}\n"));
    }
    CliOutput::ok(out)
}

fn show_dot1x(dev: &Device, tokens: &[String], arg_start: usize) -> CliOutput {
    let args = tokens.get(arg_start..).unwrap_or(&[]);
    if args.len() > 2 {
        return CliOutput::err(syntax_caret(tokens, arg_start + 2, "unexpected argument"));
    }
    let sub = args.first().map(|s| s.to_ascii_lowercase()).unwrap_or_else(|| "interface".into());
    if !matches_prefix(&sub, "interface") {
        return CliOutput::err(syntax_caret(tokens, arg_start, "unknown 'show dot1x' argument"));
    }
    let filter_if = args.get(1).map(|f| normalize_zone_if_name(f));
    if dev.dot1x_ports.is_empty() {
        if filter_if.is_some() {
            return CliOutput::err("error: 802.1X interface not found");
        }
        return CliOutput::ok("802.1X is not enabled on any interface.");
    }
    let mut out = String::from("802.1X Information:\nInterface      Role           State            MAC address          User\n");
    let mut matched = false;
    for (ifn, st) in &dev.dot1x_ports {
        if filter_if.as_ref().is_some_and(|f| f != ifn) {
            continue;
        }
        matched = true;
        if st.authenticated_macs.is_empty() {
            out.push_str(&format!("{ifn:<14} Authenticator  Connecting       -                    -\n"));
        } else {
            for (mac, user) in &st.authenticated_macs {
                out.push_str(&format!(
                    "{ifn:<14} Authenticator  Authenticated    {mac:<20} {user}\n"
                ));
            }
        }
    }
    if !matched {
        return CliOutput::err("error: 802.1X interface not found");
    }
    CliOutput::ok(out)
}

fn format_route_filter_ext(mode: RouteFilterMatchExt) -> String {
    match mode {
        RouteFilterMatchExt::Exact => "exact".to_string(),
        RouteFilterMatchExt::OrLonger => "orlonger".to_string(),
        RouteFilterMatchExt::Longer => "longer".to_string(),
        RouteFilterMatchExt::Upto(n) => format!("upto /{n}"),
        RouteFilterMatchExt::PrefixLengthRange(lo, hi) => {
            format!("prefix-length-range /{lo}-/{hi}")
        }
        RouteFilterMatchExt::Through(end_cidr) => format!("through {end_cidr}"),
    }
}

fn show_policy(dev: &Device, tokens: &[String], arg_start: usize) -> CliOutput {
    let args = tokens.get(arg_start..).unwrap_or(&[]);
    if args.len() > 1 {
        return CliOutput::err(syntax_caret(tokens, arg_start + 1, "unexpected argument"));
    }
    let filter = args.first().map(String::as_str);
    if let Some(name) = filter {
        if !dev.policy_options.statements.contains_key(name) {
            return CliOutput::err(format!("error: policy '{name}' not found"));
        }
    }
    if dev.policy_options.statements.is_empty() {
        return CliOutput::ok("No policy statements configured.");
    }
    let mut out = String::new();
    for (name, stmt) in &dev.policy_options.statements {
        if filter.is_some_and(|f| f != name) {
            continue;
        }
        out.push_str(&format!("Policy {name}:\n"));
        for term in &stmt.terms {
            out.push_str(&format!("  Term {}:\n", term.name));
            if !term.from_protocols.is_empty() {
                let plist: Vec<&str> = term
                    .from_protocols
                    .iter()
                    .map(|p| p.junos_name())
                    .collect();
                out.push_str(&format!("    from protocol {}\n", plist.join(" ")));
            } else if let Some(p) = term.from_protocol {
                out.push_str(&format!("    from protocol {}\n", p.junos_name()));
            }
            if !term.from_interfaces.is_empty() {
                out.push_str(&format!(
                    "    from interface {}\n",
                    term.from_interfaces.join(" ")
                ));
            } else if let Some(ifn) = &term.from_interface {
                out.push_str(&format!("    from interface {ifn}\n"));
            }
            if !term.from_prefix_lists.is_empty() {
                out.push_str(&format!(
                    "    from prefix-list {}\n",
                    term.from_prefix_lists.join(" ")
                ));
            } else if let Some(pl) = &term.from_prefix_list {
                out.push_str(&format!("    from prefix-list {pl}\n"));
            }
            for (pl, mode) in &term.from_prefix_list_filters {
                out.push_str(&format!(
                    "    from prefix-list-filter {pl} {}\n",
                    format_route_filter_ext(*mode)
                ));
            }
            if !term.from_route_filters_ext.is_empty() {
                for (rf, mode) in &term.from_route_filters_ext {
                    out.push_str(&format!(
                        "    from route-filter {rf} {}\n",
                        format_route_filter_ext(*mode)
                    ));
                }
            } else {
                for (rf, mode) in &term.from_route_filters {
                    out.push_str(&format!(
                        "    from route-filter {rf} {}\n",
                        format_route_filter_ext((*mode).into())
                    ));
                }
            }
            for ap in &term.from_as_paths {
                out.push_str(&format!("    from as-path {ap}\n"));
            }
            for cm in &term.from_communities {
                out.push_str(&format!("    from community {cm}\n"));
            }
            if let Some(lp) = term.local_pref {
                out.push_str(&format!("    then local-preference {lp}\n"));
            }
            if let Some(m) = term.metric {
                out.push_str(&format!("    then metric {m}\n"));
            }
            if term.next_hop_self {
                out.push_str("    then next-hop self\n");
            }
            if !term.as_path_prepend.is_empty() {
                let asns: Vec<String> = term
                    .as_path_prepend
                    .iter()
                    .map(ToString::to_string)
                    .collect();
                out.push_str(&format!("    then as-path-prepend \"{}\"\n", asns.join(" ")));
            }
            for ca in &term.community_actions {
                let verb = match ca.kind {
                    CommunityActionKind::Add => "add",
                    CommunityActionKind::Delete => "delete",
                    CommunityActionKind::Set => "set",
                };
                out.push_str(&format!("    then community {verb} {}\n", ca.community));
            }
            if term.load_balance_per_packet {
                out.push_str("    then load-balance per-packet\n");
            }
            if term.next_term {
                out.push_str("    then next term\n");
            }
            if term.next_policy {
                out.push_str("    then next policy\n");
            }
            if let Some(acc) = term.accept {
                out.push_str(&format!("    then {}\n", if acc { "accept" } else { "reject" }));
            }
        }
    }
    CliOutput::ok(out)
}

fn show_log(dev: &Device, tokens: &[String], arg_start: usize) -> CliOutput {
    let args = tokens.get(arg_start..).unwrap_or(&[]);
    if args.len() > 1 {
        return CliOutput::err(syntax_caret(tokens, arg_start + 1, "unexpected argument"));
    }
    let fname = args.first().map(String::as_str).unwrap_or("messages");
    if !matches!(
        fname,
        "messages"
            | "rtlogd"
            | "interactive-commands"
            | "user"
            | "kmd"
            | "nsd"
            | "chassisd"
            | "dcd"
    ) {
        return CliOutput::err(format!("error: log file '{fname}' not found"));
    }
    let lines = match fname {
        "messages" => {
            let mut l = vec![
                format!("Dec 18 00:00:01 {} init: JUNOS OS Simulator initialized", dev.name),
                format!("Dec 18 00:00:03 {} rpd[945]: RPD routing process started", dev.name),
            ];
            if let Some(j) = &dev.junos {
                if let Some(ac) = &j.active_commit {
                    l.push(format!(
                        "Dec 18 00:01:00 {} mgd[920]: UI_COMMIT: User '{}' committed configuration ({})",
                        dev.name, ac.user, ac.timestamp
                    ));
                }
            }
            for entry in &dev.security.security_logs {
                l.push(format!("Dec 18 00:02:00 {} RT_FLOW: {entry}", dev.name));
            }
            for alarm in &dev.security.alarms {
                l.push(format!("Dec 18 00:02:00 {} RT_IDS: {alarm}", dev.name));
            }
            l
        }
        "rtlogd" => {
            let mut l: Vec<String> = dev
                .security
                .security_logs
                .iter()
                .map(|entry| format!("Dec 18 00:02:00 {} RT_FLOW: {entry}", dev.name))
                .collect();
            for alarm in &dev.security.alarms {
                l.push(format!("Dec 18 00:02:00 {} RT_IDS: {alarm}", dev.name));
            }
            if l.is_empty() {
                l.push(format!(
                    "Dec 18 00:00:03 {} rtlogd: No security flow logs recorded",
                    dev.name
                ));
            }
            l
        }
        "interactive-commands" | "user" => {
            let mut l = Vec::new();
            if let Some(j) = &dev.junos {
                if let Some(ac) = &j.active_commit {
                    l.push(format!(
                        "Dec 18 00:01:00 {} mgd[920]: UI_COMMIT: User '{}' committed configuration ({})",
                        dev.name, ac.user, ac.timestamp
                    ));
                }
                for (idx, r) in j.rollbacks.iter().enumerate() {
                    l.push(format!(
                        "Dec 18 00:00:50 {} mgd[920]: UI_COMMIT: rollback {} by {} ({})",
                        dev.name,
                        idx + 1,
                        r.user,
                        r.timestamp
                    ));
                }
            }
            if l.is_empty() {
                l.push(format!(
                    "Dec 18 00:00:01 {} mgd[920]: No interactive commit events recorded",
                    dev.name
                ));
            }
            l
        }
        "kmd" => {
            let mut l = Vec::new();
            for gw in dev.security.ike_gateways.values() {
                let st = if gw.established { "UP" } else { "DOWN" };
                l.push(format!(
                    "Dec 18 00:01:30 {} kmd[988]: IKE gateway '{}' state {st}",
                    dev.name, gw.name
                ));
            }
            for vpn in dev.security.ipsec_vpns.values() {
                let st = if vpn.established { "UP" } else { "DOWN" };
                l.push(format!(
                    "Dec 18 00:01:31 {} kmd[988]: IPsec VPN '{}' state {st}",
                    dev.name, vpn.name
                ));
            }
            if l.is_empty() {
                l.push(format!(
                    "Dec 18 00:00:03 {} kmd[988]: No IKE/IPsec events",
                    dev.name
                ));
            }
            l
        }
        "nsd" => {
            vec![format!(
                "Dec 18 00:00:03 {} nsd: {} security zones, {} policies, {} NAT rules",
                dev.name,
                dev.security.zones.len(),
                dev.security.policies.len() + dev.security.global_policies.len(),
                dev.nat_rules.len()
            )]
        }
        "chassisd" => {
            let model = effective_hw_model(dev);
            let mut l = vec![format!(
                "Dec 18 00:00:02 {} chassisd: CHASSISD initialized for {model}",
                dev.name
            )];
            for alarm in &dev.security.alarms {
                l.push(format!("Dec 18 00:02:00 {} chassisd: ALARM: {alarm}", dev.name));
            }
            l
        }
        "dcd" => {
            let up_ifs = dev.interfaces.values().filter(|i| !i.is_logical && i.is_up()).count();
            let total_ifs = dev.interfaces.values().filter(|i| !i.is_logical).count();
            vec![format!(
                "Dec 18 00:00:02 {} dcd[960]: Interface state summary: {up_ifs}/{total_ifs} physical interfaces up",
                dev.name
            )]
        }
        _ => unreachable!(),
    };
    CliOutput::ok(lines.join("\n"))
}

fn show_dhcp(dev: &Device, tokens: &[String], arg_start: usize) -> CliOutput {
    let args = tokens.get(arg_start..).unwrap_or(&[]);
    let sub1 = args.first().map(|s| s.to_ascii_lowercase()).unwrap_or_else(|| "server".into());
    let resolved = match resolve_command_name(&sub1, &["binding", "relay", "server"]) {
        Ok(v) => v,
        Err(e) if e.contains("ambiguous") => return CliOutput::err(e),
        Err(_) => {
            return CliOutput::err(syntax_caret(tokens, arg_start, "unknown 'show dhcp' argument"));
        }
    };
    if resolved == "relay" {
        if args.len() > 1 {
            return CliOutput::err(syntax_caret(tokens, arg_start + 1, "unexpected argument"));
        }
        let Some(rel) = &dev.dhcp_relay else {
            return CliOutput::ok("No DHCP relay configured.");
        };
        let servers: Vec<String> = rel.server_ips.iter().map(|i| i.to_string()).collect();
        return CliOutput::ok(format!(
            "DHCP Relay servers: {}\nInterfaces: {}",
            servers.join(", "),
            if rel.interfaces.is_empty() {
                "all".into()
            } else {
                rel.interfaces.join(", ")
            }
        ));
    }
    if resolved == "binding" {
        if args.len() > 1 {
            return CliOutput::err(syntax_caret(tokens, arg_start + 1, "unexpected argument"));
        }
        return show_dhcp_bindings(dev);
    }
    if args.len() > 2 {
        return CliOutput::err(syntax_caret(tokens, arg_start + 2, "unexpected argument"));
    }
    if let Some(sub2) = args.get(1) {
        return match resolve_command_name(&sub2.to_ascii_lowercase(), &["binding"]) {
            Ok(_) => show_dhcp_bindings(dev),
            Err(_) => CliOutput::err(syntax_caret(
                tokens,
                arg_start + 1,
                "unknown 'show dhcp server' argument",
            )),
        };
    }
    show_dhcp_server(dev)
}

fn show_dhcp_bindings(dev: &Device) -> CliOutput {
    if dev.junos_dhcp_leases.is_empty() {
        return CliOutput::ok("Total DHCP server bindings: 0");
    }
    let mut out = String::from("IP address        Hardware address   Type     Lease expires   Pool\n");
    for lease in dev.junos_dhcp_leases.values() {
        out.push_str(&format!(
            "{:<17} {:<18} {:<8} 86400           {}\n",
            lease.ip, lease.mac, lease.state, lease.pool_name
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
