use crate::engine::SimEngine;
use crate::host::HostState;
use crate::junos::{execute_cli_line, CliSession};
use crate::model::{DeviceId, DeviceKind, Ipv4Cidr, Ipv6Cidr, Topology};
use crate::protocols::types::StpState;
use std::net::Ipv6Addr;

#[derive(Debug, Clone)]
pub struct LabSpec {
    pub id: &'static str,
    pub track: &'static str,
    pub title: &'static str,
    pub difficulty: &'static str,
    pub summary: &'static str,
    pub objectives: &'static [&'static str],
}

#[derive(Debug, Clone)]
pub struct LabCheckResult {
    pub name: String,
    pub passed: bool,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub struct LabVerificationReport {
    pub lab_id: String,
    pub checks: Vec<LabCheckResult>,
}

impl LabVerificationReport {
    pub fn all_passed(&self) -> bool {
        !self.checks.is_empty() && self.checks.iter().all(|c| c.passed)
    }
}

pub fn all_labs() -> Vec<LabSpec> {
    vec![
        LabSpec {
            id: "jncia-vlan-svi",
            track: "JNCIA-Junos",
            title: "VLANs & L3 Switch SVI Inter-VLAN Routing",
            difficulty: "Beginner",
            summary: "Configure Access VLAN 10/20 on an EX ELS L3 Switch with irb.10 & irb.20 SVIs.",
            objectives: &[
                "PC1 (VLAN 10, 10.0.10.10/24) reaches PC2 (VLAN 20, 10.0.20.20/24) via irb.10/irb.20",
                "Verify irb.10 & irb.20 bindings on SW-Core",
            ],
        },
        LabSpec {
            id: "jncis-ospf",
            track: "JNCIS-ENT",
            title: "Multi-Router OSPFv2 Area 0.0.0.0 Convergence",
            difficulty: "Intermediate",
            summary: "Three routers R1-R2-R3 exchanging LAN prefixes via OSPFv2 Area 0.",
            objectives: &[
                "OSPF adjacencies reach FULL state across R1<->R2<->R3",
                "PC1 (10.1.0.10/24) pings PC2 (10.3.0.20/24) via OSPF-learned routes",
            ],
        },
        LabSpec {
            id: "jncis-rstp-lacp",
            track: "JNCIS-ENT",
            title: "RSTP Loop Prevention & LACP ae0 Bundle",
            difficulty: "Intermediate",
            summary: "Triangular L2 ring with root bridge election (4k), ALTN/BLK port, and 2-link LACP ae0.",
            objectives: &[
                "Root Bridge SW1 (priority 4k) bundles ge-0/0/1+ge-0/0/2 into ae0 toward SW2",
                "Redundant ring port enters ALTN/BLK to prevent L2 broadcast storms",
                "PC1 <-> PC2 Ethernet connectivity succeeds cleanly",
            ],
        },
        LabSpec {
            id: "jncis-bgp-policy",
            track: "JNCIS-SP",
            title: "IBGP Route Reflector & EBGP Export Policy",
            difficulty: "Advanced",
            summary: "AS 65001 (R1 <-> RR <-> R2) IBGP with cluster reflection peering EBGP to AS 65002 (R3).",
            objectives: &[
                "IBGP & EBGP sessions reach Established state",
                "AS 65001 hosts reach AS 65002 prefix via reflected BGP + next-hop self",
            ],
        },
        LabSpec {
            id: "jncis-vrrp-nat",
            track: "JNCIS-ENT",
            title: "VRRP Gateway Redundancy & Source NAT PAT",
            difficulty: "Intermediate",
            summary: "Dual gateways R1 (prio 200 Master) & R2 (prio 100 Backup) sharing VIP 192.168.10.1 + Source NAT.",
            objectives: &[
                "R1 holds VRRP Master role for 192.168.10.1",
                "PC1 pings ISP-Srv (203.0.113.2) through VRRP VIP with Source NAT translation",
            ],
        },
        LabSpec {
            id: "jncis-mpls-l3vpn",
            track: "JNCIS-SP",
            title: "MPLS / LDP Core & MP-BGP L3VPN VRF",
            difficulty: "Advanced",
            summary: "PE1 - P1 - PE2 MPLS LDP core carrying VRF 'cust-a' (RD 65000:100, target:65000:100).",
            objectives: &[
                "Core P1 LFIB swaps LDP labels cleanly across PE1<->P1<->PE2",
                "VRF cust-a ping succeeds between 172.16.1.2 and 172.16.2.2 with MPLS labels in Packet Trace",
            ],
        },
        LabSpec {
            id: "jncia-ipv6-fw-sec",
            track: "Security",
            title: "Enterprise Security: 802.1X, IPv6 SLAAC & Firewall",
            difficulty: "Advanced",
            summary: "PC1 authenticates 802.1X EAPoL on SW1, obtains IPv6 prefix via NDP RS/RA, and passes R1 filter.",
            objectives: &[
                "PC1 passes 802.1X EAPoL port authentication on SW1 ge-0/0/0",
                "PC1 obtains 2001:db8:10::/64 SLAAC address via Router Advertisement",
                "PC1 pings Server1 (2001:db8:20::10) over IPv6",
            ],
        },
    ]
}

fn configure_junos(topo: &mut Topology, dev: DeviceId, name: &str, cmds: &[&str]) {
    let mut engine = SimEngine::new();
    let mut sess = CliSession::default();
    let _ = execute_cli_line(topo, &mut engine, dev, &mut sess, "configure");
    let _ = execute_cli_line(
        topo,
        &mut engine,
        dev,
        &mut sess,
        &format!("set system host-name {name}"),
    );
    for cmd in cmds {
        let _ = execute_cli_line(topo, &mut engine, dev, &mut sess, cmd);
    }
    let _ = execute_cli_line(topo, &mut engine, dev, &mut sess, "commit");
}

fn configure_pc_v4(topo: &mut Topology, pc: DeviceId, name: &str, cidr: &str, gw: Option<&str>) {
    if let Some(d) = topo.devices.get_mut(&pc) {
        d.name = name.into();
        if let Some(h) = &mut d.host {
            h.eth0_ip = cidr.parse::<Ipv4Cidr>().ok();
            h.gateway = gw.and_then(|s| s.parse().ok());
        }
        HostState::apply_to_device_interfaces(d);
    }
}

fn rename(topo: &mut Topology, dev: DeviceId, name: &str) {
    if let Some(d) = topo.devices.get_mut(&dev) {
        d.name = name.into();
    }
}

fn find_dev(topo: &Topology, name: &str) -> Option<DeviceId> {
    topo.devices.values().find(|d| d.name == name).map(|d| d.id)
}

pub fn build_lab(id: &str) -> Option<Topology> {
    match id {
        "jncia-vlan-svi" => Some(build_jncia_vlan_svi()),
        "jncis-ospf" => Some(build_jncis_ospf()),
        "jncis-rstp-lacp" => Some(build_jncis_rstp_lacp()),
        "jncis-bgp-policy" => Some(build_jncis_bgp_policy()),
        "jncis-vrrp-nat" => Some(build_jncis_vrrp_nat()),
        "jncis-mpls-l3vpn" => Some(build_jncis_mpls_l3vpn()),
        "jncia-ipv6-fw-sec" => Some(build_jncia_ipv6_fw_sec()),
        _ => None,
    }
}

fn build_jncia_vlan_svi() -> Topology {
    let mut topo = Topology::new();
    let pc1 = topo.add_device(DeviceKind::Pc, [140.0, 260.0]);
    let sw = topo.add_device(DeviceKind::L3Switch, [420.0, 260.0]);
    let pc2 = topo.add_device(DeviceKind::Pc, [700.0, 260.0]);
    let _ = topo.connect(pc1, "eth0", sw, "ge-0/0/0");
    let _ = topo.connect(pc2, "eth0", sw, "ge-0/0/1");

    configure_pc_v4(&mut topo, pc1, "PC1", "10.0.10.10/24", Some("10.0.10.1"));
    configure_pc_v4(&mut topo, pc2, "PC2", "10.0.20.20/24", Some("10.0.20.1"));
    rename(&mut topo, sw, "SW-Core");
    configure_junos(
        &mut topo,
        sw,
        "SW-Core",
        &[
            "set system host-name SW-Core",
            "set vlans sales vlan-id 10",
            "set vlans sales l3-interface irb.10",
            "set vlans eng vlan-id 20",
            "set vlans eng l3-interface irb.20",
            "set interfaces irb unit 10 family inet address 10.0.10.1/24",
            "set interfaces irb unit 20 family inet address 10.0.20.1/24",
            "set interfaces ge-0/0/0 unit 0 family ethernet-switching interface-mode access",
            "set interfaces ge-0/0/0 unit 0 family ethernet-switching vlan members sales",
            "set interfaces ge-0/0/1 unit 0 family ethernet-switching interface-mode access",
            "set interfaces ge-0/0/1 unit 0 family ethernet-switching vlan members eng",
        ],
    );
    topo.recompute_link_states();
    topo
}

fn build_jncis_ospf() -> Topology {
    let mut topo = Topology::new();
    let pc1 = topo.add_device(DeviceKind::Pc, [90.0, 250.0]);
    let r1 = topo.add_device(DeviceKind::Router, [270.0, 250.0]);
    let r2 = topo.add_device(DeviceKind::Router, [460.0, 170.0]);
    let r3 = topo.add_device(DeviceKind::Router, [650.0, 250.0]);
    let pc2 = topo.add_device(DeviceKind::Pc, [830.0, 250.0]);
    let _ = topo.connect(pc1, "eth0", r1, "ge-0/0/0");
    let _ = topo.connect(r1, "ge-0/0/1", r2, "ge-0/0/0");
    let _ = topo.connect(r2, "ge-0/0/1", r3, "ge-0/0/0");
    let _ = topo.connect(r3, "ge-0/0/1", pc2, "eth0");

    configure_pc_v4(&mut topo, pc1, "PC1", "10.1.0.10/24", Some("10.1.0.1"));
    configure_pc_v4(&mut topo, pc2, "PC2", "10.3.0.20/24", Some("10.3.0.1"));
    rename(&mut topo, r1, "R1");
    rename(&mut topo, r2, "R2");
    rename(&mut topo, r3, "R3");

    configure_junos(
        &mut topo,
        r1,
        "R1",
        &[
            "set system host-name R1",
            "set routing-options router-id 1.1.1.1",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.1.0.1/24",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.12.0.1/30",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/0",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/1",
        ],
    );
    configure_junos(
        &mut topo,
        r2,
        "R2",
        &[
            "set system host-name R2",
            "set routing-options router-id 2.2.2.2",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.12.0.2/30",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.23.0.1/30",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/0",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/1",
        ],
    );
    configure_junos(
        &mut topo,
        r3,
        "R3",
        &[
            "set system host-name R3",
            "set routing-options router-id 3.3.3.3",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.23.0.2/30",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.3.0.1/24",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/0",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/1",
        ],
    );
    topo.recompute_link_states();
    topo
}

fn build_jncis_rstp_lacp() -> Topology {
    let mut topo = Topology::new();
    let pc1 = topo.add_device(DeviceKind::Pc, [120.0, 220.0]);
    let sw1 = topo.add_device(DeviceKind::L2Switch, [340.0, 150.0]);
    let sw2 = topo.add_device(DeviceKind::L2Switch, [560.0, 150.0]);
    let sw3 = topo.add_device(DeviceKind::L2Switch, [450.0, 340.0]);
    let pc2 = topo.add_device(DeviceKind::Pc, [740.0, 340.0]);
    let _ = topo.connect(pc1, "eth0", sw1, "ge-0/0/0");
    // 2-link LACP ae0 between SW1 and SW2
    let _ = topo.connect(sw1, "ge-0/0/1", sw2, "ge-0/0/1");
    let _ = topo.connect(sw1, "ge-0/0/2", sw2, "ge-0/0/2");
    // Ring closing links to SW3
    let _ = topo.connect(sw1, "ge-0/0/3", sw3, "ge-0/0/1");
    let _ = topo.connect(sw2, "ge-0/0/3", sw3, "ge-0/0/2");
    let _ = topo.connect(sw3, "ge-0/0/0", pc2, "eth0");

    configure_pc_v4(&mut topo, pc1, "PC1", "10.10.10.10/24", None);
    configure_pc_v4(&mut topo, pc2, "PC2", "10.10.10.20/24", None);
    rename(&mut topo, sw1, "SW1");
    rename(&mut topo, sw2, "SW2");
    rename(&mut topo, sw3, "SW3");

    configure_junos(
        &mut topo,
        sw1,
        "SW1",
        &[
            "set system host-name SW1",
            "set chassis aggregated-devices ethernet device-count 1",
            "set protocols rstp bridge-priority 4k",
            "set interfaces ge-0/0/1 ether-options 802.3ad ae0",
            "set interfaces ge-0/0/2 ether-options 802.3ad ae0",
            "set interfaces ae0 unit 0 family ethernet-switching interface-mode trunk",
            "set interfaces ae0 unit 0 family ethernet-switching vlan members all",
            "set interfaces ge-0/0/3 unit 0 family ethernet-switching interface-mode trunk",
            "set interfaces ge-0/0/3 unit 0 family ethernet-switching vlan members all",
        ],
    );
    configure_junos(
        &mut topo,
        sw2,
        "SW2",
        &[
            "set system host-name SW2",
            "set chassis aggregated-devices ethernet device-count 1",
            "set protocols rstp bridge-priority 8k",
            "set interfaces ge-0/0/1 ether-options 802.3ad ae0",
            "set interfaces ge-0/0/2 ether-options 802.3ad ae0",
            "set interfaces ae0 unit 0 family ethernet-switching interface-mode trunk",
            "set interfaces ae0 unit 0 family ethernet-switching vlan members all",
            "set interfaces ge-0/0/3 unit 0 family ethernet-switching interface-mode trunk",
            "set interfaces ge-0/0/3 unit 0 family ethernet-switching vlan members all",
        ],
    );
    configure_junos(
        &mut topo,
        sw3,
        "SW3",
        &[
            "set system host-name SW3",
            "set protocols rstp bridge-priority 32k",
            "set interfaces ge-0/0/1 unit 0 family ethernet-switching interface-mode trunk",
            "set interfaces ge-0/0/1 unit 0 family ethernet-switching vlan members all",
            "set interfaces ge-0/0/2 unit 0 family ethernet-switching interface-mode trunk",
            "set interfaces ge-0/0/2 unit 0 family ethernet-switching vlan members all",
        ],
    );
    topo.recompute_link_states();
    topo
}

fn build_jncis_bgp_policy() -> Topology {
    let mut topo = Topology::new();
    let r1 = topo.add_device(DeviceKind::Router, [180.0, 240.0]);
    let rr = topo.add_device(DeviceKind::Router, [390.0, 170.0]);
    let r2 = topo.add_device(DeviceKind::Router, [600.0, 240.0]);
    let r3 = topo.add_device(DeviceKind::Router, [800.0, 240.0]);
    let _ = topo.connect(r1, "ge-0/0/0", rr, "ge-0/0/0");
    let _ = topo.connect(rr, "ge-0/0/1", r2, "ge-0/0/0");
    let _ = topo.connect(r2, "ge-0/0/1", r3, "ge-0/0/0");

    rename(&mut topo, r1, "R1");
    rename(&mut topo, rr, "RR");
    rename(&mut topo, r2, "R2-ASBR");
    rename(&mut topo, r3, "R3-EXT");

    configure_junos(
        &mut topo,
        r1,
        "R1",
        &[
            "set routing-options router-id 1.1.1.1",
            "set routing-options autonomous-system 65001",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.12.1/30",
            "set interfaces lo0 unit 0 family inet address 10.101.0.1/24",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/0",
            "set protocols ospf area 0.0.0.0 interface lo0",
            "set protocols bgp group ibgp type internal",
            "set protocols bgp group ibgp neighbor 10.0.12.2",
        ],
    );
    configure_junos(
        &mut topo,
        rr,
        "RR",
        &[
            "set routing-options router-id 2.2.2.2",
            "set routing-options autonomous-system 65001",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.12.2/30",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.0.23.1/30",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/0",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/1",
            "set protocols bgp group ibgp type internal",
            "set protocols bgp group ibgp cluster 2.2.2.2",
            "set protocols bgp group ibgp neighbor 10.0.12.1",
            "set protocols bgp group ibgp neighbor 10.0.23.2",
        ],
    );
    configure_junos(
        &mut topo,
        r2,
        "R2-ASBR",
        &[
            "set routing-options router-id 3.3.3.3",
            "set routing-options autonomous-system 65001",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.23.2/30",
            "set interfaces ge-0/0/1 unit 0 family inet address 172.16.34.1/30",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/0",
            "set policy-options policy-statement nhs then next-hop self",
            "set policy-options policy-statement nhs then accept",
            "set policy-options policy-statement exp-ospf from protocol ospf",
            "set policy-options policy-statement exp-ospf then accept",
            "set protocols bgp group ibgp type internal",
            "set protocols bgp group ibgp export nhs",
            "set protocols bgp group ibgp neighbor 10.0.23.1",
            "set protocols bgp group ebgp type external",
            "set protocols bgp group ebgp peer-as 65002",
            "set protocols bgp group ebgp export exp-ospf",
            "set protocols bgp group ebgp neighbor 172.16.34.2",
        ],
    );
    configure_junos(
        &mut topo,
        r3,
        "R3-EXT",
        &[
            "set routing-options router-id 4.4.4.4",
            "set routing-options autonomous-system 65002",
            "set interfaces ge-0/0/0 unit 0 family inet address 172.16.34.2/30",
            "set interfaces lo0 unit 0 family inet address 198.51.100.1/24",
            "set policy-options policy-statement exp-direct from protocol direct",
            "set policy-options policy-statement exp-direct then accept",
            "set protocols bgp group ebgp type external",
            "set protocols bgp group ebgp peer-as 65001",
            "set protocols bgp group ebgp export exp-direct",
            "set protocols bgp group ebgp neighbor 172.16.34.1",
        ],
    );
    topo.recompute_link_states();
    topo
}

fn build_jncis_vrrp_nat() -> Topology {
    let mut topo = Topology::new();
    let pc1 = topo.add_device(DeviceKind::Pc, [120.0, 260.0]);
    let sw = topo.add_device(DeviceKind::L2Switch, [290.0, 260.0]);
    let r1 = topo.add_device(DeviceKind::Router, [490.0, 170.0]);
    let r2 = topo.add_device(DeviceKind::Router, [490.0, 350.0]);
    let isp = topo.add_device(DeviceKind::Pc, [710.0, 170.0]);
    let _ = topo.connect(pc1, "eth0", sw, "ge-0/0/0");
    let _ = topo.connect(sw, "ge-0/0/1", r1, "ge-0/0/0");
    let _ = topo.connect(sw, "ge-0/0/2", r2, "ge-0/0/0");
    let _ = topo.connect(r1, "ge-0/0/1", isp, "eth0");

    configure_pc_v4(&mut topo, pc1, "PC1", "192.168.10.10/24", Some("192.168.10.1"));
    configure_pc_v4(&mut topo, isp, "ISP-Srv", "203.0.113.2/24", Some("203.0.113.1"));
    rename(&mut topo, sw, "SW-LAN");
    rename(&mut topo, r1, "R1-GW");
    rename(&mut topo, r2, "R2-GW");

    configure_junos(
        &mut topo,
        r1,
        "R1-GW",
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 192.168.10.2/24 vrrp-group 10 virtual-address 192.168.10.1",
            "set interfaces ge-0/0/0 unit 0 family inet address 192.168.10.2/24 vrrp-group 10 priority 200",
            "set interfaces ge-0/0/1 unit 0 family inet address 203.0.113.1/24",
            "set security nat source rule-set lan-out rule pat match source-address 192.168.10.0/24",
            "set security nat source rule-set lan-out rule pat then source-nat interface",
        ],
    );
    configure_junos(
        &mut topo,
        r2,
        "R2-GW",
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 192.168.10.3/24 vrrp-group 10 virtual-address 192.168.10.1",
            "set interfaces ge-0/0/0 unit 0 family inet address 192.168.10.3/24 vrrp-group 10 priority 100",
        ],
    );
    topo.recompute_link_states();
    topo
}

fn build_jncis_mpls_l3vpn() -> Topology {
    let mut topo = Topology::new();
    let ce1 = topo.add_device(DeviceKind::Router, [100.0, 240.0]);
    let pe1 = topo.add_device(DeviceKind::Router, [280.0, 240.0]);
    let p1 = topo.add_device(DeviceKind::Router, [480.0, 240.0]);
    let pe2 = topo.add_device(DeviceKind::Router, [680.0, 240.0]);
    let ce2 = topo.add_device(DeviceKind::Router, [860.0, 240.0]);
    let _ = topo.connect(ce1, "ge-0/0/0", pe1, "ge-0/0/0");
    let _ = topo.connect(pe1, "ge-0/0/1", p1, "ge-0/0/0");
    let _ = topo.connect(p1, "ge-0/0/1", pe2, "ge-0/0/1");
    let _ = topo.connect(pe2, "ge-0/0/0", ce2, "ge-0/0/0");

    rename(&mut topo, ce1, "CE1");
    rename(&mut topo, pe1, "PE1");
    rename(&mut topo, p1, "P1");
    rename(&mut topo, pe2, "PE2");
    rename(&mut topo, ce2, "CE2");

    configure_junos(
        &mut topo,
        ce1,
        "CE1",
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 172.16.1.2/30",
            "set routing-options static route 172.16.2.0/30 next-hop 172.16.1.1",
        ],
    );
    configure_junos(
        &mut topo,
        pe1,
        "PE1",
        &[
            "set routing-options router-id 10.255.0.1",
            "set routing-options autonomous-system 65000",
            "set interfaces ge-0/0/0 unit 0 family inet address 172.16.1.1/30",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.1.12.1/30",
            "set interfaces lo0 unit 0 family inet address 10.255.0.1/32",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/1",
            "set protocols ospf area 0.0.0.0 interface lo0",
            "set protocols mpls interface ge-0/0/1",
            "set protocols ldp interface ge-0/0/1",
            "set protocols bgp group mp-ibgp type internal",
            "set protocols bgp group mp-ibgp neighbor 10.255.0.3",
            "set routing-instances cust-a instance-type vrf",
            "set routing-instances cust-a interface ge-0/0/0",
            "set routing-instances cust-a route-distinguisher 65000:100",
            "set routing-instances cust-a vrf-target target:65000:100",
        ],
    );
    configure_junos(
        &mut topo,
        p1,
        "P1",
        &[
            "set routing-options router-id 10.255.0.2",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.1.12.2/30",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.1.23.1/30",
            "set interfaces lo0 unit 0 family inet address 10.255.0.2/32",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/0",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/1",
            "set protocols ospf area 0.0.0.0 interface lo0",
            "set protocols mpls interface ge-0/0/0",
            "set protocols mpls interface ge-0/0/1",
            "set protocols ldp interface ge-0/0/0",
            "set protocols ldp interface ge-0/0/1",
        ],
    );
    configure_junos(
        &mut topo,
        pe2,
        "PE2",
        &[
            "set routing-options router-id 10.255.0.3",
            "set routing-options autonomous-system 65000",
            "set interfaces ge-0/0/0 unit 0 family inet address 172.16.2.1/30",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.1.23.2/30",
            "set interfaces lo0 unit 0 family inet address 10.255.0.3/32",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/1",
            "set protocols ospf area 0.0.0.0 interface lo0",
            "set protocols mpls interface ge-0/0/1",
            "set protocols ldp interface ge-0/0/1",
            "set protocols bgp group mp-ibgp type internal",
            "set protocols bgp group mp-ibgp neighbor 10.255.0.1",
            "set routing-instances cust-a instance-type vrf",
            "set routing-instances cust-a interface ge-0/0/0",
            "set routing-instances cust-a route-distinguisher 65000:100",
            "set routing-instances cust-a vrf-target target:65000:100",
        ],
    );
    configure_junos(
        &mut topo,
        ce2,
        "CE2",
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 172.16.2.2/30",
            "set routing-options static route 172.16.1.0/30 next-hop 172.16.2.1",
        ],
    );
    topo.recompute_link_states();
    topo
}

fn build_jncia_ipv6_fw_sec() -> Topology {
    let mut topo = Topology::new();
    let pc1 = topo.add_device(DeviceKind::Pc, [140.0, 260.0]);
    let sw1 = topo.add_device(DeviceKind::L2Switch, [340.0, 260.0]);
    let r1 = topo.add_device(DeviceKind::Router, [540.0, 260.0]);
    let srv = topo.add_device(DeviceKind::Pc, [760.0, 260.0]);
    let _ = topo.connect(pc1, "eth0", sw1, "ge-0/0/0");
    let _ = topo.connect(sw1, "ge-0/0/1", r1, "ge-0/0/0");
    let _ = topo.connect(r1, "ge-0/0/1", srv, "eth0");

    rename(&mut topo, pc1, "PC1");
    rename(&mut topo, sw1, "SW1");
    rename(&mut topo, r1, "R1");
    if let Some(d) = topo.devices.get_mut(&pc1) {
        if let Some(h) = &mut d.host {
            h.dot1x_enabled = true;
            h.dot1x_user = "alice".into();
        }
    }
    if let Some(d) = topo.devices.get_mut(&srv) {
        d.name = "Server1".into();
        if let Some(h) = &mut d.host {
            h.eth0_ipv6 = "2001:db8:20::10/64".parse::<Ipv6Cidr>().ok();
            h.ipv6_gateway = "2001:db8:20::1".parse().ok();
        }
        HostState::apply_to_device_interfaces(d);
    }

    configure_junos(
        &mut topo,
        sw1,
        "SW1",
        &["set protocols dot1x authenticator interface ge-0/0/0"],
    );
    configure_junos(
        &mut topo,
        r1,
        "R1",
        &[
            "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:10::1/64",
            "set interfaces ge-0/0/1 unit 0 family inet6 address 2001:db8:20::1/64",
            "set firewall family inet6 filter re-protect term allow-icmp from protocol icmpv6",
            "set firewall family inet6 filter re-protect term allow-icmp then count icmp-cnt",
            "set firewall family inet6 filter re-protect term allow-icmp then accept",
            "set firewall family inet6 filter re-protect term allow-all then accept",
            "set interfaces lo0 unit 0 family inet6 filter input re-protect",
        ],
    );
    topo.recompute_link_states();
    topo
}

pub fn verify_lab(id: &str, topo: &mut Topology, engine: &mut SimEngine) -> LabVerificationReport {
    let mut checks = Vec::new();
    match id {
        "jncia-vlan-svi" => {
            let pc1 = find_dev(topo, "PC1");
            let sw = find_dev(topo, "SW-Core");
            let svi_ok = sw.and_then(|s| topo.devices.get(&s)).is_some_and(|d| {
                d.vlans.get(&10).and_then(|v| v.l3_interface.as_deref()) == Some("irb.10")
                    && d.vlans.get(&20).and_then(|v| v.l3_interface.as_deref()) == Some("irb.20")
            });
            checks.push(LabCheckResult {
                name: "SVI VLAN bindings".into(),
                passed: svi_ok,
                detail: if svi_ok { "irb.10 & irb.20 bound to VLANs 10 & 20".into() } else { "SVI binding missing".into() },
            });
            let ping_ok = pc1.is_some_and(|p| engine.run_ping(topo, p, "10.0.20.20".parse().unwrap(), 2).received == 2);
            checks.push(LabCheckResult {
                name: "Inter-VLAN ping PC1 -> PC2".into(),
                passed: ping_ok,
                detail: if ping_ok { "2/2 replies received".into() } else { "Ping failed".into() },
            });
        }
        "jncis-ospf" => {
            let r2_full = find_dev(topo, "R2")
                .and_then(|id| topo.devices.get(&id))
                .is_some_and(|d| {
                    d.ospf_neighbors
                        .iter()
                        .filter(|n| n.state.eq_ignore_ascii_case("Full"))
                        .count()
                        >= 2
                });
            checks.push(LabCheckResult {
                name: "OSPF FULL adjacencies on R2".into(),
                passed: r2_full,
                detail: if r2_full { "R2 sees >=2 FULL OSPF neighbors".into() } else { "Missing OSPF FULL neighbors".into() },
            });
            let ping_ok = find_dev(topo, "PC1").is_some_and(|p| {
                engine.run_ping(topo, p, "10.3.0.20".parse().unwrap(), 2).received == 2
            });
            checks.push(LabCheckResult {
                name: "End-to-end ping PC1 -> PC2".into(),
                passed: ping_ok,
                detail: if ping_ok { "2/2 replies via OSPF".into() } else { "OSPF ping failed".into() },
            });
        }
        "jncis-rstp-lacp" => {
            let lag_ok = find_dev(topo, "SW1").and_then(|id| topo.devices.get(&id)).is_some_and(|d| {
                d.lag_members.get("ge-0/0/1").map(String::as_str) == Some("ae0")
                    && d.lag_members.get("ge-0/0/2").map(String::as_str) == Some("ae0")
            });
            checks.push(LabCheckResult {
                name: "LACP ae0 bundle on SW1".into(),
                passed: lag_ok,
                detail: if lag_ok { "ge-0/0/1 & ge-0/0/2 aggregated into ae0".into() } else { "ae0 members incomplete".into() },
            });
            let stp_blk = topo
                .devices
                .values()
                .any(|d| d.stp_ports.values().any(|s| s.state == StpState::Blocking));
            checks.push(LabCheckResult {
                name: "RSTP alternate port blocked".into(),
                passed: stp_blk,
                detail: if stp_blk { "Redundant ring port in ALTN/BLK state".into() } else { "No blocked ring port found".into() },
            });
            let ping_ok = find_dev(topo, "PC1").is_some_and(|p| {
                engine.run_ping(topo, p, "10.10.10.20".parse().unwrap(), 2).received == 2
            });
            checks.push(LabCheckResult {
                name: "Loop-free PC1 -> PC2 ping".into(),
                passed: ping_ok,
                detail: if ping_ok { "2/2 replies without loop".into() } else { "Ping failed".into() },
            });
        }
        "jncis-bgp-policy" => {
            let rr_est = find_dev(topo, "RR").and_then(|id| topo.devices.get(&id)).is_some_and(|d| {
                d.bgp_peers.iter().filter(|p| p.established && p.cluster_id.is_some()).count() >= 2
            });
            checks.push(LabCheckResult {
                name: "Route Reflector IBGP sessions".into(),
                passed: rr_est,
                detail: if rr_est { "RR established with >=2 IBGP clients".into() } else { "RR BGP incomplete".into() },
            });
            let ping_ok = find_dev(topo, "R1").is_some_and(|r| {
                engine.run_ping(topo, r, "198.51.100.1".parse().unwrap(), 2).received == 2
            });
            checks.push(LabCheckResult {
                name: "AS 65001 R1 -> AS 65002 198.51.100.1".into(),
                passed: ping_ok,
                detail: if ping_ok { "2/2 replies via BGP + next-hop self".into() } else { "BGP end-to-end ping failed".into() },
            });
        }
        "jncis-vrrp-nat" => {
            let master_ok = find_dev(topo, "R1-GW").and_then(|id| topo.devices.get(&id)).is_some_and(|d| {
                d.vrrp_groups.iter().any(|v| v.is_master && v.virtual_ip == "192.168.10.1".parse::<std::net::Ipv4Addr>().unwrap())
            });
            checks.push(LabCheckResult {
                name: "R1-GW elected VRRP Master".into(),
                passed: master_ok,
                detail: if master_ok { "R1-GW active Master for 192.168.10.1".into() } else { "VRRP master election failed".into() },
            });
            let ping_ok = find_dev(topo, "PC1").is_some_and(|p| {
                engine.run_ping(topo, p, "203.0.113.2".parse().unwrap(), 2).received == 2
            });
            let nat_ok = find_dev(topo, "R1-GW").and_then(|id| topo.devices.get(&id)).is_some_and(|d| !d.nat_sessions.is_empty());
            checks.push(LabCheckResult {
                name: "PC1 -> ISP-Srv via Source NAT".into(),
                passed: ping_ok && nat_ok,
                detail: if ping_ok && nat_ok { "2/2 replies + NAT session recorded".into() } else { "Source NAT reachability failed".into() },
            });
        }
        "jncis-mpls-l3vpn" => {
            let p1_lfib = find_dev(topo, "P1").and_then(|id| topo.devices.get(&id)).is_some_and(|d| !d.mpls_lfib.is_empty());
            checks.push(LabCheckResult {
                name: "P1 LDP/MPLS LFIB populated".into(),
                passed: p1_lfib,
                detail: if p1_lfib { "P1 LFIB entries ready".into() } else { "Empty LFIB".into() },
            });
            let ping_ok = find_dev(topo, "CE1").is_some_and(|c| {
                engine.run_ping(topo, c, "172.16.2.2".parse().unwrap(), 2).received == 2
            });
            let has_mpls = engine.trace_log.iter().any(|r| !r.inbound_frame.mpls_labels.is_empty());
            checks.push(LabCheckResult {
                name: "CE1 -> CE2 L3VPN over MPLS core".into(),
                passed: ping_ok && has_mpls,
                detail: if ping_ok && has_mpls { "2/2 replies + MPLS labels observed in trace".into() } else { "L3VPN MPLS check failed".into() },
            });
        }
        "jncia-ipv6-fw-sec" => {
            let dot1x_ok = find_dev(topo, "PC1")
                .is_some_and(|p| engine.authenticate_dot1x(topo, p).is_ok());
            checks.push(LabCheckResult {
                name: "802.1X EAPoL authentication".into(),
                passed: dot1x_ok,
                detail: if dot1x_ok { "PC1 authenticated via EAP-Success".into() } else { "802.1X auth failed".into() },
            });
            let slaac_ok = find_dev(topo, "PC1")
                .is_some_and(|p| engine.run_ipv6_slaac_or_dhcpv6(topo, p).is_ok());
            checks.push(LabCheckResult {
                name: "IPv6 SLAAC RS/RA prefix assignment".into(),
                passed: slaac_ok,
                detail: if slaac_ok { "Obtained 2001:db8:10::/64 via RA".into() } else { "SLAAC RA failed".into() },
            });
            let ping_ok = find_dev(topo, "PC1").is_some_and(|p| {
                engine.run_ping_v6(topo, p, "2001:db8:20::10".parse::<Ipv6Addr>().unwrap(), 2).received == 2
            });
            checks.push(LabCheckResult {
                name: "IPv6 ping PC1 -> Server1".into(),
                passed: ping_ok,
                detail: if ping_ok { "2/2 IPv6 Echo Replies".into() } else { "IPv6 ping failed".into() },
            });
        }
        _ => {}
    }
    LabVerificationReport {
        lab_id: id.to_string(),
        checks,
    }
}
