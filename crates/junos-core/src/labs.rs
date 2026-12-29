use crate::engine::{HttpProbeResult, SimEngine};
use crate::host::HostState;
use crate::junos::{execute_cli_line, CliSession};
use crate::model::{DeviceId, DeviceKind, Ipv4Cidr, Ipv6Cidr, Topology};
use crate::protocols::types::{MplsAction, RoutingProtocol, StpState};
use crate::wireless::{scan_visible_ssids, sync_ap_adoptions, AcStyle, WirelessSecurity};
use std::net::{Ipv4Addr, Ipv6Addr};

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
            summary: "Triangular L2 ring with root bridge election (4k), ALTN/BLK port, and 2-link LACP active ae0.",
            objectives: &[
                "Root Bridge SW1 (priority 4k) bundles ge-0/0/1+ge-0/0/2 into LACP active ae0 toward SW2",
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
                "R2-ASBR next-hop-self policy matches strictly `from protocol bgp`",
                "AS 65001 hosts reach AS 65002 prefix via reflected BGP + next-hop self",
            ],
        },
        LabSpec {
            id: "jncis-vrrp-nat",
            track: "JNCIS-ENT",
            title: "SRX VRRP Gateway Redundancy & Source NAT PAT",
            difficulty: "Intermediate",
            summary: "Dual SRX300 gateways R1-GW (prio 200 Master) & R2-GW (prio 100 Backup) sharing VIP 192.168.10.1 + dual uplinks & Source NAT.",
            objectives: &[
                "R1-GW (SRX300) holds VRRP Master role for 192.168.10.1 with backup R2-GW (SRX300) uplink ready",
                "PC1 pings ISP-Srv (203.0.113.2) through VRRP VIP with SRX policy & Source NAT translation",
            ],
        },
        LabSpec {
            id: "jncis-mpls-l3vpn",
            track: "JNCIS-SP",
            title: "MPLS / LDP Core & MP-BGP L3VPN VRF",
            difficulty: "Advanced",
            summary: "PE1 - P1 - P2 - PE2 MPLS LDP core with family mpls + MP-BGP inet-vpn carrying VRF 'cust-a' (RD 65000:100, target:65000:100).",
            objectives: &[
                "Core P1 LFIB swaps LDP transport labels toward P2 while P2 performs PHP",
                "VRF cust-a ping succeeds between 172.16.1.2 and 172.16.2.2 with MPLS labels in fresh Packet Trace",
            ],
        },
        LabSpec {
            id: "jncia-ipv6-fw-sec",
            track: "Security",
            title: "Enterprise Security: 802.1X, IPv6 SLAAC, NDP & lo0 Filter",
            difficulty: "Advanced",
            summary: "PC1 authenticates 802.1X EAPoL on SW1, obtains IPv6 prefix via Router Advertisement, resolves NDP NS/NA, and hits R1 lo0 inet6 filter.",
            objectives: &[
                "PC1 is authenticated via 802.1X EAPoL on SW1 ge-0/0/0",
                "R1 advertises 2001:db8:10::/64 RA and PC1 holds a 2001:db8:10::/64 SLAAC address",
                "PC1 pings R1 & Server1 (2001:db8:20::10) via real NDP NS/NA with lo0 next-header icmpv6 counter hit",
            ],
        },
        LabSpec {
            id: "jncia-sec-srx-zones-nat",
            track: "JNCIA-SEC",
            title: "SRX300 Security Zones, Policies & NAT Suite",
            difficulty: "Intermediate",
            summary: "Three-zone SRX300 (trust/dmz/untrust) enforcing Default Deny, Source NAT PAT, Destination NAT, and explicit Proxy-ARP.",
            objectives: &[
                "PC-Trust reaches PC-Untrust via Source NAT interface PAT and stateful flow session",
                "PC-Untrust reaches Web-DMZ via Destination NAT VIP 203.0.113.80:80 with explicit Proxy-ARP",
                "Unauthorized untrust -> dmz ICMP is blocked by SRX Default Deny",
            ],
        },
        LabSpec {
            id: "jncis-sec-ipsec-vpn",
            track: "JNCIS-SEC",
            title: "SRX300 Route-Based IPsec VPN (IKEv2 / st0.0)",
            difficulty: "Advanced",
            summary: "Site-to-site IKEv2 route-based IPsec VPN between SRX-HQ and SRX-Branch with host-inbound IKE, st0.0 tunnel routing, and ESP inspection.",
            objectives: &[
                "SRX-HQ and SRX-Branch establish IKEv2 + IPsec SAs with st0.0 link UP",
                "PC-HQ (10.100.1.10) pings PC-Branch (10.200.1.10) encrypted across st0.0 with ESP header in Packet Trace",
            ],
        },
        LabSpec {
            id: "jncia-mist-wireless",
            track: "JNCIA-MistAI",
            title: "MistAI Cloud Wireless Campus & Multi-VLAN SSID",
            difficulty: "Intermediate",
            summary: "Mist Cloud AC adopts Mist-AP1 over an EX ELS L3 Switch, broadcasting Corp-WiFi (VLAN 20) with L3 routing to App-Srv (VLAN 40).",
            objectives: &[
                "Mist-AP1 is adopted by Mist-Cloud (CAPWAP) and broadcasts Corp-WiFi (VLAN 20)",
                "WiFi-Client reaches App-Srv (10.50.40.10) via ICMP and HTTP across VLAN 20 -> irb.20/irb.40 -> VLAN 40",
            ],
        },
    ]
}

fn configure_junos(topo: &mut Topology, dev: DeviceId, name: &str, cmds: &[&str]) {
    let mut engine = SimEngine::new();
    let mut sess = CliSession::default();
    let enter = execute_cli_line(topo, &mut engine, dev, &mut sess, "configure");
    assert!(
        !enter.is_error,
        "Lab builder '{name}': 'configure' failed: {}",
        enter.text
    );
    let host_cmd = format!("set system host-name {name}");
    let host_out = execute_cli_line(topo, &mut engine, dev, &mut sess, &host_cmd);
    assert!(
        !host_out.is_error,
        "Lab builder '{name}': '{host_cmd}' failed: {}",
        host_out.text
    );
    for cmd in cmds {
        let out = execute_cli_line(topo, &mut engine, dev, &mut sess, cmd);
        assert!(
            !out.is_error,
            "Lab builder '{name}': command '{cmd}' failed: {}",
            out.text
        );
    }
    let commit = execute_cli_line(topo, &mut engine, dev, &mut sess, "commit");
    assert!(
        !commit.is_error,
        "Lab builder '{name}': 'commit' failed: {}",
        commit.text
    );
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
        "jncia-sec-srx-zones-nat" => Some(build_jncia_sec_srx_zones_nat()),
        "jncis-sec-ipsec-vpn" => Some(build_jncis_sec_ipsec_vpn()),
        "jncia-mist-wireless" => Some(build_jncia_mist_wireless()),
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
    // 2-link LACP active ae0 between SW1 and SW2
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
            "set chassis aggregated-devices ethernet device-count 1",
            "set protocols rstp bridge-priority 4k",
            "set interfaces ge-0/0/1 ether-options 802.3ad ae0",
            "set interfaces ge-0/0/2 ether-options 802.3ad ae0",
            "set interfaces ae0 aggregated-ether-options lacp active",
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
            "set chassis aggregated-devices ethernet device-count 1",
            "set protocols rstp bridge-priority 8k",
            "set interfaces ge-0/0/1 ether-options 802.3ad ae0",
            "set interfaces ge-0/0/2 ether-options 802.3ad ae0",
            "set interfaces ae0 aggregated-ether-options lacp active",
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
            // Authentic Junos next-hop-self policy: strictly matches `from protocol bgp` so OSPF/direct routes never leak into iBGP
            "set policy-options policy-statement nhs term bgp-nhs from protocol bgp",
            "set policy-options policy-statement nhs term bgp-nhs then next-hop self",
            "set policy-options policy-statement nhs term bgp-nhs then accept",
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
    let pc1 = topo.add_device(DeviceKind::Pc, [100.0, 260.0]);
    let sw_lan = topo.add_device(DeviceKind::L2Switch, [260.0, 260.0]);
    let r1 = topo.add_device(DeviceKind::Srx, [460.0, 170.0]);
    let r2 = topo.add_device(DeviceKind::Srx, [460.0, 350.0]);
    let sw_isp = topo.add_device(DeviceKind::L2Switch, [640.0, 260.0]);
    let isp = topo.add_device(DeviceKind::Pc, [820.0, 260.0]);
    let _ = topo.connect(pc1, "eth0", sw_lan, "ge-0/0/0");
    let _ = topo.connect(sw_lan, "ge-0/0/1", r1, "ge-0/0/0");
    let _ = topo.connect(sw_lan, "ge-0/0/2", r2, "ge-0/0/0");
    let _ = topo.connect(r1, "ge-0/0/1", sw_isp, "ge-0/0/0");
    let _ = topo.connect(r2, "ge-0/0/1", sw_isp, "ge-0/0/1");
    let _ = topo.connect(sw_isp, "ge-0/0/2", isp, "eth0");

    configure_pc_v4(&mut topo, pc1, "PC1", "192.168.10.10/24", Some("192.168.10.1"));
    configure_pc_v4(&mut topo, isp, "ISP-Srv", "203.0.113.2/24", Some("203.0.113.1"));
    rename(&mut topo, sw_lan, "SW-LAN");
    rename(&mut topo, sw_isp, "SW-ISP");
    rename(&mut topo, r1, "R1-GW");
    rename(&mut topo, r2, "R2-GW");

    configure_junos(
        &mut topo,
        r1,
        "R1-GW",
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 192.168.10.2/24 vrrp-group 10 virtual-address 192.168.10.1",
            "set interfaces ge-0/0/0 unit 0 family inet address 192.168.10.2/24 vrrp-group 10 priority 200",
            "set interfaces ge-0/0/0 unit 0 family inet address 192.168.10.2/24 vrrp-group 10 accept-data",
            "set interfaces ge-0/0/1 unit 0 family inet address 203.0.113.1/24",
            "set security zones security-zone trust interfaces ge-0/0/0.0 host-inbound-traffic system-services ping",
            "set security zones security-zone trust interfaces ge-0/0/0.0 host-inbound-traffic protocols vrrp",
            "set security zones security-zone untrust interfaces ge-0/0/1.0 host-inbound-traffic system-services ping",
            "set security policies from-zone trust to-zone untrust policy allow-lan-out match source-address any destination-address any application any",
            "set security policies from-zone trust to-zone untrust policy allow-lan-out then permit",
            "set security nat source rule-set lan-out from zone trust",
            "set security nat source rule-set lan-out to zone untrust",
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
            "set interfaces ge-0/0/0 unit 0 family inet address 192.168.10.3/24 vrrp-group 10 accept-data",
            "set interfaces ge-0/0/1 unit 0 family inet address 203.0.113.3/24",
            "set security zones security-zone trust interfaces ge-0/0/0.0 host-inbound-traffic system-services ping",
            "set security zones security-zone trust interfaces ge-0/0/0.0 host-inbound-traffic protocols vrrp",
            "set security zones security-zone untrust interfaces ge-0/0/1.0 host-inbound-traffic system-services ping",
            "set security policies from-zone trust to-zone untrust policy allow-lan-out match source-address any destination-address any application any",
            "set security policies from-zone trust to-zone untrust policy allow-lan-out then permit",
            "set security nat source rule-set lan-out from zone trust",
            "set security nat source rule-set lan-out to zone untrust",
            "set security nat source rule-set lan-out rule pat match source-address 192.168.10.0/24",
            "set security nat source rule-set lan-out rule pat then source-nat interface",
        ],
    );
    topo.recompute_link_states();
    topo
}

fn build_jncis_mpls_l3vpn() -> Topology {
    let mut topo = Topology::new();
    let ce1 = topo.add_device(DeviceKind::Router, [80.0, 240.0]);
    let pe1 = topo.add_device(DeviceKind::Router, [230.0, 240.0]);
    let p1 = topo.add_device(DeviceKind::Router, [390.0, 240.0]);
    let p2 = topo.add_device(DeviceKind::Router, [550.0, 240.0]);
    let pe2 = topo.add_device(DeviceKind::Router, [710.0, 240.0]);
    let ce2 = topo.add_device(DeviceKind::Router, [860.0, 240.0]);
    let _ = topo.connect(ce1, "ge-0/0/0", pe1, "ge-0/0/0");
    let _ = topo.connect(pe1, "ge-0/0/1", p1, "ge-0/0/0");
    let _ = topo.connect(p1, "ge-0/0/1", p2, "ge-0/0/0");
    let _ = topo.connect(p2, "ge-0/0/1", pe2, "ge-0/0/1");
    let _ = topo.connect(pe2, "ge-0/0/0", ce2, "ge-0/0/0");

    rename(&mut topo, ce1, "CE1");
    rename(&mut topo, pe1, "PE1");
    rename(&mut topo, p1, "P1");
    rename(&mut topo, p2, "P2");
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
            "set interfaces ge-0/0/1 unit 0 family mpls",
            "set interfaces lo0 unit 0 family inet address 10.255.0.1/32",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/1",
            "set protocols ospf area 0.0.0.0 interface lo0",
            "set protocols mpls interface ge-0/0/1",
            "set protocols ldp interface ge-0/0/1",
            "set protocols bgp group mp-ibgp type internal",
            "set protocols bgp group mp-ibgp local-address 10.255.0.1",
            "set protocols bgp group mp-ibgp family inet-vpn unicast",
            "set protocols bgp group mp-ibgp neighbor 10.255.0.4",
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
            "set interfaces ge-0/0/0 unit 0 family mpls",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.1.23.1/30",
            "set interfaces ge-0/0/1 unit 0 family mpls",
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
        p2,
        "P2",
        &[
            "set routing-options router-id 10.255.0.3",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.1.23.2/30",
            "set interfaces ge-0/0/0 unit 0 family mpls",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.1.34.1/30",
            "set interfaces ge-0/0/1 unit 0 family mpls",
            "set interfaces lo0 unit 0 family inet address 10.255.0.3/32",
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
            "set routing-options router-id 10.255.0.4",
            "set routing-options autonomous-system 65000",
            "set interfaces ge-0/0/0 unit 0 family inet address 172.16.2.1/30",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.1.34.2/30",
            "set interfaces ge-0/0/1 unit 0 family mpls",
            "set interfaces lo0 unit 0 family inet address 10.255.0.4/32",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/1",
            "set protocols ospf area 0.0.0.0 interface lo0",
            "set protocols mpls interface ge-0/0/1",
            "set protocols ldp interface ge-0/0/1",
            "set protocols bgp group mp-ibgp type internal",
            "set protocols bgp group mp-ibgp local-address 10.255.0.4",
            "set protocols bgp group mp-ibgp family inet-vpn unicast",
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
            "set protocols router-advertisement interface ge-0/0/0 prefix 2001:db8:10::/64",
            // Authentic Junos IPv6 syntax: `from next-header icmpv6`
            "set firewall family inet6 filter re-protect term allow-icmp from next-header icmpv6",
            "set firewall family inet6 filter re-protect term allow-icmp then count icmp-cnt",
            "set firewall family inet6 filter re-protect term allow-icmp then accept",
            "set firewall family inet6 filter re-protect term allow-all then accept",
            "set interfaces lo0 unit 0 family inet6 filter input re-protect",
        ],
    );
    topo.recompute_link_states();

    // Bootstrap 802.1X supplicant auth and IPv6 SLAAC during lab build so verify_lab inspects real state instead of mutating it
    let mut boot_engine = SimEngine::new();
    let auth_res = boot_engine.authenticate_dot1x(&mut topo, pc1);
    assert!(
        auth_res.is_ok(),
        "Lab builder 'jncia-ipv6-fw-sec': 802.1X bootstrap failed: {auth_res:?}"
    );
    let slaac_res = boot_engine.run_ipv6_slaac_or_dhcpv6(&mut topo, pc1);
    assert!(
        slaac_res.is_ok(),
        "Lab builder 'jncia-ipv6-fw-sec': IPv6 SLAAC bootstrap failed: {slaac_res:?}"
    );
    topo
}

fn build_jncia_sec_srx_zones_nat() -> Topology {
    let mut topo = Topology::new();
    let pc_trust = topo.add_device(DeviceKind::Pc, [120.0, 180.0]);
    let web_dmz = topo.add_device(DeviceKind::Pc, [420.0, 380.0]);
    let srx = topo.add_device(DeviceKind::Srx, [420.0, 180.0]);
    let pc_untrust = topo.add_device(DeviceKind::Pc, [740.0, 180.0]);

    let _ = topo.connect(pc_trust, "eth0", srx, "ge-0/0/0");
    let _ = topo.connect(web_dmz, "eth0", srx, "ge-0/0/1");
    let _ = topo.connect(srx, "ge-0/0/2", pc_untrust, "eth0");

    configure_pc_v4(
        &mut topo,
        pc_trust,
        "PC-Trust",
        "10.10.1.10/24",
        Some("10.10.1.1"),
    );
    configure_pc_v4(
        &mut topo,
        web_dmz,
        "Web-DMZ",
        "172.16.10.20/24",
        Some("172.16.10.1"),
    );
    if let Some(h) = topo
        .devices
        .get_mut(&web_dmz)
        .and_then(|d| d.host.as_mut())
    {
        h.services.http_enabled = true;
        h.services.http_title = "SRX DMZ Web Portal".into();
    }
    configure_pc_v4(
        &mut topo,
        pc_untrust,
        "PC-Untrust",
        "203.0.113.50/24",
        Some("203.0.113.1"),
    );
    rename(&mut topo, srx, "SRX-Edge");

    configure_junos(
        &mut topo,
        srx,
        "SRX-Edge",
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.10.1.1/24",
            "set interfaces ge-0/0/1 unit 0 family inet address 172.16.10.1/24",
            "set interfaces ge-0/0/2 unit 0 family inet address 203.0.113.1/24",
            "set security zones security-zone trust interfaces ge-0/0/0.0 host-inbound-traffic system-services ping",
            "set security zones security-zone dmz interfaces ge-0/0/1.0 host-inbound-traffic system-services ping",
            "set security zones security-zone untrust interfaces ge-0/0/2.0 host-inbound-traffic system-services ping",
            "set security address-book global address dmz-web 172.16.10.20/32",
            "set security policies default-policy deny-all",
            "set security policies from-zone trust to-zone untrust policy trust-out match source-address any destination-address any application any",
            "set security policies from-zone trust to-zone untrust policy trust-out then permit",
            "set security policies from-zone trust to-zone untrust policy trust-out then count",
            "set security policies from-zone untrust to-zone dmz policy web-in match source-address any destination-address dmz-web application junos-http",
            "set security policies from-zone untrust to-zone dmz policy web-in then permit",
            "set security policies from-zone untrust to-zone dmz policy web-in then count",
            "set security nat source rule-set snat-out from zone trust",
            "set security nat source rule-set snat-out to zone untrust",
            "set security nat source rule-set snat-out rule pat-all match source-address 10.10.1.0/24",
            "set security nat source rule-set snat-out rule pat-all then source-nat interface",
            "set security nat proxy-arp interface ge-0/0/2.0 address 203.0.113.80/32",
            "set security nat destination pool dmz-web-pool address 172.16.10.20/32 port 80",
            "set security nat destination rule-set dnat-in from zone untrust",
            "set security nat destination rule-set dnat-in rule web-vip match destination-address 203.0.113.80/32",
            "set security nat destination rule-set dnat-in rule web-vip match destination-port 80",
            "set security nat destination rule-set dnat-in rule web-vip then destination-nat pool dmz-web-pool",
        ],
    );
    topo.recompute_link_states();
    topo
}

fn build_jncis_sec_ipsec_vpn() -> Topology {
    let mut topo = Topology::new();
    let pc_hq = topo.add_device(DeviceKind::Pc, [100.0, 240.0]);
    let srx_hq = topo.add_device(DeviceKind::Srx, [310.0, 240.0]);
    let srx_br = topo.add_device(DeviceKind::Srx, [570.0, 240.0]);
    let pc_br = topo.add_device(DeviceKind::Pc, [780.0, 240.0]);

    let _ = topo.connect(pc_hq, "eth0", srx_hq, "ge-0/0/0");
    let _ = topo.connect(srx_hq, "ge-0/0/1", srx_br, "ge-0/0/1");
    let _ = topo.connect(srx_br, "ge-0/0/0", pc_br, "eth0");

    configure_pc_v4(
        &mut topo,
        pc_hq,
        "PC-HQ",
        "10.100.1.10/24",
        Some("10.100.1.1"),
    );
    configure_pc_v4(
        &mut topo,
        pc_br,
        "PC-Branch",
        "10.200.1.10/24",
        Some("10.200.1.1"),
    );
    rename(&mut topo, srx_hq, "SRX-HQ");
    rename(&mut topo, srx_br, "SRX-Branch");

    configure_junos(
        &mut topo,
        srx_hq,
        "SRX-HQ",
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.100.1.1/24",
            "set interfaces ge-0/0/1 unit 0 family inet address 198.51.100.1/30",
            "set interfaces st0 unit 0 family inet address 169.254.1.1/30",
            "set routing-options static route 10.200.1.0/24 next-hop st0.0",
            "set security zones security-zone trust interfaces ge-0/0/0.0 host-inbound-traffic system-services ping",
            "set security zones security-zone untrust interfaces ge-0/0/1.0 host-inbound-traffic system-services ike",
            "set security zones security-zone untrust interfaces ge-0/0/1.0 host-inbound-traffic system-services ping",
            "set security zones security-zone vpn interfaces st0.0 host-inbound-traffic system-services ping",
            "set security policies from-zone trust to-zone vpn policy hq-to-br match source-address any destination-address any application any",
            "set security policies from-zone trust to-zone vpn policy hq-to-br then permit",
            "set security policies from-zone vpn to-zone trust policy br-to-hq match source-address any destination-address any application any",
            "set security policies from-zone vpn to-zone trust policy br-to-hq then permit",
            "set security ike proposal ike-p1 authentication-method pre-shared-keys",
            "set security ike proposal ike-p1 dh-group group14",
            "set security ike proposal ike-p1 authentication-algorithm sha-256",
            "set security ike proposal ike-p1 encryption-algorithm aes-256-cbc",
            "set security ike policy ike-pol proposals ike-p1",
            "set security ike policy ike-pol pre-shared-key ascii-text JuniperVPN123!",
            "set security ike gateway gw-branch ike-policy ike-pol",
            "set security ike gateway gw-branch address 198.51.100.2",
            "set security ike gateway gw-branch external-interface ge-0/0/1.0",
            "set security ike gateway gw-branch version v2-only",
            "set security ipsec proposal ipsec-p2 protocol esp",
            "set security ipsec proposal ipsec-p2 authentication-algorithm hmac-sha-256-128",
            "set security ipsec proposal ipsec-p2 encryption-algorithm aes-256-cbc",
            "set security ipsec policy ipsec-pol proposals ipsec-p2",
            "set security ipsec vpn vpn-branch bind-interface st0.0",
            "set security ipsec vpn vpn-branch ike gateway gw-branch",
            "set security ipsec vpn vpn-branch ike ipsec-policy ipsec-pol",
        ],
    );
    configure_junos(
        &mut topo,
        srx_br,
        "SRX-Branch",
        &[
            "set interfaces ge-0/0/0 unit 0 family inet address 10.200.1.1/24",
            "set interfaces ge-0/0/1 unit 0 family inet address 198.51.100.2/30",
            "set interfaces st0 unit 0 family inet address 169.254.1.2/30",
            "set routing-options static route 10.100.1.0/24 next-hop st0.0",
            "set security zones security-zone trust interfaces ge-0/0/0.0 host-inbound-traffic system-services ping",
            "set security zones security-zone untrust interfaces ge-0/0/1.0 host-inbound-traffic system-services ike",
            "set security zones security-zone untrust interfaces ge-0/0/1.0 host-inbound-traffic system-services ping",
            "set security zones security-zone vpn interfaces st0.0 host-inbound-traffic system-services ping",
            "set security policies from-zone trust to-zone vpn policy br-to-hq match source-address any destination-address any application any",
            "set security policies from-zone trust to-zone vpn policy br-to-hq then permit",
            "set security policies from-zone vpn to-zone trust policy hq-to-br match source-address any destination-address any application any",
            "set security policies from-zone vpn to-zone trust policy hq-to-br then permit",
            "set security ike proposal ike-p1 authentication-method pre-shared-keys",
            "set security ike proposal ike-p1 dh-group group14",
            "set security ike proposal ike-p1 authentication-algorithm sha-256",
            "set security ike proposal ike-p1 encryption-algorithm aes-256-cbc",
            "set security ike policy ike-pol proposals ike-p1",
            "set security ike policy ike-pol pre-shared-key ascii-text JuniperVPN123!",
            "set security ike gateway gw-hq ike-policy ike-pol",
            "set security ike gateway gw-hq address 198.51.100.1",
            "set security ike gateway gw-hq external-interface ge-0/0/1.0",
            "set security ike gateway gw-hq version v2-only",
            "set security ipsec proposal ipsec-p2 protocol esp",
            "set security ipsec proposal ipsec-p2 authentication-algorithm hmac-sha-256-128",
            "set security ipsec proposal ipsec-p2 encryption-algorithm aes-256-cbc",
            "set security ipsec policy ipsec-pol proposals ipsec-p2",
            "set security ipsec vpn vpn-hq bind-interface st0.0",
            "set security ipsec vpn vpn-hq ike gateway gw-hq",
            "set security ipsec vpn vpn-hq ike ipsec-policy ipsec-pol",
        ],
    );
    topo.recompute_link_states();
    topo
}

fn build_jncia_mist_wireless() -> Topology {
    let mut topo = Topology::new();
    let wifi_client = topo.add_device(DeviceKind::Pc, [110.0, 240.0]);
    let ap = topo.add_device(DeviceKind::WirelessAp, [290.0, 240.0]);
    let sw = topo.add_device(DeviceKind::L3Switch, [480.0, 240.0]);
    let mist_ac = topo.add_device(DeviceKind::MistAc, [680.0, 140.0]);
    let app_srv = topo.add_device(DeviceKind::Pc, [680.0, 340.0]);

    let _ = topo.connect(ap, "ge-0/0/0", sw, "ge-0/0/0");
    let _ = topo.connect(sw, "ge-0/0/1", mist_ac, "ge-0/0/0");
    let _ = topo.connect(sw, "ge-0/0/2", app_srv, "eth0");

    rename(&mut topo, wifi_client, "WiFi-Client");
    rename(&mut topo, ap, "Mist-AP1");
    rename(&mut topo, sw, "EX-Access");
    rename(&mut topo, mist_ac, "Mist-Cloud");

    if let Some(d) = topo.devices.get_mut(&mist_ac) {
        if let Some(ac) = &mut d.ac {
            ac.mgmt_ip = "10.50.10.10/24".parse().ok();
            ac.gateway = "10.50.10.1".parse().ok();
            ac.mgmt_vlan = 10;
            ac.wlans.clear();
            ac.add_wlan(
                "Corp-WiFi".into(),
                20,
                WirelessSecurity::Wpa2Psk {
                    passphrase: "MistCampus2026!".into(),
                },
            );
            ac.add_wlan("Guest-WiFi".into(), 30, WirelessSecurity::Open);
        }
        if let Some(iface) = d.interfaces.get_mut("ge-0/0/0") {
            iface.ipv4 = vec!["10.50.10.10/24".parse().unwrap()];
        }
    }

    if let Some(d) = topo.devices.get_mut(&ap) {
        if let Some(a) = &mut d.ap {
            a.mgmt_ip = "10.50.10.20/24".parse().ok();
            a.gateway = "10.50.10.1".parse().ok();
            a.controller_ip = "10.50.10.10".parse().ok();
        }
        if let Some(iface) = d.interfaces.get_mut("ge-0/0/0") {
            iface.ipv4 = vec!["10.50.10.20/24".parse().unwrap()];
        }
    }

    configure_pc_v4(
        &mut topo,
        app_srv,
        "App-Srv",
        "10.50.40.10/24",
        Some("10.50.40.1"),
    );
    if let Some(h) = topo
        .devices
        .get_mut(&app_srv)
        .and_then(|d| d.host.as_mut())
    {
        h.services.http_enabled = true;
        h.services.http_title = "Mist Campus App Server".into();
    }

    configure_junos(
        &mut topo,
        sw,
        "EX-Access",
        &[
            "set vlans mgmt vlan-id 10",
            "set vlans mgmt l3-interface irb.10",
            "set vlans corp-wlan vlan-id 20",
            "set vlans corp-wlan l3-interface irb.20",
            "set vlans guest-wlan vlan-id 30",
            "set vlans guest-wlan l3-interface irb.30",
            "set vlans servers vlan-id 40",
            "set vlans servers l3-interface irb.40",
            "set interfaces irb unit 10 family inet address 10.50.10.1/24",
            "set interfaces irb unit 20 family inet address 10.50.20.1/24",
            "set interfaces irb unit 30 family inet address 10.50.30.1/24",
            "set interfaces irb unit 40 family inet address 10.50.40.1/24",
            "set interfaces ge-0/0/0 native-vlan-id 10",
            "set interfaces ge-0/0/0 unit 0 family ethernet-switching interface-mode trunk",
            "set interfaces ge-0/0/0 unit 0 family ethernet-switching vlan members [ mgmt corp-wlan guest-wlan ]",
            "set interfaces ge-0/0/1 unit 0 family ethernet-switching interface-mode access",
            "set interfaces ge-0/0/1 unit 0 family ethernet-switching vlan members mgmt",
            "set interfaces ge-0/0/2 unit 0 family ethernet-switching interface-mode access",
            "set interfaces ge-0/0/2 unit 0 family ethernet-switching vlan members servers",
        ],
    );
    topo.recompute_link_states();

    let mut boot_engine = SimEngine::new();
    let adopted = boot_engine.adopt_ap_capwap(&mut topo, ap);
    assert_eq!(
        adopted,
        Ok(mist_ac),
        "Lab builder 'jncia-mist-wireless': CAPWAP adoption failed"
    );
    sync_ap_adoptions(&mut topo);

    if let Some(d) = topo.devices.get_mut(&wifi_client) {
        if let Some(h) = &mut d.host {
            h.wlan_connected_ap = Some(ap);
            h.wlan_ssid = Some("Corp-WiFi".into());
            h.wlan_ip = "10.50.20.100/24".parse().ok();
            h.eth0_ip = None;
            h.gateway = "10.50.20.1".parse().ok();
        }
        HostState::apply_to_device_interfaces(d);
    }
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
                detail: if svi_ok {
                    "irb.10 & irb.20 bound to VLANs 10 & 20".into()
                } else {
                    "SVI binding missing".into()
                },
            });
            let ping_ok = pc1.is_some_and(|p| {
                engine
                    .run_ping(topo, p, "10.0.20.20".parse().unwrap(), 2)
                    .received
                    == 2
            });
            checks.push(LabCheckResult {
                name: "Inter-VLAN ping PC1 -> PC2".into(),
                passed: ping_ok,
                detail: if ping_ok {
                    "2/2 replies received".into()
                } else {
                    "Ping failed".into()
                },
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
                detail: if r2_full {
                    "R2 sees >=2 FULL OSPF neighbors".into()
                } else {
                    "Missing OSPF FULL neighbors".into()
                },
            });
            let ping_ok = find_dev(topo, "PC1").is_some_and(|p| {
                engine
                    .run_ping(topo, p, "10.3.0.20".parse().unwrap(), 2)
                    .received
                    == 2
            });
            checks.push(LabCheckResult {
                name: "End-to-end ping PC1 -> PC2".into(),
                passed: ping_ok,
                detail: if ping_ok {
                    "2/2 replies via OSPF".into()
                } else {
                    "OSPF ping failed".into()
                },
            });
        }
        "jncis-rstp-lacp" => {
            let lag_ok = find_dev(topo, "SW1")
                .and_then(|id| topo.devices.get(&id))
                .is_some_and(|d| {
                    let members_ok = d.lag_members.get("ge-0/0/1").map(String::as_str) == Some("ae0")
                        && d.lag_members.get("ge-0/0/2").map(String::as_str) == Some("ae0");
                    let lacp_active = d.junos.as_ref().is_some_and(|j| {
                        j.active
                            .get_path(&[
                                "interfaces".into(),
                                "ae0".into(),
                                "aggregated-ether-options".into(),
                                "lacp".into(),
                                "active".into(),
                            ])
                            .is_some_and(|n| n.active)
                    });
                    members_ok && lacp_active
                });
            checks.push(LabCheckResult {
                name: "LACP active ae0 bundle on SW1".into(),
                passed: lag_ok,
                detail: if lag_ok {
                    "ge-0/0/1 & ge-0/0/2 aggregated into LACP active ae0".into()
                } else {
                    "ae0 members or lacp active missing".into()
                },
            });
            let stp_blk = topo
                .devices
                .values()
                .any(|d| d.stp_ports.values().any(|s| s.state == StpState::Blocking));
            checks.push(LabCheckResult {
                name: "RSTP alternate port blocked".into(),
                passed: stp_blk,
                detail: if stp_blk {
                    "Redundant ring port in ALTN/BLK state".into()
                } else {
                    "No blocked ring port found".into()
                },
            });
            let ping_ok = find_dev(topo, "PC1").is_some_and(|p| {
                engine
                    .run_ping(topo, p, "10.10.10.20".parse().unwrap(), 2)
                    .received
                    == 2
            });
            checks.push(LabCheckResult {
                name: "Loop-free PC1 -> PC2 ping".into(),
                passed: ping_ok,
                detail: if ping_ok {
                    "2/2 replies without loop".into()
                } else {
                    "Ping failed".into()
                },
            });
        }
        "jncis-bgp-policy" => {
            let rr_est = find_dev(topo, "RR")
                .and_then(|id| topo.devices.get(&id))
                .is_some_and(|d| {
                    d.bgp_peers
                        .iter()
                        .filter(|p| p.established && p.cluster_id.is_some())
                        .count()
                        >= 2
                });
            checks.push(LabCheckResult {
                name: "Route Reflector IBGP sessions".into(),
                passed: rr_est,
                detail: if rr_est {
                    "RR established with >=2 IBGP clients".into()
                } else {
                    "RR BGP incomplete".into()
                },
            });
            let nhs_scoped = find_dev(topo, "R2-ASBR")
                .and_then(|id| topo.devices.get(&id))
                .is_some_and(|d| {
                    d.policy_options
                        .statements
                        .get("nhs")
                        .is_some_and(|pol| {
                            pol.terms.iter().any(|t| {
                                t.from_protocol == Some(RoutingProtocol::Bgp)
                                    || t.from_protocols.contains(&RoutingProtocol::Bgp)
                            })
                        })
                });
            checks.push(LabCheckResult {
                name: "R2-ASBR nhs scoped to BGP".into(),
                passed: nhs_scoped,
                detail: if nhs_scoped {
                    "nhs policy matches from protocol bgp".into()
                } else {
                    "nhs policy missing from protocol bgp".into()
                },
            });
            let ping_ok = find_dev(topo, "R1").is_some_and(|r| {
                engine
                    .run_ping(topo, r, "198.51.100.1".parse().unwrap(), 2)
                    .received
                    == 2
            });
            checks.push(LabCheckResult {
                name: "AS 65001 R1 -> AS 65002 198.51.100.1".into(),
                passed: ping_ok,
                detail: if ping_ok {
                    "2/2 replies via BGP + next-hop self".into()
                } else {
                    "BGP end-to-end ping failed".into()
                },
            });
        }
        "jncis-vrrp-nat" => {
            let srx_dual_ok = find_dev(topo, "R1-GW")
                .and_then(|id| topo.devices.get(&id))
                .is_some_and(|d1| {
                    d1.kind == DeviceKind::Srx
                        && d1.security.has_security_enforcement()
                        && d1.vrrp_groups.iter().any(|v| {
                            v.is_master && v.virtual_ip == "192.168.10.1".parse::<Ipv4Addr>().unwrap()
                        })
                })
                && find_dev(topo, "R2-GW")
                    .and_then(|id| topo.devices.get(&id))
                    .is_some_and(|d2| {
                        d2.kind == DeviceKind::Srx
                            && d2.security.has_security_enforcement()
                            && d2.interfaces.get("ge-0/0/1").is_some_and(|i| i.is_up())
                            && !d2.nat_rules.is_empty()
                    });
            checks.push(LabCheckResult {
                name: "Dual SRX VRRP gateways & uplinks".into(),
                passed: srx_dual_ok,
                detail: if srx_dual_ok {
                    "R1-GW (SRX Master) & R2-GW (SRX Backup) ready with zones, NAT & uplinks".into()
                } else {
                    "SRX VRRP / backup uplink / NAT incomplete".into()
                },
            });
            let ping_ok = find_dev(topo, "PC1").is_some_and(|p| {
                engine
                    .run_ping(topo, p, "203.0.113.2".parse().unwrap(), 2)
                    .received
                    == 2
            });
            let nat_ok = find_dev(topo, "R1-GW")
                .and_then(|id| topo.devices.get(&id))
                .is_some_and(|d| !d.nat_sessions.is_empty());
            checks.push(LabCheckResult {
                name: "PC1 -> ISP-Srv via SRX Source NAT".into(),
                passed: ping_ok && nat_ok,
                detail: if ping_ok && nat_ok {
                    "2/2 replies + NAT session recorded on R1-GW".into()
                } else {
                    "Source NAT reachability failed".into()
                },
            });
        }
        "jncis-mpls-l3vpn" => {
            let p1_swap = find_dev(topo, "P1")
                .and_then(|id| topo.devices.get(&id))
                .is_some_and(|d| {
                    d.mpls_lfib
                        .values()
                        .any(|e| matches!(e.action, MplsAction::Swap { .. }))
                });
            checks.push(LabCheckResult {
                name: "P1 LDP/MPLS LFIB Swap entry".into(),
                passed: p1_swap,
                detail: if p1_swap {
                    "P1 LFIB contains active MPLS Swap entry toward P2".into()
                } else {
                    "Missing MPLS Swap entry on P1".into()
                },
            });
            engine.clear_traces();
            let ping_ok = find_dev(topo, "CE1").is_some_and(|c| {
                engine
                    .run_ping(topo, c, "172.16.2.2".parse().unwrap(), 2)
                    .received
                    == 2
            });
            let has_mpls_swap = engine.trace_log.iter().any(|r| {
                !r.inbound_frame.mpls_labels.is_empty()
                    && r.decisions.iter().any(|d| d.contains("MPLS Swap"))
            });
            checks.push(LabCheckResult {
                name: "CE1 -> CE2 L3VPN over MPLS core".into(),
                passed: ping_ok && has_mpls_swap,
                detail: if ping_ok && has_mpls_swap {
                    "2/2 replies + fresh MPLS Swap observed in trace".into()
                } else {
                    "L3VPN MPLS check failed".into()
                },
            });
        }
        "jncia-ipv6-fw-sec" => {
            // Inspect real 802.1X authentication & SLAAC state without mutating/cheating
            let pc1_id = find_dev(topo, "PC1");
            let pc1_mac = pc1_id
                .and_then(|p| topo.devices.get(&p))
                .and_then(|d| d.interfaces.get("eth0"))
                .map(|i| i.mac);
            let dot1x_ok = find_dev(topo, "SW1")
                .and_then(|sw| topo.devices.get(&sw))
                .is_some_and(|d| {
                    d.dot1x_ports.get("ge-0/0/0").is_some_and(|st| {
                        st.enabled
                            && pc1_mac.is_some_and(|m| st.authenticated_macs.contains_key(&m))
                    })
                });
            checks.push(LabCheckResult {
                name: "802.1X EAPoL authentication state".into(),
                passed: dot1x_ok,
                detail: if dot1x_ok {
                    "PC1 MAC authenticated on SW1 ge-0/0/0".into()
                } else {
                    "PC1 not authenticated on SW1 ge-0/0/0".into()
                },
            });
            let slaac_pfx: Ipv6Cidr = "2001:db8:10::/64".parse().unwrap();
            let ra_ok = find_dev(topo, "R1")
                .and_then(|r| topo.devices.get(&r))
                .is_some_and(|d| {
                    d.junos.as_ref().is_some_and(|j| {
                        j.active
                            .get_path(&[
                                "protocols".into(),
                                "router-advertisement".into(),
                                "interface".into(),
                                "ge-0/0/0".into(),
                            ])
                            .is_some_and(|n| n.active)
                    })
                });
            let pc_has_v6 = pc1_id
                .and_then(|p| topo.devices.get(&p))
                .and_then(|d| d.interfaces.get("eth0"))
                .is_some_and(|i| i.ipv6.iter().any(|c| slaac_pfx.contains(c.addr)));
            checks.push(LabCheckResult {
                name: "IPv6 RA & SLAAC address state".into(),
                passed: ra_ok && pc_has_v6,
                detail: if ra_ok && pc_has_v6 {
                    "R1 RA configured and PC1 holds 2001:db8:10::/64 SLAAC address".into()
                } else {
                    "Missing RA config on R1 or SLAAC address on PC1".into()
                },
            });
            let gw_ping_ok = pc1_id.is_some_and(|p| {
                engine
                    .run_ping_v6(topo, p, "2001:db8:10::1".parse::<Ipv6Addr>().unwrap(), 1)
                    .received
                    == 1
            });
            let srv_ping_ok = pc1_id.is_some_and(|p| {
                engine
                    .run_ping_v6(topo, p, "2001:db8:20::10".parse::<Ipv6Addr>().unwrap(), 2)
                    .received
                    == 2
            });
            let r1_ndp_and_cnt = find_dev(topo, "R1")
                .and_then(|r| topo.devices.get(&r))
                .is_some_and(|d| {
                    !d.ndp_table.is_empty()
                        && d.firewall_counters.get("icmp-cnt").copied().unwrap_or(0) > 0
                });
            checks.push(LabCheckResult {
                name: "IPv6 NDP, lo0 filter & ping PC1 -> Server1".into(),
                passed: gw_ping_ok && srv_ping_ok && r1_ndp_and_cnt,
                detail: if gw_ping_ok && srv_ping_ok && r1_ndp_and_cnt {
                    "2/2 IPv6 Echo Replies, R1 ndp_table populated & lo0 icmp-cnt > 0".into()
                } else {
                    "IPv6 ping, NDP table, or lo0 filter check failed".into()
                },
            });
        }
        "jncia-sec-srx-zones-nat" => {
            let pc_trust = find_dev(topo, "PC-Trust");
            let pc_untrust = find_dev(topo, "PC-Untrust");
            let srx = find_dev(topo, "SRX-Edge");

            let out_ping = pc_trust.is_some_and(|p| {
                engine
                    .run_ping(topo, p, "203.0.113.50".parse().unwrap(), 2)
                    .received
                    == 2
            });
            let snat_and_sess = srx.and_then(|id| topo.devices.get(&id)).is_some_and(|d| {
                !d.nat_sessions.is_empty() && !d.security.flow_sessions.is_empty()
            });
            checks.push(LabCheckResult {
                name: "Trust -> Untrust SNAT & stateful session".into(),
                passed: out_ping && snat_and_sess,
                detail: if out_ping && snat_and_sess {
                    "2/2 replies with SNAT & SRX flow session recorded".into()
                } else {
                    "Outbound SNAT or flow session failed".into()
                },
            });

            let dnat_http = pc_untrust.is_some_and(|p| {
                matches!(
                    engine.probe_http(topo, p, "203.0.113.80".parse().unwrap(), 80, "/"),
                    HttpProbeResult::Reachable {
                        status_code: 200,
                        ..
                    }
                )
            });
            checks.push(LabCheckResult {
                name: "Untrust -> DMZ DNAT + Proxy-ARP HTTP 200".into(),
                passed: dnat_http,
                detail: if dnat_http {
                    "HTTP 200 reached Web-DMZ via 203.0.113.80:80".into()
                } else {
                    "DNAT HTTP probe failed".into()
                },
            });

            let denied_icmp = pc_untrust.is_some_and(|p| {
                engine
                    .run_ping(topo, p, "172.16.10.20".parse().unwrap(), 1)
                    .received
                    == 0
            });
            checks.push(LabCheckResult {
                name: "SRX Default Deny blocks untrust -> dmz ICMP".into(),
                passed: denied_icmp,
                detail: if denied_icmp {
                    "Unauthorized ICMP blocked by SRX policy".into()
                } else {
                    "Unauthorized ICMP was unexpectedly permitted".into()
                },
            });
        }
        "jncis-sec-ipsec-vpn" => {
            let sa_up = |name: &str| {
                find_dev(topo, name)
                    .and_then(|id| topo.devices.get(&id))
                    .is_some_and(|d| {
                        d.security.ike_gateways.values().any(|g| g.established)
                            && d.security.ipsec_vpns.values().any(|v| v.established)
                            && d.interfaces.get("st0.0").is_some_and(|i| i.is_up())
                    })
            };
            let both_up = sa_up("SRX-HQ") && sa_up("SRX-Branch");
            checks.push(LabCheckResult {
                name: "IKEv2 + IPsec SAs & st0.0 UP on both SRXs".into(),
                passed: both_up,
                detail: if both_up {
                    "SRX-HQ and SRX-Branch SAs established with st0.0 UP".into()
                } else {
                    "IPsec SA or st0.0 tunnel down".into()
                },
            });

            engine.clear_traces();
            let ping_ok = find_dev(topo, "PC-HQ").is_some_and(|p| {
                engine
                    .run_ping(topo, p, "10.200.1.10".parse().unwrap(), 2)
                    .received
                    == 2
            });
            let has_esp = engine.trace_log.iter().any(|r| {
                r.inbound_frame.esp.is_some()
                    || r.outputs.iter().any(|(_, f)| f.esp.is_some())
            });
            checks.push(LabCheckResult {
                name: "PC-HQ -> PC-Branch encrypted ping (ESP)".into(),
                passed: ping_ok && has_esp,
                detail: if ping_ok && has_esp {
                    "2/2 replies with ESP encapsulation observed in trace".into()
                } else {
                    "IPsec transit ping or ESP metadata check failed".into()
                },
            });
        }
        "jncia-mist-wireless" => {
            let mist_id = find_dev(topo, "Mist-Cloud");
            let ap_id = find_dev(topo, "Mist-AP1");
            let wifi_id = find_dev(topo, "WiFi-Client");

            let mist_adopted = mist_id.and_then(|id| topo.devices.get(&id)).is_some_and(|d| {
                d.ac.as_ref().is_some_and(|a| a.style == AcStyle::MistCloud)
            }) && ap_id.and_then(|id| topo.devices.get(&id)).is_some_and(|d| {
                d.ap.as_ref().and_then(|a| a.adopted_by) == mist_id
            }) && scan_visible_ssids(topo)
                .iter()
                .any(|s| s.ssid == "Corp-WiFi" && s.vlan_id == 20);
            checks.push(LabCheckResult {
                name: "Mist-Cloud CAPWAP adoption & Corp-WiFi SSID".into(),
                passed: mist_adopted,
                detail: if mist_adopted {
                    "Mist-AP1 adopted by Mist-Cloud broadcasting Corp-WiFi (VLAN 20)".into()
                } else {
                    "AP adoption or Corp-WiFi SSID missing".into()
                },
            });

            let ping_ok = wifi_id.is_some_and(|c| {
                engine
                    .run_ping(topo, c, "10.50.40.10".parse().unwrap(), 2)
                    .received
                    == 2
            });
            let http_ok = wifi_id.is_some_and(|c| {
                matches!(
                    engine.probe_http(topo, c, "10.50.40.10".parse().unwrap(), 80, "/"),
                    HttpProbeResult::Reachable {
                        status_code: 200,
                        ..
                    }
                )
            });
            checks.push(LabCheckResult {
                name: "WiFi-Client -> App-Srv ICMP & HTTP".into(),
                passed: ping_ok && http_ok,
                detail: if ping_ok && http_ok {
                    "Wireless VLAN 20 client reached App-Srv (VLAN 40) via ping & HTTP 200".into()
                } else {
                    "Wireless client connectivity failed".into()
                },
            });
        }
        _ => {}
    }
    LabVerificationReport {
        lab_id: id.to_string(),
        checks,
    }
}
