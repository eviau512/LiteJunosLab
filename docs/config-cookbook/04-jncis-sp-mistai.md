# Part 4: JNCIS-SP (Core) & JNCIA-MistAI Configuration Cookbook (Cases 12–13)

## Case 12: MPLS / LDP Core & Dual-Tenant MP-BGP L3VPN VRF Isolation (`CUST-A` & `CUST-B`)

**Exam Objectives (`JNCIS-SP`)**:
- OSPF Area 0 IGP underlay (`interface lo0 passive`, P-core `interface all`)
- `family mpls`, `protocols mpls`, and `protocols ldp` signaling (`mpls.0` Swap & Pop/PHP)
- MP-BGP `family inet-vpn unicast` between `PE1` and `PE2` loopbacks (`local-address`)
- Dual-tenant `instance-type vrf` (`CUST-A` RT `65000:100`, `CUST-B` RT `65000:200`) with full MPLS transport/service label stacking and strict tenant isolation

### Topology

```text
CE-A1 (172.16.1.10/24) ── ge-0/0/0 (VRF CUST-A) ──┐
                                                  PE1 ── P1-CORE ── PE2 ──┬── ge-0/0/0 (CUST-A) ── CE-A2 (172.16.2.20/24)
CE-B1 (172.17.1.10/24) ── ge-0/0/1 (VRF CUST-B) ──┘                       └── ge-0/0/1 (CUST-B) ── CE-B2 (172.17.2.20/24)
```

### `PE1` (Mirror `PE2` with `10.255.10.2/32`, `10.0.23.2/30`, `172.16.2.1/24`, `172.17.2.1/24`)

```junos
set system host-name PE1
set interfaces lo0 unit 0 family inet address 10.255.10.1/32
set interfaces ge-0/0/0 unit 0 family inet address 172.16.1.1/24
set interfaces ge-0/0/1 unit 0 family inet address 172.17.1.1/24
set interfaces ge-0/0/2 unit 0 family inet address 10.0.12.1/30
set interfaces ge-0/0/2 unit 0 family mpls

set protocols ospf area 0.0.0.0 interface ge-0/0/2
set protocols ospf area 0.0.0.0 interface lo0 passive
set protocols mpls interface ge-0/0/2
set protocols ldp interface ge-0/0/2

set routing-options autonomous-system 65000
set protocols bgp group MP-IBGP type internal
set protocols bgp group MP-IBGP local-address 10.255.10.1
set protocols bgp group MP-IBGP family inet-vpn unicast
set protocols bgp group MP-IBGP neighbor 10.255.10.2

set routing-instances CUST-A instance-type vrf
set routing-instances CUST-A interface ge-0/0/0.0
set routing-instances CUST-A route-distinguisher 65000:100
set routing-instances CUST-A vrf-target target:65000:100
set routing-instances CUST-B instance-type vrf
set routing-instances CUST-B interface ge-0/0/1.0
set routing-instances CUST-B route-distinguisher 65000:200
set routing-instances CUST-B vrf-target target:65000:200
commit and-quit
```

### `P1-CORE` (Provider Core LSR)

```junos
set system host-name P1-CORE
set interfaces lo0 unit 0 family inet address 10.255.10.10/32
set interfaces ge-0/0/0 unit 0 family inet address 10.0.12.2/30
set interfaces ge-0/0/0 unit 0 family mpls
set interfaces ge-0/0/1 unit 0 family inet address 10.0.23.1/30
set interfaces ge-0/0/1 unit 0 family mpls
set protocols ospf area 0.0.0.0 interface all
set protocols mpls interface all
set protocols ldp interface all
commit and-quit
```

**Verification in `exam_cookbook_tests.rs`**: `case_12_sp_mpls_ldp_dual_tenant_l3vpn_vrf`

---

## Case 13: Routed CAPWAP Mist-AC Adoption, Multi-SSID 802.1Q Tagging & Guest Isolation

**Exam Objectives (`JNCIA-MistAI`)**:
- L3 CAPWAP AP adoption (`AP-BLDG1` `10.40.0.2/24` -> `MIST-AC` `10.50.0.10/24` across `CAMPUS-GW`)
- Multi-SSID VLAN mapping (`Corp-WiFi` WPA2-PSK on VLAN `10`, `Guest-WiFi` Open on VLAN `20`)
- Router-on-a-Stick sub-interfaces (`ge-0/0/0.0` untagged CAPWAP mgmt, `.10` VLAN 10, `.20` VLAN 20) + `GUEST-ISOLATE` firewall filter preventing Guest -> Corp lateral access while `LAPTOP-CORP` reaches `CORP-WEB` (`10.10.0.10`) and `http://10.50.0.10` (Mist-AC web dashboard)

### `CAMPUS-GW` (Router)

```junos
set system host-name CAMPUS-GW
set interfaces ge-0/0/0 vlan-tagging
set interfaces ge-0/0/0 unit 0 family inet address 10.40.0.1/24
set interfaces ge-0/0/0 unit 10 vlan-id 10
set interfaces ge-0/0/0 unit 10 family inet address 10.40.10.1/24
set interfaces ge-0/0/0 unit 20 vlan-id 20
set interfaces ge-0/0/0 unit 20 family inet address 10.40.20.1/24

set firewall family inet filter GUEST-ISOLATE term block-corp-wifi from destination-address 10.40.10.0/24
set firewall family inet filter GUEST-ISOLATE term block-corp-wifi then discard
set firewall family inet filter GUEST-ISOLATE term block-corp-srv from destination-address 10.10.0.0/24
set firewall family inet filter GUEST-ISOLATE term block-corp-srv then discard
set firewall family inet filter GUEST-ISOLATE term allow-else then accept
set interfaces ge-0/0/0 unit 20 family inet filter input GUEST-ISOLATE

set interfaces ge-0/0/1 unit 0 family inet address 10.50.0.1/24
set interfaces ge-0/0/2 unit 0 family inet address 10.10.0.1/24
commit and-quit
```

**Verification in `exam_cookbook_tests.rs`**: `case_13_mistai_routed_capwap_wlc_multi_ssid_vlan_isolation`
