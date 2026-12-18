# Part 2: JNCIS-ENT & JNCIP-ENT Configuration Cookbook (Cases 03–07)

## Case 03: Mixed ELS / Legacy Trunking, Native VLAN 99, LACP (`ae0`) & RSTP Triangle

**Exam Objectives (`JNCIS-ENT`)**:
- Modern ELS (`interface-mode trunk`, physical `native-vlan-id`) vs Legacy Non-ELS (`port-mode trunk`, `family ethernet-switching native-vlan-id v99`)
- 2-link LACP `ae0` bundle + member-down resilience
- RSTP `bridge-priority` election (`4k` < `8k` < `16k`) blocking loop port on `SW-ACC`
- Inter-VLAN routing via `irb.10`, `irb.20`, `irb.99`

### `L3SW-ELS` (L3Switch, Modern ELS)

```junos
set system host-name L3SW-ELS
set vlans v10 vlan-id 10
set vlans v10 l3-interface irb.10
set vlans v20 vlan-id 20
set vlans v20 l3-interface irb.20
set vlans v99 vlan-id 99
set vlans v99 l3-interface irb.99
set interfaces irb unit 10 family inet address 10.10.0.1/24
set interfaces irb unit 20 family inet address 10.20.0.1/24
set interfaces irb unit 99 family inet address 10.99.0.1/24
set chassis aggregated-devices ethernet device-count 1
set interfaces ge-0/0/0 ether-options 802.3ad ae0
set interfaces ge-0/0/1 ether-options 802.3ad ae0
set interfaces ae0 native-vlan-id 99
set interfaces ae0 unit 0 family ethernet-switching interface-mode trunk
set interfaces ae0 unit 0 family ethernet-switching vlan members [ v10 v20 ]
set interfaces ge-0/0/2 native-vlan-id 99
set interfaces ge-0/0/2 unit 0 family ethernet-switching interface-mode trunk
set interfaces ge-0/0/2 unit 0 family ethernet-switching vlan members [ v10 v20 ]
set interfaces ge-0/0/3 unit 0 family ethernet-switching interface-mode access
set interfaces ge-0/0/3 unit 0 family ethernet-switching vlan members v10
set protocols rstp bridge-priority 4k
commit and-quit
```

### `EX2200-LEG` (L2Switch, Legacy Non-ELS)

```junos
set system host-name EX2200-LEG
set vlans v10 vlan-id 10
set vlans v20 vlan-id 20
set vlans v99 vlan-id 99
set chassis aggregated-devices ethernet device-count 1
set interfaces ge-0/0/0 ether-options 802.3ad ae0
set interfaces ge-0/0/1 ether-options 802.3ad ae0
set interfaces ae0 unit 0 family ethernet-switching port-mode trunk
set interfaces ae0 unit 0 family ethernet-switching native-vlan-id v99
set interfaces ae0 unit 0 family ethernet-switching vlan members [ v10 v20 ]
set interfaces ge-0/0/2 unit 0 family ethernet-switching port-mode trunk
set interfaces ge-0/0/2 unit 0 family ethernet-switching native-vlan-id v99
set interfaces ge-0/0/2 unit 0 family ethernet-switching vlan members [ v10 v20 ]
set interfaces ge-0/0/3 unit 0 family ethernet-switching port-mode access
set interfaces ge-0/0/3 unit 0 family ethernet-switching vlan members v20
set protocols rstp bridge-priority 8k
commit and-quit
```

### `SW-ACC` (L2Switch, Modern ELS)

```junos
set system host-name SW-ACC
set vlans v10 vlan-id 10
set vlans v20 vlan-id 20
set vlans v99 vlan-id 99
set interfaces ge-0/0/0 native-vlan-id 99
set interfaces ge-0/0/0 unit 0 family ethernet-switching interface-mode trunk
set interfaces ge-0/0/0 unit 0 family ethernet-switching vlan members [ v10 v20 ]
set interfaces ge-0/0/1 native-vlan-id 99
set interfaces ge-0/0/1 unit 0 family ethernet-switching interface-mode trunk
set interfaces ge-0/0/1 unit 0 family ethernet-switching vlan members [ v10 v20 ]
set interfaces ge-0/0/2 unit 0 family ethernet-switching interface-mode access
set interfaces ge-0/0/2 unit 0 family ethernet-switching vlan members v99
set protocols rstp bridge-priority 16k
commit and-quit
```

**Verification in `exam_cookbook_tests.rs`**: `case_03_ent_els_legacy_mixed_trunk_native_vlan_lacp_rstp`

---

## Case 04: Access Security (802.1X + Port Security), DHCP Relay & VRRP Core Failover

**Exam Objectives (`JNCIS-ENT`)**:
- 802.1X authenticator + ELS `switch-options` (`allowed-mac`, `interface-mac-limit 1 packet-action shutdown`)
- `forwarding-options dhcp-relay` on `irb.10` + `access address-assignment pool` on `DHCP-SRV`
- VRRP group 10 priority failover (`CORE1` prio `200` -> `disable` -> `CORE2` prio `100` assumes master)

### `SW-ACCESS` (L2Switch, ELS)

```junos
set system host-name SW-ACCESS
set vlans users vlan-id 10
set interfaces ge-0/0/0 unit 0 family ethernet-switching interface-mode access
set interfaces ge-0/0/0 unit 0 family ethernet-switching vlan members users
set interfaces ge-0/0/1 unit 0 family ethernet-switching interface-mode trunk
set interfaces ge-0/0/1 unit 0 family ethernet-switching vlan members users
set interfaces ge-0/0/2 unit 0 family ethernet-switching interface-mode trunk
set interfaces ge-0/0/2 unit 0 family ethernet-switching vlan members users
set protocols dot1x authenticator interface ge-0/0/0
set switch-options interface ge-0/0/0.0 allowed-mac <PC_MAC>
set switch-options interface ge-0/0/0.0 interface-mac-limit 1
set switch-options interface ge-0/0/0.0 interface-mac-limit packet-action shutdown
set protocols rstp bridge-priority 16k
commit and-quit
```

### `CORE1` & `CORE2` (L3Switch, VRRP + DHCP Relay)

```junos
# CORE1 (Master priority 200; CORE2 uses 10.10.10.3/24, 10.0.101.1/30, 10.0.101.2, priority 100, bridge-priority 8k)
set system host-name CORE1
set vlans users vlan-id 10
set vlans users l3-interface irb.10
set interfaces ge-0/0/0 unit 0 family ethernet-switching interface-mode trunk
set interfaces ge-0/0/0 unit 0 family ethernet-switching vlan members users
set interfaces irb unit 10 family inet address 10.10.10.2/24 vrrp-group 10 virtual-address 10.10.10.1
set interfaces irb unit 10 family inet address 10.10.10.2/24 vrrp-group 10 priority 200
set interfaces ge-0/0/1 unit 0 family inet address 10.0.100.1/30
set forwarding-options dhcp-relay server-group DHCP-SRV 10.0.100.2
set forwarding-options dhcp-relay group G1 active-server-group DHCP-SRV
set forwarding-options dhcp-relay group G1 interface irb.10
set routing-options static route 10.200.0.0/24 next-hop 10.0.100.2
set protocols rstp bridge-priority 4k
commit and-quit
```

### `DHCP-SRV` (Router)

```junos
set system host-name DHCP-SRV
set interfaces lo0 unit 0 family inet address 10.200.0.1/24
set interfaces ge-0/0/0 unit 0 family inet address 10.0.100.2/30
set interfaces ge-0/0/1 unit 0 family inet address 10.0.101.2/30
set routing-options static route 10.10.10.0/24 next-hop 10.0.100.1
set routing-options static route 10.10.10.0/24 qualified-next-hop 10.0.101.1 preference 25
set system services dhcp-local-server group POOL1 interface ge-0/0/0.0
set access address-assignment pool LAN10 family inet network 10.10.10.0/24
set access address-assignment pool LAN10 family inet range R1 low 10.10.10.50
set access address-assignment pool LAN10 family inet range R1 high 10.10.10.60
set access address-assignment pool LAN10 family inet dhcp-attributes router 10.10.10.1
commit and-quit
```

**Verification in `exam_cookbook_tests.rs`**: `case_04_ent_access_sec_dot1x_port_sec_dhcp_relay_vrrp_failover`

---

## Case 05: Multi-Area OSPF (`area 0` + `area 1`), Metric Engineering, `passive` & Static Export

**Exam Objectives (`JNCIS-ENT`)**:
- Multi-area OSPF across `R1-A0` (Area 0) -> `R2-ABR` / `R3-ABR` -> `R4-A1` (Area 1)
- Passive edge interfaces (`ge-0/0/0 passive`) advertising stub LANs without adjacencies
- Interface metric engineering (`metric 5` primary vs `metric 50` backup) + failover
- `protocols ospf export REDIST-STATIC` exporting `static route 172.31.99.0/24 discard`

### `R1-A0` (Example Core/ASBR)

```junos
set system host-name R1-A0
set interfaces lo0 unit 0 family inet address 10.255.0.1/32
set interfaces ge-0/0/0 unit 0 family inet address 10.1.0.1/24
set interfaces ge-0/0/1 unit 0 family inet address 10.0.12.1/30
set interfaces ge-0/0/2 unit 0 family inet address 10.0.13.1/30
set routing-options static route 172.31.99.0/24 discard
set policy-options policy-statement REDIST-STATIC term t1 from protocol static
set policy-options policy-statement REDIST-STATIC term t1 then accept
set protocols ospf export REDIST-STATIC
set protocols ospf area 0.0.0.0 interface ge-0/0/0 passive
set protocols ospf area 0.0.0.0 interface ge-0/0/1 metric 5
set protocols ospf area 0.0.0.0 interface ge-0/0/2 metric 50
commit and-quit
```

**Verification in `exam_cookbook_tests.rs`**: `case_05_ent_ospf_multi_area_metric_passive_and_export`

---

## Case 06: IS-IS Core + BGP Route Reflector, `next-hop self`, `local-preference`, `prefix-list` & Failover

**Exam Objectives (`JNCIP-ENT`)**:
- IS-IS underlay with `family iso` NET (`49.0001.0000.0000.000x.00`) + loopback `passive`
- MP/IBGP Route Reflector (`RR`, `cluster 10.255.1.10`) with `local-address` loopbacks
- `next-hop self`, inbound `local-preference` (`200` on `R1-ASBR` vs `80` on `R2-ASBR`), outbound `prefix-list PUB-CUST` + `reject` filtering

### `R1-ASBR` (AS 65001) & `RR`

```junos
# R1-ASBR
set system host-name R1-ASBR
set interfaces lo0 unit 0 family inet address 10.255.1.1/32 family iso address 49.0001.0000.0000.0001.00
set interfaces ge-0/0/0 unit 0 family inet address 10.0.10.1/30 family iso
set interfaces ge-0/0/1 unit 0 family inet address 10.0.13.1/30
set protocols isis interface ge-0/0/0
set protocols isis interface lo0 passive
set routing-options autonomous-system 65001
set policy-options policy-statement NHS then next-hop self
set policy-options policy-statement PREF-HIGH term t1 then local-preference 200
set policy-options policy-statement PREF-HIGH term t1 then accept
set policy-options prefix-list PUB-CUST 10.65.1.0/24
set policy-options policy-statement EXP-EBGP term allow-pub from prefix-list PUB-CUST
set policy-options policy-statement EXP-EBGP term allow-pub then accept
set policy-options policy-statement EXP-EBGP term deny-mgmt then reject
set protocols bgp group IBGP type internal
set protocols bgp group IBGP local-address 10.255.1.1
set protocols bgp group IBGP export NHS
set protocols bgp group IBGP neighbor 10.255.1.10
set protocols bgp group EBGP type external
set protocols bgp group EBGP peer-as 65002
set protocols bgp group EBGP import PREF-HIGH
set protocols bgp group EBGP export EXP-EBGP
set protocols bgp group EBGP neighbor 10.0.13.2
commit and-quit

# RR (Router Reflector)
set system host-name RR
set interfaces lo0 unit 0 family inet address 10.255.1.10/32 family iso address 49.0001.0000.0000.0010.00
set interfaces ge-0/0/0 unit 0 family inet address 10.0.10.2/30 family iso
set interfaces ge-0/0/1 unit 0 family inet address 10.0.20.2/30 family iso
set interfaces ge-0/0/2 unit 0 family inet address 10.65.1.1/24
set protocols isis interface ge-0/0/0
set protocols isis interface ge-0/0/1
set protocols isis interface ge-0/0/2 passive
set protocols isis interface lo0 passive
set routing-options autonomous-system 65001
set policy-options policy-statement ADV-LAN term t1 from route-filter 10.65.1.0/24 exact
set policy-options policy-statement ADV-LAN term t1 then accept
set protocols bgp group IBGP type internal
set protocols bgp group IBGP local-address 10.255.1.10
set protocols bgp group IBGP cluster 10.255.1.10
set protocols bgp group IBGP export ADV-LAN
set protocols bgp group IBGP neighbor 10.255.1.1
set protocols bgp group IBGP neighbor 10.255.1.2
commit and-quit
```

**Verification in `exam_cookbook_tests.rs`**: `case_06_ent_isis_bgp_rr_local_pref_policy_and_failover`

---

## Case 07: `virtual-router` Isolation, Dual-Stack IPv6 SLAAC & `inet6` Firewall Filter

**Exam Objectives (`JNCIS-ENT` / `JNCIP-ENT`)**:
- Multi-tenant `instance-type virtual-router` (`VR-CORP` vs `VR-GUEST`)
- Dual-stack `family inet6 address` + PC `ipv6config /renew` SLAAC Router Advertisement
- `firewall family inet6 filter V6-IN` matching `protocol icmpv6`

### `R1-VR` (Router)

```junos
set system host-name R1-VR
set interfaces ge-0/0/0 unit 0 family inet address 10.100.1.1/24
set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:c1::1/64
set interfaces ge-0/0/1 unit 0 family inet address 10.100.2.1/24
set interfaces ge-0/0/1 unit 0 family inet6 address 2001:db8:c2::1/64
set interfaces ge-0/0/2 unit 0 family inet address 10.200.1.1/24
set routing-instances VR-CORP instance-type virtual-router
set routing-instances VR-CORP interface ge-0/0/0.0
set routing-instances VR-CORP interface ge-0/0/1.0
set routing-instances VR-GUEST instance-type virtual-router
set routing-instances VR-GUEST interface ge-0/0/2.0
set firewall family inet6 filter V6-IN term allow-icmp6 from protocol icmpv6
set firewall family inet6 filter V6-IN term allow-icmp6 then count v6-ok
set firewall family inet6 filter V6-IN term allow-icmp6 then accept
set firewall family inet6 filter V6-IN term drop-rest then reject
set interfaces ge-0/0/0 unit 0 family inet6 filter input V6-IN
commit and-quit
```

**Verification in `exam_cookbook_tests.rs`**: `case_07_ent_virtual_router_isolation_and_ipv6_dual_stack`
