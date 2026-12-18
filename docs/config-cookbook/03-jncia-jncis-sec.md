# Part 3: JNCIA-SEC & JNCIS-SEC Configuration Cookbook (Cases 08–11)

## Case 08: SRX 3-Zone Policies, Address-Book, Custom Applications, `insert ... before` & Session Logs

**Exam Objectives (`JNCIA-SEC`)**:
- `security zones` (`trust`, `dmz`, `untrust`), `host-inbound-traffic system-services` (`ping`, `ssh`)
- Global `address-book` + `address-set`, custom `applications` + `application-set`
- Ordered stateful policies (`default-policy deny-all`), `log session-init`, `log session-close`
- Dynamic policy reordering with `insert ... before DENY-ALL`
- Verification via `show security match-policies`, `show security log`, `clear security flow session`

### `SRX300-EDGE`

```junos
set system host-name SRX300-EDGE
set interfaces ge-0/0/0 unit 0 family inet address 10.1.0.1/24
set interfaces ge-0/0/1 unit 0 family inet address 10.2.0.1/24
set interfaces ge-0/0/2 unit 0 family inet address 203.0.113.1/24

set security address-book global address TRUST-NET 10.1.0.0/24
set security address-book global address DMZ-SRV 10.2.0.50/32
set security address-book global address-set CORP-TARGETS address DMZ-SRV
set applications application CUSTOM-8080 protocol tcp destination-port 8080
set applications application-set WEB-APPS application junos-http
set applications application-set WEB-APPS application CUSTOM-8080

set security zones security-zone trust host-inbound-traffic system-services ping
set security zones security-zone trust host-inbound-traffic system-services ssh
set security zones security-zone trust interfaces ge-0/0/0.0
set security zones security-zone dmz interfaces ge-0/0/1.0
set security zones security-zone untrust host-inbound-traffic system-services ping
set security zones security-zone untrust interfaces ge-0/0/2.0

set security policies default-policy deny-all
set security policies from-zone trust to-zone dmz policy ALLOW-WEB match source-address TRUST-NET destination-address CORP-TARGETS application [ WEB-APPS junos-dns-udp ]
set security policies from-zone trust to-zone dmz policy ALLOW-WEB then permit
set security policies from-zone trust to-zone dmz policy ALLOW-WEB then log session-init
set security policies from-zone trust to-zone dmz policy ALLOW-WEB then log session-close
set security policies from-zone trust to-zone dmz policy DENY-ALL match source-address any destination-address any application any
set security policies from-zone trust to-zone dmz policy DENY-ALL then deny
set security policies from-zone trust to-zone dmz policy DENY-ALL then log session-init
set security policies from-zone trust to-zone untrust policy ALLOW-OUT match source-address any destination-address any application junos-icmp-all
set security policies from-zone trust to-zone untrust policy ALLOW-OUT then permit
commit

# Insert ALLOW-ICMP above DENY-ALL and commit
set security policies from-zone trust to-zone dmz policy ALLOW-ICMP match source-address TRUST-NET destination-address CORP-TARGETS application junos-icmp-all
set security policies from-zone trust to-zone dmz policy ALLOW-ICMP then permit
insert security policies from-zone trust to-zone dmz policy ALLOW-ICMP before DENY-ALL
commit and-quit
```

**Verification in `exam_cookbook_tests.rs`**: `case_08_sec_srx_3zone_policies_apps_insert_and_logs`

---

## Case 09: SRX Full NAT Suite (Source Pool / `source-nat off`, Static 1:1, Destination Port Forward & Proxy-ARP)

**Exam Objectives (`JNCIA-SEC` / `JNCIS-SEC`)**:
- `security nat proxy-arp` for every public VIP / pool IP on untrust `ge-0/0/2.0`
- `source-nat off` exemption (`10.0.1.5/32`) ordered before `source-nat pool SP1` (`203.0.113.200/32`)
- `destination-nat` VIP:port forwarding (`203.0.113.150:8080 -> 10.0.2.50:80`)
- Bidirectional `static-nat` 1:1 (`203.0.113.100/32 <-> 10.0.1.10/32`)

### `SRX300-NAT`

```junos
set system host-name SRX300-NAT
set interfaces ge-0/0/0 unit 0 family inet address 10.0.1.1/24
set interfaces ge-0/0/1 unit 0 family inet address 10.0.2.1/24
set interfaces ge-0/0/2 unit 0 family inet address 203.0.113.1/24
set security zones security-zone trust interfaces ge-0/0/0.0
set security zones security-zone dmz interfaces ge-0/0/1.0
set security zones security-zone untrust interfaces ge-0/0/2.0

set security policies from-zone trust to-zone untrust policy P1 match source-address any destination-address any application any
set security policies from-zone trust to-zone untrust policy P1 then permit
set security policies from-zone untrust to-zone trust policy P2 match source-address any destination-address any application any
set security policies from-zone untrust to-zone trust policy P2 then permit
set security policies from-zone untrust to-zone dmz policy P3 match source-address any destination-address any application junos-http
set security policies from-zone untrust to-zone dmz policy P3 then permit

set security nat proxy-arp interface ge-0/0/2.0 address 203.0.113.100/32
set security nat proxy-arp interface ge-0/0/2.0 address 203.0.113.150/32
set security nat proxy-arp interface ge-0/0/2.0 address 203.0.113.200/32

set security nat source pool SP1 address 203.0.113.200/32
set security nat source rule-set RS-OUT from zone trust
set security nat source rule-set RS-OUT to zone untrust
set security nat source rule-set RS-OUT rule R-EXEMPT match source-address 10.0.1.5/32
set security nat source rule-set RS-OUT rule R-EXEMPT then source-nat off
set security nat source rule-set RS-OUT rule R-POOL match source-address 10.0.1.20/32
set security nat source rule-set RS-OUT rule R-POOL then source-nat pool SP1

set security nat destination pool DP-WEB address 10.0.2.50/32 port 80
set security nat destination rule-set RS-DNAT from zone untrust
set security nat destination rule-set RS-DNAT rule R-WEB match destination-address 203.0.113.150/32 destination-port 8080
set security nat destination rule-set RS-DNAT rule R-WEB then destination-nat pool DP-WEB

set security nat static rule-set RS-STAT from zone untrust
set security nat static rule-set RS-STAT rule R-1TO1 match destination-address 203.0.113.100/32
set security nat static rule-set RS-STAT rule R-1TO1 then static-nat prefix 10.0.1.10/32
commit and-quit
```

**Verification in `exam_cookbook_tests.rs`**: `case_09_sec_srx_full_nat_suite_and_proxy_arp`

---

## Case 10: Route-Based IKEv1 / IPsec Site-to-Site VPN (`st0.0`) Lifecycle

**Exam Objectives (`JNCIS-SEC`)**:
- IKE Proposal / Policy (`pre-shared-keys`, `group14`, `aes-256-cbc`, `sha-256`) & Gateway
- IPsec Proposal (`esp`, `hmac-sha-256-128`), Policy & `bind-interface st0.0`
- Zone separation (`trust`, `untrust`, `vpn`) + static route over `st0.0`
- SA lifecycle (`show security ike/ipsec security-associations`, `clear security ike security-associations`, `request security ike re-initiate`)

### `SRX-HQ` (Peer `SRX-BR` mirrors `198.51.100.2` / `169.254.1.2/30`)

```junos
set system host-name SRX-HQ
set interfaces ge-0/0/0 unit 0 family inet address 10.10.1.1/24
set interfaces ge-0/0/1 unit 0 family inet address 203.0.113.2/30
set interfaces st0 unit 0 family inet address 169.254.1.1/30
set routing-options static route 198.51.100.0/30 next-hop 203.0.113.1
set routing-options static route 10.20.1.0/24 next-hop st0.0

set security ike proposal IKE-PROP authentication-method pre-shared-keys
set security ike proposal IKE-PROP dh-group group14
set security ike proposal IKE-PROP encryption-algorithm aes-256-cbc
set security ike proposal IKE-PROP authentication-algorithm sha-256
set security ike policy IKE-POL mode main
set security ike policy IKE-POL proposals IKE-PROP
set security ike policy IKE-POL pre-shared-key ascii-text JncisSecSecret
set security ike gateway GW-BR ike-policy IKE-POL
set security ike gateway GW-BR address 198.51.100.2
set security ike gateway GW-BR external-interface ge-0/0/1.0

set security ipsec proposal IPSEC-PROP protocol esp
set security ipsec proposal IPSEC-PROP encryption-algorithm aes-256-cbc
set security ipsec proposal IPSEC-PROP authentication-algorithm hmac-sha-256-128
set security ipsec policy IPSEC-POL proposals IPSEC-PROP
set security ipsec vpn VPN-BR bind-interface st0.0
set security ipsec vpn VPN-BR ike gateway GW-BR
set security ipsec vpn VPN-BR ike ipsec-policy IPSEC-POL

set security zones security-zone trust interfaces ge-0/0/0.0
set security zones security-zone untrust interfaces ge-0/0/1.0
set security zones security-zone vpn interfaces st0.0
set security policies from-zone trust to-zone vpn policy ALLOW-VPN match source-address any destination-address any application any
set security policies from-zone trust to-zone vpn policy ALLOW-VPN then permit
set security policies from-zone vpn to-zone trust policy ALLOW-RET match source-address any destination-address any application any
set security policies from-zone vpn to-zone trust policy ALLOW-RET then permit
commit and-quit
```

**Verification in `exam_cookbook_tests.rs`**: `case_10_sec_srx_route_based_ipsec_vpn_st0_lifecycle`

---

## Case 11: SRX Screen IDS Flood Protection & Dual-Stack IPv6 Stateful Policies

**Exam Objectives (`JNCIS-SEC`)**:
- `security screen ids-option` (`icmp ping-death`, `icmp flood threshold 2`, `ip tear-drop`) bound to `untrust` zone
- IPv6 stateful security policies (`V6-IN` + `any-ipv6`) vs strict `junos-icmp-all` (IPv4-only) inbound Screen target policy
- Operational statistics & clearing: `show security screen statistics`, `clear security screen statistics`

### `SRX300-SEC6`

```junos
set system host-name SRX300-SEC6
set interfaces ge-0/0/0 unit 0 family inet address 10.1.0.1/24
set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:1::1/64
set interfaces ge-0/0/1 unit 0 family inet address 203.0.113.1/24
set interfaces ge-0/0/1 unit 0 family inet6 address 2001:db8:2::1/64

set security screen ids-option SCR-UNTRUST icmp ping-death
set security screen ids-option SCR-UNTRUST icmp flood threshold 2
set security screen ids-option SCR-UNTRUST ip tear-drop

set security zones security-zone trust host-inbound-traffic system-services ping
set security zones security-zone trust interfaces ge-0/0/0.0
set security zones security-zone untrust screen SCR-UNTRUST
set security zones security-zone untrust host-inbound-traffic system-services ping
set security zones security-zone untrust interfaces ge-0/0/1.0

set security address-book global address V6-IN 2001:db8:1::0/64
set security policies default-policy deny-all
set security policies from-zone trust to-zone untrust policy ALLOW-V6 match source-address V6-IN destination-address any-ipv6 application any
set security policies from-zone trust to-zone untrust policy ALLOW-V6 then permit
set security policies from-zone untrust to-zone trust policy ALLOW-OUT-ICMP match source-address any destination-address any application junos-icmp-all
set security policies from-zone untrust to-zone trust policy ALLOW-OUT-ICMP then permit
commit and-quit
```

**Verification in `exam_cookbook_tests.rs`**: `case_11_sec_srx_screen_ids_and_ipv6_stateful_policies`
