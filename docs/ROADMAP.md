# LiteJunosLab Development Roadmap

## Phase 1 — Core Skeleton, Modern Canvas, Junos CLI, L2/L3 Basics & Dual Packaging (Completed)
- Pure Safe Rust workspace (`junos-core` + `junos-gui`) with `#![forbid(unsafe_code)]`.
- Modern Slate Dark/Light logical topology canvas with flat 2D vector SVG icons, zoom/pan, Fit View, port picker cabling, 40-step Undo/Redo, persistent device windows, and `.jlab` save/load with unsaved-changes guard.
- Junos CLI engine (Operational/Config, Candidate/Active, live `commit confirmed` countdown, `rollback 0..49`, Rescue, `?`/`Tab`/`Space` completion, Emacs/tcsh shortcuts, ELS vs EX2200-C Legacy Non-ELS CLI parity).
- Discrete-event L2/L3 engine (Ethernet II, 802.1Q Access/Trunk/Native, MAC learning, ARP, IPv4, ICMP, Static Routes, `irb.X`/`vlan.X`).
- L2/L3 Packet Inspector & Realtime/Simulation single-step mode.
- Full Packet Tracer-style PC Desktop suite (IPv4/IPv6, DHCP, SLAAC, DNS, Web Browser, Host Firewall, Email/FTP/TFTP/SSH/SNMP/Traffic Gen/Services, Terminal) + `WLC-Classic` & `Mist-AC` zero-lag management UIs.
- Windows single-file portable `.exe` + All-Users Inno Setup installer script.

## Phase 2 — Complete JNCIA-Junos Capabilities (Completed)
- `inet.0`/`inet6.0` route preferences and qualified/floating static routes.
- OSPFv2 SPF & RIP dynamic routing.
- `policy-options` (`policy-statement`, `prefix-list`, `route-filter`) & Stateless `firewall` filters (`inet`/`inet6` & `lo0` RE protection) with packet counters.
- LLDP neighbor discovery, Junos DHCP Server & Relay, and Source PAT / Static 1:1 NAT.

## Phase 3 — JNCIS-ENT Deep Protocols (Completed)
- STP / RSTP / MSTP / VSTP with BPDU exchange, root bridge election, and canvas `FWD`/`BLK` port-role badges + hover tooltips.
- LAG / LACP (`ae` interfaces), Port Security (`mac-limit`, `static-mac`/`allowed-mac`, `shutdown`), and 802.1X EAPoL port authentication.
- IS-IS SPF (`family iso` / NET) and BGP (IBGP/EBGP, attributes, Route Reflector `cluster`, `next-hop self`).
- Routing Instances (`virtual-router` / `vrf`), VRRP (`vrrp-group`), and IPv6 NDP RS/RA SLAAC.

## Phase 3.5 — JNCIS-SP Extensions (Completed)
- MPLS data plane (`inet.3`, `mpls.0`, Push/Swap/Pop/PHP) with Packet Inspector label-stack badges and decoding.
- LDP label distribution.
- MP-BGP L3VPN (`instance-type vrf`, `route-distinguisher`, `vrf-target`, PE-CE isolation).

## Phase 4 — Wireless CAPWAP & Curated Lab Library (Completed)
- Routed CAPWAP AP discovery/adoption across L2/L3 boundaries.
- Built-in curated JNCIA / JNCIS-ENT / JNCIS-SP / JNCIA-SEC / JNCIS-SEC / JNCIA-MistAI practice library with automated `Verify` checks.

## Wave 1 — Full-Codebase Audit P0s, Phase B Fidelity, 10 Built-in Labs & JNCIA Phase C CLI (Completed)
- **All 23 Audit P0 Fixes (`audit_report.md` P0-1..P0-23)**:
  - *SRX Security, NAT & Policy (`P0-1`..`P0-7`, `P0-15`)*: Zone-based default-deny & SRX `host-inbound-traffic` enforcement; strict multi-device IPsec IKE/`st0` SA negotiation & ESP headers; ICMP error reverse-NAT/session lookup for transit `traceroute`; forward flow-session fast-path & PAT reverse port matching; explicit Proxy-ARP, NAT rule-set priority (`interface > zone > routing-instance`), and subnet-preserving Static/Source/Destination NAT; zero Fail-Open firewall/routing policy matching with full `route-filter` (`exact`/`orlonger`/`longer`/`upto`/`prefix-length-range`/`through`), `prefix-list`, `as-path` regex, `as-path-prepend`, and `community` actions.
  - *Control Plane, MPLS/VRF & IPv6 (`P0-8`..`P0-14`)*: Multi-round fixed-point control-plane convergence (`recompute_control_plane`); strict `inet.3` vs `inet.0` LDP/L3VPN separation and active-only `show route forwarding-table`; MPLS TTL propagation (`no-propagate-ttl`), `PopVrf`, and SVI/tagged framing; strict MP-BGP L3VPN `route-distinguisher`/`family inet-vpn` signaling and VRF PE-CE BGP/IS-IS/RIP/OSPF; VRF isolation & `<vrf>.inet6.0`; real IPv6 NDP NS/NA resolution & `DynamicRouteV6`; floating static vs BGP route preference handling.
  - *CLI, Apply-Groups, L2 & GUI/Host (`P0-16`..`P0-23`)*: Unambiguous Junos CLI keyword abbreviation expansion & typo/ambiguity rejection; nested `apply-groups`, `<wildcard>` globs, and `apply-groups-except` unified via `effective_active_config`; ELS/Legacy port-security alignment; ambiguous `?`/`Tab` and bracket `[` completions; LAG `aeX` STP/VSTP/LACP & `minimum-links`; `show interfaces` terse/detail & `Protocol inet6` fidelity; real wall-clock `commit confirmed` countdown + rollback preservation + CLI/PC notifications; labeled Undo/Redo snapshots covering CLI/PC edits with full post-undo resync.
- **Phase B Protocol, Engine, CLI, GUI & Host Fidelity**:
  - OSPF (canonical Area ID, RID/mask/MTU/timer/area-type checks, E1 vs E2, Stub/Totally Stubby/NSSA, ABR `area-range`), IS-IS (separate L1/L2 SPF, ATT-bit, L1->L2 leaking), BGP (RFC 4271/4456 9-step selection, RR `ORIGINATOR_ID`/`CLUSTER_LIST`, `local-address`, `local-as`, `multipath`, RFC 1997 `no-export`/`no-advertise`), RIP (authentic Junos default reject-all export), VRRP (`vrrp-group 0..=255`, `priority 1..=255`, `no-preempt` state preservation across commits), Wireless (PoE-disabled & disabled-SSID teardown).
  - GUI SRX Security Summary card, unified switch OS toggle migration, remote session lock cleanup, Packet Inspector decoding (`MPLS EXP/TTL/BoS`, `ESP SPI/Seq/Outer/Algos`, `TcpFlags`, `NDP RS/RA/NS/NA`, `DHCP Opt1/3/6/54`), genuine hop-by-hop IPv6 L4 host probing, and PC DHCP subnet/server-IP enforcement.
- **10 Built-in Curated Labs**:
  - `jncia-vlan-svi`, `jncis-ospf`, `jncis-rstp-lacp`, `jncis-bgp-policy`, `jncis-vrrp-nat`, `jncis-mpls-l3vpn`, `jncia-ipv6-fw-sec`, `jncia-sec-srx-zones-nat`, `jncis-sec-ipsec-vpn`, `jncia-mist-wireless` (zero-error commit validation + honest verification).
- **JNCIA Phase C CLI Extensions**:
  - `top <cmd>`, `exit|quit configuration-mode`, `wildcard range set|delete`, `load replace|patch|update`, `commit synchronize|at|full`, `clear system commit`, `restart`, `monitor`, `request system halt|zeroize|snapshot`, config-mode `help`, `set cli screen-length|timestamp`, and pipes `| no-more`, `| display detail|omit|json|set relative`, `| save`.

## Wave 2 — Phase C (`< JNCIP` Exam Syllabus) TODO Checklist (Planned)
- [ ] **IPv6 Dynamic Routing**: `OSPFv3` (`protocols ospf3`), IPv6 MP-BGP (`family inet6 unicast`), and IPv6 IS-IS (`family inet6`) installing into `inet6.0` / `<vrf>.inet6.0` (`DynamicRouteV6`).
- [ ] **Advanced Routing & Policy**: `routing-options aggregate` and `generate` routes, `rib-groups` cross-table leaking (`inet.0`/`inet6.0`/`<ri>.inet.0`), and `next-table` static / Filter-Based Forwarding redirection.
- [ ] **Resiliency, Tunneling & L2 Access Security**: `bfd` (`bfd-liveness-detection` for OSPF/BGP/IS-IS/static), GRE tunnels (`gr-0/0/0`), DHCP Snooping (`dhcp-security`), and Dynamic ARP Inspection (DAI).
- [ ] **Service Provider MPLS & VPNs**: `RSVP-TE` (`protocols rsvp` & `protocols mpls label-switched-path` with ERO/CSPF), `6PE` / `6VPE` (`family inet6-vpn` / `ipv6-tunneling`), `l2circuit` (Martini pseudowires), and `vpls` (`instance-type vpls`).
- [ ] **SRX Security Depth**: Policy-based IPsec VPN (`then permit tunnel ipsec-vpn`), Application Layer Gateways (ALG: FTP/SIP/DNS/ICMP), TCP `syn-check` / SYN-flood protection, and `tcp-rst` on security policy reject / session drop.
- [ ] **Cleanup & Ergonomics**: Flip temporary legacy compat guards (`COMPAT_ALLOW_LEGACY_*` in `mpls_vrf.rs` / `bgp_isis.rs`) after migrating legacy tests, wire per-route `forwarding_table_allows_ecmp_for_route` in `engine.rs`, multi-AP seamless roaming visualization, `.pcap` export, and custom lab authoring metadata editor.
