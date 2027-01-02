# LiteJunosLab Development Roadmap

## Phase 1 — Core Skeleton, Modern Canvas, Junos CLI, L2/L3 Basics & Dual Packaging (Completed)
- Pure Safe Rust workspace (`junos-core` + `junos-gui`) with `#![forbid(unsafe_code)]`.
- Modern Slate Dark/Light logical topology canvas with flat 2D vector SVG icons, zoom/pan, Fit View, port picker cabling, 60-step labeled Undo/Redo, persistent device windows, and `.jlab` save/load with unsaved-changes guard.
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
- Built-in curated JNCIA / JNCIS-ENT / JNCIS-SP / JNCIA-SEC / JNCIS-SEC / JNCIA-MistAI practice library (10 labs) with automated `Verify` checks.

## Wave 1 & Round 2 (`675dc94`) — Full-Codebase Audit P0s, Phase B Fidelity, 10 Built-in Labs & JNCIA Phase C CLI (Completed)
- **All 23 Audit P0 Fixes (`audit_report.md` P0-1..P0-23) + All 24 Round 2 Audit Closures (`675dc94`)**:
  - *SRX Security, NAT & Policy*: Zone-based default-deny & SRX `host-inbound-traffic` enforcement; strict multi-device IPsec IKE/`st0` SA negotiation, `traffic-selector`/`proxy-identity`, and `establish-tunnels on-traffic`; ICMP error reverse-NAT/session lookup for transit `traceroute`; forward flow-session fast-path & PAT reverse port matching; explicit Proxy-ARP, NAT rule-set priority (`interface > zone > routing-instance`), and subnet-preserving Static/Source/Destination NAT; zero Fail-Open firewall/routing policy matching with full `route-filter`, `prefix-list`, `as-path` regex, `as-path-prepend`, and `community` actions.
  - *Control Plane, MPLS/VRF & IPv6*: Multi-round fixed-point control-plane convergence (`recompute_control_plane`); strict `inet.3` vs `inet.0` LDP/L3VPN separation and active-only `show route forwarding-table`; per-route ECMP policy enforcement (`forwarding_table_allows_ecmp_for_route` wired in data plane & RIB/FIB display); removal of all legacy `COMPAT_ALLOW_LEGACY_*` compat guards; RFC 3443 MPLS TTL propagation (`no-propagate-ttl`), `PopVrf`, and SVI/tagged framing; strict MP-BGP L3VPN `route-distinguisher`/`family inet-vpn` signaling and VRF PE-CE routing; overlapping multi-VRF `arp_cache_by_if` persistence; real IPv6 NDP NS/NA resolution & transient `#[serde(skip)] dynamic_routes_v6`.
  - *CLI, Apply-Groups, L2 & GUI/Host*: Unambiguous Junos CLI keyword abbreviation expansion & typo/ambiguity rejection; nested `apply-groups`, `<wildcard>` globs, and `apply-groups-except` unified via `effective_active_config`; ELS/Legacy port-security alignment; ambiguous `?`/`Tab` and bracket `[` completions; LAG `aeX` STP/VSTP/LACP & `minimum-links`; `show interfaces` terse/detail & `Protocol inet6` fidelity; live wall-clock `commit confirmed` countdown + rollback preservation + CLI/PC notifications; 60-step labeled Undo/Redo snapshots with coalescing & zero idle-frame topology cloning.
- **10 Built-in Curated Labs**:
  - `jncia-vlan-svi`, `jncis-ospf`, `jncis-rstp-lacp`, `jncis-bgp-policy`, `jncis-vrrp-nat`, `jncis-mpls-l3vpn`, `jncia-ipv6-fw-sec`, `jncia-sec-srx-zones-nat`, `jncis-sec-ipsec-vpn`, `jncia-mist-wireless`.
- **JNCIA Phase C CLI Extensions**:
  - `top <cmd>`, `exit|quit configuration-mode`, `wildcard range set|delete`, `load replace|patch|update`, `commit synchronize|at|full`, `clear system commit`, `restart`, `monitor`, `request system halt|zeroize|snapshot`, config-mode `help`, `set cli screen-length|timestamp` with interactive pager, and pipes `| no-more`, `| display detail|omit|json|set relative`, `| save`.

## Round 3 — Stage 1 & Stage 2 Fidelity, Packet Tracer OSI 1–7 Inspector & Chaos/Scale E2E Suite (Completed)
- **Stage 1 Regressions, Show Honesty & Platform Gating**:
  - Hardened CLI prefix-expansion against rewriting user-defined entity names (VLANs, addresses, applications) into keywords or existing entities; completed `poe interface` (`maximum-power`/`priority`/`telemetries`), compound `ospf stub no-summaries default-metric`, `apply-groups` metadata skipping, and `| display omit`/`json` `@inactive` fidelity.
  - Restricted `[edit security]`, `show/clear/request security`, and `Model: srx300` strictly to `DeviceKind::Srx` (eliminated `Router -> SRX300` masquerade).
  - Fixed all distorted `show` outputs using real protocol/engine state: `show security flow status|policies|nat|ipsec security-associations`, `show firewall log`, `show mpls lsp` (never fakes `Up` without RSVP-TE), `show arp [no-resolve]` / `show ipv6 neighbors` (`*_cache_by_if`), `show ospf neighbor|interface|database|route` (real RFC 2328 DR/BDR election, `PtToPt`, Intra/Inter/Ext1/Ext2, Type 1/2/3/4/5/7 LSAs), `show poe interface|controller`, `show bgp summary`, `show spanning-tree bridge|statistics`, and multi-path ECMP BGP-over-LDP `show route forwarding-table`.
  - Fixed `host/apps.rs` `push_v6_trace` unique monotonic IDs, `MAX_TRACE_LOG_ENTRIES` eviction, forwarded-hop `outputs`, `SimMode::Simulation` support, and full IPv6 filter context; unified single-source `compute_esp_spi` and `is_explicit_packet_mode_{v4,v6,family}`.
- **Stage 2 High-Frequency Junos CLI, Data-Plane & SRX Security Completeness**:
  - Operational `ssh <host|user@host> ["<cmd>"]` & `telnet <host> [port]`, advanced `ping`/`traceroute` (`do-not-fragment` with transit-hop ICMP Type 3 Code 4 MTU enforcement, `interface`, `tos`/DSCP, `bypass-routing`, `wait`, `as-number-lookup`), chained `| display inheritance | display set`, `| display inheritance no-comments`, `| refresh [sec]`, live UTC `set cli timestamp`, live `help apropos`, and `show security address-book`, `show security alg status`, `show security nat proxy-arp`, `show applications`.
  - Real L2/L3 LAG (`aeX`) multi-member L2/L3/L4 flow-hash load balancing & disconnect failover.
  - Real multi-hop WAN IPsec outer-ESP (`protocol == 50`, `EspHeader`) hop-by-hop routing & encryption-side outbound trace (both route-based `st0.x` and policy-based `then permit tunnel ipsec-vpn <vpn> [pair-policy <p>]`).
  - Expanded SRX security: 30 built-in `junos-*` applications (`BUILTIN_JUNOS_APPLICATIONS`), custom ICMP type/code matching, `wildcard-address` & `range-address`, `functional-zone management`, opt-in `from-zone <z> to-zone junos-host` data-plane policies, basic `[edit security alg]` (`STANDARD_JUNOS_ALGS`), control-plane explicit `packet-mode` awareness, stateless firewall `from address`/`prefix-list`/`dscp`/`icmp-code`, and honest BGP `family inet6` parsing.
- **Packet Tracer-Style Simulation, OSI 1–7 Inspector & Pure-Rust `.pcap` Export**:
  - Clickable animated canvas packet envelopes (`ui.interact` hover tooltip + click-to-inspect), structured `In Layers` vs `Out Layers` OSI L1–L7 comparison table (rendering `icmp_embedded_v4`/`v6`, `EspHeader`, MPLS stack, 802.1Q, NAT/PAT diffs), protocol filter chips & search bar across full 2,000-entry virtualized trace log, playback speed slider (`0.2x..=3.0x`), Prev/Next navigation, Copy Trace, CLI pager key-leak fix, and zero-dep `#![forbid(unsafe_code)]` libpcap v2.4 `.pcap` export.
- **Comprehensive Automated Test Pyramid**:
  - P1 Chaos/Failover Matrix (OSPF ABR, BGP RR withdrawal, VSTP root link, VRRP `preempt`/`no-preempt`, LACP `minimum-links`, multi-hop IPsec `on-traffic` reset/re-trigger), P3 real `SimEngine -> Inspector` + `.pcap` wire roundtrip tests, P4 all-10-labs & stateful `.jlab` roundtrip tests, and P5 headless `egui` GUI + 24-device (`DeviceId >= 100`) MPLS L3VPN scale + >2,050 mixed IPv4/IPv6 trace eviction stress tests.

## Sprint 4.0 (Track 0) — Hardening, Protocol Isolation & Packet/GUI Fidelity (Completed)
- **Data-Plane, IPsec & SRX Hardening (`T0-01`..`T0-04`)**:
  - `T0-01`: Added serde-backwards-compatible `InnerEspMeta` snapshot/restore on `EthernetFrame`/`FrameMetaV4`, preserving inner `tcp_flags`, `icmp_embedded_v4`/`v6`, `icmp_code`, `df`, `dscp`, and `l3_data_bytes` across IPsec ESP encapsulation/decapsulation for multi-hop encrypted traceroute and PMTUD.
  - `T0-02`: Skipped WAN ingress stateless firewall filter & Screen re-checks on policy-based IPsec decapsulation re-entry (`from_ipsec_decap = true`) while keeping unencrypted WAN plaintext strictly blocked.
  - `T0-03`: Enforced SRX `from-zone <z> to-zone junos-host` policy on IPv6 `probe_ipv6_l4` local traffic (respecting explicit `packet-mode` and logging `RT_FLOW_SESSION_CREATE`/`DENY`).
  - `T0-04`: Fixed `from address`/`from prefix-list` + `except` independent per-IP evaluation in IPv4/IPv6 stateless firewall filters; added CLI `icmp6-type`/`icmp6-code` aliases & auto-inference (`is_v6 = true`, `protocol = icmp6`, Type 128) and converted all security policy tests to real CLI `cfg_commit`.
- **CLI, VRF & OSPF Isolation (`T0-05`..`T0-07`)**:
  - `T0-05`: Wired operational `ssh` & `telnet` `[source <ip>] [routing-instance <name>]` end-to-end through `SimEngine::probe_service_with_options`, with strict syntax/VRF/source-bind validation and CLI completions.
  - `T0-06`: Isolated OSPF Type 2 Network LSAs by `(vrf, area)` and reachable partition, blocked pure Stub internal routers from injecting Type 5 LSAs, fixed NSSA ABR Type 7 / translated Type 5 / `area-range [restrict]` LSDB fidelity, reported true DR/BDR Router IDs in `OspfInterfaceState`, and added `show ospf <subcmd> [instance <name>]` powered by single-pass `_all_instances` helpers.
  - `T0-07`: Aligned IPsec SA arrow direction (`<` inbound / `>` outbound) and restricted `interfaces st0` strictly to `DeviceKind::Srx`.
- **`.pcap`, Inspector, Canvas & Terminal Parity (`T0-08`..`T0-12`)**:
  - `T0-08`: Fixed `.pcap` ESP gating (`proto == 50` only), authentic ICMPv6/ICMPv4 embedded error headers, BPDU 802.3 length (`0x0027`), EAPoL RFC 3748 framing, NDP RA PIO, and DHCP options.
  - `T0-09`: Eliminated false `SNAT`/`DNAT`/`PAT` OSI diff tags on ESP encap/decap & ICMP/local replies, switched `LAG Member` lookup to authoritative `dev.lag_members`, displayed `DSCP`/`DF`, and aligned `Copy Trace` with `inspector_selected_output_idx`.
  - `T0-10`: Fixed canvas forwarded-envelope focus highlighting, parallel LAG normal-vector alignment & per-link stacking, and stable packet-envelope `egui::Id`s.
  - `T0-11`: Added `TraceFilterCache` on `LabApp` to eliminate per-frame trace filtering allocations and extended Inspector search to cover `rec.outputs`.
  - `T0-12`: Wired `swallow_non_pager_text_events` into PC SSH and RS-232 serial terminal pagers so pager navigation never leaks keystrokes into command input.

## Stage 3 — JNCIS-ENT & JNCIS-SP Core Protocols (In Progress)
- [x] **IPv6 Dynamic Routing (Track 1A / Sprint 4.1b)**: Full `OSPFv3` (`protocols ospf3` global & routing-instances, link-local EUI-64 adjacencies including unnumbered `family inet6`, multi-area Intra/Inter/Stub/NSSA/External/`area-range`/ECMP, SRX `host-inbound-traffic protocols ospf3`, and live `show ospf3 neighbor|interface|database|route|overview [instance <name>]`), full MP-BGP `family inet6 unicast` (pure IPv6 peers, IPv6 `local-address`, eBGP/iBGP/RR/`next-hop self`/export policy/strict family gating, `show bgp summary|neighbor` & `clear bgp neighbor <ipv6>`), IPv6 IS-IS (`family inet6` L1/L2/ATT `::/0`/L1->L2 leaking), `6PE` (`family inet6 labeled-unicast explicit-null` + `protocols mpls ipv6-tunneling`, Explicit Null Label `2`) & `6VPE` (`family inet6-vpn unicast` + `<vrf>.inet6.0` `PopVrf`) over IPv4-only MPLS LDP cores with OSI Inspector & `.pcap` IPv6-over-MPLS fidelity, plus full IPv6 operational CLI parity (`ping`/`traceroute` `tos`/`bypass-routing`/`do-not-fragment` ICMPv6 Packet Too Big Type 2 Code 0/`interface`/`routing-instance`, `ssh`/`telnet <ipv6> [source] [routing-instance]`, `show ipv6 neighbors no-resolve`).
- [x] **Protocol-Independent Routing (Track 1B)**: `routing-options aggregate` & `generate` routes (global & routing-instances, IPv4 & `rib inet6.0`, `defaults`, `policy` contributor filtering, `Discard`/`Reject` & primary contributor next-hop inheritance, `show route detail` `Contributing Routes:`, BGP/OSPF automatic advertisement & withdrawal), `rib-groups` (`interface-routes`, `static`, `ospf`, `isis`, `rip`, `bgp`) & `instance-import`/`instance-export` with `from instance` policy matching and loop-free cross-VR forwarding, and static route recursive `resolve` (with IGP withdrawal tracking & bounded recursion) + `next-table` redirection (with cycle & hop-depth loop guards).
- [ ] **RSVP-TE & MPLS TE LSPs**: `protocols rsvp`, `protocols mpls label-switched-path` (ERO/CSPF/bandwidth/primary-secondary/FRR), `inet.3` preference 7 > LDP 9, and live `show rsvp` / `show mpls lsp` active LSP sessions.
- [ ] **Enterprise Resiliency, Tunneling & L2 Access Security**: `bfd` (`bfd-liveness-detection` for OSPF/BGP/IS-IS/static), GRE tunnels (`gr-0/0/0`), VRRP interface/route `track`, OSPF `virtual-link`, BGP `show route advertising-protocol`/`receive-protocol` & `confederation`/`remove-private`, DHCP Snooping (`dhcp-security`), Dynamic ARP Inspection (DAI), IP Source Guard (IPSG), BPDU/Root/Loop Protect, multi-instance MSTP, `vrf-import`/`vrf-export`, `vrf-table-label`, and basic `l2circuit` / `vpls`.

## Stage 4 — JNCIS-SEC Depth & Control-Plane Visualization (Upcoming)
- [ ] **SRX Chassis Cluster HA & Deep Flow Engine**: Chassis Cluster HA (`reth` / Redundancy Groups), stateful TCP 3-way handshake / state machine & `[edit security flow]` enforcement (`tcp-rst`, `syn-check` / SYN-flood), deeper ALG payload rewriting (FTP/SIP/DNS), AppSecure / Unified Policy / UTM / IDP, and `family ethernet-switching` L2 firewall filters.
- [ ] **Packet Tracer-Grade Control-Plane Visualization & Ergonomics**: Periodic/triggered control-plane packet visualization on canvas & Inspector (OSPF Hello/LSA, BGP Open/Update, STP BPDU, LACP, VRRP, IKE), multi-AP seamless roaming visualization, and custom lab authoring metadata editor.
