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
- Built-in 7-lab JNCIA / JNCIS-ENT / JNCIS-SP practice library with automated `Verify` checks (`jncia-vlan-svi`, `jncis-ospf`, `jncis-rstp-lacp`, `jncis-bgp-policy`, `jncis-vrrp-nat`, `jncis-mpls-l3vpn`, `jncia-ipv6-fw-sec`).

## Phase 5 — Future Enhancements (Planned)
- OSPFv3 (IPv6) & Filter-Based Forwarding / `rib-groups`.
- Multi-AP seamless wireless client roaming visualization on canvas.
- Interactive multi-hop packet capture export (`.pcap`) & custom user lab authoring metadata editor.
