# LiteJunosLab

> [!NOTE]
> The program is made by Gemini 4 models, quite a lot of features might not implemented due to serious model hallucination or over confidence, please notify me via GitHub Issue if you've meet any

An English-only, pure-Rust (`#![forbid(unsafe_code)]`), lightweight logical network simulator tailored for **JNCIA / JNCIS** certification practice.

> **Disclaimer**: *LiteJunosLab is an unofficial educational network simulator and is not affiliated with, endorsed by, or sponsored by Juniper Networks or Hewlett Packard Enterprise.*

## Key Features

- **Streamlined 7-SKU Palette**:
  - **Router** (`vMX-Lite`): L3 routing (`inet.0`, `inet6.0`, `inet.3`, `mpls.0`), OSPF, IS-IS, RIP, BGP, VRRP, MPLS/LDP, L3VPN VRFs, NAT, and stateless firewall filters
  - **L2 Switch** (`EX-L2`): 8-port switch with one-click **Modern ELS** vs **EX2200-C Legacy Non-ELS** CLI parity
  - **L3 Switch** (`EX-L3`): 8-port L3 switch supporting both **ELS (`irb.X`)** and **Legacy (`vlan.X`)** SVI modes
  - **WLC-Classic**: Enterprise local Wireless LAN Controller with classic tabbed Web UI & CAPWAP AP adoption
  - **Mist-AC**: Modern cloud-style Wireless Controller with Mist-inspired Web UI & CAPWAP AP adoption
  - **Wireless AP** (`AP-Lite`): Lightweight Access Point with controller discovery/adoption and multi-SSID VLAN mapping
  - **PC / Host**: Wired (`eth0`) + Wireless (`wlan0`) workstation with full desktop suite: IPv4/IPv6 config, DHCP DORA & RS/RA SLAAC, 802.1X supplicant, DNS client, native Web Browser, host Firewall, Email, FTP, TFTP, SSH, SNMP, Traffic Generator, local Services, and Terminal (`ipconfig`, `ipv6config`, `ping`, `traceroute`, `arp -a`, `nslookup`, `netstat`, etc.)
- **Authentic Junos CLI**:
  - Operational (`>`) & Configuration (`#`) modes, candidate vs active config, `edit` / `up` / `top`, `set` / `delete` / `deactivate` / `activate` / `annotate`, `show | display set`, `show | compare`, `commit check`, live `commit confirmed` countdown timer, `rollback 0..49`, Rescue Config, `?` context help, `Tab` / `Space` completion, `^` syntax error caret, and Emacs/tcsh keyboard shortcuts (`Alt+B/F/D/Backspace`, `Ctrl+A/E/B/F/D/H/K/U/W/Y/T/P/N/C/L/R`).
- **Control & Data Plane Simulation**:
  - **L2**: Ethernet II, 802.1Q Access/Trunk/Native VLAN tagging, MAC learning, LLDP neighbor discovery, STP/RSTP/MSTP/VSTP with BPDU exchange and canvas `FWD`/`BLK` port-role badges, LAG/LACP (`aeX`), Port Security (`mac-limit`, `static-mac`/`allowed-mac`, `shutdown`), and 802.1X EAPoL.
  - **L3 & Security**: IPv4/IPv6 static & floating routes, NDP RS/RA SLAAC, OSPFv2 SPF, IS-IS SPF, RIP, EBGP/IBGP + Route Reflector (`cluster`) + `policy-options` (`prefix-list`, `route-filter`, `policy-statement`, `next-hop self`), VRRP gateway redundancy, stateless `firewall` filters (`inet`/`inet6` & `lo0`), Source PAT / Static 1:1 NAT, and Junos DHCP Server & Relay.
  - **MPLS & VPN**: LDP label distribution (`inet.3`, `mpls.0`), LFIB `Push` / `Swap` / `Pop` (PHP), and MP-BGP L3VPN (`instance-type vrf` / `vrf-target`) with Packet Inspector label-stack decoding.
- **Curated Lab Library & Ergonomic Workspace**:
  - **7 built-in labs** (`jncia-vlan-svi`, `jncis-ospf`, `jncis-rstp-lacp`, `jncis-bgp-policy`, `jncis-vrrp-nat`, `jncis-mpls-l3vpn`, `jncia-ipv6-fw-sec`) with one-click automated verification.
  - **Realtime** and **Simulation** (single-step) modes with L2/L3/MPLS Packet Inspector, persistent CLI/PC windows, 40-step Undo/Redo (`Ctrl+Z`/`Ctrl+Y`), Fit View, hover link tooltips, and `.jlab` unsaved-changes guard.

## Building & Testing

```powershell
# Run clippy lints (strict, zero warnings)
cargo clippy --workspace --all-targets -- -D warnings

# Run all workspace unit & integration tests
cargo test --workspace

# Run GUI in development
cargo run -p junos-gui

# Build single-file portable .exe + All-Users installer (if Inno Setup 7/6 is installed)
powershell -ExecutionPolicy Bypass -File installer\build-release.ps1
```

## Windows Distribution

- **Portable Single-File**: `dist\LiteJunosLab-portable.exe` (zero external DLLs or runtime dependencies).
- **All-Users Installer**: `dist\LiteJunosLab-Setup.exe` via [installer/LiteJunosLab.iss](installer/LiteJunosLab.iss) (installs to `C:\Program Files\LiteJunosLab` for all users and associates `.jlab` lab files).

## License

Licensed under the [GNU General Public License v3.0](LICENSE).
