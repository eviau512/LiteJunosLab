# LiteJunosLab Exam Configuration Cookbook

This cookbook provides **13 end-to-end, exam-grade Junos OS and Mist AI / Campus wireless configuration cases** spanning five Juniper certification tracks supported by LiteJunosLab. Every CLI snippet in this cookbook is verified in CI/automation by the Rust integration suite [`crates/junos-core/tests/exam_cookbook_tests.rs`](../../crates/junos-core/tests/exam_cookbook_tests.rs).

## Exam Coverage Matrix

| Track | Exam Scope | Cases | Cookbook File |
| :--- | :--- | :--- | :--- |
| **JNCIA-Junos** | Configuration lifecycle, ROAS, floating/discard statics, `lo0` RE protection filter, `test policy` | Cases 01–02 | [`01-jncia-junos.md`](./01-jncia-junos.md) |
| **JNCIS-ENT / JNCIP-ENT** | Mixed ELS/Legacy trunk + native VLAN + LACP `ae0` + RSTP, 802.1X + port-security + DHCP relay + VRRP failover, multi-area OSPF + export, IS-IS + BGP RR + `local-preference` + `prefix-list`, `virtual-router` VRF + IPv6 dual-stack | Cases 03–07 | [`02-jncis-jncip-ent.md`](./02-jncis-jncip-ent.md) |
| **JNCIA-SEC / JNCIS-SEC** | SRX 3-zone policies + address-book + custom apps + `insert ... before` + flow/log, Full NAT (Source/Off, Static 1:1, Destination port forward + Proxy-ARP), Route-based IKE/IPsec `st0.0` lifecycle, Screen IDS + IPv6 stateful policies | Cases 08–11 | [`03-jncia-jncis-sec.md`](./03-jncia-jncis-sec.md) |
| **JNCIS-SP (Core)** | MPLS + LDP (`mpls.0` Swap/Pop/PHP) + Dual-tenant MP-BGP L3VPN VRF isolation | Case 12 | [`04-jncis-sp-mistai.md`](./04-jncis-sp-mistai.md) |
| **JNCIA-MistAI** | Routed CAPWAP AP adoption to Mist AC + multi-SSID VLAN tagging (`Corp-WiFi` / `Guest-WiFi`) + VLAN/filter client isolation | Case 13 | [`04-jncis-sp-mistai.md`](./04-jncis-sp-mistai.md) |

*(Tracks out of scope for LiteJunosLab hardware/feature emulation—EVPN-VXLAN DC, PyEZ/Netconf DevOps, JNCIP-SEC UTM/HA, and JNCIP-MistAI Marvis cloud—are intentionally omitted.)*

## Verification Command

```powershell
cargo test -p junos-core --test exam_cookbook_tests
```

## Simulator Bugs Caught & Fixed by This Cookbook

Building and running these 13 end-to-end cases surfaced 7 real simulator bugs in `crates/junos-core/src/`, all resolved and regression-tested:

| Case | File / Function | Root Cause Found | Fix Implemented |
| :--- | :--- | :--- | :--- |
| Case 02 | `crates/junos-core/src/junos/cli.rs` (`execute_test`) | `test policy <pol> <prefix>` passed `None` as `source_proto`, so `from protocol static\|ospf\|direct` always returned `Rejected`. | Resolve `source_proto` from `dev`'s Direct, Static, and lowest-preference Global Dynamic routes before calling `evaluate_export_policy`. |
| Case 03 | `crates/junos-core/src/engine.rs` (`build_egress_l2_frame`) | Trunk egress checked `!allowed_vlans.contains(&vlan_id)` without allowing `*native_vlan == Some(vlan_id)`, breaking asymmetric ELS/Legacy native VLAN trunks. | Accept `allowed_vlans.contains(&vlan_id) \|\| *native_vlan == Some(vlan_id)` on trunk egress while keeping native frames untagged. |
| Case 03 | `crates/junos-core/src/engine.rs` (`svi_switch_egress_with_pending`) | SVI ARP miss flooded raw member interfaces instead of deduplicating LAG bundles (`aeX`), missing LAG trunk configuration during ARP broadcast. | Resolve `dev.lag_members` and deduplicate via `flooded_lags` matching `svi_switch_egress`. |
| Case 04 | `crates/junos-core/src/protocols/mpls_vrf.rs` (`recompute_vrrp`) | Switch `mac_table` retained the shared VRRP virtual MAC (`00:00:5e:00:01:<gid>`) pointing to the old Master's trunk after `irb.<vid> disable` caused failover. | Snapshot `(is_master, master_ip)` and flush changed VRRP virtual MACs from switch MAC tables on failover. |
| Case 05 / 12 | `crates/junos-core/src/protocols/ospf.rs` (`recompute_ospf_scope`, `parse_ospf_cfg`) | OSPF export skipped `Discard`/`Reject` static routes, and `protocols ospf area <id> interface all` wasn't expanded to IPv4 interfaces in scope. | Include `RouteNextHop::Discard \| RouteNextHop::Reject` in OSPF external export and expand `interface all` per VRF/global scope. |
| Case 08 / 09 / 11 | `crates/junos-core/src/junos/config_tree.rs` (`ConfigNode::set` / `would_clobber_protected`) | Compound single-line `set ... match source-address ... destination-address ... application ...` and `set applications application ... protocol ... destination-port ...` nested subsequent attributes as children of the first value instead of siblings. | Added `split_compound_set_tokens` (bracket-aware) to split multi-attribute single-line `set` statements cleanly while preserving protect checks. |
| Case 13 | `crates/junos-core/src/wireless.rs` (`sync_ap_adoptions`) | `sync_ap_adoptions` only matched `ac.mgmt_ip` and cleared `adopted_by` when CAPWAP AC was addressed via a routed L3 `ge-0/0/0` IP. | Match both `ac.mgmt_ip` and `dev.primary_l3_ips()` on Mist/WLC controllers. |
