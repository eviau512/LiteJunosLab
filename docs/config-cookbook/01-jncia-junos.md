# Part 1: JNCIA-Junos Configuration Cookbook (Cases 01–02)

## Case 01: Day-0 Device Setup & Configuration Lifecycle

**Exam Objectives (`JNCIA-Junos`)**:
- `configure`, `configure exclusive`, `configure private`, multi-admin lock isolation
- `annotate`, `protect` / `unprotect`, `deactivate` / `activate`, `edit` / `top`
- `commit comment`, `commit confirmed <minutes>` auto-rollback, `save`, `rollback 1`, `rollback rescue`, `request system configuration rescue save`
- `show | display set`, `show system | display xml`, `show | compare rollback 1`, `file list`

### CLI Workflow (`R1`)

```junos
# Admin A: Initial baseline + comment + protect + file save + rescue
configure
set system host-name R1-CORE
set system domain-name lab.local
set interfaces lo0 unit 0 family inet address 1.1.1.1/32
annotate system domain-name "Primary corporate DNS domain"
edit system
protect domain-name
top
commit comment "Day0 baseline"
save baseline.cfg
exit
request system configuration rescue save

# Exclusive mode lock & protect guard
configure exclusive
set system domain-name hacked.local    ! rejected: statement is protected
set system host-name TEMP
exit                                    ! discards uncommitted changes & releases lock

# Private mode isolation (cannot run commit confirmed / rollback)
configure private
set interfaces ge-0/0/0 unit 0 family inet address 10.9.9.1/30
exit

# Commit confirmed auto-rollback verification (60s timer)
configure
set system host-name R1-TEMP-CONFIRM
commit confirmed 1

# Deactivate / Display / Compare / Rollback to Rescue
edit system
unprotect domain-name
deactivate domain-name
top
show | display set
show system | display xml
show | compare rollback 1
rollback rescue
commit and-quit
file list
```

**Verification in `exam_cookbook_tests.rs`**: `case_01_jncia_day0_config_lifecycle`

---

## Case 02: Router-on-a-Stick (ROAS), Floating Static Routes & `lo0` RE Protection Filter

**Exam Objectives (`JNCIA-Junos`)**:
- 802.1Q trunk (`SW-ROAS`) + Router sub-interfaces (`vlan-tagging`, `unit 10 vlan-id 10`, `unit 20 vlan-id 20`)
- Floating static route with `qualified-next-hop ... preference 25` and `discard` route
- Stateless firewall filter (`PROTECT-RE`) applied input on `lo0.0` with `count`, `accept`, `reject`
- Routing policy evaluation via `test policy EXPORT-STATIC 172.16.50.0/24`

### Topology

```text
PC1-V10 (10.10.0.10/24, gw 10.10.0.1)
   │ [access v10]
SW-ROAS
   │ [trunk v10, v20]
R1-ROAS ── ge-0/0/1 (10.0.12.1/30, primary) ── R2-CORE ── SRV (172.16.50.10/24)
        └── ge-0/0/2 (10.0.21.1/30, pref 25) ──┘
```

### `SW-ROAS` (L2Switch, ELS)

```junos
set system host-name SW-ROAS
set vlans v10 vlan-id 10
set vlans v20 vlan-id 20
set interfaces ge-0/0/0 unit 0 family ethernet-switching interface-mode access
set interfaces ge-0/0/0 unit 0 family ethernet-switching vlan members v10
set interfaces ge-0/0/1 unit 0 family ethernet-switching interface-mode trunk
set interfaces ge-0/0/1 unit 0 family ethernet-switching vlan members [ v10 v20 ]
commit and-quit
```

### `R1-ROAS` (Router)

```junos
set system host-name R1-ROAS
set interfaces lo0 unit 0 family inet address 10.255.0.1/32
set interfaces ge-0/0/0 vlan-tagging
set interfaces ge-0/0/0 unit 10 vlan-id 10
set interfaces ge-0/0/0 unit 10 family inet address 10.10.0.1/24
set interfaces ge-0/0/0 unit 20 vlan-id 20
set interfaces ge-0/0/0 unit 20 family inet address 10.20.0.1/24
set interfaces ge-0/0/1 unit 0 family inet address 10.0.12.1/30
set interfaces ge-0/0/2 unit 0 family inet address 10.0.21.1/30

set routing-options static route 172.16.50.0/24 next-hop 10.0.12.2
set routing-options static route 172.16.50.0/24 qualified-next-hop 10.0.21.2 preference 25
set routing-options static route 198.51.100.0/24 discard

set firewall family inet filter PROTECT-RE term allow-icmp from protocol icmp
set firewall family inet filter PROTECT-RE term allow-icmp then count cnt-icmp
set firewall family inet filter PROTECT-RE term allow-icmp then accept
set firewall family inet filter PROTECT-RE term allow-ssh from protocol tcp
set firewall family inet filter PROTECT-RE term allow-ssh from destination-port ssh
set firewall family inet filter PROTECT-RE term allow-ssh then accept
set firewall family inet filter PROTECT-RE term block-rest then count cnt-drop
set firewall family inet filter PROTECT-RE term block-rest then reject
set interfaces lo0 unit 0 family inet filter input PROTECT-RE

set policy-options policy-statement EXPORT-STATIC term t1 from protocol static
set policy-options policy-statement EXPORT-STATIC term t1 from route-filter 172.16.50.0/24 exact
set policy-options policy-statement EXPORT-STATIC term t1 then accept
commit and-quit
```

### `R2-CORE` (Router)

```junos
set system host-name R2-CORE
set interfaces ge-0/0/0 unit 0 family inet address 10.0.12.2/30
set interfaces ge-0/0/1 unit 0 family inet address 10.0.21.2/30
set interfaces ge-0/0/2 unit 0 family inet address 172.16.50.1/24
set routing-options static route 10.10.0.0/24 next-hop 10.0.12.1
set routing-options static route 10.10.0.0/24 qualified-next-hop 10.0.21.1 preference 25
commit and-quit
```

### Operational Verification

```junos
show firewall
test policy EXPORT-STATIC 172.16.50.0/24
```

**Verification in `exam_cookbook_tests.rs`**: `case_02_jncia_roas_floating_static_and_lo0_filter`
