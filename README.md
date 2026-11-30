


Rocky beacons setup and test
```bash
TGT="salt-minion-* and G@os:Rocky"

salt -C "$TGT" saltutil.sync_all
salt -C "$TGT" saltutil.refresh_pillar
salt -C "$TGT" beacons.reset
salt -C "$TGT" beacons.list
salt -C "$TGT" beacons.list return_yaml=False --out=json --static | jq 'map_values(keys)'

for c in sysctl sshd sudoers file_modes selinux auditd firewalld; do     printf '%-11s ' "$c";     salt -C "$TGT" linux_hardening.remediate $c --out=json --static |       jq -r '[.[]] | group_by(.) | map("\(.[0]) x\(length)") | join(", ")';   done


salt -C "$TGT" cmd.run 'chmod 0755 /etc/cron.d; sysctl -w kernel.kptr_restrict=0; sysctl -w kernel.dmesg_restrict=0; firewall-cmd --permanent --add-port=9101/tcp; firewall-cmd --reload; sed -i -E "s/^([[:space:]]*MaxAuthTries)[[:space:]]+.*/\1 6/" /etc/ssh/sshd_config.d/00-salt.conf; systemctl reload sshd'
```

Ubuntu beacons setup and test
```bash
salt -C "G@os:Ubuntu" saltutil.sync_all
salt -C "G@os:Ubuntu" saltutil.refresh_pillar
salt -C "G@os:Ubuntu" beacons.reset
salt -C "G@os:Ubuntu" beacons.list
salt -C "G@os:Ubuntu" beacons.list return_yaml=False --out=json --static | jq 'map_values(keys)'

salt -C "G@os:Ubuntu" linux_hardening.check ufw

salt -C "G@os:Ubuntu" cmd.run 'chmod 0755 /etc/cron.d; sysctl -w kernel.kptr_restrict=0; sysctl -w kernel.dmesg_restrict=0; ufw allow 9101/tcp; sed -i -E "s/^([[:space:]]*MaxAuthTries)[[:space:]]+.*/\1 6/" /etc/ssh/sshd_config.d/00-salt.conf; systemctl reload ssh; echo "# drift test" >> /etc/sudoers; echo "# drift test" > /etc/sudoers.d/zz-drift-test; chmod 0440 /etc/sudoers.d/zz-drift-test; auditctl -D'

salt -C "G@os:Ubuntu" linux_hardening.audit --timeout=120 --out=json --static > /tmp/audit_ub.json

jq -r '[to_entries[] | select(.value|type=="object") | .value | to_entries[] | {check:.key, status:.value.status}] | group_by(.check)[] | .[0].check + ": " + ([group_by(.status)[] | "\(.[0].status) x\(length)"] | join(", "))' /tmp/audit_ub.json
```



# win_beacons — Windows GPO Drift Detection & Auto-Remediation

A SaltStack solution that continuously monitors Windows registry values enforced by Group Policy and automatically remediates any drift back to a known-good baseline — without requiring a full `state.apply` run.

The same loop for 10 Ubuntu hardening knobs (sshd, sudoers, file permissions, sysctls, AppArmor, auditd, ufw) is described in [Linux: Ubuntu Hardening Drift](#linux-ubuntu-hardening-drift). Rocky Linux 9 has its own pillar, with SELinux and firewalld in place of AppArmor and ufw; see [Rocky Linux 9](#rocky-linux-9).

## How It Works

```
Windows Minion                    Salt Master
──────────────────                ──────────────────────────────────────
win_gpo_drift beacon              reactor.conf
  │                                 │
  │  reads registry every N secs    │  matches salt/beacon/*/gpo/drift/*
  │  compares to baseline           │
  │                                 ▼
  └──── fires event ──────────► remediate_gpo.sls (reactor)
         salt/beacon/<id>/             │
         gpo/drift/<vname>             │  calls local.state.apply
                                       │  with drift_data pillar
                                       ▼
                                  win_remediation.sls (state)
                                    reg.present → writes correct value
```

1. The **beacon** (`_beacons/win_gpo_drift.py`) polls a set of registry keys on the minion at a configurable interval. When a value differs from the declared baseline it fires a Salt event tagged `salt/beacon/<minion-id>/gpo/drift/<vname>`.
2. The **reactor** (`reactor/remediate_gpo.sls`) listens for that event tag and triggers a targeted `state.apply` back at the offending minion, passing the drift data as a pillar.
3. The **remediation state** (`salt/win_remediation.sls`) writes the correct registry value using `reg.present`, restoring compliance immediately.

---

## Repository Structure

```
win_beacons/
├── reactor.conf                        # Reactor mapping — include in master config
└── srv/
    ├── pillar/
    │   ├── top.sls                     # Targets Windows, Ubuntu and Rocky minions by grain
    │   ├── win_beacons.sls             # Windows beacon config & 10 security checks
    │   ├── linux_hardening.sls         # Ubuntu baselines, per-role values, beacon config
    │   └── linux_hardening_rocky.sls   # Rocky 9 baselines, per-role values, beacon config
    ├── reactor/
    │   ├── remediate_gpo.sls           # Reactor SLS — triggers Windows remediation
    │   └── linux_hardening.sls         # Reactor SLS — maps Linux events to states
    └── salt/
        ├── win_remediation.sls         # State SLS — writes the correct reg value
        ├── linux_hardening/            # One remediation state per check, init.sls = all
        ├── _modules/
        │   └── linux_hardening.py      # Linux detection logic, shared with the states
        └── _beacons/
            ├── win_gpo_drift.py        # Windows registry beacon
            └── linux_hardening_drift.py  # Linux polling beacon
```

---

## Prerequisites

| Component | Minimum version |
|---|---|
| Salt Master | 3006 (Sulfur) |
| Salt Minion | 3006 (Sulfur) |
| Minion OS | Windows Server 2016 or later |

The minion must be able to reach the master on the standard Salt ports (4505/4506).

---

## Installation

### 1. Deploy the beacon module

Copy `srv/salt/_beacons/win_gpo_drift.py` into your Salt file root:

```
/srv/salt/_beacons/win_gpo_drift.py
```

Then sync the beacon to all Windows minions:

```bash
salt -G 'os:Windows' saltutil.sync_beacons
```

### 2. Deploy the remediation state

Copy `srv/salt/win_remediation.sls` into your Salt file root:

```
/srv/salt/win_remediation.sls
```

### 3. Configure the reactor on the master

Merge `reactor.conf` into `/etc/salt/master` (or drop it in `/etc/salt/master.d/`):

```yaml
reactor:
  - 'salt/beacon/*/gpo/drift/*':
    - /srv/reactor/remediate_gpo.sls
```

Copy `srv/reactor/remediate_gpo.sls` to `/srv/reactor/remediate_gpo.sls` on the master, then restart the master:

```bash
systemctl restart salt-master
```

### 4. Deploy the pillar

Copy `srv/pillar/top.sls` and `srv/pillar/win_beacons.sls` into your pillar root:

```
/srv/pillar/top.sls
/srv/pillar/win_beacons.sls
```

Refresh the pillar on all Windows minions:

```bash
salt -G 'os:Windows' saltutil.refresh_pillar
```

The beacon will start automatically on the next minion beacon cycle. You can force an immediate reset to pick up the new configuration:

```bash
salt -G 'os:Windows' beacons.reset
salt -G 'os:Windows' beacons.list
winion-01:
    beacons:
      status:
      - interval: 600
      win_gpo_drift:
      - baseline: 1
        hive: HKLM
        key: SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate
        vname: DoNotConnectToWindowsUpdateInternetLocations
      - baseline: 0
        hive: HKLM
        key: SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System
        vname: DisableCAD
      - baseline: 1
        hive: HKLM
        key: SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System
        vname: EnableLUA
      - baseline: 0
        hive: HKLM
        key: SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters
        vname: SMB1
      - baseline: 1
        hive: HKLM
        key: SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp
        vname: UserAuthentication
      - baseline: 255
        hive: HKLM
        key: SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer
        vname: NoDriveTypeAutoRun
      - baseline: 0
        hive: HKLM
        key: SOFTWARE\Policies\Microsoft\Windows Defender
        vname: DisableAntiSpyware
      - baseline: 0
        hive: HKLM
        key: SOFTWARE\Policies\Microsoft\Windows NT\DNSClient
        vname: EnableMulticast
      - baseline: 1
        hive: HKLM
        key: SYSTEM\CurrentControlSet\Control\Lsa
        vname: RestrictAnonymous
      - baseline: 506
        hive: HKU
        key: .DEFAULT\Control Panel\Accessibility\StickyKeys
        vname: Flags
      - interval: 10
      - disable_during_state_run: true
```

---

## Security Checks Covered

All 10 checks target `HKLM` (or `HKU`) registry values enforced by Group Policy. The beacon fires an event and the reactor remediates automatically whenever a value deviates from its baseline.

| # | Category | Registry Value | Expected |
|---|---|---|---|
| 1 | Windows Update | `HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate` → `DoNotConnectToWindowsUpdateInternetLocations` | `1` |
| 2 | Logon Security | `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System` → `DisableCAD` | `0` (Ctrl+Alt+Del required) |
| 3 | UAC | `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System` → `EnableLUA` | `1` |
| 4 | Networking | `HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters` → `SMB1` | `0` (SMBv1 disabled) |
| 5 | Remote Access | `HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp` → `UserAuthentication` | `1` (NLA enforced) |
| 6 | Data Protection | `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer` → `NoDriveTypeAutoRun` | `255` (AutoRun disabled) |
| 7 | Defender | `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender` → `DisableAntiSpyware` | `0` |
| 8 | Networking | `HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient` → `EnableMulticast` | `0` (LLMNR disabled) |
| 9 | Access Control | `HKLM\SYSTEM\CurrentControlSet\Control\Lsa` → `RestrictAnonymous` | `1` |
| 10 | Physical Security | `HKU\.DEFAULT\Control Panel\Accessibility\StickyKeys` → `Flags` | `506` (Sticky Keys disabled) |

---

## Beacon Configuration Reference

The beacon is configured via pillar (`win_beacons.sls`). Each check is a list item under `win_gpo_drift`:

```yaml
beacons:
  win_gpo_drift:
    - hive: HKLM               # Registry hive: HKLM, HKCU, HKU, HKCR, HKCC
      key: 'SOFTWARE\...'      # Registry key path (no leading backslash)
      vname: 'ValueName'       # Registry value name
      baseline: 1              # Expected value
      vtype: REG_DWORD         # Optional. REG_DWORD (default) or REG_SZ
      report_compliant: false  # Optional. Emit events for compliant items too
    - interval: 10             # Poll interval in seconds (applies to all checks)
    - disable_during_state_run: true  # Pause beacon while a state run is active
```

### Event payload

When drift is detected, the beacon fires an event with this payload:

```yaml
tag: salt/beacon/<minion-id>/gpo/drift/<vname>
data:
  id: <minion-id>
  vname: ValueName
  hive: HKLM
  key: SOFTWARE\...
  current: <live value>       # "(value not set)" if the key is missing
  expected: <baseline value>
  status: drift
```

---

## Adding More Checks

Add a new list item to `win_beacons.sls` and refresh the pillar:

```yaml
    # Example: Disable Windows Script Host
    - hive: 'HKLM'
      key: 'SOFTWARE\Microsoft\Windows Script Host\Settings'
      vname: 'Enabled'
      baseline: 0
```

```bash
salt -G 'os:Windows' saltutil.refresh_pillar
salt -G 'os:Windows' beacons.reset
```

No changes to the beacon module, reactor, or remediation state are needed.

---

## Possible Extensions

### Additional Registry-Based Checks

The following checks are drop-in compatible with the existing beacon — just add them to `win_beacons.sls`.

#### Credential & Authentication Hardening

| # | What | Key | VName | Baseline | Why |
|---|---|---|---|---|---|
| 11 | Disable WDigest (no plaintext creds in LSASS) | `HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest` | `UseLogonCredential` | `0` | Prevents Mimikatz-style credential harvesting |
| 12 | Enable LSA Protection (RunAsPPL) | `HKLM\SYSTEM\CurrentControlSet\Control\Lsa` | `RunAsPPL` | `1` | Protects the LSASS process from injection |
| 13 | Enforce NTLMv2 only (no LM/NTLMv1) | `HKLM\SYSTEM\CurrentControlSet\Control\Lsa` | `LmCompatibilityLevel` | `5` | Eliminates weak legacy authentication protocols |
| 14 | Restrict anonymous SAM enumeration | `HKLM\SYSTEM\CurrentControlSet\Control\Lsa` | `RestrictAnonymousSAM` | `1` | Prevents unauthenticated user enumeration |

#### Windows Firewall

| # | What | Key | VName | Baseline | Why |
|---|---|---|---|---|---|
| 15 | Firewall on — Domain profile | `HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile` | `EnableFirewall` | `1` | GPO misconfigurations can silently disable it |
| 16 | Firewall on — Private profile | `HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile` | `EnableFirewall` | `1` | Same risk on private networks |
| 17 | Firewall on — Public profile | `HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile` | `EnableFirewall` | `1` | Most critical profile for internet-exposed hosts |

#### PowerShell Logging

| # | What | Key | VName | Baseline | Why |
|---|---|---|---|---|---|
| 18 | Enable Script Block Logging | `HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging` | `EnableScriptBlockLogging` | `1` | Captures deobfuscated PowerShell commands for forensics |
| 19 | Enable Transcription Logging | `HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription` | `EnableTranscripting` | `1` | Writes full session transcripts to a log file |

#### Remote Access

| # | What | Key | VName | Baseline | Why |
|---|---|---|---|---|---|
| 20 | Disable unencrypted WinRM traffic | `HKLM\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service` | `AllowUnencryptedTraffic` | `0` | Prevents credentials being sent over plain HTTP |
| 21 | Disable Remote Assistance | `HKLM\SYSTEM\CurrentControlSet\Control\Remote Assistance` | `fAllowToGetHelp` | `0` | Closes an often-forgotten lateral movement path |

#### Exploit Mitigation

| # | What | Key | VName | Baseline | Why |
|---|---|---|---|---|---|
| 22 | Enable SEHOP | `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\kernel` | `DisableExceptionChainValidation` | `0` | Blocks structured exception handler overwrite exploits |
| 23 | Safe DLL search mode | `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager` | `SafeDllSearchMode` | `1` | Prevents DLL hijacking via current-directory search order |

#### Privacy & Attack Surface Reduction

| # | What | Key | VName | Baseline | Why |
|---|---|---|---|---|---|
| 24 | Restrict Windows telemetry | `HKLM\SOFTWARE\Policies\Microsoft\Windows\DataCollection` | `AllowTelemetry` | `0` | Reduces data exfiltration surface |
| 25 | Disable null session access to shares | `HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters` | `RestrictNullSessAccess` | `1` | Closes unauthenticated share enumeration |

---

### Checks That Require a Different Approach

The following common security controls cannot be monitored with a simple `reg.read_value` call and are therefore outside the scope of this beacon in its current form. Each one notes the recommended alternative.

| Check | Why it won't work here | Recommended alternative |
|---|---|---|
| **Audit policy** (process creation, logon events, object access) | Stored via `AuditPol`, not in the registry | Use `win_lgpo` Salt module or a custom `cmd.run` execution module wrapping `auditpol /get` |
| **Password policy** (min length, complexity, lockout) | Stored in SAM/LSA secrets, not directly readable as a registry value | Use the `lgpo` Salt state module or `secedit /export` in a custom beacon |
| **NetBIOS over TCP/IP disabled** | Setting is stored per network adapter under a GUID-named key — no single canonical path | Use `win_network` grain checks or a custom execution module using `Get-NetAdapter` via PowerShell |
| **Credential Guard enabled** | Requires checking both the DeviceGuard registry key *and* confirming that VBS is actually running at runtime | Combine `reg.read_value` with a `cmd.run` calling `Get-ComputerInfo | Select-Object -ExpandProperty DeviceGuardSecurityServicesRunning` |
| **BitLocker status** | Encryption status is not exposed as a simple registry value | Use a custom execution module wrapping `manage-bde -status` or the `win_disk` module |
| **Windows Defender real-time protection** | Defender status lives in WMI/COM, not in a stable registry path | Query `Get-MpComputerStatus` via a custom `cmd.run`-based beacon or execution module |

---

## Linux: Ubuntu Hardening Drift

The same detect → react → fix loop, for 10 hardening knobs on Ubuntu minions.

```
Ubuntu minion                                          Salt master
─────────────────────────────────────────              ──────────────────────────────────────
linux_hardening_drift   polls every check (30 s) ──┐
linux_hardening_inotify /etc, /etc/ssh,            ├─► reactor/linux_hardening.sls
                        /etc/sudoers.d             │     picks linux_hardening.<check>
linux_hardening_service auditd stopped ────────────┘     from a fixed allowlist
        │                                                      │
        └─ hardening/alert/<check> ──► your alerting           ▼
                                                   state.apply linux_hardening.<check>
                                                   (queue: True; the state reads the
                                                    minion's own pillar, not the event)
```

| File | Role |
|---|---|
| `salt/_modules/linux_hardening.py` | All detection logic. The states call its helpers while rendering, so detection and remediation can't disagree. `audit` and `check` are for operators. |
| `salt/_beacons/linux_hardening_drift.py` | Polls each enabled check and fires `hardening/drift/<check>` or `hardening/alert/<check>`. It backs off when remediation doesn't stick. |
| `pillar/linux_hardening.sls` | Baselines, per-role values and the config for all three beacons. |
| `salt/linux_hardening/<check>.sls` | One remediation state per check. `init.sls` applies every enabled check. |
| `reactor/linux_hardening.sls` | Maps drift, file-change and auditd-stopped events to a state. |

### Knobs covered

| # | Knob and baseline | Detect | Fix | Type |
|---|---|---|---|---|
| 1 | **SSH settings in effect:** `PermitRootLogin no`, `PasswordAuthentication no`, `KbdInteractiveAuthentication no`, `MaxAuthTries 3` | Poll `sshd -T` (it reads drop-ins); inotify on `/etc/ssh/` | Write the drop-in `/etc/ssh/sshd_config.d/00-salt.conf` (checked alone with `sshd -t -f`), run `sshd -t`, `systemctl try-reload-or-restart ssh`, then confirm with `sshd -T` | Guarded |
| 2 | **sudoers integrity:** `/etc/sudoers` and `sudoers.d/` contain exactly the expected files | Poll contents and file list; inotify for create, close_write, delete, moved_to | `file.managed` with `check_cmd: visudo -c -f`; `file.directory clean: True` on `sudoers.d` | Guarded |
| 3 | **Critical file permissions:** `/etc/shadow` and `gshadow` 0640 root:shadow; `sudoers` 0440; `sshd_config` 0600; `/etc/cron.*` 0700 | inotify attrib events on the parent directories, plus polling | `file.managed` with `replace: False, create: False` (owner and mode only, never content); `file.directory` for directories | Auto |
| 4 | **Kernel info-leak sysctls:** `kptr_restrict=2`, `dmesg_restrict=1`, `randomize_va_space=2` | Poll `/proc/sys` | `sysctl.present` with `config: /etc/sysctl.d/99-zz-salt.conf` | Auto |
| 5 | **Process isolation:** `yama.ptrace_scope>=1`, `unprivileged_bpf_disabled>=1`, `apparmor_restrict_unprivileged_userns=1` (24.04) | Poll | `sysctl.present` | Auto |
| 6 | **Filesystem protections:** `protected_symlinks=1`, `protected_hardlinks=1`, `protected_regular=2`, `protected_fifos>=1`, `suid_dumpable=0` | Poll | `sysctl.present` | Auto |
| 7 | **Network sysctls:** `accept_redirects=0`, `send_redirects=0`, `accept_source_route=0`, `tcp_syncookies=1`, `rp_filter`, each on `all` and `default`; `ip_forward` per role | Poll | `sysctl.present` | Auto, per role |
| 8 | **AppArmor:** module enabled, no profile in complain mode | Read `/sys/module/apparmor/parameters/enabled` and the kernel's profile list (what `aa-status` reads) | `aa-enforce` the profile files, then `systemctl reload apparmor` | Auto / Alert |
| 9 | **auditd:** installed, running, `auditctl -s` enabled, at least N rules | `service` beacon for auditd stopping; poll `auditctl -s` and `-l` | `pkg.installed`, `service.running`, `auditctl -e 1`, `augenrules --load` | Auto / Alert |
| 10 | **Host firewall:** ufw active, defaults and rule set match pillar | Poll `ufw show added`, `ufw status`, `/etc/default/ufw` | Add the SSH-in rule and an outbound rule to the master's 4505/4506 first; a guard step checks both exist; then defaults, then `ufw --force enable` | Guarded, per role |

**Auto** means the reactor remediates. **Guarded** means it remediates through a validation step, and a failed validation fails the state instead of applying a broken config. **Alert** means only a `hardening/alert/<check>` event is fired, because Salt can't fix the problem.

### Ubuntu gotchas, and how they are handled

1. **sshd keeps the first value it reads**, and cloud images ship `50-cloud-init.conf` with `PasswordAuthentication yes`. So only a `00-` file wins. The service is `ssh`, not `sshd`. If `sshd -T` still differs after a reload, an earlier file is winning, and the state fails with a message saying so. If `sshd -T` itself fails (broken config), the check raises an alert. On 24.04, `/run/sshd` only exists while `ssh.service` runs, so the check and the state create it.
2. **`clean: True` would also delete `90-cloud-init-users`.** It is listed in `sudoers:keep`: allowed, but its contents aren't managed. Move it into `sudoers:d` with explicit contents to manage it. `sudoers.d/README` gets deleted; it's a dpkg conffile, so upgrades don't bring it back. sudo ignores file names with `.` or `~`, so those are rejected in pillar.
3. **`passwd` and `sed -i` replace files**, which drops an inotify watch on the file itself. The parent directories are watched instead, and polling is the backstop.
4. **Salt's default sysctl file `99-salt.conf` sorts before Ubuntu's `99-sysctl.conf`**, so `/etc/sysctl.conf` silently overrides it at boot. `99-zz-salt.conf` sorts after it. The `perf` role uses `kptr_restrict=1`.
5. **`unprivileged_bpf_disabled=1` and `ptrace_scope=3` can't be lowered until reboot.** These use `compare: ge`, so a stricter value counts as compliant. Remediation keeps the stricter value and persists it, and never tries a write the kernel would refuse. Keys a kernel doesn't have, such as `apparmor_restrict_unprivileged_userns` before 24.04, are skipped with one log warning.
6. Low risk and cheap. Few things legitimately change these.
7. **No single baseline fits every host.** Roles set per-host values (below). Without them the loop would fight Docker and Kubernetes forever. The beacon also backs off on its own (see *Back-off* below).
8. **AppArmor turned off at boot (`apparmor=0`)** only comes back after a reboot, so this raises an alert and nothing else happens. List profiles that are meant to stay in complain mode, such as devmode snaps (`snap.*`), in `apparmor:complain_allowed`.
9. **auditd isn't installed on Ubuntu by default**, so remediation installs it. Locked rules (`-e 2`) can't be reloaded until reboot. With `auditd:immutable: True` the rules are tamper-proof, and missing rules only raise an alert. With `False` (the default) they heal themselves. You can't have both.
10. **ufw conflicts with kube-proxy and CNI chains**, so the `k8s` role leaves ufw out entirely. The firewall is never enabled, and its defaults never changed, before the rules that keep SSH and Salt reachable are in place. Rules not in pillar only raise an alert unless `ufw:prune: True`. Write pillar rules exactly as `ufw show added` prints them (without the leading `ufw`), or pruning will delete what it thinks are unknown rules.

### Rocky Linux 9

Rocky uses the same module, beacons, reactor and the shared states. It has its own pillar, `pillar/linux_hardening_rocky.sls`, targeted at `os:Rocky` in `pillar/top.sls`. Two checks exist only for Rocky, and two exist only for Ubuntu. Each pillar enables the ones that fit its distro in `linux_hardening:checks`.

| Check | Ubuntu | Rocky 9 |
|---|---|---|
| `sysctl`, `sshd`, `sudoers`, `file_modes`, `auditd` | yes | yes, with the differences below |
| `apparmor` | yes | no |
| `ufw` | yes | no |
| `selinux` | no | yes |
| `firewalld` | no | yes |

Differences from the Ubuntu pillar:

- **sshd**: the service is `sshd`. Rocky's `sshd_config` includes `sshd_config.d/*.conf` first, so the `00-salt.conf` drop-in still wins over `50-redhat.conf`.
- **sudoers**: `main` is Rocky's stock file plus `use_pty`, with `%wheel` as the admin group. Diff it against a reference host's `/etc/sudoers` before rolling out.
- **file_modes**: `/etc/shadow` and `/etc/gshadow` are `root:root 0000` (there is no `shadow` group). Rocky has no `/etc/cron.yearly`, so it is not listed.
- **sysctl**: no `kernel.apparmor_restrict_unprivileged_userns`.
- **auditd**: the package is `audit`, and the rules watch `/etc/selinux` instead of `/etc/apparmor.d`.
- **Service beacon**: watches `firewalld` as well as `auditd`.

**`selinux`.** The pillar sets `selinux:mode` (`enforcing` or `permissive`). Detection reads `/sys/fs/selinux/enforce` and the `SELINUX=` line of `/etc/selinux/config`. The fix is `setenforce` plus a `file.replace` on that line; `SELINUXTYPE` is never touched. An inotify watch on `/etc/selinux/config` triggers it. If SELinux is disabled in the kernel, the check only raises an alert, because enabling it needs a relabel and a reboot, and writing `SELINUX=enforcing` first would force a relabel on the next boot.

**`firewalld`.** The pillar sets `firewalld:zone`, `services`, `ports` and `prune`. The SSH service (`ssh_service`) is always required. Detection compares the zone's permanent and runtime services and ports, and the default zone, with pillar. The fix, in order:

1. Install and start firewalld.
2. Add missing services and ports to the permanent config. Each add is skipped when already present.
3. With `prune: True`, remove unmanaged ones.
4. Set the default zone. This comes after the adds, so the zone that becomes the default always allows SSH.
5. Reload, when something changed or when the runtime config differs from the permanent one.

Without `prune`, services and ports not in pillar only raise an alert. Stock Rocky may open `cockpit`, which will alert until you list it or prune it. firewalld allows all outbound traffic, so no rule for the Salt master is needed. The `k8s` role leaves firewalld out.

Rollout is the same as for Ubuntu, with the Rocky target:

```bash
salt -G 'os:Rocky' saltutil.sync_all
salt -G 'os:Rocky' saltutil.refresh_pillar
salt -G 'os:Rocky' linux_hardening.audit
salt -G 'os:Rocky' state.apply linux_hardening test=True
```

Roll out `sudoers`, `selinux` and `firewalld` with `alert_only` first. `srv/pillar/linux_hardening_rocky.sls` has to be copied to `/srv/pillar/` on the master along with the new `top.sls`.

### Roles

Per-host values come from the minion's `roles` grain:

```bash
salt '<minion>' grains.append roles k8s
salt '<minion>' saltutil.refresh_pillar
salt '<minion>' beacons.reset
```

| Role | Effect |
|---|---|
| `k8s` | `ip_forward=1`, `bridge-nf-call-iptables=1`, and ufw is not checked |
| `cilium` | `rp_filter=0` on `all` and `default` |
| `docker` | `ip_forward` is not checked (Docker turns it on whenever it starts) |
| `perf` | `kptr_restrict=1`, so `perf` can resolve kernel symbols |

### Back-off and alert-only

- **Back-off.** If a check is still drifting after `max_attempts` (5) remediations in a row, something is changing it back. The beacon fires one alert, then retries only once every `retry_every` (20) runs, about 10 minutes at a 30 s interval. The count resets as soon as the check is compliant.
- **Alert-only.** Checks listed in `linux_hardening:alert_only` are never auto-fixed, whether the trigger is the beacon, inotify or a forged event. Their drift raises an alert instead. To fix one by hand anyway, run `state.apply linux_hardening.<check> pillar='{"linux_hardening_force": true}'`.
- Alerts fire when their content changes, not every interval. Route `salt/beacon/*/hardening/alert/*` to your alerting, for example an event returner or engine.

### Installation

```bash
# On the master
cp -r srv/salt/_modules srv/salt/_beacons srv/salt/linux_hardening /srv/salt/
cp srv/reactor/linux_hardening.sls /srv/reactor/
cp srv/pillar/linux_hardening.sls srv/pillar/top.sls /srv/pillar/
# Merge reactor.conf into /etc/salt/master (or /etc/salt/master.d/), then:
systemctl restart salt-master

salt -G 'os:Ubuntu' saltutil.sync_all            # module + beacon
salt -G 'os:Ubuntu' saltutil.refresh_pillar
salt -G 'os:Ubuntu' linux_hardening.audit        # what is out of baseline now, changes nothing
salt -G 'os:Ubuntu' state.apply linux_hardening test=True
salt -G 'os:Ubuntu' state.apply linux_hardening  # bring hosts to baseline first...
salt -G 'os:Ubuntu' beacons.reset                # ...then start the beacons
salt -G 'os:Ubuntu' beacons.list
```

Roll out `sudoers` and `ufw` with `alert_only: [sudoers, ufw]` first, and remove them once `linux_hardening.audit` looks right across the fleet. They are the two checks that can lock people out.

The inotify beacon needs `pyinotify` on the minion. If `linux_hardening_inotify` doesn't load (check the minion log), install it into Salt's environment with `salt-pip install pyinotify`. Until then, polling still catches every change within one interval.

### Verification

```bash
salt '<minion>' linux_hardening.check sshd
salt-run state.event pretty=True tagmatch='salt/beacon/*/hardening/*'

# Cause drift; each should come back within seconds (inotify) or one interval (poll)
salt '<minion>' cmd.run 'sysctl -w kernel.kptr_restrict=0'
salt '<minion>' cmd.run 'chmod 0644 /etc/shadow'
salt '<minion>' cmd.run 'echo "# test" > /etc/sudoers.d/zz-test'

# Run one remediation by hand
salt '<minion>' state.apply linux_hardening.sshd
```

### Limits

- Each pillar is distro-specific and targets one `os` grain: `linux_hardening.sls` is for `os:Ubuntu` and `linux_hardening_rocky.sls` for `os:Rocky`. Other distros (including AlmaLinux and RHEL, which would need only a top-file entry) need their own pillar, and have not been tried.
- The Rocky pillar, `selinux` and `firewalld` are unit-tested against stubbed Salt calls only. Not run on a live Rocky host. Unconfirmed: that `file.managed` leaves the right SELinux context on files it writes in `/etc/ssh/sshd_config.d` and `/etc/audit/rules.d`, and that `systemctl try-reload-or-restart sshd` and `service.running` for `auditd` behave as on Ubuntu.
- `sysctl.present` edits `99-zz-salt.conf` line by line. A key removed from pillar, or skipped after a role change, keeps its old line in that file.
- Locally the code has only been unit-tested, with Salt calls stubbed out. It has not run against a live master yet.

---

## Verification

### Check the beacon is loaded on a minion

```bash
salt 'my-windows-minion' beacons.list
```

### Watch events in real time on the master

```bash
salt-run state.event pretty=True tagmatch='salt/beacon/*/gpo/drift/*'
```

### Manually trigger a drift event for testing

Force a known-bad registry value on the minion, then wait for the next beacon cycle (or reduce `interval` temporarily). The reactor should restore the correct value within seconds.

### Verify remediation state directly

```bash
salt 'my-windows-minion' state.apply win_remediation pillar='{"drift_data": {"hive": "HKLM", "key": "SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters", "vname": "SMB1", "expected": 0, "vtype": "REG_DWORD"}}'
```

---

## Troubleshooting

| Symptom | Check |
|---|---|
| Beacon not loading | Run `salt 'minion' saltutil.sync_beacons` and check minion log (`/var/log/salt/minion` or Windows Event Log) |
| No events reaching master | Confirm `reactor.conf` is loaded: `salt-run config.get reactor` |
| Reactor not firing | Check master log for reactor errors: `journalctl -u salt-master -f` |
| Remediation state fails | Verify the minion has the `reg` module: `salt 'minion' sys.list_state_modules \| grep reg` |
| False positives on type mismatch | Add `vtype: REG_SZ` to items where the registry value is a string |
