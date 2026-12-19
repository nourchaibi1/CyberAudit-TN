# Windows native checks

All ten checks are local, read-only and never request elevation. Each runs one
fixed, allowlisted PowerShell query (`core/windows.py`). Thresholds are this
project's baseline, **not** an official ANCS or ISO 27001 requirement, and no
regulatory mapping is made here.

| ID | Source | PASS | Other outcomes |
|---|---|---|---|
| win-defender | `Get-MpComputerStatus` | antivirus + real-time on | antivirus off: MANUAL_REVIEW (third-party AV possible) |
| win-firewall | `Get-NetFirewallProfile` | 3 profiles on | any off: FAIL |
| win-smb1 | `Get-SmbServerConfiguration` | SMBv1 off | needs admin: INSUFFICIENT_PERMISSIONS |
| win-uac | registry (64-bit view) | EnableLUA=1, prompt 1/2/3/5 | 0 values: FAIL; unset: NOT_ASSESSED |
| win-password-policy | `net accounts` | min length >= 12 | 8-11: PARTIAL; <8: FAIL |
| win-lockout-policy | `net accounts` | threshold 1-10 and duration >= 15 min | otherwise PARTIAL; none: FAIL |
| win-local-admins | `Get-LocalGroupMember -SID S-1-5-32-544` | never automatic | always MANUAL_REVIEW |
| win-bitlocker | `Get-BitLockerVolume` | OS volume protection On | needs admin; Home edition: NOT_ASSESSED |
| win-updates | policy registry + `wuauserv` | policy sets auto install (3/4/5) | disabled: FAIL; no policy: MANUAL_REVIEW |
| win-rdp | Terminal Server registry | RDP disabled | enabled + NLA: MANUAL_REVIEW; no NLA: FAIL |

## UAC default behavior

Microsoft documents Admin Approval Mode as enabled by default, but an absent
registry value does not prove the effective setting (Group Policy, MDM and
newer Windows builds can differ). `win-uac` therefore returns NOT_ASSESSED when
`EnableLUA` or `ConsentPromptBehaviorAdmin` is not set, and states whether the
`Policies\System` key exists. No default is assumed and no compliance is implied.

## Known limitations

- Tested against mocked output on Linux and on one real Windows 11 machine.
  Other editions and languages are untested.
- `net accounts` is parsed by position, never by label, so it works on any
  display language. Words such as "Never" are localized, so a non-numeric
  lockout threshold is read as "not enforced".
- Password policy checks only minimum length (history and age are reported, not
  judged). Complexity and passphrase rules are not read.
- Local administrators: counts by account type and source only. Names are not
  collected, so approval needs the auditor's list.
- BitLocker and SMBv1 normally need an elevated session. Without it they report
  INSUFFICIENT_PERMISSIONS. The tool will not elevate itself.
- `Get-LocalGroupMember` can fail on machines with unresolvable (for example
  Entra ID) members. That is reported as ERROR, not as a finding.
- BitLocker judges the OS volume. Other volumes are only counted, because
  fixed and removable drives are not distinguished.
- Windows Update: policy and service state only. Patch recency is not assessed.
- Domain-joined machines: results show the local policy, which a domain GPO
  may override.
- The scan is opt-in: `cyberaudit scan --local --native`. Plain
  `scan --local` is unchanged.
