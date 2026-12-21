# Windows checks

Run `cyberaudit scan --local --native` on an authorized Windows device. The ten checks use fixed, read-only [PowerShell queries](../src/cyberaudit/core/windows.py) without elevation. Thresholds are project defaults. Regulatory review is separate.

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

## Interpretation

- Missing UAC registry values leave the effective policy unknown. The check reports `NOT_ASSESSED`.
- `net accounts` parsing relies on field order. A nonnumeric lockout threshold is treated as unenforced. Confirm localized values and domain policy overrides.
- Password history and age are reported. Only minimum length affects the result. Complexity is outside scope.
- Local administrator counts exclude names. Check membership separately. Unresolved accounts may produce `ERROR`.
- BitLocker evaluates the OS volume and counts other volumes. Both BitLocker and SMBv1 may require higher privileges.
- Windows Update reports policy and service state. It cannot establish patch recency.

Automated probe tests use mocked responses. Earlier live validation covered one Windows 11 workstation. Other editions and locales may differ.
