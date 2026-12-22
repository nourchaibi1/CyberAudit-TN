# CyberAudit-TN v1.1.0 - 60 approved technical evidence references

**All 60 relationships are approved for technical evidence reference only.** Approval preserves the four conditional links in each framework and all existing 31 mappings. Each decision requires separate human review. No compliance conclusion follows from reference approval.

## Coverage by framework

| Framework | New references | Direct | Supporting | Controls with new references | Existing mapped controls | Combined control coverage | Manual only |
|---|---:|---:|---:|---:|---:|---:|---:|
| ANCS v3.1 | 22 | 2 | 20 | 15/93 (16.13%) | 10 | 20/93 (21.51%) | 73 |
| ISO/IEC 27002:2022 | 38 | 7 | 31 | 20/93 (21.51%) | 0 | 20/93 (21.51%) | 73 |

Each framework has four conditional supporting links. Without additional evidence, 18/93 controls (19.35%) have an unconditional link. Controls 5.12 and 8.22 require corroboration. Control 8.8 retains a separate Windows configuration link. Including conditional links gives 20/93 (21.51%).

Five ANCS controls already have links and receive additional sources here (8.2, 8.5, 8.8, 8.9 and 8.20). The references add ten distinct ANCS controls. The shared evidence sources are counted independently for each framework. Coverage measures the presence of a mapping. It says nothing about evidence quality, deployment, approval or compliance.

## Source verification

The control number and topic were checked at each cited heading in the two supplied local copies. All 60 rows matched across 15 ANCS and 20 ISO control headings. Pages identify the start of the control. The rationale and evidence classification are reviewer judgments. Neither document endorses these product-specific links.

| Local edition | Pages | SHA-256 |
|---|---:|---|
| ANCS v3.1 | 102 | `78eec45e9a732850ffb5ea9460af9269b32c7d7d2c7cd4252f7e5e0e3c7d816a` |
| ISO/IEC 27002:2022 (French) | 180 | `d72f990d86cfef2aa9be64b6514812a73cc08a1da6e0a20eaaa48b77867a0539` |

Direct evidence documents one narrow fact. Supporting evidence guides follow-up. Missing evidence is unavailable. A failed technical check still provides an observation. Check file integrity, scope, observation date and applicability before relying on a result. HardeningKitty findings require the matching baseline and target. Owner and criticality entries are manual annotations. All controls require human review.

## ANCS v3.1 - 22 references

ANCS PDF and printed pages coincide. References follow the ANCS ISO 27002 column.

| Review ID | Framework and control | PDF page | Assessment or evidence | Rationale | Relevance | Limitations and follow-up |
|---|---|---:|---|---|---|---|
| ANCS-D01 | ANCS v3.1 / 8.1 | 61 | Windows win-defender | Endpoint protection state helps sample device hardening | Supporting | Verify fleet scope and device management |
| ANCS-D02 | ANCS v3.1 / 8.1 | 61 | Windows win-bitlocker | Disk encryption limits exposure of lost devices | Supporting | Check protected volumes and recovery |
| ANCS-D03 | ANCS v3.1 / 7.9 | 53 | Windows win-bitlocker | Volume protection can reduce exposure if a device is lost off site | Supporting | Confirm off-site use, encrypted volumes and physical custody |
| ANCS-D04 | ANCS v3.1 / 6.7 | 42 | Windows win-rdp | The local RDP setting identifies a possible remote access path | Supporting | Confirm actual remote work, approved channels and staff practices |
| ANCS-D05 | ANCS v3.1 / 8.2 | 63 | Windows win-uac | Elevation prompts constrain privileged operations | Supporting | Check exceptions and administrator grants |
| ANCS-D06 | ANCS v3.1 / 8.5 | 67 | Windows win-password-policy | Password rules affect one login factor | Supporting | Verify MFA and actual login paths |
| ANCS-D07 | ANCS v3.1 / 8.9 | 74 | Windows win-smb1 | Protocol state can be compared with a build profile | Supporting | Obtain authorized baseline |
| ANCS-D08 | ANCS v3.1 / 5.36 | 36 | Windows win-firewall | Profile settings can be sampled against internal rules | Supporting | Requires documented policy and exceptions |
| ANCS-D09 | ANCS v3.1 / 8.9 | 74 | HardeningKitty 4411 | PowerPoint policy can reveal configuration drift | Supporting | Check approved Office profile |
| ANCS-D10 | ANCS v3.1 / 8.9 | 74 | HardeningKitty 4415 | Word policy can reveal configuration drift | Supporting | Check approved Office profile |
| ANCS-D11 | ANCS v3.1 / 8.9 | 74 | HardeningKitty 4300 | Logging configuration provides a baseline checkpoint | Supporting | Confirm policy scope and defaults |
| ANCS-D12 | ANCS v3.1 / 8.16 | 81 | HardeningKitty 4300 | Script logging can supply events for monitoring | Supporting | A setting cannot demonstrate event ingestion, alerts or response |
| ANCS-D13 | ANCS v3.1 / 5.9 | 9 | Local configuration snapshot | Host and interface identifiers document one asset | Direct | Verify identity and reconcile duplicates |
| ANCS-D14 | ANCS v3.1 / 5.9 | 9 | Nmap XML host inventory | Imported host records provide observed inventory entries | Direct | Check scan scope and freshness |
| ANCS-D15 | ANCS v3.1 / 5.9 | 9 | Asset owner annotation | An owner field records responsibility claimed for one asset | Supporting | Confirm acceptance and currency with the named owner |
| ANCS-D16 | ANCS v3.1 / 5.12 | 11 | Asset criticality annotation | Asset priority can help select records for classification review | Supporting (conditional) | Require a classification record for information held by this asset. Criticality does not establish the sensitivity or classification of information |
| ANCS-D17 | ANCS v3.1 / 8.20 | 86 | Local configuration snapshot | Addresses and gateways describe local connectivity | Supporting | Do not infer effective filtering |
| ANCS-D18 | ANCS v3.1 / 8.21 | 87 | Local configuration snapshot | Configured DNS servers and gateways identify candidate service dependencies | Supporting | Check actual use, provider agreements and enforcement separately |
| ANCS-D19 | ANCS v3.1 / 8.22 | 88 | Local configuration snapshot | Compare interface prefixes with documented zones | Supporting (conditional) | Require separate segmentation evidence such as enforced inter-zone rules or isolation test results. IP addresses cannot establish isolation. Verify routing and isolation rules |
| ANCS-D20 | ANCS v3.1 / 8.22 | 88 | Nmap XML host inventory | Host addresses can be compared with the approved zone plan | Supporting (conditional) | Require separate segmentation evidence such as enforced inter-zone rules or isolation test results. IP addresses cannot establish isolation. The import retains host details and cannot verify reachability between zones |
| ANCS-D21 | ANCS v3.1 / 8.8 | 72 | Nmap XML host inventory | Compare imported hosts with the remediation register to find scope gaps | Supporting (conditional) | Require a vulnerability management or remediation record tied to the observed host. Host records contain no proof of vulnerabilities or patch state |
| ANCS-D22 | ANCS v3.1 / 5.28 | 28 | Local configuration snapshot | The saved file reference and hash support traceability of one snapshot | Supporting | Verify collection procedures, chain of custody and admissibility separately |

## ISO/IEC 27002:2022 - 38 references

The first number is the PDF viewer page. The second is the printed page in the supplied edition.

| Review ID | Framework and control | PDF / printed | Assessment or evidence | Rationale | Relevance | Limitations and follow-up |
|---|---|---:|---|---|---|---|
| 27002-D01 | ISO/IEC 27002:2022 / 8.7 | 111 / 99 | Windows win-defender | Real-time status measures one endpoint defense | Direct | Check exclusions and other engines |
| 27002-D02 | ISO/IEC 27002:2022 / 8.20 | 134 / 122 | Windows win-firewall | Profile state shows local filtering activation | Direct | Inspect rules and upstream enforcement |
| 27002-D03 | ISO/IEC 27002:2022 / 8.20 | 134 / 122 | Windows win-smb1 | Feature state indicates legacy protocol availability | Direct | Check negotiated traffic separately |
| 27002-D04 | ISO/IEC 27002:2022 / 8.9 | 116 / 104 | Windows win-uac | Elevation settings give a baseline sample | Supporting | Compare with approved exceptions |
| 27002-D05 | ISO/IEC 27002:2022 / 5.17 | 45 / 33 | Windows win-password-policy | Local policy exposes password constraints | Direct | Review credential issuance and resets |
| 27002-D06 | ISO/IEC 27002:2022 / 8.5 | 108 / 96 | Windows win-lockout-policy | Lockout settings describe retry limits | Direct | Check remote and federated access |
| 27002-D07 | ISO/IEC 27002:2022 / 8.2 | 103 / 91 | Windows win-local-admins | Administrator counts by account category and source support privilege review. Names are not collected. | Supporting | Verify business need and duration |
| 27002-D08 | ISO/IEC 27002:2022 / 5.18 | 47 / 35 | Windows win-local-admins | Local grants provide review candidates | Supporting | Obtain approval history |
| 27002-D09 | ISO/IEC 27002:2022 / 8.24 | 139 / 127 | Windows win-bitlocker | Volume state indicates disk protection | Supporting | Check key custody and recovery |
| 27002-D10 | ISO/IEC 27002:2022 / 8.8 | 113 / 101 | Windows win-updates | Windows Update policy and service settings describe configuration. They do not establish patch history. | Supporting | Determine missing fixes independently |
| 27002-D11 | ISO/IEC 27002:2022 / 8.9 | 116 / 104 | Windows win-rdp | Remote desktop state is a configuration sample | Supporting | Check approved remote access policy |
| 27002-D12 | ISO/IEC 27002:2022 / 8.7 | 111 / 99 | HardeningKitty 4407 | Excel macro policy addresses one execution path | Supporting | Check effective user scope |
| 27002-D13 | ISO/IEC 27002:2022 / 8.7 | 111 / 99 | HardeningKitty 4411 | PowerPoint macro policy addresses one execution path | Supporting | Check trusted locations |
| 27002-D14 | ISO/IEC 27002:2022 / 8.7 | 111 / 99 | HardeningKitty 4415 | Word macro policy addresses one execution path | Supporting | Check overrides and signed content |
| 27002-D15 | ISO/IEC 27002:2022 / 8.9 | 116 / 104 | HardeningKitty 4407 | Excel policy provides a baseline sample | Supporting | Confirm approved profile |
| 27002-D16 | ISO/IEC 27002:2022 / 8.15 | 126 / 114 | HardeningKitty 4300 | Script logging setting identifies a potential event source | Supporting | Verify delivery and retention |
| 27002-D17 | ISO/IEC 27002:2022 / 8.1 | 101 / 89 | Windows win-defender | Endpoint protection state helps sample device hardening | Supporting | Verify fleet scope and device management |
| 27002-D18 | ISO/IEC 27002:2022 / 8.1 | 101 / 89 | Windows win-bitlocker | Disk encryption limits exposure of lost devices | Supporting | Check protected volumes and recovery |
| 27002-D19 | ISO/IEC 27002:2022 / 7.9 | 94 / 82 | Windows win-bitlocker | Volume protection can reduce exposure if a device is lost off site | Supporting | Confirm off-site use, encrypted volumes and physical custody |
| 27002-D20 | ISO/IEC 27002:2022 / 6.7 | 82 / 70 | Windows win-rdp | The local RDP setting identifies a possible remote access path | Supporting | Confirm actual remote work, approved channels and staff practices |
| 27002-D21 | ISO/IEC 27002:2022 / 8.2 | 103 / 91 | Windows win-uac | Elevation prompts constrain privileged operations | Supporting | Check exceptions and administrator grants |
| 27002-D22 | ISO/IEC 27002:2022 / 8.5 | 108 / 96 | Windows win-password-policy | Password rules affect one login factor | Supporting | Verify MFA and actual login paths |
| 27002-D23 | ISO/IEC 27002:2022 / 8.9 | 116 / 104 | Windows win-smb1 | Protocol state can be compared with a build profile | Supporting | Obtain authorized baseline |
| 27002-D24 | ISO/IEC 27002:2022 / 5.36 | 73 / 61 | Windows win-firewall | Profile settings can be sampled against internal rules | Supporting | Requires documented policy and exceptions |
| 27002-D25 | ISO/IEC 27002:2022 / 8.9 | 116 / 104 | HardeningKitty 4411 | PowerPoint policy can reveal configuration drift | Supporting | Check approved Office profile |
| 27002-D26 | ISO/IEC 27002:2022 / 8.9 | 116 / 104 | HardeningKitty 4415 | Word policy can reveal configuration drift | Supporting | Check approved Office profile |
| 27002-D27 | ISO/IEC 27002:2022 / 8.9 | 116 / 104 | HardeningKitty 4300 | Logging configuration provides a baseline checkpoint | Supporting | Confirm policy scope and defaults |
| 27002-D28 | ISO/IEC 27002:2022 / 8.16 | 129 / 117 | HardeningKitty 4300 | Script logging can supply events for monitoring | Supporting | A setting cannot demonstrate event ingestion, alerts or response |
| 27002-D29 | ISO/IEC 27002:2022 / 5.9 | 32 / 20 | Local configuration snapshot | Host and interface identifiers document one asset | Direct | Verify identity and reconcile duplicates |
| 27002-D30 | ISO/IEC 27002:2022 / 5.9 | 32 / 20 | Nmap XML host inventory | Imported host records provide observed inventory entries | Direct | Check scan scope and freshness |
| 27002-D31 | ISO/IEC 27002:2022 / 5.9 | 32 / 20 | Asset owner annotation | An owner field records responsibility claimed for one asset | Supporting | Confirm acceptance and currency with the named owner |
| 27002-D32 | ISO/IEC 27002:2022 / 5.12 | 36 / 24 | Asset criticality annotation | Asset priority can help select records for classification review | Supporting (conditional) | Require a classification record for information held by this asset. Criticality does not establish the sensitivity or classification of information |
| 27002-D33 | ISO/IEC 27002:2022 / 8.20 | 134 / 122 | Local configuration snapshot | Addresses and gateways describe local connectivity | Supporting | Do not infer effective filtering |
| 27002-D34 | ISO/IEC 27002:2022 / 8.21 | 135 / 123 | Local configuration snapshot | Configured DNS servers and gateways identify candidate service dependencies | Supporting | Check actual use, provider agreements and enforcement separately |
| 27002-D35 | ISO/IEC 27002:2022 / 8.22 | 137 / 125 | Local configuration snapshot | Compare interface prefixes with documented zones | Supporting (conditional) | Require separate segmentation evidence such as enforced inter-zone rules or isolation test results. IP addresses cannot establish isolation. Verify routing and isolation rules |
| 27002-D36 | ISO/IEC 27002:2022 / 8.22 | 137 / 125 | Nmap XML host inventory | Host addresses can be compared with the approved zone plan | Supporting (conditional) | Require separate segmentation evidence such as enforced inter-zone rules or isolation test results. IP addresses cannot establish isolation. The import retains host details and cannot verify reachability between zones |
| 27002-D37 | ISO/IEC 27002:2022 / 8.8 | 113 / 101 | Nmap XML host inventory | Compare imported hosts with the remediation register to find scope gaps | Supporting (conditional) | Require a vulnerability management or remediation record tied to the observed host. Host records contain no proof of vulnerabilities or patch state |
| 27002-D38 | ISO/IEC 27002:2022 / 5.28 | 63 / 51 | Local configuration snapshot | The saved file reference and hash support traceability of one snapshot | Supporting | Verify collection procedures, chain of custody and admissibility separately |
