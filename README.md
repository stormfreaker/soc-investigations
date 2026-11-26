# SOC Investigations

Incident writeups from SOC alerts I triaged and investigated on the LetsDefend (Hack The Box) SOC simulator. Each case follows the structure I would use in a real ticket: what fired, what I checked, what I found, and what I recommended.

All hosts, users and IPs come from the lab environment. These are my own investigation notes, not copies of official solutions or playbook answers.

## Skills shown

- Alert triage and true/false positive classification
- Endpoint investigation: process trees, command lines, parent/child anomalies
- Windows event log analysis (4624, 4625, logon types)
- Web/proxy log analysis for exploitation attempts
- Malware hash and threat intel lookups (VirusTotal)
- IOC extraction and MITRE ATT&CK mapping
- Containment decisions, escalation to Tier 2 and remediation recommendations

## Cases

| # | Alert | Severity | Verdict | Key MITRE techniques |
|---|-------|----------|---------|----------------------|
| 1 | [SOC344 – EDR tampering via EDR-Freeze](cases/SOC344-EDR-Freeze-Tampering.md) | High | True positive | T1110, T1078, T1059.001, T1562.001 |
| 2 | [SOC342 – SharePoint ToolShell (CVE-2025-53770)](cases/SOC342-SharePoint-ToolShell-CVE-2025-53770.md) | Critical | True positive, escalated | T1190, T1505.003, T1059.003, T1047 |
| 3 | [SOC343 – WinRAR path traversal (CVE-2025-8088)](cases/SOC343-WinRAR-CVE-2025-8088.md) | Critical | True positive | T1566.001, T1204, T1547.001, T1036 |
| 4 | [SOC335 – CLFS privilege escalation (CVE-2024-49138)](cases/SOC335-CLFS-PrivEsc-CVE-2024-49138.md) | Medium | True positive | T1068, T1036, T1059.001, T1055 |

## Writeup structure

Every case contains: summary, alert details, investigation timeline, evidence, IOCs, MITRE ATT&CK mapping, verdict, containment and recommendations, and lessons learned.

## Disclaimer

IOCs are from a training environment. Do not treat them as live threat intelligence without verifying them yourself.
