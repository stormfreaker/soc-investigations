# SOC344 – EDR Tampering via EDR-Freeze

| Field | Value |
|-------|-------|
| Severity | High |
| Role | Incident Responder |
| Difficulty | Medium |
| Host | WS-Prod-02 (172.16.20.69), Windows Server 2019 |
| Verdict | True positive |

## Summary

An external IP brute-forced RDP on WS-Prod-02 and gained an interactive session. The attacker opened PowerShell, ran basic recon, downloaded the EDR-Freeze tool from GitHub and used it to suspend Microsoft Defender through WerFaultSecure.exe. TightVNC was also started, which I treated as possible persistence. I confirmed the activity as malicious and contained the host. The impact was limited to this one host.

## Alert details

- Rule: EDR tampering via EDR-Freeze
- Process: `EDR-Freeze_1.0.exe` (PID 1684)
- Path: `C:\Users\LetsDefend\Downloads\EDR-Freeze_1.0.exe`
- Command line arguments: `6080 10000`
- Child process: `WerFaultSecure.exe /h /pid 6080`
- Target: Microsoft Defender (PID 6080)

### Alert screenshot

![SOC344 alert details](../images/SOC344-alert.png)

## Investigation timeline

Note: the log management timestamps and the endpoint clock differ by two hours (endpoint = log time + 2h). I kept each source's own time and noted which one it is.

| Time | Source | Event |
|------|--------|-------|
| 10:59:43 | Logs | First of several 4625 (failed logon) events for `admin` and `letsdefend` from 212.8.243.56 |
| 11:00:08 | Logs | 4624 logon type 10 (RemoteInteractive / RDP) succeeds as `LetsDefendsuc` from 212.8.243.56 |
| 13:00:26 | Endpoint | `powershell.exe` starts with unusual parent `RuntimeBroker.exe` |
| 13:00–13:03 | Endpoint | Recon (`whoami`) and download of EDR-Freeze from GitHub (140.82.113.4) |
| 13:02:15 | Endpoint | TightVNC `tvnserver.exe` starts |
| 13:03:28 | Endpoint | `powershell.exe` → `EDR-Freeze_1.0.exe 6080 10000` → `WerFaultSecure.exe /h /pid 6080`, suspending Defender |

Converted to log time, the PowerShell session starts about 20 seconds after the successful RDP logon, which ties the endpoint activity to the brute-force source.

## Evidence

- Repeated 4625 events followed by a 4624 type 10 from the same external IP, a clear brute-force-then-success pattern.
- PowerShell spawned by `RuntimeBroker.exe`, which is not a normal parent for an admin shell.
- Process tree showing EDR-Freeze passing Defender's PID to `WerFaultSecure.exe` with `/h`, the technique EDR-Freeze uses to put a security process into a suspended state.
- The EDR-Freeze binary hash is flagged as malicious on VirusTotal.
- `tvnserver.exe` running on a server where remote access should be via managed RDP only.

### Screenshots

Brute force followed by a successful RDP logon (4625 → 4624 type 10):

![RDP brute force and successful logon](../images/SOC344-rdp-logons.png)

PowerShell launched by `RuntimeBroker.exe` at the start of the session:

![PowerShell with RuntimeBroker parent](../images/SOC344-powershell-parent.png)

Process tree on WS-Prod-02: EDR-Freeze → WerFaultSecure against Defender's PID, and TightVNC starting:

![Endpoint process tree](../images/SOC344-process-tree.png)

## IOCs

| Type | Value | Notes |
|------|-------|-------|
| IP | 212.8.243.56 | RDP brute force source |
| IP | 140.82.113.4 | GitHub, download source for EDR-Freeze (legitimate service, context only) |
| SHA256 | `970c7834e58b6ef22473875167a333dbb33bf7b667d1cb814829f68579cd85f7` | EDR-Freeze_1.0.exe, malicious on VT |
| File | `C:\Users\LetsDefend\Downloads\EDR-Freeze_1.0.exe` | Dropped tool |
| Account | `LetsDefendsuc` | Account used for successful RDP logon |
| Process | `tvnserver.exe` | TightVNC, possible persistence |

## MITRE ATT&CK mapping

| Technique | Name | How it applies |
|-----------|------|----------------|
| T1110 | Brute Force | Repeated failed RDP logons |
| T1078 | Valid Accounts | Successful logon with obtained credentials |
| T1059.001 | PowerShell | Recon and tool download |
| T1055 | Process Injection | EDR-Freeze abuse of WerFaultSecure against the Defender process |
| T1562 / T1562.001 | Impair Defenses: Disable or Modify Tools | Defender suspended |
| T1489 | Service Stop | Security process taken out of service |

## Verdict

True positive. External brute force led to an interactive session and deliberate disabling of endpoint protection.

## Containment and recommendations

- Contained WS-Prod-02 to cut off the attacker's session.
- Block 212.8.243.56 at the perimeter.
- Reset the credentials of `LetsDefendsuc` and any accounts targeted in the brute force; review for reuse elsewhere.
- Remove EDR-Freeze and TightVNC, then confirm Defender is running and healthy.
- Do not expose RDP directly to the internet; put it behind VPN or a gateway with MFA, and enable account lockout.
- Add detection for `WerFaultSecure.exe` launched with `/h /pid` from a non-system parent.

## Lessons learned

- Check for clock skew between log sources before building a timeline. The two-hour offset made the attack look like two unrelated events until I aligned them.
- An unusual parent process (here `RuntimeBroker.exe`) is a quick signal worth following.
- Attackers disabling the EDR is a reason to distrust the absence of later alerts from that host.
