# SOC HomeLab — Splunk SIEM, Sysmon & Live Attack Detection

A hands-on Security Operations Center (SOC) HomeLab built from scratch to simulate realistic adversary techniques, engineer endpoint telemetry pipelines, hunt threats using Splunk SPL, execute an 11-step SOC L1 investigation workflow, and produce production-style incident reports.

---

## Project Overview

This repository documents the end-to-end deployment and operation of an isolated virtual SOC environment running **Splunk Enterprise**, **Microsoft Sysmon**, and **Splunk Universal Forwarder** across Windows and Linux virtual machines.

### Key Objectives Achieved
- **SIEM & Telemetry Engineering:** Built a segmented VirtualBox lab (`Host-Only` + `NAT`), deployed Splunk Enterprise on Ubuntu Server, configured dedicated `windows` and `sysmon` indexes, and onboarded Windows Event Logs + Sysmon64 via Universal Forwarder over TCP `9997`.
- **Adversary Simulation (3 Live Attacks):** Executed RDP Brute Force (THC-Hydra), Phishing-style Encoded PowerShell payload staging, and Fileless in-memory PowerShell execution (`IEX`) from Kali Linux against a monitored Windows 10 endpoint.
- **Detection Engineering & Log Correlation:** Developed SPL queries correlating Windows Security (`4625`, `4624`, `4688`) with Sysmon (`Event ID 1`, `3`, `11`), including handling localized (Polish) Windows Security event field names and filtering agent telemetry noise (`splunk-powershell.exe`).
- **SOC Analyst L1 Triage & Reporting:** Completed a full 11-step SOC L1 investigation workflow and authored two formal incident tickets demonstrating both **False Positive closure (`INC-2026-001`)** and **True Positive escalation to SOC L2 (`INC-2026-004`)**.

---

## Lab Environment & Tech Stack

| Component | Role | OS / Software | Resources | Lab IP (Host-Only) |
| :--- | :--- | :--- | :--- | :--- |
| **VirtualBox** | Hypervisor | Oracle VM VirtualBox | Host-Only + NAT | `192.168.56.0/24` |
| **WIN10** | Victim Endpoint | Windows 10 Pro (PL locale), Sysmon v15.22, Splunk UF | 4 vCPU, 4 GB RAM, 50 GB SSD | `192.168.56.101` |
| **splunk-server** | SIEM Server | Ubuntu Server, Splunk Enterprise (TCP `9997`, Web UI `8000`) | 4 vCPU, 4 GB RAM, 30 GB SSD | `192.168.56.103` |
| **kali** | Attacker Machine | Kali Linux (Hydra v9.7, `xfreerdp`, Python 3 HTTP Server) | Standard Kali VM | `192.168.56.104`* |

> *Note: All credentials referenced in this documentation (e.g., `testuser` / `test`) belong strictly to this isolated, non-routable VirtualBox lab environment. During Live Attack 1 (RDP Brute Force), Kali traffic appeared in Windows logs via the VirtualBox Host-Only gateway (`192.168.56.1`) with workstation name `kali`; during Live Attacks 2 and 3, Kali directly hosted payloads on `192.168.56.104:8080`.*

---

## MITRE ATT&CK Coverage Matrix

| Tactic | Technique ID | Technique Name | Lab Scenario | Telemetry Source | Primary Detection Indicator |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Credential Access** | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) | Brute Force: Password Guessing | [Attack 1: RDP Brute Force](docs/02-attack-rdp-bruteforce.md) | Windows Security (`4625`), Sysmon (`3`) | High-frequency failed logons (`0xC000006A`) targeting `testuser` + burst TCP `3389` connections |
| **Lateral Movement** | [T1021.001](https://attack.mitre.org/techniques/T1021/001/) | Remote Services: Remote Desktop Protocol | [Attack 1: RDP Brute Force](docs/02-attack-rdp-bruteforce.md) | Sysmon (`3`), Windows Security (`4624`/`4625`) | Inbound `svchost.exe` connections on `DestinationPort=3389` (`ms-wbt-server`) |
| **Initial Access** | [T1078](https://attack.mitre.org/techniques/T1078/) | Valid Accounts | [Attack 1: RDP Brute Force](docs/02-attack-rdp-bruteforce.md) | Windows Security (`4624`) | Successful NTLMv2 Logon Type `3` immediately following brute-force burst from `kali` |
| **Initial Access** | [T1566.001](https://attack.mitre.org/techniques/T1566/001/) | Phishing: Spearphishing Attachment *(Simulated)* | [Attack 2: Phishing & Encoded PowerShell](docs/03-attack-phishing-powershell.md) | Sysmon (`1`, `11`) | Simulated lure payload (`invoice.pdf`) dropped to `%TEMP%` via hidden PowerShell |
| **Execution** | [T1059.001](https://attack.mitre.org/techniques/T1059/001/) | Command and Scripting Interpreter: PowerShell | [Attack 2](docs/03-attack-phishing-powershell.md) & [Attack 3](docs/04-attack-fileless-powershell.md) | Sysmon (`1`), Windows Security (`4688`) | `powershell.exe` spawned with `-NoProfile`, `-WindowStyle Hidden`, `-EncodedCommand` / `-enc` |
| **Defense Evasion** | [T1027](https://attack.mitre.org/techniques/T1027/) | Obfuscated Files or Information | [Attack 2](docs/03-attack-phishing-powershell.md) & [Attack 3](docs/04-attack-fileless-powershell.md) | Sysmon (`1`), Windows Security (`4688`) | Base64 (UTF-16LE) obfuscated PowerShell command lines |
| **Command and Control** | [T1105](https://attack.mitre.org/techniques/T1105/) | Ingress Tool Transfer | [Attack 2](docs/03-attack-phishing-powershell.md) & [Attack 3](docs/04-attack-fileless-powershell.md) | Sysmon (`3`, `11`) | `powershell.exe` outbound TCP connections to `192.168.56.104:8080` fetching `invoice.pdf` / `payload.ps1` |
| **Discovery** | [T1033](https://attack.mitre.org/techniques/T1033/) | System Owner/User Discovery | [Attack 3: Fileless PowerShell](docs/04-attack-fileless-powershell.md) | Sysmon (`1`), Windows Security (`4688`) | Child process `whoami.exe` spawned directly by obfuscated `powershell.exe` |

---

## Repository Structure

```text
soc-homelab-splunk/
├── README.md                                        # Project overview & MITRE ATT&CK coverage matrix
├── docs/
│   ├── 01-lab-setup.md                              # VirtualBox, Ubuntu + Splunk, Windows 10 + Sysmon + UF
│   ├── 02-attack-rdp-bruteforce.md                  # Live Attack 1: Hydra RDP Brute Force & L1 Triage
│   ├── 03-attack-phishing-powershell.md             # Live Attack 2: Encoded PowerShell Downloader & Decoding
│   ├── 04-attack-fileless-powershell.md             # Live Attack 3: Fileless IEX Execution (4688 + Sysmon 1/3)
│   └── 05-soc-l1-workflow.md                        # 11-Step SOC Analyst L1 Investigation Playbook
├── splunk/
│   ├── configs/
│   │   ├── inputs.conf                              # Splunk Universal Forwarder log collection config
│   │   └── outputs.conf                             # Splunk Universal Forwarder indexer forwarding config
│   └── detection-queries.md                         # Consolidated SPL detection & hunting query library
├── incident-reports/
│   ├── INC-2026-001-false-positive.md               # Closed Alert: Employee Forgot Password (False Positive)
│   └── INC-2026-004-true-positive.md                # Escalated Ticket: Fileless PowerShell RCE (True Positive)
└── assets/
    └── images/                                      # Evidence screenshots from Splunk, Event Viewer & terminals
```

---

## Key Analytical Insights & Lessons Learned

1. **Handling Localized Windows Event Logs in Splunk:** Because the `WIN10` endpoint uses a Polish Windows 10 installation, native Windows Security event fields were extracted with Polish names (e.g., `Nazwa_konta`, `"Adres źródłowy sieci"`, `Typ_logowania`, `"Nazwa procesu twórcy"`, `Wiersz_polecenia_procesu`). Standard English tutorials fail out-of-the-box in localized enterprise environments; adapting SPL queries with proper double-quoting for spaces and diacritics was essential for accurate triage.
2. **SPL Field Case Sensitivity:** During SOC L1 triage, querying `user` instead of `User` in `index=sysmon` produced empty results because Sysmon field names are case-sensitive in SPL aggregations.
3. **Sysmon vs. Native Windows Security Telemetry (`Event ID 1` vs. `4688`):** Even with `ProcessCreationIncludeCmdLine_Enabled = 1` enabled for Event ID `4688`, Sysmon Event ID `1` provided markedly richer forensic context—most notably full `ParentImage` paths, `ParentCommandLine`, cryptographic `Hashes` (SHA256), `IntegrityLevel`, and `OriginalFileName`.
4. **Reducing SIEM Noise:** Filtering internal agent processes such as `Image!="*splunk-powershell.exe"` prevented Universal Forwarder background scripts from polluting PowerShell timelines.
5. **Behavioral Cadence in False Positive Analysis:** Distinguishing a genuine forgotten password (`INC-2026-001`: 7 failed attempts spaced 3–4 seconds apart from the user's own host) from automated brute force (Attack 1: rapid-fire attempts from an unauthorized workstation `kali`) proved why timing analysis and source validation are critical before escalating alerts.
