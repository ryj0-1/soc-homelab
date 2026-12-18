# Splunk SPL Detection & Threat Hunting Library

A consolidated reference of all Splunk Processing Language (SPL) queries developed and validated across this SOC HomeLab.

> **Important Note on Windows Locale:** Because the `WIN10` endpoint runs Polish Windows 10, Windows Security (`index=windows`) fields use localized Polish names (e.g., `Nazwa_konta`, `"Adres źródłowy sieci"`, `Typ_logowania`, `"Nazwa procesu twórcy"`, `Wiersz_polecenia_procesu`). On English Windows endpoints, replace these with standard English fields (`Account_Name`, `Source_Network_Address`, `Logon_Type`, `Creator_Process_Name`, `Process_Command_Line`). Sysmon (`index=sysmon`) fields remain in English regardless of OS locale.

---

## 1. Ingestion Health Checks

### Verify Windows Security Log Forwarding
```spl
index=windows EventCode=4625
```

### Verify Sysmon Telemetry Ingestion
```spl
index=sysmon host=WIN10
```

---

## 2. Brute Force & Authentication Hunting (RDP / SMB)

### Failed Logon Aggregation by Workstation & Account (Attack 1)
```spl
index=windows EventCode=4625
| fillnull value="BRAK" Nazwa_stacji_roboczej Nazwa_konta
| stats count by Nazwa_stacji_roboczej, Nazwa_konta
```

### Brute Force Velocity Spike Visualization (10-Second Buckets)
```spl
index=windows EventCode=4625
| timechart span=10s count by Nazwa_stacji_roboczej
```

### Proof of Account Compromise (`4625` → `4624` Chronological Sequence)
```spl
index=windows (EventCode=4625 OR EventCode=4624) Nazwa_konta="testuser"
| table _time, EventCode, Nazwa_konta, Adres_źródłowy_sieci, Źródłowy_adres_sieciowy, Nazwa_stacji_roboczej, Typ_logowania
| sort _time
```

### False Positive Triage — Failed Logons by Account, Source IP & Host (`INC-2026-001`)
```spl
index=windows EventCode=4625
| stats count by Nazwa_konta, "Adres źródłowy sieci", host
```

### False Positive Triage — Human Cadence & Logon Type Verification (`INC-2026-001`)
```spl
index=windows (EventCode=4625 OR EventCode=4624) Nazwa_konta="testuser"
| sort _time
| table _time, Nazwa_konta, "Adres źródłowy sieci", EventCode, Typ_logowania
```

### Sysmon RDP Inbound Network Correlation (`EventCode=1` & `EventCode=3`)
```spl
index=sysmon host=WIN10 (EventCode=1 OR EventCode=3)
| table _time, EventCode, Image, User, SourceIp, DestinationPort, CommandLine
| sort _time
```

---

## 3. Encoded & Fileless PowerShell Hunting

### Detect Base64-Encoded PowerShell Execution (Sysmon Event ID 1)
```spl
index=sysmon host=WIN10 EventCode=1 Image="*\\powershell.exe" (CommandLine="*EncodedCommand*" OR CommandLine="*-enc*")
| table _time, host, User, ParentImage, Image, CommandLine, Hashes
```

### Scope Encoded PowerShell Alert Volume by Host & User (SOC L1 Steps 1–3)
```spl
index=sysmon EventCode=1 CommandLine="*-enc*"
| stats count by host, User
```

### Detect Outbound Network Connections Initiated by PowerShell (Sysmon Event ID 3)
```spl
index=sysmon EventCode=3 Image="*powershell.exe*"
| table _time, host, Image, SourceIp, SourcePort, DestinationIp, DestinationPort, Protocol
```

### Phishing Payload Delivery Timeline (`ProcessCreate` + `NetworkConnect` + `FileCreate`)
```spl
index=sysmon host=WIN10 (EventCode=1 OR EventCode=3 OR EventCode=11)
| table _time, EventCode, EventDescription, Image, ParentImage, CommandLine, TargetFilename, DestinationIp, DestinationPort
| sort _time
```

### Dual-Index Process Creation Correlation (Sysmon `1` + Windows Security `4688`)
```spl
(index=sysmon OR index=windows) (EventCode=1 OR EventCode=4688) "*-enc*"
| sort _time
| table _time, index, EventCode, ParentImage, Image, CommandLine, Hashes
```

### Windows Security Event ID 4688 Encoded Command Inspection (`INC-2026-004`)
```spl
index=windows EventCode=4688 "*-enc*"
| table _time, Domena_konta, Nazwa_konta, "Nazwa procesu twórcy", "Identyfikator procesu twórcy", Nazwa_nowego_procesu, Identyfikator_nowego_procesu, Wiersz_polecenia_procesu
```

### Noise-Filtered PowerShell Process & Network Correlation (`INC-2026-004`)
```spl
index=sysmon (EventCode=1 OR EventCode=3) (Image="*\\powershell.exe" OR ParentImage="*\\powershell.exe") Image!="*splunk-powershell.exe"
| sort _time
| table _time, EventCode, ParentProcessId, ParentImage, ProcessId, Image, CommandLine, DestinationIp, DestinationPort, Hashes
```
