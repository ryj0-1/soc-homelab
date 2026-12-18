# 01 — Lab Infrastructure & SIEM Setup

This document covers the installation and configuration of the virtualized SOC HomeLab, including network segmentation, Splunk Enterprise deployment, Sysmon64 instrumentation, and Splunk Universal Forwarder onboarding.

---

## 1. Virtual Machine Inventory & Network Architecture

All virtual machines run in **Oracle VM VirtualBox** with two network interfaces configured on the victim and SIEM machines:
1. **Adapter 1 — Host-Only Adapter (`192.168.56.0/24`):** Isolated internal lab network used for log forwarding (`TCP/9997`), Splunk Web UI (`TCP/8000`), SSH management, and controlled attack traffic.
2. **Adapter 2 — NAT (`10.0.3.0/24`):** Outbound internet access for OS updates and package downloads.

| VM Hostname | Operating System | Hardware Allocation | Host-Only IP | Lab Account *(Isolated Lab Only)* |
| :--- | :--- | :--- | :--- | :--- |
| `WIN10` | Windows 10 Pro (PL) | 4 vCPU, 4096 MB RAM, 50 GB SSD | `192.168.56.101` | `testuser` / `test` |
| `splunk-server` | Ubuntu Server | 4 vCPU, 4096 MB RAM, 30 GB SSD | `192.168.56.103` | `ubuntu` (SSH) / `admin` (Splunk UI) |
| `kali` | Kali Linux | Standard VM | `192.168.56.104` | `kali` |

### SSH Connectivity Verification (Windows → Ubuntu SIEM)

```powershell
ssh ubuntu@192.168.56.103
```

---

## 2. Splunk Enterprise Configuration (Ubuntu Server)

After installing the Splunk Enterprise `.deb` package on `splunk-server` (`192.168.56.103`), two dedicated event indexes and a receiving listener were configured via Splunk Web UI (`http://192.168.56.103:8000`).

### 2.1 Index Creation
Navigate to **Settings → Indexes → New Index** and create:
- **`windows`** — Event index (Max size: `500 GB`, bucket size: `auto`) for Windows Security, System, and Application logs.
- **`sysmon`** — Event index (Max size: `500 GB`, bucket size: `auto`) for Microsoft Sysmon operational telemetry.

![Splunk Windows Index Configuration](../assets/images/01-splunk-index-windows.png)
![Splunk Sysmon Index Configuration](../assets/images/01-splunk-index-sysmon.png)

### 2.2 Receiving Port Configuration
Navigate to **Settings → Forwarding and receiving → Receive data → Add new** and configure Splunk to listen on TCP port **`9997`**.

![Splunk Receiving Port 9997](../assets/images/02-splunk-receiving-9997.png)

---

## 3. Endpoint Telemetry Setup (Windows 10)

### 3.1 Sysmon64 Installation
Sysinternals Sysmon (`v15.22`) was extracted to `C:\Tools\Sysmon` and installed with network connection monitoring enabled (`-n`):

```powershell
cd C:\Tools\Sysmon
.\Sysmon64.exe -accepteula -i -n
Get-Service Sysmon64
```

Expected output confirms `Sysmon64` and `SysmonDrv` are installed and running (`Status: Running`).

### 3.2 Splunk Universal Forwarder Configuration
Splunk Universal Forwarder was installed on `WIN10` pointing to Receiving Indexer `192.168.56.103:9997`.

The log collection rules were written to `C:\Program Files\SplunkUniversalForwarder\etc\system\local\inputs.conf` (also stored in [`splunk/configs/inputs.conf`](../splunk/configs/inputs.conf)):

```powershell
@'
[WinEventLog://Security]
disabled = 0
index = windows

[WinEventLog://System]
disabled = 0
index = windows

[WinEventLog://Application]
disabled = 0
index = windows

[WinEventLog://Microsoft-Windows-Sysmon/Operational]
disabled = 0
index = sysmon
'@ | Set-Content -Path "C:\Program Files\SplunkUniversalForwarder\etc\system\local\inputs.conf" -Encoding ASCII
```

Forwarding configuration verified in `outputs.conf` ([`splunk/configs/outputs.conf`](../splunk/configs/outputs.conf)):

```ini
[tcpout]
defaultGroup = default-autolb-group

[tcpout:default-autolb-group]
server = 192.168.56.103:9997

[tcpout-server://192.168.56.103:9997]
```

![Splunk Universal Forwarder Inputs and Outputs Configuration](../assets/images/03-uf-inputs-outputs.png)

### 3.3 Advanced Process Creation Auditing (Event ID 4688)
To enable cross-source validation between native Windows Security logs and Sysmon (used in Live Attack 3 and `INC-2026-004`), Process Creation auditing and command-line capture were enabled on `WIN10`:

```cmd
auditpol /set /subcategory:"Process Creation" /success:enable
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit" /v ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 1 /f
```

---

## 4. Log Ingestion Verification

After restarting the Splunk Universal Forwarder service, log ingestion was validated in Splunk Search & Reporting:

- **Windows Security Logs:** `index=windows EventCode=4625`
- **Sysmon Operational Logs:** `index=sysmon host=WIN10` *(verified 1,067+ events including Event ID 3 network connections)*

![Splunk Windows Log Verification](../assets/images/04-splunk-verify-windows.png)
![Splunk Sysmon Log Verification](../assets/images/05-splunk-verify-sysmon.png)
