# Incident Report — INC-2026-001 (False Positive / Alert Closed)

## 1. Ticket Header

| Field | Value |
| :--- | :--- |
| **Incident ID** | `INC-2026-001` |
| **Alert Name** | Multiple Failed Logon Attempts (`EventCode=4625`) |
| **Detection Window** | `2026-12-16 17:48:42` – `17:49:12` |
| **Classification / Verdict** | **False Positive — Genuine User Activity** |
| **Severity** | **Low (Informational)** |
| **Status / Action Taken** | **Alert Closed (No further action required)** |
| **Handled By** | SOC Analyst L1 |

---

## 2. Alert Details & Scope

| Attribute | Value |
| :--- | :--- |
| **Target Host** | `WIN10` |
| **Target Account** | `WIN10\testuser` |
| **Source IP Address** | `192.168.56.101` *(User's own trusted workstation)* |
| **Failed Attempts Count** | `7` (`EventCode=4625`) |
| **Logon Type** | `3` (Network — SMB `IPC$` share authentication) |
| **Subsequent Successful Logon** | `1` (`EventCode=4624` at `17:49:12.423`) |

---

## 3. Lab Simulation Context *(Documentation Note)*

To simulate a realistic *Employee Forgot Password* alert generating Network Logon Type `3` events, seven failed SMB authentication attempts were run at human typing speed (every 3–4 seconds) on `WIN10`, followed by a valid authentication and session cleanup:

```cmd
net use \\192.168.56.101\IPC$ badpasswrd /user:WIN10\testuser   (x7 — System error 1326 -> Event ID 4625)
net use \\192.168.56.101\IPC$ test /user:WIN10\testuser         (x1 — Success -> Event ID 4624)
net use * /delete /y
```

![Windows 10 Failed Password Simulation via net use](../assets/images/27-inc001-net-use-simulation.png)

---

## 4. Investigation Summary

1. **Failed Logon Verification:** Reviewed Windows Security logs (`index=windows`, `EventCode=4625` and `4624`) in Splunk Enterprise, confirming exactly **7 failed network logon attempts (`Typ_logowania = 3`)** targeting account `testuser`.
2. **Temporal Cadence Analysis:** Attempt timestamps (`17:48:42`, `17:48:48`, `17:48:52`, `17:48:56`, `17:48:59`, `17:49:02`, `17:49:04`) showed consistent **3–4 second intervals**, matching manual human password entry rather than an automated brute-force tool.
3. **Source Validation:** All attempts originated directly from the user's own assigned workstation (`192.168.56.101` / `WIN10`) with no external or unauthorized host involvement.
4. **Post-Authentication Check:** The failed attempts ended with a valid logon (`EventCode=4624`) at `17:49:12.423`. Cross-checking `index=sysmon` revealed zero suspicious process creations or anomalous outbound network connections following login.
5. **User Confirmation:** User verified repeated mistyping of their password prior to authenticating successfully.

---

## 5. Splunk Evidence

### Query 1 — Failed Logon Triage Summary
```spl
index=windows EventCode=4625
| stats count by Nazwa_konta, "Adres źródłowy sieci", host
```

![Splunk INC-2026-001 Failed Logon Stats](../assets/images/28-inc001-splunk-stats.png)

### Query 2 — Chronological Logon Timeline (`4625` → `4624`)
```spl
index=windows (EventCode=4625 OR EventCode=4624) Nazwa_konta="testuser"
| sort _time
| table _time, Nazwa_konta, "Adres źródłowy sieci", EventCode, Typ_logowania
```

![Splunk INC-2026-001 Chronological Timeline](../assets/images/29-inc001-splunk-timeline.png)

---

## 6. Indicators of Compromise (IoCs)

- **None.** No malicious IPs, domains, hashes, or artifacts identified.

---

## 7. Conclusion & Action Taken

- **Conclusion:** Confirmed **Genuine User Activity** caused by repeated password typos (*Employee Forgot Password*). No evidence of brute-force tooling, unauthorized source hosts, or account compromise.
- **Action Taken:** **Alert Closed — False Positive (No further action required).** Resolved at SOC L1 without escalation to SOC L2.
