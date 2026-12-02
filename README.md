# 🛡️ SIEM Log Monitoring & Threat Detection

![Splunk](https://img.shields.io/badge/SIEM-Splunk-black) ![Sysmon](https://img.shields.io/badge/Endpoint-Sysmon-blue) ![Windows](https://img.shields.io/badge/Logs-Windows%20Event%20Logs-0078D6) ![MITRE](https://img.shields.io/badge/Framework-MITRE%20ATT%26CK-red)

A hands-on Security Operations Center (SOC) lab in which I collected Windows Security and Sysmon telemetry into Splunk, wrote detection searches, configured a threshold-based alert, built a monitoring dashboard, and documented an investigation the way an L1 analyst would.

**Workflow followed:** Log Collection → Ingestion → Event Analysis → Detection Engineering → Investigation → Reporting

---

## 📌 Project at a Glance

| Category | Details |
|---|---|
| Detection searches | **3** – PowerShell activity, failed logins, external network connections |
| Scheduled alerts | **1** – Failed Login Detection - SOC-Test-User |
| Dashboard | **1 dashboard, 3 panels** |
| Data sources | Windows Security Logs, Sysmon Operational Log |
| Sysmon Event IDs | 1 (Process Creation), 3 (Network Connection), 11 (File Create) |
| Windows Security Event IDs | 4624, 4625, 4688 |
| MITRE ATT&CK | T1059.001 (PowerShell), T1110 (Brute Force) |
| Report | Incident Investigation Report (PDF and DOCX) |

### Detection summary

| # | Detection | Data source | Logic | ATT&CK |
|---|---|---|---|---|
| 1 | Suspicious PowerShell Execution | Sysmon Event ID 1 | Command lines containing `EncodedCommand` or `Invoke-WebRequest` | T1059.001 |
| 2 | Multiple Failed Login Attempts | Security Event ID 4625 | 5 or more failures within a rolling 5-minute window (scheduled alert) | T1110 |
| 3 | External Network Connections | Sysmon Event ID 3 | IPv4 destinations remaining after configured address exclusions, grouped by process | Not assigned |

---

## 🧪 Lab Environment

| Component | Details |
|---|---|
| Host operating system | Windows 11 |
| Virtualization | Oracle VirtualBox |
| SIEM platform | Splunk Enterprise |
| Endpoint monitoring | Microsoft Sysmon |
| Log collection | Splunk Universal Forwarder |
| Investigation language | Splunk Search Processing Language (SPL) |
| Additional lab VM | Kali Linux (not a log source in this project) |

Splunk Enterprise, the Splunk Universal Forwarder, and Sysmon were configured on the Windows 11 host. A Kali Linux VM was available in VirtualBox for other lab practice and was **not** part of this project's log pipeline.

### Log Collection Architecture

Windows Security logs and the Sysmon Operational log are separate telemetry sources. Both are collected by the Universal Forwarder and sent to Splunk Enterprise.

```text
Windows Security Event Logs        Sysmon Operational Log
             |                              |
             +--------------+---------------+
                            |
                            v
              Splunk Universal Forwarder
                            |
                       TCP Port 9997
                            |
                            v
               Splunk Enterprise (Windows 11 Host)
                            |
                            v
                       SPL Searches
                            |
                  +---------+---------+
                  |                   |
                  v                   v
          Detection Searches    Dashboard Panels
                  |
                  v
             Scheduled Alert
```

TCP port 9997 is the forwarder receiving port. It is not the Splunk Web interface port.

---

## 📂 Repository Structure

| Folder | Contents |
|---|---|
| [01 – Splunk Setup and Log Ingestion](01-Splunk-Setup-and-Log-Ingestion/) | Splunk installation, Universal Forwarder configuration, log collection, ingestion verification |
| [02 – Windows Security Log Analysis](02-Windows-Security-Log-Analysis/) | Authentication events, Event IDs 4624 and 4625, failed-login investigation, alert configuration |
| [03 – Sysmon and Process Monitoring](03-Sysmon-and-Process-Monitoring/) | Process creation (Sysmon Event ID 1 and Windows 4688), PowerShell investigation, command-line analysis |
| [04 – Network and File Activity Investigation](04-Network-and-File-Activity-Investigation/) | Sysmon Event IDs 3 and 11, network connections, file creation, reverse DNS |
| [05 – Detection Engineering and SOC Dashboard](05-Detection-Engineering-and-SOC-Dashboard/) | Detection searches, verification evidence, scheduled alert, dashboard |
| [Reports](Reports/) | Incident investigation report (PDF and DOCX) |

---

## 🛠️ Project Activities

### 1. Splunk Setup and Log Ingestion
- Installed and configured Splunk Enterprise and the Splunk Universal Forwarder.
- Configured Windows event log and Sysmon log collection.
- Forwarded endpoint logs to Splunk over TCP port 9997.
- Verified successful ingestion with Splunk searches.

### 2. Windows Security Log Analysis
- Analysed successful (4624) and failed (4625) logon events.
- Investigated logon types and authentication activity.
- Investigated repeated failed-login patterns.
- Developed a failed-login detection search and configured a scheduled alert.

### 3. Sysmon and Process Monitoring
- Installed and configured Sysmon.
- Analysed Sysmon Event ID 1 (Process Creation) and Windows Event ID 4688.
- Investigated encoded PowerShell execution and download-attempt activity.
- Analysed parent-child process relationships and command-line activity.

> **Note:** Event ID 4688 records process creation, but command-line detail is only logged when the Windows process-creation audit policy is enabled. Sysmon Event ID 1 is a separate, richer source of process-creation telemetry.

### 4. Network and File Activity Investigation
- Analysed Sysmon Event ID 3 (Network Connection): process, destination IP, port, protocol.
- Investigated Sysmon Event ID 11 (FileCreate) – [evidence](04-Network-and-File-Activity-Investigation/Screenshots/Sysmon_EventID11_FileCreation.png).
- Performed reverse DNS lookups on destination addresses.
- Reviewed application network activity.

### 5. Detection Engineering and SOC Dashboard
- Wrote three SPL detection searches (below).
- Configured one threshold-based scheduled alert.
- Built a three-panel SOC Security Monitoring Dashboard.
- Prepared an incident investigation report.

---

## 🔍 Detection Use Cases

### Detection 1 – Suspicious PowerShell Execution

**Data source:** Sysmon Event ID 1 – Process Creation  
**Objective:** Identify potentially suspicious PowerShell commands, including encoded commands and download-related activity.

```spl
index=main sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" ("EncodedCommand" OR "Invoke-WebRequest")
| rex field=_raw "<EventID>(?<SysmonEventID>\d+)</EventID>"
| search SysmonEventID=1
| rex field=_raw "<Data Name='CommandLine'>(?<CommandLine>[^<]*)</Data>"
| table _time host CommandLine
| sort - _time
```

**Findings**
- Identified PowerShell commands containing `EncodedCommand`.
- Identified a command using `Invoke-WebRequest`.
- Both were **controlled lab tests**, not attacker activity.
- The encoded command decoded to `Get-Date`, a benign command.
- The download test used the reserved `example.invalid` domain, so no real download could succeed.

**False positives:** Legitimate admin scripts, deployment tools, and automation can use encoded PowerShell. Check the parent process and full command line before escalating.

**Limitation:** The search matches the full string `EncodedCommand` and would miss shortened flags such as `-enc` or `-e`. A production detection should cover common flag variations.

**MITRE ATT&CK:** T1059.001 – PowerShell

![PowerShell Detection Verification](05-Detection-Engineering-and-SOC-Dashboard/Screenshots/08_PowerShell_Detection_Verification.png)

---

### Detection 2 – Multiple Failed Login Attempts

**Data source:** Windows Security Event ID 4625 – Failed Logon  
**Objective:** Detect repeated authentication failures against a dedicated lab account.

```spl
index=main sourcetype="WinEventLog:Security" EventCode=4625 earliest=-5m
| rex field=_raw "(?s)Account For Which Logon Failed:.*?Account Name:\s+(?<TargetUser>[^\r\n]+)"
| search TargetUser="SOC-Test-User"
| stats count AS FailedLoginAttempts
| where FailedLoginAttempts >= 5
```

**Detection logic**
- Counts failed logons for `SOC-Test-User` within the rolling last five minutes.
- Returns a result when five or more failures are seen.

**Validation**
- Generated five controlled failed logons against the dedicated lab account.
- Confirmed the search returned five failed attempts.
- Configured a scheduled Splunk alert named **Failed Login Detection - SOC-Test-User**.

| Alert setting | Value |
|---|---|
| Schedule | Every minute |
| Cron expression | `* * * * *` |
| Search time range | Last 300 seconds |
| Trigger condition | Number of results greater than 0 |
| Trigger behavior | Once |
| Throttling | 300 seconds |
| Severity | Medium |
| Status | Enabled |

**False positives:** Mistyped passwords, forgotten credentials, and stale saved credentials. Check the source IP, target account, and logon type.

**Limitations**
- The lab search is scoped to one hardcoded account. In production I would group by target user and source IP.
- The alert runs every minute over a rolling five-minute search window. The same failures may be detected in successive searches, so throttling is configured to reduce repeated triggering.

**MITRE ATT&CK:** T1110 – Brute Force. Repeated failures are relevant to brute-force investigation but do not by themselves prove an attack.

![Failed Login Detection Verification](05-Detection-Engineering-and-SOC-Dashboard/Screenshots/09_Failed_Login_Detection_Verification.png)

![Failed Login Alert Configuration](05-Detection-Engineering-and-SOC-Dashboard/Screenshots/12_Failed_Login_Alert_Configuration.png)

---

### Detection 3 – External Network Connections

**Data source:** Sysmon Event ID 3 – Network Connection  
**Objective:** Investigate outbound connections and identify the processes connecting to IPv4 destinations remaining after configured address exclusions.

```spl
index=main sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"
| rex field=_raw "<EventID>(?<SysmonEventID>\d+)</EventID>"
| search SysmonEventID=3
| rex field=_raw "Name='Image'>(?<ProcessImage>[^<]+)"
| rex field=_raw "Name='DestinationIp'>(?<DestinationIP>[^<]+)"
| rex field=_raw "Name='DestinationPort'>(?<DestinationPort>[^<]+)"
| rex field=_raw "Name='Protocol'>(?<Protocol>[^<]+)"
| where NOT like(DestinationIP,"%:%")
| where NOT (
    cidrmatch("10.0.0.0/8",DestinationIP)
    OR cidrmatch("172.16.0.0/12",DestinationIP)
    OR cidrmatch("192.168.0.0/16",DestinationIP)
    OR cidrmatch("127.0.0.0/8",DestinationIP)
    OR cidrmatch("169.254.0.0/16",DestinationIP)
    OR cidrmatch("224.0.0.0/4",DestinationIP)
)
| stats count by ProcessImage DestinationIP DestinationPort Protocol
| sort - count
```

**How the filtering works**
- `NOT like(DestinationIP,"%:%")` removes IPv6 addresses, which IPv4 `cidrmatch` ranges cannot match.
- The `cidrmatch` conditions remove private, loopback, link-local, and multicast IPv4 ranges.
- Remaining IPv4 destinations are grouped by the process that made the connection. They are not automatically confirmed public or malicious destinations.

**Findings**
- Identified application connections from browsers and other installed software.
- Observed traffic included normal application network activity.
- An external connection alone does not indicate malicious activity.

**False positives:** Browsers, software updates, and cloud applications connect externally all the time. Check the process path and destination reputation before classifying a connection as suspicious.

**Scope limitation:** The query excludes selected IPv4 ranges and IPv6 addresses. It does not classify every special-purpose IPv4 range or perform comprehensive IPv6 address classification. Additional filtering and enrichment would be required for production use.

**MITRE ATT&CK:** Not assigned. Generic connection telemetry is not enough evidence to map to a specific technique.

![Network Connection Detection Verification](05-Detection-Engineering-and-SOC-Dashboard/Screenshots/10_Network_Connection_Detection_Verification.png)

![External Network Filtering Verification](05-Detection-Engineering-and-SOC-Dashboard/Screenshots/11_External_Network_Connections_Verification.png)

---

## 🗺️ MITRE ATT&CK Mapping

| Detection | Technique ID | Technique | Note |
|---|---|---|---|
| Suspicious PowerShell Execution | T1059.001 | PowerShell | Contextual mapping; test commands were benign |
| Multiple Failed Login Attempts | T1110 | Brute Force | Failures alone do not confirm an attack |
| External Network Connections | Not assigned | n/a | Needs additional evidence |

These mappings give investigative context. They do not claim the techniques were used maliciously.

---

## 📈 SOC Security Monitoring Dashboard

| Panel | Purpose |
|---|---|
| Failed Login Attempts Over Time | Shows spikes in authentication failures |
| Suspicious PowerShell Execution | Surfaces selected PowerShell command lines |
| External Network Connections | Shows IPv4 destinations remaining after configured address exclusions, grouped by process |

**Complete dashboard**

![Full SOC Dashboard](05-Detection-Engineering-and-SOC-Dashboard/Screenshots/07_Full_SOC_Dashboard.png)

**Failed login panel**

![Failed Login Dashboard Panel](05-Detection-Engineering-and-SOC-Dashboard/Screenshots/05_Dashboard_Failed_Login_Panel.png)

**Suspicious PowerShell panel**

![Suspicious PowerShell Dashboard Panel](05-Detection-Engineering-and-SOC-Dashboard/Screenshots/06_Dashboard_Suspicious_PowerShell.png)

**External network connections panel**

![External Network Connections Dashboard](05-Detection-Engineering-and-SOC-Dashboard/Screenshots/04_Dashboard_External_Network_Connections.png)

---

## 🕵️ Investigation Findings

Controlled lab events were generated to test the detection searches.

| Area | What was observed | Assessment |
|---|---|---|
| Authentication | Five controlled failed logons against `SOC-Test-User` | Matched the lab test; detection and alert logic validated |
| PowerShell | Encoded command (decoded to `Get-Date`) and an `Invoke-WebRequest` to `example.invalid` | Controlled tests; no real download possible |
| Network | Connections from browsers and installed software | Ordinary application traffic |
| File activity | File creation recorded by Sysmon Event ID 11 | Reviewed as part of endpoint investigation |

**Conclusion:** The activity was consistent with the controlled lab tests and ordinary application traffic. No confirmed malicious activity was established from the evidence analysed.

### Selected investigation evidence
- [Sysmon Configuration](04-Network-and-File-Activity-Investigation/Screenshots/Sysmon_Configuration.png)
- [Sysmon Event ID 3 – Network Connections](04-Network-and-File-Activity-Investigation/Screenshots/Sysmon_EventID3_NetworkConnections.png)
- [Sysmon Event ID 11 – File Creation](04-Network-and-File-Activity-Investigation/Screenshots/Sysmon_EventID11_FileCreation.png)
- [Suspicious PowerShell Detection](05-Detection-Engineering-and-SOC-Dashboard/Screenshots/01_Detection_Suspicious_PowerShell.png)
- [Failed Login Detection](05-Detection-Engineering-and-SOC-Dashboard/Screenshots/02_Detection_Failed_Login_Alert.png)
- [Network Connection Detection](05-Detection-Engineering-and-SOC-Dashboard/Screenshots/03_Detection_Suspicious_Network_Connections.png)

---

## 📄 Incident Investigation Report

A formal report documents the investigation approach, observations, findings, and supporting evidence.

- [SOC Incident Investigation Report – PDF](Reports/SOC_Incident_Investigation_Report.pdf)
- [SOC Incident Investigation Report – DOCX](Reports/SOC_Incident_Investigation_Report.docx)

---

## 🧠 Lessons Learned

- **Sysmon XML extraction:** Sysmon fields were not extracted automatically, so I used SPL `rex` to pull Event IDs, command lines, and network fields from the raw XML.
- **Detection tuning:** Filtering selected private, loopback, link-local, multicast, and IPv6 addresses focused the network search on IPv4 destinations remaining after the configured exclusions.
- **Alert engineering:** I validated a five-failures-in-five-minutes threshold with controlled test logons before enabling the alert.
- **Alert limitations:** A one-minute schedule over a five-minute rolling window can detect the same events in successive searches, which shows why production alerts need throttling and suppression.
- **Detection gaps:** My PowerShell search misses shortened flags such as `-enc`, so a production rule needs wider coverage.
- **Future improvements:** Enrich network events with threat intelligence, group the failed-login detection by user and source IP, refine alert throttling, and validate more use cases in an isolated Windows VM.

---

## 🎓 Skills Demonstrated

SIEM monitoring · Splunk Enterprise · SPL (including `rex`, `stats`, `timechart`, `cidrmatch`) · Splunk Universal Forwarder · Windows Event Log analysis (4624, 4625, 4688) · Sysmon (Event IDs 1, 3, 11) · PowerShell activity analysis · Process creation and parent-child analysis · Network connection analysis · Detection engineering and tuning · Alert configuration and validation · MITRE ATT&CK mapping · SOC dashboard development · Incident documentation

---

## 🏁 Conclusion

This project gave me hands-on experience with SIEM-based monitoring, from endpoint telemetry collection through detection engineering, alerting, dashboarding, and incident reporting. It builds the foundational skills needed for a SOC Analyst Level 1 role, and it documents both what my detections catch and where they fall short.

**Next:** Project 2 – Windows & Linux Log Analysis Lab
