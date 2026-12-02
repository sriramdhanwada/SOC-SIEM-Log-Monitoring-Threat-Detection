# 05 – Detection Engineering and SOC Dashboard

## Objective

Develop SPL-based detections for endpoint, authentication, and network activity; validate them against controlled lab events; build a three-panel Splunk dashboard; and document the investigation findings.

## Tools and Technologies

- Windows 11
- Splunk Enterprise
- Splunk Universal Forwarder
- Sysmon v15.22
- Windows Security Event Logs
- Search Processing Language (SPL)

## Detection 1 – Potentially Suspicious PowerShell Execution

**Log Source:** Sysmon Event ID 1 – Process Creation.

This detection identifies PowerShell process-creation events containing potentially suspicious command-line indicators, including `EncodedCommand` and `Invoke-WebRequest`.

### SPL Query

```spl
index=main sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" ("EncodedCommand" OR "Invoke-WebRequest")
| rex field=_raw "<EventID>(?<SysmonEventID>\d+)</EventID>"
| search SysmonEventID=1
| rex field=_raw "<Data Name='CommandLine'>(?<CommandLine>[^<]*)</Data>"
| table _time host CommandLine
| sort - _time
```

### Observed Results

Two controlled lab events matched the search:

1. An encoded PowerShell command that decoded to `Get-Date`.
2. An `Invoke-WebRequest` command targeting the reserved `.invalid` domain.

These events were generated during controlled testing. The encoded command was benign, and the download-related command did not establish that a file was successfully downloaded.

**Assessment:** The detection successfully identified the test events. Keyword matches alone do not establish malicious execution.

**Detection Limitation:** The search matches the full `EncodedCommand` string and `Invoke-WebRequest`. It may miss shortened encoded-command flags such as `-enc` or `-e`, as well as other PowerShell download methods. Additional indicators and behavioral analysis would improve coverage.

## Detection 2 – Repeated Failed Login Attempts

**Log Source:** Windows Security Event ID 4625 – Failed Logon.

This detection identifies repeated authentication failures for the monitored lab account by extracting the target account from Windows Security events. It searches a rolling five-minute time range and returns a result when five or more failed login attempts are detected.

### SPL Query

```spl
index=main sourcetype="WinEventLog:Security" EventCode=4625 earliest=-5m
| rex field=_raw "(?s)Account For Which Logon Failed:.*?Account Name:\s+(?<TargetUser>[^\r\n]+)"
| search TargetUser="SOC-Test-User"
| stats count AS FailedLoginAttempts
| where FailedLoginAttempts >= 5
```

### Observed Results

Five recent failed logon attempts were identified for the `SOC-Test-User` lab account during controlled testing.

- Target account: `SOC-Test-User`
- Observed logon type: `2`
- Source address: `127.0.0.1`
- Detection threshold: Five or more failures within the rolling five-minute search window.

### Alert Configuration

A Splunk alert named `Failed Login Detection - SOC-Test-User` was configured.

- Schedule: Every minute
- Cron expression: `* * * * *`
- Search time range: Last 300 seconds
- Trigger condition: Number of Results greater than zero
- Trigger behavior: Once per search result set
- Throttling: 300 seconds
- Severity: Medium
- Status: Enabled

**Important:** The SPL search evaluates failed login events within a rolling five-minute search window. The scheduled alert runs every minute and uses a 300-second search time range. Throttling is configured to reduce repeated triggering.

**Assessment:** The repeated failures were generated during controlled local testing. This activity does not establish a real brute-force attack. A high number of failed logins should be investigated in context before classifying it as malicious.

## Detection 3 – External Network Connection Review

**Log Source:** Sysmon Event ID 3 – Network Connection.

This detection extracts process and destination information, filters selected private, loopback, link-local, and IPv4 multicast address ranges, and excludes IPv6 addresses from the IPv4-focused results.

### SPL Query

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

### Observed Results

The search identified IPv4 destination connection records remaining after the configured address exclusions, associated with applications including:

- ChatGPT Classic
- Microsoft OneDrive
- Microsoft Edge

Many observed connections used TCP port 443 (HTTPS). Other connections used UDP port 443, which can be associated with QUIC/HTTP/3 traffic.

**Assessment:** These results were consistent with normal application network activity. Process names and destination ports alone cannot establish whether a connection is malicious or legitimate. Destination IPs and connection behavior require further investigation and enrichment.

**Scope Limitation:** The query focuses on IPv4 destinations. It excludes IPv6 addresses rather than performing comprehensive IPv6 internal, multicast, and special-purpose address classification. It also excludes selected IPv4 ranges rather than every special-purpose IPv4 range. Additional filtering, threat intelligence enrichment, and contextual investigation would be required for production use.

## Splunk Dashboard

**Dashboard Title:** `SOC Security Monitoring Dashboard`

The dashboard contains three panels:

1. **Failed Login Attempts Over Time** – Visualizes failed authentication activity for the lab account.
2. **Suspicious PowerShell Execution** – Displays matching PowerShell process-creation events and command-line details.
3. **External Network Connections** – Summarizes IPv4 destination connections remaining after the configured address exclusions, grouped by process, destination IP, port, and protocol.

The dashboard's global time range covers the lab activity from 21–26 November 2026.

## Consolidated Findings

| Use Case | Observed Result | Assessment |
|---|---|---|
| Suspicious PowerShell | Two matching controlled test events | No confirmed malicious execution |
| Failed Logins | Five recent failures against the lab account during validation | Controlled local testing |
| Network Connections | Application connections to IPv4 destinations, primarily using TCP/443 | No confirmed malicious connection |

## Incident Investigation Report

The accompanying incident investigation report documents the scope, data sources, evidence, investigation findings, assessment, recommendations, and conclusion for all three detection scenarios.

The report is available in the repository's `Reports` folder:

- [SOC Incident Investigation Report – DOCX](../../Reports/SOC_Incident_Investigation_Report.docx)
- [SOC Incident Investigation Report – PDF](../../Reports/SOC_Incident_Investigation_Report.pdf)

## Evidence

The following screenshots are maintained in:

`05-Detection-Engineering-and-SOC-Dashboard/Screenshots/`

1. `01_Detection_Suspicious_PowerShell.png`
2. `02_Detection_Failed_Login_Alert.png`
3. `03_Detection_Suspicious_Network_Connections.png`
4. `04_Dashboard_External_Network_Connections.png`
5. `05_Dashboard_Failed_Login_Panel.png`
6. `06_Dashboard_Suspicious_PowerShell.png`
7. `07_Full_SOC_Dashboard.png`
8. `08_PowerShell_Detection_Verification.png`
9. `09_Failed_Login_Detection_Verification.png`
10. `10_Network_Connection_Detection_Verification.png`
11. `11_External_Network_Connections_Verification.png`
12. `12_Failed_Login_Alert_Configuration.png`

## Skills Demonstrated

- SPL detection development
- Windows authentication monitoring
- PowerShell process investigation
- Sysmon process and network event analysis
- Failed login detection and alert configuration
- Network connection investigation
- Splunk dashboard development
- Detection validation and false-positive awareness
- Incident investigation and technical documentation

## Conclusion

This project demonstrated an end-to-end SIEM monitoring and detection workflow, covering endpoint log collection, Windows Security and Sysmon event investigation, SPL detection development, alert configuration, dashboard visualization, and incident documentation.

The three detection scenarios were validated against controlled lab activity. No confirmed malicious activity was identified in the examined evidence.

> **Lab Note:** These detections were validated against controlled lab activity. They should be tuned, tested, and reviewed against an organization's environment before production deployment.
