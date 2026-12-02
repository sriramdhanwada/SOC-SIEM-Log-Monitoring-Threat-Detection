# 05 Detection Engineering and SOC Dashboard

## Overview

This section focuses on developing security detection searches, configuring alerts, and building a centralized SOC monitoring dashboard using Splunk Enterprise.

The objective was to identify potentially suspicious endpoint and authentication activity, investigate network connections, validate detection logic, and visualize security events through a SOC dashboard.

## Objectives

- Develop detection searches using Splunk Search Processing Language (SPL).
- Identify suspicious PowerShell execution.
- Detect repeated failed login attempts.
- Investigate external network connections.
- Configure and validate security alerts.
- Build a centralized SOC monitoring dashboard.
- Document investigation findings in an incident investigation report.

## Tools Used

- Splunk Enterprise
- Splunk Universal Forwarder
- Microsoft Sysmon
- Windows Security Event Logs
- Windows 11
- PowerShell

## Detection Use Cases

### 1. Suspicious PowerShell Execution

Developed a Splunk detection search using Sysmon Event ID 1 (Process Creation) to identify potentially suspicious PowerShell command-line activity.

Investigated command-line indicators such as:

- EncodedCommand
- FromBase64String
- DownloadString
- Invoke-WebRequest
- Invoke-Expression

Reviewed the extracted command-line information to understand process execution behavior and identify activity requiring further investigation.

### 2. Multiple Failed Login Attempts

Developed a threshold-based detection search using Windows Security Event ID 4625 to identify repeated failed authentication attempts.

The detection logic was designed to identify three or more failed login attempts within a five-minute time window for the controlled lab account.

Configured a Splunk alert named **Multiple Failed Login Attempts** to monitor the detection results.

The alert was enabled and configured with scheduled execution and trigger conditions.

### 3. External Network Connection Investigation

Developed a Splunk search using Sysmon Event ID 3 (Network Connection) to investigate external network connections.

Examined:

- Source IP address
- Destination IP address
- Destination port
- Protocol
- Associated process
- Connection timestamp

Used filtering and aggregation to focus on external IPv4 destinations while excluding common private and local address ranges.

Investigated the resulting connections to understand endpoint network activity.

An external network connection alone does not establish malicious activity.

## Detection Validation

Performed controlled testing and reviewed the resulting events to validate the detection searches.

Validation activities included:

- Reviewing suspicious PowerShell command-line events.
- Investigating controlled failed login attempts.
- Examining Sysmon network connection events.
- Verifying detection search results.
- Reviewing alert configuration and execution history.

The observed PowerShell events included an encoded command that decoded to `Get-Date` and a controlled `Invoke-WebRequest` attempt referencing a reserved `.invalid` domain.

These events demonstrated detection visibility but did not establish malware execution or a successful download.

## SOC Dashboard

Created a Splunk dashboard titled **SOC Security Monitoring Dashboard**.

The dashboard contains three monitoring panels:

### 1. Failed Login Attempts Over Time
Visualizes failed authentication activity using Windows Security Event ID 4625.

### 2. Suspicious PowerShell Execution
Displays PowerShell process execution events containing selected command-line indicators.

### 3. External Network Connections
Displays external network connection activity using Sysmon Event ID 3.

The dashboard provides a centralized view of endpoint and authentication activity to support SOC monitoring and investigation.

## Incident Investigation Report

Prepared an incident investigation report documenting:

- Lab environment and architecture.
- Log collection and monitoring methodology.
- Detection use cases and SPL searches.
- Investigation evidence and screenshots.
- Findings and assessment.
- Recommendations.
- Conclusion.

The report is available in both DOCX and PDF formats in the `Reports` directory.

## Investigation Findings

- Implemented three detection use cases using Splunk SPL.
- Investigated suspicious PowerShell command-line activity.
- Developed failed login detection using Windows Security Event ID 4625.
- Configured and enabled a scheduled failed-login alert.
- Investigated external network connections using Sysmon Event ID 3.
- Built a centralized SOC monitoring dashboard with three panels.
- Validated detection searches using controlled lab activity.
- Documented investigation findings in a formal incident investigation report.

The examined evidence did not establish confirmed malicious activity. Detection results require contextual investigation before being classified as true positives.

## Skills Demonstrated

- Detection Engineering
- Splunk SPL
- SIEM Monitoring
- Windows Security Event Analysis
- Sysmon Event Analysis
- PowerShell Investigation
- Failed Login Detection
- Network Connection Investigation
- Alert Configuration and Validation
- SOC Dashboard Development
- Incident Investigation and Reporting

## Conclusion

This project provided practical experience in developing detection logic, investigating endpoint
