# 03 Sysmon and Process Monitoring

## Overview

This section focuses on Windows endpoint process monitoring using Microsoft Sysmon and Windows Security auditing. The collected events were investigated through Splunk to understand process execution, parent-child relationships, command-line activity, and potentially suspicious PowerShell behavior.

The objective was to develop practical skills in endpoint event analysis and process-based threat investigation.

## Objectives

- Understand Sysmon and its role in endpoint monitoring.
- Analyze Sysmon Event ID 1 (Process Creation).
- Understand Windows Security Event ID 4688 (Process Creation).
- Investigate process names, executable paths, and command-line arguments.
- Examine parent-child process relationships.
- Identify encoded PowerShell execution.
- Investigate PowerShell download-attempt activity.
- Use Splunk SPL to filter and correlate process events.

## Tools Used

- Windows 11
- Microsoft Sysmon
- Windows Security Event Logs
- Splunk Enterprise
- Splunk Universal Forwarder
- Windows Event Viewer
- PowerShell

## Activities Performed

### 1. Process Creation Event Analysis

Examined Windows Security Event ID 4688 to understand process creation auditing and identify information associated with newly created processes.

### 2. Sysmon Process Monitoring

Analyzed Sysmon Event ID 1 to investigate:

- Process image
- Process ID
- Parent process
- Parent process ID
- Command line
- User account
- Process creation timestamp

### 3. Process Field Extraction

Used Splunk searches and field extraction techniques to retrieve useful process information from raw event data.

### 4. Encoded PowerShell Investigation

Investigated PowerShell command-line activity containing encoded commands. Examined the execution details to understand why encoded PowerShell may require additional investigation.

### 5. PowerShell Download Attempt Investigation

Analyzed a controlled PowerShell `Invoke-WebRequest` command-line event to understand how download-related activity can be identified through process telemetry.

The observed command referenced a reserved `.invalid` domain. This was a controlled investigation exercise, not evidence of a successful download or malware infection.

### 6. Parent-Child Process Analysis

Investigated parent-child process relationships to understand how processes are launched and how execution chains can provide useful security context.

### 7. Process Command-Line Correlation

Used Splunk SPL to filter and correlate process creation events and examine command-line information during endpoint investigations.

## Investigation Findings

- Analyzed Windows Security Event ID 4688 process creation activity.
- Successfully collected and investigated Sysmon Event ID 1 events.
- Extracted relevant process and command-line fields.
- Identified encoded PowerShell execution activity.
- Investigated a controlled PowerShell download-attempt event.
- Examined parent-child process relationships.
- Practiced correlating process execution details using Splunk.

## Skills Demonstrated

- Windows Process Monitoring
- Sysmon Event Analysis
- Windows Security Event Analysis
- Process Creation Investigation
- PowerShell Activity Analysis
- Command-Line Investigation
- Parent-Child Process Analysis
- Splunk SPL
- Endpoint Threat Investigation

## Conclusion

This exercise provided practical experience in Windows endpoint monitoring and process investigation. By analyzing Windows Security Event ID 4688 and Sysmon Event ID 1, I learned how process creation events, command-line arguments, and parent-child relationships can support SOC investigations and help identify activity requiring further analysis.
