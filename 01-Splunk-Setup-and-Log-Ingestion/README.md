# 01 – Splunk Setup and Log Ingestion

## Objective

Set up a basic Security Information and Event Management (SIEM) environment using Splunk Enterprise and configure centralized log collection from a Windows endpoint.

This exercise focused on understanding how endpoint security events are collected, forwarded, indexed, and made available for investigation in a SIEM platform.

## Lab Environment

| Component | Details |
|---|---|
| Host Operating System | Windows 11 |
| SIEM Platform | Splunk Enterprise |
| Log Forwarding Tool | Splunk Universal Forwarder |
| Endpoint Monitoring | Windows Security Event Logs and Sysmon |
| Virtualization | Oracle VirtualBox |
| Endpoint | Local Windows Machine |

## Tools Used

- Splunk Enterprise
- Splunk Universal Forwarder
- Windows Event Viewer
- Sysmon v15.22
- Windows PowerShell

## Tasks Performed

### 1. Splunk Installation and Setup

- Installed and configured Splunk Enterprise.
- Accessed the Splunk Web Interface.
- Explored the Search & Reporting application.
- Understood the basic SIEM workflow and indexing process.

### 2. Splunk Universal Forwarder Installation

- Installed Splunk Universal Forwarder on the Windows machine.
- Configured and verified the SplunkForwarder service.
- Configured the Universal Forwarder to send events to the Splunk Enterprise receiving port.
- Verified the forwarding configuration.

### 3. Log Collection Configuration

- Configured Windows event log collection.
- Added Sysmon Operational event log monitoring.
- Configured event inputs using `inputs.conf`.
- Enabled XML event rendering for Sysmon logs.

### 4. Log Ingestion Verification

- Verified that Windows Security and Sysmon events were being forwarded to Splunk.
- Used Splunk Search & Reporting to search collected events.
- Confirmed successful communication between the Universal Forwarder and Splunk Enterprise.
- Verified that collected events were available in the configured `main` index.

## Configuration Details

The Universal Forwarder was configured to forward events to:

`127.0.0.1:9997`

TCP port `9997` is the configured receiving port on Splunk Enterprise. The loopback address is used because both Splunk Enterprise and Universal Forwarder are running on the same Windows machine.

The Sysmon input configuration included:

```ini
[WinEventLog://Microsoft-Windows-Sysmon/Operational]
disabled = 0
index = main
renderXml = true
```

## Key Learning Outcomes

- Understanding the purpose and architecture of a SIEM platform.
- Understanding the role of Splunk Universal Forwarder.
- Learning how Windows endpoint logs are collected and forwarded.
- Understanding log ingestion, indexing, and event searching.
- Learning basic Splunk Search & Reporting operations.
- Understanding the importance of centralized security monitoring.

## Evidence

Screenshots documenting the Splunk installation, Universal Forwarder configuration, log forwarding, and successful event ingestion are available in the `Screenshots` folder.

## Conclusion

Successfully established a basic SIEM lab environment using Splunk Enterprise and Splunk Universal Forwarder.

Verified that Windows Security and Sysmon events were successfully collected, forwarded, indexed, and made available for investigation in Splunk.

This environment provides the foundation for subsequent SOC monitoring, threat detection, and security event investigation activities.
