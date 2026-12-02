# 02 – Windows Security Log Analysis

## Overview

This section focuses on investigating Windows Security Event Logs using Splunk Enterprise. The objective was to analyze authentication activity, investigate successful and failed logon events, identify repeated authentication failures, and develop detection searches for potential brute-force and password-spraying activity.

The exercise also covered alert configuration, source IP normalization, multi-account correlation, and detection validation using controlled lab events.

## Objectives

- Understand Windows Security Event Logs.
- Analyze successful and failed authentication events.
- Investigate Windows Security Event IDs 4624 and 4625.
- Understand Windows logon types.
- Identify repeated failed login attempts.
- Investigate authentication failures across multiple accounts.
- Develop brute-force and password-spraying detection searches.
- Configure and validate Splunk alerts.

## Tools Used

- Windows 11
- Splunk Enterprise
- Splunk Universal Forwarder
- Windows Security Event Logs
- Splunk Search Processing Language (SPL)

## Activities Performed

### 1. Windows Security Log Analysis

Configured and verified Windows Security event collection in Splunk.

Used Search & Reporting to investigate authentication events and examine relevant event fields.

### 2. Failed Login Investigation – Event ID 4625

Analyzed failed logon events to extract and investigate:

- Target username
- Source IP address
- Failure information
- Logon type
- Event timestamp

Investigated failed authentication activity across multiple test accounts.

### 3. Successful Login Investigation – Event ID 4624

Examined successful authentication events and compared them with failed login activity to understand Windows authentication patterns.

### 4. Windows Logon Types

Studied common Windows logon types:

- Type 2 – Interactive logon
- Type 3 – Network logon
- Type 5 – Service logon
- Type 7 – Workstation unlock
- Type 10 – Remote Interactive logon

### 5. Brute-Force and Password-Spraying Detection

Developed Splunk searches to investigate repeated authentication failures.

The investigation covered:

- Repeated failed logins against individual accounts.
- Failed authentication attempts across multiple accounts.
- Account identification and filtering.
- Source IP normalization.
- Correlation of authentication failures.
- Detection search optimization and historical validation.

The detection approach helped distinguish between two common authentication attack patterns:

- **Brute Force:** Repeated password attempts against an individual account.
- **Password Spraying:** Attempts using a smaller set of passwords across multiple accounts.

These patterns are indicators for further investigation, not automatic proof of an attack.

### 6. Splunk Alert Configuration

Created and configured scheduled Splunk alerts for authentication-related detection searches.

The work included:

- Configuring alert search conditions.
- Setting the search time range.
- Configuring the scheduled execution interval.
- Defining alert trigger conditions.
- Enabling the alert.
- Reviewing triggered alert results and execution history.

### 7. Detection Validation

Generated controlled authentication failures using lab accounts to validate detection searches.

Reviewed fresh Event ID 4625 events, scheduled search activity, alert execution results, and time-bucket validation.

The validation demonstrated how authentication detection searches and scheduled alerts can be tested in a controlled environment.

## Investigation Findings

- Successfully identified Windows failed logon events (4625).
- Examined successful logon events (4624).
- Investigated authentication details and Windows logon types.
- Correlated failed authentication attempts across multiple accounts.
- Developed detection searches for brute-force and password-spraying patterns.
- Configured and enabled scheduled Splunk alerts.
- Validated detection searches using controlled lab activity.

The observed authentication activity was generated during controlled testing. Detection results require additional investigation and contextual correlation before classifying activity as malicious.

## Skills Demonstrated

- Windows Security Event Log Analysis
- Authentication Monitoring
- Windows Event ID Investigation
- Splunk Search Processing Language (SPL)
- Brute-Force Detection
- Password-Spraying Detection
- Multi-Account Correlation
- Source IP Normalization
- Splunk Alert Configuration
- Detection Validation
- Security Event Investigation

## Conclusion

This exercise provided practical experience in Windows authentication monitoring, security event investigation, and detection engineering.

It demonstrated how a SOC analyst can use Windows Security Event Logs and Splunk to investigate failed authentication patterns, correlate activity across multiple accounts, identify potential brute-force and password-spraying behavior, and configure scheduled alerts.

All detection activities were performed and validated using controlled lab events. Further investigation and environment-specific tuning would be required before deploying these detections in production.
