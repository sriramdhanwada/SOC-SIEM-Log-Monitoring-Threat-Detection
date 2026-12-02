# 02 – Windows Security Log Analysis

## Overview

This section focuses on investigating Windows Security Event Logs using Splunk Enterprise. The objective was to analyze authentication activity, investigate successful and failed logon events, identify repeated authentication failures, and develop detection searches for potential brute-force and password-spraying activity.

The exercise also covered Windows logon types, authentication patterns across multiple accounts, source IP analysis, Splunk alert configuration, and detection validation using controlled lab events.

The final implemented failed-login detection was specifically scoped to the dedicated `SOC-Test-User` lab account.

## Objectives

- Understand Windows Security Event Logs.
- Analyze successful and failed authentication events.
- Investigate Windows Security Event IDs 4624 and 4625.
- Understand Windows logon types.
- Identify repeated failed login attempts.
- Explore authentication failure patterns across multiple accounts.
- Understand brute-force and password-spraying detection approaches.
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

Explored authentication failure patterns using lab accounts.

### 3. Successful Login Investigation – Event ID 4624

Examined successful authentication events and compared them with failed login activity to understand Windows authentication patterns.

### 4. Windows Logon Types

Studied common Windows logon types:

- Type 2 – Interactive logon
- Type 3 – Network logon
- Type 5 – Service logon
- Type 7 – Workstation unlock
- Type 10 – Remote Interactive logon

### 5. Brute-Force and Password-Spraying Detection Concepts

Explored Splunk searches for investigating repeated authentication failures.

The investigation covered:

- Repeated failed logins against individual accounts.
- Authentication failures across multiple accounts.
- Account identification and filtering.
- Source IP analysis.
- Correlation of authentication failures.
- Detection search optimization and historical validation.

The exercise covered two common authentication attack patterns:

- **Brute Force:** Repeated password attempts against an individual account.
- **Password Spraying:** Attempts using a smaller set of passwords across multiple accounts.

These patterns are indicators for further investigation, not automatic proof of an attack.

### 6. Final Failed-Login Detection

The final implemented detection focused on Windows Security Event ID 4625 for the dedicated `SOC-Test-User` account.

Detection logic:

- Counts failed logons within a rolling five-minute window.
- Triggers when five or more failures are observed.
- Uses a scheduled Splunk alert that runs every minute.
- Searches the last 300 seconds of events.
- Uses a 300-second alert throttle to reduce repeated notifications.
- Assigns Medium severity.

The detection was validated using five controlled failed logon attempts against the lab account.

The observed source address was `127.0.0.1` (loopback), confirming that the activity originated from the local test environment.

### 7. Detection Validation

Generated controlled authentication failures to validate the detection search.

Reviewed fresh Event ID 4625 events, scheduled search activity, alert execution results, and detection results.

The validation demonstrated how authentication detection searches and scheduled alerts can be tested in a controlled environment.

## Investigation Findings

- Successfully identified Windows failed logon events (4625).
- Examined successful logon events (4624).
- Investigated authentication details and Windows logon types.
- Explored authentication failure patterns across multiple accounts.
- Studied brute-force and password-spraying detection approaches.
- Implemented a failed-login detection scoped to `SOC-Test-User`.
- Configured and enabled a scheduled Splunk alert.
- Validated the detection using five controlled failed logon attempts.

The observed authentication activity was generated during controlled testing. No confirmed external brute-force or password-spraying attack was identified.

## Skills Demonstrated

- Windows Security Event Log Analysis
- Authentication Monitoring
- Windows Event ID Investigation
- Splunk Search Processing Language (SPL)
- Brute-Force Detection Concepts
- Password-Spraying Detection Concepts
- Authentication Event Correlation
- Source IP Analysis
- Splunk Alert Configuration
- Detection Validation
- Security Event Investigation

## Conclusion

This exercise provided practical experience in Windows authentication monitoring, security event investigation, and detection engineering.

It demonstrated how a SOC analyst can use Windows Security Event Logs and Splunk to investigate failed authentication patterns, understand brute-force and password-spraying behavior, and configure scheduled alerts.

The final failed-login detection was implemented and validated against a dedicated lab account using controlled events. Further investigation, multi-account correlation, and environment-specific tuning would be required before deploying broader authentication detections in production.
