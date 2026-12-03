# SSH Security Log Analyzer

## Overview

A Python-based security monitoring project that analyzes
simulated SSH authentication logs to identify suspicious
login patterns and potential account compromise.

This project explores practical SOC workflows, including
log analysis, rule-based detection, alert classification,
security investigation and incident documentation.

## Features

- Parse SSH authentication events using regular expressions.
- Track failed authentication attempts by source IP.
- Detect repeated failed login attempts.
- Identify successful logins following repeated failures.
- Classify alerts using simplified severity rules.
- Validate detection logic through automated unit tests.
- Document investigation findings and escalation recommendations.

## Technologies

- Python 3
- Regular expressions
- Python unittest
- Git and GitHub
- Markdown

No external Python dependencies are required.

## Detection Rules

| Condition | Severity |
| --- | --- |
| Fewer than three failed attempts | No alert |
| Three failed attempts from the same IP | Medium |
| Successful login after three or more failures | High |

These are simplified detection rules for an educational lab.

## How to Run

Run the analyzer from the project directory:

    python3 ssh_log_analyzer.py

Run automated tests:

    python3 -m unittest -v

## Sample Output

    SSH SECURITY MONITORING REPORT
    MEDIUM: Repeated failed logins from 192.0.2.10
    HIGH: Successful login after repeated failures from 192.0.2.10 (user: admin)
    Total alerts: 2

## Automated Testing

Seven automated tests passed, covering:

- Normal successful authentication
- Single failed authentication
- Repeated authentication failures
- Potential account compromise
- Unrelated source IP addresses
- Malformed log entries
- Empty log files

## Investigation Documentation

The reports directory contains:

- detection_results.txt: Security alert output
- test_results.txt: Automated test results
- incident_investigation.md: SOC investigation report

The investigation report includes an event timeline,
severity assessment, false-positive considerations,
potential MITRE ATT&CK mappings and escalation recommendations.

## Security Concepts

- Security monitoring
- Authentication log analysis
- Rule-based threat detection
- Event correlation
- Alert triage
- Potential account compromise
- MITRE ATT&CK
- Incident investigation and escalation

## Limitations

This project uses synthetic authentication logs and
documentation-only IP addresses.

The detection engine correlates events by source IP,
assumes chronological log entries and does not implement
a time-based detection window.

Alerts indicate potentially suspicious activity rather
than confirmed security incidents.

This is an educational project, not a production SIEM
or intrusion detection system.

## Future Improvements

- Time-window-based detection
- User and host-based event correlation
- Configurable command-line thresholds
- Structured JSON and CSV reporting
- Expanded authentication log format support
- Integration with a SIEM platform
