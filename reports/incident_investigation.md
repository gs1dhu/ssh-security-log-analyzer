# SOC Authentication Alert Investigation

## Case Information

- Case ID: SOC-LAB-001
- Investigation date: December 3, 2026
- Alert type: Suspicious SSH authentication
- Initial severity: High
- Status: Requires further investigation
- Environment: Simulated security monitoring lab

## Executive Summary

The Python detection engine identified repeated failed
SSH authentication attempts from 192.0.2.10, followed
by a successful password-based login to the admin account.

This pattern may indicate password guessing and potential
account compromise. Additional evidence is required before
confirming a security incident.

## Evidence

- Source IP: 192.0.2.10
- Target host: server
- Service: SSH
- Targeted accounts: admin and root
- Failed authentication attempts: 3
- Subsequent successful authentication: 1

## Incident Timeline

| Time | Event |
| --- | --- |
| 09:01:22 | Failed login for admin |
| 09:01:25 | Failed login for root |
| 09:01:28 | Failed login for admin |
| 09:02:30 | Successful password login for admin |

## Severity Assessment

The repeated authentication failures generated a medium
severity alert. The subsequent successful login increased
the investigation priority to high under the lab's rules.

The potential involvement of a privileged account increases
the possible impact, although account privileges have not
been independently verified.

## False Positive Considerations

Possible legitimate explanations include:

- A user repeatedly entering an incorrect password.
- An authorized administrator troubleshooting access.
- Multiple users sharing a source IP address.
- Misconfigured authentication automation.

## MITRE ATT&CK Mapping

- T1110: Brute Force
- T1110.001: Password Guessing
- T1078: Valid Accounts

These are potential technique mappings based on the
observed pattern, not confirmed attacker activity.

## Recommended Investigation Actions

1. Review additional authentication history.
2. Verify whether the source IP is expected.
3. Confirm the activity with the account owner.
4. Review account privileges and recent account changes.
5. Examine endpoint and network telemetry.
6. Preserve relevant logs and investigation evidence.
7. Escalate to a senior analyst if suspicious activity
   remains unexplained.

## Recommended Response

If compromise is confirmed, follow approved incident
response procedures for account containment, credential
reset, session termination and additional investigation.

No live response actions were performed in this lab.

## Conclusion

The detection engine successfully identified suspicious
authentication patterns in synthetic logs.

The available evidence supports further investigation but
does not establish confirmed account compromise.

## Limitations

- All authentication events are simulated.
- Detection correlates events by source IP address.
- No time-based detection window is implemented.
- Logs are assumed to be in chronological order.
- Severity classifications are simplified lab rules.
- No live endpoint or threat intelligence data is available.
