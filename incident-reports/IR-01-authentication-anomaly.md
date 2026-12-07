# IR-01 · Workstation authentication review

**Disposition:** Record the failed interactive logon for review. The available evidence supports an authentication failure. It does not identify the person at the keyboard or demonstrate a hostile campaign. The lab analyst owns the investigation. Operator confirmation is required before any containment or credential change.

### Scope and timeline

The employee workstation was renamed during enrollment. Agent ID 002 connects records across the rename. The original computer name and user identifiers are withheld. All times below are UTC on 7 December 2026. The Linux and firewall rows are independent comparison records.

| Time | Source | Observation and evidence ID |
|---|---|---|
| 03:38:47 | DMZ SSH | An authorized management-source key sign-in produced manager rule 5715 for agent 001. Different host, account context and transport. [Linux evidence](../evidence/dmz-auth-indexed.md) |
| 03:45:35 | HQ firewall receiver | A DMZ TCP deny was indexed under manager rule 87702. It demonstrates the receiver path; it does not identify a Windows sign-in source. [Receiver evidence](../evidence/telemetry-validation.md) |
| 09:44:29.0626518 | Windows Security | Record 20004, event 4625, type 2, general status 0xc000006d, substatus 0xc000006a. The read-only source query confirmed this exact record, time, logon type and status/substatus. The event preceded the workstation rename. The manager alert is 1796637233.3703442, rule 60122. Indexed document `-UXsT6IBqjQxsp4Yl_Ld` has the identical decoded Windows payload. |
| 10:52:48.3243886 | Windows Security | Record 20201, event 4624, type 2, is separately corroborated by manager alert 1796640863.5925391 and document KEUjUKIBqjQxsp4Y_PVD. Neither the time difference nor the logon type proves this was a successful retry by the same person. |
| 10:54:14.5905714 | Controlled validation | A single attempt against a deliberately absent account produced local record 20238, substatus 0xc0000064. Its exact record was absent from the bounded central search. This is a different failure and reason from record 20004. |
| 10:54:14.7219822 | Windows Sysmon | Record 146211 contains the authorized shell marker. The same process event was indexed under rule 92004. It documents operator activity, not password misuse. [Windows evidence](../evidence/windows-events.md) |

### Hypotheses and response

| Explanation for record 20004 | Supporting or limiting evidence | Next check |
|---|---|---|
| Incorrect password entered during interactive use | Type 2 and wrong-password substatus support this interpretation. No confirmation of the operator's intent accompanies the event. | Compare the maintenance window and credential-change record with the user. |
| Unauthorized interactive attempt | The same fields fit an unauthorized attempt. There is no corroborating attribution, run of failures or confirmed linked success. | Review recurrence for the same identity and workstation within a bounded window. |
| Scheduled service using a stale credential | A service is possible in general, but type 2 gives less support than a service logon would. | Check the configured logon type and account owner before escalating. |

Triage priority is low for this observed lab case. Confidence is high in the recorded failure and low in an attribution claim. No account was locked or blocked. Preserve original records in the private workspace, review auditing and the collection gap for record 20238, and retest only the affected path if a configuration correction is made. [Response playbook](response-playbook.md)
