# Enterprise SIEM and incident response

A VMware lab brings Windows, Linux, network sensor and firewall telemetry into Wazuh. The investigation question is practical: when a sign-in fails or a web request is blocked, which records establish what happened, and which conclusions still need an analyst?

![Telemetry from endpoints and HQ firewall through the manager and Filebeat to the Indexer and Dashboard](architecture/security-telemetry.svg)

**Validation:** 19/19 applicable acceptance tests passed. The Python event analyzer and detection suite passed 23/23 unit tests. [Acceptance results](validation/acceptance.csv)

| Source | Collection and selected evidence |
|---|---|
| Windows Security and Sysmon | Agent 002 forwarded successful and failed interactive logons and a marked process creation. Event record ID, source time and decoded payload connect the workstation to the Manager and Indexer. [Channel configuration](agents/windows-channels.xml) / [Windows evidence](evidence/windows-events.md) |
| Ubuntu authentication and FIM | Agent 001 delivered an SSH key sign-in. A monitored file creation produced rule 554 with the same path and SHA-256 digest as the source. [SSH evidence](evidence/dmz-auth-indexed.md) / [FIM evidence](evidence/telemetry-validation.md) |
| Suricata and pfSense | EVE JSON reached the Manager through the DMZ agent. Firewall filterlog reached a restricted rsyslog receiver over UDP 514. Interface and tuple identify each deny. [DMZ collection](agents/dmz-collection.xml) / [Firewall rules for Wazuh](syslog/portfolio_hq.xml) / [Receiver and index results](evidence/telemetry-validation.md) |

## Two investigations

- **Workstation authentication.** Event 4625 record 20004 had a wrong-password substatus and a matching indexed document. A separate absent-account marker had a different substatus and no confirmed indexed match. The analyst withheld containment pending attribution. [IR-01](incident-reports/IR-01-authentication-anomaly.md)
- **DMZ method denial.** Apache supplied the method and CRS decision. The passive sensor supplied TLS hostname and flow evidence. The timeline distinguishes a permitted GET from the rejected request and identifies which records describe the same transaction. [IR-02](incident-reports/IR-02-dmz-web-event.md)

An offline SQLite detection groups SSH failures by source, account and endpoint. Labeled replays show how a stale credential and an anomalous burst can cross the same threshold. [Detection logic and tuning](detections/ssh-account-retries.md) / [MITRE ATT&CK mapping](detections/attck-mapping.csv)

## Replay the analysis

The standard-library Python analyzer normalizes four source formats into a UTC timeline with an evidence index and structured warnings. The synthetic replay yielded nine events from eleven records and three warnings. Run it with Python 3.11 or later. [Replay commands](automation/USAGE.md) / [Eight-minute demo](demo/8-minute-storyboard.md)

```sh
python -B -m unittest discover -s tests
```
