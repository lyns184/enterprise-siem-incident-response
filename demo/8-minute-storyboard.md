# Eight-minute monitoring demo

| Time | What to show | What the evidence establishes |
|---|---|---|
| 0–1 min | [Telemetry diagram](../architecture/security-telemetry.svg). Trace DMZ agent traffic to the management-zone SIEM. | A deny on HQ WAN can occur before traffic reaches the DMZ sensor. |
| 1–2 min | Compare one public-key sign-in at the endpoint, in the manager and in the index. [Linux authentication evidence](../evidence/dmz-auth-indexed.md) | Alert ID, agent ID and source tuple identify the same sign-in across three records. |
| 2–3 min | Show the monitored file creation and the precise DMZ-to-Dashboard deny. [Telemetry validation](../evidence/telemetry-validation.md) | FIM detected the file change. The receiver got the Dashboard deny; the separately verified indexed firewall record has a different tuple. |
| 3–5 min | Trace the allowed GET and the blocked PROPFIND through NAT, TLS metadata and Apache. [IR-02](../incident-reports/IR-02-dmz-web-event.md) | The application recorded 200 and 403. The TLS hostname and transport tuple correlate flows; Apache supplies the method and disposition. |
| 5–7 min | Build the synthetic inputs and run the analyzer using the [two replay commands](../automation/USAGE.md). Open the timeline beside the evidence index and warnings. | The verified build emitted nine events and three warnings from eleven input records. Windows rows in this replay are synthetic. |
| 7–8 min | Contrast the stale service credential with the controlled anomalous burst. [Detection results](../detections/ssh-account-retries.md) · [Analyst review](../ai-assisted-analysis/analysis-limitations.md) | The same threshold triggered in both cases. A reviewer needs source context before deciding how to respond. |

### Build verification

The 7 December 2026 replay used a fresh output directory and exited successfully. It generated `timeline.csv`, `evidence-index.csv`, `alert-summary.json` and `warnings.json`. The timeline contained two Linux, two pfSense, two Suricata and three Windows events. Local paths in generated reports stay in the private workspace.

The unit suite passed 23 tests, including three detection regressions. The suite reports test counts; line coverage has not been measured. Agent 002 delivered Security 4624 and 4625 and Sysmon process creation. Trace Windows record 20004 through rule 60122 to its indexed document. [Windows evidence](../evidence/windows-events.md) [Acceptance register](../validation/acceptance.csv)
