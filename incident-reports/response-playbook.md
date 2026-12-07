# Evidence-led incident response

| CSF 2.0 function | Lab procedure | Owner and record |
|---|---|---|
| Govern, Identify, Protect | Define authorized scope and maintenance windows. Inventory endpoints, trust zones, timestamp sources and data owners. Limit access to original records. | Lab operator maintains the asset and policy registers. |
| Detect | Record the first alert, original timestamp, time basis, event record ID, sensor location and confidence. Compare the source, manager and indexed document. | Analyst records independent observations in the case timeline. |
| Respond | Determine impact, consider authorized activity and alternative explanations, and seek corroboration before containment. Record the decision and approver. Preserve the underlying log. | Analyst owns triage. Operator authorizes changes. |
| Recover | Restore the smallest affected configuration, retest the service and verify telemetry. Review missing coverage and update the detection or runbook. | Operator records retest evidence and residual risk. |

Keep personal identifiers, unredacted logs and credentials out of the shared report. An advisory result or a single authentication failure never triggers automatic blocking in this lab. [NIST SP 800-61 Rev. 3](https://csrc.nist.gov/pubs/sp/800/61/r3/final)
