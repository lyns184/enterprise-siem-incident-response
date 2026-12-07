# Repeated SSH authentication failures

Five distinct SSH failures for one account on one endpoint from one source within five minutes raise a review finding. The short window can expose a burst that would disappear in a daily count. Five is a lab threshold. A scheduled job with an expired credential can reach it in a minute.

The query accepts a local SQLite table named `auth_events`. Supply a unique event ID, an integer UTC event time in seconds, stable pseudonyms for the endpoint, source and account, and an outcome of `failure` or `success`. Deduplicate by event ID before querying. For Wazuh alert exports, pair the agent ID with the alert ID for identity, use the event timestamp, and verify that the decoder actually extracted both source address and account. Exclude summary alerts from the input to avoid counting their component events twice. Missing identities or dropped source records reduce coverage. [Read-only SQL](ssh-account-retries.sql)

Wazuh's built-in SSH rule 5720 correlates rule 5716 failures from the same source IP. The offline query also groups by endpoint and account. Reviewers can compare both views before changing production thresholds. [Wazuh 4.14.11 SSH rules](https://github.com/wazuh/wazuh/blob/v4.14.11/ruleset/rules/0095-sshd_rules.xml)

| Labelled synthetic episode | Interval from first failure | Query result |
|---|---|---|
| Controlled anomalous burst | Five failures in 300 seconds | Flagged |
| Ordinary retry | Two failures in 60 seconds | Quiet |
| Stale service credential | Five failures in 60 seconds | Flagged |
| Controlled dispersed anomaly | Five failures over 1,204 seconds | Quiet |

With anomalous episodes as the positive class, the fixture yielded one true positive, one false positive, one false negative and one true negative. Precision and recall were both 1/2. Four hand-labelled episodes cannot estimate production accuracy. Replay also checks duplicate records, separate identities, missing account, successful logins and the inclusive 300-second boundary. [Executable fixtures](../tests/test_ssh_retries.py)
