-- Input: one row per deduplicated SSH event; event_utc is Unix time in seconds.
-- The input contract and redaction requirements are in ssh-account-retries.md.
WITH failures AS (
    SELECT event_id, event_utc, endpoint, source_id, account_id
    FROM auth_events
    WHERE outcome = 'failure'
      AND endpoint <> '' AND source_id <> '' AND account_id <> ''
), windows AS (
    SELECT *, COUNT(*) OVER (
        PARTITION BY endpoint, source_id, account_id
        ORDER BY event_utc RANGE BETWEEN 300 PRECEDING AND CURRENT ROW
    ) AS failures_in_window
    FROM failures
)
SELECT event_id, event_utc, endpoint, source_id, account_id, failures_in_window
FROM windows
WHERE failures_in_window >= 5
ORDER BY event_utc, event_id;
