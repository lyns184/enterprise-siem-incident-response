# EV-PARSER-01 · Offline parser verification
The two parser cases below used generated inputs.

| Acceptance ID | Verification | Observed |
|---|---|---|
| P02-T15 | test_malformed_json_and_unknown_schema_do_not_hide_next_row | Malformed input produced a warning and parsing continued. The synthetic sample run recorded malformed_json. |
| P02-T16 | test_mixed_timezone | Explicit timezone offsets normalized to the UTC timeline. |

These two results exercise file parsers; Wazuh service health and live ingestion have separate acceptance tests.
