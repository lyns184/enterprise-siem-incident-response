# Advisory triage review

The review used a redacted projection of one recorded Linux sign-in and one explicitly synthetic failure episode. The projection retained outcome, relative event times, pseudonymous identities and evidence references. It excluded usernames, key material, raw messages and document credentials.

| Input | Advisory finding | Analyst verification before action |
|---|---|---|
| A1, live. One accepted public-key sign-in from the management source, with the same event present at the manager and index. | The three records describe one successful authentication. Collection confidence is high. A successful key exchange alone cannot establish who used the key or whether the access was authorized. | Compare source, time and account ownership with the approved management activity. |
| A2, synthetic. Five distinct failures from source A for account A on endpoint A in 60 seconds. | The review threshold was reached. Cause remains uncertain. A stale credential and an unexpected series of login attempts both fit the timing. | Check whether a service credential changed, whether these events recur periodically and whether a subsequent successful login belongs to the same activity. |

The advisory output consists of findings and analyst questions. The detection replay opens an in-memory SQLite database in query-only mode before executing the detection. The review issued no containment command, changed no rule and submitted no identity for blocking. On 7 December the operator recorded both observations for review, requested correlation with the administration schedule and credential changes, and withheld blocking pending corroboration. The management-origin sign-in matches the documented lab validation activity. The available record contains no credential change linked to the synthetic episode; its cause remains unconfirmed.

The live record and the synthetic episode come from separate sources and have no shared incident timeline. [Live SSH evidence](../evidence/dmz-auth-indexed.md) · [Synthetic detection replay](../detections/ssh-account-retries.md)
