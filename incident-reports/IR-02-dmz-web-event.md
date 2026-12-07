# IR-02 · Benign requests to the DMZ reverse proxy

On 6 December 2026 a LAN client sent controlled HTTPS requests through HQ to the DMZ reverse proxy. Local records establish two distinct observations. The sensor recognized the TLS hostname on the GET flow. Apache subsequently logged a method-policy match for a separate PROPFIND request.

| Guest time (UTC) | Evidence | Observation |
|---|---|---|
| 17:22:56.664576 | Filtered capture | LAN client 10.10.10.10:51300 initiated TCP to 10.10.20.10:443. |
| 17:22:56.667874 | Same capture | The client sent the marker hostname on this connection. |
| 17:22:56.672840 | Suricata EVE | On ens37, SID 1000001 matched flow 1979729103037433 with the same tuple. |
| 17:22:56, second precision | Apache and Nginx access logs | Both logged GET with case ID ir02-20261206T172023Z and status 200. The origin saw the loopback proxy as its client. |
| 17:24:12.979433 | Apache ModSecurity error log | PROPFIND from client port 35100 triggered rule 911100. Rule 949110 followed at .979948 with anomaly score 5. DetectionOnly allowed the request to complete. |

The known test requests explain these observations. The encrypted request URI is visible in the web logs. The packet capture and EVE corroborate the TLS marker through the hostname and connection tuple. The case ID was generated on the host, whose clock differed from guest time. The different client ports distinguish the two requests.

The 6 December source evidence predates verified agent transport. A second case on 7 December verifies the collection path independently.

## External requests after WAF enforcement

EXTERNAL-CLIENT (10.0.3.147) sent two controlled requests to HQ's WAN address 10.0.3.143:443 with case prefix wan-20261207T054929Z. PF recorded translation to the DMZ at 10.10.20.10:443. Both TLS checks succeeded.

| DMZ clock (UTC) | Source evidence | Manager and index evidence |
|---|---|---|
| 05:46:56.022434 | Source port 46207, TLS marker SID 1000001, flow 1551330515631770. Apache and the origin logged GET and HTTP 200. | DMZ agent 001, rule 86601, alert 1796622416.175317, document fkUKT6IBqjQxsp4YieiF. |
| 05:46:56.041742 | Source port 46218, same SID, flow 2164205168920125. Apache logged PROPFIND, CRS 911100 at .044732 and 949110 at .045174, and returned HTTP 403. | Same agent and rule, alert 1796622416.176621, document f0UKT6IBqjQxsp4YieiF. |

Both documents were retrieved from wazuh-alerts-4.x-2026.12.07 and matched the manager's decoded fields. A tagged Apache access record also produced alert 1796622416.174847 and document fUUKT6IBqjQxsp4YieiF. These were authorized method-policy tests. The TLS signature identifies the test hostname; method and disposition come from Apache. The clock difference between HQ and DMZ makes tuple and case-ID matching important.

A separate external TCP 22 check from port 46108 was blocked by HQ on em0 at 05:40:09 UTC (tracker 1000000103). That path ended before the DMZ interface. A bounded EVE check at the time found no matching alert. Packet absence cannot be established by an alert search alone.

See the [DMZ sensor evidence](../evidence/dmz-sensor.md).

### Response decision

The lab analyst owns this low-priority validation case. Initial detection was a TLS marker on the DMZ sensor. The affected service was the simulated web application. The expected method-policy test explains the shared tuple and Apache transaction; an unrelated request to the same hostname could explain the IDS alert alone. The matched port, audit time and index document favor the authorized case. There is no evidence of compromise or business impact.

Keep the CRS policy enabled and retain the narrow external source restriction. No endpoint containment was authorized. To retest, compare a benign GET, the policy-matched method and the origin log; verify the proxy remains available and that a blocked method is absent at the origin. Label each sensor time separately. [Response workflow](response-playbook.md)
