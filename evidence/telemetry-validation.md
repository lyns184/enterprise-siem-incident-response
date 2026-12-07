# DMZ sensor, file integrity and firewall telemetry

All times below are guest UTC on 7 December 2026. The host clock was about 155 seconds behind the guests. Correlation used the source tuple, flow ID or file hash. Both indexed endpoint alerts were in `wazuh-alerts-4.x-2026.12.07`.

| Check | Source | Wazuh evidence |
|---|---|---|
| T11 · Suricata EVE | HQ 10.10.20.1:43714 requested marker.dmz.lab.test on DMZ TCP 443 using TLS 1.2 and the lab certificate. HTTP 200. EVE recorded SID 1000001, flow 1037765790769608 at 03:51:45.702084. | DMZ agent delivered the same source port, SID and flow ID. Manager rule 86601, alert 1796615508.71658 at 03:51:48.424. Indexed document qEWhTqIBqjQxsp4YGOce. |
| T05 · FIM | Created `/opt/lab-fim/portfolio-20261207-034516Z.txt` on ubuntu-dmz at 03:48:06.271983547. The 31-byte file had SHA-256 `2c6a9465275c07d077b44d3767afcc97203252b5d7038a3056df6ea99a5a9be7`. | Agent reported an added file with the identical path and digest. Manager rule 554, alert 1796615287.38995 at 03:48:07.454. Indexed document YkWdTqIBqjQxsp4YxOdm. |
| T12 · Firewall receiver | A DMZ connection from 10.10.20.10:43712 to Dashboard 192.168.57.20:443 timed out. HQ logged an inbound block on em2 at 03:48:06, tracker 1000000103. | The SIEM receiver recorded the same tuple, interface and action in `/var/log/pfsense/hq.log`. Offline logtest selected decoder pf and rule 87701. A matching indexed document for this particular tuple remains unverified. |

For an EVE retest, use a distinct client port and compare the EVE signature and flow ID with the manager and index records. A first GET on port 43711 returned HTTP 200 and generated a TLS flow with `alerted=false`. Only the second connection has full detection evidence. For FIM, use a new filename inside the existing monitored directory and calculate its digest locally before searching the alert index.

## Retention and storage

The live `portfolio-alerts-7d` policy transitions from collect to expire when an index reaches seven days of age. The expire state contains a delete action. The 7 December index was enabled in collect. The 6 December index had no policy and was about 0.405 days old. An exact-index ISM add request updated one index with zero failures. Explain then reported the expected policy enabled for that index. Eventual deletion requires observation after the retention interval.

The SIEM root filesystem had 22.89 GiB free. With HQ, SIEM and DMZ running, host D had 25.81 GiB free against its 15 GiB reserve. Measure host and guest space separately before starting more endpoints. Index retention does not cap VMware backing-file growth.

## Indexed firewall record

A separate TCP deny on em2 was present in the receiver file at 03:45:35 UTC. Its filterlog payload matched manager alert 1796615137.31880 at 03:45:37.162, agent 000 and rule 87702. Indexer document V0WbTqIBqjQxsp4Yjef9 in wazuh-alerts-4.x-2026.12.07 had the same alert ID, agent, rule, decoded fields and full message. The DMZ source was 10.10.20.10:53760. This verifies forwarding from the receiver through the index for that record. The controlled Dashboard attempt from port 43712 still has receiver-side evidence only.

## Dashboard access from management and DMZ

The Windows management host reached the Dashboard login page over pinned HTTPS on VMnet12 and received HTTP 200. The DMZ attempt to the same address and port timed out. HQ logged the inbound block on em2 for source port 43712 and the SIEM receiver recorded the same tuple. These observations satisfy T02 for the two tested sources. [Management HTTPS evidence](siem-live.md)
