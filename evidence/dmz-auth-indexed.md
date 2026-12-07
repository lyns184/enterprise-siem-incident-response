# DMZ public-key sign-in through Wazuh

On 7 December 2026 the management host used an existing SSH key to sign in to ubuntu-dmz through HQ. The endpoint agent sent telemetry from 10.10.20.10 to the manager at 192.168.57.20:1514. Manager inventory listed ubuntu-dmz as active with agent ID 001.

| Record | Observed fields (UTC) |
|---|---|
| DMZ /var/log/auth.log | 03:38:47, sshd PID 1836, accepted public key, management source 192.168.57.1:62702 |
| Manager alerts.json | 03:38:50.306, alert ID 1796614730.17790, agent 001, rule 5715 |
| Wazuh Indexer | Index wazuh-alerts-4.x-2026.12.07, document NkWVTqIBqjQxsp4YUOc8, event timestamp 03:38:50.306 |

To reproduce, sign in to the DMZ using an authorized key. Record the source log time, client address and port, and sshd PID. Match the tuple in the manager alert, then search the alert indices. For this observation the query filtered agent.id = 001, alert id = 1796614730.17790 and timestamp from 03:30 inclusive to 04:00 exclusive UTC. The returned document matched the manager alert ID, agent ID, rule ID and original SSH message. The indexed timestamp is the event field. Index insertion time was not measured.

The SIEM had cold-booted at 03:36:30 UTC. Its NAT adapter ens33 reported NO-CARRIER and had no address. VMnet12 adapter ens37 held 192.168.57.20/24 and the sole default route used 192.168.57.2. All four Wazuh stack services were active before the DMZ started. The management host retrieved the Dashboard login page with an SSH-verified TLS pin (HTTP 200).
