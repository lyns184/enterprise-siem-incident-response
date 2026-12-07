# Wazuh all-in-one and DMZ agent verification

| Field | Observation |
|---|---|
| Evidence ID / test | SIEM-LIVE-01 / P02 T01 |
| Source / time | wazuh-siem, 2026-12-06 18:13:39 UTC (guest clock) |
| Service read-back | systemctl is-active returned active for wazuh-manager, wazuh-indexer, wazuh-dashboard and filebeat |
| Package read-back | Manager, Indexer and Dashboard 4.14.11-1. Filebeat 7.10.2-2 |
| Dashboard path | Windows host 192.168.57.1 on VMnet12 to 192.168.57.20 TCP/443. HTTP 302 to /app/login, then HTTP 200. curl pinned the server public key retrieved over a host-key-verified SSH session. |
| Agent transport | ubuntu-dmz reported active wazuh-agent. Both peers reported ESTAB for 10.10.20.10:49289 to 192.168.57.20:1514 after the manager restart. |
| Collector | Installer and collector emitted completion markers. UDP/514 bound to 192.168.57.20. ISM policy read-back showed a seven-day minimum index age. |
| Limits | Interactive Dashboard sign-in, authenticated index health, individual indexed alerts, active agent inventory and enforcement on existing indices require separate verification. |

After HQ and SIEM restarted in order, wazuh-manager, wazuh-indexer, wazuh-dashboard and filebeat all reported active. ens37 held 192.168.57.20/24 and the manager observed an established TCP1514 session from Windows. The SIEM root filesystem had 24 GiB available.
