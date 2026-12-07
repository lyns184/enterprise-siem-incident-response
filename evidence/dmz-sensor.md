# EV-IDS-01 · Live network sensor before SIEM ingestion
P02-T10, 2026-12-06 17:22:56 UTC. Source LAN-CLIENT 10.10.10.10:51300; destination UBUNTU-DMZ 10.10.20.10:443. An HTTPS GET with the benign SNI marker.dmz.lab.test reached Apache via HQ.

Suricata 6.0.4 on ens37 recorded flow 1979729103037433, SID 1000001, revision 1, action allowed at 17:22:56.672840. The filtered guest capture contained the same TCP SYN at 17:22:56.664576 and SYN/ACK at .664601. Apache and Nginx both recorded HTTP 200. Actual EVE and packet capture were retained privately. The capture used a 128-packet/180-second limit.

The signature sees the ClientHello name on this path. The accepted TCP flow and local EVE record verify P02-T10; Wazuh receipt is tracked independently by P02-T11.
