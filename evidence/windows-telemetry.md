# Windows workstation scope

Windows 10 on the HQ LAN used 10.10.10.20.

The operator observed Sysmon64 and WazuhSvc running and a successful TCP 1514 test. TCP reachability alone does not establish agent enrollment or event collection.

### Enrollment

At 09:53:50 UTC the Wazuh manager reported agent 002, WINDOWS-CLIENT, Active. A live TCP connection reached 192.168.57.20:1514 from 10.10.10.20. The inventory field IP: any describes the enrollment address policy; the TCP peer identifies the observed endpoint. A temporary TCP 1515 rule on each firewall admitted enrollment from this one workstation. Both exceptions were removed after registration. TCP 1514 remains permitted for agent data.
