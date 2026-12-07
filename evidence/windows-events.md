# Windows source to Wazuh Indexer

On 7 December 2026, WINDOWS-CLIENT reported Windows 10 build 19045.6456, standalone workstation role 0, and both WazuhSvc and Sysmon64 running. The source observations were read directly from the guest through VMware Tools after reboot. Records below came from Wazuh agent 002. The receiver compared computer, channel, event ID, record ID and source UTC time. It also compared the manager alert ID, rule and decoded Windows payload with the indexed document.

| Source event | Source time UTC | Manager | Indexer |
|---|---|---|---|
| Security 4624, record 20201, interactive logon type 2 | 10:52:48.3243886 | Rule 60118, alert 1796640863.5925391 at 10:54:23.464 UTC | wazuh-alerts-4.x-2026.12.07 / KEUjUKIBqjQxsp4Y_PVD |
| Sysmon Operational event 1, record 146211 | 10:54:14.7219822 | Rule 92004, alert 1796640942.6047428 at 10:55:42.257 UTC | Same index / WEUlUKIBqjQxsp4YMPXg |

The process-creation check required the command line to contain the unique marker `PortfolioWinValidation-20261207105414`. This identifies the controlled shell event among ordinary Sysmon records. Rule 92004 was the observed Wazuh rule. The marker comparison is an analyst detection query; no custom rule firing or hostile execution is inferred.

The same Windows run recorded Security 4625, record 20238 at 10:54:14.5905714 UTC. The local source reported logon type 2, status 0xc000006d and substatus 0xc0000064. Its central correlation is tracked separately from the successful logon.

A separate central search found Security record 20004, preceding the rename, on agent 002. Rule 60122 and document -UXsT6IBqjQxsp4Yl_Ld had an identical decoded Windows payload. Its source timestamp was 09:44:29.0626518 UTC and its wrong-password substatus was 0xc000006a. It cannot corroborate the later nonexistent-account marker. WINREAD queried the workstation Security channel for event ID 4625 and returned two existing records. For record 20004 the local UTC timestamp matched to seven fractional digits, with logon type 2, status 0xc000006d and substatus 0xc000006a. The manager alert ID was 1796637233.3703442, and its decoded Windows payload matched the indexed document. This completes T08 using the original record from before the rename. The current Security query does not exclude event 4625. The reason the separate marker 20238 was absent from the bounded central search remains unresolved.
