# 100 analyst queries for ESET PROTECT Advanced Search

A curated starting set for investigation and triage. The numbering is for reference and does not represent measured usage.

Enter the example request in the extension and substitute your own values. Quote values with spaces and preserve the casing recorded in ESET. The sample Lucene shows the filter each request generated in automated tests. Live results depend on the date range, integrations and fields populated in your tenant.

Each query filters individual event records. Counts by group, correlation across events and comparisons against a historical baseline require additional analysis.

The field and syntax references are [ESET Advanced Search](https://help.eset.com/protect_cloud/en-US/advanced_search.html), [ESET Open XDR Data Format](https://help.eset.com/protect_cloud/en-US/openxdr.html), and [Elastic Common Schema email fields](https://www.elastic.co/docs/reference/ecs/ecs-email). Email fields also appear in the supplied search field catalogue, and population depends on the integration.

## Triage

| # | Enter this request | Generated Lucene | Scope |
| --- | --- | --- | --- |
| 1 | `Show indicators on computer EXAMPLE-HOST` | `host.name:"EXAMPLE-HOST"` | Exact host name. [Reference](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-query-language) |
| 2 | `Show indicators for user analyst` | `eset.process.username:"analyst"` | ESET process username; identity-only events may use different user fields. [Reference](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-query-language) |
| 3 | `Find indicators containing hash aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa` | `related.hash:"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"` | Related artifact hash. Supply MD5, SHA-1 or SHA-256. [Reference](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-query-language) |
| 4 | `Find rules using example.exe` | `process.name:"example.exe"` | Triggered indicators with this process name; does not inspect rule definitions. [Reference](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-query-language) |
| 5 | `Find processes started by example.exe` | `process.parent.name:"example.exe"` | Immediate parent-process name. [Reference](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-query-language) |
| 6 | `Find indicators involving DLL example.dll` | `(eset.triggering_event.type:"LibraryLoaded" AND dll.name:"example.dll")` | Library-load indicators with this DLL name. [Reference](https://help.eset.com/protect_cloud/en-US/openxdr.html) |
| 7 | `Find processes signed by "Example Publisher"` | `process.code_signature.subject_name:"Example Publisher"` | Exact signer name; quote names with spaces. [Reference](https://help.eset.com/protect_cloud/en-US/openxdr.html) |
| 8 | `Find rules by author "Example Author"` | `rule.author:"Example Author"` | Exact rule-author value. [Reference](https://help.eset.com/protect_cloud/en-US/openxdr.html) |
| 9 | `Show indicators from dataset eset.rule` | `event.dataset:"eset.rule"` | Dataset availability depends on integrations. [Reference](https://help.eset.com/protect_cloud/en-US/openxdr.html) |
| 10 | `Find detections with exact rule name "Account Discovery - Local [F1100a]"` | `rule.name:"Account Discovery - Local [F1100a]"` | Full rule title, including the ID when it appears in the title. [Reference](https://help.eset.com/protect_cloud/en-US/openxdr.html) |
| 11 | `Find detections with rule name containing Network` | `rule.name:*Network*` | Rule-title substring. Preserve the casing in the actual title. [Reference](https://help.eset.com/protect_cloud/en-US/openxdr.html) |
| 12 | `Find detections with rule name containing both Network and PowerShell` | `(rule.name:*Network* AND rule.name:*PowerShell*)` | Both fragments must appear in the same rule name. [Reference](https://help.eset.com/protect_cloud/en-US/openxdr.html) |
| 13 | `Find events with risk score at least 40` | `event.risk_score:[40 TO *]` | Inclusive lower bound on the risk score. [Reference](https://help.eset.com/protect_cloud/en-US/openxdr.html) |
| 14 | `Find events with risk score between 40 and 70` | `event.risk_score:[40 TO 70]` | Inclusive risk score range. [Reference](https://help.eset.com/protect_cloud/en-US/openxdr.html) |
| 15 | `Find events with severity at least 40` | `event.severity:[40 TO *]` | Uses the numeric severity field. [Reference](https://help.eset.com/protect_cloud/en-US/openxdr.html) |
| 16 | `Show unhandled rule detections` | `(event.dataset:"eset.rule" AND eset.handling_status:"unhandled")` | Rule detections marked unhandled. [Reference](https://help.eset.com/protect_cloud/en-US/openxdr.html) |
| 17 | `Show events on computers whose name contains Network` | `host.name:*Network*` | Substring in the computer name. [Reference](https://help.eset.com/protect_cloud/en-US/openxdr.html) |
| 18 | `Find event with ID a8041136-2a25-4152-a5c6-53d726b2b336` | `event.id:"a8041136-2a25-4152-a5c6-53d726b2b336"` | Exact event ID. [Reference](https://help.eset.com/protect_cloud/en-US/openxdr.html) |

## Execution

| # | Enter this request | Generated Lucene | Scope |
| --- | --- | --- | --- |
| 19 | `Show unsigned processes` | `process.code_signature.exists:"false"` | Explicit absence of a signature; missing signature fields do not establish unsigned status. [Reference](https://help.eset.com/protect_cloud/en-US/openxdr.html) |
| 20 | `Find PowerShell encoded-command flags` | `((process.name:"powershell.exe" OR process.name:"pwsh.exe") AND (process.command_line.text:*\-EncodedCommand* OR process.command_line.text:*\-enc\ * OR process.command_line.text:*\-ec\ *))` | Command-line flag triage; abbreviated, encoded or obfuscated variants may be missed. [Reference](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_powershell_base64_encoded_cmd.yml) |
| 21 | `Find hidden PowerShell command flags` | `((process.name:"powershell.exe" OR process.name:"pwsh.exe") AND (process.command_line.text:*\-WindowStyle\ Hidden* OR process.command_line.text:*\-w\ hidden*))` | Case-sensitive textual flag patterns; not complete hidden-execution detection. [Reference](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_powershell_base64_encoded_cmd.yml) |
| 22 | `Find PowerShell execution-policy bypass flags` | `((process.name:"powershell.exe" OR process.name:"pwsh.exe") AND (process.command_line.text:*\-ExecutionPolicy\ Bypass* OR process.command_line.text:*\-ep\ bypass*))` | Textual policy-bypass options for review. [Reference](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_powershell_base64_encoded_cmd.yml) |
| 23 | `Find Office processes spawning command shells` | `((process.parent.name:"winword.exe" OR process.parent.name:"excel.exe" OR process.parent.name:"powerpnt.exe" OR process.parent.name:"outlook.exe") AND (process.name:"cmd.exe" OR process.name:"powershell.exe" OR process.name:"pwsh.exe"))` | Shell and immediate Office parent in one record; legitimate automation can match. [Reference](https://attack.mitre.org/techniques/T1218/) |
| 24 | `Find browsers spawning command shells` | `((process.parent.name:"chrome.exe" OR process.parent.name:"msedge.exe" OR process.parent.name:"firefox.exe") AND (process.name:"cmd.exe" OR process.name:"powershell.exe" OR process.name:"pwsh.exe"))` | Immediate browser-parent shell triage; not a malware verdict. [Reference](https://attack.mitre.org/techniques/T1218/) |
| 25 | `Find WMI spawning command shells` | `(process.parent.name:"WmiPrvSE.exe" AND (process.name:"cmd.exe" OR process.name:"powershell.exe" OR process.name:"pwsh.exe"))` | Parent-name casing may need tenant adjustment. [Reference](https://attack.mitre.org/techniques/T1047/) |
| 26 | `Find Windows script-host processes` | `(process.name:"wscript.exe" OR process.name:"cscript.exe")` | Script-host process-name pivot. [Reference](https://attack.mitre.org/techniques/T1218/) |
| 27 | `Find execution of common proxy binaries` | `(process.name:"rundll32.exe" OR process.name:"regsvr32.exe" OR process.name:"mshta.exe" OR process.name:"installutil.exe" OR process.name:"msiexec.exe")` | Tool inventory pivot; these binaries have legitimate uses. [Reference](https://attack.mitre.org/techniques/T1218/) |
| 28 | `Find processes running from Windows Temp` | `process.executable:*\\Windows\\Temp\\*` | Executable path contains the Windows Temp directory; case-sensitive. [Reference](https://help.eset.com/protect_cloud/en-US/openxdr.html) |
| 29 | `Find processes named example.exe` | `process.name:"example.exe"` | Exact process name as recorded. [Reference](https://help.eset.com/protect_cloud/en-US/openxdr.html) |
| 30 | `Find processes with command line containing Network` | `process.command_line.text:*Network*` | Command-line search uses the text field. Test analyzer behavior where precision matters. [Reference](https://help.eset.com/protect_cloud/en-US/openxdr.html) |
| 31 | `Find processes with executable path C:\Example\example.exe` | `process.executable:"C:\\Example\\example.exe"` | Exact executable path. Quote paths containing spaces. [Reference](https://help.eset.com/protect_cloud/en-US/openxdr.html) |
| 32 | `Find process example.exe started by parent.exe` | `(process.name:"example.exe" AND process.parent.name:"parent.exe")` | Process and immediate parent on the same record. [Reference](https://help.eset.com/protect_cloud/en-US/openxdr.html) |
| 33 | `Find process ID 4312 on computer EXAMPLE-HOST` | `(process.pid:4312 AND host.name:"EXAMPLE-HOST")` | Use a narrow time range because PIDs can be reused. [Reference](https://help.eset.com/protect_cloud/en-US/openxdr.html) |
| 34 | `Show process creation events on computer EXAMPLE-HOST` | `(eset.triggering_event.type:"ProcessCreated" AND host.name:"EXAMPLE-HOST")` | Reported process creation operation on this computer. [Reference](https://help.eset.com/protect_cloud/en-US/openxdr.html) |

## Authentication

| # | Enter this request | Generated Lucene | Scope |
| --- | --- | --- | --- |
| 35 | `Show failed logins` | `(event.category:"authentication" AND event.outcome:"failure")` | Failed authentication records; no counting or brute-force conclusion. [Reference](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Windows%20Security%20Events/Hunting%20Queries/FailedUserLogons.yaml) |
| 36 | `Show successful logins` | `(event.category:"authentication" AND event.outcome:"success")` | Successful authentication records. [Reference](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Windows%20Security%20Events/Hunting%20Queries/FailedUserLogons.yaml) |
| 37 | `Show newly created users` | `eset.triggering_event.type:"UserCreated"` | User-creation operation records. [Reference](https://help.eset.com/protect_cloud/en-US/openxdr.html) |
| 38 | `Show users added to groups` | `eset.triggering_event.type:"UserAddedToGroup"` | All reported group additions; not restricted to administrator groups. [Reference](https://help.eset.com/protect_cloud/en-US/openxdr.html) |
| 39 | `Show disabled user events` | `eset.triggering_event.type:"UserDisabled"` | User-disable operation records. [Reference](https://help.eset.com/protect_cloud/en-US/openxdr.html) |
| 40 | `Show login activities for the user analyst` | `(event.category:"authentication" AND user.name:"analyst")` | Authentication events with the account in user.name. Requires ingested authentication data. [Reference](https://help.eset.com/protect_cloud/en-US/openxdr.html) |
| 41 | `Show failed logins for user analyst` | `(event.category:"authentication" AND event.outcome:"failure" AND user.name:"analyst")` | Failed authentication events with this account. [Reference](https://help.eset.com/protect_cloud/en-US/openxdr.html) |
| 42 | `Show successful logins for user analyst` | `(event.category:"authentication" AND event.outcome:"success" AND user.name:"analyst")` | Successful authentication events with this account. [Reference](https://help.eset.com/protect_cloud/en-US/openxdr.html) |
| 43 | `Show authentication events from IP 192.0.2.9` | `(event.category:"authentication" AND source.ip:"192.0.2.9")` | Authentication events with this source IP. [Reference](https://help.eset.com/protect_cloud/en-US/openxdr.html) |
| 44 | `Show endpoint logon events on computer EXAMPLE-HOST` | `(eset.triggering_event.type:"UserLoggedin" AND host.name:"EXAMPLE-HOST")` | ESET logon operation on this computer when indexed. [Reference](https://help.eset.com/protect_cloud/en-US/openxdr.html) |
| 45 | `Show endpoint logoff events on computer EXAMPLE-HOST` | `(eset.triggering_event.type:"UserLoggedout" AND host.name:"EXAMPLE-HOST")` | ESET logoff operation on this computer when indexed. [Reference](https://help.eset.com/protect_cloud/en-US/openxdr.html) |
| 46 | `Show user activation events` | `eset.triggering_event.type:"UserActivated"` | Reported account activation operation. [Reference](https://help.eset.com/protect_cloud/en-US/openxdr.html) |

## Network

| # | Enter this request | Generated Lucene | Scope |
| --- | --- | --- | --- |
| 47 | `Show connections to destination IP 192.0.2.9` | `(event.category:"network" AND destination.ip:"192.0.2.9")` | Network-category indicators for this destination. [Reference](https://help.eset.com/protect_cloud/en-US/openxdr.html) |
| 48 | `Show connections from source IP 192.0.2.9` | `(event.category:"network" AND source.ip:"192.0.2.9")` | Network-category indicators for this source. [Reference](https://help.eset.com/protect_cloud/en-US/openxdr.html) |
| 49 | `Show connections to port 443` | `(event.category:"network" AND destination.port:443)` | Destination port; does not prove the application protocol. [Reference](https://help.eset.com/protect_cloud/en-US/openxdr.html) |
| 50 | `Find web indicators for domain example.org` | `url.domain:"example.org"` | URL-domain field; does not cover every DNS or network event. [Reference](https://help.eset.com/protect_cloud/en-US/openxdr.html) |
| 51 | `Show DNS resolution events` | `eset.triggering_event.type:"DnsResolved"` | DNS operation records. A query-name field is required for domain-specific DNS hunts. [Reference](https://help.eset.com/protect_cloud/en-US/openxdr.html) |
| 52 | `Show HTTP resource requests` | `eset.triggering_event.type:"HttpResourceRequested"` | HTTP request operation records. [Reference](https://help.eset.com/protect_cloud/en-US/openxdr.html) |
| 53 | `Find network events involving PowerShell` | `((process.name:"powershell.exe" OR process.name:"pwsh.exe") AND event.category:"network")` | PowerShell process plus network category on the same record. [Reference](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_powershell_base64_encoded_cmd.yml) |
| 54 | `Show connections from IP 192.0.2.9 to IP 198.51.100.10` | `(event.category:"network" AND source.ip:"192.0.2.9" AND destination.ip:"198.51.100.10")` | Both IPs must be on the same network record. [Reference](https://help.eset.com/protect_cloud/en-US/openxdr.html) |
| 55 | `Show connections from computer EXAMPLE-HOST to IP 192.0.2.9` | `(event.category:"network" AND host.name:"EXAMPLE-HOST" AND destination.ip:"192.0.2.9")` | Reporting computer and destination on the same record. [Reference](https://help.eset.com/protect_cloud/en-US/openxdr.html) |
| 56 | `Show connections by process example.exe to IP 192.0.2.9` | `(event.category:"network" AND process.name:"example.exe" AND destination.ip:"192.0.2.9")` | Process and destination on the same record. [Reference](https://help.eset.com/protect_cloud/en-US/openxdr.html) |
| 57 | `Show TCP connection accept events` | `eset.triggering_event.type:"TcpIpAccepted"` | ESET connection accept operation. [Reference](https://help.eset.com/protect_cloud/en-US/openxdr.html) |
| 58 | `Show TCP connection initiation events` | `eset.triggering_event.type:"TcpIpConnected"` | ESET connection initiation operation. [Reference](https://help.eset.com/protect_cloud/en-US/openxdr.html) |
| 59 | `Show network events using transport tcp` | `(event.category:"network" AND network.transport:"tcp")` | Matches the reported transport, for example tcp or udp. [Reference](https://help.eset.com/protect_cloud/en-US/openxdr.html) |
| 60 | `Show DNS resolutions on computer EXAMPLE-HOST` | `(eset.triggering_event.type:"DnsResolved" AND host.name:"EXAMPLE-HOST")` | Reported DNS resolution operation on this computer. [Reference](https://help.eset.com/protect_cloud/en-US/openxdr.html) |
| 61 | `Show blocked URLs for domain example.org` | `(event.dataset:"eset.blockedurl" AND url.domain:"example.org")` | URL-blocking dataset with an exact domain. [Reference](https://help.eset.com/protect_cloud/en-US/openxdr.html) |

## Persistence

| # | Enter this request | Generated Lucene | Scope |
| --- | --- | --- | --- |
| 62 | `Show scheduled task creation events` | `eset.triggering_event.type:"ScheduledTaskCreated"` | Task creation; no persistence verdict. [Reference](https://attack.mitre.org/techniques/T1053/005/) |
| 63 | `Show scheduled task start events` | `eset.triggering_event.type:"ScheduledTaskStarted"` | Task start operation. [Reference](https://attack.mitre.org/techniques/T1053/005/) |
| 64 | `Show service installation events` | `eset.triggering_event.type:"ServiceInstalled"` | Service installation operation. [Reference](https://help.eset.com/protect_cloud/en-US/openxdr.html) |
| 65 | `Show service start events` | `eset.triggering_event.type:"ServiceStarted"` | Service start operation. [Reference](https://help.eset.com/protect_cloud/en-US/openxdr.html) |
| 66 | `Show registry value changes` | `eset.triggering_event.type:"RegistryKeyValueChanged"` | All reported registry value changes; no Run-key-only restriction. [Reference](https://help.eset.com/protect_cloud/en-US/openxdr.html) |
| 67 | `Show WMI persistence setup events` | `eset.triggering_event.type:"WmiPersistenceSetup"` | WMI persistence setup operation. [Reference](https://attack.mitre.org/techniques/T1047/) |
| 68 | `Show processes started through WMI` | `eset.triggering_event.type:"ProcessStartedViaWmi"` | WMI process-start operation. [Reference](https://attack.mitre.org/techniques/T1047/) |
| 69 | `Show scheduled task creation on computer EXAMPLE-HOST` | `(eset.triggering_event.type:"ScheduledTaskCreated" AND host.name:"EXAMPLE-HOST")` | Reported scheduled task creation on this computer. [Reference](https://help.eset.com/protect_cloud/en-US/openxdr.html) |
| 70 | `Show service installations on computer EXAMPLE-HOST` | `(eset.triggering_event.type:"ServiceInstalled" AND host.name:"EXAMPLE-HOST")` | Reported service installation on this computer. [Reference](https://help.eset.com/protect_cloud/en-US/openxdr.html) |
| 71 | `Show registry key creation events` | `eset.triggering_event.type:"RegistryKeyCreated"` | Reported registry key creation operation. [Reference](https://help.eset.com/protect_cloud/en-US/openxdr.html) |
| 72 | `Show registry key deletion events` | `eset.triggering_event.type:"RegistryKeyDeleted"` | Reported registry key deletion operation. [Reference](https://help.eset.com/protect_cloud/en-US/openxdr.html) |
| 73 | `Show registry value changes with key containing Network` | `(eset.triggering_event.type:"RegistryKeyValueChanged" AND registry.key:*Network*)` | Matches the supplied key fragment. Use the key casing recorded in telemetry. [Reference](https://help.eset.com/protect_cloud/en-US/openxdr.html) |
| 74 | `Find events for registry value named Network` | `registry.value:"Network"` | Exact registry value name. [Reference](https://help.eset.com/protect_cloud/en-US/openxdr.html) |

## Credential access

| # | Enter this request | Generated Lucene | Scope |
| --- | --- | --- | --- |
| 75 | `Find command lines mentioning lsass` | `process.command_line.text:*lsass*` | Command-line mention only; does not establish access to LSASS. [Reference](https://research.splunk.com/endpoint/b3b7ce35-fce5-4c73-85f4-700aeada81a9/) |
| 76 | `Find process-dump utility executions` | `(process.name:"procdump.exe" OR process.name:"procdump64.exe" OR process.name:"createdump.exe")` | Process-dump tool executions; target and intent require investigation. [Reference](https://research.splunk.com/endpoint/b3b7ce35-fce5-4c73-85f4-700aeada81a9/) |
| 77 | `Show process injection events` | `eset.triggering_event.type:"ProcessInjected"` | Reported process-injection operation. [Reference](https://help.eset.com/protect_cloud/en-US/openxdr.html) |

## Discovery

| # | Enter this request | Generated Lucene | Scope |
| --- | --- | --- | --- |
| 78 | `Find net user discovery commands` | `((process.name:"net.exe" OR process.name:"net1.exe") AND process.command_line.text:*user*)` | Net user command-line term; administrative activity can match. [Reference](https://attack.mitre.org/techniques/T1087/) |
| 79 | `Find net group discovery commands` | `((process.name:"net.exe" OR process.name:"net1.exe") AND (process.command_line.text:*group* OR process.command_line.text:*localgroup*))` | Group-related net commands for review. [Reference](https://attack.mitre.org/techniques/T1087/) |
| 80 | `Find whoami executions` | `process.name:"whoami.exe"` | Identity-discovery process-name pivot. [Reference](https://attack.mitre.org/techniques/T1087/) |
| 81 | `Find network discovery utilities` | `(process.name:"ipconfig.exe" OR process.name:"netstat.exe" OR process.name:"arp.exe" OR process.name:"route.exe" OR process.name:"nslookup.exe")` | Discovery-tool inventory; legitimate use is common. [Reference](https://attack.mitre.org/techniques/T1087/) |
| 82 | `Show WMI query events` | `eset.triggering_event.type:"WmiQueryExecuted"` | WMI query operation records. [Reference](https://attack.mitre.org/techniques/T1047/) |

## Defense evasion

| # | Enter this request | Generated Lucene | Scope |
| --- | --- | --- | --- |
| 83 | `Show volume shadow copy deletion events` | `eset.triggering_event.type:"VolumeShadowCopyDeleted"` | Reported shadow-copy deletion operation. [Reference](https://attack.mitre.org/techniques/T1490/) |
| 84 | `Find wevtutil log-clearing commands` | `(process.name:"wevtutil.exe" AND (process.command_line.text:*\ cl\ * OR process.command_line.text:*clear\-log*))` | Textual log-clearing commands; obfuscated variants may be missed. [Reference](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_susp_eventlog_clear.yml) |

## Collection

| # | Enter this request | Generated Lucene | Scope |
| --- | --- | --- | --- |
| 85 | `Find archive utility executions` | `(process.name:"7z.exe" OR process.name:"7za.exe" OR process.name:"rar.exe" OR process.name:"winrar.exe" OR process.name:"tar.exe")` | Archive-tool executions; no exfiltration conclusion. [Reference](https://attack.mitre.org/techniques/T1560/001/) |

## Files

| # | Enter this request | Generated Lucene | Scope |
| --- | --- | --- | --- |
| 86 | `Show executable drop events` | `eset.triggering_event.type:"ExecutableDropped"` | Executable-drop operation. [Reference](https://help.eset.com/protect_cloud/en-US/openxdr.html) |
| 87 | `Show file deletion events` | `eset.triggering_event.type:"FileDeleted"` | Reported file-deletion operation. [Reference](https://help.eset.com/protect_cloud/en-US/openxdr.html) |
| 88 | `Show file write events` | `eset.triggering_event.type:"FileWritten"` | Reported file-write operation. [Reference](https://help.eset.com/protect_cloud/en-US/openxdr.html) |
| 89 | `Find files named example.exe` | `file.name:"example.exe"` | Exact filename on file telemetry. [Reference](https://help.eset.com/protect_cloud/en-US/openxdr.html) |
| 90 | `Find files at path C:\Example\example.exe` | `file.path:"C:\\Example\\example.exe"` | Exact file path as recorded. [Reference](https://help.eset.com/protect_cloud/en-US/openxdr.html) |
| 91 | `Find files with SHA-256 aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa` | `file.hash.sha256:"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"` | SHA-256 recorded on the file. [Reference](https://help.eset.com/protect_cloud/en-US/openxdr.html) |
| 92 | `Find dropped executables on computer EXAMPLE-HOST` | `(eset.triggering_event.type:"ExecutableDropped" AND host.name:"EXAMPLE-HOST")` | Reported executable drop operation on this computer. [Reference](https://help.eset.com/protect_cloud/en-US/openxdr.html) |
| 93 | `Show file rename events` | `eset.triggering_event.type:"FileRenamed"` | Reported file rename operation. [Reference](https://help.eset.com/protect_cloud/en-US/openxdr.html) |
| 94 | `Show file read events for file example.exe` | `(eset.triggering_event.type:"FileRead" AND file.name:"example.exe")` | Reported read operation with this filename. [Reference](https://help.eset.com/protect_cloud/en-US/openxdr.html) |
| 95 | `Show driver load events` | `eset.triggering_event.type:"DriverLoaded"` | Reported driver-load operation. [Reference](https://help.eset.com/protect_cloud/en-US/openxdr.html) |

## Email

| # | Enter this request | Generated Lucene | Scope |
| --- | --- | --- | --- |
| 96 | `Find emails from sender analyst@example.org` | `email.from.address:"analyst@example.org"` | From header address. Requires email telemetry and does not verify sender identity. [Reference](https://help.eset.com/protect_cloud/en-US/openxdr.html) |
| 97 | `Find emails to recipient analyst@example.org` | `email.to.address:"analyst@example.org"` | To header address. Requires email telemetry. [Reference](https://help.eset.com/protect_cloud/en-US/openxdr.html) |
| 98 | `Find emails with exact subject "Example report"` | `email.subject:"Example report"` | Uses the subject field supplied by the email integration. Confirm exact matching in your tenant. [Reference](https://help.eset.com/protect_cloud/en-US/openxdr.html) |
| 99 | `Find emails with attachment named example.exe` | `email.attachments.file.name:"example.exe"` | Attachment filename. Requires email attachment telemetry. [Reference](https://help.eset.com/protect_cloud/en-US/openxdr.html) |
| 100 | `Find emails with attachment SHA-256 aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa` | `email.attachments.file.hash.sha256:"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"` | Attachment SHA-256. Requires email attachment hashes. [Reference](https://help.eset.com/protect_cloud/en-US/openxdr.html) |
