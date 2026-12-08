# Common investigation and hunting searches

Research and extension catalogue, 12 November 2026.

These 52 curated searches extend the existing tenant-tested list. They are selected from established investigation workflows and public detection/hunting references. No public usage telemetry was found to rank them as the most frequently executed queries.

All are field-validated adaptations to the bundled ESET Open XDR schema. They have not been executed in your tenant. Results depend on field population, integration, capitalization, permissions and the console date/filter state. Tool presence and operation events alone do not establish malicious activity.

Type an English entry directly in the extension. Replace braces with your own values. Quote multiword values. Aliases are supported. Any entry can be scoped with “on computer HOSTNAME”. Other supported wording uses the local field map and grammar. There is no selection list in the extension.

## Triage

### 1. Show indicators on computer {host}

Alternative wording: Show events on host {host}

Example Lucene

~~~text
host.name:"EXAMPLE-HOST"
~~~

Exact host name.

[Reference](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-query-language)

### 2. Show indicators for user {user}

Alternative wording: Show events for username {user}

Example Lucene

~~~text
eset.process.username:"analyst"
~~~

ESET process username; identity-only events may use different user fields.

[Reference](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-query-language)

### 3. Find indicators containing hash {hash}

Alternative wording: Search for hash {hash}

Example Lucene

~~~text
related.hash:"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
~~~

Related artifact hash. Supply MD5, SHA-1 or SHA-256.

[Reference](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-query-language)

### 4. Find rules using {exe}

Alternative wording: Find rules that use {exe} / Find rules that uses {exe} / Find detections involving process {exe}

Example Lucene

~~~text
process.name:"example.exe"
~~~

Triggered indicators with this process name; does not inspect rule definitions.

[Reference](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-query-language)

### 5. Find processes started by {exe}

Alternative wording: Show child processes of {exe}

Example Lucene

~~~text
process.parent.name:"example.exe"
~~~

Immediate parent-process name.

[Reference](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-query-language)

### 6. Find indicators involving DLL {dll}

Alternative wording: Find DLL loads for {dll}

Example Lucene

~~~text
(eset.triggering_event.type:"LibraryLoaded" AND dll.name:"example.dll")
~~~

Library-load indicators with this DLL name.

[Reference](https://help.eset.com/protect_cloud/en-US/openxdr.html)

### 7. Find processes signed by {signer}

Example Lucene

~~~text
process.code_signature.subject_name:"Example Publisher"
~~~

Exact signer name; quote names with spaces.

[Reference](https://help.eset.com/protect_cloud/en-US/openxdr.html)

## Execution

### 8. Show unsigned processes

Alternative wording: Find processes without a signature

Example Lucene

~~~text
process.code_signature.exists:"false"
~~~

Explicit absence of a signature; missing signature fields do not establish unsigned status.

[Reference](https://help.eset.com/protect_cloud/en-US/openxdr.html)

## Triage

### 9. Find rules by author {author}

Example Lucene

~~~text
rule.author:"Example Author"
~~~

Exact rule-author value.

[Reference](https://help.eset.com/protect_cloud/en-US/openxdr.html)

### 10. Show indicators from dataset {dataset}

Example Lucene

~~~text
event.dataset:"eset.rule"
~~~

Dataset availability depends on integrations.

[Reference](https://help.eset.com/protect_cloud/en-US/openxdr.html)

## Authentication

### 11. Show failed logins

Alternative wording: Find failed authentication events

Example Lucene

~~~text
(event.category:"authentication" AND event.outcome:"failure")
~~~

Failed authentication records; no counting or brute-force conclusion.

[Reference](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Windows%20Security%20Events/Hunting%20Queries/FailedUserLogons.yaml)

### 12. Show successful logins

Alternative wording: Find successful authentication events

Example Lucene

~~~text
(event.category:"authentication" AND event.outcome:"success")
~~~

Successful authentication records.

[Reference](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Windows%20Security%20Events/Hunting%20Queries/FailedUserLogons.yaml)

### 13. Show newly created users

Alternative wording: Find user creation events

Example Lucene

~~~text
eset.triggering_event.type:"UserCreated"
~~~

User-creation operation records.

[Reference](https://help.eset.com/protect_cloud/en-US/openxdr.html)

### 14. Show users added to groups

Alternative wording: Find group membership additions

Example Lucene

~~~text
eset.triggering_event.type:"UserAddedToGroup"
~~~

All reported group additions; not restricted to administrator groups.

[Reference](https://help.eset.com/protect_cloud/en-US/openxdr.html)

### 15. Show disabled user events

Example Lucene

~~~text
eset.triggering_event.type:"UserDisabled"
~~~

User-disable operation records.

[Reference](https://help.eset.com/protect_cloud/en-US/openxdr.html)

## Network

### 16. Show connections to destination IP {ip}

Alternative wording: Find connections to {ip}

Example Lucene

~~~text
(event.category:"network" AND destination.ip:"192.0.2.9")
~~~

Network-category indicators for this destination.

[Reference](https://help.eset.com/protect_cloud/en-US/openxdr.html)

### 17. Show connections from source IP {ip}

Example Lucene

~~~text
(event.category:"network" AND source.ip:"192.0.2.9")
~~~

Network-category indicators for this source.

[Reference](https://help.eset.com/protect_cloud/en-US/openxdr.html)

### 18. Show connections to port {port}

Alternative wording: Find traffic to destination port {port}

Example Lucene

~~~text
(event.category:"network" AND destination.port:443)
~~~

Destination port; does not prove the application protocol.

[Reference](https://help.eset.com/protect_cloud/en-US/openxdr.html)

### 19. Find web indicators for domain {domain}

Example Lucene

~~~text
url.domain:"example.org"
~~~

URL-domain field; does not cover every DNS or network event.

[Reference](https://help.eset.com/protect_cloud/en-US/openxdr.html)

### 20. Show DNS resolution events

Alternative wording: Find DNS resolutions

Example Lucene

~~~text
eset.triggering_event.type:"DnsResolved"
~~~

DNS operation records. A query-name field is required for domain-specific DNS hunts.

[Reference](https://help.eset.com/protect_cloud/en-US/openxdr.html)

### 21. Show HTTP resource requests

Example Lucene

~~~text
eset.triggering_event.type:"HttpResourceRequested"
~~~

HTTP request operation records.

[Reference](https://help.eset.com/protect_cloud/en-US/openxdr.html)

### 22. Find network events involving PowerShell

Alternative wording: Show PowerShell network connections

Example Lucene

~~~text
((process.name:"powershell.exe" OR process.name:"pwsh.exe") AND event.category:"network")
~~~

PowerShell process plus network category on the same record.

[Reference](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_powershell_base64_encoded_cmd.yml)

## Execution

### 23. Find PowerShell encoded-command flags

Alternative wording: Find encoded PowerShell commands

Example Lucene

~~~text
((process.name:"powershell.exe" OR process.name:"pwsh.exe") AND (process.command_line.text:*\-EncodedCommand* OR process.command_line.text:*\-enc\ * OR process.command_line.text:*\-ec\ *))
~~~

Command-line flag triage; abbreviated, encoded or obfuscated variants may be missed.

[Reference](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_powershell_base64_encoded_cmd.yml)

### 24. Find hidden PowerShell command flags

Alternative wording: Find PowerShell hidden windows

Example Lucene

~~~text
((process.name:"powershell.exe" OR process.name:"pwsh.exe") AND (process.command_line.text:*\-WindowStyle\ Hidden* OR process.command_line.text:*\-w\ hidden*))
~~~

Case-sensitive textual flag patterns; not complete hidden-execution detection.

[Reference](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_powershell_base64_encoded_cmd.yml)

### 25. Find PowerShell execution-policy bypass flags

Example Lucene

~~~text
((process.name:"powershell.exe" OR process.name:"pwsh.exe") AND (process.command_line.text:*\-ExecutionPolicy\ Bypass* OR process.command_line.text:*\-ep\ bypass*))
~~~

Textual policy-bypass options for review.

[Reference](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_powershell_base64_encoded_cmd.yml)

### 26. Find Office processes spawning command shells

Alternative wording: Show Office child shells

Example Lucene

~~~text
((process.parent.name:"winword.exe" OR process.parent.name:"excel.exe" OR process.parent.name:"powerpnt.exe" OR process.parent.name:"outlook.exe") AND (process.name:"cmd.exe" OR process.name:"powershell.exe" OR process.name:"pwsh.exe"))
~~~

Shell and immediate Office parent in one record; legitimate automation can match.

[Reference](https://attack.mitre.org/techniques/T1218/)

### 27. Find browsers spawning command shells

Example Lucene

~~~text
((process.parent.name:"chrome.exe" OR process.parent.name:"msedge.exe" OR process.parent.name:"firefox.exe") AND (process.name:"cmd.exe" OR process.name:"powershell.exe" OR process.name:"pwsh.exe"))
~~~

Immediate browser-parent shell triage; not a malware verdict.

[Reference](https://attack.mitre.org/techniques/T1218/)

### 28. Find WMI spawning command shells

Example Lucene

~~~text
(process.parent.name:"WmiPrvSE.exe" AND (process.name:"cmd.exe" OR process.name:"powershell.exe" OR process.name:"pwsh.exe"))
~~~

Parent-name casing may need tenant adjustment.

[Reference](https://attack.mitre.org/techniques/T1047/)

### 29. Find Windows script-host processes

Example Lucene

~~~text
(process.name:"wscript.exe" OR process.name:"cscript.exe")
~~~

Script-host process-name pivot.

[Reference](https://attack.mitre.org/techniques/T1218/)

### 30. Find execution of common proxy binaries

Alternative wording: Show common LOLBin processes

Example Lucene

~~~text
(process.name:"rundll32.exe" OR process.name:"regsvr32.exe" OR process.name:"mshta.exe" OR process.name:"installutil.exe" OR process.name:"msiexec.exe")
~~~

Tool inventory pivot; these binaries have legitimate uses.

[Reference](https://attack.mitre.org/techniques/T1218/)

### 31. Find processes running from Windows Temp

Example Lucene

~~~text
process.executable:*\\Windows\\Temp\\*
~~~

Executable path contains the Windows Temp directory; case-sensitive.

[Reference](https://help.eset.com/protect_cloud/en-US/openxdr.html)

## Persistence

### 32. Show scheduled task creation events

Alternative wording: Find newly created scheduled tasks

Example Lucene

~~~text
eset.triggering_event.type:"ScheduledTaskCreated"
~~~

Task creation; no persistence verdict.

[Reference](https://attack.mitre.org/techniques/T1053/005/)

### 33. Show scheduled task start events

Example Lucene

~~~text
eset.triggering_event.type:"ScheduledTaskStarted"
~~~

Task start operation.

[Reference](https://attack.mitre.org/techniques/T1053/005/)

### 34. Show service installation events

Alternative wording: Find newly installed services

Example Lucene

~~~text
eset.triggering_event.type:"ServiceInstalled"
~~~

Service installation operation.

[Reference](https://help.eset.com/protect_cloud/en-US/openxdr.html)

### 35. Show service start events

Example Lucene

~~~text
eset.triggering_event.type:"ServiceStarted"
~~~

Service start operation.

[Reference](https://help.eset.com/protect_cloud/en-US/openxdr.html)

### 36. Show registry value changes

Example Lucene

~~~text
eset.triggering_event.type:"RegistryKeyValueChanged"
~~~

All reported registry value changes; no Run-key-only restriction.

[Reference](https://help.eset.com/protect_cloud/en-US/openxdr.html)

### 37. Show WMI persistence setup events

Example Lucene

~~~text
eset.triggering_event.type:"WmiPersistenceSetup"
~~~

WMI persistence setup operation.

[Reference](https://attack.mitre.org/techniques/T1047/)

### 38. Show processes started through WMI

Example Lucene

~~~text
eset.triggering_event.type:"ProcessStartedViaWmi"
~~~

WMI process-start operation.

[Reference](https://attack.mitre.org/techniques/T1047/)

## Credential access

### 39. Find command lines mentioning lsass

Example Lucene

~~~text
process.command_line.text:*lsass*
~~~

Command-line mention only; does not establish access to LSASS.

[Reference](https://research.splunk.com/endpoint/b3b7ce35-fce5-4c73-85f4-700aeada81a9/)

### 40. Find process-dump utility executions

Alternative wording: Find procdump or createdump executions

Example Lucene

~~~text
(process.name:"procdump.exe" OR process.name:"procdump64.exe" OR process.name:"createdump.exe")
~~~

Process-dump tool executions; target and intent require investigation.

[Reference](https://research.splunk.com/endpoint/b3b7ce35-fce5-4c73-85f4-700aeada81a9/)

### 41. Show process injection events

Example Lucene

~~~text
eset.triggering_event.type:"ProcessInjected"
~~~

Reported process-injection operation.

[Reference](https://help.eset.com/protect_cloud/en-US/openxdr.html)

## Discovery

### 42. Find net user discovery commands

Example Lucene

~~~text
((process.name:"net.exe" OR process.name:"net1.exe") AND process.command_line.text:*user*)
~~~

Net user command-line term; administrative activity can match.

[Reference](https://attack.mitre.org/techniques/T1087/)

### 43. Find net group discovery commands

Example Lucene

~~~text
((process.name:"net.exe" OR process.name:"net1.exe") AND (process.command_line.text:*group* OR process.command_line.text:*localgroup*))
~~~

Group-related net commands for review.

[Reference](https://attack.mitre.org/techniques/T1087/)

### 44. Find whoami executions

Example Lucene

~~~text
process.name:"whoami.exe"
~~~

Identity-discovery process-name pivot.

[Reference](https://attack.mitre.org/techniques/T1087/)

### 45. Find network discovery utilities

Example Lucene

~~~text
(process.name:"ipconfig.exe" OR process.name:"netstat.exe" OR process.name:"arp.exe" OR process.name:"route.exe" OR process.name:"nslookup.exe")
~~~

Discovery-tool inventory; legitimate use is common.

[Reference](https://attack.mitre.org/techniques/T1087/)

### 46. Show WMI query events

Example Lucene

~~~text
eset.triggering_event.type:"WmiQueryExecuted"
~~~

WMI query operation records.

[Reference](https://attack.mitre.org/techniques/T1047/)

## Defense evasion

### 47. Show volume shadow copy deletion events

Alternative wording: Find shadow copy deletions

Example Lucene

~~~text
eset.triggering_event.type:"VolumeShadowCopyDeleted"
~~~

Reported shadow-copy deletion operation.

[Reference](https://attack.mitre.org/techniques/T1490/)

### 48. Find wevtutil log-clearing commands

Example Lucene

~~~text
(process.name:"wevtutil.exe" AND (process.command_line.text:*\ cl\ * OR process.command_line.text:*clear\-log*))
~~~

Textual log-clearing commands; obfuscated variants may be missed.

[Reference](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_susp_eventlog_clear.yml)

## Collection

### 49. Find archive utility executions

Example Lucene

~~~text
(process.name:"7z.exe" OR process.name:"7za.exe" OR process.name:"rar.exe" OR process.name:"winrar.exe" OR process.name:"tar.exe")
~~~

Archive-tool executions; no exfiltration conclusion.

[Reference](https://attack.mitre.org/techniques/T1560/001/)

## Files

### 50. Show executable drop events

Alternative wording: Find dropped executables

Example Lucene

~~~text
eset.triggering_event.type:"ExecutableDropped"
~~~

Executable-drop operation.

[Reference](https://help.eset.com/protect_cloud/en-US/openxdr.html)

### 51. Show file deletion events

Example Lucene

~~~text
eset.triggering_event.type:"FileDeleted"
~~~

Reported file-deletion operation.

[Reference](https://help.eset.com/protect_cloud/en-US/openxdr.html)

### 52. Show file write events

Example Lucene

~~~text
eset.triggering_event.type:"FileWritten"
~~~

Reported file-write operation.

[Reference](https://help.eset.com/protect_cloud/en-US/openxdr.html)

## Research interpretation

Sigma and Splunk examples establish behaviors and investigation leads. These catalogue filters are intentionally narrower adaptations, and do not reproduce the full source detections, data models, correlations or false-positive suppression. MITRE technique descriptions supply behavioral context. ESET documentation establishes target fields and query capabilities.

## Queries requiring additional capabilities

The following common requests are retained as future design candidates and are not installed as equivalent Lucene hunts.

- Count failed logins per user, detect password spraying or apply failure thresholds.
- Identify rare or first-seen processes, domains and signers against historical baselines.
- Detect periodic beaconing or calculate traffic-volume anomalies.
- Correlate a login followed by execution or connect activity across separate records.
- Rank top users, hosts or rules. A single-filter result count can be read from ESET, but grouping requires additional support.

The Sentinel failed-logon reference uses summarization. The installed failed-login filter retrieves individual matching records and does not implement its summary or infer brute force.

## Existing tenant observations

Your successful and failed rule-name, command-line, triggering-argument, dataset, risk-score and timestamp tests remain in verified.mjs. These 52 additions have a separate validation status.
