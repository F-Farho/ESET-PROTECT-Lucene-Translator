import {compile,explain} from "./query.mjs";
const eq=(field,value)=>({field,op:"eq",value});
const contains=(field,value)=>({field,op:"contains",value});
const all=(...items)=>({op:"and",items});
const any=(...items)=>({op:"or",items});
const names=(field,values)=>({field,op:"one",value:values});
const operation=value=>eq("eset.triggering_event.type",value);
const command=value=>contains("process.command_line.text",value);
const powershell=names("process.name",["powershell.exe","pwsh.exe"]);
const source={
 eset:"https://help.eset.com/protect_cloud/en-US/openxdr.html",
 triage:"https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-query-language",
 powershell:"https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_powershell_base64_encoded_cmd.yml",
 discovery:"https://attack.mitre.org/techniques/T1087/",
 wmi:"https://attack.mitre.org/techniques/T1047/",
 tasks:"https://attack.mitre.org/techniques/T1053/005/",
 proxy:"https://attack.mitre.org/techniques/T1218/",
 credential:"https://research.splunk.com/endpoint/b3b7ce35-fce5-4c73-85f4-700aeada81a9/",
 auth:"https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Windows%20Security%20Events/Hunting%20Queries/FailedUserLogons.yaml",
 recovery:"https://attack.mitre.org/techniques/T1490/",
 logs:"https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_susp_eventlog_clear.yml",
 archive:"https://attack.mitre.org/techniques/T1560/001/"
};
export const hunts=[];
function add(id,group,english,aliases,plan,why,reference="eset"){
 hunts.push({id,group,english,aliases,plan,why,source:source[reference],validation:"Field-validated adaptation; tenant execution pending"});
}
// Triage and entity pivots. A placeholder is filled from the user's sentence.
add("host","Triage","Show indicators on computer {host}",["Show events on host {host}"],p=>eq("host.name",p.host),"Exact host name.","triage");
add("user","Triage","Show indicators for user {user}",["Show events for username {user}"],p=>eq("eset.process.username",p.user),"ESET process username; identity-only events may use different user fields.","triage");
add("hash","Triage","Find indicators containing hash {hash}",["Search for hash {hash}"],p=>eq("related.hash",p.hash),"Related artifact hash. Supply MD5, SHA-1 or SHA-256.","triage");
add("exe","Triage","Find rules using {exe}",["Find rules that use {exe}","Find rules that uses {exe}","Find detections involving process {exe}"],p=>eq("process.name",p.exe),"Triggered indicators with this process name; does not inspect rule definitions.","triage");
add("parent","Triage","Find processes started by {exe}",["Show child processes of {exe}"],p=>eq("process.parent.name",p.exe),"Immediate parent-process name.","triage");
add("dll","Triage","Find indicators involving DLL {dll}",["Find DLL loads for {dll}"],p=>all(operation("LibraryLoaded"),eq("dll.name",p.dll)),"Library-load indicators with this DLL name.");
add("signer","Triage","Find processes signed by {signer}",[],p=>eq("process.code_signature.subject_name",p.signer),"Exact signer name; quote names with spaces.");
add("unsigned","Execution","Show unsigned processes",["Find processes without a signature"],eq("process.code_signature.exists","false"),"Explicit absence of a signature; missing signature fields do not establish unsigned status.");
add("rule-author","Triage","Find rules by author {author}",[],p=>eq("rule.author",p.author),"Exact rule-author value.");
add("dataset","Triage","Show indicators from dataset {dataset}",[],p=>eq("event.dataset",p.dataset),"Dataset availability depends on integrations.");
add("failed-logins","Authentication","Show failed logins",["Find failed authentication events"],all(eq("event.category","authentication"),eq("event.outcome","failure")),"Failed authentication records; no counting or brute-force conclusion.","auth");
add("successful-logins","Authentication","Show successful logins",["Find successful authentication events"],all(eq("event.category","authentication"),eq("event.outcome","success")),"Successful authentication records.","auth");
add("users-created","Authentication","Show newly created users",["Find user creation events"],operation("UserCreated"),"User-creation operation records.");
add("group-add","Authentication","Show users added to groups",["Find group membership additions"],operation("UserAddedToGroup"),"All reported group additions; not restricted to administrator groups.");
add("users-disabled","Authentication","Show disabled user events",[],operation("UserDisabled"),"User-disable operation records.");
add("destination","Network","Show connections to destination IP {ip}",["Find connections to {ip}"],p=>all(eq("event.category","network"),eq("destination.ip",p.ip)),"Network-category indicators for this destination.");
add("source","Network","Show connections from source IP {ip}",[],p=>all(eq("event.category","network"),eq("source.ip",p.ip)),"Network-category indicators for this source.");
add("port","Network","Show connections to port {port}",["Find traffic to destination port {port}"],p=>all(eq("event.category","network"),eq("destination.port",+p.port)),"Destination port; does not prove the application protocol.");
add("domain","Network","Find web indicators for domain {domain}",[],p=>eq("url.domain",p.domain),"URL-domain field; does not cover every DNS or network event.");
add("dns","Network","Show DNS resolution events",["Find DNS resolutions"],operation("DnsResolved"),"DNS operation records. A query-name field is required for domain-specific DNS hunts.");
add("http","Network","Show HTTP resource requests",[],operation("HttpResourceRequested"),"HTTP request operation records.");
add("ps-network","Network","Find network events involving PowerShell",["Show PowerShell network connections"],all(powershell,eq("event.category","network")),"PowerShell process plus network category on the same record.","powershell");
add("ps-encoded","Execution","Find PowerShell encoded-command flags",["Find encoded PowerShell commands"],all(powershell,any(command("-EncodedCommand"),command("-enc "),command("-ec "))),"Command-line flag triage; abbreviated, encoded or obfuscated variants may be missed.","powershell");
add("ps-hidden","Execution","Find hidden PowerShell command flags",["Find PowerShell hidden windows"],all(powershell,any(command("-WindowStyle Hidden"),command("-w hidden"))),"Case-sensitive textual flag patterns; not complete hidden-execution detection.","powershell");
add("ps-bypass","Execution","Find PowerShell execution-policy bypass flags",[],all(powershell,any(command("-ExecutionPolicy Bypass"),command("-ep bypass"))),"Textual policy-bypass options for review.","powershell");
add("office-shell","Execution","Find Office processes spawning command shells",["Show Office child shells"],all(names("process.parent.name",["winword.exe","excel.exe","powerpnt.exe","outlook.exe"]),names("process.name",["cmd.exe","powershell.exe","pwsh.exe"])),"Shell and immediate Office parent in one record; legitimate automation can match.","proxy");
add("browser-shell","Execution","Find browsers spawning command shells",[],all(names("process.parent.name",["chrome.exe","msedge.exe","firefox.exe"]),names("process.name",["cmd.exe","powershell.exe","pwsh.exe"])),"Immediate browser-parent shell triage; not a malware verdict.","proxy");
add("wmi-shell","Execution","Find WMI spawning command shells",[],all(eq("process.parent.name","WmiPrvSE.exe"),names("process.name",["cmd.exe","powershell.exe","pwsh.exe"])),"Parent-name casing may need tenant adjustment.","wmi");
add("script-hosts","Execution","Find Windows script-host processes",[],names("process.name",["wscript.exe","cscript.exe"]),"Script-host process-name pivot.","proxy");
add("proxy-binaries","Execution","Find execution of common proxy binaries",["Show common LOLBin processes"],names("process.name",["rundll32.exe","regsvr32.exe","mshta.exe","installutil.exe","msiexec.exe"]),"Tool inventory pivot; these binaries have legitimate uses.","proxy");
add("temporary-path","Execution","Find processes running from Windows Temp",[],contains("process.executable","\\Windows\\Temp\\"),"Executable path contains the Windows Temp directory; case-sensitive.");
add("task-create","Persistence","Show scheduled task creation events",["Find newly created scheduled tasks"],operation("ScheduledTaskCreated"),"Task creation; no persistence verdict.","tasks");
add("task-start","Persistence","Show scheduled task start events",[],operation("ScheduledTaskStarted"),"Task start operation.","tasks");
add("service-install","Persistence","Show service installation events",["Find newly installed services"],operation("ServiceInstalled"),"Service installation operation.");
add("service-start","Persistence","Show service start events",[],operation("ServiceStarted"),"Service start operation.");
add("registry-change","Persistence","Show registry value changes",[],operation("RegistryKeyValueChanged"),"All reported registry value changes; no Run-key-only restriction.");
add("wmi-persistence","Persistence","Show WMI persistence setup events",[],operation("WmiPersistenceSetup"),"WMI persistence setup operation.","wmi");
add("wmi-process","Persistence","Show processes started through WMI",[],operation("ProcessStartedViaWmi"),"WMI process-start operation.","wmi");
add("lsass-text","Credential access","Find command lines mentioning lsass",[],command("lsass"),"Command-line mention only; does not establish access to LSASS.","credential");
add("dump-tools","Credential access","Find process-dump utility executions",["Find procdump or createdump executions"],names("process.name",["procdump.exe","procdump64.exe","createdump.exe"]),"Process-dump tool executions; target and intent require investigation.","credential");
add("injection","Credential access","Show process injection events",[],operation("ProcessInjected"),"Reported process-injection operation.");
add("net-users","Discovery","Find net user discovery commands",[],all(names("process.name",["net.exe","net1.exe"]),command("user")),"Net user command-line term; administrative activity can match.","discovery");
add("net-groups","Discovery","Find net group discovery commands",[],all(names("process.name",["net.exe","net1.exe"]),any(command("group"),command("localgroup"))),"Group-related net commands for review.","discovery");
add("whoami","Discovery","Find whoami executions",[],eq("process.name","whoami.exe"),"Identity-discovery process-name pivot.","discovery");
add("network-tools","Discovery","Find network discovery utilities",[],names("process.name",["ipconfig.exe","netstat.exe","arp.exe","route.exe","nslookup.exe"]),"Discovery-tool inventory; legitimate use is common.","discovery");
add("wmi-query","Discovery","Show WMI query events",[],operation("WmiQueryExecuted"),"WMI query operation records.","wmi");
add("shadow-delete","Defense evasion","Show volume shadow copy deletion events",["Find shadow copy deletions"],operation("VolumeShadowCopyDeleted"),"Reported shadow-copy deletion operation.","recovery");
add("log-clear","Defense evasion","Find wevtutil log-clearing commands",[],all(eq("process.name","wevtutil.exe"),any(command(" cl "),command("clear-log"))),"Textual log-clearing commands; obfuscated variants may be missed.","logs");
add("archive-tools","Collection","Find archive utility executions",[],names("process.name",["7z.exe","7za.exe","rar.exe","winrar.exe","tar.exe"]),"Archive-tool executions; no exfiltration conclusion.","archive");
add("dropped-exe","Files","Show executable drop events",["Find dropped executables"],operation("ExecutableDropped"),"Executable-drop operation.");
add("file-deletes","Files","Show file deletion events",[],operation("FileDeleted"),"Reported file-deletion operation.");
add("file-writes","Files","Show file write events",[],operation("FileWritten"),"Reported file-write operation.");
const authentication = eq("event.category","authentication");
const network = eq("event.category","network");
const host = value => eq("host.name",value);
const detection = eq("event.dataset","eset.rule");
const numeric = (value, label) => {
 if(!/^\d+$/.test(value) || !Number.isSafeInteger(Number(value)))throw Error("Supply a whole number for "+label+".");
 return Number(value);
};
add("rule-title","Triage","Find detections with exact rule name {title}",["Find detections matching full rule title {title}"],p=>eq("rule.name",p.title),"Full rule title, including the ID when it appears in the title.");
add("rule-fragment","Triage","Find detections with rule name containing {term}",[],p=>contains("rule.name",p.term),"Rule-title substring. Preserve the casing in the actual title.");
add("rule-two-fragments","Triage","Find detections with rule name containing both {term} and {second}",[],p=>all(contains("rule.name",p.term),contains("rule.name",p.second)),"Both fragments must appear in the same rule name.");
const riskScore = value => {
 if(!/^[+-]?(?:\d+(?:\.\d+)?|\.\d+)$/.test(value) || !Number.isFinite(Number(value)))throw Error("Supply a number for the risk score.");
 return Number(value);
};
add("risk-min","Triage","Find events with risk score at least {score}",[],p=>({field:"event.risk_score",op:"gte",value:riskScore(p.score)}),"Inclusive lower bound on the risk score.");
add("risk-range","Triage","Find events with risk score between {score} and {maxScore}",[],p=>({field:"event.risk_score",op:"range",value:[riskScore(p.score),riskScore(p.maxScore)]}),"Inclusive risk score range.");
add("severity","Triage","Find events with severity at least {score}",[],p=>({field:"event.severity",op:"gte",value:numeric(p.score,"severity")}),"Uses the numeric severity field.");
add("unhandled","Triage","Show unhandled rule detections",["List unhandled detections"],all(detection,eq("eset.handling_status","unhandled")),"Rule detections marked unhandled.");
add("host-fragment","Triage","Show events on computers whose name contains {term}",[],p=>contains("host.name",p.term),"Substring in the computer name.");
add("event-id","Triage","Find event with ID {id}",["Look up event ID {id}"],p=>eq("event.id",p.id),"Exact event ID.");

add("logins-user","Authentication","Show login activities for the user {user}",["Show logins for {user}","Show authentication events for user {user}"],p=>all(authentication,eq("user.name",p.user)),"Authentication events with the account in user.name. Requires ingested authentication data.");
add("failed-user","Authentication","Show failed logins for user {user}",["Find failed sign-ins for {user}"],p=>all(authentication,eq("event.outcome","failure"),eq("user.name",p.user)),"Failed authentication events with this account.");
add("successful-user","Authentication","Show successful logins for user {user}",["Find successful sign-ins for {user}"],p=>all(authentication,eq("event.outcome","success"),eq("user.name",p.user)),"Successful authentication events with this account.");
add("auth-source","Authentication","Show authentication events from IP {ip}",["Show logins from IP {ip}"],p=>all(authentication,eq("source.ip",p.ip)),"Authentication events with this source IP.");
add("endpoint-logon","Authentication","Show endpoint logon events on computer {host}",[],p=>all(operation("UserLoggedin"),host(p.host)),"ESET logon operation on this computer when indexed.");
add("endpoint-logoff","Authentication","Show endpoint logoff events on computer {host}",[],p=>all(operation("UserLoggedout"),host(p.host)),"ESET logoff operation on this computer when indexed.");
add("enabled-user","Authentication","Show user activation events",["Find activated user accounts"],operation("UserActivated"),"Reported account activation operation.");

add("network-pair","Network","Show connections from IP {ip} to IP {otherIp}",[],p=>all(network,eq("source.ip",p.ip),eq("destination.ip",p.otherIp)),"Both IPs must be on the same network record.");
add("network-host-destination","Network","Show connections from computer {host} to IP {ip}",[],p=>all(network,host(p.host),eq("destination.ip",p.ip)),"Reporting computer and destination on the same record.");
add("network-process-destination","Network","Show connections by process {exe} to IP {ip}",[],p=>all(network,eq("process.name",p.exe),eq("destination.ip",p.ip)),"Process and destination on the same record.");
add("tcp-accept","Network","Show TCP connection accept events",["Show accepted TCP connections"],operation("TcpIpAccepted"),"ESET connection accept operation.");
add("tcp-connect","Network","Show TCP connection initiation events",["Show initiated TCP connections"],operation("TcpIpConnected"),"ESET connection initiation operation.");
add("network-transport","Network","Show network events using transport {transport}",[],p=>all(network,eq("network.transport",p.transport.toLowerCase())),"Matches the reported transport, for example tcp or udp.");
add("dns-host","Network","Show DNS resolutions on computer {host}",[],p=>all(operation("DnsResolved"),host(p.host)),"Reported DNS resolution operation on this computer.");
add("blocked-domain","Network","Show blocked URLs for domain {domain}",[],p=>all(eq("event.dataset","eset.blockedurl"),eq("url.domain",p.domain)),"URL-blocking dataset with an exact domain.");

add("process-exact","Execution","Find processes named {file}",["Show process named {file}"],p=>eq("process.name",p.file),"Exact process name as recorded.");
add("command-fragment","Execution","Find processes with command line containing {term}",[],p=>command(p.term),"Command-line search uses the text field. Test analyzer behavior where precision matters.");
add("executable-path","Execution","Find processes with executable path {path}",[],p=>eq("process.executable",p.path),"Exact executable path. Quote paths containing spaces.");
add("child-parent","Execution","Find process {exe} started by {parent}",[],p=>all(eq("process.name",p.exe),eq("process.parent.name",p.parent)),"Process and immediate parent on the same record.");
add("pid-host","Execution","Find process ID {pid} on computer {host}",[],p=>all(eq("process.pid",numeric(p.pid,"process ID")),host(p.host)),"Use a narrow time range because PIDs can be reused.");
add("process-create","Execution","Show process creation events on computer {host}",[],p=>all(operation("ProcessCreated"),host(p.host)),"Reported process creation operation on this computer.");

add("file-exact","Files","Find files named {file}",["Show events for file {file}"],p=>eq("file.name",p.file),"Exact filename on file telemetry.");
add("file-path","Files","Find files at path {path}",[],p=>eq("file.path",p.path),"Exact file path as recorded.");
add("file-sha256","Files","Find files with SHA-256 {sha256}",[],p=>eq("file.hash.sha256",p.sha256),"SHA-256 recorded on the file.");
add("drop-host","Files","Find dropped executables on computer {host}",[],p=>all(operation("ExecutableDropped"),host(p.host)),"Reported executable drop operation on this computer.");
add("file-rename","Files","Show file rename events",[],operation("FileRenamed"),"Reported file rename operation.");
add("file-read","Files","Show file read events for file {file}",[],p=>all(operation("FileRead"),eq("file.name",p.file)),"Reported read operation with this filename.");
add("driver-load","Files","Show driver load events",[],operation("DriverLoaded"),"Reported driver-load operation.");

add("task-create-host","Persistence","Show scheduled task creation on computer {host}",[],p=>all(operation("ScheduledTaskCreated"),host(p.host)),"Reported scheduled task creation on this computer.");
add("service-install-host","Persistence","Show service installations on computer {host}",[],p=>all(operation("ServiceInstalled"),host(p.host)),"Reported service installation on this computer.");
add("registry-create","Persistence","Show registry key creation events",[],operation("RegistryKeyCreated"),"Reported registry key creation operation.");
add("registry-delete","Persistence","Show registry key deletion events",[],operation("RegistryKeyDeleted"),"Reported registry key deletion operation.");
add("registry-change-path","Persistence","Show registry value changes with key containing {term}",[],p=>all(operation("RegistryKeyValueChanged"),contains("registry.key",p.term)),"Matches the supplied key fragment. Use the key casing recorded in telemetry.");
add("registry-value","Persistence","Find events for registry value named {term}",[],p=>eq("registry.value",p.term),"Exact registry value name.");

add("email-from","Email","Find emails from sender {email}",["Show emails from {email}"],p=>eq("email.from.address",p.email),"From header address. Requires email telemetry and does not verify sender identity.");
add("email-to","Email","Find emails to recipient {email}",["Show emails to {email}"],p=>eq("email.to.address",p.email),"To header address. Requires email telemetry.");
add("email-subject","Email","Find emails with exact subject {subject}",[],p=>eq("email.subject",p.subject),"Uses the subject field supplied by the email integration. Confirm exact matching in your tenant.");
add("email-attachment","Email","Find emails with attachment named {file}",[],p=>eq("email.attachments.file.name",p.file),"Attachment filename. Requires email attachment telemetry.");
add("email-sha256","Email","Find emails with attachment SHA-256 {sha256}",[],p=>eq("email.attachments.file.hash.sha256",p.sha256),"Attachment SHA-256. Requires email attachment hashes.");

export function shortlistHunts(text,limit=3){
 const words=new Set(text.toLowerCase().match(/[a-z]{4,}/g)??[]);
 return hunts.map(hunt=>({hunt,score:hunt.english.toLowerCase().split(/\W+/).filter(word=>words.has(word)).length}))
  .filter(x=>x.score>1).sort((a,b)=>b.score-a.score).slice(0,limit).map(x=>x.hunt);
}
function canonical(text){
 return text.replace(/^(?:find|show|list|get|search for)(?: me)?\s+(?:all\s+)?/i,"").trim();
}
function pattern(template){
 template=canonical(template);
 const escaped=template.replace(/[.*+?^$()|[\]\\]/g,"\\$&").replace(/\{(\w+)\}/g,'(?<$1>"[^"]+"|[^\\s]+)');
 return new RegExp("^"+escaped.replace(/\s+/g,"\\s+")+"$","i");
}
const huntPatterns = hunts.map(hunt => ({
 hunt, patterns:[hunt.english,...hunt.aliases].map(pattern)
}));
export function matchHunt(request){
 const direct = matchHuntPattern(request);
 if(direct)return direct;

 // Apply an explicit computer scope to a complete hunt match.
 const scoped = /^(.*?)\s+on\s+(?:computer|host)\s+("[^"]+"|[^\s"]+)\??$/i.exec(request.trim());
 if(!scoped)return;
 const hunt = matchHuntPattern(scoped[1]);
 if(!hunt)return;
 const computer = host(scoped[2].replace(/^"([^"]+)"$/,"$1"));
 const conditions = hunt.plan.op==="and" ? hunt.plan.items : [hunt.plan];
 const plan = all(...conditions,computer);
 return {...hunt,plan,query:compile(plan),note:hunt.note+" Computer scope: "+explain(computer)+"."};
}
function matchHuntPattern(request){
 const text=canonical(request.trim().replace(/[?]$/,"").replace(/[“”]/g,'"'));
 for(const {hunt,patterns} of huntPatterns){
  for(const matcher of patterns){
   const match=matcher.exec(text);if(!match)continue;
   const params=Object.fromEntries(Object.entries(match.groups??{}).map(([k,v])=>[k,v.replace(/^"([^"]+)"$/,"$1")]));
   if(params.hash&&!/^(?:[a-f\d]{32}|[a-f\d]{40}|[a-f\d]{64})$/i.test(params.hash))throw Error("Supply an MD5, SHA-1 or SHA-256 hash.");
   if(params.sha256&&!/^[a-f\d]{64}$/i.test(params.sha256))throw Error("Supply a 64-character SHA-256 hash.");
   if(params.port&&(!/^\d+$/.test(params.port)||+params.port>65535))throw Error("Supply a port from 0 to 65535.");
   if(params.exe&&!/^[\w.-]+\.exe$/i.test(params.exe))throw Error("Supply an executable filename ending in .exe.");
   if(params.dll&&!/^[\w.-]+\.dll$/i.test(params.dll))throw Error("Supply a DLL filename ending in .dll.");
   const plan=typeof hunt.plan==="function"?hunt.plan(params):hunt.plan;
   return {plan,query:compile(plan),note:explain(plan)+". "+hunt.why+" Field-validated adaptation; tenant execution pending.",source:"Built-in hunt",huntId:hunt.id};
  }
 }
}

export const exampleParams={host:"EXAMPLE-HOST",user:"analyst",hash:"a".repeat(64),exe:"example.exe",dll:"example.dll",signer:"Example Publisher",author:"Example Author",dataset:"eset.rule",ip:"192.0.2.9",port:"443",domain:"example.org",title:"Account Discovery - Local [F1100a]",term:"Network",second:"PowerShell",score:"40",maxScore:"70",id:"a8041136-2a25-4152-a5c6-53d726b2b336",otherIp:"198.51.100.10",transport:"tcp",path:"C:\\Example\\example.exe",parent:"parent.exe",pid:"4312",file:"example.exe",sha256:"a".repeat(64),email:"analyst@example.org",subject:"Example report"};
export function huntExample(hunt){
 const filter=typeof hunt.plan==="function"?hunt.plan(exampleParams):hunt.plan;
 const request=hunt.english.replace(/\{(\w+)\}/g,(_,key)=>/\s/.test(exampleParams[key])?JSON.stringify(exampleParams[key]):exampleParams[key]);
 return {request,filter};
}
