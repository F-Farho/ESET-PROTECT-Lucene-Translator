import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import {catalog} from "./catalog.mjs";
import {documentedFields} from "./documented-fields.mjs";
import {escapeField} from "./engine.mjs";
import {mapRequest,suggest} from "./parser.mjs";
const supplied=[...new Set(readFileSync(new URL("./tenant-fields.txt",import.meta.url),"utf8").split(/\r?\n/).map(x=>x.trim()).filter(Boolean))];
assert.deepEqual(Object.keys(catalog),supplied);
for(const field of supplied){
 assert.equal(mapRequest(field+" exists").query,"_exists_:"+escapeField(field),field);
 assert.equal(catalog[field].type,documentedFields[field]?.type??"unknown");
}
const cases=[
 ["show connections from computer which name contains Win10 to the IP 10.0.0.3",'(host.name:*Win10* AND destination.ip:"10.0.0.3" AND event.category:"network")'],
 ["events where process name equals git.exe on computer WS-17",'(process.name:"git.exe" AND host.name:"WS-17")'],
 ["find detections with DLL name example.dll and rule author equals Analyst",'(dll.name:"example.dll" AND rule.author:"Analyst")'],
 ['rule name contains both PowerShell and Network','(rule.name:*PowerShell* AND rule.name:*Network*)'],
 ['rule name contains "Account Discovery" and computer WS-17','(rule.name:*Account\\ Discovery* AND host.name:"WS-17")'],
 ['process name is one of git.exe, net.exe','(process.name:"git.exe" OR process.name:"net.exe")'],
 ['computer WS-17 and (process git.exe or process net.exe)','(host.name:"WS-17" AND (process.name:"git.exe" OR process.name:"net.exe"))'],
 ['process git.exe or process net.exe and computer WS-17','(process.name:"git.exe" OR (process.name:"net.exe" AND host.name:"WS-17"))'],
 ['command line contains "download and execute"','process.command_line.text:*download\\ and\\ execute*'],
 ['risk score between 40 and 69','event.risk_score:[40 TO 69]'],
 ['risk score greater than 70','event.risk_score:{70 TO *}'],
 ['process.name does not exist','(*:* AND NOT _exists_:process.name)'],
 ['file name ends with .exe','file.name:*.exe'],
 ['computers where name contains Win10','host.name:*Win10*'],
 ['events with net.exe','process.name:"net.exe"'],
 ['source.ip equals 2001:db8::1','source.ip:"2001:db8::1"'],
 ['url.full equals "https://example.org/a?x=1&b=2"','url.full:"https://example.org/a?x=1&b=2"'],
 ['aws.cloudtrail.event_type equals AwsApiCall','aws.cloudtrail.event_type:"AwsApiCall"'],
 ['process.user.name equals analyst','process.user.name:"analyst"'],
 ['rule.id equals abc-123','rule.id:"abc-123"'],
 ['host.hostname equals WS-17','host.hostname:"WS-17"']
];
cases.push(
 ['how many events triggered for rule name equals "Account Discovery - Local [F1100a]"','rule.name:"Account Discovery - Local [F1100a]"'],
 ['process.command_line contains netlogon','process.command_line.text:*netlogon*']
);
assert.ok(mapRequest('how many events for rule name contains Account').warnings.some(x=>x.includes("Results")));
assert.ok(mapRequest('process.command_line contains netlogon').note.startsWith('process.command_line.text contains'));
assert.throws(()=>mapRequest('source.ip is one of 10.0.0.1, 999.1.1.1'));
for(const [request,query] of cases)assert.equal(mapRequest(request).query,query,request);
const ambiguous=suggest("ip equals 10.0.0.3");
assert.deepEqual(ambiguous.choices.map(x=>x.field),["source.ip","destination.ip","host.ip"]);
for(const text of [
 "connections to 999.1.1.1","process git.exe and","process git.exe on","risk score between 70 and 40",
 'process git.exe and destination IP 10.0.0.3 last week','command line contains "unfinished',
 'process git.exe then process net.exe',
 'file.size at least 100','@timestamp equals 2026-02-31T00:00:00Z',
 '(process git.exe or process net.exe'
])assert.throws(()=>mapRequest(text),undefined,text);
for(let i=0;i<50;i++){
 const request='computer LAB-'+i+' and process.name equals utility'+i+'.exe and destination.port equals '+(1000+i);
 assert.equal(mapRequest(request).query,'(host.name:"LAB-'+i+'" AND process.name:"utility'+i+'.exe" AND destination.port:'+(1000+i)+')');
}
assert.ok(mapRequest('aws.cloudtrail.event_type equals AwsApiCall').warnings.length>0);
console.log(supplied.length+" field paths, semantics, Boolean grouping, ambiguity, URI escaping, generated combinations and rejection tests passed.");
