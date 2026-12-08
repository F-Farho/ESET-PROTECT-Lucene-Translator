import {catalog} from "./catalog.mjs";
const normalize=text=>text.toLowerCase().replace(/\s+/g," ").trim();
const aliases=new Map();
function add(alias,field,preferred=false){
 if(!Object.hasOwn(catalog,field))return;
 const key=normalize(alias);
 if(preferred||!aliases.has(key))aliases.set(key,new Set([field]));
 else aliases.get(key).add(field);
}
for(const field of Object.keys(catalog)){
 add(field,field,true);
 add(field.replace(/[._]/g," "),field);
}
const preferred={
 "computer":"host.name","host":"host.name","computer name":"host.name","host name":"host.name",
 "computer whose name":"host.name","computer which name":"host.name","computer with name":"host.name",
 "computer named":"host.name","hostname":"host.hostname",
 "computer ip":"host.ip","host ip":"host.ip","computer mac":"host.mac","computer description":"host.description",
 "user":"eset.process.username","username":"eset.process.username","process user":"process.user.name",
 "rule":"rule.name","rule name":"rule.name","rule title":"rule.name","rule description":"rule.description",
 "rule id":"rule.id","rule uuid":"rule.uuid","rule author":"rule.author","author":"rule.author",
 "process":"process.name","process name":"process.name","executable":"process.name","executable name":"process.name",
 "parent":"process.parent.name","parent process":"process.parent.name","parent process name":"process.parent.name",
 "command line":"process.command_line.text","command lines":"process.command_line.text",
 "process arguments":"process.command_line.text","process command line":"process.command_line.text",
 "parent command line":"process.parent.command_line.text",
 "process path":"process.executable","executable path":"process.executable",
 "dll":"dll.name","dll name":"dll.name","library name":"dll.name","dll path":"dll.path",
 "file":"file.name","file name":"file.name","filename":"file.name","file path":"file.path",
 "file extension":"file.extension","hash":"related.hash","related hash":"related.hash",
 "sha256":"related.hash","sha-256":"related.hash","sha1":"related.hash","sha-1":"related.hash","md5":"related.hash",
 "source ip":"source.ip","source ip address":"source.ip","destination ip":"destination.ip","destination ip address":"destination.ip",
 "source port":"source.port","destination port":"destination.port","port":"destination.port",
 "url":"url.full","domain":"url.domain","url domain":"url.domain",
 "risk score":"event.risk_score","score":"event.risk_score","event category":"event.category","category":"event.category",
 "event type":"event.type","dataset":"event.dataset","event dataset":"event.dataset","event outcome":"event.outcome",
 "handling status":"eset.handling_status","operation":"eset.triggering_event.type","triggering event type":"eset.triggering_event.type",
 "event argument":"eset.triggering_event.argument","triggering argument":"eset.triggering_event.argument",
 "timestamp":"@timestamp","occurred time":"@timestamp","created time":"event.created","ingested time":"event.ingested",
 "registry key":"registry.key","registry path":"registry.path","registry value":"registry.value",
 "signer":"process.code_signature.subject_name","process signer":"process.code_signature.subject_name"
};
for(const [alias,field] of Object.entries(preferred))add(alias,field,true);
aliases.set("ip",new Set(["source.ip","destination.ip","host.ip"]));
aliases.set("ip address",new Set(["source.ip","destination.ip","host.ip"]));
aliases.set("name",new Set(["rule.name","host.name","process.name"]));
const maxWords=Math.max(...[...aliases.keys()].map(x=>x.split(" ").length));
export function resolveField(tokens,start,overrides={}){
 let best;
 for(let end=start+1;end<=Math.min(tokens.length,start+maxWords);end++){
  if(tokens.slice(start,end).some(token=>token.quoted))break;
  const alias=normalize(tokens.slice(start,end).map(token=>token.text).join(" "));
  const fields=aliases.get(alias);
  if(fields)best={alias,fields:[...fields],end};
 }
 if(best&&overrides[best.alias])best.fields=[overrides[best.alias]];
 return best;
}
export {catalog};
