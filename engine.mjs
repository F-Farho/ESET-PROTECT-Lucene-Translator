import {catalog} from "./catalog.mjs";
export const fields=Object.fromEntries(Object.entries(catalog).map(([f,c])=>[f,c.values.length?c.values:["long","float","double"].includes(c.type)?"number":c.type==="boolean"?["true","false"]:c.type==="date"?"date":"text"]));
export function operations(f){
 const t=catalog[f]?.type;
 if(!t)return [];
 if(t==="flattened")return ["exists"];
 return ["eq","ne","exists","one","none",...(["long","float","double","date"].includes(t)?["gte","lte"]:["keyword","wildcard","match_only_text","unknown"].includes(t)?["contains","lacks"]:[])];
}
export const escapeField=field=>field.replace(/[+\-!(){}\[\]^"~*?:\\/\s]/g, "\\$&");
export function render(node, depth=0){
 if(!node || depth>6) throw Error("Invalid or overly complex filter.");
 const {op,field,value,items}=node;
 if(op==="phrase"||op==="near"){
  if(typeof value!=="string"||!value.trim()||/[\x00-\x1f]/.test(value))throw Error("Invalid phrase.");
  if(op==="near"&&(!Number.isSafeInteger(node.distance)||node.distance<0))throw Error("Invalid proximity distance.");
  return '"'+value.replace(/["\\]/g,'\\$&')+'"'+(op==="near"?"~"+node.distance:"");
 }
 if(["and","or"].includes(op)){
  if(!Array.isArray(items)||items.length<2||items.length>12) throw Error("Invalid Boolean group.");
  return "("+items.map(n=>render(n,depth+1)).join(" "+op.toUpperCase()+" ")+")";
 }
 if(!Object.hasOwn(fields,field)) throw Error("Unsupported Open XDR field.");
 const path=escapeField(field);
 if(op!=="subnet"&&!operations(field).includes(op))throw Error("Unsupported comparison for "+field);
 if(op==="one"||op==="none"){
  if(!Array.isArray(value)||!value.length||value.length>100)throw Error("Supply a list of values.");
  const group="("+value.map(v=>render({field,op:"eq",value:v},depth+1)).join(" OR ")+")";
  return op==="one"?group:"(*:* AND NOT "+group+")";
 }
 if(op==="ne"||op==="lacks")return "(*:* AND NOT "+render({field,op:op==="ne"?"eq":"contains",value},depth+1)+")";
 if(op==="exists") return "_exists_:"+path;
 if(op==="subnet"){
  if(!["source.ip","destination.ip"].includes(field)||typeof value!=="string")throw Error("Expected an IPv4 subnet.");
  const parts=value.split(".");
  if(parts.length!==4||!parts.every(x=>/^(?:0|[1-9]\d{0,2}|x)$/i.test(x)&&(/^x$/i.test(x)||Number(x)<=255)))throw Error("Invalid IPv4 subnet.");
  const first=parts.findIndex(x=>/^x$/i.test(x));
  if(first<1||!parts.slice(first).every(x=>/^x$/i.test(x)))throw Error("Expected trailing wildcard octets.");
  const bound=n=>parts.map((x,i)=>i<first?x:n).join(".");
  return path+":["+bound(0)+" TO "+bound(255)+"]";
 }
 const type=fields[field];
 if(type==="date"){
  if(typeof value!=="string"||!/^\d{4}-\d\d-\d\d(?:T\d\d:\d\d:\d\d(?:\.\d{1,3})?Z)?$/.test(value)||!Number.isFinite(Date.parse(value))||new Date(value).toISOString().slice(0,10)!==value.slice(0,10))throw Error("Use an ISO date or UTC timestamp.");
  if(op==="gte")return path+":["+value+" TO *]";
  if(op==="lte")return path+":[* TO "+value+"]";
 }
 if(type==="number"){
  if(typeof value!=="number"||!Number.isFinite(value)) throw Error("Expected numeric score.");
  if(op==="gte") return path+":["+value+" TO *]";
  if(op==="lte") return path+":[* TO "+value+"]";
  if(op==="eq") return path+":"+value;
 } else if(typeof value==="string" && value.trim() && !/[\x00-\x1f\x7f]/.test(value) && value.length<=500){
  if(op==="eq"&&Array.isArray(type)&&!type.includes(value)) throw Error("Unknown ESET field value.");
  if(op==="eq") return path+':"'+value.replace(/["\\]/g,'\\$&')+'"';
  if(op==="contains") return path+":*"+value.replace(/[^\p{L}\p{N}_.]/gu,'\\$&')+"*";
 }
 throw Error("Unsupported comparison.");
}
export function basic(s){
 const phrase=/^(?:find |search )?(?:the )?(exact phrase) ["“]([^"”]+)["”]$/i.exec(s);
 if(phrase)return {op:"phrase",value:phrase[2]};
 const near=/^(?:find )?["“]([^"”]+)["”] within (\d+) (?:terms|words) of ["“]([^"”]+)["”]$/i.exec(s);
 if(near)return {op:"near",value:near[1]+" "+near[3],distance:Number(near[2])};
 const explicit=parseFilter(s);
 if(explicit)return explicit;
 const subnet=/^(?:find|show) connections (?:coming )?(from|to) (?:an? ip address )?(?:(?:within|in) (?:the )?subnet )?([0-9x]+(?:\.[0-9x]+){3})$/i.exec(s);
 if(subnet && /x/i.test(subnet[2]))return {field:subnet[1].toLowerCase()==="from"?"source.ip":"destination.ip",op:"subnet",value:subnet[2]};
 let m=/^(?:find |show )?(?:indicators (?:with |where )?)?risk score (at least|at most) (\d+(?:\.\d+)?)$/i.exec(s);
 if(m)return {field:"event.risk_score",op:m[1].toLowerCase()==="at least"?"gte":"lte",value:Number(m[2])};
 m=/^(?:find |show )?(unhandled|remediated|mitigated) indicators(?: on (servers|workstations))?$/i.exec(s);
 if(m){const condition={field:"eset.handling_status",op:"eq",value:m[1].toLowerCase()};return m[2]?{op:"and",items:[condition,{op:"eq",field:"host.type",value:m[2].slice(0,-1).toLowerCase()}]}:condition}
}

const aliases=new Map(Object.keys(fields).flatMap(f=>[[f.toLowerCase(),f],[f.replace(/[._]/g," ").toLowerCase(),f]]));
for(const [alias,f] of Object.entries({"risk score":"event.risk_score","dataset":"event.dataset","source ip address":"source.ip","destination ip address":"destination.ip","hostname":"host.hostname","handling status":"eset.handling_status","process username":"eset.process.username"}))aliases.set(alias,f);
const comparisons={"does not contain":"lacks","doesn't contain":"lacks","not equal to":"ne","is not":"ne","does not equal":"ne","is not one of":"none","is one of":"one","at least":"gte","greater than or equal to":"gte","at most":"lte","less than or equal to":"lte","equal to":"eq","equals":"eq","is":"eq","contains":"contains",">=":"gte","<=":"lte","!=":"ne","=":"eq"};
export function scalar(field,value){
 let v=value.trim().replace(/^(?:"(.*)"|“(.*)”|'(.*)'|‘(.*)’)$/u,(_,a,b,c,d)=>a??b??c??d);
 if(fields[field]==="number"){if(!/^[+-]?(?:\d+(?:\.\d+)?|\.\d+)$/.test(v))throw Error("Expected a number.");return Number(v)}
 return catalog[field].values.find(x=>x.toLowerCase()===v.toLowerCase())??v;
}
export function parseFilter(raw){
 const s=raw.trim().replace(/^(?:finds?|shows?|lists?|gets?)\s+(?:(?:all )?(?:indicators|events|connections|detections|results)\s+(?:where|with|whose)\s+)?/i,"").replace(/^the /i,"");
 // Explicit shared-field comparisons: each term gets its own Lucene clause.
 const shared=/^(.+?)\s+contains?\s+(both|either)\s+(.+)$/i.exec(s);
 if(shared){
  const field=aliases.get(shared[1].toLowerCase());
  const op=shared[2].toLowerCase()==="both"?"and":"or";
  const term=String.raw`(?:"[^"]+"|“[^”]+”|'[^']+'|‘[^’]+’|[\w-]+)`;
  const pair=new RegExp("^("+term+")\\s+"+op+"\\s+("+term+")[.!?]?$","i").exec(shared[3]);
  if(field && pair)return {op,items:pair.slice(1).map((part,index)=>{
   // English sentence punctuation commonly appears inside the final quotation.
   const value=scalar(field,index===1?part.replace(/(\w)\.([”’"'])$/,"$1$2"):part);
   return {field,op:"contains",value};
  })};
 }
 const tokens=s.split(/("(?:[^"]*)"|“[^”]*”|‘[^’]*’|'[^']*')/);
 for(const join of ["or","and"]){
  const parts=[""];for(let i=0;i<tokens.length;i++){const chunks=i%2?[tokens[i]]:tokens[i].split(new RegExp("\\s+"+join+"\\s+","i"));parts[parts.length-1]+=chunks.shift();parts.push(...chunks)}
  if(parts.length>1){const items=parts.map(parseFilter);return items.every(Boolean)?{op:join,items}:undefined}
 }
 for(const [alias,field] of aliases){
  if(!s.toLowerCase().startsWith(alias+" "))continue;
  const rest=s.slice(alias.length).trim();
  if(/^(?:exists|is present)$/i.test(rest))return {field,op:"exists"};
  for(const key of Object.keys(comparisons).sort((a,b)=>b.length-a.length)){
   if(!rest.toLowerCase().startsWith(key+" "))continue;
   const op=comparisons[key],v=rest.slice(key.length).trim();
   if(!v||/\b(?:except|excluding|during|since)\b/i.test(v)&&!/^["“]/.test(v))return;
   return {field,op,value:["one","none"].includes(op)?v.split(",").map(x=>scalar(field,x)):scalar(field,v)};
  }
 }
}
