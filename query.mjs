import {catalog} from "./catalog.mjs";
import {render,escapeField} from "./engine.mjs";
export function compile(node,depth=0){
 if(!node||typeof node!=="object"||depth>6)throw Error("Invalid filter structure.");
 if(["and","or"].includes(node.op)){
  if(!Array.isArray(node.items)||node.items.length<2||node.items.length>12)throw Error("Invalid condition group.");
  return "("+node.items.map(item=>compile(item,depth+1)).join(" "+node.op.toUpperCase()+" ")+")";
 }
 const {field,op,value}=node;
 if(!Object.hasOwn(catalog,field))throw Error("Unknown ESET field.");
 if(["one","none"].includes(op)&&catalog[field].type==="ip"){
  if(!Array.isArray(value))throw Error("Supply a list of IP addresses.");
  value.forEach(item=>compile({field,op:"eq",value:item},depth+1));
 }
 const path=escapeField(field);
 const type=catalog[field].type;
 if(op==="missing")return "(*:* AND NOT _exists_:"+path+")";
 if(["gt","lt"].includes(op)){
  render({field,op:op==="gt"?"gte":"lte",value});
  return path+(op==="gt"?":{"+value+" TO *}":":{* TO "+value+"}");
 }
 if(op==="range"){
  if(!["date","long","double","float"].includes(catalog[field].type)||!Array.isArray(value)||value.length!==2)throw Error("Range needs a documented numeric or date field and two values: "+field);
  render({field,op:"gte",value:value[0]});render({field,op:"lte",value:value[1]});
  if((type==="date"?Date.parse(value[0])>Date.parse(value[1]):value[0]>value[1]))throw Error("Range end precedes start.");
  return path+":["+value[0]+" TO "+value[1]+"]";
 }
 if(op==="starts"||op==="ends"){
  if(!["keyword","wildcard","match_only_text","unknown"].includes(catalog[field].type))throw Error("Prefix unsupported for this field.");
  const query=render({field,op:"contains",value});
  return op==="starts"?query.replace(":*",":"):query.slice(0,-1);
 }
 if(op==="contains"&&field==="eset.triggering_event.argument")
  throw Error("Triggering-argument substring matching has inconsistent tenant results. Specify an exact value or a separately tested field.");
 const target=field==="process.command_line"&&["contains","lacks"].includes(op)?"process.command_line.text":field;
 if(catalog[target].type==="ip"&&["eq","ne"].includes(op)){
  if(typeof value!=="string")throw Error("Invalid IP address.");
  if(value.includes(":")){try{new URL("http://["+value+"]/")}catch{throw Error("Invalid IPv6 address.")}}
  else if(!/^\d{1,3}(?:\.\d{1,3}){3}$/.test(value)||value.split(".").some(n=>+n>255))throw Error("Invalid IPv4 address.");
 }
 return render({...node,field:target});
}
export function explain(node){
 if(node.items)return "("+node.items.map(explain).join(" "+node.op.toUpperCase()+" ")+")";
 const labels={eq:"equals",ne:"does not equal",contains:"contains",lacks:"does not contain",one:"is one of",none:"is not one of",gte:"at least",lte:"at most",gt:"greater than",lt:"less than",range:"between",starts:"starts with",ends:"ends with",exists:"exists",missing:"is missing"};
 return node.field+" "+(labels[node.op]??node.op)+(node.value===undefined?"":" "+JSON.stringify(node.value));
}
