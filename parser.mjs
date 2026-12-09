import {catalog,resolveField} from "./field-map.mjs";
import {compile,explain} from "./query.mjs";
import {matchHunt} from "./hunts.mjs";
import {saved} from "./verified.mjs";

export class MappingError extends Error{
 constructor(message,details={}){super(message);Object.assign(this,details)}
}
function tokenize(text){
 const result=[];
 let index=0;
 while(index<text.length){
  if(/\s/.test(text[index])){index++;continue}
  const start=index,quote=text[index];
  if(['"',"'","“"].includes(quote)){
   const endQuote=quote==="“"?"”":quote;
   index++;let value="";
   while(index<text.length&&text[index]!==endQuote){
    if(text[index]==="\\"&&text[index+1]===endQuote){value+=endQuote;index+=2}
    else value+=text[index++];
   }
   if(index===text.length)throw new MappingError("Close the quoted value.");
   index++;result.push({text:value,quoted:true,start});continue;
  }
  const match=/^(>=|<=|!=|>|<|=|[(),]|[^\s(),<>=!]+)/.exec(text.slice(index));
  if(!match)throw new MappingError("Unrecognized character near "+text.slice(index,index+15));
  index+=match[0].length;result.push({text:match[0],quoted:false,start});
 }
 return result;
}
const is=(token,value)=>token&&!token.quoted&&token.text.toLowerCase()===value;
const words=(tokens,start,phrase)=>phrase.split(" ").every((word,i)=>is(tokens[start+i],word));
const comparator=[
 ["does not contain","lacks"],["doesn't contain","lacks"],["not equal to","ne"],["does not equal","ne"],
 ["greater than or equal to","gte"],["less than or equal to","lte"],["is not one of","none"],["is one of","one"],
 ["starts with","starts"],["ends with","ends"],["at least","gte"],["at most","lte"],["more than","gt"],
 ["less than","lt"],["greater than","gt"],["equal to","eq"],["is not","ne"],["not equals","ne"],
 ["contains","contains"],["contain","contains"],["containing","contains"],["equals","eq"],["equal","eq"],
 ["named","eq"],["called","eq"],["is","eq"],[">=","gte"],["<=","lte"],["!=","ne"],[">","gt"],["<","lt"],["=","eq"]
];
const searchObjects = new Map([
 ["rules","rule.name"], ["detections","rule.name"], ["indicators","rule.name"], ["events","rule.name"],
 ["computers","host.name"], ["hosts","host.name"],
 ["processes","process.name"], ["executables","process.name"], ["exe","process.name"],
 ["exes","process.name"], [".exe","process.name"], ["binaries","process.name"],
 ["files","file.name"], ["dlls","dll.name"], ["libraries","dll.name"],
 ["scripts","process.command_line.text"]
]);
const loginTerms = /^(?:logins?|logons?|sign-ins?|authentication)$/;
const loginOutcomes = new Map([
 ["failed","failure"], ["unsuccessful","failure"], ["successful","success"]
]);
const titleSpelling=new Map([["powershell","PowerShell"],["network","Network"]]);
function join(op,left,right){
 if(left?.op===op)return {op,items:[...left.items,right]};
 return {op,items:[left,right]};
}
function fieldOf(node){
 if(node?.field)return node;
 const first=node?.items?.[0];
 return first&&node.items.every(x=>x.field===first.field&&x.op===first.op)?first:undefined;
}
class Parser{
 constructor(text,overrides={}){
  this.tokens=tokenize(text);this.index=0;this.overrides=overrides;this.notes=[];this.network=false;
 }
 peek(word){return is(this.tokens[this.index],word)}
 skip(...set){while(this.tokens[this.index]&&!this.tokens[this.index].quoted&&set.includes(this.tokens[this.index].text.toLowerCase()))this.index++}
 loginPrelude(){
  const outcome = this.tokens[this.index]?.quoted
   ? undefined : loginOutcomes.get(this.tokens[this.index]?.text.toLowerCase());
  const start = this.index + Number(Boolean(outcome));
  const term = this.tokens[start];
  if(term && !term.quoted && loginTerms.test(term.text.toLowerCase()))this.index=start+1;
  else if(words(this.tokens,start,"sign in") || words(this.tokens,start,"sign ins"))this.index=start+2;
  else return false;

  this.loginFilters=[{field:"event.category",op:"eq",value:"authentication"}];
  if(outcome)this.loginFilters.push({field:"event.outcome",op:"eq",value:outcome});
  this.defaultField="user.name";
  this.skip("activity","activities","events","attempts");
  if(this.peek("for") || this.peek("by")){
   this.index++;
   this.skip("the");
   if(this.index===this.tokens.length)throw new MappingError("Supply the login account name.");
  }
  this.notes.push("Searches ingested authentication events. Available logins depend on your data sources.");
  return true;
 }
 prelude(){
  this.skip("please");
  if(words(this.tokens,this.index,"how many")){this.index+=2;this.count=true}
  else if(this.peek("count")){this.index++;this.count=true}
  if(this.count)this.notes.push("Run this filter in ESET and read Results for the count.");
  if(words(this.tokens,this.index,"search for"))this.index+=2;
  else this.skip("find","show","list","get","search","retrieve");
  this.skip("me","all","any","the","a","an");
  if(this.loginPrelude())return;
  if(this.peek("connections")||this.peek("connection")||this.peek("traffic")||words(this.tokens,this.index,"network events")){
   this.index+=this.peek("network")?2:1;this.network=true;this.skip("made","coming","originating");
  }else if([...searchObjects.keys()].some(target=>this.peek(target))){
   const target=this.tokens[this.index++].text.toLowerCase();
   this.defaultField=searchObjects.get(target);
   if(target===".exe"&&this.peek("files"))this.index++;
   this.skip("that","which","are");
   if(this.peek("uses")||this.peek("use")||this.peek("using")){
    this.index++;
    this.defaultField=/\.dll$/i.test(this.tokens[this.index]?.text??"")?"dll.name":"process.name";
   }else if(words(this.tokens,this.index,"started by")||words(this.tokens,this.index,"spawned by")){
    this.index+=2;this.defaultField="process.parent.name";
   }else if(words(this.tokens,this.index,"by author")){
    this.index+=2;this.defaultField="rule.author";
   }else if(target==="scripts"){
    this.notes.push("Script wording searches process command-line text.");
   }
  }
  this.skip("that","which","whose","where","with","has","have","having","the","triggered","for","this");
 }
 parse(){
  if(!this.tokens.length)throw new MappingError("Enter what you want to find.");
  this.prelude();
  let node=this.loginFilters&&this.index===this.tokens.length?undefined:this.or();
  if(this.index<this.tokens.length)throw new MappingError("Unmapped wording: "+this.tokens.slice(this.index).map(x=>x.text).join(" "));
  if(this.network)node=join("and",node,{field:"event.category",op:"eq",value:"network"});
  if(this.loginFilters){
   const items=[...this.loginFilters,...(node?.op==="and"?node.items:node?[node]:[])];
   return items.length===1?items[0]:{op:"and",items};
  }
  return node;
 }
 or(inherit){
  let node=this.and(inherit);
  while(this.peek("or")){
   this.index++;node=join("or",node,this.and(fieldOf(node)));
  }
  return node;
 }
 and(inherit){
  let node=this.atom(inherit);
  while(this.index<this.tokens.length){
   if(this.peek("and")){this.index++;node=join("and",node,this.atom(fieldOf(node)));continue}
   if(["on","from","to","with","where","excluding","except","without"].some(x=>this.peek(x))){
    node=join("and",node,this.atom());continue;
   }
   break;
  }
  return node;
 }
 atom(inherit){
  if(this.peek("(")){
   this.index++;const node=this.or(inherit);
   if(!this.peek(")"))throw new MappingError("Close the condition group.");
   this.index++;return node;
  }
  this.skip("that","which","where","with","has","have","having","the");
  // Treat existing hunt concepts as reusable condition groups inside the grammar.
  if(!resolveField(this.tokens,this.index,this.overrides)){
   for(let end=this.tokens.length;end>this.index;end--){
    const next=this.tokens[end];
    if(next&&!next.quoted&&!["and","or", ")","on","from","to","with","where","excluding","except","without"].includes(next.text.toLowerCase()))continue;
    const text=this.tokens.slice(this.index,end).map(token=>token.quoted?JSON.stringify(token.text):token.text).join(" ");
    const hunt=matchHunt(text);
    if(hunt){
     this.index=end;
     this.notes.push("Built-in hunt conditions were included; verify live tenant results.");
     return structuredClone(hunt.plan);
    }
   }
  }
  let negative=false,direction;
  if(["excluding","except","without","not"].some(x=>this.peek(x))){negative=true;this.index++;this.skip("the")}
  if(["on","from","to"].some(x=>this.peek(x))){direction=this.tokens[this.index++].text.toLowerCase();this.skip("the")}
  let resolution=resolveField(this.tokens,this.index,this.overrides),field,op;
  if(resolution){
   if(this.loginFilters && ["user","username"].includes(resolution.alias))
    resolution.fields=["user.name"];
   if(resolution.alias==="name"&&this.defaultField?.endsWith(".name")&&!direction)
    resolution.fields=[this.defaultField];
   if(direction&&resolution.fields.length>1&&resolution.fields.includes("source.ip")){
    resolution.fields=[direction==="to"?"destination.ip":direction==="on"?"host.ip":"source.ip"];
   }
   if(resolution.fields.length>1&&resolution.fields.includes(this.defaultField)&&!direction)
    resolution.fields=[this.defaultField];
   if(resolution.fields.length>1)throw new MappingError("Choose which "+resolution.alias+" you mean.",{alias:resolution.alias,fields:resolution.fields});
   field=resolution.fields[0];this.index=resolution.end;
   if(field.endsWith(".name")){
    this.skip("whose","which","that");
    // Consume a name phrase only when it actually ends in "name".
    const qualifierStart=this.index;
    this.skip("with","has","have","having","the","a");
    if(this.peek("name"))this.index++;
    else this.index=qualifierStart;
   }
  }else if(direction){
   field=direction==="to"?"destination.ip":direction==="from"&&/^\d{1,3}(?:\.\d{1,3}){3}$|:/.test(this.tokens[this.index]?.text??"")?"source.ip":"host.name";
  }else{
   const token=this.tokens[this.index];
   if(!token)throw new MappingError("Supply the remaining condition.");
   field=inherit?.field??this.defaultField;
   if(!field&&/\.exe$/i.test(token.text))field="process.name";
   if(!field&&/\.dll$/i.test(token.text))field="dll.name";
   if(!field)throw new MappingError("Name the search object, such as computer, process, rule name or destination IP.");
   if(!inherit&&field===this.defaultField&&field==="rule.name"&&/\.(?:exe|dll)$/i.test(token.text))
    field=/\.dll$/i.test(token.text)?"dll.name":"process.name";
   op=inherit?.op;
  }
  if(this.peek("exists")||words(this.tokens,this.index,"is present")){
   this.index+=this.peek("exists")?1:2;return {field,op:negative?"missing":"exists"};
  }
  if(words(this.tokens,this.index,"does not exist")||words(this.tokens,this.index,"is missing")){
   this.index+=this.peek("does")?3:2;return {field,op:"missing"};
  }
  if(this.peek("between")){
   this.index++;const low=this.scalar(field,this.takeSingle());
   if(!this.peek("and")&&!this.peek("to"))throw new MappingError("Use between START and END.");
   this.index++;const high=this.scalar(field,this.takeSingle());
   if(negative)throw new MappingError("Write excluded ranges as separate explicit comparisons.");
   return {field,op:"range",value:[low,high]};
  }
  for(const [phrase,operator] of comparator){
   if(words(this.tokens,this.index,phrase)){this.index+=phrase.split(" ").length;op=operator;break}
  }
  op??=field==="rule.name"&&!this.count||field.endsWith("command_line.text")?"contains":"eq";
  if(this.peek("both"))this.index++;
  if(this.peek("either"))this.index++;
  if(negative)op=({eq:"ne",contains:"lacks",one:"none",ne:"eq",lacks:"contains"})[op]??op;
  if(["one","none"].includes(op)){
   const bracket=this.peek("(");if(bracket)this.index++;
   const values=[this.scalar(field,this.takeSingle())];
   while(this.peek(",")){this.index++;values.push(this.scalar(field,this.takeSingle()))}
   if(bracket){if(!this.peek(")"))throw new MappingError("Close the list of values.");this.index++}
   return {field,op,value:values};
  }
  const valueTokens=[];
  while(this.index<this.tokens.length){
   const token=this.tokens[this.index];
   if(!token.quoted&&["and","or",")",",","(","excluding","except","without","where"].includes(token.text.toLowerCase()))break;
   if(!token.quoted&&["on","from","to","with"].includes(token.text.toLowerCase())&&valueTokens.length)break;
   if(!token.quoted&&/^(?:last|since|during|before|after|today|yesterday|then|followed)$/.test(token.text.toLowerCase()))
    throw new MappingError("Use an explicit UTC timestamp condition or the ESET date picker. Sequence and relative-time wording need more information.");
   valueTokens.push(token);this.index++;
  }
  if(!valueTokens.length)throw new MappingError("Supply a value for "+field+".");
  if(valueTokens.some(x=>x.quoted)&&valueTokens.length!==1)throw new MappingError("Join quoted values using AND or OR.");
  let raw=valueTokens.map(x=>x.text).join(" ");
  if(!valueTokens[0].quoted&&field==="rule.name")raw=raw.split(" ").map(word=>titleSpelling.get(word.toLowerCase())??word).join(" ");
  return {field,op,value:this.scalar(field,{text:raw})};
 }
 takeSingle(){
  const token=this.tokens[this.index++];
  if(!token||!token.quoted&&["and","or","(",")",","].includes(token.text.toLowerCase()))throw new MappingError("Supply a value.");
  return token;
 }
 scalar(field,token){
  const type=catalog[field]?.type;
  if(["long","float","double"].includes(type)){
   if(!/^[+-]?(?:\d+(?:\.\d+)?|\.\d+)$/.test(token.text))throw new MappingError("Supply a number for "+field+".");
   return Number(token.text);
  }
  return catalog[field]?.values.find(value=>value.toLowerCase()===token.text.toLowerCase())??token.text;
 }
}
export function mapRequest(request,overrides={}){
 const parser=new Parser(request,overrides),plan=parser.parse();
 const normalize=node=>{
  if(node.items){node.items.forEach(normalize);return}
  if(node.field==="process.command_line"&&["contains","lacks"].includes(node.op))
   node.field="process.command_line.text";
 };
 normalize(plan);
 const unknown=new Set();
 const walk=node=>node.items?node.items.forEach(walk):catalog[node.field]?.type==="unknown"&&unknown.add(node.field);
 walk(plan);
 const query=compile(plan);
 return {query,plan,note:explain(plan),source:"Local field map",warnings:[
  ...parser.notes,...(unknown.size?["Types are unconfirmed for "+[...unknown].join(", ")+". Verify matching behavior in ESET."]:[])
 ]};
}
export function suggest(request){
 const direct=saved(request);
 if(direct)return {query:direct.query,note:"Your tenant-tested query.",source:"Verified query",warnings:[]};
 const hunt=matchHunt(request);
 if(hunt)return {...hunt,warnings:["Community hunt adaptation. Live tenant results require verification."]};
 try{return mapRequest(request)}
 catch(error){
  if(!(error instanceof MappingError)||!error.fields)throw error;
  const choices=[];
  for(const field of error.fields){
   try{choices.push({field,...mapRequest(request,{[error.alias]:field})})}catch{}
  }
  if(!choices.length)throw error;
  return {question:error.message,choices};
 }
}
