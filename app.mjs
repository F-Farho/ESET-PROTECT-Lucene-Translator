import {suggest} from "./parser.mjs";
const el=id=>document.getElementById(id);
el("version").textContent="v"+chrome.runtime.getManifest().version;
function reset(){
 el("result").hidden=true;el("choices").replaceChildren();
 el("query").value="";el("status").textContent="";
}
function display(result,start){
 el("choices").replaceChildren();
 el("query").value=result.query;
 el("interpretation").textContent=result.note;
 el("warnings").replaceChildren();
 for(const warning of result.warnings??[]){
  const item=document.createElement("li");item.textContent=warning;el("warnings").append(item);
 }
 el("result").hidden=false;
 el("status").textContent=result.source+" · "+(performance.now()-start).toFixed(1)+" ms";
}
el("ask").oninput=reset;
el("generate").onclick=()=>{
 reset();
 const start=performance.now();
 try{
  const request=el("ask").value.trim();
  if(!request){el("status").textContent="Enter what you want to find.";return}
  const result=suggest(request);
  if(result.choices){
   el("status").textContent=result.question;
   for(const choice of result.choices){
    const button=document.createElement("button");
    button.textContent="Use "+choice.field;button.title=choice.query;
    button.onclick=()=>display(choice,start);
    el("choices").append(button);
   }
  }else display(result,start);
 }catch(error){el("status").textContent=error.message??"Could not map this request."}
};
el("copy").onclick=async()=>{
 try{await navigator.clipboard.writeText(el("query").value);el("status").textContent="Copied."}
 catch{el("query").select();el("status").textContent="Press Ctrl+C to copy."}
};
