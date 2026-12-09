import assert from "node:assert/strict";
const nodes={};
const element=()=>({value:"",hidden:true,textContent:"",children:[],replaceChildren(){this.children=[]},append(child){this.children.push(child)}});
globalThis.document={getElementById:id=>nodes[id]??=element(),createElement:()=>element()};
globalThis.chrome={runtime:{getManifest:()=>({version:"0.9.0"})}};
await import("./app.mjs");
nodes.ask.value="show connections from computer which name contains Win10 to the IP 10.0.0.3";
nodes.generate.onclick();
assert.equal(nodes.query.value,'(host.name:*Win10* AND destination.ip:"10.0.0.3" AND event.category:"network")');
for(const [request, expected] of [
 ["show login activities for the user X", '(event.category:"authentication" AND user.name:"X")'],
 ["find failed sign-ins for user Analyst on computer WS-17", '(event.category:"authentication" AND event.outcome:"failure" AND user.name:"Analyst" AND host.name:"WS-17")'],
 ["list successful logons by Analyst from 192.0.2.9", '(event.category:"authentication" AND event.outcome:"success" AND user.name:"Analyst" AND source.ip:"192.0.2.9")'],
 ["show login attempts", 'event.category:"authentication"'],
 ["find all exe that has the name App.exe", 'process.name:"App.exe"'],
 ["show binaries called Helper.exe on computer WS-17", '(process.name:"Helper.exe" AND host.name:"WS-17")'],
 ["find an executable with the name Tool.exe", 'process.name:"Tool.exe"'],
 ["show files whose name is App.exe", 'file.name:"App.exe"'],
 ["find DLLs with the name Library.dll", 'dll.name:"Library.dll"'],
 ["find files named App.exe and process name equals Helper.exe", '(file.name:"App.exe" AND process.name:"Helper.exe")']
]){
 nodes.ask.value=request;nodes.ask.oninput();nodes.generate.onclick();
 assert.equal(nodes.query.value,expected,request);
 assert.equal(nodes.result.hidden,false,request);
}
nodes.ask.value="ip equals 10.0.0.3";nodes.ask.oninput();nodes.generate.onclick();
assert.equal(nodes.result.hidden,true);assert.equal(nodes.choices.children.length,3);
nodes.choices.children[1].onclick();assert.equal(nodes.query.value,'destination.ip:"10.0.0.3"');
nodes.ask.value="process git.exe and";nodes.ask.oninput();nodes.generate.onclick();
assert.equal(nodes.result.hidden,true);assert.equal(nodes.query.value,"");
assert.equal(nodes.choices.children.length,0);
console.log("Offline UI, relational request, ambiguity choice and stale-output checks passed.");
