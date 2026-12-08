import assert from "node:assert/strict";
import {catalog} from "./catalog.mjs";
import {parseFilter,operations,render,escapeField} from "./engine.mjs";
let count=0;
for(const [field,c] of Object.entries(catalog)){
 assert.equal(render(parseFilter(field+" exists")),"_exists_:"+escapeField(field));count++;
 for(const v of c.values){
  assert.equal(render({field,op:"eq",value:v}),escapeField(field)+':"'+v+'"');count++;
 }
 for(const op of operations(field)){
  const v=c.values[0]??({boolean:"true",date:"2026-01-01",long:1,double:1.5,float:1.5,ip:"192.0.2.1"}[c.type]??"sample");
  assert.ok(render({field,op,value:["one","none"].includes(op)?[v]:v}));count++;
 }
}
assert.equal(render(parseFilter("event risk score at least 70 and destination port equals 443")),'(event.risk_score:[70 TO *] AND destination.port:443)');
assert.equal(render(parseFilter('rule name contains “A and B”')),'rule.name:*A\\ and\\ B*');
assert.throws(()=>render(parseFilter("event.dataset equals imaginary")));
console.log(count+" catalogue checks passed");
