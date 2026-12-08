import assert from "node:assert/strict";
import {basic,render} from "./engine.mjs";
assert.equal(render(basic("Risk score at least 90")),"event.risk_score:[90 TO *]");
assert.equal(render(basic("Show unhandled indicators on servers")),'(eset.handling_status:"unhandled" AND host.type:"server")');
assert.equal(basic("Show unhandled indicators on servers except Linux"),undefined);
assert.equal(render({field:"rule.name",op:"contains",value:"Account Discovery"}),"rule.name:*Account\\ Discovery*");
assert.equal(render({field:"file.path",op:"eq",value:"C:\\temp"}),'file.path:"C:\\\\temp"');
for(const n of [{field:"constructor",op:"exists"},{field:"host.type",op:"eq",value:"endpoint"},{field:"event.risk_score",op:"gte",value:"90"},{op:"or",items:[]}])assert.throws(()=>render(n));
console.log("9 checks passed");
