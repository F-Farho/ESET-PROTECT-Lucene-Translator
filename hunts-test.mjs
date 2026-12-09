import assert from "node:assert/strict";
import {hunts,exampleParams,huntExample,matchHunt} from "./hunts.mjs";
import {suggest} from "./parser.mjs";
import {compile} from "./query.mjs";
assert.equal(hunts.length,100);
assert.equal(new Set(hunts.map(hunt=>hunt.id)).size,100);
for(const hunt of hunts){
 const example=huntExample(hunt);
 const match=matchHunt(example.request);
 assert.equal(match?.huntId,hunt.id,hunt.id);
 assert.equal(suggest(example.request).query,match.query,example.request);
 assert.equal(match.query,compile(example.filter),hunt.id);
 assert.ok(match.note.includes("tenant execution pending"));
 for(const alias of hunt.aliases){
  const request=alias.replace(/\{(\w+)\}/g,(_,key)=>/\s/.test(exampleParams[key])?'+exampleParams[key]+':exampleParams[key]);
  assert.equal(matchHunt(request).huntId,hunt.id,request);
 }
}
assert.equal(suggest("Find processes started by custom.exe").query,'process.parent.name:"custom.exe"');
assert.equal(suggest("Show failed logins on computer WS-17").query,'(event.category:"authentication" AND event.outcome:"failure" AND host.name:"WS-17")');
assert.equal(suggest('Find emails with exact subject "Invoice  2026" on computer MAIL-17').query,'(email.subject:"Invoice  2026" AND host.name:"MAIL-17")');
assert.throws(()=>suggest("Find files with SHA-256 xyz"),/SHA-256/);
assert.equal(suggest('Find rules that uses net.exe').query,'process.name:"net.exe"');
assert.equal(matchHunt("Show failed logins excluding administrators"),undefined);
assert.equal(matchHunt("Show failed logins last week"),undefined);
assert.equal(matchHunt("Show DNS resolution events then file writes"),undefined);
assert.throws(()=>matchHunt("Show connections to port 99999"));
assert.throws(()=>matchHunt("Find indicators containing hash xyz"));
console.log(hunts.length+" catalogue entries, aliases, typed values, host composition and unconsumed-condition rejection passed.");
