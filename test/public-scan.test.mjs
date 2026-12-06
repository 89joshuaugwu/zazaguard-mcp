import {test} from 'node:test';
import assert from 'node:assert/strict';
import {dispatch} from '../lib/protocol.mjs';
import {scanPublic,auditPublic} from '../lib/public-scan.mjs';
import {markdownReport} from '../lib/report.mjs';
import worker from '../worker/index.mjs';
const args={dataClassification:'public-or-synthetic',files:[{path:'firestore.rules',content:'allow read: if true;'}]};
const q=(name,arguments_)=>({jsonrpc:'2.0',id:1,method:'tools/call',params:{name,arguments:arguments_}});
test('public scan is separately enabled, local scope unchanged',()=>{
 assert.ok(dispatch(q('scan_files',args)).error);
 assert.ok(dispatch(q('scan_files',args),{}).error);
 const r=dispatch(q('scan_files',args),null,{publicScan:true});
 assert.equal(JSON.parse(r.result.content[0].text).findings[0].id,'DB-001');
 assert.equal(dispatch({jsonrpc:'2.0',id:1,method:'tools/list'},null,{publicScan:true}).result.tools.length,6);
});
test('bounds, classification, credential-like names, duplicates and invalid inputs',()=>{
 for(const bad of [{...args,dataClassification:'private'},{...args,extra:true},{...args,files:[]},{...args,files:[{path:'../x.ts',content:'x'}]},{...args,files:[{path:'.env',content:'x'}]},{...args,files:[{path:'service-account.json',content:'x'}]},{...args,files:[{path:'a.ts',content:'x'.repeat(8193)}]},{...args,files:[{path:'a.ts',content:'😀'.repeat(2100)}]},{...args,files:[{path:'a.ts',content:'\0'}]},{...args,files:[{path:'a.ts',content:'x'},{path:'A.ts',content:'x'}]}]){
 assert.throws(()=>scanPublic(bad));
 assert.ok(dispatch(q('scan_files',bad),null,{publicScan:true}).error);
 }
});
test('offline advisory match, no outbound lookup',()=>{
 const r=auditPublic({dataClassification:'public-or-synthetic',lockfile:JSON.stringify({lockfileVersion:3,packages:{'node_modules/demo':{version:'1.0.0'}}}),advisories:JSON.stringify([{id:'TEST-1',affected:[{package:{ecosystem:'npm',name:'demo'},versions:['1.0.0']}]}])});
 assert.equal(r.findings[0].advisory,'TEST-1');
});
test('worker public feature gate, static response, and private cache prevention',async()=>{
 const origin='https://guard.example',env={PUBLIC_MCP:'on',MCP_ORIGIN:origin,RATE_LIMITER:{limit:async()=>({success:true})}};
 const req=()=>new Request(origin+'/mcp',{method:'POST',headers:{Accept:'application/json, text/event-stream','Content-Type':'application/json'},body:JSON.stringify(q('scan_files',args))});
 assert.ok((await (await worker.fetch(req(),env)).json()).error);
 const r=await worker.fetch(req(),{...env,PUBLIC_SCAN:'on'});
 assert.equal(r.headers.get('cache-control'),'no-store');assert.ok((await r.json()).result);
});
test('markdown report does not emit raw markup',()=>{
 assert.ok(!markdownReport({findings:[{id:'x',title:'<img>',file:'a.ts'}]}).includes('<img>'));
});
