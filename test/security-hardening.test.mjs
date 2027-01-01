import {test} from 'node:test';
import assert from 'node:assert/strict';
import {runtimePolicy} from '../lib/runtime-policy.mjs';
import {analyze} from '../lib/engine.mjs';
import worker from '../worker/index.mjs';
test('runtime compatibility and lifecycle are distinct from patch status',()=>{
 const now=new Date('2026-12-06T00:00:00Z');
 assert.equal(runtimePolicy('v22.13.0',now).compatible,false);
 for(const v of ['v22.14.0','v24.22.1','v26.0.0']){const r=runtimePolicy(v,now);assert.equal(r.support,'supported-line');assert.equal(r.patchStatus,'not verified');}
 assert.equal(runtimePolicy('v25.0.0',now).support,'unverified-or-ended-line');
 assert.equal(runtimePolicy('v22.14.0',new Date('2027-05-01')).support,'unverified-or-ended-line');
});
test('Bitcoin curve is a classical cryptographic inventory lead, not proof of vulnerability',()=>{
 const r=analyze([{name:'crypto.ts',text:'const curve = "secp256k1";'}]);
 assert.equal(r.findings[0].id,'PQC-001');assert.equal(r.findings[0].status,'heuristic');
});
const origin='https://guard.example',env={MCP_ORIGIN:origin,PUBLIC_MCP:'on',RATE_LIMITER:{limit:async()=>({success:true})}};
const headers={Accept:'application/json, text/event-stream','Content-Type':'application/json'};
test('hosted endpoint rejects private tool and extra arguments without reflecting input',async()=>{
 for(const params of [{name:'inspect_selected',arguments:{}},{name:'list_rules',arguments:{source:'synthetic-private-marker'}}]){
 const r=await worker.fetch(new Request(origin+'/mcp',{method:'POST',headers,body:JSON.stringify({jsonrpc:'2.0',id:1,method:'tools/call',params})}),env);
 assert.equal(r.status,200);const text=await r.text();assert.ok(JSON.parse(text).error);assert.ok(!text.includes('synthetic-private-marker'));assert.equal(r.headers.get('cache-control'),'no-store');
 }
});
test('malformed JSON, query parameters and limiter failure are rejected',async()=>{
 const make=(suffix='',body='{')=>new Request(origin+'/mcp'+suffix,{method:'POST',headers,body});
 assert.equal((await worker.fetch(make(),env)).status,400);
 assert.equal((await worker.fetch(make('?x=1'),env)).status,404);
 assert.equal((await worker.fetch(make(),{...env,RATE_LIMITER:{limit:async()=>{throw Error('test')}}})).status,503);
});
test('the hosted endpoint answers on every listed address and refuses any other',async()=>{
 const own='https://guard-mcp.example',both={...env,MCP_ORIGIN:[origin,own]};
 const status=async(address,extra={})=>(await worker.fetch(new Request(address+'/mcp',{method:'POST',headers:{...headers,...extra},body:JSON.stringify({jsonrpc:'2.0',id:1,method:'tools/list'})}),both)).status;
 assert.equal(await status(origin),200);
 assert.equal(await status(own),200);
 assert.equal(await status(own,{Origin:own}),200);
 assert.equal(await status('https://else.example'),403);
 assert.equal(await status(own,{Origin:origin}),403);
});
