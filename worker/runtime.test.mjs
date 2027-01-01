import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {Miniflare,convertV4MiniflareOptions} from 'miniflare';
import {CURRENT,versionKey} from '../lib/protocol.mjs';
test('bundle executes in workerd with the native rate-limit binding',async()=>{
 const origin='https://guard.example';
 const runtime=new Miniflare(convertV4MiniflareOptions({modules:true,scriptPath:'.wrangler/build/index.js',compatibilityDate:'2026-12-01',bindings:{PUBLIC_MCP:'on',PUBLIC_SCAN:'on',MCP_ORIGIN:origin},ratelimits:{RATE_LIMITER:{namespace_id:'260501',simple:{limit:60,period:60}}}}));
 const msg={jsonrpc:'2.0',id:1,method:'tools/call',params:{_meta:{[versionKey]:CURRENT,'io.modelcontextprotocol/clientCapabilities':{}},name:'sample_report',arguments:{example:'mcp'}}};
 const headers={Accept:'application/json, text/event-stream','Content-Type':'application/json','MCP-Protocol-Version':CURRENT,'Mcp-Method':'tools/call','Mcp-Name':'sample_report'};
 try{
  const res=await runtime.dispatchFetch(origin+'/mcp',{method:'POST',headers,body:JSON.stringify(msg)});assert.equal(res.status,200);assert.equal(JSON.parse((await res.json()).result.content[0].text).findings[0].id,'MCP-002');
  const payload={...msg,params:{...msg.params,name:'scan_files',arguments:{dataClassification:'public-or-synthetic',files:[{path:'firestore.rules',content:'allow read: if true;'},{path:'route.ts',content:' '.repeat(7900)+'\nconst value = 1;'}]}}};
  const scanHeaders={...headers,'Mcp-Name':'scan_files'};
  const scanRes=await runtime.dispatchFetch(origin+'/mcp',{method:'POST',headers:scanHeaders,body:JSON.stringify(payload)});
  assert.equal(scanRes.status,200);assert.equal(scanRes.headers.get('cache-control'),'no-store');
  assert.equal(JSON.parse((await scanRes.json()).result.content[0].text).findings[0].id,'DB-001');
  const overflow={...payload,params:{...payload.params,arguments:{dataClassification:'public-or-synthetic',files:[
   {path:'inventory.ts',content:'// RSA\n'.repeat(80)},
   {path:'site.ts',content:"const password = 'fixture-only';"}
  ]}}};
  const limited=await runtime.dispatchFetch(origin+'/mcp',{method:'POST',headers:scanHeaders,body:JSON.stringify(overflow)});
  assert.equal(limited.status,200);
  const report=JSON.parse((await limited.json()).result.content[0].text);
  assert.equal(report.findings[0].id,'SEC-002');
  assert.equal(report.findingSummary.omittedBySeverity.info,1);
  assert.equal(report.selectionStatus,'partial');
  const bad=await runtime.dispatchFetch(origin+'/mcp',{method:'POST',headers:{...headers,Origin:'https://another.example'},body:JSON.stringify(msg)});assert.equal(bad.status,403);
 }finally{await runtime.dispose();}
});
test('production settings answer on the published workers.dev address and the custom domain',async()=>{
 const config=JSON.parse((await readFile('wrangler.production.jsonc','utf8')).replace(/^\s*\/\/.*$/gm,''));
 assert.equal(config.workers_dev,true);
 assert.deepEqual(config.routes,[{pattern:'guard-mcp.buildwithzaza.com',custom_domain:true}]);
 const runtime=new Miniflare(convertV4MiniflareOptions({modules:true,scriptPath:'.wrangler/build/index.js',compatibilityDate:config.compatibility_date,bindings:config.vars,ratelimits:{RATE_LIMITER:{namespace_id:'260501',simple:{limit:60,period:60}}}}));
 const headers={Accept:'application/json, text/event-stream','Content-Type':'application/json'},body=JSON.stringify({jsonrpc:'2.0',id:1,method:'tools/list'});
 try{
  for(const address of ['https://zazaguard-mcp.joshuaugwu89.workers.dev','https://guard-mcp.buildwithzaza.com']){
   const res=await runtime.dispatchFetch(address+'/mcp',{method:'POST',headers,body});
   assert.equal(res.status,200,address);assert.ok((await res.json()).result.tools.length);
  }
 }finally{await runtime.dispose();}
});
