import {test} from 'node:test';
import assert from 'node:assert/strict';
import {Miniflare,convertV4MiniflareOptions} from 'miniflare';
import {CURRENT,versionKey} from '../lib/protocol.mjs';
test('bundle executes in workerd with the native rate-limit binding',async()=>{
 const origin='https://guard.example';
 const runtime=new Miniflare(convertV4MiniflareOptions({modules:true,scriptPath:'.wrangler/build/index.js',compatibilityDate:'2026-12-01',bindings:{PUBLIC_MCP:'on',MCP_ORIGIN:origin},ratelimits:{RATE_LIMITER:{namespace_id:'260501',simple:{limit:60,period:60}}}}));
 const msg={jsonrpc:'2.0',id:1,method:'tools/call',params:{_meta:{[versionKey]:CURRENT,'io.modelcontextprotocol/clientCapabilities':{}},name:'sample_report',arguments:{example:'mcp'}}};
 const headers={Accept:'application/json, text/event-stream','Content-Type':'application/json','MCP-Protocol-Version':CURRENT,'Mcp-Method':'tools/call','Mcp-Name':'sample_report'};
 try{
  const res=await runtime.dispatchFetch(origin+'/mcp',{method:'POST',headers,body:JSON.stringify(msg)});assert.equal(res.status,200);assert.equal(JSON.parse((await res.json()).result.content[0].text).findings[0].id,'MCP-002');
  const bad=await runtime.dispatchFetch(origin+'/mcp',{method:'POST',headers:{...headers,Origin:'https://another.example'},body:JSON.stringify(msg)});assert.equal(bad.status,403);
 }finally{await runtime.dispose();}
});
