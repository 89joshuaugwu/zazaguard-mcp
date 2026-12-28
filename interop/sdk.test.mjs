import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createServer} from 'node:http';import {once} from 'node:events';import {fileURLToPath} from 'node:url';
import {Client} from '@modelcontextprotocol/sdk/client/index.js';
import {StdioClientTransport} from '@modelcontextprotocol/sdk/client/stdio.js';
import {StreamableHTTPClientTransport} from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import worker from '../worker/index.mjs';
import {SERVER_INFO} from '../lib/branding.mjs';
const client=()=>new Client({name:'zazaguard-interop',version:'1'},{capabilities:{}});
test('official SDK connects to stdio and calls local snapshot',async()=>{
 const c=client();
 try{
  await c.connect(new StdioClientTransport({command:process.execPath,args:[fileURLToPath(new URL('../bin/zazaguard.mjs',import.meta.url)),'serve','--root',fileURLToPath(new URL('../',import.meta.url)),'examples/mcp.json']}));
  const identity=c.getServerVersion();
  assert.equal(identity.title,SERVER_INFO.title);assert.deepEqual(identity.icons,SERVER_INFO.icons);
  assert.equal((await c.listTools()).tools.length,5);
  const r=await c.callTool({name:'inspect_selected',arguments:{}});
  assert.equal(JSON.parse(r.content[0].text).findings[0].id,'MCP-002');
 }finally{await c.close();}
});
test('official SDK discovers and calls the Worker across loopback HTTP',async()=>{
 const origin='https://guard.example',c=client();
 const server=createServer(async(req,res)=>{
  const buf=[];for await(const b of req)buf.push(b);
  const request=new Request(origin+req.url,{method:req.method,headers:req.headers,...(req.method==='POST'?{body:Buffer.concat(buf)}:{})});
  const response=await worker.fetch(request,{PUBLIC_MCP:'on',PUBLIC_SCAN:'on',MCP_ORIGIN:origin,RATE_LIMITER:{limit:async()=>({success:true})}});
  res.writeHead(response.status,Object.fromEntries(response.headers));res.end(Buffer.from(await response.arrayBuffer()));
 });
 server.listen(0,'127.0.0.1');await once(server,'listening');
 try{
  await c.connect(new StreamableHTTPClientTransport(new URL('http://127.0.0.1:'+server.address().port+'/mcp')));
  const identity=c.getServerVersion();
  assert.equal(identity.title,SERVER_INFO.title);assert.deepEqual(identity.icons,SERVER_INFO.icons);
  assert.equal((await c.listTools()).tools.length,7);
  const r=await c.callTool({name:'explain_rule',arguments:{id:'PQC-001'}});assert.equal(JSON.parse(r.content[0].text).status,'heuristic');
  const scan=await c.callTool({name:'scan_files',arguments:{dataClassification:'public-or-synthetic',files:[{path:'firestore.rules',content:'allow read: if true;'}]}});assert.equal(JSON.parse(scan.content[0].text).findings[0].id,'DB-001');
 }finally{await c.close();server.closeAllConnections();await new Promise(resolve=>server.close(resolve));}
});
test('official SDK scans a fresh authorized project and returns linked evidence',async()=>{
 const {mkdtemp,writeFile,rm,realpath}=await import('node:fs/promises');
 const {tmpdir}=await import('node:os');
 const {join}=await import('node:path');
 const root=await realpath(await mkdtemp(join(tmpdir(),'zg-interop-'))),c=client();
 try{
  await writeFile(join(root,'firestore.rules'),'match /products/{id} { allow get: if true; }');
  await writeFile(join(root,'shop.ts'),'const link=product.fileUrl;');
  await c.connect(new StdioClientTransport({command:process.execPath,args:[fileURLToPath(new URL('../bin/zazaguard.mjs',import.meta.url)),'serve','--root',root,'--project-scan']}));
  const call=async(name,args={})=>JSON.parse((await c.callTool({name,arguments:args})).content[0].text);
  assert.equal((await call('get_capabilities')).snapshotFiles,0);
  assert.deepEqual((await call('discover_project')).files,['firestore.rules','shop.ts']);
  assert.ok((await call('scan_project',{scope:'project'})).findings.some(f=>f.id==='DB-007'));
  const tools=await c.listTools();
  assert.equal(tools.tools.length,11);
  const reply=await c.callTool({name:'scan_summary',arguments:{scope:'project'}});
  const first=reply.structuredContent;
  assert.deepEqual(first,JSON.parse(reply.content[0].text));
  const row=await call('get_finding',{scanId:first.scanId,index:0});
  assert.equal(row.finding.id,first.findings[0].id);
  await writeFile(join(root,'inventory.ts'),'// RSA\n'.repeat(160));
  const limited=await call('scan_project',{scope:'project'});
  assert.equal(limited.selectionStatus,'partial');
  assert.equal(limited.evidenceTruncated,true);
  assert.ok(limited.findings.some(f=>f.id==='DB-007'));
  assert.ok(limited.findingSummary.omittedBySeverity.info>0);
  await rm(join(root,'inventory.ts'));
  await writeFile(join(root,'shop.ts'),'const name=product.name;');
  const verified=await call('verify_fixes',{before:first.scanId,scope:'project'});
  assert.equal(verified.comparison.counts.noLongerObserved,1);
  const [removed]=verified.comparison.beforeIndexes.noLongerObserved;
  assert.equal((await call('get_finding',{scanId:first.scanId,index:removed})).finding.id,'DB-007');
  assert.deepEqual((await call('compare_scans',{before:first.scanId,after:verified.scanId})).comparison,verified.comparison);
  assert.ok(!(await call('scan_project',{scope:'project'})).findings.some(f=>f.id==='DB-007'));
 }finally{await c.close();await rm(root,{recursive:true,force:true});}
});
