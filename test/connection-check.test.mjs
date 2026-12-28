import {test} from 'node:test';
import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {mkdtemp,mkdir,writeFile,rm,realpath} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import worker from '../worker/index.mjs';
import {checkHosted,checkNodeReleases} from '../lib/connection-check.mjs';
import {CURRENT,LEGACY} from '../lib/protocol.mjs';
import {VERSION} from '../lib/version.mjs';
import {config} from '../lib/install.mjs';
import {projectDiagnostics} from '../lib/doctor.mjs';

const origin='https://zazaguard-mcp.joshuaugwu89.workers.dev';
const cli=fileURLToPath(new URL('../bin/zazaguard.mjs',import.meta.url));
const send=(url,options,enabled=true)=>worker.fetch(new Request(url,options),{
 PUBLIC_MCP:'on',PUBLIC_SCAN:enabled?'on':'off',MCP_ORIGIN:origin,RATE_LIMITER:{limit:async()=>({success:true})}
});
const secret='PRIVATE_CANARY_local-file.txt';
test('plain doctor remains offline and rejects network flag combinations and arbitrary destinations',()=>{
 const run=(...args)=>execFileSync(process.execPath,[cli,'doctor',...args],{stdio:'pipe',encoding:'utf8',timeout:10000});
 const report=JSON.parse(run());
 assert.equal(report.network,'unused');assert.equal(report.clientConnections,'not tested');
 for(const args of [['--hosted','https://example.invalid'],['--project','--hosted'],['--node-releases','--hosted']]){
  assert.throws(()=>run(...args),e=>e.status===2&&/invalid arguments/.test(e.stderr));
 }
});
for(const enabled of [false,true])test('fixed hosted check covers both handshakes, publicScan='+enabled,async()=>{
 const calls=[];
 const output=await checkHosted((url,options)=>{calls.push({url,...options});return send(url,options,enabled);});
 assert.deepEqual(output,{status:'pass',version:VERSION,protocols:[LEGACY,CURRENT],versionMatchesCLI:true,tools:enabled?7:4,
  publicScan:enabled,localProject:false,localSnapshot:false,sample:'MCP-002',ruleCount:55});
 assert.equal(calls.length,9);
 assert.equal(new Set(calls.map(c=>c.signal)).size,1);
 for(const c of calls){
  assert.equal(c.url,origin+'/mcp');assert.equal(c.method,'POST');assert.equal(c.credentials,'omit');assert.equal(c.redirect,'manual');
  assert.equal(c.headers['User-Agent'],'ZazaGuard-Doctor/'+VERSION);
  assert.doesNotMatch(c.body,/files|lockfile|project|root|password|credential/i);
  const m=JSON.parse(c.body);
  if(m.method==='tools/call')assert.deepEqual(m.params.arguments,m.params.name==='sample_report'?{example:'mcp'}:{});
 }
 assert.equal(Object.hasOwn(JSON.parse(calls[1].body),'id'),false);
});
test('Cloudflare 1010 is distinct from unrelated origin denials, quotas, redirects and upstream errors',async()=>{
 for(const [status,body,code] of [
  [403,JSON.stringify({title:'Error 1010: Access denied',detail:secret}),'cloudflare_1010'],
  [403,'<title>Cloudflare | Error 1010</title>','cloudflare_1010'],
  [403,'Error 1010 without a provider','forbidden'],[403,'','forbidden'],[403,'Cloudflare Error 1020','forbidden'],
  [429,secret,'rate_limited'],[302,secret,'redirect'],[503,secret,'unavailable']
 ]){
  let n=0;
  const response=await checkHosted(async()=>{n++;return new Response(body,{status,headers:{'CF-Ray':'a70edc3b48aadf7e-ORD',Location:'https://example.com/'+secret}});});
  assert.equal(n,1);assert.equal(response.code,code);assert.equal(response.rayId,'a70edc3b48aadf7e-ORD');
  assert.equal(response.httpStatus,status);assert.equal(response.step,'initialize');assert.ok(!JSON.stringify(response).includes(secret));
 }
});
test('drop private response text, malformed Ray IDs and network errors',async()=>{
 for(const fn of [async()=>{throw Error(secret);},async()=>Response.json({jsonrpc:'2.0',id:1,error:{message:secret}}),
  async()=>new Response(secret,{status:403,headers:{'CF-Ray':secret}}),async()=>new Response('bad json',{headers:{'Content-Type':'application/json'}})]){
  const r=await checkHosted(fn);assert.equal(r.status,'failed');assert.ok(!JSON.stringify(r).includes(secret));
 }
});
test('limit failed and successful diagnostic response streams without trusting Content-Length',async()=>{
 for(const status of [200,403]){
  let cancelled=false;
  const result=await checkHosted(async()=>new Response(new ReadableStream({
   pull(c){c.enqueue(new Uint8Array(32768));},cancel(){cancelled=true;}
  }),{status,headers:{'Content-Type':'application/json','Content-Length':'2'}}));
  assert.equal(result.code,'response_limit');assert.ok(cancelled);
 }
});
test('fail closed on identity, pagination, RPC, hosted capability or sample inconsistencies',async()=>{
 for(const [id,edit] of [
  [1,r=>r.id=123],[1,r=>r.result.serverInfo.name='another'],[2,r=>r.result.tools[0].name='scan_project'],
  [2,r=>r.result.nextCursor='more'],[2,r=>r.result.tools[1]=r.result.tools[2]],
  [3,r=>r.result.content[0].text='{"version":"'+VERSION+'","ruleCount":55,"localSnapshot":false,"localProject":true,"publicScan":true}'],
  [4,r=>r.result.isError=true],[5,r=>r.result.supportedVersions=[]],[8,r=>r.result.content[0].text='{}']
 ]){
  const result=await checkHosted(async(url,options)=>{
   const res=await send(url,options);
   if(JSON.parse(options.body).id!==id)return res;
   const reply=await res.json();edit(reply);return Response.json(reply);
  });
  assert.equal(result.status,'failed','ID '+id);
 }
});
test('Node release comparison uses numeric ordering, fixed index and no installed version in request',async()=>{
 const result=await checkNodeReleases(async(url,opts)=>{
  assert.equal(url,'https://nodejs.org/dist/index.json');assert.equal(opts.method,'GET');assert.equal(opts.credentials,'omit');
  assert.equal(opts.redirect,'manual');assert.ok(!JSON.stringify(opts).includes('v24.9.0'));
  return Response.json(['v25.2.0','v24.9.0','v24.10.2','v24.10.10','v24.10.11-rc.1'].map(version=>({version})));
 },'v24.9.0');
 assert.deepEqual(result,{status:'pass',latestInLine:'v24.10.10',updateAvailable:true,patchStatus:'not verified'});
 assert.equal((await checkNodeReleases(async()=>Response.json([]),'v24.9.0')).code,'index');
 assert.equal((await checkNodeReleases(async()=>Response.redirect('https://example.org'))).code,'redirect');
});
test('launcher diagnostics flag stale, disabled and incomplete entries without echoing configured paths',async t=>{
 const root=await realpath(await mkdtemp(join(tmpdir(),'zguard-')));
 t.after(()=>rm(root,{recursive:true,force:true}));
 const entry=JSON.parse(await config('claude-code',root)).mcpServers.zazaguard;
 for(const [edit,expected] of [[{},'empty_snapshot'],[{disabled:true},'review_configuration'],[{command:secret},'review_configuration'],
  [{args:[...entry.args,'--osv']},'review_configuration'],[{args:[...entry.args,'../'+secret]},'review_configuration'],
  [{args:[...entry.args.slice(0,3),join(root,secret),'--project-scan']},'root_mismatch']]){
  await writeFile(join(root,'.mcp.json'),JSON.stringify({mcpServers:{zazaguard:{...entry,...edit}}}));
  const report=await projectDiagnostics(root);
  assert.equal(report.issues[0]?.code,expected);assert.ok(!JSON.stringify(report).includes(secret));
 }
 await mkdir(join(root,'.codex'));
 await writeFile(join(root,'.codex/config.toml'),(await config('codex',root))+'enabled = false\n');
 assert.equal((await projectDiagnostics(root)).launchers[1].status,'disabled');
});
test('launcher diagnostics refuse linked configuration directories',async t=>{
 const root=await realpath(await mkdtemp(join(tmpdir(),'zg-link-')));
 t.after(()=>rm(root,{recursive:true,force:true}));
 const outside=join(root,'other');await mkdir(outside);
 await writeFile(join(outside,'config.toml'),await config('codex',root));
 const {symlink}=await import('node:fs/promises');
 await symlink(outside,join(root,'.codex'),process.platform==='win32'?'junction':'dir');
 const result=await projectDiagnostics(root);
 assert.equal(result.launchers[1].status,'unreadable');
 assert.ok(!JSON.stringify(result).includes(root));
});
test('timeouts never cause a retry or a fallback to a different endpoint',async()=>{
 let n=0;
 const result=await checkHosted(async()=>{n++;throw new DOMException(secret,'TimeoutError');});
 assert.equal(n,1);assert.equal(result.code,'timeout');assert.ok(!JSON.stringify(result).includes(secret));
});
test('new and legacy clients with a descriptive identifier still face the same origin and quota gates',async()=>{
 const env={MCP_ORIGIN:origin,PUBLIC_MCP:'on',PUBLIC_SCAN:'on'};
 const post=(options,extra={},binding={})=>worker.fetch(new Request(origin+'/mcp',{...options,headers:{...options.headers,...extra}}),{...env,...binding});
 const quota={RATE_LIMITER:{limit:async()=>({success:false})}};
 for(const [fetcher,status] of [
  [(url,opts)=>post(opts,{Origin:'https://other.example'},quota),403],
  [(url,opts)=>post(opts,{},quota),429],
  [(url,opts)=>post(opts),503]
 ]){
  for(const protocol of [CURRENT,LEGACY]){
   const report=await checkHosted((url,opts)=>opts.headers['MCP-Protocol-Version']===protocol?fetcher(url,opts):send(url,opts));
   assert.equal(report.protocol,protocol);
   assert.equal(report.httpStatus,status);
   if(status===403)assert.equal(report.code,'forbidden');
  }
 }
});
