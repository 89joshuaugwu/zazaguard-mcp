import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,writeFile,mkdir,rm,realpath} from 'node:fs/promises';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import path from 'node:path';
import os from 'node:os';
import {analyze} from '../lib/engine.mjs';
import {collectFindings} from '../lib/findings.mjs';
import {compactProject} from '../lib/compact.mjs';
import {scanPublic} from '../lib/public-scan.mjs';
import {markdownReport} from '../lib/report.mjs';
import {discoverProject,scanProject,localProject} from '../lib/project.mjs';
import {dispatch} from '../lib/protocol.mjs';
import worker from '../worker/index.mjs';

const cli=fileURLToPath(new URL('../bin/zazaguard.mjs',import.meta.url));
const file=(name,text)=>({name,text});
const inventory=n=>file('inventory.ts','// RSA\n'.repeat(n));
const marker=file('site.ts',"const password = 'fixture-only';");
const project={scope:'project'};
const choose=(...files)=>({scope:'files',files});
const hosted=(files,detail='compact')=>({dataClassification:'public-or-synthetic',detail,files:files.map(f=>({path:f.name,content:f.text}))});
const rpc=(name,args)=>({jsonrpc:'2.0',id:1,method:'tools/call',params:{name,arguments:args}});
async function fixture(t){
 const root=await realpath(await mkdtemp(path.join(os.tmpdir(),'zg-022-')));
 t.after(()=>rm(root,{recursive:true,force:true}));
 async function put(name,text){
  const target=path.join(root,name);
  await mkdir(path.dirname(target),{recursive:true});
  await writeFile(target,text);
 }
 const run=(...args)=>spawnSync(process.execPath,[cli,...args],{cwd:root,encoding:'utf8',maxBuffer:4*1024*1024});
 return {root,put,run};
}

function retainedHigh(report,limit){
 assert.equal(report.findings.length,limit);
 assert.equal(report.findings[0].id,'SEC-002');
 assert.equal(report.evidenceTruncated,true);
 assert.equal(report.selectionStatus,'partial');
 assert.equal(report.fileCoverage,'complete');
 assert.deepEqual(report.findingSummary,{limit,retained:limit,omitted:1,omittedBySeverity:{info:1},omittedByRule:{'PQC-001':1},analysisLimited:false});
 assert.ok(!JSON.stringify(report).includes('fixture-only'));
}
test('bounded engine keeps the high result in either order and reports the displaced rule',()=>{
 const a=analyze([inventory(160),marker]),b=analyze([marker,inventory(160)]);
 for(const r of [a,b])retainedHigh(r,160);
 assert.deepEqual(a.findings,b.findings);
 const exact=analyze([inventory(159),marker]);
 assert.equal(exact.findings.at(-1).id,'SEC-002');
 assert.equal(exact.evidenceTruncated,false);
 assert.throws(()=>analyze([marker],{findingLimit:161}));
});
test('full, compact and actual Worker handler all rank before the public cap',async()=>{
 const origin='https://guard.example';
 for(const files of [[inventory(80),marker],[marker,inventory(80)]]){
  const full=scanPublic(hosted(files,'full')),compact=scanPublic(hosted(files));
  for(const r of [full,compact])retainedHigh(r,80);
  assert.equal(compact.occurrenceCount,full.findings.length);
  const body=JSON.stringify(rpc('scan_files',hosted(files)));
  const request=new Request(origin+'/mcp',{method:'POST',headers:{Accept:'application/json, text/event-stream','Content-Type':'application/json'},body});
  const res=await worker.fetch(request,{MCP_ORIGIN:origin,PUBLIC_SCAN:'on',PUBLIC_MCP:'on',RATE_LIMITER:{limit:async()=>({success:true})}});
  assert.equal(res.status,200);
  retainedHigh(JSON.parse((await res.json()).result.content[0].text),80);
 }
});
test('late rules in one file are considered after a noisy earlier rule',()=>{
 const r=analyze([file('input.ts',"const settings={origin:'*'};\n".repeat(170)+marker.text)]);
 assert.ok(r.findings.some(f=>f.id==='SEC-002'));
 assert.equal(r.findingSummary.omitted,11);
 assert.equal(r.findingSummary.omittedByRule['WEB-002'],11);
});
test('same severity prefers direct evidence and shares space across files and rules',()=>{
 const collector=collectFindings(4,{deduplicate:true});
 const add=(file,id,line,direct=false)=>collector.add({id,file,line,severity:'high',confidence:direct?'direct-observation':'context-required'});
 for(let i=0;i<12;i++)add('a.ts','ONE',i);
 add('a.ts','TWO',1);add('b.ts','ONE',1);add('z.ts','THREE',1,true);add('z.ts','THREE',1,true);
 const r=collector.finish([]);
 assert.deepEqual(r.findings.map(f=>f.file+f.id),['z.tsTHREE','a.tsONE','a.tsTWO','b.tsONE']);
 assert.deepEqual(r.findingSummary.omittedBySeverity,{high:11});
});
test('exact top-k membership matches a sorted reference across rotations and limits',()=>{
 const rows=[];
 for(let i=0;i<13;i++)for(let j=0;j<19;j++)rows.push({file:'item'+i+'.ts',id:'RULE'+(i%3),line:j,severity:i%2?'low':'high',confidence:i%4?'context-required':'direct-observation'});
 const score=r=>2*(r.severity==='high')+(r.confidence==='direct-observation');
 const sorted=rows.slice().sort((a,b)=>score(b)-score(a)||a.line-b.line||(a.file<b.file?-1:1));
 for(const n of [1,2,7,80,159,160])for(const index of [0,19,114,209]){
  const c=collectFindings(n);
  for(const row of [...rows.slice(index),...rows.slice(0,index)])c.add(row);
  const r=c.finish([]);
  assert.deepEqual(r.findings,sorted.slice(0,n));
  assert.equal(r.findingSummary.omitted,rows.length-n);
 }
});
test('project retains high observations across the 32-file boundary and CLI shows partial Markdown',async t=>{
 const {root,put,run}=await fixture(t);
 await put('a.ts',inventory(160).text);
 for(let i=0;i<31;i++)await put('m'+i+'.ts','export const ok=true;');
 await put('z.ts',marker.text);
 const r=await scanProject(root,project);
 assert.equal(r.batches,2);retainedHigh(r,160);
 const p=run('scan','--strict','--compact','--markdown','.');
 assert.equal(p.status,2,p.stderr);
 assert.match(p.stdout,/PARTIAL REVIEW/);assert.match(p.stdout,/info 1/);
 assert.match(p.stdout,/SEC-002/);assert.ok(!p.stdout.includes('fixture-only'));
});
test('project correlation participates in the same selection after input batches',async t=>{
 const {root,put}=await fixture(t);
 await put('inventory.ts',inventory(160).text);
 await put('firestore.rules','match /products/{sku} {allow read: if true;}');
 await put('shop.ts','const x=product.downloadUrl;');
 const r=await scanProject(root,project);
 assert.ok(r.findings.some(f=>f.id==='DB-007'));
 assert.deepEqual(r.findingSummary.omittedBySeverity,{info:2});
});
test('analysis limits stay visible even when a result count is unknown',()=>{
 const r=analyze([file('payment.ts','verifyPayment(ref);\n'.repeat(161))]);
 assert.equal(r.findingSummary.analysisLimited,true);
 assert.equal(r.selectionStatus,'partial');
 assert.match(markdownReport(r),/uncounted/);
});
test('test-directory grouping retains all 54 locations and leaves non-test alerts separate',async t=>{
 const {root,put}=await fixture(t);
 for(let i=0;i<54;i++)await put('test/example'+i+'.ts',marker.text);
 await put('other/test/example.ts',marker.text);await put('src/example.ts',marker.text);
 const r=await scanProject(root,project),compact=compactProject(r);
 assert.equal(r.findings.length,56);assert.equal(compact.occurrenceCount,56);
 assert.equal(compact.issueCount,3);
 const group=compact.findings.find(f=>f.occurrences===54);
 assert.equal(group.groupedBy,'test-directory');assert.equal(group.severity,'high');
 assert.equal(group.observations.length,54);assert.equal(group.locations.length,54);
 assert.equal(new Set(group.observations.map(v=>v.file)).size,54);
 assert.ok(!JSON.stringify(compact).includes('fixture-only'));
 assert.ok(!compact.findings.find(f=>f.file==='src/example.ts').groupedBy);
});
test('a test path never suppresses the only high finding, and ties favor the application file',()=>{
 const test=file('test/fixtures.ts',(marker.text+'\n').repeat(160));
 const r=analyze([test,marker]);
 assert.equal(r.findings[0].file,marker.name);
 assert.equal(r.findingSummary.omittedBySeverity.high,1);
 assert.equal(analyze([inventory(160),file(test.name,marker.text)]).findings[0].severity,'high');
});

test('paired root wildcard and .gitkeep exception do not authorize ignored children',async t=>{
 const {root,put}=await fixture(t);
 await put('.gitignore','backups/*\r\n!backups/.gitkeep\r\n/nested/cache/*\r\n');
 await put('backups/a.ts','never included');await put('backups/deeper/b.ts','never included');
 await put('backups/.gitkeep','');await put('nested/cache/file.ts','');await put('src/ok.ts','');
 const d=await discoverProject(root);
 assert.deepEqual(d.files,['src/ok.ts']);assert.deepEqual(d.unsupportedIgnoreLines,[]);assert.equal(d.requiresSelection,false);
 assert.equal((await scanProject(root,project)).scannedFiles,1);
 await put('.gitignore','backups/*\n!backups/a.ts\n');
 const complex=await discoverProject(root);assert.deepEqual(complex.unsupportedIgnoreLines,[2]);
 assert.deepEqual(complex.selectionReasons,['IGNORE_REVIEW']);
 await assert.rejects(scanProject(root,project),{reason:'IGNORE_REVIEW'});
 await put('.gitignore','');await put('src/.gitignore','*.js');
 await assert.rejects(scanProject(root,project),{reason:'IGNORE_REVIEW'});
});
test('local MCP diagnostics distinguish invalid input from ignore review without reflecting paths',async t=>{
 const {root,put}=await fixture(t);
 await put('demo.ts','');await put('.gitignore','**/manual/**');
 const local=await localProject(root);
 const call=args=>dispatch(rpc('scan_project',args),{coverage:[]},{localProject:local});
 for(const [args,reason] of [[project,'IGNORE_REVIEW'],[choose('demo.ts\r'),'LINE_ENDING'],[choose('demo.ts','DEMO.ts'),'DUPLICATE_PATH'],[choose('private-marker.ts'),'INELIGIBLE_PATH'],[choose(),'FILE_COUNT'],[{scope:'project',files:['demo.ts']},'INVALID_SCOPE'],[{...project,detail:'other'},'INVALID_DETAIL']]){
  const {error}=await call(args);
  assert.equal(error.code,-32602);assert.equal(error.data.reason,reason);
  assert.ok(!JSON.stringify(error).includes('private-marker'));
 }
 const other=await dispatch(rpc('scan_project',project),{coverage:[]},{localProject:{call(){throw Error('private-marker');}}});
 assert.equal(other.error.data.reason,'PROJECT_UNAVAILABLE');assert.ok(!JSON.stringify(other).includes('private-marker'));
 const approved=await call(choose('demo.ts'));
 assert.equal(JSON.parse(approved.result.content[0].text).scannedFiles,1);
});
test('CLI manifest supports UTF-8 BOM, LF, CRLF and filenames with spaces',async t=>{
 const {put,run}=await fixture(t);
 await put('one.ts','');await put('dir/two words.ts','');await put('other.ts','');
 await put('selected.txt','\ufeffone.ts\r\n\r\ndir/two words.ts\n');
 const r=run('scan-project','--files-from','selected.txt','--strict','--compact');
 assert.equal(r.status,0,r.stderr);
 assert.deepEqual(JSON.parse(r.stdout).coverage.map(c=>c.file),['one.ts','dir/two words.ts']);
 const bad=run('scan-project','one.ts\r');
 assert.equal(bad.status,2);assert.match(bad.stderr,/line ending/);
});
test('file lists cannot turn an empty list into a broad scan or add configurations and flags',async t=>{
 const {put,run}=await fixture(t);
 await put('one.ts','');await put('.mcp.json','{}');await put('secrets/data.ts','');
 for(const text of ['', '\r\n', 'one.ts\none.ts', '.mcp.json', 'secrets/data.ts', '../one.ts', 'one.ts\rentry.ts', '--strict\none.ts', 'a'.repeat(65537)]){
  await put('selected.txt',text);
  const r=run('scan-project','--files-from','selected.txt');
  assert.equal(r.status,2,r.stderr);assert.equal(r.stdout,'');
 }
 await put('selected.txt','one.ts\n');
 for(const args of [['--files-from','selected.txt','one.ts'],['--files-from','../selected.txt'],['--strict','--strict'],['--files-from'],['--unknown']]){
  assert.equal(run('scan-project',...args).status,2);
 }
 assert.equal(run('scan-project','.mcp.json').status,0);
});
test('optional strict mode returns 2 for incomplete, 1 for priority, 0 for complete non-priority scans',async t=>{
 const {put,run}=await fixture(t);
 await put('main.ts',marker.text);await put('long.ts','x'.repeat(8193));await put('clean.ts','export const value=1;');
 for(const command of ['scan','scan-project']){
  assert.equal(run(command,'main.ts').status,0);
  assert.equal(run(command,'--strict','main.ts').status,1);
  assert.equal(run(command,'--strict','clean.ts').status,0);
  const partial=run(command,'--strict','--json','main.ts','long.ts');
  assert.equal(partial.status,2);
  const r=JSON.parse(partial.stdout);
  assert.equal(r.selectionStatus,'partial');assert.equal(r.fileCoverage,'partial');assert.equal(r.scannedFiles,1);
  assert.equal(run(command,'main.ts','long.ts').status,0);
 }
 const empty=run('scan','--strict','missing.ts');
 assert.equal(empty.status,2);assert.equal(JSON.parse(empty.stdout).selectionStatus,'empty');
});
const lock=JSON.stringify({lockfileVersion:3,packages:{'node_modules/demo':{version:'1.0.0'}}});
const dataset=(name,version)=>JSON.stringify([{id:'SYN-001',affected:[{package:{ecosystem:'npm',name},versions:[version]}]}]);
test('a completed supplied audit clears the pending warning only for the audited lock',async t=>{
 const {root,put,run}=await fixture(t);
 await put('package-lock.json',lock);await put('records.json',dataset('demo','1.0.0'));
 const untreated=await scanProject(root,project);assert.equal(untreated.selectionStatus,'partial');
 const r=await scanProject(root,project,undefined,{osvPath:'records.json'});
 assert.equal(r.dependencyAudit.coverage,'supplied-records-checked');assert.equal(r.dependencyAudit.findings.length,1);
 assert.equal(r.selectionStatus,'selected-checks-complete');assert.equal(r.checkCoverage,'selected-checks-complete');
 assert.deepEqual(r.skipped,[]);assert.doesNotMatch(markdownReport(r),/Advisory matching requires/);
 assert.equal(run('scan-project','--strict','--osv','records.json').status,1);
 await put('records.json',dataset('demo','2.0.0'));
 assert.equal(run('scan-project','--strict','--osv','records.json').status,0);
 await put('records.json',dataset('different','2.0.0'));
 const partial=run('scan-project','--osv','records.json','--strict');
 assert.equal(partial.status,2);
 const missing=JSON.parse(partial.stdout);
 assert.equal(missing.dependencyAudit.coverage,'partial');assert.equal(missing.checkCoverage,'partial');
 assert.equal(missing.dependencyAudit.results[0].withoutRecord,1);
});
test('static omissions and unaudited locks stay partial when another audit succeeds',async t=>{
 const {root,put}=await fixture(t);await put('records.json',dataset('demo','1.0.0'));
 for(let i=0;i<9;i++)await put('app'+i+'/package-lock.json',lock);
 await put('bad/package-lock.json','{');
 const r=await scanProject(root,project,undefined,{osvPath:'records.json'});
 assert.equal(r.dependencyAudit.auditedLocks,8);assert.equal(r.dependencyAudit.skipped.length,2);
 assert.equal(r.selectionStatus,'partial');assert.equal(r.dependencyAudit.coverage,'partial');
 assert.deepEqual(r.skipped.filter(s=>s.reason.startsWith('Advisory matching requires')).map(s=>s.file),['app8/package-lock.json']);
 assert.ok(r.skipped.some(s=>s.file==='bad/package-lock.json'&&s.reason==='Invalid JSON.'));
});

test('oversized candidates cannot yield complete whole-project strict results',async t=>{
 const {root,put,run}=await fixture(t);
 await put('ok.ts','const n=1;');await put('big.ts',' '.repeat(1048577));
 const r=await scanProject(root,project);
 assert.equal(r.selectionStatus,'partial');assert.equal(r.scannedFiles,1);
 assert.equal(r.excluded['oversized file'],1);
 assert.equal(run('scan-project','--strict').status,2);
 assert.equal(run('scan-project','--strict','ok.ts').status,0);
});
test('stdio startup snapshot distinguishes a partial supplied comparison from a complete one',async t=>{
 const {root,put}=await fixture(t);await put('package-lock.json',lock);
 for(const [name,status] of [['demo','selected-checks-complete'],['other','partial']]){
  await put('records.json',dataset(name,'1.0.0'));
  const p=spawnSync(process.execPath,[cli,'serve','--osv','records.json','package-lock.json'],{cwd:root,encoding:'utf8',input:JSON.stringify(rpc('inspect_selected',{}))+'\n'});
  assert.equal(p.status,0,p.stderr);
  const r=JSON.parse(JSON.parse(p.stdout).result.content[0].text);
  assert.equal(r.selectionStatus,status);assert.equal(r.checkCoverage,status);
  assert.ok(!r.skipped.some(x=>x.reason.startsWith('Advisory matching requires')));
 }
});

test('one noisy test file cannot hide a distinct medium application finding at either cap',async t=>{
 const {root,put}=await fixture(t);
 const app=file('z.ts','console.log(request.email);');
 const repeated=n=>file('a.test.ts',(marker.text+'\n').repeat(n));
 await put(repeated(160).name,repeated(160).text);await put(app.name,app.text);
 for(const reverse of [false,true]){
  const inputs=n=>reverse?[app,repeated(n)]:[repeated(n),app];
  const local=await scanProject(root,choose(...inputs(160).map(f=>f.name)));
  const publicReport=scanPublic(hosted(inputs(80)));
  for(const [limit,r] of [[160,compactProject(local)],[80,publicReport]]){
   assert.equal(r.selectionStatus,'partial');assert.equal(r.issueCount,2);
   assert.equal(r.occurrenceCount,limit);assert.equal(r.findings[0].id,'SEC-002');
   assert.equal(r.findings[0].severity,'high');assert.equal(r.findings[0].occurrences,limit-1);
   assert.equal(r.findings[1].id,'PRIV-001');
   assert.deepEqual(r.findingSummary.omittedBySeverity,{high:1});
   assert.deepEqual(r.findingSummary.omittedByRule,{'SEC-002':1});
   assert.ok(!JSON.stringify(r).includes('fixture-only'));
  }
 }
});
test('a first test marker always outranks medium findings and medium repeats cannot crowd out test evidence',()=>{
 const repeated=file('test/a.ts',(marker.text+'\n').repeat(3));
 const app=file('app.ts','console.log(request.email);\n'.repeat(300));
 const first=analyze([app,repeated],{findingLimit:1});
 assert.equal(first.findings[0].id,'SEC-002');
 const ranked=analyze([app,repeated],{findingLimit:4});
 assert.deepEqual(ranked.findings.map(f=>f.id),['SEC-002','PRIV-001','SEC-002','SEC-002']);
 assert.equal(ranked.findingSummary.omittedBySeverity.high,undefined);
 assert.equal(ranked.findingSummary.omittedBySeverity.medium,299);
});
