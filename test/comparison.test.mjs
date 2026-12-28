import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,writeFile,rm,realpath,unlink} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {runScan} from '../lib/scan-cli.mjs';
import {analyze} from '../lib/engine.mjs';
import {baseline,compareReports} from '../lib/comparison.mjs';
import {reviewSession} from '../lib/review-session.mjs';
import {localProject} from '../lib/project.mjs';
import {dispatch} from '../lib/protocol.mjs';
import {sarif} from '../lib/sarif.mjs';

const risky="const password='fixture-only';";
const r=text=>analyze([{name:'a b.ts',text}]);
async function fixture(t){
 const root=await realpath(await mkdtemp(join(tmpdir(),'zg-checks-')));
 t.after(()=>rm(root,{recursive:true,force:true}));
 return {root,put:(name,text)=>writeFile(join(root,name),text),run:(cmd,...args)=>runScan(cmd,args,root)};
}
test('CLI creates a redacted baseline and verifies the originally requested scope',async t=>{
 const {run,put}=await fixture(t);
 await put('a.ts',risky);
 const initial=await run('baseline','create','a.ts');
 assert.equal(initial.exitCode,0);
 const saved=JSON.stringify(initial.output);
 assert.doesNotMatch(saved,/a\.ts|fixture-only|password/);
 await put('prior.json',saved);
 await put('a.ts','\n\n'+risky);
 const v=await run('verify','prior.json','a.ts');
 assert.equal(v.exitCode,1);assert.equal(v.output.comparison.counts.remaining,1);
 assert.equal((await run('verify','prior.json','a.ts','--new-only')).exitCode,0);
 await put('a.ts','export const x=1;');
 const fixed=await run('verify','prior.json','a.ts');
 assert.equal(fixed.exitCode,0);assert.equal(fixed.output.comparison.counts.noLongerObserved,1);
 await put('a.ts','const options={rejectUnauthorized:false};');
 const changed=await run('scan-project','--compare','prior.json','--new-only','a.ts');
 assert.equal(changed.output.comparison.new[0].id,'APP-001');
 assert.equal(changed.exitCode,1);
 await put('b.ts','');
 const missing=await run('verify','prior.json','b.ts');
 assert.equal(missing.exitCode,2);assert.equal(missing.output.comparison.counts.unverified,1);
 await assert.rejects(run('verify','../prior.json'));
 await assert.rejects(run('baseline','create','--markdown'));
 await assert.rejects(run('scan-project','--new-only'));
 await put('bad.json','{"rows": [null]}');
 await assert.rejects(run('verify','bad.json'));
});
test('duplicate signals, version differences, truncation and project boundaries never imply a fix',()=>{
 const b=baseline(r(risky+'\n'+risky),'root');
 assert.equal(compareReports(b,r(risky),'root').unverified.length,1);
 for(const [before,current,root] of [[b,r(''),'elsewhere'],[{...b,version:'older'},r(''),'root'],[b,r('console.log(email);\n'.repeat(200)),'root'],[b,r('x'.repeat(8193)),'root']]){
  const c=compareReports(before,current,root);
  assert.equal(c.comparable,false);assert.equal(c.noLongerObserved.length,0);assert.equal(c.unverified.length,2);
 }
});
test('ambiguous comparisons stay unverified in the CLI, Markdown and SARIF even with a Windows UTF-8 BOM',async t=>{
 const {run,put}=await fixture(t);
 await put('a.ts',risky+'\n'+risky);
 const before=await run('baseline','create','a.ts');
 await put('before.json','\ufeff'+JSON.stringify(before.output)+'\r\n');
 await put('a.ts',risky);
 for(const flags of [[],['--strict'],['--new-only']]){
  const args=['a.ts','--compare','before.json',...flags];
  const md=await run('scan-project',...args,'--markdown');
  assert.equal(md.exitCode,2);
  assert.match(md.output,/UNVERIFIED/);
  const result=await run('scan-project',...args,'--sarif');
  assert.equal(result.exitCode,2);
  const first=result.output.runs[0];
  assert.equal(first.invocations[0].executionSuccessful,false);
  assert.equal(first.properties.comparison.unverified,1);
  assert.equal(first.results.length,1);
 }
});
test('SARIF preserves distinct locations, redacts content and marks incomplete output',()=>{
 const a=sarif(r(risky+'\n'+risky)),b=sarif(r('\n'+risky+'\n'+risky));
 const [first,second]=a.runs[0].results;
 assert.equal(a.version,'2.1.0');assert.notDeepEqual(first.partialFingerprints,second.partialFingerprints);
 assert.deepEqual(first.partialFingerprints,b.runs[0].results[0].partialFingerprints);
 assert.equal(first.locations[0].physicalLocation.artifactLocation.uri,'a%20b.ts');
 assert.doesNotMatch(JSON.stringify(a),/fixture-only/);
 assert.equal(sarif(r('x'.repeat(8193))).runs[0].invocations[0].executionSuccessful,false);
});
test('MCP comparisons refer back to the priority-sorted findings and preserve the selected reference at capacity',async t=>{
 const {root,put}=await fixture(t);
 const project=await localProject(root);
 const selection={scope:'files',files:['a.ts']};
 await put('a.ts','console.log(email);');
 const {scanId:before}=await project.call('scan_summary',selection);
 await project.call('scan_summary',selection);
 await project.call('scan_summary',selection);
 await put('a.ts','console.log(email);\n'+risky);
 const b=await project.call('verify_fixes',{...selection,before});
 assert.deepEqual(b.comparison.afterIndexes,{new:[0],remaining:[1],unmatched:[]});
 const first=await project.call('get_finding',{scanId:b.scanId,index:0});
 assert.equal(first.finding.severity,'high');
 assert.deepEqual((await project.call('compare_scans',{before,after:b.scanId})).comparison,b.comparison);
 await put('a.ts',risky);
 const c=await project.call('verify_fixes',{...selection,before:b.scanId});
 assert.deepEqual(c.comparison.beforeIndexes,{noLongerObserved:[1],unverified:[]});
 const prior=await project.call('get_finding',{scanId:b.scanId,index:1});
 assert.equal(prior.finding.id,'PRIV-001');
});
test('local review tools preserve every retained observation, expire, and never run on hosted or snapshot-only MCP',async t=>{
 const {root,put}=await fixture(t);
 await put('a.ts',(risky+'\n').repeat(10));
 const project=await localProject(root),other=await localProject(root);
 const rpc=(name,args)=>({jsonrpc:'2.0',id:1,method:'tools/call',params:{name,arguments:args}});
 const call=async(name,args)=>{const reply=await dispatch(rpc(name,args),{coverage:[]},{localProject:project});assert.deepEqual(JSON.parse(reply.result.content[0].text),JSON.parse(JSON.stringify(reply.result.structuredContent)));return reply.result.structuredContent;};
 const selection={scope:'files',files:['a.ts']};
 const a=await call('scan_summary',selection);
 assert.equal(a.total,10);assert.equal(a.nextOffset,8);
 const id=a.scanId;
 assert.equal((await call('scan_summary',{scanId:id,offset:8})).findings.length,2);
 assert.equal((await call('get_finding',{scanId:id,index:9})).finding.line,10);
 await assert.rejects(other.call('get_finding',{scanId:id,index:0}));
 await put('a.ts','');
 const b=await call('verify_fixes',{before:id,...selection});
 assert.equal(b.comparison.counts.noLongerObserved,10);
 assert.deepEqual((await call('compare_scans',{before:id,after:b.scanId})).comparison,b.comparison);
 for(const name of ['scan_summary','get_finding','verify_fixes','compare_scans']){
  for(const snapshot of [null,{}])assert.ok(dispatch(rpc(name,{}),snapshot,{publicScan:true}).error);
  const bad=await dispatch(rpc(name,{path:'private-marker'}),{},{localProject:project});
  assert.ok(bad.error);assert.doesNotMatch(JSON.stringify(bad),/private-marker/);
 }
 await call('scan_summary',selection);await call('scan_summary',selection);
 await assert.rejects(project.call('get_finding',{scanId:id,index:0}),e=>e.reason==='STALE_REVIEW');
 let time=0;
 const review=reviewSession(root,async()=>r(risky),()=>time);
 const {scanId}=await review('scan_summary',selection);
 time=600001;await assert.rejects(review('get_finding',{scanId,index:0}));
 await unlink(join(root,'a.ts'));
});
