import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,writeFile,mkdir,rm,realpath,readFile} from 'node:fs/promises';
import {execFileSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import path from 'node:path';
import os from 'node:os';
import {analyze,rules} from '../lib/engine.mjs';
import {compactProject} from '../lib/compact.mjs';
import {scanPublic,suggestBatches,PUBLIC_LIMITS,PLAN_LIMITS} from '../lib/public-scan.mjs';
import {dispatch} from '../lib/protocol.mjs';
import {markdownReport} from '../lib/report.mjs';
import {scanProject,localProject} from '../lib/project.mjs';
import {VERSION} from '../lib/version.mjs';
import worker from '../worker/index.mjs';
const file=(name,text)=>({name,text});
const metadata=files=>({dataClassification:'public-or-synthetic',files});
const source=files=>metadata(files.map(f=>({path:f.name,content:f.text})));
const q=(name,arguments_)=>({jsonrpc:'2.0',id:1,method:'tools/call',params:{name,arguments:arguments_}});
const cli=fileURLToPath(new URL('../bin/zazaguard.mjs',import.meta.url));
const grant=file('firestore.rules','match /messages/{id} {allow create: if true; allow create: if true; allow read: if true;}');
const fixture=(t,prefix='zg-upgrade-')=>mkdtemp(path.join(os.tmpdir(),prefix)).then(async root=>{root=await realpath(root);t.after(()=>rm(root,{recursive:true,force:true}));return root;});

test('package, lock, CLI, protocol and site export share candidate version',async()=>{
 const manifest=JSON.parse(await readFile(new URL('../package.json',import.meta.url),'utf8'));
 const lock=JSON.parse(await readFile(new URL('../package-lock.json',import.meta.url),'utf8'));
 assert.equal(manifest.version,VERSION);assert.equal(lock.version,VERSION);assert.equal(lock.packages[''].version,VERSION);
 assert.equal(execFileSync(process.execPath,[cli,'--version'],{encoding:'utf8'}).trim(),VERSION);
 const caps=JSON.parse(dispatch(q('get_capabilities',{}),null,{publicScan:true}).result.content[0].text);
 assert.equal(caps.version,VERSION);assert.equal(caps.ruleCount,55);
 assert.deepEqual(caps.publicScanReportModes,['compact','full']);assert.equal(caps.defaultPublicScanDetail,'full');
 assert.equal(caps.publicBatchPlanning.paths,PLAN_LIMITS.paths);
 assert.equal(JSON.parse(execFileSync(process.execPath,[fileURLToPath(new URL('../scripts/export-site-data.mjs',import.meta.url))],{encoding:'utf8'})).version,VERSION);
});
test('message grouping preserves independent grants, rule IDs, columns and original full rows',()=>{
 const full=analyze([grant]),r=compactProject(full);
 const messageGroups=r.findings.filter(f=>f.relatedRules.includes('DB-006'));
 assert.equal(messageGroups.length,2);assert.notEqual(messageGroups[0].column,messageGroups[1].column);
 for(const g of messageGroups){assert.deepEqual(g.relatedRules.sort(),['DB-001','DB-006']);assert.equal(g.occurrences,2);assert.equal(g.observations.length,2);}
 assert.equal(full.findings.filter(f=>f.id==='DB-006').length,2);
 assert.equal(r.occurrenceCount,full.findings.length);assert.equal(r.issueCount,3);
 assert.equal(r.findings.reduce((n,g)=>n+g.occurrences,0),full.findings.length);
 assert.match(markdownReport(r),/Related rule DB-006:/);
});
test('payment writes group only by shared state-read coordinate; independent reads stay separate',()=>{
 const full=analyze([file('payment.ts',"const g=await grantRef.get(); await grantSnap.ref.delete(); db.collection('orders').add(entry); const next=await grantRef.get(); await grantSnap.ref.delete();")]);
 const rows=full.findings.filter(f=>f.id==='PAY-006'),r=compactProject(full).findings.filter(f=>f.id==='PAY-006');
 assert.equal(rows.length,3);assert.equal(r.length,2);assert.deepEqual(r.map(g=>g.occurrences),[2,1]);
 assert.notEqual(r[0].stateRead.column,r[1].stateRead.column);assert.equal(r[0].observations.length,2);
});
test('product group references preserve per-occurrence associations',()=>{
 const full=analyze([file('firestore.rules','match /products/{id} {allow read: if true;}'),file('shop.ts','product.fileUrl; product.fileUrl;')]);
 const group=compactProject(full).findings.find(f=>f.id==='DB-007');
 assert.ok(group);assert.equal(group.occurrences,2);
 const originals=full.findings.filter(f=>f.id==='DB-007');
 for(const [i,obs] of group.observations.entries())assert.deepEqual(obs.relatedIndexes.map(j=>group.related[j]),originals[i].related);
});
test('severity retains high potential impact and differentiates explicit versus conditional authorization',()=>{
 const r=analyze([file('firestore.rules','match /projects/{id} {allow read: if true; allow write: if true;}'),file('api/admin.ts','if(user.email !== process.env.ADMIN_EMAIL) return forbidden();'),file('api/explicit.ts','function isAdmin(){ return !process.env.ADMIN_EMAIL || user.email === process.env.ADMIN_EMAIL; }')]);
 const read=r.findings.find(f=>f.id==='DB-001'&&f.verbs.includes('read'));
 assert.equal(read.severity,'medium');assert.equal(read.potentialSeverity,'high');assert.match(read.context,/name only/);
 assert.equal(r.findings.find(f=>f.id==='DB-001'&&f.verbs.includes('write')).severity,'high');
 const conditional=r.findings.find(f=>f.id==='AUTH-006'&&f.file==='api/admin.ts');
 assert.equal(conditional.severity,'medium');assert.equal(conditional.potentialSeverity,'high');assert.match(conditional.context,/both undefined/);
 assert.equal(r.findings.find(f=>f.id==='AUTH-006'&&f.file==='api/explicit.ts').severity,'high');
 assert.ok(rules.find(f=>f.id==='AUTH-006').falsePositiveNotes);
});
test('guest marker is contextual, not an authorization exemption',()=>{
 const buyer=tail=>analyze([file('payment.ts','verifyPayment(reference); '+tail)]).findings.find(f=>f.id==='PAY-005');
 assert.equal(buyer('const guestCheckout=true;').severity,'medium');
 assert.equal(buyer('const guestCheckout=true;').potentialSeverity,'high');
 assert.equal(buyer('// guestCheckout=true;').severity,'high');
 assert.equal(buyer('const guest=true;').severity,'high');
 assert.equal(buyer('const guestCheckout=true; if(p.sessionId!==order.sessionId) throw Error();'),undefined);
});
test('hosted report modes preserve coverage and full default; reject malformed detail',()=>{
 const args=source([grant,file('notes.pdf','not scanned')]),full=scanPublic(args),compact=scanPublic({...args,detail:'compact'});
 assert.equal(full.schemaVersion,1);assert.equal(full.detail,'full');assert.equal(compact.schemaVersion,2);
 assert.equal(full.occurrenceCount,full.findings.length);assert.equal(compact.occurrenceCount,full.occurrenceCount);
 assert.equal(full.issueCount,compact.findings.length);assert.deepEqual(compact.coverage,full.coverage);
 assert.equal(compact.selectedFiles,2);assert.equal(compact.scannedFiles,1);assert.equal(compact.skippedFiles,1);assert.equal(compact.fileCoverage,'partial');
 for(const detail of [null,0,'wrong',{}])assert.throws(()=>scanPublic({...args,detail}));
 const many=scanPublic(source([file('firestore.rules','allow read: if true;\n'.repeat(100))]));
 assert.equal(many.findings.length,PUBLIC_LIMITS.findings);assert.equal(many.evidenceTruncated,true);
});
test('batch planner respects all raw budgets and repeats policy only when useful',()=>{
 const input=metadata([{path:'firestore.rules',bytes:4096},{path:'src/productForm.ts',bytes:8192},{path:'src/shop.ts',bytes:8192},{path:'docs/note.md',bytes:40},{path:'backup-2026/shop.ts',bytes:1},{path:'big.ts',bytes:8193}]);
 const r=suggestBatches(input);
 assert.equal(r.selectedPaths,6);assert.equal(r.plannedPaths,3);assert.equal(r.skipped.length,3);
 assert.deepEqual(r.repeatedPaths,['firestore.rules']);assert.equal(r.batches.length,2);
 for(const b of r.batches){assert.ok(b.files.length<=PUBLIC_LIMITS.files);assert.ok(b.rawBytes<=PUBLIC_LIMITS.totalBytes);assert.equal(b.rawBytes,b.files.reduce((n,p)=>n+input.files.find(f=>f.path===p).bytes,0));}
 assert.deepEqual(suggestBatches(metadata([...input.files].reverse())).batches,r.batches);
 assert.match(r.limitations.join(' '),/serialized JSON/);
});
test('planner never mixes known sibling workspaces or accepts sensitive or unclassified metadata',()=>{
 const args=metadata(['a/package.json','a/firestore.rules','a/shop.ts','b/package.json','b/firestore.rules','b/shop.ts'].map(path=>({path,bytes:500})));
 const plan=suggestBatches(args);
 assert.equal(plan.batches.length,2);
 assert.ok(plan.batches.every(b=>new Set(b.files.map(p=>p.split('/')[0])).size===1));
 const marker='ghp_'+'Z'.repeat(36);
 for(const bad of [{...args,dataClassification:'private'},{...args,extra:true},metadata([]),metadata([{path:'../x.ts',bytes:1}]),metadata([{path:'C:/x.ts',bytes:1}]),metadata([{path:'.codex/auth.json',bytes:1}]),metadata([{path:'src/credentials.ts',bytes:1}]),metadata([{path:marker+'.ts',bytes:1}]),metadata([{path:'a.ts',bytes:1,content:'not accepted'}]),metadata([{path:'a.ts',bytes:-1}]),metadata([{path:'a.ts',bytes:1.2}]),metadata([{path:'a.ts',bytes:1},{path:'A.ts',bytes:2}]),metadata(Array.from({length:49},(_,i)=>({path:i+'.ts',bytes:1})))]){
  assert.throws(()=>suggestBatches(bad));const error=dispatch(q('suggest_batches',bad),null,{publicScan:true});assert.ok(error.error);assert.ok(!JSON.stringify(error).includes(marker));
 }
 assert.throws(()=>scanPublic(source([file('.docker/config.json','{}')])));
});
test('planner availability follows public-scan feature gate, never local snapshot or disabled Worker',async()=>{
 const args=metadata([{path:'firestore.rules',bytes:24},{path:'shop.ts',bytes:20}]);
 assert.ok(dispatch(q('suggest_batches',args)).error);assert.ok(dispatch(q('suggest_batches',args),{findings:[],coverage:[],skipped:[]},{publicScan:true}).error);
 assert.ok(dispatch(q('suggest_batches',args),null,{publicScan:true}).result);
 const origin='https://guard.example',env={PUBLIC_MCP:'on',MCP_ORIGIN:origin,RATE_LIMITER:{limit:async()=>({success:true})}};
 const req=()=>new Request(origin+'/mcp',{method:'POST',headers:{Accept:'application/json, text/event-stream','Content-Type':'application/json'},body:JSON.stringify(q('suggest_batches',args))});
 assert.ok((await (await worker.fetch(req(),env)).json()).error);
 const r=await worker.fetch(req(),{...env,PUBLIC_SCAN:'on'});assert.equal(r.headers.get('cache-control'),'no-store');assert.ok((await r.json()).result);
});
test('CLI whole-project alias, compact markdown, offline planner and explicit advisory input',async t=>{
 const root=await fixture(t);
 await writeFile(path.join(root,'firestore.rules'),grant.text);
 await writeFile(path.join(root,'package-lock.json'),JSON.stringify({lockfileVersion:3,packages:{'node_modules/demo':{version:'1.0.0'}}}));
 const records=[{id:'TEST-001',affected:[{package:{ecosystem:'npm',name:'demo'},versions:['1.0.0']}]}];
 await writeFile(path.join(root,'advisories.json'),JSON.stringify(records));
 await writeFile(path.join(root,'manifest.json'),JSON.stringify(metadata([{path:'firestore.rules',bytes:Buffer.byteLength(grant.text)}])));
 const run=(...args)=>execFileSync(process.execPath,[cli,...args],{cwd:root,encoding:'utf8'});
 const a=JSON.parse(run('scan','.'));assert.ok(a.findings.some(f=>f.id==='DB-006'));assert.equal(a.dependencyAudit,undefined);
 const b=JSON.parse(run('scan','--compact','.'));assert.ok(b.findings.some(f=>f.relatedRules.includes('DB-006')));
 assert.match(run('scan','--markdown','--compact','.'),/Related rule DB-006:/);
 assert.equal(JSON.parse(run('plan-hosted','manifest.json')).plannedPaths,1);
 const audited=JSON.parse(run('scan-project','--osv','advisories.json'));
 assert.equal(audited.dependencyAudit.auditedLocks,1);assert.equal(audited.dependencyAudit.findings[0].advisory,'TEST-001');
 assert.match(run('scan-project','--markdown','--osv','advisories.json'),/Offline dependency audit/);
 const local=await localProject(root);
 await assert.rejects(local.call('scan_project',{scope:'project',osvPath:'advisories.json'}));
 await assert.rejects(scanProject(root,{scope:'project'},undefined,{osvPath:'../advisories.json'}));
 await writeFile(path.join(root,'invalid.json'),'not JSON');
 await assert.rejects(scanProject(root,{scope:'project'},undefined,{osvPath:'invalid.json'}));
});
test('optional project advisory work is bounded, selection-specific and independent of static findings',async t=>{
 const root=await fixture(t);
 await writeFile(path.join(root,'advisories.json'),JSON.stringify([{id:'TEST-001',affected:[{package:{ecosystem:'npm',name:'demo'},versions:['1.0.0']}]}]));
 const names=[];
 for(let i=0;i<9;i++){const dir='app'+i;await mkdir(path.join(root,dir));const name=dir+'/package-lock.json';await writeFile(path.join(root,name),JSON.stringify({lockfileVersion:3,packages:{'node_modules/demo':{version:'1.0.0'}}}));names.push(name);}
 const r=await scanProject(root,{scope:'files',files:names},undefined,{osvPath:'advisories.json'});
 assert.equal(r.dependencyAudit.selectedLocks,9);assert.equal(r.dependencyAudit.auditedLocks,8);assert.equal(r.dependencyAudit.findings.length,8);assert.equal(r.dependencyAudit.skipped.length,1);
 assert.ok(!r.findings.some(f=>f.id==='DEP-002'));assert.equal(r.scannedFiles,9);
 const selected=await scanProject(root,{scope:'files',files:[names[0]]},undefined,{osvPath:'advisories.json'});
 assert.equal(selected.dependencyAudit.selectedLocks,1);assert.equal(selected.dependencyAudit.findings[0].file,names[0]);
});
