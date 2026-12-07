import test from 'node:test';
import assert from 'node:assert/strict';
import {analyze} from '../lib/engine.mjs';
import {suggestBatches} from '../lib/public-scan.mjs';
import {audit} from '../lib/audit.mjs';
const alerts=(name,text)=>analyze([{name,text}]).findings.map(f=>f.id);
const plan=files=>suggestBatches({dataClassification:'public-or-synthetic',files});
test('oversized manifest still identifies a workspace and unrelated policies do not attract product paths',()=>{
 const files=['firestore.rules','shop.ts','nested/package.json','nested/shop.ts'].map(path=>({path,bytes:path.endsWith('.json')?9000:8}));
 const {batches}=plan(files);
 assert.ok(batches.some(b=>b.files.includes('nested/shop.ts')));
 assert.ok(batches.every(b=>!b.files.includes('nested/shop.ts')||!b.files.includes('firestore.rules')));
 assert.equal(plan([{path:'a/firestore.rules',bytes:20},{path:'b/shop.ts',bytes:30}]).batches.length,2);
});
test('write includes anonymous creation for messages',()=>{
 assert.ok(alerts('firestore.rules','match /messages/{id} { allow write: if true; }').includes('DB-006'));
 assert.ok(!alerts('firestore.rules','match /messages/{id} { allow update: if true; }').includes('DB-006'));
});
test('admin telemetry is not a deny guard',()=>{
 const gate='if(user.email !== process.env.ADMIN_EMAIL) return forbidden();';
 assert.ok(alerts('admin.ts','log(!process.env.ADMIN_EMAIL || stale); '+gate).includes('AUTH-006'));
});
test('logged comparisons or comparisons before provider verification cannot establish payment binding',()=>{
 for(const text of ['verifyPayment(ref); log(p.sessionId === order.sessionId);','if(p.sessionId!==order.sessionId) throw Error(); verifyPayment(ref);'])
 assert.ok(alerts('payment.ts',text).includes('PAY-005'));
});
test('different protected fields do not become related locations',()=>{
 const files=[['firestore.rules','match /products/{id} { allow read: if true; }'],['x.ts','product.fileUrl'],['y.ts','product.downloadUrl']].map(([name,text])=>({name,text}));
 const findings=analyze(files).findings.filter(f=>f.id==='DB-007');
 assert.equal(findings.length,2);assert.ok(findings.every(f=>f.related.every(r=>!r.field||r.field===f.field)));
});
test('invalid withdrawn marker cannot silently remove a supplied advisory',()=>{
 for(const withdrawn of [true,{},'invalid'])assert.throws(()=>audit({lockfileVersion:3,packages:{}},{id:'TEST-01',withdrawn,affected:[]}),/withdrawal/);
});
test('malformed registry version cannot terminate the scan or enter a report as a structured value',()=>{
 for(const version of [{toString:3},['1.0.0']]){
 const pkg={hasInstallScript:true,version,resolved:'https://registry.npmjs.org/demo/-/demo-1.0.0.tgz'};
 const r=analyze([{name:'package-lock.json',text:JSON.stringify({lockfileVersion:3,packages:{'node_modules/demo':pkg}})}]);
 const marker=r.findings.find(f=>f.id==='DEP-003');assert.ok(marker);assert.equal(marker.version,undefined);
 }
});
test('Markdown retains compact algorithm, field and operation evidence',async()=>{
 const {markdownReport}=await import('../lib/report.mjs');const {compactProject}=await import('../lib/compact.mjs');
 const full=analyze([{name:'crypto.ts',text:'X25519'},{name:'firestore.rules',text:'match /products/{id} { allow get: if true; }'},{name:'shop.ts',text:'product.fileUrl'}]);
 const md=markdownReport(compactProject(full));
 for(const evidence of ['Algorithm: X25519','Field: fileUrl','Operations: get'])assert.ok(md.includes(evidence));
});
