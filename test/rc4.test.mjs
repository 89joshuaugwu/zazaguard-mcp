import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,writeFile,rm,realpath} from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import {analyze} from '../lib/engine.mjs';
import {compactProject} from '../lib/compact.mjs';
import {localProject} from '../lib/project.mjs';
const file=(name,text)=>({name,text});
const policy=file('firestore.rules','match /products/{id} {allow read: if true;}');
test('compact groups repeated policy and field evidence while retaining distinct fields and independent grants',()=>{
 const r=compactProject(analyze([policy,file('shop.ts','product.fileUrl; product.downloadUrl; product.fileUrl;')]));
 const groups=r.findings.filter(f=>f.id==='DB-007');
 assert.deepEqual(groups.map(g=>g.occurrences),[2,1]);assert.equal(groups[0].locations.length,2);
 const independent=compactProject(analyze([file('a/firestore.rules',policy.text),file('b/firestore.rules',policy.text),file('a/shop.ts','product.fileUrl'),file('b/shop.ts','product.fileUrl')]));
 assert.equal(independent.findings.filter(f=>f.id==='DB-007').length,2);
});
test('Firebase read and create contexts and UI gates',()=>{
 const input=file('firestore.rules','match /profile/{id} {allow read: if true; allow write: if true;}');
 const findings=analyze([input]).findings;
 assert.deepEqual(findings.map(f=>[f.verbs,f.severity]),[[['read'],'medium'],[['write'],'high']]);
 const gate='if(user.email !== process.env.ADMIN_EMAIL) return forbidden();';
 const r=analyze([file('panel.tsx',"'use client';\n"+gate),file('api/admin.ts',gate)]);
 assert.deepEqual(r.findings.filter(f=>f.id==='AUTH-006').map(f=>f.severity),['low','medium']);
 assert.ok(analyze([file('admin.ts','const unrelated=user.email_verified; '+gate)]).findings.some(f=>f.id==='AUTH-001'));
});
test('guest checkout requires a trusted session comparison independently of currency',()=>{
 const r=text=>analyze([file('payment.ts','verifyPayment(reference); '+text)]).findings.map(f=>f.id);
 assert.ok(r('const guest=true;').includes('PAY-005'));assert.ok(!r('if(p.sessionId!==order.sessionId) throw Error();').includes('PAY-005'));
 assert.ok(r('if(p.sessionId!==order.sessionId) throw Error();').includes('PAY-004'));
});
test('broad scan omits configs; explicit scan redacts; independent coverage axes',async t=>{
 const root=await realpath(await mkdtemp(path.join(os.tmpdir(),'zgrc4-')));t.after(()=>rm(root,{recursive:true,force:true}));
 const api=await localProject(root);
 await writeFile(path.join(root,'.mcp.json'),'{"mcpServers":{"a":{"env":{"API_KEY":"private-test-marker"}}}}');
 await writeFile(path.join(root,'package-lock.json'),'{"lockfileVersion":3,"packages":{}}');
 const broad=await api.call('scan_project',{scope:'project'});
 assert.equal(broad.readFiles,1);assert.equal(broad.explicitOnlyOmitted,1);assert.equal(broad.fileCoverage,'complete');assert.equal(broad.checkCoverage,'partial');
 const selected=await api.call('scan_project',{scope:'files',files:['.mcp.json'],detail:'full'});
 assert.equal(selected.findings[0].id,'MCP-004');assert.ok(!JSON.stringify(selected).includes('private-test-marker'));
 await writeFile(path.join(root,'firestore.rules'),'allow read: if true;\n'.repeat(180));
 assert.equal((await api.call('scan_project',{scope:'files',files:['firestore.rules']})).evidenceTruncated,true);
});

test('isolated directory helper pins identity and rejects stale authorization',async t=>{
 const {execFileSync}=await import('node:child_process');
 const {fileURLToPath}=await import('node:url');
 const {authorizeRoot}=await import('../lib/files.mjs');
 const root=await realpath(await mkdtemp(path.join(os.tmpdir(),'zg-helper-')));
 t.after(()=>rm(root,{recursive:true,force:true}));
 await writeFile(path.join(root,'fixture.ts'),'export const ok=true;');
 const auth=await authorizeRoot(root);
 const run=ino=>execFileSync(process.execPath,[fileURLToPath(new URL('../lib/discovery-helper.mjs',import.meta.url)),root,String(auth.dev),String(ino),String(auth.birth)],{encoding:'utf8'});
 assert.deepEqual(JSON.parse(run(auth.ino)).files,['fixture.ts']);
 assert.throws(()=>run(auth.ino+1n));
});
