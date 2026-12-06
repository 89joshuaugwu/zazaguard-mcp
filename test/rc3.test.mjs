import assert from 'node:assert/strict';
import {test} from 'node:test';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {analyze} from '../lib/engine.mjs';
import {localProject,discoverProject,scanProject} from '../lib/project.mjs';
import {readSelected} from '../lib/files.mjs';
import {config} from '../lib/install.mjs';
import {lookup} from '../lib/online.mjs';
import {projectDiagnostics} from '../lib/doctor.mjs';
const example=JSON.parse(await fs.readFile(new URL('../examples/rc3-storefront.json',import.meta.url)));
const ids=(name,text)=>analyze([{name,text}]).findings.map(f=>f.id);

test('storefront benchmark reports amount, policy, client and grant evidence independently',()=>{
 const {findings}=analyze(example.files);
 assert.deepEqual(findings.filter(f=>f.id==='DB-001').map(f=>[f.collection,f.line]),[['catalog',1],['products',2],['messages',3]]);
 const links=findings.filter(f=>f.id==='DB-007');
 assert.deepEqual(links.map(f=>f.file),['client/shop.ts','admin/product-form.ts']);
 for(const f of links){
  assert.ok(f.related.some(p=>p.file==='firestore.rules'&&p.line===2));
  assert.ok(f.related.some(p=>p.file==='client/shop.ts'&&p.line===1));
 }
 assert.deepEqual(findings.filter(f=>f.id.startsWith('PAY')).map(f=>f.id).sort(),['PAY-001','PAY-004','PAY-005','PAY-006']);
 for(const id of ['ABUSE-002','AUTH-006','DB-006'])assert.ok(findings.some(f=>f.id===id));
});
test('protected policy, unrelated file fields and sibling package roots do not correlate',()=>{
 const f=(name,text)=>({name,text});
 const rules=f('store/firestore.rules','match /products/{id} { allow read: if true; }');
 const files=[rules,f('store/package.json','{}'),f('other/package.json','{}'),f('other/shop.ts','product.fileUrl'),f('store/profile.ts','user.fileUrl; // product.fileUrl')];
 assert.ok(!analyze(files).findings.some(f=>f.id==='DB-007'));
});
test('payment verification over provider fetch recognizes amount conversion and literal currency',()=>{
 const text="const payment = await fetch('https://api.paystack.co/transaction/verify/demo'); if(amount !== Math.round(product.price * 100) || payment.currency !== 'NGN') return false;";
 const result=ids('api/paystack/verify/route.ts',text);
 assert.ok(result.includes('PAY-005'));assert.ok(!result.includes('PAY-003')&&!result.includes('PAY-004'));
});
test('mentions, comments and unrelated helpers do not count as payment validation',()=>{
 const result=ids('payment.ts',"function check(){ verifyPayment(reference); log(amount,currency,buyerId); /* upsert(); */ }\nfunction other(){return payment.amount === order.amount;}");
 for(const id of ['PAY-001','PAY-003','PAY-004','PAY-005'])assert.ok(result.includes(id));
});
test('qualified atomic reference creation and bound payment fields',()=>{
 const result=ids('payment.ts','verifyPayment(reference); if(p.amount!==order.amount || p.currency!==order.currency || p.customerId!==session.uid) return false; orders.doc(reference).create(record);');
 assert.deepEqual(result.filter(id=>id.startsWith('PAY')),[]);
});
test('digest comparisons are per occurrence, safe comparisons in another function do not suppress them',()=>{
 const result=ids('access-code/verify.ts','hash(String(code)) !== record.data()?.codeHash; storedDigest === computedDigest; timingSafeEqual(a,b);');
 assert.equal(result.filter(id=>id==='ABUSE-002').length,2);
 assert.ok(!ids('access.ts','storedHash.length === computedHash.length;').includes('ABUSE-002'));
});
test('admin configuration guard and transactional grant handling',()=>{
 assert.ok(ids('admin.ts','if (u.email !== process.env.NEXT_PUBLIC_ADMIN_EMAIL) return Response.json({}, {status:403});').includes('AUTH-006'));
 assert.ok(!ids('admin.ts','if (!process.env.ADMIN_EMAIL) throw Error(); if (u.email !== process.env.ADMIN_EMAIL) return forbidden();').includes('AUTH-006'));
 const result=ids('payment.ts',"const g=await grantRef.get(); await grantSnap.ref.delete(); db.collection('orders').add(entry);");
 assert.equal(result.filter(id=>id==='PAY-006').length,2);
 assert.ok(!ids('payment.ts','await runTransaction(db,async tx=>{ await tx.get(grantRef); tx.delete(grantRef); tx.set(orderRef,record); });').includes('PAY-006'));
});
test('Codex literal MCP tables and Claude local permissions redact values',()=>{
 const name='.codex/config.toml',text="[mcp_servers.'demo']\ncommand='npx'\nargs=['--yes','demo@latest'] # comment\n[mcp_servers.demo.env]\nAPI_KEY='fixture-value'";
 const result=analyze([{name,text}]);
 assert.deepEqual(result.findings.map(f=>f.id),['MCP-002','MCP-004']);
 assert.ok(!JSON.stringify(result).includes('fixture-value'));
 assert.deepEqual(ids(name,"[mcp_servers.demo]\ncommand='npx'\nargs=['demo@1.2.3']"),[]);
 assert.ok(analyze([{name,text:'[mcp_servers.x]\nargs=[\n"pkg"\n]'}]).skipped.length);
 assert.deepEqual(ids('.claude/settings.local.json','{"permissions":{"allow":["Bash(*)"]}}'),['AI-002']);
 assert.deepEqual(ids('.claude/settings.local.json','{"permissions":{"allow":["Bash(npm test)"]}}'),[]);
});
async function fixture(t){
 const root=await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(),'zg-rc3-')));
 t.after(()=>fs.rm(root,{recursive:true,force:true}));return root;
}
test('a replaced root invalidates a previously authorized server',async t=>{
 const root=await fixture(t),moved=root+'-old',server=await localProject(root);
 await fs.rename(root,moved);t.after(()=>fs.rm(moved,{recursive:true,force:true}));await fs.mkdir(root);
 await assert.rejects(server.call('discover_project',{}));await assert.rejects(server.call('scan_project',{scope:'project'}));
});
test('unreadable root ignore requires file selection and rejects override arguments',async t=>{
 const root=await fixture(t);await fs.mkdir(path.join(root,'.gitignore'));await fs.writeFile(path.join(root,'ok.ts'),'const ok=true');
 assert.equal((await discoverProject(root)).requiresSelection,true);
 await assert.rejects(scanProject(root,{scope:'project'}));
 await assert.rejects(scanProject(root,{scope:'files',root,files:['ok.ts']}));
 assert.equal((await scanProject(root,{scope:'files',files:['ok.ts']})).scannedFiles,1);
 for(const n of ['keys/service-account.json','secrets.json','.codex/auth.json','private.key'])await assert.rejects(readSelected(root,[n]));
 await assert.rejects(config('codex',root,['--project-scan']));
});
test('byte accounting includes BOMs and invalid UTF-8',async t=>{
 const root=await fixture(t);
 await fs.writeFile(path.join(root,'a.ts'),Buffer.from([239,187,191,65]));await fs.writeFile(path.join(root,'b.ts'),Buffer.from([255,255,255]));
 const r=await scanProject(root,{scope:'project'});assert.equal(r.bytesRead,7);assert.equal(r.scannedFiles,1);assert.equal(r.selectionStatus,'partial');
});
test('installer diagnostics distinguish configured snapshot from connected state',async t=>{
 const root=await fixture(t);await fs.mkdir(path.join(root,'.codex'));
 await fs.writeFile(path.join(root,'.codex/config.toml'),await config('codex',root,['one.ts'],{projectScan:true}));
 const d=await projectDiagnostics(root);
 assert.deepEqual(d.launchers[1],{file:'.codex/config.toml',status:'configured',rootMatches:true,projectScan:true,configuredSnapshotFiles:1});
});
test('dependency install markers are reported, malformed online results are incomplete',async()=>{
 assert.ok(ids('package-lock.json','{"lockfileVersion":3,"packages":{"node_modules/a":{"hasInstallScript":true}}}').includes('DEP-003'));
 const lock={lockfileVersion:3,packages:{'node_modules/a':{version:'1.0.0',resolved:'https://registry.npmjs.org/a/-/a-1.0.0.tgz'}}};
 const r=await lookup(lock,true,async()=>Response.json({results:[{vulns:[{id:'invalid id'}]}]}));
 assert.equal(r.checked,0);assert.ok(r.skipped.length);
});
test('bounded occurrences retain distinct columns and report overflow',()=>{
 const policy='match /products/{sku} { '+('allow read: if true; '.repeat(180))+'}';
 const r=analyze([{name:'firestore.rules',text:policy}]);
 assert.equal(r.findings.length,160);assert.equal(new Set(r.findings.map(f=>f.column)).size,160);
 assert.ok(r.skipped.some(s=>s.reason.includes('limit')));
});
test('both project methods remain inaccessible through the public HTTP adapter',async()=>{
 const {default:worker}=await import('../worker/index.mjs');
 for(const name of ['discover_project','scan_project']){
  const req=new Request('https://guard.example/mcp',{method:'POST',headers:{'content-type':'application/json',accept:'application/json, text/event-stream'},body:JSON.stringify({jsonrpc:'2.0',id:1,method:'tools/call',params:{name,arguments:{}}})});
  const r=await worker.fetch(req,{MCP_ORIGIN:'https://guard.example',PUBLIC_MCP:'on',PUBLIC_SCAN:'on',RATE_LIMITER:{limit:async()=>({success:true})}});
  assert.equal((await r.json()).error.code,-32602);
 }
});
test('an edited managed launcher with an added BOM is preserved',async t=>{
 const {manage}=await import('../lib/install.mjs');
 const root=await fixture(t);
 await manage('setup','claude-code',root);
 const target=path.join(root,'.mcp.json');
 await fs.writeFile(target,'\uFEFF'+await fs.readFile(target,'utf8'));
 await assert.rejects(manage('uninstall','claude-code',root),/Edited configuration preserved/);
});
test('long or line-heavy source is omitted from coverage and correlation',()=>{
 const policy={name:'firestore.rules',text:'match /products/{id} { allow get: if true; }'};
 for(const text of ['x'.repeat(8193)+'\nproduct.fileUrl','\n'.repeat(50000)+'product.fileUrl']){
  const r=analyze([policy,{name:'shop.ts',text}]);
  assert.deepEqual(r.coverage.map(c=>c.file),['firestore.rules']);
  assert.ok(!r.findings.some(f=>f.id==='DB-007'));
  assert.ok(r.skipped.some(s=>s.file==='shop.ts'&&s.reason.includes('budget')));
 }
 assert.equal(analyze([{name:'a.ts',text:'x'.repeat(8192)}]).coverage.length,1);
});
