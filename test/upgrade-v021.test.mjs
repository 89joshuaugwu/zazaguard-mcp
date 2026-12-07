import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {analyze} from '../lib/engine.mjs';
import {compactProject} from '../lib/compact.mjs';
import {markdownReport} from '../lib/report.mjs';
import {suggestBatches,scanPublic,PUBLIC_LIMITS,PLAN_LIMITS} from '../lib/public-scan.mjs';
import {dispatch,CURRENT,versionKey} from '../lib/protocol.mjs';
import {VERSION} from '../lib/version.mjs';
import worker from '../worker/index.mjs';

const dataClassification='public-or-synthetic';
const file=(name,text)=>({name,text});
const q=(method,params={})=>({jsonrpc:'2.0',id:1,method,params});
const call=(name,arguments_)=>q('tools/call',{name,arguments:arguments_});
const meta={[versionKey]:CURRENT,'io.modelcontextprotocol/clientCapabilities':{}};
const size=s=>Buffer.byteLength(s,'utf8');
const measure=(path,content)=>({path,bytes:size(content),jsonContentBytes:size(JSON.stringify(content))});
const planning=files=>({dataClassification,files});
const scanArgs=files=>({dataClassification,detail:'compact',files});
const wire=files=>JSON.stringify(call('scan_files',scanArgs(files)));
const verification='verifyPayment(reference); ';
const pay=(text)=>analyze([file('payment.ts',verification+text)]).findings;
const buyer=text=>pay(text).find(f=>f.id==='PAY-005');

test('native branding uses actual PNG bytes and preserves server identity across protocol versions',()=>{
 const legacy=dispatch(q('initialize',{protocolVersion:'2025-11-25',clientInfo:{name:'test',version:'1'},capabilities:{}})).result.serverInfo;
 const modern=dispatch(q('server/discover',{_meta:meta})).result._meta['io.modelcontextprotocol/serverInfo'];
 assert.deepEqual(modern,legacy);
 assert.equal(legacy.name,'zazaguard');assert.equal(legacy.version,VERSION);
 assert.equal(legacy.title,'ZazaGuard by BuildWithZaza');assert.equal(legacy.websiteUrl,'https://zazaguard.vercel.app');
 assert.equal(legacy.icons.length,1);
 const icon=legacy.icons[0];assert.equal(icon.mimeType,'image/png');assert.deepEqual(icon.sizes,['96x96']);
 assert.match(icon.src,/^data:image\/png;base64,[A-Za-z0-9+/]+={0,2}$/);
 const png=Buffer.from(icon.src.split(',')[1],'base64');
 assert.equal(png.subarray(0,8).toString('hex'),'89504e470d0a1a0a');
 assert.equal(png.readUInt32BE(16),96);assert.equal(png.readUInt32BE(20),96);
 assert.equal(png.length,1279);
 assert.equal(createHash('sha256').update(png).digest('hex'),'fbb464086e12ee2e73dcc1346e890519b68dfdc6cd755e8ba4dcedc2e715a9f1');
 assert.ok(size(JSON.stringify(legacy))<2500);
 assert.equal(dispatch(q('tools/list')).result.tools.length,4);
 assert.equal(dispatch(q('tools/list'),null,{publicScan:true}).result.tools.length,7);
});
test('stacked payment verification rules group at exact coordinates with individual evidence preserved',()=>{
 const text='function first(){ verifyPayment(reference); const guestCheckout=true; }\nfunction second(){ verifyPayment(reference); }';
 const full=analyze([file('payment.ts',text)]);
 const compact=compactProject(full);
 const ids=['PAY-001','PAY-003','PAY-004','PAY-005'];
 const rows=full.findings.filter(f=>ids.includes(f.id));
 assert.equal(rows.length,8);
 const groups=compact.findings.filter(f=>f.relatedRules.some(id=>ids.includes(id)));
 assert.equal(groups.length,2);assert.notEqual(groups[0].line,groups[1].line);
 for(const g of groups){
  assert.equal(g.occurrences,4);
  assert.equal(g.locations.length,1);
  assert.deepEqual([...g.relatedRules].sort(),ids);
  const original=rows.filter(f=>f.line===g.line);
  assert.deepEqual(g.observations.map(o=>[o.id,o.severity,o.potentialSeverity,o.context,o.column]),original.map(o=>[o.id,o.severity,o.potentialSeverity,o.context,o.column]));
  assert.ok(g.observations.every(o=>compact.ruleIndex[o.id].remediation));
  assert.equal(g.severity,'high');
 }
 const guest=groups.find(g=>g.observations.some(o=>o.id==='PAY-005'&&o.severity==='medium'));
 assert.ok(guest);assert.equal(guest.potentialSeverity,'high');
 assert.equal(compact.occurrenceCount,full.findings.length);
 const md=markdownReport(compact);
 for(const id of ids)assert.ok(md.includes(id));
 assert.match(md,/severity medium/);assert.match(md,/Explicit local guest checkout marker/);
});
test('independent verification and state transitions remain distinct; duplicate location coordinates do not lose rules',()=>{
 const full=analyze([file('firestore.rules','match /messages/{id} {allow create: if true; allow create: if true;}'),file('payment.ts',verification+'const state=await grantRef.get(); await grantSnap.ref.delete();')]);
 const r=compactProject(full);
 const grants=r.findings.filter(f=>f.relatedRules.includes('DB-006'));
 assert.equal(grants.length,2);
 for(const g of grants){assert.equal(g.locations.length,1);assert.equal(g.observations.length,2);assert.equal(g.occurrences,2);}
 assert.ok(r.findings.some(g=>g.relatedRules.includes('PAY-006')&&!g.relatedRules.includes('PAY-005')));
 assert.equal(r.findings.reduce((n,g)=>n+g.occurrences,0),full.findings.length);
});
test('guest context is explicit and never inferred from missing login, comments or request fields',()=>{
 for(const text of ['','const guest=true;','req.body.guestCheckout=true;','const options={guestCheckout:true};','// const guestCheckout=true;','const note="const guestCheckout=true;";','const guestCheckout=otherValue;','const checkoutMode=req.body.mode;']){
  assert.equal(buyer(text)?.severity,'high',text);
 }
 for(const text of ['const guestCheckout=true;','const isGuestCheckout = true;','const checkoutMode="guest";']){
  const f=buyer(text);assert.equal(f?.severity,'medium',text);assert.equal(f.potentialSeverity,'high');
 }
 assert.equal(buyer('const guestCheckout=true; if(p.sessionId!==order.sessionId) throw Error();'),undefined);
 assert.equal(buyer('if(p.customerId!==session.uid) return false;'),undefined);
});
test('buyer comparisons require direct fail-closed mismatch evidence, not telemetry or unrelated conditions',()=>{
 for(const text of ['log(p.sessionId===order.sessionId);','log(ok || p.sessionId!==order.sessionId);','if(flag && p.sessionId!==order.sessionId) throw Error();','if(p.sessionId===order.sessionId) return false;','if(p.sessionId!==order.sessionId) log("mismatch");','if(order.sessionId!==session.sessionId) throw Error();','if(req.body.sessionId!==order.sessionId) throw Error();','if(p.sessionId!==order.sessionId === false) throw Error();','if(wrap(ok || p.sessionId!==order.sessionId)) throw Error();','if(p.sessionId!==order.sessionId + suffix) throw Error();']){
  assert.ok(buyer(text),text);
 }
 for(const text of ['if(p.sessionId!==order.sessionId) throw Error();','if(p.amount!==order.amount || p.sessionId!==order.sessionId) return false;']){
  assert.equal(buyer(text),undefined,text);
 }
 assert.ok(buyer('const checkoutMode="guest"; if(flag && p.sessionId!==order.sessionId) throw Error();'));
});
test('measured JSON string byte lengths include quote and Unicode escape overhead',()=>{
 const content1='const x = "quoted";\n'.repeat(100)+'// \u{1f680}';
 const content2='const y = "\\\\";\r\n'.repeat(100)+'// café';
 const files=[{path:'one.ts',content:content1},{path:'two.ts',content:content2}];
 const p=suggestBatches(planning(files.map(f=>measure(f.path,f.content))));
 assert.equal(p.batches.length,1);
 const b=p.batches[0];assert.equal(b.requestSizeBasis,'supplied-json-string-sizes');
 const ordered=b.files.map(path=>files.find(f=>f.path===path));
 assert.equal(b.estimatedRequestBytes,size(wire(ordered)));
 assert.equal(b.requestHeadroomBytes,PUBLIC_LIMITS.requestBytes-b.estimatedRequestBytes);
 assert.ok(b.requestHeadroomBytes>=PLAN_LIMITS.requestReserveBytes);
 assert.equal(b.rawBytes,size(content1)+size(content2));
});
test('planning splits escaped text when raw bytes alone would fit and skips impossible individual request estimates',()=>{
 const contents=[{path:'a.ts',content:'"'.repeat(6000)},{path:'b.ts',content:'\\'.repeat(6000)}];
 const p=suggestBatches(planning(contents.map(f=>measure(f.path,f.content))));
 assert.equal(p.batches.length,2);
 for(const b of p.batches){
  assert.ok(b.rawBytes<=PUBLIC_LIMITS.totalBytes);assert.ok(b.requestHeadroomBytes>=PLAN_LIMITS.requestReserveBytes);
  assert.equal(b.estimatedRequestBytes,size(wire(contents.filter(f=>b.files.includes(f.path)))));
 }
 const tooLarge=measure('oversized.ts','"'.repeat(8192));
 const skipped=suggestBatches(planning([tooLarge]));
 assert.equal(skipped.plannedPaths,0);assert.match(skipped.skipped[0].reason,/serialized size/);
 // Repeating a policy must not override serialized bounds.
 const a=measure('firestore.rules','"'.repeat(5000)),b=measure('shop.ts','"'.repeat(5000));
 const pair=suggestBatches(planning([a,b]));
 assert.equal(pair.batches.length,2);assert.ok(pair.batches.every(b=>b.requestHeadroomBytes>=PLAN_LIMITS.requestReserveBytes));
 assert.deepEqual(pair.repeatedPaths,[]);
});
test('unmeasured and mixed metadata stay compatible and estimates cannot be mistaken for verified wire limits',()=>{
 const input=planning([{path:'firestore.rules',bytes:4000},{path:'shop.ts',bytes:8000}]);
 const p=suggestBatches(input);assert.equal(p.plannedPaths,2);assert.equal(p.batches[0].requestSizeBasis,'heuristic-includes-unmeasured-content');
 assert.match(p.limitations.join(' '),/heuristic|estimates/);assert.match(p.limitations.join(' '),/actual serialized JSON request/);
 const mixed=suggestBatches(planning([{path:'a.ts',bytes:3,jsonContentBytes:5},{path:'b.ts',bytes:4}]));
 assert.equal(mixed.batches[0].requestSizeBasis,'heuristic-includes-unmeasured-content');
 const empty=suggestBatches(planning([{path:'a.ts',bytes:0,jsonContentBytes:2}]));
 assert.equal(empty.plannedPaths,1);
 for(const jsonContentBytes of [null,0,4,21,4.5,'5',Number.MAX_SAFE_INTEGER]){
  assert.throws(()=>suggestBatches(planning([{path:'a.ts',bytes:3,jsonContentBytes}])));
 }
 assert.throws(()=>suggestBatches(planning([{path:'a.ts',bytes:3,jsonContentBytes:5,content:'abc'}])));
 const tool=dispatch(q('tools/list'),null,{publicScan:true}).result.tools.find(t=>t.name==='suggest_batches');
 assert.ok(tool.inputSchema.properties.files.items.properties.jsonContentBytes);
 assert.deepEqual(tool.inputSchema.properties.files.items.required,['path','bytes']);
});
test('real Worker cap still rejects an oversized escaped wire request despite valid raw source bytes',async()=>{
 const content='"'.repeat(8192),args=scanArgs([{path:'x.ts',content}]);
 assert.ok(size(content)<=PUBLIC_LIMITS.fileBytes);assert.ok(size(JSON.stringify(call('scan_files',args)))>PUBLIC_LIMITS.requestBytes);
 const origin='https://guard.example',env={PUBLIC_MCP:'on',PUBLIC_SCAN:'on',MCP_ORIGIN:origin,RATE_LIMITER:{limit:async()=>({success:true})}};
 const post=body=>worker.fetch(new Request(origin+'/mcp',{method:'POST',headers:{Accept:'application/json, text/event-stream','Content-Type':'application/json'},body}),env);
 assert.equal((await post(JSON.stringify(call('scan_files',args)))).status,413);
 const r=await post(JSON.stringify(call('suggest_batches',planning([measure('x.ts',content)]))));
 assert.equal(r.status,200);assert.equal(JSON.parse((await r.json()).result.content[0].text).plannedPaths,0);
});
test('hosted full and compact payment reports retain parity and original rule evidence',()=>{
 const args={dataClassification,files:[{path:'payment.ts',content:verification+'const checkoutMode="guest";'}]};
 const full=scanPublic(args),compact=scanPublic({...args,detail:'compact'});
 assert.equal(full.schemaVersion,1);assert.equal(compact.schemaVersion,2);
 assert.equal(full.occurrenceCount,compact.occurrenceCount);assert.equal(full.issueCount,compact.issueCount);
 assert.deepEqual(full.coverage,compact.coverage);assert.equal(full.evidenceTruncated,false);
 assert.deepEqual(compact.findings.flatMap(f=>f.observations.map(o=>o.id)).sort(),full.findings.map(f=>f.id).sort());
});
