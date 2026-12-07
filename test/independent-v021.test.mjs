import test from 'node:test';
import assert from 'node:assert/strict';
import {scanPublic,suggestBatches,PUBLIC_LIMITS} from '../lib/public-scan.mjs';
import {markdownReport} from '../lib/report.mjs';
import {dispatch,versions,CURRENT,versionKey} from '../lib/protocol.mjs';
import {SERVER_INFO} from '../lib/branding.mjs';
import worker from '../worker/index.mjs';

const classification={dataClassification:'public-or-synthetic'};
const report=(content,detail='full')=>scanPublic({...classification,detail,files:[{path:'payment.ts',content}]});
const buyer=code=>report(code).findings.find(f=>f.id==='PAY-005');
const guard='if(p.sessionId!==order.sessionId) ';
const verify='verifyPayment(reference); ';

test('each provider verification retains its own location and original observations',()=>{
 const code='const p=await verifyPayment(reference); '+guard+'return false; verifyTransaction(reference);';
 const rows=report(code).findings;
 const groups=report(code,'compact').findings;
 assert.equal(groups.length,2);
 assert.deepEqual(groups.map(f=>f.column),[code.indexOf('verifyPayment')+1,code.indexOf('verifyTransaction')+1]);
 assert.deepEqual(groups.flatMap(g=>g.observations.map(o=>[o.id,o.column,o.severity,o.context])),rows.map(o=>[o.id,o.column,o.severity,o.context]));
 assert.ok(!groups[0].relatedRules.includes('PAY-005'));assert.ok(groups[1].relatedRules.includes('PAY-005'));
 const provider="fetch('https://api.paystack.co/transaction/verify/demo'); ";
 assert.equal(report(provider+verify,'compact').findings.length,2);
});
test('conditional or non-denying branches cannot clear buyer binding',()=>{
 for(const tail of [guard+'return false || true;',guard+'return approve({status:403});',
  'if(enabled){'+guard+'throw Error();}', 'if(enabled) '+guard+'throw Error();',
  'fulfillOrder(); '+guard+'return false;'])assert.ok(buyer(verify+tail),tail);
 assert.equal(buyer(verify+guard+'return Response.json(null,{status:403});'),undefined);
});
test('guard refers to verified receiver and refuses request aliases and subsequent assignments',()=>{
 for(const code of ['const receipt=await '+verify+guard+'throw Error();','const order=req.body; '+verify+guard+'throw Error();',
  'const p=await '+verify+'p.sessionId=order.sessionId; '+guard+'throw Error();'])assert.ok(buyer(code),code);
 assert.equal(buyer('const receipt=await '+verify+'if(receipt.customerId!==order.customerId) throw Error();'),undefined);
});
test('nested or continued guest expression keeps the missing-binding lead high',()=>{
 for(const tail of ['if(debug){const guestCheckout=true;}','const guestCheckout=true\n && enabled;',
  'const checkoutMode="guest"\n + suffix;','const note="const checkoutMode=\'guest\';";'])
  assert.equal(buyer(verify+tail)?.severity,'high',tail);
 assert.equal(buyer('const checkoutMode="guest"; '+verify)?.severity,'medium');
});
test('policy in a product directory does not supply its own supporting source',()=>{
 const f={path:'shop/firestore.rules',bytes:8};
 const plan=files=>suggestBatches({...classification,files}).batches;
 assert.match(plan([f])[0].correlationHint,/No specific/);
 assert.match(plan([f,{path:'shop/checkout.ts',bytes:8}])[0].correlationHint,/Related product/);
});
test('Markdown exposes the state-read coordinate and individual potential severity',()=>{
 const r=report(verify+'const guestCheckout=true; await grantRef.get(); await grantRef.delete();','compact');
 const md=markdownReport(r);
 assert.match(md,/Occurrence: PAY-005[^\n]+severity medium[^\n]+potential high/);
 assert.match(md,/Preceding state read: payment.ts line 1 col \d+/);
});
test('identity survives all advertised wire versions',()=>{
 for(const version of versions){
  const modern=version===CURRENT;
  const r=dispatch({jsonrpc:'2.0',id:1,method:modern?'server/discover':'initialize',params:modern?
   {_meta:{[versionKey]:version,'io.modelcontextprotocol/clientCapabilities':{}}}:{protocolVersion:version,clientInfo:{name:'fixture',version:'1'},capabilities:{}}}).result;
  if(!modern)assert.equal(r.protocolVersion,version);
  assert.deepEqual(modern?r._meta['io.modelcontextprotocol/serverInfo']:r.serverInfo,SERVER_INFO);
 }
});
test('metadata reserve is independent of the actual 16 KiB transport cutoff',async()=>{
 const content='é🙂\\"\n\u0001';
 const m={path:'shop.ts',bytes:Buffer.byteLength(content),jsonContentBytes:Buffer.byteLength(JSON.stringify(content))};
 const plan=suggestBatches({...classification,files:[m]}).batches[0];
 const msg={jsonrpc:'2.0',id:1,method:'tools/call',params:{name:'scan_files',arguments:{...classification,detail:'compact',files:[{path:m.path,content}]}}};
 assert.equal(plan.estimatedRequestBytes,Buffer.byteLength(JSON.stringify(msg)));
 msg.params._meta={padding:''};
 msg.params._meta.padding='x'.repeat(PUBLIC_LIMITS.requestBytes-Buffer.byteLength(JSON.stringify(msg)));
 const origin='https://guard.example',env={PUBLIC_MCP:'on',PUBLIC_SCAN:'on',MCP_ORIGIN:origin,RATE_LIMITER:{limit:async()=>({success:true})}};
 const post=()=>worker.fetch(new Request(origin+'/mcp',{method:'POST',headers:{Accept:'application/json, text/event-stream','Content-Type':'application/json'},body:JSON.stringify(msg)}),env);
 assert.equal((await post()).status,200);msg.params._meta.padding+='x';assert.equal((await post()).status,413);
});
test('large verification sequences report bounded work and explicit evidence truncation',()=>{
 const r=report('verifyPayment(reference);\n'.repeat(200));
 assert.equal(r.evidenceTruncated,true);
 assert.ok(r.skipped.some(s=>s.reason==='Payment verification occurrence limit reached.'));
});
