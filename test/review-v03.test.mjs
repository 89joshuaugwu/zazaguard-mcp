import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,writeFile,realpath,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {analyze} from '../lib/engine.mjs';
import {runScan} from '../lib/scan-cli.mjs';
import {markdownReport} from '../lib/report.mjs';
import {discoverProject} from '../lib/project.mjs';
import {config,manage} from '../lib/install.mjs';
import {projectDiagnostics} from '../lib/doctor.mjs';

async function setup(t){
 const root=await realpath(await mkdtemp(join(tmpdir(),'zg-review-')));
 t.after(()=>rm(root,{recursive:true,force:true}));
 return {root,put:(file,text)=>writeFile(join(root,file),text)};
}
const rows=(text,name='checkout.ts')=>analyze([{name,text}]).findings;
const ids=(text,name)=>rows(text,name).map(f=>f.id);
test('strict after paths cannot produce a false green and -- preserves literal names',async t=>{
 const {root,put}=await setup(t);
 await put('a.ts',"const password='fixture-only';");await put('--visible.ts','');
 for(const cmd of ['scan','scan-project']){
  for(const args of [['a.ts','--strict'],['--strict','a.ts']])assert.equal((await runScan(cmd,args,root)).exitCode,1);
  await assert.rejects(runScan(cmd,['a.ts','--typo'],root));
  await assert.rejects(runScan(cmd,['--strict','a.ts','--strict'],root));
  assert.equal((await runScan(cmd,['--strict','--','--visible.ts'],root)).exitCode,0);
 }
});
test('root .env* prefix exclusion never authorizes other unsupported patterns',async t=>{
 const {root,put}=await setup(t);
 await put('.gitignore','.env*\n');await put('.env.local.ts','');await put('a.ts','');
 const discovery=await discoverProject(root);
 assert.equal(discovery.requiresSelection,false);assert.deepEqual(discovery.files,['a.ts']);
 await put('.gitignore','.env*\n!.env.local.ts\n');assert.equal((await discoverProject(root)).requiresSelection,true);
});
const start='const receipt=await verifyPayment(reference); ';
const guards='if(receipt.amount !== order.amount || receipt.currency !== order.currency) throw Error();';
test('amount and currency require a denying control tied to the verification before delivery',()=>{
 for(const code of [start+guards.replace('throw Error()','log()'),start+'grantAccess();'+guards,
   start+guards.replaceAll('receipt','other'),start+'const same=receipt.currency==="NGN";',
   'const order=req.body;'+start+guards,start+'if(flag){'+guards+'}',start+'if(receipt.amount!==order.amount && receipt.currency!==order.currency) return false;']){
  for(const id of ['PAY-003','PAY-004'])assert.ok(ids(code).includes(id),code);
 }
 const safe=ids(start+guards+'fulfillOrder();');
 assert.ok(!safe.includes('PAY-003')&&!safe.includes('PAY-004'));
 assert.ok(ids(start,'app/api/orders/route.ts').includes('PAY-004'));
 assert.ok(!ids('const user=jwt.verify(token,key);').some(x=>x.startsWith('PAY')));
});
test('separate handlers and comments cannot count as a local control',()=>{
 for(const [name,code,note,id] of [
  ['auth.ts','function load(){jwt.decode(token)}','jwt.verify(token,key)','AUTH-002'],
  ['paystack/webhook.ts','function POST(){processEvent()}','verifySignature()','PAY-002'],
  ['contact/route.ts','function POST(){req.json()}','validate()','ABUSE-003']]){
  for(const tail of ['// TODO '+note,'function other(){'+note+'}',"const note='"+note+"';"])assert.ok(ids(code+tail,name).includes(id),tail);
 }
 assert.ok(ids('jwt.verify(other,key); jwt.decode(token);').includes('AUTH-002'));
 assert.ok(!ids('jwt.verify(token,key); jwt.decode(token);').includes('AUTH-002'));
});
test('URL anchors, comments, repeated calls, full Markdown columns and Vercel evidence',()=>{
 assert.ok(!ids('link.hash === location.hash').includes('ABUSE-002'));
 assert.ok(ids('codeHash === storedHash').includes('ABUSE-002'));
 const r=analyze([{name:'a.ts',text:'console.log(email); console.log(cookie); // console.log(token)\n// rejectUnauthorized: false'},
  {name:'next.config.mjs',text:'export default {}'},
  {name:'vercel.json',text:'{"headers":[{"source":"/(.*)","headers":[{"key":"X-Frame-Options","value":"DENY"}]}]}'}]);
 assert.deepEqual(r.findings.map(f=>f.id),['PRIV-001','PRIV-001','WEB-001']);
 assert.match(markdownReport(r),/line 1 col 21/);
 assert.equal(r.findings.at(-1).related[0].file,'vercel.json');
});
test('audit headline is consistent at zero, one, and on both sides of the cap',async t=>{
 const {root,put}=await setup(t);
 await put('package-lock.json','{"lockfileVersion":3,"packages":{"node_modules/demo":{"version":"1.0.0"}}}');
 for(const count of [0,1,160,161]){
  await put('data.json',JSON.stringify(Array.from({length:count||1},(_,i)=>({id:'DEMO-'+i,affected:[{package:{ecosystem:'npm',name:'demo'},versions:[count?'1.0.0':'2.0.0']}]}))));
  const {output:r,exitCode}=await runScan('scan-project',['--strict','--osv','data.json','--compact'],root);
  assert.equal(r.summary.anyEvidenceTruncated,count>160);
  assert.equal(r.summary.advisoryMatches,Math.min(160,count));
  assert.equal(exitCode,count>160?2:count?1:0);
  assert.equal(markdownReport(r).includes('No findings'),!count);
 }
});
test('Copilot workspace fragments coexist with legacy launcher diagnosis',async t=>{
 const {root}=await setup(t);
 assert.ok(JSON.parse(await config('copilot-workspace',root)).mcpServers.zazaguard);
 await manage('setup','vscode',root,[],{projectScan:true});
 assert.ok((await projectDiagnostics(root)).launchers.some(l=>l.file==='.vscode/mcp.json'&&l.projectScan));
});
