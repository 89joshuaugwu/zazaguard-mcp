import {test} from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {discoverProject,scanProject,localProject} from '../lib/project.mjs';
import {dispatch} from '../lib/protocol.mjs';
import {config} from '../lib/install.mjs';

async function fixture(t){
 const root=await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(),'zg-project-')));
 t.after(()=>fs.rm(root,{recursive:true,force:true}));
 const put=async(name,text)=>{const p=path.join(root,...name.split('/'));await fs.mkdir(path.dirname(p),{recursive:true});await fs.writeFile(p,text);};
 return {root,put};
}
const q=(method,params={})=>({jsonrpc:'2.0',id:1,method,params});
const read=r=>JSON.parse(r.result.content[0].text);
test('bounded discovery excludes sensitive, backup, ignored and shadowed route files',async t=>{
 const {root,put}=await fixture(t);
 for(const [n,v] of [['package.json','{"dependencies":{"next":"1.0.0"}}'],['app/page.tsx','const x=1'],['src/app/page.tsx','const old=1'],['src/lib/util.ts','const y=2'],['.env.local','never-read'],['.backup-working-tree/old.ts','old'],['buildwithzaza-firebase-adminsdk.json','secret'],['node_modules/x/index.js','x'],['.gitignore','/internal/\n*.tmp\n'],['internal/private.ts','private'],['.mcp.json','{}']])await put(n,v);
 const d=await discoverProject(root);
 assert.deepEqual(d.explicitOnly,['.mcp.json']);
 assert.deepEqual(d.files,['app/page.tsx','package.json','src/lib/util.ts']);
 assert.ok(d.excluded['shadowed Next.js route tree']);
 await assert.rejects(scanProject(root,{scope:'files',files:['.env.local']}));
 await assert.rejects(scanProject(root,{scope:'files',files:['../other.ts']}));
});
test('fresh project scan batches and preserves cross-batch correlation',async t=>{
 const {root,put}=await fixture(t);
 await put('a/firestore.rules','match /products/{id} { allow read: if true; }');
 for(let i=0;i<40;i++)await put('m'+String(i).padStart(2,'0')+'.ts','const x=1;');
 await put('z/shop.ts','const url=product.fileUrl;');
 const r=await scanProject(root,{scope:'project'});
 assert.equal(r.scannedFiles,42);assert.ok(r.batches>1);
 assert.ok(r.findings.some(f=>f.id==='DB-007'&&f.file==='z/shop.ts'));
 await put('z/shop.ts','const url=product.title;');
 assert.ok(!(await scanProject(root,{scope:'project'})).findings.some(f=>f.id==='DB-007'));
});
test('complex ignore rules require explicit file review',async t=>{
 const {root,put}=await fixture(t);await put('.gitignore','**/private/**\n');await put('ok.ts','const x=1');
 assert.equal((await discoverProject(root)).requiresSelection,true);
 await assert.rejects(scanProject(root,{scope:'project'}));
 assert.equal((await scanProject(root,{scope:'files',files:['ok.ts']})).scannedFiles,1);
});
test('project tools are opt-in and never exposed by hosted dispatch',async t=>{
 const {root,put}=await fixture(t);await put('app.ts','console.log(request.email);');
 const snap={coverage:[],findings:[],skipped:[]},project=await localProject(root);
 const args={name:'scan_project',arguments:{scope:'files',files:['app.ts']}};
 assert.ok(dispatch(q('tools/call',args),null,{publicScan:true}).error);
 assert.ok(dispatch(q('tools/call',args),snap).error);
 assert.equal(dispatch(q('tools/list'),null,{publicScan:true}).result.tools.length,7);
 const opts={localProject:project};
 assert.equal(dispatch(q('tools/list'),snap,opts).result.tools.length,11);
 const caps=read(dispatch(q('tools/call',{name:'get_capabilities'}),snap,opts));
 assert.equal(caps.localProject,true);assert.equal(caps.snapshotFiles,0);assert.equal(caps.limits.files,32);
 assert.ok(read(await dispatch(q('tools/call',args),snap,opts)).findings.some(f=>f.id==='PRIV-001'));
 assert.ok((await dispatch(q('tools/call',{name:'scan_project',arguments:{scope:'files',files:['../x']}}),snap,opts)).error);
 const c=JSON.parse(await config('claude-code',root,[],{projectScan:true}));
 assert.ok(c.mcpServers.zazaguard.args.includes('--project-scan'));
 const cli=fileURLToPath(new URL('../bin/zazaguard.mjs',import.meta.url));
 const p=spawnSync(process.execPath,[cli,'serve','--root',root,'--project-scan'],{cwd:root,input:JSON.stringify(q('tools/call',args))+'\n',encoding:'utf8'});
 assert.equal(p.status,0,p.stderr);assert.ok(read(JSON.parse(p.stdout)).findings.some(f=>f.id==='PRIV-001'));
});
test('project discovery and scan refuse linked entries',async t=>{
 const {root,put}=await fixture(t);await put('real.ts','console.log(request.email)');
 try{await fs.link(path.join(root,'real.ts'),path.join(root,'alias.ts'));}catch{t.skip('hardlink unavailable');return;}
 assert.deepEqual((await discoverProject(root)).files,[]);
 assert.equal((await scanProject(root,{scope:'project'})).selectionStatus,'empty');
});
