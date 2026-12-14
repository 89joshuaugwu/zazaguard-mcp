import {test} from 'node:test';import assert from 'node:assert/strict';
import fs from 'node:fs/promises';import os from 'node:os';import path from 'node:path';import {spawnSync} from 'node:child_process';import {fileURLToPath} from 'node:url';
import {clients,manual,manage,config} from '../lib/install.mjs';import {readSelected} from '../lib/files.mjs';
const cli=fileURLToPath(new URL('../bin/zazaguard.mjs',import.meta.url));
async function temp(t){const d=await fs.mkdtemp(path.join(os.tmpdir(),'zg-'));t.after(()=>fs.rm(d,{recursive:true,force:true}));return d;}
for(const c of Object.keys(clients))test('project installer lifecycle '+c,async t=>{const d=await temp(t);assert.match(await manage('setup',c,d),/Installed/);assert.match(await manage('setup',c,d),/Already/);assert.match(await manage('uninstall',c,d),/Removed/);assert.match(await manage('uninstall',c,d),/No managed/);});
for(const c of manual)test('manual format '+c,async t=>{const d=await temp(t),f=JSON.parse(await config(c,d,['one.js']));const argv=c==='opencode'?f.mcp.servers.zazaguard.command:[f.mcpServers.zazaguard.command,...f.mcpServers.zazaguard.args];assert.ok(path.isAbsolute(argv[0]));assert.equal(argv.at(-1),'one.js');});
test('existing and edited shared configs survive setup and uninstall',async t=>{const d=await temp(t);await fs.writeFile(path.join(d,'.mcp.json'),'{}');await assert.rejects(manage('setup','claude-code',d));assert.equal(await fs.readFile(path.join(d,'.mcp.json'),'utf8'),'{}');await Promise.allSettled([manage('setup','cursor',d),manage('setup','cursor',d)]);const f=path.join(d,'.cursor/mcp.json');await fs.appendFile(f,' ');await assert.rejects(manage('uninstall','cursor',d));assert.ok(await fs.stat(f));});
test('explicit files only; private, missing and binary handling',async t=>{const d=await temp(t);await fs.writeFile(path.join(d,'a.ts'),'ok');await fs.writeFile(path.join(d,'b.ts'),Buffer.from([0]));const r=await readSelected(d,['a.ts','missing.ts','b.ts']);assert.equal(r.files.length,1);assert.equal(r.skipped.length,2);for(const n of ['../x','.env','.ssh/key','sign.pem'])await assert.rejects(readSelected(d,[n]));});
test('refuse linked parent directories and hardlinks',async t=>{
 const a=await temp(t),b=await temp(t);
 await fs.writeFile(path.join(b,'one.ts'),'private');
 // A directory junction exercises Windows redirection without requiring
 // Developer Mode or elevation. POSIX hosts exercise an actual symlink.
 await fs.symlink(b,path.join(a,'.cursor'),process.platform==='win32'?'junction':'dir');
 await assert.rejects(manage('setup','cursor',a));
 assert.equal((await readSelected(a,['.cursor/one.ts'])).files.length,0);
 await fs.link(path.join(b,'one.ts'),path.join(a,'two.ts'));
 assert.equal((await readSelected(a,['two.ts'])).files.length,0);
});
test('missing-only scan exits 2 with specific omission',async t=>{const p=spawnSync(process.execPath,[cli,'scan','missing.ts'],{cwd:await temp(t),encoding:'utf8'});assert.equal(p.status,2);assert.deepEqual(JSON.parse(p.stdout).skipped.map(x=>x.file),['missing.ts']);});
test('stdio framing recovers malformed messages and caps size',async t=>{const q={jsonrpc:'2.0',id:1,method:'tools/list'};const p=spawnSync(process.execPath,[cli,'serve'],{cwd:await temp(t),input:'{\n'+JSON.stringify(q)+'\n'+'x'.repeat(17000)+'\n',encoding:'utf8'});const [bad,ok,limit]=p.stdout.trim().split('\n').map(JSON.parse);assert.equal(bad.error.code,-32700);assert.ok(ok.result.tools);assert.equal(limit.error.code,-32600);});
test('MCP startup advisory snapshot',()=>{const q={jsonrpc:'2.0',id:1,method:'tools/call',params:{name:'inspect_selected'}};const p=spawnSync(process.execPath,[cli,'serve','--osv','examples/advisories.json','examples/package-lock.json'],{cwd:fileURLToPath(new URL('../',import.meta.url)),input:JSON.stringify(q)+'\n',encoding:'utf8'});const r=JSON.parse(JSON.parse(p.stdout).result.content[0].text);assert.equal(r.dependencyAudits[0].findings[0].advisory,'TEST-TRAINING-001');assert.equal(r.skipped.length,0);});
