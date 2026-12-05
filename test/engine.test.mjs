import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {analyze,sample,safeName,rules} from '../lib/engine.mjs';
const scan=(name,text)=>analyze([{name,text}]);
for(const [s,id] of [['mcp','MCP-002'],['privacy','PRIV-001'],['quantum','PQC-001']])test('reproducible example '+s,()=>{assert.deepEqual(sample(s),sample(s));assert.equal(sample(s).findings[0].id,id);});
for(const [name,text,id] of [['settings.json','{"permissions":{"defaultMode":"bypassPermissions"}}','AI-002'],['a.ts',"{role: 'system', content: req.body.text}",'AI-001'],['AndroidManifest.xml','android:usesCleartextTraffic="true"','APP-002'],['app.py','client(verify=False)','APP-001'],['k.py','-----BEGIN PRIVATE KEY-----','PRIV-002'],['x.rs','"ML-KEM-768"','PQC-002']])test('detect '+id,()=>assert.equal(scan(name,text).findings[0].id,id));
test('configuration reports hide input keys, URLs and environment values',()=>{const secret='sensitive-sentinel';const o={mcpServers:{[secret]:{command:'pwsh.exe',url:'http://outside.example/'+secret,env:{TOKEN:secret}}}};const r=scan('mcp.json',JSON.stringify(o));assert.deepEqual(r.findings.map(x=>x.id),['MCP-001','MCP-003','MCP-004']);assert.ok(!JSON.stringify(r).includes(secret));});
test('ignore pinned npx, loopback and environment references',()=>{const data={servers:{a:{command:'npx',args:['-y','@scope/name@1.0.0-rc.1'],url:'http://127.0.0.2',env:{TOKEN:'$TOKEN'}}}};assert.deepEqual(scan('mcp.json',JSON.stringify(data)).findings,[]);});
test('weak lock digest and absent advisory data are explicit',()=>{const r=scan('package-lock.json',JSON.stringify({lockfileVersion:3,packages:{'node_modules/a':{resolved:'https://example.invalid/a.tgz',integrity:'sha512-tiny'}}}));assert.equal(r.findings[0].id,'DEP-001');assert.ok(r.skipped.length);});
test('multiple crypto labels on one line preserve identity',()=>assert.deepEqual(scan('a.rs','RSA X25519 ECDSA').findings.map(f=>f.algorithm),['RSA','X25519','ECDSA']));
test('oversize and traversal rejected; report truncation explicit',()=>{assert.throws(()=>scan('a.js','x'.repeat(1048577)));for(const n of ['../x','/foo','a//b','C:\\x','CON.txt'])assert.equal(safeName(n),false);const r=scan('a.py','RSA\n'.repeat(200));assert.equal(r.findings.length,160);assert.ok(r.skipped.length);});
test('malformed, unsupported, absent checks distinguished',()=>{for(const r of [scan('mcp.json','{'),scan('file.pdf','bin'),analyze([]),scan('package-lock.json','{}')])assert.ok(r.skipped.length);});
test('portable Skill frontmatter, boundaries and catalog identity', async () => {
  const skill = await readFile(new URL('../skills/zazaguard-review/SKILL.md', import.meta.url), 'utf8');
  assert.match(skill, /^---\r?\nname: zazaguard-review\r?\ndescription:/);
  for (const word of ['inspect_selected', 'heuristic', 'could not run', 'OSV']) {
    assert.ok(skill.includes(word));
  }
  assert.equal(new Set(rules.map(x => x.id)).size, rules.length);
});
