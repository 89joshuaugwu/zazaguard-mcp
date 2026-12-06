import {test} from 'node:test';
import assert from 'node:assert/strict';
import {analyze, rules} from '../lib/engine.mjs';
import {audit} from '../lib/audit.mjs';
import {inventoryFile} from '../lib/inventory.mjs';
import {config} from '../lib/install.mjs';

// Each input is inert text. No fixture is executed.
const cases = [
 ['APP-001','client.ts','{ rejectUnauthorized : false }','{ rejectUnauthorized : true }'],
 ['APP-002','AndroidManifest.xml',"<application android:usesCleartextTraffic = 'true'/>","<application android:usesCleartextTraffic = 'false'/>"],
 ['PRIV-001','handler.py','logger.warn(record.password)','logger.warn(record.duration)'],
 ['PRIV-002','stub.rs','-----BEGIN '+'EC PRIVATE KEY-----','-----BEGIN CERTIFICATE-----'],
 ['AI-001','chat.ts',"{role:'developer', content:request.query.value}","{role:'user', content:request.query.value}"],
 ['AI-002','settings.json','{"chat.tools.global.autoApprove":true}','{"chat.tools.global.autoApprove":false}'],
 ['MCP-001','opencode.jsonc','{"mcp":{"servers":{"a":{"command":["bash"]}}}}','{"mcp":{"servers":{"a":{"command":["node"]}}}}'],
 ['MCP-002','mcp.json','{"servers":{"one":{"command":"npx","args":["@demo/tool@next"]}}}','{"servers":{"one":{"command":"npx","args":["@demo/tool@2.1.0"]}}}'],
 ['MCP-003','mcp.json','{"servers":{"one":{"url":"http://example.invalid/mcp"}}}','{"servers":{"one":{"url":"https://example.invalid/mcp"}}}'],
 ['MCP-004','settings.json','{"mcpServers":{"one":{"env":{"API_KEY":"sample"}}}}','{"mcpServers":{"one":{"env":{"API_KEY":"${API_KEY}"}}}}'],
 ['DEP-001','package-lock.json','{"lockfileVersion":2,"packages":{"node_modules/demo":{"resolved":"https://example.invalid/d.tgz"}}}',JSON.stringify({lockfileVersion:2,packages:{'node_modules/demo':{resolved:'https://example.invalid/d.tgz',integrity:'sha512-'+Buffer.alloc(64).toString('base64')}}})],
 ['DEP-003','package.json','{"scripts":{"prepare":"node prepare.mjs"}}','{"scripts":{"test":"node --test"}}'],
 ['DEP-004','npm-shrinkwrap.json','{"lockfileVersion":2,"packages":{"node_modules/demo":{"resolved":"http://registry.example.invalid/a"}}}','{"lockfileVersion":2,"packages":{"node_modules/demo":{"resolved":"https://registry.example.invalid/a"}}}'],
 ['DEP-005','package.json','{"optionalDependencies":{"demo":"github:example/demo#v2"}}','{"optionalDependencies":{"demo":"2.1.0"}}'],
 ['PQC-001','tls.go','"Ed448"','"SHA-256"'],
 ['PQC-002','tls.go','"SecP384r1MLKEM1024"','"MLKEMish"'],
 ['PQC-003','hash.py','hashlib.md5(data)','hashlib.sha256(data)'],
 ['PQC-004','cipher.java','"AES/ECB/PKCS5Padding"','"AES/GCM/NoPadding"'],
 ['DB-001','storage.rules','allow get, list: if true;','// allow get, list: if true;'],
 ['DB-002','firestore.rules','allow delete, update: if request.auth != null;','allow delete: if owner == request.auth.uid;'],
 ['DB-003','table.sql','create policy p on t to public with check ( true );','create policy p on t to staff with check ( true );'],
 ['DB-004','table.sql','alter table users disable row level security;','alter table users force row level security;'],
 ['DB-005','permissions.sql','grant all privileges on table x to public;','grant select on table x to staff;'],
 ['DB-006','firestore.rules','match /messages/{entry} { allow update, create: if true; }','match /messages/{m} { allow create: if false; } match /other/{n} { allow create: if true; }'],
 ['PAY-001','stripe/verify.ts','verification(reference);','upsert(verification(reference));'],
 ['PAY-002','stripe/webhook.mjs','function handler() {}','function handler() { constructEvent(); }'],
 ['PAY-003','flutterwave/verify.ts','verifyTransaction(order);','verifyTransaction(ref); if (payment.amount !== order.amount) throw Error();'],
 ['PAY-004','stripe/verify.ts','verifyPayment(ref);','verifyPayment(ref); if (p.currency !== order.currency) throw Error();'],
 ['PAY-005','stripe/verify.ts','verifyPayment(ref);','verifyPayment(ref); if (p.customerId !== order.customerId) throw Error();'],
 ['PAY-006','payment/grant.ts','await grantRef.get(); await grantRef.delete();','await runTransaction(db, async tx => { await tx.get(grantRef); tx.delete(grantRef); });'],
 ['AUTH-006','admin.ts','if(user.email !== process.env.ADMIN_EMAIL) return forbidden();','if(!process.env.ADMIN_EMAIL || user.email !== process.env.ADMIN_EMAIL) return forbidden();'],
 ['AUTH-001','admin.ts','if(adminEmail == account.email){}','if(customClaims.admin){}'],
 ['AUTH-002','parse.ts','jsonwebtoken.decode(message)','jwtVerify(message, key)'],
 ['AUTH-003','auth.py','options = {"verify_signature": False}','options = {"verify_signature": True}'],
 ['AUTH-004','session.ts',"setCookie('s', id, {httpOnly:false})","setCookie('s', id, {httpOnly:true})"],
 ['AUTH-005','role.ts','({is_staff:request.body.is_staff})','({is_staff:claims.is_staff})'],
 ['ABUSE-001','access-code/verify.ts','check(accessCode)','rateLimit(); check(accessCode)'],
 ['ABUSE-002','compare.ts','if(expectedHash != hashedCode){}','if(timingSafeEqual(expectedHash, hashedCode)){}'],
 ['ABUSE-003','messages/route.ts','const x=await request.json()','const x=schema.parse(await request.json()); rateLimit()'],
 ['UPL-001','upload.ts',"form.set('upload_preset', preset)","form.set('signature', signed)"],
 ['UPL-002','cloudinary.json','{"unsigned":true}','{"unsigned":false}'],
 ['UPL-003','upload.ts','path.resolve(dir,request.file.originalname)','path.resolve(dir, generatedName)'],
 ['WEB-001','next.config.cjs','module.exports = {}','module.exports = { headers: [] }'],
 ['WEB-002','headers.ts',"{origin:'*'}","{origin:'https://example.invalid'}"],
 ['WEB-003','panel.tsx','<span dangerouslySetInnerHTML={props} />','<span>{props.text}</span>'],
 ['WEB-004','nav.ts','NextResponse.redirect(request.body.url)','NextResponse.redirect(fixedUrl)'],
 ['WEB-005','handler.ts','eval(request.query.formula)','parse(request.query.formula)'],
 ['WEB-006','handler.ts','execSync(request.query.text)','format(request.query.text)'],
 ['SEC-001','frontend.ts','env.NEXT_PUBLIC_ACCESS_TOKEN','env.NEXT_PUBLIC_REGION'],
 ['SEC-002','frontend.ts',"api_key = 'synthetic-example'","api_key = env.KEY"],
 ['MOB-001','AndroidManifest.xml',"<application android:allowBackup = 'true'/>","<application android:allowBackup = 'false'/>"],
 ['MOB-002','AndroidManifest.xml',"<receiver android:exported='true'/>","<receiver android:exported='false'/>"],
 ['AI-003','settings.json','{"dangerously_skip_permissions":true}','{"dangerously_skip_permissions":false}'],
];
for (const [id,name,positive,negative] of cases) {
 test('Independent pair '+id, () => {
  const result = text => analyze([{name,text}]).findings.filter(f=>f.id===id);
  assert.ok(result(positive).length, 'positive');
  assert.equal(result(negative).length,0,'negative');
 });
}
test('DB-007 links only a public products block to a selected download field',()=>{
 const other={name:'ui.ts',text:'product.downloadUrl'};
 const hit=text=>analyze([{name:'firestore.rules',text},other]).findings.some(f=>f.id==='DB-007');
 assert.ok(hit('match /products/{sku} { allow get, list: if true; }'));
 assert.ok(!hit('match /products/{sku} { allow get: if false; } match /offers/{id} { allow get: if true; }'));
});
test('DEP-002 supplied exact version pair and complete catalog coverage',()=>{
 const source={id:'TEST-FIXTURE',affected:[{package:{name:'demo',ecosystem:'npm'},versions:['2.5.1']}]};
 const count=version=>audit({lockfileVersion:3,packages:{'node_modules/demo':{version}}},source).findings.length;
 assert.equal(count('2.5.1'),1);
 assert.equal(count('2.5.2'),0);
 assert.deepEqual(new Set([...cases.map(c=>c[0]),'DEP-002','DB-007']), new Set(rules.map(r=>r.id)));
});
test('Maven ignores comments and CDATA and preserves actual declaration line',()=>{
 const row='<dependency><groupId>org.example</groupId><artifactId>core</artifactId><version>1.0</version></dependency>';
 const result=inventoryFile('pom.xml',['<!--',row,'-->','<![CDATA['+row+']]> ',row].join('\n'));
 assert.deepEqual(result.items,[{ecosystem:'Maven',name:'org.example:core',version:'1.0',line:5}]);
});
test('Unsupported launchers and config syntax have explicit omissions',()=>{
 for(const arg of ['./project', 'https://example.invalid/pkg.tgz']){
  const report=analyze([{name:'mcp.json',text:JSON.stringify({servers:{local:{command:'npx',args:[arg]}}})}]);
  assert.ok(report.skipped.length);
  assert.ok(!report.findings.some(f=>f.id==='MCP-002'));
 }
 for(const [name,text] of [['config.toml','[mcp_servers.demo]'],['opencode.jsonc','{// local\n}']]){
  assert.ok(analyze([{name,text}]).skipped.length);
 }
});
test('RFC 10024 groups identify both primitive names at source columns',()=>{
 for(const [name,curve,kem] of [['X25519MLKEM768','X25519','ML-KEM-768'],['SecP256r1MLKEM768','SECP256R1','ML-KEM-768'],['SecP384r1MLKEM1024','SECP384R1','ML-KEM-1024']]){
  const {findings}=analyze([{name:'tls.ts',text:'"'+name+'"'}]);
  assert.deepEqual(findings.map(f=>[f.id,f.algorithm,f.column,f.status]),[['PQC-001',curve,2,'heuristic'],['PQC-002',kem,2+curve.length,'heuristic']]);
 }
});
test('Copilot CLI allowlist includes capabilities and confines tools to the local server',async()=>{
 const entry=JSON.parse(await config('copilot-cli',process.cwd())).mcpServers.zazaguard;
 assert.deepEqual(new Set(entry.tools),new Set(['get_capabilities','inspect_selected','list_rules','sample_report','explain_rule']));
});
