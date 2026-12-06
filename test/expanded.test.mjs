import {test} from 'node:test';
import assert from 'node:assert/strict';
import {analyze,rules} from '../lib/engine.mjs';
const fixtures=[
  {
    "id": "DB-001",
    "name": "\\ballow\\s+(?:read|write|get|list|create|update|delete)(?:\\s*,\\s*(?:read|write|get|list|create|update|delete))*\\s*:\\s*if\\s+true\\s*;",
    "bad": "firestore.rules",
    "good": "allow read: if true;"
  },
  {
    "id": "DB-002",
    "name": "\\ballow\\s+(?:write|create|update|delete)(?:\\s*,\\s*(?:write|create|update|delete))*\\s*:\\s*if\\s+request\\.auth\\s*!=\\s*null\\s*;",
    "bad": "firestore.rules",
    "good": "allow write: if request.auth != null;"
  },
  {
    "id": "DB-003",
    "name": "\\bCREATE\\s+POLICY\\b[^;]{0,800}\\bTO\\s+(?:anon|PUBLIC)\\b[^;]{0,400}\\b(?:USING|WITH\\s+CHECK)\\s*\\(\\s*true\\s*\\)",
    "bad": "policy.sql",
    "good": "CREATE POLICY open_read ON items TO anon USING (true);"
  },
  {
    "id": "DB-004",
    "name": "\\bALTER\\s+TABLE\\b[^;]{0,200}\\bDISABLE\\s+ROW\\s+LEVEL\\s+SECURITY\\b",
    "bad": "policy.sql",
    "good": "ALTER TABLE items DISABLE ROW LEVEL SECURITY;"
  },
  {
    "id": "DB-005",
    "name": "\\bGRANT\\s+ALL(?:\\s+PRIVILEGES)?\\s+ON\\b[^;]{0,350}\\bTO\\s+(?:anon|PUBLIC)\\b",
    "bad": "policy.sql",
    "good": "GRANT ALL ON TABLE items TO anon;"
  },
  {
    "id": "DB-006",
    "name": "\\bmatch\\s+/messages/\\{[^}\\n]{1,80}\\}\\s*\\{[\\s\\S]{0,500}?\\ballow\\s+create\\s*:\\s*if\\s+true\\s*;",
    "bad": "firestore.rules",
    "good": "match /messages/{id} { allow create: if true; }"
  },
  {
    "id": "PAY-001",
    "name": "\\b(?:verify|verification)\\b[\\s\\S]{0,500}?\\breference\\b|\\breference\\b[\\s\\S]{0,500}?\\b(?:verify|verification)\\b",
    "bad": "api/paystack/verify/route.ts",
    "good": "const reference = request.body.reference; await verify(reference); await createOrder(reference);"
  },
  {
    "id": "PAY-002",
    "name": "\\b(?:POST|handler|webhook)\\b",
    "bad": "api/paystack/webhook/route.ts",
    "good": "export async function POST(req) { return fulfill(await req.json()); }"
  },
  {
    "id": "PAY-003",
    "name": "\\b(?:verify|verification|verifyTransaction)\\b",
    "bad": "api/paystack/verify/route.ts",
    "good": "const result = await verify(reference); return fulfill(result);"
  },
  {
    "id": "AUTH-001",
    "name": "\\b(?:email|token\\.email)\\s*(?:===|==|!==|!=)\\s*(?:process\\.env\\.)?(?:[A-Z_]*ADMIN_EMAIL|adminEmail)\\b|(?:[A-Z_]*ADMIN_EMAIL|adminEmail)\\s*(?:===|==|!==|!=)\\s*[\\w.]*email\\b",
    "bad": "api/admin/route.ts",
    "good": "if (token.email === process.env.ADMIN_EMAIL) allow();"
  },
  {
    "id": "AUTH-002",
    "name": "\\b(?:jwt|jsonwebtoken)\\.decode\\s*\\(",
    "bad": "auth.ts",
    "good": "const claims = jwt.decode(token);"
  },
  {
    "id": "AUTH-003",
    "name": "\\b(?:verifySignature|verify_signature|verify_signatures)\\s*[:=]\\s*(?:false|False)\\b",
    "bad": "auth.ts",
    "good": "const options = {verifySignature: false};"
  },
  {
    "id": "AUTH-004",
    "name": "\\b(?:setCookie|cookies\\.set|res\\.cookie)\\s*\\([^\\n]{0,400}\\b(?:httpOnly|secure)\\s*:\\s*false\\b",
    "bad": "session.ts",
    "good": "res.cookie('session', value, { secure: false });"
  },
  {
    "id": "AUTH-005",
    "name": "\\b(?:isAdmin|admin|is_staff)\\s*:\\s*(?:req|request)\\.body\\.(?:isAdmin|admin|is_staff)\\b",
    "bad": "account.ts",
    "good": "const user = {isAdmin: req.body.isAdmin};"
  },
  {
    "id": "ABUSE-001",
    "name": "\\b(?:code|accessCode|access_code|codeHash)\\b",
    "bad": "api/product-access/verify/route.ts",
    "good": "const code = await readCode(); return verifyCode(code);"
  },
  {
    "id": "ABUSE-002",
    "name": "\\b(?:codeHash|accessCodeHash|hashedCode|computedHash)\\s*(?:===|!==|==|!=)\\s*(?:[\\w.]+Hash|storedHash)\\b|\\b(?:storedHash|expectedHash)\\s*(?:===|!==|==|!=)\\s*(?:codeHash|accessCodeHash|hashedCode|computedHash)\\b",
    "bad": "access.ts",
    "good": "if (computedHash === storedHash) allow();"
  },
  {
    "id": "ABUSE-003",
    "name": "\\b(?:req|request)\\.json\\s*\\(",
    "bad": "api/contact/route.ts",
    "good": "export async function POST(req) { const body = await req.json(); await save(body); }"
  },
  {
    "id": "UPL-001",
    "name": "\\b(?:append|set)\\s*\\(\\s*['\"]upload_preset['\"]\\s*,|\\bupload_preset\\s*:",
    "bad": "upload.ts",
    "good": "data.append('upload_preset', preset);"
  },
  {
    "id": "UPL-002",
    "name": "[\"']?\\bunsigned\\b[\"']?\\s*:\\s*true\\b",
    "bad": "cloudinary.json",
    "good": "{\"unsigned\":true}"
  },
  {
    "id": "UPL-003",
    "name": "\\bpath\\.(?:join|resolve)\\s*\\([^\\n]{0,160}\\b(?:req|request)\\.file\\.originalname\\b",
    "bad": "upload.ts",
    "good": "const destination = path.join(root, req.file.originalname);"
  },
  {
    "id": "WEB-001",
    "name": "[\\s\\S]",
    "bad": "next.config.ts",
    "good": "export default { reactStrictMode: true };"
  },
  {
    "id": "WEB-002",
    "name": "['\"]?Access-Control-Allow-Origin['\"]?\\s*[:,]\\s*['\"]\\*['\"]|\\borigin\\s*:\\s*['\"]\\*['\"]",
    "bad": "cors.ts",
    "good": "res.setHeader('Access-Control-Allow-Origin', '*');"
  },
  {
    "id": "WEB-003",
    "name": "\\bdangerouslySetInnerHTML\\s*=",
    "bad": "view.tsx",
    "good": "<div dangerouslySetInnerHTML={{__html: body}} />"
  },
  {
    "id": "WEB-004",
    "name": "\\b(?:redirect|res\\.redirect|NextResponse\\.redirect)\\s*\\(\\s*(?:req|request)\\.(?:query|body)\\.[a-zA-Z_]\\w*",
    "bad": "route.ts",
    "good": "return redirect(req.query.next);"
  },
  {
    "id": "WEB-005",
    "name": "\\beval\\s*\\(\\s*(?:req|request)\\.(?:body|query)(?:\\.[a-zA-Z_]\\w*)?",
    "bad": "route.ts",
    "good": "const value = eval(req.body.expression);"
  },
  {
    "id": "WEB-006",
    "name": "\\b(?:exec|execSync|child_process\\.exec)\\s*\\(\\s*(?:req|request)\\.(?:body|query)(?:\\.[a-zA-Z_]\\w*)?",
    "bad": "route.ts",
    "good": "exec(req.body.command);"
  },
  {
    "id": "SEC-001",
    "name": "\\bNEXT_PUBLIC_[A-Z0-9_]*(?:SECRET|PRIVATE_KEY|SERVICE_ROLE|ADMIN_SDK|ACCESS_TOKEN|PASSWORD)[A-Z0-9_]*\\b",
    "bad": "config.ts",
    "good": "const key = process.env.NEXT_PUBLIC_SERVICE_ROLE;"
  },
  {
    "id": "SEC-002",
    "name": "\\b(?:apiKey|api_key|clientSecret|client_secret|password|accessToken)\\s*[:=]\\s*['\"][^'\"\\r\\n]{8,160}['\"]",
    "bad": "config.ts",
    "good": "const clientSecret = \"example-not-a-real-credential\";"
  },
  {
    "id": "MOB-001",
    "name": "android:allowBackup\\s*=\\s*['\"]true['\"]",
    "bad": "AndroidManifest.xml",
    "good": "<application android:allowBackup=\"true\" />"
  },
  {
    "id": "MOB-002",
    "name": "<(?:activity|service|receiver|provider)\\b(?=[^>]{0,1000}android:exported\\s*=\\s*['\"]true['\"])(?![^>]{0,1000}android:(?:permission|readPermission|writePermission)\\s*=)[^>]{0,1000}>",
    "bad": "AndroidManifest.xml",
    "good": "<service android:exported=\"true\" />"
  },
  {
    "id": "PQC-003",
    "name": "\\b(?:createHash|hashlib\\.)\\s*\\(?\\s*['\"]?(?:md5|sha1|sha-1)\\b",
    "bad": "crypto.ts",
    "good": "const h = createHash('sha1');"
  },
  {
    "id": "PQC-004",
    "name": "\\b(?:AES[/_-](?:\\d{3}[/_-])?ECB|AES(?:128|192|256)[_-]ECB)\\b",
    "bad": "crypto.ts",
    "good": "const algorithm = \"AES-128-ECB\";"
  },
  {
    "id": "AI-003",
    "name": "[\"']?\\b(?:dangerouslySkipPermissions|dangerously_skip_permissions)\\b[\"']?\\s*[:=]\\s*true\\b",
    "bad": "settings.json",
    "good": "{\"dangerouslySkipPermissions\":true}"
  }
];
for(const f of fixtures){
 test(f.id+' vulnerable and safer synthetic fixtures',()=>{
  const result=analyze([{name:f.name,text:f.bad}]);
  const finding=result.findings.find(x=>x.id===f.id);
  assert.ok(finding,JSON.stringify(result));
  assert.equal(typeof finding.line,'number');assert.equal(typeof finding.column,'number');
  assert.ok(finding.evidenceTemplate);assert.ok(finding.confidence);assert.equal(finding.impactStatus,'requires-verification');
  assert.ok(!analyze([{name:f.name,text:f.good}]).findings.some(x=>x.id===f.id),'negative fixture');
 });
}
test('public product/download correlation only with both selected inputs',()=>{
 const a={name:'firestore.rules',text:'match /products/{id} { allow read: if true; }'},b={name:'product.ts',text:'const product = {fileUrl: "synthetic-example"};'};
 assert.ok(analyze([a,b]).findings.some(f=>f.id==='DB-007'&&f.related[0].file===a.name));
 assert.ok(!analyze([b]).findings.some(f=>f.id==='DB-007'));
 assert.ok(!analyze([{...a,text:'match /products/{id} { allow read: if request.auth != null; }'},b]).findings.some(f=>f.id==='DB-007'));
});
test('dependency manifest and lockfile findings',()=>{
 const m={name:'package.json',text:JSON.stringify({scripts:{postinstall:'node setup.js'},dependencies:{example:'git+https://example.invalid/repo.git#main'}})};
 const r=analyze([m,{name:'package-lock.json',text:JSON.stringify({lockfileVersion:3,packages:{'node_modules/example':{resolved:'http://example.invalid/package.tgz'}}})}]);
 for(const id of ['DEP-003','DEP-004','DEP-005'])assert.ok(r.findings.some(f=>f.id===id));
 assert.equal(analyze([{...m,text:JSON.stringify({scripts:{test:'node --test'},dependencies:{example:'1.0.0'}})}]).findings.length,0);
});
test('no arbitrary source or secret literal in reports; unique catalog',()=>{
 const s='a-synthetic-value-not-a-credential';
 const r=analyze([{name:'test.ts',text:'const clientSecret = "'+s+'";'}]);
 assert.ok(!JSON.stringify(r).includes(s));
 assert.equal(new Set(rules.map(x=>x.id)).size,rules.length);
 assert.equal(rules.length,51);
 assert.throws(()=>analyze([{name:'a.ts',text:''},{name:'a.ts',text:''}]));
});
