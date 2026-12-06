import {test} from 'node:test';
import assert from 'node:assert/strict';
import {analyze,rules} from '../lib/engine.mjs';
const fixtures=[
  {
    "id": "DB-001",
    "name": "firestore.rules",
    "bad": "allow read: if true;",
    "good": "allow read: if request.auth != null;"
  },
  {
    "id": "DB-002",
    "name": "firestore.rules",
    "bad": "allow write: if request.auth != null;",
    "good": "allow write: if request.auth.uid == userId;"
  },
  {
    "id": "DB-003",
    "name": "policy.sql",
    "bad": "CREATE POLICY open_read ON items TO anon USING (true);",
    "good": "CREATE POLICY own_read ON items TO authenticated USING (auth.uid() = owner_id);"
  },
  {
    "id": "DB-004",
    "name": "policy.sql",
    "bad": "ALTER TABLE items DISABLE ROW LEVEL SECURITY;",
    "good": "ALTER TABLE items ENABLE ROW LEVEL SECURITY;"
  },
  {
    "id": "DB-005",
    "name": "policy.sql",
    "bad": "GRANT ALL ON TABLE items TO anon;",
    "good": "GRANT SELECT ON TABLE items TO authenticated;"
  },
  {
    "id": "DB-006",
    "name": "firestore.rules",
    "bad": "match /messages/{id} { allow create: if true; }",
    "good": "match /messages/{id} { allow create: if request.auth != null && request.resource.data.keys().hasOnly(['text']); }"
  },
  {
    "id": "PAY-001",
    "name": "api/paystack/verify/route.ts",
    "bad": "const reference = request.body.reference; await verify(reference); await createOrder(reference);",
    "good": "const reference = request.body.reference; await verify(reference); await createOrderOnce(reference);"
  },
  {
    "id": "PAY-002",
    "name": "api/paystack/webhook/route.ts",
    "bad": "export async function POST(req) { return fulfill(await req.json()); }",
    "good": "export async function POST(req) { const event = verifySignature(await req.text()); return fulfill(event); }"
  },
  {
    "id": "PAY-003",
    "name": "api/paystack/verify/route.ts",
    "bad": "const result = await verify(reference); return fulfill(result);",
    "good": "const result = await verify(reference); if(result.amount !== order.amount || result.currency !== order.currency) throw Error();"
  },
  {
    "id": "AUTH-001",
    "name": "api/admin/route.ts",
    "bad": "if (token.email === process.env.ADMIN_EMAIL) allow();",
    "good": "if (token.email_verified && token.email === process.env.ADMIN_EMAIL) allow();"
  },
  {
    "id": "AUTH-002",
    "name": "auth.ts",
    "bad": "const claims = jwt.decode(token);",
    "good": "const claims = jwt.verify(token, publicKey);"
  },
  {
    "id": "AUTH-003",
    "name": "auth.ts",
    "bad": "const options = {verifySignature: false};",
    "good": "const options = {verifySignature: true};"
  },
  {
    "id": "AUTH-004",
    "name": "session.ts",
    "bad": "res.cookie('session', value, { secure: false });",
    "good": "res.cookie('session', value, {secure: true, httpOnly: true});"
  },
  {
    "id": "AUTH-005",
    "name": "account.ts",
    "bad": "const user = {isAdmin: req.body.isAdmin};",
    "good": "const user = {isAdmin: verifiedClaims.admin === true};"
  },
  {
    "id": "ABUSE-001",
    "name": "api/product-access/verify/route.ts",
    "bad": "const code = await readCode(); return verifyCode(code);",
    "good": "const code = await readCode(); await rateLimit(req); return verifyCode(code);"
  },
  {
    "id": "ABUSE-002",
    "name": "access.ts",
    "bad": "if (computedHash === storedHash) allow();",
    "good": "if (timingSafeEqual(computedHash, storedHash)) allow();"
  },
  {
    "id": "ABUSE-003",
    "name": "api/contact/route.ts",
    "bad": "export async function POST(req) { const body = await req.json(); await save(body); }",
    "good": "export async function POST(req) { const body = schema.parse(await req.json()); await rateLimit(req); await save(body); }"
  },
  {
    "id": "UPL-001",
    "name": "upload.ts",
    "bad": "data.append('upload_preset', preset);",
    "good": "data.append('signature', signature);"
  },
  {
    "id": "UPL-002",
    "name": "cloudinary.json",
    "bad": "{\"unsigned\":true}",
    "good": "{\"unsigned\":true,\"allowed_formats\":[\"png\"],\"max_file_size\":1000000}"
  },
  {
    "id": "UPL-003",
    "name": "upload.ts",
    "bad": "const destination = path.join(root, req.file.originalname);",
    "good": "const destination = path.join(root, generatedId);"
  },
  {
    "id": "WEB-001",
    "name": "next.config.ts",
    "bad": "export default { reactStrictMode: true };",
    "good": "export default { async headers(){return [{source:'/x',headers:[{key:'X-Content-Type-Options',value:'nosniff'}]}] } };"
  },
  {
    "id": "WEB-002",
    "name": "cors.ts",
    "bad": "res.setHeader('Access-Control-Allow-Origin', '*');",
    "good": "res.setHeader('Access-Control-Allow-Origin', allowedOrigin);"
  },
  {
    "id": "WEB-003",
    "name": "view.tsx",
    "bad": "<div dangerouslySetInnerHTML={{__html: body}} />",
    "good": "<div>{body}</div>"
  },
  {
    "id": "WEB-004",
    "name": "route.ts",
    "bad": "return redirect(req.query.next);",
    "good": "return redirect('/account');"
  },
  {
    "id": "WEB-005",
    "name": "route.ts",
    "bad": "const value = eval(req.body.expression);",
    "good": "const value = JSON.parse(req.body.expression);"
  },
  {
    "id": "WEB-006",
    "name": "route.ts",
    "bad": "exec(req.body.command);",
    "good": "spawn(fixedExecutable, allowedArgs, {shell:false});"
  },
  {
    "id": "SEC-001",
    "name": "config.ts",
    "bad": "const key = process.env.NEXT_PUBLIC_SERVICE_ROLE;",
    "good": "const url = process.env.NEXT_PUBLIC_SUPABASE_URL;"
  },
  {
    "id": "SEC-002",
    "name": "config.ts",
    "bad": "const clientSecret = \"example-not-a-real-credential\";",
    "good": "const clientSecret = process.env.CLIENT_SECRET;"
  },
  {
    "id": "MOB-001",
    "name": "AndroidManifest.xml",
    "bad": "<application android:allowBackup=\"true\" />",
    "good": "<application android:allowBackup=\"false\" />"
  },
  {
    "id": "MOB-002",
    "name": "AndroidManifest.xml",
    "bad": "<service android:exported=\"true\" />",
    "good": "<service android:exported=\"true\" android:permission=\"example.permission\" />"
  },
  {
    "id": "PQC-003",
    "name": "crypto.ts",
    "bad": "const h = createHash('sha1');",
    "good": "const h = createHash('sha256');"
  },
  {
    "id": "PQC-004",
    "name": "crypto.ts",
    "bad": "const algorithm = \"AES-128-ECB\";",
    "good": "const algorithm = \"AES-256-GCM\";"
  },
  {
    "id": "AI-003",
    "name": "settings.json",
    "bad": "{\"dangerouslySkipPermissions\":true}",
    "good": "{\"dangerouslySkipPermissions\":false}"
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
 assert.equal(rules.length,55);
 assert.throws(()=>analyze([{name:'a.ts',text:''},{name:'a.ts',text:''}]));
});

test('sanitized storefront regression covers seven externally reported issue classes',()=>{
 const files=[
 {name:'firestore.rules',text:'match /products/{id} { allow read: if true; }\nmatch /messages/{id} { allow create: if true; }\nmatch /admin/{id} { allow read: if request.auth.token.email == "owner@example.invalid"; }'},
 {name:'product.ts',text:'const item = {fileUrl: download};'},
 {name:'api/paystack/verify/route.ts',text:'const reference = request.body.reference; await verify(reference); await createOrder(reference);'},
 {name:'api/product-access/verify/route.ts',text:'const code = await readCode(); if (computedHash === storedHash) allow();'},
 {name:'upload.ts',text:"data.append('upload_preset', preset);"},
 {name:'next.config.ts',text:'export default { reactStrictMode: true };'}
 ];
 const r=analyze(files);
 for(const id of ['DB-007','PAY-001','ABUSE-001','AUTH-001','DB-006','UPL-001','WEB-001'])assert.ok(r.findings.some(f=>f.id===id),id);
 assert.ok(!JSON.stringify(r).includes('owner@example.invalid'));
});
