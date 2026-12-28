import {advisoryRequired,collectFindings,coverageStatus} from './findings.mjs';
import {mask} from './structural.mjs';
import {codexConfig} from './client-config.mjs';
import {inventoryFile} from './inventory.mjs';
import {inspectExpanded,correlate} from './expanded.mjs';
import {rules,rule,LIMITS} from './catalog.mjs';
export {rules,LIMITS};
export const plain=v=>v!==null && typeof v==='object' && !Array.isArray(v);
export function safeName(name){
 return typeof name==='string' && name.length>0 && name.length<=220 &&
  name.split('/').every(s=>/^[a-zA-Z0-9_.@+() \[\]-]+$/.test(s) && !s.endsWith('.') && !s.endsWith(' ') && !/^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/i.test(s));
}
export function kindOf(name){
 const base=name.split('/').at(-1);
 if(['package-lock.json','npm-shrinkwrap.json'].includes(base))return 'lock';
 if(/(?:^|\/)\.claude\/settings\.local\.json$/i.test(name)||base==='config.toml')return 'config';
 if(['.mcp.json','mcp.json','mcp-config.json','settings.json','claude_desktop_config.json','mcp_config.json','opencode.json','opencode.jsonc'].includes(base))return 'config';
 if(base==='AndroidManifest.xml')return 'android';
 if(/^(?:firestore|storage)\.rules$/i.test(base)||/\.sql$/i.test(base))return 'policy';
 if(base==='package.json')return 'manifest';
 if(['pnpm-lock.yaml','yarn.lock','Cargo.lock','go.sum','composer.lock','pom.xml'].includes(base)||/^requirements(?:[-_.][a-z0-9_-]+)?\.txt$/i.test(base))return 'inventory';
 if(base==='vercel.json'||base==='cloudinary.json')return 'deployment';
 return /\.(?:[cm]?[jt]sx?|py|rs|go|java|kt|swift|php|rb|dart)$/.test(base)?'source':'unsupported';
}
export function packagesOf(lock){return plain(lock)&&[2,3].includes(lock.lockfileVersion)&&plain(lock.packages)?Object.entries(lock.packages).filter(([p])=>p!==''):null;}
const patterns=[
 ['APP-001',/(?:rejectUnauthorized\s*:\s*false|verify\s*=\s*False|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]0['"])/],
 ['PRIV-001',/\b(?:console\.(?:log|warn|error|info|debug)|logger\.(?:info|warn|debug|error)|print)\s*\((?=[^;\n]{0,240}\b(?:token|authorization|password|email|ssn|cookie|api_?key)\b)/i],
 ['PRIV-002',/-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----/],
 ['AI-001',/\brole\s*:\s*['"](?:system|developer)['"][\s,]{0,24}content\s*:\s*(?:req(?:uest)?\.(?:body|query)|userInput)\b/]
].map(([id,re])=>[id,new RegExp(re.source,re.flags+'g')]);
const cryptoRules=[
 ['PQC-001',/\b(?:RSA(?:-OAEP|-PSS)?|ECDH(?:E)?|ECDSA|Ed25519|Ed448|X25519|X448|secp256r1|secp256k1)\b/gi],
 ['PQC-002',/\b(?:ML[-_]?KEM(?:[-_]?(?:512|768|1024))?|ML[-_]?DSA(?:[-_]?(?:44|65|87))?|SLH[-_]DSA)\b/gi]
];
const registrySpec = /^(?:@[a-z0-9._-]+\/)?[a-z0-9][a-z0-9._-]*(?:@[^\s/:]*)?$/i;
const exact=/^(?:@[a-z0-9._-]+\/)?[a-z0-9][a-z0-9._-]*@(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)(?:-[0-9a-z.-]+)?(?:\+[0-9a-z.-]+)?$/i;
const digest=/(?:^|\s)(?:sha256-[A-Za-z0-9+/]{43}=|sha384-[A-Za-z0-9+/]{64}|sha512-[A-Za-z0-9+/]{86}==)(?:\s|$)/;
function config(data,add,skip){
 if(!plain(data)){skip('Expected a JSON object.');return;}
 if(data.permissions?.defaultMode==='bypassPermissions'||data['chat.tools.global.autoApprove']===true||data.sandbox_mode==='danger-full-access'||Array.isArray(data.permissions?.allow)&&data.permissions.allow.some(p=>['*','Bash','Bash(*)','Bash(:*)','PowerShell(*)'].includes(p)))add('AI-002','configuration');
 const servers=data.mcpServers??data.servers??data.mcp?.servers;
 if(servers===undefined)return;
 if(!plain(servers)){skip('Unsupported MCP server map.');return;}
 for(const [i,s] of Object.values(servers).entries()){
  const loc='server entry '+(i+1);
  if(!plain(s)){skip('Malformed MCP entry.');continue;}
  const cmd=Array.isArray(s.command)?s.command[0]:s.command;
  const exe=typeof cmd==='string'?cmd.split(/[\\/]/).pop().toLowerCase():'';
  if(/^(?:sh|bash|zsh|fish|dash|cmd|powershell|pwsh)(?:\.exe)?$/.test(exe))add('MCP-001',loc);
  if(['npx','npx.cmd'].includes(exe)){
   const argv=Array.isArray(s.command)?s.command.slice(1):s.args;
   const first=Array.isArray(argv)&&argv.every(a=>typeof a==='string')?argv.find(a=>!['-y','--yes'].includes(a)):null;
   if(!first||first.startsWith('-'))skip('Unsupported npx argument grammar.');
   else if(!registrySpec.test(first))skip('Non-registry or unsupported npx package specification.');
   else if(!exact.test(first))add('MCP-002',loc);
  }
  const url=s.url??s.httpUrl??s.serverUrl;
  if(typeof url==='string')try{
   const {protocol,hostname}=new URL(url);
   if(protocol==='http:' && !/^(?:localhost\.?|\[::1\]|127\.\d+\.\d+\.\d+)$/.test(hostname))add('MCP-003',loc);
  }catch{skip('Unresolved endpoint.');}
  const headers=s.http_headers??s.headers;
  if(plain(headers)&&Object.entries(headers).some(([k,v])=>/^(?:authorization|proxy-authorization|x-api-key)$/i.test(k)&&typeof v==='string'&&v.trim()&&!v.includes('\${')))add('MCP-004',loc);
  const env=s.env??s.environment;
  if(plain(env)&&Object.entries(env).some(([k,v])=>/token|password|secret|api_?key|credential/i.test(k)&&typeof v==='string'&&v.trim()&&!/^(?:\$\{[^}]+\}|\{env:[^}]+\}|\$[A-Z_][A-Z_0-9]*)$/.test(v)))add('MCP-004',loc);
 }
}
// Bound lexical checks on generated/minified text separately from JSON lockfiles.
function sourceShapeSupported(text){
 let start=0,lines=1;
 for(let i=0;i<text.length;i++){
  const c=text.charCodeAt(i);
  if(c===10||c===13){
   if(c===13&&text.charCodeAt(i+1)===10)i++;
   start=i+1;
   if(++lines>LIMITS.sourceLines)return false;
  }else if(i-start>=LIMITS.sourceLineUnits)return false;
 }
 return true;
}
export function analyze(files,{correlation=true,findingLimit=LIMITS.findings}={}){
 if(!Number.isSafeInteger(findingLimit)||findingLimit<1||findingLimit>LIMITS.findings)throw Error('Invalid finding limit.');
 const collector=collectFindings(findingLimit);
 const {coverage,skipped}=analyzeBatch(files,collector,correlation);
 const result=collector.finish(skipped,findingLimit<LIMITS.findings?'Public finding limit reached.':'Finding limit reached.');
 attachDeployment(result.findings,files,coverage);
 return {schemaVersion:1,scope:'explicit files',coverage,skipped,...result,
  ...coverageStatus({coverage,skipped,selectedFiles:files.length,...result})};
}

// Project scans hold one collector across every bounded input batch.
export function analyzeBatch(files,collector,correlation=false){
 if(!Array.isArray(files)||files.length>LIMITS.files)throw new Error('Invalid file selection.');
 const coverage=[],skipped=[];
 const seen=new Set();
 let bytes=0;
 for(const f of files){
  if(!plain(f)||!safeName(f.name)||typeof f.text!=='string')throw new Error('Invalid selected file.');
  const {name,text}=f;
  if(seen.has(name))throw new Error('Duplicate file selection.');seen.add(name);
  if(text.length>LIMITS.fileBytes)throw new Error('File exceeds byte limit.');
  const size=new TextEncoder().encode(text).length;bytes+=size;
  if(size>LIMITS.fileBytes||bytes>LIMITS.totalBytes)throw new Error('Selection exceeds byte limit.');
  const add=(id,location,detail={})=>collector.add({...rule(id),file:name,location,...detail});
  const skip=reason=>{if(!skipped.some(s=>s.file===name&&s.reason===reason))skipped.push({file:name,reason});};
  const kind=kindOf(name);
  if(kind==='unsupported'){skip('Unsupported file type.');continue;}
  if(['source','policy','android'].includes(kind)&&!sourceShapeSupported(text)){skip('Source line or line-count budget exceeded.');continue;}
  if(kind==='source'||kind==='android'){
   coverage.push({file:name,checks:kind});
   const script=/\.[cm]?[jt]sx?$/i.test(name);
   const live=script?mask(text).split(/\r?\n/):null;
   const clean=script?mask(text,true).split(/\r?\n/):null;
   for(const [i,line] of text.split(/\r?\n/).entries()){
    if(!line)continue;
    const loc='line '+(i+1);
    if(kind==='android'){const m=/android:usesCleartextTraffic\s*=\s*['"]true['"]/.exec(line);if(m)add('APP-002',loc,{line:i+1,column:m.index+1});continue;}
    for(const [id,re] of patterns){
     const raw=id==='PRIV-002';
     const input=raw||!script?line:clean[i];
     for(const m of input.matchAll(re)){
      if(!raw&&script&&live[i][m.index]===' ')continue;
      add(id,loc,{line:i+1,column:m.index+1});
     }
    }
    // TLS hybrid named groups carry both primitives in one identifier.
    for(const m of line.matchAll(/\b(?:(X25519|SecP256r1)MLKEM768|(SecP384r1)MLKEM1024)\b/gi)){
     const curve=(m[1]??m[2]).toUpperCase();
     add('PQC-001',loc,{algorithm:curve,line:i+1,column:m.index+1});
     add('PQC-002',loc,{algorithm:m[2]?'ML-KEM-1024':'ML-KEM-768',line:i+1,column:m.index+curve.length+1});
    }
    for(const [id,re] of cryptoRules){const names=new Set();for(const m of line.matchAll(re)){const algorithm=m[0].toUpperCase();if(!names.has(algorithm)){names.add(algorithm);add(id,loc,{algorithm,line:i+1,column:m.index+1});}}}
   }
   inspectExpanded(name,text,add,skip);continue;
  }
  if(kind==='inventory'){
   try{const i=inventoryFile(name,text);coverage.push({file:name,checks:'bounded dependency inventory',inventoryCount:i.items.length});for(const reason of i.skipped)skip(reason);skip('Advisory matching requires supplied records via audit-inventory.');}catch{skip('Unsupported or invalid dependency inventory.');}
   continue;
  }
  if(['policy','manifest','deployment'].includes(kind)){
   if(name.endsWith('.json')){try{if(!plain(JSON.parse(text)))throw Error();}catch{skip('Invalid JSON object.');continue;}}
   coverage.push({file:name,checks:kind});inspectExpanded(name,text,add,skip);
   continue;
  }
  let data;try{data=name.split('/').at(-1)==='config.toml'?codexConfig(text,skip):JSON.parse(text);}catch{skip(name.endsWith('.jsonc')?'Only strict JSON syntax is supported in JSONC configuration.':'Invalid JSON.');continue;}
  if(kind==='config'){if(!plain(data)){skip('Expected a JSON object.');continue;}coverage.push({file:name,checks:kind});config(data,add,skip);if(!name.endsWith('.toml'))inspectExpanded(name,text,add,skip);continue;}
  const entries=packagesOf(data);
  if(!entries||entries.length>LIMITS.dependencies){skip('Unsupported or oversized npm lockfile.');continue;}
  coverage.push({file:name,checks:kind});
  for(const [i,[packagePath,p]] of entries.entries()){
   if(!plain(p)){skip('Malformed package entry.');continue;}
   if(p.hasInstallScript===true){
    const packageName=/(?:^|\/)node_modules\/((?:@[a-z0-9._-]+\/)?[a-z0-9][a-z0-9._-]*)$/.exec(packagePath)?.[1];
    const safe=packageName&&packageName.length<=214&&typeof p.version==='string'&&/^\d{1,8}\.\d{1,8}\.\d{1,8}$/.test(p.version)&&p.resolved==='https://registry.npmjs.org/'+packageName+'/-/'+packageName.split('/').at(-1)+'-'+p.version+'.tgz';
    add('DEP-003','package entry '+(i+1),safe?{packageName,version:p.version}:{});
   }
   if(typeof p.resolved==='string'&&/^https:\/\/[^?#]+\.tgz(?:[?#]|$)/i.test(p.resolved)&&!(typeof p.integrity==='string'&&digest.test(p.integrity)))add('DEP-001','package entry '+(i+1));
   if(typeof p.resolved==='string'&&/^http:\/\//i.test(p.resolved))add('DEP-004','package entry '+(i+1));
  }
  skip(advisoryRequired);
 }
 const covered=new Set(coverage.map(c=>c.file));
 if(correlation)correlate(files.filter(f=>covered.has(f.name)),(id,file,{location,...detail},related)=>collector.add({...rule(id),file,location,...detail,related}),reason=>skipped.push({file:null,reason}));
 if(!files.length)skipped.push({file:null,reason:'No files selected.'});
 return {coverage,skipped};
}
// Only attach declarations from an equally scoped, selected deployment file.
export function attachDeployment(rows,files,coverage){
 const byName=new Map(files.map(f=>[f.name,f.text]));
 for(const row of rows){
  if(row.id!=='WEB-001')continue;
  const file=row.file.slice(0,row.file.lastIndexOf('/')+1)+'vercel.json';
  if(!byName.has(file)||!coverage.some(c=>c.file===file))continue;
  const entries=JSON.parse(byName.get(file))?.headers;
  if(!Array.isArray(entries))continue;
  if(entries.some(e=>e?.source==='/(.*)'&&Array.isArray(e.headers)&&e.headers.some(h=>
   /^(content-security-policy|x-content-type-options|x-frame-options)$/i.test(h?.key)&&typeof h?.value==='string'&&h.value.trim()))){
   row.related=[{file,location:'headers',role:'deployment declarations'}];
   row.context='Selected Vercel configuration declares security headers. Verify deployed route coverage and header values before acting.';
  }
 }
}
export const examples=Object.freeze({
 mcp:{name:'mcp.json',text:'{"mcpServers":{"docs":{"command":"npx","args":["-y","example-docs@latest"]}}}'},
 privacy:{name:'logger.ts',text:'// Request handler\nconsole.log(request.email);'},
 quantum:{name:'crypto.ts',text:'const signatureAlgorithm = "ECDSA";'},
 database:{name:'firestore.rules',text:'match /messages/{id} { allow create: if true; }'},
 payment:{name:'api/paystack/verify/route.ts',text:'const reference = request.body.reference; await verify(reference); await createOrder(reference);'},
 upload:{name:'upload.ts',text:"data.append('upload_preset', preset);"}
});
export function sample(name){if(!Object.hasOwn(examples,name))throw new Error('Unknown example.');return analyze([examples[name]]);}
