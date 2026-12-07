import {analyze,safeName,plain,kindOf} from './engine.mjs';
import {compactProject} from './compact.mjs';
import {audit} from './audit.mjs';
export const PUBLIC_LIMITS=Object.freeze({requestBytes:16384,files:8,fileBytes:8192,totalBytes:12288,advisoryRecords:32,findings:80});
const encoder=new TextEncoder();
const byteSize=s=>encoder.encode(s).length;
const blocked=/^(?:\.env(?:\..*)?|\.git|\.ssh|\.aws|\.gnupg|\.npmrc|\.netrc|node_modules|id_(?:rsa|ed25519)|credentials(?:\.json)?|service[-_]?account(?:[-_].*)?\.json|.*firebase-adminsdk.*\.json|.*\.(?:pem|key|p8|p12|pfx|kdbx))$/i;
// This is a rejection heuristic after receipt, not consent or comprehensive DLP.
const credential=/-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----|\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|sk_live_[A-Za-z0-9]{16,}|AKIA[A-Z0-9]{16})\b/;
const exact=(o,keys)=>plain(o)&&Object.keys(o).length===keys.length&&keys.every(k=>Object.hasOwn(o,k));
const declared=a=>a.dataClassification==='public-or-synthetic';
const privateStem=/(?:^|[-_.])(?:secrets?|credentials?|tokens?|service[-_]?accounts?|private[-_]?keys?|access[-_]?tokens?)(?:$|[-_.])/i;
const publicPath=name=>safeName(name)&&!/(?:^|\/)(?:\.codex\/auth\.json|\.claude\.json|\.docker\/config\.json)$/i.test(name)&&!name.split('/').some(p=>blocked.test(p)||privateStem.test(p)||/^(?:id_(?:ecdsa|dsa)|.*\.(?:jks|keystore))$/i.test(p))&&!credential.test(name);
const excludedPlanner=/^(?:node_modules|vendor|dist|build|out|coverage|target|\.next|\.git|\.wrangler|\.zazaguard|\.venv|venv|\.vercel|\.cache|\.turbo|(?:\.?backup)(?:$|[-_.].*)|.*\.bak)$/i;
export function scanPublic(args){
 const detail=plain(args)&&Object.hasOwn(args,'detail')?args.detail:'full';
 if(!(exact(args,['dataClassification','files'])||exact(args,['dataClassification','files','detail']))||!['compact','full'].includes(detail)||!declared(args)||!Array.isArray(args.files)||!args.files.length||args.files.length>PUBLIC_LIMITS.files)throw Error('Invalid public scan selection.');
 let total=0;const seen=new Set(),files=[];
 for(const f of args.files){
  if(!exact(f,['path','content'])||!publicPath(f.path)||typeof f.content!=='string'||seen.has(f.path.toLowerCase())||f.content.includes('\0'))throw Error('Unsafe or invalid public file.');
  const n=byteSize(f.content);total+=n;
  if(n>PUBLIC_LIMITS.fileBytes||total>PUBLIC_LIMITS.totalBytes||credential.test(f.content))throw Error('Public input exceeds limits or resembles a credential.');
  seen.add(f.path.toLowerCase());files.push({name:f.path,text:f.content});
 }
 const r=analyze(files);
 if(r.findings.length>PUBLIC_LIMITS.findings){r.findings=r.findings.slice(0,PUBLIC_LIMITS.findings);r.skipped.push({file:null,reason:'Public finding limit reached.'});}
 const compact=compactProject(r);
 const report=detail==='compact'?{...compact,coverage:r.coverage}:{...r,detail:'full',issueCount:compact.issueCount,occurrenceCount:compact.occurrenceCount,countNote:compact.countNote};
 const covered=new Set(r.coverage.map(c=>c.file));
 return {...report,selectedFiles:files.length,readFiles:files.length,scannedFiles:covered.size,bytesRead:total,skippedFiles:files.length-covered.size,fileCoverage:covered.size===files.length?'complete':'partial',checkCoverage:!covered.size?'empty':r.skipped.some(s=>s.file&&covered.has(s.file)&&!/occurrence limit/i.test(s.reason))?'partial':'selected-checks-complete',evidenceTruncated:r.skipped.some(s=>/finding limit|occurrence limit|correlation limit|reference limit|related product locations limited/i.test(s.reason)),dataClassification:'public-or-synthetic (caller declaration; not verified)',retention:'no application storage; provider metadata policies apply',limitations:['Do not send confidential source or credentials. The service cannot verify consent or detect all secrets.','Pattern checks are not proof of exploitability or complete coverage. Correlation is limited to files in this request.']};
}
export function auditPublic(args){
 if(!exact(args,['dataClassification','lockfile','advisories'])||!declared(args)||typeof args.lockfile!=='string'||typeof args.advisories!=='string'||byteSize(args.lockfile)+byteSize(args.advisories)>PUBLIC_LIMITS.totalBytes||credential.test(args.lockfile)||credential.test(args.advisories))throw Error('Invalid public advisory input.');
 let lock,records;try{lock=JSON.parse(args.lockfile);records=JSON.parse(args.advisories);}catch{throw Error('Invalid JSON.');}
 if(!plain(lock)||!Array.isArray(records)||records.length>PUBLIC_LIMITS.advisoryRecords)throw Error('Unsupported public advisory selection.');
 // Never perform network lookups from a public request.
 const r=audit(lock,records);
 return {schemaVersion:r.schemaVersion,scope:r.scope,withdrawn:r.withdrawn,compared:r.compared,withoutRecord:r.withoutRecord,unresolved:r.unresolved,findings:r.findings.slice(0,PUBLIC_LIMITS.findings),skipped:[...r.skipped,...(r.findings.length>PUBLIC_LIMITS.findings?['Public finding limit reached.']:[])],limitations:['Caller-supplied advisory data only; authenticity and freshness not verified.','Use local audit-online for an authorized public npm metadata lookup.']};
}

// Path/size metadata only: no source, network, filesystem, or retained session.
// Account for raw budgets and optional measured JSON-string sizes; actual requests still need measurement.
export const PLAN_LIMITS=Object.freeze({paths:48,requestReserveBytes:1024});
// jsonContentBytes is the UTF-8 length of JSON.stringify(content), including quotes.
// The baseline includes exact path escaping and a compact canonical RPC envelope.
// Unmeasured strings use a heuristic allowance, never a transport guarantee.
const contentEstimate=f=>f.jsonContentBytes??Math.ceil(f.bytes*1.15)+2;
function requestEstimate(files){
 const envelope={jsonrpc:'2.0',id:1,method:'tools/call',params:{name:'scan_files',arguments:{dataClassification:'public-or-synthetic',detail:'compact',files:files.map(f=>({path:f.path,content:''}))}}};
 return byteSize(JSON.stringify(envelope))+files.reduce((n,f)=>n+contentEstimate(f)-2,0);
}
const fitsRequest=files=>requestEstimate(files)+PLAN_LIMITS.requestReserveBytes<=PUBLIC_LIMITS.requestBytes;
export function suggestBatches(args){
 if(!exact(args,['dataClassification','files'])||!declared(args)||!Array.isArray(args.files)||!args.files.length||args.files.length>PLAN_LIMITS.paths)throw Error('Invalid public planning selection.');
 const seen=new Set(),eligible=[],skipped=[],roots=[];
 for(const f of args.files){
  if(!(exact(f,['path','bytes'])||exact(f,['path','bytes','jsonContentBytes']))||!publicPath(f.path)||!Number.isSafeInteger(f.bytes)||f.bytes<0||seen.has(f.path.toLowerCase()))throw Error('Invalid public planning metadata.');
  if(Object.hasOwn(f,'jsonContentBytes')&&(!Number.isSafeInteger(f.jsonContentBytes)||f.jsonContentBytes<2||f.jsonContentBytes-2<f.bytes||f.jsonContentBytes-2>f.bytes*6))throw Error('Invalid serialized content size.');
  seen.add(f.path.toLowerCase());
  if(f.path.split('/').some(p=>excludedPlanner.test(p))){skipped.push({path:f.path,reason:'Generated or backup path excluded from suggestions.'});continue;}
  if(/(?:^|\/)package\.json$/.test(f.path))roots.push(f.path.slice(0,-12));
  if(f.bytes>PUBLIC_LIMITS.fileBytes){skipped.push({path:f.path,reason:'Exceeds hosted per-file limit; use authorized local review.'});continue;}
  if(kindOf(f.path)==='unsupported'){skipped.push({path:f.path,reason:'Unsupported file type.'});continue;}
  const item={path:f.path,bytes:f.bytes,...(Object.hasOwn(f,'jsonContentBytes')?{jsonContentBytes:f.jsonContentBytes}:{})};
  if(!fitsRequest([item])){skipped.push({path:f.path,reason:'Estimated or supplied serialized size exceeds the planning budget; use authorized local review.'});continue;}
  eligible.push(item);
 }
 const isPolicy=f=>/(?:^|\/)firestore\.rules$/i.test(f.path);
 const isProduct=f=>!isPolicy(f)&&kindOf(f.path)==='source'&&/\b(?:product|products|shop|storefront|paystack|stripe|flutterwave|payment|checkout|orders?|entitlements?|grants?)\b/i.test(f.path.replace(/([a-z])([A-Z])/g,'$1 $2').replace(/[_-]/g,' '));
 // Known package boundaries are inferred only from supplied manifest paths, including manifests too large to scan.
 roots.sort((a,b)=>b.length-a.length);
 const workspace=f=>roots.find(root=>f.path.startsWith(root))??'';
 const pathOrder=(a,b)=>a.path<b.path?-1:a.path>b.path?1:0;
 const family=f=>isPolicy(f)?0:isProduct(f)?1:/(?:storage\.rules|upload|cloudinary)/i.test(f.path)?2:/admin|auth|firebase/i.test(f.path)?3:4;
 const policyApplies=(p,f)=>workspace(p)===workspace(f)&&(!p.path.includes('/')||f.path.startsWith(p.path.slice(0,p.path.lastIndexOf('/')+1)));
 const sorted=eligible.sort((a,b)=>family(a)-family(b)||pathOrder(a,b));
 const batches=[];
 const fits=(b,f)=>b.files.length<PUBLIC_LIMITS.files&&b.bytes+f.bytes<=PUBLIC_LIMITS.totalBytes&&fitsRequest([...b.files,f]);
 for(const f of sorted){
  let batch;
  if(isProduct(f)){
   const candidates=sorted.filter(p=>isPolicy(p)&&policyApplies(p,f));
   const nearest=candidates.sort((a,b)=>b.path.length-a.path.length);
   const policy=nearest[0];
   if(policy&&policy.bytes+f.bytes<=PUBLIC_LIMITS.totalBytes&&fitsRequest([policy,f])){
    batch=batches.find(b=>b.files.some(x=>x.path===policy.path)&&fits(b,f));
    if(!batch){batch={files:[policy],bytes:policy.bytes,workspace:workspace(f)};batches.push(batch);}
   }
  }
  if(!batch)batch=batches.find(b=>b.workspace===workspace(f)&&fits(b,f)&&(!isPolicy(f)||!b.files.some(isPolicy))&&(!isProduct(f)||b.files.every(p=>!isPolicy(p)||policyApplies(p,f))));
  if(!batch){batch={files:[],bytes:0,workspace:workspace(f)};batches.push(batch);}
  if(!batch.files.some(x=>x.path===f.path)){batch.files.push(f);batch.bytes+=f.bytes;}
 }
 const planned=batches.map((b,i)=>({batch:i+1,files:b.files.map(f=>f.path),rawBytes:b.bytes,estimatedRequestBytes:requestEstimate(b.files),requestSizeBasis:b.files.every(f=>Object.hasOwn(f,'jsonContentBytes'))?'supplied-json-string-sizes':'heuristic-includes-unmeasured-content',requestHeadroomBytes:PUBLIC_LIMITS.requestBytes-requestEstimate(b.files),correlationHint:b.files.some(isPolicy)&&b.files.some(isProduct)?'Related product/payment paths and Firestore policy; verify actual workspace and data flow.':'No specific product-policy pairing inferred.'}));
 return {schemaVersion:1,scope:'public path and size planning only',batches:planned,selectedPaths:args.files.length,plannedPaths:eligible.length,skipped,repeatedPaths:eligible.filter(f=>planned.filter(b=>b.files.includes(f.path)).length>1).map(f=>f.path),limits:PUBLIC_LIMITS,limitations:['Paths and sizes must be explicitly authorized public or sanitized synthetic metadata. No contents were inspected.','Raw UTF-8 byte totals are not serialized JSON request sizes. Optionally supply jsonContentBytes (UTF-8 bytes of JSON.stringify(content), including quotes) for each file. Otherwise the planner estimates 15% extra string bytes. The estimate covers a canonical compact JSON-RPC request and reserves 1,024 bytes for client metadata/IDs; neither supplied lengths nor estimates are verified against content. Measure the actual serialized JSON request against 16 KiB; split or use local review if it does not fit.','Filename-based grouping is a heuristic, not proof of imports or workspace relationships. Repeated policies are intentional correlation context, not independent findings. Cross-batch correlation is not performed.','Use local project scanning for confidential inputs, larger selections, and complete selected-project correlation.']};
}
