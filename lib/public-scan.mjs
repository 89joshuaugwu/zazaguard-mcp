import {analyze,safeName,plain} from './engine.mjs';
import {audit} from './audit.mjs';
export const PUBLIC_LIMITS=Object.freeze({requestBytes:16384,files:8,fileBytes:8192,totalBytes:12288,advisoryRecords:32,findings:80});
const encoder=new TextEncoder();
const byteSize=s=>encoder.encode(s).length;
const blocked=/^(?:\.env(?:\..*)?|\.git|\.ssh|\.aws|\.gnupg|\.npmrc|\.netrc|node_modules|id_(?:rsa|ed25519)|credentials(?:\.json)?|service[-_]?account(?:[-_].*)?\.json|.*firebase-adminsdk.*\.json|.*\.(?:pem|key|p8|p12|pfx|kdbx))$/i;
// This is a rejection heuristic after receipt, not consent or comprehensive DLP.
const credential=/-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----|\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|sk_live_[A-Za-z0-9]{16,}|AKIA[A-Z0-9]{16})\b/;
const exact=(o,keys)=>plain(o)&&Object.keys(o).length===keys.length&&keys.every(k=>Object.hasOwn(o,k));
const declared=a=>a.dataClassification==='public-or-synthetic';
export function scanPublic(args){
 if(!exact(args,['dataClassification','files'])||!declared(args)||!Array.isArray(args.files)||!args.files.length||args.files.length>PUBLIC_LIMITS.files)throw Error('Invalid public scan selection.');
 let total=0;const seen=new Set(),files=[];
 for(const f of args.files){
  if(!exact(f,['path','content'])||!safeName(f.path)||f.path.split('/').some(p=>blocked.test(p))||typeof f.content!=='string'||seen.has(f.path.toLowerCase())||f.content.includes('\0'))throw Error('Unsafe or invalid public file.');
  const n=byteSize(f.content);total+=n;
  if(n>PUBLIC_LIMITS.fileBytes||total>PUBLIC_LIMITS.totalBytes||credential.test(f.path)||credential.test(f.content))throw Error('Public input exceeds limits or resembles a credential.');
  seen.add(f.path.toLowerCase());files.push({name:f.path,text:f.content});
 }
 const r=analyze(files);
 if(r.findings.length>PUBLIC_LIMITS.findings){r.findings=r.findings.slice(0,PUBLIC_LIMITS.findings);r.skipped.push({file:null,reason:'Public finding limit reached.'});}
 return {...r,dataClassification:'public-or-synthetic (caller declaration; not verified)',retention:'no application storage; provider metadata policies apply',limitations:['Do not send confidential source or credentials. The service cannot verify consent or detect all secrets.','Pattern checks are not proof of exploitability or complete coverage.']};
}
export function auditPublic(args){
 if(!exact(args,['dataClassification','lockfile','advisories'])||!declared(args)||typeof args.lockfile!=='string'||typeof args.advisories!=='string'||byteSize(args.lockfile)+byteSize(args.advisories)>PUBLIC_LIMITS.totalBytes||credential.test(args.lockfile)||credential.test(args.advisories))throw Error('Invalid public advisory input.');
 let lock,records;try{lock=JSON.parse(args.lockfile);records=JSON.parse(args.advisories);}catch{throw Error('Invalid JSON.');}
 if(!plain(lock)||!Array.isArray(records)||records.length>PUBLIC_LIMITS.advisoryRecords)throw Error('Unsupported public advisory selection.');
 // Never perform network lookups from a public request.
 const r=audit(lock,records);
 return {schemaVersion:r.schemaVersion,scope:r.scope,withdrawn:r.withdrawn,compared:r.compared,withoutRecord:r.withoutRecord,unresolved:r.unresolved,findings:r.findings.slice(0,PUBLIC_LIMITS.findings),skipped:[...r.skipped,...(r.findings.length>PUBLIC_LIMITS.findings?['Public finding limit reached.']:[])],limitations:['Caller-supplied advisory data only; authenticity and freshness not verified.','Use local audit-online for an authorized public npm metadata lookup.']};
}
