// Only the local CLI/stdio adapter imports this filesystem module.
// Discovery never executes project code, invokes git, follows links, or sends data.
import fs from 'node:fs/promises';
import path from 'node:path';
import {projectRoot,readSelected,sensitivePath} from './files.mjs';
import {analyze,kindOf,safeName} from './engine.mjs';
import {correlate} from './expanded.mjs';
import {rule,PROJECT_LIMITS,LIMITS} from './catalog.mjs';

const ignored=/^(?:node_modules|vendor|dist|build|out|coverage|target|__pycache__|\.next|\.git|\.wrangler|\.zazaguard|\.venv|venv|\.vercel|\.cache|\.turbo|(?:\.?backup)(?:$|[-_.].*)|.*\.bak)$/i;
const configDirs=new Set(['.claude','.codex','.cursor','.vscode','.gemini','.qwen','.github']);
const eligibleHidden=new Set(['.mcp.json']);
const metadata=async(root,name)=>{
 try{const s=await readSelected(root,[name],{maxBytes:65536});return s.files[0]?.text??null;}catch{return null;}
};
// Deliberately conservative subset: literal root/path/basename and *.suffix.
// Do not interpret negation, complex globs, escapes or nested ignore files as full Git semantics.
function ignoreRules(text){
 const rules=[];let unsupported=0;
 for(const raw of (text??'').split(/\r?\n/)){
  const s=raw.trim();if(!s||s.startsWith('#'))continue;
  if(rules.length>=256){unsupported++;continue;}
  if(/^\*\.[A-Za-z0-9._-]+$/.test(s)){rules.push({suffix:s.slice(1).toLowerCase()});continue;}
  const v=s.replace(/^\//,'').replace(/\/$/,'');
  if(!safeName(v)||/[!#*?\\[\]]/.test(v)){unsupported++;continue;}
  rules.push({value:v,root:s.startsWith('/')||v.includes('/')});
 }
 return {rules,unsupported};
}
function ignoredBy(rules,rel){
 return rules.some(r=>r.suffix?rel.toLowerCase().endsWith(r.suffix):
  r.root?(rel===r.value||rel.startsWith(r.value+'/')):rel.split('/').includes(r.value));
}
async function nextRoots(root){
 let manifest;try{manifest=JSON.parse(await metadata(root,'package.json')??'null');}catch{return [];}
 if(!manifest?.dependencies?.next&&!manifest?.devDependencies?.next)return [];
 const omitted=[];
 for(const name of ['app','pages'])try{
  const target=path.join(root,name);
  if((await fs.lstat(target)).isDirectory()&&await fs.realpath(target)===target)omitted.push('src/'+name);
 }catch{}
 return omitted;
}
async function verifiedRoot(authorized){
 const root=await projectRoot(authorized);
 if(root!==authorized)throw Error('Authorized project root changed.');
 return root;
}
export async function discoverProject(authorized){
 const root=await verifiedRoot(authorized);
 const {rules,unsupported}=ignoreRules(await metadata(root,'.gitignore'));
 const shadowed=await nextRoots(root);
 const files=[],excluded={},limitations=['Only supported types in the authorized root. Root .gitignore literal and suffix subset only; nested or complex Git ignore rules are not fully interpreted. Explicit scan remains available.'];
 if(unsupported)limitations.push('Some root ignore patterns were not interpreted: '+unsupported+'. Review eligible paths before selection.');
 let visited=0,limited=false,nestedIgnore=false;
 const omit=reason=>{excluded[reason]=(excluded[reason]??0)+1;};
 async function walk(dir,rel,depth){
  if(limited)return;
  if(depth>PROJECT_LIMITS.depth){omit('depth limit');limited=true;return;}
  let entries=[];
  try{
   if(await fs.realpath(dir)!==dir||!(await fs.lstat(dir)).isDirectory()){omit('linked or changed directory');return;}
   const handle=await fs.opendir(dir);
   try{for await(const entry of handle){
    if(++visited>PROJECT_LIMITS.entries){limited=true;omit('directory entry limit');break;}
    entries.push(entry);
   }}finally{try{await handle.close();}catch{}}
  }catch{omit('unavailable directory');return;}
  // Process only the bounded prefix already read.
  entries.sort((a,b)=>a.name<b.name?-1:a.name>b.name?1:0);
  for(const entry of entries){
   const name=entry.name,relative=rel?rel+'/'+name:name;
   if(rel&&name==='.gitignore')nestedIgnore=true;
   if(!safeName(relative)||sensitivePath(relative)||ignored.test(name)||ignoredBy(rules,relative)){
    omit('excluded name or ignore rule');continue;
   }
   if(shadowed.some(s=>relative===s||relative.startsWith(s+'/'))){omit('shadowed Next.js route tree');continue;}
   if(entry.isSymbolicLink()){omit('link');continue;}
   const target=path.join(dir,name);
   if(entry.isDirectory()){
    if(name.startsWith('.')&&!configDirs.has(name)){omit('hidden directory');continue;}
    if(!limited)await walk(target,relative,depth+1);
    else omit('discovery budget');
    continue;
   }
   if(!entry.isFile()||(name.startsWith('.')&&!eligibleHidden.has(name))||kindOf(relative)==='unsupported'){
    omit('unsupported or hidden file');continue;
   }
   if(files.length>=PROJECT_LIMITS.files){limited=true;omit('file count limit');continue;}
   try{
    const st=await fs.lstat(target);
    if(!st.isFile()||st.nlink!==1||st.size>PROJECT_LIMITS.fileBytes||await fs.realpath(target)!==target){
     omit('linked, changed or oversized file');continue;
    }
    files.push(relative);
   }catch{omit('unavailable file');}
  }
 }
 await walk(root,'',0);
 if(nestedIgnore)limitations.push('Nested ignore files were encountered; review discovery before scanning.');
 // An exact path list is required when ignore semantics are incomplete.
 return {scope:'authorized project discovery',files:files.sort(),excluded,limits:PROJECT_LIMITS,limited,requiresSelection:!!unsupported||nestedIgnore,limitations};
}
export async function scanProject(authorized,selection){
 const discovery=await discoverProject(authorized);
 if(!selection||!['project','files'].includes(selection.scope))throw Error('Choose an explicit project or files scope.');
 let names;
 if(selection.scope==='project'){
  if(Object.keys(selection).length!==1||discovery.requiresSelection)throw Error('Review discovery and select explicit files when ignore patterns are incomplete.');
  names=discovery.files;
 }else{
  if(Object.keys(selection).length!==2||!Array.isArray(selection.files)||!selection.files.length||selection.files.length>PROJECT_LIMITS.files||
     new Set(selection.files.map(n=>typeof n==='string'?n.toLowerCase():n)).size!==selection.files.length||
     selection.files.some(n=>typeof n!=='string'||!discovery.files.includes(n)))throw Error('Select unique eligible paths from discover_project.');
  names=selection.files;
 }
 const root=await verifiedRoot(authorized),files=[],skipped=[],coverage=[],findings=[];
 let total=0,truncated=false,batches=0;
 for(const name of names){
  if(total>=PROJECT_LIMITS.totalBytes){skipped.push({file:name,reason:'Project byte budget exhausted.'});continue;}
  const selected=await readSelected(root,[name],{maxBytes:PROJECT_LIMITS.totalBytes-total});
  skipped.push(...selected.skipped);
  for(const f of selected.files){total+=Buffer.byteLength(f.text);files.push(f);}
 }
 const seen=new Set();
 function add(f){
  const key=JSON.stringify([f.id,f.file,f.location,f.column??null,f.algorithm??null,f.related??null]);
  if(seen.has(key))return;
  if(findings.length>=PROJECT_LIMITS.findings){truncated=true;return;}
  seen.add(key);findings.push(f);
 }
 let group=[],bytes=0;
 function flush(){
  if(!group.length)return;
  const r=analyze(group);batches++;
  coverage.push(...r.coverage);skipped.push(...r.skipped);
  for(const f of r.findings)if(f.id!=='DB-007')add(f);
  group=[];bytes=0;
 }
 for(const f of files){
  const size=Buffer.byteLength(f.text);
  if(group.length>=LIMITS.files||bytes+size>LIMITS.totalBytes)flush();
  group.push(f);bytes+=size;
 }
 flush();
 // Re-run the bounded correlation pass once across the entire selected set.
 correlate(files,(id,file,{location,...detail},related)=>add({...rule(id),file,location,...detail,related}));
 if(!files.length)skipped.push({file:null,reason:'No eligible files were scanned.'});
 if(discovery.limited)skipped.push({file:null,reason:'Project discovery limit reached.'});
 if(truncated)skipped.push({file:null,reason:'Project finding limit reached.'});
 return {schemaVersion:1,scope:'authorized project '+selection.scope,selectionStatus:!coverage.length?'empty':skipped.length?'partial':'selected-checks-complete',
  selectedFiles:names.length,scannedFiles:files.length,batches,bytesRead:total,coverage,findings,skipped,excluded:discovery.excluded,limitations:discovery.limitations};
}
export async function localProject(authorized){
 const root=await projectRoot(authorized);
 return {limits:PROJECT_LIMITS,call:async(name,args)=>{
  if(name==='discover_project'&&Object.keys(args).length===0)return discoverProject(root);
  if(name==='scan_project')return scanProject(root,args);
  throw Error('Unsupported local project request.');
 }};
}
