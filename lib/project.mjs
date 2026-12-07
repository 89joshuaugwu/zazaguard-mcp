// Only the local CLI/stdio adapter imports this filesystem module.
// Discovery never executes project code, invokes git, follows links, or sends data.
import fs from 'node:fs/promises';
import {execFile} from 'node:child_process';
import {promisify} from 'node:util';
import {fileURLToPath} from 'node:url';
import {constants} from 'node:fs';
import path from 'node:path';
import {authorizeRoot,verifyRoot,readSelected,sensitivePath} from './files.mjs';
import {compactProject} from './compact.mjs';
import {analyze,kindOf,safeName} from './engine.mjs';
import {correlate} from './expanded.mjs';
import {rule,PROJECT_LIMITS,LIMITS} from './catalog.mjs';
import {audit} from './audit.mjs';

const ignored=/^(?:node_modules|vendor|dist|build|out|coverage|target|__pycache__|\.next|\.git|\.wrangler|\.zazaguard|\.venv|venv|\.vercel|\.cache|\.turbo|(?:\.?backup)(?:$|[-_.].*)|.*\.bak)$/i;
const configDirs=new Set(['.claude','.codex','.cursor','.vscode','.gemini','.qwen','.github']);
const eligibleHidden=new Set(['.mcp.json']);
async function metadata(auth,name){
 const target=path.join(auth.root,name);
 try{await fs.lstat(target);}catch(e){if(e.code==='ENOENT')return {text:null};return {unreadable:true};}
 const {files}=await readSelected(auth.root,[name],{maxBytes:65536,authorization:auth});
 return files.length?{text:files[0].text}:{unreadable:true};
}
// Deliberately conservative subset: literal root/path/basename and *.suffix.
// Do not interpret negation, complex globs, escapes or nested ignore files as full Git semantics.
function ignoreRules(text){
 const rules=[],lines=[];let unsupported=0,line=0;
 for(const raw of (text??'').split(/\r?\n/)){
  line++;const s=raw.trim();if(!s||s.startsWith('#'))continue;
  if(raw!==s){unsupported++;if(lines.length<16)lines.push(line);continue;}
  if(rules.length>=256){unsupported++;if(lines.length<16)lines.push(line);continue;}
  if(/^\*\.[A-Za-z0-9._-]+$/.test(s)){rules.push({suffix:s.slice(1).toLowerCase()});continue;}
  const v=s.replace(/^\//,'').replace(/\/$/,'');
  if(!safeName(v)||/[!#*?\\[\]]/.test(v)){unsupported++;if(lines.length<16)lines.push(line);continue;}
  rules.push({value:v,root:s.startsWith('/')||v.includes('/')});
 }
 return {rules,unsupported,lines};
}
function ignoredBy(rules,rel){
 return rules.some(r=>r.suffix?rel.toLowerCase().endsWith(r.suffix):
  r.root?(rel===r.value||rel.startsWith(r.value+'/')):rel.split('/').includes(r.value));
}
async function nextRoots(auth){
 const root=auth.root;
 let manifest;try{manifest=JSON.parse((await metadata(auth,'package.json')).text??'null');}catch{return [];}
 if(!manifest?.dependencies?.next&&!manifest?.devDependencies?.next)return [];
 const omitted=[];
 for(const name of ['app','pages'])try{
  const target=path.join(root,name);
  if((await fs.lstat(target)).isDirectory()&&await fs.realpath(target)===target)omitted.push('src/'+name);
 }catch{}
 return omitted;
}
export async function discoverProject(project,authorization){
 const auth=authorization??await authorizeRoot(project);
 if(process.platform==='linux')return discoverInRoot(auth);
 // Start installed code only. Do not inherit Node preloads, loaders or search paths.
 const helper=fileURLToPath(new URL('./discovery-helper.mjs',import.meta.url));
 const env=process.platform==='win32'?{SystemRoot:process.env.SystemRoot}:{};
 try{
  const {stdout}=await promisify(execFile)(process.execPath,[helper,auth.root,String(auth.dev),String(auth.ino),String(auth.birth)],{
   cwd:path.dirname(helper),env,shell:false,windowsHide:true,timeout:30000,maxBuffer:1024*1024
  });
  await verifyRoot(auth);
  return JSON.parse(stdout);
 }catch{throw Error('Authorized project discovery unavailable. Use explicit local scan.');}
}
export async function discoverInRoot(auth,enterDirectory){
 const root=await verifyRoot(auth);
 const ignore=await metadata(auth,'.gitignore');
 const {rules,unsupported,lines}=ignoreRules(ignore.text);
 const shadowed=await nextRoots(auth);
 const files=[],excluded={},limitations=['Only supported types in the authorized root. Root .gitignore literal and suffix subset only; nested or complex Git ignore rules are not fully interpreted. Explicit scan remains available.'];
 if(ignore.unreadable)limitations.push('Root ignore file exists but could not be safely read. Select explicit paths.');
 if(unsupported)limitations.push('Some root ignore patterns were not interpreted: '+unsupported+'. Review eligible paths before selection.');
 const excludedTypes={files:0,directories:0,other:0};
 let visited=0,limited=false,nestedIgnore=false;
 const omit=reason=>{excluded[reason]=(excluded[reason]??0)+1;};
 async function walk(dir,rel,depth,expected){
  if(limited)return;
  if(depth>PROJECT_LIMITS.depth){omit('depth limit');return;}
  const entries=[],children=new Map();
  let directory;
  try{
   const before=await fs.lstat(dir,{bigint:true});
   if(!expected||before.ino!==expected.ino||before.birthtimeNs!==expected.birth||!before.isDirectory()||before.dev!==auth.dev||await fs.realpath(dir)!==dir){omit('linked or changed directory');return;}
   let source=dir;
   if(enterDirectory){
    source=await enterDirectory(dir,before);
   }else if(process.platform==='linux'){
    directory=await fs.open(dir,constants.O_RDONLY|constants.O_DIRECTORY|constants.O_NOFOLLOW);
    const held=await directory.stat({bigint:true});
    source='/proc/self/fd/'+directory.fd;
    if(held.ino!==before.ino||held.dev!==before.dev||await fs.realpath(source)!==dir)throw Error();
   }
   if(source===dir)throw Error();
   const handle=await fs.opendir(source);
   try{for await(const entry of handle){
    if(++visited>PROJECT_LIMITS.entries){limited=true;omit('directory entry limit');break;}
    entries.push(entry);
    if(entry.isDirectory()){
     const child=await fs.lstat(path.join(source,entry.name),{bigint:true});
     if(child.isDirectory()&&child.dev===auth.dev)children.set(entry.name,{ino:child.ino,birth:child.birthtimeNs});
    }
   }}finally{try{await handle.close();}catch{}}
   const after=await fs.lstat(dir,{bigint:true});
   if(after.ctimeNs!==before.ctimeNs||after.ino!==before.ino||after.dev!==before.dev||await fs.realpath(dir)!==dir)throw Error();
  }catch{omit('unavailable directory');return;}
  finally{if(directory)await directory.close();}
  // Process only the bounded prefix already read.
  entries.sort((a,b)=>a.name<b.name?-1:a.name>b.name?1:0);
  for(const entry of entries){
   const omitEntry=reason=>{omit(reason);excludedTypes[entry.isFile()?'files':entry.isDirectory()?'directories':'other']++;};
   const name=entry.name,relative=rel?rel+'/'+name:name;
   if(rel&&name==='.gitignore')nestedIgnore=true;
   if(!safeName(relative)||sensitivePath(relative)||ignored.test(name)||ignoredBy(rules,relative)){
    omitEntry('excluded name or ignore rule');continue;
   }
   if(shadowed.some(s=>relative===s||relative.startsWith(s+'/'))){omitEntry('shadowed Next.js route tree');continue;}
   if(entry.isSymbolicLink()){omitEntry('link');continue;}
   const target=path.join(dir,name);
   if(entry.isDirectory()){
    if(name.startsWith('.')&&!configDirs.has(name)){omitEntry('hidden directory');continue;}
    if(!limited)await walk(target,relative,depth+1,children.get(name));
    else omitEntry('discovery budget');
    continue;
   }
   if(!entry.isFile()||(name.startsWith('.')&&!eligibleHidden.has(name))||kindOf(relative)==='unsupported'){
    omitEntry('unsupported or hidden file');continue;
   }
   if(files.length>=PROJECT_LIMITS.files){limited=true;omitEntry('file count limit');continue;}
   try{
    const st=await fs.lstat(target);
    if(!st.isFile()||st.nlink!==1||st.size>PROJECT_LIMITS.fileBytes||await fs.realpath(target)!==target){
     omitEntry('linked, changed or oversized file');continue;
    }
    files.push(relative);
   }catch{omitEntry('unavailable file');}
  }
 }
 await walk(root,'',0,auth);
 if(nestedIgnore)limitations.push('Nested ignore files were encountered; review discovery before scanning.');
 // An exact path list is required when ignore semantics are incomplete.
 await verifyRoot(auth);
 const explicitOnly=files.filter(n=>kindOf(n)==='config'||/(?:^|\/)(?:\.codex|\.claude|\.cursor|\.gemini|\.qwen|\.vscode)\//i.test(n)).sort();
 const ordinary=files.filter(n=>!explicitOnly.includes(n)).sort();
 return {scope:'authorized project discovery',files:ordinary,excludedTypes,explicitOnly,configurationWarning:'Agent configurations may contain credentials. Select specific paths only with owner approval. Findings are redacted.',unsupportedIgnoreLines:lines,parallelComponents:ordinary.filter(n=>n.startsWith('src/components/')&&ordinary.includes(n.slice(4))),excluded,limits:PROJECT_LIMITS,limited:limited||!!excluded['depth limit']||(!!excluded['unavailable directory']||!!excluded['linked or changed directory']),requiresSelection:limited||!!excluded['depth limit']||(!!excluded['unavailable directory']||!!excluded['linked or changed directory'])||!!unsupported||nestedIgnore||!!ignore.unreadable,limitations};
}
// Optional OSV path is CLI-only; MCP selection arguments cannot supply this option.
export async function scanProject(project,selection,authorization,{osvPath}={}){
 const auth=authorization??await authorizeRoot(project);
 if(!selection||!['project','files'].includes(selection.scope))throw Error('Choose an explicit project or files scope.');
 const discovery=await discoverProject(auth.root,auth);
 let names;
 if(selection.scope==='project'){
  if(Object.keys(selection).length!==1||discovery.requiresSelection)throw Error('Review discovery and select explicit files when exclusions or traversal are incomplete.');
  names=discovery.files;
 }else{
  if(Object.keys(selection).length!==2||!Array.isArray(selection.files)||!selection.files.length||selection.files.length>PROJECT_LIMITS.files||
     new Set(selection.files.map(n=>typeof n==='string'?n.toLowerCase():n)).size!==selection.files.length||
     selection.files.some(n=>typeof n!=='string'||!(discovery.files.includes(n)||discovery.explicitOnly.includes(n))))throw Error('Select unique eligible paths from discover_project.');
  names=selection.files;
 }
 const root=await verifyRoot(auth),files=[],skipped=[],coverage=[],findings=[];
 let advisoryInput;
 if(osvPath!==undefined){
  if(typeof osvPath!=='string'||!osvPath.endsWith('.json'))throw Error('Select a project-relative OSV JSON file.');
  const selected=await readSelected(root,[osvPath],{maxBytes:LIMITS.fileBytes,authorization:auth});
  if(selected.files.length!==1||selected.skipped.length)throw Error('Advisory input unavailable or exceeds the local 1 MiB limit.');
  try{
   const records=JSON.parse(selected.files[0].text);
   // Validate the bounded dataset before reading project source.
   audit({lockfileVersion:3,packages:{}},records);
   advisoryInput={records,bytesRead:selected.bytesRead};
  }catch{throw Error('Invalid or oversized supplied OSV records.');}
 }
 let total=0,truncated=false,batches=0;
 for(const name of names){
  if(total>=PROJECT_LIMITS.totalBytes){skipped.push({file:name,reason:'Project byte budget exhausted.'});continue;}
  const selected=await readSelected(root,[name],{maxBytes:PROJECT_LIMITS.totalBytes-total,authorization:auth});
  skipped.push(...selected.skipped);
  total+=selected.bytesRead;
  files.push(...selected.files);
 }
 const seen=new Set();
 function add(f){
  const key=JSON.stringify(f);
  if(seen.has(key))return;
  if(findings.length>=PROJECT_LIMITS.findings){truncated=true;return;}
  seen.add(key);findings.push(f);
 }
 let group=[],bytes=0;
 function flush(){
  if(!group.length)return;
  const r=analyze(group,{correlation:false});batches++;
  coverage.push(...r.coverage);skipped.push(...r.skipped);
  for(const f of r.findings)add(f);
  group=[];bytes=0;
 }
 for(const f of files){
  const size=Buffer.byteLength(f.text);
  if(group.length>=LIMITS.files||bytes+size>LIMITS.totalBytes)flush();
  group.push(f);bytes+=size;
 }
 flush();
 // Re-run the bounded correlation pass once across the entire selected set.
 const covered=new Set(coverage.map(c=>c.file));
 correlate(files.filter(f=>covered.has(f.name)),(id,file,{location,...detail},related)=>add({...rule(id),file,location,...detail,related}),reason=>skipped.push({file:null,reason}));
 if(!files.length)skipped.push({file:null,reason:'No eligible files were scanned.'});
 if(discovery.limited)skipped.push({file:null,reason:'Project discovery limit reached.'});
 if(truncated)skipped.push({file:null,reason:'Project finding limit reached.'});
 // Audit only selected and statically covered npm locks, using the same in-memory
 // snapshot; no additional project reads or network. Bound aggregate work/output.
 let dependencyAudit;
 if(advisoryInput){
  const candidates=names.filter(n=>kindOf(n)==='lock'),results=[],omissions=[],matches=[];
  let evidenceTruncated=false,attempted=0;
  for(const name of candidates){
   const input=files.find(f=>f.name===name);
   if(!input||!covered.has(name)){omissions.push({file:name,reason:'Lockfile not covered by static scan.'});continue;}
   if(attempted>=8){omissions.push({file:name,reason:'Offline project audit limit of eight lockfiles reached.'});continue;}
   attempted++;
   try{
    const {findings:rows,skipped:missed,eligibleVersions,compared,withoutRecord,unresolved,withdrawn}=audit(JSON.parse(input.text),advisoryInput.records);
    const retained=rows.slice(0,Math.max(0,LIMITS.findings-matches.length));
    if(retained.length<rows.length||missed.some(reason=>/finding limit/i.test(reason)))evidenceTruncated=true;
    matches.push(...retained.map(f=>({...f,file:name})));
    results.push({file:name,eligibleVersions,compared,withoutRecord,unresolved,withdrawn,findingsReturned:retained.length,skipped:missed});
   }catch{omissions.push({file:name,reason:'Unsupported lockfile or advisory comparison budget exceeded.'});}
  }
  if(!candidates.length)omissions.push({file:null,reason:'No npm lockfiles selected.'});
  dependencyAudit={scope:'supplied OSV records only; no network',advisoryBytesRead:advisoryInput.bytesRead,recordsSupplied:Array.isArray(advisoryInput.records)?advisoryInput.records.length:1,selectedLocks:candidates.length,auditedLocks:results.length,lockfileLimit:8,findings:matches,results,skipped:omissions,evidenceTruncated,limitations:['Independent offline advisory coverage, not a complete vulnerability database. Verify record freshness, deployment and reachability.','Non-npm inventory matching remains a separate audit-inventory command.']};
 }
 await verifyRoot(auth);
 const missing=names.length-coverage.length;
 const evidenceTruncated=skipped.some(s=>/finding limit|occurrence limit|correlation limit|reference limit|related product locations limited/i.test(s.reason));
 const checkOmissions=skipped.filter(s=>s.file&&covered.has(s.file)&&!/occurrence limit/i.test(s.reason));
 return {schemaVersion:1,excludedTypes:discovery.excludedTypes,fileCoverage:missing?'partial':names.length?'complete':'empty',skippedFiles:missing,checkCoverage:!coverage.length?'empty':checkOmissions.length?'partial':'selected-checks-complete',evidenceTruncated,explicitOnlyOmitted:discovery.explicitOnly.filter(n=>!names.includes(n)).length,parallelComponents:discovery.parallelComponents,scope:selection.scope==='project'?'authorized project':'authorized project files',selectionStatus:!coverage.length?'empty':skipped.length?'partial':'selected-checks-complete',
  selectedFiles:names.length,readFiles:files.length,scannedFiles:coverage.length,batches,bytesRead:total,coverage,findings,skipped,excluded:discovery.excluded,limitations:discovery.limitations,...(dependencyAudit?{dependencyAudit}:{})};
}
export async function localProject(authorized,authorization){
 const auth=authorization??await authorizeRoot(authorized);
 if(path.resolve(authorized)!==auth.root)throw Error('Choose the canonical project directory for project mode.');
 let active=false;
 return {limits:PROJECT_LIMITS,call:async(name,args)=>{
  if(active)throw Error('A local project request is already running.');
  active=true;
  try{
  if(name==='discover_project'&&Object.keys(args).length===0)return await discoverProject(auth.root,auth);
  if(name==='scan_project'){
   const {detail='compact',...selection}=args;
   if(!['compact','full'].includes(detail))throw Error('Invalid report detail.');
   const report=await scanProject(auth.root,selection,auth);
   return detail==='full'?report:compactProject(report);
  }
  throw Error('Unsupported local project request.');
  }finally{active=false;}
 }};
}
