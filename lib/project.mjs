import {createHash} from 'node:crypto';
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
import {attachDeployment,analyzeBatch,kindOf,safeName} from './engine.mjs';
import {correlate} from './expanded.mjs';
import {rule,PROJECT_LIMITS,LIMITS} from './catalog.mjs';
import {dataset} from './advisories.mjs';
import {audit} from './audit.mjs';
import {collectFindings,coverageStatus,advisoryRequired} from './findings.mjs';
import {reviewSession} from './review-session.mjs';
import {ProjectError} from './project-errors.mjs';

const ignored=/^(?:node_modules|vendor|dist|build|out|coverage|target|__pycache__|\.next|\.git|\.wrangler|\.zazaguard|\.venv|venv|\.vercel|\.cache|\.turbo|(?:\.?backup)(?:$|[-_.].*)|.*\.bak)$/i;
const configDirs=new Set(['.claude','.codex','.cursor','.vscode','.gemini','.qwen','.github']);
const eligibleHidden=new Set(['.mcp.json']);
async function metadata(auth,name){
 const target=path.join(auth.root,name);
 try{await fs.lstat(target);}catch(e){if(e.code==='ENOENT')return {text:null};return {unreadable:true};}
 const {files}=await readSelected(auth.root,[name],{maxBytes:65536,authorization:auth});
 return files.length?{text:files[0].text}:{unreadable:true};
}
// Deliberately conservative subset: literals, *.suffix, and root directory/*.
// Do not interpret negation, complex globs, escapes or nested ignore files as full Git semantics.
function ignoreKey(name){return process.platform==='linux'?name:name.toLowerCase();}
function ignoreRules(text){
 const rules=[],lines=[];let unsupported=0,line=0;
 for(const raw of (text??'').split(/\r?\n/)){
  line++;const s=raw.trim();if(!s||s.startsWith('#'))continue;
  if(raw!==s){unsupported++;if(lines.length<16)lines.push(line);continue;}
  if(rules.length>=256){unsupported++;if(lines.length<16)lines.push(line);continue;}
  if(s==='.env*'||s==='/.env*'){rules.push({env:true,root:s[0]==='/'});continue;}
  if(/^\*\.[A-Za-z0-9._-]+$/.test(s)){rules.push({suffix:s.slice(1).toLowerCase()});continue;}
  // A .gitkeep placeholder cannot contain eligible source. Other exceptions
  // still require review. Never re-include a child of an excluded directory.
  const children=/^\/?([^!*?#\\[\]]+)\/\*$/.exec(s);
  if(children&&safeName(children[1])){
   rules.push({children:ignoreKey(children[1])});
   continue;
  }
  const keep=/^!\/?(.+)\/\.gitkeep$/.exec(s);
  if(keep&&rules.some(r=>r.children===ignoreKey(keep[1])))continue;
  const v=s.replace(/^\//,'').replace(/\/$/,'');
  if(!safeName(v)||/[!#*?\\[\]]/.test(v)){unsupported++;if(lines.length<16)lines.push(line);continue;}
  rules.push({value:ignoreKey(v),root:s.startsWith('/')||v.includes('/')});
 }
 return {rules,unsupported,lines};
}
function ignoredBy(rules,rel){
 rel=ignoreKey(rel);
 return rules.some(r=>r.env?(r.root?[rel]:rel.split('/')).some(part=>/^\.env/i.test(part)):r.children?rel.startsWith(r.children+'/'):r.suffix?rel.toLowerCase().endsWith(r.suffix):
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
 const files=[],excluded={},limitations=['Only supported types in the authorized root. Root .gitignore literals, suffixes, .env* and directory/* subset only; nested or complex Git ignore rules are not fully interpreted. Explicit scan remains available.'];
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
    if(!st.isFile()||st.nlink!==1||await fs.realpath(target)!==target){
     omitEntry('linked or changed file');continue;
    }
    if(st.size>PROJECT_LIMITS.fileBytes){omitEntry('oversized file');continue;}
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
 const traversalLimited=limited||!!excluded['depth limit']||!!excluded['unavailable directory']||!!excluded['linked or changed directory'];
 const selectionReasons=[];
 if(ignore.unreadable)selectionReasons.push('IGNORE_UNREADABLE');
 if(unsupported||nestedIgnore)selectionReasons.push('IGNORE_REVIEW');
 if(traversalLimited)selectionReasons.push('DISCOVERY_LIMIT');
 return {scope:'authorized project discovery',files:ordinary,excludedTypes,explicitOnly,
  configurationWarning:'Agent configurations may contain credentials. Select specific paths only with owner approval. Findings are redacted.',
  unsupportedIgnoreLines:lines,parallelComponents:ordinary.filter(n=>n.startsWith('src/components/')&&ordinary.includes(n.slice(4))),
  excluded,limits:PROJECT_LIMITS,limited:traversalLimited,requiresSelection:selectionReasons.length>0,selectionReasons,limitations};
}
// Optional OSV path is CLI-only; MCP selection arguments cannot supply this option.
export async function scanProject(project,selection,authorization,{osvPath,fromList=false}={}){
 const auth=authorization??await authorizeRoot(project);
 if(!selection||!['project','files'].includes(selection.scope))throw new ProjectError('INVALID_SCOPE');
 const discovery=await discoverProject(auth.root,auth);
 let names;
 if(selection.scope==='project'){
  if(Object.keys(selection).length!==1)throw new ProjectError('INVALID_SCOPE');
  if(discovery.requiresSelection)throw new ProjectError(discovery.selectionReasons[0]);
  names=discovery.files;
 }else{
  if(Object.keys(selection).length!==2||!Array.isArray(selection.files))throw new ProjectError('INVALID_SCOPE');
  names=selection.files;
  if(!names.length||names.length>PROJECT_LIMITS.files)throw new ProjectError('FILE_COUNT');
  if(names.some(n=>typeof n!=='string'))throw new ProjectError('INELIGIBLE_PATH');
  if(names.some(n=>/[\r\n]/.test(n)))throw new ProjectError('LINE_ENDING');
  if(new Set(names.map(n=>n.toLowerCase())).size!==names.length)throw new ProjectError('DUPLICATE_PATH');
  if(fromList&&names.some(n=>discovery.explicitOnly.includes(n)))throw new ProjectError('EXPLICIT_CONFIG');
  if(names.some(n=>!discovery.files.includes(n)&&!discovery.explicitOnly.includes(n)))throw new ProjectError('INELIGIBLE_PATH');
 }
 const root=await verifyRoot(auth),files=[],skipped=[],coverage=[];
 let advisoryInput;
 if(osvPath!==undefined){
  if(typeof osvPath!=='string'||!osvPath.endsWith('.json'))throw Error('Select a project-relative OSV JSON file.');
  const selected=await readSelected(root,[osvPath],{maxBytes:LIMITS.fileBytes,authorization:auth});
  if(selected.files.length!==1||selected.skipped.length)throw Error('Advisory input unavailable or exceeds the local 1 MiB limit.');
  try{
   const {records,freshness}=dataset(JSON.parse(selected.files[0].text));
   // Validate the bounded dataset before reading project source.
   audit({lockfileVersion:3,packages:{}},records);
   advisoryInput={records,freshness,bytesRead:selected.bytesRead};
  }catch{throw Error('Invalid or oversized supplied OSV records.');}
 }
 let total=0,batches=0;
 for(const name of names){
  if(total>=PROJECT_LIMITS.totalBytes){skipped.push({file:name,reason:'Project byte budget exhausted.'});continue;}
  const selected=await readSelected(root,[name],{maxBytes:PROJECT_LIMITS.totalBytes-total,authorization:auth});
  skipped.push(...selected.skipped);
  total+=selected.bytesRead;
  files.push(...selected.files);
 }
 const collector=collectFindings(PROJECT_LIMITS.findings,{deduplicate:true});
 let group=[],bytes=0;
 function flush(){
  if(!group.length)return;
  const r=analyzeBatch(group,collector);batches++;
  coverage.push(...r.coverage);skipped.push(...r.skipped);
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
 correlate(files.filter(f=>covered.has(f.name)),(id,file,{location,...detail},related)=>collector.add({...rule(id),file,location,...detail,related}),reason=>skipped.push({file:null,reason}));
 if(!files.length)skipped.push({file:null,reason:'No eligible files were scanned.'});
 if(selection.scope==='project'){
  for(const key of ['oversized file','unavailable file','linked or changed file']){
   const count=discovery.excluded[key];
   if(count)skipped.push({file:null,reason:'Discovery excluded '+count+' candidate(s) ('+key+').'});
  }
 }
 if(discovery.limited)skipped.push({file:null,reason:'Project discovery limit reached.'});
 const ranked=collector.finish(skipped,'Project finding limit reached.');
 attachDeployment(ranked.findings,files,coverage);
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
    // A successful comparison supersedes only this lock's pending check.
    // Keep static errors and report any unresolved comparisons separately.
    const pending=skipped.findIndex(s=>s.file===name&&s.reason===advisoryRequired);
    if(pending>=0)skipped.splice(pending,1);
    const retained=rows.slice(0,Math.max(0,LIMITS.findings-matches.length));
    if(retained.length<rows.length||missed.some(reason=>/finding limit/i.test(reason)))evidenceTruncated=true;
    matches.push(...retained.map(f=>({...f,file:name})));
    results.push({file:name,eligibleVersions,compared,withoutRecord,unresolved,withdrawn,findingsReturned:retained.length,skipped:missed});
   }catch{omissions.push({file:name,reason:'Unsupported lockfile or advisory comparison budget exceeded.'});}
  }
  if(!candidates.length)omissions.push({file:null,reason:'No npm lockfiles selected.'});
  const auditCoverage=omissions.length||results.some(r=>r.skipped.length)||evidenceTruncated?'partial':'supplied-records-checked';
  dependencyAudit={freshness:advisoryInput.freshness,datasetId:createHash('sha256').update(JSON.stringify(advisoryInput.records)).digest('hex'),coverage:auditCoverage,scope:'supplied OSV records only; no network',advisoryBytesRead:advisoryInput.bytesRead,recordsSupplied:Array.isArray(advisoryInput.records)?advisoryInput.records.length:1,selectedLocks:candidates.length,auditedLocks:results.length,lockfileLimit:8,findings:matches,results,skipped:omissions,evidenceTruncated,limitations:['Independent offline advisory coverage, not a complete vulnerability database. Verify record freshness, deployment and reachability.','Non-npm inventory matching remains a separate audit-inventory command.']};
 }
 await verifyRoot(auth);
 const status=coverageStatus({coverage,skipped,selectedFiles:names.length,findings:ranked.findings,evidenceTruncated:ranked.evidenceTruncated,dependencyAudit});
 return {schemaVersion:1,excludedTypes:discovery.excludedTypes,...status,...ranked,
  explicitOnlyOmitted:discovery.explicitOnly.filter(n=>!names.includes(n)).length,parallelComponents:discovery.parallelComponents,
  scope:selection.scope==='project'?'authorized project':'authorized project files',
  readFiles:files.length,batches,bytesRead:total,coverage,skipped,excluded:discovery.excluded,limitations:discovery.limitations,
  ...(dependencyAudit?{dependencyAudit}:{})};
}
export async function localProject(authorized,authorization){
 const auth=authorization??await authorizeRoot(authorized);
 if(path.resolve(authorized)!==auth.root)throw Error('Choose the canonical project directory for project mode.');
 const review=reviewSession(auth.root,selection=>scanProject(auth.root,selection,auth));
 let active=false;
 return {limits:PROJECT_LIMITS,call:async(name,args)=>{
  if(active)throw new ProjectError('BUSY');
  active=true;
  try{
  if(name==='discover_project'&&Object.keys(args).length===0)return await discoverProject(auth.root,auth);
  if(name==='scan_project'){
   const {detail='compact',...selection}=args;
   if(!['compact','full'].includes(detail))throw new ProjectError('INVALID_DETAIL');
   const report=await scanProject(auth.root,selection,auth);
   return detail==='full'?report:compactProject(report);
  }
  await verifyRoot(auth);
  return await review(name,args);
  }finally{active=false;}
 }};
}
