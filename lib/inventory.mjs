// Conservative text adapters. These are inventories, not package-manager resolvers.
const maxBytes=1048576,maxEntries=10000,maxRecords=1000;
const validVersion=/^[A-Za-z0-9][A-Za-z0-9.+_!-]{0,127}$/;
const npmName=/^(?:@[a-z0-9][a-z0-9._-]*\/)?[a-z0-9][a-z0-9._-]*$/;
const names={
 npm:npmName,PyPI:/^[A-Za-z0-9][A-Za-z0-9._-]{0,213}$/,
 'crates.io':/^[A-Za-z0-9][A-Za-z0-9_-]{0,213}$/,
 Go:/^[A-Za-z0-9][A-Za-z0-9._~!\/-]{0,213}$/,
 Packagist:/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/,
 Maven:/^[A-Za-z0-9_.-]+:[A-Za-z0-9_.-]+$/
};
const normalize=(e,n)=>e==='PyPI'?n.toLowerCase().replace(/[-_.]+/g,'-'):n;
const baseName=n=>n.split('/').at(-1);
const unquote=s=>s.replace(/^(["'])(.*)\1$/,'$2');
export function inventoryFile(name,text){
 if(typeof name!=='string'||typeof text!=='string'||new TextEncoder().encode(text).length>maxBytes||text.includes('\0'))throw Error('Invalid inventory input.');
 const base=baseName(name),items=[],skipped=new Set(),seen=new Set();
 let kind='unknown',scope='declared or recorded identities, not runtime resolution';
 const add=(ecosystem,n,version,line)=>{
  if(typeof n!=='string'||typeof version!=='string'||n.length>214||!names[ecosystem]?.test(n)||!validVersion.test(version)){skipped.add('Unsupported identity or version.');return;}
  const normalized=normalize(ecosystem,n),key=ecosystem+'\0'+normalized+'\0'+version;
  if(seen.has(key))return;
  if(items.length>=maxEntries)throw Error('Inventory entry limit exceeded.');
  seen.add(key);items.push({ecosystem,name:normalized,version,...(line?{line}:{})});
 };
 const lines=text.split(/\r?\n/);
 if(base==='package-lock.json'||base==='npm-shrinkwrap.json'){
  kind='npm';
  let d;try{d=JSON.parse(text);}catch{throw Error('Invalid npm lockfile JSON.');}
  if(![2,3].includes(d?.lockfileVersion)||!d.packages||typeof d.packages!=='object'||Array.isArray(d.packages))throw Error('Unsupported npm lockfile.');
  for(const [p,v] of Object.entries(d.packages)){
   if(!p)continue;const m=/(?:^|\/)node_modules\/((?:@[^/]+\/)?[^/]+)$/.exec(p);
   if(!m||!v||v.link||v.name&&v.name!==m[1]){skipped.add('Linked, workspace or aliased package omitted.');continue;}add('npm',m[1],v.version);
  }
 }else if(base==='pnpm-lock.yaml'){
  kind='pnpm';
  if(!/^lockfileVersion:\s*['"]?9(?:\.0)?['"]?\s*$/m.test(text))throw Error('Only pnpm lockfile v9 simple package keys are supported.');
  let active=false;
  for(const [i,line] of lines.entries()){
   if(/^packages:\s*$/.test(line)){active=true;continue;}
   if(active&&/^\S/.test(line)){active=false;}
   if(!active||!/^  \S/.test(line))continue;
   const m=/^  (.{1,350}):\s*$/.exec(line);
   if(!m){skipped.add('Unsupported pnpm package key.');continue;}
   const key=unquote(m[1]),v=/^((?:@[^/]+\/)?[^@/]+)@([^()]+)$/.exec(key);
   if(!v){skipped.add('Unsupported pnpm alias or peer-qualified key.');continue;}add('npm',v[1],v[2],i+1);
  }
 }else if(base==='yarn.lock'){
  kind='yarn';let selectors=null,lineNumber=0;
  const selectorName=s=>/^((?:@[^/]+\/)?[^@/]+)@(?:npm:)?[^@]+$/.exec(unquote(s.trim()))?.[1];
  for(const [i,line] of lines.entries()){
   if(/^\S/.test(line)&&!line.startsWith('#')){
    selectors=null;
    if(!line.startsWith('__metadata')&&line.endsWith(':')){
     const parts=unquote(line.slice(0,-1)).split(/,\s*/).map(selectorName);
     if(parts.length&&parts.every(n=>n&&n===parts[0])){selectors=parts[0];lineNumber=i+1;}
     else skipped.add('Unsupported yarn selector or alias.');
    }continue;
   }
   if(selectors){
    const m=/^  version(?:\s+|:\s*)(.{1,150})$/.exec(line);
    if(m){add('npm',selectors,unquote(m[1].trim()),lineNumber);selectors=null;}
   }
  }
 }else if(/^requirements(?:[-_.][a-z0-9_-]+)?\.txt$/i.test(base)){
  kind='PyPI exact requirements';scope='exact declared pins, not a resolved dependency graph';
  for(const [i,line] of lines.entries()){
   const s=line.trim();if(!s||s.startsWith('#'))continue;
   const m=/^([A-Za-z0-9][A-Za-z0-9._-]*)\s*==\s*([A-Za-z0-9][A-Za-z0-9.+_!-]{0,127})\s*(?:#.*)?$/.exec(s);
   if(m)add('PyPI',m[1],m[2],i+1);else skipped.add('Non-exact requirement, marker, option or continuation omitted.');
  }
 }else if(base==='Cargo.lock'){
  kind='Cargo';let pkg=null;
  const flush=()=>{if(!pkg)return;if(pkg.source&&/^registry\+https:\/\/(?:github\.com\/rust-lang\/crates\.io-index|index\.crates\.io\/?)$/.test(pkg.source))add('crates.io',pkg.name,pkg.version,pkg.line);else skipped.add('Non-crates.io or local Cargo package omitted.');};
  for(const [i,line] of lines.entries()){
   if(line==='[[package]]'){flush();pkg={line:i+1};continue;}
   if(/^\[/.test(line)){flush();pkg=null;continue;}
   const m=/^(name|version|source)\s*=\s*"([^"\\]{1,350})"\s*$/.exec(line);
   if(pkg&&m)pkg[m[1]]=m[2];
  }flush();
 }else if(base==='go.sum'){
  kind='Go checksums';scope='recorded module checksums may include historical or unused versions';
  for(const [i,line] of lines.entries()){
   if(!line.trim())continue;
   const m=/^(\S+)\s+(v[^\s/]{1,128})(?:\/go\.mod)?\s+h1:[A-Za-z0-9+/=]+\s*$/.exec(line);
   if(m)add('Go',m[1],m[2],i+1);else skipped.add('Unsupported Go checksum row.');
  }
 }else if(base==='composer.lock'){
  kind='Composer';
  let d;try{d=JSON.parse(text);}catch{throw Error('Invalid Composer lockfile JSON.');}
  if(!Array.isArray(d?.packages))throw Error('Unsupported Composer lockfile.');
  for(const list of [d.packages,d['packages-dev']??[]]){
   if(!Array.isArray(list))throw Error('Invalid Composer package list.');
   for(const p of list)add('Packagist',p?.name,p?.version);
  }
 }else if(base==='pom.xml'){
  kind='Maven declarations';scope='literal declared coordinates only, not dependency resolution or effective POM';
  if(/<!DOCTYPE|<!ENTITY/i.test(text))throw Error('XML declarations with external entities are unsupported.');
  // XML comments and CDATA cannot declare dependencies. Retain newline positions.
  const ignoredMarkup=new RegExp(String.raw`<!--[\s\S]*?(?:-->|$)|<!\[CDATA\[[\s\S]*?(?:\]\]>|$)`, 'g');
  const declarations=text.replace(ignoredMarkup,
   part=>part.replace(/[^\n]/g,' '));
  let offset=0,line=1;
  for(const m of declarations.matchAll(/<dependency(?:\s[^>]{0,200})?>([\s\S]{0,3000}?)<\/dependency\s*>/g)){
   for(;offset<m.index;offset++)if(declarations.charCodeAt(offset)===10)line++;
   const part=m[1];
   const field=k=>new RegExp('<'+k+'\\s*>\\s*([^<]{1,214})\\s*</'+k+'\\s*>').exec(part)?.[1]?.trim();
   const group=field('groupId'),artifact=field('artifactId'),version=field('version');
   if(group&&artifact&&version)add('Maven',group+':'+artifact,version,line);
   else skipped.add('Inherited, interpolated or unsupported Maven dependency omitted.');
  }
 }else throw Error('Unsupported inventory format.');
 if(!items.length)skipped.add('No supported identities extracted.');
 return {schemaVersion:1,kind,scope,items,skipped:[...skipped],limitations:['Inventory does not establish installation, provenance, reachability or absence of vulnerabilities.','Text adapters intentionally support only documented subsets; unrecognized structures may be omitted.']};
}
export function matchInventory(inventory,records){
 if(!Array.isArray(inventory?.items)||inventory.items.length>maxEntries||!Array.isArray(records)||!records.length||records.length>maxRecords)throw Error('Invalid advisory input.');
 const index=new Map();let work=0,withdrawn=0;
 const missing=new Set(inventory.skipped),findings=[];
 for(const r of records){
  if(!r||typeof r.id!=='string'||!/^[A-Za-z0-9][A-Za-z0-9.-]{1,95}$/.test(r.id)||!Array.isArray(r.affected))throw Error('Invalid OSV record.');
  if(r.withdrawn){withdrawn++;continue;}
  for(const a of r.affected){
   if(++work>100000)throw Error('Advisory work limit exceeded.');
   const e=a?.package?.ecosystem,n=a?.package?.name;
   if(typeof e!=='string'||typeof n!=='string'||!Object.hasOwn(names,e)||!names[e].test(n)||n.length>214)continue;
   if(a.ranges?.length)missing.add('Advisory range events not interpreted by this exact-version adapter.');
   if(!Array.isArray(a.versions)||!a.versions.length){missing.add('Advisory has no explicit affected version list.');continue;}
   for(const v of a.versions){
    if(++work>100000)throw Error('Advisory work limit exceeded.');
    if(typeof v!=='string'||!validVersion.test(v))continue;
    const k=e+'\0'+normalize(e,n)+'\0'+v;
    if(!index.has(k))index.set(k,new Set());index.get(k).add(r.id);
   }
  }
 }
 let matched=0;
 for(const item of inventory.items){
  const ids=index.get(item.ecosystem+'\0'+item.name+'\0'+item.version);
  if(!ids)continue;matched++;
  for(const advisory of ids){if(findings.length>=160){missing.add('Finding limit reached.');break;}findings.push({id:'DEP-002',category:'Dependencies',severity:'review',severityBand:'unknown',status:'confirmed',confidence:'direct-observation',impactStatus:'requires-verification',...item,advisory,evidence:'An exact identity and version string matched a supplied OSV affected version list.',remediation:'Verify dataset freshness, version resolution, advisory applicability and reachability.'});}
 }
 if(matched<inventory.items.length)missing.add('No exact supplied affected version matched one or more recorded identities; this is not a vulnerability clearance.');
 return {schemaVersion:1,scope:'supplied exact OSV version strings only',kind:inventory.kind,inventoryCount:inventory.items.length,matched,withdrawn,findings,skipped:[...missing],limitations:inventory.limitations};
}
