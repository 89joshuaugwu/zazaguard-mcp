import {packagesOf,plain,LIMITS} from './engine.mjs';
import {rule} from './catalog.mjs';
const versionRE=/^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$/;
function version(s){
 if(typeof s!=='string'||s.length>128)return null;
 const m=versionRE.exec(s);if(!m)return null;
 const pre=m[4]?.split('.')??[];
 return pre.some(x=>/^0\d+$/.test(x))?null:{core:m.slice(1,4).map(BigInt),pre};
}
function compare(a,b){
 for(let i=0;i<3;i++)if(a.core[i]!==b.core[i])return a.core[i]>b.core[i]?1:-1;
 if(!a.pre.length||!b.pre.length)return Number(!a.pre.length)-Number(!b.pre.length);
 for(let i=0;i<Math.min(a.pre.length,b.pre.length);i++){
  const x=a.pre[i],y=b.pre[i];if(x===y)continue;
  const nx=/^\d+$/.test(x),ny=/^\d+$/.test(y);
  if(nx!==ny)return nx?-1:1;
  if(nx)return BigInt(x)<BigInt(y)?-1:1;
  return x<y?-1:1;
 }
 return a.pre.length-b.pre.length;
}
function within(v,r){
 if(r?.type!=='SEMVER'||!Array.isArray(r.events)||!r.events.length||r.events.length>512)return null;
 let open=false,start=null,last=null,included=false;
 for(const event of r.events){
  if(!plain(event)||Object.keys(event).length!==1)return null;
  const [[key,value]]=Object.entries(event);
  const zero=key==='introduced'&&value==='0', bound=zero?null:version(value);
  if((!zero&&!bound)||(last&&(!bound||compare(last,bound)>0)))return null;
  if(key==='introduced'){if(open)return null;open=true;start=bound;}
  else{
   if(!open||!['fixed','last_affected','limit'].includes(key))return null;
   if((!start||compare(v,start)>=0)&&(key==='last_affected'?compare(v,bound)<=0:compare(v,bound)<0))included=true;
   open=false;
  }
  last=bound;
 }
 return included||(open&&(!start||compare(v,start)>=0));
}
function affected(v,a){
 const exact=a.versions??[],ranges=a.ranges??[];
 if(!Array.isArray(exact)||!Array.isArray(ranges)||exact.length>10000||ranges.length>256)return null;
 let incomplete=!exact.length&&!ranges.length;
 for(const s of exact){const x=version(s);if(!x)incomplete=true;else if(compare(v,x)===0)return true;}
 for(const r of ranges){const result=within(v,r);if(result===true)return true;if(result===null)incomplete=true;}
 return incomplete?null:false;
}
const npmName=/^(?:@[a-z0-9][a-z0-9._-]*\/)?[a-z0-9][a-z0-9._-]*$/;
export function audit(lock,source){
 const records=Array.isArray(source)?source:[source],entries=packagesOf(lock);
 if(!entries||entries.length>LIMITS.dependencies||!records.length||records.length>1000)throw new Error('Unsupported lockfile or advisory set.');
 const index=new Map(),skip=new Set(),findings=[],inventory=[],recordIds=[];
 let withdrawn=0,rowCount=0,compared=0,withoutRecord=0,unresolved=0,work=0;
 for(const r of records){
  if(!plain(r)||typeof r.id!=='string'||!/^[a-z0-9][a-z0-9.-]{1,95}$/i.test(r.id)||!Array.isArray(r.affected))throw new Error('Invalid OSV record.');
  recordIds.push(r.id);
  if(r.withdrawn!=null&&(typeof r.withdrawn!=='string'||!/^\d{4}-\d{2}-\d{2}(?:T|$)/.test(r.withdrawn)||!Number.isFinite(Date.parse(r.withdrawn))))throw new Error('Invalid advisory withdrawal date.');
  if(r.withdrawn){withdrawn++;continue;}
  for(const a of r.affected){
   if(++rowCount>10000)throw new Error('Advisory row limit exceeded.');
   if(!plain(a?.package)){skip.add('Malformed affected package.');continue;}
   if(a.package.ecosystem!=='npm')continue;
   const name=a.package.name;
   if(typeof name!=='string'||name.length>214||!npmName.test(name)){skip.add('Unsupported advisory identity.');continue;}
   if(!index.has(name))index.set(name,[]);
   index.get(name).push({id:r.id,a});
  }
 }
 const root=lock.packages[''];
 const direct=new Set(['dependencies','devDependencies','optionalDependencies'].flatMap(group=>plain(root?.[group])?Object.keys(root[group]):[]));
 const relation=(path,name)=>!direct.size?'unknown':path==='node_modules/'+name&&direct.has(name)?'direct':'transitive-or-workspace';
 const seen=new Set();
 for(const [path,p] of entries){
  const m=path.match(/(?:^|\/)node_modules\/((?:@[^/]+\/)?[^/]+)$/);
  if(!m||!plain(p)||p.link||typeof p.resolved==='string'&&!/^https?:\/\//.test(p.resolved)){unresolved++;continue;}
  const name=p.name??m[1],v=version(p.version);
  if(typeof name!=='string'||name.length>214||!npmName.test(name)||!v){unresolved++;continue;}
  const key=name+'@'+p.version;if(seen.has(key))continue;seen.add(key);
  const dependencyType=relation(path,m[1]);
  const rows=index.get(name)??[];
  if(inventory.length<200)inventory.push({name,dependencyType,version:p.version,records:[...new Set(rows.map(r=>r.id))].slice(0,20)});
  if(!rows.length){withoutRecord++;continue;}
  compared++;const ids=new Set();
  for(const {id,a} of rows){
   work+=1+(Array.isArray(a.versions)?a.versions.length:0)+(Array.isArray(a.ranges)?a.ranges.reduce((n,r)=>n+1+(Array.isArray(r?.events)?r.events.length:0),0):0);
   if(work>250000)throw new Error('Advisory comparison budget exceeded.');
   const result=affected(v,a);
   if(result===null)skip.add('Incomplete affected range for '+key+'.');
   if(result===true&&!ids.has(id)){
    ids.add(id);if(findings.length<LIMITS.findings){
     const fixes=(Array.isArray(a.ranges)?a.ranges:[]).flatMap(r=>r?.type==='SEMVER'&&Array.isArray(r.events)?r.events:[])
      .map(e=>e?.fixed).filter(s=>version(s)&&compare(version(s),v)>0).slice(0,4);
     findings.push({...rule('DEP-002'),package:name,version:p.version,advisory:id,dependencyType,
      ...(fixes.length?{reportedFixedBoundaries:fixes}:{}),remediation:'Check every applicable advisory range, update the direct dependency or its parent and retest the lockfile. Reported boundaries are not upgrade guarantees.'});
    }else skip.add('Finding limit reached.');
   }
  }
 }
 if(seen.size>inventory.length)skip.add('Inventory display limit reached. Comparison counts cover all eligible versions.');
 if(withoutRecord)skip.add('No supplied record for one or more package versions.');
 if(unresolved)skip.add('Unresolved, workspace or unsupported package entries omitted.');
 return {schemaVersion:1,scope:'supplied OSV records only',recordIds,withdrawn,eligibleVersions:seen.size,inventory,inventoryLimit:200,recordIdsPerPackageLimit:20,compared,withoutRecord,unresolved,findings,skipped:[...skip]};
}
