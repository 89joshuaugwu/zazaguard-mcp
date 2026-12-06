import {packagesOf,LIMITS,plain} from './engine.mjs';
import {rule} from './catalog.mjs';
const endpoint='https://api.osv.dev/v1/querybatch';
export function plan(lock){
 const entries=packagesOf(lock);if(!entries||entries.length>LIMITS.dependencies)throw new Error('Unsupported lockfile.');
 const unique=new Map();let omitted=0;
 for(const [path,p] of entries){
  const m=path.match(/(?:^|\/)node_modules\/([a-z0-9][a-z0-9._-]{0,213})$/);
  if(!m||!plain(p)||p.link||(p.name&&p.name!==m[1])||typeof p.version!=='string'||p.version.length>48||!/^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/.test(p.version)){omitted++;continue;}
  const name=m[1];
  if(p.resolved!=='https://registry.npmjs.org/'+name+'/-/'+name+'-'+p.version+'.tgz'){omitted++;continue;}
  unique.set(name+'@'+p.version,{package:{ecosystem:'npm',name},version:p.version});
 }
 if(unique.size>1000)throw new Error('Online query budget exceeded.');
 return {endpoint,queries:[...unique.values()],omitted};
}
async function responseJson(res){
 if(!res.ok||!res.body)throw Error();
 let bytes=0;const parts=[],reader=res.body.getReader();
 try{for(;;){const {value,done}=await reader.read();if(done)break;bytes+=value.length;if(bytes>1048576){await reader.cancel();throw Error();}parts.push(value);}}
 finally{reader.releaseLock();}
 return JSON.parse(Buffer.concat(parts,bytes).toString('utf8'));
}
export async function lookup(lock,authorized=false,fetcher=fetch){
 const p=plan(lock);if(authorized!==true)return {mode:'preview',...p};
 const findings=[],skipped=[];let checked=0,truncated=false;
 for(let i=0;i<p.queries.length;i+=100){
  const batch=p.queries.slice(i,i+100);
  try{
   const data=await responseJson(await fetcher(endpoint,{method:'POST',redirect:'error',credentials:'omit',headers:{'Content-Type':'application/json'},body:JSON.stringify({queries:batch}),signal:AbortSignal.timeout(10000)}));
   if(!Array.isArray(data.results)||data.results.length!==batch.length)throw Error();
   for(const [j,r] of data.results.entries()){
    const q=batch[j];
    if(!plain(r)||('vulns'in r&&!Array.isArray(r.vulns))){skipped.push({package:q.package.name,reason:'Invalid OSV result.'});continue;}
    let valid=true;
    if(r.next_page_token)skipped.push({package:q.package.name,reason:'Additional advisory pages not checked.'});
    const ids=new Set();
    for(const v of r.vulns??[]){
     if(typeof v?.id!=='string'||!/^[a-z0-9][a-z0-9.-]{1,95}$/i.test(v.id)){skipped.push({package:q.package.name,reason:'Invalid advisory ID.'});valid=false;break;}
     if(ids.has(v.id))continue;ids.add(v.id);
     if(findings.length<LIMITS.findings)findings.push({...rule('DEP-002'),package:q.package.name,version:q.version,advisory:v.id,evidence:'OSV returned this advisory for the queried name and locked version.'});else truncated=true;
    }
    if(valid)checked++;
   }
  }catch{skipped.push({firstQuery:i+1,count:batch.length,reason:'OSV unavailable or response invalid.'});}
 }
 if(truncated)skipped.push({reason:'Finding limit reached.'});
 if(p.omitted)skipped.push({count:p.omitted,reason:'Outside the public unscoped npm registry subset.'});
 return {mode:'online',source:endpoint,checkedAt:new Date().toISOString(),queries:p.queries,checked,findings,skipped};
}
