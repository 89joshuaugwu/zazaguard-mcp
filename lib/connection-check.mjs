// CLI only. No user-provided destination, project input, authentication or retries.
import {VERSION} from './version.mjs';
import {LEGACY,CURRENT,versionKey} from './protocol.mjs';

const hosted='https://zazaguard-mcp.joshuaugwu89.workers.dev/mcp';
const releases='https://nodejs.org/dist/index.json';
const identity='ZazaGuard-Doctor/'+VERSION;
const core=['get_capabilities','explain_rule','list_rules','sample_report'];
const extra=['scan_files','suggest_batches','audit_dependencies'];
const guidance={
 cloudflare_1010:'Cloudflare rejected the client signature. Identify your own application with a descriptive User-Agent. For a managed client report the time and Ray ID to its provider.',
 forbidden:'Access denied. Check the endpoint and allowed origin. A 403 alone does not establish Cloudflare error 1010.',
 rate_limited:'Wait before trying again. Check the shared network request budget.',
 unavailable:'Check service availability and the connection. No retry was attempted.',
 redirect:'The service returned a redirect. It was not followed.',
 timeout:'The connection check timed out.',
 transport:'Check DNS, TLS and network connectivity. Keep certificate checks enabled.',
 response_limit:'Response exceeded the diagnostic size limit.',
 protocol:'Unexpected response. Confirm server identity, version and protocol support.',
 tools:'Hosted tool list or privacy boundary differs from the supported configuration. Do not send project data.',
 sample:'The built-in MCP sample did not produce the expected observation.',
 index:'Could not confirm this runtime line against the Node.js release index.'
};
class Failure extends Error {
 constructor(code,details={}){super(code);this.details=details;}
}
function ensure(ok,code='protocol'){if(!ok)throw new Failure(code);}
async function read(res,limit){
 const reader=res.body?.getReader();
 ensure(reader);
 const parts=[];let bytes=0;
 try{
  for(;;){
   const {done,value}=await reader.read();
   if(done)break;
   bytes+=value.byteLength;
   if(bytes>limit){await reader.cancel().catch(()=>{});throw new Failure('response_limit');}
   parts.push(value);
  }
 }finally{reader.releaseLock();}
 try{return new TextDecoder('utf-8',{fatal:true}).decode(Buffer.concat(parts,bytes));}
 catch{throw new Failure('protocol');}
}
function parse(text){
 try{return JSON.parse(text);}catch{throw new Failure('protocol');}
}
async function request(fetcher,url,signal,limit,message){
 const headers={'User-Agent':identity,Accept:'application/json'};
 const options={method:'GET',credentials:'omit',redirect:'manual',signal,headers};
 if(message){
  headers.Accept+=', text/event-stream';
  headers['Content-Type']='application/json';
  const protocol=message.params._meta?.[versionKey]??LEGACY;
  headers['MCP-Protocol-Version']=protocol;
  if(protocol===CURRENT){
   headers['Mcp-Method']=message.method;
   if(message.method==='tools/call')headers['Mcp-Name']=message.params.name;
  }
  options.method='POST';
  options.body=JSON.stringify(message);
 }
 const res=await fetcher(url,options);
 const status=res.status;
 if(status!==200){
  if(status===202&&message&&!Object.hasOwn(message,'id')){
   await res.body?.cancel();return;
  }
  const ray=res.headers.get('cf-ray');
  const details={httpStatus:status,...(/^[a-f0-9]{16,32}-[A-Z]{3}$/.test(ray??'')?{rayId:ray}:{})};
  if(status===403){
   const body=res.body?await read(res,limit):'';
   let problem;
   try{problem=JSON.parse(body);}catch{/* Cloudflare may return HTML. */}
   const marker=url===hosted&&(problem?.type==='https://developers.cloudflare.com/support/troubleshooting/http-status-codes/cloudflare-1xxx-errors/error-1010/'||
    /^Error 1010\b/i.test(problem?.title)||(/Cloudflare/i.test(body)&&/\bError\s*(?:<[^>]+>\s*){0,3}1010\b/i.test(body)));
   throw new Failure(marker?'cloudflare_1010':'forbidden',details);
  }
  await res.body?.cancel();
  throw new Failure(status===429?'rate_limited':status>=300&&status<400?'redirect':'unavailable',details);
 }
 if(message&&!Object.hasOwn(message,'id')){await res.body?.cancel();throw new Failure('protocol');}
 if(!/^application\/json(?:\s*;|$)/i.test(res.headers.get('content-type')??'')){
  await res.body?.cancel();throw new Failure('protocol');
 }
 return parse(await read(res,limit));
}
function failure(error,signal,step){
 const code=signal.aborted||error?.name==='TimeoutError'?'timeout':error instanceof Failure?error.message:'transport';
 return {status:'failed',step,code,guidance:guidance[code],...(error instanceof Failure?error.details:{})};
}
export async function checkHosted(fetcher=fetch){
 const signal=AbortSignal.timeout(35000);
 let step='initialize',protocol=LEGACY;
 const rpc=async(id,method,params)=>{
  step=method==='tools/call'?params.name:method;
  if(protocol===CURRENT)params={...params,_meta:{[versionKey]:CURRENT,'io.modelcontextprotocol/clientCapabilities':{}}};
  const reply=await request(fetcher,hosted,signal,65536,{jsonrpc:'2.0',...(id===undefined?{}:{id}),method,params});
  if(id===undefined)return;
  ensure(reply?.jsonrpc==='2.0'&&reply.id===id&&!('error' in reply)&&reply.result&&typeof reply.result==='object');
  if(protocol===CURRENT)ensure(reply.result.resultType==='complete'&&reply.result._meta?.['io.modelcontextprotocol/serverInfo']?.name==='zazaguard');
  return reply.result;
 };
 const call=async(id,name,args)=>{
  const result=await rpc(id,'tools/call',{name,arguments:args});
  ensure(!result.isError&&Array.isArray(result.content)&&result.content.length===1&&result.content[0]?.type==='text');
  return parse(result.content[0].text);
 };
 try{
  const init=await rpc(1,'initialize',{protocolVersion:LEGACY,capabilities:{},clientInfo:{name:'ZazaGuard-Doctor',version:VERSION}});
  const version=init.serverInfo?.version;
  ensure(init.protocolVersion===LEGACY&&init.serverInfo?.name==='zazaguard'&&typeof version==='string'&&/^\d{1,5}\.\d{1,5}\.\d{1,5}(?:-rc\.\d{1,5})?$/.test(version)&&init.capabilities?.tools);
  await rpc(undefined,'notifications/initialized',{});
  const verifyTools=async base=>{
   const list=await rpc(base,'tools/list',{});
   ensure(Array.isArray(list.tools)&&!('nextCursor' in list)&&[4,7].includes(list.tools.length),'tools');
   const expected=list.tools.length===4?core:[...core,...extra];
   ensure(expected.every(name=>list.tools.some(t=>t?.name===name&&t.inputSchema?.type==='object'&&t.annotations?.readOnlyHint===true)),'tools');
   const caps=await call(base+1,'get_capabilities',{});
   ensure(caps?.version===version&&Number.isSafeInteger(caps.ruleCount)&&caps.ruleCount>0);
   ensure(caps.localProject===false&&caps.localSnapshot===false&&!('localReviews' in caps)&&caps.publicScan===(expected.length===7),'tools');
   const sample=await call(base+2,'sample_report',{example:'mcp'});
   ensure(sample?.findings?.[0]?.id==='MCP-002','sample');
   return caps;
  };
  const caps=await verifyTools(2);
  protocol=CURRENT;
  const discovery=await rpc(5,'server/discover',{});
  ensure(discovery._meta['io.modelcontextprotocol/serverInfo'].version===version&&
   Array.isArray(discovery.supportedVersions)&&discovery.supportedVersions.includes(CURRENT)&&discovery.capabilities?.tools);
  const modern=await verifyTools(6);
  ensure(modern.publicScan===caps.publicScan&&modern.ruleCount===caps.ruleCount,'tools');
  return {status:'pass',version,protocols:[LEGACY,CURRENT],versionMatchesCLI:version===VERSION,tools:caps.publicScan?7:4,
   ruleCount:caps.ruleCount,publicScan:caps.publicScan,localProject:false,localSnapshot:false,sample:'MCP-002'};
 }catch(error){return {...failure(error,signal,step),protocol};}
}

// Compare releases only. Never infer vulnerability status from a version number.
export async function checkNodeReleases(fetcher=fetch,installed=process.version){
 const signal=AbortSignal.timeout(12000);
 try{
  const rows=await request(fetcher,releases,signal,2097152);
  const pattern=/^v(\d{1,5})\.(\d{1,5})\.(\d{1,5})$/;
  const current=pattern.exec(installed);
  ensure(current&&Array.isArray(rows)&&rows.length<=10000,'index');
  const sameLine=rows.map(row=>row?.version).filter(v=>typeof v==='string'&&pattern.exec(v)?.[1]===current[1]);
  ensure(sameLine.includes(installed),'index');
  const latest=sameLine.sort((a,b)=>{
   const x=a.split('.'),y=b.split('.');
   return y[1]-x[1]||y[2]-x[2];
  })[0];
  return {status:'pass',latestInLine:latest,updateAvailable:latest!==installed,patchStatus:'not verified'};
 }catch(error){return failure(error,signal,'node-releases');}
}
