import {dispatch,error,CURRENT,versionKey,versions} from '../lib/protocol.mjs';
const maximum=16384;
function reply(status,body,extra={}){return new Response(body==null?null:JSON.stringify(body),{status,headers:{'Content-Type':'application/json','Cache-Control':'no-store','X-Content-Type-Options':'nosniff',...extra}});}
async function read(request){
 if(!request.body)throw Error();
 const reader=request.body.getReader(),buf=new Uint8Array(maximum);let pos=0;
 try{
  for(;;){const {value,done}=await reader.read();if(done)break;if(pos+value.length>maximum){await reader.cancel();throw new RangeError();}buf.set(value,pos);pos+=value.length;}
  return JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(buf.subarray(0,pos)));
 }finally{reader.releaseLock();}
}
function headerValue(value){
 if(!value?.startsWith('=?base64?')||!value.endsWith('?='))return value;
 try{return new TextDecoder('utf-8',{fatal:true}).decode(Uint8Array.from(atob(value.slice(9,-2)),c=>c.charCodeAt(0)));}catch{return null;}
}
export default {async fetch(request,env){
 const url=new URL(request.url),h=request.headers;
 if(url.pathname!=='/mcp'||url.search||env.PUBLIC_MCP!=='on')return reply(404,null);
 if(url.protocol!=='https:'||![env.MCP_ORIGIN].flat().includes(url.origin)||h.has('origin')&&h.get('origin')!==url.origin)return reply(403,null);
 if(request.method!=='POST')return reply(405,null,{Allow:'POST'});
 if(!env.RATE_LIMITER)return reply(503,null);
 const key=h.get('CF-Connecting-IP')||'unidentified';
 try{if(!(await env.RATE_LIMITER.limit({key}))?.success)return reply(429,null,{'Retry-After':'60'});}catch{return reply(503,null);}
 if(h.get('content-type')?.split(';')[0].trim().toLowerCase()!=='application/json')return reply(415,null);
 const accept=(h.get('accept')||'').toLowerCase().split(',').map(s=>s.split(';')[0].trim());
 if(!accept.includes('application/json')||!accept.includes('text/event-stream'))return reply(406,null);
 if(Number(h.get('content-length'))>maximum)return reply(413,null);
 let msg;try{msg=await read(request);}catch(e){return e instanceof RangeError?reply(413,null):reply(400,error(null,-32700,'Parse error'));}
 const meta=msg?.params?._meta?.[versionKey],v=h.get('mcp-protocol-version');
 if(meta!==undefined||v===CURRENT||h.has('mcp-method')){
  if(!v||v!==meta||h.get('mcp-method')!==msg?.method||(msg?.method==='tools/call'&&(!h.has('mcp-name')||headerValue(h.get('mcp-name'))!==msg.params?.name)))return reply(400,error(null,-32020,'Header mismatch'));
 }else if(v&&!versions.slice(1).includes(v))return reply(400,error(null,-32022,'Unsupported protocol version'));
 // Scan calls consume six quota units including the initial request charge.
 if(env.PUBLIC_SCAN==='on'&&msg?.method==='tools/call'&&['scan_files','audit_dependencies'].includes(msg.params?.name)){
  try{if(!(await env.RATE_LIMITER.limit({key,delta:5}))?.success)return reply(429,null,{'Retry-After':'60'});}catch{return reply(503,null);}
 }
 const res=dispatch(msg,null,{publicScan:env.PUBLIC_SCAN==='on'});if(!res)return reply(202,null);
 return reply([-32022,-32600].includes(res.error?.code)?400:200,res);
}};
