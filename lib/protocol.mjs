import {rules,examples,sample,plain} from './engine.mjs';
export const CURRENT='2026-07-28',LEGACY='2025-11-25',versionKey='io.modelcontextprotocol/protocolVersion';
export const versions=[CURRENT,LEGACY,'2025-06-18','2025-03-26'];
const info={name:'zazaguard',version:'0.1.0-rc.1'};
export const error=(id,code,message,data)=>({jsonrpc:'2.0',id,error:{code,message,...(data?{data}:{})}});
const tool=(name,description,properties={},required=[])=>({name,description,inputSchema:{type:'object',properties,required,additionalProperties:false},annotations:{readOnlyHint:true,destructiveHint:false,idempotentHint:true,openWorldHint:false}});
const list=tool('list_rules','List the public rule catalog.');
const explain=tool('explain_rule','Return public evidence and remediation guidance.',{id:{type:'string',enum:rules.map(r=>r.id)}},['id']);
const example=tool('sample_report','Review a built-in, public fixture.',{example:{type:'string',enum:Object.keys(examples)}},['example']);
const inspect=tool('inspect_selected','Read the redacted startup snapshot of owner-selected files. Takes no path or source arguments.');
export function dispatch(msg,snapshot=null){
 if(!plain(msg)||msg.jsonrpc!=='2.0'||typeof msg.method!=='string'||msg.method.length>128||'result'in msg||'error'in msg)return error(null,-32600,'Invalid request');
 const {id,method,params={}}=msg;
 if(id===undefined)return method.startsWith('notifications/')?null:error(null,-32600,'Missing request ID');
 if(!Number.isSafeInteger(id)&&!(typeof id==='string'&&id.length<=128))return error(null,-32600,'Invalid request ID');
 const fail=(code,message,data)=>error(id,code,message,data);
 if(!plain(params))return fail(-32602,'Invalid parameters');
 const v=params._meta?.[versionKey],modern=v!==undefined;
 if(modern&&v!==CURRENT)return fail(-32022,'Unsupported protocol version',{supported:versions,requested:typeof v==='string'&&/^\d{4}-\d{2}-\d{2}$/.test(v)?v:'unknown'});
 if(modern&&!plain(params._meta['io.modelcontextprotocol/clientCapabilities']))return fail(-32602,'Missing client capabilities');
 const result=body=>({jsonrpc:'2.0',id,result:modern?{resultType:'complete',_meta:{'io.modelcontextprotocol/serverInfo':info},...body}:body});
 const cache=modern?{cacheScope:snapshot?'private':'public',ttlMs:60000}:{};
 if(method==='server/discover')return modern?result({supportedVersions:versions,capabilities:{tools:{}},...cache}):fail(-32602,'Per-request metadata required');
 if(!modern&&method==='initialize'){
  if(typeof params.protocolVersion!=='string'||!plain(params.capabilities)||!plain(params.clientInfo))return fail(-32602,'Invalid initialization');
  return result({protocolVersion:versions.slice(1).includes(params.protocolVersion)?params.protocolVersion:LEGACY,capabilities:{tools:{}},serverInfo:info});
 }
 if(!modern&&method==='ping')return result({});
 if(method==='tools/list')return result({tools:snapshot?[explain,inspect,list,example]:[explain,list,example],...cache});
 if(method!=='tools/call')return fail(-32601,'Unsupported method');
 const args=params.arguments===undefined?{}:params.arguments;
 if(!plain(args))return fail(-32602,'Invalid tool arguments');
 const keys=Object.keys(args);
 let out;
 switch(params.name){
  case 'list_rules':if(!keys.length)out=rules;break;
  case 'inspect_selected':if(!snapshot)return fail(-32602,'Unknown tool');if(!keys.length)out=snapshot;break;
  case 'explain_rule':if(keys.length===1&&keys[0]==='id')out=rules.find(r=>r.id===args.id);break;
  case 'sample_report':if(keys.length===1&&keys[0]==='example'&&typeof args.example==='string'&&Object.hasOwn(examples,args.example))out=sample(args.example);break;
  default:return fail(-32602,'Unknown tool');
 }
 return out?result({content:[{type:'text',text:JSON.stringify(out)}]}):fail(-32602,'Unexpected or unsupported arguments');
}
