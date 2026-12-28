import {projectDiagnostic} from './project-errors.mjs';
import {scanPublic,auditPublic,suggestBatches,PUBLIC_LIMITS,PLAN_LIMITS} from './public-scan.mjs';
import {rules,examples,sample,plain,LIMITS} from './engine.mjs';
import {PROJECT_LIMITS} from './catalog.mjs';
export const CURRENT='2026-07-28',LEGACY='2025-11-25',versionKey='io.modelcontextprotocol/protocolVersion';
export const versions=[CURRENT,LEGACY,'2025-06-18','2025-03-26'];
import {SERVER_INFO as info} from './branding.mjs';
export const error=(id,code,message,data)=>({jsonrpc:'2.0',id,error:{code,message,...(data?{data}:{})}});
const tool=(name,description,properties={},required=[])=>({name,description,inputSchema:{type:'object',properties,required,additionalProperties:false},annotations:{readOnlyHint:true,destructiveHint:false,idempotentHint:true,openWorldHint:false}});
const list=tool('list_rules','List the security rule catalog before selecting relevant checks. Optional category filters the catalog; detail summary returns a compact index. Use explain_rule for one full entry.',{category:{type:'string',enum:[...new Set(rules.map(r=>r.category))]},detail:{type:'string',enum:['summary','full']}});
const explain=tool('explain_rule','Explain a particular rule ID: evidence class, limitations, remediation, confidence and CWE/OWASP references where applicable.',{id:{type:'string',enum:rules.map(r=>r.id)}},['id']);
const example=tool('sample_report','Run a built-in synthetic example to demonstrate real engine output. Not a scan of a user project.',{example:{type:'string',enum:Object.keys(examples)}},['example']);
const inspect=tool('inspect_selected','Read the redacted startup snapshot of owner-selected files. Takes no path or source arguments.');
const caps=tool('get_capabilities','Discover supported file types, privacy constraints and limits before requesting a scan. Never send confidential source to a hosted service.');
const scan=tool('scan_files','Analyze selected public or synthetic source text only. Ask the user to approve transfer and confirm it is public first. Do not send confidential code, credentials, ZIP bytes or URLs. Supply small batches and inspect coverage/skips. Optional compact detail groups related evidence; full is the default.',{detail:{type:'string',enum:['compact','full']},dataClassification:{type:'string',enum:['public-or-synthetic']},files:{type:'array',minItems:1,maxItems:PUBLIC_LIMITS.files,items:{type:'object',properties:{path:{type:'string',maxLength:220},content:{type:'string',maxLength:PUBLIC_LIMITS.fileBytes}},required:['path','content'],additionalProperties:false}}},['dataClassification','files']);
const dep=tool('audit_dependencies','Compare a public or synthetic npm v2/v3 lockfile with supplied public OSV JSON records offline. Does not fetch advisory data; use the local authorized online command for that.',{dataClassification:{type:'string',enum:['public-or-synthetic']},lockfile:{type:'string',maxLength:PUBLIC_LIMITS.totalBytes},advisories:{type:'string',maxLength:PUBLIC_LIMITS.totalBytes}},['dataClassification','lockfile','advisories']);
const plan=tool('suggest_batches','Plan bounded public or sanitized synthetic file batches from explicitly authorized relative paths and UTF-8 byte sizes only. Never send confidential filenames, source, secrets or ZIP bytes. Estimates serialized JSON-RPC size using optional jsonContentBytes (UTF-8 bytes of JSON.stringify(content), including quotes). Never send contents to the planner. Verify actual request size.',{dataClassification:{type:'string',enum:['public-or-synthetic']},files:{type:'array',minItems:1,maxItems:PLAN_LIMITS.paths,items:{type:'object',properties:{path:{type:'string',maxLength:220},bytes:{type:'integer',minimum:0,maximum:Number.MAX_SAFE_INTEGER},jsonContentBytes:{type:'integer',minimum:2,maximum:Number.MAX_SAFE_INTEGER,description:'Optional UTF-8 length of JSON.stringify(content), including quotes, measured locally.'}},required:['path','bytes'],additionalProperties:false}}},['dataClassification','files']);
const discover=tool('discover_project','List bounded eligible project-relative paths and exclusions in an owner-authorized local project. No arbitrary roots or source contents are returned.');
const projectScan=tool('scan_project','Fresh local scan in the owner-authorized project. Discover first and select eligible relative files, or explicitly request project scope when discovery permits. Check selectionStatus and evidenceTruncated first. Compact groups preserve retained observations. Choose full for per-file coverage and RC3-style rows.',{detail:{type:'string',enum:['compact','full']},scope:{type:'string',enum:['project','files']},files:{type:'array',minItems:1,maxItems:PROJECT_LIMITS.files,items:{type:'string',maxLength:220}}},['scope']);
const handle={type:'string',pattern:'^[0-9a-f-]{36}$',minLength:36,maxLength:36};
const {scope,files}=projectScan.inputSchema.properties;
function reviewTool(name,description,properties,required,fields){
 const definition=tool(name,description,properties,required);
 definition.annotations.idempotentHint=false;
 definition.outputSchema={type:'object',properties:fields,required:Object.keys(fields),additionalProperties:true};
 return definition;
}
const summaryFields={scanId:handle,selectionStatus:{type:'string'},findings:{type:'array',items:{type:'object'}},summary:{type:'object'},total:{type:'integer'}};
const reviews=[
 reviewTool('scan_summary','Scan an owner-approved scope locally. Or page through a prior redacted snapshot by scanId and offset without rescanning. Never assume incomplete coverage proves a fix.',{scope,files,scanId:handle,offset:{type:'integer',minimum:0,maximum:159}},[],summaryFields),
 reviewTool('get_finding','Read one full retained finding by scanId and zero-based index in this local session.',{scanId:handle,index:{type:'integer',minimum:0,maximum:159}},['scanId','index'],{scanId:handle,index:{type:'integer'},finding:{type:'object'}}),
 reviewTool('compare_scans','Compare two local snapshots. Read beforeIndexes and afterIndexes with get_finding on the corresponding scan. Disappearance cannot prove a fix.',{before:handle,after:handle},['before','after'],{before:handle,after:handle,comparison:{type:'object'}}),
 reviewTool('verify_fixes','Repeat the approved scope explicitly and compare against the earlier scanId. Review changed scope and incomplete results.',{before:handle,scope,files},['before','scope'],{...summaryFields,comparison:{type:'object'}})
];
export function dispatch(msg,snapshot=null,{publicScan=false,localProject=null}={}){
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
 const cache=modern?{cacheScope:snapshot?'private':'public',ttlMs:snapshot?0:60000}:{};
 if(method==='server/discover')return modern?result({supportedVersions:versions,capabilities:{tools:{}},...cache}):fail(-32602,'Per-request metadata required');
 if(!modern&&method==='initialize'){
  if(typeof params.protocolVersion!=='string'||!plain(params.capabilities)||!plain(params.clientInfo))return fail(-32602,'Invalid initialization');
  return result({protocolVersion:versions.slice(1).includes(params.protocolVersion)?params.protocolVersion:LEGACY,capabilities:{tools:{}},serverInfo:info});
 }
 if(!modern&&method==='ping')return result({});
 if(method==='tools/list')return result({tools:snapshot?[explain,inspect,list,example,caps,...(localProject?[discover,projectScan,...reviews]:[])]:[explain,list,example,caps,...(publicScan?[scan,dep,plan]:[])],...cache});
 if(method!=='tools/call')return fail(-32601,'Unsupported method');
 const args=params.arguments===undefined?{}:params.arguments;
 if(!plain(args))return fail(-32602,'Invalid tool arguments');
 const keys=Object.keys(args);
 let out;
 switch(params.name){
  case 'list_rules':{
   if(keys.some(k=>!['category','detail'].includes(k)))break;
   if(Object.hasOwn(args,'category')&&!rules.some(r=>r.category===args.category))break;
   if(Object.hasOwn(args,'detail')&&!['summary','full'].includes(args.detail))break;
   const selected=args.category?rules.filter(r=>r.category===args.category):rules;
   out=args.detail==='summary'?selected.map(({id,category,title,severityBand,status})=>({id,category,title,severityBand,status})):selected;break;
  }
  case 'get_capabilities':if(!keys.length)out={version:info.version,ruleCount:rules.length,localSnapshot:!!snapshot,localProject:!!snapshot&&!!localProject,snapshotFiles:snapshot?.coverage?.length??0,...(snapshot?{snapshotStatus:!snapshot.coverage?.length?'empty':snapshot.skipped?.length?'partial':'selected-checks-complete'}:{}),publicScan:!snapshot&&publicScan,...(!snapshot&&publicScan?{publicScanReportModes:['compact','full'],defaultPublicScanDetail:'full',publicBatchPlanning:PLAN_LIMITS}:{}),limits:snapshot?LIMITS:PUBLIC_LIMITS,...(snapshot&&localProject?{projectLimits:PROJECT_LIMITS,localReviews:{tools:reviews.map(t=>t.name),maxSnapshots:3,maxAgeSeconds:600,pageSize:8},scanReportModes:['compact','full'],transport:'local stdio',launcherTrust:'managed by client'}:{}),...(!snapshot?{rateLimit:'60 approximate units per IP per minute per Cloudflare location; scan calls consume six units'}:{}),formats:['source text','Firestore and storage rules','SQL policies','Android manifest','selected JSON/TOML configuration','npm v2/v3 lockfiles','bounded pnpm/Yarn/PyPI/Cargo/Go/Composer/Maven inventories'],privacy:snapshot?'Local reports only; the connected AI client can receive findings. Project scanning requires owner opt-in.':'Hosted scanning is for public or synthetic source only. No app retention. Do not send private material. Caller classification is not verified consent.',limitations:[snapshot&&localProject?'Only bounded project-relative discovery and scans. No arbitrary URL, command execution or outside-root access.':'No ZIP extraction, filesystem, arbitrary URL or execution tools.',snapshot&&!(snapshot.coverage?.length)?'Startup snapshot is empty; no project coverage. Enable owner-authorized project mode or select files.':'Static patterns cannot prove runtime vulnerability or absence.','Advisory matching requires supplied records or separate authorized CLI lookup.']};break;
  case 'scan_summary':case 'get_finding':case 'compare_scans':case 'verify_fixes':{
   if(!snapshot||!localProject)return fail(-32602,'Unknown tool');
   const {properties,required}=reviews.find(t=>t.name===params.name).inputSchema;
   if(keys.some(k=>!Object.hasOwn(properties,k))||required.some(k=>!Object.hasOwn(args,k)))return fail(-32602,'Invalid review arguments');
   return Promise.resolve().then(()=>localProject.call(params.name,args)).then(out=>
    result({content:[{type:'text',text:JSON.stringify(out)}],structuredContent:out})).catch(err=>{
     const {reason,message}=projectDiagnostic(err);
     return fail(-32602,message,{reason});
    });
  }
  case 'discover_project':case 'scan_project':
   if(!snapshot||!localProject)return fail(-32602,'Unknown tool');
   if(keys.some(k=>!['scope','files','detail'].includes(k))||params.name==='discover_project'&&keys.length)return fail(-32602,'Invalid local project arguments');
   return Promise.resolve().then(()=>localProject.call(params.name,args)).then(out=>result({content:[{type:'text',text:JSON.stringify(out)}]})).catch(err=>{
    const {reason,message}=projectDiagnostic(err);
    return fail(-32602,message,{reason});
   });
  case 'scan_files':case 'audit_dependencies':case 'suggest_batches':
   if(snapshot||!publicScan)return fail(-32602,'Unknown tool');
   try{out=params.name==='scan_files'?scanPublic(args):params.name==='audit_dependencies'?auditPublic(args):suggestBatches(args);}catch{return fail(-32602,'Invalid or unsupported public input; use local inspection for confidential data.');}break;
  case 'inspect_selected':if(!snapshot)return fail(-32602,'Unknown tool');if(!keys.length)out=snapshot;break;
  case 'explain_rule':if(keys.length===1&&keys[0]==='id')out=rules.find(r=>r.id===args.id);break;
  case 'sample_report':if(keys.length===1&&keys[0]==='example'&&typeof args.example==='string'&&Object.hasOwn(examples,args.example))out=sample(args.example);break;
  default:return fail(-32602,'Unknown tool');
 }
 return out?result({content:[{type:'text',text:JSON.stringify(out)}]}):fail(-32602,'Unexpected or unsupported arguments');
}
