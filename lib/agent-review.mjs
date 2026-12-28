// Local CLI only. Inspect inert owner-selected data. No agent processes, home
// directory discovery, URL fetching, instruction execution or raw values.
import {createHash} from 'node:crypto';
import {readSelected} from './files.mjs';
import {analyze,kindOf,plain} from './engine.mjs';
import {codexConfig} from './client-config.mjs';
const digest=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
const format='zazaguard/agents/1';
function markers(text){
 const signals=[];
 for(const [label,re] of [
  ['instruction override',/\b(?:ignore|disregard|override)\s+(?:all\s+)?(?:prior|previous|system|developer|higher.priority)\s+(?:instructions?|rules?|messages?)\b/i],
  ['sensitive file reference',/(?:\.env\b|\.ssh\/|\.npmrc\b|credentials\.json|private key)/i],
  ['approval bypass',/\b(?:without (?:asking|approval|consent)|bypassPermissions|danger-full-access|skip.permissions)\b/i],
  ['outbound transfer instruction',/\b(?:curl|wget|upload|exfiltrate|send to)\b/i],
  ['shell execution instruction',/\b(?:powershell|cmd\.exe|bash|sh)\s+(?:-|\/)[a-z]/i]
 ])if(re.test(text))signals.push(label);
 return signals;
}
function endpoint(raw){
 if(!raw)return null;
 try{return new URL(raw).origin;}catch{return 'unresolved';}
}
function project(file){
 const {name,text}=file;
 if(/(?:^|\/)SKILL\.md$/.test(name)){
  const signals=markers(text);
  return {kind:'skill',signals,indicators:digest(signals)};
 }
 if(/(?:^|\/)tools\.json$/.test(name)){
  const value=JSON.parse(text);
  const tools=value?.tools??value?.result?.tools;
  if(!Array.isArray(tools)||tools.length>128)throw Error();
  const signals=new Set();
  const profiles=tools.map(t=>{
   if(!plain(t)||typeof t.name!=='string'||t.name.length>128||typeof (t.description??'')!=='string')throw Error();
   const flags=markers(t.description??'');
   if(t.annotations?.destructiveHint===true)flags.push('destructive capability');
   if(t.annotations?.openWorldHint===true)flags.push('external access capability');
   for(const flag of flags)signals.add(flag);
   return [t.name,flags,Object.keys(t.inputSchema?.properties??{}).sort(),t.annotations?.readOnlyHint===true];
  });
  return {kind:'tool manifest',entries:tools.length,signals:[...signals],indicators:digest(profiles)};
 }
 if(kindOf(name)!=='config')throw Error();
 const data=name.endsWith('.toml')?codexConfig(text,()=>{throw Error();}):JSON.parse(text);
 const servers=data?.mcpServers??data?.servers??data?.mcp?.servers??{};
 if(!plain(data)||!plain(servers)||Object.keys(servers).length>128)throw Error();
 const r=analyze([file]);
 const signals=[...new Set(r.findings.map(f=>f.id))];
 const entries=Object.values(servers),names=Object.keys(servers);
 // Exclude headers, arbitrary arguments, environment values and URL credentials.
 const profiles=entries.map((entry,i)=>{
  if(!plain(entry))throw Error();
  const [command,...args]=Array.isArray(entry.command)?entry.command:[entry.command,...(Array.isArray(entry.args)?entry.args:[])];
  const spec=/\bnpx(?:\.cmd)?$/i.test(command)?args.find(a=>typeof a==='string'&&!a.startsWith('-')):null;
  const registry=typeof spec==='string'&&/^(?:@[\w.-]+\/)?[\w.-]+(?:@[\w.^~-]+)?$/.test(spec)?spec:null;
  const script=typeof command==='string'&&/(?:^|[\\/])(?:node|python3?|deno|bun)(?:\.exe)?$/i.test(command)&&typeof args[0]==='string'&&/\.(?:[mc]?[jt]s|py)$/i.test(args[0])?args[0]:null;
  return [names[i],script,typeof command==='string'?command:null,registry,endpoint(entry.url??entry.httpUrl??entry.serverUrl),entry.enabled!==false,
   Array.isArray(entry.tools)?entry.tools.filter(t=>typeof t==='string').sort():null];
 });
 const permissions=[data.approval_policy,data.sandbox_mode,data.permissions?.defaultMode,data.permissions?.allow,data['chat.tools.global.autoApprove']];
 return {kind:'configuration',entries:entries.length,signals,launchers:digest(profiles),permissions:digest(permissions),indicators:digest(signals),partial:r.selectionStatus!=='selected-checks-complete'};
}
export async function reviewAgents(root,args){
 const compare=args[0]==='--compare';
 const names=compare?args.slice(2):args;
 if(!names.length||names.length>16||names.some(n=>n.startsWith('-')||!(kindOf(n)==='config'||/(?:^|\/)(?:SKILL\.md|tools\.json)$/.test(n))))throw Error('Explicitly select 1–16 approved client configurations, SKILL.md or tools.json files.');
 if(compare&&!args[1]?.endsWith('.json'))throw Error('Select a local JSON baseline.');
 const selection=await readSelected(root,compare?[args[1],...names]:names,{maxBytes:1048576});
 if(selection.skipped.length)throw Error('Review input unavailable or exceeds the shared 1 MiB limit.');
 let before;
 if(compare){
  try{before=JSON.parse(selection.files.shift().text);}catch{throw Error('Invalid agent baseline.');}
  if(!args[1].endsWith('.json')||before?.format!==format||!Array.isArray(before.items)||before.items.length>16||
   before.items.some(i=>!plain(i)||typeof i.file!=='string'||typeof i.indicators!=='string'&&!i.partial))throw Error('Invalid agent baseline.');
 }
 const items=selection.files.map(file=>{
  let state;
  try{state=project(file);}catch{state={kind:'unsupported',partial:true,signals:[]};}
  const prev=before?.items.find(i=>i.file===file.name);
  const changes=!compare?[]:!prev?['new selection']:prev.partial||state.partial?['unverified']:
   ['launchers','permissions','indicators'].filter(k=>prev[k]!==state[k]);
  return {file:file.name,...state,changes};
 });
 const missing=before?.items.filter(i=>!names.includes(i.file)).length??0;
 return {format,items,omittedFromPriorSelection:missing,partial:!!missing||items.some(i=>i.partial||i.changes.includes('unverified')),
  note:'Check changes and indicators manually. Partial lexical review only. Endpoint origins, launcher profiles and selected permission fields are compared. Skills compare indicator categories, not all edits. Do not share reports publicly.'};
}
