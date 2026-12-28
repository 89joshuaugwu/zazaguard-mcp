import fs from 'node:fs/promises';
import path from 'node:path';
import {readSelected} from './files.mjs';
import {codexConfig} from './client-config.mjs';
import {PROJECT_LIMITS,LIMITS} from './catalog.mjs';

// Report only recognized startup flags and a count. The client controls trust,
// active configuration precedence and process state outside this directory.
export async function projectDiagnostics(root){
 const launchers=[];
 for(const file of ['.mcp.json','.codex/config.toml','.vscode/mcp.json','.cursor/mcp.json','.gemini/settings.json','.qwen/settings.json']){
  try{await fs.lstat(path.join(root,file));}catch(e){launchers.push({file,status:e.code==='ENOENT'?'absent':'unreadable'});continue;}
  const {files}=await readSelected(root,[file],{maxBytes:131072});
  let partial=false;
  try{
   if(!files.length)throw Error();
   const data=file.endsWith('.toml')?codexConfig(files[0].text,()=>{partial=true;}):JSON.parse(files[0].text);
   const server=(data?.mcpServers??data?.servers)?.zazaguard;
   if(!server){launchers.push({file,status:partial?'partial configuration':'entry absent'});continue;}
   const args=server.args;
   if(!Array.isArray(args)||!args.every(a=>typeof a==='string')||args[1]!=='serve'||args[2]!=='--root'){launchers.push({file,status:'unrecognized launcher'});continue;}
   let start=4;
   const projectScan=args[start]==='--project-scan';
   if(projectScan)start++;
   if(args[start]==='--osv')start+=2;
   if(partial||!args[3]||args.slice(start).some(a=>a.startsWith('-')))throw Error();
   launchers.push({file,status:'configured',rootMatches:args[3]===root,projectScan,configuredSnapshotFiles:args.slice(start).length});
  }catch{launchers.push({file,status:'unreadable or unsupported configuration'});}
 }
 return {launchers,snapshotLimits:LIMITS,projectLimits:PROJECT_LIMITS,scope:'Local configuration only. Ask the running client for get_capabilities to see actual snapshot coverage.'};
}
