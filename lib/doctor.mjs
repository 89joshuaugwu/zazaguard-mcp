import fs from 'node:fs/promises';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {safeName} from './engine.mjs';
import {authorizeRoot,verifyRoot,readSelected,sensitivePath} from './files.mjs';
import {codexConfig} from './client-config.mjs';
import {PROJECT_LIMITS,LIMITS} from './catalog.mjs';

// Report only recognized startup flags and a count. The client controls trust,
// active configuration precedence and process state outside this directory.
export async function projectDiagnostics(root){
 const authorization=await authorizeRoot(root);
 root=authorization.root;
 const launchers=[],issues=[];
 const cli=fileURLToPath(new URL('../bin/zazaguard.mjs',import.meta.url));
 for(const file of ['.mcp.json','.codex/config.toml','.vscode/mcp.json','.cursor/mcp.json','.gemini/settings.json','.qwen/settings.json']){
  await verifyRoot(authorization);
  try{
   const dir=path.dirname(path.join(root,file));
   if(dir!==root&&!(await fs.lstat(dir)).isDirectory())throw Error();
   if(!(await fs.lstat(path.join(root,file))).isFile())throw Error();
  }catch(e){launchers.push({file,status:e.code==='ENOENT'?'absent':'unreadable'});continue;}
  const {files}=await readSelected(root,[file],{maxBytes:131072,authorization});
  let partial=false;
  try{
   if(!files.length)throw Error();
   const data=file.endsWith('.toml')?codexConfig(files[0].text,()=>{partial=true;}):JSON.parse(files[0].text);
   const server=(file==='.vscode/mcp.json'?data?.servers:data?.mcpServers)?.zazaguard;
   if(!server){launchers.push({file,status:partial?'partial configuration':'entry absent'});continue;}
   if(server.enabled===false||server.disabled===true){launchers.push({file,status:'disabled'});continue;}
   if(server.url||server.type&&server.type!=='stdio'||typeof server.command!=='string'||!server.command.trim()){
    launchers.push({file,status:'unrecognized launcher'});continue;
   }
   const args=server.args;
   if(!Array.isArray(args)||!args.every(a=>typeof a==='string')||args[1]!=='serve'||args[2]!=='--root'){launchers.push({file,status:'unrecognized launcher'});continue;}
   let start=4;
   const projectScan=args[start]==='--project-scan';
   if(projectScan)start++;
   if(args[start]==='--osv'){
    const input=args[start+1];
    if(!input?.endsWith('.json')||!safeName(input)||sensitivePath(input))throw Error();
    start+=2;
   }
   const names=args.slice(start);
   if(partial||!args[0]||!args[3]||names.length>LIMITS.files||
      new Set(names.map(n=>n.toLowerCase())).size!==names.length||
      names.some(a=>a.startsWith('-')||!safeName(a)||sensitivePath(a)))throw Error();
   // Never stat, follow or execute an entry from the inspected configuration.
   if(server.command!==process.execPath||args[0]!==cli){
    launchers.push({file,status:'different launcher'});continue;
   }
   if(args[3]!==root)issues.push({file,code:'root_mismatch'});
   if(!projectScan&&!names.length)issues.push({file,code:'empty_snapshot'});
   launchers.push({file,status:'configured',rootMatches:args[3]===root,projectScan,configuredSnapshotFiles:args.slice(start).length});
  }catch{launchers.push({file,status:'unreadable or unsupported configuration'});}
 }
 await verifyRoot(authorization);
 for(const {file,status} of launchers){
  if(!['configured','absent','entry absent'].includes(status))issues.push({file,code:'review_configuration'});
 }
 return {launchers,issues,snapshotLimits:LIMITS,projectLimits:PROJECT_LIMITS,scope:'Local configuration only. Ask the running client for get_capabilities to see actual snapshot coverage.'};
}
