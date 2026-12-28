import fs from 'node:fs/promises';
import path from 'node:path';
import {createHash,randomUUID} from 'node:crypto';
import {fileURLToPath} from 'node:url';
import {projectRoot,sensitivePath,readSelected} from './files.mjs';
import {safeName,LIMITS} from './engine.mjs';
const cli=fileURLToPath(new URL('../bin/zazaguard.mjs',import.meta.url));
export const clients=Object.freeze({'claude-code':'.mcp.json',cursor:'.cursor/mcp.json',gemini:'.gemini/settings.json',qwen:'.qwen/settings.json',vscode:'.vscode/mcp.json',codex:'.codex/config.toml',skill:'.agents/skills/zazaguard-review/SKILL.md','claude-skill':'.claude/skills/zazaguard-review/SKILL.md'});
export const manual=Object.freeze(['claude-desktop','copilot-cli','copilot-workspace','windsurf','opencode','generic']);
export async function config(client,root,names=[],{projectScan=false}={}){
 if(!Object.hasOwn(clients,client)&&!manual.includes(client))throw new Error('Unknown client.');
 if(names.length>LIMITS.files||!names.every(n=>safeName(n)&&!sensitivePath(n)&&!n.startsWith('-'))||new Set(names.map(n=>n.toLowerCase())).size!==names.length)throw new Error('Invalid selection.');
 if(client==='skill'||client==='claude-skill')return fs.readFile(new URL('../skills/zazaguard-review/SKILL.md',import.meta.url),'utf8');
 const command=process.execPath,args=[cli,'serve','--root',root,...(projectScan?['--project-scan']:[]),...names];
 if(client==='codex')return '[mcp_servers.zazaguard]\ncommand = '+JSON.stringify(command)+'\nargs = '+JSON.stringify(args)+'\n';
 if(client==='opencode')return JSON.stringify({mcp:{servers:{zazaguard:{type:'local',command:[command,...args]}}}},null,2)+'\n';
 const entry={command,args};
 if(['vscode','claude-code','copilot-workspace'].includes(client))entry.type='stdio';
 if(client==='copilot-cli'){entry.type='local';entry.tools=['list_rules','sample_report','explain_rule','inspect_selected','get_capabilities',...(projectScan?['discover_project','scan_project','scan_summary','get_finding','compare_scans','verify_fixes']:[])];}
 return JSON.stringify({[client==='vscode'?'servers':'mcpServers']:{zazaguard:entry}},null,2)+'\n';
}
const digest=s=>createHash('sha256').update(s).digest('hex');
async function safeDir(root,parts,create){
 let dir=root;
 for(const part of parts){
  dir=path.join(dir,part);
  if(create)try{await fs.mkdir(dir,{mode:0o700});}catch(e){if(e.code!=='EEXIST')throw e;}
  if(!(await fs.lstat(dir)).isDirectory()||await fs.realpath(dir)!==dir)throw new Error('Linked or unsafe config directory.');
 }
}
async function current(root,file){
 try{await fs.lstat(file);}catch(e){if(e.code==='ENOENT')return null;throw e;}
 const rel=path.relative(root,file).split(path.sep).join('/');
 const result=await readSelected(root,[rel],{maxBytes:131072,preserveBOM:true});
 if(result.skipped.length)throw Error('Unsafe config file.');
 return result.files[0].text;
}
async function createOnly(file,value){
 const tmp=path.join(path.dirname(file),'.zazaguard-'+randomUUID()+'.tmp');
 await fs.writeFile(tmp,value,{mode:0o600,flag:'wx'});try{await fs.link(tmp,file);}finally{await fs.unlink(tmp);}
}
export async function manage(action,client,project,names=[],options={}){
 if(!['setup','uninstall'].includes(action)||!Object.hasOwn(clients,client))throw new Error('For this client, use config and merge the entry manually.');
 if(action==='setup'&&cli.split(path.sep).includes('_npx'))throw new Error('Install a verified tarball or use a stable source checkout before setup.');
 const root=await projectRoot(project),rel=clients[client],target=path.join(root,rel);
 try{await safeDir(root,['.zazaguard'],action==='setup');}catch(e){if(e.code==='ENOENT'&&action==='uninstall')return 'No managed installation.';throw e;}
 const receipt=path.join(root,'.zazaguard',client+'.receipt'),lock=receipt+'.lock';
 let handle;try{handle=await fs.open(lock,'wx',0o600);}catch(e){if(e.code==='EEXIST')throw new Error('Installer lock exists. Check for another installer before clearing a stale lock.');throw e;}
 try{
  const hash=await current(root,receipt);
  if(action==='uninstall'&&!hash)return 'No managed installation.';
  try{await safeDir(root,rel.split('/').slice(0,-1),action==='setup');}catch(e){if(e.code!=='ENOENT')throw e;}
  const existing=await current(root,target);
  if(action==='uninstall'){
   if(existing!==null&&digest(existing)!==hash)throw new Error('Edited configuration preserved. Remove only the ZazaGuard entry manually.');
   if(existing!==null)await fs.unlink(target);
   await fs.unlink(receipt);return 'Removed '+rel;
  }
  const value=await config(client,root,names,options),next=digest(value);
  if(existing!==null){if(hash===next&&existing===value)return 'Already installed '+rel;throw new Error('Existing configuration preserved. Use config to print a fragment for manual merge.');}
  if(hash&&hash!==next)throw new Error('Previous installation receipt found. Uninstall first.');
  if(!hash)await createOnly(receipt,next);
  await createOnly(target,value);return 'Installed '+rel;
 }finally{await handle.close();await fs.unlink(lock);}
}
