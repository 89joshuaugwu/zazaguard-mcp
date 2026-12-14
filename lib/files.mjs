import {coverageStatus} from './findings.mjs';
import fs from 'node:fs/promises';
import {constants} from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {safeName,LIMITS,analyze} from './engine.mjs';

const privatePart=/^(?:\.env(?:\..*)?|\.git|\.ssh|\.aws|\.gnupg|\.npmrc|\.netrc|node_modules|id_(?:rsa|ed25519|ecdsa|dsa)|.*firebase-adminsdk.*\.json|.*\.(?:pem|key|p8|p12|pfx|kdbx|jks|keystore))$/i;
const privateStem=/(?:^|[-_.])(?:secrets?|credentials?|tokens?|service[-_]?accounts?|private[-_]?keys?|access[-_]?tokens?)(?:$|[-_.])/i;
export const sensitivePath=name=>/(?:^|\/)(?:\.codex\/auth\.json|\.claude\.json|\.docker\/config\.json)$/i.test(name)||name.split('/').some(s=>privatePart.test(s)||privateStem.test(s));

export async function projectRoot(project){
 const root=await fs.realpath(project),home=await fs.realpath(os.homedir());
 if(sensitivePath(root.split(path.sep).join('/'))||root===path.parse(root).root||home===root||home.startsWith(root+path.sep)||!(await fs.lstat(root)).isDirectory())throw Error('Select a project subdirectory.');
 return root;
}

// Keep the approved directory identity for the lifetime of a stdio server.
export async function authorizeRoot(project){
 const root=await projectRoot(project);
 const stat=await fs.lstat(root,{bigint:true});
 return {root,dev:stat.dev,ino:stat.ino,birth:stat.birthtimeNs};
}
export async function verifyRoot(auth){
 const stat=await fs.lstat(auth.root,{bigint:true});
 if(!stat.isDirectory()||stat.dev!==auth.dev||stat.ino!==auth.ino||stat.birthtimeNs!==auth.birth||await fs.realpath(auth.root)!==auth.root)throw Error('Authorized project root changed. Restart after reviewing the location.');
 return auth.root;
}
export async function readSelected(project,names,{maxBytes=LIMITS.totalBytes,authorization,preserveBOM=false}={}){
 if(!Array.isArray(names)||names.length>LIMITS.files)throw Error('Select at most '+LIMITS.files+' files per explicit scan. Use scan-project for bounded batching.');
 if(new Set(names.map(n=>typeof n==='string'?n.toLowerCase():n)).size!==names.length)throw Error('Duplicate selected path.');
 if(!Number.isSafeInteger(maxBytes)||maxBytes<0)throw Error('Invalid byte budget.');
 const auth=authorization??await authorizeRoot(project);
 const root=await verifyRoot(auth),files=[],skipped=[];
 let bytesRead=0;
 for(const name of names){
  if(!safeName(name))throw Error('Unsafe project-relative path. Use forward slashes and no parent traversal.');
  if(sensitivePath(name))throw Error('Sensitive filename or directory is excluded; no content was read.');
  const target=path.join(root,...name.split('/'));
  let handle;
  try{
   if(await fs.realpath(target)!==target)throw Error();
   const before=await fs.lstat(target,{bigint:true});
   const budget=Math.min(LIMITS.fileBytes,Math.min(LIMITS.totalBytes,maxBytes)-bytesRead);
   if(!before.isFile()||before.dev!==auth.dev||before.nlink!==1n||before.size>budget)throw Error();
   handle=await fs.open(target,constants.O_RDONLY|(constants.O_NOFOLLOW??0)|(constants.O_NONBLOCK??0));
   const held=await handle.stat({bigint:true});
   if(!held.isFile()||held.ino!==before.ino||held.dev!==before.dev||held.nlink!==1n||held.size!==before.size||await fs.realpath(target)!==target)throw Error();
   if(process.platform==='linux'&&await fs.realpath('/proc/self/fd/'+handle.fd)!==target)throw Error();
   await verifyRoot(auth);
   const buffer=Buffer.alloc(Number(held.size));
   let used=0;
   while(used<buffer.length){const {bytesRead:n}=await handle.read(buffer,used,buffer.length-used,null);if(!n)break;used+=n;bytesRead+=n;}
   const after=await handle.stat({bigint:true}),entry=await fs.lstat(target,{bigint:true});
   if(used!==buffer.length||after.ctimeNs!==held.ctimeNs||after.size!==held.size||after.nlink!==1n||entry.ino!==held.ino||entry.dev!==held.dev||await fs.realpath(target)!==target||buffer.includes(0))throw Error();
   files.push({name,text:new TextDecoder('utf-8',{fatal:true,ignoreBOM:preserveBOM}).decode(buffer)});
  }catch{skipped.push({file:name,reason:'File unavailable, changed, linked, nonregular, oversized, binary or invalid UTF-8.'});}
  finally{if(handle)await handle.close();}
 }
 await verifyRoot(auth);
 return {files,skipped,bytesRead};
}
export function reportSelection(selection){
 const r=analyze(selection.files);
 if(!selection.files.length && selection.skipped.length)r.skipped=[];
 r.skipped.push(...selection.skipped);
 return {...r,...coverageStatus({...r,selectedFiles:selection.files.length+selection.skipped.length}),readFiles:selection.files.length,bytesRead:selection.bytesRead};
}
