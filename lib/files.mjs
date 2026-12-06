import fs from 'node:fs/promises';
import {constants} from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {safeName,LIMITS,analyze} from './engine.mjs';
const privatePart=/^(?:\.env(?:\..*)?|\.git|\.ssh|\.aws|\.gnupg|\.npmrc|\.netrc|node_modules|id_(?:rsa|ed25519)|credentials(?:\.json)?|service[-_]?account(?:[-_].*)?\.json|.*firebase-adminsdk.*\.json|.*\.(?:pem|key|p8|p12|pfx|kdbx))$/i;
export const sensitivePath=name=>name.split('/').some(s=>privatePart.test(s)||/^(?:\.secrets?|\.credentials?|secrets?|credentials?|tokens?|private[-_]?keys?)$/i.test(s)||/(?:^|[-_.])(?:secret|credential|service[-_]?account|private[-_]?key|access[-_]?token)[-_.].*\.(?:json|ya?ml|toml|txt)$/i.test(s));
export async function projectRoot(project){
 const root=await fs.realpath(project);
 if(root===path.parse(root).root||root===await fs.realpath(os.homedir()))throw new Error('Select a project subdirectory.');
 return root;
}
export async function readSelected(project,names,{maxBytes=LIMITS.totalBytes}={}){
 if(!Array.isArray(names)||names.length>LIMITS.files)throw new Error('Select at most '+LIMITS.files+' files per explicit scan. Use scan-project for bounded batching.');
 if(new Set(names.map(n=>typeof n==='string'?n.toLowerCase():n)).size!==names.length)throw new Error('Duplicate selected path.');
 if(!Number.isSafeInteger(maxBytes)||maxBytes<0)throw new Error('Invalid byte budget.');
 const root=await projectRoot(project),files=[],skipped=[];
 let total=0;
 for(const name of names){
  if(!safeName(name))throw new Error('Unsafe project-relative path. Use forward slashes and no parent traversal.');
  if(sensitivePath(name))throw new Error('Sensitive filename or directory is excluded; no content was read.');
  const target=path.join(root,...name.split('/'));
  let handle;
  try{
   if(await fs.realpath(target)!==target)throw Error();
   const before=await fs.lstat(target);
   const budget=Math.min(LIMITS.fileBytes,Math.min(LIMITS.totalBytes,maxBytes)-total);
   if(!before.isFile()||before.nlink!==1||before.size>budget)throw Error();
   handle=await fs.open(target,constants.O_RDONLY|(constants.O_NOFOLLOW??0)|(constants.O_NONBLOCK??0));
   const held=await handle.stat();
   if(!held.isFile()||held.ino!==before.ino||held.dev!==before.dev||held.nlink!==1||await fs.realpath(target)!==target)throw Error();
   const buffer=Buffer.alloc(budget+1);
   let used=0;
   while(used<buffer.length){const {bytesRead}=await handle.read(buffer,used,buffer.length-used,null);if(!bytesRead)break;used+=bytesRead;}
   if(used>budget||buffer.subarray(0,used).includes(0))throw Error();
   const text=new TextDecoder('utf-8',{fatal:true}).decode(buffer.subarray(0,used));
   total+=used;files.push({name,text});
  }catch{skipped.push({file:name,reason:'File unavailable, linked, nonregular, oversized, binary or invalid UTF-8.'});}
  finally{if(handle)await handle.close();}
 }
 return {files,skipped};
}
export function reportSelection(selection){
 const r=analyze(selection.files);
 if(!selection.files.length && selection.skipped.length)r.skipped=[];
 r.skipped.push(...selection.skipped);
 return r;
}
