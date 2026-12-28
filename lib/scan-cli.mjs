import {authorizeRoot,readSelected,reportSelection} from './files.mjs';
import {scanProject} from './project.mjs';
import {compactProject} from './compact.mjs';
import {markdownReport} from './report.mjs';

function options(command,args){
 const flags=new Set(),names=[];
 let index=0,osvPath,list;
 while(index<args.length){
  const option=args[index++];
  if(option==='--'){names.push(...args.slice(index));break;}
  if(!option.startsWith('-')){names.push(option);continue;}
  if(flags.has(option))throw Error('Duplicate scan option.');
  flags.add(option);
  if(['--compact','--markdown','--strict','--json'].includes(option))continue;
  if(command!=='scan-project'||!['--osv','--files-from'].includes(option))throw Error('Unknown scan option. Run --help.');
  const value=args[index++];
  if(!value||value.startsWith('-'))throw Error('Supply a project-relative input path after '+option+'.');
  if(option==='--osv')osvPath=value;
  else list=value;
 }
 if(flags.has('--markdown')&&flags.has('--json'))throw Error('Choose either Markdown or JSON.');
 if(list&&names.length)throw Error('Use a file list or positional paths, not both.');
 return {names,osvPath,list,strict:flags.has('--strict'),compact:flags.has('--compact'),markdown:flags.has('--markdown')};
}

async function fromManifest(root,authorization,list){
 const selection=await readSelected(root,[list],{maxBytes:65536,authorization});
 if(selection.files.length!==1)throw Error('Use a readable UTF-8 file list within the project, at most 64 KiB.');
 // TextDecoder handles a UTF-8 BOM. Only interpret LF and CRLF as delimiters.
 // Preserve meaningful spaces. Never expand flags, globs or shell syntax.
 const names=selection.files[0].text.split(/\r?\n/).filter(line=>line!=='');
 if(!names.length)throw Error('File list is empty. Select at least one eligible file.');
 return names;
}

export async function runScan(command,args,root){
 const {names,osvPath,list,strict,compact,markdown}=options(command,args);
 const alias=command==='scan'&&names.length===1&&names[0]==='.';
 const auth=await authorizeRoot(root);
 let report;
 if(command==='scan-project'||alias){
  const files=list?await fromManifest(root,auth,list):names;
  const scope=alias||!files.length?{scope:'project'}:{scope:'files',files};
  report=await scanProject(root,scope,auth,{osvPath,fromList:!!list});
 }else{
  if(!names.length)throw Error('Select files.');
  report=reportSelection(await readSelected(root,names,{authorization:auth}));
 }
 const incomplete=report.selectionStatus!=='selected-checks-complete';
 const priority=report.findings.some(f=>['high','critical'].includes(f.severity))||!!report.dependencyAudit?.findings.length;
 let exitCode=0;
 if(!report.scannedFiles||(strict&&incomplete))exitCode=2;
 else if(strict&&priority)exitCode=1;
 const formatted=compact?{...compactProject(report),coverage:report.coverage}:report;
 return {exitCode,output:markdown?markdownReport(formatted):formatted};
}
