import {baseline,compareReports} from './comparison.mjs';
import {sarif} from './sarif.mjs';
import {authorizeRoot,readSelected,reportSelection} from './files.mjs';
import {scanProject} from './project.mjs';
import {compactProject} from './compact.mjs';
import {markdownReport} from './report.mjs';

function options(command,args){
 const flags=new Set(),names=[];
 let index=0,osvPath,list,comparePath;
 while(index<args.length){
  const option=args[index++];
  if(option==='--'){names.push(...args.slice(index));break;}
  if(!option.startsWith('-')){names.push(option);continue;}
  if(flags.has(option))throw Error('Duplicate scan option.');
  flags.add(option);
  if(['--compact','--markdown','--strict','--json','--sarif','--new-only'].includes(option))continue;
  if(command!=='scan-project'||!['--osv','--files-from','--compare'].includes(option))throw Error('Unknown scan option. Run --help.');
  const value=args[index++];
  if(!value||value.startsWith('-'))throw Error('Supply a project-relative input path after '+option+'.');
  if(option==='--osv')osvPath=value;
  else if(option==='--compare')comparePath=value;
  else list=value;
 }
 if(['--markdown','--json','--sarif'].filter(f=>flags.has(f)).length>1)throw Error('Choose one output format.');
 if(flags.has('--new-only')&&!comparePath)throw Error('Use --new-only with a trusted --compare baseline.');
 if(flags.has('--sarif')&&flags.has('--compact'))throw Error('SARIF requires individual occurrences.');
 if(list&&names.length)throw Error('Use a file list or positional paths, not both.');
 return {names,osvPath,list,comparePath,asSarif:flags.has('--sarif'),newOnly:flags.has('--new-only'),strict:flags.has('--strict'),compact:flags.has('--compact'),markdown:flags.has('--markdown')};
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
 const save=command==='baseline',verify=command==='verify';
 if(save||verify){
  if(!args[0]||save&&args[0]!=='create')throw Error('Use baseline create or verify BASELINE.json.');
  args=verify?['--compare',...args]:args.slice(1);
  command='scan-project';
 }
 const {names,osvPath,list,strict,compact,markdown,comparePath,asSarif,newOnly}=options(command,args);
 if(save&&(comparePath||compact||markdown||asSarif||strict))throw Error('Use baseline create with project selection options only.');
 const alias=command==='scan'&&names.length===1&&names[0]==='.';
 const auth=await authorizeRoot(root);
 let report,prior;
 if(comparePath){
  if(!comparePath.endsWith('.json'))throw Error('Select a reviewed project-relative baseline JSON file.');
  const input=await readSelected(root,[comparePath],{authorization:auth});
  try{prior=JSON.parse(input.files[0].text);}catch{throw Error('Baseline unavailable or invalid.');}
 }
 if(command==='scan-project'||alias){
  const files=list?await fromManifest(root,auth,list):names;
  const scope=alias||!files.length?{scope:'project'}:{scope:'files',files};
  report=await scanProject(root,scope,auth,{osvPath,fromList:!!list});
 }else{
  if(!names.length)throw Error('Select files.');
  report=reportSelection(await readSelected(root,names,{authorization:auth}));
 }
 if(save)return {exitCode:report.selectionStatus==='selected-checks-complete'?0:2,output:baseline(report,auth.root)};
 if(comparePath)report.comparison=compareReports(prior,report,auth.root);
 const incomplete=report.selectionStatus!=='selected-checks-complete'||report.comparison?.comparable===false;
 const priority=report.findings.some(f=>['high','critical'].includes(f.severity))||!!report.dependencyAudit?.findings.length;
 let exitCode=0;
 if(!report.scannedFiles||((strict||newOnly||comparePath)&&incomplete)||((verify||newOnly)&&report.comparison.unverified.length))exitCode=2;
 else if(newOnly){
  if(report.comparison.new.some(f=>f.id==='DEP-002'||['high','critical'].includes(f.severity)))exitCode=1;
 }else if((strict||verify)&&priority)exitCode=1;
 if(asSarif)return {exitCode,output:sarif(report)};
 const formatted=compact?{...compactProject(report),coverage:report.coverage}:report;
 return {exitCode,output:markdown?markdownReport(formatted):formatted};
}
