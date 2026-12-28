#!/usr/bin/env node
import {realpath} from 'node:fs/promises';
import {createInterface} from 'node:readline/promises';
import {projectDiagnostics} from '../lib/doctor.mjs';
import {rules,sample,kindOf} from '../lib/engine.mjs';
import {authorizeRoot,readSelected,reportSelection} from '../lib/files.mjs';
import {audit} from '../lib/audit.mjs';
import {lookup} from '../lib/online.mjs';
import {clients,manual,config,manage} from '../lib/install.mjs';
import {serve} from '../lib/stdio.mjs';
import {inventoryFile,matchInventory} from '../lib/inventory.mjs';
import {reviewAgents} from '../lib/agent-review.mjs';
import {dataset} from '../lib/advisories.mjs';
import {runScan} from '../lib/scan-cli.mjs';
import {coverageStatus} from '../lib/findings.mjs';
import {runtimePolicy} from '../lib/runtime-policy.mjs';
import {discoverProject,localProject} from '../lib/project.mjs';
import {suggestBatches} from '../lib/public-scan.mjs';
import {VERSION} from '../lib/version.mjs';
const print=v=>process.stdout.write((typeof v==='string'?v:JSON.stringify(v,null,2))+'\n');
const help=[
 'ZazaGuard by BuildWithZaza | '+VERSION,'',
 'scan [--markdown] [--compact] [--strict] FILE ...            Review selected project files (max 32)',
 'discover-project                     Preview eligible project files and exclusions',
 'scan-project [--markdown] [--compact] [--strict] [--osv OSV.json] [--files-from LIST | FILE ...]  Bounded fresh project scan (review discovery first)',
 '  --files-from LIST   Local UTF-8 relative paths, one per line (LF or CRLF), 64 KiB maximum',
 '  --strict            Exit 2 for incomplete coverage, 1 for high/critical findings or advisory matches',
 'scan [--markdown] [--compact] [--strict] .      Alias for authorized current-project scan',
 'agent-review [--compare previous.json] FILE ...   Review explicitly approved config, SKILL.md or tools.json locally',
 'baseline create [PROJECT OPTIONS] > before.json    Save a local review baseline (JSON stdout)',
 'verify before.json [PROJECT OPTIONS]                Rescan the same selection and compare, strict exits',
 'scan-project --compare before.json [--new-only]    Compare without filtering out old findings',
 '  --sarif              Local SARIF 2.1.0 output for scan, scan-project and verify',
 'plan-hosted MANIFEST.json             Local-only plan from public path/byte metadata',
 'audit LOCKFILE OSV.json                Compare a lockfile with supplied OSV records offline',
 'audit-online LOCKFILE [--allow-package-metadata]   Preview or authorize public OSV queries',
 'inventory FILE                       Inspect supported package inventories',
 'audit-inventory FILE OSV.json        Match supplied exact advisory versions across ecosystems',
 'sample mcp|privacy|quantum|database|payment|upload             Run an embedded fixture',
 'rules | doctor [--project] | --version',
 'JSON is the default report format. Use --json first for explicit JSON output.',
 'doctor --hosted                      Opt in to a network test of the official MCP with a built-in sample',
 'doctor --node-releases               Opt in to compare this Node release line against nodejs.org',
 'doctor --project                     Show local launcher modes, selected counts and limits',
 'setup [--project-scan] [CLIENT[,CLIENT]...] [FILE ...]  Install entries or Skills; opt in to local project tools',
 'uninstall [CLIENT[,CLIENT]...]         Remove only unchanged, managed entries',
 'config [--project-scan] CLIENT [FILE ...]               Print a configuration fragment',
 'serve [--root PROJECT] [--project-scan] [--osv ADVISORIES.json] [FILE ...]    Start local stdio MCP',
 'Project clients: '+Object.keys(clients).join(', '),
 'Additional manual configurations: '+manual.join(', ')
].join('\n');
function json(s){try{return JSON.parse(s);}catch{throw new Error('Invalid input JSON.');}}
async function install(cmd,args,root){
 let projectScan=cmd==='setup'&&args[0]==='--project-scan';if(projectScan)args.shift();
 let [list,...names]=args;
 if(list===undefined){
  if(!process.stdin.isTTY)throw new Error('Choose a client or use an interactive terminal.');
  const ui=createInterface({input:process.stdin,output:process.stderr});
  try{
   process.stderr.write('Project: '+root+'\n'+Object.keys(clients).join(', ')+'\n');
   list=await ui.question('Select one or more clients, separated by commas: ');
   if(cmd==='setup'&&list.split(',').some(c=>!c.trim().endsWith('skill'))){const s=(await ui.question('Optional selected files, comma-separated (blank for guidance only): ')).trim();names=s?s.split(',').map(v=>v.trim()):[];if(!projectScan)projectScan=/^y(?:es)?$/i.test((await ui.question('Allow this local MCP to discover and scan eligible files within this project? [y/N]: ')).trim());}
  }finally{ui.close();}
 }
 const targets=[...new Set(list.split(',').map(x=>x.trim()))];
 if(!targets.every(t=>Object.hasOwn(clients,t)))throw new Error('Unknown client. Run --help for client IDs.');
 if(cmd==='uninstall'&&names.length)throw new Error('Uninstall takes only client IDs.');
 if(names.length&&(await readSelected(root,names)).skipped.length)throw new Error('A selected file is unavailable.');
 for(const target of targets){try{print(await manage(cmd,target,root,names,{projectScan}));}catch(e){process.stderr.write(target+': '+(e.code?'Configuration operation failed.':e.message)+'\n');process.exitCode=2;}}
}
async function main([cmd='help',...args]){
 const root=await realpath('.');
 if(['help','--help','-h'].includes(cmd))return print(help);
 if(args.length===1&&['--help','-h'].includes(args[0]))return print(help);
 if(cmd==='agent-review'){
  const r=await reviewAgents(root,args);
  print(r);if(r.partial)process.exitCode=2;return;
 }
 if(['scan','scan-project','baseline','verify'].includes(cmd)){
  const {output,exitCode}=await runScan(cmd,args,root);
  print(output);process.exitCode=exitCode;return;
 }
 if(['discover-project','plan-hosted','doctor','audit','audit-online','inventory','audit-inventory'].includes(cmd)&&args[0]==='--json')args.shift();
 if(cmd==='discover-project'&&!args.length)return print(await discoverProject(root));
 if(cmd==='plan-hosted'&&args.length===1&&args[0].endsWith('.json')){const input=await readSelected(root,args,{maxBytes:16384});if(input.skipped.length||input.files.length!==1)throw Error('Select a readable metadata JSON manifest.');return print(suggestBatches(json(input.files[0].text)));}
 if(cmd==='--version')return print(VERSION);
 if(cmd==='doctor'&&(!args.length||args.length===1&&['--project','--hosted','--node-releases'].includes(args[0]))){
  const ok=sample('mcp').findings[0]?.id==='MCP-002';
  const report={engine:ok?'pass':'failed',version:VERSION,node:process.version,runtimeSecurity:runtimePolicy(),network:'unused',clientConnections:'not tested'};
  if(args[0]==='--project')report.project=await projectDiagnostics(root);
  if(args[0]==='--hosted'||args[0]==='--node-releases'){
   const {checkHosted,checkNodeReleases}=await import('../lib/connection-check.mjs');
   const hosted=args[0]==='--hosted';
   report.network=hosted?'official hosted MCP':'nodejs.org release index';
   const result=hosted?await checkHosted():await checkNodeReleases();
   report[hosted?'hosted':'nodeReleases']=result;
   if(result.status!=='pass')process.exitCode=2;
  }
  report.projectMode='Ask your running client for get_capabilities. Only use discover_project after approving a local project. Doctor cannot verify a separate client session.';
  print(report);
  if(!ok)process.exitCode=1;
  return;
 }
 if(cmd==='sample'&&args.length===1)return print(sample(args[0]));
 if(cmd==='rules'&&!args.length)return print(rules);
 if(cmd==='inventory'&&args.length===1||cmd==='audit-inventory'&&args.length===2){
  const s=await readSelected(root,args);if(s.skipped.length){print({findings:[],skipped:s.skipped});process.exitCode=2;return;}
  const i=inventoryFile(s.files[0].name,s.files[0].text);
  if(cmd==='inventory')return print(i);
  const {records:input,freshness}=dataset(json(s.files[1].text));
  return print({...matchInventory(i,Array.isArray(input)?input:[input]),freshness});
 }
 if(cmd==='audit'&&args.length===2 || cmd==='audit-online'&&(args.length===1||args.length===2&&args[1]==='--allow-package-metadata')){
  if(kindOf(args[0])!=='lock'||cmd==='audit'&&!args[1].endsWith('.json'))throw new Error('Select an npm lockfile and a valid advisory input.');
  const s=await readSelected(root,cmd==='audit'?args:[args[0]]);if(s.skipped.length){print({findings:[],skipped:s.skipped});process.exitCode=2;return;}
  const lock=json(s.files[0].text);
  if(cmd==='audit'){const {records,freshness}=dataset(json(s.files[1].text));return print({...audit(lock,records),freshness});}
  const result=await lookup(lock,args.length===2);print(result);if(result.mode==='online'&&!result.checked)process.exitCode=2;return;
 }
 if(cmd==='serve'){
  let project=root,osv,projectScan=false;
  const explicitRoot=args[0]==='--root';
  if(args[0]==='--root'){args.shift();project=args.shift();if(!project)throw new Error('Missing project root.');}
  if(args[0]==='--project-scan'){if(!explicitRoot)throw Error('Supply --root PROJECT before --project-scan.');args.shift();projectScan=true;}
  if(args[0]==='--osv'){args.shift();osv=args.shift();if(!osv?.endsWith('.json'))throw new Error('Select an OSV JSON file.');}
  if(args.some(a=>a.startsWith('-')))throw Error('Unknown or misplaced serve option. Run serve --help.');
  const authorization=await authorizeRoot(project);
  const projectTools=projectScan?await localProject(project,authorization):null;
  const selection=await readSelected(project,args,{authorization}),r=reportSelection(selection);
  if(osv){
   const data=await readSelected(project,[osv],{authorization});r.skipped.push(...data.skipped);r.dependencyAudits=[];
   const locks=selection.files.filter(f=>['lock','inventory'].includes(kindOf(f.name)));
   if(!locks.length)r.skipped.push({file:osv,reason:'No readable lockfile selected.'});
   if(data.files.length)for(const f of locks)try{
    const {records,freshness}=dataset(json(data.files[0].text));
    const result=kindOf(f.name)==='lock'?audit(json(f.text),records):matchInventory(inventoryFile(f.name,f.text),Array.isArray(records)?records:[records]);
    r.dependencyAudits.push({file:f.name,freshness,...result});
    r.skipped=r.skipped.filter(x=>x.file!==f.name||!x.reason.startsWith('Advisory matching requires'));
    if(result.skipped.length)r.skipped.push({file:f.name,reason:'Supplied advisory comparison incomplete. Review dependencyAudits.'});
   }catch{r.skipped.push({file:f.name,reason:'Unsupported or invalid advisory data or lockfile.'});}
  }
  Object.assign(r,coverageStatus(r));
  return serve(r,process.stdin,process.stdout,projectScan?{localProject:projectTools}:{});
 }
 if(cmd==='config'&&args.length){const projectScan=args[0]==='--project-scan';if(projectScan)args.shift();const [client,...names]=args;return print(await config(client,root,names,{projectScan}));}
 if(['setup','uninstall'].includes(cmd))return install(cmd,args,root);
 throw new Error('Unknown command or invalid arguments. Run --help.');
}
main(process.argv.slice(2)).catch(e=>{process.stderr.write('ZazaGuard: '+(e.code?'Local operation failed. Review paths and permissions.':e.message)+'\n');process.exitCode=2;});
