// Reproducible synthetic response sizes including both MCP content forms.
import {mkdtemp,realpath,writeFile,rm} from 'node:fs/promises';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {localProject} from '../lib/project.mjs';
import {dispatch} from '../lib/protocol.mjs';
import {VERSION} from '../lib/version.mjs';
const root=await realpath(await mkdtemp(join(tmpdir(),'zg-bench-')));
try{
 await writeFile(join(root,'logger.ts'),'console.log(email);\n'.repeat(120));
 const project=await localProject(root);
 const sizes={};
 for(const mode of ['full','compact','summary']){
  const args={scope:'project'};
  if(mode!=='summary')args.detail=mode;
  const name=mode==='summary'?'scan_summary':'scan_project';
  const msg={jsonrpc:'2.0',id:1,method:'tools/call',params:{name,arguments:args}};
  const reply=await dispatch(msg,{coverage:[]},{localProject:project});
  const report=JSON.parse(reply.result.content[0].text);
  if(report.findingSummary.retained!==120||report.selectionStatus!=='selected-checks-complete')throw Error('Invalid benchmark');
  sizes[mode]=Buffer.byteLength(JSON.stringify(reply)+'\n');
 }
 console.log(JSON.stringify({version:VERSION,fixture:'120 synthetic logging calls',responseBytes:sizes}));
}finally{await rm(root,{recursive:true,force:true});}
