// Offline export only. Do not copy source excerpts or absolute paths into reports.
import {observations} from './comparison.mjs';
import {VERSION} from './version.mjs';

const location=f=>({physicalLocation:{artifactLocation:{uri:f.file.split('/').map(encodeURIComponent).join('/')},
 ...(f.line?{region:{startLine:f.line,...(f.column?{startColumn:f.column}:{})}}:{})}});
const level=s=>['high','critical'].includes(s)?'error':s==='medium'?'warning':'note';

export function sarif(report){
 const rows=[...report.findings,...(report.dependencyAudit?.findings??[])];
 const keys=observations(report);
 const rules=new Map();
 const results=rows.map((f,i)=>{
  if(!rules.has(f.id))rules.set(f.id,{id:f.id,shortDescription:{text:f.title},
   help:{text:f.remediation},helpUri:'https://zazaguard.vercel.app/guide/#'+f.id});
  const relatedLocations=(f.related??[]).map((link,j)=>({id:j+1,...location(link)}));
  return {ruleId:f.id,level:level(f.severity),message:{text:f.title+'. '+f.remediation},
   locations:[location(f)],...(relatedLocations.length?{relatedLocations}:{}),
   partialFingerprints:{'zazaguard/v1':keys[i].fingerprint},
   properties:{severity:f.severity,confidence:f.confidence,advisory:f.advisory,package:f.package,version:f.version}};
 });
 const complete=report.comparison?.comparable!==false&&!report.comparison?.unverified.length&&report.selectionStatus==='selected-checks-complete';
 return {version:'2.1.0',$schema:'https://json.schemastore.org/sarif-2.1.0.json',
  runs:[{tool:{driver:{name:'ZazaGuard',version:VERSION,informationUri:'https://zazaguard.vercel.app/',rules:[...rules.values()]}},
   columnKind:'utf16CodeUnits',results,invocations:[{executionSuccessful:complete,
   toolExecutionNotifications:complete?[]:[{level:'warning',message:{text:'Incomplete review. Inspect coverage and any unverified comparisons before relying on results.'}}]}],
   properties:{selectionStatus:report.selectionStatus,summary:report.summary,skipped:report.skipped,comparison:report.comparison?.counts}}]};
}
