import {testPath} from './findings.mjs';
// Compact review threads; full reports retain every occurrence. Group only
// exact duplicate evidence, the same message grant, one product policy/field,
// payment checks anchored at the same verification call, or payment writes
// linked to the same preceding read. Not vulnerability counts.
const rank={info:0,low:1,medium:2,high:3,critical:4};
function groupKey(f){
 const {id,file,line,column,location,collection,field,verbs,related=[],stateRead}=f;
 // Group review work by test directory only. A path never clears a finding
 // or proves the value is fake. Keep each file and coordinate on its observation.
 if(id==='SEC-002'&&testPath(file))return JSON.stringify(['test-literals',id,file.slice(0,file.lastIndexOf('/')+1),f.severity,f.confidence,f.status]);
 const policies=related.filter(r=>r.collection);
 if(id==='DB-007'&&policies.length===1&&field)return JSON.stringify(['product',id,policies[0],field,f.severity,f.confidence,f.status,f.context]);
 if(['DB-001','DB-006'].includes(id)&&collection==='messages'&&verbs?.length===1&&verbs[0]==='create'&&Number.isInteger(line)&&Number.isInteger(column))return JSON.stringify(['message-grant',file,line,column,collection,verbs]);
 if(['PAY-001','PAY-003','PAY-004','PAY-005'].includes(id)&&Number.isInteger(line)&&Number.isInteger(column))return JSON.stringify(['payment-verification',file,line,column,f.confidence,f.status]);
 if(id==='PAY-006'&&Number.isInteger(stateRead?.line)&&Number.isInteger(stateRead?.column))return JSON.stringify(['payment-read',file,stateRead.line,stateRead.column,f.severity,f.confidence,f.status]);
 // Only truly identical observations coalesce; independent columns, rules,
 // algorithms, versions, contexts, policy grants and fields remain distinct.
 return JSON.stringify(['exact',f]);
}
export function compactProject(report){
 const {coverage=[],findings=[],...rest}=report;
 const groups=new Map(),result=[],ruleIndex={};
 for(const f of findings){
  const {id,title,severity,confidence,status,file,line,column,location,related=[],role,collection,field,verbs,context,algorithm,packageName,version,stateRead,potentialSeverity}=f;
  ruleIndex[id]??={title,evidence:f.evidenceTemplate??f.evidence,remediation:f.remediation,limitations:f.limitations,falsePositiveNotes:f.falsePositiveNotes,cwe:f.cwe,owasp:f.owasp};
  const key=groupKey(f);
  let group=groups.get(key);
  if(!group){
   group={id,severity,severityBand:f.severityBand,impactStatus:f.impactStatus,findingType:f.findingType,confidence,status,file,location,line,column,collection,field,verbs,context,algorithm,packageName,version,stateRead,potentialSeverity,occurrences:0,locations:[],related:[],relatedRules:[],observations:[]};
   if(id==='SEC-002'&&testPath(file)){
    group.context='Test or fixture path. Check every occurrence for real credentials. Values are redacted and may differ.';
    group.groupedBy='test-directory';
   }
   result.push(group);groups.set(key,group);
  }
  group.occurrences++;
  if(!group.relatedRules.includes(id))group.relatedRules.push(id);
  if((rank[severity]??-1)>(rank[group.severity]??-1)){group.severity=severity;group.severityBand=f.severityBand;}
  if((rank[potentialSeverity]??-1)>(rank[group.potentialSeverity]??-1))group.potentialSeverity=potentialSeverity;
  const coordinate={file,location,line,column,role};
  if(!group.locations.some(v=>v.file===file&&v.location===location&&v.line===line&&v.column===column))group.locations.push(coordinate);
  const relatedIndexes=[];
  for(const ref of related){
   let index=group.related.findIndex(r=>JSON.stringify(r)===JSON.stringify(ref));
   if(index<0){index=group.related.length;group.related.push(ref);}
   relatedIndexes.push(index);
  }
  group.observations.push({id,file,location,line,column,role,severity,potentialSeverity,confidence,status,context,stateRead,...(relatedIndexes.length?{relatedIndexes}:{})});
 }
 const checks={};
 for(const c of coverage)checks[c.checks]=(checks[c.checks]??0)+1;
 return {...rest,schemaVersion:2,detail:'compact',ruleIndex,coverageByType:checks,occurrenceCount:findings.length,issueCount:result.length,countNote:'Issue count means grouped review threads, not verified vulnerabilities. Locations are unique coordinates; observations retain each rule occurrence. Request full detail for original occurrences.',findings:result};
}
