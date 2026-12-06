// Group only product evidence with one unambiguous policy grant and field.
// Independent grants, field names and ordinary review leads keep separate entries.
export function compactProject(report){
 const {coverage,findings,...rest}=report;
 const groups=new Map(),result=[],ruleIndex={};
 for(const f of findings){
  const {id,title,severity,confidence,status,file,line,column,location,related=[],role,collection,field,verbs,context,algorithm,packageName,version}=f;
  const policies=related.filter(r=>r.collection);
  const key=id==='DB-007'&&policies.length===1&&field?JSON.stringify([id,policies[0],field]):null;
  let group=key&&groups.get(key);
  if(!group){
   ruleIndex[id]??={title,evidence:f.evidenceTemplate??f.evidence};
   group={id,severity,confidence,status,file,location,line,column,collection,field,verbs,context,algorithm,packageName,version,occurrences:0,locations:[],related:[]};
   result.push(group);
   if(key)groups.set(key,group);
  }
  group.occurrences++;
  if(group.occurrences>1||role)group.locations.push({file,line,column,role});
  for(const ref of related)if(!group.related.some(r=>r.file===ref.file&&r.line===ref.line&&r.column===ref.column&&r.role===ref.role))group.related.push(ref);
 }
 const checks={};
 for(const c of coverage)checks[c.checks]=(checks[c.checks]??0)+1;
 return {...rest,schemaVersion:2,detail:'compact',ruleIndex,coverageByType:checks,occurrenceCount:findings.length,issueCount:result.length,findings:result};
}
