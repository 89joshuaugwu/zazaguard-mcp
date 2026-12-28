// Local only. Compare retained report metadata, never source bytes or snippets.
// A baseline is evidence supplied by its owner, never a file-selection authority.
import {createHash} from 'node:crypto';
import {VERSION} from './version.mjs';
import {rules} from './catalog.mjs';
const digest=value=>createHash('sha256').update(JSON.stringify(value)).digest('hex');
const ids=new Set(rules.map(r=>r.id));
const hex=v=>typeof v==='string'&&/^[0-9a-f]{64}$/.test(v);
const level=v=>['info','low','medium','high','critical','review'].includes(v);
const protocol='zazaguard/baseline/1';

export function observations(report){
 const counts=new Map();
 return [...report.findings,...(report.dependencyAudit?.findings??[])].map(f=>{
  // Deliberately omit line numbers, source, values and message text. Compare
  // repeated observations as a multiset. Indexes label this run's occurrences.
  const group=digest([f.file,f.id,f.collection,f.field,f.verbs,f.algorithm,
   f.packageName??f.package,f.version,f.advisory,f.potentialSeverity]);
  const ordinal=(counts.get(group)??0)+1;
  counts.set(group,ordinal);
  return {group,fingerprint:digest([group,ordinal]),id:f.id,severity:f.severity,file:f.file,
    line:f.line,column:f.column,ordinal};
 });
}

export function baseline(report,root){
 const scope=report.coverage.map(c=>[c.file,c.checks]).sort(([a],[b])=>a<b?-1:a>b?1:0);
 return {format:protocol,version:VERSION,project:digest(root),
  coverage:digest([report.scope,scope,report.dependencyAudit?.datasetId??null]),
  complete:report.selectionStatus==='selected-checks-complete'&&!report.summary?.anyEvidenceTruncated,
  rows:observations(report).map(({group,id,severity,ordinal})=>({group,id,severity,ordinal}))};
}

function validate(b){
 const bad=()=>{throw Error('Invalid baseline. Use a reviewed ZazaGuard baseline JSON document.');};
 if(b?.format!==protocol||!hex(b.project)||!hex(b.coverage)||typeof b.complete!=='boolean'||
    typeof b.version!=='string'||b.version.length>80||!Array.isArray(b.rows)||b.rows.length>320)bad();
 const counts=new Map();
 for(const row of b.rows){
  if(!hex(row?.group)||!ids.has(row.id)||!level(row.severity)||row.ordinal!==(counts.get(row.group)??0)+1)bad();
  counts.set(row.group,row.ordinal);
 }
}

export function compareReports(before,report,root){
 validate(before);
 const after=baseline(report,root), reasons=[];
 if(before.version!==after.version)reasons.push('engine-version-changed');
 if(before.project!==after.project)reasons.push('different-project');
 if(before.coverage!==after.coverage)reasons.push('selection-or-dataset-changed');
 if(!before.complete||!after.complete)reasons.push('incomplete-review');
 const prior=Map.groupBy(before.rows,x=>x.group);
 const current=Map.groupBy(observations(report),x=>x.group);
 const added=[],remaining=[],absent=[],unverified=[];
 for(const [group,items] of current){
  const priorRows=prior.get(group)??[];
  for(const item of items){
   const match=priorRows[item.ordinal-1];
   // A severity increase or change must be reviewed again.
   (match&&match.id===item.id&&match.severity===item.severity?remaining:added).push(item);
  }
 }
 for(const [group,items] of prior){
  const matches=current.get(group)??[];
  for(const item of items){
   const match=matches[item.ordinal-1];
   if(match&&match.id===item.id&&match.severity===item.severity)continue;
   // Never echo arbitrary input keys from a user-supplied baseline.
   const {id,severity,ordinal}=item;
   (reasons.length||matches.length?unverified:absent).push({id,severity,ordinal,group});
  }
 }
 const comparable=reasons.length===0;
 return {comparable,reasons,counts:{new:comparable?added.length:0,remaining:remaining.length,
  noLongerObserved:absent.length,unverified:unverified.length,unmatched:comparable?0:added.length},
  new:comparable?added:[],unmatched:comparable?[]:added,remaining,noLongerObserved:absent,unverified,
  note:'Compares rule signals, not proof of remediation. Equivalent signals in one file can replace each other. Check actual changes and review unmatched evidence.'};
}
