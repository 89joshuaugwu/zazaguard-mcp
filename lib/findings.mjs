// A single bounded selection for engine results, project batches and correlation.
// Keep original emission order when everything fits. On overflow, rank before
// cutting, with the least important retained observation at the heap root.
const ranks={critical:7,high:6,medium:3,review:2,low:1,info:0};
export const testPath=file=>/(?:^|\/)(?:__tests__|tests?|fixtures)(?:\/|$)|\.(?:test|spec)\.[cm]?[jt]sx?$/i.test(file);
const lexical=(a,b)=>a<b?-1:a>b?1:0;
function compare(a,b){
 return b.rank-a.rank || b.direct-a.direct || a.fixture-b.fixture ||
  a.round-b.round || lexical(a.row.file,b.row.file) || lexical(a.row.id,b.row.id) || a.index-b.index;
}

export function collectFindings(limit,{deduplicate=false}={}){
 const heap=[],rounds=new Map(),retained=new Set(),bySeverity={},byRule={};
 let omitted=0,serial=0;
 function discard(item){
  omitted++;
  const {severity,id}=item.row;
  bySeverity[severity]=(bySeverity[severity]??0)+1;
  byRule[id]=(byRule[id]??0)+1;
 }
 function sink(i){
  for(;;){
   let child=2*i+1;
   if(child>=heap.length)return;
   if(child+1<heap.length&&compare(heap[child+1],heap[child])>0)child++;
   if(compare(heap[child],heap[i])<=0)return;
   [heap[i],heap[child]]=[heap[child],heap[i]];
   i=child;
  }
 }
 function add(row){
  const {severity,id,file}=row;
  const bucket=file+'\0'+id+'\0'+severity;
  const round=rounds.get(bucket)??0;
  const test=testPath(file);
  const fixture=Number(id==='SEC-002'&&test);
  // Retain the first high test credential per file at its full priority. At
  // overflow let a first medium application signal through before repetitions
  // of that test rule. Neither the row's severity nor the CI threshold changes.
  let rank=ranks[severity]??2;
  if(fixture&&round>0&&severity==='high')rank=4;
  if(!test&&round===0&&severity==='medium')rank=5;
  const item={row,round,index:serial++,rank,fixture,direct:Number(row.confidence==='direct-observation')};
  // Fingerprint only bounded, redacted report objects. Release keys on eviction.
  if(deduplicate){
   // Compare only values that can differ for a given file/rule. Avoid
   // serializing the full static rule metadata on every observation.
   const {title,remediation,falsePositiveNotes,limitations,evidenceTemplate,mappingNote,owasp,cwe,...identity}=row;
   item.key=JSON.stringify(identity);
   if(retained.has(item.key))return;
  }
  rounds.set(bucket,round+1);
  if(heap.length===limit){
   if(compare(item,heap[0])>=0){discard(item);return;}
   discard(heap[0]);
   if(deduplicate)retained.delete(heap[0].key);
   heap[0]=item;
   sink(0);
  }else{
   heap.push(item);
   if(heap.length===limit)for(let i=(limit>>1)-1;i>=0;i--)sink(i);
  }
  if(deduplicate)retained.add(item.key);
 }
 function finish(skipped,reason='Finding limit reached.'){
  if(omitted)skipped.push({file:null,reason});
  const findings=heap.slice().sort(omitted?compare:(a,b)=>a.index-b.index).map(i=>i.row);
  const analysisLimited=skipped.some(s=>/occurrence limit|correlation limit|reference limit|related product locations limited/i.test(s.reason));
  return {findings,evidenceTruncated:omitted>0||analysisLimited,
   findingSummary:{limit,retained:findings.length,omitted,omittedBySeverity:bySeverity,omittedByRule:byRule,analysisLimited}};
 }
 return {add,finish};
}

export const advisoryRequired='Advisory matching requires a supplied OSV dataset or an authorized online check.';

// Summarize only the selected files. A missing file, incomplete check or
// truncated report prevents an overall complete result, even if the CLI ran.
export function coverageStatus({coverage,skipped,selectedFiles,evidenceTruncated,dependencyAudit,dependencyAudits=[],findings=[]}){
 const covered=new Set(coverage.map(c=>c.file));
 const scannedFiles=covered.size,skippedFiles=selectedFiles-scannedFiles;
 const partialChecks=skipped.some(s=>s.file&&covered.has(s.file)&&!/occurrence limit/i.test(s.reason));
 const audits=dependencyAudit?[dependencyAudit]:dependencyAudits;
 const incompleteAudit=audits.some(a=>a.coverage==='partial'||a.skipped?.length);
 const advisoryMatches=audits.reduce((n,a)=>n+a.findings.length,0);
 const advisoryTruncated=audits.some(a=>a.evidenceTruncated||a.skipped?.some(s=>typeof s==='string'&&/finding limit/i.test(s)));
 const advisoryPending=skipped.some(s=>/advisory|audit-inventory|No readable lockfile/i.test(s.reason));
 const summary={staticFindings:findings.length,advisoryMatches,
  anyEvidenceTruncated:!!(evidenceTruncated||advisoryTruncated),
  advisoryCoverage:incompleteAudit||advisoryPending?'partial':audits.length?'supplied-records-checked':'not-requested'};
 return {
  summary,selectedFiles,scannedFiles,skippedFiles,
  fileCoverage:skippedFiles?'partial':selectedFiles?'complete':'empty',
  checkCoverage:!scannedFiles?'empty':partialChecks||incompleteAudit?'partial':'selected-checks-complete',
  selectionStatus:!scannedFiles?'empty':skippedFiles||skipped.length||evidenceTruncated||incompleteAudit?'partial':'selected-checks-complete'
 };
}
