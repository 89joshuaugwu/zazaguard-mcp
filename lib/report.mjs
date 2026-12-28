// Text-only Markdown; escape all caller-controlled values, including HTML.
const esc=v=>String(v??'').replace(/[\\\x60*_{}\[\]<>#!|]/g,'\\$&').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/[\r\n]/g,' ');
export function markdownReport(r){
 const out=['# ZazaGuard security review','','Static evidence only; validate impact and coverage.'];
 if(Number.isInteger(r.issueCount)&&Number.isInteger(r.occurrenceCount))out.push('', 'Grouped review threads: '+r.issueCount+'; occurrences: '+r.occurrenceCount+'. Not verified vulnerability counts.');
 if(r.selectionStatus){
  const label=r.selectionStatus==='partial'?'PARTIAL REVIEW':r.selectionStatus==='empty'?'NO FILES SCANNED':'Selected checks complete';
  out.push('', '**'+label+'**','Scanned '+r.scannedFiles+' of '+r.selectedFiles+' selected files.');
 }
 if(r.summary){
  out.push('Static observations: '+r.summary.staticFindings+' · Advisory matches: '+r.summary.advisoryMatches+' · Advisory coverage: '+r.summary.advisoryCoverage);
  if(r.summary.anyEvidenceTruncated&&!r.evidenceTruncated)out.push('Advisory evidence was truncated.');
 }
 if(r.evidenceTruncated){
  out.push('Evidence was truncated. Review omitted checks before relying on these findings.');
  if(r.findingSummary?.omitted){
   const counts=Object.entries(r.findingSummary.omittedBySeverity).map(([k,n])=>esc(k)+' '+n);
   out.push('Omitted by the result limit ('+r.findingSummary.omitted+') — '+counts.join(', ')+'.');
  }
  if(r.findingSummary?.analysisLimited)out.push('Separate analysis limits apply. Additional unexamined occurrences are uncounted.');
 }
 if(r.comparison){
  const c=r.comparison;
  out.push('', '## Baseline comparison', c.comparable?(c.unverified.length?'Comparable selection with UNVERIFIED observations':'Comparable selection'):'UNVERIFIED — '+c.reasons.join(', '),
   ...Object.entries(c.counts).map(([key,n])=>'- '+key+' — '+n),c.note);
  for(const f of c.new)out.push('- New '+esc(f.id)+' · '+esc(f.file)+(f.line?' line '+f.line:''));
 }
 out.push('', '## Findings');
 for(const f of r.findings??[]){
  const meta=r.ruleIndex?.[f.id]??{};
  out.push('', '### '+esc(f.id)+' — '+esc(f.title??meta.title),'', '- Severity: '+esc(f.severity)+'; evidence: '+esc(f.status)+'; confidence: '+esc(f.confidence),'- File: '+esc(f.file)+'; '+esc(f.location)+(f.column?' col '+f.column:''),'- Match: '+esc(f.evidenceTemplate??f.evidence??meta.evidence),'- Remediation: '+esc(f.remediation??meta.remediation),...(f.potentialSeverity?['- Potential impact if verified: '+esc(f.potentialSeverity)]:[]),...(f.context?['- Context: '+esc(f.context)]:[]),...(f.falsePositiveNotes??meta.falsePositiveNotes?['- Verify context: '+esc(f.falsePositiveNotes??meta.falsePositiveNotes)]:[]),...(f.collection?['- Collection: '+esc(f.collection)]:[]),...(f.relatedRules?.length>1?['- Related rules: '+esc(f.relatedRules.join(', '))]:[]),...(f.observations??[]).map(v=>'- Occurrence: '+esc(v.id)+' '+esc(v.file)+' '+esc(v.location)+(v.column?' col '+esc(v.column):'')+(v.severity!==f.severity?' — severity '+esc(v.severity):'')+(v.potentialSeverity?' — potential '+esc(v.potentialSeverity):'')+(v.context&&v.context!==f.context?' — '+esc(v.context):'')),...(f.related??[]).map(v=>'- Related: '+esc(v.file)+' '+esc(v.location)+(v.column?' col '+v.column:'')),...((f.cwe??meta.cwe)?['- CWE: '+esc(f.cwe??meta.cwe)]:[]));
  if(f.stateRead)out.push('- Preceding state read: '+esc(f.file)+' '+esc(f.stateRead.location)+' col '+esc(f.stateRead.column));
  if(f.algorithm)out.push('- Algorithm: '+esc(f.algorithm));
  if(f.packageName)out.push('- Package: '+esc(f.packageName)+'@'+esc(f.version));
  if(f.field)out.push('- Field: '+esc(f.field));
  if(f.verbs?.length)out.push('- Operations: '+esc(f.verbs.join(', ')));
  for(const id of f.relatedRules??[]){if(id===f.id)continue;const related=r.ruleIndex?.[id]??{};out.push('- Related rule '+esc(id)+': '+esc(related.title)+'; evidence: '+esc(related.evidence)+'; remediation: '+esc(related.remediation)+(related.falsePositiveNotes?'; verify context: '+esc(related.falsePositiveNotes):''));}
 }
 if(!(r.findings??[]).length&&!r.summary?.advisoryMatches&&!r.dependencyAudit?.findings.length)out.push('No findings in the selected checks. This is not a clean bill of health.');
 out.push('','## Coverage and omitted checks');
 for(const c of r.coverage??[])out.push('- '+esc(c.file)+': '+esc(c.checks));
 if(!r.coverage&&r.coverageByType)for(const [kind,count] of Object.entries(r.coverageByType))out.push('- '+esc(kind)+': '+esc(count)+' files');
 for(const s of r.skipped??[])out.push('- Skipped '+esc(s.file??'selection')+': '+esc(s.reason));
 if(r.dependencyAudit){
  const a=r.dependencyAudit;
  out.push('','## Offline dependency audit','Coverage — '+esc(a.coverage??'unknown'),'Supplied OSV records only; no network. Verify dataset freshness and applicability.','- Audited locks: '+esc(a.auditedLocks)+' of '+esc(a.selectedLocks)+'; returned advisory matches: '+esc(a.findings.length));
  if(a.freshness)out.push('- Dataset date (owner declaration): '+esc(a.freshness.asOf??'unknown'));
  for(const f of a.findings)out.push('- '+esc(f.id)+' '+esc(f.package)+'@'+esc(f.version)+' — '+esc(f.advisory)+' ('+esc(f.file)+') · '+esc(f.dependencyType??'unknown')+(f.reportedFixedBoundaries?.length?' · reported fix boundaries '+esc(f.reportedFixedBoundaries.join(', ')):''));
  for(const entry of a.results)for(const reason of entry.skipped)out.push('- Omitted '+esc(entry.file)+': '+esc(reason));
  for(const item of a.skipped)out.push('- Skipped '+esc(item.file??'selection')+': '+esc(item.reason));
  if(a.evidenceTruncated)out.push('- Advisory evidence was truncated.');
 }
 return out.join('\n')+'\n';
}
