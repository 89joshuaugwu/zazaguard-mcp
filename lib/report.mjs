// Text-only Markdown; escape all caller-controlled values, including HTML.
const esc=v=>String(v??'').replace(/[\\\x60*_{}\[\]<>#!|]/g,'\\$&').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/[\r\n]/g,' ');
export function markdownReport(r){
 const out=['# ZazaGuard security review','','Static evidence only; validate impact and coverage.'];
 if(Number.isInteger(r.issueCount)&&Number.isInteger(r.occurrenceCount))out.push('', 'Grouped review threads: '+r.issueCount+'; occurrences: '+r.occurrenceCount+'. Not verified vulnerability counts.');
 if(r.evidenceTruncated)out.push('Evidence was truncated; inspect omitted checks.');
 out.push('', '## Findings');
 for(const f of r.findings??[]){
  const meta=r.ruleIndex?.[f.id]??{};
  out.push('', '### '+esc(f.id)+' — '+esc(f.title??meta.title),'', '- Severity: '+esc(f.severity)+'; evidence: '+esc(f.status)+'; confidence: '+esc(f.confidence),'- File: '+esc(f.file)+'; '+esc(f.location),'- Match: '+esc(f.evidenceTemplate??f.evidence??meta.evidence),'- Remediation: '+esc(f.remediation??meta.remediation),...(f.potentialSeverity?['- Potential impact if verified: '+esc(f.potentialSeverity)]:[]),...(f.context?['- Context: '+esc(f.context)]:[]),...(f.falsePositiveNotes??meta.falsePositiveNotes?['- Verify context: '+esc(f.falsePositiveNotes??meta.falsePositiveNotes)]:[]),...(f.collection?['- Collection: '+esc(f.collection)]:[]),...(f.relatedRules?.length>1?['- Related rules: '+esc(f.relatedRules.join(', '))]:[]),...(f.observations??[]).map(v=>'- Occurrence: '+esc(v.id)+' '+esc(v.file)+' '+esc(v.location)+(v.column?' col '+esc(v.column):'')),...(f.related??[]).map(v=>'- Related: '+esc(v.file)+' '+esc(v.location)),...(f.cwe?['- CWE: '+esc(f.cwe)]:[]));
 }
 if(!(r.findings??[]).length)out.push('No findings in the selected checks. This is not a clean bill of health.');
 out.push('','## Coverage and omitted checks');
 for(const c of r.coverage??[])out.push('- '+esc(c.file)+': '+esc(c.checks));
 if(!r.coverage&&r.coverageByType)for(const [kind,count] of Object.entries(r.coverageByType))out.push('- '+esc(kind)+': '+esc(count)+' files');
 for(const s of r.skipped??[])out.push('- Skipped '+esc(s.file??'selection')+': '+esc(s.reason));
 return out.join('\n')+'\n';
}
