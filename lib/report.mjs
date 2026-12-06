// Text-only Markdown; escape all caller-controlled values, including HTML.
const esc=v=>String(v??'').replace(/[\\\x60*_{}\[\]<>#!|]/g,'\\$&').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/[\r\n]/g,' ');
export function markdownReport(r){
 const out=['# ZazaGuard security review','','Static evidence only; validate impact and coverage.','', '## Findings'];
 for(const f of r.findings??[])out.push('', '### '+esc(f.id)+' — '+esc(f.title),'', '- Severity: '+esc(f.severity)+'; evidence: '+esc(f.status),'- File: '+esc(f.file)+'; '+esc(f.location),'- Match: '+esc(f.evidenceTemplate??f.evidence),'- Remediation: '+esc(f.remediation),...(f.collection?['- Collection: '+esc(f.collection)]:[]),...(f.related??[]).map(v=>'- Related: '+esc(v.file)+' '+esc(v.location)),...(f.cwe?['- CWE: '+esc(f.cwe)]:[]));
 if(!(r.findings??[]).length)out.push('No findings in the selected checks. This is not a clean bill of health.');
 out.push('','## Coverage and omitted checks');
 for(const c of r.coverage??[])out.push('- '+esc(c.file)+': '+esc(c.checks));
 for(const s of r.skipped??[])out.push('- Skipped '+esc(s.file??'selection')+': '+esc(s.reason));
 return out.join('\n')+'\n';
}
