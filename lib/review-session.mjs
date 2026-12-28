// A bounded cache of redacted reports, private to one opt-in stdio server.
// No filenames supplied to retrieval, no selected source, no disk persistence.
import {randomUUID} from 'node:crypto';
import {baseline,compareReports,observations} from './comparison.mjs';
import {ProjectError} from './project-errors.mjs';

const ttl=10*60*1000;
const limit=3;
const pageSize=8;
export function reviewSession(root,scan,now=Date.now){
 const scans=new Map();
 function expire(id){
  clearTimeout(scans.get(id)?.timer);
  scans.delete(id);
 }
 const reject=()=>{throw new ProjectError('INVALID_REVIEW');};
 const get=id=>{
  const item=scans.get(id);
  if(!item||now()>=item.expires){expire(id);throw new ProjectError('STALE_REVIEW');}
  return item.report;
 };
 function keep(report,retain){
  const scanId=randomUUID();
  if(scans.size>=limit)expire([...scans.keys()].find(id=>id!==retain));
  const rank={critical:6,high:5,medium:4,review:3,low:2,info:1};
  const findings=report.findings.slice().sort((a,b)=>rank[b.severity]-rank[a.severity]);
  const timer=setTimeout(()=>expire(scanId),ttl);
  timer.unref();
  scans.set(scanId,{report:{...report,findings},expires:now()+ttl,timer});
  return scanId;
 }
 const head=(r,scanId,offset=0)=>{
  if(!Number.isSafeInteger(offset)||offset<0||offset>=Math.max(1,r.findings.length))reject();
  const {selectionStatus,fileCoverage,checkCoverage,summary,selectedFiles,readFiles,scannedFiles,
   skippedFiles,explicitOnlyOmitted,excluded,findingSummary}=r;
  const bySeverity={};
  for(const f of r.findings)bySeverity[f.severity]=(bySeverity[f.severity]??0)+1;
  return {scanId,selectionStatus,fileCoverage,checkCoverage,summary,selectedFiles,readFiles,scannedFiles,
   skippedFiles,explicitOnlyOmitted,excluded,findingSummary,bySeverity,skips:r.skipped.length,
   reasons:[...new Set(r.skipped.map(s=>s.reason))].slice(0,8),
   total:r.findings.length,nextOffset:offset+pageSize<r.findings.length?offset+pageSize:null,
   findings:r.findings.slice(offset,offset+pageSize).map(({id,severity,file,line,column,location},i)=>
    ({index:i+offset,id,severity,file,line,column,location})),
   note:'Snapshot only. Reference by scanId and zero-based index for up to 10 minutes or three reviews. Check partial coverage and request full detail if needed.'};
 };
 const comparison=(old,r)=>{
  const result=compareReports(baseline(old,root),r,root);
  const {comparable,reasons,counts,note}=result;
  // Both maps use the very same priority ordering as get_finding. Keep
  // references small even if all 160 observations change at once.
  const key=f=>f.group+':'+f.ordinal;
  const positions=report=>new Map(observations(report).map((f,i)=>[key(f),i]));
  const before=positions(old),after=positions(r);
  const indexes=(set,name)=>result[name].map(f=>set.get(key(f)));
  return {comparable,reasons,counts,note,
   beforeIndexes:{noLongerObserved:indexes(before,'noLongerObserved'),unverified:indexes(before,'unverified')},
   afterIndexes:{new:indexes(after,'new'),remaining:indexes(after,'remaining'),unmatched:indexes(after,'unmatched')}};
 };
 return async(name,args)=>{
  if(name==='get_finding'){
   const r=get(args.scanId),i=args.index;
   if(!Number.isSafeInteger(i)||i<0||i>=r.findings.length)reject();
   return {scanId:args.scanId,index:i,selectionStatus:r.selectionStatus,finding:r.findings[i]};
  }
  if(name==='compare_scans'){
   const old=get(args.before),r=get(args.after);
   return {before:args.before,after:args.after,comparison:comparison(old,r)};
  }
  if(name==='scan_summary'&&Object.hasOwn(args,'scanId')){
   if(Object.keys(args).some(k=>!['scanId','offset'].includes(k)))reject();
   return head(get(args.scanId),args.scanId,args.offset);
  }
  if(name!=='scan_summary'&&name!=='verify_fixes')reject();
  const {before,...selection}=args;
  const old=name==='verify_fixes'?get(before):null;
  if(!old&&Object.hasOwn(args,'before'))reject();
  if(!['files','project'].includes(selection.scope))reject();
  const r=await scan(selection);
  if(old)get(before); // The baseline might have expired while awaiting the scan.
  const id=keep(r,before);
  const retained=get(id);
  const output=head(retained,id);
  if(old)output.comparison=comparison(old,retained);
  return output;
 };
}
