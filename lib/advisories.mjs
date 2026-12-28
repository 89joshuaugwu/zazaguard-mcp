// A local owner-managed cache of selected OSV JSON. Never auto-download,
 // dereference filenames, or infer database freshness from record timestamps.
export function dataset(value,now=Date.now()){
 if(value?.format!=='zazaguard/osv/1')return {records:value,freshness:{status:'unknown'}};
 const {asOf,records}=value;
 if(!Array.isArray(records)||typeof asOf!=='string'||!/^\d{4}-\d\d-\d\d$/.test(asOf))throw Error('Invalid advisory bundle.');
 const stamp=Date.parse(asOf+'T00:00:00Z');
 if(!Number.isFinite(stamp)||new Date(stamp).toISOString().slice(0,10)!==asOf||stamp>now)throw Error('Invalid advisory date.');
 return {records,freshness:{asOf,ageDays:Math.floor((now-stamp)/86400000),status:'owner-declared',verified:false}};
}
