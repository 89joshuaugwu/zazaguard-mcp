// Compatibility is not proof of security. Never infer patch status from major alone.
export function runtimePolicy(version=process.version,now=new Date()){
 const m=/^v?(\d+)\.(\d+)\.(\d+)$/.exec(version);
 const major=m?Number(m[1]):null,minor=m?Number(m[2]):null;
 const end={22:'2027-04-30',24:'2028-04-30',26:'2029-04-30'};
 const compatible=!!m&&(major>22||major===22&&minor>=14);
 const maintained=Object.hasOwn(end,major)&&now.getTime()<Date.parse(end[major]+'T00:00:00Z');
 return {compatible,support:!compatible?'incompatible':maintained?'supported-line':'unverified-or-ended-line',patchStatus:'not verified',guidance:'Use the latest patched supported Node.js LTS and review https://nodejs.org/en/blog/vulnerability. A supported line alone does not establish patch security.'};
}
