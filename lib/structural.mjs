// Offset-preserving lexical subsets. These functions never evaluate selected code.
const blank=s=>s.replace(/[^\n]/g,' ');
export function mask(text,keepStrings=false){
 return text.replace(/\/\/[^\n]*|\/\*[\s\S]*?(?:\*\/|$)|"(?:\\[\s\S]|[^"\\])*(?:"|$)|'(?:\\[\s\S]|[^'\\])*(?:'|$)|\x60(?:\\[\s\S]|[^\x60\\])*(?:\x60|$)/g,
  s=>keepStrings&&!s.startsWith('/')?s:blank(s));
}
export function locator(text){
 const starts=[0];
 for(let i=text.indexOf('\n');i>=0;i=text.indexOf('\n',i+1))starts.push(i+1);
 return index=>{
  let lo=0,hi=starts.length;
  while(lo+1<hi){const mid=(lo+hi)>>>1;if(starts[mid]<=index)lo=mid;else hi=mid;}
  return {location:'line '+(lo+1),line:lo+1,column:index-starts[lo]+1};
 };
}
export function* grants(text){
 const tokens=/\bmatch\s+(\/[\w.*={}/-]{1,800})\s*\{|[{}]|\ballow\s+((?:[a-z]+\s*,\s*)*[a-z]+)\s*:\s*if\s+(true|request\.auth\s*!=\s*null)\s*;/gi;
 const stack=[];
 for(const m of text.matchAll(tokens)){
  if(m[1]){
   const collection=/\/([A-Za-z_][\w-]{0,63})\/\{[\w=*$]+\}$/.exec(m[1])?.[1];
   stack.push(collection??null);
  }else if(m[0]==='{')stack.push(null);
  else if(m[0]==='}')stack.pop();
  else {const verbs=m[2].toLowerCase().split(/\s*,\s*/);if(verbs.every(v=>['read','get','list','write','create','update','delete'].includes(v)))yield {index:m.index,collection:stack.at(-1),verbs,open:m[3].toLowerCase()==='true'};}
 }
}

const maxOccurrences=160;
export function correlateProducts(files,emit,skip){
 const policies=[],omissions=new Set();
 const omit=reason=>{if(!omissions.has(reason)){omissions.add(reason);skip(reason);}};
 for(const f of files){
  if(!/(?:^|\/)firestore\.rules$/i.test(f.name))continue;
  const at=locator(f.text);
  for(const g of grants(mask(f.text))){
   if(g.collection!=='products'||!g.open||!g.verbs.some(v=>['read','get','list'].includes(v)))continue;
   if(policies.length>=maxOccurrences){omit('Product policy correlation limit reached.');break;}
   policies.push({file:f.name,...at(g.index),collection:g.collection});
  }
 }
 if(!policies.length)return;
 const roots=files.filter(f=>/(?:^|\/)package\.json$/.test(f.name)).map(f=>f.name.slice(0,-12)).sort((a,b)=>b.length-a.length);
 const workspace=name=>roots.find(prefix=>name.startsWith(prefix))??'';
 const queries=[],fields=[];
 for(const f of files){
  if(!/\.[cm]?[jt]sx?$/i.test(f.name)||!/\b(?:collection|doc|file_?url|download_?(?:url|link|path))\b/i.test(f.text))continue;
  const code=mask(f.text),at=locator(code);
  const withStrings=mask(f.text,true);
  const project=workspace(f.name);
  for(const m of withStrings.matchAll(/\b(?:collection|doc)\s*\(\s*(?:[\w.]+\s*,\s*)?['"]products['"]\s*[,)]/g)){
   if(code[m.index]===' ')continue;
   if(queries.length>=maxOccurrences){omit('Product reference limit reached.');break;}
   queries.push({project,ref:{file:f.name,...at(m.index),role:'products collection reference'}});
  }
  const productFile=/(?:^|\/)products?(?:[./_-]|$)/i.test(f.name);
  for(const m of code.matchAll(/\b(?:download_?url|file_?url|downloadLink|downloadPath)\b/gi)){
   const before=code.slice(Math.max(0,m.index-220),m.index);
   const after=code.slice(m.index+m[0].length,m.index+m[0].length+80);
   const member=/\b(?:product|activeProduct|productData|productDoc|productSnapshot|productRef)(?:\.data\(\))?\s*\??\.\s*$/i.test(before);
   const object=/\b(?:product|productData)\s*=\s*\{[^{}]{0,160}$/i.test(before);
   const property=/(?:^|[,{;])\s*$/.test(before)&&/^\s*(?::|\?\s*:|[,}])/.test(after);
   if(!member&&!(property&&(object||productFile)))continue;
   if(fields.length>=maxOccurrences){omit('Product field correlation limit reached.');break;}
   fields.push({project,ref:{file:f.name,...at(m.index),field:m[0],role:member?'product field access':'product field declaration'}});
  }
 }
 for(const field of fields){
  const {ref,project}=field;
  const candidates=policies.filter(p=>workspace(p.file)===project);
  const local=candidates.filter(p=>!p.file.includes('/')||ref.file.startsWith(p.file.slice(0,p.file.lastIndexOf('/')+1)));
  const closest=Math.max(...local.map(p=>p.file.lastIndexOf('/')));
  const relevant=local.length?local.filter(p=>p.file.lastIndexOf('/')===closest):
    new Set(candidates.map(p=>p.file)).size===1?candidates:[];
  if(!relevant.length)continue;
  const evidence=[...relevant,...queries.filter(q=>q.project===project).map(q=>q.ref)];
  for(const other of fields){
   if(other.project===project&&other.ref.field===ref.field&&other.ref.file!==ref.file&&!evidence.some(e=>e.file===other.ref.file&&e.role===other.ref.role))evidence.push(other.ref);
   if(evidence.length>8)break;
  }
  if(evidence.length>8)omit('Related product locations limited to eight per field.');
  const {file,...detail}=ref;
  emit('DB-007',file,{...detail,collection:'products'},evidence.slice(0,8));
 }
}

const compare=/\b([\w.]{1,100})\s*(===?|!==?)\s*([\w.]{1,100})\b/g;
const amount=/^(?:amount|amount_paid|amount_received|expectedAmount|totalAmount|amountMinor|total)$/i;
const currency=/^(?:currency|currencyCode|expectedCurrency)$/i;
const buyer=/^(?:sessionId|buyerId|customerId|userId|uid|buyerEmail|email|client_reference_id|customer_email)$/i;
const readState=/\b(?:getDoc|getOrder|getGrant|findOrder|findUnique|findOne|exists|alreadyProcessed)\s*\(|\.\s*get\s*\(\s*\)/i;
// Find named and provider calls in source order; exclude matches inside literals.
const verificationCall=/\b(?:verifyTransaction|verifyPayment|verify|verification)\s*\(|\bfetch\s*\(\s*['"\x60]https:\/\/api\.(?:paystack\.co\/transaction\/verify\/|flutterwave\.com\/v3\/transactions\/)/gi;

// Compare markers within the selected function or handler, never across declarations.
export function* handlers(code){
 const start=/(?:^|(?<=[;}]))[ \t]*(?:(?:export|default|async)\s+)*function\b|(?:^|(?<=[;}]))[ \t]*(?:export\s+)?(?:const|let)\s+\w+\s*=\s*(?:async\s*)?(?:\([^()\n]{0,200}\)|\w+)\s*=>/gm;
 let offset=0;
 for(const m of code.matchAll(start)){if(m.index>offset)yield [offset,code.slice(offset,m.index)];offset=m.index;}
 yield [offset,code.slice(offset)];
}
// Conservative lexical recognition: a provider mismatch must directly participate
// in a fail-closed if guard. A comparison in telemetry, a positive branch,
// an AND gate, or a check only between two trusted-side names is not enough.
// This is not a control-flow proof; helper-based validation can need review.
// Only accept nearby evidence in the same immediate lexical block. Refuse
// ambiguous nested branches and matching brace pairs crossing sibling blocks.
function sameBlock(body,first,last){
 if(Math.abs(last-first)>4096)return false;
 let depth=0;
 for(let i=Math.min(first,last);i<Math.max(first,last);i++){
  if(body[i]==='{')depth++;
  else if(body[i]==='}'&&--depth<0)return false;
 }
 return depth===0;
}
function denyGuard(body,m,verified){
 if(m[2]!=='!==')return false;
 const start=Math.max(0,m.index-256),prefix=body.slice(start,m.index);
 const conditions=Array.from(prefix.matchAll(/\bif\s*\(/g));
 if(!conditions.length)return false;
 const open=start+conditions.at(-1).index+conditions.at(-1)[0].length-1;
 const guard=start+conditions.at(-1).index;
 if(!sameBlock(body,verified,guard)||!/[;}]\s*$/.test(body.slice(Math.max(0,guard-256),guard)))return false;
 let depth=0,end=-1;
 for(let i=open;i<body.length&&i-open<=1024;i++){
  if(body[i]==='(')depth++;
  else if(body[i]===')'&&--depth===0){end=i;break;}
 }
 if(end<m.index+m[0].length)return false;
 const predicate=body.slice(open+1,end);
 if(/&&|\?|=>/.test(predicate))return false;
 // The comparison must itself be a complete top-level OR operand, not
 // a nested argument, negated expression, chained equality or arithmetic.
 let segment=open+1,level=0,complete=false;
 const operand=(a,b)=>a<=m.index&&m.index+m[0].length<=b&&body.slice(a,b).trim()===m[0];
 for(let i=open+1;i<end;i++){
  if(body[i]==='(')level++;
  else if(body[i]===')')level--;
  else if(level===0&&body[i]==='|'&&body[i+1]==='|'){
   if(operand(segment,i))complete=true;
   segment=i+2;i++;
  }
 }
 if(!complete&&!operand(segment,end))return false;
 const denial=body.slice(end+1);
 return /^\s*\{?\s*(?:throw\b|return[ \t]+(?:false|(?:forbidden|unauthorized)\s*\(\s*\)|(?:NextResponse|Response)\.json\(\s*[^,;\n]{0,80},\s*\{\s*status\s*:\s*4\d\d\s*\}\s*\))\s*(?=;|\}|$))/.test(denial);
}
function verificationChecks(body,literals,offset,verified,receiver,requestAliases,addAt){
 if(/\b(?:reference|paystackRef|paymentRef)\b/i.test(body)&&!/\b(?:upsert|onConflict|createOrderOnce|uniqueReference|alreadyProcessed)\s*\(|\.doc\s*\(\s*(?:reference|paystackRef|paymentRef)\s*\)\s*\.create\s*\(/i.test(body))addAt('PAY-001',offset+verified);
 const observed=new Set();
 // Scope every field check to this verification and a denying branch before
 // fulfillment. Never accept a log, comparison in a string or another receiver.
 const end=body.slice(verified).search(/\b(?:fulfill\w*|grantAccess|grantEntitlement|createGrant|issueAccessCode|createOrder\w*|setDoc|addDoc|updateDoc)\s*\(|\b(?:grant|order|payment|entitlement)\w*(?:\.ref)?\.(?:set|update|create|add)\s*\(/i);
 const stop=end<0?body.length:verified+end;
 const window=body.slice(0,stop), literalWindow=literals.slice(0,stop);
 const trusted=v=>/^(?:expected|stored|trusted|order|checkout|invoice|product|session|claims|auth|user)(?:[A-Z_.]|$)/.test(v);
 function valid(m,provider,expected,code=window){
  if(m.index<verified||m.index-verified>4096||!denyGuard(code,m,verified))return false;
  const root=provider.split('.')[0],other=expected?.split('.')[0];
  if(receiver?root!==receiver:!/^(?:p|payment|result|transaction|charge|receipt)$/i.test(root))return false;
  if(root===other||requestAliases.has(root)||requestAliases.has(other))return false;
  if(expected&&(!trusted(expected)||/(?:^|\.)(?:req|request|body|query|metadata)(?:\.|$)/.test(expected)))return false;
  for(const w of window.slice(verified,m.index).matchAll(/\b([\w.]+)\s*=(?!=|>)/g)){
   if([root,other].includes(w[1].split('.')[0]))return false;
  }
  return true;
 }
 for(const m of window.matchAll(compare)){
  if(trusted(m[1])===trusted(m[3]))continue;
  const [provider,expected]=trusted(m[1])?[m[3],m[1]]:[m[1],m[3]];
  if(!valid(m,provider,expected))continue;
  for(const [id,field] of [['PAY-003',amount],['PAY-004',currency],['PAY-005',buyer]]){
   const matches=term=>field.test(term.split('.').at(-1))||id==='PAY-005'&&/\b(?:customer|buyer|user|session)\.id$/.test(term);
   if(matches(provider)&&matches(expected))observed.add(id);
  }
 }
 // Recognize the existing minor-unit conversion subset, including a bare
 // amount from a provider fetch. Mask literals except the currency token.
 for(const m of window.matchAll(/\b((?:[\w.]{1,80}\.)?(?:amount|amount_paid|amount_received))\s*(!==)\s*(?:Math\.round\s*\(\s*(?:product|order)\.price\s*\*\s*100\s*\)|(?:product|order)\.price\s*\*\s*100\b)/g)){
  const value=m[1], expected=/\b(order|product)\.price/.exec(m[0])?.[0];
  if(!expected)continue;
  const bare=!value.includes('.')&&/^fetch\s*\(/.test(window.slice(verified));
  if((value.includes('.')||bare)&&!requestAliases.has(value)&&valid(m,bare?(receiver??'payment'):value,expected))observed.add('PAY-003');
 }
 for(const m of literalWindow.matchAll(/\b([\w.]{1,80}\.(?:currency|currencyCode))\s*(!==)\s*(['"])[A-Z]{3}\3/g)){
  if(window[m.index]!==' '&&valid(m,m[1],undefined,literalWindow))observed.add('PAY-004');
 }
 // Explicit guest markers alter context, never suppress missing order/session binding.
 const guestMarkers=/\bconst\s+(?:(?:guestCheckout|isGuestCheckout|allowGuestCheckout)\s*=\s*true|checkoutMode\s*=\s*(["'])guest\1)\s*(?=;|\}|$)/g;
 let guest=false;
 for(const marker of literals.matchAll(guestMarkers)){
  if(body.startsWith('const',marker.index)&&sameBlock(body,verified,marker.index)){guest=true;break;}
 }
 for(const id of ['PAY-003','PAY-004','PAY-005'])if(!observed.has(id))addAt(id,offset+verified,id==='PAY-005'?(guest?{severity:'medium',severityBand:'medium',potentialSeverity:'high',context:'Explicit local guest checkout marker observed; intent is not proof of authorization. Verify binding to a trusted server-owned order or session before fulfillment.'}:{context:'No recognized fail-closed buyer or session binding in this verification handler. Missing authentication alone does not establish guest checkout. Trace the verified payment to a trusted server-owned order or session.'}):{});

}
function businessFlow(body,literals,offset,addAt,budget,payment){
 // End each validation window at the next call. Keep fulfillment tracking
 // across windows since a separate verification does not make a write atomic.
 const requestAliases=new Set();
 for(const m of body.matchAll(/\b(\w{1,100})(?:\.\w{1,100}){0,5}\s*=\s*(?:await\s+)?(?:req|request|body|query|params|payload)\b/g))requestAliases.add(m[1]);
 let previous;
 function check(end){
  const start=previous.start;
  verificationChecks(body.slice(start,end),literals.slice(start,end),offset+start,
   previous.index-start,previous.receiver,requestAliases,addAt);
 }
 for(const call of literals.matchAll(verificationCall)){
  if(body[call.index]===' ')continue;
  const prefix=body.slice(Math.max(0,call.index-160),call.index);
  if(/\bfunction\s*$/.test(prefix)||/\b(?:jwt|jsonwebtoken|jose)\s*\.\s*$/i.test(prefix))continue;
  if(/^verif(?:y|ication)\s*\(/i.test(call[0])){
   if(!payment||(/\.\s*$/.test(prefix)&&!/\b(?:paystack|stripe|flutterwave|payment|transaction|payments|transactions)\s*\.\s*$/i.test(prefix)))continue;
   if(!/\b(?:reference|paystackRef|paymentRef|order|transaction|amount|currency|customerId|sessionId|buyerId|fulfill\w*)\b/i.test(body.slice(Math.max(0,call.index-128),call.index+768)))continue;
  }
  const receiver=/\b(\w+)\s*=\s*(?:await\s+)?$/.exec(prefix)?.[1];
  if(previous)check(call.index);
  if(budget.remaining===0){
   budget.truncated=true;
   previous=null;
   break;
  }
  budget.remaining--;
  previous={index:call.index,start:previous?call.index:0,receiver};
 }
 if(previous)check(body.length);
 // Firestore transaction writes use the transaction receiver. A direct document
 // mutation inside a transaction callback still operates outside the transaction.
 if(!payment&&!previous)return;
 let lastRead=-Infinity;
 const flow=/\b(?:getDoc|getOrder|getGrant|findOrder|findUnique|findOne|exists|alreadyProcessed)\s*\(|\.\s*get\s*\(\s*\)|\b(?:grantAccess|grantEntitlement|createGrant|fulfillOrder|fulfillPayment|issueAccessCode|createOrder|setDoc|addDoc|updateDoc|deleteDoc)\s*\(|\b(?:grant|order|entitlement|payment|access)\w*(?:\.ref)?\.(?:set|update|delete|add)\s*\(|\bcollection\s*\(\s*\)\s*\.add\s*\(/gi;
 for(const token of body.matchAll(flow)){
  if(readState.test(token[0]))lastRead=token.index;
  else if(/^collection/i.test(token[0])&&!/^collection\s*\(\s*['"](?:orders|grants|entitlements|productAccessGrants)['"]/.test(literals.slice(token.index,token.index+80)))continue;
  else if(token.index-lastRead<=3000)addAt('PAY-006',offset+token.index,{stateReadOffset:offset+lastRead});
 }
}
export function inspectBusiness(name,text,addAt,skip){
 if(!/\.[cm]?[jt]sx?$/i.test(name))return;
 const code=mask(text);
 const payment=/(?:paystack|stripe|flutterwave|payment|checkout|fulfill|entitlement|grant)/i.test(name);
 const literalCode=mask(text,true);
 if(payment||/\b(?:verifyPayment|verifyTransaction|api\.paystack\.co|api\.flutterwave\.com)\b/i.test(literalCode)){
  const budget={remaining:maxOccurrences,truncated:false};
  for(const [offset,body] of handlers(code))businessFlow(body,literalCode.slice(offset,offset+body.length),offset,addAt,budget,payment);
  if(budget.truncated)skip('Payment verification occurrence limit reached.');
 }
 // Inspect the operands immediately adjacent to an equality operator. Preserve
 // helper calls and Firestore data()?.field chains in a bounded expression window.
 for(const op of code.matchAll(/!==?|===?/g)){
  const left=code.slice(Math.max(0,op.index-160),op.index).trimEnd();
  const right=code.slice(op.index+op[0].length,op.index+op[0].length+160).trimStart();
  const end=/\b(?:[\w.]*(?:hash|digest)\w*(?:\((?:[\w.,\s]+|\w+\([\w.,\s]+\))\))?)$/i;
  const start=/^(?:[\w.]+\(\)\??\.)?[\w.]*(?:hash|digest)\w*\b(?![.\w])/i;
  if(/\b(?:link|url|location|anchor|window\.location)\.hash$/i.test(left)&&/^(?:link|url|location|anchor|window\.location)\.hash\b/i.test(right))continue;
  if(end.test(left)&&start.test(right)&&!/\.(?:length|size)\b/i.test(right.split(/[\s;)]/)[0]))addAt('ABUSE-002',op.index);
 }
 for(const [offset,body] of handlers(code))inspectAdmin(body,offset,addAt);
}
function inspectAdmin(body,offset,addAt){
 const admin='(?:process\\.env\\.)?(?:(?:NEXT_PUBLIC_)?ADMIN_(?:EMAILS?|UIDS?|IDS?|ALLOWLIST|SECRET|TOKEN)|admin(?:Emails?|Uids?|Ids?|Allowlist|Secret|Token))';
 const mismatch=new RegExp('\\b([\\w.]{1,96}\\.(?:email|uid))\\s*!==?\\s*('+admin+')\\b\\s*\\)\\s*\\{?\\s*(?:throw\\b|return\\s+(?:false\\b|[^;\\n]{0,140}(?:401|403|forbidden|unauthorized)))','gi');
 for(const m of body.matchAll(mismatch)){
  const principal=m[1],setting=m[2];
  const before=body.slice(0,m.index);
  const escaped=v=>v.replace(/\./g,'\\.');
  const absent='!\\s*(?:'+escaped(setting)+'|'+escaped(principal)+')\\b';
  // Recognize a guard on this decision or an immediately preceding denial.
  const present=new RegExp('\\bif\\s*\\(\\s*'+absent+'\\s*\\|\\|\\s*$|\\bif\\s*\\(\\s*'+absent+'\\s*\\)\\s*\\{?\\s*(?:throw\\b[^;{}]{0,120}|return\\s+(?:false|forbidden\\(\\)|unauthorized\\(\\)))\\s*;?\\s*\\}?\\s*if\\s*\\(\\s*$');
  if(!present.test(before))addAt('AUTH-006',offset+m.index,{severity:'medium',severityBand:'medium',potentialSeverity:'high',context:'Conditional missing-identity case: a mismatch-only deny check may admit when the configured admin value is absent and the caller identity has the same absent value (for example, both undefined). Verify authentication, nonempty trusted configuration and server-side role enforcement.'});
 }
 const admit=new RegExp('\\b(?:return\\s+|=>\\s*)!\\s*'+admin+'(?:\\.length)?\\s*\\|\\|','gi');
 const conditionalDeny=new RegExp('\\bif\\s*\\(\\s*'+admin+'(?:\\.length(?:\\s*>\\s*0)?)?\\s*&&\\s*[^;{}\\n]{0,150}(?:!==?|!\\s*'+admin+'\\.includes)[^;{}\\n]{0,100}\\)\\s*\\{?\\s*(?:throw\\b|return\\s+(?:false\\b|[^;\\n]{0,140}(?:401|403|forbidden|unauthorized)))','gi');
 for(const re of [admit,conditionalDeny])for(const m of body.matchAll(re))addAt('AUTH-006',offset+m.index,{context:'Missing administrative configuration may directly bypass a conditional deny or enable an allow branch. Verify fail-closed behavior before granting access.'});
}
