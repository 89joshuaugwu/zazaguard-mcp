import {rules,sample,examples,analyze} from '../lib/engine.mjs';
import {VERSION} from '../lib/version.mjs';
import {baseline,compareReports} from '../lib/comparison.mjs';

// Only built-in inert examples are eligible for export. No project input.
const revisions={
 mcp:['{"mcpServers":{"docs":{"command":"npx","args":["-y","example-docs@1.2.3"]}}}', 'Pin a reviewed release. Confirm the package identity and provenance separately.'],
 privacy:['console.log("request received");','Keep the event and omit personal data. Check other logging destinations.'],
 quantum:['const signatureAlgorithm = "ECDSA";','An inventory observation can remain after review. Record where this algorithm is used before planning any migration.'],
 database:['match /messages/{id} { allow create: if request.auth != null && request.resource.data.keys().hasOnly(["text"]); }','Require authentication and restrict fields. Check field types, ownership and quotas separately.'],
 payment:['const payment = await verifyPayment(reference);\nif (payment.amount !== order.amount || payment.currency !== order.currency || payment.customerId !== order.customerId) throw Error();\nawait createOrderOnce(reference);','Compare provider values against a trusted order before granting access. Verify the helper enforces atomic uniqueness.'],
 upload:["data.append('signature', serverSignature);",'Sign the intended upload parameters on the server and verify upload restrictions.']
};
const samples={},walkthroughs={};
for(const [key,[text,note]] of Object.entries(revisions)){
 const before=samples[key]=sample(key);
 const after=analyze([{name:examples[key].name,text}]);
 const comparison=compareReports(baseline(before,'demo'),after,'demo');
 if(!comparison.comparable)throw Error('Incomplete sample pair.');
 walkthroughs[key]={before:examples[key].text,after:text,note,counts:comparison.counts,afterRules:after.findings.map(f=>f.id)};
}
process.stdout.write(JSON.stringify({version:VERSION,rules,samples,walkthroughs},null,2)+'\n');
