import {expandedDefinitions} from './expanded.mjs';
const definitions = [
 ['APP-001','Application','TLS certificate verification bypass','high','heuristic','A verification override appears in source.','Restore certificate verification and test with a trusted CA.'],
 ['APP-002','Application','Android cleartext traffic setting','medium','heuristic','The manifest text contains a cleartext opt-in.','Inspect the merged release manifest and narrow any test exception.'],
 ['PRIV-001','Privacy','Sensitive value near a logging call','medium','heuristic','A log expression names a credential or personal-data field.','Trace the value and redact sensitive fields before logging.'],
 ['PRIV-002','Privacy','Private key header in selected text','high','heuristic','A private key header appears in source.','Determine whether the key is real. Rotate exposed credentials and remove the material.'],
 ['AI-001','AI security','Privileged message built from request input','high','heuristic','A privileged message appears to use request data.','Keep privileged instructions fixed and pass untrusted data in a user message.'],
 ['AI-002','AI security','Broad agent permission configured','high','confirmed','Parsed settings enable broad tool approval, permission bypass or unrestricted filesystem sandbox access.','Require human approval for consequential tools and limit their permissions.'],
 ['MCP-001','MCP security','Shell configured as an MCP launcher','high','confirmed','A configured entry names a general-purpose shell as its launcher.','Use a reviewed executable with a fixed argument list.'],
 ['MCP-002','MCP security','Unpinned npm MCP launcher','medium','confirmed','A parsed npx launcher names a package without an exact version.','Review provenance and pin the package to an exact version.'],
 ['MCP-003','MCP security','Plain HTTP remote MCP endpoint','medium','confirmed','A configured non-loopback endpoint uses HTTP.','Use HTTPS and verify the identity of the remote service.'],
 ['MCP-004','MCP security','Literal credential-shaped environment entry','high','heuristic','A sensitive environment field contains a literal value.','Use a runtime reference or the client secret store. Rotate any exposed credential.'],
 ['DEP-001','Dependencies','Weak or missing lockfile integrity','medium','confirmed','An HTTPS archive lacks a recognized strong integrity digest.','Regenerate the lockfile from a trusted registry and review the change.'],
 ['DEP-002','Dependencies','Locked version matched an OSV record','review','confirmed','The package identity and locked version match the supplied advisory evidence.','Verify the advisory, installed version, affected paths and runtime reachability.'],
 ['PQC-001','Quantum inventory','Classical public-key algorithm reference','info','heuristic','A classical public-key algorithm appears in the selected source.','Record the purpose, owner, retention period and dependency on signatures or key exchange.'],
 ['PQC-002','Quantum inventory','Post-quantum algorithm reference','info','heuristic','A standardized post-quantum algorithm name appears in source.','Verify the deployed implementation, negotiated protocol and key management.']
];
const legacyMeta={"APP-001":["CWE-295","Cryptographic Failures","certificate verification disabled"],"APP-002":["CWE-319","Cryptographic Failures","android:usesCleartextTraffic=true"],"PRIV-001":["CWE-532","Cryptographic Failures","credential or personal-data name in logging expression"],"PRIV-002":["CWE-798","Identification and Authentication Failures","private key header"],"AI-001":["CWE-77","Injection","privileged message uses request input"],"AI-002":["CWE-250","Insecure Design","broad agent permission setting"],"MCP-001":["CWE-250","Insecure Design","general-purpose shell launcher"],"MCP-002":["CWE-829","Software and Data Integrity Failures","npm launcher without exact version"],"MCP-003":["CWE-319","Cryptographic Failures","non-loopback HTTP endpoint"],"MCP-004":["CWE-798","Identification and Authentication Failures","literal credential-shaped entry"],"DEP-001":["CWE-353","Software and Data Integrity Failures","weak or missing integrity digest"],"DEP-002":[null,"Vulnerable and Outdated Components","supplied advisory match"],"PQC-001":[null,null,"classical public-key identifier"],"PQC-002":[null,null,"standardized post-quantum identifier"]};
// Rule-specific false-positive boundaries are static, not source excerpts.
const falsePositiveNotes=Object.freeze({
 'DB-001':'Public collections may be intentionally readable. Collection names alone cannot prove all fields or drafts are public; test deployed access under an unauthenticated identity.',
 'DB-006':'A public contact form may intentionally permit anonymous creation; verify field schema, size, ownership where applicable and abuse controls.',
 'DB-007':'The selected product field may be a public preview or stored outside the exposed document. Trace the actual persisted schema, deployed policy and asset authorization.',
 'AUTH-006':'Mismatch-only checks depend on both operands and earlier guards. Missing settings do not always admit a caller; explicit missing-setting allow branches are a separate, stronger signal.',
 'PAY-001':'A database uniqueness constraint or idempotent fulfillment helper may exist outside the selected handler; verify atomic claim and order creation.',
 'PAY-003':'Amount normalization, stored expected prices or provider-specific units may be checked in an unselected helper; trace the trusted amount.',
 'PAY-004':'A trusted server-side currency check may be delegated to a helper or restricted provider configuration; verify it before fulfillment.',
 'PAY-005':'Guest checkout can be legitimate, but still requires binding to a server-owned order or session. Helpers or complex control flow may establish binding outside the recognized lexical guard. Missing authentication is not proof of guest checkout.',
 'PAY-006':'A read followed by separate writes is a review lead; transaction helpers, unique constraints or independent writes can change the risk. Verify the payment claim and entitlement boundary.'
});
export const rules=Object.freeze([...definitions.map(([id,category,title,severity,status,evidence,remediation])=>{
 const [cwe,owasp,evidenceTemplate]=legacyMeta[id];
 return Object.freeze({id,category,title,severity,status,evidence,remediation,cwe,owasp,evidenceTemplate,confidence:status==='confirmed'?'direct-observation':'context-required',impactStatus:'requires-verification'});
}),...expandedDefinitions].map(r=>Object.freeze({...r,severityBand:r.severity==='review'?'unknown':r.severity==='info'?'informational':r.severity,findingType:r.severity==='info'?'inventory':'review',mappingNote:r.owasp?'OWASP Top 10 2021 contextual mapping; verify applicability.':null,...(falsePositiveNotes[r.id]?{falsePositiveNotes:falsePositiveNotes[r.id]}:{})})));
export function rule(id){return rules.find(entry=>entry.id===id);}
export const LIMITS=Object.freeze({files:32,fileBytes:1048576,totalBytes:4194304,findings:160,dependencies:10000,sourceLineUnits:8192,sourceLines:50000});

// Local-only, owner-authorized project scans; public limits remain independent.
export const PROJECT_LIMITS=Object.freeze({files:256,entries:4096,depth:20,fileBytes:LIMITS.fileBytes,totalBytes:16*1024*1024,findings:LIMITS.findings});
