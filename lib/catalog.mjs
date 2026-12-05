const definitions = [
 ['APP-001','Application','TLS certificate verification bypass','high','heuristic','A verification override appears in source.','Restore certificate verification and test with a trusted CA.'],
 ['APP-002','Application','Android cleartext traffic setting','medium','heuristic','The manifest text contains a cleartext opt-in.','Inspect the merged release manifest and narrow any test exception.'],
 ['PRIV-001','Privacy','Sensitive value near a logging call','medium','heuristic','A log expression names a credential or personal-data field.','Trace the value and redact sensitive fields before logging.'],
 ['PRIV-002','Privacy','Private key header in selected text','high','heuristic','A private key header appears in source.','Determine whether the key is real. Rotate exposed credentials and remove the material.'],
 ['AI-001','AI security','Privileged message built from request input','high','heuristic','A privileged message appears to use request data.','Keep privileged instructions fixed and pass untrusted data in a user message.'],
 ['AI-002','AI security','Automatic tool approval enabled','high','confirmed','Parsed settings contain an explicit automatic approval or permissions bypass.','Require human approval for consequential tools and limit their permissions.'],
 ['MCP-001','MCP security','Shell configured as an MCP launcher','high','confirmed','A configured entry names a general-purpose shell as its launcher.','Use a reviewed executable with a fixed argument list.'],
 ['MCP-002','MCP security','Unpinned npm MCP launcher','medium','confirmed','A parsed npx launcher names a package without an exact version.','Review provenance and pin the package to an exact version.'],
 ['MCP-003','MCP security','Plain HTTP remote MCP endpoint','medium','confirmed','A configured non-loopback endpoint uses HTTP.','Use HTTPS and verify the identity of the remote service.'],
 ['MCP-004','MCP security','Literal credential-shaped environment entry','high','heuristic','A sensitive environment field contains a literal value.','Use a runtime reference or the client secret store. Rotate any exposed credential.'],
 ['DEP-001','Dependencies','Weak or missing lockfile integrity','medium','confirmed','An HTTPS archive lacks a recognized strong integrity digest.','Regenerate the lockfile from a trusted registry and review the change.'],
 ['DEP-002','Dependencies','Locked version matched an OSV record','review','confirmed','The package identity and locked version match the supplied advisory evidence.','Verify the advisory, installed version, affected paths and runtime reachability.'],
 ['PQC-001','Quantum inventory','Classical public-key algorithm reference','info','heuristic','A classical public-key algorithm appears in the selected source.','Record the purpose, owner, retention period and dependency on signatures or key exchange.'],
 ['PQC-002','Quantum inventory','Post-quantum algorithm reference','info','heuristic','A standardized post-quantum algorithm name appears in source.','Verify the deployed implementation, negotiated protocol and key management.']
];
export const rules=Object.freeze(definitions.map(([id,category,title,severity,status,evidence,remediation])=>Object.freeze({id,category,title,severity,status,evidence,remediation})));
export function rule(id){return rules.find(entry=>entry.id===id);}
export const LIMITS=Object.freeze({files:32,fileBytes:1048576,totalBytes:4194304,findings:160,dependencies:10000});
