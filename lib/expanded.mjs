import {handlers,mask,grants,locator,inspectBusiness,correlateProducts} from './structural.mjs';
// Static patterns and evidence templates. Never return arbitrary source excerpts.
const entries = [
  {
    "id": "DB-001",
    "category": "Database security",
    "title": "Unconditional Firebase access rule",
    "severity": "high",
    "status": "heuristic",
    "evidence": "Literal true access predicate",
    "evidenceTemplate": "Literal true access predicate",
    "remediation": "Review collection intent; require identity, ownership and field constraints for protected data.",
    "cwe": "CWE-862",
    "owasp": "Broken Access Control",
    "confidence": "context-required",
    "impactStatus": "requires-verification",
    "limitations": "Text pattern, not a language parser or proof of runtime exploitability. Comments, strings and unselected controls may change interpretation."
  },
  {
    "id": "DB-002",
    "category": "Database security",
    "title": "Authenticated-only broad write rule",
    "severity": "medium",
    "status": "heuristic",
    "evidence": "Write rule checks only an authenticated principal",
    "evidenceTemplate": "Write rule checks only an authenticated principal",
    "remediation": "Check ownership, role and allowed fields; use emulator tests for other users.",
    "cwe": "CWE-862",
    "owasp": "Broken Access Control",
    "confidence": "context-required",
    "impactStatus": "requires-verification",
    "limitations": "Text pattern, not a language parser or proof of runtime exploitability. Comments, strings and unselected controls may change interpretation."
  },
  {
    "id": "DB-003",
    "category": "Database security",
    "title": "Public SQL policy with true predicate",
    "severity": "high",
    "status": "heuristic",
    "evidence": "Policy explicitly grants a true predicate to anon or PUBLIC",
    "evidenceTemplate": "Policy explicitly grants a true predicate to anon or PUBLIC",
    "remediation": "Review intended public data; enforce owner and tenant conditions for protected rows.",
    "cwe": "CWE-862",
    "owasp": "Broken Access Control",
    "confidence": "context-required",
    "impactStatus": "requires-verification",
    "target": "\\.sql$",
    "pattern": "\\bCREATE\\s+POLICY\\b[^;]{0,800}\\bTO\\s+(?:anon|PUBLIC)\\b[^;]{0,400}\\b(?:USING|WITH\\s+CHECK)\\s*\\(\\s*true\\s*\\)",
    "limitations": "Text pattern, not a language parser or proof of runtime exploitability. Comments, strings and unselected controls may change interpretation."
  },
  {
    "id": "DB-004",
    "category": "Database security",
    "title": "Row-level security explicitly disabled",
    "severity": "high",
    "status": "heuristic",
    "evidence": "ALTER TABLE disables row-level security",
    "evidenceTemplate": "ALTER TABLE disables row-level security",
    "remediation": "Enable RLS where exposed and test policies under every relevant role.",
    "cwe": "CWE-862",
    "owasp": "Broken Access Control",
    "confidence": "context-required",
    "impactStatus": "requires-verification",
    "target": "\\.sql$",
    "pattern": "\\bALTER\\s+TABLE\\b[^;]{0,200}\\bDISABLE\\s+ROW\\s+LEVEL\\s+SECURITY\\b",
    "limitations": "Text pattern, not a language parser or proof of runtime exploitability. Comments, strings and unselected controls may change interpretation."
  },
  {
    "id": "DB-005",
    "category": "Database security",
    "title": "Broad SQL grant to anonymous role",
    "severity": "medium",
    "status": "heuristic",
    "evidence": "GRANT ALL targets anon or PUBLIC",
    "evidenceTemplate": "GRANT ALL targets anon or PUBLIC",
    "remediation": "Review table privileges; grant only intended operations and enforce RLS.",
    "cwe": "CWE-732",
    "owasp": "Broken Access Control",
    "confidence": "context-required",
    "impactStatus": "requires-verification",
    "target": "\\.sql$",
    "pattern": "\\bGRANT\\s+ALL(?:\\s+PRIVILEGES)?\\s+ON\\b[^;]{0,350}\\bTO\\s+(?:anon|PUBLIC)\\b",
    "limitations": "Text pattern, not a language parser or proof of runtime exploitability. Comments, strings and unselected controls may change interpretation."
  },
  {
    "id": "DB-006",
    "category": "Database security",
    "title": "Unconditional Firebase message creation",
    "severity": "medium",
    "status": "heuristic",
    "evidence": "Message collection contains a literal true create predicate",
    "evidenceTemplate": "Message collection contains a literal true create predicate",
    "remediation": "Require validated fields and size limits; add appropriate abuse prevention.",
    "cwe": "CWE-20",
    "owasp": "Insecure Design",
    "confidence": "context-required",
    "impactStatus": "requires-verification",
    "limitations": "Text pattern, not a language parser or proof of runtime exploitability. Comments, strings and unselected controls may change interpretation."
  },
  {
    "id": "PAY-001",
    "category": "Payment security",
    "title": "Payment verification may lack idempotency",
    "severity": "high",
    "status": "heuristic",
    "evidence": "Verification and reference markers found; no local idempotency marker",
    "evidenceTemplate": "Verification and reference markers found; no local idempotency marker",
    "remediation": "Trace fulfillment and reference uniqueness across files; use an atomic unique order and bind it to the authorized buyer.",
    "cwe": "CWE-841",
    "owasp": "Insecure Design",
    "confidence": "context-required",
    "impactStatus": "requires-verification",
    "limitations": "Text pattern, not a language parser or proof of runtime exploitability. Comments, strings and unselected controls may change interpretation."
  },
  {
    "id": "PAY-002",
    "category": "Payment security",
    "title": "Webhook verification indicator missing",
    "severity": "high",
    "status": "heuristic",
    "evidence": "Payment webhook file has a handler but no local signature-verification indicator",
    "evidenceTemplate": "Payment webhook file has a handler but no local signature-verification indicator",
    "remediation": "Verify the provider signature against the raw body before parsing or fulfilling events; check middleware separately.",
    "cwe": "CWE-347",
    "owasp": "Cryptographic Failures",
    "confidence": "context-required",
    "impactStatus": "requires-verification",
    "target": "(?:paystack|stripe|flutterwave|payment)[\\s\\S]*webhook[\\s\\S]*\\.[cm]?[jt]sx?$",
    "pattern": "\\b(?:POST|handler|webhook)\\b",
    "unless": "\\b(?:verifySignature|constructEvent|createHmac|webhookSignature|verifyWebhook|verifyEvent|validateSignature|timingSafeEqual)\\b",
    "limitations": "Text pattern, not a language parser or proof of runtime exploitability. Comments, strings and unselected controls may change interpretation."
  },
  {
    "id": "PAY-003",
    "category": "Payment security",
    "title": "Payment amount comparison missing",
    "severity": "high",
    "status": "heuristic",
    "evidence": "Selected payment verification has no recognized comparison of amount fields",
    "evidenceTemplate": "Selected payment verification has no recognized comparison of amount fields",
    "remediation": "Compare the verified amount in minor units with the amount on the trusted order.",
    "cwe": "CWE-345",
    "owasp": "Insecure Design",
    "confidence": "context-required",
    "impactStatus": "requires-verification",
    "limitations": "Text pattern, not a language parser or proof of runtime exploitability. Comments, strings and unselected controls may change interpretation."
  },
  {
    "id": "AUTH-001",
    "category": "Authorization",
    "title": "Email-only administrative comparison",
    "severity": "medium",
    "status": "heuristic",
    "evidence": "Administrative email comparison without a local verified-identity or claims indicator",
    "evidenceTemplate": "Administrative email comparison without a local verified-identity or claims indicator",
    "remediation": "Check verified identity and server-side roles; avoid trusting an email string alone.",
    "cwe": "CWE-287",
    "owasp": "Identification and Authentication Failures",
    "confidence": "context-required",
    "impactStatus": "requires-verification",
    "target": "\\.(?:[cm]?[jt]sx?|rules)$",
    "pattern": "\\b(?:email|token\\.email)\\s*(?:===|==|!==|!=)\\s*(?:process\\.env\\.)?(?:[A-Z_]{0,64}ADMIN_EMAIL|adminEmail)\\b|\\b(?:[A-Z_]{0,64}ADMIN_EMAIL|adminEmail)\\s*(?:===|==|!==|!=)\\s*[\\w.]*email\\b|\\b(?:request\\.auth\\.token\\.email|token\\.email)\\s*(?:===|==|!==|!=)\\s*['\"][^'\"\\r\\n]{1,100}@[^'\"\\r\\n]{1,100}['\"]",
    "unless": "\\b(?:email_verified|emailVerified|customClaims|adminClaim|requireAdmin)\\b",
    "limitations": "Text pattern, not a language parser or proof of runtime exploitability. Comments, strings and unselected controls may change interpretation."
  },
  {
    "id": "AUTH-002",
    "category": "Authorization",
    "title": "JWT decoding without a local verification indicator",
    "severity": "high",
    "status": "heuristic",
    "evidence": "JWT decode call without a nearby verification marker",
    "evidenceTemplate": "JWT decode call without a nearby verification marker",
    "remediation": "Verify signature, expected algorithm, issuer, audience and expiration before trusting claims.",
    "cwe": "CWE-347",
    "owasp": "Identification and Authentication Failures",
    "confidence": "context-required",
    "impactStatus": "requires-verification",
    "target": "\\.[cm]?[jt]sx?$",
    "pattern": "\\b(?:jwt|jsonwebtoken)\\.decode\\s*\\(",
    "unless": "\\b(?:jwt|jsonwebtoken)\\.verify\\s*\\(|\\bjwtVerify\\s*\\(",
    "limitations": "Text pattern, not a language parser or proof of runtime exploitability. Comments, strings and unselected controls may change interpretation."
  },
  {
    "id": "AUTH-003",
    "category": "Authorization",
    "title": "Signature verification explicitly disabled",
    "severity": "high",
    "status": "heuristic",
    "evidence": "Verification option is set to false",
    "evidenceTemplate": "Verification option is set to false",
    "remediation": "Check whether this is production authentication; enforce signature verification.",
    "cwe": "CWE-347",
    "owasp": "Cryptographic Failures",
    "confidence": "context-required",
    "impactStatus": "requires-verification",
    "target": "\\.(?:[cm]?[jt]sx?|py)$",
    "pattern": "(?:[\"'](?:verifySignature|verify_signatures?)[\"']|\\b(?:verifySignature|verify_signatures?))\\s*[:=]\\s*(?:false|False)\\b",
    "limitations": "Text pattern, not a language parser or proof of runtime exploitability. Comments, strings and unselected controls may change interpretation."
  },
  {
    "id": "AUTH-004",
    "category": "Authorization",
    "title": "Insecure cookie option",
    "severity": "medium",
    "status": "heuristic",
    "evidence": "Cookie security attribute is explicitly false",
    "evidenceTemplate": "Cookie security attribute is explicitly false",
    "remediation": "For sensitive session cookies use Secure and HttpOnly; verify SameSite and production HTTPS.",
    "cwe": "CWE-614",
    "owasp": "Cryptographic Failures",
    "confidence": "context-required",
    "impactStatus": "requires-verification",
    "target": "\\.[cm]?[jt]sx?$",
    "pattern": "\\b(?:setCookie|cookies\\.set|res\\.cookie)\\s*\\([^\\n]{0,400}\\b(?:httpOnly|secure)\\s*:\\s*false\\b",
    "limitations": "Text pattern, not a language parser or proof of runtime exploitability. Comments, strings and unselected controls may change interpretation."
  },
  {
    "id": "AUTH-005",
    "category": "Authorization",
    "title": "Privileged flag copied from request data",
    "severity": "high",
    "status": "heuristic",
    "evidence": "Administrative flag assigned from body data",
    "evidenceTemplate": "Administrative flag assigned from body data",
    "remediation": "Derive authorization from verified server-side claims, not caller-controlled properties.",
    "cwe": "CWE-863",
    "owasp": "Broken Access Control",
    "confidence": "context-required",
    "impactStatus": "requires-verification",
    "target": "\\.[cm]?[jt]sx?$",
    "pattern": "\\b(?:isAdmin|admin|is_staff)\\s*:\\s*(?:req|request)\\.body\\.(?:isAdmin|admin|is_staff)\\b",
    "limitations": "Text pattern, not a language parser or proof of runtime exploitability. Comments, strings and unselected controls may change interpretation."
  },
  {
    "id": "ABUSE-001",
    "category": "Abuse prevention",
    "title": "Access-code verification lacks local rate-limit indicator",
    "severity": "medium",
    "status": "heuristic",
    "evidence": "Access-code verification route has no recognized limiter marker",
    "evidenceTemplate": "Access-code verification route has no recognized limiter marker",
    "remediation": "Check edge and middleware controls; enforce per-account/product and IP budgets with safe lockout behavior.",
    "cwe": "CWE-307",
    "owasp": "Identification and Authentication Failures",
    "confidence": "context-required",
    "impactStatus": "requires-verification",
    "target": "(?:product-access|access-code|access_code)[\\s\\S]*verify[\\s\\S]*\\.[cm]?[jt]sx?$",
    "pattern": "\\b(?:code|accessCode|access_code|codeHash)\\b",
    "unless": "\\b(?:rateLimit|rateLimiter|throttle|checkRateLimit|attemptLimit|consumeQuota|RATE_LIMITER|limiter)\\b",
    "limitations": "Text pattern, not a language parser or proof of runtime exploitability. Comments, strings and unselected controls may change interpretation."
  },
  {
    "id": "ABUSE-002",
    "category": "Abuse prevention",
    "title": "Access-code hash compared using ordinary equality",
    "severity": "medium",
    "status": "heuristic",
    "evidence": "Hash-like access-code values compared with ordinary equality",
    "evidenceTemplate": "Hash-like access-code values compared with ordinary equality",
    "remediation": "Consider constant-time comparison of fixed-length digests and rate limiting; confirm practical exploitability.",
    "cwe": "CWE-208",
    "owasp": "Cryptographic Failures",
    "confidence": "context-required",
    "impactStatus": "requires-verification",
    "limitations": "Text pattern, not a language parser or proof of runtime exploitability. Comments, strings and unselected controls may change interpretation."
  },
  {
    "id": "ABUSE-003",
    "category": "Abuse prevention",
    "title": "Public contact handler lacks local validation indicator",
    "severity": "medium",
    "status": "heuristic",
    "evidence": "Contact/message route parses JSON without recognized validation or abuse markers",
    "evidenceTemplate": "Contact/message route parses JSON without recognized validation or abuse markers",
    "remediation": "Enforce a schema, bounded size, and abuse controls; inspect middleware and database rules.",
    "cwe": "CWE-20",
    "owasp": "Insecure Design",
    "confidence": "context-required",
    "impactStatus": "requires-verification",
    "target": "(?:contact|messages)[\\s\\S]*route\\.[cm]?[jt]sx?$",
    "pattern": "\\b(?:req|request)\\.json\\s*\\(",
    "unless": "\\b(?:safeParse|schema\\.parse|validate|rateLimit|turnstile|honeypot|appCheck|zod)\\b",
    "limitations": "Text pattern, not a language parser or proof of runtime exploitability. Comments, strings and unselected controls may change interpretation."
  },
  {
    "id": "UPL-001",
    "category": "Upload security",
    "title": "Client-supplied Cloudinary upload preset",
    "severity": "medium",
    "status": "heuristic",
    "evidence": "Upload preset passed to an upload request",
    "evidenceTemplate": "Upload preset passed to an upload request",
    "remediation": "An unsigned preset may be intended. Verify allowed formats, max size, folder and abuse controls in the provider.",
    "cwe": "CWE-434",
    "owasp": "Insecure Design",
    "confidence": "context-required",
    "impactStatus": "requires-verification",
    "target": "\\.[cm]?[jt]sx?$",
    "pattern": "\\b(?:append|set)\\s*\\(\\s*['\"]upload_preset['\"]\\s*,|\\bupload_preset\\s*:",
    "limitations": "Text pattern, not a language parser or proof of runtime exploitability. Comments, strings and unselected controls may change interpretation."
  },
  {
    "id": "UPL-002",
    "category": "Upload security",
    "title": "Unsigned upload configuration without restriction markers",
    "severity": "medium",
    "status": "heuristic",
    "evidence": "Unsigned upload is enabled and no local restriction marker was found",
    "evidenceTemplate": "Unsigned upload is enabled and no local restriction marker was found",
    "remediation": "Inspect provider preset limits and signed upload alternative; do not infer public exploitability.",
    "cwe": "CWE-434",
    "owasp": "Insecure Design",
    "confidence": "context-required",
    "impactStatus": "requires-verification",
    "target": "(?:upload|cloudinary)[\\s\\S]*\\.(?:[cm]?[jt]sx?|json)$",
    "pattern": "[\"']?\\bunsigned\\b[\"']?\\s*:\\s*true\\b",
    "unless": "\\b(?:allowed_formats|max_file_size|allowedFormats|maxFileSize)\\b",
    "limitations": "Text pattern, not a language parser or proof of runtime exploitability. Comments, strings and unselected controls may change interpretation."
  },
  {
    "id": "UPL-003",
    "category": "Upload security",
    "title": "Original upload name used in filesystem path",
    "severity": "high",
    "status": "heuristic",
    "evidence": "Original filename passed to a filesystem path builder",
    "evidenceTemplate": "Original filename passed to a filesystem path builder",
    "remediation": "Generate a safe server-side name and enforce the final destination inside the upload root.",
    "cwe": "CWE-22",
    "owasp": "Broken Access Control",
    "confidence": "context-required",
    "impactStatus": "requires-verification",
    "target": "\\.[cm]?[jt]sx?$",
    "pattern": "\\bpath\\.(?:join|resolve)\\s*\\([^\\n]{0,160}\\b(?:req|request)\\.file\\.originalname\\b",
    "limitations": "Text pattern, not a language parser or proof of runtime exploitability. Comments, strings and unselected controls may change interpretation."
  },
  {
    "id": "WEB-001",
    "category": "Web security",
    "title": "Next.js config has no local security header declaration",
    "severity": "low",
    "status": "heuristic",
    "evidence": "Selected Next.js configuration lacks recognized header settings",
    "evidenceTemplate": "Selected Next.js configuration lacks recognized header settings",
    "remediation": "Check Vercel/reverse proxy and other configuration; verify actual response headers before claiming exposure.",
    "cwe": "CWE-693",
    "owasp": "Security Misconfiguration",
    "confidence": "context-required",
    "impactStatus": "requires-verification",
    "target": "(?:^|/)next\\.config\\.[cm]?[jt]s$",
    "pattern": "[\\s\\S]",
    "unless": "\\bheaders\\s*(?:\\(|:)|Content-Security-Policy|X-Content-Type-Options",
    "limitations": "Text pattern, not a language parser or proof of runtime exploitability. Comments, strings and unselected controls may change interpretation."
  },
  {
    "id": "WEB-002",
    "category": "Web security",
    "title": "Wildcard cross-origin access setting",
    "severity": "medium",
    "status": "heuristic",
    "evidence": "A literal wildcard CORS origin is configured",
    "evidenceTemplate": "A literal wildcard CORS origin is configured",
    "remediation": "Check whether content is public; restrict allowed origins for sensitive resources and verify actual headers.",
    "cwe": "CWE-942",
    "owasp": "Security Misconfiguration",
    "confidence": "context-required",
    "impactStatus": "requires-verification",
    "target": "\\.(?:[cm]?[jt]sx?|json)$",
    "pattern": "['\"]?Access-Control-Allow-Origin['\"]?\\s*[:,]\\s*['\"]\\*['\"]|\\borigin\\s*:\\s*['\"]\\*['\"]",
    "limitations": "Text pattern, not a language parser or proof of runtime exploitability. Comments, strings and unselected controls may change interpretation."
  },
  {
    "id": "WEB-003",
    "category": "Web security",
    "title": "Raw HTML rendering sink",
    "severity": "medium",
    "status": "heuristic",
    "evidence": "Raw HTML rendering API is used",
    "evidenceTemplate": "Raw HTML rendering API is used",
    "remediation": "Trace data provenance and sanitize untrusted HTML with an appropriate library.",
    "cwe": "CWE-79",
    "owasp": "Injection",
    "confidence": "context-required",
    "impactStatus": "requires-verification",
    "target": "\\.[cm]?[jt]sx?$",
    "pattern": "\\bdangerouslySetInnerHTML\\s*=",
    "limitations": "Text pattern, not a language parser or proof of runtime exploitability. Comments, strings and unselected controls may change interpretation."
  },
  {
    "id": "WEB-004",
    "category": "Web security",
    "title": "Request input passed to redirect",
    "severity": "medium",
    "status": "heuristic",
    "evidence": "Redirect sink directly receives query or body input",
    "evidenceTemplate": "Redirect sink directly receives query or body input",
    "remediation": "Use a same-origin relative destination or explicit allowlist and test external redirects.",
    "cwe": "CWE-601",
    "owasp": "Broken Access Control",
    "confidence": "context-required",
    "impactStatus": "requires-verification",
    "target": "\\.[cm]?[jt]sx?$",
    "pattern": "\\b(?:redirect|res\\.redirect|NextResponse\\.redirect)\\s*\\(\\s*(?:req|request)\\.(?:query|body)\\.[a-zA-Z_]\\w*",
    "limitations": "Text pattern, not a language parser or proof of runtime exploitability. Comments, strings and unselected controls may change interpretation."
  },
  {
    "id": "WEB-005",
    "category": "Web security",
    "title": "Request input passed to dynamic evaluation",
    "severity": "high",
    "status": "heuristic",
    "evidence": "Dynamic evaluation receives request input directly",
    "evidenceTemplate": "Dynamic evaluation receives request input directly",
    "remediation": "Remove dynamic evaluation; parse bounded structured data instead.",
    "cwe": "CWE-95",
    "owasp": "Injection",
    "confidence": "context-required",
    "impactStatus": "requires-verification",
    "target": "\\.[cm]?[jt]sx?$",
    "pattern": "\\beval\\s*\\(\\s*(?:req|request)\\.(?:body|query)(?:\\.[a-zA-Z_]\\w*)?",
    "limitations": "Text pattern, not a language parser or proof of runtime exploitability. Comments, strings and unselected controls may change interpretation."
  },
  {
    "id": "WEB-006",
    "category": "Web security",
    "title": "Request input passed to command execution sink",
    "severity": "high",
    "status": "heuristic",
    "evidence": "Shell execution function directly receives request data",
    "evidenceTemplate": "Shell execution function directly receives request data",
    "remediation": "Avoid shell execution; use fixed executable and allowlisted arguments when required.",
    "cwe": "CWE-78",
    "owasp": "Injection",
    "confidence": "context-required",
    "impactStatus": "requires-verification",
    "target": "\\.[cm]?[jt]sx?$",
    "pattern": "\\b(?:exec|execSync|child_process\\.exec)\\s*\\(\\s*(?:req|request)\\.(?:body|query)(?:\\.[a-zA-Z_]\\w*)?",
    "limitations": "Text pattern, not a language parser or proof of runtime exploitability. Comments, strings and unselected controls may change interpretation."
  },
  {
    "id": "SEC-001",
    "category": "Privacy",
    "title": "Secret-shaped public environment variable",
    "severity": "high",
    "status": "heuristic",
    "evidence": "A public environment variable name indicates a private credential",
    "evidenceTemplate": "A public environment variable name indicates a private credential",
    "remediation": "Verify whether the value is secret; move private credentials to server-only environment and rotate exposed values.",
    "cwe": "CWE-200",
    "owasp": "Cryptographic Failures",
    "confidence": "context-required",
    "impactStatus": "requires-verification",
    "target": "\\.(?:[cm]?[jt]sx?|json)$",
    "pattern": "\\bNEXT_PUBLIC_[A-Z0-9_]*(?:SECRET|PRIVATE_KEY|SERVICE_ROLE|ADMIN_SDK|ACCESS_TOKEN|PASSWORD)[A-Z0-9_]*\\b",
    "limitations": "Text pattern, not a language parser or proof of runtime exploitability. Comments, strings and unselected controls may change interpretation."
  },
  {
    "id": "SEC-002",
    "category": "Privacy",
    "title": "Credential-shaped literal in source",
    "severity": "high",
    "status": "heuristic",
    "evidence": "Credential-named assignment contains a literal string",
    "evidenceTemplate": "Credential-named assignment contains a literal string",
    "remediation": "Determine if the value is a real credential; rotate and move secrets out of source.",
    "cwe": "CWE-798",
    "owasp": "Identification and Authentication Failures",
    "confidence": "context-required",
    "impactStatus": "requires-verification",
    "target": "\\.(?:[cm]?[jt]sx?|py)$",
    "pattern": "\\b(?:apiKey|api_key|clientSecret|client_secret|password|accessToken)\\s*[:=]\\s*['\"][^'\"\\r\\n]{8,160}['\"]",
    "limitations": "Text pattern, not a language parser or proof of runtime exploitability. Comments, strings and unselected controls may change interpretation."
  },
  {
    "id": "MOB-001",
    "category": "Application",
    "title": "Android backup opt-in",
    "severity": "low",
    "status": "heuristic",
    "evidence": "Manifest explicitly enables backup",
    "evidenceTemplate": "Manifest explicitly enables backup",
    "remediation": "Review backup exclusions and storage of secrets; inspect the merged release manifest.",
    "cwe": "CWE-200",
    "owasp": "Security Misconfiguration",
    "confidence": "context-required",
    "impactStatus": "requires-verification",
    "target": "AndroidManifest\\.xml$",
    "pattern": "android:allowBackup\\s*=\\s*['\"]true['\"]",
    "limitations": "Text pattern, not a language parser or proof of runtime exploitability. Comments, strings and unselected controls may change interpretation."
  },
  {
    "id": "MOB-002",
    "category": "Application",
    "title": "Exported Android component with no local permission attribute",
    "severity": "medium",
    "status": "heuristic",
    "evidence": "Exported component opening tag lacks a permission attribute",
    "evidenceTemplate": "Exported component opening tag lacks a permission attribute",
    "remediation": "Review intended exposure, inherited permissions, caller checks and merged manifest.",
    "cwe": "CWE-926",
    "owasp": "Broken Access Control",
    "confidence": "context-required",
    "impactStatus": "requires-verification",
    "target": "AndroidManifest\\.xml$",
    "pattern": "<(?:activity|service|receiver|provider)\\b(?=[^>]{0,1000}android:exported\\s*=\\s*['\"]true['\"])(?![^>]{0,1000}android:(?:permission|readPermission|writePermission)\\s*=)[^>]{0,1000}>",
    "limitations": "Text pattern, not a language parser or proof of runtime exploitability. Comments, strings and unselected controls may change interpretation."
  },
  {
    "id": "PQC-003",
    "category": "Quantum inventory",
    "title": "Legacy hash algorithm reference",
    "severity": "info",
    "status": "heuristic",
    "evidence": "MD5 or SHA-1 identifier observed",
    "evidenceTemplate": "MD5 or SHA-1 identifier observed",
    "remediation": "Identify use; replace where collision resistance or password protection is required. Inventory alone is not a quantum vulnerability.",
    "cwe": "CWE-327",
    "owasp": "Cryptographic Failures",
    "confidence": "context-required",
    "impactStatus": "requires-verification",
    "target": "\\.(?:[cm]?[jt]sx?|py|rs|go|java|kt|swift|php|rb|dart)$",
    "pattern": "\\b(?:createHash|hashlib\\.)\\s*\\(?\\s*['\"]?(?:md5|sha1|sha-1)\\b",
    "limitations": "Text pattern, not a language parser or proof of runtime exploitability. Comments, strings and unselected controls may change interpretation."
  },
  {
    "id": "PQC-004",
    "category": "Quantum inventory",
    "title": "Electronic codebook mode reference",
    "severity": "medium",
    "status": "heuristic",
    "evidence": "Cipher algorithm explicitly names ECB mode",
    "evidenceTemplate": "Cipher algorithm explicitly names ECB mode",
    "remediation": "Confirm data use and select a reviewed authenticated encryption mode where appropriate.",
    "cwe": "CWE-327",
    "owasp": "Cryptographic Failures",
    "confidence": "context-required",
    "impactStatus": "requires-verification",
    "target": "\\.(?:[cm]?[jt]sx?|py|rs|go|java|kt|swift|php|rb|dart)$",
    "pattern": "\\b(?:AES[/_-](?:\\d{3}[/_-])?ECB|AES(?:128|192|256)[_-]ECB)\\b",
    "limitations": "Text pattern, not a language parser or proof of runtime exploitability. Comments, strings and unselected controls may change interpretation."
  },
  {
    "id": "AI-003",
    "category": "AI security",
    "title": "Explicit agent permission-bypass flag",
    "severity": "high",
    "status": "heuristic",
    "evidence": "A recognized agent permission bypass is enabled",
    "evidenceTemplate": "A recognized agent permission bypass is enabled",
    "remediation": "Review agent trust settings; require approvals and narrow permissions.",
    "cwe": "CWE-250",
    "owasp": "Insecure Design",
    "confidence": "context-required",
    "impactStatus": "requires-verification",
    "target": "\\.(?:json|toml|[cm]?[jt]sx?)$",
    "pattern": "[\"']?\\b(?:dangerouslySkipPermissions|dangerously_skip_permissions)\\b[\"']?\\s*[:=]\\s*true\\b",
    "limitations": "Text pattern, not a language parser or proof of runtime exploitability. Comments, strings and unselected controls may change interpretation."
  }
];
const extra = [
  {
    "id": "DB-007",
    "category": "Database security",
    "title": "Public product rule and download-field correlation",
    "severity": "high",
    "status": "heuristic",
    "evidence": "Unconditional product access rule and download URL field observed in selected files",
    "evidenceTemplate": "Unconditional product access rule and download URL field observed in selected files",
    "remediation": "Check whether the field is included in publicly readable documents; keep paid fulfillment URLs server-only.",
    "cwe": "CWE-862",
    "owasp": "Broken Access Control",
    "confidence": "context-required",
    "impactStatus": "requires-verification"
  },
  {
    "id": "DEP-003",
    "category": "Dependencies",
    "title": "Install lifecycle script declared",
    "severity": "medium",
    "status": "confirmed",
    "evidence": "Manifest or lockfile indicates install-time scripts",
    "evidenceTemplate": "Manifest or lockfile indicates install-time scripts",
    "remediation": "Review the script and provenance; use ignore-scripts where compatible.",
    "cwe": "CWE-829",
    "owasp": "Software and Data Integrity Failures",
    "confidence": "direct-observation",
    "impactStatus": "requires-verification"
  },
  {
    "id": "DEP-004",
    "category": "Dependencies",
    "title": "Non-HTTPS package resolution",
    "severity": "medium",
    "status": "confirmed",
    "evidence": "Resolved package archive uses plain HTTP",
    "evidenceTemplate": "Resolved package archive uses plain HTTP",
    "remediation": "Use an authenticated HTTPS registry and review lockfile integrity.",
    "cwe": "CWE-319",
    "owasp": "Cryptographic Failures",
    "confidence": "direct-observation",
    "impactStatus": "requires-verification"
  },
  {
    "id": "DEP-005",
    "category": "Dependencies",
    "title": "Git dependency without exact commit reference",
    "severity": "medium",
    "status": "heuristic",
    "evidence": "Git dependency string lacks a full commit hash suffix",
    "evidenceTemplate": "Git dependency string lacks a full commit hash suffix",
    "remediation": "Pin a reviewed immutable commit or registry release; verify provenance.",
    "cwe": "CWE-829",
    "owasp": "Software and Data Integrity Failures",
    "confidence": "context-required",
    "impactStatus": "requires-verification"
  },
  {
    "id": "PAY-004",
    "category": "Payment security",
    "title": "Payment currency comparison missing",
    "severity": "high",
    "status": "heuristic",
    "evidence": "Selected verification has no recognized currency comparison",
    "evidenceTemplate": "Selected verification has no recognized currency comparison",
    "cwe": "CWE-345",
    "remediation": "Compare provider and trusted order currencies before granting access.",
    "owasp": "Insecure Design",
    "confidence": "context-required",
    "impactStatus": "requires-verification",
    "limitations": "Bounded lexical evidence. Trace helpers, actual control flow and trusted data sources before confirming impact."
  },
  {
    "id": "PAY-005",
    "category": "Payment security",
    "title": "Payment buyer binding missing",
    "severity": "high",
    "status": "heuristic",
    "evidence": "Selected verification has no recognized comparison of buyer identifiers",
    "evidenceTemplate": "Selected verification has no recognized comparison of buyer identifiers",
    "cwe": "CWE-863",
    "remediation": "Bind the verified customer to the authenticated buyer or stored order owner.",
    "owasp": "Insecure Design",
    "confidence": "context-required",
    "impactStatus": "requires-verification",
    "limitations": "Bounded lexical evidence. Trace helpers, actual control flow and trusted data sources before confirming impact."
  },
  {
    "id": "PAY-006",
    "category": "Payment security",
    "title": "Payment state read before a separate grant write",
    "severity": "high",
    "status": "heuristic",
    "evidence": "A state read precedes a fulfillment or grant write without a recognized atomic write",
    "evidenceTemplate": "A state read precedes a fulfillment or grant write without a recognized atomic write",
    "cwe": "CWE-362",
    "remediation": "Commit the payment claim and entitlement atomically using a unique provider reference.",
    "owasp": "Insecure Design",
    "confidence": "context-required",
    "impactStatus": "requires-verification",
    "limitations": "Bounded lexical evidence. Trace helpers, actual control flow and trusted data sources before confirming impact."
  },
  {
    "id": "AUTH-006",
    "category": "Authorization",
    "title": "Administrative check may fail open",
    "severity": "high",
    "status": "heuristic",
    "evidence": "A missing administrative setting can bypass the selected authorization check",
    "evidenceTemplate": "A missing administrative setting can bypass the selected authorization check",
    "cwe": "CWE-862",
    "remediation": "Deny access when trusted administrative configuration is absent and verify the caller role.",
    "owasp": "Broken Access Control",
    "confidence": "context-required",
    "impactStatus": "requires-verification",
    "limitations": "Bounded lexical evidence. Trace helpers, actual control flow and trusted data sources before confirming impact."
  }
];
export const expandedDefinitions=Object.freeze([...entries.map(({target,pattern,unless,...rule})=>Object.freeze(rule)),...extra.map(Object.freeze)]);
const compiled=entries.filter(e=>e.pattern).map(e=>({id:e.id,target:new RegExp(e.target,'i'),pattern:new RegExp(e.pattern,'i'),unless:e.unless?new RegExp(e.unless,'i'):null}));
export function inspectExpanded(name,text,emit,skip){
 const at=locator(text);
 // The shared bounded collector handles overflow. An early, noisy rule must
 // never stop unrelated checks from emitting higher-priority evidence.
 function addAt(id,index,detail={}){
  const {location,...position}=at(index);
  // Keep the read coordinate, not source text or internal offsets.
  if(Number.isInteger(detail.stateReadOffset)){const {stateReadOffset,...rest}=detail;detail={...rest,stateRead:at(stateReadOffset)};}
  if(id==='AUTH-001'||id==='AUTH-006'){
   const browser=/^\s*['"]use client['"]\s*;?/.test(text)&&!/\/api\//.test('/'+name);
   detail={...detail,context:browser?'Client UI gate. Verify enforcement on the server.':detail.context??(id==='AUTH-001'?'Email comparison. Verify trusted email_verified or role enforcement.':'Admin gate depends on identity and deployment configuration.'),...(browser?{severity:'low',severityBand:'low',potentialSeverity:id==='AUTH-006'?'high':'medium'}:{})};
  }
  if(id==='ABUSE-002')detail={...detail,severity:'low',severityBand:'low',context:'Ordinary digest equality observed. Remote timing impact requires verification.'};
  if(id==='PAY-005'||id==='PAY-004')detail={...detail,context:detail.context??(id==='PAY-005'?'Verify server-owned order or session binding, including guest checkout.':'Verify currency against the trusted checkout and enabled provider currencies.')};
  emit(id,location,{...position,...detail});
 }
 let sourceWithStrings=null;
 if(/(?:^|\/)(?:firestore|storage)\.rules$/i.test(name)){
  sourceWithStrings=mask(text,true);
  text=mask(text);
  for(const g of grants(text)){
   const detail={verbs:g.verbs,...(g.collection?{collection:g.collection}:{})};
   if(g.open&&g.verbs.every(v=>['get','list','read'].includes(v))&&['profile','projects','testimonials'].includes(g.collection))Object.assign(detail,{severity:'medium',severityBand:'medium',potentialSeverity:'high',context:'Public content candidate by collection name only. Confirm every exposed field is intended for anonymous readers, including drafts and download URLs; potential impact remains high if sensitive.'});
   if(g.open&&g.verbs.every(v=>v==='create'))Object.assign(detail,{severity:'medium',severityBand:'medium',context:'Anonymous creation. Review write schema and quotas.'});
   if(g.open)addAt('DB-001',g.index,detail);
   else if(g.verbs.some(v=>['write','create','update','delete'].includes(v)))addAt('DB-002',g.index,detail);
   if(g.open&&g.collection==='messages'&&g.verbs.some(v=>v==='create'||v==='write')&&/firestore\.rules$/i.test(name))addAt('DB-006',g.index,detail);
  }
 }
 const script=/\.[cm]?[jt]sx?$/i.test(name);
 const code=script?mask(text):text;
 const clean=script?mask(text,true):text;
 for(const e of compiled){
  if(!e.target.test(name))continue;
  if(script&&['AUTH-002','PAY-002','ABUSE-001','ABUSE-003'].includes(e.id)){
   for(const [offset,body] of handlers(code)){
    if(e.id==='AUTH-002'){
     const verified=new Set();
     const events=/\b(?:(?:jwt|jsonwebtoken)\.(decode|verify)|jwtVerify)\s*\(\s*(?:([\w$.]{1,128})\s*(?=[,)])|)/g;
     for(const m of body.matchAll(events)){
      if(m[1]==='decode'){
       if(!m[2]||!verified.has(m[2]))addAt(e.id,offset+m.index);
      }else if(m[2])verified.add(m[2]);
     }
     continue;
    }
    const m=e.pattern.exec(body);
    if(!m)continue;
    const control=new RegExp('(?:'+e.unless.source+')\\s*\\(','i');
    if(!control.test(body))addAt(e.id,offset+m.index);
   }
   continue;
  }
  const input=e.id==='AUTH-001'&&sourceWithStrings!==null?sourceWithStrings:
   script&&['AUTH-001','AUTH-003','AUTH-004','AUTH-005','WEB-004','WEB-005','WEB-006'].includes(e.id)?clean:
   script&&e.unless?clean:text;
  if(e.id!=='AUTH-001'&&e.unless?.test(input))continue;
  for(const m of input.matchAll(new RegExp(e.pattern,'gi'))){
   if(script&&['AUTH-001','WEB-004','WEB-005','WEB-006'].includes(e.id)&&code[m.index]===' ')continue;
   if(e.id==='AUTH-001'){
    const start=Math.max(0,m.index-240,input.lastIndexOf(';',m.index)+1);
    const decision=mask(input.slice(start,m.index));
    if(/\b(?:email_verified|emailVerified)\s*(?:===?\s*true\s*)?&&\s*(?:[\w.]+\.)?$/.test(decision))continue;
   }
   addAt(e.id,m.index);
   if(e.unless&&e.id!=='AUTH-001')break;
  }
 }
 inspectBusiness(name,text,addAt,skip);
 if(name.split('/').at(-1)==='package.json'){
  let p;try{p=JSON.parse(text);}catch{skip('Invalid package manifest JSON.');return;}
  if(!p||typeof p!=='object'||Array.isArray(p)){skip('Expected package manifest object.');return;}
  const scripts=p.scripts;
  if(scripts&&typeof scripts==='object'&&['preinstall','install','postinstall','prepare'].some(k=>typeof scripts[k]==='string'&&scripts[k].trim()))emit('DEP-003','package scripts');
  for(const group of ['dependencies','devDependencies','optionalDependencies']){
   if(p[group]&&typeof p[group]==='object'&&Object.values(p[group]).some(v=>typeof v==='string'&&/^(?:git\+|git:|github:|https?:\/\/[^\s]+\.git)/i.test(v)&&!/#(?:[0-9a-f]{40}|[0-9a-f]{64})$/i.test(v)))emit('DEP-005',group);
  }
 }
}
export const correlate=correlateProducts;
