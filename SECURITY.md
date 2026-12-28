# Security policy

Check the source version in [package.json](package.json) and the published version on [npm](https://www.npmjs.com/package/zazaguard). They can differ during a release. Report potential vulnerabilities through GitHub private vulnerability reporting if it is enabled. Otherwise use https://buildwithzaza.vercel.app to request a private channel before disclosing sensitive details. Include version, platform, affected operation and a redacted description. Keep credentials and private repositories out of issues. No bug bounty or response-time commitment is implied.

## Threat model
Reviewed material can contain malicious instructions, secrets, misleading filenames, links and resource-intensive input. The engine treats inputs as data. It never runs a reviewed project, installs its dependencies, fetches its URLs or offers a shell tool. Local MCP parameters cannot expand the owner's file selection. The hosted MCP has no private inspection tool, authentication or filesystem binding. Its separately enabled public-scan mode is only for public or synthetic inputs; caller classification is not proof of consent. Confidential projects must use local mode.

File reads are bounded, regular, explicit project-relative selections. The adapter rejects traversal, common credential files, symlinks, hardlinks, special devices, NUL bytes and invalid UTF-8. It checks opened file identity and enforces byte budgets during reads. Use a trusted project working copy and operating-system account. A process with equivalent local privileges that can replace parent directories or tamper with the Node runtime is outside this boundary. Native Windows reparse points and installed desktop clients require separate acceptance testing.

The installer writes only fixed project destinations. Exclusive per-client locks, non-overwriting hard links and content-hash receipts protect concurrent installer runs. Populated and edited configs require manual merges/removal. If setup is interrupted, first check for an active installer before clearing any stale lock. Re-run the same selection or uninstall before retrying a different selection.

The hosted endpoint checks exact HTTPS origin, validates modern header/body mirrors, bounds request size and requires a functioning rate-limit binding. Stdio limits frame size. The hosted request body is capped at 16 KiB; scans additionally cap count, per-file and combined source bytes, advisory record count and findings. Scan and advisory calls consume six units of the 60-unit IP/location quota. All submitted inputs are untrusted; credential-like content filters are incomplete and act only after transmission. No application storage or request-body logging is implemented. Cloudflare rate limits have provider-specific location semantics. No tenant isolation, authenticated private service or global distributed quota is claimed.

The optional network path is a CLI-only fixed HTTPS OSV lookup with explicit authorization, bounded requests and response bytes, a timeout and disabled redirects. No network scope is granted to scanned projects. Confidentiality also depends on underlying clients, OS permissions, dependencies, deploy credentials and provider logging.

## Release controls
Inspect the packed file list and checksum, review advisory data, test fresh installs and uninstalls and verify the intended publisher. Use least-privilege credentials. Push and pull request checks do not publish to npm. The separate manual release workflow can stage an archive for maintainer review. Publication requires npm approval with 2FA. Report limitations alongside platform support and avoid treating a successful sample as a security certification.

Version 0.2.0 batch planning is a metadata-only operation available under the existing public-scan feature flag. It validates bounded public path/size inputs and rejects common sensitive filenames; it does not access files, fetch URLs or verify consent. Raw byte estimates are not a guarantee of JSON transport size. Local optional OSV comparison remains explicitly selected and bounded, and does not grant MCP new filesystem access or outbound lookup.

0.2.1 planner estimates are not security boundaries or verified measurements. Raw size checks and the actual Worker request cap remain enforced. Native identity metadata is a static self-reported PNG/title/website, not evidence of authenticity or authorization.

## Baseline comparison safety

Treat supplied baselines, advisory caches and agent manifests as untrusted input. Accept a baseline for gating only from an owner-reviewed source. Restrict artifact and job-summary access. New-only comparisons do not replace a complete review. A changed scope, an expired handle, ambiguous repeated signals or incomplete coverage requires manual review. Keep all client trust prompts enabled.

## Connectivity reports

For Cloudflare 1010, include only the affected client, UTC time, status and Ray ID if available. Avoid private configuration and raw headers. Clients you control should identify themselves accurately. User-Agent is not an authorization mechanism. See [connection diagnostics](docs/connection-checks.md).
