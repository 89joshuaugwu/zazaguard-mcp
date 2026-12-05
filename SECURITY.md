# Security policy

The 0.1 line is a release candidate. Report potential vulnerabilities through GitHub private vulnerability reporting if it is enabled. Otherwise use https://buildwithzaza.vercel.app to request a private channel before disclosing sensitive details. Include version, platform, affected operation and a redacted description. Keep credentials and private repositories out of issues. No bug bounty or response-time commitment is implied.

## Threat model
Reviewed material can contain malicious instructions, secrets, misleading filenames, links and resource-intensive input. The engine treats inputs as data. It never runs a reviewed project, installs its dependencies, fetches its URLs or offers a shell tool. Local MCP parameters cannot expand the owner's file selection. The hosted MCP has no private inspection tool or filesystem binding.

File reads are bounded, regular, explicit project-relative selections. The adapter rejects traversal, common credential files, symlinks, hardlinks, special devices, NUL bytes and invalid UTF-8. It checks opened file identity and enforces byte budgets during reads. Use a trusted project working copy and operating-system account. A process with equivalent local privileges that can replace parent directories or tamper with the Node runtime is outside this boundary. Native Windows reparse points and installed desktop clients require separate acceptance testing.

The installer writes only fixed project destinations. Exclusive per-client locks, non-overwriting hard links and content-hash receipts protect concurrent installer runs. Populated and edited configs require manual merges/removal. If setup is interrupted, first check for an active installer before clearing any stale lock. Re-run the same selection or uninstall before retrying a different selection.

The hosted endpoint checks exact HTTPS origin, validates modern header/body mirrors, bounds request size and requires a functioning rate-limit binding. Stdio limits frame size. Cloudflare rate limits have provider-specific location semantics. No tenant isolation, authenticated private service or global distributed quota is claimed.

The optional network path is a CLI-only fixed HTTPS OSV lookup with explicit authorization, bounded requests and response bytes, a timeout and disabled redirects. No network scope is granted to scanned projects. Confidentiality also depends on underlying clients, OS permissions, dependencies, deploy credentials and provider logging.

## Release controls
Inspect the packed file list and checksum, review advisory data, test fresh installs and uninstalls and verify the intended publisher. Use least-privilege credentials. The supplied CI workflows test only. Report limitations alongside platform support and avoid treating a successful sample as a security certification.
