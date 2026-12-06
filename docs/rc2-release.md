# RC2 release review

Scope: 51 rules, 37 additional rules, additive report metadata, local inventory adapters and Markdown output, public-only hosted scanning and supplied-advisory matching, preserved local startup snapshots. All original rule IDs remain. The sanitized storefront fixture represents the seven classes reported during the external Claude test; it is not the owner's private portfolio. Neither those findings nor secure counterpart fixtures establish real deployed exploitability.

## Operational boundaries
- Self-hosted default stays off; the official production config enables PUBLIC_MCP and PUBLIC_SCAN. Public source only, no private project uploads or authenticated tenant isolation.
- 16 KiB request body, up to 8 files, 8 KiB/file and 12 KiB total source, 32 advisory records and 80 hosted findings. The request envelope can reduce usable source bytes. No archive extraction or arbitrary outbound calls.
- Per-IP/location approximate 60 units/minute; scan calls weigh six. Existing origin and protocol validation remain. Disable PUBLIC_SCAN to return to public reference tools without stopping all MCP access.
- No paid AI API or new hosting service. Provider free-tier limits apply.
- Existing independent GitHub checks and the 16 required main checks must pass. Use pull requests, not bypasses.

## Verification required
Run the core matrix, real Worker runtime, SDK clients, package preflight and independent Gitleaks, Semgrep, OSV and npm scans. Retain SBOMs and candidate tarball plus the exported website catalog. Review actual CI evidence for the exact commit. Test the new production tool through ChatGPT and Claude. A previous independent public HTTP runner received an unexplained Cloudflare 403; don't disable Cloudflare protection to force a pass. Native end-user desktop acceptance, a separate authenticated private-hosted design, range-aware non-npm matching, verified runtime crypto, Node.js security patch review and owner-controlled npm approval remain distinct gates.
