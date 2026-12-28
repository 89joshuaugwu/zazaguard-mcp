# Release notes

## 0.3.1

- Added opt-in hosted connection checks for both MCP handshakes, hosted tool separation and a built-in example. Distinguish Cloudflare error 1010, plain 403, rate limits and protocol failures.
- Added a Python client with descriptive identification and a separate, optional Node release comparison. Default scans and diagnostics remain offline.
- Flagged disabled, mismatched and incomplete local launchers. Clarified managed connector testing and how to verify public npm bytes after approval. No new hosted tools, runtime dependencies or changes to detection rules.

## 0.3.0

- Fixed misplaced CLI flags, masked local control checks, payment receiver and denial checks, repeated logging locations, URL-fragment false positives, Markdown coordinates and advisory summaries.
- Added root .env* ignore support, Vercel header evidence, targeted launcher diagnostics and native Copilot workspace configuration output.
- Added offline baselines, strict verification, change comparisons, SARIF, local summary pages, finding retrieval and time-limited in-process review handles.
- Added explicit agent asset inspection, dated advisory bundles, dependency relationship hints and fix boundaries. No runtime packages or new hosted tools.
- The scanning logic is unchanged from 0.3.0-rc.1. See [verification guidance](docs/verification.md) for the review workflow and limitations.

## 0.2.2

- Rank findings before enforcing the existing 160 local and 80 public result caps. Include per-rule and per-severity omission counts. Share one selection across project batches and correlation.
- Keep every retained test credential location in compact directory groups. Report partial results prominently in Markdown and support opt-in `--strict` CI exits.
- Reconcile supplied advisory checks with scan coverage. Keep failed, incomplete and omitted checks visible.
- Accept CRLF/LF local file lists and a conservative root ignore wildcard with a matching .gitkeep exception. Return actionable, redacted selection errors through MCP.
- Keep 55 rules, the existing local and hosted tool sets, offline defaults, owner-controlled scope and zero runtime dependencies. No additional network requests.

## 0.2.1 (stable source promotion; verify registry and deployment separately)

- Advertise official MCP title, website and bounded embedded PNG icon for clients supporting native metadata; no external fetch or app branding mutation.
- Group payment verification review threads at identical coordinates while preserving each rule, context and severity; deduplicate compact location coordinates; improve Markdown and correct project scope wording.
- Make guest context and buyer-binding recognition more conservative; keep high potential impact and independent amount, currency, idempotency and atomic-write checks.
- Add optional measured JSON string bytes and serialized request-size estimates with metadata reserve to hosted and offline planning. Keep raw limits and actual transport limits unchanged.
- Independent review preserves distinct payment verification windows, strengthens lexical denial and guest-marker recognition, fixes planner correlation hints, and retains occurrence-specific potential impact and state-read locations in reports.
- Maintain 55 rule IDs, seven enabled hosted tools, zero runtime dependencies and full report compatibility. The reviewed RC1 passed 241 core tests, all 17 CI jobs, and Windows owner CLI acceptance with seven observations grouped into two review threads. Stable promotion changes version and release documentation only. Exact stable archive, registry, live hosted MCP and real-client acceptance must be verified separately; actual logo rendering remains client-dependent.

## 0.2.0 (stable source promotion; registry and deployment verified separately)

- Add contextual authorization/payment review, explicit potential impact and rule-specific false-positive guidance while preserving high-risk observations.
- Group related message grants, product evidence and payment writes in compact reports without dropping original full-mode findings; improve Markdown evidence and hosted coverage reporting.
- Add metadata-only hosted batch suggestions behind the existing public-scan gate, plus local planning without network. Keep original transport, source and quota limits.
- Add current-project CLI alias and optional bounded offline matching with supplied OSV records; retain strict local authorization and separate advisory coverage.
- Keep 55 rule IDs and zero runtime dependencies. Independent review corrected eight missed regression cases. The reviewed RC1 had 222 passing core tests and passed Windows owner acceptance with Claude Code, Codex and Antigravity. Stable promotion changes version and release documentation only; rerun all release checks on the exact stable archive. Verify publication and live hosted behavior separately.

## 0.1.0 (production release)

- Promote the reviewed RC4 implementation to the first stable package version; no detection or filesystem logic changes for this promotion.
- Retain the npm dual-use declaration, bounded local project tools, compact and full reports, and explicit-only agent configuration handling.
- RC4 real-client scanning was exercised on Windows with Claude Code and Antigravity; the Codex RC4 manual run remains deferred due to the owner's usage limit. Publication and deployment must be verified separately for the stable version.

## 0.1.0-rc.4 (development candidate)

- Group repeated product evidence by policy grant, field and assessment. Preserve distinct findings and locations.
- Report contextual severity, omitted configurations, incomplete checks and evidence limits.
- Verify directory identity during bounded project discovery on Linux, Windows and macOS.

## 0.1.0-rc.3 (development candidate)

- Owner-opt-in local project discovery and fresh scanning through MCP and CLI; bounded batches and cross-batch correlation.
- Separate local/hosted limits and explicit snapshot readiness; clearer selection errors and subcommand help.
- Attribute repeated Firestore grants and correlate product fields and references across batches. Split payment amount, currency and buyer checks. Inspect grant consumption, admin configuration fallbacks and digest equality.
- Inspect literal Codex TOML, Claude local settings and npm lockfile install markers. Add launcher diagnostics, regression benchmarks and fixture examples.
- No change to hosted input classification or filesystem access. RC3 requires review before release.

## 0.1.0-rc.2 · December 6, 2026

- Declare the npm package dual-use. Release preflight checks the declaration and the exact root DISCLOSURE inside the tarball. Publication from a stage requires maintainer 2FA.
- Expand the catalog from 14 to 51 rules, with sanitized vulnerable and safer regression fixtures and additive evidence metadata.
- Add opt-in hosted public/synthetic scanning, supplied npm advisory matching, capability discovery and category/summary filters. Preserve private local inspection and default-off self-hosting.
- Add Markdown reports and bounded inventories/exact supplied advisory matching for additional package ecosystems.
- Preserve zero runtime dependencies and the protected release workflow. Verify CI and production separately; npm publication and actual desktop acceptance are still release gates.

## 0.1.0-rc.1 · December 5, 2026

First local source release candidate for ZazaGuard by BuildWithZaza. Versioned source, packaged distribution and a separate static website are prepared for owner review.

### Delivered
- Reusable deterministic engine with 14 evidence-oriented rules across six areas. Confirmed, heuristic and incomplete checks are reported separately.
- Local filesystem selection, CLI, interactive project installer, conflict-safe uninstall, configuration fragments for additional clients and a portable Agent Skill.
- npm lockfile integrity and offline OSV record matching. Optional live OSV query previews eligible public metadata and requires explicit authorization.
- Local stdio MCP with immutable startup selection; optional hosted Streamable HTTP Worker with public-only guidance and fixtures. Separate GitHub, Cloudflare and Vercel configurations.
- Original transparent shield logo, responsive marketing website with a regenerated hero illustration, self-contained phone preview and field guide.

### Verification
The restored code passed 55 core tests on Linux using both Node 22.23.5 and 24.22.3. Two independent MCP SDK 1.32.2 client tests listed tools and invoked them over stdio and loopback HTTP. Wrangler 4.171.0 produced a dry-run Worker bundle. A native workerd test called a modern tool with the rate-limit binding and checked rejection of an unexpected origin.

Claude Code 2.1.337 and Gemini CLI 0.72.0 connected, listed all four local tools and discovered the Skill. Qwen Code 0.29.4 connected and completed its legacy handshake. These vendor checks ran in isolated Linux profiles on synthetic inputs, without model prompts. No vendor-generated tool invocation is claimed. See docs/client-verification.txt.

The production Next.js export built. Chromium checks passed at 320, 390, 768 and 1440 px, including navigation, example switching, rule disclosures and same-origin requests. The separate self-contained preview also passed offline navigation checks. npm audit reported zero known advisories for the website, Worker tooling and interop lockfiles on the check date. A live OSV lookup for one public npm package completed. These checks do not establish a security certification.

### Open gates
Windows and macOS native runs, Cursor/Windsurf/desktop IDE checks, hosted ChatGPT and Claude acceptance, actual public endpoint activation, release-name/trademark clearance, npm publisher verification and production deployment remain open. GitHub's configured test matrix has its own run status. The package never claims deployed quantum resistance.

## RC2 independent review

Correct Firebase collection attribution, quoted verification options, hybrid TLS inventory, Maven comment handling and command coverage. Add a positive and negative fixture for every catalog ID. See [review evidence](docs/independent-rc2-review.md).
