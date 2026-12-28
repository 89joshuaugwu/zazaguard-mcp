# ZazaGuard by BuildWithZaza

ZazaGuard reviews explicitly selected or owner-authorized project application files, AI and MCP settings, npm dependency evidence and cryptographic algorithm references. Its deterministic engine works offline and has zero runtime package dependencies. It returns a reproducible observation, its location, an evidence class and a suggested verification step. No model, paid AI API or account is required.

**ZazaGuard 0.3.1** · Verify the npm registry before installing a pinned version · MIT license · Node.js 22.14 or newer. Website: https://zazaguard.vercel.app. [Official npm package](https://www.npmjs.com/package/zazaguard) · Published by `buildwithzaza`.

ZazaGuard is declared dual-use under npm’s security research policy. Anyone with access to a project can use its findings to locate weaknesses. Review only authorized material. The [package disclosure](DISCLOSURE) describes its capabilities, data flows and limitations.

Local MCP project scans default to compact reports. Request `detail: "full"` to inspect each occurrence and per-file coverage. Version 0.2.0 adds grouped review threads for the same message grant, repeated product policy/field evidence and payment writes linked to one preceding read. `issueCount` is not a count of verified vulnerabilities. `relatedRules`, `observations`, locations and related evidence remain available; full mode preserves each original observation. Context-specific severity never confirms exploitability; `potentialSeverity` preserves serious conditional impact. Compare file coverage, check coverage and evidence truncation independently. Project-wide scans omit agent configuration contents. Review the discovered explicit-only paths and obtain owner approval before selecting a configuration.

## Install or upgrade

Install the current stable release. Run the same command to upgrade, then restart connected coding clients.

```sh
npm install -g zazaguard@latest --ignore-scripts
zazaguard --version
zazaguard doctor
zazaguard sample mcp
```

To install this exact version, first confirm that the [npm versions list](https://www.npmjs.com/package/zazaguard?activeTab=versions) includes 0.3.1. Until then, use the stable command above or install from local source.

```sh
npm install -g zazaguard@0.3.1 --ignore-scripts
```

On Windows PowerShell, use `npm.cmd` and `zazaguard.cmd` if script execution policy blocks the PowerShell shims. Use a stable installation path because project launchers record the executable location.

### Install from local source

From a checkout of the reviewed release commit, run the following commands.

```sh
npm pack --ignore-scripts
npm install -g --offline ./zazaguard-0.3.1.tgz --ignore-scripts
zazaguard doctor
```

## Project setup

Then open a terminal **inside the application project you intend to review**. Quote names containing spaces. Use forward slashes in project-relative inputs, including on Windows.

```sh
zazaguard scan src/app.ts .mcp.json
zazaguard setup
zazaguard setup --project-scan claude-code,codex,skill,claude-skill
zazaguard discover-project
zazaguard scan-project
zazaguard scan --markdown --compact .
zazaguard scan-project --osv advisories.json
zazaguard setup claude-code,claude-skill src/app.ts
zazaguard config claude-desktop src/app.ts
```

The interactive installer accepts comma-separated choices and explicitly asks whether to enable project discovery and fresh scanning. For noninteractive setup, opt in with `--project-scan` before client names. Without it the original guidance/snapshot mode remains. Claude Code requires separate project-server approval (`claude` in the project, choose Use this MCP server); Codex requires project trust. Verify `get_capabilities`, `discover_project`, then `scan_project`. If discovery reports incomplete ignore semantics, select explicit eligible paths rather than broad project scope. Project scanning is bounded (256 files, 4096 directory entries, 16 MiB input, 160 findings); inspect exclusions and skips. No source is returned by the scanner, but connected clients receive paths and findings. It uses absolute Node, executable and project paths. Keep the toolkit installation stable and machine-specific entries out of shared commits. Existing shared configuration is preserved. Print an entry with config and merge it manually. In each configured project, remove the clients and Skills you installed while the executable is still available. For example:

```sh
zazaguard uninstall claude-code,codex,skill,claude-skill
```

If setup preserved an existing shared config or uninstall reports edits, remove only the ZazaGuard entry manually. Keep other servers and settings. After cleaning up all projects, run `npm uninstall -g zazaguard`.

## Check a connection

Run `zazaguard doctor` offline first. In an approved project, `zazaguard doctor --project` checks launcher settings without starting them. Two separate CLI options enable network access.

- `zazaguard doctor --hosted` checks the official endpoint with fixed protocol messages and a built-in sample. No project data leaves the machine.
- `zazaguard doctor --node-releases` downloads the Node.js release index for local comparison. It does not install updates or certify patch status.

See [connection checks](docs/connection-checks.md) for ChatGPT and Claude tests, Cloudflare 1010 handling and the [Python example](examples/hosted-check.py). A successful CLI check cannot validate a separate app session.

## Verify a change

Check that `zazaguard --version` reports 0.3.1. Choose an approved file and a fresh baseline filename. Compare the same selection after your edit.

~~~sh
zazaguard discover-project
zazaguard baseline create src/checkout.ts > before.json
# Check the baseline exit code, then edit and review the file.
zazaguard verify before.json src/checkout.ts
zazaguard scan-project --strict --sarif src/checkout.ts
~~~

Local project mode adds scan_summary, get_finding, compare_scans and verify_fixes. Review redacted snapshots on demand. The hosted server keeps its existing public-only capabilities. The CLI adds selected agent-asset review, dated offline advisory bundles and optional comparison policies. See [verification, CI and privacy guidance](docs/verification.md) before using saved evidence.

## Components

| Entry point | Capability |
| --- | --- |
| Reusable ECMAScript engine | analyze([{name,text}]), sample(name), rules and LIMITS. Works without filesystem or network imports. |
| CLI | scan, discover-project, scan-project, baseline create, verify, agent-review, audit, audit-online, sample, rules, doctor, setup, config, uninstall and serve. |
| Agent Skill | skills/zazaguard-review/SKILL.md guides scope, evidence review, remediation and re-checks. |
| Local MCP, stdio | Public rules and examples plus an owner-configured, redacted report snapshot. Optional owner-authorized local project discovery and fresh bounded scans; no arbitrary roots. Hosted tools never get filesystem access. |
| Hosted MCP, Streamable HTTP | Public catalog, explanation, examples, capabilities and separately enabled bounded public-only scanning and supplied-advisory matching. Self-hosted default disabled. |
| Marketing website | Separate responsive Next.js static export with installation guide, examples and privacy policy. |

## Reliable scan results in 0.3.1

Review `selectionStatus` first. A partial report can still show complete file coverage if the output limit removed evidence. `findingSummary` separates retained observations from counts omitted by severity and rule. An analysis limit means additional matches may be unknown. Full mode returns the retained observations. Compact mode groups test-directory SEC-002 findings without reducing severity. Inspect every location, since the values can differ. On overflow the first medium application finding per file and rule can displace repeated test credentials after the first high one in that file. If a high finding is omitted, review smaller selections before making a release decision.

```sh
zazaguard discover-project
zazaguard scan-project --strict --compact
zazaguard scan-project --files-from selected.txt --markdown
zazaguard scan --strict src/logger.ts
```

Use `--strict` on `scan`, `scan .` or `scan-project` to return these exit codes after printing the report.

| Code | Meaning |
| --- | --- |
| 2 | Empty or incomplete selection, truncated evidence, invalid input or scan failure. This takes precedence over findings. |
| 1 | Complete selected checks with high or critical evidence or a supplied project advisory match. |
| 0 | Complete selected checks with no findings meeting that threshold. Review other findings and exclusions separately. |

Without `--strict`, ordinary findings and partially successful scans keep exit 0. An empty or invalid scan exits 2. A selected lockfile without advisory comparison is incomplete. Use `scan-project --osv advisories.json` for a supplied local dataset. Confirm its freshness and inspect advisory omissions independently.

For `--files-from`, review the list before use. Supply a project-relative UTF-8 file up to 64 KiB with one eligible relative path per line, using forward slashes. LF, Windows CRLF and a UTF-8 BOM work. Blank lines are ignored. An empty list fails. Do not mix a list with positional paths. Explicit-only configurations require separate selection by name. No file-list path is accepted through MCP.

Root ignore rules now accept `backups/*` with `!backups/.gitkeep`. Other negations, nested ignores and complex patterns still require explicit review. In local MCP, check `selectionReasons` during discovery and `error.data.reason` after a rejected selection.

## Audit dependencies

Offline audit uses npm v2/v3 lockfiles and an OSV record or array supplied locally. It supports explicit affected versions and SEMVER introduced, fixed, last_affected and limit events. Results record exact versions, advisory IDs and coverage gaps. Check source, freshness, reachability and deployment separately. A small dataset cannot establish absence of known vulnerabilities.

```sh
zazaguard audit package-lock.json advisories.json
zazaguard audit-online package-lock.json
zazaguard audit-online package-lock.json --allow-package-metadata
```

The second command previews the exact outbound list without a connection. The third authorizes a query to the fixed api.osv.dev endpoint using only eligible public npm names, versions and ecosystem. This narrow mode accepts canonical registry.npmjs.org tarballs for unscoped, non-prerelease packages. Private registry packages, scopes, aliases, workspace links and noncanonical archives are omitted. Additional result pages and failed queries appear as unchecked. Never pass the authorization flag unless the owner permits sharing the previewed metadata.

## Evidence and coverage

**Confirmed** means a setting was parsed or the supplied advisory data matched the package/version pair. Impact can still be uncertain. **Heuristic** identifies a text pattern requiring context. **Skipped** gives the reason for a missing or incomplete check. A clean-looking report can still be incomplete.

55 rules cover application and mobile configuration, databases, payments, authorization, abuse prevention, uploads, web/API security, privacy, AI and MCP, dependencies and cryptographic inventory. Pattern evidence and exact observation are distinct. The catalog retains legacy severity labels for compatibility and adds severityBand, confidence, impactStatus, safe evidence templates and contextual CWE/OWASP mappings. Precise line/column are available for text matches; parsed config/lockfile entries can use ordinals instead. The crypto inventory reports observed algorithm names. It cannot verify runtime negotiation, certify quantum resistance or determine the purpose of a key from a name alone.

Source checks support selected JavaScript/TypeScript, Python, Go, Rust, Java, Kotlin, Swift, PHP, Ruby and Dart files, with language-dependent pattern coverage. JSON parsing is limited to documented filenames and shapes. Android manifest checks are line-oriented. Unsupported formats, malformed files and resources over limits are reported. Business authorization, full dataflow, APK/IPA analysis, runtime deployment checks and git history require other evidence. The exact-version dependency adapters are described below.

## Public hosted inspection

The official HTTPS endpoint is https://zazaguard-mcp.joshuaugwu89.workers.dev/mcp. Connect via your supported AI host and call get_capabilities first. If publicScan is true, use scan_files with dataClassification "public-or-synthetic" and files containing path and content. Ask the owner before transmitting selected public or sanitized synthetic content. Do not transmit private projects, secrets, production configuration or customer data. The declaration is not verified consent. Rejected content has already reached the service.

The hosted scanner accepts up to eight files, 8 KiB per file, 12 KiB of source in total and a 16 KiB JSON-RPC body. File types and exact byte limits are reported by get_capabilities. No archive parsing, filesystem access, arbitrary network URLs or source execution. The scanner returns no raw source snippets. Caller-provided paths and dependency identities can appear in output. The app does not store scan history or log request bodies; hosting and AI providers have separate policies. Weighted IP quotas are approximate per Cloudflare location, not a global security guarantee. Use local mode for confidential work.

### Report detail and batch planning

When the connected server advertises `publicScanReportModes`, use optional `detail: "compact"` with scan_files for grouped review threads or retain the backward-compatible full default. Both include selected/read/scanned counts, coverage, check omissions and truncation; never equate a grouped count with confirmed vulnerabilities. Batch-local correlation is not whole-project analysis.

When `get_capabilities` advertises `publicBatchPlanning`, `suggest_batches` accepts only explicitly authorized **public or sanitized synthetic** paths and UTF-8 sizes. It returns candidate groups within the 8-file / 8 KiB per-file / 12 KiB raw source limits, with path-based hints and deliberate policy repetitions. It cannot inspect source or infer actual imports. In 0.2.1, optional per-file jsonContentBytes is the UTF-8 length of JSON.stringify(content), including quotes (calculate locally, e.g. Buffer.byteLength(JSON.stringify(text),'utf8')). The planner estimates the canonical compact request size and reserves 1,024 bytes for additional client envelope metadata. When measurements are absent, a 15% string-escaping allowance is heuristic, not a guarantee. Serialized JSON can still exceed the 16 KiB transport cap. Verify actual request size; use local scans for private paths, large files or project-wide correlation. For no metadata transfer, save a JSON manifest locally and run `zazaguard plan-hosted manifest.json`. Example manifest: `{"dataClassification":"public-or-synthetic","files":[{"path":"firestore.rules","bytes":1200},{"path":"src/product.ts","bytes":3000}]}`. Neither planner executes code or reads the listed files.

`zazaguard scan .` is an explicit alias for the bounded current-project CLI scan. Discovery exclusions still apply. Use `zazaguard scan-project --osv advisories.json` to additionally match owner-supplied OSV records against at most eight selected npm lockfiles, with an independent advisory result and bounded aggregate findings. Advisory input must be project-relative, valid JSON and at most 1 MiB. No network is used and no advisory database is bundled. Source checks and advisory coverage remain separate. Other ecosystems retain the separate inventory / audit-inventory workflow.

audit_dependencies matches supplied public npm v2/v3 lockfile and public OSV record arrays encoded as JSON strings; no hosted network lookup. For current advisories, the local audit-online command previews metadata before owner authorization.

## Additional dependency ecosystems

Use:

```sh
zazaguard inventory requirements.txt
zazaguard audit-inventory requirements.txt advisories.json
zazaguard scan --markdown firestore.rules src/app.ts
```

Supported inventory subsets: npm v2/v3, pnpm v9 simple package keys, Yarn simple lock entries, exact Python requirements, crates.io Cargo.lock records, Go go.sum checksums, Composer lockfiles, and literal Maven pom.xml coordinates. The additional offline matcher compares supplied exact affected version strings; it does not evaluate non-npm ecosystem range syntax, resolve dependencies, or fetch advisories. Go checksum and Maven declaration entries may not be installed. Dynamic versions, aliases, unsupported structures and absent advisory records can leave gaps. For npm SEMVER matching continue to use audit; use audit-online only after reviewing outbound metadata.

## Embed the engine

```js
import { analyze } from 'zazaguard';
const report = analyze([{ name: 'logger.ts', text: 'console.log(request.email);' }]);
console.log(report.findings[0].id); // PRIV-001
```

From source use ./lib/engine.mjs. Dependency matching is exported as zazaguard/audit. Reports default to JSON; use zazaguard scan --markdown FILE ... for a text-only Markdown summary. Stdout is reserved for results or the MCP transport. Errors use stderr. Invalid input and entirely unreadable selections exit 2. By default ordinary findings use exit 0. In CI use the optional strict mode described above and inspect findings and skipped checks. Do not treat the exit code as a security verdict.

## More information

- [Client setup and removal](docs/clients.md)
- [Architecture and trust boundaries](docs/architecture.md)
- [Research and name checks](docs/research.md)
- [Deployment and roadmap](docs/deployment.md)
- [Privacy](PRIVACY.md), [security reporting](SECURITY.md), [release notes](CHANGELOG.md)

Run npm test for core, installer, CLI, protocol and Worker-handler checks. In interop/, run npm ci --ignore-scripts and npm test. In worker/, run npm ci --ignore-scripts, npm run check and npm test. These validate packaging boundaries locally without publishing.

## Review a project with ZazaGuard

Run `zazaguard doctor --project` in the application directory to check the local Codex and Claude launchers. It reports the configured file count and project-scan flag. In the connected client, `get_capabilities` reports the actual startup snapshot status. With project mode enabled, review `discover_project` before calling `scan_project`. Each call reads the current files. Incomplete ignore handling or traversal requires explicit selection from discovery.

The 55-rule catalog includes separate amount (PAY-003), currency (PAY-004), buyer (PAY-005) and non-atomic grant or fulfillment (PAY-006) checks. AUTH-006 identifies selected administrative checks that can fail open when configuration is missing. Firestore results identify the collection and each matching grant up to the finding limit. DB-007 links product URL fields to matching policy locations and literal collection references within the selected project. Review the recorded files before deciding what production exposes.

The [storefront example](examples/rc3-storefront.json) contains inert multi-file inputs. From the toolkit directory, run the following command to inspect its correlation evidence.

```sh
node --input-type=module -e "import fs from 'node:fs'; import {analyze} from './lib/engine.mjs'; const input=JSON.parse(fs.readFileSync('examples/rc3-storefront.json')); console.log(JSON.stringify(analyze(input.files), null, 2));"
```

Codex inspection recognizes literal single-line MCP table entries, string arrays, environment subtables and HTTP header subtables. Claude inspection includes project-local settings and broad shell approvals. Outputs omit credential values. Read omissions for unsupported TOML forms. Lockfile entries marked `hasInstallScript` are review leads. Online advisory preview and authorization remain separate.

Long generated source lines and files over the lexical line-count budget appear in skipped results. Project JSON includes separate selected, read and scanned counts. See the [architecture limits](docs/architecture.md).

### Real-client acceptance and report compatibility

The reviewed 0.2.0-rc.1 archive passed owner-reported Windows local stdio acceptance in Claude Code, Codex and Google Antigravity on December 7, 2026. Antigravity required explicit registration and enablement in its global MCP settings in the tested installation. Use the project-generated launcher as a template and preserve existing global entries; grant only the fixed authorized project root. Verify the connected tool's version and capabilities after reconnecting. Do not register a disposable acceptance path as a permanent production launcher. Compact schemaVersion 2 and full schemaVersion 1 are intentionally different report shapes. In 0.2.1, locations list unique coordinates. Use observations for all rule occurrences and full detail for the original rows. Grouped review threads are not a guaranteed reduction in serialized bytes or AI usage. See docs/v0.2.0-review-handoff.md for acceptance scope and outstanding live-host verification.

### 0.2.1 refinements

The native MCP identity advertises the official title, website and a small PNG data URI derived from the owner-supplied ZazaGuard logo. Clients may ignore these fields; ChatGPT custom-app presentation is managed separately. No new HTTP route, network access or runtime dependency is introduced. Compact reports group PAY-001/003/004/005 only at the same verification coordinate; PAY-006 remains separately anchored to the state read. Unique locations remove duplicate coordinates while observations retain every rule and its individual severity/context. Compact schemaVersion remains 2 and full remains 1. Guest checkout context requires an explicit local constant marker, not merely missing authentication, and buyer mismatch recognition is more conservative. This remains bounded lexical evidence, not a control-flow proof. The 55 rule IDs and seven enabled hosted tools are unchanged. The independent review and Windows CLI fixture acceptance passed on the reviewed RC1; see docs/v0.2.1-review-handoff.md. The stable archive has a different version and digest. Verify its CI, publication, hosted deployment and real-client behavior separately; GUI logo display is not established.
