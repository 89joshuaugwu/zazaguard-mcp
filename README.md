# ZazaGuard by BuildWithZaza

ZazaGuard reviews explicitly selected application files, AI and MCP settings, npm dependency evidence and cryptographic algorithm references. Its deterministic engine works offline and has zero runtime package dependencies. It returns a reproducible observation, its location, an evidence class and a suggested verification step. No model, paid AI API or account is required.

**Source candidate 0.1.0-rc.1** · MIT license · Node.js 22.14 or newer. The website has a separate source repository, https://github.com/89joshuaugwu/zazaguard-web. Public npm release and hosted endpoints require their own release decisions.

## First run

Extract the source and run the following in this toolkit directory. Commands work in ordinary shells, including Windows PowerShell. The fixture files are synthetic. The example MCP configuration is inspected as data and is never executed.

```sh
node bin/zazaguard.mjs doctor
node bin/zazaguard.mjs sample mcp
node bin/zazaguard.mjs scan examples/mcp.json
node bin/zazaguard.mjs audit examples/package-lock.json examples/advisories.json
npm test
```

To install the executable from your copy, build and install the local tarball. If you received the release handoff ZIP, the tested tarball is also at the top level. Use that exact file from its directory. Avoid an unverified registry name until BuildWithZaza publishes it.

```sh
npm pack --ignore-scripts
npm install --global ./zazaguard-0.1.0-rc.1.tgz --ignore-scripts
zazaguard doctor
```

Then open a terminal **inside the application project you intend to review**. Quote names containing spaces. Use forward slashes in project-relative inputs, including on Windows.

```sh
zazaguard scan src/app.ts .mcp.json
zazaguard setup
zazaguard setup claude-code,claude-skill src/app.ts
zazaguard config claude-desktop src/app.ts
zazaguard uninstall claude-code,claude-skill
npm uninstall --global zazaguard
```

The interactive installer accepts comma-separated choices. It uses absolute Node, executable and project paths. Keep the toolkit installation stable and machine-specific entries out of shared commits. Existing shared configuration is preserved. Print an entry with config and merge it manually. Uninstall from the original project before removing the executable.

## Components

| Entry point | Capability |
| --- | --- |
| Reusable ECMAScript engine | analyze([{name,text}]), sample(name), rules and LIMITS. Works without filesystem or network imports. |
| CLI | scan, audit, audit-online, sample, rules, doctor, setup, config, uninstall and serve. |
| Agent Skill | skills/zazaguard-review/SKILL.md guides scope, evidence review, remediation and re-checks. |
| Local MCP, stdio | Public rules and examples plus an owner-configured, redacted report snapshot. No call accepts a path. |
| Hosted MCP, Streamable HTTP | Three public tools for rule catalog, explanations and embedded fixtures. Disabled by default. |
| Marketing website | Separate responsive Next.js static export with installation guide, examples and privacy policy. |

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

Fourteen rules cover application TLS and Android cleartext hints, privacy logging and private-key headers, privileged-message construction and tool auto-approval, MCP launcher/transport/environment configuration, npm integrity and advisory matching, and classical or standardized post-quantum algorithm references. The crypto inventory reports observed algorithm names. It cannot verify runtime negotiation, certify quantum resistance or determine the purpose of a key from a name alone.

Source checks support selected JavaScript/TypeScript, Python, Go, Rust, Java, Kotlin, Swift, PHP, Ruby and Dart files, with language-dependent pattern coverage. JSON parsing is limited to documented filenames and shapes. Android manifest checks are line-oriented. Unsupported formats, malformed files and resources over limits are reported. Business authorization, full dataflow, APK/IPA analysis, other package ecosystems, git history and live probing require other evidence.

## Embed the engine

```js
import { analyze } from 'zazaguard';
const report = analyze([{ name: 'logger.ts', text: 'console.log(request.email);' }]);
console.log(report.findings[0].id); // PRIV-001
```

From source use ./lib/engine.mjs. Dependency matching is exported as zazaguard/audit. Reports are JSON; stdout is reserved for results or the MCP transport. Errors use stderr. Invalid input and entirely unreadable selections exit 2. Ordinary findings use exit 0. In CI inspect both findings and skipped. Do not treat the exit code as a security verdict.

## More information

- [Client setup and removal](docs/clients.md)
- [Architecture and trust boundaries](docs/architecture.md)
- [Research and name checks](docs/research.md)
- [Deployment and roadmap](docs/deployment.md)
- [Privacy](PRIVACY.md), [security reporting](SECURITY.md), [release notes](CHANGELOG.md)

Run npm test for core, installer, CLI, protocol and Worker-handler checks. In interop/, run npm ci --ignore-scripts and npm test. In worker/, run npm ci --ignore-scripts, npm run check and npm test. These validate packaging boundaries locally without publishing.
