# Privacy policy

Effective December 6, 2026. ZazaGuard by BuildWithZaza runs locally by default. No account or paid API is required.

## Local use
The engine analyzes explicitly selected files in memory. It omits source lines, credentials and configured server names from findings. The CLI writes reports to stdout and the caller controls their retention. Relative filenames, rule findings, algorithm names and package identities can be sensitive. The toolkit does not send telemetry, persist scan history or synchronize reports.

Setup stores a local executable path, project path and optional selected filenames in the client's config. The installer stores verification receipts under the project’s .zazaguard directory. Removal instructions are in README.md. The local MCP report is a startup snapshot, refreshed by restarting the server. Ending the process releases its memory.

A connected coding agent can send tool results to its own provider according to that client’s settings. Use standalone CLI review when the results should stay off the agent provider’s service. The Skill instructs the agent to respect the chosen scope.

## Optional OSV lookup
audit-online defaults to a local preview. Only the explicit --allow-package-metadata option sends the listed eligible npm names, versions and ecosystem to api.osv.dev. OSV can receive normal network metadata. Source, private registry URLs and credentials are excluded. The live route is unavailable to MCP clients. Local OSV record matching works offline.

## Hosted use
The hosted MCP offers public rules, fixtures, capabilities and separately enabled public/synthetic source inspection. Never submit confidential source, credentials or personal information. Only transfer explicitly authorized public or sanitized synthetic material. A caller declaration is not verified consent. The Worker rejects some sensitive filenames and known credential patterns after receipt; it cannot detect all sensitive content or undo transmission. Input and output may be processed by the AI host and hosting provider. The application does not persist scan history, cache results or log request bodies. Findings contain static evidence templates, not raw source excerpts, but paths and dependency identities may be returned. The rate limiter uses the connecting IP as its key, with greater weight for scans; counts are approximate per location. The Worker does not use an application database. Hosting providers may process request metadata for operation or abuse prevention under their own policies and deployment settings.

The marketing site uses self-hosted assets, no tracking cookies and no application analytics. External links follow their destination's policies. Local terminals, browsers, AI clients, reverse proxies and hosting providers may keep their own logs or caches. Contact BuildWithZaza at https://buildwithzaza.vercel.app for privacy questions.

## Optional local project mode (RC3)

The owner may opt in to bounded project discovery and fresh scans at setup or launch. The local process reads eligible project-relative names and selected content under its fixed authorized root, including limited configuration metadata. It does not execute project code, follow links, or transmit content. Common sensitive names, hidden files, build/backup directories, and a conservative root ignore subset are excluded. Discovery is not a complete Git ignore implementation or a DLP boundary. Review the path list before scanning; an agent can receive findings and filenames and may handle them under its own data policies. Do not authorize a root containing material the agent is not permitted to review. The separate hosted service has no project filesystem tools.

## 0.2.0 additions

The optional hosted batch planner accepts caller-authorized public or sanitized synthetic relative paths and byte sizes only. Filenames may themselves be sensitive; do not send private paths. It does not read file contents, access the filesystem or retain planning history in application storage. Run `plan-hosted` locally to avoid transfer. The local `scan-project --osv` command reads an explicitly selected advisory file and selected lockfiles in memory, without network access. The same connected-client and infrastructure policy caveats apply.

0.2.1: the planner may also accept the caller-measured numeric serialized-string byte length, never the source string itself. Use local planning for private metadata. The static server icon is embedded in protocol metadata and does not trigger an application-initiated external image request.

Version 0.2.2 adds an optional local CLI file list. Use a trusted, reviewed UTF-8 list of eligible project paths. The list stays local and cannot select explicit-only agent configurations. The report may identify individual file locations within a grouped review. The connected client can receive these locations, aggregate omission counts and fixed diagnostic codes.

## Local review in 0.3.0

Local project review handles reference up to three redacted reports per stdio process for ten minutes each. No source text is cached by these tools. Client transcripts can persist independently. CLI baselines, SARIF and agent reviews are written to stdout. Keep saved copies private. Baselines include identifiers derived from relative file metadata, the root path and the supplied advisory dataset. Agent reviews include selected file paths, signal categories and digests of launcher, permission and tool metadata. Digests are not anonymization. Never send private reports to hosted tools.

## Optional connection checks

The offline doctor and project configuration check make no requests. The explicit CLI option `doctor --hosted` sends fixed protocol metadata, application identification, capability and tool requests, and the name of a built-in example to the official ZazaGuard Worker. The separate Python example sends initialization and capability requests only with `--hosted`. No local filenames, reports, tokens or source are included. A diagnostic can show an HTTP status and Cloudflare Ray ID. The optional `doctor --node-releases` downloads the public release index from nodejs.org and compares the installed version locally. Both services can receive IP addresses, client identification and connection timing. No automatic polling occurs.
