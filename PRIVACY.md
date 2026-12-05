# Privacy policy

Effective December 5, 2026. ZazaGuard by BuildWithZaza runs locally by default. No account or paid API is required.

## Local use
The engine analyzes explicitly selected files in memory. It omits source lines, credentials and configured server names from findings. The CLI writes reports to stdout and the caller controls their retention. Relative filenames, rule findings, algorithm names and package identities can be sensitive. The toolkit does not send telemetry, persist scan history or synchronize reports.

Setup stores a local executable path, project path and optional selected filenames in the client's config. The installer stores verification receipts under the project’s .zazaguard directory. Removal instructions are in README.md. The local MCP report is a startup snapshot, refreshed by restarting the server. Ending the process releases its memory.

A connected coding agent can send tool results to its own provider according to that client’s settings. Use standalone CLI review when the results should stay off the agent provider’s service. The Skill instructs the agent to respect the chosen scope.

## Optional OSV lookup
audit-online defaults to a local preview. Only the explicit --allow-package-metadata option sends the listed eligible npm names, versions and ecosystem to api.osv.dev. OSV can receive normal network metadata. Source, private registry URLs and credentials are excluded. The live route is unavailable to MCP clients. Local OSV record matching works offline.

## Hosted use
The optional hosted MCP offers public rules and built-in fixtures. Never submit private material to the endpoint. HTTP clients can transmit arbitrary bytes; the server rejects unsupported tool arguments and does not log or retain request bodies. The rate limiter uses the connecting IP as its key. The Worker does not use an application database. Hosting providers may process request metadata for operation or abuse prevention under their own policies and deployment settings.

The marketing site uses self-hosted assets, no tracking cookies and no application analytics. External links follow their destination's policies. Local terminals, browsers, AI clients, reverse proxies and hosting providers may keep their own logs or caches. Contact BuildWithZaza at https://buildwithzaza.vercel.app for privacy questions.
