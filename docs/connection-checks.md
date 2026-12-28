# Check a ZazaGuard connection

Start with the connection that failed. A hosted check runs from your machine. ChatGPT and Claude use their own connections. Testing a different client can help isolate the problem, but it cannot confirm the original client's access.

## Hosted ChatGPT and Claude

Select the existing ZazaGuard connector in a new conversation. The public Streamable HTTP endpoint is `https://zazaguard-mcp.joshuaugwu89.workers.dev/mcp`. For a private codebase, use the local CLI instead. Never paste project files, credentials or private paths to test connectivity.

> Use the connected ZazaGuard MCP. Call get_capabilities with {} and sample_report with {"example":"mcp"}. Give me the server version, ruleCount, publicScan, localProject, localSnapshot and the first sample finding ID. If either tool fails or is unavailable, report that. Do not simulate results.

Open the tool activity and confirm both calls ran. For the official public scanning configuration, expect 55 rules, seven tools, publicScan true and both local flags false. The synthetic sample should include MCP-002. A reference-only configuration has four tools. Neither configuration provides project discovery or local file access. If you see a local tool on the hosted connection, stop and verify which server is selected.

## Optional network diagnostics

Run only the checks you authorize. In Windows PowerShell use `zazaguard.cmd`. To test an unpublished checkout replace `zazaguard` with `node bin/zazaguard.mjs`.

~~~sh
zazaguard doctor --hosted
~~~

This CLI-only check makes up to nine fixed POSTs to the official endpoint. It exercises the 2025-11-25 initialization flow and 2026-07-28 discovery flow, lists tools and requests capabilities and a built-in example on each. It checks for consistent lists, disabled filesystem access and a known sample observation. It sends the application name and version, protocol metadata and fixed tool arguments. It does not read a project, execute configured launchers, upload files or submit source for scanning. No custom destination, credentials, redirects or retries. The whole check has a 35-second deadline and a 64 KiB limit per response.

Check `hosted.status` separately from `engine`. Exit 2 means the requested check could not complete. A valid hosted response with `versionMatchesCLI: false` can occur during a rollout. Review the two versions independently. A healthy reference-only endpoint reports four tools and publicScan false.

| Diagnostic | What to do |
| --- | --- |
| cloudflare_1010 | Cloudflare rejected the client signature. Read the client guidance below. |
| forbidden | Check the endpoint and authorized Origin. A plain 403 is insufficient to identify a Cloudflare block. |
| rate_limited | Wait for the quota window to reset. Repeated attempts consume more quota. |
| timeout, transport or unavailable | Check network policy, DNS, TLS and availability. Keep TLS verification enabled. |
| redirect, response_limit, protocol, tools or sample | Stop. Confirm the official URL and release with the operator before sending any data. |

### Handling Cloudflare 1010 safely

Cloudflare checks requests to workers.dev before the Worker runs. The default Python urllib identifier can be rejected there. Worker code cannot rewrite an incoming request before this decision. For software you maintain, send a truthful, descriptive application name and version as the User-Agent on every request. Keep the MCP clientInfo accurate as well. Do not copy a browser identity, inject credentials, make an exception based on the header, or disable origin checks or rate limits.

The [Python standard library example](../examples/hosted-check.py) demonstrates the required headers, a fixed destination and a bounded capabilities request. From a source checkout, run this with Python 3.10 or later.

~~~sh
python -I examples/hosted-check.py --hosted
~~~

For managed connectors the platform controls its own headers. Reconnect or refresh its tools, run the two calls above, and if the failure persists send the provider the time, hostname, status, client version and Ray ID if shown. Omit request bodies, tokens and private data. A successful direct check cannot clear a platform-specific denial. No blanket allowlist, proxy relay or Cloudflare configuration change is required for this example. See [Cloudflare error 1010](https://developers.cloudflare.com/support/troubleshooting/http-status-codes/cloudflare-1xxx-errors/error-1010/).

## Local configuration and Node releases

`zazaguard doctor` tests an embedded fixture offline. Run `zazaguard doctor --project` only in a project whose settings you may inspect. It checks known configuration files without starting their entries. A different launcher can be legitimate if you use a wrapper or multiple Node installations. Review disabled entries, incomplete flags, mismatched roots and empty snapshots locally. Confirm workspace trust and restart the actual client after any approved change. An empty snapshot still permits reference tools. Only request discovery when the owner approved local project mode.

`zazaguard doctor --node-releases` makes one opt-in HTTPS GET to the public [Node.js release index](https://nodejs.org/dist/index.json). The comparison happens locally against the most recent release in your installed major line. A 12-second timeout and 2 MiB response cap apply. No changes are installed. Matching the latest version does not establish security patch status or support. Consult the [Node security notices](https://nodejs.org/en/blog/vulnerability) and use a maintained LTS release.
