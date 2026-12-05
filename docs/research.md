# ZazaGuard research and publication checks

Reviewed 5 December 2026. These notes record the sources consulted, what a static review can establish, and the integration routes documented by each vendor. Release evidence should identify the exact build and which checks actually ran.

## Brand, package and repositories

| Identifier | Observed result | Publication implication |
| --- | --- | --- |
| ZazaGuard by BuildWithZaza | Searches for the exact name and “Zaza Guard” in security and software returned no exact competing security toolkit. The [IPO Nigeria publication search](https://portal.iponigeria.com/publications/) stayed at “Searching publications…” for both spellings. | Trademark clearance remains unresolved. Similar marks and earlier unindexed uses require separate checks in the intended markets. [WIPO Global Brand Database](https://www.wipo.int/en/web/global-brand-database) |
| npm package candidates | Fresh GETs of the public records for [zazaguard](https://registry.npmjs.org/zazaguard) and [zazaguard-mcp](https://registry.npmjs.org/zazaguard-mcp) both returned HTTP 404 with the registry's JSON missing-record error. | A missing public record neither reserves a name nor verifies publish access. Recheck the final package name and publisher account immediately before an authorized release. |
| Toolkit repository | GitHub's authenticated API reported the existing public repository and push permission. [89joshuaugwu/zazaguard-mcp](https://github.com/89joshuaugwu/zazaguard-mcp) | Use this repository for the open-source engine, Skill, CLI and transports. |
| Website repository | GitHub's authenticated API reported the existing private repository and push permission. [89joshuaugwu/zazaguard-web](https://github.com/89joshuaugwu/zazaguard-web) | Keep website source in its designated repository. Repository write access is separate from npm, Vercel and Cloudflare release access. |

## Standards with direct product implications

| Area | Application to ZazaGuard | Sources |
| --- | --- | --- |
| Web security | Separate confirmed configuration values from their possible impact. Access control, business authorization and deployment exposure require application context. Use the risk taxonomy to prioritize and verifiable requirements to specify follow-up. | [OWASP Top 10:2025](https://top10.owasp.org/2025/), [ASVS 5.0.0](https://asvs.owasp.org/) |
| Mobile security and privacy | Cite the manifest or setting and the affected platform. Platform defaults, packaging overrides, effective device policy and runtime data handling require separate verification. | [OWASP MASVS](https://mas.owasp.org/MASVS/) |
| AI security | Treat repository text, tool metadata and descriptions as untrusted content. Identify excessive grants and instructions crossing trust boundaries. Establishing that a model followed an instruction requires runtime evidence. | [LLM01 Prompt Injection](https://genai.owasp.org/llmrisk/llm01-prompt-injection/), [LLM06 Excessive Agency](https://genai.owasp.org/llmrisk/llm062025-excessive-agency/), [Top 10 for Agentic Applications 2026](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/) |
| MCP | The current 2026-07-28 revision introduces stateless requests, server/discover, per-request protocol metadata, mirrored HTTP method/name headers and cache metadata. Older clients may use initialize. Test each advertised revision on each transport. Bound payloads, validate origins, authorize roots separately, and avoid token passthrough. | [MCP changelog](https://modelcontextprotocol.io/specification/2026-07-28/changelog), [security best practices](https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/security_best_practices), [authorization](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization) |
| Agent Skills | The SKILL.md name must match its containing directory and its description should explain when to invoke the workflow. Use the workflow to reproduce engine observations and communicate coverage. Data access still depends on the host and user grants. | [Agent Skills specification](https://agentskills.io/specification) |
| Quantum readiness | ML-KEM is for key establishment. ML-DSA and SLH-DSA are digital signatures. Begin with evidence of algorithm, purpose and location, then identify owner, retention horizon, deployed configuration and migration dependencies. A name in source cannot prove algorithm negotiation, cryptographic validation or quantum resistance. | [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final), [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final), [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final), [NIST migration project](https://www.nccoe.nist.gov/applied-cryptography/migration-to-pqc) |

## Competing tools

| Project | Existing capability | Opportunity for ZazaGuard |
| --- | --- | --- |
| [Semgrep Community Edition](https://semgrep.dev/products/community-edition/) | Language-aware static checks with rules and source locations. | Make a smaller, deterministic rule catalog easy for an agent to invoke. Tie each observation to a specific piece of evidence and a scoped remediation. |
| [Gitleaks](https://github.com/gitleaks/gitleaks) | Dedicated secret detection and Git history scanning. | Keep matched values out of reports. Explicitly document the inspected file set and whether history was examined. |
| [OSV-Scanner](https://google.github.io/osv-scanner/) | Ecosystem-aware dependency scanning with offline options. | Separate a lockfile inventory from an advisory match, recording ecosystem, package, version, advisory ID and data provenance. Report missing advisory coverage. |
| [Snyk Agent Scan](https://github.com/snyk/agent-scan) | Dedicated MCP and Agent Skills scanning, with a Snyk account token in the documented setup. | Offer deterministic local checks without an account, including a clear explanation of the effective authority a configuration grants an agent. |

Report a confirmed observation when the directly measured fact satisfies the rule. Report a heuristic when a pattern needs application context, and name every material check that could not run. For example, a confirmed plaintext configuration value can have uncertain deployment impact. Omitting the production configuration leaves a coverage gap. This distinction lets a developer decide what to fix, verify manually, or supply locally on a second run.

## Client routes to verify

These entries describe documented host behavior. A compatibility claim requires an actual client version, server build, transport, successful tool discovery and an approved tool invocation.

| Client | Documented route and validation concern | Source |
| --- | --- | --- |
| ChatGPT web | Connect a reachable HTTPS endpoint or use the documented development tunnel. Confirm workspace access and call a public sample with the intended remote authentication mode. | [OpenAI connection guide](https://developers.openai.com/plugins/deploy/connect-chatgpt) |
| Claude web/mobile | Custom connectors reach a remote MCP over standard HTTPS from Anthropic's infrastructure. Check account availability and a real tool call. | [Claude remote connectors](https://support.claude.com/en/articles/11175166-get-started-with-custom-connectors-using-remote-mcp) |
| Claude Desktop and Code | Desktop supports local stdio config; Code supports local and project-scoped MCP with its own trust behavior. Test both independently. | [Local MCP connections](https://modelcontextprotocol.io/docs/develop/connect-local-servers), [Claude Code MCP](https://code.claude.com/docs/en/mcp) |
| Codex CLI and IDE | Stdio and HTTP are configured in TOML. A trusted project may carry its own configuration. Verify the executable and selected root in a real IDE. | [Codex MCP](https://developers.openai.com/codex/mcp) |
| Cursor | The vendor MCP document now redirects to Grok Build. Cursor's project and global .cursor/mcp.json locations are documented, while hosted agents use other configuration. Verify the installed product. | [Vendor MCP guide](https://cursor.com/docs/context/mcp), [VS Code discovery paths](https://code.visualstudio.com/docs/agents/reference/mcp-configuration) |
| Gemini CLI | Local commands and Streamable HTTP endpoints use different fields under mcpServers. Verify interactive trust and permission behavior. | [Gemini CLI MCP](https://geminicli.com/docs/tools/mcp-server/) |
| Qwen Code | The documented settings object is mcpServers. Stdio uses command and args. Streamable HTTP uses httpUrl. Untrusted folders skip MCP connections and project-level entries can require approval. Verify with /mcp. | [Qwen Code MCP](https://github.com/QwenLM/qwen-code/blob/main/docs/users/features/mcp.md) |
| OpenCode v2 | Put names under mcp.servers. Local entries use type local and a command array containing the executable and arguments. Remote entries use type remote and url. The default probes 2026-07-28 and can fall back to the classic handshake. Record the protocol actually negotiated. | [OpenCode v2 MCP](https://opencode.ai/docs/mcp-servers) |
| GitHub Copilot CLI and VS Code | The CLI's local configuration includes type, command and tools under mcpServers. VS Code has its own server keys and discovery rules. Exercise both hosts. | [Copilot CLI](https://docs.github.com/en/copilot/how-tos/copilot-cli/customize-copilot/add-mcp-servers), [VS Code MCP](https://code.visualstudio.com/docs/agents/reference/mcp-configuration) |
| Windsurf | Microsoft documents the legacy .codeium/windsurf/mcp_config.json path. The former vendor documentation now describes separate Devin Local locations. Confirm the installed edition before changing configuration. | [VS Code discovery paths](https://code.visualstudio.com/docs/agents/reference/mcp-configuration), [vendor guide](https://docs.windsurf.com/windsurf/cascade/mcp) |
| Other agents | Confirm a shared transport and revision or a host-supported Skill installation location. Tool annotations are hints; the actual server must enforce access restrictions. | [MCP transports](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports), [Agent Skills](https://agentskills.io/specification) |
