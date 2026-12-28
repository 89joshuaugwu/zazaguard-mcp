# Connect and remove ZazaGuard

Install the stable CLI with `npm install -g zazaguard@latest --ignore-scripts`, then run `zazaguard doctor`. For a pinned version or local source installation, see the [installation guide](../README.md#install-or-upgrade). Run setup in the intended project. Select explicit relative files to authorize their redacted reports for the agent. Empty selection enables public guidance. The local MCP reads its snapshot at startup; restart after changing files.

| Client | Command | Destination or route |
| --- | --- | --- |
| Claude Code | zazaguard setup claude-code,claude-skill | .mcp.json and .claude/skills/zazaguard-review/SKILL.md |
| Gemini CLI | zazaguard setup gemini,skill | .gemini/settings.json and .agents/skills |
| Qwen Code | zazaguard setup qwen | .qwen/settings.json |
| Codex CLI or IDE | zazaguard setup codex,skill | Trusted project .codex/config.toml and .agents/skills |
| Cursor | zazaguard setup cursor | .cursor/mcp.json |
| GitHub Copilot native workspace | zazaguard config copilot-workspace | Review and manually merge mcpServers.zazaguard in the root .mcp.json. Check for a shared Claude Code entry first. |
| VS Code editor-managed compatibility | zazaguard setup vscode | .vscode/mcp.json |
| Copilot CLI | zazaguard config copilot-cli | Merge mcpServers.zazaguard into active CLI config, typically ~/.copilot/mcp-config.json |
| Claude Desktop | zazaguard config claude-desktop | Merge into desktop MCP config, commonly %APPDATA%/Claude/claude_desktop_config.json on Windows or ~/Library/Application Support/Claude/claude_desktop_config.json on macOS |
| Windsurf | zazaguard config windsurf | User MCP settings, commonly ~/.codeium/windsurf/mcp_config.json in the classic client |
| OpenCode v2 | zazaguard config opencode | Merge the command array into mcp.servers.zazaguard in the active opencode.jsonc |
| Other stdio clients | zazaguard config generic | Copy command and args into the host’s documented format |
| ChatGPT and Claude web | Operator’s deployed HTTPS /mcp URL | Use a custom connector in a workspace where that feature is enabled |

Inspect an existing config before manual merging. Setup creates a new file only when its destination is absent. A client trust prompt is a separate user decision. For initial verification list the tools and call explain_rule with id MCP-002. A local tool invocation of inspect_selected takes no arguments. Hosted clients can discover capabilities and use separately enabled public-only scanning and supplied-advisory tools. Keep private source local. Reconnect the client if its tool list is cached.

If a trusted project entry is missing in Codex, use zazaguard config codex from the intended project and merge the resulting section into the user's ~/.codex/config.toml. Restart the client or IDE. An earlier disposable Codex CLI smoke check parsed explicit stdio config, but its mcp get command did not discover the project entry. End-user IDE behavior needs validation.

For an owner-configured local advisory snapshot, the stdio executable may use this shape. Use an absolute project location and project-relative inputs.
```sh
zazaguard serve --root /absolute/project --osv advisories.json package-lock.json
```

For a Skill-only install use setup skill or setup claude-skill. For another compatible host import the entire skills/zazaguard-review directory according to its own documentation. A web model does not automatically gain access to a PC through either distribution.

## Uninstall
Run zazaguard uninstall CLIENT[,CLIENT] in the same project. Only managed files that still match their receipts are removed. If altered, remove just the ZazaGuard entry manually. For a manually merged config remove only the associated server object or TOML section. Remove only the ZazaGuard Skill folder if you copied it manually. After all configs are removed, run npm uninstall -g zazaguard if you installed it globally. Empty support directories may remain. For a web host, disconnect the custom connector through its own settings.

## Owner-authorized fresh project inspection

For Claude Code and Codex run `zazaguard setup --project-scan claude-code,codex,skill,claude-skill` inside the intended project. The option authorizes bounded discovery and scans for that local project, not arbitrary filesystem access. For other project clients use their existing client IDs with the same option. Manual configuration uses `zazaguard config --project-scan CLIENT`. Existing entries are preserved: uninstall unchanged managed entries before changing mode; manually merge only reviewed fragments otherwise. Approve only the ZazaGuard server in Claude Code by running `claude`, selecting **Use this MCP server**, then checking `claude mcp list` and starting a new IDE session. Trust the Codex project and restart its client. Confirm get_capabilities reports localProject true, discover_project returns eligible paths and exclusions, and scan_project returns fresh coverage. The old startup snapshot remains optional. An empty snapshot is not a clean scan. Do not commit machine-specific launcher paths or receipts. Use local Git excludes if needed; the installer does not edit ignore files.

## Verify the release tarball and local connection

Compare the SHA-256 of the exact release archive with the supplied checksum. On Windows run `Get-FileHash .\zazaguard-0.1.0.tgz -Algorithm SHA256`. On Linux run `sha256sum -c SHA256SUMS` beside the tarball. On macOS use `shasum -a 256 -c SHA256SUMS`. Install with `npm install --global --offline --ignore-scripts ./zazaguard-0.1.0.tgz`. Run `zazaguard --version` before setup. In PowerShell, `zazaguard.cmd` invokes the installed Windows command shim.

After setup, `zazaguard doctor --project` inspects only the recognized project launchers. A configured count of zero can be intentional with dynamic project mode. Confirm the actual mode in the connected client with `get_capabilities`, then inspect discovery and run a fresh selection. If project mode is off and the startup snapshot is empty, the client has reviewed zero files. Changing the launcher requires a client restart. A manual merge must preserve the generated executable, root and argument order.

For fresh project review, see [the local tool walkthrough](verification.md). Check [Microsoft’s current configuration reference](https://code.visualstudio.com/docs/agents/reference/mcp-configuration) for native Copilot setup and trust. Existing VS Code launchers are preserved.

## Check a hosted connection

Use [the two-call test](connection-checks.md) in ChatGPT and Claude. A local installation and a remote connector have independent versions, permissions and network routes. The optional CLI check uses a built-in fixture. Do not test with project data.
