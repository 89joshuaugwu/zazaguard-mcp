#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
out="${1:?Specify an absolute output directory}"
mkdir -p "$out"
out="$(cd "$out" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT

npm ci --ignore-scripts
npm test
npm audit --audit-level=low
npm pack --ignore-scripts --json --pack-destination "$out" > "$out/pack.json"
node scripts/verify-release-pack.mjs "$out/pack.json" "$out"
tarball="$(node -e 'console.log(JSON.parse(require("node:fs").readFileSync(process.argv[1],"utf8"))[0].filename)' "$out/pack.json")"
name="$(node -p 'require("./package.json").name')"
# Install the exact archive, not the registry name, into a disposable directory.
npm install --prefix "$work/install" --ignore-scripts --offline --no-audit --no-fund "$out/$tarball"
cli="$work/install/node_modules/$name/bin/zazaguard.mjs"
mkdir "$work/project"
cd "$work/project"
printf '%s\n' 'console.log(request.email);' > logger.ts
node "$cli" doctor
node "$cli" sample mcp
node "$cli" scan logger.ts > report.json
node -e 'const a=require("node:assert/strict"); const r=require("./report.json"); a.ok(r.findings.some(f=>f.id==="PRIV-001"));'
node "$cli" setup codex,claude-code,skill,claude-skill logger.ts
test -f .codex/config.toml
test -f .mcp.json
test -f .agents/skills/zazaguard-review/SKILL.md
test -f .claude/skills/zazaguard-review/SKILL.md
node "$cli" setup codex,claude-code,skill,claude-skill logger.ts
node "$cli" uninstall codex,claude-code,skill,claude-skill
test ! -e .codex/config.toml
test ! -e .mcp.json
test ! -e .agents/skills/zazaguard-review/SKILL.md
test ! -e .claude/skills/zazaguard-review/SKILL.md
echo "Pack integrity and clean installation smoke checks passed."
