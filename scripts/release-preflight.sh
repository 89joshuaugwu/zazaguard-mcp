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
python3 -I qa/hosted-example-test.py
npm audit --audit-level=low
npm pack --ignore-scripts --json --pack-destination "$out" > "$out/pack.json"
node scripts/verify-release-pack.mjs "$out/pack.json" "$out"
tarball="$(node -e 'console.log(JSON.parse(require("node:fs").readFileSync(process.argv[1],"utf8"))[0].filename)' "$out/pack.json")"
(cd "$out" && sha256sum "$tarball" > SHA256SUMS && sha256sum -c SHA256SUMS)
# Install the exact archive, not the registry name, into a disposable directory.
npm install --prefix "$work/install" --ignore-scripts --offline --no-audit --no-fund "$out/$tarball"
cli="$work/install/node_modules/.bin/zazaguard"
test -x "$cli"
mkdir "$work/project"
cd "$work/project"
printf '%s\n' 'console.log(request.email);' > logger.ts
"$cli" doctor
"$cli" sample mcp
"$cli" scan logger.ts > report.json
node -e 'const a=require("node:assert/strict"); const r=require("./report.json"); a.ok(r.findings.some(f=>f.id==="PRIV-001"));'
"$cli" setup codex,claude-code,skill,claude-skill logger.ts
test -f .codex/config.toml
test -f .mcp.json
test -f .agents/skills/zazaguard-review/SKILL.md
test -f .claude/skills/zazaguard-review/SKILL.md
"$cli" setup codex,claude-code,skill,claude-skill logger.ts
"$cli" uninstall codex,claude-code,skill,claude-skill
test ! -e .codex/config.toml
test ! -e .mcp.json
test ! -e .agents/skills/zazaguard-review/SKILL.md
test ! -e .claude/skills/zazaguard-review/SKILL.md
echo "Pack integrity and clean installation smoke checks passed."
