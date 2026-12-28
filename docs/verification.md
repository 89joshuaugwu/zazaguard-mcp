# Verify a change with ZazaGuard 0.3.0-rc.1

This is a source candidate. Keep the current npm release for ordinary use. Test a local archive in a separate directory on a supported, patched Node LTS runtime. Use only a project the owner approves.

## Compare a selected review

Run these in the same approved directory. Replace the example paths with the files selected after discovery. Create two snapshots around a real edit. The CLI writes JSON to stdout. Shell redirection creates a new file, so choose a fresh destination and keep it private.

~~~sh
zazaguard discover-project
zazaguard baseline create src/checkout.ts src/logger.ts > before.json
# Apply and review the change here.
zazaguard verify before.json src/checkout.ts src/logger.ts
zazaguard scan-project --compare before.json --markdown src/checkout.ts src/logger.ts
~~~

On Windows PowerShell 5.1 use UTF-8 explicitly. Check the command exit code before saving.

~~~powershell
$review = zazaguard.cmd baseline create src/checkout.ts
if ($LASTEXITCODE -ne 0) { throw 'Incomplete baseline' }
$review | Out-File -LiteralPath before.json -Encoding utf8 -NoClobber -ErrorAction Stop
zazaguard.cmd verify before.json src/checkout.ts
~~~

Without file arguments these commands select the eligible project. To reuse a reviewed selection, pass the same --files-from list on both runs. An input baseline never selects files. A file with a leading dash needs the -- delimiter. Flags can precede or follow normal filenames.

Baseline keys represent rule, path and non-source evidence metadata with a per-group ordinal. A blank line insertion keeps the key. Equal signals in the same file can replace one another. Changes to a repeated group can be ambiguous. Compare individual locations manually. The baseline includes a digest of the local root path. Moving the project, changing the selected coverage, changing the supplied advisory dataset, changing the engine version or incomplete review invalidates a disappearance claim. Baselines are unsigned. Use only a trusted reference and never accept an unreviewed baseline from a pull request.

- New and remaining observations count retained rule signals.
- No longer observed means the earlier signal was absent from a comparable run. Verify the actual code path.
- Unverified includes unmatched prior signals when the review is incomplete, coverage differs or equivalent duplicates remain.
- Unmatched describes current signals when the runs are incomparable or previous signals remain unverified.

Verify exits 2 for incomplete or ambiguous comparisons, 1 for complete high or critical findings or advisory matches, and 0 otherwise. Non-strict comparisons still exit 2 when the runs are incomparable or previous signals remain unverified. The optional --new-only policy requires a comparison, keeps all findings visible and gates on newly observed priority signals. Do not use it to approve a change on its own. Baseline creation returns 2 for incomplete scans. A selected npm lock needs supplied advisory coverage. Separately label any source-only review.

## Review from an agent

Authorize project access only when required. The default snapshot server has five tools. A local server started with --root PROJECT --project-scan has eleven. The hosted service has four guidance tools and up to three public-input tools.

1. Check get_capabilities for localProject and localReviews. Call discover_project. Confirm scope with the owner.
2. Call scan_summary with {"scope":"files","files":["src/checkout.ts"]}. Check summary, selectionStatus, exclusions, skips and omissions. Use {"scanId":"…","offset":8} for another page when nextOffset is present.
3. Pass scanId and a zero-based index to get_finding. Review the location and surrounding controls locally.
4. After the edit call verify_fixes with before set to the original scanId and the same explicit scope. Or compare two existing snapshots with compare_scans and before and after IDs.
5. If a handle expires, re-establish evidence. Never describe a missing snapshot as a fix.

Use beforeIndexes with the original scan ID and afterIndexes with the later scan ID. Pass a listed index to get_finding to inspect the corresponding evidence. No source lines are cached.

Each new tool returns a structured object and compatible JSON text. A stdio process keeps up to three redacted summaries with their retained findings, each for at most ten minutes of active service. Existing scan_project does not populate the cache. Stop the process to clear it. The server never writes baselines. Connected AI clients can receive findings and paths. Keep secrets and private projects off hosted tools.

## Review selected agent assets

~~~sh
zazaguard agent-review .mcp.json .agents/skills/review/SKILL.md tools.json > approved.json
zazaguard agent-review --compare approved.json .mcp.json .agents/skills/review/SKILL.md tools.json
zazaguard config --project-scan copilot-workspace
~~~

Review the names before use. Supply 1–16 supported configurations, local SKILL.md documents or explicit tools.json snapshots with a tools array or result.tools. The 1 MiB aggregate includes the optional previous report. No automatic inventory of home folders or calls to other MCP servers occur. Files are parsed as inert data. Review changed profiles and signals manually. The review covers selected launcher identities, endpoint origins, literal permissions, tool metadata and instruction markers. Paths, arbitrary arguments, endpoint paths, credential values and most prose changes are outside the comparison. No unchanged profile guarantees trust. Exit 2 indicates partial or rejected input.

## Local dependency evidence

Keep using individual OSV records or arrays. A reusable local cache can supply {"format":"zazaguard/osv/1","asOf":"2026-12-01","records":[…]} in place of the records. Use an actual date and trusted OSV records. The date is owner-declared, never inferred from an advisory modification date. Refresh it from a trusted source. An absent date remains unknown. No full database or network refresh is bundled. Up to 1 MiB and 1,000 records apply to the npm project input. Check remaining comparison budgets in the report.

Direct, transitive-or-workspace and unknown describe lockfile evidence, not production reachability. Affected SEMVER events can list candidate fixed boundaries. Check every affected range and compatibility before selecting an update. summary.anyEvidenceTruncated covers both source and advisory evidence. The historical evidenceTruncated and findingSummary fields remain scoped to static checks.

## GitHub Actions example

After approval, set the repository variable ZAZAGUARD_COMMIT to the full reviewed toolkit commit SHA. The example uses a separate pinned checkout of the zero-dependency CLI and does not install project dependencies. Replace the two sample files with a selection controlled by the reviewer. Keep the workflow and the installed CLI outside the untrusted change. Keep reports private. The example prints only an aggregate to the job summary and preserves the exit code. It never uploads SARIF. Do not execute untrusted pull request code with secrets or write permissions.

~~~yaml
name: Selected source review
on: [pull_request]
permissions:
  contents: read
jobs:
  checks:
    runs-on: ubuntu-latest
    steps:
      - name: Require an owner-selected commit
        env:
          REV: ${{ vars.ZAZAGUARD_COMMIT }}
        run: '[[ "$REV" =~ ^[0-9a-f]{40}$ ]] || exit 2'
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with:
          path: subject
          persist-credentials: false
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with:
          repository: 89joshuaugwu/zazaguard-mcp
          ref: ${{ vars.ZAZAGUARD_COMMIT }}
          path: toolkit
          persist-credentials: false
      - uses: actions/setup-node@8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce
        with:
          node-version: 24
          package-manager-cache: false
      - name: Review approved paths
        shell: bash
        run: |
          cli="$GITHUB_WORKSPACE/toolkit/bin/zazaguard.mjs"
          cd "$GITHUB_WORKSPACE/subject"
          test "$(node "$cli" --version)" = 0.3.0-rc.1 || exit 2
          rc=0
          node "$cli" scan-project --strict --sarif src/checkout.ts src/logger.ts > "$RUNNER_TEMP/report.sarif" || rc=$?
          echo "### Selected source review (exit $rc)" >> "$GITHUB_STEP_SUMMARY"
          if [[ ! -s "$RUNNER_TEMP/report.sarif" ]]; then
            echo "No report produced. Check selection and input diagnostics." >> "$GITHUB_STEP_SUMMARY"
            exit 2
          fi
          node - "$RUNNER_TEMP/report.sarif" >> "$GITHUB_STEP_SUMMARY" <<'NODE' || exit 2
          const report = JSON.parse(require('node:fs').readFileSync(process.argv[2], 'utf8'));
          const run = report.runs[0];
          console.log('Retained observations:', run.results.length);
          console.log('Complete:', run.invocations[0].executionSuccessful);
          NODE
          exit "$rc"
~~~

SARIF 2.1.0 exports retained rule occurrences and related locations. Check executionSuccessful and coverage before interpreting an empty report. The optional upload to GitHub Code Scanning is a separate owner decision and requires appropriate repository eligibility. SARIF contains relative paths and may contain package names. Keep local artifacts out of public build logs.
