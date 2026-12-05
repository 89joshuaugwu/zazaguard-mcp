# Release preflight and owner handoff

Status: proposed checks, not a completed independent audit. This change does not publish npm, deploy a Worker, or change the secure default configuration.

## Keep the existing public Worker online

The repository root for Workers Builds is worker/. The existing live endpoint is https://zazaguard-mcp.joshuaugwu89.workers.dev/mcp. The default worker/wrangler.jsonc must remain disabled for third-party checkouts. The tracked worker/wrangler.production.jsonc matches the owner's existing dashboard configuration, including the rate limiter, no preview URLs and no observability export.

Before merging this PR, temporarily turn on **Disable builds** in the production Worker settings (this pauses Git-triggered builds, not the running Worker). Merge only after CI and config review. Then set the production deploy command to:

    npm exec -- wrangler deploy --config wrangler.production.jsonc

Leave the root directory as worker and build command as npm run check && npm test. Re-enable builds, trigger a fresh production build, inspect logs and verify the public connector again. Keep the Zaza Lens Worker unchanged. For immediate shutdown use the Cloudflare domain toggle; review the production config before the next deploy to avoid reactivation.

## Package and audit

Keep the manifest name zazaguard until the owner confirms registry ownership and naming. Never execute an unverified registry name. The preflight workflow runs existing tests, npm advisory checks (including interop and Worker lockfiles), production dry-run, archive allowlist and digest checks, and a clean local tarball installation with setup and uninstall smoke tests. No package is published or staged by this workflow. npm audit is a known-advisory check, not a guarantee of absence of vulnerabilities. Review source, full git history, install paths, parser limits, client configurations, hosting permissions, and independent static/dynamic scan findings before authorizing a release.

The current installer intentionally rejects npx's transient cache paths. Install the exact reviewed tarball or a permanently installed registry version, then run zazaguard setup in an owned project. Do not advertise npx ... setup.

## npm publication (owner-only)

After the full audit and name/provenance verification, establish package ownership using the signed-in BuildWithZaza npm account with 2FA. For the first release, from the reviewed source checkout use Node >=22.14 and npm >=11.15:

    npm whoami
    npm pack --ignore-scripts
    npm stage publish ./zazaguard-0.1.0-rc.1.tgz --access public --tag next

Confirm the package version, contents and integrity before approval in npm's Staged Packages page. A new-package stage may create a public placeholder; staging itself is not authorized by this change. If the name is taken, stop and review alternatives rather than installing an unknown package.

For subsequent stages configure an npm GitHub Actions trusted publisher: owner 89joshuaugwu, repository zazaguard-mcp, workflow filename npm-stage.yml, environment npm-release. Allow staging only, not direct publish or dist-tag modification. Configure GitHub's npm-release environment for main only and require reviewer approval where supported. No long-lived npm token is needed. Manually dispatch the staging workflow only after the security audit and clean CI review; it requires the exact package@version, reviewed main commit SHA, reviewed archive SHA-256 and a review acknowledgment, and will stage only an RC on main under the next tag. Review and approve with 2FA separately on npm. Do not use the latest tag for a release candidate.

## Remaining checks

- Independent source/secret/SBOM/advisory scan of both repositories and Git history.
- Real-client tests on Windows and macOS (including pre-existing configurations, permissions and uninstall).
- Live hosted origin/limits and transport verification; don't flood the shared service.
- Website deployed headers, privacy and accessibility validation.
- Review actual third-party package advisories and provider configuration, verify registry ownership and publication credentials.
- Public plugin packaging, submission and review after the above gates.

Record exact commits, test commands, scanner versions, results and limitations. A successful preflight is not a security certification.
