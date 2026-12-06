# Release preflight and owner handoff

Status: proposed checks, not a completed independent audit. This change does not publish npm, deploy a Worker, or change the secure default configuration.

## Keep the existing public Worker online

The repository root for Workers Builds is worker/. The existing live endpoint is https://zazaguard-mcp.joshuaugwu89.workers.dev/mcp. The default worker/wrangler.jsonc must remain disabled for third-party checkouts. The tracked worker/wrangler.production.jsonc matches the owner's existing dashboard configuration, including the rate limiter, no preview URLs and no observability export.

The official Worker already uses a reviewed automatic production deploy command. Require the protected main-branch checks before merging, and preserve the production command:

    npm exec -- wrangler deploy --config wrangler.production.jsonc

Leave the root directory as worker and build command as npm run check && npm test. Verify each automatic deployment's logs and the public connector again. PUBLIC_SCAN is separately configurable; keep confidential source local. Keep the Zaza Lens Worker unchanged. For immediate shutdown use the Cloudflare domain toggle; review the production config before the next deploy to avoid reactivation.

## Package and audit

Keep the manifest name zazaguard until the owner confirms registry ownership and naming. Never execute an unverified registry name. The preflight workflow runs existing tests, npm advisory checks (including interop and Worker lockfiles), production dry-run, archive allowlist and digest checks, and a clean local tarball installation with setup and uninstall smoke tests. No package is published or staged by this workflow. npm audit is a known-advisory check, not a guarantee of absence of vulnerabilities. Review source, full git history, install paths, parser limits, client configurations, hosting permissions, and independent static/dynamic scan findings before authorizing a release.

The current installer intentionally rejects npx's transient cache paths. Install the exact reviewed tarball or a permanently installed registry version, then run zazaguard setup in an owned project. Do not advertise npx ... setup.

## npm publication (owner-only)

Use Node 24 LTS at a current security patch and npm 11.15 or newer. Obtain the exact merged source commit and reviewed SHA-256 from the release review. In a clean checkout, run the following read-only registry checks and local build. A 404 for the name does not reserve it.

```sh
git rev-parse HEAD
npm whoami --registry=https://registry.npmjs.org/
npm view zazaguard name version maintainers --registry=https://registry.npmjs.org/
bash scripts/release-preflight.sh "$PWD/release-check"
sha256sum release-check/zazaguard-0.1.0-rc.2.tgz
```

Match the commit and SHA-256 exactly before any registry write. The package name is unscoped. For a first release where the name remains unregistered, an authorized maintainer with npm 2FA can create a stage from the verified archive **after explicit staging approval**. A first stage may create a package placeholder.

```sh
npm stage publish ./release-check/zazaguard-0.1.0-rc.2.tgz --registry=https://registry.npmjs.org/ --access public --tag next --ignore-scripts
```

Record the stage ID from npm. A local first stage does not generate GitHub Actions OIDC provenance. Its independently reproducible hash is the integrity evidence. If CI provenance is a requirement for the very first version, resolve the bootstrap with the registry owner before staging. Registry ownership and 2FA must be established by the owner.

For an existing package, configure a GitHub Actions trusted publisher on npm for owner `89joshuaugwu`, repository `zazaguard-mcp`, workflow `npm-stage.yml`, environment `npm-release`, with staging permission. Configure that GitHub environment for protected main and owner review. After staging approval, dispatch **Stage audited npm candidate** on main with `expected_package_version=zazaguard@0.1.0-rc.2`, the full reviewed commit, reviewed SHA-256 and review acknowledgment. The workflow explicitly requests provenance and verifies the rebuilt archive digest.

Inspect the stage on npm, including version, public access, next tag, integrity and any provenance attestation. After separate **publication approval**, use the npm Staged Packages page with 2FA or run the following with the actual ID from the staging step.

```sh
npm stage approve "$STAGE_ID"
npm view zazaguard@0.1.0-rc.2 dist.integrity dist.attestations --json --registry=https://registry.npmjs.org/
npm dist-tag ls zazaguard --registry=https://registry.npmjs.org/
```

Compare registry integrity to the preflight SHA-512 SRI and verify the published tag is `next`. Keep the website's source-install instructions until those checks succeed. Sources: [npm stage](https://docs.npmjs.com/cli/v11/commands/npm-stage/), [npm trust prerequisites](https://docs.npmjs.com/cli/commands/npm-trust/), [trusted publishing](https://docs.npmjs.com/trusted-publishers/).

## Remaining checks

- Independent source/secret/SBOM/advisory scan of both repositories and Git history.
- Real-client tests on Windows and macOS (including pre-existing configurations, permissions and uninstall).
- Live hosted origin/limits and transport verification; don't flood the shared service.
- Website deployed headers, privacy and accessibility validation.
- Review actual third-party package advisories and provider configuration, verify registry ownership and publication credentials.
- Public plugin packaging, submission and review after the above gates.

Record exact commits, test commands, scanner versions, results and limitations. A successful preflight is not a security certification.
