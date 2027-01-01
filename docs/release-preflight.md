# Release preflight and owner handoff

This runbook covers release checks and owner actions. See the [independent RC2 review](independent-rc2-review.md) for the findings and limits of the implementation review.

## Keep the existing public Worker online

The repository root for Workers Builds is worker/. The existing live endpoint is https://zazaguard-mcp.joshuaugwu89.workers.dev/mcp, and the same Worker answers on https://guard-mcp.buildwithzaza.com/mcp. Keep both. The Worker refuses any address missing from MCP_ORIGIN, so add a new one there as well as under routes. The default worker/wrangler.jsonc must remain disabled for third-party checkouts. The tracked worker/wrangler.production.jsonc matches the owner's existing dashboard configuration, including the rate limiter, no preview URLs and no observability export.

The official Worker already uses a reviewed automatic production deploy command. Require the protected main-branch checks before merging, and preserve the production command:

    npm exec -- wrangler deploy --config wrangler.production.jsonc

Leave the root directory as worker and build command as npm run check && npm test. Verify each automatic deployment's logs and the public connector again. PUBLIC_SCAN is separately configurable; keep confidential source local. Keep the Zaza Lens Worker unchanged. For immediate shutdown use the Cloudflare domain toggle; review the production config before the next deploy to avoid reactivation.

## Package and audit

The intended unscoped package is `zazaguard`, with npm publisher `buildwithzaza`. Verify the registry state immediately before staging. Never execute an unverified registry name. The preflight workflow runs existing tests, npm advisory checks (including interop and Worker lockfiles), production dry-run, archive allowlist and digest checks, and a clean local tarball installation with setup and uninstall smoke tests. No package is published or staged by this workflow. npm audit is a known-advisory check, not a guarantee of absence of vulnerabilities. Review source, full git history, install paths, parser limits, client configurations, hosting permissions, and independent static/dynamic scan findings before authorizing a release.

The current installer intentionally rejects npx's transient cache paths. Install the exact reviewed tarball or a permanently installed registry version, then run zazaguard setup in an owned project. Do not advertise npx ... setup.

## npm policy decision

BuildWithZaza classifies ZazaGuard as a dual-use security research utility. The engine can locate unsafe access controls or agent settings in selected files, and the auditor can identify package versions covered by an advisory. Those capabilities help a developer investigate a project and could also help someone locate weaknesses without authorization. The intended use, privacy boundaries and evidence limits are documented in the [package disclosure](../DISCLOSURE).

The tarball must contain `contentPolicy.class` set to `dual-use` in its manifest and a root `DISCLOSURE` alongside `LICENSE`. Preflight reads both from the actual archive and checks the disclosure against the reviewed file. Maintain both across subsequent releases. Removing the declaration after publication requires npm Trust & Safety review. See the [npm dual-use policy](https://docs.npmjs.com/policies/dual-use/).

## Verify the candidate and publisher

Use a patched Node 24 LTS and npm 11.15 or newer. Start at the reviewed main commit and set EXPECTED_SHA256 to the SHA-256 in its release handoff. Commands below use Bash. Use a private terminal signed into npm as the publisher.

```sh
set -eu
export npm_config_registry=https://registry.npmjs.org/
test "$(npm whoami)" = buildwithzaza
npm stage list zazaguard --json
registry_status=$(curl --silent --show-error --output /dev/null --write-out '%{http_code}' https://registry.npmjs.org/zazaguard)
case "$registry_status" in
  200) npm view zazaguard name versions maintainers --json ;;
  404) echo 'No public package record at this time' ;;
  *) echo "Registry check failed (HTTP $registry_status)" >&2; exit 1 ;;
esac
```

Read the full stage list and public version list. A first release can return E404 on the public lookup. Check the name on npm and distinguish E404 from an authentication, connectivity or registry error. A public E404 does not reserve the name or clear private stages. Proceed only if the intended release version is unpublished, no stage already exists for it, and the name is available to buildwithzaza or controlled by that account. Stop for a maintainer decision on conflicts. Verify the audited tarball from the release handoff or reproduce it locally:

```sh
test "$(git rev-parse HEAD)" = "${EXPECTED_SOURCE_COMMIT:?set the reviewed main SHA}"
bash scripts/release-preflight.sh "$PWD/release-check"
TARBALL="$PWD/release-check/zazaguard-0.3.1.tgz"
printf '%s  %s\n' "${EXPECTED_SHA256:?set the reviewed SHA-256}" "$TARBALL" | sha256sum -c -
```

## Stage only after explicit staging approval

For a first release before npm can configure a trusted publisher, the authorized maintainer can stage the verified archive from their interactive npm session. This path can create the initial package placeholder. It provides the reviewed digest without a GitHub OIDC provenance attestation. If the first release needs that attestation, confirm a registry-supported bootstrap before staging.

```sh
npm stage publish "$TARBALL" --registry=https://registry.npmjs.org/ --access public --tag latest --ignore-scripts
```

When the package supports a trusted publisher, configure npm for GitHub owner `89joshuaugwu`, repository `zazaguard-mcp`, workflow `npm-stage.yml` and environment `npm-release`. Enable staging only. Leave direct publishing and dist-tag permission disabled. Limit the GitHub environment to protected main with maintainer review. The npm package access setting should require 2FA and disallow bypass tokens. After staging approval choose this workflow **or** the local stage, once. Open [Stage audited npm release](https://github.com/89joshuaugwu/zazaguard-mcp/actions/workflows/npm-stage.yml) and select `main`. Use the successful **Security preflight** run for the reviewed commit on `main`.

| Workflow input | Value to use |
| --- | --- |
| `expected_package_version` | `zazaguard@0.3.1` |
| `expected_source_commit` | Full 40-character SHA of the reviewed commit on `main` |
| `expected_sha256` | 64-character SHA-256 of `zazaguard-0.3.1.tgz` from the package job or the extracted `SHA256SUMS` |
| `security_review_complete` | Select only after reviewing the full audit, CI and exact package contents |

The GitHub artifact ZIP has a different digest from the npm tarball. If `main` changes, review the new commit and its package before staging.

The workflow verifies the commit and rebuilt archive, uses GitHub OIDC to request provenance and stages with tag `latest`.

## Verify the staged bytes and approve publication

Set STAGE_ID to npm’s returned ID. Review the stage details for `zazaguard@0.3.1`, public access, tag `latest`, publisher identity and any expected provenance. Download it into a fresh directory and compare with the authorized checksum.

```sh
npm stage view "${STAGE_ID:?set the actual stage ID}" --json
(
  cd "$(mktemp -d)"
  npm stage download "$STAGE_ID"
  set -- ./*.tgz
  test "$#" -eq 1
  printf '%s  %s\n' "$EXPECTED_SHA256" "$1" | sha256sum -c -
)
```

Only after **separate publication approval of the exact staged bytes**, run the following as buildwithzaza in an interactive session. Complete npm's 2FA challenge at promotion. OIDC and tokens that bypass 2FA cannot directly publish this package. Package declaration does not guarantee npm acceptance.

```sh
npm stage approve "$STAGE_ID" --registry=https://registry.npmjs.org/
npm view zazaguard@0.3.1 dist.integrity dist.attestations contentPolicy --json
npm dist-tag ls zazaguard
```

Compare the registry integrity with the preflight SHA-512 SRI and confirm `latest` points to 0.3.1. Update the website’s stable install and pinned version after those checks succeed. See [npm stage](https://docs.npmjs.com/cli/v11/commands/npm-stage/), [npm trust prerequisites](https://docs.npmjs.com/cli/commands/npm-trust/) and [trusted publishing](https://docs.npmjs.com/trusted-publishers/).

## If the owner already approved in the npm dashboard

Approval publishes the version and removes it from pending stages. A lookup of that stage can now return E404. Do not submit a duplicate stage or approve again. If publication is uncertain, check the signed-in publisher, registry, pending stages and the public package first. A missing stage alone proves nothing.

In a fresh directory, set EXPECTED_SHA256 to the previously reviewed digest, then check the published version.

~~~sh
set -eu
npm view zazaguard@0.3.1 dist.integrity dist.attestations --json --registry=https://registry.npmjs.org/
npm pack zazaguard@0.3.1 --ignore-scripts --registry=https://registry.npmjs.org/
printf '%s  %s\n' "${EXPECTED_SHA256:?set the reviewed digest}" zazaguard-0.3.1.tgz | sha256sum -c -
npm install --save-exact --ignore-scripts --registry=https://registry.npmjs.org/ zazaguard@0.3.1
npm audit signatures --registry=https://registry.npmjs.org/
npm dist-tag ls zazaguard --registry=https://registry.npmjs.org/
~~~

In PowerShell use `npm.cmd` and compare `(Get-FileHash .\zazaguard-0.3.1.tgz -Algorithm SHA256).Hash` with the reviewed SHA-256. Verify that the signed subject matches the archive, the source points to the approved main commit and the invocation identifies the trusted staging workflow. Stop on a mismatch. Run the [hosted checks](connection-checks.md) separately from publication.

## Remaining checks

- Independent source/secret/SBOM/advisory scan of both repositories and Git history.
- Real-client tests on Windows and macOS (including pre-existing configurations, permissions and uninstall).
- Live hosted origin/limits and transport verification; don't flood the shared service.
- Website deployed headers, privacy and accessibility validation.
- Review actual third-party package advisories and provider configuration, verify registry ownership and publication credentials.
- Public plugin packaging, submission and review after the above gates.

Record exact commits, test commands, scanner versions, results and limitations. A successful preflight is not a security certification.
