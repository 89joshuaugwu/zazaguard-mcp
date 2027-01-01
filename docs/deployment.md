# Deployment and release gates

The intended source destinations are 89joshuaugwu/zazaguard-mcp for engine, CLI, Skill and Worker, and 89joshuaugwu/zazaguard-web for the Next.js website. Preserve the owner's chosen visibility. No automatic deployment, npm publish or changes to other BuildWithZaza projects are part of the test workflows.

## GitHub
Core CI is configured for Windows, macOS and Linux on Node 22 and 24. The separate adapter job runs interop and the Worker build/runtime test. The site workflow builds the static output. Both workflows use read-only content permissions and pinned actions. An unexecuted matrix cell is a planned check. Confirm the intended target, review the diff and inspect the actual run before claiming external CI success.

## npm
Verify the current registry name and signed-in publisher on release day. Check npm pack --dry-run and the tarball integrity, test a clean local installation, then publish only with owner authorization. For 0.3.1 use the staging-only trusted publisher in `.github/workflows/npm-stage.yml` with the audited main commit and SHA-256 of `zazaguard-0.3.1.tgz`. Verify the staged bytes and provenance before the owner approves publication with interactive 2FA. The package has no installation hooks or runtime dependencies. After publishing, verify registry integrity and test the exact version from a clean project before changing website installation instructions. Follow the exact-commit and checksum gates in docs/release-preflight.md.

## Vercel
Import the web repository with the repository root as the build root and the Other framework preset for its script-free Next.js static export. vercel.json selects npm ci --ignore-scripts, npm run build and the out directory. SITE_ORIGIN may contain the verified HTTPS canonical URL once assigned. The static website requires no secret or paid API. Verify provider plan terms, preview URL, CSP, mobile navigation and the actual production hostname before promotion. The same static output can be hosted elsewhere.

## Cloudflare
From worker/ run npm ci --ignore-scripts, npm run check, then npm test. The dry run bundles the production Worker without deploying it. A native rate-limit binding is required. The shipped config disables workers_dev, preview URLs, observability and PUBLIC_MCP. For an approved deployment copy wrangler.jsonc to an adjacent ignored wrangler.release.jsonc, select the intended account and route, set MCP_ORIGIN to the exact HTTPS origin with no trailing slash (or a list, if the Worker has more than one address), enable PUBLIC_MCP with the string on and select an account-appropriate namespace ID. Use a reviewed custom domain or explicitly enable the intended workers.dev address. Confirm actual free-tier quota and binding availability. Keep credentials outside the repo.

After owner authorization run npm exec -- wrangler deploy --config wrangler.release.jsonc using the pinned local CLI. Verify a genuine client can discover capabilities, list available tools and call sample_report with example mcp. If PUBLIC_SCAN is enabled, test bounded synthetic inputs. See docs/rc2-release.md. Check rate limiting, origin rejection and actual provider logging. A hosted endpoint has no access to local files. To disable it, set PUBLIC_MCP back to off or remove its route. Roll back the website via Vercel. Deprecate a problematic npm version and publish a corrected version using established registry practices.

## Remaining roadmap
1. Exercise Windows and macOS using the actual signed-in desktop clients and inspect uninstall behavior on real filesystems.
2. Run owner-approved staging deployments and acceptance tests in ChatGPT and Claude web. Record the exact versions and endpoint.
3. Complete brand and publisher checks before public promotion. Maintain release notes with real interoperability results.
4. Expand parsers with evidence-bearing fixtures and negative controls. Additional ecosystems have narrow local inventories and exact supplied-version matching; complete range/resolution and code-flow analysis require further adapters. A private hosted scanner or OAuth service would require a separate threat model and explicit authorization.
