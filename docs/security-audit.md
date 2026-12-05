# Independent audit remediation

Baseline 59562d8061de73761ba7950675bef24874b4bed3. Initial independent audit: https://github.com/89joshuaugwu/zazaguard-mcp/actions/runs/47581652598. Gitleaks, OSV, npm audit and Semgrep reported no findings; Semgrep scanned 43 files without errors. Worker and interop SBOM creation failed because internal package versions were absent.

This candidate repairs those manifest/lockfile versions, retains CycloneDX SBOMs and reviewable npm archives, adds exact commit and SHA-256 checks before staging, reports runtime lifecycle separately from patch status, recognizes secp256k1 inventory references, and adds negative tests. No dependency upgrade, package publication or production deployment is implied.

Node.js announced security releases for December 9, 2026. Review the released advisories and retest on patched supported versions before approving a public package. The doctor command does not claim the runtime is patched. The deprecated node-domexception dependency is reached through formdata-node 4.4.1 in Worker tooling; no advisory was detected. Avoid forced upgrades without compatibility testing.

Owner release gate: require successful Toolkit checks, Security preflight and Independent security audit jobs in a GitHub main-branch ruleset where available. Prevent direct pushes and bypass except documented emergency procedures. Managed connector administration permission is not available; the owner must configure and verify these settings. Do not claim that the documentation enforces the gate.

Review live HTTP security behavior, real client installs, package provenance, current scanner results, and npm ownership before staging. The stage workflow now additionally requires an exact source commit and archive SHA-256. Review the candidate-package artifact from the exact commit. If the rebuilt digest differs, stop rather than bypass the comparison. Preserve the safe default Worker config and the separately approved production config.
