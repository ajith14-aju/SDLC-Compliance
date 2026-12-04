# Customer-side scanner CI

The customer-side entry point is
[`scanner-customer-side.yml`](../.github/workflows/scanner-customer-side.yml). It
invokes reusable workflows for gitleaks, Semgrep, and Trivy plus OSV-Scanner:

- gitleaks runs on every push and pull request.
- Semgrep runs on every pull request with rules from the trusted base revision's
  `catalog/scanner-rules/semgrep.yaml`.
- Trivy and OSV-Scanner run on every pull request and weekly schedule. Trivy scans
  repository dependencies, licenses, configuration, and the customer-supplied
  container image.

The separate [sdlc-governance.yml](../.github/workflows/sdlc-governance.yml) caller
invokes [sdlc-governance-reusable.yml](../.github/workflows/sdlc-governance-reusable.yml)
for the authoritative PR gate. Its native Actions check is
`SDLC Governance / sdlc-check`. Configure that exact context and CODEOWNERS review
protection in repository branch protection; the workflow queries GitHub's API and
fails closed if either requirement is missing, but it does not change repository
settings. The reusable job runs the trusted-base engine and publishes its result
through the job check; local/editor results remain advisory.

Set the required `SDLC_CONTAINER_IMAGE` repository variable before enabling the
reusable SCA workflow. It must be an immutable reference such as
`ghcr.io/example/service@sha256:<64-hex-digest>` to enable the Trivy image scan.
The workflow fails if the variable is missing, and the adapter rejects mutable
tag-only references.

The reusable jobs run on customer-controlled GitHub-hosted runners with
`contents: read`, no configured secrets, and checkout credentials disabled. For
pull requests, the engine, policy, control catalog, rule mapping, and Semgrep rules
are loaded from the trusted base commit; the PR head is scanned as data. The jobs do
not execute repository scripts or build a PR-controlled container image.

Every scanner writes SARIF in the customer repository and uploads that SARIF as an
Actions artifact. The engine is invoked in CI mode to validate, map, prioritize, and
evaluate results; the signed Tier 0 ledger records decisions and evidence references.
The jobs also verify and retain the local ledger, public key/keyring, sanitized run
summaries, and evidence records as customer-side artifacts.
SARIF artifacts stay in the customer GitHub account and may contain paths or scanner
metadata, but no source tree is uploaded by these workflows.

The workflows pin every external GitHub Action by commit SHA. Scanner binaries are
version-pinned in the workflow: gitleaks `v8.24.2`, Semgrep `1.140.0`, Trivy
`v0.77.0`, and OSV-Scanner `v2.7.1`. OPA `v1.23.0` is checksum-verified.

Catalog controls still determine enforcement. Current draft controls are warnings;
unknown rules remain warn-level findings. Invalid SARIF or invalid mapping targets
fail the CI gate closed. Tier 0 ledger artifacts are development evidence and are
**NOT FOR PRODUCTION**.

## Heavier scanners

[scanner-heavy.yml](../.github/workflows/scanner-heavy.yml) adds SonarQube Community
Build, CodeQL, OWASP ZAP, and Nuclei. Each report is normalized through `sdlc gate`;
the engine remains the decision authority.

| Scanner | Version | SARIF path | Events |
|---|---|---|---|
| SonarScanner CLI / SonarQube Community Build | CLI 8.5.0.16571 / server API contract 2026.5 | `sonarqube.sarif`, adapted from the Web API issues and measures endpoints | Main pushes and pull requests |
| CodeQL Action | v4.39.5, pinned to commit `915412ff23e8b7659517e607487dbeae018f2934` | Native SARIF from `analyze`, passed to the engine locally | Merges to main, nightly, release candidates and releases |
| OWASP ZAP | 2.17.0 | Report Generation `sarif-json` template | Nightly/manual staging scan |
| Nuclei | v3.6.0 | Native `-sarif-export` | Nightly/manual staging scan |

SonarQube Community Edition/Community Build does not provide built-in branch analysis,
pull-request analysis, or PR decoration. To prevent a branch scan replacing another
branch's metrics, each analysis uses a distinct generated project key suffix. PR scans
are full-project scans in isolated projects; they are not SonarQube PR analyses and are
not decorated. A weekly cleanup removes only generated non-main projects with no
analysis for at least 30 days. Configure:

- Repository variable `SONAR_HOST_URL` and `SONAR_PROJECT_KEY`.
- Repository secret `SONAR_TOKEN` with analysis permission.
- Repository secret `SONAR_CLEANUP_TOKEN` with project-administration permission for
  the separate cleanup workflow.
- SonarQube Server 2026.5; the adapter records the live version and fails closed outside
  this documentation-verified API series.

CodeQL is opt-in per repository through `SDLC_ENABLE_CODEQL=true`. CodeQL use for
private repositories requires the applicable GitHub Code Security license/entitlement;
verify repository eligibility before enabling the variable. The workflow retains
CodeQL SARIF locally and does not upload it to GitHub code scanning.

DAST safety is mandatory. The only configured target is `SDLC_STAGING_TARGET`; its
HTTPS origin must exactly match an origin in the comma-separated
`SDLC_DAST_ALLOWLIST` repository variable. Targets with wildcards, non-HTTPS URLs,
credentials, query strings, fragments, and lookalike domains fail closed. Add the
authenticated ZAP Automation Framework YAML as the `SDLC_ZAP_AUTOMATION_PLAN` secret.
It must scope only to allow-listed origins and define a context with authentication,
at least one user, and an authenticated `activeScan` job. The workflow adds the SARIF
report step itself. ZAP and Nuclei run only on schedule or manual dispatch from `main`,
never on pull-request-controlled targets. Nuclei disables redirects and external
Interactsh interactions.

ZAP SARIF may contain cookies, headers, request/response bodies, or attack payloads.
Artifacts and raw evidence stay customer-side; the engine's sanitized egress removes
request/response data, tool properties, and URL query strings.

See [ADR-007](adr/ADR-007-sonarqube-ce-and-zap-sarif.md) for documentation
verification, version-specific SARIF decisions, and edition/license limitations.
