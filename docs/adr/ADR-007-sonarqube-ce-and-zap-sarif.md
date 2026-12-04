# ADR-007: SonarQube Community Edition and DAST SARIF

- Status: Accepted
- Date: 2026-12-02
- Deciders: Principal Architect, Security, DevOps
- Technical Story: REQ-004

## Context

The heavier scanner set must preserve normalized SARIF evidence without asserting
capabilities that are absent from Community Edition or exporting sensitive DAST data.
The scanner versions and report paths below were checked against the current vendor
documentation and tagged source available on 2026-12-02.

## Verified versions and SARIF behavior

| Tool | Version used | Verified SARIF path |
|---|---|---|
| SonarQube Community Build | 2026.5 API contract | No documented native SARIF export was found. The adapter queries `api/issues/search` and `api/measures/component`, retains the API records in local SARIF evidence, and emits SARIF 2.1.0. |
| SonarScanner CLI | 8.5.0.16571 | The official 2026.5 scanner documentation lists CLI 8.5; its analysis is consumed through the SonarQube Web API adapter above. |
| CodeQL Action | v4.39.5, pinned to commit `915412ff23e8b7659517e607487dbeae018f2934` | `analyze` produces native SARIF in a local output directory; workflow upload to GitHub code scanning is disabled so the engine remains the decision authority. |
| OWASP ZAP | 2.17.0 | The Report Generation add-on documents the `sarif-json` SARIF 2.1.0 report template. The authenticated Automation Framework plan adds this report job and fails if `zap.sarif` is absent. |
| Nuclei | v3.6.0 | The version-tagged CLI documentation exposes `-sarif-export <file>`; no adapter is required. |

Documentation and source checks:

- SonarQube Server 2026.5 Web API: https://docs.sonarsource.com/sonarqube-server/extension-guide/web-api.md
- SonarQube Server 2026.5 branch analysis: https://docs.sonarsource.com/sonarqube-server/discovering/code-analysis/branch-analysis.md
- SonarQube Server 2026.5 pull-request analysis: https://docs.sonarsource.com/sonarqube-server/discovering/code-analysis/pull-request-analysis.md
- SonarScanner CLI version history: https://docs.sonarsource.com/sonarqube-server/analyzing-source-code/scanners/sonarscanner.md
- CodeQL code scanning and SARIF: https://docs.github.com/en/code-security/concepts/code-scanning/codeql/codeql-code-scanning
- CodeQL private repository licensing: https://docs.github.com/en/code-security/concepts/code-scanning/code-scanning
- ZAP SARIF template: https://www.zaproxy.org/docs/desktop/addons/report-generation/report-sarif-json/
- ZAP Automation Framework reporting: https://www.zaproxy.org/docs/desktop/addons/report-generation/automation/
- Nuclei v3.6.0 CLI options: https://github.com/projectdiscovery/nuclei/blob/v3.6.0/README.md

## Decisions

### SonarQube Community Edition

- The scanner uses SonarScanner CLI 8.5.0.16571. The adapter records the live server
  version returned by `api/server/version` in SARIF and rejects server versions outside
  the verified 2026.5 API series.
- Community Edition/Community Build supports main-branch analysis only. It has no
  built-in branch analysis, pull-request analysis, or PR decoration. Triggering a CI
  workflow does not add those edition capabilities.
- To keep metrics isolated, each analysis uses a distinct Sonar project key with an
  `_sdlc_main`, `_sdlc_branch_<branch>_<digest>`, or
  `_sdlc_pr_<number>_<branch>_<digest>` suffix. PR scans are full project scans in
  separate projects, not SonarQube PR analysis, and do not decorate the PR.
- SARIF is adapted from open issue and project-measure APIs. The original issue object
  is retained in local SARIF properties; messages in normalized findings remain
  generic. Metrics are retained as run properties, not invented as findings.
- A weekly cleanup workflow deletes only generated `_sdlc_` non-main projects with an
  analysis older than 30 days. It preserves the exact main project key and requires a
  separate Sonar token with project-administration permission.
- SonarQube results are policy inputs, not evidence that CE performed branch-diff
  analysis or PR decoration. Upgrade to a licensed edition if those features are
  required.

### CodeQL

- Run on merged `main` pushes, nightly schedule, and release/release-candidate events.
- `SDLC_ENABLE_CODEQL=true` is required per repository; otherwise the job is skipped.
- Private-repository use of CodeQL/code scanning requires the applicable GitHub Code
  Security license/entitlement. The repo owner must verify entitlement before enabling
  the variable. Public-repository use is available under GitHub's published terms.
- CodeQL SARIF is passed through the same engine normalization and de-duplication path
  as the other scanners. Upload to GitHub code scanning is disabled in this workflow.

### OWASP ZAP and Nuclei

- ZAP uses authenticated Automation Framework plans. The workflow rejects plans without
  a configured authentication method, a named user, and an `activeScan` tied to that
  user/context. It validates every declared URL against exact HTTPS origins in
  `SDLC_DAST_ALLOWLIST` and adds the native `sarif-json` report job.
- Nuclei v3.6.0 uses native `-sarif-export`, low concurrency/rate limits, no redirects,
  and disabled Interactsh so scan data is not sent to an external OAST service.
- Both DAST jobs run only against a staging target whose HTTPS origin is explicitly
  allow-listed by the repository. No wildcard host entries, public-target fallback, or
  PR-controlled target is accepted.
- ZAP SARIF can include session cookies, request/response headers, bodies, and attack
  payloads. These fields are kept only in the customer-side artifact/evidence path and
  stripped from sanitized egress; URL query strings are removed from egress locations.

## Consequences

- Positive: Native SARIF is used where documented; Sonar API output is adapted without
  misrepresenting it as native SARIF.
- Positive: CE branch metrics cannot overwrite main metrics, and stale generated
  projects are cleaned safely.
- Positive: DAST is opt-in to explicitly authorized staging origins and ZAP scans
  require authenticated active-scan configuration.
- Negative: CE PR results are independent full-project views without decoration or
  branch-diff semantics.
- Negative: CodeQL may be unavailable for private repositories without a licensed
  entitlement; it remains optional per repository.
- Mitigation: Scanner versions, SARIF fixtures, mappings, workflow conditions, and
  licensing/setup requirements are maintained in [scanner-ci.md](../scanner-ci.md).
