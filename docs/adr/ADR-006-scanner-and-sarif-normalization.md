# ADR-006: Scanner Adapters and SARIF Normalization

- Status: Accepted
- Date: 2026-12-02
- Deciders: Principal Architect, Security, QA
- Technical Story: REQ-004, REQ-019

## Context

The project must normalize SAST, DAST, SCA, secrets, and external issue output. SARIF is
the preferred interchange format, but every scanner does not natively produce a complete
and sufficiently version-pinned SARIF artifact.

## Options Considered

1. Each council parses vendor-native formats directly.
2. A shared scanner interface with vendor adapters and internal normalization.
3. Require raw scanner output to be silently converted to SARIF without provenance.
4. Adapt all tools to SARIF; retain raw output and scanner provenance.

## Decision

Adopt option 4 and define a Scanner interface. Normalize all accepted output into an
internal Finding contract, emit a project-generated SARIF 2.1.0 evidence representation,
and preserve original tool output as an evidence reference.

The local SARIF ingestion boundary validates report and result shapes independently,
maps rules to catalog controls, retains malformed-input errors, and never drops unmapped
rules. Unmapped findings remain warnings. Valid raw reports and result payloads are kept
customer-side with content-addressed evidence references. Cross-tool deduplication uses
the normalized control and stable location fingerprint and keeps all contributing
evidence references. A web URL is a stable location when a DAST result has no source
line; results without a file or stable URL retain rule and evidence identity rather than
being merged.

Prioritization is deterministic and advisory: it combines control/SARIF severity,
reachability hints, deployment exposure, and known-exploit hints. Scanner metadata is
untrusted input. Only sanitized SARIF and summaries are eligible for egress; source
snippets, result messages, and tool-specific properties are removed.

Customer-side CI adapters are provided for gitleaks, Semgrep, Trivy, and OSV-Scanner.
Reusable GitHub Actions workflows produce SARIF artifacts and invoke the engine gate.
The engine, policy, control catalog, mappings, and Semgrep rules are loaded from the
trusted base revision for pull-request scans. Workflows use read-only repository
permissions, disable checkout credential persistence, and do not build PR-controlled
container images. Trivy scans an optional customer-supplied image only when pinned by
digest.

Pinned baseline:

- Semgrep Tier 0/1: use its SARIF output, verify result and rule metadata.
- Trivy: use SARIF output with pinned version and OS/library database provenance.
- OSV-Scanner: normalize native JSON to SARIF.
- gitleaks: normalize native JSON to SARIF.
- CodeQL: use the pinned CodeQL Action v4 SARIF output under an authorized GitHub plan.
- ZAP: use a pinned ZAP release and the Report Generation add-on `sarif-json` template.
- SonarQube CE: Sonar CE is not assumed to export SARIF natively. Use the documented
  Sonar issues API/export mechanism through an adapter, preserve raw JSON, and produce
  project SARIF 2.1.0. This adapter SHALL not claim that Sonar CE itself produced SARIF.
- Nuclei: use its pinned native `-sarif-export` report option.

Pin and record:

- Scanner binary/container image digest.
- Scanner and rule database versions.
- Adapter and output schema versions.
- Raw tool output URI/hash.
- Run target and timestamp.

Licensing controls:

- CodeQL private-repository use requires GitHub Advanced Security entitlement, unless
  the selected GitHub plan explicitly permits that use.
- SonarQube Community Edition limits branch and pull-request analysis/features. Do not
  use it as the authoritative gate for branch state unless coverage is implemented and
  verified; validate edition terms before production.
- ZAP SARIF can include request/response headers, cookies, bodies, and attack payloads.
  The egress sanitizer removes these fields in addition to source snippets and properties.
- Semgrep Community Edition rules and other Semgrep-provided content may have different
  licenses. Record rule license, redistribute only permitted content, and isolate
  proprietary/Pro rules behind a licensed environment.

Official references:

- https://docs.github.com/en/code-security/code-scanning
- https://docs.github.com/en/code-security/concepts/code-scanning/codeql/codeql-code-scanning
- https://www.sonarsource.com/products/sonarqube/downloads/
- https://www.zaproxy.org/docs/desktop/addons/report-generation/templates/
- https://www.zaproxy.org/docs/desktop/addons/report-generation/automation/
- https://github.com/projectdiscovery/nuclei/blob/v3.6.0/README.md
- https://semgrep.dev/docs/licensing

## Consequences

- Positive: Councils consume one validated Finding contract.
- Positive: Raw and normalized evidence supports audit replay.
- Negative: Sonar CE and tools vary by native format.
- Mitigation: Reuse a tested common normalizer and version every adapter.
- Tier 0 ingestion retains full raw SARIF locally; outbound payloads are sanitized and
  omit source content by default.
- Customer CI workflow details, event coverage, pinned tool versions, and image input
  are maintained in [scanner-ci.md](../scanner-ci.md).

