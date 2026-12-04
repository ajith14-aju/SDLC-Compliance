# Contributing & ADR Index

## Development Workflow

1. **Setup:**
   ```bash
   python -m pip install -e "engine[test]"
   pnpm install
   ```
2. **Quality Gates:**
   - Python: `python -m ruff check engine`, `python -m mypy engine`, `python -m pytest engine/tests`
   - Evals: `python -m pytest evals`
   - Extension: `npm --prefix extension run lint && npm --prefix extension run typecheck && npm --prefix extension run test`
3. **Traceability & Conventions:**
   - Link code and tests with `# @req REQ-###` / `// @req REQ-###`.
   - Use Conventional Commits (`feat`, `fix`, `docs`, `test`, `refactor`, `ci`, `chore`).
   - Regenerate API & settings reference docs after schema/manifest changes:
     ```bash
     python docs/scripts/generate_reference.py
     ```

## Architecture Decision Records (ADR Index)

| ADR | Title |
| --- | --- |
| [ADR-001](adr/ADR-001-extension-stack.md) | Extension Stack |
| [ADR-002](adr/ADR-002-engine-runtime.md) | Engine Runtime |
| [ADR-003](adr/ADR-003-data-platform.md) | Data Platform |
| [ADR-004](adr/ADR-004-job-and-policy-runtime.md) | Job and Policy Runtime |
| [ADR-005](adr/ADR-005-tamper-evident-integrity.md) | Tamper-Evident Integrity |
| [ADR-006](adr/ADR-006-scanner-and-sarif-normalization.md) | Scanner and SARIF Normalization |
| [ADR-007](adr/ADR-007-sonarqube-ce-and-zap-sarif.md) | SonarQube CE and ZAP SARIF |
| [ADR-008](adr/ADR-008-privacy-egress-and-llm-routing.md) | Privacy, Egress, and LLM Routing |
| [ADR-009](adr/ADR-009-mode-matrix-authority.md) | Mode Matrix and Authority |
| [ADR-010](adr/ADR-010-identity-and-roles.md) | Identity and Roles |
| [ADR-011](adr/ADR-011-engine-connectivity.md) | Engine Connectivity |
| [ADR-012](adr/ADR-012-vscode-language-model-routing.md) | VS Code Language Model Routing |
| [ADR-013](adr/ADR-013-stack-tiers-and-swappable-components.md) | Stack Tiers and Swappable Components |
| [ADR-014](adr/ADR-014-observability.md) | Observability |
| [ADR-015](adr/ADR-015-deployment-packaging.md) | Deployment and Packaging |
