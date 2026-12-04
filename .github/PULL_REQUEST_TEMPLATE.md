## Summary

<!-- Describe what changed and why. -->

## Traceability (REQ-IDs)

- Refs: `REQ-###`
- Design / ADR (if applicable): `DES-##` / `ADR-###`

## Tests

- [ ] Engine unit/contract/security tests (`python -m pytest engine/tests`)
- [ ] Evals suite & baseline check (`python -m pytest evals`)
- [ ] Extension lint, typecheck, build & tests (`npm --prefix extension run lint && npm --prefix extension run test`)

## Security Impact

- [ ] No hardcoded secrets, credentials, or private keys
- [ ] Trust boundaries validated with Pydantic / JSON Schema
- [ ] Egress, auth, and separation-of-duty invariants preserved

## Catalog & Policy Impact

- [ ] No catalog/policy changes, OR
- [ ] Validated with `sdlc-catalog validate --catalog-root catalog` and `opa test policies/rego` (requires `@compliance-owner` review)

## Evidence / Screenshots

<!-- Attach test output, Go/No-Go report, or UI screenshots if applicable. -->
