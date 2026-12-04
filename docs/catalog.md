# Versioned control catalog

The catalog is data-driven: controls are loaded from YAML and checked against
`catalog/schema/control.schema.json`, Pydantic contracts, and the framework
version pin at `catalog/frameworks/<framework>/VERSION`. Adding or changing a
control does not require an engine code change.

## Draft and promotion boundary

The starter SOC 2, OWASP ASVS, NIST SSDF, and company controls are in
`catalog/draft/`. Every draft has `ai_generated: true` and null verification
fields. Drafts are visible to `sdlc-catalog list` and `explain`, but they are not
loaded into an authoritative gate.

Before promotion, a named human must check the clause identifier and the
paraphrase against the pinned official source, add `verified_by` and
`verified_on`, and move the reviewed control into `catalog/controls/`.
`verified_by` is the human's stable identity-provider principal ID, never an
email address or bot identity. SOC 2
references are explicitly candidate references because the official criteria
document may require AICPA access; do not promote those controls until the
customer verifies them against its authorized source. Framework text is not
copied into this repository.

The legacy secret control used only by the walking-skeleton demo lives at
`engine/app/resources/legacy_secret_control.yaml`. It is not a promoted catalog
entry and must not be used as evidence that the broader catalog has been
verified.

## Exception policy context

The Rego policy accepts an exception only with a non-empty reason, ISO date
expiry, requester ID, and approver ID. The engine compares canonical,
verified-principal IDs for the author and approver; it rejects email-shaped
identity values, missing author identity, self-approval, and expiry dates
strictly earlier than the current UTC date. The expiry date is inclusive.
Identity resolution and alias linking must happen before a `PolicyContext` is
created; the CLI does not accept an exception from untrusted repository data.

## Commands

Run from the repository root:

```text
sdlc-catalog validate
sdlc-catalog list
sdlc-catalog explain CTRL-ASVS-001
opa test policies/rego -v
conftest test --policy policies/catalog/draft catalog/draft
```

The local policy checks require OPA v1.23.0 and Conftest v0.71.1. Pull-request
validation downloads those pinned releases and verifies their SHA-256 digests;
the release URLs and expected digests are maintained in
`.github/workflows/catalog-validation.yml`.

`sdlc-catalog validate` rejects invalid schemas, duplicate IDs, framework
version mismatches, unverified promoted controls, or drafts whose review state
does not match the draft policy. The pull-request validation workflow runs this
command, Rego tests, and Conftest checks with read-only repository permissions.

Controls use the `CTRL-*` namespace, cite a framework-owned `source_ref`, and
keep short paraphrases and remediation guidance in our own words. Each control
also declares `params.finding_category` as `secret`, `sca`, or `other`; the
normalizer carries this classification into the policy input so severity and
stage rules are not inferred from untrusted finding text.
