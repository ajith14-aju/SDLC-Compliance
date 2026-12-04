# ADR-003: PostgreSQL and SQLite Data Strategy

- Status: Proposed
- Date: 2026-12-02
- Deciders: Principal Architect, Data, Platform
- Technical Story: REQ-008, REQ-023, REQ-024

## Context

The system needs tenant/workspace isolation, traceability, versioned memory, evidence,
and optional semantic search. Local development must remain usable offline and without
infrastructure. Production requires backup, HA, role separation, and migrations.

## Options Considered

1. PostgreSQL only, including the local mode.
2. SQLite only, with production migration later.
3. SQLite in Tier 0 and PostgreSQL 16 with pgvector in Tier 1/2.
4. PostgreSQL plus a separate vector database.

## Decision

Adopt SQLite as the Tier 0 local/solo store only. Label every SQLite implementation
`NOT FOR PRODUCTION`.

Adopt PostgreSQL 16 for Tier 1 and 2 server stores. Use pgvector for the initial similarity
index unless benchmark results show that a dedicated vector service is materially better.
Keep JSONB data and evidence references behind an explicit Store interface.

The test-duplicate index uses a local sentence-transformer model, stores only workspace-
scoped embeddings and content hashes in PostgreSQL pgvector, and uses a 384-dimension
schema. It runs exact cosine comparisons for deterministic threshold decisions. The
model must be present on disk before use; model loading is local-only. This index is
unavailable in SQLite Tier 0, which remains NOT FOR PRODUCTION.

Requirements:

- Use migrations and schema version checks in every mode.
- Do not permit SQLite behavior to become an implicit repository contract.
- Define tenant/workspace partitioning and database roles before pilot data is used.
- Back up, restore, and test production PostgreSQL.

## Consequences

- Positive: Tier 0 remains fast and self-contained.
- Positive: Tier 1/2 has one SQL system for transactional traceability and similarity.
- Negative: pgvector can add operational complexity.
- Mitigation: Keep vector search optional and behind the Store interface.

