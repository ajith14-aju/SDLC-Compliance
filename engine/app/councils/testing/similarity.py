"""Local embedding and pgvector-backed duplicate-test suggestions."""

from __future__ import annotations

import hashlib
import importlib
import math
from collections.abc import Sequence
from pathlib import Path
from typing import Literal, Protocol

from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import Engine, text
from sqlalchemy.engine import Connection

SIMILARITY_THRESHOLD = 0.9
DEFAULT_EMBEDDING_DIMENSIONS = 384


class TestDocument(BaseModel):
    """Test text and stable source reference supplied to the local detector."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    workspace_id: str = Field(min_length=1, max_length=200)
    test_id: str = Field(pattern=r"^TEST-[0-9]{3}$")
    source_ref: str = Field(min_length=1, max_length=2000)
    text: str = Field(min_length=1, max_length=20_000)


class LikelyDuplicateTest(BaseModel):
    """A similarity suggestion that always requires human confirmation."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    workspace_id: str = Field(min_length=1, max_length=200)
    first_test_id: str = Field(pattern=r"^TEST-[0-9]{3}$")
    second_test_id: str = Field(pattern=r"^TEST-[0-9]{3}$")
    first_source_ref: str = Field(min_length=1, max_length=2000)
    second_source_ref: str = Field(min_length=1, max_length=2000)
    cosine_similarity: float = Field(ge=SIMILARITY_THRESHOLD, le=1, allow_inf_nan=False)
    status: Literal["likely duplicates for human review"] = "likely duplicates for human review"


class TestVectorMatch(BaseModel):
    """One existing vector candidate returned by a similarity index."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    test_id: str = Field(pattern=r"^TEST-[0-9]{3}$")
    source_ref: str = Field(min_length=1, max_length=2000)
    cosine_similarity: float = Field(ge=-1, le=1, allow_inf_nan=False)


class TextEmbedder(Protocol):
    """Local text embedding contract; implementations must not make network calls."""

    @property
    def model_id(self) -> str: ...

    @property
    def dimensions(self) -> int: ...

    def embed(self, texts: Sequence[str]) -> Sequence[Sequence[float]]: ...


class TestVectorIndex(Protocol):
    """Persistence boundary for versioned test embeddings."""

    def find_similar(
        self,
        *,
        workspace_id: str,
        model_id: str,
        vector: Sequence[float],
        threshold: float,
    ) -> Sequence[TestVectorMatch]: ...

    def upsert(
        self,
        *,
        test_id: str,
        workspace_id: str,
        source_ref: str,
        content_hash: str,
        model_id: str,
        vector: Sequence[float],
    ) -> None: ...


class LocalSentenceTransformerEmbedder:
    """Load a sentence-transformer only from an already-present local directory."""

    _model: _SentenceTransformerRuntime

    def __init__(
        self,
        model_path: Path,
        *,
        dimensions: int = DEFAULT_EMBEDDING_DIMENSIONS,
    ) -> None:
        if dimensions < 1:
            raise ValueError("embedding dimensions must be positive")
        resolved_path = model_path.resolve(strict=True)
        if not resolved_path.is_dir():
            raise ValueError("sentence-transformer model path must be a local directory")
        try:
            module = importlib.import_module("sentence_transformers")
        except ImportError as exc:
            raise RuntimeError(
                "Install the local test-similarity extra to use sentence-transformers"
            ) from exc
        model_class = getattr(module, "SentenceTransformer", None)
        if model_class is None:
            raise RuntimeError("sentence-transformers does not expose SentenceTransformer")
        self._model = model_class(
            str(resolved_path),
            device="cpu",
            local_files_only=True,
        )
        self._model_id = (
            f"local:{resolved_path.name[:200]}:{_local_model_fingerprint(resolved_path)}"
        )
        self._dimensions = dimensions

    @property
    def model_id(self) -> str:
        """Return a local model identifier without exposing the full filesystem path."""
        return self._model_id

    @property
    def dimensions(self) -> int:
        """Return the configured fixed vector dimension."""
        return self._dimensions

    def embed(self, texts: Sequence[str]) -> Sequence[Sequence[float]]:
        """Create normalized CPU embeddings from the local model."""
        values = self._model.encode(
            list(texts),
            convert_to_numpy=True,
            normalize_embeddings=True,
            show_progress_bar=False,
        )
        return tuple(tuple(float(value) for value in row) for row in values)


class PgVectorTestIndex:
    """PostgreSQL pgvector index; this implementation is unavailable in SQLite."""

    def __init__(
        self,
        engine: Engine,
        *,
        workspace_id: str,
        dimensions: int = DEFAULT_EMBEDDING_DIMENSIONS,
    ) -> None:
        if engine.dialect.name != "postgresql":
            raise ValueError("pgvector test similarity requires PostgreSQL; SQLite is Tier 0 only")
        if not workspace_id.strip():
            raise ValueError("pgvector test similarity requires an explicit workspace ID")
        if dimensions != DEFAULT_EMBEDDING_DIMENSIONS:
            raise ValueError(
                f"pgvector schema requires {DEFAULT_EMBEDDING_DIMENSIONS}-dimension embeddings"
            )
        self._engine = engine
        self._workspace_id = workspace_id
        self._dimensions = dimensions

    def find_similar(
        self,
        *,
        workspace_id: str,
        model_id: str,
        vector: Sequence[float],
        threshold: float,
    ) -> Sequence[TestVectorMatch]:
        """Return every exact cosine-threshold match for one model version."""
        _validate_vector(vector, self._dimensions)
        self._validate_workspace(workspace_id)
        if not SIMILARITY_THRESHOLD <= threshold <= 1:
            raise ValueError("similarity threshold must be between 0.9 and 1.0")
        statement = text(
            """
            SELECT test_id, source_ref,
                   1 - (embedding <=> CAST(:embedding AS vector)) AS cosine_similarity
            FROM sdlc_test_embeddings
            WHERE workspace_id = :workspace_id AND model_id = :model_id
              AND 1 - (embedding <=> CAST(:embedding AS vector)) >= :threshold
            ORDER BY embedding <=> CAST(:embedding AS vector), test_id
            """
        )
        with self._engine.begin() as connection:
            self._set_workspace_context(connection)
            rows = connection.execute(
                statement,
                {
                    "workspace_id": workspace_id,
                    "embedding": _pgvector_literal(vector),
                    "model_id": model_id,
                    "threshold": threshold,
                },
            ).mappings()
            return tuple(
                TestVectorMatch(
                    test_id=row["test_id"],
                    source_ref=row["source_ref"],
                    cosine_similarity=float(row["cosine_similarity"]),
                )
                for row in rows
            )

    def upsert(
        self,
        *,
        test_id: str,
        workspace_id: str,
        source_ref: str,
        content_hash: str,
        model_id: str,
        vector: Sequence[float],
    ) -> None:
        """Store only the embedding and source metadata, never test source text."""
        _validate_vector(vector, self._dimensions)
        self._validate_workspace(workspace_id)
        statement = text(
            """
            INSERT INTO sdlc_test_embeddings
                (workspace_id, test_id, source_ref, content_hash, model_id, embedding)
            VALUES
                (:workspace_id, :test_id, :source_ref, :content_hash, :model_id,
                 CAST(:embedding AS vector))
            ON CONFLICT (workspace_id, model_id, test_id) DO UPDATE SET
                source_ref = EXCLUDED.source_ref,
                content_hash = EXCLUDED.content_hash,
                embedding = EXCLUDED.embedding
            """
        )
        with self._engine.begin() as connection:
            self._set_workspace_context(connection)
            connection.execute(
                statement,
                {
                    "workspace_id": workspace_id,
                    "test_id": test_id,
                    "source_ref": source_ref,
                    "content_hash": content_hash,
                    "model_id": model_id,
                    "embedding": _pgvector_literal(vector),
                },
            )

    def _validate_workspace(self, workspace_id: str) -> None:
        """Prevent a call from switching the tenant fixed when this index was created."""
        if workspace_id != self._workspace_id:
            raise ValueError("pgvector index workspace does not match the requested workspace")

    def _set_workspace_context(self, connection: Connection) -> None:
        """Set the RLS context only within the current database transaction."""
        connection.execute(
            text("SELECT set_config('sdlc.workspace_id', :workspace_id, true)"),
            {"workspace_id": self._workspace_id},
        )


def find_likely_duplicate_tests(
    tests: Sequence[TestDocument],
    *,
    embedder: TextEmbedder,
    index: TestVectorIndex,
    threshold: float = SIMILARITY_THRESHOLD,
) -> tuple[LikelyDuplicateTest, ...]:
    """Compare tests in deterministic order and return review-only duplicate suggestions."""
    if not SIMILARITY_THRESHOLD <= threshold <= 1:
        raise ValueError("duplicate threshold must be between 0.9 and 1.0")
    ordered_tests = sorted(tests, key=lambda test: test.test_id)
    test_ids = [test.test_id for test in ordered_tests]
    if len(set(test_ids)) != len(test_ids):
        raise ValueError("test IDs must be unique within one duplicate-detection batch")
    workspace_ids = {test.workspace_id for test in ordered_tests}
    if len(workspace_ids) > 1:
        raise ValueError("duplicate detection cannot combine tests from different workspaces")
    if not ordered_tests:
        return ()
    workspace_id = ordered_tests[0].workspace_id
    vectors = embedder.embed([test.text for test in ordered_tests])
    if len(vectors) != len(ordered_tests):
        raise ValueError("embedding model returned a different number of vectors than tests")

    suggestions: list[LikelyDuplicateTest] = []
    sources = {test.test_id: test for test in ordered_tests}
    for test, raw_vector in zip(ordered_tests, vectors, strict=True):
        vector = _normalized_vector(raw_vector, embedder.dimensions)
        candidates = index.find_similar(
            workspace_id=workspace_id,
            model_id=embedder.model_id,
            vector=vector,
            threshold=threshold,
        )
        for candidate in candidates:
            if candidate.test_id == test.test_id:
                continue
            if candidate.cosine_similarity < threshold:
                continue
            first, second = sorted((test.test_id, candidate.test_id))
            first_source = sources[first].source_ref if first in sources else candidate.source_ref
            second_source = (
                sources[second].source_ref if second in sources else candidate.source_ref
            )
            suggestions.append(
                LikelyDuplicateTest(
                    workspace_id=workspace_id,
                    first_test_id=first,
                    second_test_id=second,
                    first_source_ref=first_source,
                    second_source_ref=second_source,
                    cosine_similarity=round(candidate.cosine_similarity, 8),
                )
            )
        index.upsert(
            test_id=test.test_id,
            workspace_id=workspace_id,
            source_ref=test.source_ref,
            content_hash="sha256:" + hashlib.sha256(test.text.encode("utf-8")).hexdigest(),
            model_id=embedder.model_id,
            vector=vector,
        )
    unique_pairs: dict[tuple[str, str], LikelyDuplicateTest] = {}
    for suggestion in suggestions:
        pair = (suggestion.first_test_id, suggestion.second_test_id)
        prior = unique_pairs.get(pair)
        if prior is None or suggestion.cosine_similarity > prior.cosine_similarity:
            unique_pairs[pair] = suggestion
    return tuple(
        sorted(
            unique_pairs.values(),
            key=lambda item: (-item.cosine_similarity, item.first_test_id, item.second_test_id),
        )
    )


def _normalized_vector(values: Sequence[float], dimensions: int) -> tuple[float, ...]:
    vector = _validate_vector(values, dimensions)
    norm = math.sqrt(sum(value * value for value in vector))
    if norm == 0:
        raise ValueError("embedding vector must have non-zero magnitude")
    return tuple(value / norm for value in vector)


def _validate_vector(values: Sequence[float], dimensions: int) -> tuple[float, ...]:
    vector = tuple(float(value) for value in values)
    if len(vector) != dimensions:
        raise ValueError(f"embedding vector must contain exactly {dimensions} values")
    if not all(math.isfinite(value) for value in vector):
        raise ValueError("embedding vector must contain only finite numbers")
    return vector


def _pgvector_literal(vector: Sequence[float]) -> str:
    return "[" + ",".join(format(value, ".9g") for value in vector) + "]"


def _local_model_fingerprint(model_path: Path) -> str:
    digest = hashlib.sha256()
    files = sorted(path for path in model_path.rglob("*") if path.is_file())
    if not files:
        raise ValueError("local sentence-transformer model directory contains no files")
    for path in files:
        digest.update(path.relative_to(model_path).as_posix().encode("utf-8"))
        digest.update(b"\0")
        with path.open("rb") as model_file:
            for block in iter(lambda: model_file.read(1024 * 1024), b""):
                digest.update(block)
    return digest.hexdigest()


class _SentenceTransformerRuntime(Protocol):
    """Narrow runtime API used through the optional sentence-transformers dependency."""

    def encode(
        self,
        texts: Sequence[str],
        *,
        convert_to_numpy: bool,
        normalize_embeddings: bool,
        show_progress_bar: bool,
    ) -> Sequence[Sequence[float]]: ...
