"""SRE & FinOps metrics registry with Prometheus exposition. @req REQ-022"""

from __future__ import annotations

from dataclasses import dataclass
from threading import Lock


@dataclass(frozen=True, slots=True)
class MetricsSnapshot:
    """Point-in-time snapshot of SRE and FinOps governance metrics."""

    tokens_total: int
    cost_usd_total: float
    runs_total: int
    prs_total: int
    releases_total: int
    rounds_total: int
    escalations_total: int
    budget_exhaustion_total: int
    cache_hits_total: int
    cache_misses_total: int
    cache_hit_rate: float
    queue_depth: int
    gate_latency_count: int
    gate_latency_mean_ms: float
    gate_latency_p95_ms: float
    ledger_verification_failures_total: int


class GovernanceMetricsRegistry:
    """Thread-safe registry for FinOps cost/tokens and SRE latency/queue/cache metrics."""

    def __init__(self) -> None:
        self._lock = Lock()
        self._tokens_total = 0
        self._cost_usd_total = 0.0
        self._runs: set[str] = set()
        self._prs: set[str] = set()
        self._releases: set[str] = set()
        self._rounds_total = 0
        self._escalations_total = 0
        self._budget_exhaustion_total = 0
        self._cache_hits_total = 0
        self._cache_misses_total = 0
        self._queue_depth = 0
        self._gate_latencies_ms: list[float] = []
        self._ledger_verification_failures_total = 0

    def record_llm_usage(
        self,
        *,
        tokens: int,
        cost_usd: float,
        run_id: str | None = None,
        pr_id: str | None = None,
        release_id: str | None = None,
        rounds: int = 1,
    ) -> None:
        with self._lock:
            self._tokens_total += max(0, tokens)
            self._cost_usd_total += max(0.0, cost_usd)
            self._rounds_total += max(0, rounds)
            if run_id:
                self._runs.add(run_id)
            if pr_id:
                self._prs.add(pr_id)
            if release_id:
                self._releases.add(release_id)

    def record_escalation(self) -> None:
        with self._lock:
            self._escalations_total += 1

    def record_budget_exhaustion(self) -> None:
        with self._lock:
            self._budget_exhaustion_total += 1

    def record_cache_lookup(self, *, hit: bool) -> None:
        with self._lock:
            if hit:
                self._cache_hits_total += 1
            else:
                self._cache_misses_total += 1

    def set_queue_depth(self, depth: int) -> None:
        with self._lock:
            self._queue_depth = max(0, depth)

    def record_gate_latency(self, latency_ms: float) -> None:
        with self._lock:
            self._gate_latencies_ms.append(max(0.0, latency_ms))

    def record_ledger_verification_failure(self) -> None:
        with self._lock:
            self._ledger_verification_failures_total += 1

    def snapshot(self) -> MetricsSnapshot:
        with self._lock:
            total_cache = self._cache_hits_total + self._cache_misses_total
            hit_rate = (self._cache_hits_total / total_cache) if total_cache > 0 else 0.0
            lat_count = len(self._gate_latencies_ms)
            if lat_count > 0:
                sorted_lats = sorted(self._gate_latencies_ms)
                p95_idx = min(lat_count - 1, int(0.95 * lat_count))
                mean_lat = sum(sorted_lats) / lat_count
                p95_lat = sorted_lats[p95_idx]
            else:
                mean_lat = 0.0
                p95_lat = 0.0
            return MetricsSnapshot(
                tokens_total=self._tokens_total,
                cost_usd_total=round(self._cost_usd_total, 6),
                runs_total=len(self._runs),
                prs_total=len(self._prs),
                releases_total=len(self._releases),
                rounds_total=self._rounds_total,
                escalations_total=self._escalations_total,
                budget_exhaustion_total=self._budget_exhaustion_total,
                cache_hits_total=self._cache_hits_total,
                cache_misses_total=self._cache_misses_total,
                cache_hit_rate=round(hit_rate, 4),
                queue_depth=self._queue_depth,
                gate_latency_count=lat_count,
                gate_latency_mean_ms=round(mean_lat, 3),
                gate_latency_p95_ms=round(p95_lat, 3),
                ledger_verification_failures_total=self._ledger_verification_failures_total,
            )

    def export_prometheus(self) -> str:
        """Render metrics in Prometheus text exposition format."""
        s = self.snapshot()
        lines = [
            "# HELP sdlc_tokens_total Total LLM tokens consumed",
            "# TYPE sdlc_tokens_total counter",
            f"sdlc_tokens_total {s.tokens_total}",
            "# HELP sdlc_cost_usd_total Total estimated LLM/compute cost in USD",
            "# TYPE sdlc_cost_usd_total counter",
            f"sdlc_cost_usd_total {s.cost_usd_total}",
            "# HELP sdlc_runs_total Distinct governance runs observed",
            "# TYPE sdlc_runs_total counter",
            f"sdlc_runs_total {s.runs_total}",
            "# HELP sdlc_prs_total Distinct PRs evaluated",
            "# TYPE sdlc_prs_total counter",
            f"sdlc_prs_total {s.prs_total}",
            "# HELP sdlc_releases_total Distinct releases evaluated",
            "# TYPE sdlc_releases_total counter",
            f"sdlc_releases_total {s.releases_total}",
            "# HELP sdlc_rounds_total Total council rounds executed",
            "# TYPE sdlc_rounds_total counter",
            f"sdlc_rounds_total {s.rounds_total}",
            "# HELP sdlc_escalations_total Total council escalations",
            "# TYPE sdlc_escalations_total counter",
            f"sdlc_escalations_total {s.escalations_total}",
            "# HELP sdlc_budget_exhaustion_total Total budget/ceiling exhaustions",
            "# TYPE sdlc_budget_exhaustion_total counter",
            f"sdlc_budget_exhaustion_total {s.budget_exhaustion_total}",
            "# HELP sdlc_cache_hit_rate Content-hash result cache hit ratio",
            "# TYPE sdlc_cache_hit_rate gauge",
            f"sdlc_cache_hit_rate {s.cache_hit_rate}",
            "# HELP sdlc_queue_depth Current worker queue depth",
            "# TYPE sdlc_queue_depth gauge",
            f"sdlc_queue_depth {s.queue_depth}",
            "# HELP sdlc_gate_latency_p95_ms p95 gate evaluation latency in milliseconds",
            "# TYPE sdlc_gate_latency_p95_ms gauge",
            f"sdlc_gate_latency_p95_ms {s.gate_latency_p95_ms}",
            "# HELP sdlc_ledger_verification_failures_total Total ledger verification failures",
            "# TYPE sdlc_ledger_verification_failures_total counter",
            f"sdlc_ledger_verification_failures_total {s.ledger_verification_failures_total}",
        ]
        return "\n".join(lines) + "\n"
