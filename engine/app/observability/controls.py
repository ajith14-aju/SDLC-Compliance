"""FinOps controls: deterministic-first, tiering, and model right-sizing. @req REQ-022"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class FinOpsControlPolicy(BaseModel):
    """Explicit SRE/FinOps control settings enforcing cost and latency bounds."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    deterministic_first: bool = True
    diff_only_analysis: bool = True
    content_hash_cache_enabled: bool = True
    triage_model: str = Field(default="local/triage-small", min_length=1)
    reasoning_model: str = Field(default="local/reasoning-large", min_length=1)
    max_tokens_per_run: int = Field(default=32_000, ge=1)
    hard_round_ceiling: int = Field(default=5, ge=1, le=20)


class ModelTierDecision(BaseModel):
    """Right-sized model and tier selection for a governance trigger."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    tier: Literal["fast", "full"]
    model_id: str
    escalated: bool
    reason: str


def select_model_tier(
    *,
    trigger: Literal["on_save", "pr_sync", "merge_gate", "release"],
    escalated: bool = False,
    policy: FinOpsControlPolicy | None = None,
) -> ModelTierDecision:
    """Tier by trigger and right-size model: small triage by default, large only on escalation."""
    cfg = policy or FinOpsControlPolicy()
    tier: Literal["fast", "full"] = "fast" if trigger in ("on_save", "pr_sync") else "full"
    if escalated:
        return ModelTierDecision(
            tier=tier,
            model_id=cfg.reasoning_model,
            escalated=True,
            reason="Escalation requires large reasoning model within hard ceiling.",
        )
    return ModelTierDecision(
        tier=tier,
        model_id=cfg.triage_model,
        escalated=False,
        reason="Default triage uses small cost-efficient model after deterministic checks.",
    )
