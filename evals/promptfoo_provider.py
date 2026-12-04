"""Promptfoo custom Python provider executing the local SDLC governance analyzers."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))
if str(_REPO_ROOT / "engine") not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT / "engine"))

from app.api.v1.service import DefaultEngineApiService  # noqa: E402
from app.catalog.loader import load_catalog  # noqa: E402
from app.councils.design.analysis import DesignAnalyzer  # noqa: E402
from app.councils.development.diff_review import DiffReviewAnalyzer  # noqa: E402
from app.councils.requirements.analysis import RequirementAnalyzer  # noqa: E402
from app.identity.principals import VerifiedPrincipal  # noqa: E402
from app.scanners.control_mapping import ScannerControlMappings  # noqa: E402
from evals.runner import (  # noqa: E402
    _EVAL_PRINCIPAL,
    _evaluate_design,
    _evaluate_pr,
    _evaluate_requirement,
    load_corpora,
)


def call_api(prompt: str, options: dict[str, Any], context: dict[str, Any]) -> dict[str, Any]:
    """Promptfoo entrypoint: evaluate a dev-split item by ID and return JSON decision."""
    del options
    vars_dict = context.get("vars", {}) if isinstance(context, dict) else {}
    item_id = str(vars_dict.get("item_id") or prompt).strip()
    prs, reqs, designs = load_corpora()
    by_id = {item.id: item for item in (*prs, *reqs, *designs)}
    item = by_id.get(item_id)
    if item is None:
        return {"output": json.dumps({"error": f"Unknown item_id: {item_id}"})}

    if item.split == "holdout":
        return {"error": f"Refusing to run prompt-tuning eval on holdout item {item_id}"}

    catalog = load_catalog(_REPO_ROOT / "catalog")
    import yaml

    mappings_data = yaml.safe_load((_REPO_ROOT / "catalog" / "scanner-mappings.yaml").read_text("utf-8"))
    if item.kind == "pr":
        controls, gate, tokens = _evaluate_pr(
            item,
            DefaultEngineApiService(),
            DiffReviewAnalyzer(),
            catalog,
            ScannerControlMappings(rules=mappings_data["rules"]),
        )
    elif item.kind == "requirement":
        controls, gate, tokens = _evaluate_requirement(item, RequirementAnalyzer())
    else:
        controls, gate, tokens = _evaluate_design(item, DesignAnalyzer(), catalog)

    return {
        "output": json.dumps(
            {
                "item_id": item.id,
                "predicted_controls": list(controls),
                "predicted_gate": gate,
            }
        ),
        "tokenUsage": {"total": tokens, "prompt": tokens // 2, "completion": tokens - tokens // 2},
    }
