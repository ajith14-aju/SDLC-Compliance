"""OPA-backed deterministic policy adapter. @req REQ-006"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from collections.abc import Callable
from pathlib import Path
from typing import TypedDict, cast

from app.catalog.control_models import Control
from app.json_types import JsonObject
from app.policy.base import Decision, Policy
from app.policy.models import PolicyContext
from app.scanners.normalize import Finding


class PolicyError(RuntimeError):
    """Raised when policy evaluation fails or returns an invalid contract."""


class PolicyOutcome(TypedDict):
    """Validated shape returned from the Rego result rule."""

    decision: Decision
    reason: str


class RegoPolicy(Policy):
    """Evaluate the trusted Rego package while preserving the Policy interface."""

    def __init__(
        self,
        policy_path: Path | None = None,
        opa_binary: str | None = None,
        context_provider: Callable[[Finding], PolicyContext] | None = None,
    ) -> None:
        self._policy_path = policy_path or _find_policy_file()
        self._opa_binary = opa_binary or os.environ.get("SDLC_OPA_BINARY", "opa")
        self._context_provider = context_provider or (lambda _: PolicyContext())

    def decide(self, finding: Finding, control: Control) -> Decision:
        """Return the deterministic action for a normalized finding."""
        outcome = self.evaluate(finding, control, self._context_provider(finding))
        return outcome["decision"]

    def evaluate(
        self,
        finding: Finding,
        control: Control,
        context: PolicyContext,
    ) -> PolicyOutcome:
        """Return the validated decision and explanation from OPA."""
        if not self._policy_path.is_file():
            raise PolicyError(f"Rego policy file does not exist: {self._policy_path}")
        binary = shutil.which(self._opa_binary)
        if binary is None and Path(self._opa_binary).is_file():
            binary = str(Path(self._opa_binary).resolve())
        if binary is None:
            raise PolicyError(f"OPA executable not found: {self._opa_binary}")

        payload: JsonObject = {
            "finding": finding.to_dict(),
            "control": cast(JsonObject, control.model_dump(mode="json")),
            "stage": finding.stage,
            "context": cast(JsonObject, context.model_dump(mode="json")),
        }
        try:
            completed = subprocess.run(
                [
                    binary,
                    "eval",
                    "--fail",
                    "--format=json",
                    "--data",
                    str(self._policy_path),
                    "--stdin-input",
                    "data.sdlc.gate.result",
                ],
                check=True,
                capture_output=True,
                text=True,
                input=json.dumps(payload, allow_nan=False),
                timeout=10,
            )
        except subprocess.CalledProcessError as error:
            details = error.stderr.strip() or error.stdout.strip() or "no diagnostic output"
            raise PolicyError(f"OPA evaluation failed: {details}") from error
        except subprocess.TimeoutExpired as error:
            raise PolicyError("OPA evaluation exceeded the 10-second limit") from error
        except OSError as error:
            raise PolicyError(f"could not run OPA: {error}") from error

        try:
            response = json.loads(completed.stdout)
            result = response["result"][0]["expressions"][0]["value"]
        except (json.JSONDecodeError, KeyError, IndexError, TypeError) as error:
            raise PolicyError("OPA returned an invalid result envelope") from error
        if not isinstance(result, dict):
            raise PolicyError("OPA result must be an object")
        decision = result.get("decision")
        reason = result.get("reason")
        if (
            decision not in ("block", "warn", "info")
            or not isinstance(reason, str)
            or not reason.strip()
        ):
            raise PolicyError("OPA result must contain decision and reason fields")
        return {"decision": cast(Decision, decision), "reason": reason}


def _find_policy_file() -> Path:
    configured = os.environ.get("SDLC_POLICY_PATH")
    if configured:
        return Path(configured).resolve()
    for directory in (Path.cwd(), *Path.cwd().parents):
        candidate = directory / "policies" / "rego" / "gate.rego"
        if candidate.is_file():
            return candidate
    raise PolicyError("could not locate policies/rego/gate.rego; set SDLC_POLICY_PATH")
