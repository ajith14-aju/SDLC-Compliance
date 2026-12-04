"""Privacy classification, redaction, and controlled egress surfaces."""

from app.egress.classify import (
    ClassificationDecision,
    DataClassifier,
    GitleaksTextDetector,
    PresidioTextDetector,
    RepositoryLabel,
)
from app.egress.consumers import (
    prepare_language_model_tool_payload,
    prepare_mcp_client_payload,
    prepare_pr_comment_payload,
    prepare_vscode_lm_payload,
)
from app.egress.gate import (
    EgressAuditEntry,
    EgressDecision,
    EgressGate,
    EgressPolicy,
    EgressRequest,
    InMemoryEgressAuditSink,
    LedgerEgressAuditSink,
)
from app.egress.minimal_payload import MinimalFinding, build_minimal_payload
from app.egress.proxy import (
    ForwardProxyError,
    ModelBClientRoundRequest,
    ModelBForwardProxyClient,
    MutualTLS13Transport,
    VerifiedModelBRound,
)
from app.egress.redact import RedactionResult, Redactor
from app.egress.rounds import (
    InMemoryRoundProgressStore,
    LedgerRoundCommitter,
    ModelBRoundExecutor,
    RoundReplayConflict,
)
from app.egress.settings import GateFailureSettings
from app.egress.slicing import SliceError, SourceSlice, TreeSitterSliceExtractor

__all__ = [
    "ClassificationDecision",
    "DataClassifier",
    "EgressAuditEntry",
    "EgressDecision",
    "EgressGate",
    "EgressPolicy",
    "EgressRequest",
    "ForwardProxyError",
    "GateFailureSettings",
    "GitleaksTextDetector",
    "InMemoryEgressAuditSink",
    "InMemoryRoundProgressStore",
    "LedgerEgressAuditSink",
    "LedgerRoundCommitter",
    "MinimalFinding",
    "ModelBClientRoundRequest",
    "ModelBForwardProxyClient",
    "ModelBRoundExecutor",
    "MutualTLS13Transport",
    "PresidioTextDetector",
    "prepare_language_model_tool_payload",
    "prepare_mcp_client_payload",
    "prepare_pr_comment_payload",
    "prepare_vscode_lm_payload",
    "RedactionResult",
    "Redactor",
    "RepositoryLabel",
    "RoundReplayConflict",
    "SliceError",
    "SourceSlice",
    "TreeSitterSliceExtractor",
    "VerifiedModelBRound",
    "build_minimal_payload",
]
