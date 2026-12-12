"""FROZEN CONTRACTS — schema v1.

Everything in this package is shared by every agent, engine, the dashboard, SARIF, eval and the KB.
Changing a field here is a versioned change (bump SCHEMA_VERSION), never an ad-hoc edit.
Implementations code AGAINST these, not around them.
"""

SCHEMA_VERSION = "1"

from .codeindex import (  # noqa: F401
    CoverageEntry,
    CoverageStatus,
    EdgeKind,
    EngineRun,
    FeatureSlice,
    Flow,
    FlowEdge,
    IndexSummary,
    MiddlewareInfo,
    Reference,
    ReferenceKind,
    Route,
    SinkKind,
    SourceKind,
    Symbol,
    SymbolKind,
    TaintNode,
)
from .events import EventKind, StateEvent  # noqa: F401
from .finding import (  # noqa: F401
    CVSS31,
    Confidence,
    Engine,
    Finding,
    FindingStatus,
    FlowStep,
    LifecycleStatus,
    Location,
    Severity,
    compute_fingerprints,
    normalize_snippet,
)
from .index import (  # noqa: F401
    AnalysisSet,
    AnalysisSetEntry,
    ExclusionReason,
    Language,
    ScanMode,
    Stack,
    StackDetection,
)
from .messages import AgentMessage, MessageKind  # noqa: F401
