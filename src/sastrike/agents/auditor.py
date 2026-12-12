"""The Auditor: verifies, merges and re-scores clustered findings before a human ever sees them.

`AuditorAgent.audit()` sends one batch of clusters (their member findings + surrounding code + route/
sanitizer/FormRequest/model context) to the model and gets back one `AuditVerdict` per cluster.
`apply_audit_result()` turns those verdicts into updated `Finding`s by these rules:
true_positive keeps the canonical finding's status but refreshes
severity/confidence/cvss/corroborated_by; false_positive -> REJECTED; needs_manual/needs_dynamic ->
UNVERIFIED; duplicates get `duplicate_of` with status untouched. Every verdict's `evidence_lines` is
checked against the real (redacted-view) source the same way flow steps are validated — a verdict that
cites a line that doesn't exist is never trusted at face value, it's downgraded to needs_manual first.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from sastrike.agents.base import Agent
from sastrike.agents.boundary import render_single_line, truncate_snippet
from sastrike.agents.clusters import Cluster
from sastrike.agents.prompt_loader import compose_system_prompt, load_prompt
from sastrike.agents.schemas import AuditResult, AuditVerdict, FlowStepDraft
from sastrike.contracts.codeindex import SymbolKind
from sastrike.contracts.finding import CVSS31, Engine, Finding, FindingStatus, normalize_snippet
from sastrike.eval.families import family_name
from sastrike.index.db import enclosing_symbol
from sastrike.logging import get_logger
from sastrike.orchestrator.state import IllegalTransition, transition
from sastrike.router.base import ChatMessage

log = get_logger(__name__)

MAX_CLUSTERS_PER_BATCH = 8
MAX_BATCH_TOKENS = 60_000
SINK_WINDOW_LINES = 20
EVIDENCE_WINDOW_LINES = 3
CHARS_PER_TOKEN = 3.5
MAX_SYMBOL_WINDOW_LINES = 120
AUDITOR_MAX_TURNS = 5

# Canonical family labels (sastrike.eval.families) whose defect class is only meaningful with sanitizer
# facts: does *this* input reach the sink unsanitized. Non-injection families (access control, secrets,
# crypto, …) don't have a "sanitizer" concept -- they get guard/authz facts instead (see
# `build_cluster_block`).
_SANITIZER_FACT_FAMILIES = frozenset({
    family_name(c) for c in ("sqli", "xss", "command-injection", "path-traversal", "ssrf", "code-injection", "nosql")
})

_SEVERITY_SCORE = {
    "critical": 9.5,
    "high": 7.5,
    "medium": 5.0,
    "low": 3.0,
    "info": 0.0,
}


# ------------------------------------------------------------------------------------------- batching


def _cluster_token_estimate(cluster: Cluster) -> int:
    chars = sum(len(f.snippet) + len(f.description) for f in cluster.findings)
    chars += (MAX_SYMBOL_WINDOW_LINES + 1) * 80  # rough width of the (now finding-sized) context window
    return int(chars / CHARS_PER_TOKEN)


def batch_clusters(
    clusters: list[Cluster],
    *,
    max_per_batch: int = MAX_CLUSTERS_PER_BATCH,
    max_tokens: int = MAX_BATCH_TOKENS,
) -> list[list[Cluster]]:
    """Split clusters into batches of at most `max_per_batch`, cut early if the running token estimate
    would exceed `max_tokens`. `clusters` is expected pre-sorted path-major (as `cluster_findings`
    returns it), so consecutive clusters on the same file land in the same batch where possible."""
    batches: list[list[Cluster]] = []
    current: list[Cluster] = []
    current_tokens = 0
    for c in clusters:
        est = _cluster_token_estimate(c)
        if current and (len(current) >= max_per_batch or current_tokens + est > max_tokens):
            batches.append(current)
            current, current_tokens = [], 0
        current.append(c)
        current_tokens += est
    if current:
        batches.append(current)
    return batches


# --------------------------------------------------------------------------------------- context build


def _file_lines(root: Path, path: str) -> list[str] | None:
    try:
        text = (root / path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    return text.splitlines()


def _window(root: Path, path: str, center_line: int, radius: int) -> tuple[str, int, int, list[str]]:
    """Returns (numbered text, lo, hi, raw lines) for `center_line` +/- radius in `path` under `root`."""
    lines = _file_lines(root, path)
    if lines is None:
        return f"[could not read {path}]", center_line, center_line, []
    lo = max(1, center_line - radius)
    hi = min(len(lines), center_line + radius)
    raw = lines[lo - 1 : hi]
    numbered = "\n".join(f"{lo + i}| {t}" for i, t in enumerate(raw))
    return numbered, lo, hi, raw


def _evidence_line_ok(redacted_root: Path, step: FlowStepDraft, *, radius: int = EVIDENCE_WINDOW_LINES) -> bool:
    _, _, _, raw = _window(redacted_root, step.path, step.line, radius)
    if not raw or not step.snippet.strip():
        return False
    return normalize_snippet(step.snippet) in normalize_snippet("\n".join(raw))


def _needs_sanitizer_facts(family: str) -> bool:
    """True for injection-type families (sqli/xss/command-injection/path-traversal/ssrf/…) where "was
    this sanitized" is the deciding question. Other families (access, secret, crypto, …) get
    guard/authz facts instead -- listing sanitizer nodes there is noise, not evidence."""
    return family in _SANITIZER_FACT_FAMILIES


def _routes_for_symbol(db: Any, symbol: Any, path: str) -> list[Any]:
    routes: list[Any] = []
    seen: set[str] = set()
    for r in db.routes():
        matches_symbol = symbol is not None and r.handler_symbol_id == symbol.id
        matches_file = r.location.path == path
        if (matches_symbol or matches_file) and r.id not in seen:
            routes.append(r)
            seen.add(r.id)
    return routes


def _guard_nodes(db: Any, symbol: Any) -> list[Any]:
    if symbol is None:
        return []
    return [n for n in db.taint_nodes(symbol_id=symbol.id) if n.role in ("sanitizer", "guard")]


def _finding_window(db: Any, root: Path, path: str, line: int) -> tuple[str, int, int, list[str]]:
    """Context sized to the finding: its enclosing function/method span when that fits within
    MAX_SYMBOL_WINDOW_LINES, else a fixed +/-SINK_WINDOW_LINES window around the finding line. The
    deciding line is often elsewhere in the same function; a 400-line function is still capped."""
    sym = enclosing_symbol(db, path, line)
    if sym is not None and sym.kind in (SymbolKind.FUNCTION, SymbolKind.METHOD):
        start = sym.location.start_line
        end = sym.location.end_line or start
        if end - start + 1 <= MAX_SYMBOL_WINDOW_LINES:
            lines = _file_lines(root, path)
            if lines is None:
                return f"[could not read {path}]", start, end, []
            lo = max(1, start)
            hi = min(len(lines), end)
            raw = lines[lo - 1 : hi]
            numbered = "\n".join(f"{lo + i}| {t}" for i, t in enumerate(raw))
            return numbered, lo, hi, raw
    return _window(root, path, line, SINK_WINDOW_LINES)


def _sibling_comparison(db: Any, symbol: Any, path: str) -> list[str]:
    """One line per route in `symbol`'s module (its class, for a method; its file, for a free function),
    comparing whether each has an authorization/guard check -- "four of these check ownership and one
    does not" is exactly the pattern the Auditor otherwise burns tool turns rediscovering. Returns []
    when the module has fewer than 2 routes (nothing to compare)."""
    if symbol is None:
        return []
    symbols_by_id = {s.id: s for s in db.symbols(file=path)}
    module_routes: list[tuple[Any, Any]] = []
    for r in db.routes():
        if not r.handler_symbol_id:
            continue
        hsym = symbols_by_id.get(r.handler_symbol_id)
        if hsym is None:
            continue
        same_class = symbol.parent_id is not None and hsym.parent_id == symbol.parent_id
        same_file_free_function = symbol.parent_id is None and hsym.location.path == path
        if same_class or same_file_free_function:
            module_routes.append((r, hsym))
    if len(module_routes) < 2:
        return []

    out: list[str] = []
    for r, hsym in module_routes:
        authz_nodes = [n for n in db.taint_nodes(symbol_id=hsym.id) if n.role == "guard" or n.sub_kind == "authz_check"]
        authz = ", ".join(f"{n.sub_kind}@{n.location.start_line}" for n in authz_nodes)
        out.append(
            f"{','.join(r.methods)} {render_single_line(r.path)} → {authz or 'no authorization call'}  "
            f"middleware={render_single_line(r.middleware)}"
        )
    return out


def _blade_flags(db: Any, path: str) -> dict | None:
    if not path.endswith(".blade.php"):
        return None
    for s in db.symbols(file=path):
        if s.kind == SymbolKind.VIEW and s.attrs:
            return s.attrs
    return None


def _form_request_and_model_attrs(db: Any, path: str, window_text: str) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    local = [s for s in db.symbols(file=path) if s.kind in (SymbolKind.FORM_REQUEST, SymbolKind.MODEL)]
    referenced: list[Any] = []
    for kind in (SymbolKind.FORM_REQUEST, SymbolKind.MODEL):
        referenced.extend(db.symbols(kind=kind.value))
    for s in [*local, *referenced]:
        if s.id in seen:
            continue
        if s not in local and s.name not in window_text:
            continue
        seen.add(s.id)
        out.append(f"{s.qualified_name} ({s.kind.value}): {s.attrs}")
    return out


def _flow_summary(f: Finding) -> str:
    if not f.flow:
        return "(no flow provided)"
    return " -> ".join(f"{step.kind}@{step.location.path}:{step.location.start_line}" for step in f.flow)


def build_cluster_block(cluster: Cluster, db: Any, redacted_root: Path, agent: Agent) -> str:
    """One cluster's worth of the Auditor's user message: header + members + sink window + route/
    sibling-endpoint/sanitizer/Blade/FormRequest context. The sink window is the only untrusted-wrapped
    part — it is the only piece that is raw analyzed code. After the routes block, sibling endpoints in
    the same module (if any) are listed for authz comparison. The guard/sanitizer block's heading is
    family-conditional: injection-type families (`_needs_sanitizer_facts`) get the full
    "sanitizer/guard nodes in this symbol:" list; other families (access, secret, crypto, ...) get only
    the guard-role nodes under "authorization/guard nodes in this symbol:", since a sanitizer node
    isn't evidence for those defect classes."""
    canonical = cluster.canonical
    path = canonical.location.path
    line = canonical.location.start_line

    numbered_window, lo, hi, raw = _finding_window(db, redacted_root, path, line)
    symbol = enclosing_symbol(db, path, line)
    routes = _routes_for_symbol(db, symbol, path)
    siblings = _sibling_comparison(db, symbol, path)
    guards = _guard_nodes(db, symbol)
    blade = _blade_flags(db, path)
    fr_model = _form_request_and_model_attrs(db, path, "\n".join(raw))

    lines = [f"## cluster {cluster.id} ({path}:{line}, family={cluster.family})", "members:"]
    members: list[str] = []
    for f in cluster.findings:
        members.append(
            f"- fingerprint={f.fingerprint} engine={f.engine} rule={f.rule_id} severity={f.severity.value} "
            f"confidence={f.confidence.value} status={f.status.value}"
        )
        members.append(f"  snippet: {truncate_snippet(f.snippet)!r}")
        members.append(f"  flow: {_flow_summary(f)}")
    # Member snippets are target text (engine/index/AI output): untrusted, truncated before wrapping.
    lines.append(agent.as_untrusted("\n".join(members), source=f"cluster-members:{cluster.id}"))

    lines.append("routes reaching this symbol:" if routes else "routes reaching this symbol: (none found)")
    for r in routes:
        lines.append(
            f"- {','.join(r.methods)} {render_single_line(r.path)} middleware={render_single_line(r.middleware)} "
            f"auth_required={r.auth_required}"
        )

    if siblings:
        lines.append("sibling endpoints (same module):")
        lines.extend(f"- {s}" for s in siblings)

    if _needs_sanitizer_facts(cluster.family):
        heading, nodes = "sanitizer/guard nodes in this symbol:", guards
    else:
        heading, nodes = "authorization/guard nodes in this symbol:", [g for g in guards if g.role == "guard"]
    if nodes:
        lines.append(heading)
        guard_lines = [
            f"- {g.role} {g.sub_kind} @ {g.location.path}:{g.location.start_line}: {truncate_snippet(g.snippet)!r}"
            for g in nodes
        ]
        lines.append(agent.as_untrusted("\n".join(guard_lines), source="index:guard-nodes"))

    if blade is not None:
        lines.append(f"blade escape flags: {blade}")

    if fr_model:
        lines.append("form request rules / model attrs:")
        lines.extend(f"- {x}" for x in fr_model)

    header = "\n".join(lines)
    window = agent.as_untrusted(numbered_window, source=f"file:{path}")
    return f"{header}\nsink window (lines {lo}-{hi}):\n{window}"


# --------------------------------------------------------------------------------------------- agent


class AuditorAgent(Agent):
    def system_prompt(self) -> str:
        return compose_system_prompt(load_prompt("auditor.md"))

    def build_messages(self, clusters: list[Cluster], db: Any, redacted_root: Path) -> list[ChatMessage]:
        """The exact messages `audit()` sends for one batch (also used by `sastrike egress-preview`)."""
        blocks = [build_cluster_block(c, db, redacted_root, self) for c in clusters]
        user_content = (
            f"Audit the following {len(clusters)} cluster(s). Return exactly one AuditVerdict per "
            f"cluster_id. Everything needed for most verdicts is above; call tools only when a decisive "
            f"line is missing.\n\n" + "\n\n".join(blocks)
        )
        return [
            ChatMessage(role="system", content=self.system_prompt()),
            ChatMessage(role="user", content=user_content),
        ]

    async def audit(
        self,
        clusters: list[Cluster],
        db: Any,
        redacted_root: Path,
        *,
        tools: list[Any] | None = None,
        cache_key: str | None = None,
        max_turns: int = AUDITOR_MAX_TURNS,
    ) -> AuditResult:
        self.set_status("working", task=f"auditing {len(clusters)} cluster(s)")
        messages = self.build_messages(clusters, db, redacted_root)
        result = await self.router.complete_with_tools(
            agent=self.name,
            phase="audit",
            messages=messages,
            response_model=AuditResult,
            tools=tools or [],
            max_turns=max_turns,
            cache_key=cache_key,
        )
        return result.parsed


# -------------------------------------------------------------------------------------- verdict apply


def _safe_transition(f: Finding, to: FindingStatus, note: str) -> Finding:
    if f.status == to:
        return f.model_copy(update={"validation_note": note})
    try:
        return transition(f, to, note)
    except IllegalTransition:
        log.warning("auditor.illegal_transition", fingerprint=f.fingerprint, from_status=f.status.value, to=to.value)
        return f.model_copy(update={"validation_note": note})


def _apply_verdict_to_canonical(
    canonical: Finding, cluster: Cluster, verdict: AuditVerdict, effective_verdict: str, *, evidence_ok: bool
) -> Finding:
    engines: list[Engine] = []
    for m in cluster.findings:
        try:
            engines.append(Engine(str(m.engine)))
        except ValueError:
            continue
    corroborated_by = sorted(set(engines), key=str)

    extra = dict(canonical.extra)
    extra["audit_reasoning"] = verdict.reasoning
    extra["audit_mitigations_present"] = verdict.mitigations_present

    update: dict[str, Any] = {
        "confidence": verdict.confidence,
        "severity": verdict.severity,
        "corroborated_by": corroborated_by,
        "extra": extra,
    }
    if verdict.cvss_vector:
        score = canonical.cvss.base_score if canonical.cvss else _SEVERITY_SCORE.get(verdict.severity.value, 5.0)
        update["cvss"] = CVSS31(vector=verdict.cvss_vector, base_score=score)
    canonical = canonical.model_copy(update=update)

    if effective_verdict == "true_positive":
        # A true_positive whose evidence lines all checked out against the real source IS a (stronger)
        # validation pass -- promote a canonical that only failed the mechanical snippet-window check
        # earlier. VALIDATED simply stays VALIDATED (no-op).
        if canonical.status == FindingStatus.UNVERIFIED and evidence_ok:
            return _safe_transition(canonical, FindingStatus.VALIDATED, verdict.reasoning)
        return canonical.model_copy(update={"validation_note": verdict.reasoning})

    if effective_verdict == "false_positive":
        return _safe_transition(canonical, FindingStatus.REJECTED, verdict.reasoning)

    # needs_manual / needs_dynamic
    extra2 = dict(canonical.extra)
    extra2["audit_verdict"] = effective_verdict
    canonical = canonical.model_copy(update={"extra": extra2})
    return _safe_transition(canonical, FindingStatus.UNVERIFIED, verdict.reasoning)


def apply_audit_result(
    clusters_by_id: dict[str, Cluster], result: AuditResult, *, redacted_root: Path
) -> tuple[list[Finding], list[str]]:
    """Apply every verdict in `result` to its cluster. Returns (updated findings, warnings). Unknown
    cluster ids are ignored (warned); clusters that got no verdict at all are marked UNVERIFIED with
    a note."""
    updated: dict[str, Finding] = {}
    warnings: list[str] = []
    seen_cluster_ids: set[str] = set()

    for verdict in result.verdicts:
        cluster = clusters_by_id.get(verdict.cluster_id)
        if cluster is None:
            warnings.append(f"auditor: unknown cluster_id {verdict.cluster_id!r} in verdict -- ignored")
            continue
        seen_cluster_ids.add(verdict.cluster_id)

        by_fp = {f.fingerprint: f for f in cluster.findings}
        canonical = by_fp.get(verdict.canonical_fingerprint)
        if canonical is None:
            warnings.append(
                f"auditor: cluster {cluster.id} canonical_fingerprint {verdict.canonical_fingerprint!r} "
                f"is not a member of the cluster -- falling back to {cluster.canonical.fingerprint!r}"
            )
            canonical = cluster.canonical

        effective_verdict = verdict.verdict
        bad_evidence = [s for s in verdict.evidence_lines if not _evidence_line_ok(redacted_root, s)]
        if bad_evidence and effective_verdict != "needs_manual":
            warnings.append(
                f"auditor: cluster {cluster.id} verdict cited evidence line(s) that don't match the "
                f"source ({[f'{s.path}:{s.line}' for s in bad_evidence]}) -- downgraded to needs_manual"
            )
            effective_verdict = "needs_manual"

        canonical = _apply_verdict_to_canonical(
            canonical, cluster, verdict, effective_verdict, evidence_ok=not bad_evidence
        )
        updated[canonical.fingerprint] = canonical

        for fp in verdict.duplicates:
            if fp not in by_fp and fp != canonical.fingerprint:
                warnings.append(f"auditor: cluster {cluster.id} duplicate fingerprint {fp!r} not in cluster -- ignored")

        # A cluster IS the unit of "one root cause": every member that is not the canonical finding is a
        # duplicate of it, whether or not the model bothered to enumerate them. Relying on the model to
        # list them left ~20 of 23 duplicate pairs unmerged on a test run (Opengrep + AI reporting the
        # same sink), which is exactly the report noise the Auditor exists to remove. `corroborated_by`
        # on the canonical finding already records which engines agreed.
        for fp, member in by_fp.items():
            if fp == canonical.fingerprint or member.status in (FindingStatus.DROPPED, FindingStatus.REJECTED):
                continue
            updated[fp] = member.model_copy(update={"duplicate_of": canonical.fingerprint})

    for cid, cluster in clusters_by_id.items():
        if cid in seen_cluster_ids:
            continue
        for f in cluster.findings:
            nf = _safe_transition(f, FindingStatus.UNVERIFIED, "auditor gave no verdict")
            updated[nf.fingerprint] = nf
        warnings.append(f"auditor: cluster {cid} received no verdict -- members marked unverified")

    return list(updated.values()), warnings
