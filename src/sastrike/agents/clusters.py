"""Clustering candidate/validated findings into one review unit per root cause, for the Auditor.

Key = (path, category_family, symbol or a ~7-line window bucket) so findings on the same file, about
the same class of bug, within a small vertical window of each other, collapse into one cluster — even
if an engine and the AI SAST disagree by a couple of lines about exactly where the sink is. Members are
sorted deterministic-engines-first (so the Auditor reads the most trustworthy evidence first), then by
line, then by fingerprint for stability.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field

from sastrike.contracts.finding import Engine, Finding, FindingStatus
from sastrike.eval.families import family_name

# Deterministic (non-AI) engines sort before the AI-produced ones within a cluster.
_AI_ENGINES = {Engine.AI_SAST, Engine.AUDITOR}

_EXCLUDED_STATUSES = {FindingStatus.REJECTED, FindingStatus.DROPPED}

WINDOW_LINES = 7


def category_family(category: str) -> str:
    """Category -> clustering family (e.g. "crypto"/"weak-crypto" -> "crypto"). The table itself lives
    in `sastrike.eval.families` (the single category-family vocabulary shared with `sastrike.eval.score`)
    — this is a thin, name-stable wrapper so existing callers/tests keep working unchanged."""
    return family_name(category)


def _engine_rank(engine: Engine | str) -> int:
    return 1 if engine in _AI_ENGINES else 0


@dataclass
class Cluster:
    id: str
    key: tuple[str, str, str]
    findings: list[Finding] = field(default_factory=list)

    @property
    def path(self) -> str:
        return self.key[0]

    @property
    def family(self) -> str:
        return self.key[1]

    @property
    def unit(self) -> str:
        """Checkpoint unit for this cluster. Keyed by the stable id (sha1 of the cluster key), never by
        batch position: rejections drop findings from `cluster_findings`, which shifts positions."""
        return f"audit:{self.id}"

    @property
    def canonical(self) -> Finding:
        """The cluster's leading member (engine-first, then by line) — used as the default
        canonical finding if the Auditor's verdict doesn't name a valid one."""
        return self.findings[0]


def _cluster_key(f: Finding) -> tuple[str, str, str]:
    symbol = f.location.symbol
    bucket = symbol if symbol else f"line:{f.location.start_line // WINDOW_LINES}"
    return (f.location.path, category_family(f.category), bucket)


def cluster_findings(findings: list[Finding]) -> list[Cluster]:
    """Group findings into review clusters. REJECTED/DROPPED findings never participate — they are
    already settled and would only waste Auditor budget."""
    groups: dict[tuple[str, str, str], list[Finding]] = {}
    for f in findings:
        if f.status in _EXCLUDED_STATUSES:
            continue
        groups.setdefault(_cluster_key(f), []).append(f)

    clusters: list[Cluster] = []
    for key, members in groups.items():
        members_sorted = sorted(
            members,
            key=lambda f: (_engine_rank(f.engine), str(f.engine), f.location.start_line, f.fingerprint),
        )
        digest = hashlib.sha1("|".join(key).encode("utf-8")).hexdigest()
        clusters.append(Cluster(id=digest, key=key, findings=members_sorted))

    clusters.sort(key=lambda c: (c.path, c.findings[0].location.start_line, c.id))
    return clusters
