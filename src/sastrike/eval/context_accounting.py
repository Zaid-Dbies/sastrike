"""Offline token accounting for AI-scan prompts: how much we would send vs how much unique code there
is. Free — reads the index and the source, calls no model. Same code path as the real runner."""

from __future__ import annotations

from collections import Counter
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from sastrike.agents.context import (
    CHARS_PER_TOKEN,
    build_shared_sweep_contexts,
    build_slice_context,
    render_slice_prompt,
)
from sastrike.agents.global_context import build_global_security_context
from sastrike.agents.sast_runner import SLICE_MAX_TOKENS, SWEEP_MAX_TOKENS
from sastrike.index.db import CodeIndexDB
from sastrike.index.slices import shared_files


def context_stats(
    db: CodeIndexDB, source_root: Path, *, threshold: int = 3, redesign: bool = True,
    run_dir: Path | None = None,
) -> dict[str, Any]:
    """redesign=True measures the current shape (module-specific extracts of shared files + one Global
    Security Context per run). redesign=False measures the old shape (whole files, no global context) —
    same index, same code path, so before/after are directly comparable. sent_tokens/duplication count
    the global context once PER SLICE — the raw, per-request figure (it is re-sent every request; only
    caching, a price effect, avoids re-billing it, and that isn't measured here). sent_tokens_global_once/
    duplication_global_once instead count the byte-identical global-context prefix ONCE across the whole
    run (counting it per request conflates "re-sent" with "cached" and makes the ≤2x
    duplication target arithmetically impossible — e.g. 52 slices x 7.4k tokens ~= 4.5x from the global
    context alone, before a single module file is counted). For redesign=False there is no global
    context, so the two pairs are identical."""
    run = SimpleNamespace(run_dir=run_dir or source_root)
    slices = db.slices()
    shared = shared_files(slices, threshold) if redesign else frozenset()
    gctx = build_global_security_context(db, slices, source_root, threshold) if redesign else None

    contexts = [
        build_slice_context(db, run, sl, max_tokens=SLICE_MAX_TOKENS, redacted_root=source_root, shared=shared)
        for sl in slices
    ]
    # redesign only: the shared-file sweep — whatever the whole-file prompts showed that no module
    # extract / the global context now shows, reviewed once (build_shared_sweep_contexts). Counted in
    # sent tokens like any other unit. (The indexed-only sweep is identical before/after and not counted.)
    shared_sweep = (
        build_shared_sweep_contexts(db, run, slices, contexts, redacted_root=source_root, global_ctx=gctx,
                                    max_tokens=SWEEP_MAX_TOKENS)
        if redesign else []
    )

    sent = 0
    sweep_tokens = 0
    max_slice = 0
    seen_whole: Counter[str] = Counter()
    unique: dict[str, int] = {}

    for ctx in contexts + shared_sweep:
        msgs = render_slice_prompt(ctx, gctx)
        tokens = int(sum(len(m.content) for m in msgs[1:]) / CHARS_PER_TOKEN)  # system prompt excluded
        sent += tokens
        if ctx.slice_id.startswith("shared-sweep:"):
            sweep_tokens += tokens
        max_slice = max(max_slice, tokens)
        for f in ctx.files:
            seen_whole[f.path] += 1
            fp = source_root / f.path
            if f.path not in unique and fp.is_file():
                unique[f.path] = int(len(fp.read_text(encoding="utf-8", errors="replace")) / CHARS_PER_TOKEN)

    units = len(contexts) + len(shared_sweep)
    unique_tokens = sum(unique.values())
    global_tokens = gctx.tokens if gctx else 0
    # The global context is one byte-identical prefix, sent with every unit's request but priced/cached
    # once as a run-level artifact — subtract out the (units - 1) re-sends past the first to get the
    # "counted once" figure the ≤2x duplication target is against.
    sent_global_once = sent - global_tokens * max(units - 1, 0)

    return {
        "slices": len(slices),
        "shared_sweep_batches": len(shared_sweep),
        "shared_sweep_tokens": sweep_tokens,
        "unique_files": len(unique),
        "unique_tokens": unique_tokens,
        "sent_tokens": sent,
        "duplication": round(sent / unique_tokens, 2) if unique_tokens else 0.0,
        "sent_tokens_global_once": sent_global_once,
        "duplication_global_once": round(sent_global_once / unique_tokens, 2) if unique_tokens else 0.0,
        "global_context_tokens": global_tokens,
        "max_slice_tokens": max_slice,
        "top_repeated": [[p, n] for p, n in seen_whole.most_common(5)],
    }
