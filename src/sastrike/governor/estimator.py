"""Pre-flight cost estimate for a run: for each agent that reads the analysis set (per
`models_cfg.estimator.passes` — by default sast, auditor, report), estimate input/output tokens
from `AnalysisSet.included_tokens`, price them, then scale by max(safety_factor, 1.0) and that agent's
calibration factor (actual/estimated from past runs)."""

from __future__ import annotations

import math

from pydantic import BaseModel

from sastrike.config import ModelsConfig
from sastrike.contracts import AnalysisSet
from sastrike.governor.calibration import CalibrationFactors
from sastrike.router.base import Usage
from sastrike.router.pricing import price_for, usd_for


class AgentEstimate(BaseModel):
    agent: str
    model: str
    input_tokens: int
    output_tokens: int
    usd: float


class CostEstimate(BaseModel):
    run_id: str
    included_tokens: int
    per_agent: list[AgentEstimate]
    subtotal_usd: float
    safety_factor: float
    calibration_factor: float
    total_usd: float
    budget_usd: float
    within_budget: bool
    explanation: list[str]


def estimate(
    aset: AnalysisSet,
    models_cfg: ModelsConfig,
    budget_usd: float,
    safety_factor: float,
    calibration: CalibrationFactors,
    *,
    run_id: str = "",
    tokens_override: int | None = None,
    slice_tokens: int | None = None,
    sweep_tokens: int | None = None,
    expected_findings: int = 20,
    cache_hit_fraction: float = 0.71,
) -> CostEstimate:
    """`tokens_override`, when given, replaces `aset.included_tokens` as the token driver for every
    pass — this is how an INCREMENTAL run feeds the estimator `aset.changed_tokens` instead of the
    full analysis-set size, and gets an explanation line naming the baseline it's diffing against.

    `slice_tokens` (optionally paired with `sweep_tokens`), when given, switches to the
    per-agent-shaped model instead of the generic `included_tokens x pass.input_multiplier` one:
    - sast:    input = (slice_tokens + sweep_tokens) x passes['sast'].input_multiplier + overhead
               (slice_tokens is expected to already be the calibrated sum of slice est_tokens, e.g.
               sum(slice.est_tokens) x 1.1)
    - auditor: input = passes.auditor.input_multiplier x sast input + overhead (measured ~1.3x)
    - report:  input = 4_000 tokens per `expected_findings` findings, in batches of 15 (ceil), + overhead
    Any other agent in `passes` keeps the old `included_tokens`-driven formula. Ignored entirely when
    `slice_tokens` is None, so the generic behaviour (and its tests) is unchanged."""
    passes = models_cfg.estimator.passes
    fixed_overhead = models_cfg.estimator.fixed_overhead_tokens
    included_tokens = tokens_override if tokens_override is not None else aset.included_tokens
    effective_safety = max(safety_factor, 1.0)
    effective_sweep_tokens = sweep_tokens or 0

    per_agent: list[AgentEstimate] = []
    explanation: list[str] = [
        f"analysis set: {included_tokens:,} included tokens, safety factor {effective_safety:g}x"
    ]
    if tokens_override is not None:
        explanation.append(
            f"incremental: {aset.changed_files:,} of {aset.included_files:,} files changed "
            f"since run {aset.baseline_run_id}"
        )
    if slice_tokens is not None:
        explanation.append(
            f"slice-based: {slice_tokens:,} slice tokens + {effective_sweep_tokens:,} sweep tokens, "
            f"{expected_findings:,} expected findings"
        )

    subtotal_usd = 0.0  # raw, pre-safety/pre-calibration
    calibrated_subtotal_usd = 0.0  # raw x calibration, still pre-safety
    sast_input_tokens: int | None = None

    for agent, agent_pass in passes.items():
        agent_model_cfg = models_cfg.agents.get(agent)
        if agent_model_cfg is None:
            # No route configured for this pass -> nothing to estimate or charge; skip it.
            continue
        model = agent_model_cfg.model

        if slice_tokens is not None and agent == "sast":
            input_tokens = (
                math.ceil((slice_tokens + effective_sweep_tokens) * agent_pass.input_multiplier) + fixed_overhead
            )
            sast_input_tokens = input_tokens
        elif agent == "auditor" and sast_input_tokens is not None:
            # Fraction OF THE SAST INPUT, from config (measured ~1.3x: the Auditor re-reads a window
            # around every finding, so it consumes MORE than the scanner, not less).
            input_tokens = math.ceil(agent_pass.input_multiplier * sast_input_tokens) + fixed_overhead
        elif slice_tokens is not None and agent == "report":
            batches = math.ceil(max(expected_findings, 0) / 15) if expected_findings else 0
            input_tokens = batches * 4000 + fixed_overhead
        else:
            input_tokens = math.ceil(included_tokens * agent_pass.input_multiplier) + fixed_overhead
            if agent == "sast":
                # Also record it here: a dry run has no slices yet, but the Auditor's estimate must
                # still be a fraction of the SAST input rather than of the raw analysis set.
                sast_input_tokens = input_tokens
        output_tokens = math.ceil(input_tokens * agent_pass.output_ratio)

        price = price_for(model, models_cfg.prices)
        # Prompt caching: in a tool-calling loop the conversation is re-sent every turn and the provider
        # serves most of it from cache at ~1/10th the input price. Measured 71% on a full run of a
        # test app (sast 67%, auditor 74%); ignoring it over-estimated cost by ~2x.
        cached = math.floor(input_tokens * max(0.0, min(cache_hit_fraction, 1.0)))
        base_usd = usd_for(
            Usage(input_tokens=input_tokens, output_tokens=output_tokens, cached_input_tokens=cached), price
        )

        factor = calibration[agent]
        subtotal_usd += base_usd
        calibrated_subtotal_usd += base_usd * factor

        per_agent.append(
            AgentEstimate(agent=agent, model=model, input_tokens=input_tokens, output_tokens=output_tokens, usd=base_usd)
        )
        explanation.append(
            f"{agent}: {input_tokens:,} input tokens x {agent_pass.input_multiplier:g} pass + "
            f"{output_tokens:,} output tokens @ ${price.input:g}/M in, ${price.output:g}/M out = "
            f"${base_usd:.4f} (calibration x{factor:g})"
        )

    total_usd = calibrated_subtotal_usd * effective_safety
    # Single representative calibration factor across agents, weighted by their raw (pre-safety) cost;
    # algebraically total_usd == subtotal_usd * effective_safety * calibration_factor.
    calibration_factor = (calibrated_subtotal_usd / subtotal_usd) if subtotal_usd > 0 else 1.0
    within_budget = total_usd <= budget_usd

    explanation.append(
        f"subtotal ${subtotal_usd:.4f} x calibration {calibration_factor:.3f} x safety "
        f"{effective_safety:g} = total ${total_usd:.4f} (budget ${budget_usd:.4f}); "
        f"within budget: {within_budget}"
    )

    return CostEstimate(
        run_id=run_id,
        included_tokens=included_tokens,
        per_agent=per_agent,
        subtotal_usd=subtotal_usd,
        safety_factor=effective_safety,
        calibration_factor=calibration_factor,
        total_usd=total_usd,
        budget_usd=budget_usd,
        within_budget=within_budget,
        explanation=explanation,
    )


def estimate_live_verify(
    n_findings: int,
    models_cfg: ModelsConfig,
    budget_usd: float,
    calibration: CalibrationFactors,
    *,
    run_id: str = "",
    tokens_per_finding: int = 3000,
) -> CostEstimate:
    """Pre-flight cost estimate for `sastrike live verify`, so the cost gate goes through the
    estimator instead of a hard-coded per-finding guess. One
    LiveVerifyAgent pass (plan + judge) is roughly `tokens_per_finding` input tokens per finding --
    not calibrated from real telemetry yet (no live-verify runs have fed calibration.json), so this
    is a heuristic like the fixed_overhead/multiplier constants in `estimate()` were before their
    first calibration pass; it self-corrects once `update_calibration()` sees real live-verify spend
    (its `agent` field is `"live-verify"`, so it participates in the same calibration.json as sast/
    auditor/report).

    Priced through the `live-verify` entry in `models_cfg.agents` (model/provider) and
    `models_cfg.estimator.passes` (input_multiplier/output_ratio) -- see config/models.yaml. If
    either is missing, returns a $0 estimate rather than raising, so a config that hasn't been
    updated yet still runs (conservatively: it just doesn't warn about cost)."""
    agent = "live-verify"
    agent_pass = models_cfg.estimator.passes.get(agent)
    agent_model_cfg = models_cfg.agents.get(agent)
    explanation: list[str] = [f"live verify: {n_findings:,} finding(s)"]

    if agent_pass is None or agent_model_cfg is None:
        explanation.append(f"no {agent!r} pass/model configured in models.yaml; cost is $0.00")
        return CostEstimate(
            run_id=run_id,
            included_tokens=0,
            per_agent=[],
            subtotal_usd=0.0,
            safety_factor=1.0,
            calibration_factor=1.0,
            total_usd=0.0,
            budget_usd=budget_usd,
            within_budget=True,
            explanation=explanation,
        )

    model = agent_model_cfg.model
    input_tokens = math.ceil(n_findings * tokens_per_finding * agent_pass.input_multiplier)
    output_tokens = math.ceil(input_tokens * agent_pass.output_ratio)
    price = price_for(model, models_cfg.prices)
    base_usd = usd_for(Usage(input_tokens=input_tokens, output_tokens=output_tokens), price)

    factor = calibration[agent]
    total_usd = base_usd * factor
    within_budget = total_usd <= budget_usd

    explanation.append(
        f"{agent}: {input_tokens:,} input tokens x {agent_pass.input_multiplier:g} pass + "
        f"{output_tokens:,} output tokens @ ${price.input:g}/M in, ${price.output:g}/M out = "
        f"${base_usd:.4f} (calibration x{factor:g})"
    )
    explanation.append(
        f"total ${total_usd:.4f} (budget ${budget_usd:.4f}); within budget: {within_budget}"
    )

    return CostEstimate(
        run_id=run_id,
        included_tokens=input_tokens,
        per_agent=[
            AgentEstimate(agent=agent, model=model, input_tokens=input_tokens, output_tokens=output_tokens, usd=base_usd)
        ],
        subtotal_usd=base_usd,
        safety_factor=1.0,
        calibration_factor=factor,
        total_usd=total_usd,
        budget_usd=budget_usd,
        within_budget=within_budget,
        explanation=explanation,
    )
