from __future__ import annotations

import math

import pytest

from sastrike.config import AgentModelEntry, EstimatorConfig, EstimatorPass, ModelsConfig, PriceEntry
from sastrike.contracts import AnalysisSet
from sastrike.governor.calibration import CalibrationFactors
from sastrike.governor.estimator import estimate


def _aset(included_tokens: int) -> AnalysisSet:
    return AnalysisSet(
        target_root="/tmp/target",
        stacks=[],
        entries=[],
        included_files=10,
        included_bytes=included_tokens * 4,
        included_tokens=included_tokens,
        excluded_files=0,
        excluded_by_reason={},
        rules_source="config/sastrike.yaml",
    )


def _models_cfg() -> ModelsConfig:
    return ModelsConfig(
        agents={
            "sast": AgentModelEntry(provider="openai", model="gpt-5", max_output_tokens=16000),
            "auditor": AgentModelEntry(provider="openai", model="gpt-5", max_output_tokens=16000),
            "report": AgentModelEntry(provider="openai", model="gpt-5-mini", max_output_tokens=8000),
        },
        prices={
            "gpt-5": PriceEntry(input=1.25, cached_input=0.125, output=10.0),
            "gpt-5-mini": PriceEntry(input=0.25, cached_input=0.025, output=2.0),
        },
        reasoning_model_prefixes=["gpt-5"],
        temperature_unsupported_prefixes=["gpt-5"],
        estimator=EstimatorConfig(
            passes={
                "sast": EstimatorPass(input_multiplier=1.0, output_ratio=0.2),
                "auditor": EstimatorPass(input_multiplier=0.5, output_ratio=0.1),
                "report": EstimatorPass(input_multiplier=0.1, output_ratio=0.5),
            },
            fixed_overhead_tokens=1000,
        ),
    )


def test_estimate_hand_computed():
    """Hand-computed example (numbers chosen so every multiplication is exact):

    included_tokens = 100_000, fixed_overhead = 1000.

    sast:    input = 100_000*1.0 + 1000 = 101_000, output = 101_000*0.2 = 20_200
             usd = (101_000*1.25 + 20_200*10.00) / 1e6 = (126_250 + 202_000)/1e6 = 0.328_250
    auditor: input = 100_000*0.5 + 1000 = 51_000,  output = 51_000*0.1 = 5_100
             usd = (51_000*1.25 + 5_100*10.00) / 1e6 = (63_750 + 51_000)/1e6 = 0.114_750
    report:  input = 100_000*0.1 + 1000 = 11_000,  output = 11_000*0.5 = 5_500
             usd = (11_000*0.25 + 5_500*2.00) / 1e6 = (2_750 + 11_000)/1e6 = 0.013_750

    subtotal_usd = 0.328250 + 0.115875 + 0.013750 = 0.457875

    calibration: sast=1.2, auditor=1.0 (default, missing key), report=0.8
    calibrated_subtotal = 0.328250*1.2 + 0.114750*1.0 + 0.013750*0.8
                         = 0.393900 + 0.115875 + 0.011000 = 0.520775

    safety_factor = 1.5 -> total_usd = 0.520775 * 1.5 = 0.781163
    """
    aset = _aset(100_000)
    models_cfg = _models_cfg()
    calibration = CalibrationFactors()
    calibration["sast"] = 1.2
    calibration["report"] = 0.8
    # auditor deliberately left unset -> must default to 1.0

    result = estimate(aset, models_cfg, budget_usd=1.0, safety_factor=1.5, calibration=calibration, cache_hit_fraction=0.0)

    by_agent = {a.agent: a for a in result.per_agent}
    assert by_agent["sast"].input_tokens == 101_000
    assert by_agent["sast"].output_tokens == 20_200
    assert by_agent["sast"].usd == pytest.approx(0.328250)
    # The Auditor is a fraction of the SAST input, not of the raw analysis set — it re-reads a
    # window around every finding (measured ~1.3x the scanner on a real full scan).
    assert by_agent["auditor"].input_tokens == math.ceil(0.5 * by_agent["sast"].input_tokens) + 1_000
    assert by_agent["auditor"].output_tokens == 5_150
    assert by_agent["auditor"].usd == pytest.approx(0.115875)
    assert by_agent["report"].input_tokens == 11_000
    assert by_agent["report"].output_tokens == 5_500
    assert by_agent["report"].usd == pytest.approx(0.013750)

    assert result.included_tokens == 100_000
    assert result.subtotal_usd == pytest.approx(0.457875)
    assert result.safety_factor == pytest.approx(1.5)
    assert result.calibration_factor == pytest.approx(0.520775 / 0.457875)
    assert result.total_usd == pytest.approx(0.781163)
    assert result.budget_usd == pytest.approx(1.0)
    assert result.within_budget is True  # 0.781163 <= 1.0
    assert result.within_budget == (result.total_usd <= result.budget_usd)
    assert len(result.explanation) >= 3
    assert all(isinstance(line, str) and line for line in result.explanation)


def test_within_budget_true_and_false():
    aset = _aset(10_000)
    models_cfg = _models_cfg()
    calibration = CalibrationFactors()

    cheap = estimate(aset, models_cfg, budget_usd=1000.0, safety_factor=1.0, calibration=calibration)
    assert cheap.within_budget is True

    expensive = estimate(aset, models_cfg, budget_usd=0.0000001, safety_factor=1.0, calibration=calibration)
    assert expensive.within_budget is False


def test_safety_factor_is_floored_at_one():
    aset = _aset(10_000)
    models_cfg = _models_cfg()
    calibration = CalibrationFactors()

    result = estimate(aset, models_cfg, budget_usd=1000.0, safety_factor=0.3, calibration=calibration)
    assert result.safety_factor == pytest.approx(1.0)


def test_only_estimator_passes_agents_are_estimated():
    aset = _aset(10_000)
    models_cfg = _models_cfg()  # 'researcher', 'pt', 'orchestrator' are not in estimator.passes
    calibration = CalibrationFactors()

    result = estimate(aset, models_cfg, budget_usd=1000.0, safety_factor=1.0, calibration=calibration)
    agents = {a.agent for a in result.per_agent}
    assert agents == {"sast", "auditor", "report"}


# ---------------------------------------------------------------- slice_tokens / sweep_tokens


def test_slice_tokens_hand_computed():
    """Hand-computed example (models_cfg from `_models_cfg()`: sast input_multiplier=1.0,
    fixed_overhead=1000; expected_findings default 20):

    sast:    input = (50_000 + 10_000)*1.0 + 1000 = 61_000, output = 61_000*0.2 = 12_200
    auditor: input = 0.5*sast_input + 1000, output = input*0.1  (a fraction of the SCANNER's input,
             (0.5 = the fixture's auditor input_multiplier, now read from config instead of a
              hardcoded 0.15 — measured reality on a real full scan was ~1.3x the sast input)
    report:  input = ceil(20/15)=2 batches * 4_000 + 1000 = 9_000, output = 9_000*0.5 = 4_500
    """
    aset = _aset(999_999)  # included_tokens must be ignored entirely in slice-token mode
    models_cfg = _models_cfg()
    calibration = CalibrationFactors()

    result = estimate(
        aset, models_cfg, budget_usd=1000.0, safety_factor=1.0, calibration=calibration,
        slice_tokens=50_000, sweep_tokens=10_000,
    )

    by_agent = {a.agent: a for a in result.per_agent}
    assert by_agent["sast"].input_tokens == 61_000
    assert by_agent["sast"].output_tokens == 12_200
    assert by_agent["auditor"].input_tokens == 31_500
    assert by_agent["auditor"].output_tokens == 3_150
    assert by_agent["report"].input_tokens == 9_000
    assert by_agent["report"].output_tokens == 4_500
    assert any("slice-based" in line for line in result.explanation)


def test_slice_tokens_without_sweep_tokens_defaults_to_zero():
    aset = _aset(999_999)
    models_cfg = _models_cfg()
    calibration = CalibrationFactors()

    result = estimate(
        aset, models_cfg, budget_usd=1000.0, safety_factor=1.0, calibration=calibration, slice_tokens=50_000
    )
    by_agent = {a.agent: a for a in result.per_agent}
    assert by_agent["sast"].input_tokens == 50_000 + 1000


def test_slice_tokens_report_scales_with_expected_findings():
    aset = _aset(999_999)
    models_cfg = _models_cfg()
    calibration = CalibrationFactors()

    result_few = estimate(
        aset, models_cfg, budget_usd=1000.0, safety_factor=1.0, calibration=calibration,
        slice_tokens=1_000, sweep_tokens=0, expected_findings=15,
    )
    result_many = estimate(
        aset, models_cfg, budget_usd=1000.0, safety_factor=1.0, calibration=calibration,
        slice_tokens=1_000, sweep_tokens=0, expected_findings=16,
    )
    few_report = next(a for a in result_few.per_agent if a.agent == "report")
    many_report = next(a for a in result_many.per_agent if a.agent == "report")
    assert few_report.input_tokens == 1 * 4000 + 1000  # 1 batch of <=15
    assert many_report.input_tokens == 2 * 4000 + 1000  # 16 findings needs a 2nd batch


def test_slice_tokens_zero_expected_findings():
    aset = _aset(999_999)
    models_cfg = _models_cfg()
    calibration = CalibrationFactors()

    result = estimate(
        aset, models_cfg, budget_usd=1000.0, safety_factor=1.0, calibration=calibration,
        slice_tokens=1_000, sweep_tokens=0, expected_findings=0,
    )
    report = next(a for a in result.per_agent if a.agent == "report")
    assert report.input_tokens == 1000  # fixed_overhead only, 0 batches


def test_slice_tokens_none_keeps_phase1_behaviour():
    """When slice_tokens is omitted, behaviour is identical to the included_tokens-driven formula —
    i.e. the exact numbers from test_estimate_hand_computed."""
    aset = _aset(100_000)
    models_cfg = _models_cfg()
    calibration = CalibrationFactors()
    calibration["sast"] = 1.2
    calibration["report"] = 0.8

    result = estimate(aset, models_cfg, budget_usd=1.0, safety_factor=1.5, calibration=calibration, cache_hit_fraction=0.0)
    by_agent = {a.agent: a for a in result.per_agent}
    assert by_agent["sast"].input_tokens == 101_000
    # The Auditor is a fraction of the SAST input, not of the raw analysis set — it re-reads a
    # window around every finding (measured ~1.3x the scanner on a real full scan).
    assert by_agent["auditor"].input_tokens == math.ceil(0.5 * by_agent["sast"].input_tokens) + 1_000
    assert by_agent["report"].input_tokens == 11_000
    assert result.total_usd == pytest.approx(0.781163)


def test_cache_hit_fraction_lowers_cost_without_changing_tokens():
    """Prompt caching is what makes a tool-loop run affordable: the re-sent conversation is served at
    ~1/10th the input price. Measured 71% cached on a full scan of a mid-size Laravel app."""
    aset = _aset(included_tokens=100_000)
    cfg = _models_cfg()
    no_cache = estimate(aset, cfg, budget_usd=100, safety_factor=1.0, calibration=CalibrationFactors(), cache_hit_fraction=0.0)
    cached = estimate(aset, cfg, budget_usd=100, safety_factor=1.0, calibration=CalibrationFactors(), cache_hit_fraction=0.71)
    a = {x.agent: x for x in no_cache.per_agent}
    b = {x.agent: x for x in cached.per_agent}
    assert a["sast"].input_tokens == b["sast"].input_tokens      # same work
    assert b["sast"].usd < a["sast"].usd                          # cheaper
    assert cached.total_usd < no_cache.total_usd


def test_each_step_is_priced_with_the_price_of_its_own_model() -> None:
    """The Auditor can run on another model than the scanner: its row must be counted at that model's
    price, not at the scanner's."""
    from sastrike.router.base import Usage
    from sastrike.router.pricing import usd_for

    cheap = PriceEntry(input=0.4, cached_input=0.1, output=1.6)
    cfg = _models_cfg().for_provider("openrouter", "gpt-5", auditor_model="vendor/audit-model", prices={"vendor/audit-model": cheap})
    result = estimate(_aset(100_000), cfg, 100.0, 1.0, CalibrationFactors(), cache_hit_fraction=0.5)

    rows = {row.agent: row for row in result.per_agent}
    assert rows["sast"].model == "gpt-5" and rows["auditor"].model == "vendor/audit-model"
    for agent, price in (("sast", cfg.prices["gpt-5"]), ("auditor", cheap)):
        row = rows[agent]
        usage = Usage(input_tokens=row.input_tokens, output_tokens=row.output_tokens, cached_input_tokens=row.input_tokens // 2)
        assert row.usd == pytest.approx(usd_for(usage, price))
    assert result.subtotal_usd == pytest.approx(sum(row.usd for row in result.per_agent))

