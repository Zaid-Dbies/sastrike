"""Pydantic response models for the live-verify step: the model returns a LiveVerifyPlan (what to
request and what would prove the finding real) and, after Sastrike runs the safe steps, a LiveVerdict
(real | fake | unsure | skipped). These are the ONLY structured outputs the live-verify model call
produces."""
from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

from sastrike.contracts.finding import Confidence


class PlannedStep(BaseModel):
    method: str = "GET"
    path: str = Field(description="Relative path+query joined onto the target base URL, e.g. /api/user/2")
    account_label: str | None = Field(default=None, description="Which stored account to be logged in as")
    state_changing: bool = Field(default=False, description="True if this changes data (POST/PUT/PATCH, or a state-changing GET)")
    destructive: bool = Field(default=False, description="True if this could delete/damage data — never do this")
    note: str = Field(max_length=300, description="Plain-language: what this step checks")


class LiveVerifyPlan(BaseModel):
    steps: list[PlannedStep] = Field(default_factory=list, max_length=10)
    proof_expectation: str = Field(max_length=500, description="What a reply proving the finding real looks like")
    needs_auth: bool = Field(default=False, description="True if the finding can only be checked while logged in")


LiveVerdictKind = Literal["real", "fake", "unsure", "skipped"]


class LiveVerdict(BaseModel):
    verdict: LiveVerdictKind
    reason: str = Field(max_length=800)
    proof_step_index: int | None = Field(default=None, description="Index into the sent steps that is the proof")
    confidence: Confidence
