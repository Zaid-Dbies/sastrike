"""Research Center schemas: topics to watch, advisories fetched about them, and the model's
structured research output (a digest plus draft suggestions the user reviews before anything is
adopted -- nothing is adopted by the Research Center itself)."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel


class Topic(BaseModel):
    id: int | None = None
    name: str  # "laravel/framework" or free text "laravel sanctum login bugs"
    kind: Literal["package", "custom"]
    ecosystem: str | None = None  # OSV ecosystem: "Packagist", "npm", "PyPI"; None for custom
    version: str | None = None
    source: Literal["suggested", "user"] = "user"


class Advisory(BaseModel):
    id: str  # "GHSA-...", "CVE-...", OSV id
    source: Literal["osv", "nvd"]
    topic: str
    summary: str
    details: str = ""
    severity: str | None = None
    published: str | None = None
    affected_versions: str | None = None
    url: str


class Suggestion(BaseModel):
    id: str  # "<run id>:<n>"
    kind: Literal["rule", "example", "prompt"]
    title: str
    content: str
    reason: str
    sources: list[str]
    stack: str | None = None
    category: str | None = None
    content_hash: str  # sha256 of kind + normalised content
    validated: bool | None = None  # rules only: opengrep --validate result; None = not a rule
    status: Literal["new", "approved", "rejected"] = "new"


class SuggestionDraft(BaseModel):  # what the model returns (no ids/hashes)
    kind: Literal["rule", "example", "prompt"]
    title: str
    content: str
    reason: str
    sources: list[str]
    stack: str | None = None
    category: str | None = None


class ResearchResult(BaseModel):  # the model's structured output
    digest_markdown: str
    suggestions: list[SuggestionDraft]
