"""Local-only fine-tuning export of the user's own verdicts.

`sastrike kb export --format openai-jsonl --out PATH` writes one OpenAI chat-fine-tuning-style JSON
line per verdict (latest decision per fingerprint, across every selected project store) to a LOCAL
file. Nothing is uploaded and no training job is ever created here or anywhere else in Sastrike --
that would need a paid call, which this tool never makes on its own.

Selection: by default every project store except one listed in `cfg.kb.no_share_suggest` (the same
"no-share" list `sastrike kb share` already respects, via `sastrike.kb.share.is_no_share_project`); an
explicit `projects=[...]` (the CLI's repeatable `--project NAME`) overrides that, and can name a
no-share project (e.g. a private app) on purpose.

Each verdict becomes one line: a short code snippet (`start_line - 5 .. start_line + 5` from the
project's own recorded `target_root`, under `sastrike.safe_read`'s rules) run through the redactor, then the
user's actual decision as the "assistant" turn. A project kb created before roots were recorded (or opened only
via `ProjectKB.open(path)` directly, never through `open_project_kb(run)`) has no `target_root` in its
`meta` table -- for those, and for any verdict whose file can no longer be read, the snippet is
"(code unavailable)" and the verdict is still written (exporting less code is fine,
silently dropping a verdict the user decided on is not)."""

from __future__ import annotations

import json
import os
from pathlib import Path

from pydantic import BaseModel

from sastrike.kb.projects import list_project_files, project_name_from_stem, resolve_project
from sastrike.kb.share import is_no_share_project
from sastrike.kb.store import ProjectKB
from sastrike.logging import get_logger
from sastrike.redaction.redactor import Redactor
from sastrike.safe_read import safe_read_text
from sastrike.target.analysis_set import secret_file_spec

log = get_logger(__name__)

_SYSTEM_PROMPT = "You are Sastrike's SAST reviewer. Decide whether the finding is a real vulnerability."
_CODE_UNAVAILABLE = "(code unavailable)"
_SNIPPET_MARGIN = 5
_MAX_SNIPPET_FILE_BYTES = 10 * 1024 * 1024  # a source file this large is not a legitimate snippet target


class ExportResult(BaseModel):
    written: int
    skipped_no_snippet: int
    projects: list[str]


def _select_project_files(cfg, projects: list[str] | None) -> list[Path]:
    """Every `kb/projects/*.sqlite` file to export from. `projects` (the CLI's `--project NAME`,
    repeatable) is resolved with the same exact-name-or-full-stem rule every other `kb` subcommand
    uses (`sastrike.kb.projects.resolve_project` -- pure, CLI-independent: an unresolvable name raises
    `LookupError`/`ValueError` here rather than printing and exiting) and, when given, overrides the
    no-share default entirely -- so naming such a project explicitly is the only way its verdicts are ever
    exported."""
    if projects is not None:
        return [resolve_project(cfg, name) for name in projects]

    no_share = list(cfg.kb.no_share_suggest)
    return [
        f for f in list_project_files(cfg)
        if not is_no_share_project(no_share, project_name_from_stem(f.stem), f.stem)
    ]


def _read_snippet(target_root: str | None, rel_path: str, start_line: int) -> str | None:
    """Lines `start_line - 5 .. start_line + 5` (1-indexed, clamped) of `target_root/rel_path`, or
    None if the root is unknown, the path escapes it, or it isn't a small plain regular file
    (the safe-read rules -- `sastrike.safe_read.safe_read_text`)."""
    if not target_root:
        return None
    root = Path(target_root)
    if not root.is_dir():
        return None
    text = safe_read_text(root / rel_path, root, max_bytes=_MAX_SNIPPET_FILE_BYTES)
    if text is None:
        return None
    lines = text.split("\n")
    lo = max(1, start_line - _SNIPPET_MARGIN)
    hi = start_line + _SNIPPET_MARGIN
    snippet_lines = lines[lo - 1 : hi]
    return "\n".join(snippet_lines) if snippet_lines else None


def _assistant_content(decision: str, redacted_note: str) -> str:
    if decision == "real":
        return "real"
    return "not a bug" + (f" — {redacted_note}" if redacted_note else "")


def _secret_file_patterns(cfg) -> list[str]:
    """`cfg.analysis_set.secret_files` -- the same list a scan uses to decide a file's contents are
    never sent anywhere. A duck-typed cfg without `analysis_set` falls back to the shipped config's
    list (secure by default: never "no patterns, export everything")."""
    analysis_set = getattr(cfg, "analysis_set", None)
    if analysis_set is None:
        from sastrike.config import load_config

        analysis_set = load_config()[0].analysis_set
    return list(analysis_set.secret_files)


def _open_output_file(out_path: Path, *, force: bool = False) -> int:
    """Create `out_path` 0600, refusing to write through a symlink and -- unless `force` -- refusing to
    overwrite an existing file. `O_NOFOLLOW` makes `os.open` fail (`ELOOP`) if `out_path` already
    exists and is a symlink -- without it, this would silently write through the link to wherever it
    points, which is exactly what a local, user-owned output file must never do. Without `force`,
    `O_EXCL` makes creation fail if anything already exists at `out_path`."""
    if out_path.is_symlink():
        raise ValueError(f"refusing to write to '{out_path}' -- it is a symlink")
    flags = os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW | (os.O_TRUNC if force else os.O_EXCL)
    try:
        fd = os.open(out_path, flags, 0o600)
    except FileExistsError as exc:
        raise ValueError(f"'{out_path}' already exists -- pass --force to overwrite it") from exc
    except OSError as exc:
        if out_path.is_symlink():
            raise ValueError(f"refusing to write to '{out_path}' -- it is a symlink") from exc
        raise
    os.chmod(fd, 0o600)  # os.open's mode is filtered by the umask
    return fd


def export_openai_jsonl(
    cfg, out_path: Path, *, projects: list[str] | None = None, force: bool = False
) -> ExportResult:
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)

    files = _select_project_files(cfg, projects)
    redactor = Redactor(cfg.redaction)
    secret_spec = secret_file_spec(_secret_file_patterns(cfg))

    written = 0
    skipped_no_snippet = 0
    project_names: list[str] = []

    # Create the file 0600 before any content is written, and before sqlite/json ever touch it --
    # same "private file" discipline as sastrike.kb.sqlite_private.connect_private.
    fd = _open_output_file(out_path, force=force)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        for path in files:
            project_names.append(project_name_from_stem(path.stem))
            kb = ProjectKB.open(path)
            try:
                target_root = kb.get_meta("target_root")
                verdicts = kb.latest_all()
            finally:
                kb.close()

            for v in verdicts:
                # A secret file (`.env`, keys, ...) is never read at all -- same rule a scan applies
                # (`analysis_set.secret_files`); the redactor's patterns miss plain `.env` lines.
                if secret_spec is not None and secret_spec.match_file(Path(v.path).as_posix()):
                    snippet = None
                else:
                    snippet = _read_snippet(target_root, v.path, v.start_line)
                if snippet is None:
                    skipped_no_snippet += 1
                    snippet = _CODE_UNAVAILABLE
                else:
                    snippet = redactor.redact_text(snippet, path=v.path).redacted_text

                # The user's own free-text note can contain a pasted secret just as easily as the
                # source code can -- it goes through the same redactor before being interpolated.
                redacted_note = redactor.redact_text(v.note, path=v.path).redacted_text if v.note else v.note

                user_content = f"{v.category} in {v.path}:{v.start_line} ({v.stack or 'unknown'})\n{snippet}"
                record = {
                    "messages": [
                        {"role": "system", "content": _SYSTEM_PROMPT},
                        {"role": "user", "content": user_content},
                        {"role": "assistant", "content": _assistant_content(v.decision, redacted_note)},
                    ]
                }
                fh.write(json.dumps(record) + "\n")
                written += 1
    return ExportResult(written=written, skipped_no_snippet=skipped_no_snippet, projects=project_names)
