"""Opengrep binary + rules installer. Pinned versions, verified hashes, nothing phones home.

`ensure_binary()` uses the cached `~/.sastrike/bin/opengrep-<VERSION>` if its sha256 matches the pinned
value; otherwise it downloads the release asset for this machine from GitHub and verifies the hash before
using it — a hash mismatch is a hard refusal (the file is deleted, never executed).

`ensure_rules()` clones/pins `opengrep-rules` at a fixed commit into `~/.sastrike/rules/opengrep-rules`.
If the repo layout ever changes shape, `discover_language_dirs()` falls back to scanning the checkout
for `php/`, `python/`, `javascript/`, `typescript/` directories wherever they land, instead of assuming
they're at the top level.
"""

from __future__ import annotations

import hashlib
import os
import platform
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

from sastrike.logging import get_logger

log = get_logger(__name__)

OPENGREP_VERSION = "1.30.0"


class InstallError(RuntimeError):
    pass


@dataclass(frozen=True)
class ReleaseAsset:
    """One published build of the pinned Opengrep release, with the checksum the project publishes for it."""

    name: str
    sha256: str

    @property
    def url(self) -> str:
        return f"https://github.com/opengrep/opengrep/releases/download/v{OPENGREP_VERSION}/{self.name}"


# (operating system, processor) -> build. The checksums are the ones GitHub lists for the v1.30.0 release
# assets; a download whose checksum differs is refused. Linux uses the glibc ("manylinux") builds, which
# is what the Docker image (Debian) needs.
RELEASE_ASSETS: dict[tuple[str, str], ReleaseAsset] = {
    ("darwin", "arm64"): ReleaseAsset("opengrep_osx_arm64", "0f5bc3dec09d995c61331a4017b856ede508f90d95b018d95f1dc6166be89fdd"),
    ("darwin", "x86_64"): ReleaseAsset("opengrep_osx_x86", "650772a849a2986880982b7dea0371f96a75d354de95f94e8c1a2e6f8f6262d1"),
    ("linux", "x86_64"): ReleaseAsset("opengrep_manylinux_x86", "35779bdd72e92129c8df2a77f0c55e8c08356801ea92591ef32108d6b28d564c"),
    ("linux", "aarch64"): ReleaseAsset("opengrep_manylinux_aarch64", "a5d5a4a58ba5d46ff51e921663da1c2bba38f4b03987f4aeec87f16c6ad3ecae"),
}
_MACHINE_ALIASES = {"amd64": "x86_64", "x64": "x86_64", "arm64": "aarch64"}


def release_asset(system: str, machine: str) -> ReleaseAsset:
    """The build for this operating system and processor. Raises `InstallError` when there is none."""
    os_name = system.strip().lower()
    cpu = machine.strip().lower()
    if os_name == "darwin":
        cpu = "arm64" if cpu in ("arm64", "aarch64") else _MACHINE_ALIASES.get(cpu, cpu)
    else:
        cpu = _MACHINE_ALIASES.get(cpu, cpu)
    asset = RELEASE_ASSETS.get((os_name, cpu))
    if asset is None:
        raise InstallError(f"there is no Opengrep build for {system} on {machine}; supported: macOS and Linux, x86_64 and arm64")
    return asset


def _this_machine() -> ReleaseAsset | None:
    try:
        return release_asset(platform.system(), platform.machine())
    except InstallError:
        return None


_ASSET = _this_machine()
# For this machine. Empty on an unsupported one; `ensure_binary` then explains why.
OPENGREP_SHA256 = _ASSET.sha256 if _ASSET else ""
OPENGREP_URL = _ASSET.url if _ASSET else ""

OPENGREP_RULES_URL = "https://github.com/opengrep/opengrep-rules"
OPENGREP_RULES_COMMIT = "f1d2b562b414"

SASTRIKE_HOME = Path(os.environ.get("SASTRIKE_HOME", "~/.sastrike")).expanduser()
BIN_DIR = SASTRIKE_HOME / "bin"
RULES_DIR = SASTRIKE_HOME / "rules"

LANGUAGE_DIR_NAMES = ("php", "python", "javascript", "typescript")



def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def ensure_binary(*, force: bool = False) -> Path:
    """Returns the verified opengrep binary path, downloading it if needed. Raises InstallError on a
    hash mismatch (of either the cached file or a freshly downloaded one) — never returns/executes an
    unverified binary."""
    target = BIN_DIR / f"opengrep-{OPENGREP_VERSION}"

    if target.exists() and not force:
        digest = _sha256(target)
        if digest == OPENGREP_SHA256:
            return target
        log.warning("opengrep.cached_binary_hash_mismatch", path=str(target), got=digest, expected=OPENGREP_SHA256)
        target.unlink()

    BIN_DIR.mkdir(parents=True, exist_ok=True)
    if not OPENGREP_URL:
        release_asset(platform.system(), platform.machine())  # raises InstallError naming the machine
    log.info("opengrep.downloading", url=OPENGREP_URL, dest=str(target))
    tmp = target.with_suffix(".download")
    try:
        import urllib.request

        with urllib.request.urlopen(OPENGREP_URL, timeout=300) as resp, tmp.open("wb") as out:
            shutil.copyfileobj(resp, out)
    except Exception as exc:
        tmp.unlink(missing_ok=True)
        raise InstallError(f"failed to download opengrep from {OPENGREP_URL}: {exc}") from exc

    digest = _sha256(tmp)
    if digest != OPENGREP_SHA256:
        tmp.unlink(missing_ok=True)
        raise InstallError(
            f"opengrep download sha256 mismatch: got {digest}, expected {OPENGREP_SHA256} — refusing to use it"
        )

    tmp.chmod(0o755)
    os.replace(tmp, target)
    log.info("opengrep.installed", path=str(target), version=OPENGREP_VERSION)
    return target


def installed_binary() -> Path | None:
    """The pinned Opengrep binary if it is ALREADY installed and its hash verifies; else None. Never
    downloads (unlike `ensure_binary`). Module attributes are read at call time so SASTRIKE_HOME
    overrides and test monkeypatches of BIN_DIR apply."""
    target = BIN_DIR / f"opengrep-{OPENGREP_VERSION}"
    try:
        if target.is_file() and _sha256(target) == OPENGREP_SHA256:
            return target
    except OSError:
        return None
    return None


def discover_language_dirs(rules_root: Path) -> dict[str, Path]:
    """Finds the php/python/javascript/typescript rule directories inside a checkout of
    opengrep-rules. Prefers the expected top-level layout; falls back to scanning the tree so a future
    reorg of the upstream repo doesn't silently drop rule coverage."""
    found: dict[str, Path] = {}
    for name in LANGUAGE_DIR_NAMES:
        top = rules_root / name
        if top.is_dir():
            found[name] = top

    missing = [n for n in LANGUAGE_DIR_NAMES if n not in found]
    if missing:
        for path in rules_root.rglob("*"):
            if not path.is_dir():
                continue
            if ".git" in path.parts:
                continue
            if path.name in missing:
                found.setdefault(path.name, path)
        still_missing = [n for n in LANGUAGE_DIR_NAMES if n not in found]
        if still_missing:
            log.warning("opengrep.rules_layout_changed", missing=still_missing, root=str(rules_root))
    return found


def _run_git(args: list[str], cwd: Path | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True, check=False, timeout=300)


def ensure_rules(*, force_update: bool = False) -> Path:
    """Clones opengrep-rules (once) and pins it at OPENGREP_RULES_COMMIT. Returns the checkout root."""
    repo_dir = RULES_DIR / "opengrep-rules"
    RULES_DIR.mkdir(parents=True, exist_ok=True)

    if not repo_dir.exists():
        log.info("opengrep_rules.cloning", url=OPENGREP_RULES_URL, dest=str(repo_dir))
        result = _run_git(["clone", "--quiet", OPENGREP_RULES_URL, str(repo_dir)])
        if result.returncode != 0:
            raise InstallError(f"git clone of {OPENGREP_RULES_URL} failed: {result.stderr}")
    elif force_update:
        _run_git(["fetch", "--quiet", "origin"], cwd=repo_dir)

    checkout = _run_git(["checkout", "--quiet", OPENGREP_RULES_COMMIT], cwd=repo_dir)
    if checkout.returncode != 0:
        # commit not present locally yet — try a fetch by object id (works if the remote allows it)
        _run_git(["fetch", "--quiet", "origin", OPENGREP_RULES_COMMIT], cwd=repo_dir)
        checkout = _run_git(["checkout", "--quiet", OPENGREP_RULES_COMMIT], cwd=repo_dir)
        if checkout.returncode != 0:
            raise InstallError(
                f"could not check out opengrep-rules@{OPENGREP_RULES_COMMIT}: {checkout.stderr}"
            )

    log.info("opengrep_rules.ready", path=str(repo_dir), commit=OPENGREP_RULES_COMMIT)
    return repo_dir


def opengrep_version_string(binary: Path) -> str | None:
    try:
        result = subprocess.run([str(binary), "--version"], capture_output=True, text=True, timeout=30, check=False)
        if result.returncode == 0:
            return result.stdout.strip() or result.stderr.strip()
    except (OSError, subprocess.TimeoutExpired):
        pass
    return None
