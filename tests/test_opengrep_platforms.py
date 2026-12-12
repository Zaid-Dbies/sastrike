"""The Opengrep binary is downloaded for the machine it runs on, and only ever used if its checksum
matches the one pinned here. Sastrike used to know the Apple-silicon Mac build only, so it could not run
on Linux (which is what a Docker image is)."""

from __future__ import annotations

import pytest

from sastrike.engine.opengrep import install


@pytest.mark.parametrize(
    "system,machine,asset",
    [
        ("Darwin", "arm64", "opengrep_osx_arm64"),
        ("Darwin", "x86_64", "opengrep_osx_x86"),
        ("Linux", "x86_64", "opengrep_manylinux_x86"),
        ("Linux", "amd64", "opengrep_manylinux_x86"),
        ("Linux", "aarch64", "opengrep_manylinux_aarch64"),
        ("Linux", "arm64", "opengrep_manylinux_aarch64"),
    ],
)
def test_the_right_build_is_chosen_for_each_machine(system: str, machine: str, asset: str) -> None:
    chosen = install.release_asset(system, machine)
    assert chosen.name == asset
    assert chosen.url == f"https://github.com/opengrep/opengrep/releases/download/v{install.OPENGREP_VERSION}/{asset}"
    assert len(chosen.sha256) == 64 and int(chosen.sha256, 16) >= 0


def test_every_build_has_its_own_pinned_checksum() -> None:
    hashes = [a.sha256 for a in install.RELEASE_ASSETS.values()]
    assert len(set(hashes)) == len(hashes) == 4
    assert install.release_asset("Darwin", "arm64").sha256 == "0f5bc3dec09d995c61331a4017b856ede508f90d95b018d95f1dc6166be89fdd"


@pytest.mark.parametrize("system,machine", [("Windows", "AMD64"), ("Linux", "riscv64"), ("FreeBSD", "amd64")])
def test_an_unsupported_machine_is_refused_with_a_clear_message(system: str, machine: str) -> None:
    with pytest.raises(install.InstallError, match="no Opengrep build"):
        install.release_asset(system, machine)
