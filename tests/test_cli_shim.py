"""The `enable` and `disable` commands, always against a fake HOME."""
import os
from pathlib import Path

import pytest
from typer.testing import CliRunner

from openshield import shim
from openshield.cli import app
from openshield.exit_codes import INTERNAL_ERROR

ORIGINAL = b"export EDITOR=vim\nalias ll='ls -la'"


@pytest.fixture(autouse=True)
def fake_home(monkeypatch, tmp_path):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.setenv("SHELL", "/bin/zsh")
    monkeypatch.setenv("PATH", "/usr/bin:/bin")
    monkeypatch.setattr(shim, "SHIM_SOURCE", "#!/usr/bin/env bash\necho shim\n")
    return tmp_path


@pytest.fixture
def rc(fake_home):
    path = fake_home / ".zshrc"
    path.write_bytes(ORIGINAL)
    return path


def run(command, code=0):
    result = CliRunner().invoke(app, [command])
    assert result.exit_code == code, result.output
    return result.output


def backups(home):
    return list((home / ".openshield" / "backups").glob("*"))


def test_enable_installs_the_shim_the_block_and_a_backup(rc, fake_home):
    out = run("enable")

    assert shim.is_installed()
    assert shim.block_count(rc) == 1
    [saved] = backups(fake_home)
    assert saved.read_bytes() == ORIGINAL, "backed up after the change"
    assert f"source {rc}" in out


def test_enable_then_disable_restores_everything(rc):
    run("enable")
    out = run("disable")

    assert rc.read_bytes() == ORIGINAL
    assert not shim.is_installed()
    assert "matches the backup exactly" in out


def test_enabling_twice_backs_up_only_the_original(rc, fake_home):
    run("enable")
    assert "already has" in run("enable")

    assert shim.block_count(rc) == 1
    [saved] = backups(fake_home)
    assert saved.read_bytes() == ORIGINAL


def test_enable_without_a_shim_script_changes_nothing(rc, fake_home, monkeypatch):
    monkeypatch.setattr(shim, "SHIM_SOURCE", "")
    run("enable", INTERNAL_ERROR)

    assert rc.read_bytes() == ORIGINAL
    assert not (fake_home / ".openshield").exists()


def test_enable_in_an_unknown_shell_changes_nothing(rc, fake_home, monkeypatch):
    monkeypatch.setenv("SHELL", "/usr/local/bin/fish")
    out = run("enable", INTERNAL_ERROR)

    assert shim.EXPORT.decode() in out
    assert rc.read_bytes() == ORIGINAL
    assert not (fake_home / ".openshield").exists()


def test_disable_removes_a_startup_file_that_enable_created(fake_home):
    run("enable")
    assert "had created" in run("disable")
    assert not (fake_home / ".zshrc").exists()


def test_disable_keeps_later_edits_and_does_not_claim_a_match(rc):
    run("enable")
    rc.write_bytes(rc.read_bytes() + b"export NVM_DIR=x\n")
    out = run("disable")

    assert rc.read_bytes() == ORIGINAL + b"\nexport NVM_DIR=x\n"
    assert "matches the backup" not in out
    assert "edited after" in out


def test_disable_when_never_enabled_changes_nothing(rc):
    out = run("disable")
    assert rc.read_bytes() == ORIGINAL
    assert "no shim" in out and "no openshield block" in out


@pytest.mark.parametrize("damaged", [
    shim.START + b"\n" + shim.EXPORT + b"\n",        # no END
    shim.END + b"\n" + shim.START + b"\n",            # wrong order
])
def test_damaged_markers_are_reported_and_the_shim_still_goes(rc, damaged):
    run("enable")
    rc.write_bytes(damaged)
    out = run("disable", INTERNAL_ERROR)

    assert "by hand" in out
    assert rc.read_bytes() == damaged
    assert not shim.is_installed()


def test_disable_explains_a_stale_npm_path_only_in_an_active_shell(rc, monkeypatch):
    run("enable")
    assert "hash -r" not in run("disable")

    run("enable")
    monkeypatch.setenv("PATH", f"{shim.shim_dir()}{os.pathsep}/usr/bin")
    assert "hash -r" in run("disable")
