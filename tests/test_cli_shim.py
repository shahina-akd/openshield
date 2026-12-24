"""The `enable` and `disable` commands, always against a fake HOME."""
import os
import subprocess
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


def test_enable_warns_when_only_a_virtualenv_provides_the_cli(
        rc, tmp_path, monkeypatch):
    """`uv run openshield enable` works, but a new terminal has no virtualenv,
    so the shim there would refuse every install."""
    def fake_cli(directory):
        directory.mkdir(parents=True)
        (directory / "openshield").write_text("")
        (directory / "openshield").chmod(0o755)
        return str(directory)

    venv = fake_cli(tmp_path / "venv" / "bin")
    monkeypatch.setattr("sys.prefix", str(tmp_path / "venv"))
    monkeypatch.setenv("PATH", venv)
    assert "uv tool install" in run("enable")

    elsewhere = fake_cli(tmp_path / "local" / "bin")
    monkeypatch.setenv("PATH", f"{venv}{os.pathsep}{elsewhere}")
    assert "uv tool install" not in run("enable")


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


# ---------------------------------- bash --------------------------------------

BASH_FILES = [".bash_profile", ".bash_login", ".profile"]


def login_shell(home, command):
    return subprocess.run(["/bin/bash", "-lc", command], capture_output=True,
                          text=True, env={"HOME": str(home), "PATH": "/usr/bin:/bin"}
                          ).stdout.strip()


@pytest.mark.parametrize("name", BASH_FILES)
def test_bash_keeps_reading_the_startup_file_it_already_had(
        fake_home, monkeypatch, name):
    """bash reads only the first of these that exists. Creating .bash_profile
    next to a .profile would silently drop the user's settings."""
    monkeypatch.setenv("SHELL", "/bin/bash")
    original = b"export MINE=kept\n"
    (fake_home / name).write_bytes(original)
    run("enable")

    assert [n for n in BASH_FILES if (fake_home / n).exists()] == [name]
    assert login_shell(fake_home, "echo $MINE") == "kept"
    assert str(shim.shim_dir()) in login_shell(fake_home, "echo $PATH")

    run("disable")
    assert (fake_home / name).read_bytes() == original


def test_bash_with_no_startup_file_gets_a_bash_profile(fake_home, monkeypatch):
    monkeypatch.setenv("SHELL", "/bin/bash")
    run("enable")
    assert (fake_home / ".bash_profile").exists()
    run("disable")
    assert not (fake_home / ".bash_profile").exists()


def test_disable_finds_the_block_after_the_startup_file_changed(
        rc, fake_home, monkeypatch):
    """Switched from zsh to bash, then added a .bash_profile."""
    run("enable")
    monkeypatch.setenv("SHELL", "/bin/bash")
    (fake_home / ".profile").write_bytes(b"A=1\n")
    run("enable")
    (fake_home / ".bash_profile").write_bytes(b"B=1\n")

    monkeypatch.setenv("SHELL", "/usr/local/bin/fish")
    run("disable")
    assert rc.read_bytes() == ORIGINAL
    assert (fake_home / ".profile").read_bytes() == b"A=1\n"
    assert (fake_home / ".bash_profile").read_bytes() == b"B=1\n"


def test_one_damaged_file_does_not_stop_the_others_being_restored(
        rc, fake_home, monkeypatch):
    run("enable")
    (fake_home / ".profile").write_bytes(shim.START + b"\n")
    monkeypatch.setattr(shim, "_RC_FOR_SHELL",
                        {"bash": (".profile",), "zsh": (".zshrc",)})
    run("disable", INTERNAL_ERROR)
    assert rc.read_bytes() == ORIGINAL
