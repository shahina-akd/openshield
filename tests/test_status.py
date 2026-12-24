"""`status`, `doctor` and `history`, against a fake HOME and a fake PATH."""
import os
from pathlib import Path

import pytest
from typer.testing import CliRunner

from openshield import shim
from openshield.cli import app
from openshield.db import session
from openshield.decisions import GLOBAL, save_decision
from openshield.exit_codes import INTERNAL_ERROR, PRIOR_REJECTION, REJECTED
from openshield.models import PackageRef
from openshield.run import run_intercept
from openshield.status import interception, run_checks

AXIOS, LODASH = "npm:axios@1.7.2", "npm:lodash@4.17.11"
LODASH_REF = PackageRef(name="lodash", version="4.17.11")
SECRET = "ghp_do_not_print_me"


def executable(path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("#!/bin/sh\n")
    path.chmod(0o755)
    return path


@pytest.fixture(autouse=True)
def healthy(monkeypatch, tmp_path, tmp_project):
    """A working setup. Each test breaks one thing."""
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setattr(Path, "home", lambda: home)
    monkeypatch.setenv("SHELL", "/bin/zsh")
    monkeypatch.setenv("OPENSHIELD_GITHUB_TOKEN", SECRET)
    executable(home / "node" / "npm")
    executable(home / "cli" / "openshield")
    rc = home / ".zshrc"
    rc.write_bytes(b"export A=1\n")
    shim.backup(rc)
    shim.enable_block(rc)
    shim.write_shim(shim.SHIM_SOURCE)
    set_path(monkeypatch, shim.shim_dir(), home / "cli", home / "node")
    return home


def set_path(monkeypatch, *entries):
    monkeypatch.setenv("PATH", os.pathsep.join(map(str, entries)))


def run(*args, code=0, **kwargs):
    result = CliRunner().invoke(app, list(args), **kwargs)
    assert result.exit_code == code, result.output
    return result.output


def check(name):
    return next(c for c in run_checks() if c.name == name)


# --------------------------------- status -------------------------------------

def test_status_when_active_names_the_bypass():
    out = run("status")
    assert "on: npm installs in this shell are reviewed" in out
    assert "OPENSHIELD_BYPASS=1" in out


def test_status_when_this_shell_has_not_picked_up_the_shim(healthy, monkeypatch):
    set_path(monkeypatch, healthy / "node")
    out = run("status")
    assert "NOT active in this shell" in out and "BYPASS" not in out


def test_status_when_another_npm_comes_first(healthy, monkeypatch):
    """The shim is on PATH, but nothing is intercepted."""
    set_path(monkeypatch, healthy / "node", shim.shim_dir())
    out = run("status")
    assert "NOT WORKING" in out and "BYPASS" not in out


def test_status_right_after_disable_says_off():
    """The directory is still on PATH, but without the shim in it npm is no
    longer intercepted."""
    run("disable")
    assert shim.is_active()
    assert interception() == "missing"
    assert "off" in run("status")


def test_status_counts_what_applies_here(decisions, tmp_path):
    decisions.approve(AXIOS)
    decisions.approve("npm:react@18.2.0", days_ago=91)
    decisions.reject("npm:other@1.0.0", project=tmp_path / "elsewhere")
    save_decision(LODASH_REF, GLOBAL, "reject", is_global=True)
    assert "1 approved, 1 rejected, 1 expired (1 global)" in run("status")


def test_status_survives_an_unreadable_database():
    Path(os.environ["OPENSHIELD_DB"]).write_bytes(b"not a database" * 100)
    assert "unreadable" in run("status")


def test_the_token_is_never_printed():
    for command in ("status", "doctor"):
        assert SECRET[:6] not in run(command)


# --------------------------------- doctor -------------------------------------

def test_a_healthy_setup_passes_every_check():
    assert [c for c in run_checks() if c.state != "ok"] == []
    assert "everything is working" in run("doctor")


def _not_executable(home, mp): shim.shim_path().chmod(0o644)
def _old_script(home, mp): shim.write_shim("#!/bin/sh\n")
def _no_shim(home, mp): shim.remove_shim()
def _not_on_path(home, mp): set_path(mp, home / "cli", home / "node")
def _wrong_order(home, mp): set_path(mp, home / "node", shim.shim_dir(), home / "cli")
def _no_npm(home, mp): set_path(mp, shim.shim_dir(), home / "cli")
def _no_cli(home, mp): set_path(mp, shim.shim_dir(), home / "node")
def _venv_cli(home, mp):
    executable(home / "venv" / "bin" / "openshield")
    mp.setattr("sys.prefix", str(home / "venv"))
    set_path(mp, home / "venv" / "bin", shim.shim_dir(), home / "node")
def _no_block(home, mp): shim.disable_block(home / ".zshrc")
def _two_blocks(home, mp):
    rc = home / ".zshrc"
    rc.write_bytes(rc.read_bytes() * 2)
def _damaged(home, mp):
    rc = home / ".zshrc"
    rc.write_bytes(rc.read_bytes().replace(shim.END, b""))
def _fish(home, mp): mp.setenv("SHELL", "/usr/bin/fish")
def _no_backup(home, mp): shim.latest_backup(home / ".zshrc").unlink()
def _no_token(home, mp): mp.delenv("OPENSHIELD_GITHUB_TOKEN")
def _bad_db(home, mp): Path(os.environ["OPENSHIELD_DB"]).write_bytes(b"junk" * 500)
def _old_db(home, mp):
    with session() as conn:
        conn.execute("ALTER TABLE decisions DROP COLUMN trust_score")


@pytest.mark.parametrize("break_it,name,state,detail", [
    (_no_shim, "shim file", "fail", "not installed"),
    (_not_executable, "shim file", "fail", "mode 644"),
    (_old_script, "shim file", "warn", "another version"),
    (_not_on_path, "on PATH", "fail", "not picked up"),
    (_wrong_order, "PATH order", "fail", "~/node comes before"),
    (_no_npm, "real npm", "fail", "no npm"),
    (_no_block, "startup file", "fail", "no openshield block"),
    (_two_blocks, "startup file", "warn", "2 blocks"),
    (_damaged, "startup file", "fail", "damaged"),
    (_fish, "startup file", "fail", "unrecognised"),
    (_no_backup, "backup", "warn", "no copy"),
    (_no_cli, "openshield on PATH", "fail", "refuse every install"),
    (_venv_cli, "openshield on PATH", "warn", "virtualenv"),
    (_no_token, "github token", "warn", "evidence is skipped"),
    (_bad_db, "database", "fail", "unreadable"),
    (_old_db, "database", "fail", "decisions.trust_score"),
])
def test_doctor_finds_each_problem(healthy, monkeypatch, break_it, name, state, detail):
    break_it(healthy, monkeypatch)

    found = check(name)
    assert found.state == state and detail in found.detail
    # Every problem, in any check, comes with something to do about it.
    assert all(c.fix for c in run_checks() if c.state != "ok")

    failed = any(c.state == "fail" for c in run_checks())
    out = run("doctor", code=INTERNAL_ERROR if failed else 0)
    assert ("not working" in out) == failed


# --------------------------------- history ------------------------------------

def test_history_with_nothing_recorded():
    assert "no decisions yet" in run("history")


def test_history_shows_the_decision_and_the_score_behind_it(decisions):
    decisions.reject(LODASH, trust_score=0, scoring_version="0.3.0")
    out = run("history")
    assert LODASH in out and "rejected" in out
    assert "0/100 under 0.3.0" in out and "this project" in out


def test_history_marks_an_expired_approval(decisions):
    decisions.approve(AXIOS, days_ago=91)
    assert "expired" in run("history")


def test_history_covers_this_project_and_global_unless_asked_for_all(
        decisions, tmp_path):
    decisions.approve(AXIOS, project=tmp_path / "other", project_path="/work/other")
    save_decision(LODASH_REF, GLOBAL, "reject", is_global=True)

    here = run("history")
    assert LODASH in here and "everywhere" in here
    assert AXIOS not in here
    assert "/work/other" in run("history", "--all")


# --------------------------------- revoke -------------------------------------

def test_the_command_in_the_blocked_message_unblocks(
        decisions, route_counts, npm_calls, answer_yes, capsys):
    decisions.reject(LODASH)
    install = ["npm", "install", "lodash@4.17.11"]
    assert run_intercept(install) == PRIOR_REJECTION
    command = capsys.readouterr().out.split("to undo:  openshield ")[1].split()

    out = run(*command, input="y\n")
    assert "currently blocked in this project" in out
    assert decisions.events() == ["reject", "policy_block", "revoke"]
    assert run_intercept(install) == 0


@pytest.mark.parametrize("answer", ["n\n", "\n", ""])
def test_a_rejection_is_kept_unless_confirmed(decisions, answer):
    """Empty input is what a script without a terminal sends."""
    decisions.reject(LODASH)
    assert "nothing was changed" in run("history", "--revoke", LODASH,
                                        input=answer, code=REJECTED)
    assert decisions.fetch(LODASH) is not None


def test_revoking_an_approval_does_not_ask(decisions):
    decisions.approve(AXIOS)
    assert "revoke?" not in run("history", "--revoke", "axios@1.7.2")
    assert decisions.fetch(AXIOS) is None


def test_a_global_rejection_is_revoked_and_a_local_approval_kept(decisions):
    save_decision(LODASH_REF, GLOBAL, "reject", is_global=True)
    decisions.approve(LODASH)
    assert "in every project" in run("history", "--revoke", LODASH, input="y\n")
    assert decisions.fetch(LODASH)["action"] == "approve"
    assert "everywhere" not in run("history")


def test_revoking_something_unknown_says_so():
    assert "no decision about" in run("history", "--revoke", LODASH, code=1)


@pytest.mark.parametrize("bad", ["lodash", "lodash@^4", "@scope/x", ""])
def test_revoke_needs_an_exact_version(bad):
    run("history", f"--revoke={bad}", code=2)


# ------------------------------ the audit log ---------------------------------

def test_reused_decisions_are_logged_with_their_package_and_project(
        decisions, route_counts, npm_calls, never_prompted):
    decisions.approve(AXIOS)
    decisions.reject(LODASH)
    run_intercept(["npm", "install", "axios@1.7.2"])
    run_intercept(["npm", "install", "lodash@4.17.11"])
    with session() as conn:
        rows = [tuple(r) for r in conn.execute(
            "SELECT event, identity, project_id IS NOT NULL FROM audit "
            "WHERE event IN ('remembered', 'policy_block') ORDER BY id")]
    assert rows == [("remembered", AXIOS, 1), ("policy_block", LODASH, 1)]


def test_an_install_records_which_project_it_was_for(
        decisions, tmp_project, route_counts, npm_calls, answer_yes):
    run_intercept(["npm", "install", "axios@1.7.2"])
    assert decisions.fetch(AXIOS)["project_path"] == str(tmp_project)
