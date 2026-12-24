"""Gather facts for `status` and `doctor`. Formatting is in render_status.py."""
from __future__ import annotations

import os
import shutil
import sqlite3
from pathlib import Path
from typing import Literal, NamedTuple

from . import config, db, shim
from .collect.github import TOKEN_ENV
from .decisions import list_decisions
from .project import current_project

Interception = Literal["active", "overridden", "inactive", "missing"]


class Check(NamedTuple):
    name: str
    state: Literal["ok", "warn", "fail"]
    detail: str
    fix: str = ""        # what to do about it; required unless ok


class DecisionCounts(NamedTuple):
    approved: int
    rejected: int
    expired: int
    global_: int


class Status(NamedTuple):
    interception: Interception
    decisions: DecisionCounts | None      # None: the database is unreadable
    policies: dict[str, object]
    token: bool


# -------------------------------- this shell ----------------------------------

def npms_on_path() -> list[Path]:
    """Every npm this shell could run, in the order it would find them."""
    entries = os.environ.get("PATH", "").split(os.pathsep)
    found = [Path(entry) / "npm" for entry in entries if entry]
    return [npm for npm in found if npm.is_file() and os.access(npm, os.X_OK)]


def is_shim(npm: Path) -> bool:
    return shim.is_installed() and npm.samefile(shim.shim_path())


def interception() -> Interception:
    """What typing `npm` in this shell does.

    Being on PATH is not enough: an earlier npm would win, and nothing would
    be intercepted.
    """
    if not shim.is_installed():
        return "missing"
    npms = npms_on_path()
    if npms and is_shim(npms[0]):
        return "active"
    return "overridden" if any(map(is_shim, npms)) else "inactive"


def token_configured() -> bool:
    """Whether there is a token. Its value must never leave this function."""
    return bool(os.environ.get(TOKEN_ENV))


def tilde(path: Path) -> str:
    try:
        return f"~/{path.relative_to(Path.home())}"
    except ValueError:
        return str(path)


# --------------------------------- status -------------------------------------

def count_decisions() -> DecisionCounts:
    """Decisions that apply in this project, including global ones."""
    ttl = config.get("decision_ttl_days")
    decisions = [e.decision for e in list_decisions(current_project())]
    approvals = [d for d in decisions if d.action == "approve"]
    current = sum(d.age_days <= ttl for d in approvals)
    return DecisionCounts(
        approved=current,
        rejected=len(decisions) - len(approvals),
        expired=len(approvals) - current,
        global_=sum(d.is_global for d in decisions),
    )


def gather() -> Status:
    try:
        counts = count_decisions()
    except (sqlite3.Error, OSError, ValueError):
        counts = None
    return Status(
        interception=interception(),
        decisions=counts,
        policies={
            "offline": config.get("offline_policy"),
            "noninteractive": config.get("noninteractive_policy"),
            "ttl": f"{config.get('decision_ttl_days')}d",
        },
        token=token_configured(),
    )


# --------------------------------- doctor -------------------------------------

def _check_shim_file() -> Check:
    name, path = "shim file", shim.shim_path()
    if not path.exists():
        return Check(name, "fail", "not installed", "openshield enable")
    mode = f"{path.stat().st_mode & 0o777:o}"
    if not os.access(path, os.X_OK):
        return Check(name, "fail", f"{tilde(path)} is not executable (mode {mode})",
                     "openshield enable")
    if path.read_bytes() != shim.SHIM_SOURCE.encode():
        return Check(name, "warn", f"{tilde(path)} is from another version",
                     "openshield enable   (rewrites it)")
    return Check(name, "ok", f"{tilde(path)} (mode {mode})")


def _check_on_path() -> Check:
    name = "on PATH"
    if shim.is_active():
        return Check(name, "ok", "in this shell")
    if not shim.is_installed():
        return Check(name, "fail", "not installed", "openshield enable")
    return Check(name, "fail", "this shell has not picked up the shim",
                 "open a new terminal")


def _check_path_order() -> Check:
    name, state = "PATH order", interception()
    if state == "active":
        return Check(name, "ok", "the shim comes first")
    if state == "overridden":
        return Check(name, "fail",
                     f"{tilde(npms_on_path()[0].parent)} comes before the shim",
                     "move the openshield block to the end of your startup file, "
                     "then open a new terminal")
    return Check(name, "warn", "not checked: the shim is not in use here",
                 "fix the lines above first")


def _check_real_npm() -> Check:
    real = next((npm for npm in npms_on_path() if not is_shim(npm)), None)
    if real is None:
        return Check("real npm", "fail", "no npm on PATH besides the shim",
                     "install Node.js, or add its bin directory to PATH")
    return Check("real npm", "ok", tilde(real))


def _check_rc_file() -> Check:
    name, rc = "startup file", shim.rc_path()
    if rc is None:
        return Check(name, "fail", "unrecognised shell",
                     "set SHELL to zsh or bash, the supported shells")
    blocks = shim.block_count(rc)
    if blocks == 0:
        return Check(name, "fail", f"no openshield block in {tilde(rc)}",
                     "openshield enable")
    if blocks != rc.read_bytes().count(shim.END):
        return Check(name, "fail", f"the block in {tilde(rc)} is damaged",
                     "delete the openshield lines by hand, then openshield enable")
    if blocks > 1:
        return Check(name, "warn", f"{blocks} blocks in {tilde(rc)}",
                     "openshield disable, then openshield enable")
    return Check(name, "ok", f"one block in {tilde(rc)}")


def _check_backup() -> Check:
    name, rc = "backup", shim.rc_path()
    if rc is None or shim.block_count(rc) == 0:
        return Check(name, "ok", "none needed: no startup file is modified")
    saved = shim.latest_backup(rc)
    if saved:
        return Check(name, "ok", tilde(saved))
    if shim.START + shim.CREATED in rc.read_bytes():
        return Check(name, "ok", f"none needed: openshield created {tilde(rc)}")
    return Check(name, "warn", f"no copy of the original {tilde(rc)}",
                 "nothing urgent: `openshield disable` works without it")


def _check_cli() -> Check:
    name = "openshield on PATH"
    install = "from the openshield repo: uv tool install --editable ."
    if shutil.which("openshield") is None:
        return Check(name, "fail", "the shim will refuse every install", install)
    found = shim.cli_on_path()
    if found is None:
        return Check(name, "warn", "only inside this virtualenv; installs from "
                     "other terminals will be refused", install)
    return Check(name, "ok", tilde(Path(found)))


def _check_token() -> Check:
    if token_configured():
        return Check("github token", "ok", "set")
    return Check("github token", "warn", "not set, so GitHub allows only 60 "
                 "requests an hour", f"optional: export {TOKEN_ENV}=...")


def _check_database() -> Check:
    try:
        missing = db.schema_problems()
    except (sqlite3.Error, OSError) as exc:
        return Check("database", "fail", f"unreadable: {exc}",
                     f"move {tilde(db._path())} aside; a new one is created, "
                     "without your past decisions")
    if missing:
        return Check("database", "fail", f"missing {', '.join(missing)}",
                     f"move {tilde(db._path())} aside; a new one is created, "
                     "without your past decisions")
    return Check("database", "ok", "readable, schema current")


def run_checks() -> list[Check]:
    """Every check, even after a failure: related problems explain each other."""
    return [check() for check in (
        _check_shim_file, _check_on_path, _check_path_order, _check_real_npm,
        _check_rc_file, _check_backup, _check_cli, _check_token, _check_database,
    )]
