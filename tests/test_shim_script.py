"""The shim script, run for real against a fake npm and a fake openshield."""
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from openshield import shim
from openshield.parse import classify_invocation

NPM, CLI = "REAL NPM", "ANALYSER"

INSTALL_TOKENS = [
    "install", "i", "add", "in", "ins", "inst", "insta", "instal", "isnt",
    "isnta", "isntal", "isntall", "it", "install-test", "install-t",
    "install-te", "install-tes", "installTest",
]
LOCKFILE_TOKENS = ["ci", "ic", "cit", "si", "sit", "clean-install",
                   "install-clean", "isntall-clean", "install-ci-test"]


class Lab:
    """A PATH holding the shim, a fake openshield and a fake npm, in order."""

    def __init__(self, root: Path):
        self.shims, self.cli, self.npm = (root / d for d in ("shims", "cli", "npm"))
        for directory in (self.shims, self.cli, self.npm):
            directory.mkdir()
        self.fake(self.cli / "openshield", CLI)
        self.fake(self.npm / "npm", NPM)
        self.write(self.shims / "npm", shim.SHIM_SOURCE)
        # Any real npm or openshield on this machine must stay out of reach.
        # The rest of PATH stays, because `env bash` needs it.
        self.system = [d for d in ("/usr/bin", "/bin")
                       if not (Path(d) / "npm").exists()]

    @staticmethod
    def write(path, text):
        path.write_text(text)
        path.chmod(0o755)

    def fake(self, path, marker):
        self.write(path, f"#!/bin/sh\necho '{marker}'\n"
                         "printf '[%s]' \"$@\"\nexit ${FAKE_EXIT:-0}\n")

    def run(self, *args, path=None, **env):
        path = path or [self.shims, self.cli, self.npm]
        entries = [str(p) for p in [*path, *self.system]]
        # The timeout is the recursion tripwire. The shim execs, so a loop is
        # one process and killing it is enough.
        return subprocess.run(
            [str(self.shims / "npm"), *args], capture_output=True, text=True,
            timeout=5, env={"PATH": os.pathsep.join(entries), **env})


@pytest.fixture(scope="module")
def lab(tmp_path_factory):
    """Shared, because macOS scans every new executable on its first run and
    a lab per test made this file take most of a minute. Tests must not
    change it: vary the environment or PATH instead."""
    return Lab(tmp_path_factory.mktemp("lab"))


def test_the_script_is_valid_bash(lab):
    assert subprocess.run(["bash", "-n", str(lab.shims / "npm")]).returncode == 0


# -------------------------------- installs ------------------------------------

@pytest.mark.parametrize("token", INSTALL_TOKENS + LOCKFILE_TOKENS)
def test_every_install_spelling_reaches_the_analyser(lab, token):
    assert CLI in lab.run(token, "axios").stdout


@pytest.mark.parametrize("token", INSTALL_TOKENS)
def test_the_parser_reviews_every_install_spelling(token):
    """Reaching Python is not enough: the parser must recognise it too."""
    assert classify_invocation([token, "axios"]).specifiers == ["axios"]


# `docs` and `test` are also safe verbs, so taking the first non-flag word as
# the verb would let these through unreviewed.
@pytest.mark.parametrize("args", [
    ["-C", "docs", "install", "axios"],
    ["--prefix", "test", "install", "axios"],
    ["-w", "docs", "install", "axios"],
    ["--proxy", "test", "install", "axios"],
    ["--silent", "install", "axios"],
    ["--", "install", "axios"],
])
def test_flags_before_the_verb_cannot_hide_an_install(lab, args):
    assert CLI in lab.run(*args).stdout
    assert classify_invocation(args).specifiers == ["axios"]


def test_an_unknown_command_reaches_the_analyser(lab):
    assert CLI in lab.run("frobnicate", "axios").stdout


@pytest.mark.skipif(not (shutil.which("node") and shutil.which("npm")),
                    reason="needs node and npm")
def test_every_spelling_in_the_installed_npm_is_covered(lab):
    """Reads npm's own alias table, so upgrading npm updates this test."""
    table = Path(shutil.which("npm")).resolve().parents[1] / "lib/utils/cmd-list.js"
    if not table.exists():
        pytest.skip("npm's command table is not where expected")
    script = """
      const { commands, aliases, deref } = require(process.argv[1])
      const words = new Set()
      for (const w of [...commands, ...Object.keys(aliases)])
        for (let i = 1; i <= w.length; i++) words.add(w.slice(0, i))
      const out = {}
      for (const w of words) { const c = deref(w); if (c) out[w] = c }
      console.log(JSON.stringify(out))"""
    spellings = json.loads(subprocess.run(
        ["node", "-e", script, str(table)],
        capture_output=True, text=True, check=True).stdout)

    named = {w for w, c in spellings.items() if c in ("install", "install-test")}
    lockfile = {w for w, c in spellings.items() if c in ("ci", "install-ci-test")}
    assert len(named) > 10 and len(lockfile) > 10

    assert [w for w in named | lockfile
            if CLI not in lab.run(w, "axios").stdout] == []
    assert [w for w in named
            if classify_invocation([w, "axios"]).kind != "intercepted"] == []


# ------------------------------- pass-through ---------------------------------

@pytest.mark.parametrize("args", [
    [], ["--version"], ["-v"], ["run", "dev"], ["run", "install"], ["ls"],
    ["test"], ["outdated"], ["--silent", "run", "dev"],
    ["--loglevel=error", "run", "dev"], ["run", "dev", "--", "--port", "1"],
])
def test_safe_commands_never_start_python(lab, args):
    assert NPM in lab.run(*args).stdout


def test_arguments_arrive_unchanged(lab):
    args = ["a b", "*", "", "$HOME"]
    expected = "".join(f"[{a}]" for a in args)
    assert lab.run("run", *args).stdout == f"{NPM}\n[run]{expected}"
    assert lab.run("i", *args).stdout == f"{CLI}\n[intercept][--][i]{expected}"


# -------------------------- recursion and the bypass --------------------------

def test_the_shim_never_resolves_itself(lab, tmp_path):
    """However its directory is spelled on PATH."""
    link = tmp_path / "link"
    link.symlink_to(lab.shims)
    for spelling in (lab.shims, f"{lab.shims}/", link):
        assert NPM in lab.run("--version", path=[spelling, lab.npm]).stdout


def test_a_path_entry_is_not_treated_as_a_glob(lab, tmp_path):
    """Unquoted, `node[1]` would expand to `node1` and run the wrong npm."""
    for name, marker in (("node[1]", "RIGHT"), ("node1", "WRONG")):
        (tmp_path / name).mkdir()
        lab.fake(tmp_path / name / "npm", marker)
    result = lab.run("--version", path=[lab.shims, tmp_path / "node[1]"])
    assert "RIGHT" in result.stdout


def test_a_missing_npm_refuses(lab):
    result = lab.run("--version", path=[lab.shims, lab.cli])
    assert result.returncode == 20
    assert "real npm not found" in result.stderr


def test_the_bypass_works_without_the_cli(lab):
    result = lab.run("install", "axios", path=[lab.shims, lab.npm],
                     OPENSHIELD_BYPASS="1")
    assert NPM in result.stdout


@pytest.mark.parametrize("value", ["", "0", "false", "yes"])
def test_only_exactly_1_bypasses(lab, value):
    assert CLI in lab.run("install", "axios", OPENSHIELD_BYPASS=value).stdout


def test_a_missing_cli_refuses_and_names_the_bypass(lab):
    result = lab.run("install", "axios", path=[lab.shims, lab.npm])
    assert result.returncode == 20
    assert "OPENSHIELD_BYPASS=1 npm install axios" in result.stderr
    assert NPM not in result.stdout


@pytest.mark.parametrize("code", [0, 7, 10, 11, 12, 20])
def test_exit_codes_propagate(lab, code):
    assert lab.run("install", "axios", FAKE_EXIT=str(code)).returncode == code
    assert lab.run("run", "dev", FAKE_EXIT=str(code)).returncode == code
