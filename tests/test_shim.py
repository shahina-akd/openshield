"""test 'enable' and 'disable'.

Every test runs against a fake HOME. This is the one suite where a mistake
edits your real shell config.
"""
import os
import stat
from pathlib import Path

import pytest

from openshield.shim import (
    CREATED, END, EXPORT, SEP, START,
    backup, block_count, disable_block, enable_block, is_active, is_installed,
    rc_path, remove_shim, shim_dir, shim_path, write_shim,
)


@pytest.fixture(autouse=True)
def fake_home(monkeypatch, tmp_path):
    """Both lines are needed. Path.home() reads HOME on macOS, but a module
    that captured the real home at import time would keep using it."""
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    return tmp_path


@pytest.fixture
def rc(tmp_path):
    return tmp_path / ".zshrc"


# ------------------------------------------------------------------------------
# 1. Reversibility -- the property §12 requires a test for
# ------------------------------------------------------------------------------

SHAPES = {
    "normal":              b"export EDITOR=vim\nalias ll='ls -la'\n",
    "no trailing newline": b"export EDITOR=vim\nalias ll='ls -la'",
    "empty file":          b"",
    "blank lines at end":  b"export EDITOR=vim\n\n\n",
    "crlf":                b"export EDITOR=vim\r\nalias x=y\r\n",
    "crlf, no final nl":   b"export EDITOR=vim\r\nalias x=y",
    "unicode + emoji":     "export PS1='→ \U0001f680 '\n".encode(),
    "comment lookalike":   b"# >>> something else >>>\nfoo\n",
    "one long line":       b"export A=1",
    "trailing spaces":     b"export A=1   \n   \n",
}


@pytest.mark.parametrize("shape", SHAPES)
def test_the_rc_file_is_byte_identical_after_enable_then_disable(rc, shape):
    """Three of these shapes fail under the obvious implementation, and the
    naive fix for one of them eats a user's own blank line."""
    rc.write_bytes(SHAPES[shape])
    before = rc.read_bytes()

    enable_block(rc)
    # The guard on the guard: without this, an enable_block that did nothing
    # at all would pass -- nothing changed, so nothing needed restoring.
    assert rc.read_bytes() != before

    disable_block(rc)
    assert rc.read_bytes() == before


@pytest.mark.parametrize("shape", SHAPES)
def test_enable_is_idempotent(rc, shape):
    """Three times, not two: a bug that adds a block every other call would
    survive two."""
    rc.write_bytes(SHAPES[shape])
    enable_block(rc); enable_block(rc); enable_block(rc)
    assert block_count(rc) == 1


def test_a_crlf_file_keeps_crlf_endings(rc):
    """read_text() would silently rewrite every line as LF."""
    rc.write_bytes(b"export A=1\r\n")
    enable_block(rc)
    assert b"\r\n" in rc.read_bytes()
    assert rc.read_bytes().count(b"\n") == rc.read_bytes().count(b"\r\n")


def test_the_block_is_recorded_as_adding_a_separator(rc):
    """A flag cannot be wrong about what happened; a heuristic can. The first
    version deduced this from "is the previous line blank" and ate a user's
    own blank line."""
    rc.write_bytes(b"export A=1")
    enable_block(rc)
    assert SEP in rc.read_bytes()

    rc.write_bytes(b"export A=1\n")
    enable_block(rc)
    assert SEP not in rc.read_bytes()


def test_a_lookalike_comment_is_left_alone(rc):
    rc.write_bytes(b"# >>> something else >>>\nfoo\n# <<< something else <<<\n")
    before = rc.read_bytes()
    enable_block(rc)
    disable_block(rc)
    assert rc.read_bytes() == before


@pytest.mark.parametrize("newline", [b"\n", b"\r\n"])
def test_lines_added_below_the_block_are_not_glued_to_the_line_above(rc, newline):
    """Installers such as nvm append to the rc file. Once something follows
    the block, the separator we added is the only thing between two lines."""
    above = b"export A=1" + newline + b"alias ll='ls -la'"
    below = b"export NVM_DIR=x" + newline
    rc.write_bytes(above)
    enable_block(rc)
    rc.write_bytes(rc.read_bytes() + below)

    disable_block(rc)
    assert rc.read_bytes() == above + newline + below


def test_two_blocks_are_both_removed(rc):
    """An earlier buggy version could have left two. Leaving one behind
    forever is worse than cleaning up."""
    rc.write_bytes(b"export A=1\n")
    before = rc.read_bytes()
    enable_block(rc)
    rc.write_bytes(rc.read_bytes() + START + b"\n" + EXPORT + b"\n" + END + b"\n")
    assert block_count(rc) == 2

    disable_block(rc)
    assert rc.read_bytes() == before


# ------------------------------------------------------------------------------
# 2. The rc file that did not exist
# ------------------------------------------------------------------------------

def test_a_missing_rc_file_is_created_and_then_removed(rc):
    """Undoing must fully undo. Leaving an empty file the user never had is
    litter, in their home directory."""
    assert not rc.exists()
    enable_block(rc)
    assert rc.exists()
    assert CREATED in rc.read_bytes()

    disable_block(rc)
    assert not rc.exists()


def test_a_pre_existing_empty_rc_file_survives(rc):
    """THE CASE THAT RULES OUT "delete it if it ends up empty".

    An empty .zshrc the user made themselves looks identical afterwards to one
    we created. Only the recorded flag tells them apart.
    """
    rc.write_bytes(b"")
    enable_block(rc)
    assert CREATED not in rc.read_bytes()

    disable_block(rc)
    assert rc.exists()
    assert rc.read_bytes() == b""


def test_disable_on_a_file_that_was_never_enabled_does_nothing(rc):
    rc.write_bytes(b"export A=1\n")
    before = rc.read_bytes()
    disable_block(rc)
    assert rc.read_bytes() == before


def test_disable_on_a_missing_file_does_not_raise(rc):
    disable_block(rc)


# ------------------------------------------------------------------------------
# 3. Backups
# ------------------------------------------------------------------------------

def test_a_backup_is_taken_before_modification(rc, fake_home):
    rc.write_bytes(b"export A=1\n")
    copy = backup(rc)

    assert copy is not None
    assert copy.read_bytes() == b"export A=1\n"
    assert copy.parent == fake_home / ".openshield" / "backups"


def test_backing_up_a_missing_file_returns_none(rc):
    assert backup(rc) is None


def test_two_backups_do_not_collide(rc, monkeypatch):
    """Timestamped, so a second enable cannot overwrite the copy taken before
    the first one."""
    import openshield.shim as shim
    stamps = iter(["20260101T000000Z", "20260102T000000Z"])

    class FixedClock:
        @staticmethod
        def now(tz=None):
            from datetime import datetime
            value = next(stamps)
            return datetime.strptime(value, "%Y%m%dT%H%M%SZ")

    monkeypatch.setattr(shim, "datetime", FixedClock)
    rc.write_bytes(b"first\n")
    one = backup(rc)
    rc.write_bytes(b"second\n")
    two = backup(rc)

    assert one != two
    assert one.read_bytes() == b"first\n"
    assert two.read_bytes() == b"second\n"


# ------------------------------------------------------------------------------
# 4. The shim file
# ------------------------------------------------------------------------------

def test_the_shim_is_written_and_executable(fake_home):
    path = write_shim("#!/usr/bin/env bash\nexec npm \"$@\"\n")

    assert path == fake_home / ".openshield" / "shims" / "npm"
    assert path.stat().st_mode & stat.S_IXUSR, "not executable -- the shell " \
        "will report 'command not found' rather than a permissions error"


def test_the_shim_has_no_extension():
    """`npm.sh` would not be found by the shell looking for `npm`."""
    assert shim_path().name == "npm"


def test_the_shim_is_written_with_lf_endings():
    """A CRLF shebang makes the kernel look for an interpreter named
    "bash\\r", which does not exist."""
    write_shim("#!/usr/bin/env bash\necho hi\n")
    assert b"\r\n" not in shim_path().read_bytes()


def test_removing_the_shim_reports_whether_there_was_one():
    write_shim("#!/usr/bin/env bash\n")
    assert remove_shim() is True
    assert remove_shim() is False


# ------------------------------------------------------------------------------
# 5. Shell detection
# ------------------------------------------------------------------------------

@pytest.mark.parametrize("shell,expected", [
    ("/bin/zsh", ".zshrc"),
    ("/opt/homebrew/bin/zsh", ".zshrc"),
    ("/bin/bash", ".bash_profile"),
])
def test_a_known_shell_maps_to_its_rc_file(monkeypatch, shell, expected):
    monkeypatch.setenv("SHELL", shell)
    assert rc_path().name == expected


@pytest.mark.parametrize("shell", ["/usr/local/bin/fish", "/bin/tcsh", ""])
def test_an_unknown_shell_returns_none(monkeypatch, shell):
    """Guessing a config file for a shell we do not understand is how you
    corrupt somebody's fish setup. Refusing is strictly better."""
    monkeypatch.setenv("SHELL", shell)
    assert rc_path() is None


# ------------------------------------------------------------------------------
# 6. Installed is not the same question as active
# ------------------------------------------------------------------------------

def test_installed_and_active_are_different_questions(monkeypatch):
    """A PATH shim cannot be removed from a shell that already resolved it,
    so right after `disable` these disagree. `status` must report the second."""
    write_shim("#!/usr/bin/env bash\n")
    monkeypatch.setenv("PATH", "/usr/bin:/bin")
    assert is_installed() is True
    assert is_active() is False

    monkeypatch.setenv("PATH", f"{shim_dir()}{os.pathsep}/usr/bin")
    assert is_active() is True


def test_a_similar_looking_path_entry_does_not_count_as_active(monkeypatch):
    """Substring matching would read /other/.openshield/shims-backup as ours."""
    monkeypatch.setenv("PATH", f"{shim_dir()}-backup{os.pathsep}/usr/bin")
    assert is_active() is False