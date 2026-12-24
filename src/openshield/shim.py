"""Install and remove the PATH shim. The only code that changes the environment.

SPEC §12. Everything here must be exactly reversible: `disable` restores the
rc file byte for byte, proven by test rather than by inspection.
"""
from __future__ import annotations

import os
import shutil
import stat
from datetime import datetime, timezone
from pathlib import Path

START = b"# >>> openshield >>>"
END = b"# <<< openshield <<<"

# Flags recorded on the START line, so `disable` knows what `enable` did
# instead of guessing. Deducing it from the file's shape is how the first
# version of this ate a user's own blank line.
SEP = b" +sep"            # we added a newline before the block
CREATED = b" +created"    # the rc file did not exist; we made it

EXPORT = b'export PATH="$HOME/.openshield/shims:$PATH"'

_RC_FOR_SHELL = {"zsh": ".zshrc", "bash": ".bash_profile"}


# --------------------------------- paths --------------------------------------

def home() -> Path:
    return Path.home()


def openshield_dir() -> Path:
    return home() / ".openshield"


def shim_dir() -> Path:
    return openshield_dir() / "shims"


def shim_path() -> Path:
    return shim_dir() / "npm"


def rc_path() -> Path | None:
    """The shell's startup file, or None if we do not recognise the shell.

    Guessing a config file for a shell we do not understand is how you corrupt
    somebody's fish setup. None means "print the line and change nothing".
    """
    shell = Path(os.environ.get("SHELL", "")).name
    name = _RC_FOR_SHELL.get(shell)
    return home() / name if name else None


# ------------------------------- the rc block ---------------------------------

def _flags(data: bytes) -> bytes:
    """The flags on the START line of an installed block."""
    start = data.index(START)
    end = data.find(b"\n", start)
    return data[start:end if end != -1 else len(data)]


def enable_block(rc: Path) -> None:
    """Append our block. Does nothing if it is already there."""
    existed = rc.exists()
    # Bytes, not read_text(): universal-newline translation rewrites a CRLF
    # file as LF, changing every line for a three-line append.
    data = rc.read_bytes() if existed else b""
    if START in data:
        return

    newline = b"\r\n" if b"\r\n" in data else b"\n"

    # Without a separator our comment would glue onto the user's last line.
    needs_sep = bool(data) and not data.endswith((b"\n", b"\r"))

    head = START + (SEP if needs_sep else b"") + (b"" if existed else CREATED)
    block = newline.join([head, EXPORT, END]) + newline
    rc.parent.mkdir(parents=True, exist_ok=True)
    rc.write_bytes(data + (newline if needs_sep else b"") + block)


def disable_block(rc: Path) -> None:
    """Remove our block, and nothing else."""
    if not rc.exists():
        return

    data = rc.read_bytes()
    created = START in data and CREATED in _flags(data)

    # A loop, not a single removal: an earlier buggy version could have left
    # two blocks, and leaving one behind forever is worse than cleaning up.
    while START in data and END in data:
        start = data.index(START)
        added_sep = SEP in _flags(data)
        end = data.index(END, start) + len(END)

        for terminator in (b"\r\n", b"\n"):
            if data[end:end + len(terminator)] == terminator:
                end += len(terminator)
                break

        # Only when nothing follows the block. If another tool has appended
        # lines since, the separator is what keeps them off the user's last line.
        if added_sep and end == len(data):
            if data[start - 2:start] == b"\r\n":
                start -= 2
            elif data[start - 1:start] in (b"\n", b"\r"):
                start -= 1

        data = data[:start] + data[end:]

    if created and not data:
        rc.unlink()          # we made this file; leaving an empty one is litter
        return
    rc.write_bytes(data)


def block_count(rc: Path) -> int:
    return rc.read_bytes().count(START) if rc.exists() else 0


# --------------------------------- backup -------------------------------------

def backup(rc: Path) -> Path | None:
    """Copy the rc file before the first modification. None if there is none.

    Timestamped so a second `enable` cannot overwrite the copy taken before
    the first one.
    """
    if not rc.exists():
        return None
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    target = openshield_dir() / "backups" / f"{rc.name}.{stamp}"
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(rc, target)
    return target


def latest_backup(rc: Path) -> Path | None:
    """The newest backup of `rc`. The timestamps sort chronologically."""
    copies = sorted((openshield_dir() / "backups").glob(f"{rc.name}.*"))
    return copies[-1] if copies else None


# ------------------------------- the shim file --------------------------------

# The bash script that `enable` installs. Written in Step 2.6; until then it is
# empty and `enable` refuses, since a shim that cannot find the real npm would
# break npm in every new terminal.
SHIM_SOURCE = ""


def write_shim(contents: str) -> Path:
    """Write the shim and make it executable.

    0755 matters: the shell refuses to run a file without the execute bit, and
    the failure looks like "command not found" rather than a permissions error.
    """
    path = shim_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(contents, newline="\n")        # LF, never CRLF
    path.chmod(path.stat().st_mode | stat.S_IRWXU | stat.S_IRGRP | stat.S_IXGRP
               | stat.S_IROTH | stat.S_IXOTH)
    return path


def remove_shim() -> bool:
    path = shim_path()
    if path.exists():
        path.unlink()
        return True
    return False


# --------------------------------- state --------------------------------------

def is_installed() -> bool:
    """The shim exists on disk."""
    return shim_path().exists()


def is_active() -> bool:
    """THIS shell is intercepting.

    Different question from is_installed(), and the difference is the whole of
    the `disable` confusion: a PATH shim cannot be removed from a shell that
    already resolved it, so right after `disable` these disagree.
    """
    entries = os.environ.get("PATH", "").split(os.pathsep)
    return str(shim_dir()) in entries