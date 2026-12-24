import typer

from .exit_codes import INTERNAL_ERROR, REJECTED
from .collect import collect
from .models import PackageRef, Unresolvable
from .render import render_assessment, render_unresolvable
from .resolve import resolve_all
from .score import score
from .run import run_intercept
from . import shim
from . import config as settings       # `config` is a command below
from .decisions import GLOBAL, list_decisions, revocable, revoke
from .project import current_project
from .render_status import (
    render_doctor, render_history, render_revoke_warning, render_status,
)
from .status import gather, run_checks

app = typer.Typer()


@app.command()
def check():
    raise typer.Exit(code=INTERNAL_ERROR)


@app.command()
def intercept():
    raise typer.Exit(code=INTERNAL_ERROR)


@app.command()
def enable():
    """Install the npm shim and add it to PATH in the shell's startup file."""
    rc = shim.rc_path()
    if rc is None:
        typer.echo("[!!] unrecognised shell (supported: zsh, bash) -- "
                   "nothing was changed", err=True)
        typer.echo("     in zsh or bash, this line would have been added:\n"
                   f"     {shim.EXPORT.decode()}", err=True)
        raise typer.Exit(code=INTERNAL_ERROR)

    already = shim.block_count(rc) > 0
    # Backed up before the first change only. With the block already present,
    # the copy would be of our edit rather than of the user's original.
    saved = None if already else shim.backup(rc)
    shim.write_shim(shim.SHIM_SOURCE)
    shim.enable_block(rc)

    typer.echo(f"installed the shim: {shim.shim_path()}")
    typer.echo(f"{rc} already has the openshield block" if already
               else f"added the openshield block to {rc}")
    if saved:
        typer.echo(f"backup: {saved}")
    if shim.cli_on_path() is None:
        typer.echo("\n[!!] a new terminal will not find the openshield command, so "
                   "npm installs there\n     will be refused. To fix it, from the "
                   "openshield repo:\n\n    uv tool install --editable .", err=True)
    if not shim.is_active():
        typer.echo(f"\nNOT ACTIVE IN THIS SHELL YET -- open a new terminal, or:"
                   f"\n\n    source {rc}")


@app.command()
def disable():
    """Remove the shim and restore the shell's startup file."""
    # The shim goes first: that alone stops interception, even if the startup
    # file then turns out to be damaged or read-only.
    removed = shim.remove_shim()
    typer.echo("removed the shim" if removed else "no shim was installed")

    rc = shim.rc_path()
    if rc is None:
        typer.echo("[!!] unrecognised shell -- no startup file was changed. If "
                   "you enabled openshield from\n     zsh or bash, run disable "
                   "from there too", err=True)
        raise typer.Exit(code=INTERNAL_ERROR)

    if shim.block_count(rc) == 0:
        typer.echo(f"no openshield block in {rc}")
    else:
        _remove_block(rc)

    if removed and shim.is_active():
        # The directory stays on this shell's PATH, but without the shim npm
        # resolves to the real one. zsh recovers by itself; bash remembers the
        # deleted path until told to forget it.
        typer.echo("\nnpm is no longer intercepted. If this shell says \"No such "
                   "file or directory\"\nfor npm, it remembers the old location. "
                   "Open a new terminal, or:\n\n    hash -r")


def _remove_block(rc) -> None:
    """Remove the block from `rc` and report only what was verified."""
    try:
        shim.disable_block(rc)
        problem = "its markers are damaged" if shim.block_count(rc) else None
    except (OSError, ValueError) as exc:
        problem = str(exc)
    if problem:
        typer.echo(f"[!!] could not remove the openshield block from {rc}: "
                   f"{problem}\n     delete the lines from "
                   f"\"{shim.START.decode()}\" to \"{shim.END.decode()}\" by hand",
                   err=True)
        raise typer.Exit(code=INTERNAL_ERROR)

    if not rc.exists():
        typer.echo(f"removed {rc}, which openshield had created")
        return

    typer.echo(f"removed the openshield block from {rc}")
    saved = shim.latest_backup(rc)
    if saved and saved.read_bytes() == rc.read_bytes():
        typer.echo("startup file restored (matches the backup exactly)")
    elif saved:
        typer.echo("startup file differs from the backup, so it was edited after "
                   f"enable;\nthose edits were kept. Backup: {saved}")


@app.command()
def status():
    """Show whether npm is being intercepted, and what is remembered."""
    typer.echo(render_status(gather()))


@app.command()
def doctor():
    """Check every part of the setup and say how to fix what is wrong."""
    checks = run_checks()
    typer.echo(render_doctor(checks))
    if any(c.state == "fail" for c in checks):
        raise typer.Exit(code=INTERNAL_ERROR)


@app.command()
def history(
    undo: str = typer.Option(None, "--revoke", metavar="PACKAGE",
                             help="forget a decision, e.g. npm:lodash@4.17.11"),
    everything: bool = typer.Option(False, "--all", help="include other projects"),
):
    """List remembered decisions, or undo one."""
    project = current_project()
    if undo is not None:
        _revoke(undo, project)
        return
    entries = list_decisions(None if everything else project)
    typer.echo(render_history(entries, project, settings.get("decision_ttl_days")))


def _revoke(identity: str, project: str) -> None:
    name, _, version = identity.removeprefix("npm:").rpartition("@")
    try:
        ref = PackageRef(name=name, version=version)
    except ValueError:
        raise typer.BadParameter(
            f"{identity!r} is not a package and exact version, "
            "such as npm:lodash@4.17.11")

    entries = revocable(ref, project)
    if not entries:
        typer.echo(f"no decision about {ref.canonical} applies in this project "
                   "(`openshield history --all` lists every project)", err=True)
        raise typer.Exit(code=1)

    warning = render_revoke_warning(entries)
    if warning:
        typer.echo(warning)
        try:
            confirmed = typer.confirm("revoke?")
        except typer.Abort:              # Ctrl-C, or no terminal to ask at
            confirmed = False
        if not confirmed:
            typer.echo("\nnothing was changed")
            raise typer.Exit(code=REJECTED)

    for entry in entries:
        revoke(ref, GLOBAL if entry.decision.is_global else project)
    typer.echo(f"revoked -- the next install of {ref.canonical} will ask again")

@app.command()
def check(specs: list[str] = typer.Argument(..., help="npm package specifiers")):
    """Analyze packages and print. Installs nothing, prompts for nothing."""
    results = resolve_all(specs)
    refs = [r for r in results if isinstance(r, PackageRef)]

    evidence = {e.package: e for e in collect(refs)}

    blocks = [
        render_unresolvable(r) if isinstance(r, Unresolvable)
        else render_assessment(score(evidence[r]))
        for r in results
    ]
    typer.echo("\n\n".join(blocks))


@app.command(context_settings={"allow_extra_args": True, "ignore_unknown_options": True})
def intercept(ctx: typer.Context):
    """Analyze, prompt, then run or refuse the npm command."""
    raise typer.Exit(code=run_intercept(ctx.args))

@app.command()
def config(
    init: bool = typer.Option(False, "--init", help="write a template"),
    path: bool = typer.Option(False, "--path", help="print the file location"),
):
    """Show effective settings and where each came from."""
    # Imported here because a module-level `config` would be shadowed by this
    # command's own name.
    from . import config as config_module

    if path:
        typer.echo(config_module.config_path())
        return
    if init:
        created = config_module.ensure_file()
        typer.echo(("wrote " if created else "already exists: ")
                   + str(config_module.config_path()))
        return

    for key, info in config_module.effective().items():
        typer.echo(f"{key:24} {str(info['value']):14} ({info['source']})")