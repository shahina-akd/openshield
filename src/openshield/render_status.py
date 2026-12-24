"""Format `status`, `doctor` and `history` as plain text. Callers print."""
from __future__ import annotations

from .decisions import HistoryEntry
from .status import Check, Status

_MARK = {"ok": "[ok]", "warn": "[--]", "fail": "[!!]"}

_INTERCEPTION = {
    "active": ["on: npm installs in this shell are reviewed"],
    "overridden": ["NOT WORKING: another npm comes before the shim",
                   "run `openshield doctor` to see which"],
    "inactive": ["installed, but NOT active in this shell",
                 "open a new terminal"],
    "missing": ["off -- `openshield enable` turns it on"],
}


def render_status(status: Status) -> str:
    counts = status.decisions
    if counts is None:
        decisions = "unreadable -- run `openshield doctor`"
    else:
        decisions = f"{counts.approved} approved, {counts.rejected} rejected"
        if counts.expired:
            decisions += f", {counts.expired} expired"
        if counts.global_:
            decisions += f" ({counts.global_} global)"

    first, *more = _INTERCEPTION[status.interception]
    out = ["openshield", "", f"  interception   {first}"]
    out += [f"                 {line}" for line in more]
    out += [
        f"  this project   {decisions}",
        "  policies       " + "  ".join(f"{k}={v}" for k, v in
                                        status.policies.items()),
        f"  github token   {'set' if status.token else 'not set'}",
    ]
    if status.interception == "active":
        out += ["", "  to skip review once:  OPENSHIELD_BYPASS=1 npm install <pkg>",
                "  to turn it off:       openshield disable"]
    return "\n".join(out)


def render_doctor(checks: list[Check]) -> str:
    width = max(len(c.name) for c in checks)
    out = ["openshield doctor", ""]
    for check in checks:
        out.append(f"  {_MARK[check.state]} {check.name:<{width}}  {check.detail}")
        if check.state != "ok":
            out.append(f"       {'':<{width}}  -> {check.fix}")

    states = {c.state for c in checks}
    out += ["", "  interception is not working -- fix the [!!] lines"
            if "fail" in states else
            "  working; the [--] lines are worth a look" if "warn" in states else
            "  everything is working"]
    return "\n".join(out)


def _when(days: int) -> str:
    return "today" if days == 0 else "yesterday" if days == 1 else f"{days} days ago"


def render_history(entries: list[HistoryEntry], project: str, ttl_days: int) -> str:
    if not entries:
        return "no decisions yet"

    rows = []
    for ref, decision, owner in entries:
        expired = decision.action == "approve" and decision.age_days > ttl_days
        scope = ("everywhere" if decision.is_global else
                 "this project" if owner == project else
                 decision.project_path or "another project")
        rows.append((
            _MARK["fail" if decision.action == "reject" else
                  "warn" if expired else "ok"],
            ref.canonical,
            "rejected" if decision.action == "reject" else
            "expired" if expired else "approved",
            _when(decision.age_days),
            "no score" if decision.trust_score is None else
            f"{decision.trust_score}/100 under {decision.scoring_version}",
            scope,
        ))
    widths = [max(map(len, column)) for column in zip(*rows)]
    out = ["openshield history", ""]
    out += ["  " + "  ".join(f"{cell:<{w}}" for cell, w in zip(row, widths)).rstrip()
            for row in rows]
    out += ["", "  to undo one:  openshield history --revoke <package>"]
    return "\n".join(out)


def render_revoke_warning(entries: list[HistoryEntry]) -> str | None:
    """Only undoing a rejection needs confirming: it removes a protection.
    Without an approval the user is simply asked again."""
    blocked = [e for e in entries if e.decision.action == "reject"]
    if not blocked:
        return None
    where = ("in every project" if any(e.decision.is_global for e in blocked)
             else "in this project")
    return (f"{blocked[0].ref.canonical} is currently blocked {where}.\n"
            "Revoking removes the block; the next install will ask again.")
