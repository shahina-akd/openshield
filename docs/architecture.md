# Architecture

[← back to index](index.md)

## Where evidence comes from

```mermaid
flowchart LR
    R["axios@1.7.2"] --> O["OSV<br/>vulnerabilities"]
    R --> N["npm registry<br/>downloads, age,<br/>maintainers, licence,<br/>deprecation"]
    N -->|repository URL| G["GitHub<br/>archived, stars,<br/>contributors"]
```

OSV and npm run at the same time. **GitHub has to wait** — the only place the
repository URL exists is in npm's response.

Responses are cached for 24h. Failures are never cached.

---

## How an install is intercepted

```mermaid
flowchart LR
    T["npm install axios"] --> S{"shim (bash)<br/>~/.openshield/shims/npm"}
    S -->|"bypass, or a safe verb<br/>such as run or ls"| N["real npm"]
    S -->|anything else| I["openshield intercept"]
    I --> P{"parse.py:<br/>an install?"}
    P -->|no| N
    P -->|yes| D{"every package<br/>decided before?"}
    D -->|all approved| N
    D -->|any rejected| X["exit 11"]
    D -->|no| C["collect, score, ask"]
    C -->|approve| N
```

**The shim lists the safe verbs, not the install ones.** npm accepts dozens of
spellings of `install`. A verb missing from a list of safe ones costs a Python
start; one missing from a list of installs would be an unreviewed install.

**It finds the real npm by file identity**, not by comparing paths. A shim that
found itself would call itself forever.

**Decisions are looked up after resolving and before collecting.** The key needs
an exact version, and a remembered decision should not cost any evidence
requests.

---

## Layout

```
src/openshield/
  cli.py          command surface
  run.py          run_intercept(argv) -> int   <- the seam the shim calls
  parse.py        argv -> intercept or pass through
  resolve.py      specifier -> exact version, or Unresolvable
  collect/        osv.py  npm.py  github.py  + fan-out and degradation
  score.py        PURE — no network, no clock, no randomness
  render.py       Assessment -> text
  decide.py       the prompt
  execute.py      the only code that runs npm
  cache.py        raw responses, SQLite
  db.py           decisions and the audit log, SQLite
  decisions.py    look up, record, list and revoke decisions
  project.py      which project a decision belongs to
  shim.py         the shim script, and the edit to the startup file
  status.py       facts for `status` and `doctor`
  render_status.py  status, doctor and history -> text
  config.py       settings: environment > file > default
  models.py       PackageRef, Evidence, Assessment, SourceRef
```

---

Everything OpenShield stores is in `~/.openshield/`:

```
config.toml      settings
cache.db         fetched evidence, safe to delete
openshield.db    decisions and the audit log
shims/npm        the shim, present only while enabled
backups/         copies of your startup file from before each `enable`
```

---

## Four rules that hold it together

**`score.py` is pure.** No network, no `datetime.now()`, no randomness. The
same evidence always produces the same score, which is what makes a stored
decision explicable months later. Enforced by a test that parses its imports
against an allowlist.

**`execute.py` is the only code that runs npm**, and nothing on the analysis
path can reach it — enforced the same way, transitively.

**`run_intercept(argv) -> int` is the seam.** The shim and a hand-typed
`openshield intercept` both end up here, and the analysis behind it doesn't know
which one called.

**`disable` undoes exactly what `enable` did.** `enable` records its changes in
the block it adds, such as whether it had to create the file, so `disable` never
guesses. If nothing else has edited your startup file, it comes back byte for
byte.

---

## Two tables, not one

`decisions` holds what is true now; `audit` records what happened. Revoking
deletes the decision and adds an audit row, so the history survives.

A bypass through the shim is not in the audit log. Writing it would need Python,
and the bypass has to work when Python doesn't.

---

## Ages are computed at parse time, not fetch time

A subtle one worth knowing before touching the collectors.

The cache stores **raw responses** with their original timestamps. Day counts
like `days_since_last_publish` are derived when the response is *parsed*, which
happens on every run — cache hit or miss.

Store the computed age instead and a 23-hour-old cache hit hands the scorer a
number that's 23 hours wrong, and the same package scores differently depending
on cache state.