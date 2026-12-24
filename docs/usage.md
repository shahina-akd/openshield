# Usage

[← back to index](index.md)

## Commands

| | |
| --- | --- |
| `openshield enable` | review every npm install from now on |
| `openshield disable` | stop, and restore your startup file |
| `openshield status` | is it on in this terminal, and what does it remember? |
| `openshield doctor` | check every part of the setup, with a fix for each problem |
| `openshield history` | decisions that apply in this project; `--all` for every project |
| `openshield history --revoke <package>` | undo a decision |
| `openshield check <package>` | analyse only; never prompts, never installs |
| `openshield intercept -- npm install …` | review one install without `enable` |
| `openshield config` | show effective settings and where each came from |

---

## Turning it on and off

```bash
openshield enable      # then open a new terminal
openshield doctor      # confirm it works
```

`enable` installs a script at `~/.openshield/shims/npm` and adds three lines to
your startup file that put it first on your `PATH`. That is `~/.zshrc`, or for
bash the one it already reads: `~/.bash_profile`, `~/.bash_login` or `~/.profile`.
The file is copied to `~/.openshield/backups/` before it is changed.

| To stop reviewing | Use | Takes effect |
| --- | --- | --- |
| one command | `OPENSHIELD_BYPASS=1 npm install …` | immediately |
| everything | `openshield disable` | immediately, see below |

After `disable`, an open **bash** terminal may say `No such file or directory` for
npm, because it remembers the old location. Run `hash -r` or open a new terminal.
zsh recovers by itself.

The bypass needs neither Python nor the `openshield` command, so it works even
when OpenShield is broken. It must be exactly `1`.

### What gets reviewed

| | |
| --- | --- |
| **Reviewed** | `npm install <package>` and its spellings: `i`, `add`, `install-test`, typos such as `isntall` |
| **Passed through with a notice** | `npm install` with no package, `npm ci` |
| **Passed through silently** | `npm run`, `test`, `ls` and other commands that install nothing |
| **Not reviewed yet, no notice** | `npm exec`, `init <name>`, `link <name>`, `update`, `audit fix`, and `npx` |

---

## What it remembers

A decision covers one exact version in one project. Version `1.7.3` is a new
question even if you approved `1.7.2`.

| | Lasts | Next time |
| --- | --- | --- |
| approved | 90 days | installs without asking, and says it was not re-checked |
| rejected | until revoked | blocked, exit code `11` |

If a command names several packages, OpenShield skips the question only when all
of them are approved, and refuses if any one was rejected. Saying no to several
packages at once is not remembered, since you may have objected to only one.

```bash
openshield history --revoke npm:lodash@4.17.11
```

Run this in the project the decision belongs to. Undoing a rejection asks you to
confirm, because it removes a protection. Undoing an approval does not.

---

## What you see

```
npm:request@2.88.2
[!!] 10/100 -- critical: serious problems found

  !  the maintainer has asked you to stop using this package
       the maintainer says: "request has been deprecated, see .../issues/3142"
  !  the maintainer has archived this repository

     score
       starting point                          60
       deprecated by its maintainer           -25
       repository is archived                 -20
       this version published 1800 days ago   -15
       12,000,000 weekly downloads            +10
       a single npm maintainer account         -8
       300 repository contributors             +8
       total                                   10

sources
  osv            fetched 2026-10-10T07:30:00Z   live
  npm-registry   fetched 2026-10-10T07:30:00Z   live
  github         fetched 2026-10-10T07:30:00Z   cached
```

Every number traces to a row. The rows always add up to the score.

Lines marked `!` are **statements somebody made** — the maintainer deprecating
the package, or GitHub disabling the repo — not guesses from activity. They're
shown first because they change how everything below them reads.

---

## Bands

| Band | Means |
| --- | --- |
| `critical` | serious problems found |
| `high` | problems found |
| `medium` | some concerns |
| `low` | **nothing known against this** — not "safe" |

If a source fails you're told which, and the score is capped at 69 — so
incomplete evidence can never look clean.

---

## Exit codes

| | Meaning |
| --- | --- |
| `0` | ran — npm's own exit code is passed through |
| `10` | you said no |
| `11` | blocked by a remembered rejection |
| `12` | refused by policy — every source failed, no terminal to ask at, or `unresolvable_policy` is `deny` |
| `14` | reserved for the edit action *(M3)* |
| `20` | OpenShield could not do its job; `doctor` also uses it when a check fails |

On approve, OpenShield exits with **npm's** code, so `&&` chains behave.

---

## Config

`~/.openshield/config.toml` · precedence: **env > file > default**

| Key | Default | |
| --- | --- | --- |
| `offline_policy` | `fail-closed` | refuse if every source fails |
| `noninteractive_policy` | `deny` | no TTY → don't install |
| `unresolvable_policy` | `prompt` | what to do about something that can't be pinned to a version |
| `cache_ttl_hours` | `24` | how long fetched evidence is reused |
| `decision_ttl_days` | `90` | how long an approval lasts |
| `approval_scope` | `project` | `global` makes new approvals count in every project |

`unresolvable_policy` covers ranges, tags, local paths, git URLs and tarballs:

- `prompt` shows it and asks.
- `deny` refuses the whole command.
- `allow` installs it unreviewed, with a notice. Other packages in the command are
  still reviewed, and a package that wasn't found is still asked about.

With `approval_scope = "global"`, rejections still apply to one project only.
Switching back to `project` doesn't undo global approvals you already gave.

Fail-closed is the default because the alternative installs unreviewed code,
and the cost of the default is running the command again with
`OPENSHIELD_BYPASS=1`.

### GitHub token

Optional, but without it there is no GitHub evidence: OpenShield doesn't use
GitHub anonymously, because the limit is only 60 requests an hour.

```bash
export OPENSHIELD_GITHUB_TOKEN=ghp_...
```

Environment only, never written to config. Without it the GitHub collector is
**skipped quietly** rather than reported as a failure — a warning that fires on
every single run is furniture, and you'd learn to skim past the real ones.