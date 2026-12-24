# Roadmap

[← back to index](index.md)

**M2 is built.** The last step is a week of daily use.

| | | |
| --- | --- | --- |
| **M0** | pipeline end to end, `check` + `intercept`, OSV | done |
| **M1** | npm + GitHub evidence, async, caching, real weights, config | done |
| **M2** | `PATH` shim + decision memory — `enable` / `disable` / `status` / `doctor` / `history` | built, trial week next |
| next | review the other commands that download packages, see below | |
| M3 | rich output, `--json`, **edit**: offer the fixed version and re-check it | |
| M4 | LLM explanation of the evidence — explains only, never scores | |
| later | PyPI, transitive deps, malware feeds, Linux/Windows | |

---

## Why M2 is one milestone and not two

Interception without decision memory re-prompts you for every package you
approved yesterday, in every project, forever.

That's the exact dynamic that gets security tooling switched off and never
switched back on. It isn't a smaller version of the product — it's an annoying
one. The two ship together or neither does.

---

## Commands that still get past it

| | Plan |
| --- | --- |
| `npx`, `npm exec`, `npm init <name>` | review unless already installed; `npx` needs its own shim |
| `npm link <name>` | review if it isn't installed globally |
| `npm update`, `npm audit fix` | work out what would change first, then review that |

The first row matters most: those commands run what they download straight away,
so one mistyped name is enough.

---

## M3's edit action

The most-wanted feature from actually living with the tool: it prints
*"fixed in 1.2.6"* and then makes you retype it.

One trap already known: pick the fixed version **above the installed one,
within the matching branch**, then confirm it's installable. One advisory names
lodash `4.18.0`, which was never published — a naive "take the first fixed
version" would offer an install that cannot succeed.