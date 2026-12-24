# OpenShield

**A pause between `npm install` and running someone else's code.**

`npm audit` runs *after* install — after `postinstall` scripts have already
executed. OpenShield runs *before*, on the exact versions you're about to get,
and waits for you to say yes.

macOS · npm · direct dependencies only

---

## What happens when you run it

```mermaid
flowchart LR
    A["npm install<br/>axios"] --> B{install<br/>command?}
    B -->|no| C["straight to npm<br/>no analysis, no delay"]
    B -->|yes| D["resolve<br/>axios → axios@1.7.2"]
    D --> E["collect<br/>evidence"] --> F["score<br/>0–100"] --> G{"show you<br/>everything<br/>· your call ·"}
    G -->|approve| I["run npm"]
    G -->|reject| J["run nothing"]
```

**The pause is the product.** Everything else exists to make it worth the two
seconds. Once you've approved a version, it isn't asked about again for 90 days.

---

## Try it

```bash
# from the repo: put openshield on your PATH
uv tool install --editable .

# read-only: analyses, installs nothing
openshield check axios

# review every npm install from now on (open a new terminal afterwards)
openshield enable
openshield doctor
```

Changed your mind? `openshield disable` puts everything back.

---

## Known limits

Read these. They're true of the finished tool, not just today.

1. **Direct dependencies only.** You're reviewing what you typed, not what npm
   resolves beneath it.
2. **"Clean" means nothing known against it** — every vulnerability database is
   a record of what someone already caught.
3. **Not a sandbox.** It raises the cost of an accident, not of an attack.
   Anything calling npm by absolute path bypasses it.
4. **Lockfile installs aren't reviewed.** Bare `npm install` and `npm ci` pass
   through with a notice. This is the biggest gap.
5. **`npx`, `npm exec`, `npm init <name>`, `npm link` and `npm update` aren't
   reviewed yet.** Neither are yarn, pnpm or bun.
6. **Scores order your attention.** The evidence underneath is the real output.

---

## The rest of the docs

| | |
| --- | --- |
| [usage.md](usage.md) | commands, output, exit codes, config |
| [architecture.md](architecture.md) | where evidence comes from, module layout |
| [roadmap.md](roadmap.md) | what's built, what's next |