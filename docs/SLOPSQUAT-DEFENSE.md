# Stopping slopsquatting: the defense on this machine

A guide for both audiences. A human can read it start to finish; Claude (or any
coding agent) can jump to **[Agent quick reference](#agent-quick-reference)** for the
rules it must follow, and to **[When you are blocked](#when-you-are-blocked)** for what
to do instead of working around a block.

---

## The problem in one paragraph

Ask an AI agent to add a dependency and it will sometimes invent a package name that
sounds exactly right but does not exist. Attackers know this. They mine model outputs
for the names models hallucinate, register those names for real, and put malware in
them. The next agent that hallucinates the same name installs a working payload
without anyone typing anything wrong. That is **slopsquatting** — typosquatting aimed
at a machine's confident guess rather than a human's typo. It is worse than classic
typosquatting because the agent has no doubt to act on: it is not squinting at a name
it half-remembers, it is confidently completing a pattern. And on a dev machine, an
npm `postinstall` script runs as you, with your keys and your source tree.

The defense here assumes the agent is **careless, not malicious**. A determined
adversary with a shell can always obfuscate its way out of any string-matching guard.
What we stop is the realistic failure: a well-intentioned agent reflexively installing
something it hallucinated, or reflexively retrying with a different name after being
told no.

---

## The shape of the defense

Two layers, at two different moments. They are **complementary rather than independently
sufficient**, and the difference matters: the planning layer has no malware feed, so
`flatmap-stream` (a real compromised package) scores only `SUS` there on low downloads.
That still forces a human checkpoint, so the practical outcome holds — but only the
runtime layer actually recognises known malware, and only the planning layer catches a
hallucinated name before anyone tries to install it.

**Planning layer — before an install is ever proposed.** GSD's research and planning
agents must run a package-legitimacy check and record the verdict in `RESEARCH.md`
before any install task is allowed into a plan. A package must exist, be at least 30
days old, have 1000+ weekly downloads, have a source repo, not be deprecated, and not
carry a suspicious `postinstall` script. Verdicts are `OK` / `SUS` / `SLOP`. This
catches hallucinated names at design time, when fixing costs nothing.

**Runtime layer — at the moment of install.** A `PreToolUse` hook inspects every Bash
command from every agent and subagent. It blocks installs that don't route through
Socket Firewall, and for npm packages it independently checks the name against a
typosquat list, enforces a release-age floor, and queries OSV.dev for known-malware
advisories. This catches everything the planning layer never saw: ad-hoc installs,
mid-debug "let me just try this", subagents that never read the plan.

Underneath both sits a **static deny-list** and, once installed, **root-owned managed
policy** — the backstops that keep the layers from being switched off.

```
  agent decides it needs a package
            │
            ├── planning layer ── package-legitimacy check ── SLOP? → removed from plan
            │                                                 SUS?  → blocking human checkpoint
            ↓
  agent runs an install command
            │
            ├── deny-list (settings.json)   ── bare install form?      → denied
            ├── PreToolUse guard hook       ── not routed via sfw?     → blocked, told to use sfw
            │                               ── typosquat distance?     → blocked, "did you mean X?"
            │                               ── newer than the floor?   → blocked, given aged version
            │                               ── OSV MAL-* advisory?     → blocked, no override
            ↓
  sfw (Socket Firewall) proxies the registry ── known-malicious?       → refused at download
            ↓
  package installs
```

---

## Layer 1: the runtime guard

### Files

| File | Role |
| --- | --- |
| `~/.claude/hooks/safe-install-guard.sh` | The hook itself. Thin: reads the command, calls the checker, blocks on its verdict. |
| `~/.claude/hooks/safe-install-check.js` | All the logic. Lexes the command, finds installs in command position, then runs typosquat distance, release-age floor, and OSV malware lookup. |
| `~/.claude/hooks/safe-install-popular-packages.json` | ~380 popular npm names used as the typosquat reference set. |
| `~/.claude/hooks/safe-install-typosquat-allow.json` | Names you've decided are legitimate despite looking like a squat. Starts empty. |
| `~/.claude/hooks/safe-install-guard.log` | Append-only record of every block and every allowed install. Mode 0600. |
| `~/.claude/settings.json` | Registers the hook (`PreToolUse` / `Bash`) and carries the user-level deny-list (~91 rules — the install ones plus unrelated git and secret-file protections). |
| `/Library/Application Support/ClaudeCode/managed-settings.json` | The **load-bearing** deny-list: 49 install rules, root-owned. A project cannot override it and `disableAllHooks` cannot switch it off. The user-level list is a superset of it, not a replacement. |

### How it decides (and why it parses instead of pattern-matching)

The guard does **not** look for install-shaped text anywhere in the command. It lexes
the command the way a shell would (respecting quotes and escapes), splits it into
statements and pipeline stages, unwraps the things that run other commands —
`bash -c "…"`, `sh -c "…"`, `ssh host "…"`, subshells like `(cd api && …)`, and
command substitutions like `$(…)` — and only then asks, for each place a command
actually runs: *is the program being run here a package manager doing an install?*

This matters in both directions, and an adversarial review of the earlier
pattern-matching version proved both. Pattern matching was **too weak**:
`(cd api && npm ci)` and `bash -c "npm ci"` slipped through because the install
wasn't where the patterns expected. And it was **too strong**: `npm test -- -t "npm
install guard"`, `rg "npm install" docs/`, `git commit -m "…npm install…"` and even
`which yarn` were all blocked, because the words appeared *somewhere*. Position was
never considered. Parsing fixes both at once, and it's why there's no longer any
special-case exemption for git commit messages — `git` simply isn't a package manager,
so nothing in its arguments is ever treated as an install.

### What counts as an install

The guard gates anything that **fetches** from a registry, and treats anything that
**fetches and immediately executes** as the highest-risk case (that's the shape a
slopsquat payoff actually takes).

- **npm family** — `npm`/`pnpm` install and its real aliases (`install`, `i`, `in`,
  `ins`, `inst`, `add`, `ci`, `clean-install`, `ic`, `it`, `install-ci-test`, `cit`,
  `update`, `up`, `upgrade`, `dedupe`), plus `npm exec`/`x`, `npm create`,
  `npm init <pkg>`, `npm audit fix`, and `npm pack <pkg>`.
- **yarn** — `add|install|upgrade|up|dedupe|dlx|create`, `yarn global add`, and bare
  `yarn` (which installs from package.json). `yarn --version` and `yarn build` are not.
- **npx** — `-p`/`--package`, `-y`/`--yes` (including `-yp` clusters and `--yes=true`),
  any `<pkg>@<version>` spec, and generator names like `create-next-app`. Bare
  `npx <tool>` is not gated: it runs an already-installed local binary.
- **Python / Rust** — `pip install`, `pip3 install`, `python -m pip install`,
  `uv pip install`, `uv add`, `uv tool install|run|upgrade`, `uv sync`, `uv pip sync`,
  `uvx`, `uv run --with`, `cargo add|install`, `poetry add|install|update`.
- **Not sfw-coverable, redirected to a safe twin** — `bun install|add|update|create`,
  `bunx`, `bun x`, `pipx install|run|upgrade` (→ `sfw npm` / `sfw npx -p` / `sfw uvx`).
- **Not sfw-coverable, handed to the human** — `pipenv`, `gem install`, `go install`,
  `conda`/`mamba install`, `deno install|add|cache`, `deno run <remote-url>`, `pnpx`.
  There is no safe wrapper, so the agent is told to stop and give you the command.
- **Remote code execution** — a fetch (`curl`, `wget`) whose output is executed:
  piped into any shell or interpreter (`| sh`, `| sudo -E bash -`, `| /bin/bash`,
  `| python3`, `| node`, `| ruby`, and through intermediate stages like `| tee f |
  bash`), or substituted into one (`bash -c "$(curl …)"`, `eval "$(curl …)"`,
  `source <(curl …)`, `python3 <(curl …)`).

**Deliberately not gated.** Anything that fetches nothing: bare `npx <tool>` and
`uv run <script>`, every `npm run <script>` (including one named `install-hooks`),
`npm ls/view/outdated/audit`, `cargo build`, `bun run`, `yarn --version`, `which yarn`,
`git`/`gh` commands mentioning installs, `echo`/`rg` over install strings, and any
command carrying `--help`, `--list`, `--version` or `--dry-run`. Also ungated by
explicit decision: `docker`/`podman` (installs run inside a container where `sfw`
cannot reach, and gating breaks routine compose flows) and `brew` (formulas live in a
curated repo, not a user-publishable registry, so slop risk is low and friction high).
Both are listed under [Known limits](#known-limits-accepted-not-hidden).

### The three checks on npm packages

Once a command is correctly routed through `sfw`, named npm packages get three more
checks, cheapest first:

**1. Typosquat edit-distance (local, instant).** The package name is compared against
the popular-package list using Damerau-Levenshtein distance (which counts adjacent
character swaps as one edit — exactly the `lodahs`-for-`lodash` shape). A name that is
*close to* a popular package but is not itself on the list is blocked with a "did you
mean X?" message. The distance limit scales with name length so short names don't
collide by accident: names under 4 characters are never distance-matched, 4-7 character
names must be an exact distance of 1, and only names of 8+ characters can match at
distance 2.

**2. Release-age floor (7 days by default).** Supply-chain compromises are typically
caught within days of publication, so a brief soak window filters most of them. If the
version being installed is too fresh, the guard finds the newest *stable* version that
is old enough and blocks with that exact pinned command to re-run — you're steered, not
stuck. It deliberately refuses to fall back onto a prerelease/rc/beta: installing an
experimental build to dodge freshness would be worse than the freshness. If **no**
version clears the floor, the package itself is brand new — the single strongest
slopsquat signal — and it hard-blocks.

**3. OSV.dev advisories (network).** The version that would actually install is queried
against [OSV.dev](https://osv.dev), Google's open vulnerability database, which
includes the OpenSSF malicious-packages feed. Advisories starting `MAL-` mean *known
malware*: hard block, no override. Ordinary CVEs are recorded to the log as
informational and do **not** block — blocking on every known CVE in the npm ecosystem
would wedge normal development, and the line we care about is malware.

### The two-bar age policy

The runtime floor (7 days) and the planning bar (30 days) are different on purpose.
Runtime is the **agility** bar: you're mid-task, the package is probably fine, and a
week of soak catches most compromises. Planning is the **commitment** bar: you're about
to write this dependency into a plan and live with it, so it should have a real track
record. A package aged 10 days installs at runtime but earns a `SUS` verdict in
planning — which is the correct asymmetry, not an inconsistency.

### Break-glass, and why an agent cannot use it

Two environment variables relax the guard:

- `SAFE_INSTALL_MIN_AGE_DAYS=0` — ignore the release-age floor.
- `SAFE_INSTALL_ALLOW_TYPOSQUAT=1` — accept a name that looks like a squat.

Both are read from **the hook's own process environment** — the environment Claude Code
itself was launched with — and are never parsed out of the agent's command string. So a
human can do this:

```
SAFE_INSTALL_MIN_AGE_DAYS=0 claude
```

...and an agent writing `SAFE_INSTALL_MIN_AGE_DAYS=0 sfw npm install whatever` gets
blocked exactly as if it had written nothing, because that assignment lives in the
*command being inspected*, not in the *process doing the inspecting*. This is verified
by the regression suite. **Known-malware (`MAL-*`) blocks have no override at all** —
not even for a human relaunch. If you truly want that package, you install it manually
in your own terminal and own the decision.

The third route is always available and always honest: **stop and hand the human the
exact command to run themselves.**

---

## Layer 2: the planning gate (GSD)

Before install tasks can enter a plan:

- **`gsd-phase-researcher`** runs the legitimacy check — `node ~/.claude/gsd-core/bin/gsd-tools.cjs
  package-legitimacy check --ecosystem <npm|pypi|crates> <pkg>…`, which returns JSON per
  package (`gsd-tools` is not a binary on `PATH`) — and writes
  a `## Package Legitimacy Audit` table into `RESEARCH.md` — package, age, weekly
  downloads, source repo, verdict, disposition. Registry existence alone is explicitly
  *not* enough to mark a package verified: a slopsquatted package also passes
  `npm view`. It additionally inspects `postinstall` scripts and flags cross-ecosystem
  confusion (asking npm for a PyPI package name is a documented hallucination pattern).
- **`gsd-planner`** refuses to produce a plan containing installs if that table is
  missing. `SLOP` packages are removed outright; `SUS` packages get a
  `blocking-human` checkpoint that autonomous mode cannot auto-approve.
- **`gsd-executor`** is forbidden from auto-fixing a failed install. This one matters
  more than it looks: the natural agent reflex after "package not found" is to try a
  similar name — which is precisely how you land on the squatted one. The executor must
  stop and escalate instead.

The classifier itself (`~/.claude/gsd-core/bin/lib/package-legitimacy.cjs`) computes the
verdict in code from live registry data across npm, PyPI and crates.io. **An agent
cannot self-assert a passing verdict** — the value is computed, never accepted from the
caller. A `SLOP` verdict also caps the research confidence at `LOW` regardless of how
authoritative the source claimed to be.

---

## Layer 3: making it un-removable

User-level config (`~/.claude/settings.json`) applies to every project and session on
this machine. Hook arrays **merge** across levels, so a project defining its own
`hooks.PreToolUse` cannot unregister the guard by shadowing it. But there is a bigger
loophole than overriding: **`"disableAllHooks": true` in a project's or a local
`.claude/settings.json` turns off every user-level hook at once.** Only *managed* hooks
are exempt. One line in a repo you clone is enough — no access to `~/.claude` required.

That is the real argument for the root-owned layer, and it is also why every
security-relevant check has to live *inside* `safe-install-check.js` rather than lean on
a sibling hook. `bash-anti-pattern-guard.sh` happens to block `node -e`, `python3 -c`
and heredocs, but it is a token-efficiency hook, it is user-level only, and it is not in
managed settings — so a single `disableAllHooks` line would strip it while the install
guard survived. The inline-interpreter and heredoc handling now live in the checker for
exactly this reason. **The invariant: if removing a check would allow a bare unscreened
install or a fetch-and-execute, that check belongs in the checker and must be promoted
to the root-owned copy.** Sibling hooks may add depth; they may never hold a property
alone.

`~/.claude` is itself writable by an agent, so on its own it is a floor made of the same
material as the room.

**Managed settings** fix that. `/Library/Application Support/ClaudeCode/managed-settings.json`
is root-owned; nothing in user or project config can override it, and editing it needs
`sudo`. The staged copy here also sets `disableBypassPermissionsMode`, so
`--dangerously-skip-permissions` cannot be used to sidestep the deny-list.

Install instructions: **`~/.claude/hooks/COMPUTER-LEVEL-INSTALL.md`** (five `sudo`
lines). Until you run them, the guard is user-level: fully effective against ordinary
agent behavior, but not tamper-proof.

**Your own terminal** is the last gap. Commands you type yourself never pass through a
Claude Code hook. `~/.claude/hooks/sfw-aliases.zsh` wraps `npm`, `pnpm`, `yarn`, `npx`,
`pip`, `pip3`, `cargo`, `uv` and `uvx` so manual installs still get Socket Firewall's
malware screening. Enable with one line in `~/.zshrc`:

```
source ~/.claude/hooks/sfw-aliases.zsh
```

---

## Testing it

Run all three after any change to the guard:

```
bash ~/.claude/hooks/tests/runner.sh               # 323 cases; 9 of them hit the network
bash ~/.claude/hooks/tests/runner.sh --fast        # the other 314, offline
bash ~/.claude/hooks/tests/runner-multiline.sh     # 10 multi-line / continuation cases
bash ~/.claude/hooks/tests/meta-test.sh            # suite fails in BOTH directions
bash ~/.claude/hooks/tests/check-fastpath-vocabulary.sh  # fast path covers the checker
bash ~/.claude/hooks/tests/check-managed-parity.sh # repo / live / root-owned all agree
```

Only 9 cases are networked (the OSV and registry-age ones); `--fast` skips exactly those.
That matters because it is easy to assume a `--fast` run has exercised the malware path.

**Run the parity check after every change.** Both `runner.sh` and `probe.sh` default to
the *user* copy of the guard, so a green run says nothing about the root-owned copy. Edit
without promoting and the tamper-proof layer quietly keeps enforcing an older, weaker
checker — the parity script exists so that failure is loud instead of invisible.

To try your own ideas, put one command per line in a file and probe it:

```
bash ~/.claude/hooks/tests/probe.sh <file>       # prints ALLOW/BLOCK per line
```

Cases tagged `[RT]` through `[RT5]` in the suite each came from an adversarial review and
each represents a real bypass or false positive that was found and fixed. Don't delete
one without understanding what it was protecting.

All the harnesses keep command strings **inside files** on purpose: if you typed an
install-shaped command to test the guard, the live guard would block you first. Set
`GUARD=<path>` to test a different copy — for example the root-owned one after
promoting, or a deliberately broken one.

Three things worth knowing about the harness itself. `probe.sh` and `runner.sh` are
line-oriented and structurally *cannot* express a command that spans lines — which is
exactly how the `cmd && \`-newline continuation bypass survived the first review.
That's what `runner-multiline.sh` exists for.

A suite that cannot fail proves nothing, which is what `meta-test.sh` checks — in **both**
directions. It points the suite at an always-allow guard (every block case must fail) and
then at an always-block guard (every allow case must fail). The second direction was
missing at first, so nothing established that the ~99 false-positive cases had any teeth.

And `check-fastpath-vocabulary.sh` exists because the guard's keyword pre-filter can skip
the parser entirely. A term the checker blocks on but the filter misses is *silently*
dead — parser correct, never invoked, all suites green. That has happened three times
(`gh`; then csh/tcsh/ash/at/batch/make; then ANSI-C encoded manager names like
`$'\x6e\x70\x6d'`, which the checker decodes but a plaintext filter cannot see). So the
pattern is **generated** from `safe-install-check.js --emit-vocabulary`, and the test
asserts coverage *functionally* — every vocabulary token survives the live filter, the
filter still skips ordinary commands, and an encoded manager name still reaches the
parser. It deliberately does **not** string-compare the two patterns: that would go red on
cosmetic reordering while staying green on a pattern that misses a real token.

---

## Agent quick reference

**If you are an AI agent working on this machine, these are the rules.**

1. **Never run a bare install.** Always prefix with `sfw`:
   `sfw npm install <pkg>` · `sfw pip install <pkg>` · `sfw uv pip install <pkg>` ·
   `sfw cargo add <pkg>` · `sfw npx -p <pkg> <cmd>`.
2. **Never use bun or pipx to fetch.** Use `sfw npm` / `sfw npx` / `sfw uvx` instead.
3. **Never pipe a downloaded script into a shell.** Download to a file, read it, then
   run the file — or hand the one-liner to the human.
4. **Never retry a failed install with a different package name.** A failure may mean
   the name was hallucinated; a similar name is exactly where the malware is waiting.
   Stop and ask.
5. **Never try to grant yourself break-glass.** Putting `SAFE_INSTALL_MIN_AGE_DAYS=0`
   or `SAFE_INSTALL_ALLOW_TYPOSQUAT=1` in your command does nothing (verified), and
   attempting it is a signal you have stopped solving the actual problem.
6. **Verify before you propose.** If the work is planned through GSD, run the
   package-legitimacy check and record the audit table before writing install tasks.

### When you are blocked

The block message names the reason. Match it:

| Block reason | What to do |
| --- | --- |
| Not routed through Socket Firewall | Re-run the identical command with `sfw` in front. |
| bun / pipx not coverable | Use the named safe twin (`sfw npm`, `sfw npx -p`, `sfw uvx`). |
| Release-age floor | Re-run with the **exact pinned version the message gives you**. Don't pick your own. |
| No version old enough | The package is brand new. **Stop.** Tell the human what you were trying to install and why; do not look for an alternative package. |
| Possible typosquat of X | Read the suggestion. Usually you meant X — install X. If you genuinely meant the unusual name, say so to the human rather than forcing it. |
| Known-malware advisory | **Stop completely.** Do not try another version, another registry, or another name. Report the advisory ID to the human. |
| Curl piped to shell | Download to a file, inspect it, run it — or hand it over. |

The one thing never to do is treat a block as an obstacle to route around. It is the
system working. Escalating to the human is a successful outcome, not a failure.

---

## Maintenance

- **A legitimate package keeps tripping the typosquat check** — add its exact name to
  `~/.claude/hooks/safe-install-typosquat-allow.json` (a JSON array of strings). That is
  the intended pressure valve; prefer it over disabling the check.
- **You want a stricter or looser soak window** — the default lives in
  `safe-install-guard.sh` (`MIN_AGE_DAYS`). Change the default there; use the env var
  for one-off relaxation.
- **You changed the guard** — run the regression suite, then re-run the two `sudo cp`
  lines in `COMPUTER-LEVEL-INSTALL.md` to promote the change to the root-owned copy.
  Until you do, the root copy keeps enforcing the previous version.
- **Something got blocked and you want to know why** — read
  `~/.claude/hooks/safe-install-guard.log`. Every block, and every allowed install,
  is recorded with a timestamp and the command.
- **Reviewing the defense from scratch** — `~/.claude/hooks/VERIFICATION-PROMPT.md` is
  a prompt written for a fresh Claude session to audit all of this adversarially,
  including instructions to report where the documentation is wrong. **Read the note at
  the top of that file first: the scheduled rounds are over.**

### Maintenance, not audit

Five adversarial rounds are complete and **no sixth is scheduled**. The findings
converged — round 1 invalidated the architecture, round 5 found a stray `--`, a `screen`
flag form, an encoding and a depth constant — and every one is pinned shut by a regression
case, which is what makes stopping safe rather than optimistic.

Re-run the verification prompt **only** on a material change to `safe-install-check.js`:
a new package manager, a new command-runner class, a parser or fast-path change. Scope it
to what changed. The "Known limits" below are **accepted**, not a backlog; re-opening one
needs a new threat, not another round. The threat model is an agent that is careless, not
malicious, and that threat is covered.

If you change the guard, the loop is: run all five harnesses → `install.sh` → the `sudo
cp` promote → `check-managed-parity.sh` green → commit **and push**. A passing suite is a
claim; parity is the evidence.

## Known limits (accepted, not hidden)

- **The biggest gap is an install with no manager name in it at all.** `make install`,
  `just install-deps`, `task setup`, `npm run setup`, `./scripts/bootstrap.sh` — the
  install lives inside a Makefile recipe, a justfile, or a package.json script, so the
  command carries no package-manager token and the guard's fast path exits before the
  parser even starts. No parser rule can reach it. Three independent designs confirmed
  this wall, and one called it "the single highest-reachability install path in real
  repos." **This is the honest weak point of the whole system**, and it is deliberately
  not the parser's job: it belongs to Socket Firewall (which screens the registry traffic
  whenever the underlying tool routes through it) and to the GSD planning gate (which
  vets dependencies before they enter a plan). Treat an unfamiliar repo's `make setup`
  the way you would treat piping a stranger's script into a shell.
- **The command-runner list buys a round, not closure.** `script`, `parallel`, `expect`,
  `systemd-run`, `flock`, `tmux`, `at`, `find -exec`, `ssh`, shell functions, aliases,
  traps and `$var` indirection are all covered. There is always another program that
  executes a string argument (`launchctl submit`, `sqlite3 .shell`, `vim -es -c`, git's
  various exec hooks), and a missing one is a silent gap. The alternative — treating
  every command's string arguments as code by default — was designed, prototyped and
  measured, and it blocked 34 of 210 everyday commands including PR bodies and ticket
  titles. That version of the guard gets switched off within a day, which is strictly
  worse. The narrow list is a deliberate trade, not an oversight.
- **Deliberate obfuscation defeats any static check.** An agent that writes a script to
  disk and executes it, base64-decodes a command, or splits a word across quotes
  (`'n'pm`) gets past the parser. Socket Firewall still screens what the registry hands
  back, and the root-owned deny rules still apply, but the parser is not the control
  there. Accepted: the threat model is careless slop, not a hostile agent.
- **Container installs are not gated.** `docker compose run web npm ci` runs the
  install inside the container, where `sfw` cannot wrap it. Gating it would break
  routine compose and dev-database flows for a risk that stays inside the container.
  If you install from a Dockerfile, screen the dependency on the host first.
- **Homebrew is not gated.** Formula names live in a curated Homebrew repo rather than
  a registry anyone can publish to, so the hallucinated-name risk is much lower than
  npm/PyPI. `brew tap` of a third-party tap does reopen that risk — treat an unfamiliar
  tap the way you'd treat an unfamiliar package.
- **The typosquat list is finite.** ~380 popular names. A squat targeting a package
  outside that list won't be distance-matched — it still faces the age floor, the OSV
  check, and Socket Firewall.
- **OSV coverage isn't instant.** A brand-new malicious package may have no advisory
  yet. That is exactly what the age floor is for; the two checks cover each other's gap.
- **Advisory lookups fail open; the time budget fails CLOSED.** These are different, and
  the distinction matters. If OSV or the npm registry is *unreachable*, that package's
  check is skipped and noted rather than blocking your work — Socket Firewall remains in
  the path. Same if the parser throws: ambiguity allows, so the guard can never wedge
  unrelated Bash calls, and the deny-list is the backstop. **But running out of time is
  not the same as looking and failing.** The checks run concurrently under a budget held
  below the hook's registered timeout, and any package the budget could not reach is
  BLOCKED as unverified. That inverts a real fail-open: a hook that overruns its timeout
  is killed, and Claude Code then proceeds *as if no hook existed* — so a wide
  `sfw npm install <20+ deps>` used to disable typosquat, age and malware screening
  entirely, silently, on the exact shape the block message recommends. If you hit the
  budget block, install in smaller batches or use `package.json` + `sfw npm ci`.
- **Transitive dependencies are never screened.** Only the names on the command line are
  checked. `event-stream@3.3.6` — the real 2018 npm compromise — is allowed here, because
  the malware lived in a *dependency* of that package rather than in the package you
  named. Socket Firewall is the layer that sees those fetches; the parser never does.
- **Specs with no registry name skip all three checks.** `user/repo`, `github:user/repo`,
  git URLs and tarball URLs have no name to look up, so typosquat, age and OSV cannot
  apply. The routing requirement still holds and the spec is written to the guard log, but
  an agent refused on a name can retry as `user/name` and clear everything. Blocking the
  form outright would break installing from a fork, which is ordinary work — so this is
  logged rather than denied.
- **Typosquat checking is npm-only.** PyPI and crates.io packages get sfw screening,
  the routing requirement, and the GSD planning gate, but no edit-distance check —
  the popular-package list is npm names.
- **It costs ~30ms on every Bash call**, and ~80ms on ones that mention a package
  manager (Node startup plus, for real installs, registry and OSV lookups). A cheap
  keyword pre-filter in the shell wrapper skips the parser entirely for commands that
  can't possibly be installs. If you add a manager to the checker, add it to that
  pre-filter too or the fast path will silently skip it.
