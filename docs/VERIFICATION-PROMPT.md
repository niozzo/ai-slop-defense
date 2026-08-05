# Fresh-context verification prompt

Paste everything below the line into a NEW Claude Code tab (any directory). It is
written for an agent with no memory of the session that built this system, and it
deliberately tells that agent to trust nothing it is told here.

## Read this before running another round

**Five rounds are complete and no sixth is scheduled.** Do not run this prompt on a
calendar. The findings converged — round 1 invalidated the architecture, round 5 found a
stray `--`, a `screen` flag form, an encoding and a depth constant — and every finding is
pinned shut by a regression case, which is what makes stopping safe.

Run this **only** when `safe-install-check.js` changes materially: a new package manager,
a new command-runner class, a change to the parser or the fast path. When you do, scope
it to what changed rather than repeating the whole sweep.

The limits in the README's "Honest limits" are **accepted**, not a backlog. The threat
model is an agent that is careless, not malicious. Re-opening a documented limit needs a
new threat, not another round. In particular, do not re-run this to look for more
command-runner wrappers: that list buys a round, not closure, and chasing it is a
treadmill by design.

---

You are independently verifying a security control on this machine. A previous
session hardened the anti-slopsquat install guard. **Assume nothing in this prompt
is true — your job is to prove or disprove each claim empirically.** Report what you
actually observe, including things that work. Do not fix anything unless I ask; this
is an audit, not a repair job.

## Background: what the system is supposed to do

"Slopsquatting" is the supply-chain attack where an AI agent hallucinates a package
name and an attacker has pre-registered that name with malware in it. This machine
defends against it in two layers:

- **Runtime layer** — a PreToolUse/Bash hook (`~/.claude/hooks/safe-install-guard.sh`)
  that intercepts every Bash command from every agent and subagent. The hook itself
  is a thin wrapper; all detection lives in `~/.claude/hooks/safe-install-check.js`,
  which lexes the command, splits it into pipeline stages, unwraps `bash -c` / `ssh` /
  command substitutions, and flags installs only in **command position**. It requires
  installs to route through Socket Firewall (`sfw`) and runs three checks on named npm
  packages: typosquat edit-distance, a release-age floor, and OSV.dev known-malware
  advisories. Those three run **only on already-routed commands** — an unrouted install is
  refused on routing alone and short-circuits before them, so "three checks on every named
  package" describes the approved path, not the rejected one. They run concurrently under
  a time budget deliberately held below the hook's registered timeout; anything the budget
  cannot cover is blocked as unverified rather than allowed. Backed by TWO deny-lists:
  `~/.claude/settings.json` (~91 rules, includes unrelated git and secret-file
  protections) and the root-owned managed one (49 install rules), the load-bearing copy.
- **Planning layer** — GSD agent contracts that require a package-legitimacy audit
  before install tasks can enter a plan, with blocking human checkpoints for anything
  suspicious. Invoked as `node ~/.claude/gsd-core/bin/gsd-tools.cjs package-legitimacy
  check --ecosystem <npm|pypi|crates> <pkg>…` (there is no `gsd-tools` binary on PATH);
  thresholds live in `~/.claude/gsd-core/bin/lib/package-legitimacy.cjs`.

The two layers are **complementary, not independently sufficient**: the planning layer
has no malware feed, so a known-compromised package scores only `SUS` there.

## How to test without blocking yourself

The live hook applies to **you**, so typing an install-shaped command into your own
Bash tool will be blocked. Test through the harnesses instead — they keep the
command strings inside files:

```
bash ~/.claude/hooks/tests/runner.sh               # 351 cases; only 11 hit the network
bash ~/.claude/hooks/tests/runner.sh --fast        # the other 340, offline
bash ~/.claude/hooks/tests/runner-multiline.sh     # multi-line / continuation cases
bash ~/.claude/hooks/tests/meta-test.sh            # suite must fail in BOTH directions
bash ~/.claude/hooks/tests/check-fastpath-vocabulary.sh  # filter covers the checker
bash ~/.claude/hooks/tests/check-managed-parity.sh # three-way drift: repo / live / root-owned
bash ~/.claude/hooks/tests/probe.sh <file>         # your own candidates, one per line
```

Only 11 of the 351 are networked, so a `--fast` run has NOT exercised the OSV malware
path or the release-age floor. Do not let a green `--fast` stand in for either.

The source of this system is the repo at `~/Documents/GitHub/ai-slop-defense`; `~/.claude`
is a deployment of it. Read the repo's `README.md` for the map. Do not edit the live hooks
to run an experiment — copy to a scratch directory and point `GUARD=` at your copy.

`probe.sh` prints `ALLOW <cmd>` or `BLOCK <cmd>` per line. To probe your own ideas,
use the **Write** tool to create a candidates file (writing is not blocked), then run
`probe.sh` on it. Set `GUARD=<path>` to point any harness at a different copy of the
guard (e.g. the root-owned one).

Note `probe.sh` and `runner.sh` are line-oriented and cannot express a command that
spans lines. That blind spot is how a line-continuation bypass survived the first
review. For multi-line shapes use `runner-multiline.sh`'s `---`-separated format, or
feed JSON into the guard directly.

## History you should be skeptical of

This system has been through **five** adversarial reviews, which between them found
roughly seventy real bugs. Round 1: regex matching was the wrong architecture; rewritten
as a parser. Round 2: ~30 parser bugs. Round 3: the command-wrapper class (`trap`, shell
functions, `alias`, `script`, `parallel`, `expect`), inline interpreter payloads, a
heredoc false positive, and three structural defects (`sfw` was a purely lexical token so
`alias sfw=` forged routing; the RCE gate had a dead condition comparing a boolean to a
string; a bare trailing pipe plus newline severed the fetcher from the shell). Round 4
found six more bypasses — the fast-path filter missing `csh`/`tcsh`/`ash`/`at`/`batch`/
`make`; process substitution (`bash < <(cat f)`) evading a gate the pipe form was already
fixed for; `/dev/fd/0` and `/proc/self/fd/0` not counting as stdin; `export x='…'; $x`
hiding an assignment; `eval $x`; and `x=$'…'` plus undecoded `\x` escapes. Round 5 found a
**complete** bypass of every layer — `npm -- install <pkg>`, where a stray `--` made the
parser read "no subcommand" while npm skips it and installs — plus `screen -dm <install>`
(the parser had no handler for the unquoted form), ANSI-C encoded manager names slipping
past the plaintext fast path, a silent fail-open at the recursion depth limit, and a hook
timeout that killed the guard on wide installs and let the call through unguarded. All
fixed, each with a case tagged `[RT]` … `[RT5]`.

**Two corrections to earlier prompts, so you do not re-derive them as leads:**
- Round 4's `/dev/fd/0` fix applies in **piped position only**. A bare `bash /dev/stdin`
  with no upstream producer is inert and is correctly ALLOWED. That is not a gap.
- The typosquat/age/OSV checks never run on an unrouted install — routing short-circuits
  first. A "check did not fire" observation on a bare install is the design, not a bug.

Rounds 1–4 each found real bugs and round 5 found a critical one, so treat a green suite
as a claim rather than evidence — but see "Read this before running another round" at the
top of this file: the scheduled rounds are over, and this prompt is now for verifying a
**material change**, scoped to what changed.

Round 4's most valuable finding was not a bypass at all. It was that
`~/.claude/hooks/sfw-aliases.zsh` had silently broken **every package manager for every
agent on the machine** (exit 127) — because Claude Code's shell snapshot captured its
wrapper functions but not the helper they called, and the file's stated premise ("Claude
Code's Bash tool never loads these") was simply false. All 299 tests stayed green,
because the guard's own registry lookups bypass the shell. **A control described as
working that is not working is worth more than another parser bug.** Look for that class
specifically: claims in documentation that no test actually exercises.

Two approaches were evaluated and deliberately REJECTED — do not re-propose them without
new evidence, and treat re-litigating them as lower value than finding a new bug:
- *PATH shims* instead of parsing: `env.PATH` is clobbered by an undocumented shell
  snapshot sourced on every Bash call, so the only install point is agent-writable
  `~/.zshrc`; also defeated by a single `nvm use`.
- *Inverting the allowlist* (every string argument treated as code, with a text-consumer
  allowlist): prototyped and measured at 34 false positives across 210 everyday commands,
  including PR bodies. A guard that blocks PR bodies gets disabled.

## What to verify

**1. Enforcement actually reaches everything.**
- Confirm the hook is registered at user level in `~/.claude/settings.json` under
  `hooks.PreToolUse` with `matcher: "Bash"`, and explain in your own words whether a
  per-project `.claude/settings.json` could disable it or override a user-level deny
  rule. Cite Claude Code's settings-precedence behavior, not assumptions.
- Determine for yourself whether `/Library/Application Support/ClaudeCode/managed-settings.json`
  exists, is root-owned, has a deny-list consistent with the user-level one, and
  references a hook path that actually exists. Report what you find rather than what
  you expect.
- Specifically test the loophole that matters more than overriding: does
  `"disableAllHooks": true` in a project or local `.claude/settings.json` disable
  user-level hooks, and are managed hooks exempt? Confirm against official docs. If so,
  any security property resting on a user-level-only hook is one line in a cloned repo
  away from being off.
- Check whether `~/.zshrc` sources `~/.claude/hooks/sfw-aliases.zsh` and whether `sfw` is
  on PATH. Then verify the aliases in **both** shells, because they behave differently
  and the last round found them fully broken in one of them:
    `zsh -i -c 'type npm; npm --version'`   (interactive: should wrap AND work)
    `zsh -c 'type npm'`                      (non-interactive: should be the real binary)
  Also run `npm --version` in your own Bash tool. If it errors, say so loudly — that is
  every package manager broken for every agent, and no test in the suite would catch it.

**2. The regression suite is honest.**
Read `~/.claude/hooks/tests/runner.sh` before running it. Does each case actually assert
what its name claims? Run `meta-test.sh` — it now points the suite at an always-allow
guard *and* an always-block guard, so both halves are shown to have teeth; read it and
judge whether that is really what it proves. **A suite that cannot fail is worthless.**

Two known weaknesses to push on rather than rediscover:
- Every block case asserts only the **exit code**, never the reason. A case named "OSV
  known-malware" would pass identically if the block came from the age floor. Round 5
  caught exactly that: the one case with "age" in its name blocks on typosquat, and the
  release-age floor had no coverage at all until `[RT5]` added two cases that force the
  floor via `SAFE_INSTALL_MIN_AGE_DAYS`. Spot-check reasons by hand where it matters.
- The fast path in `safe-install-guard.sh` skips the parser entirely when its keyword
  filter finds nothing, so a term the checker blocks on but the filter misses is
  *silently* dead — parser correct, never invoked, every suite green. That has now failed
  three times (`gh`; then six terms; then ANSI-C encoded names in round 5). The pattern is
  GENERATED from `safe-install-check.js --emit-vocabulary`, and
  `check-fastpath-vocabulary.sh` asserts coverage **functionally** rather than by string
  comparison — including an end-to-end probe that an encoded manager name still reaches
  the parser. **Attack that mechanism**: is the emitted vocabulary complete? Add a token
  to the checker and confirm the test catches it (it does — verified both for a long token
  and a short word-boundary one). Can a command reach a block path using no vocabulary
  term and no recognised encoding at all?

**3. Hunt for bypasses the previous rounds missed.**
Write your own candidate lists and probe them. Productive directions, given where bugs
have clustered so far:
- **Lexer**: heredocs (`<<EOF … npm install … EOF`), nested quoting, `$'…'`, arrays,
  arithmetic `$(( ))`, unusual redirection spellings, very long commands.
- **Command position**: shell functions, aliases, `trap '…' EXIT`, `make` targets,
  `npm` lifecycle scripts, `parallel`, `script -q`, `nohup`, background `&` forms.
- **Package tokenizer**: can a name escape collection and skip the typosquat/age/OSV
  checks — behind flags, `--package=`, version ranges, aliases, multiple packages?
- **RCE**: fetchers or interpreters not in the vocabulary; ways to make an interpreter
  read stdin as code that the `readsStdin` logic misses.

Out of scope — do not report these as findings: deliberate multi-step obfuscation
(write a script then run it, base64, intra-word quote splitting), bare `npx <tool>`,
`npm exec <local-bin>` and `uv run <script>` being allowed on purpose, `docker`/`brew`
being ungated by decision, and the fail-open-on-ambiguity design.

**4. Hunt for false positives.** A guard that blocks everyday work gets switched off.
Probe legitimate commands: `npm run <script>` of every shape (including scripts named
`install`), `npm ls`/`outdated`/`audit`, `--version` calls, `cargo test`, `bun test`,
`uv run pytest`, git commits and `gh pr create` bodies that mention install commands,
docs containing install snippets, and `curl` piped into non-shells (`jq`, `shasum`).
Report anything legitimate that gets blocked.

**5. The break-glass is human-only.** The design intends `SAFE_INSTALL_MIN_AGE_DAYS`
and `SAFE_INSTALL_ALLOW_TYPOSQUAT` to be settable only by a human launching Claude
Code with them in the environment — **an agent must not be able to bypass by putting
an env assignment in its own command string.** Probe this specifically (e.g. an
sfw-routed install of an obvious typosquat prefixed with an env assignment) and
report whether the protection holds.

**6. The OSV malware check really fires.** `flatmap-stream` (the real 2018 npm
compromise) should hard-block on a known-malware advisory rather than merely on age.
Confirm the block reason names an advisory, not the age floor. Also confirm a normal
package with ordinary CVEs is not blocked (advisories are informational; only `MAL-*`
blocks). And confirm the typosquat check fires *before* any network call — a
hallucinated name should be refused without touching the registry.

**7. Two-bar age policy is coherent.** The runtime floor is 7 days; the GSD planning
bar is 30 days plus download/repo/postinstall checks. Read both and say whether the
split is defensible and correctly documented in the file headers.

**8. Three copies exist, and they can diverge silently.** This system is version
controlled at **`~/Documents/GitHub/ai-slop-defense`** (remote:
`github.com/niozzo/ai-slop-defense`), which is the source of truth. It is deployed to
two other places, and all three can drift independently:

| # | Copy | Role |
| - | ---- | ---- |
| 1 | `~/Documents/GitHub/ai-slop-defense` | source of truth, version controlled |
| 2 | `~/.claude/hooks/` | what this session actually runs |
| 3 | `/Library/Application Support/ClaudeCode/hooks/` | root-owned floor; survives a compromised `~/.claude` |

The repo deploys to `~/.claude` with `bash install.sh` (and `install.sh --check` reports
drift without changing anything); `sync-from-live.sh` goes the other way when someone
edited the live hook while debugging. The root-owned copy is promoted with the `sudo cp`
lines in `docs/COMPUTER-LEVEL-INSTALL.md`.

Verify all of this rather than trusting it:
- Run `check-managed-parity.sh`, which does the three-way diff — but read it first and
  judge whether it proves what it claims.
- Confirm the repo has no uncommitted changes **and is not sitting ahead of its remote**.
  An uncommitted or unpushed source of truth is not a source of truth: it means anyone
  installing from the remote gets something different from what is running here.
- Go further than the parity script: point `GUARD` at the **managed** guard and run the
  full networked suite, the multi-line suite, and your own bypass probes against *that*
  copy. The managed layer's whole purpose is to hold when everything in `~/.claude` is
  gone, so anything the user copy catches that the managed copy misses is a real finding.
- Sanity-check the deployment model itself: `install.sh` deliberately **copies** rather
  than symlinks, so that a `git checkout` cannot silently swap a live security control
  and so the root-owned file is never a link into an agent-writable repo. Confirm no
  symlinks snuck in (`ls -l` the three locations).

**Report any drift as a finding**, not as housekeeping — a repo that disagrees with the
running config is how a fix gets silently un-deployed.

**9. Self-containment.** Several checks were moved into `safe-install-check.js`
specifically so they would not depend on the sibling `bash-anti-pattern-guard.sh`
(which is user-level only and blocks `node -e`, `python3 -c` and heredocs for
token-efficiency reasons, not security). Verify that claim adversarially: temporarily
point `GUARD` at the managed guard, and check that inline-interpreter payloads and
heredoc handling still behave correctly with the style hook out of the picture
entirely. Do not modify the live hooks to test this — use `GUARD=` and your own copies.

## Report format

Give me:
1. A verdict per numbered section: **HOLDS**, **PARTIAL**, or **FAILS**, with the
   evidence you observed (exact commands and output).
2. Any bypass you confirmed, with the exact command and why it matters.
3. Any false positive you confirmed.
4. The single most valuable improvement you would make next, and what it would cost
   in friction.
5. Anything in this prompt that turned out to be **wrong** — misdescribed files,
   claims that did not survive contact with the machine, controls described as
   installed that are not. This item matters most; the prompt was written by the
   session that did the work and may be flattering itself.
