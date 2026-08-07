# ai-slop-defense

Stops an AI coding agent from installing hallucinated or malicious packages.

Ask an agent to add a dependency and it will sometimes invent a package name that sounds
exactly right but does not exist. Attackers mine model output for those names, register
them, and put malware in them. The next agent that hallucinates the same name installs a
working payload without anyone typing anything wrong. That is **slopsquatting** —
typosquatting aimed at a machine's confident guess rather than a human's typo, and it is
worse than the classic version because the agent has no doubt to act on. On a dev machine
an npm `postinstall` script runs as you, with your keys and your source tree.

This repo is a working defense against that, built and adversarially tested on a real
machine. It assumes the agent is **careless, not malicious**: a determined adversary with
a shell can obfuscate past any static check. What it stops is the realistic failure — an
agent reflexively installing something it hallucinated, or reflexively retrying with a
different name after being told no.

## What's here

| Path | What it is |
| --- | --- |
| `hooks/safe-install-guard.sh` | The Claude Code `PreToolUse`/`Bash` hook. Thin: fast-path filter, then delegates. |
| `hooks/safe-install-check.js` | All detection. Lexes the command, finds installs in **command position**, then runs typosquat / release-age / OSV-malware checks. |
| `hooks/safe-install-popular-packages.json` | ~380 popular npm names, the typosquat reference set. |
| `hooks/safe-install-typosquat-allow.json` | Your escape hatch for legitimate names that look like squats. |
| `hooks/sfw-aliases.zsh` | Routes *your own terminal's* installs through Socket Firewall too. |
| `hooks/main-branch-guard.sh` | Second guard: keeps an agent from pushing to `main` or merging its own PR. See below. |
| `tests/` | 386-case install suite, 13-case multi-line suite, meta-test, fast-path / `npm view` shape / internal-error checks, managed-parity check, 52-case main-branch-guard suite, ad-hoc prober. |
| `docs/SLOPSQUAT-DEFENSE.md` | The guide. Written for a human to read start to finish, with an agent quick-reference. |
| `docs/COMPUTER-LEVEL-INSTALL.md` | Promoting the guard to root-owned, un-overridable policy. |
| `docs/VERIFICATION-PROMPT.md` | A prompt for a fresh agent session to audit the whole thing adversarially. |
| `.planning/TRIAGE.md` | The backlog. Opens with a "START HERE" state snapshot, then every deferred item with the trigger that makes it worth doing, including the dispositions of the honest limits below. |
| `docs/DOWNSTREAM-HANDOFF.md` | Re-vendor briefing for the consumer that hash-pins the two hook files. Regenerate after any change to them. |
| `install.sh` / `sync-from-live.sh` | Deploy repo → machine, and pull machine → repo. |

## Requirements

- macOS with [Claude Code](https://claude.com/claude-code)
- [Socket Firewall](https://socket.dev) (`sfw`) on `PATH` — it proxies the registry and
  refuses known-malicious packages
- `node` and `jq`
- Any `npm`. npm 12 changed `npm view --json` to always return an array where earlier
  versions returned an object, and the release-age lookup reads that answer as a map —
  an array parsed, yielded no version keys, and switched off the age *and* OSV-malware
  checks with no output at all. Both shapes are handled and pinned by
  `tests/check-npm-view-shape.sh`. Note this was a *silent* break: a routine version bump
  disabling two checks, discovered by reading the changelog rather than by any test going
  red, which is why that test now exists.

## Install

```
bash install.sh
```

That deploys into `~/.claude` and runs the suite. It deliberately does **not** edit
`settings.json`, promote the root-owned copy, or touch your `~/.zshrc` — it prints those
steps instead, because each one changes enforcement on a running machine. See
`docs/COMPUTER-LEVEL-INSTALL.md`.

The repo is the source of truth; deploying is an explicit copy rather than a symlink, so
a `git checkout` can never silently swap the live security control, and the root-owned
copy stays a real file rather than a link into a writable repo.

## How it works

Two layers, at two different moments — complementary rather than independently
sufficient. The planning layer has no malware feed (a known-compromised package scores
only "suspicious" there, on low downloads), and the runtime layer never sees a dependency
that was rejected during design. Each covers what the other structurally cannot.

**Planning layer** — before an install is ever proposed, a package must clear existence,
age, download-count, source-repo and postinstall-script checks. Catches hallucinated
names at design time, when fixing costs nothing. (This half is wired into a specific
agent workflow and is not shipped here; `docs/SLOPSQUAT-DEFENSE.md` describes it.)

**Runtime layer** — this repo. A hook inspects every Bash command from every agent and
subagent, requires installs to route through Socket Firewall, and independently checks
each named npm package against a typosquat edit-distance list, a release-age floor, and
OSV.dev's known-malware advisories. Catches everything the planning layer never saw:
ad-hoc installs, mid-debug experiments, subagents that never read the plan.

Those three package checks run **only on commands that already route through `sfw`**: an
unrouted install is refused on routing alone and never reaches them. So "three checks on
every named package" describes the approved path, not the rejected one. The checks run
concurrently under a time budget held below the hook's timeout, because a hook that
overruns its timeout is killed and the tool call proceeds *as if no hook existed* — so
anything the budget cannot cover is reported and blocked rather than quietly allowed.

**Where it fails closed, and where it does not.** That budget behaviour is one branch of
three, and it is worth stating the other two plainly rather than letting "fail-closed"
generalize. Where the parser *knows* it gave up, it blocks: past 8 levels of nesting, and
on budget exhaustion. Where the parser *does not know* it gave up, it allows: a head word
it has no handler for falls through to the end of stage analysis and produces no output,
and no output is the allow contract. That second branch is the same thing limit #2
records below — it is architectural, since blocking every unknown head word would block
every command — and it was measured on 2026-08-06 rather than assumed: `volta run`,
`mise exec`, `op run`, `doppler run`, `direnv exec` and `dotenv -e … --` each pass an
unrouted install of a distance-1 typosquat straight through. The third branch is an
internal error. That one still fails open — a bug in the checker must not wedge every
Bash call — but it no longer does so silently, and no longer discards a verdict the
parser had already reached: before SD-17, a crash arriving after a BLOCK threw that BLOCK
away with it, so the install proceeded on the strength of an unrelated later failure.

The detector is a **parser, not a pattern match**. It lexes the command the way a shell
would, splits it into statements and pipeline stages, unwraps the things that run other
commands (`bash -c`, `ssh`, subshells, `$(…)`, `trap`, shell functions, `alias`,
`script`, `parallel`, `expect`), and only then asks: is the program running *here* a
package manager doing an install? An earlier regex version was simultaneously too weak
(`(cd api && npm ci)` slipped past) and too strong (`which yarn` blocked). Both failures
had one cause: position was never considered.

## Testing

```
bash tests/runner.sh                        # 386 cases; 11 of them hit the network
bash tests/runner.sh --fast                 # the other 375, offline
bash tests/runner-multiline.sh              # line-continuation / heredoc shapes
bash tests/meta-test.sh                     # suite fails in BOTH directions
bash tests/check-fastpath-vocabulary.sh     # fast path covers the checker's vocabulary
bash tests/check-npm-view-shape.sh          # age lookup survives both `npm view --json` shapes
bash tests/check-internal-error.sh          # a crash mid-run keeps the verdict it reached
bash tests/main-branch-guard-cases.sh       # 52 cases for the second guard
bash tests/check-managed-parity.sh          # repo / live / root-owned agree; runs both guards
```

Three things worth knowing about the harness. It keeps command strings **inside files**,
because typing an install-shaped command to test the guard gets you blocked by the guard.
`meta-test.sh` exists because a suite that cannot fail proves nothing — it points the
suite at an always-allow guard *and* an always-block guard, so both the block cases and
the false-positive cases are shown to have teeth. And `check-fastpath-vocabulary.sh`
guards the nastiest failure shape in the system: the hook's keyword pre-filter can skip
the parser entirely, so a term the checker blocks on but the filter misses is silently
dead while every suite stays green. The pattern is generated from the checker rather than
maintained by hand, and that test fails if they drift.

Cases are tagged `[RT]`, `[RT2]`, `[RT3]`, `[RT4]`, `[RT5]`, `[RT6]` by the adversarial
round that found them. Each one encodes a real bypass or false positive. Don't delete one
without understanding what it was protecting.

## Honest limits

Every limit carries its disposition. **Backlog** means a concrete work item exists in
[`.planning/TRIAGE.md`](.planning/TRIAGE.md) with an explicit trigger — it gets done when
the trigger fires, not before. **Accepted** means it will not be addressed: the trade-off
was examined and stands, and re-opening it needs a new threat, not another review round.

- **An install with no manager name in it is invisible.** `make install`,
  `npm run setup`, `./scripts/bootstrap.sh` — the install lives in a Makefile recipe or a
  package.json script, so the parser sees the outer command but has nothing checkable in
  it. This is the real weak point. **Backlog: SD-06** — ambient `sfw`, empirically scoped:
  `sfw make install` is valid today, and the proxy env it injects inherits into every
  child process a recipe spawns — plus **SD-13**, NOTE-only telemetry to measure how often
  the path is actually exercised before deciding on enforcement.
- **The command-runner list buys a round, not closure.** There is always another program
  that executes a string argument. The alternative — treating every string argument as
  code — was prototyped and measured at 34 false positives across 210 everyday commands,
  including PR bodies. A guard that blocks PR bodies gets switched off, which is worse.
  **Accepted** — every common macOS argv-executor is verified handled and pinned by
  regression cases. **Backlog: SD-14** adds only an instrument (an offline transcript
  audit that catches the next runner on evidence rather than luck), never enforcement.
- **Deliberate obfuscation wins.** Base64-decode a command, split a word across quotes,
  stage the payload behind an alias chain. Out of scope by design. **Accepted** — with one
  carve-out that turned out not to be obfuscation at all: an agent writing an ordinary
  setup script and then running it is careless workflow (agent rules on this machine
  encourage the write-a-file pattern), and that shape currently clears every layer.
  **Backlog: SD-11** — read agent-executed scripts through the existing parser at hook
  time, inheriting its measured false-positive profile.
- **Typosquat distance is npm-only.** PyPI and crates.io get Socket Firewall screening and
  the routing requirement, but no edit-distance check. This is the largest remaining gap,
  since slopsquatting concentrates on PyPI. **Backlog: SD-02** — the PyPI port, scoped to
  a bounded four-point delta with the PEP 503 normalization trap named — and **SD-03**
  (Go/Cargo, gated on SD-02's plumbing).
- **Transitive dependencies are never screened here.** Only the names you type are
  checked. `event-stream@3.3.6` — the actual 2018 attack — is allowed by this layer,
  because the malware lived in a dependency rather than in the package named on the
  command line. **Accepted — the delegation to Socket Firewall is verified, not assumed:**
  its proxy screens every fetch at any depth of the resolved tree, and the 2018 payload
  (`flatmap-stream`) is in its confirmed-malware feed. Two residuals accepted with it: the
  free tier only warns on AI-detected-but-unconfirmed malware, and locally cached
  artifacts generate no fetch to screen.
- **Non-registry specs are unscreened.** `user/repo`, `github:user/repo`, `file:` and
  tarball URLs skip typosquat, age and OSV entirely, because none of those checks have a
  registry name to work with. Blocking the form outright would break installing from a
  fork, which is ordinary work. **Backlog: SD-10** — an agent told "no" on a name and
  retrying as `user/name` is precisely this guard's stated core threat, and the block log
  already holds the state to catch the retry without touching legitimate forks.
- **Container and Homebrew installs are ungated.** Three dispositions. Homebrew-core
  formulas: **accepted** — human maintainer review, 2FA, and CI audits are verified
  current, and a hallucinated core name simply errors. Third-party taps: **backlog SD-12**
  — arbitrary Ruby with user privileges, a real 2026 incident (Trivy's compromised tap),
  and Homebrew ≥6 closes it with tap trust, so this is a version check rather than guard
  code. Checked 2026-08-06: this machine runs 5.1.6 against a current 6.0.15, with two
  third-party taps already installed, so tap trust is **not** active and the exposure is
  live rather than theoretical. Installs the parser can already see wrapped in `docker run`/`exec`: **backlog
  SD-15**. Installs genuinely inside a container or a Dockerfile: **accepted** — `sfw`
  cannot reach them, and the blast radius stays in the container unless bind mounts widen
  it.
- **Two enumerated lists added in round 6 buy a round, not closure.** The `screen`/`tmux`
  value-taking-flag tables are hand-listed, so a value flag not in them can still shift
  the walk onto the wrong token; and the local-generator allowlist that unblocks
  `eval "$(rbenv init -)"` covers named tools, so the next `foo init -` idiom is refused
  until someone adds it. **Accepted, with the failure modes deliberately opposite.** A
  missing *flag* now blocks as unresolvable rather than passing silently, so the gap is
  loud and safe; a missing *generator* is a false positive, which is the direction that
  gets a guard switched off — so that list is the one to extend on sight. Neither is a
  blanket rule, because the blanket versions are what this repo has already measured and
  rejected: treating every string argument as code cost 34 false positives across 210
  commands, and allowing any local producer into an interpreter would re-open
  `bash <(cat payload)`, a pinned block.

## The main-branch guard

A second, smaller guard ships from this repo: `hooks/main-branch-guard.sh`. Different
threat, same shape — an agent doing something careless and hard to undo, caught at the
`PreToolUse`/`Bash` boundary.

It refuses `gh pr merge` (merging is the human's call), `git push --all`/`--mirror`, any
refspec push targeting `main`/`master`, a bare `git push` while HEAD is on main,
`git -C <dir> push` into a checkout it cannot inspect, deleting the remote `main`, and
`gh api` writes to the `main`/`master` ref. Deleting a *non-main* remote branch while
standing on main is explicitly allowed — that is the everyday cleanup after a merge, and
refusing it is what sent an agent looking for an unguarded route in the first place.

**It is user-level only, deliberately.** The managed root-owned layer exists because a
project's `"disableAllHooks": true` switches off user-level hooks — catastrophic for the
install guard, much less so here. The git protections in `~/.claude/settings.json` are
**permission deny rules, not hooks**; permissions merge across scopes and a project cannot
remove a user-level deny, so `git push origin main`, `git push -f` and `git branch -D main`
stay blocked with every hook off. Only what the hook adds over static matching rides on
the hook itself. `check-managed-parity.sh` states that absence out loud rather than
letting "not promoted" and "silently missing" look the same in a diff.

Honest limits are in the file header. The short version: it reads the branch of its own
working directory (so `cd /other-repo && git push` is not resolved), and rule 7 covers the
REST ref endpoints — `gh api graphql`, raw `curl` with a token, and the web UI are all
still open. The point is to cover the tool sitting right next to a refused `git push`, not
to seal every route.

## Maintenance, not audit

Six adversarial rounds are complete and **no further round is scheduled.** The findings
converged: round 1 invalidated the architecture, round 6 found a quoting form, a flag
walk and three one-token variable tricks. Each round's findings are pinned shut by
regression cases, which is what makes stopping safe.

Round 6 is worth reading as a correction to "converged", though. Its headline finding was
the **fourth** instance of one shape — the parser being correct and never invoked — after
`gh` in round 3, `csh`/`at`/`make` in round 4 and ANSI-C in round 5. Four rounds in a row
found the same class in a different disguise, and round 6's disguise was the plainest yet:
`np''m install`, which is not an attack technique but a quoting habit. The pattern to
watch is not "are there more bypasses" but "the dispatch layer keeps being narrower than
the parser". `tests/check-fastpath-vocabulary.sh` now asserts three properties of that
layer end-to-end rather than one.

Re-run `docs/VERIFICATION-PROMPT.md` **only** when `safe-install-check.js` changes
materially — a new package manager, a new command-runner class, a parser change — and
scope it to what changed. The honest limits each carry a disposition: **Backlog** items
live in `.planning/TRIAGE.md` and get done when their trigger fires; **Accepted** items
are not a backlog, and re-opening one needs a new threat, not another round. The threat
model is an agent that is careless, not malicious.

## Provenance

Built in one session against a live machine, then hardened across **five** adversarial
review rounds that between them found roughly seventy real bugs, including an architecture
that had to be replaced wholesale. Every finding that survived verification became a
regression case.

Round 1 (56 agents) killed the regex architecture. Round 2 (45 agents) found ~30 parser
bugs. Round 3 (independent audit + a 15-agent design workflow) found three structural
defects — `sfw` was a purely lexical token, the RCE gate's second condition was dead code,
and a trailing pipe severed the fetcher from the shell. Round 4 found the fast-path
vocabulary gaps and a live outage in `sfw-aliases.zsh` that had broken every package
manager for every agent while 299 tests stayed green. Round 5 found a complete bypass of
every layer via a stray `--`, a `screen -dm` form the parser had no handler for, an
ANSI-C encoding the pre-filter could not see through, and a hook timeout that failed open
on wide installs. Round 6 found ordinary intra-token quoting (`np''m install`) defeating
the pre-filter, a `screen`/`tmux` flag walk that gave up silently mid-options, three
one-token defeats of the shell-carrier scan (a flag after `declare`, a newline instead of
`;`, and an unquoted value splitting the manager from its subcommand) — and, in the other
direction, a false-positive class that refused `eval "$(rbenv init -)"` and
`source <(kubectl completion bash)`.

**The rounds are finished.** See "Maintenance, not audit" above.
