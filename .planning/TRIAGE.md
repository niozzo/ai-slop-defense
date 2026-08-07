# TRIAGE.md — backlog

Deferred work for this repo. Every item carries a **trigger**: the thing that has to happen
before it is worth doing. An item with no fired trigger is not a todo, it is a breadcrumb —
the point is that the trade-off gets reconsidered on evidence rather than on mood.

Items use the **`SD-xx`** namespace. **New items allocate from `next_id: SD-25`** — bump it
here rather than eyeballing the highest ID.

---

## START HERE — state as of 2026-08-06

Everything below this section is backlog. This section is orientation: where the machine
and the repo actually are, so a future session does not have to reconstruct it.

**Repo:** `main` at `0d8dae3`, no other branches. Rounds 1–6 complete, no further round
scheduled. Suites: `runner.sh` 386/0 (11 network), `runner-multiline.sh` 13/0,
`meta-test.sh` red in both directions, plus `check-fastpath-vocabulary.sh`,
`check-npm-view-shape.sh` (7), `check-internal-error.sh` (3),
`main-branch-guard-cases.sh` (52).

**Machine:** deployed and promoted. `check-managed-parity.sh` is green across all five
sections — repo, `~/.claude`, and the root-owned copy under
`/Library/Application Support/ClaudeCode` are identical, and the root-owned copy passes
all 386 cases standing alone. **If you change a hook, you must re-run `bash install.sh`
AND re-promote with the sudo lines in `docs/COMPUTER-LEVEL-INSTALL.md`** — otherwise the
root-owned floor keeps enforcing the previous version. Parity is what catches that.

**Downstream:** a consumer vendors `safe-install-check.js` + `safe-install-guard.sh`
verbatim and hash-pins them. `docs/DOWNSTREAM-HANDOFF.md` is the re-vendor briefing for
the state at `0d8dae3`; regenerate it after any change to those two files.

**Pending human actions, not code:**

| | Status |
|---|---|
| `brew update` (5.1.6 → 6.x, activates tap trust — SD-12) | **open**, recommended, low risk |
| npm 10.9.3 → 12 (SD-07) | **do not**, blocked on Node ≥22.22.2 + `allowScripts` across 12 repos |

**Highest-value item left in the backlog: SD-02** (PyPI typosquat parity). It is the
largest documented gap, has the hardest evidence behind it (109 of 127 universal
hallucinations were PyPI names), and is already scoped to a bounded four-point delta with
the PEP 503 normalization trap named. Everything else is smaller or evidence-gated.

---

## Captured 2026-08-05 — competitive research sweep

A survey of what else exists in this space, and what each competitor does better than we do.

**Surveyed:** `attach-dev/attach-guard` (MIT, PreToolUse hook, closest architectural match),
`Dicklesworthstone/destructive_command_guard` (5.6k★, Rust, tree-sitter), `aryanbhosale/sh-guard`
(tree-sitter-bash, MCP server), `matte1782/phantom_guard`, `0xToxSec/slopcheck`, `safedep/vet`
(Apache-2.0, 1.1k★), `openguardrails/agentfw`, the Thinkst Package Proxy, pnpm 11 / npm v12
defaults, and the 2026 slopsquatting replication study (arXiv 2605.17062).

The sweep started from `visa/visa-vulnerability-agentic-harness`, which turned out to be an
unrelated category — an 11-stage LLM pipeline that scans existing source for vulnerabilities and
auto-patches them. No install gating, no registry checks, no agent guardrails. Recorded so the
same lead does not get chased twice.

**Headline: nothing surveyed supersedes this repo.** The niche slopsquat tools (phantom_guard,
slopcheck) are report-first CLIs with no command parsing and no agent enforcement. The mature
command parsers (dcg, sh-guard) explicitly exclude package integrity — dcg says so outright, and
sh-guard states no handling for `bash -c`, ssh or subshells, which is exactly what our parser is
for. The supply-chain tools (vet, agentfw) do not parse commands at all; agentfw's supply-chain
support is roadmap-only. Parser-based command-position detection with nested-runner unwrapping,
hardened by five adversarial rounds into 351 pinned cases, is unmatched in the survey.

**So every item below is a graft of one competitor's better idea, not a reason to revisit the
architecture.** Read them that way.

### Enforcement UX — turning "no" into a safe "yes"

| ID | Item | Source | Severity | Trigger | Rationale |
|----|------|--------|----------|---------|-----------|
| SD-01 | ✅ **RESOLVED 2026-08-06 — already implemented; the gap was coverage, not behaviour.** See "Landed" below. **Safe-version rewrite instead of a bare block.** attach-guard resolves candidate versions on an unpinned install and offers the newest *passing* one as a rewrite (`npm install axios` → `axios@1.7.9`) rather than refusing. Ours is binary allow/block, so a legitimate package that trips the release-age floor forces either an allowlist edit or a switched-off guard. Fix direction: on an age-only or score-only failure where an older passing version exists, emit the pinned rewrite inside the block message so the agent retries correctly on the first bounce. | attach-guard | should | Next `safe-install-check.js` change, OR the first time the age floor blocks a package that was actually wanted | The README's own adoption argument — "a guard that blocks PR bodies gets switched off, which is worse" — applies to the happy path too. Highest-value graft in the sweep: turns the guard from a gate into an assistant while weakening no check. |
| SD-04 | **Gray-band verdict instead of binary.** attach-guard scores 0–100 with a hard deny below 50 and a 50–70 gray band that asks rather than refuses. A third "ask the human" tier would handle the borderline-but-legitimate package without an allowlist edit. | attach-guard | could | **Watch `hooks/safe-install-typosquat-allow.json`.** That file accumulating entries IS the signal that binary is too blunt. No other trigger. | Deliberately not adopted now: the allowlist is near-empty, which means binary is fitting the traffic. A gray band buys a scoring model, a threshold to tune and a new prompt path. Paying that before the allowlist shows strain is premature. |

### Ecosystem parity — the documented largest gap

| ID | Item | Source | Severity | Trigger | Rationale |
|----|------|--------|----------|---------|-----------|
| SD-02 | **PyPI parity for typosquat + release age.** Extend the edit-distance check and the age floor to PyPI. Scoped 2026-08-05 (limits audit) — the pipeline is npm-hardcoded at exactly four points in `safe-install-check.js`, and the fix is collect + check only: (1) spec collection — `npmSpecs` is the sole accumulator; the `pip` / `python -m pip` / `uv` branches enforce routing and return without capturing names; (2) spec parsing — `splitSpec` reads npm's `name@version`; pip grammar (`==`/`>=`/`~=`, `[extras]`, `;` markers, `-r`/`-e`/paths via the existing `noteNonRegistry` route) needs its own splitter; (3) age lookup — `fetchTimes` shells to `npm view`; the PyPI analogue is `curl https://pypi.org/pypi/<name>/json` reading `upload_time_iso_8601`, consistent with the existing curl-to-OSV pattern; (4) the OSV `ecosystem: 'npm'` literal becomes `'PyPI'`. The lexer, routing branches and fast-path vocabulary already cover pip/uv — no parser or pre-filter change. Name list: hugovk/top-pypi-packages (monthly top-15k by 30-day downloads, JSON/CSV; check its data licence before vendoring), curated to ~top-500 to match the npm list's ~380 scale — pypi/warehouse#9527 measured 29 of 40 historical PyPI typosquat attacks targeting top-1000 names. **One correctness trap: PEP 503.** PyPI folds `-`/`_`/`.` into one equivalence class and rejects registrations that collide after normalization — so separator-swap squats cannot exist on PyPI, while a naive port would BLOCK legitimate spellings (`pip install python_dateutil` IS python-dateutil; unnormalized distance calls it a distance-1 squat, and an FP of that shape is how guards get switched off). Normalize both candidate and list before the membership test and the distance computation; normalized-equal means same package, never a squat. Folding stays ecosystem-scoped — npm names must NOT be folded (`lodash.get` is a real package distinct from a `lodash-get` squat). | attach-guard + hugovk/top-pypi-packages | should | Whenever SD-01 or any other change opens `safe-install-check.js` | The README already calls this "the largest remaining gap, since slopsquatting concentrates on PyPI." The replication study puts numbers on it: **109 of 127 universal hallucinations were PyPI names, vs 18 npm.** The scoping above de-risks the port to a bounded, mostly-mechanical delta with one named FP trap — and the trap matters more than the feature. |
| SD-03 | **Go and Cargo parity.** `go get`, `go install`, `cargo add`, `cargo install` are recognized for `sfw` routing but get no independent existence / age / OSV check. attach-guard applies its policy to all four, with ecosystem-specific version syntax (`@` for Go, `@=` for Cargo). | attach-guard | could | With SD-02, or the first time an agent adds a Go/Rust dependency on this machine | Lower priority than PyPI: the hallucination corpus is overwhelmingly PyPI + npm, and neither Go modules nor crates.io shows the same slopsquat concentration yet. Cheap once SD-02 has built the second-ecosystem plumbing. Note (limits audit 2026-08-05): crates.io registrar-blocks names differing from an existing crate only by `-`/`_` or case (RFC 940 lineage), so separator squats are non-registrable there — any future Cargo list port must apply the same fold-before-match rule as SD-02's PEP 503 handling, and the remaining vector is genuine edit-distance squats only. |

### Structural coverage

| ID | Item | Source | Severity | Trigger | Rationale |
|----|------|--------|----------|---------|-----------|
| SD-05 | **Confirm fail-closed on unparseable input.** dcg classifies any AST node type not on its allowlist as "too complex" and defaults to a permission prompt rather than passing through. Verify `safe-install-check.js` has the equivalent posture for a command its lexer cannot fully model. The README documents fail-closed behaviour for the *network time budget*, which is a different failure mode from a parse it does not understand. | destructive_command_guard | should | **Now** — this is a read of existing code, not a change | Cheapest item here, and the worst downside if the answer is no. Rounds 1–5 found bypasses via a stray `--`, a `screen -dm` form and an ANSI-C encoding; every one is the shape "the parser did not model this and let it through." If the default on an unmodelled shape is already block, this closes in one read and gets written into the README. |
| SD-06 | **Ambient sfw for manager-less installs — wrap wider, not deeper.** The README's stated real weak point: `make install`, `npm run setup`, `./scripts/bootstrap.sh` hide the install in a file the parser cannot read. Scoping is DONE (2026-08-05, empirical, this machine): `sfw` accepts arbitrary commands (`sfw make install` is valid today), and its screening rides ordinary env inheritance — it injects `HTTP(S)_PROXY` plus per-run CA env vars (`NODE_EXTRA_CA_CERTS`, `PIP_CERT`, `SSL_CERT_FILE`, `CARGO_HTTP_CAINFO`, `GIT_SSL_CAINFO`) into the child, so every descendant a Makefile or package.json script spawns is covered; verified three levels deep (sfw → bash → env → curl still proxied). MITM is selective (registry hosts only — `example.com` tunnels untouched with system CAs), so wrapping does not break non-registry TLS clients. Nested `sfw sfw …` works, so this composes with the guard's prefix rule. Fix direction, staged: (1) docs + agent-rules change — "opaque runner in an unfamiliar repo ⇒ prefix with sfw": `sfw make install`, `sfw npm run setup`, `sfw ./scripts/bootstrap.sh`; also correct the README/guide wording — these shapes DO reach the parser (`make`/`npm`/`script`/`.sh` all match the fast path; only an extensionless, script-less name like `./setup` fast-exits), which then has nothing checkable. (2) Optionally launch agent sessions as `sfw claude` for zero-thought session-wide coverage; ~0.7s spin-up per wrap, `NO_PROXY` spares localhost. NOT the fix: Thinkst-style index-URL repointing — needs infra sfw Free lacks (Free is wrapper-mode only, no custom registries) and rewrites npm lockfile `resolved` URLs. | Thinkst Package Proxy + empirical sfw probe 2026-08-05 | should | Next docs pass for step 1 (it is a docs/agent-rules change, no code). Step 2 (`sfw claude`) after step 1 shows no friction in ordinary use. | The only item attacking the TOP documented limit, and the mechanism is already installed: a proxy inherited by every child process cannot be bypassed by a command shape the parser never learned. Honesty: this narrows the limit, not closes it — ambient sfw applies Socket's malicious-package feed (transitive deps included, which the parser path never sees) but NOT typosquat distance, the age floor, or OSV; those need a named package from a parsed command, so a day-old squat not yet in Socket's feed still passes. Known holes: `sudo` strips proxy env (`env_reset`), so sudo-wrapped recipes are hollow; static binaries ignoring proxy env go direct. Both acceptable under careless-not-malicious. |
| SD-09 | **Evaluate tree-sitter-bash vs the hand-rolled lexer.** Both mature command guards surveyed parse with tree-sitter-bash rather than a hand-written lexer — dcg (three-tier trigger→extract→AST) and sh-guard (typed syntax trees). Stated benefit: avoiding parser-differential attacks, where the guard reads a command differently from the shell that will run it. | dcg + sh-guard | could | **Only** if a finding lands that is specifically a lexer-fidelity bug — a command the shell and our lexer genuinely disagree about | **Considered and deferred, NOT planned work.** The lexer is pinned by 351 regression cases from five adversarial rounds; a parser swap invalidates the reasoning behind every one of them while the cases themselves keep passing, which is the worst possible safety profile for a rewrite. Neither competitor validates the trade in our direction either — dcg excludes package integrity, sh-guard states no nested-runner handling — so the thing this parser exists for is the thing neither of theirs does. Per the README: "re-opening a documented limit needs a new threat, not another round." |

### Free wins + intelligence

| ID | Item | Source | Severity | Trigger | Rationale |
|----|------|--------|----------|---------|-----------|
| SD-07 | **Inherit pnpm 11 / npm v12 safe defaults.** pnpm 11 (April 2026) enforces a 24-hour minimum release age by default, blocks exotic subdependencies, and requires an explicit build-script allowlist. npm v12 disables install scripts by default. Verify the machine's package managers are on those versions and that the defaults are not locally overridden. | pnpm 11 / npm v12 | should | **Now** — configuration check, no code | Free threat-surface reduction that shrinks what this repo has to catch. `postinstall` running as you with your keys is the README's stated worst case; npm v12 turns that off at the source. Zero maintenance cost, composes with every layer already here. |
| SD-08 | **Seed a denylist from the 2026 replication dataset.** The study identified 127 package names hallucinated by all five frontier models tested (109 PyPI, 18 npm); **53 of them (41 PyPI, 12 npm) were still registrable by an attacker as of April 2026.** The enumerated list is held back at `churik5/slopsquatting-replication-2026` until the coordinated-disclosure window expires. | arXiv 2605.17062 | could | When the disclosure window closes and `data/master_lists/` publishes the enumerated set — watch the repo | A curated list of names *known* to be hallucinated by the models is strictly better signal than edit distance, which only catches names near a popular one. **51% of hallucinations are pure fabrications** that edit distance structurally cannot see. Pairs naturally with SD-02, since most of the names are PyPI. The data licence is separate from the repo's MIT code licence — check `LICENSE-DATA` before vendoring. |

---

## Captured 2026-08-05 — honest-limits investigation (four parallel subagents)

The README's seven "Honest limits" were deliberately re-examined at the owner's request — the
legitimate route the maintenance policy allows, since re-opening a documented limit needs a new
threat or new evidence, and each row below names which it found. Four parallel investigations,
each grounded in `safe-install-check.js` / the guard / the test suite before recommending anything,
with "leave accepted" an explicitly welcome verdict.

**Three limits survived re-examination and stay accepted — now with evidence instead of assumption:**

- **Limit 2 (runner list buys a round, not closure)** — stands. Every common macOS argv-executor
  probed (xargs, env, nohup, timeout, caffeinate, watch, find -exec, tmux, screen, osascript, all
  the inline `-c`/`-e` interpreters) is already handled, most pinned by [RT] cases. SD-14 adds the
  missing *instrument*, not enforcement.
- **Limit 5 (transitive deps delegated to sfw)** — delegation verified sound, not assumed: Socket's
  docs confirm the proxy screens every fetch "at any depth in your dependency tree," and the actual
  2018 payload (`flatmap-stream`) is in its confirmed-malware feed. Two residuals accepted: the free
  tier only *warns* on AI-detected-but-unconfirmed malware, and locally cached artifacts generate no
  fetch to screen. A one-sentence README qualifier recording this rides the next docs pass.
- **Limit 7, Homebrew-core half** — curated reasoning verified current: human maintainer PR review,
  maintainer 2FA, CI audits on every formula PR; a hallucinated core name simply errors. The
  third-party-tap half did NOT survive — see SD-12.

**Two limits were re-scoped rather than re-opened:** limit 3's "write a script to disk and run it"
bundles a deliberate-obfuscation shape (still out of scope) with an ordinary careless shape the
machine's own agent rules *encourage* (SD-11); limit 6's retry-as-`user/name` escape is itself an
instance of the repo's stated core threat (SD-10). Limits 1 and 4 landed as amendments to SD-06 and
SD-02/SD-03 above (SD-06's open scoping question is now empirically answered; SD-02 is scoped to a
bounded four-point delta with the PEP 503 FP trap named).

| ID | Item | Source | Severity | Trigger | Rationale |
|----|------|--------|----------|---------|-----------|
| SD-10 | **Retry-escalation screen for non-registry specs.** The guard's own core threat — an agent reflexively retrying after "no" — currently clears typosquat, age and OSV by re-spelling the refused name as `user/name`, `github:user/name` or a tarball URL (`packageArgsAfter` drops these at `safe-install-check.js:655-658` with only a NOTE). Fix direction, two checks under the existing pool/budget: (1) **log-correlation** — block messages already embed the refused name in quotes and land timestamped in `safe-install-guard.log`; when a non-registry spec's basename matches a name blocked in the last 24h, block it as the retry it is, skipping basenames on the popular/allow lists (kills the fork-of-the-legit-package FP); zero network. (2) **`gh api repos/{owner}/{repo}`** — 404 blocks (the install would fail anyway, so zero FP against real work); fresh non-fork repo / zero stars / young owner are NOTE-only log enrichment. Measured ~1s per call, same cost class as one `npm view`, fires only when a git spec is present; budget exhaustion already blocks as unverified. Implementation note: `execFileAsync` maps any error to `null`, so the gh integration must distinguish 404 (block) from network failure (note, fail open) to match the existing posture. Test suite currently pins none of the five spec forms in either direction — landing this adds the cases. | limits audit (README limit #6); pnpm 11 `blockExoticSubdeps` precedent | should | Whenever SD-01/SD-02 or any other change opens `safe-install-check.js`, OR the guard log shows a github/tarball spec within 24h of a name block | Nothing surveyed handles git specs at all (attach-guard ignores them), and `sfw` screens registry traffic — a codeload fetch has no coordinates to score, so routing adds ~nothing here. The only documented limit that is itself an instance of the repo's stated core threat ("reflexively retrying with a different name after being told no"), and the correlation state to catch it already exists in the log. Blocking the *form* stays off the table — forks are ordinary work; both checks target the retry, not the form. |
| SD-11 | **Read-through of agent-executed shell scripts.** An agent that writes `install.sh` containing a bare `npm install <pkg>` and runs `bash install.sh` clears every layer: the hook matches Bash only (Write is never inspected), the SHELLS branch allows a file argument without opening it (`safe-install-check.js:912-927` checks only `-c` and stdin-as-code), and `sfw-aliases.zsh:37` bails on non-interactive shells so nothing routes the inner install — it hits the registry bare. This is ordinary careless workflow, not obfuscation: the machine's own global CLAUDE.md *instructs* agents to write probe/setup scripts to files and execute them instead of using heredocs, and the guard's "don't script-wrap" message only reaches agents already blocked once — the first-pass script author never sees it. Fix direction: when the head is `bash`/`sh`/`zsh` with a file argument (plus `.sh`-suffixed `./file` heads), read the file at hook time — size-capped, shebang/extension-gated, one nesting level — and run the existing command-position parser over its contents; widen the fast path to pass `./<file>` heads through. Same parser = same measured FP profile: install-shaped strings in quoted argument position (this repo's own test harness) stay allowed; the pinned `[RT2]` allow case (`bash script.sh` with a curl arg, `tests/runner.sh:358`) stays green. When this lands, tighten README limit #3's wording so agent-authored scripts are no longer filed under "deliberate obfuscation." | limits audit (README limit #3 re-scoped for the careless threat model) | should | Next `safe-install-check.js` change, OR first transcript/log evidence of an agent running a self-written script that contains an install | The one shape where "careless, not malicious" and "out of scope by design" currently disagree. Complements SD-06: this is the parser-side half, shippable without SD-06's rollout question; SD-06 remains the structural network-side close. Also partially bites limit #1's direct `bash scripts/bootstrap.sh` shape. |
| SD-12 | **Homebrew ≥6 tap trust — inherit the vendor default.** Third-party taps are arbitrary Ruby run with user privileges, the risk is proven (March 2026: Trivy's custom Homebrew tap compromised alongside a malicious release), and Homebrew 6.0.0 (June 2026) closed it at the source: non-official taps require explicit `brew trust` by default. **This machine runs Homebrew 5.1.6, so tap trust is not active.** Fix direction: upgrade brew to ≥6.0.0, confirm the tap-trust default is not overridden, record in the repo docs. No guard code; covers the human terminal too, which no PreToolUse hook can. | limits audit — Homebrew 6.0.0 tap trust; Trivy tap compromise (2026-03) | should | **Now** — configuration check, no code (same shape as SD-07) | The curated-core half of the accepted limit verified sound (a hallucinated core formula name just errors). The tap half is where the real incident happened, and a vendor default is strictly better than a parser rule: `brew install user/tap/formula` auto-taps an arbitrary repo the parser never sees past `head === 'brew'` (`safe-install-check.js:951-952`), while tap trust gates the Ruby load itself. |
| SD-13 | **NOTE-only telemetry for opaque-runner installs.** Emit NOTE (never BLOCK) when the parsed head is an install-suggestive opaque runner: `make`/`gmake` with an `install`/`setup`/`bootstrap`/`deps`-shaped target, or direct execution of a setup-named script file. No fast-path change needed — verified these shapes already reach the parser. Explicitly excludes `npm run`: `npm run install-hooks` and `npm run preinstall` are [RT]-pinned allow cases (`tests/runner.sh:233-235`) and gating that class would invert pinned false-positive protections. Gives `safe-install-guard.log` a measured base rate for how often this path is actually exercised — the same measure-before-enforce discipline that killed the treat-strings-as-code design at 34 FPs across 210 commands. | limits audit (README limit #1) | could | Next time `safe-install-check.js` opens for any other reason; read the log ~a month later | A NOTE cannot produce a switch-off event by construction — the false-positive design value is about blocked commands, not log lines. If the log shows real traffic, the enforcement shape is already known and safe: a block whose message carries the mechanical rewrite `re-run as sfw make install` — one bounce with a retry that always works (wrapping a non-installing command in sfw is a verified no-op), unlike the 34-FP prototype whose blocks had no safe retry. If the log stays empty, the limit stays accepted with evidence instead of assumption. |
| SD-14 | **Runner-drift audit + argv-passthrough wrapper class.** The enumerated runner list already covers every common macOS argv-executor (verified against source and [RT] cases). The careless-reachable remainder is one coherent class: fixed-position toolchain and secret-injector wrappers (`volta run`, `mise exec`, `asdf exec`, `op run --`, `doppler run --`, `dotenv -e … --`, `direnv exec`, `fd -x`) that agents reach for only when a repo's convention mandates them; none is in use on this machine today. Fix direction: (1) a small offline audit script over Claude Code transcripts (`~/.claude/projects/*/*.jsonl`) flagging Bash commands where a manager+install token sits behind an unknown head word — the guard log structurally cannot show this (`safe-install-guard.sh:134-137` records only NOTE/BLOCK, so an allowed unknown-runner install leaves no trace); (2) when the audit fires, add the named wrapper via the cheap `nvm`-handler pattern (`safe-install-check.js:837-845`), never via blanket string-scanning (the 34/210-FP measurement stands). | limits audit (README limit #2) | could | The drift audit surfaces a wrapped install in real transcripts, OR this machine adopts one of the named tools (volta/mise/op/doppler/direnv pin appears in a worked-on repo) | Keeps "buys a round, not closure" accepted while replacing "notice the next runner by luck" with a cheap instrument. The wrapper class is the FP-free kind of unwrap (fixed argv position, per the code's own runner-branch rationale), so paying it on evidence is cheap; paying it pre-emptively for tools absent from the machine is exactly the breadcrumb-not-todo case this file's header describes. |
| SD-15 | **Unwrap docker/podman `run`/`exec` inline commands — name checks only, routing waived.** `docker run … sh -c "npm install <squat>"` / `docker exec api npm install <squat>` carry the install string in the Bash call itself, but the parser hard-returns on `head === 'docker'` before any unwrapping (`safe-install-check.js:951-952`) — while it *does* unwrap `ssh host "npm install x"` (`js:934-940`), where `sfw` is equally unreachable. Fix direction: unwrap the trailing command after image/container/service (fixed position, the same property that justified the enumerated runner list) and run typosquat/age/OSV on named specs only, **suppressing the routing requirement** since `sfw` cannot run in-container. `docker compose run web npm ci` names no packages, so the pinned ALLOW case (`tests/runner.sh:266`) and routine compose flows are untouched; a mis-parsed position yields silence, not a block. | limits audit (README limit #7; ssh precedent in own parser) | could | First guard-log or transcript evidence of an agent wrapping an install in docker/podman after a block, OR with the next parser change | The accepted rationale ("risk stays inside the container") understates bind-mount reality — `-v $PWD:/app` hands a malicious postinstall the host source tree — but the careless-agent retry-into-docker shape is undocumented so far, so this earns could, not should. Devcontainer `postCreateCommand` and Dockerfile `RUN` installs live in files, not the command string — those remain accepted and belong to SD-06, not the parser. |
| SD-16 | **Test-suite hygiene from the limits audit.** Two verbatim-duplicated ALLOW cases inflate the pass count by two (`jq '{name: .name}' package.json` at `tests/runner.sh:370` and `:458`; ``curl … \| jq .`` at `:270` and `:459` — verify line numbers at fix time). `podman`/`colima` are in the fast-path vocabulary with zero end-to-end cases. | limits audit (incidental findings) | could | Next time `tests/runner.sh` opens | Pure hygiene: duplicates overstate coverage; vocabulary entries with no pinned case are the exact drift shape `check-fastpath-vocabulary.sh` exists to prevent, one layer up. |

---

## Resolved 2026-08-06 — the three "Now"-triggered items

SD-05, SD-07 and SD-12 were the only items whose trigger read **Now**: two configuration
checks and one read of existing code. All three are answered below with measurements
rather than assumptions. **Two of the three did not confirm the hoped-for answer**, which
is the point of having run them.

### SD-05 — RESOLVED: the default on an unmodelled shape is ALLOW, not block

dcg's posture (unknown AST node ⇒ prompt rather than pass through) is **not** what this
checker does. The posture is three-way, and only the first branch is fail-closed:

1. **Fail-CLOSED where the parser knows it gave up.** Recursion past 8 levels blocks
   (`safe-install-check.js:1356`), and budget exhaustion blocks as unverified (`:1671`).
   Verified: a 9-deep `$( … )` nest around an install returns BLOCK.
2. **Fail-OPEN, silently, where the parser does not know it gave up.** An unrecognized
   head word falls through every branch of `analyzeStage` to the closing
   `scanSubs(stage, head, ctx)` (`:1152`) and returns with no output — and no output is
   the guard's allow contract (`safe-install-guard.sh:120`). Verified against the exact
   wrapper class SD-14 enumerates: `volta run`, `mise exec --`, `op run --`,
   `doppler run --`, `direnv exec .` and `dotenv -e .env --` each ALLOW an **unrouted**
   install of a distance-1 typosquat (`expresss`). This is architectural, not a defect —
   blocking every unknown head would block every command — and it is already documented
   limit #2. It is recorded here because it is the literal answer to the question SD-05
   asked.
3. **Fail-OPEN, silently, on internal error.** `catch { process.exit(1) }`
   (`:1691-1693`); the guard discards both the exit code and stderr and reads empty
   stdout as allow (`safe-install-guard.sh:119-120`). Because `out` is written only
   *after* the try block (`:1694`), **a throw raised after a BLOCK has already been
   determined discards that BLOCK.** Demonstrated on a patched scratchpad copy: the same
   `npm install left-pad` that emits a routing BLOCK and exits 0 emits nothing and exits
   1 once a post-parse throw is injected — allowed, with no line in the guard log.

**Good news measured alongside it:** malformed input does *not* crash the lexer. An
unterminated single quote, an unbalanced `$( ( (` and a truncated `$'\x69` all still
BLOCK, so branch 3 is a latent code-path property rather than a bypass reachable by
feeding the parser garbage. No reachable throw is known — that is stated as an absence of
evidence, not evidence of absence.

Branch 1 is what the README already documents. Branch 2 is limit #2, unchanged. Branch 3
is new, and it is the RT5 lesson recurring: depth-past-8 was changed *from* a silent
return *to* a block precisely because a silent fail-open with no log trace is the worst
shape a security control can take. The internal-error path still has that exact shape.
Hence SD-17.

| ID | Item | Source | Severity | Trigger | Rationale |
|----|------|--------|----------|---------|-----------|
| SD-17 | **Make the internal-error path non-silent, and stop it discarding determined verdicts.** Two independent one-line-class fixes in `safe-install-check.js`'s run block (`:1683-1696`): (1) **flush before exiting** — write whatever `out` already holds before `process.exit(1)`, so a throw that arrives after the parser has decided cannot un-decide it; a BLOCK the parser genuinely reached is not made less true by a later unrelated failure. (2) **leave a trace** — emit a NOTE (never a BLOCK) recording that an internal error occurred, so the fail-open lands in `safe-install-guard.log` instead of being indistinguishable from "nothing found". Keep the fail-open itself: wedging every Bash call on a checker bug is the worse failure, and that trade-off is unchanged. Optionally have `safe-install-guard.sh` log a non-zero checker exit (`:119` discards it today, along with stderr via `2>/dev/null`). Test suite pins neither behaviour; landing this adds the cases. | SD-05 investigation 2026-08-06 (dcg fail-closed comparison) | should | Next `safe-install-check.js` change — joins the SD-01/SD-02/SD-10/SD-11/SD-13 batch | Cheapest item in the file and the only one that makes an *existing* verdict more durable rather than adding a new check. The repo's own history is the argument: every round-5 finding was the shape "the guard was silently not running", and this is the last place that shape survives by construction. A NOTE cannot produce a switch-off event — the false-positive design value is about blocked commands, not log lines. |

### SD-07 — VERIFIED: neither vendor default is active on this machine

| Manager | This machine | Latest published | Verdict |
|---|---|---|---|
| npm | **10.9.3** | **12.0.2** | v12's install-scripts-off default is **not** in effect |
| pnpm | **not installed** | 11.20.0 | N/A — nothing to inherit |

`npm config get ignore-scripts` returns **false**, so a `postinstall` still runs as you
with your keys — the README's stated worst case. The user config is `~/.npmrc`, and the
value is npm's built-in default rather than a local override, so nothing here is fighting
the upgrade.

**The original item's "Zero maintenance cost … composes with every layer already here"
framing does not survive contact with the actual v12.0.0 changelog and this machine's
repos.** SD-07 is therefore **NOT actionable as written** and is blocked on SD-18 below.
Three independent blockers, in the order they bite:

**1. npm 12 does not run on this machine's Node.** v12.0.0 (2026-07-08) supports
`^22.22.2 || ^24.15.0 || >=26.0.0`. This machine runs **Node v22.18.0** — below the
22.x floor. npm 12 requires a Node bump first, which is a second major upgrade with its
own blast radius, not a free-standing config change.

**2. npm 12 would silently disable this guard's own age and malware checks.** The v12
breaking-change list includes *"npm view --json now always returns an array."*
`fetchTimes()` (`safe-install-check.js:1507-1514`) returns whatever parses as long as
`typeof === 'object'` — and an array satisfies that. Downstream, `Object.entries(times)`
then walks array indices instead of version keys, so `judge` resolves to null, the
function returns early, and the spec never reaches the OSV batch either. Verified with
stub `npm` binaries on `PATH`, both runs offline: a brand-new package that today emits
`BLOCK … release-age floor` emits **nothing at all** under the array shape — allow, no
NOTE, no log line. Two of the three package checks off, silently. This is precisely the
failure shape the repo exists to prevent ("a security control that looks green while
never running"), arriving through a routine machine upgrade rather than an attack. Booked
as **SD-18**, which is a hard prerequisite for SD-07.

**3. The install-scripts default is real work, not a free win.** v12 blocks dependency
lifecycle scripts unless the root package's `allowScripts` policy permits them, then
wants `npm install-scripts approve` + `npm rebuild`. Measured across
`~/Documents/GitHub`: **12 of 12 repos** carry `hasInstallScript` dependencies —
`esbuild` and `fsevents` in all twelve, plus `sharp`, `onnxruntime-node`, `@swc/core`,
`@playwright/browser-chromium`, `canvas`, `electron`, `keytar`, `bun`,
`@vscode/vsce-sign`. Every one needs a per-repo approval pass. CI pins span Node 18–24,
so local and CI would also diverge — and the Node 18 pin cannot run npm 12 at all.

The `ignore-scripts=true` shortcut is worse, not better: it applies the same breakage
with none of v12's approval mechanism to recover, and `esbuild`/`fsevents` in all twelve
repos means it breaks essentially everything on the machine. **Not recommended.**

**One genuine upside, recorded so it is not lost:** v12 also defaults `allow-git` and
`allow-remote` to `none`, so git and user-supplied tarball-URL dependencies are refused
unless explicitly enabled. That is README limit #6 — SD-10's territory — closed at the
source by the vendor. It strengthens the case for eventually landing the upgrade; it does
not change any of the three blockers above.

| ID | Item | Source | Severity | Trigger | Rationale |
|----|------|--------|----------|---------|-----------|
| SD-18 | **Make `fetchTimes()` shape-tolerant before any npm 12 upgrade.** `npm view --json` returns an object on npm ≤11 and an array on ≥12; `fetchTimes()` (`safe-install-check.js:1507-1514`) accepts either because both are `typeof 'object'`, and the array form degrades to a silent no-check rather than an error. Fix direction: unwrap a single-element array before the object guard, and reject a shape carrying no parseable version keys by returning `null` instead of a truthy-but-useless map — `null` already routes to the existing "registry lookup failed" NOTE (`:1608`), so the failure becomes visible instead of silent. Add regression cases pinning BOTH shapes; the current suite pins neither, and its age-floor cases are network-tagged, so `--fast` stays green either way. Consider the same audit for any other `--json` reader if one is ever added. | SD-07 investigation 2026-08-06 (npm v12.0.0 breaking changes) | **must** | **Before** npm on this machine reaches 12.x — whichever comes first, an npm upgrade or the next `safe-install-check.js` change | The only item in this file that is a latent break rather than a missing feature: no attacker involved, no unusual command shape, just a routine `npm install -g npm@12` turning off the age floor and the OSV malware check with no output. It also inverts SD-07 — the "free threat-surface reduction" cannot be taken until this lands, because taking it removes more protection than it adds. Cheap to fix and cheap to pin. |

### SD-12 — VERIFIED: tap trust is not active, and there are two live third-party taps

Homebrew **5.1.6** on this machine; latest release **6.0.15**, so the ≥6.0.0 tap-trust
default the item depends on does exist and is not a phantom. The exposure is concrete
rather than hypothetical — `brew tap` lists two non-core taps already installed:

```
supabase/tap
surrealdb/tap
```

Each is arbitrary Ruby executed with user privileges, which is exactly the shape the
March 2026 Trivy tap compromise exploited. The 6.0.0 release notes confirm the mechanism
rather than only the version number: Tap-Trust documentation, untrusted-bundle and
untrusted-cleanup handling, trust warnings in completion, and trust lists pinned to
remotes.

**Unlike SD-07, this one holds up under blast-radius review.** Homebrew is not in the
Node toolchain, so none of the twelve npm repos are touched, and `brew update` moves the
brew tool and formula definitions *without* upgrading installed packages (`brew upgrade`
is the one that does that). The observable change is scoped to the two taps above needing
an explicit `brew trust`, plus the general Homebrew 6 deprecations. It stays held only
because a 5.x → 6.x bump on a working machine is the owner's call to time, not a change
to make as a side effect of a backlog sweep.

---

## Landed 2026-08-06 — SD-18, SD-17, SD-01

One opening of `safe-install-check.js`, per this file's batching rule. All three are the
same idea from different angles: **make sure a verdict the guard reached actually
arrives.** None adds a new check, and none changes the verdict on any existing path.

**SD-18 — `npm view --json` shape tolerance.** `fetchTimes()` now unwraps the
single-element array npm 12 returns, and treats any answer that is not a usable version
map as a *failed* lookup so it routes to the existing note instead of vanishing. A second
silent skip found alongside it — a readable map with no stable version to judge, which
prerelease-only packages hit — now notes rather than returning quietly. Pinned by
`tests/check-npm-view-shape.sh`; 4 of its 6 shape cases fail against the pre-fix checker,
every one as silence.

**SD-17 — internal errors keep what was already decided.** The run block flushes `out`
before exiting and adds a note that the run was cut short; `safe-install-guard.sh` now
captures the checker's exit code instead of discarding it with stderr, and logs a
non-zero one. The fail-open itself is deliberately unchanged. Pinned by
`tests/check-internal-error.sh`, which injects a throw into a copy of the checker the way
`meta-test.sh` builds broken guards. End-to-end, the pre-fix guard **exited 0** on a
crash mid-run — the install allowed outright — where it now exits 2.

**SD-01 — resolved as already-implemented.** The fix direction (offer the newest passing
version as a pinned rewrite on an age failure, rather than refusing flat) was *already
shipped*: `safe-install-check.js` computes `newestAged()` and the block message says
`re-run pinned as \`<name>@<version>\``. Verified offline with stubbed `npm`/`curl`
against a package with two aged releases and one fresh one — it correctly offers the
newest aged version, not the oldest. **The competitive sweep read our code as
"binary allow/block" and that was wrong.**

What genuinely remained was that nothing pinned it: the suite's age cases are
network-tagged and assert only the exit code, never which version is offered. Choosing
wrong is silent in both directions — too new re-blocks on the retry, too old needlessly
downgrades — so a case now pins it. The parts of SD-01 still not done are deliberate: the
typosquat refusal names the intended package but no version (there is no "passing
version" of a squat), the malware refusal offers nothing by design, and "score-only
failure" presumes a scoring model that does not exist here and belongs to SD-04.

Not done and still open from the same batch: **SD-02** (PyPI parity), **SD-10**
(retry-escalation screen), **SD-11** (read agent-executed scripts), **SD-13**
(opaque-runner telemetry), **SD-16** (test hygiene).

Two incidental findings from landing the above, both in `check-managed-parity.sh`:

| ID | Item | Source | Severity | Trigger | Rationale |
|----|------|--------|----------|---------|-----------|
| SD-19 | **The unpushed-source-of-truth check passes silently on a branch with no upstream.** `check-managed-parity.sh` computes `ahead`/`behind` from `@{u}` with `|| echo 0` on failure (`:67-68`). On a branch that has never been pushed there is no `@{u}`, so both counts fall back to 0 and the script reports `OK repo is in sync with its remote` — the exact condition it exists to catch, reported as a pass. Observed 2026-08-06 on `chore/sd-05-07-12-config-audit`. Fix direction: distinguish "no upstream configured" from "zero commits ahead" — `git rev-parse --abbrev-ref --symbolic-full-name @{u}` failing should be its own FAIL with a distinct message, not a silent 0. | landing SD-17/SD-18 | should | Next time `check-managed-parity.sh` opens, or the first time work here happens on an unpushed branch again (i.e. now) | The commit that created this check was titled "check the repo is pushed, not just committed", and its own header calls out that an earlier version "ended up sitting unpushed". The check is one `|| echo 0` away from that same blind spot, on the most common shape — a fresh feature branch. Cheap, and the failure is silent by construction. |
| SD-20 | **`TEST_FILES` is hand-maintained, so a new test is unchecked for drift while parity reports OK.** Fixed for the two tests added 2026-08-06 by adding them to the list, and the constraint is now commented at the definition — but the underlying shape (a hand-maintained list that must track a directory) is the same one `check-fastpath-vocabulary.sh` exists to prevent one layer down, where it is GENERATED rather than remembered. Fix direction: enumerate `tests/*.sh` + `tests/*.txt` from the repo and require each to exist in the live copy, keeping enumeration's fail-on-missing property without the hand maintenance. | landing SD-17/SD-18 | could | Next time a test file is added and someone forgets this list | Strictly lower severity than SD-19: forgetting costs unchecked drift on a test file, not a missed block. Recorded because "generated, not remembered" is already this repo's settled answer to exactly this problem elsewhere. |

---

## Round 6 — 2026-08-06

Four findings, all reproduced against the guard before any fix by driving
`hooks/safe-install-guard.sh` with the real PreToolUse envelope and reading the exit
code. Suites went **352 passed / 23 failed** to **375 passed / 0 failed** (offline), and
**11 / 2 failed** to **13 / 0** (multi-line). Every finding has a disposition below.

### A1 — intra-token quoting starved the fast path. **FIXED.**

`np''m install left-pad`, `np""m install left-pad` and `n\pm install left-pad` were all
allowed; the checker's lexer decodes and blocks every one, so only the dispatch failed.
The **fourth** instance of "parser correct, never invoked" — `gh` (round 3),
csh/tcsh/ash/at/batch/make (round 4), ANSI-C (round 5), and now the plainest disguise
yet: not an encoding, just quoting a developer types by habit.

Fixed in the guard, not the pattern: the generated vocabulary alternation is now matched
against the command **and** a copy with every quote and backslash removed, and the parser
runs if either hits. Both forms are needed — stripping can destroy a word boundary the
short-token alternation relies on (`x'npm'y` matches with quotes present, `xnpmy` does
not). Whole-token quoting (`"npm" install`) was never affected; the plaintext token
survives it.

**Cost, measured rather than asserted.** The strip is done with bash parameter expansion
behind a `case` guard, not `tr`: the obvious `$(… | tr -d …)` form measured **15.2ms per
Bash tool call** — a fifth of the node start the fast path exists to avoid, paid on every
command whether quoted or not. The builtin form measures **0.033ms**. Over-triggering was
then measured on 47 realistic non-install commands: **0 newly invoke the parser** (10
already did, 37 still fast-exit). So the correctness fix cost effectively nothing, and
the "over-triggering is acceptable" allowance was not spent.

### A2 — the `screen`/`tmux` flag walk gave up silently. **FIXED.**

A long-but-ordinary flag list overran a hard-coded 12-hop cap; the walk abandoned with
the cursor still on a flag, recursed into a fragment with no manager in head position,
and returned nothing — blocking nothing, logging nothing. Round 5 removed exactly this
shape from the depth-8 recursion boundary a few dozen lines below.

Same reasoning applied: the cap is now sized to the input (`argsC.length + 4`, a backstop
against a future edit that stops advancing the cursor rather than a real bound), and
stopping mid-options **blocks as unresolvable** instead of shrugging. Two real gaps in
the flag tables were found by the new cases and closed — `tmux -L` and `-S` take socket
arguments and were absent, so the walk stepped onto a socket path and took it for the
subcommand. A `/` in tmux's subcommand position is now itself treated as unresolved,
since a tmux subcommand is a bare word and a path there means an unconsumed flag value.
Note the command position may legitimately be a path (`screen -dm /usr/local/bin/npm
install x`), so that test is scoped to the subcommand only.

### A3 — three one-token defeats of the shell-carrier scan. **FIXED.**

- **A flag between the declaration keyword and the name.** `declare -x c='…'; $c` —
  the keyword was matched bare, so one flag hid the whole assignment.
- **A newline instead of `;`.** The anchor class was `[;&|]`, and a multi-line string is
  the *normal* shape of a Bash tool call, which made this the cheapest defeat of the
  entire carrier scan. Newline is now a separator everywhere in that function.
- **An unquoted value.** `c=npm; $c install evil` needs no quoting at all, and the value
  alone (`npm`) is not an install — it only becomes one back in command position. So
  references are now **expanded where they stand** and the result re-analysed, which is
  what the shell does. The command-position rule still governs afterwards, so
  `MSG='npm install docs'; echo $MSG` expands to `echo npm install docs` and stays
  allowed. A second pass expands all assignments together, because
  `c=npm; s=install; $c $s evil` defeats any single substitution.

### C1 — process substitution into a sourcer was a false-positive factory. **FIXED, with one item declined.**

`eval "$(dircolors -b)"`, `eval "$(rbenv init -)"`, `eval "$(direnv hook bash)"`,
`source <(kubectl completion bash)` and friends all hard-blocked. These are the usage
printed in those tools' own READMEs. By this repo's own doctrine that is the worst kind
of finding: the guard refuses routine work, gets switched off, and then none of the
must-block cases matter.

An enumerated `LOCAL_GENERATORS` allowance now covers programs whose job is to print
shell configuration, keyed on head **and subcommand** so a broader use of the same binary
is not swept in (`kubectl completion bash` yes, `kubectl exec …` no). Fetchers never
reach the test — they are checked first and keep the stronger remote-code verdict. Both
directions are pinned: nine newly-allowed idioms, and five must-block controls including
`eval "$(curl …)"` and `source <(curl …)`.

**Declined:** the brief listed `bash <(sed -n 1p ./setup.sh)` among the idioms to allow.
Refused — `sed`/`cat`/`base64`/`nc` relay arbitrary file or socket bytes, which is exactly
`bash <(cat payload)`, a pinned `[RT4]` block. Allowing it would have weakened an existing
must-block case, which the round's own rules forbid. `bash <(sed …)` is now pinned as a
**block** so the decision is recorded rather than left implicit.

### Not fixed this round

The availability/budget cluster was explicitly out of scope and remains open — now booked
as **SD-22, SD-23 and SD-24** below rather than left as prose, since "a later round" with
no ID is how work gets lost. Also noted and **not** fixed, since it is a latent rather
than live gap: `emitVocabulary()` is a hand-written literal spliced with the real
`FETCHERS`/`INTERPRETERS`/`PREFIX_*` sets, while head dispatch is a separate ladder of
`head === '…'` comparisons — so the "generated" vocabulary mirrors a list someone must
remember to update, not the dispatch itself. A future `head === 'gradle'` would be
silently unguarded with every test green. Booked below.

| ID | Item | Source | Severity | Trigger | Rationale |
|----|------|--------|----------|---------|-----------|
| SD-21 | **Derive the emitted vocabulary from the dispatch, not from a parallel list.** `emitVocabulary()` splices the real `FETCHERS`/`INTERPRETERS`/`PREFIX_*` sets with a hand-written literal array covering every `head === '…'` branch. The fast-path pattern is therefore generated from a list that mirrors the dispatch rather than from the dispatch itself, so a new manager branch is unguarded with every suite green — the exact shape `check-fastpath-vocabulary.sh` exists to prevent, one level up from where it looks. Fix direction: hoist the head-dispatch names into a single exported table that both the ladder and `emitVocabulary()` read, so adding a manager cannot miss the filter. Downstream re-derives its pattern from `--emit-vocabulary`, so the emitted SET must not change when this lands — only its provenance. | round 6, noted while fixing A1 | should | Next time a package manager or command-runner head is added to `safe-install-check.js` | Round 6's headline finding was the fourth "parser correct, never invoked" in four rounds. Every one of them was the dispatch layer being narrower than the parser. This is the last structural place that shape can still originate, and it is the only one the existing test cannot see. | 

---

## The availability / budget cluster — deferred from round 6

Three items sharing one root: what the guard does when the *network* degrades, rather than
when the command is clever. Round 6 scoped them out explicitly. Booked here with their
provenance so a future session does not have to rediscover them.

**Provenance, so this is not over-trusted:** SD-22's mechanism was read out of the code and
confirmed. SD-23 was confirmed at the one line involved. SD-24's "~14.2s of a 20s timeout"
came from the round-6 brief and was **not** independently measured here — measure it before
acting on it.

| ID | Item | Source | Severity | Trigger | Rationale |
|----|------|--------|----------|---------|-----------|
| SD-22 | **The verdict inverts on a degraded registry, and FEWER packages get the weaker treatment.** Two different "we did not screen this" outcomes exist and they disagree. `pool()` distinguishes `null` (worker ran, lookup failed) from `undefined` (worker never ran, budget gone): `undefined` pushes to `unverified` and BLOCKS, `null` emits a NOTE and allows. With `POOL_SIZE = 8`, every worker in an install naming ≤8 packages launches before any budget is consumed, so on a dead registry they all return `null` — all notes, install allowed. At ≥9 the ninth waits, the budget expires, and it hard-blocks. So `sfw npm install a b c` sails through a registry outage that would block the same install with nine names. Fix direction: decide deliberately which way "looked and failed" should fall and make both paths agree; if fail-open is kept, document it beside the budget's fail-closed behaviour, because the README currently documents only the strict half. | round 6 brief; mechanism confirmed against the pool/phase code | **should** | Next `safe-install-check.js` change, OR first guard-log evidence of a registry-failure NOTE on a real install | The README's headline claim is that anything the budget cannot cover "is reported and blocked rather than quietly allowed". True for exhaustion, false for failure — and the common case, a handful of packages, takes the quiet path. This is a correctness statement about the docs as much as the code. |
| SD-23 | **`SAFE_INSTALL_BUDGET_MS` is unclamped.** `Number(process.env.SAFE_INSTALL_BUDGET_MS \|\| 14000)` with no ceiling. Set above the registered 20s hook timeout and the hook is killed mid-flight, which Claude Code treats as *no hook at all* — the exact silent fail-open round 5 closed, reachable by one env var. Why `could` and not `should`: it is read from the hook's own environment (what `claude` was launched with), never from the agent's command string, so an agent cannot set it; and `check-managed-parity.sh` does assert budget < timeout, but only for the DEFAULT, not for an override. Fix direction: clamp to a safe fraction of the registered timeout and NOTE when a supplied value is clamped, so a human who sets it wrong finds out instead of silently losing enforcement. | round 6 brief; confirmed at the declaration | could | Next `safe-install-check.js` change | A human-only footgun rather than an agent-reachable bypass, which is exactly why it is not `should`. But the failure mode is total and silent, and the fix is one clamp plus one note. |
| SD-24 | **Wall-time headroom between budget and hook timeout is unmeasured here.** The brief reports ~14.2s of real wall time against a 20s registered timeout, leaving ~5.8s for node start, parse and teardown. Not reproduced in this session. Fix direction: measure the true worst case — the widest install the block message itself recommends, cold node, slow network — then either confirm the margin or lower `BUDGET_MS`. `--emit-budget` exists so this stays checkable, and parity already asserts the ordering. | round 6 brief, **unverified** | could | Before raising `BUDGET_MS`, or if a hook-timeout kill is ever observed | The only item here that is a measurement rather than a defect. Recorded so the number is not mistaken for established fact: it is a claim from a brief, and this file's convention is that trade-offs get reconsidered on evidence. |

---

## Not carried here

**Bringing `main-branch-guard.sh` under version control** is not a backlog item — it is the work
on branch `feat/main-branch-guard-vc` (PR #2, commit `e9ab3ff`), which widened this repo's framing
from "the slopsquat guard" to "the machine-level guards that stop a careless agent doing damage."
Any `SD-xx` item that lands after it inherits that wider scope.
