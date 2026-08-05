# TRIAGE.md — backlog

Deferred work for this repo. Every item carries a **trigger**: the thing that has to happen
before it is worth doing. An item with no fired trigger is not a todo, it is a breadcrumb —
the point is that the trade-off gets reconsidered on evidence rather than on mood.

Items use the **`SD-xx`** namespace. **New items allocate from `next_id: SD-10`** — bump it
here rather than eyeballing the highest ID.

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
| SD-01 | **Safe-version rewrite instead of a bare block.** attach-guard resolves candidate versions on an unpinned install and offers the newest *passing* one as a rewrite (`npm install axios` → `axios@1.7.9`) rather than refusing. Ours is binary allow/block, so a legitimate package that trips the release-age floor forces either an allowlist edit or a switched-off guard. Fix direction: on an age-only or score-only failure where an older passing version exists, emit the pinned rewrite inside the block message so the agent retries correctly on the first bounce. | attach-guard | should | Next `safe-install-check.js` change, OR the first time the age floor blocks a package that was actually wanted | The README's own adoption argument — "a guard that blocks PR bodies gets switched off, which is worse" — applies to the happy path too. Highest-value graft in the sweep: turns the guard from a gate into an assistant while weakening no check. |
| SD-04 | **Gray-band verdict instead of binary.** attach-guard scores 0–100 with a hard deny below 50 and a 50–70 gray band that asks rather than refuses. A third "ask the human" tier would handle the borderline-but-legitimate package without an allowlist edit. | attach-guard | could | **Watch `hooks/safe-install-typosquat-allow.json`.** That file accumulating entries IS the signal that binary is too blunt. No other trigger. | Deliberately not adopted now: the allowlist is near-empty, which means binary is fitting the traffic. A gray band buys a scoring model, a threshold to tune and a new prompt path. Paying that before the allowlist shows strain is premature. |

### Ecosystem parity — the documented largest gap

| ID | Item | Source | Severity | Trigger | Rationale |
|----|------|--------|----------|---------|-----------|
| SD-02 | **PyPI parity for typosquat + release age.** Extend the edit-distance check and the age floor to PyPI. Needs a curated top-N PyPI name list, the analogue of `hooks/safe-install-popular-packages.json`'s ~380 npm names. attach-guard already applies its full policy to `pip install`, `python -m pip install` and `uv pip install`; we force those through `sfw` and run no independent check. | attach-guard | should | Whenever SD-01 or any other change opens `safe-install-check.js` | The README already calls this "the largest remaining gap, since slopsquatting concentrates on PyPI." The replication study puts numbers on it: **109 of 127 universal hallucinations were PyPI names, vs 18 npm.** The gap with the most measured attack surface behind it. |
| SD-03 | **Go and Cargo parity.** `go get`, `go install`, `cargo add`, `cargo install` are recognized for `sfw` routing but get no independent existence / age / OSV check. attach-guard applies its policy to all four, with ecosystem-specific version syntax (`@` for Go, `@=` for Cargo). | attach-guard | could | With SD-02, or the first time an agent adds a Go/Rust dependency on this machine | Lower priority than PyPI: the hallucination corpus is overwhelmingly PyPI + npm, and neither Go modules nor crates.io shows the same slopsquat concentration yet. Cheap once SD-02 has built the second-ecosystem plumbing. |

### Structural coverage

| ID | Item | Source | Severity | Trigger | Rationale |
|----|------|--------|----------|---------|-----------|
| SD-05 | **Confirm fail-closed on unparseable input.** dcg classifies any AST node type not on its allowlist as "too complex" and defaults to a permission prompt rather than passing through. Verify `safe-install-check.js` has the equivalent posture for a command its lexer cannot fully model. The README documents fail-closed behaviour for the *network time budget*, which is a different failure mode from a parse it does not understand. | destructive_command_guard | should | **Now** — this is a read of existing code, not a change | Cheapest item here, and the worst downside if the answer is no. Rounds 1–5 found bypasses via a stray `--`, a `screen -dm` form and an ANSI-C encoding; every one is the shape "the parser did not model this and let it through." If the default on an unmodelled shape is already block, this closes in one read and gets written into the README. |
| SD-06 | **Ambient registry proxy for manager-less installs.** The README's stated real weak point: an install with no manager name in it is invisible — `make install`, `npm run setup`, `./scripts/bootstrap.sh` hide the install in a Makefile recipe or a package.json script where no parser rule reaches. The Thinkst Package Proxy answers this at the network layer, intercepting registry metadata regardless of how the install was invoked (10-day minimum age, upload-mechanism regression detection, no client-side change). `sfw` is *already* a registry proxy, so the graft is not a new vendor: make sfw **ambient** — registry/env config that every child process inherits — rather than per-command routing that only fires on commands the parser recognized. | Thinkst Package Proxy | should | Next security pass, OR first evidence of an agent installing via `npm run` / `make` | The only item that attacks the **top** documented limit rather than a secondary one, and it does so structurally: a proxy cannot be bypassed by a command shape the parser never learned. Needs scoping first — whether ambient sfw config survives the shells agents actually spawn, and what it does to non-agent terminal work (`hooks/sfw-aliases.zsh` already covers that half). |
| SD-09 | **Evaluate tree-sitter-bash vs the hand-rolled lexer.** Both mature command guards surveyed parse with tree-sitter-bash rather than a hand-written lexer — dcg (three-tier trigger→extract→AST) and sh-guard (typed syntax trees). Stated benefit: avoiding parser-differential attacks, where the guard reads a command differently from the shell that will run it. | dcg + sh-guard | could | **Only** if a finding lands that is specifically a lexer-fidelity bug — a command the shell and our lexer genuinely disagree about | **Considered and deferred, NOT planned work.** The lexer is pinned by 351 regression cases from five adversarial rounds; a parser swap invalidates the reasoning behind every one of them while the cases themselves keep passing, which is the worst possible safety profile for a rewrite. Neither competitor validates the trade in our direction either — dcg excludes package integrity, sh-guard states no nested-runner handling — so the thing this parser exists for is the thing neither of theirs does. Per the README: "re-opening a documented limit needs a new threat, not another round." |

### Free wins + intelligence

| ID | Item | Source | Severity | Trigger | Rationale |
|----|------|--------|----------|---------|-----------|
| SD-07 | **Inherit pnpm 11 / npm v12 safe defaults.** pnpm 11 (April 2026) enforces a 24-hour minimum release age by default, blocks exotic subdependencies, and requires an explicit build-script allowlist. npm v12 disables install scripts by default. Verify the machine's package managers are on those versions and that the defaults are not locally overridden. | pnpm 11 / npm v12 | should | **Now** — configuration check, no code | Free threat-surface reduction that shrinks what this repo has to catch. `postinstall` running as you with your keys is the README's stated worst case; npm v12 turns that off at the source. Zero maintenance cost, composes with every layer already here. |
| SD-08 | **Seed a denylist from the 2026 replication dataset.** The study identified 127 package names hallucinated by all five frontier models tested (109 PyPI, 18 npm); **53 of them (41 PyPI, 12 npm) were still registrable by an attacker as of April 2026.** The enumerated list is held back at `churik5/slopsquatting-replication-2026` until the coordinated-disclosure window expires. | arXiv 2605.17062 | could | When the disclosure window closes and `data/master_lists/` publishes the enumerated set — watch the repo | A curated list of names *known* to be hallucinated by the models is strictly better signal than edit distance, which only catches names near a popular one. **51% of hallucinations are pure fabrications** that edit distance structurally cannot see. Pairs naturally with SD-02, since most of the names are PyPI. The data licence is separate from the repo's MIT code licence — check `LICENSE-DATA` before vendoring. |

---

## Not carried here

**Bringing `main-branch-guard.sh` under version control** is not a backlog item — it is the work
on branch `feat/main-branch-guard-vc` (PR #2, commit `e9ab3ff`), which widened this repo's framing
from "the slopsquat guard" to "the machine-level guards that stop a careless agent doing damage."
Any `SD-xx` item that lands after it inherits that wider scope.
