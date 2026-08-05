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
| `tests/` | 299-case regression suite, multi-line suite, meta-test, managed-parity check, ad-hoc prober. |
| `docs/SLOPSQUAT-DEFENSE.md` | The guide. Written for a human to read start to finish, with an agent quick-reference. |
| `docs/COMPUTER-LEVEL-INSTALL.md` | Promoting the guard to root-owned, un-overridable policy. |
| `docs/VERIFICATION-PROMPT.md` | A prompt for a fresh agent session to audit the whole thing adversarially. |
| `install.sh` / `sync-from-live.sh` | Deploy repo → machine, and pull machine → repo. |

## Requirements

- macOS with [Claude Code](https://claude.com/claude-code)
- [Socket Firewall](https://socket.dev) (`sfw`) on `PATH` — it proxies the registry and
  refuses known-malicious packages
- `node` and `jq`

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

The detector is a **parser, not a pattern match**. It lexes the command the way a shell
would, splits it into statements and pipeline stages, unwraps the things that run other
commands (`bash -c`, `ssh`, subshells, `$(…)`, `trap`, shell functions, `alias`,
`script`, `parallel`, `expect`), and only then asks: is the program running *here* a
package manager doing an install? An earlier regex version was simultaneously too weak
(`(cd api && npm ci)` slipped past) and too strong (`which yarn` blocked). Both failures
had one cause: position was never considered.

## Testing

```
bash tests/runner.sh                        # 323 cases; 9 of them hit the network
bash tests/runner.sh --fast                 # the other 314, offline
bash tests/runner-multiline.sh              # line-continuation / heredoc shapes
bash tests/meta-test.sh                     # suite fails in BOTH directions
bash tests/check-fastpath-vocabulary.sh     # fast path covers the checker's vocabulary
bash tests/check-managed-parity.sh          # repo / live / root-owned all agree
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

Cases are tagged `[RT]`, `[RT2]`, `[RT3]` by the adversarial round that found them. Each
one encodes a real bypass or false positive. Don't delete one without understanding what
it was protecting.

## Honest limits

- **An install with no manager name in it is invisible.** `make install`,
  `npm run setup`, `./scripts/bootstrap.sh` — the install lives in a Makefile recipe or a
  package.json script, so no parser rule reaches it. This is the real weak point, and it
  belongs to Socket Firewall and the planning gate rather than the parser.
- **The command-runner list buys a round, not closure.** There is always another program
  that executes a string argument. The alternative — treating every string argument as
  code — was prototyped and measured at 34 false positives across 210 everyday commands,
  including PR bodies. A guard that blocks PR bodies gets switched off, which is worse.
- **Deliberate obfuscation wins.** Write a script to disk and run it, base64-decode a
  command, split a word across quotes. Out of scope by design.
- **Typosquat distance is npm-only.** PyPI and crates.io get Socket Firewall screening and
  the routing requirement, but no edit-distance check.
- **Container and Homebrew installs are ungated**, deliberately — `sfw` can't reach inside
  a container, and Homebrew formulas live in a curated repo rather than an open registry.

## Provenance

Built in one session against a live machine, then hardened across three adversarial
review rounds (56, 45, and 15+ agents) that between them found roughly sixty real bugs,
including an architecture that had to be replaced wholesale. Every finding that survived
verification became a regression case.
