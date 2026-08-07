# Downstream handoff — re-vendor briefing

A downstream consumer vendors `hooks/safe-install-check.js` and `hooks/safe-install-guard.sh`
verbatim (plus its own documented adaptations) and **hash-pins** them. Any change to those
two files obliges that consumer to react.

This file is the briefing for the state at **`0d8dae3`**. **Regenerate it after any change
to either vendored file** — a stale handoff is worse than none, because it will be trusted.

Keep the structure below: what is unchanged is as load-bearing as what changed, since the
unchanged list is what lets the consumer skip re-testing whole areas.

---

## Pin to

```
origin/main = 0d8dae3c865af24013414cd051c1c1ee0d2668d3

sha256 hooks/safe-install-check.js = 7036e9d8d3014fe3a333b320e792e800d35305463f16750a2c321bce1eea2880
sha256 hooks/safe-install-guard.sh = 0a0b84529e489be4be01cfcf75a30619e4c4a9477d8822d024167be4201cb5b9
```

Regenerate with `shasum -a 256 hooks/safe-install-check.js hooks/safe-install-guard.sh`.

## Contract: UNCHANGED at this SHA

- `node safe-install-check.js --emit-vocabulary` — byte-identical output, 97 lines. Round 6
  added no new blocking token; its new blocks reuse heads already in the set (`screen`,
  `tmux`).
- `node safe-install-check.js --emit-budget` — still `14000`.
- Exit code `2 = blocked`.
- The fast-path pattern is still GENERATED from the checker, and is byte-identical.
- The ANSI-C pre-check is still a separate `case` outside the pattern.
- A consumer that re-derives the pattern by scraping the guard still works: it remains the
  only single-quoted argument to `grep -qiE` on a line ending `'; then`.

## Contract: CHANGED at this SHA

1. **Both file hashes moved.** Update pins.
2. **The fast-path `if` greps `"$probe"`, not `"$cmd"`**, preceded by a `case` block that
   builds `$probe` (the command plus a quote/backslash-stripped copy). The pattern is
   unchanged; only its input widened.
3. **The checker can exit `1` WITH output on stdout.** Previously exit 1 always implied an
   empty verdict, so "no findings" and "checker failed" were indistinguishable. A wrapper
   that discards the exit code, or assumes exit 1 means no verdict, must be fixed — a BLOCK
   the parser genuinely reached is now flushed before a non-zero exit.
4. **One new denial message**: an unresolvable `screen`/`tmux` option walk blocks with its
   own text. Relevant only if the consumer asserts on the message set.
5. `tests/check-fastpath-vocabulary.sh --print` emits a new prelude and the script asserts
   three end-to-end properties instead of two.

Items 2 and 3 are the two regions of the files that actually moved, so they are the most
likely to collide with a consumer's local adaptations.

## Verification after re-vendoring

```
bash tests/runner.sh                    # 386 passed, 0 failed (11 hit the network)
bash tests/runner.sh --fast             # 375 passed, 0 failed, 11 skipped
bash tests/runner-multiline.sh          # 13 passed, 0 failed
bash tests/meta-test.sh                 # must go red in BOTH directions
bash tests/check-fastpath-vocabulary.sh # 96 tokens, 5/5 skip, 2/2 encoded, 4/4 intra-token
bash tests/check-npm-view-shape.sh      # 7 passed
bash tests/check-internal-error.sh      # 3 passed
```

**Trap worth passing on:** `runner.sh` defaults `GUARD` and `runner-multiline.sh` defaults
its cases file to `$HOME/.claude/hooks/...`. Run them without overriding those and you test
the deployed copy, not the one you just vendored — a green run that means nothing. Pass
`GUARD=` and an explicit cases path.

## What is NOT covered — do not assume otherwise

- **The availability/budget cluster is untouched**: SD-22 (verdict inverts on a degraded
  registry — installs naming ≤8 packages are allowed unscreened where ≥9 hard-block),
  SD-23 (`SAFE_INSTALL_BUDGET_MS` unclamped), SD-24 (wall-time headroom unmeasured). See
  `.planning/TRIAGE.md`.
- **Typosquat distance is still npm-only.** PyPI, crates.io and Go get routing and Socket
  Firewall screening but no edit-distance check (SD-02).
- **`emitVocabulary()` mirrors the head dispatch rather than being derived from it** (SD-21).
  This matters to a consumer specifically: re-deriving the pattern from `--emit-vocabulary`
  proves the filter matches the emitted list, *not* that the emitted list matches the code.
- **Declined in round 6:** allowing a process substitution that reads a local file into an
  interpreter (`bash <(sed …)`). That is the pinned `[RT4]` block for `bash <(cat payload)`;
  allowing it would weaken an existing must-block case. It is now pinned as a BLOCK so the
  decision is explicit.
- `main-branch-guard.sh` is unchanged and is not vendored.
