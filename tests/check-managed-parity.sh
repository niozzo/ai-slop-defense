#!/usr/bin/env bash
# Assert the three copies of the guard agree, and that the ROOT-OWNED one is sufficient
# on its own.
#
#   bash ~/.claude/hooks/tests/check-managed-parity.sh
#   SLOP_DEFENSE_REPO=/path/to/ai-slop-defense bash .../check-managed-parity.sh
#
# There are three copies, and they drift independently:
#   1. REPO    ~/Documents/GitHub/ai-slop-defense   — source of truth, version controlled
#   2. USER    ~/.claude/hooks                      — what this session actually runs
#   3. MANAGED /Library/Application Support/...     — root-owned floor, survives tampering
#
# Every failure mode here is silent by default. runner.sh defaults GUARD to the USER copy,
# so a green suite says nothing about MANAGED (which was a whole version behind until this
# script caught it) and nothing about REPO (which is what anyone else would install).
# Run this after any change.
set -u

MANAGED="/Library/Application Support/ClaudeCode"
MH="$MANAGED/hooks"
USER_H="$HOME/.claude/hooks"
REPO="${SLOP_DEFENSE_REPO:-$HOME/Documents/GitHub/ai-slop-defense}"
# Two file sets, because the two guards live at different depths.
#
#   MANAGED_FILES — promoted to the root-owned layer as well as ~/.claude. Checked in
#                   BOTH section 1 (repo vs live) and section 3 (live vs managed).
#   USER_FILES    — everything deployed to ~/.claude. A superset of MANAGED_FILES.
#
# `main-branch-guard.sh` is user-level BY DECISION, not by omission: the git protections
# in ~/.claude/settings.json are permission deny rules rather than hooks, and permissions
# merge across scopes, so a project cannot remove them even with `"disableAllHooks": true`
# -- the explicit forms stay blocked with every hook off. Only what the hook adds over
# static matching (bare `git push` on main, `git -C <dir> push`, the `gh api` route) rides
# on the hook. Threat model is a careless agent, not a malicious one. Keeping the two sets
# separate is what lets section 3 stay honest instead of reporting permanent false drift.
MANAGED_FILES="safe-install-guard.sh safe-install-check.js safe-install-popular-packages.json safe-install-typosquat-allow.json"
USER_FILES="$MANAGED_FILES main-branch-guard.sh"
# Enumerated rather than globbed, so a test file present in one copy and absent from the
# other is a FAILURE rather than something neither side notices. The cost is that a new
# test must be added here by hand — do it in the same commit that adds the test, or the
# new file is unchecked for drift while this script reports OK.
TEST_FILES="runner.sh runner-multiline.sh meta-test.sh probe.sh check-managed-parity.sh check-fastpath-vocabulary.sh check-npm-view-shape.sh check-internal-error.sh cases-multiline.txt main-branch-guard-cases.sh"
NODE_BIN="$(command -v node || echo node)"
TMPD="$(mktemp -d)"
trap 'rm -rf "$TMPD"' EXIT
rc=0

echo "=== 1. repo (source of truth) vs live user config ==="
if [ -d "$REPO/hooks" ]; then
  for f in $USER_FILES sfw-aliases.zsh; do
    if [ ! -f "$REPO/hooks/$f" ]; then echo "FAIL  $f missing from repo"; rc=1
    elif diff -q "$REPO/hooks/$f" "$USER_H/$f" >/dev/null 2>&1; then echo "OK    $f"
    else echo "DRIFT $f — repo and ~/.claude disagree; run install.sh or sync-from-live.sh"; rc=1; fi
  done
  for f in $TEST_FILES; do
    if [ ! -f "$REPO/tests/$f" ]; then echo "FAIL  tests/$f missing from repo"; rc=1
    elif diff -q "$REPO/tests/$f" "$USER_H/tests/$f" >/dev/null 2>&1; then echo "OK    tests/$f"
    else echo "DRIFT tests/$f — repo and ~/.claude disagree"; rc=1; fi
  done
  # Uncommitted OR unpushed both mean the same thing: what anyone else installs from the
  # remote is not what is running here. Both are FAILURES, not notes — an earlier version
  # printed the uncommitted case as a passing NOTE and never checked the remote at all,
  # which is how a commit literally titled "check the repo is pushed, not just committed"
  # ended up sitting unpushed.
  if [ -n "$(git -C "$REPO" status --porcelain 2>/dev/null)" ]; then
    echo "FAIL  repo has uncommitted changes — the source of truth is not committed"; rc=1
  else
    echo "OK    repo is committed"
  fi
  git -C "$REPO" fetch --quiet 2>/dev/null || true
  ahead="$(git -C "$REPO" rev-list --count '@{u}..HEAD' 2>/dev/null || echo 0)"
  behind="$(git -C "$REPO" rev-list --count 'HEAD..@{u}' 2>/dev/null || echo 0)"
  if [ "${ahead:-0}" -gt 0 ]; then
    echo "FAIL  repo is $ahead commit(s) AHEAD of its remote — unpushed source of truth"; rc=1
  elif [ "${behind:-0}" -gt 0 ]; then
    echo "FAIL  repo is $behind commit(s) BEHIND its remote — local is stale"; rc=1
  else
    echo "OK    repo is in sync with its remote"
  fi
else
  echo "SKIP  repo not found at $REPO (set SLOP_DEFENSE_REPO to point at it)"
fi

echo
echo "=== 2. managed layer present and root-owned ==="
if [ ! -d "$MH" ]; then
  echo "FAIL  $MH does not exist — enforcement is user-level only, and a project's"
  echo "      \"disableAllHooks\": true can switch it off. See docs/COMPUTER-LEVEL-INSTALL.md"
  exit 1
fi
if [ "$(stat -f '%Su:%Sg' "$MANAGED" 2>/dev/null)" = "root:wheel" ]; then
  echo "OK    $MANAGED is root:wheel"
else
  echo "FAIL  $MANAGED is $(stat -f '%Su:%Sg' "$MANAGED" 2>/dev/null) — an agent could edit it"; rc=1
fi

echo
echo "=== 3. drift: live user config vs managed copy ==="
for f in $MANAGED_FILES; do
  if [ ! -f "$MH/$f" ]; then echo "FAIL  $f MISSING from the managed layer"; rc=1
  elif diff -q "$USER_H/$f" "$MH/$f" >/dev/null 2>&1; then echo "OK    $f identical"
  else echo "DRIFT $f — the root copy is enforcing a DIFFERENT checker than you just tested"; rc=1; fi
done
# State the deliberate absence out loud. A file silently missing from a security layer and
# a file intentionally not promoted look identical in a diff; only one of them is fine.
for f in $USER_FILES; do
  case " $MANAGED_FILES " in
    *" $f "*) ;;
    *) if [ -f "$MH/$f" ]; then
         echo "NOTE  $f IS in the managed layer though it is user-level by decision — harmless, but the two are now out of step with the README"
       else
         echo "OK    $f user-level only (by decision, not drift)"
       fi ;;
  esac
done

echo
echo "=== 4. managed settings ==="
MS="$MANAGED/managed-settings.json"
STAGED="$REPO/managed-settings.staged.json"
if [ -f "$MS" ]; then
  hookpath="$(jq -r '.hooks.PreToolUse[0].hooks[0].command // ""' "$MS" 2>/dev/null)"
  echo "OK    managed-settings.json present ($(jq -r '.permissions.deny | length' "$MS" 2>/dev/null) deny rules)"
  case "$hookpath" in
    *"$MH/safe-install-guard.sh"*) echo "OK    hook points at the managed guard" ;;
    *) echo "FAIL  hook command does not reference the managed guard: $hookpath"; rc=1 ;;
  esac

  # The repo's STAGED settings vs the ENFORCED root-owned file. Nothing compared these
  # before: this section only checked presence, printed a deny COUNT (of the live file,
  # so it could never disagree with itself) and matched the hook path. Promotion is a
  # manual `sudo cp`, so the enforced file can lag the repo indefinitely while every
  # check reports OK — demonstrated in round 5 with a staged file gutted to one deny rule
  # and no hooks block at all, which changed nothing here. Compared semantically (sorted
  # keys) so formatting alone is not a failure.
  if [ ! -f "$STAGED" ]; then
    echo "SKIP  no managed-settings.staged.json in the repo to compare against"
  elif diff -q <(jq -S . "$STAGED" 2>/dev/null) <(jq -S . "$MS" 2>/dev/null) >/dev/null 2>&1; then
    echo "OK    staged managed-settings matches the enforced root-owned file"
  else
    echo "FAIL  the repo's managed-settings.staged.json does NOT match the enforced"
    echo "      $MS — the root layer is running different policy than the repo describes."
    echo "      Re-promote with the sudo cp lines in docs/COMPUTER-LEVEL-INSTALL.md."
    sd="$(jq -r '.permissions.deny | length' "$STAGED" 2>/dev/null || echo '?')"
    ld="$(jq -r '.permissions.deny | length' "$MS" 2>/dev/null || echo '?')"
    echo "      deny rules: staged=$sd enforced=$ld"
    jq -r '.permissions.deny[]' "$STAGED" 2>/dev/null | sort > "$TMPD/staged.deny"
    jq -r '.permissions.deny[]' "$MS" 2>/dev/null | sort > "$TMPD/live.deny"
    missing="$(comm -23 "$TMPD/staged.deny" "$TMPD/live.deny")"
    extra="$(comm -13 "$TMPD/staged.deny" "$TMPD/live.deny")"
    # Deny rules contain spaces (`Bash(npm install:*)`), so read line-wise, not word-wise.
    [ -n "$missing" ] && { echo "      staged but NOT enforced:"; printf '%s\n' "$missing" | sed 's/^/        /'; }
    [ -n "$extra" ]   && { echo "      enforced but NOT staged:"; printf '%s\n' "$extra"   | sed 's/^/        /'; }
    rc=1
  fi

  # The checker's verification budget must stay strictly UNDER every registered hook
  # timeout. If it did not, the hook would be killed before the checker could return a
  # verdict -- and Claude Code treats a timed-out hook as ABSENT, so the tool call
  # proceeds unguarded. That is the round-5 fail-open; this keeps the two numbers from
  # drifting back into it.
  budget_ms="$("$NODE_BIN" "$MH/safe-install-check.js" --emit-budget 2>/dev/null)"
  if [ -z "${budget_ms:-}" ]; then
    echo "FAIL  managed checker does not support --emit-budget (is it a stale copy?)"; rc=1
  else
    for sf in "$MS" "$HOME/.claude/settings.json"; do
      [ -f "$sf" ] || continue
      tmo="$(jq -r '[.hooks.PreToolUse[]?.hooks[]? | select(.command // "" | test("safe-install-guard")) | .timeout // empty] | min // empty' "$sf" 2>/dev/null)"
      if [ -z "$tmo" ]; then
        echo "WARN  no explicit timeout on the guard hook in $(basename "$sf") — the platform default applies"
      elif [ "$((tmo * 1000))" -gt "$budget_ms" ]; then
        echo "OK    $(basename "$sf") hook timeout ${tmo}s > checker budget $((budget_ms / 1000))s"
      else
        echo "FAIL  $(basename "$sf") hook timeout ${tmo}s is NOT greater than the checker's"
        echo "      ${budget_ms}ms budget — the hook can be killed before it returns a verdict,"
        echo "      and a timed-out hook is treated as absent. Raise the timeout or lower the budget."
        rc=1
      fi
    done
  fi
else
  echo "FAIL  managed-settings.json missing"; rc=1
fi

echo
echo "=== 5. the managed copy must pass EVERY suite BY ITSELF ==="
# The FULL networked suite and the multi-line suite, not just --fast. Running only
# --fast against managed left the 9 networked cases and all 10 multi-line shapes
# untested there — on the one copy that has to hold when ~/.claude is gone.
GUARD="$MH/safe-install-guard.sh" bash "$HOME/.claude/hooks/tests/runner.sh" 2>&1 | sed -n '/^FAIL/p; /passed,/p'
GUARD="$MH/safe-install-guard.sh" bash "$HOME/.claude/hooks/tests/runner.sh" >/dev/null 2>&1 || rc=1
GUARD="$MH/safe-install-guard.sh" bash "$HOME/.claude/hooks/tests/runner-multiline.sh" 2>&1 | sed -n '/^FAIL/p; /passed,/p'
GUARD="$MH/safe-install-guard.sh" bash "$HOME/.claude/hooks/tests/runner-multiline.sh" >/dev/null 2>&1 || rc=1

echo
echo "=== 6. the managed guard's fast path must cover the managed checker ==="
CHECKER="$MH/safe-install-check.js" GUARD="$MH/safe-install-guard.sh" \
  bash "$HOME/.claude/hooks/tests/check-fastpath-vocabulary.sh" 2>&1 | sed -n '/FASTPATH/p; /^FAIL/p'
CHECKER="$MH/safe-install-check.js" GUARD="$MH/safe-install-guard.sh" \
  bash "$HOME/.claude/hooks/tests/check-fastpath-vocabulary.sh" >/dev/null 2>&1 || rc=1

echo
echo "=== 7. the main-branch guard passes its own suite ==="
# The second guard has one copy (user-level, see the file-set note at the top), so this
# runs against ~/.claude. Included here rather than left to install.sh so that "parity is
# green" means BOTH guards are known-good, not just the one with three copies.
bash "$HOME/.claude/hooks/tests/main-branch-guard-cases.sh" 2>&1 | sed -n '/^FAIL/p; /passed,/p; /MAIN-BRANCH-GUARD OK/p'
bash "$HOME/.claude/hooks/tests/main-branch-guard-cases.sh" >/dev/null 2>&1 || rc=1

echo
if [ "$rc" -eq 0 ]; then
  echo "PARITY OK — repo, live config and the root-owned layer agree, and the root layer stands alone."
else
  echo "PARITY FAILED — reconcile with install.sh (repo->live) or sync-from-live.sh (live->repo),"
  echo "then re-promote with the sudo cp lines in docs/COMPUTER-LEVEL-INSTALL.md"
fi
exit "$rc"
