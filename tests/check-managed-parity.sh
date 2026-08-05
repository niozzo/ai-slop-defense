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
FILES="safe-install-guard.sh safe-install-check.js safe-install-popular-packages.json safe-install-typosquat-allow.json"
TEST_FILES="runner.sh runner-multiline.sh meta-test.sh probe.sh check-managed-parity.sh cases-multiline.txt"
rc=0

echo "=== 1. repo (source of truth) vs live user config ==="
if [ -d "$REPO/hooks" ]; then
  for f in $FILES sfw-aliases.zsh; do
    if [ ! -f "$REPO/hooks/$f" ]; then echo "FAIL  $f missing from repo"; rc=1
    elif diff -q "$REPO/hooks/$f" "$USER_H/$f" >/dev/null 2>&1; then echo "OK    $f"
    else echo "DRIFT $f — repo and ~/.claude disagree; run install.sh or sync-from-live.sh"; rc=1; fi
  done
  for f in $TEST_FILES; do
    if [ ! -f "$REPO/tests/$f" ]; then echo "FAIL  tests/$f missing from repo"; rc=1
    elif diff -q "$REPO/tests/$f" "$USER_H/tests/$f" >/dev/null 2>&1; then echo "OK    tests/$f"
    else echo "DRIFT tests/$f — repo and ~/.claude disagree"; rc=1; fi
  done
  if [ -n "$(git -C "$REPO" status --porcelain 2>/dev/null)" ]; then
    echo "NOTE  repo has uncommitted changes — the source of truth is not committed yet"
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
for f in $FILES; do
  if [ ! -f "$MH/$f" ]; then echo "FAIL  $f MISSING from the managed layer"; rc=1
  elif diff -q "$USER_H/$f" "$MH/$f" >/dev/null 2>&1; then echo "OK    $f identical"
  else echo "DRIFT $f — the root copy is enforcing a DIFFERENT checker than you just tested"; rc=1; fi
done

echo
echo "=== 4. managed settings ==="
MS="$MANAGED/managed-settings.json"
if [ -f "$MS" ]; then
  hookpath="$(jq -r '.hooks.PreToolUse[0].hooks[0].command // ""' "$MS" 2>/dev/null)"
  echo "OK    managed-settings.json present ($(jq -r '.permissions.deny | length' "$MS" 2>/dev/null) deny rules)"
  case "$hookpath" in
    *"$MH/safe-install-guard.sh"*) echo "OK    hook points at the managed guard" ;;
    *) echo "FAIL  hook command does not reference the managed guard: $hookpath"; rc=1 ;;
  esac
else
  echo "FAIL  managed-settings.json missing"; rc=1
fi

echo
echo "=== 5. the managed copy must pass the suite BY ITSELF ==="
GUARD="$MH/safe-install-guard.sh" bash "$HOME/.claude/hooks/tests/runner.sh" --fast 2>&1 | sed -n '/^FAIL/p; /passed,/p'
GUARD="$MH/safe-install-guard.sh" bash "$HOME/.claude/hooks/tests/runner.sh" --fast >/dev/null 2>&1 || rc=1

echo
if [ "$rc" -eq 0 ]; then
  echo "PARITY OK — repo, live config and the root-owned layer agree, and the root layer stands alone."
else
  echo "PARITY FAILED — reconcile with install.sh (repo->live) or sync-from-live.sh (live->repo),"
  echo "then re-promote with the sudo cp lines in docs/COMPUTER-LEVEL-INSTALL.md"
fi
exit "$rc"
