#!/usr/bin/env bash
# Deploy this repo's guard into a machine's Claude Code config.
#
#   bash install.sh            # install/update the user-level layer, then run the suite
#   bash install.sh --check    # report drift only, change nothing
#
# WHY THIS COPIES RATHER THAN SYMLINKS
# ------------------------------------
# It would be tidier to symlink ~/.claude/hooks/* at this repo. Two reasons not to:
#   1. A `git checkout` of any branch would then silently swap the live security control
#      on a running machine. Deployment should be an explicit act.
#   2. The root-owned copy under /Library/Application Support/ClaudeCode MUST be a real
#      file. A symlink pointing into an agent-writable repo would hand back exactly the
#      tamper-proofing the managed layer exists to provide.
# So: this repo is the source of truth, and deploying is a deliberate copy.
set -u

REPO="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" && pwd)"
CL="$HOME/.claude"
CHECK_ONLY=0
[ "${1:-}" = "--check" ] && CHECK_ONLY=1

# Two guards ship from this repo. safe-install-* is also promoted to the root-owned
# managed layer; main-branch-guard.sh is deliberately user-level only -- see README
# "The main-branch guard" for why.
HOOK_FILES="safe-install-guard.sh safe-install-check.js safe-install-popular-packages.json safe-install-typosquat-allow.json sfw-aliases.zsh main-branch-guard.sh"
# Hand-maintained, and it has a twin in tests/check-managed-parity.sh that must carry the
# SAME list. A test added to one and not the other is deployed-but-unchecked or
# checked-but-undeployed, and neither says so loudly. Add new tests to BOTH in the same
# commit. (Booked as SD-20: this pair should be derived from the directory instead.)
TEST_FILES="runner.sh runner-multiline.sh meta-test.sh probe.sh check-managed-parity.sh check-fastpath-vocabulary.sh check-npm-view-shape.sh check-internal-error.sh cases-multiline.txt main-branch-guard-cases.sh"
DOC_TO_HOOKS="COMPUTER-LEVEL-INSTALL.md VERIFICATION-PROMPT.md"

drift=0
report() {  # $1 src  $2 dst
  if [ ! -f "$2" ]; then echo "  MISSING  $2"; drift=1
  elif diff -q "$1" "$2" >/dev/null 2>&1; then echo "  ok       $(basename "$2")"
  else echo "  DRIFT    $2"; drift=1; fi
}

echo "=== repo -> ~/.claude ==="
for f in $HOOK_FILES; do report "$REPO/hooks/$f" "$CL/hooks/$f"; done
for f in $TEST_FILES; do report "$REPO/tests/$f" "$CL/hooks/tests/$f"; done
for f in $DOC_TO_HOOKS; do report "$REPO/docs/$f" "$CL/hooks/$f"; done
report "$REPO/docs/SLOPSQUAT-DEFENSE.md" "$CL/SLOPSQUAT-DEFENSE.md"
report "$REPO/managed-settings.staged.json" "$CL/managed-settings.staged.json"

if [ "$CHECK_ONLY" = "1" ]; then
  [ "$drift" = "0" ] && echo "IN SYNC" || echo "DRIFT DETECTED (run without --check to deploy)"
  exit "$drift"
fi

if [ "$drift" = "0" ]; then
  echo "already in sync; nothing to copy"
else
  echo
  echo "=== deploying ==="
  mkdir -p "$CL/hooks/tests"
  for f in $HOOK_FILES; do cp "$REPO/hooks/$f" "$CL/hooks/$f"; done
  for f in $TEST_FILES; do cp "$REPO/tests/$f" "$CL/hooks/tests/$f"; done
  for f in $DOC_TO_HOOKS; do cp "$REPO/docs/$f" "$CL/hooks/$f"; done
  cp "$REPO/docs/SLOPSQUAT-DEFENSE.md" "$CL/SLOPSQUAT-DEFENSE.md"
  cp "$REPO/managed-settings.staged.json" "$CL/managed-settings.staged.json"
  chmod +x "$CL/hooks/safe-install-guard.sh" "$CL/hooks/safe-install-check.js" \
           "$CL/hooks/main-branch-guard.sh" "$CL"/hooks/tests/*.sh
  echo "deployed to $CL"
fi

echo
echo "=== safe-install regression suite (offline) ==="
bash "$CL/hooks/tests/runner.sh" --fast 2>&1 | sed -n '/^FAIL/p; /passed,/p'

echo
echo "=== main-branch-guard suite ==="
bash "$CL/hooks/tests/main-branch-guard-cases.sh" 2>&1 | sed -n '/^FAIL/p; /passed,/p'

cat <<'NOTE'

--- NOT DONE AUTOMATICALLY ---
1. Hook registration. This script does not edit settings.json. Confirm ~/.claude/settings.json
   registers the guard under hooks.PreToolUse with matcher "Bash", and carries the install
   deny-list. See docs/SLOPSQUAT-DEFENSE.md.
2. The root-owned layer. Promote with the sudo lines in docs/COMPUTER-LEVEL-INSTALL.md,
   then verify with:  bash ~/.claude/hooks/tests/check-managed-parity.sh
   Until that passes, enforcement is user-level and a project's "disableAllHooks": true
   can switch it off.
3. Terminal aliases. Add to ~/.zshrc:  source ~/.claude/hooks/sfw-aliases.zsh
4. Socket Firewall itself must be on PATH (`which sfw`).
NOTE
