#!/usr/bin/env bash
# Assert an internal error fails open LOUDLY, and never discards a verdict already reached.
#
#   bash ~/.claude/hooks/tests/check-internal-error.sh
#
# WHY THIS EXISTS
# The checker fails open on an internal error, deliberately: a bug in it must not wedge
# every Bash call on the machine, and the static deny-list in settings.json is the
# backstop. That trade-off is fine. What was not fine is how it failed open.
#
# `out` was written only AFTER the try block, so a throw arriving after the parser had
# already determined a BLOCK discarded that verdict along with everything else — the
# command was allowed on the strength of an unrelated later crash. And the failure was
# silent: empty stdout plus a discarded exit code is byte-identical to "looked and found
# nothing", so a crashed guard and a clean allow were indistinguishable in the log.
#
# That is the same shape round 5 removed from the depth-8 recursion boundary, which used
# to `return` silently and now blocks. This was the last place in the file where it
# survived.
#
# WHAT THIS ASSERTS
# The checker is copied and a throw is injected immediately after parsing, the same way
# meta-test.sh builds deliberately-broken guards rather than adding a "crash yourself"
# switch to production code:
#   1. a throw AFTER a BLOCK was determined still emits that BLOCK
#   2. a throw with nothing determined still emits a NOTE — never silence
#   3. end-to-end through the guard, the surviving BLOCK still exits 2
# Case 1 is the regression. Case 2 is the principle: fail open, but say so.
set -u

REPO_HOOKS="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")/.." && pwd)/hooks"
CHECKER="${CHECKER:-$HOME/.claude/hooks/safe-install-check.js}"
GUARD_SRC="${GUARD:-$HOME/.claude/hooks/safe-install-guard.sh}"
SRC_DIR="$(dirname "$CHECKER")"
NODE_BIN="$(command -v node || echo node)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/internal-error-XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

# The throw is injected right after parsing, so the BLOCK under test must be one the
# PARSER determines — an unrouted install, refused on routing inside analyzeStage. A
# typosquat or age verdict would be the wrong probe here: those are decided later, in
# checkPackages, which the injected throw pre-empts, so nothing would have been
# determined yet and the test would be asserting the wrong thing. Also keeps it offline.
BLOCKING_CMD='npm install left-pad'
BENIGN_CMD='git status'
fail=0

# Broken copy: parse normally, then throw before the verdict would be written.
mkdir -p "$TMP/hooks"
cp "$SRC_DIR/safe-install-popular-packages.json" "$SRC_DIR/safe-install-typosquat-allow.json" "$TMP/hooks/" 2>/dev/null || {
  echo "FAIL  could not find the checker's JSON lists next to $CHECKER"; exit 1
}
sed 's|analyzeShellCarriers(rawCmd, 0);|analyzeShellCarriers(rawCmd, 0); throw new Error("simulated internal error");|' \
  "$CHECKER" > "$TMP/hooks/safe-install-check.js"

if ! grep -q 'simulated internal error' "$TMP/hooks/safe-install-check.js"; then
  echo "FAIL  could not inject the throw — the anchor line in $CHECKER moved."
  echo "      This test is a no-op until the sed anchor is updated."
  exit 1
fi

check() {  # $1 label  $2 command  $3 expected leading token (BLOCK|NOTE)
  local label="$1" cmd="$2" want="$3" out rc
  out="$("$NODE_BIN" "$TMP/hooks/safe-install-check.js" 7 "$cmd" 2>/dev/null)"
  rc=$?
  if [ -z "$out" ]; then
    printf 'FAIL  %s\n        (no output — and no output is ALLOW, with nothing logged)\n' "$label"
    fail=1
    return
  fi
  case "$out" in
    "$want"*)
      printf 'PASS  [%s, exit %s]\t%s\n' "$want" "$rc" "$label" ;;
    *)
      printf 'FAIL  %s\n        expected a leading %s, got: %s\n' "$label" "$want" "$out"
      fail=1 ;;
  esac
}

check "a throw after a BLOCK was determined still reports the BLOCK" "$BLOCKING_CMD" BLOCK
check "a throw with nothing determined still reports a NOTE"        "$BENIGN_CMD"    NOTE

# End-to-end: the guard must still refuse the command, not just print something.
cp "$GUARD_SRC" "$TMP/hooks/safe-install-guard.sh"
jq -n --arg c "$BLOCKING_CMD" '{tool_input:{command:$c}}' \
  | bash "$TMP/hooks/safe-install-guard.sh" >/dev/null 2>&1
grc=$?
if [ "$grc" -eq 2 ]; then
  printf 'PASS  [exit 2]\tthe surviving BLOCK still refuses the command end-to-end\n'
else
  printf 'FAIL  the guard exited %s (expected 2) — a crash mid-run still lets the install through\n' "$grc"
  fail=1
fi

echo
if [ "$fail" -eq 0 ]; then
  echo "INTERNAL ERROR HANDLING OK"
  exit 0
fi
echo "A regression here means a crash anywhere in the checker silently discards verdicts"
echo "the parser had already reached — see this file's header."
exit 1
