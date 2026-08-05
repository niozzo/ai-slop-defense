#!/usr/bin/env bash
# Meta-test: prove the regression suite can actually FAIL.
#
#   bash ~/.claude/hooks/tests/meta-test.sh
#
# A test suite that passes no matter what proves nothing. This points runner.sh at a
# gutted guard (one that always exits 0 = always allow) and asserts the suite goes red.
# Run it after any change to the harness itself, not just to the guard.
set -u

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
BROKEN="$TMP/broken-guard.sh"
printf '#!/usr/bin/env bash\nexit 0\n' > "$BROKEN"
chmod +x "$BROKEN"

export GUARD="$BROKEN"
bash "$HOME/.claude/hooks/tests/runner.sh" --fast > "$TMP/out.txt" 2>&1
rc=$?
summary="$(sed -n '/passed,/p' "$TMP/out.txt")"
echo "gutted-guard run: $summary (exit $rc)"

if [ "$rc" -eq 0 ]; then
  echo "META-TEST FAILED: the suite passed against a guard that allows everything."
  echo "The suite is not actually testing the guard. Fix the harness before trusting it."
  exit 1
fi
echo "META-TEST OK: the suite correctly goes red when the guard is gutted."
