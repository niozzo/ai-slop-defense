#!/usr/bin/env bash
# Meta-test: prove the regression suite can actually FAIL — in BOTH directions.
#
#   bash ~/.claude/hooks/tests/meta-test.sh
#
# A suite that passes no matter what proves nothing. This points runner.sh at two
# deliberately broken guards and asserts it goes red against each:
#
#   always-ALLOW  (exit 0)  -> every BLOCK case must fail. Proves the block cases bite.
#   always-BLOCK  (exit 2)  -> every ALLOW case must fail. Proves the false-positive
#                              cases bite.
#
# The second direction was missing originally, so the meta-test only ever demonstrated
# half of what its name claimed: nothing established that the ~93 allow-cases — the ones
# guarding against a guard so aggressive it gets switched off — had any teeth at all.
set -u

# Resolve runner.sh NEXT TO THIS FILE rather than at a hardcoded ~/.claude path. Pinned
# to the deployed copy, a repo-side meta-test silently exercised the DEPLOYED runner --
# so it could report OK about code that was not the code under test, which is the same
# "green run says nothing about the copy you care about" trap check-managed-parity.sh
# exists to catch. Override with RUNNER= to point it somewhere else deliberately.
SELF_DIR="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" && pwd)"
RUNNER="${RUNNER:-$SELF_DIR/runner.sh}"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
rc=0

run_against() {  # $1 label  $2 exit-code the fake guard returns  $3 which cases should fail
  local label="$1" code="$2" expect="$3" fake="$TMP/guard-$2.sh" out summary frc
  printf '#!/usr/bin/env bash\nexit %s\n' "$code" > "$fake"
  chmod +x "$fake"
  out="$TMP/out-$code.txt"
  GUARD="$fake" bash "$RUNNER" --fast > "$out" 2>&1
  frc=$?
  summary="$(sed -n '/passed,/p' "$out")"
  echo "$label: $summary (exit $frc)"
  if [ "$frc" -eq 0 ]; then
    echo "  META-TEST FAILED: the suite passed against a guard that ${expect}."
    echo "  Those cases are not actually testing anything."
    rc=1
  else
    echo "  OK — the suite correctly goes red, so the $expect cases have teeth."
  fi
}

run_against "always-ALLOW guard" 0 "allows everything"
echo
run_against "always-BLOCK guard" 2 "blocks everything"

echo
if [ "$rc" -eq 0 ]; then
  echo "META-TEST OK: the suite fails in both directions."
else
  echo "META-TEST FAILED — fix the harness before trusting any green run."
fi
exit "$rc"
