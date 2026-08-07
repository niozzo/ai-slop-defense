#!/usr/bin/env bash
# Assert the release-age lookup survives BOTH shapes of `npm view --json`.
#
#   bash ~/.claude/hooks/tests/check-npm-view-shape.sh
#
# WHY THIS EXISTS
# `fetchTimes()` asks npm for a map of version -> ISO date. npm <=11 returned a bare
# object for a single package; npm 12 made `npm view --json` ALWAYS return an array.
# An array satisfies `typeof === 'object'`, so the original guard accepted it, then
# `Object.entries` walked array indices instead of version keys, `judge` resolved to
# null, and the spec returned before reaching the OSV batch. A brand-new package that
# should have been refused on the release-age floor produced NO output — and no output
# is the guard's allow contract. Both the age floor and the known-malware check went
# silently off, triggered by nothing more than upgrading npm on the host machine.
#
# That is the same failure shape as the fast-path vocabulary gaps: the parser is
# correct, it just stops being fed. The suite could not catch it either, because the
# age-floor cases are network-tagged and skipped by `runner.sh --fast`.
#
# WHAT THIS ASSERTS
# A stub `npm` on PATH returns a fixed time map in a chosen shape, so every case is
# offline and deterministic (the package is brand new, so the age branch resolves
# before any OSV lookup):
#   1. object shape (npm <=11)      -> BLOCK on the release-age floor
#   2. array shape  (npm 12+)       -> BLOCK identically; the array is unwrapped
#   3. unusable shapes              -> a NOTE, never silence
# Case 2 is the regression. Case 3 is the principle behind it: a lookup that cannot be
# read must be reported as unverified, not treated as a pass.
set -u

CHECKER="${CHECKER:-$HOME/.claude/hooks/safe-install-check.js}"
NODE_BIN="$(command -v node || echo node)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/npm-view-shape-XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

# `sfw` satisfies the routing requirement so the command reaches the package checks at
# all; `left-pad` is an ordinary name that clears typosquat screening.
CMD='sfw npm install left-pad'
fail=0

# Build a stub `npm` that prints a fixed payload for `npm view <pkg> time --json`.
# The payload is written to a file and the stub just emits it, so no quoting survives
# two levels of shell — an earlier version interpolated the timestamp inside the stub
# and produced invalid JSON, which made every case fall through to the "lookup failed"
# note and the test pass for the wrong reason.
make_stub() {
  local dir="$TMP/$1"
  mkdir -p "$dir"
  printf '%s\n' "$2" > "$dir/payload.json"
  printf '#!/usr/bin/env bash\ncat "$(dirname "$0")/payload.json"\n' > "$dir/npm"
  chmod +x "$dir/npm"
  printf '%s' "$dir"
}

run_with_stub() {
  local dir="$1"
  PATH="$dir:$PATH" "$NODE_BIN" "$CHECKER" 7 "$CMD" 2>/dev/null
}

expect() {
  local label="$1" dir="$2" want="$3"
  local out; out="$(run_with_stub "$dir")"
  local got="silence"
  case "$out" in
    BLOCK*) got="block" ;;
    NOTE*)  got="note" ;;
  esac
  if [ "$got" = "$want" ]; then
    printf 'PASS  [%s]\t%s\n' "$want" "$label"
  else
    printf 'FAIL  [want %s, got %s]\t%s\n' "$want" "$got" "$label"
    [ -n "$out" ] && printf '        %s\n' "$out"
    [ -z "$out" ] && printf '        (no output — and no output is ALLOW)\n'
    fail=1
  fi
}

# One brand-new version: nothing clears the 7-day floor, so the verdict is a BLOCK that
# resolves before any OSV lookup — every case below is offline.
NOW="$(date -u '+%Y-%m-%dT%H:%M:%S.000Z')"
OBJ="{\"created\":\"$NOW\",\"modified\":\"$NOW\",\"9.9.9\":\"$NOW\"}"

META="{\"created\":\"$NOW\",\"modified\":\"$NOW\"}"

# Build every stub first, then assert. Inlining `$(make_stub …)` into the argument list
# is where a quoting slip silently shifts a positional and makes the assertion read the
# wrong variable, which is how an earlier revision of this file "passed".
d_obj="$(make_stub obj "$OBJ")"
d_arr="$(make_stub arr "[$OBJ]")"
d_mt="$(make_stub mt '[]')"
d_multi="$(make_stub multi "[$OBJ,{}]")"
d_scal="$(make_stub scal '"nope"')"
d_meta="$(make_stub meta "$META")"

expect "npm <=11: object shape blocks on the age floor"      "$d_obj"   block
expect "npm 12+: array shape unwraps and blocks identically" "$d_arr"   block
expect "empty array is unreadable, not a pass"               "$d_mt"    note
expect "multi-element array is unreadable, not a pass"       "$d_multi" note
expect "bare scalar is unreadable, not a pass"               "$d_scal"  note
expect "metadata-only map has no version to judge"           "$d_meta"  note

echo
if [ "$fail" -eq 0 ]; then
  echo "NPM VIEW SHAPE OK"
  exit 0
fi
echo "A shape regression here means the age floor and the OSV malware check are OFF for"
echo "every package, with no output — see this file's header."
exit 1
