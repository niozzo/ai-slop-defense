#!/usr/bin/env bash
# Assert the guard's fast-path pre-filter is a SUPERSET of the checker's vocabulary.
#
#   bash ~/.claude/hooks/tests/check-fastpath-vocabulary.sh          # verify
#   bash ~/.claude/hooks/tests/check-fastpath-vocabulary.sh --print  # print the correct pattern
#
# WHY THIS EXISTS
# The guard skips the parser entirely when its keyword pre-filter finds nothing. If a
# term the checker can block on is missing from that filter, the check is silently dead:
# the parser is correct, it just never runs. This has now happened twice —  `gh` (round 3,
# `gh api … | bash` sailed through) and csh/tcsh/ash/at/batch/make (round 4). Both times
# every suite stayed green, because the suites exercise the parser, not the filter.
#
# So the pattern is GENERATED from `safe-install-check.js --emit-vocabulary` rather than
# hand-maintained, and this script fails if the guard drifts from it.
#
# Short tokens (<=3 chars) get a word-boundary match; longer ones a plain substring.
# Both are supersets for anything in command position, which is the only thing the
# checker blocks on — but boundaries keep `at` from firing on "data" and destroying the
# fast path's whole purpose.
set -u

CHECKER="${CHECKER:-$HOME/.claude/hooks/safe-install-check.js}"
GUARD="${GUARD:-$HOME/.claude/hooks/safe-install-guard.sh}"
NODE_BIN="$(command -v node || echo node)"

vocab="$("$NODE_BIN" "$CHECKER" --emit-vocabulary 2>/dev/null)"
if [ -z "$vocab" ]; then
  echo "FAIL  checker produced no vocabulary (is --emit-vocabulary implemented?)"; exit 1
fi

# Build the expected alternation.
short=""; long=""
while IFS= read -r t; do
  [ -z "$t" ] && continue
  # `.` is the `source` builtin's alias. As a pattern it would match nearly every command
  # and reduce the fast path to a no-op; anything it could carry (`. <(curl …)`,
  # `. script.sh`) always contains another vocabulary term, so it is deliberately omitted.
  [ "$t" = "." ] && continue
  esc="$(printf '%s' "$t" | sed 's/[.[\*^$()+?{|]/\\&/g')"
  if [ "${#t}" -le 3 ]; then short="${short}|${esc}"; else long="${long}|${esc}"; fi
done <<EOF
$vocab
EOF
short="${short#|}"; long="${long#|}"
EXPECTED="${long}|(^|[^a-z0-9_-])(${short})([^a-z0-9_-]|\$)"

if [ "${1:-}" = "--print" ]; then
  printf "if ! printf '%%s' \"\$cmd\" | grep -qiE '%s'; then\n  exit 0\nfi\n" "$EXPECTED"
  exit 0
fi

# Pull the live pattern out of the guard.
actual="$(sed -n "s/^if ! printf '%s' \"\\\$cmd\" | grep -qiE '\(.*\)'; then\$/\1/p" "$GUARD" | head -1)"
if [ -z "$actual" ]; then
  echo "FAIL  could not locate the fast-path grep line in $GUARD"; exit 1
fi

# Functional check: every vocabulary token, in a realistic context, must survive the filter.
fail=0; n=0
while IFS= read -r t; do
  [ -z "$t" ] && continue
  [ "$t" = "." ] && continue
  n=$((n+1))
  if ! printf 'foo %s bar' "$t" | grep -qiE "$actual"; then
    echo "FAIL  vocabulary token '$t' is NOT matched by the guard's fast path — the checker can block on it, but the parser will never run"
    fail=1
  fi
done <<EOF
$vocab
EOF

# Sanity: the filter must still SKIP something, or it is not a fast path at all.
skipped=0
for probe in "git status" "ls -la" "pwd" "git log --oneline" "cd /tmp"; do
  printf '%s' "$probe" | grep -qiE "$actual" || skipped=$((skipped+1))
done

echo
echo "checked $n vocabulary tokens against the live fast path"
echo "fast path still skips $skipped/5 ordinary commands"
if [ "$fail" -eq 0 ] && [ "$skipped" -gt 0 ]; then
  echo "FASTPATH OK"
  exit 0
fi
[ "$skipped" -eq 0 ] && echo "FAIL  the pattern matches everything — the fast path is doing nothing"
echo
echo "Correct pattern (regenerate with --print):"
echo "$EXPECTED"
exit 1
