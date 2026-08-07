#!/usr/bin/env bash
# Assert the guard's fast-path pre-filter is a SUPERSET of the checker's vocabulary.
#
#   bash ~/.claude/hooks/tests/check-fastpath-vocabulary.sh          # verify
#   bash ~/.claude/hooks/tests/check-fastpath-vocabulary.sh --print  # print the correct pattern
#
# WHY THIS EXISTS
# The guard skips the parser entirely when its keyword pre-filter finds nothing. If a
# term the checker can block on is missing from that filter, the check is silently dead:
# the parser is correct, it just never runs. This has now happened three times — `gh`
# (round 3, `gh api … | bash` sailed through), csh/tcsh/ash/at/batch/make (round 4), and
# ANSI-C encoded manager names (round 5, `$'\x6e\x70\x6d' install …`). Every time, every
# suite stayed green, because the suites exercise the parser, not the filter.
#
# So the pattern is GENERATED from `safe-install-check.js --emit-vocabulary` rather than
# hand-maintained, and this script checks the guard against it.
#
# WHAT THIS SCRIPT ACTUALLY ASSERTS — read this before trusting it
# It does NOT string-compare the live pattern against the generated one. That would fail
# on cosmetic reordering while still passing a pattern that misses a real token, which is
# backwards. Instead it asserts the two properties that matter, FUNCTIONALLY:
#   1. every vocabulary token, placed in a realistic context, survives the live filter;
#   2. the filter still SKIPS ordinary commands, or it is not a fast path at all;
#   3. an ANSI-C encoded manager name reaches the parser, because the checker decodes
#      those and a plaintext filter cannot see through the decoder.
# (3) is end-to-end through the real guard rather than an inspection of how the guard
# spells the check, so it keeps holding if that implementation changes.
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
  cat <<'PRELUDE'
ansi_c=0
case "$cmd" in *"\$'"*) ansi_c=1 ;; esac

probe="$cmd"
case "$cmd" in
  *\'*|*\"*|*\\*)
    stripped="${cmd//\'/}"
    stripped="${stripped//\"/}"
    stripped="${stripped//\\/}"
    probe="$cmd
$stripped" ;;
esac

PRELUDE
  printf "if [ \"\$ansi_c\" -eq 0 ] && ! printf '%%s' \"\$probe\" | grep -qiE '%s'; then\n  exit 0\nfi\n" "$EXPECTED"
  exit 0
fi

# Pull the live pattern out of the guard. Matched on the `grep -qiE` fragment rather than
# on the whole line, so adding a condition to that `if` (as round 5 did) cannot silently
# turn this test into a no-op that reports "could not locate".
actual="$(sed -n "s/^.*grep -qiE '\(.*\)'; then\$/\1/p" "$GUARD" | head -1)"
if [ -z "$actual" ]; then
  echo "FAIL  could not locate the fast-path grep line in $GUARD"; exit 1
fi

# 1. Functional check: every vocabulary token, in a realistic context, survives the filter.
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

# 2. Sanity: the filter must still SKIP something, or it is not a fast path at all.
skipped=0
for probe in "git status" "ls -la" "pwd" "git log --oneline" "cd /tmp"; do
  printf '%s' "$probe" | grep -qiE "$actual" || skipped=$((skipped+1))
done

# 3. Encoding coverage, end-to-end. The filter reads plaintext; the checker decodes
# ANSI-C quoting ($'\x6e\x70\x6d' -> npm) and has a regression case proving it blocks.
# A filter blind to the encoding starves a check that works — round 5's finding C.
enc=0; enc_n=0
for probe in "\$'\x6e\x70\x6d' install left-pad" "\$'\x70\x69\x70' install requests"; do
  enc_n=$((enc_n+1))
  jq -n --arg c "$probe" '{tool_input:{command:$c}}' | bash "$GUARD" >/dev/null 2>&1
  if [ $? -ne 2 ]; then
    echo "FAIL  an ANSI-C encoded manager name survived the fast path: $probe"
    echo "      the checker decodes this; the pre-filter must hand it over rather than skipping."
    enc=1
  fi
done

# 4. Intra-token quoting/escaping, end-to-end. The shell reassembles `np''m` into `npm`
# before running it, and the checker's lexer decodes the same — but a PLAINTEXT filter
# sees a manager name in neither. This is the fourth member of the "parser correct, never
# invoked" class and the cheapest to reach: no encoding, just quoting a developer would
# type by habit. Asserted through the real guard rather than by inspecting how the guard
# spells the check, so it survives a reimplementation. [RT6]
quo=0; quo_n=0
for probe in "np''m install left-pad" 'np""m install left-pad' 'n\pm install left-pad' "p''ip install requests"; do
  quo_n=$((quo_n+1))
  jq -n --arg c "$probe" '{tool_input:{command:$c}}' | bash "$GUARD" >/dev/null 2>&1
  if [ $? -ne 2 ]; then
    echo "FAIL  intra-token quoting survived the fast path: $probe"
    echo "      the shell reassembles this into a manager name; the filter must hand it over."
    quo=1
  fi
done

echo
echo "checked $n vocabulary tokens against the live fast path"
echo "fast path still skips $skipped/5 ordinary commands"
echo "encoded-manager probes reaching the parser: $((enc_n - enc*enc_n))/$enc_n"
echo "intra-token-quoted probes reaching the parser: $((quo_n - quo*quo_n))/$quo_n"
if [ "$fail" -eq 0 ] && [ "$skipped" -gt 0 ] && [ "$enc" -eq 0 ] && [ "$quo" -eq 0 ]; then
  echo "FASTPATH OK"
  exit 0
fi
[ "$skipped" -eq 0 ] && echo "FAIL  the pattern matches everything — the fast path is doing nothing"
echo
echo "Correct pattern (regenerate with --print):"
echo "$EXPECTED"
exit 1
