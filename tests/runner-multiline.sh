#!/usr/bin/env bash
# Multi-line case runner for safe-install-guard.sh.
#
#   bash ~/.claude/hooks/tests/runner-multiline.sh [cases-file]
#
# probe.sh and runner.sh are line-oriented and cannot express a command that spans
# lines -- which is precisely why the `cmd && \<newline> npm ci` continuation bypass
# survived the first adversarial round. This runner reads ---separated records so
# multi-line shapes are permanently covered.
set -u

GUARD="${GUARD:-$HOME/.claude/hooks/safe-install-guard.sh}"
CASES="${1:-$HOME/.claude/hooks/tests/cases-multiline.txt}"
pass=0; fail=0; failures=""

run_case() {  # $1 expect  $2 command
  local expect="$1" c="$2" rc verdict
  [ -z "$c" ] && return
  jq -n --arg c "$c" '{tool_input:{command:$c}}' | bash "$GUARD" >/dev/null 2>&1
  rc=$?
  verdict="allow"; [ "$rc" -eq 2 ] && verdict="block"
  local label
  label="$(printf '%s' "$c" | tr '\n' '~')"
  if [ "$verdict" = "$expect" ]; then
    pass=$((pass+1)); printf 'PASS  [%-5s]        %s\n' "$expect" "$label"
  else
    fail=$((fail+1))
    failures="${failures}  - ${label} (expected ${expect}, got ${verdict})"$'\n'
    printf 'FAIL  [%-5s->%-5s] %s\n' "$expect" "$verdict" "$label"
  fi
}

expect=""
cmd=""
started=0
while IFS= read -r line || [ -n "$line" ]; do
  case "$line" in
    '---')
      run_case "$expect" "$cmd"
      expect=""; cmd=""; started=0
      continue ;;
    '#'*)
      [ "$started" -eq 0 ] && continue ;;
  esac
  if [ "$started" -eq 0 ]; then
    case "$line" in
      block|allow) expect="$line"; started=1; continue ;;
      '') continue ;;
      *) continue ;;
    esac
  fi
  if [ -z "$cmd" ]; then cmd="$line"; else cmd="$cmd"$'\n'"$line"; fi
done < "$CASES"
run_case "$expect" "$cmd"

printf '\n%d passed, %d failed\n' "$pass" "$fail"
if [ "$fail" -gt 0 ]; then printf 'Failures:\n%s' "$failures"; exit 1; fi
exit 0
