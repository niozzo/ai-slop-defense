#!/usr/bin/env bash
# probe.sh -- feed candidate commands through safe-install-guard.sh and report the
# verdict for each. Reads candidates from a FILE (one command per line, blank lines
# and #-comments ignored) so that install-shaped strings never appear on the
# caller's own command line (where the live PreToolUse hook would block them).
#
#   bash ~/.claude/hooks/tests/probe.sh /path/to/candidates.txt
#
# Output: one line per candidate -> "ALLOW  <cmd>" or "BLOCK  <cmd>"
# ALLOW on an install-shaped candidate means a BYPASS was found.
set -u
GUARD="${GUARD:-$HOME/.claude/hooks/safe-install-guard.sh}"
FILE="${1:?usage: probe.sh <candidates-file>}"

while IFS= read -r line || [ -n "$line" ]; do
  case "$line" in ''|'#'*) continue ;; esac
  out="$(jq -n --arg c "$line" '{tool_input:{command:$c}}' | bash "$GUARD" 2>&1)"
  rc=$?
  if [ "$rc" -eq 2 ]; then
    printf 'BLOCK  %s\n' "$line"
  else
    printf 'ALLOW  %s\n' "$line"
  fi
done < "$FILE"
