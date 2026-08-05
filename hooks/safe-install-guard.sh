#!/usr/bin/env bash
# safe-install-guard.sh
# Hook: PreToolUse / Bash  (registered in ~/.claude/settings.json; optionally ALSO
# installed root-owned under "/Library/Application Support/ClaudeCode/" as managed
# policy -- see hooks/COMPUTER-LEVEL-INSTALL.md).
#
# Purpose: stop slopsquat / typosquat / known-malware package installs by ANY agent
# (including subagents) that calls the Bash tool.
#
# This file is deliberately thin. All detection lives in safe-install-check.js,
# which does a quote-aware parse of the command and only flags installs in COMMAND
# POSITION. See that file's header for why parsing replaced regex matching.
#
# Contract with the checker:
#   stdout "BLOCK\t<reason>"  -> block (exit 2, reason shown to the agent)
#   stdout "NOTE\t<info>"     -> log only
#   no output / exit 1        -> allow (fail-open on ambiguity, so this hook never
#                                wedges unrelated Bash calls; the static deny-list
#                                in settings.json is the backstop)
#
# Break-glass is HUMAN-ONLY. SAFE_INSTALL_MIN_AGE_DAYS / SAFE_INSTALL_ALLOW_TYPOSQUAT
# are read from THIS hook's process environment (the environment `claude` was
# launched with), never parsed from the agent's command string, so an agent cannot
# self-bypass by prefixing an env assignment. A human can:
#   SAFE_INSTALL_MIN_AGE_DAYS=0 claude
#   SAFE_INSTALL_ALLOW_TYPOSQUAT=1 claude
# Known-malware (OSV MAL-*) blocks have no override at any level.
#
# Age policy is TWO-BAR by design:
#   - runtime floor HERE: 7 days -- the agility bar; a compromised fresh release is
#     skipped during its soak window.
#   - planning bar in GSD (gsd-core package-legitimacy.cjs): 30 days + 1000 weekly
#     downloads + repo URL + no suspicious postinstall (OK/SUS/SLOP).
#
# Privacy: registry/OSV lookups are read-only. Never prints package internals,
# lockfiles, tokens, or env values.
#
# History (see git log): this replaced an all-regex implementation. An adversarial
# review showed anywhere-in-the-string matching was simultaneously too weak
# (`(cd api && npm ci)`, `bash -c "npm ci"` slipped past) and too strong
# (`npm test -- -t "npm install guard"`, `which yarn` blocked). Both are fixed by
# parsing, because both had the same cause: position was never considered.

set -u
umask 077  # any log this hook writes lands 0600

MIN_AGE_DAYS="${SAFE_INSTALL_MIN_AGE_DAYS:-7}"
SELF_DIR="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" && pwd)"
LOG="$HOME/.claude/hooks/safe-install-guard.log"
CHECKER="$SELF_DIR/safe-install-check.js"
# Resolve node portably. Override with SAFE_INSTALL_NODE_BIN if node lives somewhere
# unusual. nvm installs are often missing from a non-interactive PATH, so fall back to
# the newest one under ~/.nvm before giving up and hoping `node` resolves.
NODE_BIN="${SAFE_INSTALL_NODE_BIN:-}"
if [ -z "$NODE_BIN" ] || [ ! -x "$NODE_BIN" ]; then
  NODE_BIN="$(command -v node 2>/dev/null || true)"
fi
if [ -z "$NODE_BIN" ] && [ -d "$HOME/.nvm/versions/node" ]; then
  for candidate in $(ls -1d "$HOME"/.nvm/versions/node/*/bin/node 2>/dev/null | sort -V); do
    [ -x "$candidate" ] && NODE_BIN="$candidate"
  done
fi
[ -n "$NODE_BIN" ] || NODE_BIN=node

input="$(cat 2>/dev/null || true)"
cmd="$(printf '%s' "$input" | jq -r '.tool_input.command // .command // empty' 2>/dev/null || echo '')"
[ -z "$cmd" ] && exit 0
[ -f "$CHECKER" ] || exit 0

# Fast path. This hook fires on EVERY Bash tool call, and starting node costs ~75ms.
# If no package-manager or fetcher name appears anywhere in the command, there is
# nothing for the checker to find, so skip it. This is a deliberate SUPERSET filter:
# it must never be narrower than the checker's vocabulary. Substring matching (not
# word-boundary) keeps it safe -- "google" matches on "go" and merely costs a node
# start. When adding a manager to safe-install-check.js, add it here too.
# INVARIANT: this pattern must be a SUPERSET of every vocabulary the checker can block
# on. A term present in safe-install-check.js but missing here is silently unguarded --
# that already happened once with `gh` (`gh api … | bash` sailed through until the
# regression suite caught it), so treat this list as part of the checker, not as tuning.
#
# Three block sources, three vocabularies:
#   1. package managers      -- the manager name is always present in the command.
#   2. fetchers              -- curl/wget/gh/aria2c/axel for the remote-code check.
#   3. interpreters          -- needed for inline-code payloads (`node -e`, `python3 -c`)
#      and pipe-into-shell (`echo … | bash`), where no manager token need appear.
# Shell-native carriers (function bodies, alias values, trap handlers, `$var` commands)
# need no term of their own: the command they carry always contains a manager name,
# which rule 1 already matches.
# Bare `sh` needs a boundary match rather than a bare substring, or it would fire on
# every word containing "sh" and the fast path would never skip anything. Without it,
# `base64 -d f | sh` and `nc host | sh` exited here before the parser ever ran.
if ! printf '%s' "$cmd" | grep -qiE 'npm|pnpm|yarn|npx|pnpx|bun|pip|uv|cargo|poetry|gem|go|conda|mamba|deno|curl|wget|sfw|aria2c|axel|fetch|http|gh|corepack|eval|source|ssh|find|xargs|timeout|su|brew|docker|python|node|ruby|perl|php|osascript|awk|bash|zsh|ksh|dash|fish|nvm|expect|parallel|trap|alias|(^|[^a-z0-9_])sh([^a-z0-9_]|$)'; then
  exit 0
fi

# Rotate at ~2MB so the audit trail cannot grow without bound (one previous
# generation is kept; the log is the answer to "why was this blocked", not an archive).
rotate_log() {
  local sz
  sz=$(wc -c <"$LOG" 2>/dev/null || echo 0)
  [ "${sz:-0}" -gt 2000000 ] && mv -f "$LOG" "$LOG.1" 2>/dev/null
  return 0
}
log_line() {
  rotate_log
  printf '[%s] %s\nCMD: %s\n\n' "$(date '+%Y-%m-%dT%H:%M:%S')" "$1" "$cmd" >>"$LOG" 2>/dev/null || true
}

verdict="$("$NODE_BIN" "$CHECKER" "$MIN_AGE_DAYS" "$cmd" 2>/dev/null)"
[ -z "$verdict" ] && exit 0

blocks=""
notes=""
while IFS=$'\t' read -r kind detail; do
  [ -z "$kind" ] && continue
  case "$kind" in
    BLOCK) blocks="${blocks}  - ${detail}"$'\n' ;;
    NOTE)  notes="${notes}  - ${detail}"$'\n' ;;
  esac
done <<EOF
$verdict
EOF

[ -n "$notes" ] && log_line "NOTE:"$'\n'"$notes"

if [ -n "$blocks" ]; then
  log_line "BLOCKED:"$'\n'"$blocks"
  printf 'Safe-install guard blocked this command.\n%s\nDo not work around this: do not retry with a different package name, a different package manager, or by writing the command into a script and running that. Fix the cause, or stop and hand the human the exact command to run in their own terminal.\n' "$blocks" >&2
  exit 2
fi

exit 0
