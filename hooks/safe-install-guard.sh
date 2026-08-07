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
#   no output                 -> allow (fail-open on ambiguity, so this hook never
#                                wedges unrelated Bash calls; the static deny-list
#                                in settings.json is the backstop)
#   non-zero exit             -> the checker did not finish. Still fails open, but it
#                                flushes any verdict it DID reach first, and the
#                                non-zero exit is logged rather than discarded, so a
#                                crashed guard no longer looks exactly like a clean
#                                allow. [SD-17]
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
# DO NOT HAND-EDIT THIS PATTERN. It is GENERATED from the checker's own vocabulary:
#   bash ~/.claude/hooks/tests/check-fastpath-vocabulary.sh --print
# and tests/check-fastpath-vocabulary.sh fails if the two drift apart.
#
# INVARIANT: this must be a SUPERSET of every token safe-install-check.js can block on.
# A term present in the checker but missing here is SILENTLY unguarded -- the parser is
# correct, it just never runs, and every test suite stays green because the suites
# exercise the parser rather than this filter. That has now happened twice: `gh` in round
# 3 (`gh api … | bash` sailed through) and csh/tcsh/ash/at/batch/make in round 4. Hence
# generation plus a test, rather than a list someone remembers to update.
#
# Tokens of 3 characters or fewer get a word-boundary match; longer ones are plain
# substrings. Both are supersets for anything in command position, which is all the
# checker acts on -- but the boundaries stop `at` matching "data" and `sh` matching
# every path ending .sh, which would leave the fast path skipping nothing at all.
#
# ANSI-C quoting is checked SEPARATELY, before the vocabulary grep. `$'\x6e\x70\x6d'`
# expands to `npm`, and the checker really does decode it (decodeAnsiC, plus an [RT4]
# regression case) -- but the grep above sees only plaintext, so it skipped the parser
# and the decoder never ran. Same "parser correct, never invoked" shape as the two
# vocabulary gaps, reached by encoding instead of by a missing word. It lives in a
# `case` rather than in the generated pattern because a literal apostrophe cannot appear
# inside that single-quoted ERE without breaking the shell quoting. The sequence is rare
# in ordinary commands, so the cost is a node start almost nobody pays. [RT5]
ansi_c=0
case "$cmd" in *"\$'"*) ansi_c=1 ;; esac
if [ "$ansi_c" -eq 0 ] && ! printf '%s' "$cmd" | grep -qiE 'alias|aria2c|axel|bash|batch|brew|builtin|bunx|caffeinate|cargo|chronic|chrt|colima|command|conda|corepack|curl|dash|deno|doas|docker|eval|exec|expect|fetch|find|fish|flock|function|gmake|http|httpie|https|ionice|make|mamba|micromamba|nice|node|nodejs|nohup|osascript|parallel|perl|pip3|pipenv|pipx|pnpm|pnpx|podman|poetry|proxychains|proxychains4|python|python2|python3|ruby|runuser|screen|script|setsid|source|stdbuf|sudo|systemd-run|taskset|tcsh|time|timeout|tmux|trap|unbuffer|watch|wget|xargs|yarn|(^|[^a-z0-9_-])(ash|at|bun|csh|gem|gh|go|ksh|npm|npx|nvm|php|pip|sfw|sh|ssh|su|uv|uvx|zsh)([^a-z0-9_-]|$)'; then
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
checker_rc=$?

# A non-zero exit means the checker did not finish -- bad arguments, or an internal error.
# That still fails OPEN, deliberately: a checker bug must not wedge every Bash call, and
# the static deny-list in settings.json is the backstop. But it must not fail open
# INVISIBLY, which is what happened while this exit code was discarded alongside stderr.
# An allowed command and a crashed guard looked identical -- both produced an empty
# verdict and a silent exit 0 -- so the one failure you most need to know about was the
# one that left no trace. The checker now flushes any verdict it did reach before
# exiting, and this records that the run was cut short. [SD-17]
if [ "$checker_rc" -ne 0 ]; then
  log_line "CHECKER DID NOT COMPLETE (exit $checker_rc): analysis was cut short, so this command was allowed UNVERIFIED. Any verdict below was still reached and still applies."
fi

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
