# sfw-aliases.zsh -- route package-manager commands through Socket Firewall (sfw)
# in interactive shells, so MANUAL terminal installs get the same known-malware
# screening the Claude Code hooks enforce on agents.
#
# Install: add this line to ~/.zshrc:
#   source ~/.claude/hooks/sfw-aliases.zsh
#
# Notes:
# - Interactive shells only: zsh sources ~/.zshrc for interactive shells; Claude
#   Code's non-interactive Bash tool never loads these (the PreToolUse hooks cover
#   that side), so there is no double-wrapping.
# - sfw proxies registry traffic and refuses known-malicious packages; non-install
#   subcommands (npm run, npm view, ...) pass through unchanged.
# - If sfw is ever missing from PATH, fall back to the real tool with a warning.

_sfw_wrap() {
  local tool="$1"; shift
  if command -v sfw >/dev/null 2>&1; then
    command sfw "$tool" "$@"
  else
    print -u2 "[sfw-aliases] sfw not found on PATH; running $tool UNGUARDED"
    command "$tool" "$@"
  fi
}

for _sfw_tool in npm pnpm yarn npx pip pip3 cargo uv uvx; do
  eval "${_sfw_tool}() { _sfw_wrap ${_sfw_tool} \"\$@\"; }"
done
unset _sfw_tool
