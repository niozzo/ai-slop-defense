# sfw-aliases.zsh -- route package-manager commands through Socket Firewall (sfw) in
# INTERACTIVE shells, so manual terminal installs get the same known-malware screening
# the Claude Code hooks enforce on agents.
#
# Install: add this line to ~/.zshrc:
#   source ~/.claude/hooks/sfw-aliases.zsh
#
# ---------------------------------------------------------------------------
# WHY THIS FILE IS SHAPED THE WAY IT IS (two bugs, both found in production)
# ---------------------------------------------------------------------------
# The first version defined nine thin wrappers that all called a shared `_sfw_wrap`
# helper, on the stated assumption that "Claude Code's non-interactive Bash tool never
# loads these, so there is no double-wrapping." That assumption was FALSE, and the
# failure was total: Claude Code builds a shell snapshot by sourcing the user's zsh
# config, and that snapshot captured all nine wrapper functions but NOT the `_sfw_wrap`
# helper they depend on. Every package manager then died with
#   npm:1: command not found: _sfw_wrap   (exit 127)
# for every agent, in every project, until it was noticed. `npm test`, `npm run build`,
# `cargo test`, `uv run pytest` -- all of it.
#
# So this version fixes it twice over, because either fix alone would have sufficed and
# neither is expensive:
#   1. INTERACTIVE GUARD. Bail out unless this is an interactive shell. That restores the
#      original intent, keeps the functions out of any snapshot built from a login shell,
#      and means the agent side is covered solely by the PreToolUse hook -- which is the
#      layer actually designed for it.
#   2. NO SHARED HELPER. Each wrapper is fully self-contained. If something does capture
#      these functions, they work standing alone, because there is nothing left to drop.
#
# Guidance for anyone editing this file: never introduce a helper function that the
# wrappers depend on, and never assume a shell config is read only by the shell you
# expect. Verify with:  zsh -i -c 'type npm; npm --version'
#   ...and then, separately, in a NEW Claude Code session:  npm --version

# 1. Interactive shells only. A non-interactive shell (script, snapshot build, CI) gets
#    nothing at all, so it cannot inherit a half-captured definition.
[[ -o interactive ]] || return 0

# 2. Self-contained wrappers. `command sfw` / `command <tool>` bypass this function on
#    re-entry, so there is no recursion. Non-install subcommands (npm run, npm view, ...)
#    pass straight through sfw unchanged.
for _sfw_tool in npm pnpm yarn npx pip pip3 cargo uv uvx; do
  eval "
${_sfw_tool}() {
  if command -v sfw >/dev/null 2>&1; then
    command sfw ${_sfw_tool} \"\$@\"
  else
    print -u2 '[sfw-aliases] sfw not on PATH; running ${_sfw_tool} UNGUARDED'
    command ${_sfw_tool} \"\$@\"
  fi
}
"
done
unset _sfw_tool
