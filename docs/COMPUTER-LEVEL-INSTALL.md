# Computer-level install for the safe-install guard (Tier 3)

Promotes the anti-slopsquat enforcement from user-level (`~/.claude/settings.json`,
which an agent could in principle edit) to **root-owned managed policy** that no
agent, project config, or `--dangerously-skip-permissions` flag can override.

## What gets installed where

| Source (user-owned, editable)                          | Destination (root-owned, enforced)                                |
| ------------------------------------------------------ | ----------------------------------------------------------------- |
| `~/.claude/managed-settings.staged.json`               | `/Library/Application Support/ClaudeCode/managed-settings.json`   |
| `~/.claude/hooks/safe-install-guard.sh`                | `/Library/Application Support/ClaudeCode/hooks/`                  |
| `~/.claude/hooks/safe-install-check.js`            | `/Library/Application Support/ClaudeCode/hooks/`                  |
| `~/.claude/hooks/safe-install-popular-packages.json`   | `/Library/Application Support/ClaudeCode/hooks/`                  |
| `~/.claude/hooks/safe-install-typosquat-allow.json`    | `/Library/Application Support/ClaudeCode/hooks/`                  |

The managed settings carry: the full install deny-list, the PreToolUse guard hook
(pointing at the root-owned copy), and `disableBypassPermissionsMode: "disable"`
so bypass-permissions mode cannot be used to sidestep the deny rules.

## Install (run these in your terminal)

```
sudo mkdir -p "/Library/Application Support/ClaudeCode/hooks"
sudo cp ~/.claude/hooks/safe-install-guard.sh ~/.claude/hooks/safe-install-check.js ~/.claude/hooks/safe-install-popular-packages.json ~/.claude/hooks/safe-install-typosquat-allow.json "/Library/Application Support/ClaudeCode/hooks/"
sudo cp ~/.claude/managed-settings.staged.json "/Library/Application Support/ClaudeCode/managed-settings.json"
sudo chown -R root:wheel "/Library/Application Support/ClaudeCode"
sudo chmod -R 755 "/Library/Application Support/ClaudeCode"
```

Also add the terminal-side aliases (one line in `~/.zshrc`):

```
echo 'source ~/.claude/hooks/sfw-aliases.zsh' >> ~/.zshrc
```

## Verify

- `ls -l "/Library/Application Support/ClaudeCode"` shows root-owned files.
- In a NEW Claude Code session, a bare `npm install left-pad` attempt is blocked
  even if the user-level hook entry were removed.
- In a NEW terminal, `type npm` prints a function (the sfw wrapper).

## Updating after future guard changes

The user copies under `~/.claude/hooks/` are the working copies — edit and test
there (`bash ~/.claude/hooks/tests/runner.sh`), then re-run the two `sudo cp`
lines above to promote. Until you re-promote, the root copy keeps enforcing the
previous version (both copies run; strictest outcome wins).

## Notes / trade-offs

- Both the user-level and managed hook fire on every Bash call. For non-install
  commands both exit instantly; for gated installs the checks run twice (a couple
  of extra seconds). Kept deliberately: the user copy gives fast iteration, the
  root copy is the floor.
- `disableBypassPermissionsMode` blocks `--dangerously-skip-permissions` for ALL
  Claude Code use on this machine. If that ever bites, delete that line from
  `/Library/Application Support/ClaudeCode/managed-settings.json` (needs sudo).
- Log stays at `~/.claude/hooks/safe-install-guard.log` (hooks run as your user).

## Undo

```
sudo rm -rf "/Library/Application Support/ClaudeCode/hooks"
sudo rm "/Library/Application Support/ClaudeCode/managed-settings.json"
```
