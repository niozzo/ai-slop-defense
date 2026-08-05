#!/usr/bin/env bash
# Pull the LIVE ~/.claude copies back into this repo.
#
#   bash sync-from-live.sh
#
# The normal direction is repo -> machine (install.sh). This is the reverse, for the
# common case where you iterated on the live hook while debugging and now want the repo
# to catch up. Run it, then `git diff` to review before committing — the diff is the
# point, so never pipe this straight into a commit.
set -u
REPO="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" && pwd)"
CL="$HOME/.claude"

cp "$CL/hooks/safe-install-guard.sh" "$CL/hooks/safe-install-check.js" \
   "$CL/hooks/safe-install-popular-packages.json" "$CL/hooks/safe-install-typosquat-allow.json" \
   "$CL/hooks/sfw-aliases.zsh" "$CL/hooks/main-branch-guard.sh" "$REPO/hooks/"

cp "$CL/hooks/tests/runner.sh" "$CL/hooks/tests/runner-multiline.sh" \
   "$CL/hooks/tests/meta-test.sh" "$CL/hooks/tests/probe.sh" \
   "$CL/hooks/tests/check-managed-parity.sh" "$CL/hooks/tests/check-fastpath-vocabulary.sh" \
   "$CL/hooks/tests/cases-multiline.txt" "$CL/hooks/tests/main-branch-guard-cases.sh" "$REPO/tests/"

cp "$CL/SLOPSQUAT-DEFENSE.md" "$REPO/docs/"
cp "$CL/hooks/COMPUTER-LEVEL-INSTALL.md" "$CL/hooks/VERIFICATION-PROMPT.md" "$REPO/docs/"
cp "$CL/managed-settings.staged.json" "$REPO/"

echo "pulled live -> repo. Review with: git -C $REPO diff"
