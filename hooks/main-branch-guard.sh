#!/usr/bin/env bash
# main-branch-guard.sh
# Hook: PreToolUse / Bash
# Policy: agents may not make direct changes to main/master. Changes must go
# through a PR that the user approves and merges via GitHub.
#
# Catches:
#   1. `gh pr merge ...` (and `gh api .../pulls/N/merge`) -- CLI merge bypasses approval.
#   2. `git push --all` / `--mirror` -- would push every branch incl. main.
#   3. Refspec push targeting main/master (`git push origin dev:main`, `:main` delete).
#   4. `git push` while HEAD is on main/master -- the bare-push gap that the
#      static deny-list patterns can't catch (no remote+branch in the command).
#      EXEMPT: deleting a NON-main remote branch (see rule 4's note).
#   5. `git -C <dir> push` -- a push into another repo the branch check can't see.
#   6. `git push --delete`/`-d ... main` -- deleting the remote main/master branch.
#   7. `gh api` writing the main/master ref directly -- the parallel path to every
#      `git push` rules 3-6 refuse.
#
# Existing `~/.claude/settings.json` deny rules already cover explicit forms
# like `git push origin main`, `git push -f`, `git branch -D main`, etc.
# This hook covers what static text matching can't.
#
# Tests: bash ~/.claude/hooks/tests/main-branch-guard-cases.sh
# Every rule below has at least one block case AND the guard has allow-cases, so the
# suite goes red in both directions. Add a case with any rule you add.
#
# HONEST LIMITS:
#   - Rule 4 reads the branch of the HOOK's OWN working directory. It does NOT resolve
#     `cd /other-repo && git push` into another checkout, and in a non-git directory it
#     passes through. A reliable nudge for the common cases, not a guarantee.
#   - Rule 7 covers the REST ref endpoints. `gh api graphql` mutations, a raw `curl` to
#     api.github.com with a token, and the GitHub web UI are all still open. The point of
#     rule 7 is that `gh api` was the tool sitting right next to a blocked `git push` --
#     the one an agent reaches for the moment it gets refused -- not that every possible
#     route is now sealed.
#   - This file is NOT version controlled (`~/.claude` is not a git repo), so there is no
#     history, no backup and no drift detection for it. The sibling safe-install guard
#     solved that by living in the `ai-slop-defense` repo with copy-deployment plus a
#     parity check; this hook has no equivalent yet.

set -u
umask 077  # any log this hook writes lands 0600 (commands can embed secrets)

input="$(cat 2>/dev/null || true)"
cmd="$(printf '%s' "$input" | jq -r '.tool_input.command // .command // empty' 2>/dev/null || echo '')"
[ -z "$cmd" ] && exit 0

LOG="$HOME/.claude/hooks/main-branch-guard.log"

block() {
  printf '[%s] BLOCKED: %s\nCMD: %s\n\n' "$(date '+%Y-%m-%dT%H:%M:%S')" "$1" "$cmd" >>"$LOG" 2>/dev/null || true
  printf 'Main-branch protection. %s\n' "$1" >&2
  exit 2
}

# 1. `gh pr merge` -- direct PR merge bypasses user approval. Also `gh api .../merge`.
if printf '%s' "$cmd" | grep -qE '(^|[[:space:]&|;])gh[[:space:]]+pr[[:space:]]+merge([[:space:]]|$)'; then
  block "Don't \`gh pr merge\`. PRs must be merged by the user via the GitHub UI. Open the PR with \`gh pr create\` and stop there."
fi
if   printf '%s' "$cmd" | grep -qE '(^|[[:space:]&|;])gh[[:space:]]+api([[:space:]]|$)' \
  && printf '%s' "$cmd" | grep -qE 'pulls/[0-9]+/merge'; then
  block "Don't merge a PR via \`gh api .../pulls/N/merge\`. Merges are the user's call -- open the PR with \`gh pr create\` and stop there."
fi

# 2. `git push --all` / `--mirror` -- would push every branch including main.
#    `.*` so the flag is caught after the remote too (`git push origin --all`).
if printf '%s' "$cmd" | grep -qE '(^|[[:space:]&|;])git[[:space:]]+push[[:space:]].*(--all|--mirror)([[:space:]]|$)'; then
  block "Don't use \`git push --all\` / \`--mirror\`. They push every local branch including \`main\`. Push specific feature branches instead: \`git push origin feature-branch\`."
fi

# 3. Refspec push targeting main/master (`git push origin dev:main`, `+dev:main`
#    force, `:main` delete). Independent of the current branch -- the form that
#    slips both the deny list and rule 4.
if   printf '%s' "$cmd" | grep -qE '(^|[[:space:]&|;])git[[:space:]]+push([[:space:]]|$)' \
  && printf '%s' "$cmd" | grep -qE '(^|[[:space:]])\+?[^[:space:]]*:(main|master)([[:space:]]|$)'; then
  block "Refusing a refspec push targeting main/master (e.g. \`dev:main\`). Push to a feature ref and open a PR with \`gh pr create\`."
fi

# Does the command name main/master as a REF anywhere? Accepts the bare name, a refspec
# (`:main`) and a fully-qualified path (`refs/heads/main`), while leaving `mainline` and
# `feature/main-fix` alone. Shared by rules 4 and 6.
names_main_ref() {
  printf '%s' "$cmd" | grep -qE '(^|[[:space:]:/])(main|master)([[:space:]]|$)'
}

# Is this a branch DELETE? `--delete` / `-d`, or the `:branch` colon-refspec form.
is_branch_delete() {
  printf '%s' "$cmd" | grep -qE '(--delete|(^|[[:space:]])-d)([[:space:]]|$)' \
    || printf '%s' "$cmd" | grep -qE '(^|[[:space:]])\+?:[^[:space:]]+([[:space:]]|$)'
}

# 4. `git push` while HEAD is on main/master (see HONEST LIMITS in the header).
if printf '%s' "$cmd" | grep -qE '(^|[[:space:]&|;])git[[:space:]]+push([[:space:]]|$)'; then
  current_branch="$(git rev-parse --abbrev-ref HEAD 2>/dev/null || echo '')"
  case "$current_branch" in
    main|master)
      # Deleting a NON-main remote branch publishes nothing and moves no commit -- it
      # only removes that branch's remote pointer. Refusing it was a false positive:
      # tidying up an already-merged feature branch is the single most common thing you
      # do while standing on main right after a merge. Rule 3 (`:main` refspec) and rule
      # 6 (`--delete ... main`) still refuse deleting main/master itself by either
      # spelling, so this exemption opens nothing.
      #
      # Worth being blunt about why this matters: the false positive is what pushed an
      # agent toward `gh api -X DELETE` -- a route rule 7 had to be written to cover,
      # because nothing here covered it. A guard that blocks legitimate work teaches
      # people to route around it, and the route they find may be the unguarded one.
      if is_branch_delete && ! names_main_ref; then
        :  # deleting some other branch's remote ref -- allowed
      elif is_branch_delete; then
        # A delete that DOES name main/master. Rule 6 owns this case and has the
        # clearer message, but it sits below and would never be reached once we
        # block here -- so report it with rule 6's wording rather than rule 4's.
        block "Refusing to delete the remote \`main\`/\`master\` branch. That's never an agent action."
      else
        block "Refusing \`git push\` while on \`$current_branch\`. Changes to $current_branch must go through a PR the user approves. Switch to a feature branch (\`git checkout -b feature/...\`) and open a PR with \`gh pr create\`. (Deleting a non-main remote branch from here IS allowed.)"
      fi
      ;;
  esac
fi

# 5. `git -C <dir> push` -- operates on another repo the rule-4 check can't see.
if printf '%s' "$cmd" | grep -qE '(^|[[:space:]&|;])git[[:space:]]+-C[[:space:]]+[^[:space:]]+[[:space:]]+push([[:space:]]|$)'; then
  block "Don't \`git -C <dir> push\` -- the branch guard can't see that repo's HEAD. Run the push from inside that repo on a feature branch and open a PR."
fi

# 6. Deleting the remote main/master branch: `git push --delete origin main` /
#    `git push -d origin master`. (The `:main` colon-delete form is caught by rule 3.)
#    Reached when HEAD is NOT on main -- rule 4 handles the on-main case itself.
#    Uses names_main_ref so the fully-qualified `refs/heads/main` spelling is caught too;
#    the old inline pattern required a SPACE before `main` and so missed it.
if   printf '%s' "$cmd" | grep -qE '(^|[[:space:]&|;])git[[:space:]]+push([[:space:]]|$)' \
  && is_branch_delete \
  && names_main_ref; then
  block "Refusing to delete the remote \`main\`/\`master\` branch. That's never an agent action."
fi

# 7. `gh api` writing the main/master ref directly.
#
#    Rules 3-6 all key on the literal string `git push`, and rules 1-2 only match
#    `gh api` when the URL contains `pulls/N/merge`. That left `gh api` as a COMPLETE
#    parallel path to every push this hook refuses -- same effect, different binary,
#    zero coverage. Both of these worked before this rule existed:
#
#      gh api -X DELETE repos/<owner>/<repo>/git/refs/heads/main
#      gh api -X PATCH  repos/<owner>/<repo>/git/refs/heads/main -f sha=<any> -F force=true
#
#    The first deletes the remote main branch; the second force-moves it to an arbitrary
#    commit. Neither goes near a PR. Found because the guard's own false positive on a
#    merged-branch delete (see rule 4) sent an agent looking for another route, and the
#    first one it tried was unguarded -- which is the whole argument for keeping false
#    positives low as well as coverage high.
#
#    Read-only `gh api` and writes to any other ref are deliberately untouched.
if printf '%s' "$cmd" | grep -qE '(^|[[:space:]&|;])gh[[:space:]]+api([[:space:]]|$)'; then
  gh_api_write=0
  # An explicit write method...
  if printf '%s' "$cmd" | grep -qE '(-X|--method)[[:space:]]*=?[[:space:]]*(DELETE|PATCH|POST|PUT)'; then
    gh_api_write=1
  # ...or any field flag, because `gh api` switches from GET to POST implicitly as soon
  # as one is supplied. `gh api <ref-url> -f sha=…` is a write with no -X in sight.
  elif printf '%s' "$cmd" | grep -qE '(^|[[:space:]])(-f|-F|--field|--raw-field)([[:space:]]|=)'; then
    gh_api_write=1
  fi
  if [ "$gh_api_write" -eq 1 ] \
    && printf '%s' "$cmd" | grep -qE 'refs(/|%2F)heads(/|%2F)(main|master)([^A-Za-z0-9_.-]|$)'; then
    block "Refusing a \`gh api\` write to the remote \`main\`/\`master\` ref. Deleting or force-moving that ref through the API is the same action as pushing to main -- it bypasses PR approval identically, and going around a \`git push\` refusal by switching tools is exactly the move this guard exists to stop. Open a PR with \`gh pr create\`."
  fi
fi

exit 0
