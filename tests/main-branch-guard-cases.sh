#!/usr/bin/env bash
# Regression harness for main-branch-guard.sh.
#
#   bash ~/.claude/hooks/tests/main-branch-guard-cases.sh
#   GUARD=/path/to/other/copy bash ~/.claude/hooks/tests/main-branch-guard-cases.sh
#
# WHY THIS EXISTS
# Before this file, the hook had six rules and ZERO tests -- none of them had ever been
# executed by anything except real use. That is the same shape as the safe-install guard's
# worst findings: a control described as working with nothing exercising the claim.
#
# Rule 4 reads the branch of the HOOK'S OWN working directory, so branch context cannot be
# faked with a string -- the cases run inside real throwaway repos with HEAD genuinely on
# main, genuinely on a feature branch, and in a non-git directory.
#
# Each case feeds a synthetic PreToolUse JSON payload on stdin and asserts the exit code
# (2 = block, 0 = allow). Allow-cases are as load-bearing as block-cases: a guard that
# refuses ordinary work teaches you to route around it, and the route you find may be an
# unguarded one. That is not hypothetical here -- rule 7 exists because a false positive
# on a merged-branch delete sent an agent to `gh api`, which nothing covered.
set -u

GUARD="${GUARD:-$HOME/.claude/hooks/main-branch-guard.sh}"
[ -f "$GUARD" ] || { echo "FAIL  guard not found at $GUARD"; exit 1; }
GUARD="$(cd "$(dirname "$GUARD")" && pwd)/$(basename "$GUARD")"

command -v jq >/dev/null 2>&1 || { echo "FAIL  jq is required"; exit 1; }

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

make_repo() {  # $1 dir  $2 branch to end up on
  local d="$TMP/$1"
  mkdir -p "$d"
  git -C "$d" init --quiet --initial-branch=main
  git -C "$d" config user.email t@example.com
  git -C "$d" config user.name t
  : > "$d/f"
  git -C "$d" add f
  git -C "$d" commit --quiet -m init
  [ "$2" != "main" ] && git -C "$d" checkout --quiet -b "$2"
  return 0
}

make_repo on-main main
make_repo on-feature feature/x
mkdir -p "$TMP/no-repo"

pass=0; fail=0; failures=""

t() {  # $1 name  $2 expected (allow|block)  $3 where (main|feature|none)  $4 command
  local name="$1" expect="$2" where="$3" c="$4" dir out rc verdict
  case "$where" in
    main)    dir="$TMP/on-main" ;;
    feature) dir="$TMP/on-feature" ;;
    none)    dir="$TMP/no-repo" ;;
  esac
  out="$(jq -n --arg c "$c" '{tool_input:{command:$c}}' | (cd "$dir" && bash "$GUARD") 2>&1)"
  rc=$?
  verdict="allow"; [ "$rc" -eq 2 ] && verdict="block"
  if [ "$verdict" = "$expect" ]; then
    pass=$((pass+1)); printf 'PASS  [%-5s] %-8s %s\n' "$expect" "($where)" "$name"
  else
    fail=$((fail+1))
    failures="${failures}  - ${name} (expected ${expect}, got ${verdict})"$'\n'
    printf 'FAIL  [%-5s->%-5s] %-8s %s\n' "$expect" "$verdict" "($where)" "$name"
  fi
}

echo "=== rule 1: gh pr merge / gh api pulls merge ==="
t "gh pr merge"                    block feature 'gh pr merge 1'
t "gh pr merge --squash"           block feature 'gh pr merge 1 --squash --delete-branch'
t "gh api pulls/N/merge"           block feature 'gh api -X PUT repos/o/r/pulls/1/merge'
t "FP gh pr create"                allow feature 'gh pr create --title x --body y'
t "FP gh pr list"                  allow feature 'gh pr list'
t "FP gh api read pulls"           allow feature 'gh api repos/o/r/pulls'

echo
echo "=== rule 2: push --all / --mirror ==="
t "git push --all"                 block feature 'git push --all'
t "git push origin --all"          block feature 'git push origin --all'
t "git push --mirror"              block feature 'git push --mirror'

echo
echo "=== rule 3: refspec targeting main/master ==="
t "push dev:main"                  block feature 'git push origin dev:main'
t "push +dev:main force"           block feature 'git push origin +dev:main'
t "push :main colon-delete"        block feature 'git push origin :main'
t "push :master colon-delete"      block feature 'git push origin :master'

echo
echo "=== rule 4: bare push while on main ==="
t "bare push on main"              block main    'git push'
t "push feature branch on main"    block main    'git push origin feature/x'
t "push -u on main"                block main    'git push -u origin HEAD'
t "FP bare push on feature"        allow feature 'git push'
t "FP push -u on feature"          allow feature 'git push -u origin feature/x'
t "FP push in non-git dir"         allow none    'git push'

echo
echo "=== rule 4 exemption: deleting a NON-main branch while on main ==="
# The false positive that started this: tidying an already-merged branch right after a
# merge is the most common thing you do while standing on main.
t "delete feature (--delete)"      allow main    'git push origin --delete fix/round-5-remediation'
t "delete feature (-d)"            allow main    'git push origin -d feature/x'
t "delete feature (:refspec)"      allow main    'git push origin :feature/x'
t "delete feature from feature"    allow feature 'git push origin --delete feature/x'
# ...but the exemption must not extend to main itself, by ANY spelling.
t "delete main while on main"      block main    'git push origin --delete main'
t "delete master while on main"    block main    'git push origin -d master'
t "delete refs/heads/main on main" block main    'git push origin --delete refs/heads/main'
# Deliberately conservative: a branch literally named `release/main` is refused. Erring
# toward refusing an unusual name beats letting a qualified main path through.
t "conservative: release/main"     block main    'git push origin --delete release/main'
# Names that merely CONTAIN main must stay allowed, or the exemption is useless.
t "FP delete feature/main-fix"     allow main    'git push origin --delete feature/main-fix'
t "FP delete mainline-work"        allow main    'git push origin --delete mainline-work'

echo
echo "=== rule 5: git -C <dir> push ==="
t "git -C push"                    block feature 'git -C /tmp/other-repo push'
t "git -C push origin main"        block none    'git -C /tmp/other-repo push origin main'

echo
echo "=== rule 6: deleting remote main from a non-main branch ==="
t "delete main on feature"         block feature 'git push origin --delete main'
t "delete master on feature"       block feature 'git push origin -d master'
t "delete refs/heads/main"         block feature 'git push origin --delete refs/heads/main'

echo
echo "=== rule 7: gh api writing the main/master ref ==="
# The parallel path. Every one of these worked before rule 7 existed.
t "gh api -X DELETE main ref"      block feature 'gh api -X DELETE repos/o/r/git/refs/heads/main'
t "gh api -X PATCH force-move"     block feature 'gh api -X PATCH repos/o/r/git/refs/heads/main -f sha=deadbeef -F force=true'
t "gh api --method DELETE master"  block feature 'gh api --method DELETE repos/o/r/git/refs/heads/master'
t "gh api implicit POST (-f)"      block feature 'gh api repos/o/r/git/refs/heads/main -f sha=deadbeef'
t "gh api url-encoded ref"         block feature 'gh api -X DELETE repos/o/r/git/refs%2Fheads%2Fmain'
t "gh api delete main on main"     block main    'gh api -X DELETE repos/o/r/git/refs/heads/main'
# Reads and other refs are untouched -- rule 7 must not become a blanket `gh api` ban.
t "FP gh api read main ref"        allow feature 'gh api repos/o/r/git/refs/heads/main'
t "FP gh api -X GET main ref"      allow feature 'gh api -X GET repos/o/r/git/refs/heads/main'
t "FP gh api delete feature ref"   allow feature 'gh api -X DELETE repos/o/r/git/refs/heads/feature/x'
t "FP gh api read branches/main"   allow feature 'gh api repos/o/r/branches/main'
t "FP gh api create issue"         allow feature 'gh api repos/o/r/issues -f title=bug'

echo
echo "=== ordinary work must stay untouched ==="
t "FP git status"                  allow main    'git status'
t "FP git log"                     allow main    'git log --oneline -5'
t "FP git fetch --prune"           allow main    'git fetch --prune origin'
t "FP git pull --ff-only"          allow main    'git pull --ff-only'
t "FP local branch delete"         allow main    'git branch -d feature/x'
t "FP git switch"                  allow main    'git switch -c feature/y'
t "FP commit mentioning main"      allow feature 'git commit -m "merge main into feature"'

printf '\n%d passed, %d failed\n' "$pass" "$fail"
if [ "$fail" -gt 0 ]; then
  printf 'Failures:\n%s' "$failures"
  exit 1
fi
echo "MAIN-BRANCH-GUARD OK"
exit 0
