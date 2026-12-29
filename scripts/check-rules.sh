#!/bin/sh
# Names the rule files that main has changed and this checkout lacks
# (decision 0060). A SessionStart hook runs it, and agents read what it prints
# as instructions, so that stays short and exact.
#
# By hand, from anywhere in a checkout: sh scripts/check-rules.sh
# In a checkout from before this script:
#   git fetch origin main && git show origin/main:scripts/check-rules.sh | sh
#
# In the repository it writes objects and refs/remotes/origin/main, and nothing
# else.
# Exit status: 0 only when the rules are current, 3 for everything else it can
# say. The hook takes any other status as a check that broke.
set -uf

repo=bulkhead-labs/tailsuite
tab=$(printf '\t')
nl='
'

# $1 is the result, $2 the files, if any. What was checked comes last.
say() { printf 'Rules check: %s\n%s%s' "$1" "${2:-}" "${checked:-}"; }

not_confirmed() {
  say "not confirmed. $1" "${2:-}"
  exit 3
}

# Branch and file names come from git. Whatever could start a line, quote or
# run something becomes "?".
plain() { printf '%s' "$1" | LC_ALL=C tr -c 'A-Za-z0-9._/@+-' '[?*]'; }

# Every git command but the fetch. Standard input may be this script.
quiet() { git -c credential.helper= "$@" </dev/null 2>/dev/null; }

# "git diff" refreshes the index, whatever GIT_OPTIONAL_LOCKS says. So it gets
# a copy, with the same time: git compares that with the files' times.
disk_diff() (
  tmp=$(mktemp -d "${TMPDIR:-/tmp}/tailsuite-rules.XXXXXX" 2>/dev/null) || exit 1
  trap 'rm -rf "$tmp"' EXIT
  cp -p "$(quiet rev-parse --git-path index)" "$tmp/index" 2>/dev/null || exit 1
  export GIT_INDEX_FILE="$tmp/index"
  rules_diff "$1"
)

rules_diff() {
  quiet diff --name-status --no-renames --no-ext-diff --no-color --no-relative "$@" -- \
    CLAUDE.md docs/process.md .claude
}

# Lists the files of the rules_diff output $1 that are in $2 as well. $3, $4
# and $5 say it for one that's added, deleted or changed.
list() {
  IFS=$nl
  for line in $1; do
    path=${line#*"$tab"}
    case "$2$nl" in
      *"$tab$path$nl"*) ;;
      *) continue ;;
    esac
    case $line in
      A*) words=$3 ;;
      D*) words=$4 ;;
      *) words=$5 ;;
    esac
    printf -- '- %s (%s)\n' "$(plain "$path")" "$words"
  done
}

# Fetches main only: no other ref, tag, config or FETCH_HEAD, no clean-up, and
# no credential helper or prompt. An SSH origin uses its key.
fetch_main() {
  timeout -k 2 10 git -c credential.helper= -c remote.origin.followRemoteHEAD=never \
    -c core.filesRefLockTimeout=1000 fetch --quiet --refmap= --no-tags --no-prune \
    --no-auto-maintenance --no-recurse-submodules --no-write-fetch-head \
    origin +refs/heads/main:refs/remotes/origin/main </dev/null >/dev/null 2>&1
}

# In a function, so that a shell reading this from a pipe has all of it first.
check() {
  # A git hook, for one, sets these. They'd point this at another repository.
  unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_COMMON_DIR GIT_OBJECT_DIRECTORY \
    GIT_ALTERNATE_OBJECT_DIRECTORIES GIT_NAMESPACE
  export GIT_TERMINAL_PROMPT=0 GIT_ASKPASS=true SSH_ASKPASS=true

  { top=$(quiet rev-parse --show-toplevel) && cd "$top"; } ||
    not_confirmed "This isn't a git checkout that git can read."
  head=$(quiet rev-parse --verify --short=12 'HEAD^{commit}') ||
    not_confirmed "This checkout has no commit yet."
  branch=$(quiet symbolic-ref --short HEAD) && on="branch $(plain "$branch")" || on="a detached HEAD"
  checked="Checked: $on at $head, $(date -u +%Y-%m-%dT%H:%M:%SZ).$nl"

  # A fork's main, or a local copy's, can be old itself.
  origin=$(quiet remote get-url origin | tr '[:upper:]' '[:lower:]')
  origin=${origin%/}
  case ${origin%.git} in
    "https://github.com/$repo" | https://*"@github.com/$repo") ;;
    "ssh://github.com/$repo" | ssh://*"@github.com/$repo" | ssh://*"@ssh.github.com:443/$repo") ;;
    # An SSH alias too, such as github-work.
    github*":$repo" | [!/.]*@github*":$repo") ;;
    *) not_confirmed "origin isn't $repo on GitHub, so this can't tell whether these rules are current. The ones that count are on main at https://github.com/$repo" ;;
  esac

  # An SSH command of the user's own stays, and may not prompt either.
  ssh=${GIT_SSH_COMMAND:-$(quiet config core.sshCommand)}
  if [ -n "$ssh" ] || [ -z "${GIT_SSH:-}" ]; then
    export GIT_SSH_COMMAND="${ssh:-ssh} -oBatchMode=yes"
  fi

  # Sessions that start together race for the ref, and the losers fail: hence
  # the second try. git's own error isn't shown, since a URL can hold a token.
  problem=
  again="Run git fetch origin main, then this check again."
  if ! command -v timeout >/dev/null; then
    problem="main wasn't fetched: there's no timeout command here to limit the wait."
    again="Install it (it's in GNU coreutils), then run this check again."
  else
    fetch_main
    code=$?
    case $code in
      0 | 124 | 137) ;;
      *)
        fetch_main
        code=$?
        ;;
    esac
    case $code in
      0) ;;
      124 | 137) problem="Fetching main timed out." ;;
      *) problem="Fetching main failed." ;;
    esac
  fi

  tip=$(quiet rev-parse --verify --short=12 'refs/remotes/origin/main^{commit}') ||
    not_confirmed "${problem:-main is missing.} There's no earlier copy of main here, so it isn't known whether these rules are current. $again"
  main="main (at $tip)"
  if [ -n "$problem" ]; then
    main="The last fetched copy of main (at $tip, committed $(quiet log -1 --no-show-signature --format=%cs "$tip"))"
  fi
  broken="git couldn't compare this checkout with main, so it isn't known whether these rules are current. $again"

  # Main's version against what's on disk, uncommitted edits included.
  differs=$(disk_diff "$tip") || not_confirmed "$broken"

  if base=$(quiet merge-base HEAD "$tip"); then
    # Main's own changes, less those the checkout has by another route.
    changed=$(rules_diff "$base" "$tip") || not_confirmed "$broken"
    files=$(list "$changed" "$differs" added "deleted: it no longer applies" changed)
    if [ -n "$files" ]; then
      say "OUT OF DATE. ${problem:+$problem There may be more changes than these. }$main has changes to these rule files that this checkout lacks. main's version wins: before anything else, read it with: git show $tip:<file>" "$files$nl"
      exit 3
    fi
  elif [ -n "$differs" ]; then
    not_confirmed "${problem:+$problem }This checkout and main have no commit in common here, so this can't tell whether these differences are main's or this branch's. Where they're main's, main's version wins. Read it with: git show $tip:<file>" \
      "$(list "$differs" "$differs" "only in this checkout" "only on main" different)$nl"
  fi

  [ -z "$problem" ] ||
    not_confirmed "$problem $main has no rule changes that this checkout lacks, but main may have moved since, so it isn't known whether these rules are current. $again"
  say "current. $main has no rule changes that this checkout lacks."
}

check
