#!/bin/sh
# Names the rule files that main has changed since this branch left it, where the
# copy here isn't main's (decision 0060). It also names the others that differ
# from main's: it can't tell a branch's own edits from old copies. A SessionStart
# hook runs it, and agents read what it prints as instructions, so that stays
# short and exact.
#
# By hand, from anywhere in a checkout: sh scripts/check-rules.sh
# In a checkout from before this script:
#   git fetch origin main && git show origin/main:scripts/check-rules.sh | sh
#
# In the repository it writes objects and refs/remotes/origin/main, and nothing
# else.
# Exit status: 0 only for "current", 3 for everything else it can say. "Current"
# can still name files that differ. The hook takes any other status as a check
# that broke.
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

# Every git command but the fetch. Standard input may be this script. In a clone
# without all of its objects, a missing one is an error and not another fetch.
quiet() { GIT_NO_LAZY_FETCH=1 git -c credential.helper= "$@" </dev/null 2>/dev/null; }

# The rule files that differ between the commits $1 and $2.
rules_diff() {
  quiet diff --name-status --no-renames --no-ext-diff --no-color --no-relative "$1" "$2" -- \
    CLAUDE.md docs/process.md .claude
}

# The rule files on disk that differ from the commit $1's, in the same form. The
# checkout's own index can hide some: an untracked file, or one it was told to
# take as unchanged. So this makes a temporary one, of $1's rule files.
disk_diff() (
  tmp=$(mktemp -d "${TMPDIR:-/tmp}/tailsuite-rules.XXXXXX" 2>/dev/null) || exit 1
  trap 'rm -rf "$tmp"' EXIT
  export GIT_INDEX_FILE="$tmp/index"
  files=$(quiet ls-tree -r "$1" -- CLAUDE.md docs/process.md .claude) || exit 1
  # A split index would put a file in the checkout's .git.
  printf '%s\n' "$files" |
    git -c core.splitIndex=false update-index --index-info >/dev/null 2>&1 || exit 1
  # It fails when a file differs, which diff-files then says.
  quiet -c core.splitIndex=false update-index -q --refresh >/dev/null
  quiet diff-files --name-status --no-renames --no-ext-diff --no-color --no-relative || exit 1
  # Not --exclude-standard: a user's own ignore file could hide an old copy.
  files=$(quiet ls-files --others --exclude-per-directory=.gitignore -- \
    CLAUDE.md docs/process.md .claude ':!.claude/settings.local.json' ':!.claude/worktrees') || exit 1
  IFS=$nl
  for path in $files; do printf 'A\t%s\n' "$path"; done
)

# The lines of $1 whose file is in $2 as well, or with $3, those whose file isn't.
pick() {
  IFS=$nl
  for line in $1; do
    case "$2$nl" in
      *"$tab${line#*"$tab"}$nl"*) [ -n "${3:-}" ] || printf '%s\n' "$line" ;;
      *) [ -z "${3:-}" ] || printf '%s\n' "$line" ;;
    esac
  done
}

# Prints the lines of $1 for people. $2, $3 and $4 say it for a file that's
# added, deleted or changed.
list() {
  IFS=$nl
  for line in $1; do
    case $line in
      A*) words=$2 ;;
      D*) words=$3 ;;
      *) words=$4 ;;
    esac
    printf -- '- %s (%s)\n' "$(plain "${line#*"$tab"}")" "$words"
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

  # A fork's main, or a local copy's, can be old itself. So what comes before an
  # "@" is taken off, but only if it's a user name or a token, and what's left has
  # to be GitHub. In an ssh:// URL, git turns %2f into a "/". A host in [] before
  # the "@" is the one git connects to.
  origin=$(quiet remote get-url origin | tr '[:upper:]' '[:lower:]')
  origin=${origin%/}
  origin=${origin%.git}
  case $origin in
    *@*)
      case ${origin%%@*} in
        https://*[/?#\\]* | ssh://*[[/?#%\\]*) ;;
        https://* | ssh://*) origin=${origin%%://*}://${origin#*@} ;;
        *[[/:]*) ;;
        *) origin=${origin#*@} ;;
      esac
      ;;
  esac
  case $origin in
    "https://github.com/$repo" | "ssh://github.com/$repo" | "ssh://ssh.github.com:443/$repo") ;;
    github*[/:@]*":$repo") origin= ;;
    # An SSH alias too, such as github-work.
    github*":$repo") ;;
    *) origin= ;;
  esac
  [ -n "$origin" ] ||
    not_confirmed "origin isn't $repo on GitHub, so this can't tell whether these rules are current. The ones that count are on main at https://github.com/$repo"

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

  if ! base=$(quiet merge-base HEAD "$tip"); then
    [ -z "$differs" ] ||
      not_confirmed "${problem:+$problem }This checkout and main have no commit in common here, so this can't tell whether these differences are main's or this branch's. Where they're main's, main's version wins. Read it with: git show $tip:<file>" \
        "$(list "$differs" "only in this checkout" "only on main" different)$nl"
    base=$tip
  fi

  # Main's own changes, less those the checkout has by another route.
  changed=$(rules_diff "$base" "$tip") || not_confirmed "$broken"
  files=$(pick "$changed" "$differs")

  # The rest: main hasn't changed them since the branch left it. After a "git
  # reset --soft", or a merge that kept the old side, they're old all the same.
  rest=$(pick "$differs" "$changed" not)
  lacks="has no rule changes that this checkout lacks"
  if [ -n "$rest" ]; then
    lacks="$lacks, unless the files below are old copies"
    rest="These differ from main's. They're this checkout's own edits or old copies, and this can't tell which. Until they're merged, main's version counts. Read it with: git show $tip:<file>
$(list "$rest" "only in this checkout" "only on main" different)$nl"
  fi

  if [ -n "$files" ]; then
    say "OUT OF DATE. ${problem:+$problem There may be more changes than these. }$main has changes to these rule files that this checkout lacks. main's version wins: before anything else, read it with: git show $tip:<file>" \
      "$(list "$files" added "deleted: it no longer applies" changed)$nl$rest"
    exit 3
  fi
  [ -z "$problem" ] ||
    not_confirmed "$problem $main $lacks, but main may have moved since, so it isn't known whether these rules are current. $again" "$rest"
  say "current. $main $lacks." "$rest"
}

check
