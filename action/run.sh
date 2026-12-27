#!/usr/bin/env bash
# The Action's checks, its tests and its diff (decision 0052).
#
# Whoever opened the pull request wrote everything in the project, so its text
# never reaches the shell, the runner's commands or the job's page as anything
# but text: tailsuite's output is printed with the runner's commands stopped,
# and the page is what tailsuite escaped (--markdown). Every message here is
# fixed words.
#
# Usage: run.sh check | test | diff
set -euo pipefail

page() { printf '%s\n' "$@" >> "$GITHUB_STEP_SUMMARY"; }

# fail ends the step: nothing is proven.
fail() {
  printf '::error title=tailsuite::%s\n' "$1"
  page "## tailsuite: couldn't run" "" "$1" ""
  exit 3
}

: "${GITHUB_STEP_SUMMARY:?}" "${GITHUB_WORKSPACE:?}" "${RUNNER_TEMP:?}"
home="$RUNNER_TEMP/tailsuite-action"

# enter_project goes to the project's real folder. PWD then holds its path.
enter_project() {
  case "${TAILSUITE_PROJECT:-}" in
    "") fail "The Action's project input is empty. Use . for the top of the repository." ;;
    /*) fail "The Action's project input must be a folder in the repository, not an absolute path." ;;
    *[[:cntrl:]]*) fail "The Action's project input has a character that can't be printed." ;;
  esac
  cd -P -- "$GITHUB_WORKSPACE" || fail "The workspace isn't there."
  local workspace=$PWD
  cd -P -- "$workspace/$TAILSUITE_PROJECT" 2>/dev/null || fail "There's no folder where the Action's project input says."
  case "$PWD/" in
    "$workspace/"*) ;;
    *) fail "The project's folder leads out of the repository." ;;
  esac
}

# refuse_state refuses a .tailsuite that the repository brought. tailsuite
# writes there, and reads the lab that's up from it.
refuse_state() {
  if [ -e .tailsuite ] || [ -L .tailsuite ]; then
    fail "The project's folder already has a .tailsuite, which only tailsuite may write. Remove it from the repository."
  fi
}

# git only reads, and never fetches. A folder that looks like a repository of
# its own isn't taken for one: whoever wrote it would choose what every commit
# holds.
git() {
  GIT_NO_LAZY_FETCH=1 GIT_ALLOW_PROTOCOL=none GIT_TERMINAL_PROMPT=0 GIT_NO_REPLACE_OBJECTS=1 \
    command git -c safe.bareRepository=explicit -c core.fsmonitor=false "$@"
}

# read_base sets base to the commit the pull request would merge into: the
# first parent of the merge commit that GitHub made and this job checked out.
base=""
read_base() {
  local head commit line
  head=$(git rev-parse --verify --quiet 'HEAD^{commit}') || fail "The project isn't in a git checkout. Run actions/checkout first."
  if [ -z "${GITHUB_SHA:-}" ] || [ "$head" != "$GITHUB_SHA" ]; then
    fail "The checkout isn't this pull request's merge commit. Run actions/checkout without a ref."
  fi
  commit=$(git cat-file commit "$head") || fail "The merge commit can't be read."
  local parents=()
  while IFS= read -r line; do
    [ -n "$line" ] || break
    case "$line" in "parent "*) parents+=("${line#parent }") ;; esac
  done <<< "$commit"
  [ "${#parents[@]}" -eq 2 ] || fail "The commit checked out isn't a merge into the base, so there's nothing to compare with."
  base=${parents[0]}
  [[ "$base" =~ ^[0-9a-f]{40,64}$ ]] || fail "The merge commit can't be read."
  git cat-file -e "${base}^{commit}" 2>/dev/null || fail "The checkout doesn't have the base commit. Set fetch-depth: 2 on actions/checkout."
}

# base_has_project says whether the base has either of the two files that make
# a project. With only one, tailsuite says what's missing. Anything unclear
# counts as having one, so that tailsuite looks.
base_has_project() {
  local prefix files found none
  prefix=$(git rev-parse --show-prefix) || fail "The project's folder can't be read from git."
  case "$prefix" in *[[:cntrl:]]*) fail "The project's folder has a character in its name that can't be printed." ;; esac
  files=$(git ls-tree --name-only "$base" -- lab.yaml policy.hujson) || fail "The base commit can't be read."
  # Through a symlink that the base has, too.
  found=$(printf '%s\n' "$base:${prefix}lab.yaml" "$base:${prefix}policy.hujson" | git cat-file --batch-check --follow-symlinks) \
    || fail "The base commit can't be read."
  none=$(printf '%s missing\n' "$base:${prefix}lab.yaml" "$base:${prefix}policy.hujson")
  [ -n "$files" ] || [ "$found" != "$none" ]
}

# tailsuite runs the release that was installed, and sets code to its exit.
# The runner acts on no command in what it prints, on either stream, until it
# sees a token nobody could guess.
code=0
tailsuite() {
  local token
  token=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
  [[ "$token" =~ ^[0-9a-f]{32}$ ]] || fail "There's no random number to be had."
  [ -x "$home/bin/tailsuite" ] || fail "tailsuite isn't installed."
  printf '::stop-commands::%s\n' "$token"
  code=0
  env -u GITHUB_ENV -u GITHUB_PATH -u GITHUB_OUTPUT -u GITHUB_STATE -u GITHUB_STEP_SUMMARY \
    "$home/bin/tailsuite" "$@" < /dev/null 2>&1 || code=$?
  # On a line of its own, whatever came before it.
  printf '\n::%s::\n' "$token"
}

case "${1:-}" in
  check)
    [ "${GITHUB_EVENT_NAME:-}" = pull_request ] || fail "The Action runs on the pull_request event only."
    [ "${RUNNER_OS:-}" = Linux ] || fail "The Action needs a Linux runner."
    enter_project
    refuse_state
    read_base
    ;;
  test)
    enter_project
    refuse_state
    rm -f -- "$home/test.md"
    tailsuite test --dir "$PWD" --engine headscale --markdown "$home/test.md"
    case "$code" in
      0 | 1 | 2) ;;
      *) fail "tailsuite couldn't run the tests, so nothing is proven. The reason is in this step's log." ;;
    esac
    [ -s "$home/test.md" ] || fail "tailsuite left no results, so nothing is proven. This step's log may say why."
    cat -- "$home/test.md" >> "$GITHUB_STEP_SUMMARY"
    case "$code" in
      1) echo "::error title=tailsuite::A test failed. The job's summary says which." ;;
      2) echo "::error title=tailsuite::The run proved too little to pass. The job's summary says why." ;;
    esac
    exit "$code"
    ;;
  diff)
    enter_project
    read_base
    if ! base_has_project; then
      page "## tailsuite: nothing to compare with" "" \
        "The base has no tailsuite project in this folder, so there's nothing to compare with. The results above cover this version." ""
      exit 0
    fi
    rm -f -- "$home/diff.md"
    tailsuite diff --dir "$PWD" --base "$base" --engine headscale --markdown "$home/diff.md"
    if [ "$code" -ne 0 ] || [ ! -s "$home/diff.md" ]; then
      fail "tailsuite couldn't compare this version with the base, so nothing says which paths it opens. The reason is in this step's log."
    fi
    cat -- "$home/diff.md" >> "$GITHUB_STEP_SUMMARY"
    ;;
  *)
    echo "usage: run.sh check | test | diff" >&2
    exit 2
    ;;
esac
