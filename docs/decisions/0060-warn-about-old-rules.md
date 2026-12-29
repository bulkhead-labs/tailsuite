# 0060: Tell an agent when its checkout has old rules

Status: **accepted** (2026-12-29). Settles #192.

## Context

An agent reads its rules from its checkout, and nothing told it when they were
old. The agent that finished #141 worked 290 commits behind `main`. Its
`CLAUDE.md` was from before [0037](0037-standing-merge-approval.md), so it
planned an approving review for every pull request. That old rule was the
stricter one. The next one may not be.

## Decision

**`main`'s rules win over an old checkout's**
([process](../process.md#which-rules-apply)), and a script says when they
differ: `scripts/check-rules.sh`.

- **It fetches `main` on every run**, and says "out of date" only for a rule file
  where both are true:
  - `main` changed it since the commit where the checkout's branch left `main`,
    so a branch's own edits don't count;
  - the file on disk differs from `main`'s, so a change the checkout has by
    another route doesn't count.
- **It names every other rule file that differs from `main`'s too**, whatever the
  result, and says that it's the checkout's own edit or an old copy. It can't
  tell which: after a `git reset --soft origin/main`, or a merge that kept the
  old side, `main`'s change is in the branch's history and the old file is on
  disk. These don't change the result, or every branch that edits a rule would be
  "out of date".
- **It compares the files themselves**, not what the checkout's index says about
  them. The index can hide an untracked file, or one that git was told to take as
  unchanged.
- **It says "current" only after a fetch that worked and a comparison that
  worked.** Everything else is "not confirmed", with the reason, or "out of
  date" when the last fetched copy already shows it.
- **It asks only GitHub's `bulkhead-labs/tailsuite`.** A fork's `main`, or the
  one in a local copy, can be old too, so any other origin is "not confirmed". An
  `https://` or `ssh://` URL must have GitHub's own host. In the
  `git@host:path` form, a host whose name starts with `github` is trusted to be
  an SSH alias for it.
- **It changes `refs/remotes/origin/main` and nothing else** in the repository,
  besides adding objects. It calls no credential helper and never prompts. An
  SSH origin uses its key.
- **A fetch has 10 seconds**, and one more try if it fails sooner. Sessions that
  start together race for the same ref, and the losers fail.
- **Names from git are cut down to letters, digits and `._/@+-`**, with `?` for
  the rest. Agents read this output as instructions, so a branch or a file must
  not be able to add a line to it or put a command in it.

**A `SessionStart` hook in `.claude/settings.json` runs it**, for every way a
session can start. The hook always exits 0, since Claude Code drops the output of
one that fails. A missing or broken script gives a line that says so.

**There is always a line, so silence means that it didn't run.** `CLAUDE.md`
tells agents to run it themselves then. That covers other tools, a session
started in a subdirectory, and a hook that timed out.

**The hook is code that runs before anyone types**, with the session's own
access, and `claude -p` doesn't ask first. So a change to
`.claude/settings.json` or to the script is reviewed as code. A fork's branch
could always add such a hook, which is why no session starts in a fork's
worktree (the `delegate` skill).

## Evidence (2026-12-29)

git 2.47.3 and Claude Code 2.1.357, in throwaway repositories:

- **Without the second try**, 175 of 200 checks failed to fetch, in 25 rounds of
  eight worktrees at once. With it, none did.
- **`git diff` rewrites the index when only a file's time changed**, even with
  `GIT_OPTIONAL_LOCKS=0`. So the script compares through a temporary index of its
  own.
- **An old checkout after `git reset --soft origin/main`** had five old rule files
  on disk, and a first version said "current" without naming them. It did the
  same for a deleted skill that was still on disk.
- **Text from a hook that exits 0 reached the agent.** Text from one that exits 1,
  or times out, didn't. A session started in a subdirectory didn't run the hook.
- **GitHub answers for this repository without credentials.**

`scripts/check_rules_test.go` holds the cases, on a made-up GitHub: each way a
checkout and `main` can differ, each failure, and what it may write.

## Alternatives

- **Updating the checkout.** It could lose someone's work, or change files under
  a running session.
- **Blocking the session or the merge.** `SessionStart` can't block, and a
  blocked session couldn't fix its own checkout.
- **`go run`.** It compiles first, at every session start, and needs the
  toolchain.
- **Keeping a result for a while.** It could say "current" after `main` moved.

## Given up

- **An agent can read the warning and carry on.** The next five finished
  workloads show whether it helps (#192).
- **"Current" doesn't prove that the files on disk are `main`'s.** They can be old
  copies when it names some, and the agent has to look. With none named, they're
  the same as `main`'s, except for the files in the next item.
- **It doesn't name personal or ignored files:** `.claude/settings.local.json`,
  `.claude/worktrees/`, and files that aren't on `main` and that a `.gitignore` in
  the repository covers.
- **"Out of date" can name too much**, for example a file that a branch took from
  `main` and then edited again.
- **An old checkout runs its old script**, with that version's idea of what to
  compare.
- **A clone made without folder listings (`--filter=tree:0`) is "not confirmed"
  whenever the ones it needs are missing**, such as after `main` moved. Comparing
  would make git fetch them, without a time limit. A clone without file contents
  works, since the comparison doesn't need them.
- **It speaks for the folder and the moment it names.** A session that moves to
  another worktree, or a desktop session whose hook runs in the main checkout,
  has to run it again. So does one that wants to know if `main` moved since.
- **A skill that changed on `main` may already be loaded** in its old version.
  The message says to read `main`'s.
- **Every session start waits for the network**, up to about 20 seconds when
  GitHub doesn't answer.
- **Without a `timeout` command, as on a plain macOS, it can't confirm
  anything**, and says so. GNU coreutils has one.
- **Decision records aren't compared.** The rules link to them.
- **Checkouts from before this don't have the hook.** They need updating once.
