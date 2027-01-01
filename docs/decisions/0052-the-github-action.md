# 0052: The GitHub Action: the tests and the diff on a pull request

Status: **accepted** (2026-12-27). Built in #143. Amended by
[0053](0053-the-baseline-pack.md): the page counts the baseline checks, and a
profile can make their findings fail the job. Amends:

- [0030](0030-the-cli.md): `test` and `diff` have `--markdown <file>`, and a
  value from the project is kept to one printable line in the terminal;
- [0045](0045-release-pipeline.md): a release has 39 files, the preflight
  checks `action/version`, and the install script knows
  `TAILSUITE_COSIGN=pinned`;
- [0046](0046-journey-suite-and-ci-triggers.md): `journey.yml` has a fourth
  job, and `scripts/journey.sh` has `--action`;
- [0051](0051-the-diff.md): what CI does when `diff` couldn't run, and which
  repository git reads the base from.

**Not usable yet.** The Action installs v0.2.1, which doesn't exist until the
maintainer releases it. Until then it fails at its first step, and nothing
offers a workflow file to copy.

**Since 2026-12-29:** v0.2.1 is released, and the Action installs it. What has
run from that release, and what hasn't, is under [Given up](#given-up).

## Context

- **M2 is done when** someone can add tailsuite to their repository's CI, open
  a pull request that widens the policy, and see the paths it opens before
  they merge.
- **The Action runs in other people's CI, on pull requests that anyone may
  open.** Everything in the project is then the author's: file names, test
  names, comments, the policy, `lab.yaml`.
- **v0.1.0 has no `diff`**, and only the maintainer makes releases
  ([0013](0013-ci-trust-model.md)).

## Decision

A composite Action in `action/`, with three steps: install, test, diff. It
needs `contents: read`, no secrets and no other Action, and its lab always runs
on headscale. The results go on the job's page.

### What a green check proves

**It's evidence for a reviewer, not a barrier against the author.** On
`pull_request`, GitHub runs the workflow file from the pull request's own merge
commit. The author can edit that file, weaken a test, or stop declaring a port,
and nothing in this repository can prevent it. The README says so, and advises:

- reading changes to `.github/` and to the project as code, with CODEOWNERS;
- an organization ruleset that requires a workflow from another repository,
  where the plan has that.

What an author can reach is bounded all the same: no secrets, a token that
only reads, and a GitHub-hosted runner that's thrown away. The Action refuses
every event but `pull_request`, so `pull_request_target` never gives it more.

### When the workflow file is untouched

| What a pull request might try | What stops it |
|---|---|
| A branch, title or path that the shell runs | No `${{ }}` in any `run:`. The scripts use the event's name and commit, and read no other text from it. The `project` input is a quoted variable |
| Workflow commands in tailsuite's output: `::add-mask::laptop` would blank the name on the page too | The runner's commands are stopped while tailsuite prints, on both streams. The token that resumes them is 128 random bits, new for each step |
| Writes to the runner's files (`GITHUB_ENV` and the like) | The scripts write only the summary, and tailsuite runs without those variables |
| Markup on the page | Only fixed words and numbers are Markdown. The rest is in a `<pre>`, with `& < > " '` escaped |
| A test name that holds a line break and then `None of the 9 paths…`, or characters that turn text around | Each value is one printable line: `\n`, `\u{202e}`. The terminal has the same rule |
| Padding, so that GitHub drops a page over 1 MiB | A line is cut at 2,000 characters and the page at 256 KiB, and both say so. The counts and the paths that open come first |
| A profile that names the Tailscale engine | `--engine headscale` |
| **A project folder, or one above it, that becomes a symlink**: to where the project was moved, so that there seems to be nothing to compare with, or to a looser project, so that nothing seems to open | Refused, wherever the link leads, and so is a link that the base has already. The base is read at the path that `project` names |
| A project folder that becomes a submodule | Refused: the folder must be in the commit checked out, and in its repository |
| "Nothing to compare with", when the base has something | Said only when the base has real folders down to a place where the project, or both of its files, are missing. If the base has a symlink, a submodule or a file on the way, `diff` looks: it follows the base's own symlink, and fails on what it can't read |
| A `.tailsuite` in the repository, which holds lab state | Refused, links included |
| A false base, so that nothing seems to open | The checkout must be `GITHUB_SHA`, with exactly two parents. The base commit is the first |
| **A project folder that is a git repository in disguise**, with a `HEAD`, `config` and `objects` of its own. git takes one for a bare repository, so its author would choose what is read as the base | `safe.bareRepository=explicit`, in the scripts and in `tailsuite diff` itself |
| A swapped download | It's verified before anything in it runs. There's no fallback |

### What it installs

- **`action/version` names one release.** There's no version input: a bot that
  updates the pinned commit would leave the input behind. A pull request to
  this repository changes it, and it's reviewed like any other.
- **The install script is the one in [0045](0045-release-pipeline.md)**, from
  the same commit as the Action, stamped with that version. So there's one
  verifier, and no script is downloaded. It pins the exact identity:
  `release.yml@refs/tags/vX.Y.Z`, repository, ref and trigger.
- **With `TAILSUITE_COSIGN=pinned` it trusts no `cosign` that's on the
  runner**, and downloads v3.1.6 by its SHA-256.

### What fails the job

| | Job |
|---|---|
| `test` exits 1, 2 or 3 | fails ([0015](0015-test-file-labels-profiles.md)). A baseline check's finding makes it exit 1 only when `lab.yaml`'s default profile says `findings: fail` ([0053](0053-the-baseline-pack.md)) |
| `diff` exits 0, whatever opened | passes |
| `diff` exits 3 | **fails**. "Couldn't compare" must never look like "nothing opened" ([0001](0001-truth-over-mocks.md)) |
| The base has neither `lab.yaml` nor `policy.hujson` in that folder | passes, and the page says there's nothing to compare with, and names the base commit |

- **The diff runs after a failed test too.** A change that opens a path often
  fails a deny test, and that's when it matters.
- **When something couldn't run, the page has a fixed sentence** that points to
  the job's log, and never the error's own text.

**Amended by [0074](0074-every-ssh-login.md):** the page also names the SSH logins that
open or close, and its title counts those that open. When a diff's page is cut, both
titles and what opens stay first, and it says where lines are missing.

### The base

It's the first parent of GitHub's merge commit: exactly what the pull request
would merge into. `pull_request.base.sha` can be older. The workflow checks out
with `fetch-depth: 2`, which brings it, so the Action fetches nothing. A
shallower checkout fails, and names the setting.

**In that commit, the project is the folder that `project` names**, never one
that the pull request's own files lead to:

- `project` is a path of real folders from the top of the repository, which is
  checked out at the top of the workspace. `./net/` is `net`. A `..` is
  refused.
- **A symlink on that path is refused even when the base has it too.** To
  follow one safely, the Action would have to prove that both sides lead to
  the same folder. Naming the real folder is simpler.
- **A pull request that replaces the base's symlink with a folder is still
  compared**, with what the base's symlink leads to.

**The page is about the base commit that it names.** Every job that passes has
one on its page, also when that commit has no project to compare with. A
comparison that couldn't run names none, and fails the job. GitHub doesn't run
the workflow again when the base branch moves on, or when the author points
the pull request at another base branch. After either, a green check is about
the old base. Run it again with a new push before you rely on it.

### The workflow file users copy

`tailsuite-pr.yml` is a release asset, made from `action/tailsuite-pr.yml.in`
with the tag and its commit, and signed as `install.sh` is. A file in the
README would name a commit that can't be known before the tag, or go stale. As
an asset it can't exist before a release that works with it.

- **The commit pins everything**: the Action's scripts, the version they
  install, and through it the images.
- **`release-preflight.sh` refuses a tag that isn't what `action/version`
  says**, before anything is published. `release-verify.sh` renders the file
  again and compares.
- **`timeout-minutes: 30`** is in the user's file, because a composite step
  can't have a limit, and a large lab may need more. A job that reaches it is
  cancelled, never passed (#152).

No permission, trigger, environment or secret of `release.yml` changed.

## Evidence

All from 2026-12-27, on synthetic projects.

- **On GitHub, a real pull request.**
  [#162](https://github.com/bulkhead-labs/tailsuite/pull/162) gives a laptop
  the database, in a small repository tree of its own. Its
  [job's page](https://github.com/bulkhead-labs/tailsuite/actions/runs/52188878442)
  names the path, `OPENS   laptop -> db on TCP 5432 (admin port: Postgres)`,
  and the job fails, because the deny test does. The Action's files ran as they
  are, except the install script: a stand-in copied a snapshot. It was closed
  unmerged.
- **The same pull request, made hostile.** Its second commit puts markup, line
  breaks, workflow commands and shell text in test names, a comment and a file
  name, and asks for the Tailscale engine. The
  [page](https://github.com/bulkhead-labs/tailsuite/actions/runs/52189271996)
  shows the names as text on one line each, names the same path, and says
  headscale ran. The runner acted on none of the commands.
- **In CI, from now on.** `journey.yml`'s `GitHub Action` job runs the steps
  that `action.yml` declares on three such pull requests, with real labs and a
  snapshot. It also runs the real install step on v0.1.0, with the pinned
  cosign.
- **GitHub's own renderer.** A page made of the unit tests' hostile text went
  through `gh api markdown`, and came back with no link and no image. The same
  text unescaped gave 92 and 46.
- **Planted faults**, each caught by a test: no escaping, no one-line rule, no
  `::stop-commands::`, a cosign from `PATH`, the base read from `HEAD`, a
  `diff` that exits 3 and passes, and `safe.bareRepository` left out of the
  scripts and of `tailsuite diff`. The first version of the test for the
  scripts missed that last one, and was made a real attack.
- **A project folder that is a repository in disguise** was taken for one by
  git 2.47.3 before the fix, in the scripts and in `tailsuite diff`.
- **A symlink in the project's path** did choose the base's folder before the
  fix: the independent review of #163 moved a project and left a link, and saw
  "nothing to compare with" on a passing job. A base with a submodule in that
  place had the same false sentence. Each case in the table is a test on a
  synthetic merge commit. Those for a symlink or a submodule in the pull
  request, and for a submodule in the base, failed on the scripts as they were.

## Alternatives

- **A version input.** See above.
- **The container image.** It has no git, and it would need the runner's
  Docker socket.
- **Render the page with `jq` or in the shell.** Escaping is easy to get wrong
  there, and hard to test.
- **A comment on the pull request.** It needs a token that writes. A later
  opt-in, perhaps.
- **`actions/checkout` inside the Action.** Then the Action would depend on
  another, and check out a second time.
- **An example in the README after each release.** It goes stale.

## Given up

- **Install and diff haven't run together from a release.** They can't before
  v0.2.1. The `published` job runs the whole Action on that release, with
  nothing replaced, and the synthetic pull request is repeated with the
  released `tailsuite-pr.yml` before M2 closes.

  **Since 2026-12-29 they have**, in two places:

  - **In the release's
    [`published` job](https://github.com/bulkhead-labs/tailsuite/actions/runs/52551391099/job/162600486287).**
    Three tests installed v0.2.1 with the Action's own install step, then ran
    its test and diff on real labs, with none of the Action's files replaced. The
    test harness stood in for GitHub's runner, so the job didn't use
    `tailsuite-pr.yml`, `actions/checkout` or GitHub's download of the Action.
  - **On [a synthetic pull request](https://github.com/bulkhead-labs/tailsuite/pull/203)**,
    with the released `tailsuite-pr.yml`, byte for byte.
    [The job](https://github.com/bulkhead-labs/tailsuite/actions/runs/52561632157/job/162630085342)
    installed v0.2.1, and its log names the path,
    `OPENS   laptop -> db on TCP 5432 (admin port: Postgres)`. It failed, because
    the deny test does. The API doesn't return a job's page, so the page's text
    was read from a second job, which ran a copy of the file with a step that
    prints it. The branch wasn't from a fork. It was closed unmerged.
- **The comparison doesn't say who can ping what**, and sees a UDP path only
  where `lab.yaml` declares the port over UDP ([0051](0051-the-diff.md)).
- **The Action's own lab tests send no UDP and no ping.** Their projects are
  the `startup` template, which has neither. What `test` and `diff` do with
  them is proven in [0049](0049-udp-and-icmp-probes.md) and 0051.
- **Not yet run from a fork.** Nothing in it depends on where the branch lives,
  but only a real one proves that.
- **A pull request that repairs a base tailsuite can't load stays red**, on the
  diff.
- **No merge queue, macOS or self-hosted support**, and no input for a profile.
- **A git older than 2.38 doesn't know `safe.bareRepository`**, and ignores it.
  GitHub's runners have a newer one.
- **Characters that print but can't be seen**, such as a Hangul filler, are
  shown as they are.
