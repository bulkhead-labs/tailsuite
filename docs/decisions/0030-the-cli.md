# 0030: The CLI, and how its commands share a lab

Status: **accepted** (2026-10-26); amended by [0033](0033-up-start-and-stop-options.md) and [0032](0032-the-opentofu-module.md) (`init` writes `tofu/tailsuite.tf`; `upgrade tofu` is built), and by [0038](0038-page-runs.md) (`up` can also run the suite, in its own process). Amended by [0043](0043-tailscale-engine-and-cleanup.md): both engines are built, a `test` attaching to a Tailscale lab is read-only and refuses a changed policy by its recorded hash and marker, and `down --run` cannot delete a leaked Tailscale tailnet (the nightly cleanup job does). Amended by [0044](0044-tofu-export-and-roundtrip.md): `export tofu` is built, with its source/destination flags, overwrite rules and output. Amended by [0048](0048-matrix-run.md): `test` also runs the matrix, and `StillHolds` is asked twice. Amended by [0051](0051-the-diff.md): `diff` compares the project with a git commit, on two labs of its own. Amended by [0052](0052-the-github-action.md): `test` and `diff` have `--markdown`, and a project's words stay on one printable line. Updated 2026-12-27 (#139): `init` has a second template, `wide-open`. Settles #12. Amends
[0019](0019-docker-sandbox.md) and [0020](0020-node-agent.md): the lab
outlives `test`, not `up`, which holds it until Ctrl-C. Names the commands
[0014](0014-tailnet-model-and-project-layout.md) and
[0015](0015-test-file-labels-profiles.md) left to it.

## Context

- **`up` and `test` are separate processes.** 0019 and 0020 had the lab
  outlive both ([0019](0019-docker-sandbox.md),
  [0020](0020-node-agent.md)); the maintainer chose instead that `up`
  holds it, and Ctrl-C tears it down (2026-10-26, on this PR). The user
  journey runs `up` headless in the background, then `test`; a user
  keeps `up` open for the UI and runs `test` in another terminal.
- **The engine and the runner live in one process.** `runner.Execute`
  needs an `engine.Lab` and the sandbox, and until now only `Start` made
  either.
- **Teardown already needs no state** ([0019](0019-docker-sandbox.md)):
  everything carries its run's ID, and `TeardownRun` removes a run from
  the ID alone.
- **The UI is #11.** #12 listed `up`'s browser, redirect-file and link
  behaviour; they move to #11 with the UI they open.

## Decision

### The commands

- **`tailsuite init [--template <name>] [--nix] [dir]`** writes a
  template embedded in the binary (`internal/templates`): `policy.hujson`,
  `lab.yaml` with its profiles, `tests/`, `tofu/tailnet.auto.tfvars` and a
  `.gitignore` for `.tailsuite/`. `tofu/tailsuite.tf` arrives with #9.
  - There are two (2026-12-27, #139): **`startup`**, the default, and
    **`wide-open`**, a team that never changed the policy a new tailnet
    starts with. They have the same devices, tags, users and ports, so
    their results compare path by path.
  - `wide-open` writes allow-all as one grant, `*` to `*` on `*`.
    Tailscale's [grant examples](https://tailscale.com/docs/reference/examples/grants)
    give that as the default policy (read 2026-12-27). A policy with no
    rules section also allows everything, but a reader wouldn't see it.
  - It has no `ssh` section, though the documented default ACL policy has
    one: the lab can't prove SSH until M3
    ([#59](https://github.com/bulkhead-labs/tailsuite/issues/59)).
  - Both its tests pass, so a failed test isn't the first thing a user
    sees. A deny test can only fail there, so one ships commented out, as
    the user's next step.
  - It writes nothing if any of its files is already there, except
    `.gitignore`: an existing one, as in a new repository, gets the lines
    it lacks.
  - `--nix` adds a `flake.nix` whose dev shell has this release of
    tailsuite, by its tag, and OpenTofu from the nixpkgs tailsuite's own
    flake locks; `nix develop` writes the lock file that pins both. A
    build that isn't a release (`vX.Y.Z`) has no tag to pin, so `--nix`
    refuses it. The release pipeline (#2) must stamp the version as
    `vX.Y.Z`; tailsuite's own flake stamps `0.0.0-<rev>`, so a Nix build
    is refused too.
- **`tailsuite up [--profile] [--engine]`** starts the lab on the
  profile's engine with the embedded node agent for the Docker host's
  architecture (`agentbin.For(sandbox.Arch())`,
  [0027](0027-embedded-agent.md)), and **holds it in the foreground until
  Ctrl-C (or SIGTERM), which tears it down** (the maintainer's choice,
  2026-10-26). SIGHUP, as when its terminal closes, does the same. From
  #11 it serves the UI meanwhile.
  - A teardown that fails keeps the state file, for `down`, and exits 3.
  - A `down` from another terminal ends the lab; `up` notices within
    seconds and exits. Its state is removed only if it still names its
    own run, so it never removes a later `up`'s.
  - A build without the agent is refused before Docker is touched, with
    `agentbin.ErrNotEmbedded`'s message.
  - If the lab fails to start and its teardown fails too, the state file
    stays, so `down` can remove what's left.
  - A project whose lab is already up is refused, and so is a state file
    from another folder, with what to do.
  - `test`, in another terminal, uses the lab while `up` holds it. CI
    (#13) runs `up` in the background and stops it with a signal.
- **`tailsuite test`** takes `--profile`, `--engine`, `--only`, `--skip`,
  `--run` and `--strict` (0015), and `--json` and `--junit <file>` for the
  outputs #8 built. It exits with 0015's codes.
- **`tailsuite down [--run <id>]`** tears the project's lab down, or any
  run by its ID: for a lab whose `up` was killed outright (SIGKILL, a
  crash), which couldn't tear down. With no lab up, it lists the runs the Docker Engine still
  has, so one left by a crash can be found. On the Tailscale engine it
  removes what Docker still has, but cannot delete a leaked throwaway
  tailnet: its credentials never touch disk, so the nightly cleanup job
  deletes it (0043).
- **`tailsuite capabilities [--json]`** prints each built engine's rows of
  0016's matrix.
- **`tailsuite export tofu [--dir <source>] [--force] [<dest>]`** writes
  `tofu/tailsuite.tf` (this release's shipped module) and
  `tofu/tailnet.auto.tfvars` (the declared model's tagged devices, sorted)
  from the source project, `<dest>` defaulting to the source and needing
  to exist already. It refuses existing files unless `--force` (which
  replaces only those two) and any other `tofu/` entry; it validates the
  files in a temporary directory with `CheckProject` before moving them
  into place. Exit 3 on any refusal, else 0 printing the files and the
  device/tagged counts ([0044](0044-tofu-export-and-roundtrip.md)).
- **Named, not built:**
  - **`tailsuite export tests`** (#78) copies the tests that fit Tailscale's
    format into the policy's `tests` and `sshTests`, showing the diff
    first (0015). It writes tailsuite's tests into a file production
    reads, as `export tofu` writes `tofu/`.
  - **`tailsuite upgrade tofu`** replaces `tofu/tailsuite.tf` with this
    release's copy and leaves the values alone (0014; #9 builds it).

### How `up`, `test` and `down` share a lab

- **`up` writes `.tailsuite/lab.json`** (mode 0600) before the lab
  starts, so a crash while it starts still leaves the run ID for `down`.
  It records what the lab was built from:
  - the run ID and the project's absolute path;
  - the engine;
  - the build: tailsuite's version, the images, and the SHA-256 of the
    node agent;
  - the plan: every device's name, user, tags and pinned address.

  The lab itself is found by its labels.

  **Amended by [0067](0067-ssh-logins.md):**
  the plan also has each device's SSH server, when the lab runs one. A node
  joins with its server or without, so `test` refuses a lab whose devices
  had another `ssh:`, as it does for a changed tag.
- **`test` reopens that lab only if it's still what this project and
  this build would start.** Otherwise it's exit 3, with what to run
  (`down`, then `up`):
  - a state from another folder (a copied project);
  - another engine;
  - a changed device. A node keeps the user and tags it joined with, and
    re-applying the policy doesn't change them, so a lab built from the
    old plan would prove the old identities;
  - another build: the images and the agent would differ from what the
    results name.

  `docker.Attach` then finds the run's nodes and networks, and the
  engine's `Attach` checks that the control plane is healthy and reads
  each node's tailnet addresses.
- **It applies the current policy first**, with a fresh readiness
  marker, and waits for every node to hold it (0016). The policy may have
  changed since `up`, and a result read off the old one would be false.
  On the Tailscale engine it is read-only instead: no credentials are on
  disk, so it compares the lowered policy's recorded hash, refuses a
  change with exit 3 and down/up instructions, and checks `StillHolds` by
  the recorded marker (0043).
- **After the probes, every node must still hold that marker**
  (`StillHolds`). If another process applied a policy meanwhile, as a
  second `test` would, every PASS and FAIL becomes UNKNOWN: they weren't
  read under this run's policy (0001). **Amended by 0048:** it's asked
  after the tests, and again after the matrix, where it takes back only
  the matrix's cells.

  **Amended by [0053](0053-the-baseline-pack.md) and [0074](0074-every-ssh-login.md):**
  and before and after the baseline checks, and after the SSH logins, where it takes
  back only theirs.

- **With no lab up, `test` starts one of its own** and tears it down
  however the run ends. A state file whose run is gone is removed, and
  said.
- **Every problem with the project, the flags or the selection is exit 3,
  before any lab is touched.** So is a lab that won't start, attach or
  become ready; an interrupt (Ctrl-C), whose cut-short probes prove
  nothing; and results that couldn't be written to stdout or `--junit`,
  since nobody saw them. A failed `--junit` is written first, so the
  printed results carry the same exit, 3.
- **On its own lab, a teardown that fails after the run** keeps the
  results, which the lab proved, and says how to remove what's left
  (`down --run`; on Tailscale, the nightly cleanup job after its minimum
  age, since `down` can't delete a leaked tailnet, 0043).
- **The last run's JSON goes to `.tailsuite/results.json`**, for the UI
  (#11). Failing to save it is a warning; it loses no result.
- **Both engines are built** ([0043](0043-tailscale-engine-and-cleanup.md)):
  `headscale` (the default) and `tailscale`; `--engine` overrides a
  profile's engine, and an unknown engine is exit 3 naming both. A lab
  started with `--engine tailscale` still serves the UI and page runs on
  that engine (0043).

## Why

- **One process owns a lab only while it runs.** A state file with just
  the run ID keeps `up`'s lab reachable from `test` and `down`, and the
  labels stay the truth about what exists.
- **Re-applying on every `test` is cheap** (seconds on headscale) and
  rules out testing a policy the user already changed.
- **`test` on its own works in CI** with no `up` before it.

## Evidence (checked 2026-10-26)

- `cmd/tailsuite/integration_test.go` on a real headscale lab, 40
  seconds on the maintainer's VM:
  - `test` with no lab up, and on `up`'s lab (without starting its own),
    give the same summary;
  - `--strict` exits 2 on the template's UNKNOWN and REFUSED results;
  - a device's tags changed after `up` is exit 3;
  - a second process's apply is seen by `StillHolds`;
  - removing a grant after `up` makes its test FAIL (exit 1);
  - `down` removes the run and the state, and a state left by a gone lab
    is removed, with `test` starting its own.

## Given up

- **Two `test` runs on one lab at once** spoil each other: the one whose
  policy was replaced reports UNKNOWN, or exit 3 if the other's apply
  lands while it waits for its own. Run them one at a time. `StillHolds`
  knows a run's policy by its marker port, one of about 20,000; if two
  overlapping runs draw the same port, the later one's change goes
  unseen.
- **On a build from source, the version is `devel`** or a pseudo-version
  per commit, so two source builds with the same agent and images pass
  the build check.
- **The lab lives as long as `up`.** Closing its terminal (SIGHUP) ends
  it too; a
  lab for a long session needs `up` kept open.
- **A lab is reopened only by the project folder that started it**, and
  only by the same build. After an upgrade, or a change to a device,
  `down` and `up` again.
- **`--nix` needs a release build**, so it can't be tried from source.
