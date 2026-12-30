# Contributing

Thanks for looking. tailsuite is early in its first milestone, so the most
useful thing right now is a view on the
[open design questions](https://github.com/bulkhead-labs/tailsuite/issues?q=is%3Aopen+label%3Atype%3Adesign).

## How work flows

[docs/process.md](docs/process.md) has the whole flow. In short:

1. Every change starts from an issue. Open one if it doesn't exist.
2. Open your pull request **as a draft**, with `Closes #n`, and fill in the
   template's checklist.
3. Mark it ready when the checklist is done. The heavier test tiers will
   run then, once they exist (#13).
4. Maintainers merge with a merge commit, so every commit on your branch
   reaches `main`. Write each one to be read, and sign it off, merges
   included (`git merge --signoff`; a plain `git merge` or `git pull`, and
   GitHub's web conflict editor, leave a merge unsigned). Each commit's
   author and committer address must be a GitHub `noreply` address or the
   one you sign off with.

## Sign your commits off (DCO)

Every commit must carry a `Signed-off-by` line, certifying the
[Developer Certificate of Origin](https://developercertificate.org/): you
wrote the change, or have the right to submit it under the project's
licence.

```
git commit -s -m "Add the TCP probe"
```

CI checks every commit in a pull request, branch merge commits included.
A commit without a valid `Signed-off-by: Name <email>` trailer in its
final trailer block fails the `DCO sign-off` check; fix it with
`git commit --amend -s`, or a rebase with sign-off, and push. GitHub's
merge commit when a PR merges is the only exemption.

There is no CLA. Contributions are under the project's
[Apache-2.0](LICENSE) licence.

## Development environment

The repo has a Nix flake:

- `nix develop` gives the toolchain CI uses: Go, golangci-lint, OpenTofu,
  goreleaser, the Docker CLI and the rest.
- `nix build` builds the binary into `result/bin/tailsuite`.

Plain `go build ./...` and `go test ./...` work without Nix, with Go 1.27
or later. CI runs both ways on every push to a pull request
([`.github/workflows/ci.yml`](.github/workflows/ci.yml)). Before you push,
in the dev shell:

```
go mod tidy -diff && golangci-lint run && CGO_ENABLED=1 go test -race ./...
scripts/vet-tags.sh
```

`scripts/vet-tags.sh` vets the code under every build tag, without running
the tagged tests. A new tag fails it until you add the tag there.

The race detector needs cgo, which the dev shell turns off for static
builds. When `go.sum` changes, update `vendorHash` in `flake.nix` to the
hash `nix build` reports.

`go build` alone gives a binary without the node agent, which can't start
a lab. `go generate ./... && go build ./cmd/tailsuite` embeds it, as
`nix build` does ([0027](docs/decisions/0027-embedded-agent.md)).

Tests that need Docker sit behind the `integration` build tag. They create
containers and networks named `tailsuite-<run>-…` on internal networks,
and remove them. The agent's tests also build it for Linux with your Go. Some
tests list every lab on the Docker engine, so run one package at a time (`-p 1`):

```
go test -p 1 -tags integration ./...
```

## Never commit

- Real tailnet data: policies, device names, IPs, keys, user names. Sample
  configs must be synthetic.
- Secrets of any kind.

## Security issues

Not in public issues. See [SECURITY.md](SECURITY.md).
