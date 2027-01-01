// Command tailsuite rebuilds a tailnet in a local lab, on real Tailscale
// clients, and proves what it allows with real traffic.
//
// The commands are in docs/architecture.md. `tailsuite up` starts the lab
// without the local UI until #11.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"

	"github.com/bulkhead-labs/tailsuite/internal/agentbin"
	"github.com/bulkhead-labs/tailsuite/internal/version"
)

// Exit codes (decision 0015). Every command but test exits 0 or
// exitCouldNotRun; test also uses 1 and 2, from the run's results.
const (
	exitOK          = 0
	exitCouldNotRun = 3
)

const usage = `tailsuite proves what your tailnet allows, with real traffic.

Usage:

  tailsuite init [--template <name>] [--nix] [dir]
                                                    write a project folder from a
                                                    template: startup (the default),
                                                    or wide-open, which allows
                                                    everything
  tailsuite up [--profile <name>] [--engine <name>] [--detach] [--clean]
               [--no-browser] [--no-redirect-file]
                                                    start the lab and the local UI;
                                                    Ctrl-C (or down, if detached)
                                                    tears it down
  tailsuite test [--profile <name>] [--engine <name>] [--only <label>]
                 [--skip <label>] [--run <regex>] [--strict] [--json]
                 [--junit <file>] [--markdown <file>]
                                                    run the suite, then every device
                                                    against every declared port,
                                                    then tailsuite's own baseline
                                                    checks, then SSH logins
  tailsuite diff --base <git ref> [--profile <name>] [--engine <name>] [--json]
                 [--markdown <file>]
                                                    which paths to declared ports, and
                                                    which SSH logins, this version opens
                                                    or closes, compared with a commit:
                                                    each is checked on a lab of its own
  tailsuite down [--run <id> | --all]                tear down the lab, a run, or every run
  tailsuite upgrade tofu [--force]                   put this release's tofu/tailsuite.tf in
                                                    place, keeping tailnet.auto.tfvars
  tailsuite export tofu [--dir <source>] [--force] [<dest>]
                                                    write tofu/ from the project's model
  tailsuite capabilities [--json]                    what each engine supports
  tailsuite version                                  print the version

up, test, diff, down and export tofu work on the project in the current folder,
or the one --dir names. test uses the lab up holds, or starts one for the
run. --run and --only leave out the check of every device against every
declared port, the table of SSH logins, and each baseline check they don't
pick. --skip source:baseline leaves out all the baseline checks. diff needs
git, and never fetches.

Exit codes: 0 fine, 1 a test failed, 2 no test proven (or unproven tests under
--strict), 3 tailsuite couldn't run. diff exits 0 whatever changed.
The check of every device against every declared port never changes the code,
and nor does the table of SSH logins. It tries every device on every other one
with ssh: true, as root, as an ordinary account and as each account that the
policy or a test gives by its plain name. diff tries them on both versions, as
the accounts that either version's policy or this version's tests name.
The baseline checks change it in two cases only:
  - --run or --only (or the profile's only:) picks baseline checks and no test.
    Then it's 0 if any check ended as a finding or clean, else 2. So findings
    exit 0 here too, unless the profile says findings: fail.
  - The profile says findings: fail. Then, in any run, a finding exits 1, also
    when it's an open path to a declared port. With no finding, an unproven
    check turns a 0 into 2 under --strict.

The plan: https://github.com/bulkhead-labs/tailsuite/blob/main/docs/plan.md
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	cmd, rest := "", args
	if len(args) > 0 {
		cmd, rest = args[0], args[1:]
	}
	switch cmd {
	case "", "help", "-h", "-help", "--help":
		return wrote(fmt.Fprint(stdout, usage))
	case "version", "--version":
		agents := "not embedded (go generate ./... builds it)"
		if a := agentbin.Embedded(); len(a) > 0 {
			agents = "linux/" + strings.Join(a, ", linux/")
		}
		return wrote(fmt.Fprintf(stdout, "tailsuite %s %s %s/%s\nnode agent: %s\n", version.String(), runtime.Version(), runtime.GOOS, runtime.GOARCH, agents))
	case "init":
		return cmdInit(rest, stdout, stderr)
	case "up":
		return cmdUp(ctx, rest, stdout, stderr)
	case "test":
		return cmdTest(ctx, rest, stdout, stderr)
	case "diff":
		return cmdDiff(ctx, rest, stdout, stderr)
	case "down":
		return cmdDown(ctx, rest, stdout, stderr)
	case "upgrade":
		return cmdUpgrade(rest, stdout, stderr)
	case "export":
		return cmdExport(rest, stdout, stderr)
	case "capabilities":
		return cmdCapabilities(rest, stdout, stderr)
	default:
		// If stderr fails too, the exit code is all that's left.
		_, _ = fmt.Fprintf(stderr, "tailsuite: unknown command %q\n\n%s", cmd, usage)
		return exitCouldNotRun
	}
}

// wrote turns a write's error into an exit code.
func wrote(_ int, err error) int {
	if err != nil {
		return exitCouldNotRun
	}
	return exitOK
}

// fail reports an error and returns exitCouldNotRun.
func fail(stderr io.Writer, err error) int {
	_, _ = fmt.Fprintf(stderr, "tailsuite: %v\n", err)
	return exitCouldNotRun
}

// flags returns a flag set that reports to stderr and never exits.
func flags(name string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet("tailsuite "+name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	return fs
}

// parse parses args, and refuses arguments a command doesn't take. -h
// prints the command's flags and exits 0.
func parse(fs *flag.FlagSet, args []string, maxArgs int) (ok bool, code int) {
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return false, exitOK
		}
		return false, exitCouldNotRun
	}
	if fs.NArg() > maxArgs {
		_, _ = fmt.Fprintf(fs.Output(), "%s: unexpected argument %q\n", fs.Name(), fs.Arg(maxArgs))
		return false, exitCouldNotRun
	}
	return true, exitOK
}

// labels is a repeatable flag; a comma also separates labels.
type labels []string

func (l *labels) String() string { return strings.Join(*l, ",") }

func (l *labels) Set(v string) error {
	for _, s := range strings.Split(v, ",") {
		if s = strings.TrimSpace(s); s != "" {
			*l = append(*l, s)
		}
	}
	return nil
}
