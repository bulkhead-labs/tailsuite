package agent

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/bulkhead-labs/tailsuite/internal/login"
)

// accountsTimeout bounds one accounts request, inside the 10 s the host gives
// the agent to answer (0061): the agent then still says which accounts it
// couldn't make. Making one takes a few milliseconds.
const accountsTimeout = 8 * time.Second

// accounts is what the agent makes accounts with. A login can only be judged on
// a node that has the account: a server without it may say what it says when the
// policy refuses the login (#221).
type accounts struct {
	mu      sync.Mutex // one at a time, whichever session asks
	etc     string     // where passwd and group are
	adduser func(ctx context.Context, args ...string) error
}

// MakeAccounts makes sure the node has an account for each name, and says of each
// whether it does. It never changes or removes an account the node already has.
func (a *Agent) MakeAccounts(ctx context.Context, names []string) []Account {
	ctx, cancel := context.WithTimeout(ctx, accountsTimeout)
	defer cancel()
	a.accounts.mu.Lock()
	defer a.accounts.mu.Unlock()
	out := make([]Account, 0, len(names))
	for _, name := range names {
		acc := Account{Name: name}
		if err := a.accounts.ensure(ctx, name); err != nil {
			acc.Detail = clean(err.Error())
		} else {
			acc.Exists = true
		}
		out = append(out, acc)
	}
	return out
}

// ensure returns nil only when passwd has the name. passwd decides, not how
// adduser ended.
func (a *accounts) ensure(ctx context.Context, name string) error {
	if !login.CanBeAccount(name) {
		return errors.New("not a name an account in the lab can have")
	}
	if has, err := a.has("passwd", name); has || err != nil {
		return err
	}
	// The image has groups with no account of the same name, such as www-data.
	// adduser then makes the account only when it's told to use that group.
	args := []string{"-D", "-s", "/bin/sh"}
	switch has, err := a.has("group", name); {
	case err != nil:
		return err
	case has:
		args = append(args, "-G", name)
	}
	failed := a.adduser(ctx, append(args, name)...)
	switch has, err := a.has("passwd", name); {
	case has:
		return nil
	case err != nil:
		return err
	case failed != nil:
		return failed
	default:
		return errors.New("adduser reported no error, but didn't make it")
	}
}

// has says whether a file in etc has a line for the name, its first field.
func (a *accounts) has(file, name string) (bool, error) {
	b, err := os.ReadFile(filepath.Join(a.etc, file)) //nolint:gosec // G304: passwd or group, in /etc or a test's own directory
	if err != nil {
		return false, err
	}
	for line := range strings.Lines(string(b)) {
		if first, _, ok := strings.Cut(line, ":"); ok && first == name {
			return true, nil
		}
	}
	return false, nil
}

// adduser runs BusyBox's adduser, which the node image has.
func adduser(ctx context.Context, args ...string) error {
	cmd := exec.CommandContext(ctx, "adduser", args...) //nolint:gosec // G204: the only argument from outside is a name that login.CanBeAccount took, so it's never an option
	cmd.WaitDelay = time.Second
	out, err := cmd.CombinedOutput()
	if said := strings.TrimSpace(string(out)); err != nil && said != "" {
		return fmt.Errorf("%s (%w)", said, err)
	}
	return err
}
