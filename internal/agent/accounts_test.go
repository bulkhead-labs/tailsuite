package agent

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

const (
	imageAccounts = "root:x:0:0:root:/root:/bin/sh\nnobody:x:65534:65534:nobody:/:/sbin/nologin\n"
	imageGroups   = "root:x:0:root\nwww-data:x:82:\nnobody:x:65534:\n"
)

// box is a node's /etc and its adduser, in a temporary directory: no test makes
// an account on the machine it runs on. TestAccountsOnTheNodeImage, in control,
// runs the real one.
type box struct {
	etc  string
	mu   sync.Mutex
	runs []string // each adduser's arguments
	busy atomic.Bool
	fail map[string]error // for a name, how adduser ends without making it
}

func newBox(t *testing.T) *box {
	t.Helper()
	b := &box{etc: t.TempDir()}
	b.write(t, "passwd", imageAccounts)
	b.write(t, "group", imageGroups)
	return b
}

func (b *box) write(t *testing.T, file, text string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(b.etc, file), []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func (b *box) read(t *testing.T, file string) string {
	t.Helper()
	text, err := os.ReadFile(filepath.Join(b.etc, file))
	if err != nil {
		t.Fatal(err)
	}
	return string(text)
}

func (b *box) agent(t *testing.T) *Agent {
	a := newAgent(t, "server")
	a.accounts.etc, a.accounts.adduser = b.etc, b.adduser
	return a
}

// adduser does what BusyBox's does with a name: it refuses one that passwd has,
// or that group has when it isn't told to use that group.
func (b *box) adduser(_ context.Context, args ...string) error {
	if b.busy.Swap(true) {
		return errors.New("two at once")
	}
	defer b.busy.Store(false)
	b.mu.Lock()
	b.runs = append(b.runs, strings.Join(args, " "))
	b.mu.Unlock()
	name := args[len(args)-1]
	if err, ok := b.fail[name]; ok {
		return err
	}
	for _, file := range []string{"passwd", "group"} {
		text, err := os.ReadFile(filepath.Join(b.etc, file))
		if err != nil {
			return err
		}
		if strings.Contains("\n"+string(text), "\n"+name+":") && (file == "passwd" || !slices.Contains(args, "-G")) {
			return fmt.Errorf("adduser: %s has '%s' already", file, name)
		}
	}
	f, err := os.OpenFile(filepath.Join(b.etc, "passwd"), os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	_, err = fmt.Fprintf(f, "%s:x:1000:1000::/home/%s:/bin/sh\n", name, name)
	return err
}

func TestAccounts(t *testing.T) {
	ctx := context.Background()

	t.Run("makes what isn't there, and leaves the rest", func(t *testing.T) {
		b := newBox(t)
		c := session(t, b.agent(t))
		names := []string{"root", "deploy", "nobody", "www-data", "deploy", "_svc"}
		for range 2 { // the second time, they're all there
			got, err := c.MakeAccounts(ctx, names)
			if err != nil {
				t.Fatal(err)
			}
			for i, a := range got {
				if a != (Account{Name: names[i], Exists: true}) {
					t.Errorf("%s: %+v, want it to exist", names[i], a)
				}
			}
		}
		if want := []string{"-D -s /bin/sh deploy", "-D -s /bin/sh -G www-data www-data", "-D -s /bin/sh _svc"}; !slices.Equal(b.runs, want) {
			t.Errorf("adduser ran as %q, want %q", b.runs, want)
		}
		if got := b.read(t, "passwd"); !strings.HasPrefix(got, imageAccounts) {
			t.Errorf("the accounts that were there changed: %q", got)
		}
	})

	t.Run("names what it can't make, and makes the others", func(t *testing.T) {
		b := newBox(t)
		b.fail = map[string]error{"full": errors.New("adduser: no space left\n"), "liar": nil}
		got, err := session(t, b.agent(t)).MakeAccounts(ctx, []string{"Root", "full", "deploy", "liar", "123", "tailsuite-marker-41234", ""})
		if err != nil {
			t.Fatal(err)
		}
		const never = "not a name an account in the lab can have"
		want := []Account{
			{Name: "Root", Detail: never},
			{Name: "full", Detail: "adduser: no space left"},
			{Name: "deploy", Exists: true},
			{Name: "liar", Detail: "adduser reported no error, but didn't make it"},
			{Name: "123", Detail: never},
			{Name: "tailsuite-marker-41234", Detail: never},
			{Name: "", Detail: never},
		}
		if !slices.Equal(got, want) {
			t.Errorf("got  %+v\nwant %+v", got, want)
		}
		if len(b.runs) != 3 {
			t.Errorf("adduser ran as %q, want only for full, deploy and liar", b.runs)
		}
	})

	t.Run("an account there after an error exists", func(t *testing.T) {
		b := newBox(t)
		a := b.agent(t)
		a.accounts.adduser = func(ctx context.Context, args ...string) error {
			return errors.Join(b.adduser(ctx, args...), errors.New("no home directory"))
		}
		if got := a.MakeAccounts(ctx, []string{"deploy"}); !got[0].Exists {
			t.Errorf("got %+v, want it to exist: passwd has it", got)
		}
	})

	t.Run("a file it can't read is never a yes", func(t *testing.T) {
		for _, file := range []string{"passwd", "group"} {
			b := newBox(t)
			if err := os.Remove(filepath.Join(b.etc, file)); err != nil {
				t.Fatal(err)
			}
			got := b.agent(t).MakeAccounts(ctx, []string{"deploy"})
			if got[0].Exists || !strings.Contains(got[0].Detail, file) || len(b.runs) != 0 {
				t.Errorf("without %s: %+v, and adduser ran as %q", file, got, b.runs)
			}
		}
	})

	t.Run("one at a time, whoever asks", func(t *testing.T) {
		b := newBox(t)
		a := b.agent(t)
		var names []string
		for i := range 10 {
			names = append(names, fmt.Sprintf("user%d", i))
		}
		var wg sync.WaitGroup
		for range 8 {
			c := session(t, a)
			wg.Go(func() {
				got, err := c.MakeAccounts(ctx, names)
				if err != nil || slices.ContainsFunc(got, func(a Account) bool { return !a.Exists }) {
					t.Errorf("got %+v, %v", got, err)
				}
			})
		}
		wg.Wait()
		if len(b.runs) != len(names) {
			t.Errorf("adduser ran %d times for %d names", len(b.runs), len(names))
		}
	})

	// The host gives an answer 10 s (0061). An adduser that hangs costs its own
	// name and those after it, not the node.
	t.Run("an adduser that hangs", func(t *testing.T) {
		b := newBox(t)
		synctest.Test(t, func(t *testing.T) {
			a := b.agent(t)
			a.accounts.adduser = func(ctx context.Context, args ...string) error {
				if args[len(args)-1] == "deploy" {
					return b.adduser(ctx, args...)
				}
				<-ctx.Done()
				return ctx.Err()
			}
			start := time.Now()
			got := a.MakeAccounts(t.Context(), []string{"deploy", "stuck", "late"})
			if took := time.Since(start); took >= 10*time.Second {
				t.Errorf("answered after %s", took)
			}
			if !got[0].Exists || got[1].Exists || got[2].Exists || got[1].Detail == "" || got[2].Detail == "" {
				t.Errorf("got %+v, want only deploy", got)
			}
		})
	})
}

// An answer that isn't about the names asked for proves nothing about them.
func TestAccountsAnsweredForOthers(t *testing.T) {
	asked := []string{"root", "deploy"}
	yes := func(names ...string) (out []Account) {
		for _, n := range names {
			out = append(out, Account{Name: n, Exists: true})
		}
		return out
	}
	for name, answer := range map[string][]Account{
		"nothing": nil, "fewer": yes("root"), "more": yes("root", "deploy", "x"), "others": yes("root", "x"), "another order": yes("deploy", "root"),
	} {
		c := answering(t, Response{Accounts: answer})
		if got, err := c.MakeAccounts(context.Background(), asked); err == nil || got != nil {
			t.Errorf("%s: %+v, %v; want an error", name, got, err)
		}
	}
	if _, err := answering(t, Response{Error: `unknown op "accounts"`}).MakeAccounts(context.Background(), asked); err == nil {
		t.Error("an agent that doesn't know the request: no error")
	}
}
