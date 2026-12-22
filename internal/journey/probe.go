package journey

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

// ProbeUnknownCommand checks whether the tailsuite binary still treats a
// pending command as an unknown command. The current CLI prints
// `tailsuite: unknown command "<cmd>"` and exits 3; anything else means
// the command may have landed and the pending step must be promoted to
// required rather than silently reported unproven.
func ProbeUnknownCommand(ctx context.Context, binary, command string) (implemented bool, detail string, err error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, command, "--help") //nolint:gosec // G204: the journey binary is TAILSUITE_BIN and the command is from our fixed pending registry
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	runErr := cmd.Run()
	if err := ctx.Err(); err != nil {
		return false, "", err
	}
	text := strings.TrimSpace(out.String())
	if runErr == nil {
		return true, "exited 0", nil
	}
	var ee *exec.ExitError
	if !errors.As(runErr, &ee) {
		return false, "", fmt.Errorf("running %s %s --help: %w", binary, command, runErr)
	}
	if ee.ExitCode() == 3 && strings.Contains(text, fmt.Sprintf("unknown command %q", command)) {
		return false, "", nil
	}
	return true, fmt.Sprintf("exited %d: %s", ee.ExitCode(), firstLine(text)), nil
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}
