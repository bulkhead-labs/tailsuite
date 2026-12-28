//go:build !linux

package agent

import (
	"fmt"
	"runtime"
)

// bindToInterface is for Linux only: that's what every lab node runs. This
// package is also part of the tailsuite binary, which runs on macOS too.
func bindToInterface(_ int, name string) error {
	return fmt.Errorf("binding the probe's socket to %s: not supported on %s", name, runtime.GOOS)
}
