package agent

import (
	"fmt"
	"syscall"
)

// bindToInterface makes a socket send and receive through one interface
// only. Since Linux 5.7 that takes no capability; an older kernel wants
// NET_RAW, and refuses without it.
func bindToInterface(fd int, name string) error {
	if err := syscall.BindToDevice(fd, name); err != nil {
		return fmt.Errorf("binding the probe's socket to %s: %w", name, err)
	}
	return nil
}
