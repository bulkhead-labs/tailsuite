package journey

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestProbeUnknownCommand(t *testing.T) {
	dir := t.TempDir()
	unknown := filepath.Join(dir, "unknown.sh")
	if err := os.WriteFile(unknown, []byte("#!/bin/sh\nprintf 'tailsuite: unknown command \"%s\"\\n' \"$1\" >&2\nexit 3\n"), 0o755); err != nil { //nolint:gosec // G306: test script must be executable
		t.Fatal(err)
	}
	impl, detail, err := ProbeUnknownCommand(context.Background(), unknown, "import")
	if err != nil || impl || detail != "" {
		t.Errorf("unknown command probe = %v %q %v, want not implemented", impl, detail, err)
	}
	exists := filepath.Join(dir, "exists.sh")
	if err := os.WriteFile(exists, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil { //nolint:gosec // G306: test script must be executable
		t.Fatal(err)
	}
	impl, detail, err = ProbeUnknownCommand(context.Background(), exists, "import")
	if err != nil || !impl || detail == "" {
		t.Errorf("implemented command probe = %v %q %v, want implemented", impl, detail, err)
	}
}
