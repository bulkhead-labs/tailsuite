//go:build journey

package journey

import (
	"os"
	"testing"

	"github.com/bulkhead-labs/tailsuite/internal/engine/publiclog"
)

// When the journey runs on real Tailscale, all that it prints is cleaned on its way to
// the log, which is public. When a step fails, that has the CLI's own output.
func TestMain(m *testing.M) { os.Exit(publiclog.Main(m.Run)) }
