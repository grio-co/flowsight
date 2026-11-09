package web

import (
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/grioghar/flowsight/internal/core"
)

// defaultLogRotateMB is the size at which squid's access.log or cache.log is
// rotated. With "logfile_rotate 3" the disk holds at most the live file plus
// three rotated ones, so about four times this per log.
const defaultLogRotateMB = 100

// logNeedsRotation reports whether either squid log has reached limitMB.
// A limit of zero or less means never rotate.
func logNeedsRotation(dir string, limitMB int) bool {
	if limitMB <= 0 {
		return false
	}
	limit := int64(limitMB) << 20
	for _, name := range []string{"access.log", "cache.log"} {
		if st, err := os.Stat(filepath.Join(dir, name)); err == nil && st.Size() >= limit {
			return true
		}
	}
	return false
}

// rotateLogs asks squid to rotate its logs once one has grown past the limit.
// squid only rotates when told to, and nothing else tells it, so without this
// the files grew for ever. The access log is drained first so no request line
// written before the rename is lost to the reader; the tailer notices the new
// inode afterwards and starts the fresh file from its beginning.
func (m *Module) rotateLogs() error {
	if !logNeedsRotation(m.logDir, core.Int(m.ctx.Settings(), "log_rotate_mb", defaultLogRotateMB)) {
		return nil
	}
	bin := m.squidBin()
	if bin == "" || !m.running() {
		return nil
	}
	_ = m.pollLog()
	if out, err := core.Run(60*time.Second, bin, "-k", "rotate", "-f", m.confPath(), "-n", "flowsight"); err != nil {
		return fmt.Errorf("squid log rotate: %s", tailLines(out, 4))
	}
	m.ctx.Event("system", "proxy logs rotated", nil)
	return nil
}
