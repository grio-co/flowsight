package web

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"github.com/grioghar/flowsight/internal/core"
)

// defaultLogRotateMB is the size at which squid's access.log or cache.log is
// rotated. With logKeep older copies the disk holds about four times this per
// log.
const defaultLogRotateMB = 100

// logKeep is how many rotated copies are kept: .0 (newest) to .2.
const logKeep = 3

// loadedKey holds when the proxy last loaded a configuration that only
// reopens its logs on "-k rotate"; zero or absent means it has not.
const loadedKey = "web.squid.reopen_only_since"

// loadSettle gives squid's processes time to act on a start or reconfigure,
// which they do after the command has returned.
const loadSettle = time.Minute

var reopenOnlyRe = regexp.MustCompile(`(?m)^logfile_rotate 0\s*$`)

var logNames = []string{"access.log", "cache.log"}

// logNeedsRotation reports whether either squid log has reached limitMB.
// A limit of zero or less means never rotate.
func logNeedsRotation(dir string, limitMB int) bool {
	if limitMB <= 0 {
		return false
	}
	limit := int64(limitMB) << 20
	for _, name := range logNames {
		if st, err := os.Stat(filepath.Join(dir, name)); err == nil && st.Size() >= limit {
			return true
		}
	}
	return false
}

// noteLoaded records, after a successful start or reconfigure, whether the
// proxy now runs a configuration under which renaming its logs is safe.
func (m *Module) noteLoaded() {
	var since int64
	if m.confReopensOnly() {
		since = time.Now().Unix()
	}
	_ = m.ctx.Store.KVSet(loadedKey, since)
}

func (m *Module) confReopensOnly() bool {
	b, err := os.ReadFile(m.confPath())
	return err == nil && reopenOnlyRe.Match(b)
}

// shiftLog renames path to path.0, moving older copies up and dropping the
// oldest. A missing or empty log is left alone, so it cannot push real
// history out. It reports whether it renamed anything.
func shiftLog(path string) (bool, error) {
	st, err := os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) || err == nil && st.Size() == 0 {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	for i := logKeep - 1; i > 0; i-- {
		err := os.Rename(fmt.Sprintf("%s.%d", path, i-1), fmt.Sprintf("%s.%d", path, i))
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return false, err
		}
	}
	if err := os.Rename(path, path+".0"); err != nil {
		return false, err
	}
	return true, nil
}

// rotateFiles renames both logs once and then calls reopen. If a rename or
// reopen fails, the renamed files are put back, because squid is still writing
// to them and a later run would not see them grow.
func rotateFiles(dir string, reopen func() error) (err error) {
	var moved []string
	defer func() {
		if err == nil {
			return
		}
		for _, p := range moved {
			if _, statErr := os.Stat(p); errors.Is(statErr, fs.ErrNotExist) {
				_ = os.Rename(p+".0", p)
			}
		}
	}()
	for _, name := range logNames {
		p := filepath.Join(dir, name)
		ok, err := shiftLog(p)
		if err != nil {
			return err
		}
		if ok {
			moved = append(moved, p)
		}
	}
	return reopen()
}

// rotateLogs rotates squid's logs once one has grown past the limit: nothing
// else does, so without this the files grew for ever. flowsightd renames them
// once and "-k rotate" makes every squid process reopen them. The access log
// is drained first; the tailer notices the new inode afterwards and starts the
// fresh file from its beginning.
func (m *Module) rotateLogs() error {
	if !logNeedsRotation(m.logDir, core.Int(m.ctx.Settings(), "log_rotate_mb", defaultLogRotateMB)) {
		return nil
	}
	bin := m.squidBin()
	if bin == "" || !m.running() {
		return nil
	}
	var since int64
	m.ctx.Store.KVGet(loadedKey, &since)
	if !m.confReopensOnly() {
		// An older configuration (before an upgrade, or after a rollback).
		_ = m.ctx.Store.KVSet(loadedKey, int64(0))
		since = 0
	}
	if since == 0 {
		return fmt.Errorf("proxy logs not rotated: the running proxy has not loaded the current logging configuration; apply the policy (Enforce policy must be on)")
	}
	if time.Since(time.Unix(since, 0)) < loadSettle {
		return nil
	}
	_ = m.pollLog()
	err := rotateFiles(m.logDir, func() error {
		out, err := core.Run(60*time.Second, bin, "-k", "rotate", "-f", m.confPath(), "-n", "flowsight")
		if err != nil {
			return errors.New(tailLines(out, 4))
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("squid log rotate: %w", err)
	}
	m.ctx.Event("system", "proxy logs rotated", nil)
	return nil
}
