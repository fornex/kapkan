//go:build unix

package apply

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// sighup is what SignalReloader sends.
const sighup = syscall.SIGHUP

// lockRoot creates Root and takes an exclusive advisory lock on a file in it,
// so two Applier values — in one process or two — never interleave.
func (a *Applier) lockRoot() (func(), error) {
	if err := os.MkdirAll(a.Root, 0o755); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(a.Root, lockFile), os.O_CREATE|os.O_RDWR, 0o644)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("lock %s: %w", lockFile, err)
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}, nil
}
