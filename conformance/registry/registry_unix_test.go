//go:build unix

package registry_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/buildwarden/buildwarden-specs/conformance/registry"
)

// TestSourceDirectoryIsBounded: the read of a file in a directory ends when
// its context does, as one over https does, and says which file it was. The
// file is a FIFO that nothing writes to, whose open alone waits for ever.
// ReadLimit is a bound on the same context, and too long for a test to wait.
func TestSourceDirectoryIsBounded(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	fifo := filepath.Join(dir, filepath.FromSlash(registry.DriverPlace("stuck")))
	if err := os.Mkdir(filepath.Dir(fifo), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skipf("this file system has no FIFO: %v", err)
	}
	// A writer that comes and goes ends the open the read left behind.
	defer func() {
		if f, err := os.OpenFile(fifo, os.O_RDWR, 0); err == nil {
			f.Close()
		}
	}()
	s, err := registry.Open(dir, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := s.Read(ctx, registry.DriverPlace("stuck"))
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), fifo) {
			t.Errorf("reading a FIFO: %v, want its context's end, naming %s", err, fifo)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the read of a FIFO outlives its context")
	}
}
