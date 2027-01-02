package registry_test

import (
	"crypto/tls"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/buildwarden/buildwarden-specs/conformance/registry"
	"github.com/buildwarden/buildwarden-specs/conformance/registry/origin"
	"github.com/buildwarden/buildwarden-specs/conformance/upstream"
)

// TestSourceDirectory: a base is relative to the directory it is given with,
// a file that is not there is told from one that cannot be read, one past the
// limit is read no further than shows it, and a file is read once.
func TestSourceDirectory(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	drivers := filepath.Join(dir, "public", "drivers")
	if err := os.MkdirAll(filepath.Join(drivers, "unreadable.json"), 0o755); err != nil {
		t.Fatal(err)
	}
	for name, size := range map[string]int{"small.json": 2, "large.json": registry.MaxFile + 100, "notes.txt": 1} {
		if err := os.WriteFile(filepath.Join(drivers, name), []byte(strings.Repeat("x", size)), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	s, err := registry.Open("public", dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for name, size := range map[string]int{"small": 2, "large": registry.MaxFile + 1} {
		if b, err := s.Read(t.Context(), registry.DriverPlace(name)); err != nil || len(b) != size {
			t.Errorf("%s: read %d bytes, %v; want %d", name, len(b), err, size)
		}
	}
	if _, err := s.Read(t.Context(), registry.DriverPlace("absent")); !errors.Is(err, registry.ErrMissing) || !strings.Contains(err.Error(), "absent.json") {
		t.Errorf("an absent file: %v, want ErrMissing naming it", err)
	}
	if _, err := s.Read(t.Context(), registry.DriverPlace("unreadable")); err == nil || errors.Is(err, registry.ErrMissing) {
		t.Errorf("a file that cannot be read: %v, want an error that is not ErrMissing", err)
	}
	if err := os.Remove(filepath.Join(drivers, "small.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Read(t.Context(), registry.DriverPlace("small")); err != nil {
		t.Errorf("a file read before is read again: %v", err)
	}
	if got, err := s.DriverFiles(); err != nil || !slices.Equal(got, []string{"large", "unreadable"}) {
		t.Errorf("DriverFiles() = %v, %v", got, err)
	}
	if _, err := registry.Open("absent", dir, nil); err == nil {
		t.Error("a base that is no directory opens")
	}
}

// TestSourceHTTPS: an https source trusts the roots it is given alone, takes
// 404 alone for a missing file, and follows no redirect to http.
func TestSourceHTTPS(t *testing.T) {
	t.Parallel()
	ca, err := upstream.NewCA()
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := ca.Leaf(origin.Address)
	if err != nil {
		t.Fatal(err)
	}
	o, err := origin.Start(leaf)
	if err != nil {
		t.Fatal(err)
	}
	defer o.Close()
	m := o.Mount()
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("{}")) })
	m.Handle("drivers/good.json", ok)
	m.Handle("drivers/moved.json", http.RedirectHandler(m.Base+"/drivers/good.json", http.StatusFound))
	m.Handle("drivers/plain.json", http.RedirectHandler(m.Plain+"/drivers/good.json", http.StatusFound))
	m.Handle("drivers/failing.json", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusInternalServerError) }))

	s, err := registry.Open(m.Base+"/", "", &tls.Config{RootCAs: ca.Pool()})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for _, tt := range []struct{ name, wantErr string }{
		{"good", ""},
		{"moved", ""},
		{"absent", registry.ErrMissing.Error()},
		{"failing", "500"},
		{"plain", "not https"},
	} {
		_, err := s.Read(t.Context(), registry.DriverPlace(tt.name))
		if (err == nil) != (tt.wantErr == "") || err != nil && !strings.Contains(err.Error(), tt.wantErr) {
			t.Errorf("%s: %v, want an error with %q", tt.name, err, tt.wantErr)
		}
		if errors.Is(err, registry.ErrMissing) != (tt.name == "absent") {
			t.Errorf("%s: %v is taken for a missing file, or an absent one is not", tt.name, err)
		}
	}
	if slices.ContainsFunc(m.Requests(), func(r origin.Request) bool { return !r.Secure }) {
		t.Error("the source followed a redirect to http")
	}

	// The harness's authority is no root of the host's.
	h, err := registry.Open(m.Base, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	if _, err := h.Read(t.Context(), registry.DriverPlace("good")); err == nil {
		t.Error("a source with the host's roots trusts an authority made for this test")
	}
}
