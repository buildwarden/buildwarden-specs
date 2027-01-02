package release

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

const minimal = `{"manifest_version":1,"relay":"r","version":"1","specs":[],"binaries":[{"os":"linux","arch":"amd64","modes":["host"],"file":{"name":"bin/relay","size":3,"sha256":"` + digestOfAbc + `"}}],"shapes":[{"shape":"s/v1","files":{"kernel":{"name":"k","size":0,"sha256":"` + digestOfAbc + `"}},"extra":true}]}`

const digestOfAbc = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"

func TestParse(t *testing.T) {
	m, err := Parse([]byte(minimal))
	if err != nil {
		t.Fatal(err)
	}
	files := m.Files()
	if len(files) != 2 || files[0].Role != "binary" || files[0].Of != "linux/amd64" || files[1].Role != "kernel" || files[1].Of != "s/v1" {
		t.Errorf("Files() = %+v", files)
	}
	for _, bad := range []struct{ name, body, want string }{
		{"a member twice", `{"relay":"a","relay":"b"}`, `the member "relay" twice`},
		{"a member twice in a nested object", `{"binaries":[{"os":"linux","os":"darwin"}]}`, `the member "os" twice`},
		{"something after the object", minimal + "{}", "something after"},
		{"not JSON", `{"relay":`, "not JSON"},
		{"too large", `{"relay":"` + strings.Repeat("a", MaxManifest) + `"}`, "FORM-42"},
	} {
		if _, err := Parse([]byte(bad.body)); err == nil || !strings.Contains(err.Error(), bad.want) {
			t.Errorf("%s: error %v, want one containing %q", bad.name, err, bad.want)
		}
	}
}

func TestCheckName(t *testing.T) {
	for _, ok := range []string{"relay", "a/b", ".hidden", "..x"} {
		if err := CheckName(ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, bad := range []string{"", ".", "..", "a/../b", "/abs", "a//b", `a\b`, "a/."} {
		if err := CheckName(bad); err == nil {
			t.Errorf("%q passed", bad)
		}
	}
}

func TestOpen(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "rel", "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{"rel/" + ManifestName: minimal, "rel/bin/relay": "abc"} {
		if err := os.WriteFile(filepath.Join(dir, filepath.FromSlash(name)), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	ctx := context.Background()
	for _, given := range []string{"rel", "rel/" + ManifestName, filepath.Join(dir, "rel")} {
		s, err := Open(given, dir)
		if err != nil {
			t.Fatalf("%s: %v", given, err)
		}
		if b, err := s.Manifest(ctx); err != nil || string(b) != minimal {
			t.Errorf("%s: Manifest() = %q, %v", given, b, err)
		}
		r, err := s.Open(ctx, "bin/relay")
		if err != nil {
			t.Fatalf("%s: %v", given, err)
		}
		n, sum, err := Digest(r)
		_ = r.Close()
		if err != nil || n != 3 || sum != digestOfAbc {
			t.Errorf("%s: Digest = %d, %s, %v", given, n, sum, err)
		}
		if _, err := s.Open(ctx, "../rel/bin/relay"); err == nil {
			t.Errorf("%s: a name outside the release was opened", given)
		}
		p, err := s.Local(ctx, "bin/relay", t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		if fi, err := os.Stat(p); err != nil || fi.Size() != 3 || (runtime.GOOS != "windows" && fi.Mode().Perm()&0o100 == 0) {
			t.Errorf("%s: Local = %s, %v, %v", given, p, fi, err)
		}
	}
	if _, err := Open("absent", dir); err == nil || !strings.Contains(err.Error(), "absent") {
		t.Errorf("an absent source: %v", err)
	}
	if _, err := Open("http://releases.example/relay/", dir); err == nil || !strings.Contains(err.Error(), "not https") {
		t.Errorf("an http source: %v", err)
	}
	for given, want := range map[string]string{
		"https://releases.example/relay/v1":        "https://releases.example/relay/v1/" + ManifestName,
		"https://releases.example/relay/v1/":       "https://releases.example/relay/v1/" + ManifestName,
		"https://mirror.example/r/" + ManifestName: "https://mirror.example/r/" + ManifestName,
		"https://mirror.example/r/custom.json":     "https://mirror.example/r/custom.json",
	} {
		s, err := Open(given, dir)
		if err != nil {
			t.Fatalf("%s: %v", given, err)
		}
		if s.manifest != want || !strings.HasSuffix(s.base, "/") {
			t.Errorf("%s: manifest %s and base %s, want manifest %s", given, s.manifest, s.base, want)
		}
	}
}

func TestHeader(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	goos, goarch, err := Header(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	wantOS := runtime.GOOS
	if wantOS != "darwin" && wantOS != "windows" {
		wantOS = "linux"
	}
	if goos != wantOS || goarch != runtime.GOARCH {
		t.Errorf("Header of the test binary = %s/%s, want %s/%s", goos, goarch, wantOS, runtime.GOARCH)
	}
	for _, bad := range [][]byte{nil, []byte("#!/bin/sh\n"), []byte("\x1f\x8b\x08\x00 an archive")} {
		if _, _, err := Header(bytes.NewReader(bad)); err == nil {
			t.Errorf("Header(%q) passed", bad)
		}
		if err := Static(bytes.NewReader(bad)); err == nil {
			t.Errorf("Static(%q) passed", bad)
		}
	}
}
