// Package release is the harness's model of a relay's release, written from
// relay-release-forms/v1.md: its manifest, relay-release.json, the files it
// names at the release's base location, and the platform an executable's
// header states. It reads a release from a source, the release's base
// location or its manifest, as an https URL or a path, and holds no digest,
// key or name of anyone's release: what it reads is what the source gives.
//
// Where the document leaves the reading open, this model is strict:
//
//   - The manifest is decoded with no member given twice and nothing after
//     its object; a member it does not know is left alone (FORM-13,
//     FORM-16), and the schema is the suite's to apply.
//   - A file's name is resolved against the base location only when it is
//     a relative path with no empty, "." or ".." segment (FORM-4), so that
//     no name reaches outside the release.
//   - A source's manifest is read for at most MaxManifest bytes (FORM-42).
package release

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// ManifestName is the manifest's file name at a release's base location
// (FORM-1).
const ManifestName = "relay-release.json"

// Limits of the model. MaxManifest is the document's (FORM-42); the others
// are constants of a harness release.
const (
	// MaxManifest is the largest manifest a release publishes.
	MaxManifest = 1 << 20
	// FetchLimit bounds one request of an https source.
	FetchLimit = 5 * time.Minute
)

// Manifest is a release's manifest, as its members are named in
// relay-release-forms/v1.md.
type Manifest struct {
	ManifestVersion int      `json:"manifest_version"`
	Relay           string   `json:"relay"`
	Version         string   `json:"version"`
	Specs           []string `json:"specs"`
	Binaries        []Binary `json:"binaries"`
	Shapes          []Shape  `json:"shapes,omitempty"`
}

// Binary is one platform's binary.
type Binary struct {
	OS        string   `json:"os"`
	Arch      string   `json:"arch"`
	Modes     []string `json:"modes"`
	MemoryMiB int      `json:"memory_mib,omitempty"`
	File      File     `json:"file"`
}

// Platform is the binary's platform, <os>/<arch>.
func (b Binary) Platform() string { return b.OS + "/" + b.Arch }

// Runs reports whether the binary's entry lists mode.
func (b Binary) Runs(mode string) bool {
	for _, m := range b.Modes {
		if m == mode {
			return true
		}
	}
	return false
}

// Shape is a shape entry's common members; any other member is its own
// document's.
type Shape struct {
	Shape string          `json:"shape"`
	OS    string          `json:"os,omitempty"`
	Arch  string          `json:"arch,omitempty"`
	Files map[string]File `json:"files,omitempty"`
	Image string          `json:"image,omitempty"`
}

// File is a file of the release, as the manifest describes it.
type File struct {
	Name   string `json:"name"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// Files is every file the manifest names, binaries first, each with the
// role it has: binary, or the role a shape entry gives it.
func (m Manifest) Files() []RoleFile {
	var out []RoleFile
	for _, b := range m.Binaries {
		out = append(out, RoleFile{Role: "binary", Of: b.Platform(), File: b.File})
	}
	for _, s := range m.Shapes {
		roles := make([]string, 0, len(s.Files))
		for r := range s.Files {
			roles = append(roles, r)
		}
		sort.Strings(roles)
		for _, r := range roles {
			out = append(out, RoleFile{Role: r, Of: s.Shape, File: s.Files[r]})
		}
	}
	return out
}

// RoleFile is a file with its role and what it is a file of: a binary's
// platform or a shape's name.
type RoleFile struct {
	Role string
	Of   string
	File File
}

// Parse decodes a manifest: one JSON object, with no member given twice and
// nothing after it. It does not apply the schema.
func Parse(b []byte) (Manifest, error) {
	if len(b) > MaxManifest {
		return Manifest{}, fmt.Errorf("the manifest is %d bytes, more than the %d a manifest may be (FORM-42)", len(b), MaxManifest)
	}
	if err := noDuplicates(b); err != nil {
		return Manifest{}, err
	}
	var m Manifest
	d := json.NewDecoder(bytes.NewReader(b))
	if err := d.Decode(&m); err != nil {
		return Manifest{}, fmt.Errorf("the manifest is not a JSON object of the manifest's form: %w", err)
	}
	if _, err := d.Token(); err != io.EOF {
		return Manifest{}, errors.New("the manifest has something after its JSON object")
	}
	return m, nil
}

// noDuplicates is an error when an object of the JSON document b gives a
// member twice.
func noDuplicates(b []byte) error {
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	var walk func() error
	walk = func() error {
		t, err := d.Token()
		if err != nil {
			return err
		}
		switch t {
		case json.Delim('{'):
			seen := map[string]bool{}
			for d.More() {
				k, err := d.Token()
				if err != nil {
					return err
				}
				key := k.(string)
				if seen[key] {
					return fmt.Errorf("the manifest gives the member %q twice in one object", key)
				}
				seen[key] = true
				if err := walk(); err != nil {
					return err
				}
			}
			_, err = d.Token()
			return err
		case json.Delim('['):
			for d.More() {
				if err := walk(); err != nil {
					return err
				}
			}
			_, err = d.Token()
			return err
		}
		return nil
	}
	if err := walk(); err != nil {
		return fmt.Errorf("the manifest is not JSON: %w", err)
	}
	return nil
}

// CheckName is an error unless name is a relative path of slash-separated
// segments, none empty, "." or "..", with no backslash (FORM-4).
func CheckName(name string) error {
	if name == "" {
		return errors.New("a file's name is empty")
	}
	if strings.Contains(name, `\`) {
		return fmt.Errorf("the file name %q holds a backslash; names are slash-separated", name)
	}
	for _, seg := range strings.Split(name, "/") {
		switch seg {
		case "", ".", "..":
			return fmt.Errorf("the file name %q is not a relative path of segments none of which is empty, . or ..", name)
		}
	}
	return nil
}

// Source is where a release is read from: a directory or an https base URL
// that holds its manifest, or the manifest itself.
type Source struct {
	// Given is the source as it was given, which every error names.
	Given string
	// base is the base location: a directory, or an https URL ending in /.
	base     string
	remote   bool
	manifest string
	client   *http.Client
}

// Open makes the source given, an https URL or a path. A relative path is
// relative to dir. A URL whose path ends in .json, and a path of a file, is
// the manifest; any other names the base location that holds it.
func Open(given, dir string) (*Source, error) {
	s := &Source{Given: given}
	if strings.HasPrefix(given, "https://") {
		u, err := url.Parse(given)
		if err != nil || u.Host == "" {
			return nil, fmt.Errorf("the source %s is not an https URL: %v", given, err)
		}
		s.remote = true
		s.client = &http.Client{Timeout: FetchLimit}
		if strings.HasSuffix(u.Path, ".json") {
			s.manifest = u.String()
			u.Path = path.Dir(u.Path) + "/"
			u.RawQuery = ""
			s.base = u.String()
		} else {
			if !strings.HasSuffix(u.Path, "/") {
				u.Path += "/"
			}
			s.base = u.String()
			s.manifest = s.base + ManifestName
		}
		return s, nil
	}
	if strings.Contains(given, "://") {
		return nil, fmt.Errorf("the source %s is a URL that is not https; a source is an https URL or a path", given)
	}
	p := filepath.FromSlash(given)
	if !filepath.IsAbs(p) {
		p = filepath.Join(dir, p)
	}
	fi, err := os.Stat(p)
	if err != nil {
		return nil, fmt.Errorf("the source %s: %w", given, err)
	}
	if fi.IsDir() {
		s.base, s.manifest = p, filepath.Join(p, ManifestName)
	} else {
		s.base, s.manifest = filepath.Dir(p), p
	}
	return s, nil
}

// Manifest reads the source's manifest, as its bytes.
func (s *Source) Manifest(ctx context.Context) ([]byte, error) {
	r, err := s.open(ctx, s.manifest)
	if err != nil {
		return nil, fmt.Errorf("the manifest of %s: %w", s.Given, err)
	}
	defer r.Close()
	b, err := io.ReadAll(io.LimitReader(r, MaxManifest+1))
	if err != nil {
		return nil, fmt.Errorf("the manifest of %s: %w", s.Given, err)
	}
	return b, nil
}

// Open opens the release's file name, relative to the base location.
func (s *Source) Open(ctx context.Context, name string) (io.ReadCloser, error) {
	if err := CheckName(name); err != nil {
		return nil, err
	}
	var where string
	if s.remote {
		u, err := url.Parse(s.base)
		if err != nil {
			return nil, err
		}
		where = u.JoinPath(name).String()
	} else {
		where = filepath.Join(s.base, filepath.FromSlash(name))
	}
	r, err := s.open(ctx, where)
	if err != nil {
		return nil, fmt.Errorf("the file %s of %s: %w", name, s.Given, err)
	}
	return r, nil
}

func (s *Source) open(ctx context.Context, where string) (io.ReadCloser, error) {
	if !s.remote {
		return os.Open(where)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, where, nil)
	if err != nil {
		return nil, err
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("GET %s: %s", where, resp.Status)
	}
	return resp.Body, nil
}

// Local copies the release's file name into dir as an executable file and
// returns its path, so that it can be started whatever the source.
func (s *Source) Local(ctx context.Context, name, dir string) (string, error) {
	r, err := s.Open(ctx, name)
	if err != nil {
		return "", err
	}
	defer r.Close()
	p := filepath.Join(dir, path.Base(name))
	f, err := os.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o755)
	if err != nil {
		return "", err
	}
	if _, err := io.Copy(f, r); err != nil {
		f.Close()
		return "", fmt.Errorf("the file %s of %s: %w", name, s.Given, err)
	}
	return p, f.Close()
}

// Digest is the length and SHA-256 digest of what r gives, in 64 lowercase
// hexadecimal digits.
func Digest(r io.Reader) (int64, string, error) {
	h := sha256.New()
	n, err := io.Copy(h, r)
	if err != nil {
		return n, "", err
	}
	return n, hex.EncodeToString(h.Sum(nil)), nil
}
