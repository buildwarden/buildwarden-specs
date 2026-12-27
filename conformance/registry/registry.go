// Package registry is the harness's model of a driver registry, written from
// driver-registry/v1.md: the two kinds of file one serves, and a source that
// reads them from a base, a directory or an https URL. It judges nothing: a
// file is the bytes its place gives, and what is wrong with them is for the
// suite to say.
//
// Around it, origin serves registries over https for a client under test,
// standin makes the driver files their entries name, fixture writes the
// registries, and modelclient is the client, that the suite is tested
// against.
package registry

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// The places of a registry's files under its base (REG-2, REG-6).
const (
	NamesFile  = "drivers.json"
	DriversDir = "drivers"
	RelaysFile = "relays.json"
	RelaysDir  = "relays"
)

// DriverPlace is the place of the driver file of name.
func DriverPlace(name string) string { return DriversDir + "/" + name + ".json" }

// Limits of the model. MaxFile is the document's (REG-42); ReadLimit is a
// constant of a harness release.
const (
	// MaxFile is the largest file a registry serves.
	MaxFile = 4 << 20
	// ReadLimit bounds the read of one file, in a directory and over https.
	ReadLimit = 30 * time.Second
)

// Integer is an integer as a registry's file writes it. The document bounds
// none, and JSON may write 1 as 1.0, so no int of Go's holds every one that a
// file which conforms can have.
type Integer = json.Number

// Integers are ns as a file has them.
func Integers(ns ...int) []Integer {
	out := make([]Integer, len(ns))
	for i, n := range ns {
		out[i] = Integer(strconv.Itoa(n))
	}
	return out
}

// Names is a names file.
type Names struct {
	RegistryVersion Integer  `json:"registry_version"`
	Names           []string `json:"names"`
}

// Driver is a driver file.
type Driver struct {
	RegistryVersion Integer `json:"registry_version"`
	Name            string  `json:"name"`
	Entries         []Entry `json:"entries"`
}

// Statement is what a driver says of itself, with an entry's members and
// their meaning. An entry's relay is not here: the driver contract's
// describe has no such member.
type Statement struct {
	Name        string    `json:"name"`
	Version     string    `json:"version"`
	SpecVersion []Integer `json:"spec_version"`
	Host        string    `json:"host"`
	Guests      []string  `json:"guests"`
	External    *External `json:"external,omitempty"`
}

// External is what must be on the host that a client does not install.
type External struct {
	Executables  []string `json:"executables,omitempty"`
	Services     []string `json:"services,omitempty"`
	Instructions string   `json:"instructions,omitempty"`
}

// Entry is one entry of a driver file.
type Entry struct {
	Statement
	Relay    *Relay `json:"relay,omitempty"`
	Location string `json:"location"`
	Yanked   string `json:"yanked,omitempty"`
}

// Relay is what the driver can launch of the relay's release forms.
type Relay struct {
	Forms       []string  `json:"forms"`
	SpecVersion []Integer `json:"spec_version"`
}

// ErrMissing is wrapped by Read's error for a file the registry does not
// have: its place answers 404, or no file exists there (REG-4).
var ErrMissing = errors.New("the registry has no such file")

// Source reads the files of one registry. A file is read once, whatever
// number of cases ask for it.
type Source struct {
	// Base is the base as it was given, which every error names.
	Base string

	dir    string // a directory base's directory
	remote string // an https base, with no trailing slash
	client *http.Client

	mu    sync.Mutex
	files map[string]read
}

type read struct {
	body []byte
	err  error
}

// Open makes the source of base, an https URL or the path of a directory,
// which is relative to dir. Over https it trusts the host's roots, or roots
// alone when it is not nil, which only the harness's own tests give.
func Open(base, dir string, roots *tls.Config) (*Source, error) {
	s := &Source{Base: base, files: map[string]read{}}
	if strings.Contains(base, "://") {
		u, err := url.Parse(base)
		if err != nil {
			return nil, err
		}
		if u.Scheme != "https" {
			return nil, fmt.Errorf("%s is a URL that is not https", base)
		}
		s.remote = strings.TrimRight(base, "/")
		tr := http.DefaultTransport.(*http.Transport).Clone()
		tr.TLSClientConfig = roots
		s.client = &http.Client{Transport: tr, CheckRedirect: func(r *http.Request, via []*http.Request) error {
			// A client does not follow one to another scheme (REG-3), so a
			// registry that sends one serves it nothing.
			if r.URL.Scheme != "https" {
				return fmt.Errorf("it redirects to %s, which is not https (REG-3)", r.URL)
			}
			if len(via) >= 10 {
				return errors.New("it redirects more than 10 times")
			}
			return nil
		}}
		return s, nil
	}
	s.dir = filepath.FromSlash(base)
	if !filepath.IsAbs(s.dir) {
		s.dir = filepath.Join(dir, s.dir)
	}
	fi, err := os.Stat(s.dir)
	if err != nil {
		return nil, err
	}
	if !fi.IsDir() {
		return nil, fmt.Errorf("%s is not a directory", s.dir)
	}
	return s, nil
}

// Remote says that the base is an https URL.
func (s *Source) Remote() bool { return s.remote != "" }

// Place is where the file at rel is, for a message.
func (s *Source) Place(rel string) string {
	if s.Remote() {
		return s.remote + "/" + rel
	}
	return filepath.Join(s.dir, filepath.FromSlash(rel))
}

// Read is the file at rel under the base: at most MaxFile bytes and one
// more, which says that it is larger. An error wraps ErrMissing when the
// registry does not have the file, and names the file's place.
func (s *Source) Read(ctx context.Context, rel string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r, ok := s.files[rel]; ok {
		return r.body, r.err
	}
	rctx, cancel := context.WithTimeoutCause(ctx, ReadLimit, fmt.Errorf("it was not read within %s", ReadLimit))
	defer cancel()
	body, err := s.read(rctx, rel)
	if err != nil {
		body, err = nil, fmt.Errorf("%s: %w", s.Place(rel), err)
	}
	// A read that the case's own end cut short says nothing of the file.
	if ctx.Err() == nil {
		s.files[rel] = read{body, err}
	}
	return body, err
}

func (s *Source) read(ctx context.Context, rel string) ([]byte, error) {
	if !s.Remote() {
		// Nothing interrupts the open of a FIFO that no one writes to, or a
		// read from a network file system that is gone, so the wait for it is
		// what ends: the goroutine is left to it.
		done := make(chan read, 1)
		go func() {
			body, err := readFile(s.Place(rel))
			done <- read{body, err}
		}()
		select {
		case r := <-done:
			return r.body, r.err
		case <-ctx.Done():
			return nil, context.Cause(ctx)
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.Place(rel), nil)
	if err != nil {
		return nil, err
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
		return io.ReadAll(io.LimitReader(resp.Body, MaxFile+1))
	case http.StatusNotFound:
		return nil, ErrMissing
	}
	return nil, fmt.Errorf("it answers %s", resp.Status)
}

func readFile(name string) ([]byte, error) {
	f, err := os.Open(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ErrMissing
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, MaxFile+1))
}

// Exists reports whether anything is at rel under a directory base.
func (s *Source) Exists(rel string) (bool, error) {
	_, err := os.Lstat(s.Place(rel))
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

// DriverFiles are the names a directory base has a driver file for: every
// file drivers/<name>.json, sorted. A base over https cannot be listed.
func (s *Source) DriverFiles() ([]string, error) {
	es, err := os.ReadDir(s.Place(DriversDir))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range es {
		if name, ok := strings.CutSuffix(e.Name(), ".json"); ok {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out, nil
}

// Close ends the source's idle connections.
func (s *Source) Close() {
	if s.client != nil {
		s.client.CloseIdleConnections()
	}
}
