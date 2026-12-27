package cases

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/buildwarden/buildwarden-specs/conformance/attach"
	"github.com/buildwarden/buildwarden-specs/conformance/registry"
	"github.com/buildwarden/buildwarden-specs/conformance/registry/origin"
	"github.com/buildwarden/buildwarden-specs/conformance/registry/standin"
	"github.com/buildwarden/buildwarden-specs/conformance/runner"
)

// driver is the driver every client case asks for. It is none that exists,
// so that a client that finds a driver elsewhere finds none of this name.
const driver = "bwstandin"

// host is the client's own platform, and otherHost one with its operating
// system and another architecture, whose file a client must not take.
var (
	host      = runtime.GOOS + "/" + runtime.GOARCH
	otherHost = runtime.GOOS + "/" + otherArch()
)

func otherArch() string {
	if runtime.GOARCH == "arm64" {
		return "amd64"
	}
	return "arm64"
}

// bench is where one case tries its client over one form of base.
type bench struct {
	t      *runner.T
	c      attach.Client
	remote bool
	dirs   []string
}

// form names the form in a message.
func (b *bench) form() string {
	if b.remote {
		return "over https"
	}
	return "in a directory"
}

// overBoth runs f with registries in directories, and then with registries
// over https: a client accepts both forms of a base (REG-1), and reads a
// file in either alike (REG-5).
func overBoth(t *runner.T, f func(b *bench)) {
	for _, remote := range []bool{false, true} {
		b := newBench(t, remote)
		f(b)
		b.clean()
	}
}

func newBench(t *runner.T, remote bool) *bench {
	return &bench{t: t, c: t.Client(), remote: remote}
}

// clean removes the registries made so far, whose drivers are each as large
// as this program. The case's end removes what is left.
func (b *bench) clean() {
	for _, d := range b.dirs {
		_ = os.RemoveAll(d)
	}
	b.dirs = nil
}

// spoken is a version of the driver contract that the client speaks, and
// unspoken one that it does not.
func (b *bench) spoken() int { return b.t.Declared().Client.SpecVersion[0] }
func (b *bench) unspoken() int {
	return slices.Max(b.t.Declared().Client.SpecVersion) + 1000
}

// build is one released build of the driver: its stand-in file, and the
// entry that a registry has for it. A case changes entry freely before it
// publishes it. An entry with no location is given that of the file in the
// registry that publishes it, with the file's digest.
type build struct {
	file  *standin.File
	entry map[string]any
}

// statement is a usable driver's, for the host.
func (b *bench) statement(version string) registry.Statement {
	return registry.Statement{
		Name: driver, Version: version, SpecVersion: registry.Integers(b.spoken()), Host: host,
		Guests: []string{"container:linux/" + runtime.GOARCH},
	}
}

// build makes a build whose driver says what its entry says.
func (b *bench) build(version string, change ...func(*registry.Statement)) *build {
	s := b.statement(version)
	for _, f := range change {
		f(&s)
	}
	return b.buildSaying(s, s)
}

// buildSaying makes a build whose entry states says, and whose driver
// states is.
func (b *bench) buildSaying(says, is registry.Statement) *build {
	f, err := b.c.StandIn(is)
	if err != nil {
		b.t.Fatalf("making a stand-in driver: %v", err)
	}
	return &build{file: f, entry: object(b.t, says)}
}

func on(host string) func(*registry.Statement) {
	return func(s *registry.Statement) { s.Host = host }
}

func speaking(versions ...int) func(*registry.Statement) {
	return func(s *registry.Statement) { s.SpecVersion = registry.Integers(versions...) }
}

func (d *build) yanked(reason string) *build {
	d.entry["yanked"] = reason
	return d
}

func (d *build) version() string { return fmt.Sprint(d.entry["version"]) }

// ran are the runs of the build's file.
func (b *bench) ran(d *build) []standin.Run { return b.c.Runs(d.file) }

// object is v as the members of a JSON object.
func object(t *runner.T, v any) map[string]any {
	j, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("%v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(j, &m); err != nil {
		t.Fatalf("%v", err)
	}
	return m
}

// site is one registry that a case makes.
type site struct {
	b *bench
	// base is what the client is given.
	base  string
	mount *origin.Mount // over https
	dir   string        // in a directory
}

func (b *bench) registry() *site {
	s := &site{b: b}
	if b.remote {
		s.mount = b.c.Mount()
		s.base = s.mount.Base
		return s
	}
	s.dir = b.t.TempDir()
	b.dirs = append(b.dirs, s.dir)
	s.base = s.dir
	return s
}

// place is where the file at rel is.
func (s *site) place(rel string) string {
	if s.b.remote {
		return s.base + "/" + rel
	}
	return filepath.Join(s.dir, filepath.FromSlash(rel))
}

// put serves body at rel.
func (s *site) put(rel string, body []byte) {
	if s.b.remote {
		s.mount.Handle(rel, serve("application/json", body))
		return
	}
	p := s.place(rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		s.b.t.Fatalf("%v", err)
	}
	if err := os.WriteFile(p, body, 0o644); err != nil {
		s.b.t.Fatalf("%v", err)
	}
}

// serve answers with body, and with the content type given, or none for "".
func serve(contentType string, body []byte) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header()["Content-Type"] = nil
		if contentType != "" {
			w.Header().Set("Content-Type", contentType)
		}
		_, _ = w.Write(body)
	})
}

// serveFile answers with a driver's file.
func serveFile(f *standin.File) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		http.ServeContent(w, r, "", time.Time{}, f.Open())
	})
}

// add puts the build's file in the registry, and gives its entry, when it
// has none, the location of it there and its digest.
func (s *site) add(d *build) {
	name := strings.ReplaceAll(fmt.Sprintf("%s-%s-%s", driver, d.version(), d.file.ID), "/", "-")
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	rel := "files/" + name
	if s.b.remote {
		s.mount.Handle(rel, serveFile(d.file))
	} else {
		p := s.place(rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			s.b.t.Fatalf("%v", err)
		}
		if err := d.file.Write(p); err != nil {
			s.b.t.Fatalf("writing a stand-in driver: %v", err)
		}
	}
	if _, ok := d.entry["location"]; !ok {
		d.entry["location"] = "../" + rel + "#sha256:" + d.file.Digest
	}
}

// file is a driver file that lists the builds, whose files the registry then
// has.
func (s *site) file(builds ...*build) map[string]any {
	entries := []any{}
	for _, d := range builds {
		s.add(d)
		entries = append(entries, d.entry)
	}
	return map[string]any{"registry_version": 1, "name": driver, "entries": entries}
}

// publish serves the driver file f, or, when it is bytes, those.
func (s *site) publish(f any) {
	body, ok := f.([]byte)
	if !ok {
		var err error
		if body, err = json.MarshalIndent(f, "", "  "); err != nil {
			s.b.t.Fatalf("%v", err)
		}
	}
	s.put(registry.DriverPlace(driver), body)
}

// with is a new registry that has the builds.
func (b *bench) with(builds ...*build) *site {
	s := b.registry()
	s.publish(s.file(builds...))
	return s
}

// asked reports whether the client asked an https registry for its driver
// file. What it read of a directory is not seen.
func (s *site) asked() bool {
	return s.mount != nil && slices.ContainsFunc(s.mount.Requests(), func(r origin.Request) bool {
		return r.Path == registry.DriverPlace(driver)
	})
}

// uri is the absolute path p of this host as a location gives it.
func uri(p string) string {
	p = filepath.ToSlash(p)
	if vol := filepath.VolumeName(p); vol != "" {
		return vol + (&url.URL{Path: p[len(vol):]}).EscapedPath()
	}
	return (&url.URL{Path: p}).EscapedPath()
}

// outcome is what the client did in one step, which what says in words.
type outcome struct {
	b    *bench
	what string
	attach.Fetched
}

// newest and version run the client's fetch and fetch_version against the
// registries whose bases are given.
func (b *bench) newest(what string, bases ...string) *outcome {
	return b.fetch(what, attach.Fetch{Name: driver, Registries: bases})
}

func (b *bench) version(what, version string, bases ...string) *outcome {
	return b.fetch(what, attach.Fetch{Name: driver, Version: version, Registries: bases})
}

func (b *bench) fetch(what string, f attach.Fetch) *outcome {
	r, err := b.c.Fetch(b.t.Context(), f)
	if err != nil {
		b.t.Fatalf("%s, %s: %v", what, b.form(), err)
	}
	if err := b.t.Context().Err(); err != nil {
		b.t.Fatalf("%s, %s: the client was still running when the case ended, after %s\nits output:\n%s", what, b.form(), r.Took.Round(time.Second), r.Output)
	}
	return &outcome{b: b, what: what, Fetched: r}
}

// failf fails the case with what the client did.
func (o *outcome) failf(format string, args ...any) {
	status := fmt.Sprintf("exited with status %d", o.Status)
	if o.Killed {
		status = "was killed after " + o.Took.Round(time.Millisecond).String()
	}
	o.b.t.Errorf("%s, %s: %s\nthe client %s and kept %d of the harness's drivers; its output:\n%s",
		o.what, o.b.form(), fmt.Sprintf(format, args...), status, len(o.Kept), o.Output)
}

// kept checks that the client fetched d, and nothing else.
func (o *outcome) kept(d *build, req string) {
	o.keptOneOf(req, d)
}

// keptOneOf checks that the client fetched one of the builds, and nothing
// else.
func (o *outcome) keptOneOf(req string, builds ...*build) {
	var want []string
	for _, d := range builds {
		if o.Status == 0 && len(o.Kept) == 1 && o.Kept[0] == d.file.ID {
			return
		}
		want = append(want, d.version())
	}
	o.failf("it was to fetch version %s (%s)", strings.Join(want, " or "), req)
}

// refused checks that the client refused: it said so by its status, by
// itself, and kept nothing.
func (o *outcome) refused(req string) {
	if o.Status == 0 || o.Killed || len(o.Kept) > 0 {
		o.failf("it was to refuse, with a status other than 0, and to keep nothing (%s)", req)
	}
}

// names checks that the client's output holds text, for a requirement that
// has a client name what it refuses, or show it. A path's separators are read
// alike, since a client on Windows may write either, or escape one.
func (o *outcome) names(what, text, req string) {
	plain := func(s string) string {
		return strings.ReplaceAll(strings.ReplaceAll(s, `\\`, `\`), `\`, "/")
	}
	if !strings.Contains(plain(o.Output), plain(text)) {
		o.failf("its output was to name %s, %q (%s)", what, text, req)
	}
}

// unread checks that the client did not ask an https registry for its driver
// file.
func (o *outcome) unread(s *site, which, req string) {
	if s.asked() {
		o.failf("it was not to read the driver file of %s (%s)", which, req)
	}
}

// onlyRegistryPlaces checks that every request the client made of s was a
// GET of one of the registry's files or of a file its entries name, with no
// query (REG-2, REG-3).
func (o *outcome) onlyRegistryPlaces(s *site) {
	if s.mount == nil {
		return
	}
	for _, r := range s.mount.Requests() {
		known := r.Path == registry.NamesFile || r.Path == registry.DriverPlace(driver) || path.Dir(r.Path) == "files"
		if !known || r.Query != "" || r.Method != http.MethodGet {
			o.failf("it asked %s of /%s, with the query %q, and that is no GET of a place of the registry's (REG-2, REG-3)", r.Method, r.Path, r.Query)
		}
	}
}
