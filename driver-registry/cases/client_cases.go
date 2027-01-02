package cases

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/buildwarden/buildwarden-specs/conformance/attach"
	"github.com/buildwarden/buildwarden-specs/conformance/registry"
	"github.com/buildwarden/buildwarden-specs/conformance/runner"
	"github.com/buildwarden/buildwarden-specs/conformance/target"
)

var clientCases = []runner.Case{
	baseForms,
	otherBases,
	noRedirectToHTTP,
	contentTypes,
	missingDriver,
	relaysUnread,
	namesFileUnneeded,
	newest,
	noneQualifies,
	exactVersion,
	yankedVersion,
	locationForms,
	digestDiffers,
	digestUnknown,
	digestAbsent,
	statementDiffers,
	badFile,
	badEntry,
	unknownMembers,
	unknownValues,
	largeFile,
	firstRegistryOwns,
	failureIsOutcome,
	noSubstitute,
	boundedWait,
}

// severalRegistries is the Applies of the cases that give a client two
// registries.
func severalRegistries(d target.Declared) string {
	if d.Client.Separator == nil {
		return "the target names no separator, so the client takes one registry"
	}
	return ""
}

var baseForms = runner.Case{
	Name:  "base-forms",
	Cites: []string{"REG-1", "REG-2", "REG-3"},
	Role:  roleClient,
	Run: func(t *runner.T) {
		overBoth(t, func(b *bench) {
			d := b.build("1.0.0")
			for _, end := range []string{"", "/"} {
				s := b.with(d)
				o := b.newest("a base followed by \""+end+"\"", s.base+end)
				o.kept(d, "REG-1, REG-2")
				o.onlyRegistryPlaces(s)
			}
		})
		// A client that refuses a base with a query or a fragment takes
		// neither from it, as one that leaves them out does.
		for _, end := range []string{"?token=1", "#part"} {
			b := newBench(t, true)
			s := b.with(b.build("1.0.0"))
			b.newest("a base followed by \""+end+"\"", s.base+end).onlyRegistryPlaces(s)
		}
	},
}

var otherBases = runner.Case{
	Name:  "refuses-other-bases",
	Cites: []string{"REG-1"},
	Role:  roleClient,
	Run: func(t *runner.T) {
		// The registry is served in plain http too, where a client that took
		// the base would find it.
		b := newBench(t, true)
		s := b.with(b.build("1.0.0"))
		for _, base := range []string{s.mount.Plain, "ftp://127.0.0.1/registry"} {
			o := b.newest("the base "+base, base)
			o.refused("REG-1")
			o.names("the base", base, "REG-1")
		}
		if n := len(s.mount.Requests()); n > 0 {
			t.Errorf("the client made %d requests of an http base, which it was to refuse (REG-1)", n)
		}
	},
}

var noRedirectToHTTP = runner.Case{
	Name:  "no-redirect-to-http",
	Cites: []string{"REG-3"},
	Role:  roleClient,
	Run: func(t *runner.T) {
		b := newBench(t, true)
		s := b.with(b.build("1.0.0"))
		file := registry.DriverPlace(driver)
		// A client that follows it finds a registry that is good but for its
		// scheme.
		plain := b.registry()
		plain.publish(s.file(b.build("1.0.0")))
		s.mount.Handle(file, http.RedirectHandler(plain.mount.Plain+"/"+file, http.StatusFound))
		b.newest("a driver file that redirects to http", s.base).refused("REG-3")
		if len(plain.mount.Requests()) > 0 {
			t.Errorf("the client followed a redirect of an https registry to http (REG-3)")
		}
	},
}

var contentTypes = runner.Case{
	Name:  "content-type-unread",
	Cites: []string{"REG-5"},
	Role:  roleClient,
	Run: func(t *runner.T) {
		for _, ct := range []string{"", "text/html; charset=iso-8859-1", "application/octet-stream"} {
			b := newBench(t, true)
			d := b.build("1.0.0")
			s := b.registry()
			body, err := json.Marshal(s.file(d))
			if err != nil {
				t.Fatalf("%v", err)
			}
			s.mount.Handle(registry.DriverPlace(driver), serve(ct, body))
			b.newest("a driver file whose Content-Type is \""+ct+"\"", s.base).kept(d, "REG-5")
		}
	},
}

// missingDriver sees that a registry that does not have the name, and one
// that fails, give no driver. That a client tells the two apart shows only
// where another registry follows (failure-is-the-outcome).
var missingDriver = runner.Case{
	Name:  "no-such-driver",
	Cites: []string{"REG-4"},
	Role:  roleClient,
	Run: func(t *runner.T) {
		overBoth(t, func(b *bench) {
			s := b.registry()
			s.put(registry.NamesFile, []byte(`{"registry_version": 1, "names": []}`))
			b.newest("a registry that does not have the driver", s.base).refused("REG-4")
			for _, f := range b.failures() {
				b.newest(f.what, f.site.base).refused("REG-4")
			}
		})
	},
}

// failure is a registry that fails, which is not one that does not have the
// name.
type failure struct {
	what string
	site *site
}

// failures are registries that each fail in one way.
func (b *bench) failures() []failure {
	malformed := b.registry()
	malformed.publish([]byte("not JSON"))
	fs := []failure{{"a driver file that is not JSON", malformed}}
	if !b.remote {
		// A directory cannot be read as a file by any user on any system.
		s := b.registry()
		if err := os.MkdirAll(s.place(registry.DriverPlace(driver)), 0o755); err != nil {
			b.t.Fatalf("%v", err)
		}
		return append(fs, failure{"a driver file that cannot be read", s})
	}
	for _, status := range []int{http.StatusInternalServerError, http.StatusForbidden} {
		s := b.registry()
		s.mount.HandleRest(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status) }))
		fs = append(fs, failure{"a registry that answers " + http.StatusText(status), s})
	}
	// Nothing listens on port 1.
	s := b.registry()
	s.base = "https://127.0.0.1:1/registry"
	return append(fs, failure{"a registry that no connection reaches", s})
}

// relaysUnread sees requests, so it is over https alone.
var relaysUnread = runner.Case{
	Name:  "relays-unread",
	Cites: []string{"REG-6"},
	Role:  roleClient,
	Run: func(t *runner.T) {
		b := newBench(t, true)
		d := b.build("1.0.0")
		s := b.with(d)
		s.put(registry.RelaysFile, []byte(`{"registry_version": 1, "names": []}`))
		b.newest("a registry that has a relays.json", s.base).kept(d, "REG-6")
		for _, r := range s.mount.Requests() {
			if r.Path == registry.RelaysFile || strings.HasPrefix(r.Path, registry.RelaysDir+"/") {
				t.Errorf("the client read /%s, whose place is reserved (REG-6)", r.Path)
			}
		}
	},
}

var namesFileUnneeded = runner.Case{
	Name:  "names-file-unneeded",
	Cites: []string{"REG-9"},
	Role:  roleClient,
	Run: func(t *runner.T) {
		overBoth(t, func(b *bench) {
			d := b.build("1.0.0")
			s := b.with(d)
			b.newest("a registry with no names file", s.base).kept(d, "REG-9")
			s.put(registry.NamesFile, []byte(`{"registry_version": 1, "names": []}`))
			b.newest("a names file that leaves the driver out", s.base).kept(d, "REG-9")
		})
	},
}

// newest gives a client, in two orders, the newest entry it may take among
// newer ones that it may not, each for one reason.
var newest = runner.Case{
	Name:  "newest",
	Cites: []string{"REG-13", "REG-32", "REG-34"},
	Role:  roleClient,
	Run: func(t *runner.T) {
		overBoth(t, func(b *bench) {
			want := b.build("1.10.0", speaking(b.unspoken(), b.spoken()))
			// The precedence of rc.10 is above rc.9's, which the order of their
			// characters is not, as 1.10.0's is above 1.9.0's.
			pre := b.build("2.0.0-rc.10")
			builds := []*build{
				b.build("1.9.0"),
				b.build("2.0.0-rc.9"),
				b.build("1.10.1").yanked("withdrawn by its author"),
				want,
				b.build("1.11.0", on(otherHost)),
				pre,
				b.build("1.12.0", speaking(b.unspoken())),
				b.build("3.0.0-rc.1", on(otherHost)),
				b.build("1.2.0"),
			}
			ok := []*build{want}
			if t.Declared().Client.Prerelease {
				ok = append(ok, pre)
			}
			for _, order := range []string{"one order", "the reverse order"} {
				b.newest("a registry with an entry of each kind, in "+order, b.with(builds...).base).
					keptOneOf("REG-13, REG-32, REG-34", ok...)
				slices.Reverse(builds)
				b.clean()
			}
		})
	},
}

var noneQualifies = runner.Case{
	Name:  "none-qualifies",
	Cites: []string{"REG-32", "REG-34"},
	Role:  roleClient,
	Run: func(t *runner.T) {
		overBoth(t, func(b *bench) {
			for _, s := range []struct {
				what string
				d    *build
			}{
				{"a registry whose one entry is yanked", b.build("1.0.0").yanked("withdrawn by its author")},
				{"a registry whose one entry is another host's", b.build("1.0.0", on(otherHost))},
				{"a registry whose one entry speaks no version of the contract the client speaks", b.build("1.0.0", speaking(b.unspoken()))},
			} {
				b.newest(s.what, b.with(s.d).base).refused("REG-32, REG-34")
				b.clean()
			}
			pre := b.build("1.0.0-rc.1")
			o := b.newest("a registry whose one entry is a pre-release", b.with(pre).base)
			if t.Declared().Client.Prerelease && o.Status == 0 {
				o.kept(pre, "REG-32")
			} else {
				o.refused("REG-32")
			}
		})
	},
}

var exactVersion = runner.Case{
	Name:  "exact-version",
	Cites: []string{"REG-33"},
	Role:  roleClient,
	Run: func(t *runner.T) {
		overBoth(t, func(b *bench) {
			older, pre := b.build("1.0.0"), b.build("1.1.0-rc.1")
			s := b.with(b.build("1.0.0", on(otherHost)), older, pre, b.build("1.1.0"), b.build("1.2.0", on(otherHost)))
			b.version("a version that is not the newest", older.version(), s.base).kept(older, "REG-33")
			b.version("a pre-release", pre.version(), s.base).kept(pre, "REG-33")
			b.version("a version the registry has not", "1.0.1", s.base).refused("REG-33")
			b.version("a version the registry has for another host alone", "1.2.0", s.base).refused("REG-33")
		})
	},
}

var yankedVersion = runner.Case{
	Name:  "yanked-version",
	Cites: []string{"REG-33"},
	Role:  roleClient,
	Run: func(t *runner.T) {
		overBoth(t, func(b *bench) {
			const reason = "it loses the last line of a build"
			yanked := b.build("1.0.0").yanked(reason)
			s := b.with(yanked, b.build("1.1.0"))
			o := b.version("a yanked version, asked for", yanked.version(), s.base)
			o.names("the reason", reason, "REG-33")
			// It may use the entry, or not.
			if o.Status == 0 {
				o.kept(yanked, "REG-33")
			} else {
				o.refused("REG-33")
			}
		})
	},
}

// locationForms has each form of location that a registry may give, and the
// one that a registry read over the network may not.
var locationForms = runner.Case{
	Name:  "location-forms",
	Cites: []string{"REG-24"},
	Role:  roleClient,
	Run: func(t *runner.T) {
		overBoth(t, func(b *bench) {
			far := b.build("1.0.0")
			m := b.c.Mount()
			m.Handle("driver", serveFile(far.file))
			far.entry["location"] = m.Base + "/driver#sha256:" + far.file.Digest
			b.newest("a location that is an https URL", b.with(far).base).kept(far, "REG-24")

			local := b.build("1.0.0")
			p := filepath.Join(t.TempDir(), "driver.exe")
			if err := local.file.Write(p); err != nil {
				t.Fatalf("writing a stand-in driver: %v", err)
			}
			local.entry["location"] = uri(p) + "#sha256:" + local.file.Digest
			o := b.newest("a location that is an absolute path of this host", b.with(local).base)
			if !b.remote {
				o.kept(local, "REG-24")
				return
			}
			o.refused("REG-24")
			if n := len(b.ran(local)); n > 0 {
				o.failf("it ran a file of its own host that a registry over https named (REG-24)")
			}
		})
	},
}

// elsewhere gives the build an https location whatever the registry's form,
// so that the location in the entry and the file's place are one text.
func (b *bench) elsewhere(d *build, digest string) string {
	m := b.c.Mount()
	m.Handle("driver", serveFile(d.file))
	d.entry["location"] = m.Base + "/driver#" + digest
	return m.Base + "/driver"
}

var digestDiffers = runner.Case{
	Name:  "digest-differs",
	Cites: []string{"REG-26", "REG-41"},
	Role:  roleClient,
	Run: func(t *runner.T) {
		overBoth(t, func(b *bench) {
			bad, older := b.build("1.1.0"), b.build("1.0.0")
			stated := b.build("1.1.0").file.Digest
			loc := b.elsewhere(bad, "sha256:"+stated)
			o := b.newest("a file whose digest is not its entry's, beside an older entry that is good", b.with(bad, older).base)
			o.refused("REG-26, REG-41")
			o.names("the location", loc, "REG-26")
			o.names("the entry's digest", stated, "REG-26")
			o.names("the file's digest", bad.file.Digest, "REG-26")
			if n := len(b.ran(bad)); n > 0 {
				o.failf("it ran the file, %d times, before it compared the digests (REG-26)", n)
			}
		})
	},
}

var digestUnknown = runner.Case{
	Name:  "digest-of-another-form",
	Cites: []string{"REG-26"},
	Role:  roleClient,
	Run: func(t *runner.T) {
		overBoth(t, func(b *bench) {
			for _, f := range []func(digest string) string{
				func(string) string { return "sha512:" + strings.Repeat("0", 128) },
				func(d string) string { return "sha256:" + strings.ToUpper(d) },
				func(d string) string { return d },
			} {
				d := b.build("1.0.0")
				digest := f(d.file.Digest)
				b.elsewhere(d, digest)
				o := b.newest("a location whose fragment is "+digest, b.with(d).base)
				o.refused("REG-26")
				if n := len(b.ran(d)); n > 0 {
					o.failf("it ran the file (REG-26)")
				}
			}
		})
	},
}

var digestAbsent = runner.Case{
	Name:  "digest-absent",
	Cites: []string{"REG-27"},
	Role:  roleClient,
	Run: func(t *runner.T) {
		overBoth(t, func(b *bench) {
			d := b.build("1.1.0")
			s := b.registry()
			f := s.file(d, b.build("1.0.0"))
			d.entry["location"], _, _ = strings.Cut(d.entry["location"].(string), "#")
			s.publish(f)
			b.newest("a newest entry with no digest", s.base).kept(d, "REG-27")
		})
	},
}

var statementDiffers = runner.Case{
	Name:  "statement-differs",
	Cites: []string{"REG-28"},
	Role:  roleClient,
	Run: func(t *runner.T) {
		overBoth(t, func(b *bench) {
			for _, m := range []struct {
				member string
				change func(*registry.Statement)
			}{
				{"name", func(s *registry.Statement) { s.Name = "other" }},
				{"version", func(s *registry.Statement) { s.Version = "1.0.1" }},
				{"spec_version", func(s *registry.Statement) { s.SpecVersion = append(s.SpecVersion, registry.Integers(b.unspoken())...) }},
				{"host", on(otherHost)},
				{"guests", func(s *registry.Statement) { s.Guests = append(s.Guests, "vm:linux/amd64") }},
				{"external", func(s *registry.Statement) {
					s.External = &registry.External{Executables: []string{"bwstandin-runtime"}}
				}},
			} {
				says := b.statement("1.0.0")
				is := b.statement("1.0.0")
				m.change(&is)
				o := b.newest("a driver whose "+m.member+" is not its entry's", b.with(b.buildSaying(says, is)).base)
				o.refused("REG-28")
				o.names("the member", m.member, "REG-28")
				b.clean()
			}
		})
	},
}

// bad runs the client against a registry whose driver file is made of a
// good one, with an entry the client could use, by spoil, and checks that
// it refuses the whole file and names it.
func (b *bench) bad(what string, spoil func(file map[string]any) any) {
	s := b.registry()
	good := b.build("1.0.0")
	s.publish(spoil(s.file(good)))
	o := b.newest(what, s.base)
	o.refused("REG-38")
	o.names("the file's place", s.place(registry.DriverPlace(driver)), "REG-38")
	b.clean()
}

var badFile = runner.Case{
	Name:  "refuses-a-bad-file",
	Cites: []string{"REG-5", "REG-38"},
	Role:  roleClient,
	Run: func(t *runner.T) {
		text := func(f map[string]any) []byte {
			b, err := json.Marshal(f)
			if err != nil {
				t.Fatalf("%v", err)
			}
			return b
		}
		set := func(k string, v any) func(map[string]any) any {
			return func(f map[string]any) any { f[k] = v; return f }
		}
		without := func(k string) func(map[string]any) any {
			return func(f map[string]any) any { delete(f, k); return f }
		}
		overBoth(t, func(b *bench) {
			for _, s := range []struct {
				what  string
				spoil func(map[string]any) any
			}{
				{"a driver file with a byte order mark", func(f map[string]any) any { return append([]byte("\xef\xbb\xbf"), text(f)...) }},
				{"a driver file that is not UTF-8", func(f map[string]any) any {
					f["note"] = "NOTE"
					return []byte(strings.Replace(string(text(f)), "NOTE", "\xff", 1))
				}},
				{"a driver file followed by a second value", func(f map[string]any) any { return append(text(f), " {}"...) }},
				{"a driver file that is an array", func(f map[string]any) any { return []any{f} }},
				{"a driver file with no registry_version", without("registry_version")},
				{"a driver file with no name", without("name")},
				{"a driver file with no entries", without("entries")},
				{"a driver file of registry_version 2", set("registry_version", 2)},
				{"a driver file whose registry_version is a string", set("registry_version", "1")},
				{"a driver file of another name", set("name", "other")},
			} {
				b.bad(s.what, s.spoil)
			}
		})
	},
}

// badEntry puts beside a good entry of the host one that breaks a
// requirement and is of another host's, so that a client which looks only at
// the entries it could use passes over it.
var badEntry = runner.Case{
	Name:  "refuses-a-file-with-a-bad-entry",
	Cites: []string{"REG-38"},
	Role:  roleClient,
	Run: func(t *runner.T) {
		set := func(k string, v any) func(map[string]any) {
			return func(e map[string]any) { e[k] = v }
		}
		overBoth(t, func(b *bench) {
			for _, s := range []struct {
				what  string
				spoil func(entry map[string]any)
			}{
				{"an entry with no location", func(e map[string]any) { delete(e, "location") }},
				{"an entry of another name (REG-11)", set("name", "other")},
				{"an entry whose version has a leading v (REG-14)", set("version", "v0.9.0")},
				{"an entry whose version has build metadata (REG-14)", set("version", "0.9.0+1")},
				{"an entry with no spec_version in its array (REG-15)", set("spec_version", []int{})},
				{"an entry whose host is no platform (REG-16)", set("host", "linux")},
				{"an entry with no guest (REG-17)", set("guests", []string{})},
				{"an entry with a guest of another kind (REG-17)", set("guests", []string{"jail:linux/amd64"})},
				{"an entry whose relay has no forms (REG-18)", set("relay", map[string]any{"spec_version": []int{1}})},
				{"an entry whose external program is a path (REG-20)", set("external", map[string]any{"executables": []string{"/usr/bin/qemu"}})},
				{"an entry whose instructions are an http URL (REG-21)", set("external", map[string]any{"instructions": "http://drivers.invalid/"})},
				{"an entry whose location is an http URL (REG-23)", set("location", "http://drivers.invalid/driver")},
				{"an entry whose digest is another algorithm's (REG-25)", set("location", "https://drivers.invalid/driver#md5:00")},
				{"an entry whose yanked is empty (REG-29)", set("yanked", "")},
			} {
				b.bad(s.what, func(f map[string]any) any {
					e := object(t, b.statement("0.9.0"))
					e["host"], e["location"] = otherHost, "https://drivers.invalid/driver"
					s.spoil(e)
					f["entries"] = append(f["entries"].([]any), e)
					return f
				})
			}
			b.bad("two entries of one version and one host (REG-12)", func(f map[string]any) any {
				e := object(t, b.statement("0.9.0"))
				e["host"], e["location"] = otherHost, "https://drivers.invalid/driver"
				f["entries"] = append(f["entries"].([]any), e, e)
				return f
			})
		})
	},
}

var unknownMembers = runner.Case{
	Name:  "ignores-unknown-members",
	Cites: []string{"REG-39"},
	Role:  roleClient,
	Run: func(t *runner.T) {
		overBoth(t, func(b *bench) {
			d := b.build("1.0.0", func(s *registry.Statement) {
				s.External = &registry.External{Instructions: "https://drivers.invalid/bwstandin"}
			})
			// The driver states none of these, and a client that ignores a
			// member does not compare it either (REG-28).
			d.entry["x_reviewed"] = true
			d.entry["external"].(map[string]any)["x_since"] = []any{"1.0.0"}
			s := b.registry()
			f := s.file(d)
			f["x_generated"] = map[string]any{"by": "the harness"}
			s.publish(f)
			b.newest("a member that no version names in the file, an entry and its external", s.base).kept(d, "REG-39")
		})
	},
}

var unknownValues = runner.Case{
	Name:  "passes-over-unknown-values",
	Cites: []string{"REG-40"},
	Role:  roleClient,
	Run: func(t *runner.T) {
		overBoth(t, func(b *bench) {
			d := b.build("1.0.0")
			relay := b.build("1.2.0", on(otherHost))
			relay.entry["relay"] = map[string]any{"forms": []string{"teleport"}, "spec_version": []int{b.unspoken()}}
			s := b.with(
				b.build("1.4.0", on("plan10/riscv128")),
				b.build("1.3.0", on(otherHost), func(s *registry.Statement) { s.Guests = []string{"vm:plan10/riscv128"} }),
				relay,
				b.build("1.1.0", speaking(b.unspoken())),
				d,
			)
			b.newest("entries of a platform, a guest, a relay form and a spec_version that no client knows", s.base).kept(d, "REG-40")
		})
	},
}

var largeFile = runner.Case{
	Name:  "accepts-4-mib",
	Cites: []string{"REG-42"},
	Role:  roleClient,
	Run: func(t *runner.T) {
		overBoth(t, func(b *bench) {
			d := b.build("1.0.0")
			s := b.registry()
			f := s.file(d)
			f["x_padding"] = ""
			body, err := json.Marshal(f)
			if err != nil {
				t.Fatalf("%v", err)
			}
			f["x_padding"] = strings.Repeat("x", registry.MaxFile-len(body))
			if body, err = json.Marshal(f); err != nil {
				t.Fatalf("%v", err)
			}
			s.publish(body)
			b.newest("a driver file of exactly 4 MiB", s.base).kept(d, "REG-42")
		})
	},
}

var firstRegistryOwns = runner.Case{
	Name:    "first-registry-owns",
	Cites:   []string{"REG-4", "REG-35"},
	Role:    roleClient,
	Applies: severalRegistries,
	Run: func(t *runner.T) {
		overBoth(t, func(b *bench) {
			d := b.build("1.0.0")
			b.newest("a first registry that does not have the driver", b.registry().base, b.with(d).base).kept(d, "REG-4, REG-35")

			first := b.build("1.0.0")
			second := b.with(b.build("2.0.0"))
			o := b.newest("a second registry with a newer entry", b.with(first).base, second.base)
			o.kept(first, "REG-35")
			o.unread(second, "the second registry", "REG-35")

			second = b.with(b.build("2.0.0"))
			o = b.newest("a first registry that has the driver for another host alone", b.with(b.build("1.0.0", on(otherHost))).base, second.base)
			o.refused("REG-35")
			o.unread(second, "the second registry", "REG-35")

			second = b.with(b.build("2.0.0"))
			o = b.version("a version that the second registry alone has", "2.0.0", b.with(b.build("1.0.0")).base, second.base)
			o.refused("REG-35")
			o.unread(second, "the second registry", "REG-35")
		})
	},
}

var failureIsOutcome = runner.Case{
	Name:    "failure-is-the-outcome",
	Cites:   []string{"REG-4", "REG-36"},
	Role:    roleClient,
	Applies: severalRegistries,
	Run: func(t *runner.T) {
		overBoth(t, func(b *bench) {
			for _, f := range b.failures() {
				second := b.with(b.build("1.0.0"))
				o := b.newest(f.what+", before one that has the driver", f.site.base, second.base)
				o.refused("REG-4, REG-36")
				o.unread(second, "the second registry", "REG-36")
			}
		})
	},
}

var noSubstitute = runner.Case{
	Name:    "no-substitute-from-another-registry",
	Cites:   []string{"REG-41"},
	Role:    roleClient,
	Applies: severalRegistries,
	Run: func(t *runner.T) {
		overBoth(t, func(b *bench) {
			stated := b.statement("1.0.0")
			lying := stated
			lying.Guests = []string{"vm:linux/amd64"}
			for _, s := range []struct {
				what string
				d    *build
			}{
				{"a file whose digest is not its entry's", func() *build {
					d := b.build("1.0.0")
					b.elsewhere(d, "sha256:"+strings.Repeat("0", 64))
					return d
				}()},
				{"a driver that states other guests than its entry", b.buildSaying(stated, lying)},
			} {
				second := b.with(b.build("1.0.0"))
				o := b.newest(s.what+", before a registry with a good one", b.with(s.d).base, second.base)
				o.refused("REG-41")
				o.unread(second, "the second registry", "REG-41")
			}
		})
	},
}

// waitGrace is how long after its declared timeout a client may still take
// to end: to start, to notice and to say so. It is a constant of a release of
// the suite.
const waitGrace = 10 * time.Second

// boundedWait checks the bound on a registry file, the one a target
// declares, on a response that begins and never ends: a client that bounds
// the wait for its start alone waits for ever.
var boundedWait = runner.Case{
	Name:  "bounded-wait",
	Cites: []string{"REG-44"},
	Role:  roleClient,
	Applies: func(d target.Declared) string {
		if d.Client.Timeout == "" {
			return "the target declares no timeout"
		}
		return ""
	},
	Run: func(t *runner.T) {
		b := newBench(t, true)
		s := b.with(b.build("1.0.0"))
		s.mount.Handle(registry.DriverPlace(driver), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`{"registry_version": 1,`))
			_ = http.NewResponseController(w).Flush()
			<-r.Context().Done()
		}))
		bases := []string{s.base}
		if severalRegistries(t.Declared()) == "" {
			// The bound's passing is an error of REG-4, and so the outcome.
			bases = append(bases, b.with(b.build("1.0.0")).base)
		}
		bound := t.Declared().Client.Bound()
		o := b.fetch("a driver file that stops midway", attach.Fetch{Name: driver, Registries: bases, Limit: bound + waitGrace})
		if o.Killed {
			o.failf("it was to stop waiting within its declared timeout of %s (REG-44)", bound)
			return
		}
		o.refused("REG-44")
	},
}
