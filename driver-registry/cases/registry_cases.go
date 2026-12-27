package cases

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/buildwarden/buildwarden-specs/conformance/registry"
	"github.com/buildwarden/buildwarden-specs/conformance/runner"
	driverregistry "github.com/buildwarden/buildwarden-specs/driver-registry"
)

// The specification's schemas.
const (
	namesSchema  = "v1.names.schema.json"
	driverSchema = "v1.driver.schema.json"
)

// encoding checks what every registry file is: one JSON value in UTF-8 with
// no byte order mark (REG-5), of at most 4 MiB (REG-42).
func encoding(body []byte) error {
	switch {
	case len(body) > registry.MaxFile:
		return fmt.Errorf("it is over %d bytes (REG-42)", registry.MaxFile)
	case bytes.HasPrefix(body, []byte("\xef\xbb\xbf")):
		return errors.New("it starts with a byte order mark (REG-5)")
	case !utf8.Valid(body):
		return errors.New("it is not UTF-8 (REG-5)")
	case !json.Valid(body):
		return errors.New("it is not one JSON value (REG-5)")
	}
	return nil
}

// decode decodes a registry's file into its model v. Every number stays as
// it is written, in a member the document does not name as well, so one of
// any size is taken (REG-15, REG-39), and 1.0 is, as the schemas do.
//
// It goes through a map because Go also takes a member "Names" for names. A
// map is written in the order of its keys, where the document's lowercase
// name comes after such a one, and the last is what v gets.
func decode(body []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(body))
	d.UseNumber()
	var value any
	if err := d.Decode(&value); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return errors.New("something follows its JSON value")
	}
	b, err := json.Marshal(value)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

// names reads and decodes the names file, failing the case when it cannot.
func names(t *runner.T) []string {
	src := t.Registry()
	body, err := src.Read(t.Context(), registry.NamesFile)
	if err != nil {
		t.Fatalf("the names file (REG-2): %v", err)
	}
	var n registry.Names
	if err := decode(body, &n); err != nil {
		t.Fatalf("the names file %s cannot be read, so the registry's drivers are not known: %v", src.Place(registry.NamesFile), err)
	}
	return n.Names
}

// driverFile reads the driver file of name, which came from a registry's own
// file. A name that is no driver's may be a path that leads out of the
// registry, so nothing is read for it: the registry has no driver file of it.
func driverFile(t *runner.T, name string) ([]byte, error) {
	if !driverName.MatchString(name) {
		return nil, fmt.Errorf("it is no driver's name (REG-11): %w", registry.ErrMissing)
	}
	return t.Registry().Read(t.Context(), registry.DriverPlace(name))
}

// eachDriver gives f the place and the bytes of each driver file the
// registry has: those its names file names and, in a directory, those that
// are there. A file that cannot be read fails the case, but for one that is
// missing, which is names-match-files' to report.
func eachDriver(t *runner.T, f func(name, place string, body []byte)) {
	src := t.Registry()
	all := names(t)
	if !src.Remote() {
		there, err := src.DriverFiles()
		if err != nil {
			t.Fatalf("%v", err)
		}
		all = append(all, there...)
		slices.Sort(all)
		all = slices.Compact(all)
	}
	for _, name := range all {
		body, err := driverFile(t, name)
		switch {
		case errors.Is(err, registry.ErrMissing):
		case err != nil:
			t.Errorf("reading a driver file: %v", err)
		default:
			f(name, src.Place(registry.DriverPlace(name)), body)
		}
	}
}

// eachDecoded is eachDriver for the cases that look inside a file. One that
// is not of the form's shape is left to driver-files, which every run has
// and which fails for it.
func eachDecoded(t *runner.T, f func(name, place string, d registry.Driver)) {
	eachDriver(t, func(name, place string, body []byte) {
		var d registry.Driver
		if err := decode(body, &d); err != nil {
			t.Errorf("%s cannot be checked, since it is not a driver file (see the case %s): %v", place, driverFilesName, err)
			return
		}
		f(name, place, d)
	})
}

var driverName = regexp.MustCompile(`^[a-z][a-z0-9]{0,31}$`)

var namesFile = runner.Case{
	Name:  "names-file",
	Cites: []string{"REG-5", "REG-7", "REG-42"},
	Role:  roleRegistry,
	Run: func(t *runner.T) {
		src := t.Registry()
		place := src.Place(registry.NamesFile)
		body, err := src.Read(t.Context(), registry.NamesFile)
		if err != nil {
			t.Fatalf("the names file (REG-7): %v", err)
		}
		if err := encoding(body); err != nil {
			t.Fatalf("%s: %v", place, err)
		}
		if err := driverregistry.Spec.Validate(namesSchema, body); err != nil {
			t.Fatalf("%s (REG-7): %v", place, err)
		}
		ns := names(t)
		for i := 1; i < len(ns); i++ {
			// Go orders strings by their bytes, as the document does.
			if ns[i-1] > ns[i] {
				t.Errorf("%s: %q comes before %q, and names is in ascending order of their bytes (REG-7)", place, ns[i-1], ns[i])
			}
		}
	},
}

// namesMatchFiles checks both ways in a directory. Over https nothing lists
// what a registry serves, so a file that no name leads to is not found.
var namesMatchFiles = runner.Case{
	Name:  "names-match-files",
	Cites: []string{"REG-8"},
	Role:  roleRegistry,
	Run: func(t *runner.T) {
		src := t.Registry()
		ns := names(t)
		for _, n := range ns {
			if _, err := driverFile(t, n); err != nil {
				t.Errorf("names has %q, and the registry has no driver file for it (REG-8): %v", n, err)
			}
		}
		if src.Remote() {
			return
		}
		there, err := src.DriverFiles()
		if err != nil {
			t.Fatalf("%v", err)
		}
		for _, n := range there {
			if !slices.Contains(ns, n) {
				t.Errorf("the registry has the driver file %s, and names has no %q (REG-8)", src.Place(registry.DriverPlace(n)), n)
			}
		}
	},
}

const driverFilesName = "driver-files"

// driverFiles holds each driver file to its schema, which states what these
// requirements have of a file's form. What a schema cannot state has a case
// of its own below.
var driverFiles = runner.Case{
	Name:  driverFilesName,
	Cites: []string{"REG-5", "REG-10", "REG-14", "REG-15", "REG-16", "REG-17", "REG-18", "REG-19", "REG-20", "REG-29", "REG-42"},
	Role:  roleRegistry,
	Run: func(t *runner.T) {
		eachDriver(t, func(_, place string, body []byte) {
			if err := encoding(body); err != nil {
				t.Errorf("%s: %v", place, err)
			} else if err := driverregistry.Spec.Validate(driverSchema, body); err != nil {
				t.Errorf("%s (REG-10, REG-14 to REG-20, REG-29): %v", place, err)
			}
		})
	},
}

var driverNames = runner.Case{
	Name:  "driver-names",
	Cites: []string{"REG-11"},
	Role:  roleRegistry,
	Run: func(t *runner.T) {
		src := t.Registry()
		ns := names(t)
		if !src.Remote() {
			there, err := src.DriverFiles()
			if err != nil {
				t.Fatalf("%v", err)
			}
			ns = append(ns, there...)
		}
		slices.Sort(ns)
		for _, n := range slices.Compact(ns) {
			if !driverName.MatchString(n) {
				t.Errorf("the name %q does not match %s (REG-11)", n, driverName)
			}
		}
		eachDecoded(t, func(name, place string, d registry.Driver) {
			if d.Name != name {
				t.Errorf("%s: its name is %q, and its place is %q's (REG-11)", place, d.Name, name)
			}
			for i, e := range d.Entries {
				if e.Name != name {
					t.Errorf("%s: the name of %s is %q, and the file is %q's (REG-11)", place, entry(i, e), e.Name, name)
				}
			}
		})
	},
}

// entry names an entry of a file in a message.
func entry(i int, e registry.Entry) string {
	return fmt.Sprintf("entry %d (%s, %s)", i+1, e.Version, e.Host)
}

var entriesUnique = runner.Case{
	Name:  "one-entry-for-a-version-and-host",
	Cites: []string{"REG-12"},
	Role:  roleRegistry,
	Run: func(t *runner.T) {
		eachDecoded(t, func(_, place string, d registry.Driver) {
			seen := map[[2]string]int{}
			for i, e := range d.Entries {
				k := [2]string{e.Version, e.Host}
				if j, ok := seen[k]; ok {
					t.Errorf("%s: entry %d and %s have the same version and host (REG-12)", place, j+1, entry(i, e))
					continue
				}
				seen[k] = i
			}
		})
	},
}

// semantic is the grammar of Semantic Versioning 2.0.0 less build metadata:
// a pre-release's identifier that is all digits has no leading zero, which
// the schema's pattern lets pass.
var semantic = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)` +
	`(-(0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)(\.(0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*)?$`)

var versionsSemantic = runner.Case{
	Name:  "versions-are-semantic",
	Cites: []string{"REG-14"},
	Role:  roleRegistry,
	Run: func(t *runner.T) {
		eachDecoded(t, func(_, place string, d registry.Driver) {
			for i, e := range d.Entries {
				if !semantic.MatchString(e.Version) {
					t.Errorf("%s: the version %q of %s is not a semantic version with no build metadata and no leading v (REG-14)", place, e.Version, entry(i, e))
				}
			}
		})
	},
}

// The digest's form, and the characters of a URI reference (RFC 3986).
var (
	digestForm = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	uriText    = regexp.MustCompile(`^([A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=-]|%[0-9A-Fa-f]{2})*$`)
	scheme     = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*:`)
	drive      = regexp.MustCompile(`^[A-Za-z]:`)
)

// checkLocation holds a location to REG-23's three forms and REG-25's
// digest. It reads the text alone.
func checkLocation(loc string) error {
	if !uriText.MatchString(loc) {
		return errors.New("it holds a character that no URI reference has (REG-23)")
	}
	ref, digest, hasDigest := strings.Cut(loc, "#")
	if hasDigest && !digestForm.MatchString(digest) {
		return fmt.Errorf("its fragment %q is not sha256: and 64 lowercase hexadecimal digits (REG-25)", digest)
	}
	switch {
	case ref == "":
		return errors.New("it names no file (REG-23)")
	case drive.MatchString(ref):
		return nil // form 2, on Windows
	case scheme.MatchString(ref):
		u, err := url.Parse(ref)
		if err != nil || u.Scheme != "https" || u.Host == "" {
			return errors.New("it is a URL that is not https (REG-23)")
		}
	case strings.HasPrefix(ref, "//"):
		return errors.New("it is a relative reference with an authority (REG-23)")
	}
	return nil
}

var locations = runner.Case{
	Name:  "locations",
	Cites: []string{"REG-23", "REG-25"},
	Role:  roleRegistry,
	Run: func(t *runner.T) {
		eachDecoded(t, func(_, place string, d registry.Driver) {
			for i, e := range d.Entries {
				if err := checkLocation(e.Location); err != nil {
					t.Errorf("%s: the location %q of %s: %v", place, e.Location, entry(i, e), err)
				}
			}
		})
	},
}

// limits counts bytes and elements itself: the schemas count characters, and
// give an array no bound.
var limits = runner.Case{
	Name:  "limits",
	Cites: []string{"REG-43"},
	Role:  roleRegistry,
	Run: func(t *runner.T) {
		eachDecoded(t, func(_, place string, d registry.Driver) {
			for i, e := range d.Entries {
				texts := []member{{"location", len(e.Location), 2048}, {"yanked", len(e.Yanked), 1024}}
				arrays := []member{{"spec_version", len(e.SpecVersion), 64}, {"guests", len(e.Guests), 64}}
				if x := e.External; x != nil {
					texts = append(texts, member{"external.instructions", len(x.Instructions), 2048})
					arrays = append(arrays, member{"external.executables", len(x.Executables), 64}, member{"external.services", len(x.Services), 64})
				}
				if r := e.Relay; r != nil {
					arrays = append(arrays, member{"relay.forms", len(r.Forms), 64}, member{"relay.spec_version", len(r.SpecVersion), 64})
				}
				for _, m := range texts {
					if m.size > m.most {
						t.Errorf("%s: %s of %s is %d bytes, more than %d (REG-43)", place, m.name, entry(i, e), m.size, m.most)
					}
				}
				for _, m := range arrays {
					if m.size > m.most {
						t.Errorf("%s: %s of %s has %d elements, more than %d (REG-43)", place, m.name, entry(i, e), m.size, m.most)
					}
				}
			}
		})
	},
}

type member struct {
	name       string
	size, most int
}

// noRelays: over https the harness asks for relays.json alone, since it
// knows no place under relays/ to ask for.
var noRelays = runner.Case{
	Name:  "nothing-at-relays",
	Cites: []string{"REG-6"},
	Role:  roleRegistry,
	Run: func(t *runner.T) {
		src := t.Registry()
		if src.Remote() {
			switch _, err := src.Read(t.Context(), registry.RelaysFile); {
			case err == nil:
				t.Errorf("%s is served, and its place is reserved (REG-6)", src.Place(registry.RelaysFile))
			case !errors.Is(err, registry.ErrMissing):
				t.Errorf("its place is reserved, and the answer is not 404 (REG-6): %v", err)
			}
			return
		}
		for _, rel := range []string{registry.RelaysFile, registry.RelaysDir} {
			switch there, err := src.Exists(rel); {
			case err != nil:
				t.Errorf("%v", err)
			case there:
				t.Errorf("%s exists, and its place is reserved (REG-6)", src.Place(rel))
			}
		}
	},
}
