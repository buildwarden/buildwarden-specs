// Package modelclient is the harness's model of a driver registry's client,
// written from driver-registry/v1.md: a command that fetches one driver from
// the registries it is given into a directory. The driver-registry suite's
// own tests run its client cases against it, and against each of its Faults,
// in which it breaks one requirement. No target file or command names it.
//
// Where the document leaves a choice, this client takes the strict one: it
// refuses a base with a query or a fragment (REG-2), follows a redirect to
// https (REG-3), refuses a file over 4 MiB (REG-42), and uses a yanked entry
// that it is asked for by version (REG-33).
//
// It runs as a process of the program that tests it: Main, called first in
// that program, is the client when the command line is Argv's.
package modelclient

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/buildwarden/buildwarden-specs/conformance/target"
)

// Fault is what a faulty client does; None is the conforming one.
type Fault string

// The faults.
const (
	None Fault = ""
	// JoinsText forms a place by adding text to the base (REG-2).
	JoinsText Fault = "joins-text"
	// AnyBase reads an http base (REG-1).
	AnyBase Fault = "any-base"
	// FollowsHTTP follows a redirect to http (REG-3).
	FollowsHTTP Fault = "follows-http"
	// NeedsType refuses a file with another Content-Type than JSON's (REG-5).
	NeedsType Fault = "needs-type"
	// MissingIsDone exits 0 when no registry has the driver (REG-4).
	MissingIsDone Fault = "missing-is-done"
	// ReadsRelays reads relays.json (REG-6).
	ReadsRelays Fault = "reads-relays"
	// NeedsNames looks a name up in the names file first (REG-9).
	NeedsNames Fault = "needs-names"
	// TakesFirst takes the first entry it could use (REG-13).
	TakesFirst Fault = "takes-first"
	// PicksPrerelease, a released client, counts pre-releases (REG-32).
	PicksPrerelease Fault = "picks-prerelease"
	// PicksYanked counts yanked entries (REG-34).
	PicksYanked Fault = "picks-yanked"
	// PicksOtherHost counts every host's entries (REG-32).
	PicksOtherHost Fault = "picks-other-host"
	// PicksUnspoken counts the entries of contract versions it does not speak
	// (REG-32).
	PicksUnspoken Fault = "picks-unspoken"
	// NearVersion takes the newest when the version it is asked for is not
	// there (REG-33).
	NearVersion Fault = "near-version"
	// SilentYanked does not show why an entry is yanked (REG-33).
	SilentYanked Fault = "silent-yanked"
	// LocalFiles fetches an absolute path that a registry over https names
	// (REG-24).
	LocalFiles Fault = "local-files"
	// RunsFirst runs a file before it compares its digest (REG-26).
	RunsFirst Fault = "runs-first"
	// KeepsDiffering keeps a file whose digest differs (REG-26).
	KeepsDiffering Fault = "keeps-differing"
	// SkipsDigest does not look at a digest whose form it does not know
	// (REG-26).
	SkipsDigest Fault = "skips-digest"
	// NeedsDigest passes over an entry with no digest (REG-27).
	NeedsDigest Fault = "needs-digest"
	// AnyStatement does not compare a driver's statement (REG-28).
	AnyStatement Fault = "any-statement"
	// AnyEncoding reads a file with a byte order mark (REG-5).
	AnyEncoding Fault = "any-encoding"
	// GoodEntries uses a file's good entries and drops its bad ones (REG-38).
	GoodEntries Fault = "good-entries"
	// RefusesMembers refuses a member it does not know (REG-39).
	RefusesMembers Fault = "refuses-members"
	// RefusesValues refuses a platform it does not know (REG-40).
	RefusesValues Fault = "refuses-values"
	// SmallFiles refuses a file over 1 MiB (REG-42).
	SmallFiles Fault = "small-files"
	// ReadsLater reads every registry's file of the name, and uses the first
	// registry's all the same (REG-35).
	ReadsLater Fault = "reads-later"
	// NeedsEntry goes on to the next registry when the one that has the name
	// has no entry that qualifies (REG-35).
	NeedsEntry Fault = "needs-entry"
	// MovesOn goes on to the next registry when one fails (REG-36).
	MovesOn Fault = "moves-on"
	// Substitutes takes the next registry's driver for one it refused
	// (REG-41).
	Substitutes Fault = "substitutes"
	// Unbounded waits for ever (REG-44).
	Unbounded Fault = "unbounded"
)

// The faults of a client that refuses as it should and leaves out of its
// message one thing that a requirement has it name.
const (
	// UnnamedBase: the base of a form it does not accept (REG-1).
	UnnamedBase Fault = "unnamed-base"
	// UnnamedLocation: where the file whose digest differs is (REG-26).
	UnnamedLocation Fault = "unnamed-location"
	// UnnamedStated: the digest that entry has (REG-26).
	UnnamedStated Fault = "unnamed-stated"
	// UnnamedComputed: the digest that file has (REG-26).
	UnnamedComputed Fault = "unnamed-computed"
	// UnnamedMember: the member in which a statement differs (REG-28).
	UnnamedMember Fault = "unnamed-member"
	// UnnamedPlace: the place of the registry file (REG-38).
	UnnamedPlace Fault = "unnamed-place"
)

// Faults are every fault, in a fixed order.
var Faults = []Fault{
	JoinsText, AnyBase, FollowsHTTP, NeedsType, MissingIsDone, ReadsRelays, NeedsNames, TakesFirst, PicksPrerelease,
	PicksYanked, PicksOtherHost, PicksUnspoken, NearVersion, SilentYanked, LocalFiles, RunsFirst, KeepsDiffering,
	SkipsDigest, NeedsDigest, AnyStatement, AnyEncoding, GoodEntries, RefusesMembers, RefusesValues, SmallFiles,
	ReadsLater, NeedsEntry, MovesOn, Substitutes, Unbounded, UnnamedBase, UnnamedLocation, UnnamedStated,
	UnnamedComputed, UnnamedMember, UnnamedPlace,
}

// word is the first argument of the client's command line.
const word = "bw-conformance-model-client"

// registriesEnv is the variable that gives it its registries.
const registriesEnv = "MODEL_CLIENT_REGISTRIES"

// Config is a model client's configuration.
type Config struct {
	Fault Fault
	// Several says that it takes more than one registry.
	Several    bool
	Prerelease bool
	// Timeout is its bound on a file, declared in its target. Zero is 30 s,
	// and declares none.
	Timeout time.Duration
}

const separator = ","

// Target is the target of a model client that this program is, when its main
// calls Main. Name is what errors and the report call it.
func Target(name string, c Config) (target.File, error) {
	exe, err := os.Executable()
	if err != nil {
		return target.File{}, err
	}
	argv := []string{exe, word, "-dir={dir}", "-ca={ca}"}
	if c.Fault != None {
		argv = append(argv, "-fault="+string(c.Fault))
	}
	if c.Prerelease {
		argv = append(argv, "-prerelease")
	}
	tc := &target.Client{
		Env:         map[string]string{registriesEnv: "{registries}"},
		SpecVersion: []int{1}, Prerelease: c.Prerelease,
	}
	if c.Several {
		argv = append(argv, "-several")
		sep := separator
		tc.Separator = &sep
	}
	if c.Timeout > 0 {
		argv = append(argv, "-timeout="+c.Timeout.String())
		tc.Timeout = c.Timeout.String()
	}
	tc.Fetch = append(slices.Clone(argv), "{name}")
	tc.FetchVersion = append(slices.Clone(argv), "{name}@{version}")
	return target.File{Path: name, Role: "client", OS: []string{runtime.GOOS}, Client: tc}, nil
}

// Main returns at once unless the command line is a model client's. For one
// it is the client, and exits.
func Main() {
	if len(os.Args) < 2 || os.Args[1] != word {
		return
	}
	if err := run(os.Args[2:]); err != nil {
		fmt.Fprintln(os.Stderr, "model client:", err)
		os.Exit(1)
	}
	os.Exit(0)
}

type client struct {
	fault      Fault
	prerelease bool
	dir        string
	http       *http.Client
}

// named is text as the client's messages have it, which the fault leaves out.
func (c *client) named(leavesOut Fault, text string) string {
	if c.fault == leavesOut {
		return "(not said)"
	}
	return text
}

func run(args []string) error {
	fset := flag.NewFlagSet(word, flag.ContinueOnError)
	fault := fset.String("fault", "", "")
	several := fset.Bool("several", false, "")
	prerelease := fset.Bool("prerelease", false, "")
	timeout := fset.Duration("timeout", 30*time.Second, "")
	dir := fset.String("dir", "", "")
	ca := fset.String("ca", "", "")
	if err := fset.Parse(args); err != nil {
		return err
	}
	c := &client{fault: Fault(*fault), prerelease: *prerelease, dir: *dir}
	pem, err := os.ReadFile(*ca)
	if err != nil {
		return err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		return fmt.Errorf("%s holds no certificate", *ca)
	}
	if c.fault == Unbounded {
		*timeout = 0
	}
	c.http = &http.Client{
		Timeout: *timeout, // of the whole answer, its body included
		// No proxy: a registry's host is reached as it is named.
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}},
		CheckRedirect: func(r *http.Request, via []*http.Request) error {
			if r.URL.Scheme != "https" && c.fault != FollowsHTTP {
				return fmt.Errorf("a redirect to %s, which is not https", r.URL)
			}
			if len(via) >= 10 {
				return errors.New("too many redirects")
			}
			return nil
		},
	}
	bases := []string{os.Getenv(registriesEnv)}
	if *several {
		bases = strings.Split(bases[0], separator)
	}
	name, version, _ := strings.Cut(fset.Arg(0), "@")
	return c.fetch(bases, name, version)
}

// errNone is the error of a request that no entry of the owning registry
// answers, and errMissing that of a name no registry has.
var (
	errNone    = errors.New("no entry of the registry that has the driver qualifies")
	errMissing = errors.New("the registry does not have the driver")
)

// fetch resolves the name in the registries' order, and fetches the entry of
// the first that has it.
func (c *client) fetch(bases []string, name, version string) error {
	var places []place
	for _, b := range bases {
		p, err := c.base(b)
		if err != nil {
			return err
		}
		places = append(places, p)
	}
	if c.fault == ReadsLater {
		for _, p := range places[1:] {
			_, _ = c.read(p, driverPlace(name))
		}
	}
	err := fmt.Errorf("%s: %w", name, errMissing)
	for _, p := range places {
		ferr := c.fetchFrom(p, name, version)
		switch {
		case ferr == nil:
			return nil
		case errors.Is(ferr, errMissing):
			continue
		case c.fault == NeedsEntry && errors.Is(ferr, errNone), c.fault == MovesOn && errors.As(ferr, new(fileError)),
			c.fault == Substitutes && errors.As(ferr, new(refusal)):
			err = ferr
			continue
		}
		return ferr
	}
	if c.fault == MissingIsDone && errors.Is(err, errMissing) {
		return nil
	}
	return err
}

func driverPlace(name string) string { return "drivers/" + name + ".json" }

// fileError is a registry file's failure, and refusal a fetched driver's.
type (
	fileError struct{ error }
	refusal   struct{ error }
)

func (c *client) fetchFrom(p place, name, version string) error {
	if c.fault == ReadsRelays {
		_, _ = c.read(p, "relays.json")
	}
	if c.fault == NeedsNames {
		b, err := c.read(p, "drivers.json")
		if err != nil {
			return err
		}
		var n struct{ Names []string }
		if err := json.Unmarshal(b, &n); err != nil || !slices.Contains(n.Names, name) {
			return errMissing
		}
	}
	rel := driverPlace(name)
	body, err := c.read(p, rel)
	if errors.Is(err, errMissing) {
		return err
	}
	if err != nil {
		return fileError{fmt.Errorf("%s: %w", c.named(UnnamedPlace, p.at(rel)), err)}
	}
	entries, err := c.parse(body, name)
	if err != nil {
		return fileError{fmt.Errorf("%s: %w", c.named(UnnamedPlace, p.at(rel)), err)}
	}
	e, err := c.resolve(entries, version)
	if err != nil {
		return fmt.Errorf("%s: %s: %w", p.at(rel), name, err)
	}
	if e.yanked != "" && c.fault != SilentYanked {
		fmt.Printf("model client: %s %s is yanked: %s\n", name, e.version, e.yanked)
	}
	return c.take(p, name, e)
}

// place is a registry's base.
type place struct {
	remote *url.URL // with a path that ends in /
	text   string   // an https base as it was given
	dir    string
}

func (p place) at(rel string) string {
	if p.remote == nil {
		return filepath.Join(p.dir, filepath.FromSlash(rel))
	}
	return p.remote.JoinPath(rel).String()
}

func (c *client) base(b string) (place, error) {
	if !strings.Contains(b, "://") {
		return place{dir: b}, nil
	}
	u, err := url.Parse(b)
	switch {
	case err != nil:
		return place{}, fmt.Errorf("the registry %s: %w", b, err)
	case u.Scheme != "https" && (c.fault != AnyBase || u.Scheme != "http"):
		return place{}, fmt.Errorf("the registry %s is neither an https URL nor a directory", c.named(UnnamedBase, b))
	case (u.RawQuery != "" || u.Fragment != "") && c.fault != JoinsText:
		return place{}, fmt.Errorf("the registry %s has a query or a fragment", b)
	}
	return place{remote: u, text: b}, nil
}

// maxFile is the largest registry file.
const maxFile = 4 << 20

// read reads a registry file.
func (c *client) read(p place, rel string) ([]byte, error) {
	most := int64(maxFile)
	if c.fault == SmallFiles {
		most = 1 << 20
	}
	var r io.Reader
	if p.remote == nil {
		f, err := os.Open(p.at(rel))
		if errors.Is(err, fs.ErrNotExist) {
			return nil, errMissing
		}
		if err != nil {
			return nil, err
		}
		defer f.Close()
		r = f
	} else {
		at := p.at(rel)
		if c.fault == JoinsText {
			at = strings.TrimSuffix(p.text, "/") + "/" + rel
		}
		resp, err := c.http.Get(at)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		r = resp.Body
		switch {
		case resp.StatusCode == http.StatusNotFound:
			return nil, errMissing
		case resp.StatusCode != http.StatusOK:
			return nil, fmt.Errorf("the registry answers %s", resp.Status)
		case c.fault == NeedsType && resp.Header.Get("Content-Type") != "application/json":
			return nil, fmt.Errorf("its Content-Type is %q", resp.Header.Get("Content-Type"))
		}
	}
	b, err := io.ReadAll(io.LimitReader(r, most+1))
	if err == nil && int64(len(b)) > most {
		err = fmt.Errorf("it is over %d bytes", most)
	}
	return b, err
}

// resolve is the entry of a request: that of its version, or the newest.
func (c *client) resolve(entries []entry, version string) (entry, error) {
	mine := slices.DeleteFunc(slices.Clone(entries), func(e entry) bool {
		return e.host != runtime.GOOS+"/"+runtime.GOARCH && c.fault != PicksOtherHost
	})
	if version != "" {
		for _, e := range mine {
			if e.version == version {
				return e, nil
			}
		}
		if c.fault != NearVersion {
			return entry{}, fmt.Errorf("version %s: %w", version, errNone)
		}
	}
	var best *entry
	for i, e := range mine {
		switch {
		case e.yanked != "" && c.fault != PicksYanked,
			strings.Contains(e.version, "-") && !c.prerelease && c.fault != PicksPrerelease,
			!slices.Contains(e.specVersion, "1") && c.fault != PicksUnspoken,
			c.fault == NeedsDigest && !strings.Contains(e.location, "#"):
			continue
		}
		if best == nil || c.fault != TakesFirst && precedes(best.version, e.version) {
			best = &mine[i]
		}
	}
	if best == nil {
		return entry{}, errNone
	}
	return *best, nil
}

// precedes says that the version a is of lower precedence than b, both
// semantic versions with no build metadata.
func precedes(a, b string) bool {
	an, ap, _ := strings.Cut(a, "-")
	bn, bp, _ := strings.Cut(b, "-")
	if d := compareParts(an, bn); d != 0 {
		return d < 0
	}
	switch {
	case ap == bp || ap == "":
		return false
	case bp == "":
		return true
	}
	return compareParts(ap, bp) < 0
}

// compareParts compares identifiers separated by dots: two numbers by their
// value, any two others by their bytes, a number below any other, and fewer
// below more.
func compareParts(a, b string) int {
	as, bs := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(as) && i < len(bs); i++ {
		x, xerr := strconv.ParseUint(as[i], 10, 64)
		y, yerr := strconv.ParseUint(bs[i], 10, 64)
		var d int
		switch {
		case xerr == nil && yerr == nil:
			d = compare(x, y)
		case xerr == nil:
			d = -1
		case yerr == nil:
			d = 1
		default:
			d = strings.Compare(as[i], bs[i])
		}
		if d != 0 {
			return d
		}
	}
	return compare(uint64(len(as)), uint64(len(bs)))
}

func compare(x, y uint64) int {
	switch {
	case x < y:
		return -1
	case x > y:
		return 1
	}
	return 0
}

var drivePath = regexp.MustCompile(`^[A-Za-z]:`)

// open opens the file at the entry's location.
func (c *client) open(p place, name, ref string) (io.ReadCloser, error) {
	local := func(path string) (io.ReadCloser, error) {
		path, err := url.PathUnescape(path)
		if err != nil {
			return nil, err
		}
		return os.Open(filepath.FromSlash(path))
	}
	switch {
	case strings.HasPrefix(ref, "/") || drivePath.MatchString(ref):
		if p.remote != nil && c.fault != LocalFiles {
			return nil, errors.New("a registry over https names a file of this host")
		}
		return local(ref)
	case strings.HasPrefix(ref, "https://"):
	case p.remote != nil:
		at, err := url.Parse(p.at(driverPlace(name)))
		if err != nil {
			return nil, err
		}
		u, err := at.Parse(ref)
		if err != nil {
			return nil, err
		}
		if u.Scheme != "https" && c.fault != AnyBase {
			return nil, errors.New("it resolves outside https")
		}
		ref = u.String()
	default:
		return local(filepath.ToSlash(p.at("drivers")) + "/" + ref)
	}
	resp, err := c.http.Get(ref)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("it answers %s", resp.Status)
	}
	return resp.Body, nil
}

// take fetches the entry's file, checks it and keeps it.
func (c *client) take(p place, name string, e entry) (err error) {
	ref, digest, hasDigest := strings.Cut(e.location, "#sha256:")
	ref, _, _ = strings.Cut(ref, "#") // of a form it skips, with SkipsDigest
	r, err := c.open(p, name, ref)
	if err != nil {
		return refusal{fmt.Errorf("%s %s at %s: %w", name, e.version, e.location, err)}
	}
	body, err := io.ReadAll(r)
	r.Close()
	if err != nil {
		return fmt.Errorf("%s %s at %s: %w", name, e.version, e.location, err)
	}
	file := filepath.Join(c.dir, "warden-driver-"+name)
	if runtime.GOOS == "windows" {
		file += ".exe"
	}
	sum := sha256.Sum256(body)
	got := hex.EncodeToString(sum[:])
	differing := func() error {
		return refusal{fmt.Errorf("%s %s at %s: its digest is %s, and the entry's is %s", name, e.version,
			c.named(UnnamedLocation, ref), c.named(UnnamedComputed, got), c.named(UnnamedStated, digest))}
	}
	differs := hasDigest && got != digest && c.fault != SkipsDigest
	if differs && c.fault != RunsFirst && c.fault != KeepsDiffering {
		return differing()
	}
	if err := os.WriteFile(file, body, 0o755); err != nil {
		return err
	}
	defer func() {
		if err != nil && c.fault != KeepsDiffering {
			err = errors.Join(err, os.Remove(file))
		}
	}()
	if c.fault != AnyStatement {
		if err := c.compare(e, file); err != nil {
			return refusal{fmt.Errorf("%s %s at %s: %w", name, e.version, e.location, err)}
		}
	}
	if differs {
		return differing()
	}
	fmt.Printf("model client: fetched %s %s from %s\n", name, e.version, e.location)
	return nil
}

// compare runs the driver's describe and compares its statement with that of
// the entry e, member by member (REG-28).
func (c *client) compare(e entry, file string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, file, "describe")
	cmd.Env = os.Environ()
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return fmt.Errorf("its describe: %w\n%s", err, stderr.Bytes())
	}
	says, err := object(out)
	if err != nil {
		return fmt.Errorf("its describe: %w", err)
	}
	for _, m := range []string{"name", "version", "spec_version", "host", "guests", "external"} {
		if a, b := member(says, m), member(e.members, m); a != b {
			return fmt.Errorf("the driver's %s is %s, and the entry's is %s", c.named(UnnamedMember, m), a, b)
		}
	}
	return nil
}

// member is a member of a statement as text that is equal for equal values:
// a spec_version's 1.0 is 1, an external that needs nothing is an absent one, and what no version of the
// document names is left out of it.
func member(s map[string]any, name string) string {
	v := s[name]
	if name == "spec_version" {
		if vs, err := versions(v); err == nil {
			v = vs
		}
	}
	if name == "external" {
		x, _ := v.(map[string]any)
		known := map[string]any{}
		for _, k := range []string{"executables", "services", "instructions"} {
			if l, ok := x[k].([]any); x[k] != nil && (!ok || len(l) > 0) {
				known[k] = x[k]
			}
		}
		v = known
	}
	b, _ := json.Marshal(v)
	return string(b)
}
