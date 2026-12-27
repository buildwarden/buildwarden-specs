package modelclient

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

// entry is one entry of a driver file. members is all it has.
type entry struct {
	version     string
	host        string
	specVersion []string // as integer gives them
	location    string
	yanked      string
	members     map[string]any
}

// object is the one JSON object that body is. Its numbers stay as they are
// written: a float64 refuses 1e400, also in a member the client does not know
// (REG-39), and takes a large integer for its neighbour.
func object(body []byte) (map[string]any, error) {
	d := json.NewDecoder(bytes.NewReader(body))
	d.UseNumber()
	var o map[string]any
	if err := d.Decode(&o); err != nil {
		return nil, fmt.Errorf("it is not a JSON object: %w", err)
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, errors.New("something follows its JSON object")
	}
	return o, nil
}

// integer is the integer v in decimal digits, the same for 1 and 1.0, or
// false when v is none.
func integer(v any) (string, bool) {
	n, ok := v.(json.Number)
	if !ok {
		return "", false
	}
	r, ok := new(big.Rat).SetString(n.String())
	if !ok || !r.IsInt() {
		return "", false
	}
	return r.Num().String(), true
}

// parse reads a driver file whole, or refuses it whole (REG-38). It ignores
// a member it does not know (REG-39).
func (c *client) parse(body []byte, name string) ([]entry, error) {
	if bytes.HasPrefix(body, []byte("\xef\xbb\xbf")) {
		if c.fault != AnyEncoding {
			return nil, errors.New("it starts with a byte order mark")
		}
		body = body[3:]
	}
	if !utf8.Valid(body) {
		return nil, errors.New("it is not UTF-8")
	}
	file, err := object(body)
	if err != nil {
		return nil, err
	}
	if v, ok := integer(file["registry_version"]); !ok || v != "1" {
		return nil, fmt.Errorf("its registry_version is %v, and this client knows 1", file["registry_version"])
	}
	if file["name"] != name {
		return nil, fmt.Errorf("its name is %v", file["name"])
	}
	list, ok := file["entries"].([]any)
	if !ok {
		return nil, errors.New("it has no entries")
	}
	if c.fault == RefusesMembers && len(file) > 3 {
		return nil, errors.New("it has a member this client does not know")
	}
	var out []entry
	seen := map[[2]string]bool{}
	for i, v := range list {
		e, err := readEntry(v, name)
		if err == nil && c.fault == RefusesValues && !regexp.MustCompile(`^(linux|darwin|windows)/`).MatchString(e.host) {
			err = fmt.Errorf("its host %s is unknown", e.host)
		}
		if err == nil && seen[[2]string{e.version, e.host}] {
			err = errors.New("another entry has its version and host")
		}
		if err != nil {
			if c.fault == GoodEntries {
				continue
			}
			// The one refusal this fault drops is of the fragment.
			if !(c.fault == SkipsDigest && errors.Is(err, errFragment)) {
				return nil, fmt.Errorf("entry %d: %w", i+1, err)
			}
		}
		seen[[2]string{e.version, e.host}] = true
		out = append(out, e)
	}
	return out, nil
}

var (
	versionForm  = regexp.MustCompile(`^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$`)
	platformForm = regexp.MustCompile(`^[a-z0-9]+/[a-z0-9]+$`)
	guestForm    = regexp.MustCompile(`^(vm|container):[a-z0-9]+/[a-z0-9]+$`)
	externalForm = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$`)
	digestForm   = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	schemeForm   = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]+:`)
	anyText      = regexp.MustCompile(`.`)
	errFragment  = errors.New("its location's fragment is not a sha256 digest")
)

// readEntry holds an entry to the document's section "An entry".
func readEntry(v any, name string) (entry, error) {
	m, ok := v.(map[string]any)
	if !ok {
		return entry{}, errors.New("it is not an object")
	}
	e := entry{members: m}
	e.version, _ = m["version"].(string)
	e.host, _ = m["host"].(string)
	e.location, _ = m["location"].(string)
	switch {
	case m["name"] != name:
		return e, fmt.Errorf("its name is %v", m["name"])
	case !versionForm.MatchString(e.version):
		return e, fmt.Errorf("its version is %v", m["version"])
	case !platformForm.MatchString(e.host):
		return e, fmt.Errorf("its host is %v", m["host"])
	}
	var err error
	if e.specVersion, err = versions(m["spec_version"]); err != nil {
		return e, fmt.Errorf("its spec_version %w", err)
	}
	if err := texts(m["guests"], guestForm, true); err != nil {
		return e, fmt.Errorf("its guests %w", err)
	}
	if r, ok := m["relay"]; ok {
		r, _ := r.(map[string]any)
		if err := texts(r["forms"], anyText, true); err != nil {
			return e, fmt.Errorf("its relay's forms %w", err)
		}
		if _, err := versions(r["spec_version"]); err != nil {
			return e, fmt.Errorf("its relay's spec_version %w", err)
		}
	}
	if x, ok := m["external"]; ok {
		x, ok := x.(map[string]any)
		if !ok {
			return e, errors.New("its external is not an object")
		}
		for _, k := range []string{"executables", "services"} {
			if v, ok := x[k]; ok {
				if err := texts(v, externalForm, false); err != nil {
					return e, fmt.Errorf("its external's %s %w", k, err)
				}
			}
		}
		if v, ok := x["instructions"]; ok {
			if s, _ := v.(string); !strings.HasPrefix(s, "https://") {
				return e, fmt.Errorf("its instructions are at %v", v)
			}
		}
	}
	if y, ok := m["yanked"]; ok {
		if e.yanked, _ = y.(string); e.yanked == "" {
			return e, errors.New("its yanked gives no reason")
		}
	}
	return e, checkLocation(e.location)
}

func checkLocation(loc string) error {
	ref, digest, has := strings.Cut(loc, "#")
	u, err := url.Parse(ref)
	switch {
	case ref == "" || err != nil || strings.HasPrefix(ref, "//"),
		schemeForm.MatchString(ref) && (u.Scheme != "https" || u.Host == ""):
		return fmt.Errorf("its location is %q", loc)
	case has && !digestForm.MatchString(digest):
		return fmt.Errorf("%w: %q", errFragment, loc)
	}
	return nil
}

// versions is an array of positive integers, each once.
func versions(v any) ([]string, error) {
	list, _ := v.([]any)
	var out []string
	for _, x := range list {
		n, ok := integer(x)
		if !ok || n == "0" || strings.HasPrefix(n, "-") || slices.Contains(out, n) {
			return nil, fmt.Errorf("is %v", v)
		}
		out = append(out, n)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("is %v", v)
	}
	return out, nil
}

// texts checks an array of strings of a form, each once, and one at least
// when it must hold some.
func texts(v any, form *regexp.Regexp, some bool) error {
	list, ok := v.([]any)
	if !ok || some && len(list) == 0 {
		return fmt.Errorf("are %v", v)
	}
	for i, x := range list {
		if s, ok := x.(string); !ok || !form.MatchString(s) || slices.Contains(list[:i], x) {
			return fmt.Errorf("are %v", v)
		}
	}
	return nil
}
