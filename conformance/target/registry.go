package target

import (
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"
)

// CaseLimit is how long a case may run (package runner), and so the bound
// that a client's own timeout must be below for a case to see it pass. It is
// a constant of a harness release.
const CaseLimit = 2 * time.Minute

// Registry is what a registry target names: where the registry is.
type Registry struct {
	// Base is the registry's base (driver-registry REG-1): an https URL, or
	// the path of a directory, relative to the target file's directory.
	Base string `toml:"base"`
}

// Client is what a client target declares: the commands that fetch a driver
// from driver registries, and what the client is.
type Client struct {
	// Fetch is the command that fetches the newest version of a driver, and
	// FetchVersion the one that fetches the version it is asked for. Each
	// starts with the program, a plain word.
	Fetch        []string `toml:"fetch"`
	FetchVersion []string `toml:"fetch_version"`
	// Env is the whole environment of a command, with the variables of the
	// harness's own that PassEnv names.
	Env     map[string]string `toml:"env"`
	PassEnv []string          `toml:"pass_env"`
	// Separator joins several registries' bases in {registries}. Absent,
	// the client takes one registry.
	Separator *string `toml:"separator"`
	// SpecVersion are the versions of the driver contract the client speaks.
	SpecVersion []int `toml:"spec_version"`
	// Prerelease declares that the client's own version has a pre-release
	// (driver-registry REG-32). Absent, it is a released client.
	Prerelease bool `toml:"prerelease"`
	// Timeout is the client's own bound on a registry file (REG-44), a
	// duration in Go's syntax. Absent, it is not declared.
	Timeout string `toml:"timeout"`
}

// Bound is the declared Timeout, or 0 when there is none.
func (c *Client) Bound() time.Duration {
	d, _ := time.ParseDuration(c.Timeout) // checked by the target file's
	return d
}

// The placeholders of a client's commands and env. {version} is
// fetch_version's alone.
var clientPlaceholders = []string{"name", "registries", "dir", "ca"}

// checkNoLauncher checks that a target that is files, or a command, has nothing
// of a running component's.
func (f File) checkNoLauncher(what string) error {
	if f.Launcher != "" || f.Exec != nil || f.OCI != nil || f.QEMU != nil || f.VZ != nil || f.Firecracker != nil || f.External != nil {
		return fmt.Errorf("%s target has no launcher and no launcher's table", a(what))
	}
	return nil
}

// checkRegistry checks a registry target: a base, and nothing else.
func (f File) checkRegistry() error {
	if len(f.OS) > 0 {
		return errors.New("a registry target has no os: it is files, which the harness reads on any host")
	}
	if err := f.checkNoLauncher("registry"); err != nil {
		return err
	}
	if f.Registry == nil || f.Registry.Base == "" {
		return errors.New("registry.base is missing: the registry's base, an https URL or the path of a directory")
	}
	base := f.Registry.Base
	if !strings.Contains(base, "://") {
		return nil
	}
	u, err := url.Parse(base)
	switch {
	case err != nil:
		return fmt.Errorf("registry.base: %w", err)
	case u.Scheme != "https" || u.Host == "":
		return fmt.Errorf("registry.base %q is a URL that is not https; a base is an https URL or the path of a directory", base)
	// REG-2: no file's place is formed from either, so a base that has one
	// is not the registry its writer meant.
	case u.RawQuery != "" || u.ForceQuery || strings.Contains(base, "#"):
		return fmt.Errorf("registry.base %q has a query or a fragment, which no registry file's place takes", base)
	}
	return nil
}

// checkClient checks a client target: its two commands hold every value the
// harness gives a run, and its declarations are ones a case can go by.
func (f File) checkClient() error {
	if err := f.checkNoLauncher("client"); err != nil {
		return err
	}
	c := f.Client
	if c == nil {
		return errors.New("a client target needs the table [client], with the commands that fetch a driver")
	}
	commands := []struct {
		key  string
		argv []string
		// known are its placeholders, each of which it needs, in the
		// command line or, but for {version}, in env.
		known []string
	}{
		{"fetch", c.Fetch, clientPlaceholders},
		{"fetch_version", c.FetchVersion, append(slices.Clone(clientPlaceholders), "version")},
	}
	for _, cmd := range commands {
		if err := plainArgv("client."+cmd.key, cmd.argv, cmd.known); err != nil {
			return err
		}
	}
	if err := checkArgv("client.fetch", nil, c.Env, clientPlaceholders, false); err != nil {
		return err
	}
	var inEnv []string
	for _, v := range c.Env {
		inEnv = append(inEnv, placeholderNames(v)...)
	}
	for _, cmd := range commands {
		held := slices.Clone(inEnv)
		for _, w := range cmd.argv {
			held = append(held, placeholderNames(w)...)
		}
		for _, p := range cmd.known {
			if !slices.Contains(held, p) {
				return fmt.Errorf("[client] %s and env hold no {%s}", cmd.key, p)
			}
		}
	}
	if c.Separator != nil && *c.Separator == "" {
		return errors.New("client.separator is empty: it is what joins several bases in {registries}; leave it out for a client that takes one registry")
	}
	if len(c.SpecVersion) == 0 {
		return errors.New("client.spec_version is missing: the driver contract versions the client speaks")
	}
	for i, v := range c.SpecVersion {
		if v < 1 || slices.Contains(c.SpecVersion[:i], v) {
			return fmt.Errorf("client.spec_version holds %d: it lists positive integers, each once", v)
		}
	}
	if c.Timeout != "" {
		d, err := time.ParseDuration(c.Timeout)
		switch {
		case err != nil || d <= 0:
			return fmt.Errorf("client.timeout %q is not a duration above zero, such as \"30s\"", c.Timeout)
		case d >= CaseLimit:
			return fmt.Errorf("[client] timeout %s is not below a case's limit of %s", c.Timeout, CaseLimit)
		}
	}
	return nil
}
