package launch

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/buildwarden/buildwarden-specs/conformance/attach"
	"github.com/buildwarden/buildwarden-specs/conformance/registry"
	"github.com/buildwarden/buildwarden-specs/conformance/registry/origin"
	"github.com/buildwarden/buildwarden-specs/conformance/registry/standin"
	"github.com/buildwarden/buildwarden-specs/conformance/target"
	"github.com/buildwarden/buildwarden-specs/conformance/upstream"
)

// pipeGrace is how long a client's output is still read after the client has
// ended, for a child of its own that outlives it and holds the pipe. It is a
// constant of a harness release.
const pipeGrace = 2 * time.Second

// noStart is what a registry's and a client's attachments have in common:
// neither has a side, nor an instance.
type noStart struct{ name, role string }

func (n noStart) Network(s attach.Side) (attach.Network, error) {
	return nil, fmt.Errorf("a %s has no %s side: %w", n.role, s, attach.ErrNoSide)
}

func (n noStart) Start(context.Context, attach.Params) (attach.Instance, error) {
	return nil, fmt.Errorf("%s: a %s is not started as an instance", n.name, n.role)
}

type registryAttachment struct {
	noStart
	src *registry.Source
}

// NewRegistry makes the attachment of the registry at base, an https URL or
// a path relative to dir, as a registry target names it. Over https it
// trusts the host's roots, unless the harness's own tests give it another
// configuration.
func NewRegistry(name, base, dir string, conf *tls.Config) (attach.Registry, error) {
	src, err := registry.Open(base, dir, conf)
	if err != nil {
		return nil, fmt.Errorf("%s: registry.base: %w", name, err)
	}
	return &registryAttachment{noStart: noStart{name, "registry"}, src: src}, nil
}

func (a *registryAttachment) Declared() target.Declared {
	form := "directory"
	if a.src.Remote() {
		form = "https"
	}
	return target.Declared{Role: "registry", Launcher: form, FreshInstances: true}
}

func (a *registryAttachment) Files() *registry.Source { return a.src }

func (a *registryAttachment) Close() error {
	a.src.Close()
	return nil
}

// clientAttachment is the attachment of a client target: its command, the
// https origin its cases serve registries on, and the maker of the drivers
// they name.
type clientAttachment struct {
	noStart
	f      target.File
	ca     *upstream.CA
	origin *origin.Origin
	maker  *standin.Maker
	tmp    string
}

// NewClient makes the attachment of the client target f. The origin's
// authority is made for it, and its key is never written.
func NewClient(f target.File) (_ attach.Client, err error) {
	a := &clientAttachment{noStart: noStart{f.Path, "client"}, f: f}
	defer func() {
		if err != nil {
			err = errors.Join(err, a.Close())
		}
	}()
	if a.tmp, err = os.MkdirTemp("", "bw-conformance-client-"); err != nil {
		return nil, err
	}
	if a.ca, err = upstream.NewCA(); err != nil {
		return nil, err
	}
	leaf, err := a.ca.Leaf(origin.Address)
	if err != nil {
		return nil, err
	}
	if a.origin, err = origin.Start(leaf); err != nil {
		return nil, fmt.Errorf("%s: the harness's https origin: %w", f.Path, err)
	}
	if a.maker, err = standin.NewMaker(); err != nil {
		return nil, fmt.Errorf("%s: %w", f.Path, err)
	}
	return a, nil
}

func (a *clientAttachment) Declared() target.Declared { return a.f.Declared() }

func (a *clientAttachment) Close() error {
	var errs []error
	if a.origin != nil {
		errs = append(errs, a.origin.Close())
	}
	if a.maker != nil {
		errs = append(errs, a.maker.Close())
	}
	if a.tmp != "" {
		errs = append(errs, os.RemoveAll(a.tmp))
	}
	return errors.Join(errs...)
}

func (a *clientAttachment) Mount() *origin.Mount { return a.origin.Mount() }

func (a *clientAttachment) StandIn(s registry.Statement) (*standin.File, error) {
	return a.maker.Make(s)
}

func (a *clientAttachment) Runs(f *standin.File) []standin.Run { return a.maker.Runs(f.ID) }

func (a *clientAttachment) Fetch(ctx context.Context, w attach.Fetch) (r attach.Fetched, err error) {
	c := a.f.Client
	sep := ""
	if c.Separator != nil {
		sep = *c.Separator
		for _, b := range w.Registries {
			if strings.Contains(b, sep) {
				return r, fmt.Errorf("{registries}: the base %s contains the separator %q", b, sep)
			}
		}
	} else if len(w.Registries) > 1 {
		return r, fmt.Errorf("%s: the client takes one registry, and the case gives it %d", a.f.Path, len(w.Registries))
	}
	// The run's own directory: what the client keeps, its working directory
	// and the authority's certificate. It goes with the run, since what is
	// kept is a copy of this program for each driver.
	run, err := os.MkdirTemp(a.tmp, "run-")
	if err != nil {
		return r, err
	}
	defer func() { err = errors.Join(err, removeAll(run)) }()
	dir, cwd, ca := filepath.Join(run, "dir"), filepath.Join(run, "cwd"), filepath.Join(run, "ca.pem")
	err = errors.Join(os.Mkdir(dir, 0o755), os.Mkdir(cwd, 0o755), os.WriteFile(ca, a.ca.PEM(), 0o644))
	if err != nil {
		return r, err
	}
	values := map[string]string{"name": w.Name, "registries": strings.Join(w.Registries, sep), "dir": dir, "ca": ca}
	key, line := "fetch", c.Fetch
	if w.Version != "" {
		key, line = "fetch_version", c.FetchVersion
		values["version"] = w.Version
	}
	argv, err := target.ExpandPlain(line, values)
	if err != nil {
		return r, fmt.Errorf("%s: client.%s: %w", a.f.Path, key, err)
	}
	env, err := target.ExpandEnv(c.Env, values)
	if err != nil {
		return r, fmt.Errorf("%s: client.env: %w", a.f.Path, err)
	}
	if w.Limit > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, w.Limit)
		defer cancel()
	}
	var log logBuffer
	prog := program(a.f, argv[0])
	if prog != argv[0] {
		// Relative to the target file, and not to the run's own directory.
		if prog, err = filepath.Abs(prog); err != nil {
			return r, err
		}
	}
	cmd := exec.CommandContext(ctx, prog, argv[1:]...)
	cmd.Dir, cmd.Env = cwd, passEnv(env, c.PassEnv)
	cmd.Stdout, cmd.Stderr = &log, &log
	cmd.WaitDelay = pipeGrace
	start := time.Now()
	if err := cmd.Start(); err != nil {
		return r, fmt.Errorf("%s: starting client.%s %q: %w", a.f.Path, key, argv, err)
	}
	err = cmd.Wait()
	r = attach.Fetched{
		Status: cmd.ProcessState.ExitCode(), Killed: err != nil && ctx.Err() != nil,
		Took: time.Since(start), Output: string(log.Bytes()),
	}
	r.Kept, err = kept(dir)
	return r, err
}

// kept are the IDs of the stand-ins under dir, each once. A link is followed
// to a file, wherever that is: the client keeps what it leads to.
func kept(dir string) ([]string, error) {
	var ids []string
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		if fi, err := os.Stat(p); err != nil || !fi.Mode().IsRegular() {
			return nil // a dangling link, a socket: no driver
		}
		id, err := standin.ID(p)
		if err != nil {
			return err
		}
		if id != "" && !slices.Contains(ids, id) {
			ids = append(ids, id)
		}
		return nil
	})
	return ids, err
}

// removeAll removes dir, trying again for a moment: on Windows a program
// that has just ended still holds its file.
func removeAll(dir string) error {
	var err error
	for range 20 {
		if err = os.RemoveAll(dir); err == nil {
			return nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	return err
}
