package inprocess

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net/http"
	"os"
	"time"

	"github.com/buildwarden/buildwarden-specs/conformance/attach"
	"github.com/buildwarden/buildwarden-specs/conformance/launch"
	"github.com/buildwarden/buildwarden-specs/conformance/registry/fixture"
	"github.com/buildwarden/buildwarden-specs/conformance/registry/modelclient"
	"github.com/buildwarden/buildwarden-specs/conformance/registry/origin"
	"github.com/buildwarden/buildwarden-specs/conformance/upstream"
)

// The forms a fixture registry is read in, by the two forms of a base.
const (
	Directory = "directory"
	HTTPS     = "https"
)

// RegistryForms are the forms, in a fixed order.
var RegistryForms = []string{Directory, HTTPS}

// Registry is an attachment of the fixture registry with fault f, read as
// a directory, or over https from an origin of the harness's own, with an
// authority made for it that nothing else trusts.
func Registry(form string, f fixture.Fault) (_ attach.Registry, err error) {
	r := &ownedRegistry{}
	defer func() {
		if err != nil {
			err = errors.Join(fmt.Errorf("the fixture registry %q, %s: %w", f, form, err), r.free())
		}
	}()
	if r.dir, err = os.MkdirTemp("", "bw-conformance-fixture-registry-"); err != nil {
		return nil, err
	}
	if err := fixture.Write(r.dir, f); err != nil {
		return nil, err
	}
	base, conf := r.dir, (*tls.Config)(nil)
	switch form {
	case Directory:
	case HTTPS:
		ca, err := upstream.NewCA()
		if err != nil {
			return nil, err
		}
		leaf, err := ca.Leaf(origin.Address)
		if err != nil {
			return nil, err
		}
		if r.origin, err = origin.Start(leaf); err != nil {
			return nil, err
		}
		m := r.origin.Mount()
		m.HandleRest(http.FileServer(http.Dir(r.dir)))
		base, conf = m.Base, &tls.Config{RootCAs: ca.Pool()}
	default:
		return nil, fmt.Errorf("the form is none of %v", RegistryForms)
	}
	r.Registry, err = launch.NewRegistry("fixture registry", base, r.dir, conf)
	return r, err
}

// ownedRegistry is a registry attachment that takes its files and its origin
// with it when it is closed.
type ownedRegistry struct {
	attach.Registry
	dir    string
	origin *origin.Origin
}

func (r *ownedRegistry) free() error {
	var err error
	if r.origin != nil {
		err = r.origin.Close()
	}
	return errors.Join(err, os.RemoveAll(r.dir))
}

func (r *ownedRegistry) Close() error { return errors.Join(r.Registry.Close(), r.free()) }

// Clients are the conforming model client's configurations: a released
// client and a pre-release one, each with one registry and with several, and
// the first of each declaring its timeout.
var Clients = []struct {
	Name   string
	Config modelclient.Config
}{
	{"released", modelclient.Config{Several: true, Timeout: ClientTimeout}},
	{"released-one-registry", modelclient.Config{Timeout: ClientTimeout}},
	{"prerelease", modelclient.Config{Several: true, Prerelease: true}},
	{"prerelease-one-registry", modelclient.Config{Prerelease: true}},
}

// ClientTimeout is the timeout a model client declares: long enough for a
// loaded machine to answer it within, since every file it reads is held to
// it, and short enough that a test can wait it out.
const ClientTimeout = 8 * time.Second

// Client is an attachment of the model client c, run as a client target is.
// It is this program (package modelclient), and so are the stand-in drivers
// it is given (package standin): a test that uses it calls both packages'
// Main first in its TestMain.
func Client(c modelclient.Config) (attach.Client, error) {
	name := "model client"
	if c.Fault != modelclient.None {
		name += " (" + string(c.Fault) + ")"
	}
	f, err := modelclient.Target(name, c)
	if err != nil {
		return nil, err
	}
	return launch.NewClient(f)
}
