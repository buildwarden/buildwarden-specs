package attach

import (
	"context"
	"time"

	"github.com/buildwarden/buildwarden-specs/conformance/registry"
	"github.com/buildwarden/buildwarden-specs/conformance/registry/origin"
	"github.com/buildwarden/buildwarden-specs/conformance/registry/standin"
)

// Registry is the attachment of a driver registry (the role "registry"),
// which is files and has nothing to start: a case reads them through
// runner.T's Registry.
type Registry interface {
	Attachment
	Files() *registry.Source
}

// Client is the attachment of a driver registry's client (the role
// "client"): the command that fetches a driver, and what a case makes the
// registries it reads of. It is not started as an instance; a case runs it
// through runner.T's Client.
type Client interface {
	Attachment
	// Mount is a new path of the harness's https origin, for one registry.
	Mount() *origin.Mount
	// StandIn makes a driver's file that states s.
	StandIn(s registry.Statement) (*standin.File, error)
	// Runs are the runs, so far, of a file StandIn made.
	Runs(f *standin.File) []standin.Run
	// Fetch runs the client's command to its end, in a fresh and empty
	// working directory, and says what it did. It is an error when the
	// command cannot be started, or a base contains the separator that
	// joins them. A client that outlives ctx or f's limit is killed, which
	// is not an error (Fetched.Killed).
	Fetch(ctx context.Context, f Fetch) (Fetched, error)
}

// Fetch is what one run of a client is asked for.
type Fetch struct {
	// Name is the driver, and Version its version, or empty for the newest.
	Name, Version string
	// Registries are the bases of the registries, in order: more than one
	// only for a client that declares a separator.
	Registries []string
	// Limit, when it is not zero, is how long the client may run.
	Limit time.Duration
}

// Fetched is what one run of a client did.
type Fetched struct {
	// Status is its exit status: 0 says that it fetched the driver, and any
	// other that it refused. It is -1 when the client was Killed or ended by
	// a signal.
	Status int
	Killed bool
	Took   time.Duration
	// Kept are the IDs of the stand-in drivers under the directory it was to
	// keep them in, each once.
	Kept []string
	// Output is what it wrote to its standard output and standard error.
	Output string
}
