// Package cases is the driver-registry suite: the cases that check a
// registry's files, and a client that reads registries, against the
// requirements of driver-registry/v1.md, each citing the ones it checks. What
// a case leaves out of a requirement it cites is in the document's
// Conformance section.
//
// A registry is checked by its own files: nothing that an entry's location
// names is fetched. A client is checked as a command, "fetch this driver,
// from these registries, into this directory", against registries that each
// case makes afresh, of drivers that are stand-ins (package standin of the
// harness).
package cases

import (
	"slices"

	"github.com/buildwarden/buildwarden-specs/conformance/runner"
)

// Cases are the suite's cases: a registry's, then a client's.
var Cases = slices.Concat(registryCases, clientCases)

// The suite's roles.
const (
	roleRegistry = "registry"
	roleClient   = "client"
)

var registryCases = []runner.Case{
	namesFile,
	namesMatchFiles,
	driverFiles,
	driverNames,
	entriesUnique,
	versionsSemantic,
	locations,
	limits,
	noRelays,
}
