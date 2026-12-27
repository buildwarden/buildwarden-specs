// Command bw-conformance-driver-registry runs the driver-registry suite
// against the registry or the client a target file names, lists the
// specification's requirements, and prints its version and the harness's. The
// drivers that a client under test fetches are copies of this program, which
// answer as drivers.
package main

import (
	"os"

	"github.com/buildwarden/buildwarden-specs/conformance/command"
	"github.com/buildwarden/buildwarden-specs/conformance/registry/standin"
	driverregistry "github.com/buildwarden/buildwarden-specs/driver-registry"
	"github.com/buildwarden/buildwarden-specs/driver-registry/cases"
)

func main() {
	standin.Main()
	os.Exit(command.Main(driverregistry.Spec, cases.Cases, os.Args[1:], os.Stdout, os.Stderr))
}
