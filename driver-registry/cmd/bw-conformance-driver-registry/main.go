// Command bw-conformance-driver-registry lists the driver-registry specification's requirements,
// each with the reason it has no case, and prints its version and the
// harness's. The specification has no suite yet, so run runs nothing.
package main

import (
	"os"

	"github.com/buildwarden/buildwarden-specs/conformance/command"
	driverregistry "github.com/buildwarden/buildwarden-specs/driver-registry"
)

func main() {
	os.Exit(command.Main(driverregistry.Spec, nil, os.Args[1:], os.Stdout, os.Stderr))
}
