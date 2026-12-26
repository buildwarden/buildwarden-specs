// Command bw-conformance-relay-shape-oci-image runs the relay-shape-oci-image suite against the
// release a target file names, lists the specification's requirements, and
// prints its version and the harness's.
package main

import (
	"os"

	"github.com/buildwarden/buildwarden-specs/conformance/command"
	relayshapeociimage "github.com/buildwarden/buildwarden-specs/relay-shape-oci-image"
	"github.com/buildwarden/buildwarden-specs/relay-shape-oci-image/cases"
)

func main() {
	os.Exit(command.Main(relayshapeociimage.Spec, cases.Cases, os.Args[1:], os.Stdout, os.Stderr))
}
