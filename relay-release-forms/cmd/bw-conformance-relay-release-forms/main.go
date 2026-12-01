// Command bw-conformance-relay-release-forms runs the relay-release-forms suite against the
// release a target file names, lists the specification's requirements, and
// prints its version and the harness's.
package main

import (
	"os"

	"github.com/buildwarden/buildwarden-specs/conformance/command"
	relayreleaseforms "github.com/buildwarden/buildwarden-specs/relay-release-forms"
	"github.com/buildwarden/buildwarden-specs/relay-release-forms/cases"
)

func main() {
	os.Exit(command.Main(relayreleaseforms.Spec, cases.Cases, os.Args[1:], os.Stdout, os.Stderr))
}
