package relayreleaseforms

import (
	"embed"

	"github.com/buildwarden/buildwarden-specs/conformance/spec"
)

// files are the specification's own files. The v1* pattern takes its
// document with every schema of version 1, so that adding one of them
// changes nothing here.
//
//go:embed v1* CHANGELOG.md not-machine-checked.txt
var files embed.FS

// Spec is the relay-release-forms specification: its directory, its
// requirement prefix and its files.
var Spec = spec.Spec{
	Directory: "relay-release-forms",
	Prefix:    "FORM",
	Document:  "v1.md",
	Files:     files,
}

// ManifestSchema is the schema file a release's manifest validates against.
const ManifestSchema = "v1.manifest.schema.json"
