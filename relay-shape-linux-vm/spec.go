package relayshapelinuxvm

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

// Spec is the relay-shape-linux-vm specification: its directory, its
// requirement prefix and its files.
var Spec = spec.Spec{
	Directory: "relay-shape-linux-vm",
	Prefix:    "LINUXVM",
	Document:  "v1.md",
	Files:     files,
}

// EntrySchema is the schema file a linux-vm/v1 entry validates against.
const EntrySchema = "v1.entry.schema.json"
