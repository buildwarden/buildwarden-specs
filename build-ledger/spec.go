// Package buildledger is the build-ledger specification: the ledger's wire
// format, with the index and the rule (RELAY-05) of the ledger's documents.
// It holds the specification's files and no code, so that a consumer's
// go.mod can pin them at a version.
package buildledger

import "embed"

// Files are the specification's own files. The v* pattern takes every
// version's, so that adding one changes nothing here.
//
//go:embed v* README.md CHANGELOG.md
var Files embed.FS
