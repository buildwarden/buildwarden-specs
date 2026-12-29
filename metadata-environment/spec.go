// Package metadataenvironment is the metadata-environment specification:
// the metadata of the environment record. It holds the specification's
// files and no code, so that a consumer's go.mod can pin them at a version.
package metadataenvironment

import "embed"

// Files are the specification's own files. The v* pattern takes every
// version's, so that adding one changes nothing here.
//
//go:embed v* CHANGELOG.md
var Files embed.FS
