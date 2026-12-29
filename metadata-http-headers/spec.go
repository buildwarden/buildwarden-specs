// Package metadatahttpheaders is the metadata-http-headers specification:
// the metadata of a record of HTTP headers. It holds the specification's
// files and no code, so that a consumer's go.mod can pin them at a version.
package metadatahttpheaders

import "embed"

// Files are the specification's own files. The v* pattern takes every
// version's, so that adding one changes nothing here.
//
//go:embed v* CHANGELOG.md
var Files embed.FS
