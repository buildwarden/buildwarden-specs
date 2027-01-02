// Package fixture writes the harness's fixture registries: a directory that
// conforms to driver-registry/v1.md, and one for each fault the suite's cases
// look for, each differing from the conforming one in that fault only. The
// same directory serves as an https registry's files. Nothing its entries
// name exists: the suite never reads it.
package fixture

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/buildwarden/buildwarden-specs/conformance/registry"
)

// Fault is what a fixture registry gets wrong; None is the conforming one.
type Fault string

// The faults.
const (
	None Fault = ""
	// Unsorted: the names file's names are not in order (REG-7).
	Unsorted Fault = "unsorted"
	// NoVersion: the names file has no registry_version (REG-7).
	NoVersion Fault = "no-version"
	// NoFile: the names file has a name that has no driver file (REG-8).
	NoFile Fault = "no-file"
	// PathName: the names file has a name that is a path, by which a driver
	// file that is there is reached outside its place (REG-8). A case that
	// read what it leads to would find a file, and one like it leads out of
	// the registry.
	PathName Fault = "path-name"
	// NoName: a driver file's name is not in the names file (REG-8). Over
	// https nothing shows it.
	NoName Fault = "no-name"
	// BOM: a driver file starts with a byte order mark (REG-5).
	BOM Fault = "bom"
	// Trailing: a driver file is followed by a second JSON value (REG-5).
	Trailing Fault = "trailing"
	// OtherName: an entry's name is not the driver file's (REG-11).
	OtherName Fault = "other-name"
	// Duplicate: two entries have one version and one host (REG-12).
	Duplicate Fault = "duplicate"
	// Version: a pre-release's number has a leading zero, which is no
	// semantic version and which the schema lets pass (REG-14).
	Version Fault = "version"
	// Guest: an entry has no guest (REG-17).
	Guest Fault = "guest"
	// Location: a location is an http URL (REG-23).
	Location Fault = "location"
	// Digest: a digest is in uppercase hexadecimal (REG-25).
	Digest Fault = "digest"
	// TooLarge: a driver file is one byte over 4 MiB (REG-42).
	TooLarge Fault = "too-large"
	// LongReason: a yanked is over 1024 bytes in fewer characters than that,
	// which the schema lets pass (REG-43).
	LongReason Fault = "long-reason"
	// ManyGuests: an entry has 65 guests, which the schema lets pass
	// (REG-43).
	ManyGuests Fault = "many-guests"
	// Relays: the registry has a relays.json (REG-6).
	Relays Fault = "relays"
)

// Faults are every fault, in a fixed order.
var Faults = []Fault{Unsorted, NoVersion, NoFile, PathName, NoName, BOM, Trailing, OtherName, Duplicate, Version, Guest, Location, Digest, TooLarge, LongReason, ManyGuests, Relays}

// OnlyInDirectory says that the fault f shows in a registry read as a
// directory alone.
func (f Fault) OnlyInDirectory() bool { return f == NoName }

const digest = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"

// Write writes the fixture registry with fault f into the directory dir,
// which exists.
func Write(dir string, f Fault) error {
	if err := os.MkdirAll(filepath.Join(dir, registry.DriversDir), 0o755); err != nil {
		return err
	}
	names := registry.Names{RegistryVersion: "1", Names: []string{"finch", "qemu"}}
	files := map[string]registry.Driver{"finch": finch(f), "qemu": qemu()}
	switch f {
	case Unsorted:
		names.Names = []string{"qemu", "finch"}
	case NoFile:
		names.Names = append(names.Names, "vz")
	case PathName:
		names.Names = append([]string{"../drivers/qemu"}, names.Names...)
	case NoName:
		names.Names = names.Names[:1]
	}
	nb, err := json.MarshalIndent(names, "", "  ")
	if err != nil {
		return err
	}
	if f == NoVersion {
		nb = []byte(`{"names": ["finch", "qemu"]}`)
	}
	if err := os.WriteFile(filepath.Join(dir, registry.NamesFile), nb, 0o644); err != nil {
		return err
	}
	for name, d := range files {
		b, err := json.MarshalIndent(d, "", "  ")
		if err != nil {
			return err
		}
		if name == "finch" {
			b = spoil(b, f)
		}
		if err := os.WriteFile(filepath.Join(dir, filepath.FromSlash(registry.DriverPlace(name))), b, 0o644); err != nil {
			return err
		}
	}
	if f == Relays {
		return os.WriteFile(filepath.Join(dir, registry.RelaysFile), []byte("{}\n"), 0o644)
	}
	return nil
}

// spoil gives a driver file the faults that are of its bytes.
func spoil(b []byte, f Fault) []byte {
	switch f {
	case BOM:
		return append([]byte("\xef\xbb\xbf"), b...)
	case Trailing:
		return append(b, " {}"...)
	case TooLarge:
		return append(b, strings.Repeat(" ", registry.MaxFile+1-len(b))...)
	}
	return b
}

// finch has an entry of each form the document allows: a pre-release, one
// that is yanked, one with no digest, and each form of location.
func finch(f Fault) registry.Driver {
	entry := func(version, host, location string) registry.Entry {
		return registry.Entry{Statement: registry.Statement{
			Name: "finch", Version: version, SpecVersion: registry.Integers(1), Host: host, Guests: []string{"container:linux/arm64"},
		}, Location: location}
	}
	d := registry.Driver{RegistryVersion: "1", Name: "finch", Entries: []registry.Entry{
		entry("0.3.0-rc.1", "darwin/arm64", "https://drivers.invalid/0.3.0-rc.1/finch#sha256:"+digest),
		entry("0.2.0", "darwin/arm64", "../files/finch-0.2.0#sha256:"+digest),
		entry("0.2.0", "linux/amd64", "/opt/drivers/finch-0.2.0"),
		entry("0.2.0", "windows/amd64", "C:/drivers/finch-0.2.0.exe"),
		entry("0.1.0", "darwin/arm64", "https://drivers.invalid/0.1.0/finch"),
	}}
	e := &d.Entries[1]
	e.Relay = &registry.Relay{Forms: []string{"oci"}, SpecVersion: registry.Integers(1)}
	e.External = &registry.External{Executables: []string{"finch"}, Instructions: "https://drivers.invalid/finch"}
	d.Entries[4].Yanked = "starts no relay on finch 1.4"
	switch f {
	case OtherName:
		e.Name = "podman"
	case Duplicate:
		d.Entries[4].Version = e.Version
	case Version:
		d.Entries[0].Version = "0.3.0-rc.01"
	case Guest:
		e.Guests = []string{}
	case Location:
		e.Location = "http://drivers.invalid/0.2.0/finch"
	case Digest:
		e.Location = "../files/finch-0.2.0#sha256:" + strings.ToUpper(digest)
	case LongReason:
		d.Entries[4].Yanked = strings.Repeat("é", 600)
	case ManyGuests:
		e.Guests = nil
		for i := range 65 {
			e.Guests = append(e.Guests, fmt.Sprintf("vm:os%d/amd64", i))
		}
	}
	return d
}

func qemu() registry.Driver {
	return registry.Driver{RegistryVersion: "1", Name: "qemu", Entries: []registry.Entry{{
		Statement: registry.Statement{
			Name: "qemu", Version: "1.0.0", SpecVersion: registry.Integers(1, 2), Host: "linux/amd64",
			Guests: []string{"vm:linux/amd64", "vm:windows/amd64"},
		}, Location: "https://drivers.invalid/qemu",
	}}}
}
