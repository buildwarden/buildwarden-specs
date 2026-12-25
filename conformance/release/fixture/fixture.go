// Package fixture writes the harness's fixture releases: a release that
// conforms to relay-release-forms/v1.md for the platform of the host it is
// written on, and one for each fault the suite's cases look for, each
// differing from the conforming release in that fault only. Their binary is
// the command fixturerelay, built for this host with the go command that
// runs the tests, with cgo off so that a Linux binary is statically linked
// (FORM-10). A fixture names no producer: its manifest's relay and version
// are the harness's.
package fixture

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"

	"github.com/buildwarden/buildwarden-specs/conformance/release"
)

// Fault is what a fixture release gets wrong; None is the conforming
// release.
type Fault string

// The faults, one for each case of the suite.
const (
	None Fault = ""
	// Schema: a binary's entry has no modes, so the manifest does not
	// validate against the schema (FORM-3).
	Schema Fault = "schema"
	// Missing: the binary's file is not at the base location (FORM-4).
	Missing Fault = "missing"
	// Size: the manifest states the binary's size one byte too large
	// (FORM-4).
	Size Fault = "size"
	// Digest: the manifest states another digest for the binary (FORM-4).
	Digest Fault = "digest"
	// Platform: a second binary's entry names the other architecture, and
	// its file is the host's binary (FORM-9).
	Platform Fault = "platform"
	// Token: the binary serves its claim endpoint without its token
	// (FORM-30).
	Token Fault = "token"
	// Defaults: the binary defaults the values it is not given and starts
	// (FORM-29).
	Defaults Fault = "defaults"
)

// Faults are every fault, in a fixed order.
var Faults = []Fault{Schema, Missing, Size, Digest, Platform, Token, Defaults}

// The fixture's own manifest values.
const (
	Relay   = "buildwarden-specs conformance fixture"
	Version = "0.0.0-fixture"
)

// BinaryName is the name of the binary's file of the host's platform in a
// fixture release.
func BinaryName() string {
	return "relay_" + runtime.GOOS + "_" + runtime.GOARCH + exe()
}

func exe() string {
	if runtime.GOOS == "windows" {
		return ".exe"
	}
	return ""
}

// built holds each fixture binary built by this process, by the fault it
// was built with.
var built struct {
	mu   sync.Mutex
	dir  string
	bins map[Fault]string
}

// Binary builds, once in a process, the fixture binary with the binary
// fault f (Token, Defaults) or none, and returns its path.
func Binary(ctx context.Context, f Fault) (string, error) {
	if f != Token && f != Defaults {
		f = None
	}
	built.mu.Lock()
	defer built.mu.Unlock()
	if p, ok := built.bins[f]; ok {
		return p, nil
	}
	if built.dir == "" {
		dir, err := os.MkdirTemp("", "bw-conformance-fixturerelay-")
		if err != nil {
			return "", err
		}
		built.dir, built.bins = dir, map[Fault]string{}
	}
	out := filepath.Join(built.dir, "fixturerelay-"+string(f)+exe())
	if f == None {
		out = filepath.Join(built.dir, "fixturerelay"+exe())
	}
	goCmd := filepath.Join(runtime.GOROOT(), "bin", "go"+exe())
	if _, err := os.Stat(goCmd); err != nil {
		if goCmd, err = exec.LookPath("go"); err != nil {
			return "", fmt.Errorf("the fixture relay is built with the go command, and none is found: %w", err)
		}
	}
	args := []string{"build", "-trimpath", "-o", out}
	if f != None {
		args = append(args, "-ldflags", "-X main.fault="+string(f))
	}
	args = append(args, "github.com/buildwarden/buildwarden-specs/conformance/release/fixture/fixturerelay")
	cmd := exec.CommandContext(ctx, goCmd, args...)
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if b, err := cmd.CombinedOutput(); err != nil {
		return "", fmt.Errorf("building the fixture relay: %v\n%s", err, b)
	}
	built.bins[f] = out
	return out, nil
}

// Cleanup removes the binaries this process built. A test's TestMain calls
// it after the tests.
func Cleanup() {
	built.mu.Lock()
	defer built.mu.Unlock()
	if built.dir != "" {
		_ = os.RemoveAll(built.dir)
		built.dir, built.bins = "", nil
	}
}

// Write writes the fixture release with fault f into the directory dir,
// which exists: its binary for this host's platform and its manifest.
func Write(ctx context.Context, dir string, f Fault) error {
	bin, err := Binary(ctx, f)
	if err != nil {
		return err
	}
	name := BinaryName()
	size, sum, err := copyFile(bin, filepath.Join(dir, name))
	if err != nil {
		return err
	}
	b := release.Binary{
		OS: runtime.GOOS, Arch: runtime.GOARCH, Modes: []string{"container"}, MemoryMiB: 64,
		File: release.File{Name: name, Size: size, SHA256: sum},
	}
	m := release.Manifest{
		ManifestVersion: 1, Relay: Relay, Version: Version,
		Specs:    []string{"relay-claim/v0.1.0", "relay-release-forms/v0.1.0"},
		Binaries: []release.Binary{b},
	}
	switch f {
	case Missing:
		if err := os.Remove(filepath.Join(dir, name)); err != nil {
			return err
		}
	case Size:
		m.Binaries[0].File.Size++
	case Digest:
		m.Binaries[0].File.SHA256 = flip(sum)
	case Platform:
		other := release.Binary{OS: b.OS, Arch: otherArch(), Modes: b.Modes, File: release.File{Name: "relay_" + b.OS + "_" + otherArch() + exe()}}
		if other.File.Size, other.File.SHA256, err = copyFile(bin, filepath.Join(dir, other.File.Name)); err != nil {
			return err
		}
		m.Binaries = append(m.Binaries, other)
	}
	j, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	if f == Schema {
		var obj map[string]any
		if err := json.Unmarshal(j, &obj); err != nil {
			return err
		}
		delete(obj["binaries"].([]any)[0].(map[string]any), "modes")
		if j, err = json.MarshalIndent(obj, "", "  "); err != nil {
			return err
		}
	}
	return os.WriteFile(filepath.Join(dir, release.ManifestName), append(j, '\n'), 0o644)
}

func otherArch() string {
	if runtime.GOARCH == "arm64" {
		return "amd64"
	}
	return "arm64"
}

// flip changes the digest's first hexadecimal digit.
func flip(sum string) string {
	b := []byte(sum)
	if b[0] == '0' {
		b[0] = '1'
	} else {
		b[0] = '0'
	}
	return string(b)
}

// copyFile copies src to dst, executable, and returns its size and digest.
func copyFile(src, dst string) (int64, string, error) {
	b, err := os.ReadFile(src)
	if err != nil {
		return 0, "", err
	}
	if err := os.WriteFile(dst, b, 0o755); err != nil {
		return 0, "", err
	}
	n, sum, err := release.Digest(bytes.NewReader(b))
	if err == nil && n != int64(len(b)) {
		err = errors.New("short read")
	}
	return n, sum, err
}
