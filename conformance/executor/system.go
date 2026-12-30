package executor

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os/exec"
	"strings"
)

// System is a Linux system that a guest runs: a public image named by its
// digest, prepared with its own OpenSSL and its own certificates package, so
// that a case reinstalls that package with no network.
type System struct {
	Name string
	// image is the public image, and prepare what is run in it once, with
	// the network that a guest has not.
	image, prepare string
	// Reinstall installs again the certificates package that prepare kept,
	// and Update is the system's own tool that makes its bundles again.
	Reinstall, Update string
	// Anchors is a directory that Update takes roots from, where TrustSecond
	// puts one. On a Red Hat style system it is the distribution's own, beside
	// its bundle, and not the administrator's: the second root stands for the
	// public ones there, which the document tells from those a build adds.
	Anchors string
	// RedHat says that the system's bundles are p11-kit's, under
	// /etc/pki/ca-trust.
	RedHat bool
}

// The commands of the two kinds of dnf systems. What dnf installed again it
// kept, and the file is the one of the newest version, which is the installed
// one after the upgrade.
const (
	prepareDNF = `dnf -y install openssl && dnf -y upgrade ca-certificates && \
dnf -y reinstall --setopt=keepcache=True ca-certificates && mkdir /certs && \
find /var/cache -name 'ca-certificates-*.rpm' -exec cp {} /certs/ \; && ls /certs/*.rpm && dnf clean all`
	reinstallRPM = "rpm -U --replacepkgs --replacefiles /certs/*.rpm"
	rpmAnchors   = "/usr/share/pki/ca-trust-source/anchors"
	localCerts   = "/usr/local/share/ca-certificates"
)

// The systems a suite runs an executor in.
var (
	Debian = System{
		Name:  "debian",
		image: "debian@sha256:db311a288aef4e4e0a3c2c1de9a948150774c7a16ac449fc117c899faff8902c", // trixie
		prepare: `apt-get update && apt-get install -y --no-install-recommends ca-certificates openssl && \
mkdir /certs && cd /certs && chmod 777 . && apt-get download ca-certificates && rm -rf /var/lib/apt/lists/*`,
		Reinstall: "dpkg -i /certs/*.deb", Update: "update-ca-certificates", Anchors: localCerts,
	}
	Alpine = System{
		Name:  "alpine",
		image: "alpine@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e", // 3.25
		prepare: `apk add --no-cache ca-certificates openssl && mkdir /certs && cd /certs && \
apk fetch --no-cache ca-certificates`,
		Reinstall: "apk del --no-network ca-certificates && apk add --no-network /certs/*.apk",
		Update:    "update-ca-certificates", Anchors: localCerts,
	}
	EL9 = System{
		Name:    "el9",
		image:   "almalinux@sha256:02df05719ef287ebd0df0a1eedb9172a00bd70703aed7b25660e426b8e0d6047", // 9
		prepare: prepareDNF, Reinstall: reinstallRPM, Update: "update-ca-trust", Anchors: rpmAnchors, RedHat: true,
	}
	EL10 = System{
		Name:    "el10",
		image:   "almalinux@sha256:ccf217024b3d5e268cc208d1edb384a1edee6359370cf6ea1ecbc42254e57375", // 10
		prepare: prepareDNF, Reinstall: reinstallRPM, Update: "update-ca-trust", Anchors: rpmAnchors, RedHat: true,
	}
	Fedora = System{
		Name:    "fedora",
		image:   "fedora@sha256:a7d72ba2745b100a3351087472e5ee7b2450af7cf331e7673007e3817612839c", // 45
		prepare: prepareDNF, Reinstall: reinstallRPM, Update: "update-ca-trust", Anchors: rpmAnchors, RedHat: true,
	}
	// Bare is a system with no certificates and no tool for them.
	Bare = System{Name: "bare", image: Debian.image}
)

// Systems are all of them. An image is prepared once on a host and kept under
// a name of what it was made from.
var Systems = []System{Debian, Alpine, EL9, EL10, Fedora, Bare}

func (s System) containerfile() string {
	f := "FROM " + s.image + "\n"
	if s.prepare != "" {
		f += "RUN " + s.prepare + "\n"
	}
	return f
}

// Image is the name of the system's prepared image. One that is there already
// is used as it is.
func (s System) Image() string {
	sum := sha256.Sum256([]byte(s.containerfile()))
	return "bw-conformance-guest:" + s.Name + "-" + hex.EncodeToString(sum[:6])
}

// ensure makes the system's image unless this host has it.
func (s System) ensure(ctx context.Context, runtime string) error {
	if exec.CommandContext(ctx, runtime, "image", "inspect", s.Image()).Run() == nil {
		return nil
	}
	cmd := exec.CommandContext(ctx, runtime, "build", "-t", s.Image(), "-")
	cmd.Stdin = strings.NewReader(s.containerfile())
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("preparing the guest %s from %s, which needs its package mirrors: %w\n%s",
			s.Name, s.image, err, tail(out.String()))
	}
	return nil
}

// tail is the last of a program's output, where it says what went wrong.
func tail(s string) string {
	const most = 4000
	if len(s) > most {
		s = "[...]" + s[len(s)-most:]
	}
	return s
}
