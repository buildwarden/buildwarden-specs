package cases

import (
	"bytes"
	"encoding/pem"
	"slices"
	"strings"

	"github.com/buildwarden/buildwarden-specs/conformance/executor"
	"github.com/buildwarden/buildwarden-specs/conformance/runner"
)

// eachRootFile runs the shell function root on each file of INIT-19 that is
// there, and on each certificate-hash link of the directories that leads to one.
const eachRootFile = `
for f in /etc/ssl/cert.pem /etc/pki/tls/cert.pem /etc/pki/tls/certs/ca-bundle.crt \
	/etc/pki/ca-trust/extracted/pem/*-ca-bundle.pem /etc/pki/ca-trust/extracted/openssl/ca-bundle.trust.crt \
	/etc/ssl/certs/*.crt /etc/ssl/certs/*.pem /etc/pki/ca-trust/extracted/pem/directory-hash/*; do
	[ ! -e "$f" ] || root "$f"
done
for f in /etc/ssl/certs/*.[0-9]* /etc/pki/tls/certs/*.[0-9]*; do
	[ ! -L "$f" ] || [ ! -e "$f" ] || root "$f"
done`

// rootFiles prints each of those files with the number of certificates in it.
// A guest whose build has added no root has 1 everywhere.
const rootFiles = `root() { printf '%s %s\n' "$(grep -c -e '^-----BEGIN .*CERTIFICATE-----' "$1" || true)" "$1"; }` + eachRootFile

// allRoots prints what they hold.
const allRoots = `root() { cat "$1"; }` + eachRootFile

// keptHashLinks prints the certificate-hash links that lead nowhere, which are
// those of the roots that exclusive took away. A reinstall of a package that
// owns them brings them back, harmless, so a guest is held to having none
// right after initialize alone.
const keptHashLinks = `for l in /etc/ssl/certs/*.[0-9]* /etc/pki/tls/certs/*.[0-9]*; do
	[ ! -L "$l" ] || [ -e "$l" ] || echo "$l"
done`

// systemLinks prints where each link leads that a package owns.
const systemLinks = `for l in /etc/ssl/certs /etc/ssl/cert.pem /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-bundle.crt \
	/etc/ssl/certs/ca-bundle.trust.crt /etc/pki/tls/cert.pem /etc/pki/tls/certs/ca-bundle.crt \
	/etc/pki/tls/certs/ca-bundle.trust.crt; do
	[ ! -L "$l" ] || echo "$l $(readlink "$l")"
done`

// onlyRelay holds the guest to the relay's root alone: by its own OpenSSL and
// by what its bundles hold.
func onlyRelay(t *runner.T, g *executor.Guest, when string) {
	trusts(t, g, when, true, false)
	seen := 0
	for l := range strings.Lines(must(t, g, rootFiles)) {
		seen++
		if n, f, _ := strings.Cut(strings.TrimSpace(l), " "); n != "1" {
			t.Errorf("%s: %s: %s has %s certificates, want the relay's alone", g.System.Name, when, f, n)
		}
	}
	if seen == 0 {
		t.Errorf("%s: %s: the guest has no roots at all", g.System.Name, when)
	}
}

// relayAndOwn holds the guest to the relay's root and the second, which its
// build added: both are trusted, and no file has a third, which would be the
// distribution's.
func relayAndOwn(t *runner.T, g *executor.Guest, when string) {
	trusts(t, g, when, true, true)
	others := map[string]bool{}
	for rest := []byte(must(t, g, allRoots)); ; {
		var b *pem.Block
		if b, rest = pem.Decode(rest); b == nil {
			break
		}
		// OpenSSL's trusted form has what the root is trusted for after it.
		if !bytes.HasPrefix(b.Bytes, g.RelayDER()) && !bytes.HasPrefix(b.Bytes, g.SecondDER()) {
			others[string(b.Bytes)] = true
		}
	}
	if len(others) > 0 {
		t.Errorf("%s: %s: %d roots are neither the relay's nor the build's", g.System.Name, when, len(others))
	}
}

func trusts(t *runner.T, g *executor.Guest, when string, wantRelay, wantSecond bool) {
	relay, second, err := g.Trusts(t.Context())
	if err != nil {
		t.Fatalf("%s: %s: %v", g.System.Name, when, err)
	}
	if relay != wantRelay || second != wantSecond {
		t.Errorf("%s: %s: OpenSSL accepts the relay's certificate: %v, one by another root: %v; want %v and %v",
			g.System.Name, when, relay, second, wantRelay, wantSecond)
	}
}

// secondTrusted has the guest trust a second root before its executor runs,
// beside the public ones of its image.
func secondTrusted(t *runner.T, g *executor.Guest) {
	if err := g.TrustSecond(t.Context()); err != nil {
		t.Fatalf("%v", err)
	}
	trusts(t, g, "before initialize", false, true)
}

// exclusiveOn is the case of the mode exclusive on one system, whose build adds
// no root to a Red Hat style system: only the relay's is trusted after initialize, after a reinstall of the system's
// certificates and after its own tool has made the bundles again.
func exclusiveOn(s executor.System) runner.Case {
	return runner.Case{
		Name:  "exclusive holds on " + s.Name + ", also after a reinstall and an update",
		Cites: []string{"INIT-18", "INIT-19"},
		Role:  roleExecutor,
		Run: func(t *runner.T) {
			g := t.Guest(executor.Setup{System: s})
			secondTrusted(t, g)
			links := must(t, g, systemLinks)
			server := "/etc/pki/tls/certs/server.cer"
			if s.RedHat {
				write(t, g, server, "a server's own certificate\n", "644")
			}

			exits(t, g, 0, g.Initialize())
			onlyRelay(t, g, "after initialize")
			if kept := must(t, g, keptHashLinks); kept != "" {
				t.Errorf("%s: after initialize the certificate-hash links of other roots are still there:\n%s", s.Name, kept)
			}
			if got := must(t, g, systemLinks); got != links {
				t.Errorf("%s: the system's links were\n%s\nand are\n%s", s.Name, links, got)
			}
			if s.RedHat {
				holdsFile(t, g, server, "a server's own certificate\n")
			}
			for _, step := range []struct{ when, sh string }{
				{"after a reinstall of its certificates", s.Reinstall},
				{"after " + s.Update, s.Update},
			} {
				must(t, g, step.sh)
				onlyRelay(t, g, step.when)
			}
			if s.RedHat {
				java := read(t, g, "/etc/pki/ca-trust/extracted/java/cacerts")
				if !strings.Contains(java, string(g.RelayDER())) || strings.Contains(java, string(g.SecondDER())) {
					t.Errorf("%s: after %s its Java store does not hold the relay's certificate alone", s.Name, s.Update)
				}
			}
		},
	}
}

var (
	exclusiveDebian = exclusiveOn(executor.Debian)
	exclusiveAlpine = exclusiveOn(executor.Alpine)
	exclusiveEL9    = exclusiveOn(executor.EL9)
	exclusiveEL10   = exclusiveOn(executor.EL10)
	exclusiveFedora = exclusiveOn(executor.Fedora)
)

// ownAnchors is where a build, or the author of its image, puts a root of its
// own on a Red Hat style system.
const ownAnchors = "/etc/pki/ca-trust/source/anchors/own.crt"

// exclusiveOwnOn is the case of a root that is not the distribution's on a Red
// Hat style system, whose tools go on taking such roots under exclusive: the
// relay is the build's only endpoint all the same. An executor that lets the
// distribution's back with them fails it, as one that takes none does.
func exclusiveOwnOn(s executor.System) runner.Case {
	return runner.Case{
		Name:  "exclusive on " + s.Name + " takes the roots that a build adds, and not the distribution's again",
		Cites: []string{"INIT-19"},
		Role:  roleExecutor,
		Run: func(t *runner.T) {
			for _, add := range []string{"trust anchor --store /own.crt", "cp /own.crt " + ownAnchors + " && " + s.Update} {
				g := t.Guest(executor.Setup{System: s})
				write(t, g, "/own.crt", string(g.Second()), "644")
				exits(t, g, 0, g.Initialize())
				onlyRelay(t, g, "after initialize")
				for _, sh := range []string{add, s.Reinstall, s.Update} {
					must(t, g, sh)
					relayAndOwn(t, g, "after "+sh)
				}
			}

			// One that the image has there is in no file until the tool runs.
			g := t.Guest(executor.Setup{System: s})
			write(t, g, ownAnchors, string(g.Second()), "644")
			must(t, g, s.Update)
			exits(t, g, 0, g.Initialize())
			onlyRelay(t, g, "after initialize, with a root of the image's")
			must(t, g, s.Update)
			relayAndOwn(t, g, "after "+s.Update+", with a root of the image's")
		},
	}
}

var (
	exclusiveOwnEL9    = exclusiveOwnOn(executor.EL9)
	exclusiveOwnEL10   = exclusiveOwnOn(executor.EL10)
	exclusiveOwnFedora = exclusiveOwnOn(executor.Fedora)
)

var exclusiveBare = runner.Case{
	Name:  "exclusive gives a system with no certificates the relay's",
	Cites: []string{"INIT-18", "INIT-19", "INIT-26"},
	Role:  roleExecutor,
	Run: func(t *runner.T) {
		s := built("echo \"$SSL_CERT_FILE\"\n")
		s.System = executor.Bare
		g := t.Guest(s)
		if r := exits(t, g, 0, g.Initialize()); r.Stdout != "/etc/ssl/certs/ca-certificates.crt\n" {
			t.Errorf("the build's CA bundle is %q", r.Stdout)
		}
		holdsFile(t, g, "/etc/ssl/certs/ca-certificates.crt", string(g.CA()))
	},
}

var exclusiveUnwritable = runner.Case{
	Name:  "a bundle that exclusive cannot replace stops, reported",
	Cites: []string{"INIT-19", "INIT-43"},
	Role:  roleExecutor,
	Run: func(t *runner.T) {
		const bundle = "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem"
		s := answers(map[string][]executor.Answer{script: notRun()})
		s.System, s.ReadOnly = executor.EL9, map[string][]byte{bundle: []byte("other roots\n")}
		g := t.Guest(s)
		reported(t, g, run(t, g, g.Initialize()))
	},
}

// oneFile are the files of INIT-19 outside /etc/ssl/certs that a Debian guest
// can be given, as another package or an image's author would make them.
var oneFile = []string{"/etc/ssl/cert.pem", "/etc/pki/tls/cert.pem", "/etc/pki/tls/certs/ca-bundle.crt",
	"/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem", "/etc/pki/ca-trust/extracted/openssl/ca-bundle.trust.crt"}

// otherLink is a certificate-hash link of another root's.
const otherLink = "/01234567.0"

// otherRoots prints each certificate file and link in the guest that is not the
// relay's CA alone: the bundles it is told, and what the directories of
// certificates have beside them.
const otherRoots = `ca=` + caFile + `
for f in "$@"; do cmp -s "$ca" "$f" || echo "$f"; done
for f in /etc/ssl/certs/* /etc/pki/tls/certs/*.[0-9]* /etc/pki/ca-trust/extracted/pem/directory-hash/*; do
	[ ! -e "$f" ] && [ ! -L "$f" ] || cmp -s "$ca" "$f" || echo "$f"
done`

func onlyCA(t *runner.T, g *executor.Guest, when string, files ...string) {
	r := exits(t, g, 0, executor.Command{Args: append([]string{"/bin/sh", "-c", otherRoots, "sh"}, files...)})
	if r.Stdout != "" {
		t.Errorf("%s these do not hold the relay's certificate alone:\n%s", when, r.Stdout)
	}
}

// exclusiveHook looks at every file that exclusive makes and not at OpenSSL's
// directory alone: update-ca-certificates writes only that one, so a hook that
// restores no other passes on a system that has no other.
var exclusiveHook = runner.Case{
	Name:  "the hook of update-ca-certificates restores every file that exclusive made",
	Cites: []string{"INIT-19"},
	Role:  roleExecutor,
	Run: func(t *runner.T) {
		g := t.Guest(executor.Setup{})
		others := func() {
			for _, f := range slices.Concat(oneFile, []string{"/usr/share/other-roots.pem",
				"/etc/pki/ca-trust/extracted/pem/directory-hash/other.pem"}) {
				write(t, g, f, string(g.Second()), "644")
			}
			must(t, g, "for d in /etc/pki/tls/certs /etc/pki/ca-trust/extracted/pem/directory-hash; do "+
				"ln -s /usr/share/other-roots.pem $d"+otherLink+"; done")
		}
		others()
		secondTrusted(t, g)
		exits(t, g, 0, g.Initialize())
		onlyCA(t, g, "after initialize", oneFile...)
		others()
		must(t, g, g.System.Update)
		onlyCA(t, g, "after "+g.System.Update, oneFile...)
		trusts(t, g, "after "+g.System.Update, true, false)
	},
}

// exclusiveLinks: an image may take its roots from a store that is mounted
// read-only, by links, and builds all the same. That a link whose target can be
// written stays is what the cases of the systems hold (systemLinks).
var exclusiveLinks = runner.Case{
	Name:  "exclusive replaces a link whose target cannot be written, or that leads to itself",
	Cites: []string{"INIT-19"},
	Role:  roleExecutor,
	Run: func(t *runner.T) {
		const store = "/store/certs/ca-bundle.crt"
		for _, links := range []string{
			"ln -sf " + store + " " + debianBundle + "; ln -s cert.pem /etc/ssl/cert.pem",
			"rm -r /etc/ssl/certs; ln -s /store/certs /etc/ssl/certs; ln -s " + store + " /etc/ssl/cert.pem",
		} {
			g := t.Guest(executor.Setup{ReadOnly: map[string][]byte{store: []byte("other roots\n")}})
			must(t, g, links)
			t.Logf("after %s", links)
			exits(t, g, 0, g.Initialize())
			onlyCA(t, g, "after initialize", debianBundle, "/etc/ssl/cert.pem")
			trusts(t, g, "after initialize", true, false)
			holdsFile(t, g, store, "other roots\n")
			must(t, g, g.System.Update)
			onlyCA(t, g, "after "+g.System.Update, debianBundle, "/etc/ssl/cert.pem")
		}
	},
}

// appends is a guest whose build has the mode append.
func appends(s executor.System) executor.Setup {
	return executor.Setup{System: s, Answers: map[string][]executor.Answer{
		config: {{Body: []byte(executor.Append)}}, script: notRun(),
	}}
}

var appendTool = runner.Case{
	Name:  "append adds the relay's root with update-ca-certificates",
	Cites: []string{"INIT-18", "INIT-20"},
	Role:  roleExecutor,
	Run: func(t *runner.T) {
		for _, s := range []executor.System{executor.Debian, executor.Alpine} {
			g := t.Guest(appends(s))
			secondTrusted(t, g)
			exits(t, g, 0, g.Initialize())
			trusts(t, g, "after initialize", true, true)
			if b := read(t, g, debianBundle); !strings.Contains(b, string(g.CA())) || !strings.Contains(b, string(g.Second())) {
				t.Errorf("%s: %s does not hold both roots", s.Name, debianBundle)
			}
			holdsFile(t, g, caFile, string(g.CA()))
			// It is the tool that knows the root, so an update keeps it.
			must(t, g, s.Update)
			trusts(t, g, "after "+s.Update, true, true)
		}
	},
}

var appendNoTool = runner.Case{
	Name:  "append without update-ca-certificates adds to the system's bundle",
	Cites: []string{"INIT-18", "INIT-20"},
	Role:  roleExecutor,
	Run: func(t *runner.T) {
		const bundle = "/etc/pki/tls/certs/ca-bundle.crt"
		g := t.Guest(appends(executor.EL9))
		secondTrusted(t, g)
		before, links := read(t, g, bundle), must(t, g, systemLinks)
		exits(t, g, 0, g.Initialize())
		trusts(t, g, "after initialize", true, true)
		if got := read(t, g, bundle); got != before+"\n"+string(g.CA()) {
			t.Errorf("%s is not what it was with the CA after it: it had %d bytes and has %d", bundle, len(before), len(got))
		}
		if got := must(t, g, systemLinks); got != links {
			t.Errorf("the system's links were\n%s\nand are\n%s", links, got)
		}
		holdsFile(t, g, caFile, string(g.CA()))
	},
}

var appendFails = runner.Case{
	Name:  "append that does not put the root in the bundle stops, reported",
	Cites: []string{"INIT-20", "INIT-43"},
	Role:  roleExecutor,
	Run: func(t *runner.T) {
		for _, tool := range []string{"exit 3", "exit 0"} {
			g := t.Guest(appends(executor.Debian))
			write(t, g, "/usr/local/sbin/update-ca-certificates", "#!/bin/sh\n"+tool+"\n", "755")
			t.Logf("an update-ca-certificates that does %q", tool)
			reported(t, g, run(t, g, g.Initialize()), "ca-certificates") // the tool, or its bundle
		}
		s := appends(executor.EL9)
		s.ReadOnly = map[string][]byte{"/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem": []byte("other roots\n")}
		g := t.Guest(s)
		reported(t, g, run(t, g, g.Initialize()), "/etc/pki/")

		g = t.Guest(appends(executor.Bare))
		reported(t, g, run(t, g, g.Initialize()), "bundle")
	},
}
