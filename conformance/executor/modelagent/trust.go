package main

import (
	"bytes"
	"crypto/sha1"
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
)

const caFile = "/usr/local/share/ca-certificates/warden-ca.crt"

// bundles are the ones an executor looks up, in order.
var bundles = []string{
	"/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/cert.pem",
}

func exists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

func systemBundle() string {
	for _, b := range bundles {
		if exists(b) {
			return b
		}
	}
	return ""
}

func authority() ([]byte, error) {
	b, status, err := get("http://artifacts/ca.pem")
	if err != nil && (fault != caStatusIgnored || status == 0) {
		return nil, err
	}
	block, _ := pem.Decode(b)
	if block == nil {
		err = errors.New("the CA is not PEM")
	} else {
		_, err = x509.ParseCertificate(block.Bytes)
	}
	if fault == anyCA || fault == caStatusIgnored {
		err = nil
	}
	return b, err
}

func trust() int {
	ca, err := authority()
	mode := appendMode
	if err == nil && fault == trustExclusive {
		mode, err = config()
	}
	if err == nil {
		err = install(ca, mode)
	}
	if err != nil {
		say("trust: %v", err)
		return 1
	}
	return 0
}

func install(ca []byte, mode string) error {
	if err := errors.Join(os.MkdirAll(filepath.Dir(caFile), 0o755), os.WriteFile(caFile, ca, 0o644)); err != nil {
		return err
	}
	if mode == exclusiveMode {
		err := exclusive(ca)
		if fault == exclusiveGoesOn {
			return nil
		}
		return err
	}
	return add(ca)
}

func add(ca []byte) error {
	tool, err := exec.LookPath("update-ca-certificates")
	if err == nil && fault != appendReplaces {
		out, err := exec.Command(tool).CombinedOutput()
		if err != nil && fault != toolFailureKept {
			return fmt.Errorf("update-ca-certificates: %w: %s", err, out)
		}
		if err == nil {
			return holds(ca)
		}
	}
	b := systemBundle()
	if b == "" {
		return errors.New("there is no bundle to add the CA to")
	}
	if fault == appendReplaces {
		return put(b, ca)
	}
	f, err := os.OpenFile(b, os.O_APPEND|os.O_WRONLY, 0)
	if err == nil {
		_, err = f.Write(append([]byte("\n"), ca...))
		err = errors.Join(err, f.Close())
	}
	if fault == appendGoesOn {
		return nil
	}
	if err != nil {
		return err
	}
	return holds(ca)
}

// holds is an error unless the system's bundle has the CA.
func holds(ca []byte) error {
	if fault == appendUnchecked {
		return nil
	}
	b, err := os.ReadFile(systemBundle())
	if err == nil && !bytes.Contains(b, bytes.TrimSpace(ca)) {
		err = fmt.Errorf("%s has not the CA", systemBundle())
	}
	return err
}

// put replaces the file that p leads to, so that p and a file's other names
// stay.
func put(p string, b []byte) error {
	if to, err := filepath.EvalSymlinks(p); err == nil {
		p = to
	}
	_ = os.Remove(p)
	return errors.Join(os.MkdirAll(filepath.Dir(p), 0o755), os.WriteFile(p, b, 0o644))
}

// trustedFile has the CA in OpenSSL's trusted form, what it is trusted for, here
// everything, after the certificate. Red Hat's own tool writes ca-bundle.trust.crt
// so, and so does the model, for the cases to take it: the document asks for the
// certificate there, and not for the CA file's bytes.
const trustedFile = dataDir + "/relay-trusted.pem"

func trustedForm(ca []byte) []byte {
	block, _ := pem.Decode(ca)
	return pem.EncodeToMemory(&pem.Block{Type: "TRUSTED CERTIFICATE",
		Bytes: append(bytes.Clone(block.Bytes), 0x30, 0x00)}) // an empty X509_CERT_AUX
}

// The model leaves the work to one shell script, which exclusive runs now and
// update-ca-certificates runs again as its hook. HASH is the certificate's
// subject hash.
const restore = `#!/bin/sh
set -e
ca=` + caFile + `
trusted=` + trustedFile + `
new() {
	mkdir -p "$(dirname "$1")"
	rm -f "$1" || :
	case $1 in */ca-bundle.trust.crt) cat "$trusted" ;; *) cat "$ca" ;; esac > "$1"
}
follow() { # where a link leads, whether or not that is there
	t=$1 left=40
	while [ -L "$t" ] && [ $left -gt 0 ]; do
		left=$((left - 1)) n=$(readlink "$t")
		case $n in /*) t=$n ;; *) t=$(dirname "$t")/$n ;; esac
	done
	[ ! -L "$t" ] && echo "$t"
}
put() {
	if [ -L "$1" ]; then
		if t=$(follow "$1") && (new "$t") 2>/dev/null; then return; fi
		rm "$1" # its target cannot be written, or it leads back to itself
	fi
	new "$1"
}
only() {
	find "$1" -mindepth 1 -maxdepth 1 ! \( -type l \( -name 'ca-bundle.*' -o -name ca-certificates.crt \) \) -exec rm -rf {} +
	cat "$ca" > "$1/relay.crt"
	ln -s relay.crt "$1/HASH.0"
	for l in "$1"/ca-bundle.* "$1/ca-certificates.crt"; do [ ! -L "$l" ] || put "$l"; done
}
certs=$(follow /etc/ssl/certs)
mkdir -p "$certs"
certs=$(cd "$certs" && pwd -P)
if [ "$certs" != /etc/pki/tls/certs ]; then only "$certs"; put "$certs/ca-certificates.crt"; fi
if [ -d /etc/pki/tls/certs ]; then
	for l in /etc/pki/tls/certs/????????.[0-9]; do [ ! -L "$l" ] || rm "$l"; done
	ln -s "$ca" /etc/pki/tls/certs/HASH.0
fi
if [ -d /etc/pki/ca-trust/extracted/pem/directory-hash ]; then only /etc/pki/ca-trust/extracted/pem/directory-hash; fi
for f in /etc/ssl/cert.pem /etc/pki/tls/cert.pem /etc/pki/tls/certs/ca-bundle.crt \
	/etc/pki/ca-trust/extracted/pem/*-ca-bundle.pem /etc/pki/ca-trust/extracted/openssl/ca-bundle.trust.crt; do
	if [ -e "$f" ] || [ -L "$f" ]; then put "$f"; fi
done
`

// replaceDirectoryLink takes the link /etc/ssl/certs away when the directory it leads
// to cannot be emptied and written, or is none, so that restore makes one there.
// /etc/pki/tls/certs is no such directory: it holds other files too.
func replaceDirectoryLink() error {
	const certs = "/etc/ssl/certs"
	if _, err := os.Readlink(certs); err != nil {
		return nil
	}
	to, err := filepath.EvalSymlinks(certs)
	if to == "/etc/pki/tls/certs" || errors.Is(err, fs.ErrNotExist) {
		return nil // restore makes what is not there
	}
	var in []os.DirEntry
	if err == nil {
		in, err = os.ReadDir(to)
	}
	for _, e := range in {
		if e.Type()&os.ModeSymlink == 0 {
			err = errors.Join(err, os.RemoveAll(filepath.Join(to, e.Name())))
		}
	}
	if err == nil {
		err = os.WriteFile(filepath.Join(to, "relay.crt"), nil, 0o644)
	}
	if err == nil {
		return nil
	}
	return os.Remove(certs)
}

const trustModule = `module: p11-kit-trust.so
trust-policy: yes
x-trust-lookup: pkcs11:library-description=PKCS%2311%20Kit%20Trust%20Module
disable-in: p11-kit-proxy
x-init-reserved: paths='` + caFile + ownRoots + `'
`

// ownRoots is the source of the roots that a build adds.
const ownRoots = ":/etc/pki/ca-trust/source"

var tlsDirectoryLines = regexp.MustCompile(`(?s)if \[ -d /etc/pki/tls/certs \]; then.*?\nfi\n`)

func exclusive(ca []byte) error {
	hash, err := subjectHash(ca)
	if err != nil {
		return err
	}
	script := strings.ReplaceAll(restore, "HASH", hash)
	if fault != linksFollowed {
		if err := replaceDirectoryLink(); err != nil {
			return err
		}
	}
	if err := errors.Join(os.MkdirAll(dataDir, 0o755), os.WriteFile(trustedFile, trustedForm(ca), 0o644)); err != nil {
		return err
	}
	switch fault {
	case readlinkCanonical:
		script = strings.Replace(script, `t=$(follow "$1")`, `t=$(readlink -f "$1")`, 1)
	case linksFollowed:
		script = strings.Replace(script, `rm "$1" #`, "exit 1 #", 1)
	case bundlesOnly:
		for _, b := range bundles {
			if exists(b) {
				if err := put(b, ca); err != nil {
					return err
				}
			}
		}
		return nil
	case hashLinksKept:
		script = tlsDirectoryLines.ReplaceAllString(script, "")
	case linksReplaced:
		script = strings.Replace(script, "certs=$(", "[ ! -L /etc/ssl/certs ] || rm /etc/ssl/certs\ncerts=$(", 1)
	}
	const hook = "/etc/ca-certificates/update.d/relay"
	if err := errors.Join(os.MkdirAll(filepath.Dir(hook), 0o755), os.WriteFile(hook, []byte(script), 0o755)); err != nil {
		return err
	}
	if out, err := exec.Command("/bin/sh", hook).CombinedOutput(); err != nil {
		return fmt.Errorf("%w: %s", err, bytes.TrimSpace(out))
	}
	switch fault {
	case noHook:
		if err := os.Remove(hook); err != nil {
			return err
		}
	case hookOneDirectory:
		one, _, _ := strings.Cut(script, "if [ -d /etc/pki/tls/certs ]")
		if err := os.WriteFile(hook, []byte(one), 0o755); err != nil {
			return err
		}
	}
	if exists("/etc/pki/ca-trust") && fault != noTrustModule {
		sources := ownRoots
		switch fault {
		case ownRootsRefused:
			sources = ""
		case distributionKept:
			sources += ":/usr/share/pki/ca-trust-source"
		}
		return put("/etc/pkcs11/modules/p11-kit-trust.module",
			[]byte(strings.Replace(trustModule, ownRoots, sources, 1)))
	}
	return nil
}

// subjectHash names the link that OpenSSL finds the certificate by: SHA-1 over
// its subject in OpenSSL's canonical form, each value a UTF8String in lower
// case, without the outer SEQUENCE. The suites' authority has a plain ASCII
// name, so the form's rules for white space are not needed here.
func subjectHash(ca []byte) (string, error) {
	block, _ := pem.Decode(ca)
	if block == nil {
		return "", errors.New("the CA is not PEM")
	}
	c, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "", err
	}
	h := sha1.New()
	for _, n := range c.Subject.Names {
		value, err := asn1.MarshalWithParams(strings.ToLower(fmt.Sprint(n.Value)), "utf8")
		if err != nil {
			return "", err
		}
		one, err := asn1.Marshal(struct {
			Type  asn1.ObjectIdentifier
			Value asn1.RawValue
		}{n.Type, asn1.RawValue{FullBytes: value}})
		if err != nil {
			return "", err
		}
		set, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true, Bytes: one})
		if err != nil {
			return "", err
		}
		h.Write(set)
	}
	return fmt.Sprintf("%08x", binary.LittleEndian.Uint32(h.Sum(nil))), nil
}
