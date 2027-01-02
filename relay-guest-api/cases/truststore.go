package cases

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha1" // the JKS integrity digest is SHA-1 by format (GUEST-59)
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"unicode/utf16"

	"github.com/buildwarden/buildwarden-specs/conformance/runner"
	"github.com/buildwarden/buildwarden-specs/conformance/truststore"
)

// The cases of the truststore paths of artifacts (GUEST-58 to GUEST-60).
// Each reads what the relay served with a reader of its own, below, which
// checks the store's integrity under the password and finds the one
// trusted-certificate entry; then it holds the bytes to the harness's
// writer of the same certificate, since GUEST-59 and GUEST-60 fix every
// byte.

// truststoreServed is the case of one truststore path: GET on port 80 and
// inside TLS answers 200 with its Content-Type, the claim's ca_cert alone
// under the alias warden, the same bytes each time and those the document
// states for the certificate; nothing of it is recorded.
func truststoreServed(name, cite, path, ctype string, read func([]byte) ([]byte, error), want func(*x509.Certificate) []byte) runner.Case {
	return runner.Case{
		Name:  name,
		Cites: []string{"GUEST-58", cite, "GUEST-50"},
		Role:  "relay",
		Ends:  true,
		Run: func(t *runner.T) {
			w := startWeb(t, webOpts{})
			rep := w.get("artifacts", path)
			expect(t, "GET http://artifacts"+path, rep, http.StatusOK, ctype, nil)
			again := w.send(443, "artifacts", request(http.MethodGet, path, "artifacts", nil))
			expect(t, "GET https://artifacts"+path, again, http.StatusOK, ctype, rep.body)
			if rep.status == http.StatusOK {
				switch cert, err := read(rep.body); {
				case err != nil:
					t.Errorf("http://artifacts%s: %v", path, err)
				case !bytes.Equal(cert, w.ca.Raw):
					t.Errorf("http://artifacts%s holds a certificate of %d bytes that is not the claim's ca_cert", path, len(cert))
				}
				if exp := want(w.ca); !bytes.Equal(rep.body, exp) {
					t.Errorf("http://artifacts%s is %d bytes that differ from the %d the document states for the claim's ca_cert, first at byte %d", path, len(rep.body), len(exp), firstDiff(rep.body, exp))
				}
			}
			l := w.exit()
			notRecorded(t, l, path, []string{path}, rep.body)
		},
	}
}

var (
	jksServed = truststoreServed("/ca.jks serves the claim's ca_cert as a JKS truststore under the alias warden and the password changeit, the same bytes each time, not recorded",
		"GUEST-59", truststore.JKSPath, truststore.JKSMediaType, readJKS, truststore.JKS)
	pkcs12Served = truststoreServed("/ca.p12 serves the claim's ca_cert as a PKCS #12 truststore under the alias warden and the password changeit, the same bytes each time, not recorded",
		"GUEST-60", truststore.PKCS12Path, truststore.PKCS12MediaType, readPKCS12, truststore.PKCS12)
)

// truststoreNamesFree: a truststore path reserves no name. A POST to each is
// an upload, stored and recorded as the artifact of its name, and a GET of
// it afterwards still answers the truststore, not the artifact.
var truststoreNamesFree = runner.Case{
	Name:  "a POST to /ca.jks or /ca.p12 stores an artifact of that name, and a GET of either still serves the truststore",
	Cites: []string{"GUEST-31", "GUEST-58"},
	Role:  "relay",
	Ends:  true,
	Run: func(t *runner.T) {
		w := startWeb(t, webOpts{})
		paths := []string{truststore.JKSPath, truststore.PKCS12Path}
		want := map[string][]byte{truststore.JKSPath: truststore.JKS(w.ca), truststore.PKCS12Path: truststore.PKCS12(w.ca)}
		for i, p := range paths {
			body := pattern(3000, byte(40+i))
			name := p[1:]
			expect(t, "POST http://artifacts"+p, w.post("artifacts", p, body), http.StatusOK, "text/plain",
				fmt.Appendf(nil, "artifact stored: %s (%d bytes)\n", name, len(body)))
			if got, ok := w.coll.Artifacts()[name]; !ok || !bytes.Equal(got, body) {
				t.Errorf("the collector holds the artifact %s as %d bytes (%v), want the %d the build sent", name, len(got), ok, len(body))
			}
			expect(t, "GET http://artifacts"+p+" after an upload of that name", w.get("artifacts", p), http.StatusOK, "", want[p])
		}
		l := w.exit()
		for i, p := range paths {
			if !artifactRecorded(l, p[1:], pattern(3000, byte(40+i))) {
				t.Errorf("the ledger has no artifact record named %s with the bytes the build sent", p[1:])
			}
		}
	},
}

// firstDiff is the index of the first byte where a and b differ, or the
// shorter one's length.
func firstDiff(a, b []byte) int {
	for i := range min(len(a), len(b)) {
		if a[i] != b[i] {
			return i
		}
	}
	return min(len(a), len(b))
}

// readJKS reads a JKS keystore of version 2 with one trusted-certificate
// entry under the alias warden and type X.509, checks its integrity digest
// under the password changeit, and returns the entry's certificate.
func readJKS(b []byte) ([]byte, error) {
	r := bytes.NewReader(b)
	var head struct{ Magic, Version, Count, Tag uint32 }
	if err := binary.Read(r, binary.BigEndian, &head); err != nil {
		return nil, fmt.Errorf("not a JKS keystore: %w", err)
	}
	if head.Magic != 0xFEEDFEED || head.Version != 2 || head.Count != 1 || head.Tag != 2 {
		return nil, fmt.Errorf("magic %#x, version %d, %d entries, the first of tag %d; want 0xfeedfeed, 2, 1 and 2 (a trusted certificate)", head.Magic, head.Version, head.Count, head.Tag)
	}
	utf := func() (string, error) {
		var n uint16
		if err := binary.Read(r, binary.BigEndian, &n); err != nil {
			return "", err
		}
		s := make([]byte, n)
		_, err := r.Read(s)
		return string(s), err
	}
	alias, err := utf()
	if err != nil || alias != truststore.Alias {
		return nil, fmt.Errorf("the entry's alias is %q (%v), want %q", alias, err, truststore.Alias)
	}
	var created uint64
	if err := binary.Read(r, binary.BigEndian, &created); err != nil {
		return nil, fmt.Errorf("the entry's creation time: %w", err)
	}
	if typ, err := utf(); err != nil || typ != "X.509" {
		return nil, fmt.Errorf("the entry's certificate type is %q (%v), want X.509", typ, err)
	}
	var n uint32
	if err := binary.Read(r, binary.BigEndian, &n); err != nil || int(n) > r.Len() {
		return nil, fmt.Errorf("the entry's certificate length %d (%v) runs past the store", n, err)
	}
	cert := make([]byte, n)
	_, _ = r.Read(cert)
	if r.Len() != sha1.Size {
		return nil, fmt.Errorf("%d bytes follow the entry, want the %d of the digest alone", r.Len(), sha1.Size)
	}
	body := b[:len(b)-sha1.Size]
	h := sha1.New()
	for _, u := range utf16.Encode([]rune(truststore.Password)) {
		_, _ = h.Write([]byte{byte(u >> 8), byte(u)})
	}
	_, _ = h.Write([]byte("Mighty Aphrodite"))
	_, _ = h.Write(body)
	if !bytes.Equal(h.Sum(nil), b[len(body):]) {
		return nil, errors.New("the integrity digest does not hold under the password changeit")
	}
	if c, err := x509.ParseCertificate(cert); err != nil {
		return nil, fmt.Errorf("the entry's certificate: %w", err)
	} else if want := uint64(c.NotBefore.UnixMilli()); created != want {
		return nil, fmt.Errorf("the entry was created at %d ms, want the certificate's NotBefore, %d", created, want)
	}
	return cert, nil
}

// The ASN.1 of a PKCS #12 store as GUEST-60 has it (RFC 7292).
type (
	pfx struct {
		Version  int
		AuthSafe contentInfo
		MacData  macData
	}
	// A RawValue takes the whole element, the [0] included, whatever its
	// tag parameters: its Bytes are then the one element inside.
	contentInfo struct {
		ContentType asn1.ObjectIdentifier
		Content     asn1.RawValue `asn1:"tag:0"`
	}
	macData struct {
		Mac        digestInfo
		MacSalt    []byte
		Iterations int
	}
	digestInfo struct {
		Algorithm asn1.RawValue
		Digest    []byte
	}
	safeBag struct {
		ID         asn1.ObjectIdentifier
		Value      asn1.RawValue `asn1:"tag:0"`
		Attributes []attribute   `asn1:"set"`
	}
	certBag struct {
		ID    asn1.ObjectIdentifier
		Value []byte `asn1:"explicit,tag:0"`
	}
	attribute struct {
		ID     asn1.ObjectIdentifier
		Values asn1.RawValue `asn1:"set"`
	}
)

var (
	oidData            = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
	oidCertBag         = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 10, 1, 3}
	oidX509Certificate = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 22, 1}
	oidFriendlyName    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 20}
	oidTrustedKeyUsage = asn1.ObjectIdentifier{2, 16, 840, 1, 113894, 746875, 1, 1}
	oidAnyExtendedKey  = asn1.ObjectIdentifier{2, 5, 29, 37, 0}
	oidSHA256          = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
)

// unmarshalAll reads one DER value of b into v, with nothing after it.
func unmarshalAll(what string, b []byte, v any) error {
	rest, err := asn1.Unmarshal(b, v)
	if err != nil {
		return fmt.Errorf("%s: %w", what, err)
	}
	if len(rest) > 0 {
		return fmt.Errorf("%s: %d bytes follow it", what, len(rest))
	}
	return nil
}

// dataContent is the content of a ContentInfo of type data, an OCTET STRING.
func dataContent(what string, ci contentInfo) ([]byte, error) {
	if !ci.ContentType.Equal(oidData) {
		return nil, fmt.Errorf("%s is of type %s, want data (%s): unencrypted", what, ci.ContentType, oidData)
	}
	var b []byte
	if err := unmarshalAll(what+"'s content", ci.Content.Bytes, &b); err != nil {
		return nil, err
	}
	return b, nil
}

// readPKCS12 reads a PKCS #12 store of version 3 whose MAC is HMAC-SHA256
// under the password changeit and holds, unencrypted, one certBag of an
// X.509 certificate with the friendly name warden and Oracle's trusted key
// usage for any purpose, and returns the certificate.
func readPKCS12(b []byte) ([]byte, error) {
	var p pfx
	if err := unmarshalAll("the PFX", b, &p); err != nil {
		return nil, err
	}
	if p.Version != 3 {
		return nil, fmt.Errorf("the PFX's version is %d, want 3", p.Version)
	}
	auth, err := dataContent("the PFX's authSafe", p.AuthSafe)
	if err != nil {
		return nil, err
	}
	var alg struct {
		Algorithm asn1.ObjectIdentifier
		Params    asn1.RawValue `asn1:"optional"`
	}
	m := p.MacData
	if err := unmarshalAll("the MAC's digest algorithm", m.Mac.Algorithm.FullBytes, &alg); err != nil {
		return nil, err
	}
	if !alg.Algorithm.Equal(oidSHA256) || len(alg.Params.FullBytes) > 0 {
		return nil, fmt.Errorf("the MAC's digest algorithm is %s with %d bytes of parameters, want SHA-256 (%s) with none", alg.Algorithm, len(alg.Params.FullBytes), oidSHA256)
	}
	if m.Iterations != truststore.MACIterations || len(m.MacSalt) != 20 {
		return nil, fmt.Errorf("the MAC has %d iterations and a salt of %d bytes, want %d and 20", m.Iterations, len(m.MacSalt), truststore.MACIterations)
	}
	if !hmac.Equal(m.Mac.Digest, truststore.MAC(auth, truststore.Password, m.MacSalt, m.Iterations)) {
		return nil, errors.New("the MAC does not hold under the password changeit")
	}
	var safes []contentInfo
	if err := unmarshalAll("the AuthenticatedSafe", auth, &safes); err != nil {
		return nil, err
	}
	if len(safes) != 1 {
		return nil, fmt.Errorf("the AuthenticatedSafe holds %d ContentInfos, want 1", len(safes))
	}
	sc, err := dataContent("the AuthenticatedSafe's ContentInfo", safes[0])
	if err != nil {
		return nil, err
	}
	var bags []safeBag
	if err := unmarshalAll("the SafeContents", sc, &bags); err != nil {
		return nil, err
	}
	if len(bags) != 1 || !bags[0].ID.Equal(oidCertBag) {
		return nil, fmt.Errorf("the SafeContents holds %d bags, want one certBag (%s)", len(bags), oidCertBag)
	}
	var cb certBag
	if err := unmarshalAll("the certBag", bags[0].Value.Bytes, &cb); err != nil {
		return nil, err
	}
	if !cb.ID.Equal(oidX509Certificate) {
		return nil, fmt.Errorf("the certBag is of type %s, want x509Certificate (%s)", cb.ID, oidX509Certificate)
	}
	var ids []string
	for _, a := range bags[0].Attributes {
		ids = append(ids, a.ID.String())
		switch {
		case a.ID.Equal(oidFriendlyName):
			var name asn1.RawValue
			if err := unmarshalAll("the friendlyName", a.Values.Bytes, &name); err != nil || name.Tag != asn1.TagBMPString || !bytes.Equal(name.Bytes, bmp(truststore.Alias)) {
				return nil, fmt.Errorf("the friendlyName is not the one BMPString %q", truststore.Alias)
			}
		case a.ID.Equal(oidTrustedKeyUsage):
			var usage asn1.ObjectIdentifier
			if err := unmarshalAll("the trusted key usage", a.Values.Bytes, &usage); err != nil || !usage.Equal(oidAnyExtendedKey) {
				return nil, fmt.Errorf("the trusted key usage is not the one value anyExtendedKeyUsage (%s)", oidAnyExtendedKey)
			}
		}
	}
	if want := []string{oidTrustedKeyUsage.String(), oidFriendlyName.String()}; !slices.Equal(ids, want) {
		return nil, fmt.Errorf("the certBag's attributes are %v, want %v", ids, want)
	}
	return cb.Value, nil
}

// bmp is s as a BMPString's bytes, UTF-16BE.
func bmp(s string) []byte {
	var b []byte
	for _, u := range utf16.Encode([]rune(s)) {
		b = append(b, byte(u>>8), byte(u))
	}
	return b
}
