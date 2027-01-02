// Package truststore writes the truststores a relay serves its build
// (relay-guest-api GUEST-58 to GUEST-60): the relay's certificate authority's
// certificate alone, as a JKS keystore and as a PKCS #12 store, each the
// same bytes for the same certificate. The harness's relay serves them, and
// the relay-guest-api suite holds a relay's to them byte for byte.
//
// Both are written by hand, field by field, as the document states them, so
// that each line here can be read against it.
package truststore

import (
	"crypto/hmac"
	"crypto/sha1" // the JKS integrity digest is SHA-1 by format (GUEST-59)
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"unicode/utf16"
)

// Alias is the one entry's alias in both formats, and Password the password
// both are kept under: the JDK's default, a public value, since a truststore
// holds no key (GUEST-58).
const (
	Alias    = "warden"
	Password = "changeit"
)

// The paths and their Content-Types (GUEST-59, GUEST-60).
const (
	JKSPath         = "/ca.jks"
	JKSMediaType    = "application/x-java-keystore"
	PKCS12Path      = "/ca.p12"
	PKCS12MediaType = "application/x-pkcs12"
)

// JKS is cert as GUEST-59's JKS keystore: version 2, one trusted-certificate
// entry under Alias, created at the certificate's NotBefore in milliseconds,
// with the integrity digest under Password.
func JKS(cert *x509.Certificate) []byte {
	var b []byte
	b = binary.BigEndian.AppendUint32(b, 0xFEEDFEED)
	b = binary.BigEndian.AppendUint32(b, 2) // the version
	b = binary.BigEndian.AppendUint32(b, 1) // one entry
	b = binary.BigEndian.AppendUint32(b, 2) // a trusted certificate
	b = binary.BigEndian.AppendUint16(b, uint16(len(Alias)))
	b = append(b, Alias...)
	b = binary.BigEndian.AppendUint64(b, uint64(cert.NotBefore.UnixMilli()))
	b = binary.BigEndian.AppendUint16(b, uint16(len("X.509")))
	b = append(b, "X.509"...)
	b = binary.BigEndian.AppendUint32(b, uint32(len(cert.Raw)))
	b = append(b, cert.Raw...)
	return append(b, JKSDigest(b, Password)...)
}

// JKSDigest is the JKS integrity digest of body, the store's bytes before
// it, under password: the SHA-1 of the password as UTF-16BE, the ASCII bytes
// "Mighty Aphrodite", and body.
func JKSDigest(body []byte, password string) []byte {
	h := sha1.New()
	for _, u := range utf16.Encode([]rune(password)) {
		_, _ = h.Write([]byte{byte(u >> 8), byte(u)})
	}
	_, _ = h.Write([]byte("Mighty Aphrodite"))
	_, _ = h.Write(body)
	return h.Sum(nil)
}

// The object identifiers of GUEST-60.
var (
	oidData            = []int{1, 2, 840, 113549, 1, 7, 1}
	oidCertBag         = []int{1, 2, 840, 113549, 1, 12, 10, 1, 3}
	oidX509Certificate = []int{1, 2, 840, 113549, 1, 9, 22, 1}
	oidFriendlyName    = []int{1, 2, 840, 113549, 1, 9, 20}
	oidTrustedKeyUsage = []int{2, 16, 840, 1, 113894, 746875, 1, 1}
	oidAnyExtendedKey  = []int{2, 5, 29, 37, 0}
	oidSHA256          = []int{2, 16, 840, 1, 101, 3, 4, 2, 1}
)

// MACIterations is the PKCS #12 MAC's iteration count (GUEST-60).
const MACIterations = 10000

// PKCS12 is cert as GUEST-60's PKCS #12 store: one unencrypted certBag with
// Oracle's trusted key usage and the friendly name Alias, and an
// HMAC-SHA256 MAC under Password, salted from the certificate.
func PKCS12(cert *x509.Certificate) []byte {
	bag := seq(oid(oidX509Certificate), explicit0(octets(cert.Raw)))
	// The two attributes in DER's order for a SET OF: the trusted key
	// usage's encoding is the shorter, so it sorts first.
	attrs := set(
		seq(oid(oidTrustedKeyUsage), set(oid(oidAnyExtendedKey))),
		seq(oid(oidFriendlyName), set(bmp(Alias))),
	)
	safeContents := seq(seq(oid(oidCertBag), explicit0(bag), attrs))
	authSafe := seq(seq(oid(oidData), explicit0(octets(safeContents))))
	salt := MACSalt(cert)
	mac := MAC(authSafe, Password, salt, MACIterations)
	macData := seq(seq(seq(oid(oidSHA256)), octets(mac)), octets(salt), integer(MACIterations))
	return seq(integer(3), seq(oid(oidData), explicit0(octets(authSafe))), macData)
}

// MACSalt is the MAC's salt for cert: the first 20 bytes of the SHA-256 of
// its DER (GUEST-60).
func MACSalt(cert *x509.Certificate) []byte {
	h := sha256.Sum256(cert.Raw)
	return h[:20]
}

// MAC is the HMAC-SHA256 of content under the key RFC 7292 Appendix B
// derives from password with SHA-256, ID 3 (a MAC key), salt and
// iterations.
func MAC(content []byte, password string, salt []byte, iterations int) []byte {
	m := hmac.New(sha256.New, macKey(password, salt, iterations))
	_, _ = m.Write(content)
	return m.Sum(nil)
}

// macKey is RFC 7292 Appendix B.2 for SHA-256 (u = 32, v = 64), ID 3, and a
// key of 32 bytes. With n = u there is one block, A_1, so the step that
// adjusts I for a next block never runs, and is not written.
func macKey(password string, salt []byte, iterations int) []byte {
	const v = 64
	fill := func(s []byte) []byte {
		if len(s) == 0 {
			return nil
		}
		out := make([]byte, v*((len(s)+v-1)/v))
		for i := range out {
			out[i] = s[i%len(s)]
		}
		return out
	}
	d := make([]byte, v)
	for i := range d {
		d[i] = 3
	}
	// The password as a BMPString with its two-byte terminator.
	p := append(bmpBytes(password), 0, 0)
	a := sha256.Sum256(append(append(d, fill(salt)...), fill(p)...))
	for range iterations - 1 {
		a = sha256.Sum256(a[:])
	}
	return a[:]
}

// bmpBytes is s in UTF-16BE, as a BMPString holds it.
func bmpBytes(s string) []byte {
	var b []byte
	for _, u := range utf16.Encode([]rune(s)) {
		b = append(b, byte(u>>8), byte(u))
	}
	return b
}

// tlv is a DER element: its tag, its length in fewest bytes, its content.
func tlv(tag byte, parts ...[]byte) []byte {
	var c []byte
	for _, p := range parts {
		c = append(c, p...)
	}
	out := []byte{tag}
	switch n := len(c); {
	case n < 0x80:
		out = append(out, byte(n))
	default:
		var l []byte
		for ; n > 0; n >>= 8 {
			l = append([]byte{byte(n)}, l...)
		}
		out = append(append(out, 0x80|byte(len(l))), l...)
	}
	return append(out, c...)
}

func seq(parts ...[]byte) []byte { return tlv(0x30, parts...) }
func set(parts ...[]byte) []byte { return tlv(0x31, parts...) }
func octets(b []byte) []byte     { return tlv(0x04, b) }
func bmp(s string) []byte        { return tlv(0x1e, bmpBytes(s)) }
func explicit0(b []byte) []byte  { return tlv(0xa0, b) }

// integer is a non-negative DER INTEGER.
func integer(n int) []byte {
	var b []byte
	for ; n > 0; n >>= 8 {
		b = append([]byte{byte(n)}, b...)
	}
	if len(b) == 0 || b[0]&0x80 != 0 {
		b = append([]byte{0}, b...)
	}
	return tlv(0x02, b)
}

// oid is a DER OBJECT IDENTIFIER of arcs, each in base 128.
func oid(arcs []int) []byte {
	b := base128(nil, arcs[0]*40+arcs[1])
	for _, a := range arcs[2:] {
		b = base128(b, a)
	}
	return tlv(0x06, b)
}

func base128(b []byte, n int) []byte {
	var g []byte
	g = append(g, byte(n&0x7f))
	for n >>= 7; n > 0; n >>= 7 {
		g = append([]byte{byte(n&0x7f) | 0x80}, g...)
	}
	return append(b, g...)
}
