package cases

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/buildwarden/buildwarden-specs/conformance/truststore"
)

// TestTruststoreReaders holds the suite's own readers to the harness's
// writers: each reads the certificate back, and refuses a store with one
// byte of the certificate changed, so that a relay's store whose digest or
// MAC does not hold fails the case.
func TestTruststoreReaders(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(9), Subject: pkix.Name{CommonName: "reader test CA"},
		NotBefore: time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC), NotAfter: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name  string
		store []byte
		read  func([]byte) ([]byte, error)
	}{
		{"JKS", truststore.JKS(cert), readJKS},
		{"PKCS12", truststore.PKCS12(cert), readPKCS12},
	} {
		got, err := c.read(c.store)
		if err != nil || !bytes.Equal(got, cert.Raw) {
			t.Errorf("%s: read %d bytes (%v), want the certificate", c.name, len(got), err)
		}
		// The certificate's last byte, in its signature, lies before the
		// JKS digest and inside the PKCS #12 MAC's content.
		at := bytes.Index(c.store, cert.Raw) + len(cert.Raw) - 1
		tampered := bytes.Clone(c.store)
		tampered[at] ^= 1
		if _, err := c.read(tampered); err == nil {
			t.Errorf("%s: read a store whose certificate was changed after its digest or MAC", c.name)
		}
	}
}
