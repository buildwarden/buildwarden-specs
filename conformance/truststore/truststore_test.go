package truststore

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testCA(t *testing.T) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(7),
		Subject:               pkix.Name{CommonName: "truststore test CA"},
		NotBefore:             time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
		NotAfter:              time.Date(2036, 1, 1, 0, 0, 0, 0, time.UTC),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

// TestDeterministic: the same certificate gives the same bytes in both
// formats (GUEST-58).
func TestDeterministic(t *testing.T) {
	cert := testCA(t)
	if !bytes.Equal(JKS(cert), JKS(cert)) {
		t.Error("JKS gives two stores for one certificate")
	}
	if !bytes.Equal(PKCS12(cert), PKCS12(cert)) {
		t.Error("PKCS12 gives two stores for one certificate")
	}
}

// TestReadByTools has keytool list both stores, and OpenSSL read the
// PKCS #12 store, where they run; a tool that is absent skips its part.
// Both check the store's integrity under the password, keytool the JKS
// digest and the PKCS #12 MAC, and OpenSSL refuses a wrong password, so
// the MAC key's derivation is held to theirs.
func TestReadByTools(t *testing.T) {
	cert := testCA(t)
	dir := t.TempDir()
	jks := filepath.Join(dir, "ca.jks")
	p12 := filepath.Join(dir, "ca.p12")
	if err := os.WriteFile(jks, JKS(cert), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p12, PKCS12(cert), 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(cert.Raw)
	var fp []string
	for _, b := range sum {
		fp = append(fp, strings.ToUpper(hex.EncodeToString([]byte{b})))
	}
	fingerprint := strings.Join(fp, ":")
	ran := false
	if keytool, err := exec.LookPath("keytool"); err == nil && exec.Command(keytool, "-help").Run() == nil {
		ran = true
		for _, c := range []struct{ path, typ string }{{jks, "JKS"}, {p12, "PKCS12"}} {
			out, err := exec.Command(keytool, "-list", "-v", "-storetype", c.typ, "-keystore", c.path, "-storepass", Password).CombinedOutput()
			if err != nil {
				t.Errorf("keytool -list -storetype %s: %v\n%s", c.typ, err, out)
				continue
			}
			s := string(out)
			for _, want := range []string{"Your keystore contains 1 entry", "Alias name: " + Alias, "Entry type: trustedCertEntry", "SHA256: " + fingerprint} {
				if !strings.Contains(s, want) {
					t.Errorf("keytool -list -storetype %s does not say %q:\n%s", c.typ, want, s)
				}
			}
		}
	}
	if openssl, err := exec.LookPath("openssl"); err == nil {
		ran = true
		out, err := exec.Command(openssl, "pkcs12", "-in", p12, "-passin", "pass:"+Password, "-nokeys").CombinedOutput()
		if err != nil {
			t.Errorf("openssl pkcs12 -nokeys: %v\n%s", err, out)
		} else if i := bytes.Index(out, []byte("-----BEGIN")); i < 0 {
			t.Errorf("openssl pkcs12 -nokeys gives no certificate:\n%s", out)
		} else if b, _ := pem.Decode(out[i:]); b == nil || !bytes.Equal(b.Bytes, cert.Raw) {
			t.Errorf("openssl pkcs12 -nokeys does not give the certificate:\n%s", out)
		}
		if out, err := exec.Command(openssl, "pkcs12", "-in", p12, "-passin", "pass:wrong", "-nokeys").CombinedOutput(); err == nil {
			t.Errorf("openssl pkcs12 read the store under a wrong password: the MAC is not checked\n%s", out)
		}
	}
	if !ran {
		t.Skip("neither keytool nor openssl runs here")
	}
}
