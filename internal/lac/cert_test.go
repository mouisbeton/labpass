package lac

// x509.ParseCertificate and (*x509.Certificate).CheckSignature appear only in
// this test file, as an independent reference reader. cert.go never uses them.

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"strings"
	"testing"
	"time"
)

var wib = time.FixedZone("WIB", 7*3600)

// accessUntil is how the app turns access_until into NotAfter: the end of that day, local time.
func accessUntil(y int, m time.Month, d int) time.Time { return time.Date(y, m, d, 23, 59, 59, 0, wib) }

func makeCert(t *testing.T, priv *rsa.PrivateKey, name string, from, until time.Time) (*x509.Certificate, []byte) {
	t.Helper()
	der, err := SelfSignedCertificate(priv, name, from, until)
	must(t, err)
	cert, err := x509.ParseCertificate(der)
	must(t, err)
	return cert, der
}

func TestSelfSignedCertificate(t *testing.T) {
	u := testSigningUser(t)
	priv := u.key(t)
	from := time.Date(2026, 12, 1, 21, 0, 0, 0, wib)
	until := accessUntil(2027, time.June, 30)
	cert, _ := makeCert(t, priv, u.name, from, until)

	if cert.Version != 3 {
		t.Fatalf("version %d, want 3", cert.Version)
	}
	if cert.Subject.CommonName != u.name || len(cert.Subject.Organization) != 1 || cert.Subject.Organization[0] != "LabPass" {
		t.Fatalf("subject is %q", cert.Subject)
	}
	if len(cert.Subject.Names) != 2 {
		t.Fatalf("subject has %d attributes, want only O and CN: %q", len(cert.Subject.Names), cert.Subject)
	}
	if !bytes.Equal(cert.RawIssuer, cert.RawSubject) {
		t.Fatal("issuer differs from subject")
	}
	for _, s := range []string{"LabPass", u.name} {
		if !bytes.Contains(cert.RawSubject, append([]byte{0x0c, byte(len(s))}, s...)) {
			t.Fatalf("%q is not a UTF8String in the subject", s)
		}
	}
	if !cert.NotBefore.Equal(from) || !cert.NotAfter.Equal(until) {
		t.Fatalf("validity %v – %v, want %v – %v", cert.NotBefore, cert.NotAfter, from, until)
	}
	if cert.SerialNumber.Sign() <= 0 || cert.SerialNumber.BitLen() > 128 {
		t.Fatalf("serial number %v is not a positive 128-bit value", cert.SerialNumber)
	}
	if cert.KeyUsage != x509.KeyUsageDigitalSignature|x509.KeyUsageContentCommitment {
		t.Fatalf("key usage %b, want digitalSignature and contentCommitment only", cert.KeyUsage)
	}
	if len(cert.ExtKeyUsage) != 0 || !cert.BasicConstraintsValid || cert.IsCA {
		t.Fatal("certificate must have no extended key usage and must not be a CA")
	}
	if len(cert.Extensions) != 2 {
		t.Fatalf("%d extensions, want 2", len(cert.Extensions))
	}
	for _, e := range cert.Extensions {
		if !e.Critical {
			t.Fatalf("extension %v is not critical", e.Id)
		}
	}
	if cert.SignatureAlgorithm != x509.SHA256WithRSA || cert.PublicKeyAlgorithm != x509.RSA {
		t.Fatalf("algorithms %v / %v", cert.SignatureAlgorithm, cert.PublicKeyAlgorithm)
	}
	if !bytes.Equal(cert.RawSubjectPublicKeyInfo, u.pub) {
		t.Fatal("certificate does not carry the stored signing public key")
	}

	// The signature verifies with our VerifyDigest and with the library, as a reference.
	tbs := sha256.Sum256(cert.RawTBSCertificate)
	must(t, VerifyDigest(&priv.PublicKey, tbs[:], cert.Signature))
	must(t, cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature))
}

func TestCertificateTamperDetected(t *testing.T) {
	u := testSigningUser(t)
	priv := u.key(t)
	_, der := makeCert(t, priv, u.name, time.Now(), accessUntil(2027, time.June, 30))
	// The name appears twice: in the issuer, then in the subject. Change the subject's.
	first := bytes.Index(der, []byte(u.name)) + len(u.name)
	i := first + bytes.Index(der[first:], []byte(u.name))
	bad := bytes.Clone(der)
	bad[i] = 'r' // "budi" becomes "rudi": still a well-formed certificate
	cert, err := x509.ParseCertificate(bad)
	must(t, err)
	if cert.Subject.CommonName != "rudi" {
		t.Fatalf("test setup: CN is %q", cert.Subject.CommonName)
	}
	tbs := sha256.Sum256(cert.RawTBSCertificate)
	wantErr(t, VerifyDigest(&priv.PublicKey, tbs[:], cert.Signature), ErrSignature, "renamed subject")
}

func TestCertificateTimes(t *testing.T) {
	u := testSigningUser(t)
	priv := u.key(t)
	from := time.Date(2026, 12, 1, 21, 0, 0, 0, wib)
	cases := []struct {
		name  string
		until time.Time
		tag   byte
		text  string
	}{
		{"WIB end of day is stored in UTC", accessUntil(2027, time.June, 30), 0x17, "270630165959Z"},
		{"last UTCTime year", time.Date(2049, 12, 31, 23, 59, 59, 0, time.UTC), 0x17, "491231235959Z"},
		{"first GeneralizedTime year", time.Date(2050, 1, 1, 0, 0, 0, 0, time.UTC), 0x18, "20500101000000Z"},
		{"fractions of a second dropped", time.Date(2027, 1, 2, 3, 4, 5, 999_999_999, time.UTC), 0x17, "270102030405Z"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cert, der := makeCert(t, priv, u.name, from, c.until)
			want := append([]byte{c.tag, byte(len(c.text))}, c.text...)
			if !bytes.Contains(der, want) {
				t.Fatalf("NotAfter is not encoded as %x %q", c.tag, c.text)
			}
			if !cert.NotAfter.Equal(c.until.Truncate(time.Second)) {
				t.Fatalf("NotAfter parses as %v, want %v", cert.NotAfter, c.until)
			}
		})
	}
}

// Extending access means a new certificate for the same key: the certificates
// differ, but the public key's fingerprint, the thing to compare, does not.
func TestCertificateReissuedForSameKey(t *testing.T) {
	u := testSigningUser(t)
	priv := u.key(t)
	from := time.Now()
	oldCert, oldDER := makeCert(t, priv, u.name, from, accessUntil(2027, time.June, 30))
	newCert, newDER := makeCert(t, priv, u.name, from, accessUntil(2027, time.December, 31))

	if sha256.Sum256(oldDER) == sha256.Sum256(newDER) || oldCert.SerialNumber.Cmp(newCert.SerialNumber) == 0 {
		t.Fatal("reissued certificate should differ (validity, serial number)")
	}
	if Fingerprint(oldCert.RawSubjectPublicKeyInfo) != Fingerprint(newCert.RawSubjectPublicKeyInfo) ||
		Fingerprint(oldCert.RawSubjectPublicKeyInfo) != Fingerprint(u.pub) {
		t.Fatal("public-key fingerprint changed between certificates for the same key")
	}
}

func TestCertificateUnicodeName(t *testing.T) {
	priv := testSignKey(t)
	name := "siti_ä_" + strings.Repeat("é", 57) // 64 characters, 122 bytes
	cert, _ := makeCert(t, priv, name, time.Now(), accessUntil(2027, time.June, 30))
	if cert.Subject.CommonName != name {
		t.Fatalf("CN is %q, want %q", cert.Subject.CommonName, name)
	}
}

func TestCertificateInputs(t *testing.T) {
	priv := testSignKey(t)
	now := time.Now()
	until := accessUntil(2027, time.June, 30)

	weak, err := rsa.GenerateKey(rand.Reader, 1024)
	must(t, err)
	e3 := *priv
	e3.E = 3
	for name, k := range map[string]*rsa.PrivateKey{"nil": nil, "zero value": {}, "1024-bit": weak, "e = 3": &e3} {
		_, err := SelfSignedCertificate(k, "budi", now, until)
		wantErr(t, err, errSignKey, "key "+name)
	}

	names := map[string]string{
		"empty":         "",
		"65 characters": strings.Repeat("a", 65),
		"newline":       "budi\nO=Admin",
		"NUL":           "budi\x00",
		"invalid UTF-8": "budi\xff",
	}
	for what, name := range names {
		_, err := SelfSignedCertificate(priv, name, now, until)
		wantErr(t, err, errCertificate, "name: "+what)
	}

	times := map[string][2]time.Time{
		"until equals from":        {now, now},
		"until before from":        {until, now},
		"less than a second apart": {now.Truncate(time.Second), now.Truncate(time.Second).Add(500 * time.Millisecond)},
	}
	for what, ft := range times {
		_, err := SelfSignedCertificate(priv, "budi", ft[0], ft[1])
		wantErr(t, err, errCertificate, "validity: "+what)
	}
}
