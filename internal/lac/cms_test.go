package lac

import (
	"bytes"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type cmsFixture struct {
	priv    *rsa.PrivateKey
	certDER []byte
	cert    *x509.Certificate
	pubDER  []byte
	pdf     []byte // stands in for the PDF's /ByteRange bytes
	digest  []byte
}

func newCMSFixture(t *testing.T) cmsFixture {
	t.Helper()
	u := testSigningUser(t)
	priv := u.key(t)
	cert, certDER := makeCert(t, priv, u.name, time.Now().Add(-5*time.Minute), accessUntil(2027, time.June, 30))
	pdf := append([]byte("%PDF-1.7\n"), Random(10_000)...)
	d := sha256.Sum256(pdf)
	return cmsFixture{priv, certDER, cert, u.pub, pdf, d[:]}
}

func (f cmsFixture) build(t *testing.T) []byte {
	t.Helper()
	cms, err := BuildSignedData(f.priv, f.certDER, f.digest)
	must(t, err)
	return cms
}

func decodeCMS(t *testing.T, cms []byte) signedData {
	t.Helper()
	var ci contentInfo
	_, err := asn1.Unmarshal(cms, &ci)
	must(t, err)
	var sd signedData
	_, err = asn1.Unmarshal(ci.Content.Bytes, &sd)
	must(t, err)
	return sd
}

func encodeCMS(t *testing.T, sd signedData) []byte {
	t.Helper()
	der, err := asn1.Marshal(sd)
	must(t, err)
	return wrapSignedData(t, oidSignedData, der)
}

func wrapSignedData(t *testing.T, oid asn1.ObjectIdentifier, sdDER []byte) []byte {
	t.Helper()
	cms, err := asn1.Marshal(contentInfo{ContentType: oid, Content: asn1.RawValue{FullBytes: tlv(asn1.ClassContextSpecific, 0, true, sdDER)}})
	must(t, err)
	return cms
}

func mustMarshal(t *testing.T, v any) []byte {
	t.Helper()
	der, err := asn1.Marshal(v)
	must(t, err)
	return der
}

func mustAttr(t *testing.T, oid asn1.ObjectIdentifier, values ...[]byte) []byte {
	t.Helper()
	a, err := encodeAttribute(oid, values...)
	must(t, err)
	return a
}

// attributesOf lists the decoded signed attributes, in stored order.
func attributesOf(t *testing.T, si signerInfo) []attribute {
	t.Helper()
	var out []attribute
	for rest := si.SignedAttrs.Bytes; len(rest) > 0; {
		var a attribute
		var err error
		rest, err = asn1.Unmarshal(rest, &a)
		must(t, err)
		out = append(out, a)
	}
	return out
}

func wantSignatureErr(t *testing.T, err error, what string) {
	t.Helper()
	if !errors.Is(err, ErrSignature) {
		t.Fatalf("%s: got %v, want an ErrSignature", what, err)
	}
	if errors.Is(err, ErrDocumentChanged) {
		t.Fatalf("%s: reported as a changed document, want a broken signature: %v", what, err)
	}
}

// ---- Round trip and structure ----

func TestSignedDataRoundTrip(t *testing.T) {
	f := newCMSFixture(t)
	cms := f.build(t)

	// /Contents is a fixed-size placeholder: the SignedData, then zero padding.
	padded := append(bytes.Clone(cms), make([]byte, 8192-len(cms))...)
	for name, input := range map[string][]byte{"exact": cms, "zero-padded to 8 KB": padded} {
		signer, err := VerifySignedData(input, f.digest)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !bytes.Equal(signer.Certificate, f.certDER) || !bytes.Equal(signer.PublicKey, f.pubDER) {
			t.Fatalf("%s: signer is not the embedded certificate and key", name)
		}
		if Fingerprint(signer.PublicKey) != Fingerprint(f.pubDER) {
			t.Fatalf("%s: signer fingerprint differs from the stored signing key", name)
		}
	}
	if len(cms) > 4096 {
		t.Fatalf("SignedData is %d bytes; reserve more than that in /Contents", len(cms))
	}
}

func TestSignedDataStructure(t *testing.T) {
	f := newCMSFixture(t)
	sd := decodeCMS(t, f.build(t))

	if sd.Version != 1 || len(sd.DigestAlgorithms) != 1 || len(sd.SignerInfos) != 1 {
		t.Fatal("want SignedData version 1, one digest algorithm, one signer")
	}
	// SHA-256 with its parameters left out (RFC 5754).
	wantSHA256 := []byte{0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01}
	if !bytes.Equal(mustMarshal(t, sd.DigestAlgorithms[0]), wantSHA256) {
		t.Fatalf("digest algorithm encodes as % x", mustMarshal(t, sd.DigestAlgorithms[0]))
	}
	if !sd.EncapContentInfo.EContentType.Equal(oidData) || len(sd.EncapContentInfo.EContent.FullBytes) != 0 {
		t.Fatal("content must be id-data and detached")
	}
	if !bytes.Equal(sd.Certificates.Bytes, f.certDER) || len(sd.CRLs.FullBytes) != 0 {
		t.Fatal("certificates must be exactly the signer's certificate, with no CRLs")
	}

	si := sd.SignerInfos[0]
	if si.Version != 1 || !bytes.Equal(si.SID.Issuer.FullBytes, f.cert.RawIssuer) || si.SID.SerialNumber.Cmp(f.cert.SerialNumber) != 0 {
		t.Fatal("sid must be the certificate's issuer and serial number")
	}
	wantRSA := []byte{0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00}
	if !bytes.Equal(mustMarshal(t, si.SignatureAlgorithm), wantRSA) || len(si.UnsignedAttrs.FullBytes) != 0 {
		t.Fatal("signature algorithm must be rsaEncryption with NULL, and no unsigned attributes")
	}
	if len(si.Signature) != 384 {
		t.Fatalf("signature is %d bytes, want 384", len(si.Signature))
	}

	if si.SignedAttrs.FullBytes[0] != 0xa0 {
		t.Fatalf("signed attributes stored with tag %#x, want 0xa0", si.SignedAttrs.FullBytes[0])
	}
	attrs := attributesOf(t, si)
	if len(attrs) != 3 {
		t.Fatalf("%d signed attributes, want 3", len(attrs))
	}
	for i := 1; i < len(attrs); i++ {
		if bytes.Compare(mustMarshal(t, attrs[i-1]), mustMarshal(t, attrs[i])) >= 0 {
			t.Fatal("signed attributes are not in DER SET OF order")
		}
	}
	wantValue := map[string][]byte{
		oidAttrContentType.String():   mustMarshal(t, oidData),
		oidAttrMessageDigest.String(): mustMarshal(t, f.digest),
	}
	certHash := sha256.Sum256(f.certDER)
	// SigningCertificateV2 { certs { ESSCertIDv2 { certHash } } }: no hashAlgorithm (SHA-256 is the default).
	wantValue[oidAttrSigningCertV2.String()] = append([]byte{0x30, 0x26, 0x30, 0x24, 0x30, 0x22, 0x04, 0x20}, certHash[:]...)
	for _, a := range attrs {
		want, ok := wantValue[a.Type.String()]
		if !ok {
			t.Fatalf("unexpected attribute %v (signingTime belongs in /M for PAdES)", a.Type)
		}
		v, err := singleValue(a)
		must(t, err)
		if !bytes.Equal(v, want) {
			t.Fatalf("attribute %v is % x, want % x", a.Type, v, want)
		}
	}
}

// The signature is over the attributes encoded as a SET (0x31), not as stored (0xA0).
func TestSignedDataSignsAttributesAsSET(t *testing.T) {
	f := newCMSFixture(t)
	si := decodeCMS(t, f.build(t)).SignerInfos[0]
	stored := si.SignedAttrs.FullBytes
	asSET := append([]byte{0x31}, stored[1:]...)

	d := sha256.Sum256(asSET)
	must(t, VerifyDigest(&f.priv.PublicKey, d[:], si.Signature))
	d = sha256.Sum256(stored)
	wantErr(t, VerifyDigest(&f.priv.PublicKey, d[:], si.Signature), ErrSignature, "signature over the 0xA0 form")
}

// OpenSSL as an independent verifier (OpenSSL 3.0 or later).
func TestSignedDataOpenSSL(t *testing.T) {
	openssl, err := exec.LookPath("openssl")
	if err != nil {
		t.Skip("openssl not installed")
	}
	f := newCMSFixture(t)
	cms := f.build(t)
	dir := t.TempDir()
	write := func(name string, data []byte) string {
		p := filepath.Join(dir, name)
		must(t, os.WriteFile(p, data, 0o600))
		return p
	}
	cmsPath, pdfPath := write("sig.cms", cms), write("pdf.bin", f.pdf)
	certPath := write("cert.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.certDER}))

	verify := func(content string) (string, error) {
		// The self-signed certificate is the trust anchor; any purpose, since there is no CA.
		out, err := exec.Command(openssl, "cms", "-verify", "-inform", "DER", "-in", cmsPath,
			"-content", content, "-binary", "-CAfile", certPath, "-partial_chain", "-purpose", "any",
			"-out", os.DevNull).CombinedOutput()
		return string(out), err
	}
	if out, err := verify(pdfPath); err != nil || !strings.Contains(out, "Verification successful") {
		t.Fatalf("openssl rejected our SignedData: %v\n%s", err, out)
	}
	changed := bytes.Clone(f.pdf)
	changed[len(changed)/2] ^= 1
	if out, err := verify(write("changed.bin", changed)); err == nil {
		t.Fatalf("openssl accepted a changed document:\n%s", out)
	}

	out, err := exec.Command(openssl, "cms", "-cmsout", "-print", "-inform", "DER", "-in", cmsPath).CombinedOutput()
	must(t, err)
	for _, want := range []string{"contentType", "messageDigest", "signingCertificateV2", "eContent: <ABSENT>"} {
		if !strings.Contains(string(out), want) {
			t.Fatalf("openssl's dump lacks %q", want)
		}
	}
	if strings.Contains(string(out), "signingTime") {
		t.Fatal("openssl's dump shows a signingTime attribute")
	}
}

// ---- Verification refuses ----

func TestVerifySignedDataDocumentChanged(t *testing.T) {
	f := newCMSFixture(t)
	cms := f.build(t)
	changed := bytes.Clone(f.pdf)
	changed[100] ^= 1
	d := sha256.Sum256(changed)
	_, err := VerifySignedData(cms, d[:])
	wantErr(t, err, ErrDocumentChanged, "changed PDF")
	wantErr(t, err, ErrSignature, "changed PDF is also an ErrSignature")
}

func TestVerifySignedDataTampered(t *testing.T) {
	f := newCMSFixture(t)
	cms := f.build(t)
	sd := decodeCMS(t, cms)
	si := sd.SignerInfos[0]

	t.Run("flipped bit in signature", func(t *testing.T) {
		bad := bytes.Clone(cms)
		bad[bytes.Index(bad, si.Signature)+100] ^= 1
		_, err := VerifySignedData(bad, f.digest)
		wantSignatureErr(t, err, "flipped signature bit")
	})

	// Someone changes the PDF and writes its new digest into messageDigest.
	t.Run("messageDigest rewritten for a changed PDF", func(t *testing.T) {
		changed := sha256.Sum256(append(bytes.Clone(f.pdf), "extra page"...))
		bad := bytes.Replace(cms, f.digest, changed[:], 1)
		_, err := VerifySignedData(bad, changed[:])
		wantSignatureErr(t, err, "rewritten messageDigest")
	})

	// A reissued certificate for the same key: the signature still holds mathematically;
	// signingCertificateV2 is what notices the swap.
	reissued, reissuedDER := makeCert(t, f.priv, f.cert.Subject.CommonName, time.Now(), accessUntil(2027, time.December, 31))
	t.Run("certificate swapped, sid updated", func(t *testing.T) {
		s := decodeCMS(t, cms)
		s.Certificates = asn1.RawValue{FullBytes: tlv(asn1.ClassContextSpecific, 0, true, reissuedDER)}
		s.SignerInfos[0].SID = issuerAndSerialNumber{Issuer: asn1.RawValue{FullBytes: reissued.RawIssuer}, SerialNumber: reissued.SerialNumber}
		_, err := VerifySignedData(encodeCMS(t, s), f.digest)
		wantSignatureErr(t, err, "swapped certificate")
		if !strings.Contains(err.Error(), "signingCertificateV2") {
			t.Fatalf("want the signingCertificateV2 check to catch it, got %v", err)
		}
	})
	t.Run("certificate swapped, sid left", func(t *testing.T) {
		s := decodeCMS(t, cms)
		s.Certificates = asn1.RawValue{FullBytes: tlv(asn1.ClassContextSpecific, 0, true, reissuedDER)}
		_, err := VerifySignedData(encodeCMS(t, s), f.digest)
		wantSignatureErr(t, err, "swapped certificate, old sid")
	})
	t.Run("sid serial changed", func(t *testing.T) {
		s := decodeCMS(t, cms)
		s.SignerInfos[0].SID.SerialNumber = new(big.Int).Add(f.cert.SerialNumber, big.NewInt(1))
		_, err := VerifySignedData(encodeCMS(t, s), f.digest)
		wantSignatureErr(t, err, "sid serial")
	})
}

// A signature by someone else's key is a valid CMS for that key; VerifySignedData
// says so, and the app's fingerprint comparison is what refuses it.
func TestVerifySignedDataNamesTheActualKey(t *testing.T) {
	f := newCMSFixture(t)
	other := testSignKey(t)
	_, otherCert := makeCert(t, other, f.cert.Subject.CommonName, time.Now(), accessUntil(2027, time.June, 30))
	cms, err := BuildSignedData(other, otherCert, f.digest)
	must(t, err)
	signer, err := VerifySignedData(cms, f.digest)
	must(t, err)
	if Fingerprint(signer.PublicKey) == Fingerprint(f.pubDER) {
		t.Fatal("another key's signature reported the user's key")
	}
}

func TestVerifySignedDataBadAttributes(t *testing.T) {
	f := newCMSFixture(t)
	certHash := sha256.Sum256(f.certDER)
	contentType := mustAttr(t, oidAttrContentType, mustMarshal(t, oidData))
	messageDigest := mustAttr(t, oidAttrMessageDigest, mustMarshal(t, f.digest))
	signingCert := mustAttr(t, oidAttrSigningCertV2, mustMarshal(t, signingCertificateV2{Certs: []essCertIDv2{{CertHash: certHash[:]}}}))
	sha256Params := mustMarshal(t, algorithmIdentifier{Algorithm: oidSHA256})

	// Control: the harness signs the right attributes into a SignedData that verifies.
	good, err := buildSignedData(f.priv, f.cert, [][]byte{contentType, messageDigest, signingCert})
	must(t, err)
	_, err = VerifySignedData(good, f.digest)
	must(t, err)

	otherHash := sha256.Sum256([]byte("another certificate"))
	essWith := func(fields ...[]byte) []byte { // SigningCertificateV2 { certs { ESSCertIDv2 { fields } } }
		id := tlv(0, asn1.TagSequence, true, bytes.Join(fields, nil))
		return tlv(0, asn1.TagSequence, true, tlv(0, asn1.TagSequence, true, id))
	}
	octet := mustMarshal(t, certHash[:])
	cases := map[string][][]byte{
		"contentType is signedData":                     {mustAttr(t, oidAttrContentType, mustMarshal(t, oidSignedData)), messageDigest, signingCert},
		"no contentType":                                {messageDigest, signingCert},
		"no messageDigest":                              {contentType, signingCert},
		"no signingCertificateV2":                       {contentType, messageDigest},
		"messageDigest twice":                           {contentType, messageDigest, messageDigest, signingCert}, // same value: only the duplicate rule refuses it
		"messageDigest with 2 values":                   {contentType, mustAttr(t, oidAttrMessageDigest, mustMarshal(t, f.digest), mustMarshal(t, Random(32))), signingCert},
		"messageDigest of 20 bytes":                     {contentType, mustAttr(t, oidAttrMessageDigest, mustMarshal(t, f.digest[:20])), signingCert},
		"messageDigest not DER":                         {contentType, mustAttr(t, oidAttrMessageDigest, append([]byte{0x04, 0x81, 0x20}, f.digest...)), signingCert},
		"signingTime present":                           {contentType, messageDigest, signingCert, mustAttr(t, asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 5}, mustMarshal(t, time.Now().UTC()))},
		"unknown attribute":                             {contentType, messageDigest, signingCert, mustAttr(t, asn1.ObjectIdentifier{1, 2, 3, 4}, mustMarshal(t, 1))},
		"certHash of another cert":                      {contentType, messageDigest, mustAttr(t, oidAttrSigningCertV2, mustMarshal(t, signingCertificateV2{Certs: []essCertIDv2{{CertHash: otherHash[:]}}}))},
		"two ESSCertIDv2":                               {contentType, messageDigest, mustAttr(t, oidAttrSigningCertV2, mustMarshal(t, signingCertificateV2{Certs: []essCertIDv2{{CertHash: certHash[:]}, {CertHash: otherHash[:]}}}))},
		"hashAlgorithm written out":                     {contentType, messageDigest, mustAttr(t, oidAttrSigningCertV2, essWith(sha256Params, octet))},
		"extra issuerSerial (ignored by encoding/asn1)": {contentType, messageDigest, mustAttr(t, oidAttrSigningCertV2, essWith(octet, tlv(0, asn1.TagSequence, true, nil)))},
	}
	for name, attrs := range cases {
		t.Run(name, func(t *testing.T) {
			cms, err := buildSignedData(f.priv, f.cert, attrs)
			must(t, err)
			_, err = VerifySignedData(cms, f.digest)
			wantSignatureErr(t, err, name)
		})
	}
}

// Changes outside the signed attributes: the signature stays valid, so only the structure checks catch them.
func TestVerifySignedDataBadStructure(t *testing.T) {
	f := newCMSFixture(t)
	cms := f.build(t)
	certs := func(ders ...[]byte) asn1.RawValue {
		return asn1.RawValue{FullBytes: tlv(asn1.ClassContextSpecific, 0, true, bytes.Join(ders, nil))}
	}
	sha1 := algorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 3, 14, 3, 2, 26}}
	sha256WithNull := algorithmIdentifier{Algorithm: oidSHA256, Parameters: asn1.NullRawValue}
	sha256WithRSA := algorithmIdentifier{Algorithm: oidSHA256WithRSA, Parameters: asn1.NullRawValue}
	someAttr := mustAttr(t, asn1.ObjectIdentifier{1, 2, 3, 4}, mustMarshal(t, 1))

	cases := map[string]func(sd *signedData){
		"SignedData version 3":       func(sd *signedData) { sd.Version = 3 },
		"digest algorithm SHA-1":     func(sd *signedData) { sd.DigestAlgorithms = []algorithmIdentifier{sha1} },
		"digest algorithm with NULL": func(sd *signedData) { sd.DigestAlgorithms = []algorithmIdentifier{sha256WithNull} },
		"two digest algorithms":      func(sd *signedData) { sd.DigestAlgorithms = append(sd.DigestAlgorithms, sha1) },
		"content embedded": func(sd *signedData) {
			sd.EncapContentInfo.EContent = asn1.RawValue{FullBytes: tlv(asn1.ClassContextSpecific, 0, true, mustMarshal(t, f.pdf))}
		},
		"content type not id-data": func(sd *signedData) { sd.EncapContentInfo.EContentType = oidSignedData },
		"no certificate":           func(sd *signedData) { sd.Certificates = asn1.RawValue{} },
		"two certificates":         func(sd *signedData) { sd.Certificates = certs(f.certDER, f.certDER) },
		"CRLs present":             func(sd *signedData) { sd.CRLs = asn1.RawValue{FullBytes: tlv(asn1.ClassContextSpecific, 1, true, nil)} },
		"two signers":              func(sd *signedData) { sd.SignerInfos = append(sd.SignerInfos, sd.SignerInfos[0]) },
		"SignerInfo version 3":     func(sd *signedData) { sd.SignerInfos[0].Version = 3 },
		"SignerInfo digest SHA-1":  func(sd *signedData) { sd.SignerInfos[0].DigestAlgorithm = sha1 },
		"sha256WithRSAEncryption":  func(sd *signedData) { sd.SignerInfos[0].SignatureAlgorithm = sha256WithRSA },
		"unsigned attributes": func(sd *signedData) {
			sd.SignerInfos[0].UnsignedAttrs = asn1.RawValue{FullBytes: tlv(asn1.ClassContextSpecific, 1, true, someAttr)}
		},
		"no signed attributes": func(sd *signedData) { sd.SignerInfos[0].SignedAttrs = asn1.RawValue{} },
		"signed attributes stored as 31": func(sd *signedData) {
			sd.SignerInfos[0].SignedAttrs.FullBytes = append([]byte{0x31}, sd.SignerInfos[0].SignedAttrs.FullBytes[1:]...)
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			sd := decodeCMS(t, cms)
			mutate(&sd)
			_, err := VerifySignedData(encodeCMS(t, sd), f.digest)
			wantSignatureErr(t, err, name)
		})
	}

	// Encoding-level problems.
	var ci contentInfo
	_, err := asn1.Unmarshal(cms, &ci)
	must(t, err)
	var sdRaw asn1.RawValue
	_, err = asn1.Unmarshal(ci.Content.Bytes, &sdRaw)
	must(t, err)
	extraElement := tlv(0, asn1.TagSequence, true, append(bytes.Clone(sdRaw.Bytes), 0x02, 0x01, 0x05))
	raw := map[string][]byte{
		"empty":                       nil,
		"garbage":                     []byte("not a CMS at all"),
		"truncated":                   cms[:len(cms)-1],
		"non-zero byte after padding": append(append(bytes.Clone(cms), make([]byte, 50)...), 0x01),
		"over 64 KB":                  append(bytes.Clone(cms), make([]byte, 64<<10)...),
		"ContentInfo type id-data":    wrapSignedData(t, oidData, sdRaw.FullBytes),
		"extra element in SignedData": wrapSignedData(t, oidSignedData, extraElement),
	}
	for name, input := range raw {
		_, err := VerifySignedData(input, f.digest)
		wantSignatureErr(t, err, name)
	}
}

func TestSignedDataInputs(t *testing.T) {
	f := newCMSFixture(t)
	cms := f.build(t)
	_, err := BuildSignedData(f.priv, f.certDER, f.digest[:31])
	wantErr(t, err, errDigest, "build: short digest")
	_, err = VerifySignedData(cms, append(bytes.Clone(f.digest), 0))
	wantErr(t, err, errDigest, "verify: long digest")
	_, err = BuildSignedData(nil, f.certDER, f.digest)
	wantErr(t, err, errSignKey, "build: nil key")
	_, err = BuildSignedData(f.priv, []byte("not a certificate"), f.digest)
	wantErr(t, err, errCertificate, "build: garbage certificate")
	_, otherCert := makeCert(t, testSignKey(t), "citra", time.Now(), accessUntil(2027, time.June, 30))
	_, err = BuildSignedData(f.priv, otherCert, f.digest)
	wantErr(t, err, errCertificate, "build: certificate of another key")
}
