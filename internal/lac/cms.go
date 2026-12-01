package lac

// CMS SignedData for PDF signatures (RFC 5652), in the form PAdES baseline B-B
// (ETSI EN 319 142-1) expects for /SubFilter /ETSI.CAdES.detached:
//
//	ContentInfo { id-signedData, [0] SignedData {
//	  version 1, digestAlgorithms { sha-256 }, encapContentInfo { id-data } (detached),
//	  certificates [0] { the signer's certificate },
//	  signerInfos { SignerInfo {
//	    version 1, sid issuerAndSerialNumber, digestAlgorithm sha-256,
//	    signedAttrs [0] { contentType id-data,
//	                      messageDigest SHA-256(PDF byte ranges),
//	                      signingCertificateV2 { SHA-256(certificate) } },
//	    signatureAlgorithm rsaEncryption, signature } } } }
//
// No signingTime (PAdES puts the claimed time in the signature dictionary's /M),
// no CRLs, no unsigned attributes.
//
// The signature covers the signed attributes, not the PDF: SignDigest signs
// SHA-256 of their DER encoded as a SET (tag 0x31), although they are stored
// with the tag [0] (0xA0) (RFC 5652 §5.4). messageDigest ties them to the PDF and
// signingCertificateV2 to the certificate, so neither can be swapped.
//
// VerifySignedData accepts exactly the structure BuildSignedData makes. Every
// structure is decoded, re-encoded and compared with the input, because
// encoding/asn1 silently ignores extra elements and accepts some non-DER input.
// x509.ParseCertificate is used only to read the certificate's fields; it
// checks no signatures.

import (
	"bytes"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
	"reflect"
	"slices"
)

var (
	oidSignedData        = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
	oidData              = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
	oidSHA256            = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	oidRSAEncryption     = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}
	oidAttrContentType   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 3}
	oidAttrMessageDigest = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 4}
	oidAttrSigningCertV2 = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 47}

	sha256Algorithm        = algorithmIdentifier{Algorithm: oidSHA256} // parameters absent (RFC 5754)
	rsaEncryptionAlgorithm = algorithmIdentifier{Algorithm: oidRSAEncryption, Parameters: asn1.NullRawValue}
)

// maxSignedData bounds the input; our SignedData is about 2 KB.
const maxSignedData = 64 << 10

// ErrDocumentChanged means the signature is intact but the PDF bytes it covers
// changed. errors.Is(ErrDocumentChanged, ErrSignature) is true.
var ErrDocumentChanged = fmt.Errorf("%w: dokumen berubah setelah ditandatangani", ErrSignature)

func invalidCMS(why string) error { return fmt.Errorf("%w: %s", ErrSignature, why) }

type contentInfo struct {
	ContentType asn1.ObjectIdentifier
	Content     asn1.RawValue `asn1:"tag:0"` // [0] EXPLICIT, wrapped by hand
}

type signedData struct {
	Version          int
	DigestAlgorithms []algorithmIdentifier `asn1:"set"`
	EncapContentInfo encapsulatedContentInfo
	Certificates     asn1.RawValue `asn1:"optional,tag:0"`
	CRLs             asn1.RawValue `asn1:"optional,tag:1"`
	SignerInfos      []signerInfo  `asn1:"set"`
}

type encapsulatedContentInfo struct {
	EContentType asn1.ObjectIdentifier
	EContent     asn1.RawValue `asn1:"optional,tag:0"`
}

type issuerAndSerialNumber struct {
	Issuer       asn1.RawValue
	SerialNumber *big.Int
}

type signerInfo struct {
	Version            int
	SID                issuerAndSerialNumber
	DigestAlgorithm    algorithmIdentifier
	SignedAttrs        asn1.RawValue `asn1:"optional,tag:0"`
	SignatureAlgorithm algorithmIdentifier
	Signature          []byte
	UnsignedAttrs      asn1.RawValue `asn1:"optional,tag:1"`
}

type attribute struct {
	Type   asn1.ObjectIdentifier
	Values asn1.RawValue // SET OF AttributeValue
}

// ESSCertIDv2 with hashAlgorithm left out (its default is SHA-256) and no issuerSerial.
type essCertIDv2 struct{ CertHash []byte }

type signingCertificateV2 struct{ Certs []essCertIDv2 }

// Signer is what a verified SignedData identifies. Compare Fingerprint(PublicKey)
// with the user's stored signing public key; do not trust the certificate's CN.
type Signer struct {
	Certificate []byte // DER, as embedded
	PublicKey   []byte // SubjectPublicKeyInfo DER
}

// ---- Encoding helpers ----

func tlv(class, tag int, compound bool, content []byte) []byte {
	der, err := asn1.Marshal(asn1.RawValue{Class: class, Tag: tag, IsCompound: compound, Bytes: content})
	if err != nil {
		panic(err) // only fails for invalid class or tag numbers, which are constants here
	}
	return der
}

// setOf encodes DER elements as a SET OF, sorted as DER requires (X.690 §11.6).
func setOf(elements [][]byte) []byte {
	sorted := slices.Clone(elements)
	slices.SortFunc(sorted, bytes.Compare)
	return tlv(asn1.ClassUniversal, asn1.TagSet, true, bytes.Join(sorted, nil))
}

func encodeAttribute(oid asn1.ObjectIdentifier, values ...[]byte) ([]byte, error) {
	return asn1.Marshal(attribute{Type: oid, Values: asn1.RawValue{FullBytes: setOf(values)}})
}

// strictUnmarshal decodes exactly one element that fills der and re-encodes to
// the same bytes: no trailing data, no ignored elements, nothing but DER.
func strictUnmarshal(der []byte, v any, params string) error {
	rest, err := asn1.UnmarshalWithParams(der, v, params)
	if err != nil || len(rest) != 0 {
		return errors.New("bad encoding")
	}
	again, err := asn1.MarshalWithParams(reflect.ValueOf(v).Elem().Interface(), params)
	if err != nil || !bytes.Equal(again, der) {
		return errors.New("not the expected DER")
	}
	return nil
}

// ---- Building ----

// pdfSignedAttributes returns the three signed attributes, encoded.
func pdfSignedAttributes(certDER, pdfDigest []byte) ([][]byte, error) {
	contentType, err := asn1.Marshal(oidData)
	if err != nil {
		return nil, err
	}
	digest, err := asn1.Marshal(pdfDigest)
	if err != nil {
		return nil, err
	}
	certHash := sha256.Sum256(certDER)
	signingCert, err := asn1.Marshal(signingCertificateV2{Certs: []essCertIDv2{{CertHash: certHash[:]}}})
	if err != nil {
		return nil, err
	}
	var attrs [][]byte
	for _, a := range []struct {
		oid   asn1.ObjectIdentifier
		value []byte
	}{{oidAttrContentType, contentType}, {oidAttrMessageDigest, digest}, {oidAttrSigningCertV2, signingCert}} {
		enc, err := encodeAttribute(a.oid, a.value)
		if err != nil {
			return nil, err
		}
		attrs = append(attrs, enc)
	}
	return attrs, nil
}

// buildSignedData signs the given encoded attributes; tests use it to make
// SignedData with wrong attributes but a valid signature.
func buildSignedData(priv *rsa.PrivateKey, cert *x509.Certificate, attrs [][]byte) ([]byte, error) {
	set := setOf(attrs)
	digest := sha256.Sum256(set)
	sig, err := SignDigest(priv, digest[:])
	if err != nil {
		return nil, err
	}
	stored := bytes.Clone(set)
	stored[0] = 0xa0 // [0] IMPLICIT, same length and content

	sd, err := asn1.Marshal(signedData{
		Version:          1,
		DigestAlgorithms: []algorithmIdentifier{sha256Algorithm},
		EncapContentInfo: encapsulatedContentInfo{EContentType: oidData},
		Certificates:     asn1.RawValue{FullBytes: tlv(asn1.ClassContextSpecific, 0, true, cert.Raw)},
		SignerInfos: []signerInfo{{
			Version:            1,
			SID:                issuerAndSerialNumber{Issuer: asn1.RawValue{FullBytes: cert.RawIssuer}, SerialNumber: cert.SerialNumber},
			DigestAlgorithm:    sha256Algorithm,
			SignedAttrs:        asn1.RawValue{FullBytes: stored},
			SignatureAlgorithm: rsaEncryptionAlgorithm,
			Signature:          sig,
		}},
	})
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(contentInfo{
		ContentType: oidSignedData,
		Content:     asn1.RawValue{FullBytes: tlv(asn1.ClassContextSpecific, 0, true, sd)},
	})
}

// BuildSignedData makes the CMS SignedData for a PDF's /Contents. pdfDigest is
// SHA-256 over the PDF's /ByteRange bytes; certDER is the signer's certificate,
// which must carry priv's public key.
func BuildSignedData(priv *rsa.PrivateKey, certDER, pdfDigest []byte) ([]byte, error) {
	if len(pdfDigest) != 32 {
		return nil, errDigest
	}
	if priv == nil || !usableKey(&priv.PublicKey) {
		return nil, errSignKey
	}
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return nil, errCertificate
	}
	pub, ok := cert.PublicKey.(*rsa.PublicKey)
	if !ok || !pub.Equal(&priv.PublicKey) {
		return nil, errCertificate
	}
	attrs, err := pdfSignedAttributes(cert.Raw, pdfDigest)
	if err != nil {
		return nil, err
	}
	return buildSignedData(priv, cert, attrs)
}

// ---- Verifying ----

func allZero(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}

// singleValue returns the one value of an attribute.
func singleValue(a attribute) ([]byte, error) {
	if a.Values.Class != asn1.ClassUniversal || a.Values.Tag != asn1.TagSet || !a.Values.IsCompound {
		return nil, errors.New("attribute values are not a SET")
	}
	var v asn1.RawValue
	rest, err := asn1.Unmarshal(a.Values.Bytes, &v)
	if err != nil || len(rest) != 0 {
		return nil, errors.New("attribute must have exactly one value")
	}
	return v.FullBytes, nil
}

// VerifySignedData checks a SignedData from a PDF's /Contents against pdfDigest,
// SHA-256 over the PDF's /ByteRange bytes. Zero bytes after the SignedData (the
// /Contents padding) are allowed. It checks the structure, contentType,
// messageDigest, that signingCertificateV2 and sid name the embedded
// certificate, and the signature with VerifyDigest. Every failure wraps
// ErrSignature; a changed PDF gives ErrDocumentChanged.
func VerifySignedData(cms, pdfDigest []byte) (*Signer, error) {
	if len(pdfDigest) != 32 {
		return nil, errDigest
	}
	if len(cms) > maxSignedData {
		return nil, invalidCMS("terlalu besar")
	}

	// ContentInfo, then trailing zero padding only.
	var ci contentInfo
	rest, err := asn1.Unmarshal(cms, &ci)
	if err != nil || !allZero(rest) {
		return nil, invalidCMS("bukan ContentInfo")
	}
	if again, err := asn1.Marshal(ci); err != nil || !bytes.Equal(again, cms[:len(cms)-len(rest)]) || !ci.ContentType.Equal(oidSignedData) || !ci.Content.IsCompound {
		return nil, invalidCMS("bukan SignedData")
	}

	var sd signedData
	if err := strictUnmarshal(ci.Content.Bytes, &sd, ""); err != nil {
		return nil, invalidCMS("SignedData: " + err.Error())
	}
	if sd.Version != 1 || len(sd.DigestAlgorithms) != 1 || !sameAlgorithm(sd.DigestAlgorithms[0], sha256Algorithm) {
		return nil, invalidCMS("versi atau algoritma ringkasan")
	}
	if !sd.EncapContentInfo.EContentType.Equal(oidData) || len(sd.EncapContentInfo.EContent.FullBytes) != 0 {
		return nil, invalidCMS("isi harus id-data dan terpisah (detached)")
	}
	if len(sd.CRLs.FullBytes) != 0 || len(sd.SignerInfos) != 1 {
		return nil, invalidCMS("harus tepat satu penanda tangan, tanpa CRL")
	}

	// Exactly one certificate.
	var certRaw asn1.RawValue
	if !sd.Certificates.IsCompound {
		return nil, invalidCMS("tidak ada sertifikat")
	}
	if rest, err := asn1.Unmarshal(sd.Certificates.Bytes, &certRaw); err != nil || len(rest) != 0 {
		return nil, invalidCMS("harus tepat satu sertifikat")
	}
	cert, err := x509.ParseCertificate(certRaw.FullBytes)
	if err != nil {
		return nil, invalidCMS("sertifikat tidak terbaca")
	}
	pub, ok := cert.PublicKey.(*rsa.PublicKey)
	if !ok {
		return nil, invalidCMS("kunci sertifikat bukan RSA")
	}

	// SignerInfo: version, sid, algorithms, no unsigned attributes.
	si := sd.SignerInfos[0]
	if si.Version != 1 || len(si.UnsignedAttrs.FullBytes) != 0 ||
		!sameAlgorithm(si.DigestAlgorithm, sha256Algorithm) || !sameAlgorithm(si.SignatureAlgorithm, rsaEncryptionAlgorithm) {
		return nil, invalidCMS("SignerInfo tidak sesuai")
	}
	if !bytes.Equal(si.SID.Issuer.FullBytes, cert.RawIssuer) || si.SID.SerialNumber == nil || si.SID.SerialNumber.Cmp(cert.SerialNumber) != 0 {
		return nil, invalidCMS("sid tidak menunjuk sertifikat yang disertakan")
	}

	// Signed attributes: stored as [0], signed as a SET.
	stored := si.SignedAttrs.FullBytes
	if len(stored) == 0 || stored[0] != 0xa0 {
		return nil, invalidCMS("tidak ada atribut bertanda tangan")
	}
	set := append([]byte{0x31}, stored[1:]...)
	found := map[string][]byte{}
	for rest := si.SignedAttrs.Bytes; len(rest) > 0; {
		var a attribute
		var raw asn1.RawValue
		next, err := asn1.Unmarshal(rest, &raw)
		if err != nil || strictUnmarshal(raw.FullBytes, &a, "") != nil {
			return nil, invalidCMS("atribut rusak")
		}
		rest = next
		key := a.Type.String()
		if _, dup := found[key]; dup {
			return nil, invalidCMS("atribut ganda " + key)
		}
		if !a.Type.Equal(oidAttrContentType) && !a.Type.Equal(oidAttrMessageDigest) && !a.Type.Equal(oidAttrSigningCertV2) {
			return nil, invalidCMS("atribut tidak dikenal " + key)
		}
		v, err := singleValue(a)
		if err != nil {
			return nil, invalidCMS(err.Error())
		}
		found[key] = v
	}

	var contentType asn1.ObjectIdentifier
	if v, ok := found[oidAttrContentType.String()]; !ok || strictUnmarshal(v, &contentType, "") != nil || !contentType.Equal(oidData) {
		return nil, invalidCMS("contentType harus id-data")
	}
	var signingCert signingCertificateV2
	certHash := sha256.Sum256(certRaw.FullBytes)
	if v, ok := found[oidAttrSigningCertV2.String()]; !ok || strictUnmarshal(v, &signingCert, "") != nil ||
		len(signingCert.Certs) != 1 || !bytes.Equal(signingCert.Certs[0].CertHash, certHash[:]) {
		return nil, invalidCMS("signingCertificateV2 tidak cocok dengan sertifikat")
	}
	var messageDigest []byte
	v, ok := found[oidAttrMessageDigest.String()]
	if !ok || strictUnmarshal(v, &messageDigest, "") != nil || len(messageDigest) != 32 {
		return nil, invalidCMS("messageDigest tidak ada atau bukan SHA-256")
	}

	// The signature over the signed attributes.
	attrsDigest := sha256.Sum256(set)
	if err := VerifyDigest(pub, attrsDigest[:], si.Signature); err != nil {
		if errors.Is(err, ErrSignature) {
			return nil, err
		}
		return nil, invalidCMS("kunci sertifikat tidak dapat dipakai")
	}
	// Only after the signature: does it cover this PDF?
	if subtle.ConstantTimeCompare(messageDigest, pdfDigest) != 1 {
		return nil, ErrDocumentChanged
	}
	return &Signer{Certificate: bytes.Clone(certRaw.FullBytes), PublicKey: bytes.Clone(cert.RawSubjectPublicKeyInfo)}, nil
}

// sameAlgorithm compares encodings: asn1.NullRawValue has no FullBytes to compare.
func sameAlgorithm(a, b algorithmIdentifier) bool {
	ea, errA := asn1.Marshal(a)
	eb, errB := asn1.Marshal(b)
	return errA == nil && errB == nil && bytes.Equal(ea, eb)
}
