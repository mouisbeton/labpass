package lac

// Self-signed X.509 v3 certificates for signing keys (RFC 5280).
//
// encoding/asn1 only serialises the structures (our team's reading of the
// assignment rule); the certificate's signature is SignDigest's, over the DER
// of the TBSCertificate. The certificate is embedded in signed PDFs so
// third-party readers can verify them.
//
//   - Subject and issuer: O=LabPass, CN=<username>. No real name or email,
//     because the certificate travels inside every signed PDF (UU PDP).
//   - Validity: chosen by the caller; the app uses the user's access_until, so
//     extending access means issuing a new certificate for the same key.
//     Compare certificates by their public key's Fingerprint, not their own.
//   - Extensions: basicConstraints (critical, not a CA) and keyUsage (critical,
//     digitalSignature and contentCommitment only, never keyEncipherment).
//   - Signature algorithm: sha256WithRSAEncryption (PKCS#1 v1.5, SHA-256).

import (
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"math/big"
	"time"
	"unicode"
	"unicode/utf8"
)

var (
	oidCommonName          = asn1.ObjectIdentifier{2, 5, 4, 3}
	oidOrganization        = asn1.ObjectIdentifier{2, 5, 4, 10}
	oidSHA256WithRSA       = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 11}
	oidKeyUsage            = asn1.ObjectIdentifier{2, 5, 29, 15}
	oidBasicConstraints    = asn1.ObjectIdentifier{2, 5, 29, 19}
	certOrganization       = "LabPass"
	maxCommonNameRunes     = 64 // ub-common-name, RFC 5280 appendix A
	errCertificate         = errors.New("data sertifikat tidak valid")
	sha256WithRSAAlgorithm = algorithmIdentifier{Algorithm: oidSHA256WithRSA, Parameters: asn1.NullRawValue}
)

// Parameters is left out when empty (SHA-256 in CMS) and kept when set (NULL for RSA).
type algorithmIdentifier struct {
	Algorithm  asn1.ObjectIdentifier
	Parameters asn1.RawValue `asn1:"optional"`
}

type attributeTypeAndValue struct {
	Type  asn1.ObjectIdentifier
	Value string `asn1:"utf8"`
}

// A slice type whose name ends in SET is encoded as a SET OF by encoding/asn1.
type relativeNameSET []attributeTypeAndValue

type certValidity struct{ NotBefore, NotAfter asn1.RawValue }

// extension always has Critical = true here: DER requires a false BOOLEAN with
// a default to be left out, which this struct would not do.
type extension struct {
	ID       asn1.ObjectIdentifier
	Critical bool
	Value    []byte
}

type tbsCertificate struct {
	Version      int `asn1:"explicit,tag:0"`
	SerialNumber *big.Int
	Signature    algorithmIdentifier
	Issuer       []relativeNameSET
	Validity     certValidity
	Subject      []relativeNameSET
	PublicKey    asn1.RawValue
	Extensions   []extension `asn1:"explicit,tag:3"`
}

type certificate struct {
	TBS       asn1.RawValue
	Algorithm algorithmIdentifier
	Signature asn1.BitString
}

// certTime encodes a time as RFC 5280 §4.1.2.5 requires: UTC, whole seconds,
// UTCTime for 1950–2049 and GeneralizedTime otherwise. (encoding/asn1 would
// also fall back to GeneralizedTime by itself; the branch states the rule.)
func certTime(t time.Time) (asn1.RawValue, error) {
	t = t.UTC().Truncate(time.Second)
	params := "utc"
	if t.Year() < 1950 || t.Year() >= 2050 {
		params = "generalized"
	}
	der, err := asn1.MarshalWithParams(t, params)
	return asn1.RawValue{FullBytes: der}, err
}

func validCommonName(s string) bool {
	if s == "" || !utf8.ValidString(s) || utf8.RuneCountInString(s) > maxCommonNameRunes {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

// SelfSignedCertificate returns the DER of a self-signed certificate for a
// signing key, with subject and issuer O=LabPass, CN=username, valid from
// notBefore to notAfter (stored to the second, in UTC).
func SelfSignedCertificate(priv *rsa.PrivateKey, username string, notBefore, notAfter time.Time) ([]byte, error) {
	if priv == nil || !usableKey(&priv.PublicKey) {
		return nil, errSignKey
	}
	if !validCommonName(username) || !notAfter.Truncate(time.Second).After(notBefore.Truncate(time.Second)) {
		return nil, errCertificate
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		return nil, err
	}
	from, err := certTime(notBefore)
	if err != nil {
		return nil, err
	}
	until, err := certTime(notAfter)
	if err != nil {
		return nil, err
	}
	keyUsage, err := asn1.Marshal(asn1.BitString{Bytes: []byte{0xc0}, BitLength: 2}) // digitalSignature, contentCommitment
	if err != nil {
		return nil, err
	}
	// A positive serial of at most 128 bits (RFC 5280 allows up to 20 octets).
	serial := new(big.Int)
	for serial.Sign() == 0 {
		serial.SetBytes(Random(16))
	}
	name := []relativeNameSET{
		{{Type: oidOrganization, Value: certOrganization}},
		{{Type: oidCommonName, Value: username}},
	}
	tbsDER, err := asn1.Marshal(tbsCertificate{
		Version:      2, // v3
		SerialNumber: serial,
		Signature:    sha256WithRSAAlgorithm,
		Issuer:       name,
		Validity:     certValidity{NotBefore: from, NotAfter: until},
		Subject:      name,
		PublicKey:    asn1.RawValue{FullBytes: pubDER},
		Extensions: []extension{
			{ID: oidBasicConstraints, Critical: true, Value: []byte{0x30, 0x00}}, // SEQUENCE {}: cA FALSE
			{ID: oidKeyUsage, Critical: true, Value: keyUsage},
		},
	})
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(tbsDER)
	sig, err := SignDigest(priv, digest[:])
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(certificate{
		TBS:       asn1.RawValue{FullBytes: tbsDER},
		Algorithm: sha256WithRSAAlgorithm,
		Signature: asn1.BitString{Bytes: sig, BitLength: 8 * len(sig)},
	})
}
