package lac

// Users' RSA key pairs, sealed under the KEK.
//
// Each user has two key pairs: one for encryption (Assignment 2: RSA-OAEP share
// tokens) and one for signing (Assignment 3: RSASSA-PKCS1-v1_5 PDF signatures),
// following one key, one use (NIST SP 800-57). Both private keys are sealed
// under the same KEK but never under the same AES key: each purpose derives its
// own sealing key from the KEK with its own HKDF label, and binds its own domain
// tag, the user and the public key as additional data. A sealed key of one kind
// therefore cannot be opened as, or swapped in for, the other kind.

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
)

type keyPurpose struct{ info, aad string }

var (
	// The encryption key's strings are Assignment 2's and must never change, or
	// stored keys stop opening. testdata/a2_sealed_key.json checks this.
	encryptionKey = keyPurpose{info: "labaccess/rsa-seal", aad: "labaccess/rsa-seal/v1"}
	signingKey    = keyPurpose{info: "labaccess/sign-seal", aad: "labaccess/sign-seal/v1"}
)

// sealAAD binds a sealed private key to its purpose, its user and the stored
// public key, so swapping the public key row makes the private key fail to open.
func (p keyPurpose) sealAAD(user string, pubDER []byte) []byte {
	return fields(p.aad, user, string(pubDER))
}

func generateKeyPair(p keyPurpose, kek []byte, user string) (pubDER, sealed []byte, err error) {
	if len(kek) != 32 {
		return nil, nil, errKeySize
	}
	if user == "" {
		return nil, nil, errContext
	}
	priv, err := rsa.GenerateKey(rand.Reader, RSABits)
	if err != nil {
		return nil, nil, err
	}
	pubDER, err = x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		return nil, nil, err
	}
	sealed, err = resealKey(p, kek, priv, user, pubDER)
	if err != nil {
		return nil, nil, err
	}
	return pubDER, sealed, nil
}

func openKey(p keyPurpose, kek, sealed []byte, user string, pubDER []byte) (*rsa.PrivateKey, error) {
	if len(kek) != 32 {
		return nil, errKeySize
	}
	if user == "" || len(pubDER) == 0 {
		return nil, errContext
	}
	der, err := openUnder(kek, p.info, sealed, p.sealAAD(user, pubDER))
	if err != nil {
		return nil, err
	}
	defer clear(der)
	key, err := x509.ParsePKCS8PrivateKey(der)
	priv, ok := key.(*rsa.PrivateKey)
	if err != nil || !ok || priv.N.BitLen() < minRSABits {
		return nil, ErrIntegrity
	}
	return priv, nil
}

// resealKey also refuses a public key that is not priv's: sealing with the wrong
// one would make the private key impossible to open later.
func resealKey(p keyPurpose, kek []byte, priv *rsa.PrivateKey, user string, pubDER []byte) ([]byte, error) {
	if len(kek) != 32 {
		return nil, errKeySize
	}
	if priv == nil || priv.N == nil || user == "" || len(pubDER) == 0 {
		return nil, errContext
	}
	own, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(own, pubDER) {
		return nil, errContext
	}
	privDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, err
	}
	defer clear(privDER)
	return sealUnder(kek, p.info, privDER, p.sealAAD(user, pubDER))
}

// ---- Signing key pairs (Assignment 3) ----

// GenerateSigningKeyPair makes a user's RSA-3072 signing key pair, sealed like
// the encryption key pair but under its own sealing key. Call it at login, or
// before the first signature, if the user has no signing key pair yet; then
// make the certificate with SelfSignedCertificate.
func GenerateSigningKeyPair(kek []byte, user string) (pubDER, sealed []byte, err error) {
	return generateKeyPair(signingKey, kek, user)
}

// OpenSigningKey unseals the user's signing private key. It fails with
// ErrIntegrity for a wrong KEK, another user's blob, a public key that is not
// the one sealed with it, or a sealed encryption key.
func OpenSigningKey(kek, sealed []byte, user string, pubDER []byte) (*rsa.PrivateKey, error) {
	return openKey(signingKey, kek, sealed, user, pubDER)
}

// ResealSigningKey seals an already opened signing private key under a new KEK, for rewrap().
func ResealSigningKey(kek []byte, priv *rsa.PrivateKey, user string, pubDER []byte) ([]byte, error) {
	return resealKey(signingKey, kek, priv, user, pubDER)
}
