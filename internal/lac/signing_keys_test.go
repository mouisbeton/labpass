package lac

import (
	"bytes"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"os"
	"sync"
	"testing"
)

type signingUser struct {
	name             string
	kek, pub, sealed []byte
}

var (
	signingOnce sync.Once
	signingFix  *signingUser
	signingErr  error
)

// testSigningUser has a signing key pair made by GenerateSigningKeyPair, once.
func testSigningUser(t *testing.T) *signingUser {
	t.Helper()
	signingOnce.Do(func() {
		u := &signingUser{name: "budi", kek: Random(32)}
		u.pub, u.sealed, signingErr = GenerateSigningKeyPair(u.kek, u.name)
		signingFix = u
	})
	must(t, signingErr)
	return signingFix
}

func (u *signingUser) key(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	priv, err := OpenSigningKey(u.kek, u.sealed, u.name, u.pub)
	must(t, err)
	return priv
}

// A key sealed by the Assignment 2 code, before the refactor, must still open.
// If this fails, the encryption key's sealing strings changed and every stored
// private key in the database would stop opening.
func TestA2SealedKeyStillOpens(t *testing.T) {
	raw, err := os.ReadFile("testdata/a2_sealed_key.json")
	must(t, err)
	var golden struct{ KEK, User, Public, Sealed string }
	must(t, json.Unmarshal(raw, &golden))
	unhex := func(s string) []byte {
		b, err := hex.DecodeString(s)
		must(t, err)
		return b
	}
	kek, pub, sealed := unhex(golden.KEK), unhex(golden.Public), unhex(golden.Sealed)

	priv, err := OpenPrivateKey(kek, sealed, golden.User, pub)
	must(t, err)
	der, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	must(t, err)
	if !bytes.Equal(der, pub) || priv.N.BitLen() != RSABits {
		t.Fatal("golden key opened, but is not the stored RSA-3072 key")
	}
	_, err = OpenSigningKey(kek, sealed, golden.User, pub)
	wantErr(t, err, ErrIntegrity, "A2 encryption key opened as a signing key")
}

func TestSigningKeyPair(t *testing.T) {
	u := testSigningUser(t)
	_, _, other := testUsers(t)
	priv := u.key(t)
	if priv.N.BitLen() != RSABits || priv.E != 65537 {
		t.Fatalf("signing key is %d bits, e = %d", priv.N.BitLen(), priv.E)
	}
	der, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	must(t, err)
	if !bytes.Equal(der, u.pub) {
		t.Fatal("unsealed signing key does not match the stored public key")
	}
	d := sha256.Sum256([]byte("isi dokumen PDF"))
	sig, err := SignDigest(priv, d[:])
	must(t, err)
	must(t, VerifyDigest(&priv.PublicKey, d[:], sig))

	_, err = OpenSigningKey(Random(32), u.sealed, u.name, u.pub)
	wantErr(t, err, ErrIntegrity, "wrong KEK")
	_, err = OpenSigningKey(u.kek, u.sealed, "citra", u.pub)
	wantErr(t, err, ErrIntegrity, "another user's name")
	_, err = OpenSigningKey(u.kek, u.sealed, u.name, other.pub)
	wantErr(t, err, ErrIntegrity, "public key row swapped")
	_, err = OpenSigningKey(u.kek, u.sealed[:27], u.name, u.pub)
	wantErr(t, err, ErrIntegrity, "truncated")
	for _, i := range []int{0, 12, len(u.sealed) / 2, len(u.sealed) - 1} {
		bad := bytes.Clone(u.sealed)
		bad[i] ^= 1
		_, err = OpenSigningKey(u.kek, bad, u.name, u.pub)
		wantErr(t, err, ErrIntegrity, "flipped byte in sealed signing key")
	}
}

// Password change: reseal under the new KEK; the old KEK stops working, the key is the same.
func TestResealSigningKey(t *testing.T) {
	u := testSigningUser(t)
	priv := u.key(t)
	newKEK := Random(32)
	resealed, err := ResealSigningKey(newKEK, priv, u.name, u.pub)
	must(t, err)
	again, err := OpenSigningKey(newKEK, resealed, u.name, u.pub)
	must(t, err)
	if !again.Equal(priv) {
		t.Fatal("resealed signing key differs")
	}
	_, err = OpenSigningKey(u.kek, resealed, u.name, u.pub)
	wantErr(t, err, ErrIntegrity, "old KEK after reseal")
}

// Both private keys are sealed under the same KEK; neither opens as the other.
func TestKeyPurposesSeparated(t *testing.T) {
	if encryptionKey.info == signingKey.info || encryptionKey.aad == signingKey.aad {
		t.Fatal("the two purposes share a sealing label or domain tag")
	}
	_, enc, _ := testUsers(t) // encryption key pair from share_test.go
	encPriv := enc.priv(t)

	// A signing key pair made under the very same KEK and user as the encryption pair.
	signPub, signSealed, err := GenerateSigningKeyPair(enc.kek, enc.name)
	must(t, err)
	signPriv, err := OpenSigningKey(enc.kek, signSealed, enc.name, signPub)
	must(t, err)

	_, err = OpenPrivateKey(enc.kek, signSealed, enc.name, signPub)
	wantErr(t, err, ErrIntegrity, "signing key opened as the encryption key")
	_, err = OpenSigningKey(enc.kek, enc.sealed, enc.name, enc.pub)
	wantErr(t, err, ErrIntegrity, "encryption key opened as the signing key")

	resealedSign, err := ResealSigningKey(enc.kek, signPriv, enc.name, signPub)
	must(t, err)
	_, err = OpenPrivateKey(enc.kek, resealedSign, enc.name, signPub)
	wantErr(t, err, ErrIntegrity, "resealed signing key opened as the encryption key")
	resealedEnc, err := ResealPrivateKey(enc.kek, encPriv, enc.name, enc.pub)
	must(t, err)
	_, err = OpenSigningKey(enc.kek, resealedEnc, enc.name, enc.pub)
	wantErr(t, err, ErrIntegrity, "resealed encryption key opened as the signing key")

	if signPriv.N.Cmp(encPriv.N) == 0 {
		t.Fatal("signing and encryption key pairs are the same key")
	}
}

// Resealing with a public key that is not the private key's would lock the key away.
func TestResealRefusesWrongPublicKey(t *testing.T) {
	u := testSigningUser(t)
	_, enc, _ := testUsers(t)
	_, err := ResealSigningKey(u.kek, u.key(t), u.name, enc.pub)
	wantErr(t, err, errContext, "signing key resealed with another public key")
	_, err = ResealPrivateKey(enc.kek, enc.priv(t), enc.name, u.pub)
	wantErr(t, err, errContext, "encryption key resealed with another public key")
}

func TestSigningKeyInputs(t *testing.T) {
	u := testSigningUser(t)
	priv := u.key(t)
	_, _, err := GenerateSigningKeyPair(Random(16), "x")
	wantErr(t, err, errKeySize, "generate: short KEK")
	_, _, err = GenerateSigningKeyPair(Random(32), "")
	wantErr(t, err, errContext, "generate: empty user")
	_, err = OpenSigningKey(Random(31), u.sealed, u.name, u.pub)
	wantErr(t, err, errKeySize, "open: short KEK")
	_, err = OpenSigningKey(u.kek, u.sealed, "", u.pub)
	wantErr(t, err, errContext, "open: empty user")
	_, err = OpenSigningKey(u.kek, u.sealed, u.name, nil)
	wantErr(t, err, errContext, "open: no public key")
	_, err = ResealSigningKey(Random(33), priv, u.name, u.pub)
	wantErr(t, err, errKeySize, "reseal: long KEK")
	_, err = ResealSigningKey(u.kek, nil, u.name, u.pub)
	wantErr(t, err, errContext, "reseal: nil key")
	_, err = ResealSigningKey(u.kek, &rsa.PrivateKey{}, u.name, u.pub)
	wantErr(t, err, errContext, "reseal: zero key")
}
