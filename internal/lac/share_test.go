package lac

import (
	"bytes"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"strings"
	"sync"
	"testing"
)

type testUser struct {
	name             string
	kek, pub, sealed []byte
}

var (
	usersOnce          sync.Once
	alice, budi, citra *testUser // owner, requester, outsider
	usersErr           error
)

// testUsers generates the three RSA-3072 key pairs once for the whole package.
func testUsers(t *testing.T) (owner, requester, outsider *testUser) {
	t.Helper()
	usersOnce.Do(func() {
		mk := func(name string) *testUser {
			kek := Random(32)
			pub, sealed, err := GenerateKeyPair(kek, name)
			if err != nil {
				usersErr = err
			}
			return &testUser{name, kek, pub, sealed}
		}
		alice, budi, citra = mk("alice"), mk("budi"), mk("citra")
	})
	if usersErr != nil {
		t.Fatal(usersErr)
	}
	return alice, budi, citra
}

func (u *testUser) priv(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	p, err := OpenPrivateKey(u.kek, u.sealed, u.name, u.pub)
	must(t, err)
	return p
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func wantErr(t *testing.T, err, target error, what string) {
	t.Helper()
	if !errors.Is(err, target) {
		t.Fatalf("%s: got error %v, want %v", what, err, target)
	}
}

func TestSealedPrivateKey(t *testing.T) {
	_, requester, outsider := testUsers(t)
	priv := requester.priv(t)
	if priv.N.BitLen() != RSABits {
		t.Fatalf("key has %d bits, want %d", priv.N.BitLen(), RSABits)
	}
	der, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	must(t, err)
	if !bytes.Equal(der, requester.pub) {
		t.Fatal("unsealed private key does not match the stored public key")
	}

	_, err = OpenPrivateKey(outsider.kek, requester.sealed, requester.name, requester.pub)
	wantErr(t, err, ErrIntegrity, "wrong KEK")
	_, err = OpenPrivateKey(requester.kek, requester.sealed, outsider.name, requester.pub)
	wantErr(t, err, ErrIntegrity, "another user's name")
	_, err = OpenPrivateKey(requester.kek, requester.sealed, requester.name, outsider.pub)
	wantErr(t, err, ErrIntegrity, "public key row swapped")
	_, err = OpenPrivateKey(requester.kek, requester.sealed[:27], requester.name, requester.pub)
	wantErr(t, err, ErrIntegrity, "truncated")
	for _, i := range []int{0, 12, len(requester.sealed) / 2, len(requester.sealed) - 1} {
		bad := bytes.Clone(requester.sealed)
		bad[i] ^= 1
		_, err = OpenPrivateKey(requester.kek, bad, requester.name, requester.pub)
		wantErr(t, err, ErrIntegrity, "flipped byte in sealed key")
	}

	// Password change: reseal under a new KEK; the old KEK stops working.
	newKEK := Random(32)
	resealed, err := ResealPrivateKey(newKEK, priv, requester.name, requester.pub)
	must(t, err)
	again, err := OpenPrivateKey(newKEK, resealed, requester.name, requester.pub)
	must(t, err)
	if !again.Equal(priv) {
		t.Fatal("resealed key differs")
	}
	_, err = OpenPrivateKey(requester.kek, resealed, requester.name, requester.pub)
	wantErr(t, err, ErrIntegrity, "old KEK after reseal")
}

func TestFingerprint(t *testing.T) {
	owner, requester, _ := testUsers(t)
	f := Fingerprint(requester.pub)
	groups := strings.Fields(f)
	if len(groups) != 16 {
		t.Fatalf("fingerprint has %d groups, want 16: %q", len(groups), f)
	}
	sum := sha256.Sum256(requester.pub)
	if strings.Join(groups, "") != strings.ToUpper(hex.EncodeToString(sum[:])) {
		t.Fatal("fingerprint is not SHA-256 of the public key DER")
	}
	if f != Fingerprint(bytes.Clone(requester.pub)) || f == Fingerprint(owner.pub) {
		t.Fatal("fingerprint is not deterministic per key")
	}
}
