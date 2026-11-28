package lac

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"

	"golang.org/x/crypto/argon2"
)

// Ported from the Python tests/test_keys.py; the known-answer vector is the same, so Go and
// Python derive byte-identical keys.

var testSalt = []byte("0123456789abcdef")

// Independent RFC 5869 HKDF with an all-zero salt, using only HMAC.
func hkdfSHA256(ikm, info []byte) []byte {
	mac := hmac.New(sha256.New, make([]byte, 32))
	mac.Write(ikm)
	prk := mac.Sum(nil)
	mac = hmac.New(sha256.New, prk)
	mac.Write(info)
	mac.Write([]byte{1})
	return mac.Sum(nil)
}

func TestDeriveIsDeterministic(t *testing.T) {
	l1, k1 := Derive("correct horse battery staple", testSalt)
	l2, k2 := Derive("correct horse battery staple", testSalt)
	if !bytes.Equal(l1, l2) || !bytes.Equal(k1, k2) {
		t.Fatal("same password and salt gave different keys")
	}
}

func TestDeriveReturnsDistinct32ByteKeys(t *testing.T) {
	login, kek := Derive("password", testSalt)
	if len(login) != 32 || len(kek) != 32 || bytes.Equal(login, kek) {
		t.Fatal("login key and KEK must be distinct 32-byte keys")
	}
}

func TestDifferentPasswordsAndSaltsGiveDifferentKeys(t *testing.T) {
	l1, k1 := Derive("password one", testSalt)
	l2, k2 := Derive("password two", testSalt)
	l3, k3 := Derive("password one", []byte("fedcba9876543210"))
	if bytes.Equal(l1, l2) || bytes.Equal(k1, k2) || bytes.Equal(l1, l3) || bytes.Equal(k1, k3) {
		t.Fatal("keys must depend on both the password and the salt")
	}
}

func TestDeriveMatchesPlanParametersAndLabels(t *testing.T) {
	password := "correct horse battery staple"
	master := argon2.IDKey([]byte(password), testSalt, 3, 64*1024, 4, 32)
	login, kek := Derive(password, testSalt)
	if !bytes.Equal(login, hkdfSHA256(master, []byte("labaccess/login"))) {
		t.Fatal("login key does not match Argon2id + HKDF \"labaccess/login\"")
	}
	if !bytes.Equal(kek, hkdfSHA256(master, []byte("labaccess/kek"))) {
		t.Fatal("KEK does not match Argon2id + HKDF \"labaccess/kek\"")
	}
}

func TestKnownAnswerVector(t *testing.T) {
	login, kek := Derive("correct horse battery staple", testSalt)
	if hex.EncodeToString(login) != "5fd3cae38e5fdae15fc33e5017148ffcff2278ed0f3f2df8e9809c5e3b05f87d" {
		t.Fatal("login key differs from the Python version")
	}
	if hex.EncodeToString(kek) != "c6c750a15fc5e2e8c5141b92ceea7b299b4006a7b08c920b4c62009f2df444b3" {
		t.Fatal("KEK differs from the Python version")
	}
}

func TestPasswordsAreNormalizedToNFC(t *testing.T) {
	l1, k1 := Derive("pässword", testSalt)
	l2, k2 := Derive("pässword", testSalt)
	if !bytes.Equal(l1, l2) || !bytes.Equal(k1, k2) {
		t.Fatal("composed and decomposed forms of the same password must give the same keys")
	}
}

func TestDeriveAcceptsSaltsOfMinimumLengthOrLonger(t *testing.T) {
	for _, salt := range [][]byte{bytes.Repeat([]byte("a"), 16), bytes.Repeat([]byte("a"), 32)} {
		if login, kek := Derive("password", salt); len(login) != 32 || len(kek) != 32 {
			t.Fatal("valid salt rejected")
		}
	}
}

func TestDeriveRejectsShortSalt(t *testing.T) {
	for _, salt := range [][]byte{nil, []byte("123456789012345")} {
		func() {
			defer func() {
				if recover() == nil {
					t.Fatalf("salt of %d bytes accepted", len(salt))
				}
			}()
			Derive("password", salt)
		}()
	}
}

func TestRandomIsFresh(t *testing.T) {
	for _, n := range []int{16, 32} {
		a, b := Random(n), Random(n)
		if len(a) != n || len(b) != n || bytes.Equal(a, b) {
			t.Fatalf("Random(%d) must return fresh %d-byte values", n, n)
		}
	}
}

var wrapCtx = Context{"student-1", "item-1", "aes-gcm"}

func TestWrapAndUnwrapRoundTrip(t *testing.T) {
	kek, secret := bytes.Repeat([]byte("k"), 32), Random(32)
	wrapped, err := Wrap(kek, secret, wrapCtx)
	if err != nil || len(wrapped) != 12+32+16 {
		t.Fatal("wrapped secret must be nonce + secret + tag (60 bytes)", err)
	}
	got, err := Unwrap(kek, wrapped, wrapCtx)
	if err != nil || !bytes.Equal(got, secret) {
		t.Fatal("unwrap did not return the original secret", err)
	}
}

func TestWrappingUsesAFreshNonce(t *testing.T) {
	kek, secret := bytes.Repeat([]byte("k"), 32), bytes.Repeat([]byte("s"), 32)
	a, _ := Wrap(kek, secret, wrapCtx)
	b, _ := Wrap(kek, secret, wrapCtx)
	if bytes.Equal(a, b) {
		t.Fatal("two wraps of the same secret must differ")
	}
}

func TestUnwrapRejectsTamperedWrappedSecret(t *testing.T) {
	kek := bytes.Repeat([]byte("k"), 32)
	for _, index := range []int{0, 12, 59} { // nonce, ciphertext, tag
		wrapped, _ := Wrap(kek, bytes.Repeat([]byte("s"), 32), wrapCtx)
		wrapped[index] ^= 1
		if _, err := Unwrap(kek, wrapped, wrapCtx); !errors.Is(err, ErrIntegrity) {
			t.Fatalf("flipped byte %d: got %v, want ErrIntegrity", index, err)
		}
	}
}

func TestUnwrapRejectsShortAndLongWrappedSecret(t *testing.T) {
	kek := bytes.Repeat([]byte("k"), 32)
	wrapped, _ := Wrap(kek, bytes.Repeat([]byte("s"), 32), wrapCtx)
	for _, bad := range [][]byte{wrapped[:59], append(bytes.Clone(wrapped), 'x')} {
		if _, err := Unwrap(kek, bad, wrapCtx); !errors.Is(err, ErrIntegrity) {
			t.Fatalf("%d-byte wrapped secret accepted", len(bad))
		}
	}
}

func TestUnwrapRejectsDifferentContext(t *testing.T) {
	kek := bytes.Repeat([]byte("k"), 32)
	cases := [][2]Context{
		{wrapCtx, {"student-2", "item-1", "aes-gcm"}},
		{wrapCtx, {"student-1", "item-2", "aes-gcm"}},
		{wrapCtx, {"student-1", "item-1", "rc4"}},
		// Length prefixes keep "1\x002"|"3" apart from "1"|"2\x003".
		{{"1\x002", "3", "x"}, {"1", "2\x003", "x"}},
	}
	for _, c := range cases {
		wrapped, _ := Wrap(kek, bytes.Repeat([]byte("s"), 32), c[0])
		if _, err := Unwrap(kek, wrapped, c[1]); !errors.Is(err, ErrIntegrity) {
			t.Fatalf("secret wrapped for %q opened as %q", c[0], c[1])
		}
	}
}

func TestUnwrapRejectsWrongKEK(t *testing.T) {
	wrapped, _ := Wrap(bytes.Repeat([]byte("k"), 32), bytes.Repeat([]byte("s"), 32), wrapCtx)
	if _, err := Unwrap(bytes.Repeat([]byte("z"), 32), wrapped, wrapCtx); !errors.Is(err, ErrIntegrity) {
		t.Fatal("wrong KEK accepted")
	}
}

func TestWrapRejectsBadInputs(t *testing.T) {
	kek, secret := bytes.Repeat([]byte("k"), 32), bytes.Repeat([]byte("s"), 32)
	if _, err := Wrap(kek[:16], secret, wrapCtx); err == nil {
		t.Fatal("16-byte KEK accepted (would silently become AES-128)")
	}
	if _, err := Wrap(kek, secret[:16], wrapCtx); err == nil {
		t.Fatal("16-byte secret accepted")
	}
	if _, err := Wrap(kek, secret, Context{"student-1", "", "aes-gcm"}); err == nil {
		t.Fatal("empty context value accepted")
	}
	wrapped, _ := Wrap(kek, secret, wrapCtx)
	if _, err := Unwrap(kek[:16], wrapped, wrapCtx); err == nil {
		t.Fatal("16-byte KEK accepted by Unwrap")
	}
}
