package lac

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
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

// otherSizes holds RSA keys of the wrong size, generated once.
var (
	otherSizesOnce sync.Once
	rsa2048        *rsa.PrivateKey
	rsa4096        *rsa.PrivateKey
	otherSizesErr  error
)

func otherSizes(t *testing.T) (*rsa.PrivateKey, *rsa.PrivateKey) {
	t.Helper()
	otherSizesOnce.Do(func() {
		if rsa2048, otherSizesErr = rsa.GenerateKey(rand.Reader, 2048); otherSizesErr != nil {
			return
		}
		rsa4096, otherSizesErr = rsa.GenerateKey(rand.Reader, 4096)
	})
	if otherSizesErr != nil {
		t.Fatal(otherSizesErr)
	}
	return rsa2048, rsa4096
}

func publicDER(t *testing.T, pub any) []byte {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	must(t, err)
	return der
}

// newShareID makes an id the way the app's id() does: 16 random bytes as lowercase hex.
func newShareID() string { return hex.EncodeToString(Random(shareIDBytes)) }

type approval struct {
	id    string
	key   []byte
	token string
}

// approve does the owner's side: a share key and the token for the requester.
func approve(t *testing.T, requester *testUser) approval {
	t.Helper()
	id, key := newShareID(), NewShareKey()
	token, err := EncryptShareKey(requester.pub, key, id)
	must(t, err)
	return approval{id, key, token}
}

// tokenBody returns the raw bytes of a token: share id (16 bytes) || RSA ciphertext.
func tokenBody(t *testing.T, token string) []byte {
	t.Helper()
	encoded, ok := strings.CutPrefix(token, sharePrefix)
	if !ok {
		t.Fatalf("token lacks prefix %q", sharePrefix)
	}
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	must(t, err)
	return raw
}

func makeToken(raw []byte) string { return sharePrefix + base64.RawURLEncoding.EncodeToString(raw) }

// wantRefused checks that a token is refused with ErrIntegrity and returns nothing.
func wantRefused(t *testing.T, priv *rsa.PrivateKey, token, what string) {
	t.Helper()
	id, key, err := DecryptShareKey(priv, token)
	wantErr(t, err, ErrIntegrity, what)
	if id != "" || key != nil {
		t.Fatalf("%s: refused token still returned id %q or a key", what, id)
	}
}

func wantOpens(t *testing.T, priv *rsa.PrivateKey, token string, a approval, what string) {
	t.Helper()
	id, key, err := DecryptShareKey(priv, token)
	if err != nil {
		t.Fatalf("%s: %v", what, err)
	}
	if id != a.id || !bytes.Equal(key, a.key) {
		t.Fatalf("%s: got a different id or key", what)
	}
}

// ---- Key pairs ----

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

// ---- Tokens ----

func TestShareTokenRoundTrip(t *testing.T) {
	_, requester, _ := testUsers(t)
	a := approve(t, requester)

	// 16-character prefix + base64url of 16 id bytes and a 384-byte RSA-3072 ciphertext.
	if len(a.token) != 550 {
		t.Fatalf("token is %d characters, want 550", len(a.token))
	}
	if want := len(sharePrefix) + base64.RawURLEncoding.EncodedLen(shareIDBytes+RSABits/8); len(a.token) != want {
		t.Fatalf("token is %d characters, want %d", len(a.token), want)
	}
	if !strings.HasPrefix(a.token, sharePrefix) {
		t.Fatalf("token does not start with %q", sharePrefix)
	}
	// The share id travels in the clear in the first 16 bytes.
	if got := hex.EncodeToString(tokenBody(t, a.token)[:shareIDBytes]); got != a.id {
		t.Fatalf("token carries id %s, want %s", got, a.id)
	}
	wantOpens(t, requester.priv(t), a.token, a, "round trip")
}

func TestShareTokenWrongPrivateKey(t *testing.T) {
	owner, requester, outsider := testUsers(t)
	a := approve(t, requester)
	for _, u := range []*testUser{outsider, owner} {
		wantRefused(t, u.priv(t), a.token, "token opened with "+u.name+"'s key")
	}
}

func TestShareTokenFlippedBits(t *testing.T) {
	_, requester, _ := testUsers(t)
	a := approve(t, requester)
	priv := requester.priv(t)
	raw := tokenBody(t, a.token)
	n := len(raw)
	parts := map[string][]int{
		"id":  {0, 7, shareIDBytes - 1},
		"RSA": {shareIDBytes, shareIDBytes + 1, shareIDBytes + (n-shareIDBytes)/2, n - 2, n - 1},
	}
	for part, positions := range parts {
		for _, i := range positions {
			for _, bit := range []byte{0x01, 0x80} {
				bad := bytes.Clone(raw)
				bad[i] ^= bit
				wantRefused(t, priv, makeToken(bad), part+" part: flipped bit")
			}
		}
	}
}

// The share id is in the clear, but the OAEP label covers it: putting another
// id in front of the ciphertext makes decryption fail.
func TestShareTokenSplicedID(t *testing.T) {
	_, requester, _ := testUsers(t)
	priv := requester.priv(t)
	a, b := approve(t, requester), approve(t, requester)
	rawA, rawB := tokenBody(t, a.token), tokenBody(t, b.token)

	fresh, err := hex.DecodeString(newShareID())
	must(t, err)
	wantRefused(t, priv, makeToken(append(fresh, rawA[shareIDBytes:]...)), "fresh id on A's ciphertext")
	wantRefused(t, priv, makeToken(append(bytes.Clone(rawB[:shareIDBytes]), rawA[shareIDBytes:]...)), "B's id on A's ciphertext")
	wantRefused(t, priv, makeToken(append(bytes.Clone(rawA[:shareIDBytes]), rawB[shareIDBytes:]...)), "A's id on B's ciphertext")
}

func TestShareTokenFormat(t *testing.T) {
	_, requester, _ := testUsers(t)
	a := approve(t, requester)
	priv := requester.priv(t)
	body := strings.TrimPrefix(a.token, sharePrefix)
	raw := tokenBody(t, a.token)

	// 400 bytes leave 4 unused bits in the last character. Setting one gives a
	// token a lenient decoder reads as the same bytes; only the canonical form is accepted.
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	last := strings.IndexByte(alphabet, body[len(body)-1])
	nonCanonical := a.token[:len(a.token)-1] + string(alphabet[last|1])
	lenient, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(nonCanonical, sharePrefix))
	if err != nil || !bytes.Equal(lenient, raw) {
		t.Fatal("test setup: non-canonical token should decode leniently to the same bytes")
	}

	bad := map[string]string{
		"empty":                   "",
		"prefix only":             sharePrefix,
		"no prefix":               body,
		"other prefix":            "LAT1." + body,
		"lowercase prefix":        strings.ToLower(sharePrefix) + body,
		"one char short":          a.token[:len(a.token)-1],
		"one char extra":          a.token + "A",
		"padded":                  sharePrefix + base64.URLEncoding.EncodeToString(raw),
		"non-canonical last char": nonCanonical,
		"not base64":              sharePrefix + strings.Repeat("!", len(body)),
		"space inside":            a.token[:300] + " " + a.token[300:],
		"tab inside":              a.token[:300] + "\t" + a.token[300:],
		"leading space":           " " + a.token, // the import handler trims this; the function does not
		"RSA-2048-sized body":     makeToken(Random(shareIDBytes + 256)),
		"far too long":            a.token + strings.Repeat("A", 5000),
	}
	// The standard alphabet differs from base64url only where the body has '-' or '_'.
	if strings.ContainsAny(body, "-_") {
		bad["standard alphabet"] = sharePrefix + base64.RawStdEncoding.EncodeToString(raw)
	}
	for name, token := range bad {
		wantRefused(t, priv, token, name)
	}
}

// Line breaks that chat or mail apps add inside a pasted token are ignored.
func TestShareTokenLineBreaks(t *testing.T) {
	_, requester, _ := testUsers(t)
	a := approve(t, requester)
	priv := requester.priv(t)

	wrap := func(width int, br string) string {
		var b strings.Builder
		for i := 0; i < len(a.token); i += width {
			if i > 0 {
				b.WriteString(br)
			}
			b.WriteString(a.token[i:min(i+width, len(a.token))])
		}
		return b.String()
	}
	p := len(sharePrefix)
	ok := map[string]string{
		"LF every 64":           wrap(64, "\n"),
		"CRLF every 76":         wrap(76, "\r\n"),
		"CR every 50":           wrap(50, "\r"),
		"break inside prefix":   a.token[:8] + "\n" + a.token[8:],
		"break after prefix":    a.token[:p] + "\n" + a.token[p:],
		"blank lines":           a.token[:200] + "\n\n\r\n" + a.token[200:],
		"leading and trailing":  "\n" + a.token + "\r\n",
		"exactly 4096 in total": a.token + strings.Repeat("\n", 4096-len(a.token)),
	}
	for name, token := range ok {
		wantOpens(t, priv, token, a, name)
	}

	// The length limit applies before line breaks are removed.
	wantRefused(t, priv, a.token+strings.Repeat("\n", 4097-len(a.token)), "4097 characters of token and line breaks")
}

// Anyone with the requester's public key can make a valid token for any key.
// DecryptShareKey cannot tell; the import catches it because the share's grants,
// wrapped under the real key, do not unwrap under the substituted one.
func TestShareTokenSubstituted(t *testing.T) {
	owner, requester, _ := testUsers(t)
	priv := requester.priv(t)
	a := approve(t, requester)

	forged, err := EncryptShareKey(requester.pub, NewShareKey(), a.id)
	must(t, err)
	id, key, err := DecryptShareKey(priv, forged)
	if err != nil {
		t.Fatalf("a forged token for the right id should decrypt: %v", err)
	}
	if id != a.id || bytes.Equal(key, a.key) {
		t.Fatal("forged token should carry the real id and a different key")
	}

	// Same shape as grantContext in cmd/labpass.
	ctx := Context{User: owner.name, Item: "share/" + a.id + "/" + newShareID(), Cipher: "aes-gcm"}
	secret := Random(32)
	grant, err := Wrap(a.key, secret, ctx)
	must(t, err)
	_, err = Unwrap(key, grant, ctx)
	wantErr(t, err, ErrIntegrity, "grant unwrapped with the substituted key")
	got, err := Unwrap(a.key, grant, ctx)
	must(t, err)
	if !bytes.Equal(got, secret) {
		t.Fatal("grant does not unwrap with the real key")
	}
}

// OAEP is randomized: the same key and id give a different token each time.
func TestShareTokenRandomized(t *testing.T) {
	_, requester, _ := testUsers(t)
	a := approve(t, requester)
	again, err := EncryptShareKey(requester.pub, a.key, a.id)
	must(t, err)
	if again == a.token {
		t.Fatal("two tokens for the same key and id are identical")
	}
	priv := requester.priv(t)
	wantOpens(t, priv, a.token, a, "first token")
	wantOpens(t, priv, again, a, "second token")
}

func TestEncryptShareKeyInputs(t *testing.T) {
	_, requester, _ := testUsers(t)
	key, id := NewShareKey(), newShareID()
	small, large := otherSizes(t)
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(t, err)
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)

	refused := func(pub, k []byte, id, what string) {
		t.Helper()
		token, err := EncryptShareKey(pub, k, id)
		wantErr(t, err, ErrIntegrity, what)
		if token != "" {
			t.Fatalf("%s: refused call returned a token", what)
		}
	}
	refused(requester.pub, key, "", "empty id")
	refused(requester.pub, key, strings.Repeat("z", 32), "id not hex")
	refused(requester.pub, key, strings.ToUpper(id), "uppercase id")
	refused(requester.pub, key, id[:30], "15-byte id")
	refused(requester.pub, key, id+"ab", "17-byte id")
	refused(requester.pub, key, id[:31], "odd-length id")
	refused(requester.pub, nil, id, "nil key")
	refused(requester.pub, key[:31], id, "31-byte key")
	refused(requester.pub, append(bytes.Clone(key), 0), id, "33-byte key")
	refused(publicDER(t, &small.PublicKey), key, id, "RSA-2048 public key")
	refused(publicDER(t, &large.PublicKey), key, id, "RSA-4096 public key")
	refused(publicDER(t, &ec.PublicKey), key, id, "ECDSA P-256 public key")
	refused(publicDER(t, edPub), key, id, "Ed25519 public key")

	// Unparseable DER returns the x509 error rather than ErrIntegrity; it must still fail.
	for what, der := range map[string][]byte{"garbage DER": []byte("not a key"), "nil DER": nil} {
		token, err := EncryptShareKey(der, key, id)
		if err == nil || token != "" {
			t.Fatalf("%s: got token %q, err %v", what, token, err)
		}
	}
}

// Odd private keys are refused without panicking.
func TestDecryptShareKeyOddKeys(t *testing.T) {
	_, requester, _ := testUsers(t)
	a := approve(t, requester)
	small, large := otherSizes(t)
	keys := map[string]*rsa.PrivateKey{
		"nil":              nil,
		"zero value":       {},
		"RSA-2048":         small,
		"RSA-4096":         large,
		"public half only": {PublicKey: requester.priv(t).PublicKey},
	}
	for name, priv := range keys {
		t.Run(name, func(t *testing.T) {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("panicked: %v", r)
				}
			}()
			wantRefused(t, priv, a.token, name)
		})
	}
}
