package main

// Part 6 (Assignment 2): delivering the share key. RSA-2048/3072/4096 with OAEP-SHA256 (the app
// uses 3072) against X25519 + HKDF-SHA256 + AES-256-GCM, the modern alternative named in the A2
// plan. X25519 is benchmark only, like the aes-cbc control: the app doesn't use it.

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"log"
	"strings"

	"labpass/internal/lac"
)

// Same token layout as the app (lac.EncryptShareKey): prefix + base64url(share id || ciphertext).
const sharePrefix = "LABPASS-SHARE-1."

type asymScheme struct {
	name    string
	keygen  func() (pub []byte, priv any)
	encrypt func(pub, shareKey []byte, id string) string
	decrypt func(priv any, token string) []byte
}

type asymRow struct {
	scheme, op  string
	inner       int
	s           summary
	tokenChars  int
	publicBytes int
}

func label(id string) []byte { return []byte("labpass/share/" + id) }

func splitToken(token string) (id string, body []byte) {
	raw, err := base64.RawURLEncoding.Strict().DecodeString(strings.TrimPrefix(token, sharePrefix))
	must(err)
	return hex.EncodeToString(raw[:16]), raw[16:]
}

func joinToken(id string, body ...[]byte) string {
	raw, err := hex.DecodeString(id)
	must(err)
	return sharePrefix + base64.RawURLEncoding.EncodeToString(bytes.Join(append([][]byte{raw}, body...), nil))
}

// rsaScheme repeats the steps of lac.EncryptShareKey / DecryptShareKey (parse the SPKI key,
// OAEP-SHA256 with the share id as label, base64url) without the app's 3072-bit-only check.
func rsaScheme(bits int) asymScheme {
	return asymScheme{
		name: fmt.Sprintf("RSA-%d", bits),
		keygen: func() ([]byte, any) {
			k, err := rsa.GenerateKey(rand.Reader, bits)
			must(err)
			der, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
			must(err)
			return der, k
		},
		encrypt: func(pub, shareKey []byte, id string) string {
			parsed, err := x509.ParsePKIXPublicKey(pub)
			must(err)
			ct, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, parsed.(*rsa.PublicKey), shareKey, label(id))
			must(err)
			return joinToken(id, ct)
		},
		decrypt: func(priv any, token string) []byte {
			id, ct := splitToken(token)
			key, err := rsa.DecryptOAEP(sha256.New(), rand.Reader, priv.(*rsa.PrivateKey), ct, label(id))
			must(err)
			return key
		},
	}
}

// x25519Wrap derives a one-time AES-256-GCM key from the X25519 shared secret.
func x25519Wrap(shared, ephPub, recipientPub []byte, id string) cipher.AEAD {
	key, err := hkdf.Key(sha256.New, shared, append(append([]byte{}, ephPub...), recipientPub...), string(label(id)), 32)
	must(err)
	block, err := aes.NewCipher(key)
	must(err)
	gcm, err := cipher.NewGCM(block)
	must(err)
	return gcm
}

// x25519 is ECIES-style: a fresh ephemeral key per token, so the GCM key is never reused and a
// fixed all-zero nonce is safe. Token body = ephemeral public key || ciphertext || tag.
var x25519 = asymScheme{
	name: "X25519",
	keygen: func() ([]byte, any) {
		k, err := ecdh.X25519().GenerateKey(rand.Reader)
		must(err)
		return k.PublicKey().Bytes(), k
	},
	encrypt: func(pub, shareKey []byte, id string) string {
		recipient, err := ecdh.X25519().NewPublicKey(pub)
		must(err)
		eph, err := ecdh.X25519().GenerateKey(rand.Reader)
		must(err)
		shared, err := eph.ECDH(recipient)
		must(err)
		ephPub := eph.PublicKey().Bytes()
		gcm := x25519Wrap(shared, ephPub, pub, id)
		return joinToken(id, ephPub, gcm.Seal(nil, make([]byte, gcm.NonceSize()), shareKey, label(id)))
	},
	decrypt: func(priv any, token string) []byte {
		id, body := splitToken(token)
		k := priv.(*ecdh.PrivateKey)
		eph, err := ecdh.X25519().NewPublicKey(body[:32])
		must(err)
		shared, err := k.ECDH(eph)
		must(err)
		gcm := x25519Wrap(shared, body[:32], k.PublicKey().Bytes(), id)
		key, err := gcm.Open(nil, make([]byte, gcm.NonceSize()), body[32:], label(id))
		must(err)
		return key
	},
}

var asymSchemes = []asymScheme{rsaScheme(2048), rsaScheme(3072), rsaScheme(4096), x25519}

// checkAsym fails the run unless every scheme round-trips and RSA-3072 tokens are
// interchangeable with the app's own lac.EncryptShareKey / DecryptShareKey.
func checkAsym(sc asymScheme, pub []byte, priv any) string {
	shareKey, id := lac.NewShareKey(), hex.EncodeToString(lac.Random(16))
	token := sc.encrypt(pub, shareKey, id)
	if !bytes.Equal(sc.decrypt(priv, token), shareKey) {
		log.Fatalf("ROUND TRIP FAILED: %s", sc.name)
	}
	if sc.name == fmt.Sprintf("RSA-%d", lac.RSABits) {
		gotID, key, err := lac.DecryptShareKey(priv.(*rsa.PrivateKey), token)
		appToken, err2 := lac.EncryptShareKey(pub, shareKey, id)
		if err != nil || err2 != nil || gotID != id || !bytes.Equal(key, shareKey) || !bytes.Equal(sc.decrypt(priv, appToken), shareKey) || len(appToken) != len(token) {
			log.Fatalf("%s token differs from the app's (lac.EncryptShareKey)", sc.name)
		}
	}
	return token
}

func (b *bench) asym() []asymRow {
	fmt.Println("Share key delivery (median ms)")
	var rows []asymRow
	for _, sc := range asymSchemes {
		pub, priv := sc.keygen() // the measured key pair is made outside the timer
		token := checkAsym(sc, pub, priv)
		shareKey, id := lac.NewShareKey(), hex.EncodeToString(lac.Random(16))
		ops := []struct {
			name string
			fn   func()
		}{
			{"keygen", func() { sc.keygen() }},
			{"encrypt", func() { sc.encrypt(pub, shareKey, id) }},
			{"decrypt", func() { sc.decrypt(priv, token) }},
		}
		line := []string{fmt.Sprintf("%-9s", sc.name)}
		for _, op := range ops {
			inner := calibrate(op.fn)
			s := measure(op.fn, inner, b.warmup, b.runs, b.rawRow("asym", 0, sc.name, op.name))
			rows = append(rows, asymRow{sc.name, op.name, inner, s, len(token), len(pub)})
			line = append(line, fmt.Sprintf("%s %9s (cv %4.1f%%)", op.name, fmtMS(s.median), s.cvPct))
		}
		fmt.Printf("  %s  token %d chars\n", strings.Join(line, "  "), len(token))
	}
	fmt.Println()
	return rows
}

func asymCells(rows []asymRow) [][]string {
	var out [][]string
	for _, r := range rows {
		out = append(out, append(append([]string{r.scheme, r.op, fmt.Sprint(r.inner)}, summaryCells(r.s)...), fmt.Sprint(r.tokenChars), fmt.Sprint(r.publicBytes)))
	}
	return out
}

var asymHeader = []string{"scheme", "op", "inner_reps", "runs", "median_s", "min_s", "max_s", "cv_pct", "token_chars", "public_key_bytes"}

func asymTable(rows []asymRow) []string {
	l := []string{"", "### Share key delivery (asymmetric, Assignment 2)", "",
		"| Scheme | Key generation (ms) | Encrypt share key (ms) | Decrypt share key (ms) | Token (characters) | Public key (bytes) |", "|---|---|---|---|---|---|"}
	for i := 0; i+2 < len(rows); i += 3 {
		cell := func(r asymRow) string { return fmt.Sprintf("%s (cv %.0f%%)", fmtMS(r.s.median), r.s.cvPct) }
		l = append(l, fmt.Sprintf("| %s | %s | %s | %s | %d | %d |", rows[i].scheme, cell(rows[i]), cell(rows[i+1]), cell(rows[i+2]), rows[i].tokenChars, rows[i].publicBytes))
	}
	return append(l, "", "_RSA key generation searches for random primes, so its time varies a lot from run to run (high CV is expected)._")
}
