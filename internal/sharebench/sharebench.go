// Package sharebench compares ways to deliver a share key (Assignment 2): RSA-2048/3072/4096 with
// OAEP-SHA256 (the app uses 3072) against X25519 + HKDF-SHA256 + AES-256-GCM, the modern
// alternative named in the A2 plan. X25519 is benchmark only, like the aes-cbc control.
// Used by cmd/bench (full run for the report) and the Analitik page (live run).
package sharebench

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
	"errors"
	"fmt"
	"strings"

	"labpass/internal/lac"
)

// Prefix is the token prefix the app uses (lac.EncryptShareKey): prefix + base64url(share id || body).
const Prefix = "LABPASS-SHARE-1."

var ErrRoundTrip = errors.New("share key round trip failed")

type Scheme struct {
	Name    string
	Keygen  func() (pub []byte, priv any, err error)
	Encrypt func(pub, shareKey []byte, id string) (string, error)
	Decrypt func(priv any, token string) ([]byte, error)
}

// Ops are the timed operations, in order.
var Ops = []string{"keygen", "encrypt", "decrypt"}

func label(id string) []byte { return []byte("labpass/share/" + id) }

func split(token string) (id string, body []byte, err error) {
	raw, err := base64.RawURLEncoding.Strict().DecodeString(strings.TrimPrefix(token, Prefix))
	if err != nil || len(raw) < 16 {
		return "", nil, ErrRoundTrip
	}
	return hex.EncodeToString(raw[:16]), raw[16:], nil
}

func join(id string, body ...[]byte) (string, error) {
	raw, err := hex.DecodeString(id)
	if err != nil {
		return "", err
	}
	return Prefix + base64.RawURLEncoding.EncodeToString(bytes.Join(append([][]byte{raw}, body...), nil)), nil
}

// RSA repeats the steps of lac.EncryptShareKey / DecryptShareKey (parse the SPKI key,
// OAEP-SHA256 with the share id as label, base64url) without the app's 3072-bit-only check.
func RSA(bits int) Scheme {
	return Scheme{
		Name: fmt.Sprintf("RSA-%d", bits),
		Keygen: func() ([]byte, any, error) {
			k, err := rsa.GenerateKey(rand.Reader, bits)
			if err != nil {
				return nil, nil, err
			}
			der, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
			return der, k, err
		},
		Encrypt: func(pub, shareKey []byte, id string) (string, error) {
			parsed, err := x509.ParsePKIXPublicKey(pub)
			if err != nil {
				return "", err
			}
			key, ok := parsed.(*rsa.PublicKey)
			if !ok {
				return "", ErrRoundTrip
			}
			ct, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, key, shareKey, label(id))
			if err != nil {
				return "", err
			}
			return join(id, ct)
		},
		Decrypt: func(priv any, token string) ([]byte, error) {
			id, ct, err := split(token)
			if err != nil {
				return nil, err
			}
			return rsa.DecryptOAEP(sha256.New(), rand.Reader, priv.(*rsa.PrivateKey), ct, label(id))
		},
	}
}

// x25519AEAD derives a one-time AES-256-GCM key from the X25519 shared secret.
func x25519AEAD(shared, ephPub, recipientPub []byte, id string) (cipher.AEAD, error) {
	key, err := hkdf.Key(sha256.New, shared, append(append([]byte{}, ephPub...), recipientPub...), string(label(id)), 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// X25519 is ECIES-style: a fresh ephemeral key per token, so the GCM key is never reused and a
// fixed all-zero nonce is safe. Token body = ephemeral public key || ciphertext || tag.
var X25519 = Scheme{
	Name: "X25519",
	Keygen: func() ([]byte, any, error) {
		k, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return nil, nil, err
		}
		return k.PublicKey().Bytes(), k, nil
	},
	Encrypt: func(pub, shareKey []byte, id string) (string, error) {
		recipient, err := ecdh.X25519().NewPublicKey(pub)
		if err != nil {
			return "", err
		}
		eph, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return "", err
		}
		shared, err := eph.ECDH(recipient)
		if err != nil {
			return "", err
		}
		ephPub := eph.PublicKey().Bytes()
		gcm, err := x25519AEAD(shared, ephPub, pub, id)
		if err != nil {
			return "", err
		}
		return join(id, ephPub, gcm.Seal(nil, make([]byte, gcm.NonceSize()), shareKey, label(id)))
	},
	Decrypt: func(priv any, token string) ([]byte, error) {
		id, body, err := split(token)
		if err != nil || len(body) < 32 {
			return nil, ErrRoundTrip
		}
		k := priv.(*ecdh.PrivateKey)
		eph, err := ecdh.X25519().NewPublicKey(body[:32])
		if err != nil {
			return nil, err
		}
		shared, err := k.ECDH(eph)
		if err != nil {
			return nil, err
		}
		gcm, err := x25519AEAD(shared, body[:32], k.PublicKey().Bytes(), id)
		if err != nil {
			return nil, err
		}
		return gcm.Open(nil, make([]byte, gcm.NonceSize()), body[32:], label(id))
	},
}

var Schemes = []Scheme{RSA(2048), RSA(3072), RSA(4096), X25519}

// Setup makes the measured key pair (outside the timer) and returns a checked token. Every
// scheme must round-trip, and RSA-3072 tokens must be interchangeable with the app's own
// lac.EncryptShareKey / DecryptShareKey.
func (sc Scheme) Setup() (pub []byte, priv any, token string, err error) {
	if pub, priv, err = sc.Keygen(); err != nil {
		return
	}
	shareKey, id := lac.NewShareKey(), hex.EncodeToString(lac.Random(16))
	if token, err = sc.Encrypt(pub, shareKey, id); err != nil {
		return
	}
	if got, err2 := sc.Decrypt(priv, token); err2 != nil || !bytes.Equal(got, shareKey) {
		return nil, nil, "", fmt.Errorf("%s: %w", sc.Name, ErrRoundTrip)
	}
	if sc.Name == fmt.Sprintf("RSA-%d", lac.RSABits) {
		gotID, key, err1 := lac.DecryptShareKey(priv.(*rsa.PrivateKey), token)
		appToken, err2 := lac.EncryptShareKey(pub, shareKey, id)
		mine, err3 := sc.Decrypt(priv, appToken)
		if err1 != nil || err2 != nil || err3 != nil || gotID != id || !bytes.Equal(key, shareKey) || !bytes.Equal(mine, shareKey) || len(appToken) != len(token) {
			return nil, nil, "", fmt.Errorf("%s token differs from the app's (lac.EncryptShareKey)", sc.Name)
		}
	}
	return pub, priv, token, nil
}

// Op returns the timed call for one operation, using the key pair and token from Setup.
func (sc Scheme) Op(op string, pub []byte, priv any, token string) func() error {
	shareKey, id := lac.NewShareKey(), hex.EncodeToString(lac.Random(16))
	switch op {
	case "keygen":
		return func() error { _, _, err := sc.Keygen(); return err }
	case "encrypt":
		return func() error { _, err := sc.Encrypt(pub, shareKey, id); return err }
	}
	return func() error { _, err := sc.Decrypt(priv, token); return err }
}
