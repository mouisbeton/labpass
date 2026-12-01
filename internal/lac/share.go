package lac

// Sharing between users.
//
// Key hierarchy, extending the one in crypto.go:
//
//    KEK ──HKDF "labaccess/rsa-seal"───► AES-GCM ─► the user's RSA private key (PKCS#8)

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"strings"
)

// RSABits is the modulus size of new key pairs: 128-bit security (NIST SP 800-57).
const RSABits = 3072

// minRSABits is the smallest modulus accepted when reading a stored key.
const minRSABits = 2048

// fields joins values with 4-byte big-endian length prefixes, as Context.bytes does.
func fields(parts ...string) []byte {
	var out []byte
	for _, p := range parts {
		out = binary.BigEndian.AppendUint32(out, uint32(len(p)))
		out = append(out, p...)
	}
	return out
}

// sealUnder encrypts plain with AES-GCM under a subkey of key derived with info.
// The result is nonce || ciphertext || tag.
func sealUnder(key []byte, info string, plain, aad []byte) ([]byte, error) {
	sub := expand(key, nil, []byte(info), 32)
	defer clear(sub)
	a, err := gcm(sub)
	if err != nil {
		return nil, err
	}
	nonce := Random(a.NonceSize())
	return a.Seal(nonce, nonce, plain, aad), nil
}

// openUnder reverses sealUnder; any failure is ErrIntegrity.
func openUnder(key []byte, info string, blob, aad []byte) ([]byte, error) {
	sub := expand(key, nil, []byte(info), 32)
	defer clear(sub)
	a, err := gcm(sub)
	if err != nil {
		return nil, err
	}
	if len(blob) < a.NonceSize()+a.Overhead() {
		return nil, ErrIntegrity
	}
	plain, err := a.Open(nil, blob[:a.NonceSize()], blob[a.NonceSize():], aad)
	if err != nil {
		return nil, ErrIntegrity
	}
	return plain, nil
}

// ---- Key pairs ----

// sealAAD binds a sealed private key to its user and to the stored public key,
// so swapping the public key row makes the private key fail to open.
func sealAAD(user string, pubDER []byte) []byte {
	return fields("labaccess/rsa-seal/v1", user, string(pubDER))
}

// GenerateKeyPair makes an RSA key pair for user. pubDER (SubjectPublicKeyInfo)
// is stored in the clear; sealed is the PKCS#8 private key encrypted under a key
// derived from the user's KEK. Call it at registration, or at login if the user
// has no key pair yet.
func GenerateKeyPair(kek []byte, user string) (pubDER, sealed []byte, err error) {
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
	privDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, nil, err
	}
	defer clear(privDER)
	sealed, err = sealUnder(kek, "labaccess/rsa-seal", privDER, sealAAD(user, pubDER))
	if err != nil {
		return nil, nil, err
	}
	return pubDER, sealed, nil
}

// OpenPrivateKey unseals the user's private key. It fails with ErrIntegrity for a
// wrong KEK, another user's blob, or a public key that is not the one sealed with it.
// For a password change, unseal with the old KEK, then call ResealPrivateKey.
func OpenPrivateKey(kek, sealed []byte, user string, pubDER []byte) (*rsa.PrivateKey, error) {
	if len(kek) != 32 {
		return nil, errKeySize
	}
	if user == "" || len(pubDER) == 0 {
		return nil, errContext
	}
	der, err := openUnder(kek, "labaccess/rsa-seal", sealed, sealAAD(user, pubDER))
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

// ResealPrivateKey seals an already opened private key under a new KEK, for rewrap().
func ResealPrivateKey(kek []byte, priv *rsa.PrivateKey, user string, pubDER []byte) ([]byte, error) {
	if len(kek) != 32 {
		return nil, errKeySize
	}
	if priv == nil || user == "" || len(pubDER) == 0 {
		return nil, errContext
	}
	privDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, err
	}
	defer clear(privDER)
	return sealUnder(kek, "labaccess/rsa-seal", privDER, sealAAD(user, pubDER))
}

// Fingerprint is SHA-256 of the public key's DER, as 16 groups of 4 hex digits,
// for people to compare over a channel the server does not control.
func Fingerprint(pubDER []byte) string {
	sum := sha256.Sum256(pubDER)
	h := strings.ToUpper(hex.EncodeToString(sum[:]))
	var b strings.Builder
	for i := 0; i < len(h); i += 4 {
		if i > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(h[i : i+4])
	}
	return b.String()
}

const (
	sharePrefix  = "LABPASS-SHARE-1."
	shareIDBytes = 16
	shareKeySize = 32
)

// NewShareKey returns a fresh AES-256 key for a single approved request.
func NewShareKey() []byte { return Random(shareKeySize) }

// EncryptShareKey seals the key to the requester and binds it to the request ID.
func EncryptShareKey(publicDER, shareKey []byte, shareID string) (string, error) {
	raw, err := hex.DecodeString(shareID)
	if err != nil || len(raw) != shareIDBytes || hex.EncodeToString(raw) != shareID || len(shareKey) != shareKeySize {
		return "", ErrIntegrity
	}
	parsed, err := x509.ParsePKIXPublicKey(publicDER)
	if err != nil {
		return "", err
	}
	key, ok := parsed.(*rsa.PublicKey)
	if !ok || key.N.BitLen() != RSABits {
		return "", ErrIntegrity
	}
	encrypted, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, key, shareKey, []byte("labpass/share/"+shareID))
	if err != nil {
		return "", err
	}
	return sharePrefix + base64.RawURLEncoding.EncodeToString(append(raw, encrypted...)), nil
}


func DecryptShareKey(priv *rsa.PrivateKey, token string) (string, []byte, error) {
	if len(token) > 4096 {
		return "", nil, ErrIntegrity
	}
	token = strings.NewReplacer("\r", "", "\n", "").Replace(token)
	encoded, ok := strings.CutPrefix(token, sharePrefix)
	const tokenBytes = shareIDBytes + RSABits/8
	if !ok || priv == nil || priv.N == nil || priv.N.BitLen() != RSABits || len(encoded) != base64.RawURLEncoding.EncodedLen(tokenBytes) {
		return "", nil, ErrIntegrity
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	if err != nil || len(raw) != tokenBytes || base64.RawURLEncoding.EncodeToString(raw) != encoded {
		return "", nil, ErrIntegrity
	}
	id := hex.EncodeToString(raw[:shareIDBytes])
	key, err := rsa.DecryptOAEP(sha256.New(), rand.Reader, priv, raw[shareIDBytes:], []byte("labpass/share/"+id))
	if err != nil || len(key) != shareKeySize {
		clear(key)
		return "", nil, ErrIntegrity
	}
	return id, key, nil
}