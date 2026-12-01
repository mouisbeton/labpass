package lac

// RSASSA-PKCS1-v1_5 with SHA-256 (RFC 8017 §8.2 and §9.2), written with math/big.
//
// The assignment allows libraries for key generation, hashing and PDF files, but
// the signing and verification logic must be our own. So crypto/rsa only
// generates and stores keys; the padding, the RSA operations and every check
// here are this file's. math/big is plain integer arithmetic.
//
// Signing: EM = 0x00 || 0x01 || 0xFF…0xFF || 0x00 || DigestInfo(SHA-256, digest),
// then s = EM^d mod n, with three safeguards:
//   - blinding: math/big is not constant-time, so the private exponent is applied
//     to EM·r^e (random r) instead of EM, and the result is multiplied by r⁻¹.
//     The time taken then has no relation to the digest being signed;
//   - the signature is verified before it is released, so an arithmetic fault
//     can never hand out a wrong signature;
//   - only keys with e = 65537 and 2048–8192-bit moduli are accepted.
//
// Verification never parses the decoded block. It rebuilds the EM expected for
// the digest and compares all k bytes (RFC 8017 §8.2.2), which rules out the
// lax-parsing forgeries (Bleichenbacher 2006 and its relatives).

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/subtle"
	"errors"
	"math/big"
)

// sha256DigestInfo is the DER prefix of DigestInfo{id-sha256, NULL} (RFC 8017 §9.2, note 1).
var sha256DigestInfo = []byte{
	0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
	0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20,
}

// maxSignBits bounds the modulus, since a verifier may be handed a key from a file.
const maxSignBits = 8192

// signExponent is the only public exponent accepted (what rsa.GenerateKey uses).
const signExponent = 65537

// ErrSignature is the only error VerifyDigest returns for a signature that does not verify.
var ErrSignature = errors.New("tanda tangan tidak valid")

var errDigest = errors.New("digest harus SHA-256 (32 byte)")
var errSignKey = errors.New("kunci tanda tangan tidak valid")
var errBlinding = errors.New("faktor penyamar tidak dapat dibuat")
var errSignFault = errors.New("tanda tangan gagal diperiksa ulang")

// Variables so tests can prove the private exponent is only ever applied to a
// blinded value, with a fresh factor for each signature.
var (
	blindCandidate = func(n *big.Int) (*big.Int, error) { return rand.Int(rand.Reader, n) }
	privateExp     = func(base, d, n *big.Int) *big.Int { return new(big.Int).Exp(base, d, n) }
)

const blindAttempts = 10

func usableKey(pub *rsa.PublicKey) bool {
	return pub != nil && pub.N != nil && pub.N.Sign() > 0 && pub.N.Bit(0) == 1 &&
		pub.N.BitLen() >= minRSABits && pub.N.BitLen() <= maxSignBits && pub.E == signExponent
}

// emsaPKCS1v15 returns the k-byte encoded message for a SHA-256 digest (RFC 8017 §9.2).
func emsaPKCS1v15(digest []byte, k int) []byte {
	tLen := len(sha256DigestInfo) + len(digest)
	em := make([]byte, k) // k ≥ 256 > tLen + 11, checked through usableKey
	em[1] = 0x01
	for i := 2; i < k-tLen-1; i++ {
		em[i] = 0xff
	}
	copy(em[k-tLen:], sha256DigestInfo)
	copy(em[k-len(digest):], digest)
	return em
}

// blindingFactor returns a random r in [2, n) with gcd(r, n) = 1, and r⁻¹ mod n.
func blindingFactor(n *big.Int) (r, rInv *big.Int, err error) {
	for range blindAttempts {
		r, err = blindCandidate(n)
		if err != nil {
			return nil, nil, err
		}
		if r == nil || r.Cmp(big.NewInt(2)) < 0 || r.Cmp(n) >= 0 {
			continue
		}
		if rInv = new(big.Int).ModInverse(r, n); rInv != nil {
			return r, rInv, nil
		}
	}
	return nil, nil, errBlinding
}

// SignDigest signs a SHA-256 digest with RSASSA-PKCS1-v1_5. The signature is
// k bytes, k being the modulus length in bytes (384 for RSA-3072).
func SignDigest(priv *rsa.PrivateKey, digest []byte) ([]byte, error) {
	if len(digest) != 32 {
		return nil, errDigest
	}
	if priv == nil || !usableKey(&priv.PublicKey) || priv.D == nil || priv.D.Sign() <= 0 {
		return nil, errSignKey
	}
	n, e := priv.N, big.NewInt(signExponent)
	k := (n.BitLen() + 7) / 8
	em := emsaPKCS1v15(digest, k)
	defer clear(em)
	m := new(big.Int).SetBytes(em) // < n: em starts with 0x00

	r, rInv, err := blindingFactor(n)
	if err != nil {
		return nil, err
	}
	blinded := new(big.Int).Exp(r, e, n)
	blinded.Mul(blinded, m).Mod(blinded, n)
	s := privateExp(blinded, priv.D, n)
	s.Mul(s, rInv).Mod(s, n)

	// Verify before releasing: s^e mod n must give back the encoded message.
	if new(big.Int).Exp(s, e, n).Cmp(m) != 0 {
		return nil, errSignFault
	}
	return s.FillBytes(make([]byte, k)), nil
}

// VerifyDigest checks an RSASSA-PKCS1-v1_5 signature over a SHA-256 digest.
// It returns nil, or ErrSignature for any signature that does not verify.
func VerifyDigest(pub *rsa.PublicKey, digest, sig []byte) error {
	if len(digest) != 32 {
		return errDigest
	}
	if !usableKey(pub) {
		return errSignKey
	}
	n := pub.N
	k := (n.BitLen() + 7) / 8
	if len(sig) != k {
		return ErrSignature
	}
	s := new(big.Int).SetBytes(sig)
	if s.Cmp(n) >= 0 {
		return ErrSignature
	}
	got := new(big.Int).Exp(s, big.NewInt(signExponent), n).FillBytes(make([]byte, k))
	// Everything here is public; the constant-time compare is only good habit.
	if subtle.ConstantTimeCompare(got, emsaPKCS1v15(digest, k)) != 1 {
		return ErrSignature
	}
	return nil
}
