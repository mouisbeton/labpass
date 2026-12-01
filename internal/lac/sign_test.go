package lac

// crypto/rsa's SignPKCS1v15 and VerifyPKCS1v15 appear only in this test file,
// as an independent reference: PKCS#1 v1.5 is deterministic, so our signature
// must equal Go's byte for byte. sign.go never calls them.
//
// The tests swap blindCandidate and privateExp (see sign.go), so none of them
// may run in parallel.

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"errors"
	"math/big"
	"sync"
	"testing"
)

var (
	signKeyOnce sync.Once
	signKey     *rsa.PrivateKey
	signKeyErr  error
)

// testSignKey is an RSA-3072 key from the library's key generation (allowed),
// made once. The sealed signing key pair comes in the next commit.
func testSignKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	signKeyOnce.Do(func() { signKey, signKeyErr = rsa.GenerateKey(rand.Reader, RSABits) })
	must(t, signKeyErr)
	return signKey
}

func digestOf(s string) []byte {
	d := sha256.Sum256([]byte(s))
	return d[:]
}

// rawPrivate applies the private exponent to any k-byte block, without padding
// checks, so tests can make validly "signed" malformed encodings.
func rawPrivate(priv *rsa.PrivateKey, em []byte) []byte {
	m := new(big.Int).SetBytes(em)
	return new(big.Int).Exp(m, priv.D, priv.N).FillBytes(make([]byte, len(em)))
}

// swap replaces a package variable for the rest of the test.
func swap[T any](t *testing.T, v *T, with T) {
	t.Helper()
	old := *v
	*v = with
	t.Cleanup(func() { *v = old })
}

// ---- Correctness ----

func TestSignDigestMatchesGo(t *testing.T) {
	small, large := otherSizes(t)
	keys := map[string]*rsa.PrivateKey{"RSA-3072": testSignKey(t), "RSA-2048": small, "RSA-4096": large}
	digests := map[string][]byte{
		"pdf":   digestOf("isi dokumen PDF"),
		"empty": digestOf(""),
		"zeros": make([]byte, 32),
		"ones":  bytes.Repeat([]byte{0xff}, 32),
	}
	for kname, priv := range keys {
		for dname, d := range digests {
			sig, err := SignDigest(priv, d)
			must(t, err)
			want, err := rsa.SignPKCS1v15(nil, priv, crypto.SHA256, d)
			must(t, err)
			if !bytes.Equal(sig, want) {
				t.Fatalf("%s, %s: signature differs from crypto/rsa", kname, dname)
			}
			if len(sig) != priv.Size() {
				t.Fatalf("%s, %s: signature is %d bytes, want %d", kname, dname, len(sig), priv.Size())
			}
			must(t, VerifyDigest(&priv.PublicKey, d, sig))
			must(t, rsa.VerifyPKCS1v15(&priv.PublicKey, crypto.SHA256, d, sig))
		}
	}
	if sig, _ := SignDigest(testSignKey(t), digests["pdf"]); len(sig) != 384 {
		t.Fatalf("RSA-3072 signature is %d bytes, want 384", len(sig))
	}
}

func TestSignDigestEncoding(t *testing.T) {
	priv := testSignKey(t)
	d := digestOf("isi dokumen PDF")
	sig, err := SignDigest(priv, d)
	must(t, err)
	em := new(big.Int).Exp(new(big.Int).SetBytes(sig), big.NewInt(int64(priv.E)), priv.N).FillBytes(make([]byte, 384))

	// 0x00 0x01, 0xFF × (384 − 3 − 51), 0x00, the 19-byte SHA-256 DigestInfo prefix, the digest.
	want := append([]byte{0x00, 0x01}, bytes.Repeat([]byte{0xff}, 384-3-51)...)
	want = append(want, 0x00)
	want = append(want, 0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20)
	want = append(want, d...)
	if !bytes.Equal(em, want) {
		t.Fatal("encoded message is not 00 01 FF…FF 00 DigestInfo(SHA-256) digest")
	}
}

// ---- Verification refuses ----

func TestVerifyDigestRejects(t *testing.T) {
	priv := testSignKey(t)
	pub := &priv.PublicKey
	d := digestOf("isi dokumen PDF")
	sig, err := SignDigest(priv, d)
	must(t, err)
	reject := func(pub *rsa.PublicKey, d, sig []byte, what string) {
		t.Helper()
		wantErr(t, VerifyDigest(pub, d, sig), ErrSignature, what)
	}

	for _, i := range []int{0, 1, 191, 382, 383} {
		for _, bit := range []byte{0x01, 0x80} {
			bad := bytes.Clone(sig)
			bad[i] ^= bit
			reject(pub, d, bad, "flipped bit in signature")
		}
	}
	reject(pub, digestOf("dokumen lain"), sig, "other digest")
	another, err := rsa.GenerateKey(rand.Reader, RSABits)
	must(t, err)
	reject(&another.PublicKey, d, sig, "another key")

	reject(pub, d, nil, "empty signature")
	reject(pub, d, sig[1:], "one byte short")
	reject(pub, d, append([]byte{0}, sig...), "leading zero byte added")
	reject(pub, d, make([]byte, 384), "all zeros")
	reject(pub, d, bytes.Repeat([]byte{0xff}, 384), "all 0xFF (≥ n)")
	reject(pub, d, priv.N.FillBytes(make([]byte, 384)), "s = n")

	// s + n is the same residue as s, so s^e mod n matches; only the range check refuses it.
	found := false
	for i := 0; i < 64 && !found; i++ {
		di := digestOf(string(rune('a' + i)))
		si, err := SignDigest(priv, di)
		must(t, err)
		sn := new(big.Int).Add(new(big.Int).SetBytes(si), priv.N)
		if sn.BitLen() <= 3072 {
			reject(pub, di, sn.FillBytes(make([]byte, 384)), "s + n")
			found = true
		}
	}
	if !found {
		t.Log("no signature with s + n < 2^3072 found; s + n case skipped")
	}
}

// Validly "signed" but malformed encodings: a verifier that parses the block
// instead of rebuilding it may accept some of these.
func TestVerifyDigestRejectsMalformedEncodings(t *testing.T) {
	priv := testSignKey(t)
	pub := &priv.PublicKey
	d := digestOf("isi dokumen PDF")
	k := priv.Size()
	good := emsaPKCS1v15(d, k)

	// Control: the harness itself makes signatures that verify.
	must(t, VerifyDigest(pub, d, rawPrivate(priv, good)))

	mutate := func(f func(em []byte) []byte) []byte { return f(bytes.Clone(good)) }
	prefixLen := len(sha256DigestInfo)
	cases := map[string][]byte{
		"block type 02":            mutate(func(em []byte) []byte { em[1] = 0x02; return em }),
		"block type 00":            mutate(func(em []byte) []byte { em[1] = 0x00; return em }),
		"first byte 01":            mutate(func(em []byte) []byte { em[0] = 0x01; return em }),
		"zero inside padding":      mutate(func(em []byte) []byte { em[100] = 0x00; return em }),
		"0xFE inside padding":      mutate(func(em []byte) []byte { em[100] = 0xfe; return em }),
		"wrong hash OID (SHA-512)": mutate(func(em []byte) []byte { em[k-32-prefixLen+14] = 0x03; return em }),
		"wrong digest length byte": mutate(func(em []byte) []byte { em[k-33] = 0x21; return em }),
		// Bleichenbacher 2006 layout: short padding, the real DigestInfo and digest, then garbage.
		"short padding, trailing garbage": func() []byte {
			em := make([]byte, k)
			em[1] = 0x01
			for i := 2; i < 10; i++ {
				em[i] = 0xff
			}
			n := copy(em[11:], sha256DigestInfo)
			copy(em[11+n:], d)
			copy(em[11+n+32:], bytes.Repeat([]byte{0xab}, k-11-n-32))
			return em
		}(),
		// DigestInfo with the NULL parameters left out (RFC 8017 §9.2 note 1 allows
		// verifiers to accept it; we accept only the canonical form).
		"DigestInfo without NULL": func() []byte {
			t := append([]byte{0x30, 0x2f, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x04, 0x20}, d...)
			em := make([]byte, k)
			em[1] = 0x01
			for i := 2; i < k-len(t)-1; i++ {
				em[i] = 0xff
			}
			copy(em[k-len(t):], t)
			return em
		}(),
	}
	for name, em := range cases {
		if len(em) != k {
			t.Fatalf("%s: test encoding is %d bytes, want %d", name, len(em), k)
		}
		wantErr(t, VerifyDigest(pub, d, rawPrivate(priv, em)), ErrSignature, name)
	}
}

// ---- Input checks ----

func TestSignInputs(t *testing.T) {
	priv := testSignKey(t)
	d := digestOf("x")
	sig, err := SignDigest(priv, d)
	must(t, err)

	for _, n := range []int{0, 20, 31, 33, 64} {
		_, err := SignDigest(priv, make([]byte, n))
		wantErr(t, err, errDigest, "sign: wrong digest length")
		wantErr(t, VerifyDigest(&priv.PublicKey, make([]byte, n), sig), errDigest, "verify: wrong digest length")
	}

	weak, err := rsa.GenerateKey(rand.Reader, 1024)
	must(t, err)
	e3 := *priv
	e3.E = 3
	noD := *priv
	noD.D = nil
	huge := &rsa.PublicKey{N: new(big.Int).Add(new(big.Int).Lsh(big.NewInt(1), 9000), big.NewInt(1)), E: signExponent}
	even := &rsa.PublicKey{N: new(big.Int).Sub(priv.N, big.NewInt(1)), E: signExponent}

	signKeys := map[string]*rsa.PrivateKey{"nil": nil, "zero value": {}, "1024-bit": weak, "e = 3": &e3, "no private exponent": &noD}
	for name, k := range signKeys {
		_, err := SignDigest(k, d)
		wantErr(t, err, errSignKey, "sign with "+name)
	}
	verifyKeys := map[string]*rsa.PublicKey{
		"nil": nil, "zero value": {}, "1024-bit": &weak.PublicKey, "e = 3": &e3.PublicKey,
		"9001-bit": huge, "even modulus": even,
	}
	for name, k := range verifyKeys {
		wantErr(t, VerifyDigest(k, d, sig), errSignKey, "verify with "+name)
	}
}

// ---- Blinding and the fault check ----

type expCall struct{ base, d *big.Int }

// recordExp records every private-exponent call while still computing it.
func recordExp(t *testing.T) *[]expCall {
	t.Helper()
	var calls []expCall
	real := privateExp
	swap(t, &privateExp, func(base, d, n *big.Int) *big.Int {
		calls = append(calls, expCall{new(big.Int).Set(base), d})
		return real(base, d, n)
	})
	return &calls
}

// recordBlind records every candidate blinding factor.
func recordBlind(t *testing.T) *[]*big.Int {
	t.Helper()
	var rs []*big.Int
	real := blindCandidate
	swap(t, &blindCandidate, func(n *big.Int) (*big.Int, error) {
		r, err := real(n)
		if err == nil {
			rs = append(rs, new(big.Int).Set(r))
		}
		return r, err
	})
	return &rs
}

// The private exponent is applied once, to m·r^e mod n and never to m itself.
func TestSignDigestBlindsInput(t *testing.T) {
	priv := testSignKey(t)
	d := digestOf("isi dokumen PDF")
	calls, rs := recordExp(t), recordBlind(t)

	sig, err := SignDigest(priv, d)
	must(t, err)
	if len(*calls) != 1 || len(*rs) != 1 {
		t.Fatalf("got %d private-exponent calls and %d blinding factors, want 1 and 1", len(*calls), len(*rs))
	}
	call, r := (*calls)[0], (*rs)[0]
	if call.d != priv.D {
		t.Fatal("private exponent call did not use the key's d")
	}
	m := new(big.Int).SetBytes(emsaPKCS1v15(d, priv.Size()))
	if call.base.Cmp(m) == 0 {
		t.Fatal("private exponent applied to the unblinded message")
	}
	want := new(big.Int).Exp(r, big.NewInt(signExponent), priv.N)
	want.Mul(want, m).Mod(want, priv.N)
	if call.base.Cmp(want) != 0 {
		t.Fatal("private exponent applied to something other than m·r^e mod n")
	}
	must(t, VerifyDigest(&priv.PublicKey, d, sig))
}

// Each signature uses a fresh factor, yet the signature (deterministic) is unchanged.
func TestSignDigestFreshBlinding(t *testing.T) {
	priv := testSignKey(t)
	d := digestOf("isi dokumen PDF")
	calls := recordExp(t)
	var sigs [][]byte
	for range 3 {
		sig, err := SignDigest(priv, d)
		must(t, err)
		sigs = append(sigs, sig)
	}
	for i := 1; i < 3; i++ {
		if !bytes.Equal(sigs[i], sigs[0]) {
			t.Fatal("same digest gave different signatures")
		}
		for j := 0; j < i; j++ {
			if (*calls)[i].base.Cmp((*calls)[j].base) == 0 {
				t.Fatal("two signatures used the same blinded value")
			}
		}
	}
}

// Candidates that are 0, 1, ≥ n or share a factor with n are skipped.
func TestBlindingSkipsBadCandidates(t *testing.T) {
	priv := testSignKey(t)
	n, p := priv.N, priv.Primes[0]
	good := big.NewInt(0xC0FFEE)
	queue := []*big.Int{big.NewInt(0), big.NewInt(1), new(big.Int).Set(n), new(big.Int).Set(p), nil, good}
	swap(t, &blindCandidate, func(*big.Int) (*big.Int, error) {
		r := queue[0]
		queue = queue[1:]
		return r, nil
	})
	calls := recordExp(t)

	d := digestOf("isi dokumen PDF")
	sig, err := SignDigest(priv, d)
	must(t, err)
	if len(queue) != 0 {
		t.Fatalf("%d candidates left unused", len(queue))
	}
	m := new(big.Int).SetBytes(emsaPKCS1v15(d, priv.Size()))
	want := new(big.Int).Exp(good, big.NewInt(signExponent), n)
	want.Mul(want, m).Mod(want, n)
	if len(*calls) != 1 || (*calls)[0].base.Cmp(want) != 0 {
		t.Fatal("signing did not use the first valid candidate")
	}
	must(t, VerifyDigest(&priv.PublicKey, d, sig))
}

// No usable blinding factor means no signature, never an unblinded one.
func TestBlindingFailureStopsSigning(t *testing.T) {
	priv := testSignKey(t)
	d := digestOf("isi dokumen PDF")

	t.Run("random source fails", func(t *testing.T) {
		boom := errors.New("random source failed")
		swap(t, &blindCandidate, func(*big.Int) (*big.Int, error) { return nil, boom })
		calls := recordExp(t)
		sig, err := SignDigest(priv, d)
		wantErr(t, err, boom, "random source failure")
		if sig != nil || len(*calls) != 0 {
			t.Fatal("signed without a blinding factor")
		}
	})
	t.Run("no candidate is invertible", func(t *testing.T) {
		tries := 0
		swap(t, &blindCandidate, func(*big.Int) (*big.Int, error) { tries++; return new(big.Int).Set(priv.Primes[1]), nil })
		calls := recordExp(t)
		sig, err := SignDigest(priv, d)
		wantErr(t, err, errBlinding, "no invertible candidate")
		if sig != nil || len(*calls) != 0 || tries != blindAttempts {
			t.Fatalf("signature %v, %d exponent calls, %d tries", sig != nil, len(*calls), tries)
		}
	})
}

// A wrong result from the private-key arithmetic is caught before release.
func TestSignDigestCatchesFaults(t *testing.T) {
	priv := testSignKey(t)
	d := digestOf("isi dokumen PDF")
	faults := map[string]func(base, d, n *big.Int) *big.Int{
		"off by one": func(base, d, n *big.Int) *big.Int {
			s := new(big.Int).Exp(base, d, n)
			return s.Add(s, big.NewInt(1)).Mod(s, n)
		},
		"one bit flipped": func(base, d, n *big.Int) *big.Int {
			s := new(big.Int).Exp(base, d, n)
			return s.SetBit(s, 1000, s.Bit(1000)^1).Mod(s, n)
		},
		"wrong exponent": func(base, d, n *big.Int) *big.Int {
			return new(big.Int).Exp(base, new(big.Int).Add(d, big.NewInt(2)), n)
		},
		"unblinded input": func(_, d, n *big.Int) *big.Int {
			m := new(big.Int).SetBytes(emsaPKCS1v15(digestOf("isi dokumen PDF"), priv.Size()))
			return new(big.Int).Exp(m, d, n) // would be right without blinding; r⁻¹ then breaks it
		},
	}
	for name, f := range faults {
		t.Run(name, func(t *testing.T) {
			swap(t, &privateExp, f)
			sig, err := SignDigest(priv, d)
			wantErr(t, err, errSignFault, name)
			if sig != nil {
				t.Fatal("faulty signature released")
			}
		})
	}
}
