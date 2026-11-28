package lac

import (
	"bytes"
	"crypto/cipher"
	"crypto/rc4"
	"encoding/binary"
	"errors"
	"slices"
	"testing"
)

// Ported from the Python tests/test_items.py: the tamper tests the project plan requires
// (flipped byte, reordered chunks, deleted last chunk, blob swapped between students) for
// every cipher, plus the checks behind them.

var allCiphers = []string{"aes-gcm", "des-cbc", "rc4", "aes-cbc"}

type chunk struct{ header, body, tag []byte }

func tagSize(name string) int {
	if name == "aes-gcm" {
		return 16
	}
	return 32
}

// splitChunks cuts a LAC1 blob into its 20-byte prefix (magic + salt) and its chunks.
func splitChunks(blob []byte, name string) ([]byte, []chunk) {
	var chunks []chunk
	for offset := 20; offset < len(blob); {
		n := int(binary.BigEndian.Uint32(blob[offset+5 : offset+9]))
		body := offset + 9
		chunks = append(chunks, chunk{
			bytes.Clone(blob[offset:body]),
			bytes.Clone(blob[body : body+n]),
			bytes.Clone(blob[body+n : body+n+tagSize(name)]),
		})
		offset = body + n + tagSize(name)
	}
	return bytes.Clone(blob[:20]), chunks
}

func joinChunks(prefix []byte, chunks []chunk) []byte {
	out := bytes.Clone(prefix)
	for _, c := range chunks {
		out = append(append(append(out, c.header...), c.body...), c.tag...)
	}
	return out
}

func encrypt(t *testing.T, name string, plain []byte) ([]byte, []byte, Context) {
	t.Helper()
	secret, c := Random(32), Context{"student-1", "item-1", name}
	blob, err := Encrypt(plain, secret, c)
	if err != nil {
		t.Fatal(err)
	}
	return blob, secret, c
}

func mustFail(t *testing.T, blob, secret []byte, c Context) {
	t.Helper()
	if _, err := Decrypt(blob, secret, c); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("got %v, want ErrIntegrity", err)
	}
}

func TestItemRoundTrip(t *testing.T) {
	sizes := []int{0, 5, 8, Chunk, 2 * Chunk, Chunk + 1}
	for _, name := range allCiphers {
		for _, size := range sizes {
			plain := bytes.Repeat([]byte("x"), size)
			blob, secret, c := encrypt(t, name, plain)
			got, err := Decrypt(blob, secret, c)
			if err != nil || !bytes.Equal(got, plain) {
				t.Fatalf("%s, %d bytes: round trip failed: %v", name, size, err)
			}
		}
	}
}

func TestAppCiphersExcludeBenchmarkControl(t *testing.T) {
	if !slices.Equal(AppCiphers[:], []string{"aes-gcm", "des-cbc", "rc4"}) {
		t.Fatal("the app must store exactly AES-GCM, DES-CBC and RC4")
	}
	if _, err := Encrypt(nil, Random(32), Context{"u", "i", "aes-cbc"}); err != nil {
		t.Fatal("AES-CBC must stay available for the benchmark")
	}
}

func TestTamperedTagFails(t *testing.T) {
	for _, name := range []string{"aes-cbc", "des-cbc", "rc4"} {
		blob, secret, c := encrypt(t, name, []byte("private"))
		prefix, chunks := splitChunks(blob, name)
		chunks[0].tag[0] ^= 1
		mustFail(t, joinChunks(prefix, chunks), secret, c)
	}
}

func TestCBCVerifiesBeforeDecrypting(t *testing.T) {
	saved := blockFor
	defer func() { blockFor = saved }()
	for _, name := range []string{"des-cbc", "aes-cbc"} {
		blob, secret, c := encrypt(t, name, []byte("private"))
		prefix, chunks := splitChunks(blob, name)
		chunks[0].body[0] ^= 1 // inside the IV
		blockFor = func(string, []byte) (cipher.Block, error) {
			t.Fatalf("%s: CBC decryption started before the HMAC was verified", name)
			return nil, nil
		}
		mustFail(t, joinChunks(prefix, chunks), secret, c)
		blockFor = saved
	}
}

func TestWrongContextAndSecretFail(t *testing.T) {
	blob, secret, c := encrypt(t, "aes-gcm", []byte("private"))
	mustFail(t, blob, secret, Context{"student-2", "item-1", "aes-gcm"})
	mustFail(t, blob, Random(32), c)
}

func TestEachEncryptionUsesAFreshSalt(t *testing.T) {
	for _, name := range allCiphers {
		secret, c := Random(32), Context{"student-1", "item-1", name}
		first, _ := Encrypt([]byte("private"), secret, c)
		second, _ := Encrypt([]byte("private"), secret, c)
		p1, c1 := splitChunks(first, name)
		p2, c2 := splitChunks(second, name)
		if bytes.Equal(p1, p2) || bytes.Equal(c1[0].body, c2[0].body) {
			t.Fatalf("%s: re-encrypting with the same secret must give a new salt and ciphertext", name)
		}
		for _, blob := range [][]byte{first, second} {
			if got, err := Decrypt(blob, secret, c); err != nil || string(got) != "private" {
				t.Fatalf("%s: %v", name, err)
			}
		}
	}
}

func TestDifferentKeysPerChunk(t *testing.T) {
	for _, name := range allCiphers {
		blob, _, _ := encrypt(t, name, bytes.Repeat([]byte("a"), 2*Chunk))
		_, chunks := splitChunks(blob, name)
		if bytes.Equal(chunks[0].body, chunks[1].body) {
			t.Fatalf("%s: two identical chunks encrypted identically", name)
		}
	}
}

func TestRC4Drops3072BytesBeforeEncrypting(t *testing.T) {
	blob, secret, c := encrypt(t, "rc4", make([]byte, 100))
	prefix, chunks := splitChunks(blob, "rc4")
	x, err := newCodec(c, secret, prefix[4:20])
	if err != nil {
		t.Fatal(err)
	}
	key, _ := x.keys(0)
	s, _ := rc4.NewCipher(key)
	stream := make([]byte, 3072+100)
	s.XORKeyStream(stream, stream)
	if !bytes.Equal(chunks[0].body, stream[3072:]) {
		t.Fatal("RC4 must skip the first 3072 keystream bytes")
	}
}

func TestReorderedChunksFail(t *testing.T) {
	for _, name := range allCiphers {
		blob, secret, c := encrypt(t, name, bytes.Repeat([]byte("a"), 2*Chunk))
		prefix, chunks := splitChunks(blob, name)
		mustFail(t, joinChunks(prefix, []chunk{chunks[1], chunks[0]}), secret, c)
	}
}

func TestReorderedChunksWithRewrittenHeadersFail(t *testing.T) {
	for _, name := range allCiphers {
		blob, secret, c := encrypt(t, name, bytes.Repeat([]byte("a"), 2*Chunk))
		prefix, chunks := splitChunks(blob, name)
		chunks[0], chunks[1] = chunks[1], chunks[0]
		chunks[0].header = header(0, false, len(chunks[0].body))
		chunks[1].header = header(1, true, len(chunks[1].body))
		mustFail(t, joinChunks(prefix, chunks), secret, c)
	}
}

func TestFlippedBodyByteFails(t *testing.T) {
	for _, name := range allCiphers {
		blob, secret, c := encrypt(t, name, bytes.Repeat([]byte("a"), Chunk))
		prefix, chunks := splitChunks(blob, name)
		chunks[0].body[0] ^= 1
		mustFail(t, joinChunks(prefix, chunks), secret, c)
	}
}

func TestBlobCannotBeSwappedBetweenStudents(t *testing.T) {
	for _, name := range allCiphers {
		blob, _, _ := encrypt(t, name, []byte("private"))
		mustFail(t, blob, Random(32), Context{"student-2", "item-1", name})
	}
}

func TestDeletedFinalChunkFails(t *testing.T) {
	for _, name := range allCiphers {
		blob, secret, c := encrypt(t, name, bytes.Repeat([]byte("a"), Chunk+1))
		prefix, chunks := splitChunks(blob, name)
		mustFail(t, joinChunks(prefix, chunks[:len(chunks)-1]), secret, c)
	}
}

func TestDeletedFinalChunkWithMovedLastFlagFails(t *testing.T) {
	for _, name := range allCiphers {
		blob, secret, c := encrypt(t, name, append(bytes.Repeat([]byte("a"), 2*Chunk), 'b'))
		prefix, chunks := splitChunks(blob, name)
		chunks[1].header[4] = 1
		mustFail(t, joinChunks(prefix, chunks[:2]), secret, c)
	}
}

func TestNonFinalChunkMustHaveFullChunkLength(t *testing.T) {
	for _, name := range allCiphers {
		blob, secret, c := encrypt(t, name, bytes.Repeat([]byte("a"), Chunk+1))
		prefix, chunks := splitChunks(blob, name)
		chunks[0].body = chunks[0].body[:len(chunks[0].body)-8]
		binary.BigEndian.PutUint32(chunks[0].header[5:], uint32(len(chunks[0].body)))
		mustFail(t, joinChunks(prefix, chunks), secret, c)
	}
}

func TestEncryptRejectsBadInputs(t *testing.T) {
	if _, err := Encrypt([]byte("x"), Random(16), Context{"u", "i", "aes-gcm"}); err == nil {
		t.Fatal("16-byte secret accepted")
	}
	if _, err := Encrypt([]byte("x"), Random(32), Context{"u", "", "aes-gcm"}); err == nil {
		t.Fatal("empty context value accepted")
	}
	if _, err := Encrypt([]byte("x"), Random(32), Context{"u", "i", "3des"}); err == nil {
		t.Fatal("unknown cipher accepted")
	}
}
