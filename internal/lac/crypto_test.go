package lac

import (
	"bytes"
	"testing"
)

func TestMultiChunkAuthentication(t *testing.T) {
	for _, name := range []string{"aes-gcm", "aes-cbc", "des-cbc", "rc4"} {
		t.Run(name, func(t *testing.T) {
			key := Random(32)
			c := Context{"user", "item", name}
			for _, size := range []int{0, Chunk, Chunk + 13} {
				data := bytes.Repeat([]byte{0x35}, size)
				blob, err := Encrypt(data, key, c)
				if err != nil {
					t.Fatal(err)
				}
				out, err := Decrypt(blob, key, c)
				if err != nil || !bytes.Equal(out, data) {
					t.Fatal(size, err)
				}
				for _, bad := range [][]byte{blob[:len(blob)-1], append(bytes.Clone(blob), 0)} {
					if _, err = Decrypt(bad, key, c); err == nil {
						t.Fatal("invalid length accepted")
					}
				}
				if _, err = Decrypt(blob, key, Context{"other", "item", name}); err == nil {
					t.Fatal("wrong owner")
				}
				blob[len(blob)-1] ^= 1
				if _, err = Decrypt(blob, key, c); err == nil {
					t.Fatal("tamper accepted")
				}
			}
		})
	}
}
