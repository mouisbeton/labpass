package sharebench

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"

	"labpass/internal/lac"
)

func TestSchemes(t *testing.T) {
	want := map[string]int{"RSA-2048": 379, "RSA-3072": 550, "RSA-4096": 720, "X25519": 144}
	for _, sc := range Schemes {
		pub, priv, token, err := sc.Setup() // also cross-checks RSA-3072 against lac
		if err != nil {
			t.Fatal(err)
		}
		if len(token) != want[sc.Name] || !strings.HasPrefix(token, Prefix) {
			t.Fatal(sc.Name, len(token))
		}
		key, id := lac.NewShareKey(), hex.EncodeToString(lac.Random(16))
		a, err1 := sc.Encrypt(pub, key, id)
		b, err2 := sc.Encrypt(pub, key, id)
		got, err3 := sc.Decrypt(priv, a)
		if err1 != nil || err2 != nil || err3 != nil || a == b || !bytes.Equal(got, key) {
			t.Fatal(sc.Name, "not randomised or no round trip")
		}
		// The share id is bound to the token: the same body under another id must not open.
		_, body, _ := split(a)
		moved, _ := join(strings.Repeat("0", 32), body)
		if _, err := sc.Decrypt(priv, moved); err == nil {
			t.Fatal(sc.Name, "token opened under another share id")
		}
		for _, op := range Ops {
			if err := sc.Op(op, pub, priv, token)(); err != nil {
				t.Fatal(sc.Name, op, err)
			}
		}
	}
}
