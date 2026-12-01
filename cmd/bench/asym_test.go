package main

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"

	"labpass/internal/lac"
)

func TestAsymSchemes(t *testing.T) {
	want := map[string]int{"RSA-2048": 379, "RSA-3072": 550, "RSA-4096": 720, "X25519": 144}
	for _, sc := range asymSchemes {
		pub, priv := sc.keygen()
		token := checkAsym(sc, pub, priv) // also cross-checks RSA-3072 against lac
		if len(token) != want[sc.name] || !strings.HasPrefix(token, sharePrefix) {
			t.Fatal(sc.name, len(token))
		}
		// Two tokens for the same key differ (fresh randomness each time).
		key, id := lac.NewShareKey(), hex.EncodeToString(lac.Random(16))
		if a, b := sc.encrypt(pub, key, id), sc.encrypt(pub, key, id); a == b || !bytes.Equal(sc.decrypt(priv, a), key) {
			t.Fatal(sc.name, "not randomised")
		}
	}
}
