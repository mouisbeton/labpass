package main

import (
	"bytes"
	"html/template"
	"net/url"
	"testing"
)

func TestRegisterUsesConsentV3(t *testing.T) {
	s := fixture(t)
	b := s.client(t)

	// (a) The register page shows the whole v3 text. The template escapes characters
	// such as ' and &, so the expected text is escaped the same way.
	page := b.get("/register", 200)
	if !bytes.Contains(page, []byte(template.HTMLEscapeString(consentTexts["v3"]))) {
		t.Fatal("the register page does not show the full v3 consent text")
	}

	// (b) A new account is stored as agreeing to v3. Compared with "v3" on purpose:
	// changing the consent version is a legal decision, so this test must be updated
	// knowingly rather than follow consentVersion silently.
	b.post("/register", "/register", url.Values{"username": {"consent.student"}, "password": {oldPass}, "password_confirm": {oldPass}, "consent": {"yes"}, "age_confirmed": {"yes"}}, 303)
	var version string
	check(t, s.db.QueryRow("SELECT c.version FROM consents c JOIN users u ON u.id=c.user_id WHERE u.username=?", "consent.student").Scan(&version))
	if version != "v3" {
		t.Fatalf("new account agreed to %q, want v3", version)
	}

	// Proof of consent: the texts older accounts agreed to must stay available.
	for _, v := range []string{"v1", "v2"} {
		if consentTexts[v] == "" {
			t.Fatal("consent text missing:", v)
		}
	}
}

func TestLoginCreatesKeyPairOnce(t *testing.T) {
	s := fixture(t)
	const count = "SELECT count(*) FROM user_keys k JOIN users u ON u.id=k.user_id WHERE u.username=?"
	const stored = "SELECT k.public_key,k.private_sealed FROM user_keys k JOIN users u ON u.id=k.user_id WHERE u.username=?"
	var n int

	// 1. The Python-era account starts without a key pair, so a pass below proves
	// that login made it rather than the fixture.
	check(t, s.db.QueryRow(count, "legacy.student").Scan(&n))
	if n != 0 {
		t.Fatalf("legacy.student already has %d key pair rows before login", n)
	}

	// 2-3. The first login makes exactly one key pair.
	s.client(t).login("legacy.student", oldPass, 303)
	check(t, s.db.QueryRow(count, "legacy.student").Scan(&n))
	if n != 1 {
		t.Fatalf("first login left %d key pair rows, want 1", n)
	}
	var public, sealed []byte
	check(t, s.db.QueryRow(stored, "legacy.student").Scan(&public, &sealed))

	// 4-5. A second login, as from another device, leaves the row untouched. Sealing
	// uses a random nonce, so an identical private_sealed means it was never rewritten.
	s.client(t).login("legacy.student", oldPass, 303)
	check(t, s.db.QueryRow(count, "legacy.student").Scan(&n))
	var public2, sealed2 []byte
	check(t, s.db.QueryRow(stored, "legacy.student").Scan(&public2, &sealed2))
	if n != 1 || !bytes.Equal(public, public2) || !bytes.Equal(sealed, sealed2) {
		t.Fatal("the second login replaced or duplicated the key pair")
	}
}
