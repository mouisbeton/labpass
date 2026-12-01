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
