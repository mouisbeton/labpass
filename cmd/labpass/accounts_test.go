package main

import (
	"bytes"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"html/template"
	"net/url"
	"strings"
	"testing"
	"time"

	"labpass/internal/lac"
)

func TestRegisterUsesConsentV4(t *testing.T) {
	s := fixture(t)
	b := s.client(t)

	// (a) The register page shows the whole v4 text. The template escapes characters
	// such as ' and &, so the expected text is escaped the same way.
	page := b.get("/register", 200)
	if !bytes.Contains(page, []byte(template.HTMLEscapeString(consentTexts["v4"]))) {
		t.Fatal("the register page does not show the full v4 consent text")
	}
	// The text sits in the dialog that must be scrolled to its end before the box can be ticked.
	for _, part := range []string{`id="consent-dialog"`, `id="accept-consent"`, `id="consent-box"`} {
		if !bytes.Contains(page, []byte(part)) {
			t.Fatal("the register page is missing the consent reading step:", part)
		}
	}

	// (b) A new account is stored as agreeing to v4. Compared with "v4" on purpose:
	// changing the consent version is a legal decision, so this test must be updated
	// knowingly rather than follow consentVersion silently.
	b.post("/register", "/register", url.Values{"username": {"consent.student"}, "password": {oldPass}, "password_confirm": {oldPass}, "consent": {"yes"}, "age_confirmed": {"yes"}}, 303)
	var version string
	check(t, s.db.QueryRow("SELECT c.version FROM consents c JOIN users u ON u.id=c.user_id WHERE u.username=?", "consent.student").Scan(&version))
	if version != "v4" {
		t.Fatalf("new account agreed to %q, want v4", version)
	}

	// Proof of consent: the texts older accounts agreed to must stay available.
	for _, v := range []string{"v1", "v2", "v3"} {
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

func TestPendingLimitIsPerPair(t *testing.T) {
	s := fixture(t)
	requester := registerAndLogin(t, s, "pair.requester")
	other := registerAndLogin(t, s, "pair.owner")
	other.post("/profile", "/profile", url.Values{"name": {"Pemilik Lain"}, "nrp": {"1234567890"}, "phone": {"08123456789"}, "email": {"lain@example.com"}}, 303)
	for i := 0; i < 3; i++ {
		requestLegacyItem(t, s, requester)
	}
	var item string
	check(t, s.db.QueryRow("SELECT id FROM items").Scan(&item))
	requester.post("/shares/new?owner=legacy.student", "/shares", url.Values{"owner": {"legacy.student"}, "items": {item}, "purpose": {"Keempat"}}, 400)
	// Three waiting requests to one owner don't block a request to someone else.
	requester.post("/shares/new?owner=pair.owner", "/shares", url.Values{"owner": {"pair.owner"}, "items": {"profile"}, "purpose": {"Cek profil"}}, 303)
}

func TestOnlyOwnerDecides(t *testing.T) {
	s := fixture(t)
	requester := registerAndLogin(t, s, "decide.requester")
	stranger := registerAndLogin(t, s, "decide.stranger")
	owner := s.client(t)
	owner.login("legacy.student", oldPass, 303)
	share, item := requestLegacyItem(t, s, requester)
	detail := "/shares/" + share
	approve := url.Values{"items": {item}}
	for _, b := range []browser{requester, stranger} {
		b.post("/shares", detail+"/approve", approve, 404)
		b.post("/shares", detail+"/reject", url.Values{}, 404)
	}
	owner.post(detail, detail+"/approve", approve, 303)
	for _, b := range []browser{requester, stranger} {
		b.post("/shares", detail+"/revoke", url.Values{}, 404)
	}
	owner.post(detail, detail+"/revoke", url.Values{}, 303)
	var status string
	check(t, s.db.QueryRow("SELECT status FROM share_requests WHERE id=?", share).Scan(&status))
	if status != "revoked" {
		t.Fatal("the owner could not revoke:", status)
	}
}

func TestRejectedShareStaysClosed(t *testing.T) {
	s := fixture(t)
	requester := registerAndLogin(t, s, "reject.requester")
	owner := s.client(t)
	owner.login("legacy.student", oldPass, 303)
	share, item := requestLegacyItem(t, s, requester)
	detail := "/shares/" + share
	owner.post(detail, detail+"/reject", url.Values{}, 303)
	requester.get(detail+"/items/"+item, 404)
	requester.get(detail+"/items/"+item+"/content", 404)
	// A rejected request can't be approved afterwards.
	owner.post(detail, detail+"/approve", url.Values{"items": {item}}, 404)
	var keys int
	check(t, s.db.QueryRow("SELECT count(*) FROM share_keys WHERE share_id=?", share).Scan(&keys))
	if keys != 0 {
		t.Fatal("a rejected share has key copies")
	}
}

func TestPasswordChangeResealsPrivateKey(t *testing.T) {
	s := fixture(t)
	b := registerAndLogin(t, s, "reseal.student")
	id := userID(t, s, "reseal.student")
	var oldSalt, oldSealed, oldPublic []byte
	check(t, s.db.QueryRow("SELECT salt FROM users WHERE id=?", id).Scan(&oldSalt))
	check(t, s.db.QueryRow("SELECT private_sealed,public_key FROM user_keys WHERE user_id=?", id).Scan(&oldSealed, &oldPublic))

	const next = "kata-sandi-baru-uji"
	b.post("/change-password", "/change-password", url.Values{"old_password": {oldPass}, "new_password": {next}, "new_password_confirm": {next}}, 303)

	var sealed, public []byte
	check(t, s.db.QueryRow("SELECT private_sealed,public_key FROM user_keys WHERE user_id=?", id).Scan(&sealed, &public))
	if !bytes.Equal(public, oldPublic) {
		t.Fatal("the public key changed: tokens already sent would no longer open")
	}
	if bytes.Equal(sealed, oldSealed) {
		t.Fatal("the private key was not resealed")
	}
	// The old KEK is derived again from the old password and salt.
	_, oldKEK := lac.Derive(oldPass, oldSalt)
	defer clear(oldKEK)
	if _, err := lac.OpenPrivateKey(oldKEK, sealed, id, public); err == nil {
		t.Fatal("the old KEK still opens the private key")
	}
	u, err := s.verify(id, next)
	check(t, err)
	defer clear(u.Key)
	if _, err = lac.OpenPrivateKey(u.Key, sealed, id, public); err != nil {
		t.Fatal("the new KEK does not open the private key:", err)
	}
}

func TestWithdrawAndCleanupRemoveShares(t *testing.T) {
	for _, who := range []string{"requester", "owner", "cleanup"} {
		t.Run(who, func(t *testing.T) {
			s := fixture(t)
			owner, requester, share := importedShare(t, s, "gone."+who)
			ownerID, requesterID := userID(t, s, "legacy.student"), userID(t, s, "gone."+who)
			if left := shareRows(t, s, share); len(left) != 5 {
				t.Fatal("setup did not create every kind of share row:", left)
			}
			gone, stays := requesterID, ownerID
			switch who {
			case "requester":
				requester.post("/withdraw-consent", "/withdraw-consent", url.Values{"password": {oldPass}}, 303)
			case "owner":
				owner.post("/withdraw-consent", "/withdraw-consent", url.Values{"password": {oldPass}}, 303)
				gone, stays = ownerID, requesterID
			case "cleanup":
				_, err := s.db.Exec("UPDATE users SET access_until='2000-01-01' WHERE id=?", ownerID)
				check(t, err)
				check(t, s.cleanup())
				gone, stays = ownerID, requesterID
			}
			if left := shareRows(t, s, share); len(left) != 0 {
				t.Fatal("share rows left behind:", left)
			}
			if hasKeyPair(t, s, gone) {
				t.Fatal("the removed account's key pair is still stored")
			}
			if !hasKeyPair(t, s, stays) {
				t.Fatal("the other account lost its key pair")
			}
		})
	}
}

func TestSigningKeyCreatedOnce(t *testing.T) {
	s := fixture(t)
	registerAndLogin(t, s, "sign.student")
	registerAndLogin(t, s, "nosign.student")
	id := userID(t, s, "sign.student")
	u, err := s.verify(id, oldPass)
	check(t, err)
	defer clear(u.Key)

	// 1. No key exists until the user confirms on the signing screen.
	if _, err := loadSigningKey(s.db, u); !errors.Is(err, errNoSigningKey) {
		t.Fatal("a signing key exists before the user confirmed:", err)
	}

	// 2. The first confirmation makes exactly one key and certificate.
	first, err := s.createSigningKey(u)
	check(t, err)
	const stored = "SELECT public_key,private_sealed,cert_der,fingerprint FROM signing_keys WHERE user_id=?"
	var public, sealed, cert []byte
	var fingerprint string
	check(t, s.db.QueryRow(stored, id).Scan(&public, &sealed, &cert, &fingerprint))

	// 3. A second confirmation returns the stored key and changes nothing.
	second, err := s.createSigningKey(u)
	check(t, err)
	var n int
	check(t, s.db.QueryRow("SELECT count(*) FROM signing_keys WHERE user_id=?", id).Scan(&n))
	var public2, sealed2, cert2 []byte
	var fingerprint2 string
	check(t, s.db.QueryRow(stored, id).Scan(&public2, &sealed2, &cert2, &fingerprint2))
	if n != 1 || !bytes.Equal(public, public2) || !bytes.Equal(sealed, sealed2) || !bytes.Equal(cert, cert2) || fingerprint != fingerprint2 {
		t.Fatal("a second confirmation replaced or duplicated the signing key")
	}
	if !bytes.Equal(first.Certificate, second.Certificate) {
		t.Fatal("the two confirmations returned different certificates")
	}

	// 4. The stored key opens with the user's KEK and matches the stored public key.
	loaded, err := loadSigningKey(s.db, u)
	check(t, err)
	loadedPublic, err := x509.MarshalPKIXPublicKey(&loaded.Private.PublicKey)
	check(t, err)
	if !bytes.Equal(loadedPublic, public) {
		t.Fatal("the opened signing key does not match the stored public key")
	}

	// 5. The private key is never stored in the clear.
	privateDER, err := x509.MarshalPKCS8PrivateKey(loaded.Private)
	check(t, err)
	defer clear(privateDER)
	if bytes.Contains(sealed, privateDER) {
		t.Fatal("the signing private key is stored in the clear")
	}

	// 6. Key separation: the signing key is not the A2 encryption key.
	var encryptionPublic []byte
	check(t, s.db.QueryRow("SELECT public_key FROM user_keys WHERE user_id=?", id).Scan(&encryptionPublic))
	if bytes.Equal(encryptionPublic, public) {
		t.Fatal("the signing key reuses the encryption key")
	}

	// 7. The certificate: subject is the username, valid until the end of access_until,
	// for this key, self-signed, and the stored fingerprint is of the certificate.
	c, err := x509.ParseCertificate(cert)
	check(t, err)
	if c.Subject.CommonName != "sign.student" {
		t.Fatalf("certificate subject is %q, want sign.student", c.Subject.CommonName)
	}
	var until string
	check(t, s.db.QueryRow("SELECT access_until FROM users WHERE id=?", id).Scan(&until))
	if got := c.NotAfter.In(time.Local).Format(time.DateOnly); got != until {
		t.Fatalf("certificate ends on %s, want %s", got, until)
	}
	if certPublic, ok := c.PublicKey.(*rsa.PublicKey); !ok || !certPublic.Equal(&loaded.Private.PublicKey) {
		t.Fatal("the certificate is not for the signing key")
	}
	check(t, c.CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature))
	if fingerprint != lac.Fingerprint(cert) {
		t.Fatal("the stored fingerprint is not the certificate's")
	}

	// 8. A wrong KEK can't open the key.
	if _, err := loadSigningKey(s.db, identity{id, lac.Random(32)}); err == nil {
		t.Fatal("a wrong KEK opened the signing key")
	}

	// 9. Another user who never confirmed still has no key.
	other := userID(t, s, "nosign.student")
	otherIdentity, err := s.verify(other, oldPass)
	check(t, err)
	defer clear(otherIdentity.Key)
	if _, err := loadSigningKey(s.db, otherIdentity); !errors.Is(err, errNoSigningKey) {
		t.Fatal("a user who never confirmed has a signing key:", err)
	}
}

func TestPasswordChangeKeepsSigning(t *testing.T) {
	s := fixture(t)
	b := registerAndLogin(t, s, "resign.student")
	id := userID(t, s, "resign.student")
	u, err := s.verify(id, oldPass)
	check(t, err)
	_, err = s.createSigningKey(u)
	clear(u.Key)
	check(t, err)

	const stored = "SELECT public_key,private_sealed,cert_der,fingerprint FROM signing_keys WHERE user_id=?"
	var oldSalt, oldPublic, oldSealed, oldCert []byte
	var oldFingerprint string
	check(t, s.db.QueryRow("SELECT salt FROM users WHERE id=?", id).Scan(&oldSalt))
	check(t, s.db.QueryRow(stored, id).Scan(&oldPublic, &oldSealed, &oldCert, &oldFingerprint))

	const next = "kata-sandi-tanda-tangan-baru"
	b.post("/change-password", "/change-password", url.Values{"old_password": {oldPass}, "new_password": {next}, "new_password_confirm": {next}}, 303)

	// 1. Only the seal changes: the key, its certificate and fingerprint stay, so PDFs
	// signed before the change and a .cer already trusted in a reader still match.
	var public, sealed, cert []byte
	var fingerprint string
	check(t, s.db.QueryRow(stored, id).Scan(&public, &sealed, &cert, &fingerprint))
	if !bytes.Equal(public, oldPublic) || !bytes.Equal(cert, oldCert) || fingerprint != oldFingerprint {
		t.Fatal("a password change replaced the signing key or its certificate")
	}
	if bytes.Equal(sealed, oldSealed) {
		t.Fatal("the signing key was not resealed")
	}

	// 2. The old KEK no longer opens it.
	_, oldKEK := lac.Derive(oldPass, oldSalt)
	defer clear(oldKEK)
	if _, err := loadSigningKey(s.db, identity{id, oldKEK}); err == nil {
		t.Fatal("the old KEK still opens the signing key")
	}

	// 3. The new KEK opens it, and it still signs: a signature made now verifies
	// against the public key in the certificate made before the change.
	nu, err := s.verify(id, next)
	check(t, err)
	defer clear(nu.Key)
	loaded, err := loadSigningKey(s.db, nu)
	check(t, err)
	digest := sha256.Sum256([]byte("tata tertib lab"))
	sig, err := lac.SignDigest(loaded.Private, digest[:])
	check(t, err)
	c, err := x509.ParseCertificate(oldCert)
	check(t, err)
	certPublic, ok := c.PublicKey.(*rsa.PublicKey)
	if !ok {
		t.Fatal("the certificate does not hold an RSA key")
	}
	check(t, lac.VerifyDigest(certPublic, digest[:], sig))
}

func TestWithdrawAndCleanupRemoveSigningKey(t *testing.T) {
	signingRows := func(t *testing.T, s *site, user string) int {
		t.Helper()
		var n int
		check(t, s.db.QueryRow("SELECT count(*) FROM signing_keys WHERE user_id=?", user).Scan(&n))
		return n
	}
	for _, how := range []string{"withdraw", "cleanup"} {
		t.Run(how, func(t *testing.T) {
			s := fixture(t)
			b := registerAndLogin(t, s, "gone.signer")
			registerAndLogin(t, s, "kept.signer")
			gone, kept := userID(t, s, "gone.signer"), userID(t, s, "kept.signer")

			// Both users have a signing key before anything is removed.
			for _, user := range []string{gone, kept} {
				u, err := s.verify(user, oldPass)
				check(t, err)
				_, err = s.createSigningKey(u)
				clear(u.Key)
				check(t, err)
				if signingRows(t, s, user) != 1 {
					t.Fatal("setup did not store a signing key")
				}
			}

			switch how {
			case "withdraw":
				b.post("/withdraw-consent", "/withdraw-consent", url.Values{"password": {oldPass}}, 303)
			case "cleanup":
				_, err := s.db.Exec("UPDATE users SET access_until='2000-01-01' WHERE id=?", gone)
				check(t, err)
				check(t, s.cleanup())
			}

			if signingRows(t, s, gone) != 0 {
				t.Fatal("the removed account's signing key is still stored")
			}
			if signingRows(t, s, kept) != 1 {
				t.Fatal("another account lost its signing key")
			}
		})
	}
}

// Helper Functions

func registerAndLogin(t *testing.T, s *site, name string) browser {
	t.Helper()
	b := s.client(t)
	b.post("/register", "/register", url.Values{"username": {name}, "password": {oldPass}, "password_confirm": {oldPass}, "consent": {"yes"}, "age_confirmed": {"yes"}}, 303)
	b.login(name, oldPass, 303)
	return b
}

func userID(t *testing.T, s *site, name string) string {
	t.Helper()
	var user string
	check(t, s.db.QueryRow("SELECT id FROM users WHERE username=?", name).Scan(&user))
	return user
}

func hasKeyPair(t *testing.T, s *site, user string) bool {
	t.Helper()
	var n int
	check(t, s.db.QueryRow("SELECT count(*) FROM user_keys WHERE user_id=?", user).Scan(&n))
	return n > 0
}

// requestLegacyItem makes requester ask legacy.student for the fixture's stored file.
func requestLegacyItem(t *testing.T, s *site, requester browser) (share, item string) {
	t.Helper()
	check(t, s.db.QueryRow("SELECT id FROM items").Scan(&item))
	requester.post("/shares/new?owner=legacy.student", "/shares", url.Values{"owner": {"legacy.student"}, "items": {item}, "purpose": {"Validasi KTM"}}, 303)
	check(t, s.db.QueryRow("SELECT id FROM share_requests ORDER BY rowid DESC LIMIT 1").Scan(&share))
	return share, item
}

// importedShare builds a share with every kind of row: request, items, grants,
// both key copies and events.
func importedShare(t *testing.T, s *site, requesterName string) (owner, requester browser, share string) {
	t.Helper()
	requester = registerAndLogin(t, s, requesterName)
	owner = s.client(t)
	owner.login("legacy.student", oldPass, 303)
	share, item := requestLegacyItem(t, s, requester)
	detail := "/shares/" + share
	owner.post(detail, detail+"/approve", url.Values{"items": {item}}, 303)
	var token string
	check(t, s.db.QueryRow("SELECT token FROM share_requests WHERE id=?", share).Scan(&token))
	requester.post("/shares", "/shares/import", url.Values{"token": {token}}, 303)
	return owner, requester, share
}

// shareRows counts what is left of one share in every sharing table.
func shareRows(t *testing.T, s *site, share string) map[string]int {
	t.Helper()
	left := map[string]int{}
	for _, table := range []string{"share_requests", "share_items", "share_keys", "share_grants", "share_events"} {
		column := "share_id"
		if table == "share_requests" {
			column = "id"
		}
		var n int
		check(t, s.db.QueryRow("SELECT count(*) FROM "+table+" WHERE "+column+"=?", share).Scan(&n))
		if n > 0 {
			left[table] = n
		}
	}
	return left
}

func TestKeysPage(t *testing.T) {
	s := fixture(t)
	b := registerAndLogin(t, s, "keys.student")
	other := registerAndLogin(t, s, "keys.other")
	id := userID(t, s, "keys.student")
	var encryption string
	check(t, s.db.QueryRow("SELECT fingerprint FROM user_keys WHERE user_id=?", id).Scan(&encryption))

	// 1. Before the first signing: the encryption fingerprint is shown, and there is
	// no signing key and no certificate to download.
	page := b.get("/keys", 200)
	if !bytes.Contains(page, []byte(encryption)) {
		t.Fatal("the page does not show the encryption key fingerprint")
	}
	if !bytes.Contains(page, []byte("Belum ada")) {
		t.Fatal("the page does not say that there is no signing key yet")
	}
	b.get("/keys/certificate.cer", 404)

	// 2. After the key is made, the page shows the certificate fingerprint as well.
	u, err := s.verify(id, oldPass)
	check(t, err)
	_, err = s.createSigningKey(u)
	clear(u.Key)
	check(t, err)
	var cert []byte
	var fingerprint string
	check(t, s.db.QueryRow("SELECT cert_der,fingerprint FROM signing_keys WHERE user_id=?", id).Scan(&cert, &fingerprint))
	page = b.get("/keys", 200)
	if !bytes.Contains(page, []byte(encryption)) || !bytes.Contains(page, []byte(fingerprint)) {
		t.Fatal("the page does not show both fingerprints")
	}

	// 3. The download is exactly the stored certificate, as a .cer file.
	res, err := b.client.Get(b.base + "/keys/certificate.cer")
	body := b.read(res, err, 200)
	if !bytes.Equal(body, cert) {
		t.Fatal("the downloaded certificate differs from the stored one")
	}
	if got := res.Header.Get("Content-Type"); got != "application/pkix-cert" {
		t.Fatalf("certificate served as %q", got)
	}
	if got := res.Header.Get("Content-Disposition"); !strings.Contains(got, "labpass-keys.student.cer") {
		t.Fatalf("unexpected download name: %q", got)
	}

	// 4. Each user only ever sees their own keys.
	other.get("/keys/certificate.cer", 404)
	if bytes.Contains(other.get("/keys", 200), []byte(fingerprint)) {
		t.Fatal("another user sees this user's certificate fingerprint")
	}
}
