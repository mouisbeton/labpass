package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"labpass/internal/lac"
)

const oldPass = "kata-sandi-fixture"

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

type site struct {
	*server
	url string
}

func fixture(t *testing.T) *site {
	t.Helper()
	root := t.TempDir()
	z, err := zip.OpenReader("testdata/python-portal.zip")
	check(t, err)
	defer z.Close()
	for _, entry := range z.File {
		p := filepath.Join(root, filepath.FromSlash(entry.Name))
		check(t, os.MkdirAll(filepath.Dir(p), 0700))
		f, err := entry.Open()
		check(t, err)
		data, err := io.ReadAll(f)
		check(t, err)
		check(t, f.Close())
		check(t, os.WriteFile(p, data, 0600))
	}
	st, err := openStore(root)
	check(t, err)
	t.Cleanup(func() { st.db.Close() })
	app, err := newServer(st)
	check(t, err)
	ts := httptest.NewServer(app.routes())
	t.Cleanup(ts.Close)
	return &site{app, ts.URL}
}

type browser struct {
	base   string
	client *http.Client
	t      *testing.T
}

func (s *site) client(t *testing.T) browser {
	jar, err := cookiejar.New(nil)
	check(t, err)
	return browser{s.url, &http.Client{Jar: jar, CheckRedirect: func(r *http.Request, via []*http.Request) error { return http.ErrUseLastResponse }}, t}
}
func (b browser) read(res *http.Response, err error, want int) []byte {
	b.t.Helper()
	check(b.t, err)
	defer res.Body.Close()
	data, err := io.ReadAll(res.Body)
	check(b.t, err)
	if res.StatusCode != want {
		b.t.Fatalf("%s: got %d want %d: %.140s", res.Request.URL.Path, res.StatusCode, want, data)
	}
	return data
}
func (b browser) get(path string, status int) []byte {
	b.t.Helper()
	res, err := b.client.Get(b.base + path)
	return b.read(res, err, status)
}

var tokenRE = regexp.MustCompile(`name="csrf_token" value="([0-9a-f]+)"`)

func (b browser) post(screen, path string, values url.Values, status int) {
	b.t.Helper()
	token := tokenRE.FindSubmatch(b.get(screen, 200))
	if len(token) != 2 {
		b.t.Fatal("missing CSRF token:", screen)
	}
	values.Set("csrf_token", string(token[1]))
	res, err := b.client.PostForm(b.base+path, values)
	b.read(res, err, status)
}
func (b browser) login(name, password string, status int) {
	b.t.Helper()
	b.post("/login", "/login", url.Values{"username": {name}, "password": {password}}, status)
}

func uploadForVerification(b browser, pdf []byte, goodCSRF bool, status int) []byte {
	b.t.Helper()
	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	if goodCSRF {
		token := tokenRE.FindSubmatch(b.get("/verify", 200))
		if len(token) != 2 {
			b.t.Fatal("missing verification CSRF token")
		}
		check(b.t, form.WriteField("csrf_token", string(token[1])))
	}
	part, err := form.CreateFormFile("file", "fixture.pdf")
	check(b.t, err)
	_, err = part.Write(pdf)
	check(b.t, err)
	check(b.t, form.Close())
	res, err := b.client.Post(b.base+"/verify", form.FormDataContentType(), &body)
	return b.read(res, err, status)
}

func TestPDFRoutes(t *testing.T) {
	s := fixture(t)
	owner, other := s.client(t), s.client(t)
	owner.login("legacy.student", oldPass, 303)
	other.post("/register", "/register", url.Values{
		"username": {"pdf.requester"}, "password": {oldPass}, "password_confirm": {oldPass},
		"consent": {"yes"}, "age_confirmed": {"yes"},
	}, 303)
	other.login("pdf.requester", oldPass, 303)
	identityFor := func(username string) identity {
		var user string
		check(t, s.db.QueryRow("SELECT id FROM users WHERE username=?", username).Scan(&user))
		u, err := s.verify(user, oldPass)
		check(t, err)
		t.Cleanup(func() { clear(u.Key) })
		return u
	}
	ownerIdentity := identityFor("legacy.student")
	otherIdentity := identityFor("pdf.requester")
	pdf := fixturePDF(t, true)
	item, err := s.saveFile(ownerIdentity, fileMeta{"tata-tertib.PDF", pdfMIME}, "upload", pdf)
	check(t, err)
	textItem, err := s.saveFile(ownerIdentity, fileMeta{"teks.txt", "text/plain"}, "upload", []byte("bukan PDF"))
	check(t, err)
	broken, err := s.saveFile(ownerIdentity, fileMeta{"rusak.pdf", pdfMIME}, "upload", []byte("%PDF-1.7\nrusak"))
	check(t, err)
	countItems := func() int {
		var n int
		check(t, s.db.QueryRow("SELECT count(*) FROM items").Scan(&n))
		return n
	}
	count := countItems()
	dashboard := owner.get("/dashboard", 200)
	if bytes.Contains(dashboard, []byte("/items/"+textItem+"/sign")) || !bytes.Contains(dashboard, []byte("/items/"+item+"/sign")) {
		t.Fatal("unexpected dashboard signing actions")
	}
	sign := "/items/" + item + "/sign"
	other.post("/dashboard", sign, url.Values{}, 404)
	other.get("/items/"+item+"/verify", 404)
	owner.post("/dashboard", "/items/"+textItem+"/sign", url.Values{}, 400)
	owner.post("/dashboard", "/items/"+broken+"/sign", url.Values{}, 422)
	owner.post("/dashboard", sign, url.Values{}, 200)
	if _, has, err := signingKeyInfo(s.db, ownerIdentity.User); err != nil || has || countItems() != count {
		t.Fatalf("signing mutated storage before confirmation: has key %v, err %v", has, err)
	}
	token := tokenRE.FindSubmatch(owner.get("/dashboard", 200))
	if len(token) != 2 {
		t.Fatal("missing dashboard CSRF token")
	}
	res, err := owner.client.PostForm(s.url+sign, url.Values{"csrf_token": {string(token[1])}, "confirm_signing_key": {"yes"}})
	owner.read(res, err, 303)
	location := res.Header.Get("Location")
	signed, ok := strings.CutPrefix(location, "/inspect/")
	if !ok || signed == item || countItems() != count+1 {
		t.Fatalf("wrong signed item redirect: %q", location)
	}
	if !bytes.Contains(owner.get(location, 200), []byte("tata-tertib.signed.pdf")) {
		t.Fatal("signed item preview does not show the expected filename")
	}
	signedBytes := owner.get("/download/"+signed+"/aes-gcm", 200)
	if !bytes.Equal(pdf, owner.get("/download/"+item+"/aes-gcm", 200)) || !bytes.HasPrefix(signedBytes, pdf) {
		t.Fatal("original PDF bytes changed")
	}
	for _, tc := range []struct {
		body []byte
		want string
	}{
		{owner.get("/items/"+signed+"/verify", 200), "Cocok dengan sertifikat pemilik di LabPass"},
		{uploadForVerification(owner, signedBytes, true, 200), "Seluruh file"},
		{uploadForVerification(owner, pdf, true, 200), "Belum ditandatangani"},
		{uploadForVerification(owner, append(bytes.Clone(signedBytes), []byte("\n% tambahan\n")...), true, 200), "Dokumen berubah setelah ditandatangani"},
	} {
		if !bytes.Contains(tc.body, []byte(tc.want)) {
			t.Fatalf("verification page missing %q", tc.want)
		}
	}
	uploadForVerification(owner, signedBytes, false, 403)
	if countItems() != count+1 {
		t.Fatal("verification upload persisted an item")
	}
	// Pin the sharing owner's certificate, even when they uploaded a PDF
	// cryptographically signed by a different account.
	_, err = s.createSigningKey(otherIdentity)
	check(t, err)
	foreign, err := s.saveFile(otherIdentity, fileMeta{"ditandatangani-pengguna-lain.pdf", pdfMIME}, "upload", signedBytes)
	check(t, err)
	owner.post("/shares/new?owner=pdf.requester", "/shares", url.Values{
		"owner": {"pdf.requester"}, "purpose": {"Periksa tanda tangan"}, "items": {foreign},
	}, 303)
	var share string
	check(t, s.db.QueryRow("SELECT id FROM share_requests WHERE requester_id=? AND owner_id=?", ownerIdentity.User, otherIdentity.User).Scan(&share))
	detail := "/shares/" + share
	view := detail + "/items/" + foreign
	other.post(detail, detail+"/approve", url.Values{"items": {foreign}}, 303)
	owner.get(view+"/verify", 404)
	var shareToken string
	check(t, s.db.QueryRow("SELECT token FROM share_requests WHERE id=?", share).Scan(&shareToken))
	owner.post("/shares", "/shares/import", url.Values{"token": {shareToken}}, 303)
	if !bytes.Contains(owner.get(view, 200), []byte(view+"/verify")) ||
		!bytes.Contains(owner.get(view+"/verify", 200), []byte("Penanda tangan tidak cocok")) {
		t.Fatal("shared viewer did not flag a mismatched certificate")
	}
	other.post(detail, detail+"/revoke", url.Values{}, 303)
	owner.get(view+"/verify", 404)
}

func TestPythonMigrationAndDownloads(t *testing.T) {
	s := fixture(t)
	owner := s.client(t)
	other := s.client(t)
	var item, user string
	check(t, s.db.QueryRow("SELECT id,user_id FROM items").Scan(&item, &user))
	owner.get("/download/"+item+"/aes-gcm/encrypted", 303)
	owner.login("legacy.student", oldPass, 303)
	if !strings.Contains(string(owner.get("/profile", 200)), "Mahasiswa Fixture") {
		t.Fatal("profile unreadable")
	}
	other.post("/register", "/register", url.Values{"username": {"other.student"}, "password": {oldPass}, "password_confirm": {oldPass}, "consent": {"yes"}, "age_confirmed": {"yes"}}, 303)
	other.login("other.student", oldPass, 303)
	other.get("/inspect/"+item, 404)
	other.get("/profile/encrypted?cipher=aes-gcm", 404)
	inspection := string(owner.get("/inspect/"+item, 200))
	for _, cipher := range lac.AppCiphers {
		var expected []byte
		check(t, s.db.QueryRow("SELECT blob FROM records WHERE user_id=? AND record_id='profile' AND cipher=?", user, cipher).Scan(&expected))
		if !bytes.Equal(expected, owner.get("/profile/encrypted?cipher="+cipher, 200)) {
			t.Fatal("profile export differs from SQLite")
		}
		blob := owner.get("/download/"+item+"/"+cipher+"/encrypted", 200)
		h := sha256.Sum256(blob)
		start := 29
		if cipher == "des-cbc" {
			start += 8
		}
		stop := 29 + int(binary.BigEndian.Uint32(blob[25:29]))
		if !strings.Contains(inspection, hex.EncodeToString(h[:])) || !strings.Contains(inspection, hex.EncodeToString(blob[start:min(start+64, stop)])) {
			t.Fatal("incorrect comparison", cipher)
		}
	}
	next := "kata-sandi-pengganti"
	for round := 0; round < 2; round++ {
		for _, cipher := range lac.AppCiphers {
			route := "/download/" + item + "/" + cipher
			res, err := owner.client.Get(s.url + route)
			check(t, err)
			if !strings.Contains(res.Header.Get("Content-Disposition"), "legacy.txt") || res.Header.Get("Content-Type") != "text/plain" {
				t.Fatal("lost metadata")
			}
			if string(owner.read(res, err, 200)) != "LabPass Python fixture\n" {
				t.Fatal("lost plaintext")
			}
			var stored string
			check(t, s.db.QueryRow("SELECT blob_path FROM copies WHERE item_id=? AND cipher=?", item, cipher).Scan(&stored))
			path, err := s.path(stored)
			check(t, err)
			ciphertext, err := os.ReadFile(path)
			check(t, err)
			if !bytes.Equal(owner.get(route+"/encrypted", 200), ciphertext) {
				t.Fatal("export differs from disk")
			}
			other.get(route, 404)
			other.get(route+"/encrypted", 404)
		}
		if round == 0 {
			owner.post("/change-password", "/change-password", url.Values{"old_password": {oldPass}, "new_password": {next}, "new_password_confirm": {next}}, 303)
			s.client(t).login("legacy.student", oldPass, 401)
			owner.login("legacy.student", next, 303)
		}
	}
	if !strings.Contains(string(owner.get("/profile", 200)), "Mahasiswa Fixture") {
		t.Fatal("profile lost after rotation")
	}
	a, err := s.activity(user)
	check(t, err)
	if a.Files != 1 || a.Measured != 0 || a.Sources["unknown"] != 1 {
		t.Fatal(a)
	}
	var otherData struct{ Activity activity }
	check(t, json.Unmarshal(other.get("/analytics/data", 200), &otherData))
	if otherData.Activity.Files != 0 {
		t.Fatal("cross-account analytics")
	}
	// Compatibility with records written before metadata encryption was introduced.
	_, err = s.db.Exec("DELETE FROM records WHERE record_id=?", item+"/meta")
	check(t, err)
	_, err = s.db.Exec("UPDATE items SET filename_enc=?,mime_type_enc=? WHERE id=?", []byte("older.txt"), []byte("text/plain"), item)
	check(t, err)
	res, err := owner.client.Get(s.url + "/download/" + item + "/rc4")
	check(t, err)
	if !strings.Contains(res.Header.Get("Content-Disposition"), "older.txt") {
		t.Fatal("legacy columns")
	}
	owner.read(res, err, 200)
	var name string
	check(t, s.db.QueryRow("SELECT blob_path FROM copies WHERE cipher='rc4'").Scan(&name))
	path, err := s.path(name)
	check(t, err)
	data, err := os.ReadFile(path)
	check(t, err)
	data[len(data)-1] ^= 1
	check(t, os.WriteFile(path, data, 0600))
	owner.get("/download/"+item+"/rc4", 422)
	owner.get("/inspect/"+item, 422)
}
func TestMetricsRetentionAndSession(t *testing.T) {
	for _, method := range []string{"delete", "withdraw", "expire"} {
		t.Run(method, func(t *testing.T) {
			s := fixture(t)
			b := s.client(t)
			b.login("legacy.student", oldPass, 303)
			var user string
			check(t, s.db.QueryRow("SELECT id FROM users").Scan(&user))
			u, err := s.verify(user, oldPass)
			check(t, err)
			plain := []byte("fresh contents")
			item, err := s.saveFile(u, fileMeta{"test.txt", "text/plain"}, "upload", plain)
			check(t, err)
			a, err := s.activity(user)
			check(t, err)
			if a.Files != 2 || a.Measured != 1 || a.OriginalBytes != int64(len(plain)) || a.EncryptedBytes <= 3*a.OriginalBytes || len(a.Ciphers) != 3 {
				t.Fatal(a)
			}
			switch method {
			case "delete":
				b.post("/dashboard", "/delete/"+item, url.Values{}, 303)
			case "withdraw":
				b.post("/withdraw-consent", "/withdraw-consent", url.Values{"password": {oldPass}}, 303)
				b.get("/dashboard", 303)
			case "expire":
				_, err = s.db.Exec("UPDATE users SET access_until='2000-01-01'")
				check(t, err)
				check(t, s.cleanup())
				b.get("/dashboard", 303)
			}
			for _, table := range []string{"copy_metrics", "item_metrics", "blob_deletions"} {
				var n int
				check(t, s.db.QueryRow("SELECT COUNT(*) FROM "+table).Scan(&n))
				if n != 0 {
					t.Fatal(table, n)
				}
			}
			files, err := os.ReadDir(s.blobs)
			check(t, err)
			if method == "delete" {
				if len(files) != 3 {
					t.Fatal("legacy files affected")
				}
			} else {
				if len(files) != 0 {
					t.Fatal("undeleted blobs")
				}
				for _, table := range []string{"users", "records", "items", "copies", "wrapped_keys", "consents"} {
					var n int
					check(t, s.db.QueryRow("SELECT COUNT(*) FROM "+table).Scan(&n))
					if n != 0 {
						t.Fatal(table, n)
					}
				}
			}
		})
	}
}
func TestCSRFSessionAndAnalytics(t *testing.T) {
	s := fixture(t)
	b := s.client(t)
	res, err := b.client.PostForm(s.url+"/login", url.Values{})
	b.read(res, err, 403)
	b.login("legacy.student", oldPass, 303)
	b.get("/analytics/data", 200)
	s.mu.Lock()
	for _, v := range s.sessions {
		v.seen = time.Now().Add(-16 * time.Minute)
	}
	s.mu.Unlock()
	b.get("/analytics", 303)
}

func TestFailedUploadAndCleanupRecovery(t *testing.T) {
	s := fixture(t)
	var user string
	check(t, s.db.QueryRow("SELECT id FROM users").Scan(&user))
	u, err := s.verify(user, oldPass)
	check(t, err)
	// Fail after writing the second blob to exercise both SQLite and disk rollback.
	_, err = s.db.Exec("CREATE TRIGGER fail_copy BEFORE INSERT ON copies WHEN NEW.cipher='des-cbc' BEGIN SELECT RAISE(ABORT,'simulated'); END")
	check(t, err)
	if _, err = s.saveFile(u, fileMeta{"failed.txt", "text/plain"}, "upload", []byte("test")); err == nil {
		t.Fatal("expected rollback")
	}
	a, err := s.activity(user)
	check(t, err)
	if a.Files != 1 || a.Measured != 0 {
		t.Fatal(a)
	}
	files, err := os.ReadDir(s.blobs)
	check(t, err)
	if len(files) != 3 {
		t.Fatal("failed upload left a blob behind")
	}
	// Restore an intent left by an interrupted process and replay cleanup twice.
	path := filepath.Join(s.blobs, "abandoned")
	check(t, os.WriteFile(path, []byte("partial ciphertext"), 0600))
	_, err = s.db.Exec("INSERT INTO blob_deletions VALUES('abandoned')")
	check(t, err)
	check(t, s.drain())
	check(t, s.drain())
	if _, err = os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("pending file still exists", err)
	}
}

func TestShareApprovalImportAndRevocation(t *testing.T) {
	s := fixture(t)
	owner, requester, stranger := s.client(t), s.client(t), s.client(t)
	owner.login("legacy.student", oldPass, 303)
	for name, b := range map[string]browser{"share.requester": requester, "share.stranger": stranger} {
		b.post("/register", "/register", url.Values{"username": {name}, "password": {oldPass}, "password_confirm": {oldPass}, "consent": {"yes"}, "age_confirmed": {"yes"}}, 303)
		b.login(name, oldPass, 303)
	}
	var ownerID, item string
	check(t, s.db.QueryRow("SELECT user_id,id FROM items").Scan(&ownerID, &item))
	ownerIdentity, err := s.verify(ownerID, oldPass)
	check(t, err)
	excluded, err := s.saveFile(ownerIdentity, fileMeta{Filename: "excluded.txt", MIME: "text/plain"}, "upload", []byte("excluded"))
	check(t, err)
	capture, err := s.saveFile(ownerIdentity, fileMeta{Filename: "face.jpg", MIME: "image/jpeg"}, "photo", []byte("capture fixture"))
	clear(ownerIdentity.Key)
	check(t, err)
	picker := "/shares/new?owner=legacy.student"
	requester.get("/shares/new?owner=missing.user", 404)
	if page := requester.get(picker, 200); !bytes.Contains(page, []byte(item)) || bytes.Contains(page, []byte("legacy.txt")) || bytes.Contains(page, []byte(capture)) {
		t.Fatal("request catalogue exposes a private name or omits the item")
	}
	requester.post(picker, "/shares", url.Values{"owner": {"legacy.student"}, "items": {capture}, "purpose": {"Data wajah"}}, 400)
	requester.post(picker, "/shares", url.Values{"owner": {"legacy.student"}, "purpose": {"Tanpa item"}}, 400)
	requester.post(picker, "/shares", url.Values{"owner": {"legacy.student"}, "items": {item}}, 400)
	requester.post("/shares/new", "/shares", url.Values{"owner": {"share.requester"}, "items": {"profile"}, "purpose": {"self"}}, 400)
	for i := 0; i < 3; i++ {
		requester.post(picker, "/shares", url.Values{"owner": {"legacy.student"}, "items": {item, excluded, "profile"}, "purpose": {"Validasi KTM"}}, 303)
	}
	requester.post(picker, "/shares", url.Values{"owner": {"legacy.student"}, "items": {item}, "purpose": {"Lebih dari tiga"}}, 400)
	var share string
	check(t, s.db.QueryRow("SELECT id FROM share_requests LIMIT 1").Scan(&share))
	detail := "/shares/" + share
	content := detail + "/items/" + item + "/content"
	owner.get("/shares", 200)
	requester.get("/shares", 200)
	requester.get(content, 404)
	stranger.get(detail, 404)
	if !bytes.Contains(owner.get(detail, 200), []byte("excluded.txt")) {
		t.Fatal("owner review is missing the original filename")
	}
	approve := url.Values{"items": {item, "profile"}}
	requester.post("/shares", detail+"/approve", approve, 404)
	requester.post("/shares", detail+"/reject", url.Values{}, 404)
	owner.post(detail, detail+"/approve", url.Values{"items": {item}, "days": {"2"}}, 400)
	owner.post(detail, detail+"/approve", approve, 303)
	var token string
	var seconds int
	check(t, s.db.QueryRow("SELECT token,expires_at-decided_at FROM share_requests WHERE id=?", share).Scan(&token, &seconds))
	if seconds != 7*86400 {
		t.Fatal("default access duration must be seven days")
	}
	if !bytes.Contains(owner.get(detail, 200), []byte(token)) || bytes.Contains(requester.get(detail, 200), []byte(token)) {
		t.Fatal("token visibility must be restricted to the owner")
	}
	requester.get(content, 404)
	stranger.post("/shares", "/shares/import", url.Values{"token": {token}}, 400)
	mutated := "A"
	if token[30] == 'A' {
		mutated = "B"
	}
	requester.post("/shares", "/shares/import", url.Values{"token": {token[:30] + mutated + token[31:]}}, 400)
	requester.post("/shares", "/shares/import", url.Values{"token": {token}}, 303)
	requester.post("/shares", "/shares/import", url.Values{"token": {token}}, 303)
	if bytes.Contains(requester.get(detail, 200), []byte(excluded)) {
		t.Fatal("requester detail includes an unapproved item")
	}
	for _, suffix := range []string{"", "/content"} {
		requester.get(detail+"/items/"+excluded+suffix, 404)
		stranger.get(detail+"/items/"+item+suffix, 404)
	}
	requester.get(detail+"/items/"+item, 200)
	if data := requester.get(content, 200); !bytes.Equal(data, owner.get("/download/"+item+"/aes-gcm", 200)) {
		t.Fatal("shared bytes differ from original")
	}
	var requesterID string
	var sealed, public []byte
	check(t, s.db.QueryRow("SELECT user_id,private_sealed,public_key FROM user_keys JOIN users ON id=user_id WHERE username='share.requester'").Scan(&requesterID, &sealed, &public))
	requesterIdentity, err := s.verify(requesterID, oldPass)
	check(t, err)
	private, err := lac.OpenPrivateKey(requesterIdentity.Key, sealed, requesterID, public)
	clear(requesterIdentity.Key)
	check(t, err)
	privateDER, err := x509.MarshalPKCS8PrivateKey(private)
	check(t, err)
	defer clear(privateDER)
	_, shareKey, err := lac.DecryptShareKey(private, token)
	check(t, err)
	defer clear(shareKey)
	stored, err := os.ReadFile(filepath.Join(filepath.Dir(s.blobs), "labaccess.db"))
	check(t, err)
	for _, secret := range [][]byte{privateDER, shareKey, []byte("Mahasiswa Fixture")} {
		if bytes.Contains(stored, secret) {
			t.Fatal("SQLite contains plaintext sharing data")
		}
	}
	profile := detail + "/items/profile/content"
	if !bytes.Contains(requester.get(profile, 200), []byte("Mahasiswa Fixture")) {
		t.Fatal("shared profile unreadable")
	}
	const next = "kata-sandi-berbagi-baru"
	for _, b := range []browser{owner, requester} {
		b.post("/change-password", "/change-password", url.Values{"old_password": {oldPass}, "new_password": {next}, "new_password_confirm": {next}}, 303)
		requester.get(content, 200)
	}
	owner.post("/profile", "/profile", url.Values{"name": {"Nama Baru"}, "nrp": {"1234567890"}, "phone": {"08123456789"}, "email": {"student@example.com"}}, 303)
	requester.get(detail+"/items/profile", 404)
	requester.get(profile, 404)
	var imports int
	check(t, s.db.QueryRow("SELECT count(*) FROM share_events WHERE share_id=? AND action='imported'", share).Scan(&imports))
	if imports != 1 || !bytes.Contains(owner.get(detail, 200), []byte("viewed")) {
		t.Fatal("unexpected access log")
	}
	requester.post("/shares", detail+"/revoke", url.Values{}, 404)
	owner.post(detail, detail+"/revoke", url.Values{}, 303)
	requester.get(detail+"/items/"+item, 404)
	requester.get(content, 404)
	requester.post("/shares", "/shares/import", url.Values{"token": {token}}, 404)
	var remaining int
	check(t, s.db.QueryRow("SELECT count(*) FROM share_keys WHERE share_id=?", share).Scan(&remaining))
	if remaining != 0 {
		t.Fatal("revocation left wrapped keys")
	}

	pending, err := listStrings(s.db.Query("SELECT id FROM share_requests WHERE status='pending' ORDER BY id"))
	check(t, err)
	if len(pending) != 2 {
		t.Fatal("expected two pending requests")
	}
	owner.post("/shares/"+pending[0], "/shares/"+pending[0]+"/reject", url.Values{}, 303)
	if !bytes.Contains(requester.get("/shares/"+pending[0], 200), []byte("Ditolak")) {
		t.Fatal("requester did not see the rejection")
	}
	expiryDetail := "/shares/" + pending[1]
	owner.post(expiryDetail, expiryDetail+"/approve", url.Values{"items": {item}, "days": {"1"}}, 303)
	check(t, s.db.QueryRow("SELECT token FROM share_requests WHERE id=?", pending[1]).Scan(&token))
	requester.post("/shares", "/shares/import", url.Values{"token": {token}}, 303)
	requester.get(expiryDetail+"/items/"+item+"/content", 200)
	_, err = s.db.Exec("UPDATE share_requests SET expires_at=unixepoch() WHERE id=?", pending[1])
	check(t, err)
	requester.get(expiryDetail+"/items/"+item, 404)
	requester.get(expiryDetail+"/items/"+item+"/content", 404)
	check(t, s.cleanup())
	var status string
	check(t, s.db.QueryRow("SELECT status FROM share_requests WHERE id=?", pending[1]).Scan(&status))
	if status != "expired" {
		t.Fatal("cleanup did not expire the share")
	}
	owner.post("/withdraw-consent", "/withdraw-consent", url.Values{"password": {next}}, 303)
	check(t, s.db.QueryRow("SELECT count(*) FROM share_requests").Scan(&remaining))
	if remaining != 0 {
		t.Fatal("consent withdrawal left shares")
	}
}
