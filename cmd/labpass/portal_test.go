package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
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
