package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"embed"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"html/template"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"labpass/internal/lac"
)

//go:embed web/*
var web embed.FS

type session struct {
	identity
	created, seen time.Time
}
type server struct {
	*store
	tpl      *template.Template
	csrfKey  []byte
	mu       sync.Mutex
	sessions map[string]*session
	accounts [64]sync.RWMutex
}

func newServer(s *store) (*server, error) {
	t, err := template.ParseFS(web, "web/*.html")
	if err != nil {
		return nil, err
	}
	return &server{store: s, tpl: t, csrfKey: lac.Random(32), sessions: map[string]*session{}}, nil
}

type problem struct {
	status  int
	message string
}

func (p problem) Error() string { return p.message }
func bad(s string) error        { return problem{400, s} }

type page map[string]any

func cookie(r *http.Request, name string) string {
	c, err := r.Cookie(name)
	if err != nil {
		return ""
	}
	return c.Value
}
func setCookie(w http.ResponseWriter, r *http.Request, name, value string, age int) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: "/", HttpOnly: true, Secure: r.TLS != nil || os.Getenv("LABPASS_SECURE_COOKIES") == "1", SameSite: http.SameSiteLaxMode, MaxAge: age})
}
func (s *server) token(r *http.Request, nonce string) string {
	h := hmac.New(sha256.New, s.csrfKey)
	fmt.Fprintf(h, "%s/%s", cookie(r, "labpass_sid"), nonce)
	return hex.EncodeToString(h.Sum(nil))
}
func (s *server) render(w http.ResponseWriter, r *http.Request, view string, p page) error {
	if p == nil {
		p = page{}
	}
	nonce := cookie(r, "labpass_nonce")
	if len(nonce) != 32 {
		nonce = id()
		setCookie(w, r, "labpass_nonce", nonce, 0)
	}
	p["CSRF"] = s.token(r, nonce)
	p["View"] = view
	if view == "register" {
		p["ConsentText"] = consentTexts[consentVersion]
	}
	// forms.js follows redirects with fetch before it loads the page; leave the message for that load.
	if r.Header.Get("X-Requested-With") != "fetch" {
		if raw, err := base64.RawURLEncoding.DecodeString(cookie(r, "labpass_flash")); err == nil && len(raw) > 0 {
			p["Flash"] = string(raw)
			setCookie(w, r, "labpass_flash", "", -1)
		}
	}
	if status, ok := p["Status"].(int); ok {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(status)
	}
	return s.tpl.ExecuteTemplate(w, "layout", p)
}

// flash shows a one-time message on the next page, like Flask's flash(). It never holds
// filenames or other personal data, because cookies are not encrypted.
func flash(w http.ResponseWriter, r *http.Request, message string) {
	setCookie(w, r, "labpass_flash", base64.RawURLEncoding.EncodeToString([]byte(message)), 60)
}
func (s *server) csrf(r *http.Request, value string) error {
	nonce := cookie(r, "labpass_nonce")
	if len(nonce) != 32 || !hmac.Equal([]byte(s.token(r, nonce)), []byte(value)) {
		return problem{403, "Formulir kedaluwarsa. Muat ulang halaman."}
	}
	return nil
}
func (s *server) expire(sid string) {
	if sess := s.sessions[sid]; sess != nil {
		clear(sess.Key)
		delete(s.sessions, sid)
	}
}
func (s *server) revoke(user string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for sid, sess := range s.sessions {
		if sess.User == user {
			s.expire(sid)
		}
	}
}
func (s *server) start(w http.ResponseWriter, r *http.Request, u identity) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expire(cookie(r, "labpass_sid"))
	now := time.Now()
	for sid, v := range s.sessions {
		if now.Sub(v.seen) > 15*time.Minute || now.Sub(v.created) > 2*time.Hour {
			s.expire(sid)
		}
	}
	sid := hex.EncodeToString(lac.Random(32))
	s.sessions[sid] = &session{identity{u.User, append([]byte(nil), u.Key...)}, now, now}
	setCookie(w, r, "labpass_sid", sid, 0)
}
func (s *server) lookup(sid string) identity {
	s.mu.Lock()
	defer s.mu.Unlock()
	v := s.sessions[sid]
	if v == nil {
		return identity{}
	}
	if time.Since(v.seen) > 15*time.Minute || time.Since(v.created) > 2*time.Hour {
		s.expire(sid)
		return identity{}
	}
	v.seen = time.Now()
	return identity{v.User, append([]byte(nil), v.Key...)}
}
func (s *server) lock(user string) *sync.RWMutex {
	sum := sha256.Sum256([]byte(user))
	return &s.accounts[int(sum[0])%len(s.accounts)]
}

type handler func(http.ResponseWriter, *http.Request, identity) error

func (s *server) route(fn handler, private bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "same-origin")
		w.Header().Set("X-Frame-Options", "DENY")
		var u identity
		if private {
			sid := cookie(r, "labpass_sid")
			first := s.lookup(sid)
			clear(first.Key)
			if first.User != "" {
				lock := s.lock(first.User)
				if r.Method == "POST" {
					lock.Lock()
					defer lock.Unlock()
				} else {
					lock.RLock()
					defer lock.RUnlock()
				}
				u = s.lookup(sid)
				defer clear(u.Key)
			}
			if u.User == "" {
				flash(w, r, "Silakan masuk terlebih dahulu.")
				http.Redirect(w, r, "/login", 303)
				return
			}
			var exists int
			if err := s.db.QueryRow("SELECT 1 FROM users WHERE id=? AND access_until>=?", u.User, time.Now().Format(time.DateOnly)).Scan(&exists); err != nil {
				if errors.Is(err, sql.ErrNoRows) {
					s.revoke(u.User)
					flash(w, r, "Masa akses Anda sudah habis.")
					http.Redirect(w, r, "/login", 303)
				} else {
					http.Error(w, "Database tidak tersedia.", 500)
				}
				return
			}
		}
		if r.Method == "POST" && r.URL.Path != "/upload" && r.URL.Path != "/verify" {
			r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
			if err := r.ParseForm(); err != nil {
				http.Error(w, "Formulir tidak valid.", 400)
				return
			}
			if err := s.csrf(r, r.PostForm.Get("csrf_token")); err != nil {
				http.Error(w, err.Error(), 403)
				return
			}
		}
		if err := fn(w, r, u); err != nil {
			var p problem
			switch {
			case errors.As(err, &p) && accountForm(r.URL.Path):
				// Show the same form again with the error, keeping what the user typed (except passwords).
				_ = s.render(w, r, strings.TrimPrefix(r.URL.Path, "/"), page{"Error": p.message, "Status": p.status, "User": u.User, "Username": field(r, "username"), "Age": field(r, "age_confirmed") == "yes", "Consent": field(r, "consent") == "yes", "Profile": submittedProfile(r)})
			case errors.As(err, &p):
				// Status stays (for example 422 for a copy that fails verification); the page explains why.
				_ = s.render(w, r, "notice", page{"Error": p.message, "Status": p.status, "User": u.User})
			case errors.Is(err, sql.ErrNoRows), errors.Is(err, os.ErrNotExist):
				_ = s.render(w, r, "notice", page{"Error": "Berkas tidak ditemukan.", "Status": 404, "User": u.User})
			default:
				log.Printf("%s: %v", r.URL.Path, err)
				http.Error(w, "Permintaan gagal diproses.", 500)
			}
		}
	}
}
func (s *server) routes() http.Handler {
	m := http.NewServeMux()
	assets, _ := fs.Sub(web, "web")
	for _, name := range []string{"forms.js", "inspect.js", "portal.css", "dashboard.js", "analytics.js", "shares.js", "asym_cost.csv"} {
		m.Handle("GET /assets/"+name, http.StripPrefix("/assets/", http.FileServer(http.FS(assets))))
	}
	for _, path := range []string{"/register", "/login", "/profile", "/change-password", "/withdraw-consent"} {
		for _, method := range []string{"GET", "POST"} {
			m.HandleFunc(method+" "+path, s.route(s.account, path != "/register" && path != "/login"))
		}
	}
	for pattern, fn := range map[string]handler{
		"GET /{$}": s.dashboard, "GET /dashboard": s.dashboard, "POST /upload": s.upload,
		"GET /download/{id}/{cipher}": s.download, "GET /download/{id}/{cipher}/encrypted": s.download,
		"POST /delete/{id}": s.deleteItem, "POST /logout": s.account,
		"GET /shares": s.shareList, "GET /shares/new": s.shareNew, "POST /shares": s.shareCreate,
		"GET /shares/{id}": s.shareDetail, "POST /shares/import": s.shareImport,
		"POST /shares/{id}/approve":             s.shareDecision("approve"),
		"POST /shares/{id}/reject":              s.shareDecision("reject"),
		"POST /shares/{id}/revoke":              s.shareDecision("revoke"),
		"GET /shares/{id}/items/{item}":         s.shareView("preview"),
		"GET /shares/{id}/items/{item}/content": s.shareView("content"),
		"GET /shares/{id}/items/{item}/verify":  s.shareView("verify"),
		"POST /items/{id}/sign":                 s.signPDFItem, "GET /items/{id}/verify": s.verifyPDFItem,
		"GET /verify": s.verifyPDFUpload, "POST /verify": s.verifyPDFUpload,
		"GET /analytics": s.analytics, "GET /analytics/data": s.analyticsData, "GET /analytics/asym": s.asymStatus, "POST /analytics/asym": s.asymStart, "GET /inspect/{id}": s.inspect, "GET /inspect/{id}/{cipher}/raster.png": s.raster, "GET /profile/encrypted": s.profileBlob,
		"GET /keys": s.keys, "GET /keys/certificate.cer": s.certificate,
	} {
		m.HandleFunc(pattern, s.route(fn, true))
	}
	return m
}
func main() {
	cleanup := len(os.Args) > 1 && os.Args[1] == "cleanup"
	args := os.Args[1:]
	if cleanup {
		args = args[1:]
	}
	flags := flag.NewFlagSet("labpass", flag.ExitOnError)
	root := flags.String("data-dir", ".", "direktori labaccess.db dan blobs")
	addr := flags.String("addr", "127.0.0.1:5001", "alamat HTTP")
	flags.Parse(args)
	st, err := openStore(*root)
	if err != nil {
		log.Fatal(err)
	}
	defer st.db.Close()
	if cleanup {
		if err = st.cleanup(); err != nil {
			log.Fatal(err)
		}
		return
	}
	listener, err := net.Listen("tcp", *addr)
	if err != nil {
		log.Fatal(err)
	}
	if err = st.drain(); err != nil {
		log.Fatal(err)
	}
	srv, err := newServer(st)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("LabPass http://%s", listener.Addr())
	httpServer := &http.Server{Handler: srv.routes(), ReadHeaderTimeout: 10 * time.Second}
	log.Fatal(httpServer.Serve(listener))
}
func redirect(w http.ResponseWriter, r *http.Request, path string) error {
	http.Redirect(w, r, path, http.StatusSeeOther)
	return nil
}
func field(r *http.Request, name string) string { return strings.TrimSpace(r.PostForm.Get(name)) }
func accountForm(path string) bool {
	switch path {
	case "/login", "/register", "/profile", "/change-password", "/withdraw-consent":
		return true
	}
	return false
}
func submittedProfile(r *http.Request) map[string]string {
	return map[string]string{"name": field(r, "name"), "nrp": field(r, "nrp"), "phone": field(r, "phone"), "email": field(r, "email")}
}
