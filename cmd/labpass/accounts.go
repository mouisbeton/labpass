package main

import (
	"crypto/hmac"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"labpass/internal/lac"
)

var usernameRE = regexp.MustCompile("^[a-z0-9_.-]{3,32}$")
var nrpPart = regexp.MustCompile("[0-9]{10}")
var nrpRE = regexp.MustCompile("^[0-9]{10}$")

func semesterEnd(now time.Time) string {
	year, month := now.Year(), time.January
	if now.Month() >= 2 && now.Month() <= 7 {
		month = time.July
	} else if now.Month() >= 8 {
		year++
	}
	return time.Date(year, month, 31, 0, 0, 0, 0, now.Location()).Format(time.DateOnly)
}
func passwordOK(pass, confirm string) bool {
	return utf8.RuneCountInString(pass) >= 12 && pass == confirm
}
func (s *server) verify(user, pass string) (identity, error) {
	var salt, expected []byte
	var until string
	err := s.db.QueryRow("SELECT salt,login_key,access_until FROM users WHERE id=?", user).Scan(&salt, &expected, &until)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return identity{}, err
	}
	if err != nil {
		salt = make([]byte, 16)
	}
	login, key := lac.Derive(pass, salt)
	defer clear(login)
	if !hmac.Equal(login, expected) || until < time.Now().Format(time.DateOnly) {
		clear(key)
		return identity{}, problem{401, "Nama pengguna atau kata sandi salah, atau masa akses sudah habis."}
	}
	return identity{user, key}, nil
}
func (s *server) account(w http.ResponseWriter, r *http.Request, u identity) error {
	view := strings.TrimPrefix(r.URL.Path, "/")
	if view == "profile" {
		return s.profile(w, r, u)
	}
	if r.Method == "GET" {
		return s.render(w, r, view, page{"User": u.User})
	}
	name := strings.ToLower(field(r, "username"))
	pass := r.PostForm.Get("password")
	switch view {
	case "register":
		if !usernameRE.MatchString(name) || nrpPart.MatchString(name) {
			return bad("Nama pengguna harus 3–32 karakter (a–z, angka, titik, garis bawah, tanda hubung) dan bebas NRP.")
		}
		if !passwordOK(pass, r.PostForm.Get("password_confirm")) {
			return bad("Kata sandi minimal 12 karakter dan konfirmasi harus cocok.")
		}
		if field(r, "consent") != "yes" || field(r, "age_confirmed") != "yes" {
			return bad("Konfirmasi usia 18+ dan persetujuan diperlukan.")
		}
		salt := lac.Random(16)
		login, key := lac.Derive(pass, salt)
		defer clear(key)
		err := s.transaction(func(tx *sql.Tx) error {
			user := id()
			res, err := tx.Exec("INSERT INTO users(id,username,login_key,salt,access_until) VALUES(?,?,?,?,?) ON CONFLICT(username) DO NOTHING", user, name, login, salt, semesterEnd(time.Now()))
			if err != nil {
				return err
			}
			n, err := res.RowsAffected()
			if err != nil {
				return err
			}
			if n == 0 {
				return bad("Nama pengguna sudah digunakan.")
			}
			_, err = tx.Exec("INSERT INTO consents(user_id,version,agreed_at,age_confirmed) VALUES(?,'v2',?,1)", user, time.Now().UTC().Format(time.RFC3339))
			return err
		})
		if err != nil {
			return err
		}
		return redirect(w, r, "/login")
	case "login":
		var user string
		err := s.db.QueryRow("SELECT id FROM users WHERE username=?", name).Scan(&user)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		lock := s.lock(user)
		lock.RLock()
		defer lock.RUnlock()
		current, err := s.verify(user, pass)
		if err != nil {
			return err
		}
		defer clear(current.Key)
		s.start(w, r, current)
		return redirect(w, r, "/dashboard")
	case "logout":
		s.mu.Lock()
		s.expire(cookie(r, "labpass_sid"))
		s.mu.Unlock()
	case "withdraw-consent":
		verified, err := s.verify(u.User, pass)
		if err != nil {
			return err
		}
		clear(verified.Key)
		if err = s.remove(u.User, ""); err != nil {
			return err
		}
		s.revoke(u.User)
	case "change-password":
		verified, err := s.verify(u.User, r.PostForm.Get("old_password"))
		if err != nil {
			return err
		}
		defer clear(verified.Key)
		next := r.PostForm.Get("new_password")
		if !passwordOK(next, r.PostForm.Get("new_password_confirm")) {
			return bad("Kata sandi baru minimal 12 karakter dan konfirmasi harus cocok.")
		}
		salt := lac.Random(16)
		login, key := lac.Derive(next, salt)
		defer clear(key)
		err = s.transaction(func(tx *sql.Tx) error {
			if err := rewrap(tx, verified, key); err != nil {
				return err
			}
			_, err := tx.Exec("UPDATE users SET login_key=?,salt=? WHERE id=?", login, salt, u.User)
			return err
		})
		if err != nil {
			return err
		}
		s.revoke(u.User)
		s.start(w, r, identity{u.User, key})
		return redirect(w, r, "/dashboard")
	}
	setCookie(w, r, "labpass_sid", "", -1)
	return redirect(w, r, "/login")
}
func rewrap(tx *sql.Tx, u identity, next []byte) error {
	// Gather keys before updating the tables being scanned.
	rows, err := tx.Query("SELECT 'file',w.item_id,w.cipher,w.wrapped_secret FROM wrapped_keys w JOIN items i ON i.id=w.item_id WHERE i.user_id=? UNION ALL SELECT 'record',record_id,cipher,wrapped_secret FROM records WHERE user_id=?", u.User, u.User)
	if err != nil {
		return err
	}
	defer rows.Close()
	type entry struct {
		kind, item, name string
		wrapped          []byte
	}
	var entries []entry
	for rows.Next() {
		var v entry
		if err = rows.Scan(&v.kind, &v.item, &v.name, &v.wrapped); err != nil {
			return err
		}
		entries = append(entries, v)
	}
	if err = rows.Err(); err != nil {
		return err
	}
	for _, v := range entries {
		c := lac.Context{User: u.User, Item: v.item, Cipher: v.name}
		secret, err := lac.Unwrap(u.Key, v.wrapped, c)
		if err != nil {
			return err
		}
		key, err := lac.Wrap(next, secret, c)
		clear(secret)
		if err != nil {
			return err
		}
		if v.kind == "file" {
			_, err = tx.Exec("UPDATE wrapped_keys SET wrapped_secret=? WHERE item_id=? AND cipher=?", key, v.item, v.name)
		} else {
			_, err = tx.Exec("UPDATE records SET wrapped_secret=? WHERE user_id=? AND record_id=? AND cipher=?", key, u.User, v.item, v.name)
		}
		if err != nil {
			return err
		}
	}
	return nil
}
func (s *server) profile(w http.ResponseWriter, r *http.Request, u identity) error {
	data := map[string]string{}
	if r.Method == "GET" {
		raw, err := loadRecord(s.db, u, "profile", "aes-gcm")
		if err == nil {
			err = json.Unmarshal(raw, &data)
		}
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		return s.render(w, r, "profile", page{"User": u.User, "Profile": data})
	}
	for _, k := range []string{"name", "nrp", "phone", "email"} {
		v := field(r, k)
		if v == "" {
			return bad("Lengkapi seluruh data profil.")
		}
		data[k] = v
	}
	if !nrpRE.MatchString(data["nrp"]) {
		return bad("NRP harus terdiri dari 10 angka.")
	}
	raw, err := json.Marshal(data)
	if err != nil {
		return err
	}
	if err = s.transaction(func(tx *sql.Tx) error { return saveRecord(tx, u, "profile", raw) }); err != nil {
		return err
	}
	return redirect(w, r, "/dashboard")
}
