package main

import (
	"crypto/hmac"
	"database/sql"
	"encoding/hex"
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

// Every consent text ever shown stays here, so the version stored with a consent can always be
// matched to the exact words the student agreed to (UU PDP: proof of consent).
<<<<<<< HEAD
const consentVersion = "v2"
=======
const consentVersion = "v4"
>>>>>>> 150a08b12ea3c915e1b862911f6e656a51de0285

var consentTexts = map[string]string{
	"v1": "I consent to the processing of the following data for registering access to the " +
		"Informatics Lab door system using facial recognition: name, NRP, phone number, email, " +
		"student ID scan, course registration (KRS), signed lab rules document, and facial video.\n" +
		"Facial video is biometric data (specific personal data) and is used only for " +
		"facial re-registration in the lab door system.\n" +
		"All data is stored in encrypted form and automatically deleted when my lab access period ends.\n" +
		"I may withdraw this consent at any time; all my data will be deleted.\n" +
		"If I do not wish to use biometric data, I may request access through a lab assistant.",
	"v2": "Untuk pendaftaran akses lab, portal menyimpan nama, NRP, telepon, email, KTM, KRS, " +
		"persetujuan tata tertib, serta foto atau video wajah dalam bentuk terenkripsi. Data wajah " +
		"digunakan untuk pendaftaran ulang pada sistem pintu lab. Data dihapus setelah masa akses " +
		"berakhir atau saat persetujuan ditarik. Untuk akses tanpa biometrik, hubungi asisten lab.",
<<<<<<< HEAD
=======
	"v3": "Untuk pendaftaran akses lab, portal menyimpan nama, NRP, telepon, email, KTM, KRS, " +
		"persetujuan tata tertib, serta foto atau video wajah dalam bentuk terenkripsi. Data wajah " +
		"digunakan untuk pendaftaran ulang pada sistem pintu lab. Pengguna terdaftar lain, " +
		"misalnya asisten lab atau rekan lab, dapat meminta berkas tertentu (kecuali data wajah) " +
		"dan/atau data profil Anda dengan menyebutkan tujuannya. Data hanya dibagikan jika Anda " +
		"menyetujui permintaan tersebut, dan Anda dapat membatalkan item yang tidak ingin dibagikan. " +
		"Izin berlaku 1, 7, atau 30 hari sesuai pilihan Anda dan dapat dicabut kapan saja, tetapi " +
		"data yang sudah dilihat atau disimpan penerima tidak dapat ditarik kembali. Anda dapat melihat siapa yang " +
		"membuka data Anda dan kapan. Untuk keperluan ini, portal membuat pasangan kunci enkripsi " +
		"untuk akun Anda. Seluruh data, termasuk izin berbagi, dihapus setelah masa akses lab berakhir " +
		"atau saat persetujuan ditarik. Untuk akses tanpa biometrik, hubungi asisten lab.",
	"v4": "Untuk pendaftaran akses lab, portal menyimpan nama, NRP, telepon, email, KTM, KRS, " +
		"persetujuan tata tertib, serta foto atau video wajah dalam bentuk terenkripsi. Data wajah " +
		"digunakan untuk pendaftaran ulang pada sistem pintu lab. Pengguna terdaftar lain, " +
		"misalnya asisten lab atau rekan lab, dapat meminta berkas tertentu (kecuali data wajah) " +
		"dan/atau data profil Anda dengan menyebutkan tujuannya. Data hanya dibagikan jika Anda " +
		"menyetujui permintaan tersebut, dan Anda dapat membatalkan item yang tidak ingin dibagikan. " +
		"Izin berlaku 1, 7, atau 30 hari sesuai pilihan Anda dan dapat dicabut kapan saja, tetapi " +
		"data yang sudah dilihat atau disimpan penerima tidak dapat ditarik kembali. Anda dapat " +
		"melihat siapa yang membuka data Anda dan kapan. Untuk keperluan ini, portal membuat " +
		"pasangan kunci enkripsi untuk akun Anda. Anda juga dapat menandatangani PDF milik Anda " +
		"secara digital. Saat Anda pertama kali menandatangani, setelah Anda konfirmasi, portal " +
		"membuat kunci tanda tangan terpisah yang disimpan terenkripsi, beserta sertifikat berisi " +
		"nama pengguna Anda. Nama pengguna, sertifikat, dan waktu penandatanganan tertanam di PDF " +
		"dan dapat dilihat oleh siapa pun yang menerima PDF tersebut. Tanda tangan ini adalah tanda " +
		"tangan elektronik tidak tersertifikasi: tanda tangan ini menunjukkan bahwa PDF " +
		"ditandatangani dengan kunci akun Anda dan tidak diubah sesudahnya, tetapi sertifikatnya " +
		"tidak diterbitkan oleh penyelenggara sertifikasi elektronik. Salinan bertanda tangan " +
		"disimpan sebagai berkas baru, dan berkas asli tetap ada. Seluruh data, termasuk izin " +
		"berbagi dan kunci tanda tangan, dihapus setelah masa akses lab berakhir atau saat " +
		"persetujuan ditarik, tetapi PDF bertanda tangan yang sudah Anda unduh atau bagikan tetap " +
		"ada di tangan penerimanya. Untuk akses tanpa biometrik, hubungi asisten lab.",
>>>>>>> 150a08b12ea3c915e1b862911f6e656a51de0285
}

// verify words its error for the login form; logged-in forms need their own message.
func reword(err error, message string) error {
	var p problem
	if errors.As(err, &p) {
		return problem{p.status, message}
	}
	return err
}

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
		// Collect every problem, so the student can fix them all at once.
		var problems []string
		if !usernameRE.MatchString(name) || nrpPart.MatchString(name) {
			problems = append(problems, "Nama pengguna harus 3–32 karakter (a–z, angka, titik, garis bawah, tanda hubung) dan bebas NRP.")
		}
		if !passwordOK(pass, r.PostForm.Get("password_confirm")) {
			problems = append(problems, "Kata sandi minimal 12 karakter dan konfirmasi harus cocok.")
		}
		if field(r, "consent") != "yes" || field(r, "age_confirmed") != "yes" {
			problems = append(problems, "Konfirmasi usia 18+ dan persetujuan diperlukan.")
		}
		if len(problems) > 0 {
			return bad(strings.Join(problems, "\n"))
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
			if err = ensureShareIdentity(tx, identity{user, key}); err != nil {
				return err
			}
			_, err = tx.Exec("INSERT INTO consents(user_id,version,agreed_at,age_confirmed) VALUES(?,?,?,1)", user, consentVersion, time.Now().UTC().Format(time.RFC3339))
			return err
		})
		if err != nil {
			return err
		}
		flash(w, r, "Akun berhasil dibuat. Silakan masuk.")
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
		var exists int
		err = s.db.QueryRow("SELECT 1 FROM user_keys WHERE user_id=?", current.User).Scan(&exists)
		if errors.Is(err, sql.ErrNoRows) {
			err = s.transaction(func(tx *sql.Tx) error { return ensureShareIdentity(tx, current) })
		}
		if err != nil {
			return err
		}
		s.start(w, r, current)
		return redirect(w, r, "/dashboard")
	case "logout":
		s.mu.Lock()
		s.expire(cookie(r, "labpass_sid"))
		s.mu.Unlock()
		flash(w, r, "Anda telah keluar.")
	case "withdraw-consent":
		verified, err := s.verify(u.User, pass)
		if err != nil {
			return reword(err, "Kata sandi salah. Tidak ada data yang dihapus.")
		}
		clear(verified.Key)
		if err = s.remove(u.User, ""); err != nil {
			return err
		}
		s.revoke(u.User)
		flash(w, r, "Persetujuan ditarik dan seluruh data Anda telah dihapus.")
	case "change-password":
		verified, err := s.verify(u.User, r.PostForm.Get("old_password"))
		if err != nil {
			return reword(err, "Kata sandi saat ini salah.")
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
		flash(w, r, "Kata sandi berhasil diganti.")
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
	if err := rewrapShareIdentity(tx, u, next); err != nil {
		return err
	}
	return rewrapSigningKey(tx, u, next)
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
		var panels []panel
		if len(raw) > 0 {
			for _, cipher := range lac.AppCiphers {
				var sample []byte
				var size int
				err := s.db.QueryRow("SELECT length(blob),substr(blob,1,64) FROM records WHERE user_id=? AND record_id='profile' AND cipher=?", u.User, cipher).Scan(&size, &sample)
				if errors.Is(err, sql.ErrNoRows) {
					continue
				}
				if err != nil {
					return err
				}
				panels = append(panels, panel{Name: cipher, Size: size, Sample: hex.EncodeToString(sample)})
			}
		}
		return s.render(w, r, "profile", page{"User": u.User, "Profile": data, "ProfilePlainSize": len(raw), "ProfilePanels": panels})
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
	if err = s.transaction(func(tx *sql.Tx) error {
		if _, err := tx.Exec("DELETE FROM share_items WHERE item_id='profile' AND share_id IN (SELECT id FROM share_requests WHERE owner_id=? AND status='approved')", u.User); err != nil {
			return err
		}
		return saveRecord(tx, u, "profile", raw)
	}); err != nil {
		return err
	}
	flash(w, r, "Data pribadi dienkripsi dan disimpan.")
	return redirect(w, r, "/dashboard")
}
