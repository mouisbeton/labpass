package main

import (
	"bytes"
	"crypto/rsa"
	"crypto/x509"
	"database/sql"
	"errors"
	"mime"
	"net/http"
	"time"

	"labpass/internal/lac"
)

// errNoSigningKey tells the signing route to send the user to the confirm screen first.
var errNoSigningKey = errors.New("belum ada kunci tanda tangan")

type signingIdentity struct {
	Private     *rsa.PrivateKey
	PublicDER   []byte
	Certificate []byte
	Fingerprint string
}

// loadSigningKey opens the user's signing key and certificate. It never makes a key:
// a key is made only after the user confirms, in createSigningKey.
func loadSigningKey(q reader, u identity) (signingIdentity, error) {
	var public, sealed, cert []byte
	var fingerprint string
	err := q.QueryRow("SELECT public_key,private_sealed,cert_der,fingerprint FROM signing_keys WHERE user_id=?", u.User).Scan(&public, &sealed, &cert, &fingerprint)
	if errors.Is(err, sql.ErrNoRows) {
		return signingIdentity{}, errNoSigningKey
	}
	if err != nil {
		return signingIdentity{}, err
	}
	priv, err := lac.OpenSigningKey(u.Key, sealed, u.User, public)
	if err != nil {
		return signingIdentity{}, err
	}
	return signingIdentity{priv, public, cert, fingerprint}, nil
}

// createSigningKey makes the user's signing key pair and self-signed certificate.
// The certificate is made once, with the key, so the .cer a user trusts in a PDF
// reader always matches the one embedded in every PDF they sign.
func (s *store) createSigningKey(u identity) (signingIdentity, error) {
	var username, until string
	var salt []byte
	if err := s.db.QueryRow("SELECT username,access_until,salt FROM users WHERE id=?", u.User).Scan(&username, &until, &salt); err != nil {
		return signingIdentity{}, err
	}
	day, err := time.ParseInLocation(time.DateOnly, until, time.Local)
	if err != nil {
		return signingIdentity{}, err
	}
	// access_until is a date; the certificate stays valid until the end of that day.
	now, notAfter := time.Now(), day.Add(24*time.Hour-time.Second)

	// The slow part, RSA-3072 generation, runs outside any transaction so it never
	// holds the database write lock.
	public, sealed, err := lac.GenerateSigningKeyPair(u.Key, u.User)
	if err != nil {
		return signingIdentity{}, err
	}
	priv, err := lac.OpenSigningKey(u.Key, sealed, u.User, public)
	if err != nil {
		return signingIdentity{}, err
	}
	cert, err := lac.SelfSignedCertificate(priv, username, now, notAfter)
	if err != nil {
		return signingIdentity{}, err
	}
	err = s.transaction(func(tx *sql.Tx) error {
		// A password change while the key was being made would leave it sealed under a
		// KEK that no longer exists. A new password always comes with a new salt.
		var current []byte
		if err := tx.QueryRow("SELECT salt FROM users WHERE id=?", u.User).Scan(&current); err != nil {
			return err
		}
		if !bytes.Equal(current, salt) {
			return problem{409, "Kata sandi berubah saat kunci dibuat. Silakan masuk lagi."}
		}
		// The fingerprint is of the certificate, the same SHA-256 that PDF readers show for it.
		_, err := tx.Exec("INSERT INTO signing_keys(user_id,public_key,private_sealed,cert_der,fingerprint) VALUES(?,?,?,?,?) ON CONFLICT(user_id) DO NOTHING",
			u.User, public, sealed, cert, lac.Fingerprint(cert))
		return err
	})
	if err != nil {
		return signingIdentity{}, err
	}
	// If two confirmations ran at once, the first one stored wins: return what is stored.
	return loadSigningKey(s.db, u)
}

// rewrapSigningKey moves the sealed signing key from the old KEK to the new one on a
// password change. The key pair and certificate stay as they are, so a certificate
// already trusted in a PDF reader and every PDF already signed remain valid.
func rewrapSigningKey(tx *sql.Tx, u identity, next []byte) error {
	var sealed, public []byte
	err := tx.QueryRow("SELECT private_sealed,public_key FROM signing_keys WHERE user_id=?", u.User).Scan(&sealed, &public)
	if errors.Is(err, sql.ErrNoRows) {
		// Most users change their password before ever signing: nothing to move.
		return nil
	}
	if err != nil {
		return err
	}
	priv, err := lac.OpenSigningKey(u.Key, sealed, u.User, public)
	if err != nil {
		return err
	}
	resealed, err := lac.ResealSigningKey(next, priv, u.User, public)
	if err != nil {
		return err
	}
	_, err = tx.Exec("UPDATE signing_keys SET private_sealed=? WHERE user_id=?", resealed, u.User)
	return err
}

// signingInfo is what the user may see about their own signing key. Nothing in it is
// secret: the certificate travels inside every PDF they sign.
type signingInfo struct {
	Username    string
	Fingerprint string
	CreatedAt   string
	Certificate []byte
}

// signingKeyInfo reads the user's signing certificate and fingerprint without opening
// the private key. has is false when the user has not made a signing key yet.
func signingKeyInfo(q reader, user string) (info signingInfo, has bool, err error) {
	err = q.QueryRow("SELECT u.username,k.fingerprint,k.created_at,k.cert_der FROM signing_keys k JOIN users u ON u.id=k.user_id WHERE k.user_id=?", user).
		Scan(&info.Username, &info.Fingerprint, &info.CreatedAt, &info.Certificate)
	if errors.Is(err, sql.ErrNoRows) {
		return signingInfo{}, false, nil
	}
	return info, err == nil, err
}

// keys shows the "Kunci saya" page: the fingerprint of the encryption key, which share
// partners compare, and the signing certificate's, which PDF readers show. It reads only
// public columns, so no private key is opened.
func (s *server) keys(w http.ResponseWriter, r *http.Request, u identity) error {
	var encryption string
	if err := s.db.QueryRow("SELECT fingerprint FROM user_keys WHERE user_id=?", u.User).Scan(&encryption); err != nil {
		return err
	}
	info, has, err := signingKeyInfo(s.db, u.User)
	if err != nil {
		return err
	}
	p := page{"User": u.User, "EncryptionFingerprint": encryption, "HasSigningKey": has}
	if has {
		c, err := x509.ParseCertificate(info.Certificate)
		if err != nil {
			return err
		}
		p["SigningFingerprint"] = info.Fingerprint
		p["SigningSince"] = info.CreatedAt
		p["SigningUntil"] = c.NotAfter.In(time.Local).Format(time.DateOnly)
	}
	return s.render(w, r, "keys", p)
}

// certificate downloads the user's signing certificate, to trust it in a PDF reader such
// as Adobe Reader. A user without a signing key gets 404.
func (s *server) certificate(w http.ResponseWriter, r *http.Request, u identity) error {
	info, has, err := signingKeyInfo(s.db, u.User)
	if err != nil {
		return err
	}
	if !has {
		return sql.ErrNoRows
	}
	w.Header().Set("Content-Type", "application/pkix-cert")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": "labpass-" + info.Username + ".cer"}))
	_, err = w.Write(info.Certificate)
	return err
}
