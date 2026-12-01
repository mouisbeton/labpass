package main

import (
	"crypto/sha256"
	"database/sql"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"labpass/internal/lac"
	_ "modernc.org/sqlite"
)

//go:embed schema.sql
var baseSchema string

//go:embed metrics.sql
var metricsSchema string

type store struct {
	db    *sql.DB
	blobs string
}
type reader interface{ QueryRow(string, ...any) *sql.Row }
type identity struct {
	User string
	Key  []byte
}
type fileMeta struct {
	Filename string `json:"filename"`
	MIME     string `json:"mime_type"`
}

func id() string { return hex.EncodeToString(lac.Random(16)) }
func openStore(root string) (*store, error) {
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	blobs := filepath.Join(abs, "blobs")
	if err = os.MkdirAll(blobs, 0700); err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", filepath.ToSlash(filepath.Join(abs, "labaccess.db"))+"?_pragma=foreign_keys(1)&_pragma=busy_timeout(10000)&_txlock=immediate")
	if err != nil {
		return nil, err
	}
	s := &store{db, blobs}
	if _, err = db.Exec(baseSchema + metricsSchema); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}
func (s *store) transaction(fn func(*sql.Tx) error) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}

// Old databases contain absolute Python blob paths. Resolve only their basename
// against the active data root, including when a Windows backup moves to Unix.
func (s *store) path(stored string) (string, error) {
	name := filepath.Base(strings.ReplaceAll(stored, "\\", "/"))
	if !filepath.IsLocal(name) || name == "." || strings.ContainsAny(name, "/:\\") {
		return "", errors.New("lokasi blob tidak valid")
	}
	return filepath.Join(s.blobs, name), nil
}
func seal(kek, plain []byte, c lac.Context) (blob, wrapped []byte, err error) {
	secret := lac.Random(32)
	defer clear(secret)
	wrapped, err = lac.Wrap(kek, secret, c)
	if err != nil {
		return
	}
	blob, err = lac.Encrypt(plain, secret, c)
	return
}
func saveRecord(tx *sql.Tx, u identity, record string, data []byte) error {
	for _, name := range lac.AppCiphers {
		blob, key, err := seal(u.Key, data, lac.Context{User: u.User, Item: record, Cipher: name})
		if err != nil {
			return err
		}
		_, err = tx.Exec("INSERT OR REPLACE INTO records(user_id,record_id,cipher,blob,wrapped_secret) VALUES(?,?,?,?,?)", u.User, record, name, blob, key)
		if err != nil {
			return err
		}
	}
	return nil
}
func loadRecord(q reader, u identity, record, name string) ([]byte, error) {
	var blob, key []byte
	err := q.QueryRow("SELECT blob,wrapped_secret FROM records WHERE user_id=? AND record_id=? AND cipher=?", u.User, record, name).Scan(&blob, &key)
	if err != nil {
		return nil, err
	}
	c := lac.Context{User: u.User, Item: record, Cipher: name}
	secret, err := lac.Unwrap(u.Key, key, c)
	if err != nil {
		return nil, err
	}
	defer clear(secret)
	return lac.Decrypt(blob, secret, c)
}
func (s *store) saveFile(u identity, meta fileMeta, source string, data []byte) (string, error) {
	item := id()
	digest := sha256.Sum256(data)
	copyIDs := [len(lac.AppCiphers)]string{}
	for i := range copyIDs {
		copyIDs[i] = id()
	}
	// Reserve filenames durably before touching disk. A crash leaves either
	// committed copies or cleanup entries, including during a partial write.
	reserve := func(tx *sql.Tx) error {
		for _, name := range copyIDs {
			if _, err := tx.Exec("INSERT OR IGNORE INTO blob_deletions(path) VALUES(?)", name); err != nil {
				return err
			}
		}
		return nil
	}
	retry := errors.New("reservasi dibersihkan")
	write := func(tx *sql.Tx) error {
		for _, name := range copyIDs {
			res, err := tx.Exec("DELETE FROM blob_deletions WHERE path=?", name)
			if err != nil {
				return err
			}
			n, err := res.RowsAffected()
			if err != nil {
				return err
			}
			if n == 0 {
				return retry
			}
		}
		if _, err := tx.Exec("INSERT INTO items(id,user_id,filename_enc,mime_type_enc,sha256_orig) VALUES(?,?,X'',X'',?)", item, u.User, hex.EncodeToString(digest[:])); err != nil {
			return err
		}
		if _, err := tx.Exec("INSERT INTO item_metrics VALUES(?,?,?)", item, source, len(data)); err != nil {
			return err
		}
		desc, err := json.Marshal(meta)
		if err != nil {
			return err
		}
		if err = saveRecord(tx, u, item+"/meta", desc); err != nil {
			return err
		}
		for i, name := range lac.AppCiphers {
			c := lac.Context{User: u.User, Item: item, Cipher: name}
			secret := lac.Random(32)
			wrapped, err := lac.Wrap(u.Key, secret, c)
			if err != nil {
				return err
			}
			start := time.Now()
			blob, err := lac.Encrypt(data, secret, c)
			elapsed := time.Since(start)
			clear(secret)
			if err != nil {
				return err
			}
			copyID := copyIDs[i]
			path := filepath.Join(s.blobs, copyID)
			f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
			if err != nil {
				return err
			}
			_, err = f.Write(blob)
			if err == nil {
				err = f.Sync()
			}
			closeErr := f.Close()
			if err != nil {
				return err
			}
			if closeErr != nil {
				return closeErr
			}
			if _, err = tx.Exec("INSERT INTO copies(id,item_id,cipher,blob_path) VALUES(?,?,?,?)", copyID, item, name, copyID); err != nil {
				return err
			}
			if _, err = tx.Exec("INSERT INTO wrapped_keys VALUES(?,?,?)", item, name, wrapped); err != nil {
				return err
			}
			if _, err = tx.Exec("INSERT INTO copy_metrics VALUES(?,?,?)", copyID, len(blob), elapsed.Nanoseconds()); err != nil {
				return err
			}
		}
		return nil
	}
	for {
		if err := s.transaction(reserve); err != nil {
			return "", err
		}
		err := s.transaction(write)
		if err == retry {
			continue
		}
		if err != nil {
			return "", errors.Join(err, s.drain())
		}
		return item, nil
	}
}
func (s *store) remove(user, item string) error {
	err := s.transaction(func(tx *sql.Tx) error {
		query := "INSERT OR IGNORE INTO blob_deletions SELECT c.blob_path FROM copies c JOIN items i ON i.id=c.item_id WHERE i.user_id=?"
		if item == "" {
			if _, err := tx.Exec(query, user); err != nil {
				return err
			}
			_, err := tx.Exec("DELETE FROM users WHERE id=?", user)
			return err
		}
		if _, err := tx.Exec(query+" AND i.id=?", user, item); err != nil {
			return err
		}
		r, err := tx.Exec("DELETE FROM items WHERE user_id=? AND id=?", user, item)
		if err != nil {
			return err
		}
		count, err := r.RowsAffected()
		if err != nil {
			return err
		}
		if count == 0 {
			return sql.ErrNoRows
		}
		_, err = tx.Exec("DELETE FROM records WHERE user_id=? AND record_id=?", user, item+"/meta")
		return err
	})
	if err != nil {
		return err
	}
	return s.drain()
}
func listStrings(rows *sql.Rows, err error) ([]string, error) {
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var v string
		if err = rows.Scan(&v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}
func (s *store) drain() error {
	// The write lock prevents an uploader claiming a reservation after it
	// was selected for deletion but before its file is removed.
	return s.transaction(func(tx *sql.Tx) error {
		paths, err := listStrings(tx.Query("SELECT path FROM blob_deletions"))
		if err != nil {
			return err
		}
		for _, p := range paths {
			path, err := s.path(p)
			if err != nil {
				return err
			}
			if err = os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			if _, err = tx.Exec("DELETE FROM blob_deletions WHERE path=?", p); err != nil {
				return err
			}
		}
		return nil
	})
}
func (s *store) cleanup() error {
	users, err := listStrings(s.db.Query("SELECT id FROM users WHERE access_until < ?", time.Now().Format(time.DateOnly)))
	if err != nil {
		return err
	}
	for _, u := range users {
		if err = s.remove(u, ""); err != nil {
			return fmt.Errorf("cleanup: %w", err)
		}
	}
	if err = s.transaction(expireShares); err != nil {
		return err
	}
	return s.drain()
}
