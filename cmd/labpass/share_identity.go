package main

import (
	"database/sql"
	"errors"

	"labpass/internal/lac"
)

func shareKeyContext(holder, share string) lac.Context {
	return lac.Context{User: holder, Item: "share/" + share, Cipher: "aes-gcm"}
}

func ensureShareIdentity(tx *sql.Tx, u identity) error {
	var exists int
	err := tx.QueryRow("SELECT 1 FROM user_keys WHERE user_id=?", u.User).Scan(&exists)
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	public, sealed, err := lac.GenerateKeyPair(u.Key, u.User)
	if err != nil {
		return err
	}
	_, err = tx.Exec("INSERT INTO user_keys(user_id,public_key,private_sealed,fingerprint) VALUES(?,?,?,?)", u.User, public, sealed, lac.Fingerprint(public))
	return err
}

func rewrapShareIdentity(tx *sql.Tx, u identity, next []byte) error {
	var sealed, public []byte
	err := tx.QueryRow("SELECT private_sealed,public_key FROM user_keys WHERE user_id=?", u.User).Scan(&sealed, &public)
	if err == nil {
		key, err := lac.OpenPrivateKey(u.Key, sealed, u.User, public)
		if err != nil {
			return err
		}
		sealed, err = lac.ResealPrivateKey(next, key, u.User, public)
		if err != nil {
			return err
		}
		if _, err = tx.Exec("UPDATE user_keys SET private_sealed=? WHERE user_id=?", sealed, u.User); err != nil {
			return err
		}
	} else if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	shares, err := listStrings(tx.Query("SELECT share_id FROM share_keys WHERE holder_id=?", u.User))
	if err != nil {
		return err
	}
	for _, share := range shares {
		if err = tx.QueryRow("SELECT wrapped_key FROM share_keys WHERE share_id=? AND holder_id=?", share, u.User).Scan(&sealed); err != nil {
			return err
		}
		ctx := shareKeyContext(u.User, share)
		key, err := lac.Unwrap(u.Key, sealed, ctx)
		if err != nil {
			return err
		}
		wrapped, err := lac.Wrap(next, key, ctx)
		clear(key)
		if err != nil {
			return err
		}
		if _, err = tx.Exec("UPDATE share_keys SET wrapped_key=? WHERE share_id=? AND holder_id=?", wrapped, share, u.User); err != nil {
			return err
		}
	}
	return nil
}

