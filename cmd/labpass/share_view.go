package main

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"mime"
	"net/http"
	"os"
	"time"

	"labpass/internal/lac"
)

type shareLog struct{ Actor, Action, Item, At string }

func (s *server) shareDetail(w http.ResponseWriter, r *http.Request, u identity) error {
	share := r.PathValue("id")
	var v shareSummary
	var owner bool
	var token, ownerFingerprint, requesterFingerprint, expires string
	var imported bool
	err := s.db.QueryRow(shareSummaries+`,r.owner_id=?,CASE WHEN r.owner_id=? AND r.status='approved' AND r.expires_at>unixepoch() THEN COALESCE(r.token,'') ELSE '' END,
 COALESCE((SELECT fingerprint FROM user_keys WHERE user_id=r.owner_id),''),
 COALESCE((SELECT fingerprint FROM user_keys WHERE user_id=r.requester_id),''),
 EXISTS(SELECT 1 FROM share_keys WHERE share_id=r.id AND holder_id=r.requester_id),COALESCE(datetime(r.expires_at,'unixepoch'),'')`+shareSummaryFrom+` WHERE r.id=? AND (r.owner_id=? OR r.requester_id=?)`, u.User, u.User, share, u.User, u.User).Scan(&v.ID, &v.Owner, &v.Requester, &v.Status, &v.Purpose, &owner, &token, &ownerFingerprint, &requesterFingerprint, &imported, &expires)
	if err != nil {
		return err
	}
	p := page{"User": u.User, "Share": v, "IsOwner": owner, "Token": token, "OwnerFingerprint": ownerFingerprint, "RequesterFingerprint": requesterFingerprint, "Expires": expires, "CanView": !owner && imported && v.Status == "approved"}
	if owner || v.Status == "approved" || v.Status == "pending" {
		rows, err := s.db.Query(`SELECT si.item_id,COALESCE(date(i.created_at),'') FROM share_items si
 LEFT JOIN items i ON i.id=si.file_id WHERE si.share_id=? ORDER BY si.item_id`, share)
		if err != nil {
			return err
		}
		var items []shareItem
		for rows.Next() {
			var item shareItem
			if err = rows.Scan(&item.ID, &item.Date); err != nil {
				rows.Close()
				return err
			}
			item.Label = "Profil"
			if item.ID != "profile" {
				item.Label = "Berkas " + item.ID
			}
			items = append(items, item)
		}
		rows.Close()
		if err = rows.Err(); err != nil {
			return err
		}
		for i, item := range items {
			if !owner || item.ID == "profile" {
				continue
			}
			meta, err := metadata(s.db, u, item.ID, "aes-gcm")
			if err == nil {
				items[i].Label = meta.Filename
			} else if !errors.Is(err, sql.ErrNoRows) {
				return err
			}
		}
		p["Items"] = items
	}
	if owner {
		rows, err := s.db.Query("SELECT u.username,e.action,COALESCE(e.item_id,''),e.at FROM share_events e JOIN users u ON u.id=e.actor_id WHERE e.share_id=? ORDER BY e.id DESC", share)
		if err != nil {
			return err
		}
		defer rows.Close()
		var log []shareLog
		for rows.Next() {
			var entry shareLog
			if err = rows.Scan(&entry.Actor, &entry.Action, &entry.Item, &entry.At); err != nil {
				return err
			}
			log = append(log, entry)
		}
		if err = rows.Err(); err != nil {
			return err
		}
		p["Log"] = log
	}
	return s.render(w, r, "share-detail", p)
}

func openShareRecord(q reader, key []byte, owner, share, item, kind string) ([]byte, error) {
	ctx := sourceContext(owner, item, kind)
	var blob, grant []byte
	err := q.QueryRow(`SELECT r.blob,g.wrapped_secret FROM records r JOIN share_grants g ON g.share_id=? AND g.item_id=? AND g.kind=?
 WHERE r.user_id=? AND r.record_id=? AND r.cipher='aes-gcm'`, share, item, kind, owner, ctx.Item).Scan(&blob, &grant)
	if err != nil {
		return nil, err
	}
	return decryptShareBlob(blob, grant, key, ctx, grantContext(owner, share, item, kind))
}

func decryptShareBlob(blob, grant, key []byte, source, context lac.Context) ([]byte, error) {
	secret, err := lac.Unwrap(key, grant, context)
	if err != nil {
		return nil, problem{422, "Izin berbagi tidak valid."}
	}
	defer clear(secret)
	data, err := lac.Decrypt(blob, secret, source)
	if err != nil {
		return nil, problem{422, "Integritas data gagal diverifikasi."}
	}
	return data, nil
}

func sharedFileMetadata(q reader, key []byte, owner, share, item string) (fileMeta, error) {
	var meta fileMeta
	raw, err := openShareRecord(q, key, owner, share, item, "meta")
	if errors.Is(err, sql.ErrNoRows) {
		// Only use the legacy fields when no encrypted metadata record exists.
		err = q.QueryRow(`SELECT filename_enc,mime_type_enc FROM items WHERE id=? AND user_id=?
    AND NOT EXISTS(SELECT 1 FROM records WHERE user_id=? AND record_id=? AND cipher='aes-gcm')`, item, owner, owner, item+"/meta").Scan(&meta.Filename, &meta.MIME)
	} else if err == nil {
		defer clear(raw)
		err = json.Unmarshal(raw, &meta)
	}
	return meta, err
}

const sharedItemAccess = ` FROM share_requests r
 JOIN users o ON o.id=r.owner_id
 JOIN share_keys k ON k.share_id=r.id AND k.holder_id=r.requester_id
 JOIN share_grants g ON g.share_id=r.id AND g.item_id=? AND g.kind='data'
 WHERE r.id=? AND r.requester_id=? AND r.status='approved'
 AND r.expires_at>unixepoch() AND o.access_until>=?`

func (s *server) shareView(view string) handler {
	return func(w http.ResponseWriter, r *http.Request, u identity) error {
		share, item := r.PathValue("id"), r.PathValue("item")
		access := []any{item, share, u.User, time.Now().Format(time.DateOnly)}
		var owner string
		var wrapped, grant []byte
		err := s.db.QueryRow("SELECT r.owner_id,k.wrapped_key,g.wrapped_secret"+sharedItemAccess, access...).Scan(&owner, &wrapped, &grant)
		if err != nil {
			return err
		}
		key, err := lac.Unwrap(u.Key, wrapped, shareKeyContext(u.User, share))
		if err != nil {
			return problem{422, "Kunci berbagi tidak valid."}
		}
		defer clear(key)
		var meta fileMeta
		label := "Berkas " + item
		base := "/shares/" + share + "/items/" + item
		if item == "profile" {
			label, meta = "Profil", fileMeta{"profil.json", "application/json"}
		} else {
			meta, err = sharedFileMetadata(s.db, key, owner, share, item)
			if err != nil {
				return err
			}
		}
		if view == "preview" {
			p := page{"User": u.User, "Name": label, "URL": base + "/content", "ShareID": share}
			if pdfFileType(meta) {
				p["VerifyURL"] = base + "/verify"
			}
			return s.render(w, r, "share-view", p)
		}
		if view == "verify" && item == "profile" {
			return sql.ErrNoRows
		}
		var data []byte
		if item == "profile" {
			data, err = openShareRecord(s.db, key, owner, share, item, "data")
		} else {
			var path, hash string
			err = s.db.QueryRow("SELECT c.blob_path,i.sha256_orig FROM copies c JOIN items i ON i.id=c.item_id WHERE i.id=? AND i.user_id=? AND c.cipher='aes-gcm'", item, owner).Scan(&path, &hash)
			if err != nil {
				return err
			}
			path, err = s.path(path)
			if err != nil {
				return err
			}
			blob, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			data, err = decryptShareBlob(blob, grant, key, sourceContext(owner, item, "data"), grantContext(owner, share, item, "data"))
			if err != nil {
				return err
			}
			digest := sha256.Sum256(data)
			if hex.EncodeToString(digest[:]) != hash {
				clear(data)
				return problem{422, "SHA-256 berkas tidak cocok."}
			}
		}
		if err != nil {
			return err
		}
		defer clear(data)
		// Recheck permissions atomically with the event after verifying the content.
		access[3] = time.Now().Format(time.DateOnly)
		if r.Method == http.MethodGet {
			result, err := s.db.Exec("INSERT INTO share_events(share_id,actor_id,action,item_id) SELECT r.id,r.requester_id,'viewed',g.item_id"+sharedItemAccess, access...)
			if err != nil {
				return err
			}
			n, err := result.RowsAffected()
			if err != nil {
				return err
			}
			if n == 0 {
				return sql.ErrNoRows
			}
		} else {
			var active int
			if err := s.db.QueryRow("SELECT 1"+sharedItemAccess, access...).Scan(&active); err != nil {
				return err
			}
		}
		if view == "verify" {
			return s.renderPDFVerification(w, r, u, data, label, owner, base, base+"/content")
		}
		typ, params, err := mime.ParseMediaType(meta.MIME)
		if err != nil {
			typ = "application/octet-stream"
		}
		filename := "profil.json"
		if item != "profile" {
			filename = "berkas-" + item
			if extensions, _ := mime.ExtensionsByType(typ); len(extensions) > 0 {
				filename += extensions[0]
			}
		}
		w.Header().Set("Content-Type", mime.FormatMediaType(typ, params))
		w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": filename}))
		_, err = w.Write(data)
		return err
	}
}

func expireShares(tx *sql.Tx) error {
	ids, err := listStrings(tx.Query("SELECT id FROM share_requests WHERE status='approved' AND expires_at<=unixepoch()"))
	if err != nil {
		return err
	}
	for _, share := range ids {
		if err = clearShareAccess(tx, share); err != nil {
			return err
		}
		if _, err = tx.Exec("UPDATE share_requests SET status='expired',token=NULL WHERE id=?", share); err != nil {
			return err
		}
	}
	return nil
}
