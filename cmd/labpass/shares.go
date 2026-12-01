package main

import (
	"database/sql"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"labpass/internal/lac"
)

type shareItem struct{ ID, Label, Date string }
type shareGrant struct {
	Item, Kind string
	Wrapped    []byte
}
type shareSummary struct{ ID, Owner, Requester, Status, Purpose string }

const shareSummaries = `SELECT r.id,o.username,b.username,
 CASE WHEN r.status='approved' AND r.expires_at<=unixepoch() THEN 'expired' ELSE r.status END,r.purpose`
const shareSummaryFrom = ` FROM share_requests r JOIN users o ON o.id=r.owner_id JOIN users b ON b.id=r.requester_id`

// Camera captures collected for face enrollment are outside the sharing consent.
const shareableFile = `NOT EXISTS(SELECT 1 FROM item_metrics m WHERE m.item_id=i.id AND m.source IN ('photo','video'))`

func shareEvent(tx *sql.Tx, share, user, action string) error {
	_, err := tx.Exec("INSERT INTO share_events(share_id,actor_id,action) VALUES(?,?,?)", share, user, action)
	return err
}

func availableShareItems(q interface {
	Query(string, ...any) (*sql.Rows, error)
}, owner string) ([]shareItem, error) {
	rows, err := q.Query(`SELECT i.id,'Berkas '||i.id,COALESCE(date(i.created_at),'') FROM items i WHERE i.user_id=? AND `+shareableFile+`
 UNION ALL SELECT 'profile','Profil','' FROM records WHERE user_id=? AND record_id='profile' AND cipher='aes-gcm'
 ORDER BY 3 DESC,2`, owner, owner)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var items []shareItem
	for rows.Next() {
		var item shareItem
		if err = rows.Scan(&item.ID, &item.Label, &item.Date); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (s *server) shareNew(w http.ResponseWriter, r *http.Request, u identity) error {
	ownerName := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("owner")))
	var items []shareItem
	if ownerName != "" {
		var owner string
		if err := s.db.QueryRow("SELECT id FROM users WHERE username=? AND id<>? AND access_until>=?", ownerName, u.User, time.Now().Format(time.DateOnly)).Scan(&owner); errors.Is(err, sql.ErrNoRows) {
			return s.render(w, r, "share-new", page{"User": u.User, "Owner": ownerName, "Error": "Pemilik tidak ditemukan. Masukkan nama pengguna akun lain yang masih aktif.", "Status": 404})
		} else if err != nil {
			return err
		}
		var err error
		items, err = availableShareItems(s.db, owner)
		if err != nil {
			return err
		}
	}
	return s.render(w, r, "share-new", page{"User": u.User, "Owner": ownerName, "Items": items})
}

func (s *server) shareCreate(w http.ResponseWriter, r *http.Request, u identity) error {
	name, purpose := strings.ToLower(field(r, "owner")), field(r, "purpose")
	selected := r.PostForm["items"]
	if purpose == "" || len(purpose) > 1000 || len(selected) == 0 {
		return bad("Pilih item dan isi tujuan (maksimal 1000 byte).")
	}
	share := id()
	err := s.transaction(func(tx *sql.Tx) error {
		var owner string
		if err := tx.QueryRow("SELECT id FROM users WHERE username=? AND access_until>=?", name, time.Now().Format(time.DateOnly)).Scan(&owner); err != nil {
			return err
		}
		if owner == u.User {
			return bad("Pilih pemilik selain akun Anda.")
		}
		var pending int
		if err := tx.QueryRow("SELECT count(*) FROM share_requests WHERE requester_id=? AND owner_id=? AND status='pending'", u.User, owner).Scan(&pending); err != nil {
			return err
		}
		if pending >= 3 {
			return bad("Sudah ada tiga permintaan yang menunggu.")
		}
		items, err := availableShareItems(tx, owner)
		if err != nil {
			return err
		}
		if _, err = tx.Exec("INSERT INTO share_requests(id,requester_id,owner_id,purpose,status) VALUES(?,?,?,?,'pending')", share, u.User, owner, purpose); err != nil {
			return err
		}
		for _, item := range selected {
			if !slices.ContainsFunc(items, func(v shareItem) bool { return v.ID == item }) {
				return bad("Item tidak tersedia.")
			}
			if _, err = tx.Exec("INSERT OR IGNORE INTO share_items(share_id,item_id,file_id) VALUES(?,?,NULLIF(?,'profile'))", share, item, item); err != nil {
				return err
			}
		}
		return shareEvent(tx, share, u.User, "requested")
	})
	if err != nil {
		return err
	}
	return redirect(w, r, "/shares/"+share)
}

func (s *server) shareList(w http.ResponseWriter, r *http.Request, u identity) error {
	return s.renderShareList(w, r, u, nil)
}

func (s *server) renderShareList(w http.ResponseWriter, r *http.Request, u identity, issue *problem) error {
	rows, err := s.db.Query(shareSummaries+", r.owner_id=?"+shareSummaryFrom+" WHERE r.owner_id=? OR r.requester_id=? ORDER BY r.created_at DESC,r.id", u.User, u.User, u.User)
	if err != nil {
		return err
	}
	defer rows.Close()
	var incoming, outgoing []shareSummary
	for rows.Next() {
		var v shareSummary
		var owner bool
		if err = rows.Scan(&v.ID, &v.Owner, &v.Requester, &v.Status, &v.Purpose, &owner); err != nil {
			return err
		}
		if owner {
			incoming = append(incoming, v)
		} else {
			outgoing = append(outgoing, v)
		}
	}
	if err = rows.Err(); err != nil {
		return err
	}
	p := page{"User": u.User, "Incoming": incoming, "Outgoing": outgoing}
	if issue != nil {
		p["Error"], p["Status"] = issue.message, issue.status
	}
	return s.render(w, r, "share-list", p)
}

func grantContext(owner, share, item, kind string) lac.Context {
	if kind == "meta" {
		item += "/meta"
	}
	return lac.Context{User: owner, Item: "share/" + share + "/" + item, Cipher: "aes-gcm"}
}

func sourceContext(owner, item, kind string) lac.Context {
	if kind == "meta" {
		item += "/meta"
	}
	return lac.Context{User: owner, Item: item, Cipher: "aes-gcm"}
}

func approveShare(tx *sql.Tx, u identity, share, requester string, selected []string, days int) error {
	items, err := listStrings(tx.Query("SELECT item_id FROM share_items WHERE share_id=?", share))
	if err != nil {
		return err
	}
	for _, item := range selected {
		if !slices.Contains(items, item) {
			return bad("Pilihan harus berasal dari permintaan.")
		}
	}
	var public []byte
	if err = tx.QueryRow("SELECT k.public_key FROM user_keys k JOIN users u ON u.id=k.user_id WHERE k.user_id=? AND u.access_until>=?", requester, time.Now().Format(time.DateOnly)).Scan(&public); errors.Is(err, sql.ErrNoRows) {
		return bad("Pemohon perlu masuk ke LabPass terlebih dahulu.")
	} else if err != nil {
		return err
	}
	key := lac.NewShareKey()
	defer clear(key)
	token, err := lac.EncryptShareKey(public, key, share)
	if err != nil {
		return err
	}
	wrapped, err := lac.Wrap(u.Key, key, shareKeyContext(u.User, share))
	if err != nil {
		return err
	}
	if _, err = tx.Exec("INSERT INTO share_keys VALUES(?,?,?)", share, u.User, wrapped); err != nil {
		return err
	}
	for _, item := range items {
		if !slices.Contains(selected, item) {
			if _, err = tx.Exec("DELETE FROM share_items WHERE share_id=? AND item_id=?", share, item); err != nil {
				return err
			}
			continue
		}
		kinds := []string{"data", "meta"}
		if item == "profile" {
			kinds = []string{"data"}
		}
		for _, kind := range kinds {
			ctx := sourceContext(u.User, item, kind)
			var wrappedSource []byte
			if item == "profile" || kind == "meta" {
				err = tx.QueryRow("SELECT wrapped_secret FROM records WHERE user_id=? AND record_id=? AND cipher='aes-gcm'", u.User, ctx.Item).Scan(&wrappedSource)
				if kind == "meta" && errors.Is(err, sql.ErrNoRows) {
					continue
				}
			} else {
				err = tx.QueryRow("SELECT k.wrapped_secret FROM wrapped_keys k JOIN items i ON i.id=k.item_id WHERE i.user_id=? AND i.id=? AND k.cipher='aes-gcm' AND "+shareableFile, u.User, item).Scan(&wrappedSource)
			}
			if err != nil {
				return err
			}
			secret, err := lac.Unwrap(u.Key, wrappedSource, ctx)
			if err != nil {
				return err
			}
			grant, err := lac.Wrap(key, secret, grantContext(u.User, share, item, kind))
			clear(secret)
			if err != nil {
				return err
			}
			if _, err = tx.Exec("INSERT INTO share_grants VALUES(?,?,?,?)", share, item, kind, grant); err != nil {
				return err
			}
		}
	}
	if _, err = tx.Exec("UPDATE share_requests SET status='approved',decided_at=unixepoch(),expires_at=unixepoch()+?,token=? WHERE id=?", days*86400, token, share); err != nil {
		return err
	}
	return shareEvent(tx, share, u.User, "approved")
}

func clearShareAccess(tx *sql.Tx, share string) error {
	if _, err := tx.Exec("DELETE FROM share_keys WHERE share_id=?", share); err != nil {
		return err
	}
	_, err := tx.Exec("DELETE FROM share_grants WHERE share_id=?", share)
	return err
}

func (s *server) shareDecision(action string) handler {
	return func(w http.ResponseWriter, r *http.Request, u identity) error {
		share := r.PathValue("id")
		err := s.transaction(func(tx *sql.Tx) error {
			var requester, status string
			var active bool
			if err := tx.QueryRow("SELECT requester_id,status,COALESCE(expires_at>unixepoch(),0) FROM share_requests WHERE id=? AND owner_id=?", share, u.User).Scan(&requester, &status, &active); err != nil {
				return err
			}
			switch action {
			case "approve":
				if status != "pending" {
					return sql.ErrNoRows
				}
				selected := r.PostForm["items"]
				rawDays := field(r, "days")
				if rawDays == "" {
					rawDays = "7"
				}
				days, err := strconv.Atoi(rawDays)
				if err != nil || !slices.Contains([]int{1, 7, 30}, days) || len(selected) == 0 {
					return bad("Pilih minimal satu item dan masa berlaku 1, 7, atau 30 hari.")
				}
				return approveShare(tx, u, share, requester, selected, days)
			case "reject":
				if status != "pending" {
					return sql.ErrNoRows
				}
				if _, err := tx.Exec("UPDATE share_requests SET status='rejected',decided_at=unixepoch() WHERE id=?", share); err != nil {
					return err
				}
				return shareEvent(tx, share, u.User, "rejected")
			case "revoke":
				if status != "approved" || !active {
					return sql.ErrNoRows
				}
				if err := clearShareAccess(tx, share); err != nil {
					return err
				}
				if _, err := tx.Exec("UPDATE share_requests SET status='revoked',token=NULL WHERE id=?", share); err != nil {
					return err
				}
				return shareEvent(tx, share, u.User, "revoked")
			}
			return sql.ErrNoRows
		})
		if err != nil {
			return err
		}
		return redirect(w, r, "/shares/"+share)
	}
}

func (s *server) shareImport(w http.ResponseWriter, r *http.Request, u identity) error {
	var sealed, public []byte
	if err := s.db.QueryRow("SELECT private_sealed,public_key FROM user_keys WHERE user_id=?", u.User).Scan(&sealed, &public); err != nil {
		return err
	}
	priv, err := lac.OpenPrivateKey(u.Key, sealed, u.User, public)
	if err != nil {
		return err
	}
	share, key, err := lac.DecryptShareKey(priv, field(r, "token"))
	if err != nil {
		return s.renderShareList(w, r, u, &problem{400, "Token berbagi tidak valid untuk akun ini."})
	}
	defer clear(key)
	err = s.transaction(func(tx *sql.Tx) error {
		var owner string
		if err := tx.QueryRow("SELECT r.owner_id FROM share_requests r JOIN users o ON o.id=r.owner_id WHERE r.id=? AND r.requester_id=? AND r.status='approved' AND r.expires_at>unixepoch() AND o.access_until>=?", share, u.User, time.Now().Format(time.DateOnly)).Scan(&owner); err != nil {
			return err
		}
		rows, err := tx.Query("SELECT item_id,kind,wrapped_secret FROM share_grants WHERE share_id=?", share)
		if err != nil {
			return err
		}
		defer rows.Close()
		var count int
		for rows.Next() {
			var g shareGrant
			if err = rows.Scan(&g.Item, &g.Kind, &g.Wrapped); err != nil {
				return err
			}
			secret, err := lac.Unwrap(key, g.Wrapped, grantContext(owner, share, g.Item, g.Kind))
			clear(secret)
			if err != nil {
				return bad("Token tidak cocok dengan izin berbagi.")
			}
			count++
		}
		if err = rows.Close(); err != nil {
			return err
		}
		if err = rows.Err(); err != nil {
			return err
		}
		if count == 0 {
			return sql.ErrNoRows
		}
		wrapped, err := lac.Wrap(u.Key, key, shareKeyContext(u.User, share))
		if err != nil {
			return err
		}
		result, err := tx.Exec("INSERT INTO share_keys VALUES(?,?,?) ON CONFLICT(share_id,holder_id) DO NOTHING", share, u.User, wrapped)
		if err != nil {
			return err
		}
		n, err := result.RowsAffected()
		if err != nil || n == 0 {
			return err
		}
		return shareEvent(tx, share, u.User, "imported")
	})
	if err != nil {
		var issue problem
		if errors.As(err, &issue) {
			return s.renderShareList(w, r, u, &issue)
		}
		if errors.Is(err, sql.ErrNoRows) {
			return s.renderShareList(w, r, u, &problem{404, "Izin berbagi sudah tidak tersedia."})
		}
		return err
	}
	flash(w, r, "Token berhasil diimpor.")
	return redirect(w, r, "/shares/"+share)
}
