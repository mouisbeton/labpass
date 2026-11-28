package main

import (
	"database/sql"
	"encoding/json"

	"net/http"
)

type activity struct {
	Files, Measured, OriginalBytes, EncryptedBytes int64
	Sources                                        map[string]int
	Ciphers                                        []cipherStat
}
type cipherStat struct {
	Name          string
	Copies, Bytes int64
	MeanMS        float64
}

func (s *server) activity(user string) (activity, error) {
	a := activity{Sources: map[string]int{}}
	// All aggregates belong to a single SQLite snapshot.
	err := s.transaction(func(tx *sql.Tx) error {
		err := tx.QueryRow("SELECT COUNT(*),COUNT(m.item_id),COALESCE(SUM(m.original_bytes),0) FROM items i LEFT JOIN item_metrics m ON m.item_id=i.id WHERE i.user_id=?", user).Scan(&a.Files, &a.Measured, &a.OriginalBytes)
		if err != nil {
			return err
		}
		rows, err := tx.Query("SELECT COALESCE(m.source,'unknown'),COUNT(*) FROM items i LEFT JOIN item_metrics m ON m.item_id=i.id WHERE i.user_id=? GROUP BY 1", user)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var source string
			var n int
			if err = rows.Scan(&source, &n); err != nil {
				return err
			}
			a.Sources[source] = n
		}
		if err = rows.Err(); err != nil {
			return err
		}
		rows, err = tx.Query("SELECT c.cipher,COUNT(*),SUM(m.encrypted_bytes),AVG(m.encrypt_ns)/1000000.0 FROM copy_metrics m JOIN copies c ON m.copy_id=c.id JOIN items i ON i.id=c.item_id WHERE i.user_id=? GROUP BY c.cipher ORDER BY c.cipher", user)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var v cipherStat
			if err = rows.Scan(&v.Name, &v.Copies, &v.Bytes, &v.MeanMS); err != nil {
				return err
			}
			a.Ciphers = append(a.Ciphers, v)
			a.EncryptedBytes += v.Bytes
		}
		return rows.Err()
	})
	return a, err
}
func (s *server) analytics(w http.ResponseWriter, r *http.Request, u identity) error {
	return s.render(w, r, "analytics", page{"User": u.User})
}
func (s *server) analyticsData(w http.ResponseWriter, r *http.Request, u identity) error {
	a, err := s.activity(u.User)
	if err != nil {
		return err
	}
	rows, err := s.db.Query("SELECT i.id,c.cipher,COALESCE(m.original_bytes,0),COALESCE(cm.encrypted_bytes,0),COALESCE(cm.encrypt_ns,0) FROM items i JOIN copies c ON c.item_id=i.id LEFT JOIN item_metrics m ON m.item_id=i.id LEFT JOIN copy_metrics cm ON cm.copy_id=c.id WHERE i.user_id=? ORDER BY i.id,c.cipher", u.User)
	if err != nil {
		return err
	}
	defer rows.Close()
	type point struct {
		ID, Name, Cipher        string
		Original, Encrypted, NS int64
	}
	points := []point{}
	names := map[string]string{}
	for rows.Next() {
		var pt point
		if err = rows.Scan(&pt.ID, &pt.Cipher, &pt.Original, &pt.Encrypted, &pt.NS); err != nil {
			return err
		}
		points = append(points, pt)
	}
	if err = rows.Err(); err != nil {
		return err
	}
	for i, pt := range points {
		if _, ok := names[pt.ID]; !ok {
			m, e := metadata(s.db, u, pt.ID, "aes-gcm")
			if e != nil {
				names[pt.ID] = pt.ID
			} else {
				names[pt.ID] = m.Filename
			}
		}
		points[i].Name = names[pt.ID]
	}
	w.Header().Set("Content-Type", "application/json")
	return json.NewEncoder(w).Encode(map[string]any{"activity": a, "points": points})
}
