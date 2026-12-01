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
	points, err := s.points(u.User, "")
	if err != nil {
		return err
	}
	names := map[string]fileMeta{}
	for i, pt := range points {
		if _, ok := names[pt.ID]; !ok {
			m, e := metadata(s.db, u, pt.ID, "aes-gcm")
			if e != nil {
				m = fileMeta{Filename: pt.ID}
			}
			names[pt.ID] = m
		}
		points[i].Name, points[i].Type = names[pt.ID].Filename, fileKind(names[pt.ID].MIME)
	}
	var files [][]point
	verdicts := map[string]string{}
	for i := 0; i < len(points); {
		j := i
		for j < len(points) && points[j].ID == points[i].ID {
			j++
		}
		files = append(files, points[i:j])
		verdicts[points[i].ID] = verdict(points[i:j])
		i = j
	}
	byType := summarize(files, []string{"Gambar", "Video", "PDF", "Teks", "Lainnya"}, func(p point) string { return p.Type })
	bySize := summarize(files, sizeGroups, func(p point) string { return sizeGroup(p.Original) })
	w.Header().Set("Content-Type", "application/json")
	return json.NewEncoder(w).Encode(map[string]any{"activity": a, "points": points, "verdicts": verdicts, "byType": byType, "bySize": bySize})
}
