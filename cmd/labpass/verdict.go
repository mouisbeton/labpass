package main

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// point is one stored copy with its upload-time measurement.
type point struct {
	ID, Name, Cipher, Type  string
	Original, Encrypted, NS int64
}

var cipherNames = map[string]string{"aes-gcm": "AES-GCM", "des-cbc": "DES-CBC", "rc4": "RC4", "aes-cbc": "AES-CBC"}

func idNum(f float64, digits int) string {
	return strings.Replace(strconv.FormatFloat(f, 'f', digits, 64), ".", ",", 1)
}

// judge picks the smallest copy and, when every copy has a timing, the fastest
// copy and how many times slower DES is. ok is false for files without sizes.
func judge(copies []point) (fast, small point, desSlower float64, timed, ok bool) {
	if len(copies) == 0 || copies[0].Original == 0 {
		return
	}
	timed = true
	for i, p := range copies {
		timed = timed && p.NS > 0
		if i == 0 || p.NS < fast.NS {
			fast = p
		}
		if i == 0 || p.Encrypted < small.Encrypted {
			small = p
		}
	}
	for _, p := range copies {
		if timed && p.Cipher == "des-cbc" {
			desSlower = float64(p.NS) / float64(fast.NS)
		}
	}
	return fast, small, desSlower, timed, true
}

// verdict is the one-sentence conclusion for one file, or "" before it is measured.
func verdict(copies []point) string {
	fast, small, des, timed, ok := judge(copies)
	if !ok {
		return ""
	}
	overhead := fmt.Sprintf("overhead terkecil (+%d byte)", small.Encrypted-small.Original)
	if !timed {
		// Windows' clock can't time very small files; they are stored as 0 ns.
		return "Untuk berkas ini, waktu enkripsi terlalu singkat untuk diukur; " + cipherNames[small.Cipher] + " " + overhead + "."
	}
	out := fmt.Sprintf("Untuk berkas ini, %s paling cepat (%s MiB/s)", cipherNames[fast.Cipher], idNum(float64(fast.Original)*1e9/1048576/float64(fast.NS), 2))
	if small.Cipher == fast.Cipher {
		out += " sekaligus " + overhead
	} else {
		out += ", " + cipherNames[small.Cipher] + " " + overhead
	}
	if fast.Cipher != "des-cbc" && des > 0 {
		out += "; DES-CBC " + idNum(des, 1) + "× lebih lambat"
	}
	return out + "."
}

func fileKind(mime string) string {
	switch {
	case strings.HasPrefix(mime, "image/"):
		return "Gambar"
	case strings.HasPrefix(mime, "video/"):
		return "Video"
	case strings.HasPrefix(mime, "application/pdf"):
		return "PDF"
	case strings.HasPrefix(mime, "text/"):
		return "Teks"
	}
	return "Lainnya"
}

var sizeGroups = []string{"< 64 KiB", "64 KiB – 1 MiB", "1 – 10 MiB", "≥ 10 MiB"}

func sizeGroup(n int64) string {
	switch {
	case n < 64<<10:
		return sizeGroups[0]
	case n < 1<<20:
		return sizeGroups[1]
	case n < 10<<20:
		return sizeGroups[2]
	}
	return sizeGroups[3]
}

type summaryRow struct {
	Group                     string
	Files                     int
	Fastest, Smallest, Slower string
}

// summarize gives one row per group: which cipher won most often and DES's
// median slowdown. "Fastest" counts only files whose copies all have timings.
func summarize(files [][]point, groups []string, group func(point) string) []summaryRow {
	type tally struct {
		files, timed   int
		fastest, small map[string]int
		des            []float64
	}
	tallies := map[string]*tally{}
	for _, copies := range files {
		fast, small, des, timed, ok := judge(copies)
		if !ok {
			continue
		}
		g := group(copies[0])
		t := tallies[g]
		if t == nil {
			t = &tally{fastest: map[string]int{}, small: map[string]int{}}
			tallies[g] = t
		}
		t.files++
		t.small[small.Cipher]++
		if timed {
			t.timed++
			t.fastest[fast.Cipher]++
		}
		if des > 0 {
			t.des = append(t.des, des)
		}
	}
	winner := func(m map[string]int, n int) string {
		if n == 0 {
			return "—"
		}
		best := ""
		for c, k := range m {
			if best == "" || k > m[best] || k == m[best] && c < best {
				best = c
			}
		}
		return fmt.Sprintf("%s (%d/%d)", cipherNames[best], m[best], n)
	}
	rows := []summaryRow{}
	for _, g := range groups {
		t := tallies[g]
		if t == nil {
			continue
		}
		slower := "—"
		if len(t.des) > 0 {
			slices.Sort(t.des)
			slower = idNum(t.des[len(t.des)/2], 1) + "×"
		}
		rows = append(rows, summaryRow{g, t.files, winner(t.fastest, t.timed), winner(t.small, t.files), slower})
	}
	return rows
}

// points lists the copies of the user's files, or of one file when item is set.
func (s *server) points(user, item string) ([]point, error) {
	rows, err := s.db.Query("SELECT i.id,c.cipher,COALESCE(m.original_bytes,0),COALESCE(cm.encrypted_bytes,0),COALESCE(cm.encrypt_ns,0) FROM items i JOIN copies c ON c.item_id=i.id LEFT JOIN item_metrics m ON m.item_id=i.id LEFT JOIN copy_metrics cm ON cm.copy_id=c.id WHERE i.user_id=? AND (?='' OR i.id=?) ORDER BY i.id,c.cipher", user, item, item)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	points := []point{}
	for rows.Next() {
		var pt point
		if err = rows.Scan(&pt.ID, &pt.Cipher, &pt.Original, &pt.Encrypted, &pt.NS); err != nil {
			return nil, err
		}
		points = append(points, pt)
	}
	return points, rows.Err()
}
