package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestVerdict(t *testing.T) {
	file := func(id string, size, aes, des, rc4 int64) []point {
		return []point{
			{ID: id, Cipher: "aes-gcm", Type: "PDF", Original: size, Encrypted: size + 36, NS: aes},
			{ID: id, Cipher: "des-cbc", Type: "PDF", Original: size, Encrypted: size + 60, NS: des},
			{ID: id, Cipher: "rc4", Type: "PDF", Original: size, Encrypted: size + 52, NS: rc4},
		}
	}
	got := verdict(file("a", 1<<20, 1e6, 4e6, 2e6))
	if got != "Untuk berkas ini, AES-GCM paling cepat (1000,00 MiB/s) sekaligus overhead terkecil (+36 byte); DES-CBC 4,0× lebih lambat." {
		t.Fatal(got)
	}
	if got := verdict(file("b", 100, 3, 9, 1)); !strings.Contains(got, "RC4 paling cepat") || !strings.Contains(got, ", AES-GCM overhead terkecil") || !strings.Contains(got, "DES-CBC 9,0×") {
		t.Fatal(got)
	}
	if got := verdict(file("c", 100, 3, 1, 2)); strings.Contains(got, "lebih lambat") {
		t.Fatal("DES fastest must not be called slower:", got)
	}
	if got := verdict(file("d", 100, 0, 1, 1)); got != "Untuk berkas ini, waktu enkripsi terlalu singkat untuk diukur; AES-GCM overhead terkecil (+36 byte)." {
		t.Fatal(got)
	}
	if verdict(file("e", 0, 0, 0, 0)) != "" {
		t.Fatal("verdict for a file without metrics")
	}
	rows := summarize([][]point{file("a", 1<<20, 1, 4, 2), file("b", 100, 3, 9, 1), file("c", 100, 1, 2, 3), file("d", 100, 0, 1, 1)}, sizeGroups, func(p point) string { return sizeGroup(p.Original) })
	if len(rows) != 2 || rows[0] != (summaryRow{"< 64 KiB", 3, "AES-GCM (1/2)", "AES-GCM (3/3)", "9,0×"}) || rows[1].Group != "1 – 10 MiB" || rows[1].Slower != "4,0×" {
		t.Fatal(rows)
	}
}

func TestVerdictShown(t *testing.T) {
	s := fixture(t)
	owner := s.client(t)
	owner.login("legacy.student", oldPass, 303)
	var user string
	check(t, s.db.QueryRow("SELECT id FROM users").Scan(&user))
	u, err := s.verify(user, oldPass)
	check(t, err)
	id, err := s.saveFile(u, fileMeta{"krs.pdf", "application/pdf"}, "upload", []byte("%PDF-1.4 kartu rencana studi"))
	check(t, err)
	if !strings.Contains(string(owner.get("/inspect/"+id, 200)), "Kesimpulan:</strong> Untuk berkas ini,") {
		t.Fatal("verdict missing on compare page")
	}
	var data struct {
		Verdicts map[string]string
		ByType   []summaryRow
	}
	check(t, json.Unmarshal(owner.get("/analytics/data", 200), &data))
	if !strings.HasPrefix(data.Verdicts[id], "Untuk berkas ini,") || len(data.ByType) != 1 || data.ByType[0].Group != "PDF" {
		t.Fatal(data)
	}
}
