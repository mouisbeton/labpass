// Command bench measures the app's own ciphers (internal/lac). It is the Go port of the old
// Python bench/benchmark.py and bench/plot.py, with the same measurements and CSV columns.
//
// Run from the repo root:
//
//	go run ./cmd/bench                       full run: 1 KiB to 100 MiB, 10 runs -> bench/results
//	go run ./cmd/bench -quick                smoke test: small sizes, 3 runs -> bench/results/raw
//	go run ./cmd/bench -ciphers aes-gcm,rc4  only some ciphers (results stay in raw/)
//
// What it measures:
//  1. encrypt / decrypt speed per cipher per size
//  2. storage overhead (ciphertext size - plaintext size)
//  3. key cost: Derive, Wrap, Unwrap
//  4. upload cost: new secret + wrap + encrypt, for all three app ciphers
//  5. HMAC-SHA256 alone over the same 1 MiB chunks, to split cipher time from MAC time
//  6. share key delivery: RSA-2048/3072/4096 vs X25519 key generation, encrypt, decrypt,
//     token length (asym.go). A full run also copies asym_cost.csv to cmd/labpass/web for Analitik.
//  7. PDF signing: sign and verify time against PDF size, RSA-2048 vs RSA-3072 (sign.go)
//
// Besides the CSVs it writes tables.md (for the report) and cipher_speed.svg.
package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/csv"
	"encoding/json"
	"flag"
	"fmt"
	"html"
	"log"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"labpass/internal/lac"
)

const (
	KiB = 1024
	MiB = 1024 * KiB
	// A timed run of a few ms is easily disturbed by the OS, so each timed run repeats the
	// operation until it lasts at least this long, then divides by the repeats.
	targetRun = 250 * time.Millisecond
	// Roughly the context + chunk header the app puts under each chunk's HMAC.
	aadBytes = 64
)

var (
	fullSizes  = []int{1 * KiB, 100 * KiB, 1 * MiB, 10 * MiB, 50 * MiB, 100 * MiB}
	quickSizes = []int{1 * KiB, 100 * KiB, 1 * MiB}
	// aes-cbc is the control: same cipher as AES-GCM, same mode as DES. Benchmark only.
	benchCiphers = []string{"aes-gcm", "des-cbc", "rc4", "aes-cbc"}
	labels       = map[string]string{"aes-gcm": "AES-256-GCM", "des-cbc": "DES-CBC + HMAC", "rc4": "RC4-drop3072 + HMAC", "aes-cbc": "AES-256-CBC + HMAC (control)"}
)

func sizeLabel(n int) string {
	if n >= MiB {
		return fmt.Sprintf("%d MiB", n/MiB)
	}
	return fmt.Sprintf("%d KiB", n/KiB)
}

type summary struct {
	runs                    int
	median, min, max, cvPct float64
}

func summarize(times []float64) summary {
	sorted := slices.Sorted(slices.Values(times))
	n := len(sorted)
	median := sorted[n/2]
	if n%2 == 0 {
		median = (sorted[n/2-1] + sorted[n/2]) / 2
	}
	var mean, variance float64
	for _, t := range times {
		mean += t / float64(n)
	}
	for _, t := range times {
		variance += (t - mean) * (t - mean)
	}
	cv := 0.0
	if n > 1 && mean > 0 {
		cv = math.Sqrt(variance/float64(n-1)) / mean * 100 // coefficient of variation
	}
	return summary{n, median, sorted[0], sorted[n-1], cv}
}

// timed returns seconds per call of fn, averaged over inner back-to-back calls.
func timed(fn func(), inner int) float64 {
	runtime.GC()
	start := time.Now()
	for range inner {
		fn()
	}
	return time.Since(start).Seconds() / float64(inner)
}

// calibrate returns how many calls of fn make one timed run last about targetRun.
func calibrate(fn func()) int {
	fn() // warm up
	for n := 1; ; n *= 2 {
		start := time.Now()
		for range n {
			fn()
		}
		if elapsed := time.Since(start); elapsed >= targetRun/10 {
			return max(1, int(math.Ceil(float64(n)*float64(targetRun)/float64(elapsed))))
		}
	}
}

// measure runs warmup+runs timed runs and keeps the last runs.
func measure(fn func(), inner, warmup, runs int, raw func(run int, seconds float64)) summary {
	var times []float64
	for r := range warmup + runs {
		t := timed(fn, inner)
		if r >= warmup {
			times = append(times, t)
			raw(r-warmup, t)
		}
	}
	return summarize(times)
}

type keyRow struct {
	op string
	s  summary
}
type speedRow struct {
	size          int
	cipher, op    string
	inner         int
	s             summary
	mibs          float64
	overheadBytes int
}
type sizeRow struct {
	size, inner int
	s           summary
	mibs        float64
}

type bench struct {
	warmup, runs int
	raw          [][]string
}

func (b *bench) rawRow(test string, size int, cipher, op string) func(int, float64) {
	return func(run int, seconds float64) {
		b.raw = append(b.raw, []string{test, strconv.Itoa(size), cipher, op, strconv.Itoa(run), num(seconds)})
	}
}

func must(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

func (b *bench) keys() []keyRow {
	fmt.Println("Key cost")
	salt := lac.Random(16)
	_, kek := lac.Derive("benchmark password", salt)
	c := lac.Context{User: "bench-user", Item: "bench-item", Cipher: "aes-gcm"}
	secret := lac.Random(32)
	wrapped, err := lac.Wrap(kek, secret, c)
	must(err)
	ops := []struct {
		name string
		fn   func()
	}{
		{"derive_keys", func() { lac.Derive("benchmark password", salt) }},
		{"wrap_secret", func() { _, err := lac.Wrap(kek, secret, c); must(err) }},
		{"unwrap_secret", func() { _, err := lac.Unwrap(kek, wrapped, c); must(err) }},
	}
	var rows []keyRow
	for _, op := range ops {
		s := measure(op.fn, calibrate(op.fn), b.warmup, b.runs, b.rawRow("key", 0, "", op.name))
		rows = append(rows, keyRow{op.name, s})
		fmt.Printf("  %-14s median %10.3f ms   cv %5.1f%%\n", op.name, s.median*1000, s.cvPct)
	}
	fmt.Println()
	return rows
}

func (b *bench) ciphers(sizes []int, ciphers []string) []speedRow {
	fmt.Println("Cipher speed (median MiB/s)")
	var rows []speedRow
	for _, size := range sizes {
		data := lac.Random(size) // generated outside the timer
		inner := map[string]int{}
		for _, name := range ciphers {
			c := lac.Context{User: "bench-user", Item: fmt.Sprintf("calibrate-%d", size), Cipher: name}
			secret := lac.Random(32)
			blob, err := lac.Encrypt(data, secret, c)
			must(err)
			inner[name+"/encrypt"] = calibrate(func() { _, err := lac.Encrypt(data, secret, c); must(err) })
			inner[name+"/decrypt"] = calibrate(func() { _, err := lac.Decrypt(blob, secret, c); must(err) })
		}
		times := map[string][]float64{}
		overhead := map[string]int{}
		for r := range b.warmup + b.runs {
			// Rotate the cipher order each run so none is always first (cold) or last.
			k := r % len(ciphers)
			for _, name := range append(slices.Clone(ciphers[k:]), ciphers[:k]...) {
				c := lac.Context{User: "bench-user", Item: fmt.Sprintf("item-%d-%d", size, r), Cipher: name}
				secret := lac.Random(32) // fresh secret per write, as in the app
				blob, err := lac.Encrypt(data, secret, c)
				must(err)
				tEnc := timed(func() { _, err := lac.Encrypt(data, secret, c); must(err) }, inner[name+"/encrypt"])
				tDec := timed(func() { _, err := lac.Decrypt(blob, secret, c); must(err) }, inner[name+"/decrypt"])
				// A fast wrong answer doesn't count: check the round trip.
				if plain, err := lac.Decrypt(blob, secret, c); err != nil || !bytes.Equal(plain, data) {
					log.Fatalf("ROUND TRIP FAILED: %s at %s", name, sizeLabel(size))
				}
				overhead[name] = len(blob) - size
				if r >= b.warmup {
					for op, t := range map[string]float64{"encrypt": tEnc, "decrypt": tDec} {
						times[name+"/"+op] = append(times[name+"/"+op], t)
						b.rawRow("cipher", size, name, op)(r-b.warmup, t)
					}
				}
			}
		}
		var line []string
		for _, name := range ciphers {
			for _, op := range []string{"encrypt", "decrypt"} {
				s := summarize(times[name+"/"+op])
				mibs := float64(size) / MiB / s.median
				rows = append(rows, speedRow{size, name, op, inner[name+"/"+op], s, mibs, overhead[name]})
				if op == "encrypt" {
					line = append(line, fmt.Sprintf("%s %8.1f", name, mibs))
				}
			}
		}
		fmt.Printf("  %8s  %s\n", sizeLabel(size), strings.Join(line, "  "))
	}
	fmt.Println()
	return rows
}

func (b *bench) upload(sizes []int) []sizeRow {
	fmt.Println("Upload cost (secret + wrap + encrypt, x3 app ciphers)")
	_, kek := lac.Derive("benchmark password", lac.Random(16))
	var rows []sizeRow
	for _, size := range sizes {
		data := lac.Random(size)
		upload := func() {
			for _, name := range lac.AppCiphers {
				c := lac.Context{User: "bench-user", Item: "upload-item", Cipher: name}
				secret := lac.Random(32)
				_, err := lac.Wrap(kek, secret, c)
				must(err)
				_, err = lac.Encrypt(data, secret, c)
				must(err)
			}
		}
		inner := calibrate(upload)
		s := measure(upload, inner, b.warmup, b.runs, b.rawRow("upload", size, "", ""))
		rows = append(rows, sizeRow{size, inner, s, 0})
		fmt.Printf("  %8s  median %10.2f ms   cv %5.1f%%\n", sizeLabel(size), s.median*1000, s.cvPct)
	}
	fmt.Println()
	return rows
}

// macOnly computes HMAC-SHA256 over every 1 MiB chunk, the way the app does for DES and RC4.
func macOnly(key, data []byte) {
	aad := make([]byte, aadBytes)
	for start := 0; start < max(len(data), 1); start += lac.Chunk {
		h := hmac.New(sha256.New, key)
		h.Write(aad)
		h.Write(data[start:min(start+lac.Chunk, len(data))])
		h.Sum(nil)
	}
}

func (b *bench) mac(sizes []int) []sizeRow {
	fmt.Println("HMAC-SHA256 alone (median MiB/s)")
	key := lac.Random(32)
	var rows []sizeRow
	for _, size := range sizes {
		data := lac.Random(size)
		fn := func() { macOnly(key, data) }
		inner := calibrate(fn)
		s := measure(fn, inner, b.warmup, b.runs, b.rawRow("mac", size, "", ""))
		mibs := float64(size) / MiB / s.median
		rows = append(rows, sizeRow{size, inner, s, mibs})
		fmt.Printf("  %8s  %8.1f MiB/s   cv %5.1f%%\n", sizeLabel(size), mibs, s.cvPct)
	}
	fmt.Println()
	return rows
}

func num(v float64) string { return strconv.FormatFloat(v, 'g', -1, 64) }

func writeCSV(path string, header []string, rows [][]string) {
	must(os.MkdirAll(filepath.Dir(path), 0o755))
	f, err := os.Create(path)
	must(err)
	defer f.Close()
	w := csv.NewWriter(f)
	must(w.Write(header))
	must(w.WriteAll(rows))
}

func summaryCells(s summary) []string {
	return []string{strconv.Itoa(s.runs), num(s.median), num(s.min), num(s.max), num(s.cvPct)}
}

// machine describes where the numbers come from; it goes into machine.json and the tables.
type machine struct {
	Date       string            `json:"date"`
	Backend    string            `json:"backend"`
	OS         string            `json:"os"`
	CPU        string            `json:"cpu"`
	CPUCount   int               `json:"cpu_count"`
	Go         string            `json:"go"`
	CipherCode map[string]string `json:"cipher_code"`
	Sizes      []string          `json:"sizes"`
	Runs       int               `json:"runs"`
	Warmup     int               `json:"warmup"`
	Quick      bool              `json:"quick"`
	Subset     bool              `json:"subset"`
}

func cpuName() string {
	if raw, err := os.ReadFile("/proc/cpuinfo"); err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			if name, ok := strings.CutPrefix(line, "model name"); ok {
				return strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(name), ":"))
			}
		}
	}
	return runtime.GOARCH
}

func fmtMS(seconds float64) string {
	ms := seconds * 1000
	if ms < 1 {
		return fmt.Sprintf("%.3f", ms)
	}
	return fmt.Sprintf("%.1f", ms)
}

func writeTables(path string, info machine, speed []speedRow, keys []keyRow, upload, mac []sizeRow, asym []asymRow, sign []signRow) {
	var l []string
	if info.Quick || info.Subset {
		l = append(l, "> **TEST DATA ONLY - NOT FOR REPORT**", "")
	}
	l = append(l, fmt.Sprintf("Machine: %s | %s | Go %s | %d runs, median", info.CPU, info.OS, info.Go, info.Runs), "")
	encrypt := map[[2]any]speedRow{}
	var ciphers []string
	var sizes []int
	for _, r := range speed {
		if r.op == "encrypt" {
			encrypt[[2]any{r.size, r.cipher}] = r
			if !slices.Contains(ciphers, r.cipher) {
				ciphers = append(ciphers, r.cipher)
			}
			if !slices.Contains(sizes, r.size) {
				sizes = append(sizes, r.size)
			}
		}
	}
	header := func(first string, names []string, suffix string) {
		cells := []string{first}
		for _, c := range names {
			cells = append(cells, labels[c]+suffix)
		}
		l = append(l, "| "+strings.Join(cells, " | ")+" |", strings.Repeat("|---", len(cells))+"|")
	}
	if len(speed) > 0 {
		l = append(l, "### Encrypt throughput (MiB/s)", "")
		header("Size", ciphers, "")
		for _, s := range sizes {
			cells := []string{sizeLabel(s)}
			for _, c := range ciphers {
				cells = append(cells, fmt.Sprintf("%.1f", encrypt[[2]any{s, c}].mibs))
			}
			l = append(l, "| "+strings.Join(cells, " | ")+" |")
		}
		l = append(l, "", "### Storage overhead (extra bytes per stored copy)", "")
		header("Size", ciphers, "")
		for _, s := range sizes {
			cells := []string{sizeLabel(s)}
			for _, c := range ciphers {
				o := encrypt[[2]any{s, c}].overheadBytes
				cells = append(cells, fmt.Sprintf("%d B (%.2f%%)", o, float64(o)/float64(s)*100))
			}
			l = append(l, "| "+strings.Join(cells, " | ")+" |")
		}
	}
	if len(keys) > 0 {
		l = append(l, "", "### Key cost", "", "| Operation | Median (ms) | Min | Max | CV |", "|---|---|---|---|---|")
		for _, r := range keys {
			l = append(l, fmt.Sprintf("| `%s` | %s | %s | %s | %.1f%% |", r.op, fmtMS(r.s.median), fmtMS(r.s.min), fmtMS(r.s.max), r.s.cvPct))
		}
	}
	if len(upload) > 0 {
		l = append(l, "", "### Upload cost (new secret + wrap + encrypt, x3 app ciphers)", "", "| Size | Median (ms) | Min | Max | CV |", "|---|---|---|---|---|")
		for _, r := range upload {
			l = append(l, fmt.Sprintf("| %s | %s | %s | %s | %.1f%% |", sizeLabel(r.size), fmtMS(r.s.median), fmtMS(r.s.min), fmtMS(r.s.max), r.s.cvPct))
		}
	}
	if len(mac) > 0 {
		l = append(l, "", "### HMAC-SHA256 alone (same 1 MiB chunks as the app)", "", "| Size | Median (ms) | MiB/s | CV |", "|---|---|---|---|")
		macSeconds := map[int]float64{}
		for _, r := range mac {
			macSeconds[r.size] = r.s.median
			l = append(l, fmt.Sprintf("| %s | %s | %.1f | %.1f%% |", sizeLabel(r.size), fmtMS(r.s.median), r.mibs, r.s.cvPct))
		}
		// Split the encrypt time of the HMAC'd ciphers into the HMAC part and the rest.
		var macd []string
		for _, c := range []string{"des-cbc", "rc4", "aes-cbc"} {
			if slices.Contains(ciphers, c) {
				macd = append(macd, c)
			}
		}
		if len(macd) > 0 {
			l = append(l, "", "### HMAC share of encrypt time (rest = cipher + per-item setup)", "")
			header("Size", macd, ": HMAC share / rest MiB/s")
			for _, s := range sizes {
				if _, ok := macSeconds[s]; !ok {
					continue
				}
				cells := []string{sizeLabel(s)}
				for _, c := range macd {
					total := encrypt[[2]any{s, c}].s.median
					rest, restSpeed := total-macSeconds[s], "n/a"
					if rest > 0 {
						restSpeed = fmt.Sprintf("%.1f", float64(s)/MiB/rest)
					}
					cells = append(cells, fmt.Sprintf("%.0f%% / %s", macSeconds[s]/total*100, restSpeed))
				}
				l = append(l, "| "+strings.Join(cells, " | ")+" |")
			}
			l = append(l, "", "_HMAC and cipher medians come from separate runs, so shares are estimates. 'n/a' = HMAC median was longer than the whole encrypt median (noise)._")
		}
	}
	if len(asym) > 0 {
		l = append(l, asymTable(asym)...)
	}
	if len(sign) > 0 {
		l = append(l, signTable(sign)...)
	}
	must(os.WriteFile(path, []byte(strings.Join(l, "\n")+"\n"), 0o644))
}

// Fixed colour and marker per cipher, so the chart still reads in grayscale print.
var styles = map[string]struct{ color, marker, dash string }{
	"aes-gcm": {"#2a78d6", "circle", ""},
	"des-cbc": {"#eb6834", "square", ""},
	"rc4":     {"#1baf7a", "triangle", ""},
	"aes-cbc": {"#eda100", "diamond", "6 4"},
}

func marker(shape string, x, y float64, color string) string {
	switch shape {
	case "square":
		return fmt.Sprintf(`<rect x="%.1f" y="%.1f" width="8" height="8" fill="%s"/>`, x-4, y-4, color)
	case "triangle":
		return fmt.Sprintf(`<path d="M%.1f %.1fl5 9h-10z" fill="%s"/>`, x, y-5, color)
	case "diamond":
		return fmt.Sprintf(`<path d="M%.1f %.1fl5 5l-5 5l-5 -5z" fill="%s"/>`, x, y-5, color)
	}
	return fmt.Sprintf(`<circle cx="%.1f" cy="%.1f" r="4.5" fill="%s"/>`, x, y, color)
}

func niceStep(raw float64) float64 {
	p := math.Pow(10, math.Floor(math.Log10(raw)))
	for _, m := range []float64{1, 2, 5, 10} {
		if raw <= m*p {
			return m * p
		}
	}
	return 10 * p
}

// writeChart draws throughput against file size: encrypt and decrypt side by side, the median
// as the line and the fastest/slowest run as whiskers.
func writeChart(path string, info machine, speed []speedRow) {
	var ciphers []string
	for _, c := range benchCiphers {
		if slices.ContainsFunc(speed, func(r speedRow) bool { return r.cipher == c }) {
			ciphers = append(ciphers, c)
		}
	}
	var sizes []int
	ymax := 0.0
	for _, r := range speed {
		if !slices.Contains(sizes, r.size) {
			sizes = append(sizes, r.size)
		}
		ymax = max(ymax, float64(r.size)/MiB/r.s.min)
	}
	slices.Sort(sizes)
	step := niceStep(ymax / 5)
	ceiling := math.Ceil(ymax/step) * step
	const width, height, panelW, panelH, plotTop = 1000.0, 480.0, 400.0, 280.0, 120.0
	var b strings.Builder
	fmt.Fprintf(&b, `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %.0f %.0f" font-family="DejaVu Sans,Arial,sans-serif" font-size="12" fill="#52514e">`, width, height)
	fmt.Fprintf(&b, `<rect width="100%%" height="100%%" fill="#fff"/>`)
	title := fmt.Sprintf("Cipher throughput by file size (median of %d runs; bars = fastest/slowest run)", info.Runs)
	titleColor := "#0b0b0b"
	if info.Quick || info.Subset {
		title, titleColor = "TEST DATA ONLY - NOT FOR REPORT. "+title, "#c0392b"
	}
	fmt.Fprintf(&b, `<text x="20" y="30" font-size="15" fill="%s">%s</text>`, titleColor, html.EscapeString(title))
	for i, c := range ciphers {
		st, x := styles[c], 20+float64(i)*240
		fmt.Fprintf(&b, `<line x1="%.0f" x2="%.0f" y1="62" y2="62" stroke="%s" stroke-width="2" stroke-dasharray="%s"/>%s<text x="%.0f" y="66">%s</text>`,
			x, x+28, st.color, st.dash, marker(st.marker, x+14, 62, st.color), x+36, html.EscapeString(labels[c]))
	}
	for p, op := range []string{"encrypt", "decrypt"} {
		left := 80 + float64(p)*(panelW+100)
		X := func(i int) float64 {
			if len(sizes) == 1 {
				return left + panelW/2
			}
			return left + 20 + float64(i)*(panelW-40)/float64(len(sizes)-1)
		}
		Y := func(v float64) float64 { return plotTop + panelH - v/ceiling*panelH }
		fmt.Fprintf(&b, `<text x="%.0f" y="%.0f" font-size="14" fill="#0b0b0b">%s</text>`, left, plotTop-14, strings.ToUpper(op[:1])+op[1:])
		for v := 0.0; v <= ceiling+step/2; v += step {
			fmt.Fprintf(&b, `<line x1="%.0f" x2="%.0f" y1="%.1f" y2="%.1f" stroke="#e4e3df"/><text x="%.0f" y="%.1f" text-anchor="end">%s</text>`,
				left, left+panelW, Y(v), Y(v), left-8, Y(v)+4, num(v))
		}
		for i, s := range sizes {
			fmt.Fprintf(&b, `<text x="%.1f" y="%.0f" text-anchor="middle">%s</text>`, X(i), plotTop+panelH+20, sizeLabel(s))
		}
		fmt.Fprintf(&b, `<text x="%.0f" y="%.0f" text-anchor="middle">File size</text>`, left+panelW/2, plotTop+panelH+44)
		for _, c := range ciphers {
			st := styles[c]
			var points, marks []string
			for i, s := range sizes {
				for _, r := range speed {
					if r.size == s && r.cipher == c && r.op == op {
						lo, hi := float64(s)/MiB/r.s.max, float64(s)/MiB/r.s.min
						fmt.Fprintf(&b, `<path d="M%.1f %.1fV%.1fM%.1f %.1fh8M%.1f %.1fh8" stroke="%s"/>`, X(i), Y(lo), Y(hi), X(i)-4, Y(lo), X(i)-4, Y(hi), st.color)
						points = append(points, fmt.Sprintf("%.1f,%.1f", X(i), Y(r.mibs)))
						marks = append(marks, marker(st.marker, X(i), Y(r.mibs), st.color))
					}
				}
			}
			fmt.Fprintf(&b, `<polyline points="%s" fill="none" stroke="%s" stroke-width="2" stroke-dasharray="%s"/>%s`, strings.Join(points, " "), st.color, st.dash, strings.Join(marks, ""))
		}
	}
	fmt.Fprintf(&b, `<text transform="translate(24 %.0f) rotate(-90)" text-anchor="middle">Throughput (MiB/s, higher is faster)</text>`, plotTop+panelH/2)
	fmt.Fprintf(&b, `<text x="20" y="%.0f" font-size="10">%s</text></svg>`, height-10, html.EscapeString(fmt.Sprintf("%s | %s | Go %s", info.CPU, info.OS, info.Go)))
	must(os.WriteFile(path, []byte(b.String()), 0o644))
}

func main() {
	quick := flag.Bool("quick", false, "small sizes, 3 runs (smoke test)")
	runs := flag.Int("runs", 0, "timed runs per measurement (default 10, quick 3)")
	warmup := flag.Int("warmup", 1, "discarded warm-up runs")
	skip := flag.String("skip", "", "comma-separated parts to skip: keys,ciphers,upload,mac,asym,sign")
	only := flag.String("ciphers", strings.Join(benchCiphers, ","), "comma-separated ciphers")
	results := flag.String("results", filepath.Join("bench", "results"), "results folder")
	flag.Parse()

	var ciphers []string
	for _, c := range benchCiphers { // keep the fixed order
		if slices.Contains(strings.Split(*only, ","), c) {
			ciphers = append(ciphers, c)
		}
	}
	skipped := strings.Split(*skip, ",")
	subset := len(ciphers) < len(benchCiphers)
	missingAppCipher := slices.ContainsFunc(lac.AppCiphers[:], func(c string) bool { return !slices.Contains(ciphers, c) })
	if missingAppCipher && !slices.Contains(skipped, "upload") {
		fmt.Print("Upload cost needs all three app ciphers -> skipped for this run.\n\n")
		skipped = append(skipped, "upload")
	}
	sizes, n := fullSizes, 10
	if *quick {
		sizes, n = quickSizes, 3
	}
	if *runs > 0 {
		n = *runs
	}
	info := machine{
		Date: time.Now().Format("2006-01-02T15:04:05"), Backend: "real", OS: runtime.GOOS + "/" + runtime.GOARCH,
		CPU: cpuName(), CPUCount: runtime.NumCPU(), Go: strings.TrimPrefix(runtime.Version(), "go"),
		CipherCode: map[string]string{}, Runs: n, Warmup: *warmup, Quick: *quick, Subset: subset,
	}
	for _, c := range ciphers {
		info.CipherCode[c] = "real"
	}
	for _, s := range sizes {
		info.Sizes = append(info.Sizes, sizeLabel(s))
	}
	pretty, _ := json.MarshalIndent(info, "", "  ")
	fmt.Printf("%s\n\n", pretty)

	b := &bench{warmup: *warmup, runs: n}
	var keys []keyRow
	var speed []speedRow
	var upload, mac []sizeRow
	if !slices.Contains(skipped, "keys") {
		keys = b.keys()
	}
	if !slices.Contains(skipped, "ciphers") {
		speed = b.ciphers(sizes, ciphers)
	}
	if !slices.Contains(skipped, "upload") {
		upload = b.upload(sizes)
	}
	if !slices.Contains(skipped, "mac") {
		mac = b.mac(sizes)
	}
	var asym []asymRow
	if !slices.Contains(skipped, "asym") {
		asym = b.asym()
	}
	var sign []signRow
	if !slices.Contains(skipped, "sign") {
		pdfSizes := signSizes
		if *quick {
			pdfSizes = signQuickSizes
		}
		sign = b.signing(pdfSizes)
	}

	// Only a full run of every cipher goes into results/ (committable); the rest stays in raw/.
	raw := filepath.Join(*results, "raw")
	out := *results
	if *quick || subset {
		tag := "real"
		if subset {
			tag += "-" + strings.Join(ciphers, "-")
		}
		if *quick {
			tag += "-quick"
		}
		out = filepath.Join(raw, tag)
	}
	if len(keys) > 0 {
		var rows [][]string
		for _, r := range keys {
			rows = append(rows, append([]string{r.op}, summaryCells(r.s)...))
		}
		writeCSV(filepath.Join(out, "key_cost.csv"), []string{"op", "runs", "median_s", "min_s", "max_s", "cv_pct"}, rows)
	}
	if len(speed) > 0 {
		var rows [][]string
		for _, r := range speed {
			cells := []string{strconv.Itoa(r.size), sizeLabel(r.size), r.cipher, r.op, strconv.Itoa(r.inner)}
			cells = append(cells, summaryCells(r.s)...)
			rows = append(rows, append(cells, num(r.mibs), strconv.Itoa(r.overheadBytes), num(float64(r.overheadBytes)/float64(r.size)*100)))
		}
		writeCSV(filepath.Join(out, "cipher_speed.csv"), []string{"size_bytes", "size", "cipher", "op", "inner_reps", "runs", "median_s", "min_s", "max_s", "cv_pct", "median_mib_s", "overhead_bytes", "overhead_pct"}, rows)
		writeChart(filepath.Join(out, "cipher_speed.svg"), info, speed)
	}
	for name, table := range map[string][]sizeRow{"upload_cost": upload, "mac_cost": mac} {
		if len(table) == 0 {
			continue
		}
		header := []string{"size_bytes", "size", "inner_reps", "runs", "median_s", "min_s", "max_s", "cv_pct"}
		if name == "mac_cost" {
			header = append(header, "median_mib_s")
		}
		var rows [][]string
		for _, r := range table {
			cells := append([]string{strconv.Itoa(r.size), sizeLabel(r.size), strconv.Itoa(r.inner)}, summaryCells(r.s)...)
			if name == "mac_cost" {
				cells = append(cells, num(r.mibs))
			}
			rows = append(rows, cells)
		}
		writeCSV(filepath.Join(out, name+".csv"), header, rows)
	}
	if len(asym) > 0 {
		writeCSV(filepath.Join(out, "asym_cost.csv"), asymHeader, asymCells(asym))
		if out == *results {
			// The app embeds web/*, so the Analitik page shows the last full run.
			writeCSV(filepath.Join("cmd", "labpass", "web", "asym_cost.csv"), asymHeader, asymCells(asym))
		}
	}
	must(os.MkdirAll(out, 0o755))
	pretty = append(pretty, '\n')
	must(os.WriteFile(filepath.Join(out, "machine.json"), pretty, 0o644))
	if len(sign) > 0 {
		writeCSV(filepath.Join(out, "sign_cost.csv"), signHeader, signCells(sign))
	}
	writeTables(filepath.Join(out, "tables.md"), info, speed, keys, upload, mac, asym, sign)
	stamp := time.Now().Format("20060102-150405")
	writeCSV(filepath.Join(raw, stamp+"_real_runs.csv"), []string{"test", "size_bytes", "cipher", "op", "run", "seconds"}, b.raw)
	fmt.Println("Summaries written to", out)
	fmt.Println("Every single run written to", filepath.Join(raw, stamp+"_real_runs.csv"))
}
