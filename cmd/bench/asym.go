package main

// Part 6 (Assignment 2): delivering the share key. The schemes live in internal/sharebench so
// the Analitik page's live run measures the same code; this file only times them.

import (
	"fmt"
	"strings"

	"labpass/internal/sharebench"
)

type asymRow struct {
	scheme, op  string
	inner       int
	s           summary
	tokenChars  int
	publicBytes int
}

func (b *bench) asym() []asymRow {
	fmt.Println("Share key delivery (median ms)")
	var rows []asymRow
	for _, sc := range sharebench.Schemes {
		pub, priv, token, err := sc.Setup() // measured key pair made outside the timer; round trip checked
		must(err)
		line := []string{fmt.Sprintf("%-9s", sc.Name)}
		for _, op := range sharebench.Ops {
			call := sc.Op(op, pub, priv, token)
			fn := func() { must(call()) }
			inner := calibrate(fn)
			s := measure(fn, inner, b.warmup, b.runs, b.rawRow("asym", 0, sc.Name, op))
			rows = append(rows, asymRow{sc.Name, op, inner, s, len(token), len(pub)})
			line = append(line, fmt.Sprintf("%s %9s (cv %4.1f%%)", op, fmtMS(s.median), s.cvPct))
		}
		fmt.Printf("  %s  token %d chars\n", strings.Join(line, "  "), len(token))
	}
	fmt.Println()
	return rows
}

func asymCells(rows []asymRow) [][]string {
	var out [][]string
	for _, r := range rows {
		out = append(out, append(append([]string{r.scheme, r.op, fmt.Sprint(r.inner)}, summaryCells(r.s)...), fmt.Sprint(r.tokenChars), fmt.Sprint(r.publicBytes)))
	}
	return out
}

var asymHeader = []string{"scheme", "op", "inner_reps", "runs", "median_s", "min_s", "max_s", "cv_pct", "token_chars", "public_key_bytes"}

func asymTable(rows []asymRow) []string {
	l := []string{"", "### Share key delivery (asymmetric, Assignment 2)", "",
		"| Scheme | Key generation (ms) | Encrypt share key (ms) | Decrypt share key (ms) | Token (characters) | Public key (bytes) |", "|---|---|---|---|---|---|"}
	for i := 0; i+2 < len(rows); i += 3 {
		cell := func(r asymRow) string { return fmt.Sprintf("%s (cv %.0f%%)", fmtMS(r.s.median), r.s.cvPct) }
		l = append(l, fmt.Sprintf("| %s | %s | %s | %s | %d | %d |", rows[i].scheme, cell(rows[i]), cell(rows[i+1]), cell(rows[i+2]), rows[i].tokenChars, rows[i].publicBytes))
	}
	return append(l, "", "_RSA key generation searches for random primes, so its time varies a lot from run to run (high CV is expected)._")
}
