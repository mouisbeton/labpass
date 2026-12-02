package main

// Sign and verify time of the whole PDF path (person 3's PdfSign + person 1's CMS), against PDF size and
// RSA-2048 vs RSA-3072. It lives here because cmd/bench can't import package main; cmd/bench/sign.go
// times the crypto part alone.
//
//	go test ./cmd/labpass -run '^$' -bench PDF -count 10

import (
	"crypto/rand"
	"crypto/rsa"
	"fmt"
	"os"
	"regexp"
	"testing"
	"time"

	"labpass/internal/lac"
)

// grownPDF appends a valid incremental update holding one stream of random bytes, so a real PDF
// reaches the given size the way an editor adding content would make it grow.
func grownPDF(tb testing.TB, base []byte, size int) []byte {
	tb.Helper()
	prev := regexp.MustCompile(`startxref\s+(\d+)\s+%%EOF\s*$`).FindSubmatch(base)
	sizes := regexp.MustCompile(`/Size\s+(\d+)`).FindAllSubmatch(base, -1)
	roots := regexp.MustCompile(`/Root\s+(\d+ \d+ R)`).FindAllSubmatch(base, -1)
	if prev == nil || sizes == nil || roots == nil {
		tb.Fatal("base PDF has no classic trailer")
	}
	var n int
	fmt.Sscan(string(sizes[len(sizes)-1][1]), &n)
	pad := lac.Random(max(0, size-len(base)-300))
	out := append([]byte{}, base...)
	at := len(out) + 1
	out = fmt.Appendf(out, "\n%d 0 obj\n<< /Length %d >>\nstream\n", n, len(pad))
	out = append(out, pad...)
	out = fmt.Append(out, "\nendstream\nendobj\n")
	xref := len(out)
	out = fmt.Appendf(out, "xref\n%d 1\n%010d 00000 n \ntrailer\n<< /Size %d /Root %s /Prev %s >>\nstartxref\n%d\n%%%%EOF\n",
		n, at, n+1, roots[len(roots)-1][1], prev[1], xref)
	return out
}

// signPDF repeats signPDFItem's steps, without storing the result.
func signPDF(tb testing.TB, pdf []byte, key *rsa.PrivateKey, cert []byte) []byte {
	signed, ranges, contents, err := PrepareSigned(pdf, "bench.student", "")
	if err != nil {
		tb.Fatal(err)
	}
	digest := pdfDigest(signed, ranges)
	cms, err := lac.BuildSignedData(key, cert, digest[:])
	if err != nil {
		tb.Fatal(err)
	}
	if err := Embed(signed, contents, cms); err != nil {
		tb.Fatal(err)
	}
	return signed
}

func BenchmarkPDF(b *testing.B) {
	base, err := os.ReadFile("../../tests/pdfs/lab-rules-libreoffice.pdf")
	if err != nil {
		b.Skip("needs tests/pdfs/lab-rules-libreoffice.pdf")
	}
	for _, bits := range []int{2048, 3072} {
		key, err := rsa.GenerateKey(rand.Reader, bits)
		if err != nil {
			b.Fatal(err)
		}
		cert, err := lac.SelfSignedCertificate(key, "bench.student", time.Now(), time.Now().Add(time.Hour))
		if err != nil {
			b.Fatal(err)
		}
		for _, size := range []int{100 << 10, 1 << 20, 10 << 20} {
			pdf := grownPDF(b, base, size)
			signed := signPDF(b, pdf, key, cert)
			// A wrong or unchecked result would make the timing meaningless.
			if r, err := VerifyPDF(signed); err != nil || len(r) != 1 || r[0].Status != "Valid" || r[0].SignedBytes != int64(len(signed)) {
				b.Fatalf("RSA-%d %d B: %+v %v", bits, size, r, err)
			}
			name := fmt.Sprintf("RSA-%d/%dKiB", bits, size>>10)
			b.Run(name+"/sign", func(b *testing.B) {
				for range b.N {
					signPDF(b, pdf, key, cert)
				}
			})
			b.Run(name+"/verify", func(b *testing.B) {
				for range b.N {
					if _, err := VerifyPDF(signed); err != nil {
						b.Fatal(err)
					}
				}
			})
		}
	}
}
