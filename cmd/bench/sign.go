package main

// Part 7 (Assignment 3): PDF signing cost against PDF size, RSA-2048 vs RSA-3072, with the
// app's own signing code (internal/lac: own PKCS#1 v1.5 with math/big, own CMS SignedData).
//   sign   = SHA-256 over the PDF + lac.BuildSignedData (signs the signed attributes)
//   verify = SHA-256 over the PDF + lac.VerifySignedData
// shortcut: the PDF step (person 3's /ByteRange update: PrepareSigned/Embed/VerifyPDF) doesn't
// exist yet, so random bytes of the PDF's size stand in for the /ByteRange content. Add the PDF
// step to sign/verify once cmd/labpass/pdfsign.go lands.

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"errors"
	"fmt"
	"log"
	"strconv"
	"strings"
	"time"

	"labpass/internal/lac"
)

var (
	signKeyBits    = []int{2048, 3072}
	signSizes      = []int{100 * KiB, 1 * MiB, 10 * MiB}
	signQuickSizes = []int{100 * KiB, 1 * MiB}
)

// contentsHex is the plan's /Contents placeholder: 16 KiB of hex = 8 KiB of DER.
const contentsHex = 16 * KiB

type signRow struct {
	bits, size int // 0 = doesn't depend on it
	op         string
	inner      int
	s          summary
	cmsBytes   int
}

type signer struct {
	bits int
	priv *rsa.PrivateKey
	cert []byte
	cms  []byte // a CMS over a fixed digest, for verify_cms
}

func newSigner(bits int) signer {
	priv, err := rsa.GenerateKey(rand.Reader, bits) // outside the timer
	must(err)
	now := time.Now()
	cert, err := lac.SelfSignedCertificate(priv, "bench.student", now, now.Add(365*24*time.Hour))
	must(err)
	return signer{bits: bits, priv: priv, cert: cert}
}

func (sg signer) sign(pdf []byte) []byte {
	digest := sha256.Sum256(pdf)
	cms, err := lac.BuildSignedData(sg.priv, sg.cert, digest[:])
	must(err)
	return cms
}

func verify(pdf, cms []byte) {
	digest := sha256.Sum256(pdf)
	_, err := lac.VerifySignedData(cms, digest[:])
	must(err)
}

func (b *bench) signing(sizes []int) []signRow {
	fmt.Println("PDF signing (median ms)")
	var rows []signRow
	add := func(bits, size int, op string, fn func(), cmsBytes int) summary {
		inner := calibrate(fn)
		label := ""
		if bits > 0 {
			label = "RSA-" + strconv.Itoa(bits)
		}
		s := measure(fn, inner, b.warmup, b.runs, b.rawRow("sign", size, label, op))
		rows = append(rows, signRow{bits, size, op, inner, s, cmsBytes})
		return s
	}
	var signers []signer
	for _, bits := range signKeyBits {
		sg := newSigner(bits)
		fixed := sha256.Sum256([]byte("fixed"))
		cms, err := lac.BuildSignedData(sg.priv, sg.cert, fixed[:])
		must(err)
		sg.cms = cms
		// A wrong digest must fail, or the verify timing measures nothing.
		other := sha256.Sum256([]byte("other"))
		if _, err := lac.VerifySignedData(cms, other[:]); !errors.Is(err, lac.ErrSignature) {
			log.Fatalf("RSA-%d: changed digest verified (%v)", bits, err)
		}
		if 2*len(cms) > contentsHex {
			log.Fatalf("RSA-%d: CMS %d bytes doesn't fit the %d-char /Contents placeholder", bits, len(cms), contentsHex)
		}
		cmsSign := add(bits, 0, "sign_cms", func() { _, err := lac.BuildSignedData(sg.priv, sg.cert, fixed[:]); must(err) }, len(cms))
		cmsVerify := add(bits, 0, "verify_cms", func() { _, err := lac.VerifySignedData(cms, fixed[:]); must(err) }, len(cms))
		fmt.Printf("  RSA-%d  CMS only: sign %s  verify %s  (CMS %d bytes = %d of %d hex chars)\n",
			bits, fmtMS(cmsSign.median), fmtMS(cmsVerify.median), len(cms), 2*len(cms), contentsHex)
		signers = append(signers, sg)
	}
	for _, size := range sizes {
		pdf := lac.Random(size) // stands in for the PDF's /ByteRange bytes
		hash := add(0, size, "sha256", func() { sha256.Sum256(pdf) }, 0)
		line := []string{fmt.Sprintf("%8s  sha256 %s", sizeLabel(size), fmtMS(hash.median))}
		for _, sg := range signers {
			cms := sg.sign(pdf)
			verify(pdf, cms) // round trip
			sgn := add(sg.bits, size, "sign", func() { sg.sign(pdf) }, len(cms))
			ver := add(sg.bits, size, "verify", func() { verify(pdf, cms) }, len(cms))
			line = append(line, fmt.Sprintf("RSA-%d sign %s verify %s", sg.bits, fmtMS(sgn.median), fmtMS(ver.median)))
		}
		fmt.Println("  " + strings.Join(line, "  "))
	}
	fmt.Println()
	return rows
}

var signHeader = []string{"key_bits", "size_bytes", "size", "op", "inner_reps", "runs", "median_s", "min_s", "max_s", "cv_pct", "cms_bytes"}

func signCells(rows []signRow) [][]string {
	var out [][]string
	for _, r := range rows {
		size := ""
		if r.size > 0 {
			size = sizeLabel(r.size)
		}
		cells := []string{strconv.Itoa(r.bits), strconv.Itoa(r.size), size, r.op, strconv.Itoa(r.inner)}
		out = append(out, append(append(cells, summaryCells(r.s)...), strconv.Itoa(r.cmsBytes)))
	}
	return out
}

func signTable(rows []signRow) []string {
	find := func(bits, size int, op string) signRow {
		for _, r := range rows {
			if r.bits == bits && r.size == size && r.op == op {
				return r
			}
		}
		return signRow{}
	}
	var sizes []int
	for _, r := range rows {
		if r.op == "sha256" {
			sizes = append(sizes, r.size)
		}
	}
	l := []string{"", "### PDF signing (Assignment 3; median ms)", "",
		"Sign = SHA-256 over the PDF + CMS SignedData; verify = SHA-256 + CMS check. The PDF /ByteRange step is not included yet.", "",
		"| PDF size | SHA-256 alone | RSA-2048 sign | RSA-2048 verify | RSA-3072 sign | RSA-3072 verify |", "|---|---|---|---|---|---|"}
	for _, size := range sizes {
		l = append(l, fmt.Sprintf("| %s | %s | %s | %s | %s | %s |", sizeLabel(size), fmtMS(find(0, size, "sha256").s.median),
			fmtMS(find(2048, size, "sign").s.median), fmtMS(find(2048, size, "verify").s.median),
			fmtMS(find(3072, size, "sign").s.median), fmtMS(find(3072, size, "verify").s.median)))
	}
	l = append(l, "", "| Key | CMS sign alone | CMS verify alone | CMS size | Share of the 16 KiB hex /Contents |", "|---|---|---|---|---|")
	for _, bits := range signKeyBits {
		r := find(bits, 0, "sign_cms")
		l = append(l, fmt.Sprintf("| RSA-%d | %s | %s | %d bytes | %.0f%% |", bits, fmtMS(r.s.median), fmtMS(find(bits, 0, "verify_cms").s.median), r.cmsBytes, float64(2*r.cmsBytes)/contentsHex*100))
	}
	return l
}
