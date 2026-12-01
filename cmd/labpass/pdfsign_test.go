package main

import (
	"bytes"
	"compress/zlib"
	"crypto/rand"
	"crypto/rsa"
	"encoding/binary"
	"fmt"
	"testing"
	"time"

	"labpass/internal/lac"
)

func fixturePDF(t *testing.T, xrefStream bool) []byte {
	t.Helper()
	var doc bytes.Buffer
	doc.WriteString("%PDF-1.7\n%\xe2\xe3\xcf\xd3\n")
	offsets := make(map[int]int)
	write := func(n int, body string) {
		offsets[n] = doc.Len()
		fmt.Fprintf(&doc, "%d 0 obj\n%s\nendobj\n", n, body)
	}
	catalog := "<< /Type /Catalog /Pages 2 0 R >>"
	first := "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 240 180] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>"
	if !xrefStream {
		write(1, catalog)
		write(3, first)
	}
	write(2, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>")
	content := "BT /F1 16 Tf 24 100 Td (LabPass PDF) Tj ET\n"
	write(4, fmt.Sprintf("<< /Length %d >>\nstream\n%sendstream", len(content), content))
	write(5, "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
	if !xrefStream {
		xref := doc.Len()
		doc.WriteString("xref\n0 6\n0000000000 65535 f \n")
		for n := 1; n <= 5; n++ {
			fmt.Fprintf(&doc, "%010d 00000 n \n", offsets[n])
		}
		fmt.Fprintf(&doc, "trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", xref)
		return doc.Bytes()
	}
	compress := func(raw []byte) []byte {
		var out bytes.Buffer
		z := zlib.NewWriter(&out)
		_, err := z.Write(raw)
		check(t, err)
		check(t, z.Close())
		return out.Bytes()
	}
	index := fmt.Sprintf("1 0 3 %d ", len(catalog)+1)
	packed := compress([]byte(index + catalog + " " + first))
	write(6, fmt.Sprintf("<< /Type /ObjStm /N 2 /First %d /Length %d /Filter /FlateDecode >>\nstream\n%s\nendstream", len(index), len(packed), packed))
	xref := doc.Len()
	offsets[7] = xref
	entries := make([]byte, 8*7)
	binary.BigEndian.PutUint16(entries[5:7], 65535)
	for n := 1; n <= 7; n++ {
		row := entries[n*7 : (n+1)*7]
		if n == 1 || n == 3 {
			row[0] = 2
			binary.BigEndian.PutUint32(row[1:], 6)
			if n == 3 {
				binary.BigEndian.PutUint16(row[5:], 1)
			}
		} else {
			row[0] = 1
			binary.BigEndian.PutUint32(row[1:], uint32(offsets[n]))
		}
	}
	xrefData := compress(entries)
	write(7, fmt.Sprintf("<< /Type /XRef /Size 8 /Root 1 0 R /W [1 4 2] /Length %d /Filter /FlateDecode >>\nstream\n%s\nendstream", len(xrefData), xrefData))
	fmt.Fprintf(&doc, "startxref\n%d\n%%%%EOF\n", xref)
	return doc.Bytes()
}

func TestPDFIncrementalSignature(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	check(t, err)
	now := time.Now()
	cert, err := lac.SelfSignedCertificate(key, "Willy PDF", now.Add(-time.Hour), now.Add(time.Hour))
	check(t, err)
	for _, fixture := range []struct {
		name   string
		stream bool
	}{{"xref table", false}, {"xref stream and compressed objects", true}} {
		t.Run(fixture.name, func(t *testing.T) {
			original := fixturePDF(t, fixture.stream)
			unsigned, err := VerifyPDF(original)
			check(t, err)
			if len(unsigned) != 0 {
				t.Fatal("unexpected signature on unsigned fixture")
			}
			out, ranges, contents, err := PrepareSigned(original, "Willy PDF", "Pengujian")
			check(t, err)
			if !bytes.HasPrefix(out, original) || ranges != [4]int64{0, contents, contents + 2*pdfContentsSize + 2, int64(len(out)) - contents - 2*pdfContentsSize - 2} {
				t.Fatalf("prefix or ranges changed: %v", ranges)
			}
			if out[contents] != '<' || out[ranges[2]-1] != '>' {
				t.Fatal("ByteRange does not surround the Contents token")
			}
			before := bytes.Clone(out)
			if err := Embed(out, contents, make([]byte, pdfContentsSize+1)); err == nil || !bytes.Equal(out, before) {
				t.Fatal("oversized CMS changed the document")
			}
			digest := pdfDigest(out, ranges)
			cms, err := lac.BuildSignedData(key, cert, digest[:])
			check(t, err)
			check(t, Embed(out, contents, cms))
			if len(out) != len(before) || pdfDigest(out, ranges) != digest {
				t.Fatal("embedding changed signed bytes or file size")
			}
			result, err := VerifyPDF(out)
			check(t, err)
			if len(result) != 1 || result[0].Status != "Valid" || result[0].Signer != "Willy PDF" ||
				result[0].Fingerprint != lac.Fingerprint(cert) || result[0].SignedAt.IsZero() || result[0].SignedBytes != int64(len(out)) {
				t.Fatalf("unexpected signature: %+v", result)
			}
			corrupted := bytes.Clone(out)
			corrupted[bytes.Index(corrupted, []byte("LabPass PDF"))] = 'X'
			result, err = VerifyPDF(corrupted)
			check(t, err)
			if len(result) != 1 || result[0].Status != "Tidak valid" {
				t.Fatalf("signed-byte tampering accepted: %+v", result)
			}
			corrupted = bytes.Clone(out)
			corrupted[contents+1] = 'f'
			result, err = VerifyPDF(corrupted)
			check(t, err)
			if len(result) != 1 || result[0].Status != "Tidak valid" {
				t.Fatalf("CMS tampering accepted: %+v", result)
			}
			corrupted = bytes.Clone(out)
			rangeStart := bytes.Index(corrupted[len(original):], []byte("/ByteRange [")) + len(original) + len("/ByteRange [")
			corrupted[rangeStart+9] = '1'
			result, err = VerifyPDF(corrupted)
			check(t, err)
			if len(result) != 1 || result[0].Status != "Tidak valid" {
				t.Fatalf("shifted first range accepted: %+v", result)
			}
			second, ranges, contents, err := PrepareSigned(out, "Willy PDF", "Revisi kedua")
			check(t, err)
			digest = pdfDigest(second, ranges)
			cms, err = lac.BuildSignedData(key, cert, digest[:])
			check(t, err)
			check(t, Embed(second, contents, cms))
			result, err = VerifyPDF(second)
			check(t, err)
			if len(result) != 2 || result[0].Status != "Dokumen berubah setelah ditandatangani" || result[1].Status != "Valid" {
				t.Fatalf("revisions lack distinct coverage: %+v", result)
			}
		})
	}
}
