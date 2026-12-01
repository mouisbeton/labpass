package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/pdfcpu/pdfcpu/pkg/pdfcpu"
	"github.com/pdfcpu/pdfcpu/pkg/pdfcpu/model"
	"github.com/pdfcpu/pdfcpu/pkg/pdfcpu/types"
	"labpass/internal/lac"
)

const pdfContentsSize = 16 << 10

var errPDFFormat = errors.New("Format PDF belum didukung atau struktur PDF rusak.")

type SignatureResult struct {
	Status, Integrity, Trust string
	Signer, Fingerprint      string
	SignedAt                 time.Time
	SignedBytes              int64
	SignerMismatch           bool
}

// Use the embedded defaults: parsing an upload has no need for user config.
func init() { model.ConfigPath = "disable" }

const pdfWhitespace = "\x00\t\n\f\r "

var pdfFooterPattern = regexp.MustCompile(`(?:^|[\r\n])[ \t]*startxref[ \t]*[\r\n]+[ \t]*([0-9]+)[ \t]*[\r\n]+[ \t]*$`)

type pdfRevision struct{ xref, footer, eof int }

func findPDFRevision(pdf []byte, before int, wantXref int) (pdfRevision, bool) {
	for range 64 {
		marker := bytes.LastIndex(pdf[:before], []byte("%%EOF"))
		if marker < 0 {
			break
		}
		start := max(0, marker-128)
		if match := pdfFooterPattern.FindSubmatchIndex(pdf[start:marker]); match != nil {
			xref, err := strconv.Atoi(string(pdf[start+match[2] : start+match[3]]))
			if err == nil && xref > 0 && xref < start+match[0] && (wantXref == 0 || xref == wantXref) {
				return pdfRevision{xref, start + match[0], marker + len("%%EOF")}, true
			}
		}
		before = marker
	}
	return pdfRevision{}, false
}

func readPDF(ctx context.Context, pdf []byte, revision pdfRevision) (*model.Context, error) {
	if !bytes.HasPrefix(pdf, []byte("%PDF-")) {
		return nil, errPDFFormat
	}
	conf := model.NewDefaultConfiguration()
	conf.ValidationMode = model.ValidationStrict
	doc, err := pdfcpu.ReadWithContext(ctx, bytes.NewReader(pdf[:revision.eof]), conf)
	if err != nil || doc.Read.RepairOffset != 0 || doc.Encrypt != nil || doc.Root == nil || doc.Size == nil {
		return nil, errPDFFormat
	}
	return doc, nil
}

func firstPDFPage(doc *model.Context, root types.Dict) (types.Dict, types.IndirectRef, error) {
	next := root["Pages"]
	for range 64 {
		ref, ok := next.(types.IndirectRef)
		if !ok {
			break
		}
		dict, err := doc.DereferenceDict(ref)
		if err != nil {
			break
		}
		if dict["Type"] == types.Name("Page") {
			return dict, ref, nil
		}
		if dict["Type"] != types.Name("Pages") {
			break
		}
		kids, err := doc.DereferenceArray(dict["Kids"])
		if err != nil || len(kids) == 0 {
			break
		}
		next = kids[0]
	}
	return nil, types.IndirectRef{}, errPDFFormat
}

func pdfText(s string) types.HexLiteral {
	var out strings.Builder
	out.WriteString("FEFF")
	for _, code := range utf16.Encode([]rune(s)) {
		fmt.Fprintf(&out, "%04X", code)
	}
	return types.HexLiteral(out.String())
}

// PrepareSigned adds the AcroForm field and widget in an incremental revision.
// contentsAt is the offset of the opening delimiter of the hex string.
func PrepareSigned(pdf []byte, signer, reason string) ([]byte, [4]int64, int64, error) {
	var ranges [4]int64
	rev, ok := findPDFRevision(pdf, len(pdf), 0)
	if !ok || len(bytes.Trim(pdf[rev.eof:], pdfWhitespace)) != 0 {
		return nil, ranges, 0, errPDFFormat
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	doc, err := readPDF(ctx, pdf, rev)
	if err != nil {
		return nil, ranges, 0, err
	}
	root, err := doc.Catalog()
	if err != nil || root["Type"] != types.Name("Catalog") {
		return nil, ranges, 0, errPDFFormat
	}
	perms, err := doc.DereferenceDict(root["Perms"])
	if err != nil || perms["DocMDP"] != nil || perms["UR3"] != nil {
		return nil, ranges, 0, errPDFFormat
	}
	page, pageRef, err := firstPDFPage(doc, root)
	if err != nil {
		return nil, ranges, 0, err
	}
	form, err := doc.DereferenceDict(root["AcroForm"])
	if err != nil || form["XFA"] != nil {
		return nil, ranges, 0, errPDFFormat
	}
	fields, err := doc.DereferenceArray(form["Fields"])
	if err != nil {
		return nil, ranges, 0, errPDFFormat
	}
	annots, err := doc.DereferenceArray(page["Annots"])
	if err != nil {
		return nil, ranges, 0, errPDFFormat
	}
	root, page = root.Clone().(types.Dict), page.Clone().(types.Dict)
	if form == nil {
		form = types.Dict{}
	} else {
		form = form.Clone().(types.Dict)
	}
	next := *doc.Size
	for n := range doc.Table {
		next = max(next, n+1)
	}
	if next < 1 || next > 1<<30 {
		return nil, ranges, 0, errPDFFormat
	}
	widget, sig := *types.NewIndirectRef(next, 0), *types.NewIndirectRef(next+1, 0)
	form["Fields"] = append(append(types.Array(nil), fields...), widget)
	flags, err := doc.Dereference(form["SigFlags"])
	if err != nil {
		return nil, ranges, 0, errPDFFormat
	}
	existingFlags, _ := flags.(types.Integer)
	form["SigFlags"] = existingFlags | 3
	root["AcroForm"] = form
	page["Annots"] = append(append(types.Array(nil), annots...), widget)

	var update bytes.Buffer
	update.WriteByte('\n')
	offsets := make(map[types.IndirectRef]int)
	writeHeader := func(ref types.IndirectRef) {
		offsets[ref] = len(pdf) + update.Len()
		fmt.Fprintf(&update, "%d %d obj\n", ref.ObjectNumber, ref.GenerationNumber)
	}
	writeHeader(*doc.Root)
	fmt.Fprintf(&update, "%s\nendobj\n", root.PDFString())
	writeHeader(pageRef)
	fmt.Fprintf(&update, "%s\nendobj\n", page.PDFString())
	writeHeader(widget)
	fmt.Fprintf(&update, "<< /Type /Annot /Subtype /Widget /FT /Sig /T (LabPass-%s) /F 132 /Rect [0 0 0 0] /P %s /V %s >>\nendobj\n", id(), pageRef.PDFString(), sig.PDFString())
	writeHeader(sig)
	fmt.Fprintf(&update, "<< /Type /Sig /Filter /Adobe.PPKLite /SubFilter /adbe.pkcs7.detached /Name %s /M (D:%sZ)", pdfText(signer).PDFString(), time.Now().UTC().Format("20060102150405"))
	if reason != "" {
		fmt.Fprintf(&update, " /Reason %s", pdfText(reason).PDFString())
	}
	update.WriteString(" /ByteRange [")
	rangeAt := update.Len()
	const slots = "0000000000 0000000000 0000000000 0000000000"
	update.WriteString(slots + "] /Contents ")
	contentsAt := int64(len(pdf) + update.Len())
	update.WriteString("<" + strings.Repeat("0", pdfContentsSize*2) + "> >>\nendobj\n")
	xref := len(pdf) + update.Len()
	update.WriteString("xref\n")
	var refs []types.IndirectRef
	for ref := range offsets {
		refs = append(refs, ref)
	}
	sort.Slice(refs, func(i, j int) bool { return refs[i].ObjectNumber < refs[j].ObjectNumber })
	for _, ref := range refs {
		fmt.Fprintf(&update, "%d 1\n%010d %05d n \n", ref.ObjectNumber, offsets[ref], ref.GenerationNumber)
	}
	trailer := types.Dict{"Size": types.Integer(next + 2), "Root": *doc.Root, "Prev": types.Integer(rev.xref)}
	if doc.Info != nil {
		trailer["Info"] = *doc.Info
	}
	if doc.ID != nil {
		trailer["ID"] = doc.ID
	}
	fmt.Fprintf(&update, "trailer\n%s\nstartxref\n%d\n%%%%EOF\n", trailer.PDFString(), xref)
	after := contentsAt + pdfContentsSize*2 + 2
	ranges = [4]int64{0, contentsAt, after, int64(len(pdf)+update.Len()) - after}
	numbers := fmt.Sprintf("%010d %010d %010d %010d", ranges[0], ranges[1], ranges[2], ranges[3])
	if len(numbers) != len(slots) {
		return nil, [4]int64{}, 0, errPDFFormat
	}
	copy(update.Bytes()[rangeAt:], numbers)
	out := make([]byte, 0, len(pdf)+update.Len())
	out = append(out, pdf...)
	return append(out, update.Bytes()...), ranges, contentsAt, nil
}

func Embed(pdf []byte, contentsAt int64, cms []byte) error {
	if len(cms) == 0 || len(cms) > pdfContentsSize {
		return errors.New("CMS kosong atau melebihi kapasitas 16 KiB.")
	}
	if contentsAt < 0 || contentsAt > int64(len(pdf))-pdfContentsSize*2-2 {
		return errPDFFormat
	}
	end := contentsAt + pdfContentsSize*2 + 1
	if pdf[contentsAt] != '<' || pdf[end] != '>' || len(bytes.Trim(pdf[contentsAt+1:end], "0")) != 0 {
		return errPDFFormat
	}
	hex.Encode(pdf[contentsAt+1:end], cms)
	return nil
}

func pdfDigest(pdf []byte, ranges [4]int64) [32]byte {
	hash := sha256.New()
	hash.Write(pdf[:ranges[1]])
	hash.Write(pdf[ranges[2] : ranges[2]+ranges[3]])
	return [32]byte(hash.Sum(nil))
}

// Read a direct dictionary entry while retaining its location in the source.
// The library's parsed objects alone do not expose the offsets of /Contents.
func rawPDFEntry(raw string, key string) (start, end int, ok bool) {
	s := skipPDFSpace(raw)
	if !strings.HasPrefix(s, "<<") {
		return 0, 0, false
	}
	s = s[2:]
	for {
		s = skipPDFSpace(s)
		if strings.HasPrefix(s, ">>") {
			return start, end, ok
		}
		k, err := model.ParseObject(&s)
		name, isName := k.(types.Name)
		if err != nil || !isName {
			return 0, 0, false
		}
		s = skipPDFSpace(s)
		at := len(raw) - len(s)
		_, err = model.ParseObject(&s)
		if err != nil {
			return 0, 0, false
		}
		if string(name) == key {
			if ok {
				return 0, 0, false
			}
			start, end, ok = at, len(raw)-len(s), true
		}
	}
}

func skipPDFSpace(s string) string {
	for {
		s = strings.TrimLeft(s, pdfWhitespace)
		if !strings.HasPrefix(s, "%") {
			return s
		}
		n := strings.IndexAny(s, "\r\n")
		if n < 0 {
			return ""
		}
		s = s[n+1:]
	}
}

func previousPDFRevision(pdf []byte, rev pdfRevision) (pdfRevision, bool, error) {
	tail := pdf[rev.xref:rev.footer]
	var raw string
	if bytes.HasPrefix(tail, []byte("xref")) {
		at := bytes.LastIndex(tail, []byte("trailer"))
		if at < 0 {
			return pdfRevision{}, false, errPDFFormat
		}
		raw = string(tail[at+len("trailer"):])
	} else {
		raw = string(tail[:min(len(tail), 1<<20)])
		if _, _, err := model.ParseObjectAttributes(&raw); err != nil {
			return pdfRevision{}, false, errPDFFormat
		}
	}
	obj, err := model.ParseObject(&raw)
	dict, ok := obj.(types.Dict)
	if err != nil || !ok {
		return pdfRevision{}, false, errPDFFormat
	}
	prev, ok := dict["Prev"].(types.Integer)
	if !ok || prev == 0 || int(prev) >= rev.xref {
		return pdfRevision{}, false, nil
	}
	older, found := findPDFRevision(pdf, rev.xref, int(prev))
	// Linearized PDFs can link to another xref section of the same revision.
	return older, found, nil
}

type pdfSignature struct {
	dict       types.Dict
	field, ref types.IndirectRef
}

func collectPDFSignatures(doc *model.Context) ([]pdfSignature, error) {
	root, err := doc.Catalog()
	if err != nil || root["Type"] != types.Name("Catalog") {
		return nil, errPDFFormat
	}
	form, err := doc.DereferenceDict(root["AcroForm"])
	if err != nil {
		return nil, errPDFFormat
	}
	var result []pdfSignature
	seen := make(map[types.IndirectRef]bool)
	count := 0
	var walk func(types.Object, types.Name, int) error
	walk = func(value types.Object, inherited types.Name, depth int) error {
		fields, err := doc.DereferenceArray(value)
		if err != nil || depth > 64 || len(fields) > 10000-count {
			return errPDFFormat
		}
		count += len(fields)
		for _, field := range fields {
			ref, indirect := field.(types.IndirectRef)
			if indirect {
				if seen[ref] {
					return errPDFFormat
				}
				seen[ref] = true
			}
			dict, err := doc.DereferenceDict(field)
			if err != nil || dict == nil {
				return errPDFFormat
			}
			ft := inherited
			if name, ok := dict["FT"].(types.Name); ok {
				ft = name
			}
			if ft == "Sig" && dict["V"] != nil {
				sig, _ := doc.DereferenceDict(dict["V"])
				sigRef, _ := dict["V"].(types.IndirectRef)
				result = append(result, pdfSignature{sig, ref, sigRef})
				if len(result) > 128 {
					return errPDFFormat
				}
			}
			if dict["Kids"] != nil {
				if err := walk(dict["Kids"], ft, depth+1); err != nil {
					return err
				}
			}
		}
		return nil
	}
	err = walk(form["Fields"], "", 0)
	return result, err
}

func signatureContentsSpan(pdf []byte, doc *model.Context, sig pdfSignature) (int64, int64, bool) {
	ref := sig.ref
	if ref.ObjectNumber == 0 {
		ref = sig.field
	}
	entry, ok := doc.FindTableEntryForIndRef(&ref)
	if !ok || entry.Free || entry.Compressed || entry.Offset == nil || entry.Generation == nil ||
		*entry.Generation != int(ref.GenerationNumber) || *entry.Offset < 0 || *entry.Offset >= int64(len(pdf)) {
		return 0, 0, false
	}
	base := *entry.Offset
	raw := string(pdf[base:min(int64(len(pdf)), base+(1<<20))])
	before := len(raw)
	n, g, err := model.ParseObjectAttributes(&raw)
	if err != nil || *n != int(ref.ObjectNumber) || *g != int(ref.GenerationNumber) {
		return 0, 0, false
	}
	base += int64(before - len(raw))
	if sig.ref.ObjectNumber == 0 {
		at, end, found := rawPDFEntry(raw, "V")
		if !found {
			return 0, 0, false
		}
		base += int64(at)
		raw = raw[at:end]
	}
	at, _, found := rawPDFEntry(raw, "Contents")
	if !found || !strings.HasPrefix(raw[at:], "<") || strings.HasPrefix(raw[at:], "<<") {
		return 0, 0, false
	}
	close := strings.IndexByte(raw[at:], '>')
	if close < 0 {
		return 0, 0, false
	}
	start := base + int64(at)
	return start, start + int64(close+1), true
}

func signatureRange(sig types.Dict, fileSize int, start, end int64) ([4]int64, bool) {
	var ranges [4]int64
	list, ok := sig["ByteRange"].(types.Array)
	if !ok || len(list) != 4 {
		return ranges, false
	}
	for i, entry := range list {
		n, ok := entry.(types.Integer)
		if !ok || n < 0 || int64(n) > int64(fileSize) {
			return ranges, false
		}
		ranges[i] = int64(n)
	}
	return ranges, ranges[0] == 0 && start > 0 && ranges[1] == start && ranges[2] == end &&
		ranges[3] > 0 && ranges[3] <= int64(fileSize)-end
}

func verifyPDFSignature(pdf []byte, sig pdfSignature, ranges [4]int64) SignatureResult {
	result := SignatureResult{Status: "Tidak valid", Integrity: "Gagal", Trust: "Belum ditetapkan"}
	contents, ok := sig.dict["Contents"].(types.HexLiteral)
	if !ok || len(contents) > 128<<10 || sig.dict["SubFilter"] != types.Name("adbe.pkcs7.detached") {
		return result
	}
	cms, err := contents.Bytes()
	if err != nil {
		return result
	}
	digest := pdfDigest(pdf, ranges)
	signer, err := lac.VerifySignedData(cms, digest[:])
	if err != nil {
		return result
	}
	cert, err := x509.ParseCertificate(signer.Certificate)
	if err != nil {
		return result
	}
	result.Status, result.Integrity = "Valid", "Valid"
	result.SignedBytes = ranges[2] + ranges[3]
	if result.SignedBytes < int64(len(pdf)) {
		result.Status = "Dokumen berubah setelah ditandatangani"
		result.Integrity = "Valid untuk revisi yang ditandatangani"
	}
	result.Signer, result.Fingerprint = cert.Subject.String(), lac.Fingerprint(cert.Raw)
	if cert.Subject.CommonName != "" {
		result.Signer = cert.Subject.CommonName
	}
	if date := sig.dict.StringLiteralEntry("M"); date != nil {
		result.SignedAt, _ = types.DateTime(string(*date), false)
	}
	return result
}

// VerifyPDF resolves each revision's form tree. A CMS is verified only when
// that revision contains the same field value and the gap is exactly its hex string.
func VerifyPDF(pdf []byte) ([]SignatureResult, error) {
	rev, ok := findPDFRevision(pdf, len(pdf), 0)
	if !ok {
		return nil, errPDFFormat
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	type candidate struct {
		sig    pdfSignature
		ranges [4]int64
		valid  bool
	}
	type signatureLocation struct {
		start, end int64
		object     types.IndirectRef
		field      types.IndirectRef
	}
	positions := make(map[signatureLocation]int)
	var candidates []candidate
	for depth := 0; ; depth++ {
		if depth >= 32 {
			return nil, errPDFFormat
		}
		doc, err := readPDF(ctx, pdf, rev)
		if err != nil {
			return nil, err
		}
		signatures, err := collectPDFSignatures(doc)
		if err != nil {
			return nil, err
		}
		for _, sig := range signatures {
			start, end, located := signatureContentsSpan(pdf[:rev.eof], doc, sig)
			location := signatureLocation{start: start, end: end, object: sig.ref}
			if sig.ref.ObjectNumber == 0 || !located {
				location.field = sig.field
			}
			index, exists := positions[location]
			if !exists {
				index = len(candidates)
				positions[location] = index
				candidates = append(candidates, candidate{sig: sig})
			}
			ranges, valid := signatureRange(sig.dict, len(pdf), start, end)
			signedEnd := ranges[2] + ranges[3]
			if located && valid && signedEnd >= int64(rev.eof) &&
				len(bytes.Trim(pdf[rev.eof:signedEnd], pdfWhitespace)) == 0 {
				candidates[index] = candidate{sig, ranges, true}
			}
		}
		older, found, err := previousPDFRevision(pdf, rev)
		if err != nil {
			return nil, err
		}
		if !found {
			break
		}
		rev = older
	}
	results := make([]SignatureResult, 0, len(candidates))
	for _, candidate := range candidates {
		if !candidate.valid {
			results = append(results, SignatureResult{Status: "Tidak valid", Integrity: "ByteRange tidak sesuai dengan Contents atau batas revisi", Trust: "Belum ditetapkan"})
			continue
		}
		results = append(results, verifyPDFSignature(pdf, candidate.sig, candidate.ranges))
	}
	return results, nil
}
