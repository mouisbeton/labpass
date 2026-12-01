package main

import (
	"bytes"
	"errors"
	"io"
	"mime"
	"net/http"
	"path/filepath"
	"strings"

	"labpass/internal/lac"
)

const pdfMIME = "application/pdf"

func pdfFileType(meta fileMeta) bool {
	typ, _, _ := mime.ParseMediaType(meta.MIME)
	return typ == pdfMIME || strings.EqualFold(filepath.Ext(meta.Filename), ".pdf")
}

func (s *server) openOwnedPDF(u identity, item string) ([]byte, fileMeta, error) {
	const cipher = "aes-gcm"
	copy, err := s.ownedCopy(u, item, cipher)
	if err != nil {
		return nil, fileMeta{}, err
	}
	return s.openOwnedCopy(u, item, cipher, copy)
}

func (s *server) signPDFItem(w http.ResponseWriter, r *http.Request, u identity) error {
	item := r.PathValue("id")
	pdf, meta, err := s.openOwnedPDF(u, item)
	if err != nil {
		return err
	}
	defer clear(pdf)
	if !bytes.HasPrefix(pdf, []byte("%PDF-")) {
		return bad("Hanya berkas PDF yang dapat ditandatangani.")
	}
	var username string
	if err := s.db.QueryRow("SELECT username FROM users WHERE id=?", u.User).Scan(&username); err != nil {
		return err
	}
	signed, ranges, contents, err := PrepareSigned(pdf, username, "")
	if err != nil {
		return problem{422, err.Error()}
	}
	defer clear(signed)
	if len(signed) > lac.MaxSize {
		return problem{413, "Ukuran PDF setelah ditandatangani melebihi 100 MiB."}
	}
	key, err := loadSigningKey(s.db, u)
	if errors.Is(err, errNoSigningKey) {
		if field(r, "confirm_signing_key") != "yes" {
			return s.render(w, r, "sign-confirm", page{"User": u.User, "ID": item, "Name": meta.Filename})
		}
		key, err = s.createSigningKey(u)
	}
	if err != nil {
		var issue problem
		if errors.As(err, &issue) {
			return issue
		}
		return problem{422, "Kunci tanda tangan tidak dapat disiapkan."}
	}
	digest := pdfDigest(signed, ranges)
	cms, err := lac.BuildSignedData(key.Private, key.Certificate, digest[:])
	if err != nil {
		return problem{422, "CMS untuk tanda tangan tidak dapat dibuat."}
	}
	if err := Embed(signed, contents, cms); err != nil {
		return problem{422, err.Error()}
	}
	name := meta.Filename
	if ext := filepath.Ext(name); strings.EqualFold(ext, ".pdf") {
		name = strings.TrimSuffix(name, ext)
	}
	newItem, err := s.saveFile(u, fileMeta{Filename: name + ".signed.pdf", MIME: pdfMIME}, "signed", signed)
	if err != nil {
		return err
	}
	flash(w, r, "PDF bertanda tangan tersimpan sebagai berkas baru.")
	return redirect(w, r, "/inspect/"+newItem)
}

func (s *server) verifyPDFItem(w http.ResponseWriter, r *http.Request, u identity) error {
	item := r.PathValue("id")
	pdf, meta, err := s.openOwnedPDF(u, item)
	if err != nil {
		return err
	}
	defer clear(pdf)
	return s.renderPDFVerification(w, r, u, pdf, meta.Filename, u.User, "/inspect/"+item, "/download/"+item+"/aes-gcm")
}

func (s *server) renderPDFVerification(w http.ResponseWriter, r *http.Request, u identity, pdf []byte, name, owner, preview, download string) error {
	p := page{"User": u.User, "Name": name, "Upload": owner == "", "Preview": preview, "Download": download, "Size": len(pdf)}
	if !bytes.HasPrefix(pdf, []byte("%PDF-")) {
		p["Error"], p["Status"] = "Pilih berkas PDF untuk diverifikasi.", http.StatusBadRequest
		return s.render(w, r, "verify", p)
	}
	results, err := VerifyPDF(pdf)
	if err != nil {
		p["Error"], p["Status"] = err.Error(), http.StatusUnprocessableEntity
		return s.render(w, r, "verify", p)
	}
	if owner != "" && len(results) != 0 {
		info, has, err := signingKeyInfo(s.db, owner)
		if err != nil {
			return err
		}
		if has {
			for i := range results {
				if results[i].Fingerprint == "" {
					continue
				}
				results[i].SignerMismatch = results[i].Fingerprint != info.Fingerprint
				if !results[i].SignerMismatch {
					results[i].Trust = "Cocok dengan sertifikat pemilik di LabPass"
				}
			}
		}
	}
	p["Results"], p["Verified"] = results, true
	return s.render(w, r, "verify", p)
}

func (s *server) verifyPDFUpload(w http.ResponseWriter, r *http.Request, u identity) error {
	p := page{"User": u.User, "Upload": true}
	if r.Method != http.MethodPost {
		return s.render(w, r, "verify", p)
	}
	pdf, name, err := s.verificationUpload(w, r)
	if err != nil {
		var issue problem
		if errors.As(err, &issue) {
			p["Error"], p["Status"] = issue.message, issue.status
			return s.render(w, r, "verify", p)
		}
		return err
	}
	defer clear(pdf)
	return s.renderPDFVerification(w, r, u, pdf, name, "", "", "")
}

func (s *server) verificationUpload(w http.ResponseWriter, r *http.Request) ([]byte, string, error) {
	r.Body = http.MaxBytesReader(w, r.Body, lac.MaxSize+(64<<10))
	multipart, err := r.MultipartReader()
	if err != nil {
		return nil, "", bad("Formulir unggahan PDF tidak valid.")
	}
	var data []byte
	var name, token string
	csrfSeen := false
	for {
		part, err := multipart.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			var limit *http.MaxBytesError
			if errors.As(err, &limit) {
				return nil, "", problem{413, "Ukuran maksimum 100 MiB."}
			}
			return nil, "", bad("Formulir unggahan PDF tidak valid.")
		}
		switch part.FormName() {
		case "file":
			if name != "" || part.FileName() == "" {
				return nil, "", bad("Pilih satu berkas PDF.")
			}
			name = filepath.Base(strings.ReplaceAll(part.FileName(), "\\", "/"))
			data, err = io.ReadAll(io.LimitReader(part, lac.MaxSize+1))
			var limit *http.MaxBytesError
			if len(data) > lac.MaxSize || errors.As(err, &limit) {
				return nil, "", problem{413, "Ukuran maksimum 100 MiB."}
			}
			if err != nil {
				return nil, "", bad("Unggahan PDF terputus.")
			}
		case "csrf_token":
			if csrfSeen {
				return nil, "", bad("Formulir unggahan PDF tidak valid.")
			}
			csrfSeen = true
			value, err := io.ReadAll(io.LimitReader(part, 256))
			if err != nil || len(value) == 256 {
				return nil, "", bad("Formulir unggahan PDF tidak valid.")
			}
			token = string(value)
		default:
			return nil, "", bad("Kolom formulir tidak dikenal.")
		}
	}
	if err := s.csrf(r, token); err != nil {
		return nil, "", err
	}
	if len(data) == 0 {
		return nil, "", bad("Pilih berkas PDF yang tidak kosong.")
	}
	return data, name, nil
}
