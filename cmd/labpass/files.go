package main

import (
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"labpass/internal/lac"
)

type fileRow struct {
	ID, Name, Date, Hash string
	PDF                  bool
}

func metadata(q reader, u identity, item, name string) (fileMeta, error) {
	var m fileMeta
	raw, err := loadRecord(q, u, item+"/meta", name)
	if errors.Is(err, sql.ErrNoRows) {
		err = q.QueryRow("SELECT filename_enc,mime_type_enc FROM items WHERE user_id=? AND id=?", u.User, item).Scan(&m.Filename, &m.MIME)
	} else if err == nil {
		err = json.Unmarshal(raw, &m)
	}
	return m, err
}
func (s *server) dashboard(w http.ResponseWriter, r *http.Request, u identity) error {
	rows, err := s.db.Query("SELECT id,CAST(created_at AS TEXT),sha256_orig FROM items WHERE user_id=? ORDER BY created_at DESC,rowid DESC", u.User)
	if err != nil {
		return err
	}
	defer rows.Close()
	var files []fileRow
	for rows.Next() {
		var f fileRow
		if err = rows.Scan(&f.ID, &f.Date, &f.Hash); err != nil {
			return err
		}
		files = append(files, f)
	}
	if err = rows.Err(); err != nil {
		return err
	}
	for i, f := range files {
		meta, err := metadata(s.db, u, f.ID, "aes-gcm")
		if err != nil {
			files[i].Name = f.ID
		} else {
			files[i].Name = meta.Filename
			files[i].PDF = pdfFileType(meta)
		}
	}
	var name string
	if err = s.db.QueryRow("SELECT username FROM users WHERE id=?", u.User).Scan(&name); err != nil {
		return err
	}
	return s.render(w, r, "dashboard", page{"User": name, "Files": files})
}
func (s *server) upload(w http.ResponseWriter, r *http.Request, u identity) error {
	r.Body = http.MaxBytesReader(w, r.Body, lac.MaxSize+(64<<10))
	mr, err := r.MultipartReader()
	if err != nil {
		return bad("Pilih berkas untuk diunggah.")
	}
	var data []byte
	var meta fileMeta
	source, token := "upload", ""
	for {
		part, err := mr.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			return bad("Unggahan tidak valid atau melebihi 100 MiB.")
		}
		switch part.FormName() {
		case "file":
			if data != nil || part.FileName() == "" {
				return bad("Pilih satu berkas.")
			}
			data, err = io.ReadAll(io.LimitReader(part, lac.MaxSize+1))
			if len(data) > lac.MaxSize {
				return problem{413, "Ukuran maksimum 100 MiB."}
			}
			if err != nil {
				return bad("Unggahan terputus.")
			}
			typ := part.Header.Get("Content-Type")
			if typ == "" {
				typ = http.DetectContentType(data)
			}
			meta = fileMeta{filepath.Base(strings.ReplaceAll(part.FileName(), "\\", "/")), typ}
		case "source", "csrf_token":
			v, err := io.ReadAll(io.LimitReader(part, 256))
			if err != nil || len(v) == 256 {
				return bad("Formulir tidak valid.")
			}
			if part.FormName() == "source" {
				source = string(v)
			} else {
				token = string(v)
			}
		default:
			return bad("Kolom formulir tidak dikenal.")
		}
	}
	if err = s.csrf(r, token); err != nil {
		return err
	}
	if len(data) == 0 {
		return bad("Berkas kosong.")
	}
	if !slices.Contains([]string{"upload", "photo", "video"}, source) {
		return bad("Sumber tidak dikenal.")
	}
	if source == "photo" && http.DetectContentType(data) != "image/jpeg" {
		return bad("Format foto harus JPEG.")
	}
	if source == "video" && !strings.HasPrefix(meta.MIME, "video/") {
		return bad("Format video tidak valid.")
	}
	if _, err = s.saveFile(u, meta, source, data); err != nil {
		return err
	}
	flash(w, r, "Berkas dienkripsi dan disimpan dengan 3 algoritma (AES-GCM, DES-CBC, RC4).")
	return redirect(w, r, "/dashboard")
}
func (s *server) download(w http.ResponseWriter, r *http.Request, u identity) error {
	item, name := r.PathValue("id"), r.PathValue("cipher")
	if !slices.Contains(lac.AppCiphers[:], name) {
		return sql.ErrNoRows
	}
	copy, err := s.ownedCopy(u, item, name)
	if err != nil {
		return err
	}
	if strings.HasSuffix(r.URL.Path, "/encrypted") {
		f, err := os.Open(copy.path)
		if err != nil {
			return err
		}
		defer f.Close()
		w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": item + "." + name + ".enc"}))
		w.Header().Set("Content-Type", "application/octet-stream")
		_, err = io.Copy(w, f)
		return err
	}
	data, meta, err := s.openOwnedCopy(u, item, name, copy)
	if err != nil {
		return err
	}
	defer clear(data)
	typ, params, err := mime.ParseMediaType(meta.MIME)
	if err != nil {
		typ = "application/octet-stream"
	} else {
		typ = mime.FormatMediaType(typ, params)
	}
	w.Header().Set("Content-Type", typ)
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": meta.Filename}))
	_, err = w.Write(data)
	return err
}

type ownedCopy struct {
	path, hash string
	wrapped    []byte
}

func (s *server) ownedCopy(u identity, item, name string) (copy ownedCopy, err error) {
	err = s.db.QueryRow("SELECT c.blob_path,i.sha256_orig,w.wrapped_secret FROM items i JOIN copies c ON i.id=c.item_id JOIN wrapped_keys w ON w.item_id=i.id AND w.cipher=c.cipher WHERE i.user_id=? AND i.id=? AND c.cipher=?", u.User, item, name).Scan(&copy.path, &copy.hash, &copy.wrapped)
	if err == nil {
		copy.path, err = s.path(copy.path)
	}
	return copy, err
}

func (s *server) openOwnedCopy(u identity, item, name string, copy ownedCopy) ([]byte, fileMeta, error) {
	blob, err := os.ReadFile(copy.path)
	if err != nil {
		return nil, fileMeta{}, err
	}
	ctx := lac.Context{User: u.User, Item: item, Cipher: name}
	secret, err := lac.Unwrap(u.Key, copy.wrapped, ctx)
	if err != nil {
		return nil, fileMeta{}, problem{422, "Kunci salinan tidak valid."}
	}
	defer clear(secret)
	data, err := lac.Decrypt(blob, secret, ctx)
	if err != nil {
		return nil, fileMeta{}, problem{422, "Integritas berkas gagal diverifikasi."}
	}
	digest := sha256.Sum256(data)
	if subtle.ConstantTimeCompare([]byte(hex.EncodeToString(digest[:])), []byte(copy.hash)) != 1 {
		clear(data)
		return nil, fileMeta{}, problem{422, "SHA-256 berkas tidak cocok."}
	}
	meta, err := metadata(s.db, u, item, name)
	if err != nil {
		clear(data)
		return nil, fileMeta{}, err
	}
	return data, meta, nil
}
func (s *server) deleteItem(w http.ResponseWriter, r *http.Request, u identity) error {
	if err := s.remove(u.User, r.PathValue("id")); err != nil {
		return err
	}
	flash(w, r, "Berkas beserta ketiga salinannya telah dihapus.")
	return redirect(w, r, "/dashboard")
}
