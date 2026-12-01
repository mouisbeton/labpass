package main

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"io"

	"encoding/hex"
	"labpass/internal/lac"
	"mime"
	"net/http"
	"os"
	"slices"
)

func (s *server) profileBlob(w http.ResponseWriter, r *http.Request, u identity) error {
	name := r.URL.Query().Get("cipher")
	if !slices.Contains(lac.AppCiphers[:], name) {
		return sql.ErrNoRows
	}
	var blob []byte
	err := s.db.QueryRow("SELECT blob FROM records WHERE user_id=? AND record_id='profile' AND cipher=?", u.User, name).Scan(&blob)
	if err != nil {
		return err
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", "attachment; filename=profil."+name+".enc")
	_, err = w.Write(blob)
	return err
}

type panel struct {
	Name, Hash, Sample   string
	Size, Payload, Plain int
}
type verifiedCopy struct {
	panel
	file  *os.File
	parts []io.Reader
	head  []byte // first decrypted chunk, for photoSize
}

func photoType(value string) bool {
	typ, _, _ := mime.ParseMediaType(value)
	return slices.Contains([]string{"image/jpeg", "image/png", "image/gif", "image/webp"}, typ)
}
func (s *server) verifyCopy(u identity, item, name string) (result *verifiedCopy, err error) {
	var path, original string
	var wrapped []byte
	err = s.db.QueryRow("SELECT c.blob_path,i.sha256_orig,k.wrapped_secret FROM copies c JOIN items i ON c.item_id=i.id JOIN wrapped_keys k ON k.item_id=i.id AND k.cipher=c.cipher WHERE i.user_id=? AND i.id=? AND c.cipher=?", u.User, item, name).Scan(&path, &original, &wrapped)
	if err != nil {
		return nil, err
	}
	path, err = s.path(path)
	if err != nil {
		return nil, err
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			f.Close()
		}
	}()
	ctx := lac.Context{User: u.User, Item: item, Cipher: name}
	secret, err := lac.Unwrap(u.Key, wrapped, ctx)
	if err != nil {
		return nil, problem{422, "Kunci rusak."}
	}
	defer clear(secret)
	raw, decoded := sha256.New(), sha256.New()
	v := &verifiedCopy{panel: panel{Name: name}, file: f}
	err = lac.Walk(io.TeeReader(f, raw), secret, ctx, func(plain, payload []byte, offset int64) error {
		decoded.Write(plain)
		if v.head == nil {
			v.head = bytes.Clone(plain)
		}
		v.Plain += len(plain)
		v.Payload += len(payload)
		if v.Plain > lac.MaxSize {
			return lac.ErrIntegrity
		}
		v.parts = append(v.parts, io.NewSectionReader(f, offset, int64(len(payload))))
		if v.Sample == "" {
			v.Sample = hex.EncodeToString(payload[:min(64, len(payload))])
		}
		return nil
	})
	if err != nil || hex.EncodeToString(decoded.Sum(nil)) != original {
		return nil, problem{422, "Salinan gagal diverifikasi."}
	}
	v.Hash = hex.EncodeToString(raw.Sum(nil))
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	v.Size = int(info.Size())
	return v, nil
}
func (s *server) inspect(w http.ResponseWriter, r *http.Request, u identity) error {
	item := r.PathValue("id")
	meta, err := metadata(s.db, u, item, "aes-gcm")
	if err != nil {
		return err
	}
	var panels []panel
	hashes := map[string]bool{}
	photo := photoType(meta.MIME)
	width, height := 0, 0
	for _, name := range lac.AppCiphers {
		v, err := s.verifyCopy(u, item, name)
		if err != nil {
			return err
		}
		v.file.Close()
		if photo && width == 0 {
			width, height = photoSize(v.head)
		}
		panels = append(panels, v.panel)
		hashes[v.Hash] = true
	}
	measured, err := s.points(u.User, item)
	if err != nil {
		return err
	}
	return s.render(w, r, "inspect", page{"User": u.User, "ID": item, "Name": meta.Filename, "URL": "/download/" + item + "/aes-gcm", "PDF": pdfFileType(meta), "Photo": photo, "Width": width, "Height": height, "Panels": panels, "Different": len(hashes) == 3, "Verdict": verdict(measured)})
}
func (s *server) raster(w http.ResponseWriter, r *http.Request, u identity) error {
	item, name := r.PathValue("id"), r.PathValue("cipher")
	if !slices.Contains(lac.AppCiphers[:], name) {
		return sql.ErrNoRows
	}
	meta, err := metadata(s.db, u, item, "aes-gcm")
	if err != nil {
		return err
	}
	if !photoType(meta.MIME) {
		return sql.ErrNoRows
	}
	v, err := s.verifyCopy(u, item, name)
	if err != nil {
		return err
	}
	defer v.file.Close()
	// DES-CBC has the longest payload: each complete 1 MiB chunk adds
	// eight padding bytes and the final chunk gets PKCS#7 padding.
	chunks := max(1, (v.Plain+lac.Chunk-1)/lac.Chunk)
	longest := v.Plain + 8*(chunks-1) + (8 - v.Plain%8)
	pw, ph := photoSize(v.head)
	cols, rows := photoGrid(longest, pw, ph)
	w.Header().Set("Content-Type", "image/png")
	return rasterPNG(w, io.MultiReader(v.parts...), v.Payload, cols, rows)
}
