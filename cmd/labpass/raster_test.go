package main

import (
	"bytes"
	"encoding/binary"
	"image/png"
	"labpass/internal/lac"
	"net/url"
	"os"
	"testing"
)

func TestStoredPhotoRasters(t *testing.T) {
	s := fixture(t)
	owner := s.client(t)
	owner.login("legacy.student", oldPass, 303)
	var user string
	check(t, s.db.QueryRow("SELECT id FROM users").Scan(&user))
	u, err := s.verify(user, oldPass)
	check(t, err)
	// Cross both a LAC1 chunk boundary and a raster row boundary.
	plain := bytes.Repeat([]byte{0xbc}, lac.Chunk+1023)
	id, err := s.saveFile(u, fileMeta{"test.jpg", "image/jpeg"}, "photo", plain)
	check(t, err)
	other := s.client(t)
	other.post("/register", "/register", url.Values{"username": {"photo.other"}, "password": {oldPass}, "password_confirm": {oldPass}, "consent": {"yes"}, "age_confirmed": {"yes"}}, 303)
	other.login("photo.other", oldPass, 303)
	var corrupt string
	for _, name := range lac.AppCiphers {
		route := "/inspect/" + id + "/" + name + "/raster.png"
		s.client(t).get(route, 303)
		other.get(route, 404)
		img, err := png.Decode(bytes.NewReader(owner.get(route, 200)))
		check(t, err)
		if img.Bounds().Dx() != 1024 || img.Bounds().Dy() != 1026 {
			t.Fatal("wrong common dimensions", img.Bounds())
		}
		var stored string
		check(t, s.db.QueryRow("SELECT blob_path FROM copies WHERE item_id=? AND cipher=?", id, name).Scan(&stored))
		path, err := s.path(stored)
		check(t, err)
		blob, err := os.ReadFile(path)
		check(t, err)
		if name == "aes-gcm" {
			corrupt = path
		}
		payload := []byte{}
		tag := 32
		if name == "aes-gcm" {
			tag = 16
		}
		for pos := 20; pos < len(blob); {
			n := int(binary.BigEndian.Uint32(blob[pos+5 : pos+9]))
			start := pos + 9
			end := start + n
			if name == "des-cbc" {
				start += 8
			}
			payload = append(payload, blob[start:end]...)
			pos = end + tag
		}
		if name == "des-cbc" && len(payload) != len(plain)+9 {
			t.Fatal("DES padding missing")
		}
		for i := 0; i < img.Bounds().Dx()*img.Bounds().Dy(); i++ {
			r, g, b, a := img.At(i%1024, i/1024).RGBA()
			if i >= len(payload) {
				if a != 0 {
					t.Fatal("opaque tail", i)
				}
				continue
			}
			if r != uint32(payload[i])*257 || r != g || r != b || a != 65535 {
				t.Fatal(name, i)
			}
		}
	}
	blob, err := os.ReadFile(corrupt)
	check(t, err)
	blob[len(blob)-1] ^= 1
	check(t, os.WriteFile(corrupt, blob, 0600))
	owner.get("/inspect/"+id+"/aes-gcm/raster.png", 422)
}
