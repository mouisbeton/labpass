package main

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"image"
	"image/png"
	"labpass/internal/lac"
	"math"
	"net/url"
	"os"
	"strings"
	"testing"
)

func TestPhotoGrid(t *testing.T) {
	for _, c := range []struct{ n, w, h int }{
		{9216, 640, 480}, {9216, 480, 640}, {9216, 0, 0}, {8, 4000, 3000}, {3 << 20, 4000, 1},
	} {
		cols, rows := photoGrid(c.n, c.w, c.h)
		if cols < 1 || cols*rows < c.n || cols*(rows-1) >= c.n {
			t.Fatal("grid does not fit tightly", c, cols, rows)
		}
		want := 1.0
		if c.w > 0 {
			want = float64(c.w) / float64(c.h)
		}
		if got := float64(cols) / float64(rows); rows >= 10 && math.Abs(got/want-1) > 0.05 {
			t.Fatal("wrong shape", c, cols, rows)
		}
	}
}

func TestStoredPhotoRasters(t *testing.T) {
	s := fixture(t)
	owner := s.client(t)
	owner.login("legacy.student", oldPass, 303)
	var user string
	check(t, s.db.QueryRow("SELECT id FROM users").Scan(&user))
	u, err := s.verify(user, oldPass)
	check(t, err)
	// Random pixels keep the PNG above one LAC1 chunk.
	photo := image.NewNRGBA(image.Rect(0, 0, 1000, 400))
	rand.Read(photo.Pix)
	var buf bytes.Buffer
	check(t, png.Encode(&buf, photo))
	plain := buf.Bytes()
	if len(plain) <= lac.Chunk {
		t.Fatal("photo must span more than one chunk", len(plain))
	}
	id, err := s.saveFile(u, fileMeta{"test.png", "image/png"}, "upload", plain)
	check(t, err)
	page := string(owner.get("/inspect/"+id, 200))
	if !strings.Contains(page, "aspect-ratio: 1000 / 400") || !strings.Contains(page, `class="photo-original"`) {
		t.Fatal("photo shape missing from inspect page")
	}
	other := s.client(t)
	other.post("/register", "/register", url.Values{"username": {"photo.other"}, "password": {oldPass}, "password_confirm": {oldPass}, "consent": {"yes"}, "age_confirmed": {"yes"}}, 303)
	other.login("photo.other", oldPass, 303)
	var corrupt string
	var grid image.Rectangle
	for _, name := range lac.AppCiphers {
		route := "/inspect/" + id + "/" + name + "/raster.png"
		s.client(t).get(route, 303)
		other.get(route, 404)
		img, err := png.Decode(bytes.NewReader(owner.get(route, 200)))
		check(t, err)
		cols, rows := img.Bounds().Dx(), img.Bounds().Dy()
		if grid.Empty() {
			grid = img.Bounds()
		} else if img.Bounds() != grid {
			t.Fatal("copies use different grids", grid, img.Bounds())
		}
		if shape := float64(cols) / float64(rows); math.Abs(shape-2.5) > 0.05 {
			t.Fatal("raster is not the photo's shape", cols, rows)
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
		chunks := (len(plain) + lac.Chunk - 1) / lac.Chunk
		if name == "des-cbc" && len(payload) != len(plain)+8*(chunks-1)+8-len(plain)%8 {
			t.Fatal("DES padding missing")
		}
		if len(payload) > cols*rows {
			t.Fatal("payload does not fit the grid", len(payload), cols*rows)
		}
		for i := 0; i < cols*rows; i++ {
			r, g, b, a := img.At(i%cols, i/cols).RGBA()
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
