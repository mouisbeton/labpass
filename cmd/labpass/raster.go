package main

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"hash/crc32"
	"image"
	_ "image/gif"
	_ "image/jpeg"
	_ "image/png"
	"io"
	"math"
)

// photoSize reads the photo's width and height from its first bytes.
// shortcut: WebP is not decoded (no stdlib decoder), so it gets a square grid.
func photoSize(head []byte) (int, int) {
	c, _, err := image.DecodeConfig(bytes.NewReader(head))
	if err != nil || c.Width <= 0 || c.Height <= 0 {
		return 0, 0
	}
	return c.Width, c.Height
}

// photoGrid lays n bytes out in the smallest grid with the photo's aspect ratio.
func photoGrid(n, w, h int) (cols, rows int) {
	if w <= 0 || h <= 0 {
		w, h = 1, 1
	}
	cols = max(1, min(n, int(math.Ceil(math.Sqrt(float64(n)*float64(w)/float64(h))))))
	return cols, (n + cols - 1) / cols
}

// pngChunk emits one PNG chunk, including its type and CRC.
func pngChunk(w io.Writer, kind string, data []byte) error {
	var header [8]byte
	binary.BigEndian.PutUint32(header[:4], uint32(len(data)))
	copy(header[4:], kind)
	if _, err := w.Write(header[:]); err != nil {
		return err
	}
	if len(data) > 0 {
		if _, err := w.Write(data); err != nil {
			return err
		}
	}
	crc := crc32.Update(crc32.ChecksumIEEE(header[4:]), crc32.IEEETable, data)
	var trailer [4]byte
	binary.BigEndian.PutUint32(trailer[:], crc)
	_, err := w.Write(trailer[:])
	return err
}

type idatWriter struct{ w io.Writer }

func (d idatWriter) Write(p []byte) (int, error) {
	if err := pngChunk(d.w, "IDAT", p); err != nil {
		return 0, err
	}
	return len(p), nil
}

// rasterPNG streams 8-bit grayscale + alpha scanlines, including transparent
// cells after the last payload byte. Byte zero in the payload is opaque black.
func rasterPNG(w io.Writer, payload io.Reader, n, width, height int) error {
	if _, err := io.WriteString(w, "\x89PNG\r\n\x1a\n"); err != nil {
		return err
	}
	var hdr [13]byte
	binary.BigEndian.PutUint32(hdr[:4], uint32(width))
	binary.BigEndian.PutUint32(hdr[4:8], uint32(height))
	hdr[8], hdr[9] = 8, 4
	if err := pngChunk(w, "IHDR", hdr[:]); err != nil {
		return err
	}
	z := zlib.NewWriter(idatWriter{w})
	values := make([]byte, width)
	row := make([]byte, 1+2*width)
	for y := 0; y < height; y++ {
		used := min(n, width)
		if _, err := io.ReadFull(payload, values[:used]); err != nil {
			return err
		}
		for x, v := range values[:used] {
			row[1+2*x], row[2+2*x] = v, 255
		}
		clear(row[1+2*used:])
		if _, err := z.Write(row); err != nil {
			return err
		}
		n -= used
	}
	if err := z.Close(); err != nil {
		return err
	}
	return pngChunk(w, "IEND", nil)
}
