// Package lac reads and writes the portal's Python-compatible LAC1 container.
package lac

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rc4"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/hkdf"
	"golang.org/x/text/unicode/norm"
)

const Chunk = 1 << 20
const MaxSize = 100 * Chunk

var AppCiphers = [...]string{"aes-gcm", "des-cbc", "rc4"}
var ErrIntegrity = errors.New("integritas berkas atau kunci tidak valid")
var errKeySize = errors.New("kunci dan rahasia harus 32 byte")
var errContext = errors.New("konteks tidak boleh kosong")

type Context struct{ User, Item, Cipher string }

func (c Context) valid() bool { return c.User != "" && c.Item != "" && c.Cipher != "" }

func Random(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b
}
func expand(secret, salt, info []byte, n int) []byte {
	out := make([]byte, n)
	if _, err := io.ReadFull(hkdf.New(sha256.New, secret, salt, info), out); err != nil {
		panic(err)
	}
	return out
}
func Derive(password string, salt []byte) (login, kek []byte) {
	if len(salt) < 16 {
		panic("salt minimal 16 byte")
	}
	master := argon2.IDKey([]byte(norm.NFC.String(password)), salt, 3, 65536, 4, 32)
	defer clear(master)
	return expand(master, nil, []byte("labaccess/login"), 32), expand(master, nil, []byte("labaccess/kek"), 32)
}
func (c Context) bytes() []byte {
	var out []byte
	for _, s := range []string{c.User, c.Item, c.Cipher} {
		out = binary.BigEndian.AppendUint32(out, uint32(len(s)))
		out = append(out, s...)
	}
	return out
}
func gcm(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}
func Wrap(kek, secret []byte, c Context) ([]byte, error) {
	if len(kek) != 32 || len(secret) != 32 {
		return nil, errKeySize
	}
	if !c.valid() {
		return nil, errContext
	}
	a, err := gcm(kek)
	if err != nil {
		return nil, err
	}
	nonce := Random(12)
	return a.Seal(nonce, nonce, secret, c.bytes()), nil
}
func Unwrap(kek, wrapped []byte, c Context) ([]byte, error) {
	if len(kek) != 32 {
		return nil, errKeySize
	}
	if !c.valid() {
		return nil, errContext
	}
	if len(wrapped) != 60 {
		return nil, ErrIntegrity
	}
	a, err := gcm(kek)
	if err != nil {
		return nil, err
	}
	secret, err := a.Open(nil, wrapped[:12], wrapped[12:], c.bytes())
	if err != nil {
		return nil, ErrIntegrity
	}
	return secret, nil
}

type codec struct {
	name                  string
	secret, salt, context []byte
	aead                  cipher.AEAD
}

func newCodec(c Context, secret, salt []byte) (*codec, error) {
	if len(secret) != 32 {
		return nil, errKeySize
	}
	if !c.valid() {
		return nil, errContext
	}
	x := &codec{name: c.Cipher, secret: secret, salt: salt, context: c.bytes()}
	switch x.name {
	case "aes-gcm":
		key := expand(secret, salt, append([]byte("labaccess/item/"), x.context...), 32)
		var err error
		x.aead, err = gcm(key)
		clear(key)
		if err != nil {
			return nil, err
		}
	case "aes-cbc", "des-cbc", "rc4":
	default:
		return nil, errors.New("algoritma tidak dikenal")
	}
	return x, nil
}
func (x *codec) keys(index uint32) ([]byte, []byte) {
	label, n := x.name, 32
	if label == "des-cbc" {
		label, n = "des", 8
	}
	info := append([]byte("labaccess/"+label+"/"), x.context...)
	material := expand(x.secret, x.salt, binary.BigEndian.AppendUint64(info, uint64(index)), n+32)
	return material[:n], material[n:]
}

// A variable so tests can prove CBC decryption never starts before the HMAC check.
var blockFor = func(name string, key []byte) (cipher.Block, error) {
	if name == "des-cbc" {
		return des.NewCipher(key)
	}
	return aes.NewCipher(key)
}

func streamXOR(key, data []byte) ([]byte, error) {
	s, err := rc4.NewCipher(key)
	if err != nil {
		return nil, err
	}
	var drop [3072]byte
	s.XORKeyStream(drop[:], drop[:])
	out := make([]byte, len(data))
	s.XORKeyStream(out, data)
	return out, nil
}
func mac(key, ctx, header, body []byte) []byte {
	h := hmac.New(sha256.New, key)
	h.Write(ctx)
	h.Write(header)
	h.Write(body)
	return h.Sum(nil)
}
func header(index uint32, last bool, size int) []byte {
	b := make([]byte, 9)
	binary.BigEndian.PutUint32(b, index)
	if last {
		b[4] = 1
	}
	binary.BigEndian.PutUint32(b[5:], uint32(size))
	return b
}
func nonceFor(index uint32) []byte {
	b := make([]byte, 12)
	binary.BigEndian.PutUint32(b[8:], index)
	return b
}
func (x *codec) seal(out, data []byte, index uint32, last bool) ([]byte, error) {
	if x.aead != nil {
		h := header(index, last, len(data))
		return x.aead.Seal(append(out, h...), nonceFor(index), data, bytes.Join([][]byte{x.context, h}, nil)), nil
	}
	key, mk := x.keys(index)
	var body []byte
	if x.name == "rc4" {
		var err error
		body, err = streamXOR(key, data)
		if err != nil {
			return nil, err
		}
	} else {
		block, err := blockFor(x.name, key)
		if err != nil {
			return nil, err
		}
		bs := block.BlockSize()
		pad := bs - len(data)%bs
		body = make([]byte, bs+len(data)+pad)
		copy(body, Random(bs))
		copy(body[bs:], data)
		copy(body[bs+len(data):], bytes.Repeat([]byte{byte(pad)}, pad))
		cipher.NewCBCEncrypter(block, body[:bs]).CryptBlocks(body[bs:], body[bs:])
	}
	h := header(index, last, len(body))
	tag := mac(mk, x.context, h, body)
	return append(append(append(out, h...), body...), tag...), nil
}
func Encrypt(data, secret []byte, c Context) ([]byte, error) {
	salt := Random(16)
	x, err := newCodec(c, secret, salt)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, 20+len(data)+(len(data)/Chunk+1)*80)
	out = append(append(out, "LAC1"...), salt...)
	for i := uint32(0); ; i++ {
		n := min(len(data), Chunk)
		last := n == len(data)
		out, err = x.seal(out, data[:n], i, last)
		if err != nil || last {
			return out, err
		}
		data = data[n:]
	}
}
func (x *codec) open(h, body, tag []byte, index uint32) ([]byte, error) {
	if x.aead != nil {
		// Body and tag are consecutive slices of the input container.
		return x.aead.Open(nil, nonceFor(index), body[:len(body)+len(tag)], bytes.Join([][]byte{x.context, h}, nil))
	}
	key, mk := x.keys(index)
	if !hmac.Equal(mac(mk, x.context, h, body), tag) {
		return nil, ErrIntegrity
	}
	if x.name == "rc4" {
		return streamXOR(key, body)
	}
	block, err := blockFor(x.name, key)
	if err != nil {
		return nil, err
	}
	bs := block.BlockSize()
	if len(body) < 2*bs || len(body)%bs != 0 {
		return nil, ErrIntegrity
	}
	plain := make([]byte, len(body)-bs)
	cipher.NewCBCDecrypter(block, body[:bs]).CryptBlocks(plain, body[bs:])
	pad := int(plain[len(plain)-1])
	if pad < 1 || pad > bs || !bytes.Equal(plain[len(plain)-pad:], bytes.Repeat([]byte{byte(pad)}, pad)) {
		return nil, ErrIntegrity
	}
	return plain[:len(plain)-pad], nil
}

// Walk verifies each chunk and supplies its plaintext and ciphertext payload.
// Offset identifies the first payload byte in the original stream.
func Walk(r io.Reader, secret []byte, c Context, visit func(plain, payload []byte, offset int64) error) error {
	var prefix [20]byte
	if _, err := io.ReadFull(r, prefix[:]); err != nil || string(prefix[:4]) != "LAC1" {
		return ErrIntegrity
	}
	x, err := newCodec(c, secret, prefix[4:])
	if err != nil {
		return err
	}
	tagSize := 32
	if x.aead != nil {
		tagSize = 16
	}
	buffer := make([]byte, 0)
	offset := int64(len(prefix))
	for i := uint32(0); ; i++ {
		var h [9]byte
		if _, err = io.ReadFull(r, h[:]); err != nil {
			return ErrIntegrity
		}
		n := int64(binary.BigEndian.Uint32(h[5:]))
		if binary.BigEndian.Uint32(h[:]) != i || h[4] > 1 || n > Chunk+32 {
			return ErrIntegrity
		}
		size := int(n) + tagSize
		if cap(buffer) < size {
			buffer = make([]byte, size)
		}
		buffer = buffer[:size]
		if _, err = io.ReadFull(r, buffer); err != nil {
			return ErrIntegrity
		}
		body := buffer[:n]
		plain, err := x.open(h[:], body, buffer[n:], i)
		if err != nil || len(plain) > Chunk || (h[4] == 0 && len(plain) != Chunk) {
			return ErrIntegrity
		}
		skip := 0
		switch c.Cipher {
		case "des-cbc":
			skip = des.BlockSize
		case "aes-cbc":
			skip = aes.BlockSize
		}
		if err = visit(plain, body[skip:], offset+9+int64(skip)); err != nil {
			return err
		}
		offset += int64(9 + size)
		if h[4] == 1 {
			var tail [1]byte
			if _, err = io.ReadFull(r, tail[:]); err != io.EOF {
				return ErrIntegrity
			}
			return nil
		}
	}
}
func Decrypt(blob, secret []byte, c Context) ([]byte, error) {
	var out bytes.Buffer
	err := Walk(bytes.NewReader(blob), secret, c, func(plain, payload []byte, offset int64) error { _, err := out.Write(plain); return err })
	if err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}
