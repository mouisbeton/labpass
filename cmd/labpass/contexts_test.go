package main

// Tests for the contexts that bind grants and share-key copies to their share,
// item and holder, and for the sharing flow built on them.
//
// These tests do not use the database or the HTTP handlers (portal_test.go
// covers those). The flow tests repeat the crypto steps of approveShare,
// shareImport, the shared viewer and rewrap() with the same lac functions and
// the same context functions, so they will not notice if a handler changes
// which context it passes.
//
// The contexts are unique because of these invariants:
//   - share and item ids come from id(): 32 lowercase hex characters, never '/';
//   - record_id is only "profile" or "<item id>/meta";
//   - so nothing wrapped under a KEK, except share-key copies, has an Item
//     starting with "share/".
//
// The context strings are bound into every stored grant and key copy:
// changing them makes all existing rows fail to unwrap. TestContextsArePinned
// fails first, on purpose.
//
// Helper names start with "flow" to avoid clashing with portal_test.go.

import (
	"bytes"
	"encoding/hex"
	"errors"
	"strings"
	"sync"
	"testing"

	"labpass/internal/lac"
)

// ---- The contexts themselves ----

func TestContextsArePinned(t *testing.T) {
	const owner, holder = "owner-id", "holder-id"
	share := "00112233445566778899aabbccddeeff"
	item := "ffeeddccbbaa99887766554433221100"
	cases := []struct {
		name      string
		got, want lac.Context
	}{
		{"grant, data", grantContext(owner, share, item, "data"),
			lac.Context{User: owner, Item: "share/00112233445566778899aabbccddeeff/ffeeddccbbaa99887766554433221100", Cipher: "aes-gcm"}},
		{"grant, meta", grantContext(owner, share, item, "meta"),
			lac.Context{User: owner, Item: "share/00112233445566778899aabbccddeeff/ffeeddccbbaa99887766554433221100/meta", Cipher: "aes-gcm"}},
		{"grant, profile", grantContext(owner, share, "profile", "data"),
			lac.Context{User: owner, Item: "share/00112233445566778899aabbccddeeff/profile", Cipher: "aes-gcm"}},
		{"share key copy", shareKeyContext(holder, share),
			lac.Context{User: holder, Item: "share/00112233445566778899aabbccddeeff", Cipher: "aes-gcm"}},
		{"source, data", sourceContext(owner, item, "data"),
			lac.Context{User: owner, Item: "ffeeddccbbaa99887766554433221100", Cipher: "aes-gcm"}},
		{"source, meta", sourceContext(owner, item, "meta"),
			lac.Context{User: owner, Item: "ffeeddccbbaa99887766554433221100/meta", Cipher: "aes-gcm"}},
		{"source, profile", sourceContext(owner, "profile", "data"),
			lac.Context{User: owner, Item: "profile", Cipher: "aes-gcm"}},
	}
	for _, c := range cases {
		if c.got != c.want {
			t.Errorf("%s: got %+v, want %+v", c.name, c.got, c.want)
		}
	}
}

// A context only has to be unique among blobs wrapped under the same key.
// There are two such key spaces: one user's KEK and one share key.
func TestContextsNeverCollide(t *testing.T) {
	owner, requester := flowID(), flowID()
	items := []string{flowID(), flowID(), flowID()}
	shares := []string{flowID(), flowID(), flowID()}

	type space map[lac.Context]string
	add := func(s space, c lac.Context, what string) {
		t.Helper()
		if prev, dup := s[c]; dup {
			t.Errorf("same context %+v for %q and %q", c, prev, what)
		}
		s[c] = what
	}

	// Under one user's KEK: item secrets, meta records, the profile and share-key
	// copies, for a user who is the owner of some shares and the requester of others.
	for _, user := range []string{owner, requester} {
		kek := space{}
		for _, item := range items {
			add(kek, sourceContext(user, item, "data"), "item secret "+item)
			add(kek, sourceContext(user, item, "meta"), "meta record "+item)
			// Assignment 1 also wraps each item's secrets for the other ciphers.
			for _, c := range lac.AppCiphers {
				if c != "aes-gcm" {
					add(kek, lac.Context{User: user, Item: item, Cipher: c}, c+" secret "+item)
				}
			}
		}
		add(kek, sourceContext(user, "profile", "data"), "profile")
		for _, s := range shares {
			add(kek, shareKeyContext(user, s), "share key copy "+s)
		}
		for c, what := range kek {
			if isCopy := strings.HasPrefix(what, "share key copy"); strings.HasPrefix(c.Item, "share/") != isCopy {
				t.Errorf("%q has Item %q: only share-key copies may start with share/", what, c.Item)
			}
		}
	}

	// Under one share key: that share's grants.
	for _, s := range shares {
		key := space{}
		for _, item := range items {
			add(key, grantContext(owner, s, item, "data"), "grant data "+item)
			add(key, grantContext(owner, s, item, "meta"), "grant meta "+item)
		}
		add(key, grantContext(owner, s, "profile", "data"), "grant profile")
	}

	// The owner's and the requester's copies of one share key differ.
	if shareKeyContext(owner, shares[0]) == shareKeyContext(requester, shares[0]) {
		t.Error("owner's and requester's share-key copies have the same context")
	}
}

// ---- Fixtures ----

func flowID() string { return hex.EncodeToString(lac.Random(16)) }

func flowMust(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func flowRefused(t *testing.T, err error, what string) {
	t.Helper()
	if !errors.Is(err, lac.ErrIntegrity) {
		t.Fatalf("%s: got error %v, want lac.ErrIntegrity", what, err)
	}
}

type flowUser struct {
	id, password           string
	salt, kek, pub, sealed []byte
}

func newFlowUser(password string) (*flowUser, error) {
	u := &flowUser{id: flowID(), password: password, salt: lac.Random(16)}
	_, u.kek = lac.Derive(password, u.salt)
	var err error
	u.pub, u.sealed, err = lac.GenerateKeyPair(u.kek, u.id)
	return u, err
}

var (
	flowOnce                     sync.Once
	flowOwner, flowReq, flowElse *flowUser
	flowErr                      error
)

// flowUsers returns copies of three users whose RSA keys are generated once.
// Tests may replace fields of their copies (a password change) freely.
func flowUsers(t *testing.T) (owner, requester, outsider *flowUser) {
	t.Helper()
	flowOnce.Do(func() {
		users := make([]*flowUser, 3)
		for i, pw := range []string{"kata sandi pemilik", "kata sandi pemohon", "kata sandi lain"} {
			if users[i], flowErr = newFlowUser(pw); flowErr != nil {
				return
			}
		}
		flowOwner, flowReq, flowElse = users[0], users[1], users[2]
	})
	if flowErr != nil {
		t.Fatal(flowErr)
	}
	o, r, e := *flowOwner, *flowReq, *flowElse
	return &o, &r, &e
}

// flowItem is one stored secret of the owner: an item's data or meta, or the profile.
type flowItem struct {
	id, kind      string
	plain, blob   []byte
	wrappedSecret []byte // under the owner's KEK, as in wrapped_keys / records
}

type grantKey struct{ item, kind string }

// ownerItems stores two files with metadata, one file without, and the profile.
// The data is encrypted with the same context its secret is wrapped with.
func ownerItems(t *testing.T, owner *flowUser) []flowItem {
	t.Helper()
	var out []flowItem
	store := func(id, kind string) {
		ctx := sourceContext(owner.id, id, kind)
		secret := lac.Random(32)
		plain := []byte("isi " + kind + " untuk " + id)
		blob, err := lac.Encrypt(plain, secret, ctx)
		flowMust(t, err)
		wrapped, err := lac.Wrap(owner.kek, secret, ctx)
		flowMust(t, err)
		out = append(out, flowItem{id, kind, plain, blob, wrapped})
	}
	for range 2 {
		id := flowID()
		store(id, "data")
		store(id, "meta")
	}
	store(flowID(), "data")
	store("profile", "data")
	return out
}

// flowShare is what approveShare leaves in the database, plus the token shown to the owner.
type flowShare struct {
	id, owner string
	token     string
	ownerCopy []byte              // share_keys row for the owner
	grants    map[grantKey][]byte // share_grants rows
}

// flowApprove repeats the crypto steps of approveShare.
func flowApprove(t *testing.T, owner, requester *flowUser, items []flowItem) flowShare {
	t.Helper()
	s := flowShare{id: flowID(), owner: owner.id, grants: map[grantKey][]byte{}}
	key := lac.NewShareKey()
	defer clear(key)
	var err error
	s.token, err = lac.EncryptShareKey(requester.pub, key, s.id)
	flowMust(t, err)
	s.ownerCopy, err = lac.Wrap(owner.kek, key, shareKeyContext(owner.id, s.id))
	flowMust(t, err)
	for _, it := range items {
		secret, err := lac.Unwrap(owner.kek, it.wrappedSecret, sourceContext(owner.id, it.id, it.kind))
		flowMust(t, err)
		grant, err := lac.Wrap(key, secret, grantContext(owner.id, s.id, it.id, it.kind))
		clear(secret)
		flowMust(t, err)
		s.grants[grantKey{it.id, it.kind}] = grant
	}
	return s
}

var errFlowImport = errors.New("import refused")

// flowImport repeats the crypto steps of shareImport. grants are the share_grants
// rows for the id in the token. It returns the requester's share_keys row.
func flowImport(requester *flowUser, ownerID, token string, grants map[grantKey][]byte) (string, []byte, error) {
	priv, err := lac.OpenPrivateKey(requester.kek, requester.sealed, requester.id, requester.pub)
	if err != nil {
		return "", nil, err
	}
	share, key, err := lac.DecryptShareKey(priv, strings.TrimSpace(token))
	if err != nil {
		return "", nil, err
	}
	defer clear(key)
	if len(grants) == 0 {
		return "", nil, errFlowImport
	}
	for g, wrapped := range grants {
		secret, err := lac.Unwrap(key, wrapped, grantContext(ownerID, share, g.item, g.kind))
		clear(secret)
		if err != nil {
			return "", nil, errFlowImport
		}
	}
	copyRow, err := lac.Wrap(requester.kek, key, shareKeyContext(requester.id, share))
	return share, copyRow, err
}

// flowView repeats the shared viewer: the requester's copy → share key → grant →
// item secret → the owner's data, decrypted with the owner's context.
func flowView(requester *flowUser, ownerID, share string, copyRow, grant []byte, it flowItem) ([]byte, error) {
	key, err := lac.Unwrap(requester.kek, copyRow, shareKeyContext(requester.id, share))
	if err != nil {
		return nil, err
	}
	defer clear(key)
	secret, err := lac.Unwrap(key, grant, grantContext(ownerID, share, it.id, it.kind))
	if err != nil {
		return nil, err
	}
	defer clear(secret)
	return lac.Decrypt(it.blob, secret, sourceContext(ownerID, it.id, it.kind))
}

// flowChangePassword repeats the crypto steps of rewrap(): the private key and
// every share-key copy, and for an owner the item secrets, move to the new KEK.
// copies maps share id → the user's share_keys row; items are the user's own.
func flowChangePassword(t *testing.T, u *flowUser, newPassword string, copies map[string][]byte, items []flowItem) {
	t.Helper()
	salt := lac.Random(16)
	_, newKEK := lac.Derive(newPassword, salt)

	priv, err := lac.OpenPrivateKey(u.kek, u.sealed, u.id, u.pub)
	flowMust(t, err)
	sealed, err := lac.ResealPrivateKey(newKEK, priv, u.id, u.pub)
	flowMust(t, err)
	for share, row := range copies {
		key, err := lac.Unwrap(u.kek, row, shareKeyContext(u.id, share))
		flowMust(t, err)
		copies[share], err = lac.Wrap(newKEK, key, shareKeyContext(u.id, share))
		clear(key)
		flowMust(t, err)
	}
	for i, it := range items {
		ctx := sourceContext(u.id, it.id, it.kind)
		secret, err := lac.Unwrap(u.kek, it.wrappedSecret, ctx)
		flowMust(t, err)
		items[i].wrappedSecret, err = lac.Wrap(newKEK, secret, ctx)
		clear(secret)
		flowMust(t, err)
	}
	u.password, u.salt, u.kek, u.sealed = newPassword, salt, newKEK, sealed
}

func wantViewAll(t *testing.T, requester *flowUser, s flowShare, copyRow []byte, items []flowItem) {
	t.Helper()
	for _, it := range items {
		got, err := flowView(requester, s.owner, s.id, copyRow, s.grants[grantKey{it.id, it.kind}], it)
		if err != nil {
			t.Fatalf("view %s %s: %v", it.id, it.kind, err)
		}
		if !bytes.Equal(got, it.plain) {
			t.Fatalf("view %s %s: wrong plaintext", it.id, it.kind)
		}
	}
}

// ---- The flow ----

func TestShareFlow(t *testing.T) {
	owner, requester, _ := flowUsers(t)
	items := ownerItems(t, owner)
	s := flowApprove(t, owner, requester, items)

	// The token survives being pasted with surrounding whitespace and line breaks.
	pasted := "\n  " + s.token[:200] + "\r\n" + s.token[200:] + "  \n"
	share, copyRow, err := flowImport(requester, owner.id, pasted, s.grants)
	flowMust(t, err)
	if share != s.id {
		t.Fatalf("import returned share %s, want %s", share, s.id)
	}
	wantViewAll(t, requester, s, copyRow, items)

	// The data is bound to the owner: the requester's own context does not open it.
	it := items[0]
	key, err := lac.Unwrap(requester.kek, copyRow, shareKeyContext(requester.id, s.id))
	flowMust(t, err)
	secret, err := lac.Unwrap(key, s.grants[grantKey{it.id, it.kind}], grantContext(owner.id, s.id, it.id, it.kind))
	flowMust(t, err)
	_, err = lac.Decrypt(it.blob, secret, sourceContext(requester.id, it.id, it.kind))
	flowRefused(t, err, "data decrypted with the requester's context")

	// The owner's copy opens with the owner's KEK and holds the same key.
	ownerKey, err := lac.Unwrap(owner.kek, s.ownerCopy, shareKeyContext(owner.id, s.id))
	flowMust(t, err)
	if !bytes.Equal(ownerKey, key) {
		t.Fatal("owner's and requester's copies hold different keys")
	}
}

func TestShareFlowImportRefused(t *testing.T) {
	owner, requester, outsider := flowUsers(t)
	items := ownerItems(t, owner)
	s := flowApprove(t, owner, requester, items)

	// Only the requester's private key opens the token.
	_, _, err := flowImport(outsider, owner.id, s.token, s.grants)
	flowRefused(t, err, "token imported by another user")

	// A substituted token for the right share id decrypts, but the grants refuse its key.
	forged, err := lac.EncryptShareKey(requester.pub, lac.NewShareKey(), s.id)
	flowMust(t, err)
	_, _, err = flowImport(requester, owner.id, forged, s.grants)
	if !errors.Is(err, errFlowImport) {
		t.Fatalf("substituted token: got %v, want the grant check to refuse it", err)
	}

	// Grants checked against the wrong owner id fail, so the owner is bound too.
	_, _, err = flowImport(requester, outsider.id, s.token, s.grants)
	if !errors.Is(err, errFlowImport) {
		t.Fatalf("grants under another owner's id: got %v", err)
	}
}

func TestShareFlowGrantsSwapped(t *testing.T) {
	owner, requester, _ := flowUsers(t)
	items := ownerItems(t, owner)
	s := flowApprove(t, owner, requester, items)
	_, copyRow, err := flowImport(requester, owner.id, s.token, s.grants)
	flowMust(t, err)

	file1, meta1, file2 := items[0], items[1], items[2]
	g := func(it flowItem) []byte { return s.grants[grantKey{it.id, it.kind}] }

	swaps := []struct {
		name string
		a, b flowItem
	}{
		{"between two items", file1, file2},
		{"between data and meta of one item", file1, meta1},
		{"between an item and the profile", file1, items[len(items)-1]},
	}
	for _, sw := range swaps {
		t.Run(sw.name, func(t *testing.T) {
			// Viewing item a with b's grant fails.
			_, err := flowView(requester, owner.id, s.id, copyRow, g(sw.b), sw.a)
			flowRefused(t, err, "view with a swapped grant")

			// An import over a table with the two rows swapped is refused.
			swapped := map[grantKey][]byte{}
			for k, v := range s.grants {
				swapped[k] = v
			}
			ka, kb := grantKey{sw.a.id, sw.a.kind}, grantKey{sw.b.id, sw.b.kind}
			swapped[ka], swapped[kb] = s.grants[kb], s.grants[ka]
			_, _, err = flowImport(requester, owner.id, s.token, swapped)
			if !errors.Is(err, errFlowImport) {
				t.Fatalf("import with swapped grants: got %v", err)
			}
		})
	}
}

func TestShareFlowRowsMovedBetweenShares(t *testing.T) {
	owner, requester, _ := flowUsers(t)
	items := ownerItems(t, owner)
	a := flowApprove(t, owner, requester, items)
	b := flowApprove(t, owner, requester, items)
	_, copyA, err := flowImport(requester, owner.id, a.token, a.grants)
	flowMust(t, err)
	_, copyB, err := flowImport(requester, owner.id, b.token, b.grants)
	flowMust(t, err)
	it := items[0]
	k := grantKey{it.id, it.kind}

	// A grant of share A in share B's table: B's import is refused and B's view fails.
	mixed := map[grantKey][]byte{}
	for key, v := range b.grants {
		mixed[key] = v
	}
	mixed[k] = a.grants[k]
	_, _, err = flowImport(requester, owner.id, b.token, mixed)
	if !errors.Is(err, errFlowImport) {
		t.Fatalf("import with a grant from another share: got %v", err)
	}
	_, err = flowView(requester, owner.id, b.id, copyB, a.grants[k], it)
	flowRefused(t, err, "view of share B with share A's grant")

	// Share A's key copy filed under share B fails, even though it is the same user's KEK.
	_, err = flowView(requester, owner.id, b.id, copyA, b.grants[k], it)
	flowRefused(t, err, "share A's key copy used for share B")

	// The owner's copy is not the requester's copy.
	_, err = flowView(requester, owner.id, a.id, a.ownerCopy, a.grants[k], it)
	flowRefused(t, err, "owner's key copy used as the requester's")

	// Share A's token does not import against share B's grants (its id is A's).
	_, _, err = flowImport(requester, owner.id, a.token, b.grants)
	if !errors.Is(err, errFlowImport) {
		t.Fatalf("share A's token against share B's grants: got %v", err)
	}
}

func TestShareFlowPasswordChange(t *testing.T) {
	t.Run("requester, after import", func(t *testing.T) {
		owner, requester, _ := flowUsers(t)
		items := ownerItems(t, owner)
		s := flowApprove(t, owner, requester, items)
		_, copyRow, err := flowImport(requester, owner.id, s.token, s.grants)
		flowMust(t, err)

		oldKEK := requester.kek
		copies := map[string][]byte{s.id: copyRow}
		flowChangePassword(t, requester, "kata sandi baru pemohon", copies, nil)
		wantViewAll(t, requester, s, copies[s.id], items)

		_, err = lac.Unwrap(oldKEK, copies[s.id], shareKeyContext(requester.id, s.id))
		flowRefused(t, err, "old KEK on the rewrapped copy")
		_, err = lac.OpenPrivateKey(oldKEK, requester.sealed, requester.id, requester.pub)
		flowRefused(t, err, "old KEK on the resealed private key")
		_, kek := lac.Derive(requester.password, requester.salt)
		if !bytes.Equal(kek, requester.kek) {
			t.Fatal("new password does not derive the new KEK")
		}
	})

	t.Run("requester, between approval and import", func(t *testing.T) {
		owner, requester, _ := flowUsers(t)
		items := ownerItems(t, owner)
		s := flowApprove(t, owner, requester, items)
		flowChangePassword(t, requester, "kata sandi baru pemohon", map[string][]byte{}, nil)

		// The token was made for the public key, which a password change keeps.
		_, copyRow, err := flowImport(requester, owner.id, s.token, s.grants)
		flowMust(t, err)
		wantViewAll(t, requester, s, copyRow, items)
	})

	t.Run("owner, after import", func(t *testing.T) {
		owner, requester, _ := flowUsers(t)
		items := ownerItems(t, owner)
		s := flowApprove(t, owner, requester, items)
		_, copyRow, err := flowImport(requester, owner.id, s.token, s.grants)
		flowMust(t, err)

		ownerCopies := map[string][]byte{s.id: s.ownerCopy}
		flowChangePassword(t, owner, "kata sandi baru pemilik", ownerCopies, items)

		// The grants are under the share key, not the owner's KEK: nothing changes for the requester.
		wantViewAll(t, requester, s, copyRow, items)

		// The owner still has the share key, and their own items, under the new KEK.
		key, err := lac.Unwrap(owner.kek, ownerCopies[s.id], shareKeyContext(owner.id, s.id))
		flowMust(t, err)
		reqKey, err := lac.Unwrap(requester.kek, copyRow, shareKeyContext(requester.id, s.id))
		flowMust(t, err)
		if !bytes.Equal(key, reqKey) {
			t.Fatal("owner's rewrapped copy holds a different key")
		}
		for _, it := range items {
			_, err := lac.Unwrap(owner.kek, it.wrappedSecret, sourceContext(owner.id, it.id, it.kind))
			flowMust(t, err)
		}
	})
}
