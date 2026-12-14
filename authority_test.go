package client

import (
	"crypto/mldsa"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
)

func TestOrigins(t *testing.T) {
	for _, s := range []string{"http://localhost:8080", "http://127.0.0.1", "http://[::1]", "https://example.org"} {
		if _, err := New(s); err != nil {
			t.Error(s, err)
		}
	}
	for _, s := range []string{"http://example.org", "http://localhost.example.org", "http://192.168.1.1", "http://localhost@example.org", "http://[::]"} {
		if _, err := New(s); err == nil {
			t.Error(s)
		}
		if _, err := NewWithAuthority("https://example.org", s); err == nil {
			t.Error(s)
		}
	}
}

func testKey(t *testing.T) *mldsa.PrivateKey {
	t.Helper()
	k, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	return k
}
func public(k *mldsa.PrivateKey) string { return b64.EncodeToString(k.PublicKey().Bytes()) }
func sign(t *testing.T, k *mldsa.PrivateKey, wire string) string {
	t.Helper()
	sig, err := k.Sign(nil, []byte(wire), nil)
	if err != nil {
		t.Fatal(err)
	}
	return b64.EncodeToString(sig)
}

func TestPolicyBeforeSend(t *testing.T) {
	k := testKey(t)
	account := hash(k.PublicKey().Bytes())
	var posts atomic.Int32
	var visibility, owners atomic.Value
	owners.Store(`{"pending":[]}`)
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == "POST":
			posts.Add(1)
			var e envelope
			json.NewDecoder(r.Body).Decode(&e)
			json.NewEncoder(w).Encode(e)
		case strings.Contains(r.URL.Path, "/owners/"):
			fmt.Fprint(w, owners.Load())
		default:
			fmt.Fprint(w, visibility.Load())
		}
	}))
	defer s.Close()
	c, err := NewWithAuthority("https://example.invalid", s.URL)
	if err != nil {
		t.Fatal(err)
	}
	d := Draft{Name: "Alice", Body: "hello"}
	set := func(version int64, locked bool, key *mldsa.PrivateKey) {
		wire := encode([]any{"komorebi/visibility/v1", account, version, locked})
		data, _ := json.Marshal(map[string]any{"locked": locked, "version": version, "record": envelope{Key: public(k), Wire: wire, Signature: sign(t, key, wire)}})
		visibility.Store(string(data))
	}
	deny := func() {
		t.Helper()
		if _, err := c.Publish(t.Context(), k, d); err == nil || posts.Load() != 0 {
			t.Fatal("unexpected POST", err)
		}
	}
	visibility.Store("{}")
	deny()
	set(1, false, testKey(t))
	d.VisibilityVersion = 1
	deny()
	set(1, true, k)
	deny()
	visibility.Store(`{"locked":false,"version":0}`)
	d.VisibilityVersion = 0
	deny()
	set(2, false, k)
	deny()
	d.VisibilityVersion = 2
	owners.Store(`{"record":{}}`)
	deny()
	owners.Store(`{"pending":[]}`)
	if _, err := c.Publish(t.Context(), k, d); err != nil || posts.Load() != 1 {
		t.Fatal(err)
	}
}

func TestRetiredRootHistory(t *testing.T) {
	k := testKey(t)
	account := hash(k.PublicKey().Bytes())
	var owners atomic.Value
	owners.Store(`{"pending":[]}`)
	var events []envelope
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/owners/"):
			fmt.Fprint(w, owners.Load())
		case strings.Contains(r.URL.Path, "/visibility/"):
			fmt.Fprint(w, `{"locked":false,"version":0}`)
		case r.Method == "POST":
			var e envelope
			json.NewDecoder(r.Body).Decode(&e)
			events = append(events, e)
			json.NewEncoder(w).Encode(e)
		case r.URL.Path == "/relay/v1/posts":
			json.NewEncoder(w).Encode(map[string]any{"events": events, "head": events[1].ID})
		default:
			json.NewEncoder(w).Encode(events[1])
		}
	}))
	defer s.Close()
	c, _ := New(s.URL)
	d := Draft{Name: "A", Body: "A"}
	ctx := t.Context()
	first, err := c.Publish(ctx, k, d)
	if err != nil {
		t.Fatal(err)
	}
	second, err := c.Publish(ctx, k, d)
	if err != nil {
		t.Fatal(err)
	}
	var keys []*mldsa.PrivateKey
	var voters, ids []string
	for range 4 {
		v := testKey(t)
		keys = append(keys, v)
		voters = append(voters, public(v))
		ids = append(ids, hash(v.PublicKey().Bytes()))
	}
	history := []string{first.ID}
	wire := encode([]any{"komorebi/owners/v2", account, ids, history})
	var receipts []map[string]string
	for _, v := range keys {
		receipts = append(receipts, map[string]string{"key": public(v), "signature": sign(t, v, wire)})
	}
	data, _ := json.Marshal(map[string]any{"record": map[string]any{"root": public(k), "signature": sign(t, k, wire), "voters": voters, "history": history, "receipts": receipts}})
	owners.Store(string(data))
	page, err := c.List(ctx, Query{})
	if err != nil || len(page.Posts) != 1 || page.Posts[0] != first || page.Skipped != 1 {
		t.Fatal(page, err)
	}
	if _, err = c.Get(ctx, second.ID); !errors.Is(err, ErrPermission) {
		t.Fatal(err)
	}
	if _, err = c.Publish(ctx, k, d); !errors.Is(err, ErrPermission) {
		t.Fatal(err)
	}
	owners.Store(strings.Replace(string(data), first.ID, second.ID, 1))
	if _, err = c.Get(ctx, second.ID); !errors.Is(err, ErrPermission) {
		t.Fatal(err)
	}
	owners.Store(`{"pending":[]}`)
	if _, err = c.Get(ctx, second.ID); !errors.Is(err, ErrPermission) {
		t.Fatal(err)
	}
}

func TestPagedRootHistory(t *testing.T) {
	root, admin, device, recovery := testKey(t), testKey(t), testKey(t), testKey(t)
	id := func(k *mldsa.PrivateKey) string { return hash(k.PublicKey().Bytes()) }
	account := id(root)
	post := func(k *mldsa.PrivateKey, nonce, body string) envelope {
		wire := encode([]any{domain, account, 1, "Alice", body, nonce})
		return envelope{ID: hash([]byte(wire)), Key: public(k), Wire: wire, Signature: sign(t, k, wire)}
	}
	roots := []envelope{post(root, account, "a"), post(root, account, "b"), post(root, account, "c"), post(root, account, "d")}
	slices.SortFunc(roots, func(a, b envelope) int { return strings.Compare(a.ID, b.ID) })
	first, omitted, last, outside := roots[0], roots[1], roots[2], roots[3]
	page := make([]string, 1023, 1024)
	for i := range page {
		page[i] = fmt.Sprintf("%064x", i)
	}
	page = append(page, first.ID)
	pageHash := func(ids []string) string {
		data, _ := json.Marshal(ids)
		return hash(data)
	}
	pages := [][]string{{first.ID, pageHash(page)}, {last.ID, pageHash([]string{last.ID})}}
	binding := strings.Repeat("A", 48)
	wire := encode([]any{"komorebi/passkey/v2", account, []string{id(admin)}, []string{id(device)}, pages, false, public(recovery), binding})
	genesis := map[string]any{
		"root": public(root), "signature": sign(t, root, wire), "historyPages": pages, "independent": true,
		"voters": []string{public(admin)}, "writers": []string{public(device)}, "binding": binding, "recovery": public(recovery),
		"receipts": []map[string]string{{"key": public(admin), "signature": sign(t, admin, wire)}},
	}
	head := hash([]byte(wire))
	current := post(device, head, "after migration")
	feed := deviceFeed{account: account, head: head, records: []map[string]any{genesis}, events: []envelope{first, omitted, current, last, outside}}
	var reads [2]atomic.Int32
	var tamper atomic.Bool
	authority := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/relay/v1/owners/"+account && r.URL.Query().Get("height") == "0" {
			switch r.URL.Query().Get("historyPage") {
			case "0":
				reads[0].Add(1)
				json.NewEncoder(w).Encode(page)
				return
			case "1":
				reads[1].Add(1)
				ids := []string{last.ID}
				if tamper.Load() {
					ids = []string{omitted.ID, last.ID}
				}
				json.NewEncoder(w).Encode(ids)
				return
			}
		}
		feed.ServeHTTP(w, r)
	}))
	defer authority.Close()
	mirror := httptest.NewServer(&feed)
	defer mirror.Close()
	c, err := NewWithAuthority(mirror.URL, authority.URL)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	if _, err = c.Get(ctx, current.ID); err != nil || reads[0].Load()+reads[1].Load() != 0 {
		t.Fatal("device reader fetched retired root history", err)
	}
	result, err := c.List(ctx, Query{Author: account})
	if err != nil || len(result.Posts) != 3 || result.Skipped != 2 || result.Posts[0].ID != first.ID ||
		result.Posts[1].ID != current.ID || result.Posts[2].ID != last.ID || reads[0].Load() != 1 || reads[1].Load() != 1 {
		t.Fatal("expected exact membership and one request per candidate page", result, err)
	}
	if _, err = c.Get(ctx, outside.ID); !errors.Is(err, ErrPermission) || reads[0].Load()+reads[1].Load() != 2 {
		t.Fatal("out-of-range root event", err)
	}
	tamper.Store(true)
	if _, err = c.Get(ctx, last.ID); !errors.Is(err, ErrPermission) || reads[0].Load() != 1 || reads[1].Load() != 2 {
		t.Fatal("trusted a modified page or reused proofs across calls", err)
	}
	if _, err = c.List(ctx, Query{}); !errors.Is(err, ErrPermission) {
		t.Fatal("advanced a feed with an invalid proof", err)
	}
}
