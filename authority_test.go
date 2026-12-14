package client

import (
	"crypto/mldsa"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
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
