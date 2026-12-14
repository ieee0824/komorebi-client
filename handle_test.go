package client

import (
	"crypto/mldsa"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestResolveHandle(t *testing.T) {
	var reply atomic.Value
	authority := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.RequestURI() != "/relay/v1/names?prefix=ast" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL)
			w.WriteHeader(400)
			return
		}
		json.NewEncoder(w).Encode(reply.Load())
	}))
	defer authority.Close()
	mirror := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("name lookup sent to mirror")
		w.WriteHeader(400)
	}))
	defer mirror.Close()
	c, err := NewWithAuthority(mirror.URL, authority.URL+"/")
	if err != nil {
		t.Fatal(err)
	}
	claim := func(k *mldsa.PrivateKey, origin, name, id string) envelope {
		wire := encode([]any{"komorebi/name/v1", origin, name, id})
		return envelope{Key: public(k), Wire: wire, Signature: sign(t, k, wire)}
	}
	a, b := testKey(t), testKey(t)
	id, otherID := hash(a.PublicKey().Bytes()), hash(b.PublicKey().Bytes())
	exact := claim(a, authority.URL, "ast", id)
	longer := claim(b, authority.URL, "ast_2", otherID)
	replacement := claim(b, authority.URL, "ast", otherID)
	bad := exact
	bad.Signature = longer.Signature

	for _, input := range []string{"", "ab", "@@ast", "@ast@host", "ast&author=abc", "a/b", strings.Repeat("a", 25)} {
		if got, err := c.ResolveHandle(t.Context(), input); err == nil || got != "" {
			t.Errorf("unexpected success for %q", input)
		}
	}
	for name, claims := range map[string][]envelope{
		"null":            nil,
		"duplicate":       {exact, replacement},
		"wrong origin":    {claim(a, mirror.URL, "ast", id)},
		"wrong root":      {claim(a, authority.URL, "ast", otherID)},
		"wrong prefix":    {exact, claim(b, authority.URL, "abc", otherID)},
		"wrong signature": {bad},
	} {
		reply.Store(claims)
		if got, err := c.ResolveHandle(t.Context(), "@ast"); !errors.Is(err, invalidClaim) || got != "" {
			t.Errorf("%s: got %q, %v", name, got, err)
		}
	}
	reply.Store([]envelope{longer})
	if got, err := c.ResolveHandle(t.Context(), "ast"); !errors.Is(err, ErrHandleNotFound) || got != "" {
		t.Fatalf("prefix accepted as exact match: %q, %v", got, err)
	}
	reply.Store([]envelope{longer, exact})
	if got, err := c.ResolveHandle(t.Context(), "@ast"); err != nil || got != id {
		t.Fatalf("failed exact lookup: %q, %v", got, err)
	}
	reply.Store([]envelope{replacement})
	if got, err := c.ResolveHandle(t.Context(), "ast"); !errors.Is(err, ErrHandleChanged) || got != "" {
		t.Fatalf("accepted reassignment: %q, %v", got, err)
	}
	reply.Store([]envelope{exact})
	if got, err := c.ResolveHandle(t.Context(), "ast"); err != nil || got != id {
		t.Fatalf("failed original lookup: %q, %v", got, err)
	}
}
