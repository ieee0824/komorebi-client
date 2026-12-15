package client

import (
	"context"
	"crypto/mldsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSignatureAndLimits(t *testing.T) {
	var event envelope
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/owners/") {
			w.Write([]byte(`{"pending":[]}`))
			return
		}
		if strings.Contains(r.URL.Path, "/visibility/") {
			w.Write([]byte(`{"version":0,"locked":false}`))
			return
		}
		if r.Method == "POST" {
			json.NewDecoder(r.Body).Decode(&event)
		} else {
			event.Signature = strings.Repeat("A", 4412)
		}
		json.NewEncoder(w).Encode(event)
	}))
	defer s.Close()
	c, _ := New(s.URL)
	k, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	d := Draft{Name: "A", Body: strings.Repeat("🌱", 180)}
	p, err := c.Publish(ctx, k, d)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = c.Get(ctx, p.ID); err == nil {
		t.Fatal("accepted invalid signature")
	}
	d.Body += "!"
	if _, err = c.Publish(ctx, k, d); err == nil {
		t.Fatal("accepted long post")
	}
}

func TestSignedURLBudget(t *testing.T) {
	k := testKey(t)
	account := hash(k.PublicKey().Bytes())
	legacy := strings.Repeat("https://a.test/ ", 6)
	wire := encode([]any{domain, account, 1, "Alice", legacy, account})
	event := envelope{ID: hash([]byte(wire)), Key: public(k), Wire: wire, Signature: sign(t, k, wire)}
	legacyID := event.ID
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/owners/"):
			w.Write([]byte(`{"pending":[]}`))
		case strings.Contains(r.URL.Path, "/visibility/"):
			w.Write([]byte(`{"version":0,"locked":false}`))
		default:
			if r.Method == http.MethodPost {
				if err := json.NewDecoder(r.Body).Decode(&event); err != nil {
					t.Error(err)
					return
				}
			}
			json.NewEncoder(w).Encode(event)
		}
	}))
	defer s.Close()
	c, err := New(s.URL)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	if p, err := c.Get(ctx, legacyID); err != nil || p.Body != legacy {
		t.Fatal("could not read legacy post", err)
	}
	link := "https://example.test/" + strings.Repeat("葉", 675) + "xy"
	full := strings.Repeat("🌱", 175) + strings.Repeat(" "+link, 5)
	d := Draft{Name: "Alice", Body: full, ReplyTo: legacyID}
	p, err := c.Publish(ctx, k, d)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := c.Get(ctx, p.ID); err != nil || got.Body != full || got.ReplyTo != legacyID {
		t.Fatal("URL reply failed to round trip", err)
	}
	for _, body := range []string{legacy, full + "。", link + "x", "https://user@a.test/" + strings.Repeat("x", 180)} {
		d.Body = body
		if _, err := c.Publish(ctx, k, d); err != invalid {
			t.Fatal("expected invalid draft", err)
		}
	}
}
