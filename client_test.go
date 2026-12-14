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
