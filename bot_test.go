package client

import (
	"crypto/mldsa"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
)

func TestBotDenialBeforeSend(t *testing.T) {
	k, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	bot, err := BotID(k.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	account := strings.Repeat("a", 64)
	for _, field := range []string{"account", "bot", "locked", "version", "head", "private"} {
		t.Run(field, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "GET" || r.URL.Query().Get("bot") != bot || r.URL.Path != "/relay/v1/visibility/"+account {
					t.Error("unexpected request")
					w.WriteHeader(400)
					return
				}
				v := map[string]any{"account": account, "bot": bot, "head": account, "locked": field == "private", "version": 0}
				delete(v, field)
				json.NewEncoder(w).Encode(v)
			}))
			defer srv.Close()
			c, err := New(srv.URL)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = c.PublishBot(t.Context(), k, account, Draft{Name: "bot", Body: "private draft"}); !errors.Is(err, ErrBotDenied) {
				t.Fatal(err)
			}
		})
	}
}

func TestReadBotPosts(t *testing.T) {
	root, admin, recovery := testKey(t), testKey(t), testKey(t)
	device, bot, stranger := testKey(t), testKey(t), testKey(t)
	id := func(k *mldsa.PrivateKey) string { return hash(k.PublicKey().Bytes()) }
	account := id(root)
	post := func(k *mldsa.PrivateKey, head, body string, extra ...any) envelope {
		nonce := head[:32] + hash([]byte(body))[:32]
		wire := encode(append([]any{domain, account, 1, "Alice", body, nonce}, extra...))
		return envelope{ID: hash([]byte(wire)), Wire: wire, Key: public(k), Signature: sign(t, k, wire)}
	}
	vote := func(wire string) []map[string]string {
		return []map[string]string{{"key": public(admin), "signature": sign(t, admin, wire)}}
	}
	binding := strings.Repeat("A", 48)
	wire := encode([]any{"komorebi/passkey/v1", account, []string{id(admin)}, []string{id(device)}, nil, false, public(recovery), binding})
	start := deviceFeed{account: account, head: hash([]byte(wire)), records: []map[string]any{{
		"root": public(root), "signature": sign(t, root, wire), "receipts": vote(wire),
		"voters": []string{public(admin)}, "writers": []string{public(device)}, "independent": true,
		"binding": binding, "recovery": public(recovery),
	}}}
	advance := func(prev deviceFeed, kind string, value any, sealed ...envelope) deviceFeed {
		proofs := make([]string, len(sealed))
		for i, e := range sealed {
			proofs[i] = hash([]byte(e.ID + id(bot)))
		}
		slices.Sort(proofs)
		height := len(prev.records)
		action := []any{kind, public(admin), value, proofs}
		head := hash([]byte(encode([]any{"komorebi/decision/v1", account, 0, height, prev.head, action})))
		ballot := func(phase string) []map[string]string {
			return vote(encode([]any{"komorebi/vote/v1", account, 0, height, prev.head, head, 0, phase}))
		}
		block := map[string]any{"action": action, "round": 0, "prevotes": ballot("prevote"), "commits": ballot("commit")}
		return deviceFeed{account: account, head: head, records: append(slices.Clone(prev.records), block), locked: kind == "visibility"}
	}

	before := post(bot, start.head, "before approval")
	granted := advance(start, "bot", []any{id(bot), true}, before)
	text := post(bot, granted.head, "announcement")
	reply := post(bot, granted.head, "reply", text.ID)
	repost := post(bot, granted.head, "repost", text.ID, account)
	media := post(bot, granted.head, "image", nil, nil, account)
	normal := post(device, granted.head, "device image", nil, nil, account)
	unsealed := post(bot, granted.head, "not archived")
	granted.events = []envelope{text, normal, reply, repost, media, unsealed, before,
		post(stranger, granted.head, "never approved"), post(bot, start.head, "wrong epoch")}

	var current atomic.Pointer[deviceFeed]
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Has("bot") {
			t.Error("read must not depend on the current publishing quota")
		}
		current.Load().ServeHTTP(w, r)
	}))
	defer srv.Close()
	check := func(c *Client, f deviceFeed, want ...envelope) {
		t.Helper()
		current.Store(&f)
		page, err := c.List(t.Context(), Query{Author: account})
		if err != nil || len(page.Posts) != len(want) || page.Skipped != len(f.events)-len(want) {
			t.Fatalf("List got %d posts, %d skipped, err=%v; want %d posts", len(page.Posts), page.Skipped, err, len(want))
		}
		for _, e := range f.events {
			p, err := c.Get(t.Context(), e.ID)
			if i := slices.Index(want, e); i >= 0 {
				if err != nil || p != page.Posts[i] || p.ID != e.ID || p.Author != account || e == reply && p.ReplyTo != text.ID {
					t.Fatalf("unexpected List/Get result for %s: %+v, %v", e.ID, p, err)
				}
			} else if !errors.Is(err, ErrPermission) {
				t.Fatalf("expected permission denial for %s, got %v", e.ID, err)
			}
		}
	}
	for _, next := range []deviceFeed{
		advance(granted, "bot", []any{id(bot), false}, text, reply, repost, media),
		advance(granted, "visibility", true, text, reply, repost, media),
	} {
		c, err := New(srv.URL)
		if err != nil {
			t.Fatal(err)
		}
		check(c, granted, text, normal, reply, unsealed)
		// A signed archive cannot widen the bot's scope or authorize a post
		// from before the grant. Only exact, previously eligible events survive.
		next.events = []envelope{text, reply, repost, media, before, unsealed,
			post(bot, granted.head, "old prefix replay"), post(bot, next.head, "new prefix")}
		check(c, next, text, reply)
		swapped := text
		swapped.Key, swapped.Signature = public(device), sign(t, device, text.Wire)
		next.events = []envelope{swapped}
		check(c, next)
	}
}
