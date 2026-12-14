package client

import (
	"crypto/mldsa"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
)

// Keep independent wire fixtures here so the tests exercise the same signed
// bytes as the browser, without calling the client's decision verifier.
type deviceFeed struct {
	account, head string
	records       []map[string]any
	events        []envelope
	locked        bool
}

func (f *deviceFeed) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "read only", http.StatusMethodNotAllowed)
		return
	}
	write := func(data any) { json.NewEncoder(w).Encode(data) }
	switch r.URL.Path {
	case "/relay/v1/owners/" + f.account:
		i, err := strconv.Atoi(r.URL.Query().Get("height"))
		if err != nil || i < 0 {
			http.Error(w, "bad height", http.StatusBadRequest)
		} else if i < len(f.records) {
			write(map[string]any{"record": f.records[i]})
		} else {
			write(map[string]any{"pending": []any{}})
		}
	case "/relay/v1/visibility/" + f.account:
		if f.head == "" {
			write(map[string]any{"locked": false, "version": 0})
			return
		}
		version := 0
		if f.locked {
			version = 1
		}
		write(map[string]any{"head": f.head, "locked": f.locked, "version": version})
	case "/relay/v1/posts":
		write(map[string]any{"head": f.events[0].ID, "events": f.events})
	default:
		for _, e := range f.events {
			if r.URL.Path == "/relay/v1/posts/"+e.ID {
				write(e)
				return
			}
		}
		http.NotFound(w, r)
	}
}

func TestSignedDevicePosts(t *testing.T) {
	root, admin, recovery := testKey(t), testKey(t), testKey(t)
	first, extra, stranger := testKey(t), testKey(t), testKey(t)
	id := func(k *mldsa.PrivateKey) string { return hash(k.PublicKey().Bytes()) }
	account := id(root)
	post := func(k *mldsa.PrivateKey, head, body string) envelope {
		nonce := head[:32] + hash([]byte(body))[:32]
		wire := encode([]any{domain, account, 1, "Alice", body, nonce})
		return envelope{ID: hash([]byte(wire)), Wire: wire, Key: public(k), Signature: sign(t, k, wire)}
	}
	votes := func(k *mldsa.PrivateKey, wire string) []map[string]string {
		return []map[string]string{{"key": public(k), "signature": sign(t, k, wire)}}
	}
	original := post(root, account, "before migration")
	history := []string{original.ID}
	binding := strings.Repeat("A", 48)
	wire := encode([]any{"komorebi/passkey/v1", account, []string{id(admin)}, []string{id(first)}, history, false, public(recovery), binding})
	genesis := map[string]any{
		"root": public(root), "signature": sign(t, root, wire), "receipts": votes(admin, wire),
		"voters": []string{public(admin)}, "writers": []string{public(first)}, "independent": true,
		"history": history, "binding": binding, "recovery": public(recovery),
	}
	start := deviceFeed{account: account, head: hash([]byte(wire)), records: []map[string]any{genesis}}
	// Each device change advances the generation. Visibility is the last decision.
	advance := func(prev deviceFeed, kind string, value any, proofs []string) deviceFeed {
		height := len(prev.records)
		generation := height - 1
		action := []any{kind, public(admin), value, proofs}
		head := hash([]byte(encode([]any{"komorebi/decision/v1", account, generation, height, prev.head, action})))
		ballot := func(phase string) []map[string]string {
			return votes(admin, encode([]any{"komorebi/vote/v1", account, generation, height, prev.head, head, 2, phase}))
		}
		block := map[string]any{"action": action, "round": 2, "prevotes": ballot("prevote"), "commits": ballot("commit")}
		if kind == "device" {
			block["receipts"] = ballot("receive")
		}
		return deviceFeed{account: account, head: head, records: append(slices.Clone(prev.records), block), locked: kind == "visibility"}
	}
	joined := advance(start, "device", []string{"", public(extra)}, []string{})
	added := post(extra, joined.head, "from another device")
	other := post(first, joined.head, "still authorized")
	forged := post(stranger, joined.head, "unapproved")
	broken := post(extra, joined.head, "bad signature")
	broken.Signature = added.Signature
	joined.events = []envelope{original, forged, added, broken, other, post(root, joined.head, "retired root")}
	proof := hash([]byte(added.ID + id(extra)))
	removed := advance(joined, "device", []string{id(extra), ""}, []string{proof})
	live := post(first, removed.head, "remaining device")
	replay := post(extra, joined.head, "old nonce prefix")
	revoked := post(extra, removed.head, "new nonce prefix")
	removed.events = []envelope{replay, live, added, revoked, other}

	var current atomic.Pointer[deviceFeed]
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		current.Load().ServeHTTP(w, r)
	}))
	defer srv.Close()
	newClient := func() *Client {
		c, err := New(srv.URL)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	check := func(t *testing.T, c *Client, f deviceFeed, want ...envelope) {
		t.Helper()
		current.Store(&f)
		page, err := c.List(t.Context(), Query{Author: account})
		if err != nil || len(page.Posts) != len(want) || page.Skipped != len(f.events)-len(want) {
			t.Fatalf("got %d posts, %d skipped, err=%v; want %d posts", len(page.Posts), page.Skipped, err, len(want))
		}
		for i, e := range want {
			p, err := c.Get(t.Context(), e.ID)
			if err != nil || p.Author != account || p.ID != e.ID || p != page.Posts[i] {
				t.Fatalf("List/Get mismatch for %s: %+v, %v", e.ID, p, err)
			}
		}
		for _, e := range f.events {
			if !slices.Contains(want, e) {
				if _, err := c.Get(t.Context(), e.ID); err == nil {
					t.Errorf("unexpectedly accepted %s", e.ID)
				}
			}
		}
	}
	t.Run("resolve handle through authority and read from mirror", func(t *testing.T) {
		var claims atomic.Value
		authority := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/relay/v1/names" && r.URL.Query().Get("prefix") == "ast" {
				json.NewEncoder(w).Encode(claims.Load())
				return
			}
			if strings.Contains(r.URL.Path, "/posts") {
				t.Error("posts requested from authority")
			}
			joined.ServeHTTP(w, r)
		}))
		defer authority.Close()
		claim := encode([]any{"komorebi/name/v1", authority.URL, "ast", account})
		claims.Store([]envelope{{Key: public(root), Wire: claim, Signature: sign(t, root, claim)}})
		mirror := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/relay/v1/posts" || r.URL.Query().Get("author") != account {
				http.Error(w, "unexpected mirror request", 400)
				return
			}
			joined.ServeHTTP(w, r)
		}))
		defer mirror.Close()
		c, err := NewWithAuthority(mirror.URL, authority.URL)
		if err != nil {
			t.Fatal(err)
		}
		page, err := c.List(t.Context(), Query{Author: "@ast"})
		if err != nil || len(page.Posts) != 3 || page.Posts[1].ID != added.ID || page.Skipped != 3 {
			t.Fatal(page, err)
		}
	})
	t.Run("root-only account cannot delegate without a decision", func(t *testing.T) {
		f := deviceFeed{account: account, events: []envelope{forged, original, added}}
		check(t, newClient(), f, original)
	})
	t.Run("mixed signers and revocation", func(t *testing.T) {
		c := newClient()
		check(t, c, joined, original, added, other)
		check(t, c, removed, live, added)
		// An entirely valid old chain and matching visibility must not roll back this reader.
		current.Store(&joined)
		if _, err := c.Get(t.Context(), other.ID); err == nil {
			t.Error("accepted a post omitted from the archive after rollback")
		}
	})
	t.Run("archive binds the exact writer", func(t *testing.T) {
		f := removed
		swapped := added
		swapped.Key, swapped.Signature = public(first), sign(t, first, added.Wire)
		f.events = []envelope{swapped, live}
		check(t, newClient(), f, live)
	})
	t.Run("locked account", func(t *testing.T) {
		f := advance(removed, "visibility", true, []string{hash([]byte(live.ID + id(first)))})
		f.events = []envelope{post(first, f.head, "private epoch"), live, added}
		check(t, newClient(), f, live, added)
	})
	for _, fault := range []string{"foreign root", "missing receipt", "wrong vote phase", "stale head", "truncated history"} {
		t.Run(fault, func(t *testing.T) {
			f := joined
			f.events = []envelope{added}
			f.records = slices.Clone(joined.records)
			block := maps.Clone(f.records[1])
			f.records[1] = block
			switch fault {
			case "foreign root":
				// A self-consistent signature over someone else's account ID is not delegation.
				f.records[0] = maps.Clone(genesis)
				f.records[0]["root"] = public(stranger)
				f.records[0]["signature"] = sign(t, stranger, wire)
			case "missing receipt":
				delete(block, "receipts")
			case "wrong vote phase":
				block["commits"] = block["prevotes"]
			case "stale head":
				f.head = start.head
			case "truncated history":
				f.head = removed.head
			}
			current.Store(&f)
			c := newClient()
			if page, err := c.List(t.Context(), Query{Author: account}); err == nil && len(page.Posts) != 0 {
				t.Error("accepted invalid owner history in List")
			}
			if _, err := c.Get(t.Context(), added.ID); err == nil {
				t.Error("accepted invalid owner history in Get")
			}
		})
	}
}

// Older accounts use a quorum to grant a particular writer a finite set of
// post IDs. A later revocation leaves those exact grants intact.
func TestQuorumPostPermit(t *testing.T) {
	root, writer := testKey(t), testKey(t)
	account := hash(root.PublicKey().Bytes())
	var voters, ids []string
	var priv []*mldsa.PrivateKey
	for range 4 {
		k := testKey(t)
		priv = append(priv, k)
		voters = append(voters, public(k))
		ids = append(ids, hash(k.PublicKey().Bytes()))
	}
	votes := func(wire string, n int) []map[string]string {
		var result []map[string]string
		for _, k := range priv[:n] {
			result = append(result, map[string]string{"key": public(k), "signature": sign(t, k, wire)})
		}
		return result
	}
	gen := encode([]any{"komorebi/owners/v1", account, ids})
	f := deviceFeed{account: account, head: hash([]byte(gen)), records: []map[string]any{{
		"root": public(root), "signature": sign(t, root, gen), "voters": voters, "receipts": votes(gen, 4),
	}}}
	for _, body := range []string{"confirmed", "not granted"} {
		raw := encode([]any{domain, account, 1, "Alice", body, account})
		f.events = append(f.events, envelope{ID: hash([]byte(raw)), Key: public(writer), Wire: raw, Signature: sign(t, writer, raw)})
	}
	permitted := []string{f.events[0].ID}
	for _, action := range [][]any{{"approve", public(writer)}, {"permit", public(writer), permitted}, {"revoke", public(writer)}} {
		height := len(f.records)
		head := hash([]byte(encode([]any{"komorebi/decision/v1", account, 0, height, f.head, action})))
		ballot := func(phase string) []map[string]string {
			return votes(encode([]any{"komorebi/vote/v1", account, 0, height, f.head, head, 0, phase}), 3)
		}
		f.records = append(f.records, map[string]any{"action": action, "round": 0, "prevotes": ballot("prevote"), "commits": ballot("commit")})
		f.head = head
	}
	read := func(feed deviceFeed) (Page, error) {
		srv := httptest.NewServer(&feed)
		defer srv.Close()
		c, err := New(srv.URL)
		if err != nil {
			t.Fatal(err)
		}
		return c.List(t.Context(), Query{Author: account})
	}
	if page, err := read(f); err != nil || len(page.Posts) != 1 || page.Posts[0].ID != f.events[0].ID || page.Skipped != 1 {
		t.Fatal(page, err)
	}
	commits := f.records[2]["commits"].([]map[string]string)
	f.records[2]["commits"] = commits[:2]
	if _, err := read(f); err == nil {
		t.Fatal("accepted non-final permit")
	}
	f.records[2]["commits"] = []map[string]string{commits[0], commits[1], commits[1]}
	if _, err := read(f); err == nil {
		t.Fatal("counted duplicate vote")
	}
}
