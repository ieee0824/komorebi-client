// Package client reads signed public posts and publishes from single-device accounts or authorized bots.
package client

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/ieee0824/komorebi-client/internal/ownerproof"
	"github.com/ieee0824/komorebi-client/internal/posttext"
)

const domain = "komorebi/public-post/v2"

var invalid = errors.New("invalid public post")
var digest = regexp.MustCompile("^[0-9a-f]{64}$")
var b64 = base64.StdEncoding

func hash(data []byte) string { return fmt.Sprintf("%x", sha256.Sum256(data)) }

type Client struct {
	base, authority string
	mu              sync.Mutex
	pins            map[string]pin
	handles         map[string]string
	lastLog         *ownerLog
	http            *http.Client
}

func New(origin string) (*Client, error) {
	return NewWithAuthority(origin, origin)
}

func relayURL(origin string) (string, error) {
	u, err := url.Parse(origin)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Path != "" && u.Path != "/" || u.Scheme != "https" && u.Scheme != "http" {
		return "", errors.New("expected HTTP(S) origin")
	}
	ip, _ := netip.ParseAddr(u.Hostname())
	if u.Scheme == "http" && !strings.EqualFold(u.Hostname(), "localhost") && !ip.IsLoopback() {
		return "", errors.New("HTTPS required outside loopback")
	}
	return u.Scheme + "://" + u.Host + "/relay/v1", nil
}

// NewWithAuthority reads from origin but verifies permissions and publishes only at the trusted authority.
func NewWithAuthority(origin, authority string) (*Client, error) {
	base, err := relayURL(origin)
	if err != nil {
		return nil, err
	}
	trusted, err := relayURL(authority)
	if err != nil {
		return nil, err
	}
	return &Client{base: base + "/posts", authority: trusted, pins: make(map[string]pin), http: &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

type HTTPError struct{ Status int }

func (e *HTTPError) Error() string { return fmt.Sprintf("relay HTTP %d", e.Status) }
func (c *Client) request(ctx context.Context, endpoint string, payload, out any) error {
	method := "GET"
	var body io.Reader
	if payload != nil {
		// Keep query separators in URLs literal in the outer JSON envelope.
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(payload); err != nil {
			return err
		}
		body = &buf
		method = "POST"
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, body)
	if err != nil {
		return err
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Cache-Control", "no-store")
	res, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode/100 != 2 {
		return &HTTPError{res.StatusCode}
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, 1<<20+1))
	if err != nil {
		return err
	}
	if len(data) > 1<<20 {
		return errors.New("relay response too large")
	}
	return json.Unmarshal(data, out)
}

func (c *Client) authorityRequest(ctx context.Context, path string, out any) error {
	return c.request(ctx, c.authority+path, nil, out)
}

// Query.Author accepts an account ID or an exact @handle.
type Query struct{ Author, ReplyTo, Search, Before, Since string }
type Page struct {
	Posts      []Post
	Next, Head string
	Delta      bool
	Skipped    int
}
type Post struct {
	ID, Author, Name, Body, ReplyTo, RepostOf, RepostAuthor, MediaID string
	Created                                                          int64
}
type envelope struct {
	ID        string `json:"id"`
	Key       string `json:"key"`
	Wire      string `json:"wire"`
	Signature string `json:"signature"`
}

func (c *Client) List(ctx context.Context, q Query) (Page, error) {
	if q.Before != "" && q.Since != "" {
		return Page{}, errors.New("before and since are exclusive")
	}
	if strings.HasPrefix(q.Author, "@") {
		account, err := c.ResolveHandle(ctx, q.Author)
		if err != nil {
			return Page{}, err
		}
		q.Author = account
	}
	params := url.Values{}
	for k, v := range map[string]string{"author": q.Author, "replyTo": q.ReplyTo, "search": q.Search, "before": q.Before, "since": q.Since} {
		if v != "" {
			params.Set(k, v)
		}
	}
	var r struct {
		Events     []envelope
		Next, Head string
		Delta      bool
	}
	if err := c.request(ctx, c.base+"?"+params.Encode(), nil, &r); err != nil {
		return Page{}, err
	}
	if r.Events == nil || len(r.Events) > 20 || r.Head != "empty" && !digest.MatchString(r.Head) {
		return Page{}, errors.New("invalid relay page")
	}
	page := Page{Next: r.Next, Head: r.Head, Delta: r.Delta}
	checked := make(map[string]*permission)
	for _, e := range r.Events {
		p, err := e.verifySignature()
		if err != nil || q.Author != "" && p.Author != q.Author || q.ReplyTo != "" && p.ReplyTo != q.ReplyTo {
			page.Skipped++
			continue
		}
		perm, ok := checked[p.Author]
		if !ok {
			perm, err = c.permission(ctx, p.Author, nil)
			if err != nil {
				return Page{}, err
			}
			checked[p.Author] = perm
		}
		allowed, err := perm.allows(ctx, c, p)
		if err != nil {
			return Page{}, err
		}
		if !allowed {
			page.Skipped++
			continue
		}
		page.Posts = append(page.Posts, p.Post)
	}
	return page, nil
}

func (c *Client) Get(ctx context.Context, id string) (Post, error) {
	if !digest.MatchString(id) {
		return Post{}, invalid
	}
	var e envelope
	if err := c.request(ctx, c.base+"/"+id, nil, &e); err != nil {
		return Post{}, err
	}
	if e.ID != id {
		return Post{}, invalid
	}
	p, err := e.verifySignature()
	if err != nil {
		return Post{}, err
	}
	perm, err := c.permission(ctx, p.Author, nil)
	if err != nil {
		return Post{}, err
	}
	allowed, err := perm.allows(ctx, c, p)
	if err != nil {
		return Post{}, err
	}
	if !allowed {
		return Post{}, ErrPermission
	}
	return p.Post, nil
}

// Preserve escaped backslashes when matching JSON.stringify's literal line separators.
var escapes = regexp.MustCompile(`\\\\|\\u202[89]`)

func encode(fields []any) string {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if enc.Encode(fields) != nil {
		return ""
	}
	return escapes.ReplaceAllStringFunc(strings.TrimSuffix(buf.String(), "\n"), func(s string) string {
		switch s {
		case `\u2028`:
			return "\u2028"
		case `\u2029`:
			return "\u2029"
		}
		return s
	})
}
func blank(s string) bool {
	return strings.TrimFunc(s, func(r rune) bool { return r == '\ufeff' || r != '\u0085' && unicode.IsSpace(r) }) == ""
}
func validName(s string) bool {
	return utf8.ValidString(s) && utf8.RuneCountInString(s) <= 80 && !blank(s)
}
func str(v any) string { s, _ := v.(string); return s }

// A valid signature authenticates the writer only. List and Get must
// separately check that writer's authority for this post and signing epoch.
type signedPost struct {
	Post
	writer, nonce string
	textOnly      bool
}

func (e envelope) verifySignature() (signedPost, error) {
	var f []any
	raw := []byte(e.Wire)
	if len(raw) > posttext.MaxWireBytes || hash(raw) != e.ID || json.Unmarshal(raw, &f) != nil || len(f) < 6 || len(f) > 9 || encode(f) != e.Wire || f[0] != domain || !digest.MatchString(str(f[5])) {
		return signedPost{}, invalid
	}
	writer := ownerproof.KeyID(e.Key)
	if writer == "" || !digest.MatchString(str(f[1])) || !signed(e.Key, e.Signature, raw) {
		return signedPost{}, invalid
	}
	t, _ := f[2].(float64)
	p := Post{ID: e.ID, Author: str(f[1]), Name: str(f[3]), Body: str(f[4]), Created: int64(t)}
	if t <= 0 || t != float64(p.Created) || p.Created > time.Now().UnixMilli()+60000 || !validName(p.Name) ||
		f[4] != p.Body || !posttext.ValidStored(p.Body) || (len(f) < 8 && blank(p.Body)) {
		return signedPost{}, invalid
	}
	if len(f) > 6 {
		if len(f) != 9 || f[6] != nil {
			if !digest.MatchString(str(f[6])) {
				return signedPost{}, invalid
			}
			p.ReplyTo = str(f[6])
		}
		if len(f) == 8 {
			p.RepostOf, p.RepostAuthor, p.ReplyTo = p.ReplyTo, str(f[7]), ""
			if !digest.MatchString(p.RepostAuthor) {
				return signedPost{}, invalid
			}
		}
		if len(f) == 9 {
			p.MediaID = str(f[8])
			if f[7] != nil || !digest.MatchString(p.MediaID) {
				return signedPost{}, invalid
			}
		}
	}
	return signedPost{Post: p, writer: writer, nonce: str(f[5]), textOnly: len(f) <= 7}, nil
}

type Draft struct {
	Name, Body, ReplyTo string
	VisibilityVersion   int64
}

// Publish signs locally. The caller supplies the last confirmed public visibility version.
func (c *Client) Publish(ctx context.Context, key *mldsa.PrivateKey, d Draft) (Post, error) {
	return c.publish(ctx, key, "", d)
}

// PublishBot checks the trusted authority before sending any text. The authority
// also checks the signed policy head and visibility version at insertion time.
func (c *Client) PublishBot(ctx context.Context, key *mldsa.PrivateKey, account string, d Draft) (Post, error) {
	if !digest.MatchString(account) {
		return Post{}, invalid
	}
	return c.publish(ctx, key, account, d)
}

func (c *Client) publish(ctx context.Context, key *mldsa.PrivateKey, delegated string, d Draft) (Post, error) {
	if key == nil || !validName(d.Name) || !posttext.Valid(d.Body) || blank(d.Body) ||
		d.VisibilityVersion < 0 || d.ReplyTo != "" && !digest.MatchString(d.ReplyTo) {
		return Post{}, invalid
	}
	pub := key.PublicKey().Bytes()
	if len(pub) != 1952 {
		return Post{}, invalid
	}
	author := hash(pub)
	nonce := make([]byte, 32)
	rand.Read(nonce)
	if delegated != "" {
		var v struct {
			Account, Bot, Head string
			Locked             *bool
			Version            *int64
		}
		if err := c.authorityRequest(ctx, "/visibility/"+delegated+"?bot="+author, &v); err != nil {
			return Post{}, err
		}
		if v.Account != delegated || v.Bot != author || !digest.MatchString(v.Head) || v.Locked == nil || *v.Locked || v.Version == nil || *v.Version < 0 {
			return Post{}, ErrBotDenied
		}
		author = delegated
		d.VisibilityVersion = *v.Version
		hex.Decode(nonce[:16], []byte(v.Head[:32]))
	} else if _, err := c.permission(ctx, hash(pub), &d.VisibilityVersion); err != nil {
		return Post{}, err
	}
	fields := []any{domain, author, time.Now().UnixMilli(), d.Name, d.Body, hex.EncodeToString(nonce)}
	if d.ReplyTo != "" {
		fields = append(fields, d.ReplyTo)
	}
	raw := []byte(encode(fields))
	sig, err := key.Sign(rand.Reader, raw, nil)
	if err != nil {
		return Post{}, err
	}
	event := envelope{hash(raw), b64.EncodeToString(pub), string(raw), b64.EncodeToString(sig)}
	var ack struct{ ID string }
	err = c.request(ctx, c.authority+"/posts", struct {
		envelope
		Version int64 `json:"visibilityVersion"`
	}{event, d.VisibilityVersion}, &ack)
	if err != nil {
		return Post{}, err
	}
	if ack.ID != event.ID {
		return Post{}, errors.New("relay acknowledgement mismatch")
	}
	p, err := event.verifySignature()
	if err != nil || p.Author != author || p.writer != hash(pub) {
		return Post{}, invalid
	}
	return p.Post, nil
}

var ErrBotDenied = errors.New("bot not authorized or account not public")

// BotID returns the public fingerprint to compare in the passkey settings.
func BotID(key *mldsa.PublicKey) (string, error) {
	if key == nil || len(key.Bytes()) != 1952 {
		return "", invalid
	}
	return hash(key.Bytes()), nil
}
