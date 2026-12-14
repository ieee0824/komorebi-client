package client

import (
	"context"
	"crypto/mldsa"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
)

var ErrPermission = errors.New("cannot confirm root posting permission")
var ErrVisibility = errors.New("cannot confirm current public visibility")

type genesis struct {
	Root, Signature, Recovery, Binding string
	Voters, Writers, History           []string
	Independent, Locked                bool
	Receipts                           []struct{ Key, Signature string }
}

func signed(key, signature string, raw []byte) bool {
	if len(key) != 2604 || len(signature) != 4412 {
		return false
	}
	k, err := b64.DecodeString(key)
	if err != nil || b64.EncodeToString(k) != key {
		return false
	}
	pk, err := mldsa.NewPublicKey(mldsa.MLDSA65(), k)
	if err != nil {
		return false
	}
	sig, err := b64.DecodeString(signature)
	return err == nil && b64.EncodeToString(sig) == signature && mldsa.Verify(pk, raw, sig, nil) == nil
}

var binding = regexp.MustCompile("^[A-Za-z0-9+/=]+$")

// Only a finalized genesis can authorize historical posts by a retired root.
// Later device signatures are outside this single-key client's scope.
func (g *genesis) proof(account, key string) string {
	n := len(g.Voters)
	if g.Root != key || n < 1 || n > 4 || len(g.Receipts) != n || len(g.History) > 1024 ||
		(!g.Independent && (n != 4 || g.Locked)) || g.Independent && g.Writers == nil ||
		g.Writers != nil && len(g.Writers) != n {
		return ""
	}
	if g.History != nil && len(g.History) == 0 {
		return ""
	}
	for i, id := range g.History {
		if !digest.MatchString(id) || i > 0 && id <= g.History[i-1] {
			return ""
		}
	}
	seen := map[string]bool{key: true}
	ids := func(keys []string) []string {
		var result []string
		for _, k := range keys {
			raw, err := b64.DecodeString(k)
			if seen[k] || err != nil || len(raw) != 1952 || b64.EncodeToString(raw) != k {
				return nil
			}
			seen[k] = true
			result = append(result, hash(raw))
		}
		return result
	}
	voters := ids(g.Voters)
	if voters == nil {
		return ""
	}
	f := []any{"komorebi/owners/v1", account, voters}
	if g.History != nil {
		f[0] = "komorebi/owners/v2"
		f = append(f, g.History)
	}
	if g.Writers != nil {
		writers := ids(g.Writers)
		if writers == nil {
			return ""
		}
		f = []any{"komorebi/owners/v3", account, voters, writers, g.History}
		if g.Independent {
			f[0] = "komorebi/owners/v4"
			f = append(f, g.Locked)
		}
	}
	if n == 1 {
		if ids([]string{g.Recovery}) == nil || len(g.Binding) < 40 || len(g.Binding) > 5000 || !binding.MatchString(g.Binding) {
			return ""
		}
		f[0] = "komorebi/passkey/v1"
		f = append(f, g.Recovery, g.Binding)
	} else if g.Recovery != "" || g.Binding != "" {
		return ""
	}
	raw, err := json.Marshal(f)
	if err != nil || !signed(key, g.Signature, raw) {
		return ""
	}
	voted := map[string]bool{}
	for _, v := range g.Receipts {
		if voted[v.Key] || !slices.Contains(g.Voters, v.Key) || !signed(v.Key, v.Signature, raw) {
			return ""
		}
		voted[v.Key] = true
	}
	return hash(raw)
}

type permission struct{ history []string }

func (p permission) allows(id string) bool { return p.history == nil || slices.Contains(p.history, id) }

type pin struct {
	proof   string
	version int64
	locked  bool
}

func (c *Client) permission(ctx context.Context, account, key string, publishing *int64) (permission, error) {
	var owners struct {
		Record  json.RawMessage
		Pending []json.RawMessage
		Setup   json.RawMessage
	}
	if err := c.authorityRequest(ctx, "/owners/"+account+"?height=0", &owners); err != nil {
		return permission{}, err
	}
	if owners.Record != nil {
		var g genesis
		if json.Unmarshal(owners.Record, &g) != nil {
			return permission{}, ErrPermission
		}
		proof := g.proof(account, key)
		if proof == "" {
			return permission{}, ErrPermission
		}
		c.mu.Lock()
		defer c.mu.Unlock()
		prev := c.pins[account]
		if prev.proof != "" && prev.proof != proof {
			return permission{}, ErrPermission
		}
		c.pins[account] = pin{proof: proof}
		if publishing != nil {
			return permission{}, ErrPermission
		}
		return permission{append([]string{}, g.History...)}, nil
	}
	if owners.Pending == nil || len(owners.Pending) > 0 || owners.Setup != nil {
		return permission{}, ErrPermission
	}
	var v struct {
		Locked  *bool
		Version *int64
		Head    json.RawMessage
		Record  *envelope
	}
	if err := c.authorityRequest(ctx, "/visibility/"+account, &v); err != nil {
		return permission{}, err
	}
	if v.Head != nil || v.Version == nil || v.Locked == nil || *v.Version < 0 || *v.Version > 9007199254740991 {
		return permission{}, ErrVisibility
	}
	version, locked := *v.Version, *v.Locked
	if version == 0 {
		if locked || v.Record != nil {
			return permission{}, ErrVisibility
		}
	} else {
		wire := fmt.Sprintf(`["komorebi/visibility/v1","%s",%d,%t]`, account, version, locked)
		if v.Record == nil || v.Record.Key != key || v.Record.Wire != wire || !signed(key, v.Record.Signature, []byte(wire)) {
			return permission{}, ErrVisibility
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	prev := c.pins[account]
	if prev.proof != "" {
		return permission{}, ErrPermission
	}
	if version < prev.version || version == prev.version && locked != prev.locked {
		return permission{}, ErrVisibility
	}
	if version > 0 {
		c.pins[account] = pin{version: version, locked: locked}
	}
	if publishing != nil && (locked || version != *publishing) {
		return permission{}, ErrVisibility
	}
	return permission{}, nil
}
