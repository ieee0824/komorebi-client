package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/ieee0824/komorebi-client/internal/ownerproof"
)

var ErrPermission = errors.New("cannot confirm posting permission")
var ErrVisibility = errors.New("cannot confirm current public visibility")

func signed(key, signature string, raw []byte) bool {
	return ownerproof.Verify(key, raw, signature)
}

type pin struct {
	proof, head     string
	height, version int64
	locked          bool
}

// A permission belongs to one author on one page. Only a non-root signer
// needs the decisions after genesis. Do not cache a signer's verdict by author.
type permission struct {
	initial      ownerproof.State
	history      []string
	historyPages [][]string
	verified     map[int][]string
	log          *ownerLog
}

// Signed page boundaries select the only possible page. Only exact membership
// in the verified contents authorizes a retired root, never the range alone.
func (p *permission) allowsRoot(ctx context.Context, c *Client, id string) (bool, error) {
	if p.historyPages == nil {
		return p.initial.Head == "" || slices.Contains(p.history, id), nil
	}
	index := ownerproof.HistoryPageFor(p.historyPages, id)
	if index < 0 {
		return false, nil
	}
	ids, ok := p.verified[index]
	if !ok {
		path := fmt.Sprintf("/owners/%s?height=0&historyPage=%d", p.initial.Account, index)
		if err := c.authorityRequest(ctx, path, &ids); err != nil {
			return false, err
		}
		if !ownerproof.ValidHistoryPage(p.historyPages, index, ids) {
			return false, ErrPermission
		}
		if p.verified == nil {
			p.verified = make(map[int][]string)
		}
		p.verified[index] = ids
	}
	_, found := slices.BinarySearch(ids, id)
	return found, nil
}

func (p *permission) allows(ctx context.Context, c *Client, event signedPost) (bool, error) {
	if event.writer == event.Author {
		return p.allowsRoot(ctx, c, event.ID)
	}
	if p.initial.Head == "" {
		return false, nil
	}
	if p.log == nil {
		log, err := c.deviceLog(ctx, p.initial, p.history)
		if err != nil {
			return false, err
		}
		p.log = log
	}
	return p.log.allows(event), nil
}

type ownerResponse struct {
	Record  json.RawMessage
	Pending []json.RawMessage
	Setup   json.RawMessage
}

func (c *Client) permission(ctx context.Context, account string, publishing *int64) (*permission, error) {
	var owners ownerResponse
	if err := c.authorityRequest(ctx, "/owners/"+account+"?height=0", &owners); err != nil {
		return nil, err
	}
	if owners.Record != nil {
		var g ownerproof.Genesis
		if json.Unmarshal(owners.Record, &g) != nil || len(g.Receipts) != len(g.Voters) {
			return nil, ErrPermission
		}
		state, ok := g.Initial(account)
		if !ok {
			return nil, ErrPermission
		}
		c.mu.Lock()
		defer c.mu.Unlock()
		prev := c.pins[account]
		if prev.proof != "" && prev.proof != state.Head {
			return nil, ErrPermission
		}
		if prev.proof == "" {
			c.pins[account] = pin{proof: state.Head, head: state.Head}
		}
		if publishing != nil {
			return nil, ErrPermission
		}
		return &permission{initial: state, history: g.History, historyPages: g.HistoryPages}, nil
	}
	if owners.Pending == nil || len(owners.Pending) > 0 || owners.Setup != nil {
		return nil, ErrPermission
	}
	var v struct {
		Locked  *bool
		Version *int64
		Head    json.RawMessage
		Record  *envelope
	}
	if err := c.authorityRequest(ctx, "/visibility/"+account, &v); err != nil {
		return nil, err
	}
	if v.Head != nil || v.Version == nil || v.Locked == nil || *v.Version < 0 || *v.Version > 9007199254740991 {
		return nil, ErrVisibility
	}
	version, locked := *v.Version, *v.Locked
	if version == 0 {
		if locked || v.Record != nil {
			return nil, ErrVisibility
		}
	} else {
		wire := fmt.Sprintf(`["komorebi/visibility/v1","%s",%d,%t]`, account, version, locked)
		if v.Record == nil || ownerproof.KeyID(v.Record.Key) != account || v.Record.Wire != wire || !signed(v.Record.Key, v.Record.Signature, []byte(wire)) {
			return nil, ErrVisibility
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	prev := c.pins[account]
	if prev.proof != "" {
		return nil, ErrPermission
	}
	if version < prev.version || version == prev.version && locked != prev.locked {
		return nil, ErrVisibility
	}
	if version > 0 {
		c.pins[account] = pin{version: version, locked: locked}
	}
	if publishing != nil && (locked || version != *publishing) {
		return nil, ErrVisibility
	}
	return &permission{}, nil
}
