package client

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/ieee0824/komorebi-client/internal/ownerproof"
)

// ownerLog is immutable once published. The client keeps one fully verified
// log for pagination. Compact per-account pins survive eviction of that log.
type ownerLog struct {
	state   ownerproof.State
	permits map[string]string      // explicit grants in the original quorum protocol
	archive map[string]*postPolicy // epoch prefix + digest(post ID || writer ID)
}

// Bot grants are narrower than device grants, including in closed epochs.
type postPolicy struct {
	paired, writers, bots []string
}

func policyFor(s ownerproof.State) postPolicy {
	if !s.Independent || s.Locked {
		return postPolicy{}
	}
	return postPolicy{paired: s.Paired, writers: s.Writers, bots: s.Bots}
}

func (p postPolicy) allows(e signedPost) bool {
	if slices.Contains(p.bots, e.writer) {
		return e.textOnly
	}
	return slices.Contains(p.paired, e.writer) && slices.Contains(p.writers, e.writer)
}

func (l *ownerLog) allows(e signedPost) bool {
	if writer, ok := l.permits[e.ID]; ok {
		return writer == e.writer
	}
	prefix := e.nonce[:32]
	if policy, ok := l.archive[prefix+hash([]byte(e.ID+e.writer))]; ok {
		return policy.allows(e)
	}
	return prefix == l.state.EventHead()[:32] && policyFor(l.state).allows(e)
}

func (l *ownerLog) advance(b ownerproof.Block) error {
	s := l.state
	next, posts, err := s.Check(b)
	if err != nil || !s.Complete(next, b) {
		return ErrPermission
	}
	for _, id := range posts {
		if _, exists := l.permits[id]; exists {
			return ErrPermission
		}
		l.permits[id] = ownerproof.KeyID(b.Action[1].(string))
	}
	if s.Independent {
		// Proofs seal the PREVIOUS signing policy. A checkpoint advances the
		// decision chain but keeps the same event prefix until it is closed.
		policy := policyFor(s)
		prefix := s.EventHead()[:32]
		for _, v := range b.Action[3].([]any) { // shape and sort order checked by Check
			index := prefix + v.(string)
			if _, exists := l.archive[index]; exists && b.Action[0] == "checkpoint" {
				return ErrPermission
			}
			l.archive[index] = &policy
		}
	}
	l.state = next
	return nil
}

func (c *Client) deviceLog(ctx context.Context, initial ownerproof.State, history []string) (*ownerLog, error) {
	account := initial.Account
	c.mu.Lock()
	prev, cached := c.pins[account], c.lastLog
	c.mu.Unlock()
	log := &ownerLog{state: initial}
	if cached != nil && cached.state.Account == account && cached.state.Head == prev.head {
		log = cached
	} else {
		log.permits = make(map[string]string, len(history))
		for _, id := range history {
			log.permits[id] = account
		}
		log.archive = make(map[string]*postPolicy)
	}

	// Bound an open-ended replay without cutting off accounts with long
	// histories. Callers can set a longer deadline for slow authorities.
	if _, bounded := ctx.Deadline(); !bounded {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, time.Minute)
		defer cancel()
	}
	for {
		if log.state.Height == prev.height && log.state.Head != prev.head {
			return nil, ErrPermission
		}
		var reply ownerResponse
		path := fmt.Sprintf("/owners/%s?height=%d", account, log.state.Height+1)
		if err := c.authorityRequest(ctx, path, &reply); err != nil {
			return nil, err
		}
		if reply.Record == nil {
			if reply.Pending == nil || reply.Setup != nil || log.state.Height < prev.height {
				return nil, ErrPermission
			}
			break
		}
		var b ownerproof.Block
		if json.Unmarshal(reply.Record, &b) != nil {
			return nil, ErrPermission
		}
		if log == cached {
			log = &ownerLog{state: cached.state, permits: maps.Clone(cached.permits), archive: maps.Clone(cached.archive)}
		}
		if err := log.advance(b); err != nil {
			return nil, err
		}
	}
	// A replica cannot establish that an old certificate is still current.
	// Even on cache hits, require the authority's head to match the signed log.
	var tip struct {
		Head    string
		Locked  *bool
		Version *int64
	}
	if err := c.authorityRequest(ctx, "/visibility/"+account, &tip); err != nil {
		return nil, err
	}
	s := log.state
	if tip.Head != s.Head || tip.Locked == nil || *tip.Locked != s.Locked || tip.Version == nil || *tip.Version != s.VisibilityVersion {
		return nil, ErrVisibility
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	current := c.pins[account]
	if current != prev && current.head != s.Head {
		return nil, ErrPermission
	}
	c.pins[account] = pin{proof: initial.Head, height: s.Height, head: s.Head}
	c.lastLog = log
	return log, nil
}
