package client

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"strings"

	"github.com/ieee0824/komorebi-client/internal/ownerproof"
)

var (
	ErrHandleNotFound = errors.New("account handle not found")
	ErrHandleChanged  = errors.New("account handle points to a different account")
	invalidClaim      = errors.New("invalid account handle claim")
	handlePattern     = regexp.MustCompile("^[a-z0-9_]{3,24}$")
)

// ResolveHandle returns the account ID for an exact local handle such as
// "@ast" or "ast". Use the ID as Query.Author. The authority is trusted for
// the initial assignment. Subsequent lookups on this Client reject a change.
func (c *Client) ResolveHandle(ctx context.Context, handle string) (string, error) {
	name := strings.TrimPrefix(handle, "@")
	if !handlePattern.MatchString(name) {
		return "", errors.New("invalid account handle")
	}
	var claims []envelope
	if err := c.authorityRequest(ctx, "/names?prefix="+name, &claims); err != nil {
		return "", err
	}
	if claims == nil || len(claims) > 10 {
		return "", invalidClaim
	}
	origin := strings.TrimSuffix(c.authority, "/relay/v1")
	found := make(map[string]string, len(claims))
	for _, claim := range claims {
		var fields []string
		if len(claim.Wire) > 1024 || json.Unmarshal([]byte(claim.Wire), &fields) != nil || len(fields) != 4 ||
			fields[0] != "komorebi/name/v1" || fields[1] != origin || !handlePattern.MatchString(fields[2]) ||
			!strings.HasPrefix(fields[2], name) || found[fields[2]] != "" || !digest.MatchString(fields[3]) ||
			!signed(claim.Key, claim.Signature, []byte(claim.Wire)) {
			return "", invalidClaim
		}
		if ownerproof.KeyID(claim.Key) != fields[3] {
			return "", invalidClaim
		}
		found[fields[2]] = fields[3]
	}
	account := found[name]
	if account == "" {
		return "", ErrHandleNotFound
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.handles == nil {
		c.handles = make(map[string]string)
	}
	if previous := c.handles[name]; previous != "" && previous != account {
		return "", ErrHandleChanged
	}
	c.handles[name] = account
	return account, nil
}
