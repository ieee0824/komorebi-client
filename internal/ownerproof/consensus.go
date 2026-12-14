// Package ownerproof verifies the signed account log without network or storage access.
package ownerproof

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
)

type Vote struct {
	Key       string `json:"key"`
	Signature string `json:"signature"`
}
type Genesis struct {
	Recovery     string     `json:"recovery,omitempty"`
	Binding      string     `json:"binding,omitempty"`
	Locked       bool       `json:"locked,omitempty"`
	Independent  bool       `json:"independent,omitempty"`
	Writers      []string   `json:"writers,omitempty"`
	Root         string     `json:"root"`
	History      []string   `json:"history,omitempty"`
	HistoryPages [][]string `json:"historyPages,omitempty"`
	Voters       []string   `json:"voters"`
	Signature    string     `json:"signature"`
	Receipts     []Vote     `json:"receipts"`
}
type Block struct {
	Action   []any  `json:"action"`
	Round    *int64 `json:"round"`
	Prevotes []Vote `json:"prevotes,omitempty"`
	Commits  []Vote `json:"commits,omitempty"`
	Receipts []Vote `json:"receipts,omitempty"`
}
type State struct {
	ArchiveHead                      string   `json:",omitempty"`
	Bots                             []string `json:",omitempty"`
	Admins                           []Admin  `json:",omitempty"`
	Recovery, Binding                string
	Independent                      bool
	Locked                           bool
	VisibilityVersion                int64
	Account, Head                    string
	Generation, Height               int64
	Voters, Writers, Revoked, Paired []string
}

// A checkpoint advances the owner log but leaves event signing permissions
// unchanged until the final decision seals the remainder of the epoch.
func (s State) EventHead() string {
	if s.ArchiveHead != "" {
		return s.ArchiveHead
	}
	return s.Head
}

func ownerJSON(v any) []byte    { b, _ := json.Marshal(v); return b }
func ownerHash(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
func validOwnerVotes(keys []string, msg []byte, votes []Vote) bool {
	if len(votes) > 4 {
		return false
	}
	seen := map[string]bool{}
	for _, v := range votes {
		if seen[v.Key] || !slices.Contains(keys, v.Key) || !Verify(v.Key, msg, v.Signature) {
			return false
		}
		seen[v.Key] = true
	}
	return true
}

// Initial checks the signed setup, which can still have partial receipts.
// Readers must require one receipt from each voter before trusting this state.
func (g Genesis) Initial(account string) (State, bool) {
	count := len(g.Voters)
	if g.HistoryPages != nil && (!g.Independent || count != 1 || g.History != nil || !validHistoryIndex(g.HistoryPages)) {
		return State{}, false
	}
	if (g.Locked && !g.Independent) || (count != 4 && !(g.Independent && (count == 1 || count == 2 || count == 3))) || (g.Independent && len(g.Writers) != count) || (len(g.Receipts) != count && (len(g.Receipts) == 0 || len(g.Writers) != count)) || KeyID(g.Root) != account {
		return State{}, false
	}
	ids := []string{}
	for _, key := range g.Voters {
		id := KeyID(key)
		if id == "" || id == account || slices.Contains(ids, id) {
			return State{}, false
		}
		ids = append(ids, id)
	}
	msg := ownerJSON([]any{"komorebi/owners/v1", account, ids})
	if g.History != nil {
		if len(g.History) == 0 || len(g.History) > 1024 {
			return State{}, false
		}
		for i, id := range g.History {
			if !validDigest(id) || i > 0 && id <= g.History[i-1] {
				return State{}, false
			}
		}
		msg = ownerJSON([]any{"komorebi/owners/v2", account, ids, g.History})
	}
	var writers []string
	if g.Writers != nil {
		if len(g.Writers) != count {
			return State{}, false
		}
		for _, key := range g.Writers {
			id := KeyID(key)
			if id == "" || id == account || slices.Contains(ids, id) || slices.Contains(writers, id) {
				return State{}, false
			}
			writers = append(writers, id)
		}
		domain := "komorebi/owners/v3"
		if g.Independent {
			domain = "komorebi/owners/v4"
			if count == 1 {
				domain = "komorebi/passkey/v1"
			}
		}
		fields := []any{domain, account, ids, writers, g.History}
		if g.HistoryPages != nil {
			fields[0], fields[4] = "komorebi/passkey/v2", g.HistoryPages
		}
		if g.Independent {
			fields = append(fields, g.Locked)
		}
		if count == 1 {
			rid := KeyID(g.Recovery)
			if rid == "" || rid == account || rid == ids[0] || rid == writers[0] || !validBinding(g.Binding) {
				return State{}, false
			}
			fields = append(fields, g.Recovery, g.Binding)
		}
		msg = ownerJSON(fields)
	}
	if count != 1 && (g.Recovery != "" || g.Binding != "") {
		return State{}, false
	}
	return State{Recovery: g.Recovery, Binding: g.Binding, Locked: g.Locked, Independent: g.Independent, Account: account, Head: ownerHash(msg), Voters: g.Voters, Writers: writers, Paired: slices.Clone(writers)}, Verify(g.Root, msg, g.Signature) && validOwnerVotes(g.Voters, msg, g.Receipts)
}

var ErrInvalid = errors.New("invalid owner decision")

func validBinding(v string) bool {
	if len(v) < 40 || len(v) > 5000 {
		return false
	}
	for _, c := range v {
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '/' || c == '=') {
			return false
		}
	}
	return true
}

// Proposal checks the requested change without verifying any votes.
func (s State) Proposal(b Block) (State, []string, error) {
	if b.Round == nil || *b.Round < 0 || *b.Round > 9007199254740991 || len(b.Action) < 2 || len(b.Action) > 4 {
		return s, nil, ErrInvalid
	}
	kind, _ := b.Action[0].(string)
	key, _ := b.Action[1].(string)
	id := KeyID(key)
	if id == "" || id == s.Account || slices.Contains(s.Revoked, id) {
		return s, nil, ErrInvalid
	}
	n := s
	n.ArchiveHead = ""
	n.Height++
	n.Head = ownerHash(ownerJSON([]any{"komorebi/decision/v1", s.Account, s.Generation, n.Height, s.Head, b.Action}))
	var posts []string
	passkey := s.Independent && len(s.Voters) == 1
	change := kind == "checkpoint" || kind == "bot" || kind == "add-key" || kind == "remove-key"
	if passkey && !change && kind != "visibility" && kind != "device" && kind != "rotate" {
		return s, nil, ErrInvalid
	}
	if s.Independent {
		if (!(passkey && (change || kind == "device" || kind == "rotate")) && kind != "passkey" && kind != "visibility" && kind != "replace" && kind != "expand") || len(b.Action) != 4 {
			return s, nil, ErrInvalid
		}
		proofs, ok := b.Action[3].([]any)
		if !ok || len(proofs) > 1024 || (kind == "checkpoint" && len(proofs) != 1024) {
			return s, nil, ErrInvalid
		}
		last := ""
		for _, v := range proofs {
			proof, _ := v.(string)
			if !validDigest(proof) || proof <= last {
				return s, nil, ErrInvalid
			}
			last = proof
		}
		b.Action = b.Action[:3]
	}
	switch kind {
	case "checkpoint":
		if !passkey || (!s.IsAdmin(key) && key != s.Recovery) || b.Action[2] != s.EventHead() || !validDigest(s.EventHead()) {
			return s, nil, ErrInvalid
		}
		n.ArchiveHead = s.EventHead()
	case "bot":
		if !passkey || !s.IsAdmin(key) {
			return s, nil, ErrInvalid
		}
		pair, ok := b.Action[2].([]any)
		if !ok || len(pair) != 2 {
			return s, nil, ErrInvalid
		}
		bot, _ := pair[0].(string)
		grant, ok := pair[1].(bool)
		ix := slices.Index(s.Bots, bot)
		if !ok || !validDigest(bot) || bot == s.Account || bot == KeyID(s.Recovery) || slices.Contains(s.Writers, bot) || slices.Contains(s.Revoked, bot) || grant != (ix < 0) || grant && len(s.Bots) >= 4 {
			return s, nil, ErrInvalid
		}
		for _, a := range s.Roster() {
			if bot == KeyID(a.Key) {
				return s, nil, ErrInvalid
			}
		}
		n.Bots = slices.Clone(s.Bots)
		if grant {
			n.Bots = append(n.Bots, bot)
		} else {
			n.Bots = slices.Delete(n.Bots, ix, ix+1)
			n.Revoked = append(slices.Clone(s.Revoked), bot)
		}
	case "add-key", "remove-key":
		if !passkey || !s.changeAdmin(&n, kind, key, b.Action[2]) {
			return s, nil, ErrInvalid
		}
	case "passkey":
		if !s.Independent || passkey || !slices.Contains(s.Voters, key) || len(s.Paired) != len(s.Voters) {
			return s, nil, ErrInvalid
		}
		values, ok := b.Action[2].([]any)
		if !ok || len(values) != 3 {
			return s, nil, ErrInvalid
		}
		admin, _ := values[0].(string)
		n.Recovery, _ = values[1].(string)
		n.Binding, _ = values[2].(string)
		if admin == n.Recovery || !validBinding(n.Binding) {
			return s, nil, ErrInvalid
		}
		for _, k := range []string{admin, n.Recovery} {
			digest := KeyID(k)
			if digest == "" || digest == s.Account || slices.Contains(s.Voters, k) || slices.Contains(s.Writers, digest) || slices.Contains(s.Revoked, digest) {
				return s, nil, ErrInvalid
			}
		}
		n.Revoked = slices.Clone(s.Revoked)
		for _, k := range s.Voters {
			n.Revoked = append(n.Revoked, KeyID(k))
		}
		n.Voters = []string{admin}
		n.Generation++
	case "rotate":
		if !passkey || key != s.Recovery {
			return s, nil, ErrInvalid
		}
		values, ok := b.Action[2].([]any)
		if !ok || len(values) != 4 {
			return s, nil, ErrInvalid
		}
		n.Revoked = append(slices.Clone(s.Revoked), s.Writers...)
		n.Revoked = append(n.Revoked, s.Bots...)
		n.Bots = nil
		n.Revoked = append(n.Revoked, id)
		for _, a := range s.Roster() {
			n.Revoked = append(n.Revoked, KeyID(a.Key))
		}
		n.Admins = nil
		ids := []string{}
		for _, v := range values[:3] {
			k, _ := v.(string)
			digest := KeyID(k)
			if digest == "" || digest == s.Account || slices.Contains(n.Revoked, digest) || slices.Contains(ids, digest) {
				return s, nil, ErrInvalid
			}
			ids = append(ids, digest)
		}
		n.Binding, _ = values[3].(string)
		if !validBinding(n.Binding) {
			return s, nil, ErrInvalid
		}
		n.Voters = []string{values[0].(string)}
		n.Recovery = values[1].(string)
		n.Writers = []string{ids[2]}
		n.Paired = slices.Clone(n.Writers)
		n.Generation++
	case "device":
		if !passkey || !s.IsAdmin(key) {
			return s, nil, ErrInvalid
		}
		pair, ok := b.Action[2].([]any)
		if !ok || len(pair) != 2 {
			return s, nil, ErrInvalid
		}
		old, ok1 := pair[0].(string)
		fresh, ok2 := pair[1].(string)
		if !ok1 || !ok2 || old == "" && fresh == "" {
			return s, nil, ErrInvalid
		}
		if old != "" {
			i := slices.Index(s.Writers, old)
			if i < 0 {
				return s, nil, ErrInvalid
			}
			n.Writers = slices.Delete(slices.Clone(s.Writers), i, i+1)
			n.Revoked = append(slices.Clone(s.Revoked), old)
		}
		if fresh != "" {
			w := KeyID(fresh)
			if w == "" || w == id || w == s.Account || s.IsAdmin(fresh) || slices.Contains(s.Bots, w) || fresh == s.Recovery || slices.Contains(s.Writers, w) || slices.Contains(s.Revoked, w) {
				return s, nil, ErrInvalid
			}
			n.Writers = append(slices.Clone(n.Writers), w)
		}
		if len(n.Writers) < 1 || len(n.Writers) > 4 {
			return s, nil, ErrInvalid
		}
		n.Paired = slices.Clone(n.Writers)
		n.Generation++
	case "independent":
		if s.Independent || len(b.Action) != 2 || !slices.Contains(s.Voters, key) || len(s.Paired) != len(s.Voters) {
			return s, nil, ErrInvalid
		}
		n.Independent = true
	case "approve":
		if len(b.Action) != 2 || slices.Contains(s.Voters, key) || slices.Contains(s.Writers, id) {
			return s, nil, ErrInvalid
		}
		n.Writers = append(slices.Clone(s.Writers), id)
	case "revoke":
		i := slices.Index(s.Writers, id)
		if len(b.Action) != 2 || i < 0 {
			return s, nil, ErrInvalid
		}
		n.Writers = slices.Delete(slices.Clone(s.Writers), i, i+1)
		n.Revoked = append(slices.Clone(s.Revoked), id)
	case "visibility":
		if len(b.Action) != 3 || (!slices.Contains(s.Voters, key) && !s.IsAdmin(key)) {
			return s, nil, ErrInvalid
		}
		locked, ok := b.Action[2].(bool)
		if !ok || locked == s.Locked {
			return s, nil, ErrInvalid
		}
		n.Locked = locked
		n.VisibilityVersion++
	case "permit":
		if s.Locked || len(b.Action) != 3 || !slices.Contains(s.Writers, id) {
			return s, nil, ErrInvalid
		}
		values, _ := b.Action[2].([]any)
		if len(values) < 1 || len(values) > 32 {
			return s, nil, ErrInvalid
		}
		for _, v := range values {
			post, _ := v.(string)
			if !validDigest(post) || slices.Contains(posts, post) {
				return s, nil, ErrInvalid
			}
			posts = append(posts, post)
		}
	case "replace", "expand":
		expand := kind == "expand"
		if expand && (!s.Independent || len(s.Voters) >= 4) {
			return s, nil, ErrInvalid
		}
		i := slices.Index(s.Voters, key)
		if len(b.Action) != 3 || i < 0 {
			return s, nil, ErrInvalid
		}
		replacement, _ := b.Action[2].(string)
		if len(s.Paired) > 0 {
			pair, _ := b.Action[2].([]any)
			if len(pair) != 2 || len(s.Paired) != len(s.Voters) {
				return s, nil, ErrInvalid
			}
			replacement, _ = pair[0].(string)
			writer, _ := pair[1].(string)
			wid := KeyID(writer)
			if wid == "" || wid == s.Account || writer == replacement || slices.Contains(s.Voters, writer) || slices.Contains(s.Writers, wid) || slices.Contains(s.Revoked, wid) {
				return s, nil, ErrInvalid
			}
			if expand {
				n.Paired = append(slices.Clone(s.Paired), wid)
				n.Writers = append(slices.Clone(s.Writers), wid)
			} else {
				old := s.Paired[i]
				n.Paired = slices.Clone(s.Paired)
				n.Paired[i] = wid
				n.Writers = append(slices.DeleteFunc(slices.Clone(s.Writers), func(x string) bool { return x == old }), wid)
				if !slices.Contains(s.Revoked, old) {
					n.Revoked = append(slices.Clone(n.Revoked), old)
				}
			}
		}
		rid := KeyID(replacement)
		if rid == "" || rid == s.Account || slices.Contains(s.Voters, replacement) || slices.Contains(s.Writers, rid) || slices.Contains(s.Revoked, rid) {
			return s, nil, ErrInvalid
		}
		n.Voters = slices.Clone(s.Voters)
		if expand {
			n.Voters = append(n.Voters, replacement)
		} else {
			n.Voters[i] = replacement
			n.Revoked = append(slices.Clone(n.Revoked), id)
		}
		n.Generation++
	default:
		return s, nil, ErrInvalid
	}
	return n, posts, nil
}

// Check verifies every supplied vote, including those on a partial proposal.
// A reader must also require a complete quorum before applying the change.
func (s State) Check(b Block) (State, []string, error) {
	n, posts, err := s.Proposal(b)
	if err != nil {
		return s, nil, err
	}
	msg := func(phase string) []byte {
		return ownerJSON([]any{"komorebi/vote/v1", s.Account, s.Generation, n.Height, s.Head, n.Head, *b.Round, phase})
	}
	signers := s.Voters
	receivers := n.Voters
	add := b.Action[0] == "add-key"
	if s.Independent && len(s.Voters) == 1 && b.Action[0] != "rotate" {
		signers = []string{b.Action[1].(string)}
		receivers = signers
		if add {
			receivers = []string{n.Admins[len(n.Admins)-1].Key}
		}
	}
	if b.Action[0] == "rotate" {
		signers = []string{s.Recovery}
	}
	if len(b.Prevotes)+len(b.Commits)+len(b.Receipts) == 0 ||
		!validOwnerVotes(signers, msg("prevote"), b.Prevotes) || !validOwnerVotes(signers, msg("commit"), b.Commits) ||
		(len(b.Receipts) > 0 && n.Generation == s.Generation && !add) || !validOwnerVotes(receivers, msg("receive"), b.Receipts) {
		return s, nil, ErrInvalid
	}

	return n, posts, nil
}

// Complete checks the thresholds after Check, or after merging checked votes.
func (s State) Complete(n State, b Block) bool {
	need := min(3, len(s.Voters))
	return len(b.Prevotes) >= need && len(b.Commits) >= need &&
		(n.Generation == s.Generation && b.Action[0] != "add-key" || len(b.Receipts) >= min(3, len(n.Voters)))
}
