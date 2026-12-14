package ownerproof

import "slices"

// The single voter slot identifies the legacy passkey protocol. Once an
// account adds a second key, Admins is the authoritative ordered roster.
type Admin struct{ Key, Binding, KEM string }

func (s State) Roster() []Admin {
	if !s.Independent || len(s.Voters) != 1 {
		return nil
	}
	if len(s.Admins) > 0 {
		return s.Admins
	}
	return []Admin{{Key: s.Voters[0], Binding: s.Binding}}
}
func (s State) IsAdmin(key string) bool {
	return slices.ContainsFunc(s.Roster(), func(a Admin) bool { return a.Key == key })
}
func (s State) changeAdmin(n *State, kind, signer string, value any) bool {
	args, ok := value.([]any)
	if !ok || len(args) == 0 || !s.IsAdmin(signer) {
		return false
	}
	key, _ := args[0].(string)
	roster := slices.Clone(s.Roster())
	if kind == "add-key" {
		id := KeyID(key)
		if len(args) != 4 || len(roster) >= 8 || id == "" || id == s.Account || key == s.Recovery || s.IsAdmin(key) || slices.Contains(s.Bots, id) || slices.Contains(s.Revoked, id) || slices.Contains(s.Writers, id) {
			return false
		}
		binding, _ := args[1].(string)
		kem, _ := args[2].(string)
		first, _ := args[3].(string)
		if !validBinding(binding) || (roster[0].KEM != "" && roster[0].KEM != first) {
			return false
		}
		for _, v := range []string{first, kem} {
			raw, ok := canonicalKey(v)
			if !ok || len(raw) != 1184 {
				return false
			}
		}
		roster[0].KEM = first
		for _, a := range roster {
			if a.KEM == kem {
				return false
			}
		}
		roster = append(roster, Admin{key, binding, kem})
	} else {
		if len(args) > 3 || len(roster) < 2 || key == signer || !s.IsAdmin(key) {
			return false
		}
		roster = slices.DeleteFunc(roster, func(a Admin) bool { return a.Key == key })
		n.Revoked = append(slices.Clone(s.Revoked), KeyID(key))
		// Signed removal lists are explicit. Old records with only the
		// passkey or the passkey and devices keep their original meaning.
		if len(args) >= 2 {
			lost, ok := args[1].([]any)
			if !ok || len(lost) == 0 && len(args) == 2 || len(lost) >= len(s.Writers) {
				return false
			}
			n.Writers = slices.Clone(s.Writers)
			for _, item := range lost {
				writer, _ := item.(string)
				pos := slices.Index(n.Writers, writer)
				if pos < 0 {
					return false
				}
				n.Writers = slices.Delete(n.Writers, pos, pos+1)
				n.Revoked = append(n.Revoked, writer)
			}
			if len(lost) > 0 {
				n.Paired = slices.Clone(n.Writers)
				n.Generation++
			}
		}
		if len(args) == 3 {
			bots, ok := args[2].([]any)
			if !ok || len(bots) == 0 || len(bots) > len(s.Bots) {
				return false
			}
			n.Bots = slices.Clone(s.Bots)
			for _, item := range bots {
				id, _ := item.(string)
				pos := slices.Index(n.Bots, id)
				if pos < 0 {
					return false
				}
				n.Bots = slices.Delete(n.Bots, pos, pos+1)
				n.Revoked = append(n.Revoked, id)
			}
		}
	}
	n.Admins = roster
	n.Voters = []string{roster[0].Key}
	n.Binding = roster[0].Binding
	return true
}
