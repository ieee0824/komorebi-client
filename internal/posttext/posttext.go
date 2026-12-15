// Package posttext validates the length of signed post bodies.
package posttext

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"regexp/syntax"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	maxText     = 180
	maxLinks    = 5
	maxURLBytes = 2048
	// MaxBodyBytes is the largest possible UTF-8 text including all URLs.
	MaxBodyBytes = maxText*utf8.UTFMax + maxLinks*maxURLBytes
	// MaxWireBytes also accommodates JSON escaping and signed post metadata.
	MaxWireBytes = 12 << 10
)

// Keep token boundaries and host checks in sync with typescript/post-text.js.
// ECMAScript \s includes all Unicode separators and BOM, but not NEXT LINE.
const space = `\t-\r\p{Z}\x{feff}`

var (
	candidate = regexp.MustCompile(`(?i)https?://[^` + space + `<>"'「」『』【】（）［］｛｝《》〈〉。、，！？：；“”‘’…]+`)
	authority = regexp.MustCompile(`^[hH][tT][tT][pP][sS]?://(\[[a-fA-F0-9:.]+\]|[a-zA-Z0-9.-]+)(?::([0-9]{1,5}))?([/?#]|$)`)
	hostTail  = regexp.MustCompile(`^[^` + space + `/?#]*[.。．｡@%][^` + space + `\p{Pe}\p{Pf}."']`)
	number    = regexp.MustCompile(`^([0-9]+|0x[0-9a-f]*)$`)
)

// Valid counts the Unicode code points outside automatic links. Empty bodies
// are allowed here because media and plain reposts do not require text.
func Valid(s string) bool {
	if len(s) > MaxBodyBytes || !utf8.ValidString(s) {
		return false
	}
	chars, links := utf8.RuneCountInString(s), 0
	if !strings.Contains(s, "://") {
		return chars <= maxText
	}
	for _, match := range candidate.FindAllStringIndex(s, -1) {
		start := match[0]
		if start > 0 && syntax.IsWordChar(rune(s[start-1])) {
			continue
		}
		label := urlLabel(s[start:match[1]])
		if !linkable(label, s[start+len(label):]) {
			continue
		}
		links++
		if links > maxLinks || len(label) > maxURLBytes {
			return false
		}
		chars -= utf8.RuneCountInString(label)
	}
	return chars <= maxText
}

// ValidStored also accepts the former 180-character format. Six short links
// were legal then. Rejecting one would stall an entire replication batch.
// New submissions, including edits, must always use Valid.
func ValidStored(s string) bool {
	if len(s) <= maxText*utf8.UTFMax && utf8.ValidString(s) && utf8.RuneCountInString(s) <= maxText {
		return true
	}
	return Valid(s)
}

func urlLabel(s string) string {
	// Keep balanced brackets in paths and IPv6 addresses. The first
	// unmatched closing bracket and subsequent prose are outside the URL.
	var round, square, brace int
	for i, c := range s {
		switch c {
		case '(':
			round++
		case '[':
			square++
		case '{':
			brace++
		case ')':
			round--
		case ']':
			square--
		case '}':
			brace--
		}
		if round < 0 || square < 0 || brace < 0 {
			s = s[:i]
			break
		}
	}
	return strings.TrimRight(s, ".,!?:;")
}

func linkable(label, after string) bool {
	parts := authority.FindStringSubmatch(label)
	if parts == nil || parts[3] == "" && hostTail.MatchString(after) {
		return false
	}
	if parts[2] != "" {
		if _, err := strconv.ParseUint(parts[2], 10, 16); err != nil {
			return false
		}
	}
	for _, c := range label {
		if c < 0x20 || c == 0x7f || c == '\\' || c >= '\u200b' && c <= '\u200f' || unicode.Is(unicode.Bidi_Control, c) {
			return false
		}
	}
	// Validate percent escapes even in query strings and fragments, without
	// using the decoded value for either length or signature verification.
	if _, err := url.PathUnescape(label); err != nil {
		return false
	}
	return literalHost(strings.ToLower(parts[1]))
}

func literalHost(host string) bool {
	if host[0] == '[' {
		ip, err := netip.ParseAddr(host[1 : len(host)-1])
		if err != nil || !ip.Is6() {
			return false
		}
		// WHATWG URL serializes IPv4-mapped IPv6 in hex, unlike netip.
		if ip.Is4In6() {
			b := ip.As16()
			return host == fmt.Sprintf("[::ffff:%x:%x]", binary.BigEndian.Uint16(b[12:]), binary.BigEndian.Uint16(b[14:]))
		}
		return host == "["+ip.String()+"]"
	}
	// A numeric final label triggers browser IPv4 parsing. Accept only the
	// canonical four-part decimal form, not shorthand, octal or hex.
	if number.MatchString(host[strings.LastIndexByte(host, '.')+1:]) {
		ip, err := netip.ParseAddr(host)
		return err == nil && ip.Is4() && ip.String() == host
	}
	for part := range strings.SplitSeq(host, ".") {
		if len(part) == 0 || len(part) > 63 || part[0] == '-' || part[len(part)-1] == '-' || strings.HasPrefix(part, "xn--") {
			return false
		}
	}
	return true
}
