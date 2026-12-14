package posttext

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestValid(t *testing.T) {
	const link = "https://docs.test/"
	bytesLeft := 2048 - len(link)
	full := link + strings.Repeat("あ", bytesLeft/3) + strings.Repeat("x", bytesLeft%3)
	five := strings.Repeat(full+" ", 4) + full
	for _, tc := range []struct {
		name, text string
		want       bool
	}{
		{"empty", "", true},
		{"plain", strings.Repeat("🌱", 180), true},
		{"too many characters", strings.Repeat("🌱", 181), false},
		{"URL only", full, true},
		{"multibyte URL too long", full + "a", false},
		{"URL plus punctuation", full + "。", true},
		{"full post", strings.Repeat("🌱", 176) + five, true},
		{"separators count", strings.Repeat("🌱", 177) + five, false},
		{"six links", strings.Repeat(link+" ", 6), false},
		{"invalid UTF-8", link + "\xff", false},
		{"invalid URL counts as text", strings.Repeat("https://user@site.test ", 6), true},
		{"invalid URL too long", link + strings.Repeat("a", 180) + "%XY", false},
		{"bounded input", strings.Repeat("a", MaxBodyBytes+1), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := Valid(tc.text); got != tc.want {
				t.Fatalf("Valid returned %t, want %t", got, tc.want)
			}
		})
	}
}

// The TypeScript tests use the same URL boundary and plain-text examples.
func TestLinkBoundaries(t *testing.T) {
	data, err := os.ReadFile("../../test/post-text.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Text       string
		Characters int
	}
	if err := json.Unmarshal(data, &cases); err != nil || len(cases) == 0 {
		t.Fatal("invalid link examples", err)
	}
	for _, tc := range cases {
		max := strings.Repeat("あ", maxText-tc.Characters) + tc.Text
		if !Valid(max) || Valid("あ"+max) {
			t.Errorf("%q should count as %d characters", tc.Text, tc.Characters)
		}
	}
}

func TestLegacyBudget(t *testing.T) {
	short := strings.Repeat("https://a.test/ ", 6)
	if Valid(short) || !ValidStored(short) || ValidStored(short+strings.Repeat("あ", 100)) {
		t.Fatal("only short historical posts may exceed the URL count")
	}
}
