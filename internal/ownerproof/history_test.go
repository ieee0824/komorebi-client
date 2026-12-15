package ownerproof

import (
	"strings"
	"testing"
)

func TestHistoryPageBoundaries(t *testing.T) {
	a, b, c := strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 64)
	page := func(ids ...string) []string {
		return []string{ids[len(ids)-1], ownerHash(ownerJSON(ids))}
	}
	first, last := page(a), page(c)
	for _, index := range [][][]string{{first}, {last, first}, {first, first}, {first, {c, "bad"}}} {
		if validHistoryIndex(index) {
			t.Fatal("accepted invalid history index")
		}
	}
	// Even if the digest matches, the IDs must be in order and within the page.
	for _, ids := range [][]string{{a, c}, {b, b, c}, {c, b, c}} {
		index := [][]string{first, page(ids...)}
		if ValidHistoryPage(index, 1, ids) {
			t.Fatal("accepted malformed page", ids)
		}
	}
	index := [][]string{first, last}
	if ValidHistoryPage(index, 0, []string{a}) || !ValidHistoryPage(index, 1, []string{c}) {
		t.Fatal("only the last page may be short")
	}
}
