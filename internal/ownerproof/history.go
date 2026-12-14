package ownerproof

import "sort"

// A signed [last ID, digest] index fits in the existing 128 KiB genesis
// envelope, including both signatures, the keys and the sealed name.
const (
	HistoryPageSize = 1024
	MaxHistoryPages = 720
)

func validHistoryIndex(pages [][]string) bool {
	if len(pages) < 2 || len(pages) > MaxHistoryPages {
		return false
	}
	for i, page := range pages {
		if len(page) != 2 || !validDigest(page[0]) || !validDigest(page[1]) ||
			i > 0 && page[0] <= pages[i-1][0] {
			return false
		}
	}
	return true
}

// HistoryPageFor locates the only possible page in a verified genesis.
func HistoryPageFor(pages [][]string, id string) int {
	i := sort.Search(len(pages), func(i int) bool { return pages[i][0] >= id })
	if i == len(pages) {
		return -1
	}
	return i
}

// ValidHistoryPage verifies the exact list, not just inclusion in an ID range.
// Callers must first authenticate the index with Genesis.Initial.
func ValidHistoryPage(pages [][]string, index int, ids []string) bool {
	if index < 0 || index >= len(pages) || len(ids) == 0 || len(ids) > HistoryPageSize ||
		index+1 < len(pages) && len(ids) != HistoryPageSize || ids[len(ids)-1] != pages[index][0] {
		return false
	}
	last := ""
	if index > 0 {
		last = pages[index-1][0]
	}
	for _, id := range ids {
		if !validDigest(id) || id <= last {
			return false
		}
		last = id
	}
	return ownerHash(ownerJSON(ids)) == pages[index][1]
}
