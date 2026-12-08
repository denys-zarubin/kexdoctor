package cli

import (
	"sort"
	"strings"
)

// closest returns up to max candidates that look like a misspelling of want,
// nearest first. Comparison ignores case. A candidate counts when its edit
// distance is small relative to its length, or when one is a prefix of the
// other.
func closest(want string, candidates []string, max int) []string {
	want = strings.ToLower(strings.TrimSpace(want))
	if want == "" || max < 1 {
		return nil
	}
	type scored struct {
		name string
		dist int
	}
	var hits []scored
	for _, c := range candidates {
		lc := strings.ToLower(c)
		d := editDistance(want, lc)
		limit := len(want) / 3
		if limit < 2 {
			limit = 2
		}
		switch {
		case d <= limit:
			hits = append(hits, scored{c, d})
		case len(want) >= 3 && (strings.HasPrefix(lc, want) || strings.HasPrefix(want, lc)):
			hits = append(hits, scored{c, limit + 1})
		}
	}
	sort.SliceStable(hits, func(i, j int) bool {
		if hits[i].dist != hits[j].dist {
			return hits[i].dist < hits[j].dist
		}
		return hits[i].name < hits[j].name
	})
	if len(hits) == 0 {
		return nil
	}
	if len(hits) > max {
		hits = hits[:max]
	}
	out := make([]string, len(hits))
	for i, h := range hits {
		out[i] = h.name
	}
	return out
}

// editDistance is the Levenshtein distance between two strings, counted in
// bytes. The inputs are command names, flags and rule IDs, which are ASCII.
func editDistance(a, b string) int {
	if a == b {
		return 0
	}
	prev := make([]int, len(b)+1)
	cur := make([]int, len(b)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(a); i++ {
		cur[0] = i
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
		}
		prev, cur = cur, prev
	}
	return prev[len(b)]
}
