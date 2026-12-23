package cfgbackup

import (
	"fmt"
	"strings"
)

// DiffResult summarizes differences between two configuration versions.
type DiffResult struct {
	Changed      bool   `json:"changed"`
	AddedLines   int    `json:"added_lines"`
	RemovedLines int    `json:"removed_lines"`
	Unified      string `json:"unified"`
}

const maxDiffLines = 2000

// UnifiedDiff computes a bounded line-based unified diff between oldText and newText.
func UnifiedDiff(oldLabel, newLabel, oldText, newText string) DiffResult {
	if oldText == newText {
		return DiffResult{Changed: false, Unified: ""}
	}
	a := splitLines(oldText)
	b := splitLines(newText)
	// For very large configs (>maxDiffLines per side), fall back to a bounded
	// line-position comparison so memory stays strictly O(n).
	if len(a) > maxDiffLines || len(b) > maxDiffLines {
		return fastDiff(oldLabel, newLabel, a, b)
	}
	n, m := len(a), len(b)
	// LCS DP table.
	dp := make([][]int, n+1)
	for i := range dp {
		dp[i] = make([]int, m+1)
	}
	for i := n - 1; i >= 0; i-- {
		for j := m - 1; j >= 0; j-- {
			if a[i] == b[j] {
				dp[i][j] = dp[i+1][j+1] + 1
			} else if dp[i+1][j] >= dp[i][j+1] {
				dp[i][j] = dp[i+1][j]
			} else {
				dp[i][j] = dp[i][j+1]
			}
		}
	}
	type edit struct {
		op   byte // ' ', '-', '+'
		line string
	}
	var edits []edit
	i, j := 0, 0
	added, removed := 0, 0
	for i < n || j < m {
		if i < n && j < m && a[i] == b[j] {
			edits = append(edits, edit{' ', a[i]})
			i++
			j++
		} else if i < n && (j == m || dp[i+1][j] >= dp[i][j+1]) {
			edits = append(edits, edit{'-', a[i]})
			removed++
			i++
		} else {
			edits = append(edits, edit{'+', b[j]})
			added++
			j++
		}
	}
	var out strings.Builder
	fmt.Fprintf(&out, "--- %s\n+++ %s\n", oldLabel, newLabel)
	const ctxLines = 3
	// Emit only changed regions with up to ctxLines of surrounding context.
	show := make([]bool, len(edits))
	for k, e := range edits {
		if e.op != ' ' {
			lo := max(0, k-ctxLines)
			hi := min(len(edits)-1, k+ctxLines)
			for x := lo; x <= hi; x++ {
				show[x] = true
			}
		}
	}
	inHunk := false
	for k, e := range edits {
		if !show[k] {
			inHunk = false
			continue
		}
		if !inHunk {
			out.WriteString("@@\n")
			inHunk = true
		}
		out.WriteByte(e.op)
		out.WriteString(e.line)
		out.WriteByte('\n')
	}
	return DiffResult{
		Changed:      added > 0 || removed > 0,
		AddedLines:   added,
		RemovedLines: removed,
		Unified:      out.String(),
	}
}

func fastDiff(oldLabel, newLabel string, a, b []string) DiffResult {
	var out strings.Builder
	fmt.Fprintf(&out, "--- %s\n+++ %s\n@@ (large config summary) @@\n", oldLabel, newLabel)
	added, removed := 0, 0
	maxLen := max(len(a), len(b))
	shown := 0
	for i := 0; i < maxLen; i++ {
		hasA, hasB := i < len(a), i < len(b)
		if hasA && hasB && a[i] == b[i] {
			continue
		}
		if hasA {
			removed++
			if shown < 400 {
				fmt.Fprintf(&out, "-%s\n", a[i])
				shown++
			}
		}
		if hasB {
			added++
			if shown < 400 {
				fmt.Fprintf(&out, "+%s\n", b[i])
				shown++
			}
		}
	}
	return DiffResult{Changed: added > 0 || removed > 0, AddedLines: added, RemovedLines: removed, Unified: out.String()}
}

func splitLines(s string) []string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	if s == "" {
		return nil
	}
	s = strings.TrimSuffix(s, "\n")
	return strings.Split(s, "\n")
}
