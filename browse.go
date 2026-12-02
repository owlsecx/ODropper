package main

import (
	"fmt"
	"strings"
)

// ====================================================================
//  CATALOG BROWSER (shared interactive + CLI views)
// ====================================================================

// printCatalogTable prints a compact table of entries.
func printCatalogTable(entries []CatalogEntry) {
	if len(entries) == 0 {
		warnMsg("No catalog entries match.")
		return
	}
	rows := [][]string{}
	for _, e := range entries {
		rows = append(rows, []string{e.ID, trunc(e.Name, 34), e.Platform, strings.ToUpper(e.Severity), e.Technique})
	}
	table([]string{"ID", "NAME", "PLATFORM", "SEV", "MITRE"}, rows)
	fmt.Println()
	info(fmt.Sprintf("%d entr%s.", len(entries), plural(len(entries))))
}

func plural(n int) string {
	if n == 1 {
		return "y"
	}
	return "ies"
}

func trunc(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-1] + "…"
}

// showEntry prints a full catalog entry card.
func showEntry(e CatalogEntry) {
	fmt.Println()
	fmt.Println("  " + col("╭─ "+e.ID+" — "+e.Name, CY+B))
	fmt.Println("  " + col("│ Category : ", DR) + col(e.Category, W))
	fmt.Println("  " + col("│ Platform : ", DR) + col(e.Platform, W))
	fmt.Println("  " + col("│ Severity : ", DR) + col(strings.ToUpper(e.Severity), sevColor(e.Severity)))
	fmt.Println("  " + col("│ Tactic   : ", DR) + col(e.Tactic, W))
	fmt.Println("  " + col("│ Technique: ", DR) + col(e.Technique, W))
	fmt.Println("  " + col("╰─", DR))
	fmt.Println("  " + col("Summary: ", R+B) + col(e.Summary, W))
	if e.Detail != "" {
		fmt.Println()
		for _, ln := range wrap(e.Detail, 78) {
			fmt.Println("    " + col(ln, GY))
		}
	}
	if len(e.Commands) > 0 {
		fmt.Println()
		fmt.Println("  " + col("Example / reference commands:", CY+B))
		for _, c := range e.Commands {
			fmt.Println("    " + col("$ ", DR) + col(c, W))
		}
	}
	if len(e.Markers) > 0 {
		fmt.Println()
		fmt.Println("  " + col("Scan markers (regex):", CY+B))
		for _, m := range e.Markers {
			fmt.Println("    " + col(m, YLW))
		}
	}
	if len(e.Detection) > 0 {
		fmt.Println()
		fmt.Println("  " + col("Detection guidance:", CY+B))
		for _, d := range e.Detection {
			fmt.Println("    " + col("• "+d, W))
		}
	}
	if len(e.Refs) > 0 {
		fmt.Println()
		fmt.Println("  " + col("References: ", DIM) + col(strings.Join(e.Refs, "  "), GY))
	}
}

// wrap wraps text to a width.
func wrap(s string, width int) []string {
	words := strings.Fields(s)
	var lines []string
	var cur string
	for _, w := range words {
		if cur == "" {
			cur = w
		} else if len(cur)+1+len(w) <= width {
			cur += " " + w
		} else {
			lines = append(lines, cur)
			cur = w
		}
	}
	if cur != "" {
		lines = append(lines, cur)
	}
	return lines
}
