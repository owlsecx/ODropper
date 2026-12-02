package main

import (
	"regexp"
	"sort"
	"strings"
)

// ====================================================================
//  MARKER SCANNER
// ====================================================================

// compiledMarker pairs a catalog entry with a compiled regex marker.
type compiledMarker struct {
	entry CatalogEntry
	re    *regexp.Regexp
	raw   string
}

// buildMarkers compiles every marker in the catalog once. Markers that
// fail to compile as regex are matched as literal substrings instead.
func buildMarkers() []compiledMarker {
	var out []compiledMarker
	for _, e := range catalog {
		for _, m := range e.Markers {
			re, err := regexp.Compile("(?i)" + m)
			if err != nil {
				re = nil
			}
			out = append(out, compiledMarker{entry: e, re: re, raw: m})
		}
	}
	return out
}

// sortFindings orders findings by severity (desc) then file/line.
func sortFindings(fs []Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		ri, rj := sevRank[strings.ToLower(fs[i].Severity)], sevRank[strings.ToLower(fs[j].Severity)]
		if ri != rj {
			return ri > rj
		}
		if fs[i].File != fs[j].File {
			return fs[i].File < fs[j].File
		}
		return fs[i].Line < fs[j].Line
	})
}
