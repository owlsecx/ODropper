package main

import (
	"fmt"
	"strings"
)

// ====================================================================
//  HOW TO USE SCREEN  (mandatory — menu item + --howto flag)
// ====================================================================

type HowtoSection struct {
	Title string
	Lines []string
}

var howtoSections = []HowtoSection{
	{Title: "LEGAL & ETHICAL WARNING", Lines: []string{
		"ODropper is for AUTHORIZED security testing, detection engineering and education ONLY.",
		"Use it exclusively on systems, files and logs you own or are explicitly permitted",
		"in writing to assess. Unauthorized use of the techniques catalogued here may be a crime.",
		"This tool is an OFFLINE analyzer / planner / catalog: it does NOT launch live attacks",
		"against third-party systems. You are solely responsible for staying in scope.",
	}},
	{Title: "HOW TO USE", Lines: []string{
		"1. Browse the catalog for techniques, markers, detection and MITRE mapping.",
		"2. Collect authorized offline inputs (configs, logs, captures, dumps).",
		"3. Run: ODropper --scan sample.ps1 --layers --format sarif --output out.sarif",
		"4. Binaries are handled too: ASCII + UTF-16 strings are extracted first.",
		"5. Use 'MITRE technique index' to pivot by technique.",
		"6. Export findings as txt|md|json|csv|sarif; generate Sigma via --sigma.",
	}},
	{Title: "REQUIREMENTS", Lines: []string{
		"- Offline analyzer/planner; Go stdlib only; no live attacks.",
		"- Authorized testing only; written permission required.",
		"- Inputs are text configs, logs, or synthetic lab samples.",
	}},
	{Title: "FEATURE / PROTOCOL NOTES", Lines: []string{
		"Decodes -EncodedCommand, base64, hex/\\x, char-code arrays and string concatenation (3 levels).",
		"One marker of a multi-marker technique is a weak signal; full severity needs two.",
		"Download + execute primitives together raise a kill-chain finding (CRITICAL with evasion).",
		"Catalog spans macro/HTA/LNK/ISO/LOLBin/reflective droppers.",
		"Benign lab analysis — does not fetch remote payloads.",
	}},
}

// showHowto renders the HOW TO USE screen.
func showHowto() {
	clear()
	banner()
	sectionHeader("How To Use — " + APPNAME)
	for _, s := range howtoSections {
		fmt.Println()
		fmt.Println("  " + col("» "+s.Title, CY+B))
		for _, ln := range s.Lines {
			if ln == "" {
				fmt.Println()
				continue
			}
			fmt.Println("    " + col(ln, W))
		}
	}
	line(64)
	fmt.Println("  " + col("Primary MITRE mapping: ", DIM) + col(PRIMARY_MITRE, CY))
	fmt.Println("  " + col("Authorized testing only — see LEGAL & ETHICAL WARNING above.", GY))
}

// howtoText returns the HOW TO USE content as plain text (for --howto).
func howtoText() string {
	var b strings.Builder
	b.WriteString("OWL " + APPNAME + " — HOW TO USE\n")
	b.WriteString(TAGLINE + "\n")
	b.WriteString(strings.Repeat("=", 72) + "\n")
	for _, s := range howtoSections {
		b.WriteString("\n## " + s.Title + "\n")
		for _, ln := range s.Lines {
			b.WriteString("  " + ln + "\n")
		}
	}
	b.WriteString("\nPrimary MITRE mapping: " + PRIMARY_MITRE + "\n")
	return b.String()
}
