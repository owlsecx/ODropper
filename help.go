package main

import (
	"fmt"
	"strings"
)

// ---------------------------------------------------------------------------
// Help & Usage  (interactive menu [H])
// Page 1: in-app guide (what the tool does, every menu option, tips).
// Page 2: the full command-line reference (same text as --help).
// ---------------------------------------------------------------------------

type owlHelpItem struct{ key, text string }

func owlHelpWrap(s string, width int) []string {
	var out []string
	for _, para := range strings.Split(s, "\n") {
		words := strings.Fields(para)
		if len(words) == 0 {
			out = append(out, "")
			continue
		}
		cur := ""
		for _, w := range words {
			if cur != "" && len([]rune(cur))+1+len([]rune(w)) > width {
				out = append(out, cur)
				cur = w
			} else if cur == "" {
				cur = w
			} else {
				cur += " " + w
			}
		}
		out = append(out, cur)
	}
	return out
}

func owlHelpTitle(t string) {
	fmt.Println()
	fmt.Println("  " + col("▸ "+t, B+CY))
}

func owlHelpPara(lines []string) {
	for _, l := range lines {
		for _, w := range owlHelpWrap(l, 60) {
			fmt.Println("    " + col(w, W))
		}
	}
}

func owlHelpRows(items []owlHelpItem) {
	kw := 0
	for _, it := range items {
		if n := len([]rune(it.key)); n > kw {
			kw = n
		}
	}
	for _, it := range items {
		k := "[" + it.key + "]" + strings.Repeat(" ", kw-len([]rune(it.key)))
		for i, w := range owlHelpWrap(it.text, 56-kw) {
			if i == 0 {
				fmt.Println("    " + col(k, YLW+B) + "  " + col(w, W))
			} else {
				fmt.Println("    " + strings.Repeat(" ", kw+2) + "  " + col(w, W))
			}
		}
	}
}

func owlHelpRule() { fmt.Println(col(strings.Repeat("─", 66), CY)) }

func tuiHelp() {
	clear()
	banner()
	owlHelpRule()
	fmt.Println("  " + col("⬡  Help & Usage — "+APPNAME, B+CY))
	owlHelpRule()
	owlHelpTitle("WHAT IT DOES")
	owlHelpPara(owlHelpAbout)
	owlHelpTitle("HOW TO USE THE MENU")
	owlHelpPara(owlHelpFlow)
	owlHelpTitle("MENU OPTIONS")
	owlHelpRows(owlHelpMenu)
	owlHelpTitle("TIPS")
	owlHelpRows(owlHelpTips)
	fmt.Println()
	owlHelpRule()
	fmt.Println("  " + col("Next page: command-line flags & copy-paste examples", DIM))
	pause()
	clear()
	owlHelpCLI()
	fmt.Println()
	fmt.Println("  " + col("Tip: the same reference is printed by  "+APPNAME+" --help", DIM))
	pause()
}

var owlHelpAbout = []string{
	"ODropper analyses suspicious scripts, documents and binaries without running them (static analysis only). It peels off obfuscation layers such as PowerShell -EncodedCommand, base64, hex / \\x escapes, char-code arrays and split-string concatenation, up to 3 levels deep. It then matches the decoded text against a catalog of 45 dropper / stager techniques (Office macros, HTA, LNK, ISO, LOLBins like mshta / certutil / regsvr32, reflective loaders ...).",
	"The result is a severity grade, a download → execute kill chain, MITRE ATT&CK mapping, the decoded layers and extracted IOCs (URLs, IPs, domains, hashes). Binaries are handled too: their ASCII and UTF-16 strings are extracted first.",
}

var owlHelpFlow = []string{
	"Type the number of an option (1 or 01) and press Enter. Start with [01] and give it a sample, or run [03] to see a full example. [02] and [09] work on the last analysis. [04] to [08] explore the built-in technique catalog. [H] opens this help, [0] or q quits.",
}

var owlHelpMenu = []owlHelpItem{
	{"01", "Analyze a sample: enter the path of a script (.ps1 .vbs .js .hta .bat), document / macro dump, LNK, binary or strings dump. Shows the kill chain, matched techniques with severity, and IOCs."},
	{"02", "Show decoded layers: the text each decoder recovered from the last sample, layer by layer, so you can read the real payload."},
	{"03", "Run demo: an inert macro that launches an encoded PowerShell stager, analysed end to end."},
	{"04", "Catalog browser: list every technique, search by keyword, filter by category or platform (windows / linux / cross), or open one entry by ID (e.g. DR-MSHTA) to see its markers, detection advice and MITRE IDs."},
	{"05", "Catalog statistics: entries by severity, category and platform."},
	{"06", "ATT&CK coverage matrix: which MITRE tactics and techniques the catalog covers."},
	{"07", "MITRE technique index: the catalog grouped by technique ID."},
	{"08", "Detection rules (Sigma): generates Sigma-style detection rules from the catalog markers. Enter a file path to save them (blank = only show)."},
	{"09", "Export: choose L for the last analysis or c for the whole catalog, then the format (txt, md, json, csv, sarif) and an output file (blank = print to screen)."},
	{"10", "Self-test: decoder and detector checks."},
}

var owlHelpTips = []owlHelpItem{
	{"*", "One marker of a multi-marker technique is a weak signal. Full severity needs two markers, which reduces false positives."},
	{"*", "Download and execute primitives together raise a kill-chain finding (CRITICAL when evasion is also present)."},
	{"*", "Nothing is fetched or executed. Still, handle real malware only inside an isolated lab VM."},
	{"*", "The legal notes and protocol details are on page 3."},
}

func owlHelpCLI() {
	usage()
	pause()
	showHowto()
}
