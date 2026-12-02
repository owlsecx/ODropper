// ODropper — Stager/dropper static analyzer (offline; nothing is executed or fetched).
// Author: khaled.s.haddad   Website: owlsec.org   Language: Go (stdlib only)
// Analyze dropper/stager behavior (simulated), stages, decode, sandbox-evasion
// markers; benign generator patterns for labs. AUTHORIZED TESTING ONLY.
// MITRE ATT&CK T1105 (Ingress Tool Transfer) + related.

package main

import (
	"flag"
	"fmt"
	"os"
	"sort"
	"strings"
)

// ====================================================================
//  CLI
// ====================================================================

func usage() {
	banner()
	fmt.Println("  " + col("USAGE", CY+B) + col("  "+APPNAME+" [flags]", W))
	fmt.Println()
	fmt.Println("  Run with no flags for the interactive cyan owl TUI.")
	fmt.Println()
	fmt.Println("  " + col("FLAGS", CY+B))
	flags := [][]string{
		{"-h, --help", "Show this help"},
		{"--version", "Print version and exit"},
		{"--howto", "Print the HOW TO USE screen (legal, steps, navigation)"},
		{"--demo", "Run a synthetic, self-contained demonstration"},
		{"--list", "List the full technique/binary catalog"},
		{"--search Q", "Search the catalog for Q"},
		{"--category C", "Filter catalog by category"},
		{"--platform P", "Filter catalog by platform"},
		{"--id ID", "Show a single catalog entry by ID"},
		{"--scan FILE", "Analyze FILE: decode layers, techniques, chain, IOCs"},
		{"--input FILE", "Alias for --scan (text, script, document or binary)"},
		{"--layers", "Also print every decoded layer"},
		{"--no-iocs", "Skip IOC extraction"},
		{"--selftest", "Run built-in self-tests (exit 0/1)"},
		{"--plan", "Print the whole catalog ranked by severity as a report"},
		{"--sigma", "Generate Sigma-style detection rules from the catalog"},
		{"--coverage", "Print an ATT&CK tactic coverage matrix"},
		{"--stats", "Print catalog statistics"},
		{"--format F", "Output format: txt|md|json|csv|sarif (default txt)"},
		{"--output FILE", "Write output to FILE instead of stdout"},
		{"--no-color", "Disable ANSI colors"},
	}
	for _, f := range flags {
		fmt.Printf("    %s  %s\n", col(pad(f[0], 16), W), col(f[1], GY))
	}
	fmt.Println()
	fmt.Println("  " + col("EXAMPLES", CY+B))
	fmt.Println("    " + col(APPNAME+" --scan invoice.ps1 --layers", GY))
	fmt.Println("    " + col(APPNAME+" --scan dropper.hta --format sarif --output out.sarif", GY))
	fmt.Println("    " + col(APPNAME+" --scan sample.exe --format json --output sample.json", GY))
	fmt.Println("    " + col(APPNAME+" --search mshta", GY))
	fmt.Println("    " + col(APPNAME+" --platform linux --format md", GY))
	fmt.Println("    " + col(APPNAME+" --id DR-MSHTA", GY))
	fmt.Println("    " + col(APPNAME+" --sigma --output dropper-rules.yml", GY))
	fmt.Println("    " + col(APPNAME+" --plan --format json", GY))
	fmt.Println()
	fmt.Println("  " + col("Primary MITRE: ", DIM) + col(PRIMARY_MITRE, CY) + col("   Authorized testing only.", GY))
}

func main() {
	var (
		fHelp    = flag.Bool("help", false, "")
		fH       = flag.Bool("h", false, "")
		fVersion = flag.Bool("version", false, "")
		fHowto   = flag.Bool("howto", false, "")
		fDemo    = flag.Bool("demo", false, "")
		fList    = flag.Bool("list", false, "")
		fStats   = flag.Bool("stats", false, "")
		fPlan    = flag.Bool("plan", false, "")
		fSigma   = flag.Bool("sigma", false, "")
		fCover   = flag.Bool("coverage", false, "")
		fSearch  = flag.String("search", "", "")
		fCat     = flag.String("category", "", "")
		fPlat    = flag.String("platform", "", "")
		fID      = flag.String("id", "", "")
		fScan    = flag.String("scan", "", "")
		fInput   = flag.String("input", "", "")
		fFormat  = flag.String("format", "txt", "")
		fOutput  = flag.String("output", "", "")
		fNoColor = flag.Bool("no-color", false, "")
		fSelf    = flag.Bool("selftest", false, "")
		fNoIOC   = flag.Bool("no-iocs", false, "")
		fLayers  = flag.Bool("layers", false, "")
	)
	flag.Usage = usage
	flag.Parse()

	if *fNoColor {
		noColor = true
	}

	switch {
	case *fHelp || *fH:
		usage()
		return
	case *fVersion:
		fmt.Printf("%s v%s — %s\n", APPNAME, VERSION, SUITE)
		fmt.Printf("Author : %s\nWebsite: %s\n", AUTHOR, WEBSITE)
		fmt.Println("Build  : Go stdlib, static (CGO disabled)")
		return
	case *fHowto:
		if noColor {
			fmt.Print(howtoText())
		} else {
			showHowto()
			fmt.Println()
		}
		return
	case *fSelf:
		if !runSelfTest() {
			os.Exit(1)
		}
		return
	case *fDemo:
		if *fOutput == "" && strings.ToLower(*fFormat) != "txt" {
			res := analyzeSample("demo-stager.vba", []byte(demoSample()), true)
			mustWrite(renderReport(res.Report, *fFormat), "")
			return
		}
		runDemo()
		fmt.Println()
		return
	}

	scanTarget := *fScan
	if scanTarget == "" {
		scanTarget = *fInput
	}

	// CLI data operations that honor --format/--output
	if *fList {
		rep := buildReport("catalog", "catalog", catalogAsFindings())
		mustWrite(renderReport(rep, *fFormat), *fOutput)
		return
	}
	if *fStats {
		printCatalogStatsText()
		return
	}
	if *fSearch != "" {
		entries := searchCatalog(*fSearch)
		rep := buildReport("search:"+*fSearch, "catalog", entriesToFindings(entries))
		mustWrite(renderReport(rep, *fFormat), *fOutput)
		return
	}
	if *fCat != "" {
		entries := filterByCategory(*fCat)
		rep := buildReport("category:"+*fCat, "catalog", entriesToFindings(entries))
		mustWrite(renderReport(rep, *fFormat), *fOutput)
		return
	}
	if *fPlat != "" {
		entries := filterByPlatform(*fPlat)
		rep := buildReport("platform:"+*fPlat, "catalog", entriesToFindings(entries))
		mustWrite(renderReport(rep, *fFormat), *fOutput)
		return
	}
	if *fID != "" {
		if e, ok := catalogByID(*fID); ok {
			rep := buildReport("entry:"+*fID, "catalog", entriesToFindings([]CatalogEntry{e}))
			mustWrite(renderReport(rep, *fFormat), *fOutput)
		} else {
			fmt.Fprintln(os.Stderr, "no entry with ID "+*fID)
			os.Exit(1)
		}
		return
	}
	if scanTarget != "" {
		res, err := analyzePath(scanTarget, !*fNoIOC)
		if err != nil {
			fmt.Fprintln(os.Stderr, "scan error: "+err.Error())
			os.Exit(1)
		}
		if *fLayers {
			printLayers(res, 4000)
			fmt.Println()
		}
		mustWrite(renderReport(res.Report, *fFormat), *fOutput)
		if sc := severityCounts(res.Report.Findings); sc["critical"]+sc["high"] > 0 {
			os.Exit(3) // lets scripts/CI gate on a malicious verdict
		}
		return
	}
	if *fSigma {
		mustWrite(generateSigma(), *fOutput)
		return
	}
	if *fCover {
		mustWrite(attackCoverageText(), *fOutput)
		return
	}
	if *fPlan {
		rep := planReport()
		mustWrite(renderReport(rep, *fFormat), *fOutput)
		return
	}

	// No flags -> interactive UI
	if noColor && !isatty() {
		// Non-interactive without flags: print help so piping is useful.
		usage()
		return
	}
	mainMenu()
}


func mustWrite(content, path string) {
	if err := writeOut(content, path); err != nil {
		fmt.Fprintln(os.Stderr, "write error: "+err.Error())
		os.Exit(1)
	}
}

// entriesToFindings converts catalog entries into findings for export.
func entriesToFindings(entries []CatalogEntry) []Finding {
	var fs []Finding
	for _, e := range entries {
		fs = append(fs, Finding{
			RuleID: e.ID, Title: e.Name, Severity: e.Severity,
			Score: sevWeight[strings.ToLower(e.Severity)], Tactic: e.Tactic,
			Technique: e.Technique, Detail: e.Summary,
			Detection: strings.Join(e.Detection, "; "), Refs: e.Refs,
			Fprint: fingerprint(e.ID),
		})
	}
	return fs
}

// printCatalogStatsText prints catalog stats as plain text (CLI).
func printCatalogStatsText() {
	bySev := map[string]int{}
	byCat := map[string]int{}
	markers := 0
	for _, e := range catalog {
		bySev[strings.ToLower(e.Severity)]++
		byCat[e.Category]++
		markers += len(e.Markers)
	}
	fmt.Printf("%s catalog: %d entries, %d markers, %d categories\n", APPNAME, len(catalog), markers, len(byCat))
	for _, s := range []string{"critical", "high", "medium", "low", "info"} {
		if bySev[s] > 0 {
			fmt.Printf("  %-9s %d\n", s, bySev[s])
		}
	}
	var cs []string
	for c := range byCat {
		cs = append(cs, c)
	}
	sort.Strings(cs)
	for _, c := range cs {
		fmt.Printf("  [cat] %-28s %d\n", c, byCat[c])
	}
}
