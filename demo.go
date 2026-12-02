package main

import (
	"fmt"
	"strconv"
	"strings"
)

// ====================================================================
//  GENERIC PLANNER (catalog -> prioritized action plan)
// ====================================================================

// genericDemo runs a synthetic self-contained scan over an embedded sample.
func genericDemo() {
	clear()
	banner()
	sectionHeader("Demo — Synthetic Self-Contained Run")
	res := analyzeSample("demo-stager.vba", []byte(demoSample()), true)
	res.Report.Mode = "demo"
	showAnalysis(res)
	fmt.Println()
	sectionHeader("Decoded layers")
	printLayers(res, 400)
}

// printFindings prints a report's findings + grade to the TUI.
func printFindings(rep Report) {
	if len(rep.Findings) == 0 {
		okMsg("No findings in this run.")
	} else {
		rows := [][]string{}
		for i, f := range rep.Findings {
			loc := f.File
			if f.Line > 0 {
				loc = fmt.Sprintf("%s:%d", f.File, f.Line)
			}
			rows = append(rows, []string{strconv.Itoa(i + 1), strings.ToUpper(f.Severity), trunc(f.Title, 40), f.Technique, loc})
		}
		table([]string{"#", "SEV", "FINDING", "MITRE", "LOC"}, rows)
	}
	fmt.Println()
	gradeLineOut(rep)
}

func gradeLineOut(rep Report) {
	fmt.Println("  " + col("Grade : ", CY+B) + col(rep.Grade, sevColorForGrade(rep.Grade)+B) + col("  score "+strconv.Itoa(rep.Score), GY))
	fmt.Println("  " + col(gradeExplain(rep.Grade), GY))
	fmt.Println("  " + col(rep.Summary, W))
}

func sevColorForGrade(g string) string {
	switch g {
	case "A+", "A":
		return GRN
	case "B", "C":
		return YLW
	default:
		return R
	}
}
