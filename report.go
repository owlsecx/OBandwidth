package main

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"
)

// ---------------------------------------------------------------------------
// Export engine: TXT, MD, JSON, CSV, SARIF 2.1.0
// ---------------------------------------------------------------------------

func buildReport(target string, fs []Finding) Report {
	sort.SliceStable(fs, func(i, j int) bool {
		if sevRank(fs[i].Severity) != sevRank(fs[j].Severity) {
			return sevRank(fs[i].Severity) > sevRank(fs[j].Severity)
		}
		return fs[i].Score > fs[j].Score
	})
	return Report{
		Tool:      APPNAME,
		Tagline:   TAGLINE,
		Target:    target,
		Generated: time.Now().Format(time.RFC3339),
		Findings:  fs,
		Summary:   summarize(fs),
	}
}

func exportTXT(r Report) string {
	var b strings.Builder
	b.WriteString("================================================================\n")
	b.WriteString(" " + r.Tool + " — " + r.Tagline + "\n")
	b.WriteString(" Author: khaled.s.haddad    Website: owlsec.org\n")
	b.WriteString("================================================================\n")
	b.WriteString("Target     : " + r.Target + "\n")
	b.WriteString("Generated  : " + r.Generated + "\n")
	b.WriteString(fmt.Sprintf("Grade      : %s   RiskScore: %.1f\n", r.Summary.Grade, r.Summary.RiskScore))
	b.WriteString(fmt.Sprintf("Findings   : %d  (C:%d H:%d M:%d L:%d I:%d)\n",
		r.Summary.Total, r.Summary.Critical, r.Summary.High, r.Summary.Medium, r.Summary.Low, r.Summary.Info))
	b.WriteString("----------------------------------------------------------------\n\n")
	for _, x := range r.Rates {
		b.WriteString(fmt.Sprintf("%-12s rx %-14s tx %-14s peak %-14s use %.1f%%\n", x.Name, humanRate(x.RxBps), humanRate(x.TxBps), humanRate(x.Peak), x.Util))
	}
	if len(r.Rates) > 0 {
		b.WriteString("\n")
	}
	for i, f := range r.Findings {
		b.WriteString(fmt.Sprintf("[%03d] %-8s %s\n", i+1, f.Severity, f.Title))
		if f.Subject != "" {
			b.WriteString("      Subject    : " + f.Subject + "\n")
		}
		if f.Category != "" {
			b.WriteString("      Category   : " + f.Category + "\n")
		}
		b.WriteString(fmt.Sprintf("      Score      : %.1f\n", f.Score))
		if f.Description != "" {
			b.WriteString("      Description: " + f.Description + "\n")
		}
		if f.Evidence != "" {
			b.WriteString("      Evidence   : " + f.Evidence + "\n")
		}
		if len(f.ATTCK) > 0 {
			b.WriteString("      ATT&CK     : " + attckTag(f.ATTCK) + "\n")
		}
		if f.CWE != "" {
			b.WriteString("      CWE        : " + f.CWE + "\n")
		}
		if f.Remediation != "" {
			b.WriteString("      Remediation: " + f.Remediation + "\n")
		}
		if f.Reference != "" {
			b.WriteString("      Reference  : " + f.Reference + "\n")
		}
		b.WriteString("\n")
	}
	return b.String()
}

func exportMD(r Report) string {
	var b strings.Builder
	b.WriteString("# " + r.Tool + " Report\n\n")
	b.WriteString("*" + r.Tagline + "*\n\n")
	b.WriteString("- **Target:** " + r.Target + "\n")
	b.WriteString("- **Generated:** " + r.Generated + "\n")
	b.WriteString(fmt.Sprintf("- **Grade:** %s (risk score %.1f)\n", r.Summary.Grade, r.Summary.RiskScore))
	b.WriteString(fmt.Sprintf("- **Findings:** %d — Critical %d, High %d, Medium %d, Low %d, Info %d\n\n",
		r.Summary.Total, r.Summary.Critical, r.Summary.High, r.Summary.Medium, r.Summary.Low, r.Summary.Info))
	b.WriteString("| # | Severity | Title | Score | ATT&CK |\n")
	b.WriteString("|---|----------|-------|-------|--------|\n")
	for i, f := range r.Findings {
		b.WriteString(fmt.Sprintf("| %d | %s | %s | %.1f | %s |\n",
			i+1, f.Severity, mdEsc(f.Title), f.Score, mdEsc(strings.Join(f.ATTCK, " "))))
	}
	b.WriteString("\n## Details\n\n")
	for i, f := range r.Findings {
		b.WriteString(fmt.Sprintf("### %d. %s (%s)\n\n", i+1, f.Title, f.Severity))
		if f.Subject != "" {
			b.WriteString("- **Subject:** " + mdEsc(f.Subject) + "\n")
		}
		if f.Category != "" {
			b.WriteString("- **Category:** " + mdEsc(f.Category) + "\n")
		}
		b.WriteString(fmt.Sprintf("- **Score:** %.1f\n", f.Score))
		if f.Description != "" {
			b.WriteString("- **Description:** " + mdEsc(f.Description) + "\n")
		}
		if f.Evidence != "" {
			b.WriteString("- **Evidence:** `" + f.Evidence + "`\n")
		}
		if len(f.ATTCK) > 0 {
			b.WriteString("- **ATT&CK:** " + mdEsc(attckTag(f.ATTCK)) + "\n")
		}
		if f.CWE != "" {
			b.WriteString("- **CWE:** " + f.CWE + "\n")
		}
		if f.Remediation != "" {
			b.WriteString("- **Remediation:** " + mdEsc(f.Remediation) + "\n")
		}
		b.WriteString("\n")
	}
	return b.String()
}

func mdEsc(s string) string {
	s = strings.ReplaceAll(s, "|", "\\|")
	s = strings.ReplaceAll(s, "\n", " ")
	return s
}

func exportJSON(r Report) string {
	buf, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return "{}"
	}
	return string(buf)
}

func exportCSV(r Report) string {
	var sb strings.Builder
	w := csv.NewWriter(&sb)
	w.Write([]string{"id", "severity", "score", "category", "subject", "title", "description", "evidence", "attck", "cwe", "remediation"})
	for _, f := range r.Findings {
		w.Write([]string{f.ID, f.Severity, fmt.Sprintf("%.1f", f.Score), f.Category, f.Subject, f.Title, f.Description, f.Evidence, strings.Join(f.ATTCK, " "), f.CWE, f.Remediation})
	}
	w.Flush()
	return sb.String()
}

func sarifLevel(sev string) string {
	switch strings.ToUpper(sev) {
	case SevCritical, SevHigh:
		return "error"
	case SevMedium:
		return "warning"
	case SevLow, SevInfo:
		return "note"
	}
	return "none"
}

func exportSARIF(r Report) string {
	type sarifMsg struct {
		Text string `json:"text"`
	}
	type sarifRule struct {
		ID               string   `json:"id"`
		Name             string   `json:"name"`
		ShortDescription sarifMsg `json:"shortDescription"`
	}
	type sarifResult struct {
		RuleID  string   `json:"ruleId"`
		Level   string   `json:"level"`
		Message sarifMsg `json:"message"`
	}
	type driver struct {
		Name    string      `json:"name"`
		Version string      `json:"version"`
		Rules   []sarifRule `json:"rules"`
	}
	type tool struct {
		Driver driver `json:"driver"`
	}
	type run struct {
		Tool    tool          `json:"tool"`
		Results []sarifResult `json:"results"`
	}
	type doc struct {
		Schema  string `json:"$schema"`
		Version string `json:"version"`
		Runs    []run  `json:"runs"`
	}
	seen := map[string]bool{}
	var rules []sarifRule
	var results []sarifResult
	for _, f := range r.Findings {
		rid := f.ID
		if rid == "" {
			rid = "OWL-" + strings.ToUpper(APPNAME)
		}
		if !seen[rid] {
			seen[rid] = true
			rules = append(rules, sarifRule{ID: rid, Name: f.Title, ShortDescription: sarifMsg{Text: f.Title}})
		}
		msg := f.Description
		if f.Evidence != "" {
			msg += " | evidence: " + f.Evidence
		}
		if len(f.ATTCK) > 0 {
			msg += " | ATT&CK: " + strings.Join(f.ATTCK, ",")
		}
		results = append(results, sarifResult{RuleID: rid, Level: sarifLevel(f.Severity), Message: sarifMsg{Text: msg}})
	}
	d := doc{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs: []run{{
			Tool:    tool{Driver: driver{Name: APPNAME, Version: VERSION, Rules: rules}},
			Results: results,
		}},
	}
	buf, err := json.MarshalIndent(d, "", "  ")
	if err != nil {
		return "{}"
	}
	return string(buf)
}

func renderReport(format string, r Report) string {
	switch strings.ToLower(format) {
	case "md", "markdown":
		return exportMD(r)
	case "json":
		return exportJSON(r)
	case "csv":
		return exportCSV(r)
	case "sarif":
		return exportSARIF(r)
	case "html":
		return exportHTML(r)
	default:
		return exportTXT(r)
	}
}

func writeOutput(path, content string) error {
	if path == "" || path == "-" {
		fmt.Print(content)
		if !strings.HasSuffix(content, "\n") {
			fmt.Println()
		}
		return nil
	}
	return os.WriteFile(path, []byte(content), 0644)
}
