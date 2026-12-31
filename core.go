package main

import (
	"strings"
)

// ============================================================================
// OWL SHARED CORE  — Finding model, grading, MITRE ATT&CK, 5-format export,
// output engine, and numeric/byte/stat utilities. Stdlib only.
// ============================================================================

// Severity levels used across all OWL v2 tools.
const (
	SevInfo     = "INFO"
	SevLow      = "LOW"
	SevMedium   = "MEDIUM"
	SevHigh     = "HIGH"
	SevCritical = "CRITICAL"
)

// Finding is the universal result record every OWL tool emits.
type Finding struct {
	ID          string   `json:"id"`
	Title       string   `json:"title"`
	Severity    string   `json:"severity"`
	Score       float64  `json:"score"`
	Category    string   `json:"category"`
	Subject     string   `json:"subject"`
	Description string   `json:"description"`
	Evidence    string   `json:"evidence"`
	ATTCK       []string `json:"attck,omitempty"`
	CWE         string   `json:"cwe,omitempty"`
	Remediation string   `json:"remediation,omitempty"`
	Reference   string   `json:"reference,omitempty"`
}

// Report bundles findings plus run metadata for export.
type Report struct {
	Tool      string    `json:"tool"`
	Tagline   string    `json:"tagline"`
	Target    string    `json:"target"`
	Generated string    `json:"generated"`
	Rates     []rateRow `json:"rates,omitempty"`
	Findings  []Finding `json:"findings"`
	Summary   Summary   `json:"summary"`
}

// Summary is the aggregate posture for a run.
type Summary struct {
	Total     int     `json:"total"`
	Critical  int     `json:"critical"`
	High      int     `json:"high"`
	Medium    int     `json:"medium"`
	Low       int     `json:"low"`
	Info      int     `json:"info"`
	RiskScore float64 `json:"risk_score"`
	Grade     string  `json:"grade"`
}

func sevRank(s string) int {
	switch strings.ToUpper(s) {
	case SevCritical:
		return 5
	case SevHigh:
		return 4
	case SevMedium:
		return 3
	case SevLow:
		return 2
	case SevInfo:
		return 1
	}
	return 0
}

func sevWeight(s string) float64 {
	switch strings.ToUpper(s) {
	case SevCritical:
		return 10.0
	case SevHigh:
		return 7.0
	case SevMedium:
		return 4.0
	case SevLow:
		return 1.5
	case SevInfo:
		return 0.2
	}
	return 0.0
}

func sevColor(s string) string {
	switch strings.ToUpper(s) {
	case SevCritical:
		return R + B
	case SevHigh:
		return R
	case SevMedium:
		return YLW
	case SevLow:
		return GY
	case SevInfo:
		return GRN
	}
	return W
}

// summarize computes the aggregate posture and letter grade for a finding set.
func summarize(fs []Finding) Summary {
	var s Summary
	s.Total = len(fs)
	var raw float64
	for _, f := range fs {
		switch strings.ToUpper(f.Severity) {
		case SevCritical:
			s.Critical++
		case SevHigh:
			s.High++
		case SevMedium:
			s.Medium++
		case SevLow:
			s.Low++
		default:
			s.Info++
		}
		raw += sevWeight(f.Severity)
	}
	s.RiskScore = raw
	s.Grade = gradeFor(s)
	return s
}

// gradeFor maps weighted risk to an A+..F posture grade.
func gradeFor(s Summary) string {
	if s.Critical > 0 {
		if s.Critical >= 3 {
			return "F"
		}
		return "E"
	}
	switch {
	case s.High >= 3:
		return "D"
	case s.High >= 1:
		return "C"
	case s.Medium >= 3:
		return "C"
	case s.Medium >= 1:
		return "B"
	case s.Low >= 1:
		return "A"
	default:
		return "A+"
	}
}

func gradeColor(g string) string {
	switch g {
	case "A+", "A":
		return GRN + B
	case "B":
		return GRN
	case "C":
		return YLW
	case "D", "E":
		return R
	case "F":
		return R + B
	}
	return W
}
