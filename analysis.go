package main

import (
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
)

// ============================================================================
// OWL EXTRA CORE II — online statistics, anomaly detection, string distance,
// varint/zigzag, OUI vendor lookup, expanded ATT&CK, CVSS helper, charts.
// All stdlib, reused across OWL v2 tools.
// ============================================================================

// Welford implements numerically stable online mean/variance.
type Welford struct {
	n    int
	mean float64
	m2   float64
	min  float64
	max  float64
}

func (w *Welford) Add(x float64) {
	if w.n == 0 {
		w.min, w.max = x, x
	} else {
		if x < w.min {
			w.min = x
		}
		if x > w.max {
			w.max = x
		}
	}
	w.n++
	d := x - w.mean
	w.mean += d / float64(w.n)
	w.m2 += d * (x - w.mean)
}

func (w *Welford) Mean() float64 { return w.mean }
func (w *Welford) Variance() float64 {
	if w.n < 2 {
		return 0
	}
	return w.m2 / float64(w.n-1)
}
func (w *Welford) Stddev() float64 { return math.Sqrt(w.Variance()) }
func (w *Welford) N() int          { return w.n }
func (w *Welford) Min() float64    { return w.min }
func (w *Welford) Max() float64    { return w.max }

// zscore returns the standard score of x against a sample.
func zscore(x float64, xs []float64) float64 {
	m := mean(xs)
	sd := stddev(xs)
	if sd == 0 {
		return 0
	}
	return (x - m) / sd
}

// zscoreAnomalies returns indices whose z-score exceeds threshold.
func zscoreAnomalies(xs []float64, threshold float64) []int {
	var out []int
	m := mean(xs)
	sd := stddev(xs)
	if sd == 0 {
		return out
	}
	for i, x := range xs {
		if math.Abs((x-m)/sd) >= threshold {
			out = append(out, i)
		}
	}
	return out
}

// madOutliers uses the robust median-absolute-deviation method.
func madOutliers(xs []float64, k float64) []int {
	if len(xs) < 3 {
		return nil
	}
	med := medianF(xs)
	dev := make([]float64, len(xs))
	for i, x := range xs {
		dev[i] = math.Abs(x - med)
	}
	mad := medianF(dev)
	if mad == 0 {
		return nil
	}
	var out []int
	for i, x := range xs {
		if 0.6745*math.Abs(x-med)/mad > k {
			out = append(out, i)
		}
	}
	return out
}

// levenshtein computes edit distance between two strings.
func levenshtein(a, b string) int {
	ra, rb := []rune(a), []rune(b)
	la, lb := len(ra), len(rb)
	if la == 0 {
		return lb
	}
	if lb == 0 {
		return la
	}
	prev := make([]int, lb+1)
	cur := make([]int, lb+1)
	for j := 0; j <= lb; j++ {
		prev[j] = j
	}
	for i := 1; i <= la; i++ {
		cur[0] = i
		for j := 1; j <= lb; j++ {
			cost := 1
			if ra[i-1] == rb[j-1] {
				cost = 0
			}
			cur[j] = min3(cur[j-1]+1, prev[j]+1, prev[j-1]+cost)
		}
		prev, cur = cur, prev
	}
	return prev[lb]
}

func min3(a, b, c int) int {
	m := a
	if b < m {
		m = b
	}
	if c < m {
		m = c
	}
	return m
}

func similarity(a, b string) float64 {
	d := levenshtein(a, b)
	m := len(a)
	if len(b) > m {
		m = len(b)
	}
	if m == 0 {
		return 1
	}
	return 1 - float64(d)/float64(m)
}

// --- varint / zigzag (protobuf-style) ---------------------------------------

func readUvarint(b []byte) (uint64, int) {
	var x uint64
	var s uint
	for i, c := range b {
		if c < 0x80 {
			return x | uint64(c)<<s, i + 1
		}
		x |= uint64(c&0x7f) << s
		s += 7
		if s > 63 {
			return 0, 0
		}
	}
	return 0, 0
}

func zigzagDecode(u uint64) int64 {
	return int64(u>>1) ^ -int64(u&1)
}

func putUvarint(x uint64) []byte {
	var out []byte
	for x >= 0x80 {
		out = append(out, byte(x)|0x80)
		x >>= 7
	}
	return append(out, byte(x))
}

// --- OUI vendor lookup ------------------------------------------------------

var ouiVendors = map[string]string{
	"00:00:0C": "Cisco", "00:1A:A0": "Dell", "00:50:56": "VMware", "00:0C:29": "VMware",
	"00:05:69": "VMware", "08:00:27": "VirtualBox", "52:54:00": "QEMU/KVM",
	"00:16:3E": "Xen", "00:1C:42": "Parallels", "00:03:93": "Apple", "00:0A:27": "Apple",
	"00:1B:63": "Apple", "A4:5E:60": "Apple", "DC:A6:32": "RaspberryPi", "B8:27:EB": "RaspberryPi",
	"E4:5F:01": "RaspberryPi", "00:15:5D": "Microsoft-HyperV", "00:1D:D8": "Microsoft",
	"F0:9F:C2": "Ubiquiti", "24:A4:3C": "Ubiquiti", "00:25:9C": "Cisco-Linksys",
	"00:1E:C2": "Apple", "3C:5A:B4": "Google", "00:1A:11": "Google", "F4:F5:E8": "Google",
	"00:17:88": "Philips-Hue", "00:24:E4": "Withings", "D0:52:A8": "Nest", "18:B4:30": "Nest",
	"00:04:F2": "Polycom", "00:0B:82": "Grandstream", "00:90:4C": "Epigram", "00:1D:0F": "TP-Link",
	"50:C7:BF": "TP-Link", "EC:08:6B": "TP-Link", "00:14:BF": "Cisco-Linksys", "C0:56:27": "Belkin",
	"00:26:BB": "Apple", "00:23:DF": "Apple", "00:1F:5B": "Apple", "00:1E:52": "Apple",
}

func macVendor(mac string) string {
	mac = strings.ToUpper(strings.ReplaceAll(mac, "-", ":"))
	if len(mac) >= 8 {
		if v, ok := ouiVendors[mac[:8]]; ok {
			return v
		}
	}
	// locally administered / multicast heuristics
	parts := strings.Split(mac, ":")
	if len(parts) >= 1 && len(parts[0]) == 2 {
		if b, err := strconv.ParseUint(parts[0], 16, 8); err == nil {
			if b&0x01 == 1 {
				return "multicast/broadcast"
			}
			if b&0x02 == 2 {
				return "locally-administered"
			}
		}
	}
	return "unknown"
}

// --- expanded ATT&CK map (merged into attckDB at init) ----------------------

var attckDB2 = map[string]string{
	"T1011":     "Exfiltration Over Other Network Medium",
	"T1020":     "Automated Exfiltration",
	"T1041":     "Exfiltration Over C2 Channel",
	"T1048":     "Exfiltration Over Alternative Protocol",
	"T1048.003": "Exfiltration Over Unencrypted Non-C2 Protocol",
	"T1070":     "Indicator Removal",
	"T1105":     "Ingress Tool Transfer",
	"T1176":     "Browser Extensions",
	"T1203":     "Exploitation for Client Execution",
	"T1210":     "Exploitation of Remote Services",
	"T1211":     "Exploitation for Defense Evasion",
	"T1485":     "Data Destruction",
	"T1489":     "Service Stop",
	"T1529":     "System Shutdown/Reboot",
	"T1542":     "Pre-OS Boot",
	"T1556":     "Modify Authentication Process",
	"T1563":     "Remote Service Session Hijacking",
	"T1565":     "Data Manipulation",
	"T1570":     "Lateral Tool Transfer",
	"T1574":     "Hijack Execution Flow",
	"T1583":     "Acquire Infrastructure",
	"T1584":     "Compromise Infrastructure",
	"T1587":     "Develop Capabilities",
	"T1588":     "Obtain Capabilities",
	"T1598":     "Phishing for Information",
	"T1659":     "Content Injection",
}

func init() {
	for k, v := range attckDB2 {
		attckDB[k] = v
	}
}

// --- CVSS-ish base estimate -------------------------------------------------

// severityFromScore maps a 0..10 numeric score to a severity label.
func severityFromScore(s float64) string {
	switch {
	case s >= 9.0:
		return SevCritical
	case s >= 7.0:
		return SevHigh
	case s >= 4.0:
		return SevMedium
	case s >= 0.1:
		return SevLow
	default:
		return SevInfo
	}
}

// cvssLikeBase combines rough impact/exploitability into a 0..10 figure.
func cvssLikeBase(impact, exploitability float64) float64 {
	impact = clampF(impact, 0, 10)
	exploitability = clampF(exploitability, 0, 10)
	base := 0.6*impact + 0.4*exploitability
	return math.Round(base*10) / 10
}

// --- charts / rings ---------------------------------------------------------

// RingF is a fixed-capacity float ring buffer.
type RingF struct {
	data []float64
	cap  int
}

func newRingF(cap int) *RingF { return &RingF{cap: cap} }
func (r *RingF) Push(v float64) {
	r.data = append(r.data, v)
	if len(r.data) > r.cap {
		r.data = r.data[1:]
	}
}
func (r *RingF) Values() []float64 { return r.data }

func barChart(labels []string, values []float64, width int) string {
	var b strings.Builder
	maxv := maxF(values)
	if maxv == 0 {
		maxv = 1
	}
	wl := 0
	for _, l := range labels {
		if len(l) > wl {
			wl = len(l)
		}
	}
	for i := range labels {
		if i >= len(values) {
			break
		}
		fmt.Fprintf(&b, "  %s │ %s %.2f\n", pad(labels[i], wl), asciiBar(values[i]/maxv, width), values[i])
	}
	return b.String()
}

// tokenFrequency counts whitespace tokens and returns sorted pairs.
func tokenFrequency(s string) []struct {
	Token string
	Count int
} {
	m := map[string]int{}
	for _, t := range strings.Fields(s) {
		m[t]++
	}
	var out []struct {
		Token string
		Count int
	}
	for k, v := range m {
		out = append(out, struct {
			Token string
			Count int
		}{k, v})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Count > out[j].Count })
	return out
}

// isHexString reports whether s is all hex digits.
func isHexString(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

// countConsonantRuns measures max consecutive non-vowel run (randomness hint).
func countConsonantRuns(s string) int {
	max, cur := 0, 0
	for _, c := range strings.ToLower(s) {
		if strings.ContainsRune("aeiou0123456789", c) || !(c >= 'a' && c <= 'z') {
			cur = 0
		} else {
			cur++
			if cur > max {
				max = cur
			}
		}
	}
	return max
}
