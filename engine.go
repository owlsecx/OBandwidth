package main

import (
	"fmt"
	"math"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ============================================================================
// OBandwidth DOMAIN ENGINE — Bandwidth / Throughput Monitor
// Parse /proc/net/dev counters, compute per-interface rx/tx rates, run a
// loopback/socket throughput test, maintain history, rank top talkers and
// grade link health (errors, drops, saturation, asymmetry).
// ============================================================================

// IfaceCounters is a snapshot of one interface's kernel counters.
type IfaceCounters struct {
	Name      string
	RxBytes   uint64
	RxPackets uint64
	RxErrs    uint64
	RxDrop    uint64
	RxFifo    uint64
	RxFrame   uint64
	TxBytes   uint64
	TxPackets uint64
	TxErrs    uint64
	TxDrop    uint64
	TxColls   uint64
	At        time.Time
}

// IfaceRate is a computed rate between two snapshots.
type IfaceRate struct {
	Name       string
	RxBps      float64
	TxBps      float64
	RxPps      float64
	TxPps      float64
	RxErrDelta uint64
	TxErrDelta uint64
	RxDropDel  uint64
	TxDropDel  uint64
	CollDelta  uint64
	Interval   float64
}

// linkSpeeds maps common interface name prefixes to nominal link speeds (bps).
var linkSpeeds = map[string]float64{
	"lo":     0,
	"eth":    1e9,
	"enp":    1e9,
	"eno":    1e9,
	"ens":    1e9,
	"wlan":   300e6,
	"wlp":    300e6,
	"wwan":   100e6,
	"ppp":    10e6,
	"tun":    1e9,
	"tap":    1e9,
	"docker": 10e9,
	"br":     10e9,
	"veth":   10e9,
}

func nominalSpeed(name string) float64 {
	for prefix, spd := range linkSpeeds {
		if strings.HasPrefix(name, prefix) {
			return spd
		}
	}
	return 1e9
}

func ifaceKind(name string) string {
	switch {
	case name == "lo":
		return "loopback"
	case strings.HasPrefix(name, "wl"):
		return "wireless"
	case strings.HasPrefix(name, "docker") || strings.HasPrefix(name, "br") || strings.HasPrefix(name, "veth"):
		return "virtual/bridge"
	case strings.HasPrefix(name, "tun") || strings.HasPrefix(name, "tap"):
		return "tunnel"
	case strings.HasPrefix(name, "ppp") || strings.HasPrefix(name, "wwan"):
		return "wan/mobile"
	default:
		return "ethernet"
	}
}

// --- /proc/net/dev parsing --------------------------------------------------

// parseProcNetDev parses the content of /proc/net/dev into counters.
func parseProcNetDev(content string) []IfaceCounters {
	var out []IfaceCounters
	now := time.Now()
	for _, line := range strings.Split(content, "\n") {
		if !strings.Contains(line, ":") {
			continue
		}
		idx := strings.Index(line, ":")
		name := strings.TrimSpace(line[:idx])
		if name == "" || strings.Contains(name, "|") {
			continue
		}
		fields := strings.Fields(line[idx+1:])
		if len(fields) < 16 {
			continue
		}
		c := IfaceCounters{Name: name, At: now}
		c.RxBytes = parseU64(fields[0])
		c.RxPackets = parseU64(fields[1])
		c.RxErrs = parseU64(fields[2])
		c.RxDrop = parseU64(fields[3])
		c.RxFifo = parseU64(fields[4])
		c.RxFrame = parseU64(fields[5])
		c.TxBytes = parseU64(fields[8])
		c.TxPackets = parseU64(fields[9])
		c.TxErrs = parseU64(fields[10])
		c.TxDrop = parseU64(fields[11])
		c.TxColls = parseU64(fields[13])
		out = append(out, c)
	}
	return out
}

func parseU64(s string) uint64 {
	n, _ := strconv.ParseUint(strings.TrimSpace(s), 10, 64)
	return n
}

func readProcNetDev() ([]IfaceCounters, error) {
	b, err := os.ReadFile("/proc/net/dev")
	if err != nil {
		return nil, err
	}
	return parseProcNetDev(string(b)), nil
}

// grown is the increase of a counter; one that went down was reset, and only
// what it counted since then is known.
func grown(cur, prev uint64) uint64 {
	if cur < prev {
		return cur
	}
	return cur - prev
}

// computeRate derives rates between two matched snapshots.
func computeRate(prev, cur IfaceCounters) IfaceRate {
	dt := cur.At.Sub(prev.At).Seconds()
	if dt <= 0 {
		dt = 1
	}
	return IfaceRate{
		Name:       cur.Name,
		RxBps:      float64(grown(cur.RxBytes, prev.RxBytes)) * 8 / dt,
		TxBps:      float64(grown(cur.TxBytes, prev.TxBytes)) * 8 / dt,
		RxPps:      float64(grown(cur.RxPackets, prev.RxPackets)) / dt,
		TxPps:      float64(grown(cur.TxPackets, prev.TxPackets)) / dt,
		RxErrDelta: grown(cur.RxErrs, prev.RxErrs),
		TxErrDelta: grown(cur.TxErrs, prev.TxErrs),
		RxDropDel:  grown(cur.RxDrop, prev.RxDrop),
		TxDropDel:  grown(cur.TxDrop, prev.TxDrop),
		CollDelta:  grown(cur.TxColls, prev.TxColls),
		Interval:   dt,
	}
}

func matchCounters(prev, cur []IfaceCounters) []IfaceRate {
	pm := map[string]IfaceCounters{}
	for _, p := range prev {
		pm[p.Name] = p
	}
	var out []IfaceRate
	for _, c := range cur {
		if p, ok := pm[c.Name]; ok {
			out = append(out, computeRate(p, c))
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return (out[i].RxBps + out[i].TxBps) > (out[j].RxBps + out[j].TxBps)
	})
	return out
}

// --- Health analysis --------------------------------------------------------

func utilization(r IfaceRate) float64 {
	spd := nominalSpeed(r.Name)
	if spd <= 0 {
		return 0
	}
	return clampF((r.RxBps+r.TxBps)/spd*100, 0, 100)
}

func analyzeRates(rates []IfaceRate) []Finding {
	var fs []Finding
	for _, r := range rates {
		util := utilization(r)
		if util >= 85 {
			fs = append(fs, Finding{ID: "BW-SAT", Title: "Interface near saturation", Severity: SevHigh,
				Score: sevWeight(SevHigh), Category: "capacity", Subject: r.Name,
				Description: fmt.Sprintf("%s utilisation %.1f%% of nominal %s", r.Name, util, humanRate(nominalSpeed(r.Name))),
				Evidence:    fmt.Sprintf("rx=%s tx=%s", humanRate(r.RxBps), humanRate(r.TxBps)),
				Remediation: "Investigate top talkers; consider QoS or link upgrade.",
				ATTCK:       []string{"T1498"}})
		} else if util >= 60 {
			fs = append(fs, Finding{ID: "BW-HIGH", Title: "Elevated link utilisation", Severity: SevMedium,
				Score: sevWeight(SevMedium), Category: "capacity", Subject: r.Name,
				Description: fmt.Sprintf("%s utilisation %.1f%%", r.Name, util),
				Evidence:    fmt.Sprintf("rx=%s tx=%s", humanRate(r.RxBps), humanRate(r.TxBps))})
		}
		if r.RxErrDelta > 0 || r.TxErrDelta > 0 {
			fs = append(fs, Finding{ID: "BW-ERR", Title: "Interface errors increasing", Severity: SevMedium,
				Score: sevWeight(SevMedium), Category: "health", Subject: r.Name,
				Description: "RX/TX error counters incremented during the sample window.",
				Evidence:    fmt.Sprintf("rx_err+=%d tx_err+=%d", r.RxErrDelta, r.TxErrDelta),
				Remediation: "Check cabling, duplex mismatch, driver and MTU."})
		}
		if r.RxDropDel > 0 || r.TxDropDel > 0 {
			fs = append(fs, Finding{ID: "BW-DROP", Title: "Packet drops detected", Severity: SevMedium,
				Score: sevWeight(SevMedium), Category: "health", Subject: r.Name,
				Description: "Kernel dropped packets on this interface.",
				Evidence:    fmt.Sprintf("rx_drop+=%d tx_drop+=%d", r.RxDropDel, r.TxDropDel),
				Remediation: "Increase ring/queue buffers; inspect NIC offload settings."})
		}
		if r.CollDelta > 0 {
			fs = append(fs, Finding{ID: "BW-COLL", Title: "Ethernet collisions", Severity: SevLow,
				Score: sevWeight(SevLow), Category: "health", Subject: r.Name,
				Description: "Collisions indicate half-duplex or a hub in the path.",
				Evidence:    fmt.Sprintf("coll+=%d", r.CollDelta)})
		}
		if r.RxBps+r.TxBps > 0 {
			ratio := asymmetry(r)
			if ratio > 20 {
				fs = append(fs, Finding{ID: "BW-ASYM", Title: "Strong traffic asymmetry", Severity: SevInfo,
					Score: sevWeight(SevInfo), Category: "profile", Subject: r.Name,
					Description: fmt.Sprintf("RX/TX ratio %.1fx — review for exfiltration or backup flows.", ratio),
					Evidence:    fmt.Sprintf("rx=%s tx=%s", humanRate(r.RxBps), humanRate(r.TxBps)),
					ATTCK:       []string{"T1048"}})
			}
		}
	}
	if len(fs) == 0 {
		fs = append(fs, Finding{ID: "BW-OK", Title: "Links healthy", Severity: SevInfo,
			Score: sevWeight(SevInfo), Category: "health", Description: "No saturation, errors or drops observed."})
	}
	return fs
}

func asymmetry(r IfaceRate) float64 {
	hi := math.Max(r.RxBps, r.TxBps)
	lo := math.Min(r.RxBps, r.TxBps)
	if lo < 1 {
		lo = 1
	}
	return hi / lo
}

// --- Loopback throughput test -----------------------------------------------

// ThroughputResult summarises a socket throughput measurement.
type ThroughputResult struct {
	Bytes    int64
	Seconds  float64
	Bps      float64
	ChunkKB  int
	Protocol string
}

// loopbackThroughput measures TCP throughput over 127.0.0.1 moving totalBytes.
func loopbackThroughput(totalBytes int64, chunkKB int) (ThroughputResult, error) {
	if chunkKB <= 0 {
		chunkKB = 64
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return ThroughputResult{}, err
	}
	defer ln.Close()
	addr := ln.Addr().String()
	done := make(chan error, 1)
	go func() {
		conn, e := ln.Accept()
		if e != nil {
			done <- e
			return
		}
		defer conn.Close()
		buf := make([]byte, chunkKB*1024)
		var read int64
		for read < totalBytes {
			n, er := conn.Read(buf)
			read += int64(n)
			if er != nil {
				break
			}
		}
		done <- nil
	}()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		return ThroughputResult{}, err
	}
	defer conn.Close()
	chunk := make([]byte, chunkKB*1024)
	for i := range chunk {
		chunk[i] = byte(i)
	}
	start := time.Now()
	var sent int64
	for sent < totalBytes {
		n, e := conn.Write(chunk)
		sent += int64(n)
		if e != nil {
			return ThroughputResult{}, e
		}
	}
	conn.Close()
	<-done
	elapsed := time.Since(start).Seconds()
	if elapsed <= 0 {
		elapsed = 1e-6
	}
	return ThroughputResult{
		Bytes: sent, Seconds: elapsed, Bps: float64(sent) * 8 / elapsed,
		ChunkKB: chunkKB, Protocol: "tcp/loopback",
	}, nil
}

// --- History ring + top talkers ---------------------------------------------

type History struct {
	Rx  []float64
	Tx  []float64
	Ut  []float64
	Ts  []time.Time
	Cap int
}

func newHistory(cap int) *History { return &History{Cap: cap} }

func (h *History) push(r IfaceRate) {
	h.Rx = append(h.Rx, r.RxBps)
	h.Tx = append(h.Tx, r.TxBps)
	h.Ut = append(h.Ut, utilization(r))
	h.Ts = append(h.Ts, time.Now())
	if len(h.Rx) > h.Cap {
		h.Rx = h.Rx[1:]
		h.Tx = h.Tx[1:]
		h.Ut = h.Ut[1:]
		h.Ts = h.Ts[1:]
	}
}

func (h *History) stats() (rxMean, rxMax, txMean, txMax, p95 float64) {
	return mean(h.Rx), maxF(h.Rx), mean(h.Tx), maxF(h.Tx), percentile(append(h.Rx, h.Tx...), 95)
}

// Talker is a ranked endpoint from an ss/netstat-style input.
type Talker struct {
	Local  string
	Remote string
	State  string
	Bytes  uint64
	// Counted: bytes from ss -i, not the length of the queues
	Counted bool
}

// isEndpoint tells an address:port column from the others.
func isEndpoint(s string) bool {
	i := strings.LastIndex(s, ":")
	return i > 0 && i < len(s)-1 && !strings.ContainsAny(s, "(\"=,")
}

// parseSsOutput reads the lists of ss and netstat. The transferred bytes are
// only in the second line that ss -i prints; without it the two queues are all
// there is.
func parseSsOutput(lines []string) []Talker {
	var out []Talker
	for _, ln := range lines {
		f := strings.Fields(ln)
		at := -1
		for i := 0; i+1 < len(f); i++ {
			if isEndpoint(f[i]) && isEndpoint(f[i+1]) {
				at = i
				break
			}
		}
		detail := len(ln) > 0 && (ln[0] == ' ' || ln[0] == '\t') && len(out) > 0
		if at < 2 || detail {
			if detail {
				var sum uint64
				for _, w := range f {
					for _, k := range []string{"bytes_sent:", "bytes_received:"} {
						if strings.HasPrefix(w, k) {
							sum += parseU64(w[len(k):])
						}
					}
				}
				if sum > 0 {
					out[len(out)-1].Bytes, out[len(out)-1].Counted = sum, true
				}
			}
			continue
		}
		t := Talker{Local: f[at], Remote: f[at+1], Bytes: parseU64(f[at-1]) + parseU64(f[at-2])}
		if at >= 3 && !strings.ContainsAny(f[at-3], "0123456789") { // ss: STATE RECV-Q SEND-Q LOCAL PEER
			t.State = f[at-3]
		}
		if at+2 < len(f) && f[at+2] == strings.ToUpper(f[at+2]) && !strings.Contains(f[at+2], "/") { // netstat: … STATE
			t.State = f[at+2]
		}
		out = append(out, t)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Bytes > out[j].Bytes })
	return out
}

// amount names what the number of a talker counts.
func (t Talker) amount() string {
	if t.Counted {
		return humanBytes(float64(t.Bytes)) + " transferred"
	}
	return humanBytes(float64(t.Bytes)) + " queued"
}

// --- Demo -------------------------------------------------------------------

func demoProcNetDev() string {
	return "Inter-|   Receive                                                |  Transmit\n" +
		" face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n" +
		"    lo: 123456   1000    0    0    0     0          0         0   123456   1000    0    0    0     0       0          0\n" +
		"  eth0: 900000000 700000  2   15    0     0          0         0   120000000 500000  0    3    0     1       0          0\n" +
		"  wlan0: 50000000 40000   0    0    0     0          0         0   8000000   30000   1    0    0     0       0          0\n"
}

func demoProcNetDev2() string {
	return "Inter-|   Receive                                                |  Transmit\n" +
		" face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n" +
		"    lo: 223456   2000    0    0    0     0          0         0   223456   2000    0    0    0     0       0          0\n" +
		"  eth0: 1800000000 1400000 5  40    0     0          0         0   240000000 1000000 0   9    0     3       0          0\n" +
		"  wlan0: 95000000 78000   0    0    0     0          0         0   15000000  58000   1    0    0     0       0          0\n"
}
