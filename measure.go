package main

import (
	"fmt"
	"os"
	"time"
)

// ============================================================================
// Measuring over several intervals
// ============================================================================

// rateRow is one interface in the reports.
type rateRow struct {
	Name    string    `json:"name"`
	Kind    string    `json:"kind"`
	RxBps   float64   `json:"rx_bps"`
	TxBps   float64   `json:"tx_bps"`
	Peak    float64   `json:"peak_bps"`
	Util    float64   `json:"utilisation_percent"`
	Errors  uint64    `json:"errors"`
	Drops   uint64    `json:"drops"`
	Samples []float64 `json:"samples_bps,omitempty"`
}

// measure takes `count` intervals. The rates cover the whole time; the samples
// hold RX+TX of every single interval.
func measure(count int, interval float64, name string) ([]IfaceRate, map[string][]float64, error) {
	first, err := readProcNetDev()
	if err != nil {
		return nil, nil, err
	}
	samples := map[string][]float64{}
	prev := first
	for i := 0; i < count; i++ {
		time.Sleep(time.Duration(interval * float64(time.Second)))
		cur, err := readProcNetDev()
		if err != nil {
			return nil, nil, err
		}
		for _, r := range matchCounters(prev, cur) {
			samples[r.Name] = append(samples[r.Name], r.RxBps+r.TxBps)
		}
		prev = cur
	}
	rates := filterIface(matchCounters(first, prev), name)
	if len(rates) == 0 {
		return nil, nil, noInterface(name)
	}
	return rates, samples, nil
}

func noInterface(name string) error {
	if name == "" {
		return fmt.Errorf("no network interface found")
	}
	return fmt.Errorf("no interface %q", name)
}

func rateRows(rates []IfaceRate, samples map[string][]float64) []rateRow {
	var out []rateRow
	for _, r := range rates {
		s := samples[r.Name]
		peak := maxF(s)
		if len(s) == 0 {
			peak = r.RxBps + r.TxBps
		}
		out = append(out, rateRow{r.Name, ifaceKind(r.Name), r.RxBps, r.TxBps, peak, utilization(r),
			r.RxErrDelta + r.TxErrDelta, r.RxDropDel + r.TxDropDel, s})
	}
	return out
}

// readSnapshot reads a saved /proc/net/dev.
func readSnapshot(path string) ([]IfaceCounters, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	cs := parseProcNetDev(string(b))
	if len(cs) == 0 {
		return nil, fmt.Errorf("%s: no interface counters in it (expected the content of /proc/net/dev)", path)
	}
	return cs, nil
}

// diffSnapshots gives the rates between two saved snapshots taken `seconds` apart.
func diffSnapshots(prev, cur []IfaceCounters, seconds float64) []IfaceRate {
	for i := range cur {
		cur[i].At = prev[0].At.Add(time.Duration(seconds * float64(time.Second)))
	}
	return matchCounters(prev, cur)
}

// printRateChanges sets the rates of two reports side by side.
func printRateChanges(path string, now Report) {
	old, err := readReport(path)
	if err != nil || len(old.Rates) == 0 {
		return
	}
	var rows [][]string
	for _, n := range now.Rates {
		for _, o := range old.Rates {
			if o.Name == n.Name {
				a, b := o.RxBps+o.TxBps, n.RxBps+n.TxBps
				rows = append(rows, []string{n.Name, humanRate(a), humanRate(b), signedRate(b - a)})
			}
		}
	}
	if len(rows) > 0 {
		fmt.Println()
		table([]string{"IFACE", "BEFORE", "NOW", "CHANGE"}, rows)
	}
}

func signedRate(v float64) string {
	if v < 0 {
		return "-" + humanRate(-v)
	}
	return "+" + humanRate(v)
}
