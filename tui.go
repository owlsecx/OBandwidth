package main

import (
	"fmt"
	"os"
	"time"
)

// ============================================================================
// Interactive TUI
// ============================================================================

func interactive() {
	for {
		choice := menu("OBandwidth — Throughput Monitor", []string{
			"Snapshot all interfaces now",
			"Live rates (sampled, N intervals)",
			"Loopback throughput test",
			"Parse /proc/net/dev snapshot file",
			"Diff two snapshot files",
			"Rank top talkers from ss output",
			"Interface health analysis",
			"Measure and export a report",
			"Compare two reports",
		})
		switch choice {
		case "0", "00":
			clear()
			okMsg("bye")
			return
		case "1":
			uiSnapshot()
		case "2":
			uiLive()
		case "3":
			uiTest()
		case "4":
			uiParseProc()
		case "5":
			uiDiff()
		case "6":
			uiTalkers()
		case "7":
			uiHealth()
		case "8":
			uiExport()
		case "9":
			uiCompare()
		default:
			errMsg("invalid selection")
			pause()
		}
	}
}

func uiSnapshot() {
	clear()
	banner()
	cs, err := readProcNetDev()
	if err != nil {
		errMsg(err.Error())
		pause()
		return
	}
	var rows [][]string
	for _, c := range cs {
		rows = append(rows, []string{c.Name, ifaceKind(c.Name), humanBytes(float64(c.RxBytes)), humanBytes(float64(c.TxBytes)),
			fmt.Sprintf("%d", c.RxErrs), fmt.Sprintf("%d", c.TxErrs)})
	}
	table([]string{"IFACE", "KIND", "RX TOTAL", "TX TOTAL", "RX ERR", "TX ERR"}, rows)
	pause()
}

func uiLive() {
	clear()
	banner()
	n := atoiSafe(prompt("samples (default 5)"))
	if n <= 0 {
		n = 5
	}
	iv := atofSafe(prompt("interval seconds (default 1)"))
	if iv <= 0 {
		iv = 1
	}
	hist := map[string]*History{}
	prev, err := readProcNetDev()
	if err != nil {
		errMsg(err.Error())
		pause()
		return
	}
	for i := 0; i < n; i++ {
		time.Sleep(time.Duration(iv * float64(time.Second)))
		cur, _ := readProcNetDev()
		rates := matchCounters(prev, cur)
		prev = cur
		clear()
		banner()
		fmt.Printf("  sample %d/%d  interval=%.1fs\n\n", i+1, n, iv)
		var rows [][]string
		for _, r := range rates {
			if r.RxBps+r.TxBps == 0 && r.Name != "lo" {
				continue
			}
			h := hist[r.Name]
			if h == nil {
				h = newHistory(32)
				hist[r.Name] = h
			}
			h.push(r)
			rows = append(rows, []string{r.Name, humanRate(r.RxBps), humanRate(r.TxBps),
				fmt.Sprintf("%.0f%%", utilization(r)), sparkline(h.Ut)})
		}
		table([]string{"IFACE", "RX", "TX", "UTIL", "GRAPH"}, rows)
	}
	pause()
}

func uiTest() {
	clear()
	banner()
	mb := atoiSafe(prompt("test size MB (default 128)"))
	if mb <= 0 {
		mb = 128
	}
	info("running loopback throughput test...")
	res, err := loopbackThroughput(int64(mb)*1024*1024, 64)
	if err != nil {
		errMsg(err.Error())
		pause()
		return
	}
	okMsg(fmt.Sprintf("throughput: %s", humanRate(res.Bps)))
	kv("moved", humanBytes(float64(res.Bytes)))
	kv("elapsed", fmt.Sprintf("%.3f s", res.Seconds))
	kv("chunk", fmt.Sprintf("%d KB", res.ChunkKB))
	pause()
}

func uiParseProc() {
	clear()
	banner()
	p := prompt("path to /proc/net/dev snapshot (blank=demo)")
	var content string
	if p == "" {
		warnMsg("made-up demo counters, not this machine")
		content = demoProcNetDev()
	} else {
		b, err := os.ReadFile(p)
		if err != nil {
			errMsg(err.Error())
			pause()
			return
		}
		content = string(b)
	}
	cs := parseProcNetDev(content)
	if len(cs) == 0 {
		errMsg("no interface counters in it (expected the content of /proc/net/dev)")
		pause()
		return
	}
	var rows [][]string
	for _, c := range cs {
		rows = append(rows, []string{c.Name, humanBytes(float64(c.RxBytes)), humanBytes(float64(c.TxBytes)), fmt.Sprintf("%d", c.RxPackets), fmt.Sprintf("%d", c.TxPackets)})
	}
	table([]string{"IFACE", "RX", "TX", "RX PKT", "TX PKT"}, rows)
	pause()
}

func uiDiff() {
	clear()
	banner()
	a := prompt("first snapshot (blank=demo)")
	prev, cur := parseProcNetDev(demoProcNetDev()), parseProcNetDev(demoProcNetDev2())
	sec := 1.0
	if a != "" {
		b := prompt("second snapshot")
		if v := atofSafe(prompt("seconds between them (default 1)")); v > 0 {
			sec = v
		}
		var err error
		if prev, err = readSnapshot(a); err == nil {
			cur, err = readSnapshot(b)
		}
		if err != nil {
			errMsg(err.Error())
			pause()
			return
		}
	} else {
		warnMsg("made-up demo counters, not this machine")
	}
	rates := diffSnapshots(prev, cur, sec)
	var rows [][]string
	for _, r := range rates {
		rows = append(rows, []string{r.Name, humanRate(r.RxBps), humanRate(r.TxBps), fmt.Sprintf("%.1f%%", utilization(r))})
	}
	table([]string{"IFACE", "RX", "TX", "UTIL"}, rows)
	pause()
}

func uiTalkers() {
	clear()
	banner()
	p := prompt("ss/netstat output file (blank=demo)")
	var lines []string
	if p == "" {
		warnMsg("made-up demo connections, not this machine")
		lines = []string{
			"ESTAB 123456 9000 10.0.0.1:22 203.0.113.9:51000",
			"ESTAB 5000 200 10.0.0.1:443 198.51.100.4:40000",
			"ESTAB 999999 1 10.0.0.1:80 192.0.2.66:33000",
		}
	} else {
		var err error
		if lines, err = readLinesFromFile(p); err != nil {
			errMsg(err.Error())
			pause()
			return
		}
	}
	tk := parseSsOutput(lines)
	if len(tk) == 0 {
		errMsg("no connection in it (expected the output of ss or netstat)")
		pause()
		return
	}
	var rows [][]string
	for i, t := range tk {
		if i >= 20 {
			break
		}
		rows = append(rows, []string{t.Remote, t.Local, t.State, t.amount()})
	}
	table([]string{"REMOTE", "LOCAL", "STATE", "AMOUNT"}, rows)
	pause()
}

func uiHealth() {
	clear()
	banner()
	prev, err := readProcNetDev()
	if err != nil {
		errMsg(err.Error())
		pause()
		return
	}
	time.Sleep(time.Second)
	cur, _ := readProcNetDev()
	rates := matchCounters(prev, cur)
	fs := analyzeRates(rates)
	printFindingsTable(fs)
	printSummary(summarize(fs))
	pause()
}

func uiExport() {
	clear()
	banner()
	n := atoiSafe(prompt("intervals of one second to measure (default 3)"))
	if n <= 0 {
		n = 3
	}
	info(fmt.Sprintf("measuring for %d s...", n))
	rates, samples, err := measure(n, 1, "")
	if err != nil {
		errMsg(err.Error())
		pause()
		return
	}
	f, err := chooseFormat(prompt("format (txt/md/json/csv/sarif/html)"), "")
	if err != nil {
		errMsg(err.Error())
		pause()
		return
	}
	r := buildReport("live", analyzeRates(rates))
	r.Rates = rateRows(rates, samples)
	out := renderReport(f, r)
	path := prompt("output file (blank=print)")
	if err := writeOutput(path, out); err != nil {
		errMsg(err.Error())
	} else if path != "" {
		okMsg("wrote " + path)
	}
	pause()
}
