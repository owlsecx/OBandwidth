package main

import (
	"fmt"
	"os"
	"strings"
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
			"Export report",
		})
		choice = strings.TrimSpace(choice)
		if len(choice) > 1 {
			choice = strings.TrimLeft(choice, "0")
			if choice == "" {
				choice = "0"
			}
		}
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
	a := prompt("first snapshot (blank=demo1)")
	b := prompt("second snapshot (blank=demo2)")
	var c1, c2 string
	if a == "" {
		c1 = demoProcNetDev()
	} else {
		x, _ := os.ReadFile(a)
		c1 = string(x)
	}
	if b == "" {
		c2 = demoProcNetDev2()
	} else {
		x, _ := os.ReadFile(b)
		c2 = string(x)
	}
	prev := parseProcNetDev(c1)
	cur := parseProcNetDev(c2)
	for i := range cur {
		cur[i].At = prev[0].At.Add(time.Second)
	}
	rates := matchCounters(prev, cur)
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
		lines = []string{
			"ESTAB 123456 9000 10.0.0.1:22 203.0.113.9:51000",
			"ESTAB 5000 200 10.0.0.1:443 198.51.100.4:40000",
			"ESTAB 999999 1 10.0.0.1:80 192.0.2.66:33000",
		}
	} else {
		lines, _ = readLinesFromFile(p)
	}
	tk := parseSsOutput(lines)
	var rows [][]string
	for i, t := range tk {
		if i >= 20 {
			break
		}
		rows = append(rows, []string{t.Remote, t.Local, t.State, humanBytes(float64(t.Bytes))})
	}
	table([]string{"REMOTE", "LOCAL", "STATE", "BYTES"}, rows)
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
	prev := parseProcNetDev(demoProcNetDev())
	cur := parseProcNetDev(demoProcNetDev2())
	for i := range cur {
		cur[i].At = prev[0].At.Add(time.Second)
	}
	rates := matchCounters(prev, cur)
	fs := analyzeRates(rates)
	f := prompt("format (txt/md/json/csv/sarif)")
	if f == "" {
		f = "txt"
	}
	r := buildReport("bandwidth", fs)
	out := renderReport(f, r)
	path := prompt("output file (blank=print)")
	if err := writeOutput(path, out); err != nil {
		errMsg(err.Error())
	} else if path != "" {
		okMsg("wrote " + path)
	}
	pause()
}
