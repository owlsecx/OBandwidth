package main

import (
	"flag"
	"fmt"
	"os"
)

// ============================================================================
// CLI
// ============================================================================

var (
	fIface    = flag.String("interface", "", "restrict to one interface name")
	fInterval = flag.Float64("interval", 1.0, "sampling interval seconds")
	fCount    = flag.Int("count", 3, "number of samples to take")
	fProc     = flag.String("proc", "", "first saved copy of /proc/net/dev")
	fProc2    = flag.String("proc2", "", "second snapshot file to diff against --proc")
	fTest     = flag.Bool("test", false, "run a loopback TCP throughput test")
	fSize     = flag.Int("size", 256, "throughput test size in MB")
	fChunk    = flag.Int("chunk", 64, "throughput test chunk size in KB")
	fTalkers  = flag.String("talkers", "", "parse an ss/netstat output file and rank top talkers")
	fFormat   = flag.String("format", "", "report format: txt|md|json|csv|sarif")
	fOutput   = flag.String("output", "", "write report to FILE")
	fBaseline = flag.String("baseline", "", "compare with an earlier JSON report")
	fCompare  = flag.String("compare", "", "OLD.json,NEW.json: compare two reports")
	fNoColor  = flag.Bool("no-color", false, "disable ANSI colour")
	fDemo     = flag.Bool("demo", false, "run a self-contained demonstration")
	fVersion  = flag.Bool("version", false, "print version and exit")
)

func usage() {
	banner()
	fmt.Println("  " + col("USAGE", R+B) + "  OBandwidth [flags]        (no flags -> interactive TUI)")
	fmt.Println()
	fmt.Println("  " + col("DESCRIPTION", R+B))
	fmt.Println("    Monitor per-interface throughput from /proc/net/dev, run a loopback")
	fmt.Println("    TCP throughput test, maintain a history with live sparkline graphs,")
	fmt.Println("    rank top talkers and grade link health (saturation, errors, drops).")
	fmt.Println()
	fmt.Println("  " + col("FLAGS", R+B))
	fmt.Println("    --interface NAME  restrict to one interface")
	fmt.Println("    --interval SEC    sampling interval (default 1.0)")
	fmt.Println("    --count N         number of intervals (default 3)")
	fmt.Println("    --proc FILE       first saved copy of /proc/net/dev (offline)")
	fmt.Println("    --proc2 FILE      second copy, taken --interval seconds later")
	fmt.Println("    --test            run loopback throughput test")
	fmt.Println("    --size MB         throughput test size (default 256)")
	fmt.Println("    --chunk KB        throughput chunk size (default 64)")
	fmt.Println("    --talkers FILE    rank top talkers from ss/netstat output (ss -tin has the bytes)")
	fmt.Println("    --format FMT      txt|md|json|csv|sarif|html (default: ending of --output)")
	fmt.Println("    --baseline FILE   show what changed since an earlier JSON report")
	fmt.Println("    --compare A,B     compare two JSON reports")
	fmt.Println("    --output FILE     write report to FILE")
	fmt.Println("    --no-color        disable ANSI colour")
	fmt.Println("    --demo            run demonstration")
	fmt.Println("    --version         print version")
	fmt.Println("    -h, --help        show this help")
	fmt.Println()
	fmt.Println("  " + col("EXAMPLES", R+B))
	fmt.Println("    OBandwidth --count 5 --interval 2 --format md")
	fmt.Println("    OBandwidth --proc a.txt --proc2 b.txt --format json")
	fmt.Println("    OBandwidth --test --size 512 --chunk 128")
	fmt.Println("    OBandwidth --talkers ss.txt")
	fmt.Println("    OBandwidth --count 30 --output monday.json")
	fmt.Println("    OBandwidth --count 30 --baseline monday.json")
	fmt.Println()
	fmt.Println("  " + col("EXIT CODES", R+B))
	fmt.Println("    0 done, 1 error, 2 wrong usage, 3 a new high finding in a comparison")
	line(64)
}

func main() {
	usePackages()
	netUseAll()
	extraUseAll()
	flag.Usage = usage
	for _, a := range os.Args[1:] {
		if a == "-h" || a == "--help" || a == "help" {
			usage()
			return
		}
	}
	flag.Parse()
	if *fNoColor {
		noColor = true
	}
	if f, err := chooseFormat(*fFormat, *fOutput); err != nil {
		errMsg(err.Error())
		os.Exit(2)
	} else {
		*fFormat = f
	}
	if *fCompare != "" {
		os.Exit(compareFiles(*fCompare, *fFormat, *fOutput))
	}
	if *fVersion {
		fmt.Printf("%s %s (%s)\n", APPNAME, VERSION, CATEGORY)
		return
	}
	if *fDemo {
		runDemo()
		return
	}
	if *fCount < 1 || *fInterval <= 0 || *fSize < 1 {
		errMsg("--count and --size must be at least 1, --interval above 0")
		os.Exit(2)
	}
	if *fTest || *fProc != "" || *fTalkers != "" || fCountSet() {
		runCLI()
		return
	}
	interactive()
}

func fCountSet() bool {
	set := false
	flag.Visit(func(fl *flag.Flag) {
		if fl.Name == "count" || fl.Name == "interval" || fl.Name == "interface" || fl.Name == "proc2" || fl.Name == "output" || fl.Name == "format" || fl.Name == "baseline" {
			set = true
		}
	})
	return set
}

func runCLI() {
	if *fTest {
		res, err := loopbackThroughput(int64(*fSize)*1024*1024, *fChunk)
		if err != nil {
			errMsg(err.Error())
			os.Exit(1)
		}
		fs := []Finding{{ID: "BW-TEST", Title: "Loopback throughput " + humanRate(res.Bps), Severity: SevInfo,
			Score: res.Bps, Category: "throughput",
			Description: fmt.Sprintf("Moved %s in %.3fs over %s (chunk %dKB)", humanBytes(float64(res.Bytes)), res.Seconds, res.Protocol, res.ChunkKB),
			Evidence:    humanRate(res.Bps)}}
		emitReport(fs, "loopback")
		return
	}
	if *fTalkers != "" {
		lines, err := readLinesFromFile(*fTalkers)
		if err != nil {
			errMsg(err.Error())
			os.Exit(1)
		}
		talkers := parseSsOutput(lines)
		if len(talkers) == 0 {
			errMsg(*fTalkers + ": no connection in it (expected the output of ss or netstat)")
			os.Exit(1)
		}
		var fs []Finding
		for i, t := range talkers {
			if i >= 20 {
				break
			}
			fs = append(fs, Finding{ID: "BW-TALK", Title: "Talker " + t.Remote, Severity: SevInfo,
				Score: float64(t.Bytes), Category: "top-talkers", Subject: t.Remote,
				Description: fmt.Sprintf("%s <-> %s state=%s", t.Local, t.Remote, t.State),
				Evidence:    t.amount()})
		}
		emitReport(fs, *fTalkers)
		return
	}
	var rates []IfaceRate
	var samples map[string][]float64
	target := "live"
	if *fProc != "" || *fProc2 != "" {
		if *fProc == "" || *fProc2 == "" {
			errMsg("a rate needs two snapshots: --proc FIRST --proc2 SECOND (--interval = seconds between them)")
			os.Exit(2)
		}
		prev, err := readSnapshot(*fProc)
		var cur []IfaceCounters
		if err == nil {
			cur, err = readSnapshot(*fProc2)
		}
		if err == nil {
			if rates = filterIface(diffSnapshots(prev, cur, *fInterval), *fIface); len(rates) == 0 {
				err = noInterface(*fIface)
			}
		}
		if err != nil {
			errMsg(err.Error())
			os.Exit(1)
		}
		target = *fProc + " → " + *fProc2
	} else {
		var err error
		if rates, samples, err = measure(*fCount, *fInterval, *fIface); err != nil {
			errMsg(err.Error())
			os.Exit(1)
		}
	}
	fs := analyzeRates(rates)
	for _, r := range rates {
		fs = append(fs, Finding{ID: "BW-RATE", Title: "Rate " + r.Name, Severity: SevInfo,
			Score: r.RxBps + r.TxBps, Category: "rate", Subject: r.Name,
			Description: fmt.Sprintf("rx=%s tx=%s util=%.1f%% kind=%s", humanRate(r.RxBps), humanRate(r.TxBps), utilization(r), ifaceKind(r.Name)),
			Evidence:    fmt.Sprintf("rx_pps=%.0f tx_pps=%.0f", r.RxPps, r.TxPps)})
	}
	emitRates(fs, target, rateRows(rates, samples))
}

func filterIface(rates []IfaceRate, name string) []IfaceRate {
	if name == "" {
		return rates
	}
	var out []IfaceRate
	for _, r := range rates {
		if r.Name == name {
			out = append(out, r)
		}
	}
	return out
}

func emitReport(fs []Finding, target string) {
	emitRates(fs, target, nil)
}

func emitRates(fs []Finding, target string, rows []rateRow) {
	r := buildReport(target, fs)
	r.Rates = rows
	if *fBaseline != "" {
		rc := compareWith(*fBaseline, r, *fFormat, *fOutput)
		if rc != 1 && *fFormat == "txt" && *fOutput == "" {
			printRateChanges(*fBaseline, r)
		}
		os.Exit(rc)
	}
	out := renderReport(*fFormat, r)
	if err := writeOutput(*fOutput, out); err != nil {
		errMsg(err.Error())
		os.Exit(1)
	}
}

func runDemo() {
	banner()
	okMsg("OBandwidth demonstration (synthetic /proc/net/dev snapshots)")
	fmt.Println()
	prev := parseProcNetDev(demoProcNetDev())
	cur := parseProcNetDev(demoProcNetDev2())
	rates := diffSnapshots(prev, cur, 1)
	var rows [][]string
	for _, r := range rates {
		rows = append(rows, []string{r.Name, ifaceKind(r.Name), humanRate(r.RxBps), humanRate(r.TxBps),
			fmt.Sprintf("%.1f%%", utilization(r)), fmt.Sprintf("%d/%d", r.RxErrDelta, r.TxErrDelta)})
	}
	info("per-interface rates:")
	table([]string{"IFACE", "KIND", "RX", "TX", "UTIL", "ERR r/t"}, rows)
	fmt.Println()
	fs := analyzeRates(rates)
	printFindingsTable(fs)
	printSummary(summarize(fs))
	fmt.Println()
	info("loopback throughput test (16 MB):")
	if res, err := loopbackThroughput(16*1024*1024, 64); err == nil {
		okMsg(fmt.Sprintf("throughput %s (%s in %.3fs)", humanRate(res.Bps), humanBytes(float64(res.Bytes)), res.Seconds))
	}
	fmt.Println()
	info("top talkers (synthetic ss output):")
	tk := parseSsOutput([]string{
		"ESTAB 123456 9000 10.0.0.1:22 203.0.113.9:51000",
		"ESTAB 5000 200 10.0.0.1:443 198.51.100.4:40000",
		"ESTAB 999999 1 10.0.0.1:80 192.0.2.66:33000",
	})
	var trows [][]string
	for _, t := range tk {
		trows = append(trows, []string{t.Remote, t.State, t.amount()})
	}
	table([]string{"REMOTE", "STATE", "BYTES"}, trows)
	okMsg("demo complete")
}
