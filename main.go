// ============================================================================
// OBandwidth — Bandwidth / Throughput Monitor
// Author  : khaled.s.haddad
// Website : owlsec.org
// Language: Go (stdlib only, CGO disabled, static build)
// Category: ONet
// ============================================================================

package main

import (
	"bufio"
	"fmt"
	"os"
	"strings"
)

const (
	R   = "\033[91m"
	DR  = "\033[31m"
	W   = "\033[97m"
	GY  = "\033[90m"
	DIM = "\033[2m"
	B   = "\033[1m"
	X   = "\033[0m"
	GRN = "\033[92m"
	YLW = "\033[93m"
)

var noColor = os.Getenv("NO_COLOR") != "" || !isatty()

func isatty() bool { fi, _ := os.Stdout.Stat(); return (fi.Mode() & os.ModeCharDevice) != 0 }
func col(s string, c ...string) string {
	if noColor {
		return s
	}
	return strings.Join(c, "") + s + X
}
func clear()           { fmt.Print("\033[H\033[2J") }
func line(w int)       { fmt.Println(col(strings.Repeat("─", w), DR)) }
func okMsg(s string)   { fmt.Println("  " + col("[✔] ", GRN+B) + col(s, W)) }
func errMsg(s string)  { fmt.Println("  " + col("[✘] ", R+B) + col(s, W)) }
func warnMsg(s string) { fmt.Println("  " + col("[!] ", YLW) + col(s, YLW)) }
func info(s string)    { fmt.Println("  " + col("[*] ", R) + col(s, GY)) }

// BANNER = pyfiglet.figlet_format(APPNAME, font="small"), each backtick->apostrophe, 2-space indent
func banner() {
	fmt.Println(col(BANNER, R+B))
	fmt.Println("  " + col("Author : ", DIM) + col("khaled.s.haddad", R) + col("   │   ", DIM) + col("owlsec.org", R))
	fmt.Println("  " + col(TAGLINE, W))
	line(64)
}
func prompt(label string) string {
	fmt.Print("  " + col("┌─[", DR) + col("owl", R+B) + col("]─[", DR) + col(label, W) + col("]\n  └──▸ ", DR))
	s, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && strings.TrimSpace(s) == "" {
		fmt.Println()
		okMsg("bye")
		os.Exit(0)
	}
	return strings.TrimSpace(s)
}
func pause() {
	fmt.Print(col("\n  [↩] Enter to continue...", DR))
	s, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && strings.TrimSpace(s) == "" {
		fmt.Println()
		okMsg("bye")
		os.Exit(0)
	}
}
func menu(title string, items []string) string {
	clear()
	banner()
	fmt.Println("  " + col("◈ "+title, R+B))
	fmt.Println()
	for i, it := range items {
		fmt.Printf("   %s  %s\n", col(fmt.Sprintf("[%02d]", i+1), R+B), col(it, W))
	}
	fmt.Println("   " + col("[00]", GY) + "  " + col("Exit", GY))
	fmt.Println()
	return prompt("select")
}
func pad(s string, n int) string {
	if len(s) >= n {
		return s
	}
	return s + strings.Repeat(" ", n-len(s))
}
func table(headers []string, rows [][]string) {
	w := make([]int, len(headers))
	for i, h := range headers {
		w[i] = len(h)
	}
	for _, r := range rows {
		for i, c := range r {
			if i < len(w) && len(c) > w[i] {
				w[i] = len(c)
			}
		}
	}
	var hb strings.Builder
	for i, h := range headers {
		hb.WriteString(col(pad(h, w[i]), R+B))
		if i < len(headers)-1 {
			hb.WriteString(col(" │ ", DR))
		}
	}
	fmt.Println("  " + hb.String())
	seg := make([]string, len(w))
	for i := range w {
		seg[i] = strings.Repeat("─", w[i])
	}
	fmt.Println("  " + col(strings.Join(seg, "─┼─"), DR))
	for _, r := range rows {
		var rb strings.Builder
		for i := range headers {
			v := ""
			if i < len(r) {
				v = r[i]
			}
			rb.WriteString(col(pad(v, w[i]), W))
			if i < len(headers)-1 {
				rb.WriteString(col(" │ ", DR))
			}
		}
		fmt.Println("  " + rb.String())
	}
}

const APPNAME = "OBandwidth"
const TAGLINE = "Bandwidth / Throughput Monitor"
const VERSION = "1.0"
const CATEGORY = "ONet"
const BANNER = `
    ___  ___               _        _    _ _   _    
   / _ \| _ ) __ _ _ _  __| |_ __ _(_)__| | |_| |_  
  | (_) | _ \/ _' | ' \/ _' \ V  V / / _' |  _| ' \ 
   \___/|___/\__,_|_||_\__,_|\_/\_/|_\__,_|\__|_||_|
                                                    
`
