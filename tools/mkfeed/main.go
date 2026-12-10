// mkfeed builds redsquad feed JSON files from simple TSV input:
//
//	CVE feed   (default):  id<TAB>path<TAB>keyword[,keyword…]<TAB>severity
//	IOC feed  (-kind ioc): ip<TAB>note
//
// Lines starting with '#' and blank lines are ignored.
//
// Usage:
//	mkfeed -out cve.feed.json < cves.tsv
//	mkfeed -kind ioc -out ioc.feed.json < iocs.tsv
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
)

func main() {
	kind := flag.String("kind", "cve", "feed kind: cve|ioc")
	out := flag.String("out", "feed.json", "output JSON file")
	flag.Parse()

	sc := bufio.NewScanner(os.Stdin)
	sc.Buffer(make([]byte, 1024*1024), 1024*1024)

	var lines []string
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		lines = append(lines, line)
	}
	if err := sc.Err(); err != nil {
		fatal("read stdin: %v", err)
	}

	switch *kind {
	case "cve":
		writeCVE(*out, lines)
	case "ioc":
		writeIOC(*out, lines)
	default:
		fatal("unknown -kind %q (cve|ioc)", *kind)
	}
}

func writeCVE(out string, lines []string) {
	type row struct {
		ID       string   `json:"id"`
		Path     string   `json:"path"`
		Keywords []string `json:"keywords"`
		Severity string   `json:"severity"`
	}
	var cves []row
	added, skipped := 0, 0
	seen := map[string]bool{}
	for _, l := range lines {
		f := strings.Split(l, "\t")
		if len(f) < 3 || f[0] == "" || f[1] == "" || seen[f[0]] {
			skipped++
			continue
		}
		seen[f[0]] = true
		sev := "high"
		if len(f) >= 4 && f[3] != "" {
			sev = strings.ToLower(f[3])
		}
		kws := []string{}
		for _, k := range strings.Split(f[2], ",") {
			if k = strings.TrimSpace(k); k != "" {
				kws = append(kws, k)
			}
		}
		cves = append(cves, row{f[0], f[1], kws, sev})
		added++
	}
	emit(out, struct {
		CVEs []row `json:"cves"`
	}{cves})
	fmt.Printf("mkfeed: wrote %d CVE signatures (%d skipped) to %s\n", added, skipped, out)
}

func writeIOC(out string, lines []string) {
	type row struct {
		IP   string `json:"ip"`
		Note string `json:"note"`
	}
	var iocs []row
	seen := map[string]bool{}
	added, skipped := 0, 0
	for _, l := range lines {
		f := strings.SplitN(l, "\t", 2)
		if len(f) < 1 || f[0] == "" || seen[f[0]] {
			skipped++
			continue
		}
		seen[f[0]] = true
		note := ""
		if len(f) == 2 {
			note = f[1]
		}
		iocs = append(iocs, row{f[0], note})
		added++
	}
	emit(out, struct {
		IOCs []row `json:"iocs"`
	}{iocs})
	fmt.Printf("mkfeed: wrote %d IOCs (%d skipped) to %s\n", added, skipped, out)
}

func emit(out string, v interface{}) {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		fatal("encode: %v", err)
	}
	if err := os.WriteFile(out, b, 0o644); err != nil {
		fatal("write: %v", err)
	}
}

func fatal(f string, a ...interface{}) {
	fmt.Fprintf(os.Stderr, "mkfeed: "+f+"\n", a...)
	os.Exit(1)
}
