package engine

// Real agent "arsenal" plugins. Each is read/tool execution scoped by the
// target's RoE; the orchestrator + RoE gate decide what is authorized.

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"redsquad/internal/types"
)

// ---------------------------------------------------------------------------
// httpProbe — real HTTP(S) probe: status, server banner, title, tech hints.
// ---------------------------------------------------------------------------
type httpProbe struct{ level int }

func (p *httpProbe) Name() string { return "httprobe" }
func (p *httpProbe) MinLevel() int { return p.level }
func (p *httpProbe) Supported(k types.TargetKind) bool { return k == types.KindWeb }

func (p *httpProbe) Run(ctx context.Context, t *types.Target, ev func(types.Event)) (*Result, error) {
	ev(types.Event{Kind: "scan", Level: p.level, Target: t.Addr, Message: "httprobe GET " + t.Addr})
	client := &http.Client{
		Timeout: 6 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, t.Addr, nil)
	req.Header.Set("User-Agent", "redsquad-agent")
	resp, err := client.Do(req)
	if err != nil {
		return &Result{Title: "httprobe error", Detail: err.Error(), Severity: types.SevInfo, Tech: "httprobe"}, nil
	}
	defer resp.Body.Close()
	server := resp.Header.Get("Server")
	powered := resp.Header.Get("X-Powered-By")
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	title := sniffTitle(body)
	sev := types.SevInfo
	if resp.StatusCode == 200 && strings.Contains(strings.ToLower(server), "nginx") {
		sev = types.SevLow // informational fingerprint
	}
	detail := fmt.Sprintf("HTTP %d  server=%q powered=%q title=%q", resp.StatusCode, server, powered, title)
	out := &Result{Title: "httprobe: " + t.Addr, Detail: detail, Severity: sev, Tech: "httprobe"}
	for _, h := range []string{server, powered} {
		if h != "" {
			out.Evidence = append(out.Evidence, h)
		}
	}
	return out, nil
}

func sniffTitle(b []byte) string {
	lb := strings.ToLower(string(b))
	i := strings.Index(lb, "<title>")
	if i < 0 {
		return ""
	}
	j := strings.Index(lb[i:], "</title>")
	if j < 0 {
		return strings.TrimSpace(string(b[i+7 : min(i+7+80, len(b))]))
	}
	return strings.TrimSpace(string(b[i+7 : i+j]))
}

// ---------------------------------------------------------------------------
// techDetect — real tech fingerprint from headers/cookies.
// ---------------------------------------------------------------------------
type techDetect struct{ level int }

func (p *techDetect) Name() string { return "tech-detect" }
func (p *techDetect) MinLevel() int { return p.level }
func (p *techDetect) Supported(k types.TargetKind) bool { return k == types.KindWeb }

func (p *techDetect) Run(ctx context.Context, t *types.Target, ev func(types.Event)) (*Result, error) {
	ev(types.Event{Kind: "scan", Level: p.level, Target: t.Addr, Message: "tech-detect " + t.Addr})
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, t.Addr, nil)
	resp, err := (&http.Client{Timeout: 6 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}).Do(req)
	if err != nil {
		return &Result{Title: "tech-detect error", Detail: err.Error(), Severity: types.SevInfo, Tech: "tech"}, nil
	}
	resp.Body.Close()
	var hints []string
	for k, v := range resp.Header {
		kk := strings.ToLower(k)
		if strings.Contains(kk, "server") || strings.Contains(kk, "powered") ||
			strings.Contains(kk, "aspnet") || strings.Contains(kk, "cf-") ||
			strings.Contains(kk, "x-wix") || strings.Contains(kk, "set-cookie") {
			hints = append(hints, k+"="+strings.Join(v, ", "))
		}
	}
	return &Result{Title: "tech fingerprint", Detail: strings.Join(hints, "; "),
		Severity: types.SevLow, Tech: "tech-detect", Evidence: hints}, nil
}

// ---------------------------------------------------------------------------
// portScan — real TCP port scan + lightweight banner grab.
// ---------------------------------------------------------------------------
type portScan struct{ level int }

func (p *portScan) Name() string { return "portscan" }
func (p *portScan) MinLevel() int { return p.level }
func (p *portScan) Supported(k types.TargetKind) bool {
	return k == types.KindNetwork || k == types.KindWeb || k == types.KindService
}

var commonPorts = []int{21, 22, 25, 80, 443, 445, 1433, 3306, 3389, 5432, 6379, 8080, 8443, 9200, 27017}

func (p *portScan) Run(ctx context.Context, t *types.Target, ev func(types.Event)) (*Result, error) {
	host := hostOf(t.Addr)
	ev(types.Event{Kind: "scan", Level: p.level, Target: t.Addr, Message: "portscan " + host})
	var open []string
	for _, port := range commonPorts {
		if err := ctx.Err(); err != nil {
			break
		}
		addr := net.JoinHostPort(host, fmt.Sprint(port))
		conn, err := net.DialTimeout("tcp", addr, 800*time.Millisecond)
		if err != nil {
			continue
		}
		banner := grabBanner(conn)
		conn.Close()
		open = append(open, fmt.Sprintf("%d(%s)", port, banner))
	}
	if len(open) == 0 {
		return &Result{Title: "portscan", Detail: host + ": no common ports open", Severity: types.SevInfo, Tech: "portscan"}, nil
	}
	return &Result{Title: "portscan", Detail: host + " open: " + strings.Join(open, ", "),
		Severity: severityForOpen(open), Tech: "portscan", Evidence: open}, nil
}

func grabBanner(c net.Conn) string {
	_ = c.SetReadDeadline(time.Now().Add(600 * time.Millisecond))
	br := bufio.NewReader(c)
	line, _ := br.ReadString('\n')
	line = strings.TrimRight(line, "\r\n")
	if len(line) > 60 {
		line = line[:60]
	}
	return line
}

func severityForOpen(open []string) types.Severity {
	for _, s := range open {
		if strings.HasPrefix(s, "21(") || strings.HasPrefix(s, "23(") ||
			strings.HasPrefix(s, "3306(") || strings.HasPrefix(s, "1433(") ||
			strings.HasPrefix(s, "6379(") || strings.HasPrefix(s, "9200(") {
			return types.SevMedium
		}
	}
	return types.SevLow
}

func hostOf(addr string) string {
	if u, err := url.Parse(addr); err == nil && u.Host != "" {
		return u.Hostname()
	}
	return strings.Split(addr, ":")[0]
}

// ---------------------------------------------------------------------------
// revPe — real static RE of a local PE/binary (machine, sections, timestamp).
// ---------------------------------------------------------------------------
type revPe struct{ level int }

func (p *revPe) Name() string { return "revpe" }
func (p *revPe) MinLevel() int { return p.level }
func (p *revPe) Supported(k types.TargetKind) bool { return k == types.KindBinary }

func (p *revPe) Run(_ context.Context, t *types.Target, ev func(types.Event)) (*Result, error) {
	ev(types.Event{Kind: "scan", Level: p.level, Target: t.Addr, Message: "revpe " + t.Addr})
	path := t.Addr
	f, err := os.Open(path)
	if err != nil {
		return &Result{Title: "revpe error", Detail: err.Error(), Severity: types.SevInfo, Tech: "revpe"}, nil
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return &Result{Title: "revpe error", Detail: err.Error(), Severity: types.SevInfo, Tech: "revpe"}, nil
	}
	if st.Size() < 0x40 {
		return &Result{Title: "revpe", Detail: "too small to be a PE", Severity: types.SevInfo, Tech: "revpe"}, nil
	}
	// read the full DOS+PE+optional header (bounded)
	hd := make([]byte, min(int(st.Size()), 0x2000))
	if _, err := io.ReadFull(f, hd); err != nil && err != io.ErrUnexpectedEOF {
		return &Result{Title: "revpe error", Detail: err.Error(), Severity: types.SevInfo, Tech: "revpe"}, nil
	}
	if !(hd[0] == 'M' && hd[1] == 'Z') {
		return &Result{Title: "revpe", Detail: path + " is not a PE (no MZ)", Severity: types.SevLow, Tech: "revpe"}, nil
	}
	peOff := int(u32(hd, 0x3C))
	if peOff+24 > len(hd) {
		return &Result{Title: "revpe", Detail: "truncated PE header (e_lfanew out of bounds)", Severity: types.SevInfo, Tech: "revpe"}, nil
	}
	if !(hd[peOff] == 'P' && hd[peOff+1] == 'E') {
		return &Result{Title: "revpe", Detail: "bad PE signature @0x" + hexstr(peOff), Severity: types.SevInfo, Tech: "revpe"}, nil
	}
	machine := u16(hd, peOff+4)
	nsec := int(u16(hd, peOff+6))
	ts := u32(hd, peOff+8)
	opt := peOff + 24
	magic := u16(hd, opt)
	is64 := magic == 0x20b
	detail := fmt.Sprintf("PE %s @0x%x machine=0x%x sections=%d timestamp=0x%x (%d) %s",
		map[bool]string{true: "PE32+", false: "PE32"}[is64], peOff, machine, nsec, ts, ts,
		map[bool]string{true: "x64", false: "x86"}[is64])
	return &Result{Title: "revpe: " + path, Detail: detail, Severity: types.SevInfo,
		Tech: "revpe", Evidence: []string{fmt.Sprintf("machine=0x%x", machine)}}, nil
}

func min(a, b int) int { if a < b { return a }; return b }
func hexstr(v int) string { return fmt.Sprintf("%X", v) }
func u16(b []byte, o int) uint16 { return uint16(b[o]) | uint16(b[o+1])<<8 }
func u32(b []byte, o int) uint32 { return uint32(b[o]) | uint32(b[o+1])<<8 | uint32(b[o+2])<<16 | uint32(b[o+3])<<24 }
