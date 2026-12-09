package engine

// More real, protocol/web-aware modules: SSH handshake + fingerprint, an SMTP
// probe (banner/EHLO/STARTTLS), and a web meta scraper (robots/security.txt).
// Read-only; each is registered at the matching level.

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"redsquad/internal/types"
)

// ---------------------------------------------------------------------------
// sshhand — SSH handshake fingerprint: banner, KEX algorithms and host-key
// algorithm from the server's KEXINIT. Real, light, read-only.
// ---------------------------------------------------------------------------
type sshhand struct{ level int }

func (p *sshhand) Name() string  { return "sshhand" }
func (p *sshhand) MinLevel() int { return p.level }
func (p *sshhand) Supported(k types.TargetKind) bool {
	return k == types.KindNetwork || k == types.KindService
}

func (p *sshhand) Run(ctx context.Context, t *types.Target, ev func(types.Event)) (*Result, error) {
	host := hostOf(t.Addr)
	port := 22
	if h, ps, err := net.SplitHostPort(t.Addr); err == nil && ps != "" {
		if pi, e := strconv.Atoi(ps); e == nil {
			port = pi
		}
		host = h
	}
	ev(types.Event{Kind: "scan", Level: p.level, Target: t.Addr,
		Message: "sshhand: " + host + ":" + strconv.Itoa(port)})
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(port)), 4*time.Second)
	if err != nil {
		return &Result{Title: "sshhand", Detail: "no SSH endpoint: " + err.Error(),
			Severity: types.SevInfo, Tech: "sshhand"}, nil
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
	rd := bufio.NewReader(conn)
	banner, _ := rd.ReadString('\n')
	banner = strings.TrimRight(banner, "\r\n")
	if !strings.HasPrefix(banner, "SSH-") {
		return &Result{Title: "sshhand", Detail: "not SSH on " + host,
			Severity: types.SevInfo, Tech: "sshhand"}, nil
	}
	// send our version id to solicit KEXINIT
	fmt.Fprintf(conn, "SSH-2.0-redsquad_scan\r\n")
	kt := decodeKexInit(rd)
	if len(kt) == 0 {
		kt = append(kt, "kex: (no KEXINIT parsed)")
	}
	return &Result{Title: "sshhand: " + banner, Detail: strings.Join(kt, " | "),
		Severity: types.SevInfo, Tech: "sshhand", Evidence: kt}, nil
}

// decodeKexInit reads a minimal KEXINIT and returns the key name-lists.
func decodeKexInit(rd *bufio.Reader) []string {
	// KEXINIT: byte(0x14=20) then uint32 length, then the whole packet.
	hdr, _ := rd.Peek(5)
	if len(hdr) < 5 || hdr[0] < 1 || hdr[0] > 4 {
		return nil
	}
	// read the packet: 1+4 length bytes + payload
	plen := int(hdr[1])<<24 | int(hdr[2])<<16 | int(hdr[3])<<8 | int(hdr[4])
	pkt := make([]byte, 1+4+plen)
	if _, err := io.ReadFull(rd, pkt); err != nil {
		return nil
	}
	body := pkt[1+4:]
	if len(body) < 16 {
		return nil
	}
	// skip 16 bytes cookie, then read 10 name-lists (u32 len + bytes)
	var names []string
	off := 16
	for i := 0; i < 3 && off+4 <= len(body); i++ { // kex, hostkey, (enc) … just first two + enc
		nlen := int(body[off])<<24 | int(body[off+1])<<16 | int(body[off+2])<<8 | int(body[off+3])
		off += 4
		if off+nlen > len(body) {
			break
		}
		names = append(names, shortList(string(body[off:off+nlen])))
		off += nlen
	}
	return names
}

func shortList(s string) string {
	parts := strings.Split(s, ",")
	if len(parts) > 3 {
		return strings.Join(parts[:3], ",") + ",…"
	}
	return s
}

// ---------------------------------------------------------------------------
// smtpchk — SMTP probe: greeting, EHLO capabilities, STARTTLS presence.
// ---------------------------------------------------------------------------
type smtpchk struct{ level int }

func (p *smtpchk) Name() string  { return "smtpchk" }
func (p *smtpchk) MinLevel() int { return p.level }
func (p *smtpchk) Supported(k types.TargetKind) bool {
	return k == types.KindNetwork || k == types.KindService
}

func (p *smtpchk) Run(ctx context.Context, t *types.Target, ev func(types.Event)) (*Result, error) {
	host := hostOf(t.Addr)
	port := 25
	if h, ps, err := net.SplitHostPort(t.Addr); err == nil && ps != "" {
		if pi, e := strconv.Atoi(ps); e == nil {
			port = pi
		}
		host = h
	}
	ev(types.Event{Kind: "scan", Level: p.level, Target: t.Addr,
		Message: "smtpchk: " + host + ":" + strconv.Itoa(port)})
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(port)), 4*time.Second)
	if err != nil {
		return &Result{Title: "smtpchk", Detail: "no SMTP endpoint",
			Severity: types.SevInfo, Tech: "smtpchk"}, nil
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
	rd := bufio.NewReader(conn)
	greeting, _ := rd.ReadString('\n')
	greeting = strings.TrimRight(greeting, "\r\n")
	var hits []string
	hits = append(hits, "greeting: "+clip(greeting, 80))
	if !strings.HasPrefix(greeting, "220") {
		return &Result{Title: "smtpchk", Detail: strings.Join(hits, " | "),
			Severity: types.SevInfo, Tech: "smtpchk"}, nil
	}
	fmt.Fprintf(conn, "EHLO redsquad\r\n")
	var caps []string
	for {
		line, err := rd.ReadString('\n')
		if err != nil {
			break
		}
		line = strings.TrimRight(line, "\r\n")
		if len(line) >= 4 && line[3] == '-' {
			caps = append(caps, line[4:])
			continue
		}
		caps = append(caps, line)
		break // final line
	}
	hasStartTLS := false
	for _, c := range caps {
		if strings.EqualFold(strings.TrimSpace(c), "STARTTLS") {
			hasStartTLS = true
		}
	}
	if hasStartTLS {
		hits = append(hits, "STARTTLS present (opportunistic TLS)")
	} else {
		hits = append(hits, "no STARTTLS advertised")
	}
	if n := len(caps); n > 0 {
		hits = append(hits, fmt.Sprintf("%d EHLO caps", n))
	}
	return &Result{Title: "smtpchk: " + host, Detail: strings.Join(hits, " | "),
		Severity: types.SevInfo, Tech: "smtpchk", Evidence: hits}, nil
}

// ---------------------------------------------------------------------------
// webmeta — scrape robots.txt, security.txt, sitemap.xml and x-robots metadata.
// ---------------------------------------------------------------------------
type webmeta struct{ level int }

func (p *webmeta) Name() string                      { return "webmeta" }
func (p *webmeta) MinLevel() int                     { return p.level }
func (p *webmeta) Supported(k types.TargetKind) bool { return k == types.KindWeb }

func (p *webmeta) Run(ctx context.Context, t *types.Target, ev func(types.Event)) (*Result, error) {
	ev(types.Event{Kind: "scan", Level: p.level, Target: t.Addr,
		Message: "webmeta: " + t.Addr})
	base := strings.TrimRight(t.Addr, "/")
	var hits []string
	if body, code := getPath(ctx, base+"/robots.txt"); code == 200 {
		disallows := countPrefixLines(body, "Disallow:")
		hits = append(hits, fmt.Sprintf("robots.txt (200, %d Disallow)", disallows))
	}
	if body, code := getPath(ctx, base+"/.well-known/security.txt"); code == 200 {
		hits = append(hits, "security.txt present ("+clip(firstLine(body), 60)+")")
	}
	if _, code := getPath(ctx, base+"/sitemap.xml"); code == 200 {
		hits = append(hits, "sitemap.xml (200)")
	}
	if _, code := getPath(ctx, base+"/crossdomain.xml"); code == 200 {
		hits = append(hits, "crossdomain.xml (200) — flash policy")
	}
	if len(hits) == 0 {
		return &Result{Title: "webmeta", Detail: "no meta files exposed on " + t.Addr,
			Severity: types.SevInfo, Tech: "webmeta"}, nil
	}
	sev := types.SevInfo
	for _, h := range hits {
		if strings.Contains(h, "crossdomain.xml") {
			sev = types.SevMedium
		}
	}
	return &Result{Title: "webmeta: " + t.Addr, Detail: strings.Join(hits, " | "),
		Severity: sev, Tech: "webmeta", Evidence: hits}, nil
}

// helpers
func getPath(ctx context.Context, u string) (string, int) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return "", 0
	}
	req.Header.Set("User-Agent", "redsquad-agent")
	resp, err := httpClient.Do(req)
	if err != nil {
		return "", 0
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	return string(b), resp.StatusCode
}

func countPrefixLines(s, prefix string) int {
	n := 0
	for _, l := range strings.Split(s, "\n") {
		if strings.HasPrefix(strings.TrimSpace(l), prefix) {
			n++
		}
	}
	return n
}

func firstLine(s string) string {
	i := strings.IndexByte(s, '\n')
	if i < 0 {
		return strings.TrimSpace(s)
	}
	return strings.TrimSpace(s[:i])
}

func clip(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max]
}
