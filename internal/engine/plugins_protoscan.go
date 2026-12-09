package engine

// protoscan — identify an unknown service on a TCP port by sending a battery of
// protocol greetings/probes and matching response patterns. Read-only, safe.

import (
	"bufio"
	"context"
	"io"
	"net"
	"strconv"
	"strings"
	"time"

	"redsquad/internal/types"
)

type protoscan struct{ level int }

func (p *protoscan) Name() string  { return "protoscan" }
func (p *protoscan) MinLevel() int { return p.level }
func (p *protoscan) Supported(k types.TargetKind) bool {
	return k == types.KindNetwork || k == types.KindService
}

// protoProbe = {label, send (may be empty => read-first), marker to match}.
var protoProbes = []struct{ label, send, marker string }{
	{"ssh", "", "SSH-"},    // server greets first
	{"ftp", "", "220"},     // FTP banner
	{"smtp", "", "220 "},   // SMTP greeting
	{"mysql", "", "MySQL"}, // MySQL greeting carries version string
	{"postgres", "", "E0"}, // postgres sends length-prefixed auth
	{"redis", "PING\r\n", "+PONG"},
	{"http", "GET / HTTP/1.0\r\n\r\n", "HTTP/"},
	{"ident", "\r\n", ":"},
}

func (p *protoscan) Run(ctx context.Context, t *types.Target, ev func(types.Event)) (*Result, error) {
	host := hostOf(t.Addr)
	port := 1
	if h, ps, err := net.SplitHostPort(t.Addr); err == nil && ps != "" {
		if pi, e := strconv.Atoi(ps); e == nil {
			port = pi
		}
		host = h
	}
	ev(types.Event{Kind: "scan", Level: p.level, Target: t.Addr,
		Message: "protoscan: " + host + ":" + strconv.Itoa(port)})
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	for _, pr := range protoProbes {
		if err := ctx.Err(); err != nil {
			break
		}
		conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
		if err != nil {
			continue
		}
		_ = conn.SetDeadline(time.Now().Add(1500 * time.Millisecond))
		if pr.send != "" {
			_, _ = io.WriteString(conn, pr.send)
		}
		rd := bufio.NewReader(conn)
		buf := make([]byte, 512)
		n, _ := rd.Read(buf)
		_ = conn.Close()
		if n == 0 {
			continue
		}
		resp := string(buf[:n])
		if strings.Contains(strings.ToUpper(resp), strings.ToUpper(pr.marker)) {
			return &Result{Title: "protoscan: " + pr.label, Detail: host + ":" + strconv.Itoa(port) +
				" responds as " + pr.label + " (sample: " + clip(resp, 48) + ")",
				Severity: types.SevInfo, Tech: "protoscan", Evidence: []string{pr.label, resp}}, nil
		}
	}
	return &Result{Title: "protoscan", Detail: host + ":" + strconv.Itoa(port) + " not matched by known probes",
		Severity: types.SevInfo, Tech: "protoscan"}, nil
}
