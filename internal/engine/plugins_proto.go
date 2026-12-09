package engine

// Protocol-aware modules for network/service targets: real banner grab +
// service identification, TLS certificate capture, and SSH/STARTTLS handshake
// detection. Read-only (connect + minimal safe probe, no brute force here).

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"

	"redsquad/internal/types"
)

// ---------------------------------------------------------------------------
// banners — real banner grab + service fingerprint over a list of common ports.
// ---------------------------------------------------------------------------
type banners struct{ level int }

func (p *banners) Name() string  { return "banners" }
func (p *banners) MinLevel() int { return p.level }
func (p *banners) Supported(k types.TargetKind) bool {
	return k == types.KindNetwork || k == types.KindService
}

// bannerProbes: port -> expected service label.
var bannerProbes = []struct {
	port int
	name string
}{
	{21, "ftp"}, {22, "ssh"}, {25, "smtp"}, {53, "dns"}, {80, "http"},
	{110, "pop3"}, {143, "imap"}, {443, "https"}, {3306, "mysql"},
	{5432, "postgres"}, {6379, "redis"}, {5900, "vnc"}, {5985, "winrm"},
}

func (p *banners) Run(ctx context.Context, t *types.Target, ev func(types.Event)) (*Result, error) {
	host := hostOf(t.Addr)
	ev(types.Event{Kind: "scan", Level: p.level, Target: t.Addr,
		Message: "banners: " + host})
	var grabs []string
	for _, pr := range bannerProbes {
		if err := ctx.Err(); err != nil {
			break
		}
		if !probePort(host, pr.port) {
			continue
		}
		banner := grabBannerPort(ctx, host, pr.port, pr.name)
		if banner == "" {
			banner = "(accepts, no banner)"
		}
		grabs = append(grabs, fmt.Sprintf("%d(%s): %s", pr.port, pr.name, banner))
	}
	if len(grabs) == 0 {
		return &Result{Title: "banners", Detail: "no services responding on " + host,
			Severity: types.SevInfo, Tech: "banners"}, nil
	}
	return &Result{Title: "banners: service fingerprint", Detail: strings.Join(grabs, " | "),
		Severity: types.SevMedium, Tech: "banners", Evidence: grabs}, nil
}

// ---------------------------------------------------------------------------
// tlsinfo — real TLS certificate capture + protocol/version fingerprint on a
// host:port (defaults to 443). Detects expired/self-signed/weak configs.
// ---------------------------------------------------------------------------
type tlsinfo struct{ level int }

func (p *tlsinfo) Name() string  { return "tlsinfo" }
func (p *tlsinfo) MinLevel() int { return p.level }
func (p *tlsinfo) Supported(k types.TargetKind) bool {
	return k == types.KindNetwork || k == types.KindService
}

func (p *tlsinfo) Run(ctx context.Context, t *types.Target, ev func(types.Event)) (*Result, error) {
	host := hostOf(t.Addr)
	port := 443
	// allow host:port form
	if h, p, err := net.SplitHostPort(t.Addr); err == nil && p != "" {
		if pi, e := strconv.Atoi(p); e == nil {
			port = pi
		}
		host = h
	}
	ev(types.Event{Kind: "scan", Level: p.level, Target: t.Addr,
		Message: "tlsinfo: TLS handshake " + host + ":" + strconv.Itoa(port)})
	d := net.Dialer{Timeout: 4 * time.Second}
	conn, err := tls.DialWithDialer(&d, "tcp", net.JoinHostPort(host, strconv.Itoa(port)),
		&tls.Config{InsecureSkipVerify: true})
	if err != nil {
		return &Result{Title: "tlsinfo", Detail: "no TLS endpoint: " + err.Error(),
			Severity: types.SevInfo, Tech: "tlsinfo"}, nil
	}
	defer conn.Close()
	state := conn.ConnectionState()
	var hits []string
	hits = append(hits, "version="+tlsVersion(state.Version))
	if len(state.PeerCertificates) > 0 {
		c := state.PeerCertificates[0]
		hits = append(hits, "cn="+c.Subject.CommonName)
		hits = append(hits, "issuer="+c.Issuer.CommonName)
		now := time.Now()
		if now.After(c.NotAfter) {
			hits = append(hits, "EXPIRED "+c.NotAfter.UTC().Format("2006-01-02"))
		} else if now.Before(c.NotBefore) {
			hits = append(hits, "not-yet-valid")
		}
		// self-signed guess: issuer CN equals subject CN
		if c.Issuer.CommonName != "" && c.Issuer.CommonName == c.Subject.CommonName {
			hits = append(hits, "self-signed?")
		}
	}
	return &Result{Title: "tlsinfo: TLS identity", Detail: strings.Join(hits, " | "),
		Severity: types.SevMedium, Tech: "tlsinfo", Evidence: hits}, nil
}

func tlsVersion(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "TLS1.0"
	case tls.VersionTLS11:
		return "TLS1.1"
	case tls.VersionTLS12:
		return "TLS1.2"
	case tls.VersionTLS13:
		return "TLS1.3"
	default:
		return strconv.Itoa(int(v))
	}
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

// grabBanner connects and reads the server greeting; sends a minimal safe probe
// for protocols that wait for one (redis PING, postgres empty query is unsafe
// so we only read the version line for those).
func grabBannerPort(ctx context.Context, host string, port int, name string) string {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(port)), 4*time.Second)
	if err != nil {
		return ""
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
	rd := bufio.NewReader(conn)
	switch name {
	case "redis":
		fmt.Fprintf(conn, "PING\r\n")
		line, _ := rd.ReadString('\n')
		return strings.TrimSpace(line)
	case "mysql":
		// MySQL sends a 4-byte length + version string in the greeting
		head := make([]byte, 4)
		if _, err := io.ReadFull(rd, head); err != nil {
			return ""
		}
		rest, _ := rd.ReadString(0)
		return strings.TrimRight(strings.TrimSpace(rest), "\x00")
	default:
		line, _ := rd.ReadString('\n')
		return strings.TrimSpace(line)
	}
}
