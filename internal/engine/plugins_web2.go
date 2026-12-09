package engine

// More web/network arsenal: DNS records and CORS misconfiguration audit.

import (
	"context"
	"net"
	"net/http"
	"strings"

	"redsquad/internal/types"
)

// ---------------------------------------------------------------------------
// dnsrec — resolve DNS records (A/AAAA/MX/TXT/CNAME) + basic subdomain probe.
// ---------------------------------------------------------------------------
type dnsrec struct{ level int }

func (p *dnsrec) Name() string    { return "dnsrec" }
func (p *dnsrec) MinLevel() int   { return p.level }
func (p *dnsrec) Supported(k types.TargetKind) bool {
	return k == types.KindNetwork || k == types.KindWeb || k == types.KindService
}

var subWords = []string{"www", "api", "mail", "admin", "dev", "staging", "app", "cdn", "portal", "vpn", "db"}

func (p *dnsrec) Run(ctx context.Context, t *types.Target, ev func(types.Event)) (*Result, error) {
	host := hostOf(t.Addr)
	ev(types.Event{Kind: "scan", Level: p.level, Target: t.Addr, Message: "dnsrec " + host})
	var found []string
	// base host
	if a, err := net.LookupHost(host); err == nil {
		found = append(found, "A="+strings.Join(a, ","))
	}
	if mx, err := net.LookupMX(strings.TrimPrefix(host, "www.")); err == nil {
		var ms []string
		for _, m := range mx {
			ms = append(ms, m.Host)
		}
		found = append(found, "MX="+strings.Join(ms, ","))
	}
	if txt, err := net.LookupTXT(host); err == nil && len(txt) > 0 {
		found = append(found, "TXT="+strings.Join(txt, "|"))
	}
	// subdomain probe
	base := strings.TrimPrefix(host, "www.")
	for _, w := range subWords {
		if err := ctx.Err(); err != nil {
			break
		}
		if _, err := net.LookupHost(w + "." + base); err == nil {
			found = append(found, "sub:"+w+"."+base)
		}
	}
	if len(found) == 0 {
		return &Result{Title: "dnsrec", Detail: host + ": no records", Severity: types.SevInfo, Tech: "dnsrec"}, nil
	}
	return &Result{Title: "dnsrec: " + host, Detail: strings.Join(found, " | "),
		Severity: types.SevInfo, Tech: "dnsrec", Evidence: found}, nil
}

// ---------------------------------------------------------------------------
// corscheck — audit CORS policy: does ACAO reflect an arbitrary Origin?
// ---------------------------------------------------------------------------
type corscheck struct{ level int }

func (p *corscheck) Name() string    { return "corscheck" }
func (p *corscheck) MinLevel() int   { return p.level }
func (p *corscheck) Supported(k types.TargetKind) bool { return k == types.KindWeb }

const evilOrigin = "https://evil.example"

func (p *corscheck) Run(ctx context.Context, t *types.Target, ev func(types.Event)) (*Result, error) {
	ev(types.Event{Kind: "scan", Level: p.level, Target: t.Addr, Message: "corscheck " + t.Addr})
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, t.Addr, nil)
	if err != nil {
		return &Result{Title: "corscheck error", Detail: err.Error(), Severity: types.SevInfo, Tech: "corscheck"}, nil
	}
	req.Header.Set("Origin", evilOrigin)
	resp, err := httpClient.Do(req)
	if err != nil {
		return &Result{Title: "corscheck error", Detail: err.Error(), Severity: types.SevInfo, Tech: "corscheck"}, nil
	}
	defer resp.Body.Close()
	acao := resp.Header.Get("Access-Control-Allow-Origin")
	acac := resp.Header.Get("Access-Control-Allow-Credentials")
	sev := types.SevInfo
	var msg string
	switch {
	case acao == "*" && strings.EqualFold(acac, "true"):
		sev = types.SevHigh
		msg = "ACAO=* with credentials"
	case strings.Contains(acao, evilOrigin):
		sev = types.SevHigh
		msg = "ACAO reflects arbitrary Origin (origin reflection)"
	case acao != "":
		sev = types.SevMedium
		msg = "ACAO set but not reflective: " + acao
	default:
		msg = "no CORS ACAO header"
	}
	return &Result{Title: "corscheck", Detail: msg, Severity: sev, Tech: "corscheck",
		Evidence: []string{"Access-Control-Allow-Origin=" + acao, "Credentials=" + acac}}, nil
}
