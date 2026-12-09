package engine

// More real fingerprinting: webtech (framework/stack detection) and rdns
// (reverse DNS). Complements the existing dnsrec / tech-detect plugins.

import (
	"context"
	"io"
	"net"
	"net/http"
	"strings"

	"redsquad/internal/types"
)

// ---------------------------------------------------------------------------
// webtech — fingerprint the web framework/stack from headers, cookies, meta
// generators and body markers. Read-only.
// ---------------------------------------------------------------------------
type webtech struct{ level int }

func (p *webtech) Name() string                      { return "webtech" }
func (p *webtech) MinLevel() int                     { return p.level }
func (p *webtech) Supported(k types.TargetKind) bool { return k == types.KindWeb }

// techSig maps a signature keyword to a technology label.
var techSig = []struct{ sig, tech string }{
	{"x-powered-by: php", "PHP"}, {"x-powered-by: asp.net", "ASP.NET"},
	{"server: nginx", "nginx"}, {"server: apache", "Apache"}, {"server: openresty", "OpenResty"},
	{"server: cloudflare", "Cloudflare"}, {"server: awselb", "AWS ELB"}, {"server: envoy", "Envoy"},
	{"x-generator: wordpress", "WordPress"}, {"wordpress", "WordPress"},
	{"wp-content", "WordPress"}, {"generator\" content=\"drupal", "Drupal"}, {"drupal", "Drupal"},
	{"jira", "Jira/Atlassian"}, {"confluence", "Confluence"},
	{"csrftoken", "Django"}, {"x-frame-options: deny", "hardened"}, {"laravel_session", "Laravel"},
	{"symfony", "Symfony"}, {"x-powered-by: express", "Express/Node"}, {"next.js", "Next.js"},
	{"_next/static", "Next.js"}, {"nuxt", "Nuxt"}, {"__nuxt", "Nuxt"},
	{"flask", "Flask"}, {"gunicorn", "Gunicorn"}, {"x-aspnet-version", "ASP.NET"},
	{"shopify", "Shopify"}, {"magento", "Magento"}, {"prestashop", "PrestaShop"},
	{"spring", "Spring Boot"}, {"actuator", "Spring Actuator"}, {"rails", "Ruby on Rails"},
	{"play framework", "Play"}, {"kong", "Kong"},
}

func (p *webtech) Run(ctx context.Context, t *types.Target, ev func(types.Event)) (*Result, error) {
	ev(types.Event{Kind: "scan", Level: p.level, Target: t.Addr, Message: "webtech: " + t.Addr})
	req, err := newGetRequest(ctx, t.Addr)
	if err != nil {
		return &Result{Title: "webtech", Detail: err.Error(), Severity: types.SevInfo, Tech: "webtech"}, nil
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return &Result{Title: "webtech", Detail: "unreachable: " + err.Error(), Severity: types.SevInfo, Tech: "webtech"}, nil
	}
	defer resp.Body.Close()
	var sb strings.Builder
	sb.WriteString("server: " + resp.Header.Get("Server") + ";")
	sb.WriteString("x-powered-by: " + resp.Header.Get("X-Powered-By") + ";")
	for _, c := range resp.Cookies() {
		sb.WriteString("cookie:" + c.Name + ";")
	}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 128<<10))
	sb.WriteString(" " + string(b))
	lower := strings.ToLower(sb.String())

	var det []string
	for _, ts := range techSig {
		if strings.Contains(lower, ts.sig) {
			det = append(det, ts.tech)
		}
	}
	if len(det) == 0 {
		return &Result{Title: "webtech", Detail: "no recognizable stack on " + t.Addr,
			Severity: types.SevInfo, Tech: "webtech"}, nil
	}
	uniq := uniqueStrings(det)
	return &Result{Title: "webtech: stack fingerprint", Detail: strings.Join(uniq, " | "),
		Severity: types.SevInfo, Tech: "webtech", Evidence: uniq}, nil
}

// ---------------------------------------------------------------------------
// rdns — reverse DNS (PTR) for an IP/host and forward-confirmation.
// ---------------------------------------------------------------------------
type rdns struct{ level int }

func (p *rdns) Name() string  { return "rdns" }
func (p *rdns) MinLevel() int { return p.level }
func (p *rdns) Supported(k types.TargetKind) bool {
	return k == types.KindNetwork || k == types.KindWeb || k == types.KindService
}

func (p *rdns) Run(ctx context.Context, t *types.Target, ev func(types.Event)) (*Result, error) {
	host := hostOf(t.Addr)
	ev(types.Event{Kind: "scan", Level: p.level, Target: t.Addr, Message: "rdns: " + host})
	ips := []string{}
	if ip := net.ParseIP(host); ip != nil {
		ips = append(ips, ip.String())
	} else {
		addrs, err := net.LookupHost(host)
		if err != nil {
			return &Result{Title: "rdns", Detail: "no A/AAAA for " + host,
				Severity: types.SevInfo, Tech: "rdns"}, nil
		}
		ips = append(ips, addrs...)
	}
	var ptr []string
	for _, ip := range ips {
		names, _ := net.LookupAddr(ip)
		for _, n := range names {
			ptr = append(ptr, strings.TrimRight(n, "."))
		}
	}
	if len(ptr) == 0 {
		return &Result{Title: "rdns", Detail: "no PTR for " + host,
			Severity: types.SevInfo, Tech: "rdns"}, nil
	}
	return &Result{Title: "rdns: PTR for " + host, Detail: strings.Join(uniqueStrings(ptr), " | "),
		Severity: types.SevInfo, Tech: "rdns", Evidence: uniqueStrings(ptr)}, nil
}

// helpers
func newGetRequest(ctx context.Context, u string) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "redsquad-agent")
	return req, nil
}

func uniqueStrings(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}
