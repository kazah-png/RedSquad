package engine

// Web scanning arsenal (real HTTP). Runs under RoE like the rest.

import (
	"context"
	"crypto/tls"
	"fmt"
	"net/http"
	"strings"
	"time"

	"redsquad/internal/types"
)

var httpClient = &http.Client{
	Timeout:   6 * time.Second,
	Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}},
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

func getStatus(ctx context.Context, u string) (int, map[string][]string, error) {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	req.Header.Set("User-Agent", "redsquad-agent")
	resp, err := httpClient.Do(req)
	if err != nil {
		return 0, nil, err
	}
	h := map[string][]string{}
	for k, v := range resp.Header {
		h[strings.ToLower(k)] = v
	}
	code := resp.StatusCode
	resp.Body.Close()
	return code, h, nil
}

// ---------------------------------------------------------------------------
// dirb — real directory/path enumeration, returns reachable 2xx/3xx paths.
// ---------------------------------------------------------------------------
type dirb struct{ level int }

func (p *dirb) Name() string    { return "dirb" }
func (p *dirb) MinLevel() int   { return p.level }
func (p *dirb) Supported(k types.TargetKind) bool { return k == types.KindWeb }

var wordlist = []string{
	"favicon.ico", "robots.txt", "sitemap.xml", ".well-known/", "admin/", "login",
	".env", "config", "backup/", ".git/", "swagger/", "api/", "health", "status",
	"debug", "console", ".htaccess", "phpinfo.php", "wp-login.php", "actuator/",
	"server-status", "old/", "test/", "dev/",
}

func (p *dirb) Run(ctx context.Context, t *types.Target, ev func(types.Event)) (*Result, error) {
	base := strings.TrimRight(t.Addr, "/")
	ev(types.Event{Kind: "scan", Level: p.level, Target: base, Message: "dirb enumerate"})
	var found []string
	for _, w := range wordlist {
		if err := ctx.Err(); err != nil {
			break
		}
		code, _, err := getStatus(ctx, base+"/"+w)
		if err != nil {
			continue
		}
		if code >= 200 && code < 400 {
			found = append(found, fmt.Sprintf("%s (%d)", w, code))
		}
		time.Sleep(20 * time.Millisecond)
	}
	if len(found) == 0 {
		return &Result{Title: "dirb", Detail: "no accessible paths", Severity: types.SevInfo, Tech: "dirb"}, nil
	}
	return &Result{Title: "dirb: exposed paths", Detail: strings.Join(found, ", "),
		Severity: types.SevLow, Tech: "dirb", Evidence: found}, nil
}

// ---------------------------------------------------------------------------
// secheaders — real check of security headers / cookie flags.
// ---------------------------------------------------------------------------
type secheaders struct{ level int }

func (p *secheaders) Name() string    { return "secheaders" }
func (p *secheaders) MinLevel() int   { return p.level }
func (p *secheaders) Supported(k types.TargetKind) bool { return k == types.KindWeb }

var wantedHeaders = []string{
	"strict-transport-security", "content-security-policy", "x-frame-options",
	"x-content-type-options", "referrer-policy", "permissions-policy", "x-xss-protection",
	"cache-control",
}

func (p *secheaders) Run(ctx context.Context, t *types.Target, ev func(types.Event)) (*Result, error) {
	ev(types.Event{Kind: "scan", Level: p.level, Target: t.Addr, Message: "secheaders " + t.Addr})
	_, h, err := getStatus(ctx, t.Addr)
	if err != nil {
		return &Result{Title: "secheaders error", Detail: err.Error(), Severity: types.SevInfo, Tech: "secheaders"}, nil
	}
	var missing []string
	for _, hh := range wantedHeaders {
		if _, ok := h[hh]; !ok {
			missing = append(missing, hh)
		}
	}
	sev := types.SevLow
	if len(missing) >= 4 {
		sev = types.SevMedium
	}
	return &Result{Title: "secheaders", Detail: "missing: " + strings.Join(missing, ", "),
		Severity: sev, Tech: "secheaders", Evidence: missing}, nil
}

// ---------------------------------------------------------------------------
// cvepath — CVE-driven endpoint signatures (matches known risky paths).
// ---------------------------------------------------------------------------
type cvepath struct{ level int }

func (p *cvepath) Name() string    { return "cvepath" }
func (p *cvepath) MinLevel() int   { return p.level }
func (p *cvepath) Supported(k types.TargetKind) bool { return k == types.KindWeb }

// signature: path -> (advisory, severity)
var cvePathSigs = []struct{ path, adv string; sev types.Severity }{
	{"/actuator/heapdump", "Spring Actuator exposure (information leak)", types.SevHigh},
	{"/actuator/env", "Spring Actuator env exposure (may leak secrets)", types.SevHigh},
	{"/console", "H2/servlet console exposure (CVE-class RCE surface)", types.SevHigh},
	{"/swagger-ui/index.html", "Swagger UI exposed (API surface recon)", types.SevLow},
	{"/phpinfo.php", "phpinfo exposure (information leak)", types.SevMedium},
	{"/.env", "dotenv leaked (possible secrets)", types.SevHigh},
	{"/.git/HEAD", "git metadata exposed (source leak)", types.SevHigh},
	{"/wp-login.php", "WordPress login exposed (brute surface)", types.SevLow},
	{"/solr/admin/", "Apache Solr admin exposure", types.SevHigh},
	{"/server-status", "Apache status page (recon)", types.SevLow},
}

func (p *cvepath) Run(ctx context.Context, t *types.Target, ev func(types.Event)) (*Result, error) {
	base := strings.TrimRight(t.Addr, "/")
	ev(types.Event{Kind: "scan", Level: p.level, Target: base, Message: "cvepath signatures"})
	var hits []string
	sev := types.SevInfo
	for _, s := range cvePathSigs {
		if err := ctx.Err(); err != nil {
			break
		}
		code, _, err := getStatus(ctx, base+s.path)
		if err != nil {
			continue
		}
		if code >= 200 && code < 400 {
			hits = append(hits, s.path+" -> "+s.adv)
			if s.sev.Rank() > sev.Rank() {
				sev = s.sev
			}
		}
		time.Sleep(15 * time.Millisecond)
	}
	if len(hits) == 0 {
		return &Result{Title: "cvepath", Detail: "no known risky endpoints hit", Severity: types.SevInfo, Tech: "cvepath"}, nil
	}
	return &Result{Title: "cvepath: risky endpoints", Detail: strings.Join(hits, " | "),
		Severity: sev, Tech: "cvepath", Evidence: hits}, nil
}
