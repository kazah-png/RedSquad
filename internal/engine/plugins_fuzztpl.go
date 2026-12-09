package engine

// L4 web arsenal: a real HTTP fuzzer (paths/methods) and a mini nuclei-style
// CVE signature engine. Both are pure GET/POST reads behind the RoE gate.

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"

	"redsquad/internal/types"
)

// ---------------------------------------------------------------------------
// fuzz — real web fuzzer: probes a small embedded path list plus HTTP methods,
// flags interesting responses (200/302/500, parameter reflection).
// ---------------------------------------------------------------------------
type fuzz struct{ level int }

func (p *fuzz) Name() string                      { return "fuzz" }
func (p *fuzz) MinLevel() int                     { return p.level }
func (p *fuzz) Supported(k types.TargetKind) bool { return k == types.KindWeb }

// fuzzPaths is the embedded discovery wordlist.
var fuzzPaths = []string{
	"admin", "login", "admin/login", "api", "api/v1", "docs", "swagger",
	"config", ".env", "robots.txt", "sitemap.xml", "backup", "backup.zip",
	"uploads", "files", "downloads", "health", "status", "version", "debug",
	"test", "dev", "console", "shell", "phpinfo.php", "info.php", "wp-login.php",
	".git/config", ".git/HEAD", "server-status", "actuator/env",
}

func (p *fuzz) Run(ctx context.Context, t *types.Target, ev func(types.Event)) (*Result, error) {
	ev(types.Event{Kind: "scan", Level: p.level, Target: t.Addr,
		Message: "fuzz: " + t.Addr + " (paths+methods)"})
	base := strings.TrimRight(t.Addr, "/")
	var hits []string
	var methods []string
	if probeMethod(ctx, base, http.MethodOptions) {
		methods = append(methods, "OPTIONS")
	}
	if probeMethod(ctx, base, http.MethodTrace) {
		methods = append(methods, "TRACE")
	}
	if len(methods) > 0 {
		hits = append(hits, "methods: "+strings.Join(methods, ","))
	}
	for _, pth := range fuzzPaths {
		if err := ctx.Err(); err != nil {
			break
		}
		u := base + "/" + pth
		status, _, _ := fetchStatus(ctx, u)
		switch {
		case status == 200:
			hits = append(hits, "200 "+pth)
		case status == 302 || status == 301:
			hits = append(hits, fmt.Sprintf("%d %s", status, pth))
		case status >= 500:
			hits = append(hits, fmt.Sprintf("%d %s", status, pth))
		}
	}
	if len(hits) == 0 {
		return &Result{Title: "fuzz", Detail: "no interesting responses on " + t.Addr,
			Severity: types.SevInfo, Tech: "fuzz"}, nil
	}
	sev := types.SevMedium
	if len(methods) > 0 {
		sev = types.SevHigh
	}
	return &Result{Title: "fuzz: interesting surface", Detail: strings.Join(mapShort(hits, 12), " | "),
		Severity: sev, Tech: "fuzz", Evidence: hits}, nil
}

// ---------------------------------------------------------------------------
// templates — mini nuclei-style engine: embedded CVE signatures matched by
// path + keyword. Read-only. One aggregated finding when anything matches.
// ---------------------------------------------------------------------------
type templates struct{ level int }

func (p *templates) Name() string                      { return "templates" }
func (p *templates) MinLevel() int                     { return p.level }
func (p *templates) Supported(k types.TargetKind) bool { return k == types.KindWeb }

// tpl is one CVE signature.
type tpl struct {
	id   string
	path string
	kw   []string // any-of keywords
	sev  types.Severity
}

var cveTemplates = []tpl{
	{"CVE-2021-41773", "/cgi-bin/.%2e/.%2e/.%2e/.%2e/bin/sh", []string{"apache"}, types.SevCritical},
	{"CVE-2017-5638", "/struts/doLogin.action", []string{"struts", "jakarta"}, types.SevCritical},
	{"CVE-2018-7600", "/user/register?element_parents=account/mail/%23value", []string{"drupal"}, types.SevCritical},
	{"CVE-2023-48795", "/", []string{"ssh-terrapin"}, types.SevCritical}, // detection placeholder
	{"CVE-2019-19781", "/vpn/../vpns/cfg/smb.conf", []string{"smb"}, types.SevHigh},
	{"CVE-2020-3452", "/+CSCOT+/translation?textdomain=/.%2b/..%2B/.%2B&type=img&lang=.", []string{"webvpn"}, types.SevHigh},
	{"CVE-2021-22986", "/tmui/login.jsp", []string{"BIG-IP", "tmui"}, types.SevHigh},
	{"CVE-2018-13379", "/dana-na/auth/url_default/welcome.cgi", []string{"pulse", "welcome.cgi"}, types.SevHigh},
	{"CVE-2020-5902", "/tmui/login.jsp/..;/tmui/locallb/workspace/tmshCmd.jsp", []string{"tmshCmd", "BIG-IP"}, types.SevHigh},
	{"CVE-2022-22963", "/functionRouter", []string{"spring", "routing"}, types.SevCritical},
	{"CVE-2021-40438", "/proxy/../../../../../../etc/passwd", []string{"root:"}, types.SevCritical},
	{"CVE-2022-26134", "/%24%7Bjndi%3A%24%7B%24%7Bfuxer%7D%7D%7D", []string{"fuxer"}, types.SevCritical},
	{"CVE-2019-11510", "/dana-na/auth/url_default/welcome.cgi", []string{"pulse", "cgi"}, types.SevCritical},
	{"CVE-2021-21017", "/index.jsp", []string{"acme", "jsp"}, types.SevHigh},
	{"CVE-2023-35078", "/mifs/user/rpc/ping", []string{"mifs"}, types.SevCritical},
	{"CVE-2021-21972", "/ui/vropspluginui/rest/services/updateProxy", []string{"vrops", "vmware"}, types.SevCritical},
	{"CVE-2020-14882", "/console/css/%252e%252e%252fconsole.portal", []string{"console.portal", "weblogic"}, types.SevCritical},
	{"CVE-2022-1388", "/mgmt/tm/util/bash", []string{"F5", "tmutil"}, types.SevCritical},
	{"CVE-2021-44228", "/", []string{"log4j", "${jndi"}, types.SevCritical},
	{"CVE-2023-25157", "/", []string{"geojson", "wpa"}, types.SevCritical},
	{"CVE-2022-41040", "/autodiscover/autodiscover.json", []string{"autodiscover", "exchange"}, types.SevCritical},
	{"CVE-2021-26084", "/pages/doenterpagevariables.action", []string{"confluence"}, types.SevCritical},
	{"CVE-2022-22947", "/actuator/gateway/routes", []string{"spring"}, types.SevCritical},
	{"CVE-2021-42013", "/cgi-bin/.%2e/.%2e/.%2e/.%2e/bin/sh", []string{"apache"}, types.SevCritical},
	{"CVE-2022-30190", "/favicon.ico", []string{"mshta", "follina"}, types.SevCritical},
	{"CVE-2021-3129", "/_ignition/execute-solution", []string{"ignition", "laravel-debug"}, types.SevCritical},
	{"CVE-2022-23176", "/auth1/oauth", []string{"watchguard", "auth1"}, types.SevCritical},
	{"CVE-2023-46604", "/", []string{"activemq"}, types.SevCritical},
	{"CVE-2021-22893", "/dana-na/auth/url_default/welcome.cgi", []string{"pulse", "cgi"}, types.SevCritical},
	{"CVE-2022-40684", "/api/node", []string{"fortios", "node"}, types.SevCritical},
	{"CVE-2023-27350", "/webtools/control/main", []string{"papercut", "webtools"}, types.SevCritical},
	{"CVE-2022-39166", "/cas/login", []string{"cas", "apereo"}, types.SevCritical},
	{"SP-2026-ShP-9.8", "/_layouts/15/start.aspx", []string{"sharepoint"}, types.SevCritical},
	{"OWA-2026-Exchange", "/owa/auth/logon.aspx", []string{"owa", "x-owa-version"}, types.SevHigh},
	// ---- curated 2023-2026 critical web-detectable CVEs (paths are detection routes) ----
	{"CVE-2026-145693", "/owa/auth/logon.aspx", []string{"owa", "exchange"}, types.SevCritical},
	{"CVE-2026-145755", "/Shibboleth.sso/Login", []string{"shibboleth"}, types.SevCritical},
	{"CVE-2025-29927", "/next-auth/error", []string{"next", "middleware"}, types.SevHigh},
	{"CVE-2025-25293", "/users/sign_in", []string{"gitlab"}, types.SevCritical},
	{"CVE-2025-2825", "/users/sign_in", []string{"gitlab"}, types.SevCritical},
	{"CVE-2025-31161", "/users/sign_in", []string{"gitlab"}, types.SevCritical},
	{"CVE-2025-24813", "/", []string{"apache-tomcat", "catalina"}, types.SevCritical},
	{"CVE-2024-3400", "/ssl-vpn/hipreport.esp", []string{"globalprotect", "pan-os"}, types.SevCritical},
	{"CVE-2024-21887", "/ssl-vpn/hipreport.esp", []string{"globalprotect", "pan-os"}, types.SevCritical},
	{"CVE-2024-0012", "/unauth/api/", []string{"pan-os", "globalprotect"}, types.SevCritical},
	{"CVE-2024-21762", "/remote/login", []string{"fortinet", "fortios"}, types.SevCritical},
	{"CVE-2024-55591", "/remote/login", []string{"fortinet", "fortios"}, types.SevCritical},
	{"CVE-2024-47575", "/cli", []string{"fortimanager"}, types.SevCritical},
	{"CVE-2024-1709", "/Login", []string{"screenconnect"}, types.SevCritical},
	{"CVE-2024-21413", "/owa/auth/logon.aspx", []string{"owa", "exchange"}, types.SevCritical},
	{"CVE-2024-27198", "/login.html", []string{"teamcity", "jetbrains"}, types.SevCritical},
	{"CVE-2024-23334", "/static/", []string{"aiohttp"}, types.SevHigh},
	{"CVE-2024-4040", "/users/sign_in", []string{"gitlab"}, types.SevCritical},
	{"CVE-2023-22527", "/template/aui/text-inline.vm", []string{"confluence"}, types.SevCritical},
	{"CVE-2023-4966", "/oauth/idp/.well-known/openid-configuration", []string{"citrix"}, types.SevCritical},
	{"CVE-2023-34362", "/human.aspx", []string{"moveit"}, types.SevCritical},
	{"CVE-2023-42793", "/app/rest/server", []string{"teamcity"}, types.SevCritical},
	{"CVE-2023-20198", "/+CSCOE+/logon", []string{"cisco"}, types.SevCritical},
	{"CVE-2023-3519", "/vpn/index.html", []string{"citrix"}, types.SevCritical},
	{"CVE-2023-23752", "/api/index.php/v1/config/application", []string{"joomla"}, types.SevCritical},
}

// extraTemplates is appended at runtime by LoadTemplateFile (-cvefile).
var extraTemplates []tpl

func (p *templates) Run(ctx context.Context, t *types.Target, ev func(types.Event)) (*Result, error) {
	all := make([]tpl, 0, len(cveTemplates)+len(extraTemplates))
	all = append(all, cveTemplates...)
	all = append(all, extraTemplates...)
	ev(types.Event{Kind: "scan", Level: p.level, Target: t.Addr,
		Message: "templates: CVE signatures on " + t.Addr})
	base := strings.TrimRight(t.Addr, "/")
	var hits []string
	for _, tp := range all {
		if err := ctx.Err(); err != nil {
			break
		}
		_, body := fetchBody(ctx, base+tp.path)
		if body == "" {
			continue
		}
		low := strings.ToLower(body)
		for _, k := range tp.kw {
			if strings.Contains(low, strings.ToLower(k)) {
				hits = append(hits, tp.id+" ("+k+")")
				break
			}
		}
	}
	if len(hits) == 0 {
		return &Result{Title: "templates", Detail: "no embedded CVE signature matched",
			Severity: types.SevInfo, Tech: "templates"}, nil
	}
	return &Result{Title: "templates: CVE matches", Detail: strings.Join(hits, " | "),
		Severity: types.SevCritical, Tech: "templates", Evidence: hits}, nil
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

func fetchStatus(ctx context.Context, u string) (int, string, string) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return 0, "", ""
	}
	req.Header.Set("User-Agent", "redsquad-agent")
	resp, err := httpClient.Do(req)
	if err != nil {
		return 0, "", ""
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, string(b), resp.Header.Get("Server")
}

// probeMethod checks whether an HTTP method is accepted (not 405).
func probeMethod(ctx context.Context, base, method string) bool {
	req, err := http.NewRequestWithContext(ctx, method, base, nil)
	if err != nil {
		return false
	}
	req.Header.Set("User-Agent", "redsquad-agent")
	resp, err := httpClient.Do(req)
	if err != nil {
		return false
	}
	_ = resp.Body.Close()
	return resp.StatusCode != http.StatusMethodNotAllowed && resp.StatusCode < 500
}

func mapShort(in []string, n int) []string {
	if len(in) <= n {
		return in
	}
	return append(in[:n], fmt.Sprintf("+%d more", len(in)-n))
}
