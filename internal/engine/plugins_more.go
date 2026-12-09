package engine

// Extra web arsenal: cookie flags + HTTP method audit.

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"redsquad/internal/types"
)

// ---------------------------------------------------------------------------
// cookiecheck — audit Set-Cookie flags (Secure / HttpOnly / SameSite).
// ---------------------------------------------------------------------------
type cookiecheck struct{ level int }

func (p *cookiecheck) Name() string    { return "cookiecheck" }
func (p *cookiecheck) MinLevel() int   { return p.level }
func (p *cookiecheck) Supported(k types.TargetKind) bool { return k == types.KindWeb }

func (p *cookiecheck) Run(ctx context.Context, t *types.Target, ev func(types.Event)) (*Result, error) {
	ev(types.Event{Kind: "scan", Level: p.level, Target: t.Addr, Message: "cookiecheck " + t.Addr})
	_, h, err := getStatus(ctx, t.Addr)
	if err != nil {
		return &Result{Title: "cookiecheck error", Detail: err.Error(), Severity: types.SevInfo, Tech: "cookiecheck"}, nil
	}
	cookies := h["set-cookie"]
	if len(cookies) == 0 {
		return &Result{Title: "cookiecheck", Detail: "no cookies set", Severity: types.SevInfo, Tech: "cookiecheck"}, nil
	}
	var weak []string
	for _, c := range cookies {
		name := strings.Split(c, "=")[0]
		cl := strings.ToLower(c)
		if !strings.Contains(cl, "secure") {
			weak = append(weak, name+" without Secure")
		}
		if !strings.Contains(cl, "httponly") {
			weak = append(weak, name+" without HttpOnly")
		}
		if !strings.Contains(cl, "samesite") {
			weak = append(weak, name+" without SameSite")
		}
	}
	if len(weak) == 0 {
		return &Result{Title: "cookiecheck", Detail: "cookies have flags", Severity: types.SevInfo, Tech: "cookiecheck"}, nil
	}
	return &Result{Title: "cookiecheck: weak cookie flags", Detail: strings.Join(weak, "; "),
		Severity: types.SevMedium, Tech: "cookiecheck", Evidence: weak}, nil
}

// ---------------------------------------------------------------------------
// methodcheck — audit allowed HTTP methods (TRACE/PUT/DELETE risk).
// ---------------------------------------------------------------------------
type methodcheck struct{ level int }

func (p *methodcheck) Name() string    { return "methodcheck" }
func (p *methodcheck) MinLevel() int   { return p.level }
func (p *methodcheck) Supported(k types.TargetKind) bool { return k == types.KindWeb }

func (p *methodcheck) Run(ctx context.Context, t *types.Target, ev func(types.Event)) (*Result, error) {
	ev(types.Event{Kind: "scan", Level: p.level, Target: t.Addr, Message: "methodcheck " + t.Addr})
	methods := []string{httpMethodOptions, httpMethodTrace, httpMethodPut, httpMethodDelete, httpMethodPatch}
	var allowed []string
	for _, m := range methods {
		code, _, err := doMethod(ctx, t.Addr, m)
		if err != nil {
			continue
		}
		if code < 400 && code != 405 && code != 501 {
			allowed = append(allowed, fmt.Sprintf("%s(%d)", m, code))
		}
	}
	if len(allowed) == 0 {
		return &Result{Title: "methodcheck", Detail: "no risky methods allowed", Severity: types.SevInfo, Tech: "methodcheck"}, nil
	}
	sev := types.SevLow
	for _, a := range allowed {
		if strings.HasPrefix(a, "TRACE(") || strings.HasPrefix(a, "PUT(") || strings.HasPrefix(a, "DELETE(") {
			sev = types.SevHigh
		}
	}
	return &Result{Title: "methodcheck: methods allowed", Detail: strings.Join(allowed, ", "),
		Severity: sev, Tech: "methodcheck", Evidence: allowed}, nil
}

const (
	httpMethodOptions = "OPTIONS"
	httpMethodTrace   = "TRACE"
	httpMethodPut     = "PUT"
	httpMethodDelete  = "DELETE"
	httpMethodPatch   = "PATCH"
)

func doMethod(ctx context.Context, u, method string) (int, map[string][]string, error) {
	req, err := http.NewRequest(method, u, nil)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("User-Agent", "redsquad-agent")
	resp, err := httpClient.Do(req)
	if err != nil {
		return 0, nil, err
	}
	h := map[string][]string{}
	for k, v := range resp.Header {
		h[strings.ToLower(k)] = v
	}
	c := resp.StatusCode
	resp.Body.Close()
	return c, h, nil
}
