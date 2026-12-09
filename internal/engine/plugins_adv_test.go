package engine

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"redsquad/internal/types"
)

// refServer echoes the ?id= parameter back in the response body unencoded,
// plus a fixed page body, so reflective detectors have a real target.
func refServer(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		switch {
		case id == "" || id == "1" || strings.Contains(id, "1=1"):
			_, _ = w.Write([]byte("<html>hello</html>"))
		case strings.Contains(id, "1=2"):
			_, _ = w.Write([]byte("<html>page NOT found</html>"))
		default: // reflects the raw value (for xss marker)
			_, _ = w.Write([]byte("<html>hello " + id + "</html>"))
		}
	}))
}

func TestXSSRealDetection(t *testing.T) {
	srv := refServer(t)
	defer srv.Close()
	p := &xss{level: 6}
	res, err := p.Run(context.Background(), &types.Target{Addr: srv.URL + "?id=1", Kind: types.KindWeb}, func(types.Event) {})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if res.Severity != types.SevHigh {
		t.Fatalf("expected reflected XSS (high), got %q: %s", res.Severity, res.Detail)
	}
}

func TestRCEReflectionDetection(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		_, _ = w.Write([]byte("echo:" + id))
	}))
	defer srv.Close()
	p := &rce{level: 6}
	res, err := p.Run(context.Background(), &types.Target{Addr: srv.URL + "?id=x", Kind: types.KindWeb}, func(types.Event) {})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	t.Logf("rce result: sev=%q detail=%q", res.Severity, res.Detail)
	if res.Severity != types.SevCritical {
		t.Fatalf("expected command injection (critical), got %q", res.Severity)
	}
}

func TestRCENoHit(t *testing.T) {
	// A server that ignores the param must yield an Info finding (not nil).
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("static page"))
	}))
	defer srv.Close()
	p := &rce{level: 6}
	res, err := p.Run(context.Background(), &types.Target{Addr: srv.URL + "?id=x", Kind: types.KindWeb}, func(types.Event) {})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if res == nil {
		t.Fatal("expected an Info result, got nil")
	}
	t.Logf("rce no-hit: sev=%q detail=%q", res.Severity, res.Detail)
	if res.Severity != types.SevInfo {
		t.Fatalf("expected Info, got %q", res.Severity)
	}
}

func TestSQLiBooleanDetection(t *testing.T) {
	srv := refServer(t)
	defer srv.Close()
	p := &sqli{level: 6}
	res, err := p.Run(context.Background(), &types.Target{Addr: srv.URL + "?id=1", Kind: types.KindWeb}, func(types.Event) {})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	// boolean branch reflects different content => injectable signal expected
	if res.Severity != types.SevCritical {
		t.Fatalf("expected boolean-blind SQLi (critical), got %q: %s", res.Severity, res.Detail)
	}
}

func TestRoEDenies(t *testing.T) {
	// NoPersistence blocks L7 regardless of severity.
	blocked := &types.Target{Auth: types.Authorization{NoPersistence: true}}
	if roeDenies(blocked) == "" {
		t.Fatal("expected RoE denial when NoPersistence=true")
	}
	// Persistence allowed but max severity too low.
	low := &types.Target{Auth: types.Authorization{NoPersistence: false, MaxSeverity: types.SevHigh}}
	if roeDenies(low) == "" {
		t.Fatal("expected RoE denial when MaxSeverity below critical")
	}
	// Fully authorized lab target -> allowed.
	ok := &types.Target{Auth: types.Authorization{NoPersistence: false, MaxSeverity: types.SevCritical}}
	if roeDenies(ok) != "" {
		t.Fatalf("expected authorization, got denial %q", roeDenies(ok))
	}
}

func TestPickParam(t *testing.T) {
	u, name, err := pickParam("http://x/app?q=1&z=2")
	if err != nil || name != "q" || u == "" {
		t.Fatalf("pickParam: %q err=%v", name, err)
	}
	_, name, err = pickParam("http://x/app")
	if err != nil || name != "id" {
		t.Fatalf("pickParam appended: %q err=%v", name, err)
	}
}
