package engine

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"redsquad/internal/types"
)

// fuzzTarget serves /admin 200 (and reflects nothing) so the path fuzzer finds it.
func fuzzTarget(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/admin" {
			_, _ = w.Write([]byte("admin panel"))
			return
		}
		http.NotFound(w, r)
	}))
}

func TestFuzzFindsHiddenPath(t *testing.T) {
	srv := fuzzTarget(t)
	defer srv.Close()
	p := &fuzz{level: 4}
	res, err := p.Run(context.Background(), &types.Target{Addr: srv.URL, Kind: types.KindWeb}, func(types.Event) {})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if res == nil || !strings.Contains(res.Detail, "admin") {
		t.Fatalf("expected fuzz to find admin path, got: %v", res)
	}
}

// tplTarget returns "Apache …" for any path containing cgi-bin, matching the
// first embedded CVE template signature.
func tplTarget(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "cgi-bin") {
			_, _ = w.Write([]byte("Apache HTTP Server 2.4.49"))
			return
		}
		http.NotFound(w, r)
	}))
}

func TestTemplatesCVEMatch(t *testing.T) {
	srv := tplTarget(t)
	defer srv.Close()
	p := &templates{level: 4}
	res, err := p.Run(context.Background(), &types.Target{Addr: srv.URL, Kind: types.KindWeb}, func(types.Event) {})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if res == nil || res.Severity != types.SevCritical {
		t.Fatalf("expected critical CVE match, got %v", res)
	}
	if !strings.Contains(res.Detail, "2021-41773") {
		t.Fatalf("expected CVE-2021-41773 flagged, got: %s", res.Detail)
	}
}
