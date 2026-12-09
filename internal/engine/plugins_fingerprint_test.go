package engine

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"redsquad/internal/types"
)

func TestWebTechDetectsPHP(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Powered-By", "PHP/8.1")
		w.Header().Set("Server", "nginx")
		_, _ = w.Write([]byte("<html>wp-content/plugins/x</html>"))
	}))
	defer srv.Close()
	res, err := (&webtech{level: 2}).Run(context.Background(),
		&types.Target{Addr: srv.URL, Kind: types.KindWeb}, func(types.Event) {})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if res == nil || !strings.Contains(res.Detail, "PHP") {
		t.Fatalf("expected PHP fingerprint, got %v", res)
	}
	if !strings.Contains(res.Detail, "WordPress") {
		t.Fatalf("expected WordPress detection, got %v", res)
	}
}

func TestWebTechNoMatch(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "custom-server")
		_, _ = w.Write([]byte("hello generic"))
	}))
	defer srv.Close()
	res, err := (&webtech{level: 2}).Run(context.Background(),
		&types.Target{Addr: srv.URL, Kind: types.KindWeb}, func(types.Event) {})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if res == nil || strings.Contains(res.Detail, "|") {
		t.Fatalf("expected no/few stack matches, got %v", res)
	}
}
