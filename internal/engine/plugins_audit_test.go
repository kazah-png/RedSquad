package engine

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"redsquad/internal/types"
)

func testTargetOwner() types.Target {
	return types.Target{
		Addr: "http://x", Kind: types.KindWeb,
		Auth: types.Authorization{Owner: "sam", Scope: []string{"http://x"},
			End: time.Now().Add(time.Hour), MaxSeverity: types.SevCritical},
	}
}

func TestSelfCheckValid(t *testing.T) {
	tgt := testTargetOwner()
	res, err := (&selfcheck{level: 1}).Run(context.Background(), &tgt, func(types.Event) {})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if res == nil || !strings.Contains(res.Detail, "owner=sam") {
		t.Fatalf("selfcheck mismatch: %v", res)
	}
}

func TestSelfCheckInvalidROE(t *testing.T) {
	tgt := types.Target{Addr: "http://x", Kind: types.KindWeb}
	res, err := (&selfcheck{level: 1}).Run(context.Background(), &tgt, func(types.Event) {})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if res == nil || res.Severity != types.SevLow {
		t.Fatalf("expected low (rogue RoE), got %v", res)
	}
}

func TestChainCorrelatesSignals(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.git/HEAD":
			_, _ = w.Write([]byte("ref: refs/heads/master\n"))
		case "/.env":
			_, _ = w.Write([]byte("DB_PASS=x\n"))
		case "/admin":
			_, _ = w.Write([]byte("admin"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	res, err := (&chain{level: 6}).Run(context.Background(),
		&types.Target{Addr: srv.URL, Kind: types.KindWeb}, func(types.Event) {})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if res == nil || res.Severity != types.SevMedium {
		t.Fatalf("expected medium chain (3 signals), got %v", res)
	}
	if !strings.Contains(res.Detail, "git-meta") || !strings.Contains(res.Detail, "dotenv") {
		t.Fatalf("chain detail missing signals: %s", res.Detail)
	}
}
