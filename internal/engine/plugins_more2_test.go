package engine

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"redsquad/internal/types"
)

func TestWebFormsLoginSurface(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<html>
			<form action="/login" method="post">
			  <input name="username"><input name="password" type="password">
			</form>
			<form action="/search"><input name="q"></form>
		</html>`))
	}))
	defer srv.Close()
	res, err := (&webforms{level: 2}).Run(context.Background(),
		&types.Target{Addr: srv.URL, Kind: types.KindWeb}, func(types.Event) {})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if res == nil {
		t.Fatal("nil result")
	}
	if !strings.Contains(res.Detail, "form->/login") || !strings.Contains(res.Detail, "input:username") {
		t.Fatalf("webforms missed login form: %s", res.Detail)
	}
	if !strings.Contains(res.Detail, "password") {
		t.Fatalf("webforms should flag password form: %s", res.Detail)
	}
}
