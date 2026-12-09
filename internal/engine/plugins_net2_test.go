package engine

import (
	"bufio"
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"redsquad/internal/types"
)

func TestWebMetaRobots(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/robots.txt":
			_, _ = w.Write([]byte("User-agent: *\nDisallow: /admin\nDisallow: /config\n"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	res, err := (&webmeta{level: 3}).Run(context.Background(),
		&types.Target{Addr: srv.URL, Kind: types.KindWeb}, func(types.Event) {})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if res == nil || !strings.Contains(res.Detail, "robots.txt") || !strings.Contains(res.Detail, "2 Disallow") {
		t.Fatalf("webmeta mismatch: %v", res)
	}
}

// smtpServer emits a 220 greeting then one EHLO block then closes.
func smtpServer(t *testing.T) (string, int) {
	t.Helper()
	ln := mustListener(t)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = c.Write([]byte("220 mail.example ESMTP\r\n"))
			rd := bufio.NewReader(c)
			_, _ = rd.ReadString('\n')
			_, _ = c.Write([]byte("250-mail.example\r\n250-STARTTLS\r\n250 OK\r\n"))
			_ = c.Close()
		}
	}()
	return "127.0.0.1", listenPort(t, ln)
}

func TestSMTPChk(t *testing.T) {
	host, port := smtpServer(t)
	res, err := (&smtpchk{level: 3}).Run(context.Background(),
		&types.Target{Addr: host + ":" + strconv.Itoa(port), Kind: types.KindService}, func(types.Event) {})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if res == nil || !strings.Contains(res.Detail, "STARTTLS") {
		t.Fatalf("smtpchk mismatch: %v", res)
	}
}
