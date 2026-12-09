package engine

import (
	"context"
	"fmt"
	"net"
	"net/http/httptest"
	"strings"
	"testing"

	"redsquad/internal/types"
)

// bannerListener serves a one-shot FTP-style greeting.
func bannerListener(t *testing.T) (string, int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = c.Write([]byte("220 test FTP ready\r\n"))
			_ = c.Close()
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	host, port, _ := net.SplitHostPort(ln.Addr().String())
	var p int
	_, _ = fmt.Sscan(port, &p)
	return host, p
}

func TestGrabBannerPort(t *testing.T) {
	host, port := bannerListener(t)
	banner := grabBannerPort(context.Background(), "127.0.0.1", port, "ftp")
	if !strings.Contains(banner, "220") {
		t.Fatalf("expected FTP greeting, got %q", banner)
	}
	_ = host // listener bound on loopback
}

func TestTLSInfoAgainstTLSServer(t *testing.T) {
	srv := httptest.NewTLSServer(nil)
	defer srv.Close()
	host, port, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "https://"))
	p := &tlsinfo{level: 3}
	res, err := p.Run(context.Background(),
		&types.Target{Addr: host + ":" + port, Kind: types.KindService},
		func(types.Event) {})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if res == nil || !strings.Contains(res.Detail, "version=") {
		t.Fatalf("expected TLS identity, got %v", res)
	}
}
