package engine

import (
	"bufio"
	"context"
	"strconv"
	"strings"
	"testing"

	"redsquad/internal/types"
)

// protoServer replies "+PONG" to "PING" and "SSH-2.0-OpenSSH" on connect when
// no data is sent first — enough to exercise the reader probes.
func protoServer(t *testing.T) int {
	t.Helper()
	ln := mustListener(t)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			rd := bufio.NewReader(c)
			line, _ := rd.ReadString('\n')
			if strings.HasPrefix(strings.TrimSpace(line), "PING") {
				_, _ = c.Write([]byte("+PONG\r\n"))
			} else if strings.HasPrefix(line, "SSH-") || strings.Contains(line, "SSH-") {
				_, _ = c.Write([]byte("SSH-2.0-OpenSSH_9.0\r\n"))
			} else {
				_, _ = c.Write([]byte("SSH-2.0-OpenSSH_9.0\r\n"))
			}
			_ = c.Close()
		}
	}()
	return listenPort(t, ln)
}

func TestProtoScanRedis(t *testing.T) {
	port := protoServer(t)
	res, err := (&protoscan{level: 3}).Run(context.Background(),
		&types.Target{Addr: "127.0.0.1:" + strconv.Itoa(port), Kind: types.KindNetwork},
		func(types.Event) {})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if res == nil || res.Tech != "protoscan" {
		t.Fatalf("expected protoscan result, got %v", res)
	}
	if !strings.Contains(strings.ToLower(res.Detail), "ssh") && !strings.Contains(res.Detail, "PONG") {
		t.Fatalf("expected a protocol id, got %v", res)
	}
}
