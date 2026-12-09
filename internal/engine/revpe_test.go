package engine

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"redsquad/internal/types"
)

func TestRevPe(t *testing.T) {
	path := os.Getenv("MIR4EXE")
	if path == "" {
		path = "C:/Windows/System32/notepad.exe"
	}
	// authorization must be valid for the test target
	auth := types.Authorization{
		Owner: "t", Scope: []string{path},
		Start: time.Now().Add(-time.Minute), End: time.Now().Add(2 * time.Hour),
		MaxSeverity: types.SevHigh, NoPersistence: true,
	}
	tar := &types.Target{ID: "T", Kind: types.KindBinary, Addr: path, Auth: auth}
	// ensure file exists
	if _, err := os.Stat(path); err != nil {
		t.Skipf("file not present: %s (%v)", path, err)
	}
	p := &revPe{level: 3}
	res, err := p.Run(context.Background(), tar, func(types.Event) {})
	fmt.Printf("revPe -> res=%+v err=%v\n", res, err)
	if err != nil {
		t.Fatal(err)
	}
	if res == nil {
		t.Fatal("nil result")
	}
	t.Logf("title=%s detail=%s", res.Title, res.Detail)
}

