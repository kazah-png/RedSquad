package engine

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"redsquad/internal/types"
)

func TestShannonEntropy(t *testing.T) {
	if h := shannonEntropy(make([]byte, 100)); h > 0.001 {
		t.Fatalf("zeros should have ~0 entropy, got %f", h)
	}
	// pseudo-random block -> expect high entropy
	b := make([]byte, 4096)
	x := uint32(0x12345678)
	for i := range b {
		x ^= x << 13
		x ^= x >> 17
		x ^= x << 5
		b[i] = byte(x >> 16)
	}
	if h := shannonEntropy(b); h < 7.5 {
		t.Fatalf("expected high entropy, got %f", h)
	}
}

func TestSectionPacker(t *testing.T) {
	for name, want := range map[string]string{
		"UPX0": "UPX", "UPX1": "UPX", ".aspack": "ASPack",
		".vmp0": "VMProtect", ".themida": "Themida",
	} {
		if got := sectionPacker(name); got != want {
			t.Fatalf("sectionPacker(%q)=%q want %q", name, got, want)
		}
	}
}

// sampleBin returns a real OS binary to analyze, or "" if none is available.
func sampleBin(t *testing.T) string {
	t.Helper()
	candidates := []string{}
	switch runtime.GOOS {
	case "windows":
		candidates = []string{`C:\Windows\System32\notepad.exe`}
	default:
		candidates = []string{"/bin/ls", "/bin/sh", "/usr/bin/env"}
	}
	for _, c := range candidates {
		if st, err := os.Stat(c); err == nil && st.Size() > 0 {
			return c
		}
	}
	t.Skip("no sample binary available on this host")
	return ""
}

func TestBinmetaOnRealBinary(t *testing.T) {
	path := sampleBin(t)
	res, err := (&binmeta{level: 4}).Run(context.Background(),
		&types.Target{Addr: path, Kind: types.KindBinary}, func(types.Event) {})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if res == nil || res.Tech != "binmeta" {
		t.Fatalf("expected binmeta result, got %v", res)
	}
	if len(res.Evidence) == 0 {
		t.Fatal("expected evidence entries")
	}
}

func TestBinmetaOnTempFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "sample.bin")
	// 4K of high-entropy bytes -> should flag high-entropy
	b := make([]byte, 4096)
	for i := range b {
		b[i] = byte(i * 7 % 256)
	}
	if err := os.WriteFile(p, b, 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
	res, err := (&binmeta{level: 4}).Run(context.Background(),
		&types.Target{Addr: p, Kind: types.KindBinary}, func(types.Event) {})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if res == nil {
		t.Fatal("expected a result")
	}
	if res.Severity.Rank() < types.SevMedium.Rank() {
		t.Fatalf("high-entropy file should flag at least medium, got %q", res.Severity)
	}
}
