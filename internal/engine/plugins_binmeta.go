package engine

// Deep binary analysis: Shannon entropy (whole file + per PE section), packer
// fingerprinting by section names + marker strings, and overlay detection.
// Read-only lab tool for your own binaries/artifacts.

import (
	"context"
	"fmt"
	"math"
	"os"
	"strings"

	"redsquad/internal/types"
)

// binmeta — entropy / packing / overlay fingerprint of a PE (or any file).
type binmeta struct{ level int }

func (p *binmeta) Name() string                      { return "binmeta" }
func (p *binmeta) MinLevel() int                     { return p.level }
func (p *binmeta) Supported(k types.TargetKind) bool { return k == types.KindBinary }

// knownPackers maps packer signatures -> marker/flag.
var knownPackers = []struct{ name, marker string }{
	{"UPX", "UPX!"},
	{"ASPack", "ASPack"},
	{"VMProtect", "VMProtect"},
	{"Themida/WinLicense", "Themida"},
	{"Enigma", "Enigma"},
	{"MPRESS", "MPRESS"},
	{"NsPack", "NsPack"},
	{"SafeEngine", "SafeEngine"},
}

func (p *binmeta) Run(_ context.Context, t *types.Target, ev func(types.Event)) (*Result, error) {
	path := t.Addr
	ev(types.Event{Kind: "scan", Level: p.level, Target: path, Message: "binmeta " + path})
	raw, err := os.ReadFile(path)
	if err != nil {
		return &Result{Title: "binmeta error", Detail: err.Error(), Severity: types.SevInfo, Tech: "binmeta"}, nil
	}
	fileEnt := shannonEntropy(raw)
	var hits []string
	hits = append(hits, fmt.Sprintf("entropy=%.2f/8", fileEnt))

	// packer marker strings
	for _, pk := range knownPackers {
		if strings.Contains(string(raw), pk.marker) {
			hits = append(hits, "packer~"+pk.name)
		}
	}
	// PE-only: per-section entropy + section-name packers + overlay
	var sev = types.SevInfo
	if secs, ok := peSectionEntropy(raw); ok {
		for _, s := range secs {
			if s.ent > 7.2 {
				hits = append(hits, fmt.Sprintf("%s@%.2f", s.name, s.ent))
			}
			if packer := sectionPacker(s.name); packer != "" {
				hits = append(hits, "packer~"+packer+"(sect "+s.name+")")
				if sev.Rank() < 2 {
					sev = types.SevMedium
				}
			}
		}
		if ov := overlaySize(raw, secs); ov >= 512 {
			hits = append(hits, fmt.Sprintf("overlay=%d bytes", ov))
		}
		if fileEnt > 7.2 || len(secs) > 0 && sectionPacker(secs[0].name) != "" {
			if sev.Rank() < 2 {
				sev = types.SevMedium
			}
		}
	}
	if fileEnt > 7.2 {
		hits = append(hits, "high-entropy (packed/encrypted?)")
		if sev.Rank() < 2 {
			sev = types.SevMedium
		}
	}
	if sev == types.SevInfo && fileEnt < 1.2 {
		sev = types.SevLow
	}
	return &Result{Title: "binmeta: " + path, Detail: strings.Join(hits, " | "),
		Severity: sev, Tech: "binmeta", Evidence: hits}, nil
}

// sectionEnt is a single section's name + raw entropy.
type sectionEnt struct {
	name             string
	ent              float64
	rawOffn, rawSize int
}

// peSectionEntropy parses PE section table and returns per-section entropy.
func peSectionEntropy(raw []byte) ([]sectionEnt, bool) {
	if len(raw) < 0x40 || raw[0] != 'M' || raw[1] != 'Z' {
		return nil, false
	}
	peOff := int(u32(raw, 0x3C))
	if peOff+24 > len(raw) || raw[peOff] != 'P' || raw[peOff+1] != 'E' {
		return nil, false
	}
	nsec := int(u16(raw, peOff+6))
	opts := int(u16(raw, peOff+20))
	secStart := peOff + 24 + opts
	var out []sectionEnt
	for i := 0; i < nsec; i++ {
		o := secStart + i*40
		if o+40 > len(raw) {
			break
		}
		name := strings.TrimRight(string(raw[o:o+8]), "\x00 ")
		rawSize := int(u32(raw, o+16))
		rawOff := int(u32(raw, o+20))
		h := 0.0
		if rawOff >= 0 && rawOff+rawSize <= len(raw) && rawSize > 0 {
			h = shannonEntropy(raw[rawOff : rawOff+rawSize])
		}
		out = append(out, sectionEnt{name: name, ent: h, rawOffn: rawOff, rawSize: rawSize})
	}
	return out, len(out) > 0
}

// overlaySize returns trailing bytes after the last mapped section.
func overlaySize(raw []byte, secs []sectionEnt) int {
	end := 0
	for _, s := range secs {
		if e := s.rawOffn + s.rawSize; e > end {
			end = e
		}
	}
	if end <= 0 || end > len(raw) {
		return 0
	}
	return len(raw) - end
}

// sectionPacker maps known section names to a packer label.
func sectionPacker(name string) string {
	n := strings.ToLower(name)
	switch {
	case strings.HasPrefix(n, "upx"):
		return "UPX"
	case strings.HasPrefix(n, ".aspack"):
		return "ASPack"
	case strings.HasPrefix(n, ".vmp"), strings.Contains(n, "vmp"):
		return "VMProtect"
	case strings.Contains(n, "themida"):
		return "Themida"
	case strings.Contains(n, "mpress"):
		return "MPRESS"
	case strings.HasPrefix(n, ".nsp"):
		return "NsPack"
	case strings.Contains(n, "enigma"):
		return "Enigma"
	}
	return ""
}

// shannonEntropy returns bits-per-byte (0..8) of a byte slice.
func shannonEntropy(b []byte) float64 {
	if len(b) == 0 {
		return 0
	}
	var freq [256]int
	for _, c := range b {
		freq[c]++
	}
	h := 0.0
	n := float64(len(b))
	ln2 := math.Ln2
	for _, c := range freq {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		h -= p * math.Log(p) / ln2
	}
	return h
}
