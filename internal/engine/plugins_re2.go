package engine

// Deeper binary RE: strings extraction + ELF (cross-platform) parsing.
// Lab / your own modules, read-only.

import (
	"context"
	"errors"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"

	"redsquad/internal/types"
)

// ---------------------------------------------------------------------------
// strx — extract printable strings from any binary, filter interesting ones.
// ---------------------------------------------------------------------------
type strx struct{ level int }

func (p *strx) Name() string    { return "strx" }
func (p *strx) MinLevel() int   { return p.level }
func (p *strx) Supported(k types.TargetKind) bool { return k == types.KindBinary }

var strxFilter = regexp.MustCompile(`(?i)(https?://|/dev/|\.sys|\.dll|\.so|\.dylib|crypto|aes|rsa|token|secret|password|api[_-]?key|bearer)`)

func (p *strx) Run(_ context.Context, t *types.Target, ev func(types.Event)) (*Result, error) {
	path := t.Addr
	ev(types.Event{Kind: "scan", Level: p.level, Target: path, Message: "strx " + path})
	raw, err := os.ReadFile(path)
	if err != nil {
		return &Result{Title: "strx error", Detail: err.Error(), Severity: types.SevInfo, Tech: "strx"}, nil
	}
	if len(raw) > 8<<20 {
		raw = raw[:8<<20] // cap
	}
	var strs []string
	cur := strings.Builder{}
	flush := func() {
		s := cur.String()
		if len(s) >= 5 && strxFilter.MatchString(s) {
			strs = append(strs, s)
		}
		cur.Reset()
	}
	for _, b := range raw {
		if b >= 0x20 && b < 0x7f {
			cur.WriteByte(b)
		} else {
			flush()
		}
	}
	flush()
	sort.Strings(strs)
	// dedupe + cap
	seen := map[string]bool{}
	var out []string
	for _, s := range strs {
		if !seen[s] && len(out) < 24 {
			seen[s] = true
			if len(s) > 120 {
				s = s[:120]
			}
			out = append(out, s)
		}
	}
	if len(out) == 0 {
		return &Result{Title: "strx", Detail: "no interesting strings", Severity: types.SevInfo, Tech: "strx"}, nil
	}
	return &Result{Title: "strx: interesting strings", Detail: strings.Join(out, " | "),
		Severity: types.SevLow, Tech: "strx", Evidence: out}, nil
}

// ---------------------------------------------------------------------------
// elfre — parse an ELF header (Linux/BSD hobbyOS / binaries).
// ---------------------------------------------------------------------------
type elfre struct{ level int }

func (p *elfre) Name() string    { return "elfre" }
func (p *elfre) MinLevel() int   { return p.level }
func (p *elfre) Supported(k types.TargetKind) bool { return k == types.KindBinary }

func (p *elfre) Run(_ context.Context, t *types.Target, ev func(types.Event)) (*Result, error) {
	path := t.Addr
	ev(types.Event{Kind: "scan", Level: p.level, Target: path, Message: "elfre " + path})
	raw, err := os.ReadFile(path)
	if err != nil {
		return &Result{Title: "elfre error", Detail: err.Error(), Severity: types.SevInfo, Tech: "elfre"}, nil
	}
	detail, err := parseELF(raw)
	if err != nil {
		return &Result{Title: "elfre", Detail: "not an ELF: " + err.Error(), Severity: types.SevInfo, Tech: "elfre"}, nil
	}
	return &Result{Title: "elfre: " + path, Detail: detail, Severity: types.SevInfo, Tech: "elfre"}, nil
}

// parseELF returns a summary line for an ELF header, or an error.
func parseELF(raw []byte) (string, error) {
	if len(raw) < 0x14 || raw[0] != 0x7F || raw[1] != 'E' || raw[2] != 'L' || raw[3] != 'F' {
		return "", errNotELF
	}
	cls := map[byte]string{1: "ELF32", 2: "ELF64"}[raw[4]]
	le := raw[5] == 1 // EI_DATA little-endian
	i := map[uint16]string{0: "none", 1: "relocatable", 2: "executable", 3: "shared-obj", 4: "core"}[u16at(raw, 16, le)]
	mach := u16at(raw, 18, le)
	// section header count is at a class-dependent offset; just report a few.
	endian := "BE"
	if le {
		endian = "LE"
	}
	detail := fmt.Sprintf("%s %s type=%s machine=0x%x size=%d", cls, endian, i, mach, len(raw))
	return detail, nil
}

var errNotELF = errors.New("not an ELF")

func u16at(b []byte, o int, le bool) uint16 {
	if o+2 > len(b) {
		return 0
	}
	if le {
		return uint16(b[o]) | uint16(b[o+1])<<8
	}
	return uint16(b[o])<<8 | uint16(b[o+1])
}
