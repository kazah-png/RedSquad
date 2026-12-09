package engine

// Deep-binary RE plugins: file hashes (integrity), Mach-O parse, PE exports,
// and section listing. Lab / your own modules, read-only.

import (
	"context"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"

	"redsquad/internal/types"
)

// ---------------------------------------------------------------------------
// hashes — file integrity hashes (MD5/SHA1/SHA256), useful as IOC records.
// ---------------------------------------------------------------------------
type hashes struct{ level int }

func (p *hashes) Name() string    { return "hashes" }
func (p *hashes) MinLevel() int   { return p.level }
func (p *hashes) Supported(k types.TargetKind) bool { return k == types.KindBinary }

func (p *hashes) Run(_ context.Context, t *types.Target, ev func(types.Event)) (*Result, error) {
	path := t.Addr
	ev(types.Event{Kind: "scan", Level: p.level, Target: path, Message: "hashes " + path})
	raw, err := os.ReadFile(path)
	if err != nil {
		return &Result{Title: "hashes error", Detail: err.Error(), Severity: types.SevInfo, Tech: "hashes"}, nil
	}
	m := md5.Sum(raw)
	s1 := sha1.Sum(raw)
	s256 := sha256.Sum256(raw)
	detail := fmt.Sprintf("md5=%s sha1=%s sha256=%s size=%d",
		hex.EncodeToString(m[:]), hex.EncodeToString(s1[:]),
		hex.EncodeToString(s256[:]), len(raw))
	return &Result{Title: "hashes: " + path, Detail: detail, Severity: types.SevInfo,
		Tech: "hashes", Evidence: []string{"sha256=" + hex.EncodeToString(s256[:])}}, nil
}

// ---------------------------------------------------------------------------
// exportpe — list exported functions of a PE (DLL/driver) on disk.
// ---------------------------------------------------------------------------
type exportpe struct{ level int }

func (p *exportpe) Name() string    { return "exportpe" }
func (p *exportpe) MinLevel() int   { return p.level }
func (p *exportpe) Supported(k types.TargetKind) bool { return k == types.KindBinary }

func (p *exportpe) Run(_ context.Context, t *types.Target, ev func(types.Event)) (*Result, error) {
	path := t.Addr
	ev(types.Event{Kind: "scan", Level: p.level, Target: path, Message: "exportpe " + path})
	raw, err := os.ReadFile(path)
	if err != nil {
		return &Result{Title: "exportpe error", Detail: err.Error(), Severity: types.SevInfo, Tech: "exportpe"}, nil
	}
	names := peExports(raw)
	if len(names) == 0 {
		return &Result{Title: "exportpe", Detail: "no exports (or not a PE)", Severity: types.SevInfo, Tech: "exportpe"}, nil
	}
	sort.Strings(names)
	return &Result{Title: "exportpe: " + path, Detail: strings.Join(head(names, 24), ", "),
		Severity: types.SevInfo, Tech: "exportpe", Evidence: names}, nil
}

// peExports returns the Export Address Table names of a PE file from its bytes.
func peExports(raw []byte) []string {
	if len(raw) < 0x40 || raw[0] != 'M' || raw[1] != 'Z' {
		return nil
	}
	peOff := int(u32(raw, 0x3C))
	if peOff+24 > len(raw) || raw[peOff] != 'P' || raw[peOff+1] != 'E' {
		return nil
	}
	machine := u16(raw, peOff+4)
	nsec := int(u16(raw, peOff+6))
	opt := peOff + 24
	magic := u16(raw, opt)
	opts := int(u16(raw, peOff+20))
	ddOff := 112
	if magic != 0x20b {
		ddOff = 96
	}
	_ = machine
	exportRVA := int(u32(raw, opt+ddOff)) // data directory 0 = export
	if exportRVA == 0 {
		return nil
	}
	secStart := opt + opts
	type sec struct{ va, rs, rawo int }
	var secs []sec
	for i := 0; i < nsec; i++ {
		o := secStart + i*40
		secs = append(secs, sec{int(u32(raw, o+12)), int(u32(raw, o+16)), int(u32(raw, o+20))})
	}
	rvaToOff := func(rva int) int {
		for _, s := range secs {
			if s.va <= rva && rva < s.va+s.rs {
				return s.rawo + (rva - s.va)
			}
		}
		return -1
	}
	eo := rvaToOff(exportRVA)
	if eo < 0 || eo+40 > len(raw) {
		return nil
	}
	nNames := int(u32(raw, eo+24))
	namesRVA := int(u32(raw, eo+32))
	namesOff := rvaToOff(namesRVA)
	if namesOff < 0 {
		return nil
	}
	var out []string
	for i := 0; i < nNames; i++ {
		nameRVA := int(u32(raw, namesOff+i*4))
		nameOff := rvaToOff(nameRVA)
		if s := readCStr(raw, nameOff); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// ---------------------------------------------------------------------------
// sections — list PE section names/layout (binary).
// ---------------------------------------------------------------------------
type sections struct{ level int }

func (p *sections) Name() string    { return "sections" }
func (p *sections) MinLevel() int   { return p.level }
func (p *sections) Supported(k types.TargetKind) bool { return k == types.KindBinary }

func (p *sections) Run(_ context.Context, t *types.Target, ev func(types.Event)) (*Result, error) {
	path := t.Addr
	ev(types.Event{Kind: "scan", Level: p.level, Target: path, Message: "sections " + path})
	raw, err := os.ReadFile(path)
	if err != nil {
		return &Result{Title: "sections error", Detail: err.Error(), Severity: types.SevInfo, Tech: "sections"}, nil
	}
	lines := peSections(raw)
	if len(lines) == 0 {
		return &Result{Title: "sections", Detail: "not a PE", Severity: types.SevInfo, Tech: "sections"}, nil
	}
	return &Result{Title: "sections: " + path, Detail: strings.Join(lines, " | "),
		Severity: types.SevInfo, Tech: "sections", Evidence: lines}, nil
}

func peSections(raw []byte) []string {
	if len(raw) < 0x40 || raw[0] != 'M' || raw[1] != 'Z' {
		return nil
	}
	peOff := int(u32(raw, 0x3C))
	if peOff+24 > len(raw) || raw[peOff] != 'P' || raw[peOff+1] != 'E' {
		return nil
	}
	nsec := int(u16(raw, peOff+6))
	opts := int(u16(raw, peOff+20))
	secStart := peOff + 24 + opts
	var out []string
	for i := 0; i < nsec; i++ {
		o := secStart + i*40
		if o+40 > len(raw) {
			break
		}
		name := strings.TrimRight(string(raw[o:o+8]), "\x00 ")
		vsz := u32(raw, o+8)
		va := u32(raw, o+12)
		out = append(out, fmt.Sprintf("%s@0x%x(vsz%d)", name, va, vsz))
	}
	return out
}

// ---------------------------------------------------------------------------
// machore — parse a Mach-O header (macOS iOS hobbOS / binaries).
// ---------------------------------------------------------------------------
type machore struct{ level int }

func (p *machore) Name() string    { return "machore" }
func (p *machore) MinLevel() int   { return p.level }
func (p *machore) Supported(k types.TargetKind) bool { return k == types.KindBinary }

func (p *machore) Run(_ context.Context, t *types.Target, ev func(types.Event)) (*Result, error) {
	path := t.Addr
	ev(types.Event{Kind: "scan", Level: p.level, Target: path, Message: "machore " + path})
	raw, err := os.ReadFile(path)
	if err != nil {
		return &Result{Title: "machore error", Detail: err.Error(), Severity: types.SevInfo, Tech: "machore"}, nil
	}
	detail, err := parseMachO(raw)
	if err != nil {
		return &Result{Title: "machore", Detail: err.Error(), Severity: types.SevInfo, Tech: "machore"}, nil
	}
	return &Result{Title: "machore: " + path, Detail: detail, Severity: types.SevInfo, Tech: "machore"}, nil
}

// parseMachO returns a summary line for a Mach-O header, or an error.
func parseMachO(raw []byte) (string, error) {
	if len(raw) < 4 {
		return "", errors.New("unreadable")
	}
	magic := u32(raw, 0)
	var cls, le string
	switch magic {
	case 0xFEEDFACE:
		cls, le = "Mach-O 32", "LE"
	case 0xFEEDFACF:
		cls, le = "Mach-O 64", "LE"
	case 0xCEFAEDFE:
		cls, le = "Mach-O 32", "BE"
	case 0xCFFAEDFE:
		cls, le = "Mach-O 64", "BE"
	default:
		return "", errors.New("not a Mach-O")
	}
	cpu := u32at(raw, 4, le == "LE")
	detail := fmt.Sprintf("%s %s magic=0x%x cputype=0x%x size=%d", cls, le, magic, cpu, len(raw))
	return detail, nil
}

func u32at(b []byte, o int, le bool) uint32 {
	if le {
		return u32(b, o)
	}
	return uint32(b[o])<<24 | uint32(b[o+1])<<16 | uint32(b[o+2])<<8 | uint32(b[o+3])
}

func head(s []string, n int) []string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
