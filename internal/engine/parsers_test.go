package engine

// Pure parser tests — no filesystem dependency, so they run on any CI OS.
import (
	"strings"
	"testing"
)

func le16(b []byte, o int, v uint16) { b[o] = byte(v); b[o+1] = byte(v >> 8) }
func le32(b []byte, o int, v uint32) {
	b[o] = byte(v); b[o+1] = byte(v >> 8); b[o+2] = byte(v >> 16); b[o+3] = byte(v >> 24)
}

func TestParseELF(t *testing.T) {
	raw := make([]byte, 64)
	raw[0] = 0x7F; raw[1] = 'E'; raw[2] = 'L'; raw[3] = 'F'
	raw[4] = 2 // ELF64
	raw[5] = 1 // little endian
	le16(raw, 16, 2)     // e_type executable
	le16(raw, 18, 0x3E)  // x86-64
	d, err := parseELF(raw)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	for _, want := range []string{"ELF64", "LE", "executable", "0x3e"} {
		if !strings.Contains(d, want) {
			t.Errorf("parseELF missing %q in %q", want, d)
		}
	}
}

func TestParseELFBad(t *testing.T) {
	if _, err := parseELF([]byte("not an elf")); err == nil {
		t.Fatal("expected error for non-ELF")
	}
}

func TestParseMachO(t *testing.T) {
	raw := []byte{0xCE, 0xFA, 0xED, 0xFE, 0x0C, 0x00, 0x00, 0x01} // FEEDFACE LE, cputype x86_64
	d, err := parseMachO(raw)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	for _, want := range []string{"Mach-O 32", "LE", "0x100000c"} {
		if !strings.Contains(d, want) {
			t.Errorf("parseMachO missing %q in %q", want, d)
		}
	}
}

func TestParseMachOBad(t *testing.T) {
	if _, err := parseMachO([]byte{1, 2, 3, 4}); err == nil {
		t.Fatal("expected error for non-Mach-O")
	}
}

func TestPEHelpers(t *testing.T) {
	b := []byte{0x01, 0x02, 0x03, 0x04}
	if v := u32(b, 0); v != 0x04030201 {
		t.Errorf("u32 le = %#x, want 0x04030201", v)
	}
	if v := u16(b, 0); v != 0x0201 {
		t.Errorf("u16 le = %#x, want 0x0201", v)
	}
}

func TestPeSections(t *testing.T) {
	b := make([]byte, 0x200)
	b[0] = 'M'; b[1] = 'Z'
	le32(b, 0x3C, 0x40) // e_lfanew
	b[0x40] = 'P'; b[0x41] = 'E'
	le16(b, 0x40+6, 1)    // NumberOfSections
	le16(b, 0x40+20, 0x100) // SizeOfOptionalHeader
	le16(b, 0x40+24, 0x20b) // OptionalHeader magic PE32+
	sc := 0x40 + 24 + 0x100 // section table start
	copy(b[sc:], "TESTSEG")
	le32(b, sc+8, 0x1234)  // VirtualSize
	le32(b, sc+12, 0x1000) // VirtualAddress
	out := peSections(b)
	if len(out) == 0 || !strings.Contains(out[0], "TESTSEG") {
		t.Fatalf("peSections = %v, want TESTSEG", out)
	}
}
