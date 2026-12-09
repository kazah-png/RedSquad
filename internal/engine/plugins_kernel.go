package engine

// Kernel/DRIVER reverse-engineering plugin. Intended for analyzing your OWN
// drivers / hobbyOS / anti-cheat in a lab under a valid RoE (authorization).
// Read-only static analysis of a local file.

import (
	"context"
	"fmt"
	"os"
	"sort"
	"strings"

	"redsquad/internal/types"
)

type ntdrv struct{ level int } // "kernel-driver-re"

func (p *ntdrv) Name() string    { return "ntdrv" }
func (p *ntdrv) MinLevel() int   { return p.level }
func (p *ntdrv) Supported(k types.TargetKind) bool { return k == types.KindBinary }

// kernelFunctions are common ntoskrnl exports that matter when RE-ing a driver.
var kernelFunctions = []string{
	"KeInitializeSpinLock", "KeAcquireSpinLock", "KeReleaseSpinLock",
	"KeSetEvent", "KeWaitForSingleObject", "KeDelayExecutionThread",
	"ExAllocatePool", "ExAllocatePoolWithTag", "ExFreePool", "ExQueueWorkItem",
	"IoCreateDevice", "IoCreateSymbolicLink", "IoDeleteDevice", "IoGetDeviceObjectPointer",
	"RtlInitUnicodeString", "RtlCopyMemory", "RtlZeroMemory", "RtlCompareUnicodeString",
	"MmGetSystemRoutineAddress", "MmMapIoSpace", "MmCopyMemory", "MmBuildMdlForNonPagedPool",
	"ObOpenObjectByPointer", "ObDereferenceObject", "ZwCreateFile", "ZwQuerySystemInformation",
	"PsLookupProcessByProcessId", "PsSetCreateProcessNotifyRoutine",
}

func (p *ntdrv) Run(_ context.Context, t *types.Target, ev func(types.Event)) (*Result, error) {
	path := t.Addr
	ev(types.Event{Kind: "scan", Level: p.level, Target: path, Message: "ntdrv: kernel-driver RE " + path})
	if !strings.HasSuffix(strings.ToLower(path), ".sys") {
		return &Result{Title: "ntdrv", Detail: "not a driver (.sys); run against a kernel module you own",
			Severity: types.SevInfo, Tech: "ntdrv"}, nil
	}

	info, imports, err := parsePEImports(path)
	if err != nil {
		return &Result{Title: "ntdrv error", Detail: err.Error(), Severity: types.SevInfo, Tech: "ntdrv"}, nil
	}

	// match kernel APIs referenced by the driver
	set := map[string]bool{}
	var hits []string
	for _, imp := range imports {
		i := strings.Index(imp, "!")
		if i < 0 {
			continue
		}
		fn := imp[i+1:]
		for _, kf := range kernelFunctions {
			if fn == kf {
				hits = append(hits, imp)
				set[imp] = true
			}
		}
	}
	_ = set
	sort.Strings(hits)

	full := "PE " + info + "\nDLLs: " + strings.Join(importDlls(imports), ", ")
	if len(hits) > 0 {
		full += "\nntoskrnl APIs: " + strings.Join(hits, ", ")
	} else {
		full += "\nno sensitive ntoskrnl APIs matched"
	}
	sev := types.SevLow
	if len(hits) > 0 {
		sev = types.SevMedium
	}
	return &Result{Title: "ntdrv: " + path, Detail: full, Severity: sev, Tech: "ntdrv", Evidence: hits}, nil
}

func importDlls(imports []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, full := range imports {
		dll := "?"
		if i := strings.Index(full, "!"); i >= 0 {
			dll = full[:i]
		}
		if !seen[dll] {
			seen[dll] = true
			out = append(out, dll)
		}
	}
	sort.Strings(out)
	return out
}

// parsePEImports — read the whole file, parse PE header + import directory,
// return a summary string and the list of "dll!func" imports.
func parsePEImports(path string) (string, []string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", nil, err
	}
	if len(raw) < 0x40 || raw[0] != 'M' || raw[1] != 'Z' {
		return "", nil, fmt.Errorf("not a PE")
	}
	peOff := int(u32(raw, 0x3C))
	if peOff+24 > len(raw) || raw[peOff] != 'P' || raw[peOff+1] != 'E' {
		return "", nil, fmt.Errorf("no PE signature")
	}
	machine := u16(raw, peOff+4)
	nsec := int(u16(raw, peOff+6))
	ts := u32(raw, peOff+8)
	opt := peOff + 24
	magic := u16(raw, opt)
	opts := int(u16(raw, peOff+20))
	ddOff := 112
	if magic != 0x20b {
		ddOff = 96
	}
	importRVA := int(u32(raw, opt+ddOff+8))

	secStart := opt + opts
	type sec struct{ va, rs, rawo int }
	secs := make([]sec, 0, nsec)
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

	var imports []string
	impOff := rvaToOff(importRVA)
	if importRVA == 0 || impOff < 0 {
		return fmt.Sprintf("machine=0x%x sections=%d timestamp=0x%x (no import dir)", machine, nsec, ts), imports, nil
	}
	for impOff+20 <= len(raw) {
		nameRVA := int(u32(raw, impOff+12))
		if nameRVA == 0 {
			break
		}
		dll := readCStr(raw, rvaToOff(nameRVA))
		thunkRVA := int(u32(raw, impOff+16))
		if thunkRVA == 0 {
			thunkRVA = int(u32(raw, impOff))
		}
		thunkOff := rvaToOff(thunkRVA)
		if thunkOff >= 0 {
			for thunkOff+4 <= len(raw) {
				var val uint64
				if magic == 0x20b {
					val = uint64(u32(raw, thunkOff)) | uint64(u32(raw, thunkOff+4))<<32
					thunkOff += 8
				} else {
					val = uint64(u32(raw, thunkOff))
					thunkOff += 4
				}
				if val == 0 {
					break
				}
				if val&(1<<63) != 0 {
					imports = append(imports, dll+"!ord"+fmt.Sprint(val&0xFFFF))
				} else {
					hintOff := rvaToOff(int(val&0xFFFFFFFF)) + 2
					imports = append(imports, dll+"!"+readCStr(raw, hintOff))
				}
			}
		}
		impOff += 20
	}
	return fmt.Sprintf("machine=0x%x sections=%d timestamp=0x%x imports=%d", machine, nsec, ts, len(imports)), imports, nil
}

func readCStr(b []byte, off int) string {
	if off < 0 || off >= len(b) {
		return ""
	}
	end := off
	for end < len(b) && b[end] != 0 && end-off < 256 {
		end++
	}
	return string(b[off:end])
}
