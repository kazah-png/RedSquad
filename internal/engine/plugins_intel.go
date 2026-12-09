package engine

// Threat-intel module: flags a target that resolves to (or equals) a known
// attacker/indicator IP, and reports its context. The IOCs come from public
// incident reporting (Dec 2026) — extend iocList as intel lands.

import (
	"context"
	"net"
	"strings"

	"redsquad/internal/types"
)

type threatintel struct{ level int }

func (p *threatintel) Name() string  { return "threatintel" }
func (p *threatintel) MinLevel() int { return p.level }
func (p *threatintel) Supported(k types.TargetKind) bool {
	return k == types.KindNetwork || k == types.KindWeb || k == types.KindService
}

// iocEntry is one indicator: {ip, note}.
type iocEntry struct{ ip, note string }

// extraIOCs is appended at runtime by LoadIOCFile (-iocfile).
var extraIOCs = []iocEntry{}

func addIOC(ip, note string) { extraIOCs = append(extraIOCs, iocEntry{ip, note}) }

// iocList is the embedded set (sourced from public advisories, Dec 2026).
var iocList = []iocEntry{
	{"84.32.70.155", "attacker C2/exfil — NHN Cloud/NVIDIA GPU-driver breach (Dec 2026)"},
	{"66.165.226.43", "attacker C2/exfil — NHN Cloud/NVIDIA GPU-driver breach (Dec 2026)"},
}

func (p *threatintel) Run(_ context.Context, t *types.Target, ev func(types.Event)) (*Result, error) {
	host := hostOf(t.Addr)
	ev(types.Event{Kind: "scan", Level: p.level, Target: t.Addr, Message: "threatintel: " + host})

	// candidate IPs: exact target IP if present, else forward-resolved A/AAAA.
	var candidates []string
	seen := map[string]bool{}
	add := func(s string) {
		if s != "" && !seen[s] {
			seen[s] = true
			candidates = append(candidates, s)
		}
	}
	if ip := net.ParseIP(host); ip != nil {
		add(ip.String())
	} else if addrs, err := net.LookupHost(host); err == nil {
		for _, a := range addrs {
			add(a)
		}
	}

	var hits []string
	for _, c := range candidates {
		for _, ioc := range append(append([]iocEntry{}, iocList...), extraIOCs...) {
			if c == ioc.ip {
				hits = append(hits, c+" → "+ioc.note)
			}
		}
	}
	if len(hits) == 0 {
		return &Result{Title: "threatintel", Detail: host + " matches no known indicator (" +
			strings.Join(candidates, ",") + ")", Severity: types.SevInfo, Tech: "threatintel"}, nil
	}
	return &Result{Title: "threatintel: IOC hit", Detail: strings.Join(hits, " | "),
		Severity: types.SevCritical, Tech: "threatintel", Evidence: hits}, nil
}
