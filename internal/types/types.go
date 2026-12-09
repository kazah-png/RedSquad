// Package types holds the core model for the red-team agent framework.
package types

import "time"

// Scope kinds a target adapters support.
type TargetKind string

const (
	KindWeb     TargetKind = "web"      // websites / web apps / APIs
	KindNetwork TargetKind = "network"  // hosts, services, ports
	KindBinary  TargetKind = "binary"   // .exe / PE / ELF / firmware
	KindService TargetKind = "service"  // arbitrary TCP/UDP services
	KindCloud   TargetKind = "cloud"    // cloud / API surfaces
)

// Authorization records explicit permission for a target. A target without a
// valid authorization is refused by every agent. This is the RoE (rules of
// engagement) gate — the framework only runs against in-scope targets.
type Authorization struct {
	Owner        string   `json:"owner"`                    // who authorized the test
	Scope        []string `json:"scope"`                    // hostnames / CIDRs / paths in-scope
	Exclude      []string `json:"exclude"`                  // out-of-scope
	Start        time.Time `json:"start,omitempty"`
	End          time.Time `json:"end,omitempty"`            // window
	MaxSeverity  Severity `json:"max_severity"`             // do not exceed this impact
	NoPersistence bool    `json:"no_persistence,omitempty"` // forbid persistence/lateral always
}

func (a Authorization) Valid() bool {
	return a.Owner != "" && len(a.Scope) > 0 && !a.End.IsZero() && time.Now().Before(a.End)
}

// Target is a thing being tested, plus the authorization permitting it.
type Target struct {
	ID            string       `json:"id"`
	Name          string       `json:"name"`
	Kind          TargetKind   `json:"kind"`
	Addr          string       `json:"addr"`            // URL / host:port / path / file
	Auth          Authorization `json:"auth"`
	AgentCount    int          `json:"agent_count"`     // agents to spawn for this target
	MaxLevel      int          `json:"max_level"`       // highest capability level allowed
	Tool          string       `json:"tool"`            // active tool to invoke (exetool), e.g. msfconsole, hydra, impacket
	ToolArgs      []string     `json:"tool_args"`        // args for that tool
}

// Severity of a finding / capability.
type Severity string

const (
	SevInfo     Severity = "info"
	SevLow      Severity = "low"
	SevMedium   Severity = "medium"
	SevHigh     Severity = "high"
	SevCritical Severity = "critical"
)

func (s Severity) Rank() int {
	switch s {
	case SevCritical: return 5
	case SevHigh:     return 4
	case SevMedium:   return 3
	case SevLow:      return 2
	default:          return 1
	}
}

// Finding is a discovered issue / data point.
type Finding struct {
	ID        string    `json:"id"`
	AgentID   string    `json:"agent_id"`
	Level     int       `json:"level"`
	Title     string    `json:"title"`
	Detail    string    `json:"detail"`
	Severity  Severity  `json:"severity"`
	Tech      string    `json:"tech"`      // CVE / weakness / technique
	Evidence  []string  `json:"evidence"`
	At        time.Time `json:"at"`
}

// Event is a streamed action to the dashboard.
type Event struct {
	At      time.Time  `json:"at"`
	AgentID string     `json:"agent_id"`
	Level   int        `json:"level"`
	Kind    string     `json:"kind"`   // start / scan / exploit / finding / done / error
	Target  string     `json:"target"`
	Message string     `json:"message"`
	Sev     Severity   `json:"severity,omitempty"`
}

// Level defines a capability tier and the tools available at that tier.
type Level struct {
	N       int      `json:"n"`
	Name    string   `json:"name"`
	AptStyle string   `json:"style"` // framing label only
	Tools   []string `json:"tools"`  // plugin names available at this tier
}

// DefaultLevels describes the escalation ladder.
var DefaultLevels = []Level{
	{1, "recon-basic", "script-kiddie", []string{"portscan", "httprobe", "dns"}},
	{2, "recon-advanced", "enthusiast", []string{"dirb", "subdomain", "tech-detect", "nmap"}},
	{3, "fingerprint", "independent", []string{"osint", "banner-grab", "cve-query"}},
	{4, "vuln-find", "apt-operator", []string{"fuzz", "sqli", "xss", "nuclei"}},
	{5, "exploit-basic", "apt-lead", []string{"exploit-template", "brute", "deserial"}},
	{6, "exploit-advanced", "red-team", []string{"rce", "chain", "privesc-mem"}},
	{7, "persistence-lateral", "nation-state", []string{"lateral", "persistence", "evasion"}},
}
