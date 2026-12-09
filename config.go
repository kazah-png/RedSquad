package main

// Campaign configuration: lets an operator define reusable engagements with a
// per-campaign Rules-of-Engagement window and a target list, instead of typing
// a wall of flags every run. Authorized targets only — the RoE is still parsed
// and validated here before anything is allowed to run.

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"redsquad/internal/types"
)

// cfgTarget is one objective inside a campaign.
type cfgTarget struct {
	Name     string   `json:"name,omitempty"`
	Addr     string   `json:"addr"`
	Kind     string   `json:"kind"`
	Agents   int      `json:"agents"`
	MaxLevel int      `json:"maxlevel"`
	Tool     string   `json:"tool,omitempty"`
	ToolArgs []string `json:"toolargs,omitempty"`
}

// Config is the whole campaign file.
type Config struct {
	Owner         string      `json:"owner"`
	Scope         []string    `json:"scope"`
	MaxSeverity   string      `json:"maxseverity"`
	NoPersistence bool        `json:"no_persistence"`
	Start         string      `json:"start,omitempty"` // RFC3339
	End           string      `json:"end,omitempty"`   // RFC3339
	Timeout       string      `json:"timeout,omitempty"`
	Profile       string      `json:"profile,omitempty"` // default|fast|stealth
	Pacing        string      `json:"pacing,omitempty"`  // extra fixed delay, e.g. "200ms"
	Targets       []cfgTarget `json:"targets"`
}

// parseSeverity maps a string to a types.Severity.
func parseSeverity(s string) (types.Severity, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "info":
		return types.SevInfo, nil
	case "low":
		return types.SevLow, nil
	case "medium":
		return types.SevMedium, nil
	case "high":
		return types.SevHigh, nil
	case "critical":
		return types.SevCritical, nil
	}
	return "", fmt.Errorf("unknown severity %q (info|low|medium|high|critical)", s)
}

// Authorization turns the campaign RoE into the enforced types.Authorization.
func (c *Config) Authorization(now time.Time) (types.Authorization, error) {
	sev, err := parseSeverity(c.MaxSeverity)
	if err != nil {
		return types.Authorization{}, err
	}
	if c.Owner == "" {
		return types.Authorization{}, fmt.Errorf("config.owner is required")
	}
	scope := c.Scope
	if len(scope) == 0 {
		for _, t := range c.Targets {
			scope = append(scope, t.Addr)
		}
	}
	if len(scope) == 0 {
		return types.Authorization{}, fmt.Errorf("config.scope or config.targets are required")
	}
	start := now.Add(-time.Minute)
	end := now.Add(2 * time.Hour)
	if c.Start != "" {
		if t, e := time.Parse(time.RFC3339, c.Start); e == nil {
			start = t
		}
	}
	if c.End != "" {
		if t, e := time.Parse(time.RFC3339, c.End); e == nil {
			end = t
		}
	}
	return types.Authorization{
		Owner:         c.Owner,
		Scope:         scope,
		Start:         start,
		End:           end,
		MaxSeverity:   sev,
		NoPersistence: c.NoPersistence,
	}, nil
}

// BuildTargets converts the campaign file into the final target list.
func (c *Config) BuildTargets(auth types.Authorization) []*types.Target {
	out := make([]*types.Target, 0, len(c.Targets))
	for i, ct := range c.Targets {
		agents := ct.Agents
		if agents <= 0 {
			agents = 30
		}
		ml := ct.MaxLevel
		if ml <= 0 {
			ml = 7
		}
		kind := types.TargetKind(ct.Kind)
		if kind == "" {
			kind = types.KindWeb
		}
		out = append(out, &types.Target{
			ID:         fmt.Sprintf("TGT-%d", i+1),
			Name:       ct.Name,
			Kind:       kind,
			Addr:       ct.Addr,
			Auth:       auth,
			AgentCount: agents,
			MaxLevel:   ml,
			Tool:       ct.Tool,
			ToolArgs:   ct.ToolArgs,
		})
	}
	return out
}

// loadConfig reads and validates a JSON campaign file.
func loadConfig(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Config
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, fmt.Errorf("bad config JSON: %w", err)
	}
	if len(c.Targets) == 0 {
		return nil, fmt.Errorf("config has no targets")
	}
	return &c, nil
}
