package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"redsquad/internal/types"
)

const sampleCampaign = `{
  "owner": "sam",
  "scope": ["https://lab.corp/app", "10.0.0.0/24"],
  "maxseverity": "critical",
  "no_persistence": false,
  "timeout": "45s",
  "targets": [
    {"addr": "https://lab.corp/app", "kind": "web", "agents": 8, "maxlevel": 7},
    {"addr": "10.0.0.5", "kind": "network", "agents": 4, "maxlevel": 6, "tool": "hydra", "toolargs": ["-L", "u.txt"]}
  ]
}`

func writeTempConfig(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "campaign.json")
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
	return p
}

func TestLoadConfig(t *testing.T) {
	cfg, err := loadConfig(writeTempConfig(t, sampleCampaign))
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	if cfg.Owner != "sam" || len(cfg.Targets) != 2 {
		t.Fatalf("unexpected config: %+v", cfg)
	}
}

func TestConfigAuthorization(t *testing.T) {
	cfg, _ := loadConfig(writeTempConfig(t, sampleCampaign))
	auth, err := cfg.Authorization(time.Now())
	if err != nil {
		t.Fatalf("authorization: %v", err)
	}
	if auth.MaxSeverity != types.SevCritical {
		t.Fatalf("expected critical, got %q", auth.MaxSeverity)
	}
	if auth.NoPersistence != false {
		t.Fatalf("expected NoPersistence=false from config")
	}
	if !auth.Valid() {
		t.Fatal("config RoE should be valid")
	}
}

func TestConfigBuildTargets(t *testing.T) {
	cfg, _ := loadConfig(writeTempConfig(t, sampleCampaign))
	auth, _ := cfg.Authorization(time.Now())
	targets := cfg.BuildTargets(auth)
	if len(targets) != 2 {
		t.Fatalf("expected 2 targets, got %d", len(targets))
	}
	if targets[0].AgentCount != 8 || targets[0].MaxLevel != 7 {
		t.Fatalf("target[0] wrong: %+v", targets[0])
	}
	// per-target tool passthrough
	if targets[1].Tool != "hydra" || len(targets[1].ToolArgs) != 2 {
		t.Fatalf("target[1] tool not wired: %+v", targets[1])
	}
}

func TestConfigRejectsMissingOwner(t *testing.T) {
	cfg, _ := loadConfig(writeTempConfig(t, `{"targets":[{"addr":"http://x","kind":"web"}]}`))
	if _, err := cfg.Authorization(time.Now()); err == nil {
		t.Fatal("expected error for missing owner")
	}
}
