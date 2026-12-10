package engine

import (
	"os"
	"path/filepath"
	"testing"
)

const testCveFeed = `{"cves":[
  {"id":"CVE-9999-0001","path":"/x","keywords":["abc"],"severity":"critical"},
  {"id":"CVE-9999-0002","path":"/y","keywords":["def"],"severity":"high"}
]}`

const testIocFeed = `{"iocs":[
  {"ip":"203.0.113.10","note":"c2"},
  {"ip":"198.51.100.7","note":"x"}
]}`

func writeFeed(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "feed.json")
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
	return p
}

func TestLoadTemplateFile(t *testing.T) {
	before := len(extraTemplates)
	got, err := LoadTemplateFile(writeFeed(t, testCveFeed))
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if got != 2 || len(extraTemplates) != before+2 {
		t.Fatalf("expected +2 templates, got=%d total=%d", got, len(extraTemplates))
	}
}

func TestLoadIOCFile(t *testing.T) {
	before := len(extraIOCs)
	got, err := LoadIOCFile(writeFeed(t, testIocFeed))
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if got != 2 || len(extraIOCs) != before+2 {
		t.Fatalf("expected +2 IOCs, got=%d total=%d", got, len(extraIOCs))
	}
}

func TestFeedDedup(t *testing.T) {
	dedup := `{"cves":[{"id":"CVE-7777-0001","path":"/d","keywords":["dd"],"severity":"high"}]}`
	p := writeFeed(t, dedup)
	n1, err := LoadTemplateFile(p)
	if err != nil {
		t.Fatalf("load1: %v", err)
	}
	n2, err := LoadTemplateFile(p)
	if err != nil {
		t.Fatalf("load2: %v", err)
	}
	if n1 != 1 || n2 != 0 {
		t.Fatalf("expected dedup (1 then 0), got %d then %d", n1, n2)
	}
}
