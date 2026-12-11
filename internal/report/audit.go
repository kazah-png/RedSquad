package report

// Immutable governance audit export. Turns the SQLite audit trail into a
// static Markdown or JSON document so a session can be submitted for review
// without the dashboard or database.

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"redsquad/internal/store"
)

// AuditJSON renders the full audit trail as an indented JSON document.
func AuditJSON(entries []store.AuditEntry) []byte {
	doc := struct {
		Exported string              `json:"exported"`
		Count    int                 `json:"count"`
		Audit    []store.AuditEntry  `json:"audit"`
	}{Exported: time.Now().UTC().Format(time.RFC3339), Count: len(entries), Audit: entries}
	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return []byte(`{"error":"audit json encode failed"}`)
	}
	return b
}

// AuditMarkdown renders the audit trail as a readable static report.
func AuditMarkdown(entries []store.AuditEntry) string {
	var sb strings.Builder
	sb.WriteString("# Governance audit trail\n\n")
	sb.WriteString(fmt.Sprintf("Exported: %s | %d entries\n\n", time.Now().UTC().Format(time.RFC3339), len(entries)))
	sb.WriteString("| Time (UTC) | Actor | Action | Decision | Target | Reason |\n")
	sb.WriteString("|---|---|---|---|---|---|\n")
	for _, e := range entries {
		sb.WriteString(fmt.Sprintf("| %s | `%s` | `%s` | `%s` | `%s` | %s |\n",
			e.At.UTC().Format(time.RFC3339), e.Actor, e.Action, e.Decision, e.Target, strings.ReplaceAll(e.Reason, "|", "/")))
	}
	return sb.String()
}
