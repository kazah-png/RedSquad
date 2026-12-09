// Package report renders findings into escalation-ready documents.
package report

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"redsquad/internal/types"
)

// Markdown produces a professional summary grouped by severity, with per-agent
// notes and a hardening/escalation section. English output.
func Markdown(fs []*types.Finding, agents map[string]string, target string) string {
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("# Engagement report — %s\n\n", target))
	sb.WriteString(fmt.Sprintf("Generated: %s\n\n", time.Now().UTC().Format(time.RFC3339)))

	// severity buckets
	buckets := []types.Severity{
		types.SevCritical, types.SevHigh, types.SevMedium, types.SevLow, types.SevInfo,
	}
	var bySev = map[types.Severity][]*types.Finding{}
	for _, f := range fs {
		bySev[f.Severity] = append(bySev[f.Severity], f)
	}
	for _, sev := range buckets {
		list := bySev[sev]
		if len(list) == 0 {
			continue
		}
		sb.WriteString(fmt.Sprintf("## %s (%d)\n\n", strings.ToUpper(string(sev)), len(list)))
		for _, f := range list {
			sb.WriteString(fmt.Sprintf("- **%s** — %s [agent %s, level %d]\n", f.Title, f.Detail, f.AgentID, f.Level))
			if f.Tech != "" {
				sb.WriteString(fmt.Sprintf("  - technique: `%s`\n", f.Tech))
			}
			for _, e := range f.Evidence {
				sb.WriteString(fmt.Sprintf("  - evidence: `%s`\n", e))
			}
		}
		sb.WriteString("\n")
	}

	// agents
	sb.WriteString("## Agents\n\n")
	keys := make([]string, 0, len(agents))
	for k := range agents {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		sb.WriteString(fmt.Sprintf("- `%s`: %s\n", k, agents[k]))
	}

	// escalation guidance
	sb.WriteString("\n## Next steps\n")
	sb.WriteString("- Harden the highest-severity findings first (server-side validation, patching, CSP, ACLs).\n")
	sb.WriteString("- Confirm scope/authorization before reaching persistence or lateral tiers.\n")
	sb.WriteString("- This is build/scope specific — rerun after any change.\n")
	return sb.String()
}
