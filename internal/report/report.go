// Package report renders findings into escalation-ready documents.
package report

import (
	"fmt"
	"html"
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
	sb.WriteString(summaryLine(fs))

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

// HTML renders findings as a dashboard-style HTML page with escalation bars
// by severity and by agent level. English.
func HTML(fs []*types.Finding, agents map[string]string, target string) string {
	sevCount := map[string]int{}
	lvlCount := map[int]int{}
	for _, f := range fs {
		sevCount[string(f.Severity)]++
		lvlCount[f.Level]++
	}
	order := []string{"critical", "high", "medium", "low", "info"}
	var bar strings.Builder
	for _, s := range order {
		n := sevCount[s]
		dark := map[string]string{"critical": "#e53935", "high": "#ff7043", "medium": "#ffd54f", "low": "#81c784", "info": "#4fc3f7"}[s]
		bar.WriteString(fmt.Sprintf("<div style='margin:4px 0'><b>%s</b> (%d)", s, n))
		bar.WriteString(fmt.Sprintf("<div style='height:14px;background:#eee;border-radius:4px'>"+
			"<div style='width:%d%%;height:14px;background:%s;border-radius:4px'></div></div></div>", pct(n, len(fs)), dark))
	}

	var list strings.Builder
	for _, f := range fs {
		list.WriteString(fmt.Sprintf("<li><span style='color:#b00'>%s</span> <b>%s</b> — %s <small>(%s, L%d)</small></li>",
			html.EscapeString(string(f.Severity)), html.EscapeString(f.Title),
			html.EscapeString(f.Detail), html.EscapeString(f.AgentID), f.Level))
	}

	return fmt.Sprintf(`<!DOCTYPE html><html><head><meta charset='utf-8'><title>redsquad report</title></head>`+
		`<body style='font-family:ui-monospace,monospace;max-width:820px;margin:30px auto;color:#222'>`+
		`<h2>Engagement report — %s</h2><p>%d findings across %d agents.</p>`+
		`<h3>Severity</h3>%s<h3>Findings</h3><ol>%s</ol></body></html>`,
		html.EscapeString(target), len(fs), len(agents), bar.String(), list.String())
}

// summaryLine returns a compact Markdown summary of findings by severity.
func summaryLine(fs []*types.Finding) string {
	cnt := map[types.Severity]int{}
	order := []types.Severity{types.SevCritical, types.SevHigh, types.SevMedium, types.SevLow, types.SevInfo}
	for _, f := range fs {
		cnt[f.Severity]++
	}
	var b strings.Builder
	b.WriteString("**Summary:** ")
	b.WriteString(fmt.Sprintf("%d finding(s)", len(fs)))
	for _, s := range order {
		if cnt[s] > 0 {
			b.WriteString(fmt.Sprintf(", %d %s", cnt[s], s))
		}
	}
	b.WriteString(".\n\n")
	return b.String()
}

func pct(n, total int) int {
	if total == 0 {
		return 0
	}
	p := n * 100 / total
	if p > 100 {
		p = 100
	}
	return p
}
