package engine

// More real modules: peimports (standalone PE import-table dumper) and webforms
// (login/form surface discovery). Read-only.

import (
	"context"
	"os"
	"regexp"
	"sort"
	"strings"

	"redsquad/internal/types"
)

// ---------------------------------------------------------------------------
// peimports — list a PE's DLL imports (dll!func) as a standalone plugin.
// ---------------------------------------------------------------------------
type peimports struct{ level int }

func (p *peimports) Name() string                      { return "peimports" }
func (p *peimports) MinLevel() int                     { return p.level }
func (p *peimports) Supported(k types.TargetKind) bool { return k == types.KindBinary }

func (p *peimports) Run(_ context.Context, t *types.Target, ev func(types.Event)) (*Result, error) {
	path := t.Addr
	ev(types.Event{Kind: "scan", Level: p.level, Target: path, Message: "peimports " + path})
	if _, err := os.Stat(path); err != nil {
		return &Result{Title: "peimports error", Detail: err.Error(), Severity: types.SevInfo, Tech: "peimports"}, nil
	}
	info, imports, err := parsePEImports(path)
	if err != nil {
		return &Result{Title: "peimports", Detail: "parse failed: " + err.Error(),
			Severity: types.SevInfo, Tech: "peimports"}, nil
	}
	if len(imports) == 0 {
		return &Result{Title: "peimports", Detail: info + "; no imports",
			Severity: types.SevInfo, Tech: "peimports"}, nil
	}
	sort.Strings(imports)
	// summarize: list DLLs + a sample of functions
	dlls := importDlls(imports)
	return &Result{Title: "peimports: " + path, Detail: info + "; DLLs: " + strings.Join(dlls, ", "),
		Severity: types.SevInfo, Tech: "peimports", Evidence: imports}, nil
}

// ---------------------------------------------------------------------------
// webforms — discover login/form attack surface (action URLs + input fields).
// ---------------------------------------------------------------------------
type webforms struct{ level int }

func (p *webforms) Name() string                      { return "webforms" }
func (p *webforms) MinLevel() int                     { return p.level }
func (p *webforms) Supported(k types.TargetKind) bool { return k == types.KindWeb }

var (
	reFormAction = regexp.MustCompile(`(?i)<form[^>]*action\s*=\s*["']([^"'>]+)`)
	reInputName  = regexp.MustCompile(`(?i)<input[^>]*(?:name|id)\s*=\s*["']([^"'>]+)`)
	rePassword   = regexp.MustCompile(`(?i)type\s*=\s*["']password["']`)
)

func (p *webforms) Run(ctx context.Context, t *types.Target, ev func(types.Event)) (*Result, error) {
	ev(types.Event{Kind: "scan", Level: p.level, Target: t.Addr, Message: "webforms: " + t.Addr})
	req, err := newGetRequest(ctx, t.Addr)
	if err != nil {
		return &Result{Title: "webforms", Detail: err.Error(), Severity: types.SevInfo, Tech: "webforms"}, nil
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return &Result{Title: "webforms", Detail: "unreachable", Severity: types.SevInfo, Tech: "webforms"}, nil
	}
	defer resp.Body.Close()
	body := readBody(resp.Body, 256<<10)

	var hits []string
	for _, m := range uniqueMatches(reFormAction, body) {
		hits = append(hits, "form->"+m)
	}
	hasPass := rePassword.MatchString(body)
	for _, m := range uniqueMatches(reInputName, body) {
		hits = append(hits, "input:"+m)
	}
	if hasPass {
		hits = append(hits, "login(password) form present")
	}
	if len(hits) == 0 {
		return &Result{Title: "webforms", Detail: "no forms/inputs on " + t.Addr,
			Severity: types.SevInfo, Tech: "webforms"}, nil
	}
	sev := types.SevInfo
	if hasPass {
		sev = types.SevLow // authenticated surface
	}
	return &Result{Title: "webforms: surface", Detail: strings.Join(hits, " | "),
		Severity: sev, Tech: "webforms", Evidence: hits}, nil
}

// uniqueMatches returns deduplicated group-1 captures for a regexp.
func uniqueMatches(re *regexp.Regexp, s string) []string {
	seen := map[string]bool{}
	var out []string
	for _, m := range re.FindAllStringSubmatch(s, -1) {
		if len(m) > 1 && m[1] != "" && !seen[m[1]] {
			seen[m[1]] = true
			out = append(out, m[1])
		}
	}
	return out
}

// readBody reads up to n bytes and returns them as a string.
func readBody(r readerCloser, n int64) string {
	b := make([]byte, 0, n)
	buf := make([]byte, 4096)
	for int64(len(b)) < n {
		k, err := r.Read(buf)
		b = append(b, buf[:k]...)
		if err != nil {
			break
		}
	}
	return string(b)
}

type readerCloser interface {
	Read([]byte) (int, error)
	Close() error
}
