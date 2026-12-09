package engine

import (
	"testing"
	"time"

	"redsquad/internal/types"
)

func TestInScope(t *testing.T) {
	cases := []struct {
		addr  string
		scope []string
		want  bool
	}{
		{"https://lab.corp/app", []string{"https://lab.corp/app"}, true},
		{"http://lab.corp:8080/x", []string{"lab.corp"}, true},
		{"http://dev.lab.corp/x", []string{"lab.corp"}, true},  // parent domain
		{"http://10.0.0.55/x", []string{"10.0.0.0/24"}, true},  // CIDR
		{"http://10.0.1.55/x", []string{"10.0.0.0/24"}, false}, // outside CIDR
		{"http://other.corp/x", []string{"lab.corp"}, false},
		{"10.0.0.9", []string{"10.0.0.5"}, false},
		{"C:/lab/mir4/Mir4S.exe", []string{"C:/lab/mir4/Mir4S.exe"}, true},
		{"D:/other/game.exe", []string{"C:/lab/mir4/Mir4S.exe"}, false},
	}
	for _, c := range cases {
		if got := InScope(c.addr, c.scope); got != c.want {
			t.Errorf("InScope(%q, %v) = %v, want %v", c.addr, c.scope, got, c.want)
		}
	}
}

func TestValidRefusesOutOfScope(t *testing.T) {
	in := &types.Target{ID: "T1", Addr: "http://a.corp/x", Auth: types.Authorization{
		Owner: "sam", Scope: []string{"http://a.corp/x"},
		End: time.Now().Add(time.Hour), MaxSeverity: types.SevHigh,
	}}
	if msg := valid(in); msg != "" {
		t.Fatalf("in-scope target refused: %s", msg)
	}
	out := &types.Target{ID: "T2", Addr: "http://evil.corp/x", Auth: types.Authorization{
		Owner: "sam", Scope: []string{"http://a.corp/x"},
		End: time.Now().Add(time.Hour), MaxSeverity: types.SevHigh,
	}}
	if msg := valid(out); msg == "" {
		t.Fatal("out-of-scope target must be refused")
	}
}
