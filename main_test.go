package main

import (
	"reflect"
	"testing"

	"redsquad/internal/types"
)

func TestParseSeverity(t *testing.T) {
	cases := map[string]types.Severity{
		"": types.SevInfo, "info": types.SevInfo, "low": types.SevLow,
		"medium": types.SevMedium, "high": types.SevHigh, "critical": types.SevCritical,
		" HIGH ": types.SevHigh,
	}
	for in, want := range cases {
		got, err := parseSeverity(in)
		if err != nil || got != want {
			t.Fatalf("parseSeverity(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	if _, err := parseSeverity("bogus"); err == nil {
		t.Fatal("expected error for unknown severity")
	}
}

func TestSplitArgs(t *testing.T) {
	if got := splitArgs(""); len(got) != 0 {
		t.Fatalf("empty should give 0, got %v", got)
	}
	got := splitArgs(" a ,b,, c ")
	if !reflect.DeepEqual(got, []string{"a", "b", "c"}) {
		t.Fatalf("splitArgs mismatch: %v", got)
	}
}
