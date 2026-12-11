package engine

import (
	"context"
	"testing"

	"redsquad/internal/types"
)

// fakePlugin is a minimal controllable plugin.
type fakePlugin struct {
	name string
	lvl  int
	ok   bool // Supported(kind)
}

func (f *fakePlugin) Name() string                      { return f.name }
func (f *fakePlugin) MinLevel() int                     { return f.lvl }
func (f *fakePlugin) Supported(k types.TargetKind) bool { return f.ok }
func (f *fakePlugin) Run(_ context.Context, _ *types.Target, _ func(types.Event)) (*Result, error) {
	return &Result{Title: f.name, Severity: types.SevInfo, Tech: f.name}, nil
}

func TestRegistryLevelsAndSort(t *testing.T) {
	r := newRegistry()
	r.Add(&fakePlugin{name: "z", lvl: 3, ok: true})
	r.Add(&fakePlugin{name: "a", lvl: 1, ok: true})
	r.Add(&fakePlugin{name: "m", lvl: 2, ok: true})

	if got := len(r.AtLevel(2)); got != 2 { // lvl1 + lvl2
		t.Fatalf("AtLevel(2) expected 2, got %d", got)
	}
	if got := len(r.AtLevel(4)); got != 3 { // all
		t.Fatalf("AtLevel(4) expected 3, got %d", got)
	}
	// List is sorted by level then name.
	list := r.List()
	if list[0].Name() != "a" || list[1].Name() != "m" || list[2].Name() != "z" {
		t.Fatalf("List order wrong: %s/%s/%s", list[0].Name(), list[1].Name(), list[2].Name())
	}
	if _, ok := r.Get("a"); !ok {
		t.Fatal("Get(a) should exist")
	}
	if _, ok := r.Get("nope"); ok {
		t.Fatal("Get(nope) should not exist")
	}
}

func TestBuiltinPluginsAllReal(t *testing.T) {
	r := BuiltinPlugins()
	if len(r.List()) < 30 {
		t.Fatalf("expected a large arsenal, got %d plugins", len(r.List()))
	}
}
