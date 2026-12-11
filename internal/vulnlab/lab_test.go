package vulnlab

import (
	"net/http"
	"strings"
	"testing"
)

func TestLabServes(t *testing.T) {
	lab, err := Start(0)
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	defer lab.Close()

	resp, err := http.Get(lab.URL + "/")
	if err != nil {
		t.Fatalf("get /: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("unexpected status %d", resp.StatusCode)
	}
	_ = resp.Body.Close()
}

func TestLabEndpoints(t *testing.T) {
	lab, err := Start(0)
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	defer lab.Close()

	// /search reflects q raw (enables XSS marker echo)
	resp, err := http.Get(lab.URL + "/search?q=abc")
	if err != nil {
		t.Fatalf("get /search: %v", err)
	}
	var buf = make([]byte, 64)
	n, _ := resp.Body.Read(buf)
	_ = resp.Body.Close()
	if !strings.Contains(string(buf[:n]), "abc") {
		t.Fatalf("expected reflection, got %q", string(buf[:n]))
	}

	// /.git/HEAD exposes the ref line
	resp, _ = http.Get(lab.URL + "/.git/HEAD")
	var b2 = make([]byte, 32)
	n2, _ := resp.Body.Read(b2)
	_ = resp.Body.Close()
	if !strings.Contains(string(b2[:n2]), "ref:") {
		t.Fatalf("expected git ref, got %q", string(b2[:n2]))
	}
}
