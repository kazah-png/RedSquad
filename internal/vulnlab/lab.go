// Package vulnlab provides a small, self-contained, deliberately-vulnerable
// web app bound to loopback. It exists to demo redsquad end-to-end against a
// real target you own, with zero external risk: reflecting params for sqli/xss,
// an auth surface, hidden endpoints, git/dot-env exposure.
package vulnlab

import (
	"fmt"
	"net"
	"net/http"
	"strings"
)

// Lab is the running vulnerable target.
type Lab struct {
	server *http.Server
	URL    string
}

// Start launches the lab on 127.0.0.1:port (port 0 = ephemeral).
func Start(port int) (*Lab, error) {
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return nil, err
	}
	srv := &http.Server{Handler: handler()}
	go func() { _ = srv.Serve(ln) }()
	return &Lab{server: srv, URL: "http://" + ln.Addr().String()}, nil
}

// Close stops the lab server.
func (l *Lab) Close() { _ = l.server.Close() }

func handler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		// reflect an optional id param (raw) so sqli/xss/rce work against the root
		id := r.URL.Query().Get("id")
		if id == "" {
			_, _ = w.Write([]byte(`<!doctype html><html><head><title>vulnlab</title></head><body>
				<h1>vulnlab demo app</h1>
				<form action="/login" method="post"><input name="username"><input name="password" type="password"></form>
				<p><a href="/search?q=hello">search</a></p>
				</body></html>`))
			return
		}
		switch {
		case strings.Contains(id, "1=2"):
			_, _ = w.Write([]byte("<p>id not found</p>")) // sql boolean false-branch (unique body)
		case strings.HasPrefix(id, "1"):
			_, _ = w.Write([]byte("<p>ok</p>")) // sql true-branch == baseline body => boolean detect
		default:
			fmt.Fprintf(w, "<p>id: %s</p>", id) // raw reflection -> xss / rce markers
		}
	})

	// /search reflects q unencoded -> XSS marker echo; boolean-differentiates for SQLi.
	mux.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		switch {
		case strings.Contains(q, "1=2"):
			fmt.Fprintf(w, "no results for '%s'", q)
		case strings.Contains(q, "1=1"):
			_, _ = w.Write([]byte("results page"))
		default:
			fmt.Fprintf(w, "<p>search: %s</p>", q) // reflected, unencoded
		}
	})

	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("login form handler"))
	})

	mux.HandleFunc("/admin", func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "session", Value: "admin123", HttpOnly: false})
		_, _ = w.Write([]byte("admin area — manage users"))
	})

	mux.HandleFunc("/config", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("config endpoint (sample)"))
	})

	mux.HandleFunc("/.git/HEAD", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ref: refs/heads/master\n"))
	})

	mux.HandleFunc("/.env", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("DB_PASS=supersecret\nAPI_KEY=abc123\n"))
	})

	mux.HandleFunc("/robots.txt", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("User-agent: *\nDisallow: /admin\nDisallow: /config\n"))
	})

	mux.HandleFunc("/wp-login.php", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("wordpress login"))
	})

	return mux
}
