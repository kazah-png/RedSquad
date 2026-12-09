package engine

// Scope enforcement: the RoE gate must prove a target sits inside the declared
// authorization scope — not just that the window/owner is valid. Otherwise an
// operator could launch against anything with a valid config, which defeats the
// entire point of rules of engagement.

import (
	"net"
	"strings"
)

// InScope reports whether an address is authorized by the given scope entries.
// Entries may be:
//   - a URL/host:port (matched on host), e.g. https://lab.corp/app or host:90
//   - a bare host / domain (matched exactly or as a parent domain)
//   - a CIDR block or bare IP, e.g. 10.0.0.0/24 or 10.0.0.5
func InScope(addr string, scope []string) bool {
	ahost := hostOf(addr)
	var aip net.IP
	if ip := net.ParseIP(ahost); ip != nil {
		aip = ip
	}
	for _, raw := range scope {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		// exact raw match (covers local file paths, e.g. binary targets)
		if s == addr {
			return true
		}
		// CIDR / bare network (only when the entry is not a schemed URL)
		if !strings.Contains(s, "://") {
			if _, ipnet, cerr := net.ParseCIDR(s); cerr == nil {
				if aip != nil && ipnet.Contains(aip) {
					return true
				}
				continue
			}
		}
		shost := hostOf(s)
		if shost == "" {
			continue
		}
		// exact host match
		if shost == ahost {
			return true
		}
		// parent-domain match: scope "corp" or "lab.corp" covers subdomains
		if strings.HasSuffix(ahost, "."+strings.TrimLeft(shost, ".")) {
			return true
		}
		// bare exact IP
		if aip != nil {
			if sip := net.ParseIP(shost); sip != nil && sip.Equal(aip) {
				return true
			}
		}
	}
	return false
}
