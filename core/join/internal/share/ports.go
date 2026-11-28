package share

import (
	"fmt"
	"net"
	"net/url"
	"sort"
	"strconv"
	"sync"
	"time"
)

// DiscoveredPort describes a local loopback TCP service detected during the
// interactive `hogman share` walkthrough.
type DiscoveredPort struct {
	Port          int
	Label         string
	SuggestedName string
}

// Curated common local web-app and media-server ports. Admin tools and
// unauthenticated host-control services (such as Portainer, Syncthing,
// Ollama, Jupyter, Prometheus, and n8n) are intentionally omitted from
// one-key suggestions so users don't accidentally expose them to the whole pen.
var commonWebPorts = []DiscoveredPort{
	{Port: 2283, Label: "Immich", SuggestedName: "immich"},
	{Port: 2368, Label: "Ghost", SuggestedName: "blog"},
	{Port: 3000, Label: "Local web app", SuggestedName: "app"},
	{Port: 3001, Label: "Local web app", SuggestedName: "app"},
	{Port: 4000, Label: "Local web app", SuggestedName: "app"},
	{Port: 4173, Label: "Vite preview", SuggestedName: "app"},
	{Port: 4321, Label: "Astro dev server", SuggestedName: "app"},
	{Port: 5000, Label: "Local web app", SuggestedName: "app"},
	{Port: 5173, Label: "Vite dev server", SuggestedName: "app"},
	{Port: 8000, Label: "Local web server", SuggestedName: "app"},
	{Port: 8080, Label: "Local web server", SuggestedName: "app"},
	{Port: 8081, Label: "Local web server", SuggestedName: "app"},
	{Port: 8088, Label: "Local web server", SuggestedName: "app"},
	{Port: 8096, Label: "Jellyfin", SuggestedName: "jellyfin"},
	{Port: 8123, Label: "Home Assistant", SuggestedName: "home-assistant"},
	{Port: 8443, Label: "Local HTTPS service", SuggestedName: "app"},
	{Port: 32400, Label: "Plex Media Server", SuggestedName: "plex"},
}

// HogmanProxyPorts extracts local proxy ports used by installed pens so the
// wizard never suggests sharing Hogman's own loopback proxy.
func HogmanProxyPorts(pens []PenConn) map[int]bool {
	out := make(map[int]bool, len(pens))
	for _, p := range pens {
		if p.Proxy == "" {
			continue
		}
		u, err := url.Parse(p.Proxy)
		if err != nil {
			continue
		}
		if portStr := u.Port(); portStr != "" {
			if n, err := strconv.Atoi(portStr); err == nil && n > 0 {
				out[n] = true
			}
		}
	}
	return out
}

// DiscoverLocalPorts probes common local web-app ports on 127.0.0.1 and [::1]
// in parallel without elevated privileges or external commands, closing
// connections immediately without sending bytes.
func DiscoverLocalPorts(exclude map[int]bool) []DiscoveredPort {
	return discoverPortsOn([]string{"127.0.0.1", "::1"}, commonWebPorts, exclude, 60*time.Millisecond)
}

func discoverPortsOn(hosts []string, candidates []DiscoveredPort, exclude map[int]bool, timeout time.Duration) []DiscoveredPort {
	var (
		mu   sync.Mutex
		wg   sync.WaitGroup
		seen = make(map[int]bool)
		hit  []DiscoveredPort
	)
	for _, cand := range candidates {
		if exclude[cand.Port] {
			continue
		}
		wg.Add(1)
		go func(c DiscoveredPort) {
			defer wg.Done()
			portStr := strconv.Itoa(c.Port)
			for _, host := range hosts {
				conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, portStr), timeout)
				if err != nil {
					continue
				}
				_ = conn.Close()
				mu.Lock()
				if !seen[c.Port] {
					seen[c.Port] = true
					hit = append(hit, c)
				}
				mu.Unlock()
				return
			}
		}(cand)
	}
	wg.Wait()
	sort.Slice(hit, func(i, j int) bool { return hit[i].Port < hit[j].Port })
	return hit
}

func formatDiscoveredPort(p DiscoveredPort) string {
	if p.Label != "" {
		return fmt.Sprintf("Port %d (%s)", p.Port, p.Label)
	}
	return fmt.Sprintf("Port %d", p.Port)
}
