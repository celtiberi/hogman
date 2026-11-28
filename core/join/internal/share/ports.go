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
	{Port: 5678, Label: "n8n", SuggestedName: "n8n"},
	{Port: 7860, Label: "Gradio / AI UI", SuggestedName: "ai"},
	{Port: 8000, Label: "Local web server", SuggestedName: "app"},
	{Port: 8080, Label: "Local web server", SuggestedName: "app"},
	{Port: 8081, Label: "Local web server", SuggestedName: "app"},
	{Port: 8088, Label: "Local web server", SuggestedName: "app"},
	{Port: 8096, Label: "Jellyfin", SuggestedName: "jellyfin"},
	{Port: 8123, Label: "Home Assistant", SuggestedName: "home-assistant"},
	{Port: 8384, Label: "Syncthing", SuggestedName: "syncthing"},
	{Port: 8443, Label: "Local HTTPS service", SuggestedName: "app"},
	{Port: 8888, Label: "Jupyter / web server", SuggestedName: "notebook"},
	{Port: 9000, Label: "Local web service", SuggestedName: "app"},
	{Port: 9090, Label: "Prometheus / web service", SuggestedName: "metrics"},
	{Port: 9443, Label: "Portainer / HTTPS service", SuggestedName: "app"},
	{Port: 11434, Label: "Ollama", SuggestedName: "ollama"},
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

// DiscoverLocalPorts probes common local web-app ports on 127.0.0.1 in parallel
// without elevated privileges or external commands, closing connections
// immediately without sending bytes.
func DiscoverLocalPorts(exclude map[int]bool) []DiscoveredPort {
	return discoverPortsOn("127.0.0.1", commonWebPorts, exclude, 60*time.Millisecond)
}

func discoverPortsOn(host string, candidates []DiscoveredPort, exclude map[int]bool, timeout time.Duration) []DiscoveredPort {
	var (
		mu  sync.Mutex
		wg  sync.WaitGroup
		hit []DiscoveredPort
	)
	for _, cand := range candidates {
		if exclude[cand.Port] {
			continue
		}
		wg.Add(1)
		go func(c DiscoveredPort) {
			defer wg.Done()
			conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(c.Port)), timeout)
			if err != nil {
				return
			}
			_ = conn.Close()
			mu.Lock()
			hit = append(hit, c)
			mu.Unlock()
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
