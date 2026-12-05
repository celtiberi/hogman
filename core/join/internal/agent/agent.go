package agent

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tsnet"

	"github.com/celtiberi/hogman/core/internal/clierr"
	"github.com/celtiberi/hogman/core/join/internal/fsutil"
	"github.com/celtiberi/hogman/core/join/internal/link"
	"github.com/celtiberi/hogman/core/join/internal/mesh"
	"github.com/celtiberi/hogman/core/join/internal/penapi"
	"github.com/celtiberi/hogman/core/join/internal/state"
)

// Status is the JSON payload served by the local agent's /status endpoint.
type Status struct {
	Zone       string   `json:"zone"`
	Up         bool     `json:"up"`
	Enrolled   bool     `json:"enrolled,omitempty"` // true once UpNode succeeded on the control plane
	State      string   `json:"state,omitempty"`    // "deleted" once authoritative pinned-TLS 410 tombstone confirmed
	Deleted    bool     `json:"deleted,omitempty"`
	NeedsLogin bool     `json:"needs_login,omitempty"`
	Error      string   `json:"error,omitempty"`
	IPs        []string `json:"ips,omitempty"`
	Server     bool     `json:"server,omitempty"` // the pen tagged this device a server (refused)
	BinSHA256  string   `json:"bin_sha256,omitempty"`
}

// JoinError marks a fatal startup or NeedsLogin error reported by a running agent.
type JoinError struct{ Msg string }

func (e *JoinError) Error() string { return e.Msg }

// Run is the long-running pen agent process: connect to the pen, serve the
// local HTTPS proxy, /proxy.pac, and authenticated /status endpoint.
func Run(dir string) error {
	c, err := state.LoadAgentConfig(dir)
	if err != nil {
		return fmt.Errorf("agent config: %w", err)
	}
	c.TrustControlCA()

	// Bind the proxy port BEFORE writing agent.pid or rotating status.token so
	// a duplicate agent that fails to bind never invalidates a running agent's
	// status.token or deletes its PID file.
	ln, err := net.Listen("tcp", c.ProxyAddr)
	if err != nil {
		return fmt.Errorf("proxy: %w", err)
	}
	defer ln.Close()

	_ = fsutil.WritePIDFile(filepath.Join(dir, "agent.pid"))
	defer fsutil.RemovePIDFile(filepath.Join(dir, "agent.pid"))

	// Rotate status.token atomically on startup and intentionally keep it on
	// exit so a crashed or stopped agent never leaves status.token missing.
	statusTok, err := state.WriteStatusToken(dir)
	if err != nil {
		return fmt.Errorf("status token: %w", err)
	}

	keyFile := filepath.Join(dir, "authkey")
	key, _ := os.ReadFile(keyFile)
	authKey := strings.TrimSpace(string(key))
	node := mesh.NewNode(dir, c, authKey)

	a := New(c, node)
	defer a.closeMesh()
	a.ConfigBase = filepath.Dir(dir)
	a.StatusToken = statusTok
	if exe, err := fsutil.ResolvedExePath(); err == nil {
		a.BinSHA256, _ = fsutil.FileSHA256(exe)
	}

	// Serve the proxy straight away, so the setup step can watch us come up.
	srv := &http.Server{Handler: a, ReadHeaderTimeout: 15 * time.Second, IdleTimeout: 60 * time.Second}
	srvErr := make(chan error, 1)
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			srvErr <- err
		}
		close(srvErr)
	}()

	logger := fsutil.DaemonLogger()
	monCtx, monCancel := context.WithCancel(context.Background())
	defer monCancel()
	go a.RunTombstoneMonitor(monCtx, logger)

	go func() {
		ctx, cancel := context.WithTimeout(monCtx, 2*time.Minute)
		defer cancel()
		st, err := mesh.UpNode(ctx, node, authKey != "")
		if err != nil {
			a.mu.Lock()
			if !a.deleted {
				a.err = err.Error()
			}
			a.startupFailed = true
			a.mu.Unlock()
			logger.Error("could not join pen", "zone", c.Zone, "err", err)
			a.NotifyControlFailure()
			return
		}
		_ = os.Remove(keyFile) // single use, and now spent
		a.mu.Lock()
		if a.deleted {
			a.mu.Unlock()
			return
		}
		for _, ip := range st.TailscaleIPs {
			a.ips = append(a.ips, ip.String())
		}
		a.up = true
		logger.Info("agent online", "zone", c.Zone, "ips", strings.Join(a.ips, ", "))
		// A computer joins as a personal device only. Things that serve the pen
		// are shares, each a device of its own: nothing on this computer
		// is ever exposed to the pen. If the pen made this a server (an old,
		// unmarked server link), report it; joinAlongside refuses and leaves.
		if st.Self != nil && st.Self.Tags != nil {
			for _, t := range st.Self.Tags.All() {
				if t == "tag:server" {
					a.server = true
				}
			}
		}
		a.mu.Unlock()
	}()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sig)
	select {
	case <-sig:
		monCancel()
		shut, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shut)
		return nil
	case err := <-srvErr:
		monCancel()
		if err != nil {
			return fmt.Errorf("proxy server: %w", err)
		}
		return nil
	}
}

// DefaultTombstoneBackoff is the probe backoff sequence after a control-plane
// connection failure (1m -> 5m -> 30m, never a tight loop).
var DefaultTombstoneBackoff = []time.Duration{
	1 * time.Minute,
	5 * time.Minute,
	30 * time.Minute,
}

// Agent serves the per-pen loopback HTTPS CONNECT proxy, /proxy.pac, and /status.
type Agent struct {
	Cfg         *state.AgentConfig
	ConfigBase  string
	StatusToken string
	BinSHA256   string
	Node        *tsnet.Server
	resolver    *net.Resolver
	DialMesh    func(ctx context.Context, network, addr string) (net.Conn, error)
	LookupDNS   func(ctx context.Context, host string) ([]string, error)
	PeerLookup  func(ctx context.Context, host string) ([]string, error)
	// IsPeer reports whether ip belongs to a device this pen's node knows.
	// Only those may be dialed: tsnet's Dial quietly uses the computer's own
	// network for anything else, so a pen whose DNS answered 127.0.0.1, a LAN
	// address or another tailnet's 100.x address would otherwise reach it.
	IsPeer           func(ctx context.Context, ip netip.Addr) bool
	LiveStatus       func(ctx context.Context) (up bool, needsLogin bool, reason string, ok bool)
	ControlConnected func(ctx context.Context) (connected bool, ok bool)
	ProbePenStatus   func(loginServer, caFile, caPEM string) penapi.PenStatus
	CloseMesh        func()
	PeerPenDeleted   func(dir string, cfg *state.AgentConfig) bool

	TombstoneBackoff       []time.Duration
	TombstoneCheckInterval time.Duration
	TombstoneInitialDelay  time.Duration
	Now                    func() time.Time

	closeOnce     sync.Once
	controlFailCh chan struct{}

	mu                sync.Mutex
	up                bool
	deleted           bool
	deletedSince      int64
	startupFailed     bool
	err               string
	ips               []string
	server            bool
	tombstoneInFail   bool
	tombstoneFailures int
	tombstoneNextAt   time.Time
	tombstoneLastAt   time.Time
}

// New constructs an Agent backed by node (node may be nil in unit tests).
func New(c *state.AgentConfig, node *tsnet.Server) *Agent {
	a := &Agent{
		Cfg:                    c,
		Node:                   node,
		TombstoneBackoff:       append([]time.Duration(nil), DefaultTombstoneBackoff...),
		TombstoneCheckInterval: 15 * time.Second,
		TombstoneInitialDelay:  5 * time.Second,
		Now:                    time.Now,
		controlFailCh:          make(chan struct{}, 1),
		ProbePenStatus: func(loginServer, caFile, caPEM string) penapi.PenStatus {
			return penapi.ProbePenStatus(loginServer, caFile, caPEM, 4*time.Second)
		},
		PeerPenDeleted: func(dir string, cfg *state.AgentConfig) bool {
			return ProbeStatus(dir, cfg, 150*time.Millisecond).State == EndpointDeleted
		},
	}
	if node != nil {
		a.CloseMesh = func() {
			_ = node.Close()
		}
		a.resolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			// The pen's DNS server is a dial like any other: only to a device
			// this pen's node knows. Prefer the configured DNSServer; if the
			// pen's core node moved IP, follow the live tag:infra peer instead.
			ip, err := netip.ParseAddr(c.DNSServer)
			if err != nil || !a.allowed(ctx, ip) {
				lc, lerr := node.LocalClient()
				if lerr != nil {
					return nil, errOutside
				}
				st, serr := lc.Status(ctx)
				if serr != nil {
					return nil, errOutside
				}
				found, ok := mesh.ResolvePenDNSIP(st, c.DNSServer)
				if !ok || !a.allowed(ctx, found) {
					return nil, errOutside
				}
				ip = found
			}
			return node.Dial(ctx, network, net.JoinHostPort(ip.Unmap().String(), "53"))
		}}
		a.DialMesh = func(ctx context.Context, network, addr string) (net.Conn, error) {
			return node.Dial(ctx, network, addr)
		}
		a.LookupDNS = func(ctx context.Context, host string) ([]string, error) {
			// Mesh policy and authoritative pen DNS are IPv4-only; request A
			// records directly so every dial does not send a wasted AAAA query.
			ips, err := a.resolver.LookupIP(ctx, "ip4", host)
			if err != nil {
				return nil, err
			}
			out := make([]string, 0, len(ips))
			for _, ip := range ips {
				if addr, ok := netip.AddrFromSlice(ip); ok {
					addr = addr.Unmap()
					if addr.Is4() {
						out = append(out, addr.String())
					}
				}
			}
			return out, nil
		}
		a.IsPeer = func(ctx context.Context, ip netip.Addr) bool {
			lc, err := node.LocalClient()
			if err != nil {
				return false
			}
			_, err = lc.WhoIs(ctx, ip.String())
			return err == nil
		}
		a.PeerLookup = func(ctx context.Context, host string) ([]string, error) {
			lc, err := node.LocalClient()
			if err != nil {
				return nil, err
			}
			st, err := lc.Status(ctx)
			if err != nil {
				return nil, err
			}
			return PeerIPsForHost(st, host), nil
		}
		a.LiveStatus = func(ctx context.Context) (bool, bool, string, bool) {
			lc, err := node.LocalClient()
			if err != nil {
				return false, false, "", false
			}
			st, err := lc.Status(ctx)
			if err != nil {
				return false, false, "", false
			}
			up, needsLogin, reason := mesh.EvaluateLiveNodeStatus(st, c.DNSServer)
			return up, needsLogin, reason, true
		}
		a.ControlConnected = func(ctx context.Context) (bool, bool) {
			lc, err := node.LocalClient()
			if err != nil {
				return false, false
			}
			st, err := lc.StatusWithoutPeers(ctx)
			if err != nil || st == nil {
				return false, false
			}
			connected := st.BackendState == "Running" && st.Self != nil && st.Self.Online
			return connected, true
		}
	}
	return a
}

func (a *Agent) closeMesh() {
	a.closeOnce.Do(func() {
		if a.CloseMesh != nil {
			a.CloseMesh()
		}
	})
}

// IsDeleted reports whether this pen has been confirmed permanently deleted via
// an authoritative pinned-TLS 410 tombstone from its gate.
func (a *Agent) IsDeleted() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.deleted
}

// MarkDeleted latches the pen into the permanently deleted state, disables
// proxy traffic and PAC routing for this zone, and shuts down the mesh node
// without removing any local config, login item, or data files.
func (a *Agent) MarkDeleted(since int64) {
	a.mu.Lock()
	already := a.deleted
	a.deleted = true
	if since > 0 {
		a.deletedSince = since
	}
	a.up = false
	a.ips = nil
	a.err = "pen was deleted"
	a.mu.Unlock()
	if !already {
		a.closeMesh()
	}
}

// NotifyControlFailure wakes the background tombstone monitor immediately when
// a control-plane failure is observed.
func (a *Agent) NotifyControlFailure() {
	if a.controlFailCh == nil {
		return
	}
	select {
	case a.controlFailCh <- struct{}{}:
	default:
	}
}

func (a *Agent) now() time.Time {
	if a.Now != nil {
		return a.Now()
	}
	return time.Now()
}

func (a *Agent) backoffFor(attempt int) time.Duration {
	sched := a.TombstoneBackoff
	if len(sched) == 0 {
		sched = DefaultTombstoneBackoff
	}
	if attempt < 0 {
		attempt = 0
	}
	if attempt >= len(sched) {
		return sched[len(sched)-1]
	}
	return sched[attempt]
}

// CheckTombstoneStep inspects the current control-plane state and, only when
// control has failed and the backoff window has elapsed, probes the pen's gate
// over pinned TLS for an authoritative 410 {"state":"deleted"} tombstone.
// It returns true if a network probe was performed.
func (a *Agent) CheckTombstoneStep(ctx context.Context, logger *slog.Logger) bool {
	if a.IsDeleted() || a.Cfg == nil || strings.TrimSpace(a.Cfg.LoginServer) == "" || a.ProbePenStatus == nil {
		return false
	}

	a.mu.Lock()
	startupFailed := a.startupFailed
	enrolled := a.up
	a.mu.Unlock()

	controlFailed := startupFailed
	if !controlFailed && enrolled && a.ControlConnected != nil {
		pctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		connected, ok := a.ControlConnected(pctx)
		cancel()
		if ok && !connected {
			controlFailed = true
		} else if ok && connected {
			a.mu.Lock()
			a.tombstoneInFail = false
			a.tombstoneFailures = 0
			a.tombstoneNextAt = time.Time{}
			a.mu.Unlock()
			return false
		}
	}
	if !controlFailed {
		return false
	}

	now := a.now()
	a.mu.Lock()
	if a.deleted {
		a.mu.Unlock()
		return false
	}
	if !a.tombstoneInFail {
		a.tombstoneInFail = true
		nextAt := now.Add(a.TombstoneInitialDelay)
		// Even if control flaps rapidly up and down, never probe faster than
		// the minimum backoff interval after a prior probe.
		if !a.tombstoneLastAt.IsZero() {
			minNext := a.tombstoneLastAt.Add(a.backoffFor(0))
			if minNext.After(nextAt) {
				nextAt = minNext
			}
		}
		a.tombstoneNextAt = nextAt
	}
	if now.Before(a.tombstoneNextAt) {
		a.mu.Unlock()
		return false
	}
	loginServer := a.Cfg.LoginServer
	controlCA := a.Cfg.ControlCA
	a.mu.Unlock()

	st := a.ProbePenStatus(loginServer, "", controlCA)
	if st.Kind == penapi.PenStatusDeleted {
		a.MarkDeleted(st.Since)
		if logger != nil {
			logger.Info("pen confirmed deleted via pinned-TLS 410 tombstone; proxy and PAC route disabled", "zone", a.Cfg.Zone)
		}
		return true
	}

	// Any non-deleted outcome (200 active, 503 sleeping, 5xx, timeout, DNS
	// error, TLS/pin failure, non-JSON 410) changes nothing and backs off.
	a.mu.Lock()
	if !a.deleted {
		delay := a.backoffFor(a.tombstoneFailures)
		a.tombstoneFailures++
		a.tombstoneLastAt = now
		a.tombstoneNextAt = now.Add(delay)
	}
	a.mu.Unlock()
	return true
}

// RunTombstoneMonitor watches for control-plane disconnects and runs backed-off
// authoritative tombstone probes until ctx is cancelled or the pen is deleted.
func (a *Agent) RunTombstoneMonitor(ctx context.Context, logger *slog.Logger) {
	interval := a.TombstoneCheckInterval
	if interval <= 0 {
		interval = 15 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		if a.IsDeleted() {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-a.controlFailCh:
			a.CheckTombstoneStep(ctx, logger)
		case <-ticker.C:
			a.CheckTombstoneStep(ctx, logger)
		}
	}
}

// SetReady sets the agent's latched ready state and IPs (used by tests).
func (a *Agent) SetReady(up bool, ips []string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.up = up
	a.ips = append([]string(nil), ips...)
}

// PeerIPsForHost returns IPv4 tailnet addresses for the peer matching host.
func PeerIPsForHost(st *ipnstate.Status, host string) []string {
	if st == nil {
		return nil
	}
	want := strings.ToLower(strings.TrimSuffix(host, ".")) + "."
	match := func(p *ipnstate.PeerStatus) []string {
		if p == nil || strings.ToLower(p.DNSName) != want {
			return nil
		}
		out := make([]string, 0, len(p.TailscaleIPs))
		for _, raw := range p.TailscaleIPs {
			ip := raw.Unmap()
			if ip.Is4() {
				out = append(out, ip.String())
			}
		}
		return out
	}
	if ips := match(st.Self); len(ips) > 0 {
		return ips
	}
	for _, p := range st.Peer {
		if ips := match(p); len(ips) > 0 {
			return ips
		}
	}
	return nil
}

func orderIPs(ips []string) []string {
	var v4, v6 []string
	for _, raw := range ips {
		addr, err := netip.ParseAddr(raw)
		if err != nil {
			continue
		}
		if addr.Is4() {
			v4 = append(v4, raw)
		} else {
			v6 = append(v6, raw)
		}
	}
	return append(v4, v6...)
}

// Dial opens a connection to a pen host. Anything outside the pen is refused:
// this is not a general-purpose proxy.
func (a *Agent) Dial(ctx context.Context, hostport string) (net.Conn, error) {
	if a.IsDeleted() {
		return nil, errDeleted
	}
	host, port, err := net.SplitHostPort(hostport)
	if err != nil {
		return nil, err
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if a.allowed(ctx, ip) {
			// Dial the unmapped form: tsnet looks peers up by the exact
			// address, so ::ffff:<peer> would miss and fall back to the host.
			return a.DialMesh(ctx, "tcp", net.JoinHostPort(ip.Unmap().String(), port))
		}
		return nil, errOutside
	}
	if !a.Cfg.InZone(host) {
		return nil, errOutside
	}
	var ips []string
	if a.LookupDNS != nil {
		ips, _ = a.LookupDNS(ctx, host)
	}
	norm := strings.ToLower(strings.TrimSuffix(host, "."))
	if len(ips) == 0 && strings.HasSuffix(norm, ".nodes."+a.Cfg.Zone) && a.PeerLookup != nil {
		if pips, perr := a.PeerLookup(ctx, host); perr == nil {
			ips = pips
		}
	}
	// Whatever the pen's DNS answered, dial only its own devices.
	ordered := make([]string, 0, len(ips))
	for _, raw := range orderIPs(ips) {
		if ip, err := netip.ParseAddr(raw); err == nil && a.allowed(ctx, ip) {
			ordered = append(ordered, ip.Unmap().String())
		}
	}
	if len(ordered) == 0 {
		return nil, fmt.Errorf("no such name in the pen: %s", host)
	}
	var lastErr error
	for _, ip := range ordered {
		conn, derr := a.DialMesh(ctx, "tcp", net.JoinHostPort(ip, port))
		if derr == nil {
			return conn, nil
		}
		lastErr = derr
	}
	return nil, lastErr
}

var errOutside = errors.New("this proxy only serves the pen")

var errPort = errors.New("this proxy only carries HTTPS (port 443) to the pen")

var errDeleted = errors.New("pen was deleted")

// webPort: Hogman carries HTTPS to pen names and nothing else.
func webPort(hostport string) bool {
	_, port, err := net.SplitHostPort(hostport)
	return err == nil && port == "443"
}

// allowed: a mesh address of a device this pen's node knows (with no node,
// as in tests, the mesh ranges alone).
func (a *Agent) allowed(ctx context.Context, ip netip.Addr) bool {
	ip = ip.Unmap()
	if !link.InMeshRanges(ip) {
		return false
	}
	if a.IsPeer == nil {
		return true
	}
	return a.IsPeer(ctx, ip)
}

func (a *Agent) pac() string {
	selfDeleted := a.IsDeleted()
	if a.ConfigBase != "" {
		var extra *state.AgentConfig
		if !selfDeleted {
			extra = a.Cfg
		}
		all := state.NormalizePenConfigs(state.LoadInstalledPenConfigs(a.ConfigBase), extra)
		deleted := make([]bool, len(all))
		if a.PeerPenDeleted != nil {
			var wg sync.WaitGroup
			sem := make(chan struct{}, 8)
			for i, p := range all {
				if a.Cfg != nil && strings.EqualFold(p.Zone, a.Cfg.Zone) {
					deleted[i] = selfDeleted
					continue
				}
				wg.Add(1)
				sem <- struct{}{}
				go func(idx int, cfg *state.AgentConfig) {
					defer wg.Done()
					defer func() { <-sem }()
					deleted[idx] = a.PeerPenDeleted(filepath.Join(a.ConfigBase, cfg.Zone), cfg)
				}(i, p)
			}
			wg.Wait()
		} else if selfDeleted && a.Cfg != nil {
			for i, p := range all {
				if strings.EqualFold(p.Zone, a.Cfg.Zone) {
					deleted[i] = true
				}
			}
		}
		active := make([]*state.AgentConfig, 0, len(all))
		for i, p := range all {
			if !deleted[i] {
				active = append(active, p)
			}
		}
		return state.RenderPAC(active)
	}
	if selfDeleted {
		return state.RenderPAC(nil)
	}
	return a.Cfg.PAC()
}

// rejectBrowserProbe applies Fetch Metadata resource isolation to the local
// agent's control endpoints (/proxy.pac, /status). Non-browser callers (OS PAC
// fetchers, hogman, native host) send no Fetch Metadata headers, and
// Firefox's internal PAC loader sends Sec-Fetch-Site: none (with Dest: empty).
// Cross-site/same-site web requests and subresource loads (<script>, <img>,
// <iframe>) are rejected with 403.
func rejectBrowserProbe(w http.ResponseWriter, r *http.Request) bool {
	if strings.TrimSpace(r.Header.Get("Origin")) != "" || strings.TrimSpace(r.Header.Get("Referer")) != "" {
		http.Error(w, "forbidden", http.StatusForbidden)
		return true
	}
	site := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")))
	dest := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Dest")))
	mode := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Mode")))
	if site != "" {
		if site != "none" && site != "same-origin" {
			http.Error(w, "forbidden", http.StatusForbidden)
			return true
		}
	} else if dest != "" || mode != "" {
		http.Error(w, "forbidden", http.StatusForbidden)
		return true
	}
	switch dest {
	case "script", "image", "iframe", "embed", "object", "style", "media", "font":
		http.Error(w, "forbidden", http.StatusForbidden)
		return true
	}
	return false
}

func (a *Agent) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.Method == http.MethodConnect:
		a.connect(w, r)
	case r.URL.IsAbs():
		a.forward(w, r)
	case !a.localHost(r.Host):
		// Only this computer's own requests, by name: a web page that rebinds
		// some DNS name to 127.0.0.1 gets nothing here.
		http.NotFound(w, r)
	case r.URL.Path == "/open":
		a.serveOpenHTML(w, r)
	case r.URL.Path == "/open.css":
		a.serveOpenAsset(w, r, "openassets/open.css", "text/css; charset=utf-8", "style")
	case r.URL.Path == "/open.js":
		a.serveOpenAsset(w, r, "openassets/open.js", "application/javascript; charset=utf-8", "script")
	case r.URL.Path == "/proxy.pac":
		if rejectBrowserProbe(w, r) {
			return
		}
		w.Header().Set("Content-Type", "application/x-ns-proxy-autoconfig")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = io.WriteString(w, a.pac())
	case r.URL.Path == "/status":
		if rejectBrowserProbe(w, r) {
			return
		}
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
		w.Header().Set("Cache-Control", "no-store")
		nonce := strings.TrimSpace(r.Header.Get("X-Hogman-Challenge"))
		clientProof := strings.TrimSpace(r.Header.Get("X-Hogman-Client-Proof"))
		if a.StatusToken == "" || !state.ValidStatusNonce(nonce) || clientProof == "" ||
			!hmac.Equal([]byte(clientProof), []byte(state.ComputeStatusClientProof(a.StatusToken, nonce, a.Cfg.Zone))) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		a.mu.Lock()
		st := Status{
			Zone:      a.Cfg.Zone,
			Up:        a.up && !a.deleted,
			Enrolled:  a.up && !a.deleted,
			Deleted:   a.deleted,
			Error:     a.err,
			IPs:       a.ips,
			Server:    a.server,
			BinSHA256: a.BinSHA256,
		}
		if a.deleted {
			st.State = "deleted"
			st.IPs = nil
		}
		a.mu.Unlock()
		if !st.Deleted && st.Up && a.LiveStatus != nil {
			ctx, cancel := context.WithTimeout(r.Context(), 200*time.Millisecond)
			liveUp, needsLogin, liveErr, ok := a.LiveStatus(ctx)
			cancel()
			if ok && !liveUp {
				st.Up = false
				st.NeedsLogin = needsLogin
				st.Error = liveErr
				a.NotifyControlFailure()
			}
		}
		w.Header().Set("X-Hogman-Proof", state.ComputeStatusProof(a.StatusToken, nonce, a.Cfg.Zone))
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(st)
	default:
		http.NotFound(w, r)
	}
}

type closeWriter interface{ CloseWrite() error }

// localHost: the agent's own pages (/status, /proxy.pac) answer only requests
// addressed to its loopback address by number or as localhost.
func (a *Agent) localHost(host string) bool {
	_, port, err := net.SplitHostPort(a.Cfg.ProxyAddr)
	if err != nil {
		return false
	}
	return host == a.Cfg.ProxyAddr || host == "localhost:"+port || host == "[::1]:"+port
}

// connect handles "CONNECT host:443", which is how browsers reach HTTPS sites
// through a proxy. The proxy only moves bytes; TLS stays end to end.
func (a *Agent) connect(w http.ResponseWriter, r *http.Request) {
	if a.IsDeleted() {
		http.Error(w, errDeleted.Error(), http.StatusGone)
		return
	}
	if !webPort(r.Host) {
		http.Error(w, errPort.Error(), http.StatusForbidden)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	up, err := a.Dial(ctx, r.Host)
	cancel()
	if err != nil {
		status := http.StatusBadGateway
		if err == errOutside {
			status = http.StatusForbidden
		}
		http.Error(w, err.Error(), status)
		return
	}
	defer up.Close()
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "cannot tunnel", http.StatusInternalServerError)
		return
	}
	down, buf, err := hj.Hijack()
	if err != nil {
		return
	}
	defer down.Close()
	_, _ = io.WriteString(down, "HTTP/1.1 200 Connection established\r\n\r\n")
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(up, buf)
		if cw, ok := up.(closeWriter); ok {
			_ = cw.CloseWrite()
		} else {
			_ = up.Close()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(down, up)
		if cw, ok := down.(closeWriter); ok {
			_ = cw.CloseWrite()
		} else {
			_ = down.Close()
		}
	}()
	wg.Wait()
}

// forward answers plain-HTTP requests for pen names itself, with a redirect
// to HTTPS. Nothing is sent over the network: the pen carries HTTPS only.
func (a *Agent) forward(w http.ResponseWriter, r *http.Request) {
	if a.IsDeleted() {
		http.Error(w, errDeleted.Error(), http.StatusGone)
		return
	}
	if !strings.EqualFold(r.URL.Scheme, "http") {
		http.Error(w, "use CONNECT for HTTPS", http.StatusForbidden)
		return
	}
	host := r.URL.Hostname()
	if !a.Cfg.InZone(host) {
		http.Error(w, errOutside.Error(), http.StatusForbidden)
		return
	}
	if port := r.URL.Port(); port != "" && port != "80" {
		http.Error(w, errPort.Error(), http.StatusForbidden)
		return
	}
	u := *r.URL
	u.Scheme, u.Host = "https", host
	http.Redirect(w, r, u.String(), http.StatusPermanentRedirect)
}

// Logout tells the pen this device is leaving. Best effort. Runs in its
// own process so TrustControlCA can take effect.
func Logout(dir string) {
	c, err := state.LoadAgentConfig(dir)
	if err != nil {
		return
	}
	c.TrustControlCA()
	node := mesh.NewNode(dir, c, "")
	defer node.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := mesh.UpNode(ctx, node, false); err != nil {
		return
	}
	if lc, err := node.LocalClient(); err == nil {
		_ = lc.Logout(ctx)
	}
}

// PickLocalAddr chooses a random port outside the OS ephemeral range
// (17000-26999), scanning forward if that port is in use, so remote web pages
// cannot predict a pen's loopback proxy port from its zone name.
func PickLocalAddr(_ string) (string, error) {
	const basePort = state.PortMin
	const span = state.PortMax - state.PortMin + 1
	var rb [4]byte
	if _, err := rand.Read(rb[:]); err != nil {
		return "", fmt.Errorf("pick local port: %w", err)
	}
	start := int(binary.BigEndian.Uint32(rb[:]) % span)
	for i := 0; i < span; i++ {
		port := basePort + (start+i)%span
		addr := fmt.Sprintf("127.0.0.1:%d", port)
		l, err := net.Listen("tcp", addr)
		if err != nil {
			continue
		}
		_ = l.Close()
		return l.Addr().String(), nil
	}
	return "", fmt.Errorf("no free local port in %d-%d", basePort, basePort+span-1)
}

// PickPACHost picks the best pen agent to serve the combined /proxy.pac URL,
// preferring an up agent, then any non-deleted verified responding agent, then
// any non-deleted entry, then remaining[0].
func PickPACHost(remaining []*state.AgentConfig) *state.AgentConfig {
	if len(remaining) == 0 {
		return nil
	}
	for _, p := range remaining {
		if st, err := State(p); err == nil && st.Up && !st.Deleted {
			return p
		}
	}
	for _, p := range remaining {
		if st, err := State(p); err == nil && !st.Deleted {
			return p
		}
	}
	for _, p := range remaining {
		if _, err := State(p); err != nil {
			return p
		}
	}
	return remaining[0]
}

// HasLegacyPenBinary reports whether dir still holds a legacy per-pen hogman-join copy.
func HasLegacyPenBinary(dir string) bool {
	p := filepath.Join(dir, state.LegacyBinaryName(runtime.GOOS))
	_, err := os.Stat(p)
	return err == nil
}

// CurrentHealthy reports whether the pen's agent is already up, passes HMAC
// status verification, and is NOT accompanied by a legacy per-pen hogman-join
// copy that still needs replacing.
func CurrentHealthy(dir string, c *state.AgentConfig) bool {
	if c == nil || HasLegacyPenBinary(dir) {
		return false
	}
	st, err := StateInDir(dir, c)
	return err == nil && st.Up
}

// ErrWaitTimeout is wrapped by WaitUpCtx when the deadline elapses before the
// pen agent comes online (distinguishing slow reconnects from fatal start errors).
var ErrWaitTimeout = errors.New("timed out waiting for pen connection")

// WaitUp polls the agent's authenticated /status endpoint until it reports Up
// or fails with a JoinError or timeout.
func WaitUp(c *state.AgentConfig, d time.Duration) (*Status, error) {
	return WaitUpCtx(context.Background(), c, d)
}

// WaitUpCtx polls the agent's authenticated /status endpoint until it reports
// Up, fails fatally, ctx is cancelled, or d elapses.
func WaitUpCtx(ctx context.Context, c *state.AgentConfig, d time.Duration) (*Status, error) {
	return WaitUpWithProgress(ctx, c, d, nil)
}

// WaitUpWithProgress behaves like WaitUpCtx and invokes onPoll (when non-nil)
// after each status probe so interactive callers can update progress text.
func WaitUpWithProgress(ctx context.Context, c *state.AgentConfig, d time.Duration, onPoll func(*Status)) (*Status, error) {
	deadline := time.Now().Add(d)
	lastStatusErr := ""
	for {
		st, err := State(c)
		if err == nil && st.Up {
			return st, nil
		}
		if onPoll != nil {
			if err == nil {
				onPoll(st)
			} else {
				onPoll(nil)
			}
		}
		if err == nil && (st.Deleted || strings.EqualFold(strings.TrimSpace(st.State), "deleted")) {
			return nil, &JoinError{Msg: fmt.Sprintf("this pen was deleted — run 'hogman leave %s' to remove it from this computer", c.Zone)}
		}
		if err == nil && st.Error != "" {
			// Only abort immediately on a fatal startup error (!Enrolled, e.g.
			// rejected authkey) or an explicit NeedsLogin rejection. Once the
			// device has enrolled (st.Enrolled), "not connected to pen" is a
			// transient state while the registrar's Sync loop adds this device's
			// IP to Headscale's ACL policy.
			if !st.Enrolled || st.NeedsLogin {
				return nil, &JoinError{Msg: fmt.Sprintf("could not join the pen: %s", st.Error)}
			}
			lastStatusErr = st.Error
		}
		if err := ctx.Err(); err != nil {
			return nil, clierr.Errorf("cancelled before the pen connection came up (saved credentials were kept; re-run the same command to resume)")
		}
		if time.Now().After(deadline) {
			if lastStatusErr != "" {
				return nil, clierr.WrapErrorf(ErrWaitTimeout, "enrolled on %s, but the pen connection did not come up within %s (last status: %s).\n  Saved credentials were kept so this device is not orphaned; re-run hogman to retry, or run 'hogman leave %s' to remove it.\n  Log: %s", c.Zone, d, lastStatusErr, c.Zone, filepath.Join(state.StateDir(c.Zone), "agent.log"))
			}
			return nil, clierr.WrapErrorf(ErrWaitTimeout, "the pen connection did not come up within %s. Log: %s", d, filepath.Join(state.StateDir(c.Zone), "agent.log"))
		}
		select {
		case <-ctx.Done():
			return nil, clierr.Errorf("cancelled before the pen connection came up (saved credentials were kept; re-run the same command to resume)")
		case <-time.After(time.Second):
		}
	}
}
