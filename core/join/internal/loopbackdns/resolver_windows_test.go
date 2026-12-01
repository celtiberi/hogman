//go:build windows

package loopbackdns

import (
	"bufio"
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestWindowsCommentedHostsLocalhostResolution verifies I-86 / #2309 on real
// Windows runners: even when the Windows hosts file has localhost commented out
// and Go runs with the pure-Go resolver (GODEBUG=netdns=go), loopbackdns
// resolves localhost and *.localhost strictly to 127.0.0.1 / ::1 and returns
// NXDOMAIN for non-localhost / search-domain names without forwarding upstream.
func TestWindowsCommentedHostsLocalhostResolution(t *testing.T) {
	if os.Getenv("HOGMAN_LOOPBACKDNS_NETDNS_SUBPROC") == "1" {
		runWindowsNetdnsGoAssertions(t)
		return
	}

	// Verify the Windows system hosts file convention (or fixture) where
	// localhost entries are commented out.
	sysRoot := os.Getenv("SystemRoot")
	if sysRoot != "" {
		hostsPath := filepath.Join(sysRoot, "System32", "drivers", "etc", "hosts")
		if b, err := os.ReadFile(hostsPath); err == nil {
			if hasUncommentedLocalhost(string(b)) {
				t.Logf("note: %s has an uncommented localhost entry; still verifying commented-out fixture + netdns=go", hostsPath)
			} else {
				t.Logf("confirmed %s has localhost commented out (stock Windows default)", hostsPath)
			}
		}
	}

	// Also verify our commented-out Windows hosts file fixture parser sanity.
	const stockWindowsHosts = "# Copyright (c) 1993-2009 Microsoft Corp.\r\n# localhost name resolution is handled within DNS itself.\r\n#\t127.0.0.1       localhost\r\n#\t::1             localhost\r\n"
	if hasUncommentedLocalhost(stockWindowsHosts) {
		t.Fatal("stock Windows hosts fixture unexpectedly parsed as uncommented")
	}

	// Re-exec this test under GODEBUG=netdns=go to exercise Go's pure-Go DNS
	// path on Windows directly.
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	cmd := exec.Command(exe, "-test.run=^TestWindowsCommentedHostsLocalhostResolution$", "-test.v")
	cmd.Env = append(os.Environ(), "GODEBUG=netdns=go", "HOGMAN_LOOPBACKDNS_NETDNS_SUBPROC=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("GODEBUG=netdns=go subprocess failed: %v\n%s", err, out)
	}
}

func runWindowsNetdnsGoAssertions(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// 1. Direct LookupIPAddr never consults Windows hosts or upstream DNS.
	for _, host := range []string{"localhost", "app.localhost", "sub.app.localhost."} {
		addrs, err := LookupIPAddr(ctx, host)
		if err != nil {
			t.Fatalf("LookupIPAddr(%q): %v", host, err)
		}
		if len(addrs) != 2 || addrs[0].IP.String() != "127.0.0.1" || addrs[1].IP.String() != "::1" {
			t.Fatalf("LookupIPAddr(%q) = %v, want [127.0.0.1 ::1]", host, addrs)
		}
	}
	if _, err := LookupIPAddr(ctx, "localhost.lan"); err == nil {
		t.Fatal("LookupIPAddr(localhost.lan) unexpectedly succeeded")
	} else {
		var dnsErr *net.DNSError
		if !errors.As(err, &dnsErr) || !dnsErr.IsNotFound {
			t.Fatalf("LookupIPAddr(localhost.lan) = %T (%v), want NXDOMAIN", err, err)
		}
	}

	// 2. Non-forwarding net.Resolver answers localhost and *.localhost under netdns=go
	//    without reading hosts or forwarding upstream.
	r := NewResolver()
	addrs, err := r.LookupIPAddr(ctx, "localhost")
	if err != nil {
		t.Fatalf("NewResolver().LookupIPAddr(localhost): %v", err)
	}
	if len(addrs) < 1 {
		t.Fatal("NewResolver().LookupIPAddr(localhost) returned no addresses")
	}
	for _, a := range addrs {
		if a.IP.String() != "127.0.0.1" && a.IP.String() != "::1" {
			t.Fatalf("NewResolver().LookupIPAddr(localhost) returned non-loopback %v", a.IP)
		}
	}
	subAddrs, err := r.LookupIPAddr(ctx, "winapp.localhost")
	if err != nil || len(subAddrs) != 2 {
		t.Fatalf("NewResolver().LookupIPAddr(winapp.localhost) = (%v, %v), want 2 loopback addrs", subAddrs, err)
	}
	if _, err := r.LookupIPAddr(ctx, "localhost.lan"); err == nil {
		t.Fatal("NewResolver().LookupIPAddr(localhost.lan) unexpectedly succeeded")
	}
}

func hasUncommentedLocalhost(contents string) bool {
	sc := bufio.NewScanner(strings.NewReader(contents))
	for sc.Scan() {
		line := sc.Text()
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = line[:idx]
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		for _, name := range fields[1:] {
			if strings.EqualFold(name, "localhost") {
				return true
			}
		}
	}
	return false
}
