package loopbackdns

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func TestIsLocalhostName(t *testing.T) {
	valid := []string{
		"localhost",
		"LOCALHOST",
		"localhost.",
		"app.localhost",
		"APP.LocalHost.",
		"a.b.c.localhost",
		"my-app-1.localhost",
	}
	for _, host := range valid {
		if !IsLocalhostName(host) {
			t.Errorf("IsLocalhostName(%q) = false, want true", host)
		}
	}

	invalid := []string{
		"",
		".",
		".localhost",
		"..localhost",
		"localhost..",
		"localhost.lan",
		"localhost.localdomain",
		"notlocalhost",
		"example.com",
		"-bad.localhost",
		"bad-.localhost",
		"bad_underscore.localhost",
		"bad space.localhost",
		"127.0.0.1",
		"::1",
		strings.Repeat("a", 64) + ".localhost",
	}
	for _, host := range invalid {
		if IsLocalhostName(host) {
			t.Errorf("IsLocalhostName(%q) = true, want false", host)
		}
	}
}

func TestLookupIPAddr(t *testing.T) {
	ctx := context.Background()
	for _, host := range []string{"localhost", "LOCALHOST.", "sub.localhost", "a.b.localhost."} {
		addrs, err := LookupIPAddr(ctx, host)
		if err != nil {
			t.Fatalf("LookupIPAddr(%q): unexpected error: %v", host, err)
		}
		if len(addrs) != 2 {
			t.Fatalf("LookupIPAddr(%q): got %d addrs, want 2 (%v)", host, len(addrs), addrs)
		}
		if addrs[0].IP.String() != "127.0.0.1" || addrs[1].IP.String() != "::1" {
			t.Fatalf("LookupIPAddr(%q) = %v, want [127.0.0.1 ::1]", host, addrs)
		}
	}

	for _, host := range []string{"example.com", "localhost.lan", "notlocalhost", ".localhost", "192.168.1.1"} {
		addrs, err := LookupIPAddr(ctx, host)
		if err == nil {
			t.Fatalf("LookupIPAddr(%q) = %v, want NXDOMAIN error", host, addrs)
		}
		var dnsErr *net.DNSError
		if !errors.As(err, &dnsErr) || !dnsErr.IsNotFound {
			t.Fatalf("LookupIPAddr(%q) err = %T (%v), want *net.DNSError with IsNotFound=true", host, err, err)
		}
	}

	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := LookupIPAddr(canceled, "localhost"); !errors.Is(err, context.Canceled) {
		t.Fatalf("LookupIPAddr(canceled) = %v, want context.Canceled", err)
	}
}

func TestBuildDNSResponseAndInMemoryResolver(t *testing.T) {
	query := func(t *testing.T, name string, qtype dnsmessage.Type) (dnsmessage.Header, []dnsmessage.Resource) {
		t.Helper()
		b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 0x1234, RecursionDesired: true})
		if err := b.StartQuestions(); err != nil {
			t.Fatal(err)
		}
		if err := b.Question(dnsmessage.Question{
			Name:  dnsmessage.MustNewName(name),
			Type:  qtype,
			Class: dnsmessage.ClassINET,
		}); err != nil {
			t.Fatal(err)
		}
		req, err := b.Finish()
		if err != nil {
			t.Fatal(err)
		}
		respBytes, err := buildDNSResponse(req)
		if err != nil {
			t.Fatal(err)
		}
		var p dnsmessage.Parser
		hdr, err := p.Start(respBytes)
		if err != nil {
			t.Fatal(err)
		}
		if err := p.SkipAllQuestions(); err != nil {
			t.Fatal(err)
		}
		ans, err := p.AllAnswers()
		if err != nil {
			t.Fatal(err)
		}
		return hdr, ans
	}

	// localhost. A -> 127.0.0.1
	hdr, ans := query(t, "localhost.", dnsmessage.TypeA)
	if hdr.RCode != dnsmessage.RCodeSuccess || hdr.RecursionAvailable {
		t.Fatalf("localhost. A header = %+v, want NOERROR and RecursionAvailable=false", hdr)
	}
	if len(ans) != 1 || ans[0].Body.(*dnsmessage.AResource).A != [4]byte{127, 0, 0, 1} {
		t.Fatalf("localhost. A answers = %+v", ans)
	}

	// sub.localhost. AAAA -> ::1
	hdr, ans = query(t, "sub.localhost.", dnsmessage.TypeAAAA)
	if hdr.RCode != dnsmessage.RCodeSuccess || len(ans) != 1 {
		t.Fatalf("sub.localhost. AAAA = (%+v, %+v)", hdr, ans)
	}
	if got := netip.AddrFrom16(ans[0].Body.(*dnsmessage.AAAAResource).AAAA); got != netip.MustParseAddr("::1") {
		t.Fatalf("sub.localhost. AAAA = %v, want ::1", got)
	}

	// Non-localhost -> NXDOMAIN, zero answers.
	for _, name := range []string{"localhost.lan.", "example.com.", "notlocalhost."} {
		hdr, ans := query(t, name, dnsmessage.TypeA)
		if hdr.RCode != dnsmessage.RCodeNameError || len(ans) != 0 {
			t.Fatalf("%s A = (rcode=%v, answers=%d), want NXDOMAIN with 0 answers", name, hdr.RCode, len(ans))
		}
	}

	// Verify net.Resolver end-to-end (non-forwarding, zero network sockets).
	r := NewResolver()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	addrs, err := r.LookupIPAddr(ctx, "sub.localhost")
	if err != nil {
		t.Fatalf("NewResolver().LookupIPAddr(sub.localhost): %v", err)
	}
	var sawV4, sawV6 bool
	for _, a := range addrs {
		if a.IP.String() == "127.0.0.1" {
			sawV4 = true
		}
		if a.IP.String() == "::1" {
			sawV6 = true
		}
	}
	if !sawV4 || !sawV6 {
		t.Fatalf("NewResolver().LookupIPAddr(sub.localhost) = %v, want both 127.0.0.1 and ::1", addrs)
	}
	if _, err := r.LookupIPAddr(ctx, "nonexistent.localhost.lan"); err == nil {
		t.Fatal("expected NXDOMAIN for nonexistent.localhost.lan")
	} else {
		var dnsErr *net.DNSError
		if !errors.As(err, &dnsErr) || !dnsErr.IsNotFound {
			t.Fatalf("expected *net.DNSError IsNotFound for nonexistent.localhost.lan, got %T (%v)", err, err)
		}
	}
}

func TestNewDialContext(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok:"+r.Host)
	}))
	defer srv.Close()
	_, port, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}

	tr := &http.Transport{
		Proxy:       nil,
		DialContext: NewDialContext(&net.Dialer{Timeout: 3 * time.Second}),
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{Timeout: 3 * time.Second, Transport: tr}

	for _, host := range []string{"localhost", "app.localhost", "127.0.0.1"} {
		resp, err := client.Get("http://" + net.JoinHostPort(host, port))
		if err != nil {
			t.Fatalf("GET http://%s:%s failed: %v", host, port, err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || !strings.HasPrefix(string(body), "ok:") {
			t.Fatalf("GET http://%s:%s = (%d, %q)", host, port, resp.StatusCode, string(body))
		}
	}

	// Refuses non-loopback IP and non-localhost names without touching the network.
	dial := NewDialContext(&net.Dialer{Timeout: time.Second})
	ctx := context.Background()
	for _, target := range []string{"8.8.8.8:80", "169.254.169.254:80", "example.com:80", "localhost.lan:80"} {
		conn, err := dial(ctx, "tcp", target)
		if err == nil {
			_ = conn.Close()
			t.Fatalf("dial(%q) unexpectedly succeeded", target)
		}
	}
}
