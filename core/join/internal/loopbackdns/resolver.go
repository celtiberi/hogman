// Package loopbackdns provides a non-forwarding localhost / *.localhost
// resolver and loopback-only dialer (I-86 / #2309).
//
// Under Go's pure-Go DNS resolver, Windows' default hosts file comments out
// localhost, which can cause localhost lookups to leak to upstream DNS or
// expand via DHCP search domains (such as localhost.lan). This package answers
// localhost and *.localhost strictly with 127.0.0.1 and ::1, returns NXDOMAIN
// for every other name, never forwards queries upstream, and never applies
// search-domain expansion.
package loopbackdns

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// IsLocalhostName reports whether host is "localhost" or a valid subdomain of
// "localhost" (RFC 6761), case-insensitively, allowing at most one trailing dot.
func IsLocalhostName(host string) bool {
	if host == "" {
		return false
	}
	name := host
	if strings.HasSuffix(name, ".") {
		name = name[:len(name)-1]
	}
	if name == "" || len(name) > 253 {
		return false
	}
	lower := strings.ToLower(name)
	if lower != "localhost" && !strings.HasSuffix(lower, ".localhost") {
		return false
	}
	labels := strings.Split(lower, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
				return false
			}
		}
	}
	return true
}

// LookupIPAddr resolves localhost and *.localhost strictly to 127.0.0.1 and ::1
// without reading OS hosts files, expanding search domains, or forwarding any
// query to upstream DNS. Every other hostname returns a *net.DNSError with
// IsNotFound set (NXDOMAIN).
func LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if IsLocalhostName(host) {
		return []net.IPAddr{
			{IP: net.IPv4(127, 0, 0, 1)},
			{IP: append(net.IP(nil), net.IPv6loopback...)},
		}, nil
	}
	return nil, &net.DNSError{
		Err:        "no such host",
		Name:       host,
		IsNotFound: true,
	}
}

// NewDialContext returns a DialContext function that dials only loopback IP
// literals and localhost / *.localhost (resolved via LookupIPAddr without ever
// querying OS hosts files or upstream DNS). Any non-loopback IP or non-localhost
// hostname fails closed.
func NewDialContext(base *net.Dialer) func(ctx context.Context, network, addr string) (net.Conn, error) {
	d := base
	if d == nil {
		d = &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		if ip, err := netip.ParseAddr(host); err == nil {
			unmapped := ip.Unmap()
			if !unmapped.IsLoopback() {
				return nil, fmt.Errorf("loopbackdns: refusing non-loopback address %q", host)
			}
			target := unmapped.String()
			if ip.Zone() != "" {
				target = ip.String()
			}
			return d.DialContext(ctx, network, net.JoinHostPort(target, port))
		}
		addrs, err := LookupIPAddr(ctx, host)
		if err != nil {
			return nil, err
		}
		var lastErr error
		tried := false
		for _, a := range addrs {
			if strings.HasSuffix(network, "4") && a.IP.To4() == nil {
				continue
			}
			if strings.HasSuffix(network, "6") && a.IP.To4() != nil {
				continue
			}
			tried = true
			conn, err := d.DialContext(ctx, network, net.JoinHostPort(a.IP.String(), port))
			if err == nil {
				return conn, nil
			}
			lastErr = err
		}
		if !tried {
			return nil, fmt.Errorf("loopbackdns: no matching address family for %q on %s", host, network)
		}
		return nil, lastErr
	}
}

// NewResolver returns a pure-Go *net.Resolver backed by an in-memory
// non-forwarding DNS responder (zero network sockets). It answers A/AAAA
// queries for localhost. and *.localhost. with 127.0.0.1 and ::1, and returns
// NXDOMAIN (RCodeNameError) for all other names. Note that Go's stdlib
// net.Resolver still checks the OS hosts file before dialing when using
// files-then-DNS lookup order; callers enforcing strict loopback resolution
// independent of OS hosts files should use LookupIPAddr or NewDialContext
// directly.
func NewResolver() *net.Resolver {
	return &net.Resolver{
		PreferGo:     true,
		StrictErrors: true,
		Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			clientConn, serverConn := net.Pipe()
			// net.Pipe does not implement net.PacketConn, so Go's net.Resolver
			// always uses RFC 1035 2-byte length-prefixed stream framing on it.
			go serveInMemoryDNS(serverConn)
			return clientConn, nil
		},
	}
}

func serveInMemoryDNS(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	for {
		req, err := readDNSFrame(conn)
		if err != nil {
			return
		}
		resp, err := buildDNSResponse(req)
		if err != nil {
			return
		}
		if err := writeDNSFrame(conn, resp); err != nil {
			return
		}
	}
}

func readDNSFrame(r io.Reader) ([]byte, error) {
	var lenBuf [2]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(lenBuf[:]))
	if n == 0 || n > 4096 {
		return nil, errors.New("invalid DNS frame length")
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

func writeDNSFrame(w io.Writer, msg []byte) error {
	if len(msg) > 65535 {
		return errors.New("DNS response exceeds uint16 frame size")
	}
	var lenBuf [2]byte
	binary.BigEndian.PutUint16(lenBuf[:], uint16(len(msg)))
	if _, err := w.Write(lenBuf[:]); err != nil {
		return err
	}
	_, err := w.Write(msg)
	return err
}

func buildDNSResponse(req []byte) ([]byte, error) {
	var p dnsmessage.Parser
	hdr, err := p.Start(req)
	if err != nil {
		return nil, err
	}
	q, err := p.Question()
	if err != nil {
		return nil, err
	}

	respHdr := dnsmessage.Header{
		ID:                 hdr.ID,
		Response:           true,
		Authoritative:      true,
		RecursionDesired:   hdr.RecursionDesired,
		RecursionAvailable: false,
		RCode:              dnsmessage.RCodeNameError, // NXDOMAIN by default
	}

	local := IsLocalhostName(q.Name.String())
	if local {
		respHdr.RCode = dnsmessage.RCodeSuccess
	}

	b := dnsmessage.NewBuilder(make([]byte, 0, 128), respHdr)
	if err := b.StartQuestions(); err != nil {
		return nil, err
	}
	if err := b.Question(q); err != nil {
		return nil, err
	}
	if local && (q.Class == dnsmessage.ClassINET || q.Class == dnsmessage.ClassANY) {
		if err := b.StartAnswers(); err != nil {
			return nil, err
		}
		rh := dnsmessage.ResourceHeader{
			Name:  q.Name,
			Class: dnsmessage.ClassINET,
			TTL:   60,
		}
		switch q.Type {
		case dnsmessage.TypeA:
			rh.Type = dnsmessage.TypeA
			if err := b.AResource(rh, dnsmessage.AResource{A: [4]byte{127, 0, 0, 1}}); err != nil {
				return nil, err
			}
		case dnsmessage.TypeAAAA:
			rh.Type = dnsmessage.TypeAAAA
			if err := b.AAAAResource(rh, dnsmessage.AAAAResource{AAAA: [16]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}}); err != nil {
				return nil, err
			}
		}
	}
	return b.Finish()
}
