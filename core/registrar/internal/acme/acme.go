package acme

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/mail"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/caddyserver/certmagic"
	"github.com/libdns/libdns"
	"github.com/mholt/acmez/v3"
	"github.com/mholt/acmez/v3/acme"
	"go.uber.org/zap"
)

// TXTValueRE matches a valid ACME DNS-01 challenge TXT token.
var TXTValueRE = regexp.MustCompile(`^[A-Za-z0-9_-]{16,128}$`)

// ChallengeError is returned when the host's challenge DNS service is
// unreachable or responds with a non-2xx HTTP status.
type ChallengeError struct {
	Status     int
	Msg        string
	RetryAfter int
}

func (e *ChallengeError) Error() string { return e.Msg }

// EABPair holds one single-use External Account Binding credential returned by
// the challenge DNS service for registering a fallback ACME account.
type EABPair struct {
	KID        string `json:"kid"`
	HMACB64URL string `json:"hmac_b64url"`
	// Contact is the operator's address for the fallback account (Google
	// requires one). Set by the host, never a member's address.
	Contact string `json:"contact,omitempty"`
}

// fallbackContact turns the operator contact handed out with a fallback EAB
// into an ACME contact URI. Google refuses accounts without a contact; the
// primary CA's accounts stay without one. Anything that isn't a plain address
// is dropped rather than sent.
func fallbackContact(addr string) []string {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return nil
	}
	a, err := mail.ParseAddress(addr)
	if err != nil || a.Name != "" || a.Address != addr {
		return nil
	}
	return []string{"mailto:" + addr}
}

// Backend talks to the host's challenge DNS service (or a test stub) to
// write/remove DNS-01 TXT records and lazily mint single-use fallback EAB pairs.
type Backend interface {
	SetTXT(ctx context.Context, fqdn, value string) error
	DeleteTXT(ctx context.Context, fqdn, value string) error
	MintEAB(ctx context.Context) (*EABPair, error)
}

// PrecheckBackend is an optional extension of Backend that checks whether
// challenge-dns will accept a DNS-01 TXT record for fqdn BEFORE creating an
// ACME order, preventing local rate-limit or free-pool refusals from burning
// Let's Encrypt failed-authorization limits (I-73).
type PrecheckBackend interface {
	CheckTXT(ctx context.Context, fqdn string) error
}

// HomeCertStatus summarizes non-sensitive home.<zone> TLS certificate readiness
// for /hogman/v1/network so clients and the /join page can explain capacity or
// issuance waits instead of leaving users with a raw TLS handshake failure.
type HomeCertStatus struct {
	State         string `json:"state"`                     // "issuing" | "capacity_wait" | "rate_limited"
	RetryAfterSec int    `json:"retry_after_sec,omitempty"` // remaining seconds until next attempt
}

// ChallengeDNSClient implements Backend over the challenge DNS HTTP API
// (either Unix domain socket via unix:///path or unix:/path, or http(s)://...).
type ChallengeDNSClient struct {
	baseURL string
	token   string
	http    *http.Client
}

var _ Backend = (*ChallengeDNSClient)(nil)
var _ PrecheckBackend = (*ChallengeDNSClient)(nil)

// NewChallengeDNSClient builds a client from CHALLENGE_DNS_URL and token.
func NewChallengeDNSClient(baseURL, token string) (*ChallengeDNSClient, error) {
	baseURL = strings.TrimSpace(baseURL)
	if baseURL == "" {
		return nil, errors.New("challenge DNS URL is empty")
	}
	token = strings.TrimSpace(token)
	if token == "" {
		return nil, errors.New("challenge DNS token is empty")
	}

	var normalizedBase string
	var client *http.Client

	switch {
	case strings.HasPrefix(baseURL, "unix://"), strings.HasPrefix(baseURL, "unix:"):
		sockPath := strings.TrimPrefix(strings.TrimPrefix(baseURL, "unix://"), "unix:")
		if sockPath == "" {
			return nil, fmt.Errorf("invalid unix socket URL %q", baseURL)
		}
		normalizedBase = "http://unix"
		client = newUnixHTTPClient(sockPath, 15*time.Second)
	default:
		u, err := url.Parse(baseURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return nil, fmt.Errorf("invalid challenge DNS URL %q", baseURL)
		}
		normalizedBase = strings.TrimRight(u.String(), "/")
		client = &http.Client{Timeout: 15 * time.Second}
	}

	return &ChallengeDNSClient{
		baseURL: normalizedBase,
		token:   token,
		http:    client,
	}, nil
}

func newUnixHTTPClient(sockPath string, timeout time.Duration) *http.Client {
	dialer := &net.Dialer{Timeout: timeout}
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			DisableKeepAlives: true,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return dialer.DialContext(ctx, "unix", sockPath)
			},
		},
	}
}

func normalizeFQDN(fqdn string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(fqdn)), ".")
}

func (c *ChallengeDNSClient) doJSON(ctx context.Context, method, path string, in, out any, okCodes ...int) error {
	var body io.Reader
	if in != nil {
		raw, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return &ChallengeError{Status: http.StatusServiceUnavailable, Msg: fmt.Sprintf("challenge DNS unavailable: %v", err)}
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 16<<10))
	if err != nil {
		return &ChallengeError{Status: http.StatusServiceUnavailable, Msg: fmt.Sprintf("reading challenge DNS response: %v", err)}
	}

	for _, code := range okCodes {
		if resp.StatusCode == code {
			if out != nil && len(bytes.TrimSpace(respBytes)) > 0 {
				if err := json.Unmarshal(respBytes, out); err != nil {
					return fmt.Errorf("challenge DNS invalid JSON: %w", err)
				}
			}
			return nil
		}
	}

	msg := strings.TrimSpace(string(respBytes))
	var apiErr struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(respBytes, &apiErr) == nil && apiErr.Error != "" {
		msg = apiErr.Error
	}
	if msg == "" {
		msg = http.StatusText(resp.StatusCode)
	}
	retryAfter := 0
	if raw := strings.TrimSpace(resp.Header.Get("Retry-After")); raw != "" {
		if secs, err := strconv.Atoi(raw); err == nil && secs > 0 {
			retryAfter = secs
		}
	}
	return &ChallengeError{Status: resp.StatusCode, Msg: msg, RetryAfter: retryAfter}
}

func (c *ChallengeDNSClient) CheckTXT(ctx context.Context, fqdn string) error {
	payload := struct {
		FQDN string `json:"fqdn"`
	}{FQDN: normalizeFQDN(fqdn)}
	err := c.doJSON(ctx, http.MethodPost, "/v1/check", payload, nil, http.StatusOK)
	if err != nil {
		// Older challenge-dns servers without POST /v1/check return 404/405:
		// fall back to direct ACME (Run still enforces 429 backoff on SetTXT).
		var cerr *ChallengeError
		if errors.As(err, &cerr) && (cerr.Status == http.StatusNotFound || cerr.Status == http.StatusMethodNotAllowed) {
			return nil
		}
		return err
	}
	return nil
}

func (c *ChallengeDNSClient) SetTXT(ctx context.Context, fqdn, value string) error {
	payload := struct {
		FQDN  string `json:"fqdn"`
		Value string `json:"value"`
	}{FQDN: normalizeFQDN(fqdn), Value: value}
	return c.doJSON(ctx, http.MethodPost, "/v1/txt", payload, nil, http.StatusCreated, http.StatusOK)
}

func (c *ChallengeDNSClient) DeleteTXT(ctx context.Context, fqdn, value string) error {
	payload := struct {
		FQDN  string `json:"fqdn"`
		Value string `json:"value"`
	}{FQDN: normalizeFQDN(fqdn), Value: value}
	return c.doJSON(ctx, http.MethodDelete, "/v1/txt", payload, nil, http.StatusNoContent, http.StatusOK)
}

func (c *ChallengeDNSClient) MintEAB(ctx context.Context) (*EABPair, error) {
	var pair EABPair
	if err := c.doJSON(ctx, http.MethodPost, "/v1/eab", nil, &pair, http.StatusCreated, http.StatusOK); err != nil {
		return nil, err
	}
	if strings.TrimSpace(pair.KID) == "" || strings.TrimSpace(pair.HMACB64URL) == "" {
		return nil, &ChallengeError{Status: http.StatusBadGateway, Msg: "challenge DNS returned incomplete EAB credentials"}
	}
	return &pair, nil
}

// ChallengeDNSProvider adapts Backend to libdns interfaces for certmagic DNS-01.
type ChallengeDNSProvider struct {
	Backend Backend
}

func (p *ChallengeDNSProvider) AppendRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	out := make([]libdns.Record, 0, len(recs))
	type createdRec struct{ fqdn, value string }
	var created []createdRec

	for _, r := range recs {
		rr := r.RR()
		if !strings.EqualFold(rr.Type, "TXT") {
			return nil, fmt.Errorf("challenge DNS provider supports TXT records only, got %q", rr.Type)
		}
		fqdn := normalizeFQDN(libdns.AbsoluteName(rr.Name, zone))
		if err := p.Backend.SetTXT(ctx, fqdn, rr.Data); err != nil {
			for _, prev := range created {
				_ = p.Backend.DeleteTXT(context.Background(), prev.fqdn, prev.value)
			}
			return nil, err
		}
		created = append(created, createdRec{fqdn: fqdn, value: rr.Data})
		out = append(out, libdns.TXT{Name: rr.Name, TTL: rr.TTL, Text: rr.Data})
	}
	return out, nil
}

func (p *ChallengeDNSProvider) DeleteRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	out := make([]libdns.Record, 0, len(recs))
	for _, r := range recs {
		rr := r.RR()
		if !strings.EqualFold(rr.Type, "TXT") {
			continue
		}
		fqdn := normalizeFQDN(libdns.AbsoluteName(rr.Name, zone))
		err := p.Backend.DeleteTXT(ctx, fqdn, rr.Data)
		if err != nil {
			var cerr *ChallengeError
			if !errors.As(err, &cerr) || cerr.Status != http.StatusNotFound {
				return out, err
			}
		}
		out = append(out, libdns.TXT{Name: rr.Name, TTL: rr.TTL, Text: rr.Data})
	}
	return out, nil
}

// dnsStepError marks errors originating from DNS record setup or propagation checks
// so failover logic never switches CAs when our own DNS is broken.
type dnsStepError struct{ err error }

func (e dnsStepError) Error() string { return e.err.Error() }
func (e dnsStepError) Unwrap() error { return e.err }

// precheckRefusalError marks a refusal from challenge-dns POST /v1/check BEFORE
// any ACME order was created (zero Let's Encrypt quota spent).
type precheckRefusalError struct{ err error }

func (e precheckRefusalError) Error() string { return e.err.Error() }
func (e precheckRefusalError) Unwrap() error { return e.err }

type dns01GateSolver struct {
	inner acmez.Solver
}

func (s dns01GateSolver) Present(ctx context.Context, ch acme.Challenge) error {
	if err := s.inner.Present(ctx, ch); err != nil {
		return dnsStepError{err: err}
	}
	return nil
}

func (s dns01GateSolver) Wait(ctx context.Context, ch acme.Challenge) error {
	if waiter, ok := s.inner.(acmez.Waiter); ok {
		if err := waiter.Wait(ctx, ch); err != nil {
			return dnsStepError{err: err}
		}
	}
	return nil
}

func (s dns01GateSolver) CleanUp(ctx context.Context, ch acme.Challenge) error {
	return s.inner.CleanUp(ctx, ch)
}

// isDuplicateCertRateLimitProblem reports whether an ACME problem is Let's
// Encrypt's "New Certificates per Exact Set of Identifiers" (duplicate
// certificate) 429 limit. Per https://letsencrypt.org/docs/rate-limits/, this
// limit is 5 certs/7d per exact identifier set and cannot be bypassed by
// retrying or failing over to the shared fallback CA.
func isDuplicateCertRateLimitProblem(prob acme.Problem) bool {
	if isDuplicateCertRateLimitDetail(prob.Detail) {
		return true
	}
	for _, sub := range prob.Subproblems {
		if isDuplicateCertRateLimitDetail(sub.Detail) {
			return true
		}
	}
	return false
}

func isDuplicateCertRateLimitDetail(detail string) bool {
	d := strings.ToLower(detail)
	return strings.Contains(d, "exact set of identifiers") || strings.Contains(d, "exact set of domains")
}

func isDuplicateCertRateLimitErr(err error) bool {
	var prob acme.Problem
	return errors.As(err, &prob) && isDuplicateCertRateLimitProblem(prob)
}

func isTooManyFailedAuthDetail(detail string) bool {
	return strings.Contains(strings.ToLower(detail), "too many failed authorizations")
}

func isTooManyFailedAuthProblem(prob acme.Problem) bool {
	if isTooManyFailedAuthDetail(prob.Detail) {
		return true
	}
	for _, sub := range prob.Subproblems {
		if isTooManyFailedAuthDetail(sub.Detail) {
			return true
		}
	}
	return false
}

func isTooManyFailedAuthErr(err error) bool {
	var prob acme.Problem
	return errors.As(err, &prob) && isTooManyFailedAuthProblem(prob)
}

const (
	duplicateCertMinRetryDelay   = time.Hour
	duplicateCertMaxRetryDelay   = 48 * time.Hour
	precheck429MinRetryDelay     = time.Minute
	precheck429DefaultRetryDelay = 5 * time.Minute
	precheck429MaxRetryDelay     = 15 * time.Minute
	txt429MinRetryDelay          = 15 * time.Minute
	txt429DefaultRetryDelay      = 30 * time.Minute
	txt429MaxRetryDelay          = 6 * time.Hour
)

func clampDuration(d, minD, maxD time.Duration) time.Duration {
	if d < minD {
		return minD
	}
	if d > maxD {
		return maxD
	}
	return d
}

// retryDelayForAttempt classifies a certificate issuance error into a bounded
// wait duration and non-sensitive HomeCertStatus state so local challenge-dns
// 429 refusals and CA failed-authorization limits NEVER hammer Let's Encrypt
// in a 2s/4s/8s retry loop (I-73).
func retryDelayForAttempt(err error, fallbackDelay time.Duration, now time.Time) (wait time.Duration, state string, fixedBackoff bool) {
	var preErr precheckRefusalError
	if errors.As(err, &preErr) {
		var cerr *ChallengeError
		if errors.As(err, &cerr) && cerr.Status == http.StatusTooManyRequests {
			d := precheck429DefaultRetryDelay
			if cerr.RetryAfter > 0 {
				d = time.Duration(cerr.RetryAfter) * time.Second
			}
			// Local POST /v1/check spent zero LE quota; poll at most every 15m so
			// plan upgrades or rolling-window openings recover promptly.
			return clampDuration(d, precheck429MinRetryDelay, precheck429MaxRetryDelay), "capacity_wait", true
		}
	}
	var cerr *ChallengeError
	if errors.As(err, &cerr) && cerr.Status == http.StatusTooManyRequests {
		d := txt429DefaultRetryDelay
		if cerr.RetryAfter > 0 {
			d = time.Duration(cerr.RetryAfter) * time.Second
		}
		// An ACME order was already created before challenge-dns refused SetTXT;
		// back off >=15m so we never trigger LE's 5 failed authorizations / 1h limit.
		return clampDuration(d, txt429MinRetryDelay, txt429MaxRetryDelay), "capacity_wait", true
	}
	if isDuplicateCertRateLimitErr(err) {
		return duplicateCertRetryDelay(err, now), "rate_limited", true
	}
	if isTooManyFailedAuthErr(err) {
		d := txt429DefaultRetryDelay
		var prob acme.Problem
		if errors.As(err, &prob) {
			if parsed, ok := parseRetryAfterFromDetail(prob.Detail, now); ok {
				d = parsed
			} else {
				for _, sub := range prob.Subproblems {
					if parsed, ok := parseRetryAfterFromDetail(sub.Detail, now); ok {
						d = parsed
						break
					}
				}
			}
		}
		return clampDuration(d, txt429MinRetryDelay, txt429MaxRetryDelay), "rate_limited", true
	}
	return fallbackDelay, "issuing", false
}

// duplicateCertRetryDelay extracts any CA-provided "retry after <timestamp>"
// hint from a duplicate-certificate ACME problem and clamps it to [1h, 48h].
func duplicateCertRetryDelay(err error, now time.Time) time.Duration {
	var prob acme.Problem
	if errors.As(err, &prob) {
		if d, ok := parseRetryAfterFromDetail(prob.Detail, now); ok {
			return clampDuplicateRetryDelay(d)
		}
		for _, sub := range prob.Subproblems {
			if d, ok := parseRetryAfterFromDetail(sub.Detail, now); ok {
				return clampDuplicateRetryDelay(d)
			}
		}
	}
	return duplicateCertMinRetryDelay
}

func clampDuplicateRetryDelay(d time.Duration) time.Duration {
	if d < duplicateCertMinRetryDelay {
		return duplicateCertMinRetryDelay
	}
	if d > duplicateCertMaxRetryDelay {
		return duplicateCertMaxRetryDelay
	}
	return d
}

var retryAfterDetailRE = regexp.MustCompile(`(?i)retry after\s+([0-9]{4}-[0-9]{2}-[0-9]{2}[ T][0-9]{2}:[0-9]{2}:[0-9]{2}(?:\s*UTC|Z|[+-][0-9]{2}:[0-9]{2}))`)

func parseRetryAfterFromDetail(detail string, now time.Time) (time.Duration, bool) {
	m := retryAfterDetailRE.FindStringSubmatch(detail)
	if len(m) < 2 {
		return 0, false
	}
	raw := strings.TrimSpace(m[1])
	for _, layout := range []string{"2006-01-02 15:04:05 MST", time.RFC3339} {
		if ts, err := time.Parse(layout, raw); err == nil {
			if d := ts.Sub(now); d > 0 {
				return d, true
			}
			return 0, false
		}
	}
	return 0, false
}

// shouldFailoverACME returns true only when an ACME failure points to rate
// limiting, CA 5xx responses, or CA transport/outage failures — never when our
// DNS challenge setup/validation fails or when the CA reports a duplicate
// certificate ("exact set of identifiers") limit.
func shouldFailoverACME(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) {
		return false
	}
	var preErr precheckRefusalError
	if errors.As(err, &preErr) {
		return false
	}
	var dnsErr dnsStepError
	if errors.As(err, &dnsErr) {
		return false
	}
	var prob acme.Problem
	if errors.As(err, &prob) {
		if isDuplicateCertRateLimitProblem(prob) || isTooManyFailedAuthProblem(prob) {
			return false
		}
		if prob.Status == http.StatusTooManyRequests || prob.Status >= 500 || strings.HasSuffix(prob.Type, ":rateLimited") {
			return true
		}
		for _, sub := range prob.Subproblems {
			if sub.Status == http.StatusTooManyRequests || sub.Status >= 500 || strings.HasSuffix(sub.Type, ":rateLimited") {
				return true
			}
		}
		return false
	}
	var netErr net.Error
	if errors.As(err, &netErr) {
		return true
	}
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		return !errors.Is(urlErr.Err, context.Canceled)
	}
	return false
}

// HomeConfig configures certificate issuance and renewal for home.<zone> (or a
// custom Host such as *.gate.<domain>).
type HomeConfig struct {
	Zone               string
	Host               string      // the name to certify; default home.<Zone>
	FileBase           string      // files written are <FileBase>.crt and <FileBase>.key; default "home"
	KeyMode            os.FileMode // file mode for <FileBase>.key; default 0600 (allowed: 0600 or 0640)
	HomeTLSDir         string
	StorageDir         string
	PrimaryCA          string
	FallbackCA         string
	Email              string
	CARootFile         string
	Resolvers          []string
	PropagationDelay   time.Duration
	PropagationTimeout time.Duration
	Backend            Backend
	DNSProvider        certmagic.DNSProvider // overrides Backend if set (self-hosted libdns)
	IsRenewOnly        func() bool           // optional: when true, reuse unexpired cert & cap to 1 issuance
	Logger             *slog.Logger
}

// HomeCertManager obtains and renews home.<zone> via CertMagic and writes
// <FileBase>.crt / <FileBase>.key atomically into HomeTLSDir.
type HomeCertManager struct {
	cfg        HomeConfig
	host       string
	storage    certmagic.Storage
	solver     acmez.Solver
	roots      *x509.CertPool
	zapLogger  *zap.Logger
	slog       *slog.Logger
	cache      *certmagic.Cache
	stopOnce   sync.Once // Run and Close both stop the cache; certmagic panics on a second Stop
	primaryCfg *certmagic.Config
	primaryIss *certmagic.ACMEIssuer

	fallbackCfg *certmagic.Config
	fallbackIss *certmagic.ACMEIssuer

	syncMu          sync.Mutex
	renewMu         sync.Mutex
	certMu          sync.RWMutex
	currentCert     *tls.Certificate
	statusMu        sync.RWMutex
	waitState       string
	waitRetryAt     time.Time
	failoverCh      chan struct{}
	lastCertPEM     []byte
	lastKeyPEM      []byte
	renewWakeIssued bool
}

// NewHomeCertManager builds a certificate manager for cfg.Host (or home.<cfg.Zone>).
func NewHomeCertManager(cfg HomeConfig) (*HomeCertManager, error) {
	cfg.Zone = normalizeFQDN(cfg.Zone)
	cfg.Host = normalizeFQDN(cfg.Host)
	if cfg.Zone == "" && cfg.Host == "" {
		return nil, errors.New("acme: zone is empty")
	}
	host := cfg.Host
	if host == "" {
		host = "home." + cfg.Zone
	}
	if cfg.FileBase == "" {
		cfg.FileBase = "home"
	}
	if cfg.KeyMode == 0 {
		cfg.KeyMode = 0o600
	} else if cfg.KeyMode != 0o600 && cfg.KeyMode != 0o640 {
		return nil, fmt.Errorf("acme: unsupported KeyMode %04o (want 0600 or 0640)", cfg.KeyMode)
	}
	if cfg.HomeTLSDir == "" {
		return nil, errors.New("acme: HOME_TLS_DIR is empty")
	}
	if cfg.StorageDir == "" {
		cfg.StorageDir = "/var/lib/registrar/acme"
	}
	if cfg.PrimaryCA == "" {
		cfg.PrimaryCA = certmagic.LetsEncryptProductionCA
	}
	if len(cfg.Resolvers) == 0 {
		cfg.Resolvers = []string{"1.1.1.1:53", "8.8.8.8:53"}
	}
	provider := cfg.DNSProvider
	if provider == nil {
		if cfg.Backend == nil {
			return nil, errors.New("acme: neither Backend nor DNSProvider is configured")
		}
		provider = &ChallengeDNSProvider{Backend: cfg.Backend}
	}
	if err := os.MkdirAll(cfg.HomeTLSDir, 0o750); err != nil {
		return nil, fmt.Errorf("create HOME_TLS_DIR: %w", err)
	}
	if err := os.MkdirAll(cfg.StorageDir, 0o700); err != nil {
		return nil, fmt.Errorf("create ACME storage dir: %w", err)
	}

	var roots *x509.CertPool
	if cfg.CARootFile != "" {
		raw, err := os.ReadFile(cfg.CARootFile)
		if err != nil {
			return nil, fmt.Errorf("read ACME_CA_ROOT %s: %w", cfg.CARootFile, err)
		}
		roots = x509.NewCertPool()
		if !roots.AppendCertsFromPEM(raw) {
			return nil, fmt.Errorf("ACME_CA_ROOT %s contains no valid PEM certificates", cfg.CARootFile)
		}
	}

	sl := cfg.Logger
	if sl == nil {
		sl = slog.Default()
	}
	zlog := zap.NewNop()
	m := &HomeCertManager{
		cfg:     cfg,
		host:    host,
		storage: &certmagic.FileStorage{Path: cfg.StorageDir},
		solver: dns01GateSolver{
			inner: &certmagic.DNS01Solver{
				DNSManager: certmagic.DNSManager{
					DNSProvider:        provider,
					TTL:                60 * time.Second,
					PropagationDelay:   cfg.PropagationDelay,
					PropagationTimeout: cfg.PropagationTimeout,
					Resolvers:          cfg.Resolvers,
					Logger:             zlog,
				},
			},
		},
		roots:      roots,
		zapLogger:  zlog,
		slog:       sl,
		failoverCh: make(chan struct{}, 1),
	}

	m.cache = certmagic.NewCache(certmagic.CacheOptions{
		GetConfigForCert: m.getConfigForCert,
		Logger:           zlog,
	})
	m.primaryCfg, m.primaryIss = m.newManagedConfig(cfg.PrimaryCA, false)
	if cfg.FallbackCA != "" {
		m.fallbackCfg, m.fallbackIss = m.newManagedConfig(cfg.FallbackCA, cfg.Backend != nil)
	}
	if pair, err := tls.LoadX509KeyPair(
		filepath.Join(cfg.HomeTLSDir, cfg.FileBase+".crt"),
		filepath.Join(cfg.HomeTLSDir, cfg.FileBase+".key"),
	); err == nil {
		p := pair
		m.currentCert = &p
	}
	return m, nil
}

// Host returns the managed certificate hostname (e.g. home.<zone> or *.gate.<domain>).
func (m *HomeCertManager) Host() string { return m.host }

// Status returns nil once a valid certificate is loaded, or a non-sensitive
// HomeCertStatus describing why the initial certificate is not ready yet.
func (m *HomeCertManager) Status() *HomeCertStatus {
	if _, err := m.GetCertificate(nil); err == nil {
		return nil
	}
	m.statusMu.RLock()
	st := m.waitState
	retryAt := m.waitRetryAt
	m.statusMu.RUnlock()
	if st == "" {
		st = "issuing"
	}
	out := &HomeCertStatus{State: st}
	if !retryAt.IsZero() {
		if rem := time.Until(retryAt); rem > 0 {
			out.RetryAfterSec = int((rem + time.Second - 1) / time.Second)
		}
	}
	return out
}

func (m *HomeCertManager) setWaitStatus(state string, retryAt time.Time) {
	m.statusMu.Lock()
	m.waitState = state
	m.waitRetryAt = retryAt
	m.statusMu.Unlock()
}

func (m *HomeCertManager) clearWaitStatus() {
	m.statusMu.Lock()
	m.waitState = ""
	m.waitRetryAt = time.Time{}
	m.statusMu.Unlock()
}

func (m *HomeCertManager) precheckDNS(ctx context.Context) error {
	if m.cfg.DNSProvider != nil || m.cfg.Backend == nil {
		return nil
	}
	pb, ok := m.cfg.Backend.(PrecheckBackend)
	if !ok {
		return nil
	}
	challengeHost := strings.TrimPrefix(m.host, "*.")
	if err := pb.CheckTXT(ctx, "_acme-challenge."+challengeHost); err != nil {
		return precheckRefusalError{err: err}
	}
	return nil
}

// GetCertificate returns the currently active TLS certificate for home.<zone>,
// updated in memory whenever HomeCertManager issues or renews a certificate.
func (m *HomeCertManager) GetCertificate(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
	m.certMu.RLock()
	cert := m.currentCert
	m.certMu.RUnlock()
	if cert != nil {
		return cert, nil
	}
	pair, err := tls.LoadX509KeyPair(
		filepath.Join(m.cfg.HomeTLSDir, m.cfg.FileBase+".crt"),
		filepath.Join(m.cfg.HomeTLSDir, m.cfg.FileBase+".key"),
	)
	if err != nil {
		return nil, fmt.Errorf("home TLS certificate not ready yet: %w", err)
	}
	p := pair
	m.certMu.Lock()
	if m.currentCert == nil {
		m.currentCert = &p
	}
	cert = m.currentCert
	m.certMu.Unlock()
	return cert, nil
}

// Close stops the certificate cache. Safe to call more than once, and after Run.
func (m *HomeCertManager) Close() {
	m.stopOnce.Do(func() {
		if m.cache != nil {
			m.cache.Stop()
		}
	})
}

func (m *HomeCertManager) newManagedConfig(caURL string, withEAB bool) (*certmagic.Config, *certmagic.ACMEIssuer) {
	var cfg *certmagic.Config
	onEvent := func(ctx context.Context, event string, data map[string]any) error {
		switch event {
		case "cert_obtained":
			certPath, _ := data["certificate_path"].(string)
			keyPath, _ := data["private_key_path"].(string)
			if certPath != "" && keyPath != "" {
				if err := m.exportFromStorageKeys(ctx, certPath, keyPath); err != nil {
					m.slog.Warn("acme: export home certificate failed", "event", event, "host", m.host, "err", err)
				}
			}
		case "cert_failed":
			renewal, _ := data["renewal"].(bool)
			errVal, _ := data["error"].(error)
			if renewal && caURL == m.cfg.PrimaryCA && m.fallbackCfg != nil && shouldFailoverACME(errVal) {
				select {
				case m.failoverCh <- struct{}{}:
				default:
				}
			}
		}
		return nil
	}

	cfg = certmagic.New(m.cache, certmagic.Config{
		Storage:   m.storage,
		KeySource: certmagic.StandardKeyGenerator{KeyType: certmagic.P384},
		OnEvent:   onEvent,
		Logger:    m.zapLogger,
	})

	tmpl := certmagic.ACMEIssuer{
		CA:                      caURL,
		Email:                   m.cfg.Email,
		Agreed:                  true,
		DisableHTTPChallenge:    true,
		DisableTLSALPNChallenge: true,
		DNS01Solver:             m.solver,
		TrustedRoots:            m.roots,
		Logger:                  m.zapLogger,
	}
	if withEAB {
		backend := m.cfg.Backend
		tmpl.NewAccountFunc = func(ctx context.Context, iss *certmagic.ACMEIssuer, acct acme.Account) (acme.Account, error) {
			pair, err := backend.MintEAB(ctx)
			if err != nil {
				return acct, err
			}
			if pair == nil {
				return acct, errors.New("fallback ACME EAB response is empty")
			}
			iss.ExternalAccount = &acme.EAB{
				KeyID:  pair.KID,
				MACKey: pair.HMACB64URL,
			}
			if len(acct.Contact) == 0 {
				acct.Contact = fallbackContact(pair.Contact)
			}
			return acct, nil
		}
	}
	iss := certmagic.NewACMEIssuer(cfg, tmpl)
	cfg.Issuers = []certmagic.Issuer{iss}
	return cfg, iss
}

type nonInteractiveACMEIssuer struct {
	*certmagic.ACMEIssuer
}

func (n nonInteractiveACMEIssuer) PreCheck(ctx context.Context, names []string, _ bool) error {
	return n.ACMEIssuer.PreCheck(ctx, names, false)
}

// hasStoredACMEAccount reports whether CertMagic storage already holds a
// registration (.json) and private key (.key) under acme/<issuerKey>/users.
// When present (all renewals), CertMagic's setEmail finds gotRecentEmail=true
// and never prompts os.Stdin even when ACME_EMAIL is empty.
func hasStoredACMEAccount(ctx context.Context, storage certmagic.Storage, issuerKey string) bool {
	if storage == nil || issuerKey == "" {
		return false
	}
	usersPrefix := path.Join("acme", certmagic.StorageKeys.Safe(issuerKey), "users")
	entries, err := storage.List(ctx, usersPrefix, false)
	if err != nil || len(entries) == 0 {
		return false
	}
	for _, entry := range entries {
		info, err := storage.Stat(ctx, entry)
		if err != nil || info.IsTerminal {
			continue
		}
		files, err := storage.List(ctx, entry, false)
		if err != nil {
			continue
		}
		var hasJSON, hasKey bool
		for _, f := range files {
			if strings.HasSuffix(f, ".json") {
				hasJSON = true
			}
			if strings.HasSuffix(f, ".key") {
				hasKey = true
			}
		}
		if hasJSON && hasKey {
			return true
		}
	}
	return false
}

// syncIssuer returns the bare *certmagic.ACMEIssuer whenever PreCheck cannot
// prompt os.Stdin (non-empty Email or an existing ACME account in storage),
// preserving CertMagic's concrete issuer.(*ACMEIssuer) type assertion that
// attaches ARI "replaces" on synchronous renewals (EnsureOnce / ForceRenew).
// Only initial issuance with an empty email and no stored account uses
// nonInteractiveACMEIssuer (where there is no prior certificate to replace).
func syncIssuer(ctx context.Context, storage certmagic.Storage, iss *certmagic.ACMEIssuer) certmagic.Issuer {
	if strings.TrimSpace(iss.Email) != "" || hasStoredACMEAccount(ctx, storage, iss.IssuerKey()) {
		return iss
	}
	return nonInteractiveACMEIssuer{iss}
}

func (m *HomeCertManager) newSyncConfig(ctx context.Context, cfg *certmagic.Config, iss *certmagic.ACMEIssuer) *certmagic.Config {
	onEvent := func(ctx context.Context, event string, data map[string]any) error {
		if event != "cert_obtained" {
			return nil
		}
		return cfg.OnEvent(ctx, event, data)
	}
	return certmagic.New(m.cache, certmagic.Config{
		Storage:   m.storage,
		KeySource: certmagic.StandardKeyGenerator{KeyType: certmagic.P384},
		OnEvent:   onEvent,
		Logger:    m.zapLogger,
		Issuers:   []certmagic.Issuer{syncIssuer(ctx, m.storage, iss)},
	})
}

func (m *HomeCertManager) obtainOrRenewSync(ctx context.Context, cfg *certmagic.Config, iss *certmagic.ACMEIssuer, force bool) error {
	syncCfg := m.newSyncConfig(ctx, cfg, iss)
	if m.storageHasPair(ctx, iss.IssuerKey()) {
		return syncCfg.RenewCertSync(ctx, m.host, force)
	}
	return syncCfg.ObtainCertSync(ctx, m.host)
}

func (m *HomeCertManager) evictCachedCert(issuerKey string) {
	if m.cache == nil || issuerKey == "" {
		return
	}
	m.cache.RemoveManaged([]certmagic.SubjectIssuer{{
		Subject:   m.host,
		IssuerKey: issuerKey,
	}})
}

func (m *HomeCertManager) getConfigForCert(cert certmagic.Certificate) (*certmagic.Config, error) {
	ctx := context.Background()
	if m.fallbackCfg != nil && m.fallbackIss != nil {
		if m.storageHasPair(ctx, m.fallbackIss.IssuerKey()) && !m.storageHasPair(ctx, m.primaryIss.IssuerKey()) {
			return m.fallbackCfg, nil
		}
	}
	return m.primaryCfg, nil
}

func (m *HomeCertManager) storageHasPair(ctx context.Context, issuerKey string) bool {
	return m.storage.Exists(ctx, certmagic.StorageKeys.SiteCert(issuerKey, m.host)) &&
		m.storage.Exists(ctx, certmagic.StorageKeys.SitePrivateKey(issuerKey, m.host))
}

func (m *HomeCertManager) exportFromStorageKeys(ctx context.Context, certKey, privKey string) error {
	certPEM, err := m.storage.Load(ctx, certKey)
	if err != nil {
		return err
	}
	keyPEM, err := m.storage.Load(ctx, privKey)
	if err != nil {
		return err
	}
	m.syncMu.Lock()
	defer m.syncMu.Unlock()
	keyPath := filepath.Join(m.cfg.HomeTLSDir, m.cfg.FileBase+".key")
	modeOK := false
	if fi, serr := os.Lstat(keyPath); serr == nil && fi.Mode().IsRegular() && fi.Mode().Perm() == m.cfg.KeyMode {
		modeOK = true
	}
	if modeOK && bytes.Equal(certPEM, m.lastCertPEM) && bytes.Equal(keyPEM, m.lastKeyPEM) && VerifyTLSFiles(m.cfg.HomeTLSDir, m.cfg.FileBase) == nil {
		return nil
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return fmt.Errorf("parse renewed keypair: %w", err)
	}
	if err := writeTLSFilesAtomicWithMode(m.cfg.HomeTLSDir, m.cfg.FileBase, certPEM, keyPEM, m.cfg.KeyMode); err != nil {
		return err
	}
	m.certMu.Lock()
	p := pair
	m.currentCert = &p
	m.certMu.Unlock()
	m.clearWaitStatus()
	m.lastCertPEM = certPEM
	m.lastKeyPEM = keyPEM
	return nil
}

func (m *HomeCertManager) syncStoredCert(ctx context.Context, cfg *certmagic.Config, iss *certmagic.ACMEIssuer) (bool, error) {
	if cfg == nil || iss == nil {
		return false, nil
	}
	certKey := certmagic.StorageKeys.SiteCert(iss.IssuerKey(), m.host)
	privKey := certmagic.StorageKeys.SitePrivateKey(iss.IssuerKey(), m.host)
	if !m.storage.Exists(ctx, certKey) || !m.storage.Exists(ctx, privKey) {
		return false, fs.ErrNotExist
	}
	cert, err := cfg.CacheManagedCertificate(ctx, m.host)
	if err != nil {
		return false, err
	}
	if err := m.exportFromStorageKeys(ctx, certKey, privKey); err != nil {
		return false, err
	}
	return cert.NeedsRenewal(cfg), nil
}

func (m *HomeCertManager) isRenewOnlyWake() bool {
	if m.cfg.IsRenewOnly == nil {
		return false
	}
	return m.cfg.IsRenewOnly()
}

func certValidForAtLeast(dir, base string, minRemaining time.Duration) bool {
	pair, err := tls.LoadX509KeyPair(filepath.Join(dir, base+".crt"), filepath.Join(dir, base+".key"))
	if err != nil || len(pair.Certificate) == 0 {
		return false
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return false
	}
	return leaf.NotAfter.After(time.Now().Add(minRemaining))
}

// EnsureOnce makes sure a valid certificate for home.<zone> is loaded or obtained
// and exported atomically into HomeTLSDir.
func (m *HomeCertManager) EnsureOnce(ctx context.Context) error {
	m.renewMu.Lock()
	defer m.renewMu.Unlock()

	renewOnly := m.isRenewOnlyWake()
	if !renewOnly {
		m.renewWakeIssued = false
	} else {
		if certValidForAtLeast(m.cfg.HomeTLSDir, m.cfg.FileBase, time.Hour) {
			return nil
		}
		if m.renewWakeIssued {
			return errors.New("acme: renewal wake certificate issuance cap (1 per wake) reached")
		}
	}

	primaryNeedsRenew, err := m.syncStoredCert(ctx, m.primaryCfg, m.primaryIss)
	if err == nil && (!primaryNeedsRenew || (renewOnly && certValidForAtLeast(m.cfg.HomeTLSDir, m.cfg.FileBase, time.Hour))) {
		return nil
	}
	if errors.Is(err, fs.ErrNotExist) && m.fallbackCfg != nil {
		fbNeedsRenew, fbErr := m.syncStoredCert(ctx, m.fallbackCfg, m.fallbackIss)
		if fbErr == nil && (!fbNeedsRenew || (renewOnly && certValidForAtLeast(m.cfg.HomeTLSDir, m.cfg.FileBase, time.Hour))) {
			return nil
		}
	}

	if err := m.precheckDNS(ctx); err != nil {
		return err
	}

	if renewOnly {
		m.renewWakeIssued = true
	}

	err = m.obtainOrRenewSync(ctx, m.primaryCfg, m.primaryIss, false)
	if err == nil {
		_, syncErr := m.syncStoredCert(ctx, m.primaryCfg, m.primaryIss)
		return syncErr
	}
	if m.fallbackCfg == nil || !shouldFailoverACME(err) {
		return err
	}

	m.slog.Warn("acme: primary CA failed; failing over to fallback CA", "host", m.host, "err", err)
	fbErr := m.obtainOrRenewSync(ctx, m.fallbackCfg, m.fallbackIss, false)
	if fbErr != nil {
		return fmt.Errorf("primary failed (%w); fallback failed: %v", err, fbErr)
	}
	m.evictCachedCert(m.primaryIss.IssuerKey())
	_, syncErr := m.syncStoredCert(ctx, m.fallbackCfg, m.fallbackIss)
	return syncErr
}

// ForceRenew forces an immediate renewal of home.<zone>, falling back to the
// secondary ACME CA when appropriate, and exports the new certificate.
func (m *HomeCertManager) ForceRenew(ctx context.Context) error {
	m.renewMu.Lock()
	defer m.renewMu.Unlock()

	if m.fallbackCfg != nil && m.fallbackIss != nil {
		if m.storageHasPair(ctx, m.fallbackIss.IssuerKey()) && !m.storageHasPair(ctx, m.primaryIss.IssuerKey()) {
			if err := m.obtainOrRenewSync(ctx, m.fallbackCfg, m.fallbackIss, true); err != nil {
				return err
			}
			_, syncErr := m.syncStoredCert(ctx, m.fallbackCfg, m.fallbackIss)
			return syncErr
		}
	}

	err := m.obtainOrRenewSync(ctx, m.primaryCfg, m.primaryIss, true)
	if err == nil {
		_, syncErr := m.syncStoredCert(ctx, m.primaryCfg, m.primaryIss)
		return syncErr
	}
	if m.fallbackCfg == nil || !shouldFailoverACME(err) {
		return err
	}

	m.slog.Warn("acme: primary forced renewal failed; failing over to fallback CA", "host", m.host, "err", err)
	if fbErr := m.obtainOrRenewSync(ctx, m.fallbackCfg, m.fallbackIss, true); fbErr != nil {
		return fmt.Errorf("primary failed (%w); fallback failed: %v", err, fbErr)
	}
	m.evictCachedCert(m.primaryIss.IssuerKey())
	_, syncErr := m.syncStoredCert(ctx, m.fallbackCfg, m.fallbackIss)
	return syncErr
}

// Run maintains home.<zone>'s certificate until ctx is canceled.
func (m *HomeCertManager) Run(ctx context.Context) {
	defer m.Close()

	delay := 2 * time.Second
	for {
		if err := m.EnsureOnce(ctx); err != nil {
			if ctx.Err() != nil {
				return
			}
			now := time.Now()
			wait, state, fixed := retryDelayForAttempt(err, delay, now)
			m.setWaitStatus(state, now.Add(wait))
			switch {
			case isDuplicateCertRateLimitErr(err):
				m.slog.Error("acme: duplicate-certificate rate limit reached; skipping fallback CA", "host", m.host, "retry_in", wait, "err", err)
			case state == "capacity_wait":
				m.slog.Warn("acme: challenge-dns capacity limit reached; deferring ACME order", "host", m.host, "retry_in", wait, "err", err)
			case isTooManyFailedAuthErr(err):
				m.slog.Error("acme: CA failed-authorizations rate limit reached; backing off", "host", m.host, "retry_in", wait, "err", err)
			default:
				m.slog.Warn("acme: managing certificate failed; retrying", "host", m.host, "retry_in", wait, "err", err)
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(wait):
			}
			if !fixed {
				delay *= 2
				if delay > 5*time.Minute {
					delay = 5 * time.Minute
				}
			}
			continue
		}
		m.clearWaitStatus()
		break
	}

	m.slog.Info("acme: certificate active", "host", m.host, "dir", m.cfg.HomeTLSDir)
	for {
		select {
		case <-ctx.Done():
			return
		case <-m.failoverCh:
			m.handleFailover(ctx)
		}
	}
}

func (m *HomeCertManager) handleFailover(ctx context.Context) {
	if m.fallbackCfg == nil {
		return
	}
	m.renewMu.Lock()
	defer m.renewMu.Unlock()
	if ctx.Err() != nil {
		return
	}
	renewOnly := m.isRenewOnlyWake()
	if !renewOnly {
		m.renewWakeIssued = false
	} else {
		if certValidForAtLeast(m.cfg.HomeTLSDir, m.cfg.FileBase, time.Hour) {
			m.slog.Info("acme: skipping fallback renewal during renew-only wake (on-disk cert still valid)", "host", m.host)
			return
		}
		if m.renewWakeIssued {
			m.slog.Info("acme: skipping fallback renewal: renewal wake issuance cap (1 per wake) reached", "host", m.host)
			return
		}
	}
	if fbNeedsRenew, fbErr := m.syncStoredCert(ctx, m.fallbackCfg, m.fallbackIss); fbErr == nil && (!fbNeedsRenew || (renewOnly && certValidForAtLeast(m.cfg.HomeTLSDir, m.cfg.FileBase, time.Hour))) {
		m.evictCachedCert(m.primaryIss.IssuerKey())
		return
	}
	if renewOnly {
		m.renewWakeIssued = true
	}
	m.slog.Warn("acme: primary renewal failed; failing over to fallback CA", "host", m.host)
	if err := m.obtainOrRenewSync(ctx, m.fallbackCfg, m.fallbackIss, false); err != nil {
		m.slog.Error("acme: fallback renewal failed", "host", m.host, "err", err)
		return
	}
	m.evictCachedCert(m.primaryIss.IssuerKey())
	if _, err := m.syncStoredCert(ctx, m.fallbackCfg, m.fallbackIss); err != nil && !errors.Is(err, fs.ErrNotExist) {
		m.slog.Error("acme: sync fallback certificate failed", "host", m.host, "err", err)
	}
}

// WriteTLSFilesAtomic validates certPEM/keyPEM and writes <base>.key (0600)
// and <base>.crt (0644) atomically into dir.
func WriteTLSFilesAtomic(dir, base string, certPEM, keyPEM []byte) error {
	return writeTLSFilesAtomic(dir, base, certPEM, keyPEM)
}

func writeHomeTLSAtomic(dir string, certPEM, keyPEM []byte) error {
	return writeTLSFilesAtomic(dir, "home", certPEM, keyPEM)
}

func writeTLSFilesAtomic(dir, base string, certPEM, keyPEM []byte) error {
	return writeTLSFilesAtomicWithMode(dir, base, certPEM, keyPEM, 0o600)
}

func writeTLSFilesAtomicWithMode(dir, base string, certPEM, keyPEM []byte, keyMode os.FileMode) error {
	if keyMode == 0 {
		keyMode = 0o600
	}
	if keyMode != 0o600 && keyMode != 0o640 {
		return fmt.Errorf("unsupported TLS key mode %04o (want 0600 or 0640)", keyMode)
	}
	if _, err := tls.X509KeyPair(certPEM, keyPEM); err != nil {
		return fmt.Errorf("invalid certificate/key pair: %w", err)
	}
	if err := WriteFileAtomic(filepath.Join(dir, base+".key"), keyPEM, keyMode); err != nil {
		return err
	}
	if err := WriteFileAtomic(filepath.Join(dir, base+".crt"), certPEM, 0o644); err != nil {
		return err
	}
	return nil
}

// WriteFileAtomic writes data to dst via a same-directory temp file, fsync, and rename.
func WriteFileAtomic(dst string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(dst)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(dst)+".tmp.*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, dst); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// VerifyHomeTLS checks that home.crt and home.key in dir form a valid, unexpired keypair.
func VerifyHomeTLS(dir string) error { return VerifyTLSFiles(dir, "home") }

// VerifyTLSFiles checks that <base>.crt and <base>.key in dir form a valid, unexpired keypair.
func VerifyTLSFiles(dir, base string) error {
	certPath := filepath.Join(dir, base+".crt")
	keyPath := filepath.Join(dir, base+".key")
	pair, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return err
	}
	if len(pair.Certificate) == 0 {
		return fmt.Errorf("%s.crt has no certificates", base)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return err
	}
	if time.Now().After(leaf.NotAfter) {
		return fmt.Errorf("%s certificate expired at %s", base, leaf.NotAfter.UTC().Format(time.RFC3339))
	}
	return nil
}
