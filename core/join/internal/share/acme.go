package share

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/mail"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/caddyserver/certmagic"
	"github.com/libdns/libdns"
	"github.com/mholt/acmez/v3"
	"github.com/mholt/acmez/v3/acme"
	"go.uber.org/zap"

	"hogman/join/internal/fsutil"
	"hogman/join/internal/penapi"
)

const defaultFallbackACMECA = "https://dv.acme-v02.api.pki.goog/directory"

// meshTXTProvider writes and cleans up DNS-01 TXT records through the pen
// registrar's /api/acme/txt mesh endpoint using the share's own mesh identity.
type meshTXTProvider struct {
	hc      *http.Client
	penZone string
}

func (p *meshTXTProvider) recordNameForACME(zone, rrName string) (string, error) {
	fqdn := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(libdns.AbsoluteName(rrName, zone))), ".")
	rest, ok := strings.CutPrefix(fqdn, "_acme-challenge.")
	if !ok {
		return "", fmt.Errorf("unexpected ACME challenge record %q", fqdn)
	}
	ownerName, ok := strings.CutSuffix(rest, "."+p.penZone)
	if !ok || ownerName == "" {
		return "", fmt.Errorf("challenge record %q is outside pen zone %s", fqdn, p.penZone)
	}
	return ownerName, nil
}

func (p *meshTXTProvider) AppendRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	type txtReq struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	}
	var created []txtReq
	out := make([]libdns.Record, 0, len(recs))
	for _, r := range recs {
		rr := r.RR()
		if !strings.EqualFold(rr.Type, "TXT") {
			return nil, fmt.Errorf("mesh ACME TXT provider supports TXT only, got %q", rr.Type)
		}
		name, err := p.recordNameForACME(zone, rr.Name)
		if err != nil {
			return nil, err
		}
		reqBody := txtReq{Name: name, Value: rr.Data}
		if _, err := penapi.HomeAPICtx(ctx, p.hc, p.penZone, http.MethodPost, "/acme/txt", reqBody, nil); err != nil {
			for _, prev := range created {
				_, _ = penapi.HomeAPICtx(context.Background(), p.hc, p.penZone, http.MethodDelete, "/acme/txt", prev, nil)
			}
			return nil, err
		}
		created = append(created, reqBody)
		out = append(out, libdns.TXT{Name: rr.Name, TTL: rr.TTL, Text: rr.Data})
	}
	return out, nil
}

func (p *meshTXTProvider) DeleteRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	type txtReq struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	}
	out := make([]libdns.Record, 0, len(recs))
	for _, r := range recs {
		rr := r.RR()
		if !strings.EqualFold(rr.Type, "TXT") {
			continue
		}
		name, err := p.recordNameForACME(zone, rr.Name)
		if err != nil {
			return out, err
		}
		reqBody := txtReq{Name: name, Value: rr.Data}
		_, err = penapi.HomeAPICtx(ctx, p.hc, p.penZone, http.MethodDelete, "/acme/txt", reqBody, nil)
		if err != nil {
			var me *penapi.HomeAPIError
			if !errors.As(err, &me) || me.Status != http.StatusNotFound {
				return out, err
			}
		}
		out = append(out, libdns.TXT{Name: rr.Name, TTL: rr.TTL, Text: rr.Data})
	}
	return out, nil
}

// DNSStepError marks errors originating from DNS record setup or local DNS
// propagation checks so failover never switches CAs when DNS is at fault.
type DNSStepError struct{ Err error }

func (e DNSStepError) Error() string { return e.Err.Error() }
func (e DNSStepError) Unwrap() error { return e.Err }

type dns01GateSolver struct {
	inner acmez.Solver
}

func (s dns01GateSolver) Present(ctx context.Context, ch acme.Challenge) error {
	if err := s.inner.Present(ctx, ch); err != nil {
		return DNSStepError{Err: err}
	}
	return nil
}

func (s dns01GateSolver) Wait(ctx context.Context, ch acme.Challenge) error {
	if waiter, ok := s.inner.(acmez.Waiter); ok {
		if err := waiter.Wait(ctx, ch); err != nil {
			return DNSStepError{Err: err}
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

// isTooManyFailedAuthProblem reports whether an ACME problem is Let's
// Encrypt's "Failed Validations" (5 failed authorizations / 1h) 429 limit.
// Failing over to the shared fallback CA when DNS validation is failing would
// burn shared EAB credentials without fixing validation.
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
	duplicateCertMinRetryDelay = time.Hour
	duplicateCertMaxRetryDelay = 48 * time.Hour
	failedAuthMinRetryDelay    = 15 * time.Minute
	failedAuthDefaultDelay     = 30 * time.Minute
	failedAuthMaxRetryDelay    = 6 * time.Hour
)

var retryAfterDetailRE = regexp.MustCompile(`(?i)retry after\s+([0-9]{4}-[0-9]{2}-[0-9]{2}[ T][0-9]{2}:[0-9]{2}:[0-9]{2}(?:\s*UTC|Z|[+-][0-9]{2}:[0-9]{2}))`)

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

func failedAuthRetryDelay(err error, now time.Time) time.Duration {
	d := failedAuthDefaultDelay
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
	if d < failedAuthMinRetryDelay {
		return failedAuthMinRetryDelay
	}
	if d > failedAuthMaxRetryDelay {
		return failedAuthMaxRetryDelay
	}
	return d
}

// ShouldFailoverACME returns true only for CA rate limits, CA 5xx responses,
// or CA transport/outage failures, never for DNS-side failures (including the
// registrar's 429 rate limits), caller cancellations, duplicate-certificate
// ("exact set of identifiers") 429 limits, or failed-authorization 429 limits.
func ShouldFailoverACME(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) {
		return false
	}
	var dnsErr DNSStepError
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

type ACMEConfig struct {
	Zone               string
	Host               string
	StorageDir         string
	RetryStateDir      string
	PrimaryCA          string
	FallbackCA         string
	Email              string
	CARootFile         string
	Resolvers          []string
	PropagationDelay   time.Duration
	PropagationTimeout time.Duration
	HTTPClient         *http.Client
	Logger             *slog.Logger
}

func parseCSVEnv(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if _, _, err := net.SplitHostPort(part); err != nil {
			part = net.JoinHostPort(part, "53")
		}
		out = append(out, part)
	}
	return out
}

func ACMEConfigFromEnv(zone, host, storageDir string, hc *http.Client) ACMEConfig {
	primaryCA := strings.TrimSpace(os.Getenv("HOGMAN_ACME_CA_URL"))
	fallbackCA := ""
	if raw, ok := os.LookupEnv("HOGMAN_ACME_FALLBACK_CA_URL"); ok {
		raw = strings.TrimSpace(raw)
		if !strings.EqualFold(raw, "off") && !strings.EqualFold(raw, "none") {
			fallbackCA = raw
		}
	} else if primaryCA == "" {
		// Default fallback CA only applies when using the default production CA,
		// so test overrides do not dial external fallback CAs unexpectedly.
		fallbackCA = defaultFallbackACMECA
	}
	if primaryCA == "" {
		primaryCA = certmagic.LetsEncryptProductionCA
	}

	var propDelay, propTimeout time.Duration
	if s := strings.TrimSpace(os.Getenv("HOGMAN_ACME_PROPAGATION_DELAY")); s != "" {
		if d, err := time.ParseDuration(s); err == nil && d >= 0 {
			propDelay = d
		}
	}
	if s := strings.TrimSpace(os.Getenv("HOGMAN_ACME_PROPAGATION_TIMEOUT")); s != "" {
		if d, err := time.ParseDuration(s); err == nil && d > 0 {
			propTimeout = d
		}
	}

	return ACMEConfig{
		Zone:               zone,
		Host:               host,
		StorageDir:         storageDir,
		PrimaryCA:          primaryCA,
		FallbackCA:         fallbackCA,
		Email:              strings.TrimSpace(os.Getenv("HOGMAN_ACME_EMAIL")),
		CARootFile:         strings.TrimSpace(os.Getenv("HOGMAN_ACME_CA_ROOT")),
		Resolvers:          parseCSVEnv(os.Getenv("HOGMAN_ACME_RESOLVERS")),
		PropagationDelay:   propDelay,
		PropagationTimeout: propTimeout,
		HTTPClient:         hc,
	}
}

var defaultShareACMEBackoff = []time.Duration{
	5 * time.Second,
	15 * time.Second,
	45 * time.Second,
	2 * time.Minute,
	5 * time.Minute,
	15 * time.Minute,
	30 * time.Minute,
	time.Hour,
}

const (
	defaultShareACMEMaxInProcessWait     = 30 * time.Second
	defaultShareACMEMaxInProcessAttempts = 3
	acmeRetryStateFile                   = "retry.json"
)

type acmeRetryState struct {
	Failures           int       `json:"failures"`
	NextAttempt        time.Time `json:"next_attempt"`
	ExplicitRetryAfter bool      `json:"explicit_retry_after,omitempty"`
}

// nonInteractiveACMEIssuer forces non-interactive PreCheck on initial
// synchronous CertMagic calls when ACME_EMAIL is empty and no account exists
// in storage yet, so an empty contact email never prompts os.Stdin.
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
// attaches ARI "replaces" on synchronous renewals.
func syncIssuer(ctx context.Context, storage certmagic.Storage, iss *certmagic.ACMEIssuer) certmagic.Issuer {
	if strings.TrimSpace(iss.Email) != "" || hasStoredACMEAccount(ctx, storage, iss.IssuerKey()) {
		return iss
	}
	return nonInteractiveACMEIssuer{iss}
}

func defaultACMEWait(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// CertManager obtains, caches, renews, and fails over public ACME certificates
// for a single share hostname using DNS-01 over the pen mesh.
type CertManager struct {
	cfg     ACMEConfig
	host    string
	storage certmagic.Storage
	solver  acmez.Solver
	roots   *x509.CertPool
	logger  *zap.Logger
	slogger *slog.Logger
	cache   *certmagic.Cache

	primaryCfg  *certmagic.Config
	primaryIss  *certmagic.ACMEIssuer
	fallbackCfg *certmagic.Config
	fallbackIss *certmagic.ACMEIssuer

	renewMu              sync.Mutex
	accountMu            sync.Mutex
	closeOnce            sync.Once
	failoverCh           chan struct{}
	backoff              []time.Duration
	maxInProcessWait     time.Duration
	maxInProcessAttempts int
	now                  func() time.Time
	waitFn               func(context.Context, time.Duration) error
}

func validateACMECAURL(label, raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.Host == "" || u.User != nil {
		return fmt.Errorf("acme: %s %q must be an https:// URL without credentials", label, raw)
	}
	return nil
}

func NewCertManager(cfg ACMEConfig) (*CertManager, error) {
	cfg.Zone = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(cfg.Zone)), ".")
	cfg.Host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(cfg.Host)), ".")
	if cfg.Zone == "" || cfg.Host == "" {
		return nil, errors.New("acme: zone and host are required")
	}
	if !strings.HasSuffix(cfg.Host, "."+cfg.Zone) {
		return nil, fmt.Errorf("acme: share host %q is outside zone %q", cfg.Host, cfg.Zone)
	}
	if cfg.StorageDir == "" {
		return nil, errors.New("acme: storage directory is required")
	}
	if cfg.RetryStateDir == "" {
		cfg.RetryStateDir = cfg.StorageDir
	}
	if cfg.HTTPClient == nil {
		return nil, errors.New("acme: HTTP client is required")
	}
	if cfg.PrimaryCA == "" {
		cfg.PrimaryCA = certmagic.LetsEncryptProductionCA
	}
	if err := validateACMECAURL("primary CA URL", cfg.PrimaryCA); err != nil {
		return nil, err
	}
	if cfg.FallbackCA != "" {
		if err := validateACMECAURL("fallback CA URL", cfg.FallbackCA); err != nil {
			return nil, err
		}
	}
	if len(cfg.Resolvers) == 0 {
		cfg.Resolvers = []string{"1.1.1.1:53", "8.8.8.8:53"}
	}
	var roots *x509.CertPool
	if cfg.CARootFile != "" {
		raw, err := os.ReadFile(cfg.CARootFile)
		if err != nil {
			return nil, fmt.Errorf("read HOGMAN_ACME_CA_ROOT %s: %w", cfg.CARootFile, err)
		}
		roots = x509.NewCertPool()
		if !roots.AppendCertsFromPEM(raw) {
			return nil, fmt.Errorf("HOGMAN_ACME_CA_ROOT %s contains no valid PEM certificate", cfg.CARootFile)
		}
	}
	if err := os.MkdirAll(cfg.StorageDir, 0o700); err != nil {
		return nil, fmt.Errorf("create ACME storage dir: %w", err)
	}

	logger := zap.NewNop()
	slogger := cfg.Logger
	if slogger == nil {
		slogger = fsutil.DaemonLogger()
	}
	m := &CertManager{
		cfg:     cfg,
		host:    cfg.Host,
		storage: &certmagic.FileStorage{Path: cfg.StorageDir},
		solver: dns01GateSolver{
			inner: &certmagic.DNS01Solver{
				DNSManager: certmagic.DNSManager{
					DNSProvider:        &meshTXTProvider{hc: cfg.HTTPClient, penZone: cfg.Zone},
					TTL:                60 * time.Second,
					PropagationDelay:   cfg.PropagationDelay,
					PropagationTimeout: cfg.PropagationTimeout,
					Resolvers:          cfg.Resolvers,
					Logger:             logger,
				},
			},
		},
		roots:                roots,
		logger:               logger,
		slogger:              slogger,
		failoverCh:           make(chan struct{}, 1),
		backoff:              append([]time.Duration(nil), defaultShareACMEBackoff...),
		maxInProcessWait:     defaultShareACMEMaxInProcessWait,
		maxInProcessAttempts: defaultShareACMEMaxInProcessAttempts,
		now:                  time.Now,
		waitFn:               defaultACMEWait,
	}

	m.cache = certmagic.NewCache(certmagic.CacheOptions{
		GetConfigForCert: m.getConfigForCert,
		Logger:           logger,
	})
	m.primaryCfg, m.primaryIss = m.newManagedConfig(cfg.PrimaryCA, false)
	if cfg.FallbackCA != "" {
		m.fallbackCfg, m.fallbackIss = m.newManagedConfig(cfg.FallbackCA, true)
	}
	return m, nil
}

func (m *CertManager) Close() {
	m.closeOnce.Do(func() {
		if m.cache != nil {
			m.cache.Stop()
		}
	})
}

// IssuedSerialsFilename stores an append-only history of leaf certificate
// serials obtained by shares using this ACME storage directory (0600), so
// `hogman audit-certs` recognizes previous renewals in CT logs.
const IssuedSerialsFilename = "issued-serials"

func (m *CertManager) recordIssuedSerial(ctx context.Context, ident, storageCertPath string) {
	if m.cfg.StorageDir == "" || m.storage == nil {
		return
	}
	raw, err := m.storage.Load(ctx, storageCertPath)
	if err != nil || len(raw) == 0 {
		return
	}
	var leaf *x509.Certificate
	for len(raw) > 0 {
		var blk *pem.Block
		blk, raw = pem.Decode(raw)
		if blk == nil {
			break
		}
		if blk.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil || c.IsCA || c.SerialNumber == nil {
			return
		}
		leaf = c
		break
	}
	if leaf == nil {
		return
	}
	fqdn := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(ident), "."))
	serial := strings.TrimLeft(strings.ToLower(leaf.SerialNumber.Text(16)), "0")
	if serial == "" {
		serial = "0"
	}
	if fqdn == "" {
		return
	}
	histPath := filepath.Join(m.cfg.StorageDir, IssuedSerialsFilename)
	line := fqdn + " " + serial
	lockCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	const serialsLockKey = "hogman_issued_serials"
	if err := m.storage.Lock(lockCtx, serialsLockKey); err != nil {
		m.log().Warn("acme: failed to acquire issued-serials lock; serial not recorded",
			"host", fqdn, "serial", serial, "err", err)
		return
	}
	defer func() { _ = m.storage.Unlock(context.Background(), serialsLockKey) }()
	// Best-effort dedup before appending; never block or fail certificate issuance.
	if existing, err := os.ReadFile(histPath); err == nil {
		for _, l := range strings.Split(string(existing), "\n") {
			if strings.TrimSpace(l) == line {
				return
			}
		}
	}
	f, err := os.OpenFile(histPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	_, _ = f.WriteString(line + "\n")
	_ = f.Sync()
	_ = f.Close()
}

func (m *CertManager) TLSConfig() *tls.Config {
	return m.primaryCfg.TLSConfig()
}

func (m *CertManager) newManagedConfig(caURL string, withEAB bool) (*certmagic.Config, *certmagic.ACMEIssuer) {
	var cfg *certmagic.Config
	onEvent := func(ctx context.Context, event string, data map[string]any) error {
		switch event {
		case "cert_obtained":
			ident, _ := data["identifier"].(string)
			certPath, _ := data["certificate_path"].(string)
			if ident != "" && certPath != "" {
				m.recordIssuedSerial(ctx, ident, certPath)
			}
		case "cert_failed":
			renewal, _ := data["renewal"].(bool)
			errVal, _ := data["error"].(error)
			if renewal && caURL == m.cfg.PrimaryCA && m.fallbackCfg != nil && ShouldFailoverACME(errVal) {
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
		Logger:    m.logger,
	})
	tmpl := certmagic.ACMEIssuer{
		CA:                      caURL,
		Email:                   m.cfg.Email,
		Agreed:                  true,
		DisableHTTPChallenge:    true,
		DisableTLSALPNChallenge: true,
		DNS01Solver:             m.solver,
		TrustedRoots:            m.roots,
		Logger:                  m.logger,
	}
	if withEAB {
		tmpl.NewAccountFunc = func(ctx context.Context, iss *certmagic.ACMEIssuer, acct acme.Account) (acme.Account, error) {
			m.accountMu.Lock()
			defer m.accountMu.Unlock()
			var pair struct {
				KID        string `json:"kid"`
				HMACB64URL string `json:"hmac_b64url"`
				Contact    string `json:"contact"`
			}
			if _, err := penapi.HomeAPICtx(ctx, m.cfg.HTTPClient, m.cfg.Zone, http.MethodPost, "/acme/eab", nil, &pair); err != nil {
				return acct, err
			}
			if strings.TrimSpace(pair.KID) == "" || strings.TrimSpace(pair.HMACB64URL) == "" {
				return acct, errors.New("registrar returned incomplete EAB credentials")
			}
			iss.ExternalAccount = &acme.EAB{
				KeyID:  pair.KID,
				MACKey: pair.HMACB64URL,
			}
			if len(acct.Contact) == 0 {
				acct.Contact = FallbackContact(pair.Contact)
			}
			return acct, nil
		}
	}
	iss := certmagic.NewACMEIssuer(cfg, tmpl)
	cfg.Issuers = []certmagic.Issuer{iss}
	return cfg, iss
}

func (m *CertManager) newSyncConfig(ctx context.Context, cfg *certmagic.Config, iss *certmagic.ACMEIssuer) *certmagic.Config {
	var onEvent func(context.Context, string, map[string]any) error
	if cfg != nil && cfg.OnEvent != nil {
		onEvent = func(ctx context.Context, event string, data map[string]any) error {
			if event != "cert_obtained" {
				return nil
			}
			return cfg.OnEvent(ctx, event, data)
		}
	}
	return certmagic.New(m.cache, certmagic.Config{
		Storage:   m.storage,
		KeySource: certmagic.StandardKeyGenerator{KeyType: certmagic.P384},
		OnEvent:   onEvent,
		Logger:    m.logger,
		Issuers:   []certmagic.Issuer{syncIssuer(ctx, m.storage, iss)},
	})
}

func (m *CertManager) evictCachedCert(issuerKey string) {
	if m.cache == nil || issuerKey == "" {
		return
	}
	m.cache.RemoveManaged([]certmagic.SubjectIssuer{{
		Subject:   m.host,
		IssuerKey: issuerKey,
	}})
}

func (m *CertManager) syncCert(ctx context.Context, cfg *certmagic.Config, iss *certmagic.ACMEIssuer) error {
	// Serialize one-time initial ACME account creation across concurrent shares
	// on the same computer so two first-time shares never race to register
	// separate accounts with the CA.
	if !hasStoredACMEAccount(ctx, m.storage, iss.IssuerKey()) {
		lockKey := "hogman_acme_account_" + certmagic.StorageKeys.Safe(iss.IssuerKey())
		if err := m.storage.Lock(ctx, lockKey); err != nil {
			return fmt.Errorf("lock ACME account init: %w", err)
		}
		defer func() { _ = m.storage.Unlock(context.Background(), lockKey) }()
		if m.storageCertFresh(ctx, iss.IssuerKey()) {
			return nil
		}
	}
	syncCfg := m.newSyncConfig(ctx, cfg, iss)
	if m.storageHasPair(ctx, iss.IssuerKey()) {
		return syncCfg.RenewCertSync(ctx, m.host, false)
	}
	return syncCfg.ManageSync(ctx, []string{m.host})
}

func (m *CertManager) storageHasPair(ctx context.Context, issuerKey string) bool {
	return m.storage.Exists(ctx, certmagic.StorageKeys.SiteCert(issuerKey, m.host)) &&
		m.storage.Exists(ctx, certmagic.StorageKeys.SitePrivateKey(issuerKey, m.host))
}

// storageCertFresh inspects the stored leaf certificate without loading it into
// the in-memory TLS cache, returning true only when the cert/key pair exists,
// is currently valid, and has more than one-third of its lifetime remaining.
func (m *CertManager) storageCertFresh(ctx context.Context, issuerKey string) bool {
	if !m.storageHasPair(ctx, issuerKey) {
		return false
	}
	raw, err := m.storage.Load(ctx, certmagic.StorageKeys.SiteCert(issuerKey, m.host))
	if err != nil {
		return false
	}
	blk, _ := pem.Decode(raw)
	if blk == nil {
		return false
	}
	leaf, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return false
	}
	// Match certmagic.Certificate.NeedsRenewal, which evaluates cert validity
	// against wall-clock time (m.now is only for the retry backoff clock).
	now := time.Now()
	if now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return false
	}
	lifetime := leaf.NotAfter.Sub(leaf.NotBefore)
	remaining := leaf.NotAfter.Sub(now)
	return lifetime > 0 && remaining > lifetime/3
}

func (m *CertManager) getConfigForCert(_ certmagic.Certificate) (*certmagic.Config, error) {
	ctx := context.Background()
	if m.fallbackCfg != nil && m.fallbackIss != nil &&
		!m.storageCertFresh(ctx, m.primaryIss.IssuerKey()) &&
		m.storageCertFresh(ctx, m.fallbackIss.IssuerKey()) {
		return m.fallbackCfg, nil
	}
	return m.primaryCfg, nil
}

func (m *CertManager) ensureCachedLocked(ctx context.Context) bool {
	if m.storageCertFresh(ctx, m.primaryIss.IssuerKey()) {
		if _, err := m.primaryCfg.CacheManagedCertificate(ctx, m.host); err == nil {
			return true
		}
	}
	if m.fallbackCfg != nil && m.fallbackIss != nil && m.storageCertFresh(ctx, m.fallbackIss.IssuerKey()) {
		if _, err := m.fallbackCfg.CacheManagedCertificate(ctx, m.host); err == nil {
			return true
		}
	}
	return false
}

func (m *CertManager) ensureCached(ctx context.Context) bool {
	m.renewMu.Lock()
	defer m.renewMu.Unlock()
	return m.ensureCachedLocked(ctx)
}

func (m *CertManager) retryStatePath() string {
	dir := m.cfg.RetryStateDir
	if dir == "" {
		dir = m.cfg.StorageDir
	}
	return filepath.Join(dir, acmeRetryStateFile)
}

func (m *CertManager) loadRetryState() acmeRetryState {
	raw, err := os.ReadFile(m.retryStatePath())
	if err != nil {
		return acmeRetryState{}
	}
	var st acmeRetryState
	if err := json.Unmarshal(raw, &st); err != nil || st.Failures < 0 {
		return acmeRetryState{}
	}
	return st
}

func (m *CertManager) log() *slog.Logger {
	if m != nil && m.slogger != nil {
		return m.slogger
	}
	return slog.Default()
}

func (m *CertManager) saveRetryState(st acmeRetryState) {
	data, err := json.Marshal(st)
	if err != nil {
		m.log().Warn("acme: could not encode retry state", "host", m.host, "err", err)
		return
	}
	p := m.retryStatePath()
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		m.log().Warn("acme: could not create retry state dir", "host", m.host, "err", err)
		return
	}
	if err := fsutil.WriteFileAtomic(p, data, 0o600); err != nil {
		m.log().Warn("acme: could not save retry state", "host", m.host, "err", err)
	}
}

// PurgeCachedShareCert deletes any cached certificate and private key for fqdn
// from every issuer directory under sharedDir/certificates while leaving the
// shared ACME account under sharedDir/acme and all other FQDNs' certificates
// untouched. Called when a share's name is given back or rolled back (stop,
// leave, UndoFresh) so private keys for released names do not linger on disk.
func PurgeCachedShareCert(sharedDir, fqdn string) error {
	if sharedDir == "" {
		return nil
	}
	fqdn = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(fqdn)), ".")
	if fqdn == "" {
		return nil
	}
	safeHost := certmagic.StorageKeys.Safe(fqdn)
	if safeHost == "" || safeHost == "." || safeHost == ".." || strings.ContainsAny(safeHost, `/\`) {
		return nil
	}
	certsRoot := filepath.Join(sharedDir, "certificates")
	fi, err := os.Lstat(certsRoot)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
		return nil
	}
	issuers, err := os.ReadDir(certsRoot)
	if err != nil {
		return err
	}
	var firstErr error
	for _, iss := range issuers {
		issName := iss.Name()
		if issName == "" || issName == "." || issName == ".." {
			continue
		}
		issPath := filepath.Join(certsRoot, issName)
		issInfo, err := os.Lstat(issPath)
		if err != nil || !issInfo.IsDir() || issInfo.Mode()&os.ModeSymlink != 0 {
			continue
		}
		sitePath := filepath.Join(issPath, safeHost)
		if _, err := os.Lstat(sitePath); err != nil {
			continue
		}
		if err := os.RemoveAll(sitePath); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// MigrateLegacyACMEStorage copies pre-existing per-share ACME account and
// certificate files from legacyDir into the shared per-computer ACME storage
// without overwriting any file already present in sharedDir or following
// symlinks. Safe to call repeatedly; no-op if legacyDir has no acme/ or
// certificates/ subtrees.
func MigrateLegacyACMEStorage(ctx context.Context, legacyDir, sharedDir string) error {
	if legacyDir == "" || sharedDir == "" || filepath.Clean(legacyDir) == filepath.Clean(sharedDir) {
		return nil
	}
	subdirs := []string{"acme", "certificates"}
	hasAny := false
	for _, sub := range subdirs {
		if fi, err := os.Lstat(filepath.Join(legacyDir, sub)); err == nil && fi.IsDir() {
			hasAny = true
			break
		}
	}
	if !hasAny {
		return nil
	}
	if err := os.MkdirAll(sharedDir, 0o700); err != nil {
		return err
	}
	store := &certmagic.FileStorage{Path: sharedDir}
	if err := store.Lock(ctx, "hogman_acme_migrate"); err != nil {
		return err
	}
	defer func() { _ = store.Unlock(context.Background(), "hogman_acme_migrate") }()
	for _, sub := range subdirs {
		srcRoot := filepath.Join(legacyDir, sub)
		dstRoot := filepath.Join(sharedDir, sub)
		if err := copyTreeIfAbsent(srcRoot, dstRoot); err != nil {
			return err
		}
	}
	return nil
}

func copyTreeIfAbsent(srcDir, dstDir string) error {
	fi, err := os.Lstat(srcDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
		return nil
	}
	entries, err := os.ReadDir(srcDir)
	if err != nil {
		return err
	}
	for _, ent := range entries {
		name := ent.Name()
		if name == "" || name == "." || name == ".." {
			continue
		}
		srcPath := filepath.Join(srcDir, name)
		dstPath := filepath.Join(dstDir, name)
		info, err := os.Lstat(srcPath)
		if err != nil {
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 {
			continue
		}
		if info.IsDir() {
			if err := copyTreeIfAbsent(srcPath, dstPath); err != nil {
				return err
			}
			continue
		}
		if !info.Mode().IsRegular() || info.Size() > 1<<20 {
			continue
		}
		if _, err := os.Lstat(dstPath); err == nil {
			continue // keep existing file in shared storage
		}
		if err := os.MkdirAll(dstDir, 0o700); err != nil {
			return err
		}
		raw, err := os.ReadFile(srcPath)
		if err != nil {
			return err
		}
		if err := fsutil.WriteFileAtomic(dstPath, raw, 0o600); err != nil {
			return err
		}
	}
	return nil
}

func (m *CertManager) clearRetryState() {
	_ = os.Remove(m.retryStatePath())
}

func (m *CertManager) backoffSchedule() []time.Duration {
	if len(m.backoff) > 0 {
		return m.backoff
	}
	return defaultShareACMEBackoff
}

func (m *CertManager) backoffDelay(failures int) time.Duration {
	sched := m.backoffSchedule()
	idx := failures - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= len(sched) {
		idx = len(sched) - 1
	}
	return sched[idx]
}

func (m *CertManager) maxBackoff() time.Duration {
	sched := m.backoffSchedule()
	return sched[len(sched)-1]
}

func (m *CertManager) currentTime() time.Time {
	if m.now != nil {
		return m.now()
	}
	return time.Now()
}

func (m *CertManager) cappedWait(st acmeRetryState) time.Duration {
	now := m.currentTime()
	if !now.Before(st.NextAttempt) {
		return 0
	}
	wait := st.NextAttempt.Sub(now)
	maxWait := m.maxBackoff()
	if st.ExplicitRetryAfter && duplicateCertMaxRetryDelay > maxWait {
		maxWait = duplicateCertMaxRetryDelay
	}
	if wait > maxWait {
		return maxWait
	}
	return wait
}

func (m *CertManager) wait(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	if m.waitFn != nil {
		return m.waitFn(ctx, d)
	}
	return defaultACMEWait(ctx, d)
}

// Ensure loads a valid cached certificate from storage or obtains one via
// DNS-01 from the primary CA, failing over with lazy EAB only on CA outages or
// rate limits.
func (m *CertManager) Ensure(ctx context.Context) error {
	m.renewMu.Lock()
	defer m.renewMu.Unlock()

	if m.ensureCachedLocked(ctx) {
		m.clearRetryState()
		return nil
	}

	err := m.syncCert(ctx, m.primaryCfg, m.primaryIss)
	if err == nil {
		if m.fallbackIss != nil {
			m.evictCachedCert(m.fallbackIss.IssuerKey())
		}
		_, _ = m.primaryCfg.CacheManagedCertificate(ctx, m.host)
		m.clearRetryState()
		return nil
	}
	if m.fallbackCfg == nil || !ShouldFailoverACME(err) {
		return err
	}

	m.log().Warn("acme: primary CA failed; failing over to fallback CA", "host", m.host, "err", err)
	fbErr := m.syncCert(ctx, m.fallbackCfg, m.fallbackIss)
	if fbErr != nil {
		return fmt.Errorf("primary failed (%w); fallback failed: %v", err, fbErr)
	}
	m.evictCachedCert(m.primaryIss.IssuerKey())
	_, _ = m.fallbackCfg.CacheManagedCertificate(ctx, m.host)
	m.clearRetryState()
	return nil
}

func isRegistrarCapErr(err error) bool {
	var me *penapi.HomeAPIError
	return errors.As(err, &me) && me.Status == http.StatusTooManyRequests
}

func IsNonRetryableCertErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.Canceled) {
		return true
	}
	var me *penapi.HomeAPIError
	if errors.As(err, &me) {
		switch me.Status {
		case http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden,
			http.StatusConflict:
			return true
		}
	}
	var prob acme.Problem
	if errors.As(err, &prob) {
		return !ShouldFailoverACME(err) && (prob.Status == http.StatusBadRequest || prob.Status == http.StatusForbidden)
	}
	return false
}

// EnsureWithBackoff obtains or loads a certificate with persistent exponential
// backoff in StorageDir/retry.json so validation failures or service restarts
// do not hammer the CA.
func (m *CertManager) EnsureWithBackoff(ctx context.Context) error {
	if m.ensureCached(ctx) {
		m.clearRetryState()
		return nil
	}

	st := m.loadRetryState()
	if !st.NextAttempt.IsZero() {
		if wait := m.cappedWait(st); wait > 0 {
			m.log().Info("acme: backing off certificate retry",
				"host", m.host, "wait", wait.Round(time.Second), "until", st.NextAttempt.UTC().Format(time.RFC3339))
			if err := m.wait(ctx, wait); err != nil {
				return err
			}
		}
	}

	maxAttempts := 1
	if st.Failures == 0 && m.maxInProcessAttempts > 1 {
		maxAttempts = m.maxInProcessAttempts
	}

	var last error
	for attempt := 0; attempt < maxAttempts; attempt++ {
		err := m.Ensure(ctx)
		if err == nil {
			m.clearRetryState()
			return nil
		}
		last = err
		if ctx.Err() != nil {
			return last
		}
		if isRegistrarCapErr(last) {
			delay := m.maxBackoff()
			st.Failures++
			st.NextAttempt = m.currentTime().UTC().Add(delay)
			st.ExplicitRetryAfter = false
			m.saveRetryState(st)
			m.log().Warn("acme: registrar certificate limit reached",
				"host", m.host, "err", last, "next_retry", delay)
			return last
		}
		if isDuplicateCertRateLimitErr(last) {
			delay := duplicateCertRetryDelay(last, m.currentTime())
			if minWait := m.maxBackoff(); delay < minWait {
				delay = minWait
			}
			st.Failures++
			st.NextAttempt = m.currentTime().UTC().Add(delay)
			st.ExplicitRetryAfter = true
			m.saveRetryState(st)
			m.log().Error("acme: duplicate-certificate rate limit reached; skipping fallback CA",
				"host", m.host, "err", last, "next_retry", delay)
			return last
		}
		if isTooManyFailedAuthErr(last) {
			delay := failedAuthRetryDelay(last, m.currentTime())
			st.Failures++
			st.NextAttempt = m.currentTime().UTC().Add(delay)
			st.ExplicitRetryAfter = true
			m.saveRetryState(st)
			m.log().Error("acme: too many failed authorizations; backing off without fallback CA",
				"host", m.host, "err", last, "next_retry", delay)
			return last
		}
		if IsNonRetryableCertErr(last) {
			return last
		}

		st.Failures++
		delay := m.backoffDelay(st.Failures)
		st.NextAttempt = m.currentTime().UTC().Add(delay)
		st.ExplicitRetryAfter = false
		m.saveRetryState(st)

		if attempt+1 >= maxAttempts || (m.maxInProcessWait > 0 && delay > m.maxInProcessWait) {
			m.log().Warn("acme: certificate failed", "host", m.host, "err", last, "next_retry", delay)
			return last
		}
		m.log().Warn("acme: certificate failed; retrying", "host", m.host, "err", last, "retry_in", delay)
		if err := m.wait(ctx, delay); err != nil {
			return err
		}
	}
	return last
}

// RunFailoverLoop watches for background primary renewal failures that qualify
// for failover and obtains a replacement certificate from the fallback CA.
func (m *CertManager) RunFailoverLoop(ctx context.Context) {
	if m.fallbackCfg == nil {
		<-ctx.Done()
		return
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-m.failoverCh:
			m.renewMu.Lock()
			if err := m.syncCert(ctx, m.fallbackCfg, m.fallbackIss); err != nil {
				m.log().Warn("acme: fallback renewal failed", "host", m.host, "err", err)
			} else {
				m.evictCachedCert(m.primaryIss.IssuerKey())
				_, _ = m.fallbackCfg.CacheManagedCertificate(ctx, m.host)
			}
			m.renewMu.Unlock()

			if err := m.wait(ctx, time.Minute); err != nil {
				return
			}
		}
	}
}

// FallbackContact turns the operator contact handed out with a fallback EAB
// into an ACME contact URI. Google refuses accounts without a contact; the
// primary CA's accounts stay without one. Anything that isn't a plain address
// is dropped rather than sent.
func FallbackContact(addr string) []string {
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
