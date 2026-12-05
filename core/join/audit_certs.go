package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/celtiberi/hogman/core/join/internal/agent"
	"github.com/celtiberi/hogman/core/join/internal/loopbackdns"
	"github.com/celtiberi/hogman/core/join/internal/penapi"
	"github.com/celtiberi/hogman/core/join/internal/share"
	"github.com/celtiberi/hogman/core/join/internal/state"
	"github.com/celtiberi/hogman/core/join/internal/ui"
	"github.com/celtiberi/hogman/core/join/internal/updater"
)

const (
	defaultCTSourceName = "crt.sh"
	defaultCTBaseURL    = "https://crt.sh/"
	// maxCTResponseBytes caps CT JSON payloads (fail closed, never truncate).
	maxCTResponseBytes = 8 << 20 // 8 MiB
	ctQueryTimeout     = 25 * time.Second
	dirFetchTimeout    = 15 * time.Second
)

// ctLogEntry matches the fields returned by crt.sh's ?output=json endpoint.
type ctLogEntry struct {
	ID           int64  `json:"id"`
	IssuerName   string `json:"issuer_name"`
	CommonName   string `json:"common_name"`
	NameValue    string `json:"name_value"`
	NotBefore    string `json:"not_before"`
	NotAfter     string `json:"not_after"`
	SerialNumber string `json:"serial_number"`
}

type directoryNameEntry struct {
	Name string `json:"name"`
}

// certAuditFinding summarizes one deduplicated certificate entry found in
// Certificate Transparency logs for a pen zone.
type certAuditFinding struct {
	Name             string   `json:"name"`
	Issuer           string   `json:"issuer"`
	IssuerOrg        string   `json:"issuer_org,omitempty"`
	SerialNumber     string   `json:"serial_number,omitempty"`
	Known            bool     `json:"known"`
	ExpectedIssuer   bool     `json:"expected_issuer"`
	LocalShare       bool     `json:"local_share,omitempty"`
	LocalSerialMatch *bool    `json:"local_serial_match,omitempty"`
	PriorRenewal     bool     `json:"prior_renewal,omitempty"`
	Unexpected       bool     `json:"unexpected"`
	Reasons          []string `json:"reasons,omitempty"`
	NotBefore        string   `json:"not_before,omitempty"`
	NotAfter         string   `json:"not_after,omitempty"`
	LatestID         int64    `json:"latest_id,omitempty"`
	CTEntries        int      `json:"ct_entries"`
}

// certAuditReport is the structured result of `hogman audit-certs`.
type certAuditReport struct {
	OK                bool               `json:"ok"`
	Zone              string             `json:"zone"`
	Source            string             `json:"source"`
	CheckedAt         string             `json:"checked_at"`
	KnownNames        []string           `json:"known_names"`
	LocalCertWarnings []string           `json:"local_cert_warnings,omitempty"`
	ActiveChecked     int                `json:"active_checked"`
	ExpiredCount      int                `json:"expired_count"`
	UnexpectedCount   int                `json:"unexpected_count"`
	Findings          []certAuditFinding `json:"findings"`
	Expired           []certAuditFinding `json:"expired,omitempty"`
}

type auditCertsRunner struct {
	ui             *ui.UI
	configBase     func() string
	sharesBase     func() string
	now            func() time.Time
	sourceName     string
	ctBaseURL      string
	ctClient       *http.Client
	verifyEndpoint func(dir string, cfg *state.AgentConfig) (agent.EndpointState, agent.EndpointDetail)
	fetchDirectory func(ctx context.Context, cfg *state.AgentConfig) ([]string, error)
}

func defaultAuditCertsRunner(u *ui.UI) *auditCertsRunner {
	if u == nil {
		u = ui.Default()
	}
	return &auditCertsRunner{
		ui:             u,
		configBase:     state.ConfigBase,
		sharesBase:     state.SharesBase,
		now:            time.Now,
		sourceName:     defaultCTSourceName,
		ctBaseURL:      defaultCTBaseURL,
		verifyEndpoint: agent.VerifyEndpointDetail,
		fetchDirectory: fetchPenDirectoryNames,
	}
}

func (r *auditCertsRunner) cfgBase() string {
	if r.configBase != nil {
		return r.configBase()
	}
	return state.ConfigBase()
}

func (r *auditCertsRunner) sharesDir() string {
	if r.sharesBase != nil {
		return r.sharesBase()
	}
	return state.SharesBase()
}

func (r *auditCertsRunner) clock() time.Time {
	if r.now != nil {
		return r.now().UTC()
	}
	return time.Now().UTC()
}

func (r *auditCertsRunner) ctSource() string {
	if strings.TrimSpace(r.sourceName) != "" {
		return r.sourceName
	}
	return defaultCTSourceName
}

func (r *auditCertsRunner) run(args []string, o options) error {
	if len(args) > 1 {
		return usageErrorf("usage: %s audit-certs [pen]", cliBinaryName())
	}
	allPens := updater.LoadPenTargets(r.cfgBase())
	if len(allPens) == 0 {
		return errorf("no pens installed on this computer")
	}

	var target updater.PenTarget
	if len(args) == 1 && strings.TrimSpace(args[0]) != "" {
		key := leaveKey(args[0])
		matched := matchStartTargets(allPens, key)
		if len(matched) == 0 {
			return errorf("this computer isn't in a pen called %s (pens here: %s)", key, startZoneList(allPens))
		}
		if len(matched) > 1 {
			return errorf("%s matches more than one pen here (%s); give the full name", key, startZoneList(matched))
		}
		target = matched[0]
	} else {
		if len(allPens) > 1 {
			return errorf("more than one pen is installed here (%s); specify which pen to check (e.g. %s audit-certs <pen>)",
				startZoneList(allPens), cliBinaryName())
		}
		target = allPens[0]
	}

	zone := normalizeDNSName(target.Zone)
	if zone == "" {
		return errorf("invalid pen zone %q", target.Zone)
	}

	// Verify the local pen agent BEFORE making any external CT request so we
	// never leak a pen zone to crt.sh when we cannot fetch its live directory.
	verifyFn := r.verifyEndpoint
	if verifyFn == nil {
		verifyFn = agent.VerifyEndpointDetail
	}
	st, detail := verifyFn(target.Dir, target.Cfg)
	switch st {
	case agent.EndpointUp:
	case agent.EndpointDeleted:
		return errorf("%s has been deleted; run '%s leave %s' to remove it", zone, cliBinaryName(), zone)
	case agent.EndpointSquatted:
		return errorf("local proxy for %s is squatted by another process; refusing to read pen directory", zone)
	default:
		reason := ""
		if detail.Reason != "" {
			reason = " (" + detail.Reason + ")"
		}
		return errorf("%s is not running%s; start it first with '%s start %s'", zone, reason, cliBinaryName(), zone)
	}

	dirFn := r.fetchDirectory
	if dirFn == nil {
		dirFn = fetchPenDirectoryNames
	}
	dirCtx, dirCancel := context.WithTimeout(context.Background(), dirFetchTimeout)
	dirNames, err := dirFn(dirCtx, target.Cfg)
	dirCancel()
	if err != nil {
		return errorf("could not read pen directory from https://home.%s/api/directory: %v", zone, err)
	}

	known := buildKnownPenHostnames(zone, dirNames, r.sharesDir())
	localInfo, localWarnings := loadLocalShareCertInfo(zone, r.sharesDir())

	src := r.ctSource()
	// Always disclose on stderr which external public CT service is queried
	// (opt-in only, never background polled).
	r.ui.Note("Querying public Certificate Transparency log (%s) for %s — this reveals to %s that you checked this zone.", src, zone, src)

	var sp *ui.Spinner
	if !o.jsonOut {
		sp = r.ui.Spin("Querying %s for %s", src, zone)
	}
	ctCtx, ctCancel := context.WithTimeout(context.Background(), ctQueryTimeout)
	entries, err := r.queryCTLog(ctCtx, zone)
	ctCancel()
	sp.Stop()
	if err != nil {
		return errorf("could not query %s for %s: %v", src, zone, err)
	}

	rep := evaluateCTAudit(zone, src, r.clock(), known, localInfo, localWarnings, entries, o.includeExpired)
	if o.jsonOut {
		return r.ui.WriteJSON(rep)
	}

	printCertAuditReport(r.ui, rep, o.includeExpired)
	if !rep.OK {
		return errorf("found %d unexpected active certificate(s) for %s", rep.UnexpectedCount, zone)
	}
	return nil
}

func fetchPenDirectoryNames(ctx context.Context, cfg *state.AgentConfig) ([]string, error) {
	if cfg == nil {
		return nil, errors.New("missing agent config")
	}
	if _, ok := state.ParseStrictHogmanPort(cfg.ProxyAddr); !ok {
		return nil, fmt.Errorf("invalid local proxy address %q", cfg.ProxyAddr)
	}
	pu, err := url.Parse(cfg.ProxyURL())
	if err != nil || pu == nil || pu.Host == "" {
		return nil, fmt.Errorf("invalid local proxy URL %q", cfg.ProxyURL())
	}
	pool, err := penapi.TestACMECAPool()
	if err != nil {
		return nil, err
	}
	hc := &http.Client{
		Timeout: dirFetchTimeout,
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(pu),
			DialContext:     loopbackdns.NewDialContext(&net.Dialer{Timeout: 8 * time.Second, KeepAlive: 30 * time.Second}),
			TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
		},
	}
	var entries []directoryNameEntry
	if _, err := penapi.HomeAPICtx(ctx, hc, cfg.Zone, http.MethodGet, "/directory", nil, &entries); err != nil {
		return nil, err
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if n := normalizeDNSName(e.Name); n != "" {
			names = append(names, n)
		}
	}
	return names, nil
}

func buildKnownPenHostnames(zone string, dirNames []string, sharesDir string) []string {
	set := map[string]struct{}{
		"home." + zone: {},
	}
	suffix := "." + zone
	for _, raw := range dirNames {
		if n := normalizeDNSName(raw); n != "" && strings.HasSuffix(n, suffix) && !strings.HasPrefix(n, "*.") {
			set[n] = struct{}{}
		}
	}
	if sharesDir != "" {
		for _, dir := range state.AllSharesIn(sharesDir, zone) {
			if sc, err := state.LoadShare(dir); err == nil {
				if fqdn := normalizeDNSName(sc.FQDN()); fqdn != "" && strings.HasSuffix(fqdn, suffix) && !strings.HasPrefix(fqdn, "*.") {
					set[fqdn] = struct{}{}
				}
			}
		}
	}
	out := make([]string, 0, len(set))
	for n := range set {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// localShareCertInfo holds verified local CertMagic certificate state for one
// share configured on this computer.
type localShareCertInfo struct {
	knownSerials     map[string]bool // current leaf cert(s) + issued-serials history
	currentNotBefore time.Time       // newest current leaf cert NotBefore (UTC)
}

// loadLocalShareCertInfo scans locally stored CertMagic certificates and
// append-only issued-serials history for shares configured on this device in
// zone. Any local share whose certificate files cannot be read (e.g. owned by
// another service user or missing) is reported explicitly in warnings
// rather than silently weakening verification.
func loadLocalShareCertInfo(zone, sharesDir string) (map[string]*localShareCertInfo, []string) {
	out := map[string]*localShareCertInfo{}
	var warnings []string
	if sharesDir == "" {
		return out, nil
	}
	suffix := "." + zone
	sharedACMEDir := filepath.Join(sharesDir, "acme")
	sharedCertsRoot := filepath.Join(sharedACMEDir, "certificates")
	sharedHistory := readIssuedSerialHistory(filepath.Join(sharedACMEDir, share.IssuedSerialsFilename))

	for _, dir := range state.AllSharesIn(sharesDir, zone) {
		sc, err := state.LoadShare(dir)
		if err != nil {
			continue
		}
		fqdn := normalizeDNSName(sc.FQDN())
		if fqdn == "" || !strings.HasSuffix(fqdn, suffix) || strings.HasPrefix(fqdn, "*.") {
			continue
		}
		info := &localShareCertInfo{knownSerials: map[string]bool{}}
		for s := range sharedHistory[fqdn] {
			info.knownSerials[s] = true
		}
		for s := range readIssuedSerialHistory(filepath.Join(dir, "acme", share.IssuedSerialsFilename))[fqdn] {
			info.knownSerials[s] = true
		}

		var readErr string
		foundLeaf := false
		certDirs := []string{
			sharedCertsRoot,
			filepath.Join(dir, "acme", "certificates"),
		}
		for _, root := range certDirs {
			issuers, err := os.ReadDir(root)
			if err != nil {
				if !os.IsNotExist(err) && readErr == "" {
					readErr = err.Error()
				}
				continue
			}
			for _, iss := range issuers {
				if !iss.IsDir() {
					continue
				}
				siteDir := filepath.Join(root, iss.Name(), fqdn)
				entries, err := os.ReadDir(siteDir)
				if err != nil {
					if !os.IsNotExist(err) && readErr == "" {
						readErr = err.Error()
					}
					continue
				}
				for _, ent := range entries {
					if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".crt") {
						continue
					}
					certPath := filepath.Join(siteDir, ent.Name())
					serial, notBefore, rerr := readLeafCertMeta(certPath, fqdn)
					if rerr != nil {
						if readErr == "" {
							readErr = rerr.Error()
						}
						continue
					}
					foundLeaf = true
					info.knownSerials[serial] = true
					if !notBefore.IsZero() && notBefore.After(info.currentNotBefore) {
						info.currentNotBefore = notBefore.UTC()
					}
				}
			}
		}

		if len(info.knownSerials) > 0 {
			out[fqdn] = info
		}
		if !foundLeaf {
			reason := "no local certificate file found"
			if readErr != "" {
				reason = readErr
			}
			scope := "checked hostname and issuer only"
			if len(info.knownSerials) > 0 {
				scope = "checked historical serials only; current leaf certificate could not be verified"
			}
			warnings = append(warnings, fmt.Sprintf("%s: local certs unreadable (%s); %s",
				penapi.SanitizeAPIErrorMsg(fqdn), penapi.SanitizeAPIErrorMsg(reason), scope))
		}
	}
	sort.Strings(warnings)
	return out, warnings
}

func readIssuedSerialHistory(path string) map[string]map[string]bool {
	out := map[string]map[string]bool{}
	raw, err := os.ReadFile(path)
	if err != nil || len(raw) == 0 || len(raw) > 2*1024*1024 {
		return out
	}
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 {
			continue
		}
		fqdn := normalizeDNSName(fields[0])
		serial := normalizeHexSerial(fields[1])
		if fqdn == "" || serial == "" {
			continue
		}
		if out[fqdn] == nil {
			out[fqdn] = map[string]bool{}
		}
		out[fqdn][serial] = true
	}
	return out
}

func readLeafCertMeta(certPath, wantFQDN string) (string, time.Time, error) {
	raw, err := os.ReadFile(certPath)
	if err != nil {
		return "", time.Time{}, err
	}
	if len(raw) == 0 || len(raw) > 256*1024 {
		return "", time.Time{}, errors.New("certificate file empty or exceeds 256 KiB")
	}
	for len(raw) > 0 {
		var blk *pem.Block
		blk, raw = pem.Decode(raw)
		if blk == nil {
			break
		}
		if blk.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return "", time.Time{}, err
		}
		if cert.IsCA || cert.SerialNumber == nil {
			return "", time.Time{}, errors.New("first PEM block is not a leaf certificate")
		}
		if err := cert.VerifyHostname(wantFQDN); err != nil {
			return "", time.Time{}, err
		}
		s := normalizeHexSerial(cert.SerialNumber.Text(16))
		if s == "" {
			return "", time.Time{}, errors.New("empty certificate serial")
		}
		return s, cert.NotBefore.UTC(), nil
	}
	return "", time.Time{}, errors.New("no PEM certificate block found")
}

func normalizeHexSerial(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.TrimPrefix(s, "0x")
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == ':' || c == '-' || c == ' ' {
			continue
		}
		if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') {
			b.WriteByte(c)
			continue
		}
		return ""
	}
	clean := strings.TrimLeft(b.String(), "0")
	if clean == "" && b.Len() > 0 {
		return "0"
	}
	return clean
}

func ctCheckRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 3 {
		return errors.New("stopped after 3 redirects")
	}
	if !strings.EqualFold(req.URL.Scheme, "https") {
		return errors.New("refusing non-HTTPS redirect from CT log")
	}
	if len(via) > 0 && !strings.EqualFold(req.URL.Host, via[0].URL.Host) {
		return fmt.Errorf("refusing cross-host redirect from CT log to %s", req.URL.Host)
	}
	return nil
}

func (r *auditCertsRunner) queryCTLog(ctx context.Context, zone string) ([]ctLogEntry, error) {
	base := strings.TrimSpace(r.ctBaseURL)
	if base == "" {
		base = defaultCTBaseURL
	}
	u, err := url.Parse(base)
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.Host == "" {
		return nil, fmt.Errorf("invalid CT log URL %q (must use https://)", base)
	}
	q := u.Query()
	q.Set("q", "%."+zone)
	q.Set("output", "json")
	u.RawQuery = q.Encode()

	hc := r.ctClient
	if hc == nil {
		var tr *http.Transport
		if dt, ok := http.DefaultTransport.(*http.Transport); ok {
			tr = dt.Clone()
		} else {
			tr = &http.Transport{Proxy: http.ProxyFromEnvironment}
		}
		tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
		hc = &http.Client{
			Timeout:       ctQueryTimeout,
			Transport:     tr,
			CheckRedirect: ctCheckRedirect,
		}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "hogman/"+version)

	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxCTResponseBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxCTResponseBytes {
		return nil, fmt.Errorf("CT log response exceeded %d bytes (refusing truncated audit)", maxCTResponseBytes)
	}
	if resp.StatusCode != http.StatusOK {
		if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
			return nil, fmt.Errorf("HTTP %d (the public CT log may be busy or rate-limiting; try again in a minute)", resp.StatusCode)
		}
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}

	trimmed := strings.TrimSpace(string(body))
	if trimmed == "" || trimmed == "null" {
		return nil, nil
	}
	var entries []ctLogEntry
	if err := json.Unmarshal(body, &entries); err != nil {
		return nil, fmt.Errorf("unexpected CT log response format: %w", err)
	}
	return entries, nil
}

type ctAggKey struct {
	name           string
	issuer         string
	expired        bool
	serialMismatch bool
	priorRenewal   bool
	serial         string // populated when serialMismatch or priorRenewal so distinct certs stay separate
}

type ctAggState struct {
	finding  certAuditFinding
	notAfter time.Time
	hasAfter bool
}

func evaluateCTAudit(zone, source string, now time.Time, knownNames []string, localInfo map[string]*localShareCertInfo, localWarnings []string, entries []ctLogEntry, includeExpired bool) certAuditReport {
	knownSet := make(map[string]bool, len(knownNames))
	for _, n := range knownNames {
		knownSet[normalizeDNSName(n)] = true
	}

	suffix := "." + zone
	agg := make(map[ctAggKey]*ctAggState)

	// For each local share, compute the earliest not_before covered by
	// known serials (current leaf cert and any CT entry whose serial matches
	// issued-serials history). Only unmatched certs strictly older than that
	// earliest recorded cert stay soft ("likely a previous renewal"); any
	// unmatched cert issued between two recorded renewals fails hard.
	earliestKnownNotBefore := make(map[string]time.Time, len(localInfo))
	for fqdn, li := range localInfo {
		if li != nil && !li.currentNotBefore.IsZero() {
			earliestKnownNotBefore[fqdn] = li.currentNotBefore
		}
	}
	for _, e := range entries {
		normSerial := normalizeHexSerial(e.SerialNumber)
		if normSerial == "" {
			continue
		}
		nb, hasNB := parseCTTime(e.NotBefore)
		if !hasNB {
			continue
		}
		for _, rawName := range extractCTEntryNames(e) {
			dnsName := normalizeDNSName(rawName)
			li := localInfo[dnsName]
			if li == nil || !li.knownSerials[normSerial] {
				continue
			}
			if cur, ok := earliestKnownNotBefore[dnsName]; !ok || nb.Before(cur) {
				earliestKnownNotBefore[dnsName] = nb
			}
		}
	}

	for _, e := range entries {
		names := extractCTEntryNames(e)
		if len(names) == 0 {
			continue
		}
		nb, hasNB := parseCTTime(e.NotBefore)
		na, hasNA := parseCTTime(e.NotAfter)
		// Fail closed: an unparseable not_after is treated as active.
		expired := hasNA && !na.After(now)

		sanIssuer := penapi.SanitizeAPIErrorMsg(e.IssuerName)
		issuerOrg := penapi.SanitizeAPIErrorMsg(parseIssuerOrg(e.IssuerName))
		expectedIss := isExpectedCTIssuer(issuerOrg)
		normSerial := normalizeHexSerial(e.SerialNumber)

		seenInEntry := make(map[string]bool, len(names))
		for _, rawName := range names {
			dnsName := normalizeDNSName(rawName)
			if dnsName == "" || seenInEntry[dnsName] {
				continue
			}
			if dnsName != zone && !strings.HasSuffix(dnsName, suffix) {
				continue
			}
			seenInEntry[dnsName] = true

			sanName := penapi.SanitizeAPIErrorMsg(dnsName)
			isKnown := knownSet[dnsName]
			li := localInfo[dnsName]
			isLocalShare := li != nil && len(li.knownSerials) > 0
			var localMatchPtr *bool
			serialMismatch := false
			priorRenewal := false
			if isLocalShare {
				if normSerial == "" {
					// Fail closed: an active CT entry for a local share that
					// lacks a parseable serial cannot be verified against local
					// CertMagic serials.
					if !expired {
						matched := false
						localMatchPtr = &matched
						serialMismatch = true
					}
				} else {
					matched := li.knownSerials[normSerial]
					localMatchPtr = &matched
					if !expired && !matched {
						// Only unmatched active certs issued strictly before the
						// earliest known cert for this share (earliest CT entry
						// matching issued-serials history, or the current leaf cert
						// when no earlier history exists) are treated as soft likely
						// prior renewals. Unparseable not_before or
						// not_before >= cutoff fails hard, catching rogue certs
						// issued between two recorded renewals.
						cutoff := earliestKnownNotBefore[dnsName]
						if hasNB && !cutoff.IsZero() && nb.Before(cutoff) {
							priorRenewal = true
						} else {
							serialMismatch = true
						}
					}
				}
			}

			unexpected := !isKnown || !expectedIss || serialMismatch
			var reasons []string
			if !isKnown {
				reasons = append(reasons, "not_in_directory")
			}
			if !expectedIss {
				reasons = append(reasons, "unexpected_issuer")
			}
			if serialMismatch {
				reasons = append(reasons, "serial_mismatch")
			}
			if priorRenewal {
				reasons = append(reasons, "unverified_prior_renewal")
			}

			k := ctAggKey{
				name:           sanName,
				issuer:         sanIssuer,
				expired:        expired,
				serialMismatch: serialMismatch,
				priorRenewal:   priorRenewal,
			}
			if serialMismatch || priorRenewal {
				k.serial = normSerial
			}
			cur, ok := agg[k]
			if !ok {
				f := certAuditFinding{
					Name:             sanName,
					Issuer:           sanIssuer,
					IssuerOrg:        issuerOrg,
					SerialNumber:     normSerial,
					Known:            isKnown,
					ExpectedIssuer:   expectedIss,
					LocalShare:       isLocalShare,
					LocalSerialMatch: localMatchPtr,
					PriorRenewal:     priorRenewal,
					Unexpected:       unexpected,
					Reasons:          reasons,
					LatestID:         e.ID,
					CTEntries:        1,
				}
				if hasNB {
					f.NotBefore = nb.UTC().Format(time.RFC3339)
				}
				if hasNA {
					f.NotAfter = na.UTC().Format(time.RFC3339)
				}
				agg[k] = &ctAggState{finding: f, notAfter: na, hasAfter: hasNA}
				continue
			}

			cur.finding.CTEntries++
			newer := false
			switch {
			case !cur.hasAfter && hasNA:
				newer = false // preserve fail-closed unknown expiry
			case cur.hasAfter && hasNA && na.After(cur.notAfter):
				newer = true
			case cur.hasAfter == hasNA && na.Equal(cur.notAfter) && e.ID > cur.finding.LatestID:
				newer = true
			}
			if newer {
				cur.notAfter = na
				cur.hasAfter = hasNA
				cur.finding.LatestID = e.ID
				if normSerial != "" {
					cur.finding.SerialNumber = normSerial
				}
				if hasNB {
					cur.finding.NotBefore = nb.UTC().Format(time.RFC3339)
				}
				if hasNA {
					cur.finding.NotAfter = na.UTC().Format(time.RFC3339)
				}
			}
		}
	}

	active := make([]certAuditFinding, 0)
	expired := make([]certAuditFinding, 0)
	unexpectedCount := 0
	for k, st := range agg {
		if k.expired {
			expired = append(expired, st.finding)
		} else {
			if st.finding.Unexpected {
				unexpectedCount++
			}
			active = append(active, st.finding)
		}
	}

	sortFindings := func(fs []certAuditFinding) {
		sort.Slice(fs, func(i, j int) bool {
			if fs[i].Unexpected != fs[j].Unexpected {
				return fs[i].Unexpected
			}
			if fs[i].PriorRenewal != fs[j].PriorRenewal {
				return fs[i].PriorRenewal
			}
			if fs[i].Name != fs[j].Name {
				return fs[i].Name < fs[j].Name
			}
			if fs[i].Issuer != fs[j].Issuer {
				return fs[i].Issuer < fs[j].Issuer
			}
			return fs[i].SerialNumber < fs[j].SerialNumber
		})
	}
	sortFindings(active)
	sortFindings(expired)

	rep := certAuditReport{
		OK:                unexpectedCount == 0,
		Zone:              zone,
		Source:            source,
		CheckedAt:         now.UTC().Format(time.RFC3339),
		KnownNames:        knownNames,
		LocalCertWarnings: localWarnings,
		ActiveChecked:     len(active),
		ExpiredCount:      len(expired),
		UnexpectedCount:   unexpectedCount,
		Findings:          active,
	}
	if includeExpired {
		rep.Expired = expired
	}
	return rep
}

func extractCTEntryNames(e ctLogEntry) []string {
	var out []string
	if strings.TrimSpace(e.NameValue) != "" {
		for _, line := range strings.FieldsFunc(e.NameValue, func(r rune) bool { return r == '\n' || r == '\r' }) {
			if s := strings.TrimSpace(line); s != "" {
				out = append(out, s)
			}
		}
	}
	if cn := strings.TrimSpace(e.CommonName); cn != "" {
		out = append(out, cn)
	}
	return out
}

func normalizeDNSName(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.TrimSuffix(s, ".")
	return s
}

func parseCTTime(raw string) (time.Time, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}, false
	}
	layouts := []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02T15:04:05.999999999",
		"2006-01-02T15:04:05",
		"2006-01-02 15:04:05",
	}
	for _, layout := range layouts {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

// parseIssuerOrg extracts the sole Organization (O=) RDN attribute from a CT
// log's comma-separated issuer distinguished name (e.g. "C=US, O=Let's Encrypt, CN=E6").
// Multiple O= attributes or non-O= fields (such as CN=) are rejected so a rogue
// CA cannot spoof an expected organization name.
func parseIssuerOrg(issuerDN string) string {
	parts := splitRDNs(issuerDN)
	org := ""
	seen := 0
	for _, p := range parts {
		k, v, ok := strings.Cut(strings.TrimSpace(p), "=")
		if !ok {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(k), "O") {
			seen++
			if seen > 1 {
				return ""
			}
			val := strings.TrimSpace(v)
			if len(val) >= 2 && val[0] == '"' && val[len(val)-1] == '"' {
				val = val[1 : len(val)-1]
			}
			org = strings.ReplaceAll(val, `\,`, ",")
		}
	}
	return org
}

func splitRDNs(dn string) []string {
	var parts []string
	var cur strings.Builder
	inQuotes := false
	escaped := false
	for i := 0; i < len(dn); i++ {
		ch := dn[i]
		if escaped {
			cur.WriteByte(ch)
			escaped = false
			continue
		}
		if ch == '\\' {
			cur.WriteByte(ch)
			escaped = true
			continue
		}
		if ch == '"' {
			inQuotes = !inQuotes
			cur.WriteByte(ch)
			continue
		}
		if ch == ',' && !inQuotes {
			parts = append(parts, cur.String())
			cur.Reset()
			continue
		}
		cur.WriteByte(ch)
	}
	if cur.Len() > 0 {
		parts = append(parts, cur.String())
	}
	return parts
}

func isExpectedCTIssuer(org string) bool {
	switch strings.TrimSpace(org) {
	case "Let's Encrypt", "Google Trust Services", "Google Trust Services LLC":
		return true
	default:
		return false
	}
}

func printCertAuditReport(u *ui.UI, rep certAuditReport, includeExpired bool) {
	shareCount := len(rep.KnownNames) - 1
	if shareCount < 0 {
		shareCount = 0
	}
	u.Say("Certificate Transparency audit for %s (source: %s)", rep.Zone, rep.Source)
	u.Say("Pen directory: %d known hostnames (home.%s + %d share(s))", len(rep.KnownNames), rep.Zone, shareCount)
	if len(rep.LocalCertWarnings) > 0 {
		u.Say("")
		for _, w := range rep.LocalCertWarnings {
			u.Say("! %s", w)
		}
	}
	if len(rep.Findings) == 0 {
		u.Say("No active certificates found in %s for %s.", rep.Source, rep.Zone)
	} else {
		u.Say("")
		u.Say("Active certificates:")
		for _, f := range rep.Findings {
			printFindingLine(u, f, false)
		}
	}
	if includeExpired && len(rep.Expired) > 0 {
		u.Say("")
		u.Say("Expired certificates:")
		for _, f := range rep.Expired {
			printFindingLine(u, f, true)
		}
	}
	u.Say("")
	if rep.OK {
		if !includeExpired && rep.ExpiredCount > 0 {
			u.Say("✓ No unexpected active certificates found (%d active checked, %d expired omitted; pass --include-expired to list them).",
				rep.ActiveChecked, rep.ExpiredCount)
		} else {
			u.Say("✓ No unexpected active certificates found (%d active checked).", rep.ActiveChecked)
		}
		return
	}
	u.Say("! %d unexpected active certificate(s) found (%d active checked).", rep.UnexpectedCount, rep.ActiveChecked)
	u.Say("  Note: recently stopped, renamed, or renewed share certificates remain active in public CT logs until expiry.")
	u.Say("  Investigate any hostname, issuer, or certificate serial you do not recognize.")
}

func printFindingLine(u *ui.UI, f certAuditFinding, expired bool) {
	icon := "✓"
	if f.Unexpected {
		icon = "!"
	}
	issuerLabel := f.IssuerOrg
	if issuerLabel == "" {
		issuerLabel = f.Issuer
	}
	if issuerLabel == "" {
		issuerLabel = "unknown issuer"
	}
	expLabel := "unknown expiry"
	if f.NotAfter != "" {
		if t, err := time.Parse(time.RFC3339, f.NotAfter); err == nil {
			if expired {
				expLabel = "expired " + t.Format("2006-01-02")
			} else {
				expLabel = "expires " + t.Format("2006-01-02")
			}
		}
	}
	if !f.Unexpected {
		if f.PriorRenewal {
			ref := ""
			if f.LatestID > 0 {
				ref = fmt.Sprintf(", crt.sh#%d", f.LatestID)
			}
			u.Say("  ~ %-42s (unverified: likely a previous renewal; %s, %s%s)", f.Name, issuerLabel, expLabel, ref)
			return
		}
		if f.LocalSerialMatch != nil && *f.LocalSerialMatch {
			u.Say("  %s %-42s (%s, local share cert verified, %s)", icon, f.Name, issuerLabel, expLabel)
			return
		}
		u.Say("  %s %-42s (%s, %s)", icon, f.Name, issuerLabel, expLabel)
		return
	}
	var notes []string
	if !f.Known {
		notes = append(notes, "UNEXPECTED NAME — not in pen directory")
	}
	if !f.ExpectedIssuer {
		notes = append(notes, "UNEXPECTED ISSUER: "+issuerLabel)
	}
	if f.LocalSerialMatch != nil && !*f.LocalSerialMatch {
		notes = append(notes, "KNOWN NAME — certificate not issued by this share")
	}
	ref := ""
	if f.LatestID > 0 {
		ref = fmt.Sprintf(", crt.sh#%d", f.LatestID)
	}
	if !f.ExpectedIssuer {
		u.Say("  %s %-42s (%s; %s%s)", icon, f.Name, strings.Join(notes, "; "), expLabel, ref)
		return
	}
	u.Say("  %s %-42s (%s; %s, %s%s)", icon, f.Name, strings.Join(notes, "; "), issuerLabel, expLabel, ref)
}
