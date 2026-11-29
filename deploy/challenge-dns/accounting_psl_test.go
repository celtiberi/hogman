package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
)

type testIssuerPKI struct {
	rootCert *x509.Certificate
	rootKey  *ecdsa.PrivateKey
	intCert  *x509.Certificate
	intKey   *ecdsa.PrivateKey
	intPEM   []byte
	roots    *x509.CertPool
}

func newTestIssuerPKI(t *testing.T, baseTime time.Time) *testIssuerPKI {
	t.Helper()
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test Pinned Root CA"},
		NotBefore:             baseTime.Add(-24 * time.Hour),
		NotAfter:              baseTime.Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	rootCert, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatal(err)
	}

	intKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	intTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "Test Intermediate CA"},
		NotBefore:             baseTime.Add(-24 * time.Hour),
		NotAfter:              baseTime.Add(5 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	intDER, err := x509.CreateCertificate(rand.Reader, intTmpl, rootCert, &intKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	intCert, err := x509.ParseCertificate(intDER)
	if err != nil {
		t.Fatal(err)
	}
	intPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: intDER})

	pool := x509.NewCertPool()
	pool.AddCert(rootCert)
	return &testIssuerPKI{
		rootCert: rootCert,
		rootKey:  rootKey,
		intCert:  intCert,
		intKey:   intKey,
		intPEM:   intPEM,
		roots:    pool,
	}
}

func (p *testIssuerPKI) issueChain(t *testing.T, dnsNames []string, notBefore, notAfter time.Time, isCA bool) []byte {
	t.Helper()
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: dnsNames[0]},
		DNSNames:              dnsNames,
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  isCA,
	}
	if isCA {
		tmpl.KeyUsage |= x509.KeyUsageCertSign
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, tmpl, p.intCert, &leafKey.PublicKey, p.intKey)
	if err != nil {
		t.Fatal(err)
	}
	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
	return append(leafPEM, p.intPEM...)
}

func hostFor(sub, pen string) string {
	return sub + "." + pen + "." + testZones.Pens
}

func TestEmbeddedIssuerRootsLoadCleanly(t *testing.T) {
	certs, err := parsePEMCertChain(embeddedIssuerRootsPEM)
	if err != nil {
		t.Fatalf("parse embedded roots.pem: %v", err)
	}
	if len(certs) != 6 {
		t.Fatalf("embedded roots count = %d, want 6 (ISRG X1/X2 + GTS R1..R4)", len(certs))
	}
	if defaultIssuerRoots() == nil {
		t.Fatal("defaultIssuerRoots returned nil")
	}
}

func TestIdentifierSetKeySingleNameAssertion(t *testing.T) {
	got, err := identifierSetKey("_acme-challenge.Home.Alice.pens.hogman.network.")
	if err != nil || got != "dns:home.alice.pens.hogman.network" {
		t.Fatalf("identifierSetKey valid = (%q, %v), want dns:home.alice.pens.hogman.network", got, err)
	}
	bad := []string{
		"home.alice.pens.hogman.network",                      // missing _acme-challenge.
		"_acme-challenge.a.example.com,b.example.com",         // multi-SAN comma
		"_acme-challenge.*.alice.pens.hogman.network",         // wildcard
		"_acme-challenge.a.example.com b.example.com",         // whitespace
		"_acme-challenge.singlelabel",                         // not FQDN
		"_acme-challenge.bad_label.alice.pens.hogman.network", // invalid label
	}
	for _, in := range bad {
		if got, err := identifierSetKey(in); err == nil {
			t.Errorf("identifierSetKey(%q) = %q, want error", in, got)
		}
	}
}

// TestAttemptOnlyNamesNeverBecomeRenewals verifies that TXT-only attempts over
// weeks 1-3 (without cryptographic proof via POST /v1/issued) NEVER populate
// Known, so a week-4 burst is counted 100% as new certificates against all
// hourly, weekly, and F_cap limits.
func TestAttemptOnlyNamesNeverBecomeRenewals(t *testing.T) {
	s, now := newTestStore(t)
	s.caps.LEWeeklyAllowance = 300
	s.caps.PaidWeeklyReserveFloor = 140
	s.caps.FreeHourlyCap = 2
	s.caps.FreeWeeklyCap = 4

	freeCred, _, err := s.AddCredWithPlan("pen", penA, "free")
	if err != nil {
		t.Fatal(err)
	}

	// Weeks 1-3: write TXT-only for 4 distinct names per week (12 total), never
	// submitting a proven certificate to POST /v1/issued.
	var farmed []string
	for week := 0; week < 3; week++ {
		if week > 0 {
			*now = now.Add(8 * 24 * time.Hour)
		}
		for i := 0; i < 4; i++ {
			if i == 2 {
				*now = now.Add(hourlyWindow)
			}
			sub := fmt.Sprintf("farm-w%d-n%d", week, i)
			farmed = append(farmed, sub)
			if err := s.PutTXT(freeCred, ch(sub, penA), val1); err != nil {
				t.Fatalf("week %d name %d: %v", week, i, err)
			}
		}
	}

	// Week 4: Seen has pruned all 12 previous attempts. Attempting to burst the
	// 12 farmed names MUST treat every single one as NEW (blocked by 2/hr and 4/7d).
	*now = now.Add(8 * 24 * time.Hour)
	for i := 0; i < 2; i++ {
		if err := s.PutTXT(freeCred, ch(farmed[i], penA), val2); err != nil {
			t.Fatalf("week 4 first 2 names (%s): %v", farmed[i], err)
		}
	}
	if err := s.PutTXT(freeCred, ch(farmed[2], penA), val2); !errors.Is(err, errHourlyCap) {
		t.Fatalf("week 4 3rd farmed name in same hour = %v, want errHourlyCap (must not be renewal-exempt)", err)
	}

	*now = now.Add(hourlyWindow)
	for i := 2; i < 4; i++ {
		if err := s.PutTXT(freeCred, ch(farmed[i], penA), val2); err != nil {
			t.Fatalf("week 4 next 2 names (%s): %v", farmed[i], err)
		}
	}
	if err := s.PutTXT(freeCred, ch(farmed[4], penA), val2); !errors.Is(err, errCap) {
		t.Fatalf("week 4 5th farmed name = %v, want errCap (must count against FreeWeeklyCap)", err)
	}

	if b := s.Budget(); b.FreeNew7d != 4 || b.TotalNew7d != 4 {
		t.Fatalf("week 4 budget = %+v, want FreeNew7d=4 TotalNew7d=4 (all farmed names counted as new)", b)
	}
}

func TestRenewalExemptionRetentionRenewalCapAndPurgeDeletion(t *testing.T) {
	s, now := newTestStore(t)
	pki := newTestIssuerPKI(t, *now)
	s.allowedRoots = pki.roots
	s.caps.LEWeeklyAllowance = 300
	s.caps.PaidWeeklyReserveFloor = 140
	s.caps.FreeRenewalHourlyCap = 4

	freeCred, freeTok, err := s.AddCredWithPlan("pen", penA, "free")
	if err != nil {
		t.Fatal(err)
	}
	h := (&API{store: s}).Handler()

	// Issue 4 distinct names on a Free pen across 2 hours and prove issuance
	// for each via POST /v1/issued.
	names := []string{"home", "photos", "notes", "wiki"}
	for i, sub := range names {
		if i == 2 {
			*now = now.Add(hourlyWindow)
		}
		if err := s.PutTXT(freeCred, ch(sub, penA), val1); err != nil {
			t.Fatalf("initial %s: %v", sub, err)
		}
		host := hostFor(sub, penA)
		chain := pki.issueChain(t, []string{host}, now.Add(-time.Hour), now.Add(90*24*time.Hour), false)
		rec := doAPI(t, h, http.MethodPost, "/v1/issued", freeTok, issuedReq{FQDN: host, ChainPEM: string(chain)})
		if rec.Code != http.StatusOK {
			t.Fatalf("POST /v1/issued %s = %d (%s), want 200", sub, rec.Code, rec.Body.String())
		}
	}
	b := s.Budget()
	if b.FreeNew7d != 4 || b.TotalNew7d != 4 {
		t.Fatalf("initial budget = %+v, want FreeNew7d=4 TotalNew7d=4", b)
	}

	// Day 14 (inside day 8..20 early ARI renewal window): renewing all 4 proven
	// names in the SAME hour succeeds (exempt from Free 2/hr new cap & 7d budget).
	*now = now.Add(14 * 24 * time.Hour)
	for _, sub := range names {
		if err := s.PutTXT(freeCred, ch(sub, penA), val2); err != nil {
			t.Fatalf("day-14 renewal %s: %v", sub, err)
		}
	}
	b = s.Budget()
	if b.FreeNew7d != 0 || b.TotalNew7d != 0 {
		t.Fatalf("day-14 renewals counted as new certs: %+v", b)
	}

	// Looser per-pen hourly cap on renewals prevents unbounded renewal storms:
	// with FreeRenewalHourlyCap=4, a 5th distinct renewal burst in the same hour
	// (outside validationRetryWindow) MUST hit errRenewalHourlyCap.
	*now = now.Add(validationRetryWindow + time.Minute)
	err = s.PutTXT(freeCred, ch("home", penA), val3)
	if !errors.Is(err, errRenewalHourlyCap) {
		t.Fatalf("5th renewal burst in same hour = %v, want errRenewalHourlyCap", err)
	}
	var rle *rateLimitError
	if !errors.As(err, &rle) || rle.retryAfter < time.Second {
		t.Fatalf("errRenewalHourlyCap missing Retry-After: %v", err)
	}

	// Reload from disk and verify Known survives restart for Day-60 renewals.
	s2, err := OpenStore(s.path, testZones)
	if err != nil {
		t.Fatal(err)
	}
	s2.caps = s.caps
	s2.now = s.now
	s2.allowedRoots = pki.roots
	*now = now.Add(46 * 24 * time.Hour) // day 60 total
	for _, sub := range names {
		if err := s2.PutTXT(freeCred, ch(sub, penA), val1); err != nil {
			t.Fatalf("day-60 renewal after reload %s: %v", sub, err)
		}
	}
	if b := s2.Budget(); b.FreeNew7d != 0 || b.TotalNew7d != 0 {
		t.Fatalf("day-60 renewals counted as new certs: %+v", b)
	}

	// Advance past knownRetention (100d): Known entries prune on next write so
	// stale names do not stay exempt forever.
	*now = now.Add(knownRetention + time.Hour)
	if err := s2.PutTXT(freeCred, ch("home", penA), val2); err != nil {
		t.Fatalf("post-retention write: %v", err)
	}
	s2.mu.Lock()
	knownCount := len(s2.st.Known[freeCred.ID])
	s2.mu.Unlock()
	if knownCount != 0 {
		t.Fatalf("Known entries after 100d prune without new /v1/issued = %d, want 0", knownCount)
	}

	// Re-prove one cert, then purge credential and verify Known, Repeats, and
	// RenewalHourly are deleted immediately.
	freshChain := pki.issueChain(t, []string{hostFor("home", penA)}, now.Add(-time.Hour), now.Add(90*24*time.Hour), false)
	if err := s2.RecordIssued(freeCred, hostFor("home", penA), freshChain); err != nil {
		t.Fatal(err)
	}
	if err := s2.RemoveCred(freeCred.ID); err != nil {
		t.Fatal(err)
	}
	s2.mu.Lock()
	_, hasKnown := s2.st.Known[freeCred.ID]
	_, hasRepeats := s2.st.Repeats[freeCred.ID]
	_, hasRenHourly := s2.st.RenewalHourly[freeCred.ID]
	s2.mu.Unlock()
	if hasKnown || hasRepeats || hasRenHourly {
		t.Fatalf("RemoveCred left stale entries: hasKnown=%v hasRepeats=%v hasRenHourly=%v", hasKnown, hasRepeats, hasRenHourly)
	}
}

// TestPostIssuedVerificationAndD56Limits checks every rejection case on
// POST /v1/issued: forged/self-signed/untrusted leaves, multi-SAN, wildcard,
// out-of-scope pen, host credential, stale NotBefore, expired cert, CA leaf,
// unknown JSON fields, and oversized body (> 64 KiB -> 413, never truncated).
func TestPostIssuedVerificationAndD56Limits(t *testing.T) {
	s, now := newTestStore(t)
	pki := newTestIssuerPKI(t, *now)
	roguePKI := newTestIssuerPKI(t, *now)
	s.allowedRoots = pki.roots

	credA, tokA, err := s.AddCredWithPlan("pen", penA, "free")
	if err != nil {
		t.Fatal(err)
	}
	_, tokHost, err := s.AddCred("host", "")
	if err != nil {
		t.Fatal(err)
	}
	h := (&API{store: s}).Handler()

	hostA := hostFor("home", penA)
	hostB := hostFor("home", penB)

	// Self-signed leaf cert for hostA.
	selfKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	selfTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(99),
		Subject:      pkix.Name{CommonName: hostA},
		DNSNames:     []string{hostA},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(90 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	selfDER, err := x509.CreateCertificate(rand.Reader, selfTmpl, selfTmpl, &selfKey.PublicKey, selfKey)
	if err != nil {
		t.Fatal(err)
	}
	selfPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: selfDER})

	cases := []struct {
		name     string
		tok      string
		fqdn     string
		chainPEM []byte
		wantCode int
	}{
		{"self-signed leaf", tokA, hostA, selfPEM, http.StatusBadRequest},
		{"untrusted rogue CA", tokA, hostA, roguePKI.issueChain(t, []string{hostA}, now.Add(-time.Hour), now.Add(90*24*time.Hour), false), http.StatusBadRequest},
		{"multi-SAN cert", tokA, hostA, pki.issueChain(t, []string{hostA, hostFor("extra", penA)}, now.Add(-time.Hour), now.Add(90*24*time.Hour), false), http.StatusBadRequest},
		{"wildcard SAN", tokA, hostA, pki.issueChain(t, []string{"*." + penA + "." + testZones.Pens}, now.Add(-time.Hour), now.Add(90*24*time.Hour), false), http.StatusBadRequest},
		{"SAN mismatch", tokA, hostA, pki.issueChain(t, []string{hostFor("other", penA)}, now.Add(-time.Hour), now.Add(90*24*time.Hour), false), http.StatusBadRequest},
		{"stale NotBefore (>24h)", tokA, hostA, pki.issueChain(t, []string{hostA}, now.Add(-25*time.Hour), now.Add(90*24*time.Hour), false), http.StatusBadRequest},
		{"expired leaf", tokA, hostA, pki.issueChain(t, []string{hostA}, now.Add(-12*time.Hour), now.Add(-time.Minute), false), http.StatusBadRequest},
		{"future NotBefore", tokA, hostA, pki.issueChain(t, []string{hostA}, now.Add(time.Hour), now.Add(90*24*time.Hour), false), http.StatusBadRequest},
		{"CA leaf rejected", tokA, hostA, pki.issueChain(t, []string{hostA}, now.Add(-time.Hour), now.Add(90*24*time.Hour), true), http.StatusBadRequest},
		{"other pen out of scope", tokA, hostB, pki.issueChain(t, []string{hostB}, now.Add(-time.Hour), now.Add(90*24*time.Hour), false), http.StatusForbidden},
		{"host cred forbidden", tokHost, hostA, pki.issueChain(t, []string{hostA}, now.Add(-time.Hour), now.Add(90*24*time.Hour), false), http.StatusForbidden},
		{"no bearer token", "", hostA, selfPEM, http.StatusUnauthorized},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := doAPI(t, h, http.MethodPost, "/v1/issued", tc.tok, issuedReq{
				FQDN:     tc.fqdn,
				ChainPEM: string(tc.chainPEM),
			})
			if rec.Code != tc.wantCode {
				t.Fatalf("status = %d (%s), want %d", rec.Code, rec.Body.String(), tc.wantCode)
			}
		})
	}

	// Oversized body (> 64 KiB) MUST be rejected with 413 (D-56: never truncate).
	bigBody := `{"fqdn":"` + hostA + `","chain_pem":"` + strings.Repeat("A", maxIssuedBodyBytes+1024) + `"}`
	reqBig := httptest.NewRequest(http.MethodPost, "/v1/issued", bytes.NewBufferString(bigBody))
	reqBig.Header.Set("Authorization", "Bearer "+tokA)
	recBig := httptest.NewRecorder()
	h.ServeHTTP(recBig, reqBig)
	if recBig.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized /v1/issued status = %d, want 413", recBig.Code)
	}

	// Unknown JSON field MUST be rejected with 400.
	recUnknown := doAPI(t, h, http.MethodPost, "/v1/issued", tokA, map[string]string{
		"fqdn":      hostA,
		"chain_pem": string(selfPEM),
		"extra":     "nope",
	})
	if recUnknown.Code != http.StatusBadRequest {
		t.Fatalf("unknown field /v1/issued status = %d, want 400", recUnknown.Code)
	}

	// Confirm none of the rejected calls polluted Known.
	s.mu.Lock()
	gotKnown := len(s.st.Known[credA.ID])
	s.mu.Unlock()
	if gotKnown != 0 {
		t.Fatalf("rejected proofs polluted Known: got %d entries, want 0", gotKnown)
	}
}

func TestFreePlanCapsRepeatGuardAndHardFCapProtectsPaid(t *testing.T) {
	s, now := newTestStore(t)
	s.caps.LEWeeklyAllowance = 20      // B_usable = 16
	s.caps.PaidWeeklyReserveFloor = 14 // F_cap = 16 - 14 = 2
	s.caps.FreeHourlyCap = 2
	s.caps.FreeWeeklyCap = 4
	s.caps.FreeFQDNWeeklyCap = 2

	free1, _, err := s.AddCredWithPlan("pen", penA, "free")
	if err != nil {
		t.Fatal(err)
	}
	free2, _, err := s.AddCredWithPlan("pen", penB, "free")
	if err != nil {
		t.Fatal(err)
	}
	paid1, _, err := s.AddCredWithPlan("pen", "paidpen123", "personal")
	if err != nil {
		t.Fatal(err)
	}

	// Multi-challenge retries within validationRetryWindow (10 min) count as 1 burst.
	if err := s.PutTXT(free1, ch("home", penA), val1); err != nil {
		t.Fatal(err)
	}
	*now = now.Add(2 * time.Minute)
	if err := s.DeleteTXT(free1, ch("home", penA), val1); err != nil {
		t.Fatal(err)
	}
	if err := s.PutTXT(free1, ch("home", penA), val2); err != nil {
		t.Fatalf("multi-challenge retry within 10m failed: %v", err)
	}
	*now = now.Add(2 * time.Minute)
	if err := s.DeleteTXT(free1, ch("home", penA), val2); err != nil {
		t.Fatal(err)
	}
	if err := s.PutTXT(free1, ch("home", penA), val3); err != nil {
		t.Fatalf("3rd write inside same 10m validation burst failed: %v", err)
	}

	// Outside 10m window: 2nd distinct burst on same FQDN is allowed, 3rd hits errFQDNRepeatCap.
	*now = now.Add(time.Hour)
	if err := s.PutTXT(free1, ch("home", penA), val1); err != nil {
		t.Fatalf("2nd burst on same FQDN failed: %v", err)
	}
	*now = now.Add(time.Hour)
	err = s.PutTXT(free1, ch("home", penA), val2)
	if !errors.Is(err, errFQDNRepeatCap) {
		t.Fatalf("3rd distinct burst on Free FQDN within 7d = %v, want errFQDNRepeatCap", err)
	}
	var rle *rateLimitError
	if !errors.As(err, &rle) || rle.retryAfter < 6*24*time.Hour {
		t.Fatalf("errFQDNRepeatCap Retry-After = %v, want ~7d", err)
	}

	// Second new name on free1 fills F_cap = 2.
	if err := s.PutTXT(free1, ch("photos", penA), val1); err != nil {
		t.Fatal(err)
	}
	// Another Free pen trying a new name hits hard F_cap (errFreeWeeklyCap).
	err = s.PutTXT(free2, ch("home", penB), val1)
	if !errors.Is(err, errFreeWeeklyCap) {
		t.Fatalf("Free pen past F_cap = %v, want errFreeWeeklyCap", err)
	}
	// Paid pen continues succeeding cleanly against R_paid!
	if err := s.PutTXT(paid1, ch("home", "paidpen123"), val1); err != nil {
		t.Fatalf("Paid pen blocked while Free at F_cap: %v", err)
	}

	// Verify GET /admin/budget reports exact live non-renewal counts & thresholds.
	adminH := AdminHandler(s, nil)
	req := httptest.NewRequest(http.MethodGet, "/admin/budget", nil)
	rec := httptest.NewRecorder()
	adminH.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /admin/budget status = %d, want 200", rec.Code)
	}
	var snap BudgetSnapshot
	if err := json.Unmarshal(rec.Body.Bytes(), &snap); err != nil {
		t.Fatal(err)
	}
	if snap.LEWeeklyAllowance != 20 || snap.UsableWeeklyBudget != 16 || snap.PaidReserveFloor != 14 ||
		snap.PaidNew7d != 1 || snap.PaidReserveEffective != 14 || snap.FreeWeeklyCap != 2 ||
		snap.FreeNew7d != 2 || snap.TotalNew7d != 3 || snap.GlobalBreakerThreshold != 15 {
		t.Fatalf("unexpected /admin/budget snapshot: %+v", snap)
	}

	// Dynamic R_paid scaling: once Paid uses 10 certs, ceil(1.5 * 10) = 15 > floor 14 -> F_cap shrinks to 1.
	s.caps.HourlyCap = 20
	for i := 0; i < 9; i++ {
		if err := s.PutTXT(paid1, ch(fmt.Sprintf("p%d", i), "paidpen123"), val1); err != nil {
			t.Fatal(err)
		}
	}
	snap2 := s.Budget()
	if snap2.PaidNew7d != 10 || snap2.PaidReserveEffective != 15 || snap2.FreeWeeklyCap != 1 {
		t.Fatalf("dynamic R_paid scaling = %+v, want PaidNew7d=10 Effective=15 F_cap=1", snap2)
	}
}

type noopDNSWriter struct {
	msg *dns.Msg
}

func (w *noopDNSWriter) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 53}
}
func (w *noopDNSWriter) RemoteAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 53000}
}
func (w *noopDNSWriter) WriteMsg(m *dns.Msg) error   { w.msg = m; return nil }
func (w *noopDNSWriter) Write(b []byte) (int, error) { return len(b), nil }
func (w *noopDNSWriter) Close() error                { return nil }
func (w *noopDNSWriter) TsigStatus() error           { return nil }
func (w *noopDNSWriter) TsigTimersOnly(bool)         {}
func (w *noopDNSWriter) Hijack()                     {}

func TestDNSReadsUnblockedDuringSlowStateSave(t *testing.T) {
	s, _ := newTestStore(t)
	s.caps.HourlyCap = 100
	s.caps.WeeklyCap = 100
	a, _ := mustCred(t, s, "pen", penA)

	// Seed a live TXT record before enabling the slow-save hook.
	liveFQDN := ch("live", penA)
	if err := s.PutTXT(a, liveFQDN, val1); err != nil {
		t.Fatal(err)
	}

	// Inject a 50ms slow disk fsync inside saveLocked (holding s.mu).
	saveStarted := make(chan struct{}, 10)
	s.saveFile = func(path string, data []byte, mode os.FileMode) error {
		select {
		case saveStarted <- struct{}{}:
		default:
		}
		time.Sleep(50 * time.Millisecond)
		return writeFileAtomic(path, data, mode)
	}

	d := &DNS{store: s, zones: testZones, ns: "ns1.hogman.network", mbox: "hostmaster.hogman.network", caa: defaultCAA()}

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 4; i++ {
			if err := s.PutTXT(a, ch(fmt.Sprintf("slow%d", i), penA), val2); err != nil {
				t.Errorf("PutTXT slow%d: %v", i, err)
			}
		}
	}()

	// Wait until the slow save is actively holding s.mu.
	<-saveStarted

	latencies := make([]time.Duration, 100)
	for i := 0; i < len(latencies); i++ {
		q := new(dns.Msg)
		q.SetQuestion(dns.Fqdn(liveFQDN), dns.TypeTXT)
		w := &noopDNSWriter{}
		start := time.Now()
		d.ServeDNS(w, q)
		latencies[i] = time.Since(start)
		if w.msg == nil || len(w.msg.Answer) != 1 {
			t.Fatalf("query %d missing live TXT answer: %v", i, w.msg)
		}
	}
	wg.Wait()

	sort.Slice(latencies, func(i, j int) bool { return latencies[i] < latencies[j] })
	p99 := latencies[98]
	if p99 >= 5*time.Millisecond {
		t.Fatalf("DNS ServeDNS p99 during 50ms state.json save = %s, want < 5ms (txtMu decoupled from s.mu)", p99)
	}
}

func TestPSLTXTRecordAndParsePSLTXT(t *testing.T) {
	if got, err := parsePSLTXT(""); err != nil || got != "" {
		t.Fatalf("empty PSL TXT = (%q, %v)", got, err)
	}
	const prURL = "https://github.com/publicsuffix/list/pull/9999"
	if got, err := parsePSLTXT("  " + prURL + "  "); err != nil || got != prURL {
		t.Fatalf("valid PSL TXT = (%q, %v)", got, err)
	}
	if _, err := parsePSLTXT(strings.Repeat("a", 256)); err == nil {
		t.Fatal("expected error for >255 byte PSL TXT")
	}
	if _, err := parsePSLTXT("https://example.com/\ninjected"); err == nil {
		t.Fatal("expected error for newline in PSL TXT")
	}

	s, _ := newTestStore(t)
	query := func(d *DNS, name string, qtype uint16) *dns.Msg {
		q := new(dns.Msg)
		q.SetQuestion(dns.Fqdn(name), qtype)
		w := &noopDNSWriter{}
		d.ServeDNS(w, q)
		return w.msg
	}

	// Disabled (empty pslTXT): _psl.<pens> returns NODATA (NOERROR, 0 answers, SOA).
	dOff := &DNS{store: s, zones: testZones, ns: "ns1.hogman.network", mbox: "hostmaster.hogman.network", caa: defaultCAA()}
	mOff := query(dOff, "_psl."+testZones.Pens, dns.TypeTXT)
	if mOff.Rcode != dns.RcodeSuccess || len(mOff.Answer) != 0 || len(mOff.Ns) != 1 {
		t.Fatalf("disabled _psl TXT = rcode %d answers %d ns %d, want NODATA", mOff.Rcode, len(mOff.Answer), len(mOff.Ns))
	}

	// Enabled: _psl.<pens> returns exact TXT with apexTTL, preserving 0x20 casing.
	dOn := &DNS{store: s, zones: testZones, ns: "ns1.hogman.network", mbox: "hostmaster.hogman.network", caa: defaultCAA(), pslTXT: prURL}
	mOn := query(dOn, "_PSL."+strings.ToUpper(testZones.Pens), dns.TypeTXT)
	if mOn.Rcode != dns.RcodeSuccess || len(mOn.Answer) != 1 {
		t.Fatalf("enabled _psl TXT = rcode %d answers %d, want 1 TXT", mOn.Rcode, len(mOn.Answer))
	}
	txtRR, ok := mOn.Answer[0].(*dns.TXT)
	if !ok || len(txtRR.Txt) != 1 || txtRR.Txt[0] != prURL || txtRR.Hdr.Ttl != apexTTL {
		t.Fatalf("unexpected _psl TXT RR: %+v", mOn.Answer[0])
	}

	// Non-TXT query for _psl.<pens> still returns NODATA; out-of-zone returns REFUSED.
	mA := query(dOn, "_psl."+testZones.Pens, dns.TypeA)
	if mA.Rcode != dns.RcodeSuccess || len(mA.Answer) != 0 || len(mA.Ns) != 1 {
		t.Fatalf("_psl A = rcode %d answers %d, want NODATA", mA.Rcode, len(mA.Answer))
	}
	mOut := query(dOn, "_psl.example.com", dns.TypeTXT)
	if mOut.Rcode != dns.RcodeRefused {
		t.Fatalf("out-of-zone _psl = rcode %d, want REFUSED", mOut.Rcode)
	}
}
