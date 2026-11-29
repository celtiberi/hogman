package main

import (
	"bytes"
	"crypto/x509"
	_ "embed"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"
)

const (
	// issuedRecencyWindow bounds how old a leaf's NotBefore may be when
	// submitted as proof of issuance via POST /v1/issued.
	issuedRecencyWindow = 24 * time.Hour

	// maxIssuedChainCerts caps PEM blocks accepted in a single proof chain.
	maxIssuedChainCerts = 8

	// maxIssuerRootsFileBytes caps CDNS_ISSUER_ROOTS_FILE (D-56: reject, never truncate).
	maxIssuerRootsFileBytes = 256 << 10
)

var errInvalidProof = errors.New("invalid certificate issuance proof")

//go:embed roots.pem
var embeddedIssuerRootsPEM []byte

var (
	defaultRootsOnce sync.Once
	defaultRootsPool *x509.CertPool
)

func defaultIssuerRoots() *x509.CertPool {
	defaultRootsOnce.Do(func() {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(embeddedIssuerRootsPEM) {
			panic("challenge-dns: embedded roots.pem contains no valid certificates")
		}
		defaultRootsPool = pool
	})
	return defaultRootsPool
}

func loadIssuerRootsFile(path string) (*x509.CertPool, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("CDNS_ISSUER_ROOTS_FILE: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("CDNS_ISSUER_ROOTS_FILE must be a regular file")
	}
	if info.Size() > maxIssuerRootsFileBytes {
		return nil, fmt.Errorf("CDNS_ISSUER_ROOTS_FILE exceeds %d-byte limit", maxIssuerRootsFileBytes)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("CDNS_ISSUER_ROOTS_FILE: %w", err)
	}
	if len(raw) > maxIssuerRootsFileBytes {
		return nil, fmt.Errorf("CDNS_ISSUER_ROOTS_FILE exceeds %d-byte limit", maxIssuerRootsFileBytes)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(raw) {
		return nil, fmt.Errorf("CDNS_ISSUER_ROOTS_FILE contains no valid PEM certificates")
	}
	return pool, nil
}

func parsePEMCertChain(chainPEM []byte) ([]*x509.Certificate, error) {
	rest := bytes.TrimSpace(chainPEM)
	if len(rest) == 0 {
		return nil, fmt.Errorf("empty certificate chain: %w", errInvalidProof)
	}
	var certs []*x509.Certificate
	for len(rest) > 0 {
		if len(certs) >= maxIssuedChainCerts {
			return nil, fmt.Errorf("certificate chain exceeds %d certificates: %w", maxIssuedChainCerts, errInvalidProof)
		}
		block, next := pem.Decode(rest)
		if block == nil {
			return nil, fmt.Errorf("malformed PEM certificate block: %w", errInvalidProof)
		}
		if block.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("unexpected PEM block type %q: %w", block.Type, errInvalidProof)
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse certificate: %v: %w", err, errInvalidProof)
		}
		certs = append(certs, cert)
		rest = bytes.TrimSpace(next)
	}
	return certs, nil
}

// verifyIssuedChain checks cryptographic proof that a single-name server
// certificate for host was recently issued under roots.
func verifyIssuedChain(host string, chainPEM []byte, roots *x509.CertPool, now time.Time) error {
	certs, err := parsePEMCertChain(chainPEM)
	if err != nil {
		return err
	}
	leaf := certs[0]
	if leaf.IsCA {
		return fmt.Errorf("leaf certificate must not be a CA: %w", errInvalidProof)
	}
	// Require exact single-DNS-SAN match with zero IP/email/URI/wildcard SANs so
	// a multi-SAN or wildcard certificate cannot unlock single-name exemptions.
	if len(leaf.DNSNames) != 1 || normalize(leaf.DNSNames[0]) != host ||
		len(leaf.IPAddresses) != 0 || len(leaf.EmailAddresses) != 0 || len(leaf.URIs) != 0 {
		return fmt.Errorf("leaf SANs must be exactly [%s]: %w", host, errInvalidProof)
	}
	if now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return fmt.Errorf("leaf certificate is not currently valid: %w", errInvalidProof)
	}
	if now.Sub(leaf.NotBefore) > issuedRecencyWindow {
		return fmt.Errorf("leaf NotBefore is older than %s: %w", issuedRecencyWindow, errInvalidProof)
	}

	intermediates := x509.NewCertPool()
	for _, ic := range certs[1:] {
		intermediates.AddCert(ic)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		DNSName:       host,
		Roots:         roots,
		Intermediates: intermediates,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err != nil {
		return fmt.Errorf("certificate chain verification failed: %v: %w", err, errInvalidProof)
	}
	return nil
}

func (s *Store) issuerRoots() *x509.CertPool {
	if s.allowedRoots != nil {
		return s.allowedRoots
	}
	return defaultIssuerRoots()
}

// RecordIssued verifies proof that a certificate for fqdn (either "<host>" or
// "_acme-challenge.<host>") was recently issued by a pinned allowed CA and
// records its canonical single-name identifier set in Known for renewal
// exemption accounting.
func (s *Store) RecordIssued(c Cred, fqdn string, chainPEM []byte) error {
	if c.Kind != "pen" {
		return errScope
	}
	host := strings.TrimPrefix(normalize(fqdn), acmePrefix)
	challengeFQDN := acmePrefix + host
	if !s.InScope(c, challengeFQDN) {
		return errScope
	}
	identKey, err := identifierSetKey(challengeFQDN)
	if err != nil {
		return err
	}

	now := s.now()
	if err := verifyIssuedChain(host, chainPEM, s.issuerRoots(), now); err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.credLocked(c.ID); !ok {
		return errRevoked
	}
	return s.mutateLocked(func() error {
		// Prune expired 100-day Known entries on write.
		for id, m := range s.st.Known {
			for k, t := range m {
				if now.Sub(t) >= knownRetention {
					delete(m, k)
				}
			}
			if len(m) == 0 && id != c.ID {
				delete(s.st.Known, id)
			}
		}
		if s.st.Known[c.ID] == nil {
			s.st.Known[c.ID] = map[string]time.Time{}
		}
		s.st.Known[c.ID][identKey] = now
		s.markChallengedLocked(c.ID)
		return nil
	})
}
