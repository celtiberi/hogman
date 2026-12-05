package updater

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/celtiberi/hogman/core/join/internal/releasesig"
)

func genTestReleaseKeys(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey, *mldsa.PublicKey, *mldsa.PrivateKey, []byte, []byte) {
	t.Helper()
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edDER, err := x509.MarshalPKIXPublicKey(edPub)
	if err != nil {
		t.Fatal(err)
	}
	edPubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: edDER})

	pqPriv, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	pqPub := pqPriv.PublicKey()
	pqPubPEM := pem.EncodeToMemory(&pem.Block{Type: releasesig.PEMTypeMLDSA87Pub, Bytes: pqPub.Bytes()})
	return edPub, edPriv, pqPub, pqPriv, edPubPEM, pqPubPEM
}

func TestPinnedReleaseKeyringsParseCleanly(t *testing.T) {
	t.Parallel()
	edKeys, pqKeys, err := PinnedReleaseKeyrings()
	if err != nil {
		t.Fatalf("PinnedReleaseKeyrings: %v", err)
	}
	if len(edKeys) == 0 || len(pqKeys) == 0 {
		t.Fatalf("expected non-empty pinned keyrings, got ed=%d pq=%d", len(edKeys), len(pqKeys))
	}
	if UsingE2ETestKeys() {
		t.Fatal("default unit test build must not have UsingE2ETestKeys() == true")
	}
}

func TestDualManifestSignVerifyAndStrictAND(t *testing.T) {
	t.Parallel()
	edPub1, edPriv1, pqPub1, pqPriv1, edPubPEM1, pqPubPEM1 := genTestReleaseKeys(t)
	_, edPriv2, _, pqPriv2, edPubPEM2, pqPubPEM2 := genTestReleaseKeys(t)

	// Multi-key rotation ring containing key 1 + key 2.
	edRing, err := ParseEd25519PubKeysPEM(append(append([]byte{}, edPubPEM1...), edPubPEM2...))
	if err != nil {
		t.Fatalf("ParseEd25519PubKeysPEM: %v", err)
	}
	pqRing, err := ParseMLDSA87PubKeysPEM(append(append([]byte{}, pqPubPEM1...), pqPubPEM2...))
	if err != nil {
		t.Fatalf("ParseMLDSA87PubKeysPEM: %v", err)
	}

	manifest := []byte(strings.Repeat("ab", 32) + "  hogman-Linux-x86_64\n")
	edSig, pqEnv, err := SignDualManifest(manifest, edPriv2, pqPriv2, ReleaseSigContext)
	if err != nil {
		t.Fatalf("SignDualManifest: %v", err)
	}

	// Happy path against rotation ring.
	if err := VerifyDualManifestSignature(manifest, edSig, pqEnv, edRing, pqRing, ReleaseSigContext); err != nil {
		t.Fatalf("VerifyDualManifestSignature valid: %v", err)
	}

	// Strict AND: good Ed25519 + untrusted ML-DSA-87 key fails closed.
	if err := VerifyDualManifestSignature(manifest, edSig, pqEnv, edRing, []*mldsa.PublicKey{pqPub1}, ReleaseSigContext); err == nil {
		t.Fatal("expected failure when ML-DSA-87 key is untrusted")
	}

	// Strict AND: untrusted Ed25519 + good ML-DSA-87 key fails closed.
	if err := VerifyDualManifestSignature(manifest, edSig, pqEnv, []ed25519.PublicKey{edPub1}, pqRing, ReleaseSigContext); err == nil {
		t.Fatal("expected failure when Ed25519 key is untrusted")
	}

	// Cross-context replay (signature minted for another context presented as client release) fails closed.
	otherEdSig, otherPQEnv, err := SignDualManifest(manifest, edPriv1, pqPriv1, "other-release-context-v1")
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyDualManifestSignature(manifest, otherEdSig, otherPQEnv, edRing, pqRing, ReleaseSigContext); err == nil {
		t.Fatal("expected cross-context replay to fail closed")
	}

	// Tampered manifest fails closed.
	tampered := []byte(strings.Repeat("cd", 32) + "  hogman-Linux-x86_64\n")
	if err := VerifyDualManifestSignature(tampered, edSig, pqEnv, edRing, pqRing, ReleaseSigContext); err == nil {
		t.Fatal("expected tampered manifest to fail closed")
	}

	// Truncated or oversized Ed25519 signature fails closed.
	if err := VerifyDualManifestSignature(manifest, edSig[:63], pqEnv, edRing, pqRing, ReleaseSigContext); err == nil {
		t.Fatal("expected truncated Ed25519 sig to fail closed")
	}
	if err := VerifyDualManifestSignature(manifest, append(append([]byte{}, edSig...), 0), pqEnv, edRing, pqRing, ReleaseSigContext); err == nil {
		t.Fatal("expected oversized Ed25519 sig to fail closed")
	}

	// Empty manifest fails closed.
	if err := VerifyDualManifestSignature(nil, edSig, pqEnv, edRing, pqRing, ReleaseSigContext); err == nil {
		t.Fatal("expected empty manifest to fail closed")
	}
}

func TestFetchVerifiedSHA256URLHTTPGuards(t *testing.T) {
	t.Parallel()
	edPub, edPriv, pqPub, pqPriv, _, _ := genTestReleaseKeys(t)
	binName := "hogman-Linux-x86_64"
	wantHex := strings.Repeat("12", 32)
	manifest := []byte(wantHex + "  " + binName + "\n")
	edSig, pqEnv, err := SignDualManifest(manifest, edPriv, pqPriv, ReleaseSigContext)
	if err != nil {
		t.Fatal(err)
	}

	var serveEdSig, servePQEnv []byte
	var missingEd, missingPQ bool
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/hogman-SHA256SUMS":
			_, _ = w.Write(manifest)
		case "/hogman-SHA256SUMS.sig":
			if missingEd {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write(serveEdSig)
		case "/hogman-SHA256SUMS.mldsa87.sig":
			if missingPQ {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write(servePQEnv)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	caPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))
	host := strings.TrimPrefix(srv.URL, "https://")
	client, err := HTTPClient("", caPEM, host, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	sumsURL := srv.URL + "/hogman-SHA256SUMS"

	// 1. Valid dual-signed manifest succeeds.
	serveEdSig, servePQEnv = edSig, pqEnv
	got, err := FetchVerifiedSHA256URL(client, sumsURL, binName, []ed25519.PublicKey{edPub}, []*mldsa.PublicKey{pqPub}, ReleaseSigContext)
	if err != nil || got != wantHex {
		t.Fatalf("valid FetchVerifiedSHA256URL = (%q, %v), want %q", got, err, wantHex)
	}

	// 2. Production FetchExpectedSHA256URL rejects test-key-signed manifest (enforces pinned prod keys).
	if _, err := FetchExpectedSHA256URL(client, sumsURL, binName); err == nil {
		t.Fatal("FetchExpectedSHA256URL unexpectedly accepted untrusted test key")
	}

	// 3. Missing .sig fails closed with clear message.
	missingEd = true
	if _, err := FetchVerifiedSHA256URL(client, sumsURL, binName, []ed25519.PublicKey{edPub}, []*mldsa.PublicKey{pqPub}, ReleaseSigContext); err == nil || !strings.Contains(err.Error(), "missing") {
		t.Fatalf("missing .sig err = %v, want missing signature error", err)
	}
	missingEd = false

	// 4. Missing .mldsa87.sig fails closed (strict AND).
	missingPQ = true
	if _, err := FetchVerifiedSHA256URL(client, sumsURL, binName, []ed25519.PublicKey{edPub}, []*mldsa.PublicKey{pqPub}, ReleaseSigContext); err == nil || !strings.Contains(err.Error(), "missing") {
		t.Fatalf("missing .mldsa87.sig err = %v, want missing signature error", err)
	}
	missingPQ = false

	// 5. Oversized Ed25519 sig fails closed before verification.
	serveEdSig = append(append([]byte{}, edSig...), 0x42)
	if _, err := FetchVerifiedSHA256URL(client, sumsURL, binName, []ed25519.PublicKey{edPub}, []*mldsa.PublicKey{pqPub}, ReleaseSigContext); err == nil || !strings.Contains(err.Error(), "size limit") {
		t.Fatalf("oversized .sig err = %v, want size limit error", err)
	}
}
