package updater

import (
	"bytes"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"hogman/join/internal/ui"
)

// TestUpdateChecksVersionBeforeManifestVerify (I-104) verifies that when GitHub
// Releases' latest pointer is equal to or older than the running client version,
// `hogman update` prints "already up to date" and exits 0 without fetching or
// verifying the older release's manifest signatures — while still refusing any
// unsigned newer (or same-date different-commit) release.
func TestUpdateChecksVersionBeforeManifestVerify(t *testing.T) {
	var manifestHits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/latest/download/latest":
			_, _ = w.Write([]byte("v2026.12.03-c86428a\n"))
		case "/download/v2026.12.03-c86428a/hogman-SHA256SUMS":
			manifestHits.Add(1)
			_, _ = w.Write([]byte(strings.Repeat("a", 64) + "  hogman-linux-amd64\n"))
		default:
			if strings.Contains(r.URL.Path, "SHA256SUMS") {
				manifestHits.Add(1)
			}
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("LOCALAPPDATA", filepath.Join(home, "AppData", "Local"))
	t.Setenv("HOGMAN_RELEASE_BASE", srv.URL)

	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	caFile := filepath.Join(home, "ca.pem")
	if err := os.WriteFile(caFile, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Running version newer than unsigned older latest -> up to date, exit 0, zero manifest fetches.
	var out1, err1 bytes.Buffer
	u1 := &ui.UI{Out: &out1, Err: &err1, IsTerminalFn: func() bool { return false }}
	if err := Run(nil, Options{
		ControlCA:      caFile,
		NoService:      true,
		BinaryName:     "hogman",
		CurrentVersion: "2026.12.05-c25566e",
	}, u1); err != nil {
		t.Fatalf("newer client against older unsigned latest failed: %v\nstdout=%s\nstderr=%s", err, out1.String(), err1.String())
	}
	if manifestHits.Load() != 0 {
		t.Fatalf("manifestHits = %d, want 0 when running version is newer than latest", manifestHits.Load())
	}
	combined1 := out1.String() + "\n" + err1.String()
	if !strings.Contains(combined1, "already up to date") {
		t.Fatalf("expected 'already up to date' output, got:\n%s", combined1)
	}

	// 2. Running version equal to unsigned latest -> up to date, exit 0, zero manifest fetches.
	var out2, err2 bytes.Buffer
	u2 := &ui.UI{Out: &out2, Err: &err2, IsTerminalFn: func() bool { return false }}
	if err := Run(nil, Options{
		ControlCA:      caFile,
		NoService:      true,
		BinaryName:     "hogman",
		CurrentVersion: "v2026.12.03-c86428a",
	}, u2); err != nil {
		t.Fatalf("equal version against unsigned latest failed: %v", err)
	}
	if manifestHits.Load() != 0 {
		t.Fatalf("manifestHits = %d, want 0 when running version equals latest", manifestHits.Load())
	}

	// 3. Running version OLDER than unsigned latest -> MUST still fetch manifest & refuse unsigned update.
	var out3, err3 bytes.Buffer
	u3 := &ui.UI{Out: &out3, Err: &err3, IsTerminalFn: func() bool { return false }}
	err := Run(nil, Options{
		ControlCA:      caFile,
		NoService:      true,
		BinaryName:     "hogman",
		CurrentVersion: "2026.12.01-1111111",
	}, u3)
	if err == nil || !strings.Contains(err.Error(), "refusing unsigned update") {
		t.Fatalf("older client against unsigned latest = %v, want 'refusing unsigned update'", err)
	}
	if manifestHits.Load() == 0 {
		t.Fatal("expected older client to fetch and reject unsigned manifest")
	}

	// 4. Same date, different commit hash -> ambiguous ordering -> MUST still require signature verification.
	manifestHits.Store(0)
	var out4, err4 bytes.Buffer
	u4 := &ui.UI{Out: &out4, Err: &err4, IsTerminalFn: func() bool { return false }}
	err = Run(nil, Options{
		ControlCA:      caFile,
		NoService:      true,
		BinaryName:     "hogman",
		CurrentVersion: "2026.12.03-aaaaaaa",
	}, u4)
	if err == nil || !strings.Contains(err.Error(), "refusing unsigned update") {
		t.Fatalf("same-date different-sha client against unsigned latest = %v, want 'refusing unsigned update'", err)
	}
	if manifestHits.Load() == 0 {
		t.Fatal("expected same-date different-sha client to fetch and reject unsigned manifest")
	}
}
